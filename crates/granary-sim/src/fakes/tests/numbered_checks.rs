// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Numbered scratch observations against the simulated store.

mod adapter;

use std::collections::BTreeSet;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;

use granary_store::backend::conditions::{ConditionError, NumberedProbeReport, ProbeLimits};
use granary_store::testkit::numbered::check_numbered;
use object_store::list::PaginatedListStore;
use object_store::path::Path;

use self::adapter::Client;
use super::super::{Faults, RollbackDomain, Sim, StoreFault, StoreOp};
use super::{create_named_ok, faults_on, pends_once};
use crate::rng::Rng;
use crate::trace::{Address, AnswerDamage, Op, Outcome, StoreEffect, Trace, TraceError};

const SEED: u64 = 42;
const LIMITS: ProbeLimits = ProbeLimits {
    rounds: 1,
    max_read_bytes: 46,
    page_size: 1,
    max_pages: 2,
    request_timeout: Duration::from_secs(1),
    check_timeout: Duration::from_secs(4),
};
const NAMES: [&str; 4] = [
    "fffffffffffffffe",
    "fffffffffffffffd",
    "fffffffffffffffc",
    "fffffffffffffffb",
];
const LINKS: [&str; 4] = [
    "00000000/00000000",
    "00000001/00000000",
    "00000002/00000001",
    "00000003/00000002",
];

struct Probe {
    clients: [[Client; 2]; 2],
    parents: [Path; 2],
    run: String,
}

impl Probe {
    /// Shares one world and two nodes across the data and control handles.
    fn new(sim: &Sim, seed: u64, faults: [Faults; 2]) -> Self {
        let [left, right] = faults;
        let client = |node, faults| Client {
            store: sim.node(node, faults),
            delay_create: None,
        };
        Self {
            clients: [
                [client(0, left), client(1, right)],
                [client(0, Faults::none()), client(1, Faults::none())],
            ],
            parents: [Path::from("data"), Path::from("control")],
            run: format!("conditions-{seed:016x}"),
        }
    }

    /// Calls the production core with the requested destinations and listing handles.
    async fn check(
        &self,
        listing: bool,
        two: bool,
        limits: ProbeLimits,
        pending: &mut BTreeSet<Path>,
    ) -> Result<NumberedProbeReport, ConditionError> {
        let target = |dest: usize| {
            let [first, second] = &self.clients[dest];
            (first, second, &self.parents[dest])
        };
        let list = |dest: usize| Some(&self.clients[dest][1] as &dyn PaginatedListStore);
        check_numbered(
            target(0),
            two.then(|| target(1)),
            limits,
            pending,
            &self.run,
            if listing {
                [list(0), if two { list(1) } else { None }]
            } else {
                [None; 2]
            },
        )
        .await
    }

    /// Returns the independently specified scratch keys and winner bodies in create order.
    fn records(&self, dest: usize, listing: bool, count: usize) -> Vec<(Path, String)> {
        let scratch = self.parents[dest].clone().join(self.run.as_str());
        let winner = ['a', 'c'][dest];
        (0..count)
            .map(|i| {
                let body = if listing {
                    format!("{}/{}{winner}", self.run, LINKS[i])
                } else {
                    format!("{}/{}-{winner}", self.run, NAMES[i])
                };
                (scratch.clone().join(NAMES[i]), body)
            })
            .collect()
    }

    /// Requires every armed store fault in the data handles to have been delivered or applied.
    #[track_caller]
    fn assert_faults_fired(&self) {
        for client in &self.clients[0] {
            assert_eq!(client.store.unfired_faults(), []);
        }
    }
}

/// Returns the expected create and paired reads in caller order.
fn storage_requests(records: &[(Path, String)]) -> Vec<(u32, Op)> {
    let mut expected = Vec::new();
    for (i, (key, body)) in records.iter().enumerate() {
        let name = Address::of(key.as_ref().as_bytes());
        expected.push((
            0,
            Op::CreateNamed {
                name,
                addr: Address::of(body.as_bytes()),
            },
        ));
        if i != 0 {
            let contender = match body.as_bytes().last() {
                Some(b'a') => format!("{}b", &body[..body.len() - 1]),
                Some(b'c') => format!("{}d", &body[..body.len() - 1]),
                _ => panic!("unexpected fixture winner"),
            };
            expected.push((
                1,
                Op::CreateNamed {
                    name,
                    addr: Address::of(contender.as_bytes()),
                },
            ));
        }
        expected.extend([(0, Op::GetNamed { name }), (1, Op::GetNamed { name })]);
    }
    expected
}

/// Returns the newest lookups, exact reads and full scan in listing order.
fn listing_requests(records: &[(Path, String)], prefix: &Path, page_size: usize) -> Vec<(u32, Op)> {
    let list = |max_keys, after| {
        (
            1,
            Op::ListPrefixPage {
                prefix: format!("{prefix}/"),
                max_keys,
                after,
            },
        )
    };
    let mut expected = vec![list(1, None), list(1, None)];
    expected.extend(records.iter().rev().take(2).map(|(key, _)| {
        (
            1,
            Op::GetNamed {
                name: Address::of(key.as_ref().as_bytes()),
            },
        )
    }));
    expected.push(list(page_size, None));
    expected.extend(
        records
            .iter()
            .rev()
            .skip(page_size - 1)
            .step_by(page_size)
            .take((records.len() - 1) / page_size)
            .map(|(key, _)| list(page_size, Some(key.to_string()))),
    );
    expected
}

/// Asserts the order and arguments of caller requests, excluding releases and deliveries.
#[track_caller]
fn assert_requests(trace: &Trace, expected: &[(u32, Op)]) {
    let requests: Vec<_> = trace
        .entries()
        .iter()
        .filter(|entry| entry.effect.is_some() && entry.release_of.is_none())
        .map(|entry| (entry.node, entry.op.clone()))
        .collect();
    assert_eq!(requests, expected, "{}", trace.render());
}

/// Reads the names and bodies from the fault-free oracle after capturing the caller trace.
#[track_caller]
fn assert_stored(sim: &Sim, prefix: &Path, records: &[(Path, String)]) {
    let oracle = sim.oracle();
    let page = pends_once(oracle.list_prefix_page(&format!("{prefix}/"), 1000, None)).unwrap();
    assert!(page.next_cursor.is_none());
    let listed: Vec<_> = page
        .objects
        .iter()
        .map(|object| object.name.as_str())
        .collect();
    assert_eq!(
        listed,
        records
            .iter()
            .rev()
            .map(|(key, _)| key.as_ref())
            .collect::<Vec<_>>()
    );
    for ((key, body), meta) in records.iter().rev().zip(page.objects) {
        let (bytes, revision) = pends_once(oracle.get_named(key.as_ref())).unwrap().unwrap();
        assert_eq!(bytes, body.as_bytes(), "{key}");
        assert_eq!((bytes.len(), revision), (meta.size, meta.revision));
    }
}

/// Verifies the delivered names, sizes and cursors against the stored fixture.
#[track_caller]
fn assert_listing_pages(trace: &Trace, prefix: &Path, records: &[(Path, String)]) {
    let wire_prefix = format!("{prefix}/");
    for entry in trace.entries() {
        let Op::ListPrefixPage {
            prefix,
            max_keys,
            after,
        } = &entry.op
        else {
            continue;
        };
        if prefix != &wire_prefix {
            continue;
        }
        let Outcome::NamedPage { page, damage: None } = &entry.outcome else {
            panic!("expected an undamaged listing page\n{}", trace.render());
        };
        let mut expected = records
            .iter()
            .rev()
            .filter(|(key, _)| after.as_deref().is_none_or(|cursor| key.as_ref() > cursor));
        let objects: Vec<_> = expected
            .by_ref()
            .take(*max_keys)
            .map(|(key, body)| (key.as_ref(), body.len()))
            .collect();
        let delivered: Vec<_> = page
            .objects
            .iter()
            .map(|object| (object.name.as_str(), object.size))
            .collect();
        assert_eq!(delivered, objects, "{}", trace.render());
        let cursor = expected.next().map(|_| objects.last().unwrap().0);
        assert_eq!(page.next_cursor.as_deref(), cursor, "{}", trace.render());
    }
}

/// Checks the report, full request order and durable records of a clean run.
async fn assert_clean_run(
    sim: &Sim,
    probe: &Probe,
    listing: bool,
    two: bool,
    limits: ProbeLimits,
) -> Trace {
    let before = sim.trace().entries().len();
    let mut pending = BTreeSet::new();
    let report = probe
        .check(listing, two, limits, &mut pending)
        .await
        .unwrap();
    let trace = sim.trace();
    let mut keys = BTreeSet::new();
    let mut requests = Vec::new();
    let mut prefixes = Vec::new();
    for dest in 0..=usize::from(two) {
        let prefix = probe.parents[dest].clone().join(probe.run.as_str());
        let records = probe.records(dest, listing, limits.rounds as usize + 1);
        requests.extend(storage_requests(&records));
        keys.extend(records.iter().map(|(key, _)| key.clone()));
        if listing {
            requests.extend(listing_requests(&records, &prefix, limits.page_size));
            assert_listing_pages(&trace, &prefix, &records);
        }
        assert_stored(sim, &prefix, &records);
        prefixes.push(prefix);
    }
    let actual: Vec<_> = trace.entries()[before..]
        .iter()
        .map(|entry| (entry.node, entry.op.clone()))
        .collect();
    assert_eq!(actual, requests, "{}", trace.render());
    for created in trace.entries()[before..]
        .iter()
        .filter(|entry| matches!(entry.op, Op::CreateNamed { .. }))
    {
        let (effect, outcome) = if created.node == 0 {
            (StoreEffect::Created, Outcome::Ok)
        } else {
            (
                StoreEffect::Refused(TraceError::AlreadyExists),
                Outcome::Failed(TraceError::AlreadyExists),
            )
        };
        assert_eq!(
            (created.effect, &created.outcome),
            (Some(effect), &outcome),
            "{}",
            trace.render()
        );
    }
    assert_eq!(pending, keys);
    assert_eq!(report.retained(), &keys);
    assert_eq!(report.listed_keys(), listing.then_some(&keys));
    assert_eq!(report.scratch_prefixes(), prefixes);
    assert_eq!(report.limits(), &limits);
    trace
}

#[tokio::test(start_paused = true)]
async fn numbered_checks_observe_clean_runs() {
    for listing in [false, true] {
        for two in [false, true] {
            for (rounds, page_size) in [(1, 1), (3, 2), (3, 1000)] {
                let sim = Sim::new();
                let mut probe = Probe::new(&sim, SEED, [Faults::none(), Faults::none()]);
                if page_size == 1000 {
                    // 979-byte parent + slash + 27-byte run + slash + 16-byte name.
                    probe.parents = [Path::from("d".repeat(979)), Path::from("c".repeat(979))];
                }
                assert_clean_run(
                    &sim,
                    &probe,
                    listing,
                    two,
                    ProbeLimits {
                        rounds,
                        page_size,
                        max_pages: (rounds as usize + 1).div_ceil(page_size),
                        ..LIMITS
                    },
                )
                .await;
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn numbered_create_answers_distinguish_effect_from_evidence() {
    use StoreFault::{DelayAnswer, LoseAnswer, LoseRequest, RepeatAnswer};

    for (effect, occurrence, stored, delivery_count) in [
        (LoseAnswer, 0, 1, 0),
        (LoseRequest, 0, 0, 0),
        (LoseAnswer, 1, 2, 0),
        (LoseRequest, 1, 2, 0),
        (DelayAnswer { polls: 3 }, 1, 2, 1),
        (RepeatAnswer, 1, 2, 2),
    ] {
        let sim = Sim::new();
        let probe = Probe::new(
            &sim,
            SEED,
            [
                faults_on(&[(StoreOp::CreateNamed, occurrence, effect)]),
                Faults::none(),
            ],
        );
        let mut pending = BTreeSet::new();
        let result = probe.check(false, false, LIMITS, &mut pending).await;
        let trace = sim.trace();
        let records = probe.records(0, false, 2);
        let mut expected = storage_requests(&records);
        let mut actual_records = records.clone();
        let affected = if occurrence == 0 { 0 } else { 3 };
        if matches!(effect, LoseAnswer | LoseRequest) {
            expected.truncate(if occurrence == 0 { 1 } else { 5 });
            assert!(
                matches!(result, Err(ConditionError::Store { operation: "confirm create outcome", ref path, .. })
                if path == &records[occurrence as usize].0),
                "{result:?}\n{}",
                trace.render()
            );
            if occurrence == 1 && effect == LoseRequest {
                let (_, body) = &mut actual_records[1];
                assert_eq!(body.pop(), Some('a'));
                body.push('b');
            }
        } else {
            assert_eq!(result.unwrap().retained(), &pending);
        }
        assert_requests(&trace, &expected);
        assert_eq!(
            pending,
            records
                .iter()
                .take(if occurrence == 0 { 1 } else { 2 })
                .map(|(key, _)| key.clone())
                .collect()
        );
        let reply = &trace.entries()[affected];
        assert_eq!(
            reply.effect,
            Some(if effect == LoseRequest {
                StoreEffect::None
            } else {
                StoreEffect::Created
            })
        );
        assert_eq!(
            reply.outcome,
            if delivery_count == 0 {
                Outcome::Failed(TraceError::Injected)
            } else {
                Outcome::NoAnswer
            }
        );
        assert_eq!(
            trace
                .entries()
                .iter()
                .filter(|entry| {
                    entry.op
                        == Op::DeliverAnswer {
                            answer_of: affected,
                        }
                        && entry.outcome == Outcome::Ok
                })
                .count(),
            delivery_count
        );
        probe.assert_faults_fired();
        assert_stored(
            &sim,
            &probe.parents[0].clone().join(probe.run.as_str()),
            &actual_records[..stored],
        );
    }
}

/// Equal bytes at an occupied seed name do not prove the probe created the record.
#[tokio::test(start_paused = true)]
async fn numbered_seed_refuses_an_identical_record() {
    let sim = Sim::new();
    let probe = Probe::new(&sim, SEED, [Faults::none(), Faults::none()]);
    let records = probe.records(0, false, 1);
    let (key, body) = &records[0];
    let writer = sim.node(2, Faults::none());
    let revision = create_named_ok(&writer, key.as_ref(), body.as_bytes());
    let mut pending = BTreeSet::new();
    let result = probe.check(false, false, LIMITS, &mut pending).await;
    let trace = sim.trace();

    assert!(
        matches!(result, Err(ConditionError::Failed { condition: "numbered seed create was refused", ref path })
        if path == key),
        "{result:?}\n{trace}"
    );
    let (_, create) = &storage_requests(&records)[0];
    assert_requests(&trace, &[(2, create.clone()), (0, create.clone())]);
    let unchanged = &trace.entries()[1];
    assert_eq!(unchanged.effect, Some(StoreEffect::Unchanged));
    assert_eq!(unchanged.outcome, Outcome::Unchanged);
    assert_eq!(pending, BTreeSet::from([key.clone()]));
    assert_eq!(
        pends_once(sim.oracle().get_named(key.as_ref())),
        Ok(Some((body.as_bytes().to_vec(), revision)))
    );
}

/// A deferred seed stays in cleanup bookkeeping even when it lands after the refusal.
#[tokio::test(start_paused = true)]
async fn numbered_retains_a_seed_that_lands_after_return() {
    let sim = Sim::new();
    let probe = Probe::new(
        &sim,
        SEED,
        [
            faults_on(&[(
                StoreOp::CreateNamed,
                0,
                StoreFault::DelayRequest { release_after: 0 },
            )]),
            Faults::none(),
        ],
    );
    let records = probe.records(0, false, 1);
    let (key, _) = &records[0];
    let mut pending = BTreeSet::new();
    let result = probe.check(false, false, LIMITS, &mut pending).await;
    let trace = sim.trace();
    let requests = storage_requests(&records);
    assert!(
        matches!(result, Err(ConditionError::Store { operation: "confirm create outcome", ref path, .. })
        if path == key),
        "{result:?}\n{trace}"
    );
    assert_requests(&trace, &requests[..1]);
    let [held] = trace.entries() else {
        panic!("expected one deferred request\n{trace}");
    };
    assert_eq!(held.effect, Some(StoreEffect::None));
    assert_eq!(held.outcome, Outcome::Failed(TraceError::Deferred));
    assert_eq!(pending, BTreeSet::from([key.clone()]));
    probe.assert_faults_fired();
    let prefix = probe.parents[0].clone().join(probe.run.as_str());
    assert_eq!(pends_once(sim.oracle().get_named(key.as_ref())), Ok(None));

    // Only a live handle advances the release queue.
    let node = sim.node(2, Faults::none());
    pends_once(node.get_named(key.as_ref())).unwrap();
    let trace = sim.trace();
    let [_, _, released, read] = trace.entries() else {
        panic!("expected the held request to release before the live read\n{trace}");
    };
    assert_eq!(released.release_of, Some(0));
    assert_eq!((released.node, &released.op), (held.node, &held.op));
    assert_eq!(released.effect, Some(StoreEffect::Created));
    assert_eq!(released.outcome, Outcome::NoAnswer);
    assert_requests(
        &trace,
        &[
            requests[0].clone(),
            (Sim::ORACLE_NODE, requests[1].1.clone()),
            (2, requests[1].1.clone()),
        ],
    );
    assert_eq!(read.outcome, Outcome::Ok);
    assert_stored(&sim, &prefix, &records);
}

/// A repeated seed request is an unchanged release of the original successful create.
#[tokio::test(start_paused = true)]
async fn numbered_repeated_seed_request_creates_once() {
    let sim = Sim::new();
    let probe = Probe::new(
        &sim,
        SEED,
        [
            faults_on(&[(
                StoreOp::CreateNamed,
                0,
                StoreFault::RepeatRequest { release_after: 0 },
            )]),
            Faults::none(),
        ],
    );
    let mut pending = BTreeSet::new();
    let report = probe
        .check(false, false, LIMITS, &mut pending)
        .await
        .unwrap();
    let trace = sim.trace();
    let records = probe.records(0, false, 2);
    let requests = storage_requests(&records);
    assert_requests(&trace, &requests);
    assert_eq!(trace.entries().len(), requests.len() + 1, "{trace}");
    let original = &trace.entries()[0];
    let repeat = &trace.entries()[1];
    assert_eq!(original.effect, Some(StoreEffect::Created));
    assert_eq!(original.outcome, Outcome::Ok);
    assert_eq!(repeat.release_of, Some(0));
    assert_eq!((repeat.node, &repeat.op), (original.node, &original.op));
    assert_eq!(repeat.effect, Some(StoreEffect::Unchanged));
    assert_eq!(repeat.outcome, Outcome::NoAnswer);
    assert_eq!(
        pending,
        records.iter().map(|(key, _)| key.clone()).collect()
    );
    assert_eq!(report.retained(), &pending);
    probe.assert_faults_fired();
    assert_stored(&sim, &report.scratch_prefixes()[0], &records);
}

/// The probe refuses a full store and conservatively keeps the attempted seed name.
#[tokio::test(start_paused = true)]
async fn numbered_seed_refuses_a_full_store() {
    let sim = Sim::new();
    let probe = Probe::new(
        &sim,
        SEED,
        [
            faults_on(&[(StoreOp::CreateNamed, 0, StoreFault::Full)]),
            Faults::none(),
        ],
    );
    let records = probe.records(0, false, 1);
    let (key, _) = &records[0];
    let mut pending = BTreeSet::new();
    let result = probe.check(false, false, LIMITS, &mut pending).await;
    let trace = sim.trace();

    assert!(
        matches!(result, Err(ConditionError::Store { operation: "confirm create outcome", ref path, .. })
        if path == key),
        "{result:?}\n{trace}"
    );
    assert_requests(&trace, &storage_requests(&records)[..1]);
    let create = &trace.entries()[0];
    assert_eq!(
        create.effect,
        Some(StoreEffect::Refused(TraceError::StoreFull))
    );
    assert_eq!(create.outcome, Outcome::Failed(TraceError::StoreFull));
    assert_eq!(pending, BTreeSet::from([key.clone()]));
    probe.assert_faults_fired();
    assert_stored(
        &sim,
        &probe.parents[0].clone().join(probe.run.as_str()),
        &[],
    );
}

/// Both readers and the listing accept the second contender's acknowledged write.
#[tokio::test(start_paused = true)]
async fn numbered_race_accepts_the_second_handle_as_winner() {
    let sim = Sim::new();
    let mut probe = Probe::new(&sim, SEED, [Faults::none(), Faults::none()]);
    let mut records = probe.records(0, true, 2);
    probe.clients[0][0].delay_create = Some(records[1].0.clone());
    let mut pending = BTreeSet::new();
    let report = probe
        .check(true, false, LIMITS, &mut pending)
        .await
        .unwrap();
    let trace = sim.trace();
    let prefix = &report.scratch_prefixes()[0];

    let mut requests = storage_requests(&records);
    requests.swap(3, 4);
    assert_eq!(records[1].1.pop(), Some('a'));
    records[1].1.push('b');
    requests.extend(listing_requests(&records, prefix, LIMITS.page_size));
    assert_requests(&trace, &requests);
    let winner = &trace.entries()[3];
    let loser = &trace.entries()[4];
    assert_eq!(winner.effect, Some(StoreEffect::Created));
    assert_eq!(winner.outcome, Outcome::Ok);
    assert_eq!(
        loser.effect,
        Some(StoreEffect::Refused(TraceError::AlreadyExists))
    );
    assert_eq!(loser.outcome, Outcome::Failed(TraceError::AlreadyExists));
    assert_eq!(
        pending,
        records.iter().map(|(key, _)| key.clone()).collect()
    );
    assert_eq!(report.retained(), &pending);
    assert_eq!(report.listed_keys(), Some(&pending));
    assert_listing_pages(&trace, prefix, &records);
    assert_stored(&sim, prefix, &records);
}

/// Polls only until the operation has acted and its caller is still pending.
async fn poll_until(mut check: Pin<&mut impl Future>, sim: &Sim, seen: impl Fn(&Trace) -> bool) {
    poll_fn(|cx| {
        assert!(
            check.as_mut().poll(cx).is_pending(),
            "{}",
            sim.trace().render()
        );
        if seen(&sim.trace()) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn numbered_late_create_answer_cannot_prove_the_write() {
    for total_deadline in [false, true] {
        let sim = Sim::new();
        let occurrence = u32::from(total_deadline);
        let probe = Probe::new(
            &sim,
            SEED,
            [
                faults_on(&[(
                    StoreOp::CreateNamed,
                    occurrence,
                    StoreFault::DelayAnswer { polls: 1 },
                )]),
                Faults::none(),
            ],
        );
        let mut pending = BTreeSet::new();
        let records = probe.records(0, false, occurrence as usize + 1);
        let limits = ProbeLimits {
            check_timeout: if total_deadline {
                LIMITS.request_timeout
            } else {
                LIMITS.check_timeout
            },
            ..LIMITS
        };
        let answer_of = if total_deadline { 3 } else { 0 };
        {
            let mut check = pin!(probe.check(false, false, limits, &mut pending));
            if total_deadline {
                poll_until(check.as_mut(), &sim, |trace| trace.entries().len() == 1).await;
                tokio::time::advance(Duration::from_millis(250)).await;
            }
            poll_until(check.as_mut(), &sim, |trace| {
                trace.entries().get(answer_of).is_some_and(|entry| {
                    entry.effect == Some(StoreEffect::Created) && entry.outcome == Outcome::NoAnswer
                })
            })
            .await;
            tokio::time::advance(if total_deadline {
                Duration::from_millis(750)
            } else {
                limits.request_timeout
            })
            .await;
            let result = check.await;
            assert!(
                matches!(result, Err(ConditionError::Timeout { operation: "create", ref path })
                if path == &records[occurrence as usize].0),
                "{result:?}\n{}",
                sim.trace().render()
            );
        }
        let trace = sim.trace();
        let mut requests = storage_requests(&records);
        requests.truncate(if total_deadline { 5 } else { 1 });
        assert_requests(&trace, &requests);
        assert!(
            matches!(trace.entries().last(), Some(delivered)
                if delivered.op == Op::DeliverAnswer { answer_of } && delivered.outcome == Outcome::Ok
            ),
            "{}",
            trace.render()
        );
        assert_eq!(
            pending,
            records.iter().map(|(key, _)| key.clone()).collect()
        );
        probe.assert_faults_fired();
        assert_stored(
            &sim,
            &probe.parents[0].clone().join(probe.run.as_str()),
            &records,
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "keeps the trace and read evidence with the fault cases"
)]
/// Read-back requires the acknowledged revision even if both handles agree on equal bytes.
#[tokio::test(start_paused = true)]
async fn numbered_read_back_requires_acknowledged_bytes_and_revision() {
    use StoreFault::{CorruptAnswer, MissingAnswer, PartialAnswer, StaleAnswer};

    for (effect, both) in [
        (MissingAnswer, true),
        (PartialAnswer { len: 8 }, true),
        (CorruptAnswer { offset: 0 }, true),
        (CorruptAnswer { offset: 0 }, false),
        (StaleAnswer { versions_back: 1 }, true),
        (StaleAnswer { versions_back: 2 }, true),
    ] {
        let sim = Sim::new();
        let plan = faults_on(&[(StoreOp::GetNamed, 0, effect)]);
        let probe = Probe::new(
            &sim,
            SEED,
            [if both { plan.clone() } else { Faults::none() }, plan],
        );
        let mut pending = BTreeSet::new();
        let records = probe.records(0, false, 2);
        let (key, body) = &records[0];
        let mut expected = storage_requests(&records);
        let accepted = effect == StaleAnswer { versions_back: 2 };
        if !accepted {
            expected.truncate(3);
        }
        let result = {
            let mut check = pin!(probe.check(false, false, LIMITS, &mut pending));
            if matches!(effect, StaleAnswer { .. }) {
                // The probe has the original create reply. Put two equal-body revisions
                // behind its pending GETs so both stale replies agree with each other.
                poll_until(check.as_mut(), &sim, |trace| trace.entries().len() == 1).await;
                let writer = sim.node(0, Faults::none());
                let (_, original) = pends_once(sim.oracle().get_named(key.as_ref()))
                    .unwrap()
                    .unwrap();
                let middle = pends_once(writer.replace_named(
                    key.as_ref(),
                    original,
                    body.as_bytes().to_vec(),
                ))
                .unwrap();
                pends_once(writer.replace_named(key.as_ref(), middle, body.as_bytes().to_vec()))
                    .unwrap();
                let name = Address::of(key.as_ref().as_bytes());
                let addr = Address::of(body.as_bytes());
                expected.splice(
                    1..1,
                    [
                        (Sim::ORACLE_NODE, Op::GetNamed { name }),
                        (
                            0,
                            Op::ReplaceNamed {
                                name,
                                addr,
                                revision: original.number(),
                            },
                        ),
                        (
                            0,
                            Op::ReplaceNamed {
                                name,
                                addr,
                                revision: middle.number(),
                            },
                        ),
                    ],
                );
            }
            check.await
        };
        let trace = sim.trace();
        if accepted {
            assert_eq!(result.unwrap().retained(), &pending);
        } else {
            assert!(
                matches!(result, Err(ConditionError::Failed { condition: "numbered create read-back differs", ref path })
                if path == key),
                "{effect:?}, {both}: {result:?}\n{trace}"
            );
        }
        let records = if accepted {
            &records[..]
        } else {
            &records[..1]
        };
        assert_eq!(
            pending,
            records.iter().map(|(key, _)| key.clone()).collect()
        );
        assert_requests(&trace, &expected);
        let damage = match effect {
            MissingAnswer => AnswerDamage::Missing,
            PartialAnswer { len } => AnswerDamage::Partial { len },
            CorruptAnswer { .. } => {
                let mut corrupted = body.as_bytes().to_vec();
                corrupted[0] ^= 0xff;
                AnswerDamage::Corrupt {
                    addr: Address::of(&corrupted),
                }
            }
            StaleAnswer { versions_back } => AnswerDamage::Stale { versions_back },
            _ => unreachable!(),
        };
        let seed_reads = if matches!(effect, StaleAnswer { .. }) {
            4
        } else {
            1
        };
        assert_eq!(
            trace.entries()[seed_reads + 1].outcome,
            Outcome::Damaged(damage)
        );
        let first = if both {
            Outcome::Damaged(damage)
        } else {
            Outcome::Ok
        };
        assert_eq!(trace.entries()[seed_reads].outcome, first);
        probe.assert_faults_fired();
        assert_stored(
            &sim,
            &probe.parents[0].clone().join(probe.run.as_str()),
            records,
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "keeps the delivered page expectations with their fault cases"
)]
#[tokio::test(start_paused = true)]
async fn numbered_listing_refuses_damaged_pages() {
    use StoreFault::{MissingAnswer, PartialAnswer, RepeatPage, StaleAnswer};

    for (effect, occurrence, reason, delivered_names, has_cursor, damage) in [
        (
            PartialAnswer { len: 1 },
            2,
            "numbered listing stopped before all retained keys",
            &[3][..],
            false,
            AnswerDamage::Partial { len: 1 },
        ),
        (
            MissingAnswer,
            2,
            "numbered listing differs from retained keys",
            &[2],
            true,
            AnswerDamage::Missing,
        ),
        (
            RepeatPage,
            3,
            "keys out of lexical order",
            &[3, 2],
            true,
            AnswerDamage::RepeatedPage,
        ),
        (
            StaleAnswer { versions_back: 1 },
            0,
            "numbered newest listing differs",
            &[],
            false,
            AnswerDamage::Stale { versions_back: 1 },
        ),
        (
            PartialAnswer { len: 0 },
            3,
            "numbered listing stopped before all retained keys",
            &[],
            false,
            AnswerDamage::Partial { len: 0 },
        ),
    ] {
        let sim = Sim::new();
        let probe = Probe::new(
            &sim,
            SEED,
            [
                Faults::none(),
                faults_on(&[(StoreOp::ListPrefixPage, occurrence, effect)]),
            ],
        );
        let prefix = probe.parents[0].clone().join(probe.run.as_str());
        let limits = ProbeLimits {
            rounds: 3,
            page_size: 2,
            ..LIMITS
        };
        let records = probe.records(0, true, 4);
        let mut expected = Vec::new();
        if matches!(effect, StaleAnswer { .. }) {
            let prefix = format!("{prefix}/");
            let earlier = pends_once(
                sim.node(1, Faults::none())
                    .list_prefix_page(&prefix, 1, None),
            )
            .unwrap();
            assert!(earlier.objects.is_empty() && earlier.next_cursor.is_none());
            expected.push((
                1,
                Op::ListPrefixPage {
                    prefix,
                    max_keys: 1,
                    after: None,
                },
            ));
        }
        expected.extend(storage_requests(&records));
        let list = listing_requests(&records, &prefix, limits.page_size);
        let count = [1, 2, 5, 6][occurrence as usize];
        expected.extend_from_slice(&list[..count]);
        let mut pending = BTreeSet::new();
        let result = probe.check(true, false, limits, &mut pending).await;
        let trace = sim.trace();
        assert!(
            matches!(result, Err(ConditionError::Failed { condition, ref path })
            if condition == reason && path == &prefix),
            "seed {SEED}, {effect:?}: {result:?}\n{}",
            trace.render()
        );
        assert_requests(&trace, &expected);
        let Outcome::NamedPage {
            page,
            damage: delivered,
        } = &trace.entries().last().unwrap().outcome
        else {
            panic!("last reply must be a page\n{}", trace.render());
        };
        assert_eq!(*delivered, Some(damage));
        assert_eq!(page.next_cursor.is_some(), has_cursor);
        assert_eq!(
            page.objects
                .iter()
                .map(|object| object.name.as_str())
                .collect::<Vec<_>>(),
            delivered_names
                .iter()
                .map(|i| records[*i].0.as_ref())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            pending,
            records.iter().map(|(key, _)| key.clone()).collect()
        );
        probe.assert_faults_fired();
        assert_stored(&sim, &prefix, &records);
    }
}

#[tokio::test(start_paused = true)]
async fn numbered_listing_checks_exact_tip_and_predecessor_reads() {
    for (occurrence, effect, reason) in [
        (
            2,
            StoreFault::MissingAnswer,
            "numbered newest record is missing",
        ),
        (
            3,
            StoreFault::MissingAnswer,
            "numbered predecessor is missing",
        ),
        (
            2,
            StoreFault::CorruptAnswer { offset: 0 },
            "numbered newest bytes differ",
        ),
        (
            3,
            StoreFault::CorruptAnswer { offset: 0 },
            "numbered predecessor bytes differ",
        ),
    ] {
        let sim = Sim::new();
        let probe = Probe::new(
            &sim,
            SEED,
            [
                Faults::none(),
                faults_on(&[(StoreOp::GetNamed, occurrence, effect)]),
            ],
        );
        let prefix = probe.parents[0].clone().join(probe.run.as_str());
        let records = probe.records(0, true, 2);
        let mut expected = storage_requests(&records);
        let reads = if occurrence == 2 && effect == StoreFault::MissingAnswer {
            1
        } else {
            2
        };
        expected.extend_from_slice(&listing_requests(&records, &prefix, 1)[..2 + reads]);
        let mut pending = BTreeSet::new();
        let result = probe.check(true, false, LIMITS, &mut pending).await;
        let trace = sim.trace();
        assert!(
            matches!(result, Err(ConditionError::Failed { condition, ref path })
                if condition == reason && path == &records[3 - occurrence as usize].0
            ),
            "seed {SEED}, {effect:?}: {result:?}\n{}",
            trace.render()
        );
        assert_requests(&trace, &expected);
        assert!(matches!(
            trace.entries()[9 + occurrence as usize - 2].outcome,
            Outcome::Damaged(_)
        ));
        assert_eq!(
            pending,
            records.iter().map(|(key, _)| key.clone()).collect()
        );
        probe.assert_faults_fired();
        assert_stored(&sim, &prefix, &records);
    }
}

#[tokio::test(start_paused = true)]
async fn numbered_newest_page_needs_a_continuation_even_with_the_right_name() {
    let sim = Sim::new();
    let probe = Probe::new(
        &sim,
        SEED,
        [
            Faults::none(),
            faults_on(&[(
                StoreOp::ListPrefixPage,
                0,
                StoreFault::StaleAnswer { versions_back: 1 },
            )]),
        ],
    );
    let prefix = probe.parents[0].clone().join(probe.run.as_str());
    let wire_prefix = format!("{prefix}/");
    let records = probe.records(0, true, 2);
    let (tip, tip_body) = &records[1];

    // Restore the empty store after observing the future tip by itself.
    // Page history survives the rollback and can answer the real lookup.
    let empty = sim.snapshot_store();
    let fixture = sim.node(0, Faults::none());
    create_named_ok(&fixture, tip.as_ref(), tip_body.as_bytes());
    let old = pends_once(fixture.list_prefix_page(&wire_prefix, 1, None)).unwrap();
    assert_eq!(old.objects[0].name, tip.as_ref());
    assert!(old.next_cursor.is_none());
    assert!(sim.rollback_store(empty, RollbackDomain::Control));

    let mut pending = BTreeSet::new();
    let result = probe.check(true, false, LIMITS, &mut pending).await;
    let trace = sim.trace();
    assert!(
        matches!(result, Err(ConditionError::Failed {
        condition: "numbered newest listing has no continuation", ref path,
    }) if path == &prefix),
        "seed {SEED}: {result:?}\n{}",
        trace.render()
    );
    let mut expected = vec![
        (
            0,
            Op::CreateNamed {
                name: Address::of(tip.as_ref().as_bytes()),
                addr: Address::of(tip_body.as_bytes()),
            },
        ),
        (
            0,
            Op::ListPrefixPage {
                prefix: wire_prefix,
                max_keys: 1,
                after: None,
            },
        ),
    ];
    expected.extend(storage_requests(&records));
    expected.push(listing_requests(&records, &prefix, 1).remove(0));
    assert_requests(&trace, &expected);
    assert!(
        matches!(&trace.entries().last().unwrap().outcome,
        Outcome::NamedPage { page, damage: Some(AnswerDamage::Stale { versions_back: 1 }) }
        if **page == old),
        "{}",
        trace.render()
    );
    assert_eq!(
        pending,
        records.iter().map(|(key, _)| key.clone()).collect()
    );
    probe.assert_faults_fired();
    assert_stored(&sim, &prefix, &records);
}

/// A process death retains the attempted keys and leaves a fresh probe able to run.
#[tokio::test(start_paused = true)]
async fn numbered_process_death_retains_keys_for_a_fresh_run() {
    for listing in [false, true] {
        let (op, occurrence, node) = if listing {
            (StoreOp::ListPrefixPage, 0, 1)
        } else {
            (StoreOp::CreateNamed, 1, 0)
        };
        let sim = Sim::new();
        let mut faults = [Faults::none(), Faults::none()];
        faults[node] = faults_on(&[(op, occurrence, StoreFault::ProcessDeath)]);
        let probe = Probe::new(&sim, SEED, faults);
        let records = probe.records(0, listing, 2);
        let prefix = probe.parents[0].clone().join(probe.run.as_str());
        let mut pending = BTreeSet::new();
        let result = probe.check(listing, false, LIMITS, &mut pending).await;
        let trace = sim.trace();
        let mut expected = storage_requests(&records);
        let (operation, path) = if listing {
            expected.push(listing_requests(&records, &prefix, 1).remove(0));
            ("list", &prefix)
        } else {
            expected.truncate(5);
            ("confirm create outcome", &records[1].0)
        };
        assert!(
            matches!(result, Err(ConditionError::Store { operation: actual, path: ref key, .. })
            if actual == operation && key == path),
            "{result:?}\n{}",
            trace.render()
        );
        assert!(probe.clients[0][node].store.crashed());
        let death = trace
            .entries()
            .iter()
            .position(|entry| entry.op == Op::ProcessDeath)
            .unwrap();
        assert_eq!(trace.entries()[death].node as usize, node);
        assert_eq!(trace.entries()[death + 1].effect, Some(StoreEffect::None));
        assert_eq!(
            trace.entries()[death + 1].outcome,
            Outcome::Failed(TraceError::Injected)
        );
        assert_requests(&trace, &expected);
        assert_eq!(
            pending,
            records.iter().map(|(key, _)| key.clone()).collect()
        );
        probe.assert_faults_fired();
        let mut stored = records;
        if !listing {
            // The other node wins the racing create after the first node dies.
            assert_eq!(stored[1].1.pop(), Some('a'));
            stored[1].1.push('b');
        }
        assert_stored(&sim, &prefix, &stored);
        let fresh = Probe::new(&sim, SEED + 1, [Faults::none(), Faults::none()]);
        assert_clean_run(&sim, &fresh, listing, true, LIMITS).await;
        assert_stored(&sim, &prefix, &stored);
    }
}

#[tokio::test(start_paused = true)]
async fn numbered_caller_can_keep_pending_after_process_death_and_cancellation() {
    for listing in [false, true] {
        let sim = Sim::new();
        let delay = StoreFault::DelayAnswer { polls: 3 };
        let (node, faults) = if listing {
            (
                1,
                [
                    Faults::none(),
                    faults_on(&[(StoreOp::ListPrefixPage, 0, delay)]),
                ],
            )
        } else {
            (
                0,
                [
                    faults_on(&[(StoreOp::CreateNamed, 0, delay)]),
                    Faults::none(),
                ],
            )
        };
        let probe = Probe::new(&sim, SEED, faults);
        let records = probe.records(0, listing, if listing { 2 } else { 1 });
        let prefix = probe.parents[0].clone().join(probe.run.as_str());
        let mut pending = BTreeSet::new();
        {
            let mut check = pin!(probe.check(listing, false, LIMITS, &mut pending));
            poll_until(check.as_mut(), &sim, |trace| {
                trace
                    .entries()
                    .last()
                    .is_some_and(|entry| entry.outcome == Outcome::NoAnswer)
            })
            .await;
            sim.kill_process(node);
        }
        let trace = sim.trace();
        let mut expected = storage_requests(&records);
        if listing {
            expected.push(listing_requests(&records, &prefix, 1).remove(0));
        } else {
            expected.truncate(1);
        }
        assert_requests(&trace, &expected);
        assert!(
            matches!(trace.entries(), [.., request, death]
                if request.outcome == Outcome::NoAnswer && request.effect == Some(
                    if listing { StoreEffect::Read } else { StoreEffect::Created }
                ) && death.op == Op::ProcessDeath && death.node == node
            ),
            "{}",
            trace.render()
        );
        assert_eq!(
            pending,
            records.iter().map(|(key, _)| key.clone()).collect()
        );
        probe.assert_faults_fired();
        assert_stored(&sim, &prefix, &records);
        let fresh = Probe::new(&sim, SEED + 1, [Faults::none(), Faults::none()]);
        assert_clean_run(&sim, &fresh, listing, false, LIMITS).await;
        assert_stored(&sim, &prefix, &records);
    }
}

/// The seed fixes the fault delay while the production pair keeps its polling order.
#[tokio::test(start_paused = true)]
async fn numbered_same_seed_replays_faults() {
    let mut traces = Vec::new();
    for _ in 0..2 {
        let sim = Sim::new();
        let polls = 1 + Rng::seeded(SEED, 54).below(8);
        let probe = Probe::new(
            &sim,
            SEED,
            [
                faults_on(&[(StoreOp::CreateNamed, 1, StoreFault::DelayAnswer { polls })]),
                Faults::none(),
            ],
        );
        let mut pending = BTreeSet::new();
        let result = probe
            .check(true, false, LIMITS, &mut pending)
            .await
            .unwrap();
        assert_eq!(result.listed_keys(), Some(&pending));
        let prefix = &result.scratch_prefixes()[0];
        let records = probe.records(0, true, 2);
        assert_eq!(
            pending,
            records.iter().map(|(key, _)| key.clone()).collect()
        );
        let trace = sim.trace();
        let mut expected = storage_requests(&records);
        expected.extend(listing_requests(&records, prefix, 1));
        assert_requests(&trace, &expected);
        probe.assert_faults_fired();
        assert_stored(&sim, prefix, &records);
        traces.push(trace);
    }
    assert_eq!(traces[0], traces[1]);
}
