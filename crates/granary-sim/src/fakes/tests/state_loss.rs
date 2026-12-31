// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for simulated state rollback, process death, and disk loss.

#![cfg(test)]

use std::collections::BTreeMap;
use std::future::Future as _;
use std::task::{Context, Poll, Waker};

use granary_core::authlog::{EPOCH_LEN, Envelope, Epoch, encode_envelope};
use granary_core::binstore::BinStore as _;
use granary_core::decisionlog::{
    DecisionLog as _, IoErrorKind, LogIoError, MarkerRead, StateDirectory,
};
use granary_core::grainsource::GrainSource as _;
use granary_core::hash::GrainId;
use granary_core::root::VolumeName;
use granary_core::rootstore::{HintRead, HintToken, RootStore as _, RootStoreError};
use granary_core::runmarker::{BootId, RunMarker, encode_marker};

use super::super::{
    Fault, Faults, NamedCreate, NamedRevision, NodeSnapshot, Sim, StoreFault, StoreOp,
    StoreSnapshot, injected,
};
use super::{NAMED, VOL, a_bin, create_named_ok, fault_list, faults_on, node_outcomes, pends_once};
use crate::decision_log::tests::{append, log_bytes};
use crate::decision_log::{LogFaults, SimDecisionLog};
use crate::scenario;
use crate::sched::{block_on, suspend_polls};
use crate::trace::{
    Address, Barrier, LocalArea, LogOp, LogPath, LogViolation, Op, Outcome, RollbackDomain,
    StoreEffect, TraceError, Volume,
};

/// Write a synced marker, volume envelope, and one committed record to `log`,
/// returning the expected `(marker_bytes, log_bytes)` computed independently.
#[track_caller]
fn populate_node_log(log: &SimDecisionLog, vol: &VolumeName, epoch_byte: u8) -> (Vec<u8>, Vec<u8>) {
    let marker = encode_marker(&RunMarker::Running(BootId::from_bytes([epoch_byte; 16])));
    let env = Envelope::new(vol.clone(), Epoch::from_bytes([epoch_byte; EPOCH_LEN]));
    let encoded_env = encode_envelope(&env);
    let first = append(&env, 1);

    let expected_log = log_bytes(&env, [1]);
    let expected_marker = marker.as_bytes().to_vec();

    block_on(async {
        log.write_marker(&marker).await.unwrap();
        log.initialise(&encoded_env).await.unwrap();
        log.append(&first).await.unwrap();
    });
    assert!(log.violations().is_empty());
    (expected_marker, expected_log)
}

/// Captured baseline and post-snapshot fixture state for store rollback tests.
struct RollbackFixture {
    sim: Sim,
    snap: StoreSnapshot,
    bin1: ([u8; 32], Vec<u8>),
    bin2: ([u8; 32], Vec<u8>),
    meta1_id: GrainId,
    meta1: Vec<u8>,
    meta2_id: GrainId,
    meta2: Vec<u8>,
    original_rev: NamedRevision,
    rev1: NamedRevision,
    rev2: NamedRevision,
    extra_rev: NamedRevision,
    node0_expected: NodeSnapshot,
}

/// Populate data (roots, hints, bins, meta), control (named + history), node 0
/// local state (memory, log, cache), and one queued request, capturing a
/// snapshot between generation 1 and generation 2.
fn build_rollback_fixture() -> RollbackFixture {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::WriteHint,
            occurrence: 2,
            effect: StoreFault::DelayRequest { release_after: 5 },
        }),
    );
    let vol = scenario::volume();
    let log0 = sim.decision_log(0, LogFaults::none());
    let (marker0, log_bytes0) = populate_node_log(&log0, &vol, 0x11);
    assert!(writer.put_memory("mem-key", b"in-ram".to_vec()));
    assert!(writer.put_cache("cache-key", b"on-disk-cache".to_vec()));

    let bin1 = a_bin();
    let meta1 = b"meta-gen-1".to_vec();
    let meta1_id = GrainId::of(&meta1);
    assert_eq!(
        pends_once(writer.put_bin(&bin1.0, bin1.1.clone())),
        Ok(true)
    );
    assert_eq!(
        pends_once(writer.put_meta(VOL, &meta1_id, meta1.clone())),
        Ok(true)
    );
    assert_eq!(
        pends_once(writer.put_root(VOL, 1, b"root-1".to_vec())),
        Ok(())
    );
    assert_eq!(pends_once(writer.write_hint(VOL, 1)), Ok(()));
    let original_rev = create_named_ok(&writer, NAMED, b"ctrl-original");
    let rev1 = pends_once(writer.replace_named(NAMED, original_rev, b"ctrl-v1".to_vec())).unwrap();

    let snap = sim.snapshot_store();

    // Generation 2 mutations in both data and control domains, plus one queued request.
    let bin2_bytes: Vec<u8> = (100..200u8).collect();
    let bin2 = (*GrainId::of(&bin2_bytes).digest(), bin2_bytes);
    let meta2 = b"meta-gen-2".to_vec();
    let meta2_id = GrainId::of(&meta2);
    assert_eq!(
        pends_once(writer.put_bin(&bin2.0, bin2.1.clone())),
        Ok(true)
    );
    assert_eq!(
        pends_once(writer.put_meta(VOL, &meta2_id, meta2.clone())),
        Ok(true)
    );
    assert_eq!(
        pends_once(writer.put_root(VOL, 2, b"root-2".to_vec())),
        Ok(())
    );
    assert_eq!(pends_once(writer.write_hint(VOL, 2)), Ok(()));
    // The third hint write stays queued.
    assert_eq!(pends_once(writer.write_hint(VOL, 3)), Err(injected()));
    let rev2 = pends_once(writer.replace_named(NAMED, rev1, b"ctrl-v2".to_vec())).unwrap();
    let extra_rev = create_named_ok(&writer, "control/extra", b"extra-v2");
    assert!(writer.unfired_faults().is_empty());

    let node0_expected = NodeSnapshot {
        memory: BTreeMap::from([("mem-key".to_owned(), b"in-ram".to_vec())]),
        log_state_dir: true,
        log_files: BTreeMap::from([
            (LogPath::Marker, marker0),
            (LogPath::Log(Volume::from_checked(&vol)), log_bytes0),
        ]),
        cache: BTreeMap::from([("cache-key".to_owned(), b"on-disk-cache".to_vec())]),
    };

    RollbackFixture {
        sim,
        snap,
        bin1,
        bin2,
        meta1_id,
        meta1,
        meta2_id,
        meta2,
        original_rev,
        rev1,
        rev2,
        extra_rev,
        node0_expected,
    }
}

/// Assert the data domain matches either generation 1 (rolled back) or generation 2 (intact).
#[track_caller]
fn assert_data_domain(f: &RollbackFixture, rolled_back: bool) {
    let oracle = f.sim.oracle();
    assert_eq!(
        pends_once(oracle.get_root(VOL, 1)),
        Ok(Some(b"root-1".to_vec()))
    );
    assert_eq!(
        pends_once(oracle.get_meta(VOL, &f.meta1_id)),
        Ok(f.meta1.clone())
    );
    assert_eq!(
        pends_once(oracle.get_bin_range(&f.bin1.0, 0, 4)),
        Ok(vec![0, 1, 2, 3])
    );
    assert_eq!(
        pends_once(oracle.read_hint(VOL, None)),
        Ok(HintRead::Current {
            seq: if rolled_back { 1 } else { 2 },
            token: HintToken(if rolled_back { "1" } else { "2" }.to_owned()),
        })
    );
    if rolled_back {
        assert_eq!(pends_once(oracle.get_root(VOL, 2)), Ok(None));
        assert_eq!(
            pends_once(oracle.get_meta(VOL, &f.meta2_id)),
            Err(RootStoreError::NotFound)
        );
        assert_eq!(
            pends_once(oracle.get_bin_range(&f.bin2.0, 0, 4)),
            Err(RootStoreError::NotFound)
        );
        assert_eq!(pends_once(oracle.max_seq(VOL)), Ok(Some(1)));
    } else {
        assert_eq!(
            pends_once(oracle.get_root(VOL, 2)),
            Ok(Some(b"root-2".to_vec()))
        );
        assert_eq!(
            pends_once(oracle.get_meta(VOL, &f.meta2_id)),
            Ok(f.meta2.clone())
        );
        assert_eq!(
            pends_once(oracle.get_bin_range(&f.bin2.0, 0, 4)),
            Ok(vec![100, 101, 102, 103])
        );
        assert_eq!(pends_once(oracle.max_seq(VOL)), Ok(Some(2)));
    }
}

/// Assert the control domain matches either generation 1 (rolled back, including
/// `named_history`) or generation 2 (intact).
#[track_caller]
fn assert_control_domain(f: &RollbackFixture, rolled_back: bool) {
    let oracle = f.sim.oracle();
    if rolled_back {
        assert_eq!(
            pends_once(oracle.get_named(NAMED)),
            Ok(Some((b"ctrl-v1".to_vec(), f.rev1)))
        );
        assert_eq!(pends_once(oracle.get_named("control/extra")), Ok(None));
    } else {
        assert_eq!(
            pends_once(oracle.get_named(NAMED)),
            Ok(Some((b"ctrl-v2".to_vec(), f.rev2)))
        );
        assert_eq!(
            pends_once(oracle.get_named("control/extra")),
            Ok(Some((b"extra-v2".to_vec(), f.extra_rev)))
        );
    }
    let reader = f.sim.node(
        9,
        Faults::just(Fault::On {
            op: StoreOp::GetNamed,
            occurrence: 0,
            effect: StoreFault::StaleAnswer { versions_back: 1 },
        }),
    );
    let previous = if rolled_back {
        (b"ctrl-original".to_vec(), f.original_rev)
    } else {
        (b"ctrl-v1".to_vec(), f.rev1)
    };
    assert_eq!(pends_once(reader.get_named(NAMED)), Ok(Some(previous)));
    assert!(reader.unfired_faults().is_empty());
}

/// Assert that `revision` is none of the four that the fixture gave out.
#[track_caller]
fn assert_fresh_revision(f: &RollbackFixture, revision: NamedRevision) {
    assert!(![f.original_rev, f.rev1, f.rev2, f.extra_rev].contains(&revision));
}

/// Saving or losing state leaves a queued request's release point unchanged.
/// Its write lasts without a second answer to the caller.
#[test]
fn state_loss_does_not_move_the_release_of_a_queued_request() {
    let release = |lose: fn(&RollbackFixture)| {
        let f = build_rollback_fixture();
        lose(&f);
        let oracle = f.sim.oracle();
        let reader = f.sim.node(3, Faults::none());
        let operations = (1..=10).find(|_| {
            pends_once(reader.max_seq(VOL)).unwrap();
            oracle.queued_request_count() == 0
        });
        assert!(matches!(
            pends_once(oracle.read_hint(VOL, None)),
            Ok(HintRead::Current { seq: 3, .. })
        ));
        let trace = f.sim.trace();
        let released: Vec<_> = trace
            .entries()
            .iter()
            .filter(|entry| entry.release_of.is_some())
            .collect();
        let [entry] = released[..] else {
            panic!("one release, got {released:?}");
        };
        assert_eq!((entry.node, &entry.outcome), (0, &Outcome::NoAnswer));
        assert_eq!(entry.effect, Some(StoreEffect::Rewritten));
        assert!(matches!(entry.op, Op::WriteHint { seq: 3, .. }));
        // The release names the call that left the request waiting.
        let call = &trace.entries()[entry.release_of.unwrap()];
        assert_eq!((call.node, &call.op, call.release_of), (0, &entry.op, None));
        assert_eq!(call.outcome, Outcome::Failed(TraceError::Deferred));
        assert!(
            !trace
                .entries()
                .iter()
                .any(|entry| matches!(entry.op, Op::DeliverAnswer { .. }))
        );
        operations
    };
    let undisturbed = release(|_| ());
    assert!(undisturbed.is_some_and(|operations| operations > 1));
    let changes: [fn(&RollbackFixture); 6] = [
        |f| {
            let _ = f.sim.snapshot_store();
        },
        |f| assert!(f.sim.rollback_store(f.snap, RollbackDomain::Data)),
        |f| assert!(f.sim.rollback_store(f.snap, RollbackDomain::Control)),
        |f| assert!(f.sim.rollback_store(f.snap, RollbackDomain::Both)),
        |f| f.sim.kill_process(0),
        |f| f.sim.lose_disk(0),
    ];
    assert_eq!(changes.map(release), [undisturbed; 6]);
}

/// Rolling back only the data domain turns back roots, hints, bins, and meta
/// while preserving control objects, node local state, and queued requests.
#[test]
fn rollback_data_only_preserves_control_and_local_state() {
    let f = build_rollback_fixture();
    assert!(f.sim.rollback_store(f.snap, RollbackDomain::Data));
    let oracle = f.sim.oracle();
    assert_eq!(oracle.node_snapshot(0), f.node0_expected);
    assert_eq!(oracle.queued_request_count(), 1);
    assert_data_domain(&f, true);
    assert_control_domain(&f, false);

    assert!(f.sim.trace().entries().iter().any(|e| {
        e.node == Sim::ADMIN_NODE
            && e.op
                == Op::RollbackStore {
                    domain: RollbackDomain::Data,
                    snapshot: 1,
                }
            && e.outcome == Outcome::Ok
    }));
}

/// Rolling back only the control domain turns back named objects and their
/// history while preserving data objects, node local state, and queued requests.
#[test]
fn rollback_control_only_preserves_data_and_local_state() {
    let f = build_rollback_fixture();
    assert!(f.sim.rollback_store(f.snap, RollbackDomain::Control));

    let oracle = f.sim.oracle();
    assert_eq!(oracle.node_snapshot(0), f.node0_expected);
    assert_eq!(oracle.queued_request_count(), 1);
    assert_data_domain(&f, false);
    assert_control_domain(&f, true);

    // Post-rollback writes receive fresh revisions rather than reusing rev2.
    let writer = f.sim.node(3, Faults::none());
    let rev3 = pends_once(writer.replace_named(NAMED, f.rev1, b"ctrl-v3".to_vec())).unwrap();
    assert_fresh_revision(&f, rev3);
}

/// Rolling back both domains turns back data and control together while
/// preserving node local state and queued remote requests.
#[test]
fn rollback_both_turns_back_data_and_control_and_preserves_local_and_queued() {
    let f = build_rollback_fixture();
    assert!(f.sim.rollback_store(f.snap, RollbackDomain::Both));

    let oracle = f.sim.oracle();
    assert_eq!(oracle.node_snapshot(0), f.node0_expected);
    assert_eq!(oracle.queued_request_count(), 1);
    assert_data_domain(&f, true);
    assert_control_domain(&f, true);
}

/// The domain and outcome of every store rollback in the trace.
fn rollback_entries(sim: &Sim) -> Vec<(RollbackDomain, Outcome)> {
    sim.trace()
        .entries()
        .iter()
        .filter_map(|entry| match entry.op {
            Op::RollbackStore { domain, .. } => Some((domain, entry.outcome.clone())),
            _ => None,
        })
        .collect()
}

/// An unknown snapshot mutates nothing on direct call and stays in `unfired_faults`
/// when scheduled as a store fault.
#[test]
fn rollback_with_unknown_snapshot_mutates_nothing_and_stays_unfired() {
    let other = Sim::new();
    let foreign = other.snapshot_store();

    let f = build_rollback_fixture();
    assert!(!f.sim.rollback_store(foreign, RollbackDomain::Both));
    let direct = [(RollbackDomain::Both, Outcome::Absent)];
    assert_eq!(rollback_entries(&f.sim), direct);

    let fault = Fault::On {
        op: StoreOp::GetNamed,
        occurrence: 0,
        effect: StoreFault::Rollback {
            snapshot: foreign,
            domain: RollbackDomain::Both,
        },
    };
    let reader = f.sim.node(4, Faults::just(fault));
    assert_eq!(
        pends_once(reader.get_named(NAMED)),
        Ok(Some((b"ctrl-v2".to_vec(), f.rev2)))
    );
    assert_eq!(reader.unfired_faults(), vec![fault]);
    assert_eq!(rollback_entries(&f.sim), direct);
    assert_data_domain(&f, false);
    assert_control_domain(&f, false);
}

/// A process that dies at a write has not written, and a probe planned for the
/// failed write never comes: the handle is dead.
#[test]
fn a_death_scheduled_on_a_write_leaves_nothing_at_the_store() {
    let sim = Sim::new();
    let faults = faults_on(&[(StoreOp::PutRoot, 0, StoreFault::ProcessDeath)]);
    let writer = sim.node(0, faults.with(Fault::FailProbe));
    assert_eq!(
        pends_once(writer.put_root(VOL, 1, b"root".to_vec())),
        Err(injected())
    );
    assert_eq!(pends_once(writer.get_root(VOL, 1)), Err(injected()));
    assert_eq!(writer.unfired_faults(), [Fault::FailProbe]);
    assert_eq!(pends_once(sim.oracle().max_seq(VOL)), Ok(None));
}

/// Both local areas start empty, replace bytes on rewrite, and keep each node's bytes separate.
#[test]
fn a_local_write_replaces_the_bytes_of_its_key() {
    let sim = Sim::new();
    let node0 = sim.node(0, Faults::none());
    let node1 = sim.node(1, Faults::none());
    let handles = [(&node0, 2), (&node1, 3)];
    for (store, _) in handles {
        assert_eq!(store.get_memory("key"), None);
        assert_eq!(store.get_cache("key"), None);
    }
    for (store, byte) in handles {
        assert!(store.put_memory("key", vec![1]));
        assert!(store.put_cache("key", vec![1]));
        assert!(store.put_memory("key", vec![byte, 0]));
        assert!(store.put_cache("key", vec![byte, 1]));
        assert!(store.put_memory("other", vec![byte, 2]));
        assert!(store.put_cache("other", vec![byte, 3]));
    }
    for (store, byte) in handles {
        let memory = Some(vec![byte, 0]);
        let cache = Some(vec![byte, 1]);
        assert_eq!(store.get_memory("key"), memory);
        assert_eq!(store.get_cache("key"), cache);
        assert_eq!(store.get_memory("other"), Some(vec![byte, 2]));
        assert_eq!(store.get_cache("other"), Some(vec![byte, 3]));
        assert_eq!(store.get_memory("none"), None);
        assert_eq!(store.get_cache("none"), None);
        let held = sim.oracle().node_snapshot(store.node());
        assert_eq!(held.memory.get("key"), memory.as_ref());
        assert_eq!(held.cache.get("key"), cache.as_ref());
    }
}

#[test]
fn hint_tokens_are_fresh_after_data_rollback() {
    for had_hint in [false, true] {
        let sim = Sim::new();
        let writer = sim.node(0, Faults::none());
        if had_hint {
            pends_once(writer.write_hint(VOL, 1)).unwrap();
        }
        let snapshot = sim.snapshot_store();
        pends_once(writer.write_hint(VOL, 2)).unwrap();
        let HintRead::Current { token, .. } = pends_once(writer.read_hint(VOL, None)).unwrap()
        else {
            panic!("expected current hint");
        };
        assert!(sim.rollback_store(snapshot, RollbackDomain::Data));
        pends_once(writer.write_hint(VOL, 3)).unwrap();
        assert!(matches!(
            pends_once(writer.read_hint(VOL, Some(&token))),
            Ok(HintRead::Current { seq: 3, .. })
        ));
        // The version goes on, but the effect says if the hint was there.
        let trace = sim.trace();
        let written = trace
            .entries()
            .iter()
            .rfind(|e| matches!(e.op, Op::WriteHint { seq: 3, .. }))
            .unwrap();
        let expected = if had_hint {
            StoreEffect::Rewritten
        } else {
            StoreEffect::Created
        };
        assert_eq!(written.effect, Some(expected), "had_hint {had_hint}");
    }
}

#[test]
fn trace_distinguishes_snapshots_on_either_side_of_a_write() {
    let run = |save_first| {
        let sim = Sim::new();
        let writer = sim.node(0, Faults::none());
        let before = if save_first {
            Some(sim.snapshot_store())
        } else {
            None
        };
        pends_once(writer.write_hint(VOL, 1)).unwrap();
        let snapshot = before.unwrap_or_else(|| sim.snapshot_store());
        assert!(sim.rollback_store(snapshot, RollbackDomain::Data));
        sim.trace().render()
    };
    let before = run(true);
    assert_ne!(before, run(false));
    assert_eq!(before, run(true));
    let snapshot = format!("n{} snapshot-store snapshot=1 -> ok", Sim::ADMIN_NODE);
    assert!(before.lines().any(|line| line == snapshot), "{before}");
}

/// Two saved states of one world stay usable, the earlier one too.
#[test]
fn each_snapshot_of_a_world_restores_its_own_state() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let [first, second] = [1, 2].map(|seq| {
        pends_once(writer.write_hint(VOL, seq)).unwrap();
        sim.snapshot_store()
    });
    pends_once(writer.write_hint(VOL, 3)).unwrap();
    for (snapshot, expected) in [(first, 1), (second, 2)] {
        assert!(sim.rollback_store(snapshot, RollbackDomain::Data));
        assert!(matches!(
            pends_once(sim.oracle().read_hint(VOL, None)),
            Ok(HintRead::Current { seq, .. }) if seq == expected
        ));
    }
    let trace = sim.trace().render();
    for number in [1, 2] {
        assert!(trace.contains(&format!("snapshot-store snapshot={number} -> ok")));
        assert!(trace.contains(&format!(
            "rollback-store domain=data snapshot={number} -> ok"
        )));
    }
}

/// Neither the death of the process nor a scheduled crash of the handle lets a
/// delayed answer through.
#[test]
fn death_during_answer_delay_preserves_effect_without_delivery() {
    // The third poll is the last one before the answer.
    for (polls, by_schedule) in [(2, false), (3, false), (2, true), (3, true)] {
        let sim = Sim::new();
        let delay = faults_on(&[(StoreOp::WriteHint, 0, StoreFault::DelayAnswer { polls: 2 })]);
        let store = sim.node(0, delay.with(Fault::CrashAt(1)));
        let mut call = Box::pin(store.write_hint(VOL, 1));
        suspend_polls(&mut call, polls);
        assert!(matches!(
            pends_once(sim.oracle().read_hint(VOL, None)),
            Ok(HintRead::Current { seq: 1, .. })
        ));
        if by_schedule {
            assert_eq!(pends_once(store.max_seq(VOL)), Err(injected()));
        } else {
            sim.kill_process(0);
        }
        // The next poll ends the call, also with a part of the delay left.
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Err(injected())));
        assert_eq!(
            node_outcomes(&sim, 0).first(),
            Some(&(Some(StoreEffect::Created), Outcome::NoAnswer))
        );
        assert!(
            !sim.trace()
                .entries()
                .iter()
                .any(|entry| matches!(entry.op, Op::DeliverAnswer { .. }))
        );
    }
}

/// A call on a handle whose process died, or that a scheduled crash ended, is
/// refused at admission and does not count for the requests that wait.
#[test]
fn death_before_admission_is_refused_and_does_not_advance_the_queue() {
    for (in_flight, by_schedule) in [(false, false), (true, false), (false, true), (true, true)] {
        // The operation that a scheduled crash hits still counts once.
        let release_after = 1 + u32::from(by_schedule);
        let sim = Sim::new();
        let deferred = sim.node(
            1,
            faults_on(&[(
                StoreOp::WriteHint,
                0,
                StoreFault::DelayRequest { release_after },
            )]),
        );
        assert_eq!(pends_once(deferred.write_hint(VOL, 1)), Err(injected()));
        let fault = Fault::On {
            op: StoreOp::PutRoot,
            occurrence: 0,
            effect: StoreFault::DelayRequest { release_after: 1 },
        };
        let mut faults = Faults::just(fault);
        if by_schedule {
            faults = faults.with(Fault::CrashAt(u32::from(in_flight)));
        }
        let caller = sim.node(0, faults);
        let mut call = Box::pin(caller.put_root(VOL, 1, vec![1]));
        if in_flight {
            suspend_polls(&mut call, 1);
        }
        if by_schedule {
            assert_eq!(pends_once(caller.max_seq(VOL)), Err(injected()));
        } else {
            sim.kill_process(0);
        }
        assert_eq!(block_on(call), Err(injected()), "in flight: {in_flight}");
        assert_eq!(sim.oracle().queued_request_count(), 1);
        assert_eq!(caller.unfired_faults(), [fault]);
        let refused = (
            Some(StoreEffect::None),
            Outcome::Failed(TraceError::Injected),
        );
        assert_eq!(
            node_outcomes(&sim, 0),
            vec![refused; 1 + usize::from(by_schedule)]
        );
        assert_eq!(
            pends_once(sim.oracle().read_hint(VOL, None)),
            Ok(HintRead::Missing)
        );
        let live = sim.node(2, Faults::none());
        assert_eq!(pends_once(live.read_hint(VOL, None)), Ok(HintRead::Missing));
        assert_eq!(sim.oracle().queued_request_count(), 1);
        assert!(matches!(
            pends_once(live.read_hint(VOL, None)),
            Ok(HintRead::Current { seq: 1, .. })
        ));
        assert_eq!(sim.oracle().queued_request_count(), 0);
    }
}

/// A crashed handle cannot access the store. Earlier writes remain visible to a live handle.
#[test]
fn crash_at_refuses_that_operation_and_every_one_after_it() {
    let sim = Sim::new();
    let grain = sim.put_grain(b"a local object".to_vec());
    let (digest, bin) = a_bin();
    let store = sim.node(0, Faults::just(Fault::CrashAt(1)));

    assert_eq!(pends_once(store.put_bin(&digest, bin.clone())), Ok(true));
    assert!(!store.crashed());
    assert!(pends_once(store.put_root(VOL, 1, b"r".to_vec())).is_err());
    assert!(store.crashed(), "the crash point ends this handle");
    assert!(
        pends_once(store.write_hint(VOL, 1)).is_err(),
        "everything after the crash point is refused too"
    );
    assert!(
        store.get(&grain).is_err(),
        "a dead handle does not read its local store either"
    );

    let reader = sim.node(1, Faults::none());
    assert_eq!(pends_once(reader.get_root(VOL, 1)), Ok(None));
    assert!(
        matches!(
            pends_once(reader.read_hint(VOL, None)),
            Ok(HintRead::Missing)
        ),
        "the hint write was after the crash point"
    );
    assert_eq!(
        pends_once(reader.get_bin_range(&digest, 0, 100)),
        Ok(bin),
        "what landed BEFORE the crash point survives it"
    );
}

/// A scheduled crash refuses local reads and writes, tracing the refused writes.
#[test]
fn planned_crash_refuses_local_writes() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::just(Fault::CrashAt(0)));
    assert!(store.put_memory("lease", vec![1]));
    assert!(store.put_cache("lease", vec![3]));
    assert_eq!(pends_once(store.max_seq(VOL)), Err(injected()));
    assert_eq!(store.get_memory("lease"), None);
    assert_eq!(store.get_cache("lease"), None);
    assert!(!store.put_memory("lease", vec![2]));
    assert!(!store.put_cache("lease", vec![2]));
    let snapshot = sim.oracle().node_snapshot(0);
    assert_eq!(
        snapshot.memory,
        BTreeMap::from([("lease".to_owned(), vec![1])])
    );
    assert_eq!(
        snapshot.cache,
        BTreeMap::from([("lease".to_owned(), vec![3])])
    );
    let trace = sim.trace();
    let [
        stored_memory,
        stored_cache,
        _,
        refused_memory,
        refused_cache,
    ] = trace.entries()
    else {
        panic!("expected one store invocation and four local writes");
    };
    let refused = Outcome::Failed(TraceError::Injected);
    for (entry, area, byte, outcome) in [
        (stored_memory, LocalArea::Memory, 1, Outcome::Ok),
        (stored_cache, LocalArea::Cache, 3, Outcome::Ok),
        (refused_memory, LocalArea::Memory, 2, refused.clone()),
        (refused_cache, LocalArea::Cache, 2, refused),
    ] {
        assert_eq!(
            entry.op,
            Op::PutLocal {
                area,
                key: Address::of(b"lease"),
                addr: Address::of(&[byte]),
            }
        );
        assert_eq!(entry.outcome, outcome);
    }
}

/// The oracle traces refusals under its reserved node without writing local state.
#[test]
fn oracle_local_writes_record_refusal() {
    let sim = Sim::new();
    let oracle = sim.oracle();
    assert!(!oracle.put_memory("x", b"no".to_vec()));
    assert!(!oracle.put_cache("x", b"no".to_vec()));
    let trace = sim.trace();
    assert_eq!(trace.entries().len(), 2);
    assert!(trace.entries().iter().all(|entry| {
        entry.node == Sim::ORACLE_NODE && entry.outcome == Outcome::Failed(TraceError::Injected)
    }));
    assert_eq!(
        oracle.node_snapshot(Sim::ORACLE_NODE),
        NodeSnapshot::default()
    );
}

#[test]
fn dead_handle_cannot_read_replacement_memory() {
    let sim = Sim::new();
    let dead_store = sim.node(0, Faults::none());
    sim.kill_process(0);
    let replacement = sim.node(0, Faults::none());
    assert!(replacement.put_memory("lease", vec![1]));
    assert_eq!(replacement.get_memory("lease"), Some(vec![1]));
    assert_eq!(dead_store.get_memory("lease"), None);
}

#[test]
fn node_faults_refuse_both_reserved_nodes() {
    let sim = Sim::new();
    let refused = [Sim::kill_process as fn(&Sim, u32), Sim::lose_disk].map(|fault| {
        [Sim::ORACLE_NODE, Sim::ADMIN_NODE].map(|node| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fault(&sim, node))).is_err()
        })
    });
    assert_eq!(refused, [[true; 2]; 2]);
    assert!(sim.trace().is_empty());
}

/// Process death clears volatile in-memory state of that node and poisons its
/// dead handles, while preserving its local log, its local cache, queued remote
/// requests at the store, and other nodes.
#[test]
fn process_death_clears_memory_and_preserves_disk_and_queued_requests() {
    let sim = Sim::new();
    let vol = scenario::volume();
    let proc0 = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::CreateNamed,
            occurrence: 0,
            effect: StoreFault::DelayRequest { release_after: 1 },
        }),
    );
    let node1 = sim.node(1, Faults::none());
    let log0 = sim.decision_log(0, LogFaults::none());
    let log1 = sim.decision_log(1, LogFaults::none());

    let (marker0, log_bytes0) = populate_node_log(&log0, &vol, 0x21);
    let (marker1, log_bytes1) = populate_node_log(&log1, &vol, 0x22);
    assert!(proc0.put_memory("lease", b"node0-ram".to_vec()));
    assert!(proc0.put_cache("bin-0", b"node0-cache".to_vec()));
    assert!(node1.put_memory("lease", b"node1-ram".to_vec()));
    assert!(node1.put_cache("bin-1", b"node1-cache".to_vec()));

    // Queue a remote create from node 0 before its process dies.
    assert_eq!(
        pends_once(proc0.create_named(NAMED, b"queued-before-death".to_vec())),
        Err(injected())
    );
    assert_eq!(sim.oracle().queued_request_count(), 1);
    assert_eq!(pends_once(sim.oracle().get_named(NAMED)), Ok(None));

    sim.kill_process(0);

    // Dead handles refuse operations and cannot rewrite memory or cache.
    assert!(proc0.crashed());
    assert!(log0.crashed());
    assert!(!proc0.put_memory("after", b"no".to_vec()));
    assert!(!proc0.put_cache("after", b"no".to_vec()));
    assert_eq!(proc0.get_memory("lease"), None);
    assert_eq!(proc0.get_cache("bin-0"), None);
    assert!(block_on(log0.read(&vol)).is_err());
    assert_eq!(block_on(proc0.get_named(NAMED)), Err(injected()));
    drop(log0);

    let oracle = sim.oracle();
    let expected_node0 = NodeSnapshot {
        memory: BTreeMap::new(),
        log_state_dir: true,
        log_files: BTreeMap::from([
            (LogPath::Marker, marker0.clone()),
            (LogPath::Log(Volume::from_checked(&vol)), log_bytes0.clone()),
        ]),
        cache: BTreeMap::from([("bin-0".to_owned(), b"node0-cache".to_vec())]),
    };
    let expected_node1 = NodeSnapshot {
        memory: BTreeMap::from([("lease".to_owned(), b"node1-ram".to_vec())]),
        log_state_dir: true,
        log_files: BTreeMap::from([
            (LogPath::Marker, marker1),
            (LogPath::Log(Volume::from_checked(&vol)), log_bytes1),
        ]),
        cache: BTreeMap::from([("bin-1".to_owned(), b"node1-cache".to_vec())]),
    };
    assert_eq!(oracle.node_snapshot(0), expected_node0);
    assert_eq!(oracle.node_snapshot(1), expected_node1);
    assert_eq!(oracle.queued_request_count(), 1);

    // A restarted process on node 0 reads its surviving disk and triggers release of the queued write.
    let restarted0 = sim.node(0, Faults::none());
    let restarted_log0 = sim.decision_log(0, LogFaults::none());
    assert!(!restarted0.crashed());
    assert!(!restarted_log0.crashed());
    assert_eq!(restarted0.get_memory("lease"), None);
    assert_eq!(restarted0.get_cache("bin-0"), Some(b"node0-cache".to_vec()));
    let (read_marker, read_log) = block_on(async {
        let m = restarted_log0.read_marker().await.unwrap();
        let l = restarted_log0.read(&vol).await.unwrap();
        (m, l)
    });
    assert_eq!(read_marker, MarkerRead::Present(marker0));
    assert_eq!(read_log, Some(log_bytes0));

    assert_eq!(pends_once(restarted0.get_named(NAMED)), Ok(None));
    assert_eq!(oracle.queued_request_count(), 1);
    let observed = pends_once(restarted0.get_named(NAMED)).unwrap().unwrap();
    assert_eq!(observed.0, b"queued-before-death");
    assert_eq!(oracle.queued_request_count(), 0);
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        Ok(Some((b"queued-before-death".to_vec(), observed.1)))
    );

    // Durable effects and delivered answers are counted separately.
    let trace = sim.trace();
    let created_effects = trace
        .entries()
        .iter()
        .filter(|e| e.effect == Some(StoreEffect::Created))
        .count();
    let ok_create_answers = trace
        .entries()
        .iter()
        .filter(|e| matches!(e.op, Op::CreateNamed { .. }) && e.outcome == Outcome::Ok)
        .count();
    assert_eq!(created_effects, 1);
    assert_eq!(ok_create_answers, 0);
    assert!(
        trace
            .entries()
            .iter()
            .any(|e| e.node == 0 && e.op == Op::ProcessDeath && e.outcome == Outcome::Ok)
    );
}

/// The trace distinguishes a cached value lost with the disk from one written afterward.
#[test]
fn cache_writes_before_and_after_disk_loss_render_differently() {
    let run = |write_first: bool| {
        let sim = Sim::new();
        let node = sim.node(0, Faults::none());
        if !write_first {
            sim.lose_disk(0);
        }
        assert!(node.put_cache("cache-key", vec![1]));
        if write_first {
            sim.lose_disk(0);
        }
        assert_eq!(
            node.get_cache("cache-key"),
            (!write_first).then_some(vec![1])
        );
        let trace = sim.trace();
        let write = &trace.entries()[usize::from(!write_first)];
        assert_eq!(
            write.op,
            Op::PutLocal {
                area: LocalArea::Cache,
                key: Address::of(b"cache-key"),
                addr: Address::of(&[1]),
            }
        );
        assert_eq!(write.outcome, Outcome::Ok);
        assert_eq!(node.store_ops(), 0);
        assert!(scenario::store_ops(&trace, 0).is_empty());
        trace.render()
    };
    assert_ne!(run(true), run(false));
}

/// Disk loss removes the target node's local log and local cache while preserving
/// the remote store, queued requests, that node's memory, and other nodes.
#[test]
fn disk_loss_removes_local_log_and_cache_and_preserves_store_and_other_nodes() {
    let sim = Sim::new();
    let vol = scenario::volume();
    let node0 = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::PutRoot,
            occurrence: 1,
            effect: StoreFault::DelayRequest { release_after: 2 },
        }),
    );
    let node1 = sim.node(1, Faults::none());
    let log0 = sim.decision_log(0, LogFaults::none());
    let log1 = sim.decision_log(1, LogFaults::none());

    let _ = populate_node_log(&log0, &vol, 0x31);
    let (marker1, log_bytes1) = populate_node_log(&log1, &vol, 0x32);
    assert!(node0.put_memory("ephemeral", b"n0-ram".to_vec()));
    assert!(node0.put_cache("cached", b"n0-cache".to_vec()));
    assert!(node1.put_memory("ephemeral", b"n1-ram".to_vec()));
    assert!(node1.put_cache("cached", b"n1-cache".to_vec()));

    assert_eq!(
        pends_once(node0.put_root(VOL, 1, b"durable-root".to_vec())),
        Ok(())
    );
    assert_eq!(
        pends_once(node0.put_root(VOL, 2, b"queued-root".to_vec())),
        Err(injected())
    );
    let rev = create_named_ok(&node0, NAMED, b"control-intact");

    sim.lose_disk(0);

    let oracle = sim.oracle();
    assert_eq!(
        oracle.node_snapshot(0),
        NodeSnapshot {
            memory: BTreeMap::from([("ephemeral".to_owned(), b"n0-ram".to_vec())]),
            log_state_dir: false,
            log_files: BTreeMap::new(),
            cache: BTreeMap::new(),
        }
    );
    assert_eq!(
        oracle.node_snapshot(1),
        NodeSnapshot {
            memory: BTreeMap::from([("ephemeral".to_owned(), b"n1-ram".to_vec())]),
            log_state_dir: true,
            log_files: BTreeMap::from([
                (LogPath::Marker, marker1),
                (LogPath::Log(Volume::from_checked(&vol)), log_bytes1),
            ]),
            cache: BTreeMap::from([("cached".to_owned(), b"n1-cache".to_vec())]),
        }
    );

    // Node 0's live log handle sees the wiped disk immediately.
    let (marker_after, log_after) = block_on(async {
        let m = log0.read_marker().await.unwrap();
        let l = log0.read(&vol).await.unwrap();
        (m, l)
    });
    assert_eq!(
        marker_after,
        MarkerRead::Missing {
            state_dir: StateDirectory::Absent
        }
    );
    assert_eq!(log_after, None);
    assert_eq!(node0.get_cache("cached"), None);
    assert_eq!(node0.get_memory("ephemeral"), Some(b"n0-ram".to_vec()));

    // Remote store and queued requests survived.
    assert_eq!(
        pends_once(oracle.get_root(VOL, 1)),
        Ok(Some(b"durable-root".to_vec()))
    );
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        Ok(Some((b"control-intact".to_vec(), rev)))
    );
    assert_eq!(oracle.queued_request_count(), 1);
    assert!(
        sim.trace().entries().iter().any(|e| {
            e.node == 0 && e.op == Op::Log(LogOp::DiskLoss) && e.outcome == Outcome::Ok
        })
    );
}

/// A process death or a disk loss reaches only the node it names, whichever
/// node that is, called directly or through a store operation of that node.
#[test]
fn state_loss_reaches_only_the_named_node() {
    let vol = scenario::volume();
    for (victim, disk, scheduled) in [
        (0, false, false),
        (0, false, true),
        (0, true, false),
        (0, true, true),
        (1, false, false),
        (1, false, true),
        (1, true, false),
        (1, true, true),
    ] {
        let sim = Sim::new();
        let oracle = sim.oracle();
        let logs = [0, 1].map(|node| {
            let log = sim.decision_log(node, LogFaults::none());
            populate_node_log(&log, &vol, 0x51);
            let store = sim.node(node, Faults::none());
            assert!(store.put_memory("m", vec![0x51]));
            assert!(store.put_cache("c", vec![0x52]));
            log
        });
        let full = oracle.node_snapshot(0);
        assert_eq!(oracle.node_snapshot(1), full);
        assert!(!full.log_files.is_empty());

        if scheduled {
            let effect = if disk {
                StoreFault::DiskLoss
            } else {
                StoreFault::ProcessDeath
            };
            let store = sim.node(victim, faults_on(&[(StoreOp::MaxSeq, 0, effect)]));
            assert_eq!(pends_once(store.max_seq(VOL)).is_err(), !disk);
            assert!(store.unfired_faults().is_empty());
        } else if disk {
            sim.lose_disk(victim);
        } else {
            sim.kill_process(victim);
        }
        let named: Vec<_> = sim
            .trace()
            .entries()
            .iter()
            .filter(|entry| matches!(entry.op, Op::ProcessDeath | Op::Log(LogOp::DiskLoss)))
            .map(|entry| (entry.node, entry.op == Op::ProcessDeath))
            .collect();
        assert_eq!(named, [(victim, !disk)]);

        let expected = if disk {
            NodeSnapshot {
                memory: full.memory.clone(),
                ..NodeSnapshot::default()
            }
        } else {
            NodeSnapshot {
                memory: BTreeMap::new(),
                ..full.clone()
            }
        };
        let case = format!("node {victim}, disk {disk}, scheduled {scheduled}");
        for (node, log) in (0..).zip(&logs) {
            let hit = node == victim;
            assert_eq!(
                oracle.node_snapshot(node),
                if hit { expected.clone() } else { full.clone() },
                "{case}"
            );
            assert_eq!(block_on(log.read_marker()).is_err(), hit && !disk, "{case}");
        }
    }
}

/// Which state-loss fault shape the occurrence sweep exercises.
#[derive(Clone, Copy)]
enum StateFaultKind {
    Rollback(RollbackDomain),
    ProcessDeath,
    DiskLoss,
}

/// Verify each domain after an occurrence trial, and the read counts of a process death.
#[expect(
    clippy::too_many_arguments,
    reason = "test helper bundling expected per-domain state for one occurrence trial"
)]
#[track_caller]
fn assert_state_fault_domains(
    sim: &Sim,
    node0: &super::super::SimStore,
    vol: &VolumeName,
    kind: StateFaultKind,
    target: u32,
    rev1: NamedRevision,
    rev2: NamedRevision,
    node0_log: (Vec<u8>, Vec<u8>),
    node1_log: (Vec<u8>, Vec<u8>),
) {
    let fired = target < 3;
    let oracle = sim.oracle();
    assert_eq!(oracle.queued_request_count(), 1);
    let v1 = Ok(Some((b"v1".to_vec(), rev1)));
    let v2 = Ok(Some((b"v2".to_vec(), rev2)));
    let data_back = fired
        && matches!(
            kind,
            StateFaultKind::Rollback(RollbackDomain::Data | RollbackDomain::Both)
        );
    let ctrl_back = fired
        && matches!(
            kind,
            StateFaultKind::Rollback(RollbackDomain::Control | RollbackDomain::Both)
        );
    assert_eq!(
        pends_once(oracle.get_root(VOL, 2)),
        if data_back {
            Ok(None)
        } else {
            Ok(Some(b"r2".to_vec()))
        }
    );
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        if ctrl_back { v1 } else { v2 }
    );

    let mem_cleared = fired && matches!(kind, StateFaultKind::ProcessDeath);
    let disk_lost = fired && matches!(kind, StateFaultKind::DiskLoss);
    assert_eq!(node0.crashed(), mem_cleared);
    assert_eq!(
        oracle.node_snapshot(0),
        NodeSnapshot {
            memory: if mem_cleared {
                BTreeMap::new()
            } else {
                BTreeMap::from([("m".to_owned(), b"n0-m".to_vec())])
            },
            log_state_dir: !disk_lost,
            log_files: if disk_lost {
                BTreeMap::new()
            } else {
                BTreeMap::from([
                    (LogPath::Marker, node0_log.0),
                    (LogPath::Log(Volume::from_checked(vol)), node0_log.1),
                ])
            },
            cache: if disk_lost {
                BTreeMap::new()
            } else {
                BTreeMap::from([("c".to_owned(), b"n0-c".to_vec())])
            },
        }
    );
    assert_eq!(
        oracle.node_snapshot(1),
        NodeSnapshot {
            memory: BTreeMap::from([("m".to_owned(), b"n1-m".to_vec())]),
            log_state_dir: true,
            log_files: BTreeMap::from([
                (LogPath::Marker, node1_log.0),
                (LogPath::Log(Volume::from_checked(vol)), node1_log.1),
            ]),
            cache: BTreeMap::from([("c".to_owned(), b"n1-c".to_vec())]),
        }
    );

    if matches!(kind, StateFaultKind::ProcessDeath) {
        let expected_reads = match target {
            0 => 0,
            2 => 2,
            _ => 3,
        };
        let read_ok_count = node_outcomes(sim, 0)
            .into_iter()
            .filter(|(eff, out)| *eff == Some(StoreEffect::Read) && *out == Outcome::Ok)
            .count();
        let named_reads = crate::scenario::store_ops(&sim.trace(), 0)
            .into_iter()
            .filter(|e| {
                matches!(e.op, Op::GetNamed { .. })
                    && e.effect == Some(StoreEffect::Read)
                    && e.outcome == Outcome::Ok
            })
            .count();
        let named_refused = crate::scenario::store_ops(&sim.trace(), 0)
            .into_iter()
            .filter(|e| {
                matches!(e.op, Op::GetNamed { .. })
                    && e.effect == Some(StoreEffect::None)
                    && e.outcome == Outcome::Failed(TraceError::Injected)
            })
            .count();
        // Of the interleaved reads, `max_seq` and `get_root` answer Ok and the missing
        // hint is absent. A death at the first occurrence comes after `max_seq` alone.
        assert_eq!(
            read_ok_count,
            expected_reads + if target == 0 { 1 } else { 2 }
        );
        assert_eq!(named_reads, expected_reads);
        assert_eq!(named_refused, 3 - expected_reads);
    }
}

/// Before each `GetNamed` of a trial, `node0` issues another kind of read. Check its answer.
#[track_caller]
fn assert_interleaved_read(node0: &super::super::SimStore, idx: u32, dead: bool) {
    let answered = match idx {
        0 => pends_once(node0.max_seq(VOL)).map(|seq| assert_eq!(seq, Some(2))),
        1 => pends_once(node0.read_hint(VOL, None)).map(|hint| assert_eq!(hint, HintRead::Missing)),
        _ => pends_once(node0.get_root(VOL, 1)).map(|root| assert_eq!(root, Some(b"r1".to_vec()))),
    };
    assert_eq!(answered, if dead { Err(injected()) } else { Ok(()) });
}

/// Run one `(kind, target)` occurrence trial and verify every answer, every
/// domain and `unfired_faults`, and the read counts of a process death.
#[track_caller]
fn assert_state_fault_occurrence(kind: StateFaultKind, target: u32) {
    let vol = scenario::volume();
    let sim = Sim::new();
    let setup = sim.node(1, Faults::none());
    assert_eq!(pends_once(setup.put_root(VOL, 1, b"r1".to_vec())), Ok(()));
    let rev1 = create_named_ok(&setup, NAMED, b"v1");
    let snap = sim.snapshot_store();
    assert_eq!(pends_once(setup.put_root(VOL, 2, b"r2".to_vec())), Ok(()));
    let rev2 = pends_once(setup.replace_named(NAMED, rev1, b"v2".to_vec())).unwrap();

    let log0 = sim.decision_log(0, LogFaults::none());
    let node0_log = populate_node_log(&log0, &vol, 0x41);
    let log1 = sim.decision_log(1, LogFaults::none());
    let node1_log = populate_node_log(&log1, &vol, 0x42);
    assert!(setup.put_memory("m", b"n1-m".to_vec()));
    assert!(setup.put_cache("c", b"n1-c".to_vec()));

    let effect = match kind {
        StateFaultKind::Rollback(domain) => StoreFault::Rollback {
            snapshot: snap,
            domain,
        },
        StateFaultKind::ProcessDeath => StoreFault::ProcessDeath,
        StateFaultKind::DiskLoss => StoreFault::DiskLoss,
    };
    let fault = Fault::On {
        op: StoreOp::GetNamed,
        occurrence: target,
        effect,
    };
    let queued_fault = Fault::On {
        op: StoreOp::WriteHint,
        occurrence: 0,
        effect: StoreFault::DelayRequest { release_after: 10 },
    };
    let node0 = sim.node(0, Faults::just(fault).with(queued_fault));
    let sibling = sim.node(0, Faults::none());
    assert!(node0.put_memory("m", b"n0-m".to_vec()));
    assert!(node0.put_cache("c", b"n0-c".to_vec()));
    assert_eq!(pends_once(node0.write_hint(VOL, 9)), Err(injected()));
    assert_eq!(sim.oracle().queued_request_count(), 1);

    let oracle = sim.oracle();
    let check_effect = |applied, idx| match kind {
        StateFaultKind::Rollback(RollbackDomain::Data) => assert_eq!(
            pends_once(oracle.max_seq(VOL)),
            Ok(Some(if applied { 1 } else { 2 })),
            "data rollback at occurrence {idx} for target {target}"
        ),
        StateFaultKind::DiskLoss => assert_eq!(
            oracle.node_snapshot(0).cache.is_empty(),
            applied,
            "disk loss at occurrence {idx} for target {target}"
        ),
        _ => {}
    };
    let v1 = Ok(Some((b"v1".to_vec(), rev1)));
    let v2 = Ok(Some((b"v2".to_vec(), rev2)));
    for idx in 0..3 {
        // Interleave other operation kinds without advancing the GetNamed occurrence.
        let dead = matches!(kind, StateFaultKind::ProcessDeath) && idx > target;
        assert_interleaved_read(&node0, idx, dead);
        check_effect(idx > target, idx);
        let actual = pends_once(node0.get_named(NAMED));
        check_effect(idx >= target, idx);
        let expected = match kind {
            StateFaultKind::Rollback(RollbackDomain::Control | RollbackDomain::Both)
                if idx >= target =>
            {
                v1.clone()
            }
            StateFaultKind::ProcessDeath if idx >= target => Err(injected()),
            _ => v2.clone(),
        };
        assert_eq!(actual, expected, "occurrence {idx} for target {target}");
    }

    let fired = target < 3;
    // The death reaches every handle of the process, not only the one it came through.
    let died = fired && matches!(kind, StateFaultKind::ProcessDeath);
    assert_eq!(sibling.crashed(), died);
    assert_eq!(block_on(log0.read_marker()).is_err(), died);
    assert_eq!(
        node0.unfired_faults(),
        if fired { vec![] } else { vec![fault] }
    );
    let expected_rollbacks = match kind {
        StateFaultKind::Rollback(domain) if fired => vec![(domain, Outcome::Ok)],
        _ => vec![],
    };
    assert_eq!(rollback_entries(&sim), expected_rollbacks);
    assert_state_fault_domains(
        &sim, &node0, &vol, kind, target, rev1, rev2, node0_log, node1_log,
    );
}

/// Every state-loss `StoreFault` (each rollback domain, process death, and disk loss)
/// fires only at its planned occurrence — tested at first (0), last (2), and never-reached (3) —
/// and reports unfired faults when never reached.
#[test]
fn state_faults_hit_exact_occurrence_and_report_unfired() {
    for kind in [
        StateFaultKind::Rollback(RollbackDomain::Data),
        StateFaultKind::Rollback(RollbackDomain::Control),
        StateFaultKind::Rollback(RollbackDomain::Both),
        StateFaultKind::ProcessDeath,
        StateFaultKind::DiskLoss,
    ] {
        for target in [0u32, 2, 3] {
            assert_state_fault_occurrence(kind, target);
        }
    }
}

/// A dead node leaves subsequent planned state faults unfired and does not apply them.
#[test]
fn crashed_node_leaves_later_state_faults_unfired() {
    let sim = Sim::new();
    let writer = sim.node(1, Faults::none());
    let rev1 = create_named_ok(&writer, NAMED, b"v1");
    let snap = sim.snapshot_store();
    let rev2 = pends_once(writer.replace_named(NAMED, rev1, b"v2".to_vec())).unwrap();

    let planned = [
        (StoreOp::GetNamed, 0, StoreFault::ProcessDeath),
        (
            StoreOp::GetNamed,
            1,
            StoreFault::Rollback {
                snapshot: snap,
                domain: RollbackDomain::Both,
            },
        ),
        (StoreOp::GetNamed, 2, StoreFault::DiskLoss),
    ];
    let node0 = sim.node(0, faults_on(&planned));
    assert!(node0.put_memory("k", b"v".to_vec()));
    assert!(node0.put_cache("c", b"keep".to_vec()));

    for _ in 0..3 {
        assert_eq!(block_on(node0.get_named(NAMED)), Err(injected()));
    }
    assert_eq!(node0.unfired_faults(), fault_list(&planned[1..]));
    assert_eq!(
        pends_once(sim.oracle().get_named(NAMED)),
        Ok(Some((b"v2".to_vec(), rev2)))
    );
    assert_eq!(
        sim.oracle().node_snapshot(0).cache,
        BTreeMap::from([("c".to_owned(), b"keep".to_vec())])
    );
}

/// A named listing can end its process like any other request, without touching the store.
#[test]
fn named_page_process_death_ends_the_node() {
    let sim = Sim::new();
    let writer = sim.node(1, Faults::none());
    create_named_ok(&writer, NAMED, b"v1");
    let node0 = sim.node(
        0,
        faults_on(&[(StoreOp::ListPrefixPage, 0, StoreFault::ProcessDeath)]),
    );
    assert!(node0.put_memory("k", b"v".to_vec()));

    assert_eq!(
        block_on(node0.list_prefix_page("", 1, None)),
        Err(injected())
    );
    assert_eq!(block_on(node0.get_named(NAMED)), Err(injected()));
    assert!(node0.unfired_faults().is_empty());
    assert!(sim.oracle().node_snapshot(0).memory.is_empty());
    let page = pends_once(sim.oracle().list_prefix_page("", 1, None)).unwrap();
    assert_eq!(page.objects[0].name, NAMED);
}

/// A named object created again after a control rollback receives a fresh
/// revision, never one that was already given out before the rollback.
#[test]
fn recreating_named_object_after_control_rollback_gets_fresh_revision() {
    let f = build_rollback_fixture();
    assert!(f.sim.rollback_store(f.snap, RollbackDomain::Control));

    let oracle = f.sim.oracle();
    assert_eq!(pends_once(oracle.get_named("control/extra")), Ok(None));

    let writer = f.sim.node(3, Faults::none());
    let NamedCreate::Created(recreated) =
        pends_once(writer.create_named("control/extra", b"extra-v2".to_vec())).unwrap()
    else {
        panic!("recreating a rolled-back name must report Created");
    };
    assert_fresh_revision(&f, recreated);

    assert_eq!(
        pends_once(writer.replace_named("control/extra", f.extra_rev, b"stale".to_vec())),
        Err(RootStoreError::Precondition),
        "pre-rollback revision must not match the recreated object"
    );
    let next =
        pends_once(writer.replace_named("control/extra", recreated, b"extra-v3".to_vec())).unwrap();
    assert_ne!(next, recreated);
    assert_ne!(next, f.extra_rev);
}

/// Process death while a log call is suspended refuses the resumed call and
/// writes nothing to the local disk after the death.
#[test]
fn process_death_while_log_call_is_suspended_writes_nothing_after_death() {
    let vol = scenario::volume();
    let dead = LogIoError::Io(IoErrorKind::Other);

    // 1. Append suspended before Write(Record) applies (poll 1) and after
    //    Write(Record) before FileSync/Write(Mark) (poll 2).
    for polls in [1usize, 2] {
        let sim = Sim::new();
        let log = sim.decision_log(0, LogFaults::none());
        let marker = encode_marker(&RunMarker::Running(BootId::from_bytes([0x51; 16])));
        let env = Envelope::new(vol.clone(), Epoch::from_bytes([0x51; EPOCH_LEN]));
        let encoded_env = encode_envelope(&env);
        let first = append(&env, 1);
        block_on(async {
            log.write_marker(&marker).await.unwrap();
            log.initialise(&encoded_env).await.unwrap();
        });

        let mut pending = Box::pin(log.append(&first));
        suspend_polls(&mut pending, polls);
        let snapshot_at_death = sim.oracle().node_snapshot(0);

        sim.kill_process(0);
        assert_eq!(block_on(pending), Err(dead));
        assert_eq!(
            sim.oracle().node_snapshot(0),
            snapshot_at_death,
            "polls={polls}: suspended append wrote to disk after process death"
        );
    }

    // 2. Initialise suspended after temp write/sync, before Link.
    let sim = Sim::new();
    let log = sim.decision_log(0, LogFaults::none());
    let marker = encode_marker(&RunMarker::Running(BootId::from_bytes([0x52; 16])));
    let env = Envelope::new(vol.clone(), Epoch::from_bytes([0x52; EPOCH_LEN]));
    let encoded_env = encode_envelope(&env);
    block_on(log.write_marker(&marker)).unwrap();
    // With state_dir present: unlink temp (1), create (2), write (3), sync (4), link (5).
    let mut pending = Box::pin(log.initialise(&encoded_env));
    suspend_polls(&mut pending, 5);
    let snapshot_at_death = sim.oracle().node_snapshot(0);
    assert!(
        !snapshot_at_death
            .log_files
            .contains_key(&LogPath::Log(Volume::from_checked(&vol)))
    );

    sim.kill_process(0);
    assert_eq!(block_on(pending), Err(dead));
    assert_eq!(
        sim.oracle().node_snapshot(0),
        snapshot_at_death,
        "suspended initialise linked or altered disk after process death"
    );
}

/// Disk loss while `write_marker`, `initialise`, or `append` is suspended at any
/// step aborts the call, leaves nothing on the new empty disk, and does not
/// fence the new empty disk against a fresh process.
#[test]
fn disk_loss_while_log_call_is_suspended_leaves_new_disk_empty() {
    let vol = scenario::volume();
    let dead = LogIoError::Io(IoErrorKind::Other);
    let empty_disk = NodeSnapshot::default();

    // 1. Fresh `write_marker` suspended at every step 1..=8 (Mkdir .. DirSync(Anchor)).
    for polls in 1..=8usize {
        let sim = Sim::new();
        let log = sim.decision_log(0, LogFaults::none());
        let marker = encode_marker(&RunMarker::Running(BootId::from_bytes([0x61; 16])));
        let mut pending = Box::pin(log.write_marker(&marker));
        suspend_polls(&mut pending, polls);

        sim.lose_disk(0);
        assert_eq!(
            block_on(pending),
            Err(dead),
            "write_marker polls={polls}: call begun before disk loss must fail"
        );
        assert_eq!(
            sim.oracle().node_snapshot(0),
            empty_disk,
            "write_marker polls={polls}: new empty disk must stay empty"
        );

        // The new empty disk must not be fenced by the cut-off old-disk call.
        drop(log);
        let fresh = sim.decision_log(0, LogFaults::none());
        let _ = populate_node_log(&fresh, &vol, 0x62);
    }

    // 2. `initialise` suspended at every step 1..=8 (Unlink .. DirSync(Anchor)).
    for polls in 1..=8usize {
        let sim = Sim::new();
        let log = sim.decision_log(0, LogFaults::none());
        let marker = encode_marker(&RunMarker::Running(BootId::from_bytes([0x63; 16])));
        let env = Envelope::new(vol.clone(), Epoch::from_bytes([0x63; EPOCH_LEN]));
        let encoded_env = encode_envelope(&env);
        block_on(log.write_marker(&marker)).unwrap();

        let mut pending = Box::pin(log.initialise(&encoded_env));
        suspend_polls(&mut pending, polls);

        sim.lose_disk(0);
        assert_eq!(
            block_on(pending),
            Err(dead),
            "initialise polls={polls}: call begun before disk loss must fail"
        );
        assert_eq!(
            sim.oracle().node_snapshot(0),
            empty_disk,
            "initialise polls={polls}: new empty disk must stay empty"
        );

        drop(log);
        let fresh = sim.decision_log(0, LogFaults::none());
        let _ = populate_node_log(&fresh, &vol, 0x64);
    }

    // 3. `append` suspended at every step 1..=4 (Write(Record) .. FileSync(Mark)).
    for polls in 1..=4usize {
        let sim = Sim::new();
        let log = sim.decision_log(0, LogFaults::none());
        let marker = encode_marker(&RunMarker::Running(BootId::from_bytes([0x65; 16])));
        let env = Envelope::new(vol.clone(), Epoch::from_bytes([0x65; EPOCH_LEN]));
        let encoded_env = encode_envelope(&env);
        let first = append(&env, 1);
        block_on(async {
            log.write_marker(&marker).await.unwrap();
            log.initialise(&encoded_env).await.unwrap();
        });

        let mut pending = Box::pin(log.append(&first));
        suspend_polls(&mut pending, polls);

        sim.lose_disk(0);
        assert_eq!(
            block_on(pending),
            Err(dead),
            "append polls={polls}: call begun before disk loss must fail"
        );
        assert_eq!(
            sim.oracle().node_snapshot(0),
            empty_disk,
            "append polls={polls}: new empty disk must stay empty"
        );

        drop(log);
        let fresh = sim.decision_log(0, LogFaults::none());
        let _ = populate_node_log(&fresh, &vol, 0x66);
    }
}

/// After disk loss, a pre-loss call still aborts even if a new state directory
/// appears, and the surviving live process cannot reuse its lost disk's marker
/// barrier.
#[test]
fn disk_loss_invalidates_prior_marker_barrier_and_blocks_recreated_dir_writes() {
    let vol = scenario::volume();
    let dead = LogIoError::Io(IoErrorKind::Other);

    // 1. Even if the new empty disk receives an empty state directory before
    //    the old suspended `write_marker` resumes, the old call still aborts
    //    and leaves no partial marker or temporary file on the new disk.
    let sim = Sim::new();
    let log = sim.decision_log(0, LogFaults::none());
    let marker = encode_marker(&RunMarker::Running(BootId::from_bytes([0x67; 16])));
    let mut pending = Box::pin(log.write_marker(&marker));
    // Suspended inside Create(MarkerTemp) after Mkdir + Unlink ran on the old disk.
    suspend_polls(&mut pending, 3);
    sim.lose_disk(0);
    block_on(granary_core::testkit::DecisionLogFixture::seed_empty_state_dir(&log));
    assert_eq!(block_on(pending), Err(dead));
    assert_eq!(
        sim.oracle().node_snapshot(0),
        NodeSnapshot {
            log_state_dir: true,
            ..NodeSnapshot::default()
        },
        "suspended pre-disk-loss write_marker must not create files on the new disk"
    );

    // 2. After disk loss, the same live process cannot treat its old disk's
    //    marker barrier as satisfied on the new empty disk.
    let sim = Sim::new();
    let log = sim.decision_log(0, LogFaults::none());
    let marker = encode_marker(&RunMarker::Running(BootId::from_bytes([0x68; 16])));
    let env = Envelope::new(vol.clone(), Epoch::from_bytes([0x68; EPOCH_LEN]));
    let encoded_env = encode_envelope(&env);
    block_on(log.write_marker(&marker)).unwrap();
    sim.lose_disk(0);
    block_on(log.initialise(&encoded_env)).unwrap();
    assert_eq!(
        log.violations(),
        vec![LogViolation::WriteBeforeBarrier(Barrier::Marker)],
        "disk loss must invalidate prior marker barrier progress for the live process"
    );
}
