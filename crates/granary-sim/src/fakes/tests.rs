// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the simulated world (`Sim`) — one type implementing
//! `RootStore`, `BinStore` and `GrainSource` over `BTreeMap`s, plus the
//! fault schedule the scenarios inject through it.
//!
#![cfg(test)]

mod numbered_checks;
mod state_loss;

use super::*;
use crate::sched::{Scheduler, Task};
use crate::trace::{AnswerDamage, Entry};
// The fixture is HOISTED into the lib rather than kept private here:
// the scenarios and the scenario-runner binary drive the same tree,
// key, identity, clock and driver these tests do, and a second copy
// of a driver diverges exactly where it matters (see
// [`crate::scenario`]'s module doc).
use crate::scenario::{
    ONE, Published, TWO, VOLUME as VOL, publish_on, publish_with, resolve, resolve_collecting, run,
    seed_tree,
};
use granary_client::Policy;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

const NAMED: &str = "control/slot";

/// A second node gets the current revision for equal bytes and a refusal for different bytes.
#[test]
fn named_create_reports_equal_bytes_from_another_node() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let other = sim.node(1, Faults::none());
    let oracle = sim.oracle();
    assert_eq!(pends_once(oracle.get_named(NAMED)), Ok(None));
    let NamedCreate::Created(revision) = pends_once(writer.create_named(NAMED, vec![1])).unwrap()
    else {
        panic!("a free name must be created");
    };
    assert_eq!(
        pends_once(other.create_named(NAMED, vec![1])),
        Ok(NamedCreate::Unchanged(revision))
    );
    assert_eq!(
        pends_once(other.create_named(NAMED, vec![2])),
        Err(RootStoreError::AlreadyExists),
        "different bytes conflict even at the same length"
    );
    assert_eq!(writer.state().named_revision, revision.0);
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        Ok(Some((vec![1], revision)))
    );
    let trace = sim.trace();
    assert!(
        matches!(trace.entries(), [_, created, unchanged, refused, _] if
        created.node == 0 && created.effect == Some(StoreEffect::Created)
        && unchanged.node == 1 && unchanged.effect == Some(StoreEffect::Unchanged)
        && refused.node == 1 && refused.effect == Some(StoreEffect::Refused(TraceError::AlreadyExists)))
    );
}

/// Check fresh revisions and the name, payload and revision recorded by live calls.
#[test]
fn named_replace_refuses_obsolete_revision_after_equal_bytes_return() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let oracle = sim.oracle();
    pends_once(writer.create_named(NAMED, vec![1])).unwrap();
    let (_, first) = pends_once(oracle.get_named(NAMED)).unwrap().unwrap();
    let second = pends_once(writer.replace_named(NAMED, first, vec![2])).unwrap();
    let restored = pends_once(writer.replace_named(NAMED, second, vec![1])).unwrap();
    let current = pends_once(writer.replace_named(NAMED, restored, vec![1])).unwrap();
    for obsolete in [first, second, restored] {
        assert_eq!(
            pends_once(writer.replace_named(NAMED, obsolete, vec![3])),
            Err(RootStoreError::Precondition)
        );
    }
    let other = "control/other-slot";
    assert_eq!(
        pends_once(writer.replace_named(other, current, vec![4])),
        Err(RootStoreError::Precondition)
    );
    assert_eq!(pends_once(oracle.get_named(other)), Ok(None));
    let NamedCreate::Created(other_revision) =
        pends_once(writer.create_named(other, vec![4])).unwrap()
    else {
        panic!("a free name must be created");
    };
    let revisions = [first, second, restored, current, other_revision];
    for (index, revision) in revisions.iter().enumerate() {
        assert!(
            !revisions[..index].contains(revision),
            "write {index} reused revision {revision:?}"
        );
    }
    assert_eq!(
        pends_once(writer.replace_named(other, current, vec![5])),
        Err(RootStoreError::Precondition)
    );
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        Ok(Some((vec![1], current)))
    );
    let trace = sim.trace();
    let [create, get, replace, ..] = trace.entries() else {
        panic!("the named operations must be recorded");
    };
    let name = Address::of(NAMED.as_bytes());
    assert_eq!(
        &create.op,
        &Op::CreateNamed {
            name,
            addr: Address::of(&[1])
        }
    );
    assert_eq!(&get.op, &Op::GetNamed { name });
    assert_eq!(
        &replace.op,
        &Op::ReplaceNamed {
            name,
            revision: first.0,
            addr: Address::of(&[2])
        }
    );

    let rows = crate::scenario::store_ops(&trace, 0);
    assert_eq!(rows[3].effect, Some(StoreEffect::Rewritten));
    assert_eq!(
        rows[4].effect,
        Some(StoreEffect::Refused(TraceError::Precondition))
    );
}

/// Exhaustion blocks new writes and preserves the answers for occupied creates.
#[test]
fn exhausted_named_revisions_refuse_writes() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let oracle = sim.oracle();
    writer.state().named_revision = u64::MAX - 1;
    let NamedCreate::Created(revision) = pends_once(writer.create_named(NAMED, vec![1])).unwrap()
    else {
        panic!("the last revision must still be available");
    };
    assert_eq!(revision, NamedRevision(u64::MAX));

    let same = pends_once(writer.create_named(NAMED, vec![1]));
    let different = pends_once(writer.create_named(NAMED, vec![2]));
    assert_eq!(
        (same, different),
        (
            Ok(NamedCreate::Unchanged(revision)),
            Err(RootStoreError::AlreadyExists)
        ),
        "an occupied name needs no new revision"
    );
    assert_eq!(writer.state().named_revision, u64::MAX);

    let exhausted = RootStoreError::Backend("named object revisions exhausted".to_owned());
    assert_eq!(
        pends_once(writer.replace_named(NAMED, revision, vec![2])),
        Err(exhausted.clone())
    );
    assert_eq!(writer.state().named_revision, u64::MAX);
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        Ok(Some((vec![1], revision)))
    );

    let other = "control/other-slot";
    assert_eq!(
        pends_once(writer.create_named(other, vec![3])),
        Err(exhausted)
    );
    assert_eq!(writer.state().named_revision, u64::MAX);
    assert_eq!(pends_once(oracle.get_named(other)), Ok(None));
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        Ok(Some((vec![1], revision)))
    );
}

/// A create refuses a competing object's different bytes and preserves its revision.
#[test]
fn named_create_collision_preserves_competing_bytes() {
    let sim = Sim::new();
    let fault = Fault::On {
        op: StoreOp::CreateNamed,
        occurrence: 0,
        effect: StoreFault::Collision,
    };
    let writer = sim.node(0, Faults::just(fault));
    // Even the usual competing body can be the caller's input.
    assert_eq!(
        pends_once(writer.create_named(NAMED, b"foreign".to_vec())),
        Err(RootStoreError::AlreadyExists)
    );
    let (bytes, revision) = pends_once(sim.oracle().get_named(NAMED)).unwrap().unwrap();
    assert_ne!(bytes, b"foreign");
    assert!(writer.unfired_faults().is_empty());

    let other = sim.node(1, Faults::just(fault));
    assert_eq!(
        pends_once(other.create_named(NAMED, bytes)),
        Ok(NamedCreate::Unchanged(revision))
    );
    assert_eq!(other.unfired_faults(), [fault]);
    let trace = sim.trace();
    assert!(matches!(trace.entries(), [plant, refusal, _, unchanged] if
        plant.node == Sim::ADMIN_NODE && plant.effect == Some(StoreEffect::Created)
        && refusal.effect == Some(StoreEffect::Refused(TraceError::AlreadyExists))
        && unchanged.effect == Some(StoreEffect::Unchanged)));
}

#[test]
fn named_create_full_and_slow_have_distinct_durable_effects() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::CreateNamed,
            occurrence: 0,
            effect: StoreFault::Full,
        })
        .with(Fault::On {
            op: StoreOp::CreateNamed,
            occurrence: 1,
            effect: StoreFault::DelayAnswer { polls: 2 },
        }),
    );
    let oracle = sim.oracle();
    assert_eq!(
        pends_once(writer.create_named(NAMED, vec![1])),
        Err(RootStoreError::Backend("store full".to_owned()))
    );
    assert_eq!(pends_once(oracle.get_named(NAMED)), Ok(None));
    {
        let mut create = pin!(writer.create_named(NAMED, vec![1]));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(create.as_mut().poll(&mut cx).is_pending());
        assert!(create.as_mut().poll(&mut cx).is_pending());
    }
    let (bytes, revision) = pends_once(oracle.get_named(NAMED)).unwrap().unwrap();
    assert_eq!(bytes, [1]);
    assert_eq!(
        pends_once(writer.create_named(NAMED, bytes)),
        Ok(NamedCreate::Unchanged(revision))
    );
    let trace = sim.trace();
    let rows = crate::scenario::store_ops(&trace, 0);
    assert_eq!(
        rows.iter()
            .map(|row| (row.effect, row.outcome.clone()))
            .collect::<Vec<_>>(),
        [
            (
                Some(StoreEffect::Refused(TraceError::StoreFull)),
                Outcome::Failed(TraceError::StoreFull)
            ),
            (Some(StoreEffect::Created), Outcome::NoAnswer),
            (Some(StoreEffect::Unchanged), Outcome::Unchanged),
        ]
    );
    assert!(writer.unfired_faults().is_empty());
}

#[test]
fn full_named_replace_preserves_bytes_and_revision() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::ReplaceNamed,
            occurrence: 0,
            effect: StoreFault::Full,
        }),
    );
    pends_once(writer.create_named(NAMED, vec![1])).unwrap();
    let oracle = sim.oracle();
    let (_, revision) = pends_once(oracle.get_named(NAMED)).unwrap().unwrap();
    assert_eq!(
        pends_once(writer.replace_named(NAMED, revision, vec![2])),
        Err(RootStoreError::Backend("store full".to_owned()))
    );
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        Ok(Some((vec![1], revision)))
    );
    assert!(writer.unfired_faults().is_empty());
}

#[test]
fn named_operations_share_fault_indices_with_legacy_invocations() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::DeferPut {
            at: 0,
            release_after: 0,
        })
        .with(Fault::On {
            op: StoreOp::GetNamed,
            occurrence: 0,
            effect: StoreFault::DelayAnswer { polls: 1 },
        })
        .with(Fault::On {
            op: StoreOp::CreateNamed,
            occurrence: 0,
            effect: StoreFault::DelayRequest { release_after: 0 },
        })
        .with(Fault::Fail(4)),
    );
    assert_eq!(
        pends_once(writer.put_root(VOL, 1, vec![1])),
        Err(injected())
    );
    let mut read = pin!(writer.get_named(NAMED));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    assert_eq!(read.as_mut().poll(&mut cx), Poll::Ready(Ok(None)));
    assert_eq!(
        pends_once(writer.create_named(NAMED, vec![2])),
        Err(injected())
    );
    let (_, revision) = pends_once(writer.get_named(NAMED)).unwrap().unwrap();
    assert_eq!(
        pends_once(writer.replace_named(NAMED, revision, vec![3])),
        Err(injected())
    );
    assert_eq!(
        pends_once(writer.get_named(NAMED)),
        Ok(Some((vec![2], revision)))
    );
    assert!(writer.unfired_faults().is_empty());
    assert_eq!(writer.store_ops(), 6);

    let trace = sim.trace();
    let rows = crate::scenario::store_ops(&trace, 0);
    assert!(
        matches!(rows.as_slice(), [root, first_read, create, second_read, replace, third_read]
        if matches!(root.op, Op::PutRoot { .. })
        && matches!(first_read.op, Op::GetNamed { .. }) && first_read.outcome == Outcome::NoAnswer
        && matches!(create.op, Op::CreateNamed { .. }) && create.outcome == Outcome::Failed(TraceError::Deferred)
        && matches!(second_read.op, Op::GetNamed { .. }) && second_read.outcome == Outcome::Ok
        && matches!(replace.op, Op::ReplaceNamed { .. }) && replace.outcome == Outcome::Failed(TraceError::Injected)
        && matches!(third_read.op, Op::GetNamed { .. }) && third_read.outcome == Outcome::Ok)
    );
    let entries = trace.entries();
    assert_eq!(entries[1].release_of, Some(0));
    assert!(matches!(entries[1].op, Op::ReleaseRoot { .. }));
    assert!(!crate::scenario::is_store_op(&entries[1].op));
    assert_eq!(entries[3].op, Op::DeliverAnswer { answer_of: 2 });
    assert!(!crate::scenario::is_store_op(&entries[3].op));
    assert_eq!(entries[5].release_of, Some(4));
    assert_eq!(entries[5].effect, Some(StoreEffect::Created));
    assert_eq!(entries[5].outcome, Outcome::NoAnswer);
}

#[test]
fn delayed_named_replace_checks_revision_when_released() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let late = sim.node(
        1,
        Faults::just(Fault::On {
            op: StoreOp::ReplaceNamed,
            occurrence: 0,
            effect: StoreFault::DelayRequest { release_after: 1 },
        }),
    );
    let NamedCreate::Created(first) = pends_once(writer.create_named(NAMED, vec![1])).unwrap()
    else {
        panic!("a free name must be created");
    };
    assert_eq!(
        pends_once(late.replace_named(NAMED, first, vec![2])),
        Err(injected())
    );
    let current = pends_once(writer.replace_named(NAMED, first, vec![3])).unwrap();
    assert_eq!(
        pends_once(sim.oracle().get_named(NAMED)),
        Ok(Some((vec![3], current)))
    );
    assert_eq!(
        pends_once(writer.get_named(NAMED)),
        Ok(Some((vec![3], current)))
    );
    let trace = sim.trace();
    assert!(matches!(trace.entries().get(4), Some(entry) if
        entry.node == 1 && entry.release_of == Some(1)
        && entry.effect == Some(StoreEffect::Refused(TraceError::Precondition))
        && entry.outcome == Outcome::NoAnswer));
}

/// Poll a seam operation by hand and assert it suspends EXACTLY once.
///
/// The direct form of the property the whole harness rests on: a
/// `Ready` first poll is the ready-shaped fake, and a second
/// `Pending` would mean the operation suspends more than once, which
/// would make an operation index cover two scheduling points.
fn pends_once<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        fut.as_mut().poll(&mut cx).is_pending(),
        "the operation did not suspend — a ready-shaped fake makes interleaving impossible"
    );
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the operation suspended more than once"),
    }
}

/// A bin and its digest, as a real caller would pair them.
fn a_bin() -> ([u8; DIGEST_LEN], Vec<u8>) {
    let bytes: Vec<u8> = (0..100u8).collect();
    (*GrainId::of(&bytes).digest(), bytes)
}

// ------------------------------------------------- the closure

/// Run the shared bin and metadata cases against the fault-free fake.
#[test]
fn the_fake_passes_binstore_conformance_with_faults_disabled() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::none());
    assert!(store.faults.is_empty(), "conformance runs fault-free");
    let task: Task<()> =
        Box::pin(async move { granary_core::testkit::binstore_conformance(&store).await });
    let () = run(1, task);
    assert!(
        !sim.trace().is_empty(),
        "a conformance run that recorded nothing would be a vacuous pass"
    );
}

/// Run the shared root and hint cases against the fault-free fake.
#[test]
fn the_fake_passes_rootstore_conformance_with_faults_disabled() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::none());
    assert!(store.faults.is_empty(), "conformance runs fault-free");
    let task: Task<()> =
        Box::pin(async move { granary_core::testkit::rootstore_conformance(&store).await });
    let () = run(1, task);
    assert!(
        !sim.trace().is_empty(),
        "a conformance run that recorded nothing would be a vacuous pass"
    );
}

// ------------------------------------------------- suspension

/// Checks each remote operation's admission yield, fault kind and trace kind.
///
/// granary-core's own fakes are ready-shaped —
/// their shared harness asserts `the fake future never pends` — and a
/// fake written that way here would make two publishers unable to
/// interleave however the scheduler was written, so every
/// concurrency scenario built on it would pass without a race ever
/// happening.
///
/// Each call must advance the fault count for its traced kind.
/// `StoreOp::ALL` checks that the fixture drives every registered kind.
#[test]
fn every_store_operation_suspends_exactly_once() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::none());
    let (digest, bin) = a_bin();
    let meta = b"a meta object".to_vec();
    let id = GrainId::of(&meta);

    let mut driven = Vec::new();
    let mut check_kind = || {
        let trace = sim.trace();
        let entry = trace.entries().last().unwrap();
        assert!(entry.release_of.is_none());
        let kind = StoreOp::from_op(&entry.op).unwrap();
        driven.push(kind);
        assert_eq!(trace.entries().len(), driven.len(), "one entry per call");
        let progress = lock(&store.progress);
        assert_eq!(
            progress.occurrences.get(&kind),
            Some(&1),
            "dispatcher did not count the traced {kind:?} exactly once"
        );
        assert_eq!(progress.occurrences.len(), driven.len());
    };

    assert_eq!(pends_once(store.put_bin(&digest, bin)), Ok(true));
    check_kind();
    assert_eq!(
        pends_once(store.get_bin_range(&digest, 0, 4)),
        Ok(vec![0, 1, 2, 3])
    );
    check_kind();
    assert_eq!(pends_once(store.put_meta(VOL, &id, meta.clone())), Ok(true));
    check_kind();
    assert_eq!(pends_once(store.get_meta(VOL, &id)), Ok(meta));
    check_kind();
    assert_eq!(pends_once(store.max_seq(VOL)), Ok(None));
    check_kind();
    assert_eq!(
        pends_once(store.put_root(VOL, 1, b"a root".to_vec())),
        Ok(())
    );
    check_kind();
    assert_eq!(
        pends_once(store.get_root(VOL, 1)),
        Ok(Some(b"a root".to_vec()))
    );
    check_kind();
    assert_eq!(pends_once(store.write_hint(VOL, 1)), Ok(()));
    check_kind();
    assert!(matches!(
        pends_once(store.read_hint(VOL, None)),
        Ok(HintRead::Current { seq: 1, .. })
    ));
    check_kind();
    let NamedCreate::Created(revision) = pends_once(store.create_named(NAMED, vec![1])).unwrap()
    else {
        panic!("a free name must be created");
    };
    check_kind();
    assert_eq!(
        pends_once(store.get_named(NAMED)),
        Ok(Some((vec![1], revision)))
    );
    check_kind();
    let next = pends_once(store.replace_named(NAMED, revision, vec![2])).unwrap();
    check_kind();
    assert_ne!(next, revision);
    pends_once(store.list_prefix_page("control/", 1, None)).unwrap();
    check_kind();
    assert_eq!(
        store.store_ops(),
        13,
        "thirteen store operations, thirteen indices"
    );

    // Every remote operation the artifact's vocabulary knows about
    // was driven above — see this test's doc for why the coverage is
    // taken from the trace rather than trusted to the list.
    for kind in StoreOp::ALL {
        assert!(
            driven.contains(kind),
            "{kind:?} was never driven through pends_once: a seam operation that suspends \
             twice, or not at all, would ship un-asserted"
        );
    }
    assert_eq!(
        driven,
        [
            StoreOp::PutBin,
            StoreOp::GetBinRange,
            StoreOp::PutMeta,
            StoreOp::GetMeta,
            StoreOp::MaxSeq,
            StoreOp::PutRoot,
            StoreOp::GetRoot,
            StoreOp::WriteHint,
            StoreOp::ReadHint,
            StoreOp::CreateNamed,
            StoreOp::GetNamed,
            StoreOp::ReplaceNamed,
            StoreOp::ListPrefixPage,
        ]
    );
}

/// The one seam that cannot suspend, stated as a test rather than
/// left as a surprise: [`GrainSource`] is synchronous, so its
/// operations trace and honour a crash but have no await point to
/// offer — and they are not part of the fault index space, because
/// the crash model is about the REMOTE store.
#[test]
fn the_local_seam_is_traced_although_a_sync_seam_cannot_suspend() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::none());
    let id = sim.put_grain(b"a grain".to_vec());
    assert!(store.has(&id));
    assert_eq!(store.get(&id), Ok(b"a grain".to_vec()));
    let rendered = sim.trace().render();
    assert!(rendered.contains("has-grain"), "{rendered}");
    assert!(rendered.contains("get-grain"), "{rendered}");
    assert_eq!(store.store_ops(), 0, "local reads are traced, not indexed");
}

// ------------------------------------------------- the contract

/// `checked_volume` is a CONTRACT obligation on every implementation
/// — every volume-taking method, not just the ones a scenario
/// happens to call.
#[test]
fn an_invalid_volume_is_refused_by_every_volume_taking_method() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::none());
    let id = GrainId::of(b"m");
    for bad in ["a/b", "a//b", "a/b/", "", "-a", "Vol"] {
        let refused = |what: &str, got: bool| {
            assert!(got, "{what} accepted the invalid volume {bad:?}");
        };
        refused(
            "put_root",
            matches!(
                pends_once(store.put_root(bad, 1, vec![1])),
                Err(RootStoreError::InvalidVolume { .. })
            ),
        );
        refused(
            "get_root",
            matches!(
                pends_once(store.get_root(bad, 1)),
                Err(RootStoreError::InvalidVolume { .. })
            ),
        );
        refused(
            "read_hint",
            matches!(
                pends_once(store.read_hint(bad, None)),
                Err(RootStoreError::InvalidVolume { .. })
            ),
        );
        refused(
            "write_hint",
            matches!(
                pends_once(store.write_hint(bad, 1)),
                Err(RootStoreError::InvalidVolume { .. })
            ),
        );
        refused(
            "max_seq",
            matches!(
                pends_once(store.max_seq(bad)),
                Err(RootStoreError::InvalidVolume { .. })
            ),
        );
        refused(
            "put_meta",
            matches!(
                pends_once(store.put_meta(bad, &id, vec![1])),
                Err(RootStoreError::InvalidVolume { .. })
            ),
        );
        refused(
            "get_meta",
            matches!(
                pends_once(store.get_meta(bad, &id)),
                Err(RootStoreError::InvalidVolume { .. })
            ),
        );
    }
    // The refusal is RECORDED, under the unforgeable sentinel — an
    // operation that vanished from the artifact is a step of the run
    // the replay check cannot see.
    let rendered = sim.trace().render();
    assert!(rendered.contains("vol=-rejected-"), "{rendered}");
    assert!(rendered.contains("failed(invalid-volume)"), "{rendered}");
}

/// What the sim's [`Volume`] and `granary_core::root::VolumeName`
/// must agree about.
///
/// `Volume::new` delegates validation to `VolumeName`, so
/// acceptance is checked here to pin that delegation. What a
/// wrapper can still get wrong is everything AFTER the check, and
/// that is the rest of this test: an accepted name must reach the
/// artifact byte for byte (a normalizing or truncating copy would
/// render two distinct volumes alike, which is rule 5), it must
/// never collide with the unforgeable sentinel, and the two
/// construction paths — validating and already-validated — must
/// produce the same value, which is what lets `checked_volume` hand
/// a name to `Volume::from_checked` with no fallback.
#[test]
fn the_sim_volume_alphabet_agrees_with_granary_core() {
    let long = "a".repeat(63);
    let too_long = "a".repeat(64);
    let names = [
        "demo",
        "d",
        "0",
        "vol-1",
        "a-b-c",
        "9-9",
        "",
        "DEMO",
        "demo.example",
        "demo_1",
        "-demo",
        "demo-",
        "a b",
        "demo\nx",
        "vol=x",
        "a/b",
        Volume::REJECTED,
        long.as_str(),
        too_long.as_str(),
    ];
    for name in names {
        let checked = VolumeName::from_bytes(name.as_bytes());
        let vol = Volume::new(name);
        assert_eq!(
            vol.is_some(),
            checked.is_ok(),
            "the sim and granary-core disagree about {name:?}"
        );
        if let (Some(vol), Ok(checked)) = (vol, checked) {
            assert_eq!(
                vol.as_str(),
                name,
                "an accepted name must reach the artifact unchanged"
            );
            assert!(
                !vol.is_rejected(),
                "an accepted name must not collide with the sentinel: {name:?}"
            );
            assert_eq!(
                vol,
                Volume::from_checked(&checked),
                "the two construction paths disagree about {name:?}"
            );
        }
    }
}

// ------------------------------------------------- the fault set

#[test]
fn fail_refuses_the_operation_and_nothing_lands() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::just(Fault::Fail(0)));
    assert!(pends_once(store.put_root(VOL, 1, b"a root".to_vec())).is_err());
    assert_eq!(
        pends_once(store.get_root(VOL, 1)),
        Ok(None),
        "a refused put must leave nothing behind"
    );
}

/// The distinction from [`Fault::Fail`] is the whole reason this
/// variant exists, and it is NOT visible in the error: both report
/// failure, and the artifact renders both as `failed(injected)`. It
/// is visible only in the STORE, which is what this asserts — two
/// worlds, identical but for the injection, read back through a
/// fault-free handle.
#[test]
fn land_but_report_failure_applies_the_write_and_still_errors() {
    let bytes = b"a root that landed anyway".to_vec();

    let landing = Sim::new();
    let a = landing.node(0, Faults::just(Fault::LandButReportFailure(0)));
    assert!(pends_once(a.put_root(VOL, 1, bytes.clone())).is_err());

    let refusing = Sim::new();
    let b = refusing.node(0, Faults::just(Fault::Fail(0)));
    assert!(pends_once(b.put_root(VOL, 1, bytes.clone())).is_err());

    let reader = landing.node(1, Faults::none());
    assert_eq!(
        pends_once(reader.get_root(VOL, 1)),
        Ok(Some(bytes)),
        "LandButReportFailure must leave the root at the seq"
    );
    let other = refusing.node(1, Faults::none());
    assert_eq!(
        pends_once(other.get_root(VOL, 1)),
        Ok(None),
        "Fail must leave nothing — otherwise the two faults are one fault"
    );
}

/// The probe is `commit`'s one read-back after a failed `put_root`.
/// Failing it reaches the arm that returns
/// `PublishError::ProbeUnresolved`, carrying both the put's own
/// error and the probe's — and the scoping matters as much as the
/// failure: a `get_root` before any `put_root` failure is the
/// HEAD read, and failing that would stop a publish before it ever
/// reached commit.
#[test]
fn fail_probe_fails_the_get_root_that_follows_a_failed_put_root() {
    let sim = Sim::new();
    let store = sim.node(
        0,
        Faults::none().with(Fault::Fail(0)).with(Fault::FailProbe),
    );
    assert_eq!(
        pends_once(store.put_root(VOL, 1, b"r".to_vec())),
        Err(injected()),
        "the put_root's own injected failure"
    );
    assert_eq!(
        pends_once(store.get_root(VOL, 1)),
        Err(injected_probe()),
        "the probe after a failed put_root must fail too — and with its OWN message, or \
         `commit`'s promise to carry both the put's error and the probe's own is \
         unassertable"
    );

    let untouched = sim.node(1, Faults::just(Fault::FailProbe));
    assert_eq!(
        pends_once(untouched.get_root(VOL, 1)),
        Ok(None),
        "a get_root before any put_root failure is the head read, not the probe"
    );
}

/// Pause the failed PUT at trace publication and check that the probe is already armed.
#[test]
fn failed_put_root_arms_probe_before_recording() {
    use granary_client::{SyncRuntime, TokioSyncRuntime};
    use std::time::Duration;

    let sim = Sim::new();
    let store = sim.node(0, Faults::just(Fault::Fail(0)).with(Fault::FailProbe));
    std::thread::scope(|scope| {
        let trace = lock(&sim.world.trace);
        let writer = scope.spawn(|| pends_once(store.put_root(VOL, 1, vec![1])));
        // Consuming Fail(0) signals that the writer reached the failure path.
        // The trace lock prevents it from publishing the failure while we check.
        let deadline = TokioSyncRuntime.now() + Duration::from_secs(5);
        let remaining = loop {
            let remaining = store.unfired_faults();
            if remaining == [Fault::FailProbe] || TokioSyncRuntime.now() >= deadline {
                break remaining;
            }
            std::thread::yield_now();
        };
        let armed = store.put_root_failed.load(Ordering::Relaxed);
        drop(trace);
        assert_eq!(writer.join().unwrap(), Err(injected()));
        assert_eq!(
            remaining,
            [Fault::FailProbe],
            "the writer reached its fault"
        );
        assert!(
            armed,
            "the probe must be armed before publishing the failed PUT"
        );
    });
}

/// [`Fault::FailFrom`] refuses operations at and past the threshold
/// while the handle stays live.
#[test]
fn fail_from_refuses_every_operation_at_or_past_the_index_without_crashing() {
    let sim = Sim::new();
    let (digest, bin) = a_bin();
    let store = sim.node(0, Faults::just(Fault::FailFrom(1)));

    assert_eq!(
        pends_once(store.put_bin(&digest, bin)),
        Ok(true),
        "before the threshold, ordinary"
    );
    assert!(
        pends_once(store.put_root(VOL, 1, b"r".to_vec())).is_err(),
        "at the threshold, refused"
    );
    assert!(
        pends_once(store.get_root(VOL, 1)).is_err(),
        "past the threshold, still refused"
    );
    assert!(
        !store.crashed(),
        "FailFrom is a standing refusal, not a crash-and-poison"
    );
}

/// The release point, pinned at both edges. The caller is told the
/// PUT failed; the root is absent through exactly `release_after`
/// later store operations and present from the next one on — which is
/// what separates a deferral from [`Fault::LandButReportFailure`]
/// (present at the first read) and from [`Fault::Fail`] (never
/// present). The release is recorded under the issuing node, ahead of
/// the operation it was applied in front of.
#[test]
fn defer_put_reports_failure_and_lands_only_at_its_release_point() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::DeferPut {
            at: 0,
            release_after: 2,
        }),
    );
    let bytes = b"a held root".to_vec();
    assert_eq!(
        pends_once(writer.put_root(VOL, 1, bytes.clone())),
        Err(injected()),
        "the caller must be told the PUT failed"
    );
    let reader = sim.node(1, Faults::none());
    let reads: Vec<Option<Vec<u8>>> = (0..3)
        .map(|_| {
            pends_once(reader.get_root(VOL, 1))
                .unwrap_or_else(|e| panic!("a fault-free read failed: {e}"))
        })
        .collect();
    assert_eq!(
        reads,
        vec![None, None, Some(bytes)],
        "absent through release_after = 2 later operations, present from the third"
    );
    let rendered: Vec<String> = sim
        .trace()
        .render()
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let words: Vec<&str> = rendered
        .iter()
        .map(|l| l.split(' ').nth(1).unwrap_or_default())
        .collect();
    assert_eq!(
        words,
        [
            "put-root",
            "get-root",
            "get-root",
            "release-root",
            "get-root"
        ],
        "{rendered:#?}"
    );
    assert!(
        rendered
            .first()
            .is_some_and(|l| l.starts_with("n0 ") && l.ends_with("-> failed(deferred)")),
        "{rendered:#?}"
    );
    assert!(
        rendered
            .get(3)
            .is_some_and(|l| l.starts_with("n0 ") && l.ends_with("-> no-answer")),
        "the release is recorded under the issuing node, as landed: {rendered:#?}"
    );
    assert_eq!(
        (writer.store_ops(), reader.store_ops()),
        (1, 3),
        "a release is not an operation either node issued"
    );
    let artifact = sim.trace().render();
    assert!(
        artifact.lines().any(|line| line.contains(" release-root ")
            && line.ends_with(" release-of=0 effect=created -> no-answer")),
        "the landed release must name its invocation and carry no answer: {artifact}"
    );
}

/// Create-only at release: a held write whose seq was taken meanwhile
/// is REFUSED, the occupant stays, and the artifact says so. An
/// implementation that released with an overwriting insert would
/// leave the held bytes at the seq and fail the read below.
#[test]
fn a_released_write_never_overwrites_and_its_refusal_is_recorded() {
    let sim = Sim::new();
    let late = sim.node(
        0,
        Faults::just(Fault::DeferPut {
            at: 0,
            release_after: 1,
        }),
    );
    assert!(pends_once(late.put_root(VOL, 1, b"late".to_vec())).is_err());
    let other = sim.node(1, Faults::none());
    assert_eq!(
        pends_once(other.put_root(VOL, 1, b"first".to_vec())),
        Ok(()),
        "the held write has not landed yet, so the seq is free"
    );
    assert_eq!(
        pends_once(other.get_root(VOL, 1)),
        Ok(Some(b"first".to_vec())),
        "the late write must not overwrite the root that landed first"
    );
    let release: Vec<Entry> = sim
        .trace()
        .entries()
        .iter()
        .filter(|e| matches!(e.op, Op::ReleaseRoot { .. }))
        .cloned()
        .collect();
    assert_eq!(
        release
            .iter()
            .map(|e| (e.node, e.effect))
            .collect::<Vec<_>>(),
        vec![(0, Some(StoreEffect::Refused(TraceError::AlreadyExists)))],
        "exactly one release, by node 0, refused"
    );
    let artifact = sim.trace().render();
    assert!(
        artifact.lines().any(|line| line.contains(" release-root ")
            && line.ends_with(" release-of=0 effect=refused(already-exists) -> no-answer")),
        "the refused release must name its invocation and carry no answer: {artifact}"
    );
}

/// On anything but a `put_root` the deferral is a plain refusal: a
/// hint write under it applies nothing, now or later.
#[test]
fn defer_put_on_another_write_is_a_plain_refusal() {
    let sim = Sim::new();
    let store = sim.node(
        0,
        Faults::just(Fault::DeferPut {
            at: 0,
            release_after: 0,
        }),
    );
    assert_eq!(pends_once(store.write_hint(VOL, 1)), Err(injected()));
    let reader = sim.node(1, Faults::none());
    assert!(matches!(
        pends_once(reader.read_hint(VOL, None)),
        Ok(HintRead::Missing)
    ));
    assert!(
        !sim.trace()
            .entries()
            .iter()
            .any(|e| matches!(e.op, Op::ReleaseRoot { .. })),
        "nothing was held, so nothing is released"
    );
}

/// The oracle is the CHECK, not the run: reads through
/// [`Sim::oracle`] mid-run neither count toward a held write's release
/// point nor trigger its release. Two worlds run the same writer and
/// the same run reader; one of them also has the oracle read the seq
/// before every run operation. The run's own entries must be
/// identical in both — the release at the same boundary — and the
/// oracle must see the seq empty until the run released the write.
#[test]
fn a_mid_run_oracle_read_does_not_change_when_a_held_write_lands() {
    let run = |oracle_reads: bool| -> (Vec<String>, Vec<Option<Vec<u8>>>) {
        let sim = Sim::new();
        let writer = sim.node(
            0,
            Faults::just(Fault::DeferPut {
                at: 0,
                release_after: 2,
            }),
        );
        assert!(pends_once(writer.put_root(VOL, 1, b"held".to_vec())).is_err());
        let reader = sim.node(1, Faults::none());
        let oracle = sim.oracle();
        let mut seen_by_oracle = Vec::new();
        for _ in 0..3 {
            if oracle_reads {
                for _ in 0..3 {
                    seen_by_oracle.push(
                        pends_once(oracle.get_root(VOL, 1))
                            .unwrap_or_else(|e| panic!("the oracle read failed: {e}")),
                    );
                }
            }
            let _ = pends_once(reader.get_root(VOL, 1));
        }
        if oracle_reads {
            seen_by_oracle.push(
                pends_once(oracle.get_root(VOL, 1))
                    .unwrap_or_else(|e| panic!("the oracle read failed: {e}")),
            );
        }
        let run_entries = sim
            .trace()
            .entries()
            .iter()
            .filter(|e| e.node != Sim::ORACLE_NODE)
            .map(|e| format!("n{} {} -> {}", e.node, e.op, e.outcome))
            .collect();
        (run_entries, seen_by_oracle)
    };
    let (without, _) = run(false);
    let (with, seen) = run(true);
    assert_eq!(
        with, without,
        "mid-run oracle reads moved the release of the held write"
    );
    assert_eq!(
        seen,
        [vec![None; 9], vec![Some(b"held".to_vec())]].concat(),
        "nine oracle reads before the run's third operation must see the seq empty, and the \
         read after it must see the released root"
    );
    let reader_reads: Vec<&str> = without
        .iter()
        .filter(|l| l.starts_with("n1 "))
        .map(|l| l.rsplit(" -> ").next().unwrap_or_default())
        .collect();
    assert_eq!(
        reader_reads,
        ["absent", "absent", "ok"],
        "the premise: the run releases the held write before its third read acts"
    );
}

/// The reserved indices name the check and the operator in the
/// artifact; a publisher handed one would be indistinguishable from
/// them, and the oracle one would also stop counting toward releases.
#[test]
#[should_panic(expected = "is reserved")]
fn a_publisher_cannot_take_the_oracle_index() {
    let _ = Sim::new().node(Sim::ORACLE_NODE, Faults::none());
}

/// See [`a_publisher_cannot_take_the_oracle_index`].
#[test]
#[should_panic(expected = "is reserved")]
fn a_publisher_cannot_take_the_admin_index() {
    let _ = Sim::new().node(Sim::ADMIN_NODE, Faults::none());
}

// ------------------------------------------------- the admin handle

/// The operator's reach, which no `put_root` caller has: seq 0 and
/// `u64::MAX` can be planted, listed and deleted, while `max_seq` keeps
/// refusing both as heads. A plant is create-only; a delete reports
/// whether it removed anything; every call is recorded under
/// [`Sim::ADMIN_NODE`] and none is a store operation.
#[test]
fn admin_plants_lists_and_deletes_any_seq_outside_the_seam() {
    let sim = Sim::new();
    let admin = sim.admin();
    let vol = crate::scenario::volume();
    for seq in [0, 5, u64::MAX] {
        assert!(admin.plant_root(&vol, seq, format!("planted {seq}").into_bytes()));
    }
    assert!(
        !admin.plant_root(&vol, 5, b"a second plant".to_vec()),
        "a plant is create-only"
    );
    assert_eq!(admin.root_seqs(&vol), vec![0, 5, u64::MAX]);

    let reader = sim.node(1, Faults::none());
    assert_eq!(
        pends_once(reader.get_root(VOL, 5)),
        Ok(Some(b"planted 5".to_vec())),
        "the refused second plant left the first in place"
    );
    assert_eq!(
        pends_once(reader.max_seq(VOL)),
        Ok(Some(5)),
        "0 and u64::MAX are never a head"
    );
    assert_eq!(
        pends_once(reader.get_root(VOL, u64::MAX)),
        Ok(Some(format!("planted {}", u64::MAX).into_bytes()))
    );

    assert!(admin.delete_root(&vol, 5));
    assert!(!admin.delete_root(&vol, 5), "nothing left to delete");
    assert_eq!(pends_once(reader.max_seq(VOL)), Ok(None));
    assert!(admin.delete_root(&vol, 0));
    assert!(admin.delete_root(&vol, u64::MAX));
    assert_eq!(admin.root_seqs(&vol), Vec::<u64>::new());

    let trace = sim.trace();
    let admin_entries: Vec<(&Op, Outcome)> = trace
        .entries()
        .iter()
        .filter(|e| e.node == Sim::ADMIN_NODE)
        .map(|e| (&e.op, e.outcome.clone()))
        .collect();
    assert_eq!(admin_entries.len(), 10, "{}", trace.render());
    assert!(
        admin_entries
            .iter()
            .all(|(op, _)| !crate::scenario::is_store_op(op)),
        "an admin call is never a store operation"
    );
    assert_eq!(reader.store_ops(), 4);
}

/// Admin calls do not move a held write's release point: only store
/// operations count. A driver that inspects the world between runs
/// must not change WHEN a deferred PUT lands.
#[test]
fn admin_calls_do_not_advance_a_held_release() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::DeferPut {
            at: 0,
            release_after: 0,
        }),
    );
    assert!(pends_once(writer.put_root(VOL, 1, b"held".to_vec())).is_err());
    let admin = sim.admin();
    let vol = crate::scenario::volume();
    for _ in 0..3 {
        assert_eq!(admin.root_seqs(&vol), Vec::<u64>::new(), "still held");
    }
    let reader = sim.node(1, Faults::none());
    assert_eq!(
        pends_once(reader.get_root(VOL, 1)),
        Ok(Some(b"held".to_vec())),
        "released before the next STORE operation acts"
    );
    assert_eq!(admin.root_seqs(&vol), vec![1]);
}

// ------------------------------------------------- the sweep range

/// The operation count is DATA-DEPENDENT — change the fixture and it
/// moves — so a sweep discovers its own range from
/// [`SimStore::store_ops`] rather than hard-coding one. The literals
/// below are THIS fixture's measured counts, asserted here (and
/// nowhere else) so that a change to the publish flow's operation
/// sequence shows up as one failing test rather than silently
/// re-scoping every sweep that was written against it.
#[test]
fn a_publish_and_a_republish_have_discoverable_operation_counts() {
    let sim = Sim::new();
    let one = seed_tree(&sim, ONE);
    let two = seed_tree(&sim, TWO);

    let first = publish_on(&sim, 0, Faults::none(), one, Policy::default());
    let (first_ops, first) = (first.ops, first.outcome);
    assert!(first.is_ok(), "first publish: {:?}", first.err());
    let dedup = publish_on(&sim, 1, Faults::none(), one, Policy::default());
    let (dedup_ops, dedup) = (dedup.ops, dedup.outcome);
    assert!(dedup.is_ok(), "dedup-only republish: {:?}", dedup.err());
    let delta = publish_on(&sim, 2, Faults::none(), two, Policy::default());
    let (delta_ops, delta) = (delta.ops, delta.outcome);
    assert!(delta.is_ok(), "delta republish: {:?}", delta.err());

    // A first publish: max_seq, put_bin, put_meta ×3 (shard, bin
    // table, index), put_meta (sheaf), put_root, write_hint.
    assert_eq!(first_ops, 8, "a first publish of this fixture");
    // A dedup-only republish: five reads to resolve and verify the
    // head it is extending, then only the sheaf and the root — the
    // binmap is reused wholesale, not rebuilt.
    assert_eq!(dedup_ops, 8, "a dedup-only republish of this fixture");
    // A delta republish pays the same five reads AND rebuilds the
    // binmap (bin, shard, bin table, index), so it is the longest of
    // the three.
    assert_eq!(delta_ops, 12, "a delta republish of this fixture");
    assert!(
        delta_ops > first_ops,
        "a republish reads the head it extends, so a delta costs more than a first publish"
    );
}

/// The suspension test above proves the MECHANISM; this proves the
/// EFFECT. Two publishers driven by one scheduler must actually
/// interleave through the fakes — if the operations were
/// ready-shaped, the first publisher polled would run to completion
/// before the second was polled at all, and every concurrency
/// scenario built on this store would pass without a race ever
/// happening.
///
/// One pinned seed, which is a FIXTURE check and not a licence to
/// single-seed a race: the scheduler's own docs measure ~7% of seeds
/// producing a fully segregated schedule, so a scenario asserting a
/// race property sweeps seeds instead.
#[test]
fn two_publishers_interleave_through_the_fakes() {
    let sim = Sim::new();
    let root = seed_tree(&sim, ONE);
    let tasks: Vec<Task<Published>> = vec![
        Box::pin(publish_with(
            sim.node(0, Faults::none()),
            root,
            Policy::default(),
        )),
        Box::pin(publish_with(
            sim.node(1, Faults::none()),
            root,
            Policy::default(),
        )),
    ];
    let results = Scheduler::new(42).run(tasks);
    assert_eq!(results.len(), 2);

    let nodes: Vec<u32> = sim.trace().entries().iter().map(|e| e.node).collect();
    assert!(!nodes.is_empty(), "the run recorded nothing");
    let handoffs = nodes.windows(2).filter(|w| w.first() != w.last()).count();
    assert!(
        handoffs > 1,
        "the schedule is segregated by publisher — the fakes gave it nowhere to \
         interleave: {nodes:?}"
    );
}

// ------------------------------------------------- the oracle

#[test]
fn a_completed_publish_resolves_through_the_oracle() {
    let sim = Sim::new();
    let root = seed_tree(&sim, ONE);
    let summary = publish_on(&sim, 0, Faults::none(), root, Policy::default()).outcome;
    assert!(summary.is_ok(), "{:?}", summary.err());

    let (resolved, objects) = resolve_collecting(&sim).expect("a committed volume resolves");
    assert_eq!(resolved.seq, 1);
    assert_eq!(resolved.doc.manifest_root, root);
    assert_eq!(
        objects.len(),
        resolved.entries.len(),
        "every mapped object came back out of its bin"
    );
}

/// Most crash points are before the root CAS, and they all leave the
/// head exactly where it was — which is why `NoHead` is an outcome
/// and not a panic.
#[test]
fn a_crash_before_the_root_leaves_the_volume_with_no_head() {
    let sim = Sim::new();
    let root = seed_tree(&sim, ONE);
    let summary = publish_on(
        &sim,
        0,
        Faults::just(Fault::CrashAt(0)),
        root,
        Policy::default(),
    )
    .outcome;
    assert!(
        summary.is_err(),
        "a crashed publish must not report success"
    );
    assert!(
        matches!(resolve(&sim), Err(ResolveError::NoHead)),
        "a crash at the first operation leaves no head at all"
    );
}

/// A named occurrence counts only calls of the named operation.
#[test]
fn named_fault_matches_operation_and_occurrence() {
    let sim = Sim::new();
    let store = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::PutRoot,
            occurrence: 1,
            effect: StoreFault::LoseRequest,
        }),
    );
    assert_eq!(pends_once(store.put_root(VOL, 1, vec![1])), Ok(()));
    assert_eq!(pends_once(store.get_root(VOL, 1)), Ok(Some(vec![1])));
    assert_eq!(pends_once(store.put_root(VOL, 2, vec![2])), Err(injected()));
    assert_eq!(pends_once(store.get_root(VOL, 2)), Ok(None));
    assert!(store.unfired_faults().is_empty());
}

/// Reaching a different operation and a different occurrence cannot satisfy the plan.
#[test]
fn unused_faults_include_unreached_occurrences() {
    let sim = Sim::new();
    let unfired = Fault::On {
        op: StoreOp::GetRoot,
        occurrence: 1,
        effect: StoreFault::LoseAnswer,
    };
    let store = sim.node(0, Faults::just(unfired).with(Fault::Fail(4)));
    assert_eq!(pends_once(store.get_root(VOL, 1)), Ok(None));
    assert_eq!(store.unfired_faults(), vec![Fault::Fail(4), unfired]);
}

/// The original and the retry both execute, with the original executing last.
#[test]
fn delayed_first_hint_write_lands_after_its_retry() {
    let sim = Sim::new();
    let reader = sim.node(1, Faults::none());
    assert_eq!(
        pends_once(reader.read_hint(VOL, None)),
        Ok(HintRead::Missing)
    );
    let store = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::WriteHint,
            occurrence: 0,
            effect: StoreFault::DelayRequest { release_after: 2 },
        }),
    );
    assert_eq!(pends_once(store.write_hint(VOL, 7)), Err(injected()));
    assert_eq!(pends_once(store.write_hint(VOL, 8)), Ok(()));
    assert_eq!(
        pends_once(reader.read_hint(VOL, None)),
        Ok(HintRead::Current {
            seq: 8,
            token: HintToken("1".to_owned()),
        }),
        "the retry is the only write to take effect before the release boundary"
    );
    assert!(matches!(
        pends_once(reader.read_hint(VOL, None)),
        Ok(HintRead::Current { seq: 7, token }) if token == HintToken("2".to_owned())
    ));
    assert!(store.unfired_faults().is_empty());
    let trace = sim.trace();
    assert_eq!(
        crate::scenario::store_ops(&trace, 0).len(),
        usize::try_from(store.store_ops()).unwrap(),
        "the delayed hint release must not count as an invocation"
    );
    assert_eq!(
        crate::scenario::handoffs(&trace),
        2,
        "the delayed hint release between two reads must not switch the issuing node"
    );
    assert!(
        trace
            .render()
            .contains("n0 write-hint vol=sim-vol seq=7 release-of=1 effect=rewritten -> no-answer"),
        "the delayed hint rewrites the hint and links back to the first invocation"
    );
}

/// Two held writes survive their issuer's crash and land in order at the same boundary.
#[test]
fn held_hints_release_in_order_after_issuer_crashes() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::WriteHint,
            occurrence: 0,
            effect: StoreFault::DelayRequest { release_after: 2 },
        })
        .with(Fault::On {
            op: StoreOp::WriteHint,
            occurrence: 1,
            effect: StoreFault::DelayRequest { release_after: 1 },
        })
        .with(Fault::CrashAt(2)),
    );
    assert_eq!(pends_once(writer.write_hint(VOL, 7)), Err(injected()));
    assert_eq!(pends_once(writer.write_hint(VOL, 8)), Err(injected()));
    assert_eq!(pends_once(writer.write_hint(VOL, 9)), Err(injected()));
    assert!(writer.crashed());
    assert!(writer.unfired_faults().is_empty());
    let oracle = sim.oracle();
    assert_eq!(
        pends_once(oracle.read_hint(VOL, None)),
        Ok(HintRead::Missing),
        "neither write has landed by the end of the crash operation"
    );

    let fail = Fault::Fail(0);
    let reader = sim.node(1, Faults::just(fail));
    assert!(matches!(
        pends_once(reader.put_root("bad/name", 1, vec![1])),
        Err(RootStoreError::InvalidVolume { .. })
    ));
    assert_eq!(reader.unfired_faults(), [fail]);
    assert_eq!(
        pends_once(oracle.read_hint(VOL, None)),
        Ok(HintRead::Current {
            seq: 8,
            token: HintToken("2".to_owned()),
        }),
        "the malformed request advances the queue before validation and both writes land in order"
    );
}

/// A collision leaves the competing bytes at the create-only key.
#[test]
fn conditional_create_collision_preserves_the_competing_root() {
    let sim = Sim::new();
    let store = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::PutRoot,
            occurrence: 0,
            effect: StoreFault::Collision,
        }),
    );
    assert_eq!(
        pends_once(store.put_root(VOL, 1, b"ours".to_vec())),
        Err(RootStoreError::AlreadyExists)
    );
    let foreign = pends_once(store.get_root(VOL, 1)).unwrap().unwrap();
    assert_eq!(foreign, b"foreign");
    assert!(sim.trace().entries().iter().any(|entry| {
        entry.node == Sim::ADMIN_NODE
            && matches!(&entry.op, Op::AdminPlantRoot { seq: 1, .. })
            && entry.outcome == Outcome::Ok
    }));
    assert!(store.unfired_faults().is_empty());
}

/// A collision at an occupied key has no effect or synthetic admin trace entry.
#[test]
fn occupied_root_leaves_collision_unfired() {
    let sim = Sim::new();
    let fault = Fault::On {
        op: StoreOp::PutRoot,
        occurrence: 0,
        effect: StoreFault::Collision,
    };
    let store = sim.node(0, Faults::just(fault));
    let admin = sim.admin();
    let volume = crate::scenario::volume();
    assert!(admin.plant_root(&volume, 1, vec![1]));
    assert_eq!(
        pends_once(store.put_root(VOL, 1, vec![2])),
        Err(RootStoreError::AlreadyExists)
    );
    assert_eq!(store.unfired_faults(), [fault]);
    assert_eq!(pends_once(sim.oracle().get_root(VOL, 1)), Ok(Some(vec![1])));

    assert!(!admin.plant_root(&volume, 1, vec![3]));
    let trace = sim.trace();
    let plants: Vec<_> = trace
        .entries()
        .iter()
        .filter_map(|entry| {
            if let Op::AdminPlantRoot { addr, .. } = &entry.op {
                Some((*addr, entry.outcome.clone()))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        plants,
        [
            (Address::new(*GrainId::of(&[1]).digest()), Outcome::Ok),
            (
                Address::new(*GrainId::of(&[3]).digest()),
                Outcome::Failed(TraceError::AlreadyExists)
            ),
        ],
        "only explicit admin calls are recorded when the collision cannot plant a root"
    );
}

/// A write that runs out of space leaves a previously written object readable.
#[test]
fn full_store_changes_no_bytes() {
    let sim = Sim::new();
    let store = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::PutBin,
            occurrence: 1,
            effect: StoreFault::Full,
        }),
    );
    let (digest, bin) = a_bin();
    assert_eq!(pends_once(store.put_bin(&digest, bin)), Ok(true));
    let new_bin = vec![9];
    let new_id = GrainId::of(&new_bin);
    assert_eq!(
        pends_once(store.put_bin(new_id.digest(), new_bin)),
        Err(RootStoreError::Backend("store full".to_owned()))
    );
    assert_eq!(
        pends_once(store.get_bin_range(new_id.digest(), 0, 1)),
        Err(RootStoreError::NotFound)
    );
    assert_eq!(
        pends_once(store.get_bin_range(&digest, 0, 4)),
        Ok(vec![0, 1, 2, 3])
    );
    assert!(store.unfired_faults().is_empty());
    assert!(
        sim.trace()
            .render()
            .lines()
            .any(|line| line.contains(" put-bin ")
                && line.ends_with(" effect=refused(store-full) -> failed(store-full)")),
        "the caller and the artifact both see the store-full refusal"
    );
}

/// Zero additional yields leave the reply and artifact unchanged and the fault unfired.
#[test]
fn zero_poll_answer_delay_stays_unfired() {
    let fault = Fault::On {
        op: StoreOp::GetRoot,
        occurrence: 0,
        effect: StoreFault::DelayAnswer { polls: 0 },
    };
    let ordinary = Sim::new();
    let scheduled = Sim::new();
    let stored = scheduled.node(0, Faults::just(fault));
    for sim in [&ordinary, &scheduled] {
        assert!(
            sim.admin()
                .plant_root(&crate::scenario::volume(), 1, vec![1])
        );
    }
    assert_eq!(
        pends_once(ordinary.node(0, Faults::none()).get_root(VOL, 1)),
        Ok(Some(vec![1]))
    );
    assert_eq!(pends_once(stored.get_root(VOL, 1)), Ok(Some(vec![1])));
    assert_eq!(scheduled.trace().render(), ordinary.trace().render());
    assert_eq!(stored.unfired_faults(), [fault]);
}

/// The simulated caller times out while a successful create's answer is delayed.
#[test]
fn slow_create_is_durable_past_the_caller_deadline() {
    use crate::sync_runtime::SimSyncRuntime;
    use granary_client::{SyncRuntime, TokioSyncRuntime};
    use std::time::Duration;

    let sim = Sim::new();
    let store = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::PutRoot,
            occurrence: 0,
            effect: StoreFault::DelayAnswer { polls: 10 },
        }),
    );
    let runtime = SimSyncRuntime::new(TokioSyncRuntime.now());
    let (answer, _) = runtime
        .run(1, 100, async {
            runtime
                .timeout_at(
                    runtime.now() + Duration::from_millis(5),
                    store.put_root(VOL, 1, b"root".to_vec()),
                )
                .await
        })
        .unwrap();
    assert!(
        answer.is_err(),
        "the caller deadline elapsed before the reply"
    );
    assert_eq!(
        pends_once(store.get_root(VOL, 1)),
        Ok(Some(b"root".to_vec()))
    );
    assert!(
        sim.trace()
            .render()
            .lines()
            .any(|line| line.contains(" put-root ")
                && line.ends_with(" effect=created -> no-answer")),
        "the caller left without an answer and the create stayed durable"
    );
    assert!(store.unfired_faults().is_empty());
}

/// Delivery can move past a read without moving the invocation or adding a handoff.
#[test]
fn delayed_answer_records_delivery_order() {
    let history = |read_before_delivery| {
        let sim = Sim::new();
        let reader = sim.node(1, Faults::none());
        let writer = sim.node(
            0,
            Faults::just(Fault::On {
                op: StoreOp::PutRoot,
                occurrence: 0,
                effect: StoreFault::DelayAnswer { polls: 2 },
            }),
        );
        assert_eq!(pends_once(reader.get_root(VOL, 1)), Ok(None));
        let mut put = pin!(writer.put_root(VOL, 1, vec![1]));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..3 {
            assert!(put.as_mut().poll(&mut cx).is_pending());
        }
        let read = || assert_eq!(pends_once(reader.get_root(VOL, 1)), Ok(Some(vec![1])));
        if read_before_delivery {
            read();
        }
        assert_eq!(put.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        if !read_before_delivery {
            read();
        }
        read();
        assert!(writer.unfired_faults().is_empty());
        sim.trace()
    };
    let early = history(false);
    let late = history(true);
    assert_ne!(early.render(), late.render(), "delivery moved past a read");
    for (trace, position) in [(&early, 2), (&late, 3)] {
        let artifact = trace.render();
        assert_eq!(
            artifact.lines().nth(position),
            Some("n0 deliver-answer answer-of=1 -> ok")
        );
        assert!(
            artifact
                .lines()
                .nth(1)
                .unwrap()
                .ends_with("effect=created -> no-answer")
        );
        assert_eq!(crate::scenario::store_ops(trace, 0).len(), 1);
        assert_eq!(crate::scenario::handoffs(trace), 2);
        assert_eq!(crate::scenario::held_puts(trace), 0);
    }
}

/// An overlapping read can use the store while a refusal is still pending.
#[test]
fn delayed_refusal_arms_probe_only_on_delivery() {
    for deliver in [false, true] {
        let sim = Sim::new();
        let store = sim.node(
            0,
            Faults::just(Fault::On {
                op: StoreOp::PutRoot,
                occurrence: 0,
                effect: StoreFault::DelayAnswer { polls: 2 },
            })
            .with(Fault::FailProbe),
        );
        assert!(
            sim.admin()
                .plant_root(&crate::scenario::volume(), 1, vec![1])
        );
        {
            let mut put = pin!(store.put_root(VOL, 1, vec![2]));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..3 {
                assert!(put.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(pends_once(store.get_root(VOL, 1)), Ok(Some(vec![1])));
            if deliver {
                assert_eq!(
                    put.as_mut().poll(&mut cx),
                    Poll::Ready(Err(RootStoreError::AlreadyExists))
                );
            }
        }
        if deliver {
            assert_eq!(pends_once(store.get_root(VOL, 1)), Err(injected_probe()));
            assert!(store.unfired_faults().is_empty());
        } else {
            assert_eq!(pends_once(store.get_root(VOL, 1)), Ok(Some(vec![1])));
            assert_eq!(store.unfired_faults(), [Fault::FailProbe]);
        }
        let trace = sim.trace();
        let deliveries: Vec<_> = trace
            .entries()
            .iter()
            .filter_map(|entry| match entry.op {
                Op::DeliverAnswer { answer_of } => Some((answer_of, entry.outcome.clone())),
                _ => None,
            })
            .collect();
        if deliver {
            assert_eq!(
                deliveries,
                [(1, Outcome::Failed(TraceError::AlreadyExists))]
            );
        } else {
            assert!(deliveries.is_empty());
        }
    }
}

/// The same injected caller error can hide an executed read.
#[test]
fn lost_read_request_and_answer_have_different_effects() {
    let artifacts = [StoreFault::LoseRequest, StoreFault::LoseAnswer].map(|effect| {
        let sim = Sim::new();
        assert!(
            sim.admin()
                .plant_root(&crate::scenario::volume(), 1, vec![1])
        );
        let store = sim.node(
            0,
            Faults::just(Fault::On {
                op: StoreOp::GetRoot,
                occurrence: 0,
                effect,
            }),
        );
        assert_eq!(pends_once(store.get_root(VOL, 1)), Err(injected()));
        assert!(store.unfired_faults().is_empty());
        sim.trace().render()
    });
    assert_ne!(
        artifacts[0], artifacts[1],
        "only the second read reached the store"
    );
    for (artifact, effect) in artifacts.iter().zip(["none", "read"]) {
        assert_eq!(
            artifact.lines().nth(1).unwrap(),
            format!("n0 get-root vol=sim-vol seq=1 effect={effect} -> failed(injected)")
        );
    }
}

/// Readback distinguishes an equal-body hint overwrite from a refused write.
#[test]
fn equal_hint_write_changes_token_when_answer_is_lost() {
    let sim = Sim::new();
    let store = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::WriteHint,
            occurrence: 1,
            effect: StoreFault::LoseRequest,
        })
        .with(Fault::On {
            op: StoreOp::WriteHint,
            occurrence: 2,
            effect: StoreFault::LoseAnswer,
        }),
    );
    assert_eq!(pends_once(store.write_hint(VOL, 1)), Ok(()));
    assert_eq!(pends_once(store.write_hint(VOL, 1)), Err(injected()));
    assert_eq!(pends_once(store.write_hint(VOL, 1)), Err(injected()));
    assert!(matches!(
        pends_once(store.read_hint(VOL, Some(&HintToken("1".to_owned())))),
        Ok(HintRead::Current { seq: 1, token }) if token == HintToken("2".to_owned())
    ));
    assert!(sim.trace().entries().iter().any(|entry| {
        matches!(&entry.op, Op::WriteHint { seq: 1, .. })
            && entry.outcome == Outcome::Failed(TraceError::Injected)
    }));
    assert!(store.unfired_faults().is_empty());
    let artifact = sim.trace().render();
    let writes: Vec<_> = artifact
        .lines()
        .filter(|line| line.contains(" write-hint "))
        .collect();
    assert_eq!(
        writes,
        [
            "n0 write-hint vol=sim-vol seq=1 effect=created -> ok",
            "n0 write-hint vol=sim-vol seq=1 effect=none -> failed(injected)",
            "n0 write-hint vol=sim-vol seq=1 effect=rewritten -> failed(injected)",
        ],
        "equal hint writes with the same caller error must show which one took effect"
    );
}

/// Identical create requests with the same caller error can have different durable effects.
#[test]
fn lost_create_request_and_answer_have_different_effects() {
    for (fault, expected_bytes, expected_effect) in [
        (StoreFault::LoseRequest, None, "none"),
        (StoreFault::LoseAnswer, Some(b"root".to_vec()), "created"),
    ] {
        let sim = Sim::new();
        let store = sim.node(
            0,
            Faults::just(Fault::On {
                op: StoreOp::PutRoot,
                occurrence: 0,
                effect: fault,
            }),
        );
        assert_eq!(
            pends_once(store.put_root(VOL, 1, b"root".to_vec())),
            Err(injected())
        );
        assert_eq!(
            pends_once(sim.oracle().get_root(VOL, 1)),
            Ok(expected_bytes)
        );
        let artifact = sim.trace().render();
        assert!(
            artifact
                .lines()
                .next()
                .unwrap()
                .ends_with(&format!(" effect={expected_effect} -> failed(injected)")),
            "{fault:?} must preserve the caller error and render effect={expected_effect}: {artifact}"
        );
    }
}

/// A lost probe leaves the lost-answer create unresolved for its caller and durable.
#[test]
fn lost_create_with_lost_probe_keeps_the_root() {
    let sim = Sim::new();
    let store = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::PutRoot,
            occurrence: 0,
            effect: StoreFault::LoseAnswer,
        })
        .with(Fault::FailProbe),
    );
    assert_eq!(pends_once(store.put_root(VOL, 1, vec![1])), Err(injected()));
    assert_eq!(pends_once(store.get_root(VOL, 1)), Err(injected_probe()));
    assert_eq!(pends_once(sim.oracle().get_root(VOL, 1)), Ok(Some(vec![1])));
    assert!(store.unfired_faults().is_empty());
}

/// A repeated write is separate store work and survives the issuer's death.
#[test]
fn delivery_repeated_request_survives_crash() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::WriteHint,
            occurrence: 0,
            effect: StoreFault::RepeatRequest { release_after: 1 },
        })
        .with(Fault::CrashAt(1)),
    );
    let reader = sim.node(1, Faults::none());
    let oracle = sim.oracle();
    assert_eq!(pends_once(writer.write_hint(VOL, 7)), Ok(()));
    assert_eq!(pends_once(writer.write_hint(VOL, 8)), Err(injected()));
    assert!(writer.crashed());
    assert_eq!(
        pends_once(oracle.read_hint(VOL, None)),
        Ok(HintRead::Current {
            seq: 7,
            token: HintToken("1".to_owned()),
        }),
        "the copy must wait for its release boundary"
    );
    assert_eq!(
        pends_once(reader.read_hint(VOL, None)),
        Ok(HintRead::Current {
            seq: 7,
            token: HintToken("2".to_owned()),
        }),
        "the store must execute the copy before this read"
    );
    let trace = sim.trace();
    assert_eq!(writer.store_ops(), 2);
    assert_eq!(crate::scenario::handoffs(&trace), 1);
    let [original, crash, oracle_read, copy, read] = trace.entries() else {
        panic!("expected a write, crash, oracle read, release and reader call: {trace}");
    };
    assert_eq!(crate::scenario::store_ops(&trace, 0), [original, crash]);
    assert!(matches!(original.op, Op::WriteHint { seq: 7, .. }));
    assert!(matches!(crash.op, Op::WriteHint { seq: 8, .. }));
    assert_eq!(crash.effect, Some(StoreEffect::None));
    assert_eq!(crash.outcome, Outcome::Failed(TraceError::Injected));
    assert_eq!(copy.op, original.op);
    assert_eq!(copy.node, 0, "the release belongs to the crashed issuer");
    assert!(matches!(oracle_read.op, Op::ReadHint { .. }));
    assert_eq!(oracle_read.node, Sim::ORACLE_NODE);
    assert_eq!(read.op, oracle_read.op);
    assert_eq!(read.node, 1);
    assert_eq!(
        [original, copy].map(|entry| (entry.release_of, entry.effect, entry.outcome.clone())),
        [
            (None, Some(StoreEffect::Created), Outcome::Ok),
            (Some(0), Some(StoreEffect::Rewritten), Outcome::NoAnswer),
        ]
    );
    assert!(writer.unfired_faults().is_empty());
}

/// Replaying a conditional replacement uses the revision from the original request.
#[test]
fn delivery_repeated_replace_checks_original_revision() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::ReplaceNamed,
            occurrence: 0,
            effect: StoreFault::RepeatRequest { release_after: 0 },
        }),
    );
    let reader = sim.node(1, Faults::none());
    assert_eq!(
        pends_once(writer.create_named(NAMED, vec![1])),
        Ok(NamedCreate::Created(NamedRevision(1)))
    );
    assert_eq!(
        pends_once(writer.replace_named(NAMED, NamedRevision(1), vec![2])),
        Ok(NamedRevision(2))
    );
    assert_eq!(
        pends_once(reader.get_named(NAMED)),
        Ok(Some((vec![2], NamedRevision(2))))
    );
    let trace = sim.trace();
    let [_, original, copy, read] = trace.entries() else {
        panic!("expected a create, replacement, release and read: {trace}");
    };
    assert!(matches!(original.op, Op::ReplaceNamed { revision: 1, .. }));
    assert_eq!(copy.op, original.op);
    assert!(matches!(read.op, Op::GetNamed { .. }));
    assert_eq!(
        [original, copy].map(|entry| (entry.release_of, entry.effect, entry.outcome.clone())),
        [
            (None, Some(StoreEffect::Rewritten), Outcome::Ok),
            (
                Some(1),
                Some(StoreEffect::Refused(TraceError::Precondition)),
                Outcome::NoAnswer,
            ),
        ]
    );
    assert_eq!(writer.store_ops(), 2);
    assert!(writer.state().held.is_empty(), "only one copy was queued");
    assert!(writer.unfired_faults().is_empty());
}

/// A refused replacement's copy can commit and leaves the next fault for a real call.
#[test]
fn delivery_repeated_replace_can_commit_after_refusal() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::ReplaceNamed,
            occurrence: 0,
            effect: StoreFault::RepeatRequest { release_after: 1 },
        })
        .with(Fault::On {
            op: StoreOp::ReplaceNamed,
            occurrence: 1,
            effect: StoreFault::LoseRequest,
        }),
    );
    let other = sim.node(1, Faults::none());
    assert_eq!(
        pends_once(writer.replace_named(NAMED, NamedRevision(1), vec![2])),
        Err(RootStoreError::Precondition)
    );
    assert_eq!(
        pends_once(other.create_named(NAMED, vec![1])),
        Ok(NamedCreate::Created(NamedRevision(1)))
    );
    assert_eq!(
        pends_once(other.get_named(NAMED)),
        Ok(Some((vec![2], NamedRevision(2)))),
        "the released copy must commit the original bytes"
    );
    assert_eq!(
        pends_once(writer.replace_named(NAMED, NamedRevision(2), vec![3])),
        Err(injected()),
        "the next real replacement must still hit occurrence 1"
    );
    assert_eq!(
        pends_once(other.get_named(NAMED)),
        Ok(Some((vec![2], NamedRevision(2)))),
        "the replacement whose request was lost must leave the copy's commit intact"
    );
    assert_eq!(writer.store_ops(), 2);
    assert!(writer.unfired_faults().is_empty());

    let trace = sim.trace();
    let [original, _, copy, read, next, readback] = trace.entries() else {
        panic!("expected a refusal, create, release, read, lost request and readback: {trace}");
    };
    assert!(matches!(original.op, Op::ReplaceNamed { revision: 1, .. }));
    assert_eq!(
        (
            original.release_of,
            original.effect,
            original.outcome.clone()
        ),
        (
            None,
            Some(StoreEffect::Refused(TraceError::Precondition)),
            Outcome::Failed(TraceError::Precondition),
        ),
        "the trace must record the original refusal"
    );
    assert_eq!(copy.op, original.op);
    assert_eq!(copy.release_of, Some(0));
    assert_eq!(copy.effect, Some(StoreEffect::Rewritten));
    assert_eq!(copy.outcome, Outcome::NoAnswer);
    assert!(matches!(read.op, Op::GetNamed { .. }));
    assert!(matches!(next.op, Op::ReplaceNamed { revision: 2, .. }));
    assert_eq!(next.effect, Some(StoreEffect::None));
    assert_eq!(next.outcome, Outcome::Failed(TraceError::Injected));
    assert_eq!(readback.op, read.op);
}

/// A repeated answer records two deliveries and leaves no second write for the next call.
#[test]
fn delivery_repeated_answer_executes_write_once() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::WriteHint,
            occurrence: 0,
            effect: StoreFault::RepeatAnswer,
        }),
    );
    let reader = sim.node(1, Faults::none());
    assert_eq!(pends_once(writer.write_hint(VOL, 7)), Ok(()));
    let readback = pends_once(reader.read_hint(VOL, None));
    let trace = sim.trace();
    assert_eq!(
        trace.render(),
        concat!(
            "n0 write-hint vol=sim-vol seq=7 effect=created -> no-answer\n",
            "n0 deliver-answer answer-of=0 -> ok\n",
            "n0 deliver-answer answer-of=0 -> ok\n",
            "n1 read-hint vol=sim-vol effect=read -> ok\n",
        ),
        "expected one write, two deliveries and the reader call"
    );
    assert_eq!(
        readback,
        Ok(HintRead::Current {
            seq: 7,
            token: HintToken("1".to_owned()),
        }),
        "the hint token must reflect one write"
    );
    assert_eq!(writer.store_ops(), 1);
    assert_eq!(crate::scenario::store_ops(&trace, 0).len(), 1);
    assert!(writer.unfired_faults().is_empty());
}

/// Losing a successful replacement's answer leaves one commit and no success delivery.
#[test]
fn delivery_lost_replace_answer_keeps_commit() {
    let sim = Sim::new();
    let writer = sim.node(
        0,
        Faults::just(Fault::On {
            op: StoreOp::ReplaceNamed,
            occurrence: 0,
            effect: StoreFault::LoseAnswer,
        }),
    );
    let reader = sim.node(1, Faults::none());
    assert_eq!(
        pends_once(writer.create_named(NAMED, vec![1])),
        Ok(NamedCreate::Created(NamedRevision(1)))
    );
    assert_eq!(
        pends_once(writer.replace_named(NAMED, NamedRevision(1), vec![2])),
        Err(injected())
    );
    assert_eq!(
        pends_once(sim.oracle().get_named(NAMED)),
        Ok(Some((vec![2], NamedRevision(2))))
    );
    assert_eq!(
        pends_once(writer.replace_named(NAMED, NamedRevision(1), vec![2])),
        Err(RootStoreError::Precondition)
    );
    assert_eq!(
        pends_once(reader.get_named(NAMED)),
        Ok(Some((vec![2], NamedRevision(2)))),
        "the stale retry must leave the lost-answer commit intact"
    );
    let trace = sim.trace();
    let [_, lost, _, refused, readback] = trace.entries() else {
        panic!("expected create, replacement, oracle read, refused retry and reader call: {trace}");
    };
    assert!(matches!(lost.op, Op::ReplaceNamed { revision: 1, .. }));
    assert_eq!(lost.effect, Some(StoreEffect::Rewritten));
    assert_eq!(lost.outcome, Outcome::Failed(TraceError::Injected));
    assert_eq!(refused.op, lost.op);
    assert_eq!(
        refused.effect,
        Some(StoreEffect::Refused(TraceError::Precondition))
    );
    assert_eq!(refused.outcome, Outcome::Failed(TraceError::Precondition));
    assert!(matches!(readback.op, Op::GetNamed { .. }));
    assert_eq!(readback.node, 1);
    assert!(writer.unfired_faults().is_empty());
}

/// Lists the scheduled faults of `(op, occurrence, effect)` triples in order.
fn fault_list(items: &[(StoreOp, u32, StoreFault)]) -> Vec<Fault> {
    items
        .iter()
        .map(|&(op, occurrence, effect)| Fault::On {
            op,
            occurrence,
            effect,
        })
        .collect()
}

/// Build a [`Faults`] schedule from `(op, occurrence, effect)` triples.
fn faults_on(items: &[(StoreOp, u32, StoreFault)]) -> Faults {
    fault_list(items)
        .into_iter()
        .fold(Faults::none(), Faults::with)
}

/// Create the object `name` on `store` and return its initial revision.
#[track_caller]
fn create_named_ok(store: &SimStore, name: &str, bytes: &[u8]) -> NamedRevision {
    let NamedCreate::Created(rev) = pends_once(store.create_named(name, bytes.to_vec())).unwrap()
    else {
        panic!("expected named create");
    };
    rev
}

/// Collect `(effect, outcome)` of the store calls of `node`, without releases of held requests.
fn node_outcomes(sim: &Sim, node: u32) -> Vec<(Option<StoreEffect>, Outcome)> {
    crate::scenario::store_ops(&sim.trace(), node)
        .into_iter()
        .map(|e| (e.effect, e.outcome.clone()))
        .collect()
}

/// Partial and corrupt replies damage only delivered bytes (including non-zero bin range offsets) while keeping stored state intact.
#[test]
fn damage_partial_and_corrupt_replies_preserve_store() {
    use StoreFault::{CorruptAnswer as Corrupt, PartialAnswer as Partial};
    use StoreOp::{GetBinRange, GetMeta, GetNamed};

    let sim = Sim::new();
    let (payload, meta_bytes) = (b"0123456789".to_vec(), b"metadata-body".to_vec());
    let meta_id = GrainId::of(&meta_bytes);
    let (bin_digest, bin_bytes) = a_bin();
    let writer = sim.node(0, Faults::none());
    let rev = create_named_ok(&writer, NAMED, &payload);
    assert_eq!(
        pends_once(writer.put_meta(VOL, &meta_id, meta_bytes.clone())),
        Ok(true)
    );
    assert_eq!(pends_once(writer.put_bin(&bin_digest, bin_bytes)), Ok(true));

    let unfired_overhang = Fault::On {
        op: GetBinRange,
        occurrence: 3,
        effect: Partial { len: 2 },
    };
    let reader = sim.node(
        1,
        faults_on(&[
            (GetNamed, 0, Partial { len: 4 }),
            (GetNamed, 1, Partial { len: 0 }),
            (GetNamed, 2, Corrupt { offset: 0 }),
            (GetNamed, 3, Corrupt { offset: 9 }),
            (GetMeta, 0, Partial { len: 5 }),
            (GetMeta, 1, Corrupt { offset: 1 }),
            (GetBinRange, 0, Partial { len: 3 }),
            (GetBinRange, 1, Partial { len: 0 }),
            (GetBinRange, 2, Partial { len: 1 }),
            (GetBinRange, 3, Partial { len: 2 }),
            (GetBinRange, 4, Corrupt { offset: 2 }),
        ]),
    );

    let (mut bad_n0, mut bad_n9, mut bad_meta) =
        (payload.clone(), payload.clone(), meta_bytes.clone());
    bad_n0[0] ^= 0xff;
    bad_n9[9] ^= 0xff;
    bad_meta[1] ^= 0xff;
    let bad_bin = vec![10, 11, 0x0c ^ 0xff, 13];

    let get_named = || pends_once(reader.get_named(NAMED));
    let get_meta = || pends_once(reader.get_meta(VOL, &meta_id));
    let get_range = |off, len| pends_once(reader.get_bin_range(&bin_digest, off, len));

    assert_eq!(get_named(), Ok(Some((b"0123".to_vec(), rev))));
    assert_eq!(get_named(), Ok(Some((Vec::new(), rev))));
    assert_eq!(get_named(), Ok(Some((bad_n0.clone(), rev))));
    assert_eq!(get_named(), Ok(Some((bad_n9.clone(), rev))));
    assert_eq!(get_meta(), Ok(b"metad".to_vec()));
    assert_eq!(get_meta(), Ok(bad_meta.clone()));
    // Partial range replies truncate the requested range at offset > 0, not offset 0.
    assert_eq!(get_range(10, 6), Ok(vec![10, 11, 12]));
    assert_eq!(get_range(10, 6), Ok(Vec::new()));
    // Overhang at bin end yields 2 bytes (`98..100`): len 1 fires, len 2 stays unfired.
    assert_eq!(get_range(98, 10), Ok(vec![98]));
    assert_eq!(get_range(98, 10), Ok(vec![98, 99]));
    assert_eq!(get_range(10, 4), Ok(bad_bin.clone()));
    assert_eq!(reader.unfired_faults(), [unfired_overhang]);

    let oracle = sim.oracle();
    assert_eq!(
        pends_once(oracle.get_named(NAMED)),
        Ok(Some((payload, rev)))
    );
    assert_eq!(pends_once(oracle.get_meta(VOL, &meta_id)), Ok(meta_bytes));
    assert_eq!(
        pends_once(oracle.get_bin_range(&bin_digest, 10, 6)),
        Ok(vec![10, 11, 12, 13, 14, 15])
    );

    let rd = |o| (Some(StoreEffect::Read), o);
    let partial = |len| rd(Outcome::Damaged(AnswerDamage::Partial { len }));
    let corrupt = |b: &[u8]| {
        rd(Outcome::Damaged(AnswerDamage::Corrupt {
            addr: Address::of(b),
        }))
    };
    assert_eq!(
        node_outcomes(&sim, 1),
        [
            partial(4),
            partial(0),
            corrupt(&bad_n0),
            corrupt(&bad_n9),
            partial(5),
            corrupt(&bad_meta),
            partial(3),
            partial(0),
            partial(1),
            rd(Outcome::Ok),
            corrupt(&bad_bin),
        ]
    );
}

/// `resolve_head` returns an error when `get_meta` or `get_bin_range` delivers a partial, corrupt, or missing reply, while the oracle still resolves.
#[test]
fn damage_meta_and_bin_refused_by_resolve_head() {
    for op in [StoreOp::GetMeta, StoreOp::GetBinRange] {
        for effect in [
            StoreFault::PartialAnswer { len: 1 },
            StoreFault::CorruptAnswer { offset: 0 },
            StoreFault::MissingAnswer,
        ] {
            let sim = Sim::new();
            let manifest = seed_tree(&sim, ONE);
            assert!(
                publish_on(&sim, 0, Faults::none(), manifest, Policy::default())
                    .outcome
                    .is_ok()
            );
            let reader = sim.node(1, faults_on(&[(op, 0, effect)]));
            let (resolved, unfired) = run(
                crate::scenario::DRIVER_SEED,
                Box::pin(async move {
                    let ctx = oracle_head_context();
                    let mut sink = |_: GrainId, _: &[u8]| Ok(());
                    let res = resolve_head(
                        &reader,
                        VOL,
                        &ctx,
                        None,
                        ResolveTarget::WholeTree,
                        &mut sink,
                    )
                    .await;
                    (res, reader.unfired_faults())
                }),
            );
            assert!(resolved.is_err(), "{effect:?} on {op:?} must fail resolve");
            assert!(unfired.is_empty(), "{effect:?} on {op:?} must have fired");
            assert!(resolve(&sim).is_ok(), "oracle must still resolve");
        }
    }
}

/// Named history records equal-bytes replacements and ignores refused or repeated-and-refused writes, including delayed and lost-answer writes.
#[test]
fn damage_stale_named_history_tracks_real_replacements() {
    use StoreFault::{DelayRequest, LoseAnswer, RepeatRequest, StaleAnswer as Stale};
    use StoreOp::{GetNamed, ReplaceNamed};

    let sim = Sim::new();
    let writer = sim.node(
        0,
        faults_on(&[
            (ReplaceNamed, 3, DelayRequest { release_after: 0 }),
            (ReplaceNamed, 4, RepeatRequest { release_after: 0 }),
            (ReplaceNamed, 5, LoseAnswer),
        ]),
    );
    let reader = sim.node(
        1,
        faults_on(&[
            (GetNamed, 0, Stale { versions_back: 1 }),
            (GetNamed, 1, Stale { versions_back: 2 }),
            (GetNamed, 2, Stale { versions_back: 1 }),
            (GetNamed, 3, Stale { versions_back: 1 }),
            (GetNamed, 4, Stale { versions_back: 1 }),
            (GetNamed, 5, Stale { versions_back: 1 }),
        ]),
    );
    let read = || pends_once(reader.get_named(NAMED));
    let replace = |rev, b: &[u8]| pends_once(writer.replace_named(NAMED, rev, b.to_vec()));

    let rev1 = create_named_ok(&writer, NAMED, b"v1");
    let rev2 = replace(rev1, b"v2").unwrap();
    let rev3 = replace(rev2, b"v2").unwrap(); // equal bytes, new revision
    assert_ne!(rev2, rev3);

    // Equal-bytes replace records (v2, rev2) one step back and (v1, rev1) two steps back.
    assert_eq!(read(), Ok(Some((b"v2".to_vec(), rev2))));
    assert_eq!(read(), Ok(Some((b"v1".to_vec(), rev1))));

    // Refused replace does not enter history.
    assert_eq!(replace(rev1, b"refused"), Err(RootStoreError::Precondition));
    assert_eq!(read(), Ok(Some((b"v2".to_vec(), rev2))));

    // Delayed replace lands on reader's next op, pushing (v2, rev3).
    assert_eq!(replace(rev3, b"v3"), Err(injected()));
    assert_eq!(
        pends_once(sim.oracle().get_named(NAMED)),
        Ok(Some((b"v2".to_vec(), rev3)))
    );
    assert_eq!(read(), Ok(Some((b"v2".to_vec(), rev3))));
    let (v3, rev4) = pends_once(sim.oracle().get_named(NAMED)).unwrap().unwrap();
    assert_eq!((v3.as_slice(), rev4 != rev3), (b"v3".as_slice(), true));

    // Repeated replace commits v4 once; released copy fails precondition without duplicating history.
    let rev5 = replace(rev4, b"v4").unwrap();
    assert_eq!(read(), Ok(Some((b"v3".to_vec(), rev4))));

    // Lost-answer replace commits v5 and pushes (v4, rev5).
    assert_eq!(replace(rev5, b"v5"), Err(injected()));
    assert_eq!(read(), Ok(Some((b"v4".to_vec(), rev5))));
    let (v5, rev6) = read().unwrap().unwrap();
    assert_eq!((v5.as_slice(), rev6 != rev5), (b"v5".as_slice(), true));
    assert_eq!(
        pends_once(reader.replace_named(NAMED, rev5, b"stale".to_vec())),
        Err(RootStoreError::Precondition)
    );
    assert!(writer.unfired_faults().is_empty());
    assert!(reader.unfired_faults().is_empty());

    let stale = |n| {
        (
            Some(StoreEffect::Read),
            Outcome::Damaged(AnswerDamage::Stale { versions_back: n }),
        )
    };
    assert_eq!(
        node_outcomes(&sim, 1),
        [
            stale(1),
            stale(2),
            stale(1),
            stale(1),
            stale(1),
            stale(1),
            (Some(StoreEffect::Read), Outcome::Ok),
            (
                Some(StoreEffect::Refused(TraceError::Precondition)),
                Outcome::Failed(TraceError::Precondition)
            ),
        ]
    );
}

/// Interleaved replacements of two names keep a history for each name.
#[test]
fn damage_stale_history_belongs_to_one_name() {
    let stale = |occurrence, versions_back| {
        (
            StoreOp::GetNamed,
            occurrence,
            StoreFault::StaleAnswer { versions_back },
        )
    };
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let names = ["control/first", "control/second"];
    let mut versions = [Vec::new(), Vec::new()];
    for round in 0u8..3 {
        for (which, name) in names.into_iter().enumerate() {
            let bytes = vec![u8::try_from(which).unwrap(), round];
            let revision = match versions[which].last() {
                None => create_named_ok(&writer, name, &bytes),
                Some(&(_, current)) => {
                    pends_once(writer.replace_named(name, current, bytes.clone())).unwrap()
                }
            };
            versions[which].push((bytes, revision));
        }
    }
    let reader = sim.node(
        1,
        faults_on(&[stale(0, 1), stale(1, 1), stale(2, 2), stale(3, 2)]),
    );
    for back in 1..=2 {
        for (which, name) in names.into_iter().enumerate() {
            assert_eq!(
                pends_once(reader.get_named(name)),
                Ok(Some(versions[which][2 - back].clone())),
                "{name}, {back} back",
            );
        }
    }
    assert!(reader.unfired_faults().is_empty());
}

/// Past the last number that a plan can name, a fault for one index or occurrence
/// never applies again, and a standing refusal goes on.
#[test]
fn counts_past_the_plan_repeat_no_single_fault() {
    let sim = Sim::new();
    let revision = create_named_ok(&sim.node(0, Faults::none()), NAMED, b"v1");
    let damage = [
        (StoreOp::GetNamed, 0, StoreFault::MissingAnswer),
        (StoreOp::GetNamed, u32::MAX, StoreFault::MissingAnswer),
    ];
    let reader = sim.node(
        1,
        faults_on(&damage)
            .with(Fault::Fail(0))
            .with(Fault::Fail(u32::MAX)),
    );
    assert_eq!(pends_once(reader.get_root(VOL, 1)), Err(injected()));
    {
        let mut cancelled = pin!(reader.get_named(NAMED));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(cancelled.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(reader.store_ops(), 2);
    assert_eq!(
        lock(&reader.progress).occurrences.get(&StoreOp::GetNamed),
        Some(&1)
    );

    // Cancelled reads would raise both counts to here without a trace entry.
    let limit = u64::from(u32::MAX);
    let advance = |store: &SimStore, index, occurrence| {
        store.ops.store(index, Ordering::Relaxed);
        lock(&store.progress)
            .occurrences
            .insert(StoreOp::GetNamed, occurrence);
    };
    advance(&reader, limit, limit - 1);
    let present = Ok(Some((b"v1".to_vec(), revision)));
    for expected in [Err(injected()), Ok(None), present.clone(), present] {
        assert_eq!(pends_once(reader.get_named(NAMED)), expected);
    }
    assert_eq!(reader.unfired_faults(), fault_list(&damage[..1]));
    assert_eq!(reader.store_ops(), u32::MAX);

    let failing = sim.node(2, Faults::just(Fault::FailFrom(5)));
    advance(&failing, limit + 1, limit + 1);
    assert_eq!(pends_once(failing.get_named(NAMED)), Err(injected()));
}

/// An exact index comes before a named occurrence, and that before a standing refusal.
#[test]
fn competing_faults_apply_in_the_documented_order() {
    let sim = Sim::new();
    create_named_ok(&sim.node(0, Faults::none()), NAMED, b"v1");
    let damage = [
        (StoreOp::GetNamed, 0, StoreFault::MissingAnswer),
        (StoreOp::GetNamed, 1, StoreFault::MissingAnswer),
    ];
    let standing = Fault::FailFrom(0);
    let reader = sim.node(1, faults_on(&damage).with(Fault::Fail(0)).with(standing));
    let planned = fault_list(&damage);
    for (expected, unfired) in [
        (Err(injected()), vec![planned[0], planned[1], standing]),
        (Ok(None), vec![planned[0], standing]),
        (Err(injected()), vec![planned[0]]),
    ] {
        assert_eq!(pends_once(reader.get_named(NAMED)), expected);
        assert_eq!(reader.unfired_faults(), unfired);
    }
}

/// A lost answer never hides that the store refused the operation.
#[test]
fn a_refused_operation_keeps_its_error_under_a_planned_lost_answer() {
    let sim = Sim::new();
    let lost = [
        (StoreOp::GetMeta, 0, StoreFault::LoseAnswer),
        (StoreOp::ReplaceNamed, 0, StoreFault::LoseAnswer),
    ];
    let node = sim.node(0, faults_on(&lost));
    let old = create_named_ok(&node, NAMED, b"v1");
    let other = sim.node(1, Faults::none());
    pends_once(other.replace_named(NAMED, old, b"v2".to_vec())).unwrap();
    assert_eq!(
        pends_once(node.replace_named(NAMED, old, b"v3".to_vec())),
        Err(RootStoreError::Precondition)
    );
    assert_eq!(
        pends_once(node.get_meta(VOL, &GrainId::of(b"absent"))),
        Err(RootStoreError::NotFound)
    );
    let outcomes = node_outcomes(&sim, 0);
    assert_eq!(outcomes[1].1, Outcome::Failed(TraceError::Precondition));
    assert_eq!(outcomes[2].1, Outcome::Failed(TraceError::NotFound));
    assert_eq!(node.unfired_faults(), fault_list(&lost));
}

/// `MissingAnswer` hides present `get_named`, `get_meta`, and `get_bin_range` objects on scheduled occurrences without altering stored state.
#[test]
fn damage_missing_hides_present_objects_and_preserves_store() {
    use StoreFault::MissingAnswer as Missing;
    use StoreOp::{GetBinRange, GetMeta, GetNamed};

    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let (named_bytes, meta_bytes) = (b"present-object".to_vec(), b"present-meta".to_vec());
    let meta_id = GrainId::of(&meta_bytes);
    let (bin_digest, bin_bytes) = a_bin();
    let rev = create_named_ok(&writer, NAMED, &named_bytes);
    assert_eq!(
        pends_once(writer.put_meta(VOL, &meta_id, meta_bytes.clone())),
        Ok(true)
    );
    assert_eq!(pends_once(writer.put_bin(&bin_digest, bin_bytes)), Ok(true));

    let reader = sim.node(
        1,
        faults_on(&[
            (GetNamed, 0, Missing),
            (GetNamed, 2, Missing),
            (GetMeta, 0, Missing),
            (GetBinRange, 0, Missing),
        ]),
    );
    let get_named = || pends_once(reader.get_named(NAMED));
    let get_meta = || pends_once(reader.get_meta(VOL, &meta_id));
    let get_range = || pends_once(reader.get_bin_range(&bin_digest, 0, 4));

    assert_eq!(get_named(), Ok(None));
    assert_eq!(
        pends_once(reader.create_named(NAMED, b"takeover".to_vec())),
        Err(RootStoreError::AlreadyExists)
    );
    assert_eq!(get_named(), Ok(Some((named_bytes.clone(), rev))));
    assert_eq!(get_named(), Ok(None));
    assert_eq!(get_named(), Ok(Some((named_bytes, rev))));
    assert_eq!(get_meta(), Err(RootStoreError::NotFound));
    assert_eq!(get_meta(), Ok(meta_bytes));
    assert_eq!(get_range(), Err(RootStoreError::NotFound));
    assert_eq!(get_range(), Ok(vec![0, 1, 2, 3]));
    assert!(reader.unfired_faults().is_empty());

    let miss = (
        Some(StoreEffect::Read),
        Outcome::Damaged(AnswerDamage::Missing),
    );
    let ok = (Some(StoreEffect::Read), Outcome::Ok);
    let exists = (
        Some(StoreEffect::Refused(TraceError::AlreadyExists)),
        Outcome::Failed(TraceError::AlreadyExists),
    );
    assert_eq!(
        node_outcomes(&sim, 1),
        [
            miss.clone(),
            exists,
            ok.clone(),
            miss.clone(),
            ok.clone(),
            miss.clone(),
            ok.clone(),
            miss,
            ok
        ]
    );
}

/// `MissingAnswer` on already-absent or self-failing reads leaves the reply unchanged, traces clean outcomes in order, and stays unfired.
#[test]
fn damage_missing_on_absent_or_failing_reads_stays_clean() {
    use StoreFault::MissingAnswer as Missing;
    use StoreOp::{GetBinRange, GetMeta, GetNamed};

    let sim = Sim::new();
    let (present_bin, bin_bytes) = a_bin();
    assert_eq!(
        pends_once(sim.node(0, Faults::none()).put_bin(&present_bin, bin_bytes)),
        Ok(true)
    );

    let items = [
        (GetMeta, 0, Missing),
        (GetBinRange, 0, Missing),
        (GetBinRange, 1, Missing),
        (GetBinRange, 2, Missing),
        (GetNamed, 0, Missing),
    ];
    let reader = sim.node(1, faults_on(&items));
    let absent_meta = GrainId::of(b"absent-meta");
    let absent_bin = *GrainId::of(b"absent-bin").digest();

    assert_eq!(pends_once(reader.get_named("control/absent")), Ok(None));
    assert_eq!(
        pends_once(reader.get_meta(VOL, &absent_meta)),
        Err(RootStoreError::NotFound)
    );
    assert_eq!(
        pends_once(reader.get_bin_range(&absent_bin, 0, 4)),
        Err(RootStoreError::NotFound)
    );
    assert_eq!(
        pends_once(reader.get_bin_range(&present_bin, u64::MAX, 1)),
        Err(RootStoreError::RangeOverflow)
    );
    assert_eq!(
        pends_once(reader.get_bin_range(&present_bin, 200, 4)),
        Err(RootStoreError::Backend("invalid range".to_owned()))
    );
    assert_eq!(reader.unfired_faults(), fault_list(&items));

    let err = |e| (Some(StoreEffect::Refused(e)), Outcome::Failed(e));
    assert_eq!(
        node_outcomes(&sim, 1),
        [
            (Some(StoreEffect::Read), Outcome::Absent),
            err(TraceError::NotFound),
            err(TraceError::NotFound),
            err(TraceError::RangeOverflow),
            err(TraceError::Backend),
        ]
    );
}

/// Held and repeated writes on a name compose with damaged reads of the same name in release-before-read order.
#[test]
fn damage_with_delayed_and_repeated_writes_on_same_name() {
    use StoreFault::{CorruptAnswer as Corrupt, DelayRequest, RepeatRequest, StaleAnswer as Stale};
    use StoreOp::{GetNamed, ReplaceNamed};

    let sim = Sim::new();
    let writer = sim.node(
        0,
        faults_on(&[
            (ReplaceNamed, 0, DelayRequest { release_after: 0 }),
            (ReplaceNamed, 1, RepeatRequest { release_after: 0 }),
        ]),
    );
    let reader = sim.node(
        1,
        faults_on(&[
            (GetNamed, 0, Stale { versions_back: 1 }),
            (GetNamed, 1, Corrupt { offset: 0 }),
        ]),
    );

    let rev1 = create_named_ok(&writer, NAMED, b"v1");
    // Delayed replace is held until reader's stale read triggers its release.
    assert_eq!(
        pends_once(writer.replace_named(NAMED, rev1, b"v2".to_vec())),
        Err(injected())
    );
    assert_eq!(
        pends_once(reader.get_named(NAMED)),
        Ok(Some((b"v1".to_vec(), rev1)))
    );
    let (v2, rev2) = pends_once(sim.oracle().get_named(NAMED)).unwrap().unwrap();
    assert_eq!((v2.as_slice(), rev2 != rev1), (b"v2".as_slice(), true));

    // Repeated replace commits v3; its released copy is refused before reader's corrupt read runs.
    let rev3 = pends_once(writer.replace_named(NAMED, rev2, b"v3".to_vec())).unwrap();
    let bad_v3 = vec![b'v' ^ 0xff, b'3'];
    assert_eq!(
        pends_once(reader.get_named(NAMED)),
        Ok(Some((bad_v3.clone(), rev3)))
    );
    assert_eq!(
        pends_once(sim.oracle().get_named(NAMED)),
        Ok(Some((b"v3".to_vec(), rev3)))
    );
    assert!(writer.unfired_faults().is_empty());
    assert!(reader.unfired_faults().is_empty());

    let summary: Vec<_> = sim
        .trace()
        .entries()
        .iter()
        .map(|e| (e.node, e.release_of, e.effect, e.outcome.clone()))
        .collect();
    assert_eq!(
        summary,
        [
            (0, None, Some(StoreEffect::Created), Outcome::Ok),
            (
                0,
                None,
                Some(StoreEffect::None),
                Outcome::Failed(TraceError::Deferred)
            ),
            (0, Some(1), Some(StoreEffect::Rewritten), Outcome::NoAnswer),
            (
                1,
                None,
                Some(StoreEffect::Read),
                Outcome::Damaged(AnswerDamage::Stale { versions_back: 1 })
            ),
            (Sim::ORACLE_NODE, None, Some(StoreEffect::Read), Outcome::Ok),
            (0, None, Some(StoreEffect::Rewritten), Outcome::Ok),
            (
                0,
                Some(5),
                Some(StoreEffect::Refused(TraceError::Precondition)),
                Outcome::NoAnswer
            ),
            (
                1,
                None,
                Some(StoreEffect::Read),
                Outcome::Damaged(AnswerDamage::Corrupt {
                    addr: Address::of(&bad_v3)
                })
            ),
            (Sim::ORACLE_NODE, None, Some(StoreEffect::Read), Outcome::Ok),
        ]
    );
}

/// Every damage fault hits only the chosen occurrence (first, last, or unreached) on `get_named`.
#[test]
fn damage_hits_exact_occurrence() {
    use StoreFault::{
        CorruptAnswer as Corrupt, MissingAnswer as Missing, PartialAnswer as Partial,
        StaleAnswer as Stale,
    };
    use StoreOp::GetNamed;

    // Each fault, its trace outcome, and the bytes that it delivers.
    let cases = [
        (
            Partial { len: 2 },
            Some(b"v2".to_vec()),
            Outcome::Damaged(AnswerDamage::Partial { len: 2 }),
        ),
        (
            Corrupt { offset: 1 },
            Some(vec![b'v', b'2' ^ 0xff, b'-', b'o', b'k']),
            Outcome::Damaged(AnswerDamage::Corrupt {
                addr: Address::of(&[b'v', b'2' ^ 0xff, b'-', b'o', b'k']),
            }),
        ),
        (
            Stale { versions_back: 1 },
            Some(b"v1-ok".to_vec()),
            Outcome::Damaged(AnswerDamage::Stale { versions_back: 1 }),
        ),
        (Missing, None, Outcome::Damaged(AnswerDamage::Missing)),
    ];

    for (effect, delivered, damaged) in cases {
        for target in [0u32, 2, 3] {
            let sim = Sim::new();
            let writer = sim.node(0, Faults::none());
            let rev1 = create_named_ok(&writer, NAMED, b"v1-ok");
            let rev2 = pends_once(writer.replace_named(NAMED, rev1, b"v2-ok".to_vec())).unwrap();
            assert_eq!(
                pends_once(writer.put_root(VOL, 1, b"root".to_vec())),
                Ok(())
            );

            let fault = Fault::On {
                op: GetNamed,
                occurrence: target,
                effect,
            };
            let reader = sim.node(1, Faults::just(fault));
            assert_eq!(
                pends_once(reader.get_root(VOL, 1)),
                Ok(Some(b"root".to_vec()))
            );
            let r0 = pends_once(reader.get_named(NAMED));
            assert_eq!(pends_once(reader.max_seq(VOL)), Ok(Some(1)));
            let r1 = pends_once(reader.get_named(NAMED));
            assert_eq!(
                pends_once(reader.read_hint(VOL, None)),
                Ok(HintRead::Missing)
            );
            let r2 = pends_once(reader.get_named(NAMED));

            let clean = Ok(Some((b"v2-ok".to_vec(), rev2)));
            for (idx, actual) in [r0, r1, r2].iter().enumerate() {
                if u32::try_from(idx).unwrap() == target {
                    let revision = if matches!(effect, Stale { .. }) {
                        rev1
                    } else {
                        rev2
                    };
                    let expected = delivered.clone().map(|bytes| (bytes, revision));
                    assert_eq!(actual, &Ok(expected));
                } else {
                    assert_eq!(actual, &clean);
                }
            }
            assert_eq!(pends_once(sim.oracle().get_named(NAMED)), clean);

            let named_outcomes: Vec<_> = crate::scenario::store_ops(&sim.trace(), 1)
                .into_iter()
                .filter(|e| matches!(e.op, Op::GetNamed { .. }))
                .map(|e| e.outcome.clone())
                .collect();
            let expected: Vec<_> = (0..3)
                .map(|i| {
                    if i == target {
                        damaged.clone()
                    } else {
                        Outcome::Ok
                    }
                })
                .collect();
            assert_eq!(named_outcomes, expected);
            assert_eq!(
                reader.unfired_faults(),
                if target < 3 { vec![] } else { vec![fault] }
            );
        }
    }
}

/// Out-of-range damage parameters and damage on unsupported ops (`get_root`, `read_hint`, `max_seq`, `max_seq_above`, writes, or `StaleAnswer` on content-addressed reads) never fire and stay in `unfired_faults`.
#[test]
fn damage_unapplicable_and_unsupported_stay_unfired() {
    use StoreFault::{
        CorruptAnswer as Corrupt, MissingAnswer as Missing, PartialAnswer as Partial,
        StaleAnswer as Stale,
    };
    use StoreOp::{GetBinRange, GetMeta, GetNamed, GetRoot, MaxSeq, PutRoot, ReadHint};

    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let meta_bytes = b"meta".to_vec();
    let meta_id = GrainId::of(&meta_bytes);
    let (bin_digest, bin_bytes) = a_bin();
    let first = create_named_ok(&writer, NAMED, b"abcd");
    // One earlier version exists, so the depths zero and two are both out of range.
    let rev = pends_once(writer.replace_named(NAMED, first, b"abcd".to_vec())).unwrap();
    let never_replaced = "control/never-replaced";
    let only = create_named_ok(&writer, never_replaced, b"only");
    assert_eq!(
        pends_once(writer.put_meta(VOL, &meta_id, meta_bytes.clone())),
        Ok(true)
    );
    assert_eq!(pends_once(writer.put_bin(&bin_digest, bin_bytes)), Ok(true));
    for (seq, bytes) in [(1, b"root1"), (2, b"root2")] {
        assert_eq!(
            pends_once(writer.put_root(VOL, seq, bytes.to_vec())),
            Ok(())
        );
        assert_eq!(pends_once(writer.write_hint(VOL, seq)), Ok(()));
    }

    let items = [
        (PutRoot, 0, Missing),
        (GetRoot, 0, Partial { len: 1 }),
        (GetRoot, 1, Corrupt { offset: 0 }),
        (GetRoot, 2, Missing),
        (ReadHint, 0, Stale { versions_back: 1 }),
        (ReadHint, 1, Missing),
        (MaxSeq, 0, Stale { versions_back: 1 }),
        (MaxSeq, 1, Missing),
        (GetMeta, 0, Stale { versions_back: 1 }),
        (GetBinRange, 0, Stale { versions_back: 1 }),
        (GetNamed, 0, Partial { len: 4 }),
        (GetNamed, 1, Corrupt { offset: 4 }),
        (GetNamed, 2, Stale { versions_back: 0 }),
        (GetNamed, 3, Stale { versions_back: 2 }),
        (GetNamed, 4, Partial { len: 5 }),
        (GetNamed, 5, Stale { versions_back: 1 }),
    ];
    let node = sim.node(1, faults_on(&items));
    for _ in 0..5 {
        assert_eq!(
            pends_once(node.get_named(NAMED)),
            Ok(Some((b"abcd".to_vec(), rev)))
        );
    }
    assert_eq!(
        pends_once(node.get_named(never_replaced)),
        Ok(Some((b"only".to_vec(), only)))
    );
    assert_eq!(pends_once(node.get_meta(VOL, &meta_id)), Ok(meta_bytes));
    assert_eq!(
        pends_once(node.get_bin_range(&bin_digest, 0, 4)),
        Ok(vec![0, 1, 2, 3])
    );
    for _ in 0..3 {
        assert_eq!(
            pends_once(node.get_root(VOL, 2)),
            Ok(Some(b"root2".to_vec()))
        );
    }
    for _ in 0..2 {
        assert_eq!(
            pends_once(node.read_hint(VOL, None)),
            Ok(HintRead::Current {
                seq: 2,
                token: HintToken("2".to_owned())
            })
        );
    }
    assert_eq!(pends_once(node.max_seq(VOL)), Ok(Some(2)));
    assert_eq!(pends_once(node.max_seq_above(VOL, 1)), Ok(Some(2)));
    assert_eq!(pends_once(node.put_root(VOL, 3, b"root3".to_vec())), Ok(()));

    assert_eq!(node.unfired_faults(), fault_list(&items));
    assert_eq!(
        node_outcomes(&sim, 1)
            .into_iter()
            .map(|(_, o)| o)
            .collect::<Vec<_>>(),
        vec![Outcome::Ok; 16]
    );
}

/// A raw prefix and byte order determine membership, with metadata from exact reads.
#[test]
fn named_page_order_and_limits() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::none());
    let oracle = sim.oracle();
    for name in ["p/é", "p0", "p/A", "p", "p/a", "p/a/x", "p/", ""] {
        create_named_ok(&store, name, name.as_bytes());
    }
    for (prefix, limit, after, names, next) in [
        ("p/", 0, None, &[][..], None),
        ("p/", 1, None, &["p/"][..], Some("p/")),
        ("p/", 1, Some("p/"), &["p/A"][..], Some("p/A")),
        (
            "p/",
            5,
            None,
            &["p/", "p/A", "p/a", "p/a/x", "p/é"][..],
            None,
        ),
        (
            "p/",
            usize::MAX,
            None,
            &["p/", "p/A", "p/a", "p/a/x", "p/é"][..],
            None,
        ),
        ("", 1, None, &[""][..], Some("")),
        ("", 1, Some(""), &["p"][..], Some("p")),
        ("absent/", 1, None, &[][..], None),
        ("p/", 1, Some("z"), &[][..], None),
        ("p/", 1, Some("a"), &["p/"][..], Some("p/")),
    ] {
        let page = pends_once(store.list_prefix_page(prefix, limit, after)).unwrap();
        assert_eq!(page.next_cursor.as_deref(), next);
        assert_eq!(page.objects.len(), names.len());
        for (object, &name) in page.objects.iter().zip(names) {
            let (bytes, revision) = pends_once(oracle.get_named(name)).unwrap().unwrap();
            assert_eq!(
                (&*object.name, object.size, object.revision),
                (name, bytes.len(), revision)
            );
        }
    }
}

/// Resumption consults live state even when the last name on the prior page is gone.
#[test]
fn named_page_resume_after_write_and_delete() {
    let sim = Sim::new();
    let store = sim.node(0, Faults::none());
    let oracle = sim.oracle();
    for name in ["p/a", "p/c", "p/d"] {
        create_named_ok(&store, name, b"old");
    }
    let first = pends_once(store.list_prefix_page("p/", 1, None)).unwrap();
    assert_eq!(first.next_cursor.as_deref(), Some("p/a"));
    let new = create_named_ok(&store, "p/b", b"new entry");
    assert!(lock(&sim.world.state).named.remove("p/a").is_some());
    assert!(lock(&sim.world.state).named.remove("p/c").is_some());
    assert_eq!(pends_once(oracle.get_named("p/a")), Ok(None));
    assert_eq!(
        pends_once(oracle.get_named("p/b")),
        Ok(Some((b"new entry".to_vec(), new)))
    );
    let next = pends_once(store.list_prefix_page("p/", 1, first.next_cursor.as_deref())).unwrap();
    assert_eq!(
        next.objects,
        vec![NamedObject {
            name: "p/b".into(),
            size: 9,
            revision: new
        }]
    );
    assert_eq!(next.next_cursor.as_deref(), Some("p/b"));
    let last = pends_once(store.list_prefix_page("p/", 1, next.next_cursor.as_deref())).unwrap();
    assert_eq!(last.objects[0].name, "p/d");
    assert_eq!(last.next_cursor, None);
}

/// Lost requests and lost answers leave distinct effects in the common store trace.
#[test]
fn named_page_loss_distinguishes_request_and_answer() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let revision = create_named_ok(&writer, "p/a", b"held");
    let reader = sim.node(
        1,
        faults_on(&[
            (StoreOp::ListPrefixPage, 0, StoreFault::LoseRequest),
            (StoreOp::ListPrefixPage, 1, StoreFault::LoseAnswer),
        ]),
    );
    for _ in 0..2 {
        assert_eq!(
            pends_once(reader.list_prefix_page("p/", 1, None)),
            Err(injected())
        );
        assert_eq!(
            pends_once(sim.oracle().get_named("p/a")),
            Ok(Some((b"held".to_vec(), revision)))
        );
    }
    assert_eq!(
        node_outcomes(&sim, 1),
        [
            (
                Some(StoreEffect::None),
                Outcome::Failed(TraceError::Injected)
            ),
            (
                Some(StoreEffect::Read),
                Outcome::Failed(TraceError::Injected)
            ),
        ]
    );
    assert_eq!(reader.store_ops(), 2);
    assert!(reader.unfired_faults().is_empty());
}

/// Held and repeated requests execute through the shared queue, independent of oracle reads.
#[test]
fn named_page_held_requests_release_through_store_queue() {
    for (fault, got_answer) in [
        (StoreFault::DelayRequest { release_after: 1 }, false),
        (StoreFault::RepeatRequest { release_after: 1 }, true),
    ] {
        let sim = Sim::new();
        let writer = sim.node(0, Faults::none());
        let reader = sim.node(1, faults_on(&[(StoreOp::ListPrefixPage, 0, fault)]));
        let reply = pends_once(reader.list_prefix_page("p/", 2, None));
        if got_answer {
            assert!(reply.unwrap().objects.is_empty());
        } else {
            assert_eq!(reply, Err(injected()));
        }
        let revision = create_named_ok(&writer, "p/a", b"inserted");
        assert_eq!(
            pends_once(sim.oracle().get_named("p/a")),
            Ok(Some((b"inserted".to_vec(), revision)))
        );
        assert!(
            sim.trace()
                .entries()
                .iter()
                .all(|entry| entry.release_of.is_none())
        );
        pends_once(writer.get_named("p/a")).unwrap();
        let trace = sim.trace();
        let release = trace
            .entries()
            .iter()
            .find(|entry| entry.release_of == Some(0))
            .unwrap();
        assert_eq!(release.op, trace.entries()[0].op);
        assert_eq!(release.outcome, Outcome::NoAnswer);
        assert_eq!(release.effect, Some(StoreEffect::Read));
        assert_eq!(reader.store_ops(), 1);
        assert!(reader.unfired_faults().is_empty());

        // The execution at release, rather than the empty state at admission, is the
        // predecessor for the missed page after a subsequent write.
        create_named_ok(&writer, "p/b", b"new");
        let stale = sim.node(
            2,
            faults_on(&[(
                StoreOp::ListPrefixPage,
                0,
                StoreFault::StaleAnswer { versions_back: 1 },
            )]),
        );
        let old = pends_once(stale.list_prefix_page("p/", 2, None)).unwrap();
        assert_eq!(
            old.objects,
            [NamedObject {
                name: "p/a".into(),
                size: 8,
                revision
            }]
        );
    }
}

/// A delayed answer retains the earlier metadata, or stays undelivered after process death.
#[test]
fn named_page_delayed_delivery_and_process_death() {
    for kill in [false, true] {
        let sim = Sim::new();
        let reader = sim.node(
            1,
            faults_on(&[(
                StoreOp::ListPrefixPage,
                0,
                StoreFault::DelayAnswer { polls: 1 },
            )]),
        );
        let writer = sim.node(0, Faults::none());
        let original = create_named_ok(&writer, "p/a", b"old");
        let mut page = pin!(reader.list_prefix_page("p/", 2, None));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(page.as_mut().poll(&mut cx).is_pending());
        assert!(page.as_mut().poll(&mut cx).is_pending());
        assert_eq!(sim.trace().entries()[1].outcome, Outcome::NoAnswer);
        let new =
            pends_once(writer.replace_named("p/a", original, b"replacement".to_vec())).unwrap();
        if kill {
            sim.kill_process(1);
            assert_eq!(page.as_mut().poll(&mut cx), Poll::Ready(Err(injected())));
        } else {
            let Poll::Ready(Ok(old)) = page.as_mut().poll(&mut cx) else {
                panic!("expected the delayed page");
            };
            assert_eq!(
                old.objects,
                [NamedObject {
                    name: "p/a".into(),
                    size: 3,
                    revision: original
                }]
            );
        }
        assert_eq!(
            pends_once(sim.oracle().get_named("p/a")),
            Ok(Some((b"replacement".to_vec(), new)))
        );
        assert_eq!(
            sim.trace()
                .entries()
                .iter()
                .filter(|entry| matches!(entry.op, Op::DeliverAnswer { answer_of: 1 }))
                .count(),
            usize::from(!kill)
        );
        assert!(reader.unfired_faults().is_empty());
    }
}

/// Repeated deliveries carry the same full payload from one read.
#[test]
fn named_page_repeated_answer_records_both_payloads() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let rev = create_named_ok(&writer, "p/a", b"data");
    create_named_ok(&writer, "p/b", b"more");
    let reader = sim.node(
        1,
        faults_on(&[(StoreOp::ListPrefixPage, 0, StoreFault::RepeatAnswer)]),
    );
    let page = pends_once(reader.list_prefix_page("p/", 1, Some("p/0"))).unwrap();
    assert_eq!(
        pends_once(sim.oracle().get_named("p/a")),
        Ok(Some((b"data".to_vec(), rev)))
    );
    assert_eq!(page.next_cursor.as_deref(), Some("p/a"));
    assert_eq!(
        page.objects,
        [NamedObject {
            name: "p/a".into(),
            size: 4,
            revision: rev
        }]
    );
    let trace = sim.trace();
    let call = &trace.entries()[2];
    assert_eq!(
        call.op,
        Op::ListPrefixPage {
            prefix: "p/".into(),
            max_keys: 1,
            after: Some("p/0".into())
        }
    );
    assert_eq!(call.effect, Some(StoreEffect::Read));
    assert_eq!(call.outcome, Outcome::NoAnswer);
    for entry in &trace.entries()[3..5] {
        assert_eq!(entry.op, Op::DeliverAnswer { answer_of: 2 });
        assert_eq!(entry.effect, None);
        assert_eq!(
            entry.outcome,
            Outcome::NamedPage {
                page: Arc::new(page.clone()),
                damage: None
            }
        );
    }
    assert_eq!(
        trace
            .render()
            .matches(
                "deliver-answer answer-of=2 -> page(next=702f61 name=702f61 size=4 revision=1)"
            )
            .count(),
        2
    );
    assert!(reader.unfired_faults().is_empty());
}

/// A partial page loses its token, and omission can leave a valid-looking gap.
#[test]
fn named_page_cut_and_omission_leave_stored_names_intact() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let revisions = ["p/a", "p/b", "p/c"].map(|name| create_named_ok(&writer, name, b"stored"));
    let reader = sim.node(
        1,
        faults_on(&[
            (
                StoreOp::ListPrefixPage,
                0,
                StoreFault::PartialAnswer { len: 1 },
            ),
            (StoreOp::ListPrefixPage, 1, StoreFault::MissingAnswer),
            (
                StoreOp::ListPrefixPage,
                2,
                StoreFault::PartialAnswer { len: 2 },
            ),
            (StoreOp::ListPrefixPage, 3, StoreFault::MissingAnswer),
            (
                StoreOp::ListPrefixPage,
                4,
                StoreFault::PartialAnswer { len: 0 },
            ),
            (StoreOp::ListPrefixPage, 5, StoreFault::MissingAnswer),
        ]),
    );
    for (limit, names, next, damage) in [
        (
            2,
            &["p/a"][..],
            None,
            Some(AnswerDamage::Partial { len: 1 }),
        ),
        (2, &["p/b"][..], Some("p/b"), Some(AnswerDamage::Missing)),
        (2, &["p/a", "p/b"][..], Some("p/b"), None),
        (0, &[][..], None, None),
        (2, &[][..], None, Some(AnswerDamage::Partial { len: 0 })),
        (1, &[][..], Some("p/a"), Some(AnswerDamage::Missing)),
    ] {
        let page = pends_once(reader.list_prefix_page("p/", limit, None)).unwrap();
        assert_eq!(
            page.objects
                .iter()
                .map(|object| object.name.as_str())
                .collect::<Vec<_>>(),
            names
        );
        assert_eq!(page.next_cursor.as_deref(), next);
        let trace = sim.trace();
        assert_eq!(
            crate::scenario::store_ops(&trace, 1)
                .last()
                .unwrap()
                .outcome,
            Outcome::NamedPage {
                page: Arc::new(page),
                damage
            }
        );
        for (name, revision) in ["p/a", "p/b", "p/c"].into_iter().zip(revisions) {
            assert_eq!(
                pends_once(sim.oracle().get_named(name)),
                Ok(Some((b"stored".to_vec(), revision)))
            );
        }
    }
    assert_eq!(
        reader.unfired_faults(),
        fault_list(&[
            (
                StoreOp::ListPrefixPage,
                2,
                StoreFault::PartialAnswer { len: 2 }
            ),
            (StoreOp::ListPrefixPage, 3, StoreFault::MissingAnswer),
        ])
    );
}

/// Repeating a predecessor page replays its token and revisions even after replacement.
#[test]
fn named_page_fault_repeats_predecessor() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let old = create_named_ok(&writer, "p/a", b"old");
    let second = create_named_ok(&writer, "p/b", b"second");
    let reader = sim.node(
        1,
        faults_on(&[
            (StoreOp::ListPrefixPage, 0, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 1, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 2, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 3, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 4, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 5, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 6, StoreFault::RepeatPage),
        ]),
    );
    let first = pends_once(reader.list_prefix_page("p/", 1, None)).unwrap();
    let new = pends_once(writer.replace_named("p/a", old, b"replacement".to_vec())).unwrap();
    let repeated =
        pends_once(reader.list_prefix_page("p/", 1, first.next_cursor.as_deref())).unwrap();
    assert_eq!(repeated, first);
    assert_eq!(
        node_outcomes(&sim, 1)[1],
        (
            Some(StoreEffect::Read),
            Outcome::NamedPage {
                page: Arc::new(first.clone()),
                damage: Some(AnswerDamage::RepeatedPage),
            }
        )
    );
    let different_limit =
        pends_once(reader.list_prefix_page("p/", 2, first.next_cursor.as_deref())).unwrap();
    assert_eq!(
        different_limit.objects,
        [NamedObject {
            name: "p/b".into(),
            size: 6,
            revision: second
        }]
    );
    let different_prefix =
        pends_once(reader.list_prefix_page("q/", 1, first.next_cursor.as_deref())).unwrap();
    assert!(different_prefix.objects.is_empty());
    let terminal = pends_once(reader.list_prefix_page("p/", 3, None)).unwrap();
    assert_eq!(terminal.objects.len(), 2);
    assert_eq!(terminal.next_cursor, None);
    let unmatched = pends_once(reader.list_prefix_page("p/", 1, Some("p/az"))).unwrap();
    assert_eq!(unmatched.objects[0].name, "p/b");
    assert_eq!(unmatched.next_cursor, None);
    let from_start = pends_once(reader.list_prefix_page("p/", 1, None)).unwrap();
    assert_eq!(from_start.objects[0].revision, new);
    assert_eq!(
        pends_once(sim.oracle().get_named("p/a")),
        Ok(Some((b"replacement".to_vec(), new)))
    );
    assert_eq!(
        pends_once(sim.oracle().get_named("p/b")),
        Ok(Some((b"second".to_vec(), second)))
    );
    assert_eq!(
        reader.unfired_faults(),
        fault_list(&[
            (StoreOp::ListPrefixPage, 0, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 2, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 3, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 4, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 5, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 6, StoreFault::RepeatPage),
        ])
    );
}

/// Rollback retains the predecessor until a reread supersedes it for the same continuation.
#[test]
fn named_page_repeat_uses_latest_predecessor_after_rollback() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    for name in ["p/a", "p/c", "p/d"] {
        create_named_ok(&writer, name, b"stored");
    }
    let point = sim.snapshot_store();
    let first = pends_once(writer.list_prefix_page("p/", 2, None)).unwrap();
    assert_eq!(first.next_cursor.as_deref(), Some("p/c"));
    create_named_ok(&writer, "p/b", b"new");
    let intervening = pends_once(writer.list_prefix_page("p/", 2, Some("p/a"))).unwrap();
    assert_eq!(intervening.next_cursor.as_deref(), Some("p/c"));
    assert_ne!(intervening, first);
    let reader = sim.node(
        1,
        faults_on(&[
            (StoreOp::ListPrefixPage, 0, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 1, StoreFault::RepeatPage),
            (StoreOp::ListPrefixPage, 2, StoreFault::RepeatPage),
        ]),
    );
    assert_eq!(
        pends_once(reader.list_prefix_page("p/", 2, Some("p/c"))),
        Ok(intervening.clone())
    );
    assert!(sim.rollback_store(point, RollbackDomain::Control));
    assert_eq!(
        pends_once(reader.list_prefix_page("p/", 2, Some("p/c"))),
        Ok(intervening)
    );
    assert_eq!(
        pends_once(writer.list_prefix_page("p/", 2, None)),
        Ok(first.clone())
    );

    assert_eq!(
        pends_once(reader.list_prefix_page("p/", 2, Some("p/c"))),
        Ok(first)
    );
    assert!(reader.unfired_faults().is_empty());
}

/// A resumed call needs a matching predecessor executed by a run node.
#[test]
fn named_page_repeat_without_predecessor_stays_unfired() {
    for oracle_only in [false, true] {
        let sim = Sim::new();
        let writer = sim.node(0, Faults::none());
        create_named_ok(&writer, "p/a", b"first");
        let revision = create_named_ok(&writer, "p/b", b"second");
        if oracle_only {
            let first = pends_once(sim.oracle().list_prefix_page("p/", 1, None)).unwrap();
            assert_eq!(first.next_cursor.as_deref(), Some("p/a"));
        }
        let planned = [(StoreOp::ListPrefixPage, 0, StoreFault::RepeatPage)];
        let reader = sim.node(1, faults_on(&planned));
        let page = pends_once(reader.list_prefix_page("p/", 1, Some("p/a"))).unwrap();
        assert_eq!(
            page.objects,
            [NamedObject {
                name: "p/b".into(),
                size: 6,
                revision
            }]
        );
        assert_eq!(page.next_cursor, None);
        assert_eq!(
            node_outcomes(&sim, 1),
            [(
                Some(StoreEffect::Read),
                Outcome::NamedPage {
                    page: Arc::new(page),
                    damage: None,
                }
            )]
        );
        assert_eq!(reader.unfired_faults(), fault_list(&planned));
    }
}

/// A page ignores unsupported faults and a direct named read ignores a page repeat.
#[test]
fn named_page_unsupported_faults_stay_unfired() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let revision = create_named_ok(&writer, "p/a", b"stored");
    let planned = [
        (StoreOp::GetNamed, 0, StoreFault::RepeatPage),
        (
            StoreOp::ListPrefixPage,
            0,
            StoreFault::CorruptAnswer { offset: 0 },
        ),
        (StoreOp::ListPrefixPage, 1, StoreFault::Full),
        (StoreOp::ListPrefixPage, 2, StoreFault::Collision),
    ];
    let reader = sim.node(1, faults_on(&planned));
    let expected = NamedPage {
        objects: vec![NamedObject {
            name: "p/a".into(),
            size: 6,
            revision,
        }],
        next_cursor: None,
    };
    for (_, occurrence, fault) in &planned[1..] {
        assert_eq!(
            pends_once(reader.list_prefix_page("p/", 1, None)),
            Ok(expected.clone()),
            "{fault:?}"
        );
        assert_eq!(
            node_outcomes(&sim, 1)[usize::try_from(*occurrence).unwrap()],
            (
                Some(StoreEffect::Read),
                Outcome::NamedPage {
                    page: Arc::new(expected.clone()),
                    damage: None
                }
            ),
            "{fault:?}"
        );
    }
    assert_eq!(
        pends_once(reader.get_named("p/a")),
        Ok(Some((b"stored".to_vec(), revision)))
    );
    assert_eq!(reader.unfired_faults(), fault_list(&planned));
}

/// Staleness can cross both writes and a control rollback, while data rollback leaves named objects alone.
#[test]
fn named_page_stale_versions_and_rollback() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let rev1 = create_named_ok(&writer, "p/a", b"old");
    let point = sim.snapshot_store();
    let earlier = pends_once(writer.list_prefix_page("p/", 2, None)).unwrap();
    let rev2 = pends_once(writer.replace_named("p/a", rev1, b"newer".to_vec())).unwrap();
    let rev_b = create_named_ok(&writer, "p/b", b"extra");
    let stale = StoreFault::StaleAnswer { versions_back: 1 };
    let reader = sim.node(
        1,
        faults_on(&[
            (StoreOp::ListPrefixPage, 0, stale),
            (
                StoreOp::ListPrefixPage,
                1,
                StoreFault::Rollback {
                    snapshot: point,
                    domain: RollbackDomain::Data,
                },
            ),
            (
                StoreOp::ListPrefixPage,
                2,
                StoreFault::Rollback {
                    snapshot: point,
                    domain: RollbackDomain::Control,
                },
            ),
            (StoreOp::ListPrefixPage, 3, stale),
            (
                StoreOp::ListPrefixPage,
                4,
                StoreFault::StaleAnswer { versions_back: 0 },
            ),
            (
                StoreOp::ListPrefixPage,
                5,
                StoreFault::StaleAnswer { versions_back: 3 },
            ),
        ]),
    );
    let read = || pends_once(reader.list_prefix_page("p/", 2, None)).unwrap();
    assert_eq!(read(), earlier);
    let oracle = sim.oracle();
    assert_eq!(
        pends_once(oracle.get_named("p/a")),
        Ok(Some((b"newer".to_vec(), rev2)))
    );
    let newer = read();
    assert_eq!(
        newer.objects,
        [
            NamedObject {
                name: "p/a".into(),
                size: 5,
                revision: rev2
            },
            NamedObject {
                name: "p/b".into(),
                size: 5,
                revision: rev_b
            },
        ]
    );
    assert_eq!(read(), earlier);
    assert_eq!(read(), newer);
    for _ in 0..2 {
        assert_eq!(read(), earlier);
    }
    let outcomes = node_outcomes(&sim, 1);
    for (index, page) in [(0, earlier), (3, newer)] {
        assert_eq!(
            outcomes[index].1,
            Outcome::NamedPage {
                page: Arc::new(page),
                damage: Some(AnswerDamage::Stale { versions_back: 1 }),
            },
            "listing {index}"
        );
    }
    assert_eq!(
        pends_once(oracle.get_named("p/a")),
        Ok(Some((b"old".to_vec(), rev1)))
    );
    assert_eq!(pends_once(oracle.get_named("p/b")), Ok(None));
    assert_eq!(
        reader.unfired_faults(),
        fault_list(&[
            (
                StoreOp::ListPrefixPage,
                4,
                StoreFault::StaleAnswer { versions_back: 0 }
            ),
            (
                StoreOp::ListPrefixPage,
                5,
                StoreFault::StaleAnswer { versions_back: 3 }
            ),
        ])
    );
}

/// A stale fault stays unfired when rollback makes its selected page current again.
#[test]
fn named_page_stale_equal_after_rollback_stays_unfired() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    create_named_ok(&writer, "p/a", b"old");
    let point = sim.snapshot_store();
    let earlier = pends_once(writer.list_prefix_page("p/", 2, None)).unwrap();
    create_named_ok(&writer, "p/b", b"new");
    let newer = pends_once(writer.list_prefix_page("p/", 2, None)).unwrap();
    assert_ne!(newer, earlier);
    assert!(sim.rollback_store(point, RollbackDomain::Control));
    let planned = [(
        StoreOp::ListPrefixPage,
        0,
        StoreFault::StaleAnswer { versions_back: 2 },
    )];
    let reader = sim.node(1, faults_on(&planned));
    assert_eq!(
        pends_once(reader.list_prefix_page("p/", 2, None)),
        Ok(earlier.clone())
    );
    assert_eq!(
        node_outcomes(&sim, 1),
        [(
            Some(StoreEffect::Read),
            Outcome::NamedPage {
                page: Arc::new(earlier),
                damage: None
            }
        )]
    );
    assert_eq!(reader.unfired_faults(), fault_list(&planned));
}

/// Stale history distinguishes the prefix, limit and incoming continuation.
#[test]
fn named_page_stale_history_matches_the_full_request() {
    for (prefix, limit, after) in [("", 2, None), ("p/", 1, None), ("p/", 2, Some("p/0"))] {
        let sim = Sim::new();
        let writer = sim.node(0, Faults::none());
        let old = create_named_ok(&writer, "p/a", b"old");
        pends_once(writer.list_prefix_page(prefix, limit, after)).unwrap();
        let revision = pends_once(writer.replace_named("p/a", old, b"newer".to_vec())).unwrap();
        let planned = [(
            StoreOp::ListPrefixPage,
            0,
            StoreFault::StaleAnswer { versions_back: 1 },
        )];
        let reader = sim.node(1, faults_on(&planned));
        let page = pends_once(reader.list_prefix_page("p/", 2, None)).unwrap();
        assert_eq!(
            page.objects,
            [NamedObject {
                name: "p/a".into(),
                size: 5,
                revision
            }]
        );
        assert_eq!(page.next_cursor, None);
        assert_eq!(reader.unfired_faults(), fault_list(&planned));
    }
}

/// Local process and disk loss leave both remote page fault histories available.
#[test]
fn named_page_reply_history_survives_local_loss() {
    for lose in [Sim::kill_process as fn(&Sim, u32), Sim::lose_disk] {
        let sim = Sim::new();
        let writer = sim.node(0, Faults::none());
        let original = create_named_ok(&writer, "p/a", b"old");
        create_named_ok(&writer, "p/b", b"second");
        let observer = sim.node(1, Faults::none());
        let first = pends_once(observer.list_prefix_page("p/", 1, None)).unwrap();
        assert_eq!(first.next_cursor.as_deref(), Some("p/a"));
        pends_once(writer.replace_named("p/a", original, b"newer".to_vec())).unwrap();

        lose(&sim, 1);
        let reader = sim.node(
            1,
            faults_on(&[
                (StoreOp::ListPrefixPage, 0, StoreFault::RepeatPage),
                (
                    StoreOp::ListPrefixPage,
                    1,
                    StoreFault::StaleAnswer { versions_back: 1 },
                ),
            ]),
        );
        assert_eq!(
            pends_once(reader.list_prefix_page("p/", 1, Some("p/a"))),
            Ok(first.clone())
        );
        assert_eq!(
            pends_once(reader.list_prefix_page("p/", 1, None)),
            Ok(first)
        );
        assert!(reader.unfired_faults().is_empty());
    }
}

/// A page requested by the oracle cannot supply a stale reply to a run node.
#[test]
fn named_page_oracle_does_not_seed_reply_history() {
    let sim = Sim::new();
    let writer = sim.node(0, Faults::none());
    let oracle = sim.oracle();
    let earlier = pends_once(oracle.list_prefix_page("p/", 2, None)).unwrap();
    assert!(earlier.objects.is_empty());
    let revision = create_named_ok(&writer, "p/a", b"new");
    let planned = [(
        StoreOp::ListPrefixPage,
        0,
        StoreFault::StaleAnswer { versions_back: 1 },
    )];
    let reader = sim.node(1, faults_on(&planned));
    let page = pends_once(reader.list_prefix_page("p/", 2, None)).unwrap();
    assert_eq!(
        page.objects,
        [NamedObject {
            name: "p/a".into(),
            size: 3,
            revision
        }]
    );
    assert_eq!(reader.unfired_faults(), fault_list(&planned));
}

/// Each seed delivers the page visible at execution and replays the same complete trace.
#[test]
fn named_page_trace_replays() {
    let replay = |seed, names: &'static [&'static str]| {
        let sim = Sim::new();
        let writer = sim.node(0, Faults::none());
        let reader = sim.node(
            1,
            faults_on(&[(StoreOp::ListPrefixPage, 0, StoreFault::RepeatAnswer)]),
        );
        let tasks: Vec<Task<()>> = vec![
            Box::pin(async move {
                writer.create_named("p/\n", b"data".to_vec()).await.unwrap();
            }),
            Box::pin(async move {
                let page = reader.list_prefix_page("p/", 1, None).await.unwrap();
                assert_eq!(
                    page.objects
                        .iter()
                        .map(|object| object.name.as_str())
                        .collect::<Vec<_>>(),
                    names,
                    "seed {seed}"
                );
            }),
        ];
        Scheduler::new(seed).run(tasks);
        let trace = sim.trace();
        assert!(
            trace
                .entries()
                .iter()
                .any(|entry| matches!(entry.outcome, Outcome::NamedPage { .. }))
        );
        assert_eq!(trace.render().lines().count(), trace.entries().len());
        trace
    };
    for (seed, names) in [(0, &[][..]), (12, &["p/\n"][..]), (23, &[][..])] {
        let first = replay(seed, names);
        let second = replay(seed, names);
        assert_eq!(first.render(), second.render());
        assert_eq!(first, second);
    }
}

/// Disk loss on admission still lets the read see remote objects.
#[test]
fn named_page_disk_loss_leaves_remote_state_intact() {
    let sim = Sim::new();
    let store = sim.node(
        0,
        faults_on(&[(StoreOp::ListPrefixPage, 0, StoreFault::DiskLoss)]),
    );
    let revision = create_named_ok(&store, "p/a", b"remote");
    assert!(store.put_cache("p/a", b"disk".to_vec()));
    assert!(store.put_memory("p/a", b"memory".to_vec()));
    let page = pends_once(store.list_prefix_page("p/", 1, None)).unwrap();
    assert_eq!(
        page.objects,
        [NamedObject {
            name: "p/a".into(),
            size: 6,
            revision
        }]
    );
    assert_eq!(store.get_cache("p/a"), None);
    assert_eq!(store.get_memory("p/a"), Some(b"memory".to_vec()));
    assert_eq!(
        pends_once(sim.oracle().get_named("p/a")),
        Ok(Some((b"remote".to_vec(), revision)))
    );
    assert!(store.unfired_faults().is_empty());
}
