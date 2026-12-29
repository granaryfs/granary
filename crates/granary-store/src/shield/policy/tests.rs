// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{AdoptError, Policy, PolicyPoint, PolicyState, ReleaseCheck, TEST_HOOK};
use crate::crypto::TrustedKeys;
use crate::shield::tests::{
    Origin, block_on, cfg, expect_pin, poll_once, raw_frames, read, verified,
};
use crate::shield::{ShieldMode, ShieldedStore, Verification, lock};
use granary_core::hash::{DIGEST_LEN, GrainId};
use std::sync::{Arc, Mutex, TryLockError, mpsc};
use std::task::Waker;

const VOLUME: &str = "fixture";
const LEN: u32 = 64;

type Extent = ([u8; DIGEST_LEN], u64, u32);

/// Builds a pending shield over the existing gated origin.
fn pending(entries: usize, delivery_cap: u64) -> (ShieldedStore<Origin>, [u8; DIGEST_LEN]) {
    let origin = Origin::new(true);
    let digest = origin.plant(b"a", 5120);
    let mut config = cfg(ShieldMode::Retain);
    config.retain_max_entries = entries;
    let store = ShieldedStore::builder(origin, config)
        .memory_ceiling(64 * 1024)
        .delivery_pin_cap(delivery_cap)
        .metrics(true)
        .build_pending(
            VOLUME.into(),
            1,
            TrustedKeys::new([[1; 32]]).unwrap_or_else(|e| panic!("{e}")),
            GrainId::of(b"first"),
        );
    (store, digest)
}

/// Supplies synthetic proof tables for interleavings the signed fixtures cannot encode.
#[track_caller]
fn check(
    store: &ShieldedStore<Origin>,
    seq: u64,
    root: GrainId,
    extents: impl IntoIterator<Item = Extent>,
) -> ReleaseCheck {
    let PolicyState::Following(following) = &store.policy else {
        panic!("expected a following shield");
    };
    let base = store
        .release()
        .map_or(following.configured, |(_, seq, root)| (seq, root));
    ReleaseCheck {
        store: Arc::clone(&following.identity),
        base,
        verification: Verification {
            frames: crate::shield::FrameProofs::Map(raw_frames(&store.inner, extents)),
            refill_attempts: 0,
            release: (VOLUME.into(), seq, root),
            #[cfg(feature = "backend")]
            signed_root: None,
            raw: true,
        },
        #[cfg(feature = "backend")]
        deadline: None,
    }
}

#[test]
fn old_waiters_get_checked_bytes_without_displacing_the_new_proof() {
    let (store, digest) = pending(1, 0);
    let store = Arc::new(store);
    let place = (digest, 0, LEN);
    let overlapping = (digest, 64, LEN);
    store
        .adopt(check(
            &store,
            1,
            GrainId::of(b"first"),
            [place, overlapping],
        ))
        .unwrap();
    let old_bytes = block_on(read(&store, &digest, 0, LEN)).unwrap();
    assert_eq!(block_on(read(&store, &digest, 0, LEN)), Ok(old_bytes));
    let active = store.policy.with_policy(|policy| {
        let Policy::Verified(Some(active)) = policy else {
            panic!("expected an active release");
        };
        Arc::downgrade(active)
    });

    let before = lock(&store.inner.bins)[&digest][64..128].to_vec();
    store.inner.gate.close();
    let mut old_lead = read(&store, &digest, 64, LEN);
    let mut old_waiter = read(&store, &digest, 64, LEN);
    assert!(poll_once(old_lead.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(old_waiter.as_mut(), Waker::noop()).is_pending());
    lock(&store.inner.bins).get_mut(&digest).unwrap()[64..128].fill(7);
    let outgoing = active.clone();
    let switching = Arc::clone(&store);
    TEST_HOOK.with(|hook| {
        hook.set(Some((
            PolicyPoint::RemovalBatch,
            Box::new(move || {
                assert!(
                    outgoing.upgrade().is_some(),
                    "proofs retired before pruning"
                );
                TEST_HOOK.with(|hook| {
                    hook.set(Some((
                        PolicyPoint::RetiredDrop,
                        Box::new(move || {
                            let PolicyState::Following(following) = &switching.policy else {
                                unreachable!();
                            };
                            assert!(following.adoption.try_lock().is_ok());
                            assert!(outgoing.upgrade().is_some());
                        }),
                    )));
                });
            }),
        )));
    });
    store
        .adopt(check(&store, 2, GrainId::of(b"second"), [overlapping]))
        .unwrap();
    assert!(TEST_HOOK.with(std::cell::Cell::take).is_none());
    assert!(
        active.upgrade().is_none(),
        "parked reads must not own the release"
    );
    assert_eq!(store.stats().release_removals(), 1);

    let mut new_lead = read(&store, &digest, 64, LEN);
    let mut new_waiter = read(&store, &digest, 64, LEN);
    assert!(poll_once(new_lead.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(new_waiter.as_mut(), Waker::noop()).is_pending());
    assert_eq!(
        (store.stats().active_fills(), store.stats().active_waiters()),
        (2, 2)
    );
    store.inner.gate.open();
    let settling = Arc::clone(&store);
    TEST_HOOK.with(|hook| {
        hook.set(Some((
            PolicyPoint::RetentionCheck,
            Box::new(move || {
                assert!(matches!(
                    settling.table.try_lock(),
                    Err(TryLockError::WouldBlock)
                ));
            }),
        )));
    });
    assert_eq!(block_on(new_lead), Ok(vec![7; 64]));
    let checked_under_table = TEST_HOOK.with(std::cell::Cell::take).is_none();

    lock(&store.inner.bins).get_mut(&digest).unwrap()[64..128].copy_from_slice(&before);
    assert_eq!(block_on(old_lead), Ok(before.clone()));
    assert_eq!(block_on(old_waiter), Ok(before));
    assert_eq!(block_on(new_waiter), Ok(vec![7; 64]));
    assert_eq!(block_on(read(&store, &digest, 64, LEN)), Ok(vec![7; 64]));
    let stats = store.stats();
    assert_eq!((stats.evictions(), stats.resident_entries()), (0, 1));
    assert_eq!(
        (stats.origin_reads(), stats.hits(), stats.collapsed()),
        (3, 2, 2)
    );
    assert!(checked_under_table);
}

#[test]
fn abandoned_waiters_replan_under_the_new_proof() {
    let (store, digest) = pending(1, 0);
    let place = (digest, 0, LEN);
    store
        .adopt(check(&store, 1, GrainId::of(b"first"), [place]))
        .unwrap();

    store.inner.gate.close();
    let mut lead = read(&store, &digest, 0, LEN);
    let mut first = read(&store, &digest, 0, LEN);
    let mut second = read(&store, &digest, 0, LEN);
    for request in [&mut lead, &mut first, &mut second] {
        assert!(poll_once(request.as_mut(), Waker::noop()).is_pending());
    }
    lock(&store.inner.bins).get_mut(&digest).unwrap()[..64].fill(9);
    store
        .adopt(check(&store, 2, GrainId::of(b"second"), [place]))
        .unwrap();
    drop(lead);

    assert!(poll_once(first.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(second.as_mut(), Waker::noop()).is_pending());
    store.inner.gate.open();
    assert_eq!(block_on(first), Ok(vec![9; 64]));
    assert_eq!(block_on(second), Ok(vec![9; 64]));
    let stats = store.stats();
    assert_eq!(
        (
            stats.origin_reads(),
            stats.collapsed(),
            stats.rejected_fills()
        ),
        (2, 1, 0)
    );
}

/// Rechecks admission when a switch invalidates an abandoned waiter's copied proof.
#[test]
fn abandoned_waiter_rechecks_a_proof_copied_before_the_switch() {
    let (store, digest) = pending(1, 0);
    let store = Arc::new(store);
    let place = (digest, 0, LEN);
    store
        .adopt(check(&store, 1, GrainId::of(b"first"), [place]))
        .unwrap();
    store.inner.gate.close();
    let mut lead = read(&store, &digest, 0, LEN);
    let mut waiter = read(&store, &digest, 0, LEN);
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(waiter.as_mut(), Waker::noop()).is_pending());
    drop(lead);

    // Publish after the waiter copies its old proof and before it enters plan.
    let next = check(&store, 2, GrainId::of(b"second"), []);
    let switching = Arc::clone(&store);
    TEST_HOOK.with(|hook| {
        hook.set(Some((
            PolicyPoint::ProofLookup,
            Box::new(move || switching.adopt(next).unwrap()),
        )));
    });
    store.inner.gate.open();
    let bytes = block_on(waiter).unwrap();
    assert_eq!(bytes, lock(&store.inner.bins)[&digest][..64]);
    let stats = store.stats();
    assert_eq!(
        (
            stats.fills(),
            stats.origin_reads(),
            stats.no_proof_bypasses()
        ),
        (1, 2, 1)
    );
}

/// Refreshes a copied proof when a switch supplies a different proof for the same range.
#[test]
fn read_refreshes_a_proof_copied_before_the_switch() {
    let (store, digest) = pending(1, 0);
    let store = Arc::new(store);
    let place = (digest, 0, LEN);
    store
        .adopt(check(&store, 1, GrainId::of(b"first"), [place]))
        .unwrap();

    lock(&store.inner.bins).get_mut(&digest).unwrap()[..64].fill(9);
    let next = check(&store, 2, GrainId::of(b"second"), [place]);
    let switching = Arc::clone(&store);
    TEST_HOOK.with(|hook| {
        hook.set(Some((
            PolicyPoint::ProofLookup,
            Box::new(move || switching.adopt(next).unwrap()),
        )));
    });
    assert_eq!(block_on(read(&store, &digest, 0, LEN)), Ok(vec![9; 64]));
    assert!(TEST_HOOK.with(std::cell::Cell::take).is_none());
    assert_eq!(block_on(read(&store, &digest, 0, LEN)), Ok(vec![9; 64]));
    let stats = store.stats();
    assert_eq!(
        (
            stats.fills(),
            stats.origin_reads(),
            stats.hits(),
            stats.no_proof_bypasses()
        ),
        (1, 1, 1, 0)
    );
}

/// Reuses the fixed proof when a waiter takes over an abandoned fill.
#[test]
fn fixed_waiter_looks_up_the_proof_only_once() {
    let origin = Origin::new(false);
    let digest = origin.plant(b"a", 128);
    let store = verified(origin, &[(digest, 0, LEN)], 0);
    let mut lead = read(&store, &digest, 0, LEN);
    let mut waiter = read(&store, &digest, 0, LEN);
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_pending());
    TEST_HOOK.with(|hook| {
        hook.set(Some((PolicyPoint::ProofLookup, Box::new(|| {}))));
    });
    assert!(poll_once(waiter.as_mut(), Waker::noop()).is_pending());
    assert!(TEST_HOOK.with(std::cell::Cell::take).is_none());
    drop(lead);

    TEST_HOOK.with(|hook| {
        hook.set(Some((
            PolicyPoint::ProofLookup,
            Box::new(|| panic!("fixed waiter looked up its proof again")),
        )));
    });
    store.inner.gate.open();
    let result = block_on(waiter);
    assert!(TEST_HOOK.with(std::cell::Cell::take).is_some());
    assert_eq!(result.unwrap(), lock(&store.inner.bins)[&digest][..64]);
    assert_eq!(store.stats().verified_fills(), 1);
}

/// Bypasses configuration-ineligible ranges without consulting either release state.
#[test]
fn ineligible_ranges_bypass_pending_and_verified_policies() {
    let (mut store, digest) = pending(1, 0);
    for active in [false, true] {
        if active {
            store
                .adopt(check(&store, 1, GrainId::of(b"first"), []))
                .unwrap();
        }
        for (mode, len) in [
            (ShieldMode::PassThrough, LEN),
            (ShieldMode::Retain, 0),
            (ShieldMode::Retain, store.config.max_extent + 1),
        ] {
            store.config.mode = mode;
            TEST_HOOK.with(|hook| {
                hook.set(Some((PolicyPoint::ProofLookup, Box::new(|| {}))));
            });
            let before = store.stats().origin_reads();
            let result = block_on(read(&store, &digest, 0, len));
            let looked_up_proof = TEST_HOOK.with(std::cell::Cell::take).is_none();
            let stats = store.stats();
            assert_eq!(stats.origin_reads(), before + 1, "{active} {mode:?} {len}");
            assert_eq!(stats.no_proof_bypasses(), 0, "{active} {mode:?} {len}");
            assert!(!looked_up_proof, "{active} {mode:?} {len}");
            if len == 0 {
                assert!(result.is_err());
            } else {
                assert_eq!(
                    result.unwrap(),
                    lock(&store.inner.bins)[&digest][..len as usize]
                );
            }
        }
    }
    assert_eq!(store.stats().fills(), 0);
}

/// Exercises publication on both sides of a fill's retention critical section.
#[test]
fn switch_serializes_publication_and_late_retention() {
    let (store, digest) = pending(1, 0);
    let store = Arc::new(store);
    let kept = (digest, 0, LEN);
    let late = (digest, 64, LEN);
    store
        .adopt(check(&store, 1, GrainId::of(b"first"), [kept, late]))
        .unwrap();
    let kept_bytes = block_on(read(&store, &digest, kept.1, LEN)).unwrap();

    store.inner.gate.close();
    let mut lead = read(&store, &digest, late.1, LEN);
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_pending());
    let switching = Arc::clone(&store);
    TEST_HOOK.with(|hook| {
        hook.set(Some((
            PolicyPoint::Publish,
            Box::new(move || {
                assert!(
                    matches!(switching.table.try_lock(), Err(TryLockError::WouldBlock)),
                    "release publication must exclude fill settlement",
                );
            }),
        )));
    });
    store
        .adopt(check(&store, 2, GrainId::of(b"second"), [kept]))
        .unwrap();
    assert!(TEST_HOOK.with(std::cell::Cell::take).is_none());
    store.inner.gate.open();
    assert_eq!(
        block_on(lead).unwrap(),
        lock(&store.inner.bins)[&digest][64..128]
    );
    assert_eq!(block_on(read(&store, &digest, kept.1, LEN)), Ok(kept_bytes));
    let stats = store.stats();
    assert_eq!(
        (stats.hits(), stats.evictions(), stats.release_removals()),
        (1, 0, 0)
    );

    // Once the fill has checked the old proof with the table locked, it
    // finishes retaining before the waiting switch can publish.
    store
        .adopt(check(&store, 3, GrainId::of(b"third"), [kept, late]))
        .unwrap();
    let next = check(&store, 4, GrainId::of(b"fourth"), [kept]);
    std::thread::scope(|scope| {
        let (checked, start_switch) = mpsc::channel();
        let (starting, switch_started) = mpsc::channel();
        let switching = Arc::clone(&store);
        let install = scope.spawn(move || {
            start_switch.recv().unwrap();
            let publishing = Arc::clone(&switching);
            TEST_HOOK.with(|hook| {
                hook.set(Some((
                    PolicyPoint::AdoptionLock,
                    Box::new(move || {
                        starting.send(()).unwrap();
                        TEST_HOOK.with(|hook| {
                            hook.set(Some((
                                PolicyPoint::Publish,
                                Box::new(move || {
                                    assert_eq!(publishing.metrics_stats().unwrap().evictions(), 1);
                                }),
                            )));
                        });
                    }),
                )));
            });
            switching.adopt(next).unwrap();
            assert!(TEST_HOOK.with(std::cell::Cell::take).is_none());
        });
        TEST_HOOK.with(|hook| {
            hook.set(Some((
                PolicyPoint::RetentionCheck,
                Box::new(move || {
                    checked.send(()).unwrap();
                    switch_started.recv().unwrap();
                }),
            )));
        });
        let result = block_on(read(&store, &digest, late.1, LEN));
        assert!(TEST_HOOK.with(std::cell::Cell::take).is_none());
        install.join().unwrap();
        assert_eq!(result.unwrap(), lock(&store.inner.bins)[&digest][64..128]);
    });
    assert_eq!(store.stats().release_removals(), 1);
}

#[test]
fn returning_proof_shares_its_in_flight_fill_and_refills_a_removed_frame() {
    let (store, digest) = pending(2, 0);
    let extents = [(digest, 0, LEN), (digest, 64, LEN)];
    store
        .adopt(check(&store, 1, GrainId::of(b"first"), extents))
        .unwrap();
    let previously_kept = block_on(read(&store, &digest, 0, LEN)).unwrap();

    store.inner.gate.close();
    let mut lead = read(&store, &digest, 64, LEN);
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_pending());
    store
        .adopt(check(&store, 2, GrainId::of(b"second"), []))
        .unwrap();
    assert_eq!(store.stats().resident_entries(), 0);
    store
        .adopt(check(&store, 3, GrainId::of(b"third"), extents))
        .unwrap();
    let mut waiter = read(&store, &digest, 64, LEN);
    assert!(poll_once(waiter.as_mut(), Waker::noop()).is_pending());
    assert_eq!(store.stats().active_fills(), 1);

    store.inner.gate.open();
    let in_flight = block_on(lead).unwrap();
    assert_eq!(block_on(waiter), Ok(in_flight.clone()));
    assert_eq!(block_on(read(&store, &digest, 64, LEN)), Ok(in_flight));
    assert_eq!(block_on(read(&store, &digest, 0, LEN)), Ok(previously_kept));
    let stats = store.stats();
    assert_eq!(
        (
            stats.origin_reads(),
            stats.release_removals(),
            stats.resident_entries()
        ),
        (3, 1, 2)
    );
}

#[test]
fn switch_discards_only_unproved_frames_and_pinned_bytes_outlive_removal() {
    let (store, digest) = pending(3, 64);
    let store = Arc::new(store);
    let useful = (digest, 0, LEN);
    store
        .adopt(check(
            &store,
            1,
            GrainId::of(b"first"),
            [useful, (digest, 64, LEN), (digest, 128, LEN)],
        ))
        .unwrap();
    let kept = block_on(read(&store, &digest, 0, LEN)).unwrap();
    let pin = expect_pin(block_on(store.get_bin_range_body(&digest, 64, LEN)).unwrap());
    block_on(read(&store, &digest, 128, LEN)).unwrap();
    assert_eq!(store.stats().charged_bytes(), 192);

    let before_free = Arc::new(Mutex::new(None));
    let observed = Arc::clone(&before_free);
    let switching = Arc::clone(&store);
    TEST_HOOK.with(|hook| {
        hook.set(Some((
            PolicyPoint::RemovalBatch,
            Box::new(move || {
                let PolicyState::Following(following) = &switching.policy else {
                    unreachable!();
                };
                *lock(&observed) = Some((
                    switching.table.try_lock().is_ok(),
                    following.policy.try_write().is_ok(),
                    switching.metrics_stats().unwrap().charged_bytes(),
                ));
            }),
        )));
    });
    store
        .adopt(check(&store, 2, GrainId::of(b"second"), [useful]))
        .unwrap();
    TEST_HOOK.with(|hook| drop(hook.take()));
    assert_eq!(*lock(&before_free), Some((true, true, 192)));
    let stats = store.stats();
    assert_eq!(store.metrics_stats(), Some(stats));
    assert_eq!((stats.resident_entries(), stats.resident_bytes()), (1, 64));
    assert_eq!(
        (stats.charged_bytes(), stats.delivery_pinned_bytes()),
        (128, 64)
    );
    assert_eq!((stats.release_removals(), stats.evictions()), (2, 0));
    assert_eq!(pin.as_ref(), &lock(&store.inner.bins)[&digest][64..128]);
    drop(pin);
    assert_eq!(
        (
            store.stats().charged_bytes(),
            store.stats().delivery_pinned_bytes()
        ),
        (64, 0)
    );
    assert_eq!(block_on(read(&store, &digest, 0, LEN)), Ok(kept));
    assert_eq!((store.stats().origin_reads(), store.stats().hits()), (3, 1));
}

/// Checks that reads can run between removal batches and adoptions stay serialized.
#[test]
fn removal_batches_bound_inspections_and_serialize_the_next_switch() {
    let (store, digest) = pending(70, 0);
    let first = GrainId::of(b"first");
    let second = GrainId::of(b"second");
    let third = GrainId::of(b"third");
    let unchanged = || (0..64).map(|i| (digest, i * 64, LEN));
    let changed = (digest, 64 * 64, LEN);
    let extents = || unchanged().chain([changed]);

    store.adopt(check(&store, 1, first, extents())).unwrap();
    for (_, offset, _) in extents() {
        block_on(read(&store, &digest, offset, LEN)).unwrap();
    }
    let old_bytes = lock(&store.inner.bins)[&digest][4096..4160].to_vec();
    lock(&store.inner.bins).get_mut(&digest).unwrap()[4096..4160].fill(7);
    let next = check(&store, 2, second, extents());

    let (between, returned) = std::thread::scope(|scope| {
        let (first_batch, at_batch) = mpsc::channel();
        // Dropping the only sender releases the adopter even if the read panics.
        let (resume, resumed) = mpsc::channel::<()>();
        let store = &store;
        let installing = scope.spawn(move || {
            TEST_HOOK.with(|hook| {
                hook.set(Some((
                    PolicyPoint::RemovalBatch,
                    Box::new(move || {
                        first_batch.send(()).unwrap();
                        let _ = resumed.recv();
                    }),
                )));
            });
            let result = store.adopt(next);
            TEST_HOOK.with(|hook| drop(hook.take()));
            result
        });
        at_batch.recv().unwrap();

        let PolicyState::Following(following) = &store.policy else {
            unreachable!();
        };
        let released_table = store.table.try_lock().is_ok();
        let released_policy = following.policy.try_write().is_ok();
        let held_adoption = matches!(following.adoption.try_lock(), Err(TryLockError::WouldBlock));
        assert!(
            released_table && released_policy && held_adoption,
            "at batch boundary: table free {released_table}, policy free {released_policy}, adoption held {held_adoption}"
        );
        let between = store.stats();

        // A new proof at the same place must not hit the old retained entry, even mid-sweep.
        let returned = block_on(read(store, &digest, changed.1, LEN));
        let next = check(store, 3, third, extents());
        let (ready, starting) = mpsc::channel();
        let queued = scope.spawn(move || {
            TEST_HOOK.with(|hook| {
                hook.set(Some((
                    PolicyPoint::AdoptionLock,
                    Box::new(move || {
                        ready.send(()).unwrap();
                    }),
                )));
            });
            let result = store.adopt(next);
            TEST_HOOK.with(|hook| drop(hook.take()));
            result
        });
        starting.recv().unwrap();
        drop(resume);
        assert_eq!(installing.join().unwrap(), Ok(()));
        assert_eq!(queued.join().unwrap(), Ok(()));
        (between, returned)
    });

    assert_eq!(
        (between.resident_entries(), between.release_removals()),
        (65, 0)
    );
    assert_ne!(old_bytes, vec![7; 64]);
    assert_eq!(returned, Ok(vec![7; 64]));
    assert_eq!(store.release(), Some((VOLUME.into(), 3, third)));
    assert_eq!(
        block_on(read(&store, &digest, changed.1, LEN)),
        Ok(vec![7; 64])
    );
    let stats = store.stats();
    assert_eq!(
        (
            stats.resident_entries(),
            stats.release_removals(),
            stats.evictions()
        ),
        (65, 1, 0)
    );
    assert_eq!((stats.origin_reads(), stats.hits()), (66, 1));
}

#[test]
fn adoption_refuses_foreign_or_stale_evidence_without_changing_the_release() {
    let (store, digest) = pending(1, 0);
    let (other, _) = pending(1, 0);
    let first = GrainId::of(b"first");
    let distinct = GrainId::of(b"distinct");
    let place = (digest, 0, LEN);
    let foreign = check(&other, 1, first, []);
    let mut volume = check(&store, 2, distinct, []);
    volume.verification.release.0 = "other".into();
    let mut base_sequence = check(&store, 2, distinct, []);
    base_sequence.base.0 = 0;
    let mut base_root = check(&store, 2, distinct, []);
    base_root.base.1 = distinct;

    assert_eq!(store.adopt(foreign), Err(AdoptError::WrongStore));
    assert_eq!(store.adopt(volume), Err(AdoptError::WrongVolume));
    assert_eq!(store.adopt(base_sequence), Err(AdoptError::WrongBase));
    assert_eq!(store.adopt(base_root), Err(AdoptError::WrongBase));
    assert_eq!(
        store.adopt(check(&store, 1, distinct, [])),
        Err(AdoptError::SequenceNotHigher)
    );
    assert_eq!(store.release(), None);

    let plain = ShieldedStore::new(Origin::new(true), cfg(ShieldMode::Retain));
    assert_eq!(
        plain.adopt(check(&store, 1, first, [])),
        Err(AdoptError::LengthOnly)
    );
    assert_eq!(plain.release(), None);
    store.adopt(check(&store, 1, first, [place])).unwrap();
    let bytes = block_on(read(&store, &digest, 0, LEN)).unwrap();
    let mut stale = check(&store, 2, distinct, []);
    stale.base.1 = distinct;
    assert_eq!(store.adopt(stale), Err(AdoptError::WrongBase));
    assert_eq!(
        store.adopt(check(&store, 1, first, [])),
        Err(AdoptError::SequenceNotHigher)
    );
    assert_eq!(
        store.adopt(check(&store, 0, distinct, [])),
        Err(AdoptError::SequenceNotHigher)
    );
    assert_eq!(store.release(), Some((VOLUME.into(), 1, first)));
    assert_eq!(block_on(read(&store, &digest, 0, LEN)), Ok(bytes));
    assert_eq!(
        (store.stats().hits(), store.stats().release_removals()),
        (1, 0)
    );
}
