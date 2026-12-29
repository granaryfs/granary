// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    Budget, CHECKPOINT_BYTES, CheckControl, LinkSearch, PolicyState, ReleaseSearchEnd,
    ShieldedStore,
};
use crate::crypto::{SigningKey, TrustedKeys, draft, signed_root};
use crate::shield::{
    ShieldMode,
    tests::{Origin, cfg},
};
use granary_core::hash::GrainId;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const LINK_SEED: [u8; 32] = [3; 32];

/// Builds a pending shield with a signed anchor and a signed successor.
fn link_fixture(fork: bool) -> (ShieldedStore<Origin>, (u64, GrainId)) {
    let key = SigningKey::from_seed(&LINK_SEED).unwrap();
    let keys = TrustedKeys::new([*key.public_key()]).unwrap();
    let volume = "checkpoint";
    let mut origin = Origin::new(true);
    let root = signed_root(draft(volume, 1, None), &[&key]);
    let base = (1, GrainId::of(&root));
    let parent = if fork { GrainId::of(b"fork") } else { base.1 };
    let second = signed_root(draft(volume, 2, Some(parent)), &[&key]);
    origin.follow_roots.extend([(1, root), (2, second)]);
    let shield = ShieldedStore::builder(origin, cfg(ShieldMode::Retain)).build_pending(
        volume.into(),
        1,
        keys,
        base.1,
    );
    (shield, base)
}

#[tokio::test]
async fn checkpoint_retains_only_its_own_capacity_after_search() {
    let (shield, base) = link_fixture(false);
    let PolicyState::Following(state) = &shield.policy else {
        panic!("expected a following shield");
    };
    let budget = Arc::new(Budget::new(1024 * 1024, 0));
    let stopped = AtomicBool::new(false);
    let search = LinkSearch {
        store: &shield.inner,
        state,
        base,
        budget: &budget,
        control: CheckControl::new(&stopped, Duration::from_mins(1)).unwrap(),
    };
    let (end, found) = search.find(None, None, 8).await;
    assert_eq!(end, ReleaseSearchEnd::Absent);
    let (saved, charge) = found.unwrap();
    assert_eq!(saved.sequence(), 2);
    let expected = saved.root.bytes.capacity() as u64 + CHECKPOINT_BYTES;
    assert_eq!(charge.bytes, expected);
    assert_eq!(budget.charged.load(Ordering::SeqCst), expected);
    drop((saved, charge));
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn link_read_finishing_after_deadline_cannot_supply_an_anchor_candidate_or_fork() {
    for (late, fork, expected) in [
        (1, false, None),
        (2, false, Some(1)),
        (2, true, Some(1)),
        (3, false, Some(2)),
    ] {
        let (mut shield, base) = link_fixture(fork);
        shield.inner.follow_root_advance = Some((late, Duration::from_secs(2)));
        let PolicyState::Following(state) = &shield.policy else {
            panic!("expected a following shield");
        };
        let budget = Arc::new(Budget::new(1024 * 1024, 0));
        let stopped = AtomicBool::new(false);
        let search = LinkSearch {
            store: &shield.inner,
            state,
            base,
            budget: &budget,
            control: CheckControl::new(&stopped, Duration::from_secs(1)).unwrap(),
        };
        let (end, saved) = search.find(None, None, 8).await;
        assert_eq!(end, ReleaseSearchEnd::Limit);
        assert_eq!(saved.map(|(checkpoint, _)| checkpoint.sequence()), expected);
    }
}

thread_local! {
    static STOP_AFTER_AUTHENTICATION: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Signals stop at the selected authentication boundary on the test thread.
pub(super) fn after_authentication(control: &CheckControl<'_>, seq: u64) {
    if STOP_AFTER_AUTHENTICATION.get() == Some(seq) {
        control.stopped.store(true, Ordering::Release);
    }
}

#[tokio::test]
async fn stop_after_authentication_prevents_a_new_anchor_candidate_or_fork() {
    for (seq, fork, expected) in [(1, false, None), (2, false, Some(1)), (2, true, Some(1))] {
        let (shield, base) = link_fixture(fork);
        let PolicyState::Following(state) = &shield.policy else {
            panic!("expected a following shield");
        };
        let budget = Arc::new(Budget::new(1024 * 1024, 0));
        let stopped = AtomicBool::new(false);
        let search = LinkSearch {
            store: &shield.inner,
            state,
            base,
            budget: &budget,
            control: CheckControl::new(&stopped, Duration::from_mins(1)).unwrap(),
        };
        STOP_AFTER_AUTHENTICATION.set(Some(seq));
        let (end, saved) = search.find(None, None, 8).await;
        STOP_AFTER_AUTHENTICATION.set(None);
        assert_eq!(end, ReleaseSearchEnd::Limit);
        assert_eq!(saved.map(|(checkpoint, _)| checkpoint.sequence()), expected);
    }
}

/// Counts decoder calls through trusted and unconfigured middle signers.
#[tokio::test]
async fn link_search_decodes_each_root_once() {
    use granary_core::testkit::ROOT_DECODE_COUNT;

    let key = SigningKey::from_seed(&LINK_SEED).unwrap();
    let unconfigured = SigningKey::from_seed(&[17; 32]).unwrap();
    for unconfigured_middle in [false, true] {
        let (mut shield, base) = link_fixture(false);
        let PolicyState::Following(state) = &shield.policy else {
            panic!("expected a following shield");
        };
        if unconfigured_middle {
            let middle = signed_root(draft(&state.volume, 2, Some(base.1)), &[&unconfigured]);
            shield.inner.follow_roots.insert(2, middle);
        }
        let parent = GrainId::of(&shield.inner.follow_roots[&2]);
        let root = signed_root(draft(&state.volume, 3, Some(parent)), &[&key]);
        let id = GrainId::of(&root);
        shield.inner.follow_roots.insert(3, root);
        let budget = Arc::new(Budget::new(1024 * 1024, 0));
        let stopped = AtomicBool::new(false);
        let search = LinkSearch {
            store: &shield.inner,
            state,
            base,
            budget: &budget,
            control: CheckControl::new(&stopped, Duration::from_mins(1)).unwrap(),
        };
        let before = ROOT_DECODE_COUNT.get();
        let (end, found) = search.find(None, None, 8).await;
        assert_eq!(end, ReleaseSearchEnd::Absent);
        let (saved, _) = found.unwrap();
        assert_eq!((saved.sequence(), saved.root.hash), (3, id));
        assert_eq!(
            ROOT_DECODE_COUNT.get() - before,
            3,
            "unconfigured middle signer: {unconfigured_middle}"
        );
    }
}
