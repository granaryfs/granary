// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{Layout, Release, VOLUME, release, release_with_parent};
use crate::crypto::{SigningKey, draft, signed_root};
use crate::shield::tests::cfg;
use crate::shield::{
    AdoptError, ReleaseCheckError, ReleaseCheckLimits, ReleaseSearchEnd, ShieldMode, ShieldedStore,
};
use granary_core::hash::GrainId;
use std::sync::Arc;
use std::time::Duration;

fn limits(link_work: u64) -> ReleaseCheckLimits {
    ReleaseCheckLimits {
        link_timeout: Duration::from_mins(1),
        content_timeout: Duration::from_mins(1),
        link_work,
        content_work: 100,
        memory_bytes: 512 * 1024 * 1024,
        refill_attempts: 0,
    }
}

#[tokio::test]
async fn uses_the_higher_signed_release_and_rejects_stale_evidence() {
    let first = release(1, Layout::Normal);
    let mut second = release_with_parent(2, Layout::Normal, Some(first.root));
    second
        .origin
        .follow_roots
        .insert(1, first.origin.root.clone().unwrap());
    second
        .origin
        .follow_roots
        .insert(2, second.origin.root.take().unwrap());
    let shield = Arc::new(
        ShieldedStore::builder(second.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let first_check = shield
        .check_release_with(None, Some(2), limits(8))
        .await
        .unwrap();
    assert_eq!(first_check.end, ReleaseSearchEnd::UpperBound);
    assert_eq!(first_check.checkpoint.as_ref().unwrap().sequence(), 1);
    let second_check = shield
        .check_release_with(None, None, limits(8))
        .await
        .unwrap();
    assert_eq!(second_check.end, ReleaseSearchEnd::Absent);
    shield.adopt(second_check.check.unwrap().unwrap()).unwrap();
    assert_eq!(shield.release().unwrap().1, 2);
    assert_eq!(
        shield.adopt(first_check.check.unwrap().unwrap()),
        Err(AdoptError::WrongBase)
    );
}

#[tokio::test]
async fn retains_signed_checkpoint_under_untrusted_suffix() {
    let first = release(1, Layout::Normal);
    let mut second = release_with_parent(2, Layout::Normal, Some(first.root));
    let old = SigningKey::from_seed(&[17; 32]).unwrap();
    let mut parent = second.root;
    for seq in 3..=8 {
        let bytes = signed_root(draft(VOLUME, seq, Some(parent)), &[&old]);
        parent = GrainId::of(&bytes);
        second.origin.follow_roots.insert(seq, bytes);
    }
    second
        .origin
        .follow_roots
        .insert(1, first.origin.root.unwrap());
    second
        .origin
        .follow_roots
        .insert(2, second.origin.root.take().unwrap());
    let shield = Arc::new(
        ShieldedStore::builder(second.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let search = shield
        .check_release_with(None, None, limits(2))
        .await
        .unwrap();
    assert_eq!(search.end, ReleaseSearchEnd::Limit);
    let saved = search.checkpoint.unwrap();
    assert_eq!(saved.sequence(), 2);
    for _ in 0..2 {
        let retry = shield
            .check_release_with(Some(saved.clone()), None, limits(2))
            .await
            .unwrap();
        assert_eq!(retry.end, ReleaseSearchEnd::Limit);
        assert_eq!(retry.checkpoint.unwrap().sequence(), 2);
    }
}

#[tokio::test]
async fn distinguishes_a_fork_from_wrong_bytes() {
    let Release {
        mut origin,
        keys,
        root,
        ..
    } = release(1, Layout::Normal);
    let mut wrong = release(2, Layout::Normal);
    let mut broken = wrong.origin.root.clone().unwrap();
    *broken.last_mut().unwrap() ^= 1;
    origin.follow_roots.insert(1, origin.root.take().unwrap());
    origin.follow_roots.insert(2, broken);
    let mut shield = Arc::new(
        ShieldedStore::builder(origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            keys,
            root,
        ),
    );
    assert_eq!(
        shield
            .check_release_with(None, None, limits(8))
            .await
            .unwrap()
            .end,
        ReleaseSearchEnd::BadLink
    );
    Arc::get_mut(&mut shield)
        .unwrap()
        .inner
        .follow_roots
        .insert(2, wrong.origin.root.take().unwrap());
    assert_eq!(
        shield
            .check_release_with(None, None, limits(8))
            .await
            .unwrap()
            .end,
        ReleaseSearchEnd::Fork
    );
}

#[tokio::test]
async fn orders_metadata_hash_before_row_work() {
    let mut first = release(1, Layout::Normal);
    let doc =
        crate::crypto::check_head(first.origin.root.as_ref().unwrap(), VOLUME, 1, &first.keys)
            .unwrap();
    let good = first
        .origin
        .meta
        .insert(doc.binmap_index, vec![0; 8192])
        .unwrap();
    first
        .origin
        .follow_roots
        .insert(1, first.origin.root.take().unwrap());
    let mut shield = Arc::new(
        ShieldedStore::builder(first.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let mut limited = limits(8);
    limited.content_work = 0;
    let check = shield
        .check_release_with(None, None, limited)
        .await
        .unwrap()
        .check
        .unwrap();
    assert!(matches!(check, Err(ReleaseCheckError::Read(_))));
    limited.content_work = 1;
    let check = shield
        .check_release_with(None, None, limited)
        .await
        .unwrap()
        .check
        .unwrap();
    assert!(matches!(check, Err(ReleaseCheckError::Read(_))));
    Arc::get_mut(&mut shield)
        .unwrap()
        .inner
        .meta
        .insert(doc.binmap_index, good);
    let check = shield
        .check_release_with(None, None, limited)
        .await
        .unwrap()
        .check
        .unwrap();
    assert!(matches!(check, Err(ReleaseCheckError::Limit)));
    assert!(
        shield
            .check_release_with(None, None, limits(8))
            .await
            .unwrap()
            .check
            .unwrap()
            .is_ok()
    );
}

#[tokio::test]
async fn resumes_across_historical_signers_only_after_a_trusted_checkpoint() {
    let first = release(1, Layout::Normal);
    let mut second = release_with_parent(2, Layout::Normal, Some(first.root));
    let trusted = SigningKey::from_seed(&[3; 32]).unwrap();
    let old = SigningKey::from_seed(&[17; 32]).unwrap();
    let template =
        crate::crypto::check_head(second.origin.root.as_ref().unwrap(), VOLUME, 2, &first.keys)
            .unwrap();
    let mut parent = first.root;
    for seq in 2..=7 {
        let doc = granary_core::root::RootDoc {
            seq,
            parent: Some(parent),
            sigs: Vec::new(),
            ..template.clone()
        };
        let signer = if seq % 2 == 0 { &old } else { &trusted };
        let bytes = signed_root(doc, &[signer]);
        parent = GrainId::of(&bytes);
        second.origin.follow_roots.insert(seq, bytes);
    }
    second
        .origin
        .follow_roots
        .insert(1, first.origin.root.unwrap());
    let shield = Arc::new(
        ShieldedStore::builder(second.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let mut saved = None;
    for (end, seq) in [
        (ReleaseSearchEnd::Limit, 3),
        (ReleaseSearchEnd::Limit, 5),
        (ReleaseSearchEnd::Limit, 7),
        (ReleaseSearchEnd::Absent, 7),
    ] {
        let result = shield
            .check_release_with(saved, None, limits(2))
            .await
            .unwrap();
        assert_eq!(result.end, end);
        assert_eq!(result.checkpoint.as_ref().unwrap().sequence(), seq);
        result.check.unwrap().unwrap();
        saved = result.checkpoint;
    }
}

#[tokio::test]
async fn unreadable_suffix_preserves_the_candidate_and_does_not_reread_it() {
    let first = release(1, Layout::Normal);
    let mut second = release_with_parent(2, Layout::Normal, Some(first.root));
    second
        .origin
        .follow_roots
        .insert(1, first.origin.root.unwrap());
    second
        .origin
        .follow_roots
        .insert(2, second.origin.root.take().unwrap());
    second.origin.follow_root_fault = Some(3);
    let mut shield = Arc::new(
        ShieldedStore::builder(second.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let result = shield
        .check_release_with(None, None, limits(8))
        .await
        .unwrap();
    assert_eq!(result.end, ReleaseSearchEnd::Unreadable);
    assert_eq!(result.checkpoint.as_ref().unwrap().sequence(), 2);
    assert_eq!(
        shield
            .inner
            .follow_root_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        3
    );
    result.check.unwrap().unwrap();

    // Descendant data is checked from saved bytes even if the store
    // temporarily cannot serve the already authenticated root.
    Arc::get_mut(&mut shield).unwrap().inner.follow_root_fault = Some(2);
    let result = shield
        .check_release_with(result.checkpoint, None, limits(8))
        .await
        .unwrap();
    assert_eq!(result.end, ReleaseSearchEnd::Absent);
    result.check.unwrap().unwrap();
}

#[tokio::test]
async fn wrong_node_bytes_are_a_read_failure_and_can_be_retried() {
    let mut first = release(1, Layout::Normal);
    first
        .origin
        .follow_roots
        .insert(1, first.origin.root.take().unwrap());
    let shield = Arc::new(
        ShieldedStore::builder(first.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let key = first.node;
    let start = usize::try_from(key.offset).unwrap();
    let end = start + usize::try_from(key.len).unwrap();
    let codec = &mut crate::codec::GrainCodec::new().unwrap();
    let original = crate::shield::lock(&shield.inner.bins)[&key.digest][start..end].to_vec();
    let mut wrong_node = codec.decompress_frame(&original).unwrap();
    let name = wrong_node
        .windows(4)
        .position(|word| word == b"file")
        .unwrap();
    wrong_node[name] = b't';
    let wrong_frame = codec.compress_grain(&wrong_node).unwrap();
    assert_eq!(wrong_frame.len(), original.len());
    crate::shield::lock(&shield.inner.bins)
        .get_mut(&key.digest)
        .unwrap()[start..end]
        .copy_from_slice(&wrong_frame);
    let damaged = shield
        .check_release_with(None, None, limits(8))
        .await
        .unwrap();
    assert!(matches!(
        damaged.check.unwrap(),
        Err(ReleaseCheckError::Read(_))
    ));
    crate::shield::lock(&shield.inner.bins)
        .get_mut(&key.digest)
        .unwrap()[start..end]
        .copy_from_slice(&original);
    let repaired = shield
        .check_release_with(damaged.checkpoint, None, limits(8))
        .await
        .unwrap();
    shield.adopt(repaired.check.unwrap().unwrap()).unwrap();
}

#[tokio::test]
async fn conflicting_extent_claims_are_removed_even_if_one_is_unreferenced() {
    let mut first = release(1, Layout::Duplicate);
    let collided = first.old;
    let shared = first.shared;
    first
        .origin
        .follow_roots
        .insert(1, first.origin.root.take().unwrap());
    let shield = Arc::new(
        ShieldedStore::builder(first.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let result = shield
        .check_release_with(None, None, limits(8))
        .await
        .unwrap();
    shield.adopt(result.check.unwrap().unwrap()).unwrap();
    super::assert_origin_reads(&shield, collided, 2);
    super::assert_origin_reads(&shield, shared, 1);
}

#[tokio::test]
async fn gives_an_expired_link_share_its_own_stop_reason() {
    let mut first = release(1, Layout::Normal);
    first
        .origin
        .follow_roots
        .insert(1, first.origin.root.take().unwrap());
    let shield = Arc::new(
        ShieldedStore::builder(first.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let mut expired = limits(8);
    expired.link_timeout = Duration::ZERO;
    let result = shield
        .check_release_with(None, None, expired)
        .await
        .unwrap();
    assert_eq!(result.end, ReleaseSearchEnd::Limit);
    assert!(result.checkpoint.is_none());
    assert_eq!(
        shield
            .inner
            .follow_root_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn a_bad_signature_at_the_tip_is_revisited_from_the_last_signed_root() {
    let first = release(1, Layout::Normal);
    let mut second = release_with_parent(2, Layout::Normal, Some(first.root));
    let good = second.origin.root.take().unwrap();
    let mut damaged = good.clone();
    *damaged.last_mut().unwrap() ^= 1;
    second
        .origin
        .follow_roots
        .insert(1, first.origin.root.unwrap());
    second.origin.follow_roots.insert(2, damaged);
    let mut shield = Arc::new(
        ShieldedStore::builder(second.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let result = shield
        .check_release_with(None, None, limits(8))
        .await
        .unwrap();
    assert_eq!(result.end, ReleaseSearchEnd::Absent);
    assert_eq!(result.checkpoint.as_ref().unwrap().sequence(), 1);
    Arc::get_mut(&mut shield)
        .unwrap()
        .inner
        .follow_roots
        .insert(2, good);
    let repaired = shield
        .check_release_with(result.checkpoint, None, limits(8))
        .await
        .unwrap();
    assert_eq!(repaired.checkpoint.unwrap().sequence(), 2);
    shield.adopt(repaired.check.unwrap().unwrap()).unwrap();
}

#[test]
fn a_dropped_worker_releases_its_slot_and_discards_content() {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            use crate::shield::tests::poll_once;
            use std::sync::atomic::Ordering;
            use std::task::Waker;

            let mut first = release(1, Layout::Normal);
            first
                .origin
                .follow_roots
                .insert(1, first.origin.root.take().unwrap());
            first.origin.gate.close();
            let shield = Arc::new(
                ShieldedStore::builder(first.origin, cfg(ShieldMode::Retain)).build_pending(
                    VOLUME.into(),
                    1,
                    first.keys,
                    first.root,
                ),
            );
            let mut parked = Box::pin(shield.check_release_with(None, None, limits(8)));
            assert!(poll_once(parked.as_mut(), Waker::noop()).is_pending());
            tokio::time::timeout(Duration::from_secs(5), async {
                while shield.inner.reads.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let mut concurrent = Box::pin(shield.check_release_with(None, None, limits(8)));
            assert!(matches!(
                poll_once(concurrent.as_mut(), Waker::noop()),
                std::task::Poll::Ready(Err(ReleaseCheckError::Busy))
            ));
            drop(concurrent);

            drop(parked);
            let stopped = tokio::time::timeout(Duration::from_secs(5), async {
                while Arc::strong_count(&shield) != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            if stopped.is_err() {
                shield.inner.gate.open();
            }
            stopped.unwrap();
            assert!(shield.release().is_none());
            shield.inner.gate.open();
            let retry = shield
                .check_release_with(None, None, limits(8))
                .await
                .unwrap();
            shield.adopt(retry.check.unwrap().unwrap()).unwrap();
            assert_eq!(shield.inner.reads.load(Ordering::SeqCst), 2);
        });
}

/// Expires followed evidence while the adopter is waiting for the publication table.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::await_holding_lock,
    reason = "the test holds the table across the contention signal and paused clock advance"
)]
async fn expired_followed_evidence_cannot_be_adopted() {
    use crate::shield::policy::{PolicyPoint, TEST_HOOK};

    struct ClearPolicyHook;

    impl Drop for ClearPolicyHook {
        /// Drops any unconsumed hook, closing its signal even on unwind.
        fn drop(&mut self) {
            drop(TEST_HOOK.take());
        }
    }

    let mut first = release(1, Layout::Normal);
    first
        .origin
        .follow_roots
        .insert(1, first.origin.root.take().unwrap());
    let shield = Arc::new(
        ShieldedStore::builder(first.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );
    let limits = limits(8);
    let result = shield.check_release_with(None, None, limits).await.unwrap();
    let evidence = result.check.unwrap().unwrap();
    let result = {
        let table = crate::shield::lock(&shield.table);
        let (blocked, waiting) = tokio::sync::oneshot::channel();
        let adopter = Arc::clone(&shield);
        #[expect(
            clippy::disallowed_methods,
            reason = "adopt blocks on a synchronous publication lock"
        )]
        let adopting = tokio::task::spawn_blocking(move || {
            let _clear_hook = ClearPolicyHook;
            TEST_HOOK.set(Some((
                PolicyPoint::PublicationTableBlocked,
                Box::new(move || blocked.send(()).unwrap()),
            )));
            adopter.adopt(evidence)
        });
        // A running blocking task suppresses paused-clock auto-advance.
        tokio::time::resume();
        let contention = tokio::time::timeout(Duration::from_secs(5), waiting).await;
        tokio::time::pause();
        contention
            .expect("timed out waiting for publication table contention")
            .expect("adopter exited before signalling publication table contention");
        tokio::time::advance(limits.content_timeout).await;
        drop(table);
        adopting.await.unwrap()
    };
    assert_eq!(result, Err(AdoptError::ContentExpired));
    assert!(shield.release().is_none());

    let startup = shield
        .check_configured_release(100, 0)
        .await
        .unwrap()
        .unwrap();
    tokio::time::advance(limits.content_timeout).await;
    shield.adopt(startup).unwrap();
}

#[tokio::test]
async fn fresh_search_uses_active_bytes_for_candidates_and_forks() {
    use std::sync::atomic::Ordering;

    for start in [true, false] {
        let mut first = release(1, Layout::Normal);
        first
            .origin
            .follow_roots
            .insert(1, first.origin.root.take().unwrap());
        let mut shield = Arc::new(
            ShieldedStore::builder(first.origin, cfg(ShieldMode::Retain)).build_pending(
                VOLUME.into(),
                1,
                first.keys,
                first.root,
            ),
        );
        let evidence = if start {
            shield
                .check_configured_release(100, 0)
                .await
                .unwrap()
                .unwrap()
        } else {
            shield
                .check_release_with(None, None, limits(8))
                .await
                .unwrap()
                .check
                .unwrap()
                .unwrap()
        };
        shield.adopt(evidence).unwrap();

        let mut next = release_with_parent(2, Layout::Normal, Some(first.root));
        let good = next.origin.root.take().unwrap();
        let wrong = release_with_parent(2, Layout::Normal, Some(GrainId::of(b"fork")));
        next.origin
            .follow_roots
            .insert(2, wrong.origin.root.unwrap());
        next.origin.follow_root_fault = Some(1);
        Arc::get_mut(&mut shield).unwrap().inner = next.origin;
        let fork = shield
            .check_release_with(None, None, limits(8))
            .await
            .unwrap();
        assert_eq!(fork.end, ReleaseSearchEnd::Fork);
        assert!(fork.check.is_none());
        assert_eq!(shield.inner.follow_root_reads.load(Ordering::SeqCst), 1);

        Arc::get_mut(&mut shield)
            .unwrap()
            .inner
            .follow_roots
            .insert(2, good);
        let result = shield
            .check_release_with(None, None, limits(8))
            .await
            .unwrap();
        assert_eq!(result.end, ReleaseSearchEnd::Absent);
        assert_eq!(result.checkpoint.unwrap().sequence(), 2);
        shield.adopt(result.check.unwrap().unwrap()).unwrap();
        assert_eq!(shield.release().unwrap().1, 2);
        assert_eq!(shield.inner.follow_root_reads.load(Ordering::SeqCst), 3);
    }
}

/// Discards a queued worker before it can probe the origin or hold up a retry.
#[test]
fn a_cancelled_queued_check_releases_its_slot_when_discarded() {
    use crate::shield::tests::poll_once;
    use std::sync::atomic::Ordering;
    use std::task::{Poll, Waker};

    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let mut first = release(1, Layout::Normal);
            first
                .origin
                .follow_roots
                .insert(1, first.origin.root.take().unwrap());
            let shield = Arc::new(
                ShieldedStore::builder(first.origin, cfg(ShieldMode::Retain)).build_pending(
                    VOLUME.into(),
                    1,
                    first.keys,
                    first.root,
                ),
            );
            let (started, running) = tokio::sync::oneshot::channel();
            let (unblock, wait_for_release) = std::sync::mpsc::channel();
            #[expect(
                clippy::disallowed_methods,
                reason = "the test occupies the actual blocking pool's only worker"
            )]
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = wait_for_release.recv();
            });
            running.await.unwrap();
            let mut queued = Box::pin(shield.check_release_with(None, None, limits(8)));
            assert!(poll_once(queued.as_mut(), Waker::noop()).is_pending());
            let mut concurrent = Box::pin(shield.check_release_with(None, None, limits(8)));
            assert!(matches!(
                poll_once(concurrent.as_mut(), Waker::noop()),
                Poll::Ready(Err(ReleaseCheckError::Busy))
            ));
            drop((queued, concurrent));
            unblock.send(()).unwrap();
            blocker.await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while Arc::strong_count(&shield) != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                shield.inner.follow_root_reads.load(Ordering::SeqCst),
                0,
                "a cancelled queued check probed the origin"
            );
            assert_eq!(shield.inner.meta_reads.load(Ordering::SeqCst), 0);
            assert_eq!(shield.inner.reads.load(Ordering::SeqCst), 0);
            let retry = shield
                .check_release_with(None, None, limits(8))
                .await
                .unwrap();
            shield.adopt(retry.check.unwrap().unwrap()).unwrap();
            assert!(shield.inner.follow_root_reads.load(Ordering::SeqCst) > 0);
        });
}

#[tokio::test]
async fn checkpoints_cannot_cross_shields_or_retired_bases() {
    let first = release(1, Layout::Normal);
    let mut second = release_with_parent(2, Layout::Normal, Some(first.root));
    second
        .origin
        .follow_roots
        .insert(1, first.origin.root.unwrap());
    second
        .origin
        .follow_roots
        .insert(2, second.origin.root.take().unwrap());
    let other = release(1, Layout::Normal);
    let other = Arc::new(
        ShieldedStore::builder(other.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            other.keys,
            other.root,
        ),
    );
    let shield = Arc::new(
        ShieldedStore::builder(second.origin, cfg(ShieldMode::Retain)).build_pending(
            VOLUME.into(),
            1,
            first.keys,
            first.root,
        ),
    );

    let saved = shield
        .check_release_with(None, Some(2), limits(8))
        .await
        .unwrap()
        .checkpoint
        .unwrap();
    let foreign = other
        .check_release_with(Some(saved.clone()), None, limits(8))
        .await;
    assert!(matches!(foreign, Err(ReleaseCheckError::WrongCheckpoint)));

    let checked = shield
        .check_release_with(None, None, limits(8))
        .await
        .unwrap();
    shield.adopt(checked.check.unwrap().unwrap()).unwrap();
    let stale = shield
        .check_release_with(Some(saved), None, limits(8))
        .await;
    assert!(matches!(stale, Err(ReleaseCheckError::WrongCheckpoint)));

    let fixed = Arc::new(release(1, Layout::Normal).build(64 * 1024, 100).unwrap());
    assert!(matches!(
        fixed.check_release_with(None, None, limits(8)).await,
        Err(ReleaseCheckError::FixedPolicy)
    ));
}
