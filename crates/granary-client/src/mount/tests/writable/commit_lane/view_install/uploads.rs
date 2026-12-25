// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::mount::tests::writable::{expire_once_entered, finish, watchdog};
use crate::overlay_test_support::{
    AuthorityState, BinPutFault, BinPuts, RangeReadPause, paused_runtime,
};
use std::time::Duration;

/// Installs an authority trace on the mount's existing transport.
fn trace(fixture: &HookedMount, faults: impl IntoIterator<Item = (usize, BinPutFault)>) {
    fixture.state.lock().unwrap().bin_puts = Some(BinPuts {
        faults: faults.into_iter().collect(),
        ..BinPuts::default()
    });
}

/// Counts PUT attempts, including unanswered requests.
fn attempt_count(state: &Mutex<AuthorityState>) -> usize {
    state
        .lock()
        .unwrap()
        .bin_puts
        .as_ref()
        .unwrap()
        .attempts
        .len()
}

/// Reads the verified current table and shard entries from the stored landing.
fn landed_map(fixture: &HookedMount, seq: u64) -> crate::publish::RemoteState {
    fixture
        .runtime
        .block_on(crate::publish::state_from_head(
            &fixture.tree.remote,
            &fixture.tree.volume,
            seq,
            &fixture.store_root(seq),
            &trusted(&fixture.tree),
        ))
        .unwrap()
}

/// Holds the next traced bin PUT and records the preceding metadata count.
fn hold_put(fixture: &HookedMount) -> (Arc<RangeReadPause>, usize) {
    let pause = RangeReadPause::armed();
    let mut state = fixture.state.lock().unwrap();
    let puts = state.bin_puts.as_mut().unwrap();
    puts.next_pause = Some(pause.clone());
    (pause, puts.meta.len())
}

/// Fences the mount's commit lane with a local commit conflict.
fn fence(fixture: &HookedMount) {
    fixture
        .mount()
        .shared_mediator()
        .with(|local| {
            let _ = local.fence_commit_conflict();
            Ok(())
        })
        .unwrap();
}

/// Cuts a background rebase and advances the head before resuming the lane.
fn rebase_after_cut(forget_lane: bool) {
    let mut fixture = HookedMount::new();
    trace(&fixture, []);
    fixture.close(fixture.dirty());
    fixture.construct_latched(70).unwrap();
    let original = {
        let state = fixture.state.lock().unwrap();
        let trace = state.bin_puts.as_ref().unwrap();
        assert_eq!(trace.attempts.len(), 1);
        assert_eq!(trace.attempts[0].stored, Some(true));
        trace.attempts[0].digest
    };
    let file = GrainId::of(&dirty_bytes());
    disjoint_head(&fixture.tree, &fixture.runtime);
    fixture.tree.seq = remote_seq(&fixture.tree, &fixture.runtime);
    let first_base = landed_map(&fixture, 2);
    let budget = crate::sync::commit_send_budget();
    fixture
        .state
        .lock()
        .unwrap()
        .bin_puts
        .as_mut()
        .unwrap()
        .faults
        .insert(
            1,
            BinPutFault::Delay(budget.saturating_add(Duration::from_secs(1))),
        );
    let driver = RunningLoop::start(
        fixture.engine.clone(),
        crate::SyncOptions::default(),
        80,
        Events::default(),
    );
    assert!(within_five_seconds(|| attempt_count(&fixture.state) == 2));
    driver.step(budget.checked_sub(Duration::from_secs(1)).unwrap());
    assert!(fixture.engine.live_pauses_for_test().is_empty());
    driver.step(Duration::from_secs(1));
    assert!(within_five_seconds(|| !fixture
        .engine
        .live_pauses_for_test()
        .is_empty()));
    assert!(fixture.retained());
    assert_eq!(fixture.pin().1, 1);
    drop(driver);
    if forget_lane {
        // Reconstruct the durable lane after dropping the process-local handle.
        fixture.engine.forget_commit_for_test();
    }

    rebasing_head(&fixture);
    let new_base = landed_map(&fixture, 3);
    assert!(new_base.bins.len() > first_base.bins.len());
    assert!(matches!(
        fixture.take_over_latched(81),
        crate::sync::Resumed::Ended { landed: true }
    ));
    assert_eq!(fixture.pin().1, 4);
    let result = landed_map(&fixture, 4);
    let entry = result.known[&file];
    assert_eq!(entry.bin_ordinal as usize, new_base.bins.len());
    assert_eq!(
        result.bins[entry.bin_ordinal as usize] == original,
        !forget_lane
    );
    assert_eq!(fixture.read_path(b"f.txt").unwrap(), dirty_bytes());
    let state = fixture.state.lock().unwrap();
    let puts = &state.bin_puts.as_ref().unwrap().attempts;
    assert_eq!(
        puts.iter().filter(|put| put.pieces.contains(&file)).count(),
        if forget_lane { 2 } else { 1 }
    );
    assert!(puts[1].stored.is_none());
    assert_ne!(puts[1].digest, puts[2].digest);
}

#[test]
fn background_rebase_keeps_uploads_across_a_drive_deadline_and_a_new_base() {
    rebase_after_cut(false);
}

#[test]
fn takeover_after_forgetting_the_lane_reuploads_the_pieces_of_a_rebase() {
    rebase_after_cut(true);
}

#[test]
fn published_fsync_takes_over_with_its_own_deadline_and_keeps_progress_on_install_failure() {
    let fixture = HookedMount::new();
    trace(&fixture, []);
    fixture.close(fixture.dirty());
    let runtime = paused_runtime();
    let construction_bound = Duration::from_secs(2);
    runtime
        .block_on(fixture.engine.construct_latched(
            crate::SyncOptions {
                resolution_bound: construction_bound,
                ..crate::SyncOptions::default()
            },
            &mut Entropy(70),
        ))
        .unwrap();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let (pause, _) = hold_put(&fixture);
    let (done, watch) = watchdog(pause.clone());
    let (cut, expired) = runtime.block_on(async {
        tokio::time::advance(construction_bound + Duration::from_secs(1)).await;
        let expire = expire_once_entered(
            pause.clone(),
            crate::TokioSyncRuntime.now(),
            crate::DEFAULT_RESOLUTION_BOUND,
        );
        let result = fixture
            .engine
            .publish_sync(
                crate::SyncTarget::Tree,
                crate::SyncOptions::default(),
                Entropy(80),
            )
            .wait()
            .await;
        (result, expire.await)
    });
    // The cancelled worker must stop while the PUT is still held.
    drop(runtime);
    finish(&done);
    pause.release();
    assert!(!watch.join().unwrap(), "watchdog released the held PUT");
    expired.expect("fsync must reach a PUT after construction's deadline");
    assert!(matches!(
        cut,
        Err(crate::CoordinationError::Refused("SyncDeadline"))
    ));
    assert!(fixture.retained());
    let file = GrainId::of(&dirty_bytes());
    let (original, interrupted, remaining) = {
        let state = fixture.state.lock().unwrap();
        let puts = &state.bin_puts.as_ref().unwrap().attempts;
        assert_eq!(puts.len(), 2);
        assert_eq!(puts[0].stored, Some(true));
        assert!(puts[0].pieces.contains(&file));
        assert_eq!(puts[1].stored, None);
        assert!(!puts[1].pieces.is_empty());
        assert!(!puts[1].pieces.contains(&file));
        (puts[0].digest, puts[1].digest, puts[1].pieces.clone())
    };

    fixture
        .faults
        .arm("sync.commit", "before_replace", 1, crate::FaultAction::Fail);
    let install = fixture.runtime.block_on(async {
        fixture
            .engine
            .publish_sync(
                crate::SyncTarget::Tree,
                crate::SyncOptions::default(),
                Entropy(81),
            )
            .wait()
            .await
    });
    assert!(matches!(
        install,
        Err(crate::CoordinationError::Refused("SyncInjectedFault"))
    ));
    assert_eq!(fixture.fired(), [("sync.commit", "before_replace", 1)]);
    assert!(fixture.retained());
    {
        let state = fixture.state.lock().unwrap();
        let puts = &state.bin_puts.as_ref().unwrap().attempts;
        assert_eq!(puts.len(), 3);
        assert_eq!(puts[1].stored, None);
        assert_eq!(puts[2].stored, Some(true));
        assert_eq!(puts[2].digest, interrupted);
        assert_ne!(puts[2].digest, original);
        assert_eq!(puts[2].pieces, remaining);
    }
    let map = landed_map(&fixture, 3);
    assert_eq!(map.bins[map.known[&file].bin_ordinal as usize], original);
    assert!(matches!(
        fixture.take_over_latched(82),
        crate::sync::Resumed::Ended { landed: true }
    ));
    assert_eq!(attempt_count(&fixture.state), 3);
    assert!(!fixture.engine.has_commit_uploads_for_test());
    assert_eq!(fixture.pin().1, 3);
}

#[test]
fn terminal_fence_clears_uploads_and_refuses_the_old_lane() {
    let fixture = HookedMount::new();
    trace(&fixture, []);
    fixture.close(fixture.dirty());
    let lane = fixture.construct_latched(70).unwrap();
    assert!(fixture.engine.has_commit_uploads_for_test());
    disjoint_head(&fixture.tree, &fixture.runtime);
    let (pause, initial_meta) = hold_put(&fixture);
    let mut driver = RunningLoop::start(
        fixture.engine.clone(),
        crate::SyncOptions::default(),
        80,
        Events::default(),
    );
    assert!(pause.wait_entered());
    fence(&fixture);
    pause.release();
    driver.finish(crate::LiveEnd::Fenced);
    assert!(fixture.changes().is_empty());
    {
        let state = fixture.state.lock().unwrap();
        let puts = state.bin_puts.as_ref().unwrap();
        assert_eq!(puts.attempts[1].stored, Some(true));
        assert_eq!(
            puts.meta.len(),
            initial_meta,
            "a fenced PUT may land, but may not produce mappings"
        );
    }
    assert!(!fixture.engine.has_commit_uploads_for_test());
    let attempts = attempt_count(&fixture.state);
    assert!(matches!(
        fixture.drive(&lane, 81),
        Err(crate::CoordinationError::Fenced {
            recorded_generation: None
        })
    ));
    assert_eq!(attempt_count(&fixture.state), attempts);
    assert!(!fixture.engine.has_commit_uploads_for_test());
}

#[test]
fn a_refused_second_construction_discards_retry_progress() {
    use granary_core::rootstore::RootStoreError;

    for explicit_put in [false, true] {
        let fixture = HookedMount::new();
        trace(
            &fixture,
            [(0, BinPutFault::Unavailable), (1, BinPutFault::Refused)],
        );
        fixture.close(fixture.dirty());
        assert!(matches!(
            fixture.construct_latched(70),
            Err(crate::CoordinationError::Recovery(
                crate::RecoveryError::Preparation(crate::PublishError::Remote(
                    RootStoreError::Unavailable { status: 503, .. }
                ))
            ))
        ));
        assert!(fixture.engine.has_commit_uploads_for_test());
        if explicit_put {
            assert!(matches!(
                fixture.construct_latched(71),
                Err(crate::CoordinationError::Recovery(
                    crate::RecoveryError::Preparation(crate::PublishError::Remote(
                        RootStoreError::UnexpectedStatus {
                            operation: "PUT bin",
                            status: 403,
                            ..
                        }
                    ))
                ))
            ));
        } else {
            let refused = fixture.runtime.block_on(fixture.engine.construct_latched(
                crate::SyncOptions {
                    workspace_bytes: 0,
                    ..crate::SyncOptions::default()
                },
                &mut Entropy(71),
            ));
            assert!(matches!(
                refused,
                Err(crate::CoordinationError::Refused("SyncWorkspaceExhausted"))
            ));
        }
        assert_eq!(
            attempt_count(&fixture.state),
            if explicit_put { 2 } else { 1 }
        );
        assert!(!fixture.engine.has_commit_uploads_for_test());
    }
}

/// A transient metadata read failure keeps the already confirmed bin on the lane.
#[test]
fn metadata_read_failure_settles_confirmed_uploads_by_cause() {
    use granary_core::rootstore::{RefusalKind, RootStoreError};

    for (error, retain) in [
        (
            RootStoreError::UnexpectedStatus {
                operation: "GET meta",
                status: 504,
                token: None,
            },
            true,
        ),
        (
            RootStoreError::RefusedResponse {
                reason: "fixture framing".into(),
                kind: RefusalKind::Framing,
            },
            true,
        ),
        (
            RootStoreError::RefusedResponse {
                reason: "fixture no progress".into(),
                kind: RefusalKind::NoProgress,
            },
            true,
        ),
        (
            RootStoreError::RefusedResponse {
                reason: "fixture over cap".into(),
                kind: RefusalKind::OverCap,
            },
            false,
        ),
    ] {
        let fixture = HookedMount::new();
        trace(&fixture, []);
        fixture.close(fixture.dirty());
        fixture.state.lock().unwrap().next_status = Some(Ok(crate::StatusResponse::Internal));
        assert!(matches!(
            fixture.construct_latched(70),
            Err(crate::CoordinationError::Refused("SyncCommitBootstrap"))
        ));
        let original = {
            let state = fixture.state.lock().unwrap();
            let puts = &state.bin_puts.as_ref().unwrap().attempts;
            assert_eq!(puts.len(), 1);
            assert_eq!(puts[0].stored, Some(true));
            puts[0].digest
        };
        fixture.state.lock().unwrap().next_meta_error = Some(error.clone());
        assert!(matches!(
            fixture.construct_latched(71),
            Err(crate::CoordinationError::Recovery(crate::RecoveryError::Preparation(
                crate::PublishError::Remote(actual)
            ))) if actual == error
        ));
        assert_eq!(attempt_count(&fixture.state), 1);
        fixture.construct_latched(72).unwrap();
        let state = fixture.state.lock().unwrap();
        let puts = &state.bin_puts.as_ref().unwrap().attempts;
        if retain {
            assert_eq!(puts.len(), 1);
        } else {
            assert_eq!(puts.len(), 2);
            assert_eq!(puts[1].digest, original);
            assert_eq!(puts[1].stored, Some(false));
        }
    }
}

/// Only a retryable publication bootstrap failure keeps the confirmed bins.
#[test]
fn bootstrap_status_failure_settles_confirmed_uploads_by_cause() {
    use crate::{AuthorityError, StatusRefusal, StatusResponse, StatusServiceReason};

    for (answer, retain) in [
        (
            Ok(StatusResponse::ServiceUnavailable(
                StatusServiceReason::Unavailable,
            )),
            true,
        ),
        (Err(AuthorityError::Elapsed), true),
        (
            Err(AuthorityError::Transport("status transport stopped".into())),
            true,
        ),
        (crate::validate_status_observation(&[]), true),
        (Ok(StatusResponse::Internal), true),
        (
            Ok(StatusResponse::ServiceUnavailable(
                StatusServiceReason::Fenced,
            )),
            false,
        ),
        (Ok(StatusResponse::Refused(StatusRefusal::NoLog)), false),
    ] {
        let fixture = HookedMount::new();
        trace(&fixture, []);
        fixture.close(fixture.dirty());
        fixture.state.lock().unwrap().next_status = Some(answer);
        assert!(matches!(
            fixture.construct_latched(70),
            Err(crate::CoordinationError::Refused("SyncCommitBootstrap"))
        ));
        assert_eq!(attempt_count(&fixture.state), 1);
        assert_eq!(fixture.engine.has_commit_uploads_for_test(), retain);
        fixture.construct_latched(71).unwrap();
        assert_eq!(attempt_count(&fixture.state), if retain { 1 } else { 2 });
    }
}

#[test]
fn a_fence_before_the_next_construction_discards_retry_progress() {
    let fixture = HookedMount::new();
    trace(&fixture, [(0, BinPutFault::Unavailable)]);
    fixture.close(fixture.dirty());
    assert!(fixture.construct_latched(70).is_err());
    assert!(fixture.engine.has_commit_uploads_for_test());
    fence(&fixture);
    assert!(matches!(
        fixture.construct_latched(71),
        Err(crate::CoordinationError::Fenced { .. })
    ));
    assert_eq!(attempt_count(&fixture.state), 1);
    assert!(!fixture.engine.has_commit_uploads_for_test());
}

#[test]
fn published_fsync_reports_a_fence_during_a_rebase_put() {
    let fixture = HookedMount::new();
    trace(&fixture, []);
    fixture.close(fixture.dirty());
    fixture.construct_latched(70).unwrap();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let (pause, initial_meta) = hold_put(&fixture);
    let waiter = {
        let _entered = fixture.runtime.enter();
        fixture.engine.publish_sync(
            crate::SyncTarget::Tree,
            crate::SyncOptions::default(),
            Entropy(80),
        )
    };
    assert!(pause.wait_entered());
    fence(&fixture);
    pause.release();
    let result = fixture.runtime.block_on(waiter.wait());
    assert!(matches!(
        result,
        Err(crate::CoordinationError::Fenced {
            recorded_generation: None
        })
    ));
    {
        let state = fixture.state.lock().unwrap();
        let puts = state.bin_puts.as_ref().unwrap();
        assert_eq!(puts.attempts.len(), 2);
        assert_eq!(puts.attempts[1].stored, Some(true));
        assert_eq!(puts.meta.len(), initial_meta, "no metadata after the fence");
    }
    assert!(!fixture.engine.has_commit_uploads_for_test());
}

/// Publishes the mount's base with one free bin table slot.
fn tree_with_one_bin_slot() -> PublishedTree {
    use granary_core::binmap;

    let mut tree = mounted_operation_tree();
    let runtime = crate::overlay_test_support::current_thread_runtime();
    let (parent, mut doc) = root_doc(&tree, &runtime, tree.seq);
    runtime.block_on(async {
        let volume = tree.volume.as_str();
        let remote = &tree.remote;
        let index =
            binmap::decode_binmap_index(&remote.get_meta(volume, &doc.binmap_index).await.unwrap())
                .unwrap();
        let mut bins =
            binmap::decode_bin_table(&remote.get_meta(volume, &index.bin_table).await.unwrap())
                .unwrap();
        let available = binmap::BIN_TABLE_MAX_BINS as usize - 1 - bins.len();
        bins.extend(crate::publish::full_bin_table().into_iter().take(available));
        let table = binmap::encode_bin_table(&bins).unwrap();
        let table_id = GrainId::of(&table);
        remote.put_meta(volume, &table_id, table).await.unwrap();
        let bytes =
            binmap::encode_binmap_index(index.prefix_bits, table_id, &index.shards).unwrap();
        doc.binmap_index = GrainId::of(&bytes);
        remote
            .put_meta(volume, &doc.binmap_index, bytes)
            .await
            .unwrap();
    });
    doc.parent = Some(parent);
    doc.seq += 1;
    tree.binmap_index = doc.binmap_index;
    tree.seq = sign_and_put(&tree, &runtime, doc);
    tree
}

/// With one slot left, a failed PUT's small-bin retry fits the fresh packing budget.
#[test]
fn capacity_fallback_fits_the_same_mount_workspace_as_fresh_packing() {
    let bytes = granary_core::testkit::fill(1, 8 * 1024 * 1024);
    // The table GET and PUT, grain reads and bin PUT each cost about 64 MiB.
    // Leave room for metadata, but less than another pass over the file grains.
    let options = crate::SyncOptions {
        workspace_bytes: 288 * 1024 * 1024,
        ..crate::SyncOptions::default()
    };
    for cut in [false, true] {
        let fixture = HookedMount::with_tree(Paths::new(), tree_with_one_bin_slot());
        assert_eq!(fixture.pin().1, fixture.tree.seq);
        trace(&fixture, cut.then_some((0, BinPutFault::Unavailable)));
        fixture.close(fixture.dirty_with(&bytes));
        let construct = |seed| {
            fixture.runtime.block_on(
                fixture
                    .engine
                    .construct_latched(options, &mut Entropy(seed)),
            )
        };
        if cut {
            assert!(matches!(
                construct(70),
                Err(crate::CoordinationError::Recovery(
                    crate::RecoveryError::Preparation(crate::PublishError::Remote(
                        granary_core::rootstore::RootStoreError::Unavailable {
                            operation: "PUT bin",
                            status: 503,
                        }
                    ))
                ))
            ));
        }
        construct(71).unwrap();
        let state = fixture.state.lock().unwrap();
        let puts = &state.bin_puts.as_ref().unwrap().attempts;
        assert_eq!(puts.len(), if cut { 2 } else { 1 });
        let put = puts.last().unwrap();
        assert_eq!(put.stored, Some(true));
        assert!(put.len as u64 > granary_core::binfmt::BIN_RETRY_TARGET_BYTES);
        if cut {
            assert_eq!(puts[0].digest, put.digest);
            assert_eq!(puts[0].pieces, put.pieces);
        }
    }
}

#[test]
fn a_landing_resets_the_next_background_construction_to_large_bins() {
    let fixture = HookedMount::new();
    trace(&fixture, []);
    let bytes = granary_core::testkit::fill(1, 8 * 1024 * 1024);
    fixture.close(fixture.dirty_with(&bytes));
    fixture
        .state
        .lock()
        .unwrap()
        .bin_puts
        .as_mut()
        .unwrap()
        .faults
        .insert(0, BinPutFault::Unavailable);
    assert!(fixture.construct_latched(70).is_err());
    let lane = fixture.construct_latched(71).unwrap();
    assert!(landed(&fixture.drive(&lane, 80)));
    assert!(!fixture.engine.has_commit_uploads_for_test());
    let attempts = attempt_count(&fixture.state);
    let bytes = granary_core::testkit::fill(2, 8 * 1024 * 1024);
    fixture.close(fixture.dirty_with(&bytes));
    fixture.construct_latched(72).unwrap();
    let state = fixture.state.lock().unwrap();
    let puts = &state.bin_puts.as_ref().unwrap().attempts;
    assert!(puts[0].len as u64 > granary_core::binfmt::BIN_RETRY_TARGET_BYTES);
    assert!(puts[1..attempts].len() > 1);
    assert_eq!(puts.len(), attempts + 1);
    assert!(puts[attempts].len as u64 > granary_core::binfmt::BIN_RETRY_TARGET_BYTES);
}
