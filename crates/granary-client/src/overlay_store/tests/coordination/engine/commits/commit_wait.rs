// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! How long an fsync waits for the commit lane, and what ends its wait.

use super::*;

const BOUND: Duration = crate::DEFAULT_RESOLUTION_BOUND;

/// A fixture whose commit lane a construction holds, what discards that
/// construction, and one later stage.
async fn held_lane() -> (Fixture, impl FnOnce(&Fixture), u64) {
    let f = Fixture::new().await;
    f.create("first", b"committed in the background");
    let capture = f.engine.begin_commit(SyncOptions::default()).await.unwrap();
    let stage = f.create("later", b"synced by a program");
    let discard = |f: &Fixture| f.engine.discard_commit(capture).unwrap();
    (f, discard, stage)
}

/// An fsync of `stage` that is past its first look at the held lane.
async fn waiting_sync(f: &Fixture, stage: u64) -> crate::sync::SyncWaiter {
    let faults = f.store.lock().unwrap().fault_control();
    faults.trace_sync();
    let waiter = f
        .engine
        .sync(SyncTarget::Stage(stage), SyncOptions::default());
    let started = TokioSyncRuntime.now();
    while wait_passes(&faults) == 0 {
        assert!(started.elapsed() < BOUND, "the sync never waited");
        TokioSyncRuntime.sleep(Duration::from_millis(1)).await;
    }
    waiter
}

/// How often a sync has looked at the held lane and gone on waiting.
fn wait_passes(faults: &FaultControl) -> usize {
    faults
        .sync_fired()
        .iter()
        .filter(|event| (event.name, event.phase) == ("sync.commit_wait", "before"))
        .count()
}

/// The answer of `waiter` and the paused time it took from now.
async fn answered(waiter: crate::sync::SyncWaiter) -> (Result<(), String>, Duration) {
    let started = TokioSyncRuntime.now();
    let result = waiter.wait().await.map_err(|error| error.to_string());
    (result, started.elapsed())
}

#[tokio::test(start_paused = true)]
async fn fsync_waits_for_a_fifteen_second_commit() {
    let f = Fixture::new().await;
    f.create("first", b"committed in the background");
    let lane = f
        .engine
        .construct_commit(SyncOptions::default(), &mut Entropy(70))
        .await
        .unwrap();
    f.remote
        .publication_plan
        .lock()
        .unwrap()
        .push_back(PublishPlan::LandAfterDelay(Duration::from_secs(15)));
    let stage = f.create("later", b"synced by a program");
    let started = TokioSyncRuntime.now();
    // The engine's own task runs the sync while this one drives the commit.
    let waiter = f
        .engine
        .sync(SyncTarget::Stage(stage), SyncOptions::default());
    let landed = Box::pin(f.engine.drive_commit(
        &lane,
        &mut Entropy(80),
        &mut Delay,
        RecoveryIntent::Continue,
        SyncOptions::default(),
    ))
    .await
    .unwrap();
    assert!(matches!(landed.outcome, PublicationOutcome::Landed(_)));
    let (result, _) = answered(waiter).await;
    let elapsed = started.elapsed();
    assert_eq!(result, Ok(()));
    assert!(
        elapsed >= Duration::from_secs(15) && elapsed < BOUND,
        "waited {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn fsync_behind_a_stalled_commit_fails_at_its_deadline() {
    let (f, _discard, stage) = held_lane().await;
    let waiter = f
        .engine
        .sync(SyncTarget::Stage(stage), SyncOptions::default());
    let (result, elapsed) = answered(waiter).await;
    assert_eq!(
        result,
        Err("intent refused: SyncCommitUnresolved".to_owned())
    );
    assert!(
        elapsed >= BOUND && elapsed < BOUND + Duration::from_secs(1),
        "waited {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_lane_that_opens_between_the_check_and_the_wait_is_seen() {
    let (f, discard, stage) = held_lane().await;
    let faults = f.store.lock().unwrap().fault_control();
    faults.arm("sync.commit_wait", "before", 1, FaultAction::Block);
    // A panic below must not leave the blocked worker waiting.
    let _resume = published::ResumeOnDrop(&faults);
    let waiter = f
        .engine
        .sync(SyncTarget::Stage(stage), SyncOptions::default());
    // The blocked seam holds the paused clock, so only real time passes here:
    // at least ten seconds before this gives up.
    let mut looks = 0;
    while wait_passes(&faults) == 0 {
        assert!(looks < 10_000, "the sync never reached the held lane");
        looks += 1;
        crate::overlay_test_support::block_for_test(Duration::from_millis(1));
        tokio::task::yield_now().await;
    }
    discard(&f);
    faults.resume();
    let (result, elapsed) = answered(waiter).await;
    assert_eq!(result, Ok(()));
    assert!(elapsed < Duration::from_secs(1), "waited {elapsed:?}");
}

#[tokio::test(start_paused = true)]
async fn fsync_waits_again_when_another_commit_takes_the_lane() {
    let (f, discard, stage) = held_lane().await;
    let waiter = waiting_sync(&f, stage).await;
    discard(&f);
    // No await between the two: the woken sync finds the next commit's lane.
    let serial = f.store.lock().unwrap().close_sync_admission().unwrap();
    let mut waiter = Box::pin(answered(waiter));
    let held = TokioSyncRuntime
        .timeout_at(
            TokioSyncRuntime.now() + Duration::from_secs(12),
            &mut waiter,
        )
        .await;
    assert!(held.is_err(), "answered behind a held lane: {held:?}");
    f.store
        .lock()
        .unwrap()
        .cancel_unsent_commit(serial, None, 0)
        .unwrap();
    let (result, elapsed) = waiter.await;
    assert_eq!(result, Ok(()));
    assert!(elapsed < Duration::from_secs(13), "waited {elapsed:?}");
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_fsync_leaves_the_wait_at_once() {
    let (f, _discard, stage) = held_lane().await;
    let waiter = waiting_sync(&f, stage).await;
    let started = TokioSyncRuntime.now();
    let changed = f.engine.floor_changed_for_test();
    let ended = changed.notified();
    waiter.cancel();
    // The supervised sync sends this when it ends.
    ended.await;
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_commit_conflict_ends_the_wait_at_once() {
    let (f, _discard, stage) = held_lane().await;
    let waiter = waiting_sync(&f, stage).await;
    let _ = f.store.lock().unwrap().fence_commit_conflict();
    let started = TokioSyncRuntime.now();
    let result = waiter.wait().await;
    assert!(
        matches!(result, Err(CoordinationError::Fenced { .. })),
        "{result:?}"
    );
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn ownership_lost_without_a_wake_ends_the_wait_within_five_seconds() {
    let (f, _discard, stage) = held_lane().await;
    let waiter = waiting_sync(&f, stage).await;
    f.store
        .lock()
        .unwrap()
        .phase_for_test(granary_core::overlay_ownership::Phase::Fenced)
        .unwrap();
    let started = TokioSyncRuntime.now();
    let result = waiter.wait().await;
    assert!(
        matches!(result, Err(CoordinationError::Fenced { .. })),
        "{result:?}"
    );
    assert!(started.elapsed() <= Duration::from_secs(5));
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_leaves_a_waiting_fsync_its_deadline() {
    let (f, discard, stage) = held_lane().await;
    let waiter = waiting_sync(&f, stage).await;
    {
        let mut store = f.store.lock().unwrap();
        store.close_mutations();
        store.floor_changed.notify_waiters();
    }
    let mut waiter = Box::pin(answered(waiter));
    let held = TokioSyncRuntime
        .timeout_at(
            TokioSyncRuntime.now() + Duration::from_secs(20),
            &mut waiter,
        )
        .await;
    assert!(held.is_err(), "the shutdown ended the wait: {held:?}");
    discard(&f);
    assert_eq!(waiter.await.0, Ok(()));
}

/// Each waiter looks at the lane once: its bound is shorter than the recheck,
/// and the ends of the others must not wake it.
#[tokio::test(start_paused = true)]
async fn expiring_waiters_do_not_wake_each_other() {
    let (f, _discard, stage) = held_lane().await;
    let faults = f.store.lock().unwrap().fault_control();
    faults.trace_sync();
    let waiters: Vec<_> = (0..20)
        .map(|index| {
            f.engine.sync(
                SyncTarget::Stage(stage),
                SyncOptions {
                    resolution_bound: Duration::from_millis(3_000 + index * 50),
                    ..SyncOptions::default()
                },
            )
        })
        .collect();
    let count = waiters.len();
    for waiter in waiters {
        let (result, _) = answered(waiter).await;
        assert_eq!(
            result,
            Err("intent refused: SyncCommitUnresolved".to_owned())
        );
    }
    assert_eq!(wait_passes(&faults), count);
}
