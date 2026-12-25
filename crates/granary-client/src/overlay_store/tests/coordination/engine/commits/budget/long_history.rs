// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! Commits that lost their base on a volume with a long history.

use super::outage_window::Live;
use super::*;
use crate::overlay_test_support::{paused_runtime, within_wall_bound};
use crate::store::HistoryArea;
use granary_core::history_point::{HistoryBinding, HistoryPoint};
use std::num::NonZeroU64;
use tokio::sync::oneshot;

/// A mount that landed `versions - 1` commits over the first version.
pub(in super::super) async fn long_history(versions: usize) -> Fixture {
    let f = Fixture::new().await;
    for (version, seed) in (2..=versions).zip((100..).step_by(2)) {
        f.create(&format!("h{version}"), b"history");
        super::published::commit_all(&f, seed).await;
    }
    assert_eq!(f.remote.published.lock().unwrap().len(), versions);
    f
}

/// Returns the fixture's history area without retaining its mediator lock.
pub(in super::super) fn history(f: &Fixture) -> Arc<HistoryArea> {
    f.store.lock().unwrap().clone_history().unwrap()
}

/// Scripts a foreign landing followed by acceptance of the rebase.
pub(in super::super) fn lose_base(f: &Fixture) {
    f.remote
        .publication_plan
        .lock()
        .unwrap()
        .extend([PublishPlan::StaleForeign, PublishPlan::Land]);
}

/// Stages a file and constructs a retained commit for it.
pub(in super::super) async fn construct(
    f: &Fixture,
    name: &str,
    seed: u8,
) -> crate::RetainedCommit {
    f.create(name, b"ours");
    f.engine
        .construct_commit(SyncOptions::default(), &mut Entropy(seed))
        .await
        .unwrap()
}

/// The root and sheaf reads served by the remote and its read facades.
pub(in super::super) fn reads(remote: &Remote) -> (u64, usize) {
    let fetched = remote.objects.fetched.lock().unwrap();
    let sheaves = fetched.iter().filter(|kind| **kind == "sheaf").count();
    (remote.root_reads.load(Ordering::Relaxed), sheaves)
}

/// The reads of a commit that loses its base, after an earlier commit that
/// did.
async fn second_rebase_reads(versions: usize) -> (u64, usize) {
    let f = long_history(versions).await;
    let mut before = (0, 0);
    for (name, seed) in [("first", 60), ("second", 70)] {
        let lane = construct(&f, name, seed).await;
        lose_base(&f);
        before = reads(&f.remote);
        let result = drive(&f, &lane, &mut Delay).await;
        assert_eq!(outcome(&result), "Landed", "{result:?}");
    }
    let after = reads(&f.remote);
    (after.0 - before.0, after.1 - before.1)
}

#[tokio::test(start_paused = true)]
async fn rebase_reads_do_not_grow_with_the_history() {
    let short = second_rebase_reads(3).await;
    let long = second_rebase_reads(15).await;
    assert_eq!(
        (long.0.abs_diff(short.0), long.1.abs_diff(short.1)),
        (0, 0),
        "extra root and sheaf reads: short {short:?}, long {long:?}"
    );
}

/// Runs the live loop for an hour after another writer took the base, with
/// eight seconds for each root of the history.
async fn rebase_lands_in_an_hour(versions: usize, f: &Fixture) {
    f.create("ours", b"ours");
    lose_base(f);
    f.remote.every_probe_ms.store(8_000, Ordering::Relaxed);
    let started = TokioSyncRuntime.now();
    let mut live = Live::new(f);
    let mut retried_before_landing = false;
    while !live.ended && started.elapsed() < Duration::from_hours(1) {
        live.run(Duration::from_millis(250)).await;
        // The other writer's version, then ours.
        let roots = f.remote.published.lock().unwrap().len();
        let admission = f.store.lock().unwrap().sync_admission_open().unwrap();
        if roots == versions + 1 && !admission && !f.engine.live_pauses_for_test().is_empty() {
            assert!(started.elapsed() >= crate::sync::commit_send_budget());
            retried_before_landing = true;
        }
        if roots == versions + 2 && admission {
            assert!(
                retried_before_landing,
                "the walk did not reach a live retry"
            );
            assert_eq!(
                super::published::head_file(f, "ours").as_deref(),
                Some(b"ours".as_slice())
            );
            // The mount fetches the bytes of a landed file when it is read.
            let path = [name("ours")];
            let shown = f
                .store
                .lock()
                .unwrap()
                .overlay_transaction(|t| t.query_path(&path));
            let Ok(crate::OverlayQuery::Found(found)) = shown else {
                panic!("the mount does not show the landed file");
            };
            let entry = found.entry.unwrap();
            assert_eq!(entry.stage_id, None);
            let OverlayKind::File { content: Some(id) } = entry.kind else {
                panic!("the landed file has no content");
            };
            assert_eq!(f.content.read_content(id, 0, 4).unwrap(), b"ours");
            return;
        }
    }
    panic!("the live mount did not install the rebased commit within an hour");
}

/// Thirty versions at 8 s stand for a history that needs more than one try.
#[tokio::test(start_paused = true)]
async fn live_rebase_over_a_long_history_lands() {
    let f = long_history(30).await;
    rebase_lands_in_an_hour(30, &f).await;
    assert!(history(&f).faults.writes.load(Ordering::Relaxed) > 0);
}

/// The point in memory is enough for a mount that cannot use the file.
#[tokio::test(start_paused = true)]
async fn live_rebase_over_a_long_history_lands_without_the_file() {
    let f = long_history(30).await;
    let area = history(&f);
    let faults = &area.faults;
    faults.fail_reads.store(true, Ordering::Relaxed);
    *faults.before_write.lock().unwrap() = Some(Box::new(|| {
        Err(std::io::Error::other("injected save failure"))
    }));
    rebase_lands_in_an_hour(30, &f).await;
    assert_eq!(faults.writes.load(Ordering::Relaxed), 1);
}

/// A stalled save holds the store lock and suppresses further disk saves.
/// The first try times out. Local work can proceed and the next try can
/// advance the point in memory.
#[test]
fn a_hanging_save_costs_one_try_and_blocks_no_other_work() {
    stalled_history_io(Stall::Save);
}

/// A stalled read leaves the next check free to walk and record its point.
#[test]
fn a_hanging_read_costs_one_try_and_blocks_no_other_work() {
    stalled_history_io(Stall::Read);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stall {
    Read,
    Save,
}

/// Makes the next history read or save wait. The receiver reports that it
/// started, the sender lets it go on.
fn stall_next(
    area: &Arc<HistoryArea>,
    stall: Stall,
) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, wait_for_entry) = oneshot::channel();
    let (release, held) = oneshot::channel::<()>();
    let stall_worker = move || {
        let _ = entered.send(());
        let _ = held.blocking_recv();
    };
    match stall {
        Stall::Read => *area.faults.after_read.lock().unwrap() = Some(Box::new(stall_worker)),
        Stall::Save => {
            *area.faults.before_write.lock().unwrap() = Some(Box::new(move || {
                stall_worker();
                Ok(())
            }));
        }
    }
    (wait_for_entry, release)
}

/// Bounds the stalled-operation check independently of the paused clock.
fn stalled_history_io(stall: Stall) {
    within_wall_bound("stalled history I/O", Duration::from_secs(30), move || {
        paused_runtime().block_on(check_stalled_history_io(stall));
    });
}

/// Holds one history operation past a drive deadline, then verifies the next
/// drive and the lifetime of the store lock while the operation is still held.
async fn check_stalled_history_io(stall: Stall) {
    let f = long_history(3).await;
    let binding = {
        let store = f.store.lock().unwrap();
        let carrier = store.snapshot();
        HistoryBinding::new(&carrier.scope, &carrier.volume, trusted().publics()).unwrap()
    };
    let f = if stall == Stall::Read {
        let root = GrainId::of(&f.remote.published.lock().unwrap()[&3]);
        history(&f).put(
            binding,
            HistoryPoint {
                seq: NonZeroU64::new(3).unwrap(),
                root,
            },
        );
        f.restart_at_head().await
    } else {
        f
    };
    let area = history(&f);
    let (wait_for_entry, release) = stall_next(&area, stall);
    let lane = construct(&f, "ours", 70).await;
    lose_base(&f);
    let options = SyncOptions {
        deadline: Some(TokioSyncRuntime.now() + Duration::from_secs(3)),
        ..SyncOptions::default()
    };
    let (mut entropy, mut delay) = (Entropy(80), Delay);
    let mut first = Box::pin(f.engine.drive_commit(
        &lane,
        &mut entropy,
        &mut delay,
        RecoveryIntent::ExplicitRecovery,
        options,
    ));
    hold_until(
        &mut first,
        async { wait_for_entry.await.expect("the history hook was dropped") },
        "the history hook",
    )
    .await;
    assert!(
        f.store.try_lock().is_ok(),
        "the history operation holds the mediator"
    );
    f.create("meanwhile", b"local work");
    tokio::time::advance(Duration::from_secs(3)).await;
    let first = first.await;
    assert!(
        matches!(first, Err(CoordinationError::Refused("SyncDeadline"))),
        "{first:?}"
    );
    let retry = drive(&f, &lane, &mut Delay).await;
    assert_eq!(outcome(&retry), "Landed", "{retry:?}");
    let attempts = match stall {
        Stall::Read => &area.faults.reads,
        Stall::Save => &area.faults.writes,
    };
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    let Fixture {
        _scratch: scratch,
        content,
        ..
    } = f;
    let weak_engine = Arc::downgrade(&f.engine);
    drop((f.engine, f.store));
    assert!(weak_engine.upgrade().is_none());
    let opened = Store::open(&scratch.0);
    match stall {
        Stall::Read => drop(opened.expect("a running read leaves the store unlocked")),
        Stall::Save => assert!(matches!(opened, Err(crate::StoreError::Locked))),
    }
    let completed = content.blocking_completed.load(Ordering::Acquire);
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while content.blocking_completed.load(Ordering::Acquire) == completed {
            content.blocking_finished.notified().await;
        }
    })
    .await
    .expect("the released history operation did not finish");
    drop(Store::open(&scratch.0).expect("the store reopens after release"));
    assert!(matches!(area.begin_read(binding), Err(Some(point)) if point.seq.get() == 4));
}
