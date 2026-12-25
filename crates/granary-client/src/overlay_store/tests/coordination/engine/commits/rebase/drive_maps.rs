// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A drive's held maps while a merge outlives its caller, and at the landing.

use super::super::takeover::sends;
use super::*;

/// The metadata objects read from the remote so far.
fn meta_reads(fixture: &Fixture) -> usize {
    fixture.remote.objects.reads.lock().unwrap().len()
}

/// A publish answer cannot overwrite a newer generation of the retained record.
#[tokio::test]
async fn a_publish_answer_refuses_a_changed_record() {
    use super::super::budget::saved;

    let (fixture, lane) = lost_race().await;
    fixture
        .remote
        .publication_plan
        .lock()
        .unwrap()
        .push_back(PublishPlan::Hold);
    let (mut secure, mut delay) = (Entropy(80), Delay);
    let mut driving = Box::pin(fixture.engine.drive_commit(
        &lane,
        &mut secure,
        &mut delay,
        RecoveryIntent::Continue,
        SyncOptions::default(),
    ));
    hold_until(
        &mut driving,
        fixture.remote.publish_hold.entered(1),
        "its publish",
    )
    .await;
    assert!(fixture.engine.drive_maps_for_test().strong_count() > 0);

    let mut newer = saved(&fixture);
    assert!(matches!(
        newer.phase,
        retained::Phase::AwaitingAnswer { .. }
    ));
    assert_eq!(
        newer.candidates.last().unwrap().seq,
        3,
        "premise: the send is rebased"
    );
    newer.generation += 1;
    assert_eq!(
        load(&fixture),
        newer,
        "loading advances the durable generation"
    );
    fixture.remote.publish_hold.release();

    let error = driving.await.unwrap_err();
    assert!(
        matches!(
            error,
            CoordinationError::Recovery(crate::RecoveryError::Journal(ref error))
                if error.reason.ends_with(": stale or exhausted generation")
        ),
        "{error:?}"
    );
    assert_eq!(saved(&fixture), newer);
}

/// Releases the paused read even if the test panics.
struct ResumeOnDrop<'a>(&'a (Mutex<bool>, std::sync::Condvar));
impl Drop for ResumeOnDrop<'_> {
    fn drop(&mut self) {
        let (ready, wake) = self.0;
        *ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        wake.notify_all();
    }
}

/// A merge that reads a local object past its drive's deadline keeps the
/// commit driver. Another drive is refused before it reads anything, and the
/// live loop waits. The end of the merge frees its maps before the driver, and
/// the loop then lands the commit.
#[tokio::test]
async fn a_merge_that_outlives_its_drive_keeps_other_drives_out() {
    let (fixture, lane) = lost_race().await;
    let faults = fixture.store.lock().unwrap().fault_control();
    faults.arm("sync.commit", "before_rebase", 1, FaultAction::Block);
    let bound = Duration::from_mins(1);
    let (mut secure, mut delay) = (Entropy(80), Delay);
    let mut driving = Box::pin(fixture.engine.drive_commit(
        &lane,
        &mut secure,
        &mut delay,
        RecoveryIntent::Continue,
        SyncOptions {
            deadline: Some(TokioSyncRuntime.now() + bound),
            ..SyncOptions::default()
        },
    ));
    hold_at_seam(&mut driving, &faults, "sync.commit", "before_rebase").await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let resume = ResumeOnDrop(&release);
    *fixture.content.pause_get.lock().unwrap() = Some((entered.clone(), release.clone()));
    faults.resume();
    hold_until(&mut driving, entered.notified(), "its merge's local read").await;
    tokio::time::pause();
    tokio::time::advance(bound).await;
    let result = driving.await;
    assert!(
        matches!(result, Err(CoordinationError::Refused("SyncDeadline"))),
        "{result:?}"
    );
    let maps = fixture.engine.drive_maps_for_test();
    assert!(maps.strong_count() > 0, "premise: the merge holds its maps");
    let reads = meta_reads(&fixture);

    let second = Box::pin(fixture.engine.drive_commit(
        &lane.clone().with_deadline(TokioSyncRuntime.now() + bound),
        &mut Entropy(81),
        &mut Delay,
        RecoveryIntent::Continue,
        SyncOptions::default(),
    ))
    .await;
    assert!(
        matches!(
            second,
            Err(CoordinationError::Refused("SyncCommitInFlight"))
        ),
        "{second:?}"
    );

    let (looping, looped) = tokio::sync::oneshot::channel();
    fixture
        .engine
        .before_live_drive_for_test(move || looping.send(()).unwrap());
    let mut live = Box::pin(
        fixture
            .engine
            .clone()
            .drive_live(SyncOptions::default(), Entropy(90)),
    );
    let waiting = async {
        looped.await.unwrap();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    };
    hold_until(&mut live, waiting, "the merge ended").await;
    assert_eq!(
        (
            fixture.engine.live_pauses_for_test().len(),
            meta_reads(&fixture),
            maps.strong_count() > 0,
        ),
        (0, reads, true),
        "(failures counted, reads, maps held)"
    );

    tokio::time::resume();
    drop(resume);
    let landed = || fixture.store.lock().unwrap().sync_admission_open().unwrap();
    let landing = async {
        for _ in 0..5_000 {
            if landed() {
                break;
            }
            TokioSyncRuntime.sleep(Duration::from_millis(1)).await;
        }
    };
    hold_until(&mut live, landing, "the landing").await;
    assert!(landed(), "the loop lands the commit after the merge ends");
    assert_eq!(
        (
            maps.strong_count(),
            fixture.engine.live_pauses_for_test().len(),
            sends(&fixture),
        ),
        (0, 0, 1),
        "(maps held, failures counted, sends)"
    );
}

/// The landing merges again from the record on disk, also when every map is
/// held: a signed candidate that is not the merge is refused.
#[tokio::test]
async fn held_maps_do_not_admit_a_changed_record() {
    let (fixture, lane) = lost_race().await;
    let faults = fixture.store.lock().unwrap().fault_control();
    faults.arm("sync.commit", "before_submit", 1, FaultAction::Block);
    let (mut secure, mut delay) = (Entropy(80), Delay);
    let mut driving = Box::pin(fixture.engine.drive_commit(
        &lane,
        &mut secure,
        &mut delay,
        RecoveryIntent::Continue,
        SyncOptions::default(),
    ));
    hold_at_seam(&mut driving, &faults, "sync.commit", "before_submit").await;
    let maps = fixture.engine.drive_maps_for_test().upgrade().unwrap();
    drop(driving);
    faults.resume();

    let mut record = load(&fixture);
    let candidate = record.candidates.last_mut().unwrap();
    let mut doc = root::decode_root(&candidate.root).unwrap();
    assert_eq!(doc.seq, 3, "premise: the drive saved its merge");
    doc.manifest_root = root::decode_root(&fixture.remote.published.lock().unwrap()[&1])
        .unwrap()
        .manifest_root;
    candidate.root = signed(doc);
    candidate.id = GrainId::of(&candidate.root);
    let done = retained::Completion {
        seq: candidate.seq,
        id: candidate.id,
        root: candidate.root.clone(),
        receipt: None,
    };
    record.phase = retained::Phase::Complete(done.clone());
    record.current = None;
    record.generation += 1;
    retained::validate(&record).unwrap();
    fixture
        .store
        .lock()
        .unwrap()
        .publication_transaction(|j| j.replace(record.generation - 1, &record))
        .unwrap();
    let before = meta_reads(&fixture);
    let error = fixture
        .engine
        .finish_landed_commit(
            &lane,
            LandedProof {
                boundary_seq: lane.boundary_seq(),
                landed_root: done.id,
                landed_seq: done.seq,
                captured_entries: vec![],
                entries: vec![],
            },
            SyncOptions::default(),
            &maps,
        )
        .await
        .unwrap_err();
    assert_eq!(
        (error.to_string(), meta_reads(&fixture) - before),
        ("intent refused: SyncCommitRebaseManifest".to_owned(), 0),
        "(refusal, maps read again)"
    );
}
