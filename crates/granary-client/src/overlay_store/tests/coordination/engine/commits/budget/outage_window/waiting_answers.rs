// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! Checked `429 rate-limited` and `202` answers in the outage window.

use super::*;

const MIN_POLL: Duration = Duration::from_secs(30);

/// The commit's durable attempts, exemptions and fence.
fn counts(f: &Fixture) -> (u64, u16, bool) {
    let progress = progress(f).unwrap();
    (
        progress.attempts,
        saved(f).unavailable_exemptions,
        progress.fenced,
    )
}

fn gaps(times: &Times) -> Vec<Duration> {
    times
        .lock()
        .unwrap()
        .windows(2)
        .map(|pair| pair[1].duration_since(pair[0]))
        .collect()
}

async fn sealed(plan: &[PublishPlan], bound: Duration) -> (Fixture, crate::RetainedCommit) {
    let f = Fixture::new().await;
    f.create("dirty", b"uncommitted");
    let lane = f
        .engine
        .construct_commit(super::published::bounded(bound), &mut Entropy(70))
        .await
        .unwrap();
    f.remote.publication_plan.lock().unwrap().extend(plan);
    (f, lane)
}

/// Drives with the runtime's own timer, so that waits take virtual time.
async fn drive_timed(
    f: &Fixture,
    lane: &crate::RetainedCommit,
    bound: Duration,
) -> Result<String, String> {
    let mut delay = crate::sync::RuntimeSeams(&TokioSyncRuntime);
    Box::pin(f.engine.drive_commit(
        lane,
        &mut Entropy(80),
        &mut delay,
        RecoveryIntent::ExplicitRecovery,
        super::published::bounded(bound),
    ))
    .await
    .map(|result| outcome(&result))
    .map_err(|error| error.to_string())
}

#[tokio::test(start_paused = true)]
async fn twenty_rate_limits_land_the_same_candidate() {
    let f = Fixture::new().await;
    f.create("dirty", b"uncommitted");
    let roots = f.remote.published.lock().unwrap().len();
    f.remote
        .publication_plan
        .lock()
        .unwrap()
        .extend([PublishPlan::RateLimited; 20]);
    let times: Times = Arc::default();
    watch_sends(&f.remote, &times);
    let mut live = Live::new(&f);
    live.run(Duration::from_mins(30)).await;
    let gaps = gaps(&times);
    let sends = f.remote.publication_sends.lock().unwrap().clone();
    assert_eq!(
        (
            f.remote.published.lock().unwrap().len(),
            sends.len(),
            sends.iter().all(|sent| Some(sent) == sends.first()),
            live.ended,
            f.store.lock().unwrap().sync_admission_open().is_ok(),
        ),
        (roots + 1, 21, true, false, true),
        "(published roots, sends, same candidate, live loop ended, admission open)"
    );
    assert!(
        gaps[..7].iter().all(|gap| *gap <= Duration::from_secs(5))
            && gaps[7..].iter().all(|gap| *gap >= MIN_POLL),
        "seven quick tries, then the slow poll: {gaps:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn twenty_open_answers_complete_once_the_root_is_written() {
    let f = Fixture::new().await;
    f.create("dirty", b"uncommitted");
    let roots = f.remote.published.lock().unwrap().len();
    f.remote
        .publication_plan
        .lock()
        .unwrap()
        .extend([PublishPlan::Open; 20]);
    let times: Times = Arc::default();
    watch_sends(&f.remote, &times);
    let mut live = Live::new(&f);
    let started = TokioSyncRuntime.now();
    while times.lock().unwrap().len() < 20
        && !live.ended
        && started.elapsed() < Duration::from_mins(30)
    {
        live.run(Duration::from_secs(1)).await;
    }
    let root = f.remote.publication_sends.lock().unwrap()[0].clone();
    let seq = granary_core::root::decode_root(&root).unwrap().seq;
    f.remote.published.lock().unwrap().insert(seq, root.clone());
    live.run(Duration::from_mins(3)).await;
    let published = f.remote.published.lock().unwrap().clone();
    assert_eq!(
        (
            times.lock().unwrap().len(),
            published.len(),
            published.get(&seq) == Some(&root),
            live.ended,
            f.store
                .lock()
                .unwrap()
                .sync_admission_open()
                .map_err(|error| error.to_string()),
        ),
        (20, roots + 1, true, false, Ok(true)),
        "(sends, published roots, same root, live loop ended, admission open)"
    );
}

#[tokio::test(start_paused = true)]
async fn retry_after_holds_the_next_send_of_every_caller() {
    let wait = Duration::from_secs(5);
    let (f, lane) = sealed(&[PublishPlan::RateLimitedFor(wait)], Duration::from_mins(5)).await;
    let times: Times = Arc::default();
    watch_sends(&f.remote, &times);
    let cut = drive_timed(&f, &lane, Duration::from_secs(2)).await;
    let early = drive_timed(&f, &lane, Duration::from_mins(1)).await;
    let sent_early = times.lock().unwrap().len();
    TokioSyncRuntime.sleep(Duration::from_secs(3)).await;
    let landed = drive_timed(&f, &lane, Duration::from_mins(1)).await;
    let gaps = gaps(&times);
    assert_eq!(
        (cut, early, sent_early, landed, gaps.len()),
        (
            Err("intent refused: SyncDeadline".to_owned()),
            Ok("Pending".to_owned()),
            1,
            Ok("Landed".to_owned()),
            1
        ),
    );
    assert!(gaps[0] >= wait, "sent again too early: {gaps:?}");
}

#[tokio::test(start_paused = true)]
async fn long_retry_after_is_polled_and_capped_at_the_window() {
    let window = Duration::from_mins(31);
    for (asked, least, most) in [
        (
            Duration::from_mins(3),
            Duration::from_mins(3),
            Duration::from_mins(6),
        ),
        (
            Duration::from_secs(u64::MAX),
            window,
            window + Duration::from_mins(3),
        ),
    ] {
        let f = Fixture::new().await;
        f.create("dirty", b"uncommitted");
        f.remote
            .publication_plan
            .lock()
            .unwrap()
            .push_back(PublishPlan::RateLimitedFor(asked));
        let times: Times = Arc::default();
        watch_sends(&f.remote, &times);
        let mut live = Live::new(&f);
        live.run(Duration::from_mins(40)).await;
        let gaps = gaps(&times);
        assert!(
            gaps.len() == 1 && (least..=most).contains(&gaps[0]),
            "asked={asked:?}: {gaps:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn published_fsync_rides_out_a_short_rate_limit() {
    for (limits, sends, expected) in [
        (2, 3, None),
        // Seven quick tries, then the next poll falls after the bound.
        (20, 8, Some("intent refused: SyncCommitUnresolved")),
    ] {
        let f = Fixture::new().await;
        let stage = f.create("dirty", b"uncommitted");
        f.remote
            .publication_plan
            .lock()
            .unwrap()
            .extend(std::iter::repeat_n(
                PublishPlan::RateLimitedFor(Duration::from_secs(1)),
                limits,
            ));
        let started = TokioSyncRuntime.now();
        let result = super::published::published(
            &f,
            SyncTarget::Stage(stage),
            90,
            super::published::bounded(Duration::from_secs(30)),
        )
        .await;
        assert_eq!(
            (
                result.err().map(|error| error.to_string()).as_deref(),
                f.remote.publication_sends.lock().unwrap().len(),
                started.elapsed() <= Duration::from_secs(30),
                f.store.lock().unwrap().sync_admission_open().is_ok(),
            ),
            (expected, sends, true, true),
            "limits={limits}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn restart_keeps_counted_attempts_and_exemptions() {
    let bound = Duration::from_mins(5);
    let (f, lane) = sealed(
        &[
            PublishPlan::Timeout,
            PublishPlan::RateLimited,
            PublishPlan::Timeout,
            PublishPlan::RateLimitedFor(Duration::from_mins(1)),
        ],
        bound,
    )
    .await;
    assert_eq!(
        drive_timed(&f, &lane, bound).await,
        Ok("Pending".to_owned())
    );
    let before = counts(&f);
    let f = f.restart().await;
    let lane = f.engine.recover_commit(super::published::bounded(bound));
    f.remote
        .publication_plan
        .lock()
        .unwrap()
        .extend([PublishPlan::Timeout; 9]);
    let result = drive_timed(&f, &lane.unwrap(), bound).await;
    assert_eq!(
        (before, result, counts(&f)),
        ((4, 2, false), Ok("Exhausted".to_owned()), (10, 2, true))
    );
}

#[tokio::test(start_paused = true)]
async fn waiting_answers_count_after_the_window_or_the_cap() {
    let bound = Duration::from_mins(50);
    for answer in [
        PublishPlan::RateLimited,
        PublishPlan::Accepted,
        PublishPlan::Open,
    ] {
        for capped in [false, true] {
            let (f, lane) = sealed(&[], bound).await;
            let used = if capped {
                record_attempts(&f, &lane, 1..=64);
                rewrite(&f, |record| record.unavailable_exemptions = 64);
                64
            } else {
                f.remote
                    .publication_plan
                    .lock()
                    .unwrap()
                    .push_back(PublishPlan::Unavailable);
                assert_eq!(
                    drive_timed(&f, &lane, bound).await,
                    Ok("Pending".to_owned())
                );
                TokioSyncRuntime.sleep(Duration::from_mins(31)).await;
                1
            };
            f.remote
                .publication_plan
                .lock()
                .unwrap()
                .extend([answer; 9]);
            let result = drive_timed(&f, &lane, bound).await;
            assert_eq!(
                (result, counts(&f)),
                (
                    Ok("Exhausted".to_owned()),
                    (u64::from(used) + 8, used, true)
                ),
                "capped={capped}"
            );
        }
    }
}

/// A long `Retry-After` on the last counted attempt neither prevents nor hides
/// the fence.
#[tokio::test(start_paused = true)]
async fn the_eighth_counted_rate_limit_fences_despite_retry_after() {
    let bound = Duration::from_mins(5);
    let (f, lane) = sealed(
        &[PublishPlan::RateLimitedFor(Duration::from_mins(31))],
        bound,
    )
    .await;
    record_attempts(&f, &lane, 1..=71);
    rewrite(&f, |record| record.unavailable_exemptions = 64);
    let eighth = drive_timed(&f, &lane, bound).await;
    let after = counts(&f);
    let repeated = Box::pin(f.engine.drive_commit(
        &lane,
        &mut Entropy(80),
        &mut Delay,
        RecoveryIntent::Continue,
        super::published::bounded(bound),
    ))
    .await;
    assert_eq!(
        (eighth, after),
        (Ok("Exhausted".to_owned()), (72, 64, true))
    );
    assert!(
        matches!(repeated, Err(CoordinationError::CommitFenced { publication }) if publication == saved(&f).publication_id),
        "the wait must not hide the fence: {repeated:?}"
    );
}

/// The eighth answer arrives and its drive ends before the answer is saved.
/// The wait it set must not delay the fence, under a normal sync's bound too.
#[cfg(feature = "publish-restart-tests")]
#[tokio::test(start_paused = true)]
async fn an_eighth_answer_cut_before_its_save_fences_on_the_next_drive() {
    let bound = Duration::from_mins(5);
    // At the cap the answer is charged; below it, its exemption is lost.
    for (attempts, exemptions) in [(71, 64), (7, 0)] {
        let (f, lane) = sealed(
            &[PublishPlan::RateLimitedFor(Duration::from_mins(31))],
            bound,
        )
        .await;
        record_attempts(&f, &lane, 1..=attempts);
        rewrite(&f, |record| record.unavailable_exemptions = exemptions);
        let sent: Times = Arc::default();
        watch_sends(&f.remote, &sent);
        crate::publish_restart::fail_once_for_test("answer-save", "before");
        let cut = drive_timed(&f, &lane, bound).await;
        assert!(
            cut.as_ref()
                .is_err_and(|error| error.contains("restart rendezvous injected failure")),
            "premise: ended before the save: {cut:?}"
        );
        assert_eq!(
            (counts(&f), saved(&f).last_response),
            ((attempts + 1, exemptions, false), None),
            "premise: the answer is not saved"
        );
        assert!(
            lane.next_poll_for_test()
                .is_some_and(|at| at > TokioSyncRuntime.now() + Duration::from_mins(30)),
            "premise: the answer set its wait before the cut"
        );
        let next = drive_short(&f, &lane).await;
        assert_eq!(
            (next, counts(&f), sent.lock().unwrap().len()),
            (
                Ok("Exhausted".to_owned()),
                (attempts + 1, exemptions, true),
                1
            ),
            "attempts={attempts}"
        );
    }
}

/// The wait holds even when the caller's delay returns at once.
#[tokio::test(start_paused = true)]
async fn a_short_retry_after_does_not_rely_on_the_callers_delay() {
    let wait = Duration::from_secs(5);
    let (f, lane) = sealed(&[PublishPlan::RateLimitedFor(wait)], Duration::from_mins(5)).await;
    let early = drive(&f, &lane, &mut Delay).await;
    let waiting = drive(&f, &lane, &mut Delay).await;
    assert_eq!(
        (outcome(&early), outcome(&waiting), counts(&f)),
        ("Pending".to_owned(), "Pending".to_owned(), (1, 1, false)),
        "sent again before the wait was over"
    );
    assert_eq!(
        (early.uncertain, waiting.uncertain),
        (false, false),
        "a rate-limited send proves that nothing was written"
    );
    TokioSyncRuntime.sleep(wait).await;
    let later = drive(&f, &lane, &mut Delay).await;
    assert_eq!(outcome(&later), "Landed");
}

/// Drives as a sync does, with a bound too short to send in an open window.
async fn drive_short(f: &Fixture, lane: &crate::RetainedCommit) -> Result<String, String> {
    Box::pin(f.engine.drive_commit_for(
        lane,
        &mut Entropy(80),
        &mut Delay,
        crate::sync::CommitDrive::Mount(RecoveryIntent::ExplicitRecovery),
        super::published::bounded(Duration::from_secs(30)),
    ))
    .await
    .map(|result| outcome(&result))
    .map_err(|error| error.to_string())
}

/// A landed commit whose install failed has nothing left to send, so neither
/// the open window nor a wait may hold its install back.
#[tokio::test(start_paused = true)]
async fn a_landed_commit_installs_during_a_wait() {
    for waiting in [false, true] {
        let bound = Duration::from_mins(5);
        let (f, lane) = sealed(&[PublishPlan::RateLimited], bound).await;
        let faults = f.store.lock().unwrap().fault_control();
        faults.arm("sync.commit", "landed_readback", 1, FaultAction::Fail);
        let failed = drive_timed(&f, &lane, bound).await;
        assert!(
            failed.is_err() && saved(&f).is_complete(),
            "premise: landed, not installed: {failed:?}"
        );
        if waiting {
            lane.defer_poll_for_test(TokioSyncRuntime.now() + Duration::from_mins(31));
        }
        let next = drive_short(&f, &lane).await;
        assert_eq!(
            (
                next.as_deref().map_err(String::as_str),
                f.remote.publication_sends.lock().unwrap().len(),
                f.store.lock().unwrap().sync_admission_open().is_ok(),
            ),
            (Ok("Landed"), 2, true),
            "waiting={waiting}"
        );
    }
}

/// A saved refusal is reported during a wait too: nothing is sent for it.
#[tokio::test(start_paused = true)]
async fn a_refused_commit_reports_during_a_wait() {
    for waiting in [false, true] {
        let bound = Duration::from_mins(5);
        let (f, lane) = sealed(
            &[PublishPlan::RateLimited, PublishPlan::MissingReference],
            bound,
        )
        .await;
        let first = drive_timed(&f, &lane, bound).await;
        if waiting {
            lane.defer_poll_for_test(TokioSyncRuntime.now() + Duration::from_mins(31));
        }
        let next = drive_short(&f, &lane).await;
        assert_eq!(
            (
                first.as_deref().map_err(String::as_str),
                next.as_deref().map_err(String::as_str),
                f.remote.publication_sends.lock().unwrap().len(),
            ),
            (Ok("Refused"), Ok("Refused"), 2),
            "waiting={waiting}"
        );
    }
}

/// A handle kept from an earlier engine of this process knows none of the
/// waits of the engine that now retains the publication.
#[tokio::test(start_paused = true)]
async fn a_handle_of_an_earlier_engine_cannot_pass_the_wait() {
    let bound = Duration::from_mins(5);
    for answer in [
        PublishPlan::Unavailable,
        PublishPlan::RateLimitedFor(Duration::from_mins(1)),
    ] {
        let (f, old) = sealed(&[answer], bound).await;
        let f = f.restart().await;
        let lane = f
            .engine
            .recover_commit(super::published::bounded(bound))
            .unwrap();
        let first = drive_timed(&f, &lane, bound).await;
        let stale = drive_timed(&f, &old, bound).await;
        assert_eq!(
            (
                first.as_deref().map_err(String::as_str),
                stale.as_deref().map_err(String::as_str),
                f.remote.publication_sends.lock().unwrap().len(),
            ),
            (Ok("Pending"), Err("intent refused: SyncCommitContext"), 1),
        );
    }
}

/// A finished rejection clears the lane, so a second caller's handle no longer
/// matches; that caller still learns that the store is fenced.
#[tokio::test]
async fn a_handle_kept_after_a_rejection_reports_the_fence() {
    let bound = Duration::from_mins(5);
    let (f, lane) = sealed(&[PublishPlan::Reject], bound).await;
    let first = drive_timed(&f, &lane, bound).await;
    assert_eq!(first.as_deref(), Ok("Refused"), "premise: rejected");
    let second = Box::pin(f.engine.drive_commit(
        &lane,
        &mut Entropy(80),
        &mut Delay,
        RecoveryIntent::Continue,
        super::published::bounded(bound),
    ))
    .await;
    assert!(
        matches!(second, Err(CoordinationError::Fenced { .. })),
        "{second:?}"
    );
    assert_eq!(f.remote.publication_sends.lock().unwrap().len(), 1);
}

/// A saved count above the attempts buys no sends for interrupted drives.
#[tokio::test]
async fn impossible_exemptions_buy_no_sends_across_interrupted_drives() {
    let options = super::published::bounded(Duration::from_mins(5));
    let (mut f, mut lane) = sealed(&[PublishPlan::Timeout; 40], Duration::from_mins(5)).await;
    record_attempts(&f, &lane, 1..=3);
    rewrite(&f, |record| record.unavailable_exemptions = 64);
    for cut_at in [1, 4, 4, 4, 4] {
        let faults = f.store.lock().unwrap().fault_control();
        faults.arm("sync.commit", "before_submit", cut_at, FaultAction::Fail);
        let cut = Box::pin(f.engine.drive_commit(
            &lane,
            &mut Entropy(80),
            &mut Delay,
            RecoveryIntent::ExplicitRecovery,
            options,
        ))
        .await;
        if cut.is_ok() {
            break;
        }
        assert_eq!(
            saved(&f).unavailable_exemptions,
            3,
            "the lower count is durable before an attempt is reserved"
        );
        f = f.restart().await;
        lane = f.engine.recover_commit(options).unwrap();
    }
    assert_eq!(
        (f.remote.publication_sends.lock().unwrap().len(), counts(&f)),
        (8, (11, 3, true)),
        "(sends, (attempts, exemptions, fenced))"
    );
}

/// Another root holds the publication's position, so an open decision there
/// cannot land and its answers use up attempts.
#[tokio::test(start_paused = true)]
async fn open_answers_count_when_another_root_holds_the_position() {
    let bound = Duration::from_mins(5);
    let (f, lane) = sealed(&[PublishPlan::Timeout], bound).await;
    let faults = f.store.lock().unwrap().fault_control();
    faults.arm("sync.commit", "before_submit", 2, FaultAction::Fail);
    let cut = drive_timed(&f, &lane, bound).await;
    assert!(cut.is_err(), "premise: one unanswered send: {cut:?}");
    let foreign =
        super::super::selected::one_file(&f.remote, b"remote", b"foreign", [99; 16]).await;
    let seq = saved(&f).candidates[0].seq;
    f.remote.published.lock().unwrap().insert(seq, foreign);
    f.remote
        .publication_plan
        .lock()
        .unwrap()
        .push_back(PublishPlan::Open);
    let f = f.restart().await;
    let lane = f
        .engine
        .recover_commit(super::published::bounded(bound))
        .unwrap();
    let result = drive_timed(&f, &lane, bound).await;
    assert_eq!(
        (result, counts(&f)),
        (Ok("Pending".to_owned()), (2, 0, false))
    );
}
