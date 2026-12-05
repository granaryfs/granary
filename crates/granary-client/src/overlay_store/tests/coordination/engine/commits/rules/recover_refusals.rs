// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! `gran recover` rows for saved admission refusals.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reveal {
    Nothing,
    Foreign,
}

type RetainedAnswer = (String, Option<(u16, String)>, u16);

#[derive(Debug)]
struct Seen {
    result: String,
    sends: usize,
    archived: bool,
    retained: Option<RetainedAnswer>,
}

struct Case {
    scratch: Scratch,
    io: SimIo,
    remote: Arc<Remote>,
    writer: [u8; 16],
    record: granary_core::retained_submission::Submission,
}

fn case(runtime: &tokio::runtime::Runtime, plan: &[PublishPlan], reveal: Reveal) -> Case {
    let (fixture, lane) = sealed_boundary(runtime);
    fixture
        .remote
        .publication_plan
        .lock()
        .unwrap()
        .extend(plan.iter().copied());
    let before = budget::saved(&fixture);
    let first = runtime.block_on(Box::pin(fixture.engine.drive_commit(
        &lane,
        &mut Entropy(80),
        &mut Delay,
        RecoveryIntent::ExplicitRecovery,
        SyncOptions::default(),
    )));
    let record = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| budget::saved(&fixture)))
        .unwrap_or(before);
    println!(
        "OBS mount drive plan_len={} -> {:?} admission={:?} sends={}",
        plan.len(),
        first
            .as_ref()
            .map(|r| (
                format!("{:?}", r.outcome)
                    .chars()
                    .take(20)
                    .collect::<String>(),
                r.uncertain
            ))
            .map_err(ToString::to_string),
        fixture
            .store
            .lock()
            .unwrap()
            .sync_admission_open()
            .map_err(|e| e.to_string()),
        fixture.remote.publication_sends.lock().unwrap().len(),
    );
    let candidate = record.candidates.first().unwrap().clone();
    let (scratch, io, remote, local) = fixture.reload_carrier();
    let writer = local.writer_uuid();
    drop(local);
    let published = match reveal {
        Reveal::Foreign => Some(runtime.block_on(super::selected::one_file(
            &remote,
            b"foreign",
            b"occupied",
            [99; 16],
        ))),
        Reveal::Nothing => None,
    };
    if let Some(root) = published {
        let seq = granary_core::root::decode_root(&root).unwrap().seq;
        assert_eq!(seq, candidate.seq);
        remote.published.lock().unwrap().insert(seq, root);
    }
    Case {
        scratch,
        io,
        remote,
        writer,
        record,
    }
}

fn recover(case: &Case, runtime: &tokio::runtime::Runtime, ack: Option<[u8; 16]>) -> Seen {
    let result = recovery_outcome(
        &case.scratch,
        &case.io,
        &case.remote,
        runtime,
        case.writer,
        None,
        ack,
        FaultControl::default(),
    );
    let mut reopened = start(&case.scratch, &case.io, 131);
    let retained = super::selected::retained(&mut reopened).map(|r| {
        (
            budget::publication_hex(r.publication_id),
            r.last_response
                .as_ref()
                .map(|a| (a.status, String::from_utf8_lossy(&a.token).into_owned())),
            r.unavailable_exemptions,
        )
    });
    let digest = case.record.scope.digest().unwrap();
    let archived = reopened
        .publication_transaction(|journal| {
            journal.archived(&digest, &case.record.volume, case.record.publication_id)
        })
        .unwrap();
    Seen {
        result: match &result {
            Ok(outcome) => format!("Ok({outcome:?})"),
            Err(error) => format!("Err({error})"),
        },
        sends: case.remote.publication_sends.lock().unwrap().len(),
        archived,
        retained,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the scripted continuation cases share one table and assertion loop"
)]
fn recover_refusal_missing_explore() {
    use PublishPlan as P;
    let runtime = runtime();
    for (name, plan, reveal, steps) in [
        (
            "E missing; ack+Land; plain; plain",
            vec![P::MissingReference],
            Reveal::Nothing,
            vec![(true, Some(P::Land)), (false, None), (false, None)],
        ),
        (
            "F missing; plain x2; ack+Missing x2; plain",
            vec![P::MissingReference],
            Reveal::Nothing,
            vec![
                (false, None),
                (false, None),
                (true, Some(P::MissingReference)),
                (true, Some(P::MissingReference)),
                (false, None),
            ],
        ),
        (
            "G timeout+missing foreign; plain; ack+Missing; plain",
            vec![P::Timeout, P::MissingReference],
            Reveal::Foreign,
            vec![
                (false, None),
                (true, Some(P::MissingReference)),
                (false, None),
            ],
        ),
        (
            "H timeout+missing nothing; plain; ack+Missing; ack+Land; plain",
            vec![P::Timeout, P::MissingReference],
            Reveal::Nothing,
            vec![
                (false, None),
                (true, Some(P::MissingReference)),
                (true, Some(P::Land)),
                (false, None),
            ],
        ),
        (
            "I missing; ack+Invalid; plain; plain",
            vec![P::MissingReference],
            Reveal::Nothing,
            vec![
                (true, Some(P::InvalidReference)),
                (false, None),
                (false, None),
            ],
        ),
        (
            "J missing; ack+Unavailable; plain; ack+Timeout; plain",
            vec![P::MissingReference],
            Reveal::Nothing,
            vec![
                (true, Some(P::Unavailable)),
                (false, None),
                (true, Some(P::Timeout)),
                (false, None),
            ],
        ),
    ] {
        let case = case(&runtime, &plan, reveal);
        println!(
            "OBS {name} pub={}",
            budget::publication_hex(case.record.publication_id)
        );
        for (index, (ack, answer)) in steps.into_iter().enumerate() {
            if let Some(answer) = answer {
                case.remote
                    .publication_plan
                    .lock()
                    .unwrap()
                    .push_back(answer);
            }
            let before = case.remote.publication_sends.lock().unwrap().len();
            let missing_before = {
                let mut reopened = start(&case.scratch, &case.io, 131);
                super::selected::retained(&mut reopened).is_some_and(|r| {
                    r.publication_id == case.record.publication_id
                        && r.last_response
                            .is_some_and(|a| a.status == 400 && a.token == b"missing-reference")
                })
            };
            let seen = recover(&case, &runtime, ack.then_some(case.record.publication_id));
            if missing_before {
                assert_eq!(
                    (seen.sends - before, seen.archived, seen.retained.is_some()),
                    (usize::from(ack), false, true),
                    "{name} step{index}: (sends by this run, archived, still retained) over a saved missing-reference: {seen:?}"
                );
            }
            println!(
                "OBS {name} step{index} ack={ack}: {seen:?} plan_left={}",
                case.remote.publication_plan.lock().unwrap().len()
            );
            case.remote.publication_plan.lock().unwrap().clear();
        }
    }
}

#[test]
fn recover_refusal_wrong_ack() {
    let runtime = runtime();
    let case = case(&runtime, &[PublishPlan::MissingReference], Reveal::Nothing);
    let mut other = case.record.publication_id;
    other[0] ^= 0xff;
    let seen = recover(&case, &runtime, Some(other));
    println!("OBS wrong-ack: {seen:?}");
    assert_eq!(
        (seen.sends, seen.archived, seen.retained.is_some()),
        (1, false, true)
    );
}

/// Plain recovery completes after stripping the refused boundary and a rerun
/// finds no work to send.
#[test]
fn recover_refusal_settles_without_an_error_after_archiving() {
    let runtime = runtime();
    for (refusal, token) in [
        (PublishPlan::InvalidReference, "invalid-reference"),
        (PublishPlan::WorkLimit, "publish-work-limit"),
    ] {
        let case = case(&runtime, &[PublishPlan::Timeout, refusal], Reveal::Foreign);
        let seen = recover(&case, &runtime, None);
        println!("OBS settled refusal: {seen:?}");
        assert!(
            !(seen.archived && seen.result.starts_with("Err(")),
            "recover archived the refused publication and stripped its boundary, then returned an error: {seen:?}"
        );
        assert_eq!(
            (
                seen.archived,
                seen.result.starts_with("Ok("),
                seen.result.contains(token)
            ),
            (true, true, true),
            "plain recovery must finish with the saved refusal: {seen:?}"
        );
        let rerun = recover(&case, &runtime, None);
        assert_eq!(
            (rerun.result.as_str(), rerun.sends),
            ("Ok(NothingOwed)", seen.sends),
            "plain recovery rerun must converge without another publish: {rerun:?}"
        );
    }
}

/// The never-landed proof makes the reported refusal certain.
#[test]
fn recover_refusal_text_is_certain_after_a_never_landed_proof() {
    let runtime = runtime();
    for refusal in [PublishPlan::InvalidReference, PublishPlan::WorkLimit] {
        let case = case(&runtime, &[PublishPlan::Timeout, refusal], Reveal::Foreign);
        let seen = recover(&case, &runtime, None);
        assert!(
            !(seen.archived && seen.result.contains("earlier attempts unresolved")),
            "archived on a never-landed proof, reported as unresolved: {seen:?}"
        );
    }
}

/// Recover reports the mount's saved refusal after the mount strips its boundary.
#[test]
fn recover_refusal_after_mount_terminal_refusal_names_the_token() {
    let runtime = runtime();
    for (refusal, token) in [
        (PublishPlan::InvalidReference, "invalid-reference"),
        (PublishPlan::WorkLimit, "publish-work-limit"),
    ] {
        let case = case(&runtime, &[refusal], Reveal::Nothing);
        let seen = recover(&case, &runtime, None);
        println!("OBS mount-terminal then recover: {seen:?}");
        assert!(
            seen.result.contains(token),
            "recover after a mount-terminal {token}: result names no token and sends went 1 -> {}: {seen:?}",
            seen.sends
        );
        assert_eq!(
            (seen.result.starts_with("Ok("), seen.sends, seen.archived),
            (true, 2, true),
            "reporting the refusal must preserve recovery's publication: {seen:?}"
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "damage and restore only the fixture's private archive"
)]
fn recover_refusal_report_unavailable_after_mount_terminal_refusal() {
    use tracing_subscriber::layer::SubscriberExt as _;

    struct UnprotectArchive(PathBuf);
    impl tracing_subscriber::Layer<tracing_subscriber::Registry> for UnprotectArchive {
        #[expect(
            clippy::disallowed_methods,
            reason = "change only the fixture archive's mode after durable recovery"
        )]
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, tracing_subscriber::Registry>,
        ) {
            if event.metadata().name() == "recover.journal_finished" {
                std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o400)).unwrap();
            }
        }
    }

    let runtime = runtime();
    let case = case(&runtime, &[PublishPlan::InvalidReference], Reveal::Nothing);
    let archives = {
        let mut local = start(&case.scratch, &case.io, 131);
        local
            .publication_transaction(|journal| journal.list_archives(&case.record.volume))
            .unwrap()
    };
    let [archive] = archives.as_slice() else {
        panic!("expected the mount's sole archive, got {archives:?}");
    };
    assert_eq!(
        (archive.settled, archive.submission.publication_id),
        (true, case.record.publication_id)
    );
    let bytes = std::fs::read(&archive.path).unwrap();

    let subscriber = tracing_subscriber::registry().with(UnprotectArchive(archive.path.clone()));
    let result = tracing::subscriber::with_default(subscriber, || {
        recovery_outcome(
            &case.scratch,
            &case.io,
            &case.remote,
            &runtime,
            case.writer,
            None,
            None,
            FaultControl::default(),
        )
    });
    assert_eq!(
        std::fs::metadata(&archive.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o400,
        "the completion event must make the archive fail its custody check: {result:?}"
    );
    std::fs::set_permissions(&archive.path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut reopened = start(&case.scratch, &case.io, 131);
    let after = reopened
        .publication_transaction(|journal| journal.list_archives(&case.record.volume))
        .unwrap();
    let sends = case.remote.publication_sends.lock().unwrap().len();
    let expected_reason = format!("{}: unprotected mode", archive.path.display());
    assert_eq!(
        (
            matches!(&result,
                Ok(crate::RecoveryOutcome::JournalFinishedWithUnavailableRefusalReport {
                    base_seq: 2,
                    refusals,
                    reason,
                }) if refusals.is_empty() && *reason == expected_reason),
            reopened.recovery_released(),
            sends,
            after.len(),
            std::fs::read(&archive.path).unwrap() == bytes,
        ),
        (true, true, 2, 1, true),
        "expected finished recovery with unavailable refusal report ({expected_reason}), unchanged sends and archive: {result:?}"
    );
}

/// The entry rule and whether a settled archive's frozen initial root matches
/// the journal base the next run would start from (writer, parent, seq).
fn archived_refusal_premise(case: &Case) -> (RecoveryRule, Vec<(bool, bool)>) {
    let mut local = start(&case.scratch, &case.io, 131);
    let rule = local.recovery_rule().unwrap();
    let archives = local
        .publication_transaction(|journal| journal.list_archives(&case.record.volume))
        .unwrap();
    drop(local);
    let area = crate::overlay_store::area_path(
        &case.scratch.0,
        &config(&case.scratch.0).scope,
        &config(&case.scratch.0).volume,
    )
    .unwrap();
    let header = crate::overlay_store::journal_condition(&mut case.io.clone(), &area)
        .unwrap()
        .map(|(header, _)| header);
    let matches = archives
        .iter()
        .map(|archive| {
            let initial =
                granary_core::root::decode_root(&archive.submission.frozen.initial_root).unwrap();
            let on_base = header.as_ref().is_some_and(|header| {
                initial.writer_uuid == header.writer
                    && initial.parent == Some(header.base_root)
                    && initial.seq == header.base_seq + 1
            });
            (archive.settled, on_base)
        })
        .collect();
    (rule, matches)
}

/// #90: a run cut after its refusal archive is renamed or synced, and before
/// the journal finishes, is resumed by a rerun that enters `BoundaryArchived`
/// and must report the token saved in that boundary's own archive. Control:
/// a run cut before its release enters `Release` with the archive on another
/// base, and the rerun reports nothing.
#[test]
fn an_archived_refusal_is_reported_after_an_interrupted_rerun() {
    let runtime = runtime();
    let mut wrong = Vec::new();
    for (refusal, token, report) in [
        (
            PublishPlan::InvalidReference,
            "invalid-reference",
            "invalid-reference",
        ),
        (
            PublishPlan::WorkLimit,
            "publish-work-limit",
            "publish-work-limit against this head",
        ),
    ] {
        for (name, phase) in [
            ("recover.archive", "renamed"),
            ("recover.archive", "synced"),
            ("recover.release", "before"),
        ] {
            let case = case(&runtime, &[PublishPlan::Timeout, refusal], Reveal::Foreign);
            let faults = FaultControl::default();
            faults.arm(name, phase, 1, crate::FaultAction::Fail);
            let first = recovery_outcome(
                &case.scratch,
                &case.io,
                &case.remote,
                &runtime,
                case.writer,
                None,
                None,
                faults.clone(),
            )
            .map_err(|e| e.to_string());
            let (rule, archives) = archived_refusal_premise(&case);
            let sends = case.remote.publication_sends.lock().unwrap().len();
            let seen = recover(&case, &runtime, None);
            println!(
                "#90 {token} cut={name}/{phase}: fired={}, first={first:?}, entry rule={rule:?}, archives (settled, on starting base)={archives:?}, sends before rerun={sends}, rerun={seen:?}",
                faults.fired().len()
            );
            // Each cut must fire and fail the first run. An archive cut must
            // enter BoundaryArchived beside its settled archive on the
            // starting base and finish reporting exactly its token; the
            // release cut is the control: it enters Release with the archive
            // on another base and finishes reporting nothing.
            let archive_cut = name == "recover.archive";
            let (premise, expected) = if archive_cut {
                (
                    rule == RecoveryRule::BoundaryArchived && archives == [(true, true)],
                    format!(
                        "Ok(JournalFinishedAfterRefusal {{ base_seq: 3, refusals: [{report:?}] }})"
                    ),
                )
            } else {
                (
                    rule == RecoveryRule::Release && archives == [(true, false)],
                    "Ok(JournalFinished { base_seq: 3 })".to_owned(),
                )
            };
            if faults.fired().len() != 1 || first.is_ok() {
                wrong.push(format!(
                    "{token} {name}/{phase}: premise not met, the cut did not fail the first run: fired={}, first={first:?}",
                    faults.fired().len()
                ));
            } else if !premise {
                wrong.push(format!(
                    "{token} {name}/{phase}: premise not met, entry {rule:?}, archives {archives:?}"
                ));
            } else if seen.result != expected {
                wrong.push(format!(
                    "{token} {name}/{phase}: expected {expected}, got {}",
                    seen.result
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// #90 (Sol, round 1): once a run has reported a settled refusal and
/// finished, a later journal on the refused commit's own base (Sol reached
/// it by a remount after a recovery that finished on the original base; here
/// the recovered journal's header is set to that base, then the store
/// crashes) makes recovery enter `Classify` beside a settled archive that
/// matches its base. The token was already reported and must not be
/// reported a second time.
#[test]
fn an_archived_refusal_is_not_reported_again_on_a_later_journal_on_its_base() {
    let runtime = runtime();
    let case = case(&runtime, &[PublishPlan::InvalidReference], Reveal::Nothing);
    let first = recover(&case, &runtime, None);
    assert!(
        first.result.starts_with("Ok(") && first.result.contains("invalid-reference"),
        "premise: the first run reports the refusal: {first:?}"
    );
    let mut local = start(&case.scratch, &case.io, 137);
    let archives = local
        .publication_transaction(|journal| journal.list_archives(&case.record.volume))
        .unwrap();
    drop(local);
    assert!(
        archives.len() == 1 && archives[0].settled,
        "premise: one settled archive: {archives:?}"
    );
    let initial =
        granary_core::root::decode_root(&archives[0].submission.frozen.initial_root).unwrap();
    let mut on_base = None;
    case.io.mutate_recovered("journal", |bytes| {
        let mut header = granary_core::overlay_journal::scan_journal(bytes)
            .unwrap()
            .header;
        header.base_root = initial.parent.unwrap();
        header.base_seq = initial.seq - 1;
        *bytes = header.encode().unwrap();
        on_base = Some(header);
    });
    case.io.crash();
    // A mount on that base: ownership, the journal reopened on it, and a
    // registered root that was never published.
    let mut local = start(&case.scratch, &case.io, 139);
    local.prepare_succession(&Tick(2_000_000)).unwrap();
    crate::writable_start::settle_recovery(
        &mut local,
        &Tick(2_000_000),
        drive(&case.remote, &Cell::new(0)),
    )
    .unwrap();
    local
        .open_overlay(
            on_base.unwrap(),
            vec![],
            &mut Source::default(),
            case.io.clone(),
        )
        .unwrap();
    let mut doc = initial;
    doc.timestamp.secs += 1;
    register_bytes(
        &mut local,
        &case.remote,
        &rebase::signed(doc),
        &Tick(2_000_010),
    );
    drop(local);
    let (rule, matching) = archived_refusal_premise(&case);
    assert_eq!(
        (rule, matching.as_slice()),
        (RecoveryRule::Classify, &[(true, true)][..]),
        "premise: a Classify entry beside the settled archive on its base"
    );
    let rerun = recover(&case, &runtime, None);
    assert_eq!(
        rerun.result, "Ok(JournalFinished { base_seq: 1 })",
        "a later run must finish its own journal without the already reported refusal: {rerun:?}"
    );
}

/// #90 (Sol, round 2, case (a)): a rerun that resumes an archived boundary
/// reports only that boundary's own archived refusal. Publication B is
/// exhausted on rate limits, archived and cut at the archive sync, so the
/// rerun enters `BoundaryArchived` for B. A settled `invalid-reference`
/// archive of an earlier publication A on the same journal base (planted as
/// B's archive under another publication ID, the base filter's whole
/// criterion: writer, parent and seq) must not be reported: a scan of the
/// starting base would report it.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "plant a second archive beside the fixture's own, in its private publication directory"
)]
fn an_archived_boundary_reports_only_its_own_refusal() {
    use std::os::unix::fs::PermissionsExt as _;

    let runtime = runtime();
    let case = case(&runtime, &[PublishPlan::RateLimited; 64], Reveal::Nothing);
    let faults = FaultControl::default();
    faults.arm("recover.archive", "synced", 1, crate::FaultAction::Fail);
    let first = recovery_outcome(
        &case.scratch,
        &case.io,
        &case.remote,
        &runtime,
        case.writer,
        None,
        None,
        faults.clone(),
    );
    assert!(
        faults.fired().len() == 1 && first.is_err(),
        "premise: the archive-sync cut fired and failed the first run: {first:?}"
    );
    let archives = {
        let mut local = start(&case.scratch, &case.io, 131);
        local
            .publication_transaction(|journal| journal.list_archives(&case.record.volume))
            .unwrap()
    };
    let [own] = archives.as_slice() else {
        panic!("premise: B's sole archive, got {archives:?}");
    };
    assert_eq!(
        (
            own.settled,
            own.submission.publication_id,
            own.submission.last_response.as_ref().map(|a| a.status),
        ),
        (true, case.record.publication_id, Some(429)),
        "premise: B's settled archive saves a rate-limit answer"
    );
    let mut earlier = own.submission.clone();
    earlier.publication_id = [0x55; 16];
    let answer = earlier.last_response.as_mut().unwrap();
    answer.status = 400;
    answer.token = b"invalid-reference".to_vec();
    let name = own.path.file_name().unwrap().to_str().unwrap().replace(
        &budget::publication_hex(case.record.publication_id),
        &budget::publication_hex(earlier.publication_id),
    );
    let planted = own.path.with_file_name(name);
    std::fs::write(
        &planted,
        granary_core::retained_submission::encode(&earlier).unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (rule, on_base) = archived_refusal_premise(&case);
    assert_eq!(
        (rule, on_base.as_slice()),
        (
            RecoveryRule::BoundaryArchived,
            &[(true, true), (true, true)][..]
        ),
        "premise: the rerun resumes B beside a settled refusal of A on the same base"
    );
    // The replacement publication lands.
    case.remote.publication_plan.lock().unwrap().clear();
    let rerun = recover(&case, &runtime, None);
    assert!(
        rerun.result.starts_with("Ok(JournalFinished { "),
        "the rerun reported a refusal that is not its boundary's own: {rerun:?}"
    );
}
