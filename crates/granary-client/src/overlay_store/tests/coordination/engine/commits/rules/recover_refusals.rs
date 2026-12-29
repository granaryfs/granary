// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! `gran recover` rows for saved admission refusals.

use super::*;
use crate::overlay_test_support::current_thread_runtime as runtime;
use granary_core::overlay_ownership::{RefusalReport, decode as decode_carrier};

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
    reports: Vec<RefusalReport>,
}

struct Case {
    scratch: Scratch,
    io: SimIo,
    remote: Arc<Remote>,
    writer: [u8; 16],
    record: granary_core::retained_submission::Submission,
    repair_acknowledgement: Option<[u8; 16]>,
}

/// Drives a sealed one-file commit through the supplied authority answers.
fn case(runtime: &tokio::runtime::Runtime, plan: &[PublishPlan], reveal: Reveal) -> Case {
    let (fixture, lane) = sealed_boundary(runtime);
    case_after_drive(runtime, fixture, &lane, plan, reveal)
}

/// Drives the supplied boundary and reopens its store at the selected authority head.
fn case_after_drive(
    runtime: &tokio::runtime::Runtime,
    fixture: Fixture,
    lane: &RetainedCommit,
    plan: &[PublishPlan],
    reveal: Reveal,
) -> Case {
    fixture
        .remote
        .publication_plan
        .lock()
        .unwrap()
        .extend(plan.iter().copied());
    let before = budget::saved(&fixture);
    let first = runtime.block_on(Box::pin(fixture.engine.drive_commit(
        lane,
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
        repair_acknowledgement: matches!(plan.last(), Some(PublishPlan::InvalidReference))
            .then_some(record.publication_id),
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
        reports: durable_reports(case).unwrap_or_default(),
    }
}

impl Case {
    fn list_archives(
        &self,
        local: &mut WritableStore<SimIo>,
    ) -> Vec<crate::publication_store::ArchiveEvidence> {
        local
            .publication_transaction(|journal| journal.list_archives(&self.record.volume))
            .unwrap()
    }

    fn archives(&self, entropy: u8) -> Vec<crate::publication_store::ArchiveEvidence> {
        self.list_archives(&mut start(&self.scratch, &self.io, entropy))
    }
}

fn durable_reports(case: &Case) -> Option<Vec<RefusalReport>> {
    decode_carrier(&case.io.recovered_bytes("ownership").unwrap())
        .unwrap()
        .refusal_reports
}

/// Delivers saved reports, suppressing repair for invalid-reference cases.
fn deliver(
    case: &Case,
    runtime: &tokio::runtime::Runtime,
    faults: FaultControl,
    sink: impl FnOnce(
        &[RefusalReport],
        crate::RefusalReportDeliveryLock,
    ) -> (usize, Option<&'static str>),
) -> (
    Result<crate::RecoveryOutcome, crate::RecoveryCommandError>,
    Option<&'static str>,
) {
    with_recovery_command(
        &case.scratch,
        &case.io,
        &case.remote,
        runtime,
        case.writer,
        faults,
        |mut command, key, mut entropy, rng| {
            command.acknowledge_resend = case.repair_acknowledgement;
            command.run_with_refusal_reports(&case.remote.time, key, &mut entropy, rng, sink)
        },
    )
}

/// Matching acknowledgements resend exactly; ordinary recovery may repair a live boundary.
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
                    (1, false, true),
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

/// An acknowledgement for another publication leaves recovery free to send a replacement.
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
        (2, false, true)
    );
    let sends = case.remote.publication_sends.lock().unwrap();
    assert_ne!(sends[1], sends[0], "recovery must send replacement bytes");
    let mut reopened = start(&case.scratch, &case.io, 131);
    let after = super::selected::retained(&mut reopened).unwrap();
    let [original, replacement] = after.candidates.as_slice() else {
        panic!(
            "expected original and replacement candidates, got {:?}",
            after.candidates
        );
    };
    assert_eq!(original.root, case.record.candidates[0].root);
    assert_eq!(
        sends.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        [original.root.as_slice(), replacement.root.as_slice()]
    );
    assert!(seen.result.starts_with("Ok(JournalFinished"), "{seen:?}");
    assert_eq!(after.publication_id, case.record.publication_id);
}

/// Recovery strips the refused boundary and a rerun finds no work to send.
#[test]
fn recover_refusal_settles_without_an_error_after_archiving() {
    let runtime = runtime();
    for (refusal, token) in [
        (PublishPlan::InvalidReference, "invalid-reference"),
        (PublishPlan::WorkLimit, "publish-work-limit"),
    ] {
        let case = case(&runtime, &[PublishPlan::Timeout, refusal], Reveal::Foreign);
        let seen = recover(&case, &runtime, case.repair_acknowledgement);
        println!("OBS settled refusal: {seen:?}");
        assert!(
            !(seen.archived && seen.result.starts_with("Err(")),
            "recover archived the refused publication and stripped its boundary, then returned an error: {seen:?}"
        );
        assert_eq!(
            (
                seen.archived,
                seen.result.starts_with("Ok("),
                seen.reports
                    .iter()
                    .any(|entry| entry.refusal.token() == token)
            ),
            (true, true, true),
            "recovery must finish with the saved refusal: {seen:?}"
        );
        let rerun = recover(&case, &runtime, None);
        assert_eq!(
            (rerun.result.as_str(), rerun.sends),
            ("Ok(NothingOwed)", seen.sends),
            "plain recovery rerun must converge without another publish: {rerun:?}"
        );
    }
}

/// After proof of non-landing, recovery delivers the saved refusal for this publication.
#[test]
fn recover_delivers_the_refusal_after_a_never_landed_proof() {
    use granary_core::overlay_ownership::ReportRefusal;
    let runtime = runtime();
    for (plan, refusal) in [
        (
            PublishPlan::InvalidReference,
            ReportRefusal::InvalidReference,
        ),
        (PublishPlan::WorkLimit, ReportRefusal::PublishWorkLimit),
    ] {
        let case = case(&runtime, &[PublishPlan::Timeout, plan], Reveal::Foreign);
        let mut delivered = Vec::new();
        let (outcome, pending) = deliver(&case, &runtime, FaultControl::default(), |reports, _| {
            delivered.extend_from_slice(reports);
            (reports.len(), None)
        });
        assert!(outcome.is_ok(), "{outcome:?}");
        assert_eq!(pending, None);
        assert_eq!(
            delivered,
            [RefusalReport {
                publication_id: case.record.publication_id,
                initial_root: *GrainId::of(&case.record.frozen.initial_root).digest(),
                refusal,
            }]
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
            seen.reports
                .iter()
                .any(|entry| entry.refusal.token() == token),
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
fn deliver_does_not_rescan_archives_after_completion() {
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
    let archives = case.archives(131);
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
        deliver(&case, &runtime, FaultControl::default(), |reports, _| {
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].refusal.token(), "invalid-reference");
            assert_eq!(reports[0].publication_id, case.record.publication_id);
            (1, None)
        })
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
    assert_eq!(
        (
            matches!(
                &result,
                (
                    Ok(crate::RecoveryOutcome::JournalFinished { base_seq: 2 }),
                    None
                )
            ),
            durable_reports(&case) == Some(Vec::new()),
            reopened.recovery_released(),
            sends,
            after.len(),
            std::fs::read(&archive.path).unwrap() == bytes,
        ),
        (true, true, true, 2, 1, true),
        "expected finished recovery and delivery with unchanged sends and archive: {result:?}"
    );
}

/// The entry rule and whether a settled archive's frozen initial root matches
/// the journal base the next run would start from (writer, parent, seq).
fn archived_refusal_premise(case: &Case) -> (RecoveryRule, Vec<(bool, bool)>) {
    let mut local = start(&case.scratch, &case.io, 131);
    let rule = local.recovery_rule().unwrap();
    let archives = case.list_archives(&mut local);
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

/// Both reportable refusals survive archive, report and release cuts.
#[test]
fn an_archived_refusal_is_reported_after_an_interrupted_rerun() {
    let runtime = runtime();
    let mut wrong = Vec::new();
    for (refusal, token) in [
        (PublishPlan::InvalidReference, "invalid-reference"),
        (PublishPlan::WorkLimit, "publish-work-limit"),
    ] {
        for (name, phase) in [
            ("recover.archive", "renamed"),
            ("recover.archive", "synced"),
            ("refusal.report", "recorded"),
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
                case.repair_acknowledgement,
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
            let before_strip = name != "recover.release";
            let premise = if before_strip {
                rule == RecoveryRule::BoundaryArchived && archives == [(true, true)]
            } else {
                rule == RecoveryRule::Release && archives == [(true, false)]
            };
            let expected = "Ok(JournalFinished { base_seq: 3 })";
            if faults.fired().len() != 1 || first.is_ok() {
                wrong.push(format!(
                    "{token} {name}/{phase}: the cut must fail the first run: fired={}, first={first:?}",
                    faults.fired().len()
                ));
            } else if !premise {
                wrong.push(format!(
                    "{token} {name}/{phase}: unexpected entry {rule:?}, archives {archives:?}"
                ));
            } else if seen.result != expected
                || !matches!(&seen.reports[..], [entry]
                    if entry.refusal.token() == token && entry.publication_id == case.record.publication_id)
            {
                wrong.push(format!(
                    "{token} {name}/{phase}: expected {expected} and its saved report, got {seen:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A replacement boundary or landing carries the earlier refusal through a
/// restart until delivery is durably acknowledged.
#[test]
fn refusal_reports_survive_replacement_boundary_and_landing_cuts() {
    let runtime = runtime();
    for (refusal, token) in [
        (PublishPlan::InvalidReference, "invalid-reference"),
        (PublishPlan::WorkLimit, "publish-work-limit"),
    ] {
        for (plan, reveal) in [
            (&[PublishPlan::Timeout, refusal][..], Reveal::Foreign),
            (&[refusal][..], Reveal::Nothing),
        ] {
            for (phase, rule) in [
                ("boundary_recorded", RecoveryRule::BoundaryUnrecorded),
                ("before_submit", RecoveryRule::BoundaryRecorded),
                ("landed_readback", RecoveryRule::LandedUnrefreshed),
                ("before_replace", RecoveryRule::LandedRefreshed),
            ] {
                let case = case(&runtime, plan, reveal);
                assert_eq!(
                    durable_reports(&case).unwrap_or_default().len(),
                    usize::from(reveal == Reveal::Nothing),
                    "{token} {reveal:?}/{phase}: reports before recovery"
                );
                let faults = FaultControl::default();
                faults.arm("sync.commit", phase, 1, crate::FaultAction::Fail);
                let first = recovery_outcome(
                    &case.scratch,
                    &case.io,
                    &case.remote,
                    &runtime,
                    case.writer,
                    None,
                    case.repair_acknowledgement,
                    faults.clone(),
                );
                assert!(first.is_err(), "{token} {reveal:?}/{phase}: {first:?}");
                assert_eq!(faults.sync_fired().len(), 1, "{token} {reveal:?}/{phase}");

                case.io.crash();
                assert_eq!(
                    archived_refusal_premise(&case).0,
                    rule,
                    "{token} {reveal:?}/{phase}"
                );
                let reports = durable_reports(&case).unwrap();
                assert_eq!(reports.len(), 1, "{token} {reveal:?}/{phase}");
                assert_eq!(reports[0].publication_id, case.record.publication_id);
                assert_eq!(reports[0].refusal.token(), token);
                let mut delivered = false;
                let (result, pending) =
                    deliver(&case, &runtime, FaultControl::default(), |entries, _| {
                        assert_eq!(entries, reports.as_slice(), "{token} {reveal:?}/{phase}");
                        delivered = true;
                        (entries.len(), None)
                    });
                assert!(
                    pending.is_none() && delivered,
                    "{token} {reveal:?}/{phase}: result={result:?} pending={pending:?}"
                );
                assert_eq!(durable_reports(&case), Some(Vec::new()));
                case.io.crash();
                let (retry, pending) = deliver(&case, &runtime, FaultControl::default(), |_, _| {
                    panic!("{token} {reveal:?}/{phase}: acknowledged refusal delivered again")
                });
                assert_eq!(pending, None, "{token} {reveal:?}/{phase}");

                // Recording a foreign replacement's landing can leave its
                // journal blocked even after the older report is delivered.
                let blocked = reveal == Reveal::Foreign && rule == RecoveryRule::LandedUnrefreshed;
                let expected_seq = if reveal == Reveal::Foreign { 3 } else { 2 };
                let expected = match (&result, &retry) {
                    (
                        Ok(crate::RecoveryOutcome::JournalFinished { base_seq }),
                        Ok(crate::RecoveryOutcome::NothingOwed),
                    ) => !blocked && *base_seq == expected_seq,
                    (
                        Err(crate::RecoveryCommandError::JournalBlocked {
                            reason: "selected-root-not-proved-published",
                        }),
                        Err(crate::RecoveryCommandError::JournalBlocked {
                            reason: "selected-root-not-proved-published",
                        }),
                    ) => blocked,
                    _ => false,
                };
                assert!(
                    expected,
                    "{token} {reveal:?}/{phase}: unexpected recovery outcomes {result:?}, {retry:?}"
                );
            }
        }
    }
}

/// Recovery on the same base must not repeat a settled refusal it already reported.
#[test]
fn an_archived_refusal_is_not_reported_again_on_a_later_journal_on_its_base() {
    let runtime = runtime();
    let fixture = power_loss::prepared_fixture(&runtime);
    let stage = fixture.create("local", b"sealed");
    let lane = runtime
        .block_on(
            fixture
                .engine
                .construct_commit(SyncOptions::default(), &mut Entropy(70)),
        )
        .unwrap();
    // Undo the file after capturing it for the refused commit. Recovery can
    // finish on the same base because the current namespace is empty.
    power_loss::unlink(&fixture, "local", stage);
    persist_content(&fixture);
    let case = case_after_drive(
        &runtime,
        fixture,
        &lane,
        &[PublishPlan::InvalidReference],
        Reveal::Nothing,
    );
    let first = deliver(&case, &runtime, FaultControl::default(), |reports, _| {
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].refusal.token(), "invalid-reference");
        (1, None)
    });
    assert!(
        matches!(
            first,
            (
                Ok(crate::RecoveryOutcome::JournalFinished { base_seq: 1 }),
                None
            )
        ),
        "{first:?}"
    );
    assert_eq!(durable_reports(&case), Some(Vec::new()));
    let archives = case.archives(137);
    assert!(
        archives.len() == 1 && archives[0].settled,
        "premise: one settled archive: {archives:?}"
    );
    let initial =
        granary_core::root::decode_root(&archives[0].submission.frozen.initial_root).unwrap();
    let on_base =
        granary_core::overlay_journal::scan_journal(&case.io.recovered_bytes("journal").unwrap())
            .unwrap()
            .header;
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
        .open_overlay(on_base, vec![], &mut Source::default(), case.io.clone())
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
    let rerun = deliver(&case, &runtime, FaultControl::default(), |_, _| {
        panic!("acknowledged reports must not reappear on the same journal base")
    });
    assert!(
        matches!(
            rerun,
            (
                Ok(crate::RecoveryOutcome::JournalFinished { base_seq: 1 }),
                None
            )
        ),
        "{rerun:?}"
    );
}

/// #90 (Sol, round 2, case (a)): a rerun that resumes an archived boundary
/// reports only that boundary's own archived refusal. Publication B is
/// exhausted on counted 503 answers, archived and cut at the archive sync, so the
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
    let case = case(&runtime, &[COUNTED_NO_WRITE; 64], Reveal::Nothing);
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
    let archives = case.archives(131);
    let [own] = archives.as_slice() else {
        panic!("premise: B's sole archive, got {archives:?}");
    };
    assert_eq!(
        (
            own.settled,
            own.submission.publication_id,
            own.submission.last_response.as_ref().map(|a| a.status),
        ),
        (true, case.record.publication_id, Some(503)),
        "premise: B's settled archive saves its counted 503 answer"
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
        rerun.result.starts_with("Ok(JournalFinished { ") && rerun.reports.is_empty(),
        "the rerun reported a refusal that is not its boundary's own: {rerun:?}"
    );
}

#[test]
fn refusal_reports_release_retry_and_acknowledge_only_the_confirmed_prefix() {
    let runtime = runtime();
    let case = case(&runtime, &[PublishPlan::WorkLimit], Reveal::Nothing);
    let mut lease = None;
    let result = deliver(
        &case,
        &runtime,
        FaultControl::default(),
        |reports, guard| {
            assert_eq!(reports.len(), 1);
            lease = Some(guard);
            (0, Some("stderr deadline expired"))
        },
    );
    assert!(
        matches!(
            result,
            (
                Ok(crate::RecoveryOutcome::JournalFinished { .. }),
                Some("stderr deadline expired"),
            )
        ),
        "{result:?}"
    );

    // Model two stripped reports with identical refusal tokens while the
    // first worker still holds the delivery lock.
    let mut owed = durable_reports(&case).unwrap();
    let mut second = owed[0];
    second.publication_id[0] ^= 0x80;
    owed.push(second);
    owed.sort_by_key(|report| report.publication_id);
    case.io.mutate_recovered("ownership", |bytes| {
        let mut carrier = decode_carrier(bytes).unwrap();
        carrier.refusal_reports = Some(owed.clone());
        *bytes = granary_core::overlay_ownership::encode(&carrier).unwrap();
    });
    case.io.crash();
    let blocked = deliver(&case, &runtime, FaultControl::default(), |_, _| {
        panic!("second sink must wait for the earlier worker")
    });
    assert!(
        matches!(
            blocked,
            (
                Ok(crate::RecoveryOutcome::NothingOwed),
                Some("report delivery busy"),
            )
        ),
        "{blocked:?}"
    );
    assert_eq!(durable_reports(&case).as_deref(), Some(owed.as_slice()));
    drop(lease.take());

    let partial = deliver(&case, &runtime, FaultControl::default(), |reports, _| {
        assert_eq!(reports, owed.as_slice());
        (1, Some("stderr write failed"))
    });
    assert!(matches!(
        partial,
        (
            Ok(crate::RecoveryOutcome::NothingOwed),
            Some("stderr write failed")
        )
    ));
    assert_eq!(durable_reports(&case).as_deref(), Some(&owed[1..]));

    let last = deliver(&case, &runtime, FaultControl::default(), |reports, _| {
        assert_eq!(reports, &owed[1..]);
        (1, None)
    });
    assert!(matches!(
        last,
        (Ok(crate::RecoveryOutcome::NothingOwed), None)
    ));
    assert_eq!(durable_reports(&case), Some(Vec::new()));
    let quiet = deliver(&case, &runtime, FaultControl::default(), |_, _| {
        panic!("acknowledged entries must never be delivered again")
    });
    assert!(matches!(
        quiet,
        (Ok(crate::RecoveryOutcome::NothingOwed), None)
    ));
}

#[test]
fn refusal_report_acknowledgement_tracks_the_durable_replacement() {
    let runtime = runtime();
    for (phase, owed_after_crash) in [("after_sync", true), ("after_dir_sync", false)] {
        let case = case(&runtime, &[PublishPlan::InvalidReference], Reveal::Nothing);
        let faults = FaultControl::default();
        let result = deliver(&case, &runtime, faults.clone(), |reports, _| {
            assert_eq!(reports.len(), 1);
            faults.arm("intent.pending", phase, 1, crate::FaultAction::Fail);
            (1, None)
        });
        assert!(
            matches!(
                result,
                (
                    Ok(crate::RecoveryOutcome::JournalFinished { .. }),
                    Some("report acknowledgement failed"),
                )
            ),
            "{phase}: {result:?}"
        );
        assert_eq!(faults.fired().len(), 1);
        case.io.crash();
        assert_eq!(
            durable_reports(&case).unwrap().len(),
            usize::from(owed_after_crash)
        );
        let mut reported = false;
        let retry = deliver(&case, &runtime, FaultControl::default(), |reports, _| {
            reported = true;
            assert_eq!(reports.len(), 1);
            (1, None)
        });
        assert!(
            matches!(retry, (Ok(crate::RecoveryOutcome::NothingOwed), None)),
            "{phase}: {retry:?}"
        );
        assert_eq!(reported, owed_after_crash);
        assert_eq!(durable_reports(&case), Some(Vec::new()));
    }
}

#[test]
fn an_open_refusal_is_held_until_its_boundary_is_removed() {
    let runtime = runtime();
    for (fault, point, has_open_boundary) in [
        ("refusal.report", "recorded", true),
        ("overlay.replace.rename", "before", true),
        ("overlay.replace.dir_sync", "after", false),
        ("recover.release", "confirmed", false),
    ] {
        let case = case(
            &runtime,
            &[PublishPlan::Timeout, PublishPlan::WorkLimit],
            Reveal::Foreign,
        );
        let faults = FaultControl::default();
        faults.arm(fault, point, 1, crate::FaultAction::Fail);
        let mut reported = false;
        let (primary, pending) = deliver(&case, &runtime, faults.clone(), |reports, _| {
            assert!(
                !has_open_boundary,
                "{fault}/{point}: emitted an open refusal"
            );
            assert_eq!(reports.len(), 1);
            reported = true;
            (1, None)
        });
        assert!(primary.is_err(), "{fault}/{point}: {primary:?}");
        assert_eq!(faults.fired().len(), 1);
        assert_eq!(
            pending,
            has_open_boundary.then_some("refused boundary still open"),
            "{fault}/{point}"
        );
        assert_eq!(reported, !has_open_boundary);
        case.io.crash();
        let mut retried = false;
        let (result, pending) = deliver(&case, &runtime, FaultControl::default(), |reports, _| {
            retried = true;
            assert_eq!(reports[0].publication_id, case.record.publication_id);
            (1, None)
        });
        assert!(result.is_ok(), "{fault}/{point}: {result:?}");
        assert_eq!(pending, None);
        assert_eq!(retried, has_open_boundary);
        assert_eq!(durable_reports(&case), Some(Vec::new()));
    }
}

#[test]
fn report_only_retry_requires_a_present_framed_canonical_journal() {
    let runtime = runtime();
    for (missing, repair) in [(true, false), (false, false), (false, true)] {
        let case = case(&runtime, &[PublishPlan::InvalidReference], Reveal::Nothing);
        let first = recover(&case, &runtime, None);
        assert!(first.result.starts_with("Ok(JournalFinished"), "{first:?}");
        let saved = durable_reports(&case);
        let mut io = case.io.clone();
        if missing {
            let settings = config(&case.scratch.0);
            let area =
                crate::overlay_store::area_path(&case.scratch.0, &settings.scope, &settings.volume)
                    .unwrap();
            io.remove(&area.join("journal")).unwrap();
            io.sync_directory(&area).unwrap();
        } else {
            io.mutate_recovered("journal", |bytes| bytes.push(0));
        }
        io.crash();
        let faults = FaultControl::default();
        if !missing && !repair {
            // Stop primary recovery before replay can repair this torn tail.
            faults.arm("overlay.open.barrier", "area", 1, crate::FaultAction::Fail);
        }
        let mut delivered = false;
        let (_, pending) = deliver(&case, &runtime, faults, |reports, _| {
            assert!(repair, "missing or torn evidence cannot establish absence");
            delivered = true;
            (reports.len(), None)
        });
        assert_eq!(delivered, repair);
        assert_eq!(pending, (!repair).then_some("report evidence unavailable"));
        assert_eq!(
            durable_reports(&case),
            if repair { Some(Vec::new()) } else { saved }
        );
    }
}

#[test]
fn recovery_refuses_other_scopes_before_takeover_or_saved_report_delivery() {
    let runtime = runtime();
    let case = case(&runtime, &[PublishPlan::InvalidReference], Reveal::Nothing);
    assert!(
        recover(&case, &runtime, None)
            .result
            .starts_with("Ok(JournalFinished")
    );
    let saved = durable_reports(&case).unwrap();
    assert_eq!(saved.len(), 1);
    let mut other = case.record.scope.clone();
    other.credential_context = b"other".to_vec();
    let reads = case.remote.recovery_reads.load(Ordering::Relaxed);
    let sends = case.remote.recovery_sends.load(Ordering::Relaxed);
    let overlay = case.scratch.0.join("overlay");
    assert_eq!(
        case.io.clone().entries(&overlay).unwrap(),
        [case.record.scope.digest().unwrap()]
    );
    let before = case.io.tree();
    let result = with_recovery_command(
        &case.scratch,
        &case.io,
        &case.remote,
        &runtime,
        case.writer,
        FaultControl::default(),
        |mut command, key, mut entropy, rng| {
            command.config.scope = other.clone();
            command.acknowledge_takeover = Some(case.writer);
            command.run(&case.remote.time, key, &mut entropy, rng)
        },
    );
    assert!(matches!(
        result,
        Err(crate::RecoveryCommandError::Start(
            crate::WritableStartError::WritableStoreScopeDiffers { recorded, .. }
        )) if recorded.as_deref() == Some(&case.record.scope)
    ));
    assert_eq!(case.io.tree(), before);

    let area =
        crate::overlay_store::area_path(&case.scratch.0, &other, &case.record.volume).unwrap();
    let mut io = case.io.clone();
    io.create_directory(area.parent().unwrap()).unwrap();
    io.create_directory(&area).unwrap();
    let before = io.tree();
    let (result, pending) = deliver(&case, &runtime, FaultControl::default(), |_, _| {
        panic!("a scope refusal must leave saved reports pending in the store")
    });
    assert_eq!(pending, None);
    assert!(matches!(
        result,
        Err(crate::RecoveryCommandError::Start(
            crate::WritableStartError::Coordination(CoordinationError::Overlay(
                OverlayError::Refused("second scope for volume")
            ))
        ))
    ));
    assert_eq!(case.io.tree(), before);
    assert_eq!(durable_reports(&case), Some(saved));
    assert_eq!(case.remote.recovery_reads.load(Ordering::Relaxed), reads);
    assert_eq!(case.remote.recovery_sends.load(Ordering::Relaxed), sends);
}

#[test]
fn queued_recovery_work_keeps_the_report_pass_out_of_the_store() {
    use crate::SyncRuntime as _;
    use std::time::Duration;

    let retry_runtime = runtime();
    let case = case(
        &retry_runtime,
        &[PublishPlan::InvalidReference],
        Reveal::Nothing,
    );
    let pending = durable_reports(&case).unwrap();
    assert_eq!(pending.len(), 1);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let (started, ready) = std::sync::mpsc::channel::<()>();
    runtime.block_on(async {
        drop(crate::TokioSyncRuntime.blocking(move || {
            started.send(()).unwrap();
            let _ = blocked.recv();
        }));
    });
    ready.recv_timeout(Duration::from_secs(5)).unwrap();

    // Only the command can submit work from this current-thread runtime.
    // With the sole worker occupied, admission proves a job is queued.
    let before = crate::TokioSyncRuntime::blocking_submissions();
    let advance = {
        let _entered = runtime.enter();
        crate::TokioSyncRuntime.spawn(async move {
            for _ in 0..1_000 {
                if crate::TokioSyncRuntime::blocking_submissions() > before {
                    tokio::time::advance(
                        crate::sync::DEFAULT_SHUTDOWN_BOUND + Duration::from_secs(1),
                    )
                    .await;
                    return true;
                }
                tokio::task::yield_now().await;
            }
            // Let the command time out on a missing submission too. The caller
            // must observe this failure even if the store happened to be busy.
            tokio::time::resume();
            false
        })
    };

    let (outcome, reporting) = deliver(&case, &runtime, FaultControl::default(), |_, _| {
        panic!("queued recovery work still owns the original store lock")
    });
    assert!(
        runtime.block_on(advance).unwrap(),
        "recovery must queue blocking work before advancing time"
    );
    assert_eq!(reporting, Some("report store busy"), "{outcome:?}");
    assert!(outcome.unwrap_err().to_string().contains("SyncDeadline"));
    assert_eq!(durable_reports(&case), Some(pending.clone()));

    drop(release);
    runtime.shutdown_timeout(Duration::from_secs(5));
    let (outcome, reporting) = deliver(
        &case,
        &retry_runtime,
        FaultControl::default(),
        |reports, _| {
            assert_eq!(reports, pending.as_slice());
            (1, None)
        },
    );
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(reporting, None);
    assert_eq!(durable_reports(&case), Some(Vec::new()));
}

#[test]
fn an_exact_refusal_at_capacity_can_finish_its_strip() {
    use granary_core::overlay_ownership::MAX_REFUSAL_REPORTS;

    let runtime = runtime();
    for duplicate in [false, true] {
        let case = case(
            &runtime,
            &[PublishPlan::Timeout, PublishPlan::InvalidReference],
            Reveal::Foreign,
        );
        let faults = FaultControl::default();
        faults.arm("refusal.report", "recorded", 1, crate::FaultAction::Fail);
        let (outcome, pending) = deliver(&case, &runtime, faults, |_, _| {
            panic!("the matching boundary is still open")
        });
        assert!(outcome.is_err());
        assert_eq!(pending, Some("refused boundary still open"));
        let existing = durable_reports(&case).unwrap()[0];
        let mut reports = vec![existing; MAX_REFUSAL_REPORTS];
        for (n, report) in reports.iter_mut().enumerate() {
            if !duplicate || n != 0 {
                report.publication_id[0] ^= 1 << 7;
                report.publication_id[1] ^= u8::try_from(n).unwrap();
            }
        }
        reports.sort_by_key(|report| report.publication_id);
        case.io.mutate_recovered("ownership", |bytes| {
            let mut carrier = decode_carrier(bytes).unwrap();
            carrier.refusal_reports = Some(reports.clone());
            *bytes = granary_core::overlay_ownership::encode(&carrier).unwrap();
        });
        case.io.crash();

        let result = recover(&case, &runtime, None);
        assert_eq!(result.reports, reports);
        if duplicate {
            assert!(
                result.result.starts_with("Ok(JournalFinished"),
                "{result:?}"
            );
        } else {
            assert_eq!(result.result, "Err(intent refused: RefusalReportsFull)");
            assert_eq!(
                archived_refusal_premise(&case).0,
                RecoveryRule::BoundaryArchived
            );
        }
    }
}

#[test]
fn recovery_cap_refusals_name_the_recovery_command() {
    use crate::local_report::{CapRetry, reports_of};
    use crate::overlay_store::tests::{CapacityWarning, capacity_warning};

    let runtime = runtime();
    for carrier in [true, false] {
        let case = case(
            &runtime,
            &[PublishPlan::Timeout, PublishPlan::InvalidReference],
            Reveal::Foreign,
        );
        let faults = FaultControl::default();
        faults.arm("refusal.report", "recorded", 1, crate::FaultAction::Fail);
        let (outcome, pending) = deliver(&case, &runtime, faults, |_, _| {
            panic!("the matching boundary is still open")
        });
        assert!(outcome.is_err());
        assert_eq!(pending, Some("refused boundary still open"));
        case.io.crash();
        assert_eq!(
            archived_refusal_premise(&case).0,
            RecoveryRule::BoundaryArchived
        );

        let config = recovery_config(&case.scratch.0);
        let root = &case.scratch.0;
        let area = crate::overlay_store::area_path(root, &config.scope, &config.volume).unwrap();
        let charged =
            crate::writable_store::carrier_charge(&mut case.io.clone(), root, &area, &config, None)
                .unwrap();
        // At this cap the carrier fits, but a journal replacement beside it cannot fit.
        let carrier_minimum = crate::writable_store::carrier_minimum(charged).unwrap();
        let cap = carrier_minimum - u64::from(carrier);
        let (result, mut lines) = reports_of(|| {
            with_recovery_command(
                &case.scratch,
                &case.io,
                &case.remote,
                &runtime,
                case.writer,
                FaultControl::default(),
                |mut command, key, mut entropy, rng| {
                    command.config.cap = cap;
                    command.run(&case.remote.time, key, &mut entropy, rng)
                },
            )
        });
        assert!(result.is_err(), "{result:?}");
        lines.retain(|line| {
            line.starts_with("gran recover: warning:") && line.contains("overlay cap")
        });
        let [line] = lines.as_slice() else {
            panic!("expected one cap warning: {result:?}, {lines:?}");
        };
        if carrier {
            assert_eq!(
                line,
                &capacity_warning(
                    CapacityWarning::Carrier,
                    None,
                    cap,
                    Some(carrier_minimum),
                    CapRetry::Recover
                )
            );
        } else {
            assert!(line.starts_with("gran recover: warning: a step did not fit under the overlay cap (OverlayCapacityExhausted)"), "{line}");
            assert!(
                line.ends_with(&format!(
                    ". Run gran recover again with --overlay-cap-bytes {}.\n",
                    crate::MIN_OVERLAY_CAP_BYTES
                )),
                "{line}"
            );
        }
    }
}

#[test]
fn released_report_retry_preserves_a_classified_unmerged_export() {
    let runtime = runtime();
    let case = case(&runtime, &[PublishPlan::InvalidReference], Reveal::Nothing);
    assert!(
        recover(&case, &runtime, None)
            .result
            .starts_with("Ok(JournalFinished")
    );
    let expected = durable_reports(&case).unwrap();
    let mut header = None;
    case.io.mutate_recovered("journal", |bytes| {
        let mut clean = codec::scan_journal(bytes).unwrap().header;
        clean.next_stage_id = 100;
        *bytes = codec::encode_journal(&clean, &[]).unwrap();
        header = Some(clean);
    });
    case.io.crash();

    let config = config(&case.scratch.0);
    let area =
        crate::overlay_store::area_path(&case.scratch.0, &config.scope, &config.volume).unwrap();
    let unmerged = area.join("unmerged");
    let mut io = case.io.clone();
    let export_bytes = install_old_unmerged_export(&mut io, &unmerged, &header.unwrap());
    let exports = || {
        case.io
            .tree()
            .into_iter()
            .filter(|(path, _)| path.starts_with(&unmerged))
            .collect::<Vec<_>>()
    };
    let before = exports();
    assert_eq!(before.len(), 3);

    // Without room for the ownership record, the reports stay pending and a
    // local line gives the figures.
    let files = ["writer", "journal"]
        .map(|name| case.io.recovered_bytes(name).unwrap().len() as u64)
        .iter()
        .sum::<u64>()
        + export_bytes;
    let reserve = granary_core::overlay_ownership::REPLACEMENT_RESERVE;
    let cap = files + reserve - 1;
    let (outcome, mut lines) = crate::local_report::reports_of(|| {
        with_recovery_command(
            &case.scratch,
            &case.io,
            &case.remote,
            &runtime,
            case.writer,
            FaultControl::default(),
            |mut command, key, mut entropy, rng| {
                command.config.cap = cap;
                command.run_with_refusal_reports(
                    &case.remote.time,
                    key,
                    &mut entropy,
                    rng,
                    |_, _| panic!("the record of the delivery does not fit"),
                )
            },
        )
    });
    assert!(
        matches!(
            outcome,
            (
                Ok(crate::RecoveryOutcome::NothingOwed),
                Some("report evidence unavailable")
            )
        ),
        "{outcome:?}"
    );
    lines.retain(|line| line.starts_with("gran recover: warning:") && line.contains("overlay cap"));
    assert_eq!(
        lines,
        [crate::overlay_store::tests::capacity_warning(
            crate::overlay_store::tests::CapacityWarning::Carrier,
            None,
            cap,
            Some(files + reserve),
            crate::local_report::CapRetry::Recover,
        )]
    );
    assert_eq!(durable_reports(&case).as_ref(), Some(&expected));

    let outcome = deliver(&case, &runtime, FaultControl::default(), |reports, _| {
        assert_eq!(reports, expected.as_slice());
        (1, None)
    });
    assert!(
        matches!(outcome, (Ok(crate::RecoveryOutcome::NothingOwed), None)),
        "{outcome:?}"
    );
    assert_eq!(durable_reports(&case), Some(Vec::new()));
    assert_eq!(exports(), before);
}
