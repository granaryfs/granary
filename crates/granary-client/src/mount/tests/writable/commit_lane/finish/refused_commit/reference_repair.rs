// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::super::release::archive_rows::plan_discard;
use super::*;
use crate::overlay_test_support::{BinPuts, bin_put_attempt_count};
use std::os::unix::fs::PermissionsExt as _;

/// Explicit resend uses the saved bytes and never consumes the repair upload path.
#[test]
fn acknowledged_resend_remains_exact() {
    for repaired in [false, true] {
        let stopped = stopped_after_one_send(false);
        save_answer(&stopped, 400, b"missing-reference");
        if repaired {
            stopped
                .state
                .lock()
                .unwrap()
                .publish_reference_refusals
                .push_back("missing-reference");
            let refusal = finish_refusal(&stopped, false);
            assert_reference_refusal(
                refusal,
                "missing-reference",
                retained(&stopped).publication_id,
                false,
            );
        }
        let before = retained(&stopped);
        let sent = publications(&stopped);
        stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
        let result = recover_with_reports(
            &stopped,
            before.frozen.writer_identity,
            (None, None, Some(before.publication_id)),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            None,
        );
        assert!(
            result.is_err(),
            "resend still requires subsequent recovery: {result:?}"
        );
        assert_eq!(bin_put_attempt_count(&stopped.state), 0);
        assert_eq!(retained(&stopped).candidates.len(), before.candidates.len());
        assert_eq!(retained(&stopped).publication_id, before.publication_id);
        let state = stopped.state.lock().unwrap();
        assert_eq!(state.publications.len(), sent + 1);
        assert_eq!(state.publications[sent - 1], state.publications[sent]);
    }
}

/// A fenced missing-reference names its exact resend and keeps the fence.
#[test]
fn reference_repair_fenced_missing_reference_requires_exact_resend() {
    for unanswered in [true, false] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        let lane = fixture.construct(70).unwrap();
        fixture.state.lock().unwrap().publish_timeouts = usize::from(unanswered);
        fixture
            .state
            .lock()
            .unwrap()
            .publish_reference_refusals
            .push_back("missing-reference");
        assert_eq!(
            fixture.drive(&lane, 80).unwrap().outcome,
            crate::PublicationOutcome::Refused
        );
        let publication = fence(&mut fixture, &lane);
        let stopped = stop(fixture);
        let sent = publications(&stopped);
        let before = retained(&stopped);
        let result = recover_stopped(&stopped, crate::FaultControl::default());
        let suffix = if unanswered {
            " (earlier attempts unresolved)"
        } else {
            ""
        };
        let expected = format!(
            "missing-reference for publication {}{suffix}",
            granary_core::encoding::hex(&publication)
        );
        assert_eq!(result.as_ref().unwrap_err().to_string(), expected);
        assert!(
            matches!(
                result,
                Err(crate::RecoveryCommandError::MissingReferenceResend { publication_id, .. })
                    if publication_id == publication
            ),
            "{result:?}"
        );
        assert_eq!(publications(&stopped), sent);
        assert_eq!(retained(&stopped).candidates, before.candidates);
        assert_eq!(
            retained_evidence(&stopped),
            Some((1 + u64::from(unanswered), 0, true))
        );
        stopped
            .state
            .lock()
            .unwrap()
            .publish_reference_refusals
            .push_back("missing-reference");
        let refused = recover_with_reports(
            &stopped,
            before.frozen.writer_identity,
            (None, None, Some(publication)),
            129,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            None,
        );
        assert_eq!(refused.as_ref().unwrap_err().to_string(), expected);
        assert!(
            matches!(refused, Err(crate::RecoveryCommandError::MissingReferenceResend { publication_id, .. }) if publication_id == publication),
            "{refused:?}"
        );
        assert_eq!(publications(&stopped), sent + 1);
        let sent = publications(&stopped);
        let resend = recover_with_reports(
            &stopped,
            before.frozen.writer_identity,
            (None, None, Some(publication)),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            None,
        );
        assert!(
            matches!(
                resend,
                Err(crate::RecoveryCommandError::JournalBlocked {
                    reason: "publication"
                })
            ),
            "{resend:?}"
        );
        assert!(retained(&stopped).is_complete());
        assert_eq!(publications(&stopped), sent + 1);
        assert_eq!(
            stopped.state.lock().unwrap().publications[sent],
            before.candidates[0].root
        );
        recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
        assert_eq!(publications(&stopped), sent + 1);
        assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
    }
}

/// Matching resend consent keeps ineligible refusals on the existing archive/report route.
#[test]
fn acknowledged_resend_keeps_ineligible_refusals() {
    for (status, token) in [
        (400, b"invalid-reference".as_slice()),
        (413, b"publish-work-limit"),
    ] {
        let stopped = stopped_after_one_send(false);
        save_answer(&stopped, status, token);
        let before = retained(&stopped);
        stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
        let mut reports = Vec::new();
        let result = recover_with_reports(
            &stopped,
            before.frozen.writer_identity,
            (None, None, Some(before.publication_id)),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            Some(&mut reports),
        );
        assert!(
            matches!(result, Ok(crate::RecoveryOutcome::JournalFinished { .. })),
            "{result:?}"
        );
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].publication_id, before.publication_id);
        assert_eq!(reports[0].refusal.token().as_bytes(), token);
        assert_eq!(publications(&stopped), 2);
        assert_ne!(retained(&stopped).publication_id, before.publication_id);
        let archive = archived_submission(&stopped, &before);
        assert_eq!(archive.candidates, before.candidates);
        assert_eq!(archive.last_response, before.last_response);
    }
}

/// Reads and verifies the archive for the original submission.
fn archived_submission(stopped: &Stopped, record: &Submission) -> Submission {
    Store::open(&stopped.paths.store)
        .unwrap()
        .publications_read_only(input(&stopped.tree, &stopped.paths).euid)
        .unwrap()
        .inspect_archive(
            &record.scope.digest().unwrap(),
            &record.volume,
            record.publication_id,
        )
        .unwrap()
        .submission
}

/// An eligible refusal repairs, while boundary, selection, probe and budget gates still stop it.
#[test]
fn reference_repair_admission_and_limits() {
    admission_and_limits(false);
}

/// Recovery retains the same admission, candidate and dispatch limits as writable start.
#[test]
fn reference_repair_admission_and_limits_recover() {
    admission_and_limits(true);
}

/// Runs each admission/limit control through the selected finishing route.
#[track_caller]
#[expect(
    clippy::too_many_lines,
    reason = "each admission row shares the setup and compares its retained or archived evidence"
)]
fn admission_and_limits(recover: bool) {
    for case in [
        "ready",
        "boundary",
        "capacity",
        "pending-capacity",
        "dispatch",
        "selected",
        "retired",
    ] {
        let stopped = match case {
            "dispatch" => {
                let stopped = exhausted_recovery_fixture(false);
                let input = input(&stopped.tree, &stopped.paths);
                let (header, mut records) = captured_records(&stopped.paths, &input);
                // Test the repair budget just before the separate fence settlement applies.
                assert!(matches!(records.pop(), Some(Record::CommitFence { .. })));
                std::fs::write(
                    overlay_area(&stopped.paths, &input).join("journal"),
                    journal::encode_journal(&header, &records).unwrap(),
                )
                .unwrap();
                assert_eq!(retained_evidence(&stopped), Some((8, 0, false)));
                stopped
            }
            "selected" => stop_after_one_send(unanswered_tree_registration(true), false),
            _ => stopped_after_one_send(false),
        };
        save_answer(&stopped, 400, b"invalid-reference");
        if case == "pending-capacity" {
            let cut = crate::FaultControl::default();
            cut.arm("sync.commit", "before_rebase", 1, crate::FaultAction::Fail);
            assert!(restart_or_recover(&stopped, false, &cut).is_err());
        }
        let mut record = retained(&stopped);
        if matches!(case, "capacity" | "pending-capacity") {
            for number in 2..=granary_core::retained_submission::MAX_CANDIDATES as u64 {
                let mut old = record.candidates[0].clone();
                old.number = number;
                old.role = granary_core::retained_submission::Role::History;
                old.evidence.proved_no_write = 0;
                record.candidates.push(old);
            }
        } else if case == "retired" {
            let mut old = record.candidates[0].clone();
            old.number = 2;
            old.role = granary_core::retained_submission::Role::Retired;
            old.request.epoch = [0xfe; 16];
            old.request.operation = [0xfd; 16];
            old.seq += 2;
            old.root = crate::mount::tests::writable::commit_lane::carry_forward::signed(
                &SigningKey::from_seed(&stopped.tree.seed).unwrap(),
                granary_core::root::decode_root(&old.root).unwrap(),
                old.seq,
                Some(old.id),
            );
            old.id = GrainId::of(&old.root);
            old.evidence.proved_no_write = 0;
            old.evidence.last_answered_attempt = 0;
            record.candidates.push(old);
        } else if case == "boundary" {
            remove_journal_records(&stopped);
        }
        std::fs::write(
            submission_path(&stopped),
            retained_submission::encode(&record).unwrap(),
        )
        .unwrap();
        stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
        let sent = publications(&stopped);
        let first = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        if case == "ready" {
            assert_eq!(first, Ok(()));
            assert!(retained(&stopped).is_complete());
            assert_eq!(retained(&stopped).publication_id, record.publication_id);
            continue;
        }
        let refusal = match (case, recover) {
            ("boundary", _) => format!(
                "RecoveryUnpublishedCommit: the saved commit {} was not published, and no mount journal in this store holds its changes",
                granary_core::encoding::hex(&record.publication_id)
            ),
            ("capacity" | "pending-capacity", _) => "invalid-reference (earlier attempts unresolved)".into(),
            ("dispatch", _) => "invalid-reference".into(),
            ("selected", false) => {
                "WritableRefusalReportsPending: publication refusal reports are pending or the publication archive could not be read".into()
            }
            ("selected", true) => "intent refused: WritableRefusalReportsPending".into(),
            ("retired", false) => "WritableAuthorityUnavailable".into(),
            ("retired", true) => "intent refused: SyncCommitRebaseUnavailable".into(),
            _ => unreachable!(),
        };
        assert_eq!(bin_put_attempt_count(&stopped.state), 0);
        assert_eq!(publications(&stopped), sent);
        let after = if case == "selected" {
            // With no possible landing, ordinary recovery archives the refusal.
            assert_eq!(open_boundary_count(&stopped), 0, "{first:?}");
            archived_submission(&stopped, &record)
        } else {
            retained(&stopped)
        };
        assert_eq!(after.publication_id, record.publication_id);
        assert_eq!(
            after.candidates, record.candidates,
            "{case}, recover={recover}"
        );
        assert_eq!(
            after.last_response, record.last_response,
            "{case}, recover={recover}"
        );
        assert_eq!(
            crate::recovery::reference_repair_pending(&after),
            case == "pending-capacity",
            "{case}, recover={recover}"
        );
        assert_eq!(after.phase, record.phase, "{case}, recover={recover}");
        assert_eq!(after.current, record.current, "{case}, recover={recover}");
        assert_eq!(first, Err(refusal), "{case}, recover={recover}");
    }
}

/// A second reference refusal retains its boundary and spends no second repair.
#[test]
fn reference_repair_once_per_invocation() {
    for token in ["missing-reference", "invalid-reference"] {
        for recover in [false, true] {
            let stopped = stopped_after_one_send(false);
            save_answer(&stopped, 400, token.as_bytes());
            let before = retained(&stopped);
            {
                let mut state = stopped.state.lock().unwrap();
                state.bin_puts = Some(BinPuts::default());
                state.publish_reference_refusals.push_back(token);
                if !recover {
                    // The replacement fits at dispatch, but another dispatch
                    // would no longer fit once the refusal has arrived.
                    state.publish_delay = Some(std::time::Duration::from_secs(3));
                }
            }
            if !recover {
                finish_hooks_for_test(FinishHooks {
                    bound: Some(std::time::Duration::from_secs(10)),
                    budget: Some(std::time::Duration::from_secs(10)),
                    dispatch_floor: Some(std::time::Duration::from_secs(8)),
                    ..FinishHooks::default()
                });
            }
            let refusal = finish_refusal(&stopped, recover);
            finish_hooks_for_test(FinishHooks::default());
            let after = retained(&stopped);
            assert_eq!(after.publication_id, before.publication_id);
            assert_reference_refusal(refusal, token, before.publication_id, false);
            assert_eq!(after.candidates.len(), before.candidates.len() + 1);
            assert_eq!(open_boundary_count(&stopped), 1);
            assert_eq!(answer(&after), Some((400, token.to_owned())));
            assert_eq!(bin_put_attempt_count(&stopped.state), 1);
            restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
            assert!(retained(&stopped).is_complete());
            assert_eq!(retained(&stopped).publication_id, before.publication_id);
            assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
        }
    }
}

/// Extracts the typed error from either command's finishing route.
#[track_caller]
fn finish_refusal(stopped: &Stopped, recover: bool) -> crate::CoordinationError {
    let faults = crate::FaultControl::default();
    if recover {
        match recover_stopped(stopped, faults) {
            Err(crate::RecoveryCommandError::Coordination(error)) => error,
            other => panic!("expected a recovery coordination error, got {other:?}"),
        }
    } else {
        match restart_paused(stopped, &Events::default()).err() {
            Some(WritableStartError::Coordination(error)) => error,
            other => panic!("expected a start coordination error, got {other:?}"),
        }
    }
}

/// Checks the refusal kind, publication where reported, and earlier uncertainty.
#[track_caller]
fn assert_reference_refusal(
    error: crate::CoordinationError,
    token: &str,
    publication: [u8; 16],
    uncertain: bool,
) {
    match (token, error) {
        (
            "missing-reference",
            crate::CoordinationError::SyncRefusal(crate::SyncRefusalKind::MissingReference {
                publication: actual,
                uncertain: earlier,
            }),
        ) => assert_eq!((actual, earlier), (publication, uncertain)),
        (
            "invalid-reference",
            crate::CoordinationError::SyncRefusal(crate::SyncRefusalKind::InvalidReference {
                uncertain: earlier,
            }),
        ) => assert_eq!(earlier, uncertain),
        (_, other) => panic!("expected {token} (uncertain={uncertain}), got {other:?}"),
    }
}

/// Residual finishing returns the checked refusal and leaves the publication live.
#[test]
fn reference_repair_residual_refusal() {
    for token in ["missing-reference", "invalid-reference"] {
        for recover in [false, true] {
            let stopped = outage::residual_work();
            let sent = publications(&stopped);
            stopped
                .state
                .lock()
                .unwrap()
                .publish_reference_refusals
                .extend([token, token]);
            let refusal = finish_refusal(&stopped, recover);
            let after = retained(&stopped);
            assert_reference_refusal(refusal, token, after.publication_id, false);
            assert_eq!(publications(&stopped), sent + 2);
            assert_eq!(after.candidates.len(), 2);
            assert_eq!(open_boundary_count(&stopped), 1);
            assert_eq!(answer(&after), Some((400, token.to_owned())));
        }
    }
}

/// An exact retry may report a refusal over legacy unproved selection evidence.
#[test]
fn reference_repair_refusal_during_unproved_start() {
    unproved_start_refusal(None);
}

/// The next start reports the saved refusal even though repair lacks selection proof.
#[test]
fn reference_repair_unproved_start_rerun() {
    unproved_start_refusal(Some(false));
}

/// The next recovery reports the saved refusal even though repair lacks selection proof.
#[test]
fn reference_repair_unproved_recovery_rerun() {
    unproved_start_refusal(Some(true));
}

/// Drives the exact retry under an unproved selection and optionally reopens it.
fn unproved_start_refusal(rerun: Option<bool>) {
    for token in ["missing-reference", "invalid-reference"] {
        let stopped = stop_after_one_send(unanswered_tree_registration(true), true);
        let before = retained(&stopped);
        let sent = publications(&stopped);
        let hint = super::super::upload_progress::upload_record(&stopped);
        std::fs::write(&hint, b"disposable confirmations").unwrap();
        std::fs::set_permissions(&hint, std::fs::Permissions::from_mode(0o600)).unwrap();
        {
            let mut state = stopped.state.lock().unwrap();
            state.bin_puts = Some(BinPuts::default());
            state.publish_reference_refusals.push_back(token);
        }
        let result = restart_with_faults(&stopped, &crate::FaultControl::default());
        assert_eq!(
            publications(&stopped),
            sent + 1,
            "{token}: {:?}",
            result.as_ref().err()
        );
        let Some(WritableStartError::Coordination(error)) = result.err() else {
            panic!("expected a checked refusal for {token}");
        };
        let expected = error.to_string();
        assert_reference_refusal(error, token, before.publication_id, true);
        let after = retained(&stopped);
        assert_eq!(after.candidates.len(), 1);
        assert_eq!(after.publication_id, before.publication_id);
        assert_eq!(answer(&after), Some((400, token.to_owned())));
        assert_eq!(bin_put_attempt_count(&stopped.state), 0);
        {
            let state = stopped.state.lock().unwrap();
            assert_eq!(state.publications[sent - 1], state.publications[sent]);
        }
        if let Some(recover) = rerun {
            let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            assert_eq!(result, Err(expected), "{token}, recover={recover}");
            let reopened = retained(&stopped);
            assert_eq!(reopened.candidates, after.candidates);
            assert_eq!(reopened.last_response, after.last_response);
            assert_eq!(publications(&stopped), sent + 1);
            assert_eq!(bin_put_attempt_count(&stopped.state), 0);
        }
        assert_eq!(std::fs::read(hint).unwrap(), b"disposable confirmations");
    }
}

/// Recovery can settle a fenced reference refusal by verified occupancy or landing.
#[test]
fn reference_repair_fenced_settlement() {
    for landed in [false, true] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        let lane = fixture.construct(70).unwrap();
        {
            let mut state = fixture.state.lock().unwrap();
            state.publish_timeouts = 1;
            state
                .publish_reference_refusals
                .push_back("invalid-reference");
        }
        let first = fixture.drive(&lane, 80).unwrap();
        assert!(first.uncertain);
        let publication = fence(&mut fixture, &lane);
        let stopped = stop(fixture);
        let before = retained(&stopped);
        assert_eq!(answer(&before), Some((400, "invalid-reference".to_owned())));
        assert_eq!(
            retained_evidence(&stopped).map(|(_, _, fenced)| fenced),
            Some(true)
        );
        let rt = runtime();
        let candidate = &before.candidates[0];
        if landed {
            rt.block_on(remote_handle(&stopped.tree.mem).put_root(
                stopped.tree.volume.as_str(),
                candidate.seq,
                candidate.root.clone(),
            ))
            .unwrap();
        } else {
            disjoint_head(&stopped.tree, &rt);
        }
        stopped.state.lock().unwrap().head_seq = remote_seq(&stopped.tree, &rt);
        let sent = publications(&stopped);
        let mut reports = Vec::new();
        recover_with_reports(
            &stopped,
            before.frozen.writer_identity,
            (None, None, None),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            Some(&mut reports),
        )
        .unwrap();
        assert_eq!(open_boundary_count(&stopped), 0);
        assert_eq!(publications(&stopped), sent + usize::from(!landed));
        if landed {
            assert!(reports.is_empty());
            let record = retained(&stopped);
            assert_eq!(record.publication_id, publication);
            assert!(
                matches!(record.phase, retained_submission::Phase::Complete(done)
                if done.id == candidate.id)
            );
        } else {
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].publication_id, publication);
            assert_eq!(reports[0].refusal.token(), "invalid-reference");
            let archive = archived_submission(&stopped, &before);
            assert_eq!(archive.candidates, before.candidates);
            assert_eq!(archive.last_response, before.last_response);
        }
        assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
    }
}

/// Stops an invalid-reference repair after saving its unreserved replacement.
fn stopped_after_saving_replacement() -> (Stopped, Submission) {
    let stopped = stopped_after_one_send(false);
    save_answer(&stopped, 400, b"invalid-reference");
    let cut = crate::FaultControl::default();
    cut.arm("sync.commit", "after_rebase", 1, crate::FaultAction::Fail);
    let sent = publications(&stopped);
    assert!(restart_or_recover(&stopped, false, &cut).is_err());
    assert_eq!(cut.sync_fired().len(), 1);
    assert_eq!(publications(&stopped), sent);
    let saved = retained(&stopped);
    let [original, replacement] = saved.candidates.as_slice() else {
        panic!("expected a refusal and its replacement");
    };
    assert_eq!(original.role, retained_submission::Role::History);
    assert_eq!(replacement.role, retained_submission::Role::Active);
    assert_eq!(replacement.evidence.started, 0);
    assert_eq!(answer(&saved), Some((400, "invalid-reference".to_owned())));
    (stopped, saved)
}

/// Discard must wait for recovery to report the source of an abandoned repair.
#[test]
fn reference_repair_abandon_holds_discard_until_reported() {
    let (stopped, saved) = stopped_after_saving_replacement();
    let input = input(&stopped.tree, &stopped.paths);
    let abandoned = Store::open(&stopped.paths.store)
        .unwrap()
        .publications(input.euid)
        .unwrap()
        .abandon_and_settle(
            &saved.scope,
            &saved.volume,
            saved.publication_id,
            crate::MayLandAcknowledgement::Acknowledged,
        )
        .unwrap();
    assert!(!abandoned.archive.settled);
    assert_eq!(open_boundary_count(&stopped), 1);
    assert_eq!(
        plan_discard(&stopped).map_err(crate::DiscardError::reason),
        Err(crate::OverlayRefusal::RefusalReportsPending)
    );

    let mut reports = Vec::new();
    for _ in 0..2 {
        recover_with_reports(
            &stopped,
            saved.frozen.writer_identity,
            (None, None, None),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            Some(&mut reports),
        )
        .unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].publication_id, saved.publication_id);
        assert_eq!(reports[0].refusal.token(), "invalid-reference");
    }
    assert_eq!(open_boundary_count(&stopped), 0);
    // Recovery leaves a clean overlay. Give the plan new work to inspect.
    let mut fixture = super::super::release::remount(stopped, 41).unwrap();
    create(fixture.ready.backend_for_test(), "b", DIRTY);
    let stopped = stop(fixture);
    plan_discard(&stopped).unwrap();
}

/// Fenced settlement reports the repair source once, even after reopening its archive.
#[test]
fn reference_repair_fenced_replacement_reports_refusal() {
    for interrupt in [true, false] {
        let (stopped, saved) = stopped_after_saving_replacement();
        let sent = publications(&stopped);

        let input = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &input);
        let mut io = OverlayDisk::new(&stopped.paths.store, input.euid);
        let boundary_seq = crate::overlay_store::landed_commits(&mut io, &area)
            .unwrap()
            .latest_boundary
            .unwrap();
        let (header, mut records) = captured_records(&stopped.paths, &input);
        records.push(Record::CommitFence {
            boundary_seq,
            publication_id: saved.publication_id,
        });
        std::fs::write(
            area.join("journal"),
            journal::encode_journal(&header, &records).unwrap(),
        )
        .unwrap();
        assert_eq!(retained_evidence(&stopped), Some((1, 0, true)));

        if interrupt {
            let cut = crate::FaultControl::default();
            cut.arm("recover.archive", "synced", 1, crate::FaultAction::Fail);
            assert!(restart_or_recover(&stopped, true, &cut).is_err());
            assert_eq!(cut.fired().len(), 1);
            assert_eq!(open_boundary_count(&stopped), 1);
            assert_eq!(publications(&stopped), sent);
            assert!(
                super::super::release::carrier(&stopped)
                    .refusal_reports
                    .is_none()
            );
            let archive = archived_submission(&stopped, &saved);
            assert_eq!(archive.candidates, saved.candidates);
            assert_eq!(archive.last_response, saved.last_response);
            assert_eq!(
                outcome(&restart(&stopped, &Events::default())),
                "WritableRefusalReportsPending"
            );
            assert_eq!(
                plan_discard(&stopped).map_err(crate::DiscardError::reason),
                Err(crate::OverlayRefusal::RefusalReportsPending)
            );
        }

        let mut reports = Vec::new();
        for _ in 0..2 {
            recover_with_reports(
                &stopped,
                saved.frozen.writer_identity,
                (None, None, None),
                130,
                crate::FaultControl::default(),
                (&stopped.tree.seed, &trusted(&stopped.tree)),
                Some(&mut reports),
            )
            .unwrap();
            assert_eq!(open_boundary_count(&stopped), 0);
            assert_eq!(reports.len(), 1, "interrupted={interrupt}: {reports:?}");
            assert_eq!(reports[0].publication_id, saved.publication_id);
            assert_eq!(reports[0].refusal.token(), "invalid-reference");
            let archive = archived_submission(&stopped, &saved);
            assert_eq!(archive.candidates, saved.candidates);
            assert_eq!(archive.last_response, saved.last_response);
            assert_eq!(publications(&stopped), sent + 1);
        }
    }
}

/// Losing the journal stops pending repair but permits an already saved unsent replacement.
#[test]
fn reference_repair_boundary_loss() {
    for phase in ["after_reference_repair", "after_rebase"] {
        let stopped = stopped_after_one_send(false);
        save_answer(&stopped, 400, b"missing-reference");
        let before = retained(&stopped);
        stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
        let faults = crate::FaultControl::default();
        faults.arm(
            if phase == "after_rebase" {
                "sync.commit"
            } else {
                "sync.reference_repair"
            },
            phase,
            1,
            crate::FaultAction::Fail,
        );
        assert!(restart_or_recover(&stopped, false, &faults).is_err());
        assert_eq!(faults.sync_fired().len(), 1);
        let cut = retained(&stopped);
        let sent = publications(&stopped);
        let puts = bin_put_attempt_count(&stopped.state);
        let base = head(&stopped, &runtime()).1;
        remove_journal_records(&stopped);
        let result = recover_stopped(&stopped, crate::FaultControl::default());
        let after = retained(&stopped);
        assert_eq!(after.publication_id, before.publication_id);
        assert_eq!(bin_put_attempt_count(&stopped.state), puts);
        if phase == "after_rebase" {
            result.unwrap();
            let replacement = cut
                .candidates
                .iter()
                .find(|c| c.role == retained_submission::Role::Active)
                .unwrap();
            assert_eq!(replacement.evidence.started, 0);
            assert_eq!(Some(replacement.request), before.current);
            assert!(after.candidates.iter().any(|c| (
                c.number,
                c.id,
                c.request,
                c.evidence.started
            ) == (
                replacement.number,
                replacement.id,
                replacement.request,
                1
            )));
            assert!(
                matches!(after.phase, retained_submission::Phase::Complete(done)
                if done.id == replacement.id)
            );
            assert_eq!(head(&stopped, &runtime()), (replacement.id, base + 1));
            assert_eq!(publications(&stopped), sent + 1);
        } else {
            assert!(crate::recovery::reference_repair_pending(&cut));
            assert!(result.is_err(), "{result:?}");
            assert_eq!(after.current, before.current);
            assert_eq!(after.candidates, cut.candidates);
            assert_eq!(after.last_response, cut.last_response);
            assert_eq!(publications(&stopped), sent);
            assert_eq!(head(&stopped, &runtime()).1, base);
        }
    }
}

/// A checked refusal permits replacement even when an earlier POST is unanswered.
#[test]
fn reference_repair_unanswered_attempt() {
    for token in ["missing-reference", "invalid-reference"] {
        for recover in [false, true] {
            let stopped = stopped_after_one_send(true);
            let before = retained(&stopped);
            stopped
                .state
                .lock()
                .unwrap()
                .publish_reference_refusals
                .push_back(token);
            #[cfg(feature = "publish-restart-tests")]
            {
                crate::publish_restart::fail_once_for_test("answer-save", "before");
                let cut = restart_or_recover(&stopped, false, &crate::FaultControl::default());
                assert!(cut.is_err(), "answer save was not cut: {cut:?}");
                let unanswered = retained(&stopped);
                assert!(unanswered.last_response.is_none());
                assert!(matches!(
                    unanswered.phase,
                    retained_submission::Phase::AwaitingAnswer { .. }
                ));
                stopped
                    .state
                    .lock()
                    .unwrap()
                    .publish_reference_refusals
                    .push_back(token);
            }
            if recover {
                // Recovery without a checked refusal keeps its existing unresolved stop.
                assert!(
                    restart_or_recover(&stopped, true, &crate::FaultControl::default())
                        .unwrap_err()
                        .contains("RecoveryUnresolved")
                );
                let cut = crate::FaultControl::default();
                cut.arm("sync.commit", "before_rebase", 1, crate::FaultAction::Fail);
                assert!(restart_or_recover(&stopped, false, &cut).is_err());
                assert!(crate::recovery::reference_repair_pending(&retained(
                    &stopped
                )));
            }
            restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
            let after = retained(&stopped);
            assert_eq!(after.publication_id, before.publication_id);
            assert!(
                after.candidates.len() > 1,
                "exact retry never reached repair"
            );
            let old = after.candidates.first().unwrap();
            assert!(old.evidence.started > old.evidence.proved_no_write);
            assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
        }
    }
}

/// Recovery must still classify unanswered attempts after a replacement is saved.
#[test]
fn reference_repair_replacement_with_uncertain_history() {
    replacement_with_history("after_rebase", false);
}

/// Ordinary unsent merges without a reference refusal keep normal settlement.
#[test]
fn reference_repair_ordinary_unsent_merge_keeps_settlement() {
    replacement_with_history("ordinary", true);
}

/// A failed post-replacement landing lookup leaves a resumable saved candidate.
#[test]
fn reference_repair_second_landing_lookup_failure_resumes() {
    replacement_with_history("probe-failure", false);
}

/// A reservation before dispatch does not carry the prior candidate's refusal.
#[cfg(feature = "publish-restart-tests")]
#[test]
fn reference_repair_reserved_replacement_with_uncertain_history() {
    replacement_with_history("attempt-save", false);
}

/// A transport error does not restore the prior candidate's refusal.
#[test]
fn reference_repair_unanswered_replacement_with_uncertain_history() {
    replacement_with_history("transport", false);
}

/// Foreign occupancy settles non-landing without erasing authority evidence.
#[test]
fn reference_repair_replacement_with_proved_history() {
    replacement_with_history("after_rebase", true);
}

/// An open authority decision can still name refused history after foreign occupancy.
#[test]
fn reference_repair_proves_older_refused_attempts() {
    let stopped = stopped_after_one_send(true);
    stopped
        .state
        .lock()
        .unwrap()
        .publish_reference_refusals
        .extend(["missing-reference", "missing-reference"]);
    let first = finish_refusal(&stopped, false);
    let before = retained(&stopped);
    assert_reference_refusal(first, "missing-reference", before.publication_id, true);
    assert_eq!(before.candidates.len(), 2);
    assert_eq!(before.candidates[0].seq, before.candidates[1].seq);
    disjoint_head(&stopped.tree, &runtime());
    stopped
        .state
        .lock()
        .unwrap()
        .publish_reference_refusals
        .push_back("missing-reference");
    let sent = publications(&stopped);
    let refusal = finish_refusal(&stopped, true);
    assert_reference_refusal(refusal, "missing-reference", before.publication_id, true);
    assert_eq!(publications(&stopped), sent + 1);
    assert_eq!(open_boundary_count(&stopped), 1);
    stopped.state.lock().unwrap().publish_bound = Some(before.candidates[0].id);
    let cut = crate::FaultControl::default();
    cut.arm("sync.commit", "before_submit", 2, crate::FaultAction::Fail);
    let result = restart_or_recover(&stopped, true, &cut);
    let after = retained(&stopped);
    let original = after
        .candidates
        .iter()
        .find(|c| c.id == before.candidates[0].id)
        .unwrap_or_else(|| panic!("authority binding lost: {result:?}"));
    assert!(
        original.evidence.decision_seen,
        "open binding was not applied: {result:?}"
    );
    assert_eq!(
        original.evidence.proved_no_write,
        before.candidates[0].evidence.proved_no_write
    );
}

/// Cuts replacement finishing after a refusal with an earlier unanswered attempt.
#[track_caller]
#[expect(
    clippy::too_many_lines,
    reason = "one cut table compares plain and acknowledged recovery against the same saved replacement"
)]
fn replacement_with_history(phase: &'static str, foreign: bool) {
    for (recover, acknowledge) in [(false, false), (true, false), (true, true)] {
        let stopped = stopped_after_one_send(true);
        let token = if foreign || phase == "probe-failure" {
            "invalid-reference"
        } else {
            "missing-reference"
        };
        stopped
            .state
            .lock()
            .unwrap()
            .publish_reference_refusals
            .push_back(token);
        let rebase = crate::FaultControl::default();
        rebase.arm("sync.commit", "before_rebase", 1, crate::FaultAction::Fail);
        assert!(restart_or_recover(&stopped, false, &rebase).is_err());
        let before = retained(&stopped);
        assert_eq!(answer(&before), Some((400, token.into())));
        assert_eq!(before.candidates[0].evidence.started, 2);
        assert_eq!(before.candidates[0].evidence.proved_no_write, 1);
        if foreign {
            disjoint_head(&stopped.tree, &runtime());
        }

        let cut = crate::FaultControl::default();
        match phase {
            "after_rebase" | "ordinary" | "probe-failure" => {
                cut.arm("sync.commit", "after_rebase", 1, crate::FaultAction::Fail);
            }
            #[cfg(feature = "publish-restart-tests")]
            "attempt-save" => crate::publish_restart::fail_once_for_test(phase, "after"),
            _ => {
                stopped.state.lock().unwrap().publish_timeouts = 1;
                cut.arm("sync.commit", "before_submit", 2, crate::FaultAction::Fail);
            }
        }
        let sent = publications(&stopped);
        assert!(restart_or_recover(&stopped, recover, &cut).is_err());
        let mut saved = retained(&stopped);
        if phase == "ordinary" {
            // A normal merge may retain unanswered history without a reference refusal.
            saved.last_response = None;
            std::fs::write(
                submission_path(&stopped),
                retained_submission::encode(&saved).unwrap(),
            )
            .unwrap();
        }
        let unsent = matches!(phase, "after_rebase" | "ordinary" | "probe-failure");
        let [original, replacement] = saved.candidates.as_slice() else {
            panic!("{phase}: expected two candidates");
        };
        assert_eq!(original, &before.candidates[0]);
        assert_eq!(replacement.role, retained_submission::Role::Active);
        assert_eq!(replacement.request, original.request);
        assert_eq!(replacement.evidence.started, u64::from(!unsent));
        assert_eq!(
            publications(&stopped),
            sent + usize::from(phase == "transport")
        );
        assert_eq!(
            saved.last_response,
            if unsent && phase != "ordinary" {
                before.last_response
            } else {
                None
            }
        );
        if phase == "probe-failure" {
            // Fail the landing read after the replacement is durable, before any reservation.
            let oversized = usize::try_from(granary_core::root::ROOT_MAX_BYTES).unwrap() + 1;
            stopped
                .state
                .lock()
                .unwrap()
                .numbered_root_override
                .insert(original.seq, vec![0; oversized]);
            assert!(restart_or_recover(&stopped, true, &crate::FaultControl::default()).is_err());
            let failed = retained(&stopped);
            assert!(matches!(
                failed.phase,
                retained_submission::Phase::Unresolved(probe)
                    if probe.seq == original.seq
                        && probe.reason == retained_submission::ProbeReason::Malformed
            ));
            assert_eq!(failed.candidates, saved.candidates);
            assert_eq!(failed.last_response, saved.last_response);
            assert_eq!(publications(&stopped), sent);
            stopped.state.lock().unwrap().numbered_root_override.clear();
        }
        let sent = publications(&stopped);
        let mut reports = Vec::new();
        let recovered = recover_with_reports(
            &stopped,
            before.frozen.writer_identity,
            (None, None, acknowledge.then_some(before.publication_id)),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            (unsent && !foreign).then_some(&mut reports),
        );
        if unsent {
            recovered.unwrap();
            assert_eq!(publications(&stopped), sent + 1);
            if !foreign {
                assert!(matches!(
                    retained(&stopped).phase,
                    retained_submission::Phase::Complete(done) if done.id == replacement.id
                ));
                assert!(reports.is_empty());
            }
        } else if acknowledge {
            assert!(
                matches!(
                    recovered,
                    Err(crate::RecoveryCommandError::JournalBlocked {
                        reason: "publication"
                    })
                ),
                "{recovered:?}"
            );
            assert!(retained(&stopped).is_complete());
            assert_eq!(publications(&stopped), sent + 1);
        } else {
            assert!(
                matches!(
                    recovered,
                    Err(crate::RecoveryCommandError::Coordination(
                        crate::CoordinationError::Refused("RecoveryUnresolved")
                    ))
                ),
                "{phase}, cut in recover={recover}: {recovered:?}"
            );
            assert_eq!(publications(&stopped), sent);
            let reopened = retained(&stopped);
            assert_eq!(reopened.candidates, saved.candidates);
            assert_eq!(reopened.last_response, saved.last_response);
        }
        assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
        assert_eq!(publications(&stopped), sent + 1);
        if phase == "ordinary" {
            let archive = archived_submission(&stopped, &saved);
            assert_eq!(archive.candidates, saved.candidates);
            assert_eq!(archive.last_response, saved.last_response);
            assert_ne!(retained(&stopped).publication_id, before.publication_id);
        } else {
            assert_eq!(
                stopped.state.lock().unwrap().publications[sent],
                replacement.root
            );
            assert_eq!(retained(&stopped).publication_id, before.publication_id);
        }
    }
}

/// An unanswered exact resend stops plain recovery and keeps the same start candidate.
#[test]
fn reference_repair_interrupted_exact_resend() {
    #[cfg(feature = "publish-restart-tests")]
    interrupted_exact_resend("attempt-save");
    interrupted_exact_resend("transport");
    interrupted_exact_resend("older-answer");
}

/// Cuts one acknowledged resend, then checks both plain routes.
#[track_caller]
fn interrupted_exact_resend(phase: &'static str) {
    let stopped = stopped_after_one_send(false);
    save_answer(&stopped, 400, b"missing-reference");
    let before = retained(&stopped);
    let sent = publications(&stopped);
    #[cfg(feature = "publish-restart-tests")]
    if phase == "attempt-save" {
        crate::publish_restart::fail_once_for_test(phase, "after");
    }
    if phase != "attempt-save" {
        stopped.state.lock().unwrap().publish_timeouts = 1;
    }
    let result = recover_with_reports(
        &stopped,
        before.frozen.writer_identity,
        (None, None, Some(before.publication_id)),
        130,
        crate::FaultControl::default(),
        (&stopped.tree.seed, &trusted(&stopped.tree)),
        None,
    );
    assert!(result.is_err(), "{phase}: {result:?}");
    let saved = retained(&stopped);
    assert_eq!(saved.candidates.len(), 1);
    assert_eq!(saved.candidates[0].evidence.started, 2);
    assert_eq!(saved.candidates[0].evidence.proved_no_write, 1);
    assert_eq!(saved.last_response, None);
    assert_eq!(
        publications(&stopped),
        sent + usize::from(phase != "attempt-save")
    );
    if phase == "older-answer" {
        let mut reserved = saved.clone();
        reserved.last_response = before.last_response.clone();
        std::fs::write(
            submission_path(&stopped),
            retained_submission::encode(&reserved).unwrap(),
        )
        .unwrap();
    }
    let sent = publications(&stopped);
    assert_eq!(
        restart_or_recover(&stopped, true, &crate::FaultControl::default()),
        Err("intent refused: RecoveryUnresolved".into())
    );
    assert_eq!(publications(&stopped), sent);
    assert_eq!(retained(&stopped).candidates, saved.candidates);
    assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
    assert_eq!(publications(&stopped), sent + 1);
    assert_eq!(
        stopped.state.lock().unwrap().publications[sent],
        before.candidates[0].root
    );
    assert_eq!(retained(&stopped).publication_id, before.publication_id);
}

/// Failure to durably invalidate hints leaves the active refusal and prevents uploads.
#[test]
fn reference_repair_invalidation_failure() {
    for recover in [false, true] {
        for phase in ["before", "dir_sync"] {
            let stopped = stopped_after_one_send(false);
            save_answer(&stopped, 400, b"missing-reference");
            let before = retained(&stopped);
            let hint = super::super::upload_progress::upload_record(&stopped);
            std::fs::write(&hint, b"damaged disposable hints").unwrap();
            std::fs::set_permissions(&hint, std::fs::Permissions::from_mode(0o600)).unwrap();
            stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
            let faults = crate::FaultControl::default();
            faults.arm(
                "overlay.upload_progress.remove",
                phase,
                1,
                crate::FaultAction::Fail,
            );
            assert!(restart_or_recover(&stopped, recover, &faults).is_err());
            assert_eq!(faults.fired().len(), 1);
            let after = retained(&stopped);
            assert_eq!(after.candidates, before.candidates);
            assert_eq!(after.last_response, before.last_response);
            assert_eq!(bin_put_attempt_count(&stopped.state), 0);
            restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
            assert_eq!(retained(&stopped).publication_id, before.publication_id);
        }
    }
}

/// Start reports its deadline during hint removal without saving a repair transition.
#[test]
fn reference_repair_removal_does_not_block_deadline_report() {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(6);
    let stopped = stopped_after_one_send(false);
    save_answer(&stopped, 400, b"missing-reference");
    let sent = publications(&stopped);
    finish_hooks_for_test(FinishHooks {
        bound: Some(LIMIT),
        budget: Some(LIMIT),
        dispatch_floor: Some(std::time::Duration::from_millis(100)),
        ..FinishHooks::default()
    });
    // Startup crosses generation barriers before the worker reaches this hold.
    let path = submission_path(&stopped);
    let held_path = path.clone();
    let (result, returned_while_held, before) = restart_cut_while_held(
        &stopped,
        ("overlay.upload_progress.remove", "dir_sync"),
        LIMIT,
        &Events::default(),
        move || std::fs::read(held_path).unwrap(),
    );
    finish_hooks_for_test(FinishHooks::default());
    assert_eq!(
        (returned_while_held, outcome(&result)),
        (true, "WritableAuthorityUnavailable")
    );
    wait_until("the cancelled repair releases the store", || {
        Store::open_existing(&stopped.paths.store).is_ok()
    });
    assert_eq!(publications(&stopped), sent);
    let after = std::fs::read(path).unwrap();
    assert_eq!(
        answer(&retained_submission::decode(&after).unwrap()),
        Some((400, "missing-reference".to_owned()))
    );
    assert!(
        after == before,
        "saved submission changed after the repair timeout"
    );
}

/// Writable start resumes its own repair save cuts for both reference tokens.
#[test]
fn reference_repair_restart_cuts() {
    restart_cuts(false, false);
}

/// `gran recover` resumes writable start's save cuts except at dispatch,
/// where it stops with `RecoveryUnresolved` and writable start finishes.
#[test]
fn reference_repair_restart_cuts_start_to_recover() {
    restart_cuts(false, true);
}

/// Writable start resumes every save cut made by recovery.
#[test]
fn reference_repair_restart_cuts_recover_to_start() {
    restart_cuts(true, false);
}

/// `gran recover` resumes its own save cuts except at dispatch, where it
/// stops with `RecoveryUnresolved` and writable start finishes.
#[test]
fn reference_repair_restart_cuts_recover_to_recover() {
    restart_cuts(true, true);
}

/// Runs the save-cut matrix for one pair of finishing routes.
#[track_caller]
#[expect(
    clippy::too_many_lines,
    reason = "the matrix checks each cut's saved evidence before and after its restart route"
)]
fn restart_cuts(first_recover: bool, second_recover: bool) {
    for token in [b"missing-reference".as_slice(), b"invalid-reference"] {
        for phase in [
            "before_reference_repair",
            "after_reference_repair",
            "before_rebase",
            "after_rebase",
            "before_submit",
            #[cfg(feature = "publish-restart-tests")]
            "dispatch",
            "before_replace",
        ] {
            let stopped = stopped_after_one_send(false);
            save_answer(&stopped, 400, token);
            let before = retained(&stopped);
            stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
            let faults = crate::FaultControl::default();
            let name = if phase.contains("reference") {
                "sync.reference_repair"
            } else {
                "sync.commit"
            };
            #[cfg(feature = "publish-restart-tests")]
            if phase == "dispatch" {
                crate::publish_restart::fail_once_for_test("attempt-save", "after");
            }
            if phase != "dispatch" {
                faults.arm(name, phase, 1, crate::FaultAction::Fail);
            }
            let sent = publications(&stopped);
            let first = restart_or_recover(&stopped, first_recover, &faults);
            assert!(first.is_err(), "{phase}: {first:?}");
            assert_eq!(
                faults.sync_fired().len(),
                usize::from(phase != "dispatch"),
                "{phase}: {first:?}"
            );
            let cut = retained(&stopped);
            assert_eq!(cut.publication_id, before.publication_id);
            if phase == "before_rebase" {
                assert!(crate::recovery::reference_repair_pending(&cut));
            }
            let puts = bin_put_attempt_count(&stopped.state);
            if phase == "dispatch" {
                let retained_submission::Phase::AwaitingAnswer {
                    candidate,
                    attempt: 1,
                } = cut.phase
                else {
                    panic!("replacement dispatch was not reserved: {:?}", cut.phase);
                };
                assert!(candidate > 1);
                assert!(cut.last_response.is_none());
                assert_eq!(retained_evidence(&stopped), Some((2, 0, false)));
                assert_eq!(publications(&stopped), sent);
                if second_recover {
                    let ownership =
                        overlay_area(&stopped.paths, &input(&stopped.tree, &stopped.paths))
                            .join("ownership");
                    let mut before_recover = store_bytes(&stopped.paths.store);
                    let unresolved = recover_stopped(&stopped, crate::FaultControl::default());
                    assert!(
                        matches!(
                            unresolved,
                            Err(crate::RecoveryCommandError::Coordination(
                                crate::CoordinationError::Refused("RecoveryUnresolved")
                            ))
                        ),
                        "{unresolved:?}"
                    );
                    let mut after_recover = store_bytes(&stopped.paths.store);
                    // Settlement takes ownership and loads across a generation barrier
                    // before it probes the unanswered send.
                    before_recover.remove(&ownership);
                    after_recover.remove(&ownership);
                    let submission = submission_path(&stopped);
                    before_recover.remove(&submission);
                    after_recover.remove(&submission);
                    let mut reopened = retained(&stopped);
                    assert!(reopened.generation >= cut.generation);
                    reopened.generation = cut.generation;
                    assert!(reopened == cut, "recovery changed the reserved attempt");
                    assert!(
                        before_recover == after_recover,
                        "recovery changed retained work"
                    );
                    assert_eq!(publications(&stopped), sent);
                }
            }
            restart_or_recover(
                &stopped,
                second_recover && phase != "dispatch",
                &crate::FaultControl::default(),
            )
            .unwrap();
            if phase == "dispatch" {
                assert_eq!(publications(&stopped), sent + 1);
                let after = retained(&stopped);
                let replacement = cut
                    .candidates
                    .iter()
                    .find(|c| c.role == retained_submission::Role::Active)
                    .unwrap();
                assert!(after.candidates.iter().any(|c| (
                    c.number,
                    c.id,
                    c.request,
                    c.evidence.started
                ) == (
                    replacement.number,
                    replacement.id,
                    replacement.request,
                    2
                )));
            }
            assert!(retained(&stopped).is_complete());
            assert_eq!(
                retained(&stopped).publication_id,
                before.publication_id,
                "{phase}, {first_recover} -> {second_recover}"
            );
            if puts != 0 {
                assert_eq!(
                    bin_put_attempt_count(&stopped.state),
                    puts,
                    "{phase}: confirmed upload resent"
                );
            }
            assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
        }
    }
}

/// A pending repair keeps new confirmations across upload and probe interruptions.
#[test]
fn reference_repair_upload_and_probe_cuts() {
    upload_and_probe_cuts(false, false);
}

/// Recovery reuses confirmations left by writable start.
#[test]
fn reference_repair_upload_and_probe_cuts_start_to_recover() {
    upload_and_probe_cuts(false, true);
}

/// Writable start reuses confirmations left by recovery.
#[test]
fn reference_repair_upload_and_probe_cuts_recover_to_start() {
    upload_and_probe_cuts(true, false);
}

/// Recovery reuses confirmations through repeated upload or probe interruptions.
#[test]
fn reference_repair_upload_and_probe_cuts_recover_to_recover() {
    upload_and_probe_cuts(true, true);
}

/// Runs the upload and probe cuts for one pair of finishing routes.
#[track_caller]
fn upload_and_probe_cuts(first_recover: bool, second_recover: bool) {
    for cut in [
        "put",
        "confirmation",
        "uploads",
        "before_reference_probe",
        "after_reference_probe",
    ] {
        let stopped = stopped_after_one_send(false);
        save_answer(&stopped, 400, b"missing-reference");
        let before = retained(&stopped);
        let mut trace = BinPuts {
            refuse_meta: true,
            ..BinPuts::default()
        };
        if cut == "put" {
            trace
                .faults
                .insert(0, crate::overlay_test_support::BinPutFault::Unavailable);
        }
        stopped.state.lock().unwrap().bin_puts = Some(trace);
        let faults = crate::FaultControl::default();
        if cut == "confirmation" {
            faults.arm(
                "overlay.upload_progress",
                "partial",
                2,
                crate::FaultAction::Crash,
            );
        }
        assert!(restart_or_recover(&stopped, first_recover, &faults).is_err());
        assert!(crate::recovery::reference_repair_pending(&retained(
            &stopped
        )));
        if cut == "confirmation" {
            assert_eq!(faults.fired().len(), 1);
        }
        if cut.ends_with("reference_probe") {
            let probe = crate::FaultControl::default();
            probe.arm("sync.reference_repair", cut, 1, crate::FaultAction::Fail);
            assert!(restart_or_recover(&stopped, second_recover, &probe).is_err());
            assert_eq!(probe.sync_fired().len(), 1);
            assert!(crate::recovery::reference_repair_pending(&retained(
                &stopped
            )));
        }
        stopped
            .state
            .lock()
            .unwrap()
            .bin_puts
            .as_mut()
            .unwrap()
            .refuse_meta = false;
        restart_or_recover(&stopped, second_recover, &crate::FaultControl::default()).unwrap();
        assert_eq!(retained(&stopped).publication_id, before.publication_id);
        assert_eq!(
            bin_put_attempt_count(&stopped.state),
            if matches!(cut, "put" | "confirmation") {
                2
            } else {
                1
            }
        );
        assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
    }
}

/// Resend consent cannot discard a repair source before a replacement exists.
#[test]
fn reference_repair_pending_acknowledgement() {
    for unknown in [false, true] {
        for token in ["missing-reference", "invalid-reference"] {
            for acknowledgement in [None, Some([9; 16]), Some([0; 16])] {
                let stopped = stopped_after_one_send(unknown);
                if unknown {
                    stopped
                        .state
                        .lock()
                        .unwrap()
                        .publish_reference_refusals
                        .push_back(token);
                } else {
                    save_answer(&stopped, 400, token.as_bytes());
                }
                let faults = crate::FaultControl::default();
                faults.arm("sync.commit", "before_rebase", 1, crate::FaultAction::Fail);
                assert!(restart_or_recover(&stopped, false, &faults).is_err());
                let before = retained(&stopped);
                assert!(crate::recovery::reference_repair_pending(&before));
                let acknowledgement = acknowledgement.map(|id| {
                    if id == [0; 16] {
                        before.publication_id
                    } else {
                        id
                    }
                });
                let sent = publications(&stopped);
                let result = recover_with_reports(
                    &stopped,
                    before.frozen.writer_identity,
                    (None, None, acknowledgement),
                    130,
                    crate::FaultControl::default(),
                    (&stopped.tree.seed, &trusted(&stopped.tree)),
                    None,
                );
                assert!(result.is_ok(), "{token}, {acknowledgement:?}: {result:?}");
                assert_eq!(retained(&stopped).publication_id, before.publication_id);
                assert!(retained(&stopped).is_complete());
                assert_eq!(publications(&stopped), sent + 1);
                assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
            }
        }
    }
}

/// An unanswered selection prefix follows the plain recovery path with pending repair consent.
#[test]
fn reference_repair_pending_acknowledgement_with_selected_prefix() {
    for replacement in [false, true] {
        let comparisons = [true, false].map(|local_proof| {
            [None, Some([0; 16]), Some([9; 16])].map(|acknowledge| {
                let mut fixture = super::super::saved_evidence::lost_sync_answer();
                create(fixture.ready.backend_for_test(), "a", DIRTY);
                let stopped = stop_after_one_send(fixture, false);
                assert!(owes_selection_proof(&stopped));
                let mut before = save_pending_missing_reference(&stopped);
                if replacement {
                    let cut = crate::FaultControl::default();
                    cut.arm("sync.commit", "after_rebase", 1, crate::FaultAction::Fail);
                    assert!(restart_or_recover(&stopped, true, &cut).is_err());
                    assert_eq!(cut.sync_fired().len(), 1);
                    before = retained(&stopped);
                    assert_eq!(before.candidates.len(), 2);
                    assert_eq!(before.candidates[1].evidence.started, 0);
                    assert!(owes_selection_proof(&stopped));
                }
                let reads = stopped.state.lock().unwrap().root_reads;
                let probes = stopped.state.lock().unwrap().probes;
                let sent = publications(&stopped);
                let faults = crate::FaultControl::default();
                if !local_proof {
                    faults.arm_repeated(
                        "selected.proof",
                        "before",
                        std::num::NonZeroU64::new(100).unwrap(),
                        crate::FaultAction::Fail,
                    );
                }
                let result = recover_with_reports(
                    &stopped,
                    before.frozen.writer_identity,
                    (
                        None,
                        None,
                        acknowledge.map(|id| {
                            if id == [0; 16] {
                                before.publication_id
                            } else {
                                id
                            }
                        }),
                    ),
                    130,
                    faults.clone(),
                    (&stopped.tree.seed, &trusted(&stopped.tree)),
                    None,
                );
                assert_eq!(faults.fired().len(), usize::from(!local_proof));
                if local_proof {
                    assert!(result.is_ok(), "{result:?}");
                    assert_eq!(publications(&stopped) - sent, 1);
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(crate::RecoveryCommandError::JournalBlocked { reason })
                                if reason == if acknowledge == Some([9; 16]) {
                                    "selected-root-not-proved-published"
                                } else {
                                    "selected-root-damaged"
                                }
                        ),
                        "{result:?}"
                    );
                    assert_eq!(publications(&stopped) - sent, 0);
                }
                let after = retained(&stopped);
                let root_reads = stopped.state.lock().unwrap().root_reads - reads;
                let head_probes = stopped.state.lock().unwrap().probes - probes;
                (
                    result.map_err(|error| format!("{error:?}")),
                    after.generation - before.generation,
                    root_reads,
                    head_probes,
                    publications(&stopped) - sent,
                )
            })
        });
        let [
            [proved_plain, proved_acknowledged, proved_other],
            [unproved_plain, unproved_acknowledged, _],
        ] = comparisons;
        assert!(
            proved_other.1 > proved_plain.1,
            "{proved_other:?} / {proved_plain:?}"
        );
        assert_eq!(
            [proved_acknowledged, unproved_acknowledged],
            [proved_plain, unproved_plain],
            "recovery result, retained writes, root reads, head listings and sends with and without local proof",
        );
    }
}

/// Saves a pending repair with an answered missing-reference source and no replacement.
fn save_pending_missing_reference(stopped: &Stopped) -> Submission {
    let mut record = retained(stopped);
    record.phase = retained_submission::Phase::Rebase;
    record.candidates[0].role = retained_submission::Role::History;
    write_saved_answer(
        &submission_path(stopped),
        &mut record,
        400,
        b"missing-reference",
    );
    assert!(crate::recovery::reference_repair_pending(&record));
    record
}

/// Unproved selection keeps active and pending refusals reportable without repair lookups.
#[test]
fn reference_repair_unproved_selection_does_not_lookup() {
    for (recover, ordinary_reads) in [(false, 3), (true, 1)] {
        for pending in [false, true] {
            let stopped = stop_after_one_send(unanswered_tree_registration(true), false);
            let mut before = if pending {
                save_pending_missing_reference(&stopped)
            } else {
                save_answer(&stopped, 400, b"missing-reference");
                retained(&stopped)
            };
            let mount = input(&stopped.tree, &stopped.paths);
            let staging = captured_staging(&stopped.paths, &mount);
            let reads = stopped.state.lock().unwrap().root_reads;
            let sent = publications(&stopped);
            let result = if recover {
                let events = Events::default();
                let subscriber = tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::TRACE)
                    .with_ansi(false)
                    .with_writer(events.clone())
                    .finish();
                let result = tracing::subscriber::with_default(subscriber, || {
                    finish_refusal(&stopped, true)
                });
                let lines = events.lines();
                let observations: Vec<_> = lines
                    .iter()
                    .filter(|line| line.contains("observe retained submission"))
                    .collect();
                assert!(
                    !observations.is_empty(),
                    "resume reads the local submission"
                );
                assert!(
                    observations
                        .iter()
                        .all(|line| !line.contains("recovery/command.rs")),
                    "plain recovery must skip consent observation: {observations:?}",
                );
                result
            } else {
                finish_refusal(&stopped, false)
            };
            assert_reference_refusal(result, "missing-reference", before.publication_id, false);
            assert_eq!(retained(&stopped).candidates, before.candidates);
            assert_eq!(publications(&stopped), sent);
            assert_eq!(
                stopped.state.lock().unwrap().root_reads - reads,
                ordinary_reads,
                "recover={recover}, pending={pending}: only ordinary base reads"
            );
            if pending {
                write_saved_answer(
                    &submission_path(&stopped),
                    &mut before,
                    400,
                    b"invalid-reference",
                );
                let mut reports = Vec::new();
                let result = recover_with_reports(
                    &stopped,
                    before.frozen.writer_identity,
                    (None, None, Some(before.publication_id)),
                    130,
                    crate::FaultControl::default(),
                    (&stopped.tree.seed, &trusted(&stopped.tree)),
                    Some(&mut reports),
                );
                assert!(
                    matches!(
                        result,
                        Err(crate::RecoveryCommandError::Coordination(
                            crate::CoordinationError::RefusalReportsPending { .. }
                        ))
                    ),
                    "{result:?}"
                );
                assert_eq!(reports.len(), 1);
                assert_eq!(reports[0].publication_id, before.publication_id);
                assert_eq!(reports[0].refusal.token(), "invalid-reference");
                assert_eq!(publications(&stopped), sent);
                let archive = archived_submission(&stopped, &before);
                assert_eq!(archive.candidates, before.candidates);
                assert_eq!(archive.last_response, before.last_response);
                let remaining = captured_records(&stopped.paths, &mount).1;
                assert!(matches!(
                    recover_stopped(&stopped, crate::FaultControl::default()),
                    Err(crate::RecoveryCommandError::JournalBlocked {
                        reason: "selected-root-no-journal-prefix"
                    })
                ));
                assert_eq!(publications(&stopped), sent);
                assert_eq!(captured_records(&stopped.paths, &mount).1, remaining);
                assert_eq!(captured_staging(&stopped.paths, &mount), staging);
            }
        }
    }
}
