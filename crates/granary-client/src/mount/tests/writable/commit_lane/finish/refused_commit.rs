// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The first start or recovery after a mount stopped with a refused commit
//! still open: which answers end that commit, and what is published after it.

use super::super::shutdown::{ResumeOnDrop, wait_fired};
use super::outage::retained_evidence;
use super::residual::{restart_or_recover, retained, store_bytes, submission_path};
use super::*;
use granary_core::retained_submission::{self, Submission};

mod reference_repair;
mod restored_overlay;

/// A mount whose drive was cut in the merge that a saved `stale-base` asks
/// for: another writer published `remote.txt` while the commit of `a` was on
/// its way.
fn cut_in_the_merge(profile: crate::SyncProfile) -> (EngineMount, crate::RetainedCommit) {
    let mut fixture = fixture_with(profile);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let lane = cut_merge_of(&fixture);
    (fixture, lane)
}

/// Drives the commit against a head advanced while dispatch was parked, then
/// cuts the rebase after the authority's stale-base answer is saved.
fn cut_merge_of(fixture: &EngineMount) -> crate::RetainedCommit {
    cut_merge_after_head_advances(fixture, || disjoint_head(&fixture.tree, &runtime()))
}

/// Cuts a commit's merge after advancing the head while its dispatch is parked.
fn cut_merge_after_head_advances(
    fixture: &EngineMount,
    advance_head: impl FnOnce(),
) -> crate::RetainedCommit {
    let lane = fixture.construct(70).unwrap();
    let faults = &fixture.faults;
    faults.arm("sync.commit", "before_submit", 1, crate::FaultAction::Block);
    let sent = fixture.publications();
    let (engine, engine_runtime) = (&fixture.engine, &fixture.runtime);
    let cut = std::thread::scope(|scope| {
        let resume = ResumeOnDrop(faults.clone());
        let drive = scope.spawn(|| drive_commit(engine, engine_runtime, &lane, 80));
        wait_fired(faults, "sync.commit", "before_submit");
        assert_eq!(
            fixture.publications(),
            sent,
            "commit is parked before dispatch"
        );
        advance_head();
        // Replace the fired target before waking its parked caller.
        faults.arm("sync.commit", "before_rebase", 1, crate::FaultAction::Fail);
        drop(resume);
        drive.join().unwrap()
    });
    assert!(
        cut.as_ref()
            .is_err_and(|error| error.to_string().contains("SyncInjectedFault")),
        "premise: the merge is cut: {cut:?}"
    );
    lane
}

/// [`cut_in_the_merge`], its process stopped with the refusal saved and the
/// commit's boundary still in the journal.
fn stopped_in_the_merge(profile: crate::SyncProfile) -> Stopped {
    let stopped = stop(cut_in_the_merge(profile).0);
    let record = retained(&stopped);
    assert_eq!(
        (
            stopped.state.lock().unwrap().stale_bases,
            answer(&record),
            crate::sync::terminal_non_landing(&record),
            open_boundary_count(&stopped),
        ),
        (1, Some((409, "stale-base".to_owned())), true, 1),
        "premise: one refused send, saved, with its boundary: {record:?}"
    );
    stopped
}

/// A process stopped before the second send of its commit. The first send was
/// answered `503 enrollment-unavailable`, which proves that nothing was
/// written, or, when `unknown`, not at all.
fn stopped_after_one_send(unknown: bool) -> Stopped {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    stop_after_one_send(fixture, unknown)
}

/// Stops this fixture after one new unanswered or refused publication attempt.
fn stop_after_one_send(fixture: EngineMount, unknown: bool) -> Stopped {
    let sent = fixture.publications();
    let lane = fixture.construct(70).unwrap();
    fixture
        .faults
        .arm("sync.commit", "before_submit", 2, crate::FaultAction::Fail);
    {
        let mut state = fixture.state.lock().unwrap();
        state.publish_refusals = usize::from(!unknown);
        state.publish_timeouts = usize::from(unknown);
    }
    let cut = fixture.drive(&lane, 80);
    let stopped = stop(fixture);
    let record = retained(&stopped);
    assert_eq!(
        (
            publications(&stopped),
            retained_evidence(&stopped),
            answer(&record),
            record
                .candidates
                .iter()
                .all(|candidate| candidate.evidence.never_decided()),
        ),
        (
            sent + 1,
            Some((1, 0, false)),
            (!unknown).then(|| (503, "enrollment-unavailable".to_owned())),
            !unknown,
        ),
        "premise: one send, unknown={unknown}: {cut:?}"
    );
    stopped
}

/// The status and token of the last saved answer.
fn answer(record: &Submission) -> Option<(u16, String)> {
    let answer = record.last_response.as_ref()?;
    Some((
        answer.status,
        String::from_utf8(answer.token.clone()).unwrap(),
    ))
}

/// Substitutes a bodyless admission refusal for a saved no-write answer.
fn save_answer(stopped: &Stopped, status: u16, token: &[u8]) {
    let mut record = retained(stopped);
    assert_eq!(record.phase, retained_submission::Phase::Ready);
    assert!(record.last_response.as_ref().unwrap().answer.is_empty());
    write_saved_answer(&submission_path(stopped), &mut record, status, token);
}

/// How many commit boundaries in the stopped journal have no recorded landing.
fn open_boundary_count(stopped: &Stopped) -> usize {
    let input = input(&stopped.tree, &stopped.paths);
    let mut io = OverlayDisk::new(&stopped.paths.store, input.euid);
    let journal =
        crate::overlay_store::landed_commits(&mut io, &overlay_area(&stopped.paths, &input))
            .unwrap();
    assert!(journal.complete_framing);
    journal.open.len()
}

/// A recorded landing answers the boundary while both records are still present.
#[test]
fn a_recorded_landing_is_not_an_open_boundary() {
    let (_, stopped) = recorded_landing(crate::SyncProfile::DurablePrepared, &[], DIRTY, 0);
    assert_eq!(
        super::release::archive_rows::journal_shape(&stopped),
        ["CommitBoundary", "LandedCommit"],
    );
    assert_eq!(open_boundary_count(&stopped), 0);
}

/// A start that serves both writers' files, one version above `foreign`, the
/// other writer's.
#[track_caller]
fn assert_published_once(stopped: &Stopped, foreign: u64, case: &str) {
    let mut result = restart(stopped, &Events::default());
    let files = result
        .as_mut()
        .ok()
        .map(|ready| (read_back(ready, b"a"), read_back(ready, b"remote.txt")));
    assert_eq!(
        (
            outcome(&result),
            files,
            remote_seq(&stopped.tree, &runtime())
        ),
        (
            "Ok",
            Some((Ok(DIRTY.to_vec()), Ok(FOREIGN_CONTENT.to_vec()))),
            foreign + 1
        ),
        "{case}: {:?}",
        result.as_ref().err()
    );
}

/// The first start, or the first recovery, publishes the work of a mount
/// that stopped between a saved `stale-base` and the end of its merge.
#[test]
fn the_first_start_or_recovery_publishes_after_a_stale_base() {
    for profile in PROFILES {
        for recover in [false, true] {
            let case = format!("profile={profile:?}, recover={recover}");
            let stopped = stopped_in_the_merge(profile);
            let foreign = remote_seq(&stopped.tree, &runtime());
            let first = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            assert_eq!(
                (first, remote_seq(&stopped.tree, &runtime())),
                (Ok(()), foreign + 1),
                "{case}"
            );
            assert_published_once(&stopped, foreign, &case);
        }
    }
}

/// A stale boundary after an unanswered fsync may be stripped without losing its prefix.
#[test]
fn lost_sync_then_stale_base() {
    for recover in [false, true] {
        for ending in ["disjoint", "after-archive", "after-strip", "conflict"] {
            let fixture = super::saved_evidence::lost_sync_answer();
            let selected = fixture.state.lock().unwrap().root.clone();
            cut_merge_after_head_advances(&fixture, || {
                if ending == "conflict" {
                    publish_head(&fixture.tree, &runtime(), FILE_CONTENT, |source| {
                        std::fs::write(source.join("saved"), FOREIGN_CONTENT).unwrap();
                    });
                } else {
                    disjoint_head(&fixture.tree, &runtime());
                }
            });
            let stopped = stop(fixture);
            assert!(crate::sync::terminal_non_landing(&retained(&stopped)));
            let foreign = head(&stopped, &runtime());
            let cut = match ending {
                "after-archive" => Some(("recover.archive", "renamed", 1)),
                "after-strip" => Some(("overlay.replace.switched", "after", 0)),
                _ => None,
            };
            if let Some((name, phase, open)) = cut {
                let faults = crate::FaultControl::default();
                faults.arm(name, phase, 1, crate::FaultAction::Fail);
                assert!(restart_or_recover(&stopped, !recover, &faults).is_err());
                assert_eq!(open_boundary_count(&stopped), open);
            }
            let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            if ending == "conflict" {
                assert!(result.is_err(), "{recover} {result:?}");
                assert_eq!(head(&stopped, &runtime()), foreign);
                assert_eq!(stopped.state.lock().unwrap().root, selected);
            } else {
                assert!(result.is_ok(), "{recover} {ending} {result:?}");
                assert_eq!(head(&stopped, &runtime()).1, foreign.1 + 1);
                let mut ready = restart(&stopped, &Events::default()).unwrap();
                assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
                assert_eq!(
                    read_back(&mut ready, b"remote.txt").unwrap(),
                    FOREIGN_CONTENT
                );
                assert_eq!(head(&stopped, &runtime()).1, foreign.1 + 1);
            }
        }
    }
}

/// Refusal report custody stops both entry points before a new send.
#[test]
fn lost_sync_then_reportable_refusal() {
    for recover in [false, true] {
        let stopped = stop_after_one_send(super::saved_evidence::lost_sync_answer(), false);
        save_answer(&stopped, 413, b"publish-work-limit");
        let before = counted(&stopped);
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(
            result
                .as_ref()
                .is_err_and(|error| error.contains("WritableRefusalReportsPending")),
            "{recover}: {result:?}"
        );
        assert!(owes_selection_proof(&stopped));
        assert_only_ownership_requests(&stopped, before);
    }
}

/// A resumed archive settles its boundary with and without a pending selection proof.
#[test]
fn lost_sync_resumes_archived_reportable_refusal() {
    for lost_sync in [false, true] {
        resumes_archived_reportable_refusal(lost_sync);
    }
}

/// Exercises the archive transaction independently of the selection marker.
fn resumes_archived_reportable_refusal(lost_sync: bool) {
    for (point, phase) in [
        ("recover.archive", "synced"),
        ("refusal.report", "recorded"),
    ] {
        let stopped = if lost_sync {
            stop_after_one_send(super::saved_evidence::lost_sync_answer(), false)
        } else {
            stopped_after_one_send(false)
        };
        save_answer(&stopped, 413, b"publish-work-limit");
        let (before, sent) = counted(&stopped);
        let faults = crate::FaultControl::default();
        faults.arm(point, phase, 1, crate::FaultAction::Fail);
        let first = restart_or_recover(&stopped, true, &faults);
        assert!(first.is_err() && faults.fired().len() == 1, "{first:?}");
        assert_eq!(open_boundary_count(&stopped), 1, "{point}/{phase}");

        let mut reports = Vec::new();
        let retry = recover_with_reports(
            &stopped,
            super::release::carrier(&stopped).writer,
            (None, None, None),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            (!lost_sync).then_some(&mut reports),
        );
        assert_eq!(retry.is_err(), lost_sync, "{lost_sync}: {retry:?}");
        assert_eq!(
            open_boundary_count(&stopped),
            0,
            "{point}/{phase}: {retry:?}"
        );
        assert_eq!(owes_selection_proof(&stopped), lost_sync);
        if lost_sync {
            assert!(matches!(
                retry,
                Err(crate::RecoveryCommandError::Coordination(
                    crate::CoordinationError::RefusalReportsPending { .. }
                ))
            ));
            assert_only_ownership_requests(&stopped, (before, sent));
        } else {
            assert_eq!(publications(&stopped), sent + 1);
            assert!(!registered(&stopped, before).is_empty());
            assert!(
                reports.iter().any(|report| report.refusal
                    == granary_core::overlay_ownership::ReportRefusal::PublishWorkLimit),
                "{reports:?}"
            );
        }
    }
}

/// A start or recovery interrupted between the refused commit and its successor
/// preserves the work, which is published once. Between archive and removal a
/// start refuses, and a recovery finishes the work.
#[test]
fn a_cut_after_a_stale_base_still_publishes_once() {
    for (point, phase, open) in [
        ("recover.archive", "renamed", 1),
        ("overlay.replace.switched", "after", 0),
        ("sync.commit", "before_submit", 1),
    ] {
        for recover in [false, true] {
            let case = format!("{point} {phase}, recover={recover}");
            let stopped = stopped_in_the_merge(crate::SyncProfile::DurablePrepared);
            let foreign = remote_seq(&stopped.tree, &runtime());
            let sent = publications(&stopped);
            let faults = crate::FaultControl::default();
            faults.arm(point, phase, 1, crate::FaultAction::Fail);
            let cut = restart_or_recover(&stopped, recover, &faults);
            assert_eq!(
                (
                    cut.is_err(),
                    faults.fired().len() + faults.sync_fired().len(),
                    open_boundary_count(&stopped),
                    publications(&stopped),
                ),
                (true, 1, open, sent),
                "{case}: {cut:?}"
            );
            if point == "recover.archive" {
                let none = crate::FaultControl::default();
                assert_eq!(
                    restart_or_recover(&stopped, false, &none),
                    Err("SyncCommitUnresolved".to_owned()),
                    "{case}: a start before the recovery"
                );
                let recovery = restart_or_recover(&stopped, true, &none);
                assert_eq!(
                    (recovery, remote_seq(&stopped.tree, &runtime())),
                    (Ok(()), foreign + 1),
                    "{case}: recovery must publish before the next start"
                );
            }
            assert_published_once(&stopped, foreign, &case);
        }
    }
}

/// A start cut after its new commit landed and before the answer was saved
/// leaves one version, which the next start finds.
#[test]
fn a_lost_answer_after_a_stale_base_still_publishes_once() {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(6);
    let stopped = stopped_in_the_merge(crate::SyncProfile::DurablePrepared);
    let foreign = remote_seq(&stopped.tree, &runtime());
    stopped.state.lock().unwrap().reply_delay = Some(LIMIT * 2);
    finish_hooks_for_test(FinishHooks {
        bound: Some(LIMIT),
        budget: Some(LIMIT),
        dispatch_floor: Some(BOUND / 2),
        ..FinishHooks::default()
    });
    let cut = restart_paused(&stopped, &Events::default())
        .map(|_| ())
        .map_err(|error| error.to_string());
    finish_hooks_for_test(FinishHooks::default());
    assert_eq!(
        (
            cut,
            remote_seq(&stopped.tree, &runtime()),
            open_boundary_count(&stopped)
        ),
        (
            Err("WritableAuthorityUnavailable".to_owned()),
            foreign + 1,
            1
        ),
        "premise: landed, with its answer lost"
    );
    assert_published_once(&stopped, foreign, "after the lost answer");
}

/// Records a fence on the commit `lane` and returns its publication.
fn fence(fixture: &mut EngineMount, lane: &crate::RetainedCommit) -> [u8; 16] {
    fixture
        .mediator()
        .with(|store| {
            let record = load_retained_submission(store)?.unwrap();
            store.overlay_transaction(|overlay| {
                overlay.record_commit_fence(lane.boundary_seq(), record.publication_id)
            })?;
            Ok(record.publication_id)
        })
        .unwrap()
}

/// A start keeps a fence although the saved answer proves that nothing
/// landed; an explicit recovery settles it.
#[test]
fn a_start_keeps_the_fence_of_a_commit_refused_as_stale() {
    let (mut fixture, lane) = cut_in_the_merge(crate::SyncProfile::DurablePrepared);
    let publication = fence(&mut fixture, &lane);
    let stopped = stop(fixture);
    let foreign = remote_seq(&stopped.tree, &runtime());
    let sent = publications(&stopped);
    let result = restart(&stopped, &Events::default());
    assert!(
        matches!(
            result.as_ref().err(),
            Some(WritableStartError::Coordination(
                crate::CoordinationError::CommitFenced { publication: fenced }
            )) if *fenced == publication
        ),
        "{:?}",
        result.as_ref().err()
    );
    let evidence = retained_evidence(&stopped);
    assert_eq!(
        (
            evidence.map(|(_, _, fenced)| fenced),
            open_boundary_count(&stopped),
            publications(&stopped)
        ),
        (Some(true), 1, sent),
        "the start changed a fenced commit"
    );
    assert_eq!(
        restart_or_recover(&stopped, true, &crate::FaultControl::default()),
        Ok(())
    );
    assert_published_once(&stopped, foreign, "after the recovery");
}

/// A start sends the same candidate again after `503 enrollment-unavailable` or
/// a send with an unknown result, and the earlier attempt still counts.
#[test]
fn a_start_continues_a_commit_that_is_not_refused_for_good() {
    for unknown in [false, true] {
        let stopped = stopped_after_one_send(unknown);
        let base = remote_seq(&stopped.tree, &runtime());
        let evidence = retained_evidence(&stopped);
        let publication = retained(&stopped).publication_id;
        let faults = crate::FaultControl::default();
        faults.arm("sync.commit", "before_submit", 1, crate::FaultAction::Fail);
        let cut = restart_with_faults(&stopped, &faults);
        assert!(
            matches!(
                cut.as_ref(),
                Err(WritableStartError::Coordination(crate::CoordinationError::Recovery(
                    crate::RecoveryError::Journal(error)
                ))) if error.path == Path::new("journal")
                    && error.kind == crate::PublicationStoreErrorKind::Refused
                    && error.reason == "intent refused: SyncInjectedFault"
            ),
            "unknown={unknown}: {:?}",
            cut.as_ref().err()
        );
        assert!(
            faults.sync_fired().iter().any(|event| {
                (event.name, event.phase, event.occurrence) == ("sync.commit", "before_submit", 1)
            }),
            "unknown={unknown}: the armed fault did not fire"
        );
        assert_eq!(
            (
                retained_evidence(&stopped),
                retained(&stopped).publication_id
            ),
            (evidence, publication),
            "unknown={unknown}: the start gave the commit up"
        );
        let mut result = restart(&stopped, &Events::default());
        let bytes = result.as_mut().ok().map(|ready| read_back(ready, b"a"));
        let sent = stopped.state.lock().unwrap().publications.clone();
        assert_eq!(
            (
                outcome(&result),
                bytes,
                remote_seq(&stopped.tree, &runtime()),
                sent.len(),
                sent.first() == sent.last(),
            ),
            ("Ok", Some(Ok(DIRTY.to_vec())), base + 1, 2, true),
            "unknown={unknown}: {:?}",
            result.as_ref().err()
        );
    }
}

/// Both finishing routes replace a reference refusal within the retained submission.
#[test]
fn reference_refusal_replaces_in_same_submission() {
    let mut failures = Vec::new();
    for token in [b"missing-reference".as_slice(), b"invalid-reference"] {
        for recover in [false, true] {
            let stopped = stopped_after_one_send(false);
            save_answer(&stopped, 400, token);
            let before = retained(&stopped);
            let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            if let Err(error) = result {
                failures.push((String::from_utf8_lossy(token).into_owned(), recover, error));
                continue;
            }
            let after = retained(&stopped);
            assert!(
                after.is_complete(),
                "repair must finish the retained submission"
            );
            assert_eq!(after.publication_id, before.publication_id);
            assert!(after.candidates.len() > before.candidates.len());
            assert!(
                after
                    .candidates
                    .iter()
                    .all(|candidate| { Some(candidate.request) == before.current })
            );
            assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
        }
    }
    assert!(
        failures.is_empty(),
        "automatic replacement refused: {failures:?}"
    );
}

/// Leaves only the saved journal header, simulating loss of every recorded boundary.
#[track_caller]
fn remove_journal_records(stopped: &Stopped) {
    let journal =
        overlay_area(&stopped.paths, &input(&stopped.tree, &stopped.paths)).join("journal");
    let bytes = std::fs::read(&journal).unwrap();
    std::fs::write(
        journal,
        &bytes[..granary_core::overlay_journal::JOURNAL_HEADER_LEN],
    )
    .unwrap();
}

/// A missing boundary still stops both routes before reconstructing refused work.
#[test]
fn a_missing_boundary_blocks_missing_reference_repair() {
    let stopped = stopped_after_one_send(false);
    save_answer(&stopped, 400, b"missing-reference");
    remove_journal_records(&stopped);
    let before = retained(&stopped);
    let base = remote_seq(&stopped.tree, &runtime());
    for recover in [true, false] {
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        let refusal = if recover {
            format!(
                "missing-reference for publication {}",
                granary_core::encoding::hex(&before.publication_id)
            )
        } else {
            "WritableRecoveryRequired".into()
        };
        let after = retained(&stopped);
        assert_eq!(after.candidates, before.candidates, "recover={recover}");
        assert_eq!(
            after.last_response, before.last_response,
            "recover={recover}"
        );
        assert_eq!(after.phase, before.phase, "recover={recover}");
        assert_eq!(after.current, before.current, "recover={recover}");
        assert!(
            !crate::recovery::reference_repair_pending(&after),
            "recover={recover}"
        );
        assert_eq!(result, Err(refusal), "recover={recover}");
        assert_eq!(
            (
                after.publication_id,
                open_boundary_count(&stopped),
                publications(&stopped),
                remote_seq(&stopped.tree, &runtime()),
            ),
            (before.publication_id, 0, 1, base),
            "recover={recover}: {result:?}"
        );
    }
}

/// A refusal that owes the operator a report stops the start before it
/// registers or publishes anything.
#[test]
fn a_start_sends_nothing_before_a_refusal_is_reported() {
    for (status, token) in [(413, b"publish-work-limit".as_slice())] {
        let stopped = stopped_after_one_send(false);
        save_answer(&stopped, status, token);
        let (before, sent) = counted(&stopped);
        for attempt in ["first", "second"] {
            let result = restart(&stopped, &Events::default());
            assert_eq!(
                (
                    outcome(&result),
                    registered(&stopped, before).len(),
                    publications(&stopped)
                ),
                ("WritableRefusalReportsPending", 0, sent),
                "{status}, {attempt} start"
            );
        }
    }
}

/// A mount over a base it published, with a whole-tree registration whose
/// answer was lost. The registered tree keeps the base files after rewriting
/// `f.txt` with the same bytes, or adds `b` when `unpublished`. The fixture
/// writes `a` after that registration.
fn unanswered_tree_registration(unpublished: bool) -> EngineMount {
    let mut first = fixture_with(crate::SyncProfile::DurablePrepared);
    create(first.ready.backend_for_test(), "first", b"first\n");
    let lane = first.construct(60).unwrap();
    assert!(landed(&first.drive(&lane, 65)), "premise: an own base");
    let stopped = stop(first);
    let ready = restart(&stopped, &Events::default()).unwrap();
    let Stopped {
        mut tree,
        paths,
        state,
    } = stopped;
    tree.seq = remote_seq(&tree, &runtime());
    let mut fixture = EngineMount::attached(ready, state, runtime(), tree, paths);
    if unpublished {
        create(fixture.ready.backend_for_test(), "b", b"synced\n");
    } else {
        let object = overwrite(&mut fixture, FILE_CONTENT);
        fixture
            .ready
            .backend_for_test()
            .overlay_close(object)
            .unwrap();
    }
    fixture.state.lock().unwrap().ownership_strict = true;
    let before = fixture.state.lock().unwrap().root.clone();
    fixture.faults.arm(
        "sync.registration",
        "after_response",
        1,
        crate::FaultAction::Fail,
    );
    let registration = fixture.sync_tree();
    assert!(
        registration.is_err() && fixture.state.lock().unwrap().root != before,
        "premise: whole tree registered, with its answer lost: {registration:?}"
    );
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    fixture
}

/// Checks that the stopped mount holds a refused commit's boundary, then
/// returns how many requests and publications were sent.
#[track_caller]
fn refused_with_boundary(stopped: &Stopped) -> (usize, usize) {
    assert_eq!(
        (
            crate::sync::terminal_non_landing(&retained(stopped)),
            open_boundary_count(stopped)
        ),
        (true, 1),
        "premise: a refused commit with its boundary"
    );
    counted(stopped)
}

/// A recovery proves a selected root behind a refused commit and publishes
/// mergeable work once. A preceding start refuses without registering or publishing.
#[test]
fn a_recovery_proves_a_selected_root_behind_a_refused_commit() {
    for start_first in [false, true] {
        let case = format!("start_first={start_first}");
        let fixture = unanswered_tree_registration(false);
        cut_merge_of(&fixture);
        let stopped = stop(fixture);
        let foreign = remote_seq(&stopped.tree, &runtime());
        let (before, sent) = refused_with_boundary(&stopped);
        if start_first {
            let start = restart_or_recover(&stopped, false, &crate::FaultControl::default());
            assert_eq!(
                (
                    start.as_ref().map_err(String::as_str),
                    registered(&stopped, before).len(),
                    publications(&stopped),
                ),
                (Err("WritableRecoveryRequired"), 0, sent),
                "{case}: {start:?}"
            );
        }
        assert_eq!(
            (
                restart_or_recover(&stopped, true, &crate::FaultControl::default()),
                remote_seq(&stopped.tree, &runtime()),
            ),
            (Ok(()), foreign + 1),
            "{case}"
        );
        assert_published_once(&stopped, foreign, &case);
        assert!(!owes_selection_proof(&stopped), "{case}");
    }
}

/// Either first call settles the refused commit and then refuses because the
/// selected root is unpublished. Repeated calls still owe the proof and send
/// no registration or publication.
#[test]
fn an_unpublished_selected_root_behind_a_refused_commit_sends_nothing() {
    for calls in [
        [false, false, true, true, false],
        [true, true, false, false, true],
    ] {
        let fixture = unanswered_tree_registration(true);
        cut_merge_of(&fixture);
        let stopped = stop(fixture);
        let (before, sent) = refused_with_boundary(&stopped);
        let record = retained(&stopped);
        let scope_digest = record.scope.digest().unwrap();
        let input = input(&stopped.tree, &stopped.paths);
        let staging = captured_staging(&stopped.paths, &input);
        let (_, mut mutations) = captured_records(&stopped.paths, &input);
        mutations.retain(|record| {
            matches!(
                record,
                Record::Create { .. } | Record::StageBind { .. } | Record::WriteExtent { .. }
            )
        });
        assert!(
            mutations
                .iter()
                .any(|record| matches!(record, Record::WriteExtent { .. }))
        );
        assert!(!staging.is_empty());
        for (step, recover) in calls.into_iter().enumerate() {
            let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            let case = format!("calls={calls:?}, step={step}, recover={recover}");
            let refusal = if recover {
                "intent refused: RecoveryJournalBlocked"
            } else {
                "WritableRecoveryRequired: selected-root-no-journal-prefix"
            };
            assert_eq!(
                (
                    result.as_ref().map_err(String::as_str),
                    registered(&stopped, before).len(),
                    publications(&stopped),
                    open_boundary_count(&stopped),
                    super::recovery::local_store(&stopped)
                        .has_selected_ordinary_recovery_evidence(),
                ),
                (Err(refusal), 0, sent, 0, true),
                "{case}: {result:?}"
            );
            let archive = Store::open(&stopped.paths.store)
                .unwrap()
                .publications_read_only(input.euid)
                .unwrap()
                .inspect_archive(&scope_digest, &record.volume, record.publication_id)
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            assert!(archive.settled, "{case}: {archive:?}");
            let (_, remaining) = captured_records(&stopped.paths, &input);
            assert!(
                mutations.iter().all(|record| remaining.contains(record)),
                "{case}"
            );
            assert_eq!(captured_staging(&stopped.paths, &input), staging, "{case}");
        }
    }
}

/// A start does not open the way to the proof through a fenced commit.
#[test]
fn a_start_keeps_a_fence_before_a_selected_root() {
    let mut fixture = unanswered_tree_registration(false);
    let lane = cut_merge_of(&fixture);
    fence(&mut fixture, &lane);
    let stopped = stop(fixture);
    let (before, sent) = refused_with_boundary(&stopped);
    let result = restart(&stopped, &Events::default());
    assert_eq!(
        (
            result.is_err(),
            retained_evidence(&stopped).map(|(_, _, fenced)| fenced),
            open_boundary_count(&stopped),
            registered(&stopped, before).len(),
            publications(&stopped),
            super::recovery::local_store(&stopped).has_selected_ordinary_recovery_evidence(),
        ),
        (true, Some(true), 1, 0, sent, true),
        "{:?}",
        result.as_ref().err()
    );
}

/// A durable no-write fence for a later commit is settled before publishing the saved sync.
#[test]
fn lost_sync_then_fenced_refused_commit() {
    for recover_first in [false, true] {
        let mut fixture = super::saved_evidence::lost_sync_answer();
        let lane = cut_merge_of(&fixture);
        fence(&mut fixture, &lane);
        let stopped = stop(fixture);
        let attempts = publications(&stopped);
        let already_published = remote_seq(&stopped.tree, &runtime());
        if !recover_first {
            let before = counted(&stopped);
            let result = restart(&stopped, &Events::default());
            assert!(matches!(
                result,
                Err(WritableStartError::CommitRecoveryRequired { .. })
            ));
            assert!(owes_selection_proof(&stopped));
            assert_only_ownership_requests(&stopped, before);
        }
        let result = restart_or_recover(&stopped, true, &crate::FaultControl::default());
        assert!(result.is_ok(), "{recover_first}: {result:?}");
        if recover_first {
            restart_or_recover(&stopped, false, &crate::FaultControl::default()).unwrap();
        }
        assert_eq!(remote_seq(&stopped.tree, &runtime()), already_published + 1);
        assert_eq!(publications(&stopped), attempts + 1);
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
    }
}

/// A damaged cut keeps later boundary evidence even when Publish cannot have landed.
#[test]
fn damaged_selection_keeps_unsubmitted_refused_and_fenced_boundaries() {
    for boundary in ["unsubmitted", "refused", "fenced", "equal-tree"] {
        for recover in [false, true] {
            let mut fixture = super::saved_evidence::lost_sync_answer();
            if boundary == "equal-tree" {
                publish_head(&fixture.tree, &runtime(), FILE_CONTENT, |source| {
                    std::fs::write(source.join("saved"), DIRTY).unwrap();
                });
                let (_, head) = root_doc(&fixture.tree, &runtime(), fixture.tree.seq + 1);
                let selected =
                    granary_core::root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
                assert_eq!(head.manifest_root, selected.manifest_root);
                assert_ne!(head.writer_uuid, selected.writer_uuid);
            }
            let stopped = match boundary {
                "unsubmitted" | "equal-tree" => {
                    fixture.faults.arm(
                        "sync.commit",
                        "boundary_recorded",
                        1,
                        crate::FaultAction::Fail,
                    );
                    assert!(fixture.construct(60).is_err());
                    assert_eq!(fixture.faults.sync_fired().len(), 1);
                    stop(fixture)
                }
                "fenced" => {
                    let lane = cut_merge_of(&fixture);
                    fence(&mut fixture, &lane);
                    stop(fixture)
                }
                _ => {
                    let stopped = stop_after_one_send(fixture, false);
                    save_answer(&stopped, 413, b"publish-work-limit");
                    stopped
                }
            };
            let start = input(&stopped.tree, &stopped.paths);
            let area = overlay_area(&stopped.paths, &start);
            let path = area.join("journal");
            let bytes = std::fs::read(&path).unwrap();
            let scan = journal::scan_journal(&bytes).unwrap();
            let prefix = super::release::carrier(&stopped)
                .pending
                .iter()
                .find_map(|request| request.journal_prefix)
                .unwrap();
            let end =
                journal::scan_journal_with_prefix(&bytes, Some(prefix.through_seq), |_, _| {})
                    .unwrap()
                    .1;
            assert_eq!(end, Some(prefix.prefix_digest));
            assert!(scan.state.next_seq() > prefix.through_seq + 1);
            // The replacement is fully framed and names the surviving staging files.
            let (header, mut records) = captured_records(&stopped.paths, &start);
            let exec = records
                .iter_mut()
                .find_map(|record| match record {
                    Record::Create {
                        kind: journal::CreateKind::File { exec, .. },
                        ..
                    } => Some(exec),
                    _ => None,
                })
                .unwrap();
            *exec = !*exec;
            let bytes = journal::encode_journal(&header, &records).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            let before = counted(&stopped);
            let publication = matches!(boundary, "refused" | "fenced").then(|| retained(&stopped));
            if recover {
                let result = recover_stopped(&stopped, crate::FaultControl::default());
                assert!(
                    matches!(
                        result,
                        Err(crate::RecoveryCommandError::JournalBlocked {
                            reason: "selected-root-other-history"
                        })
                    ),
                    "{boundary}: {result:?}"
                );
            } else {
                let result = restart(&stopped, &Events::default());
                assert!(
                    matches!(result, Err(WritableStartError::RefusedBecause { ref reason, .. })
                    if reason == "selected-root-other-history"),
                    "{boundary}: {:?}",
                    result.err()
                );
            }
            assert_eq!(open_boundary_count(&stopped), 1);
            assert_eq!(std::fs::read(path).unwrap(), bytes);
            if let Some(record) = publication {
                assert_eq!(retained(&stopped), record);
            }
            assert!(owes_selection_proof(&stopped));
            assert_only_ownership_requests(&stopped, before);
        }
    }
}

/// Reads the writer and removes its overlay area. Returns the writer and removed path.
fn remove_mount_state(stopped: &Stopped) -> ([u8; 16], std::path::PathBuf) {
    let input = input(&stopped.tree, &stopped.paths);
    let writer = captured_records(&stopped.paths, &input).0.writer;
    let area = overlay_area(&stopped.paths, &input);
    std::fs::remove_dir_all(&area).unwrap();
    (writer, area)
}

/// Renames the published `f.txt` to the unused name `e`.
fn rename_published_file(backend: &mut crate::WritableMount<Authority, OverlayDisk>) {
    backend
        .overlay_mutate(granary_fuse::OverlayMutation::Rename {
            from: &handler_path(b"f.txt"),
            to: &handler_path(b"e"),
            no_replace: true,
        })
        .unwrap();
}

/// Lands a file with an open stage, then stops during the merge of a refused rename.
fn stopped_after_refused_rename() -> Stopped {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let _object = fixture
        .ready
        .backend_for_test()
        .overlay_open(&handler_path(b"a"))
        .unwrap()
        .unwrap();
    let start = fixture.start_pin();
    let content = fixture.view_content();
    let lane = fixture.construct(60).unwrap();
    assert!(landed(&fixture.drive(&lane, 61)));
    // This fixture has no view hook, so the test installs the landed view.
    let published = fixture.published(remote_seq(&fixture.tree, &fixture.runtime));
    let view = fixture.rebuild(start, &published, &content).unwrap();
    // The content holds the store, which `stop` waits for.
    drop(content);
    fixture
        .mediator()
        .with(|local| {
            local.bind_mount(Arc::new(view));
            Ok(())
        })
        .unwrap();
    rename_published_file(fixture.ready.backend_for_test());
    cut_merge_after_head_advances(&fixture, || {
        publish_source(&fixture.tree, &fixture.runtime, |source| {
            write_operation_source(source, FILE_CONTENT);
            std::fs::write(source.join("a"), DIRTY).unwrap();
            std::fs::write(source.join("remote.txt"), FOREIGN_CONTENT).unwrap();
        });
    });
    stop(fixture)
}

/// A rebind left by a landing cannot stand in for a refused rename. Keeping
/// the matching boundary lets recovery archive the refusal and replay it.
#[test]
fn a_refused_rename_beside_a_rebind_only_journal_is_named_and_kept() {
    for keep_rename in [false, true] {
        let stopped = stopped_after_refused_rename();
        let input = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &input);
        let (header, records) = captured_records(&stopped.paths, &input);
        assert!(matches!(
            records.first(),
            Some(Record::StageBind {
                cause: journal::BindCause::Rebind,
                ..
            })
        ));
        assert!(
            records
                .iter()
                .any(|record| matches!(record, Record::Move { .. }))
        );
        let keep = if keep_rename { records.len() } else { 1 };
        super::super::carry_forward::plant_journal(
            &stopped.paths,
            &input,
            header,
            &records[..keep],
        );
        let record = retained(&stopped);
        assert_eq!(answer(&record), Some((409, "stale-base".to_owned())));
        assert!(crate::sync::terminal_non_landing(&record));
        let before = store_bytes(&stopped.paths.store);
        let sends = publications(&stopped);
        let head_before = head(&stopped, &runtime());
        let result = recover_stopped_outcome(&stopped, crate::FaultControl::default(), None);
        let archived = Store::open(&stopped.paths.store)
            .unwrap()
            .publications_read_only(input.euid)
            .unwrap()
            .archived(
                &record.scope.digest().unwrap(),
                &record.volume,
                record.publication_id,
            )
            .unwrap();
        assert_eq!(archived, keep_rename, "{result:?}");
        if keep_rename {
            assert_eq!(
                result.unwrap(),
                crate::RecoveryOutcome::JournalFinished {
                    base_seq: head_before.1 + 1,
                }
            );
            assert_eq!(publications(&stopped), sends + 1);
            let mut ready = restart(&stopped, &Events::default()).unwrap();
            assert_eq!(
                [b"e".as_slice(), b"f.txt", b"a", b"remote.txt"]
                    .map(|path| read_back(&mut ready, path)),
                [
                    Ok(FILE_CONTENT.to_vec()),
                    Err(granary_fuse::WriteError::Missing),
                    Ok(DIRTY.to_vec()),
                    Ok(FOREIGN_CONTENT.to_vec()),
                ],
                "the published version holds the rename"
            );
        } else {
            let refusal = result.unwrap_err();
            assert!(
                matches!(
                    &refusal,
                    crate::RecoveryCommandError::UnpublishedCommit { publication_id, .. }
                        if *publication_id == record.publication_id
                ),
                "{refusal}"
            );
            assert!(
                refusal
                    .to_string()
                    .contains(&granary_core::encoding::hex(&record.publication_id))
            );
            assert_eq!(retained(&stopped), record);
            let after = store_bytes(&stopped.paths.store);
            assert!(after == before, "recovery changed store files");
            assert_eq!(publications(&stopped), sends);
            assert_eq!(head(&stopped, &runtime()), head_before);
            let row = stopped.state.lock().unwrap().row.unwrap();
            assert!(matches!(row.state, intent::ReceiptState::Live { .. }));

            for name in captured_staging(&stopped.paths, &input).keys() {
                std::fs::remove_file(area.join("staging").join(name)).unwrap();
            }
            let mut io = OverlayDisk::new(&stopped.paths.store, input.euid);
            assert_eq!(
                crate::overlay_store::journal_condition(&mut io, &area).unwrap(),
                Some((header, false)),
                "a rebind alone prevents adoption even without a staging file",
            );
        }
    }
}

/// Stops a mount after one unanswered send of its commit of `a` and removes
/// its mount state. Returns the saved record and the writer.
fn unanswered_without_mount_state() -> (Stopped, Submission, [u8; 16]) {
    let stopped = stopped_after_one_send(true);
    let record = retained(&stopped);
    assert!(!crate::sync::terminal_non_landing(&record));
    let (writer, _) = remove_mount_state(&stopped);
    (stopped, record, writer)
}

/// An unanswered commit without its mount state is refused during recovery
/// and merged onto the other writer's version from its saved record.
#[test]
fn recovery_publishes_a_commit_first_refused_during_recovery() {
    let (stopped, _, writer) = unanswered_without_mount_state();
    let runtime = runtime();
    disjoint_head(&stopped.tree, &runtime);
    let foreign = remote_seq(&stopped.tree, &runtime);
    stopped.state.lock().unwrap().head_seq = foreign;
    let faults = crate::FaultControl::default();
    let recovered = recover_with_faults(&stopped, writer, Some(writer), 130, faults);
    assert!(
        matches!(
            recovered,
            Ok(crate::RecoveryOutcome::Released { landed_seq: Some(seq) }) if seq == foreign + 1
        ),
        "{recovered:?}"
    );
    assert_published_once(&stopped, foreign, "merged from the saved record");
}

/// An unanswered commit without its mount state conflicts with the version
/// that took its place. Both recovery runs name the same commit.
#[test]
fn recovery_names_a_commit_first_refused_during_recovery() {
    let (stopped, record, writer) = unanswered_without_mount_state();
    // With a foreign root in the exact candidate's slot, a checked stale-base
    // can discharge even the unanswered attempt.
    let runtime = runtime();
    publish_head(&stopped.tree, &runtime, FILE_CONTENT, |source| {
        std::fs::write(source.join("a"), FOREIGN_CONTENT).unwrap();
    });
    let foreign = remote_seq(&stopped.tree, &runtime);
    stopped.state.lock().unwrap().head_seq = foreign;
    for entropy in [130, 140] {
        let refused = recover_with_faults(
            &stopped,
            writer,
            Some(writer),
            entropy,
            crate::FaultControl::default(),
        );
        assert!(
            matches!(
                refused,
                Err(crate::RecoveryCommandError::UnpublishedCommit { publication_id, .. })
                    if publication_id == record.publication_id
            ),
            "{refused:?}"
        );
        let kept = retained(&stopped);
        assert_eq!(kept.publication_id, record.publication_id);
        assert!(crate::sync::terminal_non_landing(&kept));
        {
            let state = stopped.state.lock().unwrap();
            assert_eq!(state.stale_bases, 1);
            assert_eq!(
                state.publications.len(),
                2,
                "one exact retry and no rebase send"
            );
            assert_eq!(state.publications.first(), state.publications.last());
        }
        assert_eq!(remote_seq(&stopped.tree, &runtime), foreign);
    }
}

/// Recovery names and retains a refused commit after its overlay area is lost,
/// without a registration, publication or release request and without recreating
/// the mount state. With a new store it
/// still recovers the registered version.
#[test]
fn a_refused_commit_without_its_mount_state_is_named_and_kept() {
    for profile in PROFILES {
        for rename in [false, true] {
            let mut fixture = fixture_with(profile);
            let backend = fixture.ready.backend_for_test();
            if rename {
                rename_published_file(backend);
            } else {
                create(backend, "a", DIRTY);
            }
            cut_merge_of(&fixture);
            let mut stopped = stop(fixture);
            let record = retained(&stopped);
            assert!(crate::sync::terminal_non_landing(&record), "premise");
            let (writer, area) = remove_mount_state(&stopped);
            let case = format!("{profile:?} rename={rename}");
            let before = counted(&stopped);
            let head_before = head(&stopped, &runtime());
            let recover = |stopped: &Stopped, acknowledge, entropy| {
                let faults = crate::FaultControl::default();
                recover_with_faults(stopped, writer, acknowledge, entropy, faults)
            };
            for (acknowledge, entropy) in [(None, 130), (Some(writer), 140), (Some(writer), 150)] {
                let refused = recover(&stopped, acknowledge, entropy);
                assert!(
                    matches!(
                        refused,
                        Err(crate::RecoveryCommandError::UnpublishedCommit { publication_id, .. })
                            if publication_id == record.publication_id
                    ),
                    "{case}: {refused:?}"
                );
                assert_eq!(
                    counted(&stopped),
                    before,
                    "{case}: no takeover, registration, publication or release request"
                );
                assert_eq!(head(&stopped, &runtime()), head_before, "{case}");
                assert_eq!(retained(&stopped), record, "{case}");
                assert!(!area.try_exists().unwrap(), "{case}: no new mount state");
            }
            let registered = stopped.state.lock().unwrap().row.unwrap().state;
            assert!(matches!(registered, intent::ReceiptState::Live { .. }));
            stopped.paths.store = stopped.paths.store.with_extension("new");
            let recovered = recover(&stopped, Some(writer), 160);
            assert!(
                matches!(recovered, Ok(crate::RecoveryOutcome::Released { .. })),
                "{case}: {recovered:?}"
            );
            let state = stopped.state.lock().unwrap();
            let mut takeovers = state.sends[before.0..]
                .iter()
                .filter_map(|body| intent::decode_ownership(body).ok());
            assert!(
                matches!(
                    takeovers.next(),
                    Some(intent::Ownership {
                        writer: selected_writer,
                        mode: intent::OwnershipMode::Takeover { state, .. },
                        ..
                    }) if selected_writer == writer && state == registered
                ),
                "{case}: recovery must take over the registered root"
            );
            assert!(takeovers.next().is_none(), "{case}");
        }
    }
}

/// The whole mount state is lost beside a commit that was saved but never
/// sent. Recovery publishes its saved candidate.
#[test]
fn an_unsent_commit_without_its_mount_state_is_published() {
    for profile in PROFILES {
        let mut fixture = fixture_with(profile);
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        fixture.construct(70).unwrap();
        let stopped = stop(fixture);
        assert_eq!(publications(&stopped), 0, "premise: nothing was sent");
        assert!(!crate::sync::terminal_non_landing(&retained(&stopped)));
        let before = remote_seq(&stopped.tree, &runtime());
        let (writer, _) = remove_mount_state(&stopped);

        let faults = crate::FaultControl::default();
        let recovered = recover_with_faults(&stopped, writer, Some(writer), 130, faults);
        assert!(
            matches!(
                recovered,
                Ok(crate::RecoveryOutcome::Released { landed_seq: Some(seq) }) if seq == before + 1
            ),
            "{profile:?}: {recovered:?}"
        );
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(
            read_back(&mut ready, b"a"),
            Ok(DIRTY.to_vec()),
            "{profile:?}"
        );
    }
}
