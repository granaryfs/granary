// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The first start or recovery after a mount stopped with a refused commit
//! still open: which answers end that commit, and what is published after it.

use super::super::shutdown::{ResumeOnDrop, wait_fired};
use super::outage::retained_evidence;
use super::residual::{restart_or_recover, retained, submission_path};
use super::*;
use granary_core::retained_submission::{self, Submission};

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
        disjoint_head(&fixture.tree, &runtime());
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
            1,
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
    let cut = restart_or_recover(&stopped, false, &crate::FaultControl::default());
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

/// Without consent, neither a recovery nor a start replaces a commit refused
/// with `missing-reference`, or publishes anything for it.
#[test]
fn a_missing_reference_is_not_replaced_without_consent() {
    let stopped = stopped_after_one_send(false);
    save_answer(&stopped, 400, b"missing-reference");
    let publication = retained(&stopped).publication_id;
    let base = remote_seq(&stopped.tree, &runtime());
    for recover in [true, false] {
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(
            result
                .as_ref()
                .is_err_and(|error| !recover || error.contains("missing-reference")),
            "recover={recover}: {result:?}"
        );
        assert_eq!(
            (
                retained(&stopped).publication_id,
                open_boundary_count(&stopped),
                publications(&stopped),
                remote_seq(&stopped.tree, &runtime()),
            ),
            (publication, 1, 1, base),
            "recover={recover}: {result:?}"
        );
    }
}

/// A refusal that owes the operator a report stops the start before it
/// registers or publishes anything.
#[test]
fn a_start_sends_nothing_before_a_refusal_is_reported() {
    for (status, token) in [
        (400, b"invalid-reference".as_slice()),
        (413, b"publish-work-limit".as_slice()),
    ] {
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

/// Whether the stopped mount still owes the proof that its selected root was
/// published.
fn owes_selection_proof(stopped: &Stopped) -> bool {
    super::recovery::local_store(stopped).has_selected_ordinary_recovery_evidence()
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
                "WritableRecoveryRequired"
            };
            assert_eq!(
                (
                    result.as_ref().map_err(String::as_str),
                    registered(&stopped, before).len(),
                    publications(&stopped),
                    open_boundary_count(&stopped),
                    owes_selection_proof(&stopped),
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
            owes_selection_proof(&stopped),
        ),
        (true, Some(true), 1, 0, sent, true),
        "{:?}",
        result.as_ref().err()
    );
}
