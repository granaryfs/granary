// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::residual::{restart_or_recover, restore_overlay_files, retained, store_bytes};
use super::*;
use crate::OverlayIo as _;

mod replay;
mod spill;
mod unchanged;

/// A start with only the mount key retains a reply that explicit recovery can classify.
#[test]
fn writable_restart_keeps_the_reply_until_the_cosigner_key_is_restored() {
    use granary_core::{
        authlog::Epoch,
        authority_answer::{self, Position, PublishAnswer},
    };
    use granary_store::testkit::{cosigner, sign_root};
    use retained_submission::{LastResponse, Phase, Probe, ProbeReason};

    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    fixture.state.lock().unwrap().publish_timeouts = 1;
    fixture
        .faults
        .arm("sync.commit", "before_submit", 2, crate::FaultAction::Fail);
    let lane = fixture.construct(70).unwrap();
    assert!(
        fixture
            .drive(&lane, 80)
            .is_err_and(|error| error.to_string().contains("SyncInjectedFault"))
    );
    let stopped = stop(fixture);
    let mut saved = retained(&stopped);
    let candidate = &mut saved.candidates[0];
    assert_eq!(candidate.evidence.started, 1);
    let other = cosigner();
    let stored = sign_root(
        granary_core::root::decode_root(&candidate.root).unwrap(),
        &other,
    );
    candidate.evidence.answer(1, false, true).unwrap();
    let (seq, id) = (candidate.seq, GrainId::of(&stored));
    let answer = PublishAnswer::Lost {
        position: Position {
            epoch: Epoch::from_bytes(candidate.request.epoch),
            entry_seq: 77,
        },
        candidate_id: candidate.id,
        occupant: id,
        head: None,
    };
    let (status, token) = crate::authority_transport::answer_tuple(answer);
    saved.last_response = Some(LastResponse {
        candidate: candidate.number,
        attempt: candidate.evidence.started,
        status,
        token: token.unwrap_or_default().as_bytes().to_vec(),
        answer: authority_answer::encode(answer).unwrap(),
    });
    saved.phase = Phase::Unresolved(Probe {
        cycle: saved.generation,
        seq,
        reason: ProbeReason::ContentUnavailable,
    });
    std::fs::write(
        residual::submission_path(&stopped),
        retained_submission::encode(&saved).unwrap(),
    )
    .unwrap();
    runtime()
        .block_on(remote_handle(&stopped.tree.mem).put_root(saved.volume.as_str(), seq, stored))
        .unwrap();
    stopped.state.lock().unwrap().head_seq = seq;

    let sends = publications(&stopped);
    let refusal = restart_paused(&stopped, &Events::default()).err().unwrap();
    assert_eq!(refusal.name(), "UnknownSigner");
    let writer = stopped.state.lock().unwrap().row.unwrap().writer;
    let refusal = recover_with_faults(&stopped, writer, None, 80, crate::FaultControl::default())
        .unwrap_err();
    assert!(
        refusal
            .to_string()
            .contains(&granary_core::encoding::hex(&other.key_id())),
        "{refusal}"
    );
    let deferred = retained(&stopped);
    assert_eq!(deferred.last_response, saved.last_response);
    assert_eq!(deferred.candidates, saved.candidates);
    assert!(crate::recovery::deferred_answer_pending(&deferred));
    assert_eq!(publications(&stopped), sends);

    let keys = granary_store::crypto::TrustedKeys::new([
        *stopped.tree.key.public_key(),
        *other.public_key(),
    ])
    .unwrap();
    recover_with_keys(
        &stopped,
        writer,
        None,
        81,
        crate::FaultControl::default(),
        &stopped.tree.seed,
        &keys,
    )
    .unwrap();
    assert!(retained(&stopped).is_complete());
    assert_eq!(root_at(&stopped, &runtime(), seq), Some(id));
    assert_eq!(publications(&stopped), sends);
}

/// Syncs one file through the same prepared registration path as fsync.
fn sync_file(fixture: &EngineMount, object: u64) -> Result<(), crate::CoordinationError> {
    fixture.runtime.block_on(async {
        fixture
            .engine
            .sync(
                crate::SyncTarget::File(object),
                crate::SyncOptions::default(),
            )
            .wait()
            .await
    })
}

#[test]
fn both_commands_reject_a_restored_overlay_before_any_send() {
    for recover in [false, true] {
        for ending in ["second-sync", "landed", "installed", "installed-journal"] {
            let mut fixture = lost_sync_answer();
            let (old_row, old_root) = {
                let authority = fixture.state.lock().unwrap();
                (authority.row, authority.root.clone())
            };
            let mount = input(&fixture.tree, &fixture.paths);
            let area = overlay_area(&fixture.paths, &mount);
            let mut saved = store_bytes(&area);
            let object = overwrite(&mut fixture, b"later");
            if ending == "second-sync" {
                sync_file(&fixture, object).unwrap();
            }
            fixture
                .ready
                .backend_for_test()
                .overlay_close(object)
                .unwrap();
            if ending != "second-sync" {
                let lane = fixture.construct(60).unwrap();
                if ending == "landed" {
                    fixture.faults.arm(
                        "sync.commit",
                        "landed_readback",
                        1,
                        crate::FaultAction::Fail,
                    );
                }
                let result = fixture.drive(&lane, 65);
                if ending.starts_with("installed") {
                    assert!(landed(&result), "{result:?}");
                } else {
                    assert!(result.is_err(), "{result:?}");
                }
            }
            let mut stopped = stop(fixture);
            if ending == "landed" {
                // Another writer publishes a tree from which it removed "saved".
                stopped.tree.seq = remote_seq(&stopped.tree, &runtime());
                publish_head(&stopped.tree, &runtime(), b"later", |_| ());
            }
            if matches!(ending, "second-sync" | "installed") {
                // The old row cannot authorize an older overlay against the outside progress.
                let mut authority = stopped.state.lock().unwrap();
                authority.row = old_row;
                authority.root = old_root;
            }
            if ending != "second-sync" {
                assert!(retained(&stopped).is_complete());
            }
            if ending == "installed-journal" {
                // Isolate the base watermark from the newer refresh Register.
                for name in ["ownership", "writer"] {
                    let path = area.join(name);
                    let bytes = std::fs::read(&path).unwrap();
                    saved.insert(path, bytes);
                }
            }
            std::fs::remove_dir_all(&area).unwrap();
            let euid = input(&stopped.tree, &stopped.paths).euid;
            restore_overlay_files(&stopped.paths.store, &area, euid, saved);
            let temporary = stopped.paths.store.join("txn").join("interrupted-stage");
            std::fs::write(&temporary, b"retained until admission").unwrap();
            let before = store_bytes(&area);
            let published = head(&stopped, &runtime());
            let sent = counted(&stopped);
            let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            let message = result.unwrap_err();
            assert!(
                message.contains("are older than this store's last recorded work, so keep them and locate the matching newer store files before trying recovery"),
                "{recover} {ending}: {message}"
            );
            assert_eq!(counted(&stopped), sent, "{recover} {ending}");
            assert_eq!(head(&stopped, &runtime()), published, "{recover} {ending}");
            assert_eq!(store_bytes(&area), before, "{recover} {ending}");
            assert_eq!(
                std::fs::read(&temporary).unwrap(),
                b"retained until admission"
            );
        }
    }
}

#[test]
fn both_commands_accept_a_commit_cut_during_landing_and_installation() {
    for recover in [false, true] {
        for (name, phase, occurrence) in [
            ("overlay.journal.append", "before", 2),
            ("sync.commit", "landed_readback", 1),
            ("overlay.replace.rename", "after", 1),
        ] {
            let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
            create(fixture.ready.backend_for_test(), "a", DIRTY);
            let lane = fixture.construct(60).unwrap();
            fixture
                .faults
                .arm(name, phase, occurrence, crate::FaultAction::Fail);
            let result = fixture.drive(&lane, 65);
            assert!(result.is_err(), "{name} {phase}: {result:?}");
            let stopped = stop(fixture);
            assert!(retained(&stopped).is_complete(), "{name} {phase}");
            let before = publications(&stopped);
            let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            assert!(result.is_ok(), "{recover} {name} {phase}: {result:?}");
            assert_eq!(publications(&stopped), before);
        }
    }
}

#[test]
fn saved_progress_admits_each_register_arm_cut() {
    for phase in [
        "build",
        "sync",
        "after_sync",
        "rename",
        "after_rename",
        "dir_sync",
        "after_dir_sync",
    ] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let object = overwrite(&mut fixture, b"flushed");
        fixture
            .faults
            .arm("overlay.progress", phase, 1, crate::FaultAction::Fail);
        assert!(sync_file(&fixture, object).is_err(), "{phase}");
        assert!(
            fixture
                .faults
                .fired()
                .iter()
                .any(|event| event.name == "overlay.progress" && event.phase == phase)
        );
        let stopped = stop(fixture);
        let mount = input(&stopped.tree, &stopped.paths);
        let mut store = Store::open(&stopped.paths.store).unwrap();
        let mut io = OverlayDisk::new(store.publication_root(), mount.euid);
        crate::writable_store::check_saved_progress(
            &mut store,
            &mut io,
            mount.scope.as_ref().unwrap(),
            &mount.volume,
            mount.euid,
        )
        .unwrap_or_else(|error| panic!("{phase}: {error}"));
    }
}

/// An admitted recovery repairs the write lock and sweeps abandoned CAS staging.
#[test]
fn admitted_recovery_repairs_and_sweeps_the_store() {
    let stopped = stop(fixture_with(crate::SyncProfile::DurablePrepared));
    let lock = stopped.paths.store.join("lock");
    let staged = stopped.paths.store.join("txn/staged");
    std::fs::write(&lock, b"old lock contents").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&staged, b"orphan staging").unwrap();
    recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
    assert_eq!(
        std::fs::metadata(&lock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(std::fs::read(&lock).unwrap().is_empty());
    assert!(!staged.exists());
}

/// Leaves an accepted file sync in the authority with its answer missing locally.
pub(super) fn lost_sync_answer() -> EngineMount {
    unanswered_sync("after_response")
}

/// Stops a file sync on either side of dispatch and checks the authority's selection.
fn unanswered_sync(phase: &'static str) -> EngineMount {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    cut_saved_file_sync(&mut fixture, phase);
    fixture
}

/// Leaves the file named `saved` in a Register interrupted around dispatch.
fn cut_saved_file_sync(fixture: &mut EngineMount, phase: &'static str) {
    create(fixture.ready.backend_for_test(), "saved", DIRTY);
    let object = fixture
        .ready
        .backend_for_test()
        .overlay_open(&handler_path(b"saved"))
        .unwrap()
        .unwrap();
    let before = {
        let mut state = fixture.state.lock().unwrap();
        state.ownership_strict = true;
        state.root.clone()
    };
    cut_file_sync(fixture, object, phase);
    assert_eq!(
        fixture.state.lock().unwrap().root == before,
        phase == "before_dispatch",
        "{phase}"
    );
    fixture
        .ready
        .backend_for_test()
        .overlay_close(object)
        .unwrap();
}

/// Leaves a completed checkpoint available to a later interrupted file sync.
fn checkpoint_before_lost_sync() -> EngineMount {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let backend = fixture.ready.backend_for_test();
    create(backend, "checkpoint", b"checkpoint");
    let object = backend
        .overlay_open(&handler_path(b"checkpoint"))
        .unwrap()
        .unwrap();
    sync_file(&fixture, object).unwrap();
    fixture
        .ready
        .backend_for_test()
        .overlay_close(object)
        .unwrap();
    fixture
}

/// Cuts the file-sync request at the named dispatch or answer fault point.
fn cut_file_sync(fixture: &mut EngineMount, object: u64, phase: &'static str) {
    fixture
        .faults
        .arm("sync.registration", phase, 1, crate::FaultAction::Fail);
    assert!(sync_file(fixture, object).is_err(), "{phase}");
    fixture
        .mediator()
        .with(|store| {
            let carrier = store.snapshot();
            let (_, armed) = carrier.prepared_register.expect("the Register was armed");
            assert!(carrier.pending.iter().any(|request| {
                !request.answered
                    && request.journal_prefix.is_some()
                    && request.generation().ok() == Some(armed)
                    && request.attempts > 0
            }));
            Ok(())
        })
        .unwrap();
    assert!(
        fixture
            .faults
            .sync_fired()
            .iter()
            .any(|event| event.phase == phase)
    );
}

/// Checks the finish refusal and watches for Register, Publish and Release.
#[track_caller]
fn assert_local_proof_reason(stopped: &Stopped, expected: &str) {
    let writer = stopped.state.lock().unwrap().row.unwrap().writer;
    let (sent, published) = counted(stopped);
    let events = Events::default();
    let refusal = tracing::subscriber::with_default(events.subscriber(), || {
        recover_stopped_with_ack(stopped, crate::FaultControl::default(), Some(writer))
    })
    .unwrap_err();
    assert_eq!(
        refusal.to_string(),
        "intent refused: RecoveryJournalBlocked"
    );
    assert!(
        matches!(
            refusal,
            crate::RecoveryCommandError::JournalBlocked { reason } if reason == expected
        ),
        "{refusal:?}"
    );
    let lines = events.lines_of("recover.journal_blocked");
    assert!(
        lines.iter().any(|line| line.contains(expected)),
        "{expected}: {lines:?}"
    );
    if expected == "selected-root-no-journal-prefix" {
        assert!(super::recovery::local_store(stopped).has_selected_ordinary_recovery_evidence());
        assert!(!owes_selection_proof(stopped));
    } else {
        assert!(owes_selection_proof(stopped));
    }
    assert_only_ownership_requests(stopped, (sent, published));
}

#[test]
fn local_proof_survives_lost_answer_and_later_journal_changes() {
    for (edit, recover) in [
        ("overwrite", true),
        ("unchanged", true),
        ("delete", true),
        ("strip-boundary", true),
        ("unapplied", true),
        ("unapplied", false),
    ] {
        let mut fixture = lost_sync_answer();
        match edit {
            "overwrite" => {
                fixture
                    .ready
                    .backend_for_test()
                    .overlay_mutate(granary_fuse::OverlayMutation::Write {
                        path: &handler_path(b"saved"),
                        offset: 0,
                        bytes: b"the overwritten content of the saved file",
                        append: false,
                    })
                    .unwrap();
            }
            "delete" => {
                fixture
                    .ready
                    .backend_for_test()
                    .overlay_mutate(granary_fuse::OverlayMutation::Remove {
                        path: &handler_path(b"saved"),
                        directory: false,
                    })
                    .unwrap();
                create(fixture.ready.backend_for_test(), "remaining", DIRTY);
            }
            "unapplied" => {
                fixture
                    .faults
                    .arm("overlay.stage.write", "before", 1, crate::FaultAction::Fail);
                assert!(
                    fixture
                        .ready
                        .backend_for_test()
                        .overlay_mutate(granary_fuse::OverlayMutation::Write {
                            path: &handler_path(b"saved"),
                            offset: 0,
                            bytes: b"unapplied overwrite",
                            append: false,
                        })
                        .is_err()
                );
                assert_eq!(fixture.faults.fired().len(), 1);
            }
            "strip-boundary" => {
                fixture.faults.arm(
                    "sync.commit",
                    "boundary_recorded",
                    1,
                    crate::FaultAction::Fail,
                );
                assert!(fixture.construct(60).is_err());
            }
            _ => (),
        }
        let stopped = stop(fixture);
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(result.is_ok(), "{edit} {recover}: {result:?}");
        assert!(!owes_selection_proof(&stopped));
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        match edit {
            "overwrite" => assert_eq!(
                read_back(&mut ready, b"saved").unwrap(),
                b"the overwritten content of the saved file"
            ),
            "delete" => {
                assert!(read_back(&mut ready, b"saved").is_err());
                assert_eq!(read_back(&mut ready, b"remaining").unwrap(), DIRTY);
            }
            _ => assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY),
        }
        assert_eq!(publications(&stopped), 1, "{edit}");
    }
}

#[test]
fn lost_sync_finishes_from_either_command() {
    for recover in [false, true] {
        let stopped = stop(lost_sync_answer());
        let before = sends(&stopped);
        let events = Events::default();
        let result = if recover {
            recover_stopped(&stopped, crate::FaultControl::default()).map_err(|e| e.to_string())
        } else {
            restart(&stopped, &events)
                .map(|_| ())
                .map_err(|e| format!("{e:?}"))
        };
        assert!(
            result.is_ok(),
            "{recover} {result:?} {:?} {:?} {:?}",
            registered(&stopped, before),
            super::recovery::classify(&stopped),
            events.lines_of("mount.unmount")
        );
        assert_eq!(publications(&stopped), 1);
        restart_or_recover(&stopped, !recover, &crate::FaultControl::default()).unwrap();
        assert_eq!(publications(&stopped), 1);
        assert!(!owes_selection_proof(&stopped));
        let mut ready = restart_with_faults(&stopped, &crate::FaultControl::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
    }
}

/// The same journal finishes if Register never reached the authority.
#[test]
fn unsent_sync_finishes_from_either_command() {
    for recover in [false, true] {
        let stopped = stop(unanswered_sync("before_dispatch"));
        restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
        restart_or_recover(&stopped, !recover, &crate::FaultControl::default()).unwrap();
        assert_eq!(publications(&stopped), 1);
    }
}

/// A clean journal from the same base cannot authorize the newer selection.
#[test]
fn lost_sync_refuses_a_clean_copy_on_the_same_base() {
    for (recover_first, matches_cut) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let mount = input(&fixture.tree, &fixture.paths);
        let area = overlay_area(&fixture.paths, &mount);
        let journal = area.join("journal");
        let older = std::fs::read(&journal).unwrap();
        cut_saved_file_sync(&mut fixture, "after_response");
        let stopped = stop(fixture);
        std::fs::write(&journal, &older).unwrap();
        for file in std::fs::read_dir(area.join("staging")).unwrap() {
            std::fs::remove_file(file.unwrap().path()).unwrap();
        }
        let expected = if matches_cut {
            // Isolate publication proof by making the marker match this clean journal.
            let mut carrier = super::release::carrier(&stopped);
            let prefix = carrier
                .pending
                .iter_mut()
                .find_map(|request| request.journal_prefix.as_mut())
                .unwrap();
            prefix.through_seq = 0;
            prefix.prefix_digest = journal::scan_journal_with_prefix(&older, Some(0), |_, _| {})
                .unwrap()
                .1
                .unwrap();
            std::fs::write(
                area.join("ownership"),
                granary_core::overlay_ownership::encode(&carrier).unwrap(),
            )
            .unwrap();
            "selected-root-not-proved-published"
        } else {
            "selected-root-other-history"
        };
        let (before, published) = counted(&stopped);
        for recover in [recover_first, !recover_first] {
            let events = Events::default();
            let result = if recover {
                tracing::subscriber::with_default(events.subscriber(), || {
                    recover_stopped(&stopped, crate::FaultControl::default())
                        .map_err(|error| error.to_string())
                })
            } else {
                restart(&stopped, &events)
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            };
            let message = result.unwrap_err();
            assert!(
                events
                    .lines_of("recover.journal_blocked")
                    .iter()
                    .any(|line| line.contains(expected)),
                "recover={recover}: {message}"
            );
            if !recover {
                assert!(message.contains(expected), "{message}");
            }
            assert!(owes_selection_proof(&stopped));
            assert_eq!(std::fs::read(&journal).unwrap(), older);
            assert_only_ownership_requests(&stopped, (before, published));
        }
    }
}

/// A retained Release cannot leave when a published store's clean journal was restored.
#[test]
fn a_retained_release_keeps_an_older_clean_journal() {
    for recover in [false, true] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let mount = input(&fixture.tree, &fixture.paths);
        let area = overlay_area(&fixture.paths, &mount);
        let journal = area.join("journal");
        let older = std::fs::read(&journal).unwrap();
        create(fixture.ready.backend_for_test(), "saved", DIRTY);
        let stopped = stop(fixture);
        let faults = crate::FaultControl::default();
        faults.arm("recover.release", "prepared", 1, crate::FaultAction::Fail);
        let result = recover_stopped(&stopped, faults.clone());
        assert!(result.is_err() && faults.fired().len() == 1, "{result:?}");
        assert!(
            super::release::carrier(&stopped)
                .pending
                .iter()
                .any(|request| {
                    request.operation == granary_core::overlay_ownership::Operation::Release
                        && !request.terminal
                        && request.attempts == 0
                })
        );
        std::fs::write(journal, older).unwrap();
        let saved = store_bytes(&area);
        let before = counted(&stopped);
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(
            result
                .as_ref()
                .is_err_and(|message| message.contains("are older")),
            "{result:?}"
        );
        assert_eq!(store_bytes(&area), saved);
        assert_only_ownership_requests(&stopped, before);
    }
}

/// A retained Release stops at the exact saved-history refusal, reported once.
#[test]
fn retained_release_reports_the_blocked_history_once() {
    let stopped = stop(lost_sync_answer());
    let mut marker = super::release::carrier(&stopped)
        .pending
        .into_iter()
        .find(|request| request.journal_prefix.is_some())
        .unwrap();
    let faults = crate::FaultControl::default();
    faults.arm("recover.release", "prepared", 1, crate::FaultAction::Fail);
    assert!(recover_stopped(&stopped, faults.clone()).is_err());
    assert_eq!(faults.fired().len(), 1);

    // Retain the old unanswered marker alongside the Release. The installed
    // clean journal no longer contains that marker's prefix.
    marker.terminal = true;
    marker.context.clear();
    let mut carrier = super::release::carrier(&stopped);
    carrier.pending.push(marker);
    carrier
        .pending
        .sort_by_key(|request| (request.operation, request.generation().unwrap()));
    let mount = input(&stopped.tree, &stopped.paths);
    let area = overlay_area(&stopped.paths, &mount);
    std::fs::write(
        area.join("ownership"),
        granary_core::overlay_ownership::encode(&carrier).unwrap(),
    )
    .unwrap();

    let before = counted(&stopped);
    let events = Events::default();
    let result = tracing::subscriber::with_default(events.subscriber(), || {
        recover_stopped(&stopped, crate::FaultControl::default())
    });
    let blocked = events.lines_of("recover.journal_blocked");
    assert!(
        matches!(
            result,
            Err(crate::RecoveryCommandError::JournalBlocked {
                reason: "selected-root-other-history"
            })
        ) && matches!(blocked.as_slice(), [line] if line.contains("selected-root-other-history")),
        "{result:?}: {blocked:?}"
    );
    assert_eq!(counted(&stopped), before);
}

/// Stops with a published copy of the first file sync and, optionally, later edits.
fn published_lost_sync(own: bool, suffix: Option<&str>) -> Stopped {
    let mut fixture = lost_sync_answer();
    let selected = root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
    if own {
        sign_and_put(&fixture.tree, &runtime(), selected);
    } else {
        publish_head(&fixture.tree, &runtime(), FILE_CONTENT, |source| {
            std::fs::write(source.join("saved"), DIRTY).unwrap();
        });
        let (_, foreign) = root_doc(&fixture.tree, &runtime(), selected.seq);
        assert_eq!(foreign.manifest_root, selected.manifest_root);
        assert_ne!(foreign.writer_uuid, selected.writer_uuid);
    }
    if let Some(later) = suffix {
        let backend = fixture.ready.backend_for_test();
        create(backend, "later", b"suffix");
        if later != "unsynced" {
            let object = backend
                .overlay_open(&handler_path(b"later"))
                .unwrap()
                .unwrap();
            if later == "synced" {
                sync_file(&fixture, object).unwrap();
            } else {
                cut_file_sync(&mut fixture, object, "after_response");
            }
            fixture
                .ready
                .backend_for_test()
                .overlay_close(object)
                .unwrap();
        }
    }
    let stopped = stop(fixture);
    assert_eq!(owes_selection_proof(&stopped), suffix != Some("synced"));
    stopped
}

#[test]
fn foreign_witness_crash_cuts_without_later_edits_from_mount_before_rename() {
    witness_crash_cuts(false, false, None, 0..4);
}

#[test]
fn foreign_witness_crash_cuts_without_later_edits_from_mount_after_rename() {
    witness_crash_cuts(false, false, None, 4..9);
}

#[test]
fn foreign_witness_crash_cuts_without_later_edits_from_recovery_before_rename() {
    witness_crash_cuts(false, true, None, 0..4);
}

#[test]
fn foreign_witness_crash_cuts_without_later_edits_from_recovery_after_rename() {
    witness_crash_cuts(false, true, None, 4..9);
}

#[test]
fn foreign_witness_crash_cuts_with_unsynced_edits_from_mount_before_rename() {
    witness_crash_cuts(false, false, Some("unsynced"), 0..4);
}

#[test]
fn foreign_witness_crash_cuts_with_unsynced_edits_from_mount_after_rename() {
    witness_crash_cuts(false, false, Some("unsynced"), 4..9);
}

#[test]
fn foreign_witness_crash_cuts_with_unsynced_edits_from_recovery_before_rename() {
    witness_crash_cuts(false, true, Some("unsynced"), 0..4);
}

#[test]
fn foreign_witness_crash_cuts_with_unsynced_edits_from_recovery_after_rename() {
    witness_crash_cuts(false, true, Some("unsynced"), 4..9);
}

#[test]
fn foreign_witness_crash_cuts_with_synced_edits_from_mount_before_rename() {
    witness_crash_cuts(false, false, Some("synced"), 0..4);
}

#[test]
fn foreign_witness_crash_cuts_with_synced_edits_from_mount_after_rename() {
    witness_crash_cuts(false, false, Some("synced"), 4..9);
}

#[test]
fn foreign_witness_crash_cuts_with_synced_edits_from_recovery_before_rename() {
    witness_crash_cuts(false, true, Some("synced"), 0..4);
}

#[test]
fn foreign_witness_crash_cuts_with_synced_edits_from_recovery_after_rename() {
    witness_crash_cuts(false, true, Some("synced"), 4..9);
}

#[test]
fn foreign_witness_crash_cuts_with_later_lost_answer_from_mount_before_rename() {
    witness_crash_cuts(false, false, Some("lost answer"), 0..4);
}

#[test]
fn foreign_witness_crash_cuts_with_later_lost_answer_from_mount_after_rename() {
    witness_crash_cuts(false, false, Some("lost answer"), 4..9);
}

#[test]
fn foreign_witness_crash_cuts_with_later_lost_answer_from_recovery_before_rename() {
    witness_crash_cuts(false, true, Some("lost answer"), 0..4);
}

#[test]
fn foreign_witness_crash_cuts_with_later_lost_answer_from_recovery_after_rename() {
    witness_crash_cuts(false, true, Some("lost answer"), 4..9);
}

#[test]
fn own_witness_crash_cuts_without_later_edits_from_mount_before_rename() {
    witness_crash_cuts(true, false, None, 0..4);
}

#[test]
fn own_witness_crash_cuts_without_later_edits_from_mount_after_rename() {
    witness_crash_cuts(true, false, None, 4..9);
}

#[test]
fn own_witness_crash_cuts_without_later_edits_from_recovery_before_rename() {
    witness_crash_cuts(true, true, None, 0..4);
}

#[test]
fn own_witness_crash_cuts_without_later_edits_from_recovery_after_rename() {
    witness_crash_cuts(true, true, None, 4..9);
}

#[test]
fn own_witness_crash_cuts_with_unsynced_edits_from_mount_before_rename() {
    witness_crash_cuts(true, false, Some("unsynced"), 0..4);
}

#[test]
fn own_witness_crash_cuts_with_unsynced_edits_from_mount_after_rename() {
    witness_crash_cuts(true, false, Some("unsynced"), 4..9);
}

#[test]
fn own_witness_crash_cuts_with_unsynced_edits_from_recovery_before_rename() {
    witness_crash_cuts(true, true, Some("unsynced"), 0..4);
}

#[test]
fn own_witness_crash_cuts_with_unsynced_edits_from_recovery_after_rename() {
    witness_crash_cuts(true, true, Some("unsynced"), 4..9);
}

#[test]
fn own_witness_crash_cuts_with_synced_edits_from_mount_before_rename() {
    witness_crash_cuts(true, false, Some("synced"), 0..4);
}

#[test]
fn own_witness_crash_cuts_with_synced_edits_from_mount_after_rename() {
    witness_crash_cuts(true, false, Some("synced"), 4..9);
}

#[test]
fn own_witness_crash_cuts_with_synced_edits_from_recovery_before_rename() {
    witness_crash_cuts(true, true, Some("synced"), 0..4);
}

#[test]
fn own_witness_crash_cuts_with_synced_edits_from_recovery_after_rename() {
    witness_crash_cuts(true, true, Some("synced"), 4..9);
}

#[test]
fn own_witness_crash_cuts_with_later_lost_answer_from_mount_before_rename() {
    witness_crash_cuts(true, false, Some("lost answer"), 0..4);
}

#[test]
fn own_witness_crash_cuts_with_later_lost_answer_from_mount_after_rename() {
    witness_crash_cuts(true, false, Some("lost answer"), 4..9);
}

#[test]
fn own_witness_crash_cuts_with_later_lost_answer_from_recovery_before_rename() {
    witness_crash_cuts(true, true, Some("lost answer"), 0..4);
}

#[test]
fn own_witness_crash_cuts_with_later_lost_answer_from_recovery_after_rename() {
    witness_crash_cuts(true, true, Some("lost answer"), 4..9);
}

/// Checks hint retirement on explicit recovery's clean witness path.
#[test]
fn recovered_witness_removes_upload_progress() {
    let stopped = published_lost_sync(false, None);
    let record = super::upload_progress::upload_record(&stopped);
    let temporary = record.with_extension("tmp");
    for path in [&record, &temporary] {
        crate::overlay_discard::tests::put(path, b"left from the interrupted upload");
    }
    recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
    assert!(
        !record.exists(),
        "witness installation left the upload record"
    );
    assert!(
        !temporary.exists(),
        "witness installation left the temporary"
    );
}

/// Restarts the other command at each witness handoff cut.
fn witness_crash_cuts(
    own: bool,
    recover: bool,
    suffix: Option<&str>,
    cuts: std::ops::Range<usize>,
) {
    const CUTS: &[(&str, &str, u64)] = &[
        ("intent.reply", "before", 2),
        ("intent.retire", "before", 2),
        ("intent.selection", "retired", 1),
        ("overlay.replace.rename", "before", 1),
        ("overlay.replace.rename", "after", 1),
        ("overlay.replace.dir_sync", "after", 1),
        ("overlay.replace.switched", "after", 1),
        ("intent.reply", "before", 3),
        ("recover.release", "prepared", 1),
    ];
    for &(point, phase, occurrence) in &CUTS[cuts] {
        // Only recover prepares a Release.
        if !recover && point == "recover.release" {
            continue;
        }
        let stopped = published_lost_sync(own, suffix);
        let sent = sends(&stopped);
        let faults = crate::FaultControl::default();
        faults.arm(point, phase, occurrence, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, recover, &faults);
        if suffix == Some("synced") && point == "intent.selection" {
            // The later answered sync goes through ordinary landing.
            assert!(result.is_ok() && faults.fired().is_empty(), "{result:?}");
            let ready = restart(&stopped, &Events::default()).unwrap();
            assert_witness_recovered(stopped, ready, suffix);
            continue;
        }
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{own} {recover} {suffix:?} {point}/{phase}/{occurrence}: {result:?} {:?} ({:?})",
            faults.fired(),
            super::release::carrier(&stopped)
                .pending
                .iter()
                .map(|p| (
                    p.operation,
                    p.generation().unwrap(),
                    p.answered,
                    p.context.len(),
                    p.journal_prefix.is_some()
                ))
                .collect::<Vec<_>>()
        );
        if matches!(suffix, None | Some("unsynced"))
            && matches!(point, "intent.reply" | "intent.retire")
        {
            assert_witness_registration(&stopped, sent, occurrence == 2);
        }
        if point == "intent.selection" {
            assert!(!owes_selection_proof(&stopped));
        }
        if point == "intent.selection" && matches!(suffix, None | Some("unsynced")) {
            let mount = input(&stopped.tree, &stopped.paths);
            let header = captured_records(&stopped.paths, &mount).0;
            assert_eq!(header.base_seq, stopped.tree.seq);
            let carrier = super::release::carrier(&stopped);
            assert_eq!(
                root::decode_root(&carrier.root).unwrap().parent,
                Some(head(&stopped, &runtime()).0)
            );
            assert!(
                carrier
                    .pending
                    .iter()
                    .any(|request| request.answered && request.journal_prefix.is_some())
            );
        }
        if point == "intent.selection" && suffix == Some("unsynced") {
            let retry = crate::FaultControl::default();
            retry.arm(
                "overlay.replace.rename",
                "before",
                1,
                crate::FaultAction::Fail,
            );
            let result = restart_or_recover(&stopped, !recover, &retry);
            assert!(result.is_err() && retry.fired().len() == 1, "{result:?}");
            assert!(!owes_selection_proof(&stopped));
        }
        if !recover {
            recover_stopped(&stopped, crate::FaultControl::default()).unwrap_or_else(|error| {
                panic!("{own} {suffix:?} {point}/{phase}/{occurrence}: {error:?}")
            });
            assert_no_pending_cut(&stopped);
        }
        let ready = restart(&stopped, &Events::default()).unwrap_or_else(|error| {
            panic!("{own} {suffix:?} {point}/{phase}/{occurrence}: {error:?}")
        });
        assert_witness_recovered(stopped, ready, suffix);
    }
}

/// Checks the sent Register's witness parent and retention of the cut until installation.
#[track_caller]
fn assert_witness_registration(stopped: &Stopped, sent: usize, before_install: bool) {
    let witness = head(stopped, &runtime());
    let registered = registered(stopped, sent);
    assert_eq!(registered.len(), 1 + usize::from(!before_install));
    assert_eq!(registered.last().unwrap().2, Some(witness.0));
    let carrier = super::release::carrier(stopped);
    let sent = registered.last().unwrap().0;
    let pending = carrier
        .pending
        .iter()
        .rev()
        .find(|pending| {
            pending.operation == granary_core::overlay_ownership::Operation::Register
                && intent::decode_register(&pending.body, &carrier.volume, |_, _| true)
                    .is_ok_and(|request| request.root_id() == sent)
        })
        .unwrap();
    assert!(!pending.answered && pending.attempts > 0);
    assert_eq!(pending.journal_prefix.is_some(), before_install);
    if let Some(prefix) = pending.journal_prefix {
        let sent = intent::decode_register(&pending.body, &carrier.volume, |_, _| true).unwrap();
        let manifest = root::decode_root(sent.root).unwrap().manifest_root;
        assert!(carrier.pending.iter().any(|original| {
            original != pending
                && original.journal_prefix == Some(prefix)
                && intent::decode_register(&original.body, &carrier.volume, |_, _| true).is_ok_and(
                    |request| {
                        root::decode_root(request.root)
                            .is_ok_and(|root| root.manifest_root == manifest)
                    },
                )
        }));
        let mount = input(&stopped.tree, &stopped.paths);
        let bytes = std::fs::read(overlay_area(&stopped.paths, &mount).join("journal")).unwrap();
        let (_, digest) =
            journal::scan_journal_with_prefix(&bytes, Some(prefix.through_seq), |_, _| {}).unwrap();
        assert_eq!(digest, Some(prefix.prefix_digest));
    }
}

/// Checks recovered bytes and publishes a new edit using the returned mount.
#[track_caller]
fn assert_witness_recovered(stopped: Stopped, mut ready: Readiness, suffix: Option<&str>) {
    let expected = usize::from(suffix.is_some());
    assert_no_pending_cut(&stopped);
    assert!(!owes_selection_proof(&stopped));
    assert_eq!(publications(&stopped), expected);
    assert_eq!(
        head(&stopped, &runtime()).1,
        stopped.tree.seq + 1 + expected as u64
    );
    assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
    if suffix.is_some() {
        assert_eq!(read_back(&mut ready, b"later").unwrap(), b"suffix");
    }
    let Stopped { tree, paths, state } = stopped;
    let mut fixture = EngineMount::attached(ready, state, multi_thread(), tree, paths);
    let backend = fixture.ready.backend_for_test();
    create(backend, "new", b"after recovery");
    let object = backend
        .overlay_open(&handler_path(b"new"))
        .unwrap()
        .unwrap();
    sync_file(&fixture, object).unwrap();
    fixture
        .ready
        .backend_for_test()
        .overlay_close(object)
        .unwrap();
    assert_eq!(
        read_back(&mut fixture.ready, b"new").unwrap(),
        b"after recovery"
    );
    let lane = fixture.construct(70).unwrap();
    let result = fixture.drive(&lane, 81).unwrap();
    assert!(matches!(result.outcome, PublicationOutcome::Landed(_)));
    assert_eq!(fixture.publications(), expected + 1);
}

#[test]
fn lost_sync_admits_the_clean_installed_journal_from_mount_after_rebase() {
    lost_sync_admits_the_clean_installed_journal(false, true);
}

#[test]
fn lost_sync_admits_the_clean_installed_journal_from_mount_after_combining_edits() {
    lost_sync_admits_the_clean_installed_journal(false, false);
}

#[test]
fn lost_sync_admits_the_clean_installed_journal_from_recovery_after_rebase() {
    lost_sync_admits_the_clean_installed_journal(true, true);
}

#[test]
fn lost_sync_admits_the_clean_installed_journal_from_recovery_after_combining_edits() {
    lost_sync_admits_the_clean_installed_journal(true, false);
}

/// Checks that a journal installed under a different signed root can reopen.
fn lost_sync_admits_the_clean_installed_journal(recover: bool, rebase: bool) {
    for (point, phase, occurrence) in [
        ("intent.selection", "retired", 1),
        ("overlay.replace.rename", "after", 1),
        ("overlay.replace.dir_sync", "after", 1),
        ("overlay.replace.switched", "after", 1),
        ("overlay.progress", "after_dir_sync", 4),
        ("recover.release", "prepared", 1),
    ] {
        let mut fixture = lost_sync_answer();
        let selected = fixture.state.lock().unwrap().root.clone();
        if rebase {
            disjoint_head(&fixture.tree, &runtime());
        } else {
            create(fixture.ready.backend_for_test(), "later", b"combined");
        }
        let stopped = stop(fixture);
        let faults = crate::FaultControl::default();
        faults.arm(point, phase, occurrence, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, !recover || point == "recover.release", &faults);
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{recover} {rebase} {point}: {result:?}"
        );
        let (id, seq) = head(&stopped, &runtime());
        assert_ne!(id, granary_core::hash::GrainId::of(&selected));
        let mount = input(&stopped.tree, &stopped.paths);
        let (header, _) = captured_records(&stopped.paths, &mount);
        let installed = (header.base_root, header.base_seq) == (id, seq);
        assert_eq!(installed, point != "intent.selection", "{point}");
        assert!(!owes_selection_proof(&stopped));
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(result.is_ok(), "{recover} {rebase} {point}: {result:?}");
        assert!(!owes_selection_proof(&stopped));
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
        let (name, bytes) = if rebase {
            (&b"remote.txt"[..], FOREIGN_CONTENT)
        } else {
            (&b"later"[..], &b"combined"[..])
        };
        assert_eq!(read_back(&mut ready, name).unwrap(), bytes);
        assert_eq!(publications(&stopped), 1);
    }
}

/// Refused replay keeps staging, the journal and replacement temporaries.
#[test]
fn lost_sync_keeps_the_area_before_proof() {
    for recover in [false, true] {
        for damage in [
            "torn-prefix",
            "published-torn-prefix",
            "older-dirty",
            "missing-checkpoint",
        ] {
            let mut fixture = checkpoint_before_lost_sync();
            let mount = input(&fixture.tree, &fixture.paths);
            let area = overlay_area(&fixture.paths, &mount);
            let euid = mount.euid;
            let path = area.join("journal");
            let older = std::fs::read(&path).unwrap();
            cut_saved_file_sync(&mut fixture, "after_response");
            if damage == "published-torn-prefix" {
                let doc = root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
                sign_and_put(&fixture.tree, &runtime(), doc);
            }
            let stopped = stop(fixture);
            let mut bytes = std::fs::read(&path).unwrap();
            let expected = match damage {
                "torn-prefix" | "published-torn-prefix" => {
                    bytes.pop().unwrap();
                    "selected-root-damaged"
                }
                "older-dirty" => {
                    bytes = older;
                    "selected-root-other-history"
                }
                _ => {
                    let grain = granary_core::hash::GrainId::of(b"checkpoint");
                    std::fs::remove_file(super::residual::object_path(&stopped, grain)).unwrap();
                    bytes.extend_from_slice(&[0, 0]);
                    "selected-root-content-missing"
                }
            };
            std::fs::write(&path, bytes).unwrap();
            let mut io = OverlayDisk::new(&stopped.paths.store, euid);
            let temporary = area.join("journal.next");
            io.create(&temporary).unwrap();
            io.write_at(&temporary, 0, b"interrupted replacement")
                .unwrap();
            let mut saved = store_bytes(&area);
            let before = counted(&stopped);
            let events = Events::default();
            let result = tracing::subscriber::with_default(events.subscriber(), || {
                if recover {
                    recover_stopped(&stopped, crate::FaultControl::default())
                        .map_err(|error| error.to_string())
                } else {
                    restart(&stopped, &events)
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                }
            });
            assert!(result.is_err(), "{recover} {damage}: {result:?}");
            let lines = events.lines_of("recover.journal_blocked");
            assert!(
                lines.iter().any(|line| line.contains(expected)),
                "{recover} {damage}: {result:?} {lines:?}"
            );
            // The takeover durably records its own receipt in ownership.
            let mut after = store_bytes(&area);
            saved.remove(&area.join("ownership"));
            after.remove(&area.join("ownership"));
            assert_eq!(after, saved, "{recover} {damage}");
            assert!(owes_selection_proof(&stopped));
            assert_only_ownership_requests(&stopped, before);
        }
    }
}

/// The no-journal recovery path cannot publish a selection that still owes a saved cut.
#[test]
fn lost_sync_refuses_a_missing_journal_beside_its_marker() {
    let stopped = stop(lost_sync_answer());
    let writer = super::release::carrier(&stopped).writer;
    let mount = input(&stopped.tree, &stopped.paths);
    let area = overlay_area(&stopped.paths, &mount);
    std::fs::remove_file(area.join("journal")).unwrap();
    for file in std::fs::read_dir(area.join("staging")).unwrap() {
        std::fs::remove_file(file.unwrap().path()).unwrap();
    }
    let before = counted(&stopped);
    for consent in [None, Some(writer)] {
        let result = recover_with_faults(
            &stopped,
            writer,
            consent,
            130,
            crate::FaultControl::default(),
        );
        assert!(
            matches!(
                result,
                Err(crate::RecoveryCommandError::JournalBlocked {
                    reason: "selected-root-other-history",
                })
            ),
            "{consent:?}: {result:?}"
        );
        assert!(owes_selection_proof(&stopped));
    }
    let result = restart(&stopped, &Events::default());
    assert!(
        matches!(
            result,
            Err(WritableStartError::RefusedBecause { ref reason, .. })
                if reason == "selected-root-other-history"
        ),
        "{:?}",
        result.as_ref().err()
    );
    assert!(owes_selection_proof(&stopped));
    assert_only_ownership_requests(&stopped, before);
}

/// A numbered answer cannot substitute a selected root for the head's real parent.
#[test]
fn lost_sync_refuses_a_numbered_root_off_the_verified_chain() {
    for (recover, answered) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut stopped = if answered {
            published_lost_sync(false, Some("unsynced"))
        } else {
            stop(lost_sync_answer())
        };
        let selected = stopped.state.lock().unwrap().root.clone();
        let runtime = runtime();
        let selected_seq = root::decode_root(&selected).unwrap().seq;
        if answered {
            let faults = crate::FaultControl::default();
            faults.arm("intent.selection", "retired", 1, crate::FaultAction::Fail);
            assert!(restart_or_recover(&stopped, !recover, &faults).is_err());
            assert_eq!(faults.fired().len(), 1);
            assert!(!owes_selection_proof(&stopped));
        } else {
            disjoint_head(&stopped.tree, &runtime);
        }
        stopped.tree.seq = selected_seq;
        foreign_head(&stopped.tree, &runtime);
        stopped
            .state
            .lock()
            .unwrap()
            .numbered_root_override
            .insert(selected_seq, selected);
        let before = counted(&stopped);
        let events = Events::default();
        let result = tracing::subscriber::with_default(events.subscriber(), || {
            if recover {
                recover_stopped(&stopped, crate::FaultControl::default())
                    .map_err(|error| error.to_string())
            } else {
                restart(&stopped, &events)
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            }
        });
        assert!(
            result.as_ref().is_err_and(|message| {
                message.contains("prepared root ancestry")
                    || message.contains("root ancestry mismatch")
            }),
            "{recover} {answered}: {result:?}"
        );
        assert!(
            events
                .lines_of("recover.journal_blocked")
                .iter()
                .any(|line| line.contains("selected-root-damaged"))
        );
        assert_eq!(owes_selection_proof(&stopped), !answered);
        assert_only_ownership_requests(&stopped, before);
    }
}

#[test]
fn lost_sync_undo_replaces_selection_without_publishing_from_mount() {
    lost_sync_undo_replaces_selection_without_publishing(false);
}

#[test]
fn lost_sync_undo_replaces_selection_without_publishing_from_recovery() {
    lost_sync_undo_replaces_selection_without_publishing(true);
}

/// Every undo cut can be retried without publishing the removed file.
fn lost_sync_undo_replaces_selection_without_publishing(recover: bool) {
    for (cut, earlier_answer) in [
        (
            Some(("overlay.journal.normalize", "after_dir_sync", 1)),
            false,
        ),
        (Some(("overlay.normalize.retire", "after-sync", 1)), false),
        (None, false),
        (Some(("intent.evidence", "before", 2)), false),
        (Some(("intent.evidence", "after", 2)), false),
        (Some(("intent.selection", "retired", 1)), false),
        (Some(("intent.selection", "retired", 1)), true),
    ] {
        let mut fixture = if earlier_answer {
            let mut fixture = checkpoint_before_lost_sync();
            cut_saved_file_sync(&mut fixture, "after_response");
            fixture
        } else {
            lost_sync_answer()
        };
        let backend = fixture.ready.backend_for_test();
        for path in [b"saved".as_slice(), b"checkpoint"]
            .into_iter()
            .take(if earlier_answer { 2 } else { 1 })
        {
            backend
                .overlay_mutate(granary_fuse::OverlayMutation::Remove {
                    path: &handler_path(path),
                    directory: false,
                })
                .unwrap();
        }
        let stopped = stop(fixture);
        if earlier_answer {
            assert!(
                super::release::carrier(&stopped)
                    .pending
                    .iter()
                    .any(|request| { request.answered && request.journal_prefix.is_some() })
            );
        }
        let before = head(&stopped, &runtime());
        if let Some((name, phase, occurrence)) = cut {
            let faults = crate::FaultControl::default();
            faults.arm(name, phase, occurrence, crate::FaultAction::Fail);
            assert!(
                restart_or_recover(&stopped, !recover, &faults).is_err(),
                "{cut:?}"
            );
            assert_eq!(faults.fired().len(), 1, "{cut:?}");
            assert_eq!(publications(&stopped), 0);
            if name == "intent.selection" {
                assert!(!owes_selection_proof(&stopped));
                assert_no_pending_cut(&stopped);
                assert!(
                    super::recovery::local_store(&stopped)
                        .dirty_journal_base()
                        .unwrap()
                        .is_some()
                );
            }
        }
        for command in [recover, !recover] {
            let result = restart_or_recover(&stopped, command, &crate::FaultControl::default());
            assert!(result.is_ok(), "{recover} {cut:?} {command}: {result:?}");
            assert_eq!(publications(&stopped), 0, "{recover} {cut:?} {command}");
        }
        assert_eq!(head(&stopped, &runtime()), before);
    }
}

/// A retired marker cannot authorize a Register while the published parent is hidden.
#[test]
fn witness_handoff_refuses_a_rolled_back_head() {
    for recover in [false, true] {
        let stopped = published_lost_sync(false, Some("unsynced"));
        let faults = crate::FaultControl::default();
        faults.arm("intent.selection", "retired", 1, crate::FaultAction::Fail);
        assert!(restart_or_recover(&stopped, !recover, &faults).is_err());
        assert_eq!(faults.fired().len(), 1);
        assert!(!owes_selection_proof(&stopped));
        let mount = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &mount);
        assert_eq!(
            captured_records(&stopped.paths, &mount).0.base_seq,
            stopped.tree.seq
        );
        let journal = area.join("journal");
        let mut torn = std::fs::read(&journal).unwrap();
        torn.extend_from_slice(&[0, 0]);
        std::fs::write(journal, torn).unwrap();
        let before = store_bytes(&area);
        let sent = counted(&stopped);
        stopped.state.lock().unwrap().listed_head_override = Some(stopped.tree.seq);
        let events = Events::default();
        let result = if recover {
            tracing::subscriber::with_default(events.subscriber(), || {
                recover_stopped(&stopped, crate::FaultControl::default())
                    .map_err(|error| error.to_string())
            })
        } else {
            restart(&stopped, &events)
                .map(|_| ())
                .map_err(|error| error.to_string())
        };
        assert!(
            result
                .as_ref()
                .is_err_and(|error| error.contains("prepared root ancestry")),
            "{recover}: {result:?}"
        );
        let blocked = events.lines_of("recover.journal_blocked");
        assert!(
            matches!(blocked.as_slice(), [line] if line.contains("selected-root-damaged")),
            "{recover}: {blocked:?}"
        );
        assert_only_ownership_requests(&stopped, sent);
        let mut after = store_bytes(&area);
        // A new grant can be persisted while binding the same selection.
        after.insert(
            area.join("ownership"),
            before[&area.join("ownership")].clone(),
        );
        assert_eq!(after, before);
        stopped.state.lock().unwrap().listed_head_override = None;
        restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
        assert_eq!(publications(&stopped), 1);
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
        assert_eq!(read_back(&mut ready, b"later").unwrap(), b"suffix");
    }
}

/// The rolled-back listing respects probe errors, probe counts and the listing floor.
#[test]
fn rolled_back_head_listing_respects_probe_controls() {
    let Stopped { tree, state, .. } = published_lost_sync(false, None);
    let authority = Authority::new(&tree, &state);
    let volume = tree.volume.as_str();
    let fault = RootStoreError::Backend("listing fault".into());
    let probes_before = {
        let mut state = state.lock().unwrap();
        state.listed_head_override = Some(tree.seq);
        state.probe_fault = Some(fault.clone());
        state.probes
    };
    let runtime = runtime();
    assert_eq!(runtime.block_on(authority.max_seq(volume)), Err(fault));
    state.lock().unwrap().probe_fault = None;
    assert_eq!(
        runtime.block_on(authority.max_seq(volume)),
        Ok(Some(tree.seq))
    );
    assert_eq!(
        runtime.block_on(authority.max_seq_above(volume, tree.seq)),
        Ok(None)
    );
    assert_eq!(
        runtime.block_on(authority.max_seq_above(volume, tree.seq - 1)),
        Ok(Some(tree.seq))
    );
    assert_eq!(state.lock().unwrap().probes, probes_before + 4);
}

/// An answered file sync skips local cut verification and uses the ordinary authority path.
#[test]
fn answered_file_sync_uses_ordinary_recovery() {
    for recover in [false, true] {
        let results = [false, true].map(|without_cut| {
            let stopped = stop(checkpoint_before_lost_sync());
            let mount = input(&stopped.tree, &stopped.paths);
            let mut carrier = super::release::carrier(&stopped);
            assert!(
                carrier
                    .pending
                    .iter()
                    .any(|request| { request.answered && request.journal_prefix.is_some() })
            );
            for request in &mut carrier.pending {
                if without_cut {
                    request.journal_prefix = None;
                } else if let Some(prefix) = &mut request.journal_prefix {
                    // Prefix replay would reject this digest against the unchanged journal.
                    prefix.prefix_digest[0] ^= 1;
                }
            }
            std::fs::write(
                overlay_area(&stopped.paths, &mount).join("ownership"),
                granary_core::overlay_ownership::encode(&carrier).unwrap(),
            )
            .unwrap();
            let sent = counted(&stopped);
            restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
            let state = stopped.state.lock().unwrap();
            (
                state.probes,
                state.root_reads,
                state.sends.len() - sent.0,
                state.publications.len(),
            )
        });
        assert_eq!(results[0], results[1], "{recover}: {results:?}");
    }
}

/// A deadline during prefix replay permits only the ownership prologue before retry.
#[test]
fn lost_sync_replay_deadline_preserves_the_store_for_retry() {
    for recover in [false, true] {
        let stopped = stop(lost_sync_answer());
        let mount = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &mount);
        let path = area.join("journal");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0, 0]);
        std::fs::write(&path, bytes).unwrap();
        let ownership = area.join("ownership");
        let mut before = store_bytes(&stopped.paths.store);
        assert!(before.remove(&ownership).is_some());
        let sent_before = counted(&stopped);
        let at_replay = std::rc::Rc::new(std::cell::Cell::new(None));
        let record = at_replay.clone();
        let state = stopped.state.clone();
        let replay_store = stopped.paths.store.clone();
        crate::writable_store::REPLAY_CLOCK.set(Some(Box::new(move |deadline| {
            let state = state.lock().unwrap();
            record.set(Some((
                store_bytes(&replay_store),
                (state.sends.len(), state.publications.len()),
            )));
            deadline
        })));
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(crate::writable_store::REPLAY_CLOCK.take().is_none());
        assert!(
            result
                .as_ref()
                .is_err_and(|message| message.contains("SyncDeadline")),
            "{recover}: {result:?}"
        );
        drop(Store::open_existing_for_recovery(&stopped.paths.store).unwrap());
        let (replay_bytes, replay_sent) = at_replay.take().unwrap();
        let mut after = store_bytes(&stopped.paths.store);
        assert_eq!(after, replay_bytes, "{recover}");
        assert_eq!(counted(&stopped), replay_sent, "{recover}");
        assert_only_ownership_requests(&stopped, sent_before);
        assert!(after.remove(&ownership).is_some());
        assert_eq!(
            after, before,
            "{recover}: the command changed files before replay"
        );
        assert!(owes_selection_proof(&stopped));
        restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
        assert_saved_published(&stopped);
    }
}

#[test]
fn restatement_after_an_unsent_file_sync_from_mount() {
    restatement_after_an_unsent_file_sync(false, true, 0..4);
}

#[test]
fn restatement_after_an_unsent_file_sync_from_mount_persisting_answer() {
    restatement_after_an_unsent_file_sync(false, true, 4..8);
}

#[test]
fn restatement_after_an_unsent_file_sync_from_recover() {
    restatement_after_an_unsent_file_sync(true, true, 0..4);
}

#[test]
fn restatement_after_an_unsent_file_sync_from_recover_persisting_answer() {
    restatement_after_an_unsent_file_sync(true, true, 4..8);
}

#[test]
fn restatement_after_an_answered_then_unsent_sync_from_mount() {
    restatement_after_an_unsent_file_sync(false, false, 0..4);
}

#[test]
fn restatement_after_an_answered_then_unsent_sync_from_mount_persisting_answer() {
    restatement_after_an_unsent_file_sync(false, false, 4..8);
}

#[test]
fn restatement_after_an_answered_then_unsent_sync_from_recover() {
    restatement_after_an_unsent_file_sync(true, false, 0..4);
}

#[test]
fn restatement_after_an_answered_then_unsent_sync_from_recover_persisting_answer() {
    restatement_after_an_unsent_file_sync(true, false, 4..8);
}

/// A restatement interrupted after a newer unsent sync must use that root's own cut.
fn restatement_after_an_unsent_file_sync(recover: bool, lost: bool, cuts: std::ops::Range<usize>) {
    const CUTS: &[(&str, &str, u64)] = &[
        ("intent.ceiling", "before", 1),
        ("intent.ceiling", "after", 1),
        ("intent.send", "before", 2),
        ("intent.reply", "before", 2),
        ("intent.evidence", "before", 2),
        ("intent.retire", "before", 2),
        ("intent.retire", "after", 2),
        ("intent.evidence", "after", 2),
    ];
    for &(point, phase, occurrence) in &CUTS[cuts] {
        let mut fixture = if lost {
            lost_sync_answer()
        } else {
            checkpoint_before_lost_sync()
        };
        let backend = fixture.ready.backend_for_test();
        create(backend, "later", b"second");
        let object = backend
            .overlay_open(&handler_path(b"later"))
            .unwrap()
            .unwrap();
        cut_file_sync(&mut fixture, object, "before_dispatch");
        fixture
            .ready
            .backend_for_test()
            .overlay_close(object)
            .unwrap();
        let stopped = stop(fixture);
        let sent = sends(&stopped);
        let selected = GrainId::of(&stopped.state.lock().unwrap().root);
        let before = super::release::carrier(&stopped);
        let original = before
            .pending
            .iter()
            .rfind(|request| request.journal_prefix.is_some())
            .unwrap();
        let newer = intent::decode_register(&original.body, &before.volume, |_, _| true).unwrap();
        assert_ne!(newer.root_id(), selected);
        let faults = crate::FaultControl::default();
        faults.arm(point, phase, occurrence, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, recover, &faults);
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{lost} {recover} {point}/{phase}: {result:?}"
        );
        // Succession terminalizes the unsent old-owner request; only the selected
        // root can have been restated at these cuts.
        let registrations = registered(&stopped, sent);
        let dispatched = !matches!(point, "intent.ceiling" | "intent.send");
        assert_eq!(registrations.len(), usize::from(dispatched));
        assert!(registrations.iter().all(|&(id, _, _)| id == selected));
        let stopped_at = super::release::carrier(&stopped);
        let mut restated = false;
        for pending in &stopped_at.pending {
            let Some(prefix) = pending.journal_prefix else {
                continue;
            };
            let register =
                intent::decode_register(&pending.body, &before.volume, |_, _| true).unwrap();
            restated |= register.root_id() == selected
                && !before
                    .pending
                    .iter()
                    .any(|original| original.body == pending.body);
            assert!(
                before.pending.iter().any(|original| {
                    original.journal_prefix == Some(prefix)
                        && intent::decode_register(&original.body, &before.volume, |_, _| true)
                            .is_ok_and(|original| original.root == register.root)
                }),
                "{lost} {recover} {point}/{phase}"
            );
        }
        if point == "intent.send" {
            // The ceiling faults fire before the request is saved. This cut follows that write.
            assert!(restated, "{lost} {recover} {point}/{phase}");
        }
        let result = restart_or_recover(&stopped, !recover, &crate::FaultControl::default());
        assert!(
            result.is_ok(),
            "{lost} {recover} {point}/{phase}: {result:?}"
        );
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"later").unwrap(), b"second");
        assert_eq!(
            read_back(&mut ready, if lost { b"saved" } else { b"checkpoint" }).unwrap(),
            if lost { DIRTY } else { b"checkpoint" }
        );
        assert_eq!(publications(&stopped), 1);
    }
}

/// A second unanswered Register can leave either of the two generations selected.
#[test]
fn lost_sync_then_another_unanswered_registration() {
    for recover in [false, true] {
        for phase in ["before_dispatch", "after_response"] {
            let mut fixture = lost_sync_answer();
            create(fixture.ready.backend_for_test(), "later", b"second");
            let backend = fixture.ready.backend_for_test();
            let object = backend
                .overlay_open(&handler_path(b"later"))
                .unwrap()
                .unwrap();
            let first = fixture.state.lock().unwrap().root.clone();
            cut_file_sync(&mut fixture, object, phase);
            assert_eq!(
                fixture.state.lock().unwrap().root == first,
                phase == "before_dispatch"
            );
            fixture
                .ready
                .backend_for_test()
                .overlay_close(object)
                .unwrap();
            let stopped = stop(fixture);
            restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
            assert_eq!(publications(&stopped), 1);
            assert!(!owes_selection_proof(&stopped));
            let mut ready = restart(&stopped, &Events::default()).unwrap();
            assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
            assert_eq!(read_back(&mut ready, b"later").unwrap(), b"second");
            assert_eq!(publications(&stopped), 1);
        }
    }
}

#[test]
fn lost_sync_then_whole_tree_landing_from_mount_before_refresh() {
    lost_sync_then_whole_tree_landing(false, ["publish-answer", "landed_readback"]);
}

#[test]
fn lost_sync_then_whole_tree_landing_from_mount_during_installation() {
    lost_sync_then_whole_tree_landing(false, ["landed_refresh", "before_replace"]);
}

#[test]
fn lost_sync_then_whole_tree_landing_from_recovery_before_refresh() {
    lost_sync_then_whole_tree_landing(true, ["publish-answer", "landed_readback"]);
}

#[test]
fn lost_sync_then_whole_tree_landing_from_recovery_during_installation() {
    lost_sync_then_whole_tree_landing(true, ["landed_refresh", "before_replace"]);
}

/// A lost later sync still finishes after an earlier checkpoint has been published.
#[test]
fn lost_sync_restatement_survives_an_earlier_published_checkpoint() {
    for recover in [false, true] {
        let mut fixture = checkpoint_before_lost_sync();
        let checkpoint = root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
        sign_and_put(&fixture.tree, &runtime(), checkpoint);
        cut_saved_file_sync(&mut fixture, "after_response");
        let stopped = stop(fixture);
        let faults = crate::FaultControl::default();
        faults.arm(
            "overlay.journal.post_sync",
            "after",
            1,
            crate::FaultAction::Fail,
        );
        let result = restart_or_recover(&stopped, recover, &faults);
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{recover}: {result:?}"
        );
        assert_eq!(publications(&stopped), 0);
        restart_or_recover(&stopped, !recover, &crate::FaultControl::default()).unwrap();
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
        assert_eq!(read_back(&mut ready, b"checkpoint").unwrap(), b"checkpoint");
        assert_eq!(publications(&stopped), 1);
    }
}

/// The existing lane must install its landing before publishing a later edit.
fn lost_sync_then_whole_tree_landing(recover: bool, phases: [&'static str; 2]) {
    for phase in phases {
        for suffix in [false, true] {
            let mut fixture = lost_sync_answer();
            create(fixture.ready.backend_for_test(), "committed", b"tree");
            let lane = fixture.construct(60).unwrap();
            if suffix {
                create(fixture.ready.backend_for_test(), "later", b"suffix");
            }
            if phase == "publish-answer" {
                fixture.state.lock().unwrap().reply_delay = Some(std::time::Duration::from_mins(1));
                let result = fixture.runtime.block_on(async {
                    tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        Box::pin(fixture.engine.drive_commit(
                            &lane,
                            &mut Entropy(65),
                            &mut NoDelay,
                            crate::RecoveryIntent::Continue,
                            crate::SyncOptions::default(),
                        )),
                    )
                    .await
                });
                assert!(result.is_err(), "{result:?}");
            } else {
                fixture
                    .faults
                    .arm("sync.commit", phase, 1, crate::FaultAction::Fail);
                assert!(fixture.drive(&lane, 65).is_err());
            }
            let stopped = stop(fixture);
            assert_eq!(
                head(&stopped, &runtime()).1,
                stopped.tree.seq + 1,
                "{phase}"
            );
            assert_eq!(publications(&stopped), 1);
            let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            assert!(result.is_ok(), "{recover} {phase} {suffix}: {result:?}");
            assert_eq!(publications(&stopped), 1 + usize::from(suffix));
            assert!(!owes_selection_proof(&stopped));
            let mut ready = restart(&stopped, &Events::default()).unwrap();
            assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
            assert_eq!(read_back(&mut ready, b"committed").unwrap(), b"tree");
            if suffix {
                assert_eq!(read_back(&mut ready, b"later").unwrap(), b"suffix");
            }
            assert_eq!(publications(&stopped), 1 + usize::from(suffix));
        }
    }
}

#[test]
fn lost_sync_finish_crash_cuts_from_mount_registration() {
    lost_sync_finish_crash_cuts(false, 0..7);
}

#[test]
fn lost_sync_finish_crash_cuts_from_mount_publication() {
    lost_sync_finish_crash_cuts(false, 7..13);
}

#[test]
fn lost_sync_finish_crash_cuts_from_mount_replacement() {
    lost_sync_finish_crash_cuts(false, 13..19);
}

#[test]
fn lost_sync_finish_crash_cuts_from_recovery_registration() {
    lost_sync_finish_crash_cuts(true, 0..7);
}

#[test]
fn lost_sync_finish_crash_cuts_from_recovery_publication() {
    lost_sync_finish_crash_cuts(true, 7..13);
}

#[test]
fn lost_sync_finish_crash_cuts_from_recovery_replacement() {
    lost_sync_finish_crash_cuts(true, 13..19);
}

/// Interrupts shared finish at each durable cut from the selected command.
fn lost_sync_finish_crash_cuts(recover: bool, cuts: std::ops::Range<usize>) {
    const CUTS: &[(&str, &str, u64)] = &[
        ("intent.evidence", "after", 1),
        ("intent.pending", "after_dir_sync", 4),
        ("overlay.progress", "after_dir_sync", 1),
        ("intent.send", "before", 2),
        ("intent.evidence", "before", 2),
        ("intent.evidence", "after", 2),
        ("sync.commit", "boundary_recorded", 1),
        ("sync.commit", "before_submit", 1),
        ("sync.commit", "landed_readback", 1),
        ("sync.commit", "landed_refresh", 1),
        ("sync.registration", "after_response", 1),
        ("sync.commit", "before_replace", 1),
        ("intent.selection", "retired", 1),
        ("overlay.replace.rename", "before", 1),
        ("overlay.replace.rename", "after", 1),
        ("overlay.replace.dir_sync", "after", 1),
        ("overlay.replace.switched", "after", 1),
        ("overlay.progress", "after_dir_sync", 4),
        ("recover.release", "prepared", 1),
    ];
    for &(name, phase, occurrence) in &CUTS[cuts] {
        if !recover && name == "recover.release" {
            continue;
        }
        let stopped = stop(lost_sync_answer());
        let faults = crate::FaultControl::default();
        faults.arm(name, phase, occurrence, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, recover, &faults);
        assert!(
            result.is_err() && (!faults.fired().is_empty() || !faults.sync_fired().is_empty()),
            "{recover} {name} {phase}: {result:?}"
        );
        if name == "intent.selection" {
            assert!(!owes_selection_proof(&stopped));
            let mount = input(&stopped.tree, &stopped.paths);
            assert_eq!(
                captured_records(&stopped.paths, &mount).0.base_seq,
                stopped.tree.seq
            );
        }
        let result = restart_or_recover(&stopped, !recover, &crate::FaultControl::default());
        assert!(result.is_ok(), "{recover} {name} {phase}: {result:?}");
        assert_saved_published(&stopped);
    }
}

#[test]
fn lost_sync_witness_install_from_mount_with_present_checkpoint() {
    lost_sync_witness_install_retries_after_marker_retirement(false, None);
}

#[test]
fn lost_sync_witness_install_from_mount_with_missing_checkpoint() {
    lost_sync_witness_install_retries_after_marker_retirement(false, Some("grain"));
}

#[test]
fn lost_sync_witness_install_from_recovery_with_present_checkpoint() {
    lost_sync_witness_install_retries_after_marker_retirement(true, None);
}

#[test]
fn lost_sync_witness_install_from_recovery_with_missing_checkpoint() {
    lost_sync_witness_install_retries_after_marker_retirement(true, Some("grain"));
}

/// A checkpoint descriptor can be recreated from the exact published tree.
#[test]
fn lost_sync_witness_repairs_a_missing_checkpoint_descriptor() {
    lost_sync_witness_install_retries_after_marker_retirement(false, Some("descriptor"));
}

#[test]
fn lost_sync_recover_witness_repairs_a_missing_checkpoint_descriptor() {
    lost_sync_witness_install_retries_after_marker_retirement(true, Some("descriptor"));
}

#[test]
fn lost_sync_witness_restores_missing_manifest_structure_from_mount() {
    lost_sync_witness_install_retries_after_marker_retirement(false, Some("node"));
}

#[test]
fn lost_sync_witness_restores_missing_manifest_structure_from_recovery() {
    lost_sync_witness_install_retries_after_marker_retirement(true, Some("node"));
}

/// The exact witness can repair a hash-corrupt checkpoint grain.
#[test]
fn lost_sync_witness_repairs_damaged_checkpoint_grains_from_mount() {
    lost_sync_witness_install_retries_after_marker_retirement(false, Some("damaged grain"));
}

#[test]
fn lost_sync_witness_repairs_damaged_checkpoint_grains_from_recovery() {
    lost_sync_witness_install_retries_after_marker_retirement(true, Some("damaged grain"));
}

#[test]
fn lost_sync_witness_repairs_damaged_directory_nodes_from_recovery() {
    lost_sync_witness_install_retries_after_marker_retirement(true, Some("damaged node"));
}

#[test]
fn lost_sync_witness_repairs_damaged_directory_nodes_from_mount() {
    lost_sync_witness_install_retries_after_marker_retirement(false, Some("damaged node"));
}

#[test]
fn lost_sync_witness_repairs_a_damaged_checkpoint_descriptor() {
    lost_sync_witness_install_retries_after_marker_retirement(true, Some("damaged descriptor"));
}

/// Missing staging after the cut keeps the ordinary unanchored-file refusal.
#[test]
fn unpublished_selection_does_not_claim_missing_post_cut_staging() {
    for first in [false, true] {
        let mut fixture = lost_sync_answer();
        create(fixture.ready.backend_for_test(), "later", DIRTY);
        let stopped = stop(fixture);
        let mount = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &mount);
        let (_, records) = captured_records(&stopped.paths, &mount);
        let stage = records
            .iter()
            .rev()
            .find_map(|record| match record {
                Record::WriteExtent { stage_id, .. } => Some(*stage_id),
                _ => None,
            })
            .unwrap();
        std::fs::remove_file(stage_path(&stopped, stage)).unwrap();
        let before = counted(&stopped);
        let bytes = std::fs::read(area.join("journal")).unwrap();
        for command in [first, !first] {
            let error =
                restart_or_recover(&stopped, command, &crate::FaultControl::default()).unwrap_err();
            assert!(
                error.contains("missing unanchored staging"),
                "{command}: {error}"
            );
            assert_eq!(std::fs::read(area.join("journal")).unwrap(), bytes);
        }
        assert_only_ownership_requests(&stopped, before);
    }
}

/// A suffix rollback restores the published checkpoint and preserves the directory.
#[test]
fn published_lost_sync_allows_a_suffix_rollback() {
    for first in [false, true] {
        let stopped = suffix_rollback_store(true);
        assert_suffix_rollback(&stopped, first, None, stopped.tree.seq + 2);
    }
}

/// The checkpoint is fetched before a short staged range can be compared with it.
#[test]
fn suffix_rollback_repairs_a_missing_descriptor_only_after_publication() {
    for publish in [false, true] {
        for first in [false, true] {
            let stopped = suffix_rollback_store(publish);
            let (_, records) =
                captured_records(&stopped.paths, &input(&stopped.tree, &stopped.paths));
            let path = super::residual::object_path(&stopped, checkpoint_descriptor(&records));
            std::fs::remove_file(&path).unwrap();
            if publish {
                assert_suffix_rollback(&stopped, first, None, stopped.tree.seq + 2);
            } else {
                let before = counted(&stopped);
                for command in [first, !first] {
                    if command {
                        assert_local_proof_reason(&stopped, "selected-root-content-missing");
                        continue;
                    }
                    let error =
                        restart_or_recover(&stopped, command, &crate::FaultControl::default())
                            .unwrap_err();
                    assert!(error.contains("selected-root-content-missing"), "{error}");
                }
                assert_only_ownership_requests(&stopped, before);
            }
            assert_eq!(path.exists(), publish);
        }
    }
}

/// Finds the descriptor of the completed checkpoint before the lost Register.
fn checkpoint_descriptor(records: &[Record]) -> GrainId {
    records
        .iter()
        .find_map(|record| match record {
            Record::FileSynced { content, .. } => Some(*content),
            _ => None,
        })
        .unwrap()
}

#[test]
fn published_lost_sync_resumes_suffix_rollback_after_mount_stops() {
    suffix_rollback_crash_cuts(false, "selected", &WITNESS_INSTALL_STOPS[..2]);
}

#[test]
fn published_lost_sync_resumes_suffix_rollback_after_recovery_stops() {
    suffix_rollback_crash_cuts(true, "selected", &WITNESS_INSTALL_STOPS[..2]);
}

#[test]
fn published_lost_sync_resumes_suffix_rollback_after_mount_renames() {
    suffix_rollback_crash_cuts(false, "selected", &WITNESS_INSTALL_STOPS[2..4]);
}

#[test]
fn published_lost_sync_resumes_suffix_rollback_after_recovery_renames() {
    suffix_rollback_crash_cuts(true, "selected", &WITNESS_INSTALL_STOPS[2..4]);
}

#[test]
fn published_lost_sync_resumes_suffix_rollback_after_mount_installs() {
    suffix_rollback_crash_cuts(false, "selected", &WITNESS_INSTALL_STOPS[4..]);
}

#[test]
fn published_lost_sync_resumes_suffix_rollback_after_recovery_installs() {
    suffix_rollback_crash_cuts(true, "selected", &WITNESS_INSTALL_STOPS[4..]);
}

#[test]
fn suffix_rollback_crash_cuts_at_base_from_mount() {
    suffix_rollback_crash_cuts(false, "base", WITNESS_INSTALL_STOPS);
}

#[test]
fn suffix_rollback_crash_cuts_at_base_from_recovery() {
    suffix_rollback_crash_cuts(true, "base", WITNESS_INSTALL_STOPS);
}

#[test]
fn suffix_rollback_crash_cuts_at_an_equal_foreign_head_from_mount() {
    suffix_rollback_crash_cuts(false, "equal", WITNESS_INSTALL_STOPS);
}

#[test]
fn suffix_rollback_crash_cuts_at_an_equal_foreign_head_from_recovery() {
    suffix_rollback_crash_cuts(true, "equal", WITNESS_INSTALL_STOPS);
}

#[test]
fn suffix_rollback_crash_cuts_at_a_different_foreign_head_from_mount() {
    suffix_rollback_crash_cuts(false, "different", WITNESS_INSTALL_STOPS);
}

#[test]
fn suffix_rollback_crash_cuts_at_a_different_foreign_head_from_recovery() {
    suffix_rollback_crash_cuts(true, "different", WITNESS_INSTALL_STOPS);
}

#[test]
fn suffix_rollback_crash_cuts_at_a_later_head_from_mount() {
    suffix_rollback_crash_cuts(false, "later", &WITNESS_INSTALL_STOPS[..2]);
}

#[test]
fn suffix_rollback_crash_cuts_at_a_later_head_from_recovery() {
    suffix_rollback_crash_cuts(true, "later", &WITNESS_INSTALL_STOPS[..2]);
}

#[test]
fn suffix_rollback_renamed_at_a_later_head_from_mount() {
    suffix_rollback_crash_cuts(false, "later", &WITNESS_INSTALL_STOPS[2..4]);
}

#[test]
fn suffix_rollback_renamed_at_a_later_head_from_recovery() {
    suffix_rollback_crash_cuts(true, "later", &WITNESS_INSTALL_STOPS[2..4]);
}

#[test]
fn suffix_rollback_installed_at_a_later_head_from_mount() {
    suffix_rollback_crash_cuts(false, "later", &WITNESS_INSTALL_STOPS[4..]);
}

#[test]
fn suffix_rollback_installed_at_a_later_head_from_recovery() {
    suffix_rollback_crash_cuts(true, "later", &WITNESS_INSTALL_STOPS[4..]);
}

#[test]
fn unpublished_lost_sync_refuses_the_same_suffix_rollback() {
    let stopped = suffix_rollback_store(false);
    assert_local_proof_reason(&stopped, "selected-root-content-missing");
    let before = counted(&stopped);
    let result = restart(&stopped, &Events::default());
    assert!(
        matches!(result, Err(WritableStartError::RefusedBecause { ref reason, .. })
        if reason == "selected-root-content-missing")
    );
    assert_only_ownership_requests(&stopped, before);
}

/// Publication cannot justify restoring a checkpoint changed within the cut.
#[test]
fn published_cut_refuses_a_rollback_past_an_intervening_write() {
    let stopped = suffix_rollback_store_with(
        true,
        |fixture| {
            fixture
                .ready
                .backend_for_test()
                .overlay_mutate(granary_fuse::OverlayMutation::Write {
                    path: &handler_path(b"checkpoint"),
                    offset: 0,
                    bytes: b"intervening",
                    append: false,
                })
                .unwrap();
        },
        |_| (),
    );
    let before = counted(&stopped);
    let mount = input(&stopped.tree, &stopped.paths);
    let path = overlay_area(&stopped.paths, &mount).join("journal");
    let journal = std::fs::read(&path).unwrap();
    let staging = captured_staging(&stopped.paths, &mount);
    assert_local_proof_reason(&stopped, "selected-root-content-missing");
    let result = restart_or_recover(&stopped, false, &crate::FaultControl::default()).unwrap_err();
    assert!(result.contains("selected-root-content-missing"), "{result}");
    assert_only_ownership_requests(&stopped, before);
    assert_eq!(std::fs::read(path).unwrap(), journal);
    assert_eq!(captured_staging(&stopped.paths, &mount), staging);
}

/// Leaves a post-cut overwrite without staged bytes, followed by a directory creation.
fn suffix_rollback_store(publish: bool) -> Stopped {
    suffix_rollback_store_with(publish, |_| (), |_| ())
}

/// Adds edits on either side of the cut before shortening the checkpoint's staging file.
fn suffix_rollback_store_with(
    publish: bool,
    before_cut: impl FnOnce(&mut EngineMount),
    after_cut: impl FnOnce(&mut EngineMount),
) -> Stopped {
    let stopped = suffix_write_store(publish, before_cut, after_cut);
    let (_, records) = captured_records(&stopped.paths, &input(&stopped.tree, &stopped.paths));
    shorten_stage(&stopped, checkpoint_stage(&records));
    stopped
}

/// Leaves a checkpoint, an unanswered cut, and an intact suffix overwrite.
fn suffix_write_store(
    publish: bool,
    before_cut: impl FnOnce(&mut EngineMount),
    after_cut: impl FnOnce(&mut EngineMount),
) -> Stopped {
    let mut fixture = checkpoint_before_lost_sync();
    before_cut(&mut fixture);
    cut_saved_file_sync(&mut fixture, "after_response");
    if publish {
        let selected = root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
        sign_and_put(&fixture.tree, &runtime(), selected);
    }
    let backend = fixture.ready.backend_for_test();
    backend
        .overlay_mutate(granary_fuse::OverlayMutation::Write {
            path: &handler_path(b"checkpoint"),
            offset: 0,
            bytes: b"not synced",
            append: false,
        })
        .unwrap();
    backend
        .overlay_mutate(granary_fuse::OverlayMutation::Create {
            path: &handler_path(b"later"),
            kind: granary_vfs::NodeKind::Dir,
            exec: false,
        })
        .unwrap();
    after_cut(&mut fixture);
    stop(fixture)
}

/// Finds the stage of the fixture's first write, which creates its checkpoint.
fn checkpoint_stage(records: &[Record]) -> u64 {
    records
        .iter()
        .find_map(|record| match record {
            Record::WriteExtent { stage_id, .. } => Some(*stage_id),
            _ => None,
        })
        .unwrap()
}

/// Removes a stage's payload while retaining its identity and sync header.
fn shorten_stage(stopped: &Stopped, stage: u64) {
    std::fs::OpenOptions::new()
        .write(true)
        .open(stage_path(stopped, stage))
        .unwrap()
        .set_len(journal::STAGING_HEADER_LEN as u64)
        .unwrap();
}

/// Locates a stage file by its journal id.
fn stage_path(stopped: &Stopped, stage: u64) -> std::path::PathBuf {
    overlay_area(&stopped.paths, &input(&stopped.tree, &stopped.paths))
        .join("staging")
        .join(format!("{stage:016x}"))
}

/// Damages the independent write if recovery still has both stages to replay.
fn damage_unrelated_stage(stopped: &Stopped) -> bool {
    let (_, records) = captured_records(&stopped.paths, &input(&stopped.tree, &stopped.paths));
    if !records
        .iter()
        .any(|record| matches!(record, Record::StageRollback { .. }))
    {
        return false;
    }
    let unrelated = records.iter().find_map(|record| match record {
        Record::Create {
            at,
            kind: journal::CreateKind::File { stage_id, .. },
        } if at.name.as_bytes() == b"unrelated" => Some(*stage_id),
        _ => None,
    });
    if let Some(id) = unrelated {
        shorten_stage(stopped, id);
    }
    unrelated.is_some()
}

/// A durable cut rollback survives a newly planned rollback on an unrelated file.
#[test]
fn handoff_retains_the_cut_rollback_beside_a_new_suffix_rollback() {
    for first in [false, true] {
        let stopped = suffix_rollback_store_with(
            true,
            |_| (),
            |fixture| {
                create(fixture.ready.backend_for_test(), "unrelated", DIRTY);
            },
        );
        let faults = crate::FaultControl::default();
        faults.arm("intent.selection", "retired", 1, crate::FaultAction::Fail);
        assert!(restart_or_recover(&stopped, first, &faults).is_err());
        assert_eq!(faults.fired().len(), 1);
        assert!(damage_unrelated_stage(&stopped));
        let mut ready = assert_suffix_rollback(
            &stopped,
            !first,
            Some(("intent.selection", "retired")),
            stopped.tree.seq + 2,
        );
        assert!(read_back(&mut ready, b"unrelated").unwrap().is_empty());
    }
}

/// Stops witness installation only when the selected root is proved published.
fn suffix_rollback_crash_cuts(
    recover: bool,
    head_kind: &str,
    stops: &[(&'static str, &'static str)],
) {
    for (point, phase) in stops {
        if !recover && *point == "recover.release" {
            continue;
        }
        let mut stopped = suffix_rollback_store_with(
            false,
            |_| (),
            |fixture| {
                create(fixture.ready.backend_for_test(), "unrelated", DIRTY);
            },
        );
        let rt = runtime();
        advance_sync_head(&mut stopped, &rt, head_kind, |tree, rt| {
            publish_head(tree, rt, FILE_CONTENT, |source| {
                std::fs::write(source.join("checkpoint"), b"checkpoint").unwrap();
                std::fs::write(source.join("saved"), DIRTY).unwrap();
                std::fs::write(source.join("remote.txt"), FOREIGN_CONTENT).unwrap();
            });
        });
        let faults = crate::FaultControl::default();
        faults.arm(point, phase, 1, crate::FaultAction::Fail);
        let published = head(&stopped, &rt);
        let sent = counted(&stopped);
        if matches!(head_kind, "selected" | "later") {
            let result = restart_or_recover(&stopped, recover, &faults);
            assert!(
                result.is_err() && faults.fired().len() == 1,
                "{head_kind} {recover} {point}/{phase}: {result:?}, {:?}",
                faults.fired()
            );
            let damaged = damage_unrelated_stage(&stopped);
            if *phase == "retired" {
                assert!(
                    damaged,
                    "{head_kind} {recover}: both stages survive retirement"
                );
            }
            assert_suffix_rollback(&stopped, !recover, Some((point, phase)), published.1 + 1);
        } else {
            for (command, fault) in [
                (recover, &faults),
                (!recover, &crate::FaultControl::default()),
            ] {
                let expected = "selected-root-content-missing";
                if command {
                    let result = recover_stopped(&stopped, fault.clone());
                    assert!(
                        matches!(result, Err(crate::RecoveryCommandError::JournalBlocked { reason }) if reason == expected),
                        "{head_kind} {recover} {point}/{phase}: {result:?}"
                    );
                } else {
                    let message = restart_or_recover(&stopped, command, fault).unwrap_err();
                    assert!(
                        message.contains(expected),
                        "{head_kind} {recover} {point}/{phase}: {message}"
                    );
                }
            }
            assert!(faults.fired().is_empty());
            assert_only_ownership_requests(&stopped, sent);
            assert_eq!(head(&stopped, &rt), published);
        }
    }
}

/// Places the head at the selected version, a foreign version, or leaves it at the base.
fn advance_sync_head(
    stopped: &mut Stopped,
    rt: &tokio::runtime::Runtime,
    kind: &str,
    advance_foreign: impl FnOnce(&PublishedTree, &tokio::runtime::Runtime),
) {
    match kind {
        "base" => (),
        "different" => advance_foreign(&stopped.tree, rt),
        "selected" | "equal" | "later" => {
            let mut doc = root::decode_root(&stopped.state.lock().unwrap().root).unwrap();
            if kind == "equal" {
                doc.writer_uuid = *b"foreign-writer!!";
            }
            let seq = sign_and_put(&stopped.tree, rt, doc);
            if kind == "later" {
                let base_seq = stopped.tree.seq;
                stopped.tree.seq = seq;
                advance_foreign(&stopped.tree, rt);
                stopped.tree.seq = base_seq;
            }
        }
        _ => panic!("unknown head position {kind}"),
    }
}

/// Checks that both commands preserve the checkpoint and publish the directory once.
#[track_caller]
fn assert_suffix_rollback(
    stopped: &Stopped,
    first: bool,
    cut: Option<(&str, &str)>,
    expected_seq: u64,
) -> Readiness {
    for command in [first, !first] {
        let result = restart_or_recover(stopped, command, &crate::FaultControl::default());
        assert!(result.is_ok(), "{cut:?} {first} {command}: {result:?}");
    }
    let mut ready = restart(stopped, &Events::default()).unwrap();
    assert_eq!(read_back(&mut ready, b"checkpoint").unwrap(), b"checkpoint");
    assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
    assert!(
        ready
            .backend_for_test()
            .overlay_path(&handler_path(b"later"))
            .is_ok()
    );
    assert_eq!(head(stopped, &runtime()).1, expected_seq);
    assert_eq!(publications(stopped), 1);
    ready
}

const WITNESS_INSTALL_STOPS: &[(&str, &str)] = &[
    ("intent.selection", "retired"),
    ("overlay.replace.rename", "before"),
    ("overlay.replace.rename", "after"),
    ("overlay.replace.dir_sync", "after"),
    ("overlay.replace.switched", "after"),
    ("recover.release", "prepared"),
];

/// Installs an already published selection without replaying its publication.
fn lost_sync_witness_install_retries_after_marker_retirement(recover: bool, missing: Option<&str>) {
    for &(point, phase) in WITNESS_INSTALL_STOPS {
        if !recover && point == "recover.release" {
            continue;
        }
        let mut fixture = checkpoint_before_lost_sync();
        cut_saved_file_sync(&mut fixture, "after_response");
        let selected = fixture.state.lock().unwrap().root.clone();
        let doc = root::decode_root(&selected).unwrap();
        let manifest = doc.manifest_root;
        let seq = sign_and_put(&fixture.tree, &runtime(), doc);
        let stopped = stop(fixture);
        assert_eq!(head(&stopped, &runtime()).0, GrainId::of(&selected));
        let mount = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &mount);
        let path = area.join("journal");
        let object = match missing {
            None => None,
            Some("grain" | "damaged grain") => Some(GrainId::of(b"checkpoint")),
            Some("node" | "damaged node") => Some(manifest),
            Some("descriptor" | "damaged descriptor") => Some(checkpoint_descriptor(
                &captured_records(&stopped.paths, &mount).1,
            )),
            Some(other) => panic!("unknown missing object {other}"),
        }
        .map(|id| super::residual::object_path(&stopped, id));
        if let Some(object) = &object {
            if matches!(
                missing,
                Some("damaged grain" | "damaged node" | "damaged descriptor")
            ) {
                std::fs::remove_file(object).unwrap();
                std::fs::write(object, b"damaged object").unwrap();
            } else {
                std::fs::remove_file(object).unwrap();
            }
            let mut torn = std::fs::read(&path).unwrap();
            torn.extend_from_slice(&[0, 0]);
            std::fs::write(&path, torn).unwrap();
        }
        let faults = crate::FaultControl::default();
        faults.arm(point, phase, 1, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, recover, &faults);
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{recover} {missing:?} {point}/{phase}: {result:?}, {:?}",
            faults.fired()
        );
        assert!(!owes_selection_proof(&stopped));
        let header = journal::scan_journal(&std::fs::read(path).unwrap())
            .unwrap()
            .header;
        let installed = phase != "retired" && phase != "before";
        assert_eq!(header.base_seq, stopped.tree.seq + u64::from(installed));
        let grain = super::residual::object_path(&stopped, GrainId::of(b"checkpoint"));
        assert_eq!(std::fs::read(grain).unwrap(), b"checkpoint");
        if let Some(object) = &object {
            assert_eq!(
                GrainId::of(&std::fs::read(object).unwrap()).digest_hex(),
                object.file_name().unwrap().to_str().unwrap()
            );
        }
        assert!(object.as_ref().is_none_or(|object| object.exists()));
        for command in [!recover, recover] {
            restart_or_recover(&stopped, command, &crate::FaultControl::default()).unwrap();
        }
        let header = captured_records(&stopped.paths, &mount).0;
        assert_eq!(
            (header.base_root, header.base_seq),
            (GrainId::of(&selected), seq)
        );
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
        assert_eq!(read_back(&mut ready, b"checkpoint").unwrap(), b"checkpoint");
        assert_eq!(head(&stopped, &runtime()).0, GrainId::of(&selected));
        assert_eq!(publications(&stopped), 0);
    }
}

/// Checks the published file and the retired cut after reopening a mount.
#[track_caller]
fn assert_saved_published(stopped: &Stopped) {
    assert_eq!(head(stopped, &runtime()).1, stopped.tree.seq + 1);
    assert_eq!(publications(stopped), 1);
    assert!(!owes_selection_proof(stopped));
    assert_no_pending_cut(stopped);
    assert_eq!(
        super::nesting::restart_and_read(stopped, b"saved").unwrap(),
        DIRTY
    );
    assert_eq!(publications(stopped), 1);
}

/// Losing the restatement and the landed refresh still leaves one published version.
#[test]
fn lost_sync_with_two_lost_recovery_register_answers() {
    for recover in [false, true] {
        let stopped = stop(lost_sync_answer());
        let faults = crate::FaultControl::default();
        faults.arm("intent.evidence", "before", 2, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, recover, &faults);
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{recover}: {result:?}"
        );
        assert_eq!(publications(&stopped), 0);
        let faults = crate::FaultControl::default();
        faults.arm(
            "sync.registration",
            "after_response",
            1,
            crate::FaultAction::Fail,
        );
        let result = restart_or_recover(&stopped, !recover, &faults);
        assert!(
            result.is_err() && faults.sync_fired().len() == 1,
            "{recover}: {result:?}"
        );
        assert_eq!(publications(&stopped), 1);
        restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
        assert_saved_published(&stopped);
    }
}

/// A dropped publish reply and then a dropped release reply keep the same installed version.
#[test]
fn lost_sync_with_lost_recovery_publish_and_release_answers() {
    for final_recover in [false, true] {
        let stopped = stop(lost_sync_answer());
        stopped.state.lock().unwrap().publish_lost_reply = true;
        let faults = crate::FaultControl::default();
        faults.arm(
            "sync.commit",
            "landed_readback",
            1,
            crate::FaultAction::Fail,
        );
        let result = restart_or_recover(&stopped, !final_recover, &faults);
        assert!(
            result.is_err() && faults.sync_fired().len() == 1,
            "{final_recover}: {result:?}"
        );
        assert_eq!(publications(&stopped), 1);
        stopped.state.lock().unwrap().release_lost_reply = true;
        let faults = crate::FaultControl::default();
        faults.arm("recover.release", "confirmed", 1, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, true, &faults);
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{final_recover}: {result:?}"
        );
        assert!(!stopped.state.lock().unwrap().release_lost_reply);
        restart_or_recover(&stopped, final_recover, &crate::FaultControl::default()).unwrap();
        assert_eq!(head(&stopped, &runtime()).1, stopped.tree.seq + 1);
        assert_saved_published(&stopped);
    }
}

/// An accepted takeover with no durable answer must carry the original cut forward.
#[test]
fn lost_sync_then_lost_takeover_answer() {
    for recover in [false, true] {
        let stopped = stop(lost_sync_answer());
        let before = stopped.state.lock().unwrap().row.unwrap();
        let faults = crate::FaultControl::default();
        faults.arm("intent.evidence", "before", 1, crate::FaultAction::Fail);
        assert!(restart_or_recover(&stopped, recover, &faults).is_err());
        assert_eq!(faults.fired().len(), 1);
        let after = stopped.state.lock().unwrap().row.unwrap();
        assert!(after.epoch > before.epoch);
        assert_eq!(after.generation, before.generation);
        let next = restart_or_recover(&stopped, !recover, &crate::FaultControl::default());
        assert!(next.is_ok(), "{recover}: {next:?}");
        assert_eq!(publications(&stopped), 1);
        assert!(!owes_selection_proof(&stopped));
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
        assert_eq!(publications(&stopped), 1);
    }
}

/// Consented recovery binds the newer selection to its saved Register in the same epoch.
#[test]
fn lost_sync_reselect_binds_the_instance_of_the_same_epoch() {
    let mut fixture = lost_sync_answer();
    fixture
        .mediator()
        .with(|store| store.phase_for_test(Phase::Fenced))
        .unwrap();
    let stopped = stop(fixture);
    let mount = input(&stopped.tree, &stopped.paths);
    let area = overlay_area(&stopped.paths, &mount);
    let mut carrier = super::release::carrier(&stopped);
    let current = intent::decode_receipt(&carrier.current).unwrap();
    let row = stopped.state.lock().unwrap().row.unwrap();
    assert_eq!(
        (row.writer, row.epoch, row.instance),
        (current.writer, current.epoch, current.instance)
    );
    assert!(row.generation > current.generation);
    // The retained attempted Register is already terminal on the fenced client.
    carrier
        .pending
        .iter_mut()
        .find(|request| request.journal_prefix.is_some())
        .unwrap()
        .terminal = true;
    std::fs::write(
        area.join("ownership"),
        granary_core::overlay_ownership::encode(&carrier).unwrap(),
    )
    .unwrap();
    let result = recover_with_faults(
        &stopped,
        current.writer,
        Some(current.writer),
        130,
        crate::FaultControl::default(),
    );
    assert!(result.is_ok(), "{result:?}");
    assert_saved_published(&stopped);
}

/// The original cut survives two accepted takeovers whose local answers were lost.
#[test]
fn lost_sync_after_two_expired_takeover_answers() {
    let stopped = stop(lost_sync_answer());
    let writer = super::release::carrier(&stopped).writer;
    for entropy in [130, 131] {
        let faults = crate::FaultControl::default();
        faults.arm("intent.evidence", "before", 1, crate::FaultAction::Fail);
        let before = stopped.state.lock().unwrap().row.unwrap();
        let result = recover_with_faults(&stopped, writer, Some(writer), entropy, faults.clone());
        assert!(result.is_err() && faults.fired().len() == 1, "{result:?}");
        let mut authority = stopped.state.lock().unwrap();
        let after = authority.row.unwrap();
        assert!(after.epoch > before.epoch);
        assert_eq!(after.generation, before.generation);
        authority.tick += 86_400_001;
    }
    let result = recover_with_faults(
        &stopped,
        writer,
        Some(writer),
        132,
        crate::FaultControl::default(),
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(!owes_selection_proof(&stopped));
    let mut ready = restart(&stopped, &Events::default()).unwrap();
    assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
    assert_eq!(publications(&stopped), 1);
}

/// A failed refresh cannot erase the answered Register the authority still selects.
#[test]
fn lost_sync_restatement_survives_absent_refresh() {
    for recover in [false, true] {
        let stopped = stop(lost_sync_answer());
        stopped.state.lock().unwrap().engine_register_absent_once = true;
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(result.is_err(), "{recover}: {result:?}");
        assert_eq!(publications(&stopped), 1);
        let row = stopped.state.lock().unwrap().row.unwrap();
        let carrier = super::release::carrier(&stopped);
        assert!(
            carrier.pending.iter().any(|pending| {
                pending.answered
                    && pending.journal_prefix.is_some()
                    && intent::decode_register(&pending.body, &stopped.tree.volume, |_, _| true)
                        .is_ok_and(|register| {
                            (register.epoch, register.instance, register.generation)
                                == (row.epoch, row.instance, row.generation)
                        })
            }),
            "{recover}: {result:?}"
        );
        let writer = carrier.writer;
        let result = recover_with_faults(
            &stopped,
            writer,
            Some(writer),
            130,
            crate::FaultControl::default(),
        );
        assert!(result.is_ok(), "{recover}: {result:?}");
        assert_saved_published(&stopped);
    }
}

/// The first dispatch of a format-2 refresh establishes its local watermark.
#[test]
fn saved_progress_admits_a_dispatched_format_two_refresh() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "saved", DIRTY);
    let lane = fixture.construct(60).unwrap();
    fixture
        .faults
        .arm("sync.commit", "landed_refresh", 1, crate::FaultAction::Fail);
    assert!(fixture.drive(&lane, 65).is_err());
    let stopped = stop(fixture);
    let mount = input(&stopped.tree, &stopped.paths);
    let area = overlay_area(&stopped.paths, &mount);
    let mut carrier = super::release::carrier(&stopped);
    carrier.prepared_register = None;
    carrier.refusal_reports.get_or_insert_with(Vec::new);
    let bytes = granary_core::overlay_ownership::encode(&carrier).unwrap();
    assert_eq!(&bytes[8..10], &2u16.to_be_bytes());
    std::fs::write(area.join("ownership"), bytes).unwrap();
    let scope = mount.scope.as_ref().unwrap().digest().unwrap();
    let name = crate::overlay_store::progress::file_name(&scope, &mount.volume);
    std::fs::remove_file(stopped.paths.store.join(&name)).unwrap();
    let faults = crate::FaultControl::default();
    faults.arm("intent.send", "before", 1, crate::FaultAction::Fail);
    let result = restart_or_recover(&stopped, true, &faults);
    assert!(result.is_err() && faults.fired().len() == 1, "{result:?}");
    assert!(stopped.paths.store.join(&name).is_file());
    assert!(
        super::release::carrier(&stopped)
            .prepared_register
            .is_some()
    );
    let result = restart_or_recover(&stopped, true, &crate::FaultControl::default());
    assert!(result.is_ok(), "{result:?}");
    assert_saved_published(&stopped);
}

/// Consented disk-loss adoption can follow an arm that never reached the authority.
#[test]
fn saved_progress_admits_adoption_after_an_unsent_register() {
    let stopped = stop(unanswered_sync("before_dispatch"));
    let writer = super::release::carrier(&stopped).writer;
    let mount = input(&stopped.tree, &stopped.paths);
    std::fs::remove_dir_all(overlay_area(&stopped.paths, &mount)).unwrap();
    let result = recover_with_faults(
        &stopped,
        writer,
        Some(writer),
        130,
        crate::FaultControl::default(),
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(restart_with_faults(&stopped, &crate::FaultControl::default()).is_ok());
}

/// A short journal header is damaged even when an outside progress record exists.
#[test]
fn saved_progress_refuses_a_short_header() {
    let stopped = stop(lost_sync_answer());
    let mount = input(&stopped.tree, &stopped.paths);
    let journal = overlay_area(&stopped.paths, &mount).join("journal");
    std::fs::write(&journal, b"short").unwrap();
    let mut store = Store::open(&stopped.paths.store).unwrap();
    let mut io = OverlayDisk::new(store.publication_root(), mount.euid);
    let error = crate::writable_store::check_saved_progress(
        &mut store,
        &mut io,
        mount.scope.as_ref().unwrap(),
        &mount.volume,
        mount.euid,
    )
    .unwrap_err();
    assert!(error.to_string().contains("journal fenced"), "{error}");
    assert_eq!(std::fs::read(journal).unwrap(), b"short");
}

#[test]
fn local_proof_requires_the_saved_prefix_and_surviving_bytes() {
    for damage in [
        "no-prefix",
        "changed-history",
        "missing-range",
        "absent-stage",
        "changed-range",
    ] {
        let stopped = stop(lost_sync_answer());
        let mount = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &mount);
        let expected = match damage {
            "no-prefix" => {
                let path = area.join("ownership");
                let mut carrier =
                    granary_core::overlay_ownership::decode(&std::fs::read(&path).unwrap())
                        .unwrap();
                let pending = carrier
                    .pending
                    .iter_mut()
                    .find(|pending| pending.journal_prefix.is_some())
                    .unwrap();
                pending.journal_prefix = None;
                std::fs::write(
                    path,
                    granary_core::overlay_ownership::encode(&carrier).unwrap(),
                )
                .unwrap();
                "selected-root-no-journal-prefix"
            }
            "changed-history" => {
                let (header, mut records) = captured_records(&stopped.paths, &mount);
                let kind = records
                    .iter_mut()
                    .find_map(|record| match record {
                        Record::Create {
                            kind: journal::CreateKind::File { exec, .. },
                            ..
                        } => Some(exec),
                        _ => None,
                    })
                    .unwrap();
                *kind = !*kind;
                std::fs::write(
                    area.join("journal"),
                    journal::encode_journal(&header, &records).unwrap(),
                )
                .unwrap();
                "selected-root-other-history"
            }
            "missing-range" | "absent-stage" => {
                let path = std::fs::read_dir(area.join("staging"))
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
                if damage == "absent-stage" {
                    std::fs::remove_file(path).unwrap();
                } else {
                    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
                    file.set_len(journal::STAGING_HEADER_LEN as u64).unwrap();
                }
                "selected-root-content-missing"
            }
            _ => {
                super::cut_write::write_staged(&stopped, &[b'x'; DIRTY.len()]);
                "selected-root-content-damaged"
            }
        };
        assert_local_proof_reason(&stopped, expected);
        let before = counted(&stopped);
        let result = restart(&stopped, &Events::default());
        assert!(
            matches!(result, Err(WritableStartError::RefusedBecause { ref reason, .. }) if reason == expected),
            "{damage}: {:?}",
            result.as_ref().err()
        );
        assert_eq!(owes_selection_proof(&stopped), damage != "no-prefix");
        assert_only_ownership_requests(&stopped, before);
    }
}

#[test]
fn local_proof_requires_the_exact_selected_writer_and_generation() {
    let stopped = stop(lost_sync_answer());
    let (selected, root) = {
        let authority = stopped.state.lock().unwrap();
        (authority.row.unwrap(), authority.root.clone())
    };
    let before = counted(&stopped);
    let local = super::recovery::local_store(&stopped);
    assert_eq!(local.check_selection_for_test(selected, &root), Ok(()));
    let mut foreign_writer = selected.writer;
    foreign_writer[0] ^= 1;
    for receipt in [
        Receipt {
            writer: foreign_writer,
            ..selected
        },
        Receipt {
            generation: selected.generation + 1,
            ..selected
        },
    ] {
        assert_eq!(
            local.check_selection_for_test(receipt, &root),
            Err(crate::writable_store::SelectedProofError::NoMatchingRequest)
        );
    }
    assert_eq!(counted(&stopped), before);
}
