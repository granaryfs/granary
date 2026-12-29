// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::OverlayIo as _;

/// A stopped mount and the copies taken before the refused commit.
struct StoppedWithBackup {
    stopped: Stopped,
    area: std::path::PathBuf,
    older: BTreeMap<std::path::PathBuf, Vec<u8>>,
    clean: Vec<u8>,
}

/// Captures the state after the first file, then leaves a refused commit of both.
fn refused_with_older_overlay() -> StoppedWithBackup {
    refused_with_older_work(false, None)
}

/// Captures either live or canceled local work before the refused commit.
fn refused_with_older_work(canceled: bool, remote_a: Option<&[u8]>) -> StoppedWithBackup {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let area = overlay_area(&fixture.paths, &input(&fixture.tree, &fixture.paths));
    let clean = std::fs::read(area.join("journal")).unwrap();
    let backend = fixture.ready.backend_for_test();
    create(backend, "a", DIRTY);
    if canceled {
        let path = handler_path(b"a");
        backend.prepare_detach(&path).unwrap();
        backend
            .overlay_mutate(granary_fuse::OverlayMutation::Remove {
                path: &path,
                directory: false,
            })
            .unwrap();
    }
    let older = store_bytes(&area);
    create(fixture.ready.backend_for_test(), "b", DIRTY);
    if let Some(bytes) = remote_a {
        cut_merge_after_head_advances(&fixture, || {
            publish_head(&fixture.tree, &runtime(), FILE_CONTENT, |source| {
                std::fs::write(source.join("a"), bytes).unwrap();
            });
        });
    } else {
        cut_merge_of(&fixture);
    }
    StoppedWithBackup {
        stopped: stop(fixture),
        area,
        older,
        clean,
    }
}

/// Runs mount or recovery with the exact missing-commit consent.
fn run_with_missing_commit(
    stopped: &Stopped,
    recover: bool,
    id: [u8; 16],
    events: &Events,
) -> Result<(), String> {
    if recover {
        let _guard = events.guard();
        let writer = retained(stopped).frozen.writer_identity;
        recover_with_reports(
            stopped,
            writer,
            (Some(writer), Some(id), None),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            None,
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
    } else {
        let mut mount = input(&stopped.tree, &stopped.paths);
        mount.acknowledge_missing_commit = Some(id);
        restart_with(&mount, &stopped.tree, &stopped.state, events)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }
}

/// Checks the exact archive for the refused record.
fn is_archived(stopped: &Stopped, record: &Submission) -> bool {
    Store::open(&stopped.paths.store)
        .unwrap()
        .publications_read_only(input(&stopped.tree, &stopped.paths).euid)
        .unwrap()
        .archived(
            &record.scope.digest().unwrap(),
            &record.volume,
            record.publication_id,
        )
        .unwrap()
}

/// A create followed by its deletion cannot authorize omission.
#[test]
fn canceled_mount_state_refuses_consent_without_mutation() {
    for recover in [true, false] {
        let StoppedWithBackup {
            stopped,
            area,
            older,
            ..
        } = refused_with_older_work(true, None);
        let journal = area.join("journal");
        std::fs::write(&journal, &older[&journal]).unwrap();
        let record = retained(&stopped);
        let sent = counted(&stopped);
        let before = store_bytes(&stopped.paths.store);
        let error =
            run_with_missing_commit(&stopped, recover, record.publication_id, &Events::default())
                .unwrap_err();
        assert!(error.contains(&granary_core::encoding::hex(&record.publication_id)));
        assert_eq!(counted(&stopped), sent);
        assert_eq!(store_bytes(&stopped.paths.store), before);
        assert!(!is_archived(&stopped, &record));
    }
}

/// Matching remote work completes without a successor or a stranded refusal.
#[test]
fn already_published_mount_state_archives_before_finishing() {
    for recover in [true, false] {
        let StoppedWithBackup {
            stopped,
            area,
            older,
            ..
        } = refused_with_older_work(false, Some(DIRTY));
        let journal = area.join("journal");
        std::fs::write(&journal, &older[&journal]).unwrap();
        let record = retained(&stopped);
        let before = head(&stopped, &runtime());
        let sends = publications(&stopped);
        run_with_missing_commit(&stopped, recover, record.publication_id, &Events::default())
            .unwrap();
        assert!(is_archived(&stopped, &record), "recover={recover}");
        assert_eq!(head(&stopped, &runtime()), before);
        assert_eq!(publications(&stopped), sends);
        restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
    }
}

/// A directory created and removed in the journal needs replay to prove no change.
#[test]
fn replay_canceled_mount_state_archives_without_publication() {
    for recover in [false, true] {
        for advanced in [false, true] {
            let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
            let area = overlay_area(&fixture.paths, &input(&fixture.tree, &fixture.paths));
            let backend = fixture.ready.backend_for_test();
            let path = handler_path(b"temporary");
            backend
                .overlay_mutate(granary_fuse::OverlayMutation::Create {
                    path: &path,
                    kind: granary_vfs::NodeKind::Dir,
                    exec: false,
                })
                .unwrap();
            backend
                .overlay_mutate(granary_fuse::OverlayMutation::Remove {
                    path: &path,
                    directory: true,
                })
                .unwrap();
            let journal = area.join("journal");
            let older = std::fs::read(&journal).unwrap();
            create(fixture.ready.backend_for_test(), "b", DIRTY);
            let stopped = if advanced {
                cut_merge_of(&fixture);
                stop(fixture)
            } else {
                let stopped = stop_after_one_send(fixture, false);
                save_answer(&stopped, 400, b"invalid-candidate");
                stopped
            };
            std::fs::write(journal, older).unwrap();
            let record = retained(&stopped);
            let before = head(&stopped, &runtime());
            let sent = publications(&stopped);
            let events = Events::default();
            run_with_missing_commit(&stopped, recover, record.publication_id, &events).unwrap();
            // No selection was compared, so no proof is reported.
            let finished = if recover {
                "recover.journal_finished"
            } else {
                "mount.unmount"
            };
            assert_eq!(
                ["recover.subsumed", finished].map(|event| events.lines_of(event).len()),
                [0, 1],
                "recover={recover}, advanced={advanced}"
            );
            assert!(
                is_archived(&stopped, &record),
                "recover={recover}, advanced={advanced}"
            );
            assert_eq!(
                publications(&stopped),
                sent,
                "recover={recover}, advanced={advanced}"
            );
            assert_eq!(head(&stopped, &runtime()), before);
            let (installed, _) =
                captured_records(&stopped.paths, &input(&stopped.tree, &stopped.paths));
            assert_eq!((installed.base_root, installed.base_seq), before);
            restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
            assert_eq!(publications(&stopped), sent);
            assert_eq!(head(&stopped, &runtime()), before);
        }
    }
}

/// A conflicting successor leaves the original missing refusal live.
#[test]
fn conflicting_mount_state_keeps_the_refused_commit() {
    for recover in [false, true] {
        let StoppedWithBackup {
            stopped,
            area,
            older,
            ..
        } = refused_with_older_work(false, Some(FOREIGN_CONTENT));
        let journal = area.join("journal");
        std::fs::write(&journal, &older[&journal]).unwrap();
        let record = retained(&stopped);
        let sent = publications(&stopped);
        let error =
            run_with_missing_commit(&stopped, recover, record.publication_id, &Events::default())
                .unwrap_err();
        assert!(
            error.to_lowercase().contains("conflict"),
            "recover={recover}: {error}"
        );
        assert_eq!(publications(&stopped), sent);
        assert!(!is_archived(&stopped, &record), "recover={recover}");
        let retry = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(
            retry
                .unwrap_err()
                .contains(&granary_core::encoding::hex(&record.publication_id))
        );
    }
}

/// Installs one older or incomplete copy while the fixture retains the matching one.
fn install_older_copy(
    stopped: &Stopped,
    area: &Path,
    saved_area: &Path,
    mut saved: BTreeMap<std::path::PathBuf, Vec<u8>>,
    clean: &[u8],
    case: &str,
) {
    let mount = input(&stopped.tree, &stopped.paths);
    let journal = area.join("journal");
    match case {
        "journal" => std::fs::write(&journal, &saved[&journal]).unwrap(),
        "whole overlay" | "other writer" => {
            if case == "other writer" {
                let new_writer = [0x68; 16];
                let writer_path = area.join("writer");
                let mut writer = journal::WriterRecord::decode(&saved[&writer_path]).unwrap();
                writer.writer = new_writer;
                saved.insert(writer_path, writer.encode().unwrap());
                let mut scan =
                    journal::JournalHeader::decode(&saved[&journal][..journal::JOURNAL_HEADER_LEN])
                        .unwrap();
                scan.writer = new_writer;
                saved.get_mut(&journal).unwrap()[..journal::JOURNAL_HEADER_LEN]
                    .copy_from_slice(&scan.encode().unwrap());
            }
            std::fs::rename(area, saved_area).unwrap();
            super::super::residual::restore_overlay_files(
                &stopped.paths.store,
                area,
                mount.euid,
                saved,
            );
        }
        "other boundary" => {
            let (header, mut records) = captured_records(&stopped.paths, &mount);
            for record in &mut records {
                match record {
                    Record::CommitBoundary { publication_id, .. }
                    | Record::CommitAttempt { publication_id, .. }
                    | Record::CommitFence { publication_id, .. } => {
                        *publication_id = [0x67; 16];
                    }
                    _ => (),
                }
            }
            std::fs::write(
                &journal,
                journal::encode_journal(&header, &records).unwrap(),
            )
            .unwrap();
        }
        "header" => std::fs::write(&journal, &clean[..journal::JOURNAL_HEADER_LEN]).unwrap(),
        "missing journal" => std::fs::remove_file(&journal).unwrap(),
        "missing overlay" => std::fs::rename(area, saved_area).unwrap(),
        _ => unreachable!(),
    }
}

/// Names the same missing commit repeatedly, including when the older journal
/// knows a different commit, then publishes both files from the matching copy.
#[test]
fn older_mount_state_names_the_refused_commit() {
    for recover_first in [false, true] {
        for older in [
            "journal",
            "whole overlay",
            "other writer",
            "other boundary",
            "header",
            "missing journal",
            "missing overlay",
        ] {
            let StoppedWithBackup {
                stopped,
                area,
                older: saved,
                clean,
            } = refused_with_older_overlay();
            let mount = input(&stopped.tree, &stopped.paths);
            let journal = area.join("journal");
            let record = retained(&stopped);
            let matching = std::fs::read(&journal).unwrap();
            let saved_area = stopped.paths.scratch.join("overlay.saved");
            install_older_copy(&stopped, &area, &saved_area, saved, &clean, older);
            let before = store_bytes(&stopped.paths.store);
            let sent = counted(&stopped);
            let published = head(&stopped, &runtime());
            let id = granary_core::encoding::hex(&record.publication_id);
            for (step, recover) in [recover_first, !recover_first, recover_first]
                .into_iter()
                .enumerate()
            {
                let result = if recover {
                    recover_with_faults(
                        &stopped,
                        record.frozen.writer_identity,
                        (step != 0).then_some(record.frozen.writer_identity),
                        140,
                        crate::FaultControl::default(),
                    )
                    .map(|_| ())
                    .map_err(|error| error.to_string())
                } else {
                    restart(&stopped, &Events::default())
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                };
                assert!(
                    result.as_ref().is_err_and(|error| error.contains(&id)),
                    "{older}, recover={recover}, step={step}: {result:?}"
                );
                assert_eq!(counted(&stopped), sent);
                assert_eq!(head(&stopped, &runtime()), published);
                assert_eq!(store_bytes(&stopped.paths.store), before);
                if older == "missing overlay" {
                    assert!(!area.exists());
                }
            }
            if saved_area.exists() {
                if area.exists() {
                    std::fs::remove_dir_all(&area).unwrap();
                }
                std::fs::rename(&saved_area, &area).unwrap();
            } else if older == "missing journal" {
                let mut io = OverlayDisk::new(&stopped.paths.store, mount.euid);
                io.create(&journal).unwrap();
            }
            std::fs::write(&journal, matching).unwrap();
            restart_or_recover(&stopped, recover_first, &crate::FaultControl::default()).unwrap();
            let mut ready = restart(&stopped, &Events::default()).unwrap();
            for path in [b"a", b"b"] {
                assert_eq!(read_back(&mut ready, path), Ok(DIRTY.to_vec()));
            }
            assert_eq!(remote_seq(&stopped.tree, &runtime()), published.1 + 1);
        }
    }
}

/// Exact consent archives a refusal only when the older work can be committed.
#[test]
fn older_mount_state_requires_exact_consent_and_archives_after_checks() {
    for recover in [false, true] {
        let StoppedWithBackup {
            stopped,
            area,
            older,
            clean,
        } = refused_with_older_overlay();
        let journal = area.join("journal");
        let record = retained(&stopped);
        let id = record.publication_id;
        let sent = counted(&stopped);
        let run = |consent, faults: crate::FaultControl| {
            if recover {
                recover_with_reports(
                    &stopped,
                    record.frozen.writer_identity,
                    (Some(record.frozen.writer_identity), consent, None),
                    130,
                    faults,
                    (&stopped.tree.seed, &trusted(&stopped.tree)),
                    None,
                )
                .map(|_| ())
                .map_err(|error| format!("{error} ({error:?})"))
            } else {
                let mut input = input(&stopped.tree, &stopped.paths);
                input.acknowledge_missing_commit = consent;
                start_faults_for_test(faults);
                restart_with(&input, &stopped.tree, &stopped.state, &Events::default())
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            }
        };
        for (bytes, consent) in [(&clean, Some(id)), (&older[&journal], Some([0x64; 16]))] {
            std::fs::write(&journal, bytes).unwrap();
            let before = store_bytes(&stopped.paths.store);
            assert!(
                run(consent, crate::FaultControl::default())
                    .unwrap_err()
                    .contains(&granary_core::encoding::hex(&id))
            );
            assert_eq!(counted(&stopped), sent);
            assert_eq!(store_bytes(&stopped.paths.store), before);
        }
        std::fs::write(&journal, b"damaged journal").unwrap();
        assert!(run(Some(id), crate::FaultControl::default()).is_err());
        assert_eq!(retained(&stopped), record);
        assert!(!is_archived(&stopped, &record));
        std::fs::write(&journal, &older[&journal]).unwrap();
        let faults = crate::FaultControl::default();
        faults.arm(
            "sync.commit",
            "boundary_recorded",
            1,
            crate::FaultAction::Fail,
        );
        assert!(run(Some(id), faults.clone()).is_err());
        assert_eq!(faults.sync_fired().len(), 1);
        assert_eq!(publications(&stopped), sent.1);
        assert_eq!(retained(&stopped).publication_id, id);
        assert!(
            run(None, crate::FaultControl::default())
                .unwrap_err()
                .contains(&granary_core::encoding::hex(&id))
        );
        run(Some(id), crate::FaultControl::default()).unwrap();
        assert!(is_archived(&stopped, &record));
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"a"), Ok(DIRTY.to_vec()));
        assert_eq!(
            read_back(&mut ready, b"b"),
            Err(granary_fuse::WriteError::Missing)
        );
    }
}

/// Missing takeover consent leaves this call's omission consent unused.
#[test]
fn older_overlay_requires_both_consents_to_take_over() {
    let StoppedWithBackup {
        stopped,
        area,
        older,
        ..
    } = refused_with_older_overlay();
    let journal = area.join("journal");
    std::fs::write(&journal, &older[&journal]).unwrap();
    let mut carrier = super::super::release::carrier(&stopped);
    carrier.phase = granary_core::overlay_ownership::Phase::Fenced;
    carrier.fence = 2;
    let ownership = area.join("ownership");
    let record = retained(&stopped);
    let writer = record.frozen.writer_identity;
    let id = record.publication_id;
    let run = |takeover, omission| {
        recover_with_reports(
            &stopped,
            writer,
            (takeover, omission, None),
            130,
            crate::FaultControl::default(),
            (&stopped.tree.seed, &trusted(&stopped.tree)),
            None,
        )
    };
    let sent = counted(&stopped);
    let saved_ownership = stopped.paths.scratch.join("ownership.saved");
    std::fs::rename(&ownership, &saved_ownership).unwrap();
    let mut mount = input(&stopped.tree, &stopped.paths);
    for consent in [None, Some(id)] {
        let recovery = run(Some(writer), consent);
        assert!(
            matches!(
                recovery,
                Err(crate::RecoveryCommandError::UnpublishedCommit {
                    publication_id, writer_with_other_work: None, takeover_consent: None, ..
                }) if publication_id == id
            ),
            "{recovery:?}"
        );
        mount.acknowledge_missing_commit = consent;
        assert!(matches!(
            restart_with(&mount, &stopped.tree, &stopped.state, &Events::default()),
            Err(crate::WritableStartError::UnpublishedCommit {
                publication_id, other_changes: false,
            }) if publication_id == id
        ));
    }
    std::fs::rename(&saved_ownership, &ownership).unwrap();
    std::fs::write(
        ownership,
        granary_core::overlay_ownership::encode(&carrier).unwrap(),
    )
    .unwrap();
    let missing_takeover = run(None, Some(id));
    assert!(
        matches!(
            missing_takeover,
            Err(crate::RecoveryCommandError::Acknowledgement { missing_commit_consent: Some(kept), .. })
                if kept == id
        ),
        "{missing_takeover:?}"
    );
    assert!(matches!(
        run(Some(writer), None),
        Err(crate::RecoveryCommandError::UnpublishedCommit { publication_id, takeover_consent: Some(kept), .. })
            if publication_id == id && kept == writer
    ));
    assert_eq!(counted(&stopped), sent);
    assert!(!is_archived(&stopped, &record));
    run(Some(writer), Some(id)).unwrap();
    assert!(is_archived(&stopped, &record));
}

/// A torn trailing record leaves the preceding matching boundary recognizable.
#[test]
fn matching_overlay_with_torn_tail_can_finish() {
    for recover in [false, true] {
        let StoppedWithBackup { stopped, area, .. } = refused_with_older_overlay();
        let journal = area.join("journal");
        let mut bytes = std::fs::read(&journal).unwrap();
        bytes.push(0);
        std::fs::write(&journal, bytes).unwrap();
        let record = retained(&stopped);
        restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
        assert!(is_archived(&stopped, &record));
    }
}

/// Keeps an unsent or unanswered commit that conflicts with the head when recovery first
/// obtains proof of refusal, even with other changes available for publication.
#[test]
fn older_mount_state_names_a_commit_first_refused_during_recovery() {
    for (unanswered, path_limit) in [(false, false), (true, false), (true, true)] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let area = overlay_area(&fixture.paths, &input(&fixture.tree, &fixture.paths));
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        let journal = area.join("journal");
        let dirty = std::fs::read(&journal).unwrap();
        create(fixture.ready.backend_for_test(), "b", DIRTY);
        let stopped = if unanswered {
            stop_after_one_send(fixture, true)
        } else {
            fixture.construct(70).unwrap();
            stop(fixture)
        };
        let record = retained(&stopped);
        std::fs::write(&journal, dirty).unwrap();
        let runtime = runtime();
        if unanswered {
            publish_head(&stopped.tree, &runtime, FILE_CONTENT, |source| {
                if path_limit {
                    let parent = source.join("d/".repeat(129));
                    std::fs::create_dir_all(&parent).unwrap();
                    std::fs::write(parent.join("file"), FOREIGN_CONTENT).unwrap();
                } else {
                    std::fs::write(source.join("b"), FOREIGN_CONTENT).unwrap();
                }
            });
        } else {
            stopped.state.lock().unwrap().reject_publications = true;
        }
        let head = remote_seq(&stopped.tree, &runtime);
        stopped.state.lock().unwrap().head_seq = head;
        for entropy in [130, 140] {
            let writer = record.frozen.writer_identity;
            let result = recover_with_faults(
                &stopped,
                writer,
                Some(writer),
                entropy,
                crate::FaultControl::default(),
            );
            assert!(
                matches!(
                    result,
                    Err(crate::RecoveryCommandError::UnpublishedCommit {
                        publication_id, writer_with_other_work: Some(other), ..
                    }) if publication_id == record.publication_id && other == writer
                ),
                "{result:?}"
            );
            let kept = retained(&stopped);
            assert_eq!(kept.publication_id, record.publication_id);
            assert!(crate::sync::terminal_non_landing(&kept));
            assert_eq!(publications(&stopped), 1 + usize::from(unanswered));
            assert_eq!(remote_seq(&stopped.tree, &runtime), head);
        }
    }
}
