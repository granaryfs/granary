// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// An unchanged file's lost sync can settle without publishing another version.
#[test]
fn lost_unchanged_file_sync_needs_no_publication() {
    for first in [false, true] {
        let stopped = stop(unchanged_file_sync("after_response"));
        let before = head(&stopped, &runtime());
        for command in [first, !first] {
            let result = restart_or_recover(&stopped, command, &crate::FaultControl::default());
            assert!(result.is_ok(), "{first} {command}: {result:?}");
            assert_no_pending_cut(&stopped);
            assert_eq!(head(&stopped, &runtime()), before);
            assert_eq!(publications(&stopped), 0);
        }
    }
}

/// The replacement Register must settle before recovery can release the writer.
#[test]
fn unchanged_sync_preserves_selection_until_replacement_answers() {
    for stop_at in ["saved", "dropped", "applied"] {
        assert_replacement_retry(false, stop_at, false);
    }
}

#[test]
fn unchanged_sync_preserves_selection_after_a_recovery_stop() {
    for stop_at in ["saved", "dropped", "applied"] {
        assert_replacement_retry(true, stop_at, false);
    }
}

/// The retry must select the new head even when a replacement was saved earlier.
#[test]
fn unchanged_sync_retries_a_saved_replacement_after_the_head_moves() {
    for stop_at in ["saved", "dropped", "applied"] {
        assert_replacement_retry(false, stop_at, true);
    }
}

#[test]
fn unchanged_sync_retries_a_recovery_replacement_after_the_head_moves() {
    for stop_at in ["saved", "dropped", "applied"] {
        assert_replacement_retry(true, stop_at, true);
    }
}

/// Checks the saved request and the wire before retrying in the opposite command.
#[track_caller]
fn assert_replacement_retry(first: bool, stop_at: &str, moved: bool) {
    let stopped = stop(unchanged_file_sync("after_response"));
    let selected = stopped.state.lock().unwrap().root.clone();
    let sent = sends(&stopped);
    let faults = crate::FaultControl::default();
    match stop_at {
        "saved" => faults.arm("intent.send", "before", 2, crate::FaultAction::Fail),
        "dropped" => {
            stopped.state.lock().unwrap().intent_retry_after = Some(1);
            faults.arm("intent.send", "before", 3, crate::FaultAction::Fail);
        }
        _ => faults.arm("intent.evidence", "before", 2, crate::FaultAction::Fail),
    }
    let result = restart_or_recover(&stopped, first, &faults);
    assert!(
        result.is_err() && faults.fired().len() == 1,
        "{first} {stop_at}: {result:?}"
    );
    let carrier = super::release::carrier(&stopped);
    let request = carrier
        .pending
        .iter()
        .find(|p| !p.terminal && p.journal_prefix.is_some())
        .expect("replacement Register saved");
    let request =
        intent::decode_register(&request.body, &stopped.tree.volume, |_, _| true).unwrap();
    let saved_epoch = request.epoch;
    assert_ne!(request.root_id(), GrainId::of(&selected));
    assert_eq!(carrier.root, selected);
    assert_eq!(
        registered(&stopped, sent)
            .iter()
            .map(|row| row.0)
            .collect::<Vec<_>>(),
        if stop_at == "saved" {
            vec![]
        } else {
            vec![request.root_id()]
        }
    );
    assert_eq!(
        stopped.state.lock().unwrap().root,
        if stop_at == "applied" {
            request.root
        } else {
            &selected
        }
    );
    let rt = runtime();
    if moved {
        publish_head(&stopped.tree, &rt, FOREIGN_CONTENT, |source| {
            std::fs::remove_file(source.join("original-link")).unwrap();
        });
    }
    let (id, _) = head(&stopped, &rt);
    let sent = sends(&stopped);
    let faults = crate::FaultControl::default();
    if !first {
        faults.arm("recover.release", "before", 1, crate::FaultAction::Fail);
    }
    let result = restart_or_recover(&stopped, !first, &faults);
    assert_eq!(
        result.is_ok(),
        first,
        "{first} {stop_at} {moved}: {result:?}"
    );
    assert_eq!(faults.fired().len(), usize::from(!first));
    let registered = registered(&stopped, sent);
    assert!(!registered.is_empty());
    assert!(
        registered.iter().all(|(_, _, parent)| *parent == Some(id)),
        "{registered:?}"
    );
    assert_eq!(
        GrainId::of(&stopped.state.lock().unwrap().root),
        registered.last().unwrap().0
    );
    assert_eq!(
        super::release::carrier(&stopped).root,
        stopped.state.lock().unwrap().root
    );
    assert!(stopped.state.lock().unwrap().row.unwrap().epoch > saved_epoch);
    assert_no_pending_cut(&stopped);
    restart_or_recover(&stopped, !first, &crate::FaultControl::default()).unwrap();
    restart_or_recover(&stopped, first, &crate::FaultControl::default()).unwrap();
    assert_eq!(publications(&stopped), 0);
    if moved {
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"f.txt").unwrap(), FOREIGN_CONTENT);
        assert!(
            ready
                .backend_for_test()
                .overlay_path(&handler_path(b"original-link"))
                .is_err()
        );
    }
}

/// A metadata-only cut can finish when its inherited file payload is absent locally.
#[test]
fn unpublished_metadata_cut_reuses_a_cold_base_file() {
    unpublished_metadata_cut_reuses_base(false);
}

/// Renaming an inherited file does not require a local copy of its descriptor.
#[test]
fn unpublished_rename_cut_reuses_a_cold_base_file() {
    unpublished_metadata_cut_reuses_base(true);
}

/// Drops the inherited descriptor after an unanswered cut records one metadata operation.
fn unpublished_metadata_cut_reuses_base(rename: bool) {
    use granary_fuse::OverlayMutation;

    let mut original = handler_path(b"sub");
    original.extend(handler_path(b"g.txt"));
    let renamed = handler_path(b"renamed");
    let file = handler_path(b"f.txt");
    for recover in [false, true] {
        let mut fixture = unchanged_file_sync_with("after_response", |fixture| {
            let backend = fixture.ready.backend_for_test();
            backend
                .overlay_mutate(if rename {
                    OverlayMutation::Rename {
                        from: &original,
                        to: &renamed,
                        no_replace: true,
                    }
                } else {
                    OverlayMutation::Setattr {
                        path: &file,
                        size: None,
                        exec: Some(true),
                    }
                })
                .unwrap();
        });
        let descriptor = fixture
            .mediator()
            .with(|store| {
                let view = store.mount_pin().unwrap();
                let source = crate::verified_grains::VerifiedGrains::new(&view.pin_nodes);
                let entries = crate::writable_store::capture::overlay_base_entries_within(
                    &source,
                    fixture.tree.manifest_root,
                    u64::MAX,
                    &mut |_, _| Ok(()),
                    &|| panic!("expected a supported base entry"),
                )?;
                let path = if rename { &original } else { &file };
                let entry = entries.iter().find(|entry| &entry.path == path).unwrap();
                let crate::OverlayKind::File {
                    content: Some(content),
                } = entry.kind
                else {
                    panic!("expected the inherited file");
                };
                Ok(content)
            })
            .unwrap();
        let stopped = stop(fixture);
        let path = super::residual::object_path(&stopped, descriptor);
        match std::fs::remove_file(&path) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => panic!("{error}"),
        }
        assert!(!path.exists());
        let result = restart_or_recover(&stopped, recover, &crate::FaultControl::default());
        assert!(result.is_ok(), "{recover}: {result:?}");
        assert_eq!(publications(&stopped), 1);
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"f.txt").unwrap(), FILE_CONTENT);
        if rename {
            assert!(ready.backend_for_test().overlay_path(&original).is_err());
            assert_eq!(read_back(&mut ready, b"renamed").unwrap(), FILE_CONTENT);
        } else {
            assert!(
                ready
                    .backend_for_test()
                    .overlay_path(&file)
                    .unwrap()
                    .node
                    .exec
            );
        }
    }
}

/// Clean settlement follows the published head with no additional publication.
#[test]
fn unchanged_sync_recovers_from_a_moved_head() {
    for first in [false, true] {
        for head_kind in ["selected", "equal", "different"] {
            let stopped = stop(unchanged_file_sync("after_response"));
            let rt = runtime();
            if head_kind == "different" {
                let faults = crate::FaultControl::default();
                faults.arm("intent.send", "before", 2, crate::FaultAction::Fail);
                assert!(restart_or_recover(&stopped, !first, &faults).is_err());
                assert_eq!(faults.fired().len(), 1);
                foreign_head(&stopped.tree, &rt);
            } else {
                let mut doc = root::decode_root(&stopped.state.lock().unwrap().root).unwrap();
                if head_kind == "equal" {
                    doc.writer_uuid = *b"foreign-writer!!";
                }
                sign_and_put(&stopped.tree, &rt, doc);
            }
            let before = head(&stopped, &rt);
            for command in [first, !first] {
                let result = restart_or_recover(&stopped, command, &crate::FaultControl::default());
                assert!(result.is_ok(), "{first} {head_kind} {command}: {result:?}");
                assert_eq!(head(&stopped, &rt), before);
                assert_eq!(publications(&stopped), 0);
                let carrier = super::release::carrier(&stopped);
                if !command {
                    assert_eq!(
                        root::decode_root(&carrier.root).unwrap().parent,
                        Some(before.0)
                    );
                }
            }
        }
    }
}

#[test]
fn lost_unchanged_file_sync_retries_after_mount_stops() {
    lost_unchanged_file_sync_crash_cuts(false, "base");
}

#[test]
fn lost_unchanged_file_sync_retries_after_recovery_stops() {
    lost_unchanged_file_sync_crash_cuts(true, "base");
}

#[test]
fn lost_unchanged_file_sync_retries_at_the_selected_head_from_mount() {
    lost_unchanged_file_sync_crash_cuts(false, "selected");
}

#[test]
fn lost_unchanged_file_sync_retries_at_the_selected_head_from_recovery() {
    lost_unchanged_file_sync_crash_cuts(true, "selected");
}

#[test]
fn lost_unchanged_file_sync_retries_at_an_equal_foreign_head_from_mount() {
    lost_unchanged_file_sync_crash_cuts(false, "equal");
}

#[test]
fn lost_unchanged_file_sync_retries_at_an_equal_foreign_head_from_recovery() {
    lost_unchanged_file_sync_crash_cuts(true, "equal");
}

#[test]
fn lost_unchanged_file_sync_retries_at_a_different_foreign_head_from_mount() {
    lost_unchanged_file_sync_crash_cuts(false, "different");
}

#[test]
fn lost_unchanged_file_sync_retries_at_a_different_foreign_head_from_recovery() {
    lost_unchanged_file_sync_crash_cuts(true, "different");
}

#[test]
fn lost_unchanged_file_sync_retries_at_a_later_head_from_mount() {
    lost_unchanged_file_sync_crash_cuts(false, "later");
}

#[test]
fn lost_unchanged_file_sync_retries_at_a_later_head_from_recovery() {
    lost_unchanged_file_sync_crash_cuts(true, "later");
}

/// Retries unchanged-file settlement after ownership, Register, and Release cuts.
fn lost_unchanged_file_sync_crash_cuts(recover: bool, head_kind: &str) {
    for (point, phase, occurrence) in [
        ("intent.evidence", "after", 1),
        ("intent.evidence", "before", 2),
        ("intent.evidence", "after", 2),
        ("intent.selection", "retired", 1),
        ("recover.release", "prepared", 1),
    ] {
        if !recover && point == "recover.release" {
            continue;
        }
        let mut stopped = stop(unchanged_file_sync("after_response"));
        let rt = runtime();
        advance_sync_head(&mut stopped, &rt, head_kind, foreign_head);
        let before = head(&stopped, &runtime());
        let faults = crate::FaultControl::default();
        faults.arm(point, phase, occurrence, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, recover, &faults);
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{head_kind} {point} {phase}: {result:?}, {:?}",
            faults.fired()
        );
        for command in [!recover, recover] {
            let result = restart_or_recover(&stopped, command, &crate::FaultControl::default());
            assert!(
                result.is_ok(),
                "{head_kind} {recover} {point} {phase} {occurrence} {command}: {result:?}"
            );
        }
        assert_eq!(head(&stopped, &runtime()), before);
        assert_eq!(publications(&stopped), 0);
    }
}

/// Opens an existing file without a write and cuts its sync Register.
fn unchanged_file_sync(phase: &'static str) -> EngineMount {
    let fixture = unchanged_file_sync_with(phase, |_| ());
    if phase == "after_response" {
        let doc = root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
        assert_eq!(doc.manifest_root, fixture.tree.manifest_root);
    }
    fixture
}

/// Cuts the sync of an unchanged file after arranging other namespace work.
fn unchanged_file_sync_with(
    phase: &'static str,
    edit: impl FnOnce(&mut EngineMount),
) -> EngineMount {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    edit(&mut fixture);
    let file = fixture
        .ready
        .backend_for_test()
        .overlay_open(&handler_path(b"f.txt"))
        .unwrap()
        .unwrap();
    fixture.state.lock().unwrap().ownership_strict = true;
    cut_file_sync(&mut fixture, file, phase);
    fixture
        .ready
        .backend_for_test()
        .overlay_close(file)
        .unwrap();
    let selected = root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
    let (base_id, _) = root_doc(&fixture.tree, &runtime(), fixture.tree.seq);
    if phase == "after_response" {
        assert_eq!(selected.parent, Some(base_id));
    }
    fixture
}

#[test]
fn unchanged_file_sync_does_not_discard_a_deletion_in_its_cut() {
    unchanged_file_sync_preserves_namespace_change(false);
}

#[test]
fn unchanged_file_sync_does_not_discard_a_rename_in_its_cut() {
    unchanged_file_sync_preserves_namespace_change(true);
}

/// Publishes the one namespace edit captured by the unanswered sync of an unchanged file.
fn unchanged_file_sync_preserves_namespace_change(rename: bool) {
    use granary_fuse::OverlayMutation;

    for recover in [false, true] {
        let stopped = stop(unchanged_file_sync_with("after_response", |fixture| {
            let original = handler_path(b"original-link");
            let renamed = handler_path(b"renamed-link");
            fixture
                .ready
                .backend_for_test()
                .overlay_mutate(if rename {
                    OverlayMutation::Rename {
                        from: &original,
                        to: &renamed,
                        no_replace: true,
                    }
                } else {
                    OverlayMutation::Remove {
                        path: &original,
                        directory: false,
                    }
                })
                .unwrap();
        }));
        let doc = root::decode_root(&stopped.state.lock().unwrap().root).unwrap();
        assert_ne!(doc.manifest_root, stopped.tree.manifest_root);
        restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        let backend = ready.backend_for_test();
        assert_eq!(
            publications(&stopped),
            1,
            "the namespace edit requires publication"
        );
        assert!(
            backend
                .overlay_path(&handler_path(b"original-link"))
                .is_err()
        );
        if rename {
            assert!(backend.overlay_path(&handler_path(b"renamed-link")).is_ok());
        }
    }
}

/// An older exactly published clean selection shares the finish deadline.
#[test]
fn lost_unchanged_file_sync_history_obeys_the_deadline() {
    lost_unchanged_file_sync_history_deadline(false, 2);
}

#[test]
fn recover_unchanged_file_sync_history_obeys_the_deadline() {
    lost_unchanged_file_sync_history_deadline(true, 2);
}

#[test]
fn lost_unchanged_file_sync_budgets_a_300_version_history() {
    lost_unchanged_file_sync_history_deadline(false, 300);
}

/// A corrupt copy of the authenticated head does not invalidate remote history.
#[test]
fn unchanged_sync_uses_verified_head_bytes() {
    for first in [false, true] {
        let fixture = unchanged_file_sync("after_response");
        let bytes = fixture.state.lock().unwrap().root.clone();
        sign_and_put(
            &fixture.tree,
            &runtime(),
            root::decode_root(&bytes).unwrap(),
        );
        let stopped = stop(fixture);
        let local = super::residual::object_path(&stopped, GrainId::of(&bytes));
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        std::fs::write(local, b"damaged local root").unwrap();
        for command in [first, !first] {
            restart_or_recover(&stopped, command, &crate::FaultControl::default()).unwrap();
        }
        assert_eq!(publications(&stopped), 0);
    }
}

/// Both entry points can reach the deadline without changing the selection.
fn lost_unchanged_file_sync_history_deadline(recover: bool, versions: u64) {
    let fixture = unchanged_file_sync("after_response");
    let selected = root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
    let rt = runtime();
    let selected_seq = sign_and_put(&fixture.tree, &rt, selected);
    let stopped = stop(fixture);
    let (parent, manifest) = {
        let (id, doc) = root_doc(&stopped.tree, &rt, selected_seq);
        (id, doc.manifest_root)
    };
    publish_unchanged_descendants(
        &stopped,
        &rt,
        parent,
        manifest,
        selected_seq + 1..=selected_seq + versions,
    );
    let delay = crate::sync::DEFAULT_SHUTDOWN_BOUND * 2 / 3;
    stopped
        .state
        .lock()
        .unwrap()
        .numbered_root_delay
        .extend([(selected_seq, delay), (selected_seq + 1, delay)]);
    let before = counted(&stopped);
    let run = |explicit| {
        if explicit {
            super::recovery::recover_with_paused_finish_delays(
                &stopped,
                Default::default(),
                134_217_728,
            )
            .0
            .map(|_| ())
            .map_err(|error| error.to_string())
        } else {
            restart_paused(&stopped, &Events::default())
                .map(|_| ())
                .map_err(|error| error.to_string())
        }
    };
    let result = run(recover);
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("SyncDeadline")),
        "{result:?}"
    );
    assert_only_ownership_requests(&stopped, before);
    assert!(owes_selection_proof(&stopped));
    run(!recover).unwrap();
    assert_no_pending_cut(&stopped);
    stopped.state.lock().unwrap().numbered_root_delay.clear();
    run(recover).unwrap();
    assert_eq!(publications(&stopped), 0);
}

/// Publishes signed descendants with the selected version's manifest and real sheaves.
fn publish_unchanged_descendants(
    stopped: &Stopped,
    rt: &tokio::runtime::Runtime,
    mut parent: GrainId,
    manifest: GrainId,
    sequences: std::ops::RangeInclusive<u64>,
) {
    let store = Store::open(&stopped.paths.store).unwrap();
    let tree = &stopped.tree;
    let identity = WriterIdentity::from_bytes(*b"foreign-writer!!");
    let mut sizes = std::collections::BTreeSet::new();
    for seq in sequences {
        let prepared = rt
            .block_on(crate::publish::prepare_from_manifest(
                &tree.remote,
                &store,
                manifest,
                crate::HarvestStats::default(),
                &tree.volume,
                &tree.key,
                &identity,
                stamp(),
                Policy::default(),
            ))
            .unwrap();
        let doc = root::decode_root(&prepared.root_bytes).unwrap();
        assert_eq!((doc.seq, doc.parent), (seq, Some(parent)));
        parent = GrainId::of(&prepared.root_bytes);
        sizes.insert(prepared.root_bytes.len());
        rt.block_on(
            tree.remote
                .put_root(tree.volume.as_str(), seq, prepared.root_bytes),
        )
        .unwrap();
    }
    eprintln!("signed descendant lengths in bytes {sizes:?}");
}
