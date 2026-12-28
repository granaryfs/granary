// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A live receipt for the pre-cut base cannot authorize changes to the saved journal.
#[test]
fn lost_sync_refuses_a_pre_cut_selection() {
    for damage in ["intact", "missing", "damaged"] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create(fixture.ready.backend_for_test(), "previous", DIRTY);
        let lane = fixture.construct(60).unwrap();
        assert!(landed(&fixture.drive(&lane, 65)));
        fixture.tree.seq = remote_seq(&fixture.tree, &runtime());
        let mut fixture = EngineMount::with_tree(Paths::new(), stop(fixture).tree);
        cut_saved_file_sync(&mut fixture, "after_response");
        fixture
            .mediator()
            .with(|store| store.phase_for_test(Phase::Fenced))
            .unwrap();
        let stopped = stop(fixture);
        let (id, _) = root_doc(&stopped.tree, &runtime(), stopped.tree.seq);
        let bytes = runtime()
            .block_on(
                stopped
                    .tree
                    .remote
                    .get_root(stopped.tree.volume.as_str(), stopped.tree.seq),
            )
            .unwrap()
            .unwrap();
        {
            let mut authority = stopped.state.lock().unwrap();
            authority.cursor += 1;
            let epoch = authority.cursor;
            let row = authority.row.as_mut().unwrap();
            row.epoch = epoch;
            row.state = ReceiptState::Live {
                prepared_root_id: id,
            };
            authority.root = bytes;
        }
        let mount = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &mount);
        let stage = std::fs::read_dir(area.join("staging"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        match damage {
            "missing" => std::fs::remove_file(stage).unwrap(),
            "damaged" => std::fs::write(stage, b"damaged stage").unwrap(),
            _ => (),
        }
        let journal = std::fs::read(area.join("journal")).unwrap();
        let staging = captured_staging(&stopped.paths, &mount);
        assert_local_proof_reason(&stopped, "selected-root-no-matching-request");
        let before = counted(&stopped);
        let result =
            restart_or_recover(&stopped, false, &crate::FaultControl::default()).unwrap_err();
        assert!(
            result.contains("selected-root-no-matching-request"),
            "{damage}: {result}"
        );
        assert_only_ownership_requests(&stopped, before);
        assert_eq!(std::fs::read(area.join("journal")).unwrap(), journal);
        assert_eq!(captured_staging(&stopped.paths, &mount), staging);
    }
}

/// A missing base directory alone can be fetched without losing the selected files.
#[test]
fn selection_replays_with_only_the_base_directory_missing() {
    for published in [false, true] {
        for first in [false, true] {
            let mut fixture = checkpoint_before_lost_sync();
            cut_saved_file_sync(&mut fixture, "after_response");
            let selected = root::decode_root(&fixture.state.lock().unwrap().root).unwrap();
            if published {
                sign_and_put(&fixture.tree, &runtime(), selected.clone());
            }
            let stopped = stop(fixture);
            let (_, base) = root_doc(&stopped.tree, &runtime(), stopped.tree.seq);
            assert_ne!(base.manifest_root, selected.manifest_root);
            let object = super::residual::object_path(&stopped, base.manifest_root);
            if object.exists() {
                std::fs::remove_file(&object).unwrap();
            }
            assert!(!object.exists());
            for command in [first, !first] {
                restart_or_recover(&stopped, command, &crate::FaultControl::default()).unwrap();
            }
            let mut ready = restart(&stopped, &Events::default()).unwrap();
            assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
            assert_eq!(read_back(&mut ready, b"checkpoint").unwrap(), b"checkpoint");
            assert_eq!(publications(&stopped), usize::from(!published));
        }
    }
}

/// A damaged checkpoint of an unpublished selection retains its original bytes.
#[test]
fn unpublished_selection_preserves_a_damaged_checkpoint_descriptor() {
    let mut fixture = checkpoint_before_lost_sync();
    cut_saved_file_sync(&mut fixture, "after_response");
    let stopped = stop(fixture);
    let mount = input(&stopped.tree, &stopped.paths);
    let (_, records) = captured_records(&stopped.paths, &mount);
    let object = super::residual::object_path(&stopped, checkpoint_descriptor(&records));
    std::fs::remove_file(&object).unwrap();
    std::fs::write(&object, b"damaged descriptor").unwrap();
    let before = counted(&stopped);
    let result = restart_or_recover(&stopped, false, &crate::FaultControl::default()).unwrap_err();
    assert!(result.contains("selected-root-content-damaged"), "{result}");
    assert_local_proof_reason(&stopped, "selected-root-content-damaged");
    assert_eq!(std::fs::read(object).unwrap(), b"damaged descriptor");
    assert_only_ownership_requests(&stopped, before);
}

/// Damage to a cut checkpoint takes precedence over another stage's missing bytes.
#[test]
fn unpublished_cut_reports_damage_beside_missing_staging() {
    let mut fixture = checkpoint_before_lost_sync();
    cut_saved_file_sync(&mut fixture, "after_response");
    let stopped = stop(fixture);
    let mount = input(&stopped.tree, &stopped.paths);
    let (_, records) = captured_records(&stopped.paths, &mount);
    let object = super::residual::object_path(&stopped, checkpoint_descriptor(&records));
    std::fs::remove_file(&object).unwrap();
    std::fs::write(&object, b"damaged descriptor").unwrap();
    let saved = records
        .iter()
        .rev()
        .find_map(|record| match record {
            Record::WriteExtent { stage_id, .. } => Some(*stage_id),
            _ => None,
        })
        .unwrap();
    std::fs::remove_file(stage_path(&stopped, saved)).unwrap();
    assert_local_proof_reason(&stopped, "selected-root-content-damaged");
    assert_eq!(std::fs::read(object).unwrap(), b"damaged descriptor");
}

/// Handoff cannot rely on a cut-stage rollback first planned by its own replay.
#[test]
fn handoff_refuses_a_new_cut_stage_rollback() {
    let stopped = suffix_write_store(true, |_| (), |_| ());
    let faults = crate::FaultControl::default();
    faults.arm("intent.selection", "retired", 1, crate::FaultAction::Fail);
    assert!(restart_or_recover(&stopped, false, &faults).is_err());
    assert_eq!(faults.fired().len(), 1);
    let mount = input(&stopped.tree, &stopped.paths);
    let (header, records) = captured_records(&stopped.paths, &mount);
    assert!(
        !records
            .iter()
            .any(|record| matches!(record, Record::StageRollback { .. }))
    );
    let store = super::recovery::local_store(&stopped);
    assert!(store.has_recovery_handoff_prefix(header.base_seq));
    drop(store);
    shorten_stage(&stopped, checkpoint_stage(&records));
    let before = counted(&stopped);
    let refusal = recover_stopped(&stopped, crate::FaultControl::default()).unwrap_err();
    assert!(
        matches!(
            refusal,
            crate::RecoveryCommandError::JournalBlocked {
                reason: "selected-root-content-missing"
            }
        ),
        "{refusal:?}"
    );
    assert_only_ownership_requests(&stopped, before);
}

/// An interrupted repair reports its own failure once the proved rollback is durable.
#[test]
fn suffix_rollback_repair_failure_keeps_its_ordinary_error() {
    let stopped = suffix_rollback_store(true);
    let faults = crate::FaultControl::default();
    faults.arm("overlay.stage.write", "before", 1, crate::FaultAction::Fail);
    let result = recover_stopped(&stopped, faults.clone()).unwrap_err();
    assert_eq!(faults.fired().len(), 1);
    assert!(
        !matches!(result, crate::RecoveryCommandError::JournalBlocked { reason } if reason.starts_with("selected-root-")),
        "{result:?}"
    );
    let (_, records) = captured_records(&stopped.paths, &input(&stopped.tree, &stopped.paths));
    assert!(
        records
            .iter()
            .any(|record| matches!(record, Record::StageRollback { .. }))
    );
    assert_suffix_rollback(&stopped, false, None, stopped.tree.seq + 2);
}

/// A dirty published cut can use verified numbered roots despite corrupt local copies.
#[test]
fn dirty_published_cut_uses_verified_history() {
    for recover in [false, true] {
        let fixture = lost_sync_answer();
        let selected = fixture.state.lock().unwrap().root.clone();
        let rt = runtime();
        let doc = root::decode_root(&selected).unwrap();
        let parent = doc.parent.unwrap();
        sign_and_put(&fixture.tree, &rt, doc);
        let stopped = stop(fixture);
        for id in [GrainId::of(&selected), parent] {
            let path = super::residual::object_path(&stopped, id);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            if path.exists() {
                std::fs::remove_file(&path).unwrap();
            }
            std::fs::write(path, b"corrupt local root").unwrap();
        }
        restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
        assert_eq!(publications(&stopped), 0);
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
    }
}

/// Published repair refuses a corrupt response for the checkpoint grain without storing it.
#[test]
fn published_repair_refuses_bad_checkpoint_bytes() {
    let mut fixture = checkpoint_before_lost_sync();
    fixture
        .mediator()
        .with(|store| {
            store
                .recovery_store()
                .put(&GrainId::of(FILE_CONTENT), FILE_CONTENT)
                .unwrap();
            for (id, bytes) in &store.mount_pin().unwrap().pin_nodes {
                store.recovery_store().put(id, bytes).unwrap();
            }
            Ok(())
        })
        .unwrap();
    cut_saved_file_sync(&mut fixture, "after_response");
    let selected = fixture.state.lock().unwrap().root.clone();
    let doc = root::decode_root(&selected).unwrap();
    let rt = runtime();
    let keys = granary_store::crypto::TrustedKeys::new([*fixture.tree.key.public_key()]).unwrap();
    sign_and_put(&fixture.tree, &rt, doc.clone());
    let state = rt
        .block_on(crate::publish::state_from_head(
            &fixture.tree.remote,
            &fixture.tree.volume,
            doc.seq,
            &selected,
            &keys,
        ))
        .unwrap();
    let stopped = stop(fixture);
    let missing = GrainId::of(b"checkpoint");
    let path = super::residual::object_path(&stopped, missing);
    std::fs::remove_file(&path).unwrap();
    let before = counted(&stopped);
    {
        let mut authority = stopped.state.lock().unwrap();
        authority.ranges.clear();
        authority.next_range_fault = Some(crate::overlay_test_support::RangeFault::Corrupt);
    }
    let refusal = recover_stopped(&stopped, crate::FaultControl::default()).unwrap_err();
    let authority = stopped.state.lock().unwrap();
    assert_eq!(
        ids_read(&authority.ranges, &state.known, &state.bins).first(),
        Some(&missing),
        "{refusal:?}",
    );
    drop(authority);
    assert!(!path.exists());
    assert_only_ownership_requests(&stopped, before);
    restart_or_recover(&stopped, true, &crate::FaultControl::default()).unwrap();
    assert_eq!(std::fs::read(path).unwrap(), b"checkpoint");
}

/// A size-changing truncate is payload work between a checkpoint and a cut.
#[test]
fn published_cut_refuses_a_rollback_past_an_intervening_truncate() {
    let stopped = suffix_rollback_store_with(
        true,
        |fixture| {
            fixture
                .ready
                .backend_for_test()
                .overlay_mutate(granary_fuse::OverlayMutation::Setattr {
                    path: &handler_path(b"checkpoint"),
                    size: Some(4),
                    exec: None,
                })
                .unwrap();
        },
        |_| (),
    );
    assert_local_proof_reason(&stopped, "selected-root-content-missing");
}
