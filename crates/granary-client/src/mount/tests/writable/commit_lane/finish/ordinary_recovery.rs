// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_core::intent::{self, OwnershipMode, ReceiptState};
use granary_core::root::{self, RootSig};

#[test]
fn restart_selects_authority_accepted_ordinary_generation_before_takeover() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let state = fixture.state.clone();
    let mediator = fixture.mediator();
    let retained_root = mediator
        .with(|local| Ok(local.snapshot().root.clone()))
        .unwrap();
    let clock = Time(state.clone());
    let request = mediator
        .with(|local| local.prepare_registration(&retained_root, vec![], &clock, |_, _| true))
        .unwrap();
    mediator
        .with(|local| local.dispatch(&request, &clock))
        .unwrap();
    let recorded =
        intent::decode_register(request.bytes(), &fixture.tree.volume, |_, _| true).unwrap();
    {
        let mut authority = state.lock().unwrap();
        let mut row = authority.row.unwrap();
        row.generation = recorded.generation;
        row.state = ReceiptState::Live {
            prepared_root_id: recorded.root_id(),
        };
        authority.row = Some(row);
        authority.root = recorded.root.to_vec();
        authority.ownership_strict = true;
    }
    drop(mediator);
    let stopped = stop(fixture);
    let before = sends(&stopped);
    let result = restart(&stopped, &Events::default());
    let ownership: Vec<_> = stopped.state.lock().unwrap().sends[before..]
        .iter()
        .filter_map(|body| intent::decode_ownership(body).ok())
        .collect();
    assert_eq!(
        ownership.len(),
        1,
        "restart result: {:?}",
        result.as_ref().err()
    );
    assert!(matches!(
        ownership[0].mode,
        OwnershipMode::Takeover { generation, .. } if generation == recorded.generation
    ));
    assert!(
        result.is_ok(),
        "clean-journal restart must recover: {:?}",
        result.err()
    );
}

fn selected_pending_dirty_fixture(novel_tree: bool) -> Stopped {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    {
        let mediator = fixture.mediator();
        let (base_id, mut doc) = root_doc(&fixture.tree, &fixture.runtime, fixture.tree.seq);
        doc.seq += 1;
        doc.parent = Some(base_id);
        doc.writer_uuid = mediator.with(|local| Ok(local.writer_uuid())).unwrap();
        if novel_tree {
            doc.manifest_root = GrainId::of(b"unpublished selected manifest");
        }
        doc.sigs.clear();
        doc.sigs.push(RootSig {
            key_id: fixture.tree.key.key_id(),
            sig: fixture
                .tree
                .key
                .sign(&root::signing_prefix_of(&doc).unwrap()),
        });
        let selected = root::encode_root(&doc).unwrap();
        let clock = Time(fixture.state.clone());
        let request = mediator
            .with(|local| local.prepare_registration(&selected, vec![], &clock, |_, _| true))
            .unwrap();
        mediator
            .with(|local| local.dispatch(&request, &clock))
            .unwrap();
        let recorded =
            intent::decode_register(request.bytes(), &fixture.tree.volume, |_, _| true).unwrap();
        let mut authority = fixture.state.lock().unwrap();
        let mut row = authority.row.unwrap();
        row.generation = recorded.generation;
        row.state = ReceiptState::Live {
            prepared_root_id: recorded.root_id(),
        };
        authority.row = Some(row);
        authority.root = selected;
        authority.ownership_strict = true;
    }
    stop(fixture)
}

#[test]
fn dirty_restart_cannot_register_an_unpublished_selected_pending_root() {
    let stopped = selected_pending_dirty_fixture(true);
    let before = sends(&stopped);
    let result = restart(&stopped, &Events::default());
    assert!(result.is_err(), "unpublished selected root must refuse");
    assert_eq!(registered(&stopped, before), Vec::new());
    assert_eq!(publications(&stopped), 0);
    let before_retry = sends(&stopped);
    let retry = restart(&stopped, &Events::default());
    assert!(retry.is_err(), "a later restart must still owe proof");
    assert!(registered(&stopped, before_retry).is_empty());
    assert_eq!(publications(&stopped), 0);
}

#[test]
fn explicit_recovery_refuses_unpublished_selected_pending_root() {
    let stopped = selected_pending_dirty_fixture(true);
    let writer = stopped.state.lock().unwrap().row.unwrap().writer;
    let before = sends(&stopped);
    let result = recover_stopped_with_ack(&stopped, crate::FaultControl::default(), Some(writer));
    assert!(
        stopped.state.lock().unwrap().sends[before..]
            .iter()
            .any(|body| intent::decode_ownership(body).is_ok())
    );
    assert_eq!(
        result.err().map(|error| error.to_string()),
        Some("intent refused: RecoveryJournalBlocked".to_owned())
    );
    assert!(registered(&stopped, before).is_empty());
    assert_eq!(publications(&stopped), 0);
}

#[test]
fn newer_epoch_with_ordinary_pending_reaches_authority_fence() {
    for explicit in [false, true] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let mediator = fixture.mediator();
        let current = mediator
            .with(|store| Ok(intent::decode_receipt(&store.snapshot().current).unwrap()))
            .unwrap();
        let root = mediator
            .with(|store| Ok(store.snapshot().root.clone()))
            .unwrap();
        let clock = Time(fixture.state.clone());
        let pending = mediator
            .with(|store| store.prepare_registration(&root, vec![], &clock, |_, _| true))
            .unwrap();
        mediator
            .with(|store| store.dispatch(&pending, &clock))
            .unwrap();
        {
            let mut authority = fixture.state.lock().unwrap();
            authority.row.as_mut().unwrap().epoch += 1;
            authority.cursor = authority.row.unwrap().epoch;
            authority.ownership_strict = true;
        }
        drop(mediator);
        let stopped = stop(fixture);
        let before = sends(&stopped);
        let refused = if explicit {
            recover_stopped_with_ack(
                &stopped,
                crate::FaultControl::default(),
                Some(current.writer),
            )
            .is_err()
        } else {
            restart(&stopped, &Events::default()).is_err()
        };
        let ownership: Vec<_> = stopped.state.lock().unwrap().sends[before..]
            .iter()
            .filter_map(|body| intent::decode_ownership(body).ok())
            .collect();
        assert!(ownership.iter().any(|request| {
        matches!(request.mode, OwnershipMode::Takeover { expected_epoch, .. } if expected_epoch == current.epoch)
    }));
        assert!(refused, "explicit={explicit}");
        assert!(registered(&stopped, before).is_empty());
    }
}

#[test]
fn explicit_recovery_of_absent_row_judges_the_old_takeover() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let mediator = fixture.mediator();
    let current = mediator
        .with(|store| Ok(intent::decode_receipt(&store.snapshot().current).unwrap()))
        .unwrap();
    let root = mediator
        .with(|store| Ok(store.snapshot().root.clone()))
        .unwrap();
    let clock = Time(fixture.state.clone());
    let pending = mediator
        .with(|store| store.prepare_registration(&root, vec![], &clock, |_, _| true))
        .unwrap();
    mediator
        .with(|store| store.dispatch(&pending, &clock))
        .unwrap();
    {
        let mut authority = fixture.state.lock().unwrap();
        authority.row = None;
        authority.root.clear();
        authority.ownership_strict = true;
    }
    drop(mediator);
    let stopped = stop(fixture);
    let before = sends(&stopped);
    let result = recover_stopped_with_ack(
        &stopped,
        crate::FaultControl::default(),
        Some(current.writer),
    );
    assert!(result.is_err());
    assert!(stopped.state.lock().unwrap().sends[before..]
        .iter()
        .filter_map(|body| intent::decode_ownership(body).ok())
        .any(|request| matches!(request.mode, OwnershipMode::Takeover { expected_epoch, .. } if expected_epoch == current.epoch)));
    assert!(registered(&stopped, before).is_empty());
}

#[test]
fn dirty_restart_can_finish_a_selected_root_equal_to_authenticated_base() {
    let stopped = selected_pending_dirty_fixture(false);
    let before = sends(&stopped);
    let mut result = restart(&stopped, &Events::default());
    assert!(
        result.is_ok(),
        "base-equivalent selected root: {:?}",
        result.as_ref().err()
    );
    assert_eq!(
        read_back(result.as_mut().unwrap(), b"a"),
        Ok(DIRTY.to_vec())
    );
    assert!(!registered(&stopped, before).is_empty());
    assert_eq!(publications(&stopped), 1);
}

#[test]
fn accepted_registration_after_proved_base_resumes_across_another_restart() {
    let stopped = selected_pending_dirty_fixture(false);
    stopped.state.lock().unwrap().backend_registration_once = true;
    let before = sends(&stopped);
    let first = restart(&stopped, &Events::default());
    assert_eq!(
        first.err().map(|error| error.to_string()),
        Some("IntentBackendDisagreement".to_owned())
    );
    assert!(!registered(&stopped, before).is_empty());
    let local = super::recovery::local_store(&stopped);
    assert!(!local.has_selected_ordinary_recovery_evidence());
    drop(local);

    let mut resumed = restart(&stopped, &Events::default());
    assert!(
        resumed.is_ok(),
        "second restart: {:?}",
        resumed.as_ref().err()
    );
    assert_eq!(
        read_back(resumed.as_mut().unwrap(), b"a"),
        Ok(DIRTY.to_vec())
    );
    assert_eq!(publications(&stopped), 1);
}

#[test]
fn changed_takeover_rechecks_only_a_strictly_higher_retained_generation() {
    for (race, succeeds) in [(vec![0usize], true), (vec![1], true), (vec![0, 1], false)] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let state = fixture.state.clone();
        let mediator = fixture.mediator();
        let root = mediator
            .with(|local| Ok(local.snapshot().root.clone()))
            .unwrap();
        let current = mediator
            .with(|local| Ok(intent::decode_receipt(&local.snapshot().current).unwrap()))
            .unwrap();
        let clock = Time(state.clone());
        let mut generations = Vec::new();
        for _ in 0..2 {
            let request = mediator
                .with(|local| local.prepare_registration(&root, vec![], &clock, |_, _| true))
                .unwrap();
            mediator
                .with(|local| local.dispatch(&request, &clock))
                .unwrap();
            generations.push(
                intent::decode_register(request.bytes(), &fixture.tree.volume, |_, _| true)
                    .unwrap()
                    .generation,
            );
        }
        {
            let mut authority = state.lock().unwrap();
            authority.ownership_strict = true;
            authority.takeover_race_rows = race
                .iter()
                .map(|index| (generations[*index], root.clone()))
                .collect();
        }
        drop(mediator);
        let stopped = stop(fixture);
        let before = sends(&stopped);
        let result = restart(&stopped, &Events::default());
        let ownership: Vec<_> = stopped.state.lock().unwrap().sends[before..]
            .iter()
            .filter_map(|body| intent::decode_ownership(body).ok())
            .collect();
        let expected = [current.generation, generations[race[0]]];
        let selected: Vec<_> = ownership
            .iter()
            .filter_map(|request| match request.mode {
                OwnershipMode::Takeover { generation, .. } => Some(generation),
                OwnershipMode::Acquire { .. } => None,
            })
            .collect();
        assert_eq!(
            selected,
            expected,
            "race={race:?}: {:?}",
            result.as_ref().err()
        );
        assert_eq!(
            result.is_ok(),
            succeeds,
            "race={race:?}: {:?}",
            result.as_ref().err()
        );
        if !succeeds {
            let before_recovery = sends(&stopped);
            assert!(recover_stopped(&stopped, crate::FaultControl::default()).is_err());
            assert_eq!(sends(&stopped), before_recovery);
            let writer = stopped.state.lock().unwrap().row.unwrap().writer;
            let recovery =
                recover_stopped_with_ack(&stopped, crate::FaultControl::default(), Some(writer));
            let selected: Vec<_> = stopped.state.lock().unwrap().sends[before_recovery..]
                .iter()
                .filter_map(|body| intent::decode_ownership(body).ok())
                .filter_map(|request| match request.mode {
                    OwnershipMode::Takeover { generation, .. } => Some(generation),
                    OwnershipMode::Acquire { .. } => None,
                })
                .collect();
            assert_eq!(selected.first(), Some(&generations[1]), "{recovery:?}");
        }
    }
}

#[test]
fn judged_ordinary_backend_fails_live_sync_and_clears_its_capture() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    dirty(&mut fixture);
    fixture.state.lock().unwrap().backend_registration_once = true;
    let before = fixture.registrations();
    let result = fixture.sync_tree();
    assert_eq!(
        result.err().map(|error| error.to_string()),
        Some("intent refused: IntentBackendDisagreement".to_owned())
    );
    assert_eq!(fixture.registrations(), before + 1);
    let pending = fixture
        .mediator()
        .with(|local| {
            Ok(local
                .snapshot()
                .pending
                .iter()
                .find(|pending| {
                    pending.operation == granary_core::overlay_ownership::Operation::Register
                        && !pending.terminal
                })
                .cloned())
        })
        .unwrap()
        .expect("the exact network request remains unresolved");
    assert!(!pending.answered);
    assert!(pending.context.is_empty(), "the live caller must be failed");
}

#[test]
fn absent_takeover_with_ordinary_register_never_falls_through_to_acquire() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let state = fixture.state.clone();
    let mediator = fixture.mediator();
    let root = mediator
        .with(|local| Ok(local.snapshot().root.clone()))
        .unwrap();
    let clock = Time(state.clone());
    let request = mediator
        .with(|local| local.prepare_registration(&root, vec![], &clock, |_, _| true))
        .unwrap();
    mediator
        .with(|local| local.dispatch(&request, &clock))
        .unwrap();
    {
        let mut authority = state.lock().unwrap();
        authority.ownership_strict = true;
        authority.takeover_absent_once = true;
    }
    drop(mediator);
    let stopped = stop(fixture);
    let before = sends(&stopped);
    let result = restart(&stopped, &Events::default());
    assert!(result.is_err());
    let ownership: Vec<_> = stopped.state.lock().unwrap().sends[before..]
        .iter()
        .filter_map(|body| intent::decode_ownership(body).ok())
        .collect();
    assert_eq!(ownership.len(), 1, "{:?}", result.as_ref().err());
    assert!(matches!(ownership[0].mode, OwnershipMode::Takeover { .. }));
    assert!(registered(&stopped, before).is_empty());
}

#[test]
fn clean_restart_fails_reopened_capture_before_new_engine_attachment() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let state = fixture.state.clone();
    let mediator = fixture.mediator();
    let root = mediator
        .with(|local| Ok(local.snapshot().root.clone()))
        .unwrap();
    let clock = Time(state.clone());
    let request = mediator
        .with(|local| local.prepare_registration(&root, vec![1; 24], &clock, |_, _| true))
        .unwrap();
    mediator
        .with(|local| local.dispatch(&request, &clock))
        .unwrap();
    assert_eq!(
        mediator
            .with(|local| {
                Ok(local
                    .snapshot()
                    .pending
                    .iter()
                    .find(|pending| pending.body == request.bytes())
                    .unwrap()
                    .context
                    .len())
            })
            .unwrap(),
        24
    );
    let recorded =
        intent::decode_register(request.bytes(), &fixture.tree.volume, |_, _| true).unwrap();
    {
        let mut authority = state.lock().unwrap();
        let mut row = authority.row.unwrap();
        row.generation = recorded.generation;
        row.state = ReceiptState::Live {
            prepared_root_id: recorded.root_id(),
        };
        authority.row = Some(row);
        authority.root = root;
        authority.ownership_strict = true;
    }
    drop(mediator);
    let stopped = stop(fixture);
    let held = super::recovery::local_store(&stopped);
    assert_eq!(
        held.snapshot()
            .pending
            .iter()
            .find(|pending| pending.body == request.bytes())
            .unwrap()
            .context
            .len(),
        24
    );
    drop(held);
    let mut ready = restart(&stopped, &Events::default()).unwrap();
    let contexts = ready
        .backend_for_test()
        .shared_mediator()
        .with(|local| {
            Ok(local
                .snapshot()
                .pending
                .iter()
                .filter(|pending| !pending.context.is_empty())
                .count())
        })
        .unwrap();
    assert_eq!(contexts, 0);
}
