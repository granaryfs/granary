// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Restarts of stopped mounts whose content is already published. The start
//! settles what they still owe and publishes nothing new for that content.

use super::*;

pub(super) fn register_unpublished(fixture: &mut EngineMount, seq: u64) -> Vec<u8> {
    let published = fixture
        .runtime
        .block_on(remote_handle(&fixture.tree.mem).get_root(fixture.tree.volume.as_str(), seq))
        .unwrap()
        .unwrap();
    let doc = root::decode_root(&published).unwrap();
    let seq = doc.seq + 1;
    let prepared =
        super::carry_forward::signed(&fixture.tree.key, doc, seq, Some(GrainId::of(&published)));
    super::carry_forward::plant_registered_root(
        &mut fixture.ready,
        &fixture.state,
        prepared.clone(),
    );
    prepared
}

pub(super) fn semantic_clean_fixture(unpublished: bool) -> Stopped {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let _object = fixture
        .ready
        .backend_for_test()
        .overlay_open(&handler_path(b"a"))
        .unwrap()
        .unwrap();
    let mut selected = None;
    let (cut, stopped) = shut_down(
        fixture,
        crate::sync::DEFAULT_SHUTDOWN_BOUND,
        |fixture, cut| {
            if !unpublished {
                return;
            }
            let Outcome::Committed(seq) = cut else {
                panic!("premise: semantic-clean fixture shutdown committed: {cut:?}");
            };
            selected = Some(register_unpublished(fixture, seq));
        },
    );
    let input = input(&stopped.tree, &stopped.paths);
    if let Some(selected) = selected {
        let mut store = Store::open(&stopped.paths.store).unwrap();
        let retained = store
            .publications(input.euid)
            .unwrap()
            .load(input.scope.as_ref().unwrap(), &input.volume)
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                retained.is_complete(),
                retained.frozen.initial_root != selected,
                stopped.state.lock().unwrap().root == selected,
            ),
            (true, true, true),
            "premise: older Complete R beside unpublished selected P"
        );
    }
    semantic_history(stopped, cut)
}

pub(super) fn semantic_history(stopped: Stopped, cut: Outcome) -> Stopped {
    let input = input(&stopped.tree, &stopped.paths);
    let (header, mut records) = captured_records(&stopped.paths, &input);
    let stage = records.iter().find_map(|record| match record {
        Record::StageBind { stage_id, .. } => Some(*stage_id),
        _ => None,
    });
    assert_eq!(
        (cut, stage),
        (Outcome::Committed(2), Some(1)),
        "{records:?}"
    );
    records.push(Record::Truncate {
        stage_id: stage.unwrap(),
        new_size: DIRTY.len() as u64,
    });
    let area = overlay_area(&stopped.paths, &input);
    std::fs::write(
        area.join("journal"),
        journal::encode_journal(&header, &records).unwrap(),
    )
    .unwrap();
    stopped
}

fn check_semantic_clean_history(debts: &[&'static str]) {
    use crate::writable_store::sync_engine::FINISH_DEBT;
    let mut cases = 0;
    for &debt in debts {
        let stopped = semantic_clean_fixture(true);
        let input = input(&stopped.tree, &stopped.paths);
        let area = overlay_area(&stopped.paths, &input);
        let before = evidence(&stopped.paths, &stopped.tree);
        FINISH_DEBT.set(debt);
        let events = Events::default();
        let mut result = restart(&stopped, &events);
        FINISH_DEBT.set("");
        let mut io = OverlayDisk::new(&stopped.paths.store, input.euid);
        let journal_clean = crate::overlay_store::journal_condition(&mut io, &area)
            .unwrap()
            .unwrap()
            .1;
        let bytes = result.as_mut().ok().map(|ready| read_back(ready, b"a"));
        if debt.is_empty() {
            assert_eq!(
                (
                    outcome(&result),
                    journal_clean,
                    publications(&stopped),
                    bytes,
                    start_endings(&events)
                ),
                (
                    "Ok",
                    true,
                    1,
                    Some(Ok(DIRTY.to_vec())),
                    clean(stopped.tree.seq + 1)
                ),
                "{debt}: {:?}",
                result.as_ref().err()
            );
        } else {
            assert_eq!(
                (
                    outcome(&result),
                    journal_clean,
                    publications(&stopped),
                    evidence(&stopped.paths, &stopped.tree) == before
                ),
                ("WritableRecoveryRequired", false, 1, true),
                "debt={debt}: {:?}",
                result.as_ref().err()
            );
        }
        cases += 1;
    }
    assert_eq!(cases, debts.len());
    assert!(cases > 0);
}

#[test]
fn semantic_clean_history_publication_and_requests() {
    check_semantic_clean_history(&["", "publication", "request", "context"]);
}

#[test]
fn semantic_clean_history_captures_and_handles() {
    check_semantic_clean_history(&["", "capture", "handle", "retained"]);
}

#[test]
fn semantic_clean_history_replay_and_readiness() {
    check_semantic_clean_history(&["", "lane", "replay", "readiness"]);
}

#[test]
fn semantic_clean_history_stages_and_completion() {
    check_semantic_clean_history(&["", "snapshot", "stage", "completion"]);
}

#[test]
fn semantic_clean_history_version_and_namespace() {
    check_semantic_clean_history(&["", "version", "namespace"]);
}

#[test]
fn semantic_clean_history_coalesced_selection_needs_no_new_publication() {
    let stopped = semantic_clean_fixture(true);
    let input = input(&stopped.tree, &stopped.paths);
    let area = overlay_area(&stopped.paths, &input);
    stopped.state.lock().unwrap().reject_publications = true;
    let events = Events::default();
    let mut result = restart(&stopped, &events);
    let mut io = OverlayDisk::new(&stopped.paths.store, input.euid);
    let journal_clean = crate::overlay_store::journal_condition(&mut io, &area)
        .unwrap()
        .unwrap()
        .1;
    assert_eq!(
        (
            outcome(&result),
            journal_clean,
            publications(&stopped),
            result.as_mut().ok().map(|ready| read_back(ready, b"a")),
            start_endings(&events),
        ),
        (
            "Ok",
            true,
            1,
            Some(Ok(DIRTY.to_vec())),
            clean(stopped.tree.seq + 1),
        ),
        "verified parent manifest proves the selection despite refusal of new publications: {:?}",
        result.as_ref().err()
    );
    let (bound, inner, timeout, selected) = crate::writable_start::finish_future_sizes_for_test();
    assert_eq!(
        (bound, inner, timeout, selected > 0, selected <= 16_384),
        (0, 0, 0, true, true),
        "production-HttpStore selected-publication future: bound={bound}, inner={inner}, timeout={timeout}, selected={selected}"
    );
}
