// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Stopped stores whose local work an export must hold, each with what it
//! must contain.

use super::super::release::archive_rows::journal_shape;
use super::*;
use crate::overlay_store::stage_id;
use crate::overlay_test_support::{file_create_record, location};

/// One staged file: its current path, the path of the published file it
/// started from, and its whole content.
struct Staged {
    path: Option<&'static str>,
    base: Option<&'static str>,
    bytes: Vec<u8>,
}

/// The local work of a stopped store.
struct LocalWork {
    /// Every staged file by its stage id.
    stages: BTreeMap<u64, Staged>,
    /// The records that change names, in journal order.
    history: Vec<Record>,
}

fn created(path: &'static str, bytes: &[u8]) -> Staged {
    Staged {
        path: Some(path),
        base: None,
        bytes: bytes.to_vec(),
    }
}

/// Asserts that the manifest `rows` tell every change of a name in `history`,
/// in order.
#[track_caller]
fn assert_names(rows: &[Vec<String>], history: &[Record]) {
    let names: Vec<_> = rows
        .iter()
        .filter(|row| row[0] == "history")
        .filter(|row| matches!(row[2].as_str(), "create" | "move" | "replace" | "delete"))
        .map(|row| {
            let to = (row[6] != "-").then(|| location(row[6].as_bytes()));
            (
                row[2].as_str(),
                (row[3] != "-").then(|| stage_id(&row[3]).unwrap()),
                location(row[4].as_bytes()),
                to,
                row[7].as_str(),
            )
        })
        .collect();
    let expected: Vec<_> = history
        .iter()
        .map(|record| match record {
            Record::Create {
                at,
                kind: journal::CreateKind::File { exec, stage_id },
            } => (
                "create",
                Some(*stage_id),
                at.clone(),
                None,
                if *exec { "exec" } else { "plain" },
            ),
            Record::Create {
                at,
                kind: journal::CreateKind::Dir,
            } => ("create", None, at.clone(), None, "dir"),
            Record::Move { from, to } => ("move", None, from.clone(), Some(to.clone()), "-"),
            Record::Replace { from, to } => ("replace", None, from.clone(), Some(to.clone()), "-"),
            Record::Delete { at, kind } => {
                let (id, detail) = match kind {
                    journal::DeleteKind::File { stage_id } => (*stage_id, "file"),
                    journal::DeleteKind::Dir => (None, "dir"),
                    journal::DeleteKind::Symlink => (None, "symlink"),
                };
                ("delete", id, at.clone(), None, detail)
            }
            other => panic!("unexpected history record: {other:?}"),
        })
        .collect();
    assert_eq!(names, expected);
}

/// Asserts that an export holds `work` without a finding, and that the store
/// did not change.
#[track_caller]
fn assert_exported(stopped: &Stopped, work: &LocalWork, history_count: usize) {
    let input = input(&stopped.tree, &stopped.paths);
    let scope = input.scope.as_ref().unwrap().digest().unwrap();
    let scratch = crate::overlay_test_support::ScratchDir::new();
    let scratch_parent = crate::fsguard::open_directory(&scratch.0).unwrap();
    crate::fsguard::at::create_private_directory(&scratch_parent, std::ffi::OsStr::new("private"))
        .unwrap();
    let parent = scratch.0.join("private");
    let out = parent.join("out");
    let before = crate::overlay_discard::tests::snapshot(&stopped.paths.store);
    let export = crate::export_overlay(
        &stopped.paths.store,
        granary_core::overlay_discard::parse_hex(&scope).unwrap(),
        &input.volume,
        &out,
    )
    .unwrap();
    let after = crate::overlay_discard::tests::snapshot(&stopped.paths.store);
    assert!(before == after, "the store changed");
    let copied = crate::overlay_discard::read_export(&out);
    let rows = &copied.rows;
    assert_eq!(
        export,
        crate::OverlayExport {
            stage_count: work.stages.len() as u64,
            history_count: history_count as u64,
            findings: false,
        }
    );
    assert!(
        rows.iter()
            .all(|row| !matches!(row[0].as_str(), "extra" | "finding" | "unusable")),
        "{rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row[0] == "end")
            .collect::<Vec<_>>(),
        [rows.last().unwrap()]
    );
    assert_eq!(
        rows.last().unwrap().join(" "),
        format!("end {} {history_count} ok", work.stages.len())
    );
    assert_eq!(
        rows.iter().filter(|row| row[0] == "history").count(),
        history_count
    );
    let mut stages = BTreeMap::new();
    for row in rows.iter().filter(|row| row[0] == "stage") {
        assert_eq!(row[10], "ok", "{rows:?}");
        let id = stage_id(&row[1]).unwrap();
        assert!(
            stages
                .insert(id, (row[2].clone(), row[3].clone()))
                .is_none(),
            "duplicate stage {id}"
        );
    }
    let expected: BTreeMap<_, _> = work
        .stages
        .iter()
        .map(|(&id, stage)| {
            let shown = |path: Option<&str>| path.unwrap_or("-").to_owned();
            (id, (shown(stage.path), shown(stage.base)))
        })
        .collect();
    assert_eq!(stages, expected, "{rows:?}");
    let files: BTreeMap<_, _> = work
        .stages
        .iter()
        .map(|(id, stage)| (format!("{id:016x}"), stage.bytes.clone()))
        .collect();
    assert_eq!(copied.files, files);
    assert_names(rows, &work.history);
}

/// Asserts that the store alone holds `work`: the whole content of each
/// staged file after its header, the published path each one started from, and
/// every change of a name in order.
#[track_caller]
fn assert_held(stopped: &Stopped, work: &LocalWork) {
    let input = input(&stopped.tree, &stopped.paths);
    let expected: BTreeMap<_, _> = work
        .stages
        .iter()
        .map(|(&id, stage)| (id, stage.bytes.clone()))
        .collect();
    assert_eq!(b5_payloads(stopped), expected);
    let (_, records) = captured_records(&stopped.paths, &input);
    let bound: BTreeMap<_, _> = records
        .iter()
        .filter_map(|record| match record {
            Record::StageBind { at, stage_id, .. } => Some((*stage_id, at.clone())),
            _ => None,
        })
        .collect();
    let bases: BTreeMap<_, _> = work
        .stages
        .iter()
        .filter_map(|(&id, stage)| Some((id, location(stage.base?.as_bytes()))))
        .collect();
    assert_eq!(bound, bases);
    let history_count = records
        .iter()
        .filter(|record| {
            !matches!(
                record,
                Record::WriteExtent { .. }
                    | Record::Truncate { .. }
                    | Record::IntentRegistered { .. }
            )
        })
        .count();
    let history: Vec<_> = records
        .into_iter()
        .filter(|record| {
            matches!(
                record,
                Record::Create { .. }
                    | Record::Move { .. }
                    | Record::Replace { .. }
                    | Record::Delete { .. }
            )
        })
        .collect();
    assert_eq!(history, work.history);
    assert_exported(stopped, work, history_count);
}

fn write_at<'a>(path: &'a [Name], offset: u64, bytes: &'a [u8]) -> M<'a> {
    M::Write {
        path,
        offset,
        bytes,
        append: false,
    }
}

/// Runs recovery on `stopped` and returns the refusal message and whether the
/// error carries a conflict inventory.
fn refusal(stopped: &Stopped) -> (String, bool) {
    let error = recover_stopped(stopped, crate::FaultControl::default()).unwrap_err();
    (error.to_string(), error.conflict_inventory().is_some())
}

/// Another writer adds `y` before this mount sends its commit of `x` and `y`.
fn collision_before_the_send() -> (Stopped, LocalWork) {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "x", b"local x\n");
    create(fixture.ready.backend_for_test(), "y", b"local y\n");
    let lane = construct_commit(&fixture.engine, &fixture.runtime, 70).unwrap();
    publish_head(&fixture.tree, &fixture.runtime, FILE_CONTENT, |source| {
        std::fs::write(source.join("y"), FOREIGN_CONTENT).unwrap();
    });
    let result = drive_commit(&fixture.engine, &fixture.runtime, &lane, 80);
    assert!(
        matches!(
            result,
            Err(crate::CoordinationError::Fenced {
                recorded_generation: None
            })
        ),
        "{result:?}"
    );
    let stopped = stop(fixture);
    assert_eq!(publications(&stopped), 0);
    assert_eq!(journal_shape(&stopped), ["CommitBoundary"]);
    (
        stopped,
        LocalWork {
            stages: [
                (1, created("x", b"local x\n")),
                (2, created("y", b"local y\n")),
            ]
            .into(),
            history: vec![file_create_record(b"x", 1), file_create_record(b"y", 2)],
        },
    )
}

/// `a` lands on a head that adds `y`; `y` is created and published names are
/// renamed and removed after the capture.
fn collision_after_a_landing() -> (Stopped, LocalWork) {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", b"landed a\n");
    let lane = construct_commit(&fixture.engine, &fixture.runtime, 70).unwrap();
    publish_head(&fixture.tree, &fixture.runtime, FILE_CONTENT, |source| {
        std::fs::write(source.join("y"), FOREIGN_CONTENT).unwrap();
    });
    let backend = fixture.ready.backend_for_test();
    create(backend, "y", b"local y\n");
    backend
        .overlay_mutate(M::Rename {
            from: &handler_path(b"f.txt"),
            to: &handler_path(b"renamed.txt"),
            no_replace: false,
        })
        .unwrap();
    backend
        .overlay_mutate(M::Remove {
            path: &handler_path(b"original-link"),
            directory: false,
        })
        .unwrap();
    let result = drive_commit(&fixture.engine, &fixture.runtime, &lane, 80);
    assert!(
        matches!(
            result,
            Err(crate::CoordinationError::Fenced {
                recorded_generation: None
            })
        ),
        "{result:?}"
    );
    let stopped = stop(fixture);
    assert_eq!(publications(&stopped), 1);
    assert_eq!(journal_shape(&stopped), ["CommitBoundary", "LandedCommit"]);
    (
        stopped,
        LocalWork {
            stages: [
                (1, created("a", b"landed a\n")),
                (2, created("y", b"local y\n")),
            ]
            .into(),
            history: vec![
                file_create_record(b"a", 1),
                file_create_record(b"y", 2),
                Record::Move {
                    from: at(b"f.txt"),
                    to: at(b"renamed.txt"),
                },
                Record::Delete {
                    at: at(b"original-link"),
                    kind: journal::DeleteKind::Symlink,
                },
            ],
        },
    )
}

/// Files edited in place, shrunk, extended and written past their end, and a
/// removed new file, beside directory changes. No other writer is involved.
fn edits_without_a_collision() -> (Stopped, LocalWork) {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let backend = fixture.ready.backend_for_test();
    let nested = [handler_path(b"sub"), handler_path(b"g.txt")].concat();
    // The mount fetches a published file before its first change.
    for path in [&handler_path(b"f.txt"), &nested] {
        backend.prepare_overlay(path).unwrap();
    }
    for mutation in [
        write_at(&handler_path(b"f.txt"), 2, b"XYZ"),
        M::Setattr {
            path: &nested,
            size: Some(4),
            exec: None,
        },
        M::Setattr {
            path: &nested,
            size: Some(9),
            exec: None,
        },
        M::Rename {
            from: &handler_path(b"sub"),
            to: &handler_path(b"moved"),
            no_replace: false,
        },
        M::Create {
            path: &handler_path(b"made"),
            kind: granary_vfs::NodeKind::Dir,
            exec: false,
        },
        M::Create {
            path: &handler_path(b"sparse"),
            kind: granary_vfs::NodeKind::File,
            exec: false,
        },
        write_at(&handler_path(b"sparse"), 40_000, b"end"),
    ] {
        backend.overlay_mutate(mutation).unwrap();
    }
    create(backend, "gone", b"removed content\n");
    let gone = handler_path(b"gone");
    backend.prepare_detach(&gone).unwrap();
    backend
        .overlay_mutate(M::Remove {
            path: &gone,
            directory: false,
        })
        .unwrap();
    let mut edited = FILE_CONTENT.to_vec();
    edited[2..5].copy_from_slice(b"XYZ");
    let resized = [&FILE_CONTENT[..4], &[0; 5]].concat();
    let sparse = [vec![0; 40_000], b"end".to_vec()].concat();
    (
        stop(fixture),
        LocalWork {
            stages: [
                (
                    1,
                    Staged {
                        path: Some("f.txt"),
                        base: Some("f.txt"),
                        bytes: edited,
                    },
                ),
                (
                    2,
                    Staged {
                        path: Some("moved/g.txt"),
                        base: Some("sub/g.txt"),
                        bytes: resized,
                    },
                ),
                (3, created("sparse", &sparse)),
                (
                    4,
                    Staged {
                        path: None,
                        base: None,
                        bytes: b"removed content\n".to_vec(),
                    },
                ),
            ]
            .into(),
            history: vec![
                Record::Move {
                    from: at(b"sub"),
                    to: at(b"moved"),
                },
                Record::Create {
                    at: at(b"made"),
                    kind: journal::CreateKind::Dir,
                },
                file_create_record(b"sparse", 3),
                file_create_record(b"gone", 4),
                Record::Delete {
                    at: at(b"gone"),
                    kind: journal::DeleteKind::File { stage_id: Some(4) },
                },
            ],
        },
    )
}

#[test]
fn a_collision_before_the_send_keeps_the_local_work_without_a_stage_list() {
    let (stopped, work) = collision_before_the_send();
    assert_held(&stopped, &work);
    assert_eq!(
        refusal(&stopped),
        ("intent refused: RecoveryConflict".to_owned(), false)
    );
    assert_held(&stopped, &work);
}

#[test]
fn a_landed_collision_keeps_the_local_work_with_late_renames_and_deletes() {
    let (stopped, work) = collision_after_a_landing();
    assert_held(&stopped, &work);
    assert_eq!(
        refusal(&stopped),
        ("intent refused: RecoveryConflict".to_owned(), true)
    );
    assert_held(&stopped, &work);
}

#[test]
fn staging_holds_edited_files_whole() {
    let (stopped, work) = edits_without_a_collision();
    assert_held(&stopped, &work);
    // The next start of the same store serves what the export must hold.
    let mut ready = restart(&stopped, &Events::default()).unwrap();
    for stage in work.stages.values() {
        if let Some(path) = stage.path {
            assert_eq!(read_back(&mut ready, path.as_bytes()).unwrap(), stage.bytes);
        }
    }
}
