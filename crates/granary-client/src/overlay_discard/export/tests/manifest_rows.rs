// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The manifest of an export: names, history and store files.

use super::*;
use crate::overlay_test_support::recreate;
use granary_core::overlay_journal::{
    IntentCause, ProjectedSelection, ResidualDisposition, ResidualMode,
};

fn directory(path: &[u8]) -> Record {
    Record::Create {
        at: location(path),
        kind: CreateKind::Dir,
    }
}

fn exec(path: &[u8], exec: bool) -> Record {
    Record::SetattrExec {
        at: location(path),
        exec,
    }
}

fn renamed(from: &[u8], to: &[u8]) -> Record {
    Record::Move {
        from: location(from),
        to: location(to),
    }
}

fn replaced(from: &[u8], to: &[u8]) -> Record {
    Record::Replace {
        from: location(from),
        to: location(to),
    }
}

fn deleted(path: &[u8], kind: DeleteKind) -> Record {
    Record::Delete {
        at: location(path),
        kind,
    }
}

fn link(path: &[u8], target: &[u8]) -> Record {
    Record::Create {
        at: location(path),
        kind: CreateKind::Symlink {
            target: SymlinkTarget::new(target.to_vec()).unwrap(),
        },
    }
}

/// Path, base path, origin and mode of every stage.
fn stages(copied: &Copied) -> Vec<String> {
    copied
        .rows
        .iter()
        .filter(|row| row[0] == "stage")
        .map(|row| row[2..6].join(" "))
        .collect()
}

const PUBLICATION: [u8; 16] = [5; 16];

fn id(text: &[u8]) -> GrainId {
    GrainId::of(text)
}

/// Returns one record of each kind and variant with a history row for this disposition,
/// plus the write and intent-registration records they depend on.
fn every_kind_of_record(disposition: ResidualMode) -> Vec<Record> {
    let publication_id = PUBLICATION;
    let boundary = |through_seq| Record::CommitBoundary {
        candidate: id(b"candidate"),
        through_seq,
        publication_id,
    };
    let attempt = |boundary_seq| Record::CommitAttempt {
        boundary_seq,
        publication_id,
        attempt: 1,
    };
    let landed = |boundary_seq, landed_seq| Record::LandedCommit {
        boundary_seq,
        landed_root: id(b"landed"),
        landed_seq,
    };
    let mut rebind = bind(b"old", 3, id(b"old"), 0);
    if let Record::StageBind { cause, .. } = &mut rebind {
        *cause = BindCause::Rebind;
    }
    vec![
        file_create_record(b"new", 4),
        directory(b"dir"),
        link(b"link", b"../a b"),
        bind(b"pub", 5, id(b"pub"), 0),
        rebind,
        recreate(None, 1, None),
        renamed(b"new", b"dir/new"),
        replaced(b"dir/new", b"pub"),
        exec(b"pub", true),
        deleted(b"old", DeleteKind::File { stage_id: Some(3) }),
        deleted(b"dir", DeleteKind::Dir),
        deleted(b"link", DeleteKind::Symlink),
        write(4, 0, b"ab"),
        synced(4, id(b"content"), 2, 3),
        Record::IntentRegistered {
            generation: 4,
            prepared_root: id(b"registered"),
            cause: IntentCause::DirectorySync,
        },
        Record::StageRollback {
            stage_id: 4,
            old_size: 2,
            anchor: None,
            discarded_bytes: 2,
        },
        Record::ProjectedBoundary {
            candidate: id(b"candidate"),
            through_seq: 16,
            publication_id,
            selection: Some(ProjectedSelection {
                stage_id: 4,
                content: id(b"content"),
                size: 2,
            }),
        },
        attempt(17),
        Record::CommitFence {
            boundary_seq: 17,
            publication_id,
        },
        landed(17, 8),
        boundary(20),
        attempt(21),
        landed(21, 9),
        // A choice needs the landed root registered again.
        Record::IntentRegistered {
            generation: 5,
            prepared_root: id(b"landed"),
            cause: IntentCause::LandedRefresh,
        },
        Record::ResidualDisposition(ResidualDisposition {
            boundary_seq: 21,
            publication_id,
            landed_root: id(b"landed"),
            landed_seq: 9,
            source_end: 24,
            disposition,
            collision_count: 1,
            inventory_check: [3; 32],
        }),
    ]
}

#[test]
fn every_kind_of_record_has_its_history_row() {
    for (disposition, choice) in [
        (ResidualMode::KeepLocal, "keep-local"),
        (ResidualMode::KeepRemote, "keep-remote"),
    ] {
        let mut work = Work::new();
        work.header.next_stage_id = 4;
        work.records = every_kind_of_record(disposition);
        let copied = work.copied(true);
        let publication = hex(&PUBLICATION);
        assert_eq!(copied.rows("finding"), ["choice-unchecked"]);
        let commit = format!("publication={publication},candidate={}", id(b"candidate"));
        assert_eq!(
            copied.rows("history"),
            [
                "1 create 0000000000000004 new - - plain".to_owned(),
                "2 create - dir - - dir".to_owned(),
                "3 create - link - ..%2Fa%20b symlink".to_owned(),
                "4 bind 0000000000000005 pub - - copy-up".to_owned(),
                "5 bind 0000000000000003 old - - rebind".to_owned(),
                "6 recreate 0000000000000001 - - - unknown".to_owned(),
                "7 move 0000000000000004 new - dir/new -".to_owned(),
                "8 replace 0000000000000004 dir/new 0000000000000005 pub -".to_owned(),
                "9 chmod 0000000000000004 pub - - exec".to_owned(),
                "10 delete 0000000000000003 old - - file".to_owned(),
                "11 delete - dir - - dir".to_owned(),
                "12 delete - link - - symlink".to_owned(),
                format!(
                    "14 sync 0000000000000004 pub - - generation=3,size=2,content={}",
                    id(b"content")
                ),
                "16 rollback 0000000000000004 pub - - old-size=2,discarded=2".to_owned(),
                format!("17 projected-boundary 0000000000000004 - - - through=16,{commit}"),
                "18 attempt - - - - -".to_owned(),
                "19 fence - - - - -".to_owned(),
                format!("20 landed - - - - boundary=17,seq=8,root={}", id(b"landed")),
                format!("21 boundary - - - - through=20,{commit}"),
                "22 attempt - - - - -".to_owned(),
                format!("23 landed - - - - boundary=21,seq=9,root={}", id(b"landed")),
                format!("25 choice - - - - {choice},boundary=21,files=1"),
            ]
        );
        assert_eq!(
            stages(&copied),
            [
                "- - recreated unknown",
                "- old edited unknown",
                "pub - new exec",
                "- pub edited unknown",
            ]
        );
    }
}

#[test]
fn names_that_would_break_a_row_are_encoded() {
    let mut work = Work::new();
    work.records = vec![
        file_create_record(b"-", 1),
        file_create_record(b"a\tb\nc%", 2),
        file_create_record(b"\xff-_.Z9/x", 3),
        link(b"to-dash", b"-"),
    ];
    let copied = work.copied(true);
    let paths: Vec<_> = copied
        .rows
        .iter()
        .filter(|row| row[0] == "stage")
        .map(|row| row[2].as_str())
        .collect();
    assert_eq!(paths, ["%2D", "a%09b%0Ac%25", "%FF-_.Z9/x"]);
    assert_eq!(
        copied.rows("history")[3],
        "4 create - to-dash - %2D symlink"
    );
}

#[test]
fn an_edited_file_names_the_published_path_behind_later_renames() {
    let mut work = Work::new();
    let base = GrainId::of(b"base");
    work.records = vec![
        renamed(b"sub/deep", b"moved"),
        renamed(b"moved", b"again"),
        // Another entry takes the old name; it is not the file's origin.
        exec(b"other/file", true),
        renamed(b"other", b"moved"),
        bind(b"again/file", 1, base, 0),
        bind(b"moved/file", 2, base, 0),
        renamed(b"again", b"last"),
        exec(b"plain", true),
        bind(b"plain", 3, base, 0),
        bind(b"changed", 4, base, 0),
        exec(b"changed", false),
    ];
    let copied = work.copied(true);
    assert_eq!(
        stages(&copied),
        [
            "last/file sub/deep/file edited unknown",
            // The mode was set before the file was staged.
            "moved/file other/file edited exec",
            "plain plain edited exec",
            "changed changed edited plain",
        ]
    );
}

/// Moves two directories deeper and recreates each source for the next cycle.
fn directory_deepening_records() -> [Record; 4] {
    [
        renamed(b"a", b"b/x"),
        directory(b"a"),
        renamed(b"b", b"a/x"),
        directory(b"b"),
    ]
}

#[test]
fn nested_forward_moves_can_bring_paths_back_within_limits() {
    let mut work = Work::new();
    work.records = vec![
        file_create_record(b"a/f", 1),
        write(1, 0, b"ab"),
        file_create_record(b"a/g", 2),
    ];
    work.staged(1, MarkState::Absent, b"ab");
    work.staged(2, MarkState::Absent, b"");
    let deeper = directory_deepening_records();
    let shallower = [
        deleted(b"b", DeleteKind::Dir),
        renamed(b"a/x", b"b"),
        deleted(b"a", DeleteKind::Dir),
        renamed(b"b/x", b"a"),
    ];
    work.records
        .extend(deeper.iter().cycle().take(8_000).cloned());
    work.records
        .extend(shallower.iter().cycle().take(8_000).cloned());
    let copied = work.copied(false);
    assert_eq!(stages(&copied), ["a/f - new plain", "a/g - new plain"]);
    assert_eq!(copied.findings(1), "ok");
    assert_eq!(copied.findings(2), "ok");
    assert_eq!(copied.versions(1)[""], b"ab");
    assert_eq!(copied.versions(2)[""], b"");
    assert_eq!(copied.rows("history").len(), 16_002);
}

#[test]
fn an_over_limit_current_path_keeps_the_staged_file_and_checkpoint() {
    let mut work = Work::new();
    let content = work.content(b"ab");
    work.records = vec![file_create_record(b"a/f", 1), write(1, 0, b"ab")];
    let moves = directory_deepening_records();
    work.records
        .extend(moves.iter().cycle().take(40_000).cloned());
    work.records
        .extend([synced(1, content, 2, 1), write(1, 0, b"cd")]);
    work.staged(1, MarkState::Absent, b"cd");
    let copied = work.copied(true);
    assert_eq!(stages(&copied), ["- - new plain"]);
    assert_eq!(copied.findings(1), "path-too-long");
    assert_eq!(
        copied.versions(1),
        BTreeMap::from([("", b"cd".as_slice()), (".checkpoint", b"ab".as_slice())])
    );
    let rows = copied.rows("history");
    assert_eq!(rows.len(), 40_002);
    for (i, row) in rows[1..40_001].iter().enumerate() {
        let fields = match i % 4 {
            0 => "move - a - b/x -",
            1 => "create - a - - dir",
            2 => "move - b - a/x -",
            _ => "create - b - - dir",
        };
        assert_eq!(*row, format!("{} {fields}", i + 3));
    }
    assert_eq!(
        rows[40_001],
        format!("40003 sync 0000000000000001 - - - generation=1,size=2,content={content}")
    );
}

#[test]
fn an_over_limit_published_path_keeps_the_staged_file() {
    let mut work = Work::new();
    let component = "x".repeat(255);
    let ax = format!("a/{component}");
    let bx = format!("b/{component}");
    for _ in 0..8 {
        work.records.extend([
            renamed(ax.as_bytes(), b"b"),
            deleted(b"a", DeleteKind::Dir),
            renamed(bx.as_bytes(), b"a"),
            deleted(b"b", DeleteKind::Dir),
        ]);
    }
    let content = work.content(b"ab");
    work.records.extend([
        bind(b"a/123456789012345/f", 1, content, 2),
        bind(b"a/1234567890123456/f", 2, content, 2),
    ]);
    for id in 1..=2 {
        work.staged(id, MarkState::Absent, b"ab");
    }
    let copied = work.copied(true);
    let parents = format!("{component}/").repeat(16);
    assert_eq!(
        stages(&copied),
        [
            format!("a/123456789012345/f a/{parents}123456789012345/f edited unknown"),
            "a/1234567890123456/f - edited unknown".to_owned(),
        ]
    );
    assert_eq!(copied.findings(1), "ok");
    assert_eq!(copied.findings(2), "path-too-long");
    assert_eq!(copied.versions(1)[""], b"ab");
    assert_eq!(copied.versions(2)[""], b"ab");
}

#[test]
fn the_manifest_starts_with_the_store_and_ends_with_the_counts() {
    let work = one_file();
    for name in ["journal.next", "ownership.tmp", "writer.tmp"] {
        put(&work.area.join(name), b"left over");
    }
    let copied = work.copied(false);
    assert_eq!(
        copied.rows,
        [
            vec![
                "overlay-export".to_owned(),
                "1".to_owned(),
                "vol".to_owned(),
                hex(&SCOPE),
                hex(&WRITER),
                "7".to_owned(),
                GrainId::of(b"base root").to_string(),
                "clean".to_owned(),
            ],
            [
                "stage",
                "0000000000000001",
                "f",
                "-",
                "new",
                "plain",
                "2",
                "2",
                &GrainId::of(b"ab").digest_hex(),
                "2",
                "ok",
            ]
            .map(str::to_owned)
            .to_vec(),
            [
                "history",
                "1",
                "create",
                "0000000000000001",
                "f",
                "-",
                "-",
                "plain"
            ]
            .map(str::to_owned)
            .to_vec(),
            ["present", "journal.next", "9"].map(str::to_owned).to_vec(),
            ["present", "ownership.tmp", "9"]
                .map(str::to_owned)
                .to_vec(),
            ["present", "writer.tmp", "9"].map(str::to_owned).to_vec(),
            ["end", "1", "1", "ok"].map(str::to_owned).to_vec(),
        ]
    );
}

#[test]
fn the_last_payload_record_is_a_write_truncate_or_rollback() {
    let mut work = Work::new();
    let content = work.content(b"ab");
    work.records = vec![
        file_create_record(b"f", 1),
        write(1, 0, b"ab"),
        synced(1, content, 2, 1),
        file_create_record(b"moved", 2),
        renamed(b"moved", b"g"),
        file_create_record(b"truncated", 3),
        truncate(3, 1),
        file_create_record(b"rolled", 4),
        truncate(4, 2),
        Record::StageRollback {
            stage_id: 4,
            old_size: 2,
            anchor: Some(RecreateAnchor { content, size: 2 }),
            discarded_bytes: 0,
        },
    ];
    work.staged(1, MarkState::Absent, b"ab");
    work.staged(2, MarkState::Absent, b"");
    work.staged(3, MarkState::Absent, b"\0");
    work.staged(4, MarkState::Absent, b"ab");
    let copied = work.copied(false);
    let last: Vec<_> = copied
        .rows
        .iter()
        .filter(|row| row[0] == "stage")
        .map(|row| row[9].as_str())
        .collect();
    assert_eq!(last, ["2", "-", "7", "10"]);
}

#[test]
fn a_stage_keeps_its_mode_after_it_lost_its_name() {
    let mut work = Work::new();
    work.records = vec![
        file_create_record(b"deleted", 1),
        exec(b"deleted", true),
        deleted(b"deleted", DeleteKind::File { stage_id: Some(1) }),
        file_create_record(b"replaced", 2),
        file_create_record(b"by", 3),
        replaced(b"by", b"replaced"),
        exec(b"replaced", true),
    ];
    assert_eq!(
        stages(&work.copied(true)),
        ["- - new exec", "- - new plain", "replaced - new exec"]
    );
}

/// Checks journal operations against the name evidence available during export.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "tables keep the namespace cases and their setup together"
)]
fn records_that_contradict_the_names_are_refused() {
    let file = || file_create_record(b"a", 2);
    let child = || file_create_record(b"a/b/c", 2);
    let symlink = || link(b"a", b"target");
    let dir = || directory(b"a");
    let chmod = || exec(b"a", true);
    let moved = || renamed(b"unseen", b"a");
    let moved_child = || renamed(b"unseen", b"a/b/c");
    let rmdir = || deleted(b"a", DeleteKind::Dir);
    let unlink = || deleted(b"a", DeleteKind::Symlink);
    let delete_file = |stage_id| deleted(b"a", DeleteKind::File { stage_id });
    let base = GrainId::of(b"base");
    let bind_a = || bind(b"a", 3, base, 0);
    let export = |records| {
        let mut work = Work::new();
        work.header.next_stage_id = 2;
        work.records = records;
        work.seal();
        work.export()
    };
    // A created directory can acquire children. A child requires its
    // ancestors to exist already, and removal can legally free a name.
    for (what, setup, pair, tail, refused) in [
        (
            "file ancestor",
            vec![],
            [file(), link(b"a/b", b"target")],
            None,
            [true, true],
        ),
        (
            "symlink ancestor",
            vec![],
            [symlink(), child()],
            None,
            [true, true],
        ),
        (
            "implied directory",
            vec![],
            [dir(), file_create_record(b"a/b", 2)],
            None,
            [false, true],
        ),
        (
            "known directory",
            vec![],
            [dir(), dir()],
            None,
            [true, true],
        ),
        (
            "move below symlink",
            vec![],
            [symlink(), moved_child()],
            None,
            [true, true],
        ),
        (
            "move implies directory",
            vec![],
            [dir(), renamed(b"unseen", b"a/b")],
            None,
            [false, true],
        ),
        (
            "move introduces name",
            vec![],
            [moved(), file()],
            None,
            [true, true],
        ),
        (
            "create over published file",
            vec![],
            [chmod(), file()],
            None,
            [true, false],
        ),
        (
            "recreate over directory",
            vec![],
            [dir(), recreate(Some(location(b"a")), 1, None)],
            None,
            [true, true],
        ),
        (
            "replace nonempty directory",
            vec![directory(b"d")],
            [child(), replaced(b"d", b"a")],
            None,
            [true, true],
        ),
        (
            "move replaces occupied name",
            vec![],
            [dir(), moved()],
            None,
            [true, true],
        ),
        (
            "move identity or cycle",
            vec![],
            [renamed(b"a", b"a"), renamed(b"a", b"a/b")],
            None,
            [true, true],
        ),
        (
            "move to own parent",
            vec![],
            [renamed(b"a/b", b"a"), dir()],
            None,
            [true, true],
        ),
        (
            "missing move source",
            vec![],
            [renamed(b"a", b"b"), renamed(b"a", b"d")],
            None,
            [true, true],
        ),
        (
            "missing replace target",
            vec![],
            [unlink(), replaced(b"f", b"a")],
            None,
            [true, false],
        ),
        (
            "missing entry under created directory",
            vec![],
            [dir(), exec(b"a/b", true)],
            None,
            [true, true],
        ),
        (
            "missing parent after move",
            vec![],
            [renamed(b"a", b"b"), file_create_record(b"a/c", 2)],
            None,
            [true, false],
        ),
        (
            "missing child follows moved directory",
            vec![],
            [deleted(b"a/c", DeleteKind::Symlink), renamed(b"a", b"b")],
            Some(exec(b"b/c", true)),
            [true, true],
        ),
        (
            "delete nonempty directory",
            vec![],
            [child(), rmdir()],
            None,
            [true, true],
        ),
        (
            "delete wrong kind",
            vec![],
            [symlink(), rmdir()],
            None,
            [true, false],
        ),
        (
            "delete twice",
            vec![],
            [unlink(), unlink()],
            None,
            [true, true],
        ),
        (
            "delete frees a name",
            vec![],
            [unlink(), symlink()],
            None,
            [false, false],
        ),
        (
            "move frees a name",
            vec![],
            [renamed(b"a", b"b"), file()],
            None,
            [false, false],
        ),
        (
            "chmod directory",
            vec![],
            [dir(), chmod()],
            None,
            [true, true],
        ),
        (
            "chmod symlink",
            vec![],
            [symlink(), chmod()],
            None,
            [true, true],
        ),
        (
            "chmod implied directory",
            vec![],
            [child(), chmod()],
            None,
            [true, true],
        ),
        (
            "chmod missing name",
            vec![],
            [renamed(b"a", b"b"), chmod()],
            None,
            [true, false],
        ),
        (
            "replace infers non-directory",
            vec![symlink()],
            [replaced(b"unseen", b"a"), rmdir()],
            None,
            [true, true],
        ),
        (
            "replace infers directory",
            vec![dir()],
            [replaced(b"unseen", b"a"), chmod()],
            None,
            [true, true],
        ),
        (
            "bind over staged file",
            vec![file()],
            [bind_a(), chmod()],
            None,
            [true, true],
        ),
        (
            "bind over symlink",
            vec![],
            [symlink(), bind(b"a", 2, base, 0)],
            None,
            [true, true],
        ),
        (
            "bind after move",
            vec![],
            [renamed(b"a", b"b"), bind(b"a", 2, base, 0)],
            None,
            [true, false],
        ),
        (
            "bind after chmod",
            vec![],
            [chmod(), bind(b"a", 2, base, 0)],
            None,
            [false, false],
        ),
        (
            "implied directory survives a child move",
            vec![file_create_record(b"a/b", 2)],
            [renamed(b"a/b", b"c"), dir()],
            None,
            [true, true],
        ),
        (
            "empty directory can replace another",
            vec![directory(b"d")],
            [dir(), replaced(b"a", b"d")],
            None,
            [false, false],
        ),
    ] {
        for (order, records) in [pair.clone(), [pair[1].clone(), pair[0].clone()]]
            .into_iter()
            .enumerate()
        {
            let records = setup
                .iter()
                .cloned()
                .chain(records)
                .chain(tail.clone())
                .collect();
            let result = export(records);
            if refused[order] {
                assert_eq!(result, Err(Error::Journal), "{what}, order {order}");
            } else {
                assert!(result.is_ok(), "{what}, order {order}: {result:?}");
            }
        }
    }

    let events = crate::observe::tests::capture(crate::observe::LogFormat::Json, "trace", || {
        for (what, records) in [
            (
                "replace file with directory",
                vec![file(), directory(b"d"), replaced(b"d", b"a")],
            ),
            (
                "replace directory with file",
                vec![file(), directory(b"d"), replaced(b"a", b"d")],
            ),
            (
                "delete with another file's stage",
                vec![
                    file_create_record(b"other", 2),
                    file_create_record(b"a", 3),
                    delete_file(Some(2)),
                ],
            ),
            ("delete without its stage", vec![file(), delete_file(None)]),
            (
                "delete stage at unseen name",
                vec![file_create_record(b"other", 2), delete_file(Some(2))],
            ),
        ] {
            assert_eq!(export(records), Err(Error::Journal), "{what}");
        }
        // The writer refusal verifies that the subscriber records failures.
        let _control = OverlayError::refused("stage missing");
    });
    assert_eq!(
        events
            .iter()
            .filter(|line| line.contains(r#""event":"op.failed""#))
            .count(),
        1,
        "{events:?}"
    );
}

#[test]
fn a_history_longer_than_one_buffer_is_written_whole() {
    let mut work = Work::new();
    let path = [b'p'; 200];
    work.records = vec![file_create_record(&path, 1)];
    work.records
        .extend((0..1_000).map(|n| exec(&path, n % 2 == 0)));
    work.staged(1, MarkState::Absent, b"");
    let rows = work.copied(false).rows("history");
    assert_eq!(rows.len(), 1_001);
    let path = std::str::from_utf8(&path).unwrap();
    assert_eq!(
        rows[0],
        format!("1 create 0000000000000001 {path} - - plain")
    );
    for (index, row) in rows[1..].iter().enumerate() {
        let mode = if index % 2 == 0 { "exec" } else { "plain" };
        assert_eq!(
            *row,
            format!("{} chmod 0000000000000001 {path} - - {mode}", index + 2)
        );
    }
}

#[test]
fn stage_rows_longer_than_one_buffer_precede_the_history() {
    let mut work = Work::new();
    // Twenty paths of about 3,800 bytes fill more than one buffer.
    let prefix = vec!["p".repeat(200); 19].join("/");
    for id in 1..=20 {
        let path = format!("{prefix}/{id}");
        work.records
            .extend([file_create_record(path.as_bytes(), id), write(id, 0, b"x")]);
    }
    work.seal();
    let failed = work.outside.join("failed");
    let mut synced_content = false;
    let result = work.export_with(&failed, &mut |label, done| {
        synced_content |= label == "by-id" && done;
        if label == "write" {
            Err(DURABILITY)
        } else {
            Ok(())
        }
    });
    assert_eq!(result, Err(Error::Output));
    assert!(!synced_content, "stage rows flush as they are generated");
    let failed = fsguard::open_directory(&failed).unwrap();
    assert!(!disk::names(&failed).unwrap().contains(&MANIFEST.into()));

    let copied = work.copied_as_is(true);
    assert!(copied.files.is_empty());
    assert_eq!(copied.rows.len(), 42);
    for (index, id) in (1..=20).enumerate() {
        let path = format!("{prefix}/{id}");
        let row = &copied.rows[index + 1];
        assert_eq!(row[0], "stage");
        assert_eq!(row[1], id_field(Some(id)));
        assert_eq!(row[2], path);
        let history = &copied.rows[index + 21];
        assert_eq!(history[0], "history");
        assert_eq!(history[4], path);
    }
    assert_eq!(copied.rows[41][0], "end");
}
