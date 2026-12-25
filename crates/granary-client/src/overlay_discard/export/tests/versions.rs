// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Marks in staging headers, and the other versions an export keeps.

use super::*;

/// Builds a present mark for the given content, size and generation.
pub(super) fn marked(content: GrainId, synced_size: u64, generation: u64) -> MarkState {
    MarkState::Present(SyncedMark {
        synced_size,
        content,
        generation,
    })
}

/// Builds a rollback to the given checkpoint that reports two discarded bytes.
fn rollback(stage_id: u64, content: GrainId, size: u64) -> Record {
    Record::StageRollback {
        stage_id,
        old_size: size,
        anchor: Some(RecreateAnchor { content, size }),
        discarded_bytes: 2,
    }
}

/// Asserts the findings and every exported version of a stage.
#[track_caller]
pub(super) fn assert_stage(copied: &Copied, id: u64, findings: &str, versions: &[(&str, &[u8])]) {
    assert_eq!(copied.findings(id), findings, "stage {id}");
    let name = id_field(Some(id));
    let mut expected_files = BTreeMap::new();
    let mut expected_rows = Vec::new();
    for &(version, bytes) in versions {
        if version.is_empty() {
            expected_files.insert(String::new(), bytes);
        } else {
            let (suffix, evidence) = version.split_once(' ').unwrap();
            expected_files.insert(format!(".{suffix}"), bytes);
            let hash = GrainId::of(bytes).digest_hex();
            expected_rows.push(format!("{name} {suffix} {} {hash} {evidence}", bytes.len()));
        }
    }
    let files: BTreeMap<_, _> = copied
        .versions(id)
        .into_iter()
        .map(|(suffix, bytes)| (suffix.to_owned(), bytes))
        .collect();
    assert_eq!(files, expected_files, "stage {id}");
    let rows: Vec<_> = copied
        .rows("extra")
        .into_iter()
        .filter(|row| row.split_once(' ').is_some_and(|(id, _)| id == name))
        .collect();
    assert_eq!(rows, expected_rows, "stage {id}");
}

#[test]
fn a_mark_equal_to_the_base_is_no_receipt_when_another_stage_synced_later() {
    let mut work = Work::new();
    work.header.receipt_generation = 4;
    let base = work.content(b"ABCD");
    let other = work.content(b"other");
    // Lost from the journal: the write of the same content and its receipt.
    work.records = vec![
        bind(b"a", 1, base, 4),
        truncate(1, 0),
        truncate(1, 4),
        file_create_record(b"b", 2),
        write(2, 0, b"other"),
        synced(2, other, 5, 6),
    ];
    work.staged(1, marked(base, 4, 5), b"\0\0\0\0");
    work.staged(2, marked(other, 5, 6), b"other");
    let copied = work.copied(true);
    let zeros = &b"\0\0\0\0"[..];
    // The base and the mark hold the same bytes, which are kept once.
    let versions = [("", zeros), ("checkpoint base", b"ABCD")];
    assert_stage(&copied, 1, "header-only-mark", &versions);
    assert_stage(&copied, 2, "ok", &[("", b"other")]);
}

#[test]
fn a_mark_newer_than_the_last_receipt_is_reported_even_with_the_same_content() {
    let mut work = Work::new();
    let content = work.content(b"ABCD");
    work.records = vec![
        file_create_record(b"f", 1),
        write(1, 0, b"ABCD"),
        synced(1, content, 4, 1),
        truncate(1, 0),
        truncate(1, 4),
    ];
    work.staged(1, marked(content, 4, 2), b"\0\0\0\0");
    let versions = [("", &b"\0\0\0\0"[..]), ("checkpoint journal-mark", b"ABCD")];
    assert_stage(&work.copied(true), 1, "header-only-mark", &versions);
}

#[test]
fn a_mark_the_file_already_holds_is_reported_if_the_journal_does_not_explain_it() {
    let mut work = Work::new();
    let base = work.content(b"ABCD");
    let edited = work.content(b"XYCD");
    work.records = vec![
        bind(b"unexplained", 1, base, 4),
        bind(b"explained", 2, base, 4),
        write(2, 0, b"XY"),
    ];
    // Lost from the journal: the receipts of both marks and the first write.
    work.staged(1, marked(edited, 4, 1), b"XYCD");
    work.staged(2, marked(edited, 4, 2), b"XYCD");
    let copied = work.copied(true);
    let versions = [("", &b"XYCD"[..]), ("checkpoint base", b"ABCD")];
    assert_stage(&copied, 1, "header-only-mark", &versions);
    assert_stage(&copied, 2, "ok", &[("", b"XYCD")]);
}

#[test]
fn a_mark_equal_to_an_earlier_receipt_is_reported() {
    let mut work = Work::new();
    let content = work.content(b"ABCD");
    let zeros = work.content(b"\0\0\0\0");
    work.records = vec![
        file_create_record(b"f", 1),
        write(1, 0, b"ABCD"),
        synced(1, content, 4, 1),
        truncate(1, 0),
        truncate(1, 4),
        synced(1, zeros, 4, 2),
    ];
    work.staged(1, marked(content, 4, 3), b"\0\0\0\0");
    let versions = [("", &b"\0\0\0\0"[..]), ("mark header-mark", b"ABCD")];
    assert_stage(&work.copied(true), 1, "header-only-mark", &versions);
}

#[test]
fn a_synced_version_without_its_write_and_receipt_is_kept() {
    let mut work = Work::new();
    let content = work.content(b"ABCD");
    work.records = vec![file_create_record(b"f", 1), truncate(1, 4)];
    work.staged(1, marked(content, 4, 1), b"\0\0\0\0");
    let copied = work.copied(true);
    let versions = [("", &b"\0\0\0\0"[..]), ("mark header-mark", b"ABCD")];
    assert_stage(&copied, 1, "header-only-mark", &versions);
}

#[test]
fn an_empty_header_mark_names_verified_empty_content() {
    let mut work = Work::new();
    let absent = GrainId::from_parts(HashAlgorithm::Blake3, [0xaa; 32]);
    let nonempty = work.content(b"not empty");
    let empty = work.content_of_grains(&[]);
    work.records = vec![
        file_create_record(b"empty.txt", 1),
        file_create_record(b"nonempty-mark", 2),
        file_create_record(b"empty-mark", 3),
    ];
    for (id, content) in [(1, absent), (2, nonempty), (3, empty)] {
        work.staged(id, marked(content, 0, id), b"");
    }
    let copied = work.copied(true);
    assert_stage(&copied, 1, "header-only-mark", &[("", b"")]);
    assert_stage(&copied, 2, "header-only-mark", &[("", b"")]);
    assert_stage(&copied, 3, "ok", &[("", b"")]);
}

#[test]
fn empty_alternates_require_verified_empty_objects() {
    let mut work = Work::new();
    let absent = GrainId::of(b"absent");
    let invalid_payload = b"damaged file payload";
    let damaged = GrainId::of(invalid_payload);
    Store::open(&work.root)
        .unwrap()
        .put(&damaged, invalid_payload)
        .unwrap();
    let nonempty = work.content(b"not empty");
    let empty = work.content_of_grains(&[]);
    for (content, id) in [absent, damaged, nonempty, empty]
        .into_iter()
        .zip((1..).step_by(2))
    {
        let mark_path = format!("mark-{id}");
        let checkpoint_path = format!("checkpoint-{id}");
        work.records.extend([
            file_create_record(mark_path.as_bytes(), id),
            write(id, 0, b"a"),
            bind(checkpoint_path.as_bytes(), id + 1, content, 0),
            truncate(id + 1, 1),
        ]);
        work.staged(id, marked(content, 0, id), b"a");
        // The replay extends the checkpoint to one zero byte. The empty
        // checkpoint itself can only be kept if its object verifies.
    }
    let copied = work.copied(true);
    for id in [1, 3, 5] {
        assert_stage(&copied, id, "header-only-mark", &[("", b"a")]);
        assert_stage(
            &copied,
            id + 1,
            "missing,no-checkpoint",
            &[("replayed -", b"\0")],
        );
    }
    assert_stage(
        &copied,
        7,
        "header-only-mark",
        &[("", b"a"), ("mark header-mark", b"")],
    );
    assert_stage(
        &copied,
        8,
        "missing",
        &[("replayed -", b"\0"), ("checkpoint base", b"")],
    );
}

#[test]
fn a_short_mark_does_not_match_the_prefix_of_a_larger_object() {
    let mut work = Work::new();
    let content = work.content(b"ab");
    work.records = vec![file_create_record(b"f", 1), write(1, 0, b"a")];
    work.staged(1, marked(content, 1, 1), b"a");
    assert_stage(&work.copied(true), 1, "header-only-mark", &[("", b"a")]);

    // When the staged bytes differ, the prefix must not be saved as a version either.
    let mut work = Work::new();
    let content = work.content(b"ab");
    work.records = vec![file_create_record(b"f", 1), write(1, 0, b"z")];
    work.staged(1, marked(content, 1, 1), b"z");
    assert_stage(&work.copied(true), 1, "header-only-mark", &[("", b"z")]);
}

#[test]
fn checkpoint_evidence_requires_its_exact_size_and_an_empty_description() {
    let mut work = Work::new();
    let large = work.content(b"ab");
    let spill = manifest::node::file_payload(
        0,
        &FileGrains::Spill {
            grain_count: manifest::FILE_INLINE_MAX_REFS + 1,
            root: GrainId::of(b"absent list"),
        },
    )
    .unwrap();
    let empty = GrainId::of(&spill);
    Store::open(&work.root)
        .unwrap()
        .put(&empty, &spill)
        .unwrap();
    work.records = vec![
        bind(b"prefix", 1, large, 1),
        bind(b"missing-prefix", 2, large, 1),
        bind(b"missing-write", 3, large, 1),
        write(3, 0, b"a"),
        file_create_record(b"mark", 4),
        bind(b"empty-checkpoint", 5, empty, 0),
    ];
    work.staged(1, MarkState::Absent, b"a");
    work.staged(4, marked(empty, 0, 1), b"");
    let copied = work.copied(true);
    assert_stage(&copied, 1, "no-checkpoint", &[("", b"a")]);
    for id in [2, 3, 5] {
        assert_stage(&copied, id, "missing,no-checkpoint", &[]);
    }
    assert_stage(&copied, 4, "header-only-mark", &[("", b"")]);
}

#[test]
fn a_missing_write_refuses_replay_before_yielding_a_huge_hole() {
    let mut work = Work::new();
    work.records = vec![
        file_create_record(b"sparse", 1),
        write(1, 64 * 1024 * 1024 * 1024, b"a"),
    ];
    let journal = work.journal();
    let store = Store::open(&work.root).unwrap();
    let mut source = LocalContent::new(&store);
    let examined = journal.examine(1, None, &mut source).unwrap();
    assert!(matches!(
        examined.chunks(Version::Replayed, &mut source).next(),
        Some(Err(OverlayError::Refused(
            "short live extent without anchor"
        )))
    ));
    drop(store);
    assert_stage(&work.copied(true), 1, "missing", &[]);
}

#[test]
fn a_truncate_only_rebuild_over_the_limit_is_reported_before_streaming() {
    const SIZE: u64 = 64 * 1024 * 1024 * 1024 + 1;
    let mut work = Work::new();
    work.records = vec![
        file_create_record(b"sparse", 1),
        truncate(1, SIZE),
        file_create_record(b"kept", 2),
        write(2, 0, b"ab"),
    ];
    work.staged(2, MarkState::Absent, b"ab");
    let journal = work.journal();
    {
        let store = Store::open(&work.root).unwrap();
        let mut source = LocalContent::new(&store);
        let examined = journal.examine(1, None, &mut source).unwrap();
        // Sample one item so a missing check fails without hashing a large file.
        assert!(matches!(
            examined.chunks(Version::Replayed, &mut source).next(),
            Some(Err(OverlayError::Refused("too large to rebuild")))
        ));
    }
    let copied = copied_without_write_failure(&work);
    assert_stage(&copied, 1, "missing,too-large-to-rebuild", &[]);
    assert_stage(&copied, 2, "ok", &[("", b"ab")]);
    assert_eq!(copied.rows[1][6], SIZE.to_string());
    assert_eq!(copied.rows("end"), ["2 2 findings"]);
}

#[test]
fn many_checkpoint_gaps_read_one_verified_grain_once() {
    let mut work = Work::new();
    let size = manifest::GRAIN_UNPACKED_MAX;
    let base: Vec<_> = (0..size).map(|offset| offset.to_le_bytes()[0]).collect();
    let content = work.content(&base);
    work.records = vec![bind(b"f", 1, content, u64::from(size))];
    let mut staged = base;
    for offset in (0..128).step_by(2) {
        work.records.push(write(1, offset as u64, b"b"));
        staged[offset] = b'b';
    }
    work.staged(1, MarkState::Absent, &staged);
    let (copied, (reads, _)) =
        crate::overlay_store::local_content::measure_local_reads(|| work.copied(false));
    assert_stage(&copied, 1, "ok", &[("", &staged)]);
    assert_eq!(reads, 2, "one payload object and one data grain");
}

#[test]
fn content_io_errors_during_examination_give_no_manifest() {
    for case in [
        "empty mark payload",
        "nonempty mark grain",
        "checkpoint grain",
    ] {
        let mut work = Work::new();
        let empty = case == "empty mark payload";
        let bytes: &[u8] = if empty { b"" } else { b"ab" };
        let size = bytes.len() as u64;
        let content = if empty {
            work.content_of_grains(&[])
        } else {
            work.content(bytes)
        };
        let mark = if case == "checkpoint grain" {
            work.records = vec![bind(b"f", 1, content, size)];
            MarkState::Absent
        } else {
            work.records = vec![file_create_record(b"f", 1)];
            if !empty {
                work.records.push(write(1, 0, bytes));
            }
            marked(content, size, 1)
        };
        work.staged(1, mark, bytes);
        let object = if empty { content } else { GrainId::of(bytes) };
        let path = crate::cache::object_path(&work.root, &object);
        let fanout = fsguard::open_directory(path.parent().unwrap()).unwrap();
        at::unlink_file(&fanout, path.file_name().unwrap()).unwrap();
        // A directory at an object leaf gives InvalidData, distinct from a
        // missing object or a file whose contents do not verify.
        create_directory(&path, 0o700);

        let journal = work.journal();
        let file = fsguard::open_regular_read(&work.staging(1)).unwrap();
        let store = Store::open(&work.root).unwrap();
        let mut source = LocalContent::new(&store);
        let error = journal.examine(
            1,
            Some((&file, file.metadata().unwrap().len())),
            &mut source,
        );
        assert!(
            matches!(error, Err(OverlayError::Io(error)) if error.kind() == io::ErrorKind::InvalidData),
            "{case}"
        );
        drop(store);

        work.seal();
        assert_eq!(work.export(), Err(Error::Source), "{case}");
        let folder = fsguard::open_directory(&work.output()).unwrap();
        assert_eq!(disk::names(&folder).unwrap(), ["by-id"], "{case}");
    }
}

#[test]
fn a_short_positional_staging_read_returns_io_from_examination() {
    let mut work = Work::new();
    let content = work.content(b"a");
    work.records = vec![bind(b"f", 1, content, 1)];
    work.staged(1, MarkState::Absent, b"");
    work.staged(2, marked(content, 1, 1), b"");
    let journal = work.journal();
    let store = Store::open(&work.root).unwrap();
    let mut source = LocalContent::new(&store);
    for id in 1..=2 {
        let file = fsguard::open_regular_read(&work.staging(id)).unwrap();
        // Model truncation after taking the file length, before the payload read.
        let length = j::STAGING_HEADER_LEN as u64 + 1;
        let result = journal.examine(id, Some((&file, length)), &mut source);
        assert!(
            matches!(result, Err(OverlayError::Io(error))
            if error.kind() == io::ErrorKind::UnexpectedEof),
            "stage {id}"
        );
    }
}

#[test]
fn a_mark_whose_content_is_unreadable_is_reported() {
    let mut work = Work::new();
    work.records = vec![file_create_record(b"f", 1), write(1, 0, b"ABCD")];
    let absent = GrainId::of(b"absent");
    work.staged(1, marked(absent, 4, 1), b"ABCD");
    let copied = work.copied(true);
    assert_stage(&copied, 1, "header-only-mark", &[("", b"ABCD")]);
}

#[test]
fn a_crash_between_the_mark_and_its_receipt_is_reported_only_after_an_edit() {
    let mut work = Work::new();
    let content = work.content(b"AB");
    work.records = vec![
        file_create_record(b"complete", 1),
        write(1, 0, b"AB"),
        file_create_record(b"edited", 2),
        write(2, 0, b"AB"),
        write(2, 0, b"Z"),
        write(2, 1, b"B"),
    ];
    work.staged(1, marked(content, 2, 1), b"AB");
    work.staged(2, marked(content, 2, 2), b"ZB");
    let copied = work.copied(true);
    assert_stage(&copied, 1, "ok", &[("", b"AB")]);
    let versions = [("", &b"ZB"[..]), ("mark header-mark", b"AB")];
    assert_stage(&copied, 2, "header-only-mark", &versions);
}

#[test]
fn an_unnamed_file_keeps_the_synced_version_its_body_lacks() {
    let mut work = Work::new();
    let content = work.content(b"ABCD");
    work.header.next_stage_id = 2;
    work.staged(1, marked(content, 4, 1), b"");
    work.staged(2, marked(content, 4, 1), b"AB");
    work.staged(3, marked(content, 4, 1), b"ABCD");
    let copied = work.copied(true);
    let lost = "header-only-mark,unnamed";
    assert_stage(
        &copied,
        1,
        lost,
        &[("", b""), ("mark header-mark", b"ABCD")],
    );
    let lost = "header-only-mark,unnamed-new";
    assert_stage(
        &copied,
        2,
        lost,
        &[("", b"AB"), ("mark header-mark", b"ABCD")],
    );
    assert_stage(&copied, 3, "unnamed-new", &[("", b"ABCD")]);
}

#[test]
fn a_rollback_a_newer_mark_and_a_lost_check_keep_three_versions() {
    let mut work = Work::new();
    let (old, new) = (work.content(b"AB"), work.content(b"XY"));
    work.records = vec![
        file_create_record(b"f", 1),
        rollback(1, old, 2),
        write(1, 0, b"XY"),
        write(1, 0, b"Z"),
    ];
    // An older version could fill the unchecked byte from the rollback's content.
    work.staged(1, marked(new, 2, 1), b"ZB");
    assert_stage(
        &work.copied(true),
        1,
        "header-only-mark,unverified,rolled-back",
        &[
            ("", b"ZB"),
            ("checkpoint rollback", b"AB"),
            ("mark header-mark", b"XY"),
        ],
    );
}

#[test]
fn a_replay_restores_a_cut_write_from_the_newer_mark() {
    let mut work = Work::new();
    let (old, new) = (work.content(b"AB"), work.content(b"XY"));
    work.records = vec![
        file_create_record(b"f", 1),
        rollback(1, old, 2),
        write(1, 0, b"XY"),
        write(1, 0, b"Z"),
        write(1, 1, b"Y"),
    ];
    work.staged(1, marked(new, 2, 1), b"Z");
    assert_stage(
        &work.copied(true),
        1,
        "header-only-mark,write-short,length,rolled-back",
        &[
            ("", b"Z"),
            ("replayed -", b"ZY"),
            ("checkpoint rollback", b"AB"),
            ("mark header-mark", b"XY"),
        ],
    );
}

#[test]
fn a_file_cut_to_its_header_keeps_the_synced_content_once() {
    let mut work = Work::new();
    let content = work.content(b"ABCD");
    work.records = vec![
        file_create_record(b"f", 1),
        write(1, 0, b"ABCD"),
        synced(1, content, 4, 1),
    ];
    work.staged(1, marked(content, 4, 1), b"");
    let copied = work.copied(true);
    let versions = [("", &b""[..]), ("replayed -", b"ABCD")];
    assert_stage(&copied, 1, "write-short,length", &versions);
}

#[test]
fn a_damaged_body_after_a_rollback_keeps_both_contents() {
    let mut work = Work::new();
    let (old, new) = (work.content(b"AAAA"), work.content(b"BBBB"));
    work.records = vec![file_create_record(b"f", 1), rollback(1, old, 4)];
    work.staged(1, marked(new, 4, 1), b"AA");
    assert_stage(
        &work.copied(true),
        1,
        "header-only-mark,length,rolled-back",
        &[
            ("", b"AA"),
            ("replayed -", b"AAAA"),
            ("mark header-mark", b"BBBB"),
        ],
    );
}

#[test]
fn a_mark_carried_from_before_the_journal_stays_ok_after_an_edit() {
    let mut work = Work::new();
    work.header.next_stage_id = 2;
    work.header.receipt_generation = 5;
    let base = work.content(b"ABCD");
    let mut rebind = bind(b"f", 1, base, 4);
    if let Record::StageBind { cause, .. } = &mut rebind {
        *cause = BindCause::Rebind;
    }
    work.records = vec![rebind, truncate(1, 2), write(1, 0, b"X")];
    work.staged(1, marked(base, 4, 5), b"XB");
    assert_stage(&work.copied(false), 1, "ok", &[("", b"XB")]);
}

#[test]
fn an_older_and_larger_mark_beside_a_newer_receipt_is_no_conflict() {
    let mut work = Work::new();
    let large = work.content(b"ABCDEFGH");
    let small = work.content(b"ABCD");
    work.records = vec![
        file_create_record(b"f", 1),
        write(1, 0, b"ABCDEFGH"),
        truncate(1, 4),
        write(1, 0, b"ABCD"),
        synced(1, small, 4, 2),
        file_create_record(b"cut", 2),
        write(2, 0, b"ABCDEFGH"),
        synced(2, large, 8, 3),
        truncate(2, 4),
        write(2, 0, b"ABCD"),
    ];
    work.staged(1, marked(large, 8, 1), b"ABCD");
    work.staged(2, marked(large, 8, 3), b"ABCD");
    let copied = work.copied(false);
    assert_stage(&copied, 1, "ok", &[("", b"ABCD")]);
    assert_stage(&copied, 2, "ok", &[("", b"ABCD")]);
}

/// Checks that inspection emitted no writer failure through a working subscriber.
#[track_caller]
fn copied_without_write_failure(work: &Work) -> Copied {
    let mut copied = None;
    let events = crate::observe::tests::capture(crate::observe::LogFormat::Json, "trace", || {
        copied = Some(work.copied(true));
        let _control = OverlayError::refused("stage missing");
    });
    let failures: Vec<_> = events
        .iter()
        .filter(|line| {
            line.contains(r#""event":"op.failed""#) && line.contains(r#""kind":"overlay_write""#)
        })
        .collect();
    assert_eq!(failures.len(), 1, "{events:?}");
    assert!(failures[0].contains(r#""class":"refused""#), "{events:?}");
    copied.unwrap()
}

#[test]
fn a_mark_that_contradicts_the_journal_is_not_used_but_kept() {
    let mut work = Work::new();
    let (used, other, conflict) = (
        work.content(b"AB"),
        work.content(b"XYZ"),
        work.content(b"XY"),
    );
    work.records = vec![
        file_create_record(b"above", 1),
        write(1, 0, b"ABC"),
        file_create_record(b"beyond", 2),
        bind(b"same-generation", 3, used, 2),
        synced(3, used, 2, 7),
        write(3, 0, b"Z"),
        file_create_record(b"missing-write", 4),
        write(4, 0, b"lost"),
    ];
    // Only the ceiling speaks against this mark: its size was written before.
    work.staged(1, marked(other, 3, CEILING + 1), b"ABC");
    work.staged(2, marked(other, 3, 5), b"");
    work.staged(3, marked(conflict, 2, 7), b"ZY");
    let copied = copied_without_write_failure(&work);
    let kept = |bytes| [("", bytes), ("mark header-mark", &b"XYZ"[..])];
    assert_stage(&copied, 1, "mark-conflict", &kept(b"ABC"));
    assert_stage(&copied, 2, "mark-conflict", &kept(b""));
    assert_stage(
        &copied,
        3,
        "mark-conflict,gap",
        &[
            ("", b"ZY"),
            ("replayed -", b"ZB"),
            ("checkpoint journal-mark", b"AB"),
            ("mark header-mark", b"XY"),
        ],
    );
    assert_stage(&copied, 4, "missing", &[]);
}

#[test]
fn the_mark_of_another_file_is_never_used() {
    let mut work = Work::new();
    let foreign = work.content(b"FOREIGN!");
    work.records = vec![file_create_record(b"f", 1), truncate(1, 8)];
    let header = staging_header(WRITER, 2, marked(foreign, 8, 1));
    put(&work.staging(1), &[header, vec![0; 8]].concat());
    assert_stage(&work.copied(true), 1, "misbound", &[("", &[0; 8])]);
}

#[test]
fn a_missing_file_is_rebuilt_from_what_can_be_read() {
    let mut work = Work::new();
    let base = work.content(b"base");
    let absent = GrainId::of(b"absent");
    work.records = vec![
        bind(b"rebuilt", 1, base, 4),
        truncate(1, 6),
        bind(b"unreadable", 2, absent, 4),
        file_create_record(b"unwritten", 3),
        write(3, 0, b"lost"),
    ];
    let copied = work.copied(true);
    let versions = [
        ("replayed -", &b"base\0\0"[..]),
        ("checkpoint base", b"base"),
    ];
    assert_stage(&copied, 1, "missing", &versions);
    assert_stage(&copied, 2, "missing,no-checkpoint", &[]);
    assert_stage(&copied, 3, "missing", &[]);
}
