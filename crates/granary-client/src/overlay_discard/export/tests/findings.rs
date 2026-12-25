// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What an export reports about each staging file.

use super::versions::{assert_stage, marked};
use super::*;

/// Checks the findings for one new file with these records and staged payload.
#[track_caller]
fn assert_findings(records: impl IntoIterator<Item = Record>, payload: &[u8], expected: &str) {
    let mut work = Work::new();
    work.records.push(file_create_record(b"f", 1));
    work.records.extend(records);
    work.staged(1, MarkState::Absent, payload);
    let copied = work.copied(expected != "ok");
    assert_eq!(copied.versions(1)[""], payload);
    assert_eq!(copied.findings(1), expected, "{payload:?}");
}

#[test]
fn a_stage_that_agrees_with_the_journal_is_ok() {
    assert_findings([], b"", "ok");
    assert_findings([write(1, 2, b"ab")], b"\0\0ab", "ok");
    assert_findings([truncate(1, 3)], b"\0\0\0", "ok");
}

#[test]
fn staged_bytes_are_compared_with_every_write_and_gap() {
    let writes = || [write(1, 0, b"ab"), write(1, 4, b"cd")];
    for (payload, expected) in [
        (&b"ab\0\0cd"[..], "ok"),
        (b"aX\0\0cd", "write-mismatch"),
        (b"abX\0cd", "gap"),
        (b"ab\0\0c", "write-short,length"),
        (b"ab\0\0cd!", "length"),
        // Every range is compared, also after a difference.
        (b"abX\0cX", "write-mismatch,gap"),
        (b"aXX\0", "write-mismatch,write-short,length,gap"),
    ] {
        assert_findings(writes(), payload, expected);
    }
}

#[test]
fn a_lost_check_stays_a_finding_until_a_later_record_covers_its_bytes() {
    let xy = || write(1, 0, b"XY");
    let z = || write(1, 0, b"Z");
    // The check for the rest of the older write directly follows a write.
    assert_findings([xy(), z(), write(1, 1, b"Y")], b"ZY", "ok");
    // A later record can close the operation and leave a historical gap.
    let versions = [("", &b"ZY"[..]), ("replayed -", &b"Z\0"[..])];
    for historical in [false, true] {
        let mut work = Work::new();
        work.records = vec![file_create_record(b"f", 1), xy(), z()];
        if historical {
            work.records.push(Record::SetattrExec {
                at: location(b"f"),
                exec: true,
            });
        }
        work.staged(1, MarkState::Absent, b"ZY");
        assert_stage(
            &work.copied(true),
            1,
            "gap,unverified",
            &versions[..=usize::from(historical)],
        );
    }
    // An older version could fill the unchecked byte with zero and sync it.
    let mut work = Work::new();
    let content = work.content(b"Z\0");
    work.records = vec![
        file_create_record(b"f", 1),
        xy(),
        z(),
        synced(1, content, 2, 1),
    ];
    work.staged(1, MarkState::Absent, b"Z\0");
    assert_eq!(work.copied(true).findings(1), "unverified");
    assert_findings([xy(), z(), write(1, 1, b"!")], b"Z!", "ok");
    assert_findings([xy(), z(), truncate(1, 1), write(1, 0, b"Z")], b"Z", "ok");
    assert_findings([xy(), truncate(1, 1)], b"X", "gap,unverified");
}

#[test]
fn a_rollback_that_discarded_bytes_stays_a_finding() {
    let rollback = |discarded_bytes| Record::StageRollback {
        stage_id: 1,
        old_size: 2,
        anchor: None,
        discarded_bytes,
    };
    let xy = || write(1, 0, b"XY");
    assert_findings([xy(), rollback(2)], b"", "rolled-back");
    assert_findings([xy(), rollback(2), xy()], b"XY", "rolled-back");
    assert_findings([xy(), rollback(0)], b"", "ok");
}

#[test]
fn a_damaged_header_is_reported_and_the_payload_is_kept() {
    let sound = staging_header(WRITER, 1, MarkState::Absent);
    let mut undecodable = sound.clone();
    undecodable[0] ^= 1;
    let mark = marked(GrainId::of(b"mark"), 2, 1);
    let mut damaged = staging_header(WRITER, 1, mark);
    // The mark, its size, content, generation and check, ends at byte 149.
    damaged[148] ^= 1;
    for (header, expected) in [
        (sound, "ok"),
        (undecodable, "bad-header"),
        (staging_header([9; 16], 1, MarkState::Absent), "misbound"),
        (staging_header(WRITER, 2, MarkState::Absent), "misbound"),
        (damaged, "bad-mark"),
    ] {
        let mut work = Work::new();
        work.records = vec![file_create_record(b"f", 1), write(1, 0, b"ab")];
        put(&work.staging(1), &[header, b"ab".to_vec()].concat());
        let copied = work.copied(expected != "ok");
        assert_eq!(copied.findings(1), expected);
        assert_eq!(copied.versions(1)[""], b"ab");
    }
    let mut work = Work::new();
    work.records = vec![file_create_record(b"f", 1), write(1, 0, b"ab")];
    put(&work.staging(1), &[0; 159]);
    let copied = work.copied(true);
    assert_eq!(copied.findings(1), "short-header,write-short,length");
    assert_eq!(copied.versions(1)[""], b"");
}

#[test]
fn a_file_without_a_record_and_a_record_without_a_file_are_findings() {
    let mut work = Work::new();
    work.header.next_stage_id = 3;
    work.records = vec![
        file_create_record(b"f", 3),
        write(3, 0, b"ab"),
        file_create_record(b"empty", 4),
    ];
    work.staged(2, MarkState::Absent, b"old");
    work.staged(4, MarkState::Absent, b"");
    work.staged(5, MarkState::Absent, b"");
    let copied = work.copied(true);
    let found = [2, 3, 4, 5].map(|id| copied.findings(id));
    assert_eq!(found, ["unnamed", "missing", "ok", "unnamed-new"]);
    assert!(!copied.files.contains_key(&id_field(Some(3))));
    assert_eq!(
        copied.rows("stage")[0],
        format!(
            "0000000000000002 - - unnamed unknown - 3 {} - unnamed",
            GrainId::of(b"old").digest_hex()
        )
    );
}

#[test]
fn an_unnamed_empty_file_alone_is_exported_with_a_finding() {
    let work = Work::new();
    work.staged(1, MarkState::Absent, b"");
    assert_eq!(work.copied(true).findings(1), "unnamed-new");
}

#[test]
fn gaps_of_a_published_file_are_compared_with_its_content() {
    let mut work = Work::new();
    let base = work.content(b"base");
    work.records = vec![
        bind(b"same", 1, base, 4),
        bind(b"differs", 2, base, 4),
        bind(b"unreadable", 3, GrainId::of(b"absent"), 4),
    ];
    for (id, first) in [(1, b"X"), (2, b"X"), (3, b"X")] {
        work.records.push(write(id, 0, first));
    }
    work.staged(1, MarkState::Absent, b"Xase");
    work.staged(2, MarkState::Absent, b"XasE");
    work.staged(3, MarkState::Absent, b"Xase");
    let copied = work.copied(true);
    let found = [1, 2, 3].map(|id| copied.findings(id));
    assert_eq!(found, ["ok", "gap", "no-checkpoint"]);
}

#[test]
fn a_recreated_file_is_compared_with_its_anchor() {
    use crate::overlay_test_support::recreate;
    let mut work = Work::new();
    work.header.next_stage_id = 3;
    let content = work.content(b"kept");
    let anchor = Some(RecreateAnchor { content, size: 4 });
    work.records = vec![
        recreate(Some(location(b"named")), 1, anchor),
        recreate(None, 2, anchor),
    ];
    work.staged(1, MarkState::Absent, b"kept");
    work.staged(2, MarkState::Absent, b"lost");
    let copied = work.copied(true);
    let shown: Vec<_> = copied
        .rows("stage")
        .iter()
        .map(|row| {
            let fields: Vec<_> = row.split(' ').collect();
            [&fields[1..5], &fields[9..]].concat().join(" ")
        })
        .collect();
    // The journal records a detached stage as not executable whatever it was,
    // so the export reports its mode as unknown.
    assert_eq!(
        shown,
        ["named - recreated exec ok", "- - recreated unknown gap"]
    );
}

#[test]
fn a_lost_check_stays_a_finding_after_a_rollback_to_the_synced_content() {
    let mut work = Work::new();
    let content = work.content(b"Z\0");
    work.records = vec![
        file_create_record(b"f", 1),
        write(1, 0, b"XY"),
        write(1, 0, b"Z"),
        synced(1, content, 2, 1),
        Record::StageRollback {
            stage_id: 1,
            old_size: 2,
            anchor: Some(RecreateAnchor { content, size: 2 }),
            discarded_bytes: 0,
        },
    ];
    work.staged(1, MarkState::Absent, b"Z\0");
    assert_eq!(work.copied(true).findings(1), "unverified");
}

#[test]
fn a_damaged_mark_is_reported_beside_a_foreign_header() {
    let mut work = Work::new();
    work.records = vec![file_create_record(b"f", 1)];
    let mark = marked(GrainId::of(b"mark"), 2, 1);
    let mut header = staging_header(WRITER, 2, mark);
    header[148] ^= 1;
    put(&work.staging(1), &header);
    assert_eq!(work.copied(true).findings(1), "misbound,bad-mark");
}

#[test]
fn a_file_of_several_grains_is_compared_and_copied_whole() {
    let first: Vec<u8> = (0..65_536_u32).map(|n| n.to_be_bytes()[3]).collect();
    let second: Vec<u8> = (0..100_000_u32).map(|n| n.to_be_bytes()[2]).collect();
    let whole = [first.as_slice(), &second].concat();
    let mut damaged = whole.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for (present, payload, expected) in [
        (true, &whole, "ok"),
        (true, &damaged, "gap"),
        // The missing grain does not hide the difference behind it.
        (false, &damaged, "gap,no-checkpoint"),
    ] {
        let mut work = Work::new();
        let base = work.content_of_grains(&[(&first, present), (&second, true)]);
        work.records = vec![bind(b"f", 1, base, whole.len() as u64)];
        work.staged(1, MarkState::Absent, payload);
        let copied = work.copied(expected != "ok");
        assert_eq!(copied.findings(1), expected);
        assert_eq!(copied.versions(1)[""], payload.as_slice());
    }
}
