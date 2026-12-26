// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A mount that ends inside the journal write of one overwrite: the same
//! write calls a kernel request reaches, on a real disk, then the next start
//! or `gran recover`.

use super::interrupted_overwrite::rollbacks;
use super::*;
use granary_fuse::OverlayMutation as M;

/// Writes `bytes` to `object` at `offset` without append mode, returning any
/// error as debug text.
pub(super) fn write(
    fixture: &mut EngineMount,
    object: u64,
    offset: u64,
    bytes: &[u8],
) -> Result<(), String> {
    fixture
        .ready
        .backend_for_test()
        .overlay_mutate(M::BoundWrite {
            object,
            offset,
            bytes,
            append: false,
        })
        .map_err(|error| format!("{error:?}"))
}

/// Puts `bytes`, those of the write whose record is the last one in the journal,
/// into its staged file. A mount writes bytes that replace others only after
/// appending all the operation's records.
pub(super) fn write_staged(stopped: &Stopped, bytes: &[u8]) {
    let input = input(&stopped.tree, &stopped.paths);
    let (_, records) = captured_records(&stopped.paths, &input);
    let Some(Record::WriteExtent {
        stage_id, offset, ..
    }) = records.last()
    else {
        panic!("premise: {records:?}");
    };
    let path = overlay_area(&stopped.paths, &input)
        .join("staging")
        .join(format!("{stage_id:016x}"));
    let mut body = std::fs::read(&path).unwrap();
    let start = journal::STAGING_HEADER_LEN + usize::try_from(*offset).unwrap();
    body[start..][..bytes.len()].copy_from_slice(bytes);
    std::fs::write(&path, body).unwrap();
}

/// The published `f.txt` with `edits` written over it.
fn edited(edits: &[(usize, &[u8])]) -> Vec<u8> {
    let mut bytes = FILE_CONTENT.to_vec();
    for (offset, edit) in edits {
        bytes[*offset..][..edit.len()].copy_from_slice(edit);
    }
    bytes
}

/// How far the second write gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// It completes.
    Whole,
    /// The journal has half of its records.
    Cut,
    /// The staged file also has its bytes already, as a power loss or an older
    /// version can leave it.
    CutAfterBytes,
}

/// `ABCDEF` is written into the published `f.txt` at 1, and with `owed` a
/// commit lands it but does not replace the journal. Then `zz` is written at 3.
/// The process ends there, or inside that write as `stop_at` says. Returns
/// what the next mount reads, after `gran recover` if asked, and the rollback
/// methods that `gran recover` and the mount report.
fn overwrite(stop_at: Stop, owed: bool, recover: bool) -> (Vec<u8>, Vec<String>, Vec<String>) {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let backend = fixture.ready.backend_for_test();
    let object = backend
        .overlay_open(&handler_path(b"f.txt"))
        .unwrap()
        .unwrap();
    backend.prepare_object(object).unwrap();
    write(&mut fixture, object, 1, b"ABCDEF").unwrap();
    if owed {
        let lane = construct_commit(&fixture.engine, &fixture.runtime, 90).unwrap();
        fixture
            .faults
            .arm("sync.commit", "before_replace", 1, crate::FaultAction::Fail);
        assert!(drive_commit(&fixture.engine, &fixture.runtime, &lane, 100).is_err());
    }
    if stop_at != Stop::Whole {
        fixture.faults.arm(
            "overlay.journal.append",
            "partial",
            1,
            crate::FaultAction::Crash,
        );
    }
    let answer = write(&mut fixture, object, 3, b"zz");
    assert_eq!(
        answer.is_err(),
        stop_at != Stop::Whole,
        "premise: {answer:?}"
    );
    let stopped = stop(fixture);
    if stop_at == Stop::CutAfterBytes {
        write_staged(&stopped, b"zz");
    }
    let recovery = Events::default();
    if recover {
        tracing::subscriber::with_default(recovery.subscriber(), || {
            recover_stopped_outcome(&stopped, crate::FaultControl::default(), None)
        })
        .unwrap();
    }
    let start = Events::default();
    let mut ready = restart(&stopped, &start).unwrap();
    let read = read_back(&mut ready, b"f.txt").unwrap();
    (read, rollbacks(&recovery), rollbacks(&start))
}

/// A whole overwrite keeps both edits. A cut one is undone, or returns the file
/// to its published content if the bytes that it replaced are gone. The first
/// process after it reports that.
#[track_caller]
fn check(owed: bool, recover: bool) {
    let whole = edited(&[(1, b"ABCDEF"), (3, b"zz")]);
    assert_eq!(
        overwrite(Stop::Whole, owed, recover),
        (whole, Vec::<String>::new(), Vec::<String>::new()),
        "whole"
    );
    for stop_at in [Stop::Cut, Stop::CutAfterBytes] {
        let kept: &[(usize, &[u8])] = if stop_at == Stop::CutAfterBytes && !owed {
            &[]
        } else {
            &[(1, b"ABCDEF")]
        };
        let (read, recovery, start) = overwrite(stop_at, owed, recover);
        let how = if stop_at == Stop::Cut {
            "undone"
        } else {
            "rolled_back"
        };
        let (first, second) = if recover {
            (recovery, start)
        } else {
            (start, recovery)
        };
        assert_eq!(read, edited(kept), "{stop_at:?}");
        assert_eq!(first, [how], "{stop_at:?}");
        assert!(second.is_empty(), "{stop_at:?}: {second:?}");
    }
}

#[test]
fn a_mount_returns_a_cut_overwrite_to_the_published_content() {
    check(false, false);
}

#[test]
fn recover_returns_a_cut_overwrite_to_the_published_content() {
    check(false, true);
}

#[test]
fn a_mount_returns_a_cut_overwrite_to_the_landed_content() {
    check(true, false);
}

#[test]
fn recover_returns_a_cut_overwrite_to_the_landed_content() {
    check(true, true);
}
