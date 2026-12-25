// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A mount that ends inside the journal write of one overwrite: the same
//! write calls a kernel request reaches, on a real disk, then the next start
//! or `gran recover`.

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

/// The published `f.txt` with `edits` written over it.
fn edited(edits: &[(usize, &[u8])]) -> Vec<u8> {
    let mut bytes = FILE_CONTENT.to_vec();
    for (offset, edit) in edits {
        bytes[*offset..][..edit.len()].copy_from_slice(edit);
    }
    bytes
}

/// `ABCDEF` is written into the published `f.txt` at 1, and with `owed` a
/// commit lands it but does not replace the journal. Then `zz` is written at 3.
/// With `cut` the process ends when the journal has half of that write's
/// records. Returns what the next mount reads, after `gran recover` if asked,
/// and the rollbacks that `gran recover` and the mount report.
fn overwrite(cut: bool, owed: bool, recover: bool) -> (Vec<u8>, usize, usize) {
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
    if cut {
        fixture.faults.arm(
            "overlay.journal.append",
            "partial",
            1,
            crate::FaultAction::Crash,
        );
    }
    let answer = write(&mut fixture, object, 3, b"zz");
    assert_eq!(answer.is_err(), cut, "premise: {answer:?}");
    let stopped = stop(fixture);
    let rollbacks = |events: &Events| events.lines_of("overlay.stage_rolled_back").len();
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

/// A whole overwrite keeps both edits. A cut one returns the file to its
/// published content, and the first process after it reports that.
fn check(owed: bool, recover: bool) {
    let whole = edited(&[(1, b"ABCDEF"), (3, b"zz")]);
    assert_eq!(overwrite(false, owed, recover), (whole, 0, 0), "whole");
    let published = edited(if owed { &[(1, b"ABCDEF")] } else { &[] });
    let (read, recovery, start) = overwrite(true, owed, recover);
    let reported = if recover { recovery } else { start };
    assert_eq!((read, reported), (published, 1), "cut");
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
