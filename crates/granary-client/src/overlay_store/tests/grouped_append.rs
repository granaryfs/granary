// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! One write or truncate appends its record and the records of the extent
//! parts it leaves in one journal append.

use super::*;

#[derive(Clone, Copy, Debug)]
pub(super) enum Operation {
    Write(u64, &'static [u8]),
    Truncate(u64),
}

impl Operation {
    /// Applies the write or truncate to a fixture stage.
    pub(super) fn run(self, f: &mut Fixture, id: u64) -> Result<(), OverlayError> {
        match self {
            Self::Write(offset, bytes) => f
                .overlay
                .write(&mut f.store, &f.owner, id, offset, bytes)
                .map(|_| ()),
            Self::Truncate(size) => f.overlay.truncate(&mut f.store, &f.owner, id, size),
        }
    }

    /// Whether it changes staged bytes of `abcdef` before its journal append.
    fn overwrites(self) -> bool {
        matches!(self, Self::Write(0..6, _))
    }
}

/// Operations on `abcdef`, written once, with the record count and the
/// content that each leaves.
const OPERATIONS: [(Operation, usize, &[u8]); 8] = [
    (Operation::Write(6, b"zz"), 1, b"abcdefzz"),
    (Operation::Write(0, b"zzzzzz"), 1, b"zzzzzz"),
    (Operation::Write(0, b"zz"), 2, b"zzcdef"),
    (Operation::Write(2, b"zz"), 3, b"abzzef"),
    (Operation::Truncate(0), 1, b""),
    (Operation::Truncate(3), 2, b"abc"),
    (Operation::Truncate(6), 1, b"abcdef"),
    (Operation::Truncate(8), 1, b"abcdef\0\0"),
];

/// A new file that holds `abcdef`, fsynced if `synced`, and the journal.
fn started(synced: bool) -> (Fixture, u64, Vec<u8>) {
    let mut f = Fixture::new();
    let id = f.create();
    f.write(id, b"abcdef");
    if synced {
        f.sync(id, 1);
    }
    let journal = f.io.bytes(&f.overlay.journal_path());
    (f, id, journal)
}

/// The frame lengths of the records that `after` holds behind `before`.
pub(super) fn appended(before: &[u8], after: &[u8]) -> Vec<usize> {
    let scan = codec::scan_journal(before).unwrap();
    let mut frames = Vec::new();
    codec::scan_journal_with(after, |seq, record| {
        if seq >= scan.state.next_seq() {
            let frame = codec::encode_record(&scan.header, seq, record).unwrap();
            frames.push(frame.len());
        }
    })
    .unwrap();
    assert_eq!(before.len() + frames.iter().sum::<usize>(), after.len());
    frames
}

/// The file as a reader gets it, which is all that its staged file holds.
pub(super) fn read(f: &mut Fixture, id: u64) -> Vec<u8> {
    let bytes = f
        .overlay
        .read_stage(&mut f.store, &f.owner, id, 0, 16)
        .unwrap();
    let staged = f.io.bytes(&f.overlay.stage_path(id));
    assert_eq!(&staged[codec::STAGING_HEADER_LEN..], bytes);
    bytes
}

/// The whole group reaches the journal file in one write. The next start also
/// gives the staged file the length that a stopped truncate had not set yet.
#[test]
fn a_kill_after_the_append_keeps_the_whole_operation() {
    let mut longest = 0;
    for synced in [false, true] {
        for (operation, count, content) in OPERATIONS {
            let (mut f, id, before) = started(synced);
            let faults = f.overlay.fault_control();
            faults.arm("overlay.journal.append", "after", 1, FaultAction::Crash);
            let cursor = f.io.0.lock().unwrap().trace.len();
            assert!(
                matches!(operation.run(&mut f, id), Err(OverlayError::InjectedCrash)),
                "{operation:?}"
            );
            let frames = appended(&before, &f.io.bytes(&f.overlay.journal_path()));
            longest = longest.max(frames.iter().sum());
            let write = ("write".to_owned(), f.overlay.journal_path());
            let steps = f.persistence_since(cursor);
            let staged = f.io.bytes(&f.overlay.stage_path(id)).len() - codec::STAGING_HEADER_LEN;
            let length = match operation {
                Operation::Write(..) => content.len(),
                Operation::Truncate(_) => b"abcdef".len(),
            };
            assert_eq!(
                (steps.iter().filter(|step| **step == write).count(), staged),
                (1, length),
                "{operation:?} synced={synced}, stopped"
            );
            f.reopen_after_kill(id).unwrap();
            let summary = f.overlay.summary();
            assert_eq!(
                (
                    frames.len(),
                    read(&mut f, id).as_slice(),
                    summary.rolled_back_stages,
                    summary.rolled_back_bytes,
                ),
                (count, content, 0, 0),
                "{operation:?} synced={synced}"
            );
        }
    }
    assert_eq!(
        longest, 303,
        "a write between two kept parts is the longest"
    );
}

/// The summary, the cursor, the accepted records and the extents are those of
/// a replay. The live store also knows which record is the operation's own:
/// only that one changes content and ends the dirty span. A replay takes every
/// extent record for a change, so its span ends at the last of the group.
#[test]
fn a_grouped_append_is_accepted_as_a_replay_folds_it() {
    for (operation, count, content) in OPERATIONS {
        let (mut f, id, _) = started(false);
        let first = f.overlay.summary().records + 1;
        operation.run(&mut f, id).unwrap();
        let accepted = |f: &Fixture| {
            let history = &f.overlay.history.records;
            (
                f.overlay.summary(),
                f.overlay.journal_cursor().unwrap(),
                history
                    .iter()
                    .map(|e| (e.seq, e.record.clone()))
                    .collect::<Vec<_>>(),
                f.overlay.namespace.stages[&id].extents.clone(),
            )
        };
        let changes = |f: &Fixture| {
            let group = f.overlay.history.records.iter().filter(|e| e.seq >= first);
            (
                group.map(|e| e.content_change).collect::<Vec<_>>(),
                f.overlay.dirty_spans.last().unwrap().last_seq,
            )
        };
        let last = first + count as u64 - 1;
        // A truncate to the same size leaves no work for a commit.
        let clean = matches!(operation, Operation::Truncate(6));
        let own: Vec<_> = (0..count).map(|n| n == 0).collect();
        let live = accepted(&f);
        assert_eq!(live.0.records, last, "{operation:?}");
        assert_eq!(
            changes(&f),
            (own, first - u64::from(clean)),
            "{operation:?}, live"
        );
        f.reopen().unwrap();
        assert_eq!(accepted(&f), live, "{operation:?}");
        assert_eq!(
            changes(&f),
            (vec![true; count], last - u64::from(clean)),
            "{operation:?}, replayed"
        );
        assert_eq!(read(&mut f, id), content, "{operation:?}");
    }
}

/// A refused append, or one cut at the start, the middle and the end of each
/// record, leaves the journal as it was. An overwrite has changed the staged
/// bytes by then: the next start returns the file to its last durable content
/// and reports it, or refuses if the bytes were acknowledged.
#[test]
fn a_refused_append_leaves_no_record_of_the_operation() {
    for synced in [false, true] {
        for (operation, count, _) in OPERATIONS {
            let (mut f, id, before) = started(synced);
            operation.run(&mut f, id).unwrap();
            let frames = appended(&before, &f.io.bytes(&f.overlay.journal_path()));
            assert_eq!(frames.len(), count, "{operation:?}");
            let mut cuts = vec![0];
            for frame in frames {
                let start = cuts[cuts.len() - 1];
                cuts.extend([start + frame / 2, start + frame]);
            }
            let partial = cuts
                .into_iter()
                .map(|cut| ("partial", FaultAction::Short(cut)));
            for (phase, action) in [("before", FaultAction::Fail)].into_iter().chain(partial) {
                let row = format!("{operation:?} synced={synced} {phase} {action:?}");
                let (mut f, id, before) = started(synced);
                let faults = f.overlay.fault_control();
                faults.arm("overlay.journal.append", phase, 1, action);
                assert!(operation.run(&mut f, id).is_err(), "{row}");
                assert_eq!(
                    (
                        f.io.bytes(&f.overlay.journal_path()) == before,
                        f.overlay.readiness(),
                    ),
                    (true, OverlayReadiness::Poisoned),
                    "{row}"
                );
                let start = f.reopen_after_kill(id).map_err(|error| error.to_string());
                if synced && operation.overwrites() {
                    let refusal = "overlay refused: live extent mismatch";
                    assert_eq!(start, Err(refusal.to_owned()), "{row}");
                    continue;
                }
                start.unwrap();
                let (content, stages, bytes): (&[u8], _, _) = if operation.overwrites() {
                    (b"", 1, 6)
                } else {
                    (b"abcdef", 0, 0)
                };
                let summary = f.overlay.summary();
                assert_eq!(
                    (
                        read(&mut f, id).as_slice(),
                        summary.rolled_back_stages,
                        summary.rolled_back_bytes,
                    ),
                    (content, stages, bytes),
                    "{row}"
                );
            }
        }
    }
}

/// A write gives the parts it keeps of a fsynced extent records of its own,
/// newer than the fsync. If a refused overwrite changes such a part, the next
/// start returns the file to the fsynced content, without the write between.
#[test]
fn a_refused_overwrite_of_a_kept_part_also_drops_the_write_before_it() {
    let (mut f, id, _) = started(true);
    Operation::Write(2, b"zz").run(&mut f, id).unwrap();
    let faults = f.overlay.fault_control();
    faults.arm("overlay.journal.append", "before", 1, FaultAction::Fail);
    assert!(Operation::Write(0, b"X").run(&mut f, id).is_err());
    f.reopen_after_kill(id).unwrap();
    let summary = f.overlay.summary();
    assert_eq!(
        (
            read(&mut f, id).as_slice(),
            summary.rolled_back_stages,
            summary.rolled_back_bytes,
        ),
        (&b"abcdef"[..], 1, 6)
    );
}
