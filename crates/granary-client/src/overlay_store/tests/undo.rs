// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A write puts its records in the journal before the bytes that they replace.
//! A stop between the two leaves the old bytes, so the next start removes the
//! operation from the journal instead of returning the file to its checkpoint.

use super::cut_operation::{MARK, Script, Step, frame_ends, local_content, refused, staged};
use super::grouped_append::write_staged;
use super::rollback::{MISMATCH, corrupt_extent, log_reopen, stage_reports};
use super::upgrade::make_older;
use super::*;

const APPEND: &str = "overlay.journal.append";
const STAGE_WRITE: &str = "overlay.stage.write";

/// Published content, steps and the operation that is stopped. Then the
/// content before it and after it, and the checkpoint.
type Row = (
    Option<&'static [u8]>,
    &'static [Step],
    Step,
    &'static [u8],
    &'static [u8],
    &'static [u8],
);

/// `abcdef`, fsynced, with an unsynced `XY` over its end.
const SYNCED: &[Step] = &[Step::Write(0, b"abcdef"), Step::Sync, Step::Write(4, b"XY")];
const UNSYNCED: &[Step] = &[Step::Write(0, b"abcdXY")];

const ROWS: [Row; 15] = [
    (
        None,
        SYNCED,
        Step::Write(1, b"zz"),
        b"abcdXY",
        b"azzdXY",
        b"abcdef",
    ),
    (
        None,
        SYNCED,
        Step::Write(0, b"zz"),
        b"abcdXY",
        b"zzcdXY",
        b"abcdef",
    ),
    (
        None,
        SYNCED,
        Step::Write(0, b"zzzzzz"),
        b"abcdXY",
        b"zzzzzz",
        b"abcdef",
    ),
    (
        None,
        SYNCED,
        Step::Write(5, b"zzz"),
        b"abcdXY",
        b"abcdXzzz",
        b"abcdef",
    ),
    // The part inside the file equals the bytes that are there.
    (
        None,
        SYNCED,
        Step::Write(4, b"XYzz"),
        b"abcdXY",
        b"abcdXYzz",
        b"abcdef",
    ),
    (
        None,
        SYNCED,
        Step::Write(6, b"zz"),
        b"abcdXY",
        b"abcdXYzz",
        b"abcdef",
    ),
    (
        None,
        SYNCED,
        Step::Write(8, b"zz"),
        b"abcdXY",
        b"abcdXY\0\0zz",
        b"abcdef",
    ),
    (
        None,
        SYNCED,
        Step::Truncate(3),
        b"abcdXY",
        b"abc",
        b"abcdef",
    ),
    (None, SYNCED, Step::Truncate(0), b"abcdXY", b"", b"abcdef"),
    (
        None,
        SYNCED,
        Step::Truncate(8),
        b"abcdXY",
        b"abcdXY\0\0",
        b"abcdef",
    ),
    (
        None,
        UNSYNCED,
        Step::Write(1, b"zz"),
        b"abcdXY",
        b"azzdXY",
        b"",
    ),
    (
        None,
        UNSYNCED,
        Step::Write(5, b"zzz"),
        b"abcdXY",
        b"abcdXzzz",
        b"",
    ),
    // Published bytes have no extent: the anchor restores them.
    (
        Some(b"abcdef"),
        &[],
        Step::Write(1, b"zz"),
        b"abcdef",
        b"azzdef",
        b"abcdef",
    ),
    (
        Some(b"abcdef"),
        &[],
        Step::Write(5, b"zzz"),
        b"abcdef",
        b"abcdezzz",
        b"abcdef",
    ),
    (
        Some(b"abcdef"),
        &[Step::Write(2, b"XY")],
        Step::Write(1, b"zz"),
        b"abXYef",
        b"azzYef",
        b"abcdef",
    ),
];

/// What the next start does with a stopped operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Next {
    /// No record of it is left, and nothing is reported.
    Unrecorded,
    Undone,
    Kept,
    RolledBack,
}

/// Runs `step` on `s` and returns its error.
fn stopped(s: &mut Script, step: Step) -> Option<OverlayError> {
    let (f, id) = (&mut s.f, s.id);
    match step {
        Step::Write(offset, bytes) => f
            .overlay
            .write(&mut f.store, &f.owner, id, offset, bytes)
            .err(),
        Step::Truncate(size) => f.overlay.truncate(&mut f.store, &f.owner, id, size).err(),
        step => panic!("no payload operation: {step:?}"),
    }
}

/// Runs `step` with a crash after its journal append and before any byte that
/// it replaces.
fn stop_after_append(s: &mut Script, step: Step) {
    s.f.overlay
        .fault_control()
        .arm(APPEND, "after", 1, FaultAction::Crash);
    assert!(matches!(
        stopped(s, step),
        Some(OverlayError::InjectedCrash)
    ));
}

/// Restarts and returns the `how` of each reported stage.
fn restart(s: &mut Script) -> Vec<&'static str> {
    let (result, log) = log_reopen(
        &mut s.f,
        FaultControl::default(),
        observe::LogPaths::Redacted,
    );
    result.unwrap();
    hows(&log)
}

/// The `how` of each stage report in `log`.
fn hows(log: &str) -> Vec<&'static str> {
    stage_reports(log)
        .into_iter()
        .map(|line| {
            ["undone", "rolled_back"]
                .into_iter()
                .find(|how| line.contains(&format!("\"how\":\"{how}\"")))
                .unwrap()
        })
        .collect()
}

/// Predicts recovery from the admitted frames and the fixture's prior writes.
fn next(s: &Script, records_before: usize, whole: usize, row: &Row) -> Next {
    let (base, steps, last, old, new, _) = *row;
    let records = {
        let journal = s.journal();
        let kept = codec::scan_journal(&journal).unwrap().valid_len;
        frame_ends(&journal[..kept]).len() - records_before
    };
    let bytes = staged(&s.f, s.id);
    if records == 0 {
        Next::Unrecorded
    } else if records == whole && (matches!(last, Step::Truncate(_)) || bytes == new) {
        Next::Kept
    } else if match base {
        None => bytes.starts_with(old),
        Some(_) => match steps {
            [] => true,
            [Step::Write(offset, data)] => {
                let offset = usize::try_from(*offset).unwrap();
                bytes.get(offset..offset + data.len()) == Some(*data)
            }
            _ => panic!("unexpected writes over the published base: {steps:?}"),
        },
    } {
        Next::Undone
    } else {
        Next::RolledBack
    }
}

/// Stops each operation before, inside and after each of its writes. Unsynced
/// writes before it survive every stop that leaves the replaced bytes.
#[test]
fn a_stop_at_each_point_of_an_operation_leaves_a_whole_content() {
    use Next::{Kept, RolledBack, Undone, Unrecorded};
    let mut seen = BTreeSet::new();
    for row in &ROWS {
        let (base, steps, last, old, new, checkpoint) = *row;
        let whole = {
            let mut s = Script::new(base);
            s.run(steps);
            let before = frame_ends(&s.journal()).len();
            s.step(last);
            frame_ends(&s.journal()).len() - before
        };
        let points = [APPEND, STAGE_WRITE, "overlay.stage.truncate"]
            .into_iter()
            .flat_map(|name| ["before", "partial", "after"].map(|phase| (name, phase)));
        for (name, phase) in points {
            for action in [FaultAction::Fail, FaultAction::Crash] {
                for occurrence in 1.. {
                    let mut s = Script::new(base);
                    s.run(steps);
                    let before = frame_ends(&s.journal()).len();
                    let faults = s.f.overlay.fault_control();
                    faults.arm(name, phase, occurrence, action);
                    if stopped(&mut s, last).is_none() {
                        assert!(occurrence < 4, "premise: {last:?} {name} {phase}");
                        break;
                    }
                    let place = format!(
                        "{base:?} {steps:?} {last:?} {name} {phase} {occurrence} {action:?}"
                    );
                    let next = next(&s, before, whole, row);
                    seen.insert((matches!(last, Step::Truncate(_)), next));
                    let (content, reported): (_, &[&str]) = match next {
                        Next::Unrecorded => (old, &[]),
                        Next::Undone => (old, &["undone"]),
                        Next::Kept => (new, &[]),
                        Next::RolledBack => (checkpoint, &["rolled_back"]),
                    };
                    s.f.io.sync(&s.f.overlay.stage_path(s.id)).unwrap();
                    s.f.io.sync(&s.f.overlay.journal_path()).unwrap();
                    s.f.io.crash();
                    assert_eq!(restart(&mut s), reported, "{place}");
                    assert_eq!(s.read(), content, "{place}");
                    assert_eq!(
                        s.f.overlay.summary().rolled_back_stages,
                        reported.len() as u64,
                        "{place}"
                    );
                    let settled = s.f.journal_and_stages();
                    let again: &[&str] = if next == Next::RolledBack {
                        reported
                    } else {
                        &[]
                    };
                    assert_eq!(restart(&mut s), again, "{place}, second start");
                    assert_eq!(s.f.journal_and_stages(), settled, "{place}, second start");
                    s.step(Step::Write(0, b"new"));
                    s.f.reopen().unwrap();
                    assert_eq!(&s.read()[..3], b"new", "{place}, later write");
                }
            }
        }
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [
            (false, Unrecorded),
            (false, Undone),
            (false, Kept),
            (false, RolledBack),
            (true, Unrecorded),
            (true, Undone),
            (true, Kept),
        ]
    );
}

/// No extent describes a hole, so an undo cannot check it. The repair after the
/// undo makes it zero again.
#[test]
fn a_partly_written_hole_is_zero_again_after_an_undo() {
    for synced in [false, true] {
        let mut s = Script::new(None);
        s.step(Step::Write(4, b"XY"));
        if synced {
            s.step(Step::Sync);
        }
        s.f.overlay
            .fault_control()
            .arm(STAGE_WRITE, "partial", 1, FaultAction::Crash);
        assert!(stopped(&mut s, Step::Write(1, b"zz")).is_some());
        assert_eq!(staged(&s.f, s.id), b"\0z\0\0XY", "premise");
        assert_eq!(restart(&mut s), ["undone"], "synced={synced}");
        assert_eq!(s.read(), b"\0\0\0\0XY", "synced={synced}");
    }
}

/// The old bytes leave the staged file only after the records are appended,
/// and an overwrite inside the file costs one write of each file.
#[test]
fn a_write_appends_its_records_before_it_replaces_bytes() {
    for (last, order) in [
        (Step::Write(1, b"zz"), &["journal", "stage"][..]),
        (Step::Write(5, b"zzz"), &["stage", "journal", "stage"]),
        (Step::Write(6, b"zz"), &["stage", "journal"]),
        (Step::Write(8, b"zz"), &["stage", "stage", "journal"]),
    ] {
        let mut s = Script::new(None);
        s.step(Step::Write(0, b"abcdef"));
        let cursor = s.f.io.0.lock().unwrap().trace.len();
        s.step(last);
        let journal = s.f.overlay.journal_path();
        let writes: Vec<_> =
            s.f.persistence_since(cursor)
                .into_iter()
                .filter(|(op, _)| op == "write")
                .map(|(_, path)| if path == journal { "journal" } else { "stage" })
                .collect();
        assert_eq!(writes, order, "{last:?}");
    }
}

/// An unfinished commit does not hide the undo of a later write.
#[test]
fn an_undo_beside_an_owed_commit_keeps_the_captured_bytes() {
    for landed in [false, true] {
        for (last, partial) in [
            (Step::Write(1, b"zz"), false),
            (Step::Write(1, b"zz"), true),
        ] {
            let mut s = Script::new(None);
            s.run(&[Step::Write(0, b"abcdef"), Step::Commit]);
            if landed {
                s.landed(0);
            }
            if partial {
                s.f.overlay
                    .fault_control()
                    .arm(STAGE_WRITE, "partial", 1, FaultAction::Crash);
                assert!(stopped(&mut s, last).is_some());
                // A captured byte is gone, and no checkpoint has it yet.
                assert_eq!(s.starts_unchanged(), refused(MISMATCH), "landed={landed}");
                continue;
            }
            stop_after_append(&mut s, last);
            assert_eq!(restart(&mut s), ["undone"], "landed={landed}");
            assert_eq!(
                (staged(&s.f, s.id), s.f.overlay.readiness()),
                (b"abcdef".to_vec(), OverlayReadiness::PendingRecovery),
                "landed={landed}"
            );
        }
    }
}

/// A record of any kind after the operation proves that it was finished, so
/// missing bytes are a loss and the file returns to its checkpoint.
#[test]
fn an_operation_before_another_record_is_not_undone() {
    let records = [
        Record::Create {
            at: at("g"),
            kind: codec::CreateKind::Dir,
        },
        Record::IntentRegistered {
            generation: 9,
            prepared_root: grain(2),
            cause: codec::IntentCause::DirectorySync,
        },
    ];
    for record in records {
        let mut s = Script::new(None);
        s.run(SYNCED);
        stop_after_append(&mut s, Step::Write(1, b"zz"));
        let journal = s.journal();
        let scan = codec::scan_journal(&journal).unwrap();
        let frame = codec::encode_record(&scan.header, scan.state.next_seq(), &record).unwrap();
        s.f.io
            .mutate(&s.f.overlay.journal_path(), |b| b.extend_from_slice(&frame));
        assert_eq!(restart(&mut s), ["rolled_back"], "{record:?}");
        assert_eq!(s.read(), b"abcdef", "{record:?}");
    }
}

/// A replaced extent must pass whole, also outside the range of the write.
#[test]
fn an_operation_over_a_damaged_extent_is_not_undone() {
    for (damaged, reported, content) in [
        (Some(3), "rolled_back", b"abcdef"),
        (None, "undone", b"ABCDef"),
    ] {
        let mut s = Script::new(None);
        s.run(&[
            Step::Write(0, b"abcdef"),
            Step::Sync,
            Step::Write(0, b"ABCD"),
        ]);
        stop_after_append(&mut s, Step::Write(1, b"zz"));
        if let Some(offset) = damaged {
            write_staged(&s.f, s.id, offset, b"?");
        }
        assert_eq!(restart(&mut s), [reported]);
        assert_eq!(s.read(), content);
    }
}

/// The staging header names a synced version the journal has no receipt of.
/// The operation could follow bytes that an fsync answered for.
#[test]
fn an_operation_beside_an_unmatched_mark_is_not_undone() {
    let build = || {
        let mut s = Script::new(None);
        s.run(SYNCED);
        s
    };
    let mut s = build();
    let content = local_content(&mut s.f, b"abcdXY");
    let f = &mut s.f;
    let capture = f.overlay.capture(&mut f.store, &f.owner, s.id).unwrap();
    f.overlay
        .flush_boundary(&mut f.store, &f.owner, &capture)
        .unwrap();
    f.overlay
        .fault_control()
        .arm("overlay.mark.sync", "after", 1, FaultAction::Crash);
    assert!(f.record_synced(&capture, 9, content).is_err());
    let marked = f.io.bytes(&f.overlay.stage_path(s.id));
    for (cut, refusal) in [(false, MISMATCH), (true, MARK)] {
        let mut s = build();
        stop_after_append(&mut s, Step::Write(1, b"zz"));
        if cut {
            let ends = frame_ends(&s.journal());
            let kept = ends[ends.len() - 2];
            s.f.io
                .mutate(&s.f.overlay.journal_path(), |b| b.truncate(kept));
        }
        s.f.io.mutate(&s.f.overlay.stage_path(s.id), |body| {
            body[..codec::STAGING_HEADER_LEN].copy_from_slice(&marked[..codec::STAGING_HEADER_LEN]);
        });
        assert_eq!(s.starts_unchanged(), refused(refusal), "cut={cut}");
    }
}

/// Every stop of the undo leaves a journal that the next start finishes to the
/// same content. Only a stop between the cut and the report loses the report.
#[test]
fn a_stop_during_an_undo_finishes_at_the_next_start() {
    for (name, phase, durable) in [
        ("overlay.tail.cut", "before", false),
        ("overlay.tail.cut", "after-cut", false),
        ("overlay.tail.cut", "after-sync", true),
        ("overlay.stage.rollback_report", "before", true),
        ("overlay.stage.sync", "before", true),
        ("overlay.stage.dir_sync", "before", true),
    ] {
        let mut s = Script::new(None);
        s.run(SYNCED);
        stop_after_append(&mut s, Step::Write(5, b"zzz"));
        s.f.io.sync(&s.f.overlay.stage_path(s.id)).unwrap();
        s.f.io.sync(&s.f.overlay.journal_path()).unwrap();
        let faults = FaultControl::default();
        faults.arm(name, phase, 1, FaultAction::Crash);
        let (result, log) = log_reopen(&mut s.f, faults, observe::LogPaths::Redacted);
        assert!(
            matches!(result, Err(OverlayError::InjectedCrash)),
            "{name} {phase}: {result:?}"
        );
        let reported = durable && name.starts_with("overlay.stage") && !name.ends_with("report");
        assert_eq!(hows(&log).len(), usize::from(reported), "{name} {phase}");
        s.f.io.crash();
        let expected: &[&str] = if durable { &[] } else { &["undone"] };
        assert_eq!(restart(&mut s), expected, "{name} {phase}");
        assert_eq!(s.read(), b"abcdXY", "{name} {phase}");
    }
}

/// A disk that refuses to shorten the journal changes nothing.
#[test]
fn a_refused_journal_cut_leaves_the_undo_for_the_next_start() {
    let mut s = Script::new(None);
    s.run(SYNCED);
    stop_after_append(&mut s, Step::Write(1, b"zz"));
    let before = s.f.io.tree();
    {
        let mut io = s.f.io.0.lock().unwrap();
        io.fail = Some("resize");
        io.fail_path = Some(s.f.overlay.journal_path());
    }
    assert!(matches!(s.f.reopen(), Err(OverlayError::Io(_))));
    assert_eq!(s.f.io.tree(), before);
    assert_eq!(restart(&mut s), ["undone"]);
    assert_eq!(s.read(), b"abcdXY");
}

/// A script whose `f` waits for an undo, beside a file `g` that lost unsynced
/// bytes. Returns the stage of `g`.
fn undo_beside_a_rollback() -> (Script, u64) {
    let mut s = Script::new(None);
    s.run(SYNCED);
    let f = &mut s.f;
    let g = f
        .overlay
        .create_file(&mut f.store, &f.owner, at("g"), false)
        .unwrap();
    f.write(g, b"original");
    f.sync(g, 5);
    f.write(g, b"buffered");
    stop_after_append(&mut s, Step::Write(1, b"zz"));
    s.f.io.sync(&s.f.overlay.stage_path(s.id)).unwrap();
    corrupt_extent(&mut s.f, g);
    (s, g)
}

/// One rename installs the undo of one file and the rollback of another. A
/// stop before it repeats both; after it the undo has left no trace.
#[test]
fn an_undo_and_a_rollback_become_durable_together() {
    for (phase, durable) in [
        (None, false),
        (Some("rename"), false),
        (Some("after_dir_sync"), true),
    ] {
        let (mut s, g) = undo_beside_a_rollback();
        if let Some(phase) = phase {
            let before = s.journal();
            let faults = FaultControl::default();
            faults.arm("overlay.journal.rollback", phase, 1, FaultAction::Crash);
            let (result, log) = log_reopen(&mut s.f, faults, observe::LogPaths::Redacted);
            assert!(matches!(result, Err(OverlayError::InjectedCrash)));
            assert_eq!(hows(&log), [""; 0], "{phase}");
            s.f.io.crash();
            assert_eq!(s.journal() == before, !durable, "{phase}");
        }
        let expected: &[&str] = if durable {
            &["rolled_back"]
        } else {
            &["undone", "rolled_back"]
        };
        assert_eq!(restart(&mut s), expected, "{phase:?}");
        assert_eq!(
            (
                s.read(),
                staged(&s.f, g),
                s.f.overlay.summary().rolled_back_stages
            ),
            (
                b"abcdXY".to_vec(),
                b"original".to_vec(),
                expected.len() as u64
            ),
            "{phase:?}"
        );
    }
}

/// An undo does not stop a rollback of the same file. An earlier unsynced write
/// is damaged too, so the file returns to its fsync, and both are reported.
#[test]
fn an_undone_file_can_also_return_to_its_checkpoint() {
    let mut s = Script::new(None);
    s.run(&[Step::Write(0, b"abcdef"), Step::Sync, Step::Write(0, b"AB")]);
    stop_after_append(&mut s, Step::Write(4, b"zz"));
    write_staged(&s.f, s.id, 0, b"?");
    assert_eq!(restart(&mut s), ["undone", "rolled_back"]);
    let summary = s.f.overlay.summary();
    assert_eq!(
        (summary.rolled_back_stages, summary.rolled_back_bytes),
        (1, 8)
    );
    assert_eq!(
        (s.read(), rollback_count(&s.journal())),
        (b"abcdef".to_vec(), 1)
    );
    // The rollback is in the journal; the undo has left no trace.
    assert_eq!(restart(&mut s), ["rolled_back"]);
    assert_eq!(s.read(), b"abcdef");
    let summary = s.f.overlay.summary();
    assert_eq!(
        (summary.rolled_back_stages, summary.rolled_back_bytes),
        (1, 6)
    );
}

/// Fsynced bytes of another file are damaged. The start refuses and keeps the
/// journal with the operation that it would undo.
#[test]
fn a_refusal_for_another_file_keeps_the_journal_of_an_undo() {
    let mut s = Script::new(None);
    s.run(SYNCED);
    let f = &mut s.f;
    let g = f
        .overlay
        .create_file(&mut f.store, &f.owner, at("g"), false)
        .unwrap();
    f.write(g, b"original");
    f.sync(g, 5);
    stop_after_append(&mut s, Step::Write(1, b"zz"));
    let path = s.f.overlay.stage_path(g);
    let body = s.f.io.bytes(&path);
    write_staged(&s.f, g, 0, b"?");
    assert_eq!(s.starts_unchanged(), refused(MISMATCH));
    s.f.io.mutate(&path, |b| *b = body);
    assert_eq!(restart(&mut s), ["undone"]);
    assert_eq!(s.read(), b"abcdXY");
}

/// In a version 1 journal the bytes came first, so matching old extents prove
/// nothing: the file returns to its checkpoint. The store then refuses writes.
#[test]
fn a_version_1_journal_is_never_undone_or_written() {
    let mut s = Script::new(None);
    s.run(SYNCED);
    stop_after_append(&mut s, Step::Write(1, b"zz"));
    make_older(&s.f);
    assert_eq!(restart(&mut s), ["rolled_back"]);
    assert_eq!(s.read(), b"abcdef");
    let before = s.f.journal_and_stages();
    for step in [Step::Write(0, b"zz"), Step::Truncate(1)] {
        let answer = stopped(&mut s, step).unwrap();
        assert_eq!(
            answer.to_string(),
            "overlay refused: journal version",
            "{step:?}"
        );
    }
    assert_eq!(
        (s.f.journal_and_stages(), s.f.overlay.readiness()),
        (before, OverlayReadiness::Ready)
    );
}

/// The report of an undo names the file and the sizes, and has a path only if
/// the operator asked for paths.
#[test]
fn an_undo_reports_the_operation_it_removed() {
    for paths in [observe::LogPaths::Full, observe::LogPaths::Redacted] {
        let mut s = Script::new(None);
        s.run(SYNCED);
        let seq = s.f.overlay.summary().records + 1;
        stop_after_append(&mut s, Step::Write(5, b"zzz"));
        let (result, log) = log_reopen(&mut s.f, FaultControl::default(), paths);
        result.unwrap();
        let reports = stage_reports(&log);
        assert_eq!(reports.len(), 1, "{log}");
        for field in [
            "\"level\":\"WARN\"".to_owned(),
            format!("\"rollback_seq\":{seq}"),
            format!("\"stage_id\":{}", s.id),
            "\"old_size\":8".to_owned(),
            "\"restored_size\":6".to_owned(),
            "\"discarded_bytes\":3".to_owned(),
            "\"how\":\"undone\"".to_owned(),
        ] {
            assert!(reports[0].contains(&field), "missing {field}: {log}");
        }
        assert_eq!(
            reports[0].contains("\"path\":\"f\""),
            matches!(paths, observe::LogPaths::Full),
            "{log}"
        );
        assert_eq!(s.f.overlay.summary().rolled_back_bytes, 3);
    }
}
