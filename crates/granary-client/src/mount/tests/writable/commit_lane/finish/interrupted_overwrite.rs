// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A mount that stops inside an overwrite of fsynced bytes, on a real disk:
//! the next start and `gran recover` still open the store. Nothing here loses
//! power, so the disk keeps every byte written before the stop.

use super::cut_write::write;
use super::*;

const OLD: &[u8] = b"old bytes, synced";
const NEW: &[u8] = b"new bytes, unsync";

/// Syncs `a`, overwrites it with `action` armed at `phase` of the fault point
/// `name`, and stops the process.
fn interrupted(name: &'static str, phase: &'static str, action: crate::FaultAction) -> Stopped {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", OLD);
    fixture.sync_tree().unwrap();
    let backend = fixture.ready.backend_for_test();
    let object = backend.overlay_open(&handler_path(b"a")).unwrap().unwrap();
    backend.prepare_object(object).unwrap();
    fixture.faults.arm(name, phase, 1, action);
    let answer = write(&mut fixture, object, 0, NEW);
    assert!(answer.is_err(), "premise: the overwrite failed");
    stop(fixture)
}

/// The `how` of each rollback among `events`.
pub(super) fn rollbacks(events: &Events) -> Vec<String> {
    events
        .lines_of("overlay.stage_rolled_back")
        .iter()
        .map(|line| {
            let (_, rest) = line.split_once("\"how\":\"").unwrap();
            rest.split('"').next().unwrap().to_owned()
        })
        .collect()
}

/// A start and `gran recover` each get a stopped store of their own. Both serve
/// the old bytes, and the first one to open the store reports `reported`.
#[track_caller]
fn serves_synced_bytes(
    name: &'static str,
    phase: &'static str,
    action: crate::FaultAction,
    reported: &[&str],
) {
    for recover in [false, true] {
        let row = format!("{name} {phase} {action:?} recover={recover}");
        let stopped = interrupted(name, phase, action);
        let recovery = Events::default();
        if recover {
            tracing::subscriber::with_default(recovery.subscriber(), || {
                recover_stopped(&stopped, crate::FaultControl::default())
            })
            .unwrap_or_else(|error| panic!("{row}: {error}"));
        }
        let start = Events::default();
        let mut ready = restart(&stopped, &start).unwrap_or_else(|error| panic!("{row}: {error}"));
        assert_eq!(read_back(&mut ready, b"a"), Ok(OLD.to_vec()), "{row}");
        let (first, second) = if recover {
            (rollbacks(&recovery), rollbacks(&start))
        } else {
            (rollbacks(&start), Vec::new())
        };
        assert_eq!(first, reported, "{row}");
        assert_eq!(second, Vec::<String>::new(), "{row}");
    }
}

/// The append fails before writing any records.
#[test]
fn a_start_after_a_failed_append_serves_the_synced_bytes() {
    serves_synced_bytes(
        "overlay.journal.append",
        "before",
        crate::FaultAction::Fail,
        &[],
    );
}

#[test]
fn a_start_after_a_kill_before_the_append_serves_the_synced_bytes() {
    serves_synced_bytes(
        "overlay.journal.append",
        "before",
        crate::FaultAction::Crash,
        &[],
    );
}

/// The records are in the journal and the bytes that they replace are intact.
#[test]
fn a_start_after_a_stop_before_the_overwrite_undoes_it() {
    for (name, phase, action) in [
        ("overlay.journal.append", "after", crate::FaultAction::Crash),
        ("overlay.stage.write", "before", crate::FaultAction::Crash),
        ("overlay.stage.write", "before", crate::FaultAction::Fail),
    ] {
        serves_synced_bytes(name, phase, action, &["undone"]);
    }
}

/// Half of the old bytes are gone, but the fsync kept a copy of them.
#[test]
fn a_start_after_a_kill_inside_the_overwrite_returns_to_the_fsync() {
    serves_synced_bytes(
        "overlay.stage.write",
        "partial",
        crate::FaultAction::Crash,
        &["rolled_back"],
    );
}
