// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A store writes only to a journal of the current version: a new journal has
//! it, and a clean older one is replaced before the store serves.

use super::carry_forward::{has_temporary, plant_temporary, registered, temporary};
use super::*;
use crate::CoordinationError;
use codec::JournalVersion;

/// Re-encodes the simulated journal as version 1, keeping its records.
pub(super) fn make_older(f: &Fixture) {
    let path = f.overlay.journal_path();
    let mut records = Vec::new();
    let scan = codec::scan_journal_with(&f.io.bytes(&path), |_, record| {
        records.push(record.clone());
    })
    .unwrap();
    let header = JournalHeader {
        version: JournalVersion::V1,
        ..scan.header
    };
    let bytes = codec::encode_journal(&header, &records).unwrap();
    f.io.mutate(&path, |b| *b = bytes);
}

/// The version of the journal file.
fn version(f: &Fixture) -> JournalVersion {
    codec::scan_journal(&f.io.bytes(&f.overlay.journal_path()))
        .unwrap()
        .header
        .version
}

/// A clean fixture whose open store runs on a version 1 journal.
fn older() -> Fixture {
    let mut f = registered();
    make_older(&f);
    f.reopen().unwrap();
    assert_eq!(version(&f), JournalVersion::V1, "premise");
    f
}

/// Writes and overwrites a new file, and reads it after a restart.
fn check_write(f: &mut Fixture) {
    let id = f.create();
    f.write(id, b"abcdef");
    f.write(id, b"zz");
    f.reopen().unwrap();
    assert_eq!(
        f.overlay
            .read_stage(&mut f.store, &f.owner, id, 0, 8)
            .unwrap(),
        b"zzcdef"
    );
}

/// The caller's header names the base; the store chooses the version.
#[test]
fn a_new_journal_has_the_current_version() {
    let mut f = Fixture::new();
    f.io.remove(&f.overlay.journal_path()).unwrap();
    f.overlay = OverlayStore::open(
        &mut f.store,
        f.overlay.config.clone(),
        JournalHeader {
            version: JournalVersion::V1,
            ..header()
        },
        vec![],
        &f.owner,
        &mut f.source,
        f.io.clone(),
        FaultControl::default(),
    )
    .unwrap();
    assert_eq!(version(&f), JournalVersion::CURRENT);
    check_write(&mut f);
}

/// The new journal keeps the base and the counters. The cap does not matter,
/// because the new journal is never larger, and a second upgrade writes nothing.
#[test]
fn a_clean_older_journal_is_replaced_at_a_full_cap() {
    let mut f = older();
    let before = codec::scan_journal(&f.io.bytes(&f.overlay.journal_path())).unwrap();
    let cap = std::mem::replace(&mut f.overlay.config.cap, 1);
    f.overlay.upgrade_journal(&f.store).unwrap();
    let cursor = f.io.0.lock().unwrap().trace.len();
    f.overlay.upgrade_journal(&f.store).unwrap();
    assert_eq!(f.persistence_since(cursor), []);
    f.overlay.config.cap = cap;
    let after = codec::scan_journal(&f.io.bytes(&f.overlay.journal_path())).unwrap();
    assert_eq!(
        after.header,
        JournalHeader {
            version: JournalVersion::CURRENT,
            next_stage_id: before.state.next_stage_id(),
            receipt_generation: before.state.highest_generation(),
            ..before.header
        }
    );
    check_write(&mut f);
}

/// The old journal stays valid until the rename, and the next start repeats
/// the replacement.
#[test]
fn a_stop_during_the_upgrade_finishes_at_the_next_start() {
    let mut versions = BTreeSet::new();
    for phase in [
        "build",
        "before",
        "partial",
        "after",
        "sync",
        "after_sync",
        "rename",
        "after_rename",
        "dir_sync",
        "after_dir_sync",
    ] {
        let mut f = older();
        let faults = f.overlay.fault_control();
        faults.arm("overlay.journal.normalize", phase, 1, FaultAction::Crash);
        let result = f.overlay.upgrade_journal(&f.store);
        assert!(
            matches!(result, Err(OverlayError::InjectedCrash)),
            "{phase}: {result:?}"
        );
        assert_eq!(faults.fired().len(), 1, "{phase}");
        f.io.crash();
        versions.insert(version(&f).to_u16());
        f.reopen().unwrap();
        f.overlay.upgrade_journal(&f.store).unwrap();
        assert_eq!(
            (version(&f), has_temporary(&f)),
            (JournalVersion::CURRENT, false),
            "{phase}"
        );
        check_write(&mut f);
    }
    assert_eq!(versions.into_iter().collect::<Vec<_>>(), [1, 2]);
}

/// Unpublished work is finished on the older journal first.
#[test]
fn an_older_journal_with_work_is_not_replaced() {
    let mut f = Fixture::new();
    let id = f.create();
    f.write(id, b"abcdef");
    make_older(&f);
    f.reopen().unwrap();
    let before = f.journal_and_stages();
    let refusal = f.overlay.upgrade_journal(&f.store).unwrap_err();
    assert_eq!(
        (refusal.to_string(), f.journal_and_stages()),
        (
            "overlay refused: WritableRecoveryRequired".to_owned(),
            before
        )
    );
}

/// A refusal before the overlay opens still reaches the support bundle.
#[test]
fn an_early_cleanup_keeps_its_refusal_for_the_support_bundle() {
    let f = registered();
    let journal = f.io.bytes(&f.overlay.journal_path());
    let (_scratch, mut io, mut store) = writable_store_fixture_with_io(30);
    let area = {
        let writer = |(path, _): (PathBuf, _)| path.ends_with("writer").then_some(path);
        let writer = io.tree().into_iter().find_map(writer).unwrap();
        writer.parent().unwrap().to_owned()
    };
    for name in ["journal", "journal.next"] {
        io.create(&area.join(name)).unwrap();
        io.write_at(&area.join(name), 0, &journal[1..]).unwrap();
    }
    assert!(matches!(
        store.remove_interrupted_journal_temporary(),
        Err(CoordinationError::Overlay(OverlayError::Refused(
            "journal fenced"
        )))
    ));
    assert_eq!(store.overlay_bundle(), Err(BundleRefusal::Corrupt));
}

/// Early cleanup removes only the temporary when the journal's valid prefix
/// belongs to this writer. Older records and a torn tail stay for replay.
#[test]
fn an_early_cleanup_removes_only_a_proven_temporary() {
    for case in [
        "valid",
        "older",
        "torn",
        "damaged",
        "missing",
        "other writer",
    ] {
        let mut f = registered();
        plant_temporary(&f, b"part of a journal");
        let journal = f.overlay.journal_path();
        match case {
            "valid" => {}
            "older" => {
                make_older(&f);
                let scan = codec::scan_journal(&f.io.bytes(&journal)).unwrap();
                assert_eq!(
                    (scan.header.version, scan.state.next_seq()),
                    (JournalVersion::V1, 2)
                );
            }
            "torn" => {
                f.io.mutate(&journal, |b| b.push(0));
                let scan = codec::scan_journal(&f.io.bytes(&journal)).unwrap();
                assert_eq!(
                    scan.end,
                    codec::JournalEnd::Torn(codec::TornCause::ShortLength)
                );
            }
            "damaged" => f.io.mutate(&journal, |b| b[0] ^= 1),
            "missing" => f.io.remove(&journal).unwrap(),
            _ => {
                let other = JournalHeader {
                    writer: [9; 16],
                    ..header()
                };
                f.io.mutate(&journal, |b| *b = other.encode().unwrap());
            }
        }
        let remove = matches!(case, "valid" | "older" | "torn");
        let area = f.overlay.area.clone();
        let mut expected_tree = f.io.tree();
        if remove {
            assert!(expected_tree.remove(&temporary(&f)).is_some());
        }
        let answer =
            remove_interrupted_journal_temporary(&mut f.io, &area).map_err(|e| e.to_string());
        let expected = match case {
            "valid" | "older" | "torn" | "missing" => Ok(()),
            "damaged" => Err("overlay refused: journal fenced".to_owned()),
            _ => Err("overlay refused: writer ceiling or identity".to_owned()),
        };
        assert_eq!(answer, expected, "{case}");
        assert_eq!(has_temporary(&f), !remove, "{case}");
        assert_eq!(f.io.tree(), expected_tree, "{case}");
    }
}
