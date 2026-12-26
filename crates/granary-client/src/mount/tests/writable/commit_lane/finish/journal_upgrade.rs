// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A start on the journal of an older version, and on the temporary of an
//! interrupted journal replacement.

use super::super::carry_forward::plant_journal;
use super::*;
use journal::JournalVersion;

/// The journal of a stopped store and the temporary beside it.
fn journal_files(stopped: &Stopped) -> [std::path::PathBuf; 2] {
    let area = overlay_area(&stopped.paths, &input(&stopped.tree, &stopped.paths));
    ["journal", "journal.next"].map(|name| area.join(name))
}

/// The version of the journal of a stopped store.
fn version(stopped: &Stopped) -> JournalVersion {
    captured_records(&stopped.paths, &input(&stopped.tree, &stopped.paths))
        .0
        .version
}

/// Gives the journal of a stopped store a version 1 header.
fn make_older(stopped: &Stopped) {
    let input = input(&stopped.tree, &stopped.paths);
    let (header, records) = captured_records(&stopped.paths, &input);
    let older = journal::JournalHeader {
        version: JournalVersion::V1,
        ..header
    };
    plant_journal(&stopped.paths, &input, older, &records);
    assert_eq!(version(stopped), JournalVersion::V1, "premise");
}

/// The start finishes the work that an older version left, then serves writes
/// on a journal of the current version.
#[test]
fn a_start_replaces_the_journal_of_an_older_version() {
    for work in [false, true] {
        for recover in [false, true] {
            let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
            if work {
                create(fixture.ready.backend_for_test(), "a", DIRTY);
            }
            let stopped = stop(fixture);
            make_older(&stopped);
            if recover {
                recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
            }
            let row = format!("work={work} recover={recover}");
            let mut ready = restart(&stopped, &Events::default())
                .unwrap_or_else(|error| panic!("{row}: {error}"));
            assert_eq!(version(&stopped), JournalVersion::CURRENT, "{row}");
            if work {
                assert_eq!(read_back(&mut ready, b"a"), Ok(DIRTY.to_vec()), "{row}");
            }
            create(ready.backend_for_test(), "b", DIRTY);
            assert_eq!(read_back(&mut ready, b"b"), Ok(DIRTY.to_vec()), "{row}");
        }
    }
}

/// A temporary that alone fills the cap goes before the first check of the cap.
#[test]
fn a_temporary_at_the_cap_does_not_stop_a_start_or_recovery() {
    for recover in [false, true] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        let stopped = stop(fixture);
        let [journal, temporary] = journal_files(&stopped);
        crate::fsguard::create_regular_exclusive(&temporary)
            .unwrap()
            .set_len(134_217_728)
            .unwrap();
        if recover {
            let before = std::fs::read(&journal).unwrap();
            let refused =
                recover_with_faults(&stopped, [9; 16], None, 130, crate::FaultControl::default());
            assert!(
                matches!(
                    refused,
                    Err(crate::RecoveryCommandError::Coordination(
                        crate::CoordinationError::Refused("IntentSelectionBinding")
                    ))
                ),
                "another writer: {refused:?}"
            );
            assert_eq!(
                (
                    std::fs::read(&journal).unwrap() == before,
                    temporary.exists()
                ),
                (true, true),
                "another writer"
            );
            recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
            assert!(!temporary.exists());
        }
        let mut ready = restart(&stopped, &Events::default())
            .unwrap_or_else(|error| panic!("recover={recover}: {error}"));
        assert!(!temporary.exists());
        assert_eq!(read_back(&mut ready, b"a"), Ok(DIRTY.to_vec()));
    }
}

/// Without a valid journal the temporary is evidence and stays.
#[test]
fn a_refused_start_keeps_the_temporary() {
    for missing in [false, true] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        let stopped = stop(fixture);
        let [journal, temporary] = journal_files(&stopped);
        std::fs::write(&temporary, b"part of a journal").unwrap();
        if missing {
            std::fs::remove_file(&journal).unwrap();
        } else {
            std::fs::write(&journal, b"damaged").unwrap();
        }
        let start = restart(&stopped, &Events::default());
        let expected = if missing {
            "WritableRecoveryRequired"
        } else {
            "journal fenced"
        };
        assert_eq!(outcome(&start), expected, "missing={missing}");
        assert!(temporary.exists(), "missing={missing}");
    }
}
