// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Which files of a volume count as local state when a store is opened.

use super::*;

/// Starts on the real disk, then puts the first `ownership` file back under
/// its temporary name, as a kill just before the rename leaves it.
fn unrenamed_first_carrier() -> (Scratch, OverlayDisk, PathBuf, [u8; 16]) {
    let scratch = Scratch::new();
    let config = recovery_config(&scratch.0);
    let mut disk = OverlayDisk::new(&scratch.0, config.euid);
    let writer = try_start(&scratch, &disk, 10).unwrap().writer_uuid();
    let area = area_path(&scratch.0, &config.scope, &config.volume).unwrap();
    disk.rename(&area.join("ownership"), &area.join("ownership.tmp"))
        .unwrap();
    (scratch, disk, area, writer)
}

/// The simulated disk forgets a file whose directory was not synced, so only
/// a real directory can hold this leftover.
#[test]
fn an_unrenamed_first_carrier_does_not_block_the_next_start() {
    for (kept, part) in [("nothing", 0), ("half", 1), ("everything", 2)] {
        let (scratch, mut disk, area, writer) = unrenamed_first_carrier();
        let temporary = area.join("ownership.tmp");
        let written = disk.length(&temporary).unwrap().unwrap();
        disk.resize(&temporary, written * part / 2).unwrap();

        let client = try_start(&scratch, &disk, 30)
            .unwrap_or_else(|error| panic!("{kept} written: {error}"));
        assert_eq!(
            (client.writer_uuid(), client.snapshot().phase),
            (writer, Phase::Unowned),
            "{kept} written"
        );
        drop(client);
        assert_eq!(disk.length(&temporary).unwrap(), None, "{kept} written");
        assert!(
            disk.length(&area.join("ownership")).unwrap().is_some(),
            "{kept} written"
        );
        let (restarted, reports) =
            crate::local_report::reports_of(|| try_start(&scratch, &disk, 40));
        assert_eq!(
            restarted.unwrap().writer_uuid(),
            writer,
            "{kept} written: the new ownership file reopens"
        );
        assert!(
            reports
                .iter()
                .any(|line| line.starts_with("opened existing local state for volume v in ")),
            "{kept} written: {reports:?}"
        );
    }
}

/// Only a private `ownership.tmp` in an unused area can be replaced.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "replace one leftover in the fixture's own store by a file the start must refuse"
)]
fn only_a_private_regular_leftover_under_the_exact_name_is_replaced() {
    for case in [
        "symlink",
        "directory",
        "hard link",
        "mode",
        "other name",
        "journal",
        "raised writer",
        "staged file",
        "missing writer",
    ] {
        let (scratch, mut disk, area, _writer) = unrenamed_first_carrier();
        let temporary = area.join("ownership.tmp");
        let bytes = std::fs::read(&temporary).unwrap();
        // Outside the volume's directory, where no start looks.
        let held = scratch.0.join("held");
        let mut left = temporary.clone();
        match case {
            "symlink" => {
                std::fs::rename(&temporary, &held).unwrap();
                std::os::unix::fs::symlink(&held, &temporary).unwrap();
            }
            "directory" => {
                std::fs::rename(&temporary, &held).unwrap();
                disk.create_directory(&temporary).unwrap();
                left = held;
            }
            "hard link" => std::fs::hard_link(&temporary, &held).unwrap(),
            "mode" => {
                std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o640))
                    .unwrap();
            }
            "other name" => {
                left = area.join("ownership.tmp2");
                disk.rename(&temporary, &left).unwrap();
            }
            "journal" => disk.create(&area.join("journal")).unwrap(),
            "raised writer" => raise_writer_ceiling(&mut disk, &area),
            "staged file" => disk.create(&area.join("staging/0000000000000001")).unwrap(),
            "missing writer" => disk.remove(&area.join("writer")).unwrap(),
            _ => unreachable!(),
        }

        let error = try_start(&scratch, &disk, 30).unwrap_err().to_string();
        assert_eq!(
            error.contains("IntentPendingReconciliation"),
            matches!(
                case,
                "other name" | "journal" | "raised writer" | "staged file"
            ),
            "{case}: {error}"
        );
        if case == "missing writer" {
            assert!(error.contains("writer missing beside evidence"), "{error}");
            assert_eq!(disk.length(&area.join("writer")).unwrap(), None);
        }
        assert_eq!(std::fs::read(&left).unwrap(), bytes, "{case}");
        assert_eq!(
            disk.length(&area.join("ownership")).unwrap(),
            None,
            "{case}"
        );
    }
}

/// The check repeats when the writer is established, because a start opens the
/// cache and talks to the server after its first check.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "replace the fixture's own store directory while the store is open"
)]
fn a_store_replaced_before_its_writer_is_established_is_refused() {
    for case in ["empty directory", "nothing"] {
        let scratch = Scratch::new();
        let config = recovery_config(&scratch.0);
        let root = scratch.0.join("store");
        let store = Store::open(&root).unwrap();
        let away = scratch.0.join("away");
        std::fs::rename(&root, &away).unwrap();
        if case == "empty directory" {
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let result = WritableStore::new(
            store,
            config.clone(),
            OverlayDisk::new(&root, config.euid),
            &mut Entropy(10),
            FaultControl::default(),
            |_, _| true,
        );
        for path in [&root, &away] {
            assert_eq!(
                path.join("overlay").symlink_metadata().unwrap_err().kind(),
                std::io::ErrorKind::NotFound,
                "{case}: {path:?}"
            );
        }
        if case == "empty directory" {
            std::fs::remove_dir_all(&root).unwrap();
        }
        std::fs::rename(&away, &root).unwrap();
        assert!(
            matches!(
                result,
                Err(CoordinationError::Overlay(OverlayError::Refused(
                    "WritableStoreReplaced"
                )))
            ),
            "{case}: {result:?}"
        );
    }
}
