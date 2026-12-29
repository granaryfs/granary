// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::fsguard::testutil::{create_dir, symlink, write};
use crate::overlay_test_support::ScratchDir;

/// Only root can give a file away, so the expected owner changes instead.
#[test]
fn every_opened_entry_must_belong_to_the_owner() {
    let scratch = ScratchDir::new();
    let mut path = scratch.0.clone();
    for name in ["granary", "volumes", "example.com"] {
        path.push(name);
        create_dir(&path);
    }
    write(&path.join("tools.card"), b"card");
    let writers_path = scratch.0.join("granary/writers");
    create_dir(&writers_path);
    create_dir(&writers_path.join("example.com"));
    write(&writers_path.join("example.com/tools.toml"), b"settings");
    let uid = nix::unistd::geteuid().as_raw();
    let organization = OsStr::new("example.com");
    let leaf = OsStr::new("tools.card");
    let owner_error = |result: Result<(), VolumeCardError>, expected: &Path| {
        let Err(VolumeCardError::Unsafe { path, reason }) = result else {
            panic!("expected a refused owner, got {result:?}");
        };
        assert_eq!(path, expected);
        assert_eq!(
            reason,
            format!("entry is owned by uid {uid}, expected {}", uid ^ 1)
        );
    };

    owner_error(
        CardDirectory::open_granary(&scratch.0, uid ^ 1).map(drop),
        &scratch.0.join("granary"),
    );

    let anchor = at::anchor(&scratch.0, true).unwrap();
    let mut granary = open_child(
        &anchor,
        &scratch.0,
        OsStr::new("granary"),
        uid,
        at::search_directory,
        "a directory of volume cards",
    )
    .unwrap();
    let mut writers = granary.open_writers().unwrap().unwrap();
    let mut writer = writers.open_searched(organization).unwrap();
    granary.owner = uid ^ 1;
    owner_error(granary.open_writers().map(drop), &writers_path);
    writers.owner = uid ^ 1;
    let writer_path = writers_path.join(organization);
    owner_error(writers.open_searched(organization).map(drop), &writer_path);
    writer.owner = uid ^ 1;
    owner_error(
        writer
            .read(OsStr::new("tools.toml"), 8, "a writer settings file")
            .map(drop),
        &writer_path.join("tools.toml"),
    );
    owner_error(
        granary.open_listed(OsStr::new("volumes")).map(drop),
        &granary.path.join("volumes"),
    );

    let mut volumes = CardDirectory::open_granary(&scratch.0, uid)
        .unwrap()
        .open_volumes()
        .unwrap();
    let mut searched = volumes.open_searched(organization).unwrap();
    assert_eq!(volumes.open_listed(organization).unwrap().path, path);
    assert_eq!(searched.read(leaf, 4, "a volume card").unwrap(), b"card");
    assert_eq!(searched.read(leaf, 2, "a volume card").unwrap(), b"car");
    assert_eq!(
        searched.read(leaf, usize::MAX, "a volume card").unwrap(),
        b"card"
    );

    volumes.owner = uid ^ 1;
    searched.owner = uid ^ 1;
    owner_error(volumes.open_searched(organization).map(drop), &path);
    owner_error(volumes.open_listed(organization).map(drop), &path);
    owner_error(
        searched.read(leaf, 4, "a volume card").map(drop),
        &path.join(leaf),
    );
}

#[test]
fn open_volumes_refuses_a_base_that_is_not_a_directory() {
    let scratch = ScratchDir::new();
    let base = scratch.0.join("base");
    write(&base, b"");
    let uid = nix::unistd::geteuid().as_raw();
    assert!(matches!(
        CardDirectory::open_granary(&base, uid),
        Err(VolumeCardError::Unsafe { path, reason })
            if path == base && reason == "not a directory"
    ));
}

#[test]
fn open_volumes_reports_cyclic_base_symlink_as_unreadable() {
    let scratch = ScratchDir::new();
    let cyclic = scratch.0.join("loop");
    symlink(&cyclic, &cyclic);
    let uid = nix::unistd::geteuid().as_raw();
    assert!(matches!(
        CardDirectory::open_granary(&cyclic, uid),
        Err(VolumeCardError::Unreadable { path, source })
            if path == cyclic && source.raw_os_error() == Some(libc::ELOOP)
    ));
}
