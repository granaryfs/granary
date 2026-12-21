// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#![cfg(unix)]

#[path = "support/scratch.rs"]
mod scratch;

use scratch::scratch;

#[test]
fn scratch_removes_a_nonempty_directory_on_drop() {
    let dir = scratch("scratch-cleanup");
    let path = dir.path().to_path_buf();
    std::fs::write(path.join("fixture"), b"owned contents").unwrap();
    drop(dir);
    let remaining = std::fs::symlink_metadata(&path);
    if remaining.is_ok() {
        std::fs::remove_dir_all(path).unwrap();
    }
    assert_eq!(
        remaining
            .expect_err("the scratch directory survived its guard")
            .kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn scratch_directories_with_the_same_name_are_independent() {
    let first = scratch("scratch-independence");
    let witness = first.path().join("first");
    std::fs::write(&witness, b"first fixture").unwrap();
    let second = scratch("scratch-independence");
    assert_eq!(std::fs::read(&witness).unwrap(), b"first fixture");
    assert_ne!(first.path(), second.path());
    assert!(std::fs::read_dir(second.path()).unwrap().next().is_none());
}

#[test]
fn scratch_is_removed_when_its_owner_unwinds() {
    let path = std::panic::catch_unwind(|| {
        let dir = scratch("scratch-unwind");
        std::fs::write(dir.path().join("fixture"), b"owned contents").unwrap();
        std::panic::panic_any(dir.path().to_path_buf())
    })
    .expect_err("the closure unwinds")
    .downcast::<std::path::PathBuf>()
    .expect("the payload names the scratch directory");
    let remaining = std::fs::symlink_metadata(&*path);
    if remaining.is_ok() {
        std::fs::remove_dir_all(&*path).unwrap();
    }
    assert_eq!(
        remaining
            .expect_err("the scratch directory survived its owner's unwind")
            .kind(),
        std::io::ErrorKind::NotFound
    );
}
