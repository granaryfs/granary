// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Filesystem fixtures for open and custody tests. Deny disallowed methods
//! here so the parent test module's filesystem exception stays local.
#![cfg(test)]
#![deny(clippy::disallowed_methods)]

use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use nix::fcntl::{AT_FDCWD, OFlag, open};
use nix::sys::stat::{FchmodatFlags, Mode, fchmodat};
use nix::unistd::{UnlinkatFlags, mkdir, symlinkat, unlinkat};

/// Identify the directory whose descriptor should reach fsync.
pub(crate) fn directory_identity(path: &Path) -> (u64, u64) {
    let directory = crate::fsguard::open_directory(path).unwrap();
    crate::fsguard::file_identity(&directory).unwrap()
}

/// A blocking FIFO open would hang the test if `O_NONBLOCK` regressed.
pub(crate) fn within_deadline<T: Send + 'static>(
    what: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    crate::overlay_test_support::within_wall_bound(
        &format!("{what} (check the O_NONBLOCK guard)"),
        Duration::from_secs(20),
        f,
    )
}

/// `mkfifo(1)`, not `libc::mkfifo` — this crate denies `unsafe_code`
/// with a fixed inventory of sanctioned sites; a test fixture does not
/// earn another. POSIX, present on every platform this builds for.
pub(crate) fn mkfifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap_or_else(|e| panic!("mkfifo: {e}"));
    assert!(status.success(), "mkfifo {} failed", path.display());
}

/// Open or create a fixture file without following a symlink at `path`.
pub(crate) fn open_fixture(path: &Path, flags: OFlag, mode: libc::mode_t) -> File {
    open(
        path,
        flags | OFlag::O_NOFOLLOW,
        Mode::from_bits_truncate(mode),
    )
    .unwrap()
    .into()
}

/// Set the exact mode of a fixture file or directory, also of one its owner
/// cannot open. Follows a symbolic link.
pub(crate) fn set_mode(path: &Path, mode: libc::mode_t) {
    fchmodat(
        AT_FDCWD,
        path,
        Mode::from_bits_truncate(mode),
        FchmodatFlags::FollowSymlink,
    )
    .unwrap();
}

/// Write a whole file, creating it with mode 0600.
pub(crate) fn write(path: &Path, bytes: &[u8]) {
    open_fixture(
        path,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC,
        0o600,
    )
    .write_all(bytes)
    .unwrap();
}

/// Create one directory with mode 0700.
pub(crate) fn create_dir(path: &Path) {
    mkdir(path, Mode::S_IRWXU).unwrap();
}

/// Remove a fixture file or symbolic link.
pub(crate) fn remove_file(path: &Path) {
    unlinkat(AT_FDCWD, path, UnlinkatFlags::NoRemoveDir).unwrap();
}

/// Create a symbolic link at `path` that names `target`.
pub(crate) fn symlink(target: &Path, path: &Path) {
    symlinkat(target, AT_FDCWD, path).unwrap();
}

#[cfg(target_vendor = "apple")]
pub(crate) fn add_acl(path: &Path, entry: &str) {
    change_acl(path, "+a", entry);
}

#[cfg(target_vendor = "apple")]
pub(crate) fn remove_acl(path: &Path, entry: &str) {
    change_acl(path, "-a", entry);
}

#[cfg(target_vendor = "apple")]
fn change_acl(path: &Path, flag: &str, entry: &str) {
    assert!(
        std::process::Command::new("chmod")
            .args([flag, entry])
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

#[test]
#[should_panic(expected = "worker failure sentinel")]
fn deadline_propagates_worker_panic() {
    within_deadline("test", || panic!("worker failure sentinel"));
}
