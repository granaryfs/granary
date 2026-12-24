// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Filesystem fixtures for open and custody tests. Deny disallowed methods
//! here so the parent test module's filesystem exception stays local.
#![cfg(test)]
#![deny(clippy::disallowed_methods)]

use std::path::Path;
use std::time::Duration;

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
