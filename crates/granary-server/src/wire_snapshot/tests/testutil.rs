// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fixture helpers for `crate::wire_snapshot`'s own tests: a wall-clock
//! bound for a call that must not block, and a private `mkfifo` wrapper.
//!
//! Out-of-line, because this module carries a second
//! conforming test body alongside `tests` (`testutil`, the
//! "second, differently-named inline block"), so it becomes a
//! leaf under `tests`, declared by `wire_snapshot/tests.rs`'s
//! `mod testutil;` rather than a second sibling declaration
//! in the parent (`wire_snapshot.rs`).
//!
//! A bounded call is required so a FIFO plant that regresses the
//! `O_NONBLOCK` guard fails the test promptly instead of hanging the test
//! process at 0% CPU.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use granary_fuse::within_wall_bound;

/// Runs a call that opens a planted FIFO within a 20-second wall-clock bound.
///
/// A blocking open would hang the test if `O_NONBLOCK` regressed, so the
/// timeout diagnostic names that guard.
pub(crate) fn within_deadline<T: Send + 'static>(
    what: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    within_wall_bound(
        &format!("{what} (check the O_NONBLOCK guard)"),
        Duration::from_secs(20),
        f,
    )
}

/// `mkfifo(1)`, not `libc::mkfifo` — this crate inherits the
/// workspace's `unsafe_code = "forbid"` and a test fixture does not
/// earn an exception to it. POSIX, present on every platform this
/// builds for.
pub(crate) fn mkfifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap_or_else(|e| panic!("mkfifo: {e}"));
    assert!(status.success(), "mkfifo {} failed", path.display());
}

/// Returns the message a caught panic payload carries.
fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| panic!("panic payload is neither &str nor String"))
}

#[test]
fn deadline_returns_the_worker_result() {
    assert_eq!(within_deadline("a prompt call", || 42_u32), 42);
}

#[test]
fn deadline_resumes_a_worker_panic_rather_than_reporting_a_timeout() {
    let caught = std::panic::catch_unwind(|| {
        within_deadline("a panicking call", || -> u32 {
            panic!("worker failure sentinel")
        })
    })
    .expect_err("a worker panic must fail the call");
    assert_eq!(panic_text(caught.as_ref()), "worker failure sentinel");
}

#[test]
fn wall_bound_reports_an_elapsed_bound_and_leaves_the_worker_releasable() {
    let (release, held) = mpsc::channel::<()>();
    let (finished, reaped) = mpsc::channel::<()>();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        within_wall_bound("a held call", Duration::from_millis(50), move || {
            held.recv_timeout(Duration::from_secs(20))
                .expect("held worker was not released");
            let _ = finished.send(());
        });
    }))
    .expect_err("a worker still held at the bound must fail the call");
    assert_eq!(
        panic_text(caught.as_ref()),
        "a held call exceeded its wall-clock failure bound"
    );
    release
        .send(())
        .unwrap_or_else(|e| panic!("the held worker is gone: {e}"));
    reaped
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("the released worker did not finish: {e}"));
}
