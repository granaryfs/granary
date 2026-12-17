// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Checked signal delivery to a fixture-owned child.

use std::io;
use std::process::{Child, ExitStatus};
use std::time::Duration;

use super::process::ChildGuard;

#[path = "signal.rs"]
mod delivery;
pub(super) use delivery::send_signal;

#[track_caller]
pub(super) fn require_delivery(child: &Child, signal: &str) {
    if let Err(error) = send(child, signal) {
        panic!("{error}");
    }
}

pub(super) fn send(child: &Child, signal: &str) -> io::Result<()> {
    let pid = child.id();
    let delivered = send_signal(pid, signal)
        .map_err(|error| io::Error::other(format!("/bin/kill -{signal}: {error}")))?;
    if !delivered.success() {
        return Err(io::Error::other(format!(
            "/bin/kill -{signal} {pid} failed: {delivered:?}"
        )));
    }
    Ok(())
}

/// Wait out `settle` and refuse a child that exited during it, using a
/// status check made after `settle` has elapsed. Signal
/// delivery can succeed for an exited, unreaped child, so a delivered signal
/// alone does not show that the child was running. `exited` words the
/// refusal.
pub(super) fn require_running(
    child: &mut ChildGuard,
    settle: Duration,
    exited: impl FnOnce(ExitStatus) -> String,
) -> io::Result<()> {
    match child.wait_within(settle)? {
        Some(status) => Err(io::Error::other(exited(status))),
        None => Ok(()),
    }
}

/// Require exit after a signal. The caller's guard reaps the child on unwind.
#[track_caller]
pub(super) fn require_exit(
    child: &mut ChildGuard,
    bound: Duration,
    diagnostics: impl FnOnce() -> String,
) -> ExitStatus {
    child.require_exit(
        bound,
        &format!("the binary ignored the signal for {bound:?}\n--- binary stderr ---"),
        diagnostics,
    )
}
