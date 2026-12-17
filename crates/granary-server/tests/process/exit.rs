// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The exit assertion on a guarded child's bounded wait.

use std::process::ExitStatus;
use std::time::Duration;

use super::process::ChildGuard;

impl ChildGuard {
    /// Require exit within `bound`. A timeout panics with `timeout`
    /// followed by the captured `stderr`, and the guard kills and reaps
    /// the child on unwind.
    #[track_caller]
    pub(super) fn require_exit(
        &mut self,
        bound: Duration,
        timeout: &str,
        stderr: impl FnOnce() -> String,
    ) -> ExitStatus {
        match self.wait_within(bound) {
            Ok(Some(status)) => status,
            Err(error) => panic!("waiting for the child: {error}"),
            Ok(None) => panic!("{timeout}\n{}", stderr()),
        }
    }
}
