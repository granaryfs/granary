// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The shipped binary's refusal of a malformed `RUST_LOG` filter.

use std::process::ExitStatus;

use granary_server::EXIT_STARTUP_FAILED;

use super::readiness_event::READY_KEY;

/// A filter whose second directive names no level.
pub(super) const MALFORMED_RUST_LOG: &str = "probe=debug,other=notalevel";

/// Require a startup failure that names the malformed filter and never
/// announced readiness.
#[track_caller]
pub(super) fn assert_malformed_rust_log_refused(status: ExitStatus, stderr: &str) {
    assert_eq!(status.code(), Some(EXIT_STARTUP_FAILED), "{stderr}");
    assert!(stderr.contains("malformed RUST_LOG"), "{stderr}");
    assert!(!stderr.contains(READY_KEY), "{stderr}");
}
