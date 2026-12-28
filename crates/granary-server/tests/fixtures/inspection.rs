// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{io, path::Path, process::Command};

use super::output::CommandExt as _;

/// Verifies the refusal and runs its metadata-only command under a watchdog.
#[track_caller]
pub(super) fn assert_inspects(
    refusal: &str,
    path: &Path,
    flags: &str,
    sentinel: &str,
) -> io::Result<String> {
    let refusal = refusal.trim_end();
    assert_eq!(refusal.lines().count(), 1, "{refusal}");
    assert!(!refusal.contains(sentinel));
    let (_, inspection) = refusal
        .rsplit_once("; run ")
        .ok_or_else(|| io::Error::other("missing inspection command"))?;
    let path = path
        .to_str()
        .ok_or_else(|| io::Error::other("expected a Unicode fixture path"))?
        .replace('\'', "'\\''");
    assert_eq!(inspection, format!("ls {flags} -- '{path}'"));
    let output = Command::new("/bin/sh")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-c", inspection])
        .guarded_output()?;
    assert!(output.status.success(), "{refusal}: {:?}", output.stderr);
    assert!(!String::from_utf8_lossy(&output.stderr).contains(sentinel));
    let listing = String::from_utf8(output.stdout).map_err(io::Error::other)?;
    assert!(!listing.trim().is_empty());
    assert!(!listing.contains(sentinel));
    Ok(listing)
}
