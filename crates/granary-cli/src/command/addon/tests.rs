// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use super::executable;

#[test]
fn artifact_names_only_its_installed_admin_executable() {
    assert_eq!(
        executable(OsStr::new("artifact")),
        Some("granary-artifact-admin")
    );
}

#[test]
fn other_names_start_nothing() {
    for name in [
        &b""[..],
        b"Artifact",
        b"artifact ",
        b"artifact/",
        b"../artifact",
        b"./artifact",
        b"artifact\0",
        b"granary-artifact-admin",
        b"/usr/bin/granary-artifact-admin",
        b"\xffartifact",
    ] {
        assert_eq!(executable(OsStr::from_bytes(name)), None, "{name:?}");
    }
}
