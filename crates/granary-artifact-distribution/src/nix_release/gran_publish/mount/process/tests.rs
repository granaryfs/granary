// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;

use super::*;
use crate::nix_release::tests::Scratch;

#[test]
fn mount_child_has_a_fixed_path_for_fusermount() {
    let command = mount_command(Path::new("/bin/gran"), &[], Path::new("/private"));
    assert_eq!(
        command
            .as_std()
            .get_envs()
            .find(|(name, _)| *name == "PATH"),
        Some((OsStr::new("PATH"), Some(OsStr::new("/usr/bin:/bin"))))
    );
}

#[test]
fn buffered_nonmatching_reports_cannot_extend_startup() {
    let scratch = Scratch::new();
    let mut host = GranProcess::new("/bin/sh".into());
    let args = [
        "-c".into(),
        "while :; do printf 'unrelated\\nunrelated\\n' >&2; done".into(),
    ];
    let mut session = host.start(&args, &scratch.0).unwrap();
    assert_eq!(session.next_report().unwrap().as_deref(), Some("unrelated"));
    // The first write buffered another line. Move the startup deadline
    // back so this tests expiration without waiting a full minute.
    session.started -= STARTUP;
    let result = session.next_report();
    session.child.start_kill().unwrap();
    session.runtime.block_on(session.child.wait()).unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}
