// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::listener::owns_listener_in;
use crate::scratch::scratch;

#[test]
fn listener_probe_distinguishes_absence_from_descriptor_errors() {
    let dir = scratch("listener-probe");
    let proc = dir.path();
    let descriptors = proc.join("42/fd");
    std::fs::create_dir_all(&descriptors).unwrap();
    std::fs::create_dir(proc.join("net")).unwrap();
    std::fs::write(
        proc.join("net/tcp"),
        "0: 0100007F:1F90 00000000:0000 0A 0:0 00:0 0 0 0 1234\n",
    )
    .unwrap();
    let probe = |port| owns_listener_in(proc, 42, port);
    assert!(!probe(None).unwrap());
    let fd = descriptors.join("3");
    std::fs::write(&fd, []).unwrap();
    assert_eq!(
        probe(None).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    std::fs::remove_file(&fd).unwrap();
    std::os::unix::fs::symlink("socket:[1234]", fd).unwrap();
    assert!(probe(None).unwrap());
    assert!(probe(Some(8080)).unwrap());
    assert!(!probe(Some(8081)).unwrap());
}
