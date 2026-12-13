// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn profile_open_reports_operational_errors_as_io() {
    let path = Path::new("/profiles/example.card");
    for errno in [
        libc::EMFILE,
        libc::ENFILE,
        libc::EIO,
        libc::ESTALE,
        libc::ENOMEM,
        libc::ETIMEDOUT,
        libc::EAGAIN,
        libc::ENOSPC,
        libc::EDQUOT,
        libc::EINTR,
    ] {
        let error = read_open_error(path, io::Error::from_raw_os_error(errno));
        match error {
            ProfileStoreError::PreRenameIo {
                path: reported,
                source,
            } => {
                assert_eq!(reported, path);
                assert_eq!(source.raw_os_error(), Some(errno));
            }
            other => panic!("expected I/O failure for errno {errno}, got {other:?}"),
        }
    }
}

#[test]
fn profile_open_preserves_unsafe_target_errors() {
    let path = Path::new("/profiles/example.card");
    let error = read_open_error(
        path,
        io::Error::new(io::ErrorKind::InvalidData, "not a regular file"),
    );
    assert!(matches!(
        error,
        ProfileStoreError::UnsafeTarget { path: reported, .. } if reported == path
    ));
}
