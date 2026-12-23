// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{FailureClass, MountError, WritableStartError, check_mount_table_in};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

#[test]
fn mount_preflight_refuses_empty_mountinfo() {
    assert!(matches!(
        check_mount_table_in(b"", Path::new("/mnt")),
        Err(WritableStartError::Refused(
            "MountTableInvalid",
            FailureClass::Corrupt
        ))
    ));
}

#[test]
fn mount_preflight_refuses_a_torn_or_incomplete_mountinfo_row() {
    for tail in [
        &b"37 35 0:48 / /mnt rw -"[..],
        b"37 35 0:48 / /later rw - ext3 /dev/root r",
        b"37 35 0:48 /  /mnt rw - ext3 /dev/root rw\n",
        b"37 35 0:48  / /mnt rw - ext3 /dev/root rw\n",
    ] {
        let mut table = b"36 35 0:47 / /other rw - ext3 /dev/root rw\n".to_vec();
        table.extend_from_slice(tail);
        assert!(matches!(
            check_mount_table_in(&table, Path::new("/mnt")),
            Err(WritableStartError::Refused(
                "MountTableInvalid",
                FailureClass::Corrupt
            ))
        ));
    }
}

#[test]
fn mount_preflight_refuses_a_malformed_unrelated_mountinfo_row() {
    let table =
        b"36 35 0:47 / /mnt rw - ext3 /dev/root rw\n37 35 bad / /other rw - ext3 /dev/root rw\n";
    assert!(matches!(
        check_mount_table_in(table, Path::new("/mnt")),
        Err(WritableStartError::Refused(
            "MountTableInvalid",
            FailureClass::Corrupt
        ))
    ));
}

#[test]
fn mount_preflight_finds_exact_mountinfo_matches() {
    let table = b"36 35 0:47 / /mnt/plain rw - ext3 /dev/root rw\n\
                  37 35 0:48 / /mnt/a\\040b rw - ext3 /dev/root rw\n\
                  38 35 0:49 / /mnt/\xff rw - ext3 /dev/root rw\n";
    for target in [b"/mnt/plain".as_slice(), b"/mnt/a b", b"/mnt/\xff"] {
        let target = Path::new(OsStr::from_bytes(target));
        assert!(matches!(
            check_mount_table_in(table, target),
            Err(WritableStartError::Refused(
                "MountpointAlreadyMounted",
                FailureClass::Refused
            ))
        ));
    }
    assert!(check_mount_table_in(table, Path::new("/mnt/absent")).is_ok());
}

#[test]
fn mount_preflight_refuses_oversized_mountinfo_before_parsing() {
    let table = vec![b'x'; 4 * 1024 * 1024 + 1];
    assert!(matches!(
        check_mount_table_in(&table, Path::new("/mnt")),
        Err(WritableStartError::Refused(
            "MountTableTooLarge",
            FailureClass::Refused
        ))
    ));
}

#[test]
fn degraded_cache_refusal_displays_separate_cache_guidance() {
    let error = WritableStartError::ReadView(MountError::DegradedCacheRefused);
    assert_eq!(error.name(), "DegradedCacheRefused");
    assert_eq!(
        error.to_string(),
        "DegradedCacheRefused: another writer holds the cache lock. Give this mount its own --cache-dir."
    );
}
