// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    CoordinationError, FailureClass, MountError, WritableStartError, check_mount_table_in, refusal,
};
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
fn coordination_refusal_names_report_their_failure_classes() {
    use FailureClass::{Conflict, Corrupt, Internal, Io, Refused, Unavailable};

    let mismatches: Vec<_> = [
        ("IntentRetryDeadline", Unavailable),
        ("IntentRetryNotEligible", Unavailable),
        ("IntentStartupAttemptsExhausted", Unavailable),
        ("IntentEntropyUnavailable", Unavailable),
        ("IntentClockDomainChanged", Unavailable),
        ("RecoveryResidualUnavailable", Unavailable),
        ("WritableIntentUnavailable", Unavailable),
        ("SyncDeadline", Unavailable),
        ("IntentPersistencePoisoned", Io),
        ("IntentCapExhausted", Io),
        ("RecoveryResidualWorkspace", Io),
        ("IntentSelectionChanged", Conflict),
        ("IntentCursorChanged", Conflict),
        ("IntentTokenDisplaced", Conflict),
        ("IntentRequestRetired", Conflict),
        ("IntentPreparedRoot", Corrupt),
        ("IntentPreparedSignature", Corrupt),
        ("IntentPendingSignature", Corrupt),
        ("IntentCarrierChanged", Corrupt),
        ("IntentLandedReplayInvalid", Corrupt),
        ("WritableIntentDiscoveryInvalid", Corrupt),
        ("IntentCompletionBinding", Internal),
        ("IntentCompletionOwner", Internal),
        ("IntentRequestNotRetained", Internal),
        ("IntentVerdictMismatch", Internal),
        ("IntentExpiredRegisterUnresolved", Refused),
        ("IntentAttemptsExhausted", Refused),
        ("other refusal", Refused),
    ]
    .into_iter()
    .flat_map(|(name, expected)| {
        let coordination = WritableStartError::from(CoordinationError::Refused(name));
        let engine_expected = if matches!(name, "IntentEntropyUnavailable" | "IntentRetryDeadline")
        {
            Refused
        } else {
            expected
        };
        [
            ("coordination", coordination.class(), expected),
            (
                "engine",
                crate::sync::failure_class(&CoordinationError::Refused(name)),
                engine_expected,
            ),
        ]
        .into_iter()
        .filter_map(move |(path, actual, expected)| {
            (actual != expected).then_some((name, path, actual, expected))
        })
    })
    .collect();
    assert!(mismatches.is_empty(), "{mismatches:?}");
}

#[test]
fn direct_refusal_uses_coordination_class() {
    let error = refusal("IntentRequestNotRetained");
    assert_eq!(error.class(), FailureClass::Internal);
    assert_eq!(error.name(), "IntentRequestNotRetained");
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
