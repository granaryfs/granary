// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    CoordinationError, FailureClass, HANDSHAKE_REFUSED_REMEDY, MountError, OverlayError,
    SERVER_CAUSE, WritableStartError, check_mount_table_in, invalid, refusal,
};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

/// Startup carries journal reasons to the mount diagnostic.
#[test]
fn finish_preserves_journal_refusal_reasons() {
    for blocked in [
        "publication-answer",
        "release",
        "selected-root-content-missing",
        "selected-root-content-damaged",
        "selected-root-damaged",
        "selected-root-other-history",
        "selected-root-no-matching-request",
        "selected-root-no-journal-prefix",
        "selected-root-not-proved-published",
    ] {
        let error = super::finish::finish_error(
            CoordinationError::Refused("WritableRecoveryRequired").into(),
            [0; 16],
            true,
            Some(blocked),
        );
        assert!(
            matches!(error, WritableStartError::RefusedBecause { ref reason, .. } if reason == blocked),
            "{blocked}: {error:?}"
        );
    }
    let error = super::finish::finish_error(
        CoordinationError::Refused("WritableRecoveryRequired").into(),
        [0; 16],
        true,
        Some("namespace"),
    );
    assert!(matches!(
        error,
        WritableStartError::Coordination(CoordinationError::Refused("WritableRecoveryRequired"))
    ));
}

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
        let error = check_mount_table_in(table, target).unwrap_err();
        assert_eq!(error.class(), FailureClass::Refused);
        assert_eq!(
            error.to_string(),
            format!(
                "MountpointAlreadyMounted: the mountpoint {} already has a filesystem mounted on it; unmount it first or use another directory",
                target.display()
            )
        );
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

/// Names without a guide row print a sentence; documented ones print alone.
#[test]
fn fixed_refusals_explain_names_without_a_guide_row() {
    for (error, expected) in [
        (
            refusal("SetIdExecution"),
            "SetIdExecution: gran does not run with set-user-ID or set-group-ID privileges; run it directly as the user who owns the store",
        ),
        (
            refusal("WritablePlatformUnsupported"),
            "WritablePlatformUnsupported: writable mounts are supported only on Linux",
        ),
        (
            refusal("MountTableTooLarge"),
            "MountTableTooLarge: /proc/self/mountinfo is larger than 4 MiB",
        ),
        (
            invalid("MountTableInvalid"),
            "MountTableInvalid: /proc/self/mountinfo has a malformed or incomplete row",
        ),
        (
            invalid("WritableSnapshotRefused"),
            "WritableSnapshotRefused: the published tree cannot be the base of a writable mount",
        ),
        (refusal("WritableSeqRefused"), "WritableSeqRefused"),
        (
            CoordinationError::Refused("WritableRecoveryRequired").into(),
            "WritableRecoveryRequired",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
    }
}

/// A start stopped by another layer prints that layer's error or guidance
/// naming its refusal.
#[test]
fn start_errors_print_the_error_they_hold() {
    let disk_full = || std::io::Error::from(std::io::ErrorKind::StorageFull);
    for (error, name, expected) in [
        (
            WritableStartError::from(CoordinationError::Overlay(OverlayError::Refused(
                "writer volume",
            ))),
            "writer volume",
            "writer volume: the store's overlay cannot be used as it is. Keep the store and see the refusal table in Operating disk-loss recovery.".to_owned(),
        ),
        (
            CoordinationError::Codec(granary_core::overlay_ownership::Error("version")).into(),
            "version",
            "version: the store's ownership record failed its checks. Keep the store.".to_owned(),
        ),
        (
            CoordinationError::Overlay(OverlayError::Io(disk_full())).into(),
            "WritableRecoveryRequired",
            format!("overlay I/O: {}", disk_full()),
        ),
        (
            CoordinationError::Overlay(OverlayError::NoSpace).into(),
            "WritableRecoveryRequired",
            "overlay cap exhausted (ENOSPC)".to_owned(),
        ),
        (
            CoordinationError::Overlay(OverlayError::Refused("OverlayCapacityExhausted")).into(),
            "OverlayCapacityExhausted",
            "OverlayCapacityExhausted: overlay cap exhausted (ENOSPC)".to_owned(),
        ),
        (
            CoordinationError::Overlay(OverlayError::ContentCorrupt).into(),
            "WritableRecoveryRequired",
            "WritableRecoveryRequired: overlay content authentication failed".to_owned(),
        ),
        (
            CoordinationError::Recovery(crate::RecoveryError::RemoteIntegrity("root ancestry mismatch"))
                .into(),
            "WritableRecoveryRequired",
            "WritableRecoveryRequired: root ancestry mismatch".to_owned(),
        ),
        (
            WritableStartError::ReadView(MountError::Resolve(crate::ResolveError::Remote(
                granary_core::rootstore::RootStoreError::NotFound,
            ))),
            "WritableReadViewRefused",
            "WritableReadViewRefused: remote: object not found".to_owned(),
        ),
        (
            WritableStartError::ReadView(MountError::Resolve(crate::ResolveError::Remote(
                granary_core::rootstore::RootStoreError::Elapsed {
                    operation: "GET root",
                    after: std::time::Duration::from_secs(30),
                },
            ))),
            "WritableReadViewRefused",
            "WritableReadViewRefused: remote: the server did not answer GET root within 30 seconds"
                .to_owned(),
        ),
        (
            WritableStartError::ReadView(MountError::Resolve(crate::ResolveError::Remote(
                granary_core::rootstore::RootStoreError::Unavailable {
                    operation: "GET root",
                    status: 503,
                },
            ))),
            "WritableReadViewRefused",
            "WritableReadViewRefused: remote: the server answered GET root with status 503"
                .to_owned(),
        ),
        (
            CoordinationError::CommitFenced {
                publication: [7; 16],
            }
            .into(),
            "WritableRecoveryRequired",
            "commit publication 07070707070707070707070707070707 fenced (ESTALE)"
                .to_owned(),
        ),
        (
            CoordinationError::Recovery(crate::RecoveryError::Authority(
                crate::AuthorityError::Elapsed,
            ))
            .into(),
            "WritableRecoveryRequired",
            "authority: the server did not answer in time".to_owned(),
        ),
    ] {
        assert_eq!((error.name(), error.to_string()), (name, expected));
    }
}

/// Every start error that hides a refused handshake behind a fixed sentence
/// adds what `GranaryFS` needs, without the server's text.
#[test]
fn start_errors_name_the_key_exchange_after_a_refused_handshake() {
    use crate::{RecoveryError, ResolveError};
    use granary_core::rootstore::RootStoreError;

    let refused = || RootStoreError::HandshakeRefused("private-sentinel".to_owned());
    for (error, origin) in [
        (
            WritableStartError::ReadView(MountError::Resolve(ResolveError::Remote(refused()))),
            "remote",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Remote(refused())).into(),
            "remote",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Authority(
                crate::AuthorityError::Transport(crate::TransportError::new(&refused())),
            ))
            .into(),
            "authority",
        ),
    ] {
        let text = error.to_string();
        let expected = format!("{origin}: {SERVER_CAUSE}. {HANDSHAKE_REFUSED_REMEDY}");
        assert!(text.ends_with(&expected), "{text}");
        assert!(!text.contains("private-sentinel"), "{text}");
    }
}

/// Errors that can hold a server's text or a marker's content print a fixed
/// sentence instead.
#[test]
fn start_errors_leave_out_server_text_and_file_content() {
    use crate::{CacheError, RecoveryError, ResolveError};
    use granary_core::rootstore::RootStoreError;
    const SECRET: &str = "private-sentinel";

    let backend = || RootStoreError::Backend(format!("https://h/?token={SECRET}"));
    let journal = crate::PublicationStoreError {
        path: "journal".into(),
        kind: crate::PublicationStoreErrorKind::Unavailable,
        reason: SECRET.to_owned(),
    };
    for (error, expected) in [
        (
            WritableStartError::ReadView(MountError::Resolve(ResolveError::Remote(backend()))),
            "remote: the connection to the server failed",
        ),
        (
            WritableStartError::ReadView(MountError::Resolve(ResolveError::Remote(
                RootStoreError::UnexpectedStatus {
                    operation: "GET root",
                    status: 418,
                    token: Some(SECRET.to_owned()),
                },
            ))),
            "remote: the server answered GET root with status 418",
        ),
        (
            WritableStartError::ReadView(MountError::Cache(CacheError::Incompatible {
                detail: format!("marker mismatch:\n--- found\n{SECRET}\n"),
            })),
            "its marker is for another endpoint",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Remote(backend())).into(),
            "remote: the connection to the server failed",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Authority(
                crate::AuthorityError::Transport(SECRET.into()),
            ))
            .into(),
            "authority: the connection to the server failed",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Preparation(crate::PublishError::Remote(
                backend(),
            )))
            .into(),
            "could not be prepared again",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Bootstrap(Box::new(
                crate::StatusResponse::Internal,
            )))
            .into(),
            "the server refused to report the state",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Journal(journal)).into(),
            "a step of the retained publication failed",
        ),
    ] {
        let text = error.to_string();
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains(SECRET) && !text.contains('\n'), "{text}");
    }
}
