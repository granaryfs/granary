// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

pub(super) fn hello() -> wire::Hello {
    wire::Hello {
        instance: [7; 16],
        key: wire::MountKey {
            namespace_dev: 1,
            namespace_ino: 2,
            mount_id: 3,
            fuse_major: 0,
            fuse_minor: 4,
        },
        mode: wire::Mode::Writable {
            bound_seconds: 30,
            store: b"store".to_vec(),
        },
    }
}

#[test]
fn umount_result_and_report_conversion() {
    let report = granary_client::ShutdownReport {
        outcome: granary_client::ShutdownOutcome::Committed(9),
        cut: None,
        residue: None,
        elapsed_ms: 12,
    };
    let mut cases = 0;
    for outcome in [
        MountOutcome::Clean,
        MountOutcome::RuntimeFailure,
        MountOutcome::CacheCloseFailed,
        MountOutcome::Stopped,
        MountOutcome::Fenced,
    ] {
        assert_eq!(mount_result(wire_result(outcome)), outcome);
        cases += 1;
    }
    assert_eq!(report_from_wire(wire_report(report)), report);
    assert_eq!(cases, 5);
}

#[test]
fn control_report_conversion_is_lossless() {
    use granary_client::{
        FailureClass as C, ShutdownCause as Cause, ShutdownCut as Cut, ShutdownOutcome as O,
    };
    let mut cases = 0;
    for (outcome, cut, kind) in [
        (O::Committed(9), None, ReportKind::Committed(9)),
        (O::Clean, None, ReportKind::Clean),
        (
            O::Incomplete(Cause::Deadline),
            Some(Cut::Bound),
            ReportKind::Bound,
        ),
        (
            O::Incomplete(Cause::Deadline),
            Some(Cut::Signal),
            ReportKind::Signal,
        ),
        (O::Incomplete(Cause::Deadline), None, ReportKind::UnknownCut),
        (O::Incomplete(Cause::Internal), None, ReportKind::Internal),
        (O::Fenced, None, ReportKind::Fenced),
        (
            O::Incomplete(Cause::Failed(C::Io)),
            None,
            ReportKind::Failed(WireClass::Io),
        ),
        (
            O::Incomplete(Cause::Failed(C::Refused)),
            None,
            ReportKind::Failed(WireClass::Refused),
        ),
        (
            O::Incomplete(Cause::Failed(C::Conflict)),
            None,
            ReportKind::Failed(WireClass::Conflict),
        ),
        (
            O::Incomplete(Cause::Failed(C::Unavailable)),
            None,
            ReportKind::Failed(WireClass::Unavailable),
        ),
        (
            O::Incomplete(Cause::Failed(C::Corrupt)),
            None,
            ReportKind::Failed(WireClass::Corrupt),
        ),
        (
            O::Incomplete(Cause::Failed(C::Internal)),
            None,
            ReportKind::Failed(WireClass::Internal),
        ),
    ] {
        let kept = !matches!(kind, ReportKind::Committed(_) | ReportKind::Clean);
        let report = granary_client::ShutdownReport {
            outcome,
            cut,
            elapsed_ms: 12,
            residue: kept.then_some(granary_client::Residue {
                files: u64::MAX,
                bytes: u64::MAX,
                operations: u64::MAX,
            }),
        };
        let expected = wire::Report {
            kind,
            elapsed_ms: 12,
            residue: kept.then_some(wire::Residue {
                files: u64::MAX,
                bytes: u64::MAX,
                operations: u64::MAX,
            }),
        };
        assert_eq!(
            (wire_report(report), report_from_wire(expected)),
            (expected, report)
        );
        cases += 1;
    }
    assert_eq!(cases, 13);
}

#[test]
fn control_peer_policy() {
    let mut cases = 0;
    for (actual, owner, admitted, expected) in [
        (Some(5), 5, 5, true),
        (Some(0), 0, 0, true),
        (Some(0), 5, 0, false),
        (Some(0), 5, 5, false),
        (Some(6), 5, 5, false),
        (None, 5, 5, false),
    ] {
        assert_eq!(
            peer_admitted(
                actual.ok_or_else(|| std::io::Error::other("credential query failed")),
                owner,
                admitted
            ),
            expected,
            "actual={actual:?}, owner={owner}, admitted={admitted}"
        );
        cases += 1;
    }
    assert_eq!(cases, 6);
    assert_eq!(escaped_path(b"a\n\x1b\xff"), "a\\n\\x1b\\xff");
}

/// The mark that [`serving`] carries.
pub(super) const MARK: u32 = 0x4000_0001;

/// The mount of [`hello`], with everything that `gran status` shows.
pub(super) fn serving() -> std::sync::Arc<service::Serving> {
    std::sync::Arc::new(service::Serving {
        hello: hello(),
        mark: MARK,
        status: mount_status(),
        ending: false.into(),
    })
}

pub(super) fn mount_status() -> MountStatus {
    MountStatus::new(
        1_000,
        "tools".to_owned(),
        "https://granary.example",
        &[],
        None,
        None,
        None,
    )
}

/// The question of `gran status` about the mount of [`hello`].
pub(super) fn ask_status() -> wire::Message {
    wire::Message::AskStatus {
        instance: hello().instance,
        key: hello().key,
        mark: MARK,
    }
}

/// The answer of [`serving`].
pub(super) fn status() -> wire::Status {
    wire::Status {
        instance: hello().instance,
        started: 1_000,
        volume: "tools".to_owned(),
        server: Some("https://granary.example".to_owned()),
        pins: Vec::new(),
        publisher_key: None,
        version: None,
        cache: None,
        unreachable_since: None,
        read_failure: None,
        publication: None,
    }
}

/// The status wire projects the same sync failures to Linux numbers on every host.
#[test]
fn commit_failure_codes_are_nonzero_linux_errnos() {
    use granary_fuse::{MountError as M, MountSyncError as S};
    let io = "a commit step failed";
    for (error, linux, text) in [
        (S::Cancelled, 4, "publishing was interrupted"),
        (S::Backend(M::Io), 5, io),
        (S::Backend(M::Corrupt), 5, io),
        (S::Backend(M::Unavailable), 5, io),
        (S::ViewPending, 5, io),
        (S::InvalidHandle, 9, "the sync handle was invalid"),
        (
            S::Backend(M::PlanningExhausted),
            11,
            "publishing is temporarily unavailable",
        ),
        (S::Backend(M::Access), 13, "access was refused"),
        (S::InvalidRequest, 22, "the sync request was invalid"),
        (
            S::Backend(M::NoSpace),
            28,
            "the local store ran out of space",
        ),
        (
            S::Backend(M::Closing),
            30,
            "the mount stopped accepting writes",
        ),
        (
            S::Backend(M::Unreachable),
            110,
            "the authority did not answer in time",
        ),
        (S::Backend(M::Stale), 116, "the mount lost writer ownership"),
        (S::Backend(M::Quota), 122, "the quota was exhausted"),
    ] {
        let code = commit_failure_code(error);
        assert_eq!(code, linux, "{error:?}");
        let message = wire::Message::Status(Box::new(wire::Status {
            version: Some(41),
            publication: Some(wire::PublicationStatus {
                last_failure: Some(wire::CommitFailure { code, at: 1_000 }),
                ..wire::PublicationStatus::default()
            }),
            ..status()
        }));
        let wire::Message::Status(decoded) =
            wire::decode(&wire::encode(&message).unwrap()).unwrap()
        else {
            panic!("expected a status reply");
        };
        let failure = decoded.publication.unwrap().last_failure.unwrap();
        assert_eq!(
            failure,
            wire::CommitFailure {
                code: linux,
                at: 1_000
            }
        );
        assert_eq!(
            crate::command::status::commit_failure_text(failure.code),
            text,
            "{error:?}"
        );
    }
}

/// A status reply retains each commit problem when the unpublished work is unknown.
#[cfg(feature = "overlay-fault-tests")]
#[test]
fn status_reports_commit_problems_with_unknown_work() {
    use granary_client::{CommitFailure, CommitStatus, MountPublicationStatus, SyncProfile};
    use granary_fuse::{MountError, MountSyncError};
    let parts = granary_client::overlay_test_support::writable_daemon_parts(
        SyncProfile::DurablePrepared,
        std::time::Duration::from_secs(30),
    )
    .unwrap();
    let mount = MountStatus::new(
        1_000,
        "tools".to_owned(),
        "https://granary.example",
        &[],
        None,
        None,
        parts.facts.clone(),
    );
    let failure = wire::CommitFailure {
        code: 28,
        at: 1_000,
    };
    let stopped = wire::CommitStopReason::StoreFailed;
    for (stall, stop, failed, unsettled) in [
        (Some(1_000), None, None, false),
        (None, Some(stopped), None, false),
        (None, None, Some(failure), false),
        (None, None, None, true),
    ] {
        parts.set_publication_status_for_test(MountPublicationStatus {
            version: Some(1),
            unpublished: None,
            commits: CommitStatus {
                stalled_since: stall,
                stopped: stop,
                last_failure: failed.map(|failure| CommitFailure {
                    code: MountSyncError::Backend(MountError::NoSpace),
                    at: failure.at,
                }),
                publication_unsettled: unsettled,
            },
        });
        let message = wire::Message::Status(Box::new(mount.now(hello().instance)));
        let wire::Message::Status(decoded) =
            wire::decode(&wire::encode(&message).unwrap()).unwrap()
        else {
            panic!("expected a status reply");
        };
        let publication = decoded
            .publication
            .expect("commit problem with unknown work");
        assert_eq!(publication.stalled_since, stall);
        assert_eq!(publication.stopped, stop);
        assert_eq!(publication.last_failure, failed);
        assert_eq!(publication.unsettled, unsettled);
        assert!(publication.unpublished_unknown);
    }
}

/// A text or a list that is too long for the message is left out, so that the
/// rest still arrives.
#[test]
fn a_status_leaves_out_what_does_not_fit() {
    use std::os::unix::ffi::OsStrExt as _;
    let status = |server: usize, pins: usize, cache: usize| {
        let prefix = "https://";
        let server = format!("{prefix}{}", "s".repeat(server - prefix.len()));
        let path = vec![b'/'; cache];
        MountStatus::new(
            1,
            "tools".to_owned(),
            &server,
            &vec![[3; 32]; pins],
            Some([4; 32]),
            Some((std::path::Path::new(std::ffi::OsStr::from_bytes(&path)), 5)),
            None,
        )
        .now([7; 16])
    };
    let mut most = status(
        wire::MAX_STATUS_SERVER,
        wire::MAX_STATUS_PINS,
        wire::MAX_STATUS_CACHE,
    );
    assert_eq!(
        (
            most.server.as_ref().map(String::len),
            most.pins.len(),
            most.cache.as_ref().map(|cache| cache.path.len()),
        ),
        (
            Some(wire::MAX_STATUS_SERVER),
            wire::MAX_STATUS_PINS,
            Some(wire::MAX_STATUS_CACHE)
        )
    );
    most.version = Some(97);
    let legacy = wire::Message::Status(Box::new(most.clone()));
    let legacy_bytes = wire::encode(&legacy).unwrap();
    assert_eq!(wire::decode(&legacy_bytes).unwrap(), legacy);
    most.publication = Some(wire::PublicationStatus {
        stalled_since: Some(500),
        stopped: Some(wire::CommitStopReason::StoreFailed),
        last_failure: Some(wire::CommitFailure { code: 5, at: 999 }),
        unsettled: true,
        unpublished_files: 3,
        unpublished_bytes: 12_000_000,
        unpublished_changes: true,
        unpublished_unknown: false,
    });
    let extended = wire::Message::Status(Box::new(most));
    let extended_bytes = wire::encode(&extended).unwrap();
    assert_eq!(wire::decode(&extended_bytes).unwrap(), extended);
    assert!(wire::decode(&extended_bytes[..legacy_bytes.len()]).is_err());
    assert!(wire::decode(&extended_bytes[..extended_bytes.len() - 1]).is_err());
    let over = status(
        wire::MAX_STATUS_SERVER + 1,
        wire::MAX_STATUS_PINS + 1,
        wire::MAX_STATUS_CACHE + 1,
    );
    assert_eq!(
        (&over.server, &over.pins, &over.cache),
        (&None, &vec![], &None)
    );
    assert_eq!(over.publisher_key, Some([4; 32]));
    wire::encode(&wire::Message::Status(Box::new(over))).unwrap();
}
