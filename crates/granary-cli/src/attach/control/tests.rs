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
    let most = status(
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
    wire::encode(&wire::Message::Status(Box::new(most))).unwrap();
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
