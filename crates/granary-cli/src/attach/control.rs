// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Owner-authenticated control, with transport separate from shutdown custody.

use super::{MountOutcome, escaped_path};
use granary_core::mount_control::{
    self as wire, FailureClass as WireClass, ReportKind, ResultKind,
};

mod client;
#[cfg_attr(
    not(target_os = "linux"),
    expect(
        dead_code,
        reason = "production endpoint setup is Linux-only; portable tests exercise routing and custody predicates"
    )
)]
mod endpoint;
mod service;
mod support;
mod transport;

pub(super) use client::Failure;
#[cfg(target_os = "linux")]
pub(super) use client::{Asked, HANDSHAKE_BOUND, Reply, ask, umount};
#[cfg(all(test, target_os = "linux", not(feature = "conformance-breakage")))]
pub(super) use endpoint::alias;
#[cfg(target_os = "linux")]
pub(super) use endpoint::{
    MountCustody, MountRecordFile, RecordState, directory_name, lock_preparation,
};
pub(super) use service::Control;
#[cfg(any(test, target_os = "linux"))]
pub(super) use support::Producer as SupportProducer;
#[cfg(any(test, target_os = "linux"))]
pub(crate) use support::RequestFailure as SupportRequestFailure;
#[cfg(target_os = "linux")]
pub(super) use support::{Support, request_live};

#[cfg(all(test, target_os = "linux"))]
pub(super) fn support_fixture_path(
    owner: u32,
    namespace: (u64, u64),
    target: &std::path::Path,
) -> std::path::PathBuf {
    endpoint::directory_name(owner).join(endpoint::support_socket_name(namespace, target))
}

#[cfg(all(test, target_os = "linux"))]
pub(super) async fn request_support_fixture(
    stream: tokio::net::UnixStream,
    owner: u32,
    deadline: tokio::time::Instant,
) -> Result<
    (
        granary_core::support_trigger::Header,
        Option<granary_core::support::BundleArchive>,
    ),
    SupportRequestFailure,
> {
    support::request(
        stream,
        owner,
        owner,
        deadline,
        &granary_client::TokioSyncRuntime,
    )
    .await
}

/// What a serving process can say about its mount at any time, without waiting
/// for anything.
#[derive(Debug)]
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only a mount on Linux is served")
)]
pub(super) struct MountStatus {
    /// Everything that never changes. The other fields are empty here.
    fixed: wire::Status,
    /// Everything else.
    facts: Option<granary_client::MountFacts>,
}

impl MountStatus {
    /// The facts of a mount that starts now. A text or a list beyond the limit
    /// of the message is left out, and so is everything in the address that can
    /// be a secret.
    #[cfg(any(test, target_os = "linux"))]
    pub(super) fn new(
        started: i64,
        volume: String,
        server: &str,
        pins: &[granary_net::pin::SpkiPin],
        publisher_key: Option<[u8; 32]>,
        cache: Option<(&std::path::Path, u64)>,
        facts: Option<granary_client::MountFacts>,
    ) -> Self {
        use std::os::unix::ffi::OsStrExt as _;
        Self {
            fixed: wire::Status {
                instance: [0; 16],
                started,
                volume,
                server: granary_net::endpoint::base_without_secrets(server)
                    .filter(|server| server.len() <= wire::MAX_STATUS_SERVER),
                pins: if pins.len() <= wire::MAX_STATUS_PINS {
                    pins.to_vec()
                } else {
                    Vec::new()
                },
                publisher_key,
                version: None,
                cache: cache
                    .map(|(path, limit_bytes)| wire::CacheStatus {
                        path: path.as_os_str().as_bytes().to_vec(),
                        limit_bytes,
                        used_bytes: None,
                    })
                    .filter(|cache| cache.path.len() <= wire::MAX_STATUS_CACHE),
                unreachable_since: None,
                read_failure: None,
                publication: None,
            },
            facts,
        }
    }

    /// Copies the live facts into a status answer without entering the mount backend.
    pub(super) fn now(&self, instance: wire::Instance) -> wire::Status {
        let mut status = self.fixed.clone();
        status.instance = instance;
        if let Some(facts) = &self.facts {
            let publication = facts.publication_status();
            status.version = publication.version;
            let unpublished_unknown = publication.unpublished.is_none();
            let work = publication.unpublished.unwrap_or_default();
            let commits = publication.commits;
            status.publication = (!unpublished_unknown
                || commits != granary_client::CommitStatus::default())
            .then(|| wire::PublicationStatus {
                stalled_since: commits.stalled_since,
                stopped: commits.stopped,
                last_failure: commits.last_failure.map(|failure| wire::CommitFailure {
                    code: commit_failure_code(failure.code),
                    at: failure.at,
                }),
                unsettled: commits.publication_unsettled,
                unpublished_files: work.file_count,
                unpublished_bytes: work.bytes,
                unpublished_changes: work.changes,
                unpublished_unknown,
            });
            status.unreachable_since = facts.unreachable_since();
            status.read_failure = facts.read_failure();
            if let Some(cache) = &mut status.cache {
                cache.used_bytes = facts.cache_used_bytes();
            }
        }
        status
    }
}

/// Converts a mount sync failure to its nonzero Linux errno on the wire.
fn commit_failure_code(error: granary_fuse::MountSyncError) -> u16 {
    use granary_fuse::{MountError as M, MountSyncError as S};
    match error {
        S::Cancelled => 4,
        S::Backend(M::Io | M::Corrupt | M::Unavailable) | S::ViewPending => 5,
        S::InvalidHandle => 9,
        S::Backend(M::PlanningExhausted) => 11,
        S::Backend(M::Access) => 13,
        S::InvalidRequest => 22,
        S::Backend(M::NoSpace) => 28,
        S::Backend(M::Closing) => 30,
        S::Backend(M::Unreachable) => 110,
        S::Backend(M::Stale) => 116,
        S::Backend(M::Quota) => 122,
    }
}

fn wire_result(outcome: MountOutcome) -> ResultKind {
    match outcome {
        MountOutcome::Clean => ResultKind::Clean,
        MountOutcome::RuntimeFailure | MountOutcome::Usage => ResultKind::RuntimeFailure,
        MountOutcome::CacheCloseFailed => ResultKind::CacheCloseFailed,
        MountOutcome::Stopped => ResultKind::Stopped,
        MountOutcome::Fenced => ResultKind::Fenced,
    }
}
fn mount_result(result: ResultKind) -> MountOutcome {
    match result {
        ResultKind::Clean => MountOutcome::Clean,
        ResultKind::RuntimeFailure => MountOutcome::RuntimeFailure,
        ResultKind::CacheCloseFailed => MountOutcome::CacheCloseFailed,
        ResultKind::Stopped => MountOutcome::Stopped,
        ResultKind::Fenced => MountOutcome::Fenced,
    }
}
fn wire_report(report: granary_client::ShutdownReport) -> wire::Report {
    use granary_client::{FailureClass, ShutdownCause, ShutdownCut, ShutdownOutcome};
    let kind = match report.outcome {
        ShutdownOutcome::Committed(seq) => ReportKind::Committed(seq),
        ShutdownOutcome::Clean => ReportKind::Clean,
        ShutdownOutcome::Incomplete(ShutdownCause::Deadline) => match report.cut {
            Some(ShutdownCut::Bound) => ReportKind::Bound,
            Some(ShutdownCut::Signal) => ReportKind::Signal,
            None => ReportKind::UnknownCut,
        },
        ShutdownOutcome::Incomplete(ShutdownCause::Internal) => ReportKind::Internal,
        ShutdownOutcome::Incomplete(ShutdownCause::Failed(class)) => {
            ReportKind::Failed(match class {
                FailureClass::Io => WireClass::Io,
                FailureClass::Refused => WireClass::Refused,
                FailureClass::Conflict => WireClass::Conflict,
                FailureClass::Unavailable => WireClass::Unavailable,
                FailureClass::Corrupt => WireClass::Corrupt,
                FailureClass::Internal => WireClass::Internal,
            })
        }
        ShutdownOutcome::Fenced => ReportKind::Fenced,
    };
    wire::Report {
        kind,
        elapsed_ms: report.elapsed_ms,
        residue: report.residue.map(|left| wire::Residue {
            files: left.files,
            bytes: left.bytes,
            operations: left.operations,
        }),
    }
}

fn report_from_wire(report: wire::Report) -> granary_client::ShutdownReport {
    use granary_client::{FailureClass, ShutdownCause, ShutdownCut, ShutdownOutcome};
    let (outcome, cut) = match report.kind {
        ReportKind::Committed(seq) => (ShutdownOutcome::Committed(seq), None),
        ReportKind::Clean => (ShutdownOutcome::Clean, None),
        ReportKind::Bound => (
            ShutdownOutcome::Incomplete(ShutdownCause::Deadline),
            Some(ShutdownCut::Bound),
        ),
        ReportKind::Signal => (
            ShutdownOutcome::Incomplete(ShutdownCause::Deadline),
            Some(ShutdownCut::Signal),
        ),
        ReportKind::UnknownCut => (ShutdownOutcome::Incomplete(ShutdownCause::Deadline), None),
        ReportKind::Failed(class) => (
            ShutdownOutcome::Incomplete(ShutdownCause::Failed(match class {
                WireClass::Io => FailureClass::Io,
                WireClass::Refused => FailureClass::Refused,
                WireClass::Conflict => FailureClass::Conflict,
                WireClass::Unavailable => FailureClass::Unavailable,
                WireClass::Corrupt => FailureClass::Corrupt,
                WireClass::Internal => FailureClass::Internal,
            })),
            None,
        ),
        ReportKind::Internal => (ShutdownOutcome::Incomplete(ShutdownCause::Internal), None),
        ReportKind::Fenced => (ShutdownOutcome::Fenced, None),
    };
    granary_client::ShutdownReport {
        outcome,
        cut,
        elapsed_ms: report.elapsed_ms,
        residue: report.residue.map(|left| granary_client::Residue {
            files: left.files,
            bytes: left.bytes,
            operations: left.operations,
        }),
    }
}

fn peer_admitted(actual: std::io::Result<u32>, owner: u32, admitted: u32) -> bool {
    actual.is_ok_and(|actual| actual == owner && owner == admitted)
}

#[cfg(test)]
mod testkit;
#[cfg(all(test, target_os = "linux"))]
pub(super) use testkit::{frame as test_frame, slow_down_socket_search};
#[cfg(test)]
mod tests;
