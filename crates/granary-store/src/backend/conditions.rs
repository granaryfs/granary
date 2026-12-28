// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Conditional-write checks through two scratch store handles and a cleanup handle.

use std::collections::BTreeSet;
use std::fmt;
use std::future::{Future, poll_fn};
use std::num::NonZeroU32;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use granary_core::rng::{ProcessRng, Rng};
use granary_core::rootstore::{RefusalKind, RootStoreError};
use object_store::path::Path;
use object_store::{Error as StoreError, ObjectStore, ObjectStoreExt, PutMode, UpdateVersion};
use tokio::time::timeout;

use super::collect_bounded;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const CHECK_TIMEOUT: Duration = Duration::from_mins(2);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);
const CLEANUP_WIDTH: usize = 32;
const READ_CAP: u64 = 128;

/// Observations from a completed conditional-write probe.
#[derive(Debug)]
pub struct ConditionReport {
    /// The store accepted the pre-write revision after an equal-body replacement.
    pub equal_bytes_keep_revision: bool,
    /// Creates and replacements confirmed by read-back after a conflict.
    pub own_write_reported_taken_count: u32,
    /// Decisive create and replace rounds with overlapping caller intervals.
    pub overlapped_round_count: u64,
    /// Race rounds left unproved after a write request returned an error.
    pub inconclusive_round_count: u64,
    /// Scratch namespace for this check.
    pub scratch_prefix: Path,
    /// Keys with a write that may still commit after cleanup.
    pub may_appear_later: BTreeSet<Path>,
}

/// A failed conditional-write assertion or an error while making an observation.
///
/// `Display` omits store diagnostics and is safe for logs. `Debug` and the
/// error source chain can contain diagnostics such as URLs and response bodies.
#[derive(Debug)]
pub enum ConditionError {
    /// Additional observations from a failed check.
    Observations {
        /// Check or cleanup failure.
        check: Box<ConditionError>,
        /// Scratch namespace.
        prefix: Path,
        /// Race rounds left unproved after a write request returned an error.
        inconclusive_round_count: u64,
        /// Keys with a write that may still commit after cleanup.
        may_appear_later: BTreeSet<Path>,
    },
    /// Cleanup could not confirm absence for every attempted key.
    Cleanup {
        /// Failure that prompted cleanup, if the checks failed.
        check: Option<Box<ConditionError>>,
        /// Scratch namespace.
        prefix: Path,
        /// Keys whose absence could not be confirmed.
        remaining: BTreeSet<Path>,
    },
    /// An observation violated a condition.
    Failed {
        /// The violated condition.
        condition: &'static str,
        /// Scratch object involved in the failure.
        path: Path,
    },
    /// A store request failed.
    Store {
        /// The request being made.
        operation: &'static str,
        /// Scratch object the request addressed.
        path: Path,
        /// Original store error, available to callers that can handle it safely.
        source: StoreError,
    },
    /// The bounded body read failed.
    Read {
        /// Scratch object being read.
        path: Path,
        /// Error from the bounded reader.
        source: RootStoreError,
    },
    /// A store request or the whole check exceeded its deadline.
    Timeout {
        /// The request or check being timed.
        operation: &'static str,
        /// Scratch object or namespace involved.
        path: Path,
    },
}

impl fmt::Display for ConditionError {
    /// Prints the observation and operator action with store diagnostics omitted.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Store diagnostics may contain a URL or response body.
        match self {
            Self::Observations {
                check,
                prefix,
                inconclusive_round_count,
                may_appear_later,
            } => {
                write!(f, "{check}")?;
                if *inconclusive_round_count != 0 {
                    write!(f, "\nInconclusive race rounds: {inconclusive_round_count}")?;
                }
                if !may_appear_later.is_empty() {
                    write!(
                        f,
                        "\n{} scratch keys under {prefix} may appear later",
                        may_appear_later.len()
                    )?;
                    for path in may_appear_later {
                        write!(f, "\n{path}")?;
                    }
                }
                Ok(())
            }
            Self::Cleanup {
                check,
                prefix,
                remaining,
            } => {
                if let Some(check) = check {
                    writeln!(f, "{check}")?;
                }
                write!(
                    f,
                    "scratch cleanup could not confirm absence of {} keys under {prefix}, so check scratch delete permissions and store availability",
                    remaining.len()
                )?;
                for path in remaining.iter().take(10) {
                    write!(f, "\n{path}")?;
                }
                Ok(())
            }
            Self::Failed { condition, path } => write!(
                f,
                "{condition} at {path}, so check that the store enforces conditional writes and provides consistent reads"
            ),
            Self::Store {
                operation: operation @ ("read" | "read after delete"),
                path,
                ..
            } => write!(
                f,
                "{operation} failed at {path}, so check scratch read permissions and store availability"
            ),
            Self::Store {
                operation, path, ..
            } => write!(
                f,
                "{operation} failed at {path}, so check scratch permissions and store availability"
            ),
            Self::Read { path, .. } => write!(
                f,
                "reading the probe body failed at {path}, so check that the store returns the complete scratch object"
            ),
            Self::Timeout { operation, path } => write!(
                f,
                "{operation} timed out at {path}, so check store availability and latency"
            ),
        }
    }
}

impl std::error::Error for ConditionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store { source, .. } => Some(source),
            Self::Read { source, .. } => Some(source),
            Self::Observations { check, .. }
            | Self::Cleanup {
                check: Some(check), ..
            } => Some(check.as_ref()),
            _ => None,
        }
    }
}

/// Checks create and replace conditions through handles to the same store.
///
/// Supply `first` and `second` handles that send each PUT once. An internal
/// retry can turn a committed write with a lost answer into a conditional
/// refusal and hide a double commit. A decisive race needs a refusal on the
/// loser's only attempt, or on the probe's explicit replay of a reported
/// HTTP 409, which indicates that the attempt did not commit. Configure these
/// handles to open fresh connections, since a store can close a connection
/// after answering a refused write and the next request can fail on reuse.
///
/// A pass is evidence from these requests and observations. The store can
/// still execute overlapping caller requests serially, so atomicity is
/// unproved.
///
/// Scratch keys are placed under a fresh random child of `prefix`. The probe
/// uses `cleanup` for all deletes, including the recreation check, and verifies
/// cleanup through `first`. Give `cleanup` delete rights only in the reserved
/// scratch namespace. The checks run with a two-minute timer and cleanup runs
/// with its own 15-second timer. Store futures must yield during I/O for the
/// timers to take effect, and ready results can win against an expired timer.
/// Cleanup skips a key when `first` reports it absent.
/// A versioned store may retain historical versions and delete markers.
///
/// The check passes both response revision fields to conditional updates. S3
/// uses the `ETag` for `If-Match`, even when it returns a version ID. Other
/// stores can use the version field. The equal-body result comes from using
/// the old revision in an actual conditional request.
///
/// # Errors
///
/// Returns the failed check, any keys whose absence cleanup could not confirm, or both.
///
/// # Panics
///
/// Requires a Tokio runtime with time enabled.
///
/// # Cancellation safety
///
/// Dropping the caller's future can interrupt cleanup. A write can also commit
/// after its request deadline, so verified absence describes the cleanup read.
pub async fn check_conditional_writes(
    first: &dyn ObjectStore,
    second: &dyn ObjectStore,
    cleanup: &dyn ObjectStore,
    prefix: &Path,
    rounds: NonZeroU32,
) -> Result<ConditionReport, ConditionError> {
    let mut probe = Probe::new(first, second, prefix);
    let result = timeout(CHECK_TIMEOUT, probe.check(cleanup, rounds))
        .await
        .unwrap_or_else(|_| {
            Err(ConditionError::Timeout {
                operation: "conditional-write checks",
                path: probe.prefix.clone(),
            })
        });
    let owner = format!("{}/", probe.run);
    let _ = timeout(
        CLEANUP_TIMEOUT,
        delete_objects(
            cleanup,
            probe.first,
            &probe.prefix,
            &mut probe.pending,
            Some(&owner),
        ),
    )
    .await;
    let result = if probe.pending.is_empty() {
        result
    } else {
        Err(ConditionError::Cleanup {
            check: result.err().map(Box::new),
            prefix: probe.prefix.clone(),
            remaining: probe.pending,
        })
    };
    match result {
        Ok((equal_bytes_keep_revision, overlapped_round_count)) => Ok(ConditionReport {
            equal_bytes_keep_revision,
            own_write_reported_taken_count: probe.own_write_reported_taken_count,
            overlapped_round_count,
            inconclusive_round_count: probe.inconclusive_round_count,
            scratch_prefix: probe.prefix,
            may_appear_later: probe.may_appear_later,
        }),
        Err(check) if probe.inconclusive_round_count != 0 || !probe.may_appear_later.is_empty() => {
            Err(ConditionError::Observations {
                check: Box::new(check),
                prefix: probe.prefix,
                inconclusive_round_count: probe.inconclusive_round_count,
                may_appear_later: probe.may_appear_later,
            })
        }
        Err(check) => Err(check),
    }
}

/// Deletes attempted scratch keys and removes only keys confirmed absent from `pending`.
///
/// Only strict descendants of a nonempty scratch prefix are eligible. Each
/// request has a deadline. After 32 consecutive unverified deletions, cleanup
/// stops. Ineligible, unattempted and unverified keys remain in `pending`.
/// Historical versions and delete markers are outside this check.
///
/// # Panics
///
/// Requires a Tokio runtime with time enabled.
///
/// # Cancellation safety
///
/// Dropping the future leaves all unverified keys in `pending`.
pub async fn delete_scratch_objects(
    store: &dyn ObjectStore,
    prefix: &Path,
    pending: &mut BTreeSet<Path>,
) {
    delete_objects(store, store, prefix, pending, None).await;
}

/// Deletes scratch keys with the limits of [`delete_scratch_objects`].
///
/// With `owner`, each object is read first, and only a body that starts with it
/// permits the DELETE. The DELETE itself has no condition, so an object that
/// another writer puts there after the read is lost. A key leaves `pending`
/// without a DELETE if the body is another one or over the cap, or if there is
/// no object. If the read fails in another way, the key stays.
async fn delete_objects(
    writer: &dyn ObjectStore,
    reader: &dyn ObjectStore,
    prefix: &Path,
    pending: &mut BTreeSet<Path>,
    owner: Option<&str>,
) {
    if prefix.is_root() {
        return;
    }
    let keys: Vec<_> = pending
        .iter()
        .filter(|path| *path != prefix && path.prefix_matches(prefix))
        .cloned()
        .collect();
    let mut keys = keys.iter();
    let mut requests = Vec::with_capacity(CLEANUP_WIDTH);
    let mut failures = 0;
    while failures < CLEANUP_WIDTH {
        // Let the cleanup timer run even when the store answers immediately.
        tokio::task::consume_budget().await;
        requests.extend(
            (&mut keys)
                .take(CLEANUP_WIDTH - requests.len())
                .map(|path| Box::pin(delete_owned(writer, reader, path, owner))),
        );
        if requests.is_empty() {
            break;
        }
        let (index, path, result) = poll_fn(|cx| {
            for (index, request) in requests.iter_mut().enumerate() {
                if let Poll::Ready((path, result)) = request.as_mut().poll(cx) {
                    return Poll::Ready((index, path, result));
                }
            }
            Poll::Pending
        })
        .await;
        drop(requests.remove(index));
        if result.is_ok() {
            pending.remove(path);
            failures = 0;
        } else {
            failures += 1;
        }
    }
}

/// Deletes one object by the rule for `owner` in [`delete_objects`].
async fn delete_owned<'a>(
    writer: &dyn ObjectStore,
    reader: &dyn ObjectStore,
    path: &'a Path,
    owner: Option<&str>,
) -> (&'a Path, Result<(), ConditionError>) {
    if let Some(owner) = owner {
        match read(reader, path).await {
            Ok(Some((bytes, _))) if bytes.starts_with(owner.as_bytes()) => {}
            // Every body of the probe fits the cap.
            Ok(_)
            | Err(ConditionError::Read {
                source:
                    RootStoreError::RefusedResponse {
                        kind: RefusalKind::OverCap,
                        ..
                    },
                ..
            }) => return (path, Ok(())),
            Err(error) => return (path, Err(error)),
        }
    }
    delete(writer, reader, path, DeletePurpose::Cleanup).await
}

/// Determines whether a DELETE error is final or the read-back can still prove absence.
enum DeletePurpose {
    Cleanup,
    Recreation,
}

/// Checks for absence after DELETE and requires a settled answer before recreation.
async fn delete<'a>(
    writer: &dyn ObjectStore,
    reader: &dyn ObjectStore,
    path: &'a Path,
    purpose: DeletePurpose,
) -> (&'a Path, Result<(), ConditionError>) {
    let deletion = match request("delete", path, writer.delete(path)).await {
        Ok(Err(source))
            if matches!(purpose, DeletePurpose::Recreation)
                && !matches!(source, StoreError::NotFound { .. }) =>
        {
            return (path, Err(store_error("delete", path, source)));
        }
        Ok(result) => result.map_err(|source| store_error("delete", path, source)),
        Err(error) => return (path, Err(error)),
    };
    let result = match request("read after delete", path, reader.get(path)).await {
        Ok(Err(StoreError::NotFound { .. })) => Ok(()),
        Ok(Ok(_)) => deletion.and_then(|()| Err(failed("deleted name remains visible", path))),
        Ok(Err(source)) => Err(store_error("read after delete", path, source)),
        Err(error) => Err(error),
    };
    (path, result)
}

/// Polls two caller futures together and records whether their intervals overlap.
async fn poll_pair<A, B>(first: A, second: B) -> (A::Output, B::Output, bool)
where
    A: Future,
    B: Future,
{
    let (mut first, mut second) = (pin!(first), pin!(second));
    let (mut left, mut right) = (None, None);
    let mut overlapped = false;
    poll_fn(|cx| {
        if left.is_none()
            && let Poll::Ready(result) = first.as_mut().poll(cx)
        {
            left = Some(result);
        }
        if right.is_none() {
            overlapped |= left.is_none();
            if let Poll::Ready(result) = second.as_mut().poll(cx) {
                right = Some(result);
            }
        }
        if left.is_some()
            && right.is_some()
            && let (Some(left), Some(right)) = (left.take(), right.take())
        {
            return Poll::Ready((left, right, overlapped));
        }
        Poll::Pending
    })
    .await
}

/// Builds a safe diagnostic for an observed condition failure.
fn failed(condition: &'static str, path: &Path) -> ConditionError {
    ConditionError::Failed {
        condition,
        path: path.clone(),
    }
}

/// Bounds a request and attaches its scratch key to timeout errors.
async fn request<T>(
    operation: &'static str,
    path: &Path,
    future: impl Future<Output = T>,
) -> Result<T, ConditionError> {
    timeout(REQUEST_TIMEOUT, future)
        .await
        .map_err(|_| ConditionError::Timeout {
            operation,
            path: path.clone(),
        })
}

/// Attaches the operation and scratch key without exposing the store diagnostic in Display.
fn store_error(operation: &'static str, path: &Path, source: StoreError) -> ConditionError {
    ConditionError::Store {
        operation,
        path: path.clone(),
        source,
    }
}

/// The response to a conditional put before attribution by read-back.
enum Write {
    Acknowledged(UpdateVersion),
    Refused,
}

type ReadBack = Option<(Vec<u8>, UpdateVersion)>;

/// Recognizes the HTTP 409 that the S3 adapter maps to `AlreadyExists`.
fn is_s3_conflict(source: &StoreError) -> bool {
    // object_store's RetryError and HTTP status are private. A normal S3
    // create refusal wraps a typed Precondition or NotModified instead.
    matches!(source, StoreError::AlreadyExists { source, .. }
        if source.source().is_some_and(|cause|
            cause.to_string().starts_with("Server returned non-2xx status code: 409 ")))
}

/// Checks whether a PUT outcome can leave the server's write unsettled.
fn write_answer_unknown(result: &Result<Write, ConditionError>) -> bool {
    matches!(
        result,
        Err(ConditionError::Timeout { .. }
            | ConditionError::Store {
                source: StoreError::Generic { .. },
                ..
            })
    )
}

/// Calls the store once for a conditional PUT and recognizes its specified refusal.
async fn put(
    store: &dyn ObjectStore,
    path: &Path,
    body: &str,
    mode: PutMode,
) -> Result<Write, ConditionError> {
    let operation = match mode {
        PutMode::Create => "create",
        _ => "replace",
    };
    match request(
        operation,
        path,
        store.put_opts(path, body.as_bytes().to_vec().into(), mode.clone().into()),
    )
    .await?
    {
        Ok(result) => Ok(Write::Acknowledged(UpdateVersion {
            e_tag: result.e_tag.filter(|tag| !tag.is_empty()),
            version: result.version,
        })),
        Err(source @ StoreError::AlreadyExists { .. })
            if mode == PutMode::Create && !is_s3_conflict(&source) =>
        {
            Ok(Write::Refused)
        }
        Err(StoreError::Precondition { .. }) if matches!(mode, PutMode::Update(_)) => {
            Ok(Write::Refused)
        }
        Err(source) => Err(store_error(operation, path, source)),
    }
}

/// Reads the current bytes and revision together, with a bound on the body.
async fn read(store: &dyn ObjectStore, path: &Path) -> Result<ReadBack, ConditionError> {
    request("read", path, async {
        let response = match store.get(path).await {
            Ok(response) => response,
            Err(StoreError::NotFound { .. }) => return Ok(None),
            Err(source) => return Err(store_error("read", path, source)),
        };
        let revision = UpdateVersion {
            e_tag: response.meta.e_tag.clone().filter(|tag| !tag.is_empty()),
            version: response.meta.version.clone(),
        };
        let bytes = collect_bounded(
            response,
            READ_CAP,
            READ_CAP,
            "conditional probe",
            path,
            RefusalKind::OverCap,
        )
        .await
        .map_err(|source| ConditionError::Read {
            path: path.clone(),
            source,
        })?;
        Ok(Some((bytes, revision)))
    })
    .await?
}

/// Requires at least one shared revision field and agreement on every shared field.
fn revision_matches(written: &UpdateVersion, observed: &UpdateVersion) -> bool {
    let tag = written.e_tag.as_ref().zip(observed.e_tag.as_ref());
    let version = written.version.as_ref().zip(observed.version.as_ref());
    (tag.is_some() || version.is_some())
        && tag.is_none_or(|(written, observed)| written == observed)
        && version.is_none_or(|(written, observed)| written == observed)
}

/// Detects a changed revision after an unacknowledged equal-body write.
fn revision_changed(before: &UpdateVersion, after: &UpdateVersion) -> bool {
    match (&before.version, &after.version) {
        (Some(before), Some(after)) => before != after,
        _ => {
            matches!((&before.e_tag, &after.e_tag), (Some(before), Some(after)) if before != after)
        }
    }
}

struct Probe<'a> {
    first: &'a dyn ObjectStore,
    second: &'a dyn ObjectStore,
    prefix: Path,
    run: String,
    pending: BTreeSet<Path>,
    may_appear_later: BTreeSet<Path>,
    own_write_reported_taken_count: u32,
    inconclusive_round_count: u64,
}

impl<'a> Probe<'a> {
    /// Allocates a scratch namespace and the nonce embedded in each payload.
    fn new(first: &'a dyn ObjectStore, second: &'a dyn ObjectStore, prefix: &Path) -> Self {
        let run = format!("conditions-{:016x}", ProcessRng::new().next_u64());
        Self {
            first,
            second,
            prefix: prefix.clone().join(run.as_str()),
            run,
            pending: BTreeSet::new(),
            may_appear_later: BTreeSet::new(),
            own_write_reported_taken_count: 0,
            inconclusive_round_count: 0,
        }
    }

    /// Tracks a PUT through a request or check deadline.
    async fn put(
        &mut self,
        path: &Path,
        body: &str,
        mode: PutMode,
    ) -> Result<Write, ConditionError> {
        self.pending.insert(path.clone());
        let newly_unsettled = self.may_appear_later.insert(path.clone());
        let result = put(self.first, path, body, mode).await;
        if newly_unsettled && !write_answer_unknown(&result) {
            self.may_appear_later.remove(path);
        }
        result
    }

    /// Establishes the first revision from a create acknowledgement, using a
    /// second name after a confirmed collision or an own write without an acknowledged revision.
    async fn check_first_create(
        &mut self,
        body: &str,
    ) -> Result<(Path, UpdateVersion), ConditionError> {
        let mut retry = false;
        loop {
            let name = if retry { "create-retry" } else { "create" };
            let path = self.prefix.clone().join(name);
            let outcome = self.put(&path, body, PutMode::Create).await;
            let observed = read(self.second, &path).await;
            if let Err(error @ ConditionError::Timeout { .. }) = outcome {
                return Err(error);
            }
            let (observed, over_cap) = match observed {
                // Every probe body fits the cap, so this object is foreign.
                Err(ConditionError::Read {
                    source:
                        RootStoreError::RefusedResponse {
                            kind: RefusalKind::OverCap,
                            ..
                        },
                    ..
                }) if !matches!(outcome, Ok(Write::Acknowledged(_))) => (None, true),
                result => (result?, false),
            };
            let own_body = observed
                .as_ref()
                .is_some_and(|(bytes, _)| bytes == body.as_bytes());
            let collision = !own_body
                && (observed.is_some() || over_cap)
                && (matches!(outcome, Ok(Write::Refused))
                    || matches!(&outcome, Err(ConditionError::Store { source, .. }) if is_s3_conflict(source)));
            let acknowledged = matches!(&outcome, Ok(Write::Acknowledged(ack))
                if ack.e_tag.is_some() || ack.version.is_some());
            if !collision && (!own_body || acknowledged) {
                let revision = self.verify_write(
                    &path,
                    body,
                    outcome,
                    observed,
                    "fresh create was refused",
                    "create read-back differs",
                )?;
                return Ok((path, revision));
            }
            if matches!(outcome, Ok(Write::Refused)) && own_body {
                self.own_write_reported_taken_count =
                    self.own_write_reported_taken_count.saturating_add(1);
            }
            if retry {
                return Err(failed("write returned no usable revision", &path));
            }
            retry = true;
        }
    }

    /// Attempts a conditional write and checks the distinct body through the other handle.
    async fn check_write(
        &mut self,
        path: &Path,
        body: &str,
        mode: PutMode,
        refused: &'static str,
        differs: &'static str,
    ) -> Result<UpdateVersion, ConditionError> {
        let outcome = self.put(path, body, mode).await;
        let observed = read(self.second, path).await?;
        self.verify_write(path, body, outcome, observed, refused, differs)
    }

    /// Checks read-back and preserves the PUT revision for chained writes.
    fn verify_write(
        &mut self,
        path: &Path,
        body: &str,
        outcome: Result<Write, ConditionError>,
        observed: ReadBack,
        refused: &'static str,
        differs: &'static str,
    ) -> Result<UpdateVersion, ConditionError> {
        let Some((_, revision)) = observed.filter(|(bytes, _)| bytes == body.as_bytes()) else {
            return Err(match outcome {
                Ok(Write::Refused) => failed(refused, path),
                Ok(Write::Acknowledged(_)) => failed(differs, path),
                Err(error) => error,
            });
        };
        let revision = match outcome {
            Ok(Write::Acknowledged(ack)) => {
                if ack.e_tag.is_none() && ack.version.is_none() {
                    return Err(failed("write returned no usable revision", path));
                }
                if !revision_matches(&ack, &revision) {
                    return Err(failed("write and read-back revisions differ", path));
                }
                ack
            }
            Ok(Write::Refused) => {
                self.own_write_reported_taken_count =
                    self.own_write_reported_taken_count.saturating_add(1);
                revision
            }
            Err(ConditionError::Store {
                source: StoreError::Generic { .. },
                ..
            }) => revision,
            Err(error) => return Err(error),
        };
        if revision.e_tag.is_none() && revision.version.is_none() {
            return Err(failed("write returned no usable revision", path));
        }
        Ok(revision)
    }

    /// Requires read-back evidence of one winner and a conditional refusal from its peer.
    async fn race(
        &mut self,
        path: &Path,
        mode: PutMode,
        round: u32,
    ) -> Result<u64, ConditionError> {
        // Check the cooperative budget before polling the two contenders.
        tokio::task::consume_budget().await;
        self.pending.insert(path.clone());
        let newly_unsettled = self.may_appear_later.insert(path.clone());
        let (kind, both, neither, differs, contradicts) = if mode == PutMode::Create {
            (
                "create",
                "both racing creates succeeded",
                "neither racing create won",
                "racing create read-back differs",
                "racing create read-back contradicts a refusal",
            )
        } else {
            (
                "replace",
                "both racing replaces succeeded",
                "neither racing replace won",
                "racing replace read-back differs",
                "racing replace read-back contradicts a refusal",
            )
        };
        let left = format!("{}/{kind}-{round:010}-a", self.run);
        let right = format!("{}/{kind}-{round:010}-b", self.run);
        let (mut first, mut second, overlapped) = poll_pair(
            put(self.first, path, &left, mode.clone()),
            put(self.second, path, &right, mode.clone()),
        )
        .await;
        // A 409 alone does not show that the losing request's condition was checked.
        let conflict = |result: &Result<Write, ConditionError>| matches!(result, Err(ConditionError::Store { source, .. }) if is_s3_conflict(source));
        if matches!(first, Ok(Write::Acknowledged(_))) && conflict(&second) {
            second = put(self.second, path, &right, mode.clone()).await;
        } else if matches!(second, Ok(Write::Acknowledged(_))) && conflict(&first) {
            first = put(self.first, path, &left, mode.clone()).await;
        }
        if newly_unsettled && !write_answer_unknown(&first) && !write_answer_unknown(&second) {
            self.may_appear_later.remove(path);
        }
        let unanswered = first.is_err() || second.is_err();
        let (left_read, right_read, _) =
            poll_pair(read(self.first, path), read(self.second, path)).await;
        let result = (|| {
            let observed = left_read?;
            if observed != right_read? {
                return Err(failed("race read-back differs between handles", path));
            }
            let shows = |body: &str| {
                observed
                    .as_ref()
                    .is_some_and(|(bytes, _)| bytes == body.as_bytes())
            };
            let (outcome, body) = match (first, second) {
                (Ok(Write::Acknowledged(_)), Ok(Write::Acknowledged(_))) => {
                    return Err(failed(both, path));
                }
                (Ok(Write::Refused), Ok(Write::Refused)) => {
                    let condition = if shows(&left) || shows(&right) {
                        contradicts
                    } else {
                        neither
                    };
                    return Err(failed(condition, path));
                }
                (Err(error @ ConditionError::Timeout { .. }), _)
                | (_, Err(error @ ConditionError::Timeout { .. })) => return Err(error),
                (_, Ok(Write::Refused)) if shows(&right) => {
                    return Err(failed(contradicts, path));
                }
                (Ok(Write::Refused), _) if shows(&left) => {
                    return Err(failed(contradicts, path));
                }
                (winner, Ok(Write::Refused)) => (winner, left),
                (Ok(Write::Refused), winner) => (winner, right),
                (Err(error), _) | (_, Err(error)) => return Err(error),
            };
            self.verify_write(path, &body, outcome, observed, neither, differs)?;
            Ok(u64::from(overlapped))
        })();
        if result.is_err() && unanswered {
            self.inconclusive_round_count += 1;
        }
        result
    }

    /// Runs the serial and racing checks before observing an equal-body replace.
    async fn check(
        &mut self,
        cleanup: &dyn ObjectStore,
        rounds: NonZeroU32,
    ) -> Result<(bool, u64), ConditionError> {
        let original = format!("{}/original", self.run);
        let replacement = format!("{}/replaced", self.run);
        let rejected = format!("{}/rejected", self.run);
        let (create, old) = self.check_first_create(&original).await?;
        let current = self
            .check_write(
                &create,
                &replacement,
                PutMode::Update(old.clone()),
                "replace on the current revision was refused",
                "replace read-back differs",
            )
            .await?;
        self.check_stale_replace(
            &create,
            &rejected,
            old,
            &replacement,
            &current,
            "replace accepted an old revision",
        )
        .await?;
        self.check_taken_create(&create, &replacement, &rejected, &current)
            .await?;
        self.check_missing_replace(&rejected, current).await?;

        let mut create_overlap = 0;
        for round in 0..rounds.get() {
            let path = self.prefix.clone().join(format!("create-race-{round}"));
            create_overlap += self.race(&path, PutMode::Create, round).await?;
        }
        let mut replace_overlap = 0;
        for round in 0..rounds.get() {
            let path = self.prefix.clone().join(format!("replace-race-{round}"));
            let setup = format!("{}/replace-{round:010}-0", self.run);
            let revision = self
                .check_write(
                    &path,
                    &setup,
                    PutMode::Create,
                    "replace race setup was refused",
                    "replace race setup read-back differs",
                )
                .await?;
            replace_overlap += self.race(&path, PutMode::Update(revision), round).await?;
        }

        let equal_bytes_keep_revision = self.check_equal_replace(&original, &replacement).await?;
        self.check_create_after_delete(cleanup, &original, &replacement, &rejected)
            .await?;
        if create_overlap == 0 {
            return Err(failed(
                "no racing creates overlapped with a confirmed refusal",
                &self.prefix,
            ));
        }
        if replace_overlap == 0 {
            return Err(failed(
                "no racing replaces overlapped with a confirmed refusal",
                &self.prefix,
            ));
        }
        Ok((equal_bytes_keep_revision, create_overlap + replace_overlap))
    }

    /// Checks an equal-body update and tests whether its old revision still works.
    async fn check_equal_replace(
        &mut self,
        original: &str,
        replacement: &str,
    ) -> Result<bool, ConditionError> {
        let path = self.prefix.clone().join("equal");
        let before = self
            .check_write(
                &path,
                original,
                PutMode::Create,
                "equal-byte setup was refused",
                "equal-byte setup read-back differs",
            )
            .await?;
        let outcome = self
            .put(&path, original, PutMode::Update(before.clone()))
            .await;
        let observed = read(self.second, &path).await?;
        if let Err(error @ ConditionError::Timeout { .. }) = outcome {
            return Err(error);
        }
        if !matches!(outcome, Ok(Write::Acknowledged(_)))
            && !observed.as_ref().is_some_and(|(bytes, after)| {
                bytes == original.as_bytes() && revision_changed(&before, after)
            })
        {
            return Err(failed("equal-byte replace outcome is not known", &path));
        }
        let after = self.verify_write(
            &path,
            original,
            outcome,
            observed,
            "equal-byte replace was refused",
            "equal-byte replace read-back differs",
        )?;

        let outcome = self.put(&path, replacement, PutMode::Update(before)).await;
        let observed = read(self.second, &path).await?;
        if matches!(outcome, Ok(Write::Refused))
            && observed.as_ref().is_some_and(|(bytes, revision)| {
                bytes == original.as_bytes() && revision_matches(&after, revision)
            })
        {
            return Ok(false);
        }
        self.verify_write(
            &path,
            replacement,
            outcome,
            observed,
            "old revision was refused with unexpected read-back",
            "old revision replace read-back differs",
        )?;
        Ok(true)
    }

    /// Requires a stale revision to be refused and the current object to stand.
    async fn check_stale_replace(
        &mut self,
        path: &Path,
        rejected: &str,
        revision: UpdateVersion,
        current: &str,
        current_revision: &UpdateVersion,
        failure: &'static str,
    ) -> Result<(), ConditionError> {
        let outcome = self.put(path, rejected, PutMode::Update(revision)).await;
        let observed = read(self.second, path).await?;
        if !observed.as_ref().is_some_and(|(bytes, revision)| {
            bytes == current.as_bytes() && revision_matches(current_revision, revision)
        }) {
            return Err(failed(failure, path));
        }
        match outcome {
            Ok(Write::Refused) => Ok(()),
            Ok(Write::Acknowledged(_)) => Err(failed(failure, path)),
            Err(error) => Err(error),
        }
    }

    /// Requires an occupied name to refuse create and retain its bytes and revision.
    async fn check_taken_create(
        &mut self,
        path: &Path,
        original: &str,
        rejected: &str,
        revision: &UpdateVersion,
    ) -> Result<(), ConditionError> {
        let outcome = self.put(path, rejected, PutMode::Create).await;
        let unchanged = read(self.second, path)
            .await?
            .as_ref()
            .is_some_and(|(bytes, observed)| {
                bytes == original.as_bytes() && revision_matches(revision, observed)
            });
        match (outcome, unchanged) {
            (Ok(Write::Acknowledged(_)), true) => {
                Err(failed("create accepted a taken name without writing", path))
            }
            (_, false) => Err(failed("create overwrote a taken name", path)),
            (Ok(Write::Refused), true) => Ok(()),
            (Err(error), true) => Err(error),
        }
    }

    /// Requires a missing name to refuse replacement and remain missing.
    async fn check_missing_replace(
        &mut self,
        rejected: &str,
        revision: UpdateVersion,
    ) -> Result<(), ConditionError> {
        let path = self.prefix.clone().join("missing");
        let outcome = self.put(&path, rejected, PutMode::Update(revision)).await;
        if read(self.second, &path).await?.is_some() {
            return Err(failed("replace accepted a missing name", &path));
        }
        match outcome {
            Ok(Write::Acknowledged(_)) => Err(failed("replace accepted a missing name", &path)),
            Ok(Write::Refused)
            | Err(ConditionError::Store {
                source: StoreError::NotFound { .. },
                ..
            }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Checks recreation after deletion and refusal of the pre-delete revision.
    async fn check_create_after_delete(
        &mut self,
        cleanup: &dyn ObjectStore,
        original: &str,
        replacement: &str,
        rejected: &str,
    ) -> Result<(), ConditionError> {
        let path = self.prefix.clone().join("deleted");
        let before = self
            .check_write(
                &path,
                original,
                PutMode::Create,
                "delete setup was refused",
                "delete setup read-back differs",
            )
            .await?;
        delete(cleanup, self.second, &path, DeletePurpose::Recreation)
            .await
            .1?;
        self.pending.remove(&path);
        let current = self
            .check_write(
                &path,
                replacement,
                PutMode::Create,
                "create after delete was refused",
                "create after delete read-back differs",
            )
            .await?;
        self.check_stale_replace(
            &path,
            rejected,
            before,
            replacement,
            &current,
            "replace accepted a pre-delete revision",
        )
        .await
    }
}

#[cfg(test)]
mod tests;
