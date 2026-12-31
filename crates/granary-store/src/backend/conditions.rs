// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Conditional-write checks on disposable data and instance-control scratch keys.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::{Future, poll_fn};
use std::num::NonZeroU32;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use granary_core::rng::{ProcessRng, Rng};
use granary_core::rootstore::{RefusalKind, RootStoreError};
use object_store::client::HttpErrorKind;
use object_store::path::Path;
use object_store::{
    Error as StoreError, ObjectStore, ObjectStoreExt, PutMode, PutPayload, UpdateVersion,
};
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::{
    CreateClient, CreateOutcome, LIST_PAGE_MAX_KEYS, ListCursor, ListPage, ListPageError,
    MAX_S3_KEY_BYTES, PaginatedListStore, collect_bounded, connection_unopened, create_once,
    has_empty_path_segment, http_error, list_prefix_page, put_revision,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_ATTEMPTS: u32 = 3;
const CHECK_TIMEOUT: Duration = Duration::from_mins(2);
const MAX_NUMBERED_CHECK_TIMEOUT: Duration = Duration::from_hours(24);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);
const CLEANUP_WIDTH: usize = 32;
const READ_CAP: u64 = 128;
const CONFIRM_CREATE: &str = "confirm create outcome";

// Share the check deadline with requests only while polling the check.
tokio::task_local! {
    static CHECK_DEADLINE: Instant;
    static NUMBERED_REQUEST_TIMEOUT: Duration;
}

/// Reads the pausable clock shared by the probe's timers and send guards.
#[expect(clippy::disallowed_methods, reason = "uses the caller's Tokio clock")]
fn now() -> Instant {
    #[cfg(test)]
    if let Some(deadline) = tests::expired_conflict_replay_deadline() {
        return deadline;
    }
    Instant::now()
}

/// Two contenders and the cleanup route for one disposable scratch destination.
#[derive(Debug)]
pub struct ProbeTarget<'a> {
    /// Writes serial requests and acts as the first race contender.
    pub first: &'a dyn ObjectStore,
    /// Reads back serial writes and acts as the second race contender.
    pub second: &'a dyn ObjectStore,
    /// Deletes only scratch objects on this destination.
    pub cleanup: &'a dyn ObjectStore,
    /// Reserved parent of the per-run scratch namespace.
    pub prefix: &'a Path,
}

/// Scratch destinations for the data create and instance-control replace checks.
#[derive(Debug)]
pub struct ProbeTargets<'a> {
    /// Destination for fresh creates, taken-name refusal and create races.
    pub data: ProbeTarget<'a>,
    /// Destination for serial and racing replacement checks and recreation.
    pub control: ProbeTarget<'a>,
}

/// Observations from both completed scratch checks.
#[derive(Debug)]
pub struct ConditionReports {
    /// Data create and cleanup observations.
    pub data: DataConditionReport,
    /// Instance-control replace and cleanup observations.
    pub control: ConditionReport,
}

/// Observations from the data scratch check.
///
/// The probe also uses these fields to build control and single-scope reports.
#[derive(Debug)]
pub struct DataConditionReport {
    /// Writes confirmed by read-back after a conflict.
    pub own_write_reported_taken_count: u32,
    /// Decisive race rounds with overlapping caller intervals.
    pub overlapped_round_count: u64,
    /// Race rounds left unproved after a write request returned an error.
    pub inconclusive_round_count: u64,
    /// Scratch namespace for this check.
    pub scratch_prefix: Path,
    /// Keys with a write that may still commit after cleanup.
    pub may_appear_later: BTreeSet<Path>,
}

/// Observations from a completed conditional-write probe.
#[derive(Debug)]
pub struct ConditionReport {
    /// The store accepted the pre-write revision after an equal-body replacement.
    pub equal_bytes_keep_revision: bool,
    /// Creates and replacements confirmed by read-back after a conflict.
    pub own_write_reported_taken_count: u32,
    /// Decisive race rounds with overlapping caller intervals.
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
    /// The data and instance-control scratch prefixes are equal or nested.
    ScratchPrefixesOverlap,
    /// The data check failed and the instance-control check completed.
    DataCheck {
        /// Data check or cleanup failure.
        check: Box<ConditionError>,
        /// Observations from the instance-control check.
        control: Box<ConditionReport>,
    },
    /// The instance-control check failed and the data check completed.
    ControlCheck {
        /// Instance-control check or cleanup failure.
        check: Box<ConditionError>,
        /// Observations from the data check.
        data: Box<DataConditionReport>,
    },
    /// Both destinations had check or cleanup failures.
    BothChecks {
        /// Data check or cleanup failure.
        data: Box<ConditionError>,
        /// Instance-control check or cleanup failure.
        control: Box<ConditionError>,
    },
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
        /// Exhausted connection attempts by scratch key.
        connection: BTreeMap<Path, ConditionError>,
        /// Scratch namespace.
        prefix: Path,
        /// Keys whose absence could not be confirmed.
        remaining: BTreeSet<Path>,
    },
    /// The supplied numbered scratch prefix or limits are invalid.
    InvalidScratch {
        /// The invalid configuration.
        reason: &'static str,
        /// Scratch prefix involved in the failure.
        path: Path,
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
    /// The store's connection could not be opened.
    Connect {
        /// The request being made.
        operation: &'static str,
        /// Scratch object the request addressed.
        path: Path,
        /// Number of attempts, including the first one.
        attempt_count: u32,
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
            Self::ScratchPrefixesOverlap => {
                f.write_str("data and instance-control scratch prefixes must be disjoint")
            }
            Self::DataCheck { check, control } => fmt_check_observations(
                f,
                check,
                &control.scratch_prefix,
                control.inconclusive_round_count,
                &control.may_appear_later,
            ),
            Self::ControlCheck { check, data } => fmt_check_observations(
                f,
                check,
                &data.scratch_prefix,
                data.inconclusive_round_count,
                &data.may_appear_later,
            ),
            Self::BothChecks { data, control } => write!(f, "{data}\n{control}"),
            Self::Observations {
                check,
                prefix,
                inconclusive_round_count,
                may_appear_later,
            } => fmt_check_observations(
                f,
                check,
                prefix,
                *inconclusive_round_count,
                may_appear_later,
            ),
            Self::Cleanup {
                check,
                connection,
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
                for error in connection.values() {
                    write!(f, "\n{error}")?;
                }
                Ok(())
            }
            Self::InvalidScratch { reason, path } if path.is_root() => f.write_str(reason),
            Self::InvalidScratch { reason, path } => write!(f, "{reason} at {path}"),
            Self::Failed { condition, path } => write!(
                f,
                "{condition} at {path}, so check that the store enforces conditional writes and provides consistent reads"
            ),
            Self::Store {
                operation: CONFIRM_CREATE,
                path,
                ..
            } => write!(
                f,
                "create outcome could not be confirmed at {path}, so check scratch permissions and store availability"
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
            Self::Connect {
                operation,
                path,
                attempt_count,
                ..
            } => write!(
                f,
                "{operation} at {path} could not open a connection to the store after {attempt_count} attempts, so check the network and store address"
            ),
            Self::Timeout { operation, path } => write!(
                f,
                "{operation} timed out at {path}, so check store availability and latency"
            ),
        }
    }
}

/// Prints a failure and appends observations from the given scratch namespace.
fn fmt_check_observations(
    f: &mut fmt::Formatter<'_>,
    check: &ConditionError,
    prefix: &Path,
    round_count: u64,
    may_appear_later: &BTreeSet<Path>,
) -> fmt::Result {
    write!(f, "{check}")?;
    if round_count != 0 {
        write!(f, "\nInconclusive rounds under {prefix}: {round_count}")?;
    }
    if !may_appear_later.is_empty() {
        let count = may_appear_later.len();
        write!(f, "\n{count} keys under {prefix} may appear later")?;
        for path in may_appear_later {
            write!(f, "\n{path}")?;
        }
    }
    Ok(())
}

impl std::error::Error for ConditionError {
    /// Returns the first check or store error in data-first order.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store { source, .. } | Self::Connect { source, .. } => Some(source),
            Self::Read { source, .. } => Some(source),
            Self::BothChecks { data: check, .. }
            | Self::DataCheck { check, .. }
            | Self::ControlCheck { check, .. }
            | Self::Observations { check, .. }
            | Self::Cleanup {
                check: Some(check), ..
            } => Some(check.as_ref()),
            Self::Cleanup { connection, .. } => connection
                .values()
                .next()
                .map(|error| error as &(dyn std::error::Error + 'static)),
            _ => None,
        }
    }
}

impl ProbeTargets<'_> {
    /// Runs each conditional-write check and settles each destination's cleanup.
    ///
    /// The caller supplies the scratch routes and rights and configures each handle
    /// as described in [`check_conditional_writes`]. Every route must address its
    /// stated destination. Disjoint path prefixes alone do not establish store
    /// identity or permissions.
    ///
    /// # Errors
    ///
    /// Refuses equal or nested prefixes before I/O. A failure on either
    /// destination returns an error with both outcomes after cleanup.
    ///
    /// # Panics
    ///
    /// Requires a Tokio runtime with time enabled.
    ///
    /// # Cancellation safety
    ///
    /// Await the future to receive both outcomes. The checks and cleanup have
    /// their own deadlines. Dropping the future discards both reports, and
    /// objects can still appear under either prefix.
    pub async fn check_conditional_writes(
        self,
        rounds: NonZeroU32,
    ) -> Result<ConditionReports, ConditionError> {
        let Self { data, control } = self;
        if scratch_prefixes_overlap(data.prefix, control.prefix) {
            return Err(ConditionError::ScratchPrefixesOverlap);
        }
        let (data, control, _) = Box::pin(poll_pair(
            Probe::new(data.first, data.second, data.prefix).run(
                data.cleanup,
                rounds,
                ProbeScope::Data,
            ),
            Probe::new(control.first, control.second, control.prefix).run(
                control.cleanup,
                rounds,
                ProbeScope::Control,
            ),
        ))
        .await;
        let data = data.map(|(_, scratch)| scratch);
        let control = control.map(|(equal, scratch)| ConditionReport::new(equal, scratch));
        match (data, control) {
            (Ok(data), Ok(control)) => Ok(ConditionReports { data, control }),
            (Err(check), Ok(control)) => Err(ConditionError::DataCheck {
                check: Box::new(check),
                control: Box::new(control),
            }),
            (Ok(data), Err(check)) => Err(ConditionError::ControlCheck {
                check: Box::new(check),
                data: Box::new(data),
            }),
            (Err(data), Err(control)) => Err(ConditionError::BothChecks {
                data: Box::new(data),
                control: Box::new(control),
            }),
        }
    }
}

/// Bounds for the numbered scratch observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeLimits {
    /// Racing create rounds per destination, in addition to the seed.
    pub rounds: u32,
    /// Successful read body cap from 46 to 128 bytes. The S3 transport keeps at most 64 KiB of an error body.
    pub max_read_bytes: u64,
    /// Maximum scratch keys per page.
    pub page_size: usize,
    /// Maximum pages in each destination's scan. The two newest-key lookups are additional.
    pub max_pages: usize,
    /// Positive time budget for each request, at most `check_timeout`.
    pub request_timeout: Duration,
    /// Positive total time budget, at most 24 hours, shared by the scratch destinations.
    pub check_timeout: Duration,
}

/// The two handles and scratch prefix for one destination.
#[derive(Debug)]
pub struct NumberedProbeTarget<'a> {
    /// Creates the seed, enters each race and reads back each key.
    pub first: &'a CreateClient,
    /// Enters each race and reads back each key.
    pub second: &'a CreateClient,
    /// Parent of the per-run scratch prefix.
    pub prefix: &'a Path,
}

/// Observations made through the supplied scratch handles within the given limits.
///
/// Each destination acknowledged a seed and, in each round, one contender
/// acknowledged the create and the other reported occupancy during an
/// overlapping caller interval.
/// Both handles returned the winning bytes and the same revision for each key.
/// The create and read revisions agree on the fields both answers carry,
/// with at least one field in common.
///
/// With [`check_numbered_listing`], each destination also returned the expected
/// newest full path twice, the exact newest and predecessor bodies with a
/// matching link, and the ordered list of retained keys within the page budget.
#[derive(Debug)]
pub struct NumberedProbeReport {
    scratch_prefixes: Vec<Path>,
    retained: BTreeSet<Path>,
    limits: ProbeLimits,
    listed: bool,
}

impl NumberedProbeReport {
    /// Run prefixes in target order.
    #[must_use]
    pub fn scratch_prefixes(&self) -> &[Path] {
        &self.scratch_prefixes
    }

    /// Exact keys retained for isolated cleanup.
    #[must_use]
    pub fn retained(&self) -> &BTreeSet<Path> {
        &self.retained
    }

    /// Retained keys observed in order within each destination's page budget.
    /// Returns `None` when listing was skipped.
    #[must_use]
    pub fn listed_keys(&self) -> Option<&BTreeSet<Path>> {
        self.listed.then_some(&self.retained)
    }

    /// Limits used for these observations.
    #[must_use]
    pub fn limits(&self) -> &ProbeLimits {
        &self.limits
    }
}

/// Checks conditional creates and compares returned bytes, declared sizes and revisions.
///
/// The caller must supply handles that address the stated scratch destination,
/// and the report does not prove that they do. Every attempted key that may
/// exist is retained for isolated cleanup, including after a failed check.
/// For a full GET, the S3 transport refuses any success other than HTTP 200 and any HTTP 200 with `Content-Range`.
///
/// # Errors
///
/// Refuses invalid bounds, empty prefix segments, equal or nested prefixes, overlong keys,
/// and failed or inconclusive observations.
///
/// # Panics
///
/// Requires a Tokio runtime with time enabled.
///
/// # Cancellation safety
///
/// Each possible effect is added to `pending` before a create can be sent.
/// Keep that set after dropping the future because a create can arrive later.
pub async fn check_numbered_storage(
    first: NumberedProbeTarget<'_>,
    second: Option<NumberedProbeTarget<'_>>,
    limits: ProbeLimits,
    pending: &mut BTreeSet<Path>,
) -> Result<NumberedProbeReport, ConditionError> {
    let run = scratch_run_name();
    check_numbered_targets(
        (first.first, first.second, first.prefix),
        second.map(|target| (target.first, target.second, target.prefix)),
        limits,
        pending,
        &run,
    )
    .await
}

/// Checks numbered creates, newest-record reads and ordered listings of retained scratch keys.
///
/// The second handle on each destination supplies the listings and exact reads.
/// The caller must supply handles that address the stated scratch destination.
/// Each destination's scan has its own `max_pages` budget and two separate newest-key lookups.
/// A page without a continuation token can be cut off. An incomplete scan
/// establishes no absence, and a normalized key cannot prove its raw spelling.
/// This check compares the adapter's responses with the keys created in this run.
/// For a full GET, the S3 transport refuses any success other than HTTP 200 and any HTTP 200 with `Content-Range`.
///
/// # Errors
///
/// Returns the same failures as [`check_numbered_storage`] and refuses listing
/// or exact-read observations that disagree with the retained scratch records.
///
/// # Panics
///
/// Requires a Tokio runtime with time enabled.
///
/// # Cancellation safety
///
/// Keep `pending` after dropping the future because a create can arrive later.
/// Each possible effect is added before its create can be sent.
pub async fn check_numbered_listing(
    first: NumberedProbeTarget<'_>,
    second: Option<NumberedProbeTarget<'_>>,
    limits: ProbeLimits,
    pending: &mut BTreeSet<Path>,
) -> Result<NumberedProbeReport, ConditionError> {
    let listings: [Option<&dyn PaginatedListStore>; 2] = [
        Some(&first.second.0),
        second
            .as_ref()
            .map(|target| &target.second.0 as &dyn PaginatedListStore),
    ];
    check_numbered_targets_with_listing(
        (first.first, first.second, first.prefix),
        second.map(|target| (target.first, target.second, target.prefix)),
        limits,
        pending,
        &scratch_run_name(),
        listings,
    )
    .await
}

type NumberedTarget<'a, C> = (&'a C, &'a C, &'a Path);

use numbered_client::NumberedClient;

#[cfg(feature = "test-numbered-checks")]
pub(crate) mod testkit;

mod numbered_client {
    use super::{CreateOutcome, Future, ObjectStore, Path, PutPayload};

    /// Dispatches checked creates and supplies the reader on the same handle.
    #[cfg_attr(
        not(feature = "test-numbered-checks"),
        expect(unreachable_pub, reason = "exported only through the opt-in testkit")
    )]
    pub trait NumberedClient: Sync {
        /// Returns the reader that observes this handle's store.
        fn reader(&self) -> &dyn ObjectStore;

        /// Attempts one create and returns the observed outcome.
        fn create(
            &self,
            path: &Path,
            payload: PutPayload,
        ) -> impl Future<Output = CreateOutcome> + Send;
    }
}

impl NumberedClient for CreateClient {
    fn reader(&self) -> &dyn ObjectStore {
        &self.0
    }

    async fn create(&self, path: &Path, payload: PutPayload) -> CreateOutcome {
        create_once(self, path, payload).await
    }
}

/// Creates the fresh run name used in scratch paths and payloads.
fn scratch_run_name() -> String {
    format!("conditions-{:016x}", ProcessRng::new().next_u64())
}

/// Checks prefix overlap in either direction and only at component boundaries.
fn scratch_prefixes_overlap(first: &Path, second: &Path) -> bool {
    first.prefix_matches(second) || second.prefix_matches(first)
}

/// Runs the create-only observations without a listing handle.
async fn check_numbered_targets<C: NumberedClient>(
    first: NumberedTarget<'_, C>,
    second: Option<NumberedTarget<'_, C>>,
    limits: ProbeLimits,
    pending: &mut BTreeSet<Path>,
    run: &str,
) -> Result<NumberedProbeReport, ConditionError> {
    check_numbered_targets_with_listing(first, second, limits, pending, run, [None; 2]).await
}

/// Validates all targets and budgets before observing either destination.
#[expect(
    clippy::too_many_lines,
    reason = "keeps preflight before the shared deadline scope"
)]
async fn check_numbered_targets_with_listing<C: NumberedClient>(
    first: NumberedTarget<'_, C>,
    second: Option<NumberedTarget<'_, C>>,
    limits: ProbeLimits,
    pending: &mut BTreeSet<Path>,
    run: &str,
    listings: [Option<&dyn PaginatedListStore>; 2],
) -> Result<NumberedProbeReport, ConditionError> {
    let key_count = u64::from(limits.rounds) + 1;
    // Both scratch body formats add nineteen bytes to the run nonce.
    let body_len = run.len().saturating_add("/0000000000000000-a".len());
    let invalid = if limits.rounds == 0 {
        Some("rounds must be at least 1")
    } else if !(body_len as u64..=READ_CAP).contains(&limits.max_read_bytes) {
        Some("max_read_bytes must be between 46 and 128 bytes inclusive")
    } else if !(1..=LIST_PAGE_MAX_KEYS).contains(&limits.page_size) {
        Some("page_size must be between 1 and 1000 inclusive")
    } else if key_count.div_ceil(limits.page_size as u64) > limits.max_pages as u64 {
        Some("max_pages must cover the seed and all rounds at the given page_size")
    } else if limits.check_timeout.is_zero() || limits.check_timeout > MAX_NUMBERED_CHECK_TIMEOUT {
        Some("check_timeout must be positive and at most 24 hours")
    } else if limits.request_timeout.is_zero() || limits.request_timeout > limits.check_timeout {
        Some("request_timeout must be positive and at most check_timeout")
    } else {
        None
    };
    if let Some(reason) = invalid {
        return Err(ConditionError::InvalidScratch {
            reason,
            path: first.2.clone(),
        });
    }
    let deadline = now()
        .checked_add(limits.check_timeout)
        // Tokio rounds deadlines up to milliseconds when it registers a timer.
        .filter(|deadline| deadline.checked_add(Duration::from_millis(1)).is_some())
        .ok_or_else(|| ConditionError::InvalidScratch {
            reason: "check_timeout is too long for the clock, use a shorter duration",
            path: first.2.clone(),
        })?;
    let targets = [Some(first), second];
    let mut scratch_prefixes = Vec::new();
    for (_, _, prefix) in targets.into_iter().flatten() {
        let scratch = prefix.clone().join(run);
        let invalid = if has_empty_path_segment(prefix) {
            Some("numbered scratch prefix must be nonempty and contain no empty segments")
        } else if scratch.as_ref().len().saturating_add(17) > MAX_S3_KEY_BYTES {
            Some("numbered scratch prefix must leave room for a key of at most 1024 bytes")
        } else {
            None
        };
        if let Some(reason) = invalid {
            return Err(ConditionError::InvalidScratch {
                reason,
                path: prefix.clone(),
            });
        }
        scratch_prefixes.push(scratch);
    }
    if let Some((_, _, prefix)) = second
        && scratch_prefixes_overlap(first.2, prefix)
    {
        return Err(ConditionError::InvalidScratch {
            reason: "numbered scratch prefixes must be disjoint",
            path: prefix.clone(),
        });
    }

    let mut retained = BTreeSet::new();
    // Distinct contender suffixes also distinguish the destinations without growing the payload.
    CHECK_DEADLINE
        .scope(
            deadline,
            NUMBERED_REQUEST_TIMEOUT.scope(limits.request_timeout, async {
                for (((target, scratch), suffixes), listing) in targets
                    .into_iter()
                    .flatten()
                    .zip(&scratch_prefixes)
                    .zip([('a', 'b'), ('c', 'd')])
                    .zip(listings)
                {
                    let mut keys = BTreeSet::new();
                    let mut newest = None;
                    let mut predecessor = None;
                    for number in 1..=key_count {
                        tokio::task::consume_budget().await;
                        // NumberedScope::name includes a control prefix. Scratch uses the caller's prefix.
                        let name = format!("{:016x}", !number);
                        let path = scratch.clone().join(name.as_str());
                        let body_prefix = if listing.is_some() {
                            // Two eight-digit zero-based numbers leave room for the
                            // predecessor link within the existing body cap.
                            let index = number - 1;
                            let previous = index.saturating_sub(1);
                            format!("{run}/{index:08x}/{previous:08x}")
                        } else {
                            format!("{run}/{name}-")
                        };
                        let body = check_numbered_create(
                            target,
                            &path,
                            &body_prefix,
                            suffixes,
                            number != 1,
                            limits.max_read_bytes,
                            pending,
                        )
                        .await?;
                        if listing.is_some() {
                            predecessor = newest.replace((path.clone(), body));
                        }
                        keys.insert(path);
                    }
                    if let Some(store) = listing {
                        let (Some((tip, tip_body)), Some((previous, previous_body))) =
                            (newest, predecessor)
                        else {
                            return Err(failed(
                                "numbered listing requires two retained records",
                                scratch,
                            ));
                        };
                        verify_numbered_tip(
                            store,
                            target.1.reader(),
                            scratch,
                            [(&tip, &tip_body), (&previous, &previous_body)],
                            limits.max_read_bytes,
                        )
                        .await?;
                        check_numbered_pages(store, scratch, &keys, limits).await?;
                    }
                    retained.append(&mut keys);
                }
                if now() >= deadline {
                    return Err(timed_out("numbered scratch checks", first.2));
                }
                Ok(())
            }),
        )
        .await?;
    let listed = listings
        .iter()
        .take(scratch_prefixes.len())
        .all(Option::is_some);

    Ok(NumberedProbeReport {
        scratch_prefixes,
        retained,
        limits,
        listed,
    })
}

/// Returns the acknowledged body after checking a seed create or racing pair without replay.
async fn check_numbered_create<C: NumberedClient>(
    (first, second, _): NumberedTarget<'_, C>,
    path: &Path,
    body_prefix: &str,
    (left_suffix, right_suffix): (char, char),
    race: bool,
    cap: u64,
    pending: &mut BTreeSet<Path>,
) -> Result<String, ConditionError> {
    let left = format!("{body_prefix}{left_suffix}");
    let right = format!("{body_prefix}{right_suffix}");
    let inserted = pending.insert(path.clone());
    let (left_answer, right_answer, overlapped) = if race {
        let (left, right, overlapped) = poll_pair(
            numbered_create_request(first, path, &left),
            numbered_create_request(second, path, &right),
        )
        .await;
        (left, Some(right), overlapped)
    } else {
        (
            numbered_create_request(first, path, &left).await,
            None,
            false,
        )
    };
    // A received error can follow a commit, so only proved unsent attempts permit removal.
    let may_have_sent = |answer: &Result<CreateOutcome, RequestError>| {
        !matches!(
            answer,
            Err(RequestError::Unsent(_)) | Ok(CreateOutcome::Unopened(_))
        )
    };
    if inserted && !may_have_sent(&left_answer) && !right_answer.as_ref().is_some_and(may_have_sent)
    {
        pending.remove(path);
    }

    let left_answer = numbered_create_answer(path, left_answer)?;
    let right_answer = right_answer
        .map(|answer| numbered_create_answer(path, answer))
        .transpose()?;
    let (body, revision) = match (left_answer, right_answer) {
        (Some(revision), None) if !race => (left, revision),
        (Some(revision), Some(None)) => (left, revision),
        (None, Some(Some(revision))) => (right, revision),
        (Some(_), Some(Some(_))) => return Err(failed("both creates were acknowledged", path)),
        (None, Some(None)) => return Err(failed("both creates reported occupancy", path)),
        _ => return Err(failed("numbered seed create was refused", path)),
    };
    if race && !overlapped {
        return Err(failed("racing creates did not overlap", path));
    }
    let (left_read, right_read, _) = poll_pair(
        read_bounded(first.reader(), path, cap),
        read_bounded(second.reader(), path, cap),
    )
    .await;
    let observed = left_read?;
    if observed != right_read?
        || !observed.is_some_and(|(bytes, seen)| {
            bytes == body.as_bytes() && revision_matches(&revision, &seen)
        })
    {
        return Err(failed("numbered create read-back differs", path));
    }
    Ok(body)
}

/// Lists a page within the same request and total deadlines as the creates.
async fn list_numbered_page(
    store: &dyn PaginatedListStore,
    prefix: &Path,
    page_size: usize,
    cursor: Option<&ListCursor>,
) -> Result<ListPage, ConditionError> {
    request("list", prefix, RequestAttempts::Once, || async {
        list_prefix_page(store, prefix, page_size, cursor)
            .await
            .map_err(|error| match error {
                ListPageError::Store(source) => store_error("list", prefix, source),
                ListPageError::Invalid(reason) | ListPageError::Refused(reason) => {
                    failed(reason, prefix)
                }
            })
    })
    .await
    .map_err(RequestError::into_error)
}

/// Checks both newest listings before reading the two known keys and verifying their link.
async fn verify_numbered_tip(
    store: &dyn PaginatedListStore,
    reader: &dyn ObjectStore,
    prefix: &Path,
    [(tip, tip_body), (previous, previous_body)]: [(&Path, &str); 2],
    cap: u64,
) -> Result<(), ConditionError> {
    for _ in 0..2 {
        let page = list_numbered_page(store, prefix, 1, None).await?;
        if page.objects().first().map(|meta| &meta.location) != Some(tip) {
            return Err(failed("numbered newest listing differs", prefix));
        }
        if page.next_cursor().is_none() {
            return Err(failed(
                "numbered newest listing has no continuation",
                prefix,
            ));
        }
    }
    let (tip_bytes, _) = read_bounded(reader, tip, cap)
        .await?
        .ok_or_else(|| failed("numbered newest record is missing", tip))?;
    let (previous_bytes, _) = read_bounded(reader, previous, cap)
        .await?
        .ok_or_else(|| failed("numbered predecessor is missing", previous))?;
    if tip_bytes != tip_body.as_bytes() {
        return Err(failed("numbered newest bytes differ", tip));
    }
    if previous_bytes != previous_body.as_bytes() {
        return Err(failed("numbered predecessor bytes differ", previous));
    }
    // Compare the link in the newest body with the number in the predecessor body.
    let link = tip_bytes
        .rsplit(|&byte| byte == b'/')
        .next()
        .and_then(|field| field.get(..8));
    let number = previous_bytes.rsplit(|&byte| byte == b'/').nth(1);
    if link.is_none() || link != number {
        return Err(failed("numbered predecessor link differs", tip));
    }
    Ok(())
}

/// Compares the ordered listing against the retained keys under one scratch prefix.
async fn check_numbered_pages(
    store: &dyn PaginatedListStore,
    prefix: &Path,
    keys: &BTreeSet<Path>,
    limits: ProbeLimits,
) -> Result<(), ConditionError> {
    let mut expected = keys.iter().peekable();
    let mut cursor = None;
    for _ in 0..limits.max_pages {
        let page = list_numbered_page(store, prefix, limits.page_size, cursor.as_ref()).await?;
        let (objects, next) = page.into_parts();
        for meta in objects {
            if expected.next() != Some(&meta.location) {
                return Err(failed(
                    "numbered listing differs from retained keys",
                    prefix,
                ));
            }
        }
        match (expected.peek(), next) {
            (None, None) => return Ok(()),
            (None, Some(_)) => {
                return Err(failed(
                    "numbered listing continues past retained keys",
                    prefix,
                ));
            }
            (Some(_), None) => {
                return Err(failed(
                    "numbered listing stopped before all retained keys",
                    prefix,
                ));
            }
            (Some(_), Some(next)) => cursor = Some(next),
        }
    }
    Err(failed("numbered listing exceeded page limit", prefix))
}

/// Wraps one classified create in the shared request deadline.
async fn numbered_create_request(
    client: &impl NumberedClient,
    path: &Path,
    body: &str,
) -> Result<CreateOutcome, RequestError> {
    let payload = PutPayload::from(body.to_owned());
    request("create", path, RequestAttempts::Once, || async {
        Ok(client.create(path, payload.clone()).await)
    })
    .await
}

/// Accepts only an acknowledged revision or a definite occupancy response.
fn numbered_create_answer(
    path: &Path,
    answer: Result<CreateOutcome, RequestError>,
) -> Result<Option<UpdateVersion>, ConditionError> {
    match answer.map_err(RequestError::into_error)? {
        CreateOutcome::Created(revision) => Ok(Some(revision)),
        CreateOutcome::Occupied => Ok(None),
        CreateOutcome::Unopened(source) => Err(ConditionError::Connect {
            operation: "create",
            path: path.clone(),
            attempt_count: 1,
            source,
        }),
        CreateOutcome::Unknown(source) => Err(ConditionError::Store {
            operation: CONFIRM_CREATE,
            path: path.clone(),
            source,
        }),
        CreateOutcome::Conflict(source) | CreateOutcome::Failed(source) => {
            Err(ConditionError::Store {
                operation: "create",
                path: path.clone(),
                source,
            })
        }
    }
}

/// Checks create and replace conditions through handles to the same store.
///
/// Supply handles that send each conditional write once, with redirects disabled. An internal
/// retry can turn a committed write with a lost answer into a conditional
/// refusal and hide a double commit. The probe retries typed connection
/// failures that prove the request could not be sent. Set a connect timeout
/// shorter than the five-second request budget so it can report separately.
/// The probe repeats an interrupted race on a fresh key and requires a refusal
/// from the fresh pair or its explicit replay of a reported HTTP 409. Configure
/// the handles to open fresh connections, since a store can close a connection
/// after answering a refused write and the next request can fail on reuse.
///
/// A pass is evidence from these requests and observations. The store can
/// still execute overlapping caller requests serially, so atomicity is
/// unproved.
///
/// Scratch keys are placed under a fresh random child of `prefix`. The probe
/// uses `cleanup` for all deletes, including the recreation check, and verifies
/// cleanup through `first`. Give `cleanup` delete rights only in the reserved
/// scratch namespace. The checks run `rounds` create rounds and `rounds` replace
/// rounds, with a shared limit of two minutes plus six seconds per create and
/// replace pair of rounds. Cleanup has its own 15-second timer. Store futures
/// must yield during I/O for the timers to take effect. The check and request
/// deadlines also guard new sends.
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
/// Await the future to receive the outcome. The check and cleanup have their
/// own deadlines. Dropping the future discards the report, and objects can
/// still appear under the prefix. Verified absence describes the cleanup read.
pub async fn check_conditional_writes(
    first: &dyn ObjectStore,
    second: &dyn ObjectStore,
    cleanup: &dyn ObjectStore,
    prefix: &Path,
    rounds: NonZeroU32,
) -> Result<ConditionReport, ConditionError> {
    let (equal, scratch) = Probe::new(first, second, prefix)
        .run(cleanup, rounds, ProbeScope::Both)
        .await?;
    Ok(ConditionReport::new(equal, scratch))
}

impl ConditionReport {
    /// Adds the observed equal-body replacement result to the scratch evidence.
    fn new(equal_bytes_keep_revision: bool, scratch: DataConditionReport) -> Self {
        Self {
            equal_bytes_keep_revision,
            own_write_reported_taken_count: scratch.own_write_reported_taken_count,
            overlapped_round_count: scratch.overlapped_round_count,
            inconclusive_round_count: scratch.inconclusive_round_count,
            scratch_prefix: scratch.scratch_prefix,
            may_appear_later: scratch.may_appear_later,
        }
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
    delete_objects(store, store, prefix, pending, None, &mut BTreeMap::new()).await;
}

/// Deletes scratch keys with the limits of [`delete_scratch_objects`].
///
/// With `owner`, each object is read first, and only a body that starts with it
/// permits the DELETE. The DELETE itself has no condition, so an object that
/// another writer puts there after the read is lost. A key leaves `pending`
/// without a DELETE if the body is another one or over the cap, or if there is
/// no object. Owned cleanup retries unopened connections and records exhausted
/// connection failures by key. Standalone cleanup calls the adapter once per
/// request. The adapter may retry a DELETE.
async fn delete_objects(
    writer: &dyn ObjectStore,
    reader: &dyn ObjectStore,
    prefix: &Path,
    pending: &mut BTreeSet<Path>,
    owner: Option<&str>,
    connection: &mut BTreeMap<Path, ConditionError>,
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
        match result {
            Ok(()) => {
                pending.remove(path);
                failures = 0;
            }
            Err(error) => {
                if owner.is_some() && matches!(error, ConditionError::Connect { .. }) {
                    connection.insert(path.clone(), error);
                }
                failures += 1;
            }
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
    let purpose = if owner.is_some() {
        DeletePurpose::Cleanup
    } else {
        DeletePurpose::Standalone
    };
    delete(writer, reader, path, purpose).await
}

/// Selects connection retries and which DELETE errors permit read-back.
enum DeletePurpose {
    Cleanup,
    Recreation,
    Standalone,
}

/// Checks for absence after DELETE and requires a settled answer before recreation.
async fn delete<'a>(
    writer: &dyn ObjectStore,
    reader: &dyn ObjectStore,
    path: &'a Path,
    purpose: DeletePurpose,
) -> (&'a Path, Result<(), ConditionError>) {
    let attempts = if matches!(purpose, DeletePurpose::Standalone) {
        RequestAttempts::Once
    } else {
        RequestAttempts::RetryConnect
    };
    let deletion = request("delete", path, attempts, || async {
        writer
            .delete(path)
            .await
            .map_err(|source| store_error("delete", path, source))
    })
    .await;
    let deadline_elapsed = matches!(
        deletion,
        Err(RequestError::Deadline(_) | RequestError::Unsent(ConditionError::Timeout { .. }))
    );
    let deletion = deletion.map_err(RequestError::into_error);
    let final_error = match &deletion {
        _ if deadline_elapsed => true,
        Err(ConditionError::Connect { .. }) => !matches!(purpose, DeletePurpose::Standalone),
        Err(ConditionError::Store {
            source: StoreError::NotFound { .. },
            ..
        })
        | Ok(()) => false,
        Err(_) => matches!(purpose, DeletePurpose::Recreation),
    };
    if final_error {
        return (path, deletion);
    }
    let result = match request("read after delete", path, attempts, || async {
        reader
            .get(path)
            .await
            .map_err(|source| store_error("read after delete", path, source))
    })
    .await
    .map_err(RequestError::into_error)
    {
        Err(ConditionError::Store {
            source: StoreError::NotFound { .. },
            ..
        }) => Ok(()),
        Ok(_) => deletion.and_then(|()| Err(failed("deleted name remains visible", path))),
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

/// Attaches the operation and key to an elapsed deadline.
fn timed_out(operation: &'static str, path: &Path) -> ConditionError {
    ConditionError::Timeout {
        operation,
        path: path.clone(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestAttempts {
    Once,
    RetryConnect,
    ReplayConflict,
}

/// Records whether a failed request could have reached the store.
enum RequestError {
    Unsent(ConditionError),
    /// The local timer expired while polling the send future.
    Deadline(ConditionError),
    /// The adapter or response reader returned an error after the send began.
    Response(ConditionError),
}

impl RequestError {
    /// Returns the diagnostic when the send state is no longer needed.
    fn into_error(self) -> ConditionError {
        match self {
            Self::Unsent(error) | Self::Deadline(error) | Self::Response(error) => error,
        }
    }
}

/// Waits before another attempt, or returns false when the retry budget is exhausted.
#[expect(
    clippy::disallowed_methods,
    reason = "the probe uses the caller's pausable Tokio clock for delays and deadlines"
)]
async fn wait_to_retry_connect(attempt_count: u32) -> bool {
    if attempt_count >= CONNECT_ATTEMPTS {
        return false;
    }
    sleep(Duration::from_millis(25 * u64::from(attempt_count))).await;
    true
}

/// Bounds the request, including any permitted connection retries and delays.
async fn request<T, F: Future<Output = Result<T, ConditionError>>>(
    operation: &'static str,
    path: &Path,
    attempts: RequestAttempts,
    mut send: impl FnMut() -> F,
) -> Result<T, RequestError> {
    let numbered_timeout = NUMBERED_REQUEST_TIMEOUT.try_with(|budget| *budget).ok();
    let start = now();
    let request_deadline = start.checked_add(numbered_timeout.unwrap_or(REQUEST_TIMEOUT));
    let deadline = CHECK_DEADLINE
        .try_with(|check| request_deadline.map_or(*check, |deadline| deadline.min(*check)))
        .unwrap_or_else(|_| request_deadline.unwrap_or(start));
    if now() >= deadline {
        return Err(RequestError::Unsent(timed_out(operation, path)));
    }
    let mut attempt_count = 1;
    loop {
        let Ok(mut result) = timeout_at(deadline, send()).await else {
            return Err(RequestError::Deadline(timed_out(operation, path)));
        };
        // A ready future can return after the timer deadline.
        if numbered_timeout.is_some() && now() >= deadline {
            return Err(RequestError::Deadline(timed_out(operation, path)));
        }
        if let Err(ConditionError::Connect {
            attempt_count: count,
            ..
        }) = &mut result
        {
            *count = attempt_count;
            if attempts != RequestAttempts::Once {
                match timeout_at(deadline, wait_to_retry_connect(attempt_count)).await {
                    Ok(true) if now() < deadline => {
                        attempt_count += 1;
                        continue;
                    }
                    Ok(false) => {}
                    // Preserve the last connection failure and its attempt count when
                    // the conflict replay's retry pause uses up the deadline.
                    _ if attempts == RequestAttempts::ReplayConflict => {}
                    _ => return Err(RequestError::Unsent(timed_out(operation, path))),
                }
            }
            return result.map_err(RequestError::Unsent);
        }
        return result.map_err(RequestError::Response);
    }
}

/// Attaches the operation and scratch key without exposing the store diagnostic in Display.
fn store_error(operation: &'static str, path: &Path, source: StoreError) -> ConditionError {
    if let Some(http) = http_error(&source) {
        match http.kind() {
            HttpErrorKind::Connect | HttpErrorKind::Timeout => {
                if connection_unopened(http) {
                    return ConditionError::Connect {
                        operation,
                        path: path.clone(),
                        attempt_count: 1,
                        source,
                    };
                }
                return timed_out(operation, path);
            }
            _ => {}
        }
    }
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

/// Evidence from a pair, or a connection failure that requires a fresh pair.
enum RaceOutcome {
    Checked(bool),
    Connect(StoreError),
}

/// The condition being checked by a pair of contenders.
#[derive(Clone, Copy)]
enum RaceKind {
    Create,
    Replace,
}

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

/// Sends a conditional PUT, recognizing its refusal and applying the supplied retry policy.
async fn put(
    store: &dyn ObjectStore,
    path: &Path,
    body: &str,
    mode: PutMode,
    attempts: RequestAttempts,
) -> Result<Write, RequestError> {
    let operation = match mode {
        PutMode::Create => "create",
        _ => "replace",
    };
    request(operation, path, attempts, || async {
        match store
            .put_opts(path, body.as_bytes().to_vec().into(), mode.clone().into())
            .await
        {
            Ok(result) => Ok(Write::Acknowledged(put_revision(result))),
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
    })
    .await
}

/// Reads the current bytes and revision together, with a bound on the body.
async fn read(store: &dyn ObjectStore, path: &Path) -> Result<ReadBack, ConditionError> {
    read_bounded(store, path, READ_CAP).await
}

/// Reads bounded bytes and the revision from the same GET response.
async fn read_bounded(
    store: &dyn ObjectStore,
    path: &Path,
    cap: u64,
) -> Result<ReadBack, ConditionError> {
    request("read", path, RequestAttempts::RetryConnect, || async {
        let response = match store.get(path).await {
            Ok(response) => response,
            Err(StoreError::NotFound { .. }) => return Ok(None),
            Err(source) => return Err(store_error("read", path, source)),
        };
        let revision = UpdateVersion {
            e_tag: response.meta.e_tag.clone().filter(|tag| !tag.is_empty()),
            version: response.meta.version.clone(),
        };
        let size = response.meta.size;
        let bytes = collect_bounded(
            response,
            cap,
            cap,
            "conditional probe",
            path,
            RefusalKind::OverCap,
        )
        .await
        .map_err(|source| ConditionError::Read {
            path: path.clone(),
            source,
        })?;
        if bytes.len() as u64 != size && NUMBERED_REQUEST_TIMEOUT.try_with(|_| ()).is_ok() {
            return Err(failed(
                "numbered read size differs from the declared size",
                path,
            ));
        }
        Ok(Some((bytes, revision)))
    })
    .await
    .map_err(RequestError::into_error)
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

/// Keeps the revision for the next conditional write and the revision seen on read-back.
struct VerifiedWrite {
    revision: UpdateVersion,
    observed_revision: UpdateVersion,
}

#[derive(Clone, Copy)]
enum ProbeScope {
    Both,
    Data,
    Control,
}

impl<'a> Probe<'a> {
    /// Allocates a scratch namespace and the nonce embedded in each payload.
    fn new(first: &'a dyn ObjectStore, second: &'a dyn ObjectStore, prefix: &Path) -> Self {
        let run = scratch_run_name();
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

    /// Runs the checks with a bounded deadline and settles this probe's keys.
    async fn run(
        mut self,
        cleanup: &dyn ObjectStore,
        rounds: NonZeroU32,
        scope: ProbeScope,
    ) -> Result<(bool, DataConditionReport), ConditionError> {
        // Without retries, a create round takes two steps and a replace round
        // takes four. Use the same six-step allowance for all scopes.
        let deadline = Duration::from_secs(6)
            .checked_mul(rounds.get())
            .and_then(|extra| CHECK_TIMEOUT.checked_add(extra))
            .and_then(|budget| now().checked_add(budget))
            .ok_or_else(|| timed_out("conditional-write checks", &self.prefix))?;
        let result = timeout_at(
            deadline,
            CHECK_DEADLINE.scope(deadline, self.check(cleanup, rounds, scope)),
        )
        .await
        .ok()
        .filter(|_| now() < deadline)
        .unwrap_or_else(|| Err(timed_out("conditional-write checks", &self.prefix)));
        let owner = format!("{}/", self.run);
        let mut connection = BTreeMap::new();
        let _ = timeout(
            CLEANUP_TIMEOUT,
            delete_objects(
                cleanup,
                self.first,
                &self.prefix,
                &mut self.pending,
                Some(&owner),
                &mut connection,
            ),
        )
        .await;
        let result = if self.pending.is_empty() {
            result
        } else {
            Err(ConditionError::Cleanup {
                check: result.err().map(Box::new),
                connection,
                prefix: self.prefix.clone(),
                remaining: self.pending,
            })
        };
        match result {
            Ok((equal, overlapped_round_count)) => Ok((
                equal,
                DataConditionReport {
                    own_write_reported_taken_count: self.own_write_reported_taken_count,
                    overlapped_round_count,
                    inconclusive_round_count: self.inconclusive_round_count,
                    scratch_prefix: self.prefix,
                    may_appear_later: self.may_appear_later,
                },
            )),
            Err(check)
                if self.inconclusive_round_count != 0 || !self.may_appear_later.is_empty() =>
            {
                Err(ConditionError::Observations {
                    check: Box::new(check),
                    prefix: self.prefix,
                    inconclusive_round_count: self.inconclusive_round_count,
                    may_appear_later: self.may_appear_later,
                })
            }
            Err(check) => Err(check),
        }
    }

    /// Tracks a PUT that may have been sent and returns connection failures before read-back.
    async fn put(
        &mut self,
        path: &Path,
        body: &str,
        mode: PutMode,
    ) -> Result<Result<Write, ConditionError>, ConditionError> {
        let newly_pending = self.pending.insert(path.clone());
        let newly_unsettled = self.may_appear_later.insert(path.clone());
        let result = put(self.first, path, body, mode, RequestAttempts::RetryConnect).await;
        let unsent = matches!(result, Err(RequestError::Unsent(_)));
        let result = result.map_err(RequestError::into_error);
        if unsent {
            self.remove_unsent_key(path, newly_pending, newly_unsettled);
        } else if newly_unsettled && !write_answer_unknown(&result) {
            self.may_appear_later.remove(path);
        }
        match result {
            Err(error @ ConditionError::Connect { .. }) => Err(error),
            result => Ok(result),
        }
    }

    /// Removes tracking entries added for a write or pair that was never sent.
    fn remove_unsent_key(&mut self, path: &Path, newly_pending: bool, newly_unsettled: bool) {
        if newly_pending {
            self.pending.remove(path);
        }
        if newly_unsettled {
            self.may_appear_later.remove(path);
        }
    }

    /// Establishes the first revision from a create acknowledgement, using a
    /// second name after a confirmed collision or an own write without an acknowledged revision.
    /// A timed-out PUT goes straight to cleanup, which checks ownership before deleting.
    async fn check_first_create(
        &mut self,
        body: &str,
    ) -> Result<(Path, UpdateVersion), ConditionError> {
        let mut retry = false;
        loop {
            let name = if retry { "create-retry" } else { "create" };
            let path = self.prefix.clone().join(name);
            let outcome = self.put(&path, body, PutMode::Create).await?;
            if let Err(error @ ConditionError::Timeout { .. }) = outcome {
                return Err(error);
            }
            let observed = read(self.second, &path).await;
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
                let verified = self.verify_write(
                    &path,
                    body,
                    outcome,
                    observed,
                    "fresh create was refused",
                    "create read-back differs",
                )?;
                return Ok((path, verified.revision));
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

    /// Verifies a conditional write through the other handle and keeps both revisions.
    async fn check_write(
        &mut self,
        path: &Path,
        body: &str,
        mode: PutMode,
        refused: &'static str,
        differs: &'static str,
    ) -> Result<VerifiedWrite, ConditionError> {
        let outcome = self.put(path, body, mode).await?;
        let observed = read(self.second, path).await?;
        self.verify_write(path, body, outcome, observed, refused, differs)
    }

    /// Checks read-back and returns its revision alongside the revision for chained writes.
    fn verify_write(
        &mut self,
        path: &Path,
        body: &str,
        outcome: Result<Write, ConditionError>,
        observed: ReadBack,
        refused: &'static str,
        differs: &'static str,
    ) -> Result<VerifiedWrite, ConditionError> {
        let Some((_, observed_revision)) = observed.filter(|(bytes, _)| bytes == body.as_bytes())
        else {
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
                if !revision_matches(&ack, &observed_revision) {
                    return Err(failed("write and read-back revisions differ", path));
                }
                ack
            }
            Ok(Write::Refused) => {
                self.own_write_reported_taken_count =
                    self.own_write_reported_taken_count.saturating_add(1);
                observed_revision.clone()
            }
            Err(ConditionError::Store {
                source: StoreError::Generic { .. },
                ..
            }) => observed_revision.clone(),
            Err(error) => return Err(error),
        };
        if revision.e_tag.is_none() && revision.version.is_none() {
            return Err(failed("write returned no usable revision", path));
        }
        Ok(VerifiedWrite {
            revision,
            observed_revision,
        })
    }

    /// Sets up and checks a pair, allowing repetition after a contender could not connect.
    #[expect(
        clippy::too_many_lines,
        reason = "keeps pair outcomes, read-back and uncertainty accounting together"
    )]
    async fn race(
        &mut self,
        path: &Path,
        kind: RaceKind,
        name: &str,
    ) -> Result<RaceOutcome, ConditionError> {
        let check_deadline = |prefix: &Path| {
            if CHECK_DEADLINE
                .try_with(|deadline| now() >= *deadline)
                .unwrap_or(false)
            {
                return Err(timed_out("conditional-write checks", prefix));
            }
            Ok(())
        };
        // The budget can yield after a retry pause. Check before the setup or pair.
        tokio::task::consume_budget().await;
        check_deadline(&self.prefix)?;
        let setup = if matches!(kind, RaceKind::Replace) {
            let body = format!("{}/{name}-0", self.run);
            let verified = self
                .check_write(
                    path,
                    &body,
                    PutMode::Create,
                    "replace race setup was refused",
                    "replace race setup read-back differs",
                )
                .await?;
            // Setup I/O can return ready after the deadline. The pair has yet to start.
            check_deadline(&self.prefix)?;
            Some((body, verified))
        } else {
            None
        };
        let mode = setup.as_ref().map_or(PutMode::Create, |(_, verified)| {
            PutMode::Update(verified.revision.clone())
        });
        let newly_pending = self.pending.insert(path.clone());
        let newly_unsettled = self.may_appear_later.insert(path.clone());
        let (both, neither, differs, contradicts) = if mode == PutMode::Create {
            (
                "both racing creates succeeded",
                "neither racing create won",
                "racing create read-back differs",
                "racing create read-back contradicts a refusal",
            )
        } else {
            (
                "both racing replaces succeeded",
                "neither racing replace won",
                "racing replace read-back differs",
                "racing replace read-back contradicts a refusal",
            )
        };
        let left = format!("{}/{name}-a", self.run);
        let right = format!("{}/{name}-b", self.run);
        let (first, second, overlapped) = poll_pair(
            put(self.first, path, &left, mode.clone(), RequestAttempts::Once),
            put(
                self.second,
                path,
                &right,
                mode.clone(),
                RequestAttempts::Once,
            ),
        )
        .await;
        let first_unsent = matches!(first, Err(RequestError::Unsent(_)));
        let second_unsent = matches!(second, Err(RequestError::Unsent(_)));
        let mut first = first.map_err(RequestError::into_error);
        let mut second = second.map_err(RequestError::into_error);
        let first_unopened = matches!(first, Err(ConditionError::Connect { .. }));
        let second_unopened = matches!(second, Err(ConditionError::Connect { .. }));
        let interrupted = first_unopened || second_unopened;
        // A 409 alone does not show that the losing request's condition was checked.
        let conflict = |result: &Result<Write, ConditionError>| matches!(result, Err(ConditionError::Store { source, .. }) if is_s3_conflict(source));
        let replay = if matches!(first, Ok(Write::Acknowledged(_))) && conflict(&second) {
            Some((&mut second, self.second, &right))
        } else if matches!(second, Ok(Write::Acknowledged(_))) && conflict(&first) {
            Some((&mut first, self.first, &left))
        } else {
            None
        };
        if let Some((outcome, store, body)) = replay {
            let response = match check_deadline(&self.prefix) {
                Ok(()) => put(store, path, body, mode, RequestAttempts::ReplayConflict).await,
                Err(error) => Err(RequestError::Unsent(error)),
            };
            if let Err(RequestError::Unsent(error)) = response {
                // Both original writes answered and no replay was sent.
                if newly_unsettled {
                    self.may_appear_later.remove(path);
                }
                return Err(error);
            }
            *outcome = response.map_err(RequestError::into_error);
        }
        if first_unsent && second_unsent {
            self.remove_unsent_key(path, newly_pending, newly_unsettled);
        } else if newly_unsettled
            && (first_unsent || !write_answer_unknown(&first))
            && (second_unsent || !write_answer_unknown(&second))
        {
            self.may_appear_later.remove(path);
        }
        let both_unopened = first_unopened && second_unopened;
        if both_unopened
            && setup.is_none()
            && let Err(ConditionError::Connect { source, .. }) = first
        {
            return Ok(RaceOutcome::Connect(source));
        }
        let unanswered = !both_unopened && (first.is_err() || second.is_err());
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
                (Err(ConditionError::Connect { source, .. }), peer)
                | (peer, Err(ConditionError::Connect { source, .. }))
                    if interrupted =>
                {
                    let body = if first_unopened { &right } else { &left };
                    match peer {
                        Ok(Write::Acknowledged(ack)) => {
                            self.verify_write(
                                path,
                                body,
                                Ok(Write::Acknowledged(ack)),
                                observed,
                                neither,
                                differs,
                            )?;
                        }
                        Ok(Write::Refused) => {
                            return Err(failed(
                                if shows(body) { contradicts } else { neither },
                                path,
                            ));
                        }
                        Err(ConditionError::Connect { .. }) => {
                            // Compare the two reads, including any version the PUT omitted.
                            if !setup.as_ref().is_some_and(|(body, verified)| {
                                observed.as_ref().is_some_and(|(bytes, after)| {
                                    bytes == body.as_bytes() && *after == verified.observed_revision
                                })
                            }) {
                                return Err(failed("replace race setup read-back differs", path));
                            }
                        }
                        Err(error) => return Err(error),
                    }
                    return Ok(RaceOutcome::Connect(source));
                }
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
            Ok(RaceOutcome::Checked(overlapped))
        })();
        if result.is_err() && unanswered {
            self.inconclusive_round_count += 1;
        }
        result
    }

    /// Repeats a pair interrupted by a connection failure on a fresh scratch key.
    async fn check_race(&mut self, kind: RaceKind, round: u32) -> Result<u64, ConditionError> {
        let (name, race_operation) = match kind {
            RaceKind::Create => ("create", "create race"),
            RaceKind::Replace => ("replace", "replace race"),
        };
        let mut attempt_count = 1;
        loop {
            let name = if attempt_count == 1 {
                format!("{name}-race-{round}")
            } else {
                format!("{name}-race-{round}-retry-{attempt_count}")
            };
            let path = self.prefix.clone().join(name.as_str());
            match self.race(&path, kind, &name).await? {
                RaceOutcome::Checked(overlapped) => return Ok(u64::from(overlapped)),
                RaceOutcome::Connect(source) => {
                    if !wait_to_retry_connect(attempt_count).await {
                        return Err(ConditionError::Connect {
                            operation: race_operation,
                            path,
                            attempt_count,
                            source,
                        });
                    }
                }
            }
            attempt_count += 1;
        }
    }

    /// Runs the serial and racing checks assigned to this scratch destination.
    async fn check(
        &mut self,
        cleanup: &dyn ObjectStore,
        rounds: NonZeroU32,
        scope: ProbeScope,
    ) -> Result<(bool, u64), ConditionError> {
        let original = format!("{}/original", self.run);
        let replacement = format!("{}/replaced", self.run);
        let rejected = format!("{}/rejected", self.run);
        let creates = !matches!(scope, ProbeScope::Control);
        let replaces = !matches!(scope, ProbeScope::Data);
        let (create, old) = self.check_first_create(&original).await?;
        let (body, current) = if replaces {
            let current = self
                .check_write(
                    &create,
                    &replacement,
                    PutMode::Update(old.clone()),
                    "replace on the current revision was refused",
                    "replace read-back differs",
                )
                .await?
                .revision;
            self.check_stale_replace(
                &create,
                &rejected,
                old,
                &replacement,
                &current,
                "replace accepted an old revision",
            )
            .await?;
            (&replacement, current)
        } else {
            (&original, old)
        };
        if creates {
            self.check_taken_create(&create, body, &rejected, &current)
                .await?;
        }
        if replaces {
            self.check_missing_replace(&rejected, current).await?;
        }

        let mut create_overlap = 0;
        if creates {
            for round in 0..rounds.get() {
                create_overlap += self.check_race(RaceKind::Create, round).await?;
            }
        }
        let mut replace_overlap = 0;
        let mut equal_bytes_keep_revision = false;
        if replaces {
            for round in 0..rounds.get() {
                replace_overlap += self.check_race(RaceKind::Replace, round).await?;
            }

            equal_bytes_keep_revision = self.check_equal_replace(&original, &replacement).await?;
            self.check_create_after_delete(cleanup, &original, &replacement, &rejected)
                .await?;
        }
        if creates && create_overlap == 0 {
            return Err(failed(
                "no racing creates overlapped with a confirmed refusal",
                &self.prefix,
            ));
        }
        if replaces && replace_overlap == 0 {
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
            .await?
            .revision;
        let outcome = self
            .put(&path, original, PutMode::Update(before.clone()))
            .await?;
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
        let after = self
            .verify_write(
                &path,
                original,
                outcome,
                observed,
                "equal-byte replace was refused",
                "equal-byte replace read-back differs",
            )?
            .revision;

        let outcome = self
            .put(&path, replacement, PutMode::Update(before))
            .await?;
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
        let outcome = self.put(path, rejected, PutMode::Update(revision)).await?;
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
        let outcome = self.put(path, rejected, PutMode::Create).await?;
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
        let outcome = self.put(&path, rejected, PutMode::Update(revision)).await?;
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
            .await?
            .revision;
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
            .await?
            .revision;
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
