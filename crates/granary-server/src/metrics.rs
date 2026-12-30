// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Process-wide server metrics. One enabled server shares a recorder across its
//! producers. Scraping copies its counters before rendering approximate totals.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use granary_core::authlog::RecordBody;
use granary_core::secure_random::{EntropyUnavailable, SecureRandom};
use granary_net::metrics_listener::{Event, ScrapeResult};
use granary_store::shield::{ShieldStats, ShieldedStore};
use hyper::StatusCode;

use crate::authority::Answer;
use crate::debug_grant::ServerIncarnation;

mod catalogue;
mod labels;
mod storage;

use crate::admission::OperationKind;
pub use catalogue::MetricsSnapshot;
pub(crate) use labels::{ConnectionLimit, Limit};
use labels::{DecisionResult, RequestResult, Scrape, SubmissionResult};
pub use labels::{StorageOperation, StorageResult};
pub use storage::ObservedStore;
pub(crate) use storage::{observe_storage_call, storage_result};

/// The producers available in a server process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricsMode {
    /// No authority or shield.
    Standalone,
    /// Publication submission and durable decision observations.
    Authority,
    /// Origin shield with its effective byte caps.
    Shield {
        /// Total memory charge ceiling.
        ceiling: u64,
        /// Retained payload cap, or zero when unused.
        retain: u64,
        /// Delivery pin cap, or zero when unused.
        delivery_pin: u64,
    },
}

/// Values sampled by the exporter from existing process-wide producers.
#[derive(Debug, Clone, Copy)]
pub struct MetricsSources<'a> {
    /// Adapter request DATA consumed, including bounded discards.
    /// `None` or `Some(u64::MAX)` marks the sample invalid.
    pub request_bytes: Option<u64>,
    /// Response body bytes produced by the adapter.
    /// `None` or `Some(u64::MAX)` marks the sample invalid.
    pub response_bytes_produced: Option<u64>,
    /// Resident data connection tasks, including handshakes.
    pub connections: u64,
    /// Effective data listener connection cap.
    pub connection_limit: u64,
    /// Shield scrape state, retained across scrapes to preserve invalidity.
    pub shield: Option<&'a ShieldMetrics>,
    /// Bytes charged to the upload and answer budgets, respectively.
    #[cfg(feature = "measure-bodies")]
    pub counted_body_bytes: Option<(u64, u64)>,
}

/// One shield's scrape-ordered counters and latest occupancy.
///
/// Keep one instance for the lifetime of the shield. Feed it direct samples in
/// acquisition order so a regression in a wrapping counter stays invalid.
#[derive(Debug, Default)]
pub struct ShieldMetrics {
    sample: Option<ShieldSample>,
}

#[derive(Debug, Clone, Copy)]
struct ShieldSample {
    counters: [u64; 13],
    gauges: [u64; 6],
}

impl ShieldMetrics {
    /// Copies live shield observations without locking the serving path.
    pub fn sample<B>(&mut self, store: &ShieldedStore<B>) {
        if let Some(stats) = store.metrics_stats() {
            self.record(&stats);
        }
    }

    /// Records the observations from one shield snapshot, retaining sticky invalidity.
    pub fn record(&mut self, stats: &ShieldStats) {
        let mut counters = [
            stats.requests(),
            stats.origin_reads(),
            stats.hits(),
            stats.collapsed(),
            stats.fills(),
            stats.evictions(),
            stats.delivery_cap_fallback_copies(),
            stats.verified_fills(),
            stats.rejected_fills(),
            stats.fill_reservation_denied(),
            stats.decode_scratch_denied(),
            stats.copied_out_bytes(),
            stats.native_bytes(),
        ];
        if let Some(previous) = self.sample {
            for (current, old) in counters.iter_mut().zip(previous.counters) {
                if *current < old {
                    *current = INVALID;
                }
            }
        }
        self.sample = Some(ShieldSample {
            counters,
            gauges: [
                stats.active_fills() as u64,
                stats.active_waiters() as u64,
                stats.resident_entries() as u64,
                stats.resident_bytes(),
                stats.charged_bytes(),
                stats.delivery_pinned_bytes(),
            ],
        });
    }
}

// As in the mount metrics, this value means invalid and remains sticky.
const INVALID: u64 = u64::MAX;
// The v1 census is bounded by 440, leaving room for more server producers.
const METRICS_MAX_SERIES: usize = 512;
const OPERATION_COUNT: usize = OperationKind::ALL.len() + 1;
const UNKNOWN: usize = OperationKind::ALL.len();
const BOUNDS: [(Duration, &str); 13] = [
    (Duration::from_millis(1), "0.001"),
    (Duration::from_millis(5), "0.005"),
    (Duration::from_millis(10), "0.01"),
    (Duration::from_millis(25), "0.025"),
    (Duration::from_millis(50), "0.05"),
    (Duration::from_millis(100), "0.1"),
    (Duration::from_millis(250), "0.25"),
    (Duration::from_millis(500), "0.5"),
    (Duration::from_secs(1), "1"),
    (Duration::from_secs(5), "5"),
    (Duration::from_secs(10), "10"),
    (Duration::from_secs(30), "30"),
    (Duration::from_mins(1), "60"),
];
const BUCKET_COUNT: usize = BOUNDS.len() + 1;

/// Adds to a metrics cell, reserving the saturated value for invalidity.
fn add(cell: &AtomicU64, amount: u64) {
    if amount == 0 {
        return;
    }
    let _ = cell.try_update(Relaxed, Relaxed, |old| {
        (old != INVALID).then(|| old.saturating_add(amount))
    });
}

#[derive(Debug, Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKET_COUNT],
    sum_us: AtomicU64,
}

impl Histogram {
    /// Counts one duration in its inclusive bucket and adds its whole microseconds.
    /// Bucketing keeps the full precision of the observed duration.
    fn record(&self, duration: Duration) {
        let index = BOUNDS
            .iter()
            .position(|(upper, _)| duration <= *upper)
            .unwrap_or(BOUNDS.len());
        if let Some(bucket) = self.buckets.get(index) {
            add(bucket, 1);
        }
        add(
            &self.sum_us,
            u64::try_from(duration.as_micros()).unwrap_or(INVALID),
        );
    }

    /// Copies the independent atomic cells for collection.
    fn snapshot(&self) -> HistogramSnapshot {
        HistogramSnapshot {
            buckets: self.buckets.each_ref().map(|cell| cell.load(Relaxed)),
            sum_us: self.sum_us.load(Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct HistogramSnapshot {
    buckets: [u64; BUCKET_COUNT],
    sum_us: u64,
}

impl HistogramSnapshot {
    /// Checks both the sum and the cumulative count against the reserved value.
    fn valid(&self) -> bool {
        self.sum_us != INVALID
            && self.buckets.into_iter().fold(0_u64, u64::saturating_add) != INVALID
    }
}

#[derive(Debug, Default)]
struct PublicationCounters {
    submissions: [AtomicU64; SubmissionResult::ALL.len()],
    decisions: [AtomicU64; DecisionResult::ALL.len()],
}

/// A server process's fixed-size recorder.
#[derive(Debug)]
pub struct ServerMetrics {
    mode: MetricsMode,
    incarnation: [u32; 4],
    requests: [[AtomicU64; RequestResult::ALL.len()]; OPERATION_COUNT],
    duration: [Histogram; OPERATION_COUNT],
    storage: [[AtomicU64; StorageResult::ALL.len()]; StorageOperation::ALL.len()],
    limits: [AtomicU64; Limit::ALL.len()],
    connections: AtomicU64,
    connection_ends: [AtomicU64; ConnectionLimit::ALL.len()],
    scrapes: [AtomicU64; Scrape::ALL.len()],
    listener_up: AtomicBool,
    publication: Option<PublicationCounters>,
}

impl ServerMetrics {
    /// Creates an idle recorder with one fresh incarnation.
    ///
    /// # Errors
    /// Returns [`EntropyUnavailable`] if the incarnation cannot be drawn.
    pub fn new(
        mode: MetricsMode,
        random: &mut dyn SecureRandom,
    ) -> Result<Self, EntropyUnavailable> {
        let incarnation = ServerIncarnation::draw(random)?.value();
        let (words, _) = incarnation.as_bytes().as_chunks::<4>();
        let mut incarnation = [0; 4];
        for (word, bytes) in incarnation.iter_mut().zip(words) {
            *word = u32::from_be_bytes(*bytes);
        }
        Ok(Self {
            mode,
            incarnation,
            requests: Default::default(),
            duration: Default::default(),
            storage: Default::default(),
            limits: Default::default(),
            connections: AtomicU64::new(0),
            connection_ends: Default::default(),
            scrapes: Default::default(),
            listener_up: AtomicBool::new(false),
            publication: matches!(mode, MetricsMode::Authority).then(PublicationCounters::default),
        })
    }

    /// Records the terminal result of one logical store call.
    pub fn record_storage_call(&self, operation: StorageOperation, result: StorageResult) {
        if let Some(row) = self.storage.get(operation as usize)
            && let Some(cell) = row.get(result as usize)
        {
            add(cell, 1);
        }
    }

    /// Counts the resource limit that selected a refusal in the active server mode.
    pub(crate) fn record_limit_refusal(&self, limit: Limit) {
        let index = limit as usize;
        if (index < Limit::COMMON_COUNT || self.publication.is_some())
            && let Some(cell) = self.limits.get(index)
        {
            add(cell, 1);
        }
    }

    /// Samples resident data tasks independently of the pending accept.
    pub(crate) fn connection_count(&self) -> u64 {
        self.connections.load(Relaxed)
    }

    /// Counts a data connection ended by a confirmed timeout.
    pub(crate) fn record_connection_limit_end(&self, limit: ConnectionLimit) {
        if let Some(cell) = self.connection_ends.get(limit as usize) {
            add(cell, 1);
        }
    }

    /// Updates the exporter health flag or counts one TLS-admitted scrape.
    pub fn record_listener_event(&self, event: Event) {
        match event {
            Event::Started => self.listener_up.store(true, Relaxed),
            Event::Failed(_) | Event::Stopped => self.listener_up.store(false, Relaxed),
            Event::Scrape(result) => {
                let result = match result {
                    ScrapeResult::Ok => Scrape::Ok,
                    ScrapeResult::Refused => Scrape::Refused,
                    ScrapeResult::Limited => Scrape::Limited,
                    ScrapeResult::Failed | ScrapeResult::Cancelled => Scrape::Failed,
                };
                if let Some(cell) = self.scrapes.get(result as usize) {
                    add(cell, 1);
                }
            }
        }
    }

    /// Records one authority submission exchange, including a missing answer.
    pub fn record_publication_submission(&self, answer: Option<&Answer>) {
        if let Some(publication) = &self.publication
            && let Some(cell) = publication
                .submissions
                .get(SubmissionResult::classify(answer) as usize)
        {
            add(cell, 1);
        }
    }

    /// Counts a terminal record after its first successful durable commit.
    pub fn record_publication_decision(&self, body: &RecordBody) {
        let result = match body {
            RecordBody::Landed { .. } => DecisionResult::Landed,
            RecordBody::Lost { .. } => DecisionResult::Refused,
            RecordBody::Decision { .. } | RecordBody::Attestation { .. } => return,
        };
        if let Some(publication) = &self.publication
            && let Some(cell) = publication.decisions.get(result as usize)
        {
            add(cell, 1);
        }
    }

    /// Copies the observations used by one scrape. Concurrent updates can
    /// straddle the copy. Transport and occupancy come from the caller's sample.
    #[must_use]
    pub fn snapshot(&self, sources: MetricsSources<'_>) -> MetricsSnapshot {
        MetricsSnapshot::new(self, sources)
    }
}

impl granary_net::accept::ConnectionObserver for ServerMetrics {
    /// Keeps occupancy at its current bound if an event cannot be represented.
    fn record_connection_event(&self, event: granary_net::accept::ConnectionEvent) {
        use granary_net::accept::ConnectionEvent;
        let limit = match event {
            ConnectionEvent::Admitted => {
                let _ = self
                    .connections
                    .try_update(Relaxed, Relaxed, |n| n.checked_add(1));
                return;
            }
            ConnectionEvent::Closed => {
                let _ = self
                    .connections
                    .try_update(Relaxed, Relaxed, |n| n.checked_sub(1));
                return;
            }
            ConnectionEvent::TlsHandshakeTimeout => ConnectionLimit::TlsHandshake,
            ConnectionEvent::HeaderOrPrefaceTimeout => ConnectionLimit::HeaderOrPreface,
            ConnectionEvent::LifetimeExpired => ConnectionLimit::Lifetime,
        };
        self.record_connection_limit_end(limit);
    }
}

/// A request's borrow of the recorder and monotonic start time. Dropping an
/// unfinished observation counts one cancellation.
#[derive(Debug)]
#[must_use]
pub(crate) struct RequestObservation<'a> {
    metrics: &'a ServerMetrics,
    start: Instant,
    operation: Option<OperationKind>,
    result: Option<RequestResult>,
}

impl<'a> RequestObservation<'a> {
    /// Starts timing only when the server has a recorder.
    #[must_use]
    pub(crate) fn start(metrics: Option<&'a ServerMetrics>) -> Option<Self> {
        metrics.map(|metrics| Self {
            metrics,
            start: monotonic_now(),
            operation: None,
            result: Some(RequestResult::Cancelled),
        })
    }

    /// Retains the first operation resolved by admission.
    pub(crate) fn set_operation(&mut self, operation: OperationKind) {
        self.operation.get_or_insert(operation);
    }

    /// Ends the observation with the selected response class. Informational
    /// and unsupported status classes have no terminal series.
    pub(crate) fn finish(mut self, status: StatusCode) {
        self.result = match status.as_u16() / 100 {
            2 => Some(RequestResult::Ok),
            3 => Some(RequestResult::Redirect),
            4 => Some(RequestResult::Refused),
            5 => Some(RequestResult::Failed),
            _ => None,
        };
    }
}

impl Drop for RequestObservation<'_> {
    /// Records one terminal observation using the operation known at exit.
    fn drop(&mut self) {
        let Some(result) = self.result else { return };
        let elapsed = monotonic_now().saturating_duration_since(self.start);
        let index = self
            .operation
            .map_or(UNKNOWN, |operation| operation as usize);
        if let Some(row) = self.metrics.requests.get(index)
            && let Some(cell) = row.get(result as usize)
        {
            add(cell, 1);
        }
        if let Some(histogram) = self.metrics.duration.get(index) {
            histogram.record(elapsed);
        }
    }
}

/// Reads the monotonic clock for request observations.
#[expect(
    clippy::disallowed_methods,
    reason = "server metrics monotonic clock seam"
)]
fn monotonic_now() -> Instant {
    #[cfg(test)]
    TEST_CLOCK_READS.set(TEST_CLOCK_READS.get() + 1);
    #[cfg(test)]
    if let Some(now) = TEST_NOW.get() {
        return now;
    }
    Instant::now()
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static TEST_CLOCK_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TEST_NOW: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) mod tests;
