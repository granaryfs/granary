// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// Counter omission and fixed-point seconds follow the Apache-2.0 mount
// metrics implementation, copyright 2026 Adrian Ana.

//! Prometheus exposition of the fixed server catalogue.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use granary_net::prometheus::{OutputLimit, Text};

use super::{
    BOUNDS, ConnectionLimit, DecisionResult, Histogram, HistogramSnapshot, INVALID, Limit,
    METRICS_MAX_SERIES, MetricsMode, MetricsSources, OPERATION_COUNT, OperationKind, RequestResult,
    Scrape, ServerMetrics, ShieldSample, StorageOperation, StorageResult, SubmissionResult,
};

const SCHEMA_VERSION: u64 = 1;
const MAX_BYTES: usize = 65_536;
const MAX_LINE: usize = 512;

#[derive(Debug, Clone, Copy)]
struct PublicationSnapshot {
    submissions: [u64; SubmissionResult::ALL.len()],
    decisions: [u64; DecisionResult::ALL.len()],
}

/// Fixed-size copy of one server scrape's observations.
#[derive(Debug)]
pub struct MetricsSnapshot {
    mode: MetricsMode,
    incarnation: [u32; 4],
    requests: [[u64; RequestResult::ALL.len()]; OPERATION_COUNT],
    duration: [HistogramSnapshot; OPERATION_COUNT],
    storage: [[u64; StorageResult::ALL.len()]; StorageOperation::ALL.len()],
    limits: [u64; Limit::ALL.len()],
    connection_ends: [u64; ConnectionLimit::ALL.len()],
    scrapes: [u64; Scrape::ALL.len()],
    listener_up: bool,
    transport: [u64; 2],
    connections: u64,
    connection_limit: u64,
    publication: Option<PublicationSnapshot>,
    shield: Option<ShieldSample>,
    #[cfg(feature = "measure-bodies")]
    counted_body_bytes: Option<(u64, u64)>,
}

impl MetricsSnapshot {
    /// Copies the recorder cells and the scrape's external observations.
    pub(super) fn new(metrics: &ServerMetrics, sources: MetricsSources<'_>) -> Self {
        Self {
            mode: metrics.mode,
            incarnation: metrics.incarnation,
            requests: metrics.requests.each_ref().map(load_cells),
            duration: metrics.duration.each_ref().map(Histogram::snapshot),
            storage: metrics.storage.each_ref().map(load_cells),
            limits: load_cells(&metrics.limits),
            connection_ends: load_cells(&metrics.connection_ends),
            scrapes: load_cells(&metrics.scrapes),
            listener_up: metrics.listener_up.load(Relaxed),
            transport: [
                sources.request_bytes.unwrap_or(INVALID),
                sources.response_bytes_produced.unwrap_or(INVALID),
            ],
            connections: sources.connections,
            connection_limit: sources.connection_limit,
            publication: metrics
                .publication
                .as_ref()
                .map(|counters| PublicationSnapshot {
                    submissions: load_cells(&counters.submissions),
                    decisions: load_cells(&counters.decisions),
                }),
            shield: sources.shield.and_then(|shield| shield.sample),
            #[cfg(feature = "measure-bodies")]
            counted_body_bytes: sources.counted_body_bytes,
        }
    }

    /// Renders the version 1 Prometheus text exposition.
    ///
    /// # Errors
    /// Returns [`OutputLimit`] if the entire exposition cannot fit the byte,
    /// line or series limits.
    pub fn render_prometheus(&self) -> Result<String, OutputLimit> {
        let mut text = Text::new(MAX_BYTES, MAX_LINE, METRICS_MAX_SERIES);
        self.write_common(&mut text)?;
        #[cfg(feature = "measure-bodies")]
        if let Some((upload, answer)) = self.counted_body_bytes {
            COUNTED_UPLOAD_BYTES.gauge(&mut text, upload)?;
            COUNTED_ANSWER_BYTES.gauge(&mut text, answer)?;
        }
        if let Some(publication) = self.publication {
            publication.write(&mut text)?;
        }
        if let MetricsMode::Shield {
            ceiling,
            retain,
            delivery_pin,
        } = self.mode
        {
            SHIELD_CONFIGURED_BYTES.metadata(&mut text)?;
            for (budget, value) in ["ceiling", "retain", "delivery_pin"].into_iter().zip([
                ceiling,
                retain,
                delivery_pin,
            ]) {
                text.write_sample(SHIELD_CONFIGURED_BYTES.name, &[("budget", budget)], value)?;
            }
            if let Some(shield) = self.shield {
                shield.write(&mut text)?;
            }
        }
        Ok(text.into_string())
    }

    /// Writes the families shared across server modes.
    fn write_common(&self, text: &mut Text) -> Result<(), OutputLimit> {
        SCHEMA_VERSION_FAMILY.gauge(text, SCHEMA_VERSION)?;
        INCARNATION.metadata(text)?;
        for (word, value) in ["0", "1", "2", "3"].into_iter().zip(self.incarnation) {
            text.write_sample(INCARNATION.name, &[("word", word)], value)?;
        }
        LISTENER_UP.gauge(text, u64::from(self.listener_up))?;
        SCRAPES.series(
            text,
            "result",
            Scrape::ALL.iter().map(|v| v.as_str()),
            self.scrapes,
        )?;
        REQUESTS.metadata(text)?;
        for (operation, row) in operation_names().zip(self.requests) {
            for (result, value) in RequestResult::ALL.iter().zip(row) {
                REQUESTS.counter(
                    text,
                    &[("operation", operation), ("result", result.as_str())],
                    value,
                )?;
            }
        }
        REQUEST_DURATION.metadata(text)?;
        for (operation, histogram) in operation_names().zip(self.duration) {
            if histogram.valid() {
                let bounds = BOUNDS.map(|(_, bound)| bound).into_iter().chain(["+Inf"]);
                text.write_histogram(
                    REQUEST_DURATION.name,
                    ("operation", operation),
                    bounds.zip(histogram.buckets),
                    format_args!(
                        "{}.{:06}",
                        histogram.sum_us / 1_000_000,
                        histogram.sum_us % 1_000_000,
                    ),
                )?;
            }
        }
        TRANSPORT.series(text, "direction", ["up", "down"], self.transport)?;
        STORAGE.metadata(text)?;
        for (operation, row) in StorageOperation::ALL.iter().zip(self.storage) {
            for (result, value) in StorageResult::ALL.iter().zip(row) {
                STORAGE.counter(
                    text,
                    &[
                        ("operation", operation.as_str()),
                        ("result", result.as_str()),
                    ],
                    value,
                )?;
            }
        }
        let limit_count = if self.publication.is_some() {
            Limit::ALL.len()
        } else {
            Limit::COMMON_COUNT
        };
        LIMITS.series(
            text,
            "limit",
            Limit::ALL.iter().take(limit_count).map(|v| v.as_str()),
            self.limits,
        )?;
        CONNECTIONS.gauge(text, self.connections)?;
        CONNECTION_LIMIT.gauge(text, self.connection_limit)?;
        CONNECTION_ENDS.series(
            text,
            "limit",
            ConnectionLimit::ALL.iter().map(|v| v.as_str()),
            self.connection_ends,
        )?;
        self.write_overflow(text, limit_count)
    }

    /// Signals the affected groups using the same copied cells as their samples.
    fn write_overflow(&self, text: &mut Text, limit_count: usize) -> Result<(), OutputLimit> {
        OVERFLOW.metadata(text)?;
        for (group, invalid) in [
            (
                "requests",
                self.requests.iter().flatten().any(|&v| v == INVALID),
            ),
            ("request_duration", self.duration.iter().any(|v| !v.valid())),
            ("transport", self.transport.contains(&INVALID)),
            (
                "storage",
                self.storage.iter().flatten().any(|&v| v == INVALID),
            ),
            (
                "limits",
                self.limits.iter().take(limit_count).any(|&v| v == INVALID)
                    || self.connection_ends.contains(&INVALID),
            ),
            ("scrapes", self.scrapes.contains(&INVALID)),
        ] {
            text.write_sample(OVERFLOW.name, &[("group", group)], u8::from(invalid))?;
        }
        if let Some(publication) = self.publication {
            let invalid = publication.submissions.contains(&INVALID)
                || publication.decisions.contains(&INVALID);
            text.write_sample(
                OVERFLOW.name,
                &[("group", "publication")],
                u8::from(invalid),
            )?;
        }
        if matches!(self.mode, MetricsMode::Shield { .. }) {
            let invalid = self
                .shield
                .is_some_and(|sample| sample.counters.contains(&INVALID));
            text.write_sample(OVERFLOW.name, &[("group", "shield")], u8::from(invalid))?;
        }
        Ok(())
    }
}

impl PublicationSnapshot {
    /// Writes the two distinct authority observation boundaries.
    fn write(self, text: &mut Text) -> Result<(), OutputLimit> {
        SUBMISSIONS.series(
            text,
            "result",
            SubmissionResult::ALL.iter().map(|v| v.as_str()),
            self.submissions,
        )?;
        DECISIONS.series(
            text,
            "result",
            DecisionResult::ALL.iter().map(|v| v.as_str()),
            self.decisions,
        )
    }
}

impl ShieldSample {
    /// Writes the latest shield observations.
    fn write(self, text: &mut Text) -> Result<(), OutputLimit> {
        let [
            requests,
            reads,
            hits,
            collapsed,
            fills,
            evictions,
            copies,
            verified,
            rejected,
            reservation_denied,
            scratch_denied,
            copied_out,
            native,
        ] = self.counters;
        for (family, value) in [
            (SHIELD_REQUESTS, requests),
            (SHIELD_ORIGIN_READS, reads),
            (SHIELD_HITS, hits),
            (SHIELD_COLLAPSED, collapsed),
            (SHIELD_FILLS, fills),
            (SHIELD_EVICTIONS, evictions),
            (SHIELD_DELIVERY_COPIES, copies),
        ] {
            family.metadata(text)?;
            family.counter(text, &[], value)?;
        }
        SHIELD_VERIFICATIONS.series(
            text,
            "result",
            ["verified", "rejected"],
            [verified, rejected],
        )?;
        SHIELD_BYPASSES.series(
            text,
            "reason",
            ["fill_reservation", "decode_scratch"],
            [reservation_denied, scratch_denied],
        )?;
        for (family, value) in [(SHIELD_COPIED_OUT, copied_out), (SHIELD_NATIVE, native)] {
            family.metadata(text)?;
            family.counter(text, &[], value)?;
        }
        for (family, value) in [
            SHIELD_ACTIVE_FILLS,
            SHIELD_ACTIVE_WAITERS,
            SHIELD_RESIDENT_ENTRIES,
            SHIELD_RESIDENT_BYTES,
            SHIELD_CHARGED_BYTES,
            SHIELD_PINNED_BYTES,
        ]
        .into_iter()
        .zip(self.gauges)
        {
            family.gauge(text, value)?;
        }
        Ok(())
    }
}

/// Loads relaxed observations from one fixed-size row.
fn load_cells<const N: usize>(cells: &[AtomicU64; N]) -> [u64; N] {
    cells.each_ref().map(|cell| cell.load(Relaxed))
}

/// Iterates over the admitted names and the single pre-admission value.
fn operation_names() -> impl Iterator<Item = &'static str> {
    OperationKind::ALL
        .iter()
        .map(|kind| kind.name())
        .chain(["unknown"])
}

#[derive(Clone, Copy)]
struct Family {
    name: &'static str,
    help: &'static str,
    kind: &'static str,
}

impl Family {
    /// Writes this family's HELP and TYPE lines.
    fn metadata(self, text: &mut Text) -> Result<(), OutputLimit> {
        text.write_metadata(self.name, self.help, self.kind)
    }

    /// Writes an unlabelled gauge and its metadata.
    fn gauge(self, text: &mut Text, value: u64) -> Result<(), OutputLimit> {
        self.metadata(text)?;
        text.write_sample(self.name, &[], value)
    }

    /// Writes a counter sample if its copied value is valid.
    fn counter(
        self,
        text: &mut Text,
        labels: &[(&str, &str)],
        value: u64,
    ) -> Result<(), OutputLimit> {
        if value != INVALID {
            text.write_sample(self.name, labels, value)?;
        }
        Ok(())
    }

    /// Writes metadata and the valid cells of a single-label counter family.
    fn series(
        self,
        text: &mut Text,
        label: &str,
        values: impl IntoIterator<Item = &'static str>,
        counts: impl IntoIterator<Item = u64>,
    ) -> Result<(), OutputLimit> {
        self.metadata(text)?;
        for (value, count) in values.into_iter().zip(counts) {
            self.counter(text, &[(label, value)], count)?;
        }
        Ok(())
    }
}

macro_rules! families {
    ($($id:ident: $name:literal, $kind:literal, $help:literal;)+) => {
        $(const $id: Family = Family {
            name: concat!("granary_server_", $name),
            help: $help,
            kind: $kind,
        };)+
    };
}

#[cfg(feature = "measure-bodies")]
families! {
    COUNTED_UPLOAD_BYTES: "counted_upload_bytes", "gauge", "Bytes charged to the live upload-body budget.";
    COUNTED_ANSWER_BYTES: "counted_answer_bytes", "gauge", "Bytes charged to the live answer-body budget.";
}

families! {
    SCHEMA_VERSION_FAMILY: "metrics_schema_version", "gauge", "Server metrics catalogue version.";
    INCARNATION: "metrics_incarnation", "gauge", "Process incarnation as four unsigned 32-bit words.";
    OVERFLOW: "metrics_overflow", "gauge", "Whether observations in this group became invalid.";
    LISTENER_UP: "metrics_listener_up", "gauge", "Whether the metrics listener is ready and usable.";
    SCRAPES: "metrics_scrapes_total", "counter", "TLS-admitted metrics scrapes by terminal result.";
    REQUESTS: "requests_total", "counter", "Data adapter requests by operation and terminal result.";
    REQUEST_DURATION: "request_duration_seconds", "histogram", "Data adapter time to reply selection or cancellation, in seconds.";
    TRANSPORT: "transport_body_bytes_total", "counter", "Request DATA consumed or response body bytes produced, by direction.";
    STORAGE: "storage_calls_total", "counter", "Logical storage calls by operation and result.";
    LIMITS: "limit_refusals_total", "counter", "Adapter refusals by the limit that selected the reply.";
    CONNECTIONS: "connections", "gauge", "Resident data connection tasks, including handshakes.";
    CONNECTION_LIMIT: "connection_limit", "gauge", "Effective data listener connection cap.";
    CONNECTION_ENDS: "connection_limit_ends_total", "counter", "Data connections ended by a confirmed timeout, by limit.";
    SUBMISSIONS: "publication_submissions_total", "counter", "Authority submission exchanges by observed result.";
    DECISIONS: "publication_decisions_total", "counter", "New durable terminal publication decisions by result.";
    SHIELD_REQUESTS: "shield_requests_total", "counter", "Read requests received by the origin shield.";
    SHIELD_ORIGIN_READS: "shield_origin_reads_total", "counter", "Origin reads issued by the shield, including bypasses and verification retries.";
    SHIELD_HITS: "shield_hits_total", "counter", "Shield read requests served from retained frames.";
    SHIELD_COLLAPSED: "shield_collapsed_total", "counter", "Shield waiters answered by another request's completed fill.";
    SHIELD_FILLS: "shield_fills_total", "counter", "Shield fills started.";
    SHIELD_EVICTIONS: "shield_evictions_total", "counter", "Retained frames evicted by the shield.";
    SHIELD_DELIVERY_COPIES: "shield_delivery_cap_fallback_copies_total", "counter", "Copies made because the shield delivery pin cap would be exceeded.";
    SHIELD_VERIFICATIONS: "shield_fill_verifications_total", "counter", "Shield fill verifications by result.";
    SHIELD_BYPASSES: "shield_budget_bypasses_total", "counter", "Shield budget bypasses by denied reservation.";
    SHIELD_COPIED_OUT: "shield_copied_out_bytes_total", "counter", "Bytes copied out of shared shield frames.";
    SHIELD_NATIVE: "shield_native_bytes_total", "counter", "Bytes delivered directly from the origin by the shield.";
    SHIELD_ACTIVE_FILLS: "shield_active_fills", "gauge", "Fills currently registered in the shield.";
    SHIELD_ACTIVE_WAITERS: "shield_active_waiters", "gauge", "Waiter slots registered on active or settling shield fills.";
    SHIELD_RESIDENT_ENTRIES: "shield_resident_entries", "gauge", "Exact ranges currently retained in the shield.";
    SHIELD_RESIDENT_BYTES: "shield_resident_bytes", "gauge", "Payload bytes currently retained in the shield.";
    SHIELD_CHARGED_BYTES: "shield_charged_bytes", "gauge", "Bytes currently charged against the shield memory ceiling.";
    SHIELD_PINNED_BYTES: "shield_delivery_pinned_bytes", "gauge", "Shield bytes currently charged to the delivery pin cap.";
    SHIELD_CONFIGURED_BYTES: "shield_configured_bytes", "gauge", "Effective shield byte caps by budget, zero for an unused cap.";
}
