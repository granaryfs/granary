// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cumulative shield counters on the server's structured log path.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use granary_store::shield::ShieldedStore;

const REPORT_INTERVAL: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests;

/// Emits shield stats at the report interval until shutdown.
///
/// # Cancellation safety
/// Dropping this wrapper cancels the reporting interval and the signal wait.
pub(super) async fn until_shutdown<B: Send + Sync + 'static>(
    shutdown: impl Future<Output = ()>,
    store: Arc<ShieldedStore<B>>,
) {
    let mut reporting = tokio::task::JoinSet::new();
    #[expect(
        clippy::disallowed_methods,
        reason = "the production runtime samples store locks outside the shutdown poll"
    )]
    let _reporter = reporting.spawn(async move {
        let mut interval = tokio::time::interval(REPORT_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            let stats = store.stats();
            tracing::info!(
                requests = stats.requests(),
                origin_reads = stats.origin_reads(),
                hits = stats.hits(),
                collapsed = stats.collapsed(),
                fills = stats.fills(),
                verified_fills = stats.verified_fills(),
                rejected_fills = stats.rejected_fills(),
                evictions = stats.evictions(),
                release_removals = stats.release_removals(),
                no_proof_bypasses = stats.no_proof_bypasses(),
                waiter_limit_bypasses = stats.waiter_limit_bypasses(),
                fill_limit_bypasses = stats.fill_limit_bypasses(),
                bypass_budget_full = stats.bypass_budget_full(),
                fill_reservation_denied = stats.fill_reservation_denied(),
                decode_scratch_denied = stats.decode_scratch_denied(),
                active_fills = stats.active_fills(),
                active_waiters = stats.active_waiters(),
                resident_bytes = stats.resident_bytes(),
                resident_entries = stats.resident_entries(),
                charged_bytes = stats.charged_bytes(),
                peak_charged_bytes = stats.peak_charged_bytes(),
                copied_out_bytes = stats.copied_out_bytes(),
                delivery_cap_fallback_copies = stats.delivery_cap_fallback_copies(),
                delivery_pinned_bytes = stats.delivery_pinned_bytes(),
                peak_delivery_pinned_bytes = stats.peak_delivery_pinned_bytes(),
                native_bytes = stats.native_bytes(),
                "origin shield stats"
            );
        }
    });
    shutdown.await;
    // Dropping the task set aborts the reporter without waiting.
    drop(reporting);
}
