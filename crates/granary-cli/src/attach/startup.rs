// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Retry policy for opening a read-only session from a saved volume card.

use std::time::Duration;

use granary_client::{ConfiguredVolume, LocalReporter, MountError, ResolveError};
use granary_core::rng::Rng;
use granary_core::rootstore::{RootStoreError, TransportCause};
use tokio::time::Instant;

const FIRST_LIMIT_MS: u64 = 30_000;
const MAX_LIMIT_MS: u64 = 300_000;
const REMINDER_INTERVAL: Duration = Duration::from_mins(5);

/// Names the temporary startup failure using fixed words and approved statuses.
fn wait_reason(error: &MountError) -> Option<&'static str> {
    let MountError::Resolve(ResolveError::Remote(error)) = error else {
        return None;
    };
    // After a TLS or pin refusal, a status on a trusted resend is the
    // latest answer. A cut resend still surfaces the refusal as Backend.
    // A deadline on the resend surfaces as Elapsed and permits another
    // attempt, which can then end on the refusal.
    Some(match error {
        RootStoreError::Transport { cause, .. } => match cause {
            TransportCause::NameLookup => "name lookup failed",
            TransportCause::Unreachable => "network or host unreachable",
            TransportCause::ConnectionRefused => "connection refused",
            TransportCause::ConnectionReset => "connection reset",
            TransportCause::TimedOut => "connection timed out",
            TransportCause::CutOff => "connection ended early",
        },
        RootStoreError::Elapsed { .. } => "request timed out",
        RootStoreError::Unavailable { status, .. }
        | RootStoreError::UnexpectedStatus { status, .. } => match status {
            429 => "HTTP 429",
            502 => "HTTP 502",
            503 => "HTTP 503",
            504 => "HTTP 504",
            _ => return None,
        },
        _ => return None,
    })
}

/// Draws a pause uniformly from zero through the current limit in milliseconds,
/// then doubles the limit up to `MAX_LIMIT_MS`.
fn next_pause(limit_ms: &mut u64, rng: &mut impl Rng) -> Duration {
    let pause = rng.below(*limit_ms + 1);
    *limit_ms = (*limit_ms * 2).min(MAX_LIMIT_MS);
    Duration::from_millis(pause)
}

/// Opens immediately and waits only after a retryable failure. After each
/// pause the caller's check must succeed before the next open.
pub(super) fn wait_for_server<T, E>(
    name: &ConfiguredVolume,
    mut open: impl FnMut(&mut dyn LocalReporter) -> Result<T, MountError>,
    mut check: impl FnMut() -> Result<(), E>,
    mut sleep: impl FnMut(Duration),
    now: impl Fn() -> Instant,
    rng: &mut impl Rng,
    log: &mut dyn LocalReporter,
) -> Result<Result<T, MountError>, E> {
    let mut limit_ms = FIRST_LIMIT_MS;
    let mut last_notice = None;
    loop {
        let result = open(log);
        let Some(reason) = result.as_ref().err().and_then(wait_reason) else {
            if result.is_ok() && last_notice.is_some() {
                let _ = writeln!(log, "gran mount: {name}: server answered");
            }
            return Ok(result);
        };
        let time = now();
        if last_notice.is_none_or(|last| time.saturating_duration_since(last) >= REMINDER_INTERVAL)
        {
            let _ = writeln!(log, "gran mount: {name}: waiting for the server ({reason})");
            last_notice = Some(time);
        }
        sleep(next_pause(&mut limit_ms, rng));
        check()?;
    }
}

#[cfg(test)]
mod tests;
