// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Reason-scoped seam retry.
//!
//! [`classify_lib_error`] decides whether `HttpStore::send` may resend once.
//! It applies the seam's [`RetryPolicy`] to typed failure evidence and can
//! stop at the first TLS refusal even when the request was provably unsent.
//!
//! [`retry_delay_ms`] answers the other question, how long to wait before the
//! same request is sent again. Its callers decide whether to send it at all.

use granary_core::rng::Rng;
use granary_net::pin::{is_tls_error, is_tls_refusal};
use std::error::Error as StdError;

/// Application retry choices, independent of the connector's disabled retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryPolicy {
    /// No second application attempt unless the first request was returned
    /// provably unsent and the TLS refusal policy permits a resend.
    Never,
    /// Retry a remote refused stream as well as a provably unsent request.
    CreateRoot,
    /// Also retry a classified connection failure once for reads and
    /// idempotent writes (`put_bin`, `put_meta`, `put_hint`).
    Idempotent,
}

impl RetryPolicy {
    /// Checks whether the seam permits resending this class of failure.
    pub(crate) fn permits(self, class: RetryClass) -> bool {
        if class == RetryClass::Unsent {
            return true;
        }
        matches!(
            (self, class),
            (
                Self::CreateRoot | Self::Idempotent,
                RetryClass::StreamRefused
            ) | (Self::Idempotent, RetryClass::ConnectionFailed)
        )
    }
}

/// What one failed wire attempt tells us about retrying it.
/// Reasons, never rendered strings — `SendRequest` covered
/// three distinct causes in one measured session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryClass {
    /// The HTTP stack returned the request without sending it: connection
    /// acquisition failed, or hyper recovered the complete request from a
    /// canceled dispatcher. Safe to send once more on every seam because no
    /// byte or stream id was assigned to the request.
    Unsent,
    /// RFC 9113 §8.7: the server GUARANTEES the stream was closed
    /// before any processing. Safe to re-send once on every seam,
    /// `put_root` included — there is no ambiguity for the one-probe
    /// rule to resolve.
    StreamRefused,
    /// A transport-level failure with no complete response — a CLOSED
    /// list: a died connection (io in the chain), or a remote GOAWAY.
    /// Safe to re-send once on the eight idempotent
    /// seams; NEVER `put_root` — the request
    /// may have landed (and for GOAWAY, h2's teardown broadcast is
    /// unfiltered by stream id, so no per-stream non-processing
    /// guarantee is even expressible at this API).
    ConnectionFailed,
    /// Everything else: a read response, a refused body, a protocol
    /// error. Never retried here.
    NotRetryable,
}

/// Walk the `source()` chain and classify. The h2 downcast is sound
/// because the workspace pins exactly one h2 (the lock gate asserts
/// it) — hyper's h2 and ours are the same compiled crate.
pub(crate) fn classify(err: &(dyn StdError + 'static)) -> RetryClass {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(h2e) = e.downcast_ref::<h2::Error>() {
            if h2e.is_reset() && h2e.is_remote() && h2e.reason() == Some(h2::Reason::REFUSED_STREAM)
            {
                // RFC 9113 §8.7 is a REMOTE server's guarantee — a local
                // or library-initiated reset carries none.
                return RetryClass::StreamRefused;
            }
            if h2e.is_go_away() && h2e.is_remote() {
                // Remote GOAWAY: retry-safe for the eight eligible operations
                // whatever the processing state. The caller's allow flag enforces this.
                return RetryClass::ConnectionFailed;
            }
            return RetryClass::NotRetryable;
        }
        if e.is::<std::io::Error>() {
            // The connection died under the request (the measured
            // sub-millisecond checkout race renders here, as does a
            // cut established connection). No complete response
            // exists by construction on this path: a response, once
            // parsed, surfaces as a status, not an io error.
            return RetryClass::ConnectionFailed;
        }
        cur = e.source();
    }
    RetryClass::NotRetryable
}

/// Checks for a canceled hyper dispatcher that returned the unsent request.
fn reclaimed_unsent(source: Option<&(dyn StdError + 'static)>) -> bool {
    source
        .and_then(|source| source.downcast_ref::<hyper::Error>())
        .is_some_and(hyper::Error::is_canceled)
}

/// Returns the permitted resend class and whether to retain the first TLS error
/// as evidence when the resend fails.
///
/// Classifies a `hyper_util` client failure, delegating to [`classify`]
/// once `hyper_util`'s own two signals are exhausted.
///
/// `is_connect()` is public on `hyper_util::client::legacy::Error` and
/// proves the request never left connection acquisition and covers both
/// halves of the `retry_canceled_requests(false)` comment
/// in `http_store.rs`: the TCP connect clock
/// ([`crate::http_store::CONNECT_TIMEOUT`]) and a pool checkout that
/// raced a closed connection (hyper-util 0.1.20
/// `client/legacy/client.rs:376-378`, also the `Connect` kind).
///
/// **`is_connect()` is BROAD, and that breadth is accepted rather than
/// narrowed.** `hyper_util` wraps every connector failure as `Connect`:
/// the TCP connect clock, the raced checkout above, and deterministic
/// failures such as DNS, a refused connection, or an SPKI pin rejection.
/// Because [`RetryClass::Unsent`] is permitted on every seam, each call can
/// therefore spend two bounded connect/handshake attempts on such a failure
/// (except when startup stops at the first TLS refusal).
///
/// `hyper_util`'s OWN `is_canceled()` — the "request reclaimed un-sent"
/// signal — is private to that crate
/// (`client.rs:1659`, no `pub`), so it cannot be called on `err`
/// directly. What IS reachable is the WRAPPED `hyper::Error` on `err`'s
/// `source()`: `try_send_request`'s `TrySendError::Retryable` arm
/// builds the outer error as `e!(Canceled, err.into_error())`, and
/// `send_request`'s loop — the `retry_canceled_requests` GATE itself,
/// cited by symbol rather than by line because the line has already
/// drifted once — surfaces that error to the caller as-is when the
/// flag is `false`. `err.into_error()` is a `hyper::Error` built at
/// `client::dispatch.rs:223` as `crate::Error::new_canceled()` — whose
/// OWN `is_canceled()` (`hyper::Error::is_canceled`, public) answers
/// true. So the check downcasts one level and asks the inner type.
///
/// A source-less `Canceled` produced on hyper-util's connect and ALPN paths
/// cannot be proven by this public error surface and deliberately remains
/// non-`Unsent`. Omitting it is fail-safe: it costs a resend opportunity and
/// cannot duplicate a request.
///
/// Everything else — an h2 reset or GOAWAY, or an io-kind chain link
/// (hyper's `new_h2` DISCARDS the `h2::Error` and substitutes the
/// unwrapped `io::Error` when `h2::Error::is_io()` — `hyper-1.11.1
/// src/error.rs:492-498` — which is exactly what [`classify`]'s
/// `io::Error` arm is for) — is [`classify`]'s to find on the
/// `source()` chain.
pub(crate) fn classify_lib_error(
    err: &hyper_util::client::legacy::Error,
    policy: RetryPolicy,
    stop_on_tls_refusal: bool,
) -> Option<(RetryClass, bool)> {
    if stop_on_tls_refusal && is_tls_refusal(err) {
        return None;
    }
    let class = if err.is_connect() || reclaimed_unsent(err.source()) {
        RetryClass::Unsent
    } else {
        classify(err)
    };
    // With refusal stopping enabled, a TLS error that allows a resend is not
    // evidence of refusal. Report a transport cut on the resend as such.
    policy
        .permits(class)
        .then(|| (class, !stop_on_tls_refusal && is_tls_error(err)))
}

/// Which delay [`retry_delay_ms`] adds its random part to.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RetryJitter {
    /// 0 to 100 ms on the backoff only; longer server advice is taken as it is.
    Backoff,
    /// 1 to 100 ms on whichever delay is used, so that several clients with the
    /// same advice do not return together.
    Always,
}

/// Computes the wait before the resend that follows `attempts` dispatches, in
/// milliseconds: a backoff that grows from 100 ms to 3.2 s at the sixth
/// attempt, or the server's advice if that is longer. `jitter` says whether
/// only the backoff or whichever of the two is used gets a random part. `None`
/// when the sum overflows.
pub(crate) fn retry_delay_ms(
    attempts: u32,
    rng: &mut impl Rng,
    retry_after_ms: u64,
    jitter: RetryJitter,
) -> Option<u64> {
    let backoff = 100u64 << (attempts.clamp(1, 6) - 1);
    match jitter {
        RetryJitter::Backoff => Some((backoff + rng.below(101)).max(retry_after_ms)),
        RetryJitter::Always => backoff.max(retry_after_ms).checked_add(1 + rng.below(100)),
    }
}

#[cfg(test)]
pub(crate) mod tests;
