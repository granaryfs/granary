// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Configuration for the standalone origin shield.

mod connector;

use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::Duration;

use granary_core::binfmt::FRAME_COMP_MAX;
use granary_core::binstore::BinStore;
use granary_core::hash::GrainId;
use granary_core::root::VolumeName;
use granary_core::rootstore::{RootStore, RootStoreError, is_reserved_seq};
use granary_store::backend::GranaryStore;
use granary_store::crypto::TrustedKeys;
use granary_store::shield::{ShieldConfig, ShieldMode, ShieldedStore, VerificationError};
use object_store::ObjectStore;
use tokio::runtime::Runtime;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::handlers::{STORE_DETAIL_MAX, bounded_store_detail, clipped};
use crate::race::{Raced, race};

use super::authority::ENV_AUTHORITY;
use super::{
    ENV_ALLOW_UNAUTHENTICATED_WRITES, ENV_STORE, MAX_CONFIG_VALUE_BYTES, MAX_PUBLISHER_KEYS,
    STORE_S3, StoreConfig, bounded_env_value, env_text, parse_publisher_keys, positive_decimal,
    store_from_with,
};

/// The optional shield mode. Accepts `collapse` or `retain`.
pub const ENV_SHIELD: &str = "GRANARY_SHIELD";
/// The volume of the signed release to verify for frame sharing.
pub const ENV_SHIELD_VOLUME: &str = "GRANARY_SHIELD_VOLUME";
/// The positive decimal sequence number of the signed release.
pub const ENV_SHIELD_SEQ: &str = "GRANARY_SHIELD_SEQ";
/// The comma-separated public keys trusted to sign the release.
pub const ENV_SHIELD_PUBLISHER_KEYS: &str = "GRANARY_SHIELD_PUBLISHER_KEYS";
/// The expected signed root object's `blake3:` hash.
pub const ENV_SHIELD_EXPECT_ROOT: &str = "GRANARY_SHIELD_EXPECT_ROOT";
/// The positive byte ceiling for shared payloads and verification scratch.
pub const ENV_SHIELD_CEILING_BYTES: &str = "GRANARY_SHIELD_CEILING_BYTES";
/// The positive retained-byte limit, required only in `retain` mode.
pub const ENV_SHIELD_RETAIN_BYTES: &str = "GRANARY_SHIELD_RETAIN_BYTES";
/// The finite positive work budget for startup verification.
pub const ENV_SHIELD_MAX_WORK: &str = "GRANARY_SHIELD_MAX_WORK";
/// The optional positive byte limit for shared payloads that responses
/// hold without copying. Unset, every shared response is copied.
pub const ENV_SHIELD_DELIVERY_PIN_CAP_BYTES: &str = "GRANARY_SHIELD_DELIVERY_PIN_CAP_BYTES";

const PARAMETERS: [&str; 8] = [
    ENV_SHIELD_VOLUME,
    ENV_SHIELD_SEQ,
    ENV_SHIELD_PUBLISHER_KEYS,
    ENV_SHIELD_EXPECT_ROOT,
    ENV_SHIELD_CEILING_BYTES,
    ENV_SHIELD_RETAIN_BYTES,
    ENV_SHIELD_MAX_WORK,
    ENV_SHIELD_DELIVERY_PIN_CAP_BYTES,
];
const MAX_FILLS: usize = 64;
const MAX_WAITERS_PER_FILL: usize = 64;
const RETAIN_MAX_ENTRIES: usize = 4_096;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const VERIFICATION_RETRIES: u8 = 0;

/// The origin backend of a standalone shield, without the counting layer that
/// the server puts around it.
pub type ShieldOrigin = GranaryStore<Arc<dyn ObjectStore>>;

/// A read-only server's shield policy and signed release pin.
#[derive(Debug)]
pub struct Shield {
    volume: VolumeName,
    seq: u64,
    keys: TrustedKeys,
    expected_root: GrainId,
    ceiling_bytes: u64,
    delivery_pin_cap: u64,
    max_work: u64,
    limits: ShieldConfig,
    metrics: bool,
}

impl Shield {
    /// Returns the effective shield caps exposed by server metrics.
    #[must_use]
    pub const fn metrics_mode(&self) -> crate::metrics::MetricsMode {
        crate::metrics::MetricsMode::Shield {
            ceiling: self.ceiling_bytes,
            retain: self.limits.retain_max_bytes,
            delivery_pin: self.delivery_pin_cap,
        }
    }

    /// Enables metrics occupancy tracking when the server has a recorder.
    #[must_use]
    pub fn with_metrics(mut self, enabled: bool) -> Self {
        self.metrics = enabled;
        self
    }

    /// Validate the signed release and eligibility before admitting traffic.
    ///
    /// Call from outside the active, multi-threaded runtime with I/O and
    /// time enabled. Returns `Ok(None)` when shutdown wins. The caller must
    /// exit on shutdown or refusal, since a verification worker can still
    /// be active after either outcome.
    ///
    /// # Errors
    /// A startup refusal if the release could not be verified within the
    /// work and time budgets or did not match the configured identity.
    ///
    /// # Panics
    /// Panics if called from an asynchronous Tokio runtime context or if
    /// `runtime` has no time driver.
    pub fn build<B: BinStore + RootStore + 'static>(
        self,
        runtime: &Runtime,
        origin: B,
        shutdown: Pin<&mut impl Future<Output = ()>>,
    ) -> Result<Option<ShieldedStore<B>>, String> {
        let Some((config, store)) = wait_for_verification(
            runtime,
            STARTUP_TIMEOUT,
            move || async move {
                let store = self.verify_release(origin).await?;
                Ok((self, store))
            },
            shutdown,
        )?
        else {
            return Ok(None);
        };
        tracing::info!(
            mode = ?config.limits.mode,
            volume = config.volume.as_str(),
            seq = config.seq,
            expected_root = %config.expected_root,
            publisher_keys = ?config.keys,
            ceiling_bytes = config.ceiling_bytes,
            retain_bytes = config.limits.retain_max_bytes,
            delivery_pin_cap_bytes = config.delivery_pin_cap,
            max_work = config.max_work,
            max_extent_bytes = config.limits.max_extent,
            max_fills = config.limits.max_fills,
            max_waiters_per_fill = config.limits.max_waiters_per_fill,
            retain_max_entries = config.limits.retain_max_entries,
            verification_retries = VERIFICATION_RETRIES,
            startup_timeout_seconds = STARTUP_TIMEOUT.as_secs(),
            "origin shield enabled"
        );
        Ok(Some(store))
    }

    /// # Cancellation safety
    /// Cancellation discards the partial eligibility walk.
    async fn verify_release<B: BinStore + RootStore>(
        &self,
        origin: B,
    ) -> Result<ShieldedStore<B>, String> {
        ShieldedStore::builder(origin, self.limits)
            .metrics(self.metrics)
            .memory_ceiling(self.ceiling_bytes)
            .delivery_pin_cap(self.delivery_pin_cap)
            .build_verified_pinned(
                self.volume.as_str(),
                self.seq,
                &self.keys,
                self.expected_root,
                self.max_work,
                VERIFICATION_RETRIES,
            )
            .await
            .map_err(|error| self.verification_failure(error))
    }

    fn verification_failure(&self, error: VerificationError) -> String {
        let release = format!(
            "{ENV_SHIELD}: release {}/{}",
            self.volume.as_str(),
            self.seq
        );
        match error {
            VerificationError::RootHashMismatch { .. } => {
                format!("{ENV_SHIELD_EXPECT_ROOT}: {error}")
            }
            VerificationError::Store(error) => store_read_failure(&release, &error),
            VerificationError::ArtifactRead { artifact, source } => {
                store_read_failure(&format!("{release}: {artifact}"), &source)
            }
            error => format!("{release}: {error}"),
        }
    }
}

fn store_read_failure(context: &str, error: &RootStoreError) -> String {
    let kind = error.kind();
    let Some(detail) = bounded_store_detail(error) else {
        return format!("{context}: store {kind}");
    };
    // Escape control characters for stderr, then clip the expanded detail.
    debug_assert!(detail.len() <= STORE_DETAIL_MAX, "unbounded origin detail");
    let escaped = detail.escape_debug().to_string();
    let detail = clipped(&escaped, STORE_DETAIL_MAX);
    format!("{context}: store {kind}: {detail}")
}

/// Read the named shield settings from the process environment.
///
/// # Errors
/// A startup refusal naming the invalid or missing setting.
pub fn from_env(authority: bool, writable: bool) -> Result<Option<Shield>, String> {
    parse(&|name| std::env::var_os(name), authority, writable)
}

/// Build the store for a configured origin shield, with bounded S3 error bodies.
///
/// # Errors
/// A startup refusal if a store setting is invalid or the client cannot be built.
pub fn store_from_env() -> Result<StoreConfig, String> {
    store_from(&|name| std::env::var(name).ok())
}

pub(super) fn store_from(get: &dyn Fn(&str) -> Option<String>) -> Result<StoreConfig, String> {
    store_from_with(get, connector::BoundedErrorBodyConnector)
}

fn parse(
    get: &dyn Fn(&str) -> Option<OsString>,
    authority: bool,
    writable: bool,
) -> Result<Option<Shield>, String> {
    let Some(mode) = get(ENV_SHIELD) else {
        if let Some(name) = PARAMETERS.into_iter().find(|name| get(name).is_some()) {
            return Err(format!("{name} is set without {ENV_SHIELD}"));
        }
        return Ok(None);
    };
    let mode = match text(ENV_SHIELD, mode)?.as_str() {
        "collapse" => ShieldMode::Collapse,
        "retain" => ShieldMode::Retain,
        _ => return Err(format!("{ENV_SHIELD}: expected `collapse` or `retain`")),
    };
    if authority {
        return Err(format!("{ENV_SHIELD}: incompatible with {ENV_AUTHORITY}"));
    }
    if writable {
        return Err(format!(
            "{ENV_SHIELD}: incompatible with {ENV_ALLOW_UNAUTHENTICATED_WRITES}=true"
        ));
    }
    if get(ENV_STORE).as_deref() != Some(OsStr::new(STORE_S3)) {
        return Err(format!("{ENV_SHIELD}: requires {ENV_STORE}={STORE_S3}"));
    }

    let required_raw =
        |name| get(name).ok_or_else(|| format!("{name} is required with {ENV_SHIELD}"));
    let required = |name| text(name, required_raw(name)?);
    let volume = VolumeName::new(required(ENV_SHIELD_VOLUME)?)
        .map_err(|error| format!("{ENV_SHIELD_VOLUME}: {error}"))?;
    let required_decimal = |name| {
        positive_decimal(&required(name)?)
            .map_err(|_| format!("{name}: expected a positive decimal integer that fits in u64"))
    };
    let seq = required_decimal(ENV_SHIELD_SEQ)?;
    if is_reserved_seq(seq) {
        return Err(format!("{ENV_SHIELD_SEQ}: sequence {seq} is reserved"));
    }
    let keys = publisher_keys(required_raw(ENV_SHIELD_PUBLISHER_KEYS)?)?;
    let expected_root = required(ENV_SHIELD_EXPECT_ROOT)?
        .parse::<GrainId>()
        .map_err(|error| format!("{ENV_SHIELD_EXPECT_ROOT}: {error}"))?;
    let ceiling_bytes = required_decimal(ENV_SHIELD_CEILING_BYTES)?;
    // Requires the setting, parses it and checks it against the ceiling.
    let within_ceiling = |name| {
        let bytes = required_decimal(name)?;
        if bytes > ceiling_bytes {
            return Err(format!("{name} must be at most {ENV_SHIELD_CEILING_BYTES}"));
        }
        Ok(bytes)
    };
    let retain_max_bytes = if mode == ShieldMode::Retain {
        within_ceiling(ENV_SHIELD_RETAIN_BYTES)?
    } else {
        if get(ENV_SHIELD_RETAIN_BYTES).is_some() {
            return Err(format!(
                "{ENV_SHIELD_RETAIN_BYTES} requires {ENV_SHIELD}=retain"
            ));
        }
        0
    };
    // Zero keeps the builder's default, which copies every shared response.
    let delivery_pin_cap = match get(ENV_SHIELD_DELIVERY_PIN_CAP_BYTES) {
        Some(_) => within_ceiling(ENV_SHIELD_DELIVERY_PIN_CAP_BYTES)?,
        None => 0,
    };
    let max_work = required_decimal(ENV_SHIELD_MAX_WORK)?;
    if max_work == u64::MAX {
        return Err(format!(
            "{ENV_SHIELD_MAX_WORK}: a bounded work budget must be less than {}",
            u64::MAX
        ));
    }
    Ok(Some(Shield {
        volume,
        seq,
        keys,
        expected_root,
        ceiling_bytes,
        delivery_pin_cap,
        max_work,
        metrics: false,
        limits: ShieldConfig {
            mode,
            max_extent: FRAME_COMP_MAX,
            max_fills: MAX_FILLS,
            max_waiters_per_fill: MAX_WAITERS_PER_FILL,
            retain_max_bytes,
            retain_max_entries: RETAIN_MAX_ENTRIES,
        },
    }))
}

fn text(name: &str, value: OsString) -> Result<String, String> {
    env_text(name, value, |name, _| format!("{name} is not valid UTF-8"))
}

fn publisher_keys(value: OsString) -> Result<TrustedKeys, String> {
    let value = bounded_env_value(value, |len| {
        format!(
            "{ENV_SHIELD_PUBLISHER_KEYS} is {len} bytes; it may not exceed {MAX_CONFIG_VALUE_BYTES} bytes"
        )
    })?;
    let value = text(ENV_SHIELD_PUBLISHER_KEYS, value)?;
    let public = parse_publisher_keys(ENV_SHIELD_PUBLISHER_KEYS, &value, |_| {
        format!("{ENV_SHIELD_PUBLISHER_KEYS}: at most {MAX_PUBLISHER_KEYS} keys are allowed")
    })?;
    let count = public.len();
    let keys = TrustedKeys::new(public)
        .map_err(|error| format!("{ENV_SHIELD_PUBLISHER_KEYS}: {error}"))?;
    if keys.len() != count {
        return Err(format!(
            "{ENV_SHIELD_PUBLISHER_KEYS}: publisher keys must be distinct"
        ));
    }
    Ok(keys)
}

#[expect(
    clippy::disallowed_methods,
    reason = "the host startup deadline uses the same monotonic clock as the runtime timer"
)]
fn wait_for_verification<T: Send + 'static, F: Future<Output = Result<T, String>>>(
    runtime: &Runtime,
    timeout: Duration,
    build: impl FnOnce() -> F + Send + 'static,
    shutdown: Pin<&mut impl Future<Output = ()>>,
) -> Result<Option<T>, String> {
    let deadline = {
        let _entered = runtime.enter();
        Instant::now() + timeout
    };
    let (report, result) = oneshot::channel();
    let handle = runtime.handle().clone();
    // The future stays on the verification worker. A long manifest poll
    // cannot delay shutdown or the startup deadline.
    let _worker = std::thread::Builder::new()
        .name("shield-release-verification".to_owned())
        .spawn(move || {
            let _ = report.send(handle.block_on(build()));
        })
        .map_err(|error| format!("{ENV_SHIELD}: starting verification worker: {error}"))?;
    runtime.block_on(verification_outcome(result, shutdown, deadline, timeout))
}

#[expect(
    clippy::disallowed_methods,
    reason = "compare the result observation against the runtime timer's monotonic deadline"
)]
async fn verification_outcome<T>(
    result: oneshot::Receiver<Result<T, String>>,
    shutdown: Pin<&mut impl Future<Output = ()>>,
    deadline: Instant,
    timeout: Duration,
) -> Result<Option<T>, String> {
    let result = pin!(tokio::time::timeout_at(deadline, result));
    match race(shutdown, result).await {
        Raced::First(()) => Ok(None),
        // Tokio can deliver a ready result before polling the expired timer.
        Raced::Second(Ok(result)) if Instant::now() < deadline => result
            .map_err(|_| {
                format!("{ENV_SHIELD}: verification worker stopped before reporting a result")
            })?
            .map(Some),
        Raced::Second(_) => Err(format!(
            "{ENV_SHIELD}: release verification timed out after {timeout:?}"
        )),
    }
}

#[cfg(test)]
#[path = "../../tests/fixtures/shield_release.rs"]
mod fixture;
#[cfg(test)]
mod tests;
