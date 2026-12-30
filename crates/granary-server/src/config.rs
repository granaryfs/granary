// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The server's STORE schema and the seam-dispatch deadline.
//!
//! **`GRANARY_STORE` is a bare DISCRIMINANT, not a URL.** `memory:` or
//! `s3:`, and every parameter the chosen form needs arrives in its own
//! named variable. A URL would put bucket, host, scheme, credentials and
//! path into one string this process then has to parse — and the parse
//! would decide `allow_http` from a scheme buried inside a value an
//! operator pasted, which is the shape §9a's pinned-key work exists to
//! avoid.
//!
//! **The S3 store is built EXPLICITLY and its credentials are read BY
//! NAME.** `AmazonS3Builder::from_env()` is not called here and must not
//! be: it sweeps the WHOLE `AWS_*`/`OBJECT_STORE_*` namespace, so an
//! `AWS_ALLOW_HTTP` or an `AWS_SKIP_SIGNATURE` sitting in a deploy's
//! environment for some other tool silently downgrades this server's
//! transport or drops request signing altogether. Naming each variable
//! is the difference between a configuration this file decides and one
//! the ambient environment decides.
//!
//! **`allow_http` has exactly ONE site and it is derived from the
//! ENDPOINT'S OWN SCHEME — the same comparison that VALIDATES it.** An
//! `http://` endpoint is a plaintext endpoint whether or not the client
//! admits it, so the flag records what the operator already asked for
//! rather than granting anything extra; an `https://` endpoint leaves it
//! off, and no `AWS_*` variable can turn it on. A scheme that is neither
//! is refused at startup naming [`ENV_STORE_ENDPOINT`], which is this
//! module's contract and not a nicety: without it `HTTP://host` and a
//! schemeless `host:9000` started a server that answered every request
//! `500` + `internal`. One comparison decides both because two would
//! drift, and the drift is precisely a server that starts and then
//! refuses everything.
//!
//! **The store's own request CLOCK is set here too, and above the dispatch
//! deadline**. Inheriting `object_store`'s default put the
//! two clocks on the same figure, and the tie decided a wire status:
//! see [`STORE_CLIENT_TIMEOUT`]. Same principle as the paragraphs
//! above — what this server answers a peer is not something an upstream
//! default gets to choose.
//!
//! **The publication authority's configuration is [`authority`]'s**, read
//! by the same convention: named variables, a lookup seam, a refusal that
//! names the variable.
//! The standalone origin shield's configuration is in [`shield`].

pub mod authority;
pub mod metrics;
pub mod shield;

use std::ffi::{OsStr, OsString};
use std::sync::Arc;
use std::time::Duration;

use granary_net::config::{SIGNING_KEY_LEN, parse_key_set};
use granary_net::endpoint::check_endpoint_userinfo;
use granary_store::http_client::NoRedirectConnector;
use object_store::ClientOptions;
use object_store::aws::AmazonS3Builder;
use object_store::client::HttpConnector;
use object_store::memory::InMemory;
use object_store::{ObjectStore, RetryConfig};

/// Which store to serve from: exactly one of the two discriminants.
pub const ENV_STORE: &str = "GRANARY_STORE";

/// The in-process store. Nothing is durable and nothing leaves the
/// process — the conformance and process-test form.
pub const STORE_MEMORY: &str = "memory:";

/// An S3-compatible endpoint, configured by the three `GRANARY_STORE_*`
/// variables below and credentialed by name.
pub const STORE_S3: &str = "s3:";

/// Whether standalone serving admits storage writes from unauthenticated peers.
pub const ENV_ALLOW_UNAUTHENTICATED_WRITES: &str = "GRANARY_ALLOW_UNAUTHENTICATED_WRITES";

/// The S3 bucket. Required by [`STORE_S3`].
///
/// The bucket must already exist. The server uses an S3 object client and
/// never issues `CreateBucket`.
///
/// Unshielded S3 serving starts without probing the bucket. A probe cannot
/// reliably distinguish a missing bucket from a temporary outage, so the
/// server handles store failures per request. The shipped-binary test
/// `the_shipped_binary_serves_the_s3_form_and_answers_503_on_a_stalled_store`
/// checks that an unresponsive endpoint allows startup and that the dispatch
/// deadline returns `503`/`unavailable` on stalled requests.
///
/// With the origin shield enabled, [`shield::Shield::build`] verifies the
/// configured release against the bucket before the server binds.
pub const ENV_STORE_BUCKET: &str = "GRANARY_STORE_BUCKET";

/// The S3 endpoint URL, scheme included. Required by [`STORE_S3`]; its
/// scheme is the sole input to `allow_http`.
pub const ENV_STORE_ENDPOINT: &str = "GRANARY_STORE_ENDPOINT";

/// The S3 region. Required by [`STORE_S3`] — a default would be this
/// file inventing a value that decides where data lands.
pub const ENV_STORE_REGION: &str = "GRANARY_STORE_REGION";

/// The access key id, read BY NAME rather than swept.
pub const ENV_AWS_ACCESS_KEY_ID: &str = "AWS_ACCESS_KEY_ID";

/// The secret access key, read BY NAME rather than swept.
pub const ENV_AWS_SECRET_ACCESS_KEY: &str = "AWS_SECRET_ACCESS_KEY";

/// The session token, read BY NAME rather than swept. Optional: a
/// long-lived key pair has none.
pub const ENV_AWS_SESSION_TOKEN: &str = "AWS_SESSION_TOKEN";

/// The plaintext endpoint scheme, lowercase. The comparison folds the
/// VALUE's case, never this one.
const SCHEME_HTTP: &str = "http://";

/// The TLS endpoint scheme, lowercase. As [`SCHEME_HTTP`].
const SCHEME_HTTPS: &str = "https://";

/// The deadline for a seam dispatch against a network store. At the
/// cutoff the adapter stops polling the dispatch and answers
/// `503`/`unavailable` (§5.10, "refusing load").
///
/// The deadline covers the store's entire await, including retries. A
/// synchronous poll already in progress runs to its next yield or
/// completion. The adapter checks the cutoff before using its result.
pub const STORE_DISPATCH_DEADLINE: Duration = Duration::from_secs(30);

/// The store client's deadline for a single HTTP request.
///
/// Tokio's timeout polls its inner future before its timer. The adapter
/// checks [`STORE_DISPATCH_DEADLINE`]'s cutoff before each dispatch poll
/// and returns `503`/`unavailable` for results observed at or after it.
/// A store timeout observed earlier can still determine the response,
/// including `500`/`internal` for a conditional write the store does not
/// retry. The compile-time comparison keeps the HTTP clock longer than
/// the dispatch clock so a stalled request reaches the adapter cutoff.
///
/// Seconds and not `from_mins(1)`: the figure only means anything beside
/// [`STORE_DISPATCH_DEADLINE`]'s thirty, and two units make the
/// comparison the `const _` below performs unreadable at the call site.
#[expect(
    clippy::duration_suboptimal_units,
    reason = "the unit is shared with STORE_DISPATCH_DEADLINE on purpose; \
              a minute here hides the relation the assert enforces"
)]
pub const STORE_CLIENT_TIMEOUT: Duration = Duration::from_secs(60);

/// The relation above, gated at COMPILE TIME so an inversion cannot ship.
///
/// Below the deadline, the store's own clock decides the status instead
/// of ours — and on the non-retried write paths that status is
/// `500`/`internal` rather than §5.10's `503`/`unavailable`. `as_secs`
/// is `const`, so the check costs a build and nothing else.
const _: () = assert!(
    STORE_CLIENT_TIMEOUT.as_secs() > STORE_DISPATCH_DEADLINE.as_secs(),
    "STORE_CLIENT_TIMEOUT must exceed STORE_DISPATCH_DEADLINE, or the store's \
     per-request clock, not STORE_DISPATCH_DEADLINE, is what decides the wire status"
);

/// A constructed store and the deadline its dispatches run under.
#[derive(Debug)]
pub struct StoreConfig {
    /// The store itself. `Arc<dyn ObjectStore>` and not a generic: the
    /// discriminant is a runtime value, and `object_store` blanket-impls
    /// `ObjectStore` for `Arc<T>` (its `as_ref_impl!` macro), so the
    /// erased handle is a store in its own right.
    pub store: Arc<dyn ObjectStore>,
    /// Bounded admission reads from the same backend.
    pub admission: crate::Admission,
    /// `Some` for a store that can stop answering, `None` for one
    /// that cannot. A deadline on an in-process `BTreeMap` would bound
    /// nothing and would turn a slow test machine into a `503`.
    pub dispatch_deadline: Option<Duration>,
    /// Upload payloads may outlive the request in the S3 transport.
    pub remote_uploads: bool,
    /// The ambient proxy variables set in the environment, which the store
    /// ignores: it connects directly. Names only, never values; startup logs
    /// each, so a site that relied on one learns why its requests fail.
    pub ignored_proxy_variables: Vec<&'static str>,
}

/// Read the store schema from the process environment.
///
/// # Errors
/// A message naming the variable at fault, ready for the composition
/// root's startup refusal.
pub fn store_from_env() -> Result<StoreConfig, String> {
    store_from(&|name| std::env::var(name).ok())
}

/// [`store_from_env`] over an arbitrary lookup.
///
/// The seam is the LOOKUP, never the schema: `get` decides what a name
/// resolves to and nothing else, so no caller can widen the discriminant
/// set, skip a required variable, or move the deadline. `std::env::var`
/// is `unsafe` to WRITE under edition 2024 and this workspace forbids
/// `unsafe_code`, so a row cannot plant a variable — which is the reason
/// the lookup is a parameter at all.
fn store_from(get: &dyn Fn(&str) -> Option<String>) -> Result<StoreConfig, String> {
    store_from_with(get, NoRedirectConnector)
}

fn store_from_with(
    get: &dyn Fn(&str) -> Option<String>,
    connector: impl HttpConnector,
) -> Result<StoreConfig, String> {
    let discriminant = get(ENV_STORE).ok_or_else(|| {
        format!("{ENV_STORE} is not set; it names the store form, {STORE_MEMORY:?} or {STORE_S3:?}")
    })?;
    match discriminant.as_str() {
        STORE_MEMORY => {
            let store = Arc::new(InMemory::new());
            Ok(StoreConfig {
                admission: crate::Admission::memory(store.clone()),
                store,
                dispatch_deadline: None,
                remote_uploads: false,
                ignored_proxy_variables: Vec::new(),
            })
        }
        STORE_S3 => s3_from(get, connector),
        other => Err(format!(
            "{ENV_STORE}={other:?} is not a store form this build can open; \
             the forms are {STORE_MEMORY:?} and {STORE_S3:?}"
        )),
    }
}

#[cfg(all(test, feature = "overlay-fault-tests"))]
pub(crate) fn store_from_lookup(
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<StoreConfig, String> {
    store_from(get)
}

/// The S3 form: every parameter named, nothing swept.
fn s3_from(
    get: &dyn Fn(&str) -> Option<String>,
    connector: impl HttpConnector,
) -> Result<StoreConfig, String> {
    let builder = s3_builder(get)?;
    let build_error = |error| format!("{ENV_STORE}={STORE_S3:?}: {error}");
    // Both data connectors reuse NoRedirectConnector. A cross-origin
    // redirect could otherwise forward the signed request's session token.
    let store = builder
        .clone()
        .with_http_connector(connector)
        .build()
        .map_err(build_error)?;
    let single_attempt = builder
        .with_http_connector(crate::authority::BoundedListingConnector)
        .with_retry(RetryConfig {
            max_retries: 0,
            ..RetryConfig::default()
        })
        .build()
        .map_err(build_error)?;
    Ok(StoreConfig {
        store: Arc::new(store),
        admission: crate::Admission::s3(single_attempt),
        dispatch_deadline: Some(STORE_DISPATCH_DEADLINE),
        remote_uploads: true,
        ignored_proxy_variables: granary_store::http_client::ambient_proxy_variables(get),
    })
}

/// [`s3_from`]'s builder, up to but not including `build()`.
///
/// **Split out so the settings can be READ BACK.** `build()` erases
/// everything into an `Arc<dyn ObjectStore>`, and two mutations that
/// every text-level gate survives are only visible before that: ordering
/// `.with_allow_http(..)` ahead of `.with_client_options(..)`, which
/// discards it, and rebinding `.with_timeout(..)` onto a `ClientOptions`
/// value that is then dropped. `AmazonS3Builder::get_config_value` reads
/// both off the builder, so those are catchable in-crate — see
/// `the_endpoint_scheme_decides_allow_http_and_the_client_clock_is_set`.
fn s3_builder(get: &dyn Fn(&str) -> Option<String>) -> Result<AmazonS3Builder, String> {
    let bucket = required(get, ENV_STORE_BUCKET)?;
    let endpoint = required(get, ENV_STORE_ENDPOINT)?;
    let region = required(get, ENV_STORE_REGION)?;
    // BEFORE the builder is touched: refuse an endpoint that carries
    // userinfo, has an empty authority or one with ASCII whitespace or
    // control bytes, or does not begin `http://` or `https://` in any case.
    // The error names the variable, not its value. This does not check that
    // the endpoint is reachable or otherwise a valid URL.
    let allow_http = scheme_allows_http(&endpoint)?;

    // `AmazonS3Builder::with_client_options` replaces the entire
    // `ClientOptions` value, including the flag set by the builder's
    // `with_allow_http`. Set the timeout and scheme policy on that value
    // before passing it to the builder.
    //
    // The `Default` implementation for `ClientOptions` supplies the
    // connection timeout and HTTP/1 default without reading environment
    // variables. Override the request timeout to keep the dispatch
    // deadline in charge of stalled requests.
    let client_options = ClientOptions::default()
        .with_timeout(STORE_CLIENT_TIMEOUT)
        // THE ONLY `allow_http` SITE, and its input is the endpoint the
        // operator wrote — never `AWS_ALLOW_HTTP`, which a sweep would
        // have honoured against an `https://` endpoint. The value comes
        // from the comparison that ACCEPTED the endpoint, so the flag
        // and the validation cannot disagree.
        .with_allow_http(allow_http);

    let mut builder = AmazonS3Builder::new()
        .with_bucket_name(bucket)
        .with_endpoint(&endpoint)
        .with_region(region)
        .with_client_options(client_options);

    // BY NAME, one at a time. Absent is not an error: an instance-role
    // deployment supplies none of these and the store's own provider
    // chain takes over.
    if let Some(id) = get(ENV_AWS_ACCESS_KEY_ID).filter(|v| !v.is_empty()) {
        builder = builder.with_access_key_id(id);
    }
    if let Some(secret) = get(ENV_AWS_SECRET_ACCESS_KEY).filter(|v| !v.is_empty()) {
        builder = builder.with_secret_access_key(secret);
    }
    if let Some(token) = get(ENV_AWS_SESSION_TOKEN).filter(|v| !v.is_empty()) {
        builder = builder.with_token(token);
    }

    Ok(builder)
}

/// The endpoint's scheme, as the one bit `allow_http` records — or a
/// refusal naming [`ENV_STORE_ENDPOINT`] when the endpoint carries
/// userinfo, has an empty authority or one with ASCII whitespace or
/// control bytes, or names a scheme other than HTTP or HTTPS.
///
/// **VALIDATION and DERIVATION in one comparison**, which is the whole
/// design: a `starts_with` for the flag and a separate check for the
/// refusal are two accept sets, and two accept sets drift. Here an
/// endpoint that does not match a listed scheme cannot reach the
/// builder at all, so there is no third state for the flag to be wrong
/// about.
///
/// **Case-INSENSITIVE, because a URL scheme is** — RFC 3986 §3.1 makes
/// it case-insensitive and normalises to lowercase, and `Url` does
/// exactly that for the store underneath. So `HTTP://host` IS a
/// plaintext endpoint down there, and a case-sensitive comparison up
/// here disagreed with the layer that acts on the answer: the flag
/// stayed off, the store refused its own endpoint, and every request
/// came back `500` + `internal` from a server that had started
/// cleanly.
///
/// This intentionally duplicates the client's `route::scheme_allows_http`
/// in `granary-client`; keep the two in step.
fn scheme_allows_http(endpoint: &str) -> Result<bool, String> {
    check_endpoint_userinfo(endpoint).map_err(|error| format!("{ENV_STORE_ENDPOINT}: {error}"))?;
    // Authority check adapted from crates/granary-client/src/route.rs (Apache-2.0).
    // Copyright 2026 Adrian Ana <adrian@adrianana.com>
    if endpoint.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#']).next().is_some_and(|authority| {
            authority.is_empty()
                || authority
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        })
    }) {
        return Err(format!(
            "{ENV_STORE_ENDPOINT} must name a host without ASCII whitespace or control bytes"
        ));
    }
    for (scheme, plaintext) in [(SCHEME_HTTP, true), (SCHEME_HTTPS, false)] {
        // `get` rather than a slice: an index is denied workspace-wide,
        // and a prefix length that lands mid-character is `None` here
        // instead of a panic.
        if endpoint
            .get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
        {
            return Ok(plaintext);
        }
    }
    Err(format!(
        "{ENV_STORE_ENDPOINT} carries no scheme this build can \
         open; it must begin {SCHEME_HTTP:?} or {SCHEME_HTTPS:?}, in any case \
         (RFC 3986 §3.1)"
    ))
}

/// A variable the chosen form cannot do without, or a refusal naming it.
fn required(get: &dyn Fn(&str) -> Option<String>, name: &str) -> Result<String, String> {
    match get(name) {
        Some(value) if !value.is_empty() => Ok(value),
        Some(_empty) => Err(format!(
            "{name} is empty; {ENV_STORE}={STORE_S3:?} needs it set"
        )),
        None => Err(format!(
            "{name} is not set; {ENV_STORE}={STORE_S3:?} needs it"
        )),
    }
}

fn env_text(
    name: &str,
    value: OsString,
    invalid_utf8: impl FnOnce(&str, &OsStr) -> String,
) -> Result<String, String> {
    value.into_string().map_err(|raw| invalid_utf8(name, &raw))
}

const MAX_CONFIG_VALUE_BYTES: usize = 8 * 1024;

fn bounded_env_value(
    value: OsString,
    too_long: impl FnOnce(usize) -> String,
) -> Result<OsString, String> {
    if value.len() > MAX_CONFIG_VALUE_BYTES {
        return Err(too_long(value.len()));
    }
    Ok(value)
}

/// The most publisher keys that can be configured for a volume.
pub const MAX_PUBLISHER_KEYS: usize = 8;

fn parse_publisher_keys(
    name: &str,
    value: &str,
    too_many: impl FnOnce(usize) -> String,
) -> Result<Vec<[u8; SIGNING_KEY_LEN]>, String> {
    let keys = parse_key_set(value).map_err(|error| format!("{name}: {error}"))?;
    if keys.len() > MAX_PUBLISHER_KEYS {
        return Err(too_many(keys.len()));
    }
    Ok(keys)
}

pub(crate) fn positive_decimal(value: &str) -> Result<u64, &'static str> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("expected unsigned decimal integers");
    }
    let number = value.parse::<u64>().map_err(|_| "integer overflow")?;
    if number == 0 {
        return Err("values must be positive");
    }
    Ok(number)
}

#[cfg(test)]
pub(crate) mod tests;
