// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The HTTP client for every S3 store `GranaryFS` builds — the client's
//! `--direct-s3` route and the server's object store: the one `object_store`
//! would build, except that it never follows a redirect.
//!
//! `object_store` 0.14.1 builds its `reqwest` client with reqwest's default
//! redirect policy, which follows up to ten redirects, across origins, still
//! carrying `x-amz-security-token` (reqwest strips `Authorization` on a
//! cross-origin hop, not that header). `object_store` itself turns any 3xx it
//! *receives* into an error (`RetryExt::send_retry`), so a client that follows
//! nothing makes every redirect a failed request. `object_store` has no option
//! for this, so each caller installs this connector with
//! `AmazonS3Builder::with_http_connector`. It lives here, under `backend`, so
//! that one implementation serves both callers.
//!
//! **It builds each client from the options that `connect` receives.** The store
//! calls it once for S3 and, when credentials come from the instance, once more
//! for the metadata endpoint with that endpoint's own overrides (plain HTTP
//! allowed, a one-second connect timeout). Capturing the caller's settings
//! instead would refuse the plaintext metadata endpoint. `connect` runs inside
//! `AmazonS3Builder::build`, so a refused option fails the build, not a later
//! request.
//!
//! **It reproduces what `object_store`'s crate-private `ClientOptions::client`
//! applies for the options its callers carry**: the request and connect
//! timeouts, the idle connection limit per host, plain-HTTP permission,
//! HTTP/1-only (`object_store`'s default), its user agent, and no transparent
//! decompression (object sizes come from `Content-Length`).
//! **An option it does not reproduce is refused when set**,
//! rather than ignored, so a caller that starts setting one finds out. Values
//! are compared as `object_store` prints them; a spelling this module does not
//! recognise (`"0"` for false, `"30 seconds"`) is refused, never guessed. It
//! deliberately drops `object_store`'s DNS address shuffling, whose resolver is
//! private: connections go to the first address the system resolver returns.
//!
//! **It ignores ambient proxies.** reqwest otherwise reads `ALL_PROXY`,
//! `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` from the process environment,
//! with no default exemption for loopback or link-local addresses, so an
//! inherited `HTTP_PROXY` would carry the instance-metadata exchange, and its
//! temporary credentials, through the proxy in plaintext. Both callers read
//! their configuration by name and let nothing ambient decide the transport,
//! so the client this module builds connects directly. Each caller reports an
//! ambient proxy variable it ignores ([`ambient_proxy_variables`]), so a site
//! that needed one learns why its requests fail. Supporting an explicit egress
//! proxy is a deployment decision this module does not take: `object_store`'s
//! own proxy options are refused like any other it does not reproduce.
//!
//! **It states its own TLS settings.** With no configuration given, reqwest
//! takes its cryptographic provider from the process-wide default, so limits
//! meant for connections between `GranaryFS` programs could reach object stores.
//! `tls_config` passes the provider, which prefers the post-quantum exchange
//! X25519MLKEM768 and keeps the others, and the platform's certificate check.
//! reqwest sets ALPN only in a configuration it builds itself, so `tls_config`
//! sets it from the same HTTP/1-only option.
//!
//! `ClientOptions::with_root_certificate` and `with_default_headers` are not applied here.
//! `object_store` itself adds default headers to some requests, an object PUT among them, so
//! the single-send connector refuses them.
//!
//! On an `object_store` upgrade, re-read `ClientOptions::client` and the
//! `ClientConfigKey` list against `UNSUPPORTED` and this module's tests, and
//! restate `USER_AGENT`: a setting `object_store` starts applying is not
//! applied here until it is named.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::{error::Error, time::Duration};

use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse, HttpService,
};
use object_store::{ClientConfigKey, ClientOptions};
use reqwest::header::{CONTENT_LENGTH, CONTENT_RANGE, RANGE, TRANSFER_ENCODING};
use reqwest::{Method, StatusCode};
use rustls_platform_verifier::BuilderVerifierExt as _;

use crate::backend::{alloc_hint, create_reply_observer};

/// The user agent `object_store` sends by default, stated for the version this
/// workspace pins (`Cargo.toml`: `object_store = "=0.14.1"`).
pub(crate) const USER_AGENT: &str = "object_store/0.14.1";

/// Options this connector refuses when they carry anything but their default:
/// each is applied by `object_store`'s own client and not reproduced here.
pub(crate) const UNSUPPORTED: [(ClientConfigKey, &str); 13] = [
    (ClientConfigKey::AllowInvalidCertificates, "false"),
    (ClientConfigKey::NoSystemCertificates, "false"),
    (ClientConfigKey::Http2Only, "false"),
    (ClientConfigKey::Http2KeepAliveWhileIdle, "false"),
    (ClientConfigKey::UserAgent, ""),
    (ClientConfigKey::ProxyUrl, ""),
    (ClientConfigKey::ProxyCaCertificate, ""),
    (ClientConfigKey::ProxyExcludes, ""),
    (ClientConfigKey::ReadTimeout, ""),
    (ClientConfigKey::PoolIdleTimeout, ""),
    (ClientConfigKey::Http2KeepAliveInterval, ""),
    (ClientConfigKey::Http2KeepAliveTimeout, ""),
    (ClientConfigKey::Http2MaxFrameSize, ""),
];

/// An [`HttpConnector`] whose clients never follow a redirect.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoRedirectConnector;

impl HttpConnector for NoRedirectConnector {
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        client(options, false).map_err(s3_error)
    }
}

/// Wraps a diagnostic as a generic S3 error.
pub(super) fn s3_error(source: impl Into<Box<dyn Error + Send + Sync>>) -> object_store::Error {
    object_store::Error::Generic {
        store: "S3",
        source: source.into(),
    }
}

/// Builds a no-redirect transport without retries or pooled connections.
/// Callers must keep SDK retries at zero because a body-read error can otherwise trigger a resend.
#[derive(Debug)]
pub(crate) struct SingleSendConnector;

impl HttpConnector for SingleSendConnector {
    /// Builds a single-send client that checks full GETs and caps error bodies.
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        let client = client(options, true).map_err(s3_error)?;
        Ok(HttpClient::new(SingleSendService(client)))
    }
}

#[derive(Debug)]
struct SingleSendService(HttpClient);

const ERROR_BODY_MAX: usize = 64 * 1024;

impl HttpService for SingleSendService {
    /// Checks the reply to a single request before handing it to the SDK.
    fn call<'a, 'f>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'f>>
    where
        'a: 'f,
        Self: 'f,
    {
        let full_get = request.method() == Method::GET && !request.headers().contains_key(RANGE);
        let observe_create_reply = create_reply_observer(&request);
        Box::pin(async move {
            let response = self.0.execute(request).await?;
            let status = response.status();
            if status.is_success() {
                if full_get
                    && (status != StatusCode::OK || response.headers().contains_key(CONTENT_RANGE))
                {
                    // The SDK treats Decode as a failed read and never retries it.
                    return Err(HttpError::new_boxed(
                        HttpErrorKind::Decode,
                        "full GET requires HTTP 200 without Content-Range".into(),
                    ));
                }
                return Ok(response);
            }
            // The create outcome still needs the status if reading the body fails.
            observe_create_reply(status);
            if status.is_redirection() {
                return Ok(response.map(|_| Vec::new().into()));
            }
            read_error_response(response).await
        })
    }
}

/// Reads at most the diagnostic budget and drops the transport stream at that boundary.
///
/// # Cancellation safety
/// Dropping the future drops the response stream. The request may have taken effect.
async fn read_error_response(response: HttpResponse) -> Result<HttpResponse, HttpError> {
    let (mut parts, body) = response.into_parts();
    let length = if parts.headers.contains_key(TRANSFER_ENCODING) {
        None
    } else {
        parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|field| field.to_str().ok()?.parse::<u64>().ok())
    };
    let cap = ERROR_BODY_MAX as u64;
    let mut bytes = Vec::with_capacity(alloc_hint(length.unwrap_or(0), cap));
    let mut stream = body.bytes_stream();
    while bytes.len() < ERROR_BODY_MAX {
        let Some(chunk) = poll_fn(|cx| stream.as_mut().poll_next(cx)).await else {
            break;
        };
        let mut chunk = chunk?;
        chunk.truncate(ERROR_BODY_MAX.saturating_sub(bytes.len()));
        bytes.extend_from_slice(&chunk);
    }
    drop(stream);

    if bytes.len() == ERROR_BODY_MAX && length != Some(cap) {
        // The SDK decodes the diagnostic as UTF-8 before classifying the status.
        // Drop a code point split by the cap, preserving any earlier decoding error.
        // With no known length, a split character and an incomplete character at EOF
        // look the same at the cap.
        if let Err(error) = std::str::from_utf8(&bytes)
            && error.error_len().is_none()
        {
            bytes.truncate(error.valid_up_to());
        }
        if parts.headers.contains_key(CONTENT_LENGTH) {
            parts.headers.insert(CONTENT_LENGTH, bytes.len().into());
        }
    }
    Ok(HttpResponse::from_parts(parts, bytes.into()))
}

/// Builds the no-redirect client, optionally disabling retries and connection reuse.
fn client(options: &ClientOptions, single_send: bool) -> Result<HttpClient, String> {
    if single_send
        && options
            .get_default_headers()
            .is_some_and(|headers| !headers.is_empty())
    {
        return Err("default request headers are unsupported for conditional create".into());
    }
    for (key, default) in UNSUPPORTED {
        let set = options.get_config_value(&key).unwrap_or_default();
        if set != default {
            return Err(format!(
                "the no-redirect S3 connector does not apply {key:?} (set to {set:?})"
            ));
        }
    }
    let flag = |key: ClientConfigKey| -> Result<bool, String> {
        match options.get_config_value(&key).as_deref() {
            Some("true") => Ok(true),
            Some("false") | None => Ok(false),
            Some(other) => Err(format!("{key:?} is {other:?}, not a boolean")),
        }
    };
    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .https_only(!flag(ClientConfigKey::AllowHttp)?);
    let http1_only = flag(ClientConfigKey::Http1Only)?;
    if http1_only {
        builder = builder.http1_only();
    } else if single_send {
        return Err("HTTP/1-only is required for conditional create".into());
    }
    if let Some(text) = options.get_config_value(&ClientConfigKey::Timeout) {
        builder = builder.timeout(parse_duration(&text)?);
    }
    if let Some(text) = options.get_config_value(&ClientConfigKey::ConnectTimeout) {
        builder = builder.connect_timeout(parse_duration(&text)?);
    }
    let key = ClientConfigKey::PoolMaxIdlePerHost;
    if let Some(text) = options.get_config_value(&key) {
        let max_idle = text
            .parse::<usize>()
            .map_err(|_| format!("{key:?} is {text:?}, not a whole number"))?;
        builder = builder.pool_max_idle_per_host(max_idle);
    }
    if single_send {
        builder = builder.pool_max_idle_per_host(0);
        builder = builder.retry(reqwest::retry::never());
    }
    // Loads the platform's certificates, so every option is checked first.
    builder = builder.tls_backend_preconfigured(tls_config(http1_only).map_err(|e| e.to_string())?);
    Ok(HttpClient::new(builder.build().map_err(|e| e.to_string())?))
}

/// Builds the TLS configuration for object stores. It offers HTTP/1.1, and
/// HTTP/2 before it unless `http1_only` is set.
///
/// Stores outside `GranaryFS` may lack the post-quantum exchange or TLS 1.3, so
/// every exchange, certificate type and version the provider supports by
/// default stays available.
fn tls_config(http1_only: bool) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::ALL_VERSIONS)?
        .with_platform_verifier()?
        .with_no_client_auth();
    config.alpn_protocols = if http1_only {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    Ok(config)
}

/// The proxy variables reqwest would read from the environment, in the
/// spellings it accepts: what [`ambient_proxy_variables`] looks for.
pub const AMBIENT_PROXY_VARIABLES: [&str; 6] = [
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

/// Which ambient proxy variables `get` reports set (non-empty), so a caller can
/// say it ignores them. Names only: a proxy URL can carry credentials, and a
/// value is never returned.
pub fn ambient_proxy_variables(get: &dyn Fn(&str) -> Option<String>) -> Vec<&'static str> {
    AMBIENT_PROXY_VARIABLES
        .into_iter()
        .filter(|name| get(name).is_some_and(|v| !v.is_empty()))
        .collect()
}

/// A duration in the form `object_store` prints one (humantime's): whole
/// numbers with a unit, separated by spaces — `30s`, `1s 500ms`. Anything else is
/// refused, never guessed.
pub(crate) fn parse_duration(text: &str) -> Result<Duration, String> {
    let mut total = Duration::ZERO;
    let mut parts = 0_u32;
    for part in text.split_whitespace() {
        let split = part
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| format!("{text:?}: {part:?} has no unit"))?;
        let (digits, unit) = part.split_at(split);
        let n: u64 = digits
            .parse()
            .map_err(|_| format!("{text:?}: {part:?} is not a whole number"))?;
        let secs = |per: u64| {
            n.checked_mul(per)
                .map(Duration::from_secs)
                .ok_or_else(|| format!("{text:?}: {part:?} overflows"))
        };
        let one = match unit {
            "d" | "day" | "days" => secs(86_400)?,
            "h" => secs(3600)?,
            "m" => secs(60)?,
            "s" => Duration::from_secs(n),
            "ms" => Duration::from_millis(n),
            "us" => Duration::from_micros(n),
            "ns" => Duration::from_nanos(n),
            _ => return Err(format!("{text:?}: unknown unit {unit:?}")),
        };
        // Refused, not clamped: an overflowing duration is a wrong configuration,
        // and a clamp would turn it into a timeout of centuries.
        total = total
            .checked_add(one)
            .ok_or_else(|| format!("{text:?} overflows"))?;
        parts += 1;
    }
    if parts == 0 {
        return Err(format!("{text:?} is not a duration"));
    }
    Ok(total)
}

#[cfg(test)]
mod tests;
