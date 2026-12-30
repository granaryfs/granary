// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unit tests for `crate::config` — the server's STORE schema
//! and the seam-dispatch deadline.
//!
//! Out-of-line: `granary-server`'s non-test artifact has
//! its own `[[bin]]` (`granary-server`) and its own
//! `tests/` directory (`crates/granary-server/tests/`),
//! so the module's own tests move out of the parent file
//! while it keeps its path and declares `#[cfg(test)]
//! mod tests;` — the sibling-directory form.

use super::{
    ENV_AWS_ACCESS_KEY_ID, ENV_AWS_SECRET_ACCESS_KEY, ENV_AWS_SESSION_TOKEN, ENV_STORE,
    ENV_STORE_BUCKET, ENV_STORE_ENDPOINT, ENV_STORE_REGION, STORE_CLIENT_TIMEOUT,
    STORE_DISPATCH_DEADLINE, STORE_MEMORY, s3_builder, store_from,
};
use object_store::aws::AmazonS3ConfigKey;
use object_store::{ClientConfigKey, ClientOptions};
use std::time::Duration;

#[path = "../../tests/support/http_head.rs"]
mod http_head;
#[path = "../../tests/fixtures/publisher_key.rs"]
mod publisher_key;
#[path = "../../tests/fixtures/s3_env.rs"]
mod s3_env;

use http_head::read_http_head;
pub(super) use publisher_key::repeated_publisher_key;
use s3_env::settings as s3_env;

/// A lookup over a fixed table. `std::env::set_var` is `unsafe`
/// under edition 2024 and `unsafe_code` is forbidden workspace-wide,
/// test targets included — so the environment is never written.
fn from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
    let owned: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |name| {
        owned
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }
}

#[test]
fn unknown_discriminant_is_named() {
    let reason = store_from(&from(&[(ENV_STORE, "disk:")]))
        .err()
        .unwrap_or_else(|| panic!("`disk:` is not a store form this build has"));
    assert!(
        reason.contains(ENV_STORE),
        "the refusal must name the variable at fault: {reason}"
    );
    assert!(
        reason.contains("disk:"),
        "and the value it carried: {reason}"
    );

    let unset = store_from(&from(&[]))
        .err()
        .unwrap_or_else(|| panic!("an unset store form is not a default"));
    assert!(unset.contains(ENV_STORE), "{unset}");
}

#[test]
fn memory_store_has_no_deadline() {
    let config =
        store_from(&from(&[(ENV_STORE, STORE_MEMORY)])).unwrap_or_else(|reason| panic!("{reason}"));
    assert!(
        !config.remote_uploads,
        "memory storage keeps the written bytes"
    );
    assert_eq!(
        config.dispatch_deadline, None,
        "an in-process BTreeMap cannot stop answering, and a deadline \
         on it would turn a slow machine into a 503"
    );
}

#[test]
fn s3_store_builds_explicitly_and_has_a_deadline() {
    let config = store_from(&from(&s3_env("https://s3.example.invalid")))
        .unwrap_or_else(|reason| panic!("{reason}"));
    assert!(
        config.remote_uploads,
        "S3 transport can outlive the upload future"
    );
    assert_eq!(
        config.dispatch_deadline,
        Some(STORE_DISPATCH_DEADLINE),
        "a network store's dispatch is bounded"
    );
    assert_eq!(STORE_DISPATCH_DEADLINE, Duration::from_secs(30));

    // Each required variable, missing one at a time: the refusal
    // names it rather than inventing a default.
    for missing in [ENV_STORE_BUCKET, ENV_STORE_ENDPOINT, ENV_STORE_REGION] {
        let pairs: Vec<_> = s3_env::store_settings("https://s3.example.invalid")
            .into_iter()
            .filter(|(k, _)| *k != missing)
            .collect();
        let reason = store_from(&from(&pairs))
            .err()
            .unwrap_or_else(|| panic!("{missing} has no default"));
        assert!(reason.contains(missing), "{reason}");
    }
}

/// What the builder ended up holding for one client option.
fn client_option(builder: &object_store::aws::AmazonS3Builder, key: ClientConfigKey) -> String {
    builder
        .get_config_value(&AmazonS3ConfigKey::Client(key))
        .unwrap_or_else(|| panic!("the builder holds no value for {key:?}"))
}

/// **The two settings READ BACK OFF THE BUILDER, not off the source.**
///
/// `the_s3_builder_is_explicit_and_never_sweeps_the_environment`
/// below is a text scan, and text is blind to two mutations that
/// change what the store does:
///
/// - ordering `.with_allow_http(..)` BEFORE `.with_client_options(..)`
///   — `AmazonS3Builder::with_client_options` replaces the builder's
///   options wholesale, so the flag is discarded and
///   an `http://` endpoint is then refused by the store's own scheme
///   check;
/// - rebinding `.with_timeout(..)` onto a `ClientOptions` value that
///   is subsequently dropped, leaving the INHERITED thirty-second
///   default — tying the store-client timeout to the dispatch deadline.
///
/// `AmazonS3Builder::get_config_value` reads client options through
/// `AmazonS3ConfigKey::Client`. Check `s3_builder` before `s3_from`
/// calls `build()` and wraps the store in `Arc<dyn ObjectStore>`.
///
/// **The timeout arm compares against BOTH references.** Equal to a
/// `ClientOptions` this row builds with [`STORE_CLIENT_TIMEOUT`], and
/// NOT equal to `ClientOptions::default()`'s — the second half is
/// what makes it detect an inherited default rather than merely
/// agree with itself, and it does not restate the rendering, so a
/// change to how `object_store` formats a duration cannot rot it.
#[test]
fn the_endpoint_scheme_decides_allow_http_and_the_client_clock_is_set() {
    let pinned = ClientOptions::default().with_timeout(STORE_CLIENT_TIMEOUT);
    let pinned = pinned
        .get_config_value(&ClientConfigKey::Timeout)
        .unwrap_or_else(|| panic!("a set timeout reads back"));
    let inherited = ClientOptions::default()
        .get_config_value(&ClientConfigKey::Timeout)
        .unwrap_or_else(|| panic!("object_store 0.14.1 defaults the timeout, not None"));
    assert_ne!(
        pinned, inherited,
        "the pin must differ from the default, or the timeout arm below \
         cannot tell them apart"
    );

    // `allow_http` follows the ENDPOINT'S SCHEME and nothing else,
    // so both schemes are driven — one arm alone passes for a
    // builder that hardcodes either answer.
    for (endpoint, allow_http) in [
        ("http://s3.example.invalid", "true"),
        ("https://s3.example.invalid", "false"),
    ] {
        let builder = s3_builder(&from(&s3_env(endpoint)))
            .unwrap_or_else(|reason| panic!("{endpoint}: {reason}"));
        assert_eq!(
            client_option(&builder, ClientConfigKey::AllowHttp),
            allow_http,
            "{endpoint} must decide allow_http; a `.with_allow_http(..)` \
             call ordered before `.with_client_options(..)` is discarded \
             by the replacement and reads back as the default here"
        );
        assert_eq!(
            client_option(&builder, ClientConfigKey::Timeout),
            pinned,
            "{endpoint}: the store's per-request clock must be the pinned \
             STORE_CLIENT_TIMEOUT and not object_store's inherited \
             {inherited} — at the default it equals STORE_DISPATCH_DEADLINE \
             and the non-retried write paths render 500/internal where \
             §5.10 wants 503/unavailable"
        );
    }
}

#[test]
fn an_unsupported_endpoint_scheme_is_refused_without_echoing_the_value() {
    // The final two rows put an HTTP or HTTPS prefix length inside `é`.
    for prefix in ["", "ftp://", "httpx://", "//", "http:/", "https:"]
        .into_iter()
        .chain(["sampleé", "exampleé"])
    {
        let endpoint = format!("{prefix}s3.example.invalid:9000/path?token=fixture-query-token");
        let reason = s3_builder(&from(&s3_env(&endpoint)))
            .err()
            .unwrap_or_else(|| panic!("unsupported endpoint scheme reached the builder"));
        for marker in ["s3.example.invalid", "fixture-query-token"] {
            assert!(!reason.contains(marker), "endpoint value in refusal");
        }
        assert!(reason.contains(ENV_STORE_ENDPOINT), "{reason}");
        assert!(reason.contains("carries no scheme"), "{reason}");
    }
}

#[test]
fn endpoint_userinfo_is_refused_without_echoing_the_value() {
    let reason = s3_builder(&from(&s3_env(
        "HtTpS://fixture-user:fixture-password@s3.example.invalid:9000",
    )))
    .err()
    .unwrap_or_else(|| panic!("endpoint userinfo reached the builder"));
    for marker in ["fixture-user", "fixture-password", "s3.example.invalid"] {
        assert!(!reason.contains(marker), "endpoint value in refusal");
    }
    assert!(reason.contains(ENV_STORE_ENDPOINT), "{reason}");
    assert!(reason.contains("userinfo is not permitted"), "{reason}");
}

#[test]
fn an_empty_endpoint_authority_is_refused() {
    for suffix in [
        "",
        "/fixture-path",
        "?token=fixture-query",
        "#fixture-fragment",
    ] {
        let endpoint = format!("http://{suffix}");
        let reason = s3_builder(&from(&s3_env(&endpoint)))
            .err()
            .unwrap_or_else(|| panic!("empty endpoint authority reached the builder"));
        assert!(
            !reason.contains("fixture-"),
            "endpoint value in refusal: {reason}"
        );
        assert!(reason.contains(ENV_STORE_ENDPOINT), "{reason}");
        assert!(reason.contains("must name a host"), "{reason}");
    }
}

#[test]
fn ascii_whitespace_or_control_in_endpoint_authority_is_refused() {
    for byte in [' ', '\t', '\n', '\0', '\x7f'] {
        let endpoint = format!("https://s3{byte}fixture.invalid/path");
        let reason = s3_builder(&from(&s3_env(&endpoint)))
            .err()
            .unwrap_or_else(|| panic!("invalid endpoint authority reached the builder"));
        assert!(!reason.contains("fixture.invalid"));
        assert!(reason.contains(ENV_STORE_ENDPOINT), "{reason}");
        assert!(reason.contains("ASCII whitespace or control"), "{reason}");
    }
}

#[test]
fn http_and_https_endpoint_schemes_are_case_insensitive() {
    for (endpoint, allow_http) in [
        ("http://s3.example.invalid", "true"),
        ("HTTP://s3.example.invalid", "true"),
        ("hTTp://s3.example.invalid:9000/path @fixture", "true"),
        ("https://s3.example.invalid", "false"),
        ("HTTPS://s3.example.invalid", "false"),
        ("HtTpS://s3.example.invalid:9443?query=@fixture ", "false"),
        ("HtTpS://s3.example.invalid:9443#@fixture\t", "false"),
    ] {
        let builder = s3_builder(&from(&s3_env(endpoint)))
            .unwrap_or_else(|reason| panic!("{endpoint:?}: {reason}"));
        let configured = builder.get_config_value(&AmazonS3ConfigKey::Endpoint);
        assert_eq!(configured.as_deref(), Some(endpoint));
        assert_eq!(
            client_option(&builder, ClientConfigKey::AllowHttp),
            allow_http,
            "{endpoint:?} must decide allow_http on a case-INSENSITIVE \
             comparison (RFC 3986 §3.1), through the same match that \
             accepted it — two comparisons drift, and the drift is a \
             server that starts and then refuses every request"
        );
        // AND IT BUILDS. Without this the row is consistent with a
        // widening that only moved the refusal from `500`-per-request
        // to `build()` — still no startup message naming the endpoint,
        // which is the whole contract being repaired.
        let built = store_from(&from(&s3_env(endpoint)))
            .unwrap_or_else(|reason| panic!("{endpoint:?} was accepted, then: {reason}"));
        assert_eq!(built.dispatch_deadline, Some(STORE_DISPATCH_DEADLINE));
    }
}

/// **The three credential variables, including the two no other row
/// reaches.**
///
/// `AWS_SESSION_TOKEN` was never set by any test, the
/// zero-credentials instance-role path was never exercised, and
/// `.filter(|v| !v.is_empty())` treating `AWS_ACCESS_KEY_ID=""` as
/// ABSENT had no row at all — three untested branches on the path
/// that decides whether this server signs its requests with the
/// operator's key or falls through to the store's own provider
/// chain.
///
/// Read back off the builder for the same reason as the row above:
/// after `build()` there is nothing to read.
#[test]
fn credentials_are_read_by_name_and_an_empty_value_is_absent() {
    let endpoint = "https://s3.example.invalid";
    let key = AmazonS3ConfigKey::AccessKeyId;
    let secret = AmazonS3ConfigKey::SecretAccessKey;
    let token = AmazonS3ConfigKey::Token;

    // 1 — all three supplied. The session-token arm exists for
    // STS/instance-role deployments and had no coverage.
    let mut with_token = s3_env(endpoint);
    with_token.push((ENV_AWS_SESSION_TOKEN, "a-session-token"));
    let builder = s3_builder(&from(&with_token)).unwrap_or_else(|reason| panic!("{reason}"));
    assert_eq!(builder.get_config_value(&key).as_deref(), Some("an-id"));
    assert_eq!(
        builder.get_config_value(&secret).as_deref(),
        Some("a-secret")
    );
    assert_eq!(
        builder.get_config_value(&token).as_deref(),
        Some("a-session-token"),
        "AWS_SESSION_TOKEN is read BY NAME; a long-lived key pair has \
         none, which is why it is optional rather than required"
    );

    // 2 — a long-lived pair: the token stays unset rather than
    // becoming an empty string the store would sign with.
    let builder = s3_builder(&from(&s3_env(endpoint))).unwrap_or_else(|reason| panic!("{reason}"));
    assert_eq!(
        builder.get_config_value(&token),
        None,
        "an absent token must not become a present empty one"
    );

    // 3 — INSTANCE ROLE: none of the three supplied. Absent is not
    // an error; the store's own provider chain takes over, and a
    // refusal here would break every deployment that credentials
    // itself from the instance metadata service.
    let bare: Vec<(&str, &str)> = s3_env(endpoint)
        .into_iter()
        .filter(|(name, _)| *name != ENV_AWS_ACCESS_KEY_ID && *name != ENV_AWS_SECRET_ACCESS_KEY)
        .collect();
    let builder = s3_builder(&from(&bare))
        .unwrap_or_else(|reason| panic!("an instance-role deployment supplies none: {reason}"));
    for absent in [&key, &secret, &token] {
        assert_eq!(
            builder.get_config_value(absent),
            None,
            "{absent:?} must be left for the store's provider chain"
        );
    }

    // 4 — EMPTY IS ABSENT. `AWS_ACCESS_KEY_ID=""` is what an unset
    // variable expands to in a shell that exports it anyway, and
    // signing with an empty key id fails at the endpoint with an
    // authentication error rather than falling through to the
    // provider chain. `.filter(|v| !v.is_empty())` is what makes the
    // two the same state; nothing tested it.
    let mut emptied = s3_env(endpoint);
    for slot in &mut emptied {
        if slot.0 == ENV_AWS_ACCESS_KEY_ID || slot.0 == ENV_AWS_SECRET_ACCESS_KEY {
            slot.1 = "";
        }
    }
    emptied.push((ENV_AWS_SESSION_TOKEN, ""));
    let builder = s3_builder(&from(&emptied)).unwrap_or_else(|reason| panic!("{reason}"));
    for empty in [&key, &secret, &token] {
        assert_eq!(
            builder.get_config_value(empty),
            None,
            "{empty:?} set to the empty string must read as ABSENT, not as \
             a credential this server signs with"
        );
    }
}

/// **The `from_env()` sweep hazard, gated mechanically.**
///
/// `AmazonS3Builder::from_env()` reads the whole `AWS_*` /
/// `OBJECT_STORE_*` namespace, so an `AWS_ALLOW_HTTP=true` or an
/// `AWS_SKIP_SIGNATURE=true` left in a deploy environment for some
/// other tool would silently reconfigure this server's transport and
/// its request signing. Nothing about the STORE THAT COMES BACK
/// distinguishes a swept build from an explicit one, so no
/// behavioural row can catch a regression here — the source is the
/// only place the difference is visible.
///
/// The text scan counts `.with_client_options(` calls. It cannot detect
/// `.with_allow_http(..)` ordered before the replacement (which
/// discards it) or `.with_timeout(..)` set on a
/// `ClientOptions` value that is then dropped. The test
/// `the_endpoint_scheme_decides_allow_http_and_the_client_clock_is_set`
/// checks both effective settings through `AmazonS3ConfigKey::Client`. The
/// sweep table below stays a text scan because a swept builder and
/// an explicit one genuinely do read back identically.
#[test]
fn the_s3_builder_is_explicit_and_never_sweeps_the_environment() {
    const SOURCE: &str = include_str!("../config.rs");
    // The PRODUCTION half, comments stripped. Both exclusions are
    // load-bearing: this row's own banned-string table would match
    // itself, and so would the module docs that explain the hazard.
    let production: String = SOURCE
        .split("#[cfg(test)]")
        .next()
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");

    // Positive control FIRST: a gate that cannot tell "clean" from
    // "read nothing" is not a gate.
    assert!(
        production.contains("AmazonS3Builder::new()"),
        "this row did not read the code it is judging"
    );
    assert!(
        !production.contains("mod tests"),
        "the split kept the test module, so the table below matches itself"
    );

    for swept in [
        "AmazonS3Builder::from_env",
        "aws_skip_signature",
        "AWS_SKIP_SIGNATURE",
        "AWS_ALLOW_HTTP",
        // `ClientOptions` carries the transport half — timeouts,
        // proxies, certificate trust, `allow_http`. `with_config`
        // takes a `ClientConfigKey` and is the same widening as the
        // builder's; `from_env` does not exist on this type at
        // 0.14.1 (verified 2026-08-19: `src/client/mod.rs` contains
        // no `env::var` at all) and the row is here so a version
        // that adds one cannot arrive quietly.
        "ClientOptions::from_env",
        "with_config",
    ] {
        assert!(
            !production.contains(swept),
            "{swept:?} would let the ambient environment decide this \
             server's transport or its request signing"
        );
    }
    // And `allow_http` is derived from the endpoint, once, through
    // the comparison that validated it.
    assert_eq!(
        production.matches(".with_allow_http(").count(),
        1,
        "one site, or the derivation is not the only route"
    );
    assert!(production.contains(".with_allow_http(allow_http)"));
    assert_eq!(
        production.matches("fn scheme_allows_http").count(),
        1,
        "one derivation, so the flag and the startup refusal cannot \
         be decided by different comparisons"
    );
    assert!(
        !production.contains("starts_with(SCHEME_HTTP)")
            && !production.contains(r#"starts_with("http"#),
        "a case-SENSITIVE scheme comparison is the defect: RFC 3986 §3.1 \
         makes the scheme case-insensitive, `Url` lowercases it for the \
         store, and `HTTP://host` then reached the store as plaintext \
         with allow_http off"
    );

    // **The pinned client timeout, gated the same way and for the
    // same reason.** Nothing about the `Arc<dyn ObjectStore>` that
    // comes back says what its per-request clock is, so no
    // behavioural row in this crate can tell an inherited default
    // from a pinned value — the process test in
    // `tests/shipped_store_config.rs` is the behavioural half, and it
    // costs a thirty-second stall to run. This is the source half.
    assert!(
        production.contains(".with_timeout(STORE_CLIENT_TIMEOUT)"),
        "the store's own request clock must be SET here, not inherited: \
         at object_store 0.14.1's default it equals \
         STORE_DISPATCH_DEADLINE and the non-retried write paths then \
         render 500/internal where §5.10 wants \
         503/unavailable"
    );
    assert_eq!(
        production.matches(".with_client_options(").count(),
        1,
        "`AmazonS3Builder::with_client_options` replaces the builder's options wholesale, \
         so a second call would also replace `allow_http`"
    );
}

/// **The dispatch deadline owns the refusal token, and this is the arithmetic.**
///
/// The RELATION is gated at compile time by the `const _` next to
/// the constants — a build cannot produce an inverted pair. What
/// this row adds is the two FIGURES, so a change to either is a
/// deliberate edit here rather than a silent slide, and the
/// measurement that fixed them stays attached to a runnable thing.
#[test]
#[expect(
    clippy::duration_suboptimal_units,
    reason = "the two figures are pinned in the SAME unit, which is the \
              whole readability of the pair"
)]
fn the_store_clients_clock_sits_above_the_dispatch_deadline() {
    assert_eq!(STORE_DISPATCH_DEADLINE, Duration::from_secs(30));
    assert_eq!(STORE_CLIENT_TIMEOUT, Duration::from_secs(60));
    assert!(
        STORE_CLIENT_TIMEOUT > STORE_DISPATCH_DEADLINE,
        "below the deadline the store's own clock decides the wire \
         status instead of ours, and on the non-retried write paths \
         that status is 500/internal"
    );
}

// ------------------------------------------------ the store never follows a redirect

/// Which of two futures finished first, polled in one task (the crate bans
/// `tokio::spawn`, and a fixed poll order keeps the witness deterministic).
enum First<L, R> {
    Left(L),
    Right(R),
}

async fn first<L: std::future::Future, R: std::future::Future>(
    left: L,
    right: R,
) -> First<L::Output, R::Output> {
    use std::task::Poll;
    let mut left = std::pin::pin!(left);
    let mut right = std::pin::pin!(right);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = left.as_mut().poll(cx) {
            return Poll::Ready(First::Left(v));
        }
        if let Poll::Ready(v) = right.as_mut().poll(cx) {
            return Poll::Ready(First::Right(v));
        }
        Poll::Pending
    })
    .await
}

/// Polls both futures to completion in one task, `left` first each time.
pub(crate) async fn both<L: std::future::Future, R: std::future::Future>(
    left: L,
    right: R,
) -> (L::Output, R::Output) {
    use std::task::Poll;
    let mut left = std::pin::pin!(left);
    let mut right = std::pin::pin!(right);
    let (mut l, mut r) = (None, None);
    std::future::poll_fn(|cx| {
        if l.is_none()
            && let Poll::Ready(v) = left.as_mut().poll(cx)
        {
            l = Some(v);
        }
        if r.is_none()
            && let Poll::Ready(v) = right.as_mut().poll(cx)
        {
            r = Some(v);
        }
        match (l.take(), r.take()) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            (a, b) => {
                l = a;
                r = b;
                Poll::Pending
            }
        }
    })
    .await
}

/// The whole exchange must finish inside this, or the row FAILS: a hang is
/// never read as "did not follow".
const WITNESS_BOUND: Duration = Duration::from_secs(20);

/// Reads one HTTP/1.1 request head (bounded), lowercased for header matching.
///
/// It stops at 64 KiB, at end of stream or at a read error, and returns what
/// arrived: the exchange's own assertions judge an incomplete head.
async fn request_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut head = Vec::new();
    let _stop = read_http_head(stream, &mut head, Some(64 * 1024)).await;
    String::from_utf8_lossy(&head).to_lowercase()
}

/// Connects a client to a fresh loopback listener and returns both ends.
async fn connected_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let client = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (server, _) = listener.accept().await.expect("accept");
    (client, server)
}

/// An unterminated head stops at the 64 KiB cap while the peer keeps the
/// connection open, so a flood cannot stall a fixture, and the bytes after the
/// cap stay unread on the connection.
#[tokio::test]
async fn request_head_stops_at_its_byte_cap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const SENTINEL: &[u8; 16] = b"0123456789abcdef";
    let (mut client, mut server) = connected_pair().await;
    let mut flood = vec![b'A'; 64 * 1024];
    flood.extend_from_slice(SENTINEL);
    let exchange = async {
        let write = async { client.write_all(&flood).await.expect("write the flood") };
        let ((), head) = both(write, request_head(&mut server)).await;
        client
            .shutdown()
            .await
            .expect("shut down the client's write half");
        let mut rest = Vec::new();
        server
            .read_to_end(&mut rest)
            .await
            .expect("read the bytes after the cap");
        (head, rest)
    };
    let (head, rest) = tokio::time::timeout(WITNESS_BOUND, exchange)
        .await
        .unwrap_or_else(|_| panic!("the capped exchange did not finish in {WITNESS_BOUND:?}"));
    assert_eq!(head.len(), 64 * 1024);
    assert!(head.bytes().all(|byte| byte == b'a'), "{head:?}");
    assert_eq!(rest, SENTINEL);
}

/// End of stream before the blank line returns the partial head, lowercased.
#[tokio::test]
async fn request_head_returns_a_partial_head_at_end_of_stream() {
    use tokio::io::AsyncWriteExt;
    let (mut client, mut server) = connected_pair().await;
    client
        .write_all(b"GET /X HTTP/1.1\r\nHost: Example\r\n")
        .await
        .expect("write");
    client.shutdown().await.expect("shutdown");
    let head = tokio::time::timeout(WITNESS_BOUND, request_head(&mut server))
        .await
        .expect("request_head did not return at end of stream");
    assert_eq!(head, "get /x http/1.1\r\nhost: example\r\n");
}

/// A terminated head stops at its blank line and leaves the body on the
/// connection.
#[tokio::test]
async fn request_head_leaves_the_body_unread() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut client, mut server) = connected_pair().await;
    client
        .write_all(b"PUT /X HTTP/1.1\r\nContent-Length: 4\r\n\r\nBODY")
        .await
        .expect("write");
    client.shutdown().await.expect("shutdown");
    let head = tokio::time::timeout(WITNESS_BOUND, request_head(&mut server))
        .await
        .expect("request_head did not return at the blank line");
    assert_eq!(head, "put /x http/1.1\r\ncontent-length: 4\r\n\r\n");
    let mut body = Vec::new();
    server.read_to_end(&mut body).await.expect("read the body");
    assert_eq!(body, b"BODY");
}

#[derive(Debug, PartialEq, Eq)]
enum Redirected {
    /// The redirect target was contacted.
    Followed,
    /// The GET returned without contacting the target.
    Returned { failed: bool },
}

/// The server's `s3:` environment against a local endpoint, signed with a
/// session token: what the deployed path holds.
fn signed_env(endpoint: &str) -> impl Fn(&str) -> Option<String> + use<> {
    let pairs: Vec<_> = s3_env::store_settings(endpoint)
        .into_iter()
        .chain([
            (ENV_AWS_ACCESS_KEY_ID, "AKIDEXAMPLE"),
            (ENV_AWS_SECRET_ACCESS_KEY, "secret"),
            (ENV_AWS_SESSION_TOKEN, "session-token"),
        ])
        .collect();
    from(&pairs)
}

#[derive(Clone, Copy, Debug)]
enum StoreMode {
    Plain,
    Shielded,
}

impl StoreMode {
    const BOTH: [Self; 2] = [Self::Plain, Self::Shielded];

    fn signed_store(
        self,
        addr: std::net::SocketAddr,
    ) -> std::sync::Arc<dyn object_store::ObjectStore> {
        let get = signed_env(&format!("http://{addr}"));
        match self {
            Self::Plain => store_from(&get),
            Self::Shielded => super::shield::store_from(&get),
        }
        .unwrap_or_else(|reason| panic!("{self:?}: {reason}"))
        .store
    }
}

/// One GET through the selected server store constructor, against stub A answering
/// `status` with a `Location` naming stub B, or A itself for a same-origin
/// redirect. Returns A's view of the request and what the store did. A follow
/// is checked FIRST each poll, so a follow that then fails still reads as a
/// follow; and B's backlog is checked after, whatever that race saw.
async fn get_redirected(mode: StoreMode, status: u16, same_origin: bool) -> (String, Redirected) {
    use tokio::io::AsyncWriteExt;
    let a = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a");
    let b = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind b");
    let a_addr = a.local_addr().expect("a addr");
    let target = if same_origin {
        a_addr
    } else {
        b.local_addr().expect("b addr")
    };
    let store = mode.signed_store(a_addr);
    // A same-origin follow arrives as a SECOND connection to A; A reports it
    // here so the store side ends instead of waiting on an answer.
    let (followed_tx, followed_rx) = tokio::sync::oneshot::channel::<()>();
    // The store side reports it has returned, so A stops waiting for a follow.
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_a = async {
        let (mut stream, _) = a.accept().await.expect("accept on a");
        let head = request_head(&mut stream).await;
        let reply = format!(
            "HTTP/1.1 {status} Redirect\r\nLocation: http://{target}/granary/elsewhere\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(reply.as_bytes()).await.expect("reply");
        if same_origin && let First::Left(_) = first(a.accept(), done_rx).await {
            let _ = followed_tx.send(());
        }
        head
    };
    let followed = async {
        let reported = async {
            if followed_rx.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        let _ = first(b.accept(), reported).await;
    };
    let path = object_store::path::Path::from("x");
    let get = async {
        let outcome = match first(followed, object_store::ObjectStoreExt::get(&*store, &path)).await
        {
            First::Left(()) => Redirected::Followed,
            First::Right(outcome) => Redirected::Returned {
                failed: outcome.is_err(),
            },
        };
        let _ = done_tx.send(());
        outcome
    };
    let (head, outcome) = tokio::time::timeout(WITNESS_BOUND, both(serve_a, get))
        .await
        .unwrap_or_else(|_| {
            panic!("{mode:?} {status}: the exchange did not finish in {WITNESS_BOUND:?}")
        });
    // A connection already in B's backlog is only seen once the reactor has
    // delivered B's readiness, which a zero wait does not give it time to do.
    let b_touched = tokio::time::timeout(Duration::from_millis(100), b.accept())
        .await
        .is_ok();
    let outcome = if b_touched {
        Redirected::Followed
    } else {
        outcome
    };
    (head, outcome)
}

/// A signed store request answered with any redirect status fails, and the
/// target is never contacted: the session token stays with the endpoint the
/// operator configured.
#[tokio::test]
async fn the_store_never_follows_a_redirect_and_never_contacts_the_target() {
    for mode in StoreMode::BOTH {
        for status in [301_u16, 302, 303, 307, 308] {
            let (head, outcome) = get_redirected(mode, status, false).await;
            assert!(
                head.starts_with("get /granary/x"),
                "{mode:?} {status}: not the GET: {head}"
            );
            assert!(
                head.contains("x-amz-security-token: session-token"),
                "{mode:?} {status}: the request was not signed with the session token: {head}"
            );
            assert_eq!(
                outcome,
                Redirected::Returned { failed: true },
                "{mode:?} {status}"
            );
        }
    }
}

/// The policy is "never", not "never across origins".
#[tokio::test]
async fn the_store_does_not_follow_a_same_origin_redirect_either() {
    for mode in StoreMode::BOTH {
        let (_, outcome) = get_redirected(mode, 307, true).await;
        assert_eq!(outcome, Redirected::Returned { failed: true }, "{mode:?}");
    }
}

/// The control for the two rows above: an ordinary signed GET through the same
/// configuration still returns its body, so a connector that broke every
/// request cannot pass them.
#[tokio::test]
async fn an_ordinary_store_get_still_succeeds() {
    for mode in StoreMode::BOTH {
        assert_ordinary_store_get(mode).await;
    }
}

async fn assert_ordinary_store_get(mode: StoreMode) {
    use tokio::io::AsyncWriteExt;
    let a = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = a.local_addr().expect("addr");
    let store = mode.signed_store(addr);
    let serve = async {
        let (mut stream, _) = a.accept().await.expect("accept");
        let head = request_head(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nLast-Modified: \
                  Mon, 01 Jan 2024 00:00:00 GMT\r\nETag: \"e\"\r\nConnection: close\r\n\r\nhello",
            )
            .await
            .expect("reply");
        head
    };
    let path = object_store::path::Path::from("x");
    let get = async {
        match object_store::ObjectStoreExt::get(&*store, &path).await {
            Ok(r) => r
                .bytes()
                .await
                .map(|b| b.to_vec())
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        }
    };
    let (head, body) = tokio::time::timeout(WITNESS_BOUND, both(serve, get))
        .await
        .unwrap_or_else(|_| panic!("{mode:?}: the exchange did not finish in {WITNESS_BOUND:?}"));
    assert_eq!(body.as_deref(), Ok(&b"hello"[..]), "{mode:?}: {head}");
    assert!(
        head.contains("x-amz-security-token: session-token"),
        "{mode:?}: {head}"
    );
}

/// With no static credentials the store takes instance credentials, and
/// `build()` connects a second client for the metadata endpoint with that
/// endpoint's own overrides of the server's options. Both pass the connector,
/// or startup would refuse: `connect` runs inside `build()`.
#[test]
fn the_server_options_and_their_metadata_overrides_pass_the_connector_at_startup() {
    for endpoint in ["https://s3.example.invalid", "http://127.0.0.1:9"] {
        let pairs: Vec<(&str, &str)> = s3_env(endpoint)
            .into_iter()
            .filter(|(k, _)| *k != ENV_AWS_ACCESS_KEY_ID && *k != ENV_AWS_SECRET_ACCESS_KEY)
            .collect();
        if let Err(reason) = store_from(&from(&pairs)) {
            panic!("{endpoint}: {reason}");
        }
    }
}

/// The S3 form reports the ambient proxy variables it ignores, by name, for
/// startup to log; the memory form makes no network call and reports none.
#[test]
fn the_s3_form_reports_ignored_ambient_proxy_variables_by_name() {
    let mut pairs = s3_env("https://s3.example.invalid");
    pairs.push(("HTTPS_PROXY", "http://user:secret@proxy.invalid:3128"));
    pairs.push(("no_proxy", "169.254.169.254"));
    let config = store_from(&from(&pairs)).unwrap_or_else(|reason| panic!("{reason}"));
    assert_eq!(config.ignored_proxy_variables, ["HTTPS_PROXY"]);
    let memory = store_from(&from(&[
        (ENV_STORE, STORE_MEMORY),
        ("HTTP_PROXY", "http://p"),
    ]))
    .unwrap_or_else(|reason| panic!("{reason}"));
    assert!(memory.ignored_proxy_variables.is_empty());
}
