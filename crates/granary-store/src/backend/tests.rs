// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::backend` — the `object_store` adapters and
//! `RootStore` CAS implementation: bin/metadata round-trips, the
//! numbered-root layout, and the allocation-clamp behaviour that is
//! otherwise unobservable end-to-end.
//!
//! Out-of-line: `granary-store`'s non-test artifact has
//! workspace consumers (`granary-client`, `granary-server`,
//! `granary-sim`), so the module's own tests move out of
//! the parent file while it keeps its path and declares
//! `#[cfg(test)] mod tests;` — the sibling-directory form.

use std::collections::{BTreeMap, VecDeque};
use std::error::Error as _;
use std::fmt::Write as _;
use std::future::{Future as _, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpRequest, HttpResponse, HttpService,
};
use object_store::list::PaginatedListResult;
use object_store::{ClientOptions, Extensions, ListResult, RetryConfig};

use super::*;
use std::net::SocketAddr;
use tokio::io::BufReader;
use tokio::net::{TcpListener, TcpStream};

#[path = "../../tests/common/stalled_resolver.rs"]
mod stalled_resolver;

/// A real reqwest connect timeout arrives as Timeout with an unopened connection.
#[tokio::test(start_paused = true)]
async fn create_once_classifies_reqwest_connect_timeout_as_unopened() {
    let resolver = stalled_resolver::StalledResolver::default();
    let builder = AmazonS3Builder::new()
        .with_endpoint("https://fixture.invalid")
        .with_bucket_name("scratch")
        .with_skip_signature(true);
    let client = build_create_client(builder, resolver.clone()).unwrap();
    let result = create_once(&client, &StorePath::from("key"), PutPayload::default()).await;
    assert_eq!(resolver.lookup_count(), 1, "{result:?}");
    assert!(matches!(result, CreateOutcome::Unopened(_)), "{result:?}");
}

/// Refuses address fragments and requires both endpoint parsers to accept the setting.
#[test]
fn create_client_refuses_fragments_in_address_settings() {
    use object_store::aws::AmazonS3ConfigKey::{Bucket, Endpoint, Region, S3Endpoint};

    let builder = AmazonS3Builder::new()
        .with_bucket_name("scratch")
        .with_skip_signature(true);
    assert!(CreateClient::new(builder.clone()).is_ok());
    for (key, value) in [
        (Bucket, "scratch/fixed#"),
        (Endpoint, "https://fixture.invalid/fixed#"),
        (Region, "us-west-2/fixed#"),
        (S3Endpoint, "https://fixture.invalid/fixed#"),
    ] {
        let error = CreateClient::new(builder.clone().with_config(key, value)).expect_err(value);
        assert!(error.to_string().contains("address setting"), "{error:?}");
    }
    for key in [Endpoint, S3Endpoint] {
        for value in [
            "https://fixture.invalid:99999",
            "https://fixture.invalid/gateway v1",
            "https://%66ixture.invalid",
            "foo:bar",
        ] {
            let Err(error) = CreateClient::new(builder.clone().with_config(key, value)) else {
                panic!("{key:?}: {value} was accepted");
            };
            assert!(error.to_string().contains("address setting"), "{error:?}");
        }
        for value in ["https://fixture.invalid:443/", "http://127.0.0.1:9000"] {
            CreateClient::new(
                builder
                    .clone()
                    .with_allow_http(true)
                    .with_config(key, value),
            )
            .unwrap_or_else(|error| panic!("{key:?} = {value}: {error}"));
        }
    }
}

/// A caller's default headers cannot change the conditional PUT into a different operation.
#[test]
fn create_client_refuses_nonempty_default_headers() {
    use object_store::ClientOptions;
    use object_store::client::ReqwestConnector;
    use reqwest::header::HeaderMap;

    let builder = AmazonS3Builder::new()
        .with_http_connector(ReqwestConnector::default())
        .with_bucket_name("scratch")
        .with_skip_signature(true);
    let mut headers = HeaderMap::new();
    let empty = ClientOptions::default().with_default_headers(headers.clone());
    assert!(CreateClient::new(builder.clone().with_client_options(empty)).is_ok());

    headers.insert("x-amz-copy-source", "/scratch/source".parse().unwrap());
    let supplied = ClientOptions::default().with_default_headers(headers);
    let error = CreateClient::new(builder.with_client_options(supplied)).unwrap_err();
    assert!(
        error.to_string().contains("default request headers"),
        "{error:?}"
    );
}

/// Reads a complete conditional PUT from a scripted loopback connection.
async fn read_create_request(
    stream: &mut BufReader<TcpStream>,
    peer: SocketAddr,
    calls: &Mutex<Vec<(String, SocketAddr)>>,
) -> Option<(String, [u8; 7])> {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};

    let mut line = String::new();
    if stream.read_line(&mut line).await.unwrap() == 0 {
        return None;
    }
    let mut parts = line.split_ascii_whitespace();
    let method = parts.next();
    let path = parts.next().unwrap().to_owned();
    // Record the target even if a redirect changed the method to GET.
    calls.lock().unwrap().push((path.clone(), peer));
    assert_eq!(method, Some("PUT"), "{line:?}");
    assert_eq!(parts.next(), Some("HTTP/1.1"));

    let mut condition = None;
    let mut length = None;
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.eq_ignore_ascii_case("if-none-match") {
            assert!(condition.replace(value.trim().to_owned()).is_none());
        }
        if name.eq_ignore_ascii_case("content-length") {
            assert!(length.replace(value.trim().to_owned()).is_none());
        }
        assert!(!name.eq_ignore_ascii_case("if-match"));
    }
    assert_eq!(condition.as_deref(), Some("*"));
    assert_eq!(length.as_deref(), Some("7"));
    let mut body = [0; 7];
    stream.read_exact(&mut body).await.unwrap();
    Some((path, body))
}

/// Serves scripted PUT replies, keeping the first committed body across resends.
async fn serve_create_connection(
    stream: TcpStream,
    peer: SocketAddr,
    calls: &Mutex<Vec<(String, SocketAddr)>>,
    committed: &Mutex<Option<[u8; 7]>>,
) {
    use tokio::io::AsyncWriteExt as _;

    let mut stream = BufReader::new(stream);
    while let Some((path, body)) = read_create_request(&mut stream, peer, calls).await {
        assert_eq!(&body, b"fixture");
        let status = match path.as_str() {
            "/scratch/tests/commit" => {
                let mut slot = committed.lock().unwrap();
                if slot.is_some() {
                    "412 Precondition Failed\r\n"
                } else {
                    *slot = Some(body);
                    "500 Internal Server Error\r\n"
                }
            }
            "/scratch/tests/redirect" => "302 Found\r\nLocation: /scratch/tests/other\r\n",
            "/scratch/tests/see-other" => "303 See Other\r\nLocation: /scratch/tests/other\r\n",
            "/scratch/tests/lost" => "",
            "/scratch/tests/first" | "/scratch/tests/second" => "200 OK\r\nETag: \"e\"\r\n",
            "/scratch/tests/body-401" => "401 Unauthorized\r\n",
            "/scratch/tests/body-403"
            | "/scratch/tests/large-403"
            | "/scratch/tests/invalid-403"
            | "/scratch/tests/split-403" => "403 Forbidden\r\n",
            "/scratch/tests/body-404" => "404 Not Found\r\n",
            "/scratch/tests/body-409" | "/scratch/tests/large-409" => "409 Conflict\r\n",
            "/scratch/tests/body-412" | "/scratch/tests/large-412" => "412 Precondition Failed\r\n",
            "/scratch/tests/large-500" => "500 Internal Server Error\r\n",
            "/scratch/tests/body-503"
            | "/scratch/tests/cap-503"
            | "/scratch/tests/stall-503"
            | "/scratch/tests/chunked-503" => "503 Service Unavailable\r\n",
            _ => panic!("unexpected request path {path}"),
        };
        if status.is_empty() {
            return;
        }
        if path == "/scratch/tests/chunked-503" {
            let bytes = vec![b'x'; 65_537];
            let mut response = format!(
                "HTTP/1.1 {status}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                bytes.len()
            )
            .into_bytes();
            response.extend(bytes);
            response.extend_from_slice(b"\r\n");
            // Keep the connection open without a terminating chunk.
            stream.write_all(&response).await.unwrap();
            continue;
        }
        let truncated = path.starts_with("/scratch/tests/body-");
        let oversized = path.starts_with("/scratch/tests/large-");
        let (length, bytes) = match path.as_str() {
            "/scratch/tests/invalid-403" => (1, vec![0xff]),
            "/scratch/tests/split-403" => {
                let mut bytes = vec![b'x'; 65_535];
                bytes.extend_from_slice("é".as_bytes());
                (bytes.len(), bytes)
            }
            "/scratch/tests/cap-503" => (65_537, vec![b'x'; 65_536]),
            "/scratch/tests/stall-503" => (2, vec![b'x']),
            _ if oversized => (65_537, vec![b'x'; 65_537]),
            _ => (usize::from(truncated), Vec::new()),
        };
        let mut response =
            format!("HTTP/1.1 {status}Content-Length: {length}\r\n\r\n").into_bytes();
        response.extend(bytes);
        stream.write_all(&response).await.unwrap();
        if truncated || path == "/scratch/tests/cap-503" {
            return;
        }
    }
}

/// Checks one-send creates and classifies status even when error diagnostics cannot be read.
#[expect(
    clippy::disallowed_methods,
    reason = "serves real loopback connections outside the simulator"
)]
#[expect(
    clippy::too_many_lines,
    reason = "keeps the scripted requests, socket counts and expected outcomes together"
)]
#[tokio::test]
async fn create_once_through_production_connector() {
    use object_store::ClientConfigKey;
    use object_store::aws::{AmazonS3ConfigKey, S3ConditionalPut};
    use object_store::client::ReqwestConnector;
    use std::pin::pin;
    use tokio::task::JoinSet;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let client = CreateClient::new(
        AmazonS3Builder::new()
            .with_http_connector(ReqwestConnector::default())
            .with_endpoint(endpoint)
            .with_client_options(
                ClientOptions::default()
                    .with_allow_http(true)
                    .with_timeout(Duration::from_secs(2)),
            )
            .with_bucket_name("scratch")
            .with_skip_signature(true)
            .with_conditional_put(S3ConditionalPut::Disabled)
            .with_config(
                AmazonS3ConfigKey::Client(ClientConfigKey::PoolMaxIdlePerHost),
                "5",
            )
            .with_retry(RetryConfig {
                max_retries: 1,
                ..Default::default()
            }),
    )
    .unwrap();

    let calls = Arc::new(Mutex::new(Vec::new()));
    let committed = Arc::new(Mutex::new(None));
    let mut connections = JoinSet::new();
    let mut serve = pin!(async {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let calls = Arc::clone(&calls);
            let committed = Arc::clone(&committed);
            connections.spawn(async move {
                serve_create_connection(stream, peer, &calls, &committed).await;
            });
            while let Some(result) = connections.try_join_next() {
                result.unwrap();
            }
        }
    });
    let regular = ["commit", "lost", "redirect", "see-other", "first", "second"];
    let truncated = ["body-401", "body-403", "body-404", "body-409", "body-412"];
    let oversized = ["large-403", "large-409", "large-412", "large-500"];
    let error_bodies = [
        "body-503",
        "invalid-403",
        "cap-503",
        "stall-503",
        "split-403",
        "chunked-503",
    ];
    let keys = regular
        .into_iter()
        .chain(truncated)
        .chain(oversized)
        .chain(error_bodies);
    let mut create = pin!(async {
        let mut results = Vec::new();
        for key in keys.clone() {
            let path = StorePath::from(format!("tests/{key}"));
            results.push(create_once(&client, &path, PutPayload::from_static(b"fixture")).await);
        }
        results
    });
    let results = tokio::time::timeout(
        Duration::from_secs(10),
        poll_fn(|cx| {
            let _ = serve.as_mut().poll(cx);
            create.as_mut().poll(cx)
        }),
    )
    .await
    .expect("scripted S3 creates timed out");

    assert_eq!(*committed.lock().unwrap(), Some(*b"fixture"));
    let calls = calls.lock().unwrap();
    assert!(
        calls
            .iter()
            .map(|(path, _)| path.strip_prefix("/scratch/tests/"))
            .eq(keys.clone().map(Some)),
        "{calls:?}"
    );
    let peers: std::collections::BTreeSet<_> = calls.iter().map(|(_, peer)| peer).collect();
    assert_eq!(
        peers.len(),
        calls.len(),
        "each create needs a fresh connection: {calls:?}"
    );
    let (results, error_bodies) =
        results.split_at(regular.len() + truncated.len() + oversized.len());
    assert!(
        matches!(
            results,
            [
                CreateOutcome::Unknown(_),
                CreateOutcome::Unknown(_),
                CreateOutcome::Unknown(_),
                CreateOutcome::Unknown(_),
                CreateOutcome::Created(_),
                CreateOutcome::Created(_),
                CreateOutcome::Failed(StoreError::Generic { .. }),
                CreateOutcome::Failed(StoreError::Generic { .. }),
                CreateOutcome::Failed(StoreError::Generic { .. }),
                CreateOutcome::Conflict(StoreError::Generic { .. }),
                CreateOutcome::Occupied,
                CreateOutcome::Failed(StoreError::PermissionDenied { .. }),
                CreateOutcome::Conflict(StoreError::AlreadyExists { .. }),
                CreateOutcome::Occupied,
                CreateOutcome::Unknown(StoreError::Generic { .. }),
            ]
        ),
        "{results:?}"
    );
    let [
        CreateOutcome::Unknown(truncated),
        CreateOutcome::Failed(invalid),
        CreateOutcome::Unknown(at_cap),
        CreateOutcome::Unknown(stalled),
        CreateOutcome::Failed(split),
        CreateOutcome::Unknown(chunked),
    ] = error_bodies
    else {
        panic!("unexpected outcomes for error bodies: {error_bodies:?}");
    };
    assert!(http_error(truncated).is_some(), "{truncated:?}");
    assert_eq!(http_error(invalid).unwrap().kind(), HttpErrorKind::Decode);
    assert!(http_error(at_cap).is_none(), "{at_cap:?}");
    let stalled = http_error(stalled).unwrap();
    assert_eq!(stalled.kind(), HttpErrorKind::Timeout);
    assert!(!connection_unopened(stalled), "{stalled:?}");
    assert!(
        matches!(split, StoreError::PermissionDenied { .. }),
        "{split:?}"
    );
    assert!(http_error(chunked).is_none(), "{chunked:?}");
}

/// Checks the allocation clamp directly because the returned bytes hide the reservation.
/// Bounded object reads already constrain the hint: `get_bounded` through its
/// size gate, `read_hint` by passing the cap, and `get_bin_range` through
/// `range_alloc_hint`. The HTTP diagnostic reader can pass a declared length
/// above the cap and relies on `alloc_hint` to bound that reservation.
///
/// The hint `get_bin_range` chooses is a different property — that
/// one asks which number the caller picked, this one asks what
/// happens if it picks a bad one — and it is pinned by value too,
/// in `range_alloc_hint_never_exceeds_one_frame` below, because a
/// read hides it: a body that does not match its declared extent is
/// refused, and `get_bin_range` shrinks a matching body's buffer
/// toward its length before returning it.
#[test]
fn alloc_hint_never_exceeds_the_cap() {
    // An advertised length far above the cap must not size a buffer.
    assert_eq!(alloc_hint(1_000_000, 64), 64);
    assert_eq!(alloc_hint(u64::MAX, 64), 64);
    // Under the cap, the advertisement is used as-is: clamping
    // upward instead would allocate the cap for every small object.
    assert_eq!(alloc_hint(10, 64), 10);
    assert_eq!(alloc_hint(64, 64), 64);
    assert_eq!(alloc_hint(0, 64), 0);
}

/// The ranged read's allocation proposal, pinned here by value: a
/// response whose body does not match its declared extent — a huge
/// declared extent over a tiny body — is refused, a matching body's
/// buffer is shrunk toward its length, and the buffer this number sizes
/// is reserved before the refusal can run. So the number is hard to see
/// through a read and load-bearing anyway.
#[test]
fn range_alloc_hint_never_exceeds_one_frame() {
    // The whole point: a legal but enormous extent must not name the
    // allocation.
    assert_eq!(range_alloc_hint(BIN_MAX_BYTES), u64::from(FRAME_COMP_MAX));
    assert_eq!(range_alloc_hint(u64::MAX), u64::from(FRAME_COMP_MAX));
    // At and under a frame, the extent is used as-is — clamping
    // upward would reserve a frame for every small range read.
    assert_eq!(
        range_alloc_hint(u64::from(FRAME_COMP_MAX)),
        u64::from(FRAME_COMP_MAX)
    );
    assert_eq!(range_alloc_hint(100), 100);
    assert_eq!(range_alloc_hint(0), 0);
}

/// An empty token is treated as no cached token at all, so no
/// `If-None-Match` is sent — see `conditional_token`'s doc comment
/// for why this must be pinned here rather than through
/// `RootStore::read_hint`'s end-to-end behaviour.
#[test]
fn conditional_token_treats_empty_as_absent() {
    assert_eq!(conditional_token(None), None);
    assert_eq!(conditional_token(Some(&HintToken(String::new()))), None);
    assert_eq!(
        conditional_token(Some(&HintToken("etag-1".to_owned()))),
        Some("etag-1")
    );
}

/// `listed_root_seq` reads a LISTED key, which comes from the bucket and
/// so from whoever can write it. It answers a seq only for a canonical
/// 20-digit name directly below the prefix, and never 0 or `u64::MAX`.
#[test]
fn listed_root_seq_accepts_only_a_canonical_name_one_level_below_the_prefix() {
    let prefix = StorePath::from("root/vol");
    let seq = |location: &str| listed_root_seq(&prefix, &StorePath::from(location));

    assert_eq!(seq("root/vol/00000000000000000001"), Some(1));
    assert_eq!(seq("root/vol/18446744073709551614"), Some(u64::MAX - 1));

    // Seq 0 cannot decode as a root, and u64::MAX is reserved.
    assert_eq!(seq("root/vol/00000000000000000000"), None);
    assert_eq!(seq("root/vol/18446744073709551615"), None);
    // Twenty nines overflow a u64.
    assert_eq!(seq("root/vol/99999999999999999999"), None);
    // Not 20 digits, or not digits at all.
    assert_eq!(seq("root/vol/1"), None);
    assert_eq!(seq("root/vol/000000000000000000001"), None);
    assert_eq!(seq("root/vol/+0000000000000000001"), None);
    assert_eq!(seq("root/vol/CURRENT"), None);
    // Deeper than one component, the prefix itself, and another prefix.
    assert_eq!(seq("root/vol/junk/00000000000000000099"), None);
    // A canonical first component does not admit a second one below it.
    assert_eq!(seq("root/vol/00000000000000000099/junk"), None);
    assert_eq!(seq("root/vol"), None);
    assert_eq!(seq("root/volume/00000000000000000001"), None);
    assert_eq!(seq("root/other/00000000000000000001"), None);
}

/// In-memory scripted paginated list backend that records every request.
#[derive(Debug)]
pub(super) struct ScriptedListStore {
    pub(super) calls: Mutex<Vec<(Option<String>, PaginatedListOptions)>>,
    responses: Mutex<VecDeque<object_store::Result<PaginatedListResult>>>,
}

impl ScriptedListStore {
    /// Creates a store that answers `list_paginated` calls from `responses` in FIFO order.
    pub(super) fn new(responses: Vec<object_store::Result<PaginatedListResult>>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }

    /// Returns the number of `list_paginated` calls made so far.
    pub(super) fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl PaginatedListStore for ScriptedListStore {
    fn list_paginated<'a, 'b, 'f>(
        &'a self,
        prefix: Option<&'b str>,
        opts: PaginatedListOptions,
    ) -> Pin<
        Box<
            dyn std::future::Future<Output = object_store::Result<PaginatedListResult>> + Send + 'f,
        >,
    >
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        self.calls
            .lock()
            .unwrap()
            .push((prefix.map(str::to_owned), opts));
        let next = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected list_paginated call");
        Box::pin(std::future::ready(next))
    }
}

/// Builds deterministic [`ObjectMeta`] for a listed path.
#[expect(
    clippy::default_trait_access,
    reason = "chrono::DateTime is not a direct dependency of granary-store"
)]
fn meta(location: impl Into<StorePath>) -> ObjectMeta {
    ObjectMeta {
        location: location.into(),
        last_modified: Default::default(),
        size: 1,
        e_tag: Some("\"e\"".to_owned()),
        version: None,
    }
}

/// Builds a [`PaginatedListResult`] from object keys, common prefixes, and an optional token.
pub(super) fn page(keys: &[&str], common: &[&str], token: Option<&str>) -> PaginatedListResult {
    PaginatedListResult {
        result: ListResult {
            common_prefixes: common.iter().map(|p| StorePath::from(*p)).collect(),
            objects: keys.iter().map(|k| meta(*k)).collect(),
            extensions: Extensions::default(),
        },
        page_token: token.map(str::to_owned),
    }
}

/// Asserts that `result` is [`ListPageError::Refused`] containing `expected_reason`.
#[track_caller]
fn assert_refused(result: Result<ListPage, ListPageError>, expected_reason: &str) {
    let err = result.unwrap_err();
    assert!(
        matches!(err, ListPageError::Refused(msg) if msg.contains(expected_reason)),
        "expected {expected_reason}, got {err:?}"
    );
}

/// Produces a validated [`ListCursor`] for tests that resume a listing.
async fn cursor_for(prefix: &StorePath, key: &str, max_keys: usize, token: &str) -> ListCursor {
    let source = ScriptedListStore::new(vec![Ok(page(&[key], &[], Some(token)))]);
    list_prefix_page(&source, prefix, max_keys, None)
        .await
        .unwrap()
        .next_cursor()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn list_prefix_page_rejects_invalid_arguments_before_io() {
    let prefix = StorePath::from("scope/a");
    let cursor_a = cursor_for(&prefix, "scope/a/0000000000000000", 1, "tok-a").await;

    let store = ScriptedListStore::new(vec![]);
    // `StorePath::from` drops outer slashes, but `join` can leave empty segments.
    for (bad, spelling) in [
        (StorePath::from(""), ""),
        (StorePath::from("/"), ""),
        (prefix.clone().join(""), "scope/a/"),
        (prefix.clone().join("").join("b"), "scope/a//b"),
    ] {
        assert_eq!(bad.as_ref(), spelling);
        assert!(matches!(
            list_prefix_page(&store, &bad, 1, None).await,
            Err(ListPageError::Invalid(m)) if m.contains("empty segment")
        ));
    }
    assert!(matches!(
        list_prefix_page(&store, &prefix, 0, None).await,
        Err(ListPageError::Invalid(m)) if m.contains("max_keys")
    ));
    assert!(matches!(
        list_prefix_page(&store, &prefix, 1001, None).await,
        Err(ListPageError::Invalid(m)) if m.contains("max_keys")
    ));
    assert!(matches!(
        list_prefix_page(&store, &StorePath::from("scope/b"), 1, Some(&cursor_a)).await,
        Err(ListPageError::Invalid(m)) if m.contains("prefix")
    ));
    assert!(matches!(
        list_prefix_page(&store, &prefix, 2, Some(&cursor_a)).await,
        Err(ListPageError::Invalid(m)) if m.contains("max_keys")
    ));
    assert_eq!(store.call_count(), 0);

    // Limits at 1 and at 1000 are accepted, including a full page of 1000 names.
    let at_min = ScriptedListStore::new(vec![Ok(page(&[], &[], None))]);
    let empty_page = list_prefix_page(&at_min, &prefix, 1, None).await.unwrap();
    assert!(empty_page.objects().is_empty());
    assert_eq!(empty_page.next_cursor(), None);
    assert_eq!(at_min.call_count(), 1);

    let full_names: Vec<String> = (0..1000).map(|i| format!("scope/a/{i:04}")).collect();
    let full_refs: Vec<&str> = full_names.iter().map(String::as_str).collect();
    let at_max = ScriptedListStore::new(vec![Ok(page(&full_refs, &[], None))]);
    let full_page = list_prefix_page(&at_max, &prefix, 1000, None)
        .await
        .unwrap();
    assert_eq!(full_page.objects().len(), 1000);
    assert_eq!(
        full_page.objects()[0].location,
        StorePath::from("scope/a/0000")
    );
    assert_eq!(
        full_page.objects()[999].location,
        StorePath::from("scope/a/0999")
    );
    assert_eq!(at_max.call_count(), 1);
}

#[tokio::test]
async fn list_prefix_page_verifies_scope_order_limits_and_resume() {
    let prefix = StorePath::from("scope/a");
    let store = ScriptedListStore::new(vec![
        Ok(page(
            &["scope/a/0000000000000000", "scope/a/0000000000000001"],
            &[],
            Some("p2"),
        )),
        Ok(page(&["scope/a/0000000000000002"], &[], None)),
    ]);

    let first = list_prefix_page(&store, &prefix, 2, None).await.unwrap();
    assert_eq!(first.objects().len(), 2);
    let cursor = first.next_cursor().unwrap();
    assert_eq!(cursor.prefix, prefix);
    assert_eq!(cursor.last_key, StorePath::from("scope/a/0000000000000001"));

    let second = list_prefix_page(&store, &prefix, 2, Some(cursor))
        .await
        .unwrap();
    let (second_objects, second_cursor) = second.into_parts();
    assert_eq!(second_objects.len(), 1);
    assert_eq!(
        second_objects[0].location,
        StorePath::from("scope/a/0000000000000002")
    );
    assert_eq!(second_cursor, None);

    {
        let calls = store.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0.as_deref(), Some("scope/a/"));
        assert_eq!(calls[0].1.delimiter, None);
        assert_eq!(calls[0].1.offset, None);
        assert_eq!(calls[0].1.max_keys, Some(2));
        assert_eq!(calls[0].1.page_token, None);
        assert_eq!(calls[1].0.as_deref(), Some("scope/a/"));
        assert_eq!(calls[1].1.delimiter, None);
        assert_eq!(calls[1].1.max_keys, Some(2));
        assert_eq!(calls[1].1.page_token.as_deref(), Some("p2"));
    }

    // Forward lane-shaped keys with a legal empty final page after a cursor.
    let lane_prefix = StorePath::from("lanes/run");
    let lane_store = ScriptedListStore::new(vec![
        Ok(page(
            &["lanes/run/lane-0001", "lanes/run/lane-0002"],
            &[],
            Some("l2"),
        )),
        Ok(page(&["lanes/run/lane-0003"], &[], Some("l3"))),
        Ok(page(&[], &[], None)),
    ]);
    let mut collected = Vec::new();
    let mut next: Option<ListCursor> = None;
    loop {
        let current = list_prefix_page(&lane_store, &lane_prefix, 2, next.as_ref())
            .await
            .unwrap();
        let (objs, cursor) = current.into_parts();
        collected.extend(objs.into_iter().map(|m| m.location.to_string()));
        next = cursor;
        if next.is_none() {
            break;
        }
    }
    assert_eq!(
        collected,
        vec![
            "lanes/run/lane-0001",
            "lanes/run/lane-0002",
            "lanes/run/lane-0003",
        ]
    );
}

#[tokio::test]
async fn list_prefix_page_limit_one_preserves_continuation_and_handles_final() {
    let prefix = StorePath::from("scope/a");
    let store = ScriptedListStore::new(vec![
        Ok(page(&["scope/a/fffffffffffffffd"], &[], Some("more"))),
        Ok(page(&["scope/a/fffffffffffffffe"], &[], None)),
    ]);
    let first = list_prefix_page(&store, &prefix, 1, None).await.unwrap();
    assert_eq!(first.objects().len(), 1);
    assert_eq!(
        first.objects()[0].location,
        StorePath::from("scope/a/fffffffffffffffd")
    );
    let cursor = first.next_cursor().unwrap();
    assert_eq!(cursor.last_key, StorePath::from("scope/a/fffffffffffffffd"));
    let second = list_prefix_page(&store, &prefix, 1, Some(cursor))
        .await
        .unwrap();
    assert_eq!(
        second.objects()[0].location,
        StorePath::from("scope/a/fffffffffffffffe")
    );
    assert_eq!(second.next_cursor(), None);
    {
        let calls = store.calls.lock().unwrap();
        assert_eq!(calls[0].0.as_deref(), Some("scope/a/"));
        assert_eq!(calls[0].1.delimiter, None);
        assert_eq!(calls[0].1.max_keys, Some(1));
        assert_eq!(calls[0].1.page_token, None);
        assert_eq!(calls[1].1.max_keys, Some(1));
        assert_eq!(calls[1].1.page_token.as_deref(), Some("more"));
    }

    let final_one =
        ScriptedListStore::new(vec![Ok(page(&["scope/a/ffffffffffffffff"], &[], None))]);
    let page_one = list_prefix_page(&final_one, &prefix, 1, None)
        .await
        .unwrap();
    assert_eq!(page_one.objects().len(), 1);
    assert_eq!(page_one.next_cursor(), None);
}

#[tokio::test]
async fn list_prefix_page_refuses_dishonest_responses() {
    let prefix = StorePath::from("scope/a");
    let k0 = "scope/a/0000000000000000";
    let k1 = "scope/a/0000000000000001";
    let k2 = "scope/a/0000000000000002";
    let resume_cursor = cursor_for(&prefix, k1, 2, "p2").await;
    let over_max_names: Vec<String> = (0..1001).map(|i| format!("scope/a/{i:04}")).collect();
    let over_max_refs: Vec<&str> = over_max_names.iter().map(String::as_str).collect();

    // `StorePath::from` would remove the trailing slash that `join` leaves here.
    let mut trailing_slash = page(&[k0], &[], None);
    let slashed = StorePath::from(k0).join("");
    assert_eq!(slashed.as_ref(), "scope/a/0000000000000000/");
    trailing_slash.result.objects.push(meta(slashed));

    let cases: Vec<(PaginatedListResult, usize, Option<&ListCursor>, &str)> = vec![
        // The same child again, with a slash at its end.
        (trailing_slash, 2, None, "ends with a slash"),
        // Common prefixes returned despite delimiter = None.
        (
            page(&[], &["scope/a/sub"], None),
            2,
            None,
            "common prefixes",
        ),
        // More keys than requested max_keys at limit 1, 2, and 1000.
        (page(&[k0, k1], &[], None), 1, None, "max_keys"),
        (page(&[k0, k1, k2], &[], None), 2, None, "max_keys"),
        (page(&over_max_refs, &[], None), 1000, None, "max_keys"),
        // Unrelated prefix and sibling prefix leakage.
        (
            page(&["scope/other/0000000000000000"], &[], None),
            2,
            None,
            "outside",
        ),
        (
            page(&["scope/a-sibling/0000000000000000"], &[], None),
            2,
            None,
            "outside",
        ),
        // Key equal to the prefix itself, and nested child below the prefix.
        (page(&["scope/a"], &[], None), 2, None, "equals"),
        (
            page(&["scope/a/sub/0000000000000000"], &[], None),
            2,
            None,
            "nested",
        ),
        // Out-of-order keys within one page, including 3 keys whose last two are swapped.
        (page(&[k2, k1], &[], None), 2, None, "order"),
        (page(&[k0, k2, k1], &[], None), 3, None, "order"),
        // Duplicate key within one page, and cross-page duplicate or regression at cursor.
        (page(&[k1, k1], &[], None), 2, None, "order"),
        (page(&[k1], &[], None), 2, Some(&resume_cursor), "order"),
        (page(&[k0], &[], None), 2, Some(&resume_cursor), "order"),
        // Empty, repeated, and empty-truncated continuation tokens.
        (page(&[k0], &[], Some("")), 2, None, "empty continuation"),
        (
            page(&[k2], &[], Some("p2")),
            2,
            Some(&resume_cursor),
            "repeated",
        ),
        (page(&[], &[], Some("p2")), 2, None, "empty truncated"),
        (
            page(&[], &[], Some("p3")),
            2,
            Some(&resume_cursor),
            "empty truncated",
        ),
    ];

    for (resp, limit, cursor, expected_reason) in cases {
        let store = ScriptedListStore::new(vec![Ok(resp)]);
        assert_refused(
            list_prefix_page(&store, &prefix, limit, cursor).await,
            expected_reason,
        );
    }
}

#[tokio::test]
async fn list_prefix_page_propagates_store_errors_and_formats_safely() {
    fn assert_error_bounds<T: std::error::Error + Send + Sync + 'static>() {}

    let prefix = StorePath::from("scope/a");
    let err_store = ScriptedListStore::new(vec![Err(object_store::Error::Generic {
        store: "fixture",
        source: "https://secret.example/token".into(),
    })]);
    let err = list_prefix_page(&err_store, &prefix, 2, None)
        .await
        .unwrap_err();
    assert!(matches!(err, ListPageError::Store(_)));
    assert!(err.source().is_some());
    let rendered = err.to_string();
    assert!(!rendered.contains("secret.example"));
    assert!(!rendered.ends_with('.'));
    assert!(format!("{err:?}").contains("secret.example"));
    assert!(ListPageError::Invalid("bad").source().is_none());
    assert!(ListPageError::Refused("bad").source().is_none());

    assert_error_bounds::<ListPageError>();
    for msg in [
        ListPageError::Invalid("prefix must be nonempty").to_string(),
        ListPageError::Refused("keys out of lexical order").to_string(),
    ] {
        assert!(!msg.ends_with('.'));
        assert!(msg.chars().next().is_some_and(char::is_lowercase));
    }
}

/// In-process HTTP service serving scripted raw S3 `ListObjectsV2` XML pages.
#[derive(Debug, Clone)]
struct XmlListService {
    queries: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    bodies: Arc<Mutex<VecDeque<String>>>,
}

impl XmlListService {
    /// Creates an XML fixture that returns `bodies` in FIFO order and records query pairs.
    fn new(bodies: Vec<String>) -> Self {
        Self {
            queries: Arc::new(Mutex::new(Vec::new())),
            bodies: Arc::new(Mutex::new(bodies.into())),
        }
    }

    /// Builds an `AmazonS3` client with retries disabled wired to this fixture.
    fn client(&self) -> AmazonS3 {
        AmazonS3Builder::new()
            .with_http_connector(self.clone())
            .with_bucket_name("scratch")
            .with_skip_signature(true)
            .with_retry(RetryConfig {
                max_retries: 0,
                ..Default::default()
            })
            .build()
            .unwrap()
    }
}

/// Builds an `AmazonS3` client backed by one or more scripted XML list responses.
fn xml_s3_client(bodies: Vec<String>) -> AmazonS3 {
    XmlListService::new(bodies).client()
}

impl HttpConnector for XmlListService {
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(self.clone()))
    }
}

impl HttpService for XmlListService {
    fn call<'a, 'f>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<HttpResponse, HttpError>> + Send + 'f>>
    where
        'a: 'f,
        Self: 'f,
    {
        assert_eq!(request.method(), reqwest::Method::GET);
        let url = reqwest::Url::parse(&request.uri().to_string()).unwrap();
        let pairs: BTreeMap<String, String> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        self.queries.lock().unwrap().push(pairs);
        let body = self
            .bodies
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected XML list request");
        let response = HttpResponse::new(body.into_bytes().into());
        Box::pin(std::future::ready(Ok(response)))
    }
}

/// Renders one raw S3 `<ListBucketResult>` XML document without normalizing keys.
pub(super) fn s3_list_xml(
    keys: &[&str],
    common_prefixes: &[&str],
    is_truncated: bool,
    next_token: Option<&str>,
) -> String {
    let mut xml = format!("<ListBucketResult><IsTruncated>{is_truncated}</IsTruncated>");
    for key in keys {
        write!(
            xml,
            "<Contents><Key>{key}</Key><Size>1</Size>\
             <LastModified>2026-01-01T00:00:00Z</LastModified><ETag>\"e\"</ETag></Contents>"
        )
        .unwrap();
    }
    for prefix in common_prefixes {
        write!(
            xml,
            "<CommonPrefixes><Prefix>{prefix}</Prefix></CommonPrefixes>"
        )
        .unwrap();
    }
    if let Some(token) = next_token {
        write!(
            xml,
            "<NextContinuationToken>{token}</NextContinuationToken>"
        )
        .unwrap();
    }
    xml.push_str("</ListBucketResult>");
    xml
}

/// Lists one page from a single scripted XML response and asserts a refusal reason.
async fn assert_xml_list_refused(prefix: &StorePath, xml: String, expected_reason: &str) {
    let s3 = xml_s3_client(vec![xml]);
    assert_refused(
        list_prefix_page(&s3, prefix, 2, None).await,
        expected_reason,
    );
}

#[tokio::test]
async fn list_prefix_page_verifies_s3_v2_queries_and_xml_faults() {
    let prefix = StorePath::from("scope/a");
    let service = XmlListService::new(vec![
        s3_list_xml(
            &["scope/a/0000000000000000", "scope/a/0000000000000001"],
            &[],
            true,
            Some("tok-1"),
        ),
        s3_list_xml(&["scope/a/0000000000000002"], &[], false, None),
        s3_list_xml(&["scope/a/fffffffffffffffd"], &[], true, Some("tok-more")),
    ]);
    let s3 = service.client();

    let first = list_prefix_page(&s3, &prefix, 2, None).await.unwrap();
    assert_eq!(first.objects().len(), 2);
    let cursor = first.next_cursor().unwrap();
    let second = list_prefix_page(&s3, &prefix, 2, Some(cursor))
        .await
        .unwrap();
    assert_eq!(second.objects().len(), 1);
    assert_eq!(second.next_cursor(), None);

    let single = list_prefix_page(&s3, &prefix, 1, None).await.unwrap();
    assert_eq!(single.objects().len(), 1);
    assert_eq!(
        single.objects()[0].location,
        StorePath::from("scope/a/fffffffffffffffd")
    );
    assert!(single.next_cursor().is_some());

    {
        let queries = service.queries.lock().unwrap();
        assert_eq!(queries.len(), 3);
        for query in queries.iter() {
            assert_eq!(query.get("list-type").map(String::as_str), Some("2"));
            assert_eq!(query.get("prefix").map(String::as_str), Some("scope/a/"));
            assert!(!query.contains_key("delimiter"));
            assert!(!query.contains_key("start-after"));
        }
        assert_eq!(queries[0].get("max-keys").map(String::as_str), Some("2"));
        assert!(!queries[0].contains_key("continuation-token"));
        assert_eq!(queries[1].get("max-keys").map(String::as_str), Some("2"));
        assert_eq!(
            queries[1].get("continuation-token").map(String::as_str),
            Some("tok-1")
        );
        assert_eq!(queries[2].get("max-keys").map(String::as_str), Some("1"));
        assert!(!queries[2].contains_key("continuation-token"));
    }

    // Raw XML with CommonPrefixes or an empty NextContinuationToken tag is refused.
    assert_xml_list_refused(
        &prefix,
        s3_list_xml(&[], &["scope/a/sub/"], false, None),
        "common prefixes",
    )
    .await;
    assert_xml_list_refused(
        &prefix,
        s3_list_xml(&["scope/a/0000000000000000"], &[], true, Some("")),
        "empty continuation",
    )
    .await;

    // Malformed XML paths (relative segments or empty segments) fail decoding as Store errors.
    for malformed in ["scope/a/../escape", "scope/a//double"] {
        let bad_s3 = xml_s3_client(vec![s3_list_xml(&[malformed], &[], false, None)]);
        assert!(
            matches!(
                list_prefix_page(&bad_s3, &prefix, 2, None).await,
                Err(ListPageError::Store(_))
            ),
            "expected Store decode error for {malformed:?}"
        );
    }
}

#[tokio::test]
async fn raw_s3_xml_decoder_limitations_are_pinned() {
    let prefix = StorePath::from("scope/a");

    // Limitation 1: object_store 0.14.1 discards IsTruncated when NextContinuationToken is absent,
    // so both non-empty and empty truncated responses decode with next_cursor == None.
    let truncated_no_token = xml_s3_client(vec![
        s3_list_xml(&["scope/a/ffffffffffffffff"], &[], true, None),
        s3_list_xml(&[], &[], true, None),
    ]);
    let non_empty = list_prefix_page(&truncated_no_token, &prefix, 2, None)
        .await
        .unwrap();
    assert_eq!(non_empty.objects().len(), 1);
    assert_eq!(non_empty.next_cursor(), None);

    let empty = list_prefix_page(&truncated_no_token, &prefix, 2, None)
        .await
        .unwrap();
    assert!(empty.objects().is_empty());
    assert_eq!(empty.next_cursor(), None);

    // Limitation 2: Path::parse strips a leading or trailing slash while decoding keys, so raw
    // slash aliases normalize to the canonical StorePath.
    let slash_aliases = xml_s3_client(vec![
        s3_list_xml(&["scope/a/ffffffffffffffff/"], &[], false, None),
        s3_list_xml(&["/scope/a/ffffffffffffffff"], &[], false, None),
    ]);
    for _ in 0..2 {
        let normalized = list_prefix_page(&slash_aliases, &prefix, 2, None)
            .await
            .unwrap();
        assert_eq!(normalized.objects().len(), 1);
        assert_eq!(
            normalized.objects()[0].location,
            StorePath::from("scope/a/ffffffffffffffff")
        );
    }

    // When both canonical and trailing-slash aliases appear on one page, normalization makes them
    // equal and strict lexical ordering refuses the duplicate.
    assert_xml_list_refused(
        &prefix,
        s3_list_xml(
            &["scope/a/ffffffffffffffff", "scope/a/ffffffffffffffff/"],
            &[],
            false,
            None,
        ),
        "order",
    )
    .await;
}
