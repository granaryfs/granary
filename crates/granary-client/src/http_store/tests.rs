// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::http_store` — `RootStore + BinStore`
//! over the grain protocol.
//!
//! Out-of-line: `granary-client`'s non-test artifact has other
//! workspace crates depending on it (`granary-sim`,
//! `granary-server`, `granary-cli`) and its own `tests/` directory
//! (`crates/granary-client/tests/`), so the module's own tests move
//! out of the parent file while it keeps its path and declares
//! `#[cfg(test)] mod tests;` — the sibling-directory form.

use super::*;
use crate::overlay_test_support::unreachable_store;
use crate::test_events::Events;
use granary_core::rootstore::TransportCause;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::io::{self, ErrorKind};
use std::task::Poll;

use hyper::body::Frame;

/// Missing, unreadable and zero advice all use increasing, capped local delays.
#[tokio::test(start_paused = true)]
async fn upload_wait_uses_backoff_without_usable_advice() {
    for value in [None, Some("tomorrow"), Some("0")] {
        let mut headers = hyper::HeaderMap::new();
        if let Some(value) = value {
            headers.insert(hyper::header::RETRY_AFTER, HeaderValue::from_static(value));
        }
        let advice = retry_after_header(&headers);
        let retry = UploadRetry::new(|| {});
        retry.started();
        for (attempt, base) in (1..).zip([100, 200, 400, 800, 1600, 3200, 3200, 3200]) {
            let start = TokioSyncRuntime.now();
            assert!(retry.wait(attempt, advice).await);
            let elapsed = TokioSyncRuntime.now() - start;
            assert!(elapsed >= Duration::from_millis(base));
            assert!(elapsed <= Duration::from_millis(base + 101), "{elapsed:?}");
        }
    }
}

/// The response time and sleeps share the same budget, which a stored object renews.
#[tokio::test(start_paused = true)]
async fn upload_wait_budget_ends_and_resets_on_progress() {
    let retry = UploadRetry::new(|| {});
    let budget = UPLOAD_PROGRESS_BUDGET;
    assert_eq!(budget, Duration::from_mins(5));
    let start = TokioSyncRuntime.now();
    retry.started();
    tokio::time::advance(Duration::from_secs(299)).await;
    assert!(retry.wait(1, None).await);
    retry.stored();
    let renewed = TokioSyncRuntime.now();
    retry.started();
    // The operation already in flight may finish under its own deadline.
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(TokioSyncRuntime.now() - start > budget);
    let first_refusal = TokioSyncRuntime.now();
    assert!(retry.wait(1, Some(Duration::from_secs(1))).await);
    let waited = TokioSyncRuntime.now() - first_refusal;
    assert!((Duration::from_millis(1001)..=Duration::from_millis(1101)).contains(&waited));

    for attempt in 2..=3000 {
        if !retry.wait(attempt, None).await {
            break;
        }
        // The next upload would start here. It must start before the cutoff.
        assert!(TokioSyncRuntime.now() - renewed < budget);
    }
    // It stops at the refusal after which no attempt fits any more. The timer
    // may wake 1 ms late.
    let exhausted = retry.exhausted_after().unwrap();
    let expected = Duration::from_millis(296_700)..=Duration::from_millis(300_001);
    assert!(expected.contains(&exhausted));
    assert_eq!(TokioSyncRuntime.now() - renewed, exhausted);
}

/// Packing the next bin on a slow disk leaves the whole budget to its upload.
#[tokio::test(start_paused = true)]
async fn upload_wait_budget_leaves_out_the_work_between_two_uploads() {
    let retry = UploadRetry::new(|| {});
    retry.started();
    retry.stored();
    tokio::time::advance(2 * UPLOAD_PROGRESS_BUDGET).await;
    retry.started();
    assert!(retry.wait(1, None).await);
    tokio::time::advance(UPLOAD_PROGRESS_BUDGET).await;
    assert!(!retry.wait(2, None).await);
}

/// Advice that would cross the budget is refused even while time remains.
#[tokio::test(start_paused = true)]
async fn upload_wait_checks_the_time_left_after_an_attempt() {
    static NOTICED: AtomicBool = AtomicBool::new(false);
    let retry = UploadRetry::new(|| NOTICED.store(true, Ordering::SeqCst));
    retry.started();
    let attempted = Duration::from_secs(299);
    tokio::time::advance(attempted).await;
    let answer_time = TokioSyncRuntime.now();
    assert!(!retry.wait(1, Some(Duration::from_secs(2))).await);
    assert_eq!(TokioSyncRuntime.now(), answer_time);
    assert_eq!(retry.exhausted_after(), Some(attempted));
    assert!(!NOTICED.load(Ordering::SeqCst));
}

#[test]
fn hint_etag_requires_one_strong_quoted_validator() {
    let mut headers = hyper::HeaderMap::new();
    assert_eq!(hint_etag(&headers), None);
    for (tag, usable) in [
        ("\"release-1\"", true),
        ("\"release,1\"", true),
        ("\"rélease\"", true),
        ("\"\"", true),
        ("W/\"release-1\"", false),
        ("*", false),
        ("\"release-1\", \"release-2\"", false),
        ("\"release 1\"", false),
        ("\"release\t1\"", false),
        ("\"", false),
        ("release-1", false),
    ] {
        headers.insert(ETAG, HeaderValue::from_bytes(tag.as_bytes()).unwrap());
        assert_eq!(
            hint_etag(&headers),
            usable.then(|| HintToken(tag.to_owned())),
            "{tag:?}"
        );
    }
    headers.insert(ETAG, HeaderValue::from_static("\"release-1\""));
    headers.append(ETAG, HeaderValue::from_static("\"release-1\""));
    assert_eq!(hint_etag(&headers), None, "duplicate ETag field lines");
    headers.insert(ETAG, HeaderValue::from_bytes(b"\"\xff\"").unwrap());
    assert_eq!(hint_etag(&headers), None, "validator must fit HintToken");
}

#[test]
fn hint_validator_filters_malformed_persisted_tokens() {
    let valid = "\"release,1\"";
    assert_eq!(hint_validator(valid), Some(valid));
    let malformed: Vec<_> = [
        "W/\"release-1\"",
        "*",
        "\"one\", \"two\"",
        "bare",
        "\"bad\r\"",
    ]
    .into_iter()
    .filter(|tag| hint_validator(tag).is_some())
    .collect();
    assert!(malformed.is_empty(), "{malformed:?}");
}

struct FramedBody<E = Infallible> {
    frames: VecDeque<Result<Frame<Bytes>, E>>,
}

impl<E: Unpin> hyper::body::Body for FramedBody<E> {
    type Data = Bytes;
    type Error = E;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.frames.pop_front())
    }
}

fn framed_body(frames: Vec<Frame<Bytes>>) -> FramedBody {
    FramedBody {
        frames: frames.into_iter().map(Ok).collect(),
    }
}

/// A body that hands over `good` as ONE data frame, then a
/// TRANSPORT error — the shape a connection resetting mid-response produces.
struct BrokenAfter {
    good: Option<Bytes>,
    broke: bool,
}

impl BrokenAfter {
    fn new(good: Vec<u8>) -> Self {
        Self {
            good: Some(Bytes::from(good)),
            broke: false,
        }
    }
}

impl hyper::body::Body for BrokenAfter {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.good.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if !this.broke {
            this.broke = true;
            return Poll::Ready(Some(Err(std::io::Error::other(
                "connection reset mid-body",
            ))));
        }
        Poll::Ready(None)
    }
}

// -- The client's process-wide response-byte counter ----------------

/// **Row (i): a response of known length leaves the client's own
/// counter holding exactly that many RECEIVED bytes.**
#[tokio::test]
async fn a_known_length_response_leaves_the_counter_holding_exactly_its_length() {
    let counter = ResponseByteCounter::new();
    let body = framed_body(vec![Frame::data(Bytes::from(vec![0x11_u8; 4096]))]);
    let got = read_capped(body, 8192, &counter, None).await;
    assert_eq!(got, Ok(Some(vec![0x11_u8; 4096])));
    assert_eq!(counter.total(), Some(4096));
}

/// THREE separate frames arrive in one call, of DIFFERENT sizes —
/// rows (i)/(j)/(k) above each feed exactly one non-empty data
/// frame, so `record_frame(arrived)` (this frame's own delta) and
/// `record_frame(out.len() + data.len())` (the running total after
/// extending) agree on all of them: a call's first frame always
/// has `out.len() == 0` beforehand. They diverge only across many
/// frames — the delta sums to exactly 100 + 200 + 300 = 600, while
/// re-adding the running total sums to 100 + 300 + 600 = 1000.
#[tokio::test]
async fn three_frames_of_different_sizes_in_one_call_sum_to_their_total() {
    let counter = ResponseByteCounter::new();
    let body = framed_body(vec![
        Frame::data(Bytes::from(vec![0xAA_u8; 100])),
        Frame::data(Bytes::from(vec![0xBB_u8; 200])),
        Frame::data(Bytes::from(vec![0xCC_u8; 300])),
    ]);
    let got = read_capped(body, 1_000, &counter, None).await;
    assert_eq!(
        got.map(|content| content.map(|c| c.len())),
        Ok(Some(600)),
        "the three frames must all land"
    );
    assert_eq!(
        counter.total(),
        Some(600),
        "three frames of 100/200/300 bytes in ONE call must add exactly \
         600 to the counter — a running-total re-add would add far more \
         than the bytes that actually arrived"
    );
}

/// **Row (j): `k` bytes then a broken frame leaves `k` counted.**
///
/// Counting only completed responses loses bytes: a counter
/// that records only at `Ok(Some(out))` never runs at all here,
/// because the broken frame returns an `Err` first — so a naive
/// implementation leaves the counter at ZERO, not `k`. Counting at
/// the frame is what makes `k` survive a broken tail.
#[tokio::test]
async fn k_bytes_then_a_broken_frame_leaves_k_counted() {
    let counter = ResponseByteCounter::new();
    let k = 777_usize;
    let body = BrokenAfter::new(vec![0x22_u8; k]);
    let got = read_capped(body, 10_000, &counter, None).await;
    assert!(matches!(got, Err(RootStoreError::Backend(_))), "{got:?}");
    assert_eq!(
        counter.total(),
        Some(k as u64),
        "the broken frame must not erase what already arrived"
    );
}

/// **Row (k): a final frame that crosses `cap` is counted in full
/// although `read_capped` returns `Ok(None)`.**
#[tokio::test]
async fn a_final_frame_crossing_the_cap_is_counted_in_full() {
    let counter = ResponseByteCounter::new();
    let cap = 10_usize;
    // One frame of `cap + 5` bytes — arrives whole, and the cap
    // check cuts the READ, not the count.
    let body = framed_body(vec![Frame::data(Bytes::from(vec![0x33_u8; cap + 5]))]);
    let got = read_capped(body, cap, &counter, None).await;
    assert_eq!(got, Ok(None), "the cap must still cut the read");
    assert_eq!(
        counter.total(),
        Some((cap + 5) as u64),
        "the over-cap frame DID arrive, and must be counted in full"
    );
}

/// **Row (l): the client poison row, same shape as the server's row
/// (d).**
#[tokio::test]
async fn the_response_byte_counter_poisons_rather_than_wraps_on_overflow() {
    let counter = ResponseByteCounter::new_at(u64::MAX - 1);
    counter.record_frame(2);
    assert_eq!(
        counter.total(),
        None,
        "an overflowing add must poison, not wrap"
    );
}

#[tokio::test]
async fn read_capped_bounds_frames_that_carry_no_payload() {
    let mut control = (0..1_024)
        .map(|_| Frame::data(Bytes::new()))
        .collect::<Vec<_>>();
    control.push(Frame::data(Bytes::from_static(b"x")));
    control.push(Frame::trailers(hyper::HeaderMap::new()));
    let counter = ResponseByteCounter::new();
    assert_eq!(
        read_capped(framed_body(control), 1, &counter, None).await,
        Ok(Some(b"x".to_vec())),
        "the full allowance, real payload, and a legitimate trailing frame must pass"
    );

    let attack = (0..=1_024).map(|_| Frame::data(Bytes::new())).collect();
    let got = read_capped(framed_body(attack), 1, &ResponseByteCounter::new(), None).await;
    let Err(RootStoreError::RefusedResponse { reason, kind }) = got else {
        panic!("excess non-payload frames must be refused, got {got:?}");
    };
    assert!(reason.contains("empty DATA frames"), "got {reason:?}");
    assert_eq!(
        kind,
        RefusalKind::NoProgress,
        "a zero-progress flood is NoProgress, never a size-cap kind"
    );

    let duplicate_trailers = vec![
        Frame::trailers(hyper::HeaderMap::new()),
        Frame::trailers(hyper::HeaderMap::new()),
    ];
    let got = read_capped(
        framed_body(duplicate_trailers),
        1,
        &ResponseByteCounter::new(),
        None,
    )
    .await;
    let Err(RootStoreError::RefusedResponse { reason, kind }) = got else {
        panic!("a second trailer frame must be refused, got {got:?}");
    };
    assert!(reason.contains("more than one trailer"), "got {reason:?}");
    assert_eq!(
        kind,
        RefusalKind::Framing,
        "a second trailer frame is a framing fault, never a size-cap kind"
    );
}

/// EXTENT-GATE CHECK 3, reached the only way it can be.
///
/// §7.2 states outright that check 0 makes this check unreachable over
/// the wire and that both are required anyway — an implementation of
/// this seam that obtains its extent from something other than a parsed
/// `Content-Range` (`granary-store`'s adapter reads an `object_store`
/// range struct) has no check 0 to have passed, and one that computes
/// the width by saturating subtraction, as that adapter does, converts
/// a reversed extent into a zero-width one.
///
/// So NO stub server can pin this guard: over the wire, deleting it
/// leaves check 0 to refuse the same input, and deleting BOTH is what
/// the integration row `bytes 10-9/*` is for. This is the direct call
/// that isolates it — the gate handed a `served_last` one below the
/// requested `first-pos`, which is exactly what a saturating width
/// computation yields.
#[test]
fn extent_gate_refuses_a_zero_width_extent() {
    let extent = RequestedExtent::new(10, 10).expect("a legal ten-byte extent at offset 10");

    // The positive control FIRST: without it, a gate that refused
    // every extent would satisfy the assertion below.
    assert_eq!(extent_gate(&extent, 10, 19), Ok(10));

    let got = extent_gate(&extent, 10, 9);
    let Err(RootStoreError::RefusedResponse { reason, kind }) = got else {
        panic!("a zero-width extent is never a success on this seam, got {got:?}");
    };
    assert!(reason.contains("zero-width extent"), "got {reason:?}");
    assert_eq!(kind, RefusalKind::Extent);
}

#[test]
fn all_seam_429_answers_are_unavailable() {
    for operation in [
        "GET bin",
        "PUT bin",
        "GET meta",
        "PUT meta",
        "GET root",
        "PUT root",
        "GET hint",
        "PUT hint",
        "GET max-seq",
    ] {
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let error = unmapped(operation, status);
            assert_eq!(
                error,
                RootStoreError::Unavailable {
                    operation,
                    status: status.as_u16()
                },
                "{operation}: status classification is independent of an intermediary's token"
            );
            assert!(error.to_string().contains(&status.as_u16().to_string()));
        }
        assert_eq!(
            unmapped(operation, StatusCode::PRECONDITION_FAILED),
            RootStoreError::Precondition
        );
    }
}

#[tokio::test]
async fn metrics_response_frames_count_partial_and_over_cap_bytes_per_session() {
    let a = crate::metrics::tests::metrics();
    let b = crate::metrics::tests::metrics();
    a.set_available(crate::MetricsGroup::Transport, true);
    b.set_available(crate::MetricsGroup::Transport, true);
    let wire = ResponseByteCounter::new();
    let over = read_capped(
        framed_body(vec![Frame::data(Bytes::from_static(b"12345"))]),
        4,
        &wire,
        Some(&a),
    )
    .await;
    assert!(matches!(over, Ok(None)), "{over:?}");
    let partial = read_capped(BrokenAfter::new(b"abc".to_vec()), 9, &wire, Some(&b)).await;
    assert!(
        matches!(partial, Err(RootStoreError::Backend(_))),
        "{partial:?}"
    );
    let success = read_capped(
        framed_body(vec![Frame::data(Bytes::from_static(b"xx"))]),
        2,
        &wire,
        Some(&a),
    )
    .await;
    assert_eq!(success.unwrap(), Some(b"xx".to_vec()));
    let a_text = a.snapshot().unwrap().render_prometheus().unwrap();
    let b_text = b.snapshot().unwrap().render_prometheus().unwrap();
    assert!(a_text.contains("direction=\"down\"} 7\n"), "{a_text}");
    assert!(b_text.contains("direction=\"down\"} 3\n"), "{b_text}");
    assert_eq!(wire.total(), Some(10));
}

#[test]
fn tls_refusal_scope_follows_fresh_facades_and_ends_with_the_call() {
    let facade = unreachable_store().with_stop_on_tls_refusal(|store| {
        let metered = store.with_metrics(crate::metrics::tests::metrics());
        let facade = metered.writable_read_facade();
        assert_ne!(facade.stop_on_tls_refusal.strong_count(), 0);
        facade
    });
    assert_eq!(facade.stop_on_tls_refusal.strong_count(), 0);
}

#[tokio::test]
async fn metrics_offered_bytes_count_failed_attempts_on_independent_pooled_facades() {
    let store = unreachable_store();
    let a = crate::metrics::tests::metrics();
    let b = crate::metrics::tests::metrics();
    let first = store.with_metrics(a.clone());
    let second = store.with_metrics(b.clone());
    assert!(Arc::ptr_eq(&first.wire, &second.wire));
    let req = || {
        Request::builder()
            .uri("https://127.0.0.1:1/metrics-fixture")
            .body(Full::new(Bytes::from_static(b"12345")))
            .unwrap()
    };
    let got = first.send(req(), "fixture", RetryPolicy::Idempotent).await;
    assert!(got.is_err(), "expected failed connect, got {got:?}");
    let got = second.send(req(), "fixture", RetryPolicy::Never).await;
    assert!(got.is_err(), "expected failed connect, got {got:?}");
    let a_text = a.snapshot().unwrap().render_prometheus().unwrap();
    let b_text = b.snapshot().unwrap().render_prometheus().unwrap();
    assert!(a_text.contains("direction=\"up\"} 10\n"), "{a_text}");
    assert!(
        b_text.contains("direction=\"up\"} 10\n"),
        "a Never policy still resends once when connect proves the first request was unsent: {b_text}"
    );
}

#[tokio::test]
async fn head_seam_calls_count_once_per_route_on_each_session_facade() {
    use crate::MountMetrics as _;
    let store = unreachable_store();
    let a = crate::metrics::tests::metrics();
    let metered = store.with_metrics(a.clone());
    // Each metered head read fails to connect and retries, and still counts once,
    // when it starts. The hint write and unmetered reads leave M23 unchanged.
    assert!(metered.read_hint("vol", None).await.is_err());
    assert!(metered.get_root("vol", 1).await.is_err());
    assert!(metered.get_root("vol", 2).await.is_err());
    assert!(metered.get_root("vol", 3).await.is_err());
    assert!(metered.max_seq("vol").await.is_err());
    assert!(metered.max_seq_above("vol", 1).await.is_err());
    assert!(metered.write_hint("vol", 1).await.is_err());
    assert!(store.read_hint("vol", None).await.is_err());
    assert!(store.max_seq("vol").await.is_err());
    let text = a.snapshot().unwrap().render_prometheus().unwrap();
    for sample in [
        "granary_client_head_requests_total{route=\"hint\"} 1\n",
        "granary_client_head_requests_total{route=\"root\"} 3\n",
        "granary_client_head_requests_total{route=\"max_seq\"} 2\n",
    ] {
        assert!(text.contains(sample), "{sample}: {text}");
    }
    assert!(store.client_metrics().is_none());
    let read = store.writable_read_facade();
    for (route, unmetered, recorded) in [
        (crate::HeadRoute::Hint, 1, 1),
        (crate::HeadRoute::Root, 0, 3),
        (crate::HeadRoute::MaxSeq, 1, 2),
    ] {
        assert_eq!(read.head_request_count(route), unmetered);
        assert_eq!(metered.head_request_count(route), recorded);
    }
}

#[test]
fn head_read_is_counted_while_pending_and_after_cancellation() {
    use crate::SyncRuntime as _;
    use std::task::{Context, Waker};

    // Hold the only blocking worker so the connector's localhost lookup
    // stays pending until we cancel the read, without racing a socket.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let (started, ready) = std::sync::mpsc::channel();
    let _worker = crate::TokioSyncRuntime.blocking(move || {
        started.send(()).unwrap();
        let _ = blocked.recv();
    });
    ready.recv_timeout(Duration::from_secs(5)).unwrap();

    let metrics = crate::metrics::tests::metrics();
    let store = HttpStore::new("https://localhost:1", vec![[1; 32]], &crate::AmbientNetwork)
        .unwrap()
        .with_metrics(metrics.clone());
    let assert_one_root = || {
        let text = metrics.snapshot().unwrap().render_prometheus().unwrap();
        assert!(
            text.contains("granary_client_head_requests_total{route=\"root\"} 1\n"),
            "{text}"
        );
    };

    let mut read = Box::pin(store.get_root("vol", 1));
    assert!(
        read.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_one_root();
    drop(read);
    assert_one_root();
    drop(release);
}

#[tokio::test]
async fn http_facade_supplies_the_same_handle_to_cache_and_transport() {
    use crate::MountMetrics as _;
    let store = unreachable_store();
    let a = crate::metrics::tests::metrics();
    let b = crate::metrics::tests::metrics();
    let first = store.with_metrics(a.clone());
    let second = store.with_metrics(b.clone());
    let mut cache = crate::fetcher::FetchState::new().unwrap();
    cache.set_metrics(first.client_metrics().cloned());
    cache
        .metrics()
        .expect("facade's recorder")
        .record_cache(crate::CachePhase::Read, crate::CacheResult::Hit);
    let req = Request::builder()
        .uri("http://127.0.0.1:1/fixture")
        .body(Full::new(Bytes::from_static(b"12345")))
        .unwrap();
    // Poll the offer without opening a socket on the HTTPS-only connector.
    assert!(first.request_attempt(req, None).await.is_err());
    let text = a.snapshot().unwrap().render_prometheus().unwrap();
    assert!(text.contains("direction=\"up\"} 5\n"), "{text}");
    assert!(
        text.contains("phase=\"read\",result=\"hit\"} 1\n"),
        "{text}"
    );
    let other = second
        .client_metrics()
        .unwrap()
        .snapshot()
        .unwrap()
        .render_prometheus()
        .unwrap();
    assert!(
        other.contains("direction=\"up\"} 0\n")
            && !other.contains("# HELP granary_client_cache_lookups"),
        "{other}"
    );
    assert!(store.client_metrics().is_none());
    assert!(Arc::ptr_eq(&first.wire, &second.wire));
}

#[test]
fn intent_scope_accepts_unsorted_duplicate_configured_pins() {
    let store = HttpStore::new(
        "https://fixture.invalid",
        vec![[2; 32], [1; 32], [2; 32]],
        &crate::AmbientNetwork,
    )
    .unwrap();
    let mut scope = granary_core::retained_submission::Scope {
        authority_base: b"https://fixture.invalid".to_vec(),
        pins: vec![[1; 32], [2; 32]],
        credential_context: b"test".to_vec(),
    };
    assert!(
        store.intent_scope_matches(&scope),
        "unordered configured pins match canonical scope"
    );
    scope.pins = vec![[1; 32], [3; 32]];
    assert!(
        !store.intent_scope_matches(&scope),
        "different pin set remains refused"
    );
}

/// #94: a port that is not a number in 1..=65535 is refused before any
/// connection, so it never reaches a connector that would dial the default
/// HTTPS port (out of range, not a number) or port 0 instead. The refusal
/// renders none of the rejected port's bytes. An empty port (`https://h:`)
/// is valid URL syntax for the default port and stays accepted.
#[test]
fn check_base_refuses_an_invalid_or_zero_port() {
    let mut wrong = Vec::new();
    for (base, port) in [
        ("https://h:65536", "65536"),
        ("https://h:99999", "99999"),
        ("https://h:abc", "abc"),
        ("https://h:0", "0"),
        ("https://[::1]:0", "0"),
        ("https://[::1]:abc", "abc"),
    ] {
        match check_base(base) {
            Err(HttpStoreError::BadBase { reason })
                if reason.contains("one to five digits") && !reason.contains(port) => {}
            got => wrong.push(format!(
                "{base}: expected a port BadBase without the port's bytes, got {got:?}"
            )),
        }
    }
    // Stray brackets let the URI parser keep an authority whose written
    // host or port the connector would not dial.
    for base in [
        "https://example.com:8443[::1]",
        "https://example.com:8443[]",
        "https://127.0.0.1:65536[::1]",
        "https://[::1]x:1",
    ] {
        match check_base(base) {
            Err(HttpStoreError::BadBase { reason }) if reason.contains("brackets") => {}
            got => wrong.push(format!(
                "{base}: expected a BadBase naming the brackets, got {got:?}"
            )),
        }
    }
    // Spellings the URI parser reads as a valid port: longer than five
    // digits (zero-padded) or signed.
    for base in ["https://h:000001", "https://h:+443"] {
        match check_base(base) {
            Err(HttpStoreError::BadBase { reason }) if reason.contains("one to five digits") => {}
            got => wrong.push(format!("{base}: expected a port BadBase, got {got:?}")),
        }
    }
    // Brackets around a name or a scoped address, and an empty host.
    for (base, reason_part) in [
        ("https://[localhost]:8443", "must be an IPv6 address"),
        ("https://[127.0.0.1]:8443", "must be an IPv6 address"),
        ("https://[fe80::1%25en0]:8443", "must be an IPv6 address"),
        ("https://[]", "must be an IPv6 address"),
        ("https://[]:8443", "must be an IPv6 address"),
        ("https://:8443", "must name a host"),
        ("https://:", "must name a host"),
    ] {
        match check_base(base) {
            Err(HttpStoreError::BadBase { reason }) if reason.contains(reason_part) => {}
            got => wrong.push(format!(
                "{base}: expected a BadBase naming {reason_part:?}, got {got:?}"
            )),
        }
    }
    for base in [
        "https://h",
        "https://h:",
        "https://h:443",
        "https://h:8443",
        "https://[::1]",
        "https://[::1]:8443",
    ] {
        let got = check_base(base);
        if got.as_deref().ok() != Some(base) {
            wrong.push(format!("control {base}: expected Ok, got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn touching_http_pair_requires_benchmark_opt_in() {
    let mut store = unreachable_store();
    // Force a deterministic transport error after admission without a socket.
    store.base = "http://127.0.0.1:1".to_owned();
    crate::mount::tests::check_touching_http_opt_in(store);
}

#[tokio::test(start_paused = true)]
async fn touching_http_retry_checks_cutoff_at_first_transport_poll() {
    use crate::observe::{HttpSeam, OperatorDiagnostic, WireRetryClass};
    use crate::sync::{SyncRuntime as _, TokioSyncRuntime};

    for expired in [false, true] {
        let metrics = crate::metrics::tests::metrics();
        let store = unreachable_store().with_metrics(metrics.clone());
        // The HTTPS-only connector rejects plain HTTP on its first poll,
        // so a late transport poll is observable without opening a socket.
        let req = Request::builder()
            .uri("http://127.0.0.1:1/fixture")
            .body(Full::new(Bytes::from_static(b"12345")))
            .unwrap();
        let retry = OperatorDiagnostic::seam_attempt_failed_retrying_once(
            HttpSeam::GetBinRange,
            WireRetryClass::Unsent,
            crate::FailureClass::Unavailable,
        );
        let budget = Duration::from_secs(1);
        let cutoff = TokioSyncRuntime.now() + budget;
        let attempt = PAIR_CUTOFF.sync_scope(cutoff, || store.request_attempt(req, Some(retry)));
        if expired {
            tokio::time::advance(budget).await;
        }
        let result = pair_timeout(cutoff, attempt).await;
        if expired {
            assert!(result.is_err(), "transport polled at cutoff: {result:?}");
        } else {
            assert!(matches!(result, Ok(Err(e)) if e.is_connect()));
        }
        let text = metrics.snapshot().unwrap().render_prometheus().unwrap();
        let offered = if expired { 0 } else { 5 };
        assert!(
            text.contains(&format!("direction=\"up\"}} {offered}\n")),
            "{text}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn touching_http_transport_retry_cannot_start_at_cutoff() {
    use crate::sync::{SyncRuntime as _, TokioSyncRuntime};
    // Advance when hyper drops the failed request, independently of any diagnostic.
    #[derive(Clone)]
    struct AdvanceOnDrop(Arc<AtomicBool>);
    impl Drop for AdvanceOnDrop {
        fn drop(&mut self) {
            if !self.0.swap(true, Ordering::SeqCst) {
                let mut tick = std::pin::pin!(tokio::time::advance(Duration::from_secs(1)));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert_eq!(tick.as_mut().poll(&mut cx), Poll::Pending);
                assert_eq!(tick.poll(&mut cx), Poll::Ready(()));
            }
        }
    }
    for expired in [false, true] {
        let events = Events::default();
        let _guard = events.guard();
        let metrics = crate::metrics::tests::metrics();
        let store = unreachable_store().with_metrics(metrics.clone());
        let mut req = Request::builder()
            // Reject plain HTTP on the first poll so paused time cannot
            // advance while waiting for the OS to refuse a connection.
            .uri("http://127.0.0.1:1/metrics-fixture")
            .body(Full::new(Bytes::from_static(b"12345")))
            .unwrap();
        if expired {
            req.extensions_mut().insert(AdvanceOnDrop(Arc::default()));
        }
        let cutoff = TokioSyncRuntime.now() + Duration::from_secs(1);
        let call = store.send(req, "GET bin", RetryPolicy::Idempotent);
        assert_eq!(pair_timeout(cutoff, call).await.is_err(), expired);
        let text = metrics.snapshot().unwrap().render_prometheus().unwrap();
        let offered = if expired { 5 } else { 10 };
        assert!(
            text.contains(&format!("direction=\"up\"}} {offered}\n")),
            "{text}"
        );
        assert_eq!(
            events.lines_of("client.seam.attempt_retry").len(),
            usize::from(!expired),
            "retry diagnostic with expired={expired}"
        );
        // A refused retry diagnostic would be missing in the count above. The
        // sink refuses the trace events of libraries as unregistered.
        let refused = events.lines_of("log.record_refused");
        assert!(
            refused
                .iter()
                .all(|line| line.contains("unregistered_callsite")),
            "{refused:?}"
        );
    }
}

/// `gran status` names a wrong certificate apart from a server that is away. A
/// mount reads, looks for new versions and publishes through one store at the
/// same time, so each call must carry its own reason.
#[test]
fn a_read_names_its_own_reason_while_other_calls_fail() {
    use crate::fetcher::FetchError;
    use crate::mount_facts::MountFacts;
    use granary_core::mount_control::ReadFailureCode;
    use granary_net::http_fixture::{LoopbackTls, loopback_runtime};
    use tokio::task::JoinHandle;

    struct Never;
    impl granary_core::clock::Clock for Never {
        fn now(&self) -> granary_core::sheaf::Timestamp {
            granary_core::sheaf::Timestamp { secs: 0, nanos: 0 }
        }
    }

    let runtime = loopback_runtime();
    let server = LoopbackTls::start(&runtime, || {
        |_: hyper::Request<hyper::body::Incoming>| async {
            Ok::<_, Infallible>(hyper::Response::new(http_body_util::Full::new(
                hyper::body::Bytes::new(),
            )))
        }
    });
    let metrics = crate::metrics::tests::metrics();
    let facts = metrics.watch_mount(MountFacts::new(Arc::new(Never), None, 1));
    let server = server.endpoint.strip_prefix("https://").unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let endpoint = format!("https://{}", listener.local_addr().unwrap());
    // The next connection to the store's address, which waits until it is passed.
    let connection = |limit| {
        let next = async { tokio::time::timeout(limit, listener.accept()).await };
        Some(runtime.block_on(next).ok()?.unwrap().0)
    };
    // Passes a connection to the server, or closes it.
    let pass = |mut client, server: Option<&str>| {
        let Some(server) = server.map(str::to_owned) else {
            return;
        };
        runtime.spawn(async move {
            let mut server = tokio::net::TcpStream::connect(server).await.unwrap();
            // The client ends the connection when it refuses the certificate.
            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
        });
    };
    let wrong_pin = (Some(server), ReadFailureCode::WrongPin);
    let away = (None, ReadFailureCode::Unreachable);
    let mut cases = 0;
    for (read_at, other_at) in [(wrong_pin, away), (away, wrong_pin)] {
        for read_ends_last in [true, false] {
            // Every call of one mount shares its store.
            let store = Arc::new(
                HttpStore::new(&endpoint, vec![[1; 32]], &crate::AmbientNetwork)
                    .unwrap()
                    .with_metrics(metrics.clone()),
            );
            let (error, other) = {
                let connected = |call: &str| {
                    connection(Duration::from_secs(10))
                        .unwrap_or_else(|| panic!("{call} did not connect within 10 seconds"))
                };
                // Both calls are connected before the first one fails.
                let read_store = Arc::clone(&store);
                let read = runtime
                    .spawn(async move { read_store.get_bin_range(&[7; 32], 0, 1).await.err() });
                let read = (read, connected("the read"), read_at.0);
                let other = runtime.spawn(async move { store.get_root("vol", 1).await.err() });
                let other = (other, connected("the other call"), other_at.0);
                // Relays retries until the call ends or the test deadline passes.
                let end = |(call, client, server): (JoinHandle<Option<RootStoreError>>, _, _)| {
                    let budget = seam_deadline(ROOT_MAX_BYTES) + Duration::from_secs(5);
                    let deadline = TokioSyncRuntime.now() + budget;
                    pass(client, server);
                    // Only this call can connect again, for another try.
                    while !call.is_finished() && TokioSyncRuntime.now() < deadline {
                        let left = deadline.saturating_duration_since(TokioSyncRuntime.now());
                        if let Some(client) = connection(left.min(Duration::from_millis(5))) {
                            pass(client, server);
                        }
                    }
                    assert!(call.is_finished(), "a call did not end within {budget:?}");
                    runtime.block_on(call).unwrap().unwrap()
                };
                if read_ends_last {
                    let other = end(other);
                    (end(read), other)
                } else {
                    (end(read), end(other))
                }
            };
            let other = FetchError::Remote(other).read_failure_code();
            assert_eq!(other, other_at.1, "the other call");
            let shown = error.to_string();
            facts.read_failed(FetchError::Remote(error).read_failure_code());
            assert_eq!(facts.read_failure().unwrap().code, read_at.1, "{shown}");
            facts.read_succeeded();
            cases += 1;
        }
    }
    assert_eq!(cases, 4);
}

const TRANSPORT_IO_CAUSES: [(ErrorKind, TransportCause); 8] = [
    (ErrorKind::NetworkUnreachable, TransportCause::Unreachable),
    (ErrorKind::HostUnreachable, TransportCause::Unreachable),
    (
        ErrorKind::ConnectionRefused,
        TransportCause::ConnectionRefused,
    ),
    (ErrorKind::ConnectionReset, TransportCause::ConnectionReset),
    (ErrorKind::TimedOut, TransportCause::TimedOut),
    (ErrorKind::UnexpectedEof, TransportCause::CutOff),
    (ErrorKind::BrokenPipe, TransportCause::CutOff),
    (ErrorKind::ConnectionAborted, TransportCause::CutOff),
];

#[tokio::test]
async fn body_failure_preserves_the_typed_io_cause() {
    let mut failures = Vec::new();
    for (kind, cause) in TRANSPORT_IO_CAUSES {
        let body = FramedBody {
            frames: VecDeque::from([Err(io::Error::new(kind, "fixture body error"))]),
        };
        let err = read_capped(body, 9, &ResponseByteCounter::new(), None)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "store: response body: fixture body error");
        if !matches!(err, RootStoreError::Transport { cause: got, .. } if got == cause) {
            failures.push(format!("{kind:?}: expected {cause:?}, got {err:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn request_failure_preserves_the_typed_io_cause() {
    let store = unreachable_store();
    let mut failures = Vec::new();
    for (kind, cause) in TRANSPORT_IO_CAUSES {
        let underlying = io::Error::new(kind, "fixture request error");
        let err = store.transport_failure(&io::Error::other(underlying), false);
        assert_eq!(err.to_string(), "store: transport: fixture request error");
        if !matches!(err, RootStoreError::Transport { cause: got, .. } if got == cause) {
            failures.push(format!("{kind:?}: expected {cause:?}, got {err:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
async fn a_tls_error_inside_a_transport_kind_is_still_a_tls_error() {
    let io = std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol),
    );
    let store = unreachable_store();
    let err = store.transport_failure(&std::io::Error::other(io), false);
    assert!(matches!(err, RootStoreError::Backend(_)), "{err:?}");
    let body_error = FramedBody {
        frames: VecDeque::from([Err(io::Error::new(
            ErrorKind::ConnectionReset,
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ),
        ))]),
    };
    let err = read_capped(body_error, 9, &ResponseByteCounter::new(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, RootStoreError::Backend(_)), "{err:?}");
}

/// Delivers raw HTTP/1 bytes through hyper, including errors from its parser.
async fn raw_http1_response(
    response: &'static [u8],
) -> Result<Response<hyper::body::Incoming>, hyper::Error> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (client, mut peer) = tokio::io::duplex(4096);
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(client))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    let drive = async move {
        let _ = connection.await;
    };
    let server = async move {
        let mut request = [0_u8; 4];
        peer.read_exact(&mut request)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(&request, b"GET ");
        peer.write_all(response)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    };
    // The connection must keep driving while the caller reads the body.
    let _driver = tokio::task::spawn_local(drive);
    let request = Request::new(Full::new(Bytes::new()));
    let peer = tokio::task::spawn_local(server);
    let answer = sender.send_request(request).await;
    peer.await.unwrap_or_else(|e| panic!("peer task: {e}"));
    answer
}

#[tokio::test]
async fn http1_truncation_is_typed_but_bad_chunk_framing_stays_backend() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let head = raw_http1_response(b"HTTP/1.1 200 OK\r\nContent-Len")
                .await
                .unwrap_err();
            let head = unreachable_store().transport_failure(&head, false);
            let body = raw_http1_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx")
                .await
                .unwrap()
                .into_body();
            let body = read_capped(body, 9, &ResponseByteCounter::new(), None)
                .await
                .unwrap_err();
            let malformed =
                raw_http1_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n")
                    .await
                    .unwrap()
                    .into_body();
            let malformed = read_capped(malformed, 9, &ResponseByteCounter::new(), None)
                .await
                .unwrap_err();
            assert!(
                matches!(malformed, RootStoreError::Backend(_)),
                "{malformed:?}"
            );
            for err in [head, body] {
                assert!(
                    matches!(
                        err,
                        RootStoreError::Transport {
                            cause: TransportCause::CutOff,
                            ..
                        }
                    ),
                    "{err:?}"
                );
            }
        })
        .await;
}

#[tokio::test]
async fn an_http1_error_status_decides_without_a_complete_body() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let store = unreachable_store();
            for (reply, expected) in [
                (
                    &b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\n\r\nx"[..],
                    RootStoreError::Unavailable {
                        operation: "GET root",
                        status: 503,
                    },
                ),
                (
                    &b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nx"[..],
                    RootStoreError::UnexpectedStatus {
                        operation: "GET root",
                        status: 500,
                        token: None,
                    },
                ),
            ] {
                let answer = raw_http1_response(reply).await.unwrap();
                assert_eq!(
                    read_root_response(&store, ResponseBody::wrap(answer, None)).await,
                    Err(expected),
                );
            }
        })
        .await;
}

#[tokio::test]
async fn a_body_cutoff_after_a_tls_error_stays_backend() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let answer = raw_http1_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx")
                .await
                .unwrap();
            let mut answer = ResponseBody::wrap(answer, None);
            answer.body_mut().prior_tls_error = true;
            let err = read_root_response(&unreachable_store(), answer)
                .await
                .unwrap_err();
            assert!(matches!(err, RootStoreError::Backend(_)), "{err:?}");
        })
        .await;
}
