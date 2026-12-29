// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Readers of a healthy server that has more reads than it can serve at once.

use super::*;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// How long the server lets a read wait for a permit before it answers 503.
const PERMIT_TIMEOUT: Duration = Duration::from_secs(5);

/// A server with a fixed number of read permits. Each read holds one for
/// `service`, and a read that gets none within [`PERMIT_TIMEOUT`] is refused.
struct BusyServer {
    permits: Arc<Semaphore>,
    service: Duration,
    frame: Vec<u8>,
    arrivals: Mutex<Vec<Instant>>,
}

impl BusyServer {
    fn new(permits: usize, service: Duration, frame: Vec<u8>) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits)),
            service,
            frame,
            arrivals: Mutex::default(),
        }
    }
}

impl BinStore for BusyServer {
    async fn put_bin(&self, _: &[u8; DIGEST_LEN], _: Vec<u8>) -> Result<bool, RootStoreError> {
        unimplemented!("the fetcher never writes")
    }

    async fn put_meta(&self, _: &str, _: &GrainId, _: Vec<u8>) -> Result<bool, RootStoreError> {
        unimplemented!("the fetcher never writes")
    }

    async fn get_meta(&self, _: &str, _: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        unimplemented!("these tests read bins")
    }

    async fn get_bin_range(
        &self,
        _: &[u8; DIGEST_LEN],
        _: u64,
        _: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.arrivals.lock().unwrap().push(TokioSyncRuntime.now());
        let Ok(permit) = tokio::time::timeout(PERMIT_TIMEOUT, self.permits.acquire()).await else {
            return Err(RootStoreError::Unavailable {
                operation: "GET bin",
                status: 503,
            });
        };
        let _permit = permit.unwrap();
        TokioSyncRuntime.sleep(self.service).await;
        Ok(self.frame.clone())
    }
}

fn frame() -> (GrainId, Vec<u8>, u32) {
    frame_for(&mut GrainCodec::new().unwrap(), b"served in the end")
}

/// One client's cold read: whether it got the bytes, and after how long.
async fn read(server: &BusyServer, id: GrainId, unpacked_len: u32) -> (bool, Duration) {
    let started = TokioSyncRuntime.now();
    let mut state = FetchState::new().unwrap();
    let want = Want::BinRange {
        id,
        digest: [0x42; DIGEST_LEN],
        offset: 0,
        comp_len: u32::try_from(server.frame.len()).unwrap(),
        unpacked_len,
    };
    let results = Fetcher::new(server, &mut state)
        .fetch(None, [want])
        .await
        .unwrap();
    let got_bytes = match results.get(&id) {
        Some(Ok(bytes)) => bytes == b"served in the end",
        Some(Err(FetchError::Remote(RootStoreError::Unavailable { .. }))) => false,
        other => panic!("neither the bytes nor a 503: {other:?}"),
    };
    (got_bytes, started.elapsed())
}

/// A read of a server whose only permit is taken for `busy`: whether it was
/// served, after how long, and the arrivals of its requests.
async fn read_while_busy(busy: Duration) -> (bool, Duration, Vec<Duration>) {
    let (id, frame, unpacked_len) = frame();
    let server = BusyServer::new(1, Duration::ZERO, frame);
    let held = Arc::clone(&server.permits).try_acquire_owned().unwrap();
    let started = TokioSyncRuntime.now();
    let released = TokioSyncRuntime.spawn(async move {
        TokioSyncRuntime.sleep(busy).await;
        drop(held);
    });
    let (got_bytes, after) = read(&server, id, unpacked_len).await;
    released.await.unwrap();
    let arrivals = server.arrivals.lock().unwrap();
    let arrivals = arrivals.iter().map(|at| *at - started).collect();
    (got_bytes, after, arrivals)
}

/// The server is busy for less than two permit waits: the second try waits
/// at the server until the permit is free.
#[tokio::test(start_paused = true)]
async fn a_read_outlasts_a_server_busy_for_eight_seconds() {
    let (got_bytes, after, arrivals) = read_while_busy(Duration::from_secs(8)).await;
    assert_eq!((got_bytes, arrivals.len()), (true, 2), "{after:?}");
}

#[tokio::test(start_paused = true)]
async fn a_read_outlasts_a_server_busy_for_twelve_seconds() {
    let (got_bytes, after, arrivals) = read_while_busy(Duration::from_secs(12)).await;
    assert_eq!((got_bytes, arrivals.len()), (true, 3), "{after:?}");
}

/// The third try starts after 11.25 s at the earliest and waits 5 s at the
/// server.
#[tokio::test(start_paused = true)]
async fn a_read_outlasts_a_server_busy_for_sixteen_seconds() {
    let (got_bytes, after, arrivals) = read_while_busy(Duration::from_secs(16)).await;
    assert_eq!((got_bytes, arrivals.len()), (true, 3), "{after:?}");
}

/// A server that always refuses gets three tries, with both waits in their
/// limits, and the read fails within 17.5 s.
#[tokio::test(start_paused = true)]
async fn a_read_ends_with_the_third_refusal() {
    // The paused clock rounds each timer up to a millisecond.
    let rounding = Duration::from_millis(2);
    let (mut first_waits, mut second_waits) = (BTreeSet::new(), BTreeSet::new());
    for _ in 0..20 {
        let (got_bytes, after, arrivals) = read_while_busy(Duration::from_mins(1)).await;
        assert!(!got_bytes);
        let [first, second, third] = arrivals[..] else {
            panic!("three tries, not {arrivals:?}");
        };
        let wait = second.checked_sub(first + PERMIT_TIMEOUT).unwrap();
        assert!(
            (Duration::from_millis(250)..=Duration::from_millis(500) + rounding).contains(&wait),
            "first wait {wait:?}"
        );
        first_waits.insert(wait);
        let wait = third.checked_sub(second + PERMIT_TIMEOUT).unwrap();
        assert!(
            (Duration::from_secs(1)..=Duration::from_secs(2) + rounding).contains(&wait),
            "second wait {wait:?}"
        );
        second_waits.insert(wait);
        assert!(after <= Duration::from_millis(17_500) + rounding * 3);
    }
    assert!(first_waits.len() > 1, "always {first_waits:?}");
    assert!(second_waits.len() > 1, "always {second_waits:?}");
}

/// Tokio polls the read before its timeout, so at the deadline itself the read
/// must hold back a retry whose wait has just ended.
#[tokio::test(start_paused = true)]
async fn a_retry_due_exactly_at_the_pair_deadline_sends_nothing() {
    let seam = CountingSeam::default();
    let [(digest, want), _] = two_bins(&seam);
    let mut slot = Slot {
        charge: 0,
        want,
        refusals: 1,
        step: None,
    };
    let mut counters = ReadPathCounters::default();
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let now = TokioSyncRuntime.now();
    let tie = slot.poll_step(&mut cx, &seam, Some(now), &mut counters);
    assert!(tie.is_pending());
    assert_eq!(
        (
            seam.bin_call_count(&digest),
            counters.origin_requests_total()
        ),
        (0, 0)
    );
    let later = Some(now + Duration::from_millis(1));
    // The seam answers with the second poll.
    let before = slot.poll_step(&mut cx, &seam, later, &mut counters);
    assert!(before.is_pending());
    assert_eq!(
        (
            seam.bin_call_count(&digest),
            counters.origin_requests_total()
        ),
        (1, 1)
    );
}

/// Every client starts at once. Returns how many got the bytes, the longest
/// failed read, and the distinct times at which requests arrived.
async fn herd(clients: usize) -> (usize, Option<Duration>, BTreeSet<Duration>) {
    let (id, frame, unpacked_len) = frame();
    let server = Arc::new(BusyServer::new(8, Duration::from_millis(100), frame));
    let started = TokioSyncRuntime.now();
    let reads: Vec<_> = (0..clients)
        .map(|_| {
            let server = Arc::clone(&server);
            TokioSyncRuntime.spawn(async move { read(&server, id, unpacked_len).await })
        })
        .collect();
    let mut got_bytes = 0;
    let mut failed = None;
    for read in reads {
        match read.await.unwrap() {
            (true, _) => got_bytes += 1,
            (false, after) => failed = failed.max(Some(after)),
        }
    }
    let arrivals = server.arrivals.lock().unwrap();
    let arrivals = arrivals.iter().map(|at| *at - started).collect();
    (got_bytes, failed, arrivals)
}

/// As many readers as the server can serve within one permit wait.
#[tokio::test(start_paused = true)]
async fn a_herd_the_server_can_serve_in_one_wait_is_served() {
    let (got_bytes, _, arrivals) = herd(400).await;
    assert_eq!((got_bytes, arrivals.len()), (400, 1));
}

#[tokio::test(start_paused = true)]
async fn a_refused_herd_comes_back_spread_out_and_is_served() {
    let (got_bytes, failed, arrivals) = herd(1_000).await;
    assert_eq!(got_bytes, 1_000, "the others failed after {failed:?}");
    assert!(arrivals.len() > 100, "{} arrival times", arrivals.len());
}

/// More readers than the server can serve within their three tries. Retries do
/// not cost it capacity: it still serves about as many as it can in 16 s, at 80
/// a second, and every other read ends in time.
#[tokio::test(start_paused = true)]
async fn an_oversized_herd_gets_what_the_server_can_deliver() {
    let (got_bytes, failed, _) = herd(5_000).await;
    assert!((1_200..5_000).contains(&got_bytes), "{got_bytes} served");
    let failed = failed.unwrap();
    assert!(failed <= Duration::from_millis(17_510), "{failed:?}");
}

/// Puts two bins into `seam` and returns the digest and the want of each.
fn two_bins(seam: &CountingSeam) -> [([u8; DIGEST_LEN], Want); 2] {
    let mut codec = GrainCodec::new().unwrap();
    [(0xC1, b"refused".as_slice()), (0xC2, b"served")].map(|(byte, payload)| {
        let (id, frame, unpacked_len) = frame_for(&mut codec, payload);
        let digest = [byte; DIGEST_LEN];
        let want = Want::BinRange {
            id,
            digest,
            offset: 0,
            comp_len: u32::try_from(frame.len()).unwrap(),
            unpacked_len,
        };
        seam.seed_bin(digest, frame);
        (digest, want)
    })
}

/// The seam refuses the batch's first call only, until the other want has its
/// answer. From then on it refuses every call.
#[tokio::test(start_paused = true)]
async fn one_refused_want_does_not_fail_the_others_of_its_batch() {
    let seam = CountingSeam::default();
    let [(refused, first), (served, second)] = two_bins(&seam);
    let (first_id, second_id) = (first.id(), second.id());
    seam.shed(1);
    let mut state = FetchState::new().unwrap();
    let mut done = Vec::new();
    let wants = [first, second].map(Ok::<_, std::convert::Infallible>);
    let Ok(()) = Fetcher::new(&seam, &mut state)
        .fetch_streaming(None, wants, |id, result, _| {
            // The served want is complete: every later call is refused.
            seam.shed(usize::MAX);
            done.push((id, result.is_ok()));
            0
        })
        .await;
    assert_eq!(done, [(second_id, true), (first_id, false)]);
    assert_eq!(
        (seam.bin_call_count(&refused), seam.bin_call_count(&served)),
        (3, 1)
    );
    // Halved once, then one slot for the served want.
    assert_eq!(state.window(), FETCH_WINDOW / 2 + 1);
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_batch_sends_nothing_more() {
    let seam = CountingSeam::default();
    let [(first, one), (second, two)] = two_bins(&seam);
    seam.shed(usize::MAX);
    let mut state = FetchState::new().unwrap();
    let mut fetcher = Fetcher::new(&seam, &mut state);
    let batch = fetcher.fetch(None, [one, two]);
    // Shorter than the first wait.
    let cut = tokio::time::timeout(Duration::from_millis(100), batch).await;
    assert!(cut.is_err());
    TokioSyncRuntime.sleep(Duration::from_secs(10)).await;
    assert_eq!(
        (seam.bin_call_count(&first), seam.bin_call_count(&second)),
        (1, 1)
    );
}

#[tokio::test(start_paused = true)]
async fn a_missing_object_is_asked_for_once() {
    let seam = CountingSeam::default();
    let digest = [0xC3; DIGEST_LEN];
    let id = GrainId::of(b"nowhere");
    let started = TokioSyncRuntime.now();
    let mut state = FetchState::new().unwrap();
    let results = Fetcher::new(&seam, &mut state)
        .fetch(
            None,
            [Want::BinRange {
                id,
                digest,
                offset: 0,
                comp_len: 8,
                unpacked_len: 8,
            }],
        )
        .await
        .unwrap();
    assert!(matches!(
        results.get(&id),
        Some(Err(FetchError::Remote(RootStoreError::NotFound)))
    ));
    assert_eq!(seam.bin_call_count(&digest), 1);
    assert_eq!(started.elapsed(), Duration::ZERO);
}
