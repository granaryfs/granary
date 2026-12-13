// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Exercise the shipped service over TLS with an explicitly shielded fake.
//! Compare requests reaching the shield with calls reaching the origin.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};
use granary_net::accept::AcceptConfig;
use granary_store::shield::{ShieldConfig, ShieldMode, ShieldedStore};
use hyper::body::Bytes;
use tokio::sync::watch;
use tokio::time::{error::Elapsed, timeout};

use super::{
    BASE, BRIEF, Duration, GENEROUS, H2, Loopback, assert_extent_refusals, await_head, bin_body,
    pause, plant, ranged, read_body, spawn, target_for,
};
use crate::adapter::{GrainService, READ_PERMITS, TEST_WORKER_THREADS};
use crate::admission::DECLARED_MAX_EXTENT;
use crate::fake::FakeSeam;

/// The fake seam with a gate on bin reads, so a row can hold the one
/// origin read open while identical requests pile up behind it. Every
/// other method passes straight through.
struct Held {
    inner: FakeSeam,
    gate: watch::Receiver<bool>,
    bin_reads: Arc<AtomicU64>,
}

impl BinStore for Held {
    async fn put_bin(
        &self,
        digest: &[u8; DIGEST_LEN],
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.inner.put_bin(digest, bytes).await
    }

    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.inner.put_meta(volume, id, bytes).await
    }

    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        self.inner.get_meta(volume, id).await
    }

    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.bin_reads.fetch_add(1, Ordering::SeqCst);
        let mut gate = self.gate.clone();
        assert!(gate.wait_for(|open| *open).await.is_ok(), "gate closed");
        self.inner.get_bin_range(digest, offset, len).await
    }
}

impl RootStore for Held {
    async fn put_root(&self, volume: &str, seq: u64, bytes: Vec<u8>) -> Result<(), RootStoreError> {
        self.inner.put_root(volume, seq, bytes).await
    }

    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.inner.get_root(volume, seq).await
    }

    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        self.inner.read_hint(volume, cached).await
    }

    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.inner.write_hint(volume, seq).await
    }

    async fn max_seq(&self, volume: &str) -> Result<Option<u64>, RootStoreError> {
        self.inner.max_seq(volume).await
    }

    async fn max_seq_above(&self, volume: &str, floor: u64) -> Result<Option<u64>, RootStoreError> {
        self.inner.max_seq_above(volume, floor).await
    }
}

struct ShieldLoop {
    server: Loopback<ShieldedStore<Held>>,
    open: watch::Sender<bool>,
    bin_reads: Arc<AtomicU64>,
}

impl ShieldLoop {
    async fn start(mode: ShieldMode, held: bool) -> Self {
        Self::configured(mode, held, None).await
    }

    async fn configured(mode: ShieldMode, held: bool, ceiling: Option<u64>) -> Self {
        let inner = FakeSeam::default();
        plant(&inner).await;
        let bin_reads = Arc::new(AtomicU64::new(0));
        let (open, gate) = watch::channel(!held);
        let config = ShieldConfig {
            mode,
            max_extent: DECLARED_MAX_EXTENT,
            max_fills: 64,
            max_waiters_per_fill: 64,
            retain_max_bytes: 1 << 20,
            retain_max_entries: 64,
        };
        let mut builder = ShieldedStore::builder(
            Held {
                inner,
                gate,
                bin_reads: Arc::clone(&bin_reads),
            },
            config,
        );
        if let Some(ceiling) = ceiling {
            builder = builder.memory_ceiling(ceiling);
        }
        let store = Arc::new(builder.build());
        let service = GrainService::new(Arc::clone(&store), BASE, TEST_WORKER_THREADS);
        let server = Loopback::serve_store(store, service, AcceptConfig::default()).await;
        Self {
            server,
            open,
            bin_reads,
        }
    }

    fn origin_bin_reads(&self) -> u64 {
        self.bin_reads.load(Ordering::SeqCst)
    }

    // An entered request may still be choosing between leading and waiting.
    // Wait for each one to reach the gated origin or register as a waiter.
    async fn wait_for_reads(&self, count: u64) {
        let arrived = until(|| {
            let waiting = self.server.store.stats().active_waiters();
            self.origin_bin_reads()
                .saturating_add(u64::try_from(waiting).unwrap_or(u64::MAX))
                >= count
        })
        .await;
        assert!(arrived.is_ok(), "requests never arrived");
    }
}

async fn until(predicate: impl Fn() -> bool) -> Result<(), Elapsed> {
    timeout(GENEROUS, async {
        while !predicate() {
            pause(Duration::from_millis(5)).await;
        }
    })
    .await
}

fn slice(from: usize, to: usize) -> Vec<u8> {
    bin_body()
        .get(from..to)
        .unwrap_or_else(|| panic!("invalid fixture extent"))
        .to_vec()
}

/// Only the admitted range should count as a shield request.
#[tokio::test]
async fn admission_refusals_never_reach_the_shield() {
    let fixture = ShieldLoop::start(ShieldMode::Retain, false).await;
    assert_extent_refusals(&fixture.server).await;
    let before = fixture.server.store.stats();
    assert_eq!(before.requests(), 0, "refused requests reached the shield");
    assert_eq!(fixture.origin_bin_reads(), 0);

    let mut client = fixture.server.h1().await;
    let reply = ranged(&mut client, "bytes=0-99").await;
    assert_eq!(reply.status, 206);
    assert_eq!(reply.body, bin_body());
    let after = fixture.server.store.stats();
    assert_eq!((after.requests(), after.origin_reads()), (1, 1));
}

/// A hit still goes through admission and returns the same body and headers.
#[tokio::test]
async fn retained_repeats_cost_granary_a_request_but_not_an_origin_read() {
    let rows = [
        ("bytes=0-99", 0, 100, "bytes 0-99/*"),
        ("bytes=10-49", 10, 50, "bytes 10-49/*"),
    ];
    let mut origin = Vec::new();
    for mode in [ShieldMode::PassThrough, ShieldMode::Retain] {
        let fixture = ShieldLoop::start(mode, false).await;
        for (value, from, to, content_range) in rows {
            for _ in 0..5 {
                let mut client = fixture.server.h1().await;
                let reply = ranged(&mut client, value).await;
                assert_eq!(reply.status, 206, "{mode:?} {value}");
                assert_eq!(
                    reply.field("content-range"),
                    Some(content_range),
                    "{mode:?} {value}"
                );
                assert_eq!(reply.body, slice(from, to), "{mode:?} {value}");
                assert_eq!(
                    reply.field("cache-control"),
                    Some("max-age=31536000, immutable")
                );
                assert_eq!(reply.field("etag"), None);
            }
        }
        let stats = fixture.server.store.stats();
        assert_eq!(stats.requests(), 10, "{mode:?}");
        assert_eq!(stats.origin_reads(), fixture.origin_bin_reads(), "{mode:?}");
        origin.push((mode, stats.requests(), stats.hits(), stats.origin_reads()));
    }
    assert_eq!(
        origin,
        vec![
            (ShieldMode::PassThrough, 10, 0, 10),
            // The overlapping interval needs its own fill.
            (ShieldMode::Retain, 10, 8, 2),
        ]
    );
}

/// A range wider than the bin returns the available tail on every request.
#[tokio::test]
async fn the_short_overhang_read_is_served_but_never_shared() {
    let fixture = ShieldLoop::start(ShieldMode::Retain, false).await;
    let value = format!("bytes=0-{}", u64::from(DECLARED_MAX_EXTENT) - 1);
    for _ in 0..3 {
        let mut client = fixture.server.h1().await;
        let reply = ranged(&mut client, &value).await;
        assert_eq!(reply.status, 206);
        assert_eq!(reply.field("content-range"), Some("bytes 0-99/*"));
        assert_eq!(reply.body, bin_body());
    }
    let stats = fixture.server.store.stats();
    assert_eq!(
        (
            stats.requests(),
            stats.origin_reads(),
            stats.resident_entries(),
            stats.hits()
        ),
        (3, 3, 0, 0)
    );
}

/// Hold the origin until every TLS connection has a pending read.
#[tokio::test]
async fn identical_concurrent_misses_collapse_at_the_wire() {
    const CLIENTS: u64 = 8;
    let mut seen = Vec::new();
    for mode in [ShieldMode::PassThrough, ShieldMode::Collapse] {
        let fixture = ShieldLoop::start(mode, true).await;
        let mut tasks = Vec::new();
        for _ in 0..CLIENTS {
            let mut client = fixture.server.h1().await;
            tasks.push(spawn(
                async move { ranged(&mut client, "bytes=0-99").await },
            ));
        }
        // Every request is inside the server before the origin answers:
        // in the store (pass-through) or parked on the one fill.
        fixture.wait_for_reads(CLIENTS).await;
        let parked = fixture.server.store.stats();
        assert!(fixture.open.send(true).is_ok());
        for task in tasks {
            let reply = task.await.unwrap_or_else(|e| panic!("client: {e}"));
            assert_eq!(reply.status, 206, "{mode:?}");
            assert_eq!(reply.body, bin_body(), "{mode:?}");
        }
        let done = fixture.server.store.stats();
        seen.push((
            mode,
            u64::try_from(parked.active_waiters()).unwrap_or(u64::MAX),
            done.requests(),
            done.collapsed(),
            done.origin_reads(),
            fixture.origin_bin_reads(),
        ));
    }
    assert_eq!(
        seen,
        vec![
            (ShieldMode::PassThrough, 0, CLIENTS, 0, CLIENTS, CLIENTS),
            (
                ShieldMode::Collapse,
                CLIENTS - 1,
                CLIENTS,
                CLIENTS - 1,
                1,
                1
            ),
        ]
    );
}

/// Each waiting request still holds a server read permit. With retention
/// the queued requests can hit after the first group releases its permits.
#[tokio::test]
async fn the_read_permits_bound_how_many_misses_one_node_collapses() {
    const CLIENTS: u64 = 12;
    let permits = u64::try_from(READ_PERMITS).unwrap_or(u64::MAX);
    let mut seen = Vec::new();
    for mode in [ShieldMode::PassThrough, ShieldMode::Retain] {
        let fixture = ShieldLoop::start(mode, true).await;
        let mut tasks = Vec::new();
        for _ in 0..CLIENTS {
            let mut client = fixture.server.h1().await;
            tasks.push(spawn(
                async move { ranged(&mut client, "bytes=0-99").await },
            ));
        }
        fixture.wait_for_reads(permits).await;
        // A negative arm: nothing more gets in while the origin is held.
        pause(BRIEF).await;
        let held = fixture.server.store.stats();
        let free = fixture.server.service.read_permits_available();
        let in_store = fixture.origin_bin_reads();
        assert!(fixture.open.send(true).is_ok());
        for task in tasks {
            let reply = task.await.unwrap_or_else(|e| panic!("client: {e}"));
            assert_eq!(reply.status, 206, "{mode:?}");
            assert_eq!(reply.body, bin_body(), "{mode:?}");
        }
        let done = fixture.server.store.stats();
        seen.push((
            mode,
            held.requests(),
            free,
            in_store,
            done.requests(),
            done.hits(),
            done.origin_reads(),
        ));
    }
    assert_eq!(
        seen,
        vec![
            // Eight in the store at once, twelve origin reads in all.
            (
                ShieldMode::PassThrough,
                permits,
                0,
                permits,
                CLIENTS,
                0,
                CLIENTS
            ),
            // One origin read; seven collapsed, four queued then hit.
            (
                ShieldMode::Retain,
                permits,
                0,
                1,
                CLIENTS,
                CLIENTS - permits,
                1
            ),
        ]
    );
}

/// Larger than h2's initial 65,535-byte window, so each unread body
/// holds its server-side buffer even after the response head arrives.
const WIDE_BIN: usize = 256 * 1024;
const WIDE_BYTES: u64 = WIDE_BIN as u64;

async fn wide_fixture(held: bool, ceiling: u64) -> (ShieldLoop, Vec<u8>, String) {
    let fixture = ShieldLoop::configured(ShieldMode::Retain, held, Some(ceiling)).await;
    let bin = vec![0x71; WIDE_BIN];
    let target = target_for(&bin);
    let digest = *GrainId::of(&bin).digest();
    assert!(
        fixture
            .server
            .store
            .put_bin(&digest, bin.clone())
            .await
            .is_ok()
    );
    (fixture, bin, target)
}

type OpenRead = (H2, h2::client::ResponseFuture, h2::SendStream<Bytes>);

async fn open_wide_read(fixture: &ShieldLoop, target: &str) -> OpenRead {
    let mut client = fixture.server.h2().await;
    let range = format!("bytes=0-{}", WIDE_BIN - 1);
    let (response, send) = client.open("GET", target, &[("range", &range)], true).await;
    (client, response, send)
}

struct StalledRead {
    // Keep the connection alive even after a stream reset so that the
    // reset and the connection drop can each prove their own release.
    _client: H2,
    send: h2::SendStream<Bytes>,
    body: h2::RecvStream,
}

impl StalledRead {
    async fn park((client, response, send): OpenRead) -> Self {
        let response = await_head(response).await;
        assert_eq!(response.status().as_u16(), 206);
        assert!(!response.body().is_end_stream());
        Self {
            _client: client,
            send,
            body: response.into_body(),
        }
    }

    async fn finish(&mut self, expected: &[u8]) {
        let received = timeout(GENEROUS, read_body(&mut self.body))
            .await
            .unwrap_or_else(|e| panic!("h2 body did not finish: {e}"));
        assert_eq!(received, expected);
    }

    fn reset(&mut self) {
        self.send.send_reset(h2::Reason::CANCEL);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ReadAccounting {
    charged_bytes: u64,
    peak_charged_bytes: u64,
    resident_bytes: u64,
    copied_out_bytes: u64,
    native_bytes: u64,
    hits: u64,
    fills: u64,
    collapsed: u64,
    bypass_budget_full: u64,
    origin_reads: u64,
    active_fills: usize,
    active_waiters: usize,
}

async fn assert_read_accounting(
    fixture: &ShieldLoop,
    shield: &ReadAccounting,
    body_bytes: u64,
    free_permits: usize,
) {
    let budget = fixture.server.service.read_budget();
    let settled = until(|| {
        (
            budget.in_flight(),
            fixture.server.service.read_permits_available(),
        ) == (body_bytes, free_permits)
    })
    .await;
    assert!(
        settled.is_ok(),
        "read budget and permits did not settle at {body_bytes} bytes and {free_permits} permits \
         (got {} bytes and {} permits)",
        budget.in_flight(),
        fixture.server.service.read_permits_available()
    );
    assert_eq!(budget.in_flight(), body_bytes);
    assert_eq!(
        fixture.server.service.read_permits_available(),
        free_permits
    );

    let stats = fixture.server.store.stats();
    assert_eq!(
        &ReadAccounting {
            charged_bytes: stats.charged_bytes(),
            peak_charged_bytes: stats.peak_charged_bytes(),
            resident_bytes: stats.resident_bytes(),
            copied_out_bytes: stats.copied_out_bytes(),
            native_bytes: stats.native_bytes(),
            hits: stats.hits(),
            fills: stats.fills(),
            collapsed: stats.collapsed(),
            bypass_budget_full: stats.bypass_budget_full(),
            origin_reads: stats.origin_reads(),
            active_fills: stats.active_fills(),
            active_waiters: stats.active_waiters(),
        },
        shield
    );
    assert_eq!(fixture.origin_bin_reads(), shield.origin_reads);
}

/// A stalled fill and three stalled hits each hold a response copy in
/// the server's read budget. The shield ceiling covers the single
/// retained buffer. Finishing, resetting and disconnecting release
/// the response copies while the retained buffer stays charged.
#[tokio::test]
async fn stalled_filled_and_hit_responses_hold_separate_copy_charges() {
    let (fixture, bin, target) = wide_fixture(false, 2 * WIDE_BYTES).await;
    assert_read_accounting(&fixture, &ReadAccounting::default(), 0, READ_PERMITS).await;

    let mut leader = StalledRead::park(open_wide_read(&fixture, &target).await).await;
    let mut shield = ReadAccounting {
        charged_bytes: WIDE_BYTES,
        peak_charged_bytes: WIDE_BYTES,
        resident_bytes: WIDE_BYTES,
        copied_out_bytes: WIDE_BYTES,
        fills: 1,
        origin_reads: 1,
        ..ReadAccounting::default()
    };
    // Permits have already returned even though the response is parked.
    assert_read_accounting(&fixture, &shield, WIDE_BYTES, READ_PERMITS).await;

    let mut hits = Vec::new();
    for _ in 0..3 {
        hits.push(StalledRead::park(open_wide_read(&fixture, &target).await).await);
        shield.hits += 1;
        shield.copied_out_bytes += WIDE_BYTES;
        assert_read_accounting(&fixture, &shield, shield.copied_out_bytes, READ_PERMITS).await;
    }

    leader.finish(&bin).await;
    assert_read_accounting(&fixture, &shield, 3 * WIDE_BYTES, READ_PERMITS).await;
    let mut reset = hits.pop().unwrap_or_else(|| panic!("missing parked hit"));
    reset.reset();
    assert_read_accounting(&fixture, &shield, 2 * WIDE_BYTES, READ_PERMITS).await;
    drop(hits);
    assert_read_accounting(&fixture, &shield, 0, READ_PERMITS).await;
    drop(reset);
}

/// Before the origin answers, the shield ceiling covers the fill's
/// reservation. When the waiters collapse, it covers the one retained
/// buffer and the server's read budget holds a copy for each response.
#[tokio::test]
async fn stalled_collapsed_responses_hold_one_copy_charge_each() {
    const READERS: usize = 4;
    let (fixture, bin, target) = wide_fixture(true, 2 * WIDE_BYTES).await;
    let mut pending = Vec::new();
    for _ in 0..READERS {
        pending.push(open_wide_read(&fixture, &target).await);
    }
    let waiters = (READERS - 1) as u64;
    fixture.wait_for_reads(READERS as u64).await;
    let mut shield = ReadAccounting {
        charged_bytes: WIDE_BYTES,
        peak_charged_bytes: WIDE_BYTES,
        fills: 1,
        origin_reads: 1,
        active_fills: 1,
        active_waiters: READERS - 1,
        ..ReadAccounting::default()
    };
    assert_read_accounting(&fixture, &shield, 0, READ_PERMITS - READERS).await;
    assert!(fixture.open.send(true).is_ok());

    let mut stalled = Vec::new();
    for request in pending {
        stalled.push(StalledRead::park(request).await);
    }
    shield.active_fills = 0;
    shield.active_waiters = 0;
    shield.collapsed = waiters;
    shield.resident_bytes = WIDE_BYTES;
    shield.copied_out_bytes = READERS as u64 * WIDE_BYTES;
    assert_read_accounting(&fixture, &shield, shield.copied_out_bytes, READ_PERMITS).await;

    let mut completed = stalled
        .pop()
        .unwrap_or_else(|| panic!("missing parked response"));
    completed.finish(&bin).await;
    assert_read_accounting(&fixture, &shield, waiters * WIDE_BYTES, READ_PERMITS).await;
    let mut reset = stalled
        .pop()
        .unwrap_or_else(|| panic!("missing parked response"));
    reset.reset();
    assert_read_accounting(&fixture, &shield, (waiters - 1) * WIDE_BYTES, READ_PERMITS).await;
    drop(stalled);
    assert_read_accounting(&fixture, &shield, 0, READ_PERMITS).await;
    drop(reset);
}

/// With a ceiling too small for a fill, the shield holds no charge or
/// retained bytes. The server's read budget still charges each native
/// response until it is delivered or cancelled.
#[tokio::test]
async fn stalled_native_bypasses_hold_a_read_charge_without_a_shield_charge() {
    let (fixture, bin, target) = wide_fixture(false, WIDE_BYTES - 1).await;
    let mut first = StalledRead::park(open_wide_read(&fixture, &target).await).await;
    let mut shield = ReadAccounting {
        native_bytes: WIDE_BYTES,
        bypass_budget_full: 1,
        origin_reads: 1,
        ..ReadAccounting::default()
    };
    assert_read_accounting(&fixture, &shield, WIDE_BYTES, READ_PERMITS).await;

    let mut second = StalledRead::park(open_wide_read(&fixture, &target).await).await;
    shield.native_bytes += WIDE_BYTES;
    shield.bypass_budget_full += 1;
    shield.origin_reads += 1;
    assert_read_accounting(&fixture, &shield, 2 * WIDE_BYTES, READ_PERMITS).await;

    first.finish(&bin).await;
    assert_read_accounting(&fixture, &shield, WIDE_BYTES, READ_PERMITS).await;
    second.reset();
    assert_read_accounting(&fixture, &shield, 0, READ_PERMITS).await;
}
