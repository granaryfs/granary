// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Poll gated reads by hand to fix the interleaving. Admission races start
//! scoped threads together.

use super::{
    Budget, Delivery, DeliveryPin, Key, Lease, ShieldBuilder, ShieldConfig, ShieldMode,
    ShieldStats, ShieldedStore, Verification, lock,
};
use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::manifest::GrainRef;
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

// ------------------------------------------------------------ fixture

/// Holds every origin answer until opened.
#[derive(Debug)]
pub(super) struct Gate {
    open: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl Gate {
    /// Releases parked origin responses and wakes their readers.
    pub(super) fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
        for w in std::mem::take(&mut *lock(&self.wakers)) {
            w.wake();
        }
    }

    /// Parks subsequent origin reads until the gate opens again.
    pub(super) fn close(&self) {
        self.open.store(false, Ordering::SeqCst);
    }
}

struct GateWait<'a>(&'a Gate);

impl Future for GateWait<'_> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0.open.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        lock(&self.0.wakers).push(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadFault {
    MissingRoot,
    RootError,
    MetaError,
}

/// A scripted origin with the pinned `get_bin_range` semantics: short
/// read on overhang, an error for `len == 0` or a start at/after the end.
#[derive(Debug)]
pub(super) struct Origin {
    pub(super) bins: Mutex<BTreeMap<[u8; DIGEST_LEN], Vec<u8>>>,
    pub(super) gate: Gate,
    pub(super) reads: AtomicU64,
    last_range_addr: AtomicUsize,
    pub(super) meta_reads: Arc<AtomicU64>,
    pub(super) fail_next: AtomicU64,
    overread: bool,
    pub(super) corrupt_next: AtomicU64,
    park_refill: AtomicBool,
    pub(super) fault: Option<ReadFault>,
    pub(super) root: Option<Vec<u8>>,
    #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
    pub(super) follow_roots: BTreeMap<u64, Vec<u8>>,
    #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
    pub(super) follow_root_fault: Option<u64>,
    #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
    pub(super) follow_root_advance: Option<(u64, std::time::Duration)>,
    #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
    pub(super) follow_root_reads: AtomicU64,
    pub(super) meta: BTreeMap<GrainId, Vec<u8>>,
}

impl Origin {
    pub(super) fn new(open: bool) -> Self {
        Self {
            bins: Mutex::new(BTreeMap::new()),
            gate: Gate {
                open: AtomicBool::new(open),
                wakers: Mutex::new(Vec::new()),
            },
            reads: AtomicU64::new(0),
            last_range_addr: AtomicUsize::new(0),
            meta_reads: Arc::default(),
            fail_next: AtomicU64::new(0),
            overread: false,
            corrupt_next: AtomicU64::new(0),
            park_refill: AtomicBool::new(false),
            fault: None,
            root: None,
            #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
            follow_roots: BTreeMap::new(),
            #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
            follow_root_fault: None,
            #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
            follow_root_advance: None,
            #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
            follow_root_reads: AtomicU64::new(0),
            meta: BTreeMap::new(),
        }
    }

    /// Plants deterministic bytes under their digest.
    pub(super) fn plant(&self, tag: &[u8], len: usize) -> [u8; DIGEST_LEN] {
        let bytes: Vec<u8> = (0..len)
            .map(|i| {
                u8::try_from(i % 251).unwrap_or_else(|e| panic!("{e}"))
                    ^ tag.first().copied().unwrap_or(0)
            })
            .collect();
        let digest = *GrainId::of(&bytes).digest();
        lock(&self.bins).insert(digest, bytes);
        digest
    }
}

impl BinStore for Origin {
    async fn put_bin(&self, _: &[u8; DIGEST_LEN], _: Vec<u8>) -> Result<bool, RootStoreError> {
        Ok(true)
    }
    async fn put_meta(&self, _: &str, _: &GrainId, _: Vec<u8>) -> Result<bool, RootStoreError> {
        Ok(true)
    }
    async fn get_meta(&self, _: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        self.meta_reads.fetch_add(1, Ordering::SeqCst);
        if self.fault == Some(ReadFault::MetaError) {
            return Err(RootStoreError::Backend("injected metadata failure".into()));
        }
        Ok(self
            .meta
            .get(id)
            .cloned()
            .unwrap_or_else(|| b"meta".to_vec()))
    }
    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        GateWait(&self.gate).await;
        if self
            .fail_next
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(RootStoreError::Backend("injected origin failure".into()));
        }
        let bins = lock(&self.bins);
        let Some(bin) = bins.get(digest) else {
            return Err(RootStoreError::NotFound);
        };
        let start = usize::try_from(offset).unwrap_or_else(|e| panic!("{e}"));
        if len == 0 || start >= bin.len() {
            return Err(RootStoreError::Backend("Invalid range".into()));
        }
        let len = len.saturating_add(u32::from(self.overread));
        let end = (start + usize::try_from(len).unwrap_or_else(|e| panic!("{e}"))).min(bin.len());
        let mut out = bin[start..end].to_vec();
        if self
            .corrupt_next
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
            && let Some(b) = out.last_mut()
        {
            *b ^= 0x5a;
            if self.park_refill.load(Ordering::SeqCst) {
                self.gate.close();
            }
        }
        self.last_range_addr
            .store(out.as_ptr().addr(), Ordering::SeqCst);
        Ok(out)
    }
}

impl RootStore for Origin {
    async fn put_root(&self, _: &str, _: u64, _: Vec<u8>) -> Result<(), RootStoreError> {
        Ok(())
    }
    async fn get_root(&self, _: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        if self.fault == Some(ReadFault::MissingRoot) {
            return Ok(None);
        }
        if self.fault == Some(ReadFault::RootError) {
            return Err(RootStoreError::Backend("injected root failure".into()));
        }
        #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
        if !self.follow_roots.is_empty() {
            self.follow_root_reads.fetch_add(1, Ordering::SeqCst);
            if let Some((target, duration)) = self.follow_root_advance
                && seq == target
            {
                tokio::task::yield_now().await;
                tokio::time::advance(duration).await;
            }
            if self.follow_root_fault == Some(seq) {
                return Err(RootStoreError::Backend("injected root failure".into()));
            }
            return Ok(self.follow_roots.get(&seq).cloned());
        }
        Ok(Some(
            self.root
                .clone()
                .unwrap_or_else(|| seq.to_be_bytes().to_vec()),
        ))
    }
    async fn read_hint(&self, _: &str, _: Option<&HintToken>) -> Result<HintRead, RootStoreError> {
        Ok(HintRead::Missing)
    }
    async fn write_hint(&self, _: &str, _: u64) -> Result<(), RootStoreError> {
        Ok(())
    }
    async fn max_seq(&self, _: &str) -> Result<Option<u64>, RootStoreError> {
        Ok(Some(7))
    }
    async fn max_seq_above(&self, _: &str, _: u64) -> Result<Option<u64>, RootStoreError> {
        Ok(Some(8))
    }
}

#[derive(Default)]
struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Polls a pinned future once with the supplied waker.
pub(super) fn poll_once<F: Future + ?Sized>(f: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(waker))
}

pub(super) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    match poll_once(f.as_mut(), Waker::noop()) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("request still pending with the origin gate open"),
    }
}

pub(super) const fn cfg(mode: ShieldMode) -> ShieldConfig {
    ShieldConfig {
        mode,
        max_extent: 4096,
        max_fills: 8,
        max_waiters_per_fill: 16,
        retain_max_bytes: 64 * 1024,
        retain_max_entries: 64,
    }
}

/// Samples disabled, cancelled, settled and evicted occupancy through the store API.
#[test]
fn metrics_stats_tracks_fill_waiter_and_retention_lifetimes() {
    assert!(
        ShieldedStore::builder(Origin::new(true), cfg(ShieldMode::Collapse))
            .build()
            .metrics_stats()
            .is_none()
    );
    let (origin, digest) = planted();
    let store = ShieldedStore::builder(
        origin,
        ShieldConfig {
            retain_max_entries: 1,
            ..cfg(ShieldMode::Retain)
        },
    )
    .metrics(true)
    .build();
    let occupancy = || {
        let stats = store.metrics_stats().unwrap();
        (
            stats.active_fills,
            stats.active_waiters,
            stats.resident_entries,
            stats.resident_bytes,
        )
    };
    let mut fill = std::pin::pin!(store.get_bin_range(&digest, 0, 100));
    assert!(poll_once(fill.as_mut(), Waker::noop()).is_pending());
    {
        let mut cancelled = std::pin::pin!(store.get_bin_range(&digest, 0, 100));
        assert!(poll_once(cancelled.as_mut(), Waker::noop()).is_pending());
        assert_eq!(occupancy(), (1, 1, 0, 0));
    }
    assert_eq!(occupancy(), (1, 0, 0, 0));
    let mut shared = std::pin::pin!(store.get_bin_range(&digest, 0, 100));
    assert!(poll_once(shared.as_mut(), Waker::noop()).is_pending());
    store.inner.gate.open();
    assert_eq!(block_on(fill).unwrap(), block_on(shared).unwrap());
    assert_eq!(occupancy(), (0, 0, 1, 100));
    block_on(store.get_bin_range(&digest, 100, 50)).unwrap();
    assert_eq!(occupancy(), (0, 0, 1, 50));
    assert_eq!(store.metrics_stats().unwrap().evictions, 1);
}

pub(super) type Read<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<u8>, RootStoreError>> + Send + 'a>>;

/// Builds one range request for the scripted origin.
pub(super) fn read<'a>(
    s: &'a ShieldedStore<Origin>,
    d: &'a [u8; DIGEST_LEN],
    off: u64,
    len: u32,
) -> Read<'a> {
    Box::pin(s.get_bin_range(d, off, len))
}

/// Poll every request once with the gate shut, then drive them in order
/// so each leader settles before its waiters are polled again.
fn burst<'a>(
    s: &'a ShieldedStore<Origin>,
    reqs: Vec<Read<'a>>,
) -> Vec<Result<Vec<u8>, RootStoreError>> {
    let mut pending = Vec::new();
    for mut r in reqs {
        let wk = Arc::new(CountingWaker::default());
        let waker = Waker::from(Arc::clone(&wk));
        assert!(poll_once(r.as_mut(), &waker).is_pending(), "gate is shut");
        pending.push((r, wk));
    }
    s.inner.gate.open();
    pending
        .into_iter()
        .map(|(r, wk)| {
            assert!(wk.0.load(Ordering::SeqCst) > 0, "request was not woken");
            block_on(r)
        })
        .collect()
}

// -------------------------------------------------------------- modes

#[test]
fn pass_through_sends_every_identical_read_to_the_origin() {
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::PassThrough));
    let d = s.inner.plant(b"a", 1000);
    let got = burst(&s, (0..8).map(|_| read(&s, &d, 100, 200)).collect());
    let want = lock(&s.inner.bins)[&d][100..300].to_vec();
    assert!(got.iter().all(|r| r.as_ref() == Ok(&want)));
    let st = s.stats();
    assert_eq!(s.inner.reads.load(Ordering::SeqCst), 8);
    assert_eq!((st.requests, st.origin_reads), (8, 8));
    assert_eq!((st.collapsed, st.hits, st.resident_entries), (0, 0, 0));
}

#[test]
fn collapse_answers_identical_concurrent_misses_with_one_origin_read() {
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::Collapse));
    let d = s.inner.plant(b"a", 1000);
    let got = burst(&s, (0..8).map(|_| read(&s, &d, 100, 200)).collect());
    let want = lock(&s.inner.bins)[&d][100..300].to_vec();
    assert!(got.iter().all(|r| r.as_ref() == Ok(&want)));
    let st = s.stats();
    assert_eq!(s.inner.reads.load(Ordering::SeqCst), 1);
    assert_eq!((st.requests, st.collapsed, st.origin_reads), (8, 7, 1));
    // Collapse keeps nothing once the fill completes.
    assert_eq!(
        (st.resident_entries, st.active_fills, st.active_waiters),
        (0, 0, 0)
    );
    let again = block_on(s.get_bin_range(&d, 100, 200));
    assert_eq!(again, Ok(want));
    assert_eq!(s.stats().origin_reads, 2);
}

#[test]
fn identity_is_the_exact_interval_never_an_overlap() {
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::Collapse));
    let d = s.inner.plant(b"a", 1000);
    // Same digest, overlapping or contained or adjacent extents: none share.
    let shapes = [
        (100, 200, 100..300),
        (100, 199, 100..299),
        (101, 199, 101..300),
        (0, 300, 0..300),
        (300, 100, 300..400),
    ];
    let got = burst(
        &s,
        shapes.iter().map(|&(o, l, _)| read(&s, &d, o, l)).collect(),
    );
    let bins = lock(&s.inner.bins);
    for (r, (_, _, range)) in got.iter().zip(shapes) {
        assert_eq!(r.as_deref(), Ok(&bins[&d][range]));
    }
    let st = s.stats();
    assert_eq!((st.requests, st.collapsed, st.origin_reads), (5, 0, 5));
}

#[test]
fn waiters_are_woken_when_the_fill_settles() {
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::Collapse));
    let d = s.inner.plant(b"a", 1000);
    let mut lead = read(&s, &d, 0, 64);
    let mut wait = read(&s, &d, 0, 64);
    let wk = Arc::new(CountingWaker::default());
    let waker = Waker::from(Arc::clone(&wk));
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(wait.as_mut(), &waker).is_pending());
    assert_eq!(s.stats().active_waiters, 1);
    s.inner.gate.open();
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_ready());
    assert_eq!(
        wk.0.load(Ordering::SeqCst),
        1,
        "settling the fill must wake its waiter"
    );
    assert!(matches!(
        poll_once(wait.as_mut(), &waker),
        Poll::Ready(Ok(_))
    ));
}

#[test]
fn retain_turns_a_repeat_into_a_hit_and_a_changed_digest_into_a_miss() {
    let s = ShieldedStore::new(Origin::new(true), cfg(ShieldMode::Retain));
    let old = s.inner.plant(b"a", 1000);
    let new = s.inner.plant(b"b", 1000);
    for _ in 0..3 {
        assert_eq!(
            block_on(s.get_bin_range(&old, 0, 500)),
            Ok(lock(&s.inner.bins)[&old][..500].to_vec())
        );
    }
    let st = s.stats();
    assert_eq!((st.requests, st.hits, st.origin_reads), (3, 2, 1));
    assert_eq!(
        block_on(s.get_bin_range(&new, 0, 500)),
        Ok(lock(&s.inner.bins)[&new][..500].to_vec())
    );
    let st = s.stats();
    assert_eq!((st.requests, st.hits, st.origin_reads), (4, 2, 2));
    assert_eq!((st.resident_entries, st.resident_bytes), (2, 1000));
}

#[test]
fn retention_evicts_least_recently_used_within_both_bounds() {
    let mut c = cfg(ShieldMode::Retain);
    c.retain_max_bytes = 1000;
    c.retain_max_entries = 3;
    let s = ShieldedStore::new(Origin::new(true), c);
    let d = s.inner.plant(b"a", 4000);
    let r = |o: u64, l: u32| block_on(s.get_bin_range(&d, o, l)).map(|v| v.len());
    // Three 300-byte entries fit both bounds.
    assert_eq!(
        (r(0, 300), r(300, 300), r(600, 300)),
        (Ok(300), Ok(300), Ok(300))
    );
    // Touch the first so the second becomes least recent.
    assert_eq!(r(0, 300), Ok(300));
    assert_eq!(s.stats().hits, 1);
    // A fourth entry exceeds the entry bound: evicts (300,300).
    assert_eq!(r(900, 100), Ok(100));
    let st = s.stats();
    assert_eq!((st.resident_entries, st.resident_bytes), (3, 700));
    assert_eq!(r(0, 300), Ok(300));
    assert_eq!(s.stats().hits, 2, "the recently used entry survived");
    // A 500-byte entry exceeds the BYTE bound (700 + 500 > 1000): evicts
    // the least recent entries until it fits.
    assert_eq!(r(1000, 500), Ok(500));
    let st = s.stats();
    assert_eq!((st.resident_bytes, st.resident_entries), (900, 3));
    assert_eq!(r(300, 300), Ok(300));
    let st = s.stats();
    assert_eq!(st.origin_reads, 6, "the evicted entry must miss");
    assert_eq!((st.resident_bytes, st.resident_entries), (800, 2));
    // One entry larger than the whole budget is declined, never admitted.
    let mut c = cfg(ShieldMode::Retain);
    c.retain_max_bytes = 100;
    let s = ShieldedStore::new(Origin::new(true), c);
    let d = s.inner.plant(b"a", 4000);
    assert_eq!(
        block_on(s.get_bin_range(&d, 0, 200)).map(|v| v.len()),
        Ok(200)
    );
    let st = s.stats();
    assert_eq!((st.resident_bytes, st.resident_entries), (0, 0));
}

// ------------------------------------------------------------- bounds

#[test]
fn reads_wider_than_max_extent_or_empty_pass_through() {
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::Retain));
    let d = s.inner.plant(b"a", 10_000);
    let mut empty = [read(&s, &d, 0, 0), read(&s, &d, 0, 0)];
    for req in &mut empty {
        assert!(poll_once(req.as_mut(), Waker::noop()).is_pending());
    }
    let st = s.stats();
    assert_eq!(s.inner.reads.load(Ordering::SeqCst), 2);
    assert_eq!((st.active_fills, st.active_waiters), (0, 0));
    s.inner.gate.open();
    for req in empty {
        assert!(matches!(block_on(req), Err(RootStoreError::Backend(_))));
    }
    assert_eq!(
        block_on(s.get_bin_range(&d, 0, 4097)).map(|v| v.len()),
        Ok(4097)
    );
    assert_eq!(
        block_on(s.get_bin_range(&d, 0, 4097)).map(|v| v.len()),
        Ok(4097)
    );
    let st = s.stats();
    assert_eq!(
        (st.requests, st.origin_reads, st.resident_entries, st.hits),
        (4, 4, 0, 0)
    );
}

#[test]
fn waiter_and_fill_bounds_pass_excess_requests_through() {
    let mut c = cfg(ShieldMode::Collapse);
    c.max_waiters_per_fill = 2;
    c.max_fills = 1;
    let s = ShieldedStore::new(Origin::new(false), c);
    let d = s.inner.plant(b"a", 1000);
    // 1 leader + 2 waiters + 2 over the waiter bound, then a second
    // distinct key with the single fill slot taken.
    let mut reqs: Vec<Read<'_>> = (0..5).map(|_| read(&s, &d, 0, 100)).collect();
    reqs.push(read(&s, &d, 100, 100));
    for req in &mut reqs {
        assert!(poll_once(req.as_mut(), Waker::noop()).is_pending());
    }
    let st = s.stats();
    assert_eq!((st.active_fills, st.active_waiters), (1, 2));
    assert_eq!(st.origin_reads, 4);
    assert_eq!(st.waiter_limit_bypasses(), 2);
    assert_eq!(st.fill_limit_bypasses(), 1);
    assert_eq!(st.no_proof_bypasses(), 0);
    s.inner.gate.open();
    for (i, req) in reqs.into_iter().enumerate() {
        let range = if i == 5 { 100..200 } else { 0..100 };
        assert_eq!(block_on(req), Ok(lock(&s.inner.bins)[&d][range].to_vec()));
    }
    assert_eq!(s.stats().collapsed, 2);
}

// ------------------------------------------------------------ failure

#[test]
fn a_leader_dropped_mid_fill_hands_the_fill_to_a_waiter() {
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::Retain));
    let d = s.inner.plant(b"a", 1000);
    let mut lead = read(&s, &d, 0, 64);
    let mut w1 = read(&s, &d, 0, 64);
    let mut w2 = read(&s, &d, 0, 64);
    let (k1, k2) = (
        Arc::new(CountingWaker::default()),
        Arc::new(CountingWaker::default()),
    );
    let (wk1, wk2) = (Waker::from(Arc::clone(&k1)), Waker::from(Arc::clone(&k2)));
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(w1.as_mut(), &wk1).is_pending());
    assert!(poll_once(w2.as_mut(), &wk2).is_pending());
    drop(lead); // the initiating client went away
    let woken = (k1.0.load(Ordering::SeqCst), k2.0.load(Ordering::SeqCst));
    assert_eq!(woken, (1, 1), "both waiters are woken");
    let st = s.stats();
    assert_eq!((st.origin_reads, st.active_fills), (1, 0));
    // Re-plan: w1 becomes the new leader, w2 waits on it.
    assert!(poll_once(w1.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(w2.as_mut(), Waker::noop()).is_pending());
    s.inner.gate.open();
    let want = lock(&s.inner.bins)[&d][..64].to_vec();
    assert_eq!(block_on(w1), Ok(want.clone()));
    assert_eq!(block_on(w2), Ok(want));
    let st = s.stats();
    assert_eq!(
        (st.collapsed, st.origin_reads, st.resident_entries),
        (1, 2, 1)
    );
}

#[test]
fn a_departed_waiter_frees_its_slot() {
    let mut c = cfg(ShieldMode::Collapse);
    c.max_waiters_per_fill = 1;
    let s = ShieldedStore::new(Origin::new(false), c);
    let d = s.inner.plant(b"a", 1000);
    let mut lead = read(&s, &d, 0, 64);
    let mut w = read(&s, &d, 0, 64);
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(w.as_mut(), Waker::noop()).is_pending());
    assert_eq!(s.stats().active_waiters, 1);
    drop(w);
    assert_eq!(s.stats().active_waiters, 0);
    let mut w = read(&s, &d, 0, 64);
    assert!(poll_once(w.as_mut(), Waker::noop()).is_pending());
    assert_eq!(s.stats().active_waiters, 1, "the slot was released");
    s.inner.gate.open();
    assert!(block_on(lead).is_ok());
    assert!(block_on(w).is_ok());
}

#[test]
fn an_origin_error_is_never_shared_or_cached() {
    let (s, d) = plain_ceilinged(64);
    s.inner.gate.open.store(false, Ordering::SeqCst);
    s.inner.fail_next.store(1, Ordering::SeqCst);
    let got = burst(&s, (0..4).map(|_| read(&s, &d, 0, 64)).collect());
    // The leader sees ITS error; each waiter reads the origin itself.
    assert!(matches!(&got[0], Err(RootStoreError::Backend(_))));
    let want = lock(&s.inner.bins)[&d][..64].to_vec();
    assert!(got[1..].iter().all(|r| r.as_ref() == Ok(&want)));
    let st = s.stats();
    assert_eq!(
        (st.origin_reads, st.collapsed, st.resident_entries),
        (4, 0, 0)
    );
    assert_eq!(
        (st.peak_charged_bytes, st.charged_bytes, st.active_fills),
        (64, 0, 0)
    );
    assert_eq!(block_on(s.get_bin_range(&d, 0, 64)), Ok(want));
    let st = s.stats();
    assert_eq!(
        (st.origin_reads, st.resident_entries, st.charged_bytes),
        (5, 1, 64)
    );
}

#[test]
fn a_missing_bin_is_not_found_for_every_request_and_not_cached() {
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::Retain));
    let d = [7u8; DIGEST_LEN];
    let got = burst(&s, (0..3).map(|_| read(&s, &d, 0, 64)).collect());
    assert!(got.iter().all(|r| *r == Err(RootStoreError::NotFound)));
    assert_eq!(s.stats().resident_entries, 0);
}

#[test]
fn short_and_overlong_reads_are_returned_but_never_shared_or_retained() {
    for (offset, overread, range) in [(990, false, 990..1000), (0, true, 0..51)] {
        let (mut s, d) = plain_ceilinged(50);
        s.inner.gate.open.store(false, Ordering::SeqCst);
        s.inner.overread = overread;
        let got = burst(&s, (0..3).map(|_| read(&s, &d, offset, 50)).collect());
        let want = lock(&s.inner.bins)[&d][range].to_vec();
        assert!(got.iter().all(|r| r.as_ref() == Ok(&want)));
        let st = s.stats();
        assert_eq!(
            (st.collapsed, st.resident_entries, st.origin_reads),
            (0, 0, 3)
        );
        assert_eq!(
            (st.peak_charged_bytes, st.charged_bytes, st.active_fills),
            (50, 0, 0)
        );
        s.inner.overread = false;
        let fresh = block_on(s.get_bin_range_lease(&d, 0, 50)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fresh.source(), LeaseSource::Filled);
        assert_eq!(s.stats().charged_bytes, 50);
    }
}

#[test]
fn a_restart_is_a_cold_replacement() {
    let origin = Origin::new(true);
    let d = origin.plant(b"a", 1000);
    let s = ShieldedStore::new(origin, cfg(ShieldMode::Retain));
    assert!(block_on(s.get_bin_range(&d, 0, 64)).is_ok());
    assert!(block_on(s.get_bin_range(&d, 0, 64)).is_ok());
    assert_eq!(s.stats().hits, 1);
    let origin = s.inner;
    let s = ShieldedStore::new(origin, cfg(ShieldMode::Retain));
    assert!(block_on(s.get_bin_range(&d, 0, 64)).is_ok());
    let st = s.stats();
    assert_eq!((st.hits, st.origin_reads), (0, 1));
}

#[test]
fn cancelled_and_replaced_wakers_are_released_before_completion() {
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::Collapse));
    let d = s.inner.plant(b"a", 1000);
    let mut lead = read(&s, &d, 0, 64);
    assert!(poll_once(lead.as_mut(), Waker::noop()).is_pending());
    let old = Arc::new(CountingWaker::default());
    let new = Arc::new(CountingWaker::default());
    let mut wait = read(&s, &d, 0, 64);
    for _ in 0..32 {
        let mut cancelled = read(&s, &d, 0, 64);
        let waker = Waker::from(Arc::clone(&old));
        assert!(poll_once(wait.as_mut(), &waker).is_pending());
        assert!(poll_once(cancelled.as_mut(), &waker).is_pending());
        drop(cancelled);
        assert!(poll_once(wait.as_mut(), &Waker::from(Arc::clone(&new))).is_pending());
    }
    assert_eq!(Arc::strong_count(&old), 1);
    assert_eq!(Arc::strong_count(&new), 2);
    s.inner.gate.open();
    let result = block_on(lead);
    assert_eq!(result, Ok(lock(&s.inner.bins)[&d][..64].to_vec()));
    assert_eq!(block_on(wait), result);
    assert_eq!(old.0.load(Ordering::SeqCst), 0);
    assert_eq!(new.0.load(Ordering::SeqCst), 1);
}

/// Checks that a 64-byte read at `offset` returns the planted bytes.
#[track_caller]
fn assert_reads_64(s: &ShieldedStore<Origin>, d: &[u8; DIGEST_LEN], offset: u64) {
    assert_eq!(
        block_on(s.get_bin_range(d, offset, 64)),
        Ok(extent_bytes(&lock(&s.inner.bins)[d], offset, 64).to_vec())
    );
}

/// A store that retains two 64-byte extents of one bin. It has read the extents
/// at byte offsets 64 and 0, in this order, and its next read rolls the recency
/// tick over.
#[track_caller]
fn two_entries_before_rollover() -> (ShieldedStore<Origin>, [u8; DIGEST_LEN]) {
    let mut c = cfg(ShieldMode::Retain);
    c.retain_max_entries = 2;
    c.retain_max_bytes = 128;
    let s = ShieldedStore::new(Origin::new(true), c);
    let d = s.inner.plant(b"a", 1000);
    assert_reads_64(&s, &d, 64);
    assert_reads_64(&s, &d, 0);
    lock(&s.table).tick = u64::MAX;
    (s, d)
}

#[test]
fn recency_rollover_preserves_both_retention_limits() {
    let (s, d) = two_entries_before_rollover();
    assert_reads_64(&s, &d, 128);
    assert_reads_64(&s, &d, 0);
    assert_eq!(s.stats().hits, 1);
    assert_reads_64(&s, &d, 64);
    assert_eq!(s.stats().origin_reads, 4);
    assert_eq!(
        (s.stats().resident_entries, s.stats().resident_bytes),
        (2, 128)
    );
}

#[test]
fn recency_rollover_keeps_the_order_for_the_next_eviction() {
    let (s, d) = two_entries_before_rollover();
    // 128 arrives after the rollover, so 0 is now the least recent.
    assert_reads_64(&s, &d, 128);
    assert_reads_64(&s, &d, 192);
    assert_reads_64(&s, &d, 128);
    assert_eq!((s.stats().hits, s.stats().origin_reads), (1, 4));
}

#[test]
fn zero_limits_disable_only_the_corresponding_work() {
    for (fills, waiters, bytes, entries, reads, retained) in [
        (0, 1, 64, 1, 2, 0),
        (1, 0, 64, 1, 2, 1),
        (1, 1, 0, 1, 1, 0),
        (1, 1, 64, 0, 1, 0),
    ] {
        let s = ShieldedStore::new(
            Origin::new(false),
            ShieldConfig {
                max_fills: fills,
                max_waiters_per_fill: waiters,
                retain_max_bytes: bytes,
                retain_max_entries: entries,
                max_extent: 64,
                mode: ShieldMode::Retain,
            },
        );
        let d = s.inner.plant(b"a", 1000);
        let got = burst(&s, vec![read(&s, &d, 0, 64), read(&s, &d, 0, 64)]);
        let want = lock(&s.inner.bins)[&d][..64].to_vec();
        assert_eq!(got, [Ok(want.clone()), Ok(want)]);
        assert_eq!(
            (s.stats().origin_reads, s.stats().resident_entries),
            (reads, retained)
        );
    }
}

#[test]
fn everything_but_bin_ranges_passes_straight_through() {
    let s = ShieldedStore::new(Origin::new(true), cfg(ShieldMode::Retain));
    let id = GrainId::of(b"x");
    assert_eq!(block_on(s.get_meta("v", &id)), Ok(b"meta".to_vec()));
    assert_eq!(
        block_on(s.get_root("v", 3)),
        Ok(Some(3u64.to_be_bytes().to_vec()))
    );
    assert_eq!(block_on(s.max_seq("v")), Ok(Some(7)));
    assert_eq!(block_on(s.max_seq_above("v", 1)), Ok(Some(8)));
    assert_eq!(block_on(s.read_hint("v", None)), Ok(HintRead::Missing));
    assert_eq!(block_on(s.put_bin(id.digest(), b"x".to_vec())), Ok(true));
    assert_eq!(block_on(s.put_meta("v", &id, b"x".to_vec())), Ok(true));
    assert_eq!(block_on(s.put_root("v", 3, vec![])), Ok(()));
    assert_eq!(block_on(s.write_hint("v", 3)), Ok(()));
    assert_eq!(s.stats(), ShieldStats::default());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseSource {
    Filled,
    Collapsed,
    Hit,
    Native,
}

impl Lease {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Filled(v) | Self::Hit(v) | Self::Collapsed(v) => &v.bytes,
            Self::Native(v) => v,
        }
    }

    fn source(&self) -> LeaseSource {
        match self {
            Self::Filled(_) => LeaseSource::Filled,
            Self::Hit(_) => LeaseSource::Hit,
            Self::Collapsed(_) => LeaseSource::Collapsed,
            Self::Native(_) => LeaseSource::Native,
        }
    }
}

fn extent_bytes(bin: &[u8], offset: u64, len: u32) -> &[u8] {
    let start = usize::try_from(offset).unwrap_or_else(|e| panic!("{e}"));
    let size = usize::try_from(len).unwrap_or_else(|e| panic!("{e}"));
    &bin[start..][..size]
}

// Raw test grains let the accounting rows choose exact fill and scratch sizes.
fn ceilinged(
    origin: Origin,
    extents: &[([u8; DIGEST_LEN], u64, u32)],
    refill_attempts: u8,
    config: ShieldConfig,
    ceiling: u64,
) -> ShieldedStore<Origin> {
    ceilinged_with_cap(origin, extents, refill_attempts, config, ceiling, 0)
}

/// Builds a fixed shield with synthetic proofs and explicit budget caps.
fn ceilinged_with_cap(
    origin: Origin,
    extents: &[([u8; DIGEST_LEN], u64, u32)],
    refill_attempts: u8,
    config: ShieldConfig,
    ceiling: u64,
    cap: u64,
) -> ShieldedStore<Origin> {
    let frames = raw_frames(&origin, extents.iter().copied());
    ShieldedStore::builder(origin, config)
        .memory_ceiling(ceiling)
        .delivery_pin_cap(cap)
        .finish_verified(Verification {
            frames: super::FrameProofs::Map(frames),
            refill_attempts,
            raw: true,
            #[cfg(all(feature = "codec", feature = "crypto"))]
            release: ("fixture".into(), 1, GrainId::of(b"fixture")),
            #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
            signed_root: None,
        })
}

/// Builds test proofs by hashing the origin's unpacked test extents.
pub(super) fn raw_frames(
    origin: &Origin,
    extents: impl IntoIterator<Item = ([u8; DIGEST_LEN], u64, u32)>,
) -> BTreeMap<Key, GrainRef> {
    extents
        .into_iter()
        .map(|(digest, offset, len)| {
            let id = GrainId::of(extent_bytes(&lock(&origin.bins)[&digest], offset, len));
            (
                Key {
                    digest,
                    offset,
                    len,
                },
                GrainRef {
                    id,
                    unpacked_len: len,
                },
            )
        })
        .collect()
}

/// Builds a fixed retained shield with synthetic proofs.
pub(super) fn verified(
    origin: Origin,
    extents: &[([u8; DIGEST_LEN], u64, u32)],
    refill: u8,
) -> ShieldedStore<Origin> {
    ceilinged(origin, extents, refill, cfg(ShieldMode::Retain), 10_000)
}

fn planted() -> (Origin, [u8; DIGEST_LEN]) {
    let o = Origin::new(false);
    let d = o.plant(b"v", 1000);
    (o, d)
}

#[test]
fn verified_bad_fill_is_never_retained_nor_released_to_waiters() {
    let (o, d) = planted();
    let want = lock(&o.bins)[&d][100..300].to_vec();
    o.corrupt_next.store(1, Ordering::SeqCst);
    let s = verified(o, &[(d, 100, 200)], 0);
    let got = burst(&s, (0..8).map(|_| read(&s, &d, 100, 200)).collect());
    // The leader gets the origin's bad answer exactly as pass-through
    // would have given it (its reader refuses it); every waiter read the
    // origin itself and got healthy bytes.
    assert_ne!(got[0].as_ref().unwrap_or_else(|e| panic!("{e}")), &want);
    assert!(got[1..].iter().all(|r| r.as_ref() == Ok(&want)));
    let st = s.stats();
    assert_eq!(
        (st.rejected_fills, st.verified_fills, st.charged_bytes),
        (1, 0, 0)
    );
    assert_eq!((st.collapsed, st.origin_reads), (0, 8));
    assert_eq!((st.resident_entries, st.verified_fills), (0, 0));
    assert_eq!(s.inner.reads.load(Ordering::SeqCst), 8);
    // An ordinary reread afterwards is a fresh verified fill, then hits.
    assert_eq!(block_on(s.get_bin_range(&d, 100, 200)), Ok(want.clone()));
    assert_eq!(block_on(s.get_bin_range(&d, 100, 200)), Ok(want));
    let st = s.stats();
    assert_eq!((st.verified_fills, st.hits, st.resident_entries), (1, 1, 1));
    assert_eq!(st.active_fills, 0);
}

#[test]
fn verified_refill_recovers_inside_the_original_request() {
    let (o, d) = planted();
    let want = lock(&o.bins)[&d][100..300].to_vec();
    o.corrupt_next.store(1, Ordering::SeqCst);
    let s = verified(o, &[(d, 100, 200)], 1);
    let got = burst(&s, (0..8).map(|_| read(&s, &d, 100, 200)).collect());
    assert!(
        got.iter().all(|r| r.as_ref() == Ok(&want)),
        "every request healed in place"
    );
    let st = s.stats();
    assert_eq!(
        (st.rejected_fills, st.origin_reads, st.verified_fills),
        (1, 2, 1)
    );
    assert_eq!((st.collapsed, st.native_bytes), (7, 0));
    assert_eq!(s.inner.reads.load(Ordering::SeqCst), 2);
    assert_eq!(st.resident_entries, 1);
}

#[test]
fn verified_persistent_corruption_costs_bounded_origin_reads_and_retains_nothing() {
    let (o, d) = planted();
    o.corrupt_next.store(u64::MAX, Ordering::SeqCst);
    let s = verified(o, &[(d, 100, 200)], 1);
    let got = burst(&s, (0..8).map(|_| read(&s, &d, 100, 200)).collect());
    assert!(got.iter().all(Result::is_ok));
    let st = s.stats();
    // Leader: 1 + 1 refill; 7 waiters: one read each. Never more.
    assert_eq!(s.inner.reads.load(Ordering::SeqCst), 9);
    assert_eq!((st.rejected_fills, st.fills, st.native_bytes), (2, 1, 1600));
    assert_eq!((st.resident_entries, st.verified_fills), (0, 0));
}

#[test]
fn verified_unlisted_extents_pass_through_uncached() {
    let (o, d) = planted();
    let s = verified(o, &[(d, 100, 200)], 1);
    // Same bin, other extents; a bin the table does not name.
    let other = s.inner.plant(b"w", 1000);
    for (dd, off, len) in [(d, 100, 199), (d, 0, 200), (other, 100, 200)] {
        let got = burst(&s, (0..4).map(|_| read(&s, &dd, off, len)).collect());
        assert!(got.iter().all(Result::is_ok));
        s.inner.gate.open.store(false, Ordering::SeqCst);
    }
    let st = s.stats();
    assert_eq!((st.origin_reads, st.fills, st.resident_entries), (12, 0, 0));
    assert_eq!(st.no_proof_bypasses(), 12);
    assert_eq!(s.inner.reads.load(Ordering::SeqCst), 12);
}

#[test]
fn verified_cancelled_waiter_and_leader_leave_no_reservation() {
    let (o, d) = planted();
    let want = lock(&o.bins)[&d][100..300].to_vec();
    let s = verified(o, &[(d, 100, 200)], 0);
    let w = Waker::noop();
    let mut leader = read(&s, &d, 100, 200);
    let mut waiter = read(&s, &d, 100, 200);
    let mut keeper = read(&s, &d, 100, 200);
    assert!(poll_once(leader.as_mut(), w).is_pending());
    assert!(poll_once(waiter.as_mut(), w).is_pending());
    assert!(poll_once(keeper.as_mut(), w).is_pending());
    assert_eq!(s.stats().active_waiters, 2);
    assert_eq!(s.stats().charged_bytes, 200);
    drop(waiter);
    assert_eq!(s.stats().active_waiters, 1);
    drop(leader);
    assert_eq!(
        s.stats().charged_bytes,
        0,
        "a dropped leader releases its reservation"
    );
    s.inner.gate.open();
    assert_eq!(block_on(keeper), Ok(want));
    let st = s.stats();
    assert_eq!(
        (st.fills, st.verified_fills, st.resident_entries),
        (2, 1, 1)
    );
    assert_eq!(st.peak_charged_bytes, 400);
}

// ----------------------------------------------------- memory ceiling

type LeaseRead<'a> = Pin<Box<dyn Future<Output = Result<Lease, RootStoreError>> + Send + 'a>>;

fn lease<'a>(
    s: &'a ShieldedStore<Origin>,
    d: &'a [u8; DIGEST_LEN],
    off: u64,
    len: u32,
) -> LeaseRead<'a> {
    Box::pin(s.get_bin_range_lease(d, off, len))
}

/// Poll every request once (the gate may be shut or open), open the
/// gate, and drive all of them to completion, keeping every lease.
fn drive<'a>(
    s: &'a ShieldedStore<Origin>,
    mut reqs: Vec<LeaseRead<'a>>,
) -> Vec<Result<Lease, RootStoreError>> {
    let w = Waker::noop();
    let mut done: Vec<Option<Result<Lease, RootStoreError>>> = Vec::new();
    for r in &mut reqs {
        done.push(match poll_once(r.as_mut(), w) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        });
    }
    s.inner.gate.open();
    reqs.into_iter()
        .zip(done)
        .map(|(r, d)| d.unwrap_or_else(|| block_on(r)))
        .collect()
}

#[test]
fn ceiling_is_never_exceeded_by_concurrent_hits_waiters_and_fills() {
    let o = Origin::new(false);
    let d = o.plant(b"c", 4000);
    let extents: Vec<([u8; DIGEST_LEN], u64, u32)> = (0..8u64).map(|i| (d, i * 300, 200)).collect();
    let ceiling = 700;
    let s = ceilinged(o, &extents, 0, cfg(ShieldMode::Retain), ceiling);
    let s = &s;
    let mut held: Vec<Lease> = Vec::new();
    for round in 0..4 {
        let reqs: Vec<LeaseRead<'_>> = extents
            .iter()
            .flat_map(|e| (0..4).map(move |_| lease(s, &e.0, e.1, e.2)))
            .collect();
        let got = drive(s, reqs);
        for (i, r) in got.iter().enumerate() {
            let start = (i / 4) * 300;
            assert_eq!(
                r.as_ref().unwrap_or_else(|e| panic!("{e}")).bytes(),
                &lock(&s.inner.bins)[&d][start..][..200]
            );
        }
        let st = s.stats();
        assert!(st.charged_bytes <= ceiling, "round {round}: {st:?}");
        assert!(st.peak_charged_bytes <= ceiling, "round {round}: {st:?}");
        // Keep the previous round's leases alive across the next round.
        held = got
            .into_iter()
            .map(|r| r.unwrap_or_else(|e| panic!("{e}")))
            .collect();
    }
    let st = s.stats();
    assert_eq!(clone_budget(s).ceiling, ceiling);
    assert!(st.bypass_budget_full > 0, "{st:?}");
    assert!(
        st.hits > 0 && st.collapsed > 0 && st.verified_fills > 0,
        "{st:?}"
    );
    assert_eq!(st.active_fills, 0);
    drop(held);
    let st = s.stats();
    assert_eq!(
        st.charged_bytes, st.resident_bytes,
        "only retained buffers stay charged"
    );
    assert!(st.peak_charged_bytes <= ceiling);
}

#[test]
fn hits_and_waiters_share_one_charged_buffer() {
    let (o, d) = planted();
    let want = lock(&o.bins)[&d][100..300].to_vec();
    let s = verified(o, &[(d, 100, 200)], 0);
    let mut leases: Vec<Lease> = drive(&s, (0..4).map(|_| lease(&s, &d, 100, 200)).collect())
        .into_iter()
        .map(|r| r.unwrap_or_else(|e| panic!("{e}")))
        .collect();
    leases.push(block_on(s.get_bin_range_lease(&d, 100, 200)).unwrap_or_else(|e| panic!("{e}")));
    leases.push(block_on(s.get_bin_range_lease(&d, 100, 200)).unwrap_or_else(|e| panic!("{e}")));
    let sources: Vec<LeaseSource> = leases.iter().map(Lease::source).collect();
    let (filled, collapsed, hit) = (
        LeaseSource::Filled,
        LeaseSource::Collapsed,
        LeaseSource::Hit,
    );
    assert_eq!(sources, [filled, collapsed, collapsed, collapsed, hit, hit]);
    // One allocation behind every lease, charged once.
    let ptr = leases[0].bytes().as_ptr();
    assert!(
        leases
            .iter()
            .all(|l| l.bytes().as_ptr() == ptr && l.bytes() == want.as_slice())
    );
    let st = s.stats();
    assert_eq!(
        (st.charged_bytes, st.resident_bytes, st.peak_charged_bytes),
        (200, 200, 400)
    );
    assert_eq!((st.native_bytes, st.copied_out_bytes), (0, 0));
    drop(leases);
    assert_eq!(
        s.stats().charged_bytes,
        200,
        "the retained entry keeps its charge"
    );
    // The Vec trait path copies once at the boundary, outside the ceiling.
    assert_eq!(block_on(s.get_bin_range(&d, 100, 200)), Ok(want));
    let st = s.stats();
    assert_eq!((st.copied_out_bytes, st.charged_bytes), (200, 200));
}

#[test]
fn an_evicted_but_leased_buffer_stays_charged_until_the_last_lease_drops() {
    let (o, d) = planted();
    let mut config = cfg(ShieldMode::Retain);
    config.retain_max_entries = 1;
    let s = ceilinged(o, &[(d, 0, 200), (d, 200, 300)], 0, config, 10_000);
    s.inner.gate.open();
    let first = block_on(s.get_bin_range_lease(&d, 0, 200)).unwrap_or_else(|e| panic!("{e}"));
    let first_hit = block_on(s.get_bin_range_lease(&d, 0, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (first.source(), first_hit.source()),
        (LeaseSource::Filled, LeaseSource::Hit)
    );
    // The second extent evicts the first from the table (entry bound) ...
    let second = block_on(s.get_bin_range_lease(&d, 200, 300)).unwrap_or_else(|e| panic!("{e}"));
    let st = s.stats();
    assert_eq!(
        (st.evictions, st.resident_entries, st.resident_bytes),
        (1, 1, 300)
    );
    // ... but its buffer is still held, so it is still charged.
    assert_eq!(st.charged_bytes, 500);
    drop(first);
    assert_eq!(s.stats().charged_bytes, 500, "one lease still holds it");
    drop(first_hit);
    assert_eq!(s.stats().charged_bytes, 300, "back to retained-only");
    drop(second);
    assert_eq!(s.stats().charged_bytes, 300);
}

#[track_caller]
pub(super) fn clone_budget(store: &ShieldedStore<Origin>) -> Arc<Budget> {
    let Some(budget) = &store.budget else {
        panic!("missing budget");
    };
    Arc::clone(budget)
}

#[test]
fn a_shared_lease_keeps_its_bytes_and_charge_after_the_store_drops() {
    let (s, d) = plain_ceilinged(200);
    let want = lock(&s.inner.bins)[&d][..200].to_vec();
    let budget = clone_budget(&s);
    let frame = block_on(s.get_bin_range_lease(&d, 0, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(frame.source(), LeaseSource::Filled);
    let st = s.stats();
    assert_eq!((st.charged_bytes, st.resident_bytes), (200, 200));
    assert_eq!((st.copied_out_bytes, st.native_bytes), (0, 0));

    drop(s);
    assert_eq!(frame.bytes(), want.as_slice());
    assert_eq!(budget.charged.load(Ordering::Acquire), 200);
    drop(frame);
    assert_eq!(budget.charged.load(Ordering::Acquire), 0);
}

#[test]
fn a_full_budget_bypasses_to_the_origin_natively_and_retains_nothing() {
    let (o, d) = planted();
    let want = lock(&o.bins)[&d][100..300].to_vec();
    // Not even the future checked buffer fits.
    let s = ceilinged(o, &[(d, 100, 200)], 0, cfg(ShieldMode::Retain), 100);
    let got = drive(&s, (0..3).map(|_| lease(&s, &d, 100, 200)).collect());
    for r in &got {
        let l = r.as_ref().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (l.bytes(), l.source()),
            (want.as_slice(), LeaseSource::Native)
        );
    }
    let st = s.stats();
    assert_eq!((st.bypass_budget_full, st.fills, st.collapsed), (3, 0, 0));
    assert_eq!(
        (st.resident_entries, st.charged_bytes, st.peak_charged_bytes),
        (0, 0, 0)
    );
    assert_eq!((st.native_bytes, st.origin_reads), (600, 3));
    // The buffer fits alone. Both readers must reach the origin independently.
    let (o, d) = planted();
    let s = ceilinged(o, &[(d, 100, 200)], 0, cfg(ShieldMode::Retain), 300);
    let mut first = lease(&s, &d, 100, 200);
    let mut second = lease(&s, &d, 100, 200);
    assert!(poll_once(first.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(second.as_mut(), Waker::noop()).is_pending());
    let st = s.stats();
    assert_eq!(
        (st.active_fills, st.active_waiters, st.origin_reads),
        (0, 0, 2)
    );
    s.inner.gate.open();
    for read in [first, second] {
        assert!(
            block_on(read).is_ok_and(|l| {
                (l.bytes(), l.source()) == (want.as_slice(), LeaseSource::Native)
            })
        );
    }
    let st = s.stats();
    assert_eq!(
        (st.bypass_budget_full, st.fills, st.verified_fills),
        (2, 0, 0)
    );
    assert_eq!(
        (st.resident_entries, st.charged_bytes, st.peak_charged_bytes),
        (0, 0, 0)
    );
}

#[test]
fn a_rejected_fill_under_a_ceiling_releases_its_charge() {
    for refill in [0, 1] {
        let (o, d) = planted();
        o.gate.open();
        let healthy = lock(&o.bins)[&d][100..300].to_vec();
        let s = ceilinged(
            o,
            &[(d, 0, 100), (d, 100, 200)],
            refill,
            cfg(ShieldMode::Retain),
            1000,
        );
        assert!(block_on(s.get_bin_range_lease(&d, 0, 100)).is_ok());
        assert_eq!(s.stats().charged_bytes, 100);

        let rejected = 1 + u64::from(refill);
        s.inner.corrupt_next.store(rejected, Ordering::SeqCst);
        s.inner.gate.open.store(false, Ordering::SeqCst);
        let got = drive(&s, (0..3).map(|_| lease(&s, &d, 100, 200)).collect());
        let leader = got[0].as_ref().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(leader.source(), LeaseSource::Native);
        assert_ne!(leader.bytes(), healthy.as_slice());
        for waiter in &got[1..] {
            let waiter = waiter.as_ref().unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(waiter.source(), LeaseSource::Native);
            assert_eq!(waiter.bytes(), healthy.as_slice());
        }
        let st = s.stats();
        assert_eq!((st.fills, st.collapsed), (2, 0));
        assert_eq!(st.rejected_fills, rejected);
        assert_eq!((st.verified_fills, st.resident_entries), (1, 1));
        assert_eq!((st.charged_bytes, st.resident_bytes), (100, 100));
        assert_eq!((st.native_bytes, st.origin_reads), (600, 3 + rejected));
        assert_eq!(st.copied_out_bytes, 0);
    }
    // refill = 1 heals inside the request and charges the buffer once.
    let (o, d) = planted();
    o.gate.open();
    let healthy = lock(&o.bins)[&d][100..300].to_vec();
    o.corrupt_next.store(1, Ordering::SeqCst);
    let s = ceilinged(o, &[(d, 100, 200)], 1, cfg(ShieldMode::Retain), 1000);
    let l = block_on(s.get_bin_range_lease(&d, 100, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (l.bytes(), l.source()),
        (healthy.as_slice(), LeaseSource::Filled)
    );
    let st = s.stats();
    assert_eq!(
        (st.rejected_fills, st.origin_reads, st.verified_fills),
        (1, 2, 1)
    );
    assert_eq!((st.charged_bytes, st.resident_entries), (200, 1));
    assert!(st.peak_charged_bytes <= 400);
}

#[test]
fn cancelled_leader_and_waiter_under_a_ceiling_leave_no_reservation() {
    let (o, d) = planted();
    let want = lock(&o.bins)[&d][100..300].to_vec();
    o.gate.open();
    let s = ceilinged(
        o,
        &[(d, 0, 100), (d, 100, 200)],
        0,
        cfg(ShieldMode::Retain),
        1000,
    );
    assert!(block_on(s.get_bin_range(&d, 0, 100)).is_ok());
    assert_eq!(s.stats().charged_bytes, 100);
    s.inner.gate.open.store(false, Ordering::SeqCst);
    let noop = Waker::noop();
    let mut leader = lease(&s, &d, 100, 200);
    let mut waiter = lease(&s, &d, 100, 200);
    let mut keeper = lease(&s, &d, 100, 200);
    assert!(poll_once(leader.as_mut(), noop).is_pending());
    assert!(poll_once(waiter.as_mut(), noop).is_pending());
    assert!(poll_once(keeper.as_mut(), noop).is_pending());
    assert_eq!(
        s.stats().charged_bytes,
        300,
        "the fill's future buffer is reserved"
    );
    drop(waiter);
    assert_eq!(s.stats().charged_bytes, 300);
    drop(leader);
    assert_eq!(
        s.stats().charged_bytes,
        100,
        "a dropped leader releases its reservation"
    );
    // The keeper takes over the fill and is cancelled too.
    assert!(poll_once(keeper.as_mut(), noop).is_pending());
    assert_eq!(s.stats().charged_bytes, 300);
    drop(keeper);
    let st = s.stats();
    assert_eq!((st.charged_bytes, st.fills, st.active_fills), (100, 3, 0));
    s.inner.gate.open();
    let fresh = block_on(s.get_bin_range_lease(&d, 100, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (fresh.bytes(), fresh.source()),
        (want.as_slice(), LeaseSource::Filled)
    );
    drop(fresh);
    let st = s.stats();
    assert_eq!((st.charged_bytes, st.resident_bytes), (300, 300));
}

#[test]
fn cancelling_a_leader_during_a_refill_releases_the_reservation() {
    let (o, d) = planted();
    let want = lock(&o.bins)[&d][100..300].to_vec();
    o.corrupt_next.store(1, Ordering::SeqCst);
    o.park_refill.store(true, Ordering::SeqCst);
    let s = ceilinged(o, &[(d, 100, 200)], 1, cfg(ShieldMode::Retain), 400);

    let w = Waker::noop();
    let mut leader = lease(&s, &d, 100, 200);
    let mut waiter = lease(&s, &d, 100, 200);
    assert!(poll_once(leader.as_mut(), w).is_pending());
    assert!(poll_once(waiter.as_mut(), w).is_pending());
    assert_eq!(s.stats().active_waiters, 1);
    s.inner.gate.open();
    // The origin corrupts the first answer and closes the gate before
    // the refill can answer. The frame reservation spans both reads.
    assert!(poll_once(leader.as_mut(), w).is_pending());
    let parked = s.stats();
    assert_eq!(
        (parked.rejected_fills, parked.fills, parked.origin_reads),
        (1, 1, 2)
    );
    assert_eq!(
        (
            parked.charged_bytes,
            parked.active_fills,
            parked.resident_bytes
        ),
        (200, 1, 0)
    );

    drop(leader);
    let abandoned = s.stats();
    assert_eq!(
        (
            abandoned.charged_bytes,
            abandoned.active_fills,
            abandoned.resident_bytes
        ),
        (0, 0, 0)
    );
    // `fills` counts starts. The abandoned attempt never shared or
    // retained any bytes, and no successful verification was recorded.
    assert_eq!((abandoned.fills, abandoned.active_waiters), (1, 0));
    assert_eq!((abandoned.verified_fills, abandoned.resident_bytes), (0, 0));
    assert!(poll_once(waiter.as_mut(), w).is_pending());
    let takeover = s.stats();
    assert_eq!(
        (takeover.fills, takeover.active_fills, takeover.origin_reads),
        (2, 1, 3)
    );
    assert_eq!(takeover.charged_bytes, 200);
    drop(waiter);
    assert_eq!(s.stats().charged_bytes, 0);

    s.inner.gate.open();
    let fresh = block_on(s.get_bin_range_lease(&d, 100, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (fresh.bytes(), fresh.source()),
        (want.as_slice(), LeaseSource::Filled)
    );
    let done = s.stats();
    assert_eq!(
        (done.verified_fills, done.origin_reads, done.fills),
        (1, 4, 3)
    );
    assert_eq!((done.charged_bytes, done.resident_bytes), (200, 200));
    assert_eq!((done.copied_out_bytes, done.native_bytes), (0, 0));
}

// ------------------------------------------------------- reservations

/// An unverified shield under a ceiling (no decode scratch), gate open.
fn plain_ceilinged(ceiling: u64) -> (ShieldedStore<Origin>, [u8; DIGEST_LEN]) {
    let (builder, digest) = delivery_builder();
    (builder.memory_ceiling(ceiling).build(), digest)
}

#[test]
fn a_reservation_wider_than_the_ceiling_evicts_nothing() {
    let (s, d) = plain_ceilinged(500);
    assert!(block_on(s.get_bin_range(&d, 0, 100)).is_ok());
    assert!(block_on(s.get_bin_range(&d, 100, 100)).is_ok());
    let st = s.stats();
    assert_eq!((st.resident_entries, st.charged_bytes), (2, 200));
    // 600 > 500: no eviction can ever make room for this fill.
    let wide = block_on(s.get_bin_range_lease(&d, 300, 600)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(wide.source(), LeaseSource::Native);
    drop(wide);
    let st = s.stats();
    assert_eq!(st.bypass_budget_full, 1);
    assert_eq!(
        (st.evictions, st.resident_entries, st.charged_bytes),
        (0, 2, 200),
        "a reservation that can never fit must not flush the cache"
    );
    // The two hot ranges are still hits: no new origin read.
    let reads = st.origin_reads;
    for off in [0, 100] {
        let l = block_on(s.get_bin_range_lease(&d, off, 100)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(l.source(), LeaseSource::Hit);
    }
    assert_eq!(s.stats().origin_reads, reads);
}

#[test]
fn a_reservation_held_leases_block_evicts_nothing() {
    let (s, d) = plain_ceilinged(300);
    // A slow reader holds 150 bytes; 50 more are retained and unheld.
    let slow = block_on(s.get_bin_range_lease(&d, 0, 150)).unwrap_or_else(|e| panic!("{e}"));
    assert!(block_on(s.get_bin_range(&d, 150, 50)).is_ok());
    assert_eq!(s.stats().charged_bytes, 200);
    // 200 more needs 100 freed; only 50 are evictable. Evicting them
    // would cost a hot entry and still not admit the fill.
    let l = block_on(s.get_bin_range_lease(&d, 300, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(l.source(), LeaseSource::Native);
    drop(l);
    let st = s.stats();
    assert_eq!(st.bypass_budget_full, 1);
    assert_eq!(
        (st.evictions, st.resident_entries, st.charged_bytes),
        (0, 2, 200),
        "eviction that cannot admit the fill must not happen"
    );
    let hit = block_on(s.get_bin_range_lease(&d, 150, 50)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(hit.source(), LeaseSource::Hit);
    // Once the slow reader is gone the same fill is admitted, evicting
    // only what it needs, least recent first.
    drop(hit);
    drop(slow);
    let l = block_on(s.get_bin_range_lease(&d, 300, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(l.source(), LeaseSource::Filled);
    let st = s.stats();
    assert_eq!((st.evictions, st.resident_entries), (1, 2));
    assert!(st.charged_bytes <= 300 && st.peak_charged_bytes <= 300);
    let kept = block_on(s.get_bin_range_lease(&d, 150, 50)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        kept.source(),
        LeaseSource::Hit,
        "the 150-byte entry was the LRU victim"
    );
}

#[test]
fn retained_leases_pin_a_full_ceiling_until_they_drop() {
    let (s, d) = plain_ceilinged(400);
    let first = block_on(s.get_bin_range_lease(&d, 0, 200)).unwrap_or_else(|e| panic!("{e}"));
    let second = block_on(s.get_bin_range_lease(&d, 200, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (first.source(), second.source()),
        (LeaseSource::Filled, LeaseSource::Filled)
    );
    let full = s.stats();
    assert_eq!(
        (
            full.charged_bytes,
            full.resident_bytes,
            clone_budget(&s).ceiling
        ),
        (400, 400, 400)
    );

    let hit = block_on(s.get_bin_range_lease(&d, 0, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (hit.bytes(), hit.source()),
        (first.bytes(), LeaseSource::Hit)
    );
    let st = s.stats();
    assert_eq!((st.hits, st.origin_reads, st.charged_bytes), (1, 2, 400));

    let native = block_on(s.get_bin_range_lease(&d, 400, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(native.source(), LeaseSource::Native);
    assert_eq!(native.bytes(), &lock(&s.inner.bins)[&d][400..600]);
    let bypass = s.stats();
    assert_eq!(
        (
            bypass.bypass_budget_full,
            bypass.origin_reads,
            bypass.native_bytes
        ),
        (1, 3, 200)
    );
    assert_eq!(
        (bypass.fills, bypass.evictions, bypass.resident_entries),
        (2, 0, 2)
    );
    assert_eq!((bypass.charged_bytes, bypass.resident_bytes), (400, 400));

    drop((hit, first, second));
    assert_eq!(
        s.stats().charged_bytes,
        400,
        "retention still owns both buffers"
    );
    let filled = block_on(s.get_bin_range_lease(&d, 400, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (filled.bytes(), filled.source()),
        (native.bytes(), LeaseSource::Filled)
    );
    let st = s.stats();
    assert_eq!((st.fills, st.evictions, st.origin_reads), (3, 1, 4));
    assert_eq!((st.copied_out_bytes, st.native_bytes), (0, 200));
    assert_eq!(
        (st.charged_bytes, st.resident_bytes, st.peak_charged_bytes),
        (400, 400, 400)
    );
}

#[test]
fn a_decode_scratch_that_cannot_fit_evicts_nothing() {
    let (o, d) = planted();
    o.gate.open();
    let extents = [(d, 0, 100), (d, 100, 100), (d, 300, 200)];
    // 200 (buffer) + 200 (scratch) can never fit under 350.
    let s = ceilinged(o, &extents, 0, cfg(ShieldMode::Retain), 350);
    assert!(block_on(s.get_bin_range(&d, 0, 100)).is_ok());
    assert!(block_on(s.get_bin_range(&d, 100, 100)).is_ok());
    assert_eq!(s.stats().charged_bytes, 200);
    let l = block_on(s.get_bin_range_lease(&d, 300, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(l.source(), LeaseSource::Native);
    drop(l);
    let st = s.stats();
    assert_eq!(st.bypass_budget_full, 1);
    assert_eq!(
        (st.evictions, st.resident_entries, st.charged_bytes),
        (0, 2, 200)
    );
}

#[test]
fn decode_scratch_denied_after_admission_sends_the_waiter_to_the_origin() {
    let (o, d) = planted();
    let want = lock(&o.bins)[&d][300..500].to_vec();
    let extents = [(d, 0, 50), (d, 100, 200), (d, 300, 200), (d, 500, 400)];
    // Leave a real eviction candidate, too small to fund a second decode.
    o.gate.open();
    let s = ceilinged(o, &extents, 0, cfg(ShieldMode::Retain), 650);
    block_on(s.get_bin_range(&d, 0, 50)).unwrap_or_else(|e| panic!("{e}"));
    s.inner.gate.open.store(false, Ordering::SeqCst);

    let mut first = lease(&s, &d, 100, 200);
    let mut second = lease(&s, &d, 300, 200);
    let mut waiter = lease(&s, &d, 300, 200);
    for read in [&mut first, &mut second, &mut waiter] {
        assert!(poll_once(read.as_mut(), Waker::noop()).is_pending());
    }
    let parked = s.stats();
    assert_eq!((parked.active_fills, parked.active_waiters), (2, 1));
    assert_eq!((parked.charged_bytes, parked.bypass_budget_full), (450, 0));

    // lead() never yields between reserving scratch and dropping it. Hold
    // the first decode's 200 bytes explicitly while polling the second.
    s.inner.gate.open();
    let scratch = s
        .reserve(&mut lock(&s.table), 200, 0)
        .unwrap_or_else(|()| panic!("scratch reservation failed"));
    assert_eq!(s.stats().charged_bytes, 650);
    let denied = block_on(second).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(denied.source(), LeaseSource::Native);
    assert_eq!(denied.bytes(), want.as_slice());
    let after = s.stats();
    assert_eq!((after.bypass_budget_full, after.charged_bytes), (1, 450));
    let follower = block_on(waiter).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(follower.source(), LeaseSource::Native);
    assert_eq!(follower.bytes(), want.as_slice());
    assert_eq!(s.stats().origin_reads, after.origin_reads + 1);

    drop(scratch);
    let filled = block_on(first).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(filled.source(), LeaseSource::Filled);
    assert_eq!(filled.bytes(), &lock(&s.inner.bins)[&d][100..300]);
    drop(filled);
    let hit = block_on(lease(&s, &d, 100, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(hit.source(), LeaseSource::Hit);
    drop(hit);
    let done = s.stats();
    assert_eq!((done.active_fills, done.active_waiters), (0, 0));
    assert_eq!((done.bypass_budget_full, done.evictions), (1, 0));
    assert_eq!(done.fill_reservation_denied(), 0);
    assert_eq!(done.decode_scratch_denied(), 1);
    assert_eq!((done.verified_fills, done.resident_entries), (2, 2));
    assert_eq!((done.charged_bytes, done.resident_bytes), (250, 250));

    // 400 bytes and their scratch can never fit under 650, so both denial
    // reasons appear in one snapshot and the aggregate sums them.
    let refused = block_on(lease(&s, &d, 500, 400)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(refused.source(), LeaseSource::Native);
    let mixed = s.stats();
    assert_eq!(
        (
            mixed.fill_reservation_denied(),
            mixed.decode_scratch_denied()
        ),
        (1, 1)
    );
    assert_eq!(mixed.bypass_budget_full(), 2);
    assert_eq!((mixed.evictions, mixed.charged_bytes), (0, 250));
}

#[test]
fn a_held_lease_can_prevent_a_verified_fill_without_eviction() {
    let (o, d) = planted();
    o.gate.open();
    let extents = [(d, 0, 150), (d, 150, 100), (d, 300, 200)];
    let s = ceilinged(o, &extents, 0, cfg(ShieldMode::Retain), 400);
    let held = block_on(s.get_bin_range_lease(&d, 0, 150));
    assert!(matches!(held, Ok(Lease::Filled(_))));
    assert!(block_on(s.get_bin_range(&d, 150, 100)).is_ok());
    // Only 100 bytes are evictable. The buffer fits after eviction, but
    // the buffer and scratch together need the entire ceiling.
    assert!(matches!(
        block_on(s.get_bin_range_lease(&d, 300, 200)),
        Ok(Lease::Native(_))
    ));
    let st = s.stats();
    assert_eq!((st.evictions, st.bypass_budget_full, st.fills), (0, 1, 2));
    drop(held);
    assert!(matches!(
        block_on(s.get_bin_range_lease(&d, 300, 200)),
        Ok(Lease::Filled(_))
    ));
}

#[test]
fn eviction_under_the_ceiling_frees_only_what_the_fill_needs() {
    let (s, d) = plain_ceilinged(300);
    for off in [0, 100, 200] {
        assert!(block_on(s.get_bin_range(&d, off, 100)).is_ok());
    }
    assert_eq!(s.stats().charged_bytes, 300);
    let l = block_on(s.get_bin_range_lease(&d, 400, 150)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(l.source(), LeaseSource::Filled);
    drop(l);
    let st = s.stats();
    assert_eq!(
        (st.evictions, st.resident_entries, st.charged_bytes),
        (2, 2, 250)
    );
    let newest = block_on(s.get_bin_range_lease(&d, 200, 100)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(newest.source(), LeaseSource::Hit);
}

#[track_caller]
fn read_working_set_twice(ceiling: u64) -> (ShieldStats, ShieldStats) {
    let (origin, digest) = planted();
    origin.gate.open();
    // Each of the first three frames needs 200 bytes at peak and the last
    // needs 300. Under a 250-byte ceiling the last is refused, which records
    // pressure as the others churn; a 600-byte ceiling admits all four.
    let extents = [
        (digest, 0, 100),
        (digest, 100, 100),
        (digest, 200, 100),
        (digest, 300, 150),
    ];
    let expected = {
        let bins = lock(&origin.bins);
        extents.map(|(digest, offset, len)| extent_bytes(&bins[&digest], offset, len).to_vec())
    };
    let store = ceilinged(origin, &extents, 0, cfg(ShieldMode::Retain), ceiling);

    let read_pass = || {
        for ((digest, offset, len), want) in extents.iter().zip(&expected) {
            let body = block_on(store.get_bin_range(digest, *offset, *len))
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(&body, want, "wrong body at offset {offset}");
            let stats = store.stats();
            assert!(stats.charged_bytes() <= ceiling, "{stats:?}");
            assert!(stats.peak_charged_bytes() <= ceiling, "{stats:?}");
        }
        let stats = store.stats();
        assert_eq!(stats.active_fills(), 0);
        assert_eq!(stats.active_waiters(), 0);
        assert_eq!(stats.charged_bytes(), stats.resident_bytes());
        stats
    };
    let first = read_pass();
    let second = read_pass();

    let budget = clone_budget(&store);
    drop(store);
    assert_eq!(budget.charged.load(Ordering::Acquire), 0);
    (first, second)
}

#[test]
fn working_set_thrash_can_leave_second_pass_without_hits() {
    let (first, second) = read_working_set_twice(250);
    assert_eq!(second.verified_fills() - first.verified_fills(), 3);
    assert!(second.evictions() > first.evictions());
    assert_eq!(second.hits() - first.hits(), 0);
    assert_eq!(second.bypass_budget_full() - first.bypass_budget_full(), 1);
    assert_eq!(
        second.fill_reservation_denied() - first.fill_reservation_denied(),
        1
    );
    assert_eq!(second.decode_scratch_denied(), 0);
}

#[test]
fn working_set_that_fits_has_second_pass_hits() {
    let (first, second) = read_working_set_twice(600);
    assert_eq!(first.verified_fills(), 4);
    assert_eq!(second.hits() - first.hits(), 4);
    assert_eq!(second.origin_reads(), first.origin_reads());
    assert_eq!(second.evictions(), 0);
    assert_eq!(second.bypass_budget_full(), 0);
}

#[test]
fn impossible_frame_reservation_bypasses_without_charging() {
    let (origin, digest) = planted();
    let expected = lock(&origin.bins)[&digest][..600].to_vec();
    let store = ceilinged(origin, &[(digest, 0, 600)], 0, cfg(ShieldMode::Retain), 500);
    let mut request = lease(&store, &digest, 0, 600);
    assert!(poll_once(request.as_mut(), Waker::noop()).is_pending());
    let parked = store.stats();
    assert_eq!(parked.charged_bytes(), 0);
    assert_eq!(parked.active_fills(), 0);
    // The denial is counted before the bypass read answers.
    assert_eq!(parked.origin_reads(), 1);
    assert_eq!(parked.fill_reservation_denied(), 1);
    assert_eq!(parked.bypass_budget_full(), 1);

    store.inner.gate.open();
    let body = block_on(request).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(body.source(), LeaseSource::Native);
    assert_eq!(body.bytes(), expected);
    let settled = store.stats();
    assert_eq!(settled.origin_reads(), 1);
    assert_eq!(settled.fills(), 0);
    assert_eq!(settled.resident_entries(), 0);
    assert_eq!(settled.charged_bytes(), 0);
    assert_eq!(settled.peak_charged_bytes(), 0);
    assert_eq!(settled.bypass_budget_full(), 1);
    assert_eq!(settled.fill_reservation_denied(), 1);
    assert_eq!(settled.decode_scratch_denied(), 0);

    // A cancelled bypass keeps its denial and leaves nothing charged.
    store.inner.gate.open.store(false, Ordering::SeqCst);
    let mut cancelled = lease(&store, &digest, 0, 600);
    assert!(poll_once(cancelled.as_mut(), Waker::noop()).is_pending());
    drop(cancelled);
    let after = store.stats();
    assert_eq!(after.origin_reads(), 2);
    assert_eq!(after.fill_reservation_denied(), 2);
    assert_eq!(after.bypass_budget_full(), 2);
    assert_eq!(after.native_bytes(), settled.native_bytes());
    assert_eq!((after.charged_bytes(), after.fills()), (0, 0));
}

/// An unpolled waiter holds the settled fill's checked buffer and its
/// charge even after the leader drops its lease.
#[test]
fn an_unpolled_waiter_keeps_the_fill_buffer_charged_until_it_is_dropped() {
    let (o, d) = planted();
    let s = ShieldedStore::builder(o, cfg(ShieldMode::Collapse))
        .memory_ceiling(1000)
        .build();
    let noop = Waker::noop();
    let mut leader = lease(&s, &d, 100, 200);
    let mut stalled = lease(&s, &d, 100, 200);
    assert!(poll_once(leader.as_mut(), noop).is_pending());
    assert!(poll_once(stalled.as_mut(), noop).is_pending());
    s.inner.gate.open();
    let led = block_on(leader).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(led.source(), LeaseSource::Filled);
    drop(led);
    // Collapse mode retains nothing, the leader's lease is gone, and the
    // buffer is still charged: the stalled waiter's fill holds it.
    let st = s.stats();
    assert_eq!((st.resident_entries, st.charged_bytes), (0, 200));
    drop(stalled);
    assert_eq!(s.stats().charged_bytes, 0);
}

// ----------------------------------------------------- delivery pin cap

const DELIVERY_LEN: u32 = 200;
const DELIVERY_BYTES: u64 = 200;

fn delivery_len() -> usize {
    usize::try_from(DELIVERY_LEN).unwrap_or_else(|e| panic!("{e}"))
}

fn delivery_builder() -> (ShieldBuilder<Origin>, [u8; DIGEST_LEN]) {
    let (origin, digest) = planted();
    origin.gate.open();
    let builder = ShieldedStore::builder(origin, cfg(ShieldMode::Retain));
    (builder, digest)
}

fn delivery_store(ceiling: u64, cap: u64) -> (ShieldedStore<Origin>, [u8; DIGEST_LEN]) {
    let (builder, digest) = delivery_builder();
    let store = builder
        .delivery_pin_cap(cap)
        .memory_ceiling(ceiling)
        .build();
    (store, digest)
}

fn delivery_body(
    store: &ShieldedStore<Origin>,
    digest: &[u8; DIGEST_LEN],
    offset: u64,
) -> Delivery {
    block_on(store.get_bin_range_body(digest, offset, DELIVERY_LEN))
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Returns the delivery's pin, or panics if the delivery owns its bytes.
#[track_caller]
pub(super) fn expect_pin(delivery: Delivery) -> DeliveryPin {
    let Ok(pin) = delivery.try_into_pin() else {
        panic!("expected a delivery pin");
    };
    pin
}

/// The frames are already retained. Start one thread per borrower so
/// first-owner admission can race without depending on a fill or a wakeup.
fn race_delivery_bodies(
    store: &ShieldedStore<Origin>,
    digest: &[u8; DIGEST_LEN],
    offsets: &[u64],
) -> Vec<Delivery> {
    let start = std::sync::Barrier::new(offsets.len());
    std::thread::scope(|scope| {
        let readers: Vec<_> = offsets
            .iter()
            .map(|&offset| {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    delivery_body(store, digest, offset)
                })
            })
            .collect();
        readers
            .into_iter()
            .map(|r| r.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

/// The ceiling and delivery pin cover the same frame. Concurrent hits
/// hold that one pin until their last owner drops.
#[test]
fn concurrent_borrowers_of_one_allocation_share_its_last_pin_slot() {
    let (store, digest) = delivery_store(DELIVERY_BYTES, DELIVERY_BYTES);
    let retained = block_on(store.get_bin_range_lease(&digest, 0, DELIVERY_LEN))
        .unwrap_or_else(|e| panic!("{e}"));
    let bodies = race_delivery_bodies(&store, &digest, &[0; 4]);
    let expected = lock(&store.inner.bins)[&digest][..delivery_len()].to_vec();
    for body in &bodies {
        assert_eq!(body.as_ref(), expected);
    }
    assert_eq!(
        store.stats().delivery_pinned_bytes(),
        DELIVERY_BYTES,
        "four concurrent borrowers charge one delivery pin"
    );
    let mut pins: Vec<_> = bodies.into_iter().map(|body| expect_pin(body)).collect();
    for pin in &pins {
        assert_eq!(pin.as_ref().as_ptr(), retained.bytes().as_ptr());
    }
    let stats = store.stats();
    assert_eq!(stats.origin_reads(), 1);
    assert_eq!(store.inner.reads.load(Ordering::SeqCst), 1);
    assert_eq!((stats.fills(), stats.hits()), (1, 4));
    assert_eq!(
        (stats.charged_bytes(), stats.resident_bytes()),
        (DELIVERY_BYTES, DELIVERY_BYTES)
    );
    assert_eq!(stats.peak_delivery_pinned_bytes(), DELIVERY_BYTES);
    assert_eq!(
        (
            stats.copied_out_bytes(),
            stats.delivery_cap_fallback_copies()
        ),
        (0, 0)
    );
    let last = pins.pop().unwrap_or_else(|| panic!("missing pin"));
    drop(pins);
    assert_eq!(store.stats().delivery_pinned_bytes(), DELIVERY_BYTES);
    drop(last);
    let stats = store.stats();
    assert_eq!(
        (stats.delivery_pinned_bytes(), stats.charged_bytes()),
        (0, DELIVERY_BYTES)
    );
    assert_eq!(retained.bytes(), expected);

    let reacquired = expect_pin(delivery_body(&store, &digest, 0));
    assert_eq!(reacquired.as_ref().as_ptr(), retained.bytes().as_ptr());
    assert_eq!(store.stats().delivery_pinned_bytes(), DELIVERY_BYTES);
    drop(reacquired);
    assert_eq!(store.stats().delivery_pinned_bytes(), 0);
}

/// The ceiling covers both frames. At the delivery cap one concurrent
/// borrower pins its frame and the other owns a copy.
#[test]
fn distinct_allocations_race_for_one_delivery_pin_slot() {
    let (store, digest) = delivery_store(2 * DELIVERY_BYTES, DELIVERY_BYTES);
    let offsets = [0, DELIVERY_BYTES];
    for offset in offsets {
        drop(
            block_on(store.get_bin_range_lease(&digest, offset, DELIVERY_LEN))
                .unwrap_or_else(|e| panic!("{e}")),
        );
    }
    let bodies = race_delivery_bodies(&store, &digest, &offsets);
    for (body, offset) in bodies.iter().zip(offsets) {
        assert_eq!(
            body.as_ref(),
            extent_bytes(&lock(&store.inner.bins)[&digest], offset, DELIVERY_LEN)
        );
    }
    let (shared, owned): (Vec<_>, Vec<_>) = bodies
        .into_iter()
        .map(Delivery::try_into_pin)
        .partition(Result::is_ok);
    assert_eq!((shared.len(), owned.len()), (1, 1));
    let stats = store.stats();
    assert_eq!(
        (
            stats.delivery_pinned_bytes(),
            stats.peak_delivery_pinned_bytes()
        ),
        (DELIVERY_BYTES, DELIVERY_BYTES)
    );
    assert_eq!(
        (stats.charged_bytes(), stats.resident_bytes()),
        (2 * DELIVERY_BYTES, 2 * DELIVERY_BYTES)
    );
    assert_eq!(
        (
            stats.copied_out_bytes(),
            stats.delivery_cap_fallback_copies()
        ),
        (DELIVERY_BYTES, 1)
    );
    assert_eq!(
        (
            stats.fills(),
            stats.hits(),
            stats.bypass_budget_full(),
            stats.origin_reads()
        ),
        (2, 2, 0, 2)
    );
    assert_eq!(store.inner.reads.load(Ordering::SeqCst), 2);
    drop(owned);
    assert_eq!(store.stats().delivery_pinned_bytes(), DELIVERY_BYTES);
    drop(shared);
    assert_eq!(store.stats().delivery_pinned_bytes(), 0);
    assert_eq!(store.stats().charged_bytes(), 2 * DELIVERY_BYTES);
}

#[test]
fn the_cap_sums_distinct_lengths_and_vector_reads_do_not_pin() {
    let (store, digest) = delivery_store(500, 300);
    let first = delivery_body(&store, &digest, 0);
    let second =
        block_on(store.get_bin_range_body(&digest, 200, 100)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(store.stats().delivery_pinned_bytes(), 300);
    let vector = block_on(store.get_bin_range(&digest, 300, 200)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(vector, lock(&store.inner.bins)[&digest][300..500]);
    assert_eq!(store.stats().delivery_cap_fallback_copies(), 0);
    let copied = delivery_body(&store, &digest, 300)
        .try_into_pin()
        .unwrap_err();
    assert_eq!(copied, vector);
    assert_eq!(store.stats().delivery_cap_fallback_copies(), 1);
    assert_eq!(store.stats().copied_out_bytes(), 400);
    drop(first);
    assert_eq!(store.stats().delivery_pinned_bytes(), 100);
    drop(second);
    assert_eq!(store.stats().delivery_pinned_bytes(), 0);
    assert_eq!(store.stats().peak_delivery_pinned_bytes(), 300);
    assert_eq!(store.stats().charged_bytes(), 500);
    assert_eq!(store.stats().origin_reads(), 3);
    assert_eq!(store.stats().bypass_budget_full(), 0);
}

fn assert_delivery_copies(
    store: &ShieldedStore<Origin>,
    digest: &[u8; DIGEST_LEN],
    charged: u64,
    cap_fallbacks: u64,
) {
    for _ in 0..2 {
        let body = delivery_body(store, digest, 0);
        let ptr = body.as_ref().as_ptr();
        let body = body.try_into_pin().unwrap_err();
        assert_eq!(body.as_ptr(), ptr);
        assert_eq!(body, lock(&store.inner.bins)[digest][..delivery_len()]);
    }
    let stats = store.stats();
    assert_eq!(
        (stats.fills(), stats.hits(), stats.origin_reads()),
        (1, 1, 1)
    );
    assert_eq!(store.inner.reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        (stats.charged_bytes(), stats.resident_bytes()),
        (charged, DELIVERY_BYTES)
    );
    assert_eq!(
        (
            stats.delivery_pinned_bytes(),
            stats.peak_delivery_pinned_bytes()
        ),
        (0, 0)
    );
    assert_eq!(
        (stats.copied_out_bytes(), stats.bypass_budget_full()),
        (2 * DELIVERY_BYTES, 0)
    );
    assert_eq!(
        stats.delivery_cap_fallback_copies(),
        cap_fallbacks,
        "only enabled delivery-cap refusals count as fallback copies"
    );
}

/// A frame one byte over the pin cap stays on the ceiling only through
/// retention. Each borrower owns a copy.
#[test]
fn one_byte_over_the_delivery_cap_copies_without_another_origin_read() {
    let (store, digest) = delivery_store(DELIVERY_BYTES, DELIVERY_BYTES - 1);
    assert_delivery_copies(&store, &digest, DELIVERY_BYTES, 2);
}

/// The ceiling covers the retained frame with delivery pins disabled.
/// Each response owns a copy.
#[test]
fn a_zero_delivery_cap_keeps_counted_copy_delivery() {
    let (store, digest) = plain_ceilinged(DELIVERY_BYTES);
    assert_delivery_copies(&store, &digest, DELIVERY_BYTES, 0);
    let (store, digest) = delivery_store(DELIVERY_BYTES, 0);
    assert_delivery_copies(&store, &digest, DELIVERY_BYTES, 0);
}

/// Without a ceiling there is no delivery pin. Retention still works
/// and each response owns a copy.
#[test]
fn a_delivery_cap_without_a_ceiling_keeps_counted_copy_delivery() {
    let (builder, digest) = delivery_builder();
    let store = builder.delivery_pin_cap(DELIVERY_BYTES).build();
    assert_delivery_copies(&store, &digest, 0, 0);
}

#[test]
fn eviction_and_refill_of_a_pinned_key_charge_distinct_allocations() {
    let (origin, digest) = planted();
    origin.gate.open();
    let mut config = cfg(ShieldMode::Retain);
    config.retain_max_entries = 1;
    let store = ShieldedStore::builder(origin, config)
        .memory_ceiling(3 * DELIVERY_BYTES)
        .delivery_pin_cap(DELIVERY_BYTES)
        .build();
    let old = expect_pin(delivery_body(&store, &digest, 0));
    let expected = lock(&store.inner.bins)[&digest][..delivery_len()].to_vec();
    assert_eq!(old.as_ref(), expected);
    // A different retained extent displaces the first. Only delivery
    // still owns its allocation when the original key fills again.
    drop(
        block_on(store.get_bin_range_lease(&digest, DELIVERY_BYTES, DELIVERY_LEN))
            .unwrap_or_else(|e| panic!("{e}")),
    );
    let evicted = store.stats();
    assert_eq!(evicted.evictions(), 1);
    assert_eq!(evicted.charged_bytes(), 2 * DELIVERY_BYTES);
    assert_eq!(evicted.delivery_pinned_bytes(), DELIVERY_BYTES);

    let copied = delivery_body(&store, &digest, 0)
        .try_into_pin()
        .unwrap_err();
    assert_eq!(copied, expected);
    assert_ne!(old.as_ref().as_ptr(), copied.as_ptr());
    let refilled = store.stats();
    assert_eq!(refilled.evictions(), 2);
    assert_eq!(refilled.charged_bytes(), 2 * DELIVERY_BYTES);
    assert_eq!(refilled.resident_bytes(), DELIVERY_BYTES);
    assert_eq!(refilled.delivery_pinned_bytes(), DELIVERY_BYTES);
    assert_eq!((refilled.origin_reads(), refilled.fills()), (3, 3));
    assert_eq!(refilled.bypass_budget_full(), 0);
    assert_eq!(refilled.copied_out_bytes(), DELIVERY_BYTES);
    assert_eq!(refilled.delivery_cap_fallback_copies(), 1);
    assert_eq!(old.as_ref(), expected);
    drop(old);
    assert_eq!(store.stats().charged_bytes(), DELIVERY_BYTES);
    assert_eq!(store.stats().delivery_pinned_bytes(), 0);
    let replacement = expect_pin(delivery_body(&store, &digest, 0));
    assert_eq!(replacement.as_ref(), expected);
    assert_ne!(replacement.as_ref().as_ptr(), copied.as_ptr());
    assert_eq!(store.stats().delivery_pinned_bytes(), DELIVERY_BYTES);
    assert_eq!(store.stats().peak_delivery_pinned_bytes(), DELIVERY_BYTES);
    assert_eq!(store.inner.reads.load(Ordering::SeqCst), 3);
    assert_eq!(store.stats().hits(), 1);
    assert_eq!(store.stats().copied_out_bytes(), DELIVERY_BYTES);
    drop(replacement);
    assert_eq!(store.stats().delivery_pinned_bytes(), 0);
    assert_eq!(store.stats().charged_bytes(), DELIVERY_BYTES);
}

#[test]
fn scratch_denied_concurrent_deliveries_read_natively_without_parking() {
    let (origin, digest) = planted();
    let expected = lock(&origin.bins)[&digest][..delivery_len()].to_vec();
    // The frame alone fits, but frame plus decode scratch never can, so
    // neither request registers a fill or waits on one.
    let store = ceilinged_with_cap(
        origin,
        &[(digest, 0, DELIVERY_LEN)],
        0,
        cfg(ShieldMode::Retain),
        2 * DELIVERY_BYTES - 1,
        DELIVERY_BYTES,
    );
    let mut first = delivery(&store, &digest, 0, DELIVERY_LEN);
    let mut second = delivery(&store, &digest, 0, DELIVERY_LEN);
    assert!(poll_once(first.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(second.as_mut(), Waker::noop()).is_pending());
    let parked = store.stats();
    assert_eq!(
        (
            parked.charged_bytes(),
            parked.active_fills(),
            parked.active_waiters()
        ),
        (0, 0, 0)
    );
    store.inner.gate.open();
    for read in [first, second] {
        assert_eq!(native_delivery(&store, read), expected);
    }
    let settled = store.stats();
    assert_eq!(
        (
            settled.bypass_budget_full(),
            settled.origin_reads(),
            settled.native_bytes(),
            settled.copied_out_bytes(),
            settled.delivery_cap_fallback_copies(),
            settled.evictions(),
        ),
        (2, 2, 2 * DELIVERY_BYTES, 0, 0, 0)
    );
    assert_delivery_idle(&store);
}

type DeliveryRead<'a> = Pin<Box<dyn Future<Output = Result<Delivery, RootStoreError>> + Send + 'a>>;

fn native_delivery(store: &ShieldedStore<Origin>, read: DeliveryRead<'_>) -> Vec<u8> {
    let bytes = block_on(read)
        .unwrap_or_else(|e| panic!("{e}"))
        .try_into_pin()
        .unwrap_err();
    assert_eq!(
        bytes.as_ptr().addr(),
        store.inner.last_range_addr.load(Ordering::SeqCst)
    );
    bytes
}

fn delivery<'a>(
    s: &'a ShieldedStore<Origin>,
    d: &'a [u8; DIGEST_LEN],
    off: u64,
    len: u32,
) -> DeliveryRead<'a> {
    Box::pin(s.get_bin_range_body(d, off, len))
}

fn parked_deliveries<'a>(
    store: &'a ShieldedStore<Origin>,
    digest: &'a [u8; DIGEST_LEN],
) -> (DeliveryRead<'a>, DeliveryRead<'a>) {
    let mut leader = delivery(store, digest, 0, DELIVERY_LEN);
    let mut waiter = delivery(store, digest, 0, DELIVERY_LEN);
    assert!(poll_once(leader.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(waiter.as_mut(), Waker::noop()).is_pending());
    let parked = store.stats();
    assert_eq!(
        (
            parked.charged_bytes(),
            parked.delivery_pinned_bytes(),
            parked.active_fills(),
            parked.active_waiters(),
            parked.origin_reads()
        ),
        (DELIVERY_BYTES, 0, 1, 1, 1)
    );
    (leader, waiter)
}

#[test]
fn collapsed_delivery_and_leader_share_a_pin_without_retention() {
    let (origin, digest) = planted();
    let store = ShieldedStore::builder(origin, cfg(ShieldMode::Collapse))
        .memory_ceiling(DELIVERY_BYTES)
        .delivery_pin_cap(DELIVERY_BYTES)
        .build();
    let (leader, waiter) = parked_deliveries(&store, &digest);
    store.inner.gate.open();
    let first = expect_pin(block_on(leader).unwrap_or_else(|e| panic!("{e}")));
    let second = expect_pin(block_on(waiter).unwrap_or_else(|e| panic!("{e}")));
    assert_eq!(first.as_ref().as_ptr(), second.as_ref().as_ptr());
    assert_eq!(store.stats().collapsed(), 1);
    assert_eq!(store.stats().origin_reads(), 1);
    assert_eq!(store.stats().resident_bytes(), 0);
    drop(first);
    assert_eq!(store.stats().charged_bytes(), DELIVERY_BYTES);
    assert_eq!(store.stats().delivery_pinned_bytes(), DELIVERY_BYTES);
    drop(second);
    assert_eq!(store.stats().charged_bytes(), 0);
    assert_eq!(store.stats().delivery_pinned_bytes(), 0);
}

fn assert_delivery_idle(store: &ShieldedStore<Origin>) {
    let stats = store.stats();
    assert_eq!(
        (
            stats.charged_bytes(),
            stats.resident_bytes(),
            stats.active_fills(),
            stats.active_waiters(),
            stats.delivery_pinned_bytes(),
            stats.peak_delivery_pinned_bytes()
        ),
        (0, 0, 0, 0, 0, 0)
    );
}

/// A rejected fill releases the ceiling reservation and waiter slot.
/// Both responses own native bytes with no delivery pins.
#[test]
fn rejected_delivery_fills_leave_waiters_to_native_reads() {
    // The fill registers and the origin's bytes fail verification. A fill
    // that cannot fit with its scratch never registers: see
    // `scratch_denied_concurrent_deliveries_read_natively_without_parking`.
    let (origin, digest) = planted();
    origin.corrupt_next.store(1, Ordering::SeqCst);
    let expected = lock(&origin.bins)[&digest][..delivery_len()].to_vec();
    let store = ceilinged_with_cap(
        origin,
        &[(digest, 0, DELIVERY_LEN)],
        0,
        cfg(ShieldMode::Retain),
        2 * DELIVERY_BYTES,
        DELIVERY_BYTES,
    );
    let (leader, waiter) = parked_deliveries(&store, &digest);
    store.inner.gate.open();
    let leader = native_delivery(&store, leader);
    let waiter = native_delivery(&store, waiter);
    assert_eq!(waiter, expected);
    let mut corrupt = expected;
    *corrupt
        .last_mut()
        .unwrap_or_else(|| panic!("missing frame bytes")) ^= 0x5a;
    assert_eq!(leader, corrupt);

    let settled = store.stats();
    assert_eq!(
        (
            settled.rejected_fills(),
            settled.bypass_budget_full(),
            settled.origin_reads()
        ),
        (1, 0, 2)
    );
    assert_eq!(
        (
            settled.native_bytes(),
            settled.copied_out_bytes(),
            settled.delivery_cap_fallback_copies()
        ),
        (2 * DELIVERY_BYTES, 0, 0)
    );
    assert_delivery_idle(&store);
}

/// A gated refill holds a ceiling reservation but no delivery pin.
/// Cancelling its waiter and leader returns the slot and reservation.
#[test]
fn cancelling_delivery_during_refill_releases_the_waiter_and_reservation() {
    let (origin, digest) = planted();
    origin.corrupt_next.store(1, Ordering::SeqCst);
    origin.park_refill.store(true, Ordering::SeqCst);
    let store = ceilinged_with_cap(
        origin,
        &[(digest, 0, DELIVERY_LEN)],
        1,
        cfg(ShieldMode::Retain),
        2 * DELIVERY_BYTES,
        DELIVERY_BYTES,
    );
    let (mut leader, waiter) = parked_deliveries(&store, &digest);
    store.inner.gate.open();
    assert!(poll_once(leader.as_mut(), Waker::noop()).is_pending());
    let parked = store.stats();
    assert_eq!(
        (
            parked.rejected_fills(),
            parked.origin_reads(),
            parked.charged_bytes(),
            parked.active_fills(),
            parked.active_waiters(),
            parked.delivery_pinned_bytes()
        ),
        (1, 2, DELIVERY_BYTES, 1, 1, 0)
    );

    drop(waiter);
    assert_eq!(store.stats().active_waiters(), 0);
    assert_eq!(store.stats().charged_bytes(), DELIVERY_BYTES);
    drop(leader);
    assert_delivery_idle(&store);
}
