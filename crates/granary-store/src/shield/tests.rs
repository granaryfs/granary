// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Poll each request by hand while a gate holds the origin response.
//! This fixes the interleaving without a runtime, clock or scheduler.

use super::{ShieldConfig, ShieldMode, ShieldStats, ShieldedStore, lock};
use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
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
struct Gate {
    open: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl Gate {
    fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
        for w in std::mem::take(&mut *lock(&self.wakers)) {
            w.wake();
        }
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

/// A scripted origin with the pinned `get_bin_range` semantics: short
/// read on overhang, an error for `len == 0` or a start at/after the end.
#[derive(Debug)]
struct Origin {
    bins: Mutex<BTreeMap<[u8; DIGEST_LEN], Vec<u8>>>,
    gate: Gate,
    reads: AtomicU64,
    fail_next: AtomicU64,
    overread: bool,
}

impl Origin {
    fn new(open: bool) -> Self {
        Self {
            bins: Mutex::new(BTreeMap::new()),
            gate: Gate {
                open: AtomicBool::new(open),
                wakers: Mutex::new(Vec::new()),
            },
            reads: AtomicU64::new(0),
            fail_next: AtomicU64::new(0),
            overread: false,
        }
    }

    fn plant(&self, tag: &[u8], len: usize) -> [u8; DIGEST_LEN] {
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
    async fn get_meta(&self, _: &str, _: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        Ok(b"meta".to_vec())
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
        Ok(bin[start..end].to_vec())
    }
}

impl RootStore for Origin {
    async fn put_root(&self, _: &str, _: u64, _: Vec<u8>) -> Result<(), RootStoreError> {
        Ok(())
    }
    async fn get_root(&self, _: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        Ok(Some(seq.to_be_bytes().to_vec()))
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

fn poll_once<F: Future + ?Sized>(f: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(waker))
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    match poll_once(f.as_mut(), Waker::noop()) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("request still pending with the origin gate open"),
    }
}

const fn cfg(mode: ShieldMode) -> ShieldConfig {
    ShieldConfig {
        mode,
        max_extent: 4096,
        max_fills: 8,
        max_waiters_per_fill: 16,
        retain_max_bytes: 64 * 1024,
        retain_max_entries: 64,
    }
}

type Read<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, RootStoreError>> + Send + 'a>>;

fn read<'a>(s: &'a ShieldedStore<Origin>, d: &'a [u8; DIGEST_LEN], off: u64, len: u32) -> Read<'a> {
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
    let s = ShieldedStore::new(Origin::new(false), cfg(ShieldMode::Retain));
    let d = s.inner.plant(b"a", 1000);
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
    assert_eq!(block_on(s.get_bin_range(&d, 0, 64)), Ok(want));
    assert_eq!(s.stats().origin_reads, 5);
    assert_eq!(s.stats().resident_entries, 1);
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
    for (offset, overread, range) in [(90, false, 90..100), (0, true, 0..51)] {
        let mut origin = Origin::new(false);
        origin.overread = overread;
        let s = ShieldedStore::new(origin, cfg(ShieldMode::Retain));
        let d = s.inner.plant(b"a", 100);
        let got = burst(&s, (0..3).map(|_| read(&s, &d, offset, 50)).collect());
        let want = lock(&s.inner.bins)[&d][range].to_vec();
        assert!(got.iter().all(|r| r.as_ref() == Ok(&want)));
        let st = s.stats();
        assert_eq!(
            (st.collapsed, st.resident_entries, st.origin_reads),
            (0, 0, 3)
        );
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

#[test]
fn recency_rollover_preserves_both_retention_limits() {
    let mut c = cfg(ShieldMode::Retain);
    c.retain_max_entries = 2;
    c.retain_max_bytes = 128;
    let s = ShieldedStore::new(Origin::new(true), c);
    let d = s.inner.plant(b"a", 1000);
    let get = |offset| {
        let start = usize::try_from(offset).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            block_on(s.get_bin_range(&d, offset, 64)),
            Ok(lock(&s.inner.bins)[&d][start..][..64].to_vec())
        );
    };
    get(64);
    get(0);
    lock(&s.table).tick = u64::MAX;
    get(128);
    get(0);
    assert_eq!(s.stats().hits, 1);
    get(64);
    assert_eq!(s.stats().origin_reads, 4);
    assert_eq!(
        (s.stats().resident_entries, s.stats().resident_bytes),
        (2, 128)
    );
}

#[test]
fn recency_rollover_keeps_the_order_for_the_next_eviction() {
    let mut c = cfg(ShieldMode::Retain);
    c.retain_max_entries = 2;
    c.retain_max_bytes = 128;
    let s = ShieldedStore::new(Origin::new(true), c);
    let d = s.inner.plant(b"a", 1000);
    let get = |offset| {
        let start = usize::try_from(offset).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            block_on(s.get_bin_range(&d, offset, 64)),
            Ok(lock(&s.inner.bins)[&d][start..][..64].to_vec())
        );
    };
    get(64);
    get(0);
    lock(&s.table).tick = u64::MAX;
    // 128 arrives after the rollover, so 0 is now the least recent.
    get(128);
    get(192);
    get(128);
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
