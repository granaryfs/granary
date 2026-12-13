// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Opt-in sharing of exact bin ranges from one immutable, content-addressed store.
//!
//! Within a [`ShieldedStore`], reads share work only when the bin digest,
//! offset and requested length all match. A successful response of that
//! length can serve waiters and, in [`ShieldMode::Retain`], later reads.
//! On a short overhang, error or other length mismatch the leader gets the
//! original result and each waiter reads the origin independently.
//!
//! The length check does **not** authenticate the bytes. An exact-length
//! corrupt response can be served repeatedly until eviction or replacement
//! of the shield. Readers must still verify their grains. Apply admission
//! and authorization before calling the store, including on cache hits.
//!
//! [`ShieldConfig`] bounds shared work and the retained payload. It places
//! no overall limit on memory or origin traffic. Bypasses, completed fills
//! still held by waiters and the owned vectors returned to callers are
//! outside the retention limits. All other store operations delegate directly.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};

/// What the shield does with an eligible bin range read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldMode {
    /// Every read goes to the origin. The shield only counts.
    PassThrough,
    /// Identical concurrent misses can share an origin read. Later
    /// requests start a fresh read after the fill completes.
    Collapse,
    /// [`Self::Collapse`], plus a bounded LRU of completed exact ranges.
    Retain,
}

/// Sharing and retention limits fixed at construction.
/// Either retention limit set to zero disables retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShieldConfig {
    /// How to handle an eligible read.
    pub mode: ShieldMode,
    /// The widest requested extent the shield will fill or retain.
    /// Empty and wider requests pass through.
    pub max_extent: u32,
    /// Origin reads the shield may have in flight on behalf of shared
    /// fills. Additional misses pass through.
    pub max_fills: usize,
    /// Requests that may wait on one fill. Further identical requests
    /// pass through.
    pub max_waiters_per_fill: usize,
    /// Retained bytes ([`ShieldMode::Retain`] only).
    pub retain_max_bytes: u64,
    /// Retained entries ([`ShieldMode::Retain`] only).
    pub retain_max_entries: usize,
}

/// Range counters and current occupancy for one shield.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShieldStats {
    requests: u64,
    origin_reads: u64,
    hits: u64,
    collapsed: u64,
    active_fills: usize,
    active_waiters: usize,
    resident_bytes: u64,
    resident_entries: usize,
}

impl ShieldStats {
    /// Range requests started, including cancelled requests.
    #[must_use]
    pub const fn requests(&self) -> u64 {
        self.requests
    }

    /// Origin reads started, including bypasses and retries after cancellation.
    #[must_use]
    pub const fn origin_reads(&self) -> u64 {
        self.origin_reads
    }

    /// Requests answered from the LRU.
    #[must_use]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    /// Waiters answered from another request's fill.
    #[must_use]
    pub const fn collapsed(&self) -> u64 {
        self.collapsed
    }

    /// Distinct fills currently registered.
    #[must_use]
    pub const fn active_fills(&self) -> usize {
        self.active_fills
    }

    /// Requests waiting on registered fills.
    #[must_use]
    pub const fn active_waiters(&self) -> usize {
        self.active_waiters
    }

    /// Payload bytes currently in the LRU.
    #[must_use]
    pub const fn resident_bytes(&self) -> u64 {
        self.resident_bytes
    }

    /// Exact ranges currently in the LRU.
    #[must_use]
    pub const fn resident_entries(&self) -> usize {
        self.resident_entries
    }
}

#[derive(Debug, Default)]
struct Counters {
    requests: AtomicU64,
    origin_reads: AtomicU64,
    hits: AtomicU64,
    collapsed: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The exact identity of a shareable read under one origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    digest: [u8; DIGEST_LEN],
    offset: u64,
    len: u32,
}

#[derive(Debug, Clone)]
enum Outcome {
    Ready(Arc<[u8]>),
    NotShared,
    Abandoned,
}

#[derive(Debug, Default)]
struct Fill {
    outcome: Option<Outcome>,
    next_id: usize,
    wakers: BTreeMap<usize, Waker>,
}

#[derive(Debug)]
struct Retained {
    bytes: Arc<[u8]>,
    tick: u64,
}

#[derive(Debug, Default)]
struct Table {
    fills: BTreeMap<Key, Arc<Mutex<Fill>>>,
    /// Each retained key has one tick in `lru` pointing back to it.
    retained: BTreeMap<Key, Retained>,
    lru: BTreeMap<u64, Key>,
    tick: u64,
    /// Sum of the retained keys' lengths.
    resident: u64,
}

impl Table {
    fn debug_assert_index_invariant(&self) {
        debug_assert_eq!(self.retained.len(), self.lru.len());
        debug_assert_eq!(
            self.resident,
            self.retained
                .keys()
                .map(|key| u64::from(key.len))
                .sum::<u64>()
        );
    }

    // Preserve the order and unique LRU keys if the recency counter rolls over.
    fn next_tick(&mut self) -> u64 {
        if self.tick == u64::MAX {
            self.tick = 0;
            for key in std::mem::take(&mut self.lru).into_values() {
                if let Some(entry) = self.retained.get_mut(&key) {
                    self.tick = self.tick.saturating_add(1);
                    entry.tick = self.tick;
                    self.lru.insert(self.tick, key);
                }
            }
            self.debug_assert_index_invariant();
        }
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    fn hit(&mut self, key: Key) -> Option<Arc<[u8]>> {
        let tick = self.next_tick();
        let entry = self.retained.get_mut(&key)?;
        self.lru.remove(&entry.tick);
        entry.tick = tick;
        self.lru.insert(tick, key);
        let bytes = Arc::clone(&entry.bytes);
        self.debug_assert_index_invariant();
        Some(bytes)
    }

    fn retain(&mut self, cfg: ShieldConfig, key: Key, bytes: &Arc<[u8]>) {
        let size = u64::from(key.len);
        if size > cfg.retain_max_bytes || cfg.retain_max_entries == 0 {
            return;
        }
        while self.resident > cfg.retain_max_bytes.saturating_sub(size)
            || self.retained.len() >= cfg.retain_max_entries
        {
            let Some((_, victim)) = self.lru.pop_first() else {
                return;
            };
            self.retained.remove(&victim);
            self.resident = self.resident.saturating_sub(u64::from(victim.len));
            self.debug_assert_index_invariant();
        }
        let tick = self.next_tick();
        self.lru.insert(tick, key);
        self.retained.insert(
            key,
            Retained {
                bytes: Arc::clone(bytes),
                tick,
            },
        );
        self.resident = self.resident.saturating_add(size);
        self.debug_assert_index_invariant();
    }
}

/// Wraps one origin. Only [`BinStore::get_bin_range`] can share work.
#[derive(Debug)]
pub struct ShieldedStore<B> {
    inner: B,
    config: ShieldConfig,
    table: Mutex<Table>,
    counters: Counters,
}

enum Plan {
    Hit(Arc<[u8]>),
    Bypass,
    Wait(Waiting),
    Lead(Arc<Mutex<Fill>>),
}

impl<B> ShieldedStore<B> {
    /// Wrap `inner` with empty fill and retention tables.
    #[must_use]
    pub fn new(inner: B, config: ShieldConfig) -> Self {
        Self {
            inner,
            config,
            table: Mutex::new(Table::default()),
            counters: Counters::default(),
        }
    }

    /// Sample the shield. Individual counters may advance independently
    /// during collection and include work by requests later cancelled.
    #[must_use]
    pub fn stats(&self) -> ShieldStats {
        let table = lock(&self.table);
        let c = &self.counters;
        ShieldStats {
            requests: c.requests.load(Ordering::Relaxed),
            origin_reads: c.origin_reads.load(Ordering::Relaxed),
            hits: c.hits.load(Ordering::Relaxed),
            collapsed: c.collapsed.load(Ordering::Relaxed),
            active_fills: table.fills.len(),
            active_waiters: table
                .fills
                .values()
                .fold(0usize, |n, f| n.saturating_add(lock(f).wakers.len())),
            resident_bytes: table.resident,
            resident_entries: table.retained.len(),
        }
    }

    fn plan(&self, key: Key) -> Plan {
        let cfg = self.config;
        if cfg.mode == ShieldMode::PassThrough || key.len == 0 || key.len > cfg.max_extent {
            return Plan::Bypass;
        }
        let mut table = lock(&self.table);
        if cfg.mode == ShieldMode::Retain
            && let Some(bytes) = table.hit(key)
        {
            return Plan::Hit(bytes);
        }
        if let Some(fill) = table.fills.get(&key) {
            let mut state = lock(fill);
            if state.wakers.len() >= cfg.max_waiters_per_fill {
                return Plan::Bypass;
            }
            let id = state.next_id;
            let Some(next) = id.checked_add(1) else {
                return Plan::Bypass;
            };
            state.next_id = next;
            state.wakers.insert(id, Waker::noop().clone());
            return Plan::Wait(Waiting {
                fill: Arc::clone(fill),
                id,
            });
        }
        if table.fills.len() >= cfg.max_fills {
            return Plan::Bypass;
        }
        let fill = Arc::new(Mutex::new(Fill::default()));
        table.fills.insert(key, Arc::clone(&fill));
        Plan::Lead(fill)
    }

    // Only the leader removes its fill. Publish a retained result in the
    // same critical section so a racing reader cannot start a duplicate.
    fn settle(&self, key: Key, fill: &Mutex<Fill>, outcome: Outcome) {
        {
            let mut table = lock(&self.table);
            table.fills.remove(&key);
            if let (ShieldMode::Retain, Outcome::Ready(bytes)) = (self.config.mode, &outcome) {
                table.retain(self.config, key, bytes);
            }
        }
        let wakers = {
            let mut state = lock(fill);
            state.outcome = Some(outcome);
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers.into_values() {
            waker.wake();
        }
    }
}

/// Settles an abandoned fill if the leader's future is dropped before
/// the origin answers, so waiters are never stranded.
struct LeadGuard<'a, B> {
    shield: &'a ShieldedStore<B>,
    key: Key,
    fill: Arc<Mutex<Fill>>,
    armed: bool,
}

impl<B> LeadGuard<'_, B> {
    fn complete(mut self, outcome: Outcome) {
        self.armed = false;
        self.shield.settle(self.key, &self.fill, outcome);
    }
}

impl<B> Drop for LeadGuard<'_, B> {
    fn drop(&mut self) {
        if self.armed {
            self.shield.settle(self.key, &self.fill, Outcome::Abandoned);
        }
    }
}

/// A request waiting on another request's fill. Dropping it (the
/// caller's deadline, a departed client) releases its waiter slot.
struct Waiting {
    fill: Arc<Mutex<Fill>>,
    id: usize,
}

impl Future for Waiting {
    type Output = Outcome;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Outcome> {
        // Clone and release executor-owned wakers outside the lock. A
        // re-poll replaces this waiter's registration, even if two
        // different waiters initially shared a waker.
        let waker = cx.waker().clone();
        let mut state = lock(&self.fill);
        if let Some(done) = &state.outcome {
            return Poll::Ready(done.clone());
        }
        let old = state.wakers.insert(self.id, waker);
        drop(state);
        drop(old);
        Poll::Pending
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let removed = lock(&self.fill).wakers.remove(&self.id);
        drop(removed);
    }
}

impl<B: BinStore> ShieldedStore<B> {
    /// # Cancellation safety
    /// Dropping the future abandons the origin response. Retry the full range.
    async fn origin(&self, key: Key) -> Result<Vec<u8>, RootStoreError> {
        self.counters.origin_reads.fetch_add(1, Ordering::Relaxed);
        self.inner
            .get_bin_range(&key.digest, key.offset, key.len)
            .await
    }

    /// # Cancellation safety
    /// Dropping a waiter unregisters it. Dropping a leader abandons its
    /// origin read and wakes followers to compete for a fresh fill.
    async fn shielded_range(&self, key: Key) -> Result<Vec<u8>, RootStoreError> {
        self.counters.requests.fetch_add(1, Ordering::Relaxed);
        loop {
            match self.plan(key) {
                Plan::Hit(bytes) => {
                    self.counters.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(bytes.to_vec());
                }
                Plan::Bypass => return self.origin(key).await,
                Plan::Wait(waiter) => match waiter.await {
                    Outcome::Ready(bytes) => {
                        self.counters.collapsed.fetch_add(1, Ordering::Relaxed);
                        return Ok(bytes.to_vec());
                    }
                    Outcome::NotShared => return self.origin(key).await,
                    Outcome::Abandoned => {}
                },
                Plan::Lead(fill) => {
                    let guard = LeadGuard {
                        shield: self,
                        key,
                        fill,
                        armed: true,
                    };
                    let got = self.origin(key).await;
                    let outcome = match &got {
                        Ok(v) if u32::try_from(v.len()) == Ok(key.len) => {
                            Outcome::Ready(Arc::from(v.as_slice()))
                        }
                        _ => Outcome::NotShared,
                    };
                    guard.complete(outcome);
                    return got;
                }
            }
        }
    }
}

impl<B: BinStore> BinStore for ShieldedStore<B> {
    fn put_bin(
        &self,
        digest: &[u8; DIGEST_LEN],
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<bool, RootStoreError>> + Send {
        self.inner.put_bin(digest, bytes)
    }

    fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<bool, RootStoreError>> + Send {
        self.inner.put_meta(volume, id, bytes)
    }

    fn get_meta(
        &self,
        volume: &str,
        id: &GrainId,
    ) -> impl Future<Output = Result<Vec<u8>, RootStoreError>> + Send {
        self.inner.get_meta(volume, id)
    }

    /// # Cancellation safety
    /// A cancelled read must be retried in full. Cancellation releases
    /// the waiter slot or abandons the fill and wakes its waiters.
    fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> impl Future<Output = Result<Vec<u8>, RootStoreError>> + Send {
        self.shielded_range(Key {
            digest: *digest,
            offset,
            len,
        })
    }
}

impl<B: RootStore> RootStore for ShieldedStore<B> {
    fn put_root(
        &self,
        volume: &str,
        seq: u64,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<(), RootStoreError>> + Send {
        self.inner.put_root(volume, seq, bytes)
    }

    fn get_root(
        &self,
        volume: &str,
        seq: u64,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, RootStoreError>> + Send {
        self.inner.get_root(volume, seq)
    }

    fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> impl Future<Output = Result<HintRead, RootStoreError>> + Send {
        self.inner.read_hint(volume, cached)
    }

    fn write_hint(
        &self,
        volume: &str,
        seq: u64,
    ) -> impl Future<Output = Result<(), RootStoreError>> + Send {
        self.inner.write_hint(volume, seq)
    }

    fn max_seq(
        &self,
        volume: &str,
    ) -> impl Future<Output = Result<Option<u64>, RootStoreError>> + Send {
        self.inner.max_seq(volume)
    }

    fn max_seq_above(
        &self,
        volume: &str,
        floor: u64,
    ) -> impl Future<Output = Result<Option<u64>, RootStoreError>> + Send {
        self.inner.max_seq_above(volume, floor)
    }
}

#[cfg(test)]
mod tests;
