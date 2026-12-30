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
//! By default only the length is checked, so corrupt bytes can be served
//! repeatedly. With the `codec` and `crypto` features, `build_verified`
//! restricts sharing to exact frames checked against one authenticated
//! release. Bypasses and rejected fills can still return unverified origin
//! bytes. Readers must verify their grains. Apply authorization and request
//! admission before calling the store, including on hits.
//!
//! [`ShieldConfig`] bounds shared work and retention. The optional
//! [`ShieldBuilder::memory_ceiling`] also covers fills, decode output and
//! shared buffers held after eviction. With a ceiling and a nonzero
//! [`ShieldBuilder::delivery_pin_cap`], [`ShieldedStore::get_bin_range_body`]
//! can lend those buffers to callers. [`BinStore::get_bin_range`] always
//! copies shared bytes. Other store methods delegate directly.

use std::cmp::Ordering as CmpOrdering;
use std::collections::BTreeMap;
#[cfg(not(feature = "codec"))]
use std::convert::Infallible as CodecError;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::manifest::GrainRef;
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};

#[cfg(feature = "codec")]
use crate::codec::CodecError;
use policy::{Policy, PolicyState};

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

/// A non-atomic snapshot of one shield's cumulative range counters,
/// current occupancy and high-water marks.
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
    charged_bytes: u64,
    peak_charged_bytes: u64,
    bypass_budget_full: u64,
    fill_reservation_denied: u64,
    decode_scratch_denied: u64,
    copied_out_bytes: u64,
    delivery_pinned_bytes: u64,
    peak_delivery_pinned_bytes: u64,
    delivery_cap_fallback_copies: u64,
    native_bytes: u64,
    verified_fills: u64,
    rejected_fills: u64,
    evictions: u64,
    release_removals: u64,
    no_proof_bypasses: u64,
    waiter_limit_bypasses: u64,
    fill_limit_bypasses: u64,
    fills: u64,
}

impl ShieldStats {
    /// Live charges for fill reservations, decode scratch and shared buffers.
    /// Shared buffers can remain charged after eviction. Zero without a ceiling.
    #[must_use]
    pub const fn charged_bytes(&self) -> u64 {
        self.charged_bytes
    }

    /// Largest simultaneous charge against the memory ceiling.
    #[must_use]
    pub const fn peak_charged_bytes(&self) -> u64 {
        self.peak_charged_bytes
    }

    /// Wrapping sum of the sampled [`Self::fill_reservation_denied`] and
    /// [`Self::decode_scratch_denied`] counts.
    #[must_use]
    pub const fn bypass_budget_full(&self) -> u64 {
        self.bypass_budget_full
    }

    /// Fill reservations refused before an origin call for that fill.
    /// The reservation checks peak feasibility, including any decode headroom.
    /// Counts a refusal even if the bypass read is later cancelled.
    #[must_use]
    pub const fn fill_reservation_denied(&self) -> u64 {
        self.fill_reservation_denied
    }

    /// Decode scratch reservations refused after an admitted fill reads an
    /// exact-length origin response. Counts the leader's refusal once, even
    /// when its waiters make their own origin calls.
    #[must_use]
    pub const fn decode_scratch_denied(&self) -> u64 {
        self.decode_scratch_denied
    }

    /// Bytes copied from shared allocations for vector reads or owned body delivery.
    #[must_use]
    pub const fn copied_out_bytes(&self) -> u64 {
        self.copied_out_bytes
    }

    /// Ceiling bytes held by live delivery pins, counted once per allocation.
    #[must_use]
    pub const fn delivery_pinned_bytes(&self) -> u64 {
        self.delivery_pinned_bytes
    }

    /// Largest simultaneous charge against the delivery pin cap.
    #[must_use]
    pub const fn peak_delivery_pinned_bytes(&self) -> u64 {
        self.peak_delivery_pinned_bytes
    }

    /// Shared responses copied because pinning would exceed an enabled cap.
    #[must_use]
    pub const fn delivery_cap_fallback_copies(&self) -> u64 {
        self.delivery_cap_fallback_copies
    }

    /// Bytes returned as native responses, including bypasses and unshared fills.
    /// A bypass stopped by a denied piece reservation adds no bytes.
    #[must_use]
    pub const fn native_bytes(&self) -> u64 {
        self.native_bytes
    }

    /// Admitted fills whose response passed release verification.
    /// Counted when verification succeeds, before the fill settles.
    #[must_use]
    pub const fn verified_fills(&self) -> u64 {
        self.verified_fills
    }

    /// Exact-length origin responses that release verification rejected as
    /// invalid, counted per attempt, including retries and fills later cancelled.
    #[must_use]
    pub const fn rejected_fills(&self) -> u64 {
        self.rejected_fills
    }

    /// Retained entries removed to make room under the retention limits or the memory ceiling.
    #[must_use]
    pub const fn evictions(&self) -> u64 {
        self.evictions
    }

    /// Retained frames removed because the new release does not prove them.
    #[must_use]
    pub const fn release_removals(&self) -> u64 {
        self.release_removals
    }

    /// Reads sent to the origin because verified sharing had no proof for the range.
    #[must_use]
    pub const fn no_proof_bypasses(&self) -> u64 {
        self.no_proof_bypasses
    }

    /// Reads sent to the origin because a fill had no waiter slot available.
    #[must_use]
    pub const fn waiter_limit_bypasses(&self) -> u64 {
        self.waiter_limit_bypasses
    }

    /// Reads sent to the origin because all fill slots were occupied.
    #[must_use]
    pub const fn fill_limit_bypasses(&self) -> u64 {
        self.fill_limit_bypasses
    }

    /// Admitted fill leaders started, once per leader across origin retries.
    /// Includes leaders that are cancelled, fail or return a native response.
    #[must_use]
    pub const fn fills(&self) -> u64 {
        self.fills
    }

    /// Range requests started by polling, including requests later cancelled.
    #[must_use]
    pub const fn requests(&self) -> u64 {
        self.requests
    }

    /// Calls to the inner store's range-read method, counted before awaiting
    /// the response. Includes bypasses, retries, waiter fallbacks and calls
    /// later cancelled. One such call may involve multiple backend attempts.
    #[must_use]
    pub const fn origin_reads(&self) -> u64 {
        self.origin_reads
    }

    /// Requests answered from the LRU.
    #[must_use]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    /// Waiters answered from another request's completed fill.
    #[must_use]
    pub const fn collapsed(&self) -> u64 {
        self.collapsed
    }

    /// Distinct fills currently registered.
    #[must_use]
    pub const fn active_fills(&self) -> usize {
        self.active_fills
    }

    /// Waiter slots currently registered on active fills.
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
    fill_reservation_denied: AtomicU64,
    decode_scratch_denied: AtomicU64,
    copied_out_bytes: AtomicU64,
    delivery_cap_fallback_copies: AtomicU64,
    native_bytes: AtomicU64,
    verified_fills: AtomicU64,
    rejected_fills: AtomicU64,
    evictions: AtomicU64,
    release_removals: AtomicU64,
    no_proof_bypasses: AtomicU64,
    waiter_limit_bypasses: AtomicU64,
    fill_limit_bypasses: AtomicU64,
    fills: AtomicU64,
    occupancy: Option<Occupancy>,
}

/// Mirrors occupancy under the lock that owns each set of entries.
#[derive(Debug, Default)]
struct Occupancy {
    active_fills: AtomicUsize,
    active_waiters: AtomicUsize,
    resident_entries: AtomicUsize,
    resident_bytes: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The exact location of a shareable read under one origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    digest: [u8; DIGEST_LEN],
    offset: u64,
    len: u32,
}

/// The identity of shared work at a place. Length-only entries have no proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameKey {
    place: Key,
    proof: Option<GrainRef>,
}

impl Ord for FrameKey {
    // Orders the same fields that participate in equality.
    fn cmp(&self, other: &Self) -> CmpOrdering {
        let parts = |GrainRef { id, unpacked_len }| (id, unpacked_len);
        self.place
            .cmp(&other.place)
            .then_with(|| self.proof.map(parts).cmp(&other.proof.map(parts)))
    }
}

impl PartialOrd for FrameKey {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug)]
struct Budget {
    ceiling: u64,
    charged: AtomicU64,
    peak: AtomicU64,
    delivery_pin_cap: u64,
    delivery_pinned: AtomicU64,
    peak_delivery_pinned: AtomicU64,
}

fn try_charge(charged: &AtomicU64, peak: &AtomicU64, limit: u64, bytes: u64) -> Option<()> {
    let mut cur = charged.load(Ordering::Relaxed);
    loop {
        let next = cur.checked_add(bytes).filter(|n| *n <= limit)?;
        match charged.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => {
                peak.fetch_max(next, Ordering::Relaxed);
                return Some(());
            }
            Err(now) => cur = now,
        }
    }
}

impl Budget {
    /// Creates an empty byte budget and its delivery-pin counters.
    fn new(ceiling: u64, delivery_pin_cap: u64) -> Self {
        Self {
            ceiling,
            charged: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            delivery_pin_cap,
            delivery_pinned: AtomicU64::new(0),
            peak_delivery_pinned: AtomicU64::new(0),
        }
    }

    fn try_reserve(self: &Arc<Self>, bytes: u64) -> Option<Charge> {
        try_charge(&self.charged, &self.peak, self.ceiling, bytes)?;
        Some(Charge {
            budget: Arc::clone(self),
            bytes,
        })
    }
}

/// Bytes charged to a [`Budget`], released on drop (cancellation safe).
/// Moved, never duplicated: a fill's reservation becomes its checked
/// buffer's charge without being released and re-taken.
#[derive(Debug)]
struct Charge {
    budget: Arc<Budget>,
    bytes: u64,
}

#[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
impl Charge {
    /// Adds a reservation before growing a container already covered by this charge.
    fn try_grow(&mut self, bytes: u64) -> Option<()> {
        try_charge(
            &self.budget.charged,
            &self.budget.peak,
            self.budget.ceiling,
            bytes,
        )?;
        self.bytes += bytes;
        Some(())
    }

    /// Releases the excess above the capacity that the caller still holds.
    fn shrink_to(&mut self, bytes: u64) {
        debug_assert!(bytes <= self.bytes);
        let excess = self.bytes.saturating_sub(bytes);
        self.bytes -= excess;
        self.budget.charged.fetch_sub(excess, Ordering::AcqRel);
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.charged.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// A fill's shared, checked bytes: one allocation, plus its budget
/// charge when a ceiling is set (released when the last holder drops).
struct Checked {
    bytes: Box<[u8]>,
    charge: Option<Charge>,
    delivery_pins: Mutex<usize>,
}

impl Checked {
    fn new(bytes: Vec<u8>, charge: Option<Charge>) -> Arc<Self> {
        Arc::new(Self {
            bytes: bytes.into_boxed_slice(),
            charge,
            delivery_pins: Mutex::new(0),
        })
    }

    fn pin_for_delivery(self: &Arc<Self>, counters: &Counters) -> Option<DeliveryPin> {
        let charge = self.charge.as_ref()?;
        let budget = &charge.budget;
        if budget.delivery_pin_cap == 0 {
            return None;
        }

        // Serialize the first admission and last release for this allocation.
        // Distinct allocations compete for space in the same atomic counter.
        let mut pins = lock(&self.delivery_pins);
        let next = pins.checked_add(1)?;
        if *pins == 0
            && try_charge(
                &budget.delivery_pinned,
                &budget.peak_delivery_pinned,
                budget.delivery_pin_cap,
                charge.bytes,
            )
            .is_none()
        {
            counters
                .delivery_cap_fallback_copies
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        *pins = next;
        Some(DeliveryPin(Arc::clone(self)))
    }
}

impl std::fmt::Debug for Checked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checked")
            .field("len", &self.bytes.len())
            .field("charged", &self.charge.is_some())
            .field("delivery_pins", &self.delivery_pins)
            .finish()
    }
}

#[cfg(any(test, all(feature = "codec", feature = "crypto")))]
#[derive(Debug)]
struct Verification {
    frames: FrameProofs,
    refill_attempts: u8,
    #[cfg(all(feature = "codec", feature = "crypto"))]
    release: (String, u64, GrainId),
    #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
    signed_root: Option<Arc<eligibility::SignedRoot>>,
    #[cfg(test)]
    raw: bool,
}

#[cfg(any(test, all(feature = "codec", feature = "crypto")))]
#[derive(Debug)]
enum FrameProofs {
    Map(BTreeMap<Key, GrainRef>),
    #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
    Sorted(Vec<(Key, Option<GrainRef>)>),
}

#[cfg(any(test, all(feature = "codec", feature = "crypto")))]
impl FrameProofs {
    /// Looks up an exact place in the release's proof table.
    fn get(&self, key: &Key) -> Option<GrainRef> {
        match self {
            Self::Map(frames) => frames.get(key).copied(),
            #[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
            Self::Sorted(frames) => {
                let i = frames.binary_search_by_key(key, |(place, _)| *place).ok()?;
                frames.get(i)?.1
            }
        }
    }
}

struct FrameCheck {
    expected: GrainRef,
    refill_attempts: u8,
    #[cfg(test)]
    raw: bool,
}

#[cfg(any(test, all(feature = "codec", feature = "crypto")))]
impl Verification {
    /// Copies the proof and verification parameters for a named place.
    fn check_for(&self, key: &Key) -> Option<FrameCheck> {
        Some(FrameCheck {
            expected: self.frames.get(key)?,
            refill_attempts: self.refill_attempts,
            #[cfg(test)]
            raw: self.raw,
        })
    }

    /// Checks that the release proves both the place and the exact grain reference.
    #[cfg(all(feature = "codec", feature = "crypto"))]
    fn proves(&self, key: FrameKey) -> bool {
        self.frames
            .get(&key.place)
            .is_some_and(|proof| Some(proof) == key.proof)
    }
}

impl FrameCheck {
    /// An error means the codec was unavailable. The caller serves native
    /// bytes without counting a rejection or retrying the read.
    #[cfg_attr(
        not(all(feature = "codec", feature = "crypto")),
        expect(
            clippy::unnecessary_wraps,
            reason = "only verified builds can report a codec error"
        )
    )]
    fn accepts(&self, bytes: &[u8]) -> Result<bool, CodecError> {
        let expected = self.expected;
        #[cfg(test)]
        if self.raw {
            return Ok(GrainId::of(bytes) == expected.id);
        }
        #[cfg(all(feature = "codec", feature = "crypto"))]
        {
            eligibility::check_frame(expected, bytes)
        }

        #[cfg(not(all(feature = "codec", feature = "crypto")))]
        {
            let _ = (expected, bytes);
            Ok(false)
        }
    }
}

/// A store-issued owner of a checked range. The last pin releases the
/// delivery cap charge. The allocation stays charged to the memory ceiling
/// until its last owner drops, even after eviction or store shutdown.
///
/// Raw bytes cannot stand in for a charged allocation.
///
/// ```compile_fail,E0423
/// use granary_store::shield::DeliveryPin;
/// let pin = DeliveryPin(vec![1_u8]);
/// ```
///
/// Each additional pin requires admission by the store.
///
/// ```compile_fail,E0599
/// use granary_store::shield::DeliveryPin;
/// fn duplicate(pin: DeliveryPin) -> DeliveryPin { pin.clone() }
/// ```
#[derive(Debug)]
pub struct DeliveryPin(Arc<Checked>);

impl AsRef<[u8]> for DeliveryPin {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl Drop for DeliveryPin {
    fn drop(&mut self) {
        let mut pins = lock(&self.0.delivery_pins);
        let Some(remaining) = pins.checked_sub(1) else {
            return;
        };
        *pins = remaining;
        if remaining == 0
            && let Some(charge) = &self.0.charge
        {
            charge
                .budget
                .delivery_pinned
                .fetch_sub(charge.bytes, Ordering::AcqRel);
        }
    }
}

/// A range response backed by an owned vector or a [`DeliveryPin`].
///
/// A caller cannot manufacture a pinned response from bytes.
///
/// ```compile_fail,E0423
/// use granary_store::shield::Delivery;
/// let body = Delivery(vec![1_u8]);
/// ```
///
/// ```compile_fail,E0599
/// use granary_store::shield::Delivery;
/// let body = Delivery::Pinned(vec![1_u8]);
/// ```
pub struct Delivery(DeliveryKind);

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("len", &self.as_ref().len())
            .field("pinned", &matches!(self.0, DeliveryKind::Pinned(_)))
            .finish()
    }
}

enum DeliveryKind {
    Owned(Vec<u8>),
    Pinned(DeliveryPin),
}

impl Delivery {
    /// Take the pin without copying the payload.
    ///
    /// # Errors
    /// Returns the original vector if the response owns its bytes.
    #[must_use = "both outcomes carry the response bytes"]
    pub fn try_into_pin(self) -> Result<DeliveryPin, Vec<u8>> {
        match self.0 {
            DeliveryKind::Pinned(pin) => Ok(pin),
            DeliveryKind::Owned(bytes) => Err(bytes),
        }
    }
}

impl AsRef<[u8]> for Delivery {
    fn as_ref(&self) -> &[u8] {
        match &self.0 {
            DeliveryKind::Owned(bytes) => bytes,
            DeliveryKind::Pinned(pin) => pin.as_ref(),
        }
    }
}

/// Shared variants keep the allocation alive until it is copied or pinned.
/// A native response moves the original vector to the caller.
#[derive(Debug)]
enum Lease {
    Hit(Arc<Checked>),
    Collapsed(Arc<Checked>),
    Filled(Arc<Checked>),
    Native(Vec<u8>),
}

#[derive(Debug, Clone)]
enum Outcome {
    Ready(Arc<Checked>),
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
    bytes: Arc<Checked>,
    tick: u64,
}

#[derive(Debug, Default)]
struct Table {
    fills: BTreeMap<FrameKey, Arc<Mutex<Fill>>>,
    /// Each retained key has one tick in `lru` pointing back to it.
    retained: BTreeMap<FrameKey, Retained>,
    lru: BTreeMap<u64, FrameKey>,
    tick: u64,
    /// Sum of the retained keys' lengths.
    resident: u64,
}

impl Table {
    /// Checks the retained index and byte accounting in debug builds.
    fn debug_assert_index_invariant(&self) {
        debug_assert_eq!(self.retained.len(), self.lru.len());
        debug_assert_eq!(
            self.resident,
            self.retained
                .keys()
                .map(|key| u64::from(key.place.len))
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

    /// Retrieves a retained frame and marks it most recently used.
    fn hit(&mut self, key: FrameKey) -> Option<Arc<Checked>> {
        let tick = self.next_tick();
        let entry = self.retained.get_mut(&key)?;
        self.lru.remove(&entry.tick);
        entry.tick = tick;
        self.lru.insert(tick, key);
        let bytes = Arc::clone(&entry.bytes);
        self.debug_assert_index_invariant();
        Some(bytes)
    }

    /// Removes a frame from both indexes and transfers the table's allocation owner.
    fn remove_retained(&mut self, key: FrameKey) -> Option<Arc<Checked>> {
        let entry = self.retained.remove(&key)?;
        self.lru.remove(&entry.tick);
        self.resident = self.resident.saturating_sub(u64::from(key.place.len));
        Some(entry.bytes)
    }

    /// Evicts one retained frame for capacity and publishes the new occupancy.
    fn evict(&mut self, victim: FrameKey, counters: &Counters) {
        self.remove_retained(victim);
        counters.evictions.fetch_add(1, Ordering::Relaxed);
        self.record_resident(counters);
        self.debug_assert_index_invariant();
    }

    /// Retains a completed extent within the byte and entry caps.
    fn retain(
        &mut self,
        cfg: ShieldConfig,
        key: FrameKey,
        bytes: &Arc<Checked>,
        counters: &Counters,
    ) {
        let size = u64::from(key.place.len);
        if size > cfg.retain_max_bytes || cfg.retain_max_entries == 0 {
            return;
        }
        while self.resident > cfg.retain_max_bytes.saturating_sub(size)
            || self.retained.len() >= cfg.retain_max_entries
        {
            let Some((_, &victim)) = self.lru.first_key_value() else {
                return;
            };
            self.evict(victim, counters);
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
        self.record_resident(counters);
        self.debug_assert_index_invariant();
    }

    /// Publishes retained occupancy while the table is locked.
    fn record_resident(&self, counters: &Counters) {
        if let Some(occupancy) = &counters.occupancy {
            occupancy
                .resident_entries
                .store(self.retained.len(), Ordering::Relaxed);
            occupancy
                .resident_bytes
                .store(self.resident, Ordering::Relaxed);
        }
    }

    /// Publishes the number of registered fills while the table is locked.
    fn record_active_fills(&self, counters: &Counters) {
        if let Some(occupancy) = &counters.occupancy {
            occupancy
                .active_fills
                .store(self.fills.len(), Ordering::Relaxed);
        }
    }
}

/// Construction options for a fresh [`ShieldedStore`]. Building consumes
/// the options. Overlapping stores have independent tables and budgets.
#[derive(Debug)]
pub struct ShieldBuilder<B> {
    inner: B,
    config: ShieldConfig,
    ceiling: Option<u64>,
    delivery_pin_cap: u64,
    metrics: bool,
}

impl<B> ShieldBuilder<B> {
    /// Limit the sum of reserved fill extents, live checked payloads and
    /// verification decode buffers in bytes. Zero forces native reads.
    /// Without this option only the [`ShieldConfig`] limits apply.
    ///
    /// The ceiling excludes release construction and metadata, codec state,
    /// allocator overhead, origin spare capacity, native reads, caller-owned
    /// response vectors and transport buffers.
    #[must_use]
    pub fn memory_ceiling(mut self, bytes: u64) -> Self {
        self.ceiling = Some(bytes);
        self
    }

    /// Limit the bytes that [`ShieldedStore::get_bin_range_body`] can
    /// pin within the [memory ceiling](Self::memory_ceiling). Multiple
    /// deliveries of one allocation count once until the last pin drops.
    /// With a zero cap (the default) or no ceiling, every shared response
    /// is copied. The options can be set in either order.
    #[must_use]
    pub fn delivery_pin_cap(mut self, bytes: u64) -> Self {
        self.delivery_pin_cap = bytes;
        self
    }

    /// Enables lock-free occupancy sampling for metrics when requested.
    #[must_use]
    pub fn metrics(mut self, enabled: bool) -> Self {
        self.metrics = enabled;
        self
    }

    /// Build a shield that checks only the exact response length.
    #[must_use]
    pub fn build(self) -> ShieldedStore<B> {
        self.finish(PolicyState::Fixed(Policy::LengthOnly))
    }

    /// Builds a fixed shield from a completed verification.
    #[cfg(any(test, all(feature = "codec", feature = "crypto")))]
    fn finish_verified(self, verification: Verification) -> ShieldedStore<B> {
        self.finish(PolicyState::Fixed(Policy::Verified(Some(Arc::new(
            verification,
        )))))
    }

    /// Constructs empty serving state with the selected verification and caps.
    fn finish(self, policy: PolicyState) -> ShieldedStore<B> {
        ShieldedStore {
            inner: self.inner,
            config: self.config,
            budget: self
                .ceiling
                .map(|ceiling| Arc::new(Budget::new(ceiling, self.delivery_pin_cap))),
            policy,
            table: Mutex::new(Table::default()),
            counters: Counters {
                occupancy: self.metrics.then(Occupancy::default),
                ..Counters::default()
            },
        }
    }
}

/// Wraps one origin. Limits are fixed when the store is built.
///
/// ```compile_fail,E0599
/// use granary_core::binstore::BinStore;
/// use granary_store::shield::ShieldedStore;
/// fn reconfigure<B: BinStore>(store: ShieldedStore<B>) {
///     store.delivery_pin_cap(4096);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use granary_core::binstore::BinStore;
/// use granary_store::shield::ShieldedStore;
/// fn reconfigure<B: BinStore>(store: ShieldedStore<B>) {
///     store.memory_ceiling(4096);
/// }
/// ```
#[derive(Debug)]
pub struct ShieldedStore<B> {
    inner: B,
    config: ShieldConfig,
    table: Mutex<Table>,
    budget: Option<Arc<Budget>>,
    policy: PolicyState,
    counters: Counters,
}

enum Plan<'a> {
    Hit(Arc<Checked>),
    Bypass,
    RefreshProof,
    Wait(Waiting<'a>),
    Lead(Arc<Mutex<Fill>>, Option<Charge>),
}

impl<B> ShieldedStore<B> {
    /// Wrap `inner` with length-only admission and no overall payload ceiling.
    #[must_use]
    pub fn new(inner: B, config: ShieldConfig) -> Self {
        Self::builder(inner, config).build()
    }

    /// Configure an empty shield. A constructed store has no setters.
    #[must_use]
    pub fn builder(inner: B, config: ShieldConfig) -> ShieldBuilder<B> {
        ShieldBuilder {
            inner,
            config,
            ceiling: None,
            delivery_pin_cap: 0,
            metrics: false,
        }
    }

    /// Reserves budget under the table lock, evicting only if the peak fits.
    /// Charges can drop independently, but another reservation cannot
    /// consume space between feasibility and admission. A frame owned only
    /// by the table cannot acquire another holder while the table is locked.
    fn reserve(&self, table: &mut Table, bytes: u64, headroom: u64) -> Result<Option<Charge>, ()> {
        let Some(budget) = &self.budget else {
            return Ok(None);
        };
        let required = bytes.checked_add(headroom).ok_or(())?;
        let allowed = budget.ceiling.checked_sub(required).ok_or(())?;
        let mut short = budget
            .charged
            .load(Ordering::Acquire)
            .saturating_sub(allowed);
        if short > 0 {
            let mut victims = Vec::new();
            for &key in table.lru.values() {
                if table
                    .retained
                    .get(&key)
                    .is_some_and(|r| Arc::strong_count(&r.bytes) == 1)
                {
                    // Check space for the full peak, but evict only for
                    // bytes needed now. Scratch is reserved at decode time.
                    if short > headroom {
                        victims.push(key);
                    }
                    short = short.saturating_sub(u64::from(key.place.len));
                    if short == 0 {
                        break;
                    }
                }
            }
            if short > 0 {
                return Err(());
            }
            for key in victims {
                table.evict(key, &self.counters);
            }
        }
        budget.try_reserve(bytes).map(Some).ok_or(())
    }

    /// Sample occupancy under the table lock, taking each fill's lock to count
    /// its waiter slots. Counters and budget gauges can change during collection.
    #[must_use]
    pub fn stats(&self) -> ShieldStats {
        let table = lock(&self.table);
        self.snapshot_stats(
            table.fills.len(),
            table
                .fills
                .values()
                .fold(0usize, |n, f| n.saturating_add(lock(f).wakers.len())),
            table.retained.len(),
            table.resident,
        )
    }

    /// Samples counters and gauges without locks if metrics were enabled.
    /// Concurrent changes can straddle the sample, including fill settlement.
    #[must_use]
    pub fn metrics_stats(&self) -> Option<ShieldStats> {
        let occupancy = self.counters.occupancy.as_ref()?;
        Some(self.snapshot_stats(
            occupancy.active_fills.load(Ordering::Relaxed),
            occupancy.active_waiters.load(Ordering::Relaxed),
            occupancy.resident_entries.load(Ordering::Relaxed),
            occupancy.resident_bytes.load(Ordering::Relaxed),
        ))
    }

    /// Copies counters and budget gauges with the caller's occupancy sample.
    fn snapshot_stats(
        &self,
        active_fills: usize,
        active_waiters: usize,
        resident_entries: usize,
        resident_bytes: u64,
    ) -> ShieldStats {
        let c = &self.counters;
        let fill_reservation_denied = c.fill_reservation_denied.load(Ordering::Relaxed);
        let decode_scratch_denied = c.decode_scratch_denied.load(Ordering::Relaxed);
        ShieldStats {
            requests: c.requests.load(Ordering::Relaxed),
            origin_reads: c.origin_reads.load(Ordering::Relaxed),
            hits: c.hits.load(Ordering::Relaxed),
            collapsed: c.collapsed.load(Ordering::Relaxed),
            active_fills,
            active_waiters,
            resident_bytes,
            resident_entries,
            charged_bytes: self
                .budget
                .as_ref()
                .map_or(0, |b| b.charged.load(Ordering::Acquire)),
            peak_charged_bytes: self
                .budget
                .as_ref()
                .map_or(0, |b| b.peak.load(Ordering::Relaxed)),
            bypass_budget_full: fill_reservation_denied.wrapping_add(decode_scratch_denied),
            fill_reservation_denied,
            decode_scratch_denied,
            copied_out_bytes: c.copied_out_bytes.load(Ordering::Relaxed),
            delivery_pinned_bytes: self
                .budget
                .as_ref()
                .map_or(0, |b| b.delivery_pinned.load(Ordering::Acquire)),
            peak_delivery_pinned_bytes: self
                .budget
                .as_ref()
                .map_or(0, |b| b.peak_delivery_pinned.load(Ordering::Relaxed)),
            delivery_cap_fallback_copies: c.delivery_cap_fallback_copies.load(Ordering::Relaxed),
            native_bytes: c.native_bytes.load(Ordering::Relaxed),
            verified_fills: c.verified_fills.load(Ordering::Relaxed),
            rejected_fills: c.rejected_fills.load(Ordering::Relaxed),
            evictions: c.evictions.load(Ordering::Relaxed),
            release_removals: c.release_removals.load(Ordering::Relaxed),
            no_proof_bypasses: c.no_proof_bypasses.load(Ordering::Relaxed),
            waiter_limit_bypasses: c.waiter_limit_bypasses.load(Ordering::Relaxed),
            fill_limit_bypasses: c.fill_limit_bypasses.load(Ordering::Relaxed),
            fills: c.fills.load(Ordering::Relaxed),
        }
    }

    /// Selects the read path and reserves a waiter or fill slot when needed.
    fn plan(&self, key: FrameKey) -> Plan<'_> {
        let cfg = self.config;
        let len = key.place.len;
        let mut table = lock(&self.table);
        if !self.policy.permits_sharing(key) {
            return Plan::RefreshProof;
        }
        if cfg.mode == ShieldMode::Retain
            && let Some(bytes) = table.hit(key)
        {
            return Plan::Hit(bytes);
        }
        if let Some(fill) = table.fills.get(&key) {
            let mut state = lock(fill);
            let id = state.next_id;
            let Some(next) = id
                .checked_add(1)
                .filter(|_| state.wakers.len() < cfg.max_waiters_per_fill)
            else {
                self.counters
                    .waiter_limit_bypasses
                    .fetch_add(1, Ordering::Relaxed);
                return Plan::Bypass;
            };
            state.next_id = next;
            state.wakers.insert(id, Waker::noop().clone());
            let active_waiters = self.counters.occupancy.as_ref().map(|o| &o.active_waiters);
            if let Some(active_waiters) = active_waiters {
                active_waiters.fetch_add(1, Ordering::Relaxed);
            }
            return Plan::Wait(Waiting {
                fill: Arc::clone(fill),
                active_waiters,
                id,
            });
        }
        if table.fills.len() >= cfg.max_fills {
            self.counters
                .fill_limit_bypasses
                .fetch_add(1, Ordering::Relaxed);
            return Plan::Bypass;
        }
        let scratch = key.proof.map_or(0, |proof| u64::from(proof.unpacked_len));
        let Ok(charge) = self.reserve(&mut table, u64::from(len), scratch) else {
            self.counters
                .fill_reservation_denied
                .fetch_add(1, Ordering::Relaxed);
            return Plan::Bypass;
        };
        let fill = Arc::new(Mutex::new(Fill::default()));
        table.fills.insert(key, Arc::clone(&fill));
        table.record_active_fills(&self.counters);
        Plan::Lead(fill, charge)
    }

    /// Removes a completed fill, retains eligible bytes, and wakes its waiters.
    fn settle(&self, key: FrameKey, fill: &Mutex<Fill>, outcome: Outcome) {
        {
            let mut table = lock(&self.table);
            table.fills.remove(&key);
            table.record_active_fills(&self.counters);
            // Publication takes this same lock, so the check and insertion
            // use one active release.
            if let (ShieldMode::Retain, Outcome::Ready(bytes)) = (self.config.mode, &outcome)
                && self.policy.permits_retention(key)
            {
                table.retain(self.config, key, bytes, &self.counters);
            }
        }
        let wakers = {
            let mut state = lock(fill);
            state.outcome = Some(outcome);
            if let Some(occupancy) = &self.counters.occupancy {
                occupancy
                    .active_waiters
                    .fetch_sub(state.wakers.len(), Ordering::Relaxed);
            }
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
    key: FrameKey,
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
struct Waiting<'a> {
    fill: Arc<Mutex<Fill>>,
    active_waiters: Option<&'a AtomicUsize>,
    id: usize,
}

impl Future for Waiting<'_> {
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

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let removed = {
            let mut state = lock(&self.fill);
            let removed = state.wakers.remove(&self.id);
            if removed.is_some()
                && let Some(active_waiters) = self.active_waiters
            {
                active_waiters.fetch_sub(1, Ordering::Relaxed);
            }
            removed
        };
        drop(removed);
    }
}

impl<B: BinStore> ShieldedStore<B> {
    /// Read a range and pin its checked allocation when the configured
    /// [cap](ShieldBuilder::delivery_pin_cap) permits. Otherwise copy from
    /// the same shared allocation. Native responses move their vectors.
    ///
    /// # Errors
    /// Propagates errors from the origin's [`BinStore::get_bin_range`].
    ///
    /// # Cancellation safety
    /// Dropping the future releases its waiter slot or abandons the fill
    /// and wakes its waiters. Retry the full range.
    pub async fn get_bin_range_body(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Delivery, RootStoreError> {
        let lease = self.get_bin_range_lease(digest, offset, len).await?;
        Ok(self.delivery(lease, len))
    }

    /// Delivers a range using the supplied reader when the shield skips a fill.
    /// The bypass returns the validated byte count with its result, or `None`
    /// if it stopped before it had a complete body.
    ///
    /// # Errors
    /// Propagates origin and bypass reader errors.
    ///
    /// # Cancellation safety
    /// Retry the full range on cancellation. No partial response is shared.
    pub async fn get_bin_range_body_with<'a, T, F>(
        &'a self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
        bypass: impl FnOnce(&'a B) -> F + Send,
        deliver: impl FnOnce(Delivery) -> T + Send,
    ) -> Result<Option<T>, RootStoreError>
    where
        F: Future<Output = Result<Option<(u64, T)>, RootStoreError>> + Send,
    {
        let key = Key {
            digest: *digest,
            offset,
            len,
        };
        if let Some(lease) = self.shielded_range(key).await? {
            return Ok(Some(deliver(self.delivery(lease, len))));
        }
        Ok(self
            .origin_with(bypass(&self.inner))
            .await?
            .map(|(len, body)| {
                self.record_native_bytes(len);
                body
            }))
    }

    /// Converts a lease to a delivery pin, owned fallback or native vector.
    fn delivery(&self, lease: Lease, len: u32) -> Delivery {
        let body = match lease {
            Lease::Native(bytes) => DeliveryKind::Owned(bytes),
            Lease::Hit(c) | Lease::Collapsed(c) | Lease::Filled(c) => {
                if let Some(pin) = c.pin_for_delivery(&self.counters) {
                    DeliveryKind::Pinned(pin)
                } else {
                    DeliveryKind::Owned(self.copy_out(&c, len))
                }
            }
        };
        Delivery(body)
    }

    /// Reads a contiguous range for validation or a vector caller.
    ///
    /// # Cancellation safety
    /// Dropping the future abandons the origin response. Retry the full range.
    async fn origin(&self, key: Key) -> Result<Vec<u8>, RootStoreError> {
        self.origin_with(self.inner.get_bin_range(&key.digest, key.offset, key.len))
            .await
    }

    /// Counts a logical request before polling its origin read.
    async fn origin_with<T>(&self, read: impl Future<Output = T>) -> T {
        self.counters.origin_reads.fetch_add(1, Ordering::Relaxed);
        read.await
    }

    /// Counts the bytes of a completed native response at delivery.
    fn record_native_bytes(&self, len: u64) {
        self.counters.native_bytes.fetch_add(len, Ordering::Relaxed);
    }

    /// The fill reservation spans retries. Scratch is live only during a
    /// single decode, and the accepted allocation takes over the fill charge.
    ///
    /// # Cancellation safety
    /// Dropping the future releases the reservation. The caller's guard
    /// removes the fill and wakes waiters.
    async fn lead(
        &self,
        key: Key,
        check: Option<&FrameCheck>,
        charge: Option<Charge>,
    ) -> Result<Lease, RootStoreError> {
        self.counters.fills.fetch_add(1, Ordering::Relaxed);
        let mut attempts = 0_u8;
        loop {
            let bytes = self.origin(key).await?;
            if u32::try_from(bytes.len()) != Ok(key.len) {
                return Ok(Lease::Native(bytes));
            }
            if let Some(check) = check {
                let Ok(scratch) = self.reserve(
                    &mut lock(&self.table),
                    u64::from(check.expected.unpacked_len),
                    0,
                ) else {
                    self.counters
                        .decode_scratch_denied
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(Lease::Native(bytes));
                };
                let Some(accepted) = check.accepts(&bytes).ok() else {
                    return Ok(Lease::Native(bytes));
                };
                drop(scratch);
                if !accepted {
                    self.counters.rejected_fills.fetch_add(1, Ordering::Relaxed);
                    if attempts >= check.refill_attempts {
                        return Ok(Lease::Native(bytes));
                    }
                    attempts = attempts.saturating_add(1);
                    continue;
                }
                self.counters.verified_fills.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(Lease::Filled(Checked::new(bytes, charge)));
        }
    }

    /// Plans and shares an exact range, returning `None` for an origin bypass.
    ///
    /// # Cancellation safety
    /// Dropping a waiter unregisters it. Dropping a leader abandons its
    /// origin read and wakes followers to compete for a fresh fill.
    async fn shielded_range(&self, key: Key) -> Result<Option<Lease>, RootStoreError> {
        self.counters.requests.fetch_add(1, Ordering::Relaxed);
        if self.config.mode == ShieldMode::PassThrough
            || key.len == 0
            || key.len > self.config.max_extent
        {
            return Ok(None);
        }

        let mut check = self.policy.check_for(&key);
        loop {
            let Ok(proof) = &check else {
                self.counters
                    .no_proof_bypasses
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            };
            let frame = FrameKey {
                place: key,
                proof: proof.as_ref().map(|proof| proof.expected),
            };
            match self.plan(frame) {
                Plan::Hit(bytes) => {
                    self.counters.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(Lease::Hit(bytes)));
                }
                Plan::Bypass => return Ok(None),
                Plan::RefreshProof => {}
                Plan::Wait(waiter) => match waiter.await {
                    Outcome::Ready(bytes) => {
                        self.counters.collapsed.fetch_add(1, Ordering::Relaxed);
                        return Ok(Some(Lease::Collapsed(bytes)));
                    }
                    Outcome::NotShared => {
                        return Ok(None);
                    }
                    Outcome::Abandoned => {}
                },
                Plan::Lead(fill, charge) => {
                    let guard = LeadGuard {
                        shield: self,
                        key: frame,
                        fill,
                        armed: true,
                    };
                    let got = self.lead(key, proof.as_ref(), charge).await;
                    guard.complete(match &got {
                        Ok(Lease::Filled(c)) => Outcome::Ready(Arc::clone(c)),
                        _ => Outcome::NotShared,
                    });
                    if let Ok(Lease::Native(bytes)) = &got {
                        self.record_native_bytes(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                    }
                    return got.map(Some);
                }
            }
            // An abandoned fill can be retried with a fixed check. A proof
            // rejected by plan needs an intervening adoption, and successful
            // adoptions can only advance through a finite sequence space.
            if !matches!(self.policy, PolicyState::Fixed(_)) {
                check = self.policy.check_for(&key);
            }
        }
    }

    /// Returns a shared lease or reads a contiguous bypass response.
    ///
    /// # Cancellation safety
    /// Retry the full range on cancellation. No partial response is shared.
    async fn get_bin_range_lease(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Lease, RootStoreError> {
        let key = Key {
            digest: *digest,
            offset,
            len,
        };
        if let Some(lease) = self.shielded_range(key).await? {
            return Ok(lease);
        }
        let bytes = self.origin(key).await?;
        self.record_native_bytes(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(Lease::Native(bytes))
    }

    fn copy_out(&self, c: &Checked, len: u32) -> Vec<u8> {
        self.counters
            .copied_out_bytes
            .fetch_add(u64::from(len), Ordering::Relaxed);
        c.bytes.to_vec()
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
    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        match self.get_bin_range_lease(digest, offset, len).await? {
            Lease::Native(bytes) => Ok(bytes),
            Lease::Hit(c) | Lease::Collapsed(c) | Lease::Filled(c) => Ok(self.copy_out(&c, len)),
        }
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

#[cfg(all(feature = "codec", feature = "crypto"))]
mod eligibility;
#[cfg(all(feature = "codec", feature = "crypto"))]
pub use eligibility::{VerificationArtifact, VerificationError};
mod policy;
#[cfg(all(feature = "codec", feature = "crypto"))]
pub use policy::{AdoptError, ReleaseCheck};

#[cfg(test)]
mod tests;

#[cfg(all(feature = "backend", feature = "codec", feature = "crypto"))]
pub use policy::{
    ReleaseCheckError, ReleaseCheckLimits, ReleaseCheckpoint, ReleaseSearch, ReleaseSearchEnd,
};
