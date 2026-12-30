// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The simulated world: one type implementing `RootStore`, `BinStore` and
//! `GrainSource` over `BTreeMap`s, std only — no filesystem, no `object_store`,
//! no network — plus the fault schedule the scenarios inject through it.
//!
//! # What seam operations do, and why each part is load-bearing
//!
//! 1. **It appends to the trace.** The artifact is the sim's own
//!    ([`crate::trace`]), and the fakes are the only things that write to
//!    it: a store operation nothing recorded is a step of the run that
//!    the cross-process replay check cannot see.
//! 2. **It suspends on admission**, on [`yield_once`]. This is a genuine
//!    await point, and it is not optional: granary-core's own in-crate
//!    fakes are `ready`-shaped, to the point that their shared test
//!    harness asserts `the fake future never pends` — and a fake that
//!    never pends makes interleaving impossible however the scheduler is
//!    written, because the first publisher polled runs to completion
//!    before the second is polled at all. Only a planned answer delay
//!    adds suspension points to a call after admission.
//! 3. **It consults the fault schedule** ([`Faults`]).
//!
//! `checked_volume` enforces the DNS-1123 `VolumeName` contract for
//! `RootStore` root and hint operations and `BinStore` metadata operations.
//! Named get, create and replace operations use the caller's string as
//! the object key. Bins and local grains use content addresses.
//!
//! **The local seam is the one exception to (2), by construction.**
//! [`GrainSource`] is SYNCHRONOUS — the local store is a filesystem and
//! `Store::get`/`Store::has` are sync, so the trait has no future to
//! suspend. Its two operations still trace and still stop at a crash;
//! they simply have no await point to offer, and they need none: the
//! interleaving the scheduler explores is over REMOTE operations, which
//! are the ones two publishers contend on.
//!
//! # Shared conformance tests
//!
//! The `granary_core::testkit::binstore_conformance` and
//! `granary_core::testkit::rootstore_conformance` suites exercise the same
//! bin, metadata, root and hint cases against [`SimStore`] with faults
//! disabled, granary-core's in-crate fakes, and the granary-store adapter.
//! The simulator's own tests exercise named operations and fault schedules.
//!
//! # Request and answer faults
//!
//! [`Fault::On`] counts zero-based occurrences of one operation on each
//! handle. An exact global index takes precedence over a named occurrence,
//! followed by standing refusals. [`SimStore::unfired_faults`] reports
//! planned effects that did not apply.
//!
//! Request delay uses a count of intervening run store operations. Held
//! requests outlive their callers and execute in order when due, just
//! before the arriving operation acts. Answer delay uses extra scheduler
//! yields. Both use the scheduler's ordering and have no wall-clock timer.
//! A repeated request holds one extra execution in the same queue. A
//! repeated answer records two deliveries from one execution. The seam's
//! future returns one result.
//!
//! - **No torn writes.** A single-shot PUT is atomic per object, so an
//!   object is never half-written. The authority is S3's consistency
//!   model — "if you receive a success response, Amazon S3 added the
//!   entire object", single-key updates atomic including overwrites —
//!   together with `object_store` 0.14.1's own `put_opts` contract.
//!   **`MinIO` documents no such guarantee.** It is true in its source
//!   (temp write, commit by one `rename(2)`), but that is a source claim
//!   against an unmaintained repository, so it is not something this
//!   harness gets to assume on a backend's behalf: the live backend
//!   lanes remain the authority for what a backend actually does, and a
//!   green sim is never evidence about one.
//!
//! Read answers can be damaged on command without mutating stored state:
//! [`StoreFault::PartialAnswer`], [`StoreFault::CorruptAnswer`] and
//! [`StoreFault::MissingAnswer`] apply to `get_named`, `get_meta` and
//! `get_bin_range`, while [`StoreFault::StaleAnswer`] serves an earlier
//! stored version for `get_named`. Any other operation leaves a damage
//! fault unfired.
//!
//! # Operation indices
//!
//! The fault indices count [`RootStore`], [`BinStore`] and named object
//! calls **per node**, from 0, in issue order. Local reads are traced but not indexed: the crash model
//! is about the remote store, and the simulated publish path only ever
//! READS the local one. Held request executions, separate answer deliveries,
//! and admin effects are traced outside the issuing node's indices.
//!
//! **The count is data-dependent, so a sweep must discover it rather
//! than hard-code it.** For [`crate::scenario::ONE`], the one-file
//! fixture: a first publish is 8 operations, a dedup-only republish is
//! also 8 (5
//! of them pure reads, and the binmap is reused rather than rebuilt),
//! and a one-file delta republish is 12. All three move with the tree,
//! with the routing width, and with anything that changes how many
//! shards a rebuild touches — so a sweep written as a fixed range
//! changes MEANING rather than failing when the fixture changes.
//! [`SimStore::store_ops`] is what makes the count discoverable: run
//! once with [`Faults::none`], read the count, then sweep `0..count`.
//!
//! # Crash semantics
//!
//! [`Fault::CrashAt`] POISONS the node: the named operation applies
//! nothing, and so does every operation that node attempts afterwards.
//! Requests already held by the store can still land after the crash.
//! The publish future still unwinds its own error path, so a crash at
//! `put_root` is followed in the trace by the refused `get_root` probe.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use granary_client::{
    EmitSink, HeadContext, ResolveError, ResolveOutcome, ResolveTarget, resolve_head,
};
use granary_core::binstore::BinStore;
use granary_core::clock::Clock;
use granary_core::grainsource::{GrainSource, GrainSourceError};
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::rng::SeededRng;
use granary_core::root::{Timestamp, VolumeName};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError, filter_above};

use crate::sched::yield_once;
use crate::trace::{Address, AnswerDamage, Op, Outcome, StoreEffect, Trace, TraceError, Volume};

// --------------------------------------------------------------- faults

/// Keep the test's coverage list tied to the set of named operations.
macro_rules! store_ops {
    ($($(#[$doc:meta])* $kind:ident),+ $(,)?) => {
        /// An operation counted by a named store fault.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum StoreOp {
            $($(#[$doc])* $kind),+
        }

        #[cfg(test)]
        impl StoreOp {
            const ALL: &[Self] = &[$(Self::$kind),+];
        }
    };
}

store_ops! {
    /// Create a root if absent.
    PutRoot,
    /// Fetch a numbered root.
    GetRoot,
    /// Read or revalidate the advisory hint.
    ReadHint,
    /// Write the advisory hint.
    WriteHint,
    /// List roots to find the highest sequence, optionally filtered by a floor.
    MaxSeq,
    /// Store a bin by digest.
    PutBin,
    /// Store a metadata object by grain ID.
    PutMeta,
    /// Read a metadata object by grain ID.
    GetMeta,
    /// Read a range of a bin.
    GetBinRange,
    /// Get the bytes and revision at a name, the current ones unless a fault damages the answer.
    GetNamed,
    /// Create at an empty name or return the current revision for equal bytes.
    CreateNamed,
    /// Replace the object only at its current revision.
    ReplaceNamed,
}

impl StoreOp {
    /// Classify a trace operation by the kind counted in the store fault index.
    ///
    /// A release can carry the original operation. To count invocations, also
    /// exclude entries whose `release_of` field is set.
    pub(crate) const fn from_op(op: &Op) -> Option<Self> {
        match op {
            Op::PutBin { .. } => Some(Self::PutBin),
            Op::GetBinRange { .. } => Some(Self::GetBinRange),
            Op::PutMeta { .. } => Some(Self::PutMeta),
            Op::GetMeta { .. } => Some(Self::GetMeta),
            Op::MaxSeq { .. } => Some(Self::MaxSeq),
            Op::PutRoot { .. } => Some(Self::PutRoot),
            Op::GetRoot { .. } => Some(Self::GetRoot),
            Op::WriteHint { .. } => Some(Self::WriteHint),
            Op::ReadHint { .. } => Some(Self::ReadHint),
            Op::GetNamed { .. } => Some(Self::GetNamed),
            Op::CreateNamed { .. } => Some(Self::CreateNamed),
            Op::ReplaceNamed { .. } => Some(Self::ReplaceNamed),
            // Local reads, delivery, administration and the decision log
            // use no index in the remote store's fault schedule.
            Op::GetGrain { .. }
            | Op::HasGrain { .. }
            | Op::ReleaseRoot { .. }
            | Op::DeliverAnswer { .. }
            | Op::AdminPlantRoot { .. }
            | Op::AdminPlantNamed { .. }
            | Op::AdminDeleteRoot { .. }
            | Op::AdminListRoots { .. }
            | Op::Log(_) => None,
        }
    }

    /// Whether the operation can change durable state.
    const fn writes(self) -> bool {
        matches!(
            self,
            Self::PutRoot
                | Self::WriteHint
                | Self::PutBin
                | Self::PutMeta
                | Self::CreateNamed
                | Self::ReplaceNamed
        )
    }
}

/// The effect of a fault at a named store operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFault {
    /// Refuse before the request reaches the store.
    LoseRequest,
    /// Execute a successful request and replace its answer with a transport error.
    LoseAnswer,
    /// Return a transport error and execute the request before a later operation.
    DelayRequest {
        /// Number of intervening store operations before the request can execute.
        release_after: u32,
    },
    /// Execute on admission and let the caller poll or abandon the delayed answer.
    DelayAnswer {
        /// Number of additional scheduler yields before the answer is ready.
        /// Zero leaves the fault unfired.
        polls: u32,
    },
    /// Execute the request, deliver its answer, and hold one copy for later execution without delivery.
    RepeatRequest {
        /// Number of intervening store operations before the copy can execute.
        release_after: u32,
    },
    /// Record two answer deliveries from a single execution. The caller's future completes once.
    RepeatAnswer,
    /// Create a competing object before a create of a free key.
    /// Root creates plant `b"foreign"`. Named creates plant bytes that differ from the request.
    Collision,
    /// Refuse a write before it takes effect because the store is full.
    Full,
    /// Truncate a `get_named`, `get_meta` or `get_bin_range` reply to `len` bytes without changing stored state.
    /// Never fires and stays in [`SimStore::unfired_faults`] on any other operation, or when the read fails, finds nothing, or holds at most `len` bytes.
    PartialAnswer {
        /// Strict prefix length to deliver to the caller.
        len: usize,
    },
    /// Flip one byte at `offset` in a `get_named`, `get_meta` or `get_bin_range` reply without changing stored state.
    /// Never fires and stays in [`SimStore::unfired_faults`] on any other operation, or when the read fails, finds nothing, or `offset` is out of bounds.
    CorruptAnswer {
        /// Zero-based byte offset within the delivered reply to invert.
        offset: usize,
    },
    /// Return an earlier stored copy for a `get_named` read without changing stored state (`versions_back == 1` is the immediately previous version).
    /// Never fires and stays in [`SimStore::unfired_faults`] on any other operation, or when `versions_back` is zero or deeper than the object's history.
    StaleAnswer {
        /// How many versions behind current to deliver.
        versions_back: u32,
    },
    /// Report an existing `get_named`, `get_meta` or `get_bin_range` object as absent without changing stored state.
    /// Never fires and stays in [`SimStore::unfired_faults`] on any other operation, or when the read fails or already finds nothing.
    MissingAnswer,
}

/// One injected failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Apply an effect to a particular occurrence of one operation on this node.
    On {
        /// Operation whose occurrences are counted.
        op: StoreOp,
        /// Zero-based occurrence of this operation, counted when issued.
        occurrence: u32,
        /// What happens at the named occurrence.
        effect: StoreFault,
    },
    /// The node's store operation at this index errors, and nothing it
    /// would have written lands.
    Fail(u32),
    /// The node's store operation at this index APPLIES its change and
    /// reports failure anyway — the ambiguous PUT that the ONE-PROBE
    /// RULE exists for, and the one fault no real backend produces on
    /// demand.
    ///
    /// On a READ this degenerates to [`Fault::Fail`]: a read changes no
    /// state, so there is nothing for it to land. Target a write to get
    /// the behaviour this variant is named for.
    LandButReportFailure(u32),
    /// Every `get_root` this node issues after one of its own
    /// `put_root`s failed — for ANY reason, injected or a genuine
    /// occupied seq — fails too, reporting [`INJECTED_PROBE`].
    ///
    /// That read is the PROBE: `commit`'s one read-back, the whole of
    /// the ONE-PROBE RULE. Failing it reaches the arm that returns
    /// `PublishError::ProbeUnresolved { put_error, probe_error }` —
    /// carrying BOTH the put's own error and the probe's, rather than
    /// collapsing "nothing landed" with "the probe itself failed" into
    /// one discarded message.
    ///
    /// **The message differs from [`INJECTED`] on purpose.** That arm's
    /// claim is that it carries the put's own message AND the probe's
    /// OWN message, in their own fields; with one message for both
    /// injected failures the claim is unassertable, and an arm rewritten
    /// to swap which message lands in which field passes every test in
    /// the workspace. The ARTIFACT's vocabulary is unchanged —
    /// both paths record `failed(injected)`, because trace errors use
    /// a fixed vocabulary rather than caller-visible messages — so the
    /// distinction is caller-visible only.
    ///
    /// **The scoping is the point, not an implementation detail.** A
    /// `get_root` BEFORE any `put_root` failure is the head read at the
    /// start of a publish, and failing that would stop the publish
    /// before it ever reached `commit` — so the fault would never
    /// exercise what it is named for.
    FailProbe,
    /// The node dies at this store operation: it applies nothing, and
    /// neither does anything the node attempts afterwards.
    CrashAt(u32),
    /// Every operation at or past this index is refused — the smallest
    /// expression of "the seam flips to refusing-all", the shape a
    /// server that has gone down and STAYS down leaves behind. Unlike
    /// [`Fault::CrashAt`] this never poisons the node
    /// ([`SimStore::crashed`] stays `false`): nothing here models a
    /// local process failure, only a remote that stops answering, so a
    /// LOCAL read this node already holds (the disk cache a degraded
    /// read goes through) is unaffected. A fault planned for one exact
    /// operation comes first and replaces the refusal there.
    FailFrom(u32),
    /// The node's `put_root` at index `at` is HELD: the caller is told
    /// it failed ([`INJECTED`], recorded as `failed(deferred)`), and the
    /// write lands LATER — after `release_after` further store
    /// operations, issued by any of the RUN's handles on this world, have
    /// passed (the oracle's reads are the check, not the run, and never
    /// count — [`Sim::oracle`]). It
    /// is applied immediately before the next one acts, create-only
    /// exactly like a live `put_root`, and its fate — landed, or refused
    /// because the seq was taken meanwhile — is recorded as a
    /// `release-root` entry under this node.
    ///
    /// The release point is a COUNT of operations, never a timer (see
    /// the module doc on why delay is the scheduler's job): the same
    /// seed and schedule release it at the same boundary in every run.
    /// `release_after: 0` releases it before the very next store
    /// operation acts — which, for a publish, is the ONE-PROBE RULE's
    /// read-back.
    ///
    /// A held write outlives its node: a crash or a dropped handle
    /// does not retract a request the store already has. A write whose
    /// release point the run never reaches stays held and never lands;
    /// its `put_root` entry still says `failed(deferred)`.
    ///
    /// The caller's error is [`INJECTED`] even when the seq is already
    /// occupied, never `AlreadyExists`: a deferred PUT models a caller
    /// that gave up before the store answered, and a real PUT that
    /// timed out reports a transport error whatever the store went on
    /// to decide.
    ///
    /// On any operation other than `put_root` this degenerates to
    /// [`Fault::Fail`]: only a root PUT is deferred.
    DeferPut {
        /// The node's store-operation index of the `put_root` to hold.
        at: u32,
        /// How many later store operations pass before it is released.
        release_after: u32,
    },
}

/// Issuance counts and the faults that have yet to apply on this handle.
#[derive(Debug, Default)]
struct FaultProgress {
    occurrences: BTreeMap<StoreOp, u64>,
    remaining: Faults,
}

/// The two ways the plan can identify this request.
///
/// Both counts exceed the `u32` numbers of a plan instead of repeating one.
#[derive(Debug, Clone, Copy)]
struct Occurrence {
    index: u64,
    op: StoreOp,
    number: u64,
}

/// A node's fault schedule.
///
/// A later [`Faults::with`] for the same global index or the same named
/// occurrence replaces the earlier effect at that position.
#[derive(Debug, Clone, Default)]
pub struct Faults {
    at: BTreeMap<u32, Fault>,
    on: BTreeMap<(StoreOp, u32), StoreFault>,
    fail_probe: bool,
    /// [`Fault::FailFrom`]'s threshold — `None` when never set. A
    /// standing refusal from this index on, kept apart from `at`
    /// (single-index only) rather than expressed as an unbounded run of
    /// entries in it.
    fail_from: Option<u32>,
}

impl Faults {
    /// No faults at all — the schedule a conformance run uses.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Exactly one fault.
    #[must_use]
    pub fn just(fault: Fault) -> Self {
        Self::none().with(fault)
    }

    /// This schedule plus `fault`.
    #[must_use]
    pub fn with(mut self, fault: Fault) -> Self {
        match fault {
            Fault::Fail(at)
            | Fault::LandButReportFailure(at)
            | Fault::CrashAt(at)
            | Fault::DeferPut { at, .. } => {
                self.at.insert(at, fault);
            }
            Fault::On {
                op,
                occurrence,
                effect,
            } => {
                self.on.insert((op, occurrence), effect);
            }
            Fault::FailProbe => self.fail_probe = true,
            Fault::FailFrom(at) => self.fail_from = Some(at),
        }
        self
    }

    /// Whether this schedule injects anything at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.at.is_empty() && self.on.is_empty() && !self.fail_probe && self.fail_from.is_none()
    }
}

// ---------------------------------------------------------------- world

/// An opaque revision of a named object in one [`Sim`] world.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedRevision(u64);

/// Whether a named create wrote bytes or found those exact bytes already stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedCreate {
    /// The request created a new object at this revision.
    Created(NamedRevision),
    /// The name already held the requested bytes at this revision, regardless of who wrote them.
    Unchanged(NamedRevision),
}

/// The simulated persistent state. `BTreeMap` throughout: iteration
/// order is part of what a replay reproduces.
#[derive(Debug, Default)]
struct State {
    /// `root/{volume}/{seq}` — put-if-absent.
    roots: BTreeMap<(String, u64), Vec<u8>>,
    /// The advisory CURRENT hint: `(seq, version)`, the version standing
    /// in for the store's `ETag`.
    hints: BTreeMap<String, (u64, u64)>,
    /// Bins, addressed by digest alone — bins are global, not
    /// per-volume.
    bins: BTreeMap<[u8; DIGEST_LEN], Vec<u8>>,
    /// Meta objects, per volume.
    meta: BTreeMap<(String, GrainId), Vec<u8>>,
    /// Named objects and their revisions, separate from all content-addressed data.
    named: BTreeMap<String, (Vec<u8>, NamedRevision)>,
    /// Prior `(bytes, revision)` entries per named object, oldest first, for stale reads.
    named_history: BTreeMap<String, Vec<(Vec<u8>, NamedRevision)>>,
    /// The last revision assigned across all names in this world.
    named_revision: u64,
    /// The local object store every node reads from.
    grains: BTreeMap<GrainId, Vec<u8>>,
    /// Delayed requests and repeated copies, in the order they were
    /// held — a `Vec`, so two released at one boundary apply in that
    /// order on every run.
    held: Vec<HeldRequest>,
}

impl State {
    /// Create at an empty name or return the current revision for equal bytes.
    fn create_named(&mut self, name: String, bytes: Vec<u8>) -> Applied<NamedCreate> {
        match self.named.entry(name) {
            Entry::Vacant(slot) => {
                let revision = next_named_revision(&mut self.named_revision)?;
                slot.insert((bytes, revision));
                Ok((
                    NamedCreate::Created(revision),
                    Outcome::Ok,
                    StoreEffect::Created,
                ))
            }
            Entry::Occupied(slot) => {
                let (current, revision) = slot.get();
                if *current != bytes {
                    return Err(RootStoreError::AlreadyExists);
                }
                Ok((
                    NamedCreate::Unchanged(*revision),
                    Outcome::Unchanged,
                    StoreEffect::Unchanged,
                ))
            }
        }
    }
}

/// Advance the named revision counter, refusing to reuse a revision on overflow.
fn next_named_revision(counter: &mut u64) -> Result<NamedRevision, RootStoreError> {
    let next = counter
        .checked_add(1)
        .ok_or_else(|| RootStoreError::Backend("named object revisions exhausted".to_owned()))?;
    *counter = next;
    Ok(NamedRevision(next))
}

/// A held operation retains everything the store needs after the caller returns.
struct HeldRequest {
    node: u32,
    op: Op,
    release_of: usize,
    remaining: u32,
    apply: Box<dyn FnOnce(&mut State) -> StoreEffect + Send>,
}

impl fmt::Debug for HeldRequest {
    /// Show the held operation and its release boundary.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldRequest")
            .field("node", &self.node)
            .field("op", &self.op)
            .field("release_of", &self.release_of)
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

/// The state and the artifact, behind separate locks so that recording
/// an operation and applying it never need both at once. The decision
/// log's filesystem ([`crate::decision_log`]) is a third, separate
/// lock: no store operation touches it.
#[derive(Debug, Default)]
pub(crate) struct World {
    state: Mutex<State>,
    pub(crate) trace: Mutex<Trace>,
    pub(crate) disk: Mutex<crate::decision_log::disk::Disk>,
    /// Whether a decision-log handle on `disk` is live
    /// ([`Sim::decision_log`]: one per world).
    pub(crate) decision_log_live: AtomicBool,
}

impl World {
    /// Create a root out of band and record the result under the admin node.
    /// Explicit admin calls also record refusals.
    fn plant_root(&self, volume: Volume, seq: u64, bytes: Vec<u8>, record_refusal: bool) -> bool {
        let addr = Address::new(*GrainId::of(&bytes).digest());
        let planted = insert_root(&mut lock(&self.state).roots, volume.as_str(), seq, bytes);
        if planted || record_refusal {
            let outcome = if planted {
                Outcome::Ok
            } else {
                Outcome::Failed(TraceError::AlreadyExists)
            };
            lock(&self.trace).record(
                Sim::ADMIN_NODE,
                Op::AdminPlantRoot { volume, seq, addr },
                outcome,
            );
        }
        planted
    }

    /// Insert and trace a competing object if the name is empty and a revision is available.
    fn plant_named(&self, name: &str, bytes: Vec<u8>, key: Address) -> bool {
        let addr = Address::of(&bytes);
        let planted = lock(&self.state).create_named(name.to_owned(), bytes);
        if let Ok((NamedCreate::Created(_), outcome, effect)) = planted {
            lock(&self.trace).record_store(
                Sim::ADMIN_NODE,
                Op::AdminPlantNamed { name: key, addr },
                effect,
                outcome,
                None,
            );
            true
        } else {
            false
        }
    }

    /// One store operation is about to act: release every held request
    /// whose release point this is, then count this operation against
    /// the rest.
    ///
    /// This executes each due request before the arriving operation
    /// acts. A late create uses the same create-only insertion as a live one.
    fn pass_store_op(&self) {
        let released: Vec<_> = {
            let mut state = lock(&self.state);
            if state.held.is_empty() {
                return;
            }
            let (due, mut waiting): (Vec<HeldRequest>, Vec<HeldRequest>) =
                std::mem::take(&mut state.held)
                    .into_iter()
                    .partition(|h| h.remaining == 0);
            for h in &mut waiting {
                h.remaining = h.remaining.saturating_sub(1);
            }
            state.held = waiting;
            due.into_iter()
                .map(|h| {
                    let effect = (h.apply)(&mut state);
                    let op = match h.op {
                        Op::PutRoot { volume, seq, addr } => Op::ReleaseRoot { volume, seq, addr },
                        other => other,
                    };
                    (h.node, op, effect, h.release_of)
                })
                .collect()
        };
        let mut trace = lock(&self.trace);
        for (node, op, effect, release_of) in released {
            trace.record_store(node, op, effect, Outcome::NoAnswer, Some(release_of));
        }
    }
}

/// The ONE create-only root insert — a live `put_root`, a deferred
/// write's release and [`Admin::plant_root`] all go through it, so the
/// rule that roots are never overwritten has one site. `true` when the
/// root landed, `false` (and nothing written) when the seq was taken.
fn insert_root(
    roots: &mut BTreeMap<(String, u64), Vec<u8>>,
    volume: &str,
    seq: u64,
    bytes: Vec<u8>,
) -> bool {
    match roots.entry((volume.to_owned(), seq)) {
        Entry::Occupied(_) => false,
        Entry::Vacant(slot) => {
            slot.insert(bytes);
            true
        }
    }
}

/// The simulated world: the store every node shares, and the factory for
/// the per-node handles that drive it.
///
/// Cloning is cheap and shares the world — a clone is another reference
/// to the same store, never a copy of it.
#[derive(Debug, Clone, Default)]
pub struct Sim {
    pub(crate) world: Arc<World>,
}

impl Sim {
    /// The node index the oracle's own reads are recorded under.
    ///
    /// Distinct from any publisher's so a trace shows plainly which
    /// operations were the run and which were the check.
    pub const ORACLE_NODE: u32 = u32::MAX;

    /// An empty world.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A node's handle on the world.
    ///
    /// `node` names the issuer in the trace and `faults` is that node's
    /// schedule; the operation indices the schedule refers to are this
    /// handle's own, counted from 0.
    ///
    /// # Panics
    /// If `node` is [`Sim::ORACLE_NODE`] or [`Sim::ADMIN_NODE`]: those
    /// indices name the check and the operator in the artifact, and a
    /// publisher recorded under either would be indistinguishable from
    /// them. The oracle's own handle is [`Sim::oracle`].
    #[must_use]
    pub fn node(&self, node: u32, faults: Faults) -> SimStore {
        assert!(
            node != Self::ORACLE_NODE && node != Self::ADMIN_NODE,
            "sim node {node} is reserved (ORACLE_NODE = {}, ADMIN_NODE = {}); a publisher \
             must use another index, and the oracle's handle is Sim::oracle()",
            Self::ORACLE_NODE,
            Self::ADMIN_NODE
        );
        self.handle(node, faults)
    }

    /// The oracle's handle: fault-free, recorded under
    /// [`Sim::ORACLE_NODE`], and NOT part of the run — its operations
    /// neither count toward a held request's release point nor
    /// trigger a release, so a check made mid-run cannot change when a
    /// held write lands.
    #[must_use]
    pub fn oracle(&self) -> SimStore {
        self.handle(Self::ORACLE_NODE, Faults::none())
    }

    fn handle(&self, node: u32, faults: Faults) -> SimStore {
        SimStore {
            world: Arc::clone(&self.world),
            node,
            progress: Mutex::new(FaultProgress {
                remaining: faults.clone(),
                ..FaultProgress::default()
            }),
            faults,
            ops: AtomicU64::new(0),
            crashed: AtomicBool::new(false),
            put_root_failed: AtomicBool::new(false),
        }
    }

    /// Seed the local store with an object, under its own id.
    ///
    /// The local store is CONTENT-ADDRESSED and shared by every node,
    /// which loses nothing: an id names the same bytes wherever it is
    /// stored, so per-node local stores would differ only in which
    /// objects are absent — and the simulated publish path refuses a
    /// missing object before it uploads anything, which the local seam's
    /// own tests already cover.
    #[must_use]
    pub fn put_grain(&self, bytes: Vec<u8>) -> GrainId {
        let id = GrainId::of(&bytes);
        self.put_grain_raw(id, bytes);
        id
    }

    /// Seed the local store with bytes under an id they do NOT hash to —
    /// the only way to reach the corrupt-local-object path through a
    /// fake.
    pub fn put_grain_raw(&self, id: GrainId, bytes: Vec<u8>) {
        lock(&self.world.state).grains.insert(id, bytes);
    }

    /// Fault-free snapshot for publication invariants. Observing it neither
    /// counts store operations nor releases outstanding writes.
    pub(crate) fn root_snapshot(&self) -> BTreeMap<(String, u64), Vec<u8>> {
        lock(&self.world.state).roots.clone()
    }

    /// The run's artifact so far.
    #[must_use]
    pub fn trace(&self) -> Trace {
        lock(&self.world.trace).clone()
    }

    /// The node index the [`Admin`] handle's operations are recorded
    /// under — distinct from every publisher's and from
    /// [`Sim::ORACLE_NODE`].
    pub const ADMIN_NODE: u32 = u32::MAX - 1;

    /// The out-of-band operator handle on this world — see [`Admin`].
    #[must_use]
    pub fn admin(&self) -> Admin {
        Admin {
            world: Arc::clone(&self.world),
        }
    }

    /// Resolve `volume`'s head through the oracle, on a FAULT-FREE
    /// handle.
    ///
    /// The handle is fault-free on purpose: the oracle is the check, and
    /// a check that ran under the schedule it is checking would report
    /// "broken" for a volume that is merely unreadable through an
    /// injected failure.
    ///
    /// # Errors
    /// [`ResolveError::NoHead`] when the volume has no head — which is
    /// the expected outcome at most crash points, not a defect. Any
    /// other variant means the surviving volume is genuinely broken,
    /// EXCEPT `NoSuchTarget` and `PathBudgetExceeded`, which describe no
    /// damage. See [`ResolveError`].
    ///
    /// `sink` receives the whole tree's bytes as the fetcher walks it
    /// — a caller that only wants the outcome passes a no-op.
    pub async fn resolve_head(
        &self,
        volume: &str,
        sink: &mut EmitSink<'_>,
    ) -> Result<ResolveOutcome, ResolveError> {
        let reader = self.oracle();
        let ctx = oracle_head_context();
        resolve_head(&reader, volume, &ctx, None, ResolveTarget::WholeTree, sink).await
    }
}

/// A fixed reading for the oracle's own [`HeadContext`] — this handle
/// resolves with no cache (module doc above), so no persisted hint
/// exists to judge freshness against and the hint-freshness check
/// draws no TTL jitter on this run. The clock reading is fixed rather
/// than wall time: the sim replays from a seed, never the ambient
/// clock.
struct OracleClock;

impl Clock for OracleClock {
    fn now(&self) -> Timestamp {
        Timestamp { secs: 0, nanos: 0 }
    }
}

/// Fixed, not ambient: the oracle is a fault-free VERIFICATION
/// pass, run separately from the fault-injected schedule under study
/// (module doc above), so its own `HeadContext` needs no seed threaded
/// in from a scenario's own driver seed — it draws nothing observable,
/// since a cacheless resolve never draws head-hint TTL jitter.
const ORACLE_JITTER_SEED: u64 = 0x0AC1_E5EE_D000_0000;

pub(crate) fn oracle_head_context() -> HeadContext {
    HeadContext::new(
        Box::new(OracleClock),
        Box::new(SeededRng::new(ORACLE_JITTER_SEED)),
    )
}

/// Take a lock, recovering from poison.
///
/// A poisoned lock here means a panic already unwound while the lock was
/// held, and the test that panicked is already failing. Dropping trace
/// entries or erroring out at that point would only hide the failure
/// behind a second one, so the guard is recovered rather than reported.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ------------------------------------------------------------ admin

/// Out-of-band access to the root namespace, OUTSIDE [`RootStore`]:
/// what an operator with direct access to the bucket can do and a
/// publisher cannot.
///
/// **Not a seam and not under the conformance suite.** `RootStore` is
/// unchanged; this is the harness reaching past it, so a scenario can
/// stage a squatter, a lost root or a recovery. Accordingly:
///
/// - **Any seq is accepted**, including 0 and `u64::MAX`, which no
///   caller of `put_root` ever produces — that is the point of planting
///   them. `max_seq` still never answers either (its own filter), so a
///   plant there is visible to [`Admin::root_seqs`] and a direct
///   `get_root`, never as a head.
/// - **No fault schedule, no suspension, no operation index.** A driver
///   calls these between or around scheduler runs, synchronously, and
///   they do not count toward a [`Fault::DeferPut`] release point: an
///   operator's action is not a store operation any node issued.
/// - **Every call is recorded** under [`Sim::ADMIN_NODE`], because a
///   change to the world the artifact cannot see is a step of the run
///   the replay check cannot see either.
///
/// The volume is a checked [`VolumeName`], so there is no refusal path:
/// a name the rules refuse cannot reach this handle at all.
#[derive(Debug, Clone)]
pub struct Admin {
    world: Arc<World>,
}

impl Admin {
    fn record(&self, op: Op, outcome: Outcome) {
        lock(&self.world.trace).record(Sim::ADMIN_NODE, op, outcome);
    }

    /// Plant `bytes` as the root at `(volume, seq)`, create-only:
    /// `false`, and nothing written, when a root is already there.
    /// Replacing a root is [`Admin::delete_root`] then this.
    #[must_use]
    pub fn plant_root(&self, volume: &VolumeName, seq: u64, bytes: Vec<u8>) -> bool {
        self.world
            .plant_root(Volume::from_checked(volume), seq, bytes, true)
    }

    /// Delete the root at `(volume, seq)`: `true` when there was one.
    #[must_use]
    pub fn delete_root(&self, volume: &VolumeName, seq: u64) -> bool {
        let deleted = lock(&self.world.state)
            .roots
            .remove(&(volume.as_str().to_owned(), seq))
            .is_some();
        self.record(
            Op::AdminDeleteRoot {
                volume: Volume::from_checked(volume),
                seq,
            },
            if deleted {
                Outcome::Ok
            } else {
                Outcome::Absent
            },
        );
        deleted
    }

    /// Every seq `volume` holds a root at, ascending — 0 and `u64::MAX`
    /// included, unlike `max_seq`. A held [`Fault::DeferPut`] write is
    /// not listed until it lands.
    #[must_use]
    pub fn root_seqs(&self, volume: &VolumeName) -> Vec<u64> {
        let seqs: Vec<u64> = lock(&self.world.state)
            .roots
            .keys()
            .filter(|(v, _)| v == volume.as_str())
            .map(|(_, s)| *s)
            .collect();
        self.record(
            Op::AdminListRoots {
                volume: Volume::from_checked(volume),
            },
            if seqs.is_empty() {
                Outcome::Absent
            } else {
                Outcome::Ok
            },
        );
        seqs
    }
}

// ------------------------------------------------------------ the store

/// One node's handle: [`RootStore`], [`BinStore`] and [`GrainSource`] in
/// one type, over the shared world, under this node's fault schedule.
#[derive(Debug)]
pub struct SimStore {
    world: Arc<World>,
    node: u32,
    faults: Faults,
    progress: Mutex<FaultProgress>,
    ops: AtomicU64,
    crashed: AtomicBool,
    put_root_failed: AtomicBool,
}

/// What an injected failure says.
///
/// A NAME rather than a literal because a scenario asserting WHICH
/// injected failure surfaced would otherwise compare against a magic
/// string — and a magic string in a test is how "the original error"
/// becomes a claim nothing checks.
pub const INJECTED: &str = "injected fault";

/// What an injected PROBE failure says — [`Fault::FailProbe`]'s
/// `get_root`, and deliberately NOT [`INJECTED`].
///
/// `commit`'s collapsing arm promises the original `put_root` error; two
/// distinct messages are what make that promise falsifiable.
pub const INJECTED_PROBE: &str = "injected probe fault";

/// The error an injected fault reports.
///
/// `Backend` rather than a dedicated variant because that is what the
/// seam's own vocabulary has: a caller cannot tell an injected failure
/// from a real transport failure, which is the point — the publish flow
/// must handle it as the transport failure it is impersonating.
fn injected() -> RootStoreError {
    RootStoreError::Backend(INJECTED.to_owned())
}

/// The error an injected PROBE failure reports — see [`INJECTED_PROBE`]
/// for why it is not [`injected`].
fn injected_probe() -> RootStoreError {
    RootStoreError::Backend(INJECTED_PROBE.to_owned())
}

impl SimStore {
    /// How many store operations this node has issued.
    ///
    /// The way a sweep discovers its own range: run once with
    /// [`Faults::none`], read this, then sweep `0..count`. Writing the
    /// range as a literal instead makes the sweep silently change
    /// meaning when the fixture changes.
    ///
    /// The answer stops at `u32::MAX`. A sweep over that range can leave out
    /// operations, because the true count can be higher.
    #[must_use]
    pub fn store_ops(&self) -> u32 {
        u32::try_from(self.ops.load(Ordering::Relaxed)).unwrap_or(u32::MAX)
    }

    /// Which node this handle is.
    ///
    /// The issuer field of every entry this handle records, and — under
    /// [`crate::scenario`] — the seed of this node's writer identity, so
    /// that a driver cannot pair one node's operations with another
    /// node's identity.
    #[must_use]
    pub fn node(&self) -> u32 {
        self.node
    }

    /// Whether the schedule has crashed this node.
    #[must_use]
    pub fn crashed(&self) -> bool {
        self.crashed.load(Ordering::Relaxed)
    }

    /// This operation is about to act: let the world release what is
    /// due and count it — unless this is the oracle, which is the check
    /// and not the run ([`Sim::oracle`]).
    fn pass_store_op(&self) {
        if self.node != Sim::ORACLE_NODE {
            self.world.pass_store_op();
        }
    }

    /// Claim the next overall and per-operation indices before suspending.
    fn next_op(&self, op: StoreOp) -> Occurrence {
        let mut progress = lock(&self.progress);
        let number = progress.occurrences.entry(op).or_default();
        let occurrence = Occurrence {
            index: self.ops.fetch_add(1, Ordering::Relaxed),
            op,
            number: *number,
        };
        *number = number.saturating_add(1);
        occurrence
    }

    /// Report faults whose effect has never applied, in plan order by index or operation.
    ///
    /// A driver can require an empty result before accepting a completed run.
    /// A deferred request counts as fired once it is held for release.
    #[must_use]
    pub fn unfired_faults(&self) -> Vec<Fault> {
        let progress = lock(&self.progress);
        let remaining = &progress.remaining;
        remaining
            .at
            .values()
            .copied()
            .chain(
                remaining
                    .on
                    .iter()
                    .map(|(&(op, occurrence), &effect)| Fault::On {
                        op,
                        occurrence,
                        effect,
                    }),
            )
            .chain(remaining.fail_probe.then_some(Fault::FailProbe))
            .chain(remaining.fail_from.map(Fault::FailFrom))
            .collect()
    }

    /// Record one operation in the artifact.
    fn record(&self, op: Op, outcome: Outcome) {
        lock(&self.world.trace).record(self.node, op, outcome);
    }

    /// Record a remote store invocation and return its trace position.
    fn record_store(&self, op: Op, effect: StoreEffect, outcome: Outcome) -> usize {
        lock(&self.world.trace).record_store(self.node, op, effect, outcome, None)
    }

    /// Select a planned fault and translate it into the effect at this occurrence.
    fn verdict(&self, occurrence: Occurrence) -> (Option<Fault>, Option<StoreFault>) {
        let fault = if self.crashed() {
            None
        } else {
            u32::try_from(occurrence.index)
                .ok()
                .and_then(|index| self.faults.at.get(&index).copied())
                .or_else(|| {
                    let op = occurrence.op;
                    let occurrence = u32::try_from(occurrence.number).ok()?;
                    let &effect = self.faults.on.get(&(op, occurrence))?;
                    Some(Fault::On {
                        op,
                        occurrence,
                        effect,
                    })
                })
                .or_else(|| {
                    self.faults
                        .fail_from
                        .filter(|&from| occurrence.index >= u64::from(from))
                        .map(Fault::FailFrom)
                })
                .or_else(|| {
                    (occurrence.op == StoreOp::GetRoot
                        && self.faults.fail_probe
                        && self.put_root_failed.load(Ordering::Relaxed))
                    .then_some(Fault::FailProbe)
                })
        };
        let effect = match fault {
            Some(Fault::On { effect, .. }) => Some(effect),
            Some(Fault::LandButReportFailure(_)) if occurrence.op.writes() => {
                Some(StoreFault::LoseAnswer)
            }
            Some(Fault::DeferPut { release_after, .. }) if occurrence.op == StoreOp::PutRoot => {
                Some(StoreFault::DelayRequest { release_after })
            }
            Some(Fault::CrashAt(_)) => {
                self.crashed.store(true, Ordering::Relaxed);
                Some(StoreFault::LoseRequest)
            }
            Some(_) => Some(StoreFault::LoseRequest),
            None if self.crashed() => Some(StoreFault::LoseRequest),
            None => None,
        };
        (fault, effect)
    }

    /// Remove a fault from the remaining plan only after applying it.
    fn mark_fired(&self, fault: Fault) {
        let mut progress = lock(&self.progress);
        let remaining = &mut progress.remaining;
        match fault {
            Fault::Fail(at)
            | Fault::LandButReportFailure(at)
            | Fault::CrashAt(at)
            | Fault::DeferPut { at, .. } => {
                remaining.at.remove(&at);
            }
            Fault::On { op, occurrence, .. } => {
                remaining.on.remove(&(op, occurrence));
            }
            Fault::FailProbe => remaining.fail_probe = false,
            Fault::FailFrom(_) => remaining.fail_from = None,
        }
    }

    /// Validate a volume name and hand back the artifact's rendering of
    /// it; on refusal, record the attempt under the unforgeable rejected
    /// sentinel and return the error the trait's contract names.
    ///
    /// `op` builds this method's own [`Op`] so the refusal is recorded
    /// as the operation it was, rather than vanishing from the artifact.
    fn checked_volume<F: FnOnce(Volume) -> Op>(
        &self,
        name: &str,
        op: F,
    ) -> Result<Volume, RootStoreError> {
        match VolumeName::from_bytes(name.as_bytes()) {
            // The artifact's name for an already-validated name: one
            // accept-set, checked once, with no fallback whose
            // unreachability would rest on two checks agreeing.
            Ok(checked) => Ok(Volume::from_checked(&checked)),
            Err(e) => {
                self.record_store(
                    op(Volume::rejected()),
                    StoreEffect::Refused(TraceError::InvalidVolume),
                    Outcome::Failed(TraceError::InvalidVolume),
                );
                Err(RootStoreError::InvalidVolume {
                    reason: e.to_string(),
                })
            }
        }
    }

    /// The state, locked.
    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.world.state)
    }
}

/// Map a seam error into the artifact's fixed vocabulary.
///
/// Free text never crosses: `Backend`'s message is the usual way an
/// absolute path or a locale-sensitive string escapes into a log.
fn traced(err: &RootStoreError) -> TraceError {
    match err {
        RootStoreError::AlreadyExists => TraceError::AlreadyExists,
        RootStoreError::Precondition => TraceError::Precondition,
        RootStoreError::NotFound => TraceError::NotFound,
        RootStoreError::RangeOverflow => TraceError::RangeOverflow,
        RootStoreError::InvalidVolume { .. } => TraceError::InvalidVolume,
        // `RefusedResponse` is a READ BOUND the granary-store adapter
        // applies to `object_store` responses, and `SimStore` cannot
        // produce one: it hands back owned `Vec`s from its own state,
        // which carry no advertised length and no stream, so there is
        // nothing for a bound to catch. `Unavailable` is likewise
        // unproduceable here: it is `granary-client`'s `HttpStore`
        // classifying a wire `503` from a GranaryFS server, and `SimStore`
        // is neither that client nor anything downstream of one.
        // `Elapsed` is the same shape
        // again — `HttpStore`'s own per-seam-call deadline, cutting a
        // wedged wait on a peer that `SimStore` has no clock of any kind
        // to produce. `UnexpectedStatus` is `HttpStore`'s answer to a status
        // the wire map does not list, equally unproduceable here, and
        // `PeerRefused` is its answer to a peer whose certificate it does not
        // accept. These and typed connection failures are mapped to the catch-all rather than
        // given a word of their own — a trace vocabulary entry no
        // scenario can reach would be dead surface in the artifact.
        RootStoreError::PeerRefused(_)
        | RootStoreError::Transport { .. }
        | RootStoreError::Backend(_)
        | RootStoreError::RefusedResponse { .. }
        | RootStoreError::Unavailable { .. }
        | RootStoreError::Elapsed { .. }
        | RootStoreError::UnexpectedStatus { .. } => TraceError::Backend,
    }
}

/// A successful execution carries the result, answer class and store effect.
type Applied<T> = Result<(T, Outcome, StoreEffect), RootStoreError>;

/// Apply partial or corrupt byte damage in place and return its trace classification when it fires.
fn damage_bytes(bytes: &mut Vec<u8>, effect: StoreFault) -> Option<AnswerDamage> {
    match effect {
        StoreFault::PartialAnswer { len } if len < bytes.len() => {
            bytes.truncate(len);
            Some(AnswerDamage::Partial { len })
        }
        StoreFault::CorruptAnswer { offset } => {
            let byte = bytes.get_mut(offset)?;
            *byte ^= 0xff;
            Some(AnswerDamage::Corrupt {
                addr: Address::of(bytes),
            })
        }
        _ => None,
    }
}

/// Apply read damage to a required-object byte reply (`get_meta`, `get_bin_range`).
fn damage_required_bytes(
    _: &State,
    effect: StoreFault,
    result: &mut Result<Vec<u8>, RootStoreError>,
) -> Option<AnswerDamage> {
    let Ok(bytes) = result else {
        return None;
    };
    if effect == StoreFault::MissingAnswer {
        *result = Err(RootStoreError::NotFound);
        return Some(AnswerDamage::Missing);
    }
    damage_bytes(bytes, effect)
}

impl SimStore {
    /// Queue store work without retaining the caller or its answer.
    /// The fault counts as fired once the queue owns the request.
    fn hold_request<T>(
        &self,
        op: Op,
        release_of: usize,
        remaining: u32,
        fault: Option<Fault>,
        apply: impl FnOnce(&mut State) -> (Result<T, RootStoreError>, Outcome, StoreEffect)
        + Send
        + 'static,
    ) {
        self.state().held.push(HeldRequest {
            node: self.node,
            op,
            release_of,
            remaining,
            apply: Box::new(move |state| {
                let (_, _, durable) = apply(state);
                durable
            }),
        });
        if let Some(fault) = fault {
            self.mark_fired(fault);
        }
    }

    /// Execute a store call with the collision handler for root creates.
    ///
    /// # Cancellation safety
    /// Once the request acts, cancelling answer delivery leaves its effect in the world.
    async fn execute<T: Send, F>(
        &self,
        kind: StoreOp,
        prepare: impl FnOnce() -> Result<(Op, F), RootStoreError>,
    ) -> Result<T, RootStoreError>
    where
        F: FnOnce(&mut State) -> Applied<T> + Clone + Send + 'static,
    {
        self.execute_with_collision(kind, prepare, |op| match op {
            Op::PutRoot { volume, seq, .. } => {
                self.world
                    .plant_root(volume.clone(), *seq, b"foreign".to_vec(), false)
            }
            _ => false,
        })
        .await
    }

    /// Admit and apply a store request, planting a competitor only for a planned collision.
    ///
    /// Even malformed requests advance the held queue after the admission yield.
    /// Preparation checks them before fault selection.
    ///
    /// # Cancellation safety
    /// Once the request acts, cancelling answer delivery leaves its effect in the world.
    async fn execute_with_collision<T: Send, F>(
        &self,
        kind: StoreOp,
        prepare: impl FnOnce() -> Result<(Op, F), RootStoreError>,
        plant_collision: impl FnOnce(&Op) -> bool,
    ) -> Result<T, RootStoreError>
    where
        F: FnOnce(&mut State) -> Applied<T> + Clone + Send + 'static,
    {
        self.execute_inner(kind, prepare, plant_collision, |_, _, _| None)
            .await
    }

    /// Admit and apply a store read, optionally damaging the delivered answer without changing stored state.
    ///
    /// # Cancellation safety
    /// The first poll claims the fault occurrence. Admission can release held requests.
    async fn execute_read<T: Send, F>(
        &self,
        kind: StoreOp,
        damage: impl FnOnce(&State, StoreFault, &mut Result<T, RootStoreError>) -> Option<AnswerDamage>,
        prepare: impl FnOnce() -> Result<(Op, F), RootStoreError>,
    ) -> Result<T, RootStoreError>
    where
        F: FnOnce(&mut State) -> Applied<T> + Clone + Send + 'static,
    {
        self.execute_inner(kind, prepare, |_| false, damage).await
    }

    /// Execute a store operation with optional collision planting and read-answer damage.
    ///
    /// # Cancellation safety
    /// Once the request acts, cancelling answer delivery leaves its effect in the world.
    async fn execute_inner<T: Send, F>(
        &self,
        kind: StoreOp,
        prepare: impl FnOnce() -> Result<(Op, F), RootStoreError>,
        plant_collision: impl FnOnce(&Op) -> bool,
        damage: impl FnOnce(&State, StoreFault, &mut Result<T, RootStoreError>) -> Option<AnswerDamage>,
    ) -> Result<T, RootStoreError>
    where
        F: FnOnce(&mut State) -> Applied<T> + Clone + Send + 'static,
    {
        let occurrence = self.next_op(kind);
        yield_once().await;
        self.pass_store_op();
        let (op, apply) = prepare()?;
        let (fault, effect) = self.verdict(occurrence);
        let apply = move |state: &mut State| match apply(state) {
            Ok((value, answer, durable)) => (Ok(value), answer, durable),
            Err(error) => {
                let reason = traced(&error);
                (
                    Err(error),
                    Outcome::Failed(reason),
                    StoreEffect::Refused(reason),
                )
            }
        };
        let repeat = match effect {
            Some(StoreFault::RepeatRequest { release_after }) => {
                Some((op.clone(), release_after, apply.clone()))
            }
            _ => None,
        };

        let injected_answer = Outcome::Failed(TraceError::Injected);
        let (result, answer, durable, fired) = match effect {
            Some(StoreFault::LoseRequest) => {
                let error = if fault == Some(Fault::FailProbe) {
                    injected_probe()
                } else {
                    injected()
                };
                (Err(error), injected_answer, StoreEffect::None, true)
            }
            Some(StoreFault::DelayRequest { release_after }) => {
                // The caller sees a failed PUT while the store still holds the
                // request. Arm read-back failure before either becomes visible.
                if kind == StoreOp::PutRoot {
                    self.put_root_failed.store(true, Ordering::Relaxed);
                }
                let release_of = self.record_store(
                    op.clone(),
                    StoreEffect::None,
                    Outcome::Failed(TraceError::Deferred),
                );
                self.hold_request(op, release_of, release_after, fault, apply);
                return Err(injected());
            }
            Some(StoreFault::Full) if kind.writes() => (
                Err(RootStoreError::Backend("store full".to_owned())),
                Outcome::Failed(TraceError::StoreFull),
                StoreEffect::Refused(TraceError::StoreFull),
                true,
            ),
            _ => {
                if effect == Some(StoreFault::Collision)
                    && plant_collision(&op)
                    && let Some(fault) = fault
                {
                    self.mark_fired(fault);
                }
                self.apply_with_answer_fault(effect, apply, damage)
            }
        };
        let polls = match effect {
            Some(StoreFault::DelayAnswer { polls }) => polls,
            _ => 0,
        };
        let repeat_answer = effect == Some(StoreFault::RepeatAnswer);
        let arm_probe = kind == StoreOp::PutRoot && result.is_err();
        // A reader that sees an immediate failed PUT answer must see the latch.
        if polls == 0 && arm_probe {
            self.put_root_failed.store(true, Ordering::Relaxed);
        }
        if (fired || polls != 0 || repeat_answer)
            && let Some(fault) = fault
        {
            self.mark_fired(fault);
        }
        let outcome = if polls != 0 || repeat_answer {
            Outcome::NoAnswer
        } else {
            answer
        };
        let index = self.record_store(op, durable, outcome);
        if let Some((op, release_after, apply)) = repeat {
            self.hold_request(op, index, release_after, fault, apply);
        }
        if repeat_answer {
            let mut trace = lock(&self.world.trace);
            trace.record_answer(index, answer);
            trace.record_answer(index, answer);
        }
        if polls != 0 {
            self.delay_answer(index, answer, polls, arm_probe).await;
        }
        result
    }

    /// Execute `apply` under the state lock and apply any read-answer damage or lost-answer fault.
    fn apply_with_answer_fault<T>(
        &self,
        effect: Option<StoreFault>,
        apply: impl FnOnce(&mut State) -> (Result<T, RootStoreError>, Outcome, StoreEffect),
        damage: impl FnOnce(&State, StoreFault, &mut Result<T, RootStoreError>) -> Option<AnswerDamage>,
    ) -> (Result<T, RootStoreError>, Outcome, StoreEffect, bool) {
        let (result, answer, durable, damaged) = {
            let mut state = self.state();
            let (mut result, answer, durable) = apply(&mut state);
            // Damage inspects `&state` atomically without modifying stored state.
            let damaged = effect.and_then(|fault_effect| damage(&state, fault_effect, &mut result));
            (result, answer, durable, damaged)
        };
        if let Some(damaged) = damaged {
            (result, Outcome::Damaged(damaged), durable, true)
        } else if effect == Some(StoreFault::LoseAnswer) && result.is_ok() {
            (
                Err(injected()),
                Outcome::Failed(TraceError::Injected),
                durable,
                true,
            )
        } else {
            (result, answer, durable, false)
        }
    }

    /// Get the bytes and revision currently stored at a caller-supplied name.
    ///
    /// When it fires, [`StoreFault::PartialAnswer`] or [`StoreFault::CorruptAnswer`]
    /// changes the returned bytes, [`StoreFault::StaleAnswer`] returns an earlier
    /// version with its own revision, and [`StoreFault::MissingAnswer`] returns
    /// `None` for an object that is stored.
    ///
    /// # Errors
    /// Returns an error when the fault schedule prevents a successful answer.
    ///
    /// # Cancellation safety
    /// The first poll claims the fault occurrence. Admission can release
    /// held requests. The read itself makes no write.
    pub async fn get_named(
        &self,
        name: &str,
    ) -> Result<Option<(Vec<u8>, NamedRevision)>, RootStoreError> {
        let damage =
            |state: &State,
             effect: StoreFault,
             result: &mut Result<Option<(Vec<u8>, NamedRevision)>, RootStoreError>| {
                let Ok(slot) = result else {
                    return None;
                };
                let (bytes, _) = slot.as_mut()?;
                match effect {
                    StoreFault::MissingAnswer => {
                        *slot = None;
                        Some(AnswerDamage::Missing)
                    }
                    StoreFault::StaleAnswer { versions_back } => {
                        let history = state.named_history.get(name)?;
                        let back = usize::try_from(versions_back).ok()?;
                        // `back == 0` yields `history.len()`, for which `get` returns `None`.
                        let old = history.get(history.len().checked_sub(back)?)?;
                        *slot = Some(old.clone());
                        Some(AnswerDamage::Stale { versions_back })
                    }
                    other => damage_bytes(bytes, other),
                }
            };
        self.execute_read(StoreOp::GetNamed, damage, || {
            let op = Op::GetNamed {
                name: Address::of(name.as_bytes()),
            };
            let name = name.to_owned();
            Ok((op, move |state: &mut State| {
                let object = state.named.get(name.as_str()).cloned();
                let outcome = if object.is_some() {
                    Outcome::Ok
                } else {
                    Outcome::Absent
                };
                Ok((object, outcome, StoreEffect::Read))
            }))
        })
        .await
    }

    /// Create an object at an empty name or return the current revision for equal bytes.
    ///
    /// [`NamedCreate::Unchanged`] means the name already holds these bytes.
    /// The result conveys no information about who wrote them.
    ///
    /// # Errors
    /// Returns [`RootStoreError::AlreadyExists`] if the name holds different bytes.
    /// Faults or exhausted revisions can also prevent a successful answer.
    ///
    /// # Cancellation safety
    /// After admission the store may apply the write even if the caller never receives its answer.
    pub async fn create_named(
        &self,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<NamedCreate, RootStoreError> {
        let key = Address::of(name.as_bytes());
        let foreign: &[u8] = if bytes == b"foreign" {
            b"competing"
        } else {
            b"foreign"
        };
        self.execute_with_collision(
            StoreOp::CreateNamed,
            || {
                let op = Op::CreateNamed {
                    name: key,
                    addr: Address::of(&bytes),
                };
                let name = name.to_owned();
                Ok((op, move |state: &mut State| state.create_named(name, bytes)))
            },
            |_| self.world.plant_named(name, foreign.to_vec(), key),
        )
        .await
    }

    /// Replace an existing object at its current revision, assigning a new revision even for equal bytes.
    ///
    /// # Errors
    /// Returns [`RootStoreError::Precondition`] if the name is absent or its revision differs.
    /// Faults or exhausted revisions can also prevent a successful answer.
    ///
    /// # Cancellation safety
    /// After admission the store may apply the write even if the caller never receives its answer.
    pub async fn replace_named(
        &self,
        name: &str,
        expected: NamedRevision,
        bytes: Vec<u8>,
    ) -> Result<NamedRevision, RootStoreError> {
        self.execute(StoreOp::ReplaceNamed, || {
            let op = Op::ReplaceNamed {
                name: Address::of(name.as_bytes()),
                revision: expected.0,
                addr: Address::of(&bytes),
            };
            let name = name.to_owned();
            Ok((op, move |state: &mut State| {
                let object = state
                    .named
                    .get_mut(name.as_str())
                    .ok_or(RootStoreError::Precondition)?;
                if object.1 != expected {
                    return Err(RootStoreError::Precondition);
                }
                let revision = next_named_revision(&mut state.named_revision)?;
                let previous = std::mem::replace(object, (bytes, revision));
                state.named_history.entry(name).or_default().push(previous);
                Ok((revision, Outcome::Ok, StoreEffect::Rewritten))
            }))
        })
        .await
    }

    /// Append an answer to a recorded invocation after scheduler yields.
    ///
    /// # Cancellation safety
    /// Cancellation leaves the store effect recorded with no answer and does not arm the probe.
    async fn delay_answer(&self, index: usize, answer: Outcome, polls: u32, arm_probe: bool) {
        for _ in 0..polls {
            yield_once().await;
        }
        if arm_probe {
            self.put_root_failed.store(true, Ordering::Relaxed);
        }
        lock(&self.world.trace).record_answer(index, answer);
    }

    /// Read the requested extent, accepting an overhang only from inside the bin.
    fn range(
        state: &State,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        offset
            .checked_add(u64::from(len))
            .ok_or(RootStoreError::RangeOverflow)?;
        let bytes = state.bins.get(digest).ok_or(RootStoreError::NotFound)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= bytes.len() || len == 0 {
            return Err(RootStoreError::Backend("invalid range".to_owned()));
        }
        let stop = start.saturating_add(len as usize).min(bytes.len());
        Ok(bytes.get(start..stop).unwrap_or_default().to_vec())
    }
}

impl RootStore for SimStore {
    async fn put_root(&self, volume: &str, seq: u64, bytes: Vec<u8>) -> Result<(), RootStoreError> {
        self.execute(StoreOp::PutRoot, || {
            let addr = Address::new(*GrainId::of(&bytes).digest());
            let volume = self.checked_volume(volume, |volume| Op::PutRoot { volume, seq, addr })?;
            let op = Op::PutRoot {
                volume: volume.clone(),
                seq,
                addr,
            };
            Ok((op, move |state: &mut State| {
                if insert_root(&mut state.roots, volume.as_str(), seq, bytes) {
                    Ok(((), Outcome::Ok, StoreEffect::Created))
                } else {
                    Err(RootStoreError::AlreadyExists)
                }
            }))
        })
        .await
    }

    /// Look up a root by volume and sequence, reporting an absent key separately.
    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.execute(StoreOp::GetRoot, || {
            let volume = self.checked_volume(volume, |volume| Op::GetRoot { volume, seq })?;
            let op = Op::GetRoot {
                volume: volume.clone(),
                seq,
            };
            Ok((op, move |state: &mut State| {
                let found = state.roots.get(&(volume.as_str().to_owned(), seq)).cloned();
                let outcome = if found.is_some() {
                    Outcome::Ok
                } else {
                    Outcome::Absent
                };
                Ok((found, outcome, StoreEffect::Read))
            }))
        })
        .await
    }

    /// Read the current hint or revalidate the caller's cached token.
    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        self.execute(StoreOp::ReadHint, || {
            let volume = self.checked_volume(volume, |volume| Op::ReadHint { volume })?;
            let op = Op::ReadHint {
                volume: volume.clone(),
            };
            let cached = cached.cloned();
            Ok((op, move |state: &mut State| {
                let read = match state.hints.get(volume.as_str()).copied() {
                    // Seq 0 names a root that cannot exist, so it is never a head.
                    None | Some((0, _)) => HintRead::Missing,
                    Some((seq, version)) => {
                        let token = HintToken(version.to_string());
                        if cached.as_ref() == Some(&token) {
                            HintRead::NotModified
                        } else {
                            HintRead::Current { seq, token }
                        }
                    }
                };
                let outcome = if matches!(read, HintRead::Missing) {
                    Outcome::Absent
                } else {
                    Outcome::Ok
                };
                Ok((read, outcome, StoreEffect::Read))
            }))
        })
        .await
    }

    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.execute(StoreOp::WriteHint, || {
            let volume = self.checked_volume(volume, |volume| Op::WriteHint { volume, seq })?;
            let op = Op::WriteHint {
                volume: volume.clone(),
                seq,
            };
            Ok((op, move |state: &mut State| {
                let (next, effect) = state
                    .hints
                    .get(volume.as_str())
                    .map_or((1, StoreEffect::Created), |&(_, v)| {
                        (v.saturating_add(1), StoreEffect::Rewritten)
                    });
                state.hints.insert(volume.as_str().to_owned(), (seq, next));
                Ok(((), Outcome::Ok, effect))
            }))
        })
        .await
    }

    /// Find the greatest sequence in this volume that can be a head.
    async fn max_seq(&self, volume: &str) -> Result<Option<u64>, RootStoreError> {
        self.execute(StoreOp::MaxSeq, || {
            let volume = self.checked_volume(volume, |volume| Op::MaxSeq { volume })?;
            let op = Op::MaxSeq {
                volume: volume.clone(),
            };
            Ok((op, move |state: &mut State| {
                let max = state
                    .roots
                    .keys()
                    .filter(|(v, _)| v == volume.as_str())
                    .map(|(_, seq)| *seq)
                    // Zero and the reserved maximum cannot be heads.
                    .filter(|&seq| seq != 0 && seq != u64::MAX)
                    .max();
                let outcome = if max.is_some() {
                    Outcome::Ok
                } else {
                    Outcome::Absent
                };
                Ok((max, outcome, StoreEffect::Read))
            }))
        })
        .await
    }

    async fn max_seq_above(&self, volume: &str, floor: u64) -> Result<Option<u64>, RootStoreError> {
        Ok(filter_above(self.max_seq(volume).await?, floor))
    }
}

impl BinStore for SimStore {
    async fn put_bin(
        &self,
        digest: &[u8; DIGEST_LEN],
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.execute(StoreOp::PutBin, || {
            let digest = *digest;
            let op = Op::PutBin {
                addr: Address::new(digest),
            };
            Ok((op, move |state: &mut State| {
                // The digest names the bytes, so an occupied bin key is
                // successful deduplication. A root sequence can hold different
                // bytes, so an occupied root key is a create-only failure.
                let novel = state.bins.insert(digest, bytes).is_none();
                Ok(if novel {
                    (true, Outcome::Novel, StoreEffect::Created)
                } else {
                    (false, Outcome::Unchanged, StoreEffect::Rewritten)
                })
            }))
        })
        .await
    }

    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.execute(StoreOp::PutMeta, || {
            let id = *id;
            let addr = Address::new(*id.digest());
            let volume = self.checked_volume(volume, |volume| Op::PutMeta { volume, addr })?;
            let op = Op::PutMeta {
                volume: volume.clone(),
                addr,
            };
            Ok((op, move |state: &mut State| {
                let novel = state
                    .meta
                    .insert((volume.as_str().to_owned(), id), bytes)
                    .is_none();
                Ok(if novel {
                    (true, Outcome::Novel, StoreEffect::Created)
                } else {
                    (false, Outcome::Unchanged, StoreEffect::Rewritten)
                })
            }))
        })
        .await
    }

    /// Retrieve metadata by volume and grain ID, refusing an absent key.
    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        self.execute_read(StoreOp::GetMeta, damage_required_bytes, || {
            let id = *id;
            let addr = Address::new(*id.digest());
            let volume = self.checked_volume(volume, |volume| Op::GetMeta { volume, addr })?;
            let op = Op::GetMeta {
                volume: volume.clone(),
                addr,
            };
            Ok((op, move |state: &mut State| {
                let found = state
                    .meta
                    .get(&(volume.as_str().to_owned(), id))
                    .cloned()
                    .ok_or(RootStoreError::NotFound)?;
                Ok((found, Outcome::Ok, StoreEffect::Read))
            }))
        })
        .await
    }

    /// Retrieve an extent from a bin, allowing an overhang from inside it.
    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.execute_read(StoreOp::GetBinRange, damage_required_bytes, || {
            let digest = *digest;
            let op = Op::GetBinRange {
                addr: Address::new(digest),
                offset,
                len,
            };
            Ok((op, move |state: &mut State| {
                Ok((
                    Self::range(state, &digest, offset, len)?,
                    Outcome::Ok,
                    StoreEffect::Read,
                ))
            }))
        })
        .await
    }
}

impl GrainSource for SimStore {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        let op = Op::GetGrain {
            addr: Address::new(*id.digest()),
        };
        if self.crashed() {
            self.record(op, Outcome::Failed(TraceError::Injected));
            return Err(GrainSourceError::Backend(INJECTED.to_owned()));
        }
        let found = self.state().grains.get(id).cloned();
        match found {
            // Return bytes only when their hash matches the requested grain id.
            Some(bytes) if GrainId::of(&bytes) == *id => {
                self.record(op, Outcome::Ok);
                Ok(bytes)
            }
            Some(_) => {
                self.record(op, Outcome::Failed(TraceError::Corrupt));
                Err(GrainSourceError::Corrupt(*id))
            }
            None => {
                self.record(op, Outcome::Failed(TraceError::NotFound));
                Err(GrainSourceError::Missing(*id))
            }
        }
    }

    fn has(&self, id: &GrainId) -> bool {
        let op = Op::HasGrain {
            addr: Address::new(*id.digest()),
        };
        if self.crashed() {
            self.record(op, Outcome::Failed(TraceError::Injected));
            return false;
        }
        // Presence only, NOT an integrity claim.
        let present = self.state().grains.contains_key(id);
        self.record(
            op,
            if present {
                Outcome::Ok
            } else {
                Outcome::Absent
            },
        );
        present
    }
}

#[cfg(test)]
mod tests;
