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
//!    adds suspension points to a call after admission. The call of a process
//!    that dies while it waits for admission is refused and does nothing. If
//!    the process dies during an answer delay, the effect stays and the answer
//!    is never delivered.
//! 3. **It consults the fault schedule** ([`Faults`]).
//!
//! `checked_volume` enforces the DNS-1123 `VolumeName` contract for
//! `RootStore` root and hint operations and `BinStore` metadata operations.
//! Named operations use the caller's strings as object keys or listing
//! prefixes. Bins and local grains use content addresses.
//!
//! [`GrainSource`] reads and the local memory and cache operations are
//! synchronous. They have no admission yield.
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
//! handle. An exact index across all operations on that handle takes
//! precedence over a named occurrence, followed by standing refusals.
//! [`SimStore::unfired_faults`] reports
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
//! stored version for `get_named`. Named pages support partial, missing,
//! stale and repeated page answers.
//!
//! # Operation indices
//!
//! The fault indices count [`RootStore`], [`BinStore`] and named object
//! calls **per store handle**, from 0, in issue order. Local memory and
//! cache writes, local grain reads, held request executions, separate
//! answer deliveries and admin effects are traced outside that index.
//! Reading local memory or cache emits no trace entry.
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
//! [`Fault::CrashAt`] POISONS one [`SimStore`] handle: the named operation
//! applies nothing, and so does every operation attempted through that handle
//! afterwards. The node's other handles and its memory go on;
//! [`StoreFault::ProcessDeath`] ends the whole process of the node.
//! Requests already held by the store can still land after the crash.
//! The publish future still unwinds its own error path, so a crash at
//! `put_root` is followed in the trace by the refused `get_root` probe.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound::{Excluded, Included, Unbounded};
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
use crate::trace::{
    Address, AnswerDamage, LocalArea, LogOp, LogPath, Op, Outcome, RollbackDomain, StoreEffect,
    Trace, TraceError, Volume,
};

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
    /// List one page of named objects below a literal prefix.
    ListPrefixPage,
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
            Op::ListPrefixPage { .. } => Some(Self::ListPrefixPage),
            Op::CreateNamed { .. } => Some(Self::CreateNamed),
            Op::ReplaceNamed { .. } => Some(Self::ReplaceNamed),
            // Local operations, delivery, administration and the decision log
            // use no index in the remote store's fault schedule.
            Op::GetGrain { .. }
            | Op::HasGrain { .. }
            | Op::PutLocal { .. }
            | Op::ReleaseRoot { .. }
            | Op::DeliverAnswer { .. }
            | Op::AdminPlantRoot { .. }
            | Op::AdminPlantNamed { .. }
            | Op::AdminDeleteRoot { .. }
            | Op::AdminListRoots { .. }
            | Op::SnapshotStore { .. }
            | Op::RollbackStore { .. }
            | Op::ProcessDeath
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
    /// Truncate a byte reply to `len` bytes or a named page to `len` entries, dropping its cursor.
    /// Stays unfired when the reply cannot be shortened.
    PartialAnswer {
        /// Strict prefix length in bytes or page entries.
        len: usize,
    },
    /// Flip one byte at `offset` in a `get_named`, `get_meta` or `get_bin_range` reply without changing stored state.
    /// Never fires and stays in [`SimStore::unfired_faults`] on any other operation, or when the read fails, finds nothing, or `offset` is out of bounds.
    CorruptAnswer {
        /// Zero-based byte offset within the delivered reply to invert.
        offset: usize,
    },
    /// Return an earlier named object version or a previous distinct page observed for the same request.
    /// Stays unfired at zero, with insufficient history, or when the selected page equals the current page.
    StaleAnswer {
        /// How many versions behind current to deliver.
        versions_back: u32,
    },
    /// Report an existing object as absent, or omit the first entry of a named page.
    /// Stays unfired when there is no supported object or page entry to omit.
    MissingAnswer,
    /// Return the latest earlier page for this prefix and limit whose continuation matches this request.
    /// Stays unfired when no such page was observed.
    RepeatPage,
    /// Turn back the named store domain to a captured [`StoreSnapshot`] before this operation executes.
    /// Never fires and stays in [`SimStore::unfired_faults`] when `snapshot` does not exist in this world.
    Rollback {
        /// Captured store point to restore.
        snapshot: StoreSnapshot,
        /// Which store domain(s) to turn back.
        domain: RollbackDomain,
    },
    /// Kill this node's process before its request takes effect. Its local
    /// disk and any requests still queued at the store survive.
    ProcessDeath,
    /// Wipe this node's local disk (decision log and local cache) before this operation executes,
    /// while leaving the remote store, this node's volatile memory, and other nodes intact.
    DiskLoss,
}

/// One injected failure.
///
/// A call that is refused for its volume name uses up its index, and no
/// fault fires on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Apply an effect to a particular occurrence of one operation on this handle.
    On {
        /// Operation whose occurrences are counted.
        op: StoreOp,
        /// Zero-based occurrence of this operation, counted when issued.
        occurrence: u32,
        /// What happens at the named occurrence.
        effect: StoreFault,
    },
    /// The handle's store operation at this index errors, and nothing it
    /// would have written lands.
    Fail(u32),
    /// The handle's store operation at this index APPLIES its change and
    /// reports failure anyway — the ambiguous PUT that the ONE-PROBE
    /// RULE exists for, and the one fault no real backend produces on
    /// demand.
    ///
    /// On a READ this degenerates to [`Fault::Fail`]: a read changes no
    /// state, so there is nothing for it to land. Target a write to get
    /// the behaviour this variant is named for.
    LandButReportFailure(u32),
    /// A `put_root` whose store answer is a failure arms probe failure when
    /// that answer is delivered. A live handle can then select this fault for
    /// a validated `get_root` with no higher-priority fault. It reports
    /// [`INJECTED_PROBE`].
    ///
    /// That read is the PROBE: `commit`'s one read-back, the whole of
    /// the ONE-PROBE RULE. Failing it reaches the arm that returns
    /// `PublishError::ProbeUnresolved { put_error, probe_error }` —
    /// carrying BOTH the put's own error and the probe's, rather than
    /// collapsing "nothing landed" with "the probe itself failed" into
    /// one discarded message.
    ///
    /// The distinct message lets a test tell the probe's error from an
    /// injected put error. Both can appear as `failed(injected)` in the trace.
    ///
    /// This lets a new handle read the head at the start of a publish
    /// before its commit sends a `put_root`.
    FailProbe,
    /// This store handle dies at this operation: it applies nothing, and
    /// neither does anything attempted through the handle afterwards. For the
    /// death of the node's whole process see [`StoreFault::ProcessDeath`].
    CrashAt(u32),
    /// Refuse store operations at or past this index while leaving the
    /// handle live. A fault at an exact index or named occurrence comes first.
    FailFrom(u32),
    /// Hold the handle's `put_root` at index `at` and return [`INJECTED`],
    /// recorded as `failed(deferred)`. After `release_after` further
    /// admissions from live run handles, the next such admission tries
    /// the create and records a `release-root` entry under the issuer.
    /// Oracle operations neither count nor release requests.
    ///
    /// The release point is a COUNT of operations, never a timer (see
    /// the module doc on why delay is the scheduler's job): the same
    /// seed and schedule release it at the same boundary in every run.
    /// `release_after: 0` releases it before the very next store
    /// operation acts — which, for a publish, is the ONE-PROBE RULE's
    /// read-back.
    ///
    /// A held write outlives its caller: a crash or a dropped handle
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
        /// The handle's store-operation index of the `put_root` to hold.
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

/// A store handle's fault schedule.
///
/// A later [`Faults::with`] for the same index or the same named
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

impl NamedRevision {
    /// Return the world-local number for the trace.
    pub(crate) const fn number(self) -> u64 {
        self.0
    }
}

/// Metadata for one stored name in a listing reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedObject {
    /// Full object name.
    pub name: String,
    /// Size of the stored object in bytes.
    pub size: usize,
    /// Revision of the stored object.
    pub revision: NamedRevision,
}

/// A named listing reply, which faults can make incomplete or stale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPage {
    /// Objects in the reply in delivered order.
    pub objects: Vec<NamedObject>,
    /// Exclusive starting bound for the next request, when supplied.
    pub next_cursor: Option<String>,
}

/// An opaque handle to a captured state of the simulated store in one [`Sim`] world.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StoreSnapshot {
    /// The world-local number shown in the trace.
    number: u64,
    /// A process-wide identity used only when matching snapshot handles.
    identity: u64,
}

/// Read-only view of one simulated node's local domains, observed without
/// advancing held requests or affecting fault counts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeSnapshot {
    /// Volatile in-memory entries currently held by the node's process.
    pub memory: BTreeMap<String, Vec<u8>>,
    /// Whether the node's local decision-log state directory exists on disk.
    pub log_state_dir: bool,
    /// Files currently present in the node's local decision-log filesystem.
    pub log_files: BTreeMap<LogPath, Vec<u8>>,
    /// Entries currently present in the node's local disk cache.
    pub cache: BTreeMap<String, Vec<u8>>,
}

/// Captured data and control domains of the remote store at one [`StoreSnapshot`].
#[derive(Debug, Clone)]
struct StorePoint {
    roots: BTreeMap<(String, u64), Vec<u8>>,
    hints: BTreeMap<String, (u64, u64)>,
    bins: BTreeMap<[u8; DIGEST_LEN], Vec<u8>>,
    meta: BTreeMap<(String, GrainId), Vec<u8>>,
    named: BTreeMap<String, (Vec<u8>, NamedRevision)>,
    named_history: BTreeMap<String, Vec<(Vec<u8>, NamedRevision)>>,
}

/// Volatile in-memory state and process incarnation of one simulated node.
#[derive(Debug, Default)]
struct NodeProcess {
    generation: u64,
    memory: BTreeMap<String, Vec<u8>>,
}

/// Persistent local disk state of one simulated node: its decision-log filesystem
/// and its local cache.
#[derive(Debug, Default)]
pub(crate) struct NodeDisk {
    pub(crate) log: crate::decision_log::disk::Disk,
    pub(crate) generation: u64,
    cache: BTreeMap<String, Vec<u8>>,
}

/// Whether a named create wrote bytes or found those exact bytes already stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedCreate {
    /// The request created a new object at this revision.
    Created(NamedRevision),
    /// The name already held the requested bytes at this revision, regardless of who wrote them.
    Unchanged(NamedRevision),
}

type PageRequest = (String, usize, Option<String>);

/// The simulated persistent state. `BTreeMap` throughout: iteration
/// order is part of what a replay reproduces.
#[derive(Debug, Default)]
struct State {
    /// `root/{volume}/{seq}` — put-if-absent.
    roots: BTreeMap<(String, u64), Vec<u8>>,
    /// The advisory CURRENT hint: `(seq, version)`, the version standing
    /// in for the store's `ETag`.
    hints: BTreeMap<String, (u64, u64)>,
    /// The last hint version for each volume, retained across data rollbacks.
    hint_versions: BTreeMap<String, u64>,
    /// Bins, addressed by digest alone — bins are global, not
    /// per-volume.
    bins: BTreeMap<[u8; DIGEST_LEN], Vec<u8>>,
    /// Meta objects, per volume.
    meta: BTreeMap<(String, GrainId), Vec<u8>>,
    /// Named objects and their revisions, separate from all content-addressed data.
    named: BTreeMap<String, (Vec<u8>, NamedRevision)>,
    /// Prior `(bytes, revision)` entries per named object, oldest first, for stale reads.
    named_history: BTreeMap<String, Vec<(Vec<u8>, NamedRevision)>>,
    /// Distinct consecutive live pages per request, surviving rollback and excluding oracle reads.
    page_history: BTreeMap<PageRequest, Vec<Arc<NamedPage>>>,
    /// Latest page for each (prefix, limit, outgoing continuation).
    page_predecessors: BTreeMap<PageRequest, Arc<NamedPage>>,
    /// The last revision assigned across all names in this world.
    named_revision: u64,
    /// The local object store every node reads from.
    grains: BTreeMap<GrainId, Vec<u8>>,
    /// Delayed requests and repeated copies, in the order they were
    /// held — a `Vec`, so two released at one boundary apply in that
    /// order on every run.
    held: Vec<HeldRequest>,
    /// Captured store points that rollback can restore.
    snapshots: BTreeMap<StoreSnapshot, StorePoint>,
    /// The last snapshot id assigned in this world.
    next_snapshot: u64,
}

impl State {
    /// Read the current page with at most one lookahead inside the live prefix range.
    fn list_prefix_page(&self, prefix: &str, max_keys: usize, after: Option<&str>) -> NamedPage {
        let start = match after {
            Some(key) if key >= prefix => Excluded(key),
            _ => Included(prefix),
        };
        let mut matches = self
            .named
            .range::<str, _>((start, Unbounded))
            .take_while(|(name, _)| name.starts_with(prefix));
        let objects: Vec<_> = matches
            .by_ref()
            .take(max_keys)
            .map(|(name, (bytes, revision))| NamedObject {
                name: name.clone(),
                size: bytes.len(),
                revision: *revision,
            })
            .collect();
        let next_cursor = if matches.next().is_some() {
            objects.last().map(|object| object.name.clone())
        } else {
            None
        };
        NamedPage {
            objects,
            next_cursor,
        }
    }

    /// Record an executed page for both stale and resumed requests.
    fn observe_page(&mut self, request: &PageRequest, page: NamedPage) -> Arc<NamedPage> {
        let versions = self.page_history.entry(request.clone()).or_default();
        let recorded = if let Some(old) = versions.last().filter(|old| old.as_ref() == &page) {
            Arc::clone(old)
        } else {
            let recorded = Arc::new(page);
            versions.push(Arc::clone(&recorded));
            recorded
        };
        if let Some(cursor) = &recorded.next_cursor {
            let (prefix, max_keys, _) = request;
            self.page_predecessors.insert(
                (prefix.clone(), *max_keys, Some(cursor.clone())),
                Arc::clone(&recorded),
            );
        }
        recorded
    }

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

/// Store state and trace use separate locks. Node disks and volatile process
/// state have their own locks, also used by store operations that check process
/// liveness or apply node faults.
#[derive(Debug, Default)]
pub(crate) struct World {
    state: Mutex<State>,
    pub(crate) trace: Mutex<Trace>,
    /// Per-node local disks (decision log and local cache), keyed by node index.
    disks: Mutex<BTreeMap<u32, Arc<Mutex<NodeDisk>>>>,
    /// Per-node volatile process state and incarnation counter, keyed by node index.
    nodes: Mutex<BTreeMap<u32, NodeProcess>>,
    /// Nodes with a live decision-log handle ([`Sim::decision_log`] and
    /// [`Sim::decision_log_variant`]).
    pub(crate) live_logs: Mutex<BTreeSet<u32>>,
}

impl World {
    /// Return the persistent local disk for `node`, creating an empty one if absent.
    pub(crate) fn node_disk(&self, node: u32) -> Arc<Mutex<NodeDisk>> {
        let mut disks = lock(&self.disks);
        Arc::clone(disks.entry(node).or_default())
    }

    /// Return the current process incarnation counter for `node`.
    pub(crate) fn node_generation(&self, node: u32) -> u64 {
        lock(&self.nodes).get(&node).map_or(0, |p| p.generation)
    }

    /// Restore `domain` of the remote store to `snapshot` when it exists in this world.
    ///
    /// Unknown snapshots are recorded as `Outcome::Absent` only when
    /// `record_absent` is set for a direct call.
    fn rollback_store(
        &self,
        snapshot: StoreSnapshot,
        domain: RollbackDomain,
        record_absent: bool,
    ) -> bool {
        let applied = {
            let mut state = lock(&self.state);
            if let Some(point) = state.snapshots.get(&snapshot).cloned() {
                if matches!(domain, RollbackDomain::Data | RollbackDomain::Both) {
                    state.roots = point.roots;
                    state.hints = point.hints;
                    state.bins = point.bins;
                    state.meta = point.meta;
                }
                if matches!(domain, RollbackDomain::Control | RollbackDomain::Both) {
                    state.named = point.named;
                    state.named_history = point.named_history;
                }
                true
            } else {
                false
            }
        };
        if applied || record_absent {
            let outcome = if applied {
                Outcome::Ok
            } else {
                Outcome::Absent
            };
            lock(&self.trace).record(
                Sim::ADMIN_NODE,
                Op::RollbackStore {
                    domain,
                    snapshot: snapshot.number,
                },
                outcome,
            );
        }
        applied
    }

    /// Clear `node`'s volatile in-memory state and advance its process incarnation
    /// without altering its local disk or requests already queued at the store.
    fn kill_process(&self, node: u32) {
        {
            let mut nodes = lock(&self.nodes);
            let process = nodes.entry(node).or_default();
            process.generation = process.generation.saturating_add(1);
            process.memory.clear();
        }
        lock(&self.trace).record(node, Op::ProcessDeath, Outcome::Ok);
    }

    /// Remove `node`'s local decision log and local cache without altering the remote
    /// store, `node`'s volatile memory, or any other node.
    fn lose_disk(&self, node: u32) {
        if let Some(disk) = lock(&self.disks).get(&node).cloned() {
            let mut disk = lock(&disk);
            disk.log.reset();
            disk.cache.clear();
            disk.generation = disk.generation.saturating_add(1);
        }
        lock(&self.trace).record(node, Op::Log(LogOp::DiskLoss), Outcome::Ok);
    }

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

    /// Assert that `node` is a caller node index rather than a reserved harness role.
    pub(crate) fn assert_node(node: u32) {
        assert!(
            node != Self::ORACLE_NODE && node != Self::ADMIN_NODE,
            "sim node {node} is reserved (ORACLE_NODE = {}, ADMIN_NODE = {}); a publisher \
             must use another index, and the oracle's handle is Sim::oracle()",
            Self::ORACLE_NODE,
            Self::ADMIN_NODE
        );
    }

    /// A node's handle on the world.
    ///
    /// `node` names the issuer in the trace. `faults` uses this handle's
    /// operation indices, counted from 0.
    ///
    /// # Panics
    /// If `node` is [`Sim::ORACLE_NODE`] or [`Sim::ADMIN_NODE`]: those
    /// indices name the check and the operator in the artifact, and a
    /// publisher recorded under either would be indistinguishable from
    /// them. The oracle's own handle is [`Sim::oracle`].
    #[must_use]
    pub fn node(&self, node: u32, faults: Faults) -> SimStore {
        Self::assert_node(node);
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
        let generation = self.world.node_generation(node);
        SimStore {
            world: Arc::clone(&self.world),
            node,
            generation,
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

    /// Capture both store domains and record the capture in the trace.
    ///
    /// # Panics
    /// If the simulator has exhausted its snapshot identities or numbers.
    #[must_use]
    pub fn snapshot_store(&self) -> StoreSnapshot {
        static NEXT_IDENTITY: AtomicU64 = AtomicU64::new(0);
        let identity = NEXT_IDENTITY
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .unwrap_or_else(|_| panic!("sim snapshot identities exhausted"));
        let id = {
            let mut state = lock(&self.world.state);
            state.next_snapshot = state
                .next_snapshot
                .checked_add(1)
                .unwrap_or_else(|| panic!("sim snapshot numbers exhausted"));
            let id = StoreSnapshot {
                number: state.next_snapshot,
                identity,
            };
            let point = StorePoint {
                roots: state.roots.clone(),
                hints: state.hints.clone(),
                bins: state.bins.clone(),
                meta: state.meta.clone(),
                named: state.named.clone(),
                named_history: state.named_history.clone(),
            };
            state.snapshots.insert(id, point);
            id
        };
        lock(&self.world.trace).record(
            Self::ADMIN_NODE,
            Op::SnapshotStore {
                snapshot: id.number,
            },
            Outcome::Ok,
        );
        id
    }

    /// Turn back `domain` of the remote store to `snapshot`, returning `true` when
    /// `snapshot` exists in this world.
    #[must_use]
    pub fn rollback_store(&self, snapshot: StoreSnapshot, domain: RollbackDomain) -> bool {
        self.world.rollback_store(snapshot, domain, true)
    }

    /// Kill `node`'s live process, clearing its volatile memory and poisoning its
    /// existing handles while leaving its local disk and queued store requests intact.
    ///
    /// # Panics
    /// If `node` is [`Sim::ORACLE_NODE`] or [`Sim::ADMIN_NODE`].
    pub fn kill_process(&self, node: u32) {
        Self::assert_node(node);
        self.world.kill_process(node);
    }

    /// Wipe `node`'s local disk (decision log and local cache) without altering the
    /// remote store, `node`'s volatile memory, or any other node.
    ///
    /// # Panics
    /// If `node` is [`Sim::ORACLE_NODE`] or [`Sim::ADMIN_NODE`].
    pub fn lose_disk(&self, node: u32) {
        Self::assert_node(node);
        self.world.lose_disk(node);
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
/// one type, over the shared world, under this handle's fault schedule.
#[derive(Debug)]
pub struct SimStore {
    world: Arc<World>,
    node: u32,
    generation: u64,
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
    /// How many store operations this handle has issued.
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

    /// Whether the schedule or process death has crashed this handle.
    #[must_use]
    pub fn crashed(&self) -> bool {
        self.crashed.load(Ordering::Relaxed)
            || self.world.node_generation(self.node) != self.generation
    }

    /// Store `bytes` under `key` in this node's volatile memory, replacing any existing value.
    /// Returns `false` without writing when this handle is dead or is the oracle.
    #[must_use]
    pub fn put_memory(&self, key: &str, bytes: Vec<u8>) -> bool {
        self.put_local(LocalArea::Memory, key, bytes)
    }

    /// Read `key` from this node's volatile memory, returning `None` when absent or dead.
    #[must_use]
    pub fn get_memory(&self, key: &str) -> Option<Vec<u8>> {
        if self.crashed() {
            return None;
        }
        lock(&self.world.nodes)
            .get(&self.node)
            .and_then(|p| p.memory.get(key).cloned())
    }

    /// Store `bytes` under `key` in this node's local disk cache, replacing any existing value.
    /// Returns `false` without writing when this handle is dead or is the oracle.
    #[must_use]
    pub fn put_cache(&self, key: &str, bytes: Vec<u8>) -> bool {
        self.put_local(LocalArea::Cache, key, bytes)
    }

    /// Store a local value for a live node and trace the write or refusal.
    fn put_local(&self, area: LocalArea, key: &str, bytes: Vec<u8>) -> bool {
        let op = Op::PutLocal {
            area,
            key: Address::of(key.as_bytes()),
            addr: Address::of(&bytes),
        };
        let stored = self.node != Sim::ORACLE_NODE
            && match area {
                LocalArea::Memory if !self.crashed.load(Ordering::Relaxed) => {
                    let mut nodes = lock(&self.world.nodes);
                    let process = nodes.entry(self.node).or_default();
                    if process.generation == self.generation {
                        process.memory.insert(key.to_owned(), bytes);
                        true
                    } else {
                        false
                    }
                }
                LocalArea::Cache if !self.crashed() => {
                    let disk = self.world.node_disk(self.node);
                    lock(&disk).cache.insert(key.to_owned(), bytes);
                    true
                }
                LocalArea::Memory | LocalArea::Cache => false,
            };
        let outcome = if stored {
            Outcome::Ok
        } else {
            Outcome::Failed(TraceError::Injected)
        };
        self.record(op, outcome);
        stored
    }

    /// Read `key` from this node's local disk cache, returning `None` when absent or dead.
    #[must_use]
    pub fn get_cache(&self, key: &str) -> Option<Vec<u8>> {
        if self.crashed() {
            return None;
        }
        let disk = lock(&self.world.disks).get(&self.node).cloned()?;
        lock(&disk).cache.get(key).cloned()
    }

    /// Observe `node`'s local memory, log, and cache without modifying state or held requests.
    /// A check of the simulation, not an operation of this node: any handle may ask for any
    /// node, also after its own process has died.
    #[must_use]
    pub fn node_snapshot(&self, node: u32) -> NodeSnapshot {
        let mut snap = NodeSnapshot {
            memory: lock(&self.world.nodes)
                .get(&node)
                .map(|p| p.memory.clone())
                .unwrap_or_default(),
            ..NodeSnapshot::default()
        };
        if let Some(disk) = lock(&self.world.disks).get(&node).cloned() {
            let disk = lock(&disk);
            snap.log_state_dir = disk.log.state_dir();
            snap.log_files = disk.log.listing().into_iter().collect();
            snap.cache = disk.cache.clone();
        }
        snap
    }

    /// Count remote store requests queued for delayed or repeated execution without releasing them.
    #[must_use]
    pub fn queued_request_count(&self) -> usize {
        self.state().held.len()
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
        // `PeerRefused` and `HandshakeRefused` are its answers to a peer whose
        // certificate it does not accept and to one that refuses the TLS
        // handshake. These and typed connection failures are mapped to the catch-all rather than
        // given a word of their own — a trace vocabulary entry no
        // scenario can reach would be dead surface in the artifact.
        RootStoreError::PeerRefused(_)
        | RootStoreError::HandshakeRefused(_)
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
) -> Option<Outcome> {
    let Ok(bytes) = result else {
        return None;
    };
    if effect == StoreFault::MissingAnswer {
        *result = Err(RootStoreError::NotFound);
        return Some(Outcome::Damaged(AnswerDamage::Missing));
    }
    damage_bytes(bytes, effect).map(Outcome::Damaged)
}

/// Damage a copy of the current page using the undamaged pages seen by the store.
fn damage_named_page(
    state: &State,
    request: &PageRequest,
    effect: StoreFault,
    result: &mut Result<Arc<NamedPage>, RootStoreError>,
) -> Option<Outcome> {
    let page = result.as_mut().ok()?;
    let damage = match effect {
        StoreFault::PartialAnswer { len } if len < page.objects.len() => {
            let page = Arc::make_mut(page);
            page.objects.truncate(len);
            page.next_cursor = None;
            AnswerDamage::Partial { len }
        }
        StoreFault::MissingAnswer if !page.objects.is_empty() => {
            Arc::make_mut(page).objects.remove(0);
            AnswerDamage::Missing
        }
        StoreFault::StaleAnswer { versions_back } => {
            let back = usize::try_from(versions_back).ok()?;
            let old = state.page_history.get(request)?.iter().rev().nth(back)?;
            if old == page {
                return None;
            }
            *page = Arc::clone(old);
            AnswerDamage::Stale { versions_back }
        }
        StoreFault::RepeatPage => {
            *page = Arc::clone(state.page_predecessors.get(request)?);
            AnswerDamage::RepeatedPage
        }
        _ => return None,
    };
    Some(Outcome::NamedPage {
        page: Arc::clone(page),
        damage: Some(damage),
    })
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
    /// Requests from live run handles advance the held queue after the admission yield,
    /// even if preparation rejects them before fault selection.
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
        damage: impl FnOnce(&State, StoreFault, &mut Result<T, RootStoreError>) -> Option<Outcome>,
        prepare: impl FnOnce() -> Result<(Op, F), RootStoreError>,
    ) -> Result<T, RootStoreError>
    where
        F: FnOnce(&mut State) -> Applied<T> + Clone + Send + 'static,
    {
        self.execute_inner(kind, prepare, |_| false, damage).await
    }

    /// Apply a pre-operation world fault (`Collision`, `Rollback`, or `DiskLoss`) and
    /// mark it fired when it takes effect.
    fn apply_pre_op_fault(
        &self,
        fault: Option<Fault>,
        effect: Option<StoreFault>,
        op: &Op,
        plant_collision: impl FnOnce(&Op) -> bool,
    ) {
        let fired = match effect {
            Some(StoreFault::Collision) => plant_collision(op),
            Some(StoreFault::Rollback { snapshot, domain }) => {
                self.world.rollback_store(snapshot, domain, false)
            }
            Some(StoreFault::DiskLoss) => {
                self.world.lose_disk(self.node);
                true
            }
            _ => false,
        };
        if fired && let Some(fault) = fault {
            self.mark_fired(fault);
        }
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
        damage: impl FnOnce(&State, StoreFault, &mut Result<T, RootStoreError>) -> Option<Outcome>,
    ) -> Result<T, RootStoreError>
    where
        F: FnOnce(&mut State) -> Applied<T> + Clone + Send + 'static,
    {
        let occurrence = self.next_op(kind);
        yield_once().await;
        // Calls from dead handles leave the held queue alone.
        if !self.crashed() {
            self.pass_store_op();
        }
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
            Some(StoreFault::ProcessDeath) => {
                self.crashed.store(true, Ordering::Relaxed);
                self.world.kill_process(self.node);
                (Err(injected()), injected_answer, StoreEffect::None, true)
            }
            _ => {
                self.apply_pre_op_fault(fault, effect, &op, plant_collision);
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
            answer.clone()
        };
        let index = self.record_store(op, durable, outcome);
        if let Some((op, release_after, apply)) = repeat {
            self.hold_request(op, index, release_after, fault, apply);
        }
        if repeat_answer {
            let mut trace = lock(&self.world.trace);
            trace.record_answer(index, answer.clone());
            trace.record_answer(index, answer);
        } else if polls != 0 {
            self.delay_answer(index, answer, polls, arm_probe).await?;
        }
        result
    }

    /// Execute `apply` under the state lock and apply any read-answer damage or lost-answer fault.
    fn apply_with_answer_fault<T>(
        &self,
        effect: Option<StoreFault>,
        apply: impl FnOnce(&mut State) -> (Result<T, RootStoreError>, Outcome, StoreEffect),
        damage: impl FnOnce(&State, StoreFault, &mut Result<T, RootStoreError>) -> Option<Outcome>,
    ) -> (Result<T, RootStoreError>, Outcome, StoreEffect, bool) {
        let (result, answer, durable, damaged) = {
            let mut state = self.state();
            let (mut result, answer, durable) = apply(&mut state);
            // Damage inspects `&state` atomically without modifying stored state.
            let damaged = effect.and_then(|fault_effect| damage(&state, fault_effect, &mut result));
            (result, answer, durable, damaged)
        };
        if let Some(damaged) = damaged {
            (result, damaged, durable, true)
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
                let damage = match effect {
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
                };
                damage.map(Outcome::Damaged)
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

    /// List named objects in ascending byte order below a literal prefix.
    ///
    /// Pass the previous page's cursor as `after` to resume strictly after that
    /// name, even if it has since disappeared. A zero limit yields an empty
    /// terminal page. Reply faults can change the delivered page.
    ///
    /// Page history has no eviction because the trace keeps full delivered answers and dropping a page could silently disable a fault.
    ///
    /// # Errors
    /// Returns an error when the fault schedule prevents a successful answer.
    ///
    /// # Cancellation safety
    /// The first poll claims the fault occurrence. Admission can release held requests.
    pub async fn list_prefix_page(
        &self,
        prefix: &str,
        max_keys: usize,
        after: Option<&str>,
    ) -> Result<NamedPage, RootStoreError> {
        let request = (prefix.to_owned(), max_keys, after.map(str::to_owned));
        self.execute_read(
            StoreOp::ListPrefixPage,
            |state, fault, result| damage_named_page(state, &request, fault, result),
            || {
                let request = request.clone();
                let op = Op::ListPrefixPage {
                    prefix: request.0.clone(),
                    max_keys,
                    after: request.2.clone(),
                };
                let observe = self.node != Sim::ORACLE_NODE;
                Ok((op, move |state: &mut State| {
                    let (prefix, max_keys, after) = &request;
                    let page = state.list_prefix_page(prefix, *max_keys, after.as_deref());
                    let page = if observe {
                        state.observe_page(&request, page)
                    } else {
                        Arc::new(page)
                    };
                    Ok((
                        Arc::clone(&page),
                        Outcome::NamedPage { page, damage: None },
                        StoreEffect::Read,
                    ))
                }))
            },
        )
        .await
        .map(Arc::unwrap_or_clone)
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
                revision: expected.number(),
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

    /// Append an answer to a recorded invocation after scheduler yields,
    /// unless the handle has died when polled.
    ///
    /// # Cancellation safety
    /// Cancellation leaves the store effect recorded with no answer and does not arm the probe.
    async fn delay_answer(
        &self,
        index: usize,
        answer: Outcome,
        polls: u32,
        arm_probe: bool,
    ) -> Result<(), RootStoreError> {
        for _ in 0..polls {
            yield_once().await;
            if self.crashed() {
                return Err(injected());
            }
        }
        if arm_probe {
            self.put_root_failed.store(true, Ordering::Relaxed);
        }
        lock(&self.world.trace).record_answer(index, answer);
        Ok(())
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

    /// Write a hint with a new version even if the data domain was rolled back.
    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.execute(StoreOp::WriteHint, || {
            let volume = self.checked_volume(volume, |volume| Op::WriteHint { volume, seq })?;
            let op = Op::WriteHint {
                volume: volume.clone(),
                seq,
            };
            Ok((op, move |state: &mut State| {
                let name = volume.as_str().to_owned();
                let version = state.hint_versions.entry(name.clone()).or_default();
                *version = version
                    .checked_add(1)
                    .ok_or_else(|| RootStoreError::Backend("hint versions exhausted".to_owned()))?;
                let effect = if state.hints.insert(name, (seq, *version)).is_some() {
                    StoreEffect::Rewritten
                } else {
                    StoreEffect::Created
                };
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
