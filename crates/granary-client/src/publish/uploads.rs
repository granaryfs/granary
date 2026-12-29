// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bin packing and upload progress for an acceptance try.

use super::{PublishError, decode_err};
use crate::overlay_store::upload_progress::{ConfirmedBin, UploadProgress, UploadProgressStore};
use granary_core::binfmt::{self, BinIndexEntry, FramePlan, OpenBin, PackedFrame};
use granary_core::binmap::{BIN_TABLE_MAX_BINS, EncodeBinmapError, ShardEntry};
use granary_core::binstore::BinStore;
use granary_core::grainsource::{GrainSource, GrainSourceError};
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_store::codec::GrainCodec;
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

type Digest = [u8; DIGEST_LEN];

/// Uploads remembered by the running mount's commit lane.
#[derive(Default)]
pub(crate) struct Uploads {
    accepted: Vec<(Digest, Vec<BinIndexEntry>)>,
    pending: VecDeque<Box<[GrainId]>>,
    small: bool,
}

/// Grants synchronous access only while the caller still owns the engine lane.
pub(crate) type UploadAccess<'a> =
    &'a (dyn Fn(&mut dyn FnMut(&mut Uploads)) -> Result<(), PublishError> + Sync);

/// How the new objects are packed. Every caller names one.
pub(crate) enum UploadMode<'a> {
    /// Checks every object first. Then it reads and checks them again, and
    /// keeps the compressed objects of one bin at a time.
    BinByBin,
    /// Compresses every object once, before the first upload, and keeps all of
    /// them. Only this mode can use the progress of an earlier try.
    ///
    /// A writable mount packs this way. Its workspace limit counts every read
    /// and gives none back, so a second read could end a sync that fits today.
    KeepAll(UploadContext<'a>),
}

impl UploadMode<'_> {
    /// Uploads the novel objects. Direct and authority-backed `gran publish`
    /// and replacement preparation or selected-root rebase in `gran recover`
    /// use [`Self::BinByBin`].
    /// It gives `check_readers` an upper bound on the bin count if the bound
    /// fits in the table. If either limit rejects the bound, one more read
    /// and compression pass gives the exact count, which is checked against
    /// the table limit before asking `check_readers`.
    pub(super) async fn upload<R: BinStore>(
        self,
        remote: &R,
        store: &(impl GrainSource + ?Sized),
        novel: &[GrainId],
        base_bins: &[Digest],
        check_readers: impl Fn(usize) -> Result<(), PublishError> + Send,
    ) -> Result<Uploaded, PublishError> {
        match self {
            Self::BinByBin => {
                upload_bin_by_bin(remote, store, novel, base_bins, check_readers).await
            }
            Self::KeepAll(context) => {
                upload_bins(remote, store, novel, base_bins, context, check_readers).await
            }
        }
    }
}

/// Supplies progress access and a check at the bin PUT boundary.
#[derive(Default)]
pub(crate) struct UploadContext<'a> {
    pub(crate) retry_small: bool,
    pub(crate) access: Option<UploadAccess<'a>>,
    pub(crate) check_put: Option<&'a (dyn Fn(usize) -> Result<(), PublishError> + Sync)>,
    pub(crate) progress: Option<&'a dyn UploadProgressStore>,
}

#[derive(Default)]
struct Order {
    accepted: Vec<(Digest, Vec<BinIndexEntry>)>,
    intact: Vec<Range<usize>>,
    pieces: Vec<GrainId>,
    old_end: usize,
    small: bool,
}

impl Uploads {
    /// Orders the pieces missing from the base around the previous small-bin plan.
    fn select(&self, novel: &[GrainId], saved: Option<&UploadProgress>) -> Order {
        let mut needed: BTreeSet<_> = novel.iter().copied().collect();
        let mut order = Order {
            small: self.small || saved.is_some_and(UploadProgress::small),
            ..Order::default()
        };
        // When complete saved indexes overlap, the newest mapping wins.
        let saved = saved.into_iter().flat_map(UploadProgress::bins).rev();
        for (digest, entries) in self
            .accepted
            .iter()
            .map(|(digest, entries)| (digest, entries))
            .chain(saved.map(|bin| (&bin.digest, &bin.index)))
        {
            let mut entries: Vec<_> = entries
                .iter()
                .copied()
                .filter(|entry| needed.remove(&entry.id))
                .collect();
            if !entries.is_empty() {
                entries.shrink_to_fit();
                order.accepted.push((*digest, entries));
            }
        }
        if self.small {
            let mut old = BTreeSet::new();
            for group in &self.pending {
                if group.iter().all(|id| needed.contains(id)) {
                    let start = order.pieces.len();
                    order.pieces.extend(group.iter().copied());
                    order.intact.push(start..order.pieces.len());
                    for id in group {
                        needed.remove(id);
                    }
                } else {
                    old.extend(group.iter().copied());
                }
            }
            order.pieces.extend(
                novel
                    .iter()
                    .copied()
                    .filter(|id| old.contains(id) && needed.remove(id)),
            );
        }
        order.old_end = order.pieces.len();
        order
            .pieces
            .extend(novel.iter().copied().filter(|id| needed.remove(id)));
        order
    }

    /// Replaces the running lane's selected entries and retry groups.
    fn refresh(
        access: UploadAccess<'_>,
        order: Order,
        packing: &Packing,
    ) -> Result<(), PublishError> {
        let pending = if order.small {
            packing
                .plans
                .iter()
                .map(|plan| {
                    Ok(packing
                        .group(plan)?
                        .iter()
                        .map(|frame| frame.frame.id)
                        .collect())
                })
                .collect::<Result<VecDeque<_>, PublishError>>()?
        } else {
            VecDeque::new()
        };
        let mut refreshed = Some((order.accepted, pending));
        access(&mut |uploads| {
            if let Some((accepted, pending)) = refreshed.take() {
                uploads.accepted = accepted;
                uploads.pending = pending;
                uploads.small = order.small;
            }
        })
    }
}

struct Packing {
    frames: Vec<Compressed>,
    lengths: Vec<FramePlan>,
    remembered: Vec<(GrainId, Vec<u8>)>,
    plans: Vec<Range<usize>>,
    novel_bytes: u64,
}

/// A compressed object in memory. Tests count how many there are.
struct Compressed {
    frame: PackedFrame,
    #[cfg(test)]
    _counted: kept::Counted,
}

impl Borrow<PackedFrame> for Compressed {
    fn borrow(&self) -> &PackedFrame {
        &self.frame
    }
}

/// Counts compressed objects for the test that enables it.
#[cfg(test)]
mod kept {
    use std::cell::RefCell;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    std::thread_local! {
        static COUNT: RefCell<Option<Arc<AtomicUsize>>> = const { RefCell::new(None) };
    }

    pub(super) struct Scope;

    impl Scope {
        /// Enables counting for frames created on this thread.
        pub(super) fn new() -> Self {
            assert!(COUNT.replace(Some(Arc::default())).is_none());
            Self
        }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            let _ = COUNT.take();
        }
    }

    pub(super) struct Counted(Option<Arc<AtomicUsize>>);

    impl Counted {
        /// Retains the active counter so any thread can release this frame.
        pub(super) fn new() -> Self {
            let count = COUNT.with(|slot| slot.borrow().clone());
            if let Some(count) = &count {
                count.fetch_add(1, Ordering::Relaxed);
            }
            Self(count)
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            if let Some(count) = &self.0 {
                count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    /// Returns the number of live frames counted by this test.
    pub(super) fn count() -> usize {
        COUNT.with(|slot| {
            slot.borrow()
                .as_ref()
                .map_or(0, |count| count.load(Ordering::Relaxed))
        })
    }
}

/// A packed bin with the digest and the decoded index of its bytes.
struct EncodedBin {
    bytes: Vec<u8>,
    digest: Digest,
    index: Vec<BinIndexEntry>,
}

impl EncodedBin {
    /// Reads the digest and mapping extents from the encoded bytes.
    fn new(bytes: Vec<u8>) -> Result<Self, PublishError> {
        let digest = *GrainId::of(&bytes).digest();
        // Only the bin's decoded index supplies mapping extents.
        let index = binfmt::decode_bin(&bytes).map_err(decode_err("freshly encoded bin"))?;
        Ok(Self {
            bytes,
            digest,
            index,
        })
    }
}

/// Compresses a verified grain and measures it for the bin planner.
fn pack_frame(
    codec: &mut GrainCodec,
    id: GrainId,
    bytes: &[u8],
) -> Result<(Compressed, FramePlan), PublishError> {
    let unpacked_len =
        u32::try_from(bytes.len()).map_err(|_| PublishError::FrameTooLong { len: bytes.len() })?;
    let frame = codec.compress_grain(bytes)?;
    let comp_len =
        u32::try_from(frame.len()).map_err(|_| PublishError::FrameTooLong { len: frame.len() })?;
    Ok((
        Compressed {
            frame: PackedFrame { id, frame },
            #[cfg(test)]
            _counted: kept::Counted::new(),
        },
        FramePlan {
            comp_len,
            unpacked_len,
        },
    ))
}

/// Refuses the first missing object, yielding after each batch of 64 checks.
///
/// # Cancellation safety
/// The scan checks presence only and makes no changes.
async fn check_presence(
    store: &(impl GrainSource + ?Sized),
    novel: &[GrainId],
) -> Result<(), PublishError> {
    const CHECKS_PER_TURN: usize = 64;
    for batch in novel.chunks(CHECKS_PER_TURN) {
        if let Some(id) = batch.iter().find(|id| !store.has(id)) {
            return Err(PublishError::MissingObject { id: *id });
        }
        if batch.len() == CHECKS_PER_TURN {
            tokio::task::yield_now().await;
        }
    }
    Ok(())
}

/// Reads an object and checks that its content has its ID.
fn read_object(store: &(impl GrainSource + ?Sized), id: &GrainId) -> Result<Vec<u8>, PublishError> {
    let bytes = store.get(id)?;
    if GrainId::of(&bytes) != *id {
        return Err(PublishError::CorruptMeta { id: *id });
    }
    Ok(bytes)
}

impl Packing {
    /// Verifies novel objects and packs the pieces that still need a PUT.
    fn build(
        store: &(impl GrainSource + ?Sized),
        pieces: &[GrainId],
        order: &Order,
        may_repack: bool,
    ) -> Result<Self, PublishError> {
        let mut codec = GrainCodec::new()?;
        let mut frames = Vec::with_capacity(pieces.len());
        let mut lengths = Vec::with_capacity(pieces.len());
        let mut verified = Vec::new();
        let mut novel_bytes = 0u64;
        // Remembered entries still count against this base's novelty.
        let remembered = order
            .accepted
            .iter()
            .flat_map(|(_, entries)| entries.iter().map(|entry| (&entry.id, true)));
        for (id, accepted) in remembered.chain(pieces.iter().map(|id| (id, false))) {
            let bytes = read_object(store, id)?;
            novel_bytes = novel_bytes.saturating_add(bytes.len() as u64);
            if accepted {
                if may_repack {
                    verified.push((*id, bytes));
                }
                continue;
            }
            let (frame, length) = pack_frame(&mut codec, *id, &bytes)?;
            frames.push(frame);
            lengths.push(length);
        }
        let plans = if order.small {
            let mut plans = order.intact.clone();
            let intact_end = plans.last().map_or(0, |plan| plan.end);
            for range in [intact_end..order.old_end, order.old_end..lengths.len()] {
                let group = lengths.get(range.clone()).ok_or(PublishError::BadPlan)?;
                plans.extend(
                    binfmt::plan_retry_bins(group)?
                        .into_iter()
                        .map(|plan| range.start + plan.start..range.start + plan.end),
                );
            }
            plans
        } else {
            binfmt::plan_bins(&lengths)?
        };
        Ok(Self {
            frames,
            lengths,
            remembered: verified,
            plans,
            novel_bytes,
        })
    }

    /// Plans normal bins in novelty order using the first plan's verified objects.
    fn repack(mut self, novel: &[GrainId]) -> Result<Self, PublishError> {
        let mut packed: BTreeMap<_, _> = std::mem::take(&mut self.frames)
            .into_iter()
            .zip(std::mem::take(&mut self.lengths))
            .map(|(frame, length)| (frame.frame.id, (frame, length)))
            .collect();
        if !self.remembered.is_empty() {
            let mut codec = GrainCodec::new()?;
            for (id, bytes) in self.remembered.drain(..) {
                packed.insert(id, pack_frame(&mut codec, id, &bytes)?);
            }
        }
        for id in novel {
            let (frame, length) = packed.remove(id).ok_or(PublishError::BadPlan)?;
            self.frames.push(frame);
            self.lengths.push(length);
        }
        self.plans = binfmt::plan_bins(&self.lengths)?;
        Ok(self)
    }

    /// Replans unsent frames after a progress write failed.
    fn retry_remaining(
        &mut self,
        next: usize,
        bins: usize,
        check_readers: &impl Fn(usize) -> Result<(), PublishError>,
    ) -> Result<(), PublishError> {
        let start = self.plans.get(next).ok_or(PublishError::BadPlan)?.start;
        let remaining = self.lengths.get(start..).ok_or(PublishError::BadPlan)?;
        let small = binfmt::plan_retry_bins(remaining)?;
        let count = bins.saturating_add(small.len());
        // The normal plan already passed admission. Keep it if the
        // smaller plan would exceed the table or reader budget.
        if count <= BIN_TABLE_MAX_BINS as usize && check_readers(count).is_ok() {
            self.plans.truncate(next);
            self.plans.extend(
                small
                    .into_iter()
                    .map(|plan| start + plan.start..start + plan.end),
            );
        }
        Ok(())
    }

    fn group(&self, plan: &Range<usize>) -> Result<&[Compressed], PublishError> {
        self.frames.get(plan.clone()).ok_or(PublishError::BadPlan)
    }

    /// Encodes the frames covered by this bin's plan.
    fn encode(&self, plan: &Range<usize>) -> Result<Vec<u8>, PublishError> {
        Ok(binfmt::encode_bin(self.group(plan)?)?)
    }
}

pub(super) struct Uploaded {
    pub(super) bins: Vec<Digest>,
    pub(super) entries: Vec<ShardEntry>,
    pub(super) novel_bytes: u64,
    pub(super) planned: u64,
    pub(super) stored: u64,
    pub(super) stored_bytes: u64,
}

/// Registers a bin digest and returns its first ordinal in the table.
fn register_bin(
    bins: &mut Vec<Digest>,
    ordinals: &mut BTreeMap<Digest, u32>,
    digest: Digest,
) -> Result<u32, PublishError> {
    match ordinals.entry(digest) {
        std::collections::btree_map::Entry::Occupied(entry) => Ok(*entry.get()),
        std::collections::btree_map::Entry::Vacant(entry) => {
            let at = u32::try_from(bins.len()).map_err(|_| PublishError::BadPlan)?;
            entry.insert(at);
            bins.push(digest);
            Ok(at)
        }
    }
}

/// Gives each digest of a table its first ordinal.
fn first_ordinals(bins: &[Digest]) -> Result<BTreeMap<Digest, u32>, PublishError> {
    let mut ordinals = BTreeMap::new();
    for (i, &digest) in bins.iter().enumerate() {
        ordinals
            .entry(digest)
            .or_insert(u32::try_from(i).map_err(|_| PublishError::BadPlan)?);
    }
    Ok(ordinals)
}

/// Refuses a table with more bins than the format allows.
fn check_table(count: usize) -> Result<(), PublishError> {
    if count > BIN_TABLE_MAX_BINS as usize {
        return Err(EncodeBinmapError::TooManyBins { count }.into());
    }
    Ok(())
}

/// Adds an uploaded bin to the table and maps its objects to it.
fn accept_bin(
    bins: &mut Vec<Digest>,
    ordinals: &mut BTreeMap<Digest, u32>,
    entries: &mut Vec<ShardEntry>,
    digest: Digest,
    index: &[BinIndexEntry],
) -> Result<(), PublishError> {
    let ordinal = register_bin(bins, ordinals, digest)?;
    entries.extend(mappings(index, ordinal));
    Ok(())
}

/// Maps a bin's decoded index entries to shard entries at its table ordinal.
fn mappings(index: &[BinIndexEntry], ordinal: u32) -> impl Iterator<Item = ShardEntry> + '_ {
    index.iter().map(move |entry| ShardEntry {
        id: entry.id,
        bin_ordinal: ordinal,
        offset: entry.offset,
        comp_len: entry.comp_len,
    })
}

struct UploadPlan {
    bins: Vec<Digest>,
    ordinals: BTreeMap<Digest, u32>,
    entries: Vec<ShardEntry>,
    bin_count: usize,
}

impl UploadPlan {
    /// Resolves remembered mappings and checks the distinct bin count near the table limit.
    fn build(
        packing: &Packing,
        novel_count: usize,
        base_bins: &[Digest],
        order: &Order,
    ) -> Result<Self, PublishError> {
        let mut bins = base_bins.to_vec();
        let mut ordinals = first_ordinals(&bins)?;
        let mut entries = Vec::with_capacity(novel_count);
        for (digest, index) in &order.accepted {
            accept_bin(&mut bins, &mut ordinals, &mut entries, *digest, index)?;
        }
        let mut bin_count = bins.len().saturating_add(packing.plans.len());
        if bin_count > BIN_TABLE_MAX_BINS as usize {
            let mut unsent = BTreeSet::new();
            for plan in &packing.plans {
                let digest = *GrainId::of(&packing.encode(plan)?).digest();
                if !ordinals.contains_key(&digest) {
                    unsent.insert(digest);
                }
            }
            bin_count = bins.len().saturating_add(unsent.len());
            check_table(bin_count)?;
        }
        Ok(Self {
            bins,
            ordinals,
            entries,
            bin_count,
        })
    }
}

/// Packs and accepts the novel objects, using previous PUTs when the lane owns them.
///
/// # Cancellation safety
/// A dropped PUT leaves the in-memory retry target set when the lane tracks it.
/// Durable hints retain earlier confirmations and an in-flight or small flag
/// when the store can save progress.
#[expect(
    clippy::too_many_lines,
    reason = "one ordered flow keeps plan admission, PUT guards and confirmation together"
)]
async fn upload_bins<R: BinStore>(
    remote: &R,
    store: &(impl GrainSource + ?Sized),
    novel: &[GrainId],
    base_bins: &[Digest],
    UploadContext {
        access,
        check_put,
        progress,
        retry_small,
    }: UploadContext<'_>,
    check_readers: impl Fn(usize) -> Result<(), PublishError> + Send,
) -> Result<Uploaded, PublishError> {
    let access = access.filter(|_| progress.is_none());
    let mut saved = progress.and_then(UploadProgressStore::load);
    let retry_small = retry_small
        || saved.as_ref().is_some_and(UploadProgress::small)
        || progress.is_some() && saved.is_none();
    let mut order = Order::default();
    if let Some(access) = access {
        access(&mut |uploads| order = uploads.select(novel, None))?;
    } else if progress.is_some() {
        order = Uploads::default().select(novel, saved.as_ref());
        order.small = retry_small;
    }
    order.small |= retry_small;
    let tracked = access.is_some() || progress.is_some();
    let pieces = if tracked { &order.pieces } else { novel };
    // Each remaining piece can add at most one slot. Keep verified bytes for
    // remembered bins only when the upper bound exceeds the table limit.
    let may_repack = (order.small || !order.accepted.is_empty())
        && base_bins
            .len()
            .saturating_add(order.accepted.len())
            .saturating_add(pieces.len())
            > BIN_TABLE_MAX_BINS as usize;
    check_presence(store, novel).await?;
    let mut packing = Packing::build(store, pieces, &order, may_repack)?;
    let UploadPlan {
        mut bins,
        mut ordinals,
        mut entries,
        bin_count,
    } = match UploadPlan::build(&packing, novel.len(), base_bins, &order) {
        Err(PublishError::EncodeBinmap(EncodeBinmapError::TooManyBins { .. })) if may_repack => {
            // Small bins and remembered bins can need more slots than a fresh plan.
            order = Order::default();
            packing = packing.repack(novel)?;
            UploadPlan::build(&packing, novel.len(), base_bins, &order)?
        }
        other => other?,
    };
    packing.remembered.clear();
    check_readers(bin_count)?;
    if let Some(access) = access {
        Uploads::refresh(access, order, &packing)?;
    }
    let mut stored = 0u64;
    let mut stored_bytes = 0u64;
    let mut next = 0;
    while let Some(plan) = packing.plans.get(next) {
        let EncodedBin {
            bytes: bin,
            digest,
            index,
        } = EncodedBin::new(packing.encode(plan)?)?;
        let len = u32::try_from(bin.len()).map_err(|_| PublishError::BadPlan)?;
        if let Some((file, saved_progress)) = progress.zip(saved.as_mut())
            && !saved_progress.small()
        {
            if let Some(check_put) = check_put {
                check_put(bin.len())?;
            }
            if !saved_progress.large_upload_begins(file) {
                saved = None;
                packing.retry_remaining(next, bins.len(), &check_readers)?;
                continue;
            }
        }
        let mut small = false;
        if let Some(access) = access {
            access(&mut |uploads| small = std::mem::replace(&mut uploads.small, true))?;
        }
        // Saving either marker can delay the PUT past the caller's deadline.
        if let Some(check_put) = check_put
            && let Err(error) = check_put(bin.len())
        {
            // No PUT began. Restore the target if the lane is still ours.
            if let Some(access) = access {
                let _ = access(&mut |uploads| uploads.small = small);
            }
            return Err(error);
        }
        let new = remote.put_bin(&digest, bin).await?;
        accept_bin(&mut bins, &mut ordinals, &mut entries, digest, &index)?;
        next += 1;
        if let Some(access) = access {
            let mut index = Some(index);
            access(&mut |uploads| {
                if let Some(index) = index.take() {
                    uploads.accepted.push((digest, index));
                    let _ = uploads.pending.pop_front();
                    if uploads.pending.capacity() > uploads.pending.len().saturating_mul(2) {
                        uploads.pending.shrink_to_fit();
                    }
                    uploads.small = small;
                }
            })?;
        } else if let Some((file, saved_progress)) = progress.zip(saved.as_mut())
            && !saved_progress.bin_confirmed(file, ConfirmedBin { digest, len, index }, retry_small)
        {
            saved = None;
            if next < packing.plans.len() {
                packing.retry_remaining(next, bins.len(), &check_readers)?;
            }
        }
        if new {
            stored = stored.saturating_add(1);
            stored_bytes = stored_bytes.saturating_add(u64::from(len));
        }
    }
    Ok(Uploaded {
        bins,
        entries,
        novel_bytes: packing.novel_bytes,
        planned: packing.plans.len() as u64,
        stored,
        stored_bytes,
    })
}

/// Reads an object that passed the first check once more.
fn read_again(store: &(impl GrainSource + ?Sized), id: &GrainId) -> Result<Vec<u8>, PublishError> {
    read_object(store, id).map_err(|error| match error {
        PublishError::Source(GrainSourceError::Missing(_) | GrainSourceError::Corrupt(_))
        | PublishError::CorruptMeta { .. } => PublishError::LocalObjectChanged { id: *id },
        other => other,
    })
}

/// The compressed objects of the bin that is being filled.
#[derive(Default)]
struct OpenFrames {
    bin: OpenBin,
    frames: Vec<Compressed>,
}

/// Reads, checks and compresses objects for one bin after the other, by the
/// rules of [`binfmt::plan_bins`].
struct BinPacker<'a, S: ?Sized> {
    store: &'a S,
    rest: std::slice::Iter<'a, GrainId>,
    codec: GrainCodec,
    /// The object that did not fit into the bin before.
    next: Option<(GrainId, Vec<u8>)>,
}

impl<'a, S: GrainSource + ?Sized> BinPacker<'a, S> {
    fn new(store: &'a S, novel: &'a [GrainId]) -> Result<Self, PublishError> {
        Ok(Self {
            store,
            rest: novel.iter(),
            codec: GrainCodec::new()?,
            next: None,
        })
    }

    /// Packs the next bin, or returns `None` after the last object.
    ///
    /// A bin can take longer than the server waits for an answer on an idle
    /// connection. So other tasks get a turn after each object.
    async fn next_bin(&mut self) -> Result<Option<OpenFrames>, PublishError> {
        let mut open = OpenFrames::default();
        while !open.bin.is_full() {
            let (id, bytes) = match self.next.take() {
                Some(next) => next,
                None => match self.rest.next() {
                    Some(id) => (*id, read_again(self.store, id)?),
                    None => break,
                },
            };
            if !open.bin.fits(bytes.len() as u64) {
                self.next = Some((id, bytes));
                break;
            }
            let (frame, plan) = pack_frame(&mut self.codec, id, &bytes)?;
            open.bin.add(plan);
            open.frames.push(frame);
            tokio::task::yield_now().await;
        }
        Ok((!open.frames.is_empty()).then_some(open))
    }
}

/// Packs and uploads the novel objects with the compressed objects of one bin
/// in memory.
///
/// The first pass checks every object, so one that is missing or damaged stops
/// the publication before its first upload. The second pass checks the bytes
/// that it packs once more, because an object can change in between. All
/// objects of a bin are checked before its upload starts.
///
/// The bins are those of [`binfmt::plan_bins`] for these objects in this
/// order. So a later run with the same parent version, the same new objects
/// and the same way of packing makes the same bins, and finds the ones that
/// this run has uploaded.
///
/// # Cancellation safety
/// A dropped call can leave uploaded bins, which no version names.
async fn upload_bin_by_bin<R: BinStore>(
    remote: &R,
    store: &(impl GrainSource + ?Sized),
    novel: &[GrainId],
    base_bins: &[Digest],
    check_readers: impl Fn(usize) -> Result<(), PublishError> + Send,
) -> Result<Uploaded, PublishError> {
    check_presence(store, novel).await?;
    let mut novel_bytes = 0u64;
    let mut most_packed = 0u64;
    for id in novel {
        let len = read_object(store, id)?.len();
        novel_bytes = novel_bytes.saturating_add(len as u64);
        most_packed = most_packed.saturating_add(GrainCodec::max_frame_len(len)? as u64);
        tokio::task::yield_now().await;
    }
    let mut bins = base_bins.to_vec();
    let mut ordinals = first_ordinals(&bins)?;
    // Both limits accept fewer bins if they accept more. So the upper bound can
    // accept a version, but only the exact number may refuse one.
    let most_bins = binfmt::max_planned_bins(novel.len() as u64, most_packed, novel_bytes);
    let most_bins = bins
        .len()
        .saturating_add(usize::try_from(most_bins).unwrap_or(usize::MAX));
    if most_bins > BIN_TABLE_MAX_BINS as usize || check_readers(most_bins).is_err() {
        // A planned bin can be in the table already, which only its bytes tell.
        let mut unsent = BTreeSet::new();
        let mut packer = BinPacker::new(store, novel)?;
        while let Some(open) = packer.next_bin().await? {
            let bytes = binfmt::encode_bin(&open.frames)?;
            drop(open);
            let digest = *GrainId::of(&bytes).digest();
            if !ordinals.contains_key(&digest) {
                unsent.insert(digest);
            }
        }
        let count = bins.len().saturating_add(unsent.len());
        check_table(count)?;
        check_readers(count)?;
    }

    let mut entries = Vec::with_capacity(novel.len());
    let mut planned = 0u64;
    let mut stored = 0u64;
    let mut stored_bytes = 0u64;
    let mut packer = BinPacker::new(store, novel)?;
    while let Some(open) = packer.next_bin().await? {
        let bytes = binfmt::encode_bin(&open.frames)?;
        // While the upload is awaited, only the encoded bin stays in memory,
        // and the next object if it was read to see that it does not fit.
        drop(open);
        let EncodedBin {
            bytes,
            digest,
            index,
        } = EncodedBin::new(bytes)?;
        let len = bytes.len() as u64;
        let new = remote.put_bin(&digest, bytes).await?;
        accept_bin(&mut bins, &mut ordinals, &mut entries, digest, &index)?;
        planned = planned.saturating_add(1);
        if new {
            stored = stored.saturating_add(1);
            stored_bytes = stored_bytes.saturating_add(len);
        }
    }
    Ok(Uploaded {
        bins,
        entries,
        novel_bytes,
        planned,
        stored,
        stored_bytes,
    })
}

#[cfg(test)]
mod tests;
