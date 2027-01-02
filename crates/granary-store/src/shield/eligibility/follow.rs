// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Resource accounting for the followed release's content walk.

use super::{SignedRoot, Source, VerificationArtifact, VerificationError, row_steps};
use crate::bounds::META_MAX_BYTES;
use crate::codec::decompress_frame_into;
use crate::shield::policy::CheckControl;
use crate::shield::{Budget, Charge, FrameProofs, Key, ReleaseCheckLimits, Verification};
use granary_core::binfmt::decode_frame_header;
use granary_core::binstore::BinStore;
use granary_core::encoding::DecodeError;
use granary_core::hash::{GrainId, HashAlgorithm};
use granary_core::manifest::tree::TREE_CURSOR_BYTES_PER_STEP;
use granary_core::manifest::{
    DEPTH_MAX, DIR_INTERIOR_MAX_CHILDREN, DIR_LEAF_MAX_ENTRIES, DirEntry, FILE_INLINE_MAX_REFS,
    GRAINLIST_INDEX_MAX_CHILDREN, GrainListIndexChild, GrainRef, InteriorChild,
    MANIFEST_NODE_MAX_BYTES,
    name::{NAME_MAX, SYMLINK_TARGET_MAX},
};
use granary_core::rootstore::RootStoreError;
use std::future::Future;
use std::sync::Arc;
use zstd::zstd_safe::DCtx;

// zstd 1.5.7's ZSTD_estimateDCtxSize is sizeof(ZSTD_DCtx). The safe
// wrapper provides only the live context's sizeof. Bound the fixed
// tables and workspace in zstd_decompress_internal.h by 256 KiB.
// One-shot ZSTD_decompressDCtx uses the caller's output as its history
// window and has no streaming inBuff/outBuff or loaded dictionary.
const DECODER_BYTES: u64 = 256 * 1024;
const READ_DIAGNOSTIC_BYTES: usize = 1024;
const CONVERSION_CHECK_ROWS: usize = 256;

/// Bounds Rust 1.97 B-tree storage by two full internal nodes per inserted
/// row, including split/root headroom (11 rows, 12 edges, header/padding).
pub(super) const fn map_row_bytes(row: usize) -> usize {
    2 * (11 * row + 16 * size_of::<usize>())
}

pub(super) struct FollowWalk<'a> {
    control: &'a CheckControl<'a>,
    budget: &'a Arc<Budget>,
    decoder: Option<(DCtx<'static>, Charge)>,
    #[cfg(test)]
    decoders_created: u32,
    extents: Charge,
    lengths: Charge,
    cursor: Charge,
}

/// Checks content starting with the two object IDs of an authenticated root.
///
/// # Cancellation safety
/// Dropping the future discards the walk, decoder and all temporary reservations.
pub(in crate::shield) async fn verify_content<B: BinStore>(
    store: &B,
    volume: &str,
    root: &Arc<SignedRoot>,
    limits: ReleaseCheckLimits,
    budget: &Arc<Budget>,
    control: &CheckControl<'_>,
) -> Result<Verification, VerificationError> {
    let mut source = Source::new(store, limits.content_work);
    source.follow = Some(FollowWalk::new(control, budget)?);
    source.walk(volume, root.index, root.manifest).await?;
    control.check()?;
    let (frames, _table) = source.into_sorted_frames()?;
    let _name = budget
        .try_reserve(volume.len() as u64)
        .ok_or(VerificationError::MemoryExhausted)?;
    control.check()?;
    Ok(Verification {
        frames: FrameProofs::Sorted(frames),
        release: (volume.to_owned(), root.seq, root.hash),
        signed_root: Some(Arc::clone(root)),
        refill_attempts: limits.refill_attempts,
        #[cfg(test)]
        raw: false,
    })
}

impl<'a> FollowWalk<'a> {
    /// Creates separate reservations for the three containers with walk lifetime.
    fn new(
        control: &'a CheckControl<'a>,
        budget: &'a Arc<Budget>,
    ) -> Result<Self, VerificationError> {
        let account = || {
            budget
                .try_reserve(0)
                .ok_or(VerificationError::MemoryExhausted)
        };
        Ok(Self {
            control,
            budget,
            decoder: None,
            #[cfg(test)]
            decoders_created: 0,
            extents: account()?,
            lengths: account()?,
            cursor: account()?,
        })
    }

    /// Checks the contents deadline and whether the caller is still waiting.
    pub(super) fn check(&self) -> Result<(), VerificationError> {
        self.control.check()
    }

    /// Releases the walk's cursor and decoder reservations after traversal.
    pub(super) fn finish_cursor(&mut self) {
        self.cursor.shrink_to(0);
        self.decoder = None;
    }

    /// Covers decoded and encoded nodes on the directory and spill paths.
    pub(super) fn reserve_cursor_decode(&self) -> Result<Charge, VerificationError> {
        // A directory path can hold DEPTH_MAX interiors and one leaf.
        // Each interior child has a name allocation, and each leaf entry
        // can hold a name and either a symlink target or inline grain refs.
        // The 3x charges include wire bytes, exact decoded rows and copies.
        const DIR_INTERIOR: usize =
            DIR_INTERIOR_MAX_CHILDREN as usize * (size_of::<InteriorChild>() + NAME_MAX);
        const DIR_LEAF: usize = DIR_LEAF_MAX_ENTRIES as usize
            * (size_of::<DirEntry>()
                + NAME_MAX
                + SYMLINK_TARGET_MAX
                + FILE_INLINE_MAX_REFS as usize * size_of::<GrainRef>());
        // The largest spill row vector is an index. Each level can hold
        // its wire bytes plus the exact-capacity vector. 64 KiB per frame
        // covers boxed futures and the directory separators.
        const SPILL: usize = MANIFEST_NODE_MAX_BYTES as usize
            + GRAINLIST_INDEX_MAX_CHILDREN as usize * size_of::<GrainListIndexChild>();
        const BYTES: u64 =
            (DEPTH_MAX as usize * (3 * DIR_INTERIOR + SPILL + 2 * 65_536) + 3 * DIR_LEAF) as u64;
        self.budget
            .try_reserve(BYTES)
            .ok_or(VerificationError::MemoryExhausted)
    }

    /// Covers persistent cursor growth before the current visit or edge.
    pub(super) fn reserve_steps(&mut self, steps: u64) -> Result<(), VerificationError> {
        self.control.check()?;
        self.cursor
            .try_grow(steps.saturating_mul(TREE_CURSOR_BYTES_PER_STEP))
            .ok_or(VerificationError::MemoryExhausted)
    }

    /// Covers the map nodes needed by a validated shard.
    pub(super) fn reserve_extents(&mut self, rows: usize) -> Result<(), VerificationError> {
        let row = map_row_bytes(size_of::<GrainId>() + size_of::<Key>()) as u64;
        self.extents
            .try_grow((rows as u64).saturating_mul(row))
            .ok_or(VerificationError::MemoryExhausted)
    }

    /// Covers one new manifest length claim.
    pub(super) fn reserve_length(&mut self) -> Result<(), VerificationError> {
        let row = map_row_bytes(size_of::<GrainId>() + size_of::<Option<u32>>());
        self.lengths
            .try_grow(row as u64)
            .ok_or(VerificationError::MemoryExhausted)
    }

    /// Gets the walk's bulk decoder, allocating it on the first node only.
    fn decoder(&mut self) -> Result<&mut DCtx<'static>, VerificationError> {
        if self.decoder.is_none() {
            let charge = self
                .budget
                .try_reserve(DECODER_BYTES)
                .ok_or(VerificationError::UnauthenticatedRead)?;
            let decoder = DCtx::try_create().ok_or(VerificationError::UnauthenticatedRead)?;
            self.decoder = Some((decoder, charge));
            #[cfg(test)]
            {
                self.decoders_created += 1;
            }
        }
        self.decoder
            .as_mut()
            .map(|(decoder, _)| decoder)
            .ok_or(VerificationError::UnauthenticatedRead)
    }

    /// Charges the capped read buffer and the diagnostic the check can retain.
    ///
    /// # Cancellation safety
    /// Dropping the future discards the read and its reservation.
    async fn read(
        &self,
        cap: u64,
        artifact: VerificationArtifact,
        read: impl Future<Output = Result<Vec<u8>, RootStoreError>>,
    ) -> Result<(Vec<u8>, Charge), VerificationError> {
        // Vec<u8> can grow to twice the transfer cap. The old buffer can
        // overlap allocation of the new one, or the final shrink to length.
        // Reserve the bounded diagnostic too. The original adapter string
        // is an origin implementation buffer until it is clipped here.
        let mut charge = self
            .budget
            .try_reserve(
                cap.saturating_mul(3)
                    .saturating_add(READ_DIAGNOSTIC_BYTES as u64),
            )
            .ok_or(VerificationError::UnauthenticatedRead)?;
        let bytes = self
            .control
            .read(read)
            .await
            .map_err(before_hash)?
            .map_err(|source| VerificationError::ArtifactRead {
                artifact,
                source: bound_read_error(source),
            })?;
        charge.shrink_to(bytes.capacity() as u64);
        self.control.check().map_err(before_hash)?;
        Ok((bytes, charge))
    }
}

/// Bounds the owned diagnostic of a followed read while preserving its error variant.
fn bound_read_error(mut error: RootStoreError) -> RootStoreError {
    let text = match &mut error {
        RootStoreError::Backend(text)
        | RootStoreError::PeerRefused(text)
        | RootStoreError::HandshakeRefused(text)
        | RootStoreError::Transport { message: text, .. }
        | RootStoreError::InvalidVolume { reason: text }
        | RootStoreError::RefusedResponse { reason: text, .. } => Some(text),
        RootStoreError::UnexpectedStatus { token, .. } => token.as_mut(),
        RootStoreError::AlreadyExists
        | RootStoreError::Precondition
        | RootStoreError::NotFound
        | RootStoreError::RangeOverflow
        | RootStoreError::Unavailable { .. }
        | RootStoreError::Elapsed { .. } => None,
    };
    if let Some(text) = text
        && text.capacity() > READ_DIAGNOSTIC_BYTES
    {
        let (prefix, _) = text.split_at(text.floor_char_boundary(READ_DIAGNOSTIC_BYTES));
        *text = prefix.to_owned();
    }
    error
}

/// Preserves interruption while classifying limits before authentication as reads.
fn before_hash(error: VerificationError) -> VerificationError {
    match error {
        VerificationError::Interrupted => error,
        _ => VerificationError::UnauthenticatedRead,
    }
}

type FrameRow = (Key, Option<GrainRef>);

/// Restores max-heap order below a parent whose child subtrees are heaps.
fn sift_frame_down(frames: &mut [FrameRow], mut parent: usize) {
    while parent < frames.len() / 2 {
        // Only internal nodes are visited, so the left child is in range.
        let left = 2 * parent + 1;
        let right = left + 1;
        let Some(&(left_key, _)) = frames.get(left) else {
            return;
        };
        let (child, key) = match frames.get(right) {
            Some(&(right_key, _)) if right_key > left_key => (right, right_key),
            _ => (left, left_key),
        };
        if frames.get(parent).is_none_or(|(place, _)| *place >= key) {
            return;
        }
        frames.swap(parent, child);
        parent = child;
    }
}

/// Sorts one slice by place, checking control between batches of heap operations.
fn sort_frames(frames: &mut [FrameRow], follow: &FollowWalk<'_>) -> Result<(), VerificationError> {
    // Each sift visits at most one path from a node to a leaf. Both phases
    // stop between batches of bounded sifts and need no auxiliary vector.
    for (row, parent) in (0..frames.len() / 2).rev().enumerate() {
        if row.is_multiple_of(CONVERSION_CHECK_ROWS) {
            #[cfg(test)]
            tests::run_test_hook(tests::ConversionPhase::Heapify, row);
            follow.check()?;
        }
        sift_frame_down(frames, parent);
    }
    for (row, end) in (1..frames.len()).rev().enumerate() {
        if row.is_multiple_of(CONVERSION_CHECK_ROWS) {
            #[cfg(test)]
            tests::run_test_hook(tests::ConversionPhase::Sort, row);
            follow.check()?;
        }
        frames.swap(0, end);
        if let Some(heap) = frames.get_mut(..end) {
            sift_frame_down(heap, 0);
        }
    }
    Ok(())
}

impl<B: BinStore> Source<'_, B> {
    /// Verifies stored metadata before charging decoded rows or interpreting them.
    ///
    /// # Cancellation safety
    /// Dropping the future frees the read and decode reservations.
    pub(super) async fn follow_meta<T>(
        &mut self,
        id: GrainId,
        header: usize,
        row: usize,
        decoded_row: usize,
        decode: impl FnOnce(&[u8]) -> Result<T, DecodeError>,
        read: impl Future<Output = Result<Vec<u8>, RootStoreError>>,
    ) -> Result<(T, Option<Charge>), VerificationError> {
        let follow = self.follow.as_ref().ok_or(VerificationError::Interrupted)?;
        let (bytes, _read) = follow
            .read(
                META_MAX_BYTES,
                VerificationArtifact::BinmapMetadata(id),
                read,
            )
            .await?;
        if GrainId::of(&bytes) != id {
            return Err(VerificationError::MetadataHashMismatch { id });
        }
        follow.check()?;
        let rows = row_steps(&bytes, header, row);
        let budget = follow.budget;
        self.spend(rows)?;
        // The strict decoders allocate exact-capacity vectors after checking
        // the row count against the received length. The table decoder also
        // builds a temporary B-tree set, included in decoded_row.
        let charge = budget
            .try_reserve(rows.saturating_mul(decoded_row as u64))
            .ok_or(VerificationError::MemoryExhausted)?;
        Ok((
            decode(&bytes).map_err(VerificationError::Metadata)?,
            Some(charge),
        ))
    }

    /// Reads, decompresses and hashes a node before the cursor interprets it.
    ///
    /// # Cancellation safety
    /// Dropping a node read releases the reserved frame buffer.
    pub(super) async fn follow_node(
        &mut self,
        id: GrainId,
        key: Key,
    ) -> Result<Vec<u8>, VerificationError> {
        let follow = self.follow.as_mut().ok_or(VerificationError::Interrupted)?;
        let artifact = VerificationArtifact::ManifestBin(GrainId::from_parts(
            HashAlgorithm::Blake3,
            key.digest,
        ));
        let (frame, _read) = follow
            .read(
                u64::from(key.len),
                artifact,
                self.store.get_bin_range(&key.digest, key.offset, key.len),
            )
            .await?;
        if u32::try_from(frame.len()) != Ok(key.len) {
            return Err(VerificationError::UnauthenticatedRead);
        }
        let header =
            decode_frame_header(&frame).map_err(|_| VerificationError::UnauthenticatedRead)?;
        if header.unpacked_len > MANIFEST_NODE_MAX_BYTES {
            return Err(VerificationError::UnauthenticatedRead);
        }
        let context = follow.decoder()?;
        // The cursor's fixed decode reserve covers this vector across awaits.
        let mut bytes = Vec::with_capacity(header.unpacked_len as usize);
        let decoded = decompress_frame_into(&frame, &mut bytes, |payload, out| {
            context.decompress(out, payload).ok()
        })
        .map_err(|_| VerificationError::UnauthenticatedRead)?;
        if GrainId::of(decoded) != id {
            return Err(VerificationError::UnauthenticatedRead);
        }
        follow.check()?;
        self.record(GrainRef {
            id,
            unpacked_len: header.unpacked_len,
        })?;
        Ok(bytes)
    }

    /// Builds one sorted proof vector and discards every conflicting place.
    pub(super) fn into_sorted_frames(self) -> Result<(Vec<FrameRow>, Charge), VerificationError> {
        let follow = self.follow.ok_or(VerificationError::Interrupted)?;
        let len = self.extents.len();
        // Both maps stay charged through this allocation and the join.
        let charge = follow
            .budget
            .try_reserve((len as u64).saturating_mul(size_of::<FrameRow>() as u64))
            .ok_or(VerificationError::MemoryExhausted)?;
        follow.check()?;
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(len)
            .map_err(|_| VerificationError::MemoryExhausted)?;
        for (row, (id, place)) in self.extents.into_iter().enumerate() {
            if row.is_multiple_of(CONVERSION_CHECK_ROWS) {
                #[cfg(test)]
                tests::run_test_hook(tests::ConversionPhase::Join, row);
                follow.check()?;
            }
            let grain = self
                .lengths
                .get(&id)
                .copied()
                .flatten()
                .map(|unpacked_len| GrainRef { id, unpacked_len });
            // An unreferenced grain is still an extent claim.
            frames.push((place, grain));
        }
        follow.check()?;
        sort_frames(&mut frames, &follow)?;
        follow.check()?;
        let mut read = 0;
        let mut kept = 0;
        while let Some(&(place, grain)) = frames.get(read) {
            let start = read;
            loop {
                if read.is_multiple_of(CONVERSION_CHECK_ROWS) {
                    #[cfg(test)]
                    tests::run_test_hook(tests::ConversionPhase::Compact, read);
                    follow.check()?;
                }
                read += 1;
                if frames.get(read).is_none_or(|(next, _)| *next != place) {
                    break;
                }
            }
            if read == start + 1
                && grain.is_some()
                && let Some(slot) = frames.get_mut(kept)
            {
                *slot = (place, grain);
                kept += 1;
            }
        }
        frames.truncate(kept);
        Ok((frames, charge))
    }
}

#[cfg(test)]
mod tests;
