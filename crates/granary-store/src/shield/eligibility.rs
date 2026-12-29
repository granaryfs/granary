// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Join a signed release's binmap with the lengths proved by its manifest.
//! Only a complete walk can produce a verification policy.

use std::collections::BTreeMap;
use std::fmt;

use granary_core::binfmt::decode_frame_header;
use granary_core::binmap::{
    BINMAP_FIXED_HEADER_LEN, BINMAP_INDEX_FIXED_HEADER_LEN, SHARD_ENTRY_LEN, ShardEntry,
    decode_bin_table, decode_binmap_index, decode_shard, validate_ordinals, validate_routing,
};
use granary_core::binstore::BinStore;
use granary_core::encoding::DecodeError;
use granary_core::hash::{DIGEST_LEN, GRAIN_ID_BINARY_LEN, GrainId, HashAlgorithm};
use granary_core::manifest::{
    GrainRef, MANIFEST_NODE_MAX_BYTES, Step, TreeCursor, TreeSource, ValidateError,
};
use granary_core::root::RootDoc;
use granary_core::rootstore::{RootStore, RootStoreError};

use super::{Charge, FrameProofs, Key, ShieldBuilder, ShieldedStore, Verification};

#[cfg(feature = "backend")]
mod follow;
use crate::codec::{CodecError, GrainCodec};
use crate::crypto::{HeadError, TrustedKeys, check_head};
#[cfg(feature = "backend")]
use follow::FollowWalk;
#[cfg(feature = "backend")]
pub(super) use follow::verify_content;

/// The identity, content IDs and stored bytes of an authenticated root.
#[derive(Debug)]
pub(super) struct SignedRoot {
    pub(super) seq: u64,
    pub(super) hash: GrainId,
    pub(super) index: GrainId,
    pub(super) manifest: GrainId,
    #[cfg(feature = "backend")]
    pub(super) bytes: Vec<u8>,
}

impl SignedRoot {
    /// Binds a verified document to the exact bytes authenticated by its caller.
    pub(super) fn new(doc: &RootDoc, bytes: Vec<u8>) -> Self {
        let hash = GrainId::of(&bytes);
        #[cfg(not(feature = "backend"))]
        drop(bytes);
        Self {
            seq: doc.seq,
            hash,
            index: doc.binmap_index,
            manifest: doc.manifest_root,
            #[cfg(feature = "backend")]
            bytes,
        }
    }
}

/// An artifact read during shield release verification.
#[derive(Debug)]
pub enum VerificationArtifact {
    /// A binmap index, bin table, or shard.
    BinmapMetadata(GrainId),
    /// A bin containing a manifest node.
    ManifestBin(GrainId),
}

impl fmt::Display for VerificationArtifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BinmapMetadata(id) => write!(f, "binmap metadata {id}"),
            Self::ManifestBin(id) => write!(f, "manifest bin {id}"),
        }
    }
}

/// A release could not be authenticated or traversed within the supplied limit.
#[derive(Debug)]
pub enum VerificationError {
    /// The requested release has no root.
    MissingRoot,
    /// The root failed its identity or signature check.
    Root(HeadError),
    /// The authenticated root bytes did not match the caller's pin.
    RootHashMismatch {
        expected: GrainId,
        verified: GrainId,
    },
    /// A root read failed, or an unpinned verification could not read metadata or a manifest bin.
    Store(RootStoreError),
    /// A metadata or manifest bin read failed during pinned verification.
    ArtifactRead {
        artifact: VerificationArtifact,
        source: RootStoreError,
    },
    /// A binmap object or its references are invalid.
    Metadata(DecodeError),
    /// A binmap object does not hash to the requested id.
    MetadataHashMismatch { id: GrainId },
    /// The manifest is incomplete or inconsistent.
    Walk(ValidateError),
    /// The codec was unavailable during the manifest walk.
    Codec(CodecError),
    /// The next read or validation step exceeds the work limit.
    WorkExhausted,
    /// The following check cannot reserve more memory for authenticated data.
    #[cfg(feature = "backend")]
    MemoryExhausted,
    /// A read, decode or resource check failed before authentication of an object.
    #[cfg(feature = "backend")]
    UnauthenticatedRead,
    /// The following check was cancelled.
    #[cfg(feature = "backend")]
    Interrupted,
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRoot => f.write_str("missing release root"),
            Self::Root(e) => write!(f, "release root: {e}"),
            Self::RootHashMismatch { expected, verified } => {
                write!(f, "expected {expected}, verified {verified}")
            }
            Self::Store(e) => write!(f, "store: {e}"),
            Self::ArtifactRead { artifact, source } => write!(f, "{artifact}: store: {source}"),
            Self::Metadata(e) => write!(f, "binmap: {e}"),
            Self::MetadataHashMismatch { id } => write!(f, "metadata hash mismatch for {id}"),
            Self::Walk(e) => write!(f, "manifest: {e}"),
            Self::Codec(e) => write!(f, "codec: {e}"),
            Self::WorkExhausted => f.write_str("verification work exhausted"),
            #[cfg(feature = "backend")]
            Self::MemoryExhausted => f.write_str("verification memory exhausted"),
            #[cfg(feature = "backend")]
            Self::UnauthenticatedRead => f.write_str("object could not be read and authenticated"),
            #[cfg(feature = "backend")]
            Self::Interrupted => f.write_str("verification interrupted"),
        }
    }
}

impl std::error::Error for VerificationError {}

fn new_codec() -> Result<GrainCodec, CodecError> {
    // Tests inject codec construction failure here to cover both manifest walks and fills.
    #[cfg(test)]
    if tests::FAIL_NEXT_CODEC.replace(false) {
        return Err(CodecError::Zstd(std::io::Error::other(
            "injected codec failure",
        )));
    }
    GrainCodec::new()
}

impl<B: BinStore + RootStore> ShieldBuilder<B> {
    /// Share only exact frames of the signed release at `(volume, seq)`.
    /// The caller selects the sequence and trusted keys. This checks the
    /// signed head, without establishing freshness or ancestry.
    ///
    /// `max_work` charges one unit per binmap object read, shard ID, bin
    /// digest, shard entry and file reference, plus manifest cursor work.
    /// Construction uses memory proportional to the map and walk,
    /// separately from the read-time memory ceiling.
    /// Run construction and verified reads on workers suitable for codec
    /// and hash work. The store does not own an executor.
    ///
    /// A rejected frame allows up to `refill_attempts` additional reads.
    /// An unavailable codec skips retries. In either case, if verification
    /// cannot succeed, the leader receives the last origin response and
    /// waiters read independently. Clients still need to verify the bytes.
    ///
    /// # Errors
    /// Returns [`VerificationError`] on a missing or invalid signed root,
    /// unreadable or inconsistent metadata, an incomplete or inconsistent
    /// manifest walk, an unavailable codec, or exhausted work. Root, metadata,
    /// and manifest-bin read failures return [`VerificationError::Store`].
    ///
    /// # Cancellation safety
    /// Dropping the future discards the partial walk and the builder.
    pub async fn build_verified(
        self,
        volume: &str,
        seq: u64,
        keys: &TrustedKeys,
        max_work: u64,
        refill_attempts: u8,
    ) -> Result<ShieldedStore<B>, VerificationError> {
        verify_release(
            &self.inner,
            volume,
            seq,
            keys,
            None,
            max_work,
            refill_attempts,
        )
        .await
        .map(|(proof, _)| self.finish_verified(proof))
        .map_err(|error| match error {
            VerificationError::ArtifactRead { source, .. } => VerificationError::Store(source),
            other => other,
        })
    }

    /// Like [`Self::build_verified`], with a required hash of the signed root
    /// as received. The pin is checked after authentication and before reading
    /// release metadata.
    ///
    /// # Errors
    /// Returns [`VerificationError::RootHashMismatch`] for an authenticated
    /// root that differs from the pin, [`VerificationError::ArtifactRead`] for
    /// failed metadata or manifest-bin reads, or another verification error.
    ///
    /// # Cancellation safety
    /// Dropping the future discards the partial walk and the builder.
    pub async fn build_verified_pinned(
        self,
        volume: &str,
        seq: u64,
        keys: &TrustedKeys,
        expected_root: GrainId,
        max_work: u64,
        refill_attempts: u8,
    ) -> Result<ShieldedStore<B>, VerificationError> {
        let (proof, _) = verify_release(
            &self.inner,
            volume,
            seq,
            keys,
            Some(expected_root),
            max_work,
            refill_attempts,
        )
        .await?;
        Ok(self.finish_verified(proof))
    }
}

/// Returns the authenticated root and frame proofs after a complete walk.
///
/// # Cancellation safety
/// Dropping the future discards the partial walk.
pub(super) async fn verify_release<B: BinStore + RootStore>(
    store: &B,
    volume: &str,
    seq: u64,
    keys: &TrustedKeys,
    expected_root: Option<GrainId>,
    max_work: u64,
    refill_attempts: u8,
) -> Result<(Verification, SignedRoot), VerificationError> {
    let bytes = store
        .get_root(volume, seq)
        .await
        .map_err(VerificationError::Store)?
        .ok_or(VerificationError::MissingRoot)?;
    let doc = check_head(&bytes, volume, seq, keys).map_err(VerificationError::Root)?;
    let root = SignedRoot::new(&doc, bytes);
    if let Some(expected) = expected_root
        && expected != root.hash
    {
        return Err(VerificationError::RootHashMismatch {
            expected,
            verified: root.hash,
        });
    }
    let mut source = Source::new(store, max_work);
    source.walk(volume, root.index, root.manifest).await?;
    let proof = Verification {
        frames: FrameProofs::Map(source.into_frames()),
        release: (volume.to_owned(), root.seq, root.hash),
        #[cfg(feature = "backend")]
        signed_root: None,
        refill_attempts,
        #[cfg(test)]
        raw: false,
    };
    Ok((proof, root))
}

struct Source<'a, B> {
    store: &'a B,
    extents: BTreeMap<GrainId, Key>,
    lengths: BTreeMap<GrainId, Option<u32>>,
    remaining: u64,
    error: Option<VerificationError>,
    #[cfg(feature = "backend")]
    follow: Option<FollowWalk<'a>>,
}

/// Reserves the bin decoder's temporary set of distinct digests in followed walks.
const fn follow_bin_set_row() -> usize {
    #[cfg(feature = "backend")]
    {
        follow::map_row_bytes(DIGEST_LEN)
    }
    #[cfg(not(feature = "backend"))]
    {
        0
    }
}

fn row_steps(bytes: &[u8], header: usize, row: usize) -> u64 {
    // The strict decoders check the exact length before allocating rows.
    u64::try_from(bytes.len().saturating_sub(header) / row).unwrap_or(u64::MAX)
}

impl<'a, B: BinStore> Source<'a, B> {
    /// Starts a walk with empty extent and length maps.
    fn new(store: &'a B, max_work: u64) -> Self {
        Self {
            store,
            extents: BTreeMap::new(),
            lengths: BTreeMap::new(),
            remaining: max_work,
            error: None,
            #[cfg(feature = "backend")]
            follow: None,
        }
    }

    fn spend(&mut self, steps: u64) -> Result<(), VerificationError> {
        self.remaining = self
            .remaining
            .checked_sub(steps)
            .ok_or(VerificationError::WorkExhausted)?;
        Ok(())
    }

    fn interrupt(&mut self, error: VerificationError) -> ValidateError {
        self.error = Some(error);
        ValidateError::SourceInterrupted
    }

    /// Walks authenticated release metadata and returns only a complete traversal.
    ///
    /// # Cancellation safety
    /// Discard the source if cancelled during the walk.
    async fn walk(
        &mut self,
        volume: &str,
        index: GrainId,
        manifest: GrainId,
    ) -> Result<(), VerificationError> {
        self.read_map(volume, index).await?;
        #[cfg(feature = "backend")]
        let _decode = self
            .follow
            .as_ref()
            .map(FollowWalk::reserve_cursor_decode)
            .transpose()?;
        let mut cursor = TreeCursor::new(manifest);
        let step = cursor.resume_with(self).await;
        #[cfg(feature = "backend")]
        if let Some(follow) = &mut self.follow {
            drop(cursor);
            follow.finish_cursor();
        }
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        if let Step::Need(id) = step.map_err(VerificationError::Walk)? {
            return Err(VerificationError::Walk(ValidateError::MissingObject { id }));
        }
        Ok(())
    }

    /// Reads and decodes one binmap object.
    ///
    /// # Cancellation safety
    /// Dropping the read leaves the release's maps untouched.
    async fn meta<T>(
        &mut self,
        volume: &str,
        id: GrainId,
        header: usize,
        row: usize,
        #[cfg_attr(
            not(feature = "backend"),
            expect(unused_variables, reason = "following accounts for decoded rows")
        )]
        decoded_row: usize,
        decode: impl FnOnce(&[u8]) -> Result<T, DecodeError>,
    ) -> Result<(T, Option<Charge>), VerificationError> {
        let work = self.spend(1);
        #[cfg(feature = "backend")]
        if self.follow.is_some() {
            work.map_err(|_| VerificationError::UnauthenticatedRead)?;
            return self
                .follow_meta(
                    id,
                    header,
                    row,
                    decoded_row,
                    decode,
                    self.store.get_meta(volume, &id),
                )
                .await;
        }
        work?;
        let read = self.store.get_meta(volume, &id);
        let bytes = read
            .await
            .map_err(|source| VerificationError::ArtifactRead {
                artifact: VerificationArtifact::BinmapMetadata(id),
                source,
            })?;
        self.spend(row_steps(&bytes, header, row))?;
        if GrainId::of(&bytes) != id {
            return Err(VerificationError::MetadataHashMismatch { id });
        }
        Ok((decode(&bytes).map_err(VerificationError::Metadata)?, None))
    }

    /// Reads the bin table and its shards in index order.
    ///
    /// # Cancellation safety
    /// Discard the source if cancelled while building its map.
    async fn read_map(&mut self, volume: &str, index: GrainId) -> Result<(), VerificationError> {
        let (index, _index_charge) = self
            .meta(
                volume,
                index,
                BINMAP_INDEX_FIXED_HEADER_LEN + GRAIN_ID_BINARY_LEN,
                GRAIN_ID_BINARY_LEN,
                size_of::<GrainId>(),
                decode_binmap_index,
            )
            .await?;
        let (bins, _bins_charge) = self
            .meta(
                volume,
                index.bin_table,
                BINMAP_FIXED_HEADER_LEN,
                DIGEST_LEN,
                DIGEST_LEN + follow_bin_set_row(),
                decode_bin_table,
            )
            .await?;
        let count = u32::try_from(bins.len())
            .map_err(|_| VerificationError::Metadata(DecodeError::Invalid { what: "bin count" }))?;
        for (position, id) in index.shards.into_iter().enumerate() {
            let (shard, _shard_charge) = self
                .meta(
                    volume,
                    id,
                    BINMAP_FIXED_HEADER_LEN,
                    SHARD_ENTRY_LEN,
                    size_of::<ShardEntry>(),
                    decode_shard,
                )
                .await?;
            validate_ordinals(&shard, count).map_err(VerificationError::Metadata)?;
            validate_routing(&shard, index.prefix_bits, position)
                .map_err(VerificationError::Metadata)?;
            // Strict ordering within each shard and routing across shards
            // give each grain at most one binmap entry.
            #[cfg(feature = "backend")]
            if let Some(follow) = &mut self.follow {
                follow.reserve_extents(shard.len())?;
            }
            for entry in shard {
                let digest = *usize::try_from(entry.bin_ordinal)
                    .ok()
                    .and_then(|ordinal| bins.get(ordinal))
                    .ok_or(VerificationError::Metadata(DecodeError::Invalid {
                        what: "unknown bin ordinal",
                    }))?;
                self.extents.insert(
                    entry.id,
                    Key {
                        digest,
                        offset: entry.offset,
                        len: entry.comp_len,
                    },
                );
            }
        }
        Ok(())
    }

    /// Records a length claim, preserving conflicts across later claims.
    #[cfg_attr(
        not(feature = "backend"),
        expect(
            clippy::unnecessary_wraps,
            reason = "only the followed walk charges new rows"
        )
    )]
    fn record(&mut self, grain: GrainRef) -> Result<(), VerificationError> {
        #[cfg(feature = "backend")]
        if let Some(follow) = &mut self.follow
            && !self.lengths.contains_key(&grain.id)
        {
            follow.reserve_length()?;
        }
        let slot = self
            .lengths
            .entry(grain.id)
            .or_insert(Some(grain.unpacked_len));
        if *slot != Some(grain.unpacked_len) {
            *slot = None;
        }
        Ok(())
    }

    /// Joins fixed-release extents with the manifest's length claims.
    fn into_frames(self) -> BTreeMap<Key, GrainRef> {
        let mut frames = BTreeMap::new();
        for (id, key) in self.extents {
            // Count all claims, even those from unreferenced grains.
            let grain = self
                .lengths
                .get(&id)
                .copied()
                .flatten()
                .map(|unpacked_len| GrainRef { id, unpacked_len });
            frames
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(grain);
        }
        frames
            .into_iter()
            .filter_map(|(key, grain)| Some((key, grain?)))
            .collect()
    }
}

impl<B: BinStore> TreeSource for Source<'_, B> {
    /// # Cancellation safety
    /// Discard the cursor and source if the node read is cancelled.
    async fn node(&mut self, id: GrainId) -> Result<Vec<u8>, ValidateError> {
        let key = self
            .extents
            .get(&id)
            .copied()
            .ok_or(ValidateError::MissingObject { id })?;
        #[cfg(feature = "backend")]
        if self.follow.is_some() {
            return self
                .follow_node(id, key)
                .await
                .map_err(|e| self.interrupt(e));
        }
        let frame = self
            .store
            .get_bin_range(&key.digest, key.offset, key.len)
            .await
            .map_err(|source| {
                self.interrupt(VerificationError::ArtifactRead {
                    artifact: VerificationArtifact::ManifestBin(GrainId::from_parts(
                        HashAlgorithm::Blake3,
                        key.digest,
                    )),
                    source,
                })
            })?;
        let corrupt = ValidateError::CorruptObject { id };
        if u32::try_from(frame.len()) != Ok(key.len) {
            return Err(corrupt);
        }
        let header = decode_frame_header(&frame).map_err(|_| corrupt.clone())?;
        if header.unpacked_len > MANIFEST_NODE_MAX_BYTES {
            return Err(corrupt);
        }
        let decoded = new_codec()
            .and_then(|mut codec| codec.decompress_frame(&frame))
            .map_err(|error| match error {
                CodecError::Zstd(_) => self.interrupt(VerificationError::Codec(error)),
                _ => corrupt,
            })?;
        // The cursor verifies the decoded hash before the walk can succeed.
        self.record(GrainRef {
            id,
            unpacked_len: header.unpacked_len,
        })
        .map_err(|e| self.interrupt(e))?;
        Ok(decoded)
    }

    async fn charge(&mut self, steps: u64) -> Result<(), ValidateError> {
        self.spend(steps).map_err(|e| self.interrupt(e))?;
        #[cfg(feature = "backend")]
        if let Some(follow) = &mut self.follow {
            follow.reserve_steps(steps).map_err(|e| self.interrupt(e))?;
        }
        Ok(())
    }

    async fn file_ref(&mut self, grain: GrainRef) -> Result<(), ValidateError> {
        // Checking this reference only grows the source's claim map.
        self.spend(1).map_err(|e| self.interrupt(e))?;
        #[cfg(feature = "backend")]
        if let Some(follow) = &self.follow {
            follow.check().map_err(|e| self.interrupt(e))?;
        }
        if !self.extents.contains_key(&grain.id) {
            return Err(ValidateError::MissingObject { id: grain.id });
        }
        self.record(grain).map_err(|e| self.interrupt(e))
    }
}

// The authenticated size bounds the allocation before zstd sees any
// payload. The codec enforces one frame and exactly the declared output.
pub(super) fn check_frame(expected: GrainRef, bytes: &[u8]) -> Result<bool, CodecError> {
    if !decode_frame_header(bytes).is_ok_and(|h| h.unpacked_len == expected.unpacked_len) {
        return Ok(false);
    }
    let Ok(size) = usize::try_from(expected.unpacked_len) else {
        return Ok(false);
    };
    // The header cap and authenticated length agree. Preallocate exactly
    // that much even for grains smaller than Vec's minimum growth step.
    let mut scratch = Vec::with_capacity(size);
    match new_codec()?.decompress_frame_into(bytes, &mut scratch) {
        Ok(decoded) => Ok(GrainId::of(decoded) == expected.id),
        Err(error @ CodecError::Zstd(_)) => Err(error),
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests;
