// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Join a signed release's binmap with the lengths proved by its manifest.
//! Only a complete walk can produce a verification policy.

use std::collections::BTreeMap;
use std::fmt;

use granary_core::binfmt::decode_frame_header;
use granary_core::binmap::{
    BINMAP_FIXED_HEADER_LEN, BINMAP_INDEX_FIXED_HEADER_LEN, SHARD_ENTRY_LEN, decode_bin_table,
    decode_binmap_index, decode_shard, validate_ordinals, validate_routing,
};
use granary_core::binstore::BinStore;
use granary_core::encoding::DecodeError;
use granary_core::hash::{DIGEST_LEN, GRAIN_ID_BINARY_LEN, GrainId, HashAlgorithm};
use granary_core::manifest::{
    GrainRef, MANIFEST_NODE_MAX_BYTES, Step, TreeCursor, TreeSource, ValidateError,
};
use granary_core::rootstore::{RootStore, RootStoreError};

use super::{Key, ShieldBuilder, ShieldedStore, Verification};
use crate::codec::{CodecError, GrainCodec};
use crate::crypto::{HeadError, TrustedKeys, check_head};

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
        self.verify_release(volume, seq, keys, None, max_work, refill_attempts)
            .await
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
        self.verify_release(
            volume,
            seq,
            keys,
            Some(expected_root),
            max_work,
            refill_attempts,
        )
        .await
    }

    /// # Cancellation safety
    /// Dropping the future discards the partial walk and the builder.
    async fn verify_release(
        self,
        volume: &str,
        seq: u64,
        keys: &TrustedKeys,
        expected_root: Option<GrainId>,
        max_work: u64,
        refill_attempts: u8,
    ) -> Result<ShieldedStore<B>, VerificationError> {
        let bytes = self
            .inner
            .get_root(volume, seq)
            .await
            .map_err(VerificationError::Store)?
            .ok_or(VerificationError::MissingRoot)?;
        let doc = check_head(&bytes, volume, seq, keys).map_err(VerificationError::Root)?;
        let verified = GrainId::of(&bytes);
        if let Some(expected) = expected_root
            && expected != verified
        {
            return Err(VerificationError::RootHashMismatch { expected, verified });
        }
        let mut source = Source {
            store: &self.inner,
            extents: BTreeMap::new(),
            lengths: BTreeMap::new(),
            remaining: max_work,
            error: None,
        };
        source.read_map(volume, doc.binmap_index).await?;
        let mut cursor = TreeCursor::new(doc.manifest_root);
        let step = cursor.resume_with(&mut source).await;
        if let Some(error) = source.error {
            return Err(error);
        }
        if let Step::Need(id) = step.map_err(VerificationError::Walk)? {
            return Err(VerificationError::Walk(ValidateError::MissingObject { id }));
        }
        let frames = source.into_frames();
        Ok(self.finish(Some(Verification {
            frames,
            release: (volume.to_owned(), seq, verified),
            refill_attempts,
            #[cfg(test)]
            raw: false,
        })))
    }
}

impl<B> ShieldedStore<B> {
    /// The verified volume, sequence and hash of the signed root as received.
    /// Length-only shields return `None`. Selecting another release
    /// requires a fresh builder.
    ///
    /// ```compile_fail,E0599
    /// use granary_core::{binstore::BinStore, rootstore::RootStore};
    /// use granary_store::{crypto::TrustedKeys, shield::ShieldedStore};
    /// async fn rebind<B: BinStore + RootStore>(store: ShieldedStore<B>, keys: &TrustedKeys) {
    ///     let _ = store.build_verified("volume", 2, keys, 100, 0).await;
    /// }
    /// ```
    #[must_use]
    pub fn release(&self) -> Option<(&str, u64, GrainId)> {
        let (volume, seq, id) = &self.verification.as_ref()?.release;
        Some((volume, *seq, *id))
    }
}

struct Source<'a, B> {
    store: &'a B,
    extents: BTreeMap<GrainId, Key>,
    lengths: BTreeMap<GrainId, Option<u32>>,
    remaining: u64,
    error: Option<VerificationError>,
}

fn row_steps(bytes: &[u8], header: usize, row: usize) -> u64 {
    // The strict decoders check the exact length before allocating rows.
    u64::try_from(bytes.len().saturating_sub(header) / row).unwrap_or(u64::MAX)
}

impl<B: BinStore> Source<'_, B> {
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

    /// # Cancellation safety
    /// Dropping the read leaves `extents` and `lengths` untouched.
    async fn meta(
        &mut self,
        volume: &str,
        id: GrainId,
        header: usize,
        row: usize,
    ) -> Result<Vec<u8>, VerificationError> {
        self.spend(1)?;
        let bytes = self.store.get_meta(volume, &id).await.map_err(|source| {
            VerificationError::ArtifactRead {
                artifact: VerificationArtifact::BinmapMetadata(id),
                source,
            }
        })?;
        self.spend(row_steps(&bytes, header, row))?;
        if GrainId::of(&bytes) != id {
            return Err(VerificationError::MetadataHashMismatch { id });
        }
        Ok(bytes)
    }

    /// # Cancellation safety
    /// Discard the source if cancelled during the walk.
    async fn read_map(&mut self, volume: &str, index: GrainId) -> Result<(), VerificationError> {
        let index = decode_binmap_index(
            &self
                .meta(
                    volume,
                    index,
                    BINMAP_INDEX_FIXED_HEADER_LEN + GRAIN_ID_BINARY_LEN,
                    GRAIN_ID_BINARY_LEN,
                )
                .await?,
        )
        .map_err(VerificationError::Metadata)?;
        let bins = decode_bin_table(
            &self
                .meta(volume, index.bin_table, BINMAP_FIXED_HEADER_LEN, DIGEST_LEN)
                .await?,
        )
        .map_err(VerificationError::Metadata)?;
        let count = u32::try_from(bins.len())
            .map_err(|_| VerificationError::Metadata(DecodeError::Invalid { what: "bin count" }))?;
        for (position, id) in index.shards.into_iter().enumerate() {
            let shard = decode_shard(
                &self
                    .meta(volume, id, BINMAP_FIXED_HEADER_LEN, SHARD_ENTRY_LEN)
                    .await?,
            )
            .map_err(VerificationError::Metadata)?;
            validate_ordinals(&shard, count).map_err(VerificationError::Metadata)?;
            validate_routing(&shard, index.prefix_bits, position)
                .map_err(VerificationError::Metadata)?;
            // Strict ordering within each shard and routing across shards
            // give each grain at most one binmap entry.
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

    // A conflict is permanent, even when the same grain is both a file
    // grain and a structure node or a later edge repeats the first length.
    fn record(&mut self, grain: GrainRef) {
        let slot = self
            .lengths
            .entry(grain.id)
            .or_insert(Some(grain.unpacked_len));
        if *slot != Some(grain.unpacked_len) {
            *slot = None;
        }
    }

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
        });
        Ok(decoded)
    }

    async fn charge(&mut self, steps: u64) -> Result<(), ValidateError> {
        self.spend(steps).map_err(|e| self.interrupt(e))
    }

    async fn file_ref(&mut self, grain: GrainRef) -> Result<(), ValidateError> {
        self.charge(1).await?;
        if !self.extents.contains_key(&grain.id) {
            return Err(ValidateError::MissingObject { id: grain.id });
        }
        self.record(grain);
        Ok(())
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
