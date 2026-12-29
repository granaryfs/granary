// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Optional confirmations for finishing a journal before a mount serves writes.
//!
//! Version 1 starts with the magic, version and flags, then the 32-byte
//! store/journal binding and a bin count. Each bin holds its digest, encoded
//! length and full bin index (including its count). Integers are big-endian.
//! The final 32 bytes cover the preceding bytes with the grain checksum.

use super::{FaultControl, OverlayIo, OverlayStore, point, progress};
use granary_core::{
    binfmt::{self, BIN_INDEX_ENTRY_LEN, BIN_MAX_BYTES, BinIndexEntry},
    binmap::BIN_TABLE_MAX_BINS,
    encoding::Cursor,
    hash::{DIGEST_LEN, GrainId},
    overlay_journal::{JOURNAL_HEADER_LEN, JournalHeader},
    root::VolumeName,
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

type Digest = [u8; DIGEST_LEN];
const MAGIC: &[u8; 8] = b"GRNOVUPL";
const VERSION: u16 = 1;
const IN_FLIGHT: u16 = 1;
const SMALL: u16 = 2;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const BIN_HEADER_BYTES: usize = DIGEST_LEN + 4 + 4;
const FIXED_BYTES: usize = MAGIC.len() + 2 + 2 + DIGEST_LEN + 4 + DIGEST_LEN;

/// A confirmed bin's full index, in frame order.
#[derive(Debug)]
pub(crate) struct ConfirmedBin {
    pub(crate) digest: Digest,
    pub(crate) len: u32,
    pub(crate) index: Vec<BinIndexEntry>,
}

/// The complete confirmations for one journal and store.
#[derive(Debug)]
pub(crate) struct UploadProgress {
    binding: Digest,
    small: bool,
    in_flight: bool,
    bins: Vec<ConfirmedBin>,
}

impl UploadProgress {
    /// Supplies complete bins for selection against the current base.
    pub(crate) fn bins(&self) -> &[ConfirmedBin] {
        &self.bins
    }

    /// A marker left by a refused or unanswered large PUT selects smaller bins
    /// until the journal lands.
    pub(crate) fn small(&self) -> bool {
        self.small || self.in_flight
    }

    /// Saves an in-flight marker when the record does not already request small bins.
    pub(crate) fn large_upload_begins(&mut self, file: &dyn UploadProgressStore) -> bool {
        if self.small() {
            return true;
        }
        self.in_flight = true;
        file.write(self)
    }

    /// Persists a full index only after the remote acknowledged the PUT.
    pub(crate) fn bin_confirmed(
        &mut self,
        file: &dyn UploadProgressStore,
        bin: ConfirmedBin,
        retry_small: bool,
    ) -> bool {
        self.small |= retry_small;
        self.in_flight = false;
        // A newer confirmation may cover only part of an old bin. Keep each
        // complete index until newer bins cover every one of its entries.
        let mut covered: BTreeSet<_> = bin.index.iter().map(|entry| entry.id).collect();
        self.bins.reverse();
        self.bins.retain(|old| {
            if old.digest == bin.digest {
                return false;
            }
            let mut uncovered = false;
            for entry in &old.index {
                uncovered |= covered.insert(entry.id);
            }
            uncovered
        });
        self.bins.reverse();
        self.bins.push(bin);
        file.write(self)
    }

    /// Encodes a bounded snapshot, with its checksum at the end.
    fn encode(&self) -> Option<Vec<u8>> {
        let size = self.bins.iter().try_fold(FIXED_BYTES, |size, bin| {
            size.checked_add(BIN_HEADER_BYTES)?
                .checked_add(bin.index.len().checked_mul(BIN_INDEX_ENTRY_LEN)?)
        })?;
        if size > MAX_BYTES || self.bins.len() > BIN_TABLE_MAX_BINS as usize {
            return None;
        }
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&VERSION.to_be_bytes());
        let flags = (u16::from(self.in_flight) * IN_FLIGHT) | (u16::from(self.small) * SMALL);
        bytes.extend_from_slice(&flags.to_be_bytes());
        bytes.extend_from_slice(&self.binding);
        bytes.extend_from_slice(&u32::try_from(self.bins.len()).ok()?.to_be_bytes());
        for bin in &self.bins {
            bytes.extend_from_slice(&bin.digest);
            bytes.extend_from_slice(&bin.len.to_be_bytes());
            bytes.extend_from_slice(&u32::try_from(bin.index.len()).ok()?.to_be_bytes());
            for entry in &bin.index {
                bytes.extend_from_slice(&entry.id.to_bytes());
                bytes.extend_from_slice(&entry.offset.to_be_bytes());
                bytes.extend_from_slice(&entry.comp_len.to_be_bytes());
            }
        }
        let check = GrainId::of(&bytes);
        bytes.extend_from_slice(check.digest());
        Some(bytes)
    }

    /// Decodes confirmations only when the binding, checksum and full indexes agree.
    fn decode(bytes: &[u8], binding: Digest) -> Option<Self> {
        if !(FIXED_BYTES..=MAX_BYTES).contains(&bytes.len()) {
            return None;
        }
        let (prefix, check) = bytes.split_at_checked(bytes.len().checked_sub(DIGEST_LEN)?)?;
        let mut cursor = Cursor::new(prefix);
        if cursor.take(MAGIC.len()).ok()? != MAGIC || cursor.u16().ok()? != VERSION {
            return None;
        }
        let flags = cursor.u16().ok()?;
        if flags & !(IN_FLIGHT | SMALL) != 0
            || cursor.take(DIGEST_LEN).ok()? != binding
            || GrainId::of(prefix).digest() != check
        {
            return None;
        }
        let count = cursor.u32().ok()? as usize;
        if count > BIN_TABLE_MAX_BINS as usize
            || count > cursor.remaining() / (BIN_HEADER_BYTES + BIN_INDEX_ENTRY_LEN)
        {
            return None;
        }
        let mut bins = Vec::with_capacity(count);
        let mut digests = BTreeSet::new();
        for _ in 0..count {
            let digest = cursor.take(DIGEST_LEN).ok()?.try_into().ok()?;
            let len = cursor.u32().ok()?;
            if u64::from(len) > BIN_MAX_BYTES || !digests.insert(digest) {
                return None;
            }
            let (index, end) = binfmt::decode_bin_index(&mut cursor).ok()?;
            if end != u64::from(len) {
                return None;
            }
            bins.push(ConfirmedBin { digest, len, index });
        }
        cursor.finish().ok()?;
        Some(Self {
            binding,
            small: flags & SMALL != 0,
            in_flight: flags & IN_FLIGHT != 0,
            bins,
        })
    }
}

/// Exercises the decoder with raw bytes and with a valid framing prefix.
pub(crate) fn fuzz_decode(data: &[u8]) {
    let binding = [0; DIGEST_LEN];
    let _ = UploadProgress::decode(data, binding);
    let Some((flags, body)) = data.split_at_checked(2) else {
        return;
    };
    if body.len() > MAX_BYTES - FIXED_BYTES + 4 {
        return;
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&VERSION.to_be_bytes());
    bytes.extend_from_slice(flags);
    bytes.extend_from_slice(&binding);
    bytes.extend_from_slice(body);
    bytes.extend_from_slice(GrainId::of(&bytes).digest());
    if let Some(record) = UploadProgress::decode(&bytes, binding) {
        assert_eq!(record.encode().as_deref(), Some(bytes.as_slice()));
    }
}

/// Disk access while a finishing engine owns the store. Calls run on its blocking worker.
pub(crate) trait UploadProgressStore: Send + Sync {
    /// Loads matching confirmations or an empty record for an identified journal.
    /// Returns `None` if the journal cannot be identified or decoded.
    fn load(&self) -> Option<UploadProgress>;
    /// Writes and syncs a complete record. Failure disables writes for this attempt.
    fn write(&self, progress: &UploadProgress) -> bool;
}

/// Binds guarded sibling-file I/O to the admitted store and its journal.
pub(crate) struct UploadProgressFile<P> {
    io: P,
    root: PathBuf,
    name: String,
    journal: PathBuf,
    scope_binding: Vec<u8>,
    faults: FaultControl,
}

/// Names the sibling for a validated scope and volume.
pub(crate) fn file_name(scope: &str, volume: &VolumeName) -> String {
    format!("overlay-uploads-{scope}-{}", volume.as_str())
}

/// Best-effort removal of a partial upload record without touching confirmations.
pub(crate) fn remove_temporary(io: &mut impl OverlayIo, root: &Path, name: &str) {
    if io.remove(&root.join(format!("{name}.tmp"))).is_ok() {
        let _ = io.sync_directory(root);
    }
}

/// Removes both upload record names and durably syncs their absence.
pub(crate) fn remove(
    io: &mut impl OverlayIo,
    faults: &FaultControl,
    root: &Path,
    scope: &str,
    volume: &VolumeName,
) -> Result<(), super::OverlayError> {
    let name = file_name(scope, volume);
    for name in [name.clone(), format!("{name}.tmp")] {
        let path = root.join(name);
        if io.length(&path)?.is_some() {
            point(faults, "overlay.upload_progress.remove", "before", 0)?;
            io.remove(&path)?;
        }
    }
    // A previous unlink may have succeeded before its directory sync failed.
    point(faults, "overlay.upload_progress.remove", "dir_sync", 0)?;
    io.sync_directory(root)?;
    Ok(())
}

impl<P: OverlayIo + Clone> OverlayStore<P> {
    /// Builds a worker adapter from the already admitted store and overlay.
    pub(crate) fn upload_progress_file(
        &self,
        store: &crate::Store,
        mut io: P,
    ) -> Option<UploadProgressFile<P>> {
        let journal = self.journal_path();
        io.file_identity(&journal).ok()??;
        let name = file_name(&self.scope, &self.config.volume);
        let mut scope_binding = Vec::new();
        scope_binding.extend_from_slice(&u32::try_from(name.len()).ok()?.to_be_bytes());
        scope_binding.extend_from_slice(name.as_bytes());
        for pin in &self.config.scope.pins {
            scope_binding.extend_from_slice(pin);
        }
        for (device, inode) in store.file_identities().ok()? {
            scope_binding.extend_from_slice(&device.to_be_bytes());
            scope_binding.extend_from_slice(&inode.to_be_bytes());
        }
        Some(UploadProgressFile {
            io,
            root: self.root.clone(),
            name,
            journal,
            scope_binding,
            faults: self.faults.clone(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;

impl<P: OverlayIo + Clone + Send + Sync> UploadProgressStore for UploadProgressFile<P> {
    fn load(&self) -> Option<UploadProgress> {
        let mut io = self.io.clone();
        let (device, inode) = io.file_identity(&self.journal).ok()??;
        let header = io.read_at(&self.journal, 0, JOURNAL_HEADER_LEN).ok()?;
        JournalHeader::decode(&header).ok()?;
        // Replacements use a new journal file. The header also distinguishes
        // landed bases and normalization that advances the stage counters.
        // If a same-header journal reuses an inode, a leftover marker can
        // select smaller bins until that journal lands. Needed pieces still pass
        // content checks, and the authority validates the published references.
        let mut binding = self.scope_binding.clone();
        binding.extend_from_slice(&device.to_be_bytes());
        binding.extend_from_slice(&inode.to_be_bytes());
        binding.extend_from_slice(&header);
        let binding = *GrainId::of(&binding).digest();
        let record = io
            .read_at(&self.root.join(&self.name), 0, MAX_BYTES + 1)
            .ok()
            .and_then(|bytes| UploadProgress::decode(&bytes, binding));
        Some(record.unwrap_or_else(|| UploadProgress {
            binding,
            small: false,
            in_flight: false,
            bins: Vec::new(),
        }))
    }

    // An update exceeding the byte or bin limit keeps the last saved snapshot
    // and leaves subsequent confirmations from that run off disk.
    fn write(&self, progress: &UploadProgress) -> bool {
        progress.encode().is_some_and(|bytes| {
            let mut io = self.io.clone();
            let result = progress::write_durable_sibling(
                &mut io,
                &self.faults,
                &self.root,
                &self.name,
                &bytes,
                "overlay.upload_progress",
                0,
            );
            #[cfg(any(test, feature = "overlay-fault-tests"))]
            if matches!(result, Err(super::OverlayError::InjectedCrash)) {
                return false;
            }
            if result.is_err() {
                remove_temporary(&mut io, &self.root, &self.name);
            }
            result.is_ok()
        })
    }
}
