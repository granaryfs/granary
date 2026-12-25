// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The binmap objects one drive's merges have read, kept for its later merges.

use super::{BTreeMap, GrainId, Mutex};
use granary_core::{binstore::BinStore, root::VolumeName, rootstore::RootStoreError};
use std::{collections::btree_map::Entry, sync::PoisonError};

/// Encoded binmap indexes, bin tables and shards by id for one volume.
///
/// A drive can reuse these objects across merges even if the competing head
/// changes. The drive and the worker reading for its merge share this value,
/// so the objects are freed when the last of them ends.
pub(crate) struct DriveMaps {
    volume: VolumeName,
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    objects: BTreeMap<GrainId, Vec<u8>>,
    /// The summed length of `objects`.
    bytes: u64,
}

/// The encoded bytes one drive may hold beside a commit's `workspace`. An
/// object over it is read from the server each time, and no commit is refused.
pub(super) fn drive_maps_limit(workspace: u64) -> u64 {
    workspace / 4
}

impl DriveMaps {
    /// Creates an empty set of held maps for `volume`.
    pub(crate) fn new(volume: VolumeName) -> Self {
        Self {
            volume,
            held: Mutex::default(),
        }
    }

    // A poisoned lock is no reason to stop: `get` hashes every copy it returns.
    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns a held copy that still hashes to `id`, and drops one that does not.
    fn get(&self, id: &GrainId) -> Option<Vec<u8>> {
        let bytes = self.lock().objects.get(id).cloned()?;
        if GrainId::of(&bytes) == *id {
            return Some(bytes);
        }
        let mut held = self.lock();
        if let Some(damaged) = held.objects.remove(id)
            && let Ok(len) = u64::try_from(damaged.len())
        {
            held.bytes = held.bytes.saturating_sub(len);
        }
        None
    }

    /// Copies `bytes` under a vacant `id` if they hash to it and fit within `limit`.
    fn put(&self, id: GrainId, bytes: &[u8], limit: u64) {
        let Ok(len) = u64::try_from(bytes.len()) else {
            return;
        };
        let total_within_limit = |held: &Held| held.bytes.checked_add(len).filter(|n| *n <= limit);
        let fits = total_within_limit(&self.lock()).is_some();
        if !fits || GrainId::of(bytes) != id {
            return;
        }
        // Recheck available space after hashing outside the lock.
        let mut guard = self.lock();
        let held = &mut *guard;
        if let Some(total) = total_within_limit(held)
            && let Entry::Vacant(entry) = held.objects.entry(id)
        {
            entry.insert(bytes.to_vec());
            held.bytes = total;
        }
    }

    /// Changes one byte of each nonempty copy and returns the total number of copies.
    #[cfg(test)]
    pub(crate) fn damage_for_test(&self) -> usize {
        let mut held = self.lock();
        for bytes in held.objects.values_mut() {
            if let Some(last) = bytes.last_mut() {
                *last ^= 0xff;
            }
        }
        held.objects.len()
    }
}

/// `remote`, with its metadata reads answered from `maps` where they can be.
pub(super) struct MapReader<'a, R> {
    pub(super) remote: &'a R,
    pub(super) maps: &'a DriveMaps,
    pub(super) limit: u64,
}

impl<R: BinStore> BinStore for MapReader<'_, R> {
    async fn put_bin(&self, digest: &[u8; 32], bytes: Vec<u8>) -> Result<bool, RootStoreError> {
        self.remote.put_bin(digest, bytes).await
    }
    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.remote.put_meta(volume, id, bytes).await
    }
    /// Poll this on a blocking worker because it hashes and copies whole binmap objects.
    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        if volume != self.maps.volume.as_str() {
            VolumeName::from_bytes(volume.as_bytes()).map_err(|e| {
                RootStoreError::InvalidVolume {
                    reason: e.to_string(),
                }
            })?;
            return self.remote.get_meta(volume, id).await;
        }
        if let Some(bytes) = self.maps.get(id) {
            return Ok(bytes);
        }
        let bytes = self.remote.get_meta(volume, id).await?;
        self.maps.put(*id, &bytes, self.limit);
        Ok(bytes)
    }
    async fn get_bin_range(
        &self,
        digest: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.remote.get_bin_range(digest, offset, len).await
    }
}

#[cfg(test)]
mod tests;
