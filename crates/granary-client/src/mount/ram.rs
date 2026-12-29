// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Verified read-only content whose disk publication hit the space gate.

use super::{GrainId, GrainUnavailable, InsertOutcome, check_fetched_grain};
use std::collections::VecDeque;

pub(super) const MAX_ENTRIES: usize = 8;
pub(super) const MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
pub(super) struct RetainedGrains {
    // Oldest first. Linear lookup keeps one ordering and one copy of each key.
    entries: VecDeque<(GrainId, Box<[u8]>)>,
    // Inject capacity overflow in either fallible reservation without exhausting memory.
    #[cfg(test)]
    pub(super) reserve_sizes: Option<(usize, usize)>,
    pub(super) bytes: usize,
    pub(super) peak_bytes: usize,
    pub(super) peak_entries: usize,
    pub(super) hits: u64,
    pub(super) misses: u64,
    pub(super) evictions: u64,
    pub(super) oversized_bypasses: u64,
}

impl RetainedGrains {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    /// A declined pair leaves promotion and accounting to the individual reads.
    pub(super) fn contains(&self, id: &GrainId) -> bool {
        self.entries.iter().any(|(key, _)| key == id)
    }

    /// Checks and promotes a retained grain, counting its first hit. The caller accounts for misses.
    pub(super) fn get(
        &mut self,
        id: &GrainId,
        unpacked_len: u32,
        replay: bool,
    ) -> Result<Option<Vec<u8>>, GrainUnavailable> {
        let Some((index, (_, bytes))) = self
            .entries
            .iter()
            .enumerate()
            .find(|(_, (key, _))| key == id)
        else {
            return Ok(None);
        };
        let delivery = check_fetched_grain(id, unpacked_len, bytes.to_vec())?;
        if let Some(hit) = self.entries.remove(index) {
            self.entries.push_back(hit);
        }
        if !replay {
            self.hits += 1;
        }
        Ok(Some(delivery))
    }

    /// Called only on a verified miss under exclusive session access. The
    /// fetcher's in-flight budget has already released the delivery buffer.
    pub(super) fn retain_if_refused(
        &mut self,
        id: GrainId,
        bytes: &[u8],
        insert: Option<InsertOutcome>,
    ) {
        if insert != Some(InsertOutcome::Watermark) {
            return;
        }
        let len = bytes.len();
        if len > MAX_BYTES {
            self.oversized_bypasses += 1;
            return;
        }
        // Secure both allocations before displacing any resident. Exact capacity
        // keeps into_boxed_slice from needing an infallible shrinking allocation.
        let (slots, capacity) = (1, len);
        #[cfg(test)]
        let (slots, capacity) = self.reserve_sizes.take().unwrap_or((slots, capacity));
        if self.entries.try_reserve(slots).is_err() {
            return;
        }
        let mut copy = Vec::new();
        if copy.try_reserve_exact(capacity).is_err() || copy.capacity() != len {
            return;
        }

        while self.len() >= MAX_ENTRIES || self.bytes > MAX_BYTES - len {
            let Some((_, victim)) = self.entries.pop_front() else {
                return;
            };
            self.bytes -= victim.len();
            self.evictions += 1;
        }
        copy.extend_from_slice(bytes);
        self.entries.push_back((id, copy.into_boxed_slice()));
        self.bytes += len;
        self.peak_entries = self.peak_entries.max(self.len());
        self.peak_bytes = self.peak_bytes.max(self.bytes);
    }
}
