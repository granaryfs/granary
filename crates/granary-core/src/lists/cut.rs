// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Raw and natural ends for canonical list cuts.

use crate::hash::{GrainIdHasher, HashAlgorithm};

pub(super) const FILE_LOOK_BACK: u8 = 64;
const FILE_LABEL: &[u8] = b"granary-file-list-cut\0";
const FILE_DIVISOR: u64 = 958;

/// Tests the leaf row or tagged child ID against the fixed file cut profile.
pub(super) fn file_raw_end(height: u8, hash_key: impl FnOnce(&mut GrainIdHasher)) -> bool {
    let mut hasher = GrainIdHasher::new(HashAlgorithm::Blake3);
    hasher.update(FILE_LABEL);
    hasher.update(&[height]);
    hash_key(&mut hasher);
    hasher
        .finalize()
        .digest()
        .first_chunk()
        .is_some_and(|prefix| u64::from_le_bytes(*prefix).is_multiple_of(FILE_DIVISOR))
}

/// Tracks the raw ends at one height, including those suppressed by look-back.
#[derive(Debug)]
pub(super) struct NaturalEnds {
    window: u8,
    remaining: u8,
}

impl NaturalEnds {
    /// Starts with the virtual raw end immediately before row zero.
    pub(super) fn new(window: u8) -> Self {
        Self {
            window,
            remaining: window,
        }
    }

    /// Observes one raw-end decision and returns whether it is a natural end.
    pub(super) fn push(&mut self, raw: bool) -> bool {
        if raw {
            let natural = self.remaining == 0;
            self.remaining = self.window;
            natural
        } else {
            self.remaining = self.remaining.saturating_sub(1);
            false
        }
    }
}

#[cfg(test)]
mod tests;
