// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Raw and natural ends for canonical list cuts.

use crate::hash::{GrainIdHasher, HashAlgorithm};
use crate::manifest::Name;

use super::folder::FolderProfile;

pub(crate) const FILE_LOOK_BACK: u8 = 64;
const FILE_LABEL: &[u8] = b"granary-file-list-cut\0";
pub(crate) const FILE_DIVISOR: u64 = 958;
const FOLDER_LABEL: &[u8] = b"granary-folder-list-cut\0";

/// Tests the leaf row or tagged child ID against the fixed file cut profile.
pub(super) fn file_raw_end(height: u8, hash_key: impl FnOnce(&mut GrainIdHasher)) -> bool {
    raw_end(FILE_LABEL, FILE_DIVISOR, height, hash_key)
}

/// Tests a bare name (an entry or a separator) under the selected folder profile.
pub(super) fn folder_raw_end(profile: FolderProfile, height: u8, name: &Name) -> bool {
    raw_end(FOLDER_LABEL, profile.divisor(), height, |hasher| {
        hasher.update(name.as_bytes());
    })
}

/// Hashes the label, height and format-specific key for a raw-end decision.
fn raw_end(
    label: &[u8],
    divisor: u64,
    height: u8,
    hash_key: impl FnOnce(&mut GrainIdHasher),
) -> bool {
    let mut hasher = GrainIdHasher::new(HashAlgorithm::Blake3);
    hasher.update(label);
    hasher.update(&[height]);
    hash_key(&mut hasher);
    hasher
        .finalize()
        .digest()
        .first_chunk()
        .is_some_and(|prefix| u64::from_le_bytes(*prefix).is_multiple_of(divisor))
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
        Self::from_quiet_run_len(window, 0)
    }

    /// Restores the history from a trailing quiet length, capped at the window.
    pub(super) fn from_quiet_run_len(window: u8, quiet_run_len: u8) -> Self {
        Self {
            window,
            remaining: window.saturating_sub(quiet_run_len),
        }
    }

    /// Returns the quiet length since the last raw end, capped at the window size.
    pub(super) fn quiet_run_len(&self) -> u8 {
        self.window.saturating_sub(self.remaining)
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
