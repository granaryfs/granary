// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Command-line limits for indexed cache objects.

use std::ffi::OsStr;

use granary_store::bounds::META_MAX_BYTES;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
// One object at the cache's read ceiling fits. The index and journal are
// accounted for by the separate filesystem free-space reserve.
const MIN_BYTES: u64 = META_MAX_BYTES;
// Leave room to add the largest possible filesystem reserve (capacity / 20).
const MAX_BYTES: u64 = u64::MAX - u64::MAX / 20;

/// Usage diagnostic for a cache size with no directory to apply it to.
pub(super) const CACHE_SIZE_REQUIRES_DIR: &str = "--cache-size requires --cache-dir";

/// The byte limit for indexed cache objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CacheSize(u64);

impl CacheSize {
    /// Parses whole bytes or a whole number with a binary unit suffix.
    pub(super) fn parse(value: &OsStr) -> Result<Self, String> {
        let invalid = || {
            format!(
                "--cache-size needs a whole number of bytes from {MIN_BYTES} to {MAX_BYTES}, \
                 optionally written with a MiB or GiB suffix"
            )
        };
        let value = value.to_str().ok_or_else(invalid)?;
        let (digits, unit) = if let Some(digits) = value.strip_suffix("MiB") {
            (digits, MIB)
        } else if let Some(digits) = value.strip_suffix("GiB") {
            (digits, GIB)
        } else {
            (value, 1)
        };
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        digits
            .parse::<u64>()
            .ok()
            .and_then(|count| count.checked_mul(unit))
            .filter(|bytes| (MIN_BYTES..=MAX_BYTES).contains(bytes))
            .map(Self)
            .ok_or_else(invalid)
    }

    /// The limit in bytes.
    pub(super) const fn bytes(self) -> u64 {
        self.0
    }
}

impl Default for CacheSize {
    fn default() -> Self {
        Self(10 * GIB)
    }
}

#[cfg(test)]
mod tests;
