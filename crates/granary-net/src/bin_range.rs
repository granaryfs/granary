// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `Range` grammar for a bin read, shared by the shipped server and the
//! HTTP publication fixtures.

use std::fmt;

use granary_core::binfmt::BIN_MAX_BYTES;

/// Why a bin read's `Range` request fields were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinRangeError {
    /// Not exactly one well-formed `bytes=start-end` or `bytes=start-` field.
    Malformed,
    /// The first byte is at or beyond [`BIN_MAX_BYTES`].
    OffsetBeyondBin,
}

impl fmt::Display for BinRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "a bin read takes exactly one bytes=start-end range",
            Self::OffsetBeyondBin => "the range starts beyond the largest bin",
        })
    }
}

impl std::error::Error for BinRangeError {}

/// The bytes a bin read asks for, starting below [`BIN_MAX_BYTES`].
///
/// [`parse_bin_range`] is the only constructor, so the count is never zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestedExtent {
    offset: u64,
    byte_count: u32,
}

impl RequestedExtent {
    /// Position of the first requested byte.
    #[must_use]
    pub const fn offset(self) -> u64 {
        self.offset
    }

    /// Number of bytes requested, or [`u32::MAX`] for the rest of the bin.
    #[must_use]
    pub const fn byte_count(self) -> u32 {
        self.byte_count
    }
}

/// Parse a bin read's `Range` request fields.
///
/// `lines` holds the value of every `Range` field received, so a repeated
/// field is refused rather than reduced to its first value. The unit is
/// matched without regard to case, and each position is decimal digits only,
/// with leading zeros allowed.
///
/// An omitted end, or a width no `u32` holds, asks for [`u32::MAX`] bytes.
/// That exceeds [`BIN_MAX_BYTES`], so it always covers the rest of the bin.
/// The caller applies any limit on the width.
///
/// # Errors
/// Returns [`BinRangeError::Malformed`] for a missing, repeated or malformed
/// field or an end before the start, then [`BinRangeError::OffsetBeyondBin`]
/// for a start at or beyond [`BIN_MAX_BYTES`]. The form is decided first at
/// every numeral width, including positions no `u64` holds.
pub fn parse_bin_range(lines: &[&str]) -> Result<RequestedExtent, BinRangeError> {
    let [line] = lines else {
        return Err(BinRangeError::Malformed);
    };
    let (unit, positions) = line.split_once('=').ok_or(BinRangeError::Malformed)?;
    // Splitting at the first `-` leaves any list comma inside a position,
    // where the digit check refuses it.
    let (start, end) = positions.split_once('-').ok_or(BinRangeError::Malformed)?;
    if !unit.eq_ignore_ascii_case("bytes")
        || start.is_empty()
        || ![start, end]
            .into_iter()
            .all(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(BinRangeError::Malformed);
    }
    // Compare the digits, because neither position has to fit a `u64`.
    let [first, last] = [start, end].map(|text| text.trim_start_matches('0'));
    if !end.is_empty() && (last.len(), last) < (first.len(), first) {
        return Err(BinRangeError::Malformed);
    }
    // Only an empty string or an overflow can fail to parse here, and the
    // start is not empty.
    let offset = start
        .parse::<u64>()
        .ok()
        .filter(|offset| *offset < BIN_MAX_BYTES)
        .ok_or(BinRangeError::OffsetBeyondBin)?;
    let last = end.parse::<u64>().unwrap_or(u64::MAX);
    // The subtraction cannot fail, because the digit comparison already
    // refused an end before the start.
    let width = last
        .checked_sub(offset)
        .ok_or(BinRangeError::Malformed)?
        .saturating_add(1);
    Ok(RequestedExtent {
        offset,
        byte_count: u32::try_from(width).unwrap_or(u32::MAX),
    })
}

#[cfg(test)]
mod tests;
