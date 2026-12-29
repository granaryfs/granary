// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fmt;

/// Why a settings size was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeError {
    /// The input does not have the required decimal and binary unit syntax.
    Syntax,
    /// The size does not fit in a `u64` byte count.
    Overflow,
}

impl fmt::Display for SizeError {
    /// Writes the fixed diagnostic for the kind of refusal.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => {
                "expected a whole number without leading zeros followed by KiB, MiB, GiB or TiB"
            }
            Self::Overflow => "size exceeds the maximum byte count",
        })
    }
}

impl std::error::Error for SizeError {}

/// Parses a settings size in KiB, MiB, GiB or TiB and returns bytes.
///
/// Write a whole number without leading zeros directly before the unit.
///
/// # Errors
/// The input is malformed or the byte count overflows. The caller checks
/// any setting-specific range.
pub fn parse_size_bytes(value: &str) -> Result<u64, SizeError> {
    let unit_start = value.len().saturating_sub(3);
    let (digits, unit) = value
        .split_at_checked(unit_start)
        .ok_or(SizeError::Syntax)?;
    let scale = match unit {
        "KiB" => 1_u64 << 10,
        "MiB" => 1_u64 << 20,
        "GiB" => 1_u64 << 30,
        "TiB" => 1_u64 << 40,
        _ => return Err(SizeError::Syntax),
    };
    if digits.is_empty()
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(SizeError::Syntax);
    }
    let count = digits.parse::<u64>().map_err(|_| SizeError::Overflow)?;
    count.checked_mul(scale).ok_or(SizeError::Overflow)
}
