// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Output shared by the server measurement harnesses.

/// Nearest-rank percentile of timing samples in nanoseconds.
///
/// # Errors
///
/// Returns an error for an empty population or a percentage outside 1..=100.
pub fn quantile(values: &[u128], percent: usize) -> Result<u128, &'static str> {
    if values.is_empty() {
        return Err("no successful samples");
    }
    if !(1..=100).contains(&percent) {
        return Err("invalid percentile");
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted
        .get(nearest_rank(sorted.len(), percent)?.saturating_sub(1))
        .copied()
        .ok_or("invalid percentile")
}

fn nearest_rank(len: usize, percent: usize) -> Result<usize, &'static str> {
    let rank = (len as u128 * percent as u128).div_ceil(100);
    usize::try_from(rank).map_err(|_| "invalid percentile")
}

/// Quote a measurement field as a JSON string, including the delimiters.
#[must_use]
pub fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            value if value < ' ' => {
                let value = u32::from(value);
                out.push_str("\\u");
                for shift in [12, 8, 4, 0] {
                    out.push(char::from_digit((value >> shift) & 0xf, 16).unwrap_or('0'));
                }
            }
            value => out.push(value),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests;
