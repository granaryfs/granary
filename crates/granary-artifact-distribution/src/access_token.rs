// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests;

/// Hashes an access token of 32 to 256 ASCII hexadecimal characters.
///
/// Returns `None` for any other value. The digest covers the bytes as given;
/// letter case is not folded.
#[must_use]
pub fn token_digest(value: &[u8]) -> Option<blake3::Hash> {
    ((32..=256).contains(&value.len()) && value.iter().all(u8::is_ascii_hexdigit))
        .then(|| blake3::hash(value))
}
