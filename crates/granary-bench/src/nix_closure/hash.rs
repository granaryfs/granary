// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Nix's nix32 hash and content address formats shared by path-info and narinfo.

use super::store_path::NIX32;

/// A Nix content address with a canonical nix32 digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContentAddress(String);

impl ContentAddress {
    /// Validate the Nix rendering of a text or fixed-output content address.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        valid_content_address(text).then(|| Self(text.to_owned()))
    }

    /// The rendered content address.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Parse a `sha256:<nix32>` hash into its nix32 text and digest bytes.
#[must_use]
pub fn parse_sha256_nix32(text: &str) -> Option<(&str, [u8; 32])> {
    let hash = text.strip_prefix("sha256:")?;
    Some((hash, decode_nix32(hash)?))
}

fn decode_nix32<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != (N * 8).div_ceil(5) {
        return None;
    }
    let mut bytes = [0; N];
    // Nix renders the high group first, taking the bits from the digest in
    // little-endian byte order. Unused bits in the high group must be zero.
    for (group, digit) in text.bytes().rev().enumerate() {
        let digit = u16::try_from(NIX32.iter().position(|b| *b == digit)?).ok()?;
        let bit = group * 5;
        let [lo, hi] = (digit << (bit % 8)).to_le_bytes();
        *bytes.get_mut(bit / 8)? |= lo;
        if hi != 0 {
            *bytes.get_mut(bit / 8 + 1)? |= hi;
        }
    }
    Some(bytes)
}

fn valid_content_address(text: &str) -> bool {
    if let Some(hash) = text.strip_prefix("text:") {
        return parse_sha256_nix32(hash).is_some();
    }
    let Some((algorithm, hash)) = text
        .strip_prefix("fixed:")
        .map(|value| value.strip_prefix("r:").unwrap_or(value))
        .and_then(|value| value.split_once(':'))
    else {
        return false;
    };
    match algorithm {
        "md5" => decode_nix32::<16>(hash).is_some(),
        "sha1" => decode_nix32::<20>(hash).is_some(),
        "sha256" => decode_nix32::<32>(hash).is_some(),
        "sha512" => decode_nix32::<64>(hash).is_some(),
        _ => false,
    }
}
