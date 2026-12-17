// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Nix's nix32 hash and content address formats shared by path-info and narinfo.

use core::fmt;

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

    /// Normalise the object form, `{"method": .., "hash": ..}`, that
    /// `--json-format 2` prints, to the rendering narinfo `CA` lines and
    /// `--json-format 1` use, so both forms of one address compare equal.
    ///
    /// `method` is `flat`, `nar` or `text`; `hash` is an SRI digest whose
    /// algorithm Nix content addresses use. Nix also prints `git`, which the
    /// rendered form cannot carry, so it is refused like any other method.
    ///
    /// # Errors
    /// [`ContentAddressError`] naming the method, the hash type or the
    /// digest that is not accepted.
    pub fn from_method_and_hash(method: &str, hash: &str) -> Result<Self, ContentAddressError> {
        let prefix = match method {
            "flat" => "fixed:",
            "nar" => "fixed:r:",
            "text" => "text:",
            _ => return Err(ContentAddressError::Method(clip(method))),
        };
        let (algorithm, digest) = hash.split_once('-').ok_or(ContentAddressError::Digest)?;
        // An empty digest only asks whether the hash type is one Nix uses.
        if nix32_digest(algorithm, "").is_none() {
            return Err(ContentAddressError::HashType(clip(algorithm)));
        }
        if method == "text" && algorithm != "sha256" {
            return Err(ContentAddressError::TextNotSha256);
        }
        let digest = decode_base64(digest).ok_or(ContentAddressError::Digest)?;
        // Parsing the rendering checks the digest length for its type.
        Self::parse(&format!("{prefix}{algorithm}:{}", encode_nix32(&digest)))
            .ok_or(ContentAddressError::Digest)
    }
}

/// Why a `--json-format 2` content address object is not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentAddressError {
    /// A method other than `flat`, `nar` or `text`, cut to 64 bytes.
    Method(String),
    /// A hash type Nix content addresses do not use, cut to 64 bytes.
    HashType(String),
    /// A `text` address whose hash type is not SHA-256.
    TextNotSha256,
    /// The hash is not a canonical SRI digest of its type.
    Digest,
}

impl fmt::Display for ContentAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Method(m) => write!(f, "content address method {m:?} is not flat, nar or text"),
            Self::HashType(h) => write!(
                f,
                "content address hash type {h:?} is not md5, sha1, sha256 or sha512"
            ),
            Self::TextNotSha256 => write!(f, "text content address hash type is not sha256"),
            Self::Digest => write!(f, "content address hash is not a canonical SRI digest"),
        }
    }
}

impl core::error::Error for ContentAddressError {}

fn clip(text: &str) -> String {
    text.split_at(text.floor_char_boundary(64)).0.to_owned()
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

/// Render digest bytes as Nix prints them: the inverse of [`decode_nix32`].
fn encode_nix32(bytes: &[u8]) -> String {
    let len = (bytes.len() * 8).div_ceil(5);
    (0..len)
        .rev()
        .map(|group| {
            let bit = group * 5;
            let byte = |i: usize| u16::from(bytes.get(i).copied().unwrap_or(0));
            let pair = byte(bit / 8) | byte(bit / 8 + 1) << 8;
            let digit = usize::from((pair >> (bit % 8)) & 0x1f);
            NIX32.get(digit).map_or('?', |b| char::from(*b))
        })
        .collect()
}

/// Decode padded standard base64, as Nix prints SRI digests. Unused low bits
/// must be zero, so one digest has one accepted spelling.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let body = bytes
        .strip_suffix(b"==")
        .or_else(|| bytes.strip_suffix(b"="));
    let body = body.unwrap_or(bytes);
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for c in body {
        let value = u32::try_from(ALPHABET.iter().position(|a| a == c)?).ok()?;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    (acc & ((1 << bits) - 1) == 0).then_some(out)
}

/// Whether `hash` is the canonical nix32 digest of `algorithm`, or `None`
/// for a hash type Nix content addresses do not use.
fn nix32_digest(algorithm: &str, hash: &str) -> Option<bool> {
    Some(match algorithm {
        "md5" => decode_nix32::<16>(hash).is_some(),
        "sha1" => decode_nix32::<20>(hash).is_some(),
        "sha256" => decode_nix32::<32>(hash).is_some(),
        "sha512" => decode_nix32::<64>(hash).is_some(),
        _ => return None,
    })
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
    nix32_digest(algorithm, hash) == Some(true)
}
