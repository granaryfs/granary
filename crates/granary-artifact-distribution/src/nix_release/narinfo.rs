// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Parse the qualified Nix client's uncompressed cache metadata. The URL
//! names the uncompressed SHA-256 digest, and the file and NAR hash and size
//! fields agree. Multiple Sig lines are supported, as in Nix's narinfo writer.
//! Signature verification authenticates the Nix path fingerprint.

use core::fmt;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig, general_purpose::STANDARD},
};

use super::path_info::NarHash;
use super::store_path::{NIX32, STORE_DIR, StoreBasename};

pub(super) const MAX_NARINFO_BYTES: usize = 1 << 20;

const SIGNATURE_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

const REQUIRED: &[&str] = &[
    "StorePath",
    "URL",
    "Compression",
    "FileHash",
    "FileSize",
    "NarHash",
    "NarSize",
    "References",
];
const OPTIONAL: &[&str] = &["Deriver", "System", "Sig", "CA"];

/// One object's metadata in the release cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarInfo {
    /// Basename of the full `StorePath`.
    pub store_path: StoreBasename,
    /// Canonical NAR hash, normalized to the path-info SRI form.
    pub nar_hash: NarHash,
    /// Uncompressed NAR length in bytes.
    pub nar_size: u64,
    /// Sorted, unique store basenames.
    pub references: Vec<StoreBasename>,
    /// Uncompressed NAR filename, relative to the cache's nar directory.
    pub file_name: String,
    /// Declared SHA-256 of the uncompressed NAR.
    pub file_hash: [u8; 32],
    /// Declared uncompressed NAR length in bytes.
    pub file_size: u64,
    nar_hash_nix32: String,
    signatures: Vec<(String, String)>,
}

/// A Nix Ed25519 public key parsed from `NAME:BASE64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPublicKey {
    name: String,
    bytes: [u8; 32],
}

impl core::str::FromStr for TrustedPublicKey {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (name, bytes) = decode_named_bytes(value)
            .ok_or("expected a Nix public key NAME:BASE64 with 32 Ed25519 key bytes")?;
        if has_small_order(&bytes) {
            return Err("refusing a small-order Ed25519 public key");
        }
        Ok(Self {
            name: name.to_owned(),
            bytes,
        })
    }
}

impl TrustedPublicKey {
    /// Ensure all entries for a signer name identify the same Ed25519 key.
    ///
    /// # Errors
    /// A signer name has more than one distinct key.
    pub fn validate_set(keys: &[Self]) -> Result<(), String> {
        let mut by_name = BTreeMap::new();
        for key in keys {
            if let Some(previous) = by_name.insert(&key.name, key.bytes)
                && previous != key.bytes
            {
                return Err(format!(
                    "conflicting Nix public keys for signer {}",
                    key.name
                ));
            }
        }
        Ok(())
    }
}

impl NarInfo {
    pub(super) fn has_trusted_signature(&self, keys: &[TrustedPublicKey]) -> bool {
        let fingerprint = self.fingerprint();
        for (name, encoded) in &self.signatures {
            let Some(key) = keys.iter().find(|key| key.name == *name) else {
                continue;
            };
            // Nix 2.34.6's base64::decode consumes sextets up to the first
            // '=' or end of input, returning only complete bytes.
            let data = encoded
                .split_once('=')
                .map_or(encoded.as_str(), |(data, _)| data);
            let mut signature = [0; 64];
            if SIGNATURE_BASE64.decode_slice(data, &mut signature).ok() != Some(signature.len()) {
                continue;
            }
            if UnparsedPublicKey::new(&ED25519, key.bytes)
                .verify(fingerprint.as_bytes(), &signature)
                .is_ok()
            {
                return true;
            }
        }
        false
    }

    fn fingerprint(&self) -> String {
        // Nix ValidPathInfo::fingerprint uses the full store paths in sorted
        // order and renders NarHash with the algorithm prefix and nix32.
        let mut text = format!(
            "1;{};{};{};",
            self.store_path.store_path(),
            self.nar_hash_nix32,
            self.nar_size
        );
        for (index, reference) in self.references.iter().enumerate() {
            if index != 0 {
                text.push(',');
            }
            text.push_str(STORE_DIR);
            text.push('/');
            text.push_str(reference.as_str());
        }
        text
    }
}

/// Why a narinfo was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NarInfoError {
    /// The metadata exceeded the size limit.
    TooLarge,
    /// Invalid UTF-8 or malformed field line.
    Syntax,
    /// An unrecognized key.
    UnknownKey,
    /// A recognized key appeared twice.
    Duplicate(&'static str),
    /// A required key was absent.
    Missing(&'static str),
    /// The named field contained an invalid value.
    Field(&'static str),
}

impl fmt::Display for NarInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "narinfo exceeds {MAX_NARINFO_BYTES} bytes"),
            Self::Syntax => f.write_str("malformed narinfo field line"),
            Self::UnknownKey => f.write_str("unknown narinfo key"),
            Self::Duplicate(key) => write!(f, "duplicate narinfo key {key}"),
            Self::Missing(key) => write!(f, "missing narinfo key {key}"),
            Self::Field(key) => write!(f, "invalid narinfo {key}"),
        }
    }
}

impl core::error::Error for NarInfoError {}

/// Parse and validate a single narinfo.
///
/// # Errors
/// Returns [`NarInfoError`] for any departure from the supported cache schema.
pub fn parse(bytes: &[u8]) -> Result<NarInfo, NarInfoError> {
    if bytes.len() > MAX_NARINFO_BYTES {
        return Err(NarInfoError::TooLarge);
    }
    if !bytes.ends_with(b"\n") {
        return Err(NarInfoError::Syntax);
    }
    let Fields {
        values: fields,
        signatures,
    } = read_fields(bytes, REQUIRED, OPTIONAL)?;
    let required = |key| fields.get(key).copied().ok_or(NarInfoError::Missing(key));
    let store_path = StoreBasename::from_store_path(required("StorePath")?)
        .map_err(|_| NarInfoError::Field("StorePath"))?;
    let nar_hash_nix32 = required("NarHash")?;
    let (_, nar_digest) = sha256(nar_hash_nix32).ok_or(NarInfoError::Field("NarHash"))?;
    let nar_hash = NarHash::parse(&format!("sha256-{}", STANDARD.encode(nar_digest)))
        .ok_or(NarInfoError::Field("NarHash"))?;
    let (hash_part, file_hash) =
        sha256(required("FileHash")?).ok_or(NarInfoError::Field("FileHash"))?;
    if required("Compression")? != "none" {
        return Err(NarInfoError::Field("Compression"));
    }
    if file_hash != nar_digest {
        return Err(NarInfoError::Field("FileHash"));
    }
    let size = |key| positive_size(required(key)?).ok_or(NarInfoError::Field(key));
    let nar_size = size("NarSize")?;
    let file_size = size("FileSize")?;
    if file_size != nar_size {
        return Err(NarInfoError::Field("FileSize"));
    }
    let file_name = format!("{hash_part}.nar");
    if required("URL")?.strip_prefix("nar/") != Some(file_name.as_str()) {
        return Err(NarInfoError::Field("URL"));
    }

    check_optional_metadata(&fields)?;
    let signatures = signatures
        .into_iter()
        .map(|value| {
            let (name, encoded) = value
                .split_once(':')
                .filter(|(name, _)| valid_key_name(name))
                .ok_or(NarInfoError::Field("Sig"))?;
            Ok((name.to_owned(), encoded.to_owned()))
        })
        .collect::<Result<_, NarInfoError>>()?;
    Ok(NarInfo {
        store_path,
        nar_hash,
        nar_size,
        references: references(required("References")?)?,
        file_name,
        file_hash,
        file_size,
        nar_hash_nix32: nar_hash_nix32.to_owned(),
        signatures,
    })
}

pub(super) struct Fields<'a> {
    pub(super) values: BTreeMap<&'static str, &'a str>,
    signatures: Vec<&'a str>,
}

pub(super) fn read_fields<'a>(
    bytes: &'a [u8],
    required: &[&'static str],
    optional: &[&'static str],
) -> Result<Fields<'a>, NarInfoError> {
    let text = core::str::from_utf8(bytes).map_err(|_| NarInfoError::Syntax)?;
    let mut fields = BTreeMap::new();
    let mut signatures = Vec::new();
    // Split on LF alone so CR in either narinfo or nix-cache-info is rejected.
    for line in text.split_terminator('\n') {
        let (key, value) = line.split_once(": ").ok_or(NarInfoError::Syntax)?;
        let key = required
            .iter()
            .chain(optional)
            .copied()
            .find(|known| *known == key)
            .ok_or(NarInfoError::UnknownKey)?;
        if !value.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
            return Err(NarInfoError::Field(key));
        }
        if key == "Sig" {
            signatures.push(value);
            continue;
        }
        if fields.insert(key, value).is_some() {
            return Err(NarInfoError::Duplicate(key));
        }
    }
    for key in required {
        if !fields.contains_key(key) {
            return Err(NarInfoError::Missing(key));
        }
    }
    Ok(Fields {
        values: fields,
        signatures,
    })
}

fn positive_size(text: &str) -> Option<u64> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|size| *size > 0)
}

fn references(text: &str) -> Result<Vec<StoreBasename>, NarInfoError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let invalid = |_| NarInfoError::Field("References");
    let mut refs = text
        .split(' ')
        .map(|name| StoreBasename::parse(name).map_err(invalid))
        .collect::<Result<Vec<_>, _>>()?;
    refs.sort_unstable();
    if refs.windows(2).any(|pair| matches!(pair, [a, b] if a == b)) {
        return Err(NarInfoError::Field("References"));
    }
    Ok(refs)
}

fn sha256(text: &str) -> Option<(&str, [u8; 32])> {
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

fn valid_key_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Encodings of the small-order Ed25519 points (sign bit ignored), the same
/// blocklist libsodium checks in `crypto_sign_verify_detached`, which is the
/// verifier stock Nix uses. AWS-LC's verification does not reject them, so a
/// trusted key equal to one of these could accept a signature made without
/// any secret key.
const SMALL_ORDER: [[u8; 32]; 7] = [
    // 0 (order 4)
    [0; 32],
    // 1 (order 1)
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ],
    // order 8
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // order 8
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    // p - 1 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p (non-canonical 0, order 4)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 (non-canonical 1, order 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Whether `key`, with its sign bit cleared, is a small-order point encoding.
fn has_small_order(key: &[u8; 32]) -> bool {
    let mut masked = *key;
    masked[31] &= 0x7f;
    SMALL_ORDER.contains(&masked)
}

fn decode_named_bytes<const N: usize>(value: &str) -> Option<(&str, [u8; N])> {
    let (name, encoded) = value.split_once(':')?;
    let mut bytes = [0; N];
    (valid_key_name(name) && STANDARD.decode_slice(encoded, &mut bytes).ok() == Some(N))
        .then_some((name, bytes))
}

fn check_optional_metadata(fields: &BTreeMap<&str, &str>) -> Result<(), NarInfoError> {
    if let Some(deriver) = fields.get("Deriver")
        && *deriver != "unknown-deriver"
        && (Path::new(deriver).extension() != Some(OsStr::new("drv"))
            || StoreBasename::parse(deriver).is_err())
    {
        return Err(NarInfoError::Field("Deriver"));
    }
    if let Some(system) = fields.get("System")
        && !valid_key_name(system)
    {
        return Err(NarInfoError::Field("System"));
    }
    if let Some(ca) = fields.get("CA")
        && !valid_content_address(ca)
    {
        return Err(NarInfoError::Field("CA"));
    }
    Ok(())
}

fn valid_content_address(text: &str) -> bool {
    if let Some(hash) = text.strip_prefix("text:") {
        return sha256(hash).is_some();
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

#[cfg(test)]
mod tests;
