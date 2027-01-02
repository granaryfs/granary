// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The alpha volume root wire format and its signing boundary.

use std::fmt;

use super::{
    EncodeRootError, KEY_ID_LEN, ROOT_MAX_BYTES, ROOT_V1_SIGNED_PREFIX_MAX, RootFormat, RootHeader,
    invalid, take_header_fields, write_header_fields,
};
use crate::encoding::{self, DecodeError, ObjectType};
use crate::hash::GrainId;
use crate::signature::{KeyFingerprint, SignatureSuite};

/// Maximum alpha signing input through the suite, algorithm and key ID.
pub const ROOT_ALPHA_SIGNED_PREFIX_MAX: usize = ROOT_V1_SIGNED_PREFIX_MAX + 2 + KEY_ID_LEN;

/// Maximum stored alpha root with the ML-DSA-87 suite.
pub const ROOT_ALPHA_STANDARD_MAX_ENCODABLE: usize = max_encoded_len(SignatureSuite::Mldsa87);
/// Maximum stored alpha root with the ML-DSA-87 and P-384 suite.
pub const ROOT_ALPHA_HYBRID_MAX_ENCODABLE: usize = max_encoded_len(SignatureSuite::Mldsa87P384);

const _: () = {
    assert!(ROOT_V1_SIGNED_PREFIX_MAX == 508);
    assert!(ROOT_ALPHA_SIGNED_PREFIX_MAX == 542);
    assert!(ROOT_ALPHA_STANDARD_MAX_ENCODABLE == 7_761);
    assert!(ROOT_ALPHA_HYBRID_MAX_ENCODABLE == 7_954);
    assert!(ROOT_ALPHA_HYBRID_MAX_ENCODABLE as u64 <= ROOT_MAX_BYTES);
};

/// The maximum frame size when the suite defines fixed evidence lengths.
const fn max_encoded_len(suite: SignatureSuite) -> usize {
    match evidence_lengths(suite) {
        Some((key, sig)) => ROOT_ALPHA_SIGNED_PREFIX_MAX + key + sig,
        None => 0,
    }
}

/// Returns the registry's fixed raw key and signature widths.
const fn evidence_lengths(suite: SignatureSuite) -> Option<(usize, usize)> {
    let parameters = suite.algorithm().parameters();
    match (parameters.public_key_len, parameters.signature_len) {
        (Some(key), Some(sig)) => Some((key, sig)),
        _ => None,
    }
}

/// An alpha root with one publisher's raw signature evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlphaRootDoc<'a> {
    pub header: RootHeader,
    pub suite: SignatureSuite,
    pub fingerprint: KeyFingerprint,
    pub public_key: &'a [u8],
    pub signature: &'a [u8],
}

/// A structurally valid alpha root and the exact bytes the publisher signs.
#[derive(Debug)]
pub struct DecodedAlphaRoot<'a> {
    pub doc: AlphaRootDoc<'a>,
    /// Received bytes through the key ID, followed on the wire by the raw evidence.
    pub signed_prefix: &'a [u8],
    frame: &'a [u8],
}

impl DecodedAlphaRoot<'_> {
    /// Hashes the complete received frame, including its raw signature evidence.
    #[must_use]
    pub fn id(&self) -> GrainId {
        GrainId::of(self.frame)
    }
}

/// Why a received frame could not be decoded as an alpha root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeAlphaRootError {
    /// The envelope identifies a legacy v1 root.
    LegacyFormat,
    /// A field or frame boundary is invalid for the alpha codec.
    Decode(DecodeError),
}

impl fmt::Display for DecodeAlphaRootError {
    /// Describes the failed format or field.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LegacyFormat => f.write_str("legacy v1 root format"),
            Self::Decode(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for DecodeAlphaRootError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LegacyFormat => None,
            Self::Decode(error) => Some(error),
        }
    }
}

impl From<DecodeError> for DecodeAlphaRootError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

/// Why an alpha root could not be serialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeAlphaRootError {
    /// A common header field violates its wire constraints.
    Header(EncodeRootError),
    /// The fingerprint algorithm differs from the suite's publisher algorithm.
    AlgorithmMismatch,
    /// The supplied evidence does not have the suite's fixed widths.
    EvidenceLength,
}

impl fmt::Display for EncodeAlphaRootError {
    /// Describes the field that cannot be serialized.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(error) => error.fmt(f),
            Self::AlgorithmMismatch => f.write_str("alpha root suite and algorithm mismatch"),
            Self::EvidenceLength => f.write_str("invalid alpha root key or signature length"),
        }
    }
}

impl std::error::Error for EncodeAlphaRootError {}

/// Serializes the alpha header and signer selector for signing.
///
/// # Errors
/// Returns [`EncodeAlphaRootError::Header`] for an invalid header or
/// [`EncodeAlphaRootError::AlgorithmMismatch`] when `fingerprint`'s algorithm does not match
/// `suite`.
pub fn signing_prefix_of(
    header: &RootHeader,
    suite: SignatureSuite,
    fingerprint: KeyFingerprint,
) -> Result<Vec<u8>, EncodeAlphaRootError> {
    if suite.algorithm() != fingerprint.algorithm() {
        return Err(EncodeAlphaRootError::AlgorithmMismatch);
    }
    let mut out = encoding::envelope_with_version(ObjectType::Root, RootFormat::Alpha as u8);
    write_header_fields(header, &mut out).map_err(EncodeAlphaRootError::Header)?;
    out.push(suite as u8);
    out.push(fingerprint.algorithm() as u8);
    out.extend_from_slice(fingerprint.digest());
    Ok(out)
}

/// Serializes an alpha root with fixed-width raw evidence.
///
/// # Errors
/// Returns an error for an invalid header, selector or evidence length.
pub fn encode_root(doc: &AlphaRootDoc<'_>) -> Result<Vec<u8>, EncodeAlphaRootError> {
    let mut out = signing_prefix_of(&doc.header, doc.suite, doc.fingerprint)?;
    if evidence_lengths(doc.suite) != Some((doc.public_key.len(), doc.signature.len())) {
        return Err(EncodeAlphaRootError::EvidenceLength);
    }
    out.extend_from_slice(doc.public_key);
    out.extend_from_slice(doc.signature);
    Ok(out)
}

/// Decodes an entire alpha root and borrows its received signing prefix.
///
/// Callers establish head eligibility and authenticate the evidence separately.
///
/// # Errors
/// Returns [`DecodeAlphaRootError::LegacyFormat`] for a v1 root envelope and
/// [`DecodeAlphaRootError::Decode`] for an invalid or unsupported alpha frame.
pub fn decode_root(bytes: &[u8]) -> Result<DecodedAlphaRoot<'_>, DecodeAlphaRootError> {
    let (kind, version, cursor) = encoding::open_envelope_prefix(bytes)?;
    if kind != ObjectType::Root {
        return Err(invalid("object type (want root)").into());
    }
    if version == RootFormat::V1 as u8 {
        return Err(DecodeAlphaRootError::LegacyFormat);
    }
    if version != RootFormat::Alpha as u8 {
        return Err(DecodeError::UnknownVersion { version }.into());
    }
    let (header, mut cursor) = take_header_fields(cursor, RootFormat::Alpha)?;
    let suite_tag = cursor.u8()?;
    let algorithm_tag = cursor.u8()?;
    let suite = SignatureSuite::ALL
        .iter()
        .copied()
        .find(|suite| *suite as u8 == suite_tag && suite.algorithm() as u8 == algorithm_tag)
        .ok_or_else(|| invalid("alpha root suite and algorithm"))?;
    let fingerprint = KeyFingerprint::from_parts(suite.algorithm(), cursor.array()?)
        .map_err(|_| invalid("alpha root publisher fingerprint"))?;
    let signed_prefix = cursor.consumed_bytes(bytes)?;
    let (key_len, sig_len) =
        evidence_lengths(suite).ok_or_else(|| invalid("alpha root evidence lengths"))?;
    let public_key = cursor.take(key_len)?;
    let signature = cursor.take(sig_len)?;
    cursor.finish()?;
    Ok(DecodedAlphaRoot {
        doc: AlphaRootDoc {
            header,
            suite,
            fingerprint,
            public_key,
            signature,
        },
        signed_prefix,
        frame: bytes,
    })
}

#[cfg(test)]
pub(crate) mod tests;
