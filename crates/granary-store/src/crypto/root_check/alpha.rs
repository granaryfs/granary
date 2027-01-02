// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Signing, head checks, and decision comparison for alpha volume roots.

use std::fmt;

use granary_core::root::alpha::{
    self, AlphaRootDoc, DecodeAlphaRootError, DecodedAlphaRoot, EncodeAlphaRootError,
};
use granary_core::root::{self, RootHeader, RootLocationError};
use granary_core::signature::{
    AllowedSignatureSuites, KeyFingerprint, PublisherFingerprints, SignatureSuite,
};

use crate::crypto::signer::{Signer, SigningError};
use crate::crypto::verify_suite_pinned;

/// Why an alpha root could not be signed and encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlphaSignError {
    /// The signer's suite is not allowed for creation.
    SuiteNotAllowed(SignatureSuite),
    /// The header or assembled alpha root violated wire encoding rules.
    Encode(EncodeAlphaRootError),
    /// The signer failed to produce a verified signature.
    Sign(SigningError),
}

impl fmt::Display for AlphaSignError {
    /// Describes why signing failed without printing key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SuiteNotAllowed(suite) => {
                write!(
                    f,
                    "signature suite {} is not allowed for creation",
                    suite.name()
                )
            }
            Self::Encode(error) => error.fmt(f),
            Self::Sign(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AlphaSignError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SuiteNotAllowed(_) => None,
            Self::Encode(error) => Some(error),
            Self::Sign(error) => Some(error),
        }
    }
}

/// Why an alpha root record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlphaHeadError {
    /// The bytes are not a strictly valid alpha root, or identify a legacy v1 root.
    Decode(DecodeAlphaRootError),
    /// The root names another volume or sequence than expected.
    Location(RootLocationError),
    /// The publisher is trusted, but the record's suite is not in the allowed set.
    SuiteNotAllowed(SignatureSuite),
    /// The record's publisher fingerprint is not in the trusted set.
    UntrustedPublisher(KeyFingerprint),
    /// The signature failed pinned verification for this trusted publisher;
    /// this also covers an inline public key that does not match the trusted fingerprint.
    BadSignature(KeyFingerprint),
}

impl fmt::Display for AlphaHeadError {
    /// Describes why the alpha root was refused without printing key bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(error @ DecodeAlphaRootError::LegacyFormat) => error.fmt(f),
            Self::Decode(error @ DecodeAlphaRootError::Decode(_)) => {
                write!(f, "alpha root does not decode: {error}")
            }
            Self::Location(error) => error.fmt(f),
            Self::SuiteNotAllowed(suite) => {
                write!(f, "signature suite {} is not allowed", suite.name())
            }
            Self::UntrustedPublisher(fingerprint) => {
                write!(f, "alpha root publisher {fingerprint} is not trusted")
            }
            Self::BadSignature(fingerprint) => {
                write!(
                    f,
                    "alpha root signature verification failed for publisher {fingerprint}"
                )
            }
        }
    }
}

impl std::error::Error for AlphaHeadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            Self::Location(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecodeAlphaRootError> for AlphaHeadError {
    fn from(error: DecodeAlphaRootError) -> Self {
        Self::Decode(error)
    }
}

impl From<RootLocationError> for AlphaHeadError {
    fn from(error: RootLocationError) -> Self {
        Self::Location(error)
    }
}

/// How two stored records compare, and what was checked for that answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlphaRootComparison {
    /// Equal bytes; nothing else was decoded or checked.
    Identical,
    /// Different bytes with the same signed prefix and both signatures verified under a
    /// trusted publisher.
    SameDecision,
    /// Equal headers, but a different suite or publisher fingerprint.
    ///
    /// A side marked trusted was verified under the allowed suite and trusted publisher set;
    /// a side marked untrusted was not verified.
    DifferentSigner {
        /// Whether the left record's publisher was trusted and its signature verified.
        left_trusted: bool,
        /// Whether the right record's publisher was trusted and its signature verified.
        right_trusted: bool,
    },
    /// The root headers differ.
    ///
    /// Returned before any suite, trust, or signature check so a decision can still be told
    /// apart after its publisher is removed; this answer authenticates neither record.
    DifferentContent,
    /// Different bytes with the same signed prefix whose publisher is outside the trusted set;
    /// neither signature was checked.
    UntrustedPublisher(KeyFingerprint),
}

/// Signs and encodes a complete alpha root using `signer`'s suite, fingerprint, and public key.
///
/// Signing is synchronous and can block; callers on async executors must dispatch blocking
/// signers off the executor. Two calls on the same header and signer can return different
/// verified bytes.
///
/// This function does not know which publishers readers trust: readers check that through
/// [`check_head`]. It does not refuse the reserved sequence [`u64::MAX`] either, so a caller must
/// refuse it before signing (see [`granary_core::rootstore::is_reserved_seq`]).
///
/// # Errors
/// Returns [`AlphaSignError::SuiteNotAllowed`] before calling `signer`,
/// [`AlphaSignError::Encode`] if `header` is invalid, or [`AlphaSignError::Sign`] if `signer`
/// fails or rejects its backend answer.
pub fn sign_root(
    header: &RootHeader,
    signer: &Signer,
    allowed_suites: AllowedSignatureSuites,
) -> Result<Vec<u8>, AlphaSignError> {
    let suite = signer.suite();
    if !allowed_suites.contains(suite) {
        return Err(AlphaSignError::SuiteNotAllowed(suite));
    }
    let fingerprint = signer.fingerprint();
    let prefix =
        alpha::signing_prefix_of(header, suite, fingerprint).map_err(AlphaSignError::Encode)?;
    let signature = signer.sign(&prefix).map_err(AlphaSignError::Sign)?;
    let doc = AlphaRootDoc {
        header: header.clone(),
        suite,
        fingerprint,
        public_key: signer.public_key(),
        signature: &signature,
    };
    alpha::encode_root(&doc).map_err(AlphaSignError::Encode)
}

/// Checks the suite and the signature of a decoded alpha root when its publisher is trusted.
///
/// Returns `Ok(true)` when the publisher is in `trusted` and its signature verifies.
/// Returns `Ok(false)` when the publisher is outside `trusted`, without checking the suite
/// or the signature; callers that require a trusted publisher must reject `Ok(false)` rather
/// than dropping it.
///
/// # Errors
/// Returns [`AlphaHeadError::SuiteNotAllowed`] when a trusted publisher's suite is disallowed, or
/// [`AlphaHeadError::BadSignature`] when its signature fails verification.
fn verify_trusted_signer(
    decoded: &DecodedAlphaRoot<'_>,
    trusted: &PublisherFingerprints,
    allowed_suites: AllowedSignatureSuites,
) -> Result<bool, AlphaHeadError> {
    let fingerprint = decoded.doc.fingerprint;
    if !trusted.contains(fingerprint) {
        return Ok(false);
    }
    if !allowed_suites.contains(decoded.doc.suite) {
        return Err(AlphaHeadError::SuiteNotAllowed(decoded.doc.suite));
    }
    verify_suite_pinned(
        decoded.doc.suite,
        fingerprint,
        decoded.doc.public_key,
        decoded.signed_prefix,
        decoded.doc.signature,
    )
    .map_err(|_| AlphaHeadError::BadSignature(fingerprint))?;
    Ok(true)
}

/// Checks an alpha root as the head of `volume` at `seq`.
///
/// Checks run in order: strict decode, volume, sequence, trusted publisher fingerprint,
/// allowed suite, and pinned signature verification over the received signed prefix.
///
/// # Errors
/// Returns [`AlphaHeadError`] naming the first violated rule.
pub fn check_head<'a>(
    bytes: &'a [u8],
    volume: &str,
    seq: u64,
    trusted: &PublisherFingerprints,
    allowed_suites: AllowedSignatureSuites,
) -> Result<DecodedAlphaRoot<'a>, AlphaHeadError> {
    let decoded = alpha::decode_root(bytes)?;
    root::check_expected_location(
        &decoded.doc.header.volume,
        decoded.doc.header.seq,
        volume,
        seq,
    )?;
    if !verify_trusted_signer(&decoded, trusted, allowed_suites)? {
        return Err(AlphaHeadError::UntrustedPublisher(decoded.doc.fingerprint));
    }
    Ok(decoded)
}

/// Compares two alpha root records by exact bytes, then by signed content and signer.
///
/// Volume and sequence are not checked for any answer. Because ML-DSA signatures are
/// randomized, a retry can produce different bytes and a different record hash for the same
/// decision; a caller that keeps a record must keep the stored bytes rather than its own.
/// Only [`AlphaRootComparison::SameDecision`] and a side that
/// [`AlphaRootComparison::DifferentSigner`] marks trusted had their signatures verified.
///
/// # Errors
/// Returns [`AlphaHeadError`] if a different record fails decode or names a legacy v1 root.
/// With matching headers, it also refuses a trusted publisher's record that uses a disallowed
/// suite or fails signature verification.
pub fn compare_signed_roots(
    left: &[u8],
    right: &[u8],
    trusted: &PublisherFingerprints,
    allowed_suites: AllowedSignatureSuites,
) -> Result<AlphaRootComparison, AlphaHeadError> {
    if left == right {
        return Ok(AlphaRootComparison::Identical);
    }
    let left_decoded = alpha::decode_root(left)?;
    let right_decoded = alpha::decode_root(right)?;
    if left_decoded.doc.header != right_decoded.doc.header {
        return Ok(AlphaRootComparison::DifferentContent);
    }
    let left_trusted = verify_trusted_signer(&left_decoded, trusted, allowed_suites)?;
    let right_trusted = verify_trusted_signer(&right_decoded, trusted, allowed_suites)?;
    if left_decoded.signed_prefix != right_decoded.signed_prefix {
        return Ok(AlphaRootComparison::DifferentSigner {
            left_trusted,
            right_trusted,
        });
    }
    // Equal signed prefixes carry the same publisher fingerprint, so both sides have the
    // same trust status by construction and both verified above when `left_trusted` is true.
    if left_trusted {
        Ok(AlphaRootComparison::SameDecision)
    } else {
        Ok(AlphaRootComparison::UntrustedPublisher(
            left_decoded.doc.fingerprint,
        ))
    }
}

#[cfg(test)]
mod tests;
