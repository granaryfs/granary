// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Signature algorithm IDs and canonical signing key fingerprints.

use std::fmt;
use std::str::FromStr;

use crate::encoding::{self, ParseHexError};
use crate::hash::DIGEST_LEN;

/// Raw Ed25519 public key length in bytes (RFC 8032).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub(crate) const ED25519_SIG_LEN: usize = 64;

/// Raw ML-DSA-87 public key length in bytes (FIPS 204).
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
/// ML-DSA-87 signature length in bytes (FIPS 204).
pub const MLDSA87_SIG_LEN: usize = 4627;

const FINGERPRINT_DOMAIN: &[u8] = b"granaryfs signing key v1\0";

/// Registered signature algorithms. Discriminants are the permanent wire IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// Ed25519, retained for existing record formats.
    Ed25519 = 0x01,
    /// Reserved ML-DSA-65.
    Mldsa65 = 0x02,
    /// Pure ML-DSA-87 with an empty context.
    Mldsa87 = 0x03,
    /// Recovery-only SLH-DSA-SHA2-256s.
    SlhDsaSha2_256s = 0x04,
    /// Combined ML-DSA-87 and ECDSA P-384 with SHA-384.
    Mldsa87P384 = 0x05,
    /// Reserved RFC 10073 composite.
    Rfc10073Mldsa87P384 = 0x06,
}

/// Registered signing suites. Discriminants are suite wire IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureSuite {
    /// Pure ML-DSA-87.
    Mldsa87 = 0x01,
    /// ML-DSA-87 combined with ECDSA P-384.
    Mldsa87P384 = 0x02,
}

impl SignatureSuite {
    /// Every supported signing suite, in wire ID order.
    pub const ALL: &'static [Self] = &[Self::Mldsa87, Self::Mldsa87P384];

    /// The exact stored name of this suite.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mldsa87 => "mldsa87",
            Self::Mldsa87P384 => "mldsa87-p384",
        }
    }

    /// Resolves an exact stored suite name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|suite| suite.name() == name)
    }

    /// The everyday signing algorithm for this suite.
    #[must_use]
    pub const fn algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Mldsa87 => SignatureAlgorithm::Mldsa87,
            Self::Mldsa87P384 => SignatureAlgorithm::Mldsa87P384,
        }
    }
}

/// Why an allowed signature suite set was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedSignatureSuitesError {
    /// No suite was supplied.
    Empty,
    /// A suite appeared more than once.
    Duplicate,
}

impl fmt::Display for AllowedSignatureSuitesError {
    /// Describes the refused suite set.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "allowed signature suite set is empty",
            Self::Duplicate => "duplicate allowed signature suite",
        })
    }
}

impl std::error::Error for AllowedSignatureSuitesError {}

/// A nonempty set of supported signature suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AllowedSignatureSuites(u8);

impl AllowedSignatureSuites {
    /// Maps each supported suite to its bit in the mask.
    const fn bit(suite: SignatureSuite) -> u8 {
        match suite {
            SignatureSuite::Mldsa87 => 1 << 0,
            SignatureSuite::Mldsa87P384 => 1 << 1,
        }
    }

    /// Allows every supported signature suite.
    #[must_use]
    pub const fn all() -> Self {
        Self(Self::bit(SignatureSuite::Mldsa87) | Self::bit(SignatureSuite::Mldsa87P384))
    }

    /// Builds a nonempty set from distinct supported suites.
    ///
    /// # Errors
    /// Returns [`AllowedSignatureSuitesError::Empty`] for an empty slice and
    /// [`AllowedSignatureSuitesError::Duplicate`] if any suite repeats.
    pub fn new(suites: &[SignatureSuite]) -> Result<Self, AllowedSignatureSuitesError> {
        if suites.is_empty() {
            return Err(AllowedSignatureSuitesError::Empty);
        }
        let mut mask = 0_u8;
        for &suite in suites {
            let bit = Self::bit(suite);
            if mask & bit != 0 {
                return Err(AllowedSignatureSuitesError::Duplicate);
            }
            mask |= bit;
        }
        Ok(Self(mask))
    }

    /// Checks whether `suite` is in this allowed set.
    #[must_use]
    pub const fn contains(self, suite: SignatureSuite) -> bool {
        self.0 & Self::bit(suite) != 0
    }
}

/// Signing mode associated with a registered algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureMode {
    /// RFC 8032 Ed25519.
    Ed25519,
    /// Pure ML-DSA with an empty context and randomized signing.
    PureEmptyContext,
    /// Hedged SLH-DSA signing.
    Hedged,
    /// Pure ML-DSA-87 with an empty context and ECDSA P-384 with SHA-384.
    /// Both signatures cover the same bytes and must verify.
    Hybrid,
    /// The ID is reserved.
    Reserved,
}

/// Signature suite roles to which the algorithm can be assigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningRole {
    /// Everyday and offline authority signatures.
    Everyday,
    /// Recovery and succession signatures.
    Recovery,
}

/// Metadata for one registered algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureParameters {
    /// Exact name in the algorithm registry.
    pub name: &'static str,
    /// Signing mode, including reservations.
    pub mode: SignatureMode,
    /// Fixed key length, when the registry defines one.
    pub public_key_len: Option<usize>,
    /// Fixed signature length, when the registry defines one.
    pub signature_len: Option<usize>,
    /// Signature suite role, if this algorithm can be assigned to one.
    pub role: Option<SigningRole>,
    /// Prefix of the fingerprint hash input, before the algorithm byte and raw key.
    pub fingerprint_domain: Option<&'static [u8]>,
}

impl SignatureAlgorithm {
    /// Every registered algorithm, in wire ID order.
    pub const ALL: &'static [Self] = &[
        Self::Ed25519,
        Self::Mldsa65,
        Self::Mldsa87,
        Self::SlhDsaSha2_256s,
        Self::Mldsa87P384,
        Self::Rfc10073Mldsa87P384,
    ];

    /// Parameters of this algorithm, independent of any record format.
    #[must_use]
    pub const fn parameters(self) -> SignatureParameters {
        use SignatureMode as Mode;
        use SigningRole as Role;

        match self {
            Self::Ed25519 => SignatureParameters {
                name: "ed25519",
                mode: Mode::Ed25519,
                public_key_len: Some(ED25519_PUBLIC_KEY_LEN),
                signature_len: Some(ED25519_SIG_LEN),
                role: None,
                fingerprint_domain: None,
            },
            Self::Mldsa65 => SignatureParameters {
                name: "mldsa65",
                mode: Mode::Reserved,
                public_key_len: Some(1952),
                signature_len: Some(3309),
                role: None,
                fingerprint_domain: None,
            },
            Self::Mldsa87 => SignatureParameters {
                name: "mldsa87",
                mode: Mode::PureEmptyContext,
                public_key_len: Some(MLDSA87_PUBLIC_KEY_LEN),
                signature_len: Some(MLDSA87_SIG_LEN),
                role: Some(Role::Everyday),
                fingerprint_domain: Some(FINGERPRINT_DOMAIN),
            },
            Self::SlhDsaSha2_256s => SignatureParameters {
                name: "slh-dsa-sha2-256s",
                mode: Mode::Hedged,
                public_key_len: Some(64),
                signature_len: Some(29_792),
                role: Some(Role::Recovery),
                fingerprint_domain: Some(FINGERPRINT_DOMAIN),
            },
            Self::Mldsa87P384 => SignatureParameters {
                name: "mldsa87-p384",
                mode: Mode::Hybrid,
                public_key_len: Some(MLDSA87_PUBLIC_KEY_LEN + 97),
                signature_len: Some(MLDSA87_SIG_LEN + 96),
                role: Some(Role::Everyday),
                fingerprint_domain: Some(FINGERPRINT_DOMAIN),
            },
            Self::Rfc10073Mldsa87P384 => SignatureParameters {
                name: "id-MLDSA87-ECDSA-P384-SHA512",
                mode: Mode::Reserved,
                public_key_len: None,
                signature_len: None,
                role: None,
                fingerprint_domain: None,
            },
        }
    }

    /// Finds an exact algorithm name, including registered reservations.
    fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|algorithm| algorithm.parameters().name == name)
    }

    /// Checks if this algorithm has a signing key fingerprint format.
    fn check_fingerprint_algorithm(self) -> Result<(), ParseKeyFingerprintError> {
        if self == Self::Ed25519 {
            return Err(ParseKeyFingerprintError::Ed25519);
        }
        if self.parameters().fingerprint_domain.is_none() {
            return Err(ParseKeyFingerprintError::ReservedAlgorithm(self));
        }
        Ok(())
    }
}

/// An unassigned signature algorithm byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownSignatureAlgorithm(pub u8);

impl fmt::Display for UnknownSignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown signature algorithm {:#04x}", self.0)
    }
}

impl std::error::Error for UnknownSignatureAlgorithm {}

impl TryFrom<u8> for SignatureAlgorithm {
    type Error = UnknownSignatureAlgorithm;

    /// Resolves a wire ID, including registered reservations.
    fn try_from(id: u8) -> Result<Self, Self::Error> {
        Self::ALL
            .iter()
            .copied()
            .find(|algorithm| *algorithm as u8 == id)
            .ok_or(UnknownSignatureAlgorithm(id))
    }
}

/// An algorithm and the nonzero SHA-256 fingerprint of a signing public key.
///
/// ```
/// use granary_core::signature::{KeyFingerprint, SignatureAlgorithm};
/// let fingerprint = KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, [0xab; 32])?;
/// let text = fingerprint.to_string();
/// assert_eq!(text.parse::<KeyFingerprint>()?, fingerprint);
/// # Ok::<(), granary_core::signature::ParseKeyFingerprintError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyFingerprint {
    algorithm: SignatureAlgorithm,
    digest: [u8; DIGEST_LEN],
}

impl KeyFingerprint {
    /// Assembles a fingerprint from its algorithm and digest.
    ///
    /// # Errors
    /// Refuses Ed25519, reserved algorithms and an all-zero digest.
    pub fn from_parts(
        algorithm: SignatureAlgorithm,
        digest: [u8; DIGEST_LEN],
    ) -> Result<Self, ParseKeyFingerprintError> {
        algorithm.check_fingerprint_algorithm()?;
        Self::from_digest(algorithm, digest)
    }

    /// Assembles a nonzero fingerprint after the algorithm has been checked.
    fn from_digest(
        algorithm: SignatureAlgorithm,
        digest: [u8; DIGEST_LEN],
    ) -> Result<Self, ParseKeyFingerprintError> {
        if digest == [0; DIGEST_LEN] {
            return Err(ParseKeyFingerprintError::ZeroDigest);
        }
        Ok(Self { algorithm, digest })
    }

    /// The algorithm bound to the digest.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// The full fingerprint digest.
    #[must_use]
    pub const fn digest(&self) -> &[u8; DIGEST_LEN] {
        &self.digest
    }
}

impl fmt::Display for KeyFingerprint {
    /// Writes the exact algorithm name followed by the lowercase digest.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}",
            self.algorithm.parameters().name,
            encoding::hex(&self.digest)
        )
    }
}

impl FromStr for KeyFingerprint {
    type Err = ParseKeyFingerprintError;

    /// Parses an exact algorithm name followed by 64 lowercase hex digits.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (name, digest) = text
            .split_once(':')
            .ok_or(ParseKeyFingerprintError::MissingSeparator)?;
        let algorithm = SignatureAlgorithm::from_name(name).ok_or_else(|| {
            ParseKeyFingerprintError::UnknownAlgorithm(name.chars().take(32).collect())
        })?;
        algorithm.check_fingerprint_algorithm()?;
        let digest = encoding::parse_hex(digest).map_err(ParseKeyFingerprintError::Hex)?;
        Self::from_digest(algorithm, digest)
    }
}

/// Why a signing key fingerprint was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseKeyFingerprintError {
    /// The algorithm and digest separator is absent.
    MissingSeparator,
    /// The name did not match a registry entry. The diagnostic keeps at most 32 characters.
    UnknownAlgorithm(String),
    /// Ed25519 keys use the legacy trust format.
    Ed25519,
    /// The registered algorithm is reserved.
    ReservedAlgorithm(SignatureAlgorithm),
    /// The digest is not exactly 64 lowercase hexadecimal digits.
    Hex(ParseHexError),
    /// The digest is all zeroes.
    ZeroDigest,
}

impl fmt::Display for ParseKeyFingerprintError {
    /// Describes the refused component without printing the fingerprint digest.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSeparator => f.write_str("missing signing key fingerprint separator"),
            Self::UnknownAlgorithm(name) => write!(f, "unknown signature algorithm {name:?}"),
            Self::Ed25519 => f.write_str("ed25519 is not accepted in signing key fingerprints"),
            Self::ReservedAlgorithm(algorithm) => write!(
                f,
                "signature algorithm {} is reserved",
                algorithm.parameters().name
            ),
            Self::Hex(error) => error.fmt(f),
            Self::ZeroDigest => f.write_str("signing key fingerprint digest is all zeroes"),
        }
    }
}

impl std::error::Error for ParseKeyFingerprintError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Hex(error) => Some(error),
            _ => None,
        }
    }
}

mod publisher_fingerprints {
    use super::{KeyFingerprint, fmt};

    const MAX_PUBLISHER_FINGERPRINTS: usize = 8;

    /// Why a publisher fingerprint set was refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PublisherFingerprintSetError {
        /// No fingerprint was supplied.
        Empty,
        /// More than eight fingerprints were supplied.
        TooMany,
        /// A fingerprint appeared more than once.
        Duplicate,
    }

    impl fmt::Display for PublisherFingerprintSetError {
        /// Describes the refused set without printing any fingerprint.
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(match self {
                Self::Empty => "publisher fingerprint set is empty",
                Self::TooMany => "too many publisher fingerprints",
                Self::Duplicate => "duplicate publisher fingerprint",
            })
        }
    }

    impl std::error::Error for PublisherFingerprintSetError {}

    /// One to eight distinct publisher fingerprints in input order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PublisherFingerprints(Vec<KeyFingerprint>);

    impl PublisherFingerprints {
        /// Copies a nonempty, bounded list after checking each fingerprint for repeats.
        ///
        /// # Errors
        /// Returns [`PublisherFingerprintSetError::Empty`] for no entries,
        /// [`PublisherFingerprintSetError::TooMany`] above eight entries, and
        /// [`PublisherFingerprintSetError::Duplicate`] if any entry repeats.
        pub fn new(fingerprints: &[KeyFingerprint]) -> Result<Self, PublisherFingerprintSetError> {
            if fingerprints.is_empty() {
                return Err(PublisherFingerprintSetError::Empty);
            }
            if fingerprints.len() > MAX_PUBLISHER_FINGERPRINTS {
                return Err(PublisherFingerprintSetError::TooMany);
            }

            let mut distinct = Vec::with_capacity(fingerprints.len());
            for &fingerprint in fingerprints {
                if distinct.contains(&fingerprint) {
                    return Err(PublisherFingerprintSetError::Duplicate);
                }
                distinct.push(fingerprint);
            }
            Ok(Self(distinct))
        }

        /// The validated fingerprints in input order.
        #[must_use]
        pub fn as_slice(&self) -> &[KeyFingerprint] {
            &self.0
        }

        /// Checks whether `fingerprint` is in this publisher fingerprint set.
        #[must_use]
        pub fn contains(&self, fingerprint: KeyFingerprint) -> bool {
            self.0.contains(&fingerprint)
        }
    }
}

pub use publisher_fingerprints::{PublisherFingerprintSetError, PublisherFingerprints};

#[cfg(test)]
mod tests;
