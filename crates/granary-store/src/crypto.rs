// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Ed25519 root signatures and ML-DSA-87 and hybrid signing primitives. aws-lc-rs is the one
//! crypto stack; the import paths below are the compile-verified
//! incantation — the `ed25519` module is private, everything lives in
//! `signature`, and the `KeyPair`/`AsBigEndian` traits must be in
//! scope.
//!
//! Ed25519 signatures cover a root's SIGNED PREFIX — the full canonical object
//! bytes from the first envelope byte through the last byte before the
//! signature section (`granary_core::root::signed_prefix`); the
//! envelope's type tag is the domain separator. This module is
//! byte-generic: it signs and verifies prefixes, it does not parse
//! roots.
//!
//! Ed25519 key material: the aws-lc-rs seed IS the RFC 8032 private key
//! (proven to test-vector conformance below), so committed test keys
//! are raw 32-byte seeds — portable to any Ed25519 implementation.
//! NO FIPS claim attaches to these signatures (the 1.18.0
//! fips module is submitted, not certified).

use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::{self, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use granary_core::signature::{KeyFingerprint, SignatureAlgorithm, SignatureSuite};

/// Ed25519 signature length — the only v1 root signature algorithm.
pub const SIG_LEN: usize = granary_core::root::ED25519_SIG_LEN;
/// Raw seed / public key / key-id lengths.
pub const SEED_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = granary_core::signature::ED25519_PUBLIC_KEY_LEN;
pub const KEY_ID_LEN: usize = 32;

/// Signing key import, generation, fingerprint or signing failure.
#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// A signing operation failed or returned unexpected key or signature data.
    Backend,
    /// AWS-LC refused the supplied key material, such as an inconsistent
    /// Ed25519 seed/public-key pair.
    BadKeyMaterial,
    /// The signing input does not end with this key's algorithm byte and key ID.
    WrongSignerSelector,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Backend => write!(f, "crypto backend failure"),
            Self::BadKeyMaterial => write!(f, "seed/public-key pair rejected"),
            Self::WrongSignerSelector => write!(f, "signing input does not name this key"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Signature verification failure — deliberately carries nothing: a
/// bad signature is a bad signature.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyError;

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "signature verification failed")
    }
}

impl std::error::Error for VerifyError {}

/// A signing key held in memory for one publish.
pub struct SigningKey {
    pair: Ed25519KeyPair,
    public: [u8; PUBLIC_KEY_LEN],
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_id", &key_id(&self.public))
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Generate a fresh keypair, returning the raw seed alongside so
    /// the caller can persist it (the seed IS the RFC 8032 private
    /// key).
    ///
    /// # Errors
    /// [`CryptoError::Backend`] on AWS-LC failure.
    pub fn generate() -> Result<(Self, [u8; SEED_LEN]), CryptoError> {
        let pair = Ed25519KeyPair::generate().map_err(|_| CryptoError::Backend)?;
        let seed_bin = pair
            .seed()
            .and_then(|s| s.as_be_bytes())
            .map_err(|_| CryptoError::Backend)?;
        let seed: [u8; SEED_LEN] = seed_bin
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::Backend)?;
        let public: [u8; PUBLIC_KEY_LEN] = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::Backend)?;
        Ok((Self { pair, public }, seed))
    }

    /// Reconstruct from a stored seed + its public key. The
    /// consistency-checking constructor is used deliberately
    /// (`from_seed_unchecked` cannot detect a swapped argument).
    ///
    /// # Errors
    /// [`CryptoError::BadKeyMaterial`] if the pair is inconsistent.
    pub fn from_seed_and_public_key(
        seed: &[u8; SEED_LEN],
        public: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<Self, CryptoError> {
        let pair = Ed25519KeyPair::from_seed_and_public_key(seed, public)
            .map_err(|_| CryptoError::BadKeyMaterial)?;
        Ok(Self {
            pair,
            public: *public,
        })
    }

    /// Reconstruct from a stored seed ALONE, deriving its public key.
    /// Unlike [`from_seed_and_public_key`](Self::from_seed_and_public_key),
    /// there is no second, independently-supplied public key here to be
    /// INCONSISTENT with — the "swapped argument" hazard that
    /// constructor's checking exists to catch cannot
    /// arise when the public key is not an input at all, only an
    /// output. This exists for recovering a lost/never-written `.pub`
    /// sidecar from its seed; it is not a substitute for the checking
    /// constructor when a caller DOES hold an independently-supplied
    /// public key to validate against — that path stays on
    /// `from_seed_and_public_key` deliberately.
    ///
    /// # Errors
    /// [`CryptoError::BadKeyMaterial`] if the seed is rejected by the
    /// backend (malformed — 32 bytes is always structurally valid, so
    /// unreachable in practice, kept for defense).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, CryptoError> {
        let pair =
            Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| CryptoError::BadKeyMaterial)?;
        let public: [u8; PUBLIC_KEY_LEN] = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::Backend)?;
        Ok(Self { pair, public })
    }

    /// The raw 32-byte public key.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// TUF-style key id of this key (SHA-256 of the raw public key).
    #[must_use]
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        key_id(&self.public)
    }

    /// Sign a root's signed prefix. Deterministic (RFC 8032): same
    /// key + same bytes → identical signature, every platform.
    #[must_use]
    pub fn sign(&self, signed_prefix: &[u8]) -> [u8; SIG_LEN] {
        let sig = self.pair.sign(signed_prefix);
        let mut out = [0u8; SIG_LEN];
        // Ed25519 signatures are exactly 64 bytes (RFC 8032); a
        // different length from AWS-LC would be a broken build, and
        // copy_from_slice panics are unreachable given the API
        // contract — enforced by the conformance test below.
        out.copy_from_slice(sig.as_ref());
        out
    }
}

/// TUF-style key id: SHA-256 over the raw 32-byte public key — of the
/// KEY BYTES, never of any envelope or encoding around them.
#[must_use]
pub fn key_id(public: &[u8; PUBLIC_KEY_LEN]) -> [u8; KEY_ID_LEN] {
    let d = digest::digest(&digest::SHA256, public);
    let mut out = [0u8; KEY_ID_LEN];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes the registered fingerprint for a raw public key of the registered length.
fn fingerprint_public_key(
    algorithm: SignatureAlgorithm,
    public: &[u8],
) -> Result<KeyFingerprint, VerifyError> {
    let parameters = algorithm.parameters();
    if parameters.public_key_len != Some(public.len()) {
        return Err(VerifyError);
    }
    let domain = parameters.fingerprint_domain.ok_or(VerifyError)?;
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(domain);
    hash.update(&[algorithm as u8]);
    hash.update(public);
    let digest = hash.finish().as_ref().try_into().map_err(|_| VerifyError)?;
    KeyFingerprint::from_parts(algorithm, digest).map_err(|_| VerifyError)
}

/// Checks the trailing algorithm byte and key ID in a signing input.
fn has_signer_selector(message: &[u8], fingerprint: KeyFingerprint) -> bool {
    message
        .strip_suffix(fingerprint.digest())
        .and_then(|prefix| prefix.last())
        == Some(&(fingerprint.algorithm() as u8))
}

/// Verify one signature over a root's signed prefix.
///
/// # Errors
/// [`VerifyError`] — a bad signature is a bad signature.
pub fn verify(
    public: &[u8; PUBLIC_KEY_LEN],
    signed_prefix: &[u8],
    sig: &[u8; SIG_LEN],
) -> Result<(), VerifyError> {
    UnparsedPublicKey::new(&signature::ED25519, public)
        .verify(signed_prefix, sig)
        .map_err(|_| VerifyError)
}

/// Checks if an Ed25519 public key can be admitted as a trusted signing key.
fn is_trusted_public_key(public: &[u8; PUBLIC_KEY_LEN]) -> bool {
    *public != [0; PUBLIC_KEY_LEN]
}

/// Verifies a signature under the pinned verifier selected by `suite`.
///
/// # Errors
/// Returns [`VerifyError`] when that verifier refuses the key, the selector or the signature.
fn verify_suite_pinned(
    suite: SignatureSuite,
    pinned: KeyFingerprint,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    match suite {
        SignatureSuite::Mldsa87 => mldsa87::verify_pinned(pinned, public, message, signature),
        SignatureSuite::Mldsa87P384 => {
            mldsa87_p384::verify_pinned(pinned, public, message, signature)
        }
    }
}

pub mod control_cover;
pub mod mldsa87;
pub mod mldsa87_p384;
pub mod record;
mod root_check;
pub use root_check::alpha as alpha_root;
#[cfg(test)]
pub(crate) use root_check::draft;
#[cfg(all(test, feature = "codec"))]
pub(crate) use root_check::signed_root;
pub use root_check::{
    HeadError, MissingRootSigner, RootComparison, TrustedKeys, TrustedKeysError, check_head,
    check_signatures, compare_signed_roots, missing_root_signer, root_decision_id,
    verify_root_signers,
};

#[cfg(test)]
mod tests;

pub mod signer;
pub mod signing_key_file;
