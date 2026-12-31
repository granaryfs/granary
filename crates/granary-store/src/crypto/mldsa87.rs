// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Pure ML-DSA-87 signatures with an empty context and randomized signing.

use std::fmt;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use granary_core::signature::{
    KeyFingerprint, MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIG_LEN, SignatureAlgorithm,
};

use super::{CryptoError, VerifyError};

/// Length in bytes of the ML-DSA-87 seed.
pub const SEED_LEN: usize = 32;
/// Length in bytes of the raw ML-DSA-87 public key.
pub const PUBLIC_KEY_LEN: usize = MLDSA87_PUBLIC_KEY_LEN;
/// Length in bytes of the ML-DSA-87 signature.
pub const SIG_LEN: usize = MLDSA87_SIG_LEN;

const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Mldsa87;

/// An ML-DSA-87 signing key held by AWS-LC.
pub struct SigningKey {
    pair: PqdsaKeyPair,
}

impl fmt::Debug for SigningKey {
    /// Formats the type without exposing key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey").finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Derives the key pair from a borrowed 32-byte seed.
    ///
    /// The caller owns the seed and is responsible for wiping it. AWS-LC
    /// clears its key allocations on drop with its default allocator.
    ///
    /// # Errors
    /// Returns [`CryptoError::Backend`] if AWS-LC cannot derive the key pair.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, CryptoError> {
        let pair =
            PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(|_| CryptoError::Backend)?;
        Ok(Self { pair })
    }

    /// Borrows the raw 2,592-byte public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// Computes this signing key's fingerprint.
    ///
    /// # Errors
    /// Returns [`CryptoError::Backend`] if the derived public key cannot produce a fingerprint.
    pub fn fingerprint(&self) -> Result<KeyFingerprint, CryptoError> {
        fingerprint(self.public_key()).map_err(|_| CryptoError::Backend)
    }

    /// Signs the exact message bytes using pure ML-DSA-87 and an empty context.
    ///
    /// # Errors
    /// Returns [`CryptoError::Backend`] if AWS-LC fails to sign or reports
    /// an unexpected signature length.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; SIG_LEN], CryptoError> {
        let mut signature = [0; SIG_LEN];
        let written = self
            .pair
            .sign(message, &mut signature)
            .map_err(|_| CryptoError::Backend)?;
        if written != SIG_LEN {
            return Err(CryptoError::Backend);
        }
        Ok(signature)
    }
}

/// Computes the algorithm-tagged SHA-256 fingerprint of a raw public key.
///
/// # Errors
/// Returns [`VerifyError`] for an incorrect public key length or an invalid fingerprint.
pub fn fingerprint(public: &[u8]) -> Result<KeyFingerprint, VerifyError> {
    if public.len() != PUBLIC_KEY_LEN {
        return Err(VerifyError);
    }
    let domain = ALGORITHM
        .parameters()
        .fingerprint_domain
        .ok_or(VerifyError)?;
    let input = [domain, &[ALGORITHM as u8], public].concat();
    let hash = digest::digest(&digest::SHA256, &input);
    let digest = hash.as_ref().try_into().map_err(|_| VerifyError)?;
    KeyFingerprint::from_parts(ALGORITHM, digest).map_err(|_| VerifyError)
}

/// Verifies a pure ML-DSA-87 signature using a raw public key and an empty context.
///
/// # Errors
/// Returns [`VerifyError`] if either length is incorrect or verification fails.
fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
    if public.len() != PUBLIC_KEY_LEN || signature.len() != SIG_LEN {
        return Err(VerifyError);
    }
    UnparsedPublicKey::new(&ML_DSA_87, public)
        .verify(message, signature)
        .map_err(|_| VerifyError)
}

/// Checks the received key against the pinned fingerprint before verifying its signature.
///
/// # Errors
/// Returns [`VerifyError`] for an algorithm or key mismatch or if verification fails.
pub fn verify_pinned(
    pinned: KeyFingerprint,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    if pinned.algorithm() != ALGORITHM || pinned.digest() != fingerprint(public)?.digest() {
        return Err(VerifyError);
    }
    verify(public, message, signature)
}

#[cfg(test)]
mod tests;
