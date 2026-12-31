// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Pure ML-DSA-87 signatures with an empty context and randomized signing.

use std::fmt;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use granary_core::signature::{
    KeyFingerprint, MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIG_LEN, SignatureAlgorithm,
};

use super::{CryptoError, VerifyError, fingerprint_public_key, has_signer_selector};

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

    /// Generates a key pair with the AWS-LC key generator.
    pub(super) fn generate() -> Result<Self, CryptoError> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| CryptoError::Backend)?;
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

    /// Signs the complete input, including the trailing ML-DSA-87 algorithm byte and key ID.
    ///
    /// The caller supplies the complete signing input for its record format, including the suite.
    ///
    /// # Errors
    /// Returns [`CryptoError::WrongSignerSelector`] if the input does not name this key.
    /// Returns [`CryptoError::Backend`] if fingerprinting or signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; SIG_LEN], CryptoError> {
        if !has_signer_selector(message, self.fingerprint()?) {
            return Err(CryptoError::WrongSignerSelector);
        }
        self.sign_raw(message)
    }

    /// Signs with pure ML-DSA-87 and an empty context after the caller checks its selector.
    pub(super) fn sign_raw(&self, message: &[u8]) -> Result<[u8; SIG_LEN], CryptoError> {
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
    fingerprint_public_key(ALGORITHM, public)
}

pub(super) mod raw {
    use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};

    use super::{PUBLIC_KEY_LEN, SIG_LEN, VerifyError};

    /// Verifies a pure ML-DSA-87 signature with an empty context and no selector check.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if either length is incorrect or verification fails.
    pub(in crate::crypto) fn verify(
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        if public.len() != PUBLIC_KEY_LEN || signature.len() != SIG_LEN {
            return Err(VerifyError);
        }
        UnparsedPublicKey::new(&ML_DSA_87, public)
            .verify(message, signature)
            .map_err(|_| VerifyError)
    }
}

/// Verifies a signature after checking the pinned fingerprint and trailing signer selector.
///
/// The input ends in the ML-DSA-87 algorithm byte and the key ID of the pinned key.
/// The pin must come from trusted configuration, never from the sender of the key.
///
/// # Errors
/// Returns [`VerifyError`] for a mismatched pin or selector, incorrect lengths or an invalid signature.
pub fn verify_pinned(
    pinned: KeyFingerprint,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    let received = fingerprint(public)?;
    if pinned != received || !has_signer_selector(message, received) {
        return Err(VerifyError);
    }
    raw::verify(public, message, signature)
}

#[cfg(test)]
mod tests;
