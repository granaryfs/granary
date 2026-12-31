// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! ML-DSA-87 and P-384/SHA-384 as one signing algorithm with a single pin.

use std::fmt;

use aws_lc_rs::encoding::{AsBigEndian as _, EcPrivateKeyBin};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair};
use granary_core::signature::{KeyFingerprint, SignatureAlgorithm};

use super::{CryptoError, VerifyError, fingerprint_public_key, has_signer_selector, mldsa87};

mod p384;
#[cfg(test)]
pub(super) mod tests;

/// Length of the ML-DSA-87 key followed by the uncompressed P-384 point.
pub const PUBLIC_KEY_LEN: usize = mldsa87::PUBLIC_KEY_LEN + p384::PUBLIC_KEY_LEN;
/// Length of the ML-DSA-87 signature followed by the fixed-width P-384 signature.
pub const SIG_LEN: usize = mldsa87::SIG_LEN + p384::SIG_LEN;

pub(super) const PRIVATE_SCALAR_LEN: usize = p384::SCALAR_LEN;

const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Mldsa87P384;

/// A signing key whose two component keys are dedicated to this hybrid algorithm.
pub struct SigningKey {
    mldsa: mldsa87::SigningKey,
    p384: EcdsaKeyPair,
    public: [u8; PUBLIC_KEY_LEN],
}

impl fmt::Debug for SigningKey {
    /// Formats the type without exposing key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey").finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Restores a hybrid key from a seed and a big-endian P-384 scalar.
    ///
    /// Both secrets must be independent and dedicated to this hybrid key.
    /// The caller owns and wipes the borrowed secrets and, when restoring an
    /// existing key, compares its fingerprint with the expected one.
    ///
    /// # Errors
    /// Returns [`CryptoError::Backend`] if key import fails.
    pub fn from_parts(
        mldsa_seed: &[u8; mldsa87::SEED_LEN],
        p384_scalar: &[u8; p384::SCALAR_LEN],
    ) -> Result<Self, CryptoError> {
        Self::new(
            mldsa87::SigningKey::from_seed(mldsa_seed)?,
            p384::from_scalar(p384_scalar)?,
        )
    }

    /// Generates the two keys with independent AWS-LC key-generation calls.
    ///
    /// # Errors
    /// Returns [`CryptoError::Backend`] if key generation fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Self::new(
            mldsa87::SigningKey::generate()?,
            EcdsaKeyPair::generate(p384::SIGNING_ALGORITHM).map_err(|_| CryptoError::Backend)?,
        )
    }

    /// Derives the ML-DSA half and generates an independent P-384 half for a key file.
    pub(super) fn generate_from_seed(
        seed: &[u8; mldsa87::SEED_LEN],
    ) -> Result<(Self, EcPrivateKeyBin<'static>), CryptoError> {
        let mldsa = mldsa87::SigningKey::from_seed(seed)?;
        let ec =
            EcdsaKeyPair::generate(p384::SIGNING_ALGORITHM).map_err(|_| CryptoError::Backend)?;
        let scalar = ec
            .private_key()
            .as_be_bytes()
            .map_err(|_| CryptoError::Backend)?;
        if scalar.as_ref().len() != PRIVATE_SCALAR_LEN {
            return Err(CryptoError::Backend);
        }
        Ok((Self::new(mldsa, ec)?, scalar))
    }

    /// Assembles the hybrid key and checks the lengths returned by AWS-LC.
    fn new(mldsa: mldsa87::SigningKey, p384: EcdsaKeyPair) -> Result<Self, CryptoError> {
        let mut public = [0; PUBLIC_KEY_LEN];
        let (ml_public, ec_public) = public.split_at_mut(mldsa87::PUBLIC_KEY_LEN);
        let ml: &[u8; mldsa87::PUBLIC_KEY_LEN] = mldsa
            .public_key()
            .try_into()
            .map_err(|_| CryptoError::Backend)?;
        let ec: &[u8; p384::PUBLIC_KEY_LEN] = p384
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::Backend)?;
        ml_public.copy_from_slice(ml);
        ec_public.copy_from_slice(ec);
        Ok(Self {
            mldsa,
            p384,
            public,
        })
    }

    /// Borrows the raw hybrid public key.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// Computes the algorithm-tagged fingerprint of both keys.
    ///
    /// # Errors
    /// Returns [`CryptoError::Backend`] if the public key cannot produce a fingerprint.
    pub fn fingerprint(&self) -> Result<KeyFingerprint, CryptoError> {
        fingerprint(self.public_key()).map_err(|_| CryptoError::Backend)
    }

    /// Signs the exact input bytes, including the trailing hybrid algorithm byte and key ID.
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

    /// Signs both halves after the caller checks the input selector.
    pub(super) fn sign_raw(&self, message: &[u8]) -> Result<[u8; SIG_LEN], CryptoError> {
        let ml = self.mldsa.sign_raw(message)?;
        let ec = p384::sign(&self.p384, message)?;
        let mut signature = [0; SIG_LEN];
        let (ml_out, ec_out) = signature.split_at_mut(mldsa87::SIG_LEN);
        ml_out.copy_from_slice(&ml);
        ec_out.copy_from_slice(&ec);
        Ok(signature)
    }
}

/// Checks the length and canonical P-384 point of a hybrid public key.
pub(super) fn check_public_key(public: &[u8]) -> Result<(), VerifyError> {
    let (_, point) = public
        .split_at_checked(mldsa87::PUBLIC_KEY_LEN)
        .ok_or(VerifyError)?;
    p384::parse_public_key(point).map(|_| ())
}

/// Computes a fingerprint over both received public key components.
///
/// # Errors
/// Returns [`VerifyError`] for an incorrect public key length or an invalid fingerprint.
pub fn fingerprint(public: &[u8]) -> Result<KeyFingerprint, VerifyError> {
    fingerprint_public_key(ALGORITHM, public)
}

/// Verifies both signature components over the same input after checking its pin.
///
/// The input ends in the hybrid algorithm byte and the key ID of the pinned pair.
/// The pin must come from trusted configuration, never from the sender of the key.
///
/// # Errors
/// Returns one [`VerifyError`] for a mismatched pin or selector, incorrect
/// lengths, an invalid encoding or an invalid signature.
pub fn verify_pinned(
    pinned: KeyFingerprint,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    let received = fingerprint(public)?;
    if pinned != received || !has_signer_selector(message, received) || signature.len() != SIG_LEN {
        return Err(VerifyError);
    }
    let (ml_public, ec_public) = public.split_at(mldsa87::PUBLIC_KEY_LEN);
    let (ml_sig, ec_sig) = signature.split_at(mldsa87::SIG_LEN);

    // Evaluate both verifiers, including their encoding checks, before combining outcomes.
    let ml = mldsa87::raw::verify(ml_public, message, ml_sig);
    #[cfg(test)]
    tests::MLDSA_CHECK.set(Some(ml.is_ok()));
    let ec = p384::verify(ec_public, message, ec_sig);
    #[cfg(test)]
    tests::P384_CHECK.set(Some(ec.is_ok()));
    ml.and(ec)
}
