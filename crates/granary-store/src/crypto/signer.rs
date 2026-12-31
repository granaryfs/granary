// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A signing boundary that checks every backend answer before releasing it.

use std::fmt;

use granary_core::signature::{KeyFingerprint, SignatureAlgorithm, SignatureSuite};

use super::{fingerprint_public_key, has_signer_selector, mldsa87, mldsa87_p384};

/// Why a signer could not return verified signature bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningError {
    /// The configured public key is not valid for the suite.
    PublicKey,
    /// The complete signing input does not name this signer.
    Selector,
    /// The signing provider failed.
    Backend,
    /// The signing provider refused the operation.
    Refused,
    /// The signing provider is temporarily unavailable.
    Unavailable,
    /// The provider returned a signature of the wrong length.
    Length,
    /// The provider's signature failed verification.
    Verification,
}

impl fmt::Display for SigningError {
    /// Formats wrapper failures and forwards provider failure messages.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKey => "invalid signer public key",
            Self::Selector => "signing input does not name this key",
            Self::Backend => return SigningBackendError::Failed.fmt(f),
            Self::Refused => return SigningBackendError::Refused.fmt(f),
            Self::Unavailable => return SigningBackendError::Unavailable.fmt(f),
            Self::Length => "signing provider returned an incorrect signature length",
            Self::Verification => "signing provider returned a signature that failed verification",
        })
    }
}

impl std::error::Error for SigningError {}

/// A failure reported by the signing provider itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningBackendError {
    /// The operation failed.
    Failed,
    /// The provider declined to sign.
    Refused,
    /// The provider is temporarily unable to sign.
    Unavailable,
}

impl fmt::Display for SigningBackendError {
    /// Formats a provider failure without exposing provider data.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Failed => "signing provider failed",
            Self::Refused => "signing provider refused the operation",
            Self::Unavailable => "signing provider is temporarily unavailable",
        })
    }
}

impl std::error::Error for SigningBackendError {}

/// A provider of raw signatures for one dedicated key. Consumers use [`Signer`]
/// to obtain checked signatures.
///
/// Signing is synchronous. Providers must bound their own waiting.
/// Callers on async executors must dispatch blocking providers to a worker
/// thread outside the executor.
pub trait SigningBackend: Send + Sync {
    /// Borrows the canonical public key for this backend.
    fn public_key(&self) -> &[u8];

    /// Signs the exact input bytes and returns the algorithm's raw encoding.
    /// This call can block. Repeated successful calls can return different bytes.
    ///
    /// # Errors
    /// The provider may fail, refuse the operation, or be temporarily unavailable.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SigningBackendError>;
}

/// A signing provider bound to its suite and public identity.
pub struct Signer {
    suite: SignatureSuite,
    fingerprint: KeyFingerprint,
    public: Box<[u8]>,
    backend: Box<dyn SigningBackend>,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("suite", &self.suite)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Binds a backend to its current public key and computes its fingerprint.
    ///
    /// # Errors
    /// The provider's public key is invalid for this suite.
    pub fn new(
        suite: SignatureSuite,
        backend: impl SigningBackend + 'static,
    ) -> Result<Self, SigningError> {
        let public = backend.public_key();
        let fingerprint = fingerprint_public_key(suite.algorithm(), public)
            .map_err(|_| SigningError::PublicKey)?;
        if suite == SignatureSuite::Mldsa87P384 {
            mldsa87_p384::check_public_key(public).map_err(|_| SigningError::PublicKey)?;
        }
        Ok(Self {
            suite,
            fingerprint,
            public: Box::from(public),
            backend: Box::new(backend),
        })
    }

    /// The suite bound to this signer.
    #[must_use]
    pub const fn suite(&self) -> SignatureSuite {
        self.suite
    }

    /// The algorithm selected by this signer's suite.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.suite.algorithm()
    }

    /// The fingerprint derived from this signer's public key.
    #[must_use]
    pub const fn fingerprint(&self) -> KeyFingerprint {
        self.fingerprint
    }

    /// The canonical public key used to verify backend answers.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Signs the complete input and checks the answer against this signer's public key.
    /// Calls can block. Equal inputs can yield different verified signature bytes.
    ///
    /// # Errors
    /// The input names a different key, the backend reports a provider error,
    /// or the answer has the wrong length or fails verification.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SigningError> {
        if !has_signer_selector(message, self.fingerprint) {
            return Err(SigningError::Selector);
        }
        let signature = self.backend.sign(message).map_err(|error| match error {
            SigningBackendError::Failed => SigningError::Backend,
            SigningBackendError::Refused => SigningError::Refused,
            SigningBackendError::Unavailable => SigningError::Unavailable,
        })?;
        if self.algorithm().parameters().signature_len != Some(signature.len()) {
            return Err(SigningError::Length);
        }
        let verify = match self.suite {
            SignatureSuite::Mldsa87 => mldsa87::verify_pinned,
            SignatureSuite::Mldsa87P384 => mldsa87_p384::verify_pinned,
        };
        verify(self.fingerprint, &self.public, message, &signature)
            .map_err(|_| SigningError::Verification)?;
        Ok(signature)
    }
}

#[cfg(test)]
mod tests;
