// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Signature and key checks for birth, cover, and authority history.
//!
//! The caller supplies pin values from configuration or already verified
//! history, separate from the record under check.

use super::{KEY_ID_LEN, PUBLIC_KEY_LEN, is_trusted_public_key, key_id, verify};
use granary_core::encoding::DecodeError;
use granary_core::encoding::record::{AuthorityKey, AuthoritySet, SignedRecord};
use granary_core::enrollment::PrincipalId;

/// Why a record's signer evidence was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordVerifyError {
    KeyId,
    ZeroKey,
    AuthorityPin,
    AuthorityKeyPin,
    SignerCount,
    Purpose,
    Grant,
    IneligibleKey,
    Principal,
    Signature,
}

impl std::fmt::Display for RecordVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::KeyId => "authority key id does not match its public key",
            Self::ZeroKey => "the all-zero public key is not a trusted signing key",
            Self::AuthorityPin => "authority set does not match its pin",
            Self::AuthorityKeyPin => "authority key does not match its established binding",
            Self::SignerCount => "record does not have the required signer count",
            Self::Purpose => "signer purpose does not match the required role",
            Self::Grant => "signer grant does not match the authorized grant",
            Self::IneligibleKey => "record names a key outside the required role",
            Self::Principal => "signing principal does not match the key binding",
            Self::Signature => "record signature verification failed",
        })
    }
}

impl std::error::Error for RecordVerifyError {}

/// A threshold and key bindings supplied by the caller as an authority pin.
#[derive(Debug, Clone)]
pub struct VerifiedAuthoritySet(AuthoritySet);

impl VerifiedAuthoritySet {
    /// Builds a pin from a configured or already established threshold and key bindings.
    ///
    /// # Errors
    /// Refuses an invalid threshold, unsorted bindings or repeated key IDs.
    pub fn from_established(
        threshold: usize,
        keys: Vec<VerifiedAuthorityKey>,
    ) -> Result<Self, DecodeError> {
        AuthoritySet::new(threshold, keys.into_iter().map(|key| key.0).collect()).map(Self)
    }

    /// Borrows the pinned threshold and key bindings.
    #[cfg(test)]
    pub(in crate::crypto) const fn as_authority_set(&self) -> &AuthoritySet {
        &self.0
    }
}

/// A single signing key binding supplied by the caller as a pin.
#[derive(Debug)]
pub struct VerifiedAuthorityKey(AuthorityKey);

impl VerifiedAuthorityKey {
    /// Builds a pin from a configured or already established principal, ID and public key.
    ///
    /// # Errors
    /// Refuses an inadmissible key or an ID inconsistent with its public key.
    pub fn from_established(
        principal: PrincipalId,
        key_id: [u8; KEY_ID_LEN],
        public: [u8; PUBLIC_KEY_LEN],
    ) -> Result<Self, RecordVerifyError> {
        let key = AuthorityKey {
            principal,
            key_id,
            public,
        };
        verify_key_id(&key)?;
        Ok(Self(key))
    }
}

/// Signer requirements from the caller's pin or already established authority.
#[derive(Debug, Clone, Copy)]
pub enum SignerRole<'a> {
    /// Exactly the threshold of eligible keys for a purpose without a grant.
    Threshold {
        purpose: u8,
        authority: &'a VerifiedAuthoritySet,
    },
    /// Exactly one key, for a purpose with or without an established grant.
    Single {
        purpose: u8,
        key: &'a VerifiedAuthorityKey,
        grant_id: Option<&'a [u8]>,
    },
}

/// Checks key admissibility and verifies the declared SHA-256 ID of the raw key.
fn verify_key_id(key: &AuthorityKey) -> Result<(), RecordVerifyError> {
    if !is_trusted_public_key(&key.public) {
        return Err(RecordVerifyError::ZeroKey);
    }
    if key_id(&key.public) == key.key_id {
        Ok(())
    } else {
        Err(RecordVerifyError::KeyId)
    }
}

/// Verifies the declared ID and matches a single key to the caller's pin.
///
/// ```compile_fail,E0308
/// use granary_core::encoding::record::AuthorityKey;
/// use granary_store::crypto::record::verify_authority_key;
///
/// fn check(key: &AuthorityKey) {
///     let _ = verify_authority_key(key, key);
/// }
/// ```
///
/// # Errors
/// Refuses an inadmissible key, an inconsistent ID or disagreement with the binding.
pub fn verify_authority_key(
    key: &AuthorityKey,
    established: &VerifiedAuthorityKey,
) -> Result<(), RecordVerifyError> {
    verify_key_id(key)?;
    if key == &established.0 {
        Ok(())
    } else {
        Err(RecordVerifyError::AuthorityKeyPin)
    }
}

/// Verifies all key IDs and matches the complete authority against the caller's pin.
///
/// ```compile_fail,E0308
/// use granary_core::encoding::record::AuthoritySet;
/// use granary_store::crypto::record::verify_authority_set;
///
/// fn check(authority: &AuthoritySet) {
///     let _ = verify_authority_set(authority, authority);
/// }
/// ```
///
/// # Errors
/// Refuses an inadmissible key, an inconsistent key ID or disagreement with the pin.
pub fn verify_authority_set(
    authority: &AuthoritySet,
    pinned: &VerifiedAuthoritySet,
) -> Result<(), RecordVerifyError> {
    authority.keys().iter().try_for_each(verify_key_id)?;
    if authority == &pinned.0 {
        Ok(())
    } else {
        Err(RecordVerifyError::AuthorityPin)
    }
}

/// Verifies every exact-prefix signature against the supplied role.
///
/// The caller establishes the purpose and any grant's scope and activity.
/// The descriptor order forbids repeated tuples. Matching principal and key
/// to the role therefore permits each eligible key at most once.
///
/// ```compile_fail,E0308
/// use granary_core::encoding::record::{AuthoritySet, SignedRecord};
/// use granary_store::crypto::record::{SignerRole, verify_signatures};
///
/// fn verify_unpinned(signed: &SignedRecord<'_>, authority: &AuthoritySet) {
///     let _ = verify_signatures(signed, SignerRole::Threshold { purpose: 1, authority });
/// }
/// ```
///
/// # Errors
/// Refuses a wrong signer count, purpose, grant, eligible key, principal or signature.
pub fn verify_signatures(
    signed: &SignedRecord<'_>,
    role: SignerRole<'_>,
) -> Result<(), RecordVerifyError> {
    let descriptors = signed.descriptors();
    let (count, purpose, grant_id) = match role {
        SignerRole::Threshold { purpose, authority } => (authority.0.threshold(), purpose, None),
        SignerRole::Single {
            purpose, grant_id, ..
        } => (1, purpose, grant_id),
    };
    if descriptors.len() != count {
        return Err(RecordVerifyError::SignerCount);
    }
    // SignedRecord pairs exactly one signature with each descriptor at decode.
    for (descriptor, signature) in descriptors.iter().zip(signed.signatures()) {
        if descriptor.purpose != purpose {
            return Err(RecordVerifyError::Purpose);
        }
        if descriptor.grant_id != grant_id {
            return Err(RecordVerifyError::Grant);
        }
        let key = match role {
            SignerRole::Threshold { authority, .. } => authority.0.lookup(descriptor.key_id),
            SignerRole::Single { key, .. } => {
                Some(&key.0).filter(|key| &key.key_id == descriptor.key_id)
            }
        }
        .ok_or(RecordVerifyError::IneligibleKey)?;
        if descriptor.principal != key.principal {
            return Err(RecordVerifyError::Principal);
        }
        verify(&key.public, signed.signed_prefix(), signature)
            .map_err(|_| RecordVerifyError::Signature)?;
    }
    Ok(())
}
