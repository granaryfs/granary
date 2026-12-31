// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Structural encoding of the keys and threshold declared by an authority set.

use super::{Cursor, DecodeError, ED25519, RecordDecodeError};
use crate::enrollment::{PRINCIPAL_ID_LEN, PrincipalId};
use crate::hash::DIGEST_LEN;

const PUBLIC_KEY_LEN: usize = crate::signature::ED25519_PUBLIC_KEY_LEN;
const ENTRY_LEN: usize = PRINCIPAL_ID_LEN + 1 + DIGEST_LEN + PUBLIC_KEY_LEN;

/// A declared Ed25519 key and principal. The declaration carries no trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityKey {
    /// Principal named by this declaration.
    pub principal: PrincipalId,
    /// Declared SHA-256 digest of the raw public key.
    pub key_id: [u8; DIGEST_LEN],
    /// Raw Ed25519 public key.
    pub public: [u8; PUBLIC_KEY_LEN],
}

impl AuthorityKey {
    /// Takes one algorithm-tagged key declaration from a record body.
    ///
    /// # Errors
    /// Refuses a truncated declaration or an unsupported signature algorithm.
    pub(crate) fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        let principal = PrincipalId::from_bytes(cursor.array()?);
        if cursor.u8()? != ED25519 {
            return Err(DecodeError::Invalid {
                what: "authority key algorithm",
            });
        }
        let key_id = cursor.array()?;
        let public = cursor.array()?;
        Ok(Self {
            principal,
            key_id,
            public,
        })
    }

    /// Appends an algorithm-tagged key declaration to a containing field.
    pub(crate) fn write(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(self.principal.as_bytes());
        bytes.push(ED25519);
        bytes.extend_from_slice(&self.key_id);
        bytes.extend_from_slice(&self.public);
    }
}

/// A structurally valid threshold and keys in strict declared key ID order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritySet {
    threshold: usize,
    keys: Vec<AuthorityKey>,
}

impl AuthoritySet {
    /// Constructs a threshold over declarations already in key ID order.
    ///
    /// # Errors
    /// Refuses an invalid threshold, unsorted declarations or repeated key IDs.
    pub fn new(threshold: usize, keys: Vec<AuthorityKey>) -> Result<Self, DecodeError> {
        Self::validate_threshold(threshold, keys.len())?;
        if !keys.is_sorted_by(|first, second| first.key_id < second.key_id) {
            return Err(DecodeError::Invalid {
                what: "authority key order",
            });
        }
        Ok(Self { threshold, keys })
    }

    /// Takes a threshold and its strictly ordered key declarations.
    ///
    /// The enclosing reader bounds its body. A verifier checks every declared
    /// ID against the public key and matches the set to a caller-supplied pin.
    ///
    /// # Errors
    /// Refuses a bad threshold or count, malformed or out-of-order entries,
    /// repeated key IDs, or failure to reserve space for the entries.
    pub fn take(cursor: &mut Cursor<'_>) -> Result<Self, RecordDecodeError> {
        let threshold = cursor.u64()?;
        let count = cursor.u64()?;
        if count > (cursor.remaining() / ENTRY_LEN) as u64 {
            return Err(DecodeError::Invalid {
                what: "authority key count",
            }
            .into());
        }
        let count = usize::try_from(count).map_err(|_| RecordDecodeError::LengthOverflow)?;
        let threshold = usize::try_from(threshold).map_err(|_| DecodeError::Invalid {
            what: "authority threshold",
        })?;
        Self::validate_threshold(threshold, count)?;
        let mut keys = Vec::new();
        keys.try_reserve_exact(count)
            .map_err(|_| RecordDecodeError::AllocationFailed)?;
        for _ in 0..count {
            keys.push(AuthorityKey::take(cursor)?);
        }
        Ok(Self::new(threshold, keys)?)
    }

    /// Checks that a threshold requires at least one signing key and fits the set.
    fn validate_threshold(threshold: usize, count: usize) -> Result<(), DecodeError> {
        if threshold == 0 || threshold > count {
            return Err(DecodeError::Invalid {
                what: "authority threshold",
            });
        }
        Ok(())
    }

    /// Appends the threshold, count and complete key declarations.
    pub(crate) fn write(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&(self.threshold as u64).to_be_bytes());
        bytes.extend_from_slice(&(self.keys.len() as u64).to_be_bytes());
        for key in &self.keys {
            key.write(bytes);
        }
    }

    /// Returns the wire length, saturating at `usize::MAX`.
    pub(crate) fn encoded_len(&self) -> usize {
        self.keys
            .len()
            .saturating_mul(ENTRY_LEN)
            .saturating_add(2 * size_of::<u64>())
    }

    /// Returns the exact number of eligible keys required to sign.
    #[must_use]
    pub const fn threshold(&self) -> usize {
        self.threshold
    }

    /// Returns the key declarations in strict key ID order.
    #[must_use]
    pub fn keys(&self) -> &[AuthorityKey] {
        &self.keys
    }

    /// Looks up the declaration for a key ID.
    #[must_use]
    pub fn lookup(&self, key_id: &[u8; DIGEST_LEN]) -> Option<&AuthorityKey> {
        let index = self
            .keys
            .binary_search_by_key(key_id, |key| key.key_id)
            .ok()?;
        self.keys.get(index)
    }
}
