// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The head check: one root, read from a store, is accepted only if it
//! decodes strictly, is the root of the volume and seq it was read at, and
//! carries a valid signature from a key in a [`TrustedKeys`] set.
//!
//! The set's semantics: a slot whose key id is not in the set is ignored;
//! every slot that does name a set key must verify; at least one such slot
//! must exist. So a root signed by a stranger and a root signed by nobody
//! are the same refusal, and a bad signature from a set key is an error
//! even when another set key also signed well.
//!
//! The signature is verified over the signed prefix of the RECEIVED bytes,
//! never over a re-encoding of the decoded document. The decode, volume and
//! seq checks are [`granary_core::root::decode_expected`], and the check of
//! an ancestor against its child is [`granary_core::root::check_link`];
//! both are pure and carry no cryptography, so they live in
//! `granary_core::root`.
//!
//! The check is pure: it takes bytes the caller already read.

use granary_core::hash::{GrainId, GrainIdHasher, HashAlgorithm};
use granary_core::root::{self, RootDoc, RootIdentityError};
use std::collections::BTreeSet;

use super::{KEY_ID_LEN, PUBLIC_KEY_LEN, is_trusted_public_key, key_id, verify};

/// Why a set of trusted keys was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedKeysError {
    /// No key was supplied: a set that trusts nothing would refuse every
    /// root, and is far more likely a missing configuration than intent.
    Empty,
    /// The all-zero public key was supplied. It is what an unset, zeroed
    /// configuration field looks like, and it is a valid order-4 curve
    /// point under which an all-zero signature verifies for about one
    /// message in four, so accepting it would admit forged roots.
    ZeroKey,
}

impl std::fmt::Display for TrustedKeysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("a trusted key set needs at least one key"),
            Self::ZeroKey => f.write_str(
                "the all-zero public key is not a trusted key: it is a valid \
                 order-4 curve point, so an all-zero signature verifies under \
                 it for about one root in four",
            ),
        }
    }
}

impl std::error::Error for TrustedKeysError {}

/// A non-empty set of Ed25519 public keys a root's signature may come from.
///
/// Each key is held with its key id, derived from the key rather than
/// supplied beside it: a configured pair could disagree, leaving a slot
/// that matches with a key that cannot verify it. The set is deduplicated
/// by key id, keeping the first occurrence, so a key listed twice is one key
/// and the set's order never changes what verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKeys {
    keys: Vec<([u8; KEY_ID_LEN], [u8; PUBLIC_KEY_LEN])>,
}

impl TrustedKeys {
    /// Build a set from raw public keys.
    ///
    /// # Errors
    /// [`TrustedKeysError::Empty`] for no keys; [`TrustedKeysError::ZeroKey`]
    /// if any key is all zero.
    pub fn new(
        publics: impl IntoIterator<Item = [u8; PUBLIC_KEY_LEN]>,
    ) -> Result<Self, TrustedKeysError> {
        let mut keys: Vec<([u8; KEY_ID_LEN], [u8; PUBLIC_KEY_LEN])> = Vec::new();
        for public in publics {
            if !is_trusted_public_key(&public) {
                return Err(TrustedKeysError::ZeroKey);
            }
            let id = key_id(&public);
            if !keys.iter().any(|(existing, _)| *existing == id) {
                keys.push((id, public));
            }
        }
        if keys.is_empty() {
            return Err(TrustedKeysError::Empty);
        }
        Ok(Self { keys })
    }

    /// How many distinct keys the set holds (at least one).
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Always false: construction refuses an empty set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The raw public keys of the set, in no particular order.
    pub fn publics(&self) -> impl Iterator<Item = [u8; PUBLIC_KEY_LEN]> {
        self.keys.iter().map(|(_, public)| *public)
    }

    /// Looks up the trusted public key named by a signature slot.
    #[must_use]
    pub fn public_for(&self, id: &[u8; KEY_ID_LEN]) -> Option<&[u8; PUBLIC_KEY_LEN]> {
        self.keys
            .iter()
            .find(|(candidate, _)| candidate == id)
            .map(|(_, public)| public)
    }
}

/// Why [`check_head`] refused a root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadError {
    /// The decode, volume or seq check failed.
    Identity(RootIdentityError),
    /// No signature slot names a key in the trusted set. A root signed by
    /// a stranger and a root signed by nobody are the same state here.
    NoTrustedSlot,
    /// A slot names a trusted key and its signature does not verify over
    /// the root's signed prefix.
    BadSignature {
        /// The trusted key whose slot failed.
        key_id: [u8; KEY_ID_LEN],
    },
}

impl std::fmt::Display for HeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity(e) => e.fmt(f),
            Self::NoTrustedSlot => f.write_str("root carries no signature from a trusted key"),
            Self::BadSignature { .. } => {
                f.write_str("root carries a signature from a trusted key that does not verify")
            }
        }
    }
}

impl std::error::Error for HeadError {}

/// Check a root as the head of a chain: it decodes strictly, names
/// `volume` and `seq`, and is signed by a key in `keys`.
///
/// The signature is verified over [`root::signed_prefix`] of `bytes` AS
/// STORED, never over a re-encoding of the decoded document. Slots whose
/// key id is not in the set are ignored. Every slot that does name a
/// trusted key must verify, and at least one must exist: a bad signature
/// from a trusted key is an error even when another trusted key also
/// signed. (The decoder refuses duplicate key ids, so each key has at
/// most one slot.)
///
/// # Errors
/// [`HeadError`]; the identity checks run before any signature is read.
pub fn check_head(
    bytes: &[u8],
    volume: &str,
    seq: u64,
    keys: &TrustedKeys,
) -> Result<RootDoc, HeadError> {
    let doc = root::decode_expected(bytes, volume, seq).map_err(HeadError::Identity)?;
    check_signatures(&doc, bytes, keys)?;
    Ok(doc)
}

/// [`check_head`]'s signature rule alone, for a caller that has already
/// decoded `bytes` strictly into `doc` and checked its identity: every
/// slot naming a key in `keys` verifies over [`root::signed_prefix`] of
/// `bytes` as stored, and at least one does.
///
/// # Errors
/// [`HeadError::NoTrustedSlot`] or [`HeadError::BadSignature`];
/// [`HeadError::Identity`] only if `bytes` has no signed prefix, which a
/// strictly decoded root always has.
pub fn check_signatures(doc: &RootDoc, bytes: &[u8], keys: &TrustedKeys) -> Result<(), HeadError> {
    let prefix = root::signed_prefix(bytes)
        .map_err(|e| HeadError::Identity(RootIdentityError::Decode(e)))?;
    let mut matched = false;
    for slot in &doc.sigs {
        let Some(public) = keys.public_for(&slot.key_id) else {
            continue;
        };
        matched = true;
        verify(public, prefix, &slot.sig).map_err(|_failed| HeadError::BadSignature {
            key_id: slot.key_id,
        })?;
    }
    if matched {
        Ok(())
    } else {
        Err(HeadError::NoTrustedSlot)
    }
}

/// A signature slot whose public key is absent from the current trust set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingRootSigner(pub [u8; KEY_ID_LEN]);

impl std::fmt::Display for MissingRootSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "publisher key {} is missing from the trusted keys",
            granary_core::encoding::hex(&self.0)
        )
    }
}

/// What two root envelopes establish about the decision they sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootComparison {
    /// Exact bytes, or the same signed prefix and fully verified signer set.
    Same,
    /// The signed prefixes differ.
    DifferentPrefix,
    /// The signed prefix agrees and the complete sets of signer IDs differ.
    DifferentSigners,
    /// The signed prefix and signer IDs agree, but a key is missing.
    Unknown(MissingRootSigner),
}

/// The received signed prefix and all signer IDs from the strict decode.
fn root_decision_content<'a>(
    doc: &RootDoc,
    bytes: &'a [u8],
) -> Result<(&'a [u8], BTreeSet<[u8; KEY_ID_LEN]>), RootIdentityError> {
    let prefix = root::signed_prefix(bytes).map_err(RootIdentityError::Decode)?;
    let signers = doc.sigs.iter().map(|slot| slot.key_id).collect();
    Ok((prefix, signers))
}

/// Index key for a strictly decoded root's signed prefix and complete signer set.
/// The document and bytes must come from the same decode.
///
/// # Errors
/// The supplied bytes have no valid signed prefix.
pub fn root_decision_id(doc: &RootDoc, bytes: &[u8]) -> Result<GrainId, root::RootIdentityError> {
    let (prefix, signers) = root_decision_content(doc, bytes)?;
    let mut hash = GrainIdHasher::new(HashAlgorithm::Blake3);
    // The root decoder determines the prefix boundary from the header alone,
    // and the remaining fixed-width IDs determine the signer count.
    hash.update(prefix);
    for id in signers {
        hash.update(&id);
    }
    Ok(hash.finalize())
}

/// Verifies the present signers of a strictly decoded root and identifies an absent key.
/// The document and bytes must come from the same decode.
///
/// # Errors
/// Any present signer's signature fails verification.
pub fn verify_root_signers(
    doc: &RootDoc,
    bytes: &[u8],
    keys: &TrustedKeys,
) -> Result<Option<MissingRootSigner>, HeadError> {
    match check_signatures(doc, bytes, keys) {
        Ok(()) | Err(HeadError::NoTrustedSlot) => Ok(missing_root_signer(doc, keys)),
        Err(error) => Err(error),
    }
}

/// Finds the first absent key by key ID among a root's complete signer set.
pub fn missing_root_signer(doc: &RootDoc, keys: &TrustedKeys) -> Option<MissingRootSigner> {
    doc.sigs
        .iter()
        .map(|slot| slot.key_id)
        .filter(|id| keys.public_for(id).is_none())
        .min()
        .map(MissingRootSigner)
}

/// Compares root envelopes by exact bytes, then by signed content and signers.
/// Callers apply their own identity and authentication requirements to exact bytes.
///
/// # Errors
/// A different envelope is malformed, or a signature from a trusted key
/// fails for a pair with the same signed prefix.
pub fn compare_signed_roots(
    left: &[u8],
    right: &[u8],
    keys: &TrustedKeys,
) -> Result<RootComparison, HeadError> {
    if left == right {
        return Ok(RootComparison::Same);
    }
    let invalid = |error| HeadError::Identity(RootIdentityError::Decode(error));
    let left_doc = root::decode_root(left).map_err(invalid)?;
    let right_doc = root::decode_root(right).map_err(invalid)?;
    let left_content = root_decision_content(&left_doc, left).map_err(HeadError::Identity)?;
    let right_content = root_decision_content(&right_doc, right).map_err(HeadError::Identity)?;
    if left_content.0 != right_content.0 {
        return Ok(RootComparison::DifferentPrefix);
    }
    let missing = verify_root_signers(&left_doc, left, keys)?;
    verify_root_signers(&right_doc, right, keys)?;
    if left_content.1 != right_content.1 {
        return Ok(RootComparison::DifferentSigners);
    }
    Ok(missing.map_or(RootComparison::Same, RootComparison::Unknown))
}

pub mod alpha;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::draft;
#[cfg(all(test, feature = "codec"))]
pub(crate) use tests::signed_root;
