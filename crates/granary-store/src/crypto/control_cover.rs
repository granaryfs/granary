// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Verification of the birth control cover against caller-supplied evidence.

use super::record::{RecordVerifyError, SignerRole, VerifiedAuthoritySet, verify_signatures};
use granary_core::encoding::control_cover::{COVER_MAX_BYTES, ControlCover, ControlPosition};
use granary_core::encoding::control_slot::{ControlSlot, SLOT_MAX_BYTES};
use granary_core::encoding::record::{RecordDecodeError, hash_record};
use granary_core::hash::GrainId;

/// Why the birth cover could not establish its position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BirthCoverVerifyError {
    Copies,
    Record(RecordDecodeError),
    Signer(RecordVerifyError),
    Position,
    SlotHash,
    Slot,
}

impl std::fmt::Display for BirthCoverVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Copies => f.write_str("missing or different cover zero or slot zero copies"),
            Self::Record(error) => error.fmt(f),
            Self::Signer(error) => error.fmt(f),
            Self::Position => f.write_str("cover does not name the expected zero position"),
            Self::SlotHash => f.write_str("cover slot hash does not match the exact slot bytes"),
            Self::Slot => {
                f.write_str("cover slot must be slot zero for the checked birth and incarnation")
            }
        }
    }
}

impl std::error::Error for BirthCoverVerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Record(error) => Some(error),
            Self::Signer(error) => Some(error),
            _ => None,
        }
    }
}

/// Verifies birth cover zero and returns its complete control position.
///
/// The caller supplies the copies from the expected locations and provides
/// independently checked birth bytes, their hash, the incarnation and the
/// birth's pinned offline authority. The cover copy count, both byte caps,
/// copy equality, and envelope and signed trailer framing are checked before
/// signature verification. [`ControlCover::open`] delimits the fixed body
/// fields and saves any body error. After the signatures pass, slot extraction
/// reports body, slot framing and count errors. The verifier then checks the
/// zero coordinates, embedded copy, slot hash and birth slot before returning
/// the position.
///
/// # Errors
/// Refuses incomplete or different copies, invalid frames, incorrect offline
/// signatures, nonzero coordinates and mismatches with the checked birth or slot.
pub fn verify_birth_cover(
    covers: &[&[u8]],
    slot_copies: [&[u8]; 2],
    birth: &[u8],
    birth_hash: GrainId,
    incarnation: [u8; 16],
    authority: &VerifiedAuthoritySet,
) -> Result<ControlPosition, BirthCoverVerifyError> {
    let [bytes, second, third] = covers else {
        return Err(BirthCoverVerifyError::Copies);
    };
    if covers.iter().any(|copy| copy.len() > COVER_MAX_BYTES)
        || slot_copies.iter().any(|copy| copy.len() > SLOT_MAX_BYTES)
    {
        return Err(BirthCoverVerifyError::Record(RecordDecodeError::TooLarge));
    }
    let [slot_bytes, other_slot] = slot_copies;
    if bytes != second || bytes != third || slot_bytes != other_slot {
        return Err(BirthCoverVerifyError::Copies);
    }
    let cover = ControlCover::open(bytes).map_err(BirthCoverVerifyError::Record)?;
    let signed = cover
        .signed_record()
        .map_err(BirthCoverVerifyError::Record)?;
    verify_signatures(
        &signed,
        SignerRole::Threshold {
            purpose: 1,
            authority,
        },
    )
    .map_err(BirthCoverVerifyError::Signer)?;
    let (slots, status) = cover.slots();
    status.map_err(BirthCoverVerifyError::Record)?;
    if !cover.is_zero(birth_hash, incarnation) {
        return Err(BirthCoverVerifyError::Position);
    }
    if slots.as_slice() != [slot_bytes] {
        return Err(BirthCoverVerifyError::Copies);
    }
    let slot_hash =
        hash_record(slot_bytes, SLOT_MAX_BYTES).map_err(BirthCoverVerifyError::Record)?;
    if !cover.matches_slot_hash(slot_hash) {
        return Err(BirthCoverVerifyError::SlotHash);
    }
    ControlSlot::decode(slot_bytes)
        .map_err(BirthCoverVerifyError::Record)?
        .verify_birth(birth, birth_hash, incarnation)
        .map_err(|_| BirthCoverVerifyError::Slot)?;
    cover.position().map_err(BirthCoverVerifyError::Record)
}
