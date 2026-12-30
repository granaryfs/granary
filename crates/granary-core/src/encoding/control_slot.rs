// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Framing for duplicated control slots in the test environment.

use super::record::{
    BIRTH_MAX_BYTES, HEADER_LEN, RecordDecodeError, RecordKind, RecordOperation, hash_record,
    open_record_envelope, open_signed_record, record_envelope, take_bounded_bytes,
};
use super::{Cursor, DecodeError, TEST_VERSION};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use crate::sheaf::take_id;

/// Maximum size of the complete slot in bytes.
pub const SLOT_MAX_BYTES: usize = 65_536;
const ID_LEN: usize = 16;
const ZERO_BODY_OVERHEAD: usize = GRAIN_ID_BINARY_LEN + 2 * ID_LEN + 2 * size_of::<u64>() + 1;
const PREDECESSOR_LEN: usize = 3 * size_of::<u64>() + GRAIN_ID_BINARY_LEN;
pub(super) const COORDINATE_LIMIT: u64 = 1 << 63;

/// Declared link to the preceding slot and its two list places.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotPredecessor {
    number: u64,
    hash: GrainId,
    places: [u64; 2],
}

impl SlotPredecessor {
    /// Constructs a predecessor link from its declared number, hash and places.
    ///
    /// # Errors
    /// Refuses a number or place at or above 2⁶³.
    pub fn new(number: u64, hash: GrainId, places: [u64; 2]) -> Result<Self, DecodeError> {
        if number >= COORDINATE_LIMIT {
            return Err(DecodeError::Invalid {
                what: "slot predecessor",
            });
        }
        if places.iter().any(|&place| place >= COORDINATE_LIMIT) {
            return Err(DecodeError::Invalid {
                what: "slot predecessor place",
            });
        }
        Ok(Self {
            number,
            hash,
            places,
        })
    }

    /// Returns the declared predecessor's slot number.
    #[must_use]
    pub const fn number(&self) -> u64 {
        self.number
    }

    /// Returns the declared hash of the complete predecessor slot.
    #[must_use]
    pub const fn hash(&self) -> GrainId {
        self.hash
    }

    /// Returns the declared predecessor places in list a then list b.
    #[must_use]
    pub const fn places(&self) -> [u64; 2] {
        self.places
    }
}

/// A control slot and the exact bytes it carries.
///
/// Construction checks the slot fields and bounds the complete frame.
/// A consumer checks the inner record and its authority, and uses external
/// evidence to check the predecessor and places.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlSlot<'a> {
    birth: GrainId,
    incarnation: [u8; ID_LEN],
    number: u64,
    predecessor: Option<SlotPredecessor>,
    nonce: [u8; ID_LEN],
    item: &'a [u8],
}

impl<'a> ControlSlot<'a> {
    /// Constructs a later slot around the exact item bytes.
    ///
    /// # Errors
    /// Refuses an out-of-range slot number, a predecessor other than the preceding
    /// number, a zero incarnation or nonce, an empty item or an oversized frame.
    pub fn new(
        birth: GrainId,
        incarnation: [u8; ID_LEN],
        number: u64,
        predecessor: SlotPredecessor,
        nonce: [u8; ID_LEN],
        item: &'a [u8],
    ) -> Result<Self, RecordDecodeError> {
        let slot = Self {
            birth,
            incarnation,
            number,
            predecessor: Some(predecessor),
            nonce,
            item,
        };
        slot.validate()?;
        Ok(slot)
    }

    /// Forms genesis slot zero around the complete signed birth frame.
    ///
    /// Checks the birth's envelope and signature trailer structurally and
    /// hashes the same input bytes the slot will carry. The caller verifies
    /// birth's contents and signatures before use.
    ///
    /// # Errors
    /// Refuses an invalid or oversized birth frame, a zero incarnation, or
    /// allocation failure while checking the signed trailer.
    pub fn from_birth(
        birth: &'a [u8],
        incarnation: [u8; ID_LEN],
    ) -> Result<Self, RecordDecodeError> {
        let envelope = open_record_envelope(
            birth,
            RecordKind::Birth,
            TEST_VERSION,
            RecordOperation::Read as u8,
            BIRTH_MAX_BYTES,
        )?;
        open_signed_record(envelope)?;
        let slot = Self {
            birth: hash_record(birth, BIRTH_MAX_BYTES)?,
            incarnation,
            number: 0,
            predecessor: None,
            nonce: incarnation,
            item: birth,
        };
        slot.validate()?;
        Ok(slot)
    }

    /// Returns the declared birth hash.
    #[must_use]
    pub const fn birth(&self) -> GrainId {
        self.birth
    }

    /// Returns the slot's incarnation identifier.
    #[must_use]
    pub const fn incarnation(&self) -> [u8; ID_LEN] {
        self.incarnation
    }

    /// Returns the slot number.
    #[must_use]
    pub const fn number(&self) -> u64 {
        self.number
    }

    /// Returns the declared predecessor link, absent at slot zero.
    #[must_use]
    pub const fn predecessor(&self) -> Option<SlotPredecessor> {
        self.predecessor
    }

    /// Returns the slot nonce, equal to the incarnation at slot zero.
    #[must_use]
    pub const fn nonce(&self) -> [u8; ID_LEN] {
        self.nonce
    }

    /// Returns the original item bytes borrowed by the slot.
    #[must_use]
    pub const fn item(&self) -> &'a [u8] {
        self.item
    }

    /// Compares a genesis slot with an independently checked birth and incarnation.
    ///
    /// Pass the verified birth bytes and their checked hash. Both list-zero
    /// names must carry the same encoded slot, which the caller checks.
    ///
    /// # Errors
    /// Refuses any mismatch with the expected genesis fields or exact birth bytes.
    pub fn verify_birth(
        &self,
        birth: &[u8],
        birth_hash: GrainId,
        incarnation: [u8; ID_LEN],
    ) -> Result<(), DecodeError> {
        if self.number != 0
            || self.birth != birth_hash
            || self.incarnation != incarnation
            || self.item != birth
        {
            return Err(DecodeError::Invalid { what: "birth slot" });
        }
        Ok(())
    }

    /// Encodes the slot around the supplied item bytes verbatim.
    ///
    /// # Errors
    /// Returns an error if allocation for the encoded frame fails.
    pub fn encode(&self) -> Result<Vec<u8>, RecordDecodeError> {
        let body_overhead = body_overhead(self.predecessor.is_some());
        let body_len = body_overhead
            .checked_add(self.item.len())
            .ok_or(RecordDecodeError::LengthOverflow)?;
        let wire_len = u64::try_from(body_len).map_err(|_| RecordDecodeError::LengthOverflow)?;
        let header = record_envelope(RecordKind::Slot, TEST_VERSION, wire_len, SLOT_MAX_BYTES)?;
        let frame_len = HEADER_LEN
            .checked_add(body_len)
            .ok_or(RecordDecodeError::LengthOverflow)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(frame_len)
            .map_err(|_| RecordDecodeError::AllocationFailed)?;
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&self.birth.to_bytes());
        bytes.extend_from_slice(&self.incarnation);
        bytes.extend_from_slice(&self.number.to_be_bytes());
        if let Some(predecessor) = self.predecessor {
            bytes.push(1);
            bytes.extend_from_slice(&predecessor.number.to_be_bytes());
            bytes.extend_from_slice(&predecessor.hash.to_bytes());
            for place in predecessor.places {
                bytes.extend_from_slice(&place.to_be_bytes());
            }
        } else {
            bytes.push(0);
        }
        bytes.extend_from_slice(&self.nonce);
        let item_len =
            u64::try_from(self.item.len()).map_err(|_| RecordDecodeError::LengthOverflow)?;
        bytes.extend_from_slice(&item_len.to_be_bytes());
        bytes.extend_from_slice(self.item);
        Ok(bytes)
    }

    /// Decodes one complete slot, borrowing the item bytes from the input.
    ///
    /// # Errors
    /// Refuses malformed envelopes, invalid fields and out-of-bounds extents.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, RecordDecodeError> {
        let envelope = open_record_envelope(
            bytes,
            RecordKind::Slot,
            TEST_VERSION,
            RecordOperation::Read as u8,
            SLOT_MAX_BYTES,
        )?;
        let mut body = Cursor::new(envelope.body());
        let birth = take_id(&mut body, "slot birth hash")?;
        let incarnation = body.array()?;
        let number = body.u64()?;
        let predecessor = match body.u8()? {
            0 => None,
            1 => Some(SlotPredecessor::new(
                body.u64()?,
                take_id(&mut body, "slot predecessor hash")?,
                [body.u64()?, body.u64()?],
            )?),
            _ => {
                return Err(DecodeError::Invalid {
                    what: "slot predecessor tag",
                }
                .into());
            }
        };
        let nonce = body.array()?;
        let item = take_bounded_bytes(
            &mut body,
            item_cap(predecessor.is_some()),
            "slot item length",
        )?;
        body.finish()?;
        let slot = Self {
            birth,
            incarnation,
            number,
            predecessor,
            nonce,
            item,
        };
        slot.validate()?;
        Ok(slot)
    }

    /// Checks the slot fields and complete frame extent at construction.
    fn validate(&self) -> Result<(), RecordDecodeError> {
        if self.incarnation == [0; ID_LEN] || self.nonce == [0; ID_LEN] {
            return Err(DecodeError::Invalid {
                what: "slot incarnation or nonce",
            }
            .into());
        }
        if self.number >= COORDINATE_LIMIT {
            return Err(DecodeError::Invalid {
                what: "slot number",
            }
            .into());
        }
        match self.predecessor {
            None if self.number == 0 => {
                if self.nonce != self.incarnation {
                    return Err(DecodeError::Invalid {
                        what: "slot zero nonce",
                    }
                    .into());
                }
            }
            Some(predecessor) if self.number.checked_sub(1) == Some(predecessor.number) => {}
            _ => {
                return Err(DecodeError::Invalid {
                    what: "slot predecessor",
                }
                .into());
            }
        }
        if self.item.is_empty() {
            return Err(DecodeError::Invalid { what: "slot item" }.into());
        }
        if self.item.len() > item_cap(self.predecessor.is_some()) {
            return Err(RecordDecodeError::TooLarge);
        }
        Ok(())
    }
}

/// Returns the fixed body width for the selected predecessor form.
const fn body_overhead(has_predecessor: bool) -> usize {
    if has_predecessor {
        ZERO_BODY_OVERHEAD + PREDECESSOR_LEN
    } else {
        ZERO_BODY_OVERHEAD
    }
}

/// Returns the largest item that fits in the complete frame.
const fn item_cap(has_predecessor: bool) -> usize {
    SLOT_MAX_BYTES - HEADER_LEN - body_overhead(has_predecessor)
}

#[cfg(test)]
mod tests;
