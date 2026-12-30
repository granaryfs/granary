// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Framing and coordinates for control covers in the test environment.

use super::control_slot::{COORDINATE_LIMIT, SLOT_MAX_BYTES};
use super::record::{
    RecordDecodeError, RecordEnvelope, RecordEnvelopePrefix, RecordKind, RecordOperation,
    SignedRecord, hash_record, open_record_envelope_prefix, open_record_for_operation,
    open_signed_record, take_bounded_bytes,
};
use super::{Cursor, DecodeError, TEST_VERSION};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};

/// Maximum size of a complete test-format cover, including its signature trailer.
pub const COVER_MAX_BYTES: usize = 1_130_496;

pub(crate) const SLOT_BYTES_LIMIT: usize = 1_048_576;
const ID_LEN: usize = 16;
const ZERO_COORDINATES: [u64; 6] = [0, 0, 0, 0, 1, 1];

/// The cover and final slot identities, paired with their declared coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlPosition {
    incarnation: [u8; ID_LEN],
    cover_hash: GrainId,
    slot_hash: GrainId,
    coordinates: [u64; 6],
}

impl ControlPosition {
    /// Serializes the incarnation, cover, last slot, places and starts in wire order.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 130] {
        let [number, last, place_a, place_b, start_a, start_b] = self.coordinates;
        let mut bytes = [0; 130];
        let (incarnation, rest) = bytes.split_at_mut(ID_LEN);
        let (cover_number, rest) = rest.split_at_mut(8);
        let (cover_hash, rest) = rest.split_at_mut(GRAIN_ID_BINARY_LEN);
        let (slot_number, rest) = rest.split_at_mut(8);
        let (slot_hash, rest) = rest.split_at_mut(GRAIN_ID_BINARY_LEN);
        incarnation.copy_from_slice(&self.incarnation);
        cover_number.copy_from_slice(&number.to_be_bytes());
        cover_hash.copy_from_slice(&self.cover_hash.to_bytes());
        slot_number.copy_from_slice(&last.to_be_bytes());
        slot_hash.copy_from_slice(&self.slot_hash.to_bytes());
        for (destination, coordinate) in rest
            .chunks_exact_mut(8)
            .zip([place_a, place_b, start_a, start_b])
        {
            destination.copy_from_slice(&coordinate.to_be_bytes());
        }
        bytes
    }
}

/// A bounded cover frame that can supply slot envelopes for independent checks.
#[derive(Debug)]
pub struct ControlCover<'a> {
    bytes: &'a [u8],
    envelope: Option<RecordEnvelope<'a>>,
    body: Result<CoverBody<'a>, DecodeError>,
}

#[derive(Debug)]
struct CoverBody<'a> {
    birth: &'a [u8],
    incarnation: [u8; ID_LEN],
    has_predecessor: bool,
    slot_hash: &'a [u8],
    coordinates: [u64; 6],
    slot_count: u64,
    slot_blobs: &'a [u8],
}

impl<'a> ControlCover<'a> {
    /// Opens a supported cover and records the result of delimiting its slot sequence.
    ///
    /// A short body, invalid hash tags, coordinates, count or trailer can
    /// leave intact slot blobs available to the item checker.
    ///
    /// # Errors
    /// Refuses an oversized frame, unsupported dispatch or an unreadable header.
    pub fn open(bytes: &'a [u8]) -> Result<Self, RecordDecodeError> {
        let (envelope, body) = match open_record_envelope_prefix(
            bytes,
            RecordKind::Cover,
            TEST_VERSION,
            RecordOperation::Read,
            COVER_MAX_BYTES,
        )? {
            RecordEnvelopePrefix::Complete(envelope) => (Some(envelope), envelope.body()),
            RecordEnvelopePrefix::TruncatedBody(body) => (None, body),
        };
        Ok(Self {
            bytes,
            envelope,
            body: CoverBody::open(body),
        })
    }

    /// Extracts complete slot envelopes and reports their framing and count status.
    ///
    /// A bad blob length ends extraction. A bounded blob with a bad envelope
    /// is skipped at its declared boundary. The slot byte sum excludes blob
    /// lengths and decides only whether the cover can count; intact slots
    /// past that limit are still returned for independent item checks.
    /// `AllocationFailed` means the list may be incomplete for lack of memory.
    /// An allocation failure ends extraction and takes precedence over any
    /// earlier framing or count error. Otherwise the status reports the first error.
    /// [`COVER_MAX_BYTES`] bounds the input bytes. The vector separately
    /// allocates space for one slice reference per intact slot plus any
    /// spare capacity.
    #[must_use = "the framing and count status must be checked before using the cover as evidence"]
    pub fn slots(&self) -> (Vec<&'a [u8]>, Result<(), RecordDecodeError>) {
        self.slots_with_reserve(|slots| slots.try_reserve(1))
    }

    /// Extracts slot envelopes using the supplied reservation for each intact slot.
    ///
    /// The reservation preserves the collected slots and makes room for one more on success.
    fn slots_with_reserve(
        &self,
        mut reserve: impl FnMut(&mut Vec<&'a [u8]>) -> Result<(), std::collections::TryReserveError>,
    ) -> (Vec<&'a [u8]>, Result<(), RecordDecodeError>) {
        let body = match &self.body {
            Ok(body) => body,
            Err(error) => return (Vec::new(), Err(error.clone().into())),
        };
        let mut cursor = Cursor::new(body.slot_blobs);
        let mut slots = Vec::new();
        let mut error = None;
        let mut total = 0_usize;
        let mut count = 0_u64;
        while cursor.remaining() != 0 {
            let slot = match take_bounded_bytes(&mut cursor, SLOT_MAX_BYTES, "cover slot length") {
                Ok(slot) => slot,
                Err(problem) => {
                    error.get_or_insert(problem.into());
                    break;
                }
            };
            count = count.saturating_add(1);
            total = total.saturating_add(slot.len());
            if total > SLOT_BYTES_LIMIT {
                error.get_or_insert(
                    DecodeError::CapExceeded {
                        what: "cover slot bytes",
                        got: total as u64,
                        cap: SLOT_BYTES_LIMIT as u64,
                    }
                    .into(),
                );
            }
            match open_record_for_operation(
                slot,
                RecordKind::Slot,
                TEST_VERSION,
                RecordOperation::Read,
                SLOT_MAX_BYTES,
            )
            .and_then(|_| reserve(&mut slots).map_err(|_| RecordDecodeError::AllocationFailed))
            {
                Ok(()) => slots.push(slot),
                Err(problem @ RecordDecodeError::AllocationFailed) => {
                    return (slots, Err(problem));
                }
                Err(problem) => {
                    error.get_or_insert(problem);
                }
            }
        }
        if self.envelope.is_none() {
            error.get_or_insert(DecodeError::Truncated.into());
        }
        if count != body.slot_count {
            error.get_or_insert(
                DecodeError::Invalid {
                    what: "cover slot count",
                }
                .into(),
            );
        }
        (slots, error.map_or(Ok(()), Err))
    }

    /// Opens the cover's complete signature trailer for independent signer checks.
    ///
    /// # Errors
    /// Refuses a short body or a malformed signed trailer, or reports
    /// failure to reserve space for signer descriptors.
    pub fn signed_record(&self) -> Result<SignedRecord<'a>, RecordDecodeError> {
        let envelope = self.envelope.ok_or(DecodeError::Truncated)?;
        open_signed_record(envelope)
    }

    /// Checks the declared zero coordinates against the supplied birth and incarnation.
    #[must_use]
    pub fn is_zero(&self, birth: GrainId, incarnation: [u8; ID_LEN]) -> bool {
        self.body.as_ref().is_ok_and(|body| {
            body.birth == birth.to_bytes()
                && body.incarnation == incarnation
                && incarnation != [0; ID_LEN]
                && !body.has_predecessor
                && body.coordinates == ZERO_COORDINATES
        })
    }

    /// Compares the declared last slot hash with an independently computed hash.
    #[must_use]
    pub fn matches_slot_hash(&self, hash: GrainId) -> bool {
        self.body
            .as_ref()
            .is_ok_and(|body| body.slot_hash == hash.to_bytes())
    }

    /// Builds the declared position with the hash of the exact received cover.
    ///
    /// The caller establishes the cover's signatures and the last slot's identity
    /// and validates the birth and predecessor hashes.
    ///
    /// # Errors
    /// Refuses a short body, unreadable fixed fields, an invalid predecessor
    /// discriminator, a zero incarnation, out-of-range coordinates or an
    /// invalid last slot hash tag.
    pub fn position(&self) -> Result<ControlPosition, RecordDecodeError> {
        if self.envelope.is_none() {
            return Err(DecodeError::Truncated.into());
        }
        let body = self.body.as_ref().map_err(Clone::clone)?;
        if body.incarnation == [0; ID_LEN]
            || body
                .coordinates
                .iter()
                .any(|&number| number >= COORDINATE_LIMIT)
        {
            return Err(DecodeError::Invalid {
                what: "control position",
            }
            .into());
        }
        let slot_hash = crate::sheaf::take_id(&mut Cursor::new(body.slot_hash), "cover slot hash")?;
        Ok(ControlPosition {
            incarnation: body.incarnation,
            cover_hash: hash_record(self.bytes, COVER_MAX_BYTES)?,
            slot_hash,
            coordinates: body.coordinates,
        })
    }
}

impl<'a> CoverBody<'a> {
    /// Delimits the fixed fields and slot region without judging the coordinates.
    fn open(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let mut body = Cursor::new(bytes);
        let birth = body.take(GRAIN_ID_BINARY_LEN)?;
        let incarnation = body.array()?;
        let number = body.u64()?;
        let has_predecessor = match body.u8()? {
            0 => false,
            1 => {
                body.take(GRAIN_ID_BINARY_LEN)?;
                true
            }
            _ => {
                return Err(DecodeError::Invalid {
                    what: "cover predecessor tag",
                });
            }
        };
        let last = body.u64()?;
        let slot_hash = body.take(GRAIN_ID_BINARY_LEN)?;
        let coordinates = [
            number,
            last,
            body.u64()?,
            body.u64()?,
            body.u64()?,
            body.u64()?,
        ];
        let slot_count = body.u64()?;
        let slot_blobs = body.remaining_bytes();
        Ok(Self {
            birth,
            incarnation,
            has_predecessor,
            slot_hash,
            coordinates,
            slot_count,
            slot_blobs,
        })
    }
}

#[cfg(test)]
mod tests;
