// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bound volume setting records and the initial settings of a birth.
//!
//! Kind 7c uses the test-format envelope and carries birth scope, code,
//! optional predecessor and value. Nonce-scoped records occupy 53 bytes.
//! Birth-hash records occupy 70 bytes or 110 bytes with a predecessor.

use crate::encoding::record::{
    HEADER_LEN, Position, RecordDecodeError, RecordKind, RecordOperation, encode_bound_record,
    open_record_for_operation,
};
use crate::encoding::{Cursor, DecodeError, TEST_VERSION, take_optional, write_optional};
use crate::lists::{RecordScope, ScopedRowKind};

use super::invalid;

#[cfg(test)]
mod tests;

const SECOND_NS: u64 = 1_000_000_000;
const DAY_NS: u64 = 86_400 * SECOND_NS;

// The orphan scan and outcome consolidation intervals are fixture values.
// The send window applies to sending a request. Provider request lifetime and
// clock allowance come from destination evidence. Freshness requires a
// separately enabled feature and has no initial interval (code 24 is reserved).
const INITIAL_SETTINGS: [(u64, u64); 24] = [
    (1, 30 * SECOND_NS),          // poll interval
    (2, 900 * SECOND_NS),         // read permission interval
    (3, 30 * DAY_NS),             // mount wait
    (4, 7 * DAY_NS),              // ticket idle timeout
    (5, 30 * DAY_NS),             // ticket maximum running time
    (6, 100_000),                 // replay entry count
    (7, 1_073_741_824),           // replay bytes
    (8, SECOND_NS),               // inquiry period
    (9, 256),                     // inquiry ID count
    (10, 65_536),                 // inquiry bytes
    (11, 300 * SECOND_NS),        // clean-absence interval
    (12, 7 * DAY_NS),             // orphan retry interval
    (13, 7_776_000 * SECOND_NS),  // orphan scan interval
    (14, 4),                      // reuse file count
    (15, 4),                      // reuse multiplier
    (16, 16),                     // reuse extra part count
    (17, 2 * SECOND_NS),          // tentative offer interval
    (18, 31_536_000 * SECOND_NS), // outcome consolidation interval
    (19, 7 * DAY_NS),             // backup stall interval
    (20, 3_600 * SECOND_NS),      // damage retry interval
    (21, 30 * DAY_NS),            // ordinary place and reset discard wait
    (22, 60 * SECOND_NS),         // delete send window
    (23, 14 * DAY_NS),            // backup delete undo interval
    (25, 0),                      // ordinary delete mode (report only)
];

/// A declared volume setting. An ordinary change requires authority and release evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeSetting {
    /// Birth hash for ordinary rows or birth nonce for initial rows.
    pub binding: RecordScope,
    /// Raw setting code. Readers must refuse affected work for codes they do not support.
    pub code: u64,
    /// Prior decision or anchor. In ordinary rows, history establishes whether
    /// an absent predecessor is valid for this code.
    pub predecessor: Option<Position>,
    /// Raw value, in the units defined by the code.
    pub value: u64,
}

impl VolumeSetting {
    // Header, birth hash scope, code, predecessor tag and position, value.
    const MAX_BYTES: usize = HEADER_LEN + 34 + 8 + 1 + 40 + 8;

    /// Decodes one complete kind-7c record, retaining its raw code and value.
    ///
    /// # Errors
    /// Refuses invalid framing, malformed fields and a predecessor in nonce scope.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordDecodeError> {
        let envelope = open_record_for_operation(
            bytes,
            RecordKind::Setting,
            TEST_VERSION,
            RecordOperation::Read,
            Self::MAX_BYTES,
        )?;
        let mut cursor = Cursor::new(envelope.body());
        let row = Self {
            binding: RecordScope::take_birth(
                &mut cursor,
                "setting birth scope mode",
                "setting birth hash",
            )?,
            code: cursor.u64()?,
            predecessor: take_optional(&mut cursor, "setting predecessor tag", Position::take)?,
            value: cursor.u64()?,
        };
        cursor.finish()?;
        row.validate()?;
        Ok(row)
    }

    /// Encodes one structurally valid volume setting record.
    ///
    /// # Errors
    /// Refuses an invalid binding, a predecessor in nonce scope or allocation failure.
    pub fn encode(&self) -> Result<Vec<u8>, RecordDecodeError> {
        self.validate()?;
        encode_bound_record(RecordKind::Setting, Self::MAX_BYTES, |bytes| {
            self.binding.with_wire(|mode, id| {
                bytes.push(mode);
                bytes.extend_from_slice(id);
            });
            bytes.extend_from_slice(&self.code.to_be_bytes());
            write_optional(bytes, self.predecessor, |bytes, position| {
                bytes.extend_from_slice(&position.to_bytes());
            });
            bytes.extend_from_slice(&self.value.to_be_bytes());
        })
    }

    /// Checks the complete ordered sequence of initial rows against the birth nonce and defaults.
    ///
    /// The caller supplies the nonce from the birth and checks the list's inclusion.
    ///
    /// # Errors
    /// Refuses a zero nonce or any difference in the row sequence.
    pub fn check_initial_settings(nonce: [u8; 16], rows: &[Self]) -> Result<(), DecodeError> {
        let binding = RecordScope::BirthNonce(nonce);
        binding.check_row_kind(ScopedRowKind::Setting)?;
        let expected = INITIAL_SETTINGS.into_iter().map(|(code, value)| Self {
            binding,
            code,
            predecessor: None,
            value,
        });
        if rows.iter().copied().eq(expected) {
            Ok(())
        } else {
            Err(invalid("initial volume settings"))
        }
    }

    /// Checks declarations common to the encoder and decoder.
    fn validate(&self) -> Result<(), DecodeError> {
        self.binding.check_row_kind(ScopedRowKind::Setting)?;
        if matches!(self.binding, RecordScope::BirthNonce(_)) && self.predecessor.is_some() {
            return Err(invalid("initial setting predecessor"));
        }
        Ok(())
    }
}
