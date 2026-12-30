// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Canonical line, decision position and position evidence fields.

use super::{Cursor, DecodeError, RecordKind, take_id};
use crate::hash::GrainId;

const ENTRY: u8 = 0x30;
const RESET: u8 = 0x51;

#[cfg(test)]
mod tests;

/// A generation and its independently selected nonzero line identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    generation: u64,
    id: [u8; 16],
}

impl Line {
    /// Constructs a line from its declared coordinates.
    ///
    /// # Errors
    /// Refuses an all-zero line identifier.
    pub fn new(generation: u64, id: [u8; 16]) -> Result<Self, DecodeError> {
        if id == [0; 16] {
            return Err(DecodeError::Invalid { what: "line id" });
        }
        Ok(Self { generation, id })
    }

    /// Takes the generation followed by the 16-byte line identifier.
    ///
    /// # Errors
    /// Refuses a short field or an all-zero identifier.
    pub fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        Self::new(cursor.u64()?, cursor.array()?)
    }

    /// Returns the line generation.
    pub(crate) const fn generation(self) -> u64 {
        self.generation
    }

    /// Serializes the 24-byte line field.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        let (generation, id) = bytes.split_at_mut(8);
        generation.copy_from_slice(&self.generation.to_be_bytes());
        id.copy_from_slice(&self.id);
        bytes
    }
}

/// An anchor or an individual decision's coordinates within a record line.
///
/// The [publication answer position](crate::authority_answer::Position) uses
/// an epoch and entry sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    line: Line,
    entry: u64,
    decision_index: u64,
}

impl Position {
    /// Constructs a position from its declared coordinates.
    ///
    /// # Errors
    /// Refuses a position with exactly one zero among the entry and index.
    pub fn new(line: Line, entry: u64, decision_index: u64) -> Result<Self, DecodeError> {
        if (entry == 0) != (decision_index == 0) {
            return Err(DecodeError::Invalid {
                what: "position entry and index",
            });
        }
        Ok(Self {
            line,
            entry,
            decision_index,
        })
    }

    /// Takes the line, entry and decision index in wire order.
    ///
    /// # Errors
    /// Refuses short fields, a zero line identifier or inconsistent zero coordinates.
    pub fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        Self::new(Line::take(cursor)?, cursor.u64()?, cursor.u64()?)
    }

    /// Serializes the 40-byte position field.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 40] {
        let mut bytes = [0; 40];
        let (line, rest) = bytes.split_at_mut(24);
        let (entry, index) = rest.split_at_mut(8);
        line.copy_from_slice(&self.line.to_bytes());
        entry.copy_from_slice(&self.entry.to_be_bytes());
        index.copy_from_slice(&self.decision_index.to_be_bytes());
        bytes
    }
}

/// A position paired with the declared identity of its entry or anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct End {
    position: Position,
    kind: u8,
    hash: GrainId,
}

impl End {
    /// Constructs an end for an entry, the birth anchor or a later reset anchor.
    ///
    /// # Errors
    /// Refuses a kind that does not match the entry and generation.
    pub fn new(position: Position, kind: u8, hash: GrainId) -> Result<Self, DecodeError> {
        let expected_kind = match (position.entry, position.line.generation) {
            (0, 0) => RecordKind::Birth as u8,
            (0, _) => RESET,
            _ => ENTRY,
        };
        if kind != expected_kind {
            return Err(DecodeError::Invalid {
                what: "position end kind",
            });
        }
        Ok(Self {
            position,
            kind,
            hash,
        })
    }

    /// Serializes the 74-byte position and typed reference field.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 74] {
        let mut bytes = [0; 74];
        let (position, reference) = bytes.split_at_mut(40);
        let (kind, hash) = reference.split_at_mut(1);
        position.copy_from_slice(&self.position.to_bytes());
        kind.copy_from_slice(&[self.kind]);
        hash.copy_from_slice(&self.hash.to_bytes());
        bytes
    }

    /// Takes the position followed by the typed record reference.
    ///
    /// # Errors
    /// Refuses short or invalid positions, kinds and hash encodings.
    pub fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        Self::new(
            Position::take(cursor)?,
            cursor.u8()?,
            take_id(cursor, "position end hash")?,
        )
    }
}

/// A row's original evidence arm. Release or selection is checked separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionEvidence {
    /// The row in its enclosing entry or reset. The bytes carry no self hash.
    Enclosing(Position),
    /// A claimed established predecessor, including its declared record identity.
    Established(End),
}

impl PositionEvidence {
    /// Takes one evidence field and leaves the following fields to the caller.
    ///
    /// # Errors
    /// Refuses unknown arms and short or invalid coordinates or references.
    pub fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        match cursor.u8()? {
            0 => Position::take(cursor).map(Self::Enclosing),
            1 => End::take(cursor).map(Self::Established),
            _ => Err(DecodeError::Invalid {
                what: "position evidence arm",
            }),
        }
    }

    /// Emits the 41-byte enclosing or 75-byte established form in wire order.
    pub fn write(self, write: &mut impl FnMut(&[u8])) {
        match self {
            Self::Enclosing(position) => {
                write(&[0]);
                write(&position.to_bytes());
            }
            Self::Established(end) => {
                write(&[1]);
                write(&end.to_bytes());
            }
        }
    }

    /// Resolves an enclosing arm through the caller's proof of this row's inclusion.
    ///
    /// The callback checks inclusion at the requested position and supplies the
    /// released entry's last decision or the selected reset's anchor.
    ///
    /// # Errors
    /// Refuses a predecessor arm or missing or mismatched inclusion evidence.
    pub fn verify_enclosing(
        self,
        verify_inclusion: impl FnOnce(Position) -> Option<End>,
    ) -> Result<End, DecodeError> {
        if let Self::Enclosing(position) = self
            && let Some(end) = verify_inclusion(position)
            && end.kind != RecordKind::Birth as u8
            && end.position.line == position.line
            && end.position.entry == position.entry
            && position.decision_index <= end.position.decision_index
        {
            return Ok(end);
        }
        Err(DecodeError::Invalid {
            what: "enclosing position proof",
        })
    }

    /// Checks an established arm against the independently proved predecessor.
    ///
    /// The caller supplies the enclosing position and provides the exact
    /// predecessor only after verifying its history and eligibility for this row.
    ///
    /// # Errors
    /// Refuses an enclosing arm, a reference at or after the enclosing entry
    /// on the same line, or missing or mismatched predecessor evidence.
    pub fn verify_predecessor(
        self,
        enclosing: Position,
        verified_predecessor: Option<End>,
    ) -> Result<End, DecodeError> {
        if let Self::Established(end) = self
            && (end.position.line != enclosing.line || end.position.entry < enclosing.entry)
            && Some(end) == verified_predecessor
        {
            return Ok(end);
        }
        Err(DecodeError::Invalid {
            what: "established position proof",
        })
    }
}
