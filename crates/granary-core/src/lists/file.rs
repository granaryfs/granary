// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! File parts and plain piece identities in the test record grammar.
//!
//! A file part body starts with its height, byte count, piece count and row
//! count. Each row is a tagged hash followed by two big-endian u64 fields.

use crate::encoding::record::{
    HEADER_LEN, RecordKind, TEST_VERSION, open_record_envelope, record_envelope,
};
use crate::encoding::{Cursor, DecodeError};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId, GrainIdHasher, HashAlgorithm};
use crate::sheaf::take_id;

pub use super::{ListDecodeError, ListEncodeError};
use super::{MAX_HEIGHT, take_rows};
pub(super) const MAX_ROWS: usize = 2_048;
const MAX_PIECE_LENGTH: usize = 2_097_152;
const MAX_PIECE_BYTES: usize = HEADER_LEN + MAX_PIECE_LENGTH;
const PART_HEADER_LEN: usize = size_of::<u8>() + 3 * size_of::<u64>();
const ROW_LEN: usize = GRAIN_ID_BINARY_LEN + 2 * size_of::<u64>();
pub(super) const MAX_PART_BYTES: usize = HEADER_LEN + PART_HEADER_LEN + MAX_ROWS * ROW_LEN;

const _: () = assert!(crate::thresh::MAX_GRAIN <= MAX_PIECE_LENGTH);

/// The byte and piece occurrence counts of a part or subtree.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FileTotals {
    pub byte_count: u64,
    pub piece_count: u64,
}

/// Contents of a file occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileContent {
    Empty,
    Piece { id: GrainId, length: u64 },
    List(FileRoot),
}

/// A declared file list root and its summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRoot {
    pub id: GrainId,
    pub height: u8,
    pub totals: FileTotals,
}

/// A run of adjacent occurrences of one plain piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRow {
    pub id: GrainId,
    pub length: u64,
    pub repeat_count: u64,
}

/// A child part reference and its declared subtree totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileChild {
    pub id: GrainId,
    pub totals: FileTotals,
}

/// One file list part, either a leaf or an upper part with children at height minus one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilePart {
    Leaf(Vec<FileRow>),
    Upper { height: u8, rows: Vec<FileChild> },
}

impl FileTotals {
    /// Reads the byte count followed by the piece occurrence count.
    pub(super) fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            byte_count: cursor.u64()?,
            piece_count: cursor.u64()?,
        })
    }

    /// Appends the byte and piece occurrence counts in wire order.
    fn push(self, out: &mut Vec<u8>) {
        self.write(&mut |bytes| out.extend_from_slice(bytes));
    }

    /// Emits the byte and piece occurrence counts in wire order.
    pub(super) fn write(self, write: &mut impl FnMut(&[u8])) {
        write(&self.byte_count.to_be_bytes());
        write(&self.piece_count.to_be_bytes());
    }

    /// Checks the summary of a nonempty list against the possible piece lengths.
    pub(super) fn validate(self) -> Result<(), ListEncodeError> {
        if self.piece_count == 0
            || self.byte_count < self.piece_count
            || self.byte_count > self.piece_count.saturating_mul(MAX_PIECE_LENGTH as u64)
        {
            return Err(ListEncodeError::ChildTotals);
        }
        Ok(())
    }

    /// Adds counts without wrapping either total.
    pub(super) fn checked_add(self, other: Self) -> Result<Self, ListEncodeError> {
        Ok(Self {
            byte_count: self
                .byte_count
                .checked_add(other.byte_count)
                .ok_or(ListEncodeError::TotalsOverflow)?,
            piece_count: self
                .piece_count
                .checked_add(other.piece_count)
                .ok_or(ListEncodeError::TotalsOverflow)?,
        })
    }
}

impl FileContent {
    /// Reads the inline content tag and its selected fields.
    pub(super) fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        match cursor.u8()? {
            0 => Ok(Self::Empty),
            1 => Ok(Self::Piece {
                id: take_id(cursor, "piece id")?,
                length: cursor.u64()?,
            }),
            2 => Ok(Self::List(FileRoot {
                id: take_id(cursor, "file root id")?,
                height: cursor.u8()?,
                totals: FileTotals::take(cursor)?,
            })),
            _ => Err(DecodeError::Invalid {
                what: "file content tag",
            }),
        }
    }

    /// Emits the inline representation after its totals have been validated.
    pub(super) fn write(self, write: &mut impl FnMut(&[u8])) {
        match self {
            Self::Empty => write(&[0]),
            Self::Piece { id, length } => {
                write(&[1]);
                write(&id.to_bytes());
                write(&length.to_be_bytes());
            }
            Self::List(root) => {
                write(&[2]);
                write(&root.id.to_bytes());
                write(&[root.height]);
                root.totals.write(write);
            }
        }
    }

    /// Checks the canonical inline arm and returns its declared file totals.
    pub(super) fn validate_totals(self) -> Result<FileTotals, ListEncodeError> {
        match self {
            Self::Empty => Ok(FileTotals::default()),
            Self::Piece { length, .. } => {
                validate_piece_length(length)?;
                Ok(FileTotals {
                    byte_count: length,
                    piece_count: 1,
                })
            }
            Self::List(root) => {
                if root.height > MAX_HEIGHT {
                    return Err(ListEncodeError::Height);
                }
                root.totals.validate()?;
                if root.totals.piece_count < 2 {
                    return Err(ListEncodeError::ChildTotals);
                }
                Ok(root.totals)
            }
        }
    }
}

impl FileRow {
    /// Compares piece IDs and refuses conflicting lengths for the same piece.
    pub(super) fn same_piece(self, other: Self) -> Result<bool, ListEncodeError> {
        if self.id == other.id && self.length != other.length {
            return Err(ListEncodeError::ConflictingLengths);
        }
        Ok(self.id == other.id)
    }

    /// Checks the piece length and that the run represents an occurrence.
    pub(super) fn validate(self) -> Result<(), ListEncodeError> {
        validate_piece_length(self.length)?;
        if self.repeat_count == 0 {
            return Err(ListEncodeError::ZeroRepeats);
        }
        Ok(())
    }

    /// Computes the counts of a validated run without wrapping.
    pub(super) fn checked_totals(self) -> Result<FileTotals, ListEncodeError> {
        Ok(FileTotals {
            byte_count: self
                .length
                .checked_mul(self.repeat_count)
                .ok_or(ListEncodeError::TotalsOverflow)?,
            piece_count: self.repeat_count,
        })
    }

    /// Emits the exact leaf row in part and cut-hash wire order.
    pub(super) fn write(self, write: &mut impl FnMut(&[u8])) {
        write(&self.id.to_bytes());
        write(&self.length.to_be_bytes());
        write(&self.repeat_count.to_be_bytes());
    }
}

impl FilePart {
    /// Encodes a locally valid file part.
    ///
    /// # Errors
    /// Refuses invalid heights, row counts, runs and totals, or failed allocation.
    pub fn encode(&self) -> Result<Vec<u8>, ListEncodeError> {
        self.encode_with_totals().map(|(bytes, _)| bytes)
    }

    /// Encodes a part and returns the validated totals written in its header.
    pub(super) fn encode_with_totals(&self) -> Result<(Vec<u8>, FileTotals), ListEncodeError> {
        let (height, count) = match self {
            Self::Leaf(rows) => (0, rows.len()),
            Self::Upper { height, rows } if *height != 0 => (*height, rows.len()),
            Self::Upper { .. } => return Err(ListEncodeError::Height),
        };
        validate_part_shape(height, count)?;
        let totals = self.validate_totals()?;
        let body_len = count
            .checked_mul(ROW_LEN)
            .and_then(|len| len.checked_add(PART_HEADER_LEN))
            .ok_or(ListEncodeError::RowCount)?;
        let header = record_envelope(
            RecordKind::FilePart,
            TEST_VERSION,
            body_len as u64,
            MAX_PART_BYTES,
        )
        .map_err(ListEncodeError::Record)?;
        let capacity = header
            .len()
            .checked_add(body_len)
            .ok_or(ListEncodeError::RowCount)?;
        let mut out = Vec::new();
        out.try_reserve_exact(capacity)
            .map_err(|_| ListEncodeError::AllocationFailed)?;
        out.extend_from_slice(&header);
        out.push(height);
        totals.push(&mut out);
        out.extend_from_slice(&(count as u64).to_be_bytes());
        match self {
            Self::Leaf(rows) => {
                for row in rows {
                    row.write(&mut |bytes| out.extend_from_slice(bytes));
                }
            }
            Self::Upper { rows, .. } => {
                for row in rows {
                    out.extend_from_slice(&row.id.to_bytes());
                    row.totals.push(&mut out);
                }
            }
        }
        Ok((out, totals))
    }

    /// Decodes one complete file part and checks its local invariants.
    ///
    /// The part's position, child contents and cross-part run boundaries
    /// require evidence outside this record.
    ///
    /// # Errors
    /// Refuses invalid framing, counts, rows, totals, or failed allocation.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        let envelope =
            open_record_envelope(bytes, RecordKind::FilePart, TEST_VERSION, 1, MAX_PART_BYTES)
                .map_err(ListDecodeError::Record)?;
        let mut cursor = Cursor::new(envelope.body());
        let height = cursor.u8()?;
        let declared = FileTotals::take(&mut cursor)?;
        let count = usize::try_from(cursor.u64()?)
            .map_err(|_| ListDecodeError::InvalidValue(ListEncodeError::RowCount))?;
        validate_part_shape(height, count).map_err(ListDecodeError::InvalidValue)?;
        let part = if height == 0 {
            Self::Leaf(take_rows(
                &mut cursor,
                count,
                ROW_LEN,
                ListDecodeError::AllocationFailed,
                |cursor| {
                    Ok(FileRow {
                        id: take_id(cursor, "piece id")?,
                        length: cursor.u64()?,
                        repeat_count: cursor.u64()?,
                    })
                },
            )?)
        } else {
            Self::Upper {
                height,
                rows: take_rows(
                    &mut cursor,
                    count,
                    ROW_LEN,
                    ListDecodeError::AllocationFailed,
                    |cursor| {
                        Ok(FileChild {
                            id: take_id(cursor, "file child id")?,
                            totals: FileTotals::take(cursor)?,
                        })
                    },
                )?,
            }
        };
        cursor.finish()?;
        if part
            .validate_totals()
            .map_err(ListDecodeError::InvalidValue)?
            != declared
        {
            return Err(ListDecodeError::TotalsMismatch);
        }
        Ok(part)
    }

    /// Checks row values and neighbours within the part and computes its totals.
    pub(super) fn validate_totals(&self) -> Result<FileTotals, ListEncodeError> {
        let mut totals = FileTotals::default();
        match self {
            Self::Leaf(rows) => {
                let mut previous: Option<&FileRow> = None;
                for row in rows {
                    row.validate()?;
                    if let Some(previous) = previous
                        && previous.same_piece(*row)?
                    {
                        return Err(ListEncodeError::UnmergedRows);
                    }
                    totals = totals.checked_add(row.checked_totals()?)?;
                    previous = Some(row);
                }
            }
            Self::Upper { rows, .. } => {
                for row in rows {
                    let child = row.totals;
                    child.validate()?;
                    totals = totals.checked_add(child)?;
                }
            }
        }
        Ok(totals)
    }
}

/// Checks the shared height and row count limits for file parts.
fn validate_part_shape(height: u8, count: usize) -> Result<(), ListEncodeError> {
    if height > MAX_HEIGHT {
        return Err(ListEncodeError::Height);
    }
    if count == 0 || count > MAX_ROWS {
        return Err(ListEncodeError::RowCount);
    }
    Ok(())
}

/// Checks the logical payload length of a plain piece.
fn validate_piece_length(length: u64) -> Result<(), ListEncodeError> {
    if (1..=MAX_PIECE_LENGTH as u64).contains(&length) {
        Ok(())
    } else {
        Err(ListEncodeError::PieceLength)
    }
}

/// Hashes the virtual plain-piece envelope followed by the exact payload bytes.
///
/// # Errors
/// Refuses empty and oversized payloads.
pub fn hash_piece(bytes: &[u8]) -> Result<GrainId, ListEncodeError> {
    let length = bytes.len() as u64;
    validate_piece_length(length)?;
    let header = record_envelope(
        RecordKind::PlainPiece,
        TEST_VERSION,
        length,
        MAX_PIECE_BYTES,
    )
    .map_err(ListEncodeError::Record)?;
    let mut hasher = GrainIdHasher::new(HashAlgorithm::Blake3);
    hasher.update(&header);
    hasher.update(bytes);
    Ok(hasher.finalize())
}

/// Verifies the exact payload length and plain-piece identity against a reference.
///
/// # Errors
/// Refuses invalid piece lengths and mismatches with the supplied reference.
pub fn verify_piece(
    bytes: &[u8],
    expected_id: GrainId,
    expected_length: u64,
) -> Result<(), ListDecodeError> {
    if bytes.len() as u64 != expected_length {
        return Err(ListDecodeError::PieceLengthMismatch);
    }
    if hash_piece(bytes).map_err(ListDecodeError::InvalidValue)? != expected_id {
        return Err(ListDecodeError::PieceIdMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
