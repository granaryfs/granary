// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! File parts and plain piece identities in the test record grammar.
//!
//! A file part body starts with its height, byte count, piece count and row
//! count. Each row is a tagged hash followed by two big-endian u64 fields.

use std::fmt;

use crate::encoding::record::{
    HEADER_LEN, RecordDecodeError, RecordKind, TEST_VERSION, open_record_envelope, record_envelope,
};
use crate::encoding::{Cursor, DecodeError};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId, GrainIdHasher, HashAlgorithm};
use crate::sheaf::take_id;

const MAX_HEIGHT: u8 = 15;
const MAX_ROWS: usize = 2_048;
const MAX_PIECE_LENGTH: usize = 2_097_152;
const MAX_PIECE_BYTES: usize = HEADER_LEN + MAX_PIECE_LENGTH;
const PART_HEADER_LEN: usize = size_of::<u8>() + 3 * size_of::<u64>();
const ROW_LEN: usize = GRAIN_ID_BINARY_LEN + 2 * size_of::<u64>();
const MAX_PART_BYTES: usize = HEADER_LEN + PART_HEADER_LEN + MAX_ROWS * ROW_LEN;

const _: () = assert!(crate::thresh::MAX_GRAIN <= MAX_PIECE_LENGTH);

/// The byte and piece occurrence counts of a part or subtree.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FileTotals {
    pub byte_count: u64,
    pub piece_count: u64,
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

/// A failure to encode a list value or frame a piece.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListEncodeError {
    Height,
    RowCount,
    PieceLength,
    ZeroRepeats,
    UnmergedRows,
    ConflictingLengths,
    ChildTotals,
    TotalsOverflow,
    AllocationFailed,
    Record(RecordDecodeError),
}

impl fmt::Display for ListEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Height => "invalid file part height",
            Self::RowCount => "invalid file part row count",
            Self::PieceLength => "invalid piece length",
            Self::ZeroRepeats => "zero piece repeat count",
            Self::UnmergedRows => "adjacent equal pieces must form one run",
            Self::ConflictingLengths => "adjacent occurrences of a piece have conflicting lengths",
            Self::ChildTotals => "invalid file child totals",
            Self::TotalsOverflow => "file totals overflow",
            Self::AllocationFailed => "could not reserve space for file part bytes",
            Self::Record(error) => return error.fmt(f),
        })
    }
}

impl std::error::Error for ListEncodeError {
    /// Returns the record framing error, if this error wraps one.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Record(error) => Some(error),
            _ => None,
        }
    }
}

/// A failure to decode a list record or verify a piece.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListDecodeError {
    Record(RecordDecodeError),
    Decode(DecodeError),
    InvalidValue(ListEncodeError),
    TotalsMismatch,
    PieceLengthMismatch,
    PieceIdMismatch,
    AllocationFailed,
}

impl fmt::Display for ListDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Record(error) => return error.fmt(f),
            Self::Decode(error) => return error.fmt(f),
            Self::InvalidValue(error) => return error.fmt(f),
            Self::TotalsMismatch => "file part totals do not match its rows",
            Self::PieceLengthMismatch => "piece length does not match its reference",
            Self::PieceIdMismatch => "piece identity does not match its reference",
            Self::AllocationFailed => "could not reserve space for file part rows",
        })
    }
}

impl std::error::Error for ListDecodeError {
    /// Returns the underlying framing, decode or validation error, if any.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Record(error) => Some(error),
            Self::Decode(error) => Some(error),
            Self::InvalidValue(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecodeError> for ListDecodeError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl FileTotals {
    /// Reads the byte count followed by the piece occurrence count.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            byte_count: cursor.u64()?,
            piece_count: cursor.u64()?,
        })
    }

    /// Appends the byte and piece occurrence counts in wire order.
    fn push(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.byte_count.to_be_bytes());
        out.extend_from_slice(&self.piece_count.to_be_bytes());
    }

    /// Adds counts without wrapping either total.
    fn checked_add(self, other: Self) -> Result<Self, ListEncodeError> {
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

impl FilePart {
    /// Encodes a locally valid file part.
    ///
    /// # Errors
    /// Refuses invalid heights, row counts, runs and totals, or failed allocation.
    pub fn encode(&self) -> Result<Vec<u8>, ListEncodeError> {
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
                    out.extend_from_slice(&row.id.to_bytes());
                    out.extend_from_slice(&row.length.to_be_bytes());
                    out.extend_from_slice(&row.repeat_count.to_be_bytes());
                }
            }
            Self::Upper { rows, .. } => {
                for row in rows {
                    out.extend_from_slice(&row.id.to_bytes());
                    row.totals.push(&mut out);
                }
            }
        }
        Ok(out)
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
        if count > cursor.remaining() / ROW_LEN {
            return Err(DecodeError::Truncated.into());
        }
        let part = if height == 0 {
            Self::Leaf(take_rows(&mut cursor, count, |cursor| {
                Ok(FileRow {
                    id: take_id(cursor, "piece id")?,
                    length: cursor.u64()?,
                    repeat_count: cursor.u64()?,
                })
            })?)
        } else {
            Self::Upper {
                height,
                rows: take_rows(&mut cursor, count, |cursor| {
                    Ok(FileChild {
                        id: take_id(cursor, "file child id")?,
                        totals: FileTotals::take(cursor)?,
                    })
                })?,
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
    fn validate_totals(&self) -> Result<FileTotals, ListEncodeError> {
        let mut totals = FileTotals::default();
        match self {
            Self::Leaf(rows) => {
                let mut previous: Option<&FileRow> = None;
                for row in rows {
                    validate_piece_length(row.length)?;
                    if row.repeat_count == 0 {
                        return Err(ListEncodeError::ZeroRepeats);
                    }
                    if let Some(previous) = previous.filter(|previous| previous.id == row.id) {
                        return Err(if previous.length == row.length {
                            ListEncodeError::UnmergedRows
                        } else {
                            ListEncodeError::ConflictingLengths
                        });
                    }
                    let byte_count = row
                        .length
                        .checked_mul(row.repeat_count)
                        .ok_or(ListEncodeError::TotalsOverflow)?;
                    totals = totals.checked_add(FileTotals {
                        byte_count,
                        piece_count: row.repeat_count,
                    })?;
                    previous = Some(row);
                }
            }
            Self::Upper { rows, .. } => {
                for row in rows {
                    let child = row.totals;
                    if child.piece_count == 0
                        || child.byte_count < child.piece_count
                        || child.byte_count
                            > child.piece_count.saturating_mul(MAX_PIECE_LENGTH as u64)
                    {
                        return Err(ListEncodeError::ChildTotals);
                    }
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

/// Reserves the already byte-bounded row count and decodes exactly that many rows.
fn take_rows<T>(
    cursor: &mut Cursor<'_>,
    count: usize,
    mut take: impl FnMut(&mut Cursor<'_>) -> Result<T, DecodeError>,
) -> Result<Vec<T>, ListDecodeError> {
    let mut rows = Vec::new();
    rows.try_reserve_exact(count)
        .map_err(|_| ListDecodeError::AllocationFailed)?;
    for _ in 0..count {
        rows.push(take(cursor)?);
    }
    Ok(rows)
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
