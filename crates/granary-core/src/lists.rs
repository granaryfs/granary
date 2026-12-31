// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Test-format list records and piece identities. No product caller uses them.

pub mod build;
pub mod change;
mod cut;
pub mod dependency;
mod fetch;
pub mod file;
pub mod folder;
pub(crate) mod ordered;
pub mod path;
pub mod read;
pub mod rules;
pub mod validate;

pub(crate) use cut::{FILE_DIVISOR, FILE_LOOK_BACK};
pub(crate) use ordered::SCOPED_ROW_MAX_BYTES;
pub use ordered::{RecordScope, RecordValue, ScopedList, ScopedRowKind};

#[cfg(test)]
pub(crate) mod tests;

use std::{collections::TryReserveError, fmt};

use crate::encoding::record::{
    HEADER_LEN, RecordDecodeError, RecordKind, RecordOperation, open_record_envelope,
    record_envelope,
};
use crate::encoding::{Cursor, DecodeError, TEST_VERSION};
use crate::manifest::{Name, NameError, SymlinkTargetError};

pub(crate) const MAX_HEIGHT: u8 = 15;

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
    Folder(DecodeError),
    FolderChildTotals,
    FolderTotalsOverflow,
    FolderAllocationFailed,
    UnknownFolderTotals { tag: u8 },
    OrderedBlock(DecodeError),
    OrderedBlockAllocationFailed,
    PathCountOverflow,
    DuplicateRulePath,
    DuplicateFactKey,
    DuplicateDependency,
    InvalidField(DecodeError),
    VolumeRules(DecodeError),
}

impl fmt::Display for ListEncodeError {
    /// Formats the diagnostic for the failed list invariant or operation.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Height => "invalid file part height",
            Self::RowCount => "invalid list row or part count",
            Self::PieceLength => "invalid piece length",
            Self::ZeroRepeats => "zero piece repeat count",
            Self::UnmergedRows => "adjacent equal pieces must form one run",
            Self::ConflictingLengths => "adjacent occurrences of a piece have conflicting lengths",
            Self::ChildTotals => "invalid file child totals",
            Self::TotalsOverflow => "file totals overflow",
            Self::AllocationFailed => "could not reserve space for file list data",
            Self::Record(error) => return error.fmt(f),
            Self::Folder(error) | Self::OrderedBlock(error) | Self::VolumeRules(error) => {
                return error.fmt(f);
            }
            Self::FolderChildTotals => "invalid folder child totals",
            Self::FolderTotalsOverflow => "folder totals overflow",
            Self::FolderAllocationFailed => "could not reserve space for folder part bytes",
            Self::OrderedBlockAllocationFailed => "could not reserve space for list data",
            Self::UnknownFolderTotals { tag } => {
                return write!(f, "unknown folder totals for extension 0x{tag:02x}");
            }
            Self::PathCountOverflow => "path component count overflow",
            Self::DuplicateRulePath => "duplicate rule path",
            Self::DuplicateFactKey => "duplicate fact key",
            Self::DuplicateDependency => "duplicate dependency path pair",
            Self::InvalidField(error) => return error.fmt(f),
        })
    }
}

impl std::error::Error for ListEncodeError {
    /// Returns the underlying framing or field error, if any.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Record(error) => Some(error),
            Self::InvalidField(error) => Some(error),
            Self::Folder(error) | Self::OrderedBlock(error) | Self::VolumeRules(error) => {
                Some(error)
            }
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
    Name(NameError),
    SymlinkTarget(SymlinkTargetError),
    InvalidValue(ListEncodeError),
    TotalsMismatch,
    FolderTotalsMismatch,
    DuplicateRulePath,
    RulePathOrder,
    UnknownRule { tag: u8 },
    RequiredFolderExtension { tag: u8, grammar: u8 },
    PieceLengthMismatch,
    PieceIdMismatch,
    AllocationFailed,
    FolderAllocationFailed,
    OrderedBlockAllocationFailed,
    OrderedValueAllocationFailed,
}

impl fmt::Display for ListDecodeError {
    /// Formats the diagnostic for the failed dispatch, field or invariant.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Record(error) => return error.fmt(f),
            Self::Decode(error) => return error.fmt(f),
            Self::Name(error) => return error.fmt(f),
            Self::SymlinkTarget(error) => return error.fmt(f),
            Self::InvalidValue(error) => return error.fmt(f),
            Self::TotalsMismatch => "file part totals do not match its rows",
            Self::FolderTotalsMismatch => "folder part totals do not match its rows",
            Self::DuplicateRulePath => "duplicate rule path",
            Self::RulePathOrder => "rule paths are out of order",
            Self::UnknownRule { tag } => return write!(f, "unknown rule 0x{tag:02x}"),
            Self::RequiredFolderExtension { tag, grammar } => {
                return write!(
                    f,
                    "required folder extension 0x{tag:02x} (grammar 0x{grammar:02x})"
                );
            }
            Self::PieceLengthMismatch => "piece length does not match its reference",
            Self::PieceIdMismatch => "piece identity does not match its reference",
            Self::AllocationFailed => "could not reserve space for file part rows",
            Self::FolderAllocationFailed => "could not reserve space for folder part fields",
            Self::OrderedBlockAllocationFailed => "could not reserve space for ordered block rows",
            Self::OrderedValueAllocationFailed => "could not reserve space for record value bytes",
        })
    }
}

impl std::error::Error for ListDecodeError {
    /// Returns the underlying framing, decode or validation error, if any.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Record(error) => Some(error),
            Self::Decode(error) => Some(error),
            Self::Name(error) => Some(error),
            Self::SymlinkTarget(error) => Some(error),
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

/// Checks the available row bytes before reserving the caller-bounded row count.
fn take_rows<T>(
    cursor: &mut Cursor<'_>,
    count: usize,
    min_width: usize,
    allocation_error: ListDecodeError,
    mut take: impl FnMut(&mut Cursor<'_>) -> Result<T, ListDecodeError>,
) -> Result<Vec<T>, ListDecodeError> {
    if cursor
        .remaining()
        .checked_div(min_width)
        .is_none_or(|fit| count > fit)
    {
        return Err(DecodeError::Truncated.into());
    }
    let mut rows = Vec::new();
    #[cfg(test)]
    let reservation = if tests::FAIL_ROW_RESERVATION.replace(false) {
        usize::MAX
    } else {
        count
    };
    #[cfg(not(test))]
    let reservation = count;
    rows.try_reserve_exact(reservation)
        .map_err(|_| allocation_error)?;
    for _ in 0..count {
        rows.push(take(cursor)?);
    }
    Ok(rows)
}

/// Copies already bounded field bytes into fallibly reserved storage.
fn copy_bytes(source: &[u8]) -> Result<Vec<u8>, TryReserveError> {
    let mut bytes = Vec::new();
    let capacity = source.len();
    #[cfg(test)]
    let capacity = tests::field_reservation_capacity(capacity);
    bytes.try_reserve_exact(capacity)?;
    bytes.extend_from_slice(source);
    #[cfg(test)]
    tests::COPIED_FIELD_BYTES.set(true);
    Ok(bytes)
}

/// Copies and validates a bounded name field, using the caller's reservation error.
fn decode_name(bytes: &[u8], allocation_error: ListDecodeError) -> Result<Name, ListDecodeError> {
    Name::new(copy_bytes(bytes).map_err(|_| allocation_error)?).map_err(ListDecodeError::Name)
}

/// Reads a record without a trailer and requires exact exhaustion of its body.
fn decode_record<T>(
    bytes: &[u8],
    kind: RecordKind,
    cap: usize,
    take: impl FnOnce(&mut Cursor<'_>) -> Result<T, ListDecodeError>,
) -> Result<T, ListDecodeError> {
    let envelope =
        open_record_envelope(bytes, kind, TEST_VERSION, RecordOperation::Read as u8, cap)
            .map_err(ListDecodeError::Record)?;
    let mut cursor = Cursor::new(envelope.body());
    let record = take(&mut cursor)?;
    cursor.finish()?;
    Ok(record)
}

/// Appends the record header after reserving space for the full bounded record.
fn write_record_header(
    bytes: &mut Vec<u8>,
    kind: RecordKind,
    len: usize,
    cap: usize,
) -> Result<(), ListEncodeError> {
    let body_len = len
        .checked_sub(HEADER_LEN)
        .ok_or(ListEncodeError::Record(RecordDecodeError::LengthOverflow))?;
    let header = record_envelope(kind, TEST_VERSION, body_len as u64, cap)
        .map_err(ListEncodeError::Record)?;
    #[cfg(test)]
    let len = if tests::FAIL_RECORD_RESERVATION.replace(false) {
        usize::MAX
    } else {
        len
    };
    bytes
        .try_reserve_exact(len)
        .map_err(|_| ListEncodeError::OrderedBlockAllocationFailed)?;
    bytes.extend_from_slice(&header);
    Ok(())
}
