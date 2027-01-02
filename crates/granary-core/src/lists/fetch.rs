// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bounded retrieval and verification of referenced list parts.

use std::fmt;

use crate::encoding::record::{RecordOperation, hash_record};
use crate::hash::GrainId;

use super::ListDecodeError;
use super::file::{FilePart, FileRoot, MAX_PART_BYTES};
use super::folder::{FolderChild, FolderPart, FolderProfile, FolderRoot};

/// A failure to fetch or verify a list part, a missing part, a failed result
/// allocation, or a refusal to exceed a caller limit.
#[derive(Debug)]
#[non_exhaustive]
pub enum ListReadError<E> {
    Fetch { id: GrainId, error: E },
    MissingPart { id: GrainId },
    HashMismatch { expected: GrainId, actual: GrainId },
    Decode(ListDecodeError),
    HeightMismatch { id: GrainId },
    TotalsMismatch { id: GrainId },
    SeparatorMismatch { id: GrainId },
    ValueTooLong { len: u64, max: u64 },
    TooManyRows { count: u64, max: u64 },
}

impl<E: fmt::Display> fmt::Display for ListReadError<E> {
    /// Formats the fetch or verification failure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch { id, error } => write!(f, "could not fetch list part {id}: {error}"),
            Self::MissingPart { id } => write!(f, "missing list part {id}"),
            Self::HashMismatch { expected, actual } => {
                write!(
                    f,
                    "list part hash mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Decode(error) => error.fmt(f),
            Self::HeightMismatch { id } => write!(f, "list part {id} has the wrong height"),
            Self::TotalsMismatch { id } => write!(f, "list part {id} has the wrong totals"),
            Self::ValueTooLong { len, max } => {
                write!(
                    f,
                    "record value of {len} bytes exceeds its {max}-byte limit"
                )
            }
            Self::TooManyRows { count, max } => {
                write!(f, "list of {count} rows exceeds its {max}-row limit")
            }
            Self::SeparatorMismatch { id } => {
                write!(f, "folder part {id} has the wrong first name")
            }
        }
    }
}

impl<E: std::error::Error + Send + Sync + 'static> std::error::Error for ListReadError<E> {
    /// Returns the underlying fetch or decode failure, if any.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Fetch { error, .. } => Some(error),
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

/// Fetches a bounded part and verifies its ID before decoding or comparing its summary.
pub(super) fn fetch_file_part<E, B: AsRef<[u8]>>(
    reference: FileRoot,
    fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<FilePart, ListReadError<E>> {
    fetch_part(
        reference.id,
        MAX_PART_BYTES,
        (reference.height, reference.totals),
        fetch,
        |bytes| {
            let part = FilePart::decode(bytes)?;
            let height = match &part {
                FilePart::Leaf(_) => 0,
                FilePart::Upper { height, .. } => *height,
            };
            let totals = part
                .validate_totals()
                .map_err(ListDecodeError::InvalidValue)?;
            Ok((part, height, totals))
        },
    )
}

/// Fetches a referenced folder part under the selected profile and operation.
pub(super) fn fetch_folder_part<E, B: AsRef<[u8]>>(
    reference: FolderRoot,
    profile: FolderProfile,
    operation: RecordOperation,
    fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<FolderPart, ListReadError<E>> {
    fetch_part(
        reference.id,
        profile.byte_limit(),
        (reference.height, reference.totals),
        fetch,
        |bytes| {
            let (part, totals) = FolderPart::decode_with_totals(bytes, profile, operation)?;
            let height = match &part {
                FolderPart::Leaf(_) => 0,
                FolderPart::Upper { height, .. } => *height,
            };
            Ok((part, height, totals))
        },
    )
}

/// Decodes the same bytes checked for identity under the cap, then verifies the summary.
pub(super) fn fetch_part<E, B: AsRef<[u8]>, P, T: Copy + Eq>(
    id: GrainId,
    cap: usize,
    expected: (u8, T),
    fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    decode: impl FnOnce(&[u8]) -> Result<(P, u8, T), ListDecodeError>,
) -> Result<P, ListReadError<E>> {
    let (part, height, totals) = fetch_part_bytes(id, cap, fetch, |bytes| {
        decode(bytes).map_err(ListReadError::Decode)
    })?;
    if height != expected.0 {
        return Err(ListReadError::HeightMismatch { id });
    }
    if totals != expected.1 {
        return Err(ListReadError::TotalsMismatch { id });
    }
    Ok(part)
}

/// Fetches a complete part or record under its byte cap and passes the verified
/// slice to the caller.
pub(super) fn fetch_part_bytes<E, B: AsRef<[u8]>, P>(
    id: GrainId,
    cap: usize,
    fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    use_bytes: impl FnOnce(&[u8]) -> Result<P, ListReadError<E>>,
) -> Result<P, ListReadError<E>> {
    let bytes = fetch(id, cap)
        .map_err(|error| ListReadError::Fetch { id, error })?
        .ok_or(ListReadError::MissingPart { id })?;
    let bytes = bytes.as_ref();
    let actual = hash_record(bytes, cap)
        .map_err(|error| ListReadError::Decode(ListDecodeError::Record(error)))?;
    if actual != id {
        return Err(ListReadError::HashMismatch {
            expected: id,
            actual,
        });
    }
    use_bytes(bytes)
}

/// Binds an upper row to the height one below its enclosing folder part.
pub(super) fn child_root<E>(
    parent: FolderRoot,
    child: &FolderChild,
) -> Result<FolderRoot, ListReadError<E>> {
    let height = parent
        .height
        .checked_sub(1)
        .ok_or(ListReadError::HeightMismatch { id: parent.id })?;
    Ok(FolderRoot {
        id: child.id,
        height,
        totals: child.totals,
    })
}
