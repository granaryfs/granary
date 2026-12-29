// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bounded retrieval and verification of referenced file parts.

use std::fmt;

use crate::encoding::record::hash_record;
use crate::hash::GrainId;

use super::ListDecodeError;
use super::file::{FilePart, FileRoot, MAX_PART_BYTES};

/// A failure to fetch or verify a referenced list part.
#[derive(Debug)]
#[non_exhaustive]
pub enum ListReadError<E> {
    Fetch { id: GrainId, error: E },
    MissingPart { id: GrainId },
    HashMismatch { expected: GrainId, actual: GrainId },
    Decode(ListDecodeError),
    HeightMismatch { id: GrainId },
    TotalsMismatch { id: GrainId },
}

impl<E: fmt::Display> fmt::Display for ListReadError<E> {
    /// Formats the fetch or verification failure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch { id, error } => write!(f, "could not fetch file part {id}: {error}"),
            Self::MissingPart { id } => write!(f, "missing file part {id}"),
            Self::HashMismatch { expected, actual } => {
                write!(
                    f,
                    "file part hash mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Decode(error) => error.fmt(f),
            Self::HeightMismatch { id } => write!(f, "file part {id} has the wrong height"),
            Self::TotalsMismatch { id } => write!(f, "file part {id} has the wrong totals"),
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
    let id = reference.id;
    let part = {
        let bytes = fetch(id, MAX_PART_BYTES)
            .map_err(|error| ListReadError::Fetch { id, error })?
            .ok_or(ListReadError::MissingPart { id })?;
        let bytes = bytes.as_ref();
        let actual = hash_record(bytes, MAX_PART_BYTES)
            .map_err(|error| ListReadError::Decode(ListDecodeError::Record(error)))?;
        if actual != id {
            return Err(ListReadError::HashMismatch {
                expected: id,
                actual,
            });
        }
        FilePart::decode(bytes).map_err(ListReadError::Decode)?
    };
    let height = match &part {
        FilePart::Leaf(_) => 0,
        FilePart::Upper { height, .. } => *height,
    };
    if height != reference.height {
        return Err(ListReadError::HeightMismatch { id });
    }
    let totals = part
        .validate_totals()
        .map_err(|error| ListReadError::Decode(ListDecodeError::InvalidValue(error)))?;
    if totals != reference.totals {
        return Err(ListReadError::TotalsMismatch { id });
    }
    Ok(part)
}
