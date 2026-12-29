// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Full validation of file list occurrences.

use std::fmt;

use crate::hash::GrainId;

use super::cut::{FILE_LOOK_BACK, NaturalEnds, file_raw_end};
use super::fetch::{ListReadError, fetch_file_part};
use super::file::{FileContent, FilePart, FileRoot, FileRow, FileTotals, MAX_ROWS};
use super::{ListEncodeError, MAX_HEIGHT};

/// A failure to prove a complete canonical file list and its piece lengths.
#[derive(Debug)]
#[non_exhaustive]
pub enum ListValidationError<E> {
    InvalidValue(ListEncodeError),
    Read(ListReadError<E>),
    PieceLength { id: GrainId, error: E },
    PieceLengthMismatch { id: GrainId },
    RedundantRoot,
    UnexpectedCut { height: u8 },
    MissingCut { height: u8 },
}

impl<E: fmt::Display> fmt::Display for ListValidationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidValue(error) => error.fmt(f),
            Self::Read(error) => error.fmt(f),
            Self::PieceLength { id, error } => {
                write!(f, "could not verify length of piece {id}: {error}")
            }
            Self::PieceLengthMismatch { id } => {
                write!(f, "piece {id} disagrees with its verified length")
            }
            Self::RedundantRoot => f.write_str("file list has a redundant unary root"),
            Self::UnexpectedCut { height } => {
                write!(f, "unexpected file list cut at height {height}")
            }
            Self::MissingCut { height } => write!(f, "missing file list cut at height {height}"),
        }
    }
}

impl<E: std::error::Error + Send + Sync + 'static> std::error::Error for ListValidationError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidValue(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::PieceLength { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Proof of one file occurrence against its parts and authoritative piece lengths.
#[derive(Debug)]
pub struct ValidatedFileList {
    content: FileContent,
    totals: FileTotals,
}

impl ValidatedFileList {
    /// Returns the verified byte and piece occurrence counts.
    #[must_use]
    pub fn totals(&self) -> FileTotals {
        self.totals
    }

    /// Returns the content reference bound by this proof.
    pub(super) fn content(&self) -> FileContent {
        self.content
    }
}

/// Verifies an entire file occurrence, including the cuts at every height.
///
/// The fetch callback receives the expected part ID and the maximum complete
/// byte length. It must bound retrieval to that length and return `None` for
/// a missing part. The length callback supplies the exact length proven for
/// each piece ID. It must give consistent evidence throughout the walk and
/// is called for each run or inline occurrence. Repeats are never expanded.
///
/// The walk retains one decoded part and one cut state per height. Piece
/// payload verification on later consumption is the caller's responsibility.
///
/// # Errors
/// Propagates source failures and refuses invalid content, missing or corrupt
/// parts, inconsistent piece lengths, unmerged runs and noncanonical cuts.
pub fn validate_file<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    content: FileContent,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    piece_length: impl FnMut(GrainId) -> Result<u64, E>,
) -> Result<ValidatedFileList, ListValidationError<E>> {
    let totals = content
        .validate_totals()
        .map_err(ListValidationError::InvalidValue)?;
    let mut validator = FileValidator {
        fetch,
        piece_length,
        previous: None,
        cuts: std::array::from_fn(|_| Cuts {
            ends: NaturalEnds::new(FILE_LOOK_BACK),
            previous_cut: None,
        }),
    };
    match content {
        FileContent::Empty => {}
        FileContent::Piece { id, length } => validator.verify_piece_length(id, length)?,
        FileContent::List(root) => validator.visit(root, true)?,
    }
    Ok(ValidatedFileList { content, totals })
}

/// Raw-end history and whether the previous part justified starting another.
struct Cuts {
    ends: NaturalEnds,
    previous_cut: Option<bool>,
}

impl Cuts {
    /// Checks a part against the incoming history, leaving EOF legal at its end.
    fn validate<E>(
        &mut self,
        height: u8,
        raw_ends: impl ExactSizeIterator<Item = bool>,
    ) -> Result<(), ListValidationError<E>> {
        if self.previous_cut == Some(false) {
            return Err(ListValidationError::UnexpectedCut { height });
        }
        let count = raw_ends.len();
        let mut natural_end = false;
        for raw in raw_ends {
            if natural_end {
                return Err(ListValidationError::MissingCut { height });
            }
            natural_end = self.ends.push(raw);
        }
        self.previous_cut = Some(natural_end || count == MAX_ROWS);
        Ok(())
    }
}

/// Carries the global leaf boundary and each height's rolling cut history.
struct FileValidator<F, L> {
    fetch: F,
    piece_length: L,
    previous: Option<FileRow>,
    cuts: [Cuts; MAX_HEIGHT as usize + 1],
}

impl<F, L, E, B> FileValidator<F, L>
where
    F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    L: FnMut(GrainId) -> Result<u64, E>,
    B: AsRef<[u8]>,
{
    /// Compares a declared length to the source's evidence for this ID.
    fn verify_piece_length(
        &mut self,
        id: GrainId,
        length: u64,
    ) -> Result<(), ListValidationError<E>> {
        let actual = (self.piece_length)(id)
            .map_err(|error| ListValidationError::PieceLength { id, error })?;
        if actual != length {
            return Err(ListValidationError::PieceLengthMismatch { id });
        }
        Ok(())
    }

    /// Visits a subtree in row order; each recursive edge reduces the checked height.
    fn visit(&mut self, reference: FileRoot, is_root: bool) -> Result<(), ListValidationError<E>> {
        let part =
            fetch_file_part(reference, &mut self.fetch).map_err(ListValidationError::Read)?;
        match part {
            FilePart::Leaf(rows) => {
                let raw_ends = rows.iter().map(|row| {
                    file_raw_end(0, |hasher| row.write(&mut |bytes| hasher.update(bytes)))
                });
                self.validate_cuts(0, raw_ends)?;
                // The part decoder already checks neighbours within the leaf.
                if let Some(previous) = self.previous
                    && let Some(&first) = rows.first()
                    && previous
                        .same_piece(first)
                        .map_err(ListValidationError::InvalidValue)?
                {
                    return Err(ListValidationError::InvalidValue(
                        ListEncodeError::UnmergedRows,
                    ));
                }
                self.previous = rows.last().copied();
                for row in rows {
                    self.verify_piece_length(row.id, row.length)?;
                }
            }
            FilePart::Upper { height, rows } => {
                if is_root && rows.len() == 1 {
                    return Err(ListValidationError::RedundantRoot);
                }
                let child_height = height
                    .checked_sub(1)
                    .ok_or(ListValidationError::InvalidValue(ListEncodeError::Height))?;
                for child in &rows {
                    self.visit(
                        FileRoot {
                            id: child.id,
                            height: child_height,
                            totals: child.totals,
                        },
                        false,
                    )?;
                }
                let raw_ends = rows
                    .iter()
                    .map(|row| file_raw_end(height, |hasher| hasher.update(&row.id.to_bytes())));
                self.validate_cuts(height, raw_ends)?;
            }
        }
        Ok(())
    }

    /// Checks a part using the history shared by every part at its height.
    fn validate_cuts(
        &mut self,
        height: u8,
        raw_ends: impl ExactSizeIterator<Item = bool>,
    ) -> Result<(), ListValidationError<E>> {
        self.cuts
            .get_mut(usize::from(height))
            .ok_or(ListValidationError::InvalidValue(ListEncodeError::Height))?
            .validate(height, raw_ends)
    }
}

#[cfg(test)]
mod tests;
