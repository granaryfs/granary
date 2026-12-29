// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Full validation of file lists, folder lists and trees.

use std::fmt;

mod folder;
pub use folder::{ValidatedFolderList, validate_folder};

mod tree;
pub use tree::{ValidatedTree, validate_tree};

use crate::hash::GrainId;

use super::build::{FILE_LIMITS, PartLimits};
use super::cut::{NaturalEnds, file_raw_end};
use super::fetch::{ListReadError, fetch_file_part};
use super::file::{FileContent, FilePart, FileRoot, FileRow, FileTotals};
use super::{ListEncodeError, MAX_HEIGHT};

/// A failure to prove a complete canonical list or verify its referenced data.
#[derive(Debug)]
#[non_exhaustive]
pub enum ListValidationError<E> {
    InvalidValue(ListEncodeError),
    Read(ListReadError<E>),
    PieceLength { id: GrainId, error: E },
    PieceLengthMismatch { id: GrainId },
    RedundantRoot,
    FolderRedundantRoot,
    SeparatorMismatch { id: GrainId },
    UnexpectedCut { height: u8 },
    MissingCut { height: u8 },
    FolderUnexpectedCut { height: u8 },
    FolderMissingCut { height: u8 },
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
            Self::FolderRedundantRoot => f.write_str("folder list has a redundant unary root"),
            Self::SeparatorMismatch { id } => {
                write!(f, "folder part {id} has the wrong first name")
            }
            Self::UnexpectedCut { height } => {
                write!(f, "unexpected file list cut at height {height}")
            }
            Self::MissingCut { height } => write!(f, "missing file list cut at height {height}"),
            Self::FolderUnexpectedCut { height } => {
                write!(f, "unexpected folder list cut at height {height}")
            }
            Self::FolderMissingCut { height } => {
                write!(f, "missing folder list cut at height {height}")
            }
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
        cuts: std::array::from_fn(|_| Cuts::new(FILE_LIMITS.look_back)),
    };
    match content {
        FileContent::Empty => {}
        FileContent::Piece { id, length } => validator.verify_piece_length(id, length)?,
        FileContent::List(root) => validator.visit(root, true)?,
    }
    Ok(ValidatedFileList { content, totals })
}

#[derive(Clone, Copy)]
enum ListKind {
    File,
    Folder,
}

/// Raw-end history and occupancy of the current part at one height.
struct Cuts {
    ends: NaturalEnds,
    count: usize,
    bytes: usize,
    natural_end: bool,
}

impl Cuts {
    /// Starts the cut history at the virtual raw end for this height.
    fn new(look_back: u8) -> Self {
        Self {
            ends: NaturalEnds::new(look_back),
            count: 0,
            bytes: 0,
            natural_end: false,
        }
    }

    /// Checks a part against the incoming history, leaving EOF legal at its end.
    fn validate<E>(
        &mut self,
        height: u8,
        limits: &PartLimits,
        kind: ListKind,
        rows: impl Iterator<Item = (Result<usize, ListEncodeError>, bool)>,
    ) -> Result<(), ListValidationError<E>> {
        for (index, (width, raw)) in rows.enumerate() {
            let width = width.map_err(ListValidationError::InvalidValue)?;
            let cut = limits
                .cut_before(self.count, self.bytes, self.natural_end, width)
                .map_err(ListValidationError::InvalidValue)?;
            if index == 0 && self.count != 0 {
                if !cut {
                    return Err(match kind {
                        ListKind::File => ListValidationError::UnexpectedCut { height },
                        ListKind::Folder => ListValidationError::FolderUnexpectedCut { height },
                    });
                }
                self.count = 0;
                self.bytes = 0;
            } else if cut {
                return Err(match kind {
                    ListKind::File => ListValidationError::MissingCut { height },
                    ListKind::Folder => ListValidationError::FolderMissingCut { height },
                });
            }
            self.count = index
                .checked_add(1)
                .ok_or(ListValidationError::InvalidValue(ListEncodeError::RowCount))?;
            self.bytes = self
                .bytes
                .checked_add(width)
                .ok_or(ListValidationError::InvalidValue(ListEncodeError::Record(
                    crate::encoding::record::RecordDecodeError::LengthOverflow,
                )))?;
            self.natural_end = self.ends.push(raw);
        }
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
            .validate(
                height,
                &FILE_LIMITS,
                ListKind::File,
                raw_ends.map(|raw| (Ok(0), raw)),
            )
    }
}

#[cfg(test)]
mod tests;
