// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Full validation of file lists, folder lists and trees.

use std::{collections::BTreeMap, fmt};

mod folder;
pub use folder::{ValidatedFolderList, validate_folder};

mod tree;
pub use tree::{ValidatedTree, validate_tree};

use crate::hash::GrainId;

use super::build::{FILE_LIMITS, PartLimits};
use super::cut::{FILE_LOOK_BACK, NaturalEnds, file_raw_end};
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
/// each piece ID and must give consistent evidence throughout the walk.
/// For a valid file list, fetch is called once per distinct part and the
/// length callback once per row of each distinct leaf part. An invalid list
/// can ask for a part again before validation refuses it. For an inline piece,
/// the length callback runs once if validation reaches its length check.
/// Repeats are never expanded.
/// Use a stable source view for the duration of validation.
///
/// The walk retains one decoded part per height and summaries whose memory
/// grows with the distinct parts of this file list. Piece payload verification
/// on later consumption is the caller's responsibility.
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
        quiet: [Some(0); MAX_HEIGHT as usize + 1],
        parts: BTreeMap::new(),
    };
    match content {
        FileContent::Empty => {}
        FileContent::Piece { id, length } => validator.verify_piece_length(id, length)?,
        FileContent::List(root) => {
            validator.visit(root, true)?;
        }
    }
    Ok(ValidatedFileList { content, totals })
}

/// Raw-end history and occupancy of the current folder part at one height.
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
        rows: impl Iterator<Item = (Result<usize, ListEncodeError>, bool)>,
    ) -> Result<(), ListValidationError<E>> {
        for (index, (width, raw)) in rows.enumerate() {
            let width = width.map_err(ListValidationError::InvalidValue)?;
            let cut = limits
                .cut_before(self.count, self.bytes, self.natural_end, width)
                .map_err(ListValidationError::InvalidValue)?;
            if index == 0 && self.count != 0 {
                if !cut {
                    return Err(ListValidationError::FolderUnexpectedCut { height });
                }
                self.count = 0;
                self.bytes = 0;
            } else if cut {
                return Err(ListValidationError::FolderMissingCut { height });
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

const NO_CUT: u8 = FILE_LOOK_BACK + 1;
const _: () = assert!(super::file::MAX_ROWS > FILE_LOOK_BACK as usize);

/// Closed ranges for ending at EOF or continuing, and the quiet length after a legal cut.
#[derive(Clone, Copy)]
struct FileCuts {
    min_quiet: u8,
    max_quiet: u8,
    // The continuing range shares max_quiet and can be empty.
    min_quiet_to_continue: u8,
    quiet_after_cut: u8,
}

impl FileCuts {
    const UNUSED: Self = Self {
        min_quiet: 0,
        max_quiet: FILE_LOOK_BACK,
        min_quiet_to_continue: NO_CUT,
        quiet_after_cut: 0,
    };

    /// Summarizes the rows of one part at their own height.
    fn summarize<E>(
        height: u8,
        raw_ends: impl ExactSizeIterator<Item = bool>,
    ) -> Result<Self, ListValidationError<E>> {
        let count = raw_ends.len();
        let forced = FILE_LIMITS
            .cut_before(count, 0, false, 0)
            .map_err(ListValidationError::InvalidValue)?;
        let mut cuts = Self::UNUSED;
        let mut ends = NaturalEnds::new(FILE_LOOK_BACK);
        let mut first_raw = true;
        for (index, raw) in raw_ends.enumerate() {
            let threshold = FILE_LOOK_BACK.saturating_sub(ends.quiet_run_len());
            let natural = ends.push(raw);
            let last = index == count.saturating_sub(1);
            if raw && first_raw {
                first_raw = false;
                if last {
                    cuts.min_quiet_to_continue = threshold;
                } else {
                    cuts.max_quiet = threshold
                        .checked_sub(1)
                        .ok_or(ListValidationError::MissingCut { height })?;
                }
            } else if natural {
                if !last {
                    return Err(ListValidationError::MissingCut { height });
                }
                cuts.min_quiet_to_continue = 0;
            }
        }
        if forced {
            cuts.min_quiet_to_continue = 0;
        }
        // A raw end resets the history. With no raw end, continuing requires
        // 2,048 quiet rows, which fill the 64-row look-back on their own.
        cuts.quiet_after_cut = ends.quiet_run_len();
        Ok(cuts)
    }

    /// Checks this occurrence and leaves its quiet length if another part may follow.
    fn apply<E>(self, height: u8, quiet: &mut Option<u8>) -> Result<(), ListValidationError<E>> {
        let incoming = quiet.ok_or(ListValidationError::UnexpectedCut { height })?;
        if incoming < self.min_quiet {
            return Err(ListValidationError::UnexpectedCut { height });
        }
        if incoming > self.max_quiet {
            return Err(ListValidationError::MissingCut { height });
        }
        *quiet = (incoming >= self.min_quiet_to_continue).then_some(self.quiet_after_cut);
        Ok(())
    }

    /// Appends a segment already checked with the outgoing history of this one.
    fn append(&mut self, next: Self) {
        // Reaching the next segment requires a cut here, even when the whole
        // span ends at EOF. Every such cut feeds the same history into next.
        let can_continue = self.quiet_after_cut >= next.min_quiet_to_continue;
        self.min_quiet = self.min_quiet_to_continue;
        if !can_continue {
            self.min_quiet_to_continue = NO_CUT;
        }
        self.quiet_after_cut = next.quiet_after_cut;
    }
}

/// Verified identity and leaf boundaries, with a transition through the part at each used height.
#[derive(Clone, Copy)]
struct FileSummary {
    reference: FileRoot,
    first: FileRow,
    last: FileRow,
    cuts: [FileCuts; MAX_HEIGHT as usize + 1],
}

/// Carries the leaf boundary, rolling cut histories and checked parts for one file.
struct FileValidator<F, L> {
    fetch: F,
    piece_length: L,
    previous: Option<FileRow>,
    quiet: [Option<u8>; MAX_HEIGHT as usize + 1],
    parts: BTreeMap<GrainId, FileSummary>,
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

    /// Checks an occurrence and remembers its summary after a successful first visit.
    fn visit(
        &mut self,
        reference: FileRoot,
        is_root: bool,
    ) -> Result<FileSummary, ListValidationError<E>> {
        if let Some(summary) = self.parts.get(&reference.id).copied() {
            if reference.height != summary.reference.height {
                return Err(ListValidationError::Read(ListReadError::HeightMismatch {
                    id: reference.id,
                }));
            }
            if reference.totals != summary.reference.totals {
                return Err(ListValidationError::Read(ListReadError::TotalsMismatch {
                    id: reference.id,
                }));
            }
            for ((height, quiet), cuts) in (0..=reference.height)
                .zip(&mut self.quiet)
                .zip(summary.cuts)
            {
                cuts.apply(height, quiet)?;
            }
            self.validate_leaf_boundary(summary.first, summary.last)?;
            return Ok(summary);
        }
        let part =
            fetch_file_part(reference, &mut self.fetch).map_err(ListValidationError::Read)?;
        let summary = match part {
            FilePart::Leaf(rows) => {
                let raw_ends = rows.iter().map(|row| {
                    file_raw_end(0, |hasher| row.write(&mut |bytes| hasher.update(bytes)))
                });
                let mut cuts = [FileCuts::UNUSED; MAX_HEIGHT as usize + 1];
                let own = self.validate_cuts(0, raw_ends)?;
                let [leaf, ..] = &mut cuts;
                *leaf = own;
                let Some((&first, &last)) = rows.first().zip(rows.last()) else {
                    return Err(ListValidationError::InvalidValue(ListEncodeError::RowCount));
                };
                self.validate_leaf_boundary(first, last)?;
                for row in rows {
                    self.verify_piece_length(row.id, row.length)?;
                }
                FileSummary {
                    reference,
                    first,
                    last,
                    cuts,
                }
            }
            FilePart::Upper { height, rows } => {
                if is_root && rows.len() == 1 {
                    return Err(ListValidationError::RedundantRoot);
                }
                let child_height = height
                    .checked_sub(1)
                    .ok_or(ListValidationError::InvalidValue(ListEncodeError::Height))?;
                let mut children = rows.iter().map(|child| {
                    self.visit(
                        FileRoot {
                            id: child.id,
                            height: child_height,
                            totals: child.totals,
                        },
                        false,
                    )
                });
                let mut summary = children
                    .next()
                    .ok_or(ListValidationError::InvalidValue(ListEncodeError::RowCount))??;
                for child in children {
                    let child = child?;
                    for (cuts, next) in summary
                        .cuts
                        .iter_mut()
                        .zip(child.cuts)
                        .take(usize::from(height))
                    {
                        cuts.append(next);
                    }
                    summary.last = child.last;
                }
                let raw_ends = rows
                    .iter()
                    .map(|row| file_raw_end(height, |hasher| hasher.update(&row.id.to_bytes())));
                let own = summary
                    .cuts
                    .get_mut(usize::from(height))
                    .ok_or(ListValidationError::InvalidValue(ListEncodeError::Height))?;
                *own = self.validate_cuts(height, raw_ends)?;
                summary.reference = reference;
                summary
            }
        };
        self.parts.insert(reference.id, summary);
        Ok(summary)
    }

    /// Checks the border with the preceding leaf and records the last row of this occurrence.
    fn validate_leaf_boundary(
        &mut self,
        first: FileRow,
        last: FileRow,
    ) -> Result<(), ListValidationError<E>> {
        if let Some(previous) = self.previous
            && previous
                .same_piece(first)
                .map_err(ListValidationError::InvalidValue)?
        {
            return Err(ListValidationError::InvalidValue(
                ListEncodeError::UnmergedRows,
            ));
        }
        self.previous = Some(last);
        Ok(())
    }

    /// Summarizes a decoded part's own rows and checks them against the current history.
    fn validate_cuts(
        &mut self,
        height: u8,
        raw_ends: impl ExactSizeIterator<Item = bool>,
    ) -> Result<FileCuts, ListValidationError<E>> {
        let quiet = self
            .quiet
            .get_mut(usize::from(height))
            .ok_or(ListValidationError::InvalidValue(ListEncodeError::Height))?;
        let cuts = FileCuts::summarize(height, raw_ends)?;
        cuts.apply(height, quiet)?;
        Ok(cuts)
    }
}

#[cfg(test)]
mod tests;
