// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Streaming construction of canonical file lists.

use std::{fmt, mem};

use crate::encoding::record::hash_record;
use crate::hash::GrainId;

use super::cut::{FILE_LOOK_BACK, NaturalEnds, file_raw_end};
use super::file::{FileChild, FileContent, FilePart, FileRoot, FileRow, MAX_PART_BYTES, MAX_ROWS};
use super::{ListEncodeError, MAX_HEIGHT};

/// Failure to consume the input, form a list or deliver a part.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListBuildError<E> {
    Input(E),
    Sink(E),
    Value(ListEncodeError),
}

impl<E: fmt::Display> fmt::Display for ListBuildError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => write!(f, "list input: {error}"),
            Self::Sink(error) => write!(f, "list part sink: {error}"),
            Self::Value(error) => error.fmt(f),
        }
    }
}

impl<E: std::error::Error + Send + Sync + 'static> std::error::Error for ListBuildError<E> {
    /// Returns the underlying input, sink, or value error.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Input(error) | Self::Sink(error) => Some(error),
            Self::Value(error) => Some(error),
        }
    }
}

impl<E> From<ListEncodeError> for ListBuildError<E> {
    fn from(error: ListEncodeError) -> Self {
        Self::Value(error)
    }
}

/// Builds a file from piece runs in byte order, joining adjacent equal runs.
///
/// The builder retains one pending run, one part's rows at each height and
/// an encoding buffer during emission. Parts reach the sink before their
/// parent. On success, every delivered part is reachable from the returned
/// content. The sink may receive the same part more than once. On failure,
/// previously delivered parts may be unreferenced.
///
/// ```
/// use std::convert::Infallible;
/// use granary_core::lists::{build::build_file, file::FileContent};
///
/// let content = build_file([], |_, _| Ok::<_, Infallible>(()))?;
/// assert_eq!(content, FileContent::Empty);
/// # Ok::<_, granary_core::lists::build::ListBuildError<Infallible>>(())
/// ```
///
/// # Errors
/// Refuses invalid runs, adjacent conflicting lengths, overflow, and parts
/// exceeding the height limit. Reports allocation failures as
/// [`ListEncodeError::AllocationFailed`]. Propagates the first input or sink failure.
/// Equal piece IDs in separated runs need exact piece length evidence when
/// validating the list.
pub fn build_file<E: std::error::Error + Send + Sync + 'static>(
    rows: impl IntoIterator<Item = Result<FileRow, E>>,
    sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<FileContent, ListBuildError<E>> {
    let mut builder = FileBuilder::new(sink);
    for row in rows {
        builder.push_run(row.map_err(ListBuildError::Input)?)?;
    }
    builder.finish()
}

/// One part's rows and the history of that entire height.
struct Level<R> {
    rows: Vec<R>,
    ends: NaturalEnds,
    natural_end: bool,
}

impl<R> Level<R> {
    /// Starts an empty level with a virtual raw end.
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            ends: NaturalEnds::new(FILE_LOOK_BACK),
            natural_end: false,
        }
    }

    /// Reports whether the next row starts a new part.
    fn cut_before(&self) -> bool {
        self.natural_end || self.rows.len() == MAX_ROWS
    }

    /// Adds a fitting row and remembers whether it ends the part.
    fn push(&mut self, row: R, raw: bool) -> Result<(), ListEncodeError> {
        self.rows
            .try_reserve(1)
            .map_err(|_| ListEncodeError::AllocationFailed)?;
        self.rows.push(row);
        self.natural_end = self.ends.push(raw);
        Ok(())
    }

    /// Takes the completed part while retaining its height's raw-end history.
    fn take(&mut self) -> Vec<R> {
        self.natural_end = false;
        mem::take(&mut self.rows)
    }
}

/// Holds the unfinished part at each height of a file list.
struct FileBuilder<S> {
    sink: S,
    pending: Option<FileRow>,
    leaf: Level<FileRow>,
    upper: Vec<Level<FileChild>>,
}

impl<S, E> FileBuilder<S>
where
    S: FnMut(GrainId, &[u8]) -> Result<(), E>,
{
    /// Starts a builder that delivers complete parts to the sink.
    fn new(sink: S) -> Self {
        Self {
            sink,
            pending: None,
            leaf: Level::new(),
            upper: Vec::new(),
        }
    }

    /// Validates a run and releases the previous run once its end is known.
    fn push_run(&mut self, row: FileRow) -> Result<(), ListBuildError<E>> {
        row.validate()?;
        if let Some(previous) = self.pending.as_mut()
            && previous.same_piece(row)?
        {
            previous.repeat_count = previous
                .repeat_count
                .checked_add(row.repeat_count)
                .ok_or(ListEncodeError::TotalsOverflow)?;
            previous.checked_totals()?;
            return Ok(());
        }
        row.checked_totals()?;
        if let Some(previous) = self.pending {
            self.push(previous)?;
        }
        self.pending = Some(row);
        Ok(())
    }

    /// Adds a maximal run to the leaf level.
    fn push(&mut self, row: FileRow) -> Result<(), ListBuildError<E>> {
        if self.leaf.cut_before() {
            let part = FilePart::Leaf(self.leaf.take());
            let child = self.emit(&part)?;
            self.push_child(1, child)?;
        }
        let raw = file_raw_end(0, |hasher| row.write(&mut |bytes| hasher.update(bytes)));
        self.leaf.push(row, raw)?;
        Ok(())
    }

    /// Adds a child reference and promotes a completed part before starting the next.
    fn push_child(&mut self, height: u8, row: FileChild) -> Result<(), ListBuildError<E>> {
        let index = usize::from(height.checked_sub(1).ok_or(ListEncodeError::Height)?);
        if index == self.upper.len() {
            self.upper
                .try_reserve(1)
                .map_err(|_| ListEncodeError::AllocationFailed)?;
            self.upper.push(Level::new());
        }
        let level = self.upper.get_mut(index).ok_or(ListEncodeError::Height)?;
        // A single reference above the limit can become the root at the
        // height below. A second reference would require an overheight part.
        if height > MAX_HEIGHT && !level.rows.is_empty() {
            return Err(ListEncodeError::Height.into());
        }
        if level.cut_before() {
            let part = FilePart::Upper {
                height,
                rows: level.take(),
            };
            let child = self.emit(&part)?;
            let parent = height.checked_add(1).ok_or(ListEncodeError::Height)?;
            self.push_child(parent, child)?;
        }
        let level = self.upper.get_mut(index).ok_or(ListEncodeError::Height)?;
        let raw = file_raw_end(height, |hasher| hasher.update(&row.id.to_bytes()));
        level.push(row, raw)?;
        Ok(())
    }

    /// Computes the part bytes and digest once, then delivers them to the sink.
    fn emit(&mut self, part: &FilePart) -> Result<FileChild, ListBuildError<E>> {
        let (bytes, totals) = part.encode_with_totals()?;
        let id = hash_record(&bytes, MAX_PART_BYTES).map_err(ListEncodeError::Record)?;
        (self.sink)(id, &bytes).map_err(ListBuildError::Sink)?;
        Ok(FileChild { id, totals })
    }

    /// Finishes each level, eliding a unary root before it reaches the sink.
    fn finish(mut self) -> Result<FileContent, ListBuildError<E>> {
        if let Some(row) = self.pending.take() {
            if row.repeat_count == 1 && self.leaf.rows.is_empty() {
                return Ok(FileContent::Piece {
                    id: row.id,
                    length: row.length,
                });
            }
            self.push(row)?;
        }
        if !self.leaf.rows.is_empty() {
            let part = FilePart::Leaf(self.leaf.take());
            let child = self.emit(&part)?;
            self.push_child(1, child)?;
        }
        let mut index = 0usize;
        loop {
            let next = index.checked_add(1).ok_or(ListEncodeError::Height)?;
            let highest = next == self.upper.len();
            let Some(level) = self.upper.get_mut(index) else {
                return Ok(FileContent::Empty);
            };
            let height = u8::try_from(next).map_err(|_| ListEncodeError::Height)?;
            if highest && let [child] = level.rows.as_slice() {
                return Ok(FileContent::List(FileRoot {
                    id: child.id,
                    height: u8::try_from(index).map_err(|_| ListEncodeError::Height)?,
                    totals: child.totals,
                }));
            }
            let part = FilePart::Upper {
                height,
                rows: level.take(),
            };
            let child = self.emit(&part)?;
            let parent = height.checked_add(1).ok_or(ListEncodeError::Height)?;
            self.push_child(parent, child)?;
            index = next;
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
