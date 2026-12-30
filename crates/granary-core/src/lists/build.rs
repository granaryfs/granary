// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Streaming construction of canonical lists and shared builder operations.

use std::{fmt, mem};

pub(super) mod folder;

pub use folder::build_folder;

use crate::encoding::record::{RecordDecodeError, hash_record};
use crate::hash::GrainId;
use crate::manifest::Name;

use super::cut::{FILE_LOOK_BACK, NaturalEnds, file_raw_end};
use super::file::{FileChild, FileContent, FilePart, FileRoot, FileRow, MAX_PART_BYTES, MAX_ROWS};
use super::{ListEncodeError, MAX_HEIGHT, copy_bytes};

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

/// Bounds and errors for the parts at each height.
#[derive(Debug)]
pub(super) struct PartLimits {
    rows: usize,
    row_bytes: usize,
    pub(super) look_back: u8,
    allocation_error: ListEncodeError,
    height_error: ListEncodeError,
}

pub(super) const FILE_LIMITS: PartLimits = PartLimits {
    rows: MAX_ROWS,
    // Fixed-width file rows reach their row cap at the byte cap.
    row_bytes: 0,
    look_back: FILE_LOOK_BACK,
    allocation_error: ListEncodeError::AllocationFailed,
    height_error: ListEncodeError::Height,
};

impl PartLimits {
    /// Reports whether the next row starts a new part.
    pub(super) fn cut_before(
        &self,
        rows: usize,
        bytes: usize,
        natural_end: bool,
        width: usize,
    ) -> Result<bool, ListEncodeError> {
        if width > self.row_bytes {
            return Err(ListEncodeError::Record(RecordDecodeError::TooLarge));
        }
        let bytes = bytes
            .checked_add(width)
            .ok_or(ListEncodeError::Record(RecordDecodeError::LengthOverflow))?;
        Ok(natural_end || rows == self.rows || bytes > self.row_bytes)
    }
}

/// One part's rows and the history of that entire height.
pub(super) struct Level<R> {
    rows: Vec<R>,
    bytes: usize,
    ends: NaturalEnds,
    natural_end: bool,
}

impl<R> Level<R> {
    /// Starts an empty level with a virtual raw end.
    fn new() -> Self {
        Self::with_look_back(FILE_LOOK_BACK)
    }

    /// Starts a level under the selected look-back window.
    fn with_look_back(look_back: u8) -> Self {
        Self::with_ends(NaturalEnds::new(look_back))
    }

    /// Starts a part with empty occupancy and the supplied cut history.
    pub(super) fn with_ends(ends: NaturalEnds) -> Self {
        Self {
            rows: Vec::new(),
            bytes: 0,
            ends,
            natural_end: false,
        }
    }

    /// Returns the number of rows buffered in this part.
    pub(super) fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Exposes the buffered rows and reserved slots for residency tests.
    #[cfg(test)]
    pub(super) fn row_buffer(&self) -> (&[R], usize) {
        (&self.rows, self.rows.capacity())
    }

    /// Returns the capped quiet length for resuming this level at a cut.
    pub(super) fn quiet_run_len(&self) -> u8 {
        self.ends.quiet_run_len()
    }

    /// Reports whether the next row starts a new part.
    pub(super) fn cut_before(
        &self,
        width: usize,
        limits: &PartLimits,
    ) -> Result<bool, ListEncodeError> {
        limits.cut_before(self.row_count(), self.bytes, self.natural_end, width)
    }

    /// Adds a fitting row, updating its byte count and cut history after reservation.
    pub(super) fn push(
        &mut self,
        row: R,
        width: usize,
        raw: bool,
        limits: &PartLimits,
    ) -> Result<(), ListEncodeError> {
        let bytes = self
            .bytes
            .checked_add(width)
            .ok_or(ListEncodeError::Record(RecordDecodeError::LengthOverflow))?;
        self.rows
            .try_reserve(1)
            .map_err(|_| limits.allocation_error.clone())?;
        self.rows.push(row);
        self.bytes = bytes;
        self.natural_end = self.ends.push(raw);
        Ok(())
    }

    /// Takes the completed part while retaining its height's raw-end history.
    pub(super) fn take(&mut self) -> Vec<R> {
        self.bytes = 0;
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
        if self.leaf.cut_before(0, &FILE_LIMITS)? {
            let part = FilePart::Leaf(self.leaf.take());
            let child = self.emit(&part)?;
            self.push_child(1, child)?;
        }
        let raw = file_raw_end(0, |hasher| row.write(&mut |bytes| hasher.update(bytes)));
        self.leaf.push(row, 0, raw, &FILE_LIMITS)?;
        Ok(())
    }

    /// Adds a child reference and promotes a completed part before starting the next.
    fn push_child(&mut self, height: u8, row: FileChild) -> Result<(), ListBuildError<E>> {
        push_child(
            &mut self.upper,
            &FILE_LIMITS,
            &FileUpper,
            &mut self.sink,
            height,
            row,
        )
    }

    /// Computes the part bytes and digest once, then delivers them to the sink.
    fn emit(&mut self, part: &FilePart) -> Result<FileChild, ListBuildError<E>> {
        emit_file(part, &mut self.sink)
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
        Ok(
            match finish_upper(&mut self.upper, &FILE_LIMITS, &FileUpper, &mut self.sink)? {
                Some((height, child)) => FileContent::List(FileRoot {
                    id: child.id,
                    height,
                    totals: child.totals,
                }),
                None => FileContent::Empty,
            },
        )
    }
}

/// Supplies the format-specific operations needed to promote an upper part.
pub(super) trait UpperFormat {
    type Child;

    /// Returns the encoded row width charged against the byte budget.
    fn row_width(&self, child: &Self::Child) -> Result<usize, ListEncodeError>;

    /// Tests the cut key at the height where this child appears.
    fn raw_end(&self, height: u8, child: &Self::Child) -> bool;

    /// Emits a complete upper part and returns its reference for the parent.
    fn emit_upper<E>(
        &self,
        height: u8,
        rows: Vec<Self::Child>,
        sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self::Child, ListBuildError<E>>;
}

struct FileUpper;

impl UpperFormat for FileUpper {
    type Child = FileChild;

    fn row_width(&self, _: &FileChild) -> Result<usize, ListEncodeError> {
        Ok(0)
    }

    fn raw_end(&self, height: u8, row: &FileChild) -> bool {
        file_raw_end(height, |hasher| hasher.update(&row.id.to_bytes()))
    }

    fn emit_upper<E>(
        &self,
        height: u8,
        rows: Vec<FileChild>,
        sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<FileChild, ListBuildError<E>> {
        emit_file(&FilePart::Upper { height, rows }, sink)
    }
}

/// Emits a file part and returns its checked totals and reference.
fn emit_file<E>(
    part: &FilePart,
    sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<FileChild, ListBuildError<E>> {
    let (bytes, totals) = part.encode_with_totals()?;
    let id = deliver(&bytes, MAX_PART_BYTES, sink)?;
    Ok(FileChild { id, totals })
}

/// Retains a compact name or copies it into storage reserved for its byte length.
pub(super) fn into_bounded_name(
    name: Name,
    allocation_error: ListEncodeError,
) -> Result<Name, ListEncodeError> {
    if name.capacity() > name.as_bytes().len() {
        let bytes = copy_bytes(name.as_bytes()).map_err(|_| allocation_error.clone())?;
        // The copied bytes already satisfy the name invariants.
        Name::new(bytes).map_err(|_| allocation_error)
    } else {
        Ok(name)
    }
}

/// Hashes the complete frame and calls the sink once with that identity.
pub(super) fn deliver<E>(
    bytes: &[u8],
    cap: usize,
    sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<GrainId, ListBuildError<E>> {
    let id = hash_record(bytes, cap).map_err(ListEncodeError::Record)?;
    sink(id, bytes).map_err(ListBuildError::Sink)?;
    Ok(id)
}

/// Adds a child reference, promoting each completed part before adding its successor.
fn push_child<F: UpperFormat, E>(
    upper: &mut Vec<Level<F::Child>>,
    limits: &PartLimits,
    format: &F,
    sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    height: u8,
    row: F::Child,
) -> Result<(), ListBuildError<E>> {
    let height_error = || limits.height_error.clone();
    let index = usize::from(height.checked_sub(1).ok_or_else(height_error)?);
    if index == upper.len() {
        upper
            .try_reserve(1)
            .map_err(|_| limits.allocation_error.clone())?;
        upper.push(Level::with_look_back(limits.look_back));
    }
    let level = upper.get_mut(index).ok_or_else(height_error)?;
    // A single reference above the limit can name the root at the height below.
    if height > MAX_HEIGHT && !level.rows.is_empty() {
        return Err(height_error().into());
    }
    let width = format.row_width(&row)?;
    if level.cut_before(width, limits)? {
        let child = format.emit_upper(height, level.take(), sink)?;
        let parent = height.checked_add(1).ok_or_else(height_error)?;
        push_child(upper, limits, format, sink, parent, child)?;
    }
    let level = upper.get_mut(index).ok_or_else(height_error)?;
    let raw = format.raw_end(height, &row);
    level.push(row, width, raw, limits)?;
    Ok(())
}

/// Emits pending parts from bottom to top, keeping a lone highest reference as the root.
fn finish_upper<F: UpperFormat, E>(
    upper: &mut Vec<Level<F::Child>>,
    limits: &PartLimits,
    format: &F,
    sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<Option<(u8, F::Child)>, ListBuildError<E>> {
    let height_error = || limits.height_error.clone();
    let mut index = 0usize;
    loop {
        let next = index.checked_add(1).ok_or_else(height_error)?;
        let highest = next == upper.len();
        let Some(level) = upper.get_mut(index) else {
            return Ok(None);
        };
        let height = u8::try_from(next).map_err(|_| height_error())?;
        if highest && level.rows.len() == 1 {
            let child = level.rows.pop().ok_or_else(height_error)?;
            return Ok(Some((
                u8::try_from(index).map_err(|_| height_error())?,
                child,
            )));
        }
        let child = format.emit_upper(height, level.take(), sink)?;
        let parent = height.checked_add(1).ok_or_else(height_error)?;
        push_child(upper, limits, format, sink, parent, child)?;
        index = next;
    }
}

#[cfg(test)]
pub(super) mod tests;
