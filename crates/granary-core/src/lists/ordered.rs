// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Ordered blocks and their shared 16-way fill and walk.

use std::cmp::Ordering;
use std::iter::{Peekable, from_fn};
use std::vec::IntoIter;

use crate::encoding::record::{
    HEADER_LEN, RecordDecodeError, RecordKind, RecordOperation, open_record_for_operation,
    take_bounded_bytes, write_bytes,
};
use crate::encoding::{Cursor, DecodeError, TEST_VERSION};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use crate::manifest::name::{NAME_MAX, Name};
use crate::manifest::node::check_strictly_sorted;
use crate::sheaf::{push_optional_id, take_id, take_optional_id};

use super::build::{ListBuildError, deliver};
use super::fetch::{ListReadError, fetch_part};
use super::{
    ListDecodeError, ListEncodeError, MAX_HEIGHT, copy_bytes, decode_name, take_rows,
    write_record_header,
};

mod scoped;
mod value;
pub use scoped::{RecordScope, ScopedList, ScopedRowKind};
pub(crate) use scoped::{SCOPED_ROW_MAX_BYTES, probe_block as scoped_block_decode_probe};
pub use value::RecordValue;
pub(crate) use value::ValueChunk;

pub(super) const BLOCK_FANOUT: usize = 16;
const NEUTRAL_SCOPE: u8 = 0x02;
const NAME_SELECTOR: u8 = 0xfc;
const COUNT_BYTES: usize = size_of::<u64>();
const BLOCK_HEADER_BYTES: usize = 3 + 2 * COUNT_BYTES;
const CHILD_BYTES: usize = COUNT_BYTES + GRAIN_ID_BINARY_LEN;
const NAME_ROW_BYTES: usize = COUNT_BYTES + NAME_MAX;

/// Wire fields of a leaf row.
pub(crate) trait OrderedRow: Sized {
    const MIN_BYTES: usize;
    const MAX_BYTES: usize;

    /// Encodes a row outside a block.
    fn encode(&self) -> Result<Vec<u8>, ListEncodeError> {
        let mut bytes = Vec::new();
        self.write(&mut bytes)?;
        Ok(bytes)
    }

    /// Counts the row bytes apart from the block's length prefix.
    fn encoded_len(&self) -> usize;
    /// Appends the row bytes apart from the block's length prefix.
    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), ListEncodeError>;
    /// Reads one length-prefixed leaf row.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError>;
}

/// A leaf codec with its own neutral selector.
pub(crate) trait NeutralRow: OrderedRow {
    const SELECTOR: u8;
}

impl NeutralRow for Name {
    const SELECTOR: u8 = NAME_SELECTOR;
}

impl OrderedRow for Name {
    const MIN_BYTES: usize = COUNT_BYTES + 1;
    const MAX_BYTES: usize = NAME_ROW_BYTES;

    fn encoded_len(&self) -> usize {
        COUNT_BYTES + self.as_bytes().len()
    }

    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), ListEncodeError> {
        write_bytes(self.as_bytes(), &mut |field| bytes.extend_from_slice(field));
        Ok(())
    }

    /// Opens the name row and checks the bounded name within it.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        let field = take_bounded_bytes(cursor, NAME_ROW_BYTES, "ordered name row")?;
        let mut field = Cursor::new(field);
        let bytes = take_bounded_bytes(&mut field, NAME_MAX, "ordered name length")?;
        field.finish()?;
        decode_name(bytes, ListDecodeError::OrderedBlockAllocationFailed)
    }
}

/// Reads nonempty length-prefixed row bytes into fallibly reserved storage.
fn take_row_bytes(
    cursor: &mut Cursor<'_>,
    cap: usize,
    field: &'static str,
    empty: &'static str,
) -> Result<Vec<u8>, ListDecodeError> {
    let bytes = take_bounded_bytes(cursor, cap, field)?;
    if bytes.is_empty() {
        return Err(DecodeError::Invalid { what: empty }.into());
    }
    copy_bytes(bytes).map_err(|_| ListDecodeError::OrderedBlockAllocationFailed)
}

/// The expected scope and row selector shared by every block in a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockFormat {
    scope: Option<RecordScope>,
    selector: u8,
    operation: RecordOperation,
    leaf_row_bounds: Option<(usize, usize)>,
}

impl BlockFormat {
    /// Selects the neutral scope and the row codec's selector.
    const fn neutral<T: NeutralRow>() -> Self {
        Self {
            scope: None,
            selector: T::SELECTOR,
            operation: RecordOperation::Read,
            leaf_row_bounds: None,
        }
    }

    /// Limits caller-supplied leaf row widths to the row codec's maximum.
    fn leaf_row_bounds<T: OrderedRow>(self) -> Option<(usize, usize)> {
        self.leaf_row_bounds
            .map(|(min, max)| (min, max.min(T::MAX_BYTES)))
    }

    /// Counts the header bytes added by the scope after its mode.
    const fn scope_len(self) -> usize {
        match self.scope {
            None => 0,
            Some(RecordScope::Birth(_)) => GRAIN_ID_BINARY_LEN,
            Some(RecordScope::BirthNonce(_) | RecordScope::Inventory(_)) => 16,
        }
    }

    /// Appends the mode and its exact scope bytes.
    fn write_scope(self, bytes: &mut Vec<u8>) {
        match self.scope {
            None => bytes.push(NEUTRAL_SCOPE),
            Some(scope) => scope.with_wire(|mode, id| {
                bytes.push(mode);
                bytes.extend_from_slice(id);
            }),
        }
    }

    /// Checks the wire scope against the caller's mode and identity.
    fn check_scope(self, cursor: &mut Cursor<'_>) -> Result<(), DecodeError> {
        let actual = cursor.u8()?;
        let matches = match self.scope {
            None => actual == NEUTRAL_SCOPE,
            Some(scope) => scope.with_wire(|mode, id| {
                Ok::<_, DecodeError>(actual == mode && cursor.take(id.len())? == id)
            })?,
        };
        if !matches {
            return Err(DecodeError::Invalid {
                what: "ordered block scope",
            });
        }
        Ok(())
    }
}

/// Returns the complete byte cap for the selected rows and scope at this height.
fn block_cap<T: OrderedRow>(format: BlockFormat, height: u8) -> usize {
    let row_bytes = if height == 0 {
        let max = format
            .leaf_row_bounds::<T>()
            .map_or(T::MAX_BYTES, |(_, max)| max);
        COUNT_BYTES + max
    } else {
        CHILD_BYTES
    };
    HEADER_LEN + BLOCK_HEADER_BYTES + format.scope_len() + BLOCK_FANOUT * row_bytes
}

/// A reference to an ordered child and its asserted component count.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OrderedChild {
    pub(super) id: GrainId,
    pub(super) component_count: u64,
}

/// The rows or children of one ordered block.
#[derive(Debug)]
pub(crate) enum OrderedBlock<T> {
    Leaf(Vec<T>),
    Inner {
        height: u8,
        children: Vec<OrderedChild>,
    },
}

impl<T: OrderedRow> OrderedBlock<T> {
    /// Encodes a neutral block and returns its total leaf row count.
    pub(crate) fn encode(&self) -> Result<(Vec<u8>, u64), ListEncodeError>
    where
        T: NeutralRow,
    {
        self.encode_with_format(BlockFormat::neutral::<T>())
    }

    /// Encodes the block under the selected scope and row selector.
    fn encode_with_format(&self, format: BlockFormat) -> Result<(Vec<u8>, u64), ListEncodeError> {
        let (height, total, count) = match self {
            Self::Leaf(rows) => (0, rows.len() as u64, rows.len()),
            Self::Inner { height, children } => {
                let total = children
                    .iter()
                    .try_fold(0u64, |total, child| {
                        total.checked_add(child.component_count)
                    })
                    .ok_or(ListEncodeError::PathCountOverflow)?;
                (*height, total, children.len())
            }
        };
        let capacity =
            validate_shape(height, total, count as u64).map_err(ListEncodeError::OrderedBlock)?;
        let row_bytes = match self {
            Self::Leaf(rows) => rows.iter().map(|row| COUNT_BYTES + row.encoded_len()).sum(),
            Self::Inner { children, .. } => {
                if height == 0 {
                    return Err(ListEncodeError::OrderedBlock(DecodeError::Invalid {
                        what: "ordered block height",
                    }));
                }
                let mut remaining = total;
                for child in children {
                    validate_child_count(child.component_count, capacity, &mut remaining)
                        .map_err(ListEncodeError::OrderedBlock)?;
                }
                count * CHILD_BYTES
            }
        };
        let mut bytes = Vec::new();
        write_record_header(
            &mut bytes,
            RecordKind::OrderedBlock,
            HEADER_LEN + BLOCK_HEADER_BYTES + format.scope_len() + row_bytes,
            block_cap::<T>(format, height),
        )?;
        format.write_scope(&mut bytes);
        bytes.extend_from_slice(&[format.selector, height]);
        bytes.extend_from_slice(&total.to_be_bytes());
        bytes.extend_from_slice(&(count as u64).to_be_bytes());
        match self {
            Self::Leaf(rows) => {
                for row in rows {
                    bytes.extend_from_slice(&(row.encoded_len() as u64).to_be_bytes());
                    row.write(&mut bytes)?;
                }
            }
            Self::Inner { children, .. } => {
                for child in children {
                    bytes.extend_from_slice(&child.component_count.to_be_bytes());
                    bytes.extend_from_slice(&child.id.to_bytes());
                }
            }
        }
        Ok((bytes, total))
    }

    /// Decodes one neutral block and checks its framing and local shape.
    pub(crate) fn decode(bytes: &[u8]) -> Result<(Self, u8, u64), ListDecodeError>
    where
        T: NeutralRow,
    {
        Self::decode_with_format(bytes, BlockFormat::neutral::<T>())
    }

    /// Decodes a block under the expected scope and selector and checks its local shape.
    fn decode_with_format(
        bytes: &[u8],
        format: BlockFormat,
    ) -> Result<(Self, u8, u64), ListDecodeError> {
        let envelope = open_record_for_operation(
            bytes,
            RecordKind::OrderedBlock,
            TEST_VERSION,
            format.operation,
            block_cap::<T>(format, 0).max(block_cap::<T>(format, 1)),
        )
        .map_err(ListDecodeError::Record)?;
        let mut cursor = Cursor::new(envelope.body());
        format.check_scope(&mut cursor)?;
        if cursor.u8()? != format.selector {
            return Err(DecodeError::Invalid {
                what: "ordered block selector",
            }
            .into());
        }
        let height = cursor.u8()?;
        if bytes.len() > block_cap::<T>(format, height) {
            return Err(ListDecodeError::Record(RecordDecodeError::TooLarge));
        }
        let total = cursor.u64()?;
        let count = cursor.u64()?;
        let capacity = validate_shape(height, total, count)?;
        // The shape check bounds the conversion and both row reservations.
        let count = usize::try_from(count).map_err(|_| DecodeError::Truncated)?;
        let allocation = ListDecodeError::OrderedBlockAllocationFailed;
        let part = if height == 0 {
            if let Some((min, max)) = format.leaf_row_bounds::<T>() {
                let fields = cursor.remaining_bytes();
                if count > fields.len() / COUNT_BYTES.saturating_add(min) {
                    return Err(DecodeError::Truncated.into());
                }
                // Check widths and exhaustion before reserving the row vector or copying a row.
                let mut widths = Cursor::new(fields);
                for _ in 0..count {
                    let row = take_bounded_bytes(&mut widths, max, "scoped row length").map_err(
                        |error| match error {
                            DecodeError::CapExceeded { .. } => {
                                ListDecodeError::Record(RecordDecodeError::TooLarge)
                            }
                            other => other.into(),
                        },
                    )?;
                    if row.len() < min {
                        return Err(DecodeError::Invalid {
                            what: "scoped row length",
                        }
                        .into());
                    }
                }
                widths.finish()?;
            }
            Self::Leaf(take_rows(
                &mut cursor,
                count,
                COUNT_BYTES + T::MIN_BYTES,
                allocation,
                T::take,
            )?)
        } else {
            let mut remaining = total;
            let children = take_rows(&mut cursor, count, CHILD_BYTES, allocation, |rows| {
                let component_count = rows.u64()?;
                validate_child_count(component_count, capacity, &mut remaining)?;
                let id = take_id(rows, "ordered child id")?;
                Ok(OrderedChild {
                    id,
                    component_count,
                })
            })?;
            Self::Inner { height, children }
        };
        cursor.finish()?;
        Ok((part, height, total))
    }
}

/// Checks the row count and returns the capacity of one child at this height.
fn validate_shape(height: u8, total: u64, count: u64) -> Result<u64, DecodeError> {
    let capacity = 1u64
        .checked_shl(u32::from(height) * BLOCK_FANOUT.ilog2())
        .ok_or(DecodeError::Invalid {
            what: "ordered block height",
        })?;
    // Dividing the total avoids computing the height-15 block capacity (2^64).
    if !(1..=BLOCK_FANOUT as u64).contains(&count) || count != total.div_ceil(capacity) {
        return Err(DecodeError::Invalid {
            what: "ordered block row count",
        });
    }
    Ok(capacity)
}

/// Requires a full child unless the remaining count fits in a shorter final child.
fn validate_child_count(total: u64, capacity: u64, remaining: &mut u64) -> Result<(), DecodeError> {
    let expected = (*remaining).min(capacity);
    if total != expected {
        return Err(DecodeError::Invalid {
            what: "ordered child count",
        });
    }
    *remaining = remaining.saturating_sub(expected);
    Ok(())
}

/// The count and optional root of an ordered list.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct OrderedList {
    pub(super) row_count: u64,
    pub(super) root: Option<GrainId>,
}

impl OrderedList {
    /// Encodes the descriptor without a record envelope.
    pub(super) fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        self.write(&mut bytes);
        bytes
    }

    /// Decodes the complete descriptor without a record envelope.
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        let mut cursor = Cursor::new(bytes);
        let list = Self::take(&mut cursor)?;
        cursor.finish()?;
        Ok(list)
    }

    /// Counts the descriptor bytes without a record envelope.
    pub(super) const fn encoded_len(self) -> usize {
        COUNT_BYTES
            + 1
            + if self.root.is_some() {
                GRAIN_ID_BINARY_LEN
            } else {
                0
            }
    }

    /// Appends the count and optional root, without an envelope.
    pub(super) fn write(self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.row_count.to_be_bytes());
        push_optional_id(bytes, self.root.as_ref());
    }

    /// Reads a descriptor, requiring a root exactly when the count is positive.
    pub(super) fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        let count = cursor.u64()?;
        let root = take_optional_id(cursor, "ordered root presence", "ordered root id")?;
        if root.is_none() != (count == 0) {
            return Err(DecodeError::Invalid {
                what: "ordered list root",
            });
        }
        Ok(Self {
            row_count: count,
            root,
        })
    }

    /// Builds rows as each leaf is filled, sharing the sink with the row builder.
    /// Blocks are filled in input order and delivered after their children.
    pub(super) fn build<T, E, I, S>(
        rows: I,
        build_row: impl FnMut(I::Item, &mut S) -> Result<T, ListBuildError<E>>,
        sink: S,
    ) -> Result<Self, ListBuildError<E>>
    where
        T: NeutralRow,
        I: Iterator,
        S: FnMut(GrainId, &[u8]) -> Result<(), E>,
    {
        Self::build_with_format(BlockFormat::neutral::<T>(), rows, build_row, sink)
    }

    /// Fills a list in input order and delivers each block in the selected format.
    fn build_with_format<T, E, I, S>(
        format: BlockFormat,
        rows: I,
        mut build_row: impl FnMut(I::Item, &mut S) -> Result<T, ListBuildError<E>>,
        mut sink: S,
    ) -> Result<Self, ListBuildError<E>>
    where
        T: OrderedRow,
        I: Iterator,
        S: FnMut(GrainId, &[u8]) -> Result<(), E>,
    {
        let mut rows = rows.fuse().peekable();
        if rows.peek().is_none() {
            return Ok(Self::default());
        }
        let mut height = 0;
        let mut root = build_block(format, height, None, &mut rows, &mut build_row, &mut sink)?;
        // Only add a level when another row cannot fit in the previous root.
        while rows.peek().is_some() {
            height = height
                .checked_add(1)
                .filter(|&height| height <= MAX_HEIGHT)
                .ok_or(ListEncodeError::PathCountOverflow)?;
            root = build_block(
                format,
                height,
                Some(root),
                &mut rows,
                &mut build_row,
                &mut sink,
            )?;
        }
        Ok(Self {
            row_count: root.component_count,
            root: Some(root.id),
        })
    }

    /// Yields rows from verified blocks after applying the caller's row check.
    /// The check can use the same fetch callback. A block or row error ends the walk.
    pub(super) fn rows<T: NeutralRow, E, B: AsRef<[u8]>, F>(
        self,
        fetch: F,
        mut check_row: impl FnMut(&T, &mut F) -> Result<(), ListReadError<E>>,
    ) -> impl Iterator<Item = Result<T, ListReadError<E>>>
    where
        F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    {
        self.rows_with_format(BlockFormat::neutral::<T>(), fetch, move |row, fetch| {
            check_row(&row, fetch)?;
            Ok(row)
        })
    }

    /// Applies the caller's row decoder to a walk that ends after the first error.
    fn rows_with_format<T: OrderedRow, R, E, B: AsRef<[u8]>, F>(
        self,
        format: BlockFormat,
        mut fetch: F,
        mut read_row: impl FnMut(T, &mut F) -> Result<R, ListReadError<E>>,
    ) -> impl Iterator<Item = Result<R, ListReadError<E>>>
    where
        F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    {
        let mut walk = Some(OrderedWalk::with_format(self, format));
        from_fn(move || {
            let result = walk
                .as_mut()?
                .next_row(&mut fetch)
                .and_then(|row| row.map(|row| read_row(row, &mut fetch)).transpose());
            if !matches!(result, Ok(Some(_))) {
                walk = None;
            }
            result.transpose()
        })
    }
}

/// Collects inputs with fallible reservation, sorts by key and refuses duplicates.
pub(super) fn sort_rows<T, K: Ord>(
    rows: impl IntoIterator<Item = T>,
    key: impl Fn(&T) -> &K,
    duplicate: ListEncodeError,
) -> Result<Vec<T>, ListEncodeError> {
    let input = rows.into_iter();
    // The lower bound permits early refusal without trusting it for allocation.
    if (isize::MAX as usize)
        .checked_div(size_of::<T>())
        .is_some_and(|max| input.size_hint().0 > max)
    {
        return Err(ListEncodeError::OrderedBlockAllocationFailed);
    }
    let mut rows = Vec::new();
    for row in input {
        let additional = 1;
        #[cfg(test)]
        let additional = if tests::FAIL_SORT_ROW_RESERVATION.replace(false) {
            usize::MAX
        } else {
            additional
        };
        rows.try_reserve(additional)
            .map_err(|_| ListEncodeError::OrderedBlockAllocationFailed)?;
        rows.push(row);
    }
    rows.sort_unstable_by(|left, right| key(left).cmp(key(right)));
    if !check_strictly_sorted(&rows, key) {
        return Err(duplicate);
    }
    Ok(rows)
}

/// Requires a strictly increasing pair, preserving the caller's two error cases.
pub(super) fn check_order(
    order: Ordering,
    duplicate: ListDecodeError,
    inversion: ListDecodeError,
) -> Result<(), ListDecodeError> {
    match order {
        Ordering::Less => Ok(()),
        Ordering::Equal => Err(duplicate),
        Ordering::Greater => Err(inversion),
    }
}

/// Fills a subtree, optionally continuing after a full first child.
/// Builds each leaf's rows before delivering that leaf.
fn build_block<T, E, I, S>(
    format: BlockFormat,
    height: u8,
    first: Option<OrderedChild>,
    rows: &mut Peekable<I>,
    build_row: &mut impl FnMut(I::Item, &mut S) -> Result<T, ListBuildError<E>>,
    sink: &mut S,
) -> Result<OrderedChild, ListBuildError<E>>
where
    T: OrderedRow,
    I: Iterator,
    S: FnMut(GrainId, &[u8]) -> Result<(), E>,
{
    let block = if let Some(child_height) = height.checked_sub(1) {
        let mut children = Vec::new();
        children
            .try_reserve_exact(BLOCK_FANOUT)
            .map_err(|_| ListEncodeError::OrderedBlockAllocationFailed)?;
        children.extend(first);
        while children.len() < BLOCK_FANOUT && rows.peek().is_some() {
            children.push(build_block(
                format,
                child_height,
                None,
                rows,
                build_row,
                sink,
            )?);
        }
        OrderedBlock::Inner { height, children }
    } else {
        let mut leaf = Vec::new();
        leaf.try_reserve_exact(BLOCK_FANOUT)
            .map_err(|_| ListEncodeError::OrderedBlockAllocationFailed)?;
        for row in rows.take(BLOCK_FANOUT) {
            leaf.push(build_row(row, sink)?);
        }
        OrderedBlock::Leaf(leaf)
    };
    let (bytes, component_count) = block.encode_with_format(format)?;
    let id = deliver(&bytes, block_cap::<T>(format, height), sink)?;
    Ok(OrderedChild {
        id,
        component_count,
    })
}

pub(super) struct OrderedWalk<T> {
    format: BlockFormat,
    root: Option<(u8, OrderedChild)>,
    pending: Vec<(u8, OrderedChild)>,
    rows: IntoIter<T>,
}

impl<T: OrderedRow> OrderedWalk<T> {
    /// Keeps the root inline at the smallest height that fits the descriptor's row count.
    pub(super) fn new(list: OrderedList) -> Self
    where
        T: NeutralRow,
    {
        Self::with_format(list, BlockFormat::neutral::<T>())
    }

    /// Sets the expected format and keeps the shortest-height root inline.
    fn with_format(list: OrderedList, format: BlockFormat) -> Self {
        let root = list.root.map(|id| {
            let component_count = list.row_count;
            let height = component_count
                .saturating_sub(1)
                .checked_ilog(BLOCK_FANOUT as u64)
                .and_then(|height| u8::try_from(height).ok())
                .unwrap_or_default();
            (
                height,
                OrderedChild {
                    id,
                    component_count,
                },
            )
        });
        Self {
            format,
            root,
            pending: Vec::new(),
            rows: IntoIter::default(),
        }
    }

    /// Drains one leaf at a time, visiting deferred siblings from left to right.
    pub(super) fn next_row<E, B: AsRef<[u8]>>(
        &mut self,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<T>, ListReadError<E>> {
        loop {
            if let Some(row) = self.rows.next() {
                return Ok(Some(row));
            }
            let Some((height, child)) = self.root.take().or_else(|| self.pending.pop()) else {
                return Ok(None);
            };
            let cap = block_cap::<T>(self.format, height);
            let block = fetch_part(
                child.id,
                cap,
                (height, child.component_count),
                fetch,
                |bytes| OrderedBlock::decode_with_format(bytes, self.format),
            )?;
            match block {
                OrderedBlock::Leaf(rows) => self.rows = rows.into_iter(),
                OrderedBlock::Inner { children, .. } => {
                    let child_height = height
                        .checked_sub(1)
                        .ok_or(ListReadError::HeightMismatch { id: child.id })?;
                    self.pending.try_reserve(children.len()).map_err(|_| {
                        ListReadError::Decode(ListDecodeError::OrderedBlockAllocationFailed)
                    })?;
                    self.pending.extend(
                        children
                            .into_iter()
                            .rev()
                            .map(|child| (child_height, child)),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
