// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Ordered blocks containing neutral path components.

use crate::encoding::record::{
    HEADER_LEN, RecordDecodeError, RecordKind, RecordOperation, TEST_VERSION, open_record_envelope,
    record_envelope, take_bounded_bytes, write_bytes,
};
use crate::encoding::{Cursor, DecodeError};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use crate::manifest::name::{NAME_MAX, Name};
use crate::sheaf::take_id;

use super::{ListDecodeError, ListEncodeError, decode_name, take_rows};

pub(super) const BLOCK_FANOUT: usize = 16;
const NEUTRAL_SCOPE: u8 = 0x02;
const NAME_SELECTOR: u8 = 0xfc;
const COUNT_BYTES: usize = size_of::<u64>();
const BLOCK_HEADER_BYTES: usize = 3 + 2 * COUNT_BYTES;
const CHILD_BYTES: usize = COUNT_BYTES + GRAIN_ID_BINARY_LEN;
const NAME_ROW_BYTES: usize = COUNT_BYTES + NAME_MAX;
const LEAF_CAP: usize =
    HEADER_LEN + BLOCK_HEADER_BYTES + BLOCK_FANOUT * (COUNT_BYTES + NAME_ROW_BYTES);

/// Returns the complete byte cap for an ordered name block at this height.
pub(super) const fn block_cap(height: u8) -> usize {
    if height == 0 {
        LEAF_CAP
    } else {
        HEADER_LEN + BLOCK_HEADER_BYTES + BLOCK_FANOUT * CHILD_BYTES
    }
}

/// A reference to an ordered child and its asserted component count.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OrderedChild {
    pub(super) id: GrainId,
    pub(super) component_count: u64,
}

/// The rows of a neutral ordered name block, in component order.
#[derive(Debug)]
pub(crate) enum OrderedBlock {
    Leaf(Vec<Name>),
    Inner {
        height: u8,
        children: Vec<OrderedChild>,
    },
}

impl OrderedBlock {
    /// Encodes the complete block and returns its component count.
    pub(crate) fn encode(&self) -> Result<(Vec<u8>, u64), ListEncodeError> {
        let (height, total, count) = match self {
            Self::Leaf(names) => (0, names.len() as u64, names.len()),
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
            Self::Leaf(names) => names
                .iter()
                .map(|name| 2 * COUNT_BYTES + name.as_bytes().len())
                .sum(),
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
        let body_len = BLOCK_HEADER_BYTES + row_bytes;
        let header = record_envelope(
            RecordKind::OrderedBlock,
            TEST_VERSION,
            body_len as u64,
            block_cap(height),
        )
        .map_err(ListEncodeError::Record)?;
        let mut bytes = Vec::with_capacity(HEADER_LEN + body_len);
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&[NEUTRAL_SCOPE, NAME_SELECTOR, height]);
        bytes.extend_from_slice(&total.to_be_bytes());
        bytes.extend_from_slice(&(count as u64).to_be_bytes());
        match self {
            Self::Leaf(names) => {
                for name in names {
                    let name = name.as_bytes();
                    bytes.extend_from_slice(&((COUNT_BYTES + name.len()) as u64).to_be_bytes());
                    write_bytes(name, &mut |field| bytes.extend_from_slice(field));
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

    /// Decodes one canonical block; its height and count must also match its reference.
    pub(crate) fn decode(bytes: &[u8]) -> Result<(Self, u8, u64), ListDecodeError> {
        let envelope = open_record_envelope(
            bytes,
            RecordKind::OrderedBlock,
            TEST_VERSION,
            RecordOperation::Read as u8,
            LEAF_CAP,
        )
        .map_err(ListDecodeError::Record)?;
        let mut cursor = Cursor::new(envelope.body());
        if cursor.u8()? != NEUTRAL_SCOPE {
            return Err(DecodeError::Invalid {
                what: "ordered block scope",
            }
            .into());
        }
        if cursor.u8()? != NAME_SELECTOR {
            return Err(DecodeError::Invalid {
                what: "ordered block selector",
            }
            .into());
        }
        let height = cursor.u8()?;
        if bytes.len() > block_cap(height) {
            return Err(ListDecodeError::Record(RecordDecodeError::TooLarge));
        }
        let total = cursor.u64()?;
        let count = cursor.u64()?;
        let capacity = validate_shape(height, total, count)?;
        // The shape check bounds the conversion and both row reservations.
        let count = usize::try_from(count).map_err(|_| DecodeError::Truncated)?;
        let allocation = ListDecodeError::OrderedBlockAllocationFailed;
        let part = if height == 0 {
            let names = take_rows(
                &mut cursor,
                count,
                2 * COUNT_BYTES + 1,
                allocation,
                |rows| {
                    let field = take_bounded_bytes(rows, NAME_ROW_BYTES, "ordered name row")?;
                    let mut field = Cursor::new(field);
                    let bytes = take_bounded_bytes(&mut field, NAME_MAX, "ordered name length")?;
                    field.finish()?;
                    decode_name(bytes, ListDecodeError::OrderedBlockAllocationFailed)
                },
            )?;
            Self::Leaf(names)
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

#[cfg(test)]
mod tests;
