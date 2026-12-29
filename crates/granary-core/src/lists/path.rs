// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Tree paths stored as canonical sequences of validated names.

use std::cmp::Ordering;
use std::iter::{Peekable, from_fn};
use std::vec::IntoIter;

use crate::encoding::{Cursor, DecodeError};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use crate::manifest::Name;
use crate::sheaf::{push_optional_id, take_optional_id};

use super::build::{ListBuildError, deliver, into_bounded_name};
use super::fetch::{ListReadError, fetch_part};
use super::ordered::{BLOCK_FANOUT, OrderedBlock, OrderedChild, block_cap};
use super::{ListDecodeError, ListEncodeError, MAX_HEIGHT};

/// The descriptor of a tree-relative path. An empty descriptor names the root.
///
/// The component count is a 64-bit unsigned integer. A path supplied by others
/// can reference the same block repeatedly, yielding far more names than its
/// stored blocks contain. Callers should bound the number of names or block reads.
///
/// Decoding checks the descriptor. Iterating its names checks the referenced blocks.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TreePath {
    component_count: u64,
    root: Option<GrainId>,
}

impl TreePath {
    /// Builds a path from names in component order and emits each block after its children.
    /// Repeated blocks may be emitted under the same ID.
    ///
    /// # Errors
    /// Returns a count overflow, encoding failure, or the sink's error. The sink
    /// may have received earlier blocks.
    pub fn build<E: std::error::Error + Send + Sync + 'static>(
        names: impl IntoIterator<Item = Name>,
        mut sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self, ListBuildError<E>> {
        let mut names = names.into_iter().fuse().peekable();
        if names.peek().is_none() {
            return Ok(Self::default());
        }
        let mut height = 0u8;
        let mut root = build_block(height, None, &mut names, &mut sink)?;
        // Only add a level when another name cannot fit in the previous root.
        while names.peek().is_some() {
            height = height
                .checked_add(1)
                .filter(|&height| height <= MAX_HEIGHT)
                .ok_or(ListEncodeError::PathCountOverflow)?;
            root = build_block(height, Some(root), &mut names, &mut sink)?;
        }
        Ok(Self {
            component_count: root.component_count,
            root: Some(root.id),
        })
    }

    /// Returns the number of path components.
    #[must_use]
    pub const fn component_count(self) -> u64 {
        self.component_count
    }

    /// Returns the block ID, or `None` for the root path.
    #[must_use]
    pub const fn root(self) -> Option<GrainId> {
        self.root
    }

    /// Encodes the component count and optional root.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(size_of::<u64>() + 1 + self.root.map_or(0, |_| GRAIN_ID_BINARY_LEN));
        bytes.extend_from_slice(&self.component_count.to_be_bytes());
        push_optional_id(&mut bytes, self.root.as_ref());
        bytes
    }

    /// Decodes a complete path descriptor.
    ///
    /// # Errors
    /// Refuses malformed descriptors, including a root whose presence disagrees with the count.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        let mut cursor = Cursor::new(bytes);
        let component_count = cursor.u64()?;
        let root = take_optional_id(&mut cursor, "ordered root presence", "ordered root id")?;
        if root.is_none() != (component_count == 0) {
            return Err(DecodeError::Invalid {
                what: "ordered list root",
            }
            .into());
        }
        cursor.finish()?;
        Ok(Self {
            component_count,
            root,
        })
    }

    /// Yields names in component order, fetching lazily and retaining only pending
    /// children and the current leaf. The callback must honor the complete byte cap.
    /// A missing or invalid block or a callback failure yields one error and ends the walk.
    pub fn names<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        mut fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> impl Iterator<Item = Result<Name, ListReadError<E>>> {
        let mut walk = Some(PathWalk::new(self));
        from_fn(move || {
            let result = walk.as_mut()?.next_name(&mut fetch);
            if !matches!(result, Ok(Some(_))) {
                walk = None;
            }
            result.transpose()
        })
    }

    /// Compares names lexicographically by raw bytes, stopping at the first difference.
    ///
    /// If all components of the shorter path match, the counts determine the order.
    /// Equal descriptors compare as equal without fetching or checking their blocks.
    ///
    /// # Errors
    /// Propagates any failure reading either path up to the point where order is decided.
    /// The callback has the same cap contract as in [`Self::names`].
    pub fn compare<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        other: Self,
        mut fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Ordering, ListReadError<E>> {
        if self == other {
            return Ok(Ordering::Equal);
        }
        let mut left = PathWalk::new(self);
        let mut right = PathWalk::new(other);
        for _ in 0..self.component_count.min(other.component_count) {
            match (left.next_name(&mut fetch)?, right.next_name(&mut fetch)?) {
                (Some(a), Some(b)) if a == b => {}
                (a, b) => return Ok(a.cmp(&b)),
            }
        }
        Ok(self.component_count.cmp(&other.component_count))
    }
}

/// Fills a subtree at the given height, optionally continuing after a full first child.
fn build_block<E>(
    height: u8,
    first: Option<OrderedChild>,
    names: &mut Peekable<impl Iterator<Item = Name>>,
    sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<OrderedChild, ListBuildError<E>> {
    let block = if let Some(child_height) = height.checked_sub(1) {
        let mut children = Vec::with_capacity(BLOCK_FANOUT);
        children.extend(first);
        while children.len() < BLOCK_FANOUT && names.peek().is_some() {
            children.push(build_block(child_height, None, names, sink)?);
        }
        OrderedBlock::Inner { height, children }
    } else {
        OrderedBlock::Leaf(build_leaf(names)?)
    };
    let (bytes, component_count) = block.encode()?;
    let id = deliver(&bytes, block_cap(height), sink)?;
    Ok(OrderedChild {
        id,
        component_count,
    })
}

/// Collects one leaf, releasing each name's spare capacity before retaining it.
fn build_leaf(names: impl Iterator<Item = Name>) -> Result<Vec<Name>, ListEncodeError> {
    names
        .take(BLOCK_FANOUT)
        .map(|name| into_bounded_name(name, ListEncodeError::OrderedBlockAllocationFailed))
        .collect()
}

struct PathWalk {
    pending: Vec<(u8, OrderedChild)>,
    names: IntoIter<Name>,
}

impl PathWalk {
    /// Starts at the smallest height that can hold the descriptor's component count.
    fn new(path: TreePath) -> Self {
        let pending = path
            .root()
            .into_iter()
            .map(|id| {
                let component_count = path.component_count();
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
            })
            .collect();
        Self {
            pending,
            names: IntoIter::default(),
        }
    }

    /// Drains one leaf at a time, visiting deferred siblings from left to right.
    fn next_name<E, B: AsRef<[u8]>>(
        &mut self,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<Name>, ListReadError<E>> {
        loop {
            if let Some(name) = self.names.next() {
                return Ok(Some(name));
            }
            let Some((height, child)) = self.pending.pop() else {
                return Ok(None);
            };
            let cap = block_cap(height);
            let block = fetch_part(
                child.id,
                cap,
                (height, child.component_count),
                fetch,
                OrderedBlock::decode,
            )?;
            match block {
                OrderedBlock::Leaf(names) => self.names = names.into_iter(),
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
