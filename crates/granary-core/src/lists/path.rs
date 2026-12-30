// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Tree paths stored as canonical sequences of validated names.

use std::cmp::Ordering;

use crate::encoding::{Cursor, DecodeError};
use crate::hash::GrainId;
use crate::manifest::Name;

use super::build::{ListBuildError, into_bounded_name};
use super::fetch::ListReadError;
use super::ordered::{OrderedList, OrderedWalk};
use super::{ListDecodeError, ListEncodeError, RecordScope, ScopedList, ScopedRowKind};

mod row;
pub use row::PathRow;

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
        sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self, ListBuildError<E>> {
        let list = OrderedList::build(
            names.into_iter(),
            |name, _| {
                into_bounded_name(name, ListEncodeError::OrderedBlockAllocationFailed)
                    .map_err(ListBuildError::from)
            },
            sink,
        )?;
        Ok(Self::from_ordered_list(list))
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
        self.to_ordered_list().encode()
    }

    /// Decodes a complete path descriptor.
    ///
    /// # Errors
    /// Refuses malformed descriptors, including a root whose presence disagrees with the count.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        Ok(Self::from_ordered_list(OrderedList::decode(bytes)?))
    }

    /// Reads one path descriptor embedded in a record.
    pub(super) fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        Ok(Self::from_ordered_list(OrderedList::take(cursor)?))
    }

    /// Adapts an ordered-list descriptor to a sequence of path components.
    fn from_ordered_list(OrderedList { row_count, root }: OrderedList) -> Self {
        Self {
            component_count: row_count,
            root,
        }
    }

    /// Yields names in component order, fetching lazily and retaining only pending
    /// children and the current leaf. The callback must honor the complete byte cap.
    /// A missing or invalid block or a callback failure yields one error and ends the walk.
    pub fn names<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> impl Iterator<Item = Result<Name, ListReadError<E>>> {
        self.to_ordered_list().rows(fetch, |_, _| Ok(()))
    }

    /// Checks every name block, including any suffix skipped by comparison.
    pub(super) fn validate<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<(), ListReadError<E>> {
        for name in self.names(fetch) {
            name?;
        }
        Ok(())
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
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Ordering, ListReadError<E>> {
        Ok(self
            .compare_names(other, fetch)?
            .then(self.component_count.cmp(&other.component_count)))
    }

    /// Compares the common component span, returning equal when either path is a prefix.
    /// Callers that require complete validation must validate both paths first.
    fn compare_names<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        other: Self,
        mut fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Ordering, ListReadError<E>> {
        if self == other {
            return Ok(Ordering::Equal);
        }
        let mut left = OrderedWalk::<Name>::new(self.to_ordered_list());
        let mut right = OrderedWalk::<Name>::new(other.to_ordered_list());
        for _ in 0..self.component_count.min(other.component_count) {
            match (left.next_row(&mut fetch)?, right.next_row(&mut fetch)?) {
                (Some(a), Some(b)) if a == b => {}
                (a, b) => return Ok(a.cmp(&b)),
            }
        }
        Ok(Ordering::Equal)
    }

    /// Adapts the path descriptor to the neutral ordered-list mechanics.
    pub(super) const fn to_ordered_list(self) -> OrderedList {
        OrderedList {
            row_count: self.component_count,
            root: self.root,
        }
    }
}

/// Verifies every path in a nonempty list against the caller's proof of its exact grant.
///
/// Before any fetch, `prove_grant` must establish that this exact descriptor is
/// the scope of the grant being used, under the supplied birth hash or nonce.
/// The caller proves the grant's inclusion, purpose, holder, active state and
/// any expiry bound. Returning true without those checks supplies no authority.
/// This function does not decode a grant or authorize an operation on a path.
///
/// `max_rows` bounds the list before its first fetch; `max_components` bounds
/// each path before its first name fetch. These are caller budgets, not format
/// limits. Every path is fully validated before comparison. The walk retains
/// the previous descriptor and bounded pending blocks, and re-reads names for
/// comparison. The source must honor each supplied complete block byte cap.
///
/// # Errors
/// Refuses failed grant proof, malformed or empty lists, foreign rows or blocks,
/// invalid names, duplicate, nested or unordered paths, exceeded budgets and
/// fetch failures, including a missing final child.
pub fn verify_path_scope<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    scope: RecordScope,
    descriptor: &[u8],
    max_rows: u64,
    max_components: u64,
    prove_grant: impl FnOnce(RecordScope, &[u8]) -> bool,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<(), ListReadError<E>> {
    if !prove_grant(scope, descriptor) {
        return Err(ListReadError::Decode(
            DecodeError::Invalid {
                what: "unproved path grant",
            }
            .into(),
        ));
    }
    let list = ScopedList::decode(descriptor, scope, ScopedRowKind::Path)
        .map_err(ListReadError::Decode)?;
    let rows = list.rows(
        max_rows,
        fetch,
        |bytes, fetch| {
            let row = PathRow::decode(bytes).map_err(ListReadError::Decode)?;
            if row.scope != scope {
                return Err(ListReadError::Decode(
                    DecodeError::Invalid {
                        what: "grant path row scope",
                    }
                    .into(),
                ));
            }
            if row.path.component_count > max_components {
                return Err(ListReadError::TooManyRows {
                    count: row.path.component_count,
                    max: max_components,
                });
            }
            row.path.validate(fetch)?;
            Ok(((), row.path))
        },
        |prior, path, fetch| {
            let order = prior.compare_names(*path, fetch)?;
            if order == Ordering::Equal && prior.component_count != path.component_count {
                return Err(ListReadError::Decode(
                    DecodeError::Invalid {
                        what: "nested grant path",
                    }
                    .into(),
                ));
            }
            Ok(order)
        },
    )?;
    let mut nonempty = false;
    for row in rows {
        row?;
        nonempty = true;
    }
    if !nonempty {
        return Err(ListReadError::Decode(
            DecodeError::Invalid {
                what: "empty grant path list",
            }
            .into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
mod scope_tests;
