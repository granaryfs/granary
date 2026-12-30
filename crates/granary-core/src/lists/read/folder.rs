// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Lookup and ordered iteration over a validated folder list.

use std::iter::{Enumerate, Skip, from_fn};
use std::vec::IntoIter;

use crate::hash::GrainId;
use crate::lists::ListDecodeError;
use crate::lists::fetch::child_root;
use crate::lists::folder::{FolderChild, FolderEntry, FolderParents, FolderPart, FolderRoot};
use crate::lists::validate::ValidatedFolderList;
use crate::manifest::Name;

use super::{FolderPartAt, ListReadError};

#[cfg(test)]
mod tests;

/// An immediate entry and its zero-based row index in the addressed leaf.
#[derive(Debug, PartialEq, Eq)]
pub struct FolderEntryAt {
    pub entry: FolderEntry,
    pub part_id: GrainId,
    pub row_index: usize,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the follow-up folder change seeks and steps between checked parts"
    )
)]
impl<'a> FolderPartAt<'a> {
    /// Returns the verified reference for this part.
    pub(in crate::lists) fn root(&self) -> FolderRoot {
        self.root
    }

    /// Returns the first immediate name represented by this part.
    pub(in crate::lists) fn first_name(&self) -> &Name {
        &self.first_name
    }

    /// Returns the first name of the next part at the same height, if any.
    pub(in crate::lists) fn next_name(&self) -> Option<&Name> {
        self.next_name.as_ref()
    }

    /// Seeks the covering part, or the leftmost part if no name is supplied.
    ///
    /// An empty folder, a name before the first entry, or a height above the
    /// root yields `Ok(None)`.
    pub(in crate::lists) fn seek<E, B: AsRef<[u8]>>(
        folder: &'a ValidatedFolderList,
        height: u8,
        name: Option<&Name>,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<(Self, FolderPart)>, ListReadError<E>> {
        Self::descend(folder, height, name, false, fetch)
    }

    /// Reads the immediately preceding part at the same height, if any.
    pub(in crate::lists) fn previous_part<E, B: AsRef<[u8]>>(
        &self,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<(Self, FolderPart)>, ListReadError<E>> {
        Self::descend(
            self.folder,
            self.root.height,
            Some(&self.first_name),
            true,
            fetch,
        )
    }

    /// Reads the immediately following part at the same height, if any.
    pub(in crate::lists) fn next_part<E, B: AsRef<[u8]>>(
        &self,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<(Self, FolderPart)>, ListReadError<E>> {
        match self.next_name() {
            Some(name) => Self::seek(self.folder, self.root.height, Some(name), fetch),
            None => Ok(None),
        }
    }

    /// Reads a path to the requested height and follows the closest left
    /// sibling down a second path when a predecessor is requested and exists.
    fn descend<E, B: AsRef<[u8]>>(
        folder: &'a ValidatedFolderList,
        height: u8,
        name: Option<&Name>,
        previous: bool,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<(Self, FolderPart)>, ListReadError<E>> {
        let Some(mut root) = folder.root().filter(|root| root.height >= height) else {
            return Ok(None);
        };
        let mut separator = None;
        let mut next_name = None;
        let mut predecessor = None;
        let mut right_edge = false;
        loop {
            let part = folder.fetch_part(root, fetch)?;
            if separator
                .as_ref()
                .is_some_and(|key| !part.matches_separator(key))
            {
                return Err(ListReadError::SeparatorMismatch { id: root.id });
            }
            let first_name = part
                .first_name()
                .ok_or(ListReadError::TotalsMismatch { id: root.id })?;
            if !right_edge && name.is_some_and(|name| name < first_name) {
                return Ok(None);
            }
            if root.height == height {
                if previous && !right_edge {
                    let Some((prior, key)) = predecessor.take() else {
                        return Ok(None);
                    };
                    // The current part's checked separator is its predecessor's next name.
                    next_name = separator.replace(key);
                    root = prior;
                    right_edge = true;
                    continue;
                }
                let first_name = match separator {
                    Some(key) => key,
                    None => first_name.try_clone().map_err(|_| {
                        ListReadError::Decode(ListDecodeError::FolderAllocationFailed)
                    })?,
                };
                return Ok(Some((
                    Self {
                        folder,
                        root,
                        first_name,
                        next_name,
                    },
                    part,
                )));
            }
            let FolderPart::Upper { rows, .. } = part else {
                return Err(ListReadError::HeightMismatch { id: root.id });
            };
            let index = if right_edge {
                rows.len().saturating_sub(1)
            } else {
                child_index(&rows, name)
            };
            let mut rows = rows.into_iter().skip(index.saturating_sub(1));
            if index != 0
                && let Some(left) = rows.next()
                && previous
                && !right_edge
            {
                predecessor = Some((child_root(root, &left)?, left.first_name));
            }
            let child = rows
                .next()
                .ok_or(ListReadError::TotalsMismatch { id: root.id })?;
            if let Some(next) = rows.next() {
                next_name = Some(next.first_name);
            }
            root = child_root(root, &child)?;
            separator = Some(child.first_name);
        }
    }
}

/// Selects the inclusive child, using the leftmost child for keys before it.
fn child_index(rows: &[FolderChild], name: Option<&Name>) -> usize {
    name.map_or(0, |name| {
        rows.partition_point(|row| row.first_name <= *name)
            .saturating_sub(1)
    })
}

/// Looks up an immediate name in one validated folder list via one path.
///
/// `None` describes this list only. A tree-wide absence or permission
/// decision requires separate proof. The callback must honor the byte cap.
///
/// # Errors
/// Propagates source failures and refuses missing or corrupt parts on the path.
pub fn lookup<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    folder: &ValidatedFolderList,
    name: &Name,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<Option<FolderEntryAt>, ListReadError<E>> {
    let Some(root) = folder.root() else {
        return Ok(None);
    };
    let mut walk = FolderWalk::new(folder, fetch);
    walk.descend(root, Some(name))?;
    Ok(walk
        .leaf
        .as_mut()
        .and_then(Leaf::next)
        .filter(|at| at.entry.name == *name))
}

/// Yields immediate entries in name order, starting at the inclusive name.
///
/// With no start name, iteration begins at the first entry. Fetching begins
/// on the first advance, and the callback must honor the byte cap. Each
/// visited part is read once. The iterator yields at most one error and ends.
pub fn entries_from<'a, E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    folder: &'a ValidatedFolderList,
    start: Option<&'a Name>,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E> + 'a,
) -> impl Iterator<Item = Result<FolderEntryAt, ListReadError<E>>> + 'a {
    let mut walk = Some(FolderWalk::new(folder, fetch));
    let mut initial = folder.root().map(|root| (root, start));
    from_fn(move || {
        let cursor = walk.as_mut()?;
        let result = match initial.take() {
            Some((root, start)) => cursor
                .descend(root, start)
                .and_then(|()| cursor.next_entry()),
            None => cursor.next_entry(),
        };
        if !matches!(result, Ok(Some(_))) {
            walk = None;
        }
        result.transpose()
    })
}

struct Leaf {
    id: GrainId,
    rows: Skip<Enumerate<IntoIter<FolderEntry>>>,
}

impl Leaf {
    /// Yields the next entry with its original position in the leaf.
    fn next(&mut self) -> Option<FolderEntryAt> {
        let (row_index, entry) = self.rows.next()?;
        Some(FolderEntryAt {
            part_id: self.id,
            row_index,
            entry,
        })
    }
}

struct FolderWalk<'a, F> {
    folder: &'a ValidatedFolderList,
    fetch: F,
    upper: FolderParents,
    leaf: Option<Leaf>,
}

impl<'a, F, E, B> FolderWalk<'a, F>
where
    F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    B: AsRef<[u8]>,
{
    /// Starts with no parts fetched.
    fn new(folder: &'a ValidatedFolderList, fetch: F) -> Self {
        Self {
            folder,
            fetch,
            upper: FolderParents::default(),
            leaf: None,
        }
    }

    /// Reads the selected path, leaving each ancestor positioned at its next child.
    fn descend(
        &mut self,
        mut root: FolderRoot,
        start: Option<&Name>,
    ) -> Result<(), ListReadError<E>> {
        loop {
            match self.folder.fetch_part(root, &mut self.fetch)? {
                FolderPart::Leaf(rows) => {
                    let index =
                        start.map_or(0, |name| rows.partition_point(|row| row.name < *name));
                    let rows = rows.into_iter().enumerate().skip(index);
                    self.leaf = Some(Leaf { id: root.id, rows });
                    return Ok(());
                }
                FolderPart::Upper { rows, .. } => {
                    let index = child_index(&rows, start);
                    let mut rows = rows.into_iter();
                    let child = rows
                        .nth(index)
                        .ok_or(ListReadError::TotalsMismatch { id: root.id })?;
                    let reference = child_root(root, &child)?;
                    self.upper.push(root, rows).map_err(ListReadError::Decode)?;
                    root = reference;
                }
            }
        }
    }

    /// Consumes the current leaf and resumes at the nearest ancestor with children left.
    fn next_entry(&mut self) -> Result<Option<FolderEntryAt>, ListReadError<E>> {
        loop {
            if let Some(entry) = self.leaf.as_mut().and_then(Leaf::next) {
                return Ok(Some(entry));
            }
            self.leaf = None;
            let Some((parent, child)) = self.upper.next_child() else {
                return Ok(None);
            };
            self.descend(child_root(parent, &child)?, None)?;
        }
    }
}
