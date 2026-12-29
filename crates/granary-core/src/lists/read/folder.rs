// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Lookup and ordered iteration over a validated folder list.

use std::iter::{Enumerate, Skip, from_fn};
use std::vec::IntoIter;

use crate::hash::GrainId;
use crate::lists::ListDecodeError;
use crate::lists::fetch::child_root;
use crate::lists::folder::{FolderChild, FolderEntry, FolderPart, FolderRoot};
use crate::lists::validate::ValidatedFolderList;
use crate::manifest::Name;

use super::ListReadError;

/// An immediate entry and its zero-based row index in the addressed leaf.
#[derive(Debug, PartialEq, Eq)]
pub struct FolderEntryAt {
    pub entry: FolderEntry,
    pub part_id: GrainId,
    pub row_index: usize,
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
    upper: Vec<(FolderRoot, IntoIter<FolderChild>)>,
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
            upper: Vec::new(),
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
                    let index = start.map_or(0, |name| {
                        rows.partition_point(|row| row.first_name <= *name)
                            .saturating_sub(1)
                    });
                    let mut rows = rows.into_iter();
                    let child = rows
                        .nth(index)
                        .ok_or(ListReadError::TotalsMismatch { id: root.id })?;
                    let reference = child_root(root, &child)?;
                    self.upper.try_reserve(1).map_err(|_| {
                        ListReadError::Decode(ListDecodeError::FolderAllocationFailed)
                    })?;
                    self.upper.push((root, rows));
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
            let Some((parent, rows)) = self.upper.last_mut() else {
                return Ok(None);
            };
            if let Some(child) = rows.next() {
                let root = child_root(*parent, &child)?;
                self.descend(root, None)?;
            } else {
                self.upper.pop();
            }
        }
    }
}
