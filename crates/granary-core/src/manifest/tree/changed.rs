// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Validation of a tree against one that is already validated: only what
//! changed is checked, by the same per-directory walk as the whole tree.

use super::{
    Resident, TreeSource, ValidateError, open_structure_node, validate_one_dir_with, with_resident,
};
use crate::encoding::ObjectType;
use crate::hash::GrainId;
use crate::manifest::node::{self, DirEntry, EntryKind, FileGrains, InteriorChild};
use crate::manifest::{DIR_LEAF_MAX_ENTRIES, Name};
use std::collections::{BTreeMap, BTreeSet};
use std::iter::Peekable;

/// A directory tree that [`validate_changed_dirs`] has accepted.
///
/// Only that function makes one, so the claim is always this process's own,
/// under this build's manifest rules and limits. It is deliberately not
/// constructible from an id: a root validated by another version, or read
/// back from storage, has to be validated again.
///
/// It records neither the volume nor the [`TreeSource`] that confirmed the
/// tree; whoever keeps it has to keep that with it. It says nothing about
/// signatures, ancestry or any rule outside the manifest format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTree {
    root: GrainId,
}

impl ValidatedTree {
    /// The id of the tree's root directory.
    #[must_use]
    pub fn root(&self) -> GrainId {
        self.root
    }

    /// A claim that nothing backs, to show what a wrong one would allow.
    #[cfg(test)]
    pub(super) fn unproven(root: GrainId) -> Self {
        Self { root }
    }
}

/// Validates the directory tree at `root`, skipping what is unchanged from
/// `base`. Without a `base` the whole tree is checked.
///
/// Unless `source` interrupts it, the verdict and the first error are those
/// of a whole [`TreeCursor::resume_with`](super::TreeCursor::resume_with)
/// walk of `root` with the same `source`. The caller must ensure that:
///
/// - during the call, also without a `base`, `source` does not change its
///   answer about a node or a file reference;
/// - `base` was validated for the same volume, with a source at least as
///   strict as this one;
/// - everything in `base` still holds: each of its nodes can be read, with
///   bytes that hash to its id, and each of its file references would be
///   accepted. This covers the whole tree, back through every earlier base,
///   not only what was asked about when `base` itself was checked.
///
/// Mappings that are only ever added keep the file references valid. They do
/// not show that the nodes are still in the store.
///
/// Three things are skipped, each only at the path where `base` has it:
/// a directory with the same id, the grain list of a file whose list, size
/// and grain count are the same, and a leaf of a changed directory's own
/// B-tree. `source` is not asked about them. If one of their nodes has gone
/// missing, that goes unnoticed, and a source that gathers facts from the
/// references it sees needs the whole walk instead. No totals are returned
/// because those of the skipped parts are unknown.
///
/// # Cost
/// Work and memory follow the changed directories and files, not the size of
/// the tree. Two costs are larger than the edit itself. A changed directory
/// costs at least one step for each of its leaves, and adding or removing a name moves
/// entries between many of them, which are then read. A changed file costs
/// up to one [`TreeSource::file_ref`] call for each of its grains.
///
/// Looking things up in `base` reads at most eight of its nodes for each node
/// read of the changed directory's own B-tree, and each costs at most 257
/// steps. Past that, nothing more is skipped in that directory: its remaining
/// children can be checked in full although they did not change, and the work
/// then follows their size. That takes a directory that lost most of its
/// names, or one unlike its base. So a call
/// makes at most nine times the node reads of a whole walk, but one that a
/// whole walk would complete within a limit can still exceed that limit.
///
/// What is kept from one node to the next was charged first, except for the
/// first directory. The node being decoded was not: like the whole walk, this
/// decodes it, within the format's limits, before charging for its entries.
///
/// # Errors
/// The first [`ValidateError`] in canonical walk order, or an interruption
/// from `source`. If a node of `base` is reported as
/// [`ValidateError::MissingObject`], or its bytes are not a directory node
/// with that id, there is no error: nothing further in that directory is
/// skipped, and what was skipped before stays skipped. Any other error from
/// `source` while reading `base` ends the call.
///
/// # Cancellation safety
/// Dropping the future discards the work done; nothing can be resumed.
pub async fn validate_changed_dirs(
    root: GrainId,
    base: Option<&ValidatedTree>,
    source: &mut impl TreeSource,
) -> Result<ValidatedTree, ValidateError> {
    let mut spill_seen = BTreeSet::new();
    let mut leaf_facts = BTreeMap::new();
    // One failure ends the walk, so an id can be entered here before its
    // directory is checked.
    let mut checked = BTreeSet::new();
    let mut pending = Vec::new();
    if base.is_none_or(|base| base.root != root) {
        pending.push(ChangedDir {
            id: root,
            base: base.map(ValidatedTree::root),
        });
    }
    while let Some(dir) = pending.pop() {
        source.charge(1).await?;
        if !checked.insert(dir.id) {
            continue;
        }
        let mut base = dir.base.map(BaseDir::new);
        let (frame, _) = validate_one_dir_with(
            &dir.id,
            source,
            &mut spill_seen,
            &mut leaf_facts,
            false,
            base.as_mut(),
        )
        .await?;
        // Both lists end up reversed, so siblings pop in name order.
        match base {
            Some(base) => pending.extend(base.changed.into_iter().rev()),
            None => pending.extend(
                frame
                    .todo
                    .into_iter()
                    .map(|id| ChangedDir { id, base: None }),
            ),
        }
    }
    Ok(ValidatedTree { root })
}

/// Validates `base` and then `root` against it, over nodes that are all in
/// memory, for the fuzz probe. `None` if `base` is itself invalid.
///
/// File references are not checked, so this returns the verdict only and
/// never a [`ValidatedTree`].
pub(crate) fn validate_changed_resident(
    root: GrainId,
    base: Option<GrainId>,
    fetch: &dyn Fn(&GrainId) -> Option<Vec<u8>>,
) -> Option<Result<(), ValidateError>> {
    let check = |root, base: Option<&ValidatedTree>| {
        with_resident(validate_changed_dirs(root, base, &mut Resident(fetch)))
    };
    let base = match base {
        Some(base) => Some(check(base, None).ok()?),
        None => None,
    };
    Some(check(root, base.as_ref()).map(|_| ()))
}

/// How many nodes of a base directory may be read for each node read of the
/// changed one. Lookups in step need about one. The rest is for a directory
/// that shrank: with less, removing many names would have the directories
/// that stayed checked in full.
const BASE_READS_PER_NODE: usize = 8;

/// A directory still to be checked, with the one at its path in the base.
#[derive(Debug)]
struct ChangedDir {
    id: GrainId,
    base: Option<GrainId>,
}

/// A subtree of a base directory's B-tree that has not been read.
#[derive(Debug)]
struct BaseNode {
    id: GrainId,
    /// Its first name and entry count; unknown for the directory's root.
    row: Option<(Name, u64)>,
    /// The first name of the next node under the same parent.
    next: Option<Name>,
}

impl BaseNode {
    /// Whether the subtree's names can include `name` or come before it.
    fn starts_by(&self, name: &Name) -> bool {
        self.row.as_ref().is_none_or(|(first, _)| first <= name)
    }
}

/// One directory of the base, read alongside its changed counterpart.
///
/// Lookups move forward only and read just the nodes they need. A name asked
/// for out of order may be reported absent, never present in error.
#[derive(Debug)]
pub(super) struct BaseDir {
    /// Unread subtrees, the next one on top.
    nodes: Vec<BaseNode>,
    /// What is left of the last leaf read.
    entries: Peekable<std::vec::IntoIter<DirEntry>>,
    /// The child directories that differ, in the order they were pushed.
    changed: Vec<ChangedDir>,
    /// How many more nodes may be read; see [`Self::allow_reads`].
    reads_left: usize,
}

impl BaseDir {
    fn new(id: GrainId) -> Self {
        Self {
            nodes: vec![BaseNode {
                id,
                row: None,
                next: None,
            }],
            entries: Vec::new().into_iter().peekable(),
            changed: Vec::new(),
            reads_left: 0,
        }
    }

    /// Allows [`BASE_READS_PER_NODE`] more reads, for a node read of the
    /// changed directory.
    pub(super) fn allow_reads(&mut self) {
        self.reads_left = self.reads_left.saturating_add(BASE_READS_PER_NODE);
    }

    /// Queues the child directory `id` called `name`, unless the base has the
    /// same directory under that name.
    pub(super) async fn push_dir(
        &mut self,
        name: &Name,
        id: GrainId,
        source: &mut impl TreeSource,
    ) -> Result<(), ValidateError> {
        let base = match self.find(name, source).await? {
            Some(EntryKind::Dir { child }) => Some(child),
            _ => None,
        };
        if base != Some(id) {
            self.changed.push(ChangedDir { id, base });
        }
        Ok(())
    }

    /// Whether the base has a file called `name` with the same size and the
    /// same spilled grain list. Always false for inline grains.
    pub(super) async fn has_spill(
        &mut self,
        name: &Name,
        size: u64,
        grains: &FileGrains,
        source: &mut impl TreeSource,
    ) -> Result<bool, ValidateError> {
        if matches!(grains, FileGrains::Inline(_)) {
            return Ok(false);
        }
        Ok(matches!(
            self.find(name, source).await?,
            Some(EntryKind::File { size: old_size, grains: old_grains, .. })
                if old_size == size && old_grains == *grains
        ))
    }

    /// Whether the base has the leaf `child` with the same first name and
    /// count, and with all its names before the first name of `next`.
    ///
    /// The last part rests on what followed the leaf in the base, which is
    /// known only between children of one node: without a `next` the answer
    /// is false.
    pub(super) async fn has_leaf(
        &mut self,
        child: &InteriorChild,
        next: Option<&InteriorChild>,
        source: &mut impl TreeSource,
    ) -> Result<bool, ValidateError> {
        let Some(next) = next else {
            return Ok(false);
        };
        // In a canonical tree every interior node covers more entries.
        let is_leaf = |count: u64| count <= u64::from(DIR_LEAF_MAX_ENTRIES);
        if !is_leaf(child.subtree_entry_count) {
            return Ok(false);
        }
        while let Some(node) = self.seek(&child.first_key) {
            if let Some((first, count)) = &node.row
                && is_leaf(*count)
            {
                return Ok(node.id == child.child
                    && *first == child.first_key
                    && *count == child.subtree_entry_count
                    && node.next.as_ref().is_some_and(|old| *old <= next.first_key));
            }
            self.read_next(source).await?;
        }
        Ok(false)
    }

    /// Removes and returns the base's entry called `name`.
    async fn find(
        &mut self,
        name: &Name,
        source: &mut impl TreeSource,
    ) -> Result<Option<EntryKind>, ValidateError> {
        while self.seek(name).is_some() {
            self.read_next(source).await?;
        }
        while self.entries.next_if(|e| e.name < *name).is_some() {}
        Ok(self.entries.next_if(|e| e.name == *name).map(|e| e.kind))
    }

    /// Drops the unread subtrees that end before `name` and returns the one
    /// that may hold it.
    fn seek(&mut self, name: &Name) -> Option<&BaseNode> {
        while let [.., after, _] = self.nodes.as_slice()
            && after.starts_by(name)
        {
            self.nodes.pop();
        }
        self.nodes.last().filter(|node| node.starts_by(name))
    }

    /// Reads the next subtree's root node. If it is missing or malformed, or
    /// no reads are left, the rest of this directory counts as absent.
    async fn read_next(&mut self, source: &mut impl TreeSource) -> Result<(), ValidateError> {
        let Some(BaseNode { id, .. }) = self.nodes.pop() else {
            return Ok(());
        };
        let Some(reads_left) = self.reads_left.checked_sub(1) else {
            self.nodes.clear();
            self.entries = Vec::new().into_iter().peekable();
            return Ok(());
        };
        self.reads_left = reads_left;
        source.charge(1).await?;
        let bytes = match source.node(id).await {
            Ok(bytes) => bytes,
            Err(ValidateError::MissingObject { .. }) => Vec::new(),
            Err(e) => return Err(e),
        };
        self.entries = Vec::new().into_iter().peekable();
        match open_structure_node(&id, &bytes) {
            Some((ObjectType::DirLeaf, cursor)) => {
                if let Ok(entries) = node::decode_dir_leaf(cursor) {
                    source.charge(entries.len() as u64).await?;
                    self.entries = entries.into_iter().peekable();
                    return Ok(());
                }
            }
            Some((ObjectType::DirInterior, cursor)) => {
                if let Ok(children) = node::decode_dir_interior(cursor) {
                    source.charge(children.len() as u64).await?;
                    let mut next = None;
                    for child in children.into_iter().rev() {
                        self.nodes.push(BaseNode {
                            id: child.child,
                            next: next.replace(child.first_key.clone()),
                            row: Some((child.first_key, child.subtree_entry_count)),
                        });
                    }
                    return Ok(());
                }
            }
            _ => {}
        }
        self.nodes.clear();
        Ok(())
    }
}
