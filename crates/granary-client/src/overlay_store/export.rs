// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Read-only account of a stopped overlay: its stages, the history of names
//! and whether each staging file agrees with the journal. It needs neither the
//! published tree nor a mount and changes nothing.

use super::{
    BUFFER, ContentSource as _, MarkState, OverlayError, Record, StagingHeader, SyncedMark,
    WriterRecord, codec,
    cut_operation::OperationScan,
    local_content::LocalContent,
    recovery::{HeaderMark, LiveExtentFailure, StageReplay, anchored_extent, classify_header_mark},
    state::{self, Span, Stage, replaced_range},
    usize_bound,
};
use codec::{BindCause, CreateKind, DeleteKind, PATH_BYTES_MAX, PATH_DEPTH_MAX, ResidualMode};
use granary_core::{
    hash::GrainId,
    manifest::{FileGrains, Name},
    overlay_discard::hex,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::unix::fs::FileExt as _,
};

// The maximum logical zero bytes synthesized for one replayed version.
const MAX_REBUILD_ZERO_BYTES: u64 = 64 * 1024 * 1024 * 1024;

const HEADER: u64 = codec::STAGING_HEADER_LEN as u64;

/// A disagreement between a staging file and the journal, in report order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Finding {
    Missing,
    ShortHeader,
    BadHeader,
    Misbound,
    BadMark,
    MarkConflict,
    HeaderOnlyMark,
    WriteMismatch,
    WriteShort,
    Length,
    Gap,
    NoCheckpoint,
    Unverified,
    RolledBack,
    Unnamed,
    UnnamedNew,
    PathTooLong,
    TooLargeToRebuild,
}

impl Finding {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::ShortHeader => "short-header",
            Self::BadHeader => "bad-header",
            Self::Misbound => "misbound",
            Self::BadMark => "bad-mark",
            Self::MarkConflict => "mark-conflict",
            Self::HeaderOnlyMark => "header-only-mark",
            Self::WriteMismatch => "write-mismatch",
            Self::WriteShort => "write-short",
            Self::Length => "length",
            Self::Gap => "gap",
            Self::NoCheckpoint => "no-checkpoint",
            Self::Unverified => "unverified",
            Self::RolledBack => "rolled-back",
            Self::Unnamed => "unnamed",
            Self::UnnamedNew => "unnamed-new",
            Self::PathTooLong => "path-too-long",
            Self::TooLargeToRebuild => "too-large-to-rebuild",
        }
    }
}

/// One stage as the journal alone describes it.
pub(crate) struct JournalStage {
    stage: Stage,
    // The current name follows this node through moves. Detached stages have none.
    path_node: Option<usize>,
    replay: StageReplay,
    pub(crate) origin: &'static str,
    base_node: Option<usize>,
    exec: Option<bool>,
    pub(crate) last_payload: Option<u64>,
    zeros: ByteRanges,
    unchecked: Unchecked,
    unverified: bool,
    rolled_back: bool,
}

impl JournalStage {
    pub(crate) const fn size(&self) -> u64 {
        self.stage.size
    }

    pub(crate) const fn exec(&self) -> &'static str {
        match self.exec {
            Some(exec) => exec_word(exec),
            None => "unknown",
        }
    }

    /// Names the checkpoint and the journal evidence that supplies it.
    fn checkpoint_version(&self) -> Option<Version> {
        let (content, size) = self.stage.checkpoint();
        let source = if self.stage.mark.is_some() {
            "journal-mark"
        } else if self.stage.rollback.is_some() {
            "rollback"
        } else {
            "base"
        };
        Some(Version::Checkpoint(source, content?, size))
    }

    /// Applies a record and tracks writes whose surviving bytes lack a check.
    /// `kept` holds the parts of earlier writes that the record leaves.
    fn fold(
        &mut self,
        seq: u64,
        record: &Record,
        kept: impl IntoIterator<Item = (u64, u64)>,
    ) -> Result<(), OverlayError> {
        let replaced = replaced_range(record)?;
        if let Some((start, end)) = replaced {
            if self.unchecked.current.is_some() {
                self.unchecked.push((start, end), false);
            }
            for range in kept {
                self.unchecked.push(range, true);
            }
            self.last_payload = Some(seq);
        }
        match record {
            Record::FileSynced { synced_size, .. } => {
                let current = self.unchecked.current;
                if current.is_some() {
                    self.unchecked.push((*synced_size, u64::MAX), false);
                    self.unchecked.synced = self.unchecked.current;
                    self.unchecked.current = current;
                } else {
                    self.unchecked.synced = None;
                }
            }
            Record::StageRollback {
                anchor,
                discarded_bytes,
                ..
            } => {
                let published = (self.stage.base, self.stage.base_size);
                // Synced content holds the bytes that were unchecked at its sync.
                self.unchecked.current = match anchor {
                    Some(anchor) if (Some(anchor.content), anchor.size) != published => {
                        self.unchecked.synced
                    }
                    _ => None,
                };
                self.zeros.0.clear();
                self.rolled_back |= *discarded_bytes > 0;
                self.last_payload = Some(seq);
            }
            Record::WriteExtent { .. } => {
                if let Some(range) = replaced {
                    self.zeros.replace(range, false);
                }
            }
            _ => {}
        }
        let prior_size = self.stage.size;
        self.stage.fold(record)?;
        // Stage produces at most one new zero range per record here. Keep
        // the accumulated ranges ordered without changing the writer's fold.
        for range in self.stage.zeros.drain(..) {
            self.zeros.replace(range, true);
        }
        self.replay.note_size(record, self.stage.size, prior_size);
        Ok(())
    }

    /// Finish the range indexes once, after the last journal record.
    fn finish(&mut self) {
        self.stage.zeros = std::mem::take(&mut self.zeros.0).into_iter().collect();
        self.unverified = std::mem::take(&mut self.unchecked).any();
    }
}

/// Ordered, disjoint half-open byte ranges.
#[derive(Default)]
struct ByteRanges(BTreeMap<u64, u64>);

impl ByteRanges {
    /// Set or clear only the intersecting bytes, keeping both outside edges.
    fn replace(&mut self, (start, end): (u64, u64), present: bool) {
        let first = self.0.range(..start).next_back().map_or(start, |(&a, _)| a);
        let (mut left, mut right) = (None, None);
        for (a, b) in self.0.extract_if(first..end, |_, b| {
            #[cfg(test)]
            super::work::range_visit();
            *b > start
        }) {
            if a < start {
                left = Some((a, start));
            }
            if b > end {
                right = Some((end, b));
            }
        }
        self.0.extend(left.into_iter().chain(right));
        if present {
            self.0.insert(start, end);
        }
    }
}

/// Edits of unchecked ranges, with links to the state a rollback restores.
/// Only the final lineage needs to be applied.
#[derive(Default)]
struct Unchecked {
    edits: Vec<UncheckedEdit>,
    current: Option<usize>,
    synced: Option<usize>,
}

struct UncheckedEdit {
    previous: Option<usize>,
    range: (u64, u64),
    present: bool,
}

impl Unchecked {
    fn push(&mut self, range: (u64, u64), present: bool) {
        self.edits.push(UncheckedEdit {
            previous: self.current.replace(self.edits.len()),
            range,
            present,
        });
    }

    /// Whether any bytes from a retired write survive without a later check.
    fn any(self) -> bool {
        let mut lineage = Vec::new();
        let mut edit = self.current;
        while let Some(item) = edit.and_then(|i| self.edits.get(i)) {
            lineage.push(item);
            edit = item.previous;
        }
        let mut ranges = ByteRanges::default();
        for item in lineage.into_iter().rev() {
            ranges.replace(item.range, item.present);
        }
        !ranges.0.is_empty()
    }
}

/// The local work a journal records, folded without its published base.
pub(crate) struct LocalJournal {
    pub(crate) scan: codec::JournalScan,
    /// The highest generation the writer may have used.
    ceiling: u64,
    pub(crate) stages: BTreeMap<u64, JournalStage>,
    cut_stage: Option<u64>,
    /// The number of rows that [`history`] gives.
    pub(crate) history_count: u64,
    names: PathQueries<Named>,
    base_parents: PathParents,
}

#[derive(Default)]
struct Fold {
    stages: BTreeMap<u64, JournalStage>,
    operations: OperationScan,
    /// Whether to render history rows and skip stage content and base paths.
    names_only: bool,
    /// The entries that the records name, with what is known about each.
    names: PathQueries<Named>,
    base_paths: Vec<BasePathEffect>,
}

/// The journal effects that can change an edited stage's published path.
enum BasePathEffect {
    Bind(u64, Vec<Name>),
    Move { from: Vec<Name>, to: Vec<Name> },
}

type PathParents = Vec<Option<(usize, Name)>>;

/// Paths indexed by component so a move can relink a whole subtree.
struct PathQueries<T> {
    nodes: Vec<QueryNode<T>>,
    // Unlinked slots are empty and can be used by the next insertion.
    free: Vec<usize>,
    // Forward replay needs to read a stage's path.
    // Backward replay only walks down the index, so this vector is empty there.
    parents: PathParents,
}

struct QueryNode<T> {
    children: QueryChildren,
    value: Option<T>,
}

impl<T> Default for QueryNode<T> {
    fn default() -> Self {
        Self {
            children: QueryChildren::default(),
            value: None,
        }
    }
}

impl Default for PathQueries<Named> {
    fn default() -> Self {
        Self {
            parents: vec![None],
            ..Self::new()
        }
    }
}

/// Keep a single edge inline so a long chain needs no per-edge map allocation.
#[derive(Default)]
struct QueryChildren {
    first: Option<(Name, usize)>,
    rest: BTreeMap<Name, usize>,
}

impl QueryChildren {
    /// Look up an edge by name.
    fn get(&self, name: &Name) -> Option<usize> {
        self.first
            .as_ref()
            .filter(|(key, _)| key == name)
            .map(|(_, child)| *child)
            .or_else(|| self.rest.get(name).copied())
    }

    /// Insert an edge and return the previous child for that name.
    fn insert(&mut self, name: Name, child: usize) -> Option<usize> {
        match &mut self.first {
            None => {
                self.first = Some((name, child));
                None
            }
            Some((key, previous)) if *key == name => Some(std::mem::replace(previous, child)),
            Some(_) => self.rest.insert(name, child),
        }
    }

    /// Remove an edge and keep one of the remaining edges inline.
    fn remove(&mut self, name: &Name) -> Option<usize> {
        let removed = if self.first.as_ref().is_some_and(|(key, _)| key == name) {
            let first = self.first.take();
            self.first = self.rest.pop_first();
            first.map(|(_, child)| child)
        } else {
            self.rest.remove(name)
        };
        if self.rest.is_empty() {
            self.rest = BTreeMap::new();
        }
        removed
    }

    /// Count both inline and mapped edges for small-to-large merging.
    fn len(&self) -> usize {
        self.rest.len() + usize::from(self.first.is_some())
    }

    /// Visit the inline edge and the remaining edges without allocating.
    fn iter(&self) -> impl Iterator<Item = (&Name, usize)> {
        self.first
            .iter()
            .map(|(name, child)| (name, *child))
            .chain(self.rest.iter().map(|(name, child)| (name, *child)))
    }
}

impl<T> PathQueries<T> {
    /// Start with the root of the component index.
    fn new() -> Self {
        Self {
            nodes: vec![QueryNode::default()],
            free: Vec::new(),
            parents: Vec::new(),
        }
    }

    /// Look up an existing path without adding any nodes.
    fn lookup(&self, path: &[Name]) -> Option<usize> {
        path.iter()
            .try_fold(0, |parent, name| self.nodes.get(parent)?.children.get(name))
    }

    /// Find or add the node for this path.
    fn get_or_insert_node(&mut self, path: &[Name]) -> Option<usize> {
        path.iter()
            .try_fold(0, |parent, name| self.get_or_insert_child(parent, name))
    }

    /// Find or add a child of an indexed node.
    fn get_or_insert_child(&mut self, parent: usize, name: &Name) -> Option<usize> {
        if let Some(child) = self.nodes.get(parent)?.children.get(name) {
            return Some(child);
        }
        let child = if let Some(child) = self.free.pop() {
            child
        } else {
            let child = self.nodes.len();
            self.nodes.push(QueryNode::default());
            if !self.parents.is_empty() {
                self.parents.push(None);
            }
            child
        };
        self.attach(parent, name, child).ok()?;
        Some(child)
    }

    /// Attach a subtree and return any previous edge with the same name.
    fn attach(
        &mut self,
        parent: usize,
        name: &Name,
        child: usize,
    ) -> Result<Option<usize>, OverlayError> {
        let parent_node = self.nodes.get_mut(parent).ok_or_else(missing_stage)?;
        if let Some(link) = self.parents.get_mut(child) {
            *link = Some((parent, name.clone()));
        }
        Ok(parent_node.children.insert(name.clone(), child))
    }

    /// Unlink a subtree and prune its newly empty ancestors.
    fn detach(&mut self, path: &[Name]) -> Option<usize> {
        let (name, parent) = path.split_last()?;
        let parent_node = self.lookup(parent)?;
        let child = self.nodes.get_mut(parent_node)?.children.remove(name)?;
        if let Some(link) = self.parents.get_mut(child) {
            *link = None;
        }
        self.prune(parent);
        Some(child)
    }

    /// Reclaim empty nodes along the path back to the root.
    fn prune(&mut self, path: &[Name]) {
        let mut ancestors = Vec::with_capacity(path.len());
        let mut node = 0;
        for name in path {
            let Some(child) = self
                .nodes
                .get(node)
                .and_then(|entry| entry.children.get(name))
            else {
                return;
            };
            ancestors.push((node, name, child));
            node = child;
        }
        for (parent, name, child) in ancestors.into_iter().rev() {
            let Some(entry) = self.nodes.get(child) else {
                break;
            };
            if entry.value.is_some() || entry.children.first.is_some() {
                break;
            }
            let Some(entry) = self.nodes.get_mut(parent) else {
                break;
            };
            entry.children.remove(name);
            if let Some(link) = self.parents.get_mut(child) {
                *link = None;
            }
            self.free.push(child);
        }
    }
}

impl PathQueries<Named> {
    /// Encode the current path if its parent fits the journal limits.
    fn path(&self, node: usize) -> Option<String> {
        listed_path(&self.parents, node)
    }

    /// Index a name and infer that its ancestors exist as directories.
    fn get_or_insert_name(&mut self, path: &[Name]) -> Result<(usize, Named), OverlayError> {
        let (leaf, prefix) = path.split_last().ok_or_else(missing_stage)?;
        let mut parent = 0;
        let mut complete = false;
        for name in prefix {
            let child = self
                .get_or_insert_child(parent, name)
                .ok_or_else(missing_stage)?;
            let entry = self.nodes.get_mut(child).ok_or_else(missing_stage)?;
            match entry.value {
                Some(Named::Dir { .. }) => {}
                Some(Named::Unknown) => entry.value = Some(Named::Dir { complete: false }),
                None if !complete => entry.value = Some(Named::Dir { complete: false }),
                _ => return Err(OverlayError::Refused("parent is not a directory")),
            }
            complete = matches!(entry.value, Some(Named::Dir { complete: true }));
            parent = child;
        }
        let node = self
            .get_or_insert_child(parent, leaf)
            .ok_or_else(missing_stage)?;
        let entry = self.nodes.get(node).ok_or_else(missing_stage)?;
        let named = entry.value.unwrap_or(if complete {
            Named::Absent
        } else {
            Named::Unseen
        });
        Ok((node, named))
    }

    /// Check for a child the journal establishes is present.
    fn has_children(&self, node: usize) -> Result<bool, OverlayError> {
        let children = &self.nodes.get(node).ok_or_else(missing_stage)?.children;
        Ok(children.iter().any(|(_, child)| {
            self.nodes.get(child).is_some_and(|entry| {
                entry
                    .value
                    .is_some_and(|name| !matches!(name, Named::Absent))
            })
        }))
    }

    /// Clear an empty entry and recycle any remembered absent children.
    /// The caller has checked that no child is present.
    fn clear(&mut self, node: usize) -> Result<(), OverlayError> {
        let entry = self.nodes.get_mut(node).ok_or_else(missing_stage)?;
        entry.value = None;
        let children = std::mem::take(&mut entry.children);
        for (_, child) in children.first.into_iter().chain(children.rest) {
            *self.nodes.get_mut(child).ok_or_else(missing_stage)? = QueryNode::default();
            *self.parents.get_mut(child).ok_or_else(missing_stage)? = None;
            self.free.push(child);
        }
        Ok(())
    }

    /// Remember removal where the published directory can have unseen children.
    fn mark_absent(&mut self, path: &[Name]) -> Result<(), OverlayError> {
        let (_, parent) = path.split_last().ok_or_else(missing_stage)?;
        let parent = self.lookup(parent).ok_or_else(missing_stage)?;
        let complete = matches!(
            self.nodes.get(parent).ok_or_else(missing_stage)?.value,
            Some(Named::Dir { complete: true })
        );
        if complete {
            self.prune(path);
        } else {
            let node = self.get_or_insert_node(path).ok_or_else(missing_stage)?;
            self.nodes.get_mut(node).ok_or_else(missing_stage)?.value = Some(Named::Absent);
        }
        Ok(())
    }
}

/// Encode a path only when its parent fits the journal limits.
fn listed_path(parents: &[Option<(usize, Name)>], node: usize) -> Option<String> {
    let (parent, leaf) = parents.get(node)?.as_ref()?;
    let mut parent = *parent;
    let mut names = vec![leaf.as_bytes()];
    let mut bytes = 0usize;
    while let Some((ancestor, name)) = parents.get(parent)?.as_ref() {
        bytes = bytes.saturating_add(name.as_bytes().len());
        if names.len() > PATH_DEPTH_MAX || bytes > PATH_BYTES_MAX {
            return None;
        }
        names.push(name.as_bytes());
        parent = *ancestor;
    }
    Some(field(names.into_iter().rev()))
}

impl PathQueries<Vec<u64>> {
    /// Retain the stage until the journal's earlier renames have been applied.
    fn bind(&mut self, stage: u64, path: &[Name]) -> Option<()> {
        let node = self.get_or_insert_node(path)?;
        self.nodes
            .get_mut(node)?
            .value
            .get_or_insert_with(Vec::new)
            .push(stage);
        Some(())
    }

    /// Apply an inverse rename to a shared subtree without expanding its paths.
    /// A later inverse move can shorten paths again. Bounds are checked when listing them.
    fn undo_move(&mut self, from: &[Name], to: &[Name]) -> Option<()> {
        let (from_name, from_parent) = from.split_last()?;
        let Some(moved) = self.detach(to) else {
            return Some(());
        };
        let parent = self.get_or_insert_node(from_parent)?;
        if let Some(other) = self.attach(parent, from_name, moved).ok()? {
            self.merge(moved, other)?;
        }
        Some(())
    }

    /// Join queries with a common path, moving only the smaller child maps
    /// and stage lists. A shared subtree is merged only where names collide.
    fn merge(&mut self, into: usize, other: usize) -> Option<()> {
        let mut pairs = vec![(into, other)];
        while let Some((into, other)) = pairs.pop() {
            let mut removed = std::mem::take(self.nodes.get_mut(other)?);
            self.free.push(other);
            let node = self.nodes.get_mut(into)?;
            if let Some(mut stages) = removed.value {
                let into = node.value.get_or_insert_with(Vec::new);
                if into.len() < stages.len() {
                    std::mem::swap(into, &mut stages);
                }
                into.append(&mut stages);
            }
            if node.children.len() < removed.children.len() {
                std::mem::swap(&mut node.children, &mut removed.children);
            }
            for (name, child) in removed
                .children
                .first
                .into_iter()
                .chain(removed.children.rest)
            {
                if let Some(other) = node.children.insert(name, child) {
                    pairs.push((child, other));
                }
            }
        }
        Some(())
    }

    /// Assign a node to each stage and retain one parent link per path edge.
    fn assign(self, stages: &mut BTreeMap<u64, JournalStage>) -> Option<PathParents> {
        let mut parents = vec![None; self.nodes.len()];
        for (parent, node) in self.nodes.into_iter().enumerate() {
            for id in node.value.into_iter().flatten() {
                stages.get_mut(&id)?.base_node = Some(parent);
            }
            for (name, child) in node.children.first.into_iter().chain(node.children.rest) {
                *parents.get_mut(child)? = Some((parent, name));
            }
        }
        Some(parents)
    }
}

/// What the journal establishes about a name, without the published tree.
#[derive(Clone, Copy)]
enum Named {
    /// The published tree could supply this name.
    Unseen,
    Absent,
    /// A move established the name without establishing its type.
    Unknown,
    NonDir,
    Stage(u64),
    /// A published file without a stage whose mode was set.
    Exec(bool),
    /// A created directory has no unseen children. A published one may.
    Dir {
        complete: bool,
    },
    Symlink,
}

impl Named {
    /// The directory class used when replacing an entry.
    fn is_dir(self) -> Option<bool> {
        match self {
            Self::Dir { .. } => Some(true),
            Self::Stage(_) | Self::Exec(_) | Self::Symlink | Self::NonDir => Some(false),
            Self::Unseen | Self::Absent | Self::Unknown => None,
        }
    }

    fn stage_id(self) -> Option<u64> {
        match self {
            Self::Stage(id) => Some(id),
            _ => None,
        }
    }
}

/// The fields of a history row after its sequence number and kind: a stage id
/// and path, a second stage id with the second path or link target, details.
type Row = (
    &'static str,
    Option<u64>,
    String,
    Option<u64>,
    String,
    String,
);

fn none() -> String {
    "-".to_owned()
}

const fn exec_word(exec: bool) -> &'static str {
    if exec { "exec" } else { "plain" }
}

/// Formats a stage ID as 16 hexadecimal digits or a dash when absent.
pub(crate) fn id_field(id: Option<u64>) -> String {
    id.map_or_else(none, |id| format!("{id:016x}"))
}

/// Encode a path for a field in which a lone `-` means that there is none.
fn field<'a>(names: impl Iterator<Item = &'a [u8]>) -> String {
    let encoded = crate::recovery::encoded_path(names);
    if encoded == "-" {
        "%2D".to_owned()
    } else {
        encoded
    }
}

fn path_field(path: &[Name]) -> String {
    field(path.iter().map(Name::as_bytes))
}

fn missing_stage() -> OverlayError {
    OverlayError::Refused("stage missing")
}

impl Fold {
    /// Name a new stage and retain the bind path if it needs resolving.
    fn bind(
        &mut self,
        id: u64,
        mut stage: Stage,
        origin: &'static str,
        exec: Option<bool>,
    ) -> Result<(), OverlayError> {
        let path = stage.path.take();
        let mut exec = exec;
        let path_node = if let Some(path) = &path {
            let (node, named) = self.names.get_or_insert_name(path)?;
            if origin == "edited" {
                match named {
                    Named::Unseen | Named::Unknown | Named::NonDir => {}
                    Named::Exec(mode) => exec = Some(mode),
                    _ => return Err(OverlayError::Refused("bind base content")),
                }
            } else if !matches!(named, Named::Unseen | Named::Absent) {
                return Err(OverlayError::Refused("create destination exists"));
            }
            self.names
                .nodes
                .get_mut(node)
                .ok_or_else(missing_stage)?
                .value = Some(Named::Stage(id));
            Some(node)
        } else {
            None
        };
        if let Some(path) = path.filter(|_| origin == "edited" && !self.names_only) {
            self.base_paths.push(BasePathEffect::Bind(id, path));
        }
        let mut replay = StageReplay::default();
        replay.size_peak = stage.size;
        self.stages.insert(
            id,
            JournalStage {
                stage,
                path_node,
                replay,
                origin,
                base_node: None,
                exec,
                last_payload: None,
                zeros: ByteRanges::default(),
                unchecked: Unchecked::default(),
                unverified: false,
                rolled_back: false,
            },
        );
        Ok(())
    }

    /// Follow each bind's earlier renames in reverse. Queries that share a
    /// destination prefix follow the rename together, with the suffix intact.
    fn resolve_base_paths(&mut self) -> Result<PathParents, OverlayError> {
        if self.base_paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut queries = PathQueries::new();
        for effect in self.base_paths.drain(..).rev() {
            match effect {
                BasePathEffect::Bind(id, path) => queries.bind(id, &path),
                BasePathEffect::Move { from, to } => queries.undo_move(&from, &to),
            }
            .ok_or_else(missing_stage)?;
        }
        queries.assign(&mut self.stages).ok_or_else(missing_stage)
    }

    /// Clear a name and its stage link without recording a removal.
    fn detach(&mut self, node: usize, named: Named) -> Result<(), OverlayError> {
        self.names.clear(node)?;
        if let Some(id) = named.stage_id() {
            self.stages
                .get_mut(&id)
                .ok_or_else(missing_stage)?
                .path_node = None;
        }
        Ok(())
    }

    /// Check both names, then relink the source subtree.
    fn rename(&mut self, from: &[Name], to: &[Name], replace: bool) -> Result<Row, OverlayError> {
        if to.starts_with(from) {
            return Err(OverlayError::Refused("move cycle or identity"));
        }
        let (source_node, source) = self.names.get_or_insert_name(from)?;
        if matches!(source, Named::Absent) {
            return Err(OverlayError::Refused("move source missing"));
        }
        // Establish the source before inferring the destination's parents.
        self.names
            .nodes
            .get_mut(source_node)
            .ok_or_else(missing_stage)?
            .value = Some(if matches!(source, Named::Unseen) {
            Named::Unknown
        } else {
            source
        });
        let (target_node, target) = self.names.get_or_insert_name(to)?;
        if replace {
            if matches!(target, Named::Absent) {
                return Err(OverlayError::Refused("replace destination missing"));
            }
            if self.names.has_children(target_node)?
                || matches!((source.is_dir(), target.is_dir()), (Some(a), Some(b)) if a != b)
            {
                return Err(OverlayError::Refused("replace destination refused"));
            }
            if source.is_dir().is_none() {
                let entry = self
                    .names
                    .nodes
                    .get_mut(source_node)
                    .ok_or_else(missing_stage)?;
                match target.is_dir() {
                    Some(true) => entry.value = Some(Named::Dir { complete: false }),
                    Some(false) => entry.value = Some(Named::NonDir),
                    None => {}
                }
            }
        } else if !matches!(target, Named::Unseen | Named::Absent) {
            return Err(OverlayError::Refused("replace destination refused"));
        }
        self.detach(target_node, target)?;
        let moved = self.names.detach(from).ok_or_else(missing_stage)?;
        let (name, parent) = to.split_last().ok_or_else(missing_stage)?;
        let parent = self.names.lookup(parent).ok_or_else(missing_stage)?;
        if let Some(old) = self.names.attach(parent, name, moved)? {
            *self.names.parents.get_mut(old).ok_or_else(missing_stage)? = None;
            self.names.free.push(old);
        }
        self.names.mark_absent(from)?;
        let kind = if replace { "replace" } else { "move" };
        Ok((
            kind,
            source.stage_id(),
            path_field(from),
            target.stage_id(),
            path_field(to),
            none(),
        ))
    }

    /// Add a created name and return its history fields.
    fn create(&mut self, path: Vec<Name>, kind: &CreateKind) -> Result<Row, OverlayError> {
        let shown = path_field(&path);
        let (kind, description, target) = match kind {
            CreateKind::File { exec, stage_id } => {
                let stage = Stage::new(0, Some(path), 0, None);
                self.bind(*stage_id, stage, "new", Some(*exec))?;
                return Ok((
                    "create",
                    Some(*stage_id),
                    shown,
                    None,
                    none(),
                    exec_word(*exec).to_owned(),
                ));
            }
            CreateKind::Dir => (Named::Dir { complete: true }, "dir", none()),
            CreateKind::Symlink { target } => (
                Named::Symlink,
                "symlink",
                field(std::iter::once(target.as_bytes())),
            ),
        };
        let (node, named) = self.names.get_or_insert_name(&path)?;
        if !matches!(named, Named::Unseen | Named::Absent) {
            return Err(OverlayError::Refused("create destination exists"));
        }
        self.names
            .nodes
            .get_mut(node)
            .ok_or_else(missing_stage)?
            .value = Some(kind);
        Ok(("create", None, shown, None, target, description.to_owned()))
    }

    /// Move a name or replace a destination and return the history fields.
    fn move_row(
        &mut self,
        from: Vec<Name>,
        to: Vec<Name>,
        replace: bool,
    ) -> Result<Row, OverlayError> {
        let row = self.rename(&from, &to, replace)?;
        if !self.names_only {
            self.base_paths.push(BasePathEffect::Move { from, to });
        }
        Ok(row)
    }

    /// Remove a name, checking its known kind, stage and children.
    fn delete(&mut self, path: &[Name], kind: &DeleteKind) -> Result<Row, OverlayError> {
        let (node, named) = self.names.get_or_insert_name(path)?;
        let (label, recorded) = match kind {
            DeleteKind::File { stage_id } => ("file", *stage_id),
            DeleteKind::Dir => ("dir", None),
            DeleteKind::Symlink => ("symlink", None),
        };
        let id = named.stage_id();
        let kind_matches = match named {
            Named::Stage(_) | Named::Exec(_) => matches!(kind, DeleteKind::File { .. }),
            Named::Dir { .. } => matches!(kind, DeleteKind::Dir),
            Named::Symlink => matches!(kind, DeleteKind::Symlink),
            Named::NonDir => !matches!(kind, DeleteKind::Dir),
            Named::Absent => false,
            Named::Unknown | Named::Unseen => true,
        };
        if !kind_matches || id != recorded || self.names.has_children(node)? {
            return Err(OverlayError::Refused("delete type/stage/nonempty refused"));
        }
        self.detach(node, named)?;
        self.names.mark_absent(path)?;
        Ok((
            "delete",
            id,
            path_field(path),
            None,
            none(),
            label.to_owned(),
        ))
    }

    /// Record a file mode for a stage or for a later bind.
    fn set_exec(&mut self, path: &[Name], exec: bool) -> Result<Row, OverlayError> {
        let (node, named) = self.names.get_or_insert_name(path)?;
        let id = named.stage_id();
        match named {
            Named::Stage(id) => {
                self.stages.get_mut(&id).ok_or_else(missing_stage)?.exec = Some(exec);
            }
            Named::Unseen | Named::Unknown | Named::NonDir | Named::Exec(_) => {
                self.names
                    .nodes
                    .get_mut(node)
                    .ok_or_else(missing_stage)?
                    .value = Some(Named::Exec(exec));
            }
            Named::Dir { .. } | Named::Symlink | Named::Absent => {
                return Err(OverlayError::Refused("setattr type refused"));
            }
        }
        Ok((
            "chmod",
            id,
            path_field(path),
            None,
            none(),
            exec_word(exec).to_owned(),
        ))
    }

    /// Bind a stage to published bytes and return the history fields.
    fn bind_published(
        &mut self,
        id: u64,
        path: Vec<Name>,
        cause: BindCause,
        size: u64,
        content: GrainId,
    ) -> Result<Row, OverlayError> {
        let shown = path_field(&path);
        let stage = Stage::new(0, Some(path), size, Some(content));
        self.bind(id, stage, "edited", None)?;
        let cause = match cause {
            BindCause::CopyUp => "copy-up",
            BindCause::Rebind => "rebind",
        };
        Ok(("bind", Some(id), shown, None, none(), cause.to_owned()))
    }

    /// Rebind an issued stage to its anchor and return the history fields.
    fn recreate(
        &mut self,
        id: u64,
        path: Option<Vec<Name>>,
        exec: bool,
        anchor: Option<codec::RecreateAnchor>,
    ) -> Result<Row, OverlayError> {
        let (base, size) = anchor.map_or((None, 0), |a| (Some(a.content), a.size));
        let shown = path.as_deref().map_or_else(none, path_field);
        // The journal does not establish the mode of a detached stage.
        let exec = path.as_ref().map(|_| exec);
        let stage = Stage::new(0, path, size, base);
        self.bind(id, stage, "recreated", exec)?;
        let stage = self.stages.get(&id).ok_or_else(missing_stage)?;
        Ok((
            "recreate",
            Some(id),
            shown,
            None,
            none(),
            stage.exec().to_owned(),
        ))
    }

    /// Apply a payload record when rebuilding stages and render sync or rollback history.
    fn payload_row(
        &mut self,
        seq: u64,
        stage_id: u64,
        record: &Record,
        started: bool,
    ) -> Result<Option<Row>, OverlayError> {
        let stage = self.stages.get_mut(&stage_id).ok_or_else(missing_stage)?;
        if !self.names_only {
            let kept = self.operations.open.iter().filter(|_| started);
            stage.fold(
                seq,
                record,
                kept.flat_map(|open| open.missing.iter().copied()),
            )?;
        }
        let (kind, details) = match record {
            Record::FileSynced {
                synced_size,
                content,
                generation,
                ..
            } => (
                "sync",
                format!("generation={generation},size={synced_size},content={content}"),
            ),
            Record::StageRollback {
                old_size,
                discarded_bytes,
                ..
            } => (
                "rollback",
                format!("old-size={old_size},discarded={discarded_bytes}"),
            ),
            _ => return Ok(None),
        };
        let path = if self.names_only {
            stage
                .path_node
                .and_then(|node| self.names.path(node))
                .unwrap_or_else(none)
        } else {
            none()
        };
        Ok(Some((kind, Some(stage_id), path, None, none(), details)))
    }

    /// Fold a record and return its history row, unless it has none.
    fn fold(&mut self, seq: u64, record: &Record) -> Result<Option<String>, OverlayError> {
        let started = !self.names_only
            && self
                .operations
                .observe(record, |id| self.stages.get(&id).map(|stage| &stage.stage))?;
        let row: Row = match record {
            Record::Create { at, kind } => self.create(state::path(at), kind)?,
            Record::RecreateFile {
                at,
                exec,
                stage_id,
                anchor,
            } => self.recreate(*stage_id, at.as_ref().map(state::path), *exec, *anchor)?,
            Record::StageBind {
                at,
                cause,
                stage_id,
                staged_size,
                base_content,
            } => self.bind_published(
                *stage_id,
                state::path(at),
                *cause,
                *staged_size,
                *base_content,
            )?,
            Record::Move { from, to } | Record::Replace { from, to } => self.move_row(
                state::path(from),
                state::path(to),
                matches!(record, Record::Replace { .. }),
            )?,
            Record::Delete { at, kind } => self.delete(&state::path(at), kind)?,
            Record::SetattrExec { at, exec } => self.set_exec(&state::path(at), *exec)?,
            Record::WriteExtent { stage_id, .. }
            | Record::Truncate { stage_id, .. }
            | Record::StageRollback { stage_id, .. }
            | Record::FileSynced { stage_id, .. } => {
                let Some(row) = self.payload_row(seq, *stage_id, record, started)? else {
                    return Ok(None);
                };
                row
            }
            Record::CommitBoundary {
                candidate,
                through_seq,
                publication_id,
            }
            | Record::ProjectedBoundary {
                candidate,
                through_seq,
                publication_id,
                ..
            } => {
                let (kind, id) = match record {
                    Record::ProjectedBoundary { selection, .. } => {
                        ("projected-boundary", selection.map(|file| file.stage_id))
                    }
                    _ => ("boundary", None),
                };
                let details = format!(
                    "through={through_seq},publication={},candidate={candidate}",
                    hex(publication_id)
                );
                (kind, id, none(), None, none(), details)
            }
            Record::LandedCommit {
                boundary_seq,
                landed_root,
                landed_seq,
            } => {
                let details =
                    format!("boundary={boundary_seq},seq={landed_seq},root={landed_root}");
                ("landed", None, none(), None, none(), details)
            }
            Record::ResidualDisposition(choice) => {
                let mode = match choice.disposition {
                    ResidualMode::KeepLocal => "keep-local",
                    ResidualMode::KeepRemote => "keep-remote",
                };
                let details = format!(
                    "{mode},boundary={},files={}",
                    choice.boundary_seq, choice.collision_count
                );
                ("choice", None, none(), None, none(), details)
            }
            Record::CommitAttempt { .. } => ("attempt", None, none(), None, none(), none()),
            Record::CommitFence { .. } => ("fence", None, none(), None, none(), none()),
            Record::IntentRegistered { .. } => return Ok(None),
        };
        let (kind, id, path, other, to, details) = row;
        Ok(Some(format!(
            "{seq}\t{kind}\t{}\t{path}\t{}\t{to}\t{details}",
            id_field(id),
            id_field(other)
        )))
    }

    /// Look up the stage at the exact path.
    #[cfg(test)]
    fn stage_at(&self, path: &[Name]) -> Option<u64> {
        let node = self.names.lookup(path)?;
        self.names.nodes.get(node)?.value?.stage_id()
    }
}

/// A staging file and the number of bytes in it.
pub(crate) type Staged<'a> = (&'a File, u64);

type Chunk = Result<Vec<u8>, OverlayError>;

fn payload_size(staged: Option<Staged<'_>>) -> u64 {
    staged.map_or(0, |(_, length)| length.saturating_sub(HEADER))
}

/// The staged payload in bounded pieces, without its header.
pub(crate) fn payload(staged: Option<Staged<'_>>) -> impl Iterator<Item = Chunk> {
    pieces(0, payload_size(staged), BUFFER).map(move |(at, n)| read(staged, at, n))
}

/// Split a range into pieces of at most `step` bytes.
fn pieces(start: u64, end: u64, step: usize) -> impl Iterator<Item = (u64, usize)> {
    (start..end).step_by(step).map(move |at| {
        let left = usize::try_from(end - at).unwrap_or(usize::MAX);
        (at, left.min(step))
    })
}

/// Read staged bytes at a payload-relative offset, past the header.
fn read(staged: Option<Staged<'_>>, at: u64, n: usize) -> Chunk {
    let (file, _) = staged.ok_or_else(missing_stage)?;
    let mut bytes = vec![0; n];
    file.read_exact_at(&mut bytes, HEADER + at)
        .map_err(OverlayError::Io)?;
    Ok(bytes)
}

/// Fold every record of a journal and pass on its history rows one by one.
fn replay(
    bytes: &[u8],
    names_only: bool,
    mut row: impl FnMut(&str),
) -> Result<(Fold, codec::JournalScan), OverlayError> {
    let mut fold = Fold {
        names_only,
        ..Fold::default()
    };
    let mut folded = Ok(());
    let scan = codec::scan_journal_with(bytes, |seq, record| {
        if folded.is_ok() {
            folded = fold
                .fold(seq, record)
                .map(|shown| shown.iter().for_each(|shown| row(shown)));
        }
    })
    .map_err(|_| OverlayError::Refused("journal fenced"))?;
    folded?;
    Ok((fold, scan))
}

/// Give the history of a journal row by row, each as tab-separated fields. All
/// rows together can be far larger than the journal, which holds paths once.
///
/// # Errors
/// Refuses fenced journals and inconsistent stage names. Reports the rows before a torn tail.
/// Call [`LocalJournal::load`] to check the writer and fold stage contents.
pub(crate) fn history(bytes: &[u8], row: impl FnMut(&str)) -> Result<(), OverlayError> {
    replay(bytes, true, row).map(drop)
}

impl LocalJournal {
    /// Fold a journal and bind it to its writer record.
    ///
    /// # Errors
    /// Refuses a damaged journal, an impossible record and another writer.
    /// A torn end is no error: the records before it are kept.
    pub(crate) fn load(bytes: &[u8], writer: &WriterRecord) -> Result<Self, OverlayError> {
        let mut history_count = 0;
        let (mut fold, scan) = replay(bytes, false, |_| history_count += 1)?;
        scan.check_writer(writer)
            .map_err(|_| OverlayError::Refused("writer ceiling or identity"))?;
        let base_parents = fold.resolve_base_paths()?;
        for stage in fold.stages.values_mut() {
            stage.finish();
        }
        Ok(Self {
            scan,
            ceiling: writer.ceiling,
            stages: fold.stages,
            cut_stage: fold.operations.open.map(|cut| cut.stage_id),
            history_count,
            names: fold.names,
            base_parents,
        })
    }

    pub(crate) fn is_torn(&self) -> bool {
        self.scan.end != codec::JournalEnd::Clean
    }

    /// Compare one staging file, or its absence, with the journal.
    ///
    /// # Errors
    /// A staging or content read fails with an I/O error, or replay cannot
    /// interpret the stage.
    pub(crate) fn examine<'a>(
        &self,
        id: u64,
        staged: Option<Staged<'a>>,
        source: &mut LocalContent<'_>,
    ) -> Result<Examined<'a>, OverlayError> {
        let mut findings = BTreeSet::new();
        let mut mark = None;
        if let Some((file, length)) = staged {
            mark = self.header(id, file, length, &mut findings)?;
        } else {
            findings.insert(Finding::Missing);
        }
        let record = self.stages.get(&id);
        let path_node = record.and_then(|record| record.path_node);
        let path = path_node.and_then(|node| self.names.path(node));
        let base_node = record.and_then(|record| record.base_node);
        let base_path = base_node.and_then(|node| listed_path(&self.base_parents, node));
        if path.is_none() && path_node.is_some() || base_path.is_none() && base_node.is_some() {
            findings.insert(Finding::PathTooLong);
        }
        let mut stage = record.map(|record| record.stage.clone());
        let mut replay = record
            .map(|record| record.replay.clone())
            .unwrap_or_default();
        if let Some(mark) = mark {
            let used = match &mut stage {
                _ if mark.generation > self.ceiling => false,
                None => true,
                Some(stage) => match classify_header_mark(stage, mark, replay.size_peak) {
                    Ok(HeaderMark::Older) => true,
                    Ok(HeaderMark::Checkpoint) => {
                        stage.mark = Some(mark);
                        true
                    }
                    Ok(HeaderMark::Mirror) => {
                        replay.mirrored_mark = Some(mark);
                        true
                    }
                    Err(_) => false,
                },
            };
            if !used {
                findings.insert(Finding::MarkConflict);
            } else if !record.is_some_and(|record| self.acknowledges(record, mark)) {
                // A crash can lose only the receipt. The recorded writes on the
                // journal's own checkpoint then still give the file's bytes.
                let mut unexplained = BTreeSet::new();
                if let Some(record) = record {
                    compare(id, &record.stage, staged, source, true, &mut unexplained)?;
                }
                if !holds(staged, mark, source)? || !unexplained.is_empty() {
                    findings.insert(Finding::HeaderOnlyMark);
                }
            }
        }
        if let Some(record) = record {
            if record.unverified {
                findings.insert(Finding::Unverified);
            }
            if record.rolled_back {
                findings.insert(Finding::RolledBack);
            }
        } else {
            findings.insert(if id < self.scan.state.next_stage_id() {
                Finding::Unnamed
            } else {
                Finding::UnnamedNew
            });
        }
        // A header-only mark on an empty stage is checked by holds and by
        // its own alternate version. An empty replay requires no mark bytes.
        let journal_checkpoint = stage.as_ref().is_some_and(|stage| {
            record.is_some_and(|record| record.stage.checkpoint() == stage.checkpoint())
        });
        if let Some(stage) = stage.as_ref().filter(|_| staged.is_some()) {
            compare(id, stage, staged, source, journal_checkpoint, &mut findings)?;
        }
        let checkpoint = record.and_then(JournalStage::checkpoint_version);
        Ok(Examined {
            id,
            path: path.unwrap_or_else(none),
            base_path: base_path.unwrap_or_else(none),
            staged,
            anchor: stage.as_ref().and_then(|stage| replay.extent_anchor(stage)),
            stage,
            checkpoint,
            journal_checkpoint,
            mark,
            cut_operation: self.cut_stage == Some(id),
            findings,
        })
    }

    /// Whether the journal proves that it was written with `mark` in view. A
    /// receipt does so for every generation up to its own. Without one, only a
    /// mark carried from before this journal, and so not above its header, can
    /// equal the checkpoint or the base; a later one has lost its receipt.
    fn acknowledges(&self, record: &JournalStage, mark: SyncedMark) -> bool {
        let stage = &record.stage;
        match stage.mark {
            Some(receipt) => mark.generation <= receipt.generation,
            None => {
                mark.generation <= self.scan.header.receipt_generation
                    && (stage.agrees_with(mark)
                        || (stage.base, stage.base_size) == (Some(mark.content), mark.synced_size))
            }
        }
    }

    /// The mark of a header that belongs to this file. Reports what is wrong.
    fn header(
        &self,
        id: u64,
        file: &File,
        length: u64,
        findings: &mut BTreeSet<Finding>,
    ) -> Result<Option<SyncedMark>, OverlayError> {
        if length < HEADER {
            findings.insert(Finding::ShortHeader);
            return Ok(None);
        }
        let mut raw = [0; codec::STAGING_HEADER_LEN];
        file.read_exact_at(&mut raw, 0).map_err(OverlayError::Io)?;
        let Ok(header) = StagingHeader::decode(&raw) else {
            findings.insert(Finding::BadHeader);
            return Ok(None);
        };
        let bound = self.scan.classify_staging(id, &header).is_ok();
        if !bound {
            findings.insert(Finding::Misbound);
        }
        Ok(match header.mark {
            MarkState::Present(mark) if bound => Some(mark),
            MarkState::Damaged => {
                findings.insert(Finding::BadMark);
                None
            }
            _ => None,
        })
    }
}

/// Another version of a stage that the store still holds.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Version {
    /// The reconstruction from recorded extents and the checkpoint.
    Replayed,
    /// What the journal alone names as synced or published, and why.
    Checkpoint(&'static str, GrainId, u64),
    /// What the staging header names as synced.
    Mark(GrainId, u64),
}

impl Version {
    /// The suffix of its file, and the evidence that names it.
    pub(crate) const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Replayed => ("replayed", "-"),
            Self::Checkpoint(source, ..) => ("checkpoint", source),
            Self::Mark(..) => ("mark", "header-mark"),
        }
    }
}

/// A staging file compared with the journal.
pub(crate) struct Examined<'a> {
    id: u64,
    /// The encoded current path, or a dash when absent or too long to list.
    pub(crate) path: String,
    /// The encoded published path, or a dash when absent or too long to list.
    pub(crate) base_path: String,
    staged: Option<Staged<'a>>,
    /// The stage as a replay sees it, with the header mark where it uses one.
    stage: Option<Stage>,
    anchor: Option<(GrainId, u64)>,
    checkpoint: Option<Version>,
    journal_checkpoint: bool,
    mark: Option<SyncedMark>,
    /// The journal ends before this stage's operation records all its kept parts.
    pub(crate) cut_operation: bool,
    pub(crate) findings: BTreeSet<Finding>,
}

impl Examined<'_> {
    /// The versions to check beside a file that has a finding.
    pub(crate) fn versions(&self) -> Vec<Version> {
        if self.findings.is_empty() {
            return Vec::new();
        }
        let mark = self
            .mark
            .map(|mark| Version::Mark(mark.content, mark.synced_size));
        let replayed = self.stage.as_ref().map(|_| Version::Replayed);
        [replayed, self.checkpoint, mark]
            .into_iter()
            .flatten()
            .collect()
    }

    /// Streams the bytes used to check a version, in bounded pieces.
    /// A recorded write that cannot be had is refused; unreadable content gives its own error.
    pub(crate) fn chunks<'s>(
        &'s self,
        version: Version,
        source: &'s mut LocalContent<'_>,
    ) -> Box<dyn Iterator<Item = Chunk> + 's> {
        match version {
            Version::Checkpoint(_, content, size) | Version::Mark(content, size) => {
                if let Err(error) = verify_content_size(source, content, size) {
                    return Box::new(std::iter::once(Err(error)));
                }
                Box::new(
                    pieces(0, size, BUFFER)
                        .map(move |(at, n)| source.read_verified(content, at, n)),
                )
            }
            Version::Replayed => {
                let Some((stage, spans)) = self
                    .stage
                    .as_ref()
                    .and_then(|stage| stage.spans().map(|spans| (stage, spans)))
                else {
                    return Box::new(std::iter::once(Err(OverlayError::Refused("stage missing"))));
                };
                if let Err(error) = self.check_replay(stage, &spans, source) {
                    return Box::new(std::iter::once(Err(error)));
                }
                Box::new(
                    spans
                        .into_iter()
                        .flat_map(move |(start, end, span)| {
                            let step = match span {
                                Span::Write(_) => usize::MAX,
                                Span::Checkpoint(_) | Span::Zero => BUFFER,
                            };
                            pieces(start, end, step).map(move |piece| (span, piece))
                        })
                        .map(move |(span, (at, n))| self.replayed(span, at, n, source)),
                )
            }
        }
    }

    /// Check the zero budget, writes and checkpoint before streaming the replay.
    fn check_replay(
        &self,
        stage: &Stage,
        spans: &[(u64, u64, Span<'_>)],
        source: &mut LocalContent<'_>,
    ) -> Result<(), OverlayError> {
        let zeros: u64 = spans
            .iter()
            .filter(|(_, _, span)| matches!(span, Span::Zero))
            .map(|(start, end, _)| end.saturating_sub(*start))
            .fold(0, u64::saturating_add);
        if zeros > MAX_REBUILD_ZERO_BYTES {
            return Err(OverlayError::Refused("too large to rebuild"));
        }
        let short = spans
            .iter()
            .rev()
            .find_map(|&(_, end, span)| matches!(span, Span::Write(_)).then_some(end))
            .filter(|&end| end > payload_size(self.staged));
        if let Some(end) = short
            && let Some((content, size)) = self.anchor
            && end <= size
        {
            verify_content_size(source, content, size)?;
        }
        // The last write has the greatest end offset. Check it first so an
        // absent or too-short anchor refuses before any other write is read.
        for &(start, end, span) in spans.iter().rev() {
            if matches!(span, Span::Write(_)) {
                self.replayed(span, start, usize_bound(end.saturating_sub(start))?, source)?;
            }
        }
        check_replay_checkpoint(stage, spans, stage.size, source, self.journal_checkpoint)
    }

    /// Rebuilds a span, checking write bytes from staging or from an anchor if staging is short.
    fn replayed(&self, span: Span<'_>, at: u64, n: usize, source: &mut LocalContent<'_>) -> Chunk {
        let Span::Write(Record::WriteExtent { check, .. }) = span else {
            return filled(span, at, n, source);
        };
        let end = at.saturating_add(n as u64);
        if end > payload_size(self.staged) {
            let mut read = |content, at, n| source.read_verified(content, at, n);
            return anchored_extent(self.id, self.anchor, (at, end), check, &mut read)?
                .map_err(LiveExtentFailure::error);
        }
        let bytes = read(self.staged, at, n)?;
        if codec::extent_check(self.id, at, &bytes) == *check {
            Ok(bytes)
        } else {
            Err(LiveExtentFailure::Mismatch.error())
        }
    }
}

/// Verify the stored file payload and its exact declared size.
fn verify_content_size(
    source: &mut LocalContent<'_>,
    content: GrainId,
    size: u64,
) -> Result<(), OverlayError> {
    let (declared, grains) = source.payload(content)?;
    if declared != size
        || (size == 0 && !matches!(grains.as_ref(), FileGrains::Inline(refs) if refs.is_empty()))
    {
        return Err(OverlayError::ContentCorrupt);
    }
    Ok(())
}

/// Check the checkpoint description if replay uses it within the requested length.
fn check_replay_checkpoint(
    stage: &Stage,
    spans: &[(u64, u64, Span<'_>)],
    length: u64,
    source: &mut LocalContent<'_>,
    journal_checkpoint: bool,
) -> Result<(), OverlayError> {
    let (content, size) = stage.checkpoint();
    if let Some(content) = content
        && ((journal_checkpoint && size == 0 && stage.size == 0)
            || spans
                .iter()
                .any(|(start, _, span)| *start < length && matches!(span, Span::Checkpoint(_))))
    {
        verify_content_size(source, content, size)?;
    }
    Ok(())
}

/// Check whether staging holds exactly the synced bytes, propagating I/O errors.
fn holds(
    staged: Option<Staged<'_>>,
    mark: SyncedMark,
    source: &mut LocalContent<'_>,
) -> Result<bool, OverlayError> {
    if mark.synced_size != payload_size(staged) {
        return Ok(false);
    }
    let matches = verify_content_size(source, mark.content, mark.synced_size).and_then(|()| {
        for (at, n) in pieces(0, mark.synced_size, BUFFER) {
            if read(staged, at, n)? != source.read_verified(mark.content, at, n)? {
                return Ok(false);
            }
        }
        Ok(true)
    });
    match matches {
        Err(OverlayError::ContentUnavailable | OverlayError::ContentCorrupt) => Ok(false),
        result => result,
    }
}

/// Compare the staged bytes with every recorded write and every gap.
fn compare(
    id: u64,
    stage: &Stage,
    staged: Option<Staged<'_>>,
    source: &mut LocalContent<'_>,
    journal_checkpoint: bool,
    findings: &mut BTreeSet<Finding>,
) -> Result<(), OverlayError> {
    let length = payload_size(staged);
    if length != stage.size {
        findings.insert(Finding::Length);
    }
    let spans = stage.spans().ok_or_else(missing_stage)?;
    let checkpoint_ok =
        match check_replay_checkpoint(stage, &spans, length, source, journal_checkpoint) {
            Ok(()) => true,
            Err(OverlayError::ContentUnavailable | OverlayError::ContentCorrupt) => {
                findings.insert(Finding::NoCheckpoint);
                false
            }
            Err(error) => return Err(error),
        };
    for (start, end, span) in spans {
        if let Span::Write(Record::WriteExtent { check, .. }) = span {
            // The journal bounds a write to `EXTENT_LEN_MAX`, so one buffer holds it.
            if end > length {
                findings.insert(Finding::WriteShort);
            } else if codec::extent_check(
                id,
                start,
                &read(staged, start, usize_bound(end - start)?)?,
            ) != *check
            {
                findings.insert(Finding::WriteMismatch);
            }
            continue;
        }
        if !checkpoint_ok && matches!(span, Span::Checkpoint(_)) {
            continue;
        }
        for (at, n) in pieces(start, end.min(length), BUFFER) {
            let bytes = read(staged, at, n)?;
            match filled(span, at, n, source) {
                Ok(expected) if expected == bytes => {}
                Ok(_) => {
                    findings.insert(Finding::Gap);
                }
                Err(OverlayError::ContentUnavailable | OverlayError::ContentCorrupt) => {
                    findings.insert(Finding::NoCheckpoint);
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// The bytes a replay puts in a gap.
fn filled(span: Span<'_>, at: u64, n: usize, source: &mut LocalContent<'_>) -> Chunk {
    match span {
        Span::Checkpoint(content) => source.read_verified(content, at, n),
        Span::Zero => Ok(vec![0; n]),
        Span::Write(_) => Err(OverlayError::Refused("not extent")),
    }
}

#[cfg(test)]
mod tests;
