// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Reference traversal that checks each whole list before visiting its subfolders.

use std::vec::IntoIter;

use super::*;
use crate::lists::MAX_HEIGHT;
use crate::lists::build::folder::{entry_width, folder_limits};
use crate::lists::build::{PartLimits, UpperFormat};
use crate::lists::cut::folder_raw_end;
use crate::lists::fetch::{child_root, fetch_folder_part};
use crate::lists::folder::{check_name_order, invalid};
use crate::lists::validate::folder::Cuts;
use crate::manifest::Name;

/// Validates whole folder lists before their subfolders under `Read`, treating
/// every piece as one byte long.
pub(super) fn validate(
    root: FolderRoot,
    profile: FolderProfile,
    parts: &Parts,
) -> Result<FolderTotals, ListValidationError<io::Error>> {
    TreeValidator {
        profile,
        operation: Read,
        fetch: fetch(profile, parts),
        piece_length: |_| Ok(1),
        folders: BTreeMap::new(),
        files: BTreeMap::new(),
    }
    .visit(root)
}

/// A folder whose own list is checked, with nested folders still to fold in.
struct FolderFrame {
    root: FolderRoot,
    children: IntoIter<FolderRoot>,
    totals: FolderTotals,
}

struct TreeValidator<F, L> {
    profile: FolderProfile,
    operation: RecordOperation,
    fetch: F,
    piece_length: L,
    // Separate maps bind kind. Each value binds ID, height and proven totals.
    folders: BTreeMap<GrainId, FolderRoot>,
    files: BTreeMap<GrainId, FileRoot>,
}

impl<F, L, E, B> TreeValidator<F, L>
where
    F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    L: FnMut(GrainId) -> Result<u64, E>,
    B: AsRef<[u8]>,
    E: std::error::Error + Send + Sync + 'static,
{
    /// Folds proven child counts into their parents in postorder.
    fn visit(&mut self, root: FolderRoot) -> Result<FolderTotals, ListValidationError<E>> {
        let mut frame = self.validate_list(root)?;
        let mut parents = Vec::new();
        loop {
            let totals = if let Some(child) = frame.children.next() {
                if let Some(proven) = self
                    .folders
                    .get(&child.id)
                    .filter(|&&proven| proven == child)
                {
                    proven.totals
                } else {
                    let next = self.validate_list(child)?;
                    parents.push(frame);
                    frame = next;
                    continue;
                }
            } else {
                let totals = frame.totals;
                if totals != frame.root.totals {
                    return Err(ListValidationError::Read(ListReadError::TotalsMismatch {
                        id: frame.root.id,
                    }));
                }
                self.folders.insert(
                    frame.root.id,
                    FolderRoot {
                        totals,
                        ..frame.root
                    },
                );
                let Some(parent) = parents.pop() else {
                    return Ok(totals);
                };
                frame = parent;
                totals
            };
            frame.totals = frame
                .totals
                .checked_add(totals)
                .map_err(ListValidationError::InvalidValue)?;
        }
    }

    /// Checks the folder list and files, retaining only nested folder references.
    fn validate_list(&mut self, root: FolderRoot) -> Result<FolderFrame, ListValidationError<E>> {
        let mut children = Vec::new();
        let mut totals = FolderTotals::default();
        let files = &mut self.files;
        let piece_length = &mut self.piece_length;
        validate_folder_with_visitor(
            root,
            self.profile,
            self.operation,
            &mut self.fetch,
            |entries, fetch| {
                for entry in entries {
                    let mut occurrence = FolderTotals {
                        name_count: 1,
                        ..FolderTotals::default()
                    };
                    match entry.kind {
                        FolderEntryKind::Folder(FolderContent::List(child)) => children.push(child),
                        FolderEntryKind::File { content, .. } => {
                            let file =
                                validate_file_occurrence(content, files, fetch, piece_length)?;
                            occurrence.byte_count = file.byte_count;
                            occurrence.piece_count = file.piece_count;
                        }
                        // The folder decoder already gated opaque entries by
                        // operation and verified that they contribute only a name.
                        FolderEntryKind::Folder(FolderContent::Empty)
                        | FolderEntryKind::Symlink(_)
                        | FolderEntryKind::Unknown { .. } => {}
                    }
                    totals = totals
                        .checked_add(occurrence)
                        .map_err(ListValidationError::InvalidValue)?;
                }
                Ok(())
            },
        )?;
        Ok(FolderFrame {
            root,
            children: children.into_iter(),
            totals,
        })
    }
}

/// Validates a nonempty folder list while visiting its leaf entries in order.
/// The visitor can use the same fetch callback to validate referenced files.
fn validate_folder_with_visitor<F, E, B>(
    root: FolderRoot,
    profile: FolderProfile,
    operation: RecordOperation,
    fetch: &mut F,
    mut visit_entries: impl FnMut(&[FolderEntry], &mut F) -> Result<(), ListValidationError<E>>,
) -> Result<(), ListValidationError<E>>
where
    F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    B: AsRef<[u8]>,
{
    root.validate().map_err(ListValidationError::InvalidValue)?;
    let limits = folder_limits(profile).map_err(ListValidationError::InvalidValue)?;
    let cuts = std::array::from_fn(|_| Cuts::new(limits.look_back));
    FolderValidator {
        profile,
        operation,
        fetch,
        limits,
        cuts,
        previous: None,
    }
    .visit(root, None, &mut visit_entries)
}

struct FolderValidator<'a, F> {
    profile: FolderProfile,
    operation: RecordOperation,
    fetch: &'a mut F,
    limits: PartLimits,
    cuts: [Cuts; MAX_HEIGHT as usize + 1],
    previous: Option<Name>,
}

impl<F, E, B> FolderValidator<'_, F>
where
    F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    B: AsRef<[u8]>,
{
    /// Visits one part. Comparing its first row on every edge ties separators to leaf names.
    fn visit(
        &mut self,
        root: FolderRoot,
        separator: Option<&Name>,
        visit_entries: &mut impl FnMut(&[FolderEntry], &mut F) -> Result<(), ListValidationError<E>>,
    ) -> Result<(), ListValidationError<E>> {
        let part = fetch_folder_part(root, self.profile, self.operation, self.fetch)
            .map_err(ListValidationError::Read)?;
        let first = match &part {
            FolderPart::Leaf(rows) => rows.first().map(|row| &row.name),
            FolderPart::Upper { rows, .. } => rows.first().map(|row| &row.first_name),
        };
        if separator.is_some() && separator != first {
            return Err(ListValidationError::SeparatorMismatch { id: root.id });
        }
        let profile = self.profile;
        let cuts = self
            .cuts
            .get_mut(usize::from(root.height))
            .ok_or_else(|| ListValidationError::InvalidValue(invalid("folder part height")))?;
        match part {
            FolderPart::Leaf(mut rows) => {
                if let Some((previous, first)) = self.previous.as_ref().zip(rows.first()) {
                    check_name_order(previous, &first.name)
                        .map_err(ListValidationError::InvalidValue)?;
                }
                cuts.validate(
                    0,
                    &self.limits,
                    rows.iter()
                        .map(|row| (entry_width(row), folder_raw_end(profile, 0, &row.name))),
                )?;
                visit_entries(&rows, self.fetch)?;
                self.previous = rows.pop().map(|row| row.name);
            }
            FolderPart::Upper { height, rows } => {
                if separator.is_none() && rows.len() == 1 {
                    return Err(ListValidationError::FolderRedundantRoot);
                }
                cuts.validate(
                    height,
                    &self.limits,
                    rows.iter()
                        .map(|row| (profile.row_width(row), profile.raw_end(height, row))),
                )?;
                for child in &rows {
                    let reference = child_root(root, child).map_err(ListValidationError::Read)?;
                    self.visit(reference, Some(&child.first_name), visit_entries)?;
                }
            }
        }
        Ok(())
    }
}
