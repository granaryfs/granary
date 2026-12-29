// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Whole-tree validation of folder and file occurrences.

use std::collections::BTreeMap;
use std::vec::IntoIter;

use crate::encoding::record::RecordOperation;
use crate::hash::GrainId;
use crate::lists::file::{FileContent, FileRoot, FileTotals};
use crate::lists::folder::{
    FolderContent, FolderEntryKind, FolderProfile, FolderRoot, FolderTotals,
};

use super::folder::validate_folder_with_visitor;
use super::{ListReadError, ListValidationError, validate_file};

/// Proof of a complete tree under the selected folder profile and operation.
///
/// Checked reads against this root can establish that a name is absent from
/// a particular folder in this tree. An accepted opaque entry contributes its name.
/// This proof says nothing about its contents. Permission, safe deletion
/// and the integrity of piece payload bytes require separate evidence.
#[derive(Debug)]
pub struct ValidatedTree {
    root: FolderContent,
    profile: FolderProfile,
    operation: RecordOperation,
    totals: FolderTotals,
}

impl ValidatedTree {
    /// Returns the root bound by this proof.
    #[must_use]
    pub fn root(&self) -> FolderContent {
        self.root
    }

    /// Returns the folder profile used by this proof.
    #[must_use]
    pub fn profile(&self) -> FolderProfile {
        self.profile
    }

    /// Returns the operation used by this proof.
    #[must_use]
    pub fn operation(&self) -> RecordOperation {
        self.operation
    }

    /// Returns proven descendant name, byte and piece occurrence counts.
    #[must_use]
    pub fn totals(&self) -> FolderTotals {
        self.totals
    }
}

/// Validates the root and all referenced folder and file lists.
///
/// As with [`validate_file`], the fetch callback must bound retrieval to the
/// supplied byte cap and return `None` for a missing part. The length callback
/// must supply the same authoritative exact length for each piece ID
/// throughout this call, including inline pieces. Use a stable source view
/// for the duration of validation. Complete folder subtrees and file lists
/// can be reused within the call when their root references match.
///
/// Within each valid file list the walk validates, fetch is called once per
/// distinct part and the length callback once per row of each distinct leaf
/// part. An invalid file list can ask for a part again before validation
/// refuses it. The length callback runs once for each inline file entry whose
/// length check the walk reaches.
///
/// Memory grows with distinct proven list roots and the folder path being
/// walked, including the child references collected for each folder on that
/// path. The validators retain at most one decoded part per height in each
/// list, plus summaries whose memory grows with the distinct parts of the
/// file list being validated. Folder nesting uses a heap stack.
///
/// ```
/// use std::convert::Infallible;
/// use granary_core::encoding::record::RecordOperation;
/// use granary_core::lists::folder::{FolderContent, FolderProfile, FolderTotals};
/// use granary_core::lists::validate::validate_tree;
///
/// let tree = validate_tree(
///     FolderContent::Empty, FolderProfile::WORKING, RecordOperation::Read,
///     |_, _| Ok::<Option<&[u8]>, Infallible>(None),
///     |_| unreachable!("an empty tree has no pieces"),
/// )?;
/// assert_eq!(tree.totals(), FolderTotals::default());
/// # Ok::<_, granary_core::lists::validate::ListValidationError<Infallible>>(())
/// ```
///
/// # Errors
/// Propagates source failures and refuses missing or invalid lists,
/// inconsistent totals or piece lengths, and extensions required for the
/// operation or whose totals cannot be determined.
pub fn validate_tree<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    root: FolderContent,
    profile: FolderProfile,
    operation: RecordOperation,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    piece_length: impl FnMut(GrainId) -> Result<u64, E>,
) -> Result<ValidatedTree, ListValidationError<E>> {
    let totals = match root {
        FolderContent::Empty => FolderTotals::default(),
        FolderContent::List(root) => TreeValidator {
            profile,
            operation,
            fetch,
            piece_length,
            folders: BTreeMap::new(),
            files: BTreeMap::new(),
        }
        .visit(root)?,
    };
    Ok(ValidatedTree {
        root,
        profile,
        operation,
        totals,
    })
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

/// Checks a file occurrence, reusing only a complete proof of the same list reference.
fn validate_file_occurrence<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    content: FileContent,
    files: &mut BTreeMap<GrainId, FileRoot>,
    fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    piece_length: &mut impl FnMut(GrainId) -> Result<u64, E>,
) -> Result<FileTotals, ListValidationError<E>> {
    if let FileContent::List(root) = content
        && let Some(proven) = files.get(&root.id).filter(|&&proven| proven == root)
    {
        return Ok(proven.totals);
    }
    let totals = validate_file(content, fetch, piece_length)?.totals();
    if let FileContent::List(root) = content {
        files.insert(root.id, FileRoot { totals, ..root });
    }
    Ok(totals)
}

#[cfg(test)]
mod tests;
