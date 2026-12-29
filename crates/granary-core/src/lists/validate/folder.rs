// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Structural proof of one folder list.

use crate::encoding::record::RecordOperation;
use crate::hash::GrainId;
use crate::lists::MAX_HEIGHT;
use crate::lists::build::folder::{entry_width, folder_limits};
use crate::lists::build::{PartLimits, UpperFormat};
use crate::lists::cut::folder_raw_end;
use crate::lists::fetch::{ListReadError, child_root, fetch_folder_part};
use crate::lists::folder::{
    FolderContent, FolderPart, FolderProfile, FolderRoot, check_name_order, invalid,
};
use crate::manifest::Name;

use super::{Cuts, ListKind, ListValidationError};

/// Proof of one folder list under its selected profile and operation.
///
/// The proof covers immediate entries and their declared summaries. Nested
/// folder lists, file lists and pieces need their own verification.
#[derive(Debug)]
pub struct ValidatedFolderList {
    content: FolderContent,
    profile: FolderProfile,
    operation: RecordOperation,
}

impl ValidatedFolderList {
    /// Returns the root bound by this proof, if the list has one.
    pub(in crate::lists) fn root(&self) -> Option<FolderRoot> {
        match self.content {
            FolderContent::Empty => None,
            FolderContent::List(root) => Some(root),
        }
    }

    /// Checks a read against the profile and operation bound by this proof.
    pub(in crate::lists) fn fetch_part<E, B: AsRef<[u8]>>(
        &self,
        root: FolderRoot,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<FolderPart, ListReadError<E>> {
        fetch_folder_part(root, self.profile, self.operation, fetch)
    }
}

/// Verifies one folder list in order, keeping one decoded part per height.
///
/// The callback receives an expected ID and a byte cap. It must bound
/// retrieval to that cap and return `None` for a missing part.
///
/// ```
/// use std::convert::Infallible;
/// use granary_core::encoding::record::RecordOperation;
/// use granary_core::lists::folder::{FolderContent, FolderProfile};
/// use granary_core::lists::{read::entries_from, validate::validate_folder};
///
/// let fetch = |_, _| Ok::<Option<&[u8]>, Infallible>(None);
/// let folder = validate_folder(FolderContent::Empty, FolderProfile::WORKING, RecordOperation::Read, fetch)?;
/// assert!(entries_from(&folder, None, fetch).next().is_none());
/// # Ok::<_, granary_core::lists::validate::ListValidationError<Infallible>>(())
/// ```
///
/// # Errors
/// Propagates source failures and refuses invalid roots, malformed or corrupt parts,
/// inconsistent child summaries, unordered names and noncanonical cuts.
pub fn validate_folder<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    content: FolderContent,
    profile: FolderProfile,
    operation: RecordOperation,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<ValidatedFolderList, ListValidationError<E>> {
    if let FolderContent::List(root) = content {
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
        .visit(root, None)?;
    }
    Ok(ValidatedFolderList {
        content,
        profile,
        operation,
    })
}

struct FolderValidator<F> {
    profile: FolderProfile,
    operation: RecordOperation,
    fetch: F,
    limits: PartLimits,
    cuts: [Cuts; MAX_HEIGHT as usize + 1],
    previous: Option<Name>,
}

impl<F, E, B> FolderValidator<F>
where
    F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    B: AsRef<[u8]>,
{
    /// Visits one part. Comparing its first row on every edge ties separators to leaf names.
    fn visit(
        &mut self,
        root: FolderRoot,
        separator: Option<&Name>,
    ) -> Result<(), ListValidationError<E>> {
        let part = fetch_folder_part(root, self.profile, self.operation, &mut self.fetch)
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
                    ListKind::Folder,
                    rows.iter()
                        .map(|row| (entry_width(row), folder_raw_end(profile, 0, &row.name))),
                )?;
                self.previous = rows.pop().map(|row| row.name);
            }
            FolderPart::Upper { height, rows } => {
                if separator.is_none() && rows.len() == 1 {
                    return Err(ListValidationError::FolderRedundantRoot);
                }
                cuts.validate(
                    height,
                    &self.limits,
                    ListKind::Folder,
                    rows.iter()
                        .map(|row| (profile.row_width(row), profile.raw_end(height, row))),
                )?;
                for child in &rows {
                    let reference = child_root(root, child).map_err(ListValidationError::Read)?;
                    self.visit(reference, Some(&child.first_name))?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
