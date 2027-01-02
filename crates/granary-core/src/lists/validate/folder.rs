// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Structural proof of one folder list.

use std::vec::IntoIter;

use crate::encoding::record::{RecordDecodeError, RecordOperation};
use crate::hash::GrainId;
use crate::lists::build::folder::{entry_width, folder_limits};
use crate::lists::build::{PartLimits, UpperFormat};
use crate::lists::cut::{NaturalEnds, folder_raw_end};
use crate::lists::fetch::{ListReadError, child_root, fetch_folder_part};
use crate::lists::folder::{
    FolderContent, FolderEntry, FolderEntryKind, FolderParents, FolderPart, FolderProfile,
    FolderRoot, check_name_order, invalid,
};
use crate::lists::{ListDecodeError, ListEncodeError};
use crate::manifest::Name;

use super::ListValidationError;

mod stretch;
pub use stretch::{FolderStretch, FolderStretchWalk};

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
    /// Binds a proved result to the same profile and operation as this proof.
    pub(super) fn with_content(&self, content: FolderContent) -> Self {
        Self {
            content,
            profile: self.profile,
            operation: self.operation,
        }
    }

    /// Returns the cut profile bound by this proof.
    pub(in crate::lists) fn profile(&self) -> FolderProfile {
        self.profile
    }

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
    mut fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<ValidatedFolderList, ListValidationError<E>> {
    if let FolderContent::List(root) = content {
        let mut walk = FolderValidator::new(root, profile, operation)?;
        while walk.next_kind(&mut fetch)?.is_some() {}
    }
    Ok(ValidatedFolderList {
        content,
        profile,
        operation,
    })
}

/// Raw-end history and occupancy of the current folder part at one height.
#[derive(Debug)]
pub(super) struct Cuts {
    ends: NaturalEnds,
    count: usize,
    bytes: usize,
    natural_end: bool,
}

impl Cuts {
    /// Starts the cut history at the virtual raw end for this height.
    pub(super) fn new(look_back: u8) -> Self {
        Self {
            ends: NaturalEnds::new(look_back),
            count: 0,
            bytes: 0,
            natural_end: false,
        }
    }

    /// Checks a part against the incoming history, leaving EOF legal at its end.
    pub(super) fn validate<E>(
        &mut self,
        height: u8,
        limits: &PartLimits,
        rows: impl Iterator<Item = (Result<usize, ListEncodeError>, bool)>,
    ) -> Result<(), ListValidationError<E>> {
        for (index, (width, raw)) in rows.enumerate() {
            let width = width.map_err(ListValidationError::InvalidValue)?;
            let cut = limits
                .cut_before(self.count, self.bytes, self.natural_end, width)
                .map_err(ListValidationError::InvalidValue)?;
            if index == 0 && self.count != 0 {
                if !cut {
                    return Err(ListValidationError::FolderUnexpectedCut { height });
                }
                self.count = 0;
                self.bytes = 0;
            } else if cut {
                return Err(ListValidationError::FolderMissingCut { height });
            }
            self.count = index
                .checked_add(1)
                .ok_or(ListValidationError::InvalidValue(ListEncodeError::RowCount))?;
            self.bytes = self
                .bytes
                .checked_add(width)
                .ok_or(ListValidationError::InvalidValue(ListEncodeError::Record(
                    RecordDecodeError::LengthOverflow,
                )))?;
            self.natural_end = self.ends.push(raw);
        }
        Ok(())
    }
}

/// Validates a folder list in order and can suspend between immediate entries.
#[derive(Debug)]
pub(super) struct FolderValidator {
    profile: FolderProfile,
    operation: RecordOperation,
    limits: PartLimits,
    cuts: Vec<Cuts>,
    previous: Option<Name>,
    initial: Option<FolderRoot>,
    upper: FolderParents,
    leaf: IntoIter<FolderEntry>,
}

impl FolderValidator {
    /// Checks the root reference and initializes its cut histories without fetching.
    pub(super) fn new<E>(
        root: FolderRoot,
        profile: FolderProfile,
        operation: RecordOperation,
    ) -> Result<Self, ListValidationError<E>> {
        root.validate().map_err(ListValidationError::InvalidValue)?;
        let limits = folder_limits(profile).map_err(ListValidationError::InvalidValue)?;
        let mut cuts = Vec::new();
        cuts.try_reserve_exact(usize::from(root.height) + 1)
            .map_err(|_| {
                ListValidationError::Read(ListReadError::Decode(
                    ListDecodeError::FolderAllocationFailed,
                ))
            })?;
        cuts.extend((0..=root.height).map(|_| Cuts::new(limits.look_back)));
        Ok(Self {
            profile,
            operation,
            limits,
            cuts,
            previous: None,
            initial: Some(root),
            upper: FolderParents::default(),
            leaf: Vec::new().into_iter(),
        })
    }

    /// Yields the next entry kind after checking its part and the path to it.
    pub(super) fn next_kind<E, B: AsRef<[u8]>>(
        &mut self,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<FolderEntryKind>, ListValidationError<E>> {
        self.next_entry(fetch, |_, _, _, _| Ok(()))
    }

    /// Advances one entry, observing new parts after their local checks.
    fn next_entry<E, B: AsRef<[u8]>>(
        &mut self,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
        mut observe: impl FnMut(
            FolderRoot,
            &FolderPart,
            bool,
            Option<&Name>,
        ) -> Result<(), ListValidationError<E>>,
    ) -> Result<Option<FolderEntryKind>, ListValidationError<E>> {
        loop {
            if let Some(entry) = self.leaf.next() {
                self.previous = Some(entry.name);
                return Ok(Some(entry.kind));
            }
            self.leaf = Vec::new().into_iter();
            let (root, separator) = if let Some(root) = self.initial.take() {
                (root, None)
            } else if let Some((parent, child)) = self.upper.next_child() {
                let root = child_root(parent, &child).map_err(ListValidationError::Read)?;
                (root, Some(child.first_name))
            } else {
                return Ok(None);
            };
            let (part, natural_end) = self.fetch_part(root, separator.as_ref(), fetch)?;
            observe(root, &part, natural_end, self.previous.as_ref())?;
            match part {
                FolderPart::Leaf(rows) => self.leaf = rows.into_iter(),
                FolderPart::Upper { rows, .. } => {
                    self.upper
                        .push(root, rows.into_iter())
                        .map_err(|error| ListValidationError::Read(ListReadError::Decode(error)))?;
                }
            }
        }
    }

    /// Counts the live rows held across suspension.
    #[cfg(test)]
    pub(super) fn retained_row_count(&self) -> usize {
        self.leaf.len() + self.upper.retained_row_count()
    }

    /// Checks a part and reports whether its last row ends a natural stretch.
    fn fetch_part<E, B: AsRef<[u8]>>(
        &mut self,
        root: FolderRoot,
        separator: Option<&Name>,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<(FolderPart, bool), ListValidationError<E>> {
        let part = fetch_folder_part(root, self.profile, self.operation, fetch)
            .map_err(ListValidationError::Read)?;
        if separator.is_some_and(|name| !part.matches_separator(name)) {
            return Err(ListValidationError::SeparatorMismatch { id: root.id });
        }
        let profile = self.profile;
        let cuts = self
            .cuts
            .get_mut(usize::from(root.height))
            .ok_or_else(|| ListValidationError::InvalidValue(invalid("folder part height")))?;
        match &part {
            FolderPart::Leaf(rows) => {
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
            }
            FolderPart::Upper { height, rows } => {
                if separator.is_none() && rows.len() == 1 {
                    return Err(ListValidationError::FolderRedundantRoot);
                }
                cuts.validate(
                    *height,
                    &self.limits,
                    rows.iter()
                        .map(|row| (profile.row_width(row), profile.raw_end(*height, row))),
                )?;
            }
        }
        Ok((part, cuts.natural_end))
    }
}

#[cfg(test)]
pub(in crate::lists) mod tests;
