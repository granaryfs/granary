// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Natural stretches observed during canonical folder validation.

use crate::encoding::record::RecordOperation;
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId, GrainIdHasher, HashAlgorithm};
use crate::lists::ListEncodeError;
use crate::lists::folder::{FolderContent, FolderEntryKind, FolderPart, FolderProfile, invalid};
use crate::manifest::Name;

use super::{FolderValidator, ListValidationError};

type Result<T, E> = std::result::Result<T, ListValidationError<E>>;

const PART_IDS_LABEL: &[u8] = b"granary-folder-stretch-part-ids\0";
const MAX_PART_COUNT: u64 = (u64::MAX - PART_IDS_LABEL.len() as u64) / GRAIN_ID_BINARY_LEN as u64;

/// A complete natural stretch at one height, with inclusive immediate entry names.
#[derive(Debug)]
pub struct FolderStretch {
    height: u8,
    row_count: u64,
    first_name: Name,
    last_name: Name,
    part_count: u64,
    part_digest: GrainId,
}

impl FolderStretch {
    /// Returns the list height of this stretch.
    #[must_use]
    pub fn height(&self) -> u8 {
        self.height
    }

    /// Returns the number of rows at this stretch's height.
    #[must_use]
    pub fn row_count(&self) -> u64 {
        self.row_count
    }

    /// Returns the first immediate name covered by this stretch.
    #[must_use]
    pub fn first_name(&self) -> &Name {
        &self.first_name
    }

    /// Returns the last immediate name covered by this stretch.
    #[must_use]
    pub fn last_name(&self) -> &Name {
        &self.last_name
    }

    /// Returns the owned inclusive immediate names, in first-to-last order.
    #[must_use]
    pub fn into_endpoints(self) -> (Name, Name) {
        (self.first_name, self.last_name)
    }

    /// Tests whether two stretches under the same profile have identical canonical rows.
    ///
    /// List start and natural ends leave the same cut history. Identical
    /// rows therefore produce identical forced cuts and part bytes. At the
    /// same height, equal part counts and digests bind the same ordered,
    /// verified part IDs and hence the same rows, subject to hash collisions.
    #[must_use]
    pub fn same_rows(&self, other: &Self) -> bool {
        self.height == other.height
            && self.part_count == other.part_count
            && self.part_digest == other.part_digest
    }
}

/// Walks one folder's immediate entries and reports complete stretches at every height.
///
/// The walk checks physical parts and borders. It relies on the caller's
/// whole-tree proof for nested folders and files. It retains one decoded part
/// and cut history per height, with a running digest and count for each stretch.
#[derive(Debug)]
pub struct FolderStretchWalk {
    walk: Option<FolderValidator>,
    pending: Vec<Option<PendingStretch>>,
}

impl FolderStretchWalk {
    /// Opens a folder occurrence in its selected profile and operation without reading parts.
    ///
    /// ```
    /// use granary_core::encoding::record::RecordOperation::Decide;
    /// use granary_core::lists::{folder::{FolderContent::Empty, FolderProfile},
    ///                            validate::FolderStretchWalk};
    ///
    /// let mut walk = FolderStretchWalk::new::<std::convert::Infallible>(Empty, FolderProfile::WORKING, Decide).unwrap();
    /// let mut fetch = |_, _| Ok::<Option<&[u8]>, std::convert::Infallible>(None);
    /// assert!(walk.next_entry(&mut fetch, |_| unreachable!()).unwrap().is_none());
    /// ```
    ///
    /// # Errors
    /// Refuses an invalid root reference or insufficient space for traversal state.
    pub fn new<E>(
        content: FolderContent,
        profile: FolderProfile,
        operation: RecordOperation,
    ) -> Result<Self, E> {
        let mut pending = Vec::new();
        let walk = if let FolderContent::List(root) = content {
            let walk = FolderValidator::new(root, profile, operation)?;
            let heights = usize::from(root.height) + 1;
            pending
                .try_reserve_exact(heights)
                .map_err(allocation_failed)?;
            pending.resize_with(heights, || None);
            Some(walk)
        } else {
            None
        };
        Ok(Self { walk, pending })
    }

    /// Yields the next immediate name and kind and emits any completed stretches.
    ///
    /// Stretches arrive in name order within each height. Advance to `None` for EOF stretches.
    /// The callback must cap each retrieval and use a stable source view.
    ///
    /// # Errors
    /// Propagates source, validation, allocation and observer errors. Discard the walk on error.
    /// A stretch above the digest's part-count bound returns `InvalidValue(RowCount)`.
    pub fn next_entry<E, B: AsRef<[u8]>>(
        &mut self,
        fetch: &mut impl FnMut(GrainId, usize) -> std::result::Result<Option<B>, E>,
        mut complete: impl FnMut(FolderStretch) -> Result<(), E>,
    ) -> Result<Option<(&Name, FolderEntryKind)>, E> {
        let Some(walk) = &mut self.walk else {
            return Ok(None);
        };
        let kind = walk.next_entry(fetch, |root, part, natural_end, previous| {
            let pending = self
                .pending
                .get_mut(usize::from(root.height))
                .ok_or_else(|| ListValidationError::InvalidValue(invalid("folder part height")))?;
            if let Some(stretch) = pending.take_if(|stretch| stretch.natural_end) {
                complete(stretch.finish(root.height, previous)?)?;
            }
            let count = match part {
                FolderPart::Leaf(rows) => rows.len(),
                FolderPart::Upper { rows, .. } => rows.len(),
            };
            let stretch = if let Some(stretch) = pending {
                stretch
            } else {
                let first_name = part
                    .first_name()
                    .ok_or(ListValidationError::InvalidValue(ListEncodeError::RowCount))?
                    .try_clone()
                    .map_err(allocation_failed)?;
                let mut digest = GrainIdHasher::new(HashAlgorithm::Blake3);
                digest.update(PART_IDS_LABEL);
                pending.insert(PendingStretch {
                    first_name,
                    row_count: 0,
                    part_count: 0,
                    digest,
                    natural_end: false,
                })
            };
            stretch.push_part(root.id, count, natural_end)
        })?;
        if kind.is_none() {
            for (height, stretch) in (0..).zip(&mut self.pending) {
                if let Some(stretch) = stretch.take() {
                    complete(stretch.finish(height, walk.previous.as_ref())?)?;
                }
            }
            self.walk = None;
        }
        let previous = self.walk.as_ref().and_then(|walk| walk.previous.as_ref());
        Ok(previous.zip(kind))
    }
}

/// Maps a failed reservation to the folder allocation error.
fn allocation_failed<E>(_: std::collections::TryReserveError) -> ListValidationError<E> {
    ListValidationError::InvalidValue(ListEncodeError::FolderAllocationFailed)
}

/// One height's stretch while its following boundary or EOF is still pending.
#[derive(Debug)]
struct PendingStretch {
    first_name: Name,
    row_count: u64,
    part_count: u64,
    digest: GrainIdHasher,
    natural_end: bool,
}

impl PendingStretch {
    /// Counts and hashes the checked part, returning `InvalidValue(RowCount)` above `MAX_PART_COUNT`.
    fn push_part<E>(&mut self, id: GrainId, count: usize, natural_end: bool) -> Result<(), E> {
        let row_count = u64::try_from(count)
            .ok()
            .and_then(|count| self.row_count.checked_add(count))
            .ok_or(ListValidationError::InvalidValue(ListEncodeError::RowCount))?;
        self.part_count = self
            .part_count
            .checked_add(1)
            .filter(|&count| count <= MAX_PART_COUNT)
            .ok_or(ListValidationError::InvalidValue(ListEncodeError::RowCount))?;
        self.digest.update(&id.to_bytes());
        self.row_count = row_count;
        self.natural_end = natural_end;
        Ok(())
    }

    /// Closes a stretch after the last immediate entry below it has been consumed.
    fn finish<E>(self, height: u8, last: Option<&Name>) -> Result<FolderStretch, E> {
        let last_name = last
            .ok_or(ListValidationError::InvalidValue(ListEncodeError::RowCount))?
            .try_clone()
            .map_err(allocation_failed)?;
        Ok(FolderStretch {
            height,
            row_count: self.row_count,
            first_name: self.first_name,
            last_name,
            part_count: self.part_count,
            part_digest: self.digest.finalize(),
        })
    }
}
