// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Publication admission over complete checked folder occurrences.

use std::{cmp::Ordering, collections::TryReserveError};

use granary_core::encoding::record::RecordOperation;
use granary_core::hash::GrainId;
use granary_core::lists::ListEncodeError;
use granary_core::lists::folder::{FolderContent, FolderEntryKind, FolderProfile};
use granary_core::lists::validate::{
    FolderStretch, FolderStretchWalk, ListValidationError, ValidatedTree, validate_tree,
};
use granary_core::manifest::Name;
use granary_core::root::VolumeName;

/// The base selected by authorization and the evidence available for it.
pub(super) enum PublicationParent<'a> {
    FirstImport,
    Version {
        version: GrainId,
        root: FolderContent,
        proof: Option<&'a VerifiedParent<'a>>,
    },
}

/// Checked tree evidence issued for one volume and version.
pub(super) struct VerifiedParent<'a> {
    volume: &'a VolumeName,
    version: GrainId,
    tree: ValidatedTree,
}

impl<'a> VerifiedParent<'a> {
    /// Validates the tree under the supplied volume's birth profile and operation.
    ///
    /// The caller must establish that this version belongs to this volume and
    /// has this root, and supply the volume's selected birth profile. The
    /// provider must honor the read cap and use a stable view of the volume's
    /// parts and authoritative exact piece lengths.
    pub(super) fn validate<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        volume: &'a VolumeName,
        version: GrainId,
        root: FolderContent,
        profile: FolderProfile,
        operation: RecordOperation,
        mut fetch: impl FnMut(&VolumeName, GrainId, usize) -> Result<Option<B>, E>,
        mut piece_length: impl FnMut(&VolumeName, GrainId) -> Result<u64, E>,
    ) -> Result<Self, ListValidationError<E>> {
        let fetch = |id, cap| fetch(volume, id, cap);
        let piece_length = |id| piece_length(volume, id);
        Ok(Self {
            volume,
            version,
            tree: validate_tree(root, profile, operation, fetch, piece_length)?,
        })
    }
}

/// The first excessive changed stretch, with its folder and inclusive entry names.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct StretchLimitExceeded {
    pub(super) folder: Vec<Name>,
    pub(super) height: u8,
    pub(super) first_name: Name,
    pub(super) last_name: Name,
}

#[derive(Debug)]
pub(super) enum StretchCheckError<E> {
    ParentEvidence,
    CandidateEvidence,
    Validation(ListValidationError<E>),
    StretchLimitExceeded(StretchLimitExceeded),
}

impl<E> From<ListValidationError<E>> for StretchCheckError<E> {
    fn from(error: ListValidationError<E>) -> Self {
        Self::Validation(error)
    }
}

/// Maps a failed reservation to the folder allocation error.
fn allocation_failed<E>(_: TryReserveError) -> ListValidationError<E> {
    ListValidationError::InvalidValue(ListEncodeError::FolderAllocationFailed)
}

/// Orders complete stretches by height and first immediate name.
fn stretch_key(stretch: &FolderStretch) -> (u8, &Name) {
    (stretch.height(), stretch.first_name())
}

/// Checks natural stretch lengths against the exact authorized parent.
///
/// Supply the authorized volume, birth profile, parent and a candidate checked in that volume.
/// Reads use a stable, capped resident view and fail closed. Above the digest's part-count bound,
/// every change, including a removal or replacement, returns `Validation(InvalidValue(RowCount))`.
///
/// Work is linear in visited bytes and rows plus O((P+C) log(P+1)) per folder with P parent and C
/// candidate excesses. An identical parent and candidate folder needs one resident scan at that
/// path. Shared lists are still checked at each path. Memory scales with active depth, the checked
/// part and digest per open scan height, and retained excesses (at most one per new folder).
pub(super) fn check_stretch_limit<E, B: AsRef<[u8]>>(
    volume: &VolumeName,
    profile: FolderProfile,
    parent: &PublicationParent<'_>,
    candidate: &ValidatedTree,
    mut fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<(), StretchCheckError<E>> {
    let operation = RecordOperation::Decide;
    if candidate.profile() != profile || candidate.operation() != operation {
        return Err(StretchCheckError::CandidateEvidence);
    }
    let old = match *parent {
        PublicationParent::FirstImport => None,
        PublicationParent::Version {
            version,
            root,
            proof: Some(proof),
        } if proof.volume == volume
            && proof.version == version
            && proof.tree.root() == root
            && proof.tree.profile() == profile
            && proof.tree.operation() == operation =>
        {
            Some(root)
        }
        PublicationParent::Version { .. } => return Err(StretchCheckError::ParentEvidence),
    };
    let limit = u64::try_from(profile.row_limit())
        .ok()
        .and_then(|rows| rows.checked_mul(32))
        .ok_or(ListValidationError::InvalidValue(ListEncodeError::RowCount))?;
    let mut frame = FolderFrame::new(profile, old, candidate.root())?;
    let mut parents = Vec::new();
    let mut path = Vec::new();
    loop {
        if let Some((name, next)) = frame.next_folder(profile, limit, &mut fetch)? {
            parents.try_reserve(1).map_err(allocation_failed)?;
            path.try_reserve(1).map_err(allocation_failed)?;
            parents.push(frame);
            path.push(name);
            frame = next;
            continue;
        }
        if let Some(stretch) = frame.first_excess() {
            let height = stretch.height();
            let (first_name, last_name) = stretch.into_endpoints();
            let refusal = StretchLimitExceeded {
                folder: path,
                height,
                first_name,
                last_name,
            };
            return Err(StretchCheckError::StretchLimitExceeded(refusal));
        }
        let Some(parent) = parents.pop() else {
            return Ok(());
        };
        path.pop();
        frame = parent;
    }
}

struct Scan {
    walk: FolderStretchWalk,
    excess: Vec<FolderStretch>,
    first_only: bool,
}

impl Scan {
    /// Opens an admission scan without reading from the provider.
    fn new<E>(
        profile: FolderProfile,
        content: FolderContent,
        first_only: bool,
    ) -> Result<Self, ListValidationError<E>> {
        Ok(Self {
            walk: FolderStretchWalk::new(content, profile, RecordOperation::Decide)?,
            excess: Vec::new(),
            first_only,
        })
    }

    /// Advances entries and retains excesses (only the least by height and first name with `first_only`).
    /// With no limit it adds none and keeps earlier excesses. The caller clears them first.
    fn next_entry<E, B: AsRef<[u8]>>(
        &mut self,
        limit: Option<u64>,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<(&Name, FolderEntryKind)>, ListValidationError<E>> {
        self.walk.next_entry(fetch, |stretch| {
            if limit.is_some_and(|limit| stretch.row_count() > limit) {
                if let Some(first) = self.excess.first_mut().filter(|_| self.first_only) {
                    if stretch_key(&stretch) < stretch_key(first) {
                        *first = stretch;
                    }
                } else {
                    self.excess.try_reserve(1).map_err(allocation_failed)?;
                    self.excess.push(stretch);
                }
            }
            Ok(())
        })
    }
}

/// Suspended candidate and parent scans for one folder occurrence.
struct FolderFrame {
    candidate: Scan,
    parent: Scan,
    parent_entry: Option<(Name, FolderEntryKind)>,
    inserted: bool,
    unchanged: bool,
}

impl FolderFrame {
    /// Opens the resident scans for a folder, pairing them if its content changed.
    fn new<E>(
        profile: FolderProfile,
        parent: Option<FolderContent>,
        candidate: FolderContent,
    ) -> Result<Self, ListValidationError<E>> {
        let unchanged = parent == Some(candidate);
        let parent_content = parent
            .filter(|_| !unchanged)
            .unwrap_or(FolderContent::Empty);
        Ok(Self {
            candidate: Scan::new(profile, candidate, parent.is_none())?,
            parent: Scan::new(profile, parent_content, false)?,
            parent_entry: None,
            inserted: parent.is_none(),
            unchanged,
        })
    }

    /// Merges immediate names until the next folder, or checks the remaining parent suffix at EOF.
    fn next_folder<E, B: AsRef<[u8]>>(
        &mut self,
        profile: FolderProfile,
        limit: u64,
        fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Option<(Name, Self)>, ListValidationError<E>> {
        let candidate_limit = (!self.unchanged).then_some(limit);
        while let Some((name, kind)) = self.candidate.next_entry(candidate_limit, fetch)? {
            let old = if self.unchanged {
                // The same checked rows give the same child reference at this path.
                None
            } else {
                let old = match_parent_entry(
                    &mut self.parent,
                    &mut self.parent_entry,
                    name,
                    limit,
                    fetch,
                )?;
                self.inserted |= old.is_none();
                old
            };
            if let FolderEntryKind::Folder(content) = kind {
                let parent = match old {
                    Some(FolderEntryKind::Folder(content)) => Some(content),
                    _ => self.unchanged.then_some(content),
                };
                let name = name.try_clone().map_err(allocation_failed)?;
                return Ok(Some((name, Self::new(profile, parent, content)?)));
            }
        }
        self.parent_entry = None;
        let limit = (self.inserted && !self.candidate.excess.is_empty()).then_some(limit);
        if limit.is_none() {
            self.candidate.excess = Vec::new();
            self.parent.excess = Vec::new();
        }
        while self.parent.next_entry(limit, fetch)?.is_some() {}
        Ok(None)
    }

    /// Selects the first changed excess in height and immediate name order.
    fn first_excess(self) -> Option<FolderStretch> {
        let mut previous = self.parent.excess;
        previous.sort_unstable_by(|a, b| stretch_key(a).cmp(&stretch_key(b)));
        self.candidate
            .excess
            .into_iter()
            .filter(|stretch| {
                let key = stretch_key(stretch);
                let equal = previous
                    .binary_search_by(|old| stretch_key(old).cmp(&key))
                    .ok();
                equal
                    .and_then(|i| previous.get(i))
                    .is_none_or(|old| !old.same_rows(stretch))
            })
            .min_by(|a, b| stretch_key(a).cmp(&stretch_key(b)))
    }
}

/// Finds a candidate name in the forward-only parent scan with one row of lookahead.
fn match_parent_entry<E, B: AsRef<[u8]>>(
    scan: &mut Scan,
    lookahead: &mut Option<(Name, FolderEntryKind)>,
    name: &Name,
    limit: u64,
    fetch: &mut impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<Option<FolderEntryKind>, ListValidationError<E>> {
    if let Some((old, _)) = lookahead.as_ref() {
        match old.cmp(name) {
            Ordering::Greater => return Ok(None),
            Ordering::Equal => return Ok(lookahead.take().map(|(_, kind)| kind)),
            Ordering::Less => *lookahead = None,
        }
    }
    while let Some((old, kind)) = scan.next_entry(Some(limit), fetch)? {
        match old.cmp(name) {
            Ordering::Less => {}
            Ordering::Equal => return Ok(Some(kind)),
            Ordering::Greater => {
                *lookahead = Some((old.try_clone().map_err(allocation_failed)?, kind));
                return Ok(None);
            }
        }
    }
    Ok(None)
}

mod tests;
