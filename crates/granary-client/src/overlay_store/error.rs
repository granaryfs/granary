// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The errors of the overlay store, and the counting of failed writes.

use super::OwedCommitBlock;
use crate::observe;

#[derive(Debug)]
pub enum OverlayError {
    Conflict,
    PendingReconciliation,
    ContentUnavailable,
    ContentCorrupt,
    /// Replay could not prove the unanswered file sync.
    SelectedProof(crate::SelectedProofError),
    /// The recovery deadline elapsed before repair began.
    ReplayDeadline,
    /// The checkpoint verification table reached its bound.
    ProofTableFull,
    CaptureCoverageLost,
    #[cfg(any(test, feature = "overlay-fault-tests"))]
    InjectedCrash,
    PendingShrink,
    PendingBoundary,
    /// The live journal could not be proved clean for adoption.
    AdoptionDeferred,
    /// The mount's shutdown has closed it to user mutations.
    MutationsClosed,
    Poisoned,
    NoSpace,
    /// The parent folders of a path pass a limit of the overlay journal.
    PathLimit(JournalPathLimit),
    Refused(&'static str),
    /// An incomplete operation cannot wait for its unfinished commit.
    CutOperationAcrossOwedCommit(OwedCommitBlock),
    Io(std::io::Error),
}

impl std::fmt::Display for OverlayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict => f.write_str("overlay namespace conflict"),
            #[cfg(any(test, feature = "overlay-fault-tests"))]
            Self::InjectedCrash => f.write_str("overlay simulated crash"),
            Self::PendingReconciliation => f.write_str("overlay pending ownership reconciliation"),
            Self::CaptureCoverageLost => f.write_str("capture coverage lost (EIO)"),
            Self::ContentUnavailable => f.write_str("overlay recovery awaits verified content"),
            Self::SelectedProof(error) => write!(f, "overlay refused: {error}"),
            Self::ReplayDeadline => f.write_str("overlay replay deadline elapsed"),
            Self::ProofTableFull => f.write_str("overlay checkpoint proof table full"),
            Self::ContentCorrupt => f.write_str("overlay content authentication failed"),
            Self::PendingShrink => f.write_str("overlay shrink awaits captured sync"),
            Self::PendingBoundary => {
                f.write_str("overlay boundary awaits detached handles or captures")
            }
            Self::AdoptionDeferred => f.write_str("overlay refused: adoption journal not clean"),
            Self::MutationsClosed => f.write_str("overlay closed to mutations (EROFS)"),
            Self::Poisoned => f.write_str("overlay persistence poisoned"),
            Self::NoSpace => f.write_str("overlay cap exhausted (ENOSPC)"),
            Self::PathLimit(passed) => write!(f, "overlay refused: {passed}"),
            Self::Refused(reason) => write!(f, "overlay refused: {reason}"),
            Self::CutOperationAcrossOwedCommit(_) => {
                f.write_str("overlay refused: cut operation across owed commit")
            }
            Self::Io(e) => write!(f, "overlay I/O: {e}"),
        }
    }
}
impl std::error::Error for OverlayError {}

/// A limit of the overlay journal that the parent folders of a path pass, with
/// the count found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalPathLimit {
    /// More parent folders than
    /// [`PATH_DEPTH_MAX`](granary_core::overlay_journal::PATH_DEPTH_MAX).
    ParentFolders(usize),
    /// More bytes in the names of the parent folders than
    /// [`PATH_BYTES_MAX`](granary_core::overlay_journal::PATH_BYTES_MAX).
    ParentNameBytes(usize),
}
impl std::fmt::Display for JournalPathLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use granary_core::overlay_journal::{PATH_BYTES_MAX, PATH_DEPTH_MAX};
        let (count, counted, limit) = match self {
            Self::ParentFolders(count) => (count, "parent folders", PATH_DEPTH_MAX),
            Self::ParentNameBytes(count) => (count, "bytes of parent folder names", PATH_BYTES_MAX),
        };
        write!(f, "path bounds: {count} {counted}, limit {limit}")
    }
}
impl OverlayError {
    /// Counts a refused write and returns the overlay capacity error.
    pub(crate) fn no_space() -> Self {
        Self::report_refusal();
        Self::NoSpace
    }
    pub(crate) fn poisoned() -> Self {
        observe::op_failed(
            observe::OperationKind::OverlayWrite,
            observe::FailureClass::Io,
        );
        Self::Poisoned
    }
    pub(crate) fn refused(reason: &'static str) -> Self {
        Self::report_refusal();
        Self::Refused(reason)
    }

    /// Reports a refused overlay operation.
    pub(super) fn report_refusal() {
        observe::op_failed(
            observe::OperationKind::OverlayWrite,
            observe::FailureClass::Refused,
        );
    }
    /// A path past a journal limit, counted as a refused write.
    pub(super) fn path_limit(passed: JournalPathLimit) -> Self {
        Self::report_refusal();
        Self::PathLimit(passed)
    }
}
impl From<std::io::Error> for OverlayError {
    fn from(e: std::io::Error) -> Self {
        observe::op_failed(
            observe::OperationKind::OverlayWrite,
            observe::FailureClass::Io,
        );
        Self::Io(e)
    }
}

/// Records absent evidence when the caller can continue checking independent evidence.
pub(super) fn defer_missing<T>(
    result: Result<T, OverlayError>,
    missing: Option<&mut bool>,
) -> Result<Option<T>, OverlayError> {
    match (result, missing) {
        (
            Err(
                OverlayError::ContentUnavailable
                | OverlayError::SelectedProof(crate::SelectedProofError::ContentMissing),
            ),
            Some(missing),
        ) => {
            *missing = true;
            Ok(None)
        }
        (result, _) => result.map(Some),
    }
}
