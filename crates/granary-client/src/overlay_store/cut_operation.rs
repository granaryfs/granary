// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The write or truncate that a journal ends inside of. The record of a write
//! or truncate retires every older extent it overlaps, and the records of the
//! parts that these extents keep follow it. A journal that ends before the
//! last of them no longer describes those parts.

use super::{
    GrainId, LandedProof, Name, OverlayEntry, OverlayError, OverlayKind, codec,
    state::{Namespace, Stage, replaced_range},
};
use granary_core::overlay_journal::Record;
use std::collections::VecDeque;

/// The condition that prevents recovery from waiting for one unfinished commit.
#[derive(Debug, Clone, Copy)]
pub enum OwedCommitBlock {
    /// More than one commit is unfinished.
    MultipleCommits,
    /// The affected stage has no staging file.
    MissingStaging,
    /// The overlay still has a handle or capture in use.
    FileInUse,
}

/// An operation of one stage and the parts it kept that have no record yet.
#[derive(Debug)]
pub(super) struct CutOperation {
    pub stage_id: u64,
    /// `(start, end)` byte ranges, in the order their records are appended.
    pub missing: VecDeque<(u64, u64)>,
}

/// A file that keeps its cut operation, and its unchecked staged bytes, until
/// the one owed commit that holds earlier payload of it is settled.
#[derive(Debug)]
pub(super) struct WaitingFile {
    pub stage_id: u64,
    pub landing: Option<CutLanding>,
    /// The bytes its live records after that commit name, with the parts that
    /// have no record. No settlement keeps them.
    pub discarded_bytes: u64,
}

/// A verified landing and the path that still holds the captured file, if any.
#[derive(Debug)]
pub(super) struct CutLanding {
    pub root: GrainId,
    pub seq: u64,
    pub path: Option<Vec<Name>>,
}

impl WaitingFile {
    /// Binds recovery advice to the captured file as it survived the landing.
    pub(super) fn record_landing(&mut self, proof: &LandedProof, captured_path: Option<&[Name]>) {
        let path = captured_path
            .and_then(|path| {
                proof
                    .captured_entries
                    .iter()
                    .find(|entry| entry.path == path)
            })
            .filter(|captured| matches!(captured.kind, OverlayKind::File { content: Some(_) }))
            .and_then(|captured| {
                proof.entries.iter().find(|entry| {
                    entry.path == captured.path
                        && entry.kind == captured.kind
                        && entry.size == captured.size
                })
            })
            .map(|entry| entry.path.clone());
        self.landing = Some(CutLanding {
            root: proof.landed_root,
            seq: proof.landed_seq,
            path,
        });
    }
}

impl CutOperation {
    /// The length of all parts that have no record.
    pub(super) fn missing_bytes(&self) -> u64 {
        self.missing.iter().fold(0, |sum, (start, end)| {
            sum.saturating_add(end.saturating_sub(*start))
        })
    }
}

/// Follows a journal record by record. At its end, the operation that is still
/// open is the one the journal was cut inside of.
#[derive(Debug, Default)]
pub(super) struct OperationScan {
    pub open: Option<CutOperation>,
}

impl OperationScan {
    /// Observes the next record using the affected stage before its fold.
    /// Returns whether it starts an operation, whose kept parts are then `open`.
    ///
    /// # Errors
    /// Refuses an overflowing write range.
    pub(super) fn observe<'a>(
        &mut self,
        record: &Record,
        stage: impl FnOnce(u64) -> Option<&'a Stage>,
    ) -> Result<bool, OverlayError> {
        let replaced = replaced_range(record)?;
        match record {
            Record::WriteExtent { stage_id, .. }
                if self.open.as_ref().is_some_and(|open| {
                    open.stage_id == *stage_id && open.missing.front().copied() == replaced
                }) =>
            {
                self.open = self.open.take().and_then(|mut open| {
                    open.missing.pop_front();
                    (!open.missing.is_empty()).then_some(open)
                });
            }
            Record::WriteExtent { stage_id, .. } | Record::Truncate { stage_id, .. } => {
                let missing: VecDeque<_> = stage(*stage_id)
                    .map(|stage| stage.surviving(record))
                    .transpose()?
                    .into_iter()
                    .flatten()
                    .flat_map(|(_, kept)| kept)
                    .collect();
                self.open = (!missing.is_empty()).then_some(CutOperation {
                    stage_id: *stage_id,
                    missing,
                });
                return Ok(self.open.is_some());
            }
            // A start and the settlement of an owed commit append these while
            // the operation is still unrepaired.
            Record::StageRollback { stage_id, .. }
                if self
                    .open
                    .as_ref()
                    .is_some_and(|open| open.stage_id != *stage_id) => {}
            Record::CommitAttempt { .. }
            | Record::CommitFence { .. }
            | Record::LandedCommit { .. }
            | Record::IntentRegistered { .. }
            | Record::ResidualDisposition(_) => {}
            Record::StageRollback { .. }
            | Record::Create { .. }
            | Record::RecreateFile { .. }
            | Record::StageBind { .. }
            | Record::Move { .. }
            | Record::Replace { .. }
            | Record::Delete { .. }
            | Record::SetattrExec { .. }
            | Record::FileSynced { .. }
            | Record::CommitBoundary { .. }
            | Record::ProjectedBoundary { .. } => self.open = None,
        }
        Ok(false)
    }
}

/// The operation that `journal`, folded over `base`, ends inside of.
/// # Errors
/// `journal fenced` for bytes that do not scan, or a refusal of an entry of
/// `base` or of a record's fold.
pub(super) fn find(
    journal: &[u8],
    base: &[OverlayEntry],
) -> Result<Option<CutOperation>, OverlayError> {
    let mut namespace = Namespace::base(base)?;
    let mut operations = OperationScan::default();
    let mut folded = Ok(());
    codec::scan_journal_with(journal, |_, record| {
        if folded.is_ok() {
            folded = operations
                .observe(record, |id| namespace.stages.get(&id))
                .and_then(|_| namespace.fold(record));
        }
    })
    .map_err(|_| OverlayError::refused("journal fenced"))?;
    folded?;
    Ok(operations.open)
}
