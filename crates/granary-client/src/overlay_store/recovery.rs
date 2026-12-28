// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Evidence-first replay. Input is bounded; decoded paths are folded and dropped.

use super::{
    BTreeMap, BUFFER, CompletionReserve, ContentSource, FaultControl, Journal, JournalHeader,
    JournalState, MarkState, Mutex, Name, Namespace, OverlayConfig, OverlayEntry, OverlayError,
    OverlayIo, OverlayReadiness, OverlayStore, OverlaySummary, OwnershipStatus, Path, Record,
    StagingHeader, Store, SweepEntry, SyncedMark, UnmergedInventory, VolumeName, WriterRecord,
    codec,
    cut_operation::{CutOperation, LastOperation, OperationScan, WaitingFile},
    durable_file,
    error::defer_missing,
    observe, point, stage_id,
    state::Stage,
    sync_step, usize_bound, verified, write_step,
};
use crate::writable_store::SelectedProofError;
use granary_core::{
    hash::GrainId,
    overlay_journal::{JournalVersion, RecreateAnchor},
    overlay_ownership::JournalPrefix,
    secure_random::SecureRandom,
};
use std::collections::BTreeSet;

/// The saved cut and the evidence available for its selection during replay.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ReplaySelection {
    Local(JournalPrefix),
    Published(JournalPrefix),
    Handoff(JournalPrefix),
}

impl ReplaySelection {
    /// The cut required even when publication has been proved.
    pub(super) const fn prefix(self) -> JournalPrefix {
        match self {
            Self::Local(prefix) | Self::Published(prefix) | Self::Handoff(prefix) => prefix,
        }
    }
}

/// What a file lost when it returned to earlier content, for its report.
#[derive(Debug, Clone, Copy)]
pub(super) struct RollbackReport {
    /// The sequence number of the rollback's record, or of the undone operation.
    pub seq: u64,
    pub old_size: u64,
    pub restored_size: u64,
    pub discarded_bytes: u64,
    pub how: observe::RollbackMethod,
}

#[derive(Default, Clone)]
pub(super) struct StageReplay {
    extent_seqs: BTreeMap<u64, u64>,
    synced_seq: u64,
    pub(super) size_peak: u64,
    // The stage's first extent, truncate or rollback in this journal. A
    // `file-synced` does not move it: its mark is the file as the fsync
    // captured it, before the record, and a write between the two is not in it.
    first_payload: Option<u64>,
    /// The first extent or truncate after the stage's last rollback, whose
    /// anchor replaces all payload before it.
    live_payload: Option<u64>,
    rollback_report: Option<RollbackReport>,
    pub(super) mirrored_mark: Option<SyncedMark>,
}

/// One staged file in the list that a refused recovery prints.
#[derive(Debug, Clone)]
pub(crate) struct RecoveryStageRow {
    pub(crate) path: Option<Vec<Name>>,
    pub(crate) id: u64,
    pub(crate) size: u64,
    /// Set for an unsettled cut operation. The staged bytes are unchecked,
    /// and `path` is the verified location of the captured file, if it landed.
    pub(crate) cut: Option<CutLoss>,
}

/// What an operator needs to know about a cut file of a landed commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CutLoss {
    /// The bytes that the lost later writes name, unchanged kept parts included.
    pub(crate) discarded_bytes: u64,
    /// The version of the verified landing.
    pub(crate) landed_seq: u64,
    /// The identity of the complete verified root envelope.
    pub(crate) landed_root: GrainId,
}

impl StageReplay {
    /// Tracks surviving write sequences and stage sizes after a record is applied.
    fn fold(&mut self, seq: u64, record: &Record, stage: &Stage, prior_size: u64) {
        match record {
            Record::WriteExtent { offset, .. } => {
                self.extent_seqs.insert(*offset, seq);
                self.live_payload.get_or_insert(seq);
                self.rollback_report = None;
            }
            Record::Truncate { .. } => {
                self.live_payload.get_or_insert(seq);
                self.rollback_report = None;
            }
            Record::StageRollback {
                old_size,
                discarded_bytes,
                ..
            } => {
                self.live_payload = None;
                self.rollback_report = Some(RollbackReport {
                    seq,
                    old_size: *old_size,
                    restored_size: stage.size,
                    discarded_bytes: *discarded_bytes,
                    how: observe::RollbackMethod::RolledBack,
                });
            }
            Record::FileSynced { .. } => {
                self.synced_seq = seq;
                self.note_size(record, stage.size, prior_size);
                self.rollback_report = None;
                return;
            }
            _ => return,
        }
        self.note_size(record, stage.size, prior_size);
        self.first_payload.get_or_insert(seq);
        self.extent_seqs
            .retain(|offset, _| stage.extents.contains_key(offset));
    }

    /// Track the size bound for a header mark without tracking extent sequences.
    pub(super) fn note_size(&mut self, record: &Record, size: u64, prior_size: u64) {
        self.size_peak = if matches!(record, Record::FileSynced { .. }) {
            // Later writes can already have passed the capture size.
            // PendingShrink keeps this size at or above every outstanding capture's size.
            size
        } else {
            self.size_peak.max(prior_size).max(size)
        };
    }

    /// Tests whether a boundary's cursor covers live payload and no later
    /// receipt decides the checkpoint. The caller also checks that the stage
    /// had a name in the whole-tree capture or was selected by the projection.
    ///
    /// A receipt after a cursor is never older than the commit:
    /// `SyncEngine::begin_commit_inner` and `SyncEngine::drained_admission` take
    /// the cursor only when no admitted fsync is unfinished, and admit none
    /// before the boundary is recorded. A receipt before
    /// the cursor does not name the write it covers up to, so a write between
    /// its capture and its record cannot be excluded. Waiting is safe there.
    fn awaits_commit(&self, through: u64) -> bool {
        self.live_payload.is_some_and(|first| first <= through) && self.synced_seq <= through
    }

    /// The bytes of the live extents recorded after `seq`.
    fn bytes_after(&self, seq: u64, stage: &Stage) -> u64 {
        stage.extent_bytes(|offset| self.extent_seqs.get(offset).is_some_and(|at| *at > seq))
    }

    /// What can restore a recorded write that the staging file no longer holds.
    pub(super) fn extent_anchor(&self, stage: &super::state::Stage) -> Option<(GrainId, u64)> {
        let (content, size) = self.mirrored_mark.map_or_else(
            || stage.checkpoint(),
            |mark| (Some(mark.content), mark.synced_size),
        );
        content.map(|content| (content, size))
    }
}

/// How a replay uses the mark in the header of a stage's own staging file.
pub(super) enum HeaderMark {
    /// The journal has a receipt of the same or a later generation.
    Older,
    /// The mark is the stage's checkpoint.
    Checkpoint,
    /// A short live extent can authenticate the bytes of a mark that is newer
    /// than a rollback. The mark alone cannot supersede the baseline as a
    /// capture checkpoint.
    Mirror,
}

/// Decide how a replay uses a header mark. `size_peak` is the largest size the
/// stage had since its last receipt.
///
/// # Errors
/// Refuses a mark that contradicts the journal, without a failure event.
pub(super) fn classify_header_mark(
    stage: &Stage,
    mark: SyncedMark,
    size_peak: u64,
) -> Result<HeaderMark, OverlayError> {
    match stage.mark {
        Some(old) if old.generation == mark.generation && old != mark => {
            Err(OverlayError::Refused("equal mark conflict"))
        }
        Some(old) if old.generation >= mark.generation => Ok(HeaderMark::Older),
        _ if !stage.agrees_with(mark) && mark.synced_size > size_peak => {
            Err(OverlayError::Refused("synced mark beyond journal"))
        }
        _ if stage.rollback.is_some() => Ok(HeaderMark::Mirror),
        _ => Ok(HeaderMark::Checkpoint),
    }
}

/// Classifies a header mark and reports a refusal during writer recovery.
fn header_mark(
    stage: &Stage,
    mark: SyncedMark,
    size_peak: u64,
) -> Result<HeaderMark, OverlayError> {
    classify_header_mark(stage, mark, size_peak).inspect_err(|_| OverlayError::report_refusal())
}

fn extent_above_acknowledgements(seq: u64, synced: u64, through: u64) -> bool {
    seq > synced && seq > through
}

/// Why the bytes of a recorded live extent could not be verified.
pub(super) enum LiveExtentFailure {
    MissingAnchor,
    BeyondAnchor,
    RefetchedMismatch,
    Mismatch,
}

impl LiveExtentFailure {
    /// Distinguishes damaged staged bytes from missing bytes that the anchor cannot supply.
    const fn selected_proof_error(&self) -> SelectedProofError {
        match self {
            Self::MissingAnchor | Self::BeyondAnchor | Self::RefetchedMismatch => {
                SelectedProofError::ContentMissing
            }
            Self::Mismatch => SelectedProofError::ContentDamaged,
        }
    }

    /// Reports a failed extent check during writer recovery.
    fn refusal(self) -> OverlayError {
        OverlayError::report_refusal();
        self.error()
    }

    /// Gives the refusal of the failed extent check without a failure event.
    pub(super) const fn error(self) -> OverlayError {
        match self {
            Self::MissingAnchor => OverlayError::Refused("short live extent without anchor"),
            Self::BeyondAnchor => OverlayError::Refused("short live extent beyond anchor"),
            Self::RefetchedMismatch => OverlayError::Refused("refetched extent mismatch"),
            Self::Mismatch => OverlayError::Refused("live extent mismatch"),
        }
    }
}

impl<P: OverlayIo> OverlayStore<P> {
    /// Checks that suffix rollbacks preserve the payload recorded within the cut.
    fn replay_selected_history(
        &self,
        bytes: &[u8],
        undone: Option<(u64, RollbackReport, SelectedProofError)>,
        damaged_stages: &BTreeSet<u64>,
        first_rollback: Option<u64>,
    ) -> Result<(), OverlayError> {
        use SelectedProofError as Error;
        let Some(selection) = self.replay_selection else {
            return Ok(());
        };
        let prefix = selection.prefix();
        let mut checkpoints = BTreeMap::new();
        let mut failure = None;
        codec::scan_journal_with(bytes, |seq, record| {
            let Some(stage) = super::replacement::reference(record) else {
                return;
            };
            if seq <= prefix.through_seq {
                let checkpoint = checkpoints.entry(stage).or_insert_with(|| {
                    self.namespace.stages.get(&stage).and_then(|stage| {
                        stage.base.map(|content| RecreateAnchor {
                            content,
                            size: stage.base_size,
                        })
                    })
                });
                match record {
                    Record::FileSynced {
                        content,
                        synced_size,
                        ..
                    } => {
                        *checkpoint = Some(RecreateAnchor {
                            content: *content,
                            size: *synced_size,
                        });
                    }
                    Record::WriteExtent { .. }
                    | Record::Truncate { .. }
                    | Record::StageRollback { .. } => {
                        *checkpoint = None;
                    }
                    _ => {}
                }
            } else if let Record::StageRollback { anchor, .. } = record
                && let Some(checkpoint) = checkpoints.get(&stage)
            {
                // A handoff can keep a durable rollback to the cut's unchanged checkpoint because it preserves the cut's payload.
                let permitted = matches!(selection, ReplaySelection::Published(_))
                    || matches!(selection, ReplaySelection::Handoff(_))
                        && first_rollback.is_none_or(|first| seq < first);
                if permitted && checkpoint.is_some() && anchor == checkpoint {
                    return;
                }
                if damaged_stages.contains(&stage) {
                    failure = Some(Error::ContentDamaged);
                } else {
                    failure.get_or_insert(Error::ContentMissing);
                }
            }
        })
        .map_err(|_| OverlayError::SelectedProof(Error::Damaged))?;
        if let Some((_, report, reason)) = undone
            && report.seq <= prefix.through_seq
        {
            if reason == Error::ContentDamaged {
                failure = Some(reason);
            } else {
                failure.get_or_insert(reason);
            }
        }
        if self
            .waiting
            .as_ref()
            .is_some_and(|file| checkpoints.contains_key(&file.stage_id))
        {
            failure.get_or_insert(Error::ContentMissing);
        }
        failure.map_or(Ok(()), |reason| Err(OverlayError::SelectedProof(reason)))
    }

    /// Verifies live cut checkpoints and defers absence until the cut has been checked.
    fn verify_selected_content(
        &self,
        cut_stages: &BTreeSet<u64>,
        source: &mut impl ContentSource,
        mut anchors: BTreeSet<(GrainId, u64)>,
        mut missing_cut_content: bool,
    ) -> Result<(), OverlayError> {
        use crate::writable_store::SelectedProofError as Error;
        anchors.extend(cut_stages.iter().filter_map(|id| {
            let stage = self
                .namespace
                .stages
                .get(id)
                .filter(|stage| stage.path.is_some())?;
            let (content, size) = stage.checkpoint();
            Some((content?, size))
        }));
        let mut damaged = false;
        for (content, size) in anchors {
            let result = source.verify_checkpoint(content, size);
            if matches!(result, Err(OverlayError::ContentCorrupt)) {
                damaged = true;
            } else {
                defer_missing(result, Some(&mut missing_cut_content))?;
            }
        }
        if damaged {
            return Err(OverlayError::SelectedProof(Error::ContentDamaged));
        }
        if missing_cut_content {
            return Err(OverlayError::SelectedProof(Error::ContentMissing));
        }
        Ok(())
    }

    /// Verifies the requested prefix against the local replay and content checks.
    /// The digested prefix includes any rollback already settled at capture.
    pub(crate) fn verify_selected_prefix(
        &self,
        prefix: granary_core::overlay_ownership::JournalPrefix,
    ) -> Result<(), crate::writable_store::SelectedProofError> {
        use crate::writable_store::SelectedProofError as Error;
        if !self.replayed || self.served || self.readiness == OverlayReadiness::Poisoned {
            return Err(Error::Damaged);
        }
        if self.replay_selection.map(ReplaySelection::prefix) != Some(prefix) {
            return Err(Error::OtherHistory);
        }
        self.selected_content.then_some(()).ok_or(Error::Damaged)
    }

    /// Establish W only in a fresh area. This neither takes ownership nor allocates
    /// a generation. Existing evidence always requires the existing canonical W.
    /// # Errors
    /// Refuses invalid context, pending readiness, custody or persistence failures,
    /// and admission beyond the configured bounds. Evidence is preserved.
    pub fn establish_writer(
        store: &mut Store,
        config: &OverlayConfig,
        io: &mut P,
        random: &mut impl SecureRandom,
        faults: &FaultControl,
    ) -> Result<WriterRecord, OverlayError> {
        Self::establish_writer_inner(store, config, io, random, faults, None)
    }

    /// Install an explicitly selected recovery identity with establishment barriers.
    /// # Errors
    /// Refuses incompatible identity, missing consent, custody or persistence failure.
    /// An existing matching writer may be raised beside its retained journal.
    pub fn install_selected_writer(
        store: &mut Store,
        config: &OverlayConfig,
        io: &mut P,
        selected: &super::SelectedWriter,
        faults: &FaultControl,
    ) -> Result<WriterRecord, OverlayError> {
        struct NoEntropy;
        impl SecureRandom for NoEntropy {
            fn fill(
                &mut self,
                _: &mut [u8],
            ) -> Result<(), granary_core::secure_random::EntropyUnavailable> {
                Err(granary_core::secure_random::EntropyUnavailable)
            }
        }
        Self::establish_writer_inner(store, config, io, &mut NoEntropy, faults, Some(selected))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one writer establishment transaction validates identity and durably raises an adopted ceiling before exposing the record"
    )]
    fn establish_writer_inner(
        store: &mut Store,
        config: &OverlayConfig,
        io: &mut P,
        random: &mut impl SecureRandom,
        faults: &FaultControl,
        selected: Option<&super::SelectedWriter>,
    ) -> Result<WriterRecord, OverlayError> {
        // The store holds its directory open, but this I/O follows the path.
        if !store.is_at_root()? {
            return Err(OverlayError::refused("WritableStoreReplaced"));
        }
        io.check_root(store.publication_root(), config.euid)?;
        crate::overlay_discard::claims::gate(io, store.publication_root(), &config.volume)?;
        let scope = config
            .scope
            .digest()
            .map_err(|_| OverlayError::refused("scope"))?;
        let area = super::area_path(store.publication_root(), &config.scope, &config.volume)?;
        if selected.is_some_and(|s| s.volume != config.volume || s.scope != scope) {
            return Err(OverlayError::refused("selected writer binding"));
        }
        settle_area(io, faults, &area)?;
        if io.length(&area.join("writer"))?.is_some() {
            let mut writer = read_writer(io, &area.join("writer"))?;
            if writer.volume != config.volume || selected.is_some_and(|s| s.writer != writer.writer)
            {
                return Err(OverlayError::refused("writer volume"));
            }
            if let Some(selected) = selected
                && writer.ceiling < selected.ceiling
            {
                writer.ceiling = selected.ceiling;
                let bytes = writer
                    .encode()
                    .map_err(|_| OverlayError::refused("writer encode"))?;
                if (bytes.len() as u64)
                    .checked_mul(2)
                    .and_then(|n| n.checked_add(211))
                    .and_then(|n| n.checked_add(config.ownership_completion_reserve))
                    .is_none_or(|n| n > config.cap)
                {
                    return Err(OverlayError::no_space());
                }
                if io.length(&area.join("writer.tmp"))?.is_some() {
                    io.remove(&area.join("writer.tmp"))?;
                    io.sync_directory(&area)?;
                }
                durable_file(
                    io,
                    faults,
                    &area,
                    "writer.tmp",
                    "writer",
                    &bytes,
                    "overlay.writer",
                    0,
                )?;
            }
            return Ok(writer);
        }
        match io.directory(&area) {
            Ok(()) => {
                if io
                    .entries(&area)?
                    .iter()
                    .any(|n| !matches!(n.as_str(), "staging" | "writer.tmp"))
                {
                    return Err(OverlayError::refused("writer missing beside evidence"));
                }
                match io.directory(&area.join("staging")) {
                    Ok(()) if !io.entries(&area.join("staging"))?.is_empty() => {
                        return Err(OverlayError::refused("writer missing beside evidence"));
                    }
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                io.length(&area.join("writer.tmp"))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        establish_directories(io, store.publication_root(), &area)?;
        if io.length(&area.join("writer.tmp"))?.is_some() {
            io.remove(&area.join("writer.tmp"))?;
            io.sync_directory(&area)?;
        }
        let mut writer = selected.map_or([0; 16], |s| s.writer);
        if selected.is_none() {
            random
                .fill(&mut writer)
                .map_err(|_| OverlayError::refused("writer entropy unavailable"))?;
        }
        let record = WriterRecord {
            writer,
            ceiling: selected.map_or(0, |s| s.ceiling),
            volume: config.volume.clone(),
        };
        let bytes = record
            .encode()
            .map_err(|_| OverlayError::refused("writer encode"))?;
        if (bytes.len() as u64)
            .checked_mul(2)
            .and_then(|n| n.checked_add(211))
            .and_then(|n| n.checked_add(config.ownership_completion_reserve))
            .is_none_or(|n| n > config.cap)
        {
            return Err(OverlayError::no_space());
        }
        durable_file(
            io,
            faults,
            &area,
            "writer.tmp",
            "writer",
            &bytes,
            "overlay.writer",
            0,
        )?;
        Ok(record)
    }

    /// `base` is the authenticated tree named by `header`. Pending ownership
    /// returns an inert component after custody checks, without repair or sweep.
    /// A version 1 journal can be opened, but nonempty writes and truncates
    /// refuse until it is replaced.
    /// # Errors
    /// Refuses invalid context, pending readiness, custody or persistence failures,
    /// and admission beyond the configured bounds. Evidence is preserved.
    #[expect(
        clippy::too_many_arguments,
        reason = "one recovery transaction receives independent authority and filesystem inputs"
    )]
    pub fn open(
        store: &mut Store,
        config: OverlayConfig,
        header: JournalHeader,
        base: Vec<OverlayEntry>,
        ownership: &OwnershipStatus,
        source: &mut impl ContentSource,
        io: P,
        faults: FaultControl,
    ) -> Result<Self, OverlayError> {
        Self::open_shared(
            store,
            config,
            header,
            base,
            ownership,
            source,
            io,
            faults,
            false,
            crate::local_report::CapRetry::Mount,
            None,
        )
    }

    /// Opens or replays an overlay under the calling command's retry policy.
    #[expect(
        clippy::too_many_arguments,
        reason = "one recovery transaction receives independent authority and filesystem inputs"
    )]
    pub(crate) fn open_shared(
        store: &Store,
        config: OverlayConfig,
        mut header: JournalHeader,
        base: Vec<OverlayEntry>,
        ownership: &OwnershipStatus,
        source: &mut impl ContentSource,
        mut io: P,
        faults: FaultControl,
        carry_forward: bool,
        cap_retry: crate::local_report::CapRetry,
        replay_selection: Option<ReplaySelection>,
    ) -> Result<Self, OverlayError> {
        let root = store.publication_root().to_owned();
        io.check_root(&root, config.euid)?;
        let scope = config
            .scope
            .digest()
            .map_err(|_| OverlayError::refused("scope"))?;
        find_volume_areas(&mut io, &root, &scope, &config.volume)?.check_no_others()?;
        let area = super::area_path(&root, &config.scope, &config.volume)?;
        io.directory(&area)?;
        io.directory(&area.join("staging"))?;
        settle_area(&mut io, &faults, &area)?;
        let writer = read_writer(&mut io, &area.join("writer"))?;
        if writer.volume != config.volume || writer.writer != header.writer {
            return Err(OverlayError::refused("writer volume/identity"));
        }
        let incarnation = next_incarnation()?;
        let unmerged_inventory = super::unmerged::inventory(&mut io, &area, config.cap)?;
        let unmerged = super::unmerged::lengths(&unmerged_inventory);
        let mut io = super::accounting::Accounted::new(io, area.join("staging"), unmerged);
        io.inventory()?;
        let action = crate::local_report::PathLimitAction::Retry(cap_retry);
        super::validate_tree_paths(&base, |path, passed| {
            crate::LocalReport::path_limit(&config.volume, path, passed, action).emit();
        })?;
        let mut result = Self {
            io,
            root,
            area,
            config,
            scope,
            writer,
            journal: Mutex::new(Journal {
                header,
                state: JournalState::new(&header),
                length: 117,
                incarnation,
                completion: CompletionReserve::default(),
            }),
            query_incarnation: incarnation,
            namespace: Namespace::base(&base)?,
            base,
            readiness: OverlayReadiness::PendingReconciliation,
            next_capture: 1,
            snapshots: BTreeMap::new(),
            versions: super::snapshot::Versions::default(),
            history: super::provenance::History::default(),
            flushed: std::collections::BTreeSet::new(),
            summary: OverlaySummary::default(),
            bundle_failure: None,
            faults,
            completion_credit: 0,
            replayed: false,
            replay_selection,
            selected_content: false,
            served: false,
            waiting: None,
            sweep_manifest: Vec::new(),
            dirty_spans: Vec::new(),
            last_boundary_seq: 0,
            dirty_split_seq: 0,
            projected_seal: None,
            coalesce_clock: None,
            coalesce_wake: std::sync::Arc::new(tokio::sync::Notify::new()),
            capacity_refused: None,
            capacity_exhaustion: None,
            refusals: crate::local_report::RefusalWarningLimit::default(),
            path_refusals: crate::local_report::RefusalWarningLimit::default(),
            cap_retry,
            times: super::times::ChangeTimes::default(),
        };
        // Even a supplied permission cannot excuse foreign custody. Ownership
        // bytes are never read here; both carrier names are preserved and charged.
        result.summary.charged_bytes = result.charge()?;
        match result.check(store, ownership) {
            Err(OverlayError::PendingReconciliation) => {
                result.measure_unreplayed();
                observe::overlay_recovery(
                    observe::RecoveryOutcome::Pending,
                    0,
                    result.config.cap,
                    result.summary,
                );
                return Ok(result);
            }
            other => other?,
        }
        result.classify_unmerged(unmerged_inventory)?;
        if result.io.length(&result.journal_path())?.is_none() {
            if replay_selection.is_some() {
                return Err(OverlayError::SelectedProof(
                    crate::SelectedProofError::OtherHistory,
                ));
            }
            source.begin_replay_repair()?;
            header.version = JournalVersion::CURRENT;
            result.create_initial_journal(&header)?;
        }
        result.check(store, ownership)?;
        result.recover_settled(source, |overlay| {
            overlay.carry_forward(carry_forward && replay_selection.is_none())
        })?;
        Ok(result)
    }

    /// Creates a missing journal only if staging and unmerged entries are absent.
    fn create_initial_journal(&mut self, header: &JournalHeader) -> Result<(), OverlayError> {
        if !self.io.entries(&self.area.join("staging"))?.is_empty() {
            return Err(OverlayError::refused("journal missing beside staging"));
        }
        if !self.io.unmerged().is_empty() {
            return Err(OverlayError::refused("journal missing beside unmerged"));
        }
        let bytes = header
            .encode()
            .map_err(|_| OverlayError::refused("initial journal header"))?;
        codec::scan_journal(&bytes)
            .map_err(|_| OverlayError::refused("initial journal scan"))?
            .check_writer(&self.writer)
            .map_err(|_| OverlayError::refused("initial journal writer"))?;
        self.install_journal(&bytes, "overlay.journal.create", |overlay| {
            overlay.capacity(bytes.len() as u64, 117, 0)
        })?;
        self.record_installed_base(header.base_seq)?;
        self.readiness = OverlayReadiness::PendingReconciliation;
        Ok(())
    }

    pub(super) fn journal_bytes(&mut self) -> Result<Vec<u8>, OverlayError> {
        let path = self.journal_path();
        let result = read_journal(&mut self.io, &path);
        if let Err(error) = &result {
            self.record_bundle_failure(error);
        }
        result
    }
    /// Complete replay under a durable carrier grant. The component's
    /// poison is terminal; reopening requires the mediator's recovery lifecycle.
    /// # Errors
    /// Refuses invalid context, pending readiness, custody or persistence failures,
    /// and admission beyond the configured bounds. Evidence is preserved.
    pub fn recover(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        source: &mut impl ContentSource,
    ) -> Result<(), OverlayError> {
        self.recover_shared(store, ownership, source)
    }

    /// What a recovery that has not replayed owes, measured from the area's
    /// files: the journal's length and one stage per staged file. Completion
    /// slots are unknown before replay, so `owed` is a lower bound; a failed
    /// measurement leaves the summary as it was.
    fn measure_unreplayed(&mut self) {
        let Ok(length) = self.io.length(&self.journal_path()) else {
            return;
        };
        let stages = self.io.stages().len();
        if let Ok(measured) =
            self.measure(length.unwrap_or(117), stages, &CompletionReserve::default())
        {
            self.summary.owed = measured.owed;
        }
    }

    /// Leave the store pending recovery without a replay: measure what it
    /// owes and report the pending outcome.
    fn enter_pending(&mut self) {
        self.readiness = OverlayReadiness::PendingRecovery;
        self.replayed = false;
        self.measure_unreplayed();
        self.summary.rolled_back_stages = 0;
        self.summary.rolled_back_bytes = 0;
        observe::overlay_recovery(
            observe::RecoveryOutcome::Pending,
            self.namespace.stages.len() as u64,
            self.config.cap,
            self.summary,
        );
    }

    /// Delayed replay uses the current durable inventory before cutting a tail.
    fn recover_shared(
        &mut self,
        store: &Store,
        ownership: &OwnershipStatus,
        source: &mut impl ContentSource,
    ) -> Result<(), OverlayError> {
        self.check_context(store)?;
        settle_area(&mut self.io, &self.faults, &self.area)?;
        self.check_evidence(ownership)?;
        self.recover_settled(source, |overlay| {
            let inventory =
                super::unmerged::inventory(&mut overlay.io, &overlay.area, overlay.config.cap)?;
            overlay.classify_unmerged(inventory)?;
            Ok(false)
        })
    }

    /// Classify the export inventory against the canonical journal, if present.
    fn classify_unmerged(&mut self, inventory: UnmergedInventory) -> Result<(), OverlayError> {
        let path = self.journal_path();
        let bytes = if self.io.length(&path)?.is_some() {
            Some(self.journal_bytes()?)
        } else {
            None
        };
        super::unmerged::classify(inventory, bytes.as_deref()).map(|_| ())
    }

    /// Replays after admission, keeping ordinary missing-content reconciliation retryable.
    fn recover_settled(
        &mut self,
        source: &mut impl ContentSource,
        prepare: impl FnOnce(&mut Self) -> Result<bool, OverlayError>,
    ) -> Result<(), OverlayError> {
        self.served = false;
        let result = prepare(self).and_then(|carried| self.replay(source, carried));
        if matches!(&result, Err(OverlayError::ContentUnavailable)) {
            self.enter_pending();
        } else if matches!(&result, Err(OverlayError::SelectedProof(_))) {
            self.poison();
        } else if result.is_err() {
            observe::overlay_refused(
                observe::FailureClass::Corrupt,
                self.summary.records,
                self.namespace.stages.len() as u64,
                self.summary.charged_bytes,
            );
            self.poison();
        }
        result
    }
    /// Install `bytes` as the journal through its temporary, under the fault
    /// seam `name`. Before the rename the canonical journal is authoritative,
    /// so a temporary an interrupted install left is removed first; `admit`
    /// then runs, and the component stays poisoned until the caller settles it.
    pub(super) fn install_journal(
        &mut self,
        bytes: &[u8],
        name: &'static str,
        admit: impl FnOnce(&mut Self) -> Result<(), OverlayError>,
    ) -> Result<(), OverlayError> {
        remove_journal_temporary(&mut self.io, &self.area)?;
        admit(self)?;
        self.poison();
        durable_file(
            &mut self.io,
            &self.faults,
            &self.area,
            "journal.next",
            "journal",
            bytes,
            name,
            0,
        )
    }

    /// When `enabled`, rewrite a clean journal written on an older base,
    /// header-only, on the opened header's base, so that replay starts on that
    /// base; returns whether it did. It carries only a journal whose header
    /// lies strictly below the opened base and that scans clean, is bound to
    /// this writer, holds only bookkeeping and has no staging file beside it.
    /// Otherwise nothing is written and replay's base comparison refuses as
    /// before. All evidence is validated before the leftover temporary is
    /// swept or the journal replaced; a failed rewrite leaves the component
    /// poisoned.
    fn carry_forward(&mut self, enabled: bool) -> Result<bool, OverlayError> {
        if !enabled {
            return Ok(false);
        }
        let expected = self.journal.lock().map_err(Self::lock_error)?.header;
        let Ok(raw) = self
            .io
            .read_at(&self.journal_path(), 0, codec::JOURNAL_HEADER_LEN)
        else {
            return Ok(false);
        };
        if !JournalHeader::decode(&raw).is_ok_and(|header| header.base_seq < expected.base_seq) {
            return Ok(false);
        }
        let Ok(bytes) = self.journal_bytes() else {
            return Ok(false);
        };
        let Some((scan, true)) = super::replacement::scan_clean(&bytes, &self.writer) else {
            return Ok(false);
        };
        if !self.io.entries(&self.area.join("staging"))?.is_empty() {
            return Ok(false);
        }
        let header = JournalHeader {
            version: JournalVersion::CURRENT,
            writer: expected.writer,
            base_root: expected.base_root,
            base_seq: expected.base_seq,
            next_stage_id: scan.state.next_stage_id(),
            receipt_generation: scan.state.highest_generation(),
        };
        let bytes = header
            .encode()
            .map_err(|_| OverlayError::refused("carried journal header"))?;
        let carried = codec::scan_journal(&bytes)
            .map_err(|_| OverlayError::refused("carried journal scan"))?;
        self.install_journal(&bytes, "overlay.journal.carry", |_| Ok(()))?;
        self.record_installed_base(carried.header.base_seq)?;
        let mut journal = self.journal.lock().map_err(Self::lock_error)?;
        journal.header = carried.header;
        journal.state = carried.state;
        journal.length = carried.valid_len as u64;
        drop(journal);
        self.readiness = OverlayReadiness::PendingReconciliation;
        Ok(true)
    }
    /// Validates the stopped overlay, plans checkpoint rollbacks and repairs its stages.
    #[expect(
        clippy::too_many_lines,
        reason = "validation of all evidence precedes any repair or sweep"
    )]
    fn replay(
        &mut self,
        source: &mut impl ContentSource,
        carried: bool,
    ) -> Result<(), OverlayError> {
        self.selected_content = false;
        self.io.inventory()?;
        self.charge()?;
        let mut bytes = self.journal_bytes()?;
        let mut cut_stages = BTreeSet::new();
        if let Some(prefix) = self.replay_selection.map(ReplaySelection::prefix) {
            use crate::writable_store::SelectedProofError as Error;
            let mut budget = Ok(());
            let (scan, digest) =
                codec::scan_journal_with_prefix(&bytes, Some(prefix.through_seq), |seq, record| {
                    if budget.is_ok() {
                        budget = source.check_replay_deadline();
                    }
                    if seq <= prefix.through_seq
                        && let Some(id) = super::replacement::reference(record)
                    {
                        cut_stages.insert(id);
                    }
                })
                .map_err(|_| OverlayError::SelectedProof(Error::Damaged))?;
            budget?;
            if digest != Some(prefix.prefix_digest) {
                let error = if digest.is_none() && scan.end != codec::JournalEnd::Clean {
                    Error::Damaged
                } else {
                    Error::OtherHistory
                };
                return Err(OverlayError::SelectedProof(error));
            }
        }
        let expected = self.journal.lock().map_err(Self::lock_error)?.header;
        let now = self.coalesce_clock.as_ref().map(|clock| (clock.0)());
        // The planned rollbacks reuse the sequence numbers of the cut records.
        let mut discarded = BTreeSet::new();
        let mut first_rollback = None;
        let stage_error = |id, error| match error {
            OverlayError::ContentCorrupt if cut_stages.contains(&id) => {
                OverlayError::SelectedProof(SelectedProofError::ContentDamaged)
            }
            error => error,
        };
        // The one operation that this start removes, before any rollback.
        let mut undone: Option<(u64, RollbackReport, SelectedProofError)> = None;
        let mut damaged_stages = BTreeSet::new();
        let mut missing_cut_content = false;
        let mut missing_anchors = BTreeSet::new();
        let (
            scan,
            namespace,
            evidence,
            completion,
            dirty_spans,
            last_boundary_seq,
            commit_pending,
            present,
            sweep,
            torn_headers,
            waiting,
        ) = loop {
            let mut namespace = Namespace::base(&self.base)?;
            let mut folded = Ok(());
            let mut commit_pending = false;
            let mut completion = CompletionReserve::default();
            let mut dirty_spans: Vec<super::DirtySpan> = Vec::new();
            let mut last_boundary_seq = 0_u64;
            let mut through = 0;
            let mut whole_tree_cursors = BTreeSet::new();
            // The last cursor of a projected boundary that selects each stage.
            let mut selected_through: BTreeMap<u64, u64> = BTreeMap::new();
            let mut evidence: BTreeMap<u64, StageReplay> = BTreeMap::new();
            let mut operations = OperationScan::default();
            let scan = codec::scan_journal_with(&bytes, |index, record| {
                if folded.is_ok() {
                    folded = source.check_replay_deadline();
                }
                if matches!(folded, Err(OverlayError::ReplayDeadline)) {
                    return;
                }
                let dirty = dirty_record(record, |id| namespace.stages.get(&id).map(|s| s.size));
                if folded.is_ok() {
                    let prior = match record {
                        Record::WriteExtent { stage_id, .. }
                        | Record::Truncate { stage_id, .. }
                        | Record::StageRollback { stage_id, .. }
                        | Record::FileSynced { stage_id, .. } => namespace
                            .stages
                            .get(stage_id)
                            .map(|stage| (*stage_id, stage.size)),
                        _ => None,
                    };
                    folded = operations
                        .observe(record, |id| namespace.stages.get(&id))
                        .and_then(|_| namespace.fold(record))
                        .and_then(|()| completion.fold(index, record));
                    if let Some((id, prior_size)) = prior
                        && let Some(stage) = namespace.stages.get(&id)
                    {
                        evidence
                            .entry(id)
                            .or_default()
                            .fold(index, record, stage, prior_size);
                    }
                }
                if let Record::CommitBoundary { through_seq, .. }
                | Record::ProjectedBoundary { through_seq, .. } = record
                {
                    through = through.max(*through_seq);
                }
                if let Record::ProjectedBoundary {
                    through_seq,
                    selection: Some(selection),
                    ..
                } = record
                {
                    let last = selected_through.entry(selection.stage_id).or_insert(0);
                    *last = (*last).max(*through_seq);
                }
                // An in-doubt projected boundary holds service like any boundary
                // but does not split dirty spans: a landing keeps each span its
                // residual work came from whole, with that span's oldest age.
                if matches!(record, Record::ProjectedBoundary { .. }) {
                    commit_pending = true;
                }
                if let Record::CommitBoundary { through_seq, .. } = record {
                    commit_pending = true;
                    whole_tree_cursors.insert(*through_seq);
                    if let Some(span) = dirty_spans.last_mut().filter(|span| {
                        span.first_seq <= *through_seq && span.last_seq > *through_seq
                    }) {
                        let last_seq = span.last_seq;
                        span.last_seq = *through_seq;
                        dirty_spans.push(super::DirtySpan {
                            first_seq: *through_seq + 1,
                            last_seq,
                            first_at: now,
                            last_at: now,
                        });
                    }
                    last_boundary_seq = index;
                } else if dirty {
                    if let Some(span) = dirty_spans
                        .last_mut()
                        .filter(|span| span.last_seq > last_boundary_seq)
                    {
                        span.last_seq = index;
                        span.last_at = now;
                    } else {
                        dirty_spans.push(super::DirtySpan {
                            first_seq: index,
                            last_seq: index,
                            first_at: now,
                            last_at: now,
                        });
                    }
                }
            })
            .map_err(|_| OverlayError::refused("journal fenced"))?;
            folded?;
            if let Some((_, report, _)) = &undone
                && first_rollback.is_none()
                && (scan.end != codec::JournalEnd::Clean || scan.state.next_seq() != report.seq)
            {
                return Err(OverlayError::refused("undone journal scan"));
            }
            if scan.header.base_root != expected.base_root
                || scan.header.base_seq != expected.base_seq
            {
                return Err(OverlayError::refused("base root/sequence mismatch"));
            }
            scan.check_writer(&self.writer)
                .map_err(|_| OverlayError::refused("writer ceiling or identity"))?;
            if scan.state.residual_disposition().is_some() {
                // A sealed source cannot be repaired before its inventory is verified.
                let mut journal = self.journal.lock().map_err(Self::lock_error)?;
                journal.state = scan.state;
                journal.length = scan.valid_len as u64;
                drop(journal);
                self.enter_pending();
                return Ok(());
            }
            let mut sweep = Vec::new();
            let mut present = std::collections::BTreeSet::new();
            let mut torn_headers = Vec::new();
            let mut unmatched_marks = std::collections::BTreeSet::new();
            // All headers, including late unnamed mirrors, precede any mutation.
            for name in self.io.entries(&self.area.join("staging"))? {
                source.check_replay_deadline()?;
                let id =
                    stage_id(&name).ok_or_else(|| OverlayError::refused("foreign staging name"))?;
                let path = self.stage_path(id);
                let length = self
                    .io
                    .length(&path)?
                    .ok_or_else(|| OverlayError::refused("stage vanished"))?;
                let raw = self.io.read_at(&path, 0, 160)?;
                let header = if raw.len() < 160 {
                    let expected = StagingHeader {
                        writer: self.writer.writer,
                        stage_id: id,
                        mark: MarkState::Absent,
                    };
                    let canonical = expected
                        .encode()
                        .map_err(|_| OverlayError::refused("staging header encode"))?;
                    if !canonical.starts_with(&raw) {
                        return Err(OverlayError::refused("unprovable short staging header"));
                    }
                    if scan.state.stage(id).is_some() {
                        torn_headers.push((id, canonical));
                    }
                    expected
                } else {
                    StagingHeader::decode(&raw)
                        .map_err(|_| OverlayError::refused("staging header"))?
                };
                if matches!(header.mark,MarkState::Present(mark) if mark.generation>self.writer.ceiling)
                {
                    return Err(OverlayError::refused("mark above ceiling"));
                }
                match scan
                    .classify_staging(id, &header)
                    .map_err(|_| OverlayError::refused("stage identity binding"))?
                {
                    codec::StagingDisposition::RecoveryEvidence => {
                        return Err(OverlayError::refused("unnamed synced staging evidence"));
                    }
                    codec::StagingDisposition::Sweep => sweep.push(SweepEntry {
                        stage_id: id,
                        bytes: length,
                        modified: self.io.modified(&path)?,
                    }),
                    codec::StagingDisposition::Named => {
                        present.insert(id);
                        if let MarkState::Present(mark) = header.mark {
                            let stage = namespace
                                .stages
                                .get_mut(&id)
                                .ok_or_else(|| OverlayError::refused("named stage missing"))?;
                            if !stage.agrees_with(mark) {
                                unmatched_marks.insert(id);
                            }
                            let peak = evidence
                                .get(&id)
                                .map_or(stage.size, |proof| proof.size_peak);
                            match header_mark(stage, mark, peak)? {
                                HeaderMark::Older => {}
                                HeaderMark::Checkpoint => stage.mark = Some(mark),
                                HeaderMark::Mirror => {
                                    evidence.entry(id).or_default().mirrored_mark = Some(mark);
                                }
                            }
                        }
                    }
                }
            }
            let OperationScan { open: cut, last } = operations;
            // An undo comes before the refusals for a cut operation, and only
            // once: a later pass judges the shorter journal by the other rules.
            if undone.is_none()
                && scan.header.version == JournalVersion::V2
                && let Some(last) = last.filter(|last| {
                    present.contains(&last.stage_id) && !unmatched_marks.contains(&last.stage_id)
                })
            {
                let id = last.stage_id;
                let stage = namespace
                    .stages
                    .get(&id)
                    .ok_or_else(|| OverlayError::refused("named stage missing"))?;
                let anchor = evidence
                    .get(&id)
                    .and_then(|proof| proof.extent_anchor(stage));
                if let Some(Some(reason)) = defer_missing(
                    self.undo_evidence(
                        &last,
                        cut.is_some(),
                        anchor,
                        source,
                        cut_stages.contains(&id).then_some(&mut missing_anchors),
                    )
                    .map_err(|error| stage_error(id, error)),
                    cut_stages.contains(&id).then_some(&mut missing_cut_content),
                )? {
                    let journal_changed = || OverlayError::refused("undone journal scan");
                    let seq = scan
                        .state
                        .next_seq()
                        .checked_sub(last.record_count())
                        .ok_or_else(journal_changed)?;
                    let kept = scan
                        .valid_len
                        .checked_sub(last.encoded_length(&scan.header, seq)?)
                        .ok_or_else(journal_changed)?;
                    undone = Some((
                        id,
                        RollbackReport {
                            seq,
                            old_size: stage.size,
                            restored_size: last.size_before,
                            discarded_bytes: match last.record {
                                Record::WriteExtent { length, .. } => length,
                                _ => 0,
                            },
                            how: observe::RollbackMethod::Undone,
                        },
                        reason,
                    ));
                    discarded.insert(id);
                    bytes.truncate(kept);
                    continue;
                }
            }
            let mut waiting = None;
            if let Some(cut) = &cut {
                let id = cut.stage_id;
                if unmatched_marks.contains(&id) {
                    return Err(OverlayError::refused("cut operation beside unmatched mark"));
                }
                let proof = evidence
                    .get(&id)
                    .ok_or_else(|| OverlayError::refused("not extent"))?;
                let projected_holds = selected_through
                    .get(&id)
                    .is_some_and(|&cursor| proof.awaits_commit(cursor));
                // The first eligible cursor is already past the stage's bind.
                // Once detached, the same stage cannot regain a name.
                let whole_tree_holds = if !projected_holds
                    && let Some(&cursor) = whole_tree_cursors
                        .iter()
                        .find(|&&cursor| proof.awaits_commit(cursor))
                {
                    let (published, _) =
                        super::provenance::History::prefix(&self.base, &bytes, cursor)?;
                    published
                        .stages
                        .get(&id)
                        .is_some_and(|stage| stage.path.is_some())
                } else {
                    false
                };
                if projected_holds || whole_tree_holds {
                    // For a held stage the replacement first appends a truncate
                    // to this journal. If it then stopped before the switch, the
                    // next start would find the operation closed.
                    let held = self
                        .namespace
                        .stages
                        .values()
                        .any(|stage| stage.handles > 0 || !stage.captures.is_empty());
                    let blocked = if completion.commits.len() != 1 {
                        Some(super::OwedCommitBlock::MultipleCommits)
                    } else if !present.contains(&id) {
                        Some(super::OwedCommitBlock::MissingStaging)
                    } else if held {
                        Some(super::OwedCommitBlock::FileInUse)
                    } else {
                        None
                    };
                    if let Some(blocked) = blocked {
                        OverlayError::report_refusal();
                        return Err(OverlayError::CutOperationAcrossOwedCommit(blocked));
                    }
                    waiting = Some(WaitingFile {
                        stage_id: id,
                        landing: None,
                        // Live extents are disjoint and lie within the size limit.
                        discarded_bytes: cut.missing_bytes()
                            + namespace
                                .stages
                                .get(&id)
                                .map_or(0, |stage| proof.bytes_after(through, stage)),
                    });
                }
            }
            let waits = |id| waiting.as_ref().is_some_and(|file| file.stage_id == id);
            discarded.extend(
                self.history
                    .records
                    .iter()
                    .rev()
                    .take_while(|effect| effect.seq >= scan.state.next_seq())
                    .filter_map(|effect| super::replacement::reference(&effect.record)),
            );
            let mut rollbacks = Vec::new();
            for (&id, stage) in &namespace.stages {
                if !present.contains(&id)
                    && stage.mark.is_none()
                    && stage.inherited().0.is_none()
                    && stage.rollback.is_none()
                {
                    if cut_stages.contains(&id) {
                        missing_cut_content = true;
                        continue;
                    }
                    return Err(OverlayError::refused("missing unanchored staging"));
                }
                let cut = cut.as_ref().filter(|cut| cut.stage_id == id);
                if waits(id) || (stage.extents.is_empty() && cut.is_none()) {
                    continue;
                }
                let proof = evidence
                    .get(&id)
                    .ok_or_else(|| OverlayError::refused("not extent"))?;
                // A cut operation loses its file's extents without a check.
                let mut failed = cut.is_some();
                let mut missing_stage = false;
                for (&offset, extent) in &stage.extents {
                    let seq = *proof
                        .extent_seqs
                        .get(&offset)
                        .ok_or_else(|| OverlayError::refused("not extent"))?;
                    if !matches!(extent, Record::WriteExtent { .. }) {
                        return Err(OverlayError::refused("not extent"));
                    }
                    if cut.is_none()
                        && let Some(Some(failure)) = defer_missing(
                            self.replay_extent(
                                id,
                                proof.extent_anchor(stage),
                                extent,
                                source,
                                cut_stages.contains(&id).then_some(&mut missing_anchors),
                            )
                            .map_err(|error| stage_error(id, error)),
                            cut_stages.contains(&id).then_some(&mut missing_stage),
                        )?
                    {
                        if !extent_above_acknowledgements(seq, proof.synced_seq, through)
                            || proof.first_payload.is_some_and(|first| first <= through)
                            || unmatched_marks.contains(&id)
                        {
                            if self
                                .replay_selection
                                .is_some_and(|selection| seq <= selection.prefix().through_seq)
                            {
                                let reason = failure.selected_proof_error();
                                if reason == SelectedProofError::ContentDamaged {
                                    return Err(OverlayError::SelectedProof(reason));
                                }
                                missing_stage = true;
                                continue;
                            }
                            return Err(failure.refusal());
                        }
                        if self.replay_selection.is_some()
                            && failure.selected_proof_error() == SelectedProofError::ContentDamaged
                        {
                            damaged_stages.insert(id);
                        }
                        failed = true;
                    }
                }
                missing_cut_content |= missing_stage;
                // The history check needs the rollback to report damage beside a missing range.
                if failed {
                    discarded.insert(id);
                    let discarded_bytes = cut.map_or(0, CutOperation::missing_bytes)
                        + proof.bytes_after(proof.synced_seq, stage);
                    rollbacks.push(stage.rollback_record(id, discarded_bytes));
                }
            }
            // A local reconciliation is not a process restart: preserve capabilities
            // and inode identities, and refuse to discard a still-held stage.
            namespace.preserve_inodes(&self.namespace, &BTreeMap::new())?;
            for (&id, previous) in &self.namespace.stages {
                if let Some(stage) = namespace.stages.get_mut(&id) {
                    stage.handles = previous.handles;
                    stage.captures = previous.captures.clone();
                } else if previous.handles > 0 || !previous.captures.is_empty() {
                    return Err(OverlayError::refused("replay would discard held stage"));
                }
            }
            if rollbacks.is_empty() {
                break (
                    scan,
                    namespace,
                    evidence,
                    completion,
                    dirty_spans,
                    last_boundary_seq,
                    commit_pending,
                    present,
                    sweep,
                    torn_headers,
                    waiting,
                );
            }
            bytes.truncate(scan.valid_len);
            for (seq, record) in (scan.state.next_seq()..).zip(&rollbacks) {
                let frame = codec::encode_record(&scan.header, seq, record)
                    .map_err(|_| OverlayError::refused("record encode"))?;
                bytes.extend_from_slice(&frame);
            }
            // The next pass checks the image with the rollbacks before its install.
            first_rollback.get_or_insert(scan.state.next_seq());
        };

        // A retry may see the installed rollback even if repair awaits content.
        self.versions
            .discard_stage_versions(&self.namespace.stages, &discarded);
        self.namespace = namespace;
        self.waiting = waiting;
        self.history = super::provenance::History::replay(&self.base, &bytes, &mut self.namespace)?;
        if self.replay_selection.is_some() {
            defer_missing(
                self.replay_selected_history(&bytes, undone, &damaged_stages, first_rollback),
                Some(&mut missing_cut_content),
            )?;
            self.verify_selected_content(
                &cut_stages,
                source,
                missing_anchors,
                missing_cut_content,
            )?;
        }
        let generation = scan.state.highest_generation();
        if generation > self.writer.ceiling {
            return Err(OverlayError::refused("replay ceiling"));
        }
        // Recorded work above the cap refuses new admissions, not the replay:
        // the summary settles once the journal state is installed.
        match self.capacity_with(
            0,
            scan.valid_len as u64,
            self.namespace.stages.len(),
            &completion,
        ) {
            Ok(()) | Err(OverlayError::NoSpace) => {}
            Err(e) => return Err(e),
        }
        source.begin_replay_repair()?;
        self.summary.rolled_back_stages = 0;
        self.summary.rolled_back_bytes = 0;
        // Validate the surviving journal and replay evidence before changing
        // the journal. Make it durable before staging repair, which could
        // change the extents that prove the undo.
        if first_rollback.is_some() {
            self.install_journal(&bytes, "overlay.journal.rollback", |_| Ok(()))?;
        } else if undone.is_some() {
            self.cut_journal(bytes.len() as u64, scan.state.next_seq())?;
        }
        if (first_rollback.is_some() || undone.is_some()) && self.journal_bytes()? != bytes {
            return Err(OverlayError::refused("repaired journal changed"));
        }
        // Report the journal change before repairing staging. The journal
        // keeps no trace of the undo, so a later start cannot report it.
        if let Some((id, report, _)) = undone {
            self.report_rollback(id, report, true)?;
        }
        // No repair starts before global custody/evidence/extent validation.
        let mut repaired = scan.end != codec::JournalEnd::Clean
            || undone.is_some()
            || !sweep.is_empty()
            || !torn_headers.is_empty()
            || carried;
        for (id, header) in torn_headers {
            self.io.write_at(&self.stage_path(id), 0, &header)?;
            self.io.sync(&self.stage_path(id))?;
        }
        let ids: Vec<_> = self.namespace.stages.keys().copied().collect();
        let waiting = self.waiting.as_ref().map(|file| file.stage_id);
        // The body of a waiting stage may lack bytes its extents name. The
        // replacement that settles the owed commit restores it.
        for &id in ids.iter().filter(|id| waiting != Some(**id)) {
            let stage = self
                .namespace
                .stages
                .get(&id)
                .ok_or_else(|| OverlayError::refused("repair stage"))?
                .clone();
            let proof = evidence.get(&id);
            let path = self.stage_path(id);
            if !present.contains(&id) {
                self.io.create(&path)?;
                let header = StagingHeader {
                    writer: self.writer.writer,
                    stage_id: id,
                    mark: stage.mark.map_or(MarkState::Absent, MarkState::Present),
                }
                .encode()
                .map_err(|_| OverlayError::refused("repair header"))?;
                self.io.write_at(&path, 0, &header)?;
                repaired = true;
            }
            let extent_anchor = proof.and_then(|proof| proof.extent_anchor(&stage));
            repaired |= self.repair_stage(id, &stage, stage.checkpoint(), extent_anchor, source)?;
        }
        point(&self.faults, "overlay.stage.dir_sync", "before", 0)?;
        self.io.sync_directory(&self.area.join("staging"))?;
        point(&self.faults, "overlay.stage.dir_sync", "after", 0)?;
        if scan.end != codec::JournalEnd::Clean {
            self.cut_journal(scan.valid_len as u64, scan.state.next_seq())?;
        }
        for entry in sweep {
            let id = entry.stage_id;
            let length = entry.bytes;
            point(
                &self.faults,
                "overlay.sweep.remove",
                "before",
                scan.state.next_seq(),
            )?;
            self.io.remove(&self.stage_path(id))?;
            self.summary.swept_files += 1;
            self.summary.swept_bytes += length;
            self.sweep_manifest.push(entry);
            point(
                &self.faults,
                "overlay.sweep.remove",
                "after",
                scan.state.next_seq(),
            )?;
        }
        self.io.sync_directory(&self.area.join("staging"))?;
        point(
            &self.faults,
            "overlay.sweep.remove",
            "after-dir-sync",
            scan.state.next_seq(),
        )?;
        for name in ["writer.tmp", "journal.next"] {
            let p = self.area.join(name);
            if self.io.length(&p)?.is_some() {
                self.io.remove(&p)?;
                self.io.sync_directory(&self.area)?;
                repaired = true;
            }
        }
        let final_bytes = self.journal_bytes()?;
        let final_scan = codec::scan_journal(&final_bytes)
            .map_err(|_| OverlayError::refused("repaired journal rescan"))?;
        if final_scan.end != codec::JournalEnd::Clean
            || final_scan.header != scan.header
            || final_scan.valid_len != scan.valid_len
        {
            return Err(OverlayError::refused("repaired journal changed"));
        }
        let checks: Vec<_> = self
            .namespace
            .stages
            .iter()
            .filter(|(id, _)| waiting != Some(**id))
            .flat_map(|(&id, s)| s.extents.values().cloned().map(move |e| (id, e)))
            .collect();
        for (id, extent) in checks {
            self.verify_extent(id, &extent)?;
        }
        for id in &ids {
            self.header(*id)?;
        }
        let mut journal = self.journal.lock().map_err(Self::lock_error)?;
        journal.header = scan.header;
        journal.state = scan.state;
        journal.length = scan.valid_len as u64;
        journal.completion = completion;
        self.summary.records = journal.state.next_seq() - 1;
        drop(journal);
        self.dirty_spans = dirty_spans;
        self.last_boundary_seq = last_boundary_seq;
        self.dirty_split_seq = last_boundary_seq;
        // The in-doubt coordinator or landed replacement must run before service.
        self.query_incarnation = next_incarnation()?;
        self.selected_content = self.replay_selection.is_some();
        self.replayed = true;
        self.readiness = if commit_pending {
            OverlayReadiness::PendingRecovery
        } else {
            OverlayReadiness::Ready
        };
        self.settle_summary()?;
        if self.summary.swept_files > 0 {
            observe::overlay_sweep(self.summary.swept_files, self.summary.swept_bytes);
        }
        for id in ids {
            if let Some(report) = evidence.get(&id).and_then(|proof| proof.rollback_report) {
                let count_stage = undone.is_none_or(|(undone_id, ..)| undone_id != id);
                self.report_rollback(id, report, count_stage)?;
            }
        }
        observe::overlay_recovery(
            if commit_pending {
                observe::RecoveryOutcome::Pending
            } else if repaired || self.summary.rolled_back_stages > 0 {
                observe::RecoveryOutcome::Repaired
            } else {
                observe::RecoveryOutcome::Clean
            },
            self.namespace.stages.len() as u64,
            self.config.cap,
            self.summary,
        );
        Ok(())
    }

    /// Whether the last operation of a version 2 journal can be removed: it is
    /// `incomplete` in the journal or is a write whose bytes fail their check,
    /// and every extent that it replaced still passes. The caller has compared
    /// the header mark of the staging file.
    ///
    /// # Errors
    /// A failed read of the staging file or of the anchor.
    fn undo_evidence(
        &mut self,
        last: &LastOperation,
        incomplete: bool,
        anchor: Option<(GrainId, u64)>,
        source: &mut impl ContentSource,
        missing_anchors: Option<&mut BTreeSet<(GrainId, u64)>>,
    ) -> Result<Option<SelectedProofError>, OverlayError> {
        let id = last.stage_id;
        let reason = if incomplete {
            SelectedProofError::ContentMissing
        } else if matches!(last.record, Record::WriteExtent { .. })
            && let Some(failure) =
                self.replay_extent(id, anchor, &last.record, source, missing_anchors)?
        {
            failure.selected_proof_error()
        } else {
            return Ok(None);
        };
        for extent in &last.replaced {
            if self.check_extent(id, extent)?.is_none() {
                return Ok(None);
            }
        }
        Ok(Some(reason))
    }

    /// Cut the journal file to its first `length` bytes, durably. `seq` is the
    /// next sequence number of the kept records.
    fn cut_journal(&mut self, length: u64, seq: u64) -> Result<(), OverlayError> {
        let path = self.journal_path();
        self.point("overlay.tail.cut", "before", seq)?;
        self.io.resize(&path, length)?;
        self.point("overlay.tail.cut", "after-cut", seq)?;
        self.io.sync(&path)?;
        self.point("overlay.tail.cut", "after-sync", seq)
    }

    /// Every staged file, for an operator to keep by hand after a conflict.
    /// `None` while a cut file waits for a commit whose landed namespace has not
    /// been verified.
    pub(crate) fn recovery_stages(&self) -> Option<Vec<RecoveryStageRow>> {
        self.namespace
            .stages
            .iter()
            .map(|(&id, stage)| {
                let waiting = self.waiting.as_ref().filter(|file| file.stage_id == id);
                let Some(file) = waiting else {
                    return Some(RecoveryStageRow {
                        path: stage.path.clone(),
                        id,
                        size: stage.size,
                        cut: None,
                    });
                };
                let landing = file.landing.as_ref()?;
                Some(RecoveryStageRow {
                    path: landing.path.clone(),
                    id,
                    size: stage.size,
                    cut: Some(CutLoss {
                        discarded_bytes: file.discarded_bytes,
                        landed_seq: landing.seq,
                        landed_root: landing.root,
                    }),
                })
            })
            .collect()
    }

    /// Reports durable journal removal of an operation or completed rollback.
    /// Counts its discarded bytes and includes the stage if `count_stage`.
    pub(super) fn report_rollback(
        &mut self,
        id: u64,
        report: RollbackReport,
        count_stage: bool,
    ) -> Result<(), OverlayError> {
        let stage = self
            .namespace
            .stages
            .get(&id)
            .ok_or_else(|| OverlayError::refused("repair stage"))?;
        point(
            &self.faults,
            "overlay.stage.rollback_report",
            "before",
            report.seq,
        )?;
        observe::stage_rolled_back(
            report.seq,
            id,
            stage.path.as_deref(),
            report.old_size,
            report.restored_size,
            report.discarded_bytes,
            report.how,
        );
        self.summary.rolled_back_stages += u64::from(count_stage);
        self.summary.rolled_back_bytes = self
            .summary
            .rolled_back_bytes
            .saturating_add(report.discarded_bytes);
        Ok(())
    }

    /// Reconcile carried stages using the checkpoint bound by the installed image.
    pub(super) fn repair_installed_stages(
        &mut self,
        source: &mut impl ContentSource,
    ) -> Result<(), OverlayError> {
        let ids: Vec<_> = self.namespace.stages.keys().copied().collect();
        for id in ids {
            let stage = self
                .namespace
                .stages
                .get(&id)
                .ok_or_else(|| OverlayError::refused("repair stage"))?
                .clone();
            // Replay already verified and restored the live extents.
            self.repair_stage(id, &stage, stage.checkpoint(), None, source)?;
        }
        Ok(())
    }

    fn repair_stage(
        &mut self,
        id: u64,
        stage: &Stage,
        (content, anchor_size): (Option<GrainId>, u64),
        extent_anchor: Option<(GrainId, u64)>,
        source: &mut impl ContentSource,
    ) -> Result<bool, OverlayError> {
        let path = self.stage_path(id);
        let mut repaired = false;
        let mut cursor = 0;
        while cursor < stage.size {
            let boundary = stage
                .extents
                .values()
                .filter_map(|e| match e {
                    Record::WriteExtent { offset, length, .. } => Some((*offset, offset + length)),
                    _ => None,
                })
                .find(|(a, b)| *a <= cursor && cursor < *b);
            if let Some((_, end)) = boundary {
                if self.io.length(&path)?.unwrap_or(0) < 160 + end {
                    let (content, anchor_size) =
                        extent_anchor.ok_or_else(|| OverlayError::refused("live repair anchor"))?;
                    if end > anchor_size {
                        return Err(OverlayError::refused("live repair bounds"));
                    }
                    let n = usize_bound((end - cursor).min(BUFFER as u64))?;
                    let data = replay_verified(source, content, cursor, n, &self.faults)?;
                    write_step(
                        &mut self.io,
                        &self.faults,
                        "overlay.stage.write",
                        &path,
                        160 + cursor,
                        &data,
                        0,
                    )?;
                    cursor += n as u64;
                    repaired = true;
                    continue;
                }
                cursor = end.min(stage.size);
                continue;
            }
            let next_live = stage
                .extents
                .keys()
                .copied()
                .filter(|offset| *offset > cursor)
                .min()
                .unwrap_or(stage.size);
            let next_zero = stage
                .zeros
                .iter()
                .flat_map(|(a, b)| [*a, *b])
                .filter(|n| *n > cursor)
                .min()
                .unwrap_or(stage.size);
            let n = usize_bound(
                (stage.size - cursor)
                    .min(next_live - cursor)
                    .min(next_zero - cursor)
                    .min(BUFFER as u64),
            )?;
            let existing = self.io.read_at(&path, 160 + cursor, n)?;
            let mut data = vec![0u8; n];
            // Each chunk outside live extents is wholly inside or outside a zero
            // span. Fill it from the repair anchor up to its size and zero the rest.
            if let Some(content) = content
                && cursor < anchor_size
                && !stage.zeros.iter().any(|(a, b)| *a <= cursor && cursor < *b)
            {
                let count = usize_bound((anchor_size - cursor).min(n as u64))?;
                let fetched = replay_verified(source, content, cursor, count, &self.faults)?;
                data.get_mut(..count)
                    .ok_or_else(|| OverlayError::refused("repair range"))?
                    .copy_from_slice(&fetched);
            }
            if existing != data {
                write_step(
                    &mut self.io,
                    &self.faults,
                    "overlay.stage.write",
                    &path,
                    160 + cursor,
                    &data,
                    0,
                )?;
                repaired = true;
            }
            cursor += n as u64;
        }
        if self.io.length(&path)? != Some(160 + stage.size) {
            self.io.resize(&path, 160 + stage.size)?;
            repaired = true;
        }
        sync_step(&mut self.io, &self.faults, "overlay.stage.sync", &path, 0)?;
        Ok(repaired)
    }

    /// Verifies a live extent and remembers a short extent's unavailable anchor for selected proof.
    fn replay_extent(
        &mut self,
        id: u64,
        anchor: Option<(GrainId, u64)>,
        extent: &Record,
        source: &mut impl ContentSource,
        missing_anchors: Option<&mut BTreeSet<(GrainId, u64)>>,
    ) -> Result<Option<LiveExtentFailure>, OverlayError> {
        let Record::WriteExtent {
            offset,
            length,
            check,
            ..
        } = extent
        else {
            return Err(OverlayError::refused("not extent"));
        };
        let end = offset
            .checked_add(*length)
            .ok_or_else(|| OverlayError::refused("live extent bounds"))?;
        let stage_end = end
            .checked_add(160)
            .ok_or_else(|| OverlayError::refused("live extent bounds"))?;
        if self.io.length(&self.stage_path(id))?.unwrap_or(0) < stage_end {
            let mut read = |content, offset, length| {
                replay_verified(source, content, offset, length, &self.faults)
            };
            let evidence = anchored_extent(id, anchor, (*offset, end), check, &mut read);
            // A mirror can supply an extent without being the stage's checkpoint.
            if matches!(evidence, Err(OverlayError::ContentUnavailable))
                && let (Some(anchors), Some(anchor)) = (missing_anchors, anchor)
            {
                anchors.insert(anchor);
            }
            return Ok(evidence?.err());
        } else if self.check_extent(id, extent)?.is_none() {
            return Ok(Some(LiveExtentFailure::Mismatch));
        }
        Ok(None)
    }
}

/// Read a recorded write that the staging file no longer holds from its anchor
/// and check it. The outer error is a failed read.
pub(super) fn anchored_extent(
    id: u64,
    anchor: Option<(GrainId, u64)>,
    (offset, end): (u64, u64),
    check: &[u8; codec::CHECK_LEN],
    read: &mut impl FnMut(GrainId, u64, usize) -> Result<Vec<u8>, OverlayError>,
) -> Result<Result<Vec<u8>, LiveExtentFailure>, OverlayError> {
    let Some((content, anchor_size)) = anchor else {
        return Ok(Err(LiveExtentFailure::MissingAnchor));
    };
    if end > anchor_size {
        return Ok(Err(LiveExtentFailure::BeyondAnchor));
    }
    let mut fetched = Vec::with_capacity(usize_bound(end - offset)?);
    let mut cursor = offset;
    while cursor < end {
        let n = usize_bound((end - cursor).min(BUFFER as u64))?;
        fetched.extend_from_slice(&read(content, cursor, n)?);
        cursor += n as u64;
    }
    if codec::extent_check(id, offset, &fetched) != *check {
        return Ok(Err(LiveExtentFailure::RefetchedMismatch));
    }
    Ok(Ok(fetched))
}

fn replay_verified(
    source: &mut dyn super::ContentSource,
    content: granary_core::hash::GrainId,
    offset: u64,
    length: usize,
    faults: &FaultControl,
) -> Result<Vec<u8>, OverlayError> {
    point(faults, "overlay.replay.authenticated_read", "before", 0)?;
    verified(source, content, offset, length)
}

/// The directories below `overlay/` that belong to one volume.
#[derive(Debug, Default)]
pub(crate) struct VolumeAreas {
    /// Whether the volume has a directory in the given scope.
    pub own: bool,
    /// The digests of the other scopes that have a directory for the volume.
    pub others: Vec<String>,
}

impl VolumeAreas {
    /// Checks that no other scope has a directory for the volume.
    ///
    /// # Errors
    /// `second scope for volume`.
    pub(crate) fn check_no_others(&self) -> Result<(), OverlayError> {
        if self.others.is_empty() {
            Ok(())
        } else {
            Err(OverlayError::refused("second scope for volume"))
        }
    }
}

/// Finds the directories of `volume` in every scope and checks every name on
/// the way. Without `overlay/` there are none.
///
/// # Errors
/// `overlay/` cannot be read, a name or directory below it is foreign, or the
/// volume is being discarded.
pub(crate) fn find_volume_areas(
    io: &mut impl OverlayIo,
    root: &Path,
    scope: &str,
    volume: &VolumeName,
) -> Result<VolumeAreas, OverlayError> {
    let overlay = root.join("overlay");
    let mut areas = VolumeAreas::default();
    let scopes = match io.entries(&overlay) {
        Ok(scopes) => scopes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(areas),
        Err(error) => return Err(error.into()),
    };
    crate::overlay_discard::claims::gate(io, root, volume)?;
    for name in scopes {
        if !granary_core::retained_archive::is_scope_digest(name.as_bytes()) {
            return Err(OverlayError::refused("foreign scope"));
        }
        let path = overlay.join(&name);
        io.directory(&path)?;
        for entry in io.entries(&path)? {
            if granary_core::overlay_discard::DiscardName::parse(entry.as_bytes())
                .is_ok_and(|name| name.is_some())
            {
                continue; // The claim gate already validated this sibling.
            }
            if VolumeName::from_bytes(entry.as_bytes()).is_err() {
                return Err(OverlayError::refused("foreign volume"));
            }
            io.directory(&path.join(&entry))?;
            if entry != volume.as_str() {
                continue;
            }
            if name == scope {
                areas.own = true;
            } else {
                areas.others.push(name.clone());
            }
        }
    }
    Ok(areas)
}

/// Whether `area` holds only what a first start leaves when it is interrupted
/// before its `ownership` file exists.
///
/// The temporary files are such leftovers. `writer` is renamed into place
/// before `ownership`, and `ownership` before the first ownership-changing
/// request or journal write. The caller supplies the canonical writer record
/// if present. A first start writes it with ceiling
/// zero. A higher ceiling also remains when a used area lost its `ownership`
/// file, so such an area does not count as unused.
///
/// # Errors
/// The area or staging directory cannot be read, or a temporary file is
/// not a private regular file.
pub(crate) fn is_unused_area(
    io: &mut impl OverlayIo,
    area: &Path,
    writer: Option<&WriterRecord>,
) -> Result<bool, OverlayError> {
    let names = match io.entries(area) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        names => names?,
    };
    let named_writer = names.iter().any(|name| name == "writer");
    for name in &names {
        let path = area.join(name);
        let leftover = match name.as_str() {
            "staging" => io.entries(&path)?.is_empty(),
            "writer" => writer.is_some_and(|record| record.ceiling == 0),
            "ownership.tmp" if named_writer => io.length(&path)?.is_some(),
            "writer.tmp" if !named_writer => io.length(&path)?.is_some(),
            _ => false,
        };
        if !leftover {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Settle the namespace and journal before using overlay evidence.
/// # Errors
/// Returns a custody or persistence error before reading replay evidence.
pub(crate) fn settle_area(
    io: &mut impl OverlayIo,
    faults: &FaultControl,
    area: &Path,
) -> Result<(), OverlayError> {
    settle_area_at(io, faults, area).map_err(|(_, error)| error)
}

/// Syncs the overlay area, staging directory and journal before reading evidence.
/// # Errors
/// Returns the path and error of the failed custody check or persistence barrier.
pub(crate) fn settle_area_at(
    io: &mut impl OverlayIo,
    faults: &FaultControl,
    area: &Path,
) -> Result<(), (std::path::PathBuf, OverlayError)> {
    const BARRIER: &str = "overlay.open.barrier";
    fn at<E: Into<OverlayError>>(
        path: &Path,
    ) -> impl FnOnce(E) -> (std::path::PathBuf, OverlayError) {
        move |error| (path.to_owned(), error.into())
    }
    match io.directory(area) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(at(area)(error)),
    }
    point(faults, BARRIER, "area", 0).map_err(at(area))?;
    io.sync_directory(area).map_err(at(area))?;
    let staging = area.join("staging");
    match io.directory(&staging) {
        Ok(()) => {
            point(faults, BARRIER, "staging", 0).map_err(at(&staging))?;
            io.sync_directory(&staging).map_err(at(&staging))?;
        }
        // An interrupted directory establishment can precede every carrier.
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && io
                    .entries(area)
                    .map_err(at(area))?
                    .iter()
                    .all(|name| name == "writer.tmp") =>
        {
            return Ok(());
        }
        Err(error) => return Err(at(&staging)(error)),
    }
    // No production path renames or unlinks under unmerged/. An export writer needs a sync here.
    let journal = area.join("journal");
    if io.length(&journal).map_err(at(&journal))?.is_some() {
        point(faults, BARRIER, "journal", 0).map_err(at(&journal))?;
        io.sync(&journal).map_err(at(&journal))?;
    }
    Ok(())
}

fn establish_directories<P: OverlayIo>(
    io: &mut P,
    root: &Path,
    area: &Path,
) -> Result<(), OverlayError> {
    io.establish(root)?;
    let relative = area
        .strip_prefix(root)
        .map_err(|_| OverlayError::refused("overlay root"))?;
    let mut prefix = root.to_owned();
    for component in relative.components() {
        let parent = prefix.clone();
        prefix.push(component.as_os_str());
        io.create_directory(&prefix)?;
        if parent == root {
            io.establish(root)?;
        } else {
            io.sync_directory(&parent)?;
        }
        io.sync_directory(&prefix)?;
    }
    io.create_directory(&area.join("staging"))?;
    io.sync_directory(area)?;
    Ok(())
}

pub(crate) fn read_writer(
    io: &mut impl OverlayIo,
    path: &Path,
) -> Result<WriterRecord, OverlayError> {
    let length = io
        .length(path)?
        .ok_or_else(|| OverlayError::refused("writer missing"))?;
    let bytes = io.read_at(path, 0, 132)?;
    if bytes.len() as u64 != length || io.length(path)? != Some(length) {
        return Err(OverlayError::refused(
            "writer length changed or exceeded bound",
        ));
    }
    WriterRecord::decode(&bytes).map_err(|_| OverlayError::refused("writer decode"))
}

/// Reads the journal whole within its input budget.
/// # Errors
/// Returns an error if custody, I/O, or the journal's length check fails.
pub(crate) fn read_journal(io: &mut impl OverlayIo, path: &Path) -> Result<Vec<u8>, OverlayError> {
    let length = io
        .length(path)?
        .ok_or_else(|| OverlayError::refused("journal missing"))?;
    if length > codec::JOURNAL_MAX as u64 {
        return Err(OverlayError::refused("journal input budget"));
    }
    let bytes = io.read_at(path, 0, codec::JOURNAL_MAX + 1)?;
    if bytes.len() as u64 != length
        || bytes.len() > codec::JOURNAL_MAX
        || io.length(path)? != Some(length)
    {
        return Err(OverlayError::refused(
            "journal input changed or exceeded budget",
        ));
    }
    Ok(bytes)
}

/// The journal in the overlay area `area`, read before any overlay opens on
/// it: `None` when there is none, else its header and whether it is clean
/// as a carry finds it, with no staging file beside it: anything else holds
/// work, or leftovers only a replay on its own base removes. A journal that
/// does not scan, or that another writer wrote, refuses as replay refuses it.
/// # Errors
/// `journal fenced`, `writer ceiling or identity`, the journal's input
/// budget, the writer file's own refusal, or the area's I/O.
pub(crate) fn journal_condition(
    io: &mut impl OverlayIo,
    area: &Path,
) -> Result<Option<(JournalHeader, bool)>, OverlayError> {
    journal_condition_with(io, area, |_| ())
}

/// Returns the journal's header and whether its records and staging are clean, or `None` if absent.
/// Calls `inspect` with the clean journal bytes before checking whether staging is empty.
/// # Errors
/// The journal scan, writer binding or area I/O may refuse.
pub(crate) fn journal_condition_with(
    io: &mut impl OverlayIo,
    area: &Path,
    inspect: impl FnOnce(&[u8]),
) -> Result<Option<(JournalHeader, bool)>, OverlayError> {
    let Some((scan, clean)) = scan_area_journal(io, area, |bytes, writer| {
        let (scan, clean) = super::replacement::scan_clean(bytes, writer)?;
        if clean {
            inspect(bytes);
        }
        Some((scan, clean))
    })?
    else {
        return Ok(None);
    };
    let clean = clean && io.entries(&area.join("staging"))?.is_empty();
    Ok(Some((scan.header, clean)))
}

/// Scans the journal and checks whether its records prove there is no work to publish.
/// The check uses journal records alone. It ignores a torn tail and returns
/// `None` if the journal is absent. An open boundary or a landed commit also
/// counts as work: it needs settlement or installation before the rest of the
/// journal can be judged.
///
/// # Errors
/// The area's I/O, discard gate, journal scan or writer binding may refuse.
pub(crate) fn scan_journal_condition(
    io: &mut impl OverlayIo,
    area: &Path,
) -> Result<Option<(codec::JournalScan, bool)>, OverlayError> {
    scan_area_journal(io, area, |bytes, _| {
        let header = JournalHeader::decode(bytes.get(..codec::JOURNAL_HEADER_LEN)?).ok()?;
        // A truncate needs the size before admission changes it. The codec's
        // prefix state supplies that size without opening the base tree.
        let mut prefix = JournalState::new(&header);
        let mut unchanged = true;
        let mut created = BTreeMap::new();
        let scan = codec::scan_journal_with(bytes, |_, record| {
            if unchanged {
                unchanged = match record {
                    Record::Create {
                        at,
                        kind: codec::CreateKind::File { stage_id, .. },
                    } => created.insert(*stage_id, at.clone()).is_none(),
                    Record::Delete {
                        at,
                        kind: codec::DeleteKind::File { stage_id: Some(id) },
                    } => created.remove(id).as_ref() == Some(at),
                    Record::WriteExtent { stage_id, .. } | Record::Truncate { stage_id, .. }
                        if created.contains_key(stage_id) =>
                    {
                        true
                    }
                    Record::LandedCommit { .. } => false,
                    _ => !dirty_record(record, |id| prefix.stage(id).map(|stage| stage.size)),
                } && prefix.admit(record).is_ok();
            }
        })
        .ok()?;
        unchanged &= created.is_empty() && scan.state.open_boundaries().next().is_none();
        Some((scan, unchanged))
    })
}

/// Reads and scans an optional journal under the area's discard and writer gates.
fn scan_area_journal(
    io: &mut impl OverlayIo,
    area: &Path,
    scan: impl FnOnce(&[u8], &WriterRecord) -> Option<(codec::JournalScan, bool)>,
) -> Result<Option<(codec::JournalScan, bool)>, OverlayError> {
    crate::overlay_discard::claims::gate_area(io, area)?;
    let path = area.join("journal");
    if io.length(&path)?.is_none() {
        return Ok(None);
    }
    let writer = read_writer(io, &area.join("writer"))?;
    let bytes = read_journal(io, &path)?;
    check_scan(scan(&bytes, &writer), &writer).map(Some)
}

/// Check the exported files in `unmerged` against the area's journal, as a
/// replay does. Settled exports and a missing or empty folder pass.
/// # Errors
/// The refusal of a replay for damaged or unresolved exports, or I/O.
pub(crate) fn check_unmerged(
    io: &mut impl OverlayIo,
    area: &Path,
    journal: Option<&[u8]>,
) -> Result<(), OverlayError> {
    let folder = area.join("unmerged");
    match io.directory(&folder) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(()) => io.sync_directory(&folder)?,
        // The inventory names a custody failure of the folder more exactly.
        Err(error) => {
            super::unmerged::inventory(io, area, u64::MAX)?;
            return Err(error.into());
        }
    }
    // Admission has no mount quota. On disk, inventory caps the scan at
    // 4,096 entries, streams payloads in fixed-size chunks, and checks a
    // 30-second deadline between reads.
    let inventory = super::unmerged::inventory(io, area, u64::MAX)?;
    if inventory.entries.is_empty() {
        return Ok(());
    }
    let journal =
        journal.ok_or_else(|| OverlayError::refused("journal missing beside unmerged"))?;
    super::unmerged::classify(inventory, Some(journal)).map(|_| ())
}

/// Scans the journal and checks its writer binding and whether its records are clean.
/// # Errors
/// Refuses if the journal cannot be scanned or its writer identity or ceiling differs.
pub(crate) fn scan_journal_clean(
    bytes: &[u8],
    writer: &WriterRecord,
) -> Result<(codec::JournalScan, bool), OverlayError> {
    check_scan(super::replacement::scan_clean(bytes, writer), writer)
}

/// Checks that a journal could be scanned and belongs to `writer`.
fn check_scan(
    scanned: Option<(codec::JournalScan, bool)>,
    writer: &WriterRecord,
) -> Result<(codec::JournalScan, bool), OverlayError> {
    let (scan, clean) = scanned.ok_or_else(|| OverlayError::refused("journal fenced"))?;
    scan.check_writer(writer)
        .map_err(|_| OverlayError::refused("writer ceiling or identity"))?;
    Ok((scan, clean))
}

/// Removes a `journal.next` that an interrupted replacement left, durably.
/// Until its rename `journal` is the valid one, so the temporary proves nothing.
pub(super) fn remove_journal_temporary(
    io: &mut impl OverlayIo,
    area: &Path,
) -> Result<(), OverlayError> {
    let next = area.join("journal.next");
    if io.length(&next)?.is_some() {
        io.remove(&next)?;
        io.sync_directory(area)?;
    }
    Ok(())
}

/// Removes the temporary of an interrupted journal replacement before an
/// overlay opens on `area`, so that its bytes do not count against the cap.
/// A scannable prefix bound to the writer is enough, including an older
/// version or a torn tail. The temporary stays if the journal is absent.
/// The caller holds the store lock.
///
/// # Errors
/// The refusals of [`scan_journal_condition`], or the area's I/O. A refused
/// journal keeps its temporary.
pub(crate) fn remove_interrupted_journal_temporary(
    io: &mut impl OverlayIo,
    area: &Path,
) -> Result<(), OverlayError> {
    if io.length(&area.join("journal.next"))?.is_none()
        || scan_journal_condition(io, area)?.is_none()
    {
        return Ok(());
    }
    remove_journal_temporary(io, area)
}

pub(crate) struct OpenBoundary {
    pub(crate) publication: [u8; 16],
    pub(crate) candidate: GrainId,
    pub(crate) fenced: bool,
}

/// Landed commit records in the overlay journal before the overlay opens.
/// The same bounded, stable read and writer binding used by replay applies.
pub(crate) struct LandedJournal {
    pub(crate) sealed: Option<(JournalHeader, Vec<u8>, codec::ResidualDisposition)>,
    pub(crate) commits: Vec<(u64, granary_core::hash::GrainId, u64)>,
    pub(crate) refreshes: Vec<(u64, granary_core::hash::GrainId)>,
    pub(crate) registrations: Vec<(u64, granary_core::hash::GrainId)>,
    pub(crate) file_receipts: Vec<(u64, granary_core::hash::GrainId)>,
    pub(crate) boundaries: std::collections::BTreeMap<u64, ([u8; 16], granary_core::hash::GrainId)>,
    pub(crate) highest_generation: u64,
    /// The newest boundary, including one already answered by a landing.
    pub(crate) latest_boundary: Option<u64>,
    /// Boundaries no landed commit answered, in journal order.
    pub(crate) open: Vec<OpenBoundary>,
    pub(crate) complete_framing: bool,
}

impl LandedJournal {
    pub(crate) fn registration_of(&self, selected: granary_core::hash::GrainId) -> Option<u64> {
        self.registrations
            .iter()
            .rev()
            .find_map(|(seq, root)| (*root == selected).then_some(*seq))
    }
}

pub(crate) fn landed_commits(
    io: &mut impl OverlayIo,
    area: &Path,
) -> Result<LandedJournal, OverlayError> {
    crate::overlay_discard::claims::gate_area(io, area)?;
    let path = area.join("journal");
    if io.length(&path)?.is_none() {
        return Ok(LandedJournal {
            sealed: None,
            commits: Vec::new(),
            boundaries: std::collections::BTreeMap::new(),
            refreshes: Vec::new(),
            registrations: Vec::new(),
            file_receipts: Vec::new(),
            highest_generation: 0,
            latest_boundary: None,
            open: Vec::new(),
            complete_framing: false,
        });
    }
    let writer = read_writer(io, &area.join("writer"))?;
    let bytes = read_journal(io, &path)?;
    scan_landed_commits(bytes, &writer)
}

pub(crate) fn refusal_report_journal(
    io: &mut impl OverlayIo,
    area: &Path,
    writer: &WriterRecord,
    cap: u64,
) -> Result<(LandedJournal, std::collections::BTreeMap<String, u64>), OverlayError> {
    let bytes = read_journal(io, &area.join("journal"))?;
    let raw = super::unmerged::inventory(io, area, cap)?;
    let lengths = super::unmerged::classify(raw, Some(&bytes))?
        .into_iter()
        .collect();
    let journal = scan_landed_commits(bytes, writer)?;
    if !journal.complete_framing {
        return Err(OverlayError::PendingReconciliation);
    }
    Ok((journal, lengths))
}

fn scan_landed_commits(
    bytes: Vec<u8>,
    writer: &WriterRecord,
) -> Result<LandedJournal, OverlayError> {
    let mut commits = Vec::new();
    let mut refreshes = Vec::new();
    let mut registrations = Vec::new();
    let mut file_receipts = Vec::new();
    let mut boundaries = std::collections::BTreeMap::new();
    let scan = codec::scan_journal_with(&bytes, |seq, record| match record {
        Record::LandedCommit {
            boundary_seq,
            landed_root,
            landed_seq,
        } => commits.push((*boundary_seq, *landed_root, *landed_seq)),
        Record::IntentRegistered {
            generation,
            prepared_root,
            cause,
        } => {
            registrations.push((seq, *prepared_root));
            if *cause == codec::IntentCause::LandedRefresh {
                refreshes.push((*generation, *prepared_root));
            }
        }
        Record::FileSynced { prepared_root, .. } => file_receipts.push((seq, *prepared_root)),
        Record::CommitBoundary {
            publication_id,
            candidate,
            ..
        }
        | Record::ProjectedBoundary {
            publication_id,
            candidate,
            ..
        } => {
            boundaries.insert(seq, (*publication_id, *candidate));
        }
        _ => {}
    })
    .map_err(|_| OverlayError::refused("journal fenced"))?;
    scan.check_writer(writer)
        .map_err(|_| OverlayError::refused("writer ceiling or identity"))?;
    let mut open = Vec::new();
    for boundary in scan.state.open_boundaries() {
        let (publication, candidate) = *boundaries
            .get(&boundary)
            .ok_or_else(|| OverlayError::refused("journal fenced"))?;
        let fenced = scan
            .state
            .commit_progress(&publication)
            .is_some_and(|progress| progress.fenced);
        open.push(OpenBoundary {
            publication,
            candidate,
            fenced,
        });
    }
    let complete_framing = scan.end == codec::JournalEnd::Clean;
    let sealed = scan
        .state
        .residual_disposition()
        .copied()
        .map(|choice| (scan.header, bytes, choice));
    Ok(LandedJournal {
        sealed,
        commits,
        refreshes,
        registrations,
        file_receipts,
        highest_generation: scan.state.highest_generation(),
        latest_boundary: boundaries.last_key_value().map(|(seq, _)| *seq),
        boundaries,
        open,
        complete_framing,
    })
}

pub(super) fn next_incarnation() -> Result<u64, OverlayError> {
    // Process identity plus a never-reused counter binds capabilities and query observations
    // across facades and repeated opens within the same mediator process.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.try_update(
        std::sync::atomic::Ordering::Relaxed,
        std::sync::atomic::Ordering::Relaxed,
        |n| n.checked_add(1),
    )
    .map_err(|_| OverlayError::refused("incarnation exhaustion"))
}

/// Whether `record` leaves local work an ordinary commit still owes, folded
/// using the stage size before the record. A truncate with unknown size is
/// treated as a change. A same-size truncate, rebind, detached recreate,
/// rollback, sync receipt and publication record add no unpublished work.
pub(super) fn dirty_record(record: &Record, stage_size: impl FnOnce(u64) -> Option<u64>) -> bool {
    match record {
        Record::Truncate { stage_id, new_size } => stage_size(*stage_id) != Some(*new_size),
        Record::Create { .. }
        | Record::RecreateFile { at: Some(_), .. }
        | Record::StageBind {
            cause: codec::BindCause::CopyUp,
            ..
        }
        | Record::WriteExtent { .. }
        | Record::Move { .. }
        | Record::Replace { .. }
        | Record::Delete { .. }
        | Record::SetattrExec { .. } => true,
        Record::StageBind {
            cause: codec::BindCause::Rebind,
            ..
        }
        | Record::RecreateFile { at: None, .. }
        | Record::StageRollback { .. }
        | Record::FileSynced { .. }
        | Record::IntentRegistered { .. }
        | Record::CommitBoundary { .. }
        | Record::LandedCommit { .. }
        | Record::CommitAttempt { .. }
        | Record::CommitFence { .. }
        | Record::ProjectedBoundary { .. }
        | Record::ResidualDisposition(_) => false,
    }
}

#[cfg(test)]
mod tests;
