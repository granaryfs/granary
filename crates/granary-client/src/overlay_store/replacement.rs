// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Landing, rejection and adoption replacements, with a split build/install
//! transaction interface.

use super::{
    BTreeMap, CapacityExhaustion, CapacityMeasurement, CompletionReserve, ContentSource, GrainId,
    JournalHeader, JournalState, LandedProof, MarkState, Name, Namespace, OverlayEntry,
    OverlayError, OverlayIo, OverlayKind, OverlayReadiness, OverlayStore, OwnershipStatus, Record,
    StagingHeader, Store, WriterRecord, codec,
    cut_operation::{self, CutOperation},
    local_content::LocalContent,
    point,
    recovery::{RollbackReport, remove_journal_temporary},
    state::Stage,
    sync_step, write_step,
};
use crate::RejectionProof;
use granary_core::sheaf::Timestamp;
use std::collections::BTreeSet;

mod recovered;
pub(crate) use recovered::{RecoveredSuffix, RecoveryPrefix};

/// The identities a replacement did not carry from the view it replaced.
///
/// A path keeps its overlay inode only when its identity is unchanged:
/// the same kind discriminant, and the same stage, or a retired stage whose
/// captured version is what landed, or the same kind and exec bit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ViewChange {
    /// Sorted by path: every new path given a fresh inode, and every old path
    /// absent from the new view whose ancestors are not listed themselves.
    pub paths: Vec<PathChange>,
    /// Each old inode the replacement did not carry, with its old entry,
    /// including every entry under a removed directory.
    pub retired: BTreeMap<u64, OverlayEntry>,
    /// When each retired inode last changed through this mount, if it did.
    pub modified: BTreeMap<u64, Timestamp>,
    /// The time the mount gives to every listed path, where it gives one.
    pub time: Option<Timestamp>,
}

/// One path whose identity a replacement changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChange {
    pub path: Vec<Name>,
    /// The old view's inode at this path, if it had an entry there.
    pub old: Option<u64>,
    /// The fresh inode, or `None` where the new view has no entry here.
    pub new: Option<u64>,
}

#[derive(Debug)]
pub struct ReplacementPlan {
    proof: LandedProof,
    original: JournalHeader,
    source: ImageSource,
    reconciliation: super::residual_inventory::ReconciliationPlan,
}

/// What a replacement's image is rebuilt from at its install.
#[derive(Debug)]
enum ImageSource {
    /// The landing `proof` records.
    Landing,
    /// The removal of one rejected boundary, with its non-landing evidence.
    Rejected(u64, [u8; 16], Option<RejectionProof>, bool),
    /// A header-only journal on the verified base `proof` names, with the
    /// proved source bytes when replacing a live journal.
    Adopted(Option<Vec<u8>>),
    RecoveredSuffix(RecoveredSuffix),
}

#[cfg(test)]
std::thread_local! {
    pub(super) static FOLD_FAULT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// A projected boundary's seal as its replay rebuilds it: the namespace at its
/// cursor, the sealed effects and the projection of its saved selection.
#[derive(Debug)]
pub(super) struct ProjectedPrefix {
    pub through: u64,
    /// Journal cursor whose payload each covered stage projects.
    pub coverage: BTreeMap<u64, u64>,
    /// Recovery's canonical equality proofs for trailing rewrites.
    pub unchanged: Option<BTreeSet<u64>>,
    pub namespace: Namespace,
    pub sealed: super::SyncBoundary,
    pub projection: super::PreparedProjection,
}

struct Image {
    bytes: Vec<u8>,
    scan: codec::JournalScan,
    namespace: Namespace,
    retired: Vec<u64>,
    through_seq: u64,
    /// For a projected landing, the source seqs of the residual's dirty work;
    /// a whole-tree landing keeps the work after `through_seq` instead.
    residual_dirty: Option<Vec<u64>>,
    recovered_dirty: Option<Vec<super::DirtySpan>>,
}

impl Image {
    /// Return the file of `cut` to this image's checkpoint. As in a replay, the
    /// discarded bytes are those of the live extents recorded after the last
    /// receipt, with the kept parts that have no record.
    /// # Errors
    /// `stage missing` if the image dropped the file: its later write is not in
    /// any commit, so an image without it is wrong.
    fn roll_back(&mut self, cut: &CutOperation) -> Result<RollbackReport, OverlayError> {
        let id = cut.stage_id;
        let stage = self
            .namespace
            .stages
            .get(&id)
            .ok_or_else(|| OverlayError::refused("stage missing"))?;
        // The live extent at an offset is the last one recorded there.
        let mut unsynced = BTreeSet::new();
        codec::scan_journal_with(&self.bytes, |_, record| match record {
            Record::WriteExtent {
                stage_id, offset, ..
            } if *stage_id == id => {
                unsynced.insert(*offset);
            }
            Record::FileSynced { stage_id, .. } if *stage_id == id => unsynced.clear(),
            _ => {}
        })
        .map_err(|_| OverlayError::refused("replacement final rescan"))?;
        let discarded_bytes =
            cut.missing_bytes() + stage.extent_bytes(|offset| unsynced.contains(offset));
        let old_size = stage.size;
        let (_, restored_size) = stage.checkpoint();
        let record = stage.rollback_record(id, discarded_bytes);
        let mut prospective = self.scan.state.clone();
        let seq = prospective.next_seq();
        append_image(
            &mut self.bytes,
            &self.scan.header,
            &mut prospective,
            &mut self.namespace,
            &record,
        )?;
        self.scan = codec::scan_journal(&self.bytes)
            .map_err(|_| OverlayError::refused("replacement final rescan"))?;
        Ok(RollbackReport {
            seq,
            old_size,
            restored_size,
            discarded_bytes,
            how: crate::observe::RollbackMethod::RolledBack,
        })
    }
}

impl<P: OverlayIo> OverlayStore<P> {
    fn rebuilt_image(
        &mut self,
        result: Result<Image, OverlayError>,
    ) -> Result<Image, OverlayError> {
        if matches!(result, Err(OverlayError::Poisoned)) {
            self.poison();
        }
        result
    }

    fn verify_reconciliation(
        &mut self,
        plan: &super::residual_inventory::ReconciliationPlan,
    ) -> Result<(), OverlayError> {
        for (&id, expected) in plan.stages() {
            let path = self.stage_path(id);
            let length = expected
                .size
                .checked_add(160)
                .ok_or_else(|| OverlayError::refused("residual reconciliation changed"))?;
            if self.io.length(&path)? != Some(length) {
                return Err(OverlayError::refused("residual reconciliation changed"));
            }
            let header = StagingHeader::decode(&self.io.read_at(&path, 0, 160)?)
                .map_err(|_| OverlayError::refused("residual reconciliation changed"))?;
            if header != expected.header {
                return Err(OverlayError::refused("residual reconciliation changed"));
            }
            let mut hash = codec::ResidualPayloadHasher::new(id, expected.size);
            let mut offset = 0u64;
            while offset < expected.size {
                let length = usize::try_from((expected.size - offset).min(super::BUFFER as u64))
                    .map_err(|_| OverlayError::refused("residual reconciliation changed"))?;
                let bytes = self
                    .io
                    .read_at(&path, 160_u64.saturating_add(offset), length)?;
                if bytes.len() != length {
                    return Err(OverlayError::refused("residual reconciliation changed"));
                }
                hash.update(&bytes);
                offset = offset.saturating_add(
                    u64::try_from(length)
                        .map_err(|_| OverlayError::refused("residual reconciliation changed"))?,
                );
            }
            if hash.finalize() != expected.payload_check {
                return Err(OverlayError::refused("residual reconciliation changed"));
            }
        }
        Ok(())
    }

    pub(crate) fn commit_entries(
        &mut self,
        boundary: u64,
        publication: [u8; 16],
    ) -> Result<Vec<OverlayEntry>, OverlayError> {
        let old = self.journal_bytes()?;
        let mut entries = commit_entries(&self.base, &old, boundary, publication)?;
        self.view_inodes(&mut entries);
        Ok(entries)
    }
    /// The replay numbers inodes in fold order, which the view need not share:
    /// a landing looks a retired stage's captured entry up by the view's inode.
    /// A stage's inode follows its entry through moves, so a staged entry takes
    /// it from the view; no other entry is looked up.
    fn view_inodes(&self, entries: &mut [OverlayEntry]) {
        for entry in entries {
            entry.inode = entry
                .stage_id
                .and_then(|id| self.namespace.stages.get(&id))
                .map_or(0, |stage| stage.inode);
        }
    }
    /// The candidate entries of a projected boundary: the projection its seal
    /// made, rebuilt from the base and the journal through its through seq with
    /// the saved selection. Every file enters at an immutable payload, the
    /// selected file at its saved content and size and every other at its base
    /// or synced payload, so the retained candidate's manifest must match each
    /// one. Later staging is never read.
    pub(crate) fn projected_commit_entries(
        &mut self,
        boundary: u64,
        publication: [u8; 16],
    ) -> Result<Vec<OverlayEntry>, OverlayError> {
        let old = self.journal_bytes()?;
        let prefix = projected_prefix(
            &self.replay_context()?,
            &self.base,
            &old,
            boundary,
            publication,
        )?;
        let mut entries = prefix.projection.entries().to_vec();
        self.view_inodes(&mut entries);
        Ok(entries)
    }
    /// The stages a handle or capture holds, and the named stages a whole-tree
    /// sync would not select, synced at a recorded boundary with nothing
    /// since, each with that checkpoint's content and size.
    fn residual_inputs(
        &self,
    ) -> Result<(BTreeSet<u64>, super::residual::Checkpoints), OverlayError> {
        let mut held = BTreeSet::new();
        let mut clean = BTreeMap::new();
        for (&id, stage) in &self.namespace.stages {
            if stage.is_held() {
                held.insert(id);
            }
            if let Some(mark) = stage.mark
                && stage.path.is_some()
                && stage.checkpoint_boundary.is_some()
                && self.checkpoint_dirty(id, stage)?.is_empty()
            {
                clean.insert(id, (mark.content, mark.synced_size));
            }
        }
        Ok((held, clean))
    }
    /// A copy of everything the residual of the projected boundary at
    /// `boundary` is built from: the journal, base, held and clean stages and
    /// the replay context. Taking it is short; building from it needs no lock.
    /// # Errors
    /// Refuses unreadable journal bytes or live stage state.
    pub(crate) fn residual_snapshot(
        &mut self,
        boundary: u64,
        publication: [u8; 16],
    ) -> Result<super::ResidualSnapshot, OverlayError> {
        let (held, clean) = self.residual_inputs()?;
        Ok(super::ResidualSnapshot {
            journal: self.journal_bytes()?,
            base: self.base.clone(),
            held,
            clean,
            context: self.replay_context()?,
            boundary,
            publication,
        })
    }
    /// The image a landing installs over `old`: a projected boundary's
    /// residual over the landed entries, else the whole-tree suffix.
    fn landing_image(
        &mut self,
        old: &[u8],
        proof: &LandedProof,
        reconciliation: &super::residual_inventory::ReconciliationPlan,
    ) -> Result<Image, OverlayError> {
        let mut boundary = None;
        codec::scan_journal_with(old, |seq, record| {
            if seq == proof.boundary_seq {
                match record {
                    Record::CommitBoundary { publication_id, .. } => {
                        boundary = Some((*publication_id, false));
                    }
                    Record::ProjectedBoundary { publication_id, .. } => {
                        boundary = Some((*publication_id, true));
                    }
                    _ => {}
                }
            }
        })
        .map_err(|_| OverlayError::refused("landing scan"))?;
        let (held, clean) = self.residual_inputs()?;
        let Some((publication, true)) = boundary else {
            if let (Some(file), Some((publication, false))) = (&mut self.waiting, boundary) {
                let captured = commit_entries(&self.base, old, proof.boundary_seq, publication)?;
                let path = captured
                    .iter()
                    .find(|entry| entry.stage_id == Some(file.stage_id))
                    .map(|entry| entry.path.as_slice());
                file.record_landing(proof, path);
            }
            return build(old, &self.base, proof, &self.writer, reconciliation, &held);
        };
        let prefix = projected_prefix(
            &self.replay_context()?,
            &self.base,
            old,
            proof.boundary_seq,
            publication,
        )?;
        if let Some(file) = &mut self.waiting {
            let path = prefix
                .projection
                .stage_projections()
                .iter()
                .find(|stage| {
                    stage.stage_id == file.stage_id && stage.content_boundary == prefix.through
                })
                .map(|stage| stage.path.as_slice());
            file.record_landing(proof, path);
        }
        let residual =
            super::residual::residual(old, &self.base, &prefix, &held, &clean, reconciliation)?;
        build_projected(old, proof, &self.writer, &prefix, residual)
    }
    /// Build without the journal mutex. The caller can end this local transaction,
    /// admit more writes, then install; the final copy rereads the retained suffix.
    /// # Errors
    /// Refuses invalid context, pending readiness, custody or persistence failures,
    /// and admission beyond the configured bounds. Evidence is preserved.
    pub fn prepare_replacement(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        proof: LandedProof,
    ) -> Result<ReplacementPlan, OverlayError> {
        self.prepare_replacement_with_reconciliation(
            store,
            ownership,
            proof,
            super::residual_inventory::ReconciliationPlan::default(),
        )
    }

    fn prepare_replacement_with_reconciliation(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        proof: LandedProof,
        reconciliation: super::residual_inventory::ReconciliationPlan,
    ) -> Result<ReplacementPlan, OverlayError> {
        self.check(store, ownership)?;
        if !self.replayed || self.readiness == OverlayReadiness::PendingReconciliation {
            return Err(OverlayError::PendingReconciliation);
        }
        let old = self.journal_bytes()?;
        let result = self.landing_image(&old, &proof, &reconciliation);
        let image = self.rebuilt_image(result)?;
        let original = codec::scan_journal(&old)
            .map_err(|_| OverlayError::refused("replacement source"))?
            .header;
        let path = self.area.join("journal.next");
        if self.io.length(&path)?.is_some() {
            return Err(OverlayError::refused(
                "replacement temporary already exists",
            ));
        }
        self.admit_image(0, image.bytes.len() as u64)?;
        self.point("overlay.replace.build", "before", 0)?;
        self.io.create(&path)?;
        if let Err(e) = write_step(
            &mut self.io,
            &self.faults,
            "overlay.replace.build",
            &path,
            0,
            &image.bytes,
            0,
        ) {
            self.poison();
            return Err(e);
        }
        Ok(ReplacementPlan {
            proof,
            original,
            source: ImageSource::Landing,
            reconciliation,
        })
    }

    /// Admit a journal image of `image` bytes beside the area's files and the
    /// ownership reserve. `replaced` bytes of those files are the image's own
    /// earlier copy.
    fn admit_image(&mut self, replaced: u64, image: u64) -> Result<(), OverlayError> {
        self.capacity_exhaustion = None;
        let charged = self.charge();
        let charged = self
            .report_capacity_overflow(charged)?
            .saturating_sub(replaced);
        let reserved = self.config.ownership_completion_reserve;
        let minimum = charged
            .checked_add(image)
            .and_then(|n| n.checked_add(reserved));
        if minimum.is_some_and(|n| n <= self.config.cap) {
            return Ok(());
        }
        self.capacity_exhaustion = Some(CapacityExhaustion::Measured(CapacityMeasurement {
            minimum,
            cap: self.config.cap,
            charged,
            reserved,
            captured: 0,
            needed: image,
        }));
        self.report_no_space(Err(OverlayError::no_space()))
    }

    /// Remove one uncharged, unfenced boundary without absorbing overlay effects.
    /// Charged boundaries require retained no-write evidence.
    pub(crate) fn replace_rejected(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        boundary: u64,
        publication: [u8; 16],
    ) -> Result<(), OverlayError> {
        self.replace_rejected_with_proof(store, ownership, boundary, publication, None)
    }

    /// Remove a sole unfenced boundary; charges require bound non-landing evidence.
    pub(crate) fn replace_rejected_with_proof(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        boundary: u64,
        publication: [u8; 16],
        no_write: Option<RejectionProof>,
    ) -> Result<(), OverlayError> {
        self.replace_rejected_inner(store, ownership, boundary, publication, no_write, false)
    }

    /// Strip a fenced boundary atomically with its attempt-bound settlement proof.
    pub(crate) fn replace_rejected_fenced(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        boundary: u64,
        publication: [u8; 16],
        proof: RejectionProof,
    ) -> Result<(), OverlayError> {
        self.replace_rejected_inner(store, ownership, boundary, publication, Some(proof), true)
    }

    fn replace_rejected_inner(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        boundary: u64,
        publication: [u8; 16],
        no_write: Option<RejectionProof>,
        fenced: bool,
    ) -> Result<(), OverlayError> {
        self.check(store, ownership)?;
        if !self.replayed || !self.snapshots.is_empty() {
            return Err(OverlayError::PendingReconciliation);
        }
        let old = self.journal_bytes()?;
        let result = build_rejected(
            &old,
            &self.base,
            boundary,
            publication,
            no_write.as_ref(),
            fenced,
            &self.writer,
        );
        let image = self.rebuilt_image(result)?;
        let path = self.area.join("journal.next");
        if self.io.length(&path)?.is_some() {
            return Err(OverlayError::refused(
                "replacement temporary already exists",
            ));
        }
        self.admit_image(0, image.bytes.len() as u64)?;
        let original = image.scan.header;
        let proof = LandedProof {
            boundary_seq: boundary,
            landed_root: original.base_root,
            landed_seq: original.base_seq,
            captured_entries: self.base.clone(),
            entries: self.base.clone(),
        };
        self.io.create(&path)?;
        self.install_replacement(
            store,
            ownership,
            ReplacementPlan {
                proof,
                original,
                source: ImageSource::Rejected(boundary, publication, no_write, fenced),
                reconciliation: super::residual_inventory::ReconciliationPlan::default(),
            },
        )
        .map(|_| ())
    }
    /// Returns the identities the replacement did not carry from the current view.
    /// # Errors
    /// Refuses invalid context, pending readiness, custody or persistence failures,
    /// and admission beyond the configured bounds. Evidence is preserved.
    pub fn install_replacement(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        plan: ReplacementPlan,
    ) -> Result<ViewChange, OverlayError> {
        self.install_replacement_with_content(store, ownership, plan, &mut LocalContent::new(store))
    }

    /// Installs the replacement using `content` and cleans up a failed build before the switch.
    fn install_replacement_with_content(
        &mut self,
        store: &Store,
        ownership: &OwnershipStatus,
        plan: ReplacementPlan,
        content: &mut impl ContentSource,
    ) -> Result<ViewChange, OverlayError> {
        let result = match self.check(store, ownership) {
            Ok(()) => self.install_plan(plan, content),
            Err(OverlayError::PendingReconciliation) => Err(OverlayError::PendingReconciliation),
            Err(e) => return Err(e),
        };
        self.completion_credit = 0;
        // The canonical journal is still authoritative before the switch.
        // A consumed build cannot prevent a later independent preparation.
        if result.is_err()
            && self.readiness != OverlayReadiness::Poisoned
            && let Err(e) = remove_journal_temporary(&mut self.io, &self.area)
        {
            self.poison();
            return Err(e);
        }
        result
    }
    /// Installs a validated replacement with any rollback waiting for that settlement.
    fn install_plan(
        &mut self,
        mut plan: ReplacementPlan,
        content: &mut impl ContentSource,
    ) -> Result<ViewChange, OverlayError> {
        if self.journal.lock().map_err(Self::lock_error)?.header != plan.original {
            return Err(OverlayError::refused("stale replacement plan"));
        }
        self.verify_reconciliation(&plan.reconciliation)?;
        let proved = match &mut plan.source {
            ImageSource::Adopted(proved) => proved.take(),
            _ => None,
        };
        let live_adoption = proved.is_some();
        let (old, cut) = match proved {
            Some(bytes) => (bytes, None),
            None => self.prepare_replacement_source()?,
        };
        let result = match &plan.source {
            ImageSource::Rejected(boundary, publication, no_write, fenced) => build_rejected(
                &old,
                &self.base,
                *boundary,
                *publication,
                no_write.as_ref(),
                *fenced,
                &self.writer,
            ),
            ImageSource::Landing => self.landing_image(&old, &plan.proof, &plan.reconciliation),
            ImageSource::Adopted(_) => build_adopted(&old, &plan.proof, &self.writer),
            ImageSource::RecoveredSuffix(suffix) => self.recovered_image(&old, &plan.proof, suffix),
        };
        let mut image = self.rebuilt_image(result)?;
        let current = self.namespace.clone();
        if matches!(plan.source, ImageSource::Adopted(_)) {
            image.retired.extend(current.stages.keys().copied());
        }
        let (mut view_change, stale_marks) =
            self.prepare_replacement_view(&plan, &current, &mut image)?;
        let rolled_back = match &cut {
            Some(cut) => Some((cut.stage_id, image.roll_back(cut)?)),
            None => None,
        };
        let old_scan = codec::scan_journal(&old)
            .map_err(|_| OverlayError::refused("replacement source scan"))?;
        if image.scan.state.next_stage_id() != old_scan.state.next_stage_id()
            || image.scan.state.highest_generation() != old_scan.state.highest_generation()
        {
            return Err(OverlayError::refused("replacement final counters"));
        }
        let pending = self.switch_replacement_journal(&image, &old, &stale_marks, live_adoption)?;
        view_change.modified = view_change
            .retired
            .keys()
            .filter_map(|inode| Some((*inode, self.modified(*inode)?)))
            .collect();
        self.settle_installed_image(
            image,
            plan.proof.entries,
            pending,
            &plan.source,
            content,
            "overlay.retire.unlink",
        )?;
        if !matches!(plan.source, ImageSource::Rejected(..)) {
            self.refusals = crate::local_report::RefusalWarningLimit::default();
            self.path_refusals = crate::local_report::RefusalWarningLimit::default();
        }
        if let Some((id, report)) = rolled_back
            && let Err(e) = self.report_rollback(id, report, true)
        {
            self.poison();
            return Err(e);
        }
        Ok(view_change)
    }

    /// Keeps held stage references in the source journal and reads it for replacement.
    fn prepare_replacement_source(
        &mut self,
    ) -> Result<(Vec<u8>, Option<CutOperation>), OverlayError> {
        // Replay can leave a cut operation waiting for the commit that this
        // plan settles. A store that has served holds none.
        let (read, cut) = if self.served {
            (None, None)
        } else {
            let bytes = self.journal_bytes()?;
            let cut = cut_operation::find(&bytes, &self.base)?;
            (Some(bytes), cut)
        };
        // A same-size truncate gives the suffix a reference to a held stage
        // without changing bytes, names or the captured root.
        let held: Vec<_> = self
            .namespace
            .stages
            .iter()
            .filter(|(_, stage)| stage.is_held())
            .map(|(id, s)| (*id, s.size))
            .collect();
        self.completion_credit = (self.namespace.stages.len() as u64).saturating_mul(122);
        let appends = !held.is_empty();
        for (id, size) in held {
            let record = Record::Truncate {
                stage_id: id,
                new_size: size,
            };
            if let Err(e) = self.append_step(&record, true) {
                self.completion_credit = 0;
                return Err(e);
            }
        }
        let old = match read {
            Some(bytes) if !appends => bytes,
            _ => self.journal_bytes()?,
        };
        Ok((old, cut))
    }

    /// Preserves the replacement's live inode and stage state and collects stale marks.
    fn prepare_replacement_view(
        &mut self,
        plan: &ReplacementPlan,
        current: &Namespace,
        image: &mut Image,
    ) -> Result<(ViewChange, Vec<u64>), OverlayError> {
        // Only a landing has a capture; a rejected proof carries the base,
        // and an adopted one the head's entries.
        let captured: BTreeMap<_, _> = if matches!(plan.source, ImageSource::Landing) {
            plan.proof
                .captured_entries
                .iter()
                .filter(|entry| entry.inode != 0)
                .map(|entry| (entry.inode, entry))
                .collect()
        } else {
            BTreeMap::new()
        };
        let view_change = match image.namespace.preserve_inodes(current, &captured) {
            Ok(view_change) => view_change,
            Err(error) => {
                if matches!(error, OverlayError::Poisoned) {
                    self.poison();
                }
                return Err(error);
            }
        };
        // Carried stages whose staging header holds a mark this image drops.
        let mut stale_marks = Vec::new();
        for (&id, stage) in &mut image.namespace.stages {
            if let Some(previous) = current.stages.get(&id) {
                stage.handles = previous.handles;
                stage.captures = previous.captures.clone();
                // Replay can leave a newer mirror out of the in-memory mark
                // while a rollback baseline is in effect. Check the actual header
                // so a later replay cannot fold a stale mirror back into the image.
                if let MarkState::Present(mark) = self.header(id)?.mark
                    && stage.mark != Some(mark)
                {
                    // A projected carry can retain an acknowledged base mirror
                    // beside a historical rollback to a different checkpoint.
                    if stage.agrees_with(mark)
                        || (stage.base == Some(mark.content) && stage.base_size == mark.synced_size)
                    {
                        // With a retained rollback, only a retained journal mark
                        // can supersede the baseline as a capture checkpoint.
                        if stage.rollback.is_none()
                            && stage
                                .mark
                                .is_none_or(|journal| mark.generation > journal.generation)
                        {
                            stage.mark = Some(mark);
                        }
                    } else {
                        stale_marks.push(id);
                    }
                }
            }
        }
        Ok((view_change, stale_marks))
    }

    /// Checks the final source, durably switches the journal and updates its live state.
    /// Returns whether the installed journal holds completion obligations.
    fn switch_replacement_journal(
        &mut self,
        image: &Image,
        old: &[u8],
        stale_marks: &[u64],
        live_adoption: bool,
    ) -> Result<bool, OverlayError> {
        let next = self.area.join("journal.next");
        let existing = self
            .io
            .length(&next)?
            .ok_or_else(|| OverlayError::refused("replacement temporary missing"))?;
        self.admit_image(existing, image.bytes.len() as u64)?;
        if !live_adoption {
            self.clear_replacement_marks(&image.retired, stale_marks)?;
        }
        let path = self.journal_path();
        let mut journal = self.journal.lock().map_err(Self::lock_error)?;
        let seq = journal.state.next_seq();
        point(&self.faults, "overlay.replace.quiesced", "before", seq)?;
        verify_replacement_source(&mut self.io, &path, old, live_adoption)?;
        if live_adoption {
            // The outer transaction excludes mutations and the proof excludes
            // held stages. Release the journal mutex for stage access, with
            // the final comparison already made before any stage is changed.
            drop(journal);
            self.clear_replacement_marks(&image.retired, stale_marks)?;
            journal = self.journal.lock().map_err(Self::lock_error)?;
        }
        self.io.resize(&next, 0)?;
        write_step(
            &mut self.io,
            &self.faults,
            "overlay.replace.build",
            &next,
            0,
            &image.bytes,
            seq,
        )?;
        sync_step(
            &mut self.io,
            &self.faults,
            "overlay.replace.sync",
            &next,
            seq,
        )?;
        point(&self.faults, "overlay.replace.rename", "before", seq)?;
        self.io.rename(&next, &path)?;
        point(&self.faults, "overlay.replace.rename", "after", seq)?;
        point(&self.faults, "overlay.replace.dir_sync", "before", seq)?;
        self.io.sync_directory(&self.area)?;
        point(&self.faults, "overlay.replace.dir_sync", "after", seq)?;
        let mut completion = CompletionReserve::default();
        let mut completion_error = None;
        codec::scan_journal_with(&image.bytes, |index, record| {
            if let Err(e) = completion.fold(index, record) {
                completion_error = Some(e);
            }
        })
        .map_err(|_| OverlayError::refused("replacement completion scan"))?;
        if let Some(e) = completion_error {
            return Err(e);
        }
        journal.completion = completion;
        journal.header = image.scan.header;
        journal.state = image.scan.state.clone();
        journal.length = image.bytes.len() as u64;
        point(
            &self.faults,
            "overlay.replace.switched",
            "after",
            journal.state.next_seq(),
        )?;
        self.summary.records = journal.state.next_seq() - 1;
        Ok(!journal.completion.commits.is_empty())
    }

    /// Clears marks the installed image will drop after entering the poisoned state.
    fn clear_replacement_marks(
        &mut self,
        retired: &[u64],
        stale_marks: &[u64],
    ) -> Result<(), OverlayError> {
        self.poison();
        for &id in retired {
            let previous = self
                .namespace
                .stages
                .get(&id)
                .ok_or_else(|| OverlayError::refused("retirement stage"))?;
            if previous.is_held() {
                return Err(OverlayError::refused("retirement still held"));
            }
            self.clear_header_mark(id, "overlay.retire.mark_clear")?;
        }
        for &id in stale_marks {
            self.clear_header_mark(id, "overlay.carry.mark_clear")?;
        }
        Ok(())
    }

    /// Install the in-memory image after its journal switch is durable.
    fn settle_installed_image(
        &mut self,
        image: Image,
        entries: Vec<OverlayEntry>,
        pending: bool,
        source: &ImageSource,
        content: &mut impl ContentSource,
        retire_fault: &'static str,
    ) -> Result<(), OverlayError> {
        self.record_installed_base(image.scan.header.base_seq)?;
        if let Some(selection) = self.replay_selection
            && !matches!(source, ImageSource::Rejected(boundary, ..) if *boundary > selection.prefix().through_seq)
        {
            self.selected_content = false;
        }
        // Callers have checked that retired stages have no handles or captures.
        // Carried stages keep their block epochs, and the epoch counter stays intact.
        let retired = image.retired.iter().copied().collect();
        self.versions
            .discard_stage_versions(&self.namespace.stages, &retired);
        self.namespace = image.namespace;
        self.waiting = None;
        self.base = entries;
        self.history =
            super::provenance::History::replay(&self.base, &image.bytes, &mut self.namespace)?;
        self.times.forget_absent(&self.namespace);
        if !self.served {
            self.repair_installed_stages(content)?;
        }
        for id in image.retired {
            point(&self.faults, retire_fault, "before", 0)?;
            if let Err(e) = self.io.remove(&self.stage_path(id)) {
                self.poison();
                return Err(e.into());
            }
            self.io.sync_directory(&self.area.join("staging"))?;
            point(&self.faults, retire_fault, "after-sync", 0)?;
        }
        self.completion_credit = 0;
        // Completion consumes its reserved headroom; a conservative future
        // reservation can now refuse writes without undoing the landed install.
        if let Err(e) = self.settle_summary() {
            self.poison();
            return Err(e);
        }
        self.capacity_changed();
        self.query_incarnation = super::recovery::next_incarnation()?;
        match &image.residual_dirty {
            None if matches!(source, ImageSource::Landing) => self
                .dirty_spans
                .retain(|span| span.first_seq > image.through_seq),
            // An adopted journal holds no work, so it has no dirty span.
            None if matches!(source, ImageSource::Adopted(_)) => self.dirty_spans.clear(),
            None => {}
            // A residual keeps the spans its retained work came from, on
            // either side of its boundary, with their ages.
            Some(dirty) => self.dirty_spans.retain(|span| {
                dirty
                    .iter()
                    .any(|seq| (span.first_seq..=span.last_seq).contains(seq))
            }),
        }
        if image.recovered_dirty.is_none() && self.dirty_spans.len() > 1 {
            let first_at = self.dirty_spans.first().and_then(|s| s.first_at);
            let last_at = self.dirty_spans.last().and_then(|s| s.last_at);
            self.dirty_spans.clear();
            if self.summary.records > 0 {
                self.dirty_spans.push(super::DirtySpan {
                    first_seq: 1,
                    last_seq: self.summary.records,
                    first_at,
                    last_at,
                });
            }
        }
        if let Some(dirty) = image.recovered_dirty {
            self.dirty_spans = dirty;
        } else if self.summary.records == 0 {
            self.dirty_spans.clear();
        } else {
            for span in &mut self.dirty_spans {
                span.first_seq = 1;
                span.last_seq = self.summary.records;
            }
        }
        self.last_boundary_seq = 0;
        self.dirty_split_seq = 0;
        self.projected_seal = None;
        self.readiness = if pending {
            OverlayReadiness::PendingRecovery
        } else {
            OverlayReadiness::Ready
        };
        Ok(())
    }
    /// Clear stage `id`'s header mark block, durably, around the `seam`
    /// fault points.
    fn clear_header_mark(&mut self, id: u64, seam: &'static str) -> Result<(), OverlayError> {
        let mut header = self.header(id)?;
        header.mark = MarkState::Absent;
        let bytes = header
            .encode()
            .map_err(|_| OverlayError::refused("retirement header"))?;
        point(&self.faults, seam, "before", 0)?;
        self.io.write_at(
            &self.stage_path(id),
            codec::STAGING_MARK_RANGE.start as u64,
            bytes
                .get(codec::STAGING_MARK_RANGE)
                .ok_or_else(|| OverlayError::refused("retirement mark range"))?,
        )?;
        self.io.sync(&self.stage_path(id))?;
        point(&self.faults, seam, "after-sync", 0)
    }
    /// Returns the identities the landing did not carry from the current view.
    /// # Errors
    /// Refuses invalid context, pending readiness, custody or persistence failures,
    /// and admission beyond the configured bounds. Evidence is preserved.
    pub fn replace_landed(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        proof: LandedProof,
    ) -> Result<ViewChange, OverlayError> {
        let plan = self.prepare_replacement(store, ownership, proof)?;
        self.install_replacement(store, ownership, plan)
    }

    /// Prepare a landing using a validated residual reconciliation plan.
    ///
    /// # Errors
    /// The same refusals as [`OverlayStore::prepare_replacement`].
    pub(crate) fn prepare_residual_replacement(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        proof: LandedProof,
        inventory: &super::ResidualInventory,
    ) -> Result<ReplacementPlan, OverlayError> {
        self.prepare_replacement_with_reconciliation(
            store,
            ownership,
            proof,
            inventory.reconciliation.clone(),
        )
    }

    /// Install a landing using its validated residual inventory.
    ///
    /// # Errors
    /// The same refusals as [`OverlayStore::replace_landed`].
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read-only residual validation does not grant installation authority"
        )
    )]
    pub(crate) fn replace_residual_landed(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        proof: LandedProof,
        inventory: &super::ResidualInventory,
        content: &mut impl ContentSource,
    ) -> Result<ViewChange, OverlayError> {
        let plan = self.prepare_residual_replacement(store, ownership, proof, inventory)?;
        self.install_replacement_with_content(store, ownership, plan, content)
    }

    /// Whether a successful finish must canonicalize semantic no-op history.
    pub(crate) fn normalization_required(&mut self) -> Result<bool, OverlayError> {
        let bytes = self.journal_bytes()?;
        Ok(!scan_clean(&bytes, &self.writer).is_some_and(|(_, clean)| clean))
    }

    /// Check that the overlay is replayed, ready, and free of finish obligations.
    pub(crate) fn check_finish_obligations(&self) -> Result<(), OverlayError> {
        let replay = !self.replayed;
        let readiness = self.readiness != OverlayReadiness::Ready;
        let snapshots = !self.snapshots.is_empty();
        let held = self.namespace.stages.values().any(Stage::is_held);
        let completion = !self
            .journal
            .lock()
            .map_err(Self::lock_error)?
            .completion
            .commits
            .is_empty();
        let versions = self.versions.journal_reserve() != 0;
        #[cfg(test)]
        let (replay, readiness, snapshots, held, completion, versions) = {
            let debt = crate::writable_store::sync_engine::FINISH_DEBT.get();
            (
                replay || debt == "replay",
                readiness || debt == "readiness",
                snapshots || debt == "snapshot",
                held || debt == "stage",
                completion || debt == "completion",
                versions || debt == "version",
            )
        };
        if replay || readiness || snapshots || held || completion || versions {
            return Err(OverlayError::refused("WritableRecoveryRequired"));
        }
        Ok(())
    }

    /// Canonicalize a replayed, base-equivalent journal without moving its base.
    pub(crate) fn normalize_same_base(&mut self, store: &Store) -> Result<(), OverlayError> {
        self.normalize(store, |overlay, image| overlay.admit_image(0, image))
    }

    /// Replaces a clean journal of an older version by an empty one of the
    /// current version, and leaves a current one as it is.
    ///
    /// It does not check the cap: the new journal is never larger than the old
    /// one, and a check that counts both could refuse a start at the cap.
    ///
    /// # Errors
    /// Work that is not finished, custody or persistence failure. Until the
    /// rename the old journal stays valid.
    pub(crate) fn upgrade_journal(&mut self, store: &Store) -> Result<(), OverlayError> {
        let version = self
            .journal
            .lock()
            .map_err(Self::lock_error)?
            .header
            .version;
        if version == codec::JournalVersion::CURRENT {
            return Ok(());
        }
        self.normalize(store, |_, _| Ok(()))
    }

    /// Replaces the journal by an empty one of the current version on the same
    /// base, after `admit` has accepted its length. Marks retire before the
    /// journal switch; stage names retire afterwards.
    fn normalize(
        &mut self,
        store: &Store,
        admit: impl FnOnce(&mut Self, u64) -> Result<(), OverlayError>,
    ) -> Result<(), OverlayError> {
        if !self.initial_state_ready() {
            return Err(OverlayError::refused("WritableRecoveryRequired"));
        }
        self.check_finish_obligations()?;
        let old = self.journal_bytes()?;
        let scan =
            codec::scan_journal(&old).map_err(|_| OverlayError::refused("normalization scan"))?;
        scan.check_writer(&self.writer)
            .map_err(|_| OverlayError::refused("normalization writer"))?;
        let header = JournalHeader {
            version: codec::JournalVersion::CURRENT,
            next_stage_id: scan.state.next_stage_id(),
            receipt_generation: scan.state.highest_generation(),
            ..scan.header
        };
        let bytes = header
            .encode()
            .map_err(|_| OverlayError::refused("normalization header"))?;
        let canonical = codec::scan_journal(&bytes)
            .map_err(|_| OverlayError::refused("normalization image"))?;
        admit(self, bytes.len() as u64)?;
        let retired: Vec<_> = self.namespace.stages.keys().copied().collect();
        for &id in &retired {
            self.clear_header_mark(id, "overlay.normalize.mark_clear")?;
        }
        self.install_journal(&bytes, "overlay.journal.normalize", |_| Ok(()))?;
        let mut journal = self.journal.lock().map_err(Self::lock_error)?;
        journal.header = canonical.header;
        journal.state = canonical.state.clone();
        journal.length = bytes.len() as u64;
        journal.completion = CompletionReserve::default();
        self.summary.records = journal.state.next_seq() - 1;
        drop(journal);
        let image = Image {
            bytes,
            scan: canonical,
            namespace: Namespace::base(&self.base)?,
            retired,
            through_seq: 0,
            residual_dirty: None,
            recovered_dirty: None,
        };
        self.settle_installed_image(
            image,
            self.base.clone(),
            false,
            &ImageSource::Adopted(None),
            &mut LocalContent::new(store),
            "overlay.normalize.retire",
        )
    }

    /// Whether a new head can replace this overlay. All stage users must
    /// have released their holds, and the journal must prove that the
    /// published base accounts for every named file and namespace change.
    pub(crate) fn adoption_clean(&mut self) -> bool {
        self.read_adoption_source().is_some()
    }

    /// Reads a clean journal matching the live header, length and record cursor.
    fn read_adoption_source(&mut self) -> Option<Vec<u8>> {
        if !self.replayed
            || self.readiness != OverlayReadiness::Ready
            || !self.snapshots.is_empty()
            || self.namespace.stages.values().any(Stage::is_held)
        {
            return None;
        }
        let bytes = self.journal_bytes().ok()?;
        let (header, length, next_seq) = self
            .journal
            .lock()
            .ok()
            .map(|journal| (journal.header, journal.length, journal.state.next_seq()))?;
        if bytes.len() as u64 != length {
            return None;
        }
        // History keeps a path-ordered copy of the immutable base, even
        // when the live entries have been edited.
        let (scan, clean) = scan_adoption_clean(&bytes, &self.writer, &self.history.base)?;
        (clean && scan.header == header && scan.state.next_seq() == next_seq).then_some(bytes)
    }

    /// Replace a clean journal with a header-only one on the published head
    /// `root` at `seq`, whose base entries are `entries`, keeping the old
    /// journal's next stage id and highest receipt generation. Returns the
    /// namespace view change, including the entries whose inodes were retired.
    ///
    /// Compares the proved source bytes again before clearing any stage marks.
    ///
    /// # Errors
    /// `AdoptionDeferred` if the journal cannot be proved clean or differs at
    /// the final comparison. Custody, capacity and persistence can also fail.
    pub(crate) fn replace_adopted(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        root: GrainId,
        seq: u64,
        entries: Vec<OverlayEntry>,
    ) -> Result<ViewChange, OverlayError> {
        self.check(store, ownership)?;
        let proved = self
            .read_adoption_source()
            .ok_or(OverlayError::AdoptionDeferred)?;
        self.replace_base(store, ownership, root, seq, entries, Some(proved))
    }

    /// Replaces the base once recovery has proved that the replayed tree leaves
    /// nothing to publish: it equals this published base or the journal's own.
    pub(crate) fn replace_recovered(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        root: GrainId,
        seq: u64,
        entries: Vec<OverlayEntry>,
    ) -> Result<(), OverlayError> {
        self.check(store, ownership)?;
        self.check_finish_obligations()?;
        self.replace_base(store, ownership, root, seq, entries, None)
            .map(|_| ())
    }

    /// Installs a replacement base using the proved bytes when adopting a live journal.
    fn replace_base(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        root: GrainId,
        seq: u64,
        entries: Vec<OverlayEntry>,
        proved: Option<Vec<u8>>,
    ) -> Result<ViewChange, OverlayError> {
        use crate::local_report::PathLimitAction;
        let live_adoption = proved.is_some();
        let action = if live_adoption {
            PathLimitAction::Adopt
        } else {
            PathLimitAction::Retry(self.cap_retry)
        };
        super::validate_tree_paths(&entries, |path, passed| {
            self.warn_path_limit(path, passed, action);
        })?;
        let proof = LandedProof {
            boundary_seq: 0,
            landed_root: root,
            landed_seq: seq,
            captured_entries: Vec::new(),
            entries,
        };
        let old = match proved {
            Some(bytes) => bytes,
            None => self.journal_bytes()?,
        };
        let result = build_adopted(&old, &proof, &self.writer);
        let image = self.rebuilt_image(result)?;
        let original = codec::scan_journal(&old)
            .map_err(|_| OverlayError::refused("replacement source"))?
            .header;
        self.install_recovered_plan(
            store,
            ownership,
            ReplacementPlan {
                proof,
                original,
                source: ImageSource::Adopted(live_adoption.then_some(old)),
                reconciliation: super::residual_inventory::ReconciliationPlan::default(),
            },
            image.bytes.len(),
        )
    }

    fn install_recovered_plan(
        &mut self,
        store: &mut Store,
        ownership: &OwnershipStatus,
        plan: ReplacementPlan,
        image_len: usize,
    ) -> Result<ViewChange, OverlayError> {
        let path = self.area.join("journal.next");
        if self.io.length(&path)?.is_some() {
            return Err(OverlayError::refused(
                "replacement temporary already exists",
            ));
        }
        self.admit_image(0, image_len as u64)?;
        self.io.create(&path)?;
        self.install_replacement(store, ownership, plan)
    }
}

/// Compares the journal with the replacement's source, deferring a live
/// adoption if the journal is absent or differs from the proved bytes.
fn verify_replacement_source(
    io: &mut impl OverlayIo,
    path: &std::path::Path,
    old: &[u8],
    live_adoption: bool,
) -> Result<(), OverlayError> {
    let Some(length) = io.length(path)? else {
        return Err(if live_adoption {
            OverlayError::AdoptionDeferred
        } else {
            OverlayError::refused("final journal missing")
        });
    };
    let final_old = io.read_at(path, 0, codec::JOURNAL_MAX + 1)?;
    if final_old.len() as u64 == length && final_old.as_slice() == old {
        return Ok(());
    }
    Err(if live_adoption {
        OverlayError::AdoptionDeferred
    } else {
        OverlayError::refused("final source changed")
    })
}

/// The whole-tree capture replayed from the same sealed journal bytes.
pub(super) fn commit_entries(
    base: &[OverlayEntry],
    old: &[u8],
    boundary: u64,
    publication: [u8; 16],
) -> Result<Vec<OverlayEntry>, OverlayError> {
    let mut through = None;
    codec::scan_journal_with(old, |seq, record| {
        if seq == boundary
            && let Record::CommitBoundary {
                through_seq,
                publication_id,
                ..
            } = record
            && *publication_id == publication
        {
            through = Some(*through_seq);
        }
    })
    .map_err(|_| OverlayError::refused("commit prefix scan"))?;
    let through = through.ok_or_else(|| OverlayError::refused("commit prefix binding"))?;
    let mut namespace = Namespace::base(base)?;
    let mut result = Ok(());
    codec::scan_journal_with(old, |seq, record| {
        if seq <= through && result.is_ok() {
            result = namespace.fold(record);
        }
    })
    .map_err(|_| OverlayError::refused("commit prefix replay"))?;
    result?;
    let mut entries: Vec<_> = namespace.entries.into_values().collect();
    for entry in &mut entries {
        // Only the retained signed candidate establishes a sealed payload.
        if entry.stage_id.is_some() {
            entry.kind = OverlayKind::File { content: None };
        }
    }
    Ok(entries)
}

/// The seal of the projected boundary at `boundary`, replayed from `old` over
/// `base` through its cursor, and the projection it made with its saved
/// selection. It reads no live state, so it runs on a snapshot.
pub(super) fn projected_prefix(
    context: &super::snapshot::ReplayContext,
    base: &[OverlayEntry],
    old: &[u8],
    boundary: u64,
    publication: [u8; 16],
) -> Result<ProjectedPrefix, OverlayError> {
    let mut found = None;
    codec::scan_journal_with(old, |seq, record| {
        if seq == boundary
            && let Record::ProjectedBoundary {
                through_seq,
                publication_id,
                selection,
                ..
            } = record
            && *publication_id == publication
        {
            found = Some((*through_seq, *selection));
        }
    })
    .map_err(|_| OverlayError::refused("projected prefix scan"))?;
    let (through, selection) =
        found.ok_or_else(|| OverlayError::refused("projected prefix binding"))?;
    let (namespace, history) = super::provenance::History::prefix(base, old, through)?;
    let mut selected = Vec::new();
    if let Some(selection) = selection {
        // The file the replay names at the boundary, wherever it is now.
        let entry = namespace
            .stages
            .get(&selection.stage_id)
            .and_then(|stage| stage.path.as_ref())
            .and_then(|path| namespace.entries.get(path))
            .ok_or_else(|| OverlayError::refused("projected selection unnamed"))?;
        selected.push(super::DurableFile {
            inode: entry.inode,
            size: selection.size,
            content: selection.content,
            content_boundary: through,
        });
    }
    let sealed = context.boundary(through, &namespace, history);
    let projection = sealed.project(&selected)?;
    Ok(ProjectedPrefix {
        through,
        coverage: selection
            .into_iter()
            .filter(|s| {
                projection
                    .stage_projections()
                    .iter()
                    .any(|p| p.stage_id == s.stage_id && p.content_boundary == through)
            })
            .map(|s| (s.stage_id, through))
            .collect(),
        unchanged: None,
        namespace,
        sealed,
        projection,
    })
}

/// Returns the stage named by a single-stage journal record.
pub(super) fn reference(record: &Record) -> Option<u64> {
    match record {
        Record::WriteExtent { stage_id, .. }
        | Record::Truncate { stage_id, .. }
        | Record::StageRollback { stage_id, .. }
        | Record::FileSynced { stage_id, .. }
        | Record::StageBind { stage_id, .. }
        | Record::RecreateFile { stage_id, .. }
        | Record::Create {
            kind: codec::CreateKind::File { stage_id, .. },
            ..
        } => Some(*stage_id),
        Record::Delete {
            kind: codec::DeleteKind::File { stage_id: Some(id) },
            ..
        } => Some(*id),
        Record::ProjectedBoundary {
            selection: Some(selection),
            ..
        } => Some(selection.stage_id),
        _ => None,
    }
}

/// A stage reference whose effect changes only staged payload state.
pub(super) fn payload_reference(record: &Record) -> Option<u64> {
    if matches!(
        record,
        Record::WriteExtent { .. }
            | Record::Truncate { .. }
            | Record::StageRollback { .. }
            | Record::StageBind { .. }
    ) {
        reference(record)
    } else {
        None
    }
}

/// Refuses `record` if an entry it touches differs between `prefix`, where the
/// program acted, and `landed`. A copied-up entry names the content it was
/// copied from, not its own. Where only the entry in `prefix` is staged, the
/// landed content is therefore compared with `captured`, the kind of each
/// stage's file in the captured commit. Without `captured`, and where both
/// entries are staged, type, size and mode must be equal.
fn check_suffix_anchor(
    prefix: &Namespace,
    landed: &Namespace,
    captured: Option<&BTreeMap<u64, &OverlayKind>>,
    record: &Record,
) -> Result<(), OverlayError> {
    let before = super::provenance::touched(prefix, record);
    let after = super::provenance::touched(landed, record);
    for path in before.keys().chain(after.keys()) {
        let same = match (prefix.entries.get(path), landed.entries.get(path)) {
            (None, None) => true,
            (Some(old), Some(new)) => {
                old.size == new.size
                    && old.exec == new.exec
                    && match old.stage_id {
                        None => old.kind == new.kind,
                        Some(id) => {
                            matches!(new.kind, OverlayKind::File { .. })
                                && (new.stage_id.is_some()
                                    || captured
                                        .is_none_or(|kinds| kinds.get(&id) == Some(&&new.kind)))
                        }
                    }
            }
            _ => false,
        };
        if !same {
            crate::observe::namespace_conflict(path);
            return Err(OverlayError::Conflict);
        }
    }
    Ok(())
}

/// The image an adoption installs over the clean journal `old`: a header on
/// `proof`'s head with `old`'s next stage id and highest receipt generation,
/// and no records, over `proof`'s entries.
fn build_adopted(
    old: &[u8],
    proof: &LandedProof,
    writer: &WriterRecord,
) -> Result<Image, OverlayError> {
    let old_scan =
        codec::scan_journal(old).map_err(|_| OverlayError::refused("replacement fenced source"))?;
    old_scan
        .check_writer(writer)
        .map_err(|_| OverlayError::refused("replacement writer"))?;
    if old_scan.end != codec::JournalEnd::Clean {
        return Err(OverlayError::refused("replacement torn source"));
    }
    let header = JournalHeader {
        version: old_scan.header.version,
        writer: writer.writer,
        base_root: proof.landed_root,
        base_seq: proof.landed_seq,
        next_stage_id: old_scan.state.next_stage_id(),
        receipt_generation: old_scan.state.highest_generation(),
    };
    let bytes = header
        .encode()
        .map_err(|_| OverlayError::refused("replacement header"))?;
    let scan = codec::scan_journal(&bytes)
        .map_err(|_| OverlayError::refused("replacement final rescan"))?;
    Ok(Image {
        bytes,
        scan,
        namespace: Namespace::base(&proof.entries)?,
        retired: Vec::new(),
        through_seq: 0,
        residual_dirty: None,
        recovered_dirty: None,
    })
}

fn build_rejected(
    old: &[u8],
    base: &[OverlayEntry],
    boundary: u64,
    publication: [u8; 16],
    no_write: Option<&RejectionProof>,
    fenced: bool,
    writer: &WriterRecord,
) -> Result<Image, OverlayError> {
    let scan = codec::scan_journal(old).map_err(|_| OverlayError::refused("rejection source"))?;
    scan.check_writer(writer)
        .map_err(|_| OverlayError::refused("rejection writer"))?;
    if scan.end != codec::JournalEnd::Clean {
        return Err(OverlayError::refused("rejection torn source"));
    }
    let mut bytes = scan
        .header
        .encode()
        .map_err(|_| OverlayError::refused("rejection header"))?;
    let mut state = JournalState::new(&scan.header);
    let mut namespace = Namespace::base(base)?;
    let mut found = false;
    let mut error = None;
    codec::scan_journal_with(old, |seq, record| {
        if error.is_some() {
            return;
        }
        match record {
            Record::CommitBoundary {
                candidate,
                publication_id,
                ..
            }
            | Record::ProjectedBoundary {
                candidate,
                publication_id,
                ..
            } if seq == boundary => {
                if *publication_id != publication
                    || no_write.is_some_and(|proof| {
                        !proof.matches(
                            publication,
                            *candidate,
                            scan.state
                                .commit_progress(&publication)
                                .map_or(0, |p| p.attempts),
                        )
                    })
                {
                    error = Some(OverlayError::refused("rejection boundary binding"));
                    return;
                }
                found = true;
            }
            Record::CommitAttempt { boundary_seq, .. } if *boundary_seq == boundary => {
                if no_write.is_none() {
                    error = Some(OverlayError::refused("rejection attempt evidence"));
                }
            }
            Record::CommitFence {
                boundary_seq,
                publication_id,
            } if fenced
                && no_write.is_some()
                && *boundary_seq == boundary
                && *publication_id == publication => {}
            Record::CommitFence { .. } => {
                error = Some(OverlayError::refused("rejection fenced"));
            }
            Record::CommitBoundary { .. }
            | Record::ProjectedBoundary { .. }
            | Record::LandedCommit { .. } => {
                error = Some(OverlayError::refused("rejection boundary binding"));
            }
            _ => {
                if let Err(e) =
                    append_image(&mut bytes, &scan.header, &mut state, &mut namespace, record)
                {
                    error = Some(e);
                }
            }
        }
    })
    .map_err(|_| OverlayError::refused("rejection scan"))?;
    if let Some(error) = error {
        return Err(error);
    }
    if !found {
        return Err(OverlayError::refused("rejection boundary missing"));
    }
    let scan =
        codec::scan_journal(&bytes).map_err(|_| OverlayError::refused("rejection final scan"))?;
    Ok(Image {
        bytes,
        scan,
        namespace,
        retired: Vec::new(),
        through_seq: 0,
        residual_dirty: None,
        recovered_dirty: None,
    })
}

fn build(
    old: &[u8],
    base: &[OverlayEntry],
    proof: &LandedProof,
    writer: &WriterRecord,
    reconciliation: &super::residual_inventory::ReconciliationPlan,
    held: &BTreeSet<u64>,
) -> Result<Image, OverlayError> {
    let old_scan =
        codec::scan_journal(old).map_err(|_| OverlayError::refused("replacement fenced source"))?;
    old_scan
        .check_writer(writer)
        .map_err(|_| OverlayError::refused("replacement writer"))?;
    if old_scan.end != codec::JournalEnd::Clean {
        return Err(OverlayError::refused("replacement torn source"));
    }
    let mut through = None;
    codec::scan_journal_with(old, |seq, record| {
        if let Record::CommitBoundary { through_seq, .. } = record
            && seq == proof.boundary_seq
        {
            through = Some(*through_seq);
        }
    })
    .map_err(|_| OverlayError::refused("landing scan"))?;
    let through = through.ok_or_else(|| OverlayError::refused("landing boundary missing"))?;
    landed_refresh(old, proof)?;
    let pending: BTreeSet<_> = old_scan.state.open_boundaries().collect();
    if pending.first().is_some_and(|seq| *seq <= through) {
        return Err(OverlayError::refused("replacement pending prefix boundary"));
    }
    let retained = |seq: u64, record: &Record| {
        let reconciled_payload = payload_reference(record)
            .is_some_and(|id| reconciliation.contains(id) && !held.contains(&id));
        let in_doubt = match record {
            Record::CommitBoundary { .. } | Record::ProjectedBoundary { .. } => {
                pending.contains(&seq)
            }
            Record::CommitAttempt { boundary_seq, .. }
            | Record::CommitFence { boundary_seq, .. } => pending.contains(boundary_seq),
            _ => false,
        };
        in_doubt
            || (seq > through
                && !reconciled_payload
                && seq != proof.boundary_seq
                && !matches!(record, Record::LandedCommit { boundary_seq, .. }
                | Record::CommitAttempt { boundary_seq, .. }
                | Record::CommitFence { boundary_seq, .. } if *boundary_seq == proof.boundary_seq))
    };
    build_suffix(
        old, base, proof, writer, &old_scan, through, &pending, retained, None, None,
    )
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "both replacement lanes share the cursor mapping and stage retirement"
)]
fn build_suffix(
    old: &[u8],
    base: &[OverlayEntry],
    proof: &LandedProof,
    writer: &WriterRecord,
    old_scan: &codec::JournalScan,
    through: u64,
    pending: &BTreeSet<u64>,
    retained: impl Fn(u64, &Record) -> bool,
    dirty_spans: Option<&[super::DirtySpan]>,
    absorbed_receipt: Option<(u64, GrainId)>,
) -> Result<Image, OverlayError> {
    let mut prefix = Namespace::base(base)?;
    let mut prefix_codec = JournalState::new(&old_scan.header);
    let mut required = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut first_generation = None;
    let mut error = None;
    codec::scan_journal_with(old, |seq, record| {
        if seq <= through && error.is_none() {
            if let Err(e) = prefix.fold(record).map_err(|_| OverlayError::poisoned()) {
                error = Some(e);
            }
            if prefix_codec.admit(record).is_err() {
                error = Some(OverlayError::refused("replacement prefix value"));
            }
        }
        if retained(seq, record) {
            if let Some(id) = reference(record) {
                required.insert(id);
            }
            first_generation = first_generation
                .or_else(|| receipt_identity(record).map(|(generation, _)| generation));
            match record {
                Record::CommitBoundary { through_seq, .. }
                | Record::ProjectedBoundary { through_seq, .. } => {
                    targets.insert(*through_seq);
                }
                Record::LandedCommit { boundary_seq, .. }
                | Record::CommitAttempt { boundary_seq, .. }
                | Record::CommitFence { boundary_seq, .. } => {
                    targets.insert(*boundary_seq);
                }
                _ => {}
            }
        }
    })
    .map_err(|_| OverlayError::refused("replacement prefix scan"))?;
    if let Some(error) = error {
        return Err(error);
    }
    let generation = if dirty_spans.is_some() {
        old_scan.state.highest_generation()
    } else {
        prefix_codec.highest_generation()
    };
    let receipt = first_generation.map_or(generation, |g| generation.min(g.saturating_sub(1)));
    let header = JournalHeader {
        version: old_scan.header.version,
        writer: writer.writer,
        base_root: proof.landed_root,
        base_seq: proof.landed_seq,
        next_stage_id: prefix_codec.next_stage_id(),
        receipt_generation: receipt,
    };
    let mut ns = Namespace::base(&proof.entries)?;
    let mut bytes = header
        .encode()
        .map_err(|_| OverlayError::refused("replacement header"))?;
    let mut codec_state = JournalState::new(&header);
    let mut retired = Vec::new();
    let captured: BTreeMap<_, _> = proof
        .captured_entries
        .iter()
        .map(|e| (&e.path, e))
        .collect();
    // A recovered suffix has no captured entries: its cut was proven against
    // the witness tree instead.
    let captured_kinds: Option<BTreeMap<_, _>> = dirty_spans.is_none().then(|| {
        prefix
            .stages
            .iter()
            .filter_map(|(&id, stage)| {
                let entry = captured.get(stage.path.as_ref()?)?;
                Some((id, &entry.kind))
            })
            .collect()
    });
    for (&id, stage) in &prefix.stages {
        if !required.contains(&id) {
            if let Some(path) = &stage.path {
                let entry = ns.entries.get(path).ok_or_else(|| {
                    crate::observe::namespace_conflict(path);
                    OverlayError::Conflict
                })?;
                if !matches!(entry.kind, OverlayKind::File { content: Some(_) }) {
                    crate::observe::namespace_conflict(path);
                    return Err(OverlayError::Conflict);
                }
            }
            retired.push(id);
            continue;
        }
        let p = stage
            .path
            .as_ref()
            .ok_or_else(|| OverlayError::refused("retained orphan has no landed Location"))?;
        let (name, parent) = p
            .split_last()
            .ok_or_else(|| OverlayError::refused("rebind empty path"))?;
        let content = if let Some(OverlayKind::File {
            content: Some(content),
        }) = ns.entries.get(p).map(|e| &e.kind)
        {
            *content
        } else {
            crate::observe::namespace_conflict(p);
            return Err(OverlayError::Conflict);
        };
        let record = Record::StageBind {
            at: codec::Location {
                parent: codec::Parent::new(parent.to_vec())
                    .map_err(|_| OverlayError::refused("rebind parent"))?,
                name: name.clone(),
            },
            cause: codec::BindCause::Rebind,
            stage_id: id,
            staged_size: stage.size,
            base_content: content,
        };
        check_suffix_anchor(&prefix, &ns, captured_kinds.as_ref(), &record)?;
        append_image(&mut bytes, &header, &mut codec_state, &mut ns, &record)?;
    }
    let prelude = codec_state.next_seq() - 1;
    let mut carried = 0u64;
    let mut mapped = BTreeMap::new();
    codec::scan_journal_with(old, |seq, record| {
        if retained(seq, record) {
            carried += 1;
        }
        if targets.contains(&seq) {
            mapped.insert(seq, prelude + carried);
        }
    })
    .map_err(|_| OverlayError::refused("replacement cursor map"))?;
    let mut error = None;
    let mut recovered_dirty: Vec<super::DirtySpan> = Vec::new();
    let mut source_span = None;
    codec::scan_journal_with(old, |seq, record| {
        if !retained(seq, record) || error.is_some() {
            return;
        }
        if let Err(e) = check_suffix_anchor(&prefix, &ns, captured_kinds.as_ref(), record) {
            error = Some(e);
            return;
        }
        if let Some(spans) = dirty_spans
            && super::recovery::dirty_record(record, |id| prefix.stages.get(&id).map(|s| s.size))
            && let Some(span) = spans
                .iter()
                .find(|span| (span.first_seq..=span.last_seq).contains(&seq))
        {
            let next = codec_state.next_seq();
            if let Some(last) = recovered_dirty
                .last_mut()
                .filter(|_| source_span == Some(span.first_seq))
            {
                last.last_seq = next;
            } else {
                source_span = Some(span.first_seq);
                recovered_dirty.push(super::DirtySpan {
                    first_seq: next,
                    last_seq: next,
                    ..*span
                });
            }
        }
        if prefix.fold(record).is_err() {
            error = Some(OverlayError::poisoned());
            return;
        }
        let mut record = record.clone();
        match &mut record {
            Record::CommitBoundary { through_seq, .. }
            | Record::ProjectedBoundary { through_seq, .. } => {
                *through_seq = if *through_seq <= through {
                    prelude
                } else if let Some(seq) = mapped.get(through_seq) {
                    *seq
                } else {
                    error = Some(OverlayError::refused("through cursor mapping"));
                    return;
                }
            }
            Record::LandedCommit { boundary_seq, .. }
            | Record::CommitAttempt { boundary_seq, .. }
            | Record::CommitFence { boundary_seq, .. } => {
                if *boundary_seq == proof.boundary_seq
                    || (*boundary_seq <= through && !pending.contains(boundary_seq))
                {
                    error = Some(OverlayError::refused("landing refers to absorbed boundary"));
                    return;
                }
                if let Some(seq) = mapped.get(boundary_seq) {
                    *boundary_seq = *seq;
                } else {
                    error = Some(OverlayError::refused("boundary cursor mapping"));
                    return;
                }
            }
            _ => {}
        }
        if let Err(e) = append_image(&mut bytes, &header, &mut codec_state, &mut ns, &record) {
            error = Some(e);
        }
    })
    .map_err(|_| OverlayError::refused("replacement retained scan"))?;
    if let Some(error) = error {
        return Err(error);
    }
    retain_registration(
        &mut bytes,
        &header,
        &mut codec_state,
        &mut ns,
        absorbed_receipt,
    )?;
    let scan = codec::scan_journal(&bytes)
        .map_err(|_| OverlayError::refused("replacement final rescan"))?;
    scan.check_writer(writer)
        .map_err(|_| OverlayError::refused("replacement final writer"))?;
    Ok(Image {
        bytes,
        scan,
        namespace: ns,
        retired,
        through_seq: through,
        residual_dirty: None,
        recovered_dirty: dirty_spans.map(|_| recovered_dirty),
    })
}

/// The seq of the refresh that registered `proof`'s landing after the
/// landing itself was recorded for `proof`'s boundary.
fn landed_refresh(old: &[u8], proof: &LandedProof) -> Result<u64, OverlayError> {
    let mut landed = false;
    let mut refresh = None;
    codec::scan_journal_with(old, |seq, record| match record {
        Record::LandedCommit {
            boundary_seq,
            landed_root,
            landed_seq,
        } if *boundary_seq == proof.boundary_seq => {
            landed = *landed_root == proof.landed_root && *landed_seq == proof.landed_seq;
        }
        Record::IntentRegistered {
            prepared_root,
            cause: codec::IntentCause::LandedRefresh,
            ..
        } if landed && *prepared_root == proof.landed_root => refresh = Some(seq),
        _ => {}
    })
    .map_err(|_| OverlayError::refused("landing scan"))?;
    refresh.ok_or_else(|| OverlayError::refused("durable landing/refresh required"))
}

/// The landing image of a projected boundary: its residual over the landed
/// entries. The lane's own boundary, attempts, fence and landing are
/// consumed, as is every registration through the matched refresh, so the
/// header's receipt is the source's highest generation; any other
/// publication record, another lane's boundary included, refuses rather
/// than being dropped. The landed entries must still equal the projection
/// where the residual replays, and keep each retired name an immutable file.
fn build_projected(
    old: &[u8],
    proof: &LandedProof,
    writer: &WriterRecord,
    prefix: &ProjectedPrefix,
    residual: super::residual::Residual,
) -> Result<Image, OverlayError> {
    let refresh = landed_refresh(old, proof)?;
    projected_image(
        old,
        proof,
        writer,
        prefix,
        residual,
        None,
        |seq, record| match record {
            Record::ProjectedBoundary { .. } => seq == proof.boundary_seq,
            Record::LandedCommit { boundary_seq, .. }
            | Record::CommitAttempt { boundary_seq, .. }
            | Record::CommitFence { boundary_seq, .. } => *boundary_seq == proof.boundary_seq,
            Record::FileSynced { .. } | Record::IntentRegistered { .. } => seq <= refresh,
            _ => false,
        },
    )
}

fn projected_image(
    old: &[u8],
    proof: &LandedProof,
    writer: &WriterRecord,
    prefix: &ProjectedPrefix,
    residual: super::residual::Residual,
    retained_generation: Option<u64>,
    own: impl Fn(u64, &Record) -> bool,
) -> Result<Image, OverlayError> {
    let old_scan =
        codec::scan_journal(old).map_err(|_| OverlayError::refused("replacement fenced source"))?;
    old_scan
        .check_writer(writer)
        .map_err(|_| OverlayError::refused("replacement writer"))?;
    if old_scan.end != codec::JournalEnd::Clean {
        return Err(OverlayError::refused("replacement torn source"));
    }
    let mut prefix_codec = JournalState::new(&old_scan.header);
    let mut error = None;
    let mut latest_receipt = None;
    codec::scan_journal_with(old, |seq, record| {
        if error.is_some() {
            return;
        }
        if super::residual::control(record) && !own(seq, record) {
            error = Some(OverlayError::refused("replacement unexpected control"));
        }
        if seq <= prefix.through && prefix_codec.admit(record).is_err() {
            error = Some(OverlayError::refused("replacement prefix value"));
        }
        latest_receipt = receipt_identity(record).or(latest_receipt);
    })
    .map_err(|_| OverlayError::refused("replacement prefix scan"))?;
    if let Some(error) = error {
        return Err(error);
    }
    if let Some(path) = residual
        .anchors
        .mismatch(prefix.projection.entries(), &proof.entries)
    {
        crate::observe::namespace_conflict(&path);
        return Err(OverlayError::Conflict);
    }
    let landed: BTreeMap<_, _> = proof.entries.iter().map(|e| (&e.path, e)).collect();
    for path in residual
        .retired
        .iter()
        .filter_map(|(_, path)| path.as_ref())
    {
        if !landed
            .get(path)
            .is_some_and(|e| matches!(e.kind, OverlayKind::File { content: Some(_) }))
        {
            crate::observe::namespace_conflict(path);
            return Err(OverlayError::Conflict);
        }
    }
    let highest = old_scan.state.highest_generation();
    // The header permits retained receipts and the selected registration.
    let receipt_generation = match retained_generation {
        Some(generation) if generation == highest => residual
            .receipt_generation
            .min(generation.saturating_sub(1)),
        Some(_) => return Err(OverlayError::refused("replacement value rule")),
        None => residual.receipt_generation,
    };
    let header = JournalHeader {
        version: old_scan.header.version,
        writer: writer.writer,
        base_root: proof.landed_root,
        base_seq: proof.landed_seq,
        next_stage_id: prefix_codec.next_stage_id(),
        receipt_generation,
    };
    let mut ns = Namespace::base(&proof.entries)?;
    let mut bytes = header
        .encode()
        .map_err(|_| OverlayError::refused("replacement header"))?;
    let mut codec_state = JournalState::new(&header);
    for record in &residual.records {
        append_image(&mut bytes, &header, &mut codec_state, &mut ns, record)?;
    }
    retain_registration(
        &mut bytes,
        &header,
        &mut codec_state,
        &mut ns,
        latest_receipt,
    )?;
    let scan = codec::scan_journal(&bytes)
        .map_err(|_| OverlayError::refused("replacement final rescan"))?;
    scan.check_writer(writer)
        .map_err(|_| OverlayError::refused("replacement final writer"))?;
    Ok(Image {
        bytes,
        scan,
        namespace: ns,
        retired: residual.retired.into_iter().map(|(id, _)| id).collect(),
        through_seq: prefix.through,
        residual_dirty: Some(residual.dirty),
        recovered_dirty: None,
    })
}

/// The generation and root bound by a file receipt or a registration.
pub(super) fn receipt_identity(record: &Record) -> Option<(u64, GrainId)> {
    match record {
        Record::FileSynced {
            generation,
            prepared_root,
            ..
        }
        | Record::IntentRegistered {
            generation,
            prepared_root,
            ..
        } => Some((*generation, *prepared_root)),
        _ => None,
    }
}

/// A completed receipt can outlive its stage even if its registration was interrupted.
fn retain_registration(
    bytes: &mut Vec<u8>,
    header: &JournalHeader,
    state: &mut JournalState,
    namespace: &mut Namespace,
    receipt: Option<(u64, GrainId)>,
) -> Result<(), OverlayError> {
    if let Some((generation, prepared_root)) =
        receipt.filter(|(generation, _)| *generation > state.highest_generation())
    {
        append_image(
            bytes,
            header,
            state,
            namespace,
            &Record::IntentRegistered {
                generation,
                prepared_root,
                cause: codec::IntentCause::DirectorySync,
            },
        )?;
    }
    Ok(())
}

fn append_image(
    bytes: &mut Vec<u8>,
    header: &JournalHeader,
    state: &mut JournalState,
    ns: &mut Namespace,
    record: &Record,
) -> Result<(), OverlayError> {
    let seq = state.next_seq();
    state
        .admit(record)
        .map_err(|_| OverlayError::refused("replacement value rule"))?;
    let frame = codec::encode_record(header, seq, record)
        .map_err(|_| OverlayError::refused("replacement encode"))?;
    if bytes
        .len()
        .checked_add(frame.len())
        .is_none_or(|n| n > codec::JOURNAL_MAX)
    {
        return Err(OverlayError::no_space());
    }
    #[cfg(test)]
    if let Some(remaining) = FOLD_FAULT.get() {
        FOLD_FAULT.set(remaining.checked_sub(1));
        if remaining == 0 {
            ns.inject_inverse_reference(1, Vec::new());
        }
    }
    ns.fold(record).map_err(|_| OverlayError::poisoned())?;
    bytes.extend_from_slice(&frame);
    Ok(())
}

/// Whether a journal record is bookkeeping alone. Namespace and stage records
/// are not; [`scan_adoption_clean`] admits certain stage records. A residual
/// disposition holds a choice that must survive until replacement executes it.
pub(super) fn clean_record(record: &Record) -> bool {
    record_effect(record) == RecordEffect::Bookkeeping
}

#[derive(PartialEq, Eq)]
pub(super) enum RecordEffect {
    Namespace,
    Stage,
    Bookkeeping,
}

/// Classifies journal records by the state they can change.
pub(super) fn record_effect(record: &Record) -> RecordEffect {
    match record {
        Record::Create { .. }
        | Record::Move { .. }
        | Record::Replace { .. }
        | Record::Delete { .. }
        | Record::SetattrExec { .. }
        | Record::RecreateFile { at: Some(_), .. } => RecordEffect::Namespace,
        Record::RecreateFile { at: None, .. }
        | Record::StageBind { .. }
        | Record::WriteExtent { .. }
        | Record::Truncate { .. }
        | Record::StageRollback { .. }
        | Record::FileSynced { .. }
        | Record::ResidualDisposition(_) => RecordEffect::Stage,
        Record::IntentRegistered { .. }
        | Record::CommitBoundary { .. }
        | Record::LandedCommit { .. }
        | Record::CommitAttempt { .. }
        | Record::CommitFence { .. }
        | Record::ProjectedBoundary { .. } => RecordEffect::Bookkeeping,
    }
}

/// The journal `bytes` scanned, and whether it is clean: bound to `writer`,
/// scanned to a clean end, every record bookkeeping ([`clean_record`]), no
/// boundary open and no completion slot held. Returns `None` for a journal
/// that does not scan.
pub(crate) fn scan_clean(
    bytes: &[u8],
    writer: &WriterRecord,
) -> Option<(codec::JournalScan, bool)> {
    scan_clean_with(bytes, writer, clean_record)
}

/// Scan for bookkeeping and stage records that leave the published base
/// intact. `base` must be sorted by `OverlayEntry::path`.
/// A detached recreation carries bytes for a now unlinked handle,
/// without creating a name from which those bytes could be published.
pub(super) fn scan_adoption_clean(
    bytes: &[u8],
    writer: &WriterRecord,
    base: &[OverlayEntry],
) -> Option<(codec::JournalScan, bool)> {
    // A named stage is anchored to the base payload and its original size.
    // An admitted detached stage needs no payload comparison.
    let mut stages = BTreeMap::new();
    scan_clean_with(bytes, writer, |record| match record {
        Record::StageBind {
            at,
            cause: codec::BindCause::Rebind,
            stage_id,
            staged_size,
            base_content,
        } => {
            let path = super::state::path(at);
            let matches_base = base
                .binary_search_by(|entry| entry.path.cmp(&path))
                .ok()
                .and_then(|index| base.get(index))
                .is_some_and(|entry| {
                    entry.size == *staged_size
                        && entry.kind
                            == OverlayKind::File {
                                content: Some(*base_content),
                            }
                });
            matches_base
                && stages
                    .insert(*stage_id, Some((*base_content, *staged_size)))
                    .is_none()
        }
        Record::RecreateFile {
            at: None, stage_id, ..
        } => stages.insert(*stage_id, None).is_none(),
        Record::Truncate { stage_id, .. } => stages.get(stage_id).is_some_and(|anchor| {
            // A differing size fails the proof at the first truncate, even
            // if a later truncate restores that size with zero-filled bytes.
            anchor.is_none_or(|(_, size)| !super::recovery::dirty_record(record, |_| Some(size)))
        }),
        Record::FileSynced {
            stage_id,
            content,
            synced_size,
            ..
        } => stages
            .get(stage_id)
            .is_some_and(|anchor| anchor.is_none_or(|base| base == (*content, *synced_size))),
        Record::WriteExtent { stage_id, .. } | Record::StageRollback { stage_id, .. } => {
            stages.get(stage_id) == Some(&None)
        }
        _ => clean_record(record),
    })
}

/// Check a record predicate together with framing, writer binding and
/// completion obligations in one scan.
fn scan_clean_with(
    bytes: &[u8],
    writer: &WriterRecord,
    mut record_is_clean: impl FnMut(&Record) -> bool,
) -> Option<(codec::JournalScan, bool)> {
    let mut records_clean = true;
    let mut completion = CompletionReserve::default();
    let mut folded = Ok(());
    let scan = codec::scan_journal_with(bytes, |index, record| {
        records_clean = records_clean && record_is_clean(record);
        if folded.is_ok() {
            folded = completion.fold(index, record);
        }
    })
    .ok()?;
    let clean = scan.end == codec::JournalEnd::Clean
        && scan.check_writer(writer).is_ok()
        && scan.state.open_boundaries().next().is_none()
        && folded.is_ok()
        && adoption_clean(records_clean, &completion);
    Some((scan, clean))
}

/// Whether a scanned journal is clean: every record passed the caller's
/// check, and its completion fold holds no slot. Every boundary inserts a slot and a
/// landing only marks it, so a journal still holding any boundary is not clean.
pub(super) fn adoption_clean(records_clean: bool, completion: &CompletionReserve) -> bool {
    records_clean && completion.commits.is_empty()
}
