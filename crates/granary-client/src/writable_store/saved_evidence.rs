// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Admission of writable state against progress saved outside the overlay.

use super::{CoordinationError, OverlayIo, Store, WritableStore, read_unbound_carrier, refused};
use crate::overlay_store::{self, OverlayError, progress};
use granary_core::{
    hash::GrainId,
    intent::{self, Receipt, ReceiptState},
    overlay_journal::{self as journal, JournalHeader},
    overlay_ownership::{JournalPrefix, Operation, Pending, RegistrationIdentity},
    retained_submission::{Phase, Scope},
    root::VolumeName,
};

/// Why the selected registration cannot be proved from local evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedProofError {
    NoMatchingRequest,
    NoJournalPrefix,
    OtherHistory,
    ContentMissing,
    ContentDamaged,
    Damaged,
}

impl SelectedProofError {
    /// The reason that the recovery events report.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::NoMatchingRequest => "selected-root-no-matching-request",
            Self::NoJournalPrefix => "selected-root-no-journal-prefix",
            Self::OtherHistory => "selected-root-other-history",
            Self::ContentMissing => "selected-root-content-missing",
            Self::ContentDamaged => "selected-root-content-damaged",
            Self::Damaged => "selected-root-damaged",
        }
    }

    /// Whether `text` is one of the reasons.
    pub(crate) fn admits(text: &str) -> bool {
        [
            Self::NoMatchingRequest,
            Self::NoJournalPrefix,
            Self::OtherHistory,
            Self::ContentMissing,
            Self::ContentDamaged,
            Self::Damaged,
        ]
        .iter()
        .any(|error| error.reason() == text)
    }
}

impl std::fmt::Display for SelectedProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for SelectedProofError {}

/// A replayed cut bound to the selected signed root and its manifest.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VerifiedJournalPrefix {
    prefix: JournalPrefix,
    root: GrainId,
    manifest: GrainId,
}

impl VerifiedJournalPrefix {
    /// The verified journal cut.
    pub(crate) const fn prefix(self) -> JournalPrefix {
        self.prefix
    }

    /// Checks whether the bytes are the signed root verified during replay.
    pub(crate) fn matches_root(self, bytes: &[u8]) -> bool {
        self.root == GrainId::of(bytes)
    }

    /// Checks whether a root restates the tree bound to this cut.
    pub(crate) fn matches_manifest(self, manifest: GrainId) -> bool {
        self.manifest == manifest
    }
}

impl<P: OverlayIo> WritableStore<P> {
    /// Advances the outside watermark while the locked directory is still at its path.
    pub(super) fn advance_saved_progress(
        &mut self,
        progress: progress::OverlayProgress,
    ) -> Result<progress::OverlayProgress, CoordinationError> {
        if !self.store.is_at_root()? {
            return Err(refused("WritableStoreReplaced"));
        }
        let scope = self
            .config
            .scope
            .digest()
            .map_err(|_| refused("IntentScope"))?;
        Ok(progress::advance(
            progress,
            &mut self.io,
            &self.faults,
            self.store.publication_root(),
            &progress::file_name(&scope, &self.config.volume),
            true,
        )?)
    }

    /// Carries the original identity only while the same selected bytes and
    /// generation pass through a takeover.
    pub(super) fn selection_origin(
        &self,
        selected: Receipt,
        root: &[u8],
    ) -> Option<RegistrationIdentity> {
        let mut selected = selected;
        if selected.instance == [0; 16]
            && let Ok(current) = intent::decode_receipt(&self.carrier.current)
            && (current.writer, current.epoch) == (selected.writer, selected.epoch)
        {
            // A readback row omits the instance. The exact Register below
            // still binds the selected generation, state and signed bytes.
            selected.instance = current.instance;
        }
        if self
            .find_matching_selected_registration(selected, root, None)
            .ok()
            .flatten()
            .is_some()
        {
            return Some(RegistrationIdentity {
                epoch: selected.epoch,
                instance: selected.instance,
                generation: selected.generation,
            });
        }
        self.inherited_selection_origin(selected, root)
            .filter(|origin| {
                self.find_matching_selected_registration(selected, root, Some(*origin))
                    .ok()
                    .flatten()
                    .is_some()
            })
    }

    /// Returns a saved origin only for the exact selection bound by a takeover.
    fn inherited_selection_origin(
        &self,
        receipt: Receipt,
        root: &[u8],
    ) -> Option<RegistrationIdentity> {
        let origin = self.carrier.selection_origin?;
        let granted = intent::decode_grant(&self.carrier.grant).is_ok_and(|grant| {
            grant.receipt == receipt && super::takeover_ack(&self.carrier.handshake).is_some()
        });
        (origin.epoch < receipt.epoch
            && origin.generation == receipt.generation
            && (granted || self.attempted_selection_takeover(receipt))
            && self.carrier.selected_root == root)
            .then_some(origin)
    }

    /// Checks that readback is the result of a retained takeover of the saved selection.
    fn attempted_selection_takeover(&self, receipt: Receipt) -> bool {
        let Ok(selected) = intent::decode_receipt(&self.carrier.selected) else {
            return false;
        };
        selected.epoch < receipt.epoch
            && (selected.writer, selected.generation, selected.state)
                == (receipt.writer, receipt.generation, receipt.state)
            && self.carrier.pending.iter().any(|pending| {
                pending.operation == Operation::Ownership
                    && pending.attempts > 0
                    && !pending.answered
                    && intent::decode_ownership(&pending.body).is_ok_and(|request| {
                        request.writer == receipt.writer
                            // Explicit reselect readback has no instance. Its
                            // consent still binds the exact epoch and selection.
                            && (request.instance == receipt.instance || receipt.instance == [0; 16])
                            && matches!(
                                request.mode,
                                intent::OwnershipMode::Takeover {
                                    expected_epoch, generation, state, ..
                                } if (expected_epoch, generation, state)
                                    == (selected.epoch, selected.generation, selected.state)
                            )
                    })
            })
    }

    /// Finds a retained Register in this carrier's scope and volume for the exact selection.
    fn find_matching_selected_registration(
        &self,
        receipt: Receipt,
        root: &[u8],
        origin: Option<RegistrationIdentity>,
    ) -> Result<Option<&Pending>, SelectedProofError> {
        let ReceiptState::Live { .. } = receipt.state else {
            return Ok(None);
        };
        if receipt.writer != self.carrier.writer {
            return Ok(None);
        }
        for pending in &self.carrier.pending {
            if pending.operation != Operation::Register || pending.attempts == 0 {
                continue;
            }
            let register =
                intent::decode_register(&pending.body, &self.carrier.volume, |_, _| true)
                    .map_err(|_| SelectedProofError::Damaged)?;
            if matches_selected_registration(&register, receipt, root, origin) {
                return Ok(Some(pending));
            }
        }
        Ok(None)
    }

    /// The journal cut retained for the exact selected Register.
    pub(crate) fn selected_journal_prefix(&self) -> Result<JournalPrefix, SelectedProofError> {
        self.find_retained_selected_registration()?
            .journal_prefix
            .ok_or(SelectedProofError::NoJournalPrefix)
    }

    /// Finds the Register for the carrier's current selection, including succession.
    pub(super) fn find_retained_selected_registration(
        &self,
    ) -> Result<&Pending, SelectedProofError> {
        if self.carrier.current.is_empty() {
            return Err(SelectedProofError::NoMatchingRequest);
        }
        let receipt = intent::decode_receipt(&self.carrier.current)
            .map_err(|_| SelectedProofError::Damaged)?;
        let root = &self.carrier.root;
        self.find_matching_selected_registration(
            receipt,
            root,
            self.inherited_selection_origin(receipt, root),
        )?
        .ok_or(SelectedProofError::NoMatchingRequest)
    }

    /// Verifies the selected Register against the replayed local journal.
    pub(crate) fn verify_local_selected(
        &self,
    ) -> Result<VerifiedJournalPrefix, SelectedProofError> {
        #[cfg(test)]
        if self.faults.point("selected.proof", "before", 0).is_some() {
            return Err(SelectedProofError::Damaged);
        }
        if self.poisoned || self.store.publication_poisoned {
            return Err(SelectedProofError::Damaged);
        }
        let prefix = self.selected_journal_prefix()?;
        self.overlay
            .as_ref()
            .ok_or(SelectedProofError::Damaged)?
            .verify_selected_prefix(prefix)?;
        let bytes = &self.carrier.root;
        let root =
            granary_core::root::decode_root(bytes).map_err(|_| SelectedProofError::Damaged)?;
        Ok(VerifiedJournalPrefix {
            prefix,
            root: GrainId::of(bytes),
            manifest: root.manifest_root,
        })
    }

    pub(crate) fn has_unresolved_ordinary_registration(&self) -> bool {
        super::unresolved_ordinary(&self.carrier)
    }

    /// A terminal old-epoch Register is retained when its exact unanswered
    /// generation became the selected root, or an acknowledged newer epoch
    /// displaced it. An answered restatement can carry the cut but only the
    /// original unanswered Register establishes this obligation.
    pub(crate) fn has_selected_ordinary_recovery_evidence(&self) -> bool {
        self.unanswered_selection_markers().next().is_some()
    }

    /// Iterates the unanswered Registers retained for succession proof.
    fn unanswered_selection_markers(&self) -> impl DoubleEndedIterator<Item = &Pending> {
        self.carrier.pending.iter().filter(|pending| {
            !pending.answered
                && Self::selected_ordinary_recovery_evidence(
                    &self.carrier.current,
                    &self.carrier.root,
                    &self.carrier.handshake,
                    &self.config.volume,
                    pending,
                )
        })
    }

    /// Checks whether an unanswered succession marker carries a local journal cut.
    pub(crate) fn has_unanswered_selected_prefix(&self) -> bool {
        self.unanswered_selection_markers()
            .any(|request| request.journal_prefix.is_some())
    }

    /// The selected cut when an unanswered Register still needs proof.
    pub(super) fn unanswered_selected_journal_prefix(&self) -> Option<JournalPrefix> {
        self.has_unanswered_selected_prefix()
            .then(|| self.selected_journal_prefix().ok())
            .flatten()
    }

    /// Returns the displaced cut for recovery of a legacy cut-free undo Register.
    pub(crate) fn undo_journal_prefix(&self) -> Option<JournalPrefix> {
        self.unanswered_selection_markers()
            .filter_map(|request| request.journal_prefix)
            .next_back()
    }

    /// Checks for a handoff cut whose published parent is ahead of the journal.
    pub(crate) fn has_recovery_handoff_prefix(&self, base_seq: u64) -> bool {
        granary_core::root::decode_root(&self.carrier.root)
            .is_ok_and(|doc| doc.seq.saturating_sub(1) > base_seq)
            && self
                .find_retained_selected_registration()
                .is_ok_and(|request| request.context.is_empty() && request.journal_prefix.is_some())
    }

    /// Returns a clean journal's base if it carries the unanswered selection's intact cut.
    pub(crate) fn check_clean_selected_history(
        &mut self,
    ) -> Result<Option<JournalHeader>, SelectedProofError> {
        if !self.has_unanswered_selected_prefix() {
            return Ok(None);
        }
        let prefix = self.selected_journal_prefix().map_err(|error| match error {
            SelectedProofError::NoMatchingRequest => SelectedProofError::OtherHistory,
            error => error,
        });
        let mut digest = Ok(None);
        let condition = overlay_store::journal_condition_with(&mut self.io, &self.area, |bytes| {
            digest = prefix.and_then(|prefix| {
                journal::scan_journal_with_prefix(bytes, Some(prefix.through_seq), |_, _| {})
                    .map(|(_, digest)| digest)
                    .map_err(|_| SelectedProofError::Damaged)
            });
        })
        .map_err(|_| SelectedProofError::Damaged)?;
        let Some((header, clean)) = condition else {
            return Err(SelectedProofError::OtherHistory);
        };
        if !clean {
            return Ok(None);
        }
        if digest? != Some(prefix?.prefix_digest) {
            return Err(SelectedProofError::OtherHistory);
        }
        Ok(Some(header))
    }

    /// Matches a terminal Register kept as succession evidence, including a restated cut.
    pub(super) fn selected_ordinary_recovery_evidence(
        current: &[u8],
        root: &[u8],
        handshake: &[u8],
        volume: &granary_core::root::VolumeName,
        pending: &Pending,
    ) -> bool {
        if pending.operation != Operation::Register
            || pending.landing
            || !pending.terminal
            || (pending.answered
                && !(pending.journal_prefix.is_some() && pending.context.is_empty()))
            || pending.attempts == 0
        {
            return false;
        }
        let (Ok(current), Ok(register)) = (
            intent::decode_receipt(current),
            intent::decode_register(&pending.body, volume, |_, _| true),
        ) else {
            return false;
        };
        let acknowledged_displacement = super::takeover_ack(handshake) == Some(true);
        let selected = match current.state {
            ReceiptState::Live { prepared_root_id } => {
                pending.context.is_empty()
                    || register.generation < current.generation
                    || (register.generation == current.generation
                        && prepared_root_id == register.root_id()
                        && register.root == root)
                    || register.generation > current.generation
                    || acknowledged_displacement
            }
            ReceiptState::Released => true,
        };
        selected && current.writer == register.writer && register.epoch < current.epoch
    }

    /// Match the exact ordinary Register selected by the most recent
    /// conditional Takeover. Older proof markers are carried separately.
    pub(super) fn exact_selected_ordinary_register(
        selected: &[u8],
        selected_root: &[u8],
        volume: &granary_core::root::VolumeName,
        pending: &Pending,
    ) -> bool {
        if pending.operation != Operation::Register
            || pending.landing
            || (pending.answered
                && !(pending.journal_prefix.is_some() && pending.context.is_empty()))
            || pending.attempts == 0
        {
            return false;
        }
        let (Ok(selected), Ok(register)) = (
            intent::decode_receipt(selected),
            intent::decode_register(&pending.body, volume, |_, _| true),
        ) else {
            return false;
        };
        matches_selected_registration(&register, selected, selected_root, None)
    }

    /// Retire the selected Register witness only after the journal is clean.
    pub(crate) fn clear_selected_ordinary_recovery_evidence(
        &mut self,
    ) -> Result<(), CoordinationError> {
        if self.dirty_journal_base()?.is_some() {
            return Ok(());
        }
        self.retire_proved_ordinary_recovery_evidence()?;
        self.retire_finished_journal_prefixes()
    }

    /// Drops cut records after the journal has finished recovery on its authoritative base.
    pub(crate) fn retire_finished_journal_prefixes(&mut self) -> Result<(), CoordinationError> {
        if !self.carrier.pending.iter().any(|pending| {
            pending.terminal && pending.context.is_empty() && pending.journal_prefix.is_some()
        }) {
            return Ok(());
        }
        let mut next = self.carrier.clone();
        next.pending.retain(|pending| {
            !pending.terminal || !pending.context.is_empty() || pending.journal_prefix.is_none()
        });
        self.persist(next)
    }

    /// Clears the old cuts after the replacement Register, retaining normalization debt.
    pub(crate) fn clear_undo_journal_prefixes(&mut self) -> Result<(), CoordinationError> {
        let mut next = self.carrier.clone();
        let mut changed = false;
        for pending in &mut next.pending {
            if pending.context.is_empty()
                && Self::selected_ordinary_recovery_evidence(
                    &self.carrier.current,
                    &self.carrier.root,
                    &self.carrier.handshake,
                    &self.config.volume,
                    pending,
                )
            {
                changed |= pending.journal_prefix.take().is_some();
            }
        }
        if changed {
            self.persist(next)?;
            overlay_store::point(&self.faults, "intent.selection", "retired", 0)?;
        }
        Ok(())
    }

    /// Retires old selection markers after a landing, proved undo, or verified replacement.
    pub(crate) fn retire_proved_ordinary_recovery_evidence(
        &mut self,
    ) -> Result<(), CoordinationError> {
        let mut next = self.carrier.clone();
        let before = next.pending.len();
        next.pending.retain(|pending| {
            !pending.context.is_empty()
                || !Self::selected_ordinary_recovery_evidence(
                    &self.carrier.current,
                    &self.carrier.root,
                    &self.carrier.handshake,
                    &self.config.volume,
                    pending,
                )
        });
        if next.pending.len() != before {
            self.persist(next)?;
            crate::overlay_store::point(&self.faults, "intent.selection", "retired", 0)?;
        }
        Ok(())
    }

    /// Checks whether an unanswered Register can still need proof on this journal.
    pub(crate) fn selection_may_need_proof(&mut self) -> Result<bool, CoordinationError> {
        Ok((self.has_unresolved_ordinary_registration()
            || self.has_selected_ordinary_recovery_evidence())
            && self.dirty_journal_base()?.is_some())
    }

    /// Retains the verified cut on a signed restatement of its manifest or an intact clean cut's new base.
    pub(crate) fn prepare_registration_with_prefix(
        &mut self,
        root: &[u8],
        proof: VerifiedJournalPrefix,
        clock: &impl granary_core::clock::Clock,
        keys: &granary_store::crypto::TrustedKeys,
    ) -> Result<super::PendingIntent, CoordinationError> {
        self.check_sync_admission()?;
        let doc = granary_core::root::decode_root(root)
            .map_err(|_| refused("WritableRecoveryRequired"))?;
        let can_restate = proof.matches_manifest(doc.manifest_root)
            || (proof.matches_root(&self.carrier.root)
                && self
                    .check_clean_selected_history()
                    .map_err(OverlayError::SelectedProof)?
                    .is_some());
        if !can_restate {
            return Err(refused("WritableRecoveryRequired"));
        }
        self.prepare_registration_inner(
            root,
            vec![],
            super::RegistrationSource::FileSync(proof.prefix),
            clock,
            |doc, bytes| granary_store::crypto::check_signatures(doc, bytes, keys).is_ok(),
        )
    }

    /// Restates the exact selected bytes with their own retained cut.
    /// The cut is dormant unless the restatement loses its answer.
    pub(crate) fn prepare_restated_registration(
        &mut self,
        clock: &impl granary_core::clock::Clock,
        keys: &granary_store::crypto::TrustedKeys,
    ) -> Result<super::PendingIntent, CoordinationError> {
        self.check_sync_admission()?;
        let root = self.carrier.root.clone();
        let source = self.selected_journal_prefix().map_or(
            super::RegistrationSource::Ordinary,
            super::RegistrationSource::FileSync,
        );
        self.prepare_registration_inner(&root, vec![], source, clock, |doc, bytes| {
            granary_store::crypto::check_signatures(doc, bytes, keys).is_ok()
        })
    }

    /// Checks whether the supplied receipt and bytes name a retained local Register.
    #[cfg(test)]
    pub(crate) fn check_selection_for_test(
        &self,
        receipt: Receipt,
        root: &[u8],
    ) -> Result<(), SelectedProofError> {
        self.find_matching_selected_registration(receipt, root, None)?
            .map(|_| ())
            .ok_or(SelectedProofError::NoMatchingRequest)
    }
}

/// Matches the exact writer, registration identity and signed selection bytes.
fn matches_selected_registration(
    register: &intent::Registration<'_>,
    receipt: Receipt,
    root: &[u8],
    origin: Option<RegistrationIdentity>,
) -> bool {
    let identity = origin.map_or(
        (receipt.epoch, receipt.instance, receipt.generation),
        |origin| (origin.epoch, origin.instance, origin.generation),
    );
    register.writer == receipt.writer
        && (register.epoch, register.instance, register.generation) == identity
        && register.root == root
        && receipt.state
            == ReceiptState::Live {
                prepared_root_id: register.root_id(),
            }
}

/// Checks intact overlay evidence against outside progress under the store lock.
/// An absent area enters the separate disk-loss recovery path.
pub(crate) fn check_saved_progress(
    store: &mut Store,
    io: &mut impl OverlayIo,
    scope: &Scope,
    volume: &VolumeName,
    euid: u32,
) -> Result<(), CoordinationError> {
    let root = store.publication_root();
    let area = overlay_store::area_path(root, scope, volume)?;
    let digest = scope.digest().map_err(|_| refused("IntentScope"))?;
    let Some(progress) = progress::read(io, &root.join(progress::file_name(&digest, volume)))?
    else {
        return Ok(());
    };
    match io.directory(&area) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    crate::overlay_discard::claims::gate_area(io, &area)?;
    let older = || refused("WritableStoreOlder");
    let ownership = area.join("ownership");
    let mut armed_is_older = false;
    if progress.armed != (0, 0)
        && let Some(length) = io.length(&ownership)?
    {
        let carrier = read_unbound_carrier(io, &ownership, length)?;
        if &carrier.scope != scope || &carrier.volume != volume {
            return Err(refused("IntentCarrierBinding"));
        }
        // Disk-loss adoption can start without a local Register. Its explicit
        // selection already names a Register in the authority's history.
        let prepared = carrier.prepared_register.or_else(|| {
            if carrier.consent.is_empty() {
                return None;
            }
            intent::decode_receipt(&carrier.selected)
                .ok()
                .map(|selected| (selected.epoch, selected.generation))
        });
        armed_is_older = prepared.unwrap_or_default() < progress.armed;
    }
    let path = area.join("journal");
    let header = if io.length(&path)?.is_some() {
        let bytes = io.read_at(&path, 0, journal::JOURNAL_HEADER_LEN)?;
        Some(
            JournalHeader::decode(&bytes)
                .map_err(|_| overlay_store::OverlayError::refused("journal fenced"))?,
        )
    } else {
        None
    };
    // A missing file is handled by the command's existing recovery and
    // custody checks. Only a surviving record can demonstrate older state.
    if armed_is_older
        || header
            .as_ref()
            .is_some_and(|header| header.base_seq < progress.installed_base_seq)
    {
        // Give journal and writer damage precedence over a comparison of
        // counters. This is a bounded read and leaves recovery files intact.
        overlay_store::landed_commits(io, &area)?;
        return Err(older());
    }
    if let (Some(publication), Some(header)) = (progress.boundary_publication, header)
        && let Some(record) = store.publications_read_only(euid)?.observe(scope, volume)?
        && record.publication_id == publication
        && record.frozen.writer_identity == header.writer
        && matches!(record.phase, Phase::Complete(done) if done.seq > header.base_seq)
        // A landing can only name a boundary admitted in the same journal.
        && !overlay_store::landed_commits(io, &area)?
            .boundaries
            .values()
            .any(|(id, _)| *id == publication)
    {
        return Err(older());
    }
    Ok(())
}
