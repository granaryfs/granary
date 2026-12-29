// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Explicit disk-loss selection and acknowledgement, independent of mount UI.

use super::{
    BundleRefusal, Carrier, Clock, CoordinationError, FaultControl, HORIZON_MILLIS, IntentReply,
    Operation, OverlayConfig, OverlayIo, OverlayStore, Ownership, OwnershipMode,
    OwnershipPermission, OwnershipStatus, Pending, PendingIntent, Phase, Receipt, ReceiptState,
    RootDoc, SecureRandom, SelectedWriter, Store, Verdict, WritableStore, codec, intent,
    is_unstarted_takeover, now, refused, retire_displaced_release,
};
use crate::observe::{RecoverEvent, recover};
use crate::overlay_store::progress;
use crate::publication_store::{LocalWorkRefusal, PublicationStoreError};
use granary_core::root::VolumeName;
use granary_core::{hash::GrainId, retained_submission::Scope};
use std::{collections::BTreeSet, path::Path};

/// A boundary commit requires recovery even if its refresh is already registered.
fn boundary_unrefreshed(landed: &crate::overlay_store::LandedJournal) -> Option<bool> {
    landed
        .commits
        .iter()
        .find(|(seq, _, _)| Some(*seq) == landed.latest_boundary)
        .map(|(_, root, _)| {
            !landed
                .refreshes
                .iter()
                .any(|(_, refreshed)| refreshed == root)
        })
}

/// Where explicit recovery places a store, in evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRule {
    /// Not owned (fenced, unowned or still in its handshake), beside a
    /// journalled landing with no refresh: report only.
    LandedUnowned,
    /// Not owned otherwise: report only.
    OwnershipLost,
    /// A journalled landing whose refresh is not registered.
    LandedUnrefreshed,
    /// A journalled landing with its refresh: the install is owed.
    LandedRefreshed,
    /// An open boundary whose own retained record completed.
    BoundaryComplete,
    /// An open boundary with its own incomplete retained record.
    BoundaryRecorded,
    /// An open unfenced boundary with no record for it: none, or a settled
    /// record of an earlier commit.
    BoundaryUnrecorded,
    /// An open boundary whose record was archived.
    BoundaryArchived,
    /// An open boundary no retained record accounts for: fenced with none,
    /// beside an unsettled foreign record, or one of several.
    BoundaryUnaccounted,
    /// No boundary. Report a refused commit whose journal work is missing,
    /// archive terminal evidence before replay, or resume an incomplete publication.
    ResumeRecovery,
    /// The registered root's own publication or installed landing completed
    /// over an absent or clean journal: release the row.
    Release,
    /// No boundary; the journal holds work.
    DirtyJournal,
    /// Classify the registered root against the remote chain.
    Classify,
    /// Nothing owed.
    Nothing,
}
impl RecoveryRule {
    /// Refuse reports and states needing a boundary settlement; never infer
    /// "nothing owed" from a refusal.
    /// # Errors
    /// `RecoveryLandedUnowned`, `IntentSelectedWriterMissing`,
    /// `SyncCommitRecoveryRequired` or `WritableRecoveryRequired`.
    pub fn admitted(self) -> Result<Self, CoordinationError> {
        match self {
            Self::LandedUnowned => {
                recover(RecoverEvent::LandedUnowned);
                Err(refused("RecoveryLandedUnowned"))
            }
            Self::OwnershipLost => {
                recover(RecoverEvent::SelectionChanged("none"));
                Err(refused("IntentSelectedWriterMissing"))
            }
            Self::BoundaryUnaccounted => Err(refused("SyncCommitRecoveryRequired")),
            Self::LandedUnrefreshed
            | Self::LandedRefreshed
            | Self::BoundaryComplete
            | Self::BoundaryRecorded
            | Self::BoundaryUnrecorded
            | Self::BoundaryArchived => Err(refused("WritableRecoveryRequired")),
            Self::DirtyJournal
            | Self::ResumeRecovery
            | Self::Release
            | Self::Classify
            | Self::Nothing => Ok(self),
        }
    }
}

/// Verified exact live readback selection. It grants no ownership.
#[derive(Debug, Clone)]
pub struct SelectedRecovery {
    scope: Scope,
    volume: VolumeName,
    receipt: Receipt,
    root: Vec<u8>,
    cursor: u64,
}
/// Operator acknowledgement of this exact selection; never inferred from credentials.
#[derive(Debug)]
pub struct AcknowledgedRecovery(SelectedRecovery);
impl SelectedRecovery {
    pub(crate) const fn selected_receipt(&self) -> Receipt {
        self.receipt
    }
    /// Exact signature-verified selected candidate, including its own parent.
    #[must_use]
    pub fn root_bytes(&self) -> &[u8] {
        &self.root
    }

    /// Bind a same-epoch selection to local ordinary Register evidence.
    /// A newer epoch has already displaced those requests and is recoverable
    /// only through the operator-acknowledged reselect path. Readback carries
    /// no instance, so a same-epoch pending registration supplies the old one.
    pub(crate) fn bind_ordinary<P: OverlayIo>(
        mut self,
        store: &WritableStore<P>,
        verify: impl FnMut(&RootDoc, &[u8]) -> bool,
    ) -> Result<Self, CoordinationError> {
        let current = intent::decode_receipt(&store.snapshot().current)
            .map_err(|_| refused("IntentSnapshotMissing"))?;
        if self.receipt.writer == current.writer
            && self.receipt.epoch > current.epoch
            && matches!(store.snapshot().phase, Phase::Unowned | Phase::Fenced)
        {
            return Ok(self);
        }
        let row = intent::ReadbackRow {
            writer: self.receipt.writer,
            epoch: self.receipt.epoch,
            generation: self.receipt.generation,
            root: &self.root,
        };
        self.receipt = store.ordinary_readback_receipt(&row, verify)?;
        Ok(self)
    }

    /// Select from a strictly judged authenticated readback using the configured scope.
    /// # Errors
    /// Invalid scope, reply, signature or missing selected writer.
    pub fn from_readback(
        scope: Scope,
        volume: VolumeName,
        writer: [u8; 16],
        reply: &IntentReply,
        verify: impl FnMut(&RootDoc, &[u8]) -> bool,
    ) -> Result<Self, CoordinationError> {
        Self::readback_selection(scope, volume, writer, reply, verify)?
            .1
            .ok_or_else(|| {
                recover(RecoverEvent::Nothing);
                refused("IntentSelectedWriterMissing")
            })
    }

    /// Judge a scope-bound readback and return its cursor and any Live selection.
    pub(crate) fn readback_selection(
        scope: Scope,
        volume: VolumeName,
        writer: [u8; 16],
        reply: &IntentReply,
        verify: impl FnMut(&RootDoc, &[u8]) -> bool,
    ) -> Result<(u64, Option<Self>), CoordinationError> {
        scope.digest().map_err(|_| refused("IntentScope"))?;
        if !reply.matches_scope(&scope, &volume) {
            return Err(refused("IntentReadbackScope"));
        }
        let Verdict::Accepted(readback) =
            intent::judge_readback(&reply.borrowed(), &volume, verify)
        else {
            return Err(refused("IntentReadbackRefused"));
        };
        let selection = readback
            .rows
            .iter()
            .find(|r| r.writer == writer)
            .map(|row| Self {
                scope,
                volume,
                receipt: Receipt {
                    writer,
                    epoch: row.epoch,
                    instance: [0; 16],
                    generation: row.generation,
                    state: ReceiptState::Live {
                        prepared_root_id: row.root_id(),
                    },
                },
                root: row.root.to_vec(),
                cursor: readback.cursor,
            });
        Ok((readback.cursor, selection))
    }
    fn takeover(&self, instance: [u8; 16]) -> Result<Vec<u8>, CoordinationError> {
        intent::encode_ownership(Ownership {
            writer: self.receipt.writer,
            instance,
            mode: OwnershipMode::Takeover {
                expected_epoch: self.receipt.epoch,
                generation: self.receipt.generation,
                state: self.receipt.state,
                recovery_ack: true,
            },
        })
        .map_err(|_| refused("IntentTakeover"))
    }
    /// Explicitly acknowledge displacement of the selected ownership record.
    #[must_use]
    pub fn acknowledge_displacement(self) -> AcknowledgedRecovery {
        AcknowledgedRecovery(self)
    }
    /// Acknowledge displacement only for the writer the operator named: an
    /// acknowledgement naming another writer acknowledges nothing.
    /// # Errors
    /// `IntentSelectionBinding` when `writer` is not the selected writer.
    pub fn acknowledge_takeover(
        self,
        writer: [u8; 16],
    ) -> Result<AcknowledgedRecovery, CoordinationError> {
        if writer != self.receipt.writer {
            return Err(refused("IntentSelectionBinding"));
        }
        Ok(self.acknowledge_displacement())
    }
}
fn unstarted_takeover(body: Vec<u8>) -> Pending {
    Pending {
        operation: Operation::Ownership,
        body,
        context: vec![],
        landing: false,
        journal_prefix: None,
        first: 0,
        expires: 0,
        eligible: 0,
        attempts: 0,
        terminal: false,
        answered: false,
        answer: vec![],
    }
}

/// Builds the first carrier and retains consent for the selected disk-loss takeover.
fn adoption_carrier(s: SelectedRecovery, instance: [u8; 16]) -> Result<Carrier, CoordinationError> {
    let body = s.takeover(instance)?;
    let mut carrier = Carrier {
        scope: s.scope,
        volume: s.volume,
        writer: s.receipt.writer,
        instance,
        revision: 0,
        phase: Phase::Handshake,
        cursor: s.cursor,
        allocated: s.receipt.generation,
        // The lost store sent the selected G and the takeover keeps it,
        // so a later release names it.
        sent: s.receipt.generation,
        prepared_register: None,
        handshake: vec![],
        grant: vec![],
        current: vec![],
        root: vec![],
        selected: intent::encode_receipt(s.receipt).map_err(|_| refused("IntentSelection"))?,
        selected_root: s.root,
        selected_cursor: s.cursor,
        selection_origin: None,
        consent: vec![],
        fence: 0,
        fence_evidence: vec![],
        pending: vec![],
        refusal_reports: None,
    };
    carrier.consent = codec::recovery_consent(&carrier, &body)?;
    // No dispatch is possible until the caller assigns the original retry
    // horizon with begin_selected_attempt. Zero ticks retain the exact consent.
    carrier.pending.push(unstarted_takeover(body));
    Ok(carrier)
}

/// A proved refusal missing from the mount state and archive.
#[derive(Debug)]
pub(crate) struct UnpublishedCommit {
    /// The live retained record that proves non-publication.
    pub(crate) record: granary_core::retained_submission::Submission,
    /// The journal's writer if omission consent can be offered for other work.
    pub(crate) writer_with_other_work: Option<[u8; 16]>,
}

/// Finds a proved refusal whose commit is absent from the journal and archive.
/// Unsent and possibly landed submissions remain eligible for normal recovery.
/// Returns the journal's writer when omission consent can be offered for other
/// work beside the saved ownership.
/// # Errors
/// The saved publication, archive or journal cannot be checked.
pub(crate) fn find_unpublished_commit(
    store: &mut Store,
    io: &mut impl OverlayIo,
    scope: &Scope,
    volume: &VolumeName,
    euid: u32,
) -> Result<Option<UnpublishedCommit>, CoordinationError> {
    let publications = store.publications_read_only(euid)?;
    // A saved stale-base answer can leave no candidates after the authority
    // rules out the last possible landing. A new unsent commit has a candidate.
    let Some(record) = publications
        .observe(scope, volume)?
        .filter(crate::sync::terminal_non_landing)
    else {
        return Ok(None);
    };
    if publications
        .observe_exact_archive(scope, volume, record.publication_id)?
        .is_some()
    {
        return Ok(None);
    }
    drop(publications);
    let area = crate::overlay_store::area_path(store.publication_root(), scope, volume)?;
    let journal = crate::overlay_store::landed_commits(io, &area)?;
    if journal
        .boundaries
        .values()
        .any(|(id, _)| *id == record.publication_id)
    {
        return Ok(None);
    }
    let journal = crate::overlay_store::scan_journal_condition(io, &area)?;
    let writer_with_other_work = match journal {
        Some((scan, false)) if io.length(&area.join("ownership"))?.is_some() => {
            Some(scan.header.writer)
        }
        _ => None,
    };
    Ok(Some(UnpublishedCommit {
        record,
        writer_with_other_work,
    }))
}

impl<P: OverlayIo> WritableStore<P> {
    /// Validate a row against this receipt or one exact retained ordinary
    /// Register. Explicit recovery checks this before persisting new consent.
    pub(crate) fn ordinary_readback_receipt(
        &self,
        row: &intent::ReadbackRow<'_>,
        mut verify: impl FnMut(&RootDoc, &[u8]) -> bool,
    ) -> Result<Receipt, CoordinationError> {
        let current = intent::decode_receipt(&self.carrier.current)
            .map_err(|_| refused("IntentSnapshotMissing"))?;
        if row.writer != current.writer || row.epoch != current.epoch {
            return Err(refused("IntentSelectionBinding"));
        }
        let row_doc = granary_core::root::decode_root(row.root)
            .map_err(|_| refused("IntentPendingSignature"))?;
        let prefix = granary_core::root::signing_prefix_of(&row_doc)
            .map_err(|_| refused("IntentPendingSignature"))?;
        if row_doc.volume != self.config.volume
            || row_doc.writer_uuid != current.writer
            || !verify(&row_doc, &prefix)
        {
            return Err(refused("IntentPendingSignature"));
        }
        let mut matched = matches!(current.state, ReceiptState::Live { .. })
            && row.generation == current.generation
            && row.root == self.carrier.root;
        let mut previous_generation = None;
        for pending in self.carrier.pending.iter().filter(|pending| {
            pending.operation == Operation::Register && !pending.terminal && !pending.landing
        }) {
            let register = intent::decode_register(&pending.body, &self.config.volume, &mut verify)
                .map_err(|_| refused("IntentPendingSignature"))?;
            let doc = granary_core::root::decode_root(register.root)
                .map_err(|_| refused("IntentPendingSignature"))?;
            if register.writer != current.writer
                || register.epoch != current.epoch
                || register.instance != current.instance
                || register.generation <= current.generation
                || doc.writer_uuid != current.writer
                || previous_generation.is_some_and(|previous| register.generation <= previous)
            {
                return Err(refused("IntentSelectionBinding"));
            }
            previous_generation = Some(register.generation);
            if row.generation == register.generation && row.root == register.root {
                if pending.attempts == 0 {
                    return Err(refused("IntentSelectionBinding"));
                }
                matched = true;
            }
        }
        if !matched {
            return Err(refused("IntentSelectionBinding"));
        }
        Ok(Receipt {
            writer: current.writer,
            epoch: current.epoch,
            instance: current.instance,
            generation: row.generation,
            state: ReceiptState::Live {
                prepared_root_id: row.root_id(),
            },
        })
    }

    /// Binds readback to the exact attempted refresh of a stored landing.
    pub(super) fn landed_readback_receipt(
        &mut self,
        row: &intent::ReadbackRow<'_>,
        verify: impl FnMut(&granary_core::root::RootDoc, &[u8]) -> bool,
    ) -> Result<Option<Receipt>, CoordinationError> {
        let Some(replay) = self.landed_replay()? else {
            return Ok(None);
        };
        let bytes = replay.request().bytes();
        let sent = intent::decode_register(bytes, &self.config.volume, verify)
            .map_err(|_| refused("IntentPendingSignature"))?;
        if (row.writer, row.epoch, row.generation, row.root)
            != (sent.writer, sent.epoch, sent.generation, sent.root)
        {
            return Ok(None);
        }
        if !self
            .carrier
            .pending
            .iter()
            .any(|pending| pending.body == bytes && pending.attempts > 0)
        {
            return Err(refused("IntentSelectionBinding"));
        }
        Ok(Some(Receipt {
            writer: sent.writer,
            epoch: sent.epoch,
            instance: sent.instance,
            generation: sent.generation,
            state: ReceiptState::Live {
                prepared_root_id: sent.root_id(),
            },
        }))
    }

    /// Establish selected W and consent before an acknowledged conditional takeover.
    /// # Errors
    /// Foreign selection, adjacent evidence, entropy, custody or persistence failure.
    pub fn adopt_selected(
        mut store: Store,
        mut config: OverlayConfig,
        mut io: P,
        random: &mut impl SecureRandom,
        faults: FaultControl,
        acknowledged: AcknowledgedRecovery,
    ) -> Result<Self, CoordinationError> {
        let s = acknowledged.0;
        if s.scope != config.scope
            || s.volume != config.volume
            || config.ownership_completion_reserve < codec::REPLACEMENT_RESERVE
        {
            return Err(refused("IntentSelectionBinding"));
        }
        random
            .fill(&mut config.instance)
            .map_err(|_| refused("IntentEntropyUnavailable"))?;
        let mut carrier = adoption_carrier(s, config.instance)?;
        let scope_digest = config.scope.digest().map_err(|_| refused("IntentScope"))?;
        let area = store
            .publication_root()
            .join("overlay")
            .join(&scope_digest)
            .join(config.volume.as_str());
        crate::overlay_discard::claims::gate(&mut io, store.publication_root(), &config.volume)?;
        crate::overlay_store::settle_area(&mut io, &faults, &area)?;
        if io.length(&area.join("ownership"))?.is_some()
            || io.length(&area.join("journal"))?.is_some()
        {
            return Err(refused("IntentAdoptionBesideEvidence"));
        }
        // Consent created this carrier after the old area was lost. Remember
        // which outside watermark it replaces without claiming a remote send.
        if !store.is_at_root()? {
            return Err(refused("WritableStoreReplaced"));
        }
        let path = store
            .publication_root()
            .join(progress::file_name(&scope_digest, &config.volume));
        carrier.prepared_register = progress::read(&mut io, &path)?
            .map(|progress| progress.armed)
            .filter(|armed| *armed != (0, 0));
        let selected = SelectedWriter::acknowledged(&carrier)?;
        let writer = OverlayStore::install_selected_writer(
            &mut store, &config, &mut io, &selected, &faults,
        )?;
        if writer.ceiling < carrier.allocated {
            return Err(refused("IntentCeilingBelowEvidence"));
        }
        let mut result = Self {
            store,
            config,
            io,
            area,
            carrier,
            overlay: None,
            acknowledged_missing_commit: None,
            bundle_overlay: Err(BundleRefusal::Unavailable),
            range_cache: crate::overlay_store::verified_range::VerifiedRangeCache::default(),
            poisoned: false,
            startup_attempts: 0,
            release_deadline: None,
            faults,
            metrics: None,
            contention: crate::contention::Window::default(),
            refusals: crate::local_report::RefusalWarningLimit::default(),
            cap_retry: crate::local_report::CapRetry::Recover,

            generation_floor: writer.ceiling,
            durable_armed: (0, 0),
            capture_queue: std::collections::BTreeMap::new(),
            failed_sync_registrations: std::collections::BTreeSet::new(),
            landing_refresh: None,
            measured_attempts: std::collections::BTreeMap::new(),
            engine_attached: false,
            reference_repair: false,
            mount_pin: None,
            mount_view_closed: false,
            commit_lane: None,
            commit_conflict: false,
            fenced_publication: None,
            commit_serial: 0,
            commit_landings: 0,
            floor_changed: std::sync::Arc::new(tokio::sync::Notify::new()),
            sync_admission_changed: std::sync::Arc::new(tokio::sync::Notify::new()),
            coalesce_wake: std::sync::Arc::new(tokio::sync::Notify::new()),
            coalesce_clock: None,
            object_leases: std::collections::BTreeMap::new(),
            admitted_syncs: 0,
            replaced_leases: std::collections::BTreeSet::new(),
            mutations_closed: false,
            construction_workspace_bytes: crate::SyncOptions::default().workspace_bytes,
        };
        result.report_created_local_state();
        result.persist(result.carrier.clone())?;
        Ok(result)
    }
    /// Attempts to tell the operator that this store starts without earlier
    /// local state. Call it before writing the first `ownership` file.
    pub(super) fn report_created_local_state(&self) {
        crate::LocalReport::created_local_state(&self.config.volume, self.store.publication_root())
            .emit_before_output();
    }
    /// Renew explicit consent for this store's lost writer, preserving its
    /// journal, registration/release evidence and generation high-water.
    /// # Errors
    /// Wrong phase or selection, attached engine, poison or persistence failure.
    pub fn reselect(
        &mut self,
        acknowledged: AcknowledgedRecovery,
        clock: &impl Clock,
    ) -> Result<PendingIntent, CoordinationError> {
        match self.check() {
            Ok(()) | Err(CoordinationError::Fenced { .. }) => (),
            Err(error) => return Err(error),
        }
        let s = acknowledged.0;
        if !matches!(self.carrier.phase, Phase::Unowned | Phase::Fenced)
            || self.engine_attached
            || !matches!(
                self.recovery_rule()?,
                RecoveryRule::OwnershipLost | RecoveryRule::LandedUnowned
            )
        {
            return Err(refused("IntentOwnershipUnresolved"));
        }
        if (&s.scope, &s.volume, s.receipt.writer)
            != (&self.config.scope, &self.config.volume, self.carrier.writer)
        {
            return Err(refused("IntentSelectionBinding"));
        }
        let body = s.takeover(self.config.instance)?;
        let mut next = self.carrier.clone();
        next.selection_origin = self.selection_origin(s.receipt, &s.root);
        let mut selected = s.receipt;
        if let Some(origin) = next.selection_origin
            && origin.epoch == selected.epoch
        {
            selected.instance = origin.instance;
        }
        next.phase = Phase::Handshake;
        if next.fence == 1 && next.current.is_empty() {
            next.current.clone_from(&next.selected);
            next.root.clone_from(&next.selected_root);
        }
        next.selected = intent::encode_receipt(selected).map_err(|_| refused("IntentSelection"))?;
        next.selected_root = s.root;
        next.selected_cursor = s.cursor;
        next.cursor = s.cursor;
        next.allocated = next.allocated.max(s.receipt.generation);
        next.sent = next.sent.max(s.receipt.generation);
        next.pending.retain(|p| p.operation != Operation::Ownership);
        retire_displaced_release(&mut next, s.receipt.epoch);
        next.consent = codec::recovery_consent(&next, &body)?;
        // Persist consent before starting its horizon, just as adoption does.
        next.pending.push(unstarted_takeover(body));
        next.pending
            .sort_by_key(|p| (p.operation, p.generation().unwrap_or(u64::MAX)));
        let selected = SelectedWriter::acknowledged(&next)?;
        OverlayStore::install_selected_writer(
            &mut self.store,
            &self.config,
            &mut self.io,
            &selected,
            &self.faults,
        )?;
        self.persist_transition(next, true)?;
        self.begin_selected_attempt(clock)
    }
    /// Start the selected request's horizon exactly once, before dispatch.
    /// # Errors
    /// Already started, wrong phase, clock or persistence failure.
    pub fn begin_selected_attempt(
        &mut self,
        clock: &impl Clock,
    ) -> Result<PendingIntent, CoordinationError> {
        self.check()?;
        let mut next = self.carrier.clone();
        let p = next
            .pending
            .iter_mut()
            .find(|p| is_unstarted_takeover(p))
            .ok_or_else(|| refused("IntentSelectionAlreadyStarted"))?;
        p.first = now(clock)?;
        p.eligible = p.first;
        p.expires = p
            .first
            .checked_add(HORIZON_MILLIS)
            .ok_or_else(|| refused("IntentDeadlineOverflow"))?;
        let body = p.body.clone();
        self.persist(next)?;
        Ok(self.pending(Operation::Ownership, body))
    }
    /// Read a held journal and observe its retained record without replay,
    /// temporary cleanup, or publication execution authority.
    pub(crate) fn residual_sources(
        &mut self,
    ) -> Result<
        Option<(
            crate::overlay_store::LandedJournal,
            granary_core::retained_submission::Submission,
        )>,
        CoordinationError,
    > {
        let landed = crate::overlay_store::landed_commits(&mut self.io, &self.area)?;
        if landed.sealed.is_none() {
            return Ok(None);
        }
        let scope = self.config.scope.clone();
        let volume = self.config.volume.clone();
        let record = self
            .publication_read_transaction(|journal| journal.observe(&scope, &volume))?
            .ok_or_else(|| refused("RecoveryResidualCaptureMissing"))?;
        Ok(Some((landed, record)))
    }
    pub(crate) fn validate_residual_sources(
        &mut self,
        evidence: &crate::recovery::ResidualEvidence,
        check: impl FnMut() -> Result<(), CoordinationError>,
    ) -> Result<(), CoordinationError> {
        crate::overlay_store::validate_residual_sources(
            &mut self.io,
            &self.area,
            &self.config,
            evidence,
            check,
        )
    }
    /// Where explicit recovery places this store: the carrier, the journal's
    /// files and the retained record, read without the fence check so a
    /// fenced or unowned carrier is placed too, and without writing any of
    /// them. First match wins, and a
    /// carrier that is not owned is placed before any rule that acts.
    /// # Errors
    /// The journal's or the retained store's own refusal.
    pub fn recovery_rule(&mut self) -> Result<RecoveryRule, CoordinationError> {
        let landed = crate::overlay_store::landed_commits(&mut self.io, &self.area)?;
        let boundary = boundary_unrefreshed(&landed);
        // A handshake holds no grant yet: it is reported like a lost one,
        // and the grant it awaits never lets a classification act early.
        if matches!(
            self.carrier.phase,
            Phase::Fenced | Phase::Unowned | Phase::Handshake
        ) {
            return Ok(if boundary == Some(true) {
                RecoveryRule::LandedUnowned
            } else {
                RecoveryRule::OwnershipLost
            });
        }
        self.recovery_work(&landed, boundary)
    }

    /// Absence settlement, Acquire admission and unowned recovery all require
    /// a read-only proof that no local work is owed. A read failure counts as debt.
    pub(crate) fn owes_nothing(&mut self) -> bool {
        self.check_no_recovery_work().is_ok_and(|nothing| nothing)
    }

    fn check_no_recovery_work(&mut self) -> Result<bool, CoordinationError> {
        let landed = crate::overlay_store::landed_commits(&mut self.io, &self.area)?;
        if self.recovery_work(&landed, boundary_unrefreshed(&landed))? != RecoveryRule::Nothing
            || self.carrier.pending.iter().any(|p| !p.context.is_empty())
            || (self.io.length(&self.area.join("journal"))?.is_none()
                && !self.io.entries(&self.area.join("staging"))?.is_empty())
        {
            return Ok(false);
        }
        self.store
            .publications_read_only(self.config.euid)?
            .require_settled_abandonments(&self.config.scope, &self.config.volume)?;
        Ok(true)
    }

    fn recovery_work(
        &mut self,
        landed: &crate::overlay_store::LandedJournal,
        boundary: Option<bool>,
    ) -> Result<RecoveryRule, CoordinationError> {
        if let Some(unrefreshed) = boundary {
            return Ok(if unrefreshed {
                RecoveryRule::LandedUnrefreshed
            } else {
                RecoveryRule::LandedRefreshed
            });
        }
        // Observed, never loaded: a load crosses a generation barrier and
        // re-establishes archives, and placing a store writes nothing, so
        // the store is opened read-only (no temporaries are removed).
        let record = self
            .store
            .publications_read_only(self.config.euid)?
            .observe(&self.config.scope, &self.config.volume)?;
        if let Some(boundary) = landed.open.first() {
            let (publication, fenced) = (boundary.publication, boundary.fenced);
            if landed.open.len() > 1 {
                return Ok(RecoveryRule::BoundaryUnaccounted);
            }
            return Ok(match &record {
                Some(r) if r.publication_id == publication && r.is_complete() => {
                    RecoveryRule::BoundaryComplete
                }
                Some(r) if r.publication_id == publication => RecoveryRule::BoundaryRecorded,
                Some(r) if !r.is_complete() && !crate::sync::terminal_non_landing(r) => {
                    RecoveryRule::BoundaryUnaccounted
                }
                _ if self.boundary_archived(publication)? => RecoveryRule::BoundaryArchived,
                _ if fenced => RecoveryRule::BoundaryUnaccounted,
                _ => RecoveryRule::BoundaryUnrecorded,
            });
        }
        let journal = crate::overlay_store::journal_condition(&mut self.io, &self.area)?;
        let clean = journal.as_ref().is_none_or(|(_, clean)| *clean);
        let live = live(&self.carrier);
        Ok(match record {
            Some(r) if !r.is_complete() => RecoveryRule::ResumeRecovery,
            Some(r)
                if live
                    && clean
                    && journal.as_ref().is_some_and(|(header, _)| {
                        let granary_core::retained_submission::Phase::Complete(done) = &r.phase
                        else {
                            return false;
                        };
                        let root = granary_core::hash::GrainId::of(&self.carrier.root);
                        intent::decode_receipt(&self.carrier.current).is_ok_and(|receipt| {
                            receipt.state
                                == ReceiptState::Live {
                                    prepared_root_id: root,
                                }
                        }) && (header.base_root, header.base_seq) == (root, done.seq)
                            && crate::recovery::same_landing(&done.root, &self.carrier.root)
                            && self.carrier.pending.iter().all(|p| p.context.is_empty())
                    }) =>
            {
                RecoveryRule::Release
            }
            // Byte equality: a root's id is the hash of its signed bytes, and
            // an equal tree under another root is a different publication.
            Some(r) if live && clean && r.frozen.initial_root == self.carrier.root => {
                RecoveryRule::Release
            }
            _ if !clean => RecoveryRule::DirtyJournal,
            _ if !registration_owed(&self.carrier) => RecoveryRule::Nothing,
            _ => RecoveryRule::Classify,
        })
    }
    /// The selected root's own registration in this store's admitted journal.
    /// Only a local grant can append a registration; reselection does not.
    /// # Errors
    /// The journal's read, scan or writer-binding refusal.
    pub(crate) fn selection_registration(&mut self) -> Result<Option<u64>, CoordinationError> {
        let selected = GrainId::of(&self.carrier.root);
        let journal = crate::overlay_store::landed_commits(&mut self.io, &self.area)?;
        Ok(journal.registration_of(selected))
    }

    /// Only evidence admitted through the current selection's own registration
    /// can credit an earlier publication to this dirty journal.
    pub(crate) fn registered_roots_through_selection(
        &mut self,
    ) -> Result<Option<(u64, BTreeSet<GrainId>)>, CoordinationError> {
        let selected = GrainId::of(&self.carrier.root);
        let journal = crate::overlay_store::landed_commits(&mut self.io, &self.area)?;
        Ok(journal.registration_of(selected).map(|through| {
            let roots = journal
                .registrations
                .into_iter()
                .chain(journal.file_receipts)
                .filter_map(|(seq, root)| (seq <= through).then_some(root))
                .collect();
            (through, roots)
        }))
    }
    pub(super) fn boundary_archived(
        &mut self,
        publication: [u8; 16],
    ) -> Result<bool, CoordinationError> {
        let digest = self
            .config
            .scope
            .digest()
            .map_err(|_| refused("IntentScope"))?;
        Ok(self
            .store
            .publications_read_only(self.config.euid)?
            .archived(&digest, &self.config.volume, publication)?)
    }
    /// The object store a recovery verifies content into.
    pub(crate) const fn recovery_store(&self) -> &Store {
        &self.store
    }
    /// Finds a refused commit missing from this store after a recovery attempt.
    /// # Errors
    /// The store moved or the retained record, journal or archive cannot be checked.
    pub(crate) fn find_unpublished_commit_id(
        &mut self,
    ) -> Result<Option<[u8; 16]>, crate::WritableStartError> {
        let missing = find_unpublished_commit(
            &mut self.store,
            &mut self.io,
            &self.config.scope,
            &self.config.volume,
            self.config.euid,
        );
        crate::writable_start::check_store_at_root(&self.store)?;
        Ok(missing?
            .filter(|missing| {
                missing.record.frozen.writer_identity != self.carrier.writer
                    || missing.record.frozen.initial_root != self.carrier.root
            })
            .map(|missing| missing.record.publication_id))
    }
    /// Archive terminal non-landing evidence eligible for generic recovery.
    /// The caller has classified a journal without an open boundary.
    pub(crate) fn reconcile_terminal_publication(&mut self) -> Result<bool, CoordinationError> {
        self.check_recovery_owner()?;
        if self.acknowledged_missing_commit.is_some() {
            return Ok(false);
        }
        let scope = self.config.scope.clone();
        let volume = self.config.volume.clone();
        let record = self.publication_transaction(|journal| journal.load(&scope, &volume))?;
        if let Some(record) = record.filter(crate::sync::terminal_non_landing) {
            self.archive_proven_non_landing(&record, 0)?;
            return Ok(true);
        }
        Ok(false)
    }
    /// Refuse recovery work before this process's own grant is persisted:
    /// owned start or serving, with the current receipt naming this instance.
    /// # Errors
    /// Fencing, poison, a pending handshake or another instance's receipt.
    pub(crate) fn check_recovery_owner(&self) -> Result<(), CoordinationError> {
        self.check()?;
        if self.carrier.phase == Phase::Handshake {
            return Err(refused("IntentOwnershipPending"));
        }
        let receipt = intent::decode_receipt(&self.carrier.current)
            .map_err(|_| refused("IntentOwnershipPending"))?;
        if receipt.instance != self.config.instance
            || !matches!(self.carrier.phase, Phase::OwnedStart | Phase::Serving)
        {
            return Err(refused("IntentFreshInstanceRequired"));
        }
        Ok(())
    }

    /// Re-derive completion from the journal, retained publication and local debt.
    pub(crate) fn check_recovery_finished(
        &mut self,
        publication_proved: bool,
    ) -> Result<u64, (&'static str, CoordinationError)> {
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        {
            if self
                .faults
                .point("recover.postcondition", "capacity", 0)
                .is_some()
            {
                return Err((
                    "obligations",
                    CoordinationError::Overlay(crate::OverlayError::NoSpace),
                ));
            }
            if self
                .faults
                .point("recover.postcondition", "sequence", 0)
                .is_some()
            {
                return Err(("publication", refused("IntentGenerationExhausted")));
            }
        }
        let unsettled = self
            .unsettled_publication_reason()
            .map_err(|error| ("publication", error))?;
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        let unsettled = if unsettled.is_none()
            && self
                .faults
                .point("recover.postcondition", "retained", 0)
                .is_some()
        {
            Some("publication")
        } else {
            unsettled
        };
        if let Some(reason) = unsettled {
            return Err((reason, refused("WritableRecoveryRequired")));
        }
        let obligations = self.check_finish_obligations();
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        let obligations = if self
            .faults
            .point("recover.postcondition", "obligations", 0)
            .is_some()
        {
            Err(refused("WritableRecoveryRequired"))
        } else {
            obligations
        };
        obligations.map_err(|error| ("obligations", error))?;
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        let _ = self.faults.point("recover.postcondition", "read", 0);
        let journal = crate::overlay_store::journal_condition(&mut self.io, &self.area)
            .map_err(|error| ("replay", error.into()))?;
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        let journal = if self
            .faults
            .point("recover.postcondition", "journal", 0)
            .is_some()
        {
            journal.map(|(header, _)| (header, false))
        } else {
            journal
        };
        let Some((header, true)) = journal else {
            return Err(("replay", refused("WritableRecoveryRequired")));
        };
        let locally_published = self
            .finish_publication_proved()
            .map_err(|error| ("publication", error))?;
        let published = locally_published || publication_proved;
        let detached = !self.engine_attached;
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        let (published, detached) = (
            published
                && self
                    .faults
                    .point("recover.postcondition", "publication", 0)
                    .is_none(),
            detached
                && self
                    .faults
                    .point("recover.postcondition", "engine", 0)
                    .is_none(),
        );
        if !published {
            return Err(("publication", refused("WritableRecoveryRequired")));
        }
        if !detached {
            return Err(("obligations", refused("WritableRecoveryRequired")));
        }
        Ok(header.base_seq)
    }

    pub(crate) fn recovery_released(&self) -> bool {
        let released = self.carrier_released();
        #[cfg(any(test, feature = "overlay-fault-tests"))]
        let released = released
            && self
                .faults
                .point("recover.postcondition", "release", 0)
                .is_none();
        released
    }
    /// Whether the carrier holds a durable released receipt, without the
    /// `recover.postcondition` fault point `recovery_released` consults.
    pub(crate) fn carrier_released(&self) -> bool {
        self.carrier.phase == Phase::Released
            && intent::decode_receipt(&self.carrier.current)
                .is_ok_and(|receipt| receipt.state == ReceiptState::Released)
    }
    pub(super) fn released_recovery_permission(
        &self,
    ) -> Result<OwnershipStatus, CoordinationError> {
        self.check()?;
        if !self.recovery_released() {
            return Err(refused("IntentOwnershipPending"));
        }
        Ok(OwnershipStatus::Durable(OwnershipPermission::new(
            self.carrier
                .scope
                .digest()
                .map_err(|_| refused("IntentScope"))?,
            self.carrier.volume.clone(),
            self.carrier.writer,
            self.carrier.allocated,
        )))
    }
    /// Release the recovered row. A grant leaves the carrier in owned start
    /// and recovery sends no registration, so the grant's own receipt moves
    /// it to serving before the ordinary release drains and names `sent`.
    /// # Errors
    /// Fencing, poison, a pending handshake or another instance's receipt,
    /// then as [`Self::prepare_release`].
    pub fn prepare_recovery_release(
        &mut self,
        clock: &impl Clock,
        bound: std::time::Duration,
    ) -> Result<PendingIntent, CoordinationError> {
        self.enter_recovery_serving()?;
        self.prepare_release(clock, bound, None)
    }

    /// Admit local finishing under the current instance's already durable grant.
    pub(crate) fn enter_recovery_serving(&mut self) -> Result<(), CoordinationError> {
        self.check_recovery_owner()?;
        if self.carrier.phase == Phase::OwnedStart {
            let mut next = self.carrier.clone();
            next.phase = Phase::Serving;
            self.persist(next)?;
        }
        Ok(())
    }
}

/// Whether the current receipt is of a live registration. The selected receipt
/// does not count: it stays live after a finished recovery of a lost writer.
fn live(carrier: &Carrier) -> bool {
    intent::decode_receipt(&carrier.current)
        .is_ok_and(|receipt| matches!(receipt.state, ReceiptState::Live { .. }))
}

/// Whether the carrier holds a registration that recovery must still settle.
fn registration_owed(carrier: &Carrier) -> bool {
    live(carrier) || super::unresolved_ordinary(carrier)
}

/// Whether a takeover is not settled, of a live or a released registration. An
/// expired one stays unsettled until a mount or a recovery has run.
fn taking_over(carrier: &Carrier) -> bool {
    carrier.pending.iter().any(|pending| {
        pending.operation == Operation::Ownership
            && !pending.terminal
            && intent::decode_ownership(&pending.body)
                .is_ok_and(|request| matches!(request.mode, OwnershipMode::Takeover { .. }))
    })
}

/// Whether a consented takeover of a lost writer's live registration ended
/// without a grant, or was displaced after its grant, and was not replaced. The server may still hold the lost
/// change, and only another consented recovery publishes it. Fence 2 says that
/// the server no longer has the registration.
fn given_up(carrier: &Carrier) -> bool {
    matches!(carrier.phase, Phase::Unowned | Phase::Fenced)
        && carrier.fence != 2
        && carrier.pending.iter().any(|pending| {
            pending.operation == Operation::Ownership
                && pending.terminal
                && intent::decode_ownership(&pending.body).is_ok_and(|request| {
                    matches!(
                        request.mode,
                        OwnershipMode::Takeover {
                            state: ReceiptState::Live { .. },
                            recovery_ack: true,
                            ..
                        }
                    )
                })
        })
}

/// Refuse to begin a publication over unfinished work in the volume's mount
/// state at `area`. A cut publication would stop the recovery of that work.
/// Settles the area's directory entries first, and writes nothing else.
/// # Errors
/// [`LocalWorkRefusal`] for unfinished, damaged or foreign mount state, and an
/// I/O failure. Each names the file or folder being checked.
pub(crate) fn check_no_local_work(
    io: &mut impl OverlayIo,
    faults: &FaultControl,
    area: &Path,
    scope: &Scope,
    volume: &VolumeName,
) -> Result<(), PublicationStoreError> {
    let [ownership, writer, journal, staging] =
        ["ownership", "writer", "journal", "staging"].map(|name| area.join(name));
    match io.directory(area) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(local_work_error(area, error)),
    }
    crate::overlay_store::settle_area_at(io, faults, area)
        .map_err(|(path, error)| local_work_error(&path, error))?;
    let Some(length) = file_length(io, &ownership)? else {
        if file_length(io, &journal)?.is_some() {
            return Err(LocalWorkRefusal::Damaged.at(&ownership, "missing"));
        }
        // Without a journal, no export can be settled.
        unmerged_settled(io, area, None)?;
        let record = match file_length(io, &writer)? {
            Some(_) => Some(
                crate::overlay_store::read_writer(io, &writer)
                    .map_err(|error| local_work_error(&writer, error))?,
            ),
            None => None,
        };
        if record
            .as_ref()
            .is_some_and(|record| record.volume != *volume)
        {
            return Err(LocalWorkRefusal::Damaged.at(&writer, "written for another volume"));
        }
        // A first start can end here too.
        if crate::overlay_store::is_unused_area(io, area, record.as_ref())
            .map_err(|error| local_work_error(area, error))?
        {
            return Ok(());
        }
        let refusal = match record {
            Some(record) if record.ceiling > 0 => LocalWorkRefusal::OwnershipMissing {
                writer: record.writer,
            },
            _ => LocalWorkRefusal::Damaged,
        };
        return Err(refusal.at(&ownership, "missing"));
    };
    let record = crate::overlay_store::read_writer(io, &writer)
        .map_err(|error| local_work_error(&writer, error))?;
    let carrier = super::read_unbound_carrier(io, &ownership, length)
        .map_err(|error| local_work_error(&ownership, error))?;
    // Mount and recovery verify signatures. Check the carrier's other bindings
    // first so that damage takes precedence over a pin change.
    super::check_carrier(&carrier, &carrier.scope, volume, &record, |_, _| true)
        .map_err(|error| local_work_error(&ownership, error))?;
    let Scope {
        authority_base,
        credential_context,
        pins,
    } = scope;
    if &carrier.scope.authority_base != authority_base
        || &carrier.scope.credential_context != credential_context
    {
        return Err(LocalWorkRefusal::Damaged.at(&ownership, "written for another scope"));
    }
    if &carrier.scope.pins != pins {
        return Err(LocalWorkRefusal::OtherPins {
            recorded: Box::new(carrier.scope),
            writer: carrier.writer,
        }
        .at(&ownership, "written with other TLS pins"));
    }
    let unstaged = io
        .entries(&staging)
        .map_err(|error| local_work_error(&staging, error))?
        .is_empty();
    let mut clean = true;
    let mut journal_bytes = None;
    if file_length(io, &journal)?.is_some() {
        let bytes = crate::overlay_store::read_journal(io, &journal)
            .map_err(|error| local_work_error(&journal, error))?;
        clean = crate::overlay_store::scan_journal_clean(&bytes, &record)
            .map_err(|error| local_work_error(&journal, error))?
            .1
            && unstaged;
        journal_bytes = Some(bytes);
    } else if !unstaged {
        return Err(LocalWorkRefusal::Damaged.at(&journal, "missing beside staging files"));
    }
    // Exports that no recovery has settled are unfinished, not damaged.
    clean &= unmerged_settled(io, area, journal_bytes.as_deref())?;
    let writer = carrier.writer;
    let taking_over = taking_over(&carrier);
    // First, because a displaced carrier can also hold a live registration,
    // and only consent finishes it.
    if given_up(&carrier) && !taking_over {
        Err(LocalWorkRefusal::GivenUp { writer }
            .at(area, "a takeover of a lost writer was not finished"))
    } else if !clean || registration_owed(&carrier) || taking_over {
        Err(LocalWorkRefusal::Unfinished { writer }.at(area, "unfinished work"))
    } else {
        Ok(())
    }
}

/// Whether all exports in the area's `unmerged` folder are settled. Damaged
/// exports, and exports without a journal, are refused as damage.
fn unmerged_settled(
    io: &mut impl OverlayIo,
    area: &Path,
    journal: Option<&[u8]>,
) -> Result<bool, PublicationStoreError> {
    let folder = area.join("unmerged");
    match crate::overlay_store::check_unmerged(io, area, journal) {
        Ok(()) => Ok(true),
        Err(crate::OverlayError::Refused(
            "unmerged current disposition evidence"
            | "unmerged pair pending retirement"
            | "unmerged unresolved disposition",
        )) => Ok(false),
        Err(crate::OverlayError::Refused("unmerged custody deadline")) => Err(local_work_error(
            &folder,
            crate::OverlayError::Io(std::io::ErrorKind::TimedOut.into()),
        )),
        Err(error) => Err(local_work_error(&folder, error)),
    }
}

/// The length of a mount state file, or `None` if it is missing.
fn file_length(io: &mut impl OverlayIo, path: &Path) -> Result<Option<u64>, PublicationStoreError> {
    io.length(path)
        .map_err(|error| local_work_error(path, error))
}

/// Reports OS errors other than missing or wrong-type paths and symlink loops
/// as I/O failures. Overlay custody refusals have no OS code and report damage.
fn local_work_error(path: &Path, error: impl Into<CoordinationError>) -> PublicationStoreError {
    match error.into() {
        CoordinationError::Overlay(crate::OverlayError::Io(error))
            if error.kind() == std::io::ErrorKind::TimedOut
                || error.raw_os_error().is_some_and(|code| {
                    !matches!(
                        code,
                        libc::ENOENT | libc::ENOTDIR | libc::EISDIR | libc::ELOOP
                    )
                }) =>
        {
            PublicationStoreError {
                path: path.to_owned(),
                reason: error.to_string(),
                kind: crate::PublicationStoreErrorKind::MountStateIo,
            }
        }
        error => LocalWorkRefusal::Damaged.at(path, error),
    }
}
