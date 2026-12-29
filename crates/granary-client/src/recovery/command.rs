// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Ordered explicit recovery, settlement and bounded journal completion.

use super::refusal_reports::ReportPass;
use super::{
    PublicationHandle, PublicationOutcome, RecoveryBackoff, RecoveryError, RecoveryIntent,
    RecoveryJournal, RecoveryParts, SelectedPublication, begin_selected_publication,
    resume_store_publication,
};
use crate::{
    CoordinationError, FailureClass, FaultControl, IntentReply, IntentTransportError,
    OverlayConfig, OverlayIo, RecoveryRule, SelectedRecovery, Store, SyncRuntime,
    WritableAuthority, WritableStartError, WritableStore,
    observe::{RecoverEvent, recover},
    overlay_store::{area_path, is_unused_area, read_writer, scan_journal_condition, settle_area},
    writable_store::is_unstarted_takeover,
};
use granary_core::{
    clock::Clock,
    hash::GrainId,
    overlay_ownership::{Operation, Phase},
    rng::Rng,
    secure_random::SecureRandom,
};
use granary_store::crypto::{SigningKey, TrustedKeys, check_signatures};

/// A recovery's checked local and remote inputs. The caller holds the store
/// lock and loads its signing key through its ordinary custody checks.
#[expect(
    missing_debug_implementations,
    reason = "the command borrows private signing authority"
)]
pub struct RecoveryCommand<'a, T, P: OverlayIo> {
    /// The locked store and its overlay io, rooted at the store's own root.
    /// `None` only reports: the run reads back, reports the selection
    /// whatever the acknowledgement names, and touches no disk.
    pub local: Option<(Store, P)>,
    pub config: OverlayConfig,
    pub transport: &'a T,
    pub runtime: &'a tokio::runtime::Runtime,
    pub signer: &'a SigningKey,
    pub publisher_keys: &'a TrustedKeys,
    pub writer: [u8; 16],
    pub acknowledge_takeover: Option<[u8; 16]>,
    pub acknowledge_resend: Option<[u8; 16]>,
    /// Consent to finish other journal work without this exact refused commit.
    pub acknowledge_missing_commit: Option<[u8; 16]>,
    pub faults: FaultControl,
    pub construction_workspace_bytes: u64,
}

/// The durable ending observed by explicit recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// No local recovery action. For an unowned carrier, readback also found
    /// no Live selection and can still hide a Released row.
    NothingOwed,
    JournalFinished {
        base_seq: u64,
    },
    /// This run released the writer row without finishing a journal.
    /// `landed_seq` is the sequence of the last publication this run saw
    /// land before the release: one it sent, or a retained publication from
    /// an earlier run that it confirmed. It is `None` when no publication
    /// landed in this run.
    Released {
        landed_seq: Option<u64>,
    },
    /// Journal completion with the authority's saved admission refusal.
    #[deprecated(note = "use RecoveryCommand::run_with_refusal_reports for pending reports")]
    JournalFinishedAfterRefusal {
        base_seq: u64,
        refusals: Vec<String>,
    },
    /// Journal completion when the archived refusal report is unavailable.
    #[deprecated(note = "use RecoveryCommand::run_with_refusal_reports for pending reports")]
    JournalFinishedWithUnavailableRefusalReport {
        base_seq: u64,
        /// Refusals settled by this recovery.
        refusals: Vec<String>,
        /// The archive listing error's display text.
        reason: String,
    },
}

/// A journal stage retained by a refused namespace recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryConflictStage {
    path: Option<Vec<granary_core::manifest::Name>>,
    id: u64,
    size: u64,
    cut: Option<crate::overlay_store::CutLoss>,
    landed_publisher: Option<[u8; 32]>,
}

impl RecoveryConflictStage {
    /// Builds one row from a checked namespace-stage binding.
    #[must_use]
    pub fn new(path: Option<Vec<granary_core::manifest::Name>>, id: u64, size: u64) -> Self {
        Self {
            path,
            id,
            size,
            cut: None,
            landed_publisher: None,
        }
    }

    /// Builds the row of a file whose last write or truncate is only partly
    /// recorded, so that its staged payload must not be used. `path` names the
    /// captured file in the verified landing, if it survived there. Supply
    /// `landed_publisher` only when that trusted key verified the landed root.
    #[must_use]
    pub fn cut(
        path: Option<Vec<granary_core::manifest::Name>>,
        id: u64,
        discarded_bytes: u64,
        landed_seq: u64,
        landed_root: GrainId,
        landed_publisher: Option<[u8; 32]>,
    ) -> Self {
        Self {
            path,
            id,
            size: 0,
            cut: Some(crate::overlay_store::CutLoss {
                discarded_bytes,
                landed_seq,
                landed_root,
            }),
            landed_publisher,
        }
    }

    /// The current namespace path, or `None` after the stage was detached. For
    /// a cut file, its path in the version [`Self::landed_seq`].
    #[must_use]
    pub fn path(&self) -> Option<&[granary_core::manifest::Name]> {
        self.path.as_deref()
    }

    /// The staging file's stable journal identifier.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The payload size after the common staging header, or zero for a cut file.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The later written bytes that a cut file loses, or `None` for a file
    /// whose staged payload is whole.
    #[must_use]
    pub fn discarded_bytes(&self) -> Option<u64> {
        self.cut.map(|cut| cut.discarded_bytes)
    }

    /// The verified landing version for a cut file, or `None` for a whole stage.
    #[must_use]
    pub fn landed_seq(&self) -> Option<u64> {
        self.cut.map(|cut| cut.landed_seq)
    }

    /// The verified root of the cut file's landing.
    #[must_use]
    pub fn landed_root(&self) -> Option<GrainId> {
        self.cut.map(|cut| cut.landed_root)
    }

    /// A trusted public key that signed the verified landed root, if known.
    #[must_use]
    pub fn landed_publisher(&self) -> Option<[u8; 32]> {
        self.landed_publisher
    }
}

/// Complete original stage-table inventory for a refused namespace recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryConflictInventory {
    scope: String,
    stages: Vec<RecoveryConflictStage>,
}

impl RecoveryConflictInventory {
    /// Builds an inventory from a checked scope and complete stage table.
    #[must_use]
    pub fn new(scope: String, stages: Vec<RecoveryConflictStage>) -> Self {
        Self { scope, stages }
    }

    /// The overlay scope directory digest.
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Stages sorted by their stable journal identifier.
    #[must_use]
    pub fn stages(&self) -> &[RecoveryConflictStage] {
        &self.stages
    }

    /// Renders the complete stdout report using the selected path policy. The
    /// count of cut files is printed only if there is at least one.
    ///
    /// # Errors
    /// Returns an error if formatting the bounded report fails.
    pub fn stdout_bytes(&self, paths: crate::LogPaths) -> std::io::Result<Vec<u8>> {
        use std::io::Write as _;

        let mut bytes = Vec::new();
        writeln!(bytes, "B5-scope\t{}", self.scope)?;
        let (mut count, mut cuts) = (0_u64, 0_u64);
        for stage in &self.stages {
            let (tag, rows) = match stage.cut {
                Some(_) => ("B5-cut", &mut cuts),
                None => ("B5-stage", &mut count),
            };
            write!(bytes, "{tag}\t")?;
            write_inventory_path(&mut bytes, stage.path(), paths)?;
            write!(bytes, "\t{:016x}\t", stage.id)?;
            match stage.cut {
                Some(cut) => writeln!(bytes, "{}\t{}", cut.discarded_bytes, cut.landed_seq)?,
                None => writeln!(bytes, "{}", stage.size)?,
            }
            *rows = rows
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("inventory row count overflow"))?;
        }
        if cuts > 0 {
            writeln!(bytes, "B5-cuts\t{cuts}")?;
        }
        writeln!(bytes, "B5-stages\t{count}")?;
        Ok(bytes)
    }
}

fn write_inventory_path(
    bytes: &mut Vec<u8>,
    path: Option<&[granary_core::manifest::Name]>,
    paths: crate::LogPaths,
) -> std::io::Result<()> {
    use std::io::Write as _;

    let Some(path) = path else {
        bytes.extend_from_slice(b"<detached>");
        return Ok(());
    };
    if paths == crate::LogPaths::Redacted {
        bytes.extend_from_slice(b"<file>");
        return Ok(());
    }
    write!(
        bytes,
        "{}",
        encoded_path(path.iter().map(granary_core::manifest::Name::as_bytes))
    )
}

/// Join names with `/`, percent-encoding every byte that is not an ASCII
/// letter, a digit, `.`, `_` or `-`.
pub(crate) fn encoded_path<'a>(names: impl Iterator<Item = &'a [u8]>) -> String {
    use std::fmt::Write as _;

    let mut text = String::new();
    for (index, name) in names.enumerate() {
        if index > 0 {
            text.push('/');
        }
        for &byte in name {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-') {
                text.push(char::from(byte));
            } else {
                // Writing to a string cannot fail.
                let _ = write!(text, "%{byte:02X}");
            }
        }
    }
    text
}

/// The selected row is retained when acknowledgement is missing or names a
/// different writer. Its public identifiers let the operator inspect consent.
#[derive(Debug)]
pub enum RecoveryCommandError {
    Coordination(CoordinationError),
    Start(WritableStartError),
    Publication(RecoveryError),
    Acknowledgement {
        epoch: u64,
        generation: u64,
        root: GrainId,
        parent_seq: u64,
        /// The store has no local state for the volume, or does not exist.
        no_local_state: bool,
        /// This call's exact consent for the missing commit, still unused.
        missing_commit_consent: Option<[u8; 16]>,
    },
    /// A writer record without ownership identifies a different recovery target.
    WriterMismatch {
        path: std::path::PathBuf,
        volume: granary_core::root::VolumeName,
        writer: [u8; 16],
    },
    Conflict {
        inventory: Option<RecoveryConflictInventory>,
    },
    /// Recovery stopped at the reason recorded in the journal-blocked event.
    JournalBlocked {
        /// The event reason identifying the blocked step or failed proof.
        reason: &'static str,
    },
    /// A live fenced publication needs an exact resend after its missing data is restored.
    MissingReferenceResend {
        publication_id: [u8; 16],
        /// Whether an earlier attempt could still have landed.
        uncertain: bool,
    },
    /// The saved commit was not published and its changes are missing.
    UnpublishedCommit {
        publication_id: [u8; 16],
        /// The journal's writer if it still holds other work that could be finished.
        writer_with_other_work: Option<[u8; 16]>,
        admission_refusal: Option<Box<CoordinationError>>,
        /// This call's takeover consent for the journal's writer, still unused.
        takeover_consent: Option<[u8; 16]>,
    },
}
impl std::fmt::Display for RecoveryCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Coordination(error) => error.fmt(f),
            Self::Start(error) => error.fmt(f),
            Self::Publication(RecoveryError::RemoteIntegrity(rule)) => {
                write!(f, "RecoveryRemoteIntegrity: {rule}")
            }
            Self::Publication(RecoveryError::Journal(error))
                if error.kind == crate::PublicationStoreErrorKind::Conflict =>
            {
                f.write_str("RecoveryConflict")
            }
            Self::Publication(error) => error.fmt(f),
            Self::Acknowledgement {
                epoch,
                generation,
                root,
                parent_seq,
                ..
            } => write!(
                f,
                "IntentSelectionBinding: --acknowledge-takeover must name --writer; selected E={epoch} G={generation} root={root} parent_seq={parent_seq}"
            ),
            Self::Conflict { .. } => f.write_str("intent refused: RecoveryConflict"),
            Self::JournalBlocked { .. } => f.write_str("intent refused: RecoveryJournalBlocked"),
            Self::MissingReferenceResend {
                publication_id,
                uncertain,
            } => CoordinationError::SyncRefusal(crate::SyncRefusalKind::MissingReference {
                publication: *publication_id,
                uncertain: *uncertain,
            })
            .fmt(f),
            Self::WriterMismatch {
                path,
                volume,
                writer,
            } => {
                let mut store = String::new();
                crate::local_report::escaped_path(&mut store, path);
                write!(
                    f,
                    "RecoveryWriterMismatch: the store {store} holds a writer record for volume {} and writer {}",
                    volume.as_str(),
                    granary_core::encoding::hex(writer)
                )
            }
            Self::UnpublishedCommit {
                publication_id,
                writer_with_other_work,
                admission_refusal,
                ..
            } => {
                WritableStartError::UnpublishedCommit {
                    publication_id: *publication_id,
                    other_changes: writer_with_other_work.is_some(),
                }
                .fmt(f)?;
                if let Some(error) = admission_refusal {
                    write!(f, " ({error})")?;
                }
                Ok(())
            }
        }
    }
}
impl std::error::Error for RecoveryCommandError {}
impl RecoveryCommandError {
    /// The complete stage inventory when an engine namespace conflict produced one.
    #[must_use]
    pub fn conflict_inventory(&self) -> Option<&RecoveryConflictInventory> {
        match self {
            Self::Conflict { inventory } => inventory.as_ref(),
            _ => None,
        }
    }
}
impl From<CoordinationError> for RecoveryCommandError {
    fn from(error: CoordinationError) -> Self {
        Self::Coordination(error)
    }
}
impl From<WritableStartError> for RecoveryCommandError {
    fn from(error: WritableStartError) -> Self {
        Self::Start(error)
    }
}
impl From<RecoveryError> for RecoveryCommandError {
    fn from(error: RecoveryError) -> Self {
        match error {
            RecoveryError::Preparation(crate::PublishError::LocalObjectChanged { .. }) => {
                Self::Coordination(CoordinationError::Recovery(error))
            }
            _ => Self::Publication(error),
        }
    }
}

/// Records a journal refusal and returns the same blocking reason to the caller.
fn journal_blocked(reason: &'static str) -> RecoveryCommandError {
    recover(RecoverEvent::JournalBlocked(reason));
    RecoveryCommandError::JournalBlocked { reason }
}

pub(super) fn recovery_at_limit(error: &RecoveryCommandError) -> bool {
    match error {
        RecoveryCommandError::Coordination(error)
        | RecoveryCommandError::Start(WritableStartError::Coordination(error)) => {
            matches!(
                error,
                CoordinationError::Refused(
                    "SyncDeadline"
                        | "IntentGenerationExhausted"
                        | "IntentEpochExhausted"
                        | "SyncCommitExhausted"
                ) | CoordinationError::Overlay(
                    crate::OverlayError::NoSpace
                        | crate::OverlayError::Refused("OverlayCapacityExhausted")
                ) | CoordinationError::Recovery(RecoveryError::RemoteIntegrity(
                    "candidate sequence exhausted"
                ))
            )
        }
        RecoveryCommandError::Publication(RecoveryError::RemoteIntegrity(
            "candidate sequence exhausted",
        )) => true,
        _ => false,
    }
}

impl<
    'a,
    T: WritableAuthority + super::AuthorityTransport + crate::SyncRemote + Sync + 'static,
    P: OverlayIo + Clone + Send + Sync + 'static,
> RecoveryCommand<'a, T, P>
{
    /// Admits exact consent or refuses a missing commit before store repair or takeover.
    /// Recovery of the writer's registered root follows the ordinary recovery rules.
    fn admit_unpublished_commit(
        &self,
        store: &mut Store,
        io: &mut P,
    ) -> Result<Option<[u8; 16]>, RecoveryCommandError> {
        let scope = &self.config.scope;
        let volume = &self.config.volume;
        let missing = crate::writable_store::find_unpublished_commit(
            store,
            io,
            scope,
            volume,
            self.config.euid,
        );
        crate::writable_start::check_store_at_root(store)?;
        let Some(missing) = missing? else {
            return Ok(None);
        };
        let record = missing.record;
        let writer_with_other_work = missing.writer_with_other_work;
        if record.frozen.writer_identity == self.writer {
            let reply = self.readback(scope, volume, None)?;
            let (_, selected) = SelectedRecovery::readback_selection(
                scope.clone(),
                volume.clone(),
                self.writer,
                &reply,
                |doc, prefix| check_signatures(doc, prefix, self.publisher_keys).is_ok(),
            )?;
            crate::writable_start::check_store_at_root(store)?;
            if selected.is_some_and(|selected| selected.root_bytes() == record.frozen.initial_root)
            {
                return Ok(None);
            }
        }
        let publication_id = record.publication_id;
        if writer_with_other_work.is_some()
            && self.acknowledge_missing_commit == Some(publication_id)
        {
            return Ok(Some(publication_id));
        }
        recover(RecoverEvent::JournalBlocked("unpublished-commit-missing"));
        Err(RecoveryCommandError::UnpublishedCommit {
            publication_id,
            writer_with_other_work,
            admission_refusal: None,
            takeover_consent: self
                .acknowledge_takeover
                .filter(|writer| *writer == self.writer && Some(*writer) == writer_with_other_work),
        })
    }

    /// Run recovery, then deliver outstanding local refusal reports under a
    /// new store lock if the store passed admission. The sink returns the
    /// fully accepted prefix and an optional delivery failure.
    pub fn run_with_refusal_reports<C>(
        self,
        clock: &std::sync::Arc<C>,
        landing_key: SigningKey,
        secure: &mut (impl SecureRandom + Send),
        rng: impl Rng + Send,
        sink: impl FnOnce(
            &[granary_core::overlay_ownership::RefusalReport],
            super::RefusalReportDeliveryLock,
        ) -> (usize, Option<&'static str>),
    ) -> (
        Result<RecoveryOutcome, RecoveryCommandError>,
        Option<&'static str>,
    )
    where
        C: Clock + Send + Sync + 'static,
    {
        let mut reports = None;
        let outcome = self.run_inner(clock, landing_key, secure, rng, Some(&mut reports));
        let pending = reports.and_then(|reports| reports.run(sink));
        (outcome, pending)
    }

    /// Check the store scope, then scan the journal and settle retained requests.
    /// An unowned, unfenced carrier with no pending request or local work owed
    /// checks the authenticated cursor and uses any Live row as the selection.
    /// With no Live row it returns `NothingOwed`. A changed selection stops
    /// the invocation before another readback or takeover.
    /// # Errors
    /// Store scope or writer mismatch, missing or mismatched acknowledgement,
    /// ownership or journal refusal, remote-integrity failure, conflict, stale
    /// history or unresolved publication.
    pub fn run<C>(
        self,
        clock: &std::sync::Arc<C>,
        landing_key: SigningKey,
        secure: &mut (impl SecureRandom + Send),
        rng: impl Rng + Send,
    ) -> Result<RecoveryOutcome, RecoveryCommandError>
    where
        C: Clock + Send + Sync + 'static,
    {
        self.run_inner(clock, landing_key, secure, rng, None)
    }

    /// Settles the local journal before comparing it with saved progress.
    fn admit_local_area(
        &self,
        store: &mut Store,
        io: &mut P,
        area: &std::path::Path,
        reports: Option<&mut Option<ReportPass<'a, P>>>,
    ) -> Result<(), RecoveryCommandError> {
        // Store scope admission already checked discard claims under this lock.
        let settled = settle_area(io, &self.faults, area).map_err(CoordinationError::from);
        if settled.is_ok() {
            crate::writable_start::admit_saved_progress(
                store,
                io,
                &self.config.scope,
                &self.config.volume,
                self.config.euid,
            )
            .map_err(|error| match error {
                WritableStartError::Coordination(error) => {
                    RecoveryCommandError::Coordination(error)
                }
                error => RecoveryCommandError::Start(error),
            })?;
        }
        if let Some(reports) = reports {
            *reports = Some(ReportPass {
                binding: store.refusal_report_binding(),
                io: io.clone(),
                config: self.config.clone(),
                writer: self.writer,
                faults: self.faults.clone(),
                keys: self.publisher_keys,
            });
        }
        // A failed barrier stops primary recovery. The report pass takes a
        // new lock and must settle and admit the evidence independently.
        Ok(settled?)
    }

    /// Runs recovery and prepares the report pass after checking the store scope.
    #[expect(
        clippy::too_many_lines,
        reason = "one ordered flow keeps journal scan, consent, grant, classification, publication and release visible"
    )]
    fn run_inner<C>(
        mut self,
        clock: &std::sync::Arc<C>,
        landing_key: SigningKey,
        secure: &mut (impl SecureRandom + Send),
        rng: impl Rng + Send,
        reports: Option<&mut Option<ReportPass<'a, P>>>,
    ) -> Result<RecoveryOutcome, RecoveryCommandError>
    where
        C: Clock + Send + Sync + 'static,
    {
        let scope = self.config.scope.clone();
        let scope_digest = scope
            .digest()
            .map_err(|_| CoordinationError::Refused("IntentScope"))?;
        let volume = self.config.volume.clone();
        let mut delay = RecoveryBackoff { rng };
        let Some((mut store, mut io)) = self.local.take() else {
            return Err(unacknowledged(&self.select(&scope, &volume)?, true, None));
        };
        // The steps below follow the path, which must still name this store.
        crate::writable_start::check_store_at_root(&store)?;
        crate::writable_start::check_store_scope(&store, &mut io, &scope, &volume)?;
        let hint = crate::overlay_store::upload_progress::file_name(&scope_digest, &volume);
        crate::overlay_store::upload_progress::remove_temporary(
            &mut io,
            store.publication_root(),
            &hint,
        );
        let area = area_path(store.publication_root(), &scope, &volume)
            .map_err(CoordinationError::from)?;
        let acknowledged_missing_commit = self.admit_unpublished_commit(&mut store, &mut io)?;
        self.admit_local_area(&mut store, &mut io, &area, reports)?;
        let journal = scan_journal_condition(&mut io, &area).map_err(CoordinationError::from)?;
        let writer_with_other_work = journal
            .as_ref()
            .and_then(|(scan, unchanged)| (!unchanged).then_some(scan.header.writer));
        let deadline = crate::TokioSyncRuntime
            .now()
            .checked_add(crate::sync::DEFAULT_SHUTDOWN_BOUND)
            .ok_or(CoordinationError::Refused("SyncDeadline"))?;
        // A Release is driven under `release_deadline`: the entry deadline
        // wherever that budget is still the one being shared, or `None` for
        // the Release that follows the no-journal publication, which takes
        // its own resolution bound from `drive_inner`.
        let prologue = |store: &mut WritableStore<P>,
                        rng: &mut _,
                        enclosing,
                        release_deadline: Option<tokio::time::Instant>| {
            let result = crate::writable_start::settle_recovery(
                store,
                clock.as_ref(),
                |store, request, landed| {
                    crate::writable_start::drive_inner(
                        store,
                        self.transport,
                        self.runtime,
                        &scope,
                        request,
                        self.publisher_keys,
                        clock.as_ref(),
                        rng,
                        landed,
                        if request.operation() == Operation::Release {
                            release_deadline
                        } else {
                            enclosing
                        },
                    )
                },
            );
            match &result {
                Err(WritableStartError::Coordination(CoordinationError::Refused(
                    "IntentSelectionChanged",
                ))) => recover(RecoverEvent::SelectionChanged("intent-changed")),
                Err(WritableStartError::Coordination(CoordinationError::Fenced {
                    recorded_generation,
                })) => {
                    recover(RecoverEvent::SelectionChanged(
                        if recorded_generation.is_some() {
                            "intent-superseded"
                        } else {
                            "intent-absent"
                        },
                    ));
                    return Err(WritableStartError::from(CoordinationError::Refused(
                        "IntentSelectionChanged",
                    ))
                    .into());
                }
                _ => (),
            }
            result.map_err(|error| match error {
                WritableStartError::Coordination(CoordinationError::Overlay(
                    crate::OverlayError::SelectedProof(detail),
                )) => journal_blocked(detail.reason()),
                error => error.into(),
            })
        };
        let fenced = crate::overlay_store::landed_commits(&mut io, &area)
            .map_err(CoordinationError::from)?
            .open
            .iter()
            .any(|boundary| boundary.fenced);
        let overlay_io = io.clone();
        let existing = io
            .length(&area.join("ownership"))
            .map_err(CoordinationError::from)?
            .is_some();
        let verifies = |doc: &granary_core::root::RootDoc, prefix: &[u8]| {
            check_signatures(doc, prefix, self.publisher_keys).is_ok()
        };
        let root = store.publication_root().to_owned();
        let replaced = |error| -> RecoveryCommandError {
            crate::writable_start::name_replaced_store(error, &root)
        };
        let mut store = if existing {
            WritableStore::new_with_cap_retry(
                store,
                self.config.clone(),
                io,
                secure,
                self.faults.clone(),
                verifies,
                crate::local_report::CapRetry::Recover,
            )
            .map_err(replaced)?
        } else {
            let path = area.join("writer");
            let writer = io
                .length(&path)
                .map_err(CoordinationError::from)?
                .map(|_| read_writer(&mut io, &path))
                .transpose()
                .map_err(CoordinationError::from)?;
            if let Some(writer) = &writer
                && (writer.volume != volume || writer.writer != self.writer)
            {
                crate::writable_start::check_store_at_root(&store)?;
                return Err(RecoveryCommandError::WriterMismatch {
                    path: root,
                    volume: writer.volume.clone(),
                    writer: writer.writer,
                });
            }
            if acknowledged_missing_commit.is_some() {
                // Adoption requires the journal to be absent. Omission consent requires it.
                crate::writable_start::check_store_at_root(&store)?;
                return Err(CoordinationError::Refused("IntentAdoptionBesideEvidence").into());
            }
            let selection = self.select(&scope, &volume)?;
            if self.acknowledge_takeover != Some(self.writer) {
                let unused = is_unused_area(&mut io, &area, writer.as_ref());
                // The search follows the path, which must still name this store.
                crate::writable_start::check_store_at_root(&store)?;
                return Err(unacknowledged(
                    &selection,
                    unused.map_err(CoordinationError::from)?,
                    None,
                ));
            }
            let acknowledged = selection.acknowledge_takeover(
                self.acknowledge_takeover
                    .ok_or(CoordinationError::Refused("IntentSelectionBinding"))?,
            )?;
            let mut store = WritableStore::adopt_selected(
                store,
                self.config.clone(),
                io,
                secure,
                self.faults.clone(),
                acknowledged,
            )
            .map_err(replaced)?;
            store.begin_selected_attempt(clock.as_ref())?;
            store
        };
        store.construction_workspace_bytes = self.construction_workspace_bytes;
        if store.writer_uuid() != self.writer {
            return Err(CoordinationError::Refused("IntentSelectionBinding").into());
        }
        store.acknowledged_missing_commit = acknowledged_missing_commit;
        // A Release this run completes, even one a previous run left
        // pending, is work done: the early returns below report it as
        // `Released` rather than `NothingOwed`.
        let released_at_entry = store.carrier_released();
        let nothing_left = |store: &WritableStore<P>| {
            if !released_at_entry && store.carrier_released() {
                RecoveryOutcome::Released { landed_seq: None }
            } else {
                RecoveryOutcome::NothingOwed
            }
        };
        store.remove_interrupted_journal_temporary()?;
        super::preflight_residual(
            &mut store,
            self.transport,
            self.publisher_keys,
            self.runtime,
            || Ok(deadline),
        )?;
        if existing
            && store.snapshot().phase == Phase::Handshake
            && store
                .snapshot()
                .pending
                .iter()
                .any(|pending| !pending.terminal && is_unstarted_takeover(pending))
        {
            store.begin_selected_attempt(clock.as_ref())?;
        }
        prologue(
            &mut store,
            &mut delay.rng,
            journal.is_some().then_some(deadline),
            Some(deadline),
        )?;
        if store.snapshot().phase != Phase::Fenced {
            for capture in store.reopened_captures()? {
                store.fail_reopened_capture(&capture)?;
            }
        }
        let selection = if store.snapshot().phase == Phase::Unowned
            && store.snapshot().fence == 0
            && store
                .snapshot()
                .pending
                .iter()
                .all(|pending| pending.terminal)
            && store.owes_nothing()
        {
            let reply = self.readback(&scope, &volume, Some(deadline))?;
            let (cursor, selection) = SelectedRecovery::readback_selection(
                scope.clone(),
                volume.clone(),
                self.writer,
                &reply,
                verifies,
            )?;
            store.check_acquisition_cursor(cursor)?;
            let Some(selection) = selection else {
                return Ok(nothing_left(&store));
            };
            if self.acknowledge_takeover != Some(self.writer) {
                return Err(unacknowledged(
                    &selection,
                    false,
                    acknowledged_missing_commit,
                ));
            }
            Some(selection)
        } else if matches!(
            store.recovery_rule()?,
            RecoveryRule::OwnershipLost | RecoveryRule::LandedUnowned
        ) && matches!(store.snapshot().phase, Phase::Unowned | Phase::Fenced)
            && (self.acknowledge_takeover == Some(self.writer)
                || acknowledged_missing_commit.is_some())
        {
            let selection = self
                .select_before(&scope, &volume, Some(deadline))
                .inspect_err(|error| {
                    if matches!(
                        error,
                        RecoveryCommandError::Coordination(CoordinationError::Refused(
                            "IntentSelectedWriterMissing"
                        ))
                    ) {
                        recover(RecoverEvent::SelectionChanged("none"));
                    }
                })?;
            if self.acknowledge_takeover != Some(self.writer) {
                return Err(unacknowledged(
                    &selection,
                    false,
                    acknowledged_missing_commit,
                ));
            }
            Some(selection)
        } else {
            None
        };
        let reselected = selection.is_some();
        if let Some(selection) = selection {
            crate::writable_start::check_deadline(Some(deadline))?;
            let selection = if store.has_unresolved_ordinary_registration() {
                selection.bind_ordinary(&store, verifies)?
            } else {
                selection
            };
            store.reselect(selection.acknowledge_takeover(self.writer)?, clock.as_ref())?;
            prologue(
                &mut store,
                &mut delay.rng,
                journal.is_some().then_some(deadline),
                Some(deadline),
            )?;
        }
        let mut already_released = store.recovery_released();
        let mut rule = store.recovery_rule()?;
        let boundary = matches!(
            rule,
            RecoveryRule::BoundaryArchived | RecoveryRule::BoundaryUnrecorded
        ) || (rule == RecoveryRule::BoundaryRecorded && fenced);
        let landing = matches!(
            rule,
            RecoveryRule::BoundaryComplete
                | RecoveryRule::LandedUnrefreshed
                | RecoveryRule::LandedRefreshed
        );
        let retained = rule == RecoveryRule::BoundaryRecorded && !fenced;
        if !boundary && !landing && !retained {
            rule.admitted()?;
        }
        if rule == RecoveryRule::Nothing {
            return Ok(nothing_left(&store));
        }
        if existing
            && !reselected
            && matches!(
                store.snapshot().phase,
                Phase::OwnedStart | Phase::Serving | Phase::Releasing
            )
        {
            #[cfg(test)]
            self.runtime.block_on(async {
                crate::TokioSyncRuntime
                    .sleep(super::FINISH_DELAYS.get().0)
                    .await;
            });
            if store.has_unresolved_ordinary_registration()
                || (store.landed_replay()?.is_some() && store.selection_may_need_proof()?)
            {
                let reply = self.readback(&scope, &volume, Some(deadline))?;
                let (_, selection) = SelectedRecovery::readback_selection(
                    scope.clone(),
                    volume.clone(),
                    self.writer,
                    &reply,
                    verifies,
                )?;
                let current = granary_core::intent::decode_receipt(&store.snapshot().current)
                    .map_err(|_| CoordinationError::Refused("IntentSnapshotMissing"))?;
                if selection
                    .as_ref()
                    .is_none_or(|selection| selection.selected_receipt().epoch > current.epoch)
                {
                    // Judge the old conditional takeover before acknowledged
                    // reselect can replace a still-owned local carrier. A
                    // hidden Released or absent row also needs authority judgment.
                    store.prepare_succession(clock.as_ref())?;
                } else {
                    let selection = selection
                        .ok_or(CoordinationError::Refused("IntentSelectedWriterMissing"))?;
                    let row = granary_core::intent::ReadbackRow {
                        writer: self.writer,
                        epoch: selection.selected_receipt().epoch,
                        generation: selection.selected_receipt().generation,
                        root: selection.root_bytes(),
                    };
                    store.prepare_succession_from_row(&row, clock.as_ref(), verifies)?;
                }
            } else {
                store.prepare_succession(clock.as_ref())?;
            }
            prologue(
                &mut store,
                &mut delay.rng,
                journal.is_some().then_some(deadline),
                Some(deadline),
            )?;
            already_released = store.recovery_released();
            if !boundary && !landing && !retained {
                rule = store.recovery_rule()?;
                rule.admitted()?;
                if rule == RecoveryRule::Nothing {
                    return Ok(nothing_left(&store));
                }
            }
        }
        let resume_retained =
            rule == RecoveryRule::ResumeRecovery && acknowledged_missing_commit.is_none();
        let deferred_terminal = resume_retained && store.has_unanswered_selected_prefix();
        if resume_retained && !deferred_terminal && store.reconcile_terminal_publication()? {
            rule = store.recovery_rule()?;
            rule.admitted()?;
            if rule == RecoveryRule::Nothing {
                return Ok(nothing_left(&store));
            }
        }
        let reason = std::cell::Cell::new("replay");
        // The landing below uses this classifier only without an unanswered cut.
        let prove_selection = |store: &mut WritableStore<P>, covered: bool| {
            self.runtime.block_on(async {
                tokio::time::timeout_at(deadline, async {
                    let selection =
                        RecoveryJournal::new(store, self.transport, self.publisher_keys)
                            .selected_relation(super::SelectionProof::Manifest)
                            .await
                            .map_err(|error| match error {
                                RecoveryError::Invalid(_) => {
                                    CoordinationError::Refused("WritableRecoveryRequired").into()
                                }
                                error => RecoveryCommandError::from(error),
                            })?;
                    match selection.relation {
                        crate::HeadRelation::Subsumed { .. } => (),
                        crate::HeadRelation::NeedsRebase { .. } if covered => (),
                        crate::HeadRelation::Corrupt => {
                            return Err(
                                RecoveryError::RemoteIntegrity("prepared root ancestry").into()
                            );
                        }
                        _ => {
                            reason.set("selected-root-not-proved-published");
                            return Err(
                                CoordinationError::Refused("WritableRecoveryRequired").into()
                            );
                        }
                    }
                    Ok::<(), RecoveryCommandError>(())
                })
                .await
                .map_err(|_| CoordinationError::Refused("SyncDeadline"))?
            })?;
            Ok::<(), RecoveryCommandError>(())
        };
        let action = |mut action_rule,
                      store: &mut WritableStore<P>,
                      secure: &mut (dyn SecureRandom + Send),
                      delay: &mut (dyn super::RecoveryDelay + Send)| {
            let mut landed_seq = None;
            loop {
                if !boundary && !landing && !retained && action_rule != RecoveryRule::DirtyJournal {
                    let bytes = store.snapshot().root.clone();
                    match action_rule {
                        RecoveryRule::ResumeRecovery => {
                            let record = store
                                .publication_transaction(|journal| {
                                    journal.observe(&scope, &volume)
                                })?
                                .ok_or(CoordinationError::Refused("RecoveryPublicationMissing"))?;
                            let handle = PublicationHandle {
                                scope: scope.clone(),
                                volume: volume.clone(),
                                publication_id: record.publication_id,
                            };
                            let resumed = crate::writable_start::run_before(
                                self.runtime,
                                journal.is_some().then_some(deadline),
                                resume_store_publication(
                                    RecoveryParts {
                                        transport: self.transport,
                                        journal: &mut RecoveryJournal::new(
                                            store,
                                            self.transport,
                                            self.publisher_keys,
                                        ),
                                        publisher_keys: self.publisher_keys,
                                        signer: self.signer,
                                        secure,
                                        clock: clock.as_ref(),
                                        delay,
                                    },
                                    &handle,
                                    RecoveryIntent::ExplicitRecovery,
                                    self.writer,
                                    None,
                                    None,
                                ),
                            )?;
                            if let Ok(result) = &resumed
                                && result.lost_object.is_some()
                            {
                                return Err(result.unresolved_error().into());
                            }
                            // A failed merge can leave a proved refusal live.
                            // The retained record still has to prove non-landing.
                            let left_out = match &resumed {
                                Ok(result) => {
                                    !matches!(result.outcome, PublicationOutcome::Landed(_))
                                }
                                Err(error) => matches!(
                                    error,
                                    RecoveryError::Journal(crate::PublicationStoreError {
                                        kind: crate::PublicationStoreErrorKind::Conflict
                                            | crate::PublicationStoreErrorKind::PathLimit,
                                        ..
                                    })
                                ),
                            };
                            if left_out
                                && let Some(publication_id) = store.find_unpublished_commit_id()?
                            {
                                recover(RecoverEvent::JournalBlocked("unpublished-commit-missing"));
                                return Err(RecoveryCommandError::UnpublishedCommit {
                                    publication_id,
                                    writer_with_other_work,
                                    takeover_consent: self.acknowledge_takeover.filter(|writer| {
                                        existing
                                            && !reselected
                                            && *writer == self.writer
                                            && Some(*writer) == writer_with_other_work
                                    }),
                                    admission_refusal: resumed
                                        .as_ref()
                                        .ok()
                                        .and_then(super::PublicationResult::admission_error)
                                        .map(Box::new),
                                });
                            }
                            let result = resumed?;
                            if let Some(error) = result.admission_error() {
                                return Err(error.into());
                            }
                            let PublicationOutcome::Landed(done) = result.outcome else {
                                return Err(result.unresolved_error().into());
                            };
                            recover(RecoverEvent::Landed(done.seq));
                            landed_seq = Some(done.seq);
                        }
                        RecoveryRule::Classify => {
                            let result = crate::writable_start::run_before(
                                self.runtime,
                                journal.is_some().then_some(deadline),
                                begin_selected_publication(
                                    RecoveryParts {
                                        transport: self.transport,
                                        journal: &mut RecoveryJournal::new(
                                            store,
                                            self.transport,
                                            self.publisher_keys,
                                        ),
                                        publisher_keys: self.publisher_keys,
                                        signer: self.signer,
                                        secure,
                                        clock: clock.as_ref(),
                                        delay,
                                    },
                                    scope.clone(),
                                    volume.clone(),
                                    self.writer,
                                    bytes,
                                ),
                            )??;
                            match result {
                                SelectedPublication::Stale => {
                                    return Err(CoordinationError::Refused("RecoveryStale").into());
                                }
                                SelectedPublication::Driven(result)
                                    if !matches!(result.outcome, PublicationOutcome::Landed(_)) =>
                                {
                                    if result.lost_object.is_none()
                                        && let Some(error) = result.admission_error()
                                    {
                                        return Err(error.into());
                                    }
                                    return Err(result.unresolved_error().into());
                                }
                                SelectedPublication::Driven(result) => {
                                    if let PublicationOutcome::Landed(done) = result.outcome {
                                        landed_seq = Some(done.seq);
                                    }
                                }
                                SelectedPublication::Subsumed { .. } => (),
                            }
                        }
                        RecoveryRule::Release => (),
                        _ => {
                            return Err(
                                CoordinationError::Refused("WritableRecoveryRequired").into()
                            );
                        }
                    }
                }
                if action_rule != RecoveryRule::ResumeRecovery {
                    break;
                }
                action_rule = store.recovery_rule()?;
                action_rule.admitted()?;
                if !matches!(
                    action_rule,
                    RecoveryRule::Classify | RecoveryRule::DirtyJournal | RecoveryRule::Release
                ) {
                    return Err(CoordinationError::Refused("WritableRecoveryRequired").into());
                }
            }
            Ok::<Option<u64>, RecoveryCommandError>(landed_seq)
        };
        if journal.is_some() {
            store.close_mutations();
            let conflict = std::cell::Cell::new(false);
            let conflict_inventory = std::cell::RefCell::new(None);
            let conflict_reported = std::cell::Cell::new(false);
            let finished = (|mut store: WritableStore<P>| {
                store.check_clean_selected_history().map_err(|error| {
                    reason.set(error.reason());
                    CoordinationError::Refused("WritableRecoveryRequired")
                })?;
                if !already_released {
                    store.check_recovery_owner()?;
                }
                crate::writable_start::check_deadline(Some(deadline))?;
                let (scan, _) = journal
                    .as_ref()
                    .ok_or(CoordinationError::Refused("SyncCommitRecoveryRequired"))?;
                let (view, entries) = self.runtime.block_on(async {
                    tokio::time::timeout_at(
                        deadline,
                        RecoveryJournal::new(&mut store, self.transport, self.publisher_keys)
                            .load_boundary_view(scan.header),
                    )
                    .await
                    .map_err(|_| CoordinationError::Refused("SyncDeadline"))?
                })?;
                crate::writable_start::check_deadline(Some(deadline))?;
                crate::writable_start::shared_finish::replay_boundary(
                    &mut store,
                    scan.header,
                    (view, entries),
                    overlay_io,
                    (self.transport, self.runtime, self.publisher_keys, deadline),
                    |detail| reason.set(detail),
                )
                .map_err(|error| -> RecoveryCommandError {
                    let WritableStartError::Coordination(error) = error else {
                        return error.into();
                    };
                    if matches!(
                        error,
                        CoordinationError::Recovery(RecoveryError::RemoteIntegrity(_))
                    ) {
                        reason.set("selected-root-damaged");
                    }
                    error.into()
                })?;
                reason.set("publication");
                let selected_evidence = store.has_unanswered_selected_prefix();
                let local_proof = store.verify_local_selected();
                // A pending repair has no reserved replacement to resend.
                let acknowledge_resend = if let Some(id) = self.acknowledge_resend
                    && !store
                        .publication_read_transaction(|journal| journal.observe(&scope, &volume))?
                        .as_ref()
                        .is_some_and(|record| {
                            record.publication_id == id && super::reference_repair_pending(record)
                        }) {
                    Some(id)
                } else {
                    None
                };
                let reference_repair = super::ReferenceRepairBudget::new(acknowledge_resend);

                let action_rule = if deferred_terminal
                    && (!selected_evidence || local_proof.is_ok())
                    && store.reconcile_terminal_publication()?
                {
                    store.recovery_rule()?.admitted()?
                } else {
                    rule
                };
                if !selected_evidence
                    && action_rule != RecoveryRule::Nothing
                    && !(action_rule == RecoveryRule::ResumeRecovery
                        && acknowledged_missing_commit.is_some())
                {
                    action(action_rule, &mut store, secure, &mut delay)?;
                }
                crate::writable_start::check_deadline(Some(deadline))?;
                if (boundary || retained)
                    && (!selected_evidence || fenced || acknowledge_resend.is_some())
                {
                    if selected_evidence && local_proof.is_err() {
                        let published =
                            crate::writable_start::shared_finish::selected_is_published(
                                &mut store,
                                self.transport,
                                self.runtime,
                                self.publisher_keys,
                                deadline,
                            )
                            .inspect_err(|error| {
                                if matches!(
                                    error,
                                    WritableStartError::Coordination(CoordinationError::Recovery(
                                        RecoveryError::RemoteIntegrity(_)
                                    ))
                                ) {
                                    reason.set("selected-root-damaged");
                                }
                            })?;
                        if !published {
                            reason.set("selected-root-not-proved-published");
                            return Err(
                                CoordinationError::Refused("WritableRecoveryRequired").into()
                            );
                        }
                    }
                    reason.set("publication");
                    let repair_proved =
                        local_proof.is_ok() || !store.has_selected_ordinary_recovery_evidence();
                    let reported = self.runtime.block_on(async {
                        tokio::time::timeout_at(
                            deadline,
                            super::settlement::settle_recovery_boundary_with_conflicts(
                                &mut store,
                                self.transport,
                                self.publisher_keys,
                                acknowledge_resend,
                                Some(secure),
                                repair_proved.then_some(&reference_repair),
                            ),
                        )
                        .await
                        .map_err(|_| CoordinationError::Refused("SyncDeadline"))?
                    });
                    let reported = reported.map_err(|error| match error {
                        RecoveryCommandError::Coordination(CoordinationError::SyncRefusal(
                            crate::SyncRefusalKind::MissingReference {
                                publication,
                                uncertain,
                            },
                        )) if fenced => RecoveryCommandError::MissingReferenceResend {
                            publication_id: publication,
                            uncertain,
                        },
                        other => other,
                    })?;
                    conflict_reported.set(reported);
                    crate::writable_start::check_deadline(Some(deadline))?;
                }
                let landing_rule = store.recovery_rule()?;
                let landing = if matches!(
                    landing_rule,
                    RecoveryRule::BoundaryComplete
                        | RecoveryRule::LandedUnrefreshed
                        | RecoveryRule::LandedRefreshed
                ) {
                    reason.set("publication");
                    crate::writable_start::check_deadline(Some(deadline))?;
                    let commits = store.recovery_commits()?;
                    let covered = match commits
                        .iter()
                        .find(|commit| matches!(commit, crate::RecoveryCommit::Boundary { .. }))
                    {
                        Some(crate::RecoveryCommit::Boundary {
                            through_seq,
                            selection: crate::BoundarySelection::Tree,
                            ..
                        }) => Some(*through_seq),
                        _ => None,
                    };
                    // A whole-tree capture after our own registration carries
                    // that selection, including subsequent overwrites/deletions.
                    let covered = store.selection_registration()?.is_some_and(|registered| {
                        covered.is_some_and(|through| registered < through)
                    });
                    if !selected_evidence {
                        prove_selection(&mut store, covered)?;
                    }
                    Some(self.runtime.block_on(async {
                        tokio::time::timeout_at(
                            deadline,
                            super::landing::prepare(
                                &mut store,
                                self.transport,
                                self.publisher_keys,
                            ),
                        )
                        .await
                        .map_err(|_| CoordinationError::Refused("SyncDeadline"))?
                    })?)
                } else {
                    None
                };
                crate::writable_start::check_deadline(Some(deadline))?;
                #[cfg(test)]
                self.runtime.block_on(async {
                    crate::TokioSyncRuntime
                        .sleep(super::FINISH_DELAYS.get().1)
                        .await;
                });
                crate::writable_start::check_deadline(Some(deadline))?;
                reason.set("obligations");
                let metrics = crate::ClientMetrics::new(secure);
                // A landing below the head can be authenticated through its
                // hash link. Cat at that sequence verifies signatures directly.
                // Select one of the trusted keys that actually signed it.
                let landed_publisher = landing.as_deref().and_then(|bytes| {
                    let doc = granary_core::root::decode_root(bytes).ok()?;
                    check_signatures(&doc, bytes, self.publisher_keys).ok()?;
                    let key = doc
                        .sigs
                        .iter()
                        .find_map(|slot| self.publisher_keys.public_for(&slot.key_id))?;
                    Some((GrainId::of(bytes), *key))
                });
                let pending_landing_base = landing.as_ref().and_then(|_| store.shutdown_base());
                let (finished_store, publication_proved) =
                    crate::writable_start::shared_finish::finish_bound_store(
                        crate::writable_start::shared_finish::FinishInputs {
                            remote: std::sync::Arc::new(self.transport.read_facade()),
                            runtime: self.runtime,
                            key: self.signer,
                            spare: landing_key,
                            clock: clock.clone(),
                            metrics,
                            view_mode: crate::ViewMode::default(),
                            deadline,
                            send_budget: None,
                            landing,
                            after_landing: || recover(RecoverEvent::FenceSettled("landed")),
                            may_publish: !already_released,
                            reference_repair,
                            selection_transport: Some(self.transport),
                            local_proof,
                            keys: self.publisher_keys.clone(),
                            refuse: |error, _| WritableStartError::Coordination(error),
                        },
                        store,
                        secure,
                        &mut delay.rng,
                        |outcome, store, proved_conflict, blocked| {
                            reason.set(blocked);
                            conflict.set(proved_conflict);
                            let landed_collision = pending_landing_base
                                .is_some_and(|base| store.shutdown_base() == Some(base));
                            if proved_conflict && landed_collision {
                                *conflict_inventory.borrow_mut() =
                                    store.recovery_stages().map(|stages| {
                                        RecoveryConflictInventory::new(
                                            scope_digest.clone(),
                                            stages
                                                .into_iter()
                                                .map(|stage| match stage.cut {
                                                    Some(cut) => RecoveryConflictStage::cut(
                                                        stage.path,
                                                        stage.id,
                                                        cut.discarded_bytes,
                                                        cut.landed_seq,
                                                        cut.landed_root,
                                                        landed_publisher
                                                            .filter(|(root, _)| {
                                                                *root == cut.landed_root
                                                            })
                                                            .map(|(_, key)| key),
                                                    ),
                                                    None => RecoveryConflictStage::new(
                                                        stage.path, stage.id, stage.size,
                                                    ),
                                                })
                                                .collect(),
                                        )
                                    });
                            }
                            if outcome
                                == crate::sync::Outcome::Incomplete(crate::sync::Cause::Deadline)
                            {
                                reason.set("limit");
                            }
                        },
                        || Ok(()),
                    )
                    .map_err(|error| match error {
                        WritableStartError::Coordination(CoordinationError::Recovery(
                            error @ RecoveryError::Journal(crate::PublicationStoreError {
                                kind: crate::PublicationStoreErrorKind::Conflict,
                                ..
                            }),
                        )) => {
                            conflict.set(true);
                            RecoveryCommandError::Publication(error)
                        }
                        WritableStartError::Coordination(error) => {
                            RecoveryCommandError::Coordination(error)
                        }
                        error => RecoveryCommandError::Start(error),
                    })?;
                store = finished_store;
                crate::writable_start::check_deadline(Some(deadline))?;
                store
                    .check_recovery_finished(publication_proved)
                    .map_err(|(why, error)| {
                        reason.set(why);
                        error
                    })?;
                reason.set("release");
                if !already_released {
                    #[cfg(test)]
                    self.runtime.block_on(async {
                        crate::TokioSyncRuntime
                            .sleep(super::FINISH_DELAYS.get().2)
                            .await;
                    });
                    crate::writable_start::check_deadline(Some(deadline))?;
                    crate::overlay_store::point(&self.faults, "recover.release", "before", 0)
                        .map_err(CoordinationError::from)?;
                    let remaining =
                        deadline.saturating_duration_since(crate::TokioSyncRuntime.now());
                    store.prepare_recovery_release(clock.as_ref(), remaining)?;
                    crate::overlay_store::point(&self.faults, "recover.release", "prepared", 0)
                        .map_err(CoordinationError::from)?;
                    prologue(&mut store, &mut delay.rng, Some(deadline), Some(deadline))?;
                    crate::overlay_store::point(&self.faults, "recover.release", "confirmed", 0)
                        .map_err(CoordinationError::from)?;
                    crate::writable_start::check_deadline(Some(deadline))?;
                }
                if !store.recovery_released() {
                    return Err(journal_blocked("release"));
                }
                let base_seq =
                    store
                        .check_recovery_finished(publication_proved)
                        .map_err(|(why, error)| {
                            reason.set(why);
                            error
                        })?;
                recover(RecoverEvent::JournalFinished(base_seq));
                Ok(RecoveryOutcome::JournalFinished { base_seq })
            })(store);
            return finished.map_err(|error: RecoveryCommandError| {
                if matches!(
                    error,
                    RecoveryCommandError::JournalBlocked { .. }
                        | RecoveryCommandError::UnpublishedCommit { .. }
                ) {
                    // The check that identified this reason has already reported it.
                    return error;
                }
                let at_limit = recovery_at_limit(&error);
                if at_limit || reason.get() == "limit" {
                    reason.set("limit");
                }
                recover(RecoverEvent::JournalBlocked(reason.get()));
                if conflict.get() {
                    if !conflict_reported.get() {
                        recover(RecoverEvent::Conflict);
                    }
                    RecoveryCommandError::Conflict {
                        inventory: conflict_inventory.into_inner(),
                    }
                } else if matches!(
                    &error,
                    RecoveryCommandError::Coordination(CoordinationError::Refused(
                        "WritableRecoveryRequired"
                    )) | RecoveryCommandError::Start(
                        WritableStartError::Coordination(CoordinationError::Refused(
                            "WritableRecoveryRequired"
                        )) | WritableStartError::Refused("WritableRecoveryRequired", _)
                    )
                ) {
                    RecoveryCommandError::JournalBlocked {
                        reason: reason.get(),
                    }
                } else {
                    error
                }
            });
        }
        store
            .check_clean_selected_history()
            .map_err(|error| journal_blocked(error.reason()))?;
        let landed_seq = action(rule, &mut store, secure, &mut delay)?;
        // The publication above runs without a deadline and may outlast the
        // entry deadline. The Release it owes is prepared with a full
        // resolution bound and driven under its own bound, not the spent
        // entry deadline, and it must be durable before success is reported.
        store.prepare_recovery_release(clock.as_ref(), crate::DEFAULT_RESOLUTION_BOUND)?;
        prologue(&mut store, &mut delay.rng, None, None)?;
        if !store.recovery_released() {
            return Err(journal_blocked("release"));
        }
        Ok(RecoveryOutcome::Released { landed_seq })
    }

    /// One readback, and `--writer`'s row in it. A transport failure is
    /// classed as the start classes its readback's, apart from a body the
    /// selection refuses.
    fn select(
        &self,
        scope: &granary_core::retained_submission::Scope,
        volume: &granary_core::root::VolumeName,
    ) -> Result<SelectedRecovery, RecoveryCommandError> {
        self.select_before(scope, volume, None)
    }

    fn select_before(
        &self,
        scope: &granary_core::retained_submission::Scope,
        volume: &granary_core::root::VolumeName,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<SelectedRecovery, RecoveryCommandError> {
        let reply = self.readback(scope, volume, deadline)?;
        Ok(SelectedRecovery::from_readback(
            scope.clone(),
            volume.clone(),
            self.writer,
            &reply,
            |doc, prefix| check_signatures(doc, prefix, self.publisher_keys).is_ok(),
        )?)
    }

    /// Read all live rows under the same publisher trust used for selection.
    fn readback(
        &self,
        scope: &granary_core::retained_submission::Scope,
        volume: &granary_core::root::VolumeName,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<IntentReply, RecoveryCommandError> {
        let readback = self
            .transport
            .writable_readback(scope, volume, self.publisher_keys);
        let reply = if let Some(deadline) = deadline {
            self.runtime
                .block_on(async { tokio::time::timeout_at(deadline, readback).await })
                .map_err(|_| CoordinationError::Refused("SyncDeadline"))?
        } else {
            self.runtime.block_on(readback)
        };
        reply
            .map_err(|error| match error {
                IntentTransportError::Backend | IntentTransportError::InvalidRequest => {
                    WritableStartError::Refused(
                        "WritableIntentDiscoveryInvalid",
                        FailureClass::Corrupt,
                    )
                }
                _ => WritableStartError::Refused(
                    "WritableIntentUnavailable",
                    FailureClass::Unavailable,
                ),
            })
            .map_err(RecoveryCommandError::from)
    }
}

/// The selection's public identifiers, reported for the operator's consent.
fn unacknowledged(
    selection: &SelectedRecovery,
    no_local_state: bool,
    missing_commit_consent: Option<[u8; 16]>,
) -> RecoveryCommandError {
    let receipt = selection.selected_receipt();
    match granary_core::root::decode_root(selection.root_bytes()) {
        Ok(doc) => RecoveryCommandError::Acknowledgement {
            epoch: receipt.epoch,
            generation: receipt.generation,
            root: GrainId::of(selection.root_bytes()),
            parent_seq: doc.seq.saturating_sub(1),
            no_local_state,
            missing_commit_consent,
        },
        Err(_) => CoordinationError::Refused("IntentPreparedRoot").into(),
    }
}
