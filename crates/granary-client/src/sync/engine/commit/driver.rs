// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Sealed construction and retained submission with short mediator transactions.

use super::drive_maps::DriveMaps;
use super::{
    Arc, AtomicBool, Clock, CommitCapture, CommitDrive, CoordinationError, Duration, FloorWake,
    GrainId, GrainSource, LandedProof, LocalContent, MonotonicClock, Mutex, Notify, OverlayIo,
    Phase, Reply, RetainedCommit, RuntimeRng, SAVE_MARGIN, Submission, SyncContent, SyncEngine,
    SyncOptions, SyncProjectionQueue, SyncRemote, SyncRuntime, bounded, refused,
    terminal_non_landing,
};
use crate::{
    AuthorityTransport, CommitResult, PublicationHandle, PublicationJournal, PublicationOutcome,
    PublicationResult, PublicationStoreError, PublicationStoreErrorKind, PublishResponse,
    RecoveryDelay, RecoveryError, RecoveryIntent, RecoveryParts, ServiceReason,
    http_store::seam_deadline,
    publish::uploads::{UploadAccess, UploadContext, UploadMode, Uploads},
    recovery::{
        CommitAttemptBudget, DISPATCH_ATTEMPTS, MAX_UNAVAILABLE_EXEMPTIONS, backed_exemptions,
    },
};
use granary_core::{
    grainsource::GrainSourceError,
    history_point::{HistoryBinding, HistoryPoint},
    retained_submission::{Candidate, Evidence, FrozenIntent, RequestIdentity, Role, Scope},
    rng::Rng as _,
    root::VolumeName,
    secure_random::SecureRandom,
};
use granary_store::bounds::ROOT_MAX_BYTES;
use std::sync::atomic::AtomicUsize;
use tracing::Instrument as _;

const OUTAGE_WINDOW: Duration = Duration::from_mins(31);
const MIN_OUTAGE_POLL: Duration = Duration::from_secs(30);
/// Rate-limited and open answers one commit retries with the drive's short
/// backoff before it polls: as many as the waits between eight sends.
const QUICK_RESENDS: u32 = DISPATCH_ATTEMPTS - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Waited {
    Latched,
    LaneRetained,
    Construct,
}

struct Journal<'a, P: OverlayIo, R, S, C, M, E> {
    engine: &'a Arc<SyncEngine<P, R, S, C, M, E>>,
    lane: &'a RetainedCommit,
    deadline: tokio::time::Instant,
    drive: CommitDrive,
    conflict: super::reporting::Conflict,
    maps: Arc<DriveMaps>,
    objects: crate::RecoveredObjects,
    /// A merge ran and its candidate is not saved yet.
    merged: bool,
}

impl<'a, P: OverlayIo, R, S, C, M, E> Journal<'a, P, R, S, C, M, E> {
    /// Creates a live journal whose merge verifies the frozen input.
    fn new(
        engine: &'a Arc<SyncEngine<P, R, S, C, M, E>>,
        lane: &'a RetainedCommit,
        deadline: tokio::time::Instant,
        drive: CommitDrive,
        conflict: super::reporting::Conflict,
        maps: Arc<DriveMaps>,
    ) -> Self {
        let mut objects = crate::RecoveredObjects::default();
        objects.verifies_frozen = true;
        Self {
            engine,
            lane,
            deadline,
            drive,
            conflict,
            maps,
            objects,
            merged: false,
        }
    }
}

fn outage_window_active(lane: &RetainedCommit, now: tokio::time::Instant) -> bool {
    lane.observation.lock().is_ok_and(|state| {
        state
            .outage_started
            .is_some_and(|started| now.duration_since(started) < OUTAGE_WINDOW)
    })
}

/// One holder of the commit driver; the driver is free once every holder
/// has dropped, and the last one to drop wakes a caller waiting for it.
pub(super) struct DriverGuard {
    holders: Arc<AtomicUsize>,
    released: Arc<Notify>,
}
impl DriverGuard {
    /// Adds a holder, for work that must keep other drives out after its
    /// caller stops waiting. Such a caller holds the driver itself or runs
    /// before the engine's first drive.
    pub(super) fn share(holders: &Arc<AtomicUsize>, released: &Arc<Notify>) -> Self {
        holders.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self {
            holders: Arc::clone(holders),
            released: Arc::clone(released),
        }
    }
}
impl Drop for DriverGuard {
    fn drop(&mut self) {
        if self
            .holders
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.released.notify_waiters();
        }
    }
}
fn journal_error(error: impl std::borrow::Borrow<CoordinationError>) -> PublicationStoreError {
    let error = error.borrow();
    PublicationStoreError {
        path: "journal".into(),
        kind: match error {
            CoordinationError::Overlay(crate::OverlayError::Conflict) => {
                PublicationStoreErrorKind::Conflict
            }
            CoordinationError::Overlay(crate::OverlayError::PathLimit(_)) => {
                PublicationStoreErrorKind::PathLimit
            }
            CoordinationError::CommitFenced { .. } => PublicationStoreErrorKind::Fenced,
            CoordinationError::Refused("SyncCommitRebaseUnavailable") => {
                PublicationStoreErrorKind::Unavailable
            }
            CoordinationError::Refused("SyncCommitRebaseManifest") => {
                PublicationStoreErrorKind::Corrupt
            }
            _ => PublicationStoreErrorKind::Refused,
        },
        reason: error.to_string(),
    }
}
impl<P, R, S, C, M, E> GrainSource for Journal<'_, P, R, S, C, M, E>
where
    P: OverlayIo + Send + 'static,
    R: SyncRemote + granary_core::rootstore::RootStore + 'static,
    S: SyncContent + 'static,
    C: Clock + 'static,
    M: MonotonicClock + 'static,
    E: SyncRuntime + 'static,
{
    fn has(&self, id: &GrainId) -> bool {
        LocalContent(self.engine.content.as_ref()).has(id)
    }
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        // Recovery fetches missing objects asynchronously through its transport.
        LocalContent(self.engine.content.as_ref()).get(id)
    }
}
impl<P, R, S, C, M, E> SyncEngine<P, R, S, C, M, E>
where
    P: OverlayIo + Send + 'static,
    R: SyncRemote + 'static,
    S: SyncContent + 'static,
    C: Clock + 'static,
    M: MonotonicClock + 'static,
    E: SyncRuntime + 'static,
{
    /// Builds residual anchors off the executor and releases an unsupported
    /// projection if its retained submission proves that nothing was sent.
    async fn residual_anchors_or_release(
        self: &Arc<Self>,
        lane: &RetainedCommit,
    ) -> Result<Option<crate::overlay_store::ResidualAnchors>, PublicationStoreError> {
        if !lane.projected {
            return Ok(None);
        }
        let (serial, boundary, publication) = (lane.serial, lane.boundary, lane.publication);
        let engine = self.clone();
        let driver = DriverGuard::share(&self.commit_driver, &self.floor_changed);
        self.runtime
            .blocking(move || {
                let _driver = driver;
                let snapshot = engine
                    .local(|local| local.residual_snapshot(serial, boundary, publication))
                    .map_err(journal_error)?;
                snapshot.anchors().map(Some).map_err(|error| {
                    let unsupported = error.is_unsupported_residual();
                    let refusal = CoordinationError::from(error);
                    let report = journal_error(&refusal);
                    if unsupported
                        && let Err(error) =
                            engine.release_unsent_projection(serial, publication, refusal)
                    {
                        return journal_error(error);
                    }
                    report
                })
            })
            .await
            .map_err(|_| journal_error(refused("SyncMaterializationLost")))?
    }

    /// Releases an unsupported projection only if no attempt was recorded.
    /// A new sync can then select a different cut. The driver stays held
    /// through archival and removal even if the caller stops waiting.
    fn release_unsent_projection(
        &self,
        serial: u64,
        publication: [u8; 16],
        refusal: CoordinationError,
    ) -> Result<(), CoordinationError> {
        // As in cancel_construction, keep a new construction from taking the
        // workspace slot between reopening admission and clearing this lane.
        // The driver guard excludes other drivers, but not construction.
        let mut state = self
            .state
            .lock()
            .map_err(|_| refused("SyncStatePoisoned"))?;
        let lane = state
            .commit
            .as_ref()
            .filter(|lane| {
                lane.serial == serial && lane.publication == publication && lane.projected
            })
            .ok_or_else(|| refused("SyncCommitContext"))?;
        let mut ended = false;
        let result = self.local(|local| {
            if local.snapshot().instance != lane.instance {
                return Err(refused("SyncCommitContext"));
            }
            if local.commit_progress(serial, publication)?.attempts != 0 {
                return Ok(());
            }
            // Re-read the retained submission and require its no-write proof.
            local.finish_non_landing(serial, lane.boundary, publication)?;
            ended = true;
            local.release_engine_graph(lane.charge)
        });
        if ended {
            let observation = lane.observation.clone();
            state.commit = None;
            state.uploads = None;
            state.commit_workspace = None;
            let answer = match &result {
                Ok(()) => refusal,
                Err(error) => {
                    CoordinationError::Recovery(RecoveryError::Journal(journal_error(error)))
                }
            };
            observation
                .lock()
                .map_err(|_| refused("SyncStatePoisoned"))?
                .unsent_refusal = Some(answer);
        }
        result
    }
}

impl<P, R, S, C, M, E> PublicationJournal for Journal<'_, P, R, S, C, M, E>
where
    P: OverlayIo + Send + 'static,
    R: SyncRemote + granary_core::rootstore::RootStore + 'static,
    S: SyncContent + 'static,
    C: Clock + 'static,
    M: MonotonicClock + 'static,
    E: SyncRuntime + 'static,
{
    /// Checks for an unused allowance on this unacknowledged boundary.
    fn permits_reference_repair(&self) -> bool {
        self.engine.reference_repair.get().is_some_and(|repair| {
            !repair.budget.used() && repair.budget.permits(self.lane.publication)
        })
    }

    /// Claims one repair under the admitted lane, invalidating hints only on first entry.
    async fn begin_reference_repair(&mut self, pending: bool) -> Result<bool, RecoveryError> {
        let Some(repair) = self.engine.reference_repair.get() else {
            return Ok(false);
        };
        if !repair.budget.take(self.lane.publication) {
            return Ok(false);
        }
        let remove_upload_progress = repair.remove_upload_progress.clone();
        let engine = self.engine.clone();
        let serial = self.lane.serial;
        let observation = self.lane.observation.clone();
        let deadline = self.deadline;
        let driver = DriverGuard::share(&engine.commit_driver, &engine.floor_changed);
        self.engine
            .runtime
            .blocking(move || {
                let _driver = driver;
                super::super::check_object_attempt(engine.runtime.as_ref(), deadline, None)
                    .map_err(|_| refused("SyncDeadline"))?;
                engine.with_upload_lane(
                    serial,
                    |state| state.holds_commit(&observation),
                    |uploads| {
                        if !pending {
                            *uploads = None;
                        }
                        Ok(())
                    },
                )?;
                if !pending {
                    // The driver and engine keep ownership until the worker returns.
                    // Reporting a timeout can still take the mediator lock.
                    remove_upload_progress()?;
                    engine.local(|local| local.check_commit_lane(serial))?;
                }
                Ok(())
            })
            .await
            .map_err(|_| RecoveryError::Refused("SyncLocalTransactionLost"))?
            .map_err(|error| {
                RecoveryError::Preparation(crate::PublishError::Coordination(Box::new(error)))
            })?;
        Ok(true)
    }

    fn check_dispatch_deadline(&self, root_bytes: u64) -> Result<(), RecoveryError> {
        let start = match self.drive {
            CommitDrive::Start(_) => true,
            CommitDrive::Background(_) => false,
            CommitDrive::Direct(_) | CommitDrive::Mount(_) => return Ok(()),
        };
        let now = self.engine.runtime.now();
        if !start && !outage_window_active(self.lane, now) {
            return Ok(());
        }
        let seam = seam_deadline(root_bytes);
        let floor = if start { seam + SAVE_MARGIN } else { seam };
        #[cfg(test)]
        let floor = if start {
            self.engine
                .start_dispatch_floor
                .get()
                .copied()
                .unwrap_or(floor)
        } else {
            floor
        };
        if self.deadline.saturating_duration_since(now) < floor {
            return Err(RecoveryError::Refused("SyncDeadline"));
        }
        Ok(())
    }

    fn check_dispatch_deadline_at_cap(&self) -> bool {
        matches!(self.drive, CommitDrive::Start(_))
    }

    fn retry(&mut self, attempt: u32, reason: crate::RetryReason) {
        let unavailable = self
            .lane
            .observation
            .lock()
            .is_ok_and(|mut state| std::mem::take(&mut state.retry_unavailable));
        let reason = if unavailable && reason != crate::RetryReason::Conflict {
            crate::RetryReason::Unavailable
        } else {
            reason
        };
        self.engine.metrics.record_retry(reason);
        crate::observe::op_retry(crate::OperationKind::Commit, attempt, reason);
        #[cfg(test)]
        self.engine
            .commit_retries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(reason);
    }
    fn unavailable_window_open(&mut self, answer: PublishResponse) -> bool {
        let now = self.engine.runtime.now();
        self.lane.observation.lock().is_ok_and(|mut state| {
            let started = *state.outage_started.get_or_insert(now);
            if now.duration_since(started) >= OUTAGE_WINDOW {
                return false;
            }
            let unavailable =
                answer == PublishResponse::ServiceUnavailable(ServiceReason::Unavailable);
            if !unavailable && state.quick_resends < QUICK_RESENDS {
                state.quick_resends += 1;
                return true;
            }
            // Even a drive interrupted after saving the exemption must wait.
            let jitter = RuntimeRng(self.engine.runtime.as_ref()).below(30_001);
            let next_poll = now + MIN_OUTAGE_POLL + Duration::from_millis(jitter);
            state.defer_poll(next_poll);
            state.retry_unavailable = unavailable;
            true
        })
    }
    fn defer_resend(&mut self, retry_after: Duration) {
        let next_poll = self.engine.runtime.now() + retry_after.min(OUTAGE_WINDOW);
        if let Ok(mut state) = self.lane.observation.lock() {
            state.defer_poll(next_poll);
        }
    }
    fn resend_wait(&self) -> Duration {
        let now = self.engine.runtime.now();
        self.lane
            .observation
            .lock()
            .map_or(Duration::ZERO, |state| {
                state.next_poll.map_or(Duration::ZERO, |next_poll| {
                    next_poll.saturating_duration_since(now)
                })
            })
    }
    fn commit_attempts(
        &mut self,
        publication: [u8; 16],
    ) -> Result<Option<u64>, PublicationStoreError> {
        self.engine
            .local(|local| {
                Ok(Some(
                    local
                        .commit_progress(self.lane.serial, publication)?
                        .attempts,
                ))
            })
            .map_err(journal_error)
    }
    fn load(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.engine
            .local(|local| {
                let mut record = local.commit_record(self.lane.serial, self.lane.publication)?;
                if record.scope != *scope || record.volume != *volume {
                    return Err(refused("SyncCommitScope"));
                }
                if !record.is_complete() {
                    // Surplus exemptions would credit each interrupted drive's
                    // sends. The probe's save, which comes before the next
                    // attempt is reserved, makes the lower count durable.
                    let progress =
                        local.commit_progress(self.lane.serial, self.lane.publication)?;
                    record.unavailable_exemptions = backed_exemptions(progress.attempts, &record);
                }
                Ok(Some(record))
            })
            .map_err(journal_error)
    }
    fn begin(&mut self, _: &Submission) -> Result<(), PublicationStoreError> {
        Err(journal_error(refused("SyncCommitAlreadyRetained")))
    }
    fn now(&self) -> tokio::time::Instant {
        self.engine.runtime.now()
    }

    /// Reads off the executor. An outstanding job holds neither the engine
    /// nor the store lock, and later checks skip its disk read.
    async fn load_history(&mut self, binding: HistoryBinding) -> Option<HistoryPoint> {
        let history = self.engine.local(|local| local.clone_history()).ok()?;
        match history.begin_read(binding) {
            Ok(read) => self
                .engine
                .runtime
                .blocking(move || read.read())
                .await
                .ok()?,
            Err(point) => point,
        }
    }

    /// Writes the file off the executor and without the mediator lock. The job
    /// holds the store lock but no share of the engine or the store, so a
    /// stalled write does not keep either of them alive.
    async fn put_history(&mut self, binding: HistoryBinding, point: HistoryPoint) {
        let save = self
            .engine
            .local(|local| Ok(local.clone_history()?.remember(binding, point)));
        if let Ok(Some(save)) = save {
            // A job that was lost leaves only the point in memory.
            let _ = self.engine.runtime.blocking(move || save.write()).await;
        }
    }

    /// Returns this drive's verified objects.
    fn recovered(&mut self) -> Option<&mut crate::RecoveredObjects> {
        Some(&mut self.objects)
    }

    /// Retains the merge's verified object lengths for candidate preparation.
    async fn rebase_manifest(
        &mut self,
        frozen: &FrozenIntent,
        parent: Option<GrainId>,
        seq: u64,
    ) -> Result<GrainId, PublicationStoreError> {
        self.engine
            .fault(
                "sync.commit",
                "before_rebase",
                self.lane.serial,
                None,
                "none",
            )
            .await
            .map_err(journal_error)?;
        let anchors = self.engine.residual_anchors_or_release(self.lane).await?;
        let (merged, verified) = self
            .engine
            .merge_commit_manifest(
                frozen,
                &self.lane.entries,
                (parent, seq),
                None,
                None,
                self.deadline,
                super::rebase::MergePurpose::Attempt(self.conflict.clone(), anchors),
                Some(self.drive),
                &self.maps,
            )
            .await
            .map_err(journal_error)?;
        self.objects.verified = verified;
        self.merged = true;
        Ok(merged)
    }

    /// Verifies and saves one generation, reserving a boundary attempt only for dispatch.
    #[expect(
        clippy::too_many_lines,
        reason = "the retained writer keeps literal fault points around its ordered durability barriers"
    )]
    async fn replace(
        &mut self,
        generation: u64,
        record: &Submission,
    ) -> Result<(), PublicationStoreError> {
        let repair = matches!(record.phase, Phase::Rebase)
            && crate::recovery::reference_repair_pending(record);
        let repair_probe = matches!(record.phase, Phase::ProbeStarted(_))
            && crate::recovery::reference_repair_pending(record);
        if repair {
            self.engine
                .fault(
                    "sync.reference_repair",
                    "before_reference_repair",
                    self.lane.serial,
                    None,
                    "none",
                )
                .await
                .map_err(journal_error)?;
        }
        if repair_probe {
            self.engine
                .fault(
                    "sync.reference_repair",
                    "before_reference_probe",
                    self.lane.serial,
                    None,
                    "none",
                )
                .await
                .map_err(journal_error)?;
        }
        let dispatch = matches!(record.phase, Phase::AwaitingAnswer { .. });
        if dispatch {
            self.engine
                .fault(
                    "sync.commit",
                    "before_submit",
                    self.lane.serial,
                    None,
                    "none",
                )
                .await
                .map_err(journal_error)?;
        }
        let anchors = if dispatch {
            self.engine.residual_anchors_or_release(self.lane).await?
        } else {
            None
        };

        self.engine
            .verify_commit_record(
                record,
                &self.lane.entries,
                self.deadline,
                &self.conflict,
                anchors,
                &self.maps,
            )
            .await
            .map_err(journal_error)?;
        if dispatch {
            self.engine
                .fault(
                    "sync.commit",
                    "after_residual",
                    self.lane.serial,
                    None,
                    "none",
                )
                .await
                .map_err(journal_error)?;
        }
        self.engine
            .local(|local| {
                local.check_commit_lane(self.lane.serial)?;
                if record.publication_id != self.lane.publication {
                    return Err(refused("SyncCommitIdentity"));
                }
                if dispatch {
                    if self.lane.projected && self.engine.runtime.now() >= self.deadline {
                        return Err(refused("SyncDeadline"));
                    }
                    let progress =
                        local.commit_progress(self.lane.serial, self.lane.publication)?;
                    let attempt = progress
                        .attempts
                        .checked_add(1)
                        .ok_or_else(|| refused("SyncCommitExhausted"))?;
                    local.overlay_transaction(|t| {
                        t.record_commit_attempt(self.lane.boundary, self.lane.publication, attempt)
                    })?;
                }
                local.publication_transaction(|j| j.replace(generation, record))?;
                // A durable send marker can outlive this drive and its caller.
                if let Some(facts) = self.engine.metrics.mount_facts() {
                    let uncertain = crate::recovery::publication_uncertain(record);
                    facts.update_commit_status(|status| status.publication_unsettled = uncertain);
                }
                Ok(())
            })
            .map_err(journal_error)?;
        if repair {
            self.engine
                .fault(
                    "sync.reference_repair",
                    "after_reference_repair",
                    self.lane.serial,
                    None,
                    "none",
                )
                .await
                .map_err(journal_error)?;
        }
        if repair_probe {
            self.engine
                .fault(
                    "sync.reference_repair",
                    "after_reference_probe",
                    self.lane.serial,
                    None,
                    "none",
                )
                .await
                .map_err(journal_error)?;
        }
        // The first ready save after a merge makes the rebased candidate
        // durable; the ready saves that follow come from probes.
        if std::mem::take(&mut self.merged) && matches!(record.phase, Phase::Ready) {
            self.engine
                .fault(
                    "sync.commit",
                    "after_rebase",
                    self.lane.serial,
                    None,
                    "none",
                )
                .await
                .map_err(journal_error)?;
        }
        Ok(())
    }
}

impl<P, R, S, C, M, E> SyncEngine<P, R, S, C, M, E>
where
    P: OverlayIo + Send + 'static,
    R: SyncRemote + AuthorityTransport + 'static,
    S: SyncContent + 'static,
    C: Clock + 'static,
    M: MonotonicClock + 'static,
    E: SyncRuntime + 'static,
{
    #[cfg(test)]
    pub(crate) fn commit_retry_reasons(&self) -> Vec<crate::RetryReason> {
        self.commit_retries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    /// Runs the lane's journal rebase without saving a candidate.
    #[cfg(test)]
    pub(crate) async fn rebase_commit_manifest(
        self: &Arc<Self>,
        lane: &RetainedCommit,
        frozen: &FrozenIntent,
        parent: Option<GrainId>,
        seq: u64,
    ) -> Result<GrainId, PublicationStoreError> {
        Journal::new(
            self,
            lane,
            lane.deadline,
            CommitDrive::Direct(RecoveryIntent::Continue),
            super::reporting::Conflict::default(),
            Arc::new(DriveMaps::new(self.volume.clone())),
        )
        .rebase_manifest(frozen, parent, seq)
        .await
    }

    /// Exercises the lane's journal replacement for a retained generation.
    #[cfg(test)]
    pub(crate) async fn replace_commit_record(
        self: &Arc<Self>,
        lane: &RetainedCommit,
        generation: u64,
        record: &Submission,
    ) -> Result<(), PublicationStoreError> {
        Journal::new(
            self,
            lane,
            lane.deadline,
            CommitDrive::Direct(RecoveryIntent::Continue),
            super::reporting::Conflict::default(),
            Arc::new(DriveMaps::new(self.volume.clone())),
        )
        .replace(generation, record)
        .await
    }

    /// Seal, materialize, accept and sign a complete candidate using the captured
    /// base and persisted writer. Store access starts when the future is polled.
    /// Dropping this wait leaves supervised construction running; `recover_commit`
    /// selects its retained result without recapturing.
    /// # Errors
    /// Entropy, admission, capacity, object acceptance or durable retention.
    pub fn construct_commit(
        self: &Arc<Self>,
        options: SyncOptions,
        secure: &mut (impl SecureRandom + ?Sized),
    ) -> impl std::future::Future<Output = Result<RetainedCommit, CoordinationError>> + Send + 'static
    {
        let construction = commit_identities(secure)
            .map(|identities| self.construct_commit_inner(options, identities, false));
        async move { construction?.await.map_err(|(error, _)| error) }
    }

    /// Supervises live construction and carries its admission count with any failure.
    pub(crate) fn construct_latched(
        self: &Arc<Self>,
        options: SyncOptions,
        secure: &mut (impl SecureRandom + ?Sized),
    ) -> impl std::future::Future<Output = Result<RetainedCommit, (CoordinationError, u64)>>
    + Send
    + 'static {
        let construction = commit_identities(secure)
            .map(|identities| self.construct_commit_inner(options, identities, true));
        let engine = self.clone();
        async move {
            construction
                .map_err(|error| (error, engine.commit_landing_count()))?
                .await
        }
    }

    /// Supervises commit construction and pairs a failure with its admission count.
    fn construct_commit_inner(
        self: &Arc<Self>,
        options: SyncOptions,
        identities: CommitIdentities,
        latched: bool,
    ) -> impl std::future::Future<Output = Result<RetainedCommit, (CoordinationError, u64)>>
    + Send
    + 'static {
        use tracing::instrument::WithSubscriber as _;
        let (publication, operation, operation_id) = identities;
        let span = operation_id.map_or_else(tracing::Span::none, |id| {
            crate::operation_span(crate::OperationKind::Commit, &id)
        });
        let engine = self.clone();
        async move {
            let worker = engine.clone();
            // Supervised construction reports its own failure, so the report
            // survives a caller that stopped waiting.
            let report = |error: &CoordinationError| {
                crate::observe::op_failed(
                    crate::OperationKind::Commit,
                    super::super::failure_class(error),
                );
            };
            let owner = Arc::new(super::ConstructionOwner {
                operation,
                serial: std::sync::OnceLock::new(),
                landings: std::sync::OnceLock::new(),
            });
            let lost = owner.clone();
            let unmonitored = owner.clone();
            let monitor = engine.clone();
            let runtime = engine.runtime.clone();
            let (sender, receiver) = tokio::sync::oneshot::channel();
            // A detached monitor joins the construction, so a task lost after
            // its caller stopped waiting still releases what it opened.
            drop(engine.runtime.spawn(async move {
                let construction = runtime.spawn(async move {
                    let result = worker
                        .construct_owned(options, publication, &owner, operation_id, latched)
                        .await;
                    #[cfg(test)]
                    worker.disarm_retention_panics();
                    let result = result.map_err(|error| worker.construction_failure(&owner, error));
                    if let Err((error, failed_at)) = &result {
                        let mutations_closed = latched
                            && matches!(
                                error,
                                CoordinationError::Overlay(crate::OverlayError::MutationsClosed)
                            );
                        if !mutations_closed {
                            report(error);
                            // The live loop records its own capacity refusals with retry health.
                            if !latched && owner.landings.get().is_some() {
                                let _ = worker.local(|local| {
                                    if local.commit_landing_count() == *failed_at
                                        && !local.mutations_closed()
                                        && !local.mount_view_closed()
                                    {
                                        local.note_capacity_refusal(error);
                                    }
                                    Ok(())
                                });
                            }
                        }
                    }
                    result
                });
                let result = construction.await.unwrap_or_else(|_| {
                    let error = refused("SyncSupervisorLost");
                    let failure = monitor.construction_failure(&lost, error);
                    monitor.release_lost_construction(&lost);
                    report(&failure.0);
                    Err(failure)
                });
                // Nothing holds the engine once the result is delivered.
                drop(monitor);
                let _ = sender.send(result);
            }));
            // A lost monitor is answered as its join-error arm would answer.
            receiver.await.unwrap_or_else(|_| {
                let error = refused("SyncSupervisorLost");
                let failure = engine.construction_failure(&unmonitored, error);
                engine.release_lost_construction(&unmonitored);
                report(&failure.0);
                Err(failure)
            })
        }
        .instrument(span)
        .with_current_subscriber()
    }

    /// Uses the construction's admission count, or reads the count for a failure without admission.
    fn construction_failure(
        &self,
        owner: &super::ConstructionOwner,
        error: CoordinationError,
    ) -> (CoordinationError, u64) {
        let landings = owner
            .landings
            .get()
            .copied()
            .unwrap_or_else(|| self.commit_landing_count());
        (error, landings)
    }

    /// Constructs and retains a candidate under the supervisor's ownership.
    async fn construct_owned(
        self: &Arc<Self>,
        options: SyncOptions,
        publication: [u8; 16],
        owner: &super::ConstructionOwner,
        operation_id: Option<crate::CorrelationId>,
        latched: bool,
    ) -> Result<RetainedCommit, CoordinationError> {
        let capture = self
            .begin_commit_inner(options, true, Some(owner), latched)
            .await?;
        let result = async {
            let (record, mapped) = self
                .construct_candidate(
                    &capture,
                    options.workspace_bytes,
                    publication,
                    owner.operation,
                    latched.then_some(capture.serial),
                )
                .await?;
            self.check_consent_merge(&capture, &record).await?;
            Ok((record, mapped))
        }
        .await;
        match result {
            Ok((record, mapped)) => {
                self.retain_commit_mapped(capture, &record, Some(Arc::new(mapped)), operation_id)
                    .await
            }
            Err(error) => {
                self.discard_commit_inner(capture, Some(&error))?;
                Err(commit_bootstrap_refusal(error))
            }
        }
    }

    /// Accepts captured objects with the construction's upload progress and builds its submission.
    async fn construct_candidate(
        self: &Arc<Self>,
        capture: &CommitCapture,
        budget: u64,
        publication: [u8; 16],
        operation: [u8; 16],
        upload_serial: Option<u64>,
    ) -> Result<(Submission, std::collections::BTreeSet<GrainId>), CoordinationError> {
        #[cfg(test)]
        self.retention_panics(super::super::RetentionPanic::Constructing);
        let boundary = capture
            .snapshot
            .as_deref()
            .ok_or_else(|| refused("SyncCommitCapture"))?;
        let mut queue = SyncProjectionQueue::default();
        queue.reserve(boundary)?;
        let reply = Arc::new(Reply {
            sender: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            cancellation: Notify::new(),
            metrics: self.metrics.clone(),
            observed: false,
        });
        let (mut accepted, _) = self
            .accept_boundary(
                boundary,
                budget,
                &reply,
                capture.deadline,
                &queue,
                true,
                upload_serial,
            )
            .await?;
        let mapped = accepted
            .accepted
            .take_complete()
            .map_err(|_| refused("SyncCommitBinmap"))?;
        let writer = self.local(|local| Ok(local.writer_uuid()))?;
        let mut doc = accepted.accepted.doc;
        doc.writer_uuid = writer;
        let prefix = granary_core::root::signing_prefix_of(&doc)
            .map_err(|_| refused("SyncCommitSignature"))?;
        doc.sigs.push(granary_core::root::RootSig {
            key_id: self.key.key_id(),
            sig: self.key.sign(&prefix),
        });
        let bytes =
            granary_core::root::encode_root(&doc).map_err(|_| refused("SyncCommitSignature"))?;
        #[cfg(test)]
        let bytes = match self.commit_cosigner.lock().unwrap().take() {
            Some(key) => crate::recovery::tests::cosigned_envelopes(&bytes, &key).0,
            None => bytes,
        };
        let record = self
            .initial_submission(bytes, capture.deadline, publication, operation)
            .await?;
        Ok((record, mapped))
    }

    /// Read the closed journal through the commit's bounded whole-tree capture.
    /// The comparison needs neither a retained boundary nor remote custody.
    pub(crate) async fn replayed_manifest(
        self: &Arc<Self>,
        options: SyncOptions,
    ) -> Result<GrainId, CoordinationError> {
        self.local(|local| {
            if !local.mutations_closed() {
                return Err(refused("WritableRecoveryRequired"));
            }
            local.check_finish_obligations()
        })?;
        let capture = self.begin_commit_inner(options, true, None, false).await?;
        let manifest = self
            .replayed_manifest_inner(&capture, options.workspace_bytes)
            .await;
        self.discard_commit(capture)?;
        manifest
    }

    /// Return the signing key after a mount-less comparison so the unchanged
    /// finish path can attach after registering the selected root.
    pub(crate) fn into_comparison_key(
        self: Arc<Self>,
    ) -> Option<granary_store::crypto::SigningKey> {
        Arc::into_inner(self).map(|engine| engine.key)
    }

    async fn replayed_manifest_inner(
        self: &Arc<Self>,
        capture: &CommitCapture,
        budget: u64,
    ) -> Result<GrainId, CoordinationError> {
        let boundary = capture
            .snapshot
            .clone()
            .ok_or_else(|| refused("SyncCommitCapture"))?;
        let deadline = capture.deadline;
        let reply = Reply {
            sender: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            cancellation: Notify::new(),
            metrics: self.metrics.clone(),
            observed: false,
        };
        let engine = self.clone();
        self.runtime
            .blocking(move || engine.materialized_manifest(&boundary, budget, &reply, deadline))
            .await
            .map_err(|_| refused("SyncMaterializationLost"))?
    }

    /// A retained submission whose one candidate is `root`, signed by the
    /// persisted writer, under the publication epoch the authority reports.
    pub(super) async fn initial_submission(
        &self,
        root: Vec<u8>,
        deadline: tokio::time::Instant,
        publication: [u8; 16],
        operation: [u8; 16],
    ) -> Result<Submission, CoordinationError> {
        let doc =
            granary_core::root::decode_root(&root).map_err(|_| refused("SyncCommitSignature"))?;
        let scope = self.local(|local| Ok(local.snapshot().scope.clone()))?;
        let status = bounded(
            self.runtime.as_ref(),
            deadline,
            crate::bootstrap_publication(self.remote.as_ref(), &doc.volume),
        )
        .await?
        .map_err(CoordinationError::Recovery)?;
        let request = RequestIdentity {
            epoch: status.observation().epoch.to_bytes(),
            operation,
        };
        Ok(Submission {
            generation: 1,
            publication_id: publication,
            scope,
            volume: doc.volume,
            frozen: FrozenIntent {
                source_directory: None,
                writer_identity: doc.writer_uuid,
                min_prefix_bits: 0,
                initial_root: root.clone(),
            },
            current: Some(request),
            candidates: vec![Candidate {
                number: 1,
                role: Role::Active,
                request,
                seq: doc.seq,
                id: GrainId::of(&root),
                root,
                evidence: Evidence::default(),
            }],
            phase: Phase::Ready,
            last_response: None,
            unavailable_exemptions: 0,
        })
    }

    /// Continue retained submission, including rebase, then read back, refresh
    /// and replace the base before reopening syncs. Cancellation preserves the
    /// lane and exact journal-before-send evidence. Pending/budget exhaustion
    /// never admits a sync or invents an acknowledgement.
    /// # Errors
    /// Deadline, retained evidence, authority, content or local persistence.
    pub async fn drive_commit(
        self: &Arc<Self>,
        lane: &RetainedCommit,
        secure: &mut (dyn SecureRandom + Send),
        delay: &mut (dyn RecoveryDelay + Send),
        intent: RecoveryIntent,
        options: SyncOptions,
    ) -> Result<PublicationResult, CoordinationError> {
        self.drive_commit_for(lane, secure, delay, CommitDrive::Direct(intent), options)
            .await
    }

    /// Drives a retained commit with exclusive ownership of its submission.
    pub(crate) async fn drive_commit_for(
        self: &Arc<Self>,
        lane: &RetainedCommit,
        secure: &mut (dyn SecureRandom + Send),
        delay: &mut (dyn RecoveryDelay + Send),
        drive: CommitDrive,
        options: SyncOptions,
    ) -> Result<PublicationResult, CoordinationError> {
        self.commit_driver
            .compare_exchange(
                0,
                1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| refused("SyncCommitInFlight"))?;
        // Whatever this drive settled wakes a caller waiting on the lane,
        // once the driver below is released.
        let _wake = FloorWake(&self.floor_changed);
        let _driver = DriverGuard {
            holders: Arc::clone(&self.commit_driver),
            released: Arc::clone(&self.floor_changed),
        };
        let mut observation = super::reporting::Observation::new(self, lane, secure);
        let result = self
            .drive_commit_inner(lane, secure, delay, drive, options, &observation.conflict)
            .instrument(observation.span())
            .await;
        observation.span().in_scope(|| {
            if matches!(
                &result,
                Err(CoordinationError::Refused("SyncCommitRebaseUnavailable")
                    | CoordinationError::Recovery(crate::RecoveryError::Journal(
                        PublicationStoreError {
                            kind: PublicationStoreErrorKind::Unavailable,
                            ..
                        }
                    )))
            ) && self
                .local(|local| {
                    Ok(local
                        .commit_progress(lane.serial, lane.publication)?
                        .attempts)
                })
                .is_ok_and(|attempts| attempts > 0)
                && let Ok(mut state) = lane.observation.lock()
            {
                state.retry_unavailable = true;
            }
        });
        if matches!(
            result,
            Err(CoordinationError::Fenced { .. }
                | CoordinationError::CommitFenced { .. }
                | CoordinationError::Refused(
                    "IntentPersistencePoisoned"
                        | "SyncMediatorPoisoned"
                        | "SyncStatePoisoned"
                        | "SyncCommitContext"
                )
                | CoordinationError::Overlay(crate::OverlayError::Poisoned))
        ) {
            self.clear_commit_uploads(lane);
        }
        observation.finish(&result);
        result.map(|(result, _)| result)
    }

    /// Whether a wait before the next send may hold this commit back: it still
    /// has something to send and attempts left. A saved fence is an error.
    fn may_wait(
        &self,
        lane: &RetainedCommit,
        record: &Submission,
    ) -> Result<bool, CoordinationError> {
        if crate::recovery::sends_nothing(record) {
            return Ok(false);
        }
        let attempts = self
            .local(|local| local.commit_progress(lane.serial, lane.publication))?
            .attempts;
        let charged = CommitAttemptBudget::new(attempts, record).charged_attempts(attempts, record);
        Ok(charged < u64::from(DISPATCH_ATTEMPTS))
    }

    /// Accepts verified rebase inputs on a worker that shares the commit driver.
    ///
    /// # Cancellation safety
    /// Dropping the caller's wait closes the worker's channel. The worker
    /// checks cancellation before a bin PUT and keeps the driver until it exits.
    async fn accept_rebased(
        self: Arc<Self>,
        serial: u64,
        observation: Arc<Mutex<super::reporting::State>>,
        input: crate::recovery::RebaseInput,
        deadline: tokio::time::Instant,
        use_uploads: bool,
    ) -> Result<crate::publish::AcceptedManifest, crate::PublishError> {
        let driver = DriverGuard::share(&self.commit_driver, &self.floor_changed);
        let (worker, drive) = tokio::sync::watch::channel(());
        let engine = self.clone();
        let result = self
            .runtime
            .blocking_async(move || async move {
                use std::future::Future as _;
                let _driver = driver;
                let update = |change: &mut dyn FnMut(&mut Uploads)| {
                    engine.update_uploads(serial, |state| state.holds_commit(&observation), change)
                };
                let stopped =
                    || crate::PublishError::Coordination(Box::new(refused("SyncDeadline")));
                let check_put = |_| {
                    let lane_checked = engine.with_upload_lane(
                        serial,
                        |state| state.holds_commit(&observation),
                        |_| Ok(()),
                    );
                    if worker.is_closed() {
                        return Err(stopped());
                    }
                    super::super::check_object_attempt(engine.runtime.as_ref(), deadline, None)
                        .map_err(|_| stopped())?;
                    lane_checked.map_err(|error| crate::PublishError::Coordination(Box::new(error)))
                };
                let content = LocalContent(engine.content.as_ref());
                let uploads = UploadContext {
                    access: use_uploads.then_some(&update as UploadAccess<'_>),
                    check_put: Some(&check_put),
                    progress: engine.upload_progress.get().map(Box::as_ref),
                    retry_small: engine
                        .reference_repair
                        .get()
                        .is_some_and(|repair| repair.budget.used()),
                };
                let mut closed = std::pin::pin!(worker.closed());
                let mut accept = std::pin::pin!(input.accept(
                    engine.remote.as_ref(),
                    &content,
                    UploadMode::KeepAll(uploads)
                ));
                std::future::poll_fn(|cx| {
                    if closed.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(Err(stopped()));
                    }
                    accept.as_mut().poll(cx)
                })
                .await
            })
            .await;
        drop(drive);
        result.map_err(|_| {
            crate::PublishError::Coordination(Box::new(refused("SyncMaterializationLost")))
        })?
    }

    /// Drives a retained publication under the lane's deadline and retry policy.
    #[expect(
        clippy::too_many_lines,
        reason = "the poll gate, bounded drive and retained settlement are ordered under one driver holder"
    )]
    async fn drive_commit_inner(
        self: &Arc<Self>,
        lane: &RetainedCommit,
        secure: &mut (dyn SecureRandom + Send),
        delay: &mut (dyn RecoveryDelay + Send),
        drive: CommitDrive,
        options: SyncOptions,
        conflict: &super::reporting::Conflict,
    ) -> Result<(PublicationResult, Option<CommitResult>), CoordinationError> {
        // The wait belongs to the retained lane, so a handle kept from an
        // earlier engine, which knows no wait, must not drive its publication.
        let retained = self
            .state
            .lock()
            .map_err(|_| refused("SyncStatePoisoned"))?
            .holds_commit(&lane.observation);
        if !retained {
            // A fenced store reports its fence first, as the record's load does.
            self.local(|local| local.check_commit_lane(lane.serial))?;
            return Err(refused("SyncCommitContext"));
        }
        let next_poll = lane
            .observation
            .lock()
            .map_or(None, |state| state.next_poll);
        if next_poll.is_some_and(|next_poll| self.runtime.now() < next_poll) {
            // Inspected without a write: a load saves a new generation.
            let record =
                self.local(|local| local.inspect_commit_record(lane.serial, lane.publication))?;
            if self.may_wait(lane, &record)? {
                return Ok((crate::recovery::waiting_result(&record), None));
            }
        }
        let record = self.local(|local| local.commit_record(lane.serial, lane.publication))?;
        let deadline = self.deadline(options)?.min(lane.deadline);
        let handle = PublicationHandle {
            scope: record.scope.clone(),
            volume: record.volume.clone(),
            publication_id: record.publication_id,
        };
        let now = self.runtime.now();
        if matches!(drive, CommitDrive::Mount(_))
            && deadline.saturating_duration_since(now) < seam_deadline(ROOT_MAX_BYTES)
            && record.unavailable_exemptions < MAX_UNAVAILABLE_EXEMPTIONS
            && outage_window_active(lane, now)
            && self.may_wait(lane, &record)?
        {
            return Ok((crate::recovery::waiting_result(&record), None));
        }
        let writer = self.local(|local| Ok(local.writer_uuid()))?;
        let maps = Arc::new(DriveMaps::new(self.volume.clone()));
        #[cfg(test)]
        self.watch_drive_maps(&maps);
        self.verify_commit_record(&record, &lane.entries, deadline, conflict, None, &maps)
            .await
            .map_err(|error| self.commit_error(error, lane))?;
        let budget = if record.is_complete() {
            // Landing readback can resume after the attempt frames have been retired.
            None
        } else {
            let progress =
                self.local(|local| local.commit_progress(lane.serial, lane.publication))?;
            Some(CommitAttemptBudget::new(progress.attempts, &record))
        };
        let intent = match drive {
            CommitDrive::Direct(intent)
            | CommitDrive::Mount(intent)
            | CommitDrive::Start(intent)
            | CommitDrive::Background(intent) => intent,
        };
        let use_uploads = if matches!(drive, CommitDrive::Background(_) | CommitDrive::Mount(_)) {
            let mut state = self
                .state
                .lock()
                .map_err(|_| refused("SyncStatePoisoned"))?;
            if !state.holds_commit(&lane.observation) {
                // A fence that arrived during the wait for the driver comes first.
                self.local(|local| local.check_commit_lane(lane.serial))?;
                return Err(refused("SyncCommitContext"));
            }
            if matches!(drive, CommitDrive::Background(_)) {
                self.local(|local| {
                    local.check_commit_lane(lane.serial)?;
                    state.uploads.get_or_insert_with(Default::default);
                    Ok(())
                })?;
            }
            state.uploads.is_some()
        } else {
            false
        };
        let accept = |input| -> std::pin::Pin<Box<dyn Future<Output = _> + Send>> {
            Box::pin(self.clone().accept_rebased(
                lane.serial,
                lane.observation.clone(),
                input,
                deadline,
                use_uploads,
            ))
        };
        let mut journal = Journal::new(self, lane, deadline, drive, conflict.clone(), maps.clone());
        let parts = RecoveryParts {
            transport: self.remote.as_ref(),
            journal: &mut journal,
            publisher_keys: &self.trusted,
            signer: &self.key,
            secure,
            clock: self.wall.as_ref(),
            delay,
        };
        let mut result = bounded(
            self.runtime.as_ref(),
            deadline,
            Box::pin(crate::recovery::resume_store_publication(
                parts,
                &handle,
                intent,
                writer,
                budget,
                Some(&accept),
            )),
        )
        .await?
        .map_err(|error| match error {
            RecoveryError::Refused("SyncDeadline") => refused("SyncDeadline"),
            RecoveryError::Preparation(error) => super::super::preparation_error(error, false),
            error => CoordinationError::Recovery(error),
        })
        .map_err(|error| self.commit_error(error, lane))?;
        if let PublicationOutcome::Landed(done) = &result.outcome {
            let doc = granary_core::root::decode_root(&done.root)
                .map_err(|_| refused("SyncCommitSignature"))?;
            let mut entries = lane.entries.clone();
            let engine = self.clone();
            let manifest_root = doc.manifest_root;
            entries = self
                .runtime
                .blocking(move || {
                    let content = engine
                        .content
                        .with_deadline(engine.runtime.clone(), deadline);
                    build_landed_entries(manifest_root, &entries, &content)
                })
                .await
                .map_err(|_| refused("SyncMaterializationLost"))??;
            self.finish_landed_commit(
                lane,
                LandedProof {
                    boundary_seq: lane.boundary,
                    landed_root: done.id,
                    landed_seq: done.seq,
                    captured_entries: lane.entries.clone(),
                    entries,
                },
                SyncOptions {
                    deadline: Some(deadline),
                    ..options
                },
                &maps,
            )
            .await?;
            return Ok((result, Some(CommitResult::Ok)));
        }
        let retained = self.local(|local| local.commit_record(lane.serial, lane.publication))?;
        if result.admission_error().is_none()
            && !crate::recovery::deferred_answer_pending(&retained)
        {
            let attempts = self
                .local(|local| local.commit_progress(lane.serial, lane.publication))?
                .attempts;
            let charged = budget.map_or(attempts, |budget| {
                budget.charged_attempts(attempts, &retained)
            });
            if charged >= u64::from(crate::recovery::DISPATCH_ATTEMPTS) {
                result.outcome = PublicationOutcome::Exhausted;
            }
        }
        let terminal = if result.outcome == PublicationOutcome::Exhausted {
            self.local(|local| local.exhaust_commit(lane.serial, lane.boundary, lane.publication))?;
            self.clear_commit_uploads(lane);
            Some(CommitResult::Exhausted)
        } else if result.outcome != PublicationOutcome::Unresolved
            && terminal_non_landing(&retained)
            && !(crate::recovery::saved_reference_refusal(&retained)
                && self
                    .reference_repair
                    .get()
                    .is_some_and(|repair| repair.budget.permits(retained.publication_id)))
        {
            // An unresolved run does not end the commit: a later run tries
            // again.
            self.finish_rejected_commit(lane)?;
            Some(CommitResult::Failed)
        } else {
            None
        };
        Ok((result, terminal))
    }

    /// Wait for the first live commit state. A held lane refuses immediately;
    /// a latched store refuses as closed to mutations. Otherwise, wait for
    /// journal or staging pressure, quiescence without open write handles, or
    /// maximum age from the first dirty record, then construct and drive one
    /// commit cycle.
    /// # Errors
    /// `SyncCommitInFlight` for a held lane, `MutationsClosed` for a latched
    /// store, or deadline, readiness, capacity, authority, content or local
    /// persistence failures from construction and driving.
    pub async fn coalesce_commit(
        self: &Arc<Self>,
        options: SyncOptions,
        secure: &mut (dyn SecureRandom + Send),
    ) -> Result<PublicationResult, CoordinationError> {
        match self.live_wait(options).await.map_err(|(error, _)| error)? {
            Waited::Construct => {}
            Waited::LaneRetained => return Err(refused("SyncCommitInFlight")),
            Waited::Latched => return Err(crate::OverlayError::MutationsClosed.into()),
        }
        let lane = self.construct_commit(options, secure).await?;
        let mut delay = RuntimeSeams(self.runtime.as_ref());
        self.drive_commit(&lane, secure, &mut delay, RecoveryIntent::Continue, options)
            .await
    }

    /// Waits for a live coalescing decision or a refusal with its landing count.
    pub(super) async fn live_wait(
        &self,
        options: SyncOptions,
    ) -> Result<Waited, (CoordinationError, u64)> {
        loop {
            let floor = self.floor_changed.notified();
            tokio::pin!(floor);
            floor.as_mut().enable();
            let wake = self.coalesce_wake.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            #[cfg(test)]
            if let Some(hook) = self
                .before_live_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                hook();
            }
            let now = self.runtime.now();
            let state = self.live_step(|local| local.live_state(&options, now))?;
            #[cfg(test)]
            if let Some(hook) = self
                .after_live_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                hook();
            }
            match state {
                crate::writable_store::sync_engine::LiveState::Latched => {
                    return Ok(Waited::Latched);
                }
                crate::writable_store::sync_engine::LiveState::LaneHeld => {
                    return Ok(Waited::LaneRetained);
                }
                crate::writable_store::sync_engine::LiveState::Ready => {
                    return Ok(Waited::Construct);
                }
                crate::writable_store::sync_engine::LiveState::WaitUntil(Some(deadline)) => {
                    use std::future::Future as _;
                    let mut timer =
                        std::pin::pin!(self.runtime.sleep(deadline.saturating_duration_since(now)));
                    std::future::poll_fn(|cx| {
                        if floor.as_mut().poll(cx).is_ready()
                            || wake.as_mut().poll(cx).is_ready()
                            || self.runtime.now() >= deadline
                            || timer.as_mut().poll(cx).is_ready()
                        {
                            std::task::Poll::Ready(())
                        } else {
                            std::task::Poll::Pending
                        }
                    })
                    .await;
                }
                crate::writable_store::sync_engine::LiveState::Clean
                | crate::writable_store::sync_engine::LiveState::WaitUntil(None) => {
                    use std::future::Future as _;
                    std::future::poll_fn(|cx| {
                        if floor.as_mut().poll(cx).is_ready() || wake.as_mut().poll(cx).is_ready() {
                            std::task::Poll::Ready(())
                        } else {
                            std::task::Poll::Pending
                        }
                    })
                    .await;
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn live_wait_for_test(
        &self,
        options: SyncOptions,
    ) -> Result<&'static str, CoordinationError> {
        Ok(
            match self.live_wait(options).await.map_err(|(error, _)| error)? {
                Waited::Latched => "latched",
                Waited::LaneRetained => "lane_retained",
                Waited::Construct => "construct",
            },
        )
    }
}

/// A commit's publication and operation identities and its correlation id.
pub(super) type CommitIdentities = ([u8; 16], [u8; 16], Option<crate::CorrelationId>);

/// Reports bootstrap failures after construction has settled the upload state.
pub(super) fn commit_bootstrap_refusal(error: CoordinationError) -> CoordinationError {
    match error {
        CoordinationError::Recovery(RecoveryError::Authority(_) | RecoveryError::Bootstrap(_)) => {
            refused("SyncCommitBootstrap")
        }
        other => other,
    }
}

/// Draw a commit's identities; a correlation id that cannot be drawn is
/// reported and goes without.
pub(super) fn commit_identities(
    secure: &mut (impl SecureRandom + ?Sized),
) -> Result<CommitIdentities, CoordinationError> {
    let mut publication = [0; 16];
    let mut operation = [0; 16];
    secure
        .fill(&mut publication)
        .map_err(|_| refused("IntentEntropyUnavailable"))?;
    secure
        .fill(&mut operation)
        .map_err(|_| refused("IntentEntropyUnavailable"))?;
    let operation_id = if let Ok(id) = crate::CorrelationId::draw(secure) {
        Some(id)
    } else {
        crate::observe::op_failed(
            crate::OperationKind::Session,
            crate::FailureClass::Unavailable,
        );
        None
    };
    Ok((publication, operation, operation_id))
}

pub(crate) struct RuntimeSeams<'a, E>(pub(crate) &'a E);
impl<E: SyncRuntime> RecoveryDelay for RuntimeSeams<'_, E> {
    fn jitter(&mut self, ceiling: Duration) -> Duration {
        use granary_core::rng::Rng as _;
        let bound = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(RuntimeRng(self.0).below(bound.saturating_add(1)))
    }
    fn wait(
        &mut self,
        duration: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(self.0.sleep(duration))
    }
}

pub(crate) fn build_landed_entries(
    root: GrainId,
    entries: &[crate::OverlayEntry],
    source: &impl SyncContent,
) -> Result<Vec<crate::OverlayEntry>, CoordinationError> {
    build_landed_entries_charged(root, entries, source, &mut |_| Ok(()))
}

/// [`build_landed_entries`], also giving `charge` each entry before it is
/// kept, for a tree whose expansion nothing has bounded yet.
pub(crate) fn build_landed_entries_charged(
    root: GrainId,
    entries: &[crate::OverlayEntry],
    source: &impl SyncContent,
    charge: &mut dyn FnMut(&crate::OverlayEntry) -> Result<(), CoordinationError>,
) -> Result<Vec<crate::OverlayEntry>, CoordinationError> {
    granary_core::manifest::validate_dir_tree(&root, &|id| source.get(id).ok())
        .map_err(|_| refused("SyncCommitManifest"))?;
    let index: std::collections::BTreeMap<_, _> = entries
        .iter()
        .map(|entry| (entry.path.as_slice(), entry))
        .collect();
    crate::writable_store::capture::overlay_base_entries_charged(
        source,
        root,
        &|path, kind| {
            index
                .get(path)
                .filter(|old| std::mem::discriminant(&old.kind) == std::mem::discriminant(kind))
                .map_or(0, |old| old.inode)
        },
        &mut |size, grains| {
            let payload = granary_core::manifest::node::file_payload(size, grains)
                .map_err(|_| refused("SyncCommitManifest"))?;
            source.remember_payload(GrainId::of(&payload), size, grains)
        },
        charge,
        &|| refused("SyncCommitNamespace"),
    )
}

#[cfg(test)]
mod tests;
