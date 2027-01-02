// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use crate::{
    AuthorityError, HttpStore, PublicationStore, PublicationStoreError, PublishRequest,
    PublishResponse, StatusResponse,
};
use granary_core::{
    binstore::BinStore,
    clock::Clock,
    grainsource::GrainSource,
    hash::GrainId,
    history_point::{HistoryBinding, HistoryPoint},
    retained_submission::{Completion, MAX_CANDIDATES, Scope, Submission},
    root::VolumeName,
    rootstore::{RootStore, RootStoreError},
    secure_random::SecureRandom,
};
use granary_store::crypto::{SigningKey, TrustedKeys};
use std::{collections::BTreeMap, future::Future, pin::Pin, time::Duration};

/// Charged dispatches per ordinary drive, or across the lifetime of one mount commit.
pub(crate) const DISPATCH_ATTEMPTS: u32 = 8;
pub(crate) const MAX_UNAVAILABLE_EXEMPTIONS: u16 = 64;
// A replacement keeps only candidates that may have been sent. The attempt
// budget of one mount commit leaves room in its record for a replacement.
const _: () =
    assert!(DISPATCH_ATTEMPTS as usize + (MAX_UNAVAILABLE_EXEMPTIONS as usize) < MAX_CANDIDATES);
/// The longest wait between two sends of one drive. A longer one ends the drive.
pub(crate) const MAX_RESEND_BACKOFF: Duration = Duration::from_secs(5);

/// One repair allowance owned by a start or recovery invocation.
#[derive(Debug)]
pub(crate) struct ReferenceRepairBudget {
    used: std::sync::atomic::AtomicBool,
    acknowledged: Option<[u8; 16]>,
}

impl ReferenceRepairBudget {
    /// Creates an allowance while excluding the explicitly acknowledged boundary.
    pub(crate) fn new(acknowledged: Option<[u8; 16]>) -> Self {
        Self {
            used: std::sync::atomic::AtomicBool::new(false),
            acknowledged,
        }
    }

    /// Whether this boundary follows automatic repair, even after its allowance is spent.
    pub(crate) fn permits(&self, publication: [u8; 16]) -> bool {
        self.acknowledged != Some(publication)
    }

    /// Claims the invocation's sole repair before invalidating any hints.
    pub(crate) fn take(&self, publication: [u8; 16]) -> bool {
        self.permits(publication) && !self.used.swap(true, std::sync::atomic::Ordering::AcqRel)
    }

    /// Whether preparation must use the small retry packing target.
    pub(crate) fn used(&self) -> bool {
        self.used.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Lowers a saved exemption count to the durable attempts that could have earned it.
pub(crate) fn backed_exemptions(attempts: u64, record: &Submission) -> u16 {
    record
        .unavailable_exemptions
        .min(u16::try_from(attempts).unwrap_or(u16::MAX))
}

/// The durable attempt and exemption counts at the start of a mount commit drive.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CommitAttemptBudget {
    attempts: u64,
    exemptions: u16,
}

impl CommitAttemptBudget {
    /// Captures the counts before the drive reserves another attempt.
    pub(crate) fn new(attempts: u64, record: &Submission) -> Self {
        Self {
            attempts,
            exemptions: backed_exemptions(attempts, record),
        }
    }

    /// Counts durable attempts after crediting exempt answers. Once `attempts`
    /// has grown, `record` must hold a count that the drive lowered on load.
    pub(crate) fn charged_attempts(self, attempts: u64, record: &Submission) -> u64 {
        let exemptions = record
            .unavailable_exemptions
            .min(MAX_UNAVAILABLE_EXEMPTIONS);
        // Excess saved exemptions cannot credit new sends in this drive.
        let saved_credit = u64::from(exemptions.min(self.exemptions)).min(self.attempts);
        let new_credit = u64::from(exemptions.saturating_sub(self.exemptions))
            .min(attempts.saturating_sub(self.attempts));
        attempts.saturating_sub(saved_credit + new_credit)
    }
}

/// Evidence that a validated retained generation rules out every candidate write.
#[derive(Debug)]
pub struct NoWriteProof {
    publication: [u8; 16],
    candidate: granary_core::hash::GrainId,
    attempts: u64,
}
impl NoWriteProof {
    /// Derive from a retained submission whose classified answers prove no write.
    /// The caller supplies a freshly loaded generation and the journal attempt
    /// count under the commit lock. Replacement requires that count unchanged.
    #[must_use]
    pub fn from_submission(record: &Submission, attempts: u64) -> Option<Self> {
        granary_core::retained_submission::validate(record).ok()?;
        (!record.is_complete() && !super::publication_uncertain(record)).then(|| Self {
            publication: record.publication_id,
            candidate: granary_core::hash::GrainId::of(&record.frozen.initial_root),
            attempts,
        })
    }
    pub(crate) fn matches(
        &self,
        publication: [u8; 16],
        candidate: granary_core::hash::GrainId,
        attempts: u64,
    ) -> bool {
        self.publication == publication && self.candidate == candidate && self.attempts == attempts
    }
}

/// Evidence authorizing archival and rejection of an unlanded boundary.
#[derive(Debug)]
pub enum RejectionProof {
    NoWrite(NoWriteProof),
    NeverLanded(super::NeverLandedProof),
}
impl RejectionProof {
    pub(crate) fn matches(&self, publication: [u8; 16], candidate: GrainId, attempts: u64) -> bool {
        match self {
            Self::NoWrite(proof) => proof.matches(publication, candidate, attempts),
            Self::NeverLanded(proof) => proof.matches(publication, candidate, attempts),
        }
    }
    pub(crate) fn matches_submission(&self, record: &Submission) -> bool {
        match self {
            Self::NoWrite(proof) => NoWriteProof::from_submission(record, proof.attempts)
                .is_some_and(|fresh| {
                    fresh.matches(proof.publication, proof.candidate, proof.attempts)
                }),
            Self::NeverLanded(proof) => proof.matches_submission(record),
        }
    }
}

/// Retry-free authority and immutable object operations. Implementations must
/// preserve the checks and whole-call bounds of the HTTP adapter.
pub trait AuthorityTransport: RootStore + BinStore {
    /// Send exactly once; an error supplies no no-write evidence.
    /// # Cancellation safety
    /// Dropping may leave a decided request. The journal must precede this call.
    fn publish_once(
        &self,
        request: &PublishRequest,
    ) -> impl Future<Output = Result<PublishResponse, AuthorityError>> + Send;
    /// Read a diagnostic snapshot, never trusted head or landing evidence.
    /// # Cancellation safety
    /// Dropping abandons this observation and changes no client state.
    fn status_once(
        &self,
        volume: &str,
    ) -> impl Future<Output = Result<StatusResponse, AuthorityError>> + Send;
    /// One bounded root read, with no automatic retry.
    /// # Cancellation safety
    /// Dropping leaves the journal's probe-started marker unresolved.
    fn probe_root_once(
        &self,
        volume: &str,
        seq: u64,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, RootStoreError>> + Send;
}
impl AuthorityTransport for HttpStore {
    async fn publish_once(&self, r: &PublishRequest) -> Result<PublishResponse, AuthorityError> {
        HttpStore::publish_once(self, r).await
    }
    async fn status_once(&self, v: &str) -> Result<StatusResponse, AuthorityError> {
        HttpStore::status_once(self, v).await
    }
    async fn probe_root_once(&self, v: &str, n: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        HttpStore::probe_root_once(self, v, n).await
    }
}

/// Full-generation barriers under one exclusive owner. A failed mutation must
/// poison the handle; only a fresh handle and a synced load may resume it.
/// The history point is optional and exempt from both rules.
pub trait PublicationJournal: GrainSource {
    /// Whether this admitted journal has an unused automatic reference repair allowance.
    /// This query does not claim the allowance or mutate durable state.
    fn permits_reference_repair(&self) -> bool {
        false
    }
    /// Claims the caller's repair allowance and invalidates stale upload hints.
    /// A resumed transition consumes the allowance without invalidating new confirmations.
    /// Journals without an admitted live boundary leave repair disabled.
    /// # Errors
    /// Ownership, deadline or durable invalidation failure.
    /// # Cancellation safety
    /// A worker may finish invalidation after cancellation; the old refusal remains retryable.
    fn begin_reference_repair(
        &mut self,
        _pending: bool,
    ) -> impl Future<Output = Result<bool, RecoveryError>> {
        async { Ok(false) }
    }
    /// Check the caller's remaining budget before reserving a publish attempt.
    /// # Errors
    /// The remaining drive budget cannot cover the journal's dispatch floor.
    fn check_dispatch_deadline(&self, _root_bytes: u64) -> Result<(), RecoveryError> {
        Ok(())
    }
    /// Keep checking the dispatch deadline once all unavailable exemptions are spent.
    fn check_dispatch_deadline_at_cap(&self) -> bool {
        false
    }
    /// Observe an additional attempt after its durable save, immediately before dispatch.
    fn retry(&mut self, _attempt: u32, _reason: crate::RetryReason) {}
    /// Decide after a checked answer that asks for a later send whether a live
    /// drive can exempt it from the dispatch budget, and plan that send.
    /// Ordinary recovery charges every send.
    fn unavailable_window_open(&mut self, _answer: PublishResponse) -> bool {
        false
    }
    /// Keep every live drive of this publication from sending it again before
    /// the server's `Retry-After` has passed. Ordinary recovery ignores it.
    fn defer_resend(&mut self, _retry_after: Duration) {}
    /// Time left until this publication may be sent again.
    fn resend_wait(&self) -> Duration {
        Duration::ZERO
    }
    /// Refuse generic recovery of a publication owned by an open mount commit.
    /// # Errors
    /// Journal custody, decoding, read failure or mount ownership.
    fn check_generic_resume(&mut self, _record: &Submission) -> Result<(), PublicationStoreError> {
        Ok(())
    }
    /// Durable mount dispatch reservations; ordinary publications have no lifetime cap.
    /// # Errors
    /// Missing boundary, fencing, custody or journal read failure.
    fn commit_attempts(
        &mut self,
        _publication: [u8; 16],
    ) -> Result<Option<u64>, PublicationStoreError> {
        Ok(None)
    }
    /// Load the exact scope, refuse unresolved foreign scopes, and sync a fresh generation.
    /// # Errors
    /// Ownership, decoding or persistence failure.
    fn load(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError>;
    /// Load the selected record before starting a publication. A plain store
    /// also checks mount state if a new publication can replace the record.
    /// # Errors
    /// Selection, mount-state refusal or persistence failure.
    fn load_for_begin(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.load(scope, volume)
    }
    /// Checks whether a finished publication may be replaced without advancing its generation.
    /// # Errors
    /// Selection, mount-state or journal failure, or a journal that cannot check this operation.
    fn check_can_replace_completion(
        &mut self,
        _scope: &Scope,
        _volume: &VolumeName,
    ) -> Result<(), RecoveryError> {
        Err(RecoveryError::Invalid(
            "journal cannot check replacement of a completion",
        ))
    }
    /// Begin without overwriting an unresolved publication in any scope.
    /// # Errors
    /// Ownership, identity, format or persistence failure.
    fn begin(&mut self, record: &Submission) -> Result<(), PublicationStoreError>;
    /// Select the manifest for a rebase. Store commits recompute their sealed
    /// namespace; whole-tree publications retain their frozen target.
    /// # Errors
    /// Invalid ancestry, conflicting names or unavailable content.
    /// # Cancellation safety
    /// Dropping may leave immutable objects cached; the retained record is unchanged.
    fn rebase_manifest(
        &mut self,
        frozen: &granary_core::retained_submission::FrozenIntent,
        _parent: Option<granary_core::hash::GrainId>,
        _seq: u64,
    ) -> impl Future<Output = Result<granary_core::hash::GrainId, PublicationStoreError>> {
        async {
            granary_core::root::decode_root(&frozen.initial_root)
                .map(|doc| doc.manifest_root)
                .map_err(|error| PublicationStoreError {
                    path: "journal".into(),
                    kind: crate::PublicationStoreErrorKind::Refused,
                    reason: error.to_string(),
                })
        }
    }
    /// Replace a generation of the same publication and preserve frozen intent,
    /// except that the replacement may clear `source_directory`.
    /// # Errors
    /// Stale generation, terminal completion, format or persistence failure.
    fn replace(
        &mut self,
        generation: u64,
        record: &Submission,
    ) -> impl Future<Output = Result<(), PublicationStoreError>>;
    /// The scheduling clock of this journal's caller. It spaces the saves of
    /// the history point.
    fn now(&self) -> tokio::time::Instant;
    /// Load the last recorded version for `binding`. A point that cannot be
    /// read is no point. A mount skips the file while another read is running.
    /// Like `replace`, this blocks on file operations in `PublicationStore`
    /// and `RecoveryJournal`.
    /// # Cancellation safety
    /// Dropping the future cannot interrupt a blocking file operation.
    fn load_history(
        &mut self,
        binding: HistoryBinding,
    ) -> impl Future<Output = Option<HistoryPoint>>;
    /// Remember the checked `point` for `binding` and try to replace its
    /// file. The caller has checked `point` and every version before it.
    /// A failed write leaves the point in memory and the journal usable.
    /// Like `replace`, this blocks on file operations in `PublicationStore`
    /// and `RecoveryJournal`.
    /// # Cancellation safety
    /// Dropping the future cannot interrupt a blocking file operation. On a
    /// mount, an offloaded write may finish after the future is dropped.
    fn put_history(
        &mut self,
        binding: HistoryBinding,
        point: HistoryPoint,
    ) -> impl Future<Output = ()>;
    /// Returns the journal's verified set for structure-only reconstruction.
    /// The merged candidate may reference only verified or head-mapped objects.
    /// `None`, the default, keeps the whole verified closure walk.
    fn recovered(&mut self) -> Option<&mut RecoveredObjects> {
        None
    }
    /// Store one object the recovery verified; only a journal with a
    /// verified set holds a store to receive it. An object that is already
    /// there is never written again: a valid one is success, any other is
    /// left as it is and is an error.
    /// # Errors
    /// `Refused` without a verified set; `Corrupt` when the stored object does
    /// not match its id; `Io` when it cannot be read, or a missing one cannot
    /// be written.
    fn put_recovered(&mut self, _id: &GrainId, _bytes: &[u8]) -> Result<(), PublicationStoreError> {
        Err(PublicationStoreError {
            path: "journal".into(),
            kind: crate::PublicationStoreErrorKind::Refused,
            reason: "no recovered object store".into(),
        })
    }
}

/// The objects a recovery verified itself before storing them: structure
/// nodes found in their own root's signed binmap, the prepared root's novel
/// file grains, and the nodes a merge built from those. An object merely
/// present in the store is never a member. The writer is the recovering
/// store's own, the only one a selected publication may sign as.
#[derive(Debug, Default)]
pub struct RecoveredObjects {
    pub(super) writer: Option<[u8; 16]>,
    /// The live journal verifies the frozen input inside its rebase.
    pub(crate) verifies_frozen: bool,
    pub(crate) verified: BTreeMap<GrainId, usize>,
    pub(super) payloads: BTreeMap<GrainId, granary_core::manifest::FileGrains>,
}
impl PublicationJournal for PublicationStore<'_> {
    fn check_generic_resume(&mut self, record: &Submission) -> Result<(), PublicationStoreError> {
        self.check_generic_resume(record)
    }
    fn load(
        &mut self,
        s: &Scope,
        v: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.load(s, v)
    }
    /// Checks mount state before advancing the generation for a new publication.
    fn load_for_begin(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.load_selected(
            scope,
            volume,
            crate::publication_store::LoadSelection::Begin,
        )
    }
    /// Checks selection and mount ownership before preparing a replacement.
    fn check_can_replace_completion(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<(), RecoveryError> {
        match self.inspect_for_begin(scope, volume)? {
            Some(record) if record.is_complete() => Ok(self.check_no_local_work(scope, volume)?),
            Some(_) => Err(RecoveryError::Invalid("publication is not complete")),
            None => Err(RecoveryError::Invalid("no finished publication to replace")),
        }
    }
    fn begin(&mut self, r: &Submission) -> Result<(), PublicationStoreError> {
        self.begin(r)
    }
    async fn replace(&mut self, g: u64, r: &Submission) -> Result<(), PublicationStoreError> {
        self.replace(g, r)
    }
    fn now(&self) -> tokio::time::Instant {
        crate::SyncRuntime::now(&crate::TokioSyncRuntime)
    }
    async fn load_history(&mut self, binding: HistoryBinding) -> Option<HistoryPoint> {
        self.history().load(binding)
    }
    async fn put_history(&mut self, binding: HistoryBinding, point: HistoryPoint) {
        self.history().put(binding, point);
    }
}

/// Authorizes a new read cycle after an interrupted or retained unresolved probe, or loaded rebase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryIntent {
    Continue,
    ExplicitRecovery,
}
/// Exact local publication selection; credential continuity is caller-declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationHandle {
    pub scope: Scope,
    pub volume: VolumeName,
    pub publication_id: [u8; 16],
}
/// Retained result of an invocation. No variant except Landed releases content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationOutcome {
    /// Identifies the version that landed, using the stored envelope and ID for a store-proven landing.
    Landed(Completion),
    Pending,
    Refused,
    Unresolved,
    BackendError,
    /// A mount commit consumed its durable dispatch budget.
    Exhausted,
}
/// Durable selection, checked last response and conservative uncertainty.
#[derive(Debug, Clone)]
pub struct PublicationResult {
    /// Nonshipping observation identity, without another mutating journal load.
    #[cfg(feature = "publish-restart-tests")]
    pub restart_record: Option<granary_core::retained_submission::Submission>,
    pub handle: PublicationHandle,
    pub outcome: PublicationOutcome,
    /// Numbered root bytes authenticated by this invocation's chain walk.
    /// A completion found by the chain walk already carries this envelope and its ID.
    pub stored_root: Option<Vec<u8>>,
    pub response: Option<PublishResponse>,
    /// Whether a candidate may still land or a saved answer still needs classification.
    /// A proven-lost candidate is released and contributes no uncertainty.
    pub uncertain: bool,
    pub diagnostic: Option<String>,
    /// What replaced the parent of this publication, if that stopped it.
    pub overtaken_by: Option<Overtaken>,
    /// The object that was gone from the local store or damaged when it was
    /// packed again, if that stopped the publication. See
    /// [`PublishError::LocalObjectChanged`](crate::PublishError::LocalObjectChanged).
    pub lost_object: Option<GrainId>,
}
/// The state of a volume whose newest version is no longer a publication's
/// parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overtaken {
    /// The verified newest version, or `None` if the volume has no version.
    pub newest: Option<crate::VolumeVersion>,
}
impl PublicationResult {
    pub(crate) fn admission_error(&self) -> Option<crate::CoordinationError> {
        crate::CoordinationError::admission_refusal(
            self.response?,
            self.handle.publication_id,
            self.uncertain,
        )
    }

    /// Reports a lost object or construction workspace exhaustion from
    /// recovery, with `RecoveryPublicationUnresolved` for other outcomes.
    pub(crate) fn unresolved_error(&self) -> crate::CoordinationError {
        if let Some(id) = self.lost_object {
            return crate::CoordinationError::Recovery(RecoveryError::Preparation(
                crate::PublishError::LocalObjectChanged { id },
            ));
        }
        // The refusal itself, or as the publication journal reports it. The
        // whole text is compared, because a remote's error text can end
        // with any words.
        let exhausted = matches!(
            self.diagnostic.as_deref(),
            Some("SyncWorkspaceExhausted" | "publication journal: journal: SyncWorkspaceExhausted")
        );
        crate::CoordinationError::Refused(if exhausted {
            "SyncWorkspaceExhausted"
        } else {
            "RecoveryPublicationUnresolved"
        })
    }

    /// Construct a result without a retained observation record.
    #[must_use]
    pub fn new(
        handle: PublicationHandle,
        outcome: PublicationOutcome,
        response: Option<PublishResponse>,
        uncertain: bool,
        diagnostic: Option<String>,
    ) -> Self {
        Self {
            #[cfg(feature = "publish-restart-tests")]
            restart_record: None,
            handle,
            outcome,
            stored_root: None,
            response,
            uncertain,
            diagnostic,
            overtaken_by: None,
            lost_object: None,
        }
    }
}
/// A local failure or bootstrap refusal. Journal errors stop all network work.
#[derive(Debug)]
pub enum RecoveryError {
    Journal(PublicationStoreError),
    Record(granary_core::retained_submission::Error),
    Authority(AuthorityError),
    Preparation(crate::PublishError),
    Entropy(granary_core::secure_random::EntropyUnavailable),
    Bootstrap(Box<StatusResponse>),
    Invalid(&'static str),
    /// Local policy refused recovery work.
    Refused(&'static str),
    /// The volume's verified newest version, `None` for an empty volume, is
    /// not the one this whole-tree publication was started on.
    ParentChanged(Option<crate::VolumeVersion>),
    /// The remote history failed verification: an untrusted head, a broken
    /// ancestry, a missing or mismatched sheaf. The rule is a fixed phrase.
    /// Distinct from [`Self::Invalid`], which is a failure of local state.
    RemoteIntegrity(&'static str),
    /// An authenticated chain contradicts the completed content or receipt at this sequence.
    LandingConflict(u64),
    /// A completion read found a root without a trusted signature at this sequence and ID.
    UntrustedHead(u64, GrainId, granary_store::crypto::MissingRootSigner),
    /// The newest root needs a trusted signature before recovery can continue.
    MissingHeadSigner(granary_store::crypto::MissingRootSigner),
    Remote(RootStoreError),
}

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Journal(e) => write!(f, "publication journal: {e}"),
            Self::Record(e) => write!(f, "retained publication: {e}"),
            Self::Authority(e) => write!(f, "authority: {e}"),
            Self::Preparation(e) => write!(f, "preparation: {e}"),
            Self::Entropy(e) => e.fmt(f),
            Self::Bootstrap(s) => write!(f, "bootstrap refused: {s:?}"),
            Self::Invalid(s) | Self::Refused(s) | Self::RemoteIntegrity(s) => f.write_str(s),
            Self::ParentChanged(Some(newest)) => {
                write!(
                    f,
                    "the newest version is now seq={} id={}",
                    newest.seq, newest.id
                )
            }
            Self::ParentChanged(None) => f.write_str("the volume has no version any more"),
            Self::Remote(e) => write!(f, "remote: {e}"),
            Self::LandingConflict(_) => f.write_str("stored landing mismatch"),
            Self::UntrustedHead(seq, _, missing) => {
                write!(f, "version {seq} could not be verified because {missing}")
            }
            Self::MissingHeadSigner(missing) => {
                write!(
                    f,
                    "the newest version could not be verified because {missing}"
                )
            }
        }
    }
}
impl std::error::Error for RecoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Journal(e) => Some(e),
            Self::Record(e) => Some(e),
            Self::Authority(e) => Some(e),
            Self::Preparation(e) => Some(e),
            Self::Entropy(e) => Some(e),
            Self::Remote(e) => Some(e),
            Self::Bootstrap(_)
            | Self::Invalid(_)
            | Self::Refused(_)
            | Self::ParentChanged(_)
            | Self::LandingConflict(_)
            | Self::UntrustedHead(..)
            | Self::MissingHeadSigner(_)
            | Self::RemoteIntegrity(_) => None,
        }
    }
}
impl From<PublicationStoreError> for RecoveryError {
    fn from(value: PublicationStoreError) -> Self {
        Self::Journal(value)
    }
}
impl From<granary_core::retained_submission::Error> for RecoveryError {
    fn from(value: granary_core::retained_submission::Error) -> Self {
        Self::Record(value)
    }
}
impl From<AuthorityError> for RecoveryError {
    fn from(value: AuthorityError) -> Self {
        Self::Authority(value)
    }
}
impl From<crate::PublishError> for RecoveryError {
    fn from(value: crate::PublishError) -> Self {
        Self::Preparation(value)
    }
}
impl From<granary_core::secure_random::EntropyUnavailable> for RecoveryError {
    fn from(value: granary_core::secure_random::EntropyUnavailable) -> Self {
        Self::Entropy(value)
    }
}
impl From<RootStoreError> for RecoveryError {
    fn from(value: RootStoreError) -> Self {
        Self::Remote(value)
    }
}

/// Injected jitter and waiting. The coordinator clamps every draw to its ceiling.
pub trait RecoveryDelay {
    fn jitter(&mut self, ceiling: Duration) -> Duration;
    /// # Cancellation safety
    /// Dropping a wait leaves the already journaled continuation unchanged.
    fn wait(&mut self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}
/// Production delay with an explicitly supplied randomness seam.
#[derive(Debug)]
pub struct RecoveryBackoff<R> {
    pub rng: R,
}
impl<R: granary_core::rng::Rng> RecoveryDelay for RecoveryBackoff<R> {
    fn jitter(&mut self, ceiling: Duration) -> Duration {
        let bound = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(self.rng.below(bound.saturating_add(1)))
    }
    fn wait(&mut self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = tokio::time::timeout(duration, std::future::pending::<()>()).await;
        })
    }
}
/// All authority, ownership, trust, identity and time inputs are explicit.
pub struct RecoveryParts<'a, T, J> {
    pub transport: &'a T,
    pub journal: &'a mut J,
    pub publisher_keys: &'a TrustedKeys,
    pub signer: &'a SigningKey,
    pub secure: &'a mut (dyn SecureRandom + Send),
    pub clock: &'a dyn Clock,
    pub delay: &'a mut (dyn RecoveryDelay + Send),
}
impl<T, J> std::fmt::Debug for RecoveryParts<'_, T, J> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryParts").finish_non_exhaustive()
    }
}
