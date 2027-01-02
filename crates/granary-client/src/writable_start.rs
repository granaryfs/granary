// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Ordered writable admission, with a single owned signer and one-use attachment.

// @file-disposition: STAYS — admission and the writable backend share the owned signer and one-use attachment invariant; shutdown finishing and sync execution live in child modules.

use crate::SyncRuntime as _;
use crate::authority_transport::{AuthorityError, StatusRefusal, StatusResponse};
use crate::mount::MountMetrics;
use crate::observe::{self, FailureClass, OperationKind};
use crate::publication_store::StoreOpenError;
use crate::{
    Cache, CacheOrigin, CoordinationError, FaultControl, HANDSHAKE_REFUSED_REMEDY, HttpStore,
    IntentCompletion, IntentReply, IntentTransportError, MountError, MountOptions, MountSession,
    OverlayConfig, OverlayEntry, OverlayError, OverlayIo, OverlayKind, PendingIntent,
    SharedWritableStore, Store, WritableStore,
};
use granary_core::{
    binstore::BinStore,
    clock::Clock,
    hash::GrainId,
    intent,
    overlay_journal::{JournalHeader, JournalVersion},
    overlay_ownership::{Operation, Phase},
    retained_submission::Scope,
    rng::Rng,
    root::{self, RootDoc, RootSig, VolumeName},
    rootstore::RootStore,
    secure_random::SecureRandom,
};
use granary_store::crypto::{self, SigningKey, TrustedKeys};
use std::path::{Path, PathBuf};

mod finish;
#[cfg(test)]
pub(crate) use finish::{
    FinishFault, FinishHooks, finish_hooks_for_test, finish_report_for_test,
    late_local_work_for_test,
};
pub(crate) mod shared_finish;
#[cfg(test)]
pub(crate) use shared_finish::finish_future_sizes_for_test;
mod sync;
#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_NOTICE_THREAD_START: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) use sync::StartObservation;
pub(crate) use sync::{AdoptionWalk, ReportState};
#[cfg(test)]
pub(crate) use sync::{
    GateAction, GateOutcome, InstallEffect, KernelTime, Projected, ViewGate, ViewInstallError,
    adoption_verdict, rebuild_verdict, rebuild_view,
};
pub use sync::{MountSyncContent, ViewBinding, ViewMode, sync_mount_error};

/// The caller's one process-credential snapshot; presentation uid/gid are separate.
#[derive(Debug, Clone, Copy)]
pub struct WritableProcess {
    pub ruid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub set_id_tainted: bool,
}

/// What a writable mount's successful file or directory sync, or synchronous
/// write, has made true when it answers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SyncProfile {
    /// The synced bytes are registered with the authority; a later commit
    /// publishes them.
    #[default]
    DurablePrepared,
    /// The sync answers only on its own publication, landed and installed
    /// as the mount's view.
    Published,
}

/// Raw admission operands. The local loader runs only after posture validation.
#[derive(Debug)]
pub struct WritableStart<'a> {
    pub volume: VolumeName,
    pub process: WritableProcess,
    pub force: bool,
    pub mountpoint: &'a Path,
    pub root_key: Option<[u8; 32]>,
    pub manifest_root: Option<GrainId>,
    pub trust_server: bool,
    pub options: MountOptions,
    pub seq: Option<u64>,
    pub seed: Option<&'a Path>,
    pub certificate: Option<&'a Path>,
    pub credential_key: Option<&'a Path>,
    pub scope: Option<Scope>,
    pub store: Option<&'a Path>,
    /// Consent to finish other journal work without this exact refused commit.
    pub acknowledge_missing_commit: Option<[u8; 16]>,
    pub cache: Option<&'a Path>,
    pub cache_origin: CacheOrigin,
    pub cache_quota: u64,
    pub contention_threshold: crate::ContentionThreshold,
    pub construction_workspace_bytes: u64,
    pub overlay_cap_bytes: u64,
    pub reset_floor: bool,
    pub policy: granary_vfs::AttrPolicy,
    pub euid: u32,
    pub sync_profile: SyncProfile,
    pub view: ViewMode,
}

/// Why a writable mount did not start, under a stable refusal name. Where the
/// failed step has them, a variant also holds details of the refusal.
#[derive(Debug)]
pub enum WritableStartError {
    Refused(&'static str, FailureClass),
    /// A named refusal together with the reason the failed step gave.
    RefusedBecause {
        name: &'static str,
        class: FailureClass,
        reason: String,
    },
    /// The mountpoint does not exist.
    MountpointMissing {
        path: PathBuf,
    },
    /// The store root's access bits are incompatible with a writable mount.
    StoreRootMode {
        path: PathBuf,
        mode: u32,
    },
    /// The volume has local state under a different endpoint or credential context.
    WritableStoreScopeDiffers {
        path: PathBuf,
        volume: VolumeName,
        requested: Box<Scope>,
        /// Decoded, unauthenticated store data for the operator to recognise.
        recorded: Option<Box<Scope>>,
    },
    /// A later fenced commit must be settled before this writer can finish its saved sync.
    CommitRecoveryRequired {
        writer: [u8; 16],
    },
    /// A proved refusal whose changes are missing from the mount state.
    UnpublishedCommit {
        publication_id: [u8; 16],
        other_changes: bool,
    },
    ReadView(MountError),
    Coordination(CoordinationError),
}
impl WritableStartError {
    /// Returns the stable refusal name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Refused(name, _)
            | Self::RefusedBecause { name, .. }
            | Self::Coordination(
                CoordinationError::Refused(name)
                | CoordinationError::Overlay(OverlayError::Refused(name))
                | CoordinationError::Codec(granary_core::overlay_ownership::Error(name)),
            ) => name,
            Self::MountpointMissing { .. } => "MountpointNotFound",
            Self::UnpublishedCommit { .. } => "RecoveryUnpublishedCommit",
            Self::Coordination(CoordinationError::Overlay(
                OverlayError::CutOperationAcrossOwedCommit(_),
            )) => "cut operation across owed commit",
            Self::Coordination(error) if is_past_path_limit(error) => "path bounds",
            // Modes that the later custody check used to refuse keep its name.
            Self::StoreRootMode { mode, .. } if mode & 0o722 == 0o700 => "unmerged custody",
            Self::StoreRootMode { .. } => "WritableStoreInputRefused",
            Self::WritableStoreScopeDiffers { .. } => "WritableStoreScopeDiffers",
            Self::ReadView(MountError::NoTrustMode) => "NoTrustMode",
            Self::ReadView(MountError::ConflictingTrustModes) => "ConflictingTrustModes",
            Self::ReadView(MountError::StaleHead { .. }) => "StaleHead",
            Self::ReadView(MountError::CachedRootEquivocation { .. }) => "CachedRootEquivocation",
            Self::ReadView(MountError::DegradedCacheRefused) => "DegradedCacheRefused",
            Self::ReadView(MountError::Resolve(crate::ResolveError::NoHead)) => "NoHead",
            Self::ReadView(MountError::Anchor(_)) => "ZeroKey",
            Self::ReadView(MountError::ReservedSeqCandidate { .. }) => "ReservedSeqCandidate",
            Self::ReadView(MountError::FloorNotPersisted { .. }) => "FloorNotPersisted",
            Self::ReadView(MountError::Resolve(crate::ResolveError::BadSignature { .. })) => {
                "BadSignature"
            }
            Self::ReadView(MountError::Resolve(crate::ResolveError::UnknownSigner { .. })) => {
                "UnknownSigner"
            }
            Self::ReadView(_) => "WritableReadViewRefused",
            Self::Coordination(CoordinationError::Fenced { .. }) => "IntentFenced (ESTALE)",
            Self::Coordination(CoordinationError::RefusalReportsPending { .. }) => {
                "WritableRefusalReportsPending"
            }
            Self::CommitRecoveryRequired { .. } | Self::Coordination(_) => {
                "WritableRecoveryRequired"
            }
        }
    }
    /// Classifies a writable startup failure for reporting.
    #[must_use]
    pub fn class(&self) -> FailureClass {
        match self {
            Self::Refused(_, class) | Self::RefusedBecause { class, .. } => *class,
            Self::MountpointMissing { .. } => crate::writable_store::refusal_class(self.name()),
            Self::Coordination(error) => coordination_class(error),
            Self::CommitRecoveryRequired { .. } => FailureClass::Conflict,
            Self::ReadView(
                MountError::Runtime(_) | MountError::Resolve(crate::ResolveError::Remote(_)),
            ) => FailureClass::Unavailable,
            Self::ReadView(
                MountError::Cache(_)
                | MountError::Resolve(crate::ResolveError::Cache(_))
                | MountError::FloorNotPersisted { .. },
            ) => FailureClass::Io,
            Self::ReadView(MountError::Resolve(crate::ResolveError::NoHead)) => {
                FailureClass::Refused
            }
            Self::ReadView(MountError::Resolve(_)) => FailureClass::Corrupt,
            Self::ReadView(_)
            | Self::StoreRootMode { .. }
            | Self::UnpublishedCommit { .. }
            | Self::WritableStoreScopeDiffers { .. } => FailureClass::Refused,
        }
    }
}

/// Whether a tree passed a path limit of the overlay journal, as the base of
/// this mount or as the result of a merge.
fn is_past_path_limit(error: &CoordinationError) -> bool {
    matches!(
        error,
        CoordinationError::Overlay(OverlayError::PathLimit(_))
            | CoordinationError::Recovery(crate::RecoveryError::Journal(
                crate::PublicationStoreError {
                    kind: crate::PublicationStoreErrorKind::PathLimit,
                    ..
                }
            ))
    )
}

/// Returns the failure class for a coordination error.
#[expect(
    clippy::match_same_arms,
    reason = "overlay capacity refusals keep their failure class explicit"
)]
pub(crate) fn coordination_class(error: &CoordinationError) -> FailureClass {
    match error {
        CoordinationError::Refused(name) => crate::writable_store::refusal_class(name),
        CoordinationError::Overlay(OverlayError::ContentUnavailable) => FailureClass::Unavailable,
        CoordinationError::Overlay(OverlayError::Io(_) | OverlayError::Poisoned)
        | CoordinationError::Publication(crate::PublicationStoreError {
            kind: crate::PublicationStoreErrorKind::Io,
            ..
        }) => FailureClass::Io,
        CoordinationError::Fenced { .. } | CoordinationError::CommitFenced { .. } => {
            FailureClass::Conflict
        }
        CoordinationError::Overlay(
            OverlayError::NoSpace | OverlayError::Refused("OverlayCapacityExhausted"),
        ) => FailureClass::Refused,
        CoordinationError::Overlay(
            OverlayError::ContentCorrupt
            | OverlayError::SelectedProof(crate::SelectedProofError::Damaged),
        )
        | CoordinationError::Recovery(crate::RecoveryError::RemoteIntegrity(_))
        | CoordinationError::Codec(_) => FailureClass::Corrupt,
        _ => FailureClass::Refused,
    }
}
impl std::fmt::Display for WritableStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadView(MountError::DegradedCacheRefused) => f.write_str(
                "DegradedCacheRefused: another writer holds the cache lock. Give this mount its own --cache-dir.",
            ),
            Self::Coordination(CoordinationError::RefusalReportsPending { .. }) => write!(
                f,
                "{}: publication refusal reports are pending or the publication archive could not be read",
                self.name()
            ),
            Self::Coordination(error @ CoordinationError::CommitFenced { .. }) => error.fmt(f),
            Self::CommitRecoveryRequired { .. } => {
                f.write_str("a fenced commit needs to be settled before the saved file sync can finish")
            }
            Self::UnpublishedCommit { publication_id, .. } => write!(
                f,
                "{}: the saved commit {} was not published, and no mount journal in this store holds its changes",
                self.name(),
                granary_core::encoding::hex(publication_id),
            ),
            Self::RefusedBecause { name, reason, .. } => write!(f, "{name}: {reason}"),
            Self::WritableStoreScopeDiffers { path, volume, .. } => {
                let mut escaped = String::new();
                crate::local_report::escaped_path(&mut escaped, path);
                write!(
                    f,
                    "{}: the store {escaped} has a local state directory for volume {} under \
                     another endpoint or credential context",
                    self.name(),
                    volume.as_str(),
                )
            }
            Self::Refused(name, _) => match refusal_sentence(name) {
                Some(sentence) => write!(f, "{name}: {sentence}"),
                None => f.write_str(name),
            },
            Self::ReadView(error) if self.name() == "WritableReadViewRefused" => {
                write!(f, "WritableReadViewRefused: {}", read_view_cause(error))
            }
            Self::MountpointMissing { path } => write!(
                f,
                "{}: the mountpoint {} does not exist; create it as an empty directory",
                self.name(),
                path.display()
            ),
            Self::Coordination(CoordinationError::Overlay(OverlayError::Refused(
                name @ "OverlayCapacityExhausted",
            ))) => write!(f, "{name}: {}", OverlayError::NoSpace),
            Self::Coordination(CoordinationError::Overlay(OverlayError::Refused(
                name @ "cut operation beside unmatched mark",
            ))) => write!(
                f,
                "{name}: the write or truncate is incomplete and the staging file's sync mark \
                 disagrees with the checkpoint reconstructed from the journal. Keep the store \
                 and see the refusal table in Operating disk-loss recovery."
            ),
            Self::Coordination(CoordinationError::Overlay(
                OverlayError::CutOperationAcrossOwedCommit(blocked),
            )) => {
                let detail = match blocked {
                    crate::OwedCommitBlock::MultipleCommits => {
                        "more than one commit is unfinished. Keep the store and see the \
                         refusal table in Operating disk-loss recovery."
                    }
                    crate::OwedCommitBlock::MissingStaging => {
                        "its staging file is missing. Keep the store and see the \
                         refusal table in Operating disk-loss recovery."
                    }
                    crate::OwedCommitBlock::FileInUse => {
                        "this process still has a file open or captured. Stop the old mount before retrying."
                    }
                };
                write!(
                    f,
                    "{}: the incomplete write or truncate must wait for an unfinished commit, \
                     but {detail}",
                    self.name()
                )
            }
            Self::Coordination(CoordinationError::Overlay(OverlayError::Refused(name))) => write!(
                f,
                "{name}: the store's overlay cannot be used as it is. Keep the store and see the \
                 refusal table in Operating disk-loss recovery."
            ),
            Self::Coordination(CoordinationError::Codec(granary_core::overlay_ownership::Error(
                name,
            ))) => write!(
                f,
                "{name}: the store's ownership record failed its checks. Keep the store."
            ),
            Self::Coordination(CoordinationError::Refused(_) | CoordinationError::Fenced { .. })
            | Self::StoreRootMode { .. }
            | Self::ReadView(_) => f.write_str(self.name()),
            // Damaged evidence keeps the name that says to preserve the store.
            Self::Coordination(error) if is_damage(error) => {
                write!(f, "{}: {}", self.name(), coordination_cause(error))
            }
            // The name would send the other causes to recovery, which may not
            // be what they need.
            Self::Coordination(error) => f.write_str(&coordination_cause(error)),
        }
    }
}

/// Explains a fixed refusal name that has no row in the operator guides.
fn refusal_sentence(name: &str) -> Option<&'static str> {
    Some(match name {
        "SetIdExecution" => {
            "gran does not run with set-user-ID or set-group-ID privileges; run it directly as the \
             user who owns the store"
        }
        "WritablePlatformUnsupported" => "writable mounts are supported only on Linux",
        "MountTableTooLarge" => "/proc/self/mountinfo is larger than 4 MiB",
        "MountTableInvalid" => "/proc/self/mountinfo has a malformed or incomplete row",
        "WritableSnapshotRefused" => "the published tree cannot be the base of a writable mount",
        _ => return None,
    })
}

// The causes below never print text that can come from a server or hold the
// content of a local file; such an error gets a fixed sentence.

/// Stands for the errors that reach here only as text, which a server can
/// influence. A pin mismatch and a refused connection are among them.
const SERVER_CAUSE: &str = "the connection to the server failed or its answer could not be read; \
                            check that the server is running and that --endpoint and --pin are \
                            right";

/// Whether `error` says that retained or published evidence is damaged.
fn is_damage(error: &CoordinationError) -> bool {
    coordination_class(error) == FailureClass::Corrupt
        || crate::sync::failure_class(error) == FailureClass::Corrupt
        || matches!(
            error,
            CoordinationError::Recovery(crate::RecoveryError::Journal(error))
                if error.kind == crate::PublicationStoreErrorKind::RemoteIntegrity
        )
}

/// The cause of a refused read view.
fn read_view_cause(error: &MountError) -> String {
    match error {
        MountError::Cache(error) | MountError::Resolve(crate::ResolveError::Cache(error)) => {
            format!("cache: {}", error.unquoted())
        }
        MountError::Resolve(crate::ResolveError::Remote(error)) => remote_cause(error),
        _ => error.to_string(),
    }
}

/// The cause of a refused recovery, overlay or publication step.
fn coordination_cause(error: &CoordinationError) -> String {
    let CoordinationError::Recovery(recovery) = error else {
        return error.to_string();
    };
    match recovery {
        crate::RecoveryError::Remote(error) => remote_cause(error),
        crate::RecoveryError::Authority(AuthorityError::Transport(error)) => {
            format!("authority: {}", server_cause(error.is_handshake_refused()))
        }
        crate::RecoveryError::Authority(AuthorityError::Elapsed) => {
            "authority: the server did not answer in time".to_owned()
        }
        crate::RecoveryError::Authority(AuthorityError::Backend(error)) => format!(
            "authority: the server's answer with status {} is not valid",
            error.status()
        ),
        crate::RecoveryError::Preparation(_) => {
            "the retained publication could not be prepared again".to_owned()
        }
        crate::RecoveryError::Bootstrap(_) => {
            "the server refused to report the state of the retained publication".to_owned()
        }
        // The recovery journal renders other layers' errors under this path. A
        // conflict and a passed path limit are its own texts.
        crate::RecoveryError::Journal(error)
            if error.path == Path::new("journal")
                && !matches!(
                    error.kind,
                    crate::PublicationStoreErrorKind::Conflict
                        | crate::PublicationStoreErrorKind::PathLimit
                ) =>
        {
            "publication journal: a step of the retained publication failed".to_owned()
        }
        _ => recovery.to_string(),
    }
}

/// [`SERVER_CAUSE`], with [`HANDSHAKE_REFUSED_REMEDY`] after a refused
/// handshake.
fn server_cause(handshake_refused: bool) -> String {
    if handshake_refused {
        format!("{SERVER_CAUSE}. {HANDSHAKE_REFUSED_REMEDY}")
    } else {
        SERVER_CAUSE.to_owned()
    }
}

/// The cause of a failed read from the server.
fn remote_cause(error: &granary_core::rootstore::RootStoreError) -> String {
    use granary_core::rootstore::RootStoreError;
    match error {
        RootStoreError::PeerRefused(_)
        | RootStoreError::Transport { .. }
        | RootStoreError::Backend(_) => {
            format!("remote: {}", server_cause(false))
        }
        RootStoreError::HandshakeRefused(_) => format!("remote: {}", server_cause(true)),
        RootStoreError::Elapsed { operation, after } => format!(
            "remote: the server did not answer {operation} within {} seconds",
            after.as_secs()
        ),
        RootStoreError::Unavailable { operation, status }
        | RootStoreError::UnexpectedStatus {
            operation, status, ..
        } => format!("remote: the server answered {operation} with status {status}"),
        _ => format!("remote: {error}"),
    }
}

impl std::error::Error for WritableStartError {}
impl From<CoordinationError> for WritableStartError {
    fn from(error: CoordinationError) -> Self {
        Self::Coordination(error)
    }
}
fn refusal(name: &'static str) -> WritableStartError {
    WritableStartError::Refused(name, crate::writable_store::refusal_class(name))
}
/// Refuses under `name` and keeps the reason the failed step gave.
fn refusal_because(name: &'static str, reason: impl std::fmt::Display) -> WritableStartError {
    WritableStartError::RefusedBecause {
        name,
        class: crate::writable_store::refusal_class(name),
        reason: reason.to_string(),
    }
}

/// Reports why writable startup could not prove the selected history.
fn selected_history_refusal(
    error: crate::writable_store::SelectedProofError,
) -> WritableStartError {
    let reason = error.reason();
    observe::recover(observe::RecoverEvent::JournalBlocked(reason));
    refusal_because("WritableRecoveryRequired", reason)
}

/// Refuses because the path `root` no longer names the directory of the
/// opened store.
fn store_replaced(root: &Path) -> WritableStartError {
    let mut path = String::new();
    crate::local_report::escaped_path(&mut path, root);
    refusal_because(
        "WritableStoreReplaced",
        format_args!("the store directory {path} is no longer the one that this command opened"),
    )
}

/// Gives an overlay refusal of a replaced store the store's path `root`.
/// Other errors stay as they are.
pub(crate) fn name_replaced_store<E>(error: CoordinationError, root: &Path) -> E
where
    E: From<CoordinationError> + From<WritableStartError>,
{
    match error {
        CoordinationError::Overlay(OverlayError::Refused("WritableStoreReplaced")) => {
            store_replaced(root).into()
        }
        error => error.into(),
    }
}

/// Checks that the path of `store` still names the directory it holds locked.
///
/// # Errors
/// `WritableStoreReplaced`, or the error met when the path was opened.
pub(crate) fn check_store_at_root(store: &Store) -> Result<(), WritableStartError> {
    if store.is_at_root().map_err(CoordinationError::from)? {
        Ok(())
    } else {
        Err(store_replaced(store.publication_root()))
    }
}

/// Checks saved progress, then allows the store's deferred write-open repairs.
///
/// # Errors
/// The store was replaced, its progress could not be admitted, or write-open repair failed.
pub(crate) fn admit_saved_progress(
    store: &mut Store,
    io: &mut impl OverlayIo,
    scope: &Scope,
    volume: &VolumeName,
    euid: u32,
) -> Result<(), WritableStartError> {
    let result = crate::writable_store::check_saved_progress(store, io, scope, volume, euid);
    check_store_at_root(store)?;
    if matches!(
        result,
        Err(CoordinationError::Refused("WritableStoreOlder"))
    ) {
        let mut path = String::new();
        crate::local_report::escaped_path(&mut path, store.publication_root());
        return Err(refusal_because(
            "WritableStoreOlder",
            format_args!(
                "the saved files at {path} are older than this store's last recorded work, so keep them and locate the matching newer store files before trying recovery"
            ),
        ));
    }
    result?;
    store
        .settle_write_open()
        .map_err(|error| refusal_because("WritableStoreInputRefused", error))
}

/// Checks that `store` has no local state for `volume` that belongs to another
/// endpoint or credential context.
///
/// A store without any directory for the volume, or with a directory only for
/// `scope`, passes.
///
/// # Errors
/// `WritableStoreScopeDiffers` when only one other scope has a directory,
/// `second scope for volume` when another scope has a directory alongside
/// `scope` or alongside another scope, `WritableStoreReplaced`, or the error
/// that stopped the search.
pub(crate) fn check_store_scope(
    store: &Store,
    io: &mut impl OverlayIo,
    scope: &Scope,
    volume: &VolumeName,
) -> Result<(), WritableStartError> {
    let root = store.publication_root();
    let digest = scope
        .digest()
        .map_err(|_| CoordinationError::Refused("IntentScope"))?;
    let areas = crate::overlay_store::find_volume_areas(io, root, &digest, volume);
    // The search follows the path. Its result, also an error, says something
    // about the locked store only if the path still names that store.
    // This check assumes the path was not replaced and restored during the scan.
    check_store_at_root(store)?;
    let areas = areas.map_err(CoordinationError::from)?;
    let (false, [other]) = (areas.own, areas.others.as_slice()) else {
        areas.check_no_others().map_err(CoordinationError::from)?;
        return Ok(());
    };
    let area = root.join("overlay").join(other).join(volume.as_str());
    let recorded = crate::writable_store::read_recorded_scope(io, &area, other).map(Box::new);
    check_store_at_root(store)?;
    Err(WritableStartError::WritableStoreScopeDiffers {
        path: root.to_owned(),
        volume: volume.clone(),
        requested: Box::new(scope.clone()),
        recorded,
    })
}

/// Refuses `mountpoint` under `name`; `problem` completes the sentence that
/// starts with its path.
fn mountpoint_refusal(name: &'static str, mountpoint: &Path, problem: &str) -> WritableStartError {
    refusal_because(
        name,
        format_args!("the mountpoint {} {problem}", mountpoint.display()),
    )
}
/// Reports an operating system error met while inspecting `mountpoint`.
fn mountpoint_io(
    class: FailureClass,
    mountpoint: &Path,
    error: &std::io::Error,
) -> WritableStartError {
    WritableStartError::RefusedBecause {
        name: "MountpointIo",
        class,
        reason: format!(
            "cannot inspect the mountpoint {}: {error}",
            mountpoint.display()
        ),
    }
}
fn invalid(name: &'static str) -> WritableStartError {
    WritableStartError::Refused(name, FailureClass::Corrupt)
}
fn unavailable(name: &'static str) -> WritableStartError {
    WritableStartError::Refused(name, FailureClass::Unavailable)
}

/// Checks process identity, platform support and mountpoint suitability.
fn check_rails(input: &WritableStart<'_>, linux: bool) -> Result<(), WritableStartError> {
    if input.process.set_id_tainted
        || input.process.ruid != input.euid
        || input.process.rgid != input.process.egid
    {
        return Err(refusal("SetIdExecution"));
    }
    if !linux {
        return Err(refusal("WritablePlatformUnsupported"));
    }
    if input.mountpoint.as_os_str().is_empty() {
        return Err(refusal_because(
            "MountpointComponentRefused",
            "no mountpoint path was given; give the path of an empty directory",
        ));
    }
    if input.mountpoint.file_name().is_none() {
        return Err(mountpoint_refusal(
            "MountpointComponentRefused",
            input.mountpoint,
            "does not end in a directory name; give the path of an empty directory",
        ));
    }
    let metadata =
        std::fs::symlink_metadata(input.mountpoint.components().as_path()).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                WritableStartError::MountpointMissing {
                    path: input.mountpoint.to_owned(),
                }
            } else {
                mountpoint_io(FailureClass::Io, input.mountpoint, &error)
            }
        })?;
    if metadata.file_type().is_symlink() {
        return Err(mountpoint_refusal(
            "MountpointSymlink",
            input.mountpoint,
            "is a symbolic link; give the path of the directory itself",
        ));
    }
    if !metadata.is_dir() {
        return Err(mountpoint_refusal(
            "MountpointNotDirectory",
            input.mountpoint,
            "is not a directory; use an empty directory",
        ));
    }
    #[cfg(target_os = "linux")]
    check_mount_table(input.mountpoint)?;
    if !input.force {
        check_empty_mountpoint(input.mountpoint)?;
    }
    Ok(())
}
#[expect(
    clippy::disallowed_methods,
    reason = "enumerate only the mountpoint already checked as a real directory, before key or network I/O"
)]
fn check_empty_mountpoint(path: &Path) -> Result<(), WritableStartError> {
    match std::fs::read_dir(path)
        .map_err(|error| mountpoint_io(FailureClass::Io, path, &error))?
        .next()
    {
        None => Ok(()),
        Some(Ok(_)) => Err(mountpoint_refusal(
            "MountpointNotEmpty",
            path,
            "is not empty; use an empty directory",
        )),
        Some(Err(error)) => Err(mountpoint_io(FailureClass::Io, path, &error)),
    }
}
#[cfg(target_os = "linux")]
#[expect(
    clippy::disallowed_methods,
    reason = "resolve only the mountpoint's ordinary parent for a bounded mount-table comparison; never traverse the possibly mounted leaf"
)]
fn check_mount_table(path: &Path) -> Result<(), WritableStartError> {
    use std::io::Read as _;
    let target = if let Some(name) = path.file_name() {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::canonicalize(parent)
            .map_err(|error| {
                mountpoint_io(
                    crate::writable_store::refusal_class("MountpointIo"),
                    path,
                    &error,
                )
            })?
            .join(name)
    } else {
        path.to_owned()
    };
    let mut bytes = Vec::new();
    let mount_table_unavailable = |error: std::io::Error| {
        refusal_because(
            "MountTableUnavailable",
            format_args!("cannot read /proc/self/mountinfo: {error}"),
        )
    };
    crate::open_regular_read(Path::new("/proc/self/mountinfo"))
        .map_err(mount_table_unavailable)?
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(mount_table_unavailable)?;
    check_mount_table_in(&bytes, &target)
}

/// Checks the mount table size and whether it leaves the target free.
#[cfg(any(test, target_os = "linux"))]
fn check_mount_table_in(bytes: &[u8], target: &Path) -> Result<(), WritableStartError> {
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(refusal("MountTableTooLarge"));
    }
    let rows =
        granary_fuse::mountinfo_rows_at(bytes, target).map_err(|_| invalid("MountTableInvalid"))?;
    if !rows.is_empty() {
        return Err(mountpoint_refusal(
            "MountpointAlreadyMounted",
            target,
            "already has a filesystem mounted on it; unmount it first or use another directory",
        ));
    }
    Ok(())
}

impl WritableStart<'_> {
    /// Enforces trust, sharing and selector precedence before any loader or request.
    /// # Errors
    /// The first named admission refusal.
    pub fn check_posture(&self) -> Result<[u8; 32], WritableStartError> {
        let count = [
            self.root_key.is_some(),
            self.manifest_root.is_some(),
            self.trust_server,
        ]
        .into_iter()
        .filter(|given| *given)
        .count();
        if count == 0 {
            return Err(WritableStartError::ReadView(MountError::NoTrustMode));
        }
        if count > 1 {
            return Err(WritableStartError::ReadView(
                MountError::ConflictingTrustModes,
            ));
        }
        if self.trust_server {
            return Err(refusal("WritableTrustServerRefused"));
        }
        if self.manifest_root.is_some() {
            return Err(refusal("WritableManifestRootRefused"));
        }
        if self.options.allow_other {
            return Err(refusal("WritableAllowOtherRefused"));
        }
        if self.options.allow_root {
            return Err(refusal("WritableAllowRootRefused"));
        }
        if self.seq.is_some() {
            return Err(refusal("WritableSeqRefused"));
        }
        self.root_key.ok_or_else(|| refusal("NoTrustMode"))
    }
}

/// Single-attempt authority operations; startup owns retained retries and waits.
#[expect(
    async_fn_in_trait,
    reason = "status is awaited inline; deadline-bounded operations state their Send contract"
)]
pub trait WritableAuthority: RootStore + BinStore + MountMetrics + Send {
    /// A transport facade with connections of its own, for a distinct runtime
    /// ownership domain or for requests after work that left this facade's
    /// connections undriven.
    #[must_use]
    fn read_facade(&self) -> Self;
    /// # Errors
    /// Checked status or transport failure.
    async fn writable_status(&self, volume: &VolumeName) -> Result<StatusResponse, AuthorityError>;
    /// Read the live rows once, checking every root against the supplied publisher keys.
    /// # Errors
    /// Bounded authenticated readback failure.
    fn writable_readback(
        &self,
        scope: &Scope,
        volume: &VolumeName,
        trusted: &TrustedKeys,
    ) -> impl std::future::Future<Output = Result<IntentReply, IntentTransportError>> + Send;
    /// Send a retained request once, checking a Register against the supplied publisher keys.
    /// # Errors
    /// One retained request's uncertain transport outcome.
    fn writable_send(
        &self,
        scope: &Scope,
        request: &PendingIntent,
        trusted: &TrustedKeys,
    ) -> impl std::future::Future<Output = Result<IntentReply, IntentTransportError>> + Send;
    fn writable_wait(&self, milliseconds: u64) -> impl std::future::Future<Output = ()> + Send;
}
fn verifies(public: &[u8; 32], doc: &RootDoc, prefix: &[u8]) -> bool {
    doc.sigs.iter().any(|sig| {
        sig.key_id == crypto::key_id(public) && crypto::verify(public, prefix, &sig.sig).is_ok()
    })
}
impl WritableAuthority for HttpStore {
    fn read_facade(&self) -> Self {
        self.writable_read_facade()
    }
    async fn writable_status(&self, volume: &VolumeName) -> Result<StatusResponse, AuthorityError> {
        self.status_once(volume.as_str()).await
    }
    /// Use the live sync verifier for the same authenticated snapshot.
    async fn writable_readback(
        &self,
        scope: &Scope,
        volume: &VolumeName,
        trusted: &TrustedKeys,
    ) -> Result<IntentReply, IntentTransportError> {
        crate::SyncRemote::readback_once(self, scope, volume, trusted).await
    }
    /// Send the retained bytes in the supplied scope, checking root signatures only for Register.
    async fn writable_send(
        &self,
        scope: &Scope,
        request: &PendingIntent,
        trusted: &TrustedKeys,
    ) -> Result<IntentReply, IntentTransportError> {
        match request.operation() {
            Operation::Ownership => {
                let decoded = intent::decode_ownership(request.bytes())
                    .map_err(|_| IntentTransportError::InvalidRequest)?;
                if matches!(decoded.mode, intent::OwnershipMode::Acquire { .. }) {
                    self.intent_acquire_once(scope, request.volume(), request.bytes())
                        .await
                } else {
                    self.intent_takeover_once(scope, request.volume(), request.bytes())
                        .await
                }
            }
            Operation::Register => {
                self.intent_register_once(
                    scope,
                    request.volume(),
                    request.bytes(),
                    |doc, prefix| crypto::check_signatures(doc, prefix, trusted).is_ok(),
                )
                .await
            }
            Operation::Release => {
                self.intent_release_once(scope, request.volume(), request.bytes())
                    .await
            }
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "production waiting adapter for persisted coordinator eligibility; deterministic authorities advance their supplied Clock instead"
    )]
    async fn writable_wait(&self, milliseconds: u64) {
        tokio::time::sleep(std::time::Duration::from_millis(milliseconds)).await;
    }
}

// This handle deliberately has neither Clone nor Debug. The signer is never reread.
struct CheckedSigner {
    key: Option<SigningKey>,
    public: [u8; 32],
}

/// Opaque admission proof. Moving its mediator seals minting to one store instance.
/// ```compile_fail
/// fn duplicate<R: Clone, P: granary_client::OverlayIo + Clone>(proof: granary_client::WritableReadiness<R, P>) {
///     let _ = proof.clone();
/// }
/// ```
#[expect(
    missing_debug_implementations,
    reason = "readiness owns the private signer; no Debug carriage"
)]
pub struct WritableReadiness<R, P: OverlayIo> {
    mount: WritableMount<R, P>,
    snapshot: granary_vfs::Snapshot,
    base: (VolumeName, u64, GrainId),
    owner: ([u8; 16], u64, [u8; 16]),
    mountpoint: std::path::PathBuf,
}
/// Attached backend retains shared mediator ownership and holds the checked signer
/// until attachment hands the signing key to the engine.
#[expect(
    missing_debug_implementations,
    reason = "backend owns the private signer; no Debug carriage"
)]
pub struct WritableMount<R, P: OverlayIo> {
    session: MountSession<R>,
    mediator: SharedWritableStore<P>,
    signer: CheckedSigner,
    owner: ([u8; 16], u64, [u8; 16]),
    view_state: sync::MountViewState,
    /// The first pin's estimate, including the nodes transferred to the snapshot.
    initial_metadata_size: crate::resolve::MetadataSize,
    report_state: std::sync::Arc<std::sync::Mutex<sync::ReportState>>,
    view_binding: Option<ViewBinding<R, P>>,
    notices: Option<sync::notices::NoticeQueue>,
    /// Where the adapter looks for other writers' heads, once an engine is
    /// attached.
    view_boundary: Option<std::sync::Arc<dyn granary_fuse::ViewBoundary>>,
    sync_profile: SyncProfile,
    view: ViewMode,
    live_driver: bool,
    #[cfg(test)]
    live_options: crate::SyncOptions,
    sync_jobs: Option<sync::SyncJobs<P>>,
    shrink_jobs: Option<sync::ShrinkJobs<P>>,
    /// The attached engine's shutdown, which this backend's own runs.
    shutdown: Option<std::sync::Arc<dyn crate::sync::MountShutdown>>,
    /// The bound the attached engine's shutdown runs under.
    shutdown_bound: std::time::Duration,
    objects: std::collections::BTreeMap<u64, OpenObject>,
    completion_tokens: CompletionTokens,
    #[cfg(test)]
    pub(crate) planning_changes_remaining: usize,
    #[cfg(test)]
    pub(crate) planning_attempts: usize,
    #[cfg(test)]
    pub(crate) materialization_passes: usize,
    #[cfg(test)]
    pub(crate) planning_work_boundaries: Vec<crate::overlay_store::work::QueryWork>,
    #[cfg(test)]
    pub(crate) planning_replace: bool,
    #[cfg(test)]
    pub(crate) planning_move: Option<Vec<granary_core::manifest::Name>>,
    #[cfg(test)]
    pub(crate) setattr_release_after_effect: bool,
    #[cfg(test)]
    #[expect(clippy::type_complexity, reason = "test-only planning hook")]
    pub(crate) planning_hook: Option<Box<dyn FnMut(&SharedWritableStore<P>) + Send>>,
    #[cfg(test)]
    #[expect(
        clippy::type_complexity,
        reason = "test-only landing between view check and effect"
    )]
    pub(crate) after_view_hook: Option<Box<dyn FnMut(&SharedWritableStore<P>) + Send>>,
    #[cfg(test)]
    #[expect(clippy::type_complexity, reason = "test-only pre-materialization hook")]
    pub(crate) before_materialize_hook: Option<Box<dyn FnMut(&SharedWritableStore<P>) + Send>>,
}
const COMPLETION_TOKENS: usize = 1024;

#[cfg(test)]
std::thread_local! {
    static PREPARATION_WORK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(any(test, feature = "overlay-fault-tests"))]
std::thread_local! {
    static START_FAULTS: std::cell::RefCell<Option<FaultControl>> = const { std::cell::RefCell::new(None) };
}

/// Make the next start on this thread open its store with `faults`.
#[cfg(any(test, feature = "overlay-fault-tests"))]
pub fn start_faults_for_test(faults: FaultControl) {
    START_FAULTS.set(Some(faults));
}

/// The fault control a start opens its store with.
fn start_faults() -> FaultControl {
    #[cfg(any(test, feature = "overlay-fault-tests"))]
    if let Some(faults) = START_FAULTS.take() {
        return faults;
    }
    FaultControl::default()
}

#[cfg(test)]
std::thread_local! {
    static START_RUNTIME: std::cell::RefCell<Option<tokio::runtime::Runtime>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Make the next start on this thread run on `runtime`, or on one of its own.
#[cfg(test)]
pub(crate) fn start_runtime_for_test(runtime: Option<tokio::runtime::Runtime>) {
    START_RUNTIME.set(runtime);
}

/// The current-thread runtime a start runs its requests on.
///
/// # Errors
/// `WritableAuthorityUnavailable` if the runtime cannot be built.
fn new_start_runtime() -> Result<tokio::runtime::Runtime, WritableStartError> {
    #[cfg(test)]
    if let Some(runtime) = START_RUNTIME.take() {
        return Ok(runtime);
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| unavailable("WritableAuthorityUnavailable"))
}

#[cfg(test)]
pub(crate) fn measure_preparation<T>(action: impl FnOnce() -> T) -> (T, (usize, usize)) {
    let before = PREPARATION_WORK.get();
    let answer = action();
    let after = PREPARATION_WORK.get();
    (answer, (after.0 - before.0, after.1 - before.1))
}

/// Completion evidence belongs to the mount's exclusive backend owner,
/// under the adapter gate or its planning ownership transfer.
#[derive(Debug, Default)]
pub(crate) struct CompletionTokens {
    generation: Option<u64>,
    content: std::collections::BTreeSet<GrainId>,
}

impl CompletionTokens {
    #[cfg(test)]
    pub(crate) fn retained_for_test(&self) -> (usize, Option<GrainId>) {
        (self.content.len(), self.content.first().copied())
    }
    #[cfg(test)]
    pub(crate) fn generation_for_test(&self) -> Option<u64> {
        self.generation
    }
    #[cfg(any(test, feature = "overlay-fault-tests"))]
    pub(crate) fn generation(&self) -> Option<u64> {
        self.generation
    }
    pub(crate) fn clear(&mut self) {
        self.content.clear();
    }
    pub(crate) fn admit_generation(&mut self, generation: u64) {
        if self.generation != Some(generation) {
            self.content.clear();
            self.generation = Some(generation);
        }
    }
    pub(crate) fn contains(&self, content: GrainId) -> bool {
        self.content.contains(&content)
    }
    pub(crate) fn completed(&mut self, content: GrainId) {
        if self.content.contains(&content) {
            return;
        }
        if self.content.len() == COMPLETION_TOKENS {
            self.content.pop_first();
        }
        self.content.insert(content);
    }
    pub(crate) fn remove(&mut self, content: GrainId) {
        self.content.remove(&content);
    }
}

#[derive(Debug, Clone)]
struct OpenObject {
    node: OverlayEntry,
    handles: u64,
    stage_holds: bool,
    attached: bool,
    /// The material of the view this clean object was opened in, once a
    /// landing gave its path another identity: it keeps reading what it
    /// opened, and refuses every change as stale.
    replaced: Option<std::sync::Arc<crate::writable_store::ViewContext>>,
    /// When the object last changed through this mount, as of its last
    /// refresh, or of its replacement.
    modified: Option<granary_core::sheaf::Timestamp>,
}

impl OpenObject {
    /// The stage these handles hold. A stage the entry names without a hold
    /// can be gone once its name is.
    fn held_stage(&self) -> Option<u64> {
        self.node.stage_id.filter(|_| self.stage_holds)
    }

    /// Record that the object has no name, taking `size` when its stage gave one.
    fn detach(&mut self, size: Option<u64>) {
        self.attached = false;
        if let Some(size) = size {
            self.node.size = size;
        }
    }
}

/// One consumed proof and the exact owner-only RW attachment configuration.
#[expect(
    missing_debug_implementations,
    reason = "attachment owns the private signer; no Debug carriage"
)]
pub struct WritableAttachment<R, P: OverlayIo> {
    pub backend: WritableMount<R, P>,
    pub snapshot: granary_vfs::Snapshot,
    pub config: granary_fuse::SessionConfig,
    mountpoint: std::path::PathBuf,
}
#[cfg(target_os = "linux")]
impl<R: RootStore + BinStore + Send + 'static, P: OverlayIo + Send + 'static>
    WritableAttachment<R, P>
{
    /// Attach the admitted backend with mediated ordinary write handlers,
    /// and bind an attached engine's landings to the view it serves.
    /// # Errors
    /// Named attachment refusal with a stable session I/O event.
    pub fn mount(
        mut self,
        generation: u64,
    ) -> Result<granary_fuse::BackgroundMount, WritableStartError> {
        let failed = || {
            observe::op_failed(OperationKind::Session, FailureClass::Io);
            WritableStartError::Refused("WritableMountAttachFailed", FailureClass::Io)
        };
        let start_report = self.backend.reserve_start_report();
        let binding = self.backend.take_view_binding();
        // The engine's landings are bound to the view before the session
        // serves a request, so none is answered without the binding.
        let session = granary_fuse::spawn_writable_session(
            self.snapshot,
            self.backend,
            generation,
            &self.mountpoint,
            &self.config,
            |view| match binding {
                Some(binding) => binding
                    .bind(view, |mount| mount)
                    .map_err(|error| std::io::Error::other(error.to_string())),
                None => Ok(()),
            },
        )
        .map_err(|_| failed())?;
        start_report();
        Ok(session)
    }
}
impl<P: OverlayIo> WritableReadiness<HttpStore, P> {
    #[must_use]
    pub fn wire_bytes(&self) -> crate::WireByteHandle {
        self.mount.session.remote_wire_bytes()
    }
}
/// How long a runtime's shutdown waits for its blocking work. The start's
/// runtime shuts down when the start returns. The serving mount's does so once
/// the sync worker leaves `block_on`, and a blocked poll can delay that exit.
const RUNTIME_SHUTDOWN_SLACK: std::time::Duration = std::time::Duration::from_secs(1);

/// Keeps the current-thread sync executor driven for the serving mount.
#[derive(Debug)]
#[must_use = "the executor must stay alive while the mount serves"]
pub struct WritableSyncRuntime {
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl WritableSyncRuntime {
    /// Drive `runtime` on its own `granary-sync` worker until dropped.
    pub(crate) fn serve(runtime: tokio::runtime::Runtime) -> std::io::Result<Self> {
        let (shutdown, stopped) = tokio::sync::oneshot::channel();
        let worker = std::thread::Builder::new()
            .name("granary-sync".into())
            .spawn(move || {
                runtime.block_on(async {
                    let _ = stopped.await;
                });
                // Blocking tasks can outlive the runtime's shutdown wait.
                runtime.shutdown_timeout(RUNTIME_SHUTDOWN_SLACK);
            })?;
        Ok(Self {
            shutdown: Some(shutdown),
            worker: Some(worker),
        })
    }
}
impl Drop for WritableSyncRuntime {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(worker) = self.worker.take()
            && worker.thread().id() != std::thread::current().id()
        {
            let _ = worker.join();
        }
    }
}

impl<
    R: Send
        + Sync
        + crate::SyncRemote
        + crate::AuthorityTransport
        + crate::WritableAuthority
        + 'static,
    P: OverlayIo + Send + 'static,
> WritableAttachment<R, P>
{
    /// Start the sync supervisor before the daemon can serve requests.
    /// # Errors
    /// Refuses when the executor, notice thread or admitted engine cannot start.
    pub fn start_sync<C: Clock + 'static>(
        &mut self,
        clock: std::sync::Arc<C>,
    ) -> Result<WritableSyncRuntime, WritableStartError> {
        let failed = |name| {
            observe::op_failed(OperationKind::Session, FailureClass::Io);
            WritableStartError::Refused(name, FailureClass::Io)
        };
        let attach_failed = || failed("WritableSyncAttachFailed");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| attach_failed())?;
        let remote = self.backend.session.remote_for_sync();
        let content = std::sync::Arc::new(
            self.backend
                .sync_content(remote.clone())
                .map_err(|_| attach_failed())?,
        );
        let metrics = self.backend.session.metrics().cloned().unwrap_or_else(|| {
            crate::ClientMetrics::new(&mut granary_net::secure_random::OsSecureRandom::new())
        });
        runtime
            .block_on(self.backend.attach_live_sync(
                remote,
                content,
                clock,
                std::sync::Arc::new(crate::InstantClock::default()),
                metrics,
                granary_net::secure_random::OsSecureRandom::new(),
            ))
            .map_err(|error| match error {
                CoordinationError::Refused(name @ "ViewNoticeThreadUnavailable") => failed(name),
                _ => attach_failed(),
            })?;
        let runtime = WritableSyncRuntime::serve(runtime).map_err(|_| attach_failed())?;
        self.backend.live_driver = true;
        Ok(runtime)
    }
}
impl<R, P: OverlayIo> WritableAttachment<R, P> {
    /// Clone the lock-free metrics owner and nonblocking overlay owner used by support collection.
    #[must_use]
    pub fn bundle_handles(&self) -> (Option<crate::ClientMetrics>, SharedWritableStore<P>) {
        (
            self.backend.session.metrics().cloned(),
            self.backend.mediator.clone(),
        )
    }

    /// Keeps the facts of this mount for `gran status`. Called before
    /// [`WritableAttachment::start_sync`], which stores the version that the
    /// mount starts with.
    #[must_use]
    pub fn watch(&self, clock: std::sync::Arc<dyn Clock>) -> Option<crate::MountFacts> {
        self.backend.session.watch(clock)
    }

    #[must_use]
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Run the engine's shutdown under `bound`; set before
    /// [`WritableAttachment::start_sync`], which attaches the engine.
    pub fn set_shutdown_bound(&mut self, bound: std::time::Duration) {
        self.backend.shutdown_bound = bound;
    }

    /// The attached engine's shutdown, once
    /// [`WritableAttachment::start_sync`] has attached it.
    #[must_use]
    pub fn shutdown_handle(&self) -> Option<crate::ShutdownHandle> {
        self.backend
            .shutdown
            .clone()
            .map(crate::ShutdownHandle::new)
    }

    /// Return a read-only snapshotter for an instrumented integration harness.
    #[cfg(any(test, feature = "overlay-fault-tests"))]
    pub fn metrics_snapshot(
        &self,
    ) -> impl Fn() -> Result<crate::MetricsSnapshot, crate::MetricsError> + Send + Sync + 'static
    {
        let metrics = self.backend.session.metrics().cloned();
        move || {
            metrics
                .as_ref()
                .ok_or(crate::MetricsError::Unavailable)?
                .snapshot()
        }
    }
}

impl<R, P: OverlayIo> WritableMount<R, P> {
    /// Copy the cache's retained counters without filesystem access.
    ///
    /// # Errors
    /// Returns unavailable after shutdown has taken the cache owner.
    pub fn bundle_cache(
        &self,
    ) -> Result<granary_core::support::BundleCache, granary_core::support::BundleRefusal> {
        self.session.bundle_cache()
    }
}
impl<R, P: OverlayIo> WritableReadiness<R, P> {
    #[cfg(test)]
    pub(crate) fn mediator_for_test(&mut self) -> &mut WritableStore<P> {
        self.mount.mediator.get_mut_for_test()
    }

    #[cfg(test)]
    pub(crate) fn snapshot_for_test(&self) -> &granary_vfs::Snapshot {
        &self.snapshot
    }

    #[cfg(test)]
    pub(crate) fn backend_for_test(&mut self) -> &mut WritableMount<R, P> {
        &mut self.mount
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn sync_remote_for_test(&self) -> std::sync::Arc<R>
    where
        R: WritableAuthority,
    {
        self.mount.session.remote_for_sync()
    }

    /// The session's metrics recorder, which an attached engine records into
    /// and the attachment's metrics snapshot reads.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn session_metrics_for_test(&self) -> Option<crate::ClientMetrics> {
        self.mount.session.metrics().cloned()
    }

    #[must_use]
    pub fn verified_base(&self) -> &(VolumeName, u64, GrainId) {
        &self.base
    }
    #[must_use]
    pub fn owner(&self) -> ([u8; 16], u64, [u8; 16]) {
        self.owner
    }
    /// Consume the only admission proof to build the RW session configuration.
    #[must_use]
    pub fn attach(self) -> WritableAttachment<R, P> {
        WritableAttachment {
            backend: self.mount,
            snapshot: self.snapshot,
            config: granary_fuse::writable_session_config(),
            mountpoint: self.mountpoint,
        }
    }
}
impl<R: RootStore + BinStore + Send, P: OverlayIo + Send> granary_vfs::GrainFetch
    for WritableMount<R, P>
{
    fn grain(
        &mut self,
        id: &GrainId,
        length: u32,
    ) -> Result<Vec<u8>, granary_vfs::GrainUnavailable> {
        self.session.fetch_mapped_grain(None, id, length)
    }
}
impl<R: RootStore + BinStore + Send + 'static, P: OverlayIo + Send + 'static>
    granary_fuse::MountBackend for WritableMount<R, P>
{
    fn callback_observer(&self) -> Option<std::sync::Arc<dyn granary_fuse::CallbackObserver>> {
        let metrics = self.session.metrics().cloned();
        if let Some(metrics) = &metrics {
            metrics.set_available(crate::MetricsGroup::Fuse, true);
        }
        Some(std::sync::Arc::new(crate::mount::FuseObserver {
            metrics,
            writability: granary_fuse::MountWritability::Writable,
        }))
    }

    fn view_boundary(&self) -> Option<std::sync::Arc<dyn granary_fuse::ViewBoundary>> {
        self.view_boundary.clone()
    }

    fn mutation_readiness(&mut self) -> Result<(), granary_fuse::MountError> {
        self.check_mount_view().map_err(mount_error)?;
        if self
            .mediator
            .mutations_closed()
            .map_err(|error| mount_error(write_error(&error)))?
        {
            return Err(granary_fuse::MountError::Closing);
        }
        Ok(())
    }

    type DirectoryCursor = crate::overlay_store::OverlayCursor;

    fn overlay_path(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        self.check_mount_view()?;
        self.mediator
            .overlay_transaction(|o| o.query_path(path))
            .map_err(|e| write_error(&e))
            .and_then(query_value)
            .map(query_metadata)
    }
    fn overlay_lookup(
        &mut self,
        parent: &[granary_core::manifest::Name],
        name: &granary_core::manifest::Name,
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        self.check_mount_view()?;
        self.mediator
            .overlay_transaction(|o| o.query_lookup(parent, name))
            .map_err(|e| write_error(&e))
            .and_then(query_value)
            .map(query_metadata)
    }
    fn overlay_directory(
        &mut self,
        path: &[granary_core::manifest::Name],
        after: Option<&granary_core::manifest::Name>,
    ) -> Result<granary_fuse::OverlayDirectory<Self::DirectoryCursor>, granary_fuse::WriteError>
    {
        self.check_mount_view()?;
        let result = self
            .mediator
            .overlay_transaction(|o| o.query_directory(path, after))
            .map_err(|e| write_error(&e))
            .and_then(query_value)?;
        Ok(granary_fuse::OverlayDirectory {
            directory: query_metadata(result.directory),
            parent: query_metadata(result.parent),
            cursor: result.cursor,
        })
    }
    fn overlay_children(
        &mut self,
        cursor: &Self::DirectoryCursor,
    ) -> Result<granary_fuse::OverlayChildren<Self::DirectoryCursor>, granary_fuse::WriteError>
    {
        self.check_mount_view()?;
        let result = self
            .mediator
            .overlay_transaction(|o| o.query_children(cursor))
            .map_err(|e| write_error(&e))
            .and_then(query_value)?;
        Ok(granary_fuse::OverlayChildren {
            entries: result.entries.into_iter().map(query_metadata).collect(),
            next: result.next,
        })
    }

    fn overlay_nodes(
        &mut self,
    ) -> Result<Vec<granary_fuse::OverlayNode>, granary_fuse::WriteError> {
        self.check_mount_view()?;
        self.mediator
            .overlay_transaction(mediated_nodes)
            .map_err(|error| write_error(&error))
    }

    fn overlay_capacity(
        &mut self,
    ) -> Result<granary_fuse::OverlayCapacity, granary_fuse::WriteError> {
        self.check_mount_view()?;
        let observation = self
            .mediator
            .overlay_transaction(mediated_capacity)
            .map_err(|error| write_error(&error))?;
        Ok(granary_fuse::OverlayCapacity {
            cap: observation.cap,
            charged: observation.summary.charged_bytes,
            reserved: observation.summary.reserved_bytes,
            captured: observation.summary.captured_bytes,
            files: observation.namespace_len,
            free_entries: observation.free_entries,
        })
    }

    fn overlay_readlink(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<Vec<u8>, granary_fuse::WriteError> {
        self.check_mount_view()?;
        let node = self
            .mediator
            .overlay_transaction(|overlay| overlay.query_path(path))
            .map_err(|error| write_error(&error))?;
        let crate::overlay_store::OverlayQuery::Found(node) = node else {
            return Err(granary_fuse::WriteError::Missing);
        };
        let node = node.entry.ok_or(granary_fuse::WriteError::Missing)?;
        if let OverlayKind::Symlink { target } = node.kind {
            Ok(target.as_bytes().to_vec())
        } else {
            Err(granary_fuse::WriteError::Invalid)
        }
    }

    fn overlay_open(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<Option<u64>, granary_fuse::WriteError> {
        self.check_mount_view()?;
        let node = self.path_entry(path)?;
        if !matches!(node.kind, OverlayKind::File { .. }) {
            return Err(granary_fuse::WriteError::IsDirectory);
        }
        let handles = self
            .objects
            .get(&node.inode)
            .map_or(0, |o| o.handles)
            .checked_add(1)
            .ok_or(granary_fuse::WriteError::Invalid)?;
        if node.stage_id.is_some() {
            let holds = if self
                .objects
                .get(&node.inode)
                .is_some_and(|object| object.stage_holds)
            {
                1
            } else {
                handles
            };
            self.mediator
                .overlay_transaction(|overlay| overlay.open_stage_holds(path, holds))
                .map_err(|error| write_error(&error))?;
        }
        let id = node.inode;
        let stage_holds = node.stage_id.is_some();
        self.objects.insert(
            id,
            OpenObject {
                node,
                handles,
                stage_holds,
                attached: true,
                replaced: None,
                modified: None,
            },
        );
        Ok(Some(id))
    }

    fn prepare_shrink_retry(
        &mut self,
        request: granary_fuse::MountShrinkRequest,
    ) -> Result<Box<dyn granary_fuse::MountSyncJob>, granary_fuse::MountSyncError> {
        self.retry_pending_shrink(&request)
    }

    fn prepare_sync(
        &mut self,
        request: granary_fuse::MountSyncRequest,
    ) -> Result<Box<dyn granary_fuse::MountSyncJob>, granary_fuse::MountSyncError> {
        self.prepare_sync_job(request)
    }

    fn overlay_object(
        &mut self,
        object: u64,
    ) -> Result<granary_fuse::OverlayNode, granary_fuse::WriteError> {
        self.check_mount_view()?;
        self.refresh_object(object)?;
        let held = self
            .objects
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        Ok(granary_fuse::OverlayNode {
            path: held.node.path.clone(),
            kind: granary_vfs::NodeKind::File,
            size: held.node.size,
            exec: held.node.exec,
            stage: held.node.stage_id,
            modified: held.modified,
        })
    }

    fn overlay_close(&mut self, object: u64) -> Result<(), granary_fuse::WriteError> {
        let held = self
            .objects
            .get_mut(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        if held.handles == 0 {
            return Err(granary_fuse::WriteError::Invalid);
        }
        held.handles -= 1;
        let stage = held.held_stage();
        let last = held.handles == 0;
        let result = if let Some(stage) = stage {
            self.mediator
                .release_stage(stage)
                .map_err(|error| write_error(&error))
        } else {
            Ok(())
        };
        if last {
            self.objects.remove(&object);
        }
        result
    }

    fn prepare_object(&mut self, object: u64) -> Result<(), granary_fuse::WriteError> {
        let view = self.check_mount_view()?;
        self.refresh_bound_object(object)?;
        let held = self
            .objects
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        if held.node.stage_id.is_some() {
            return self.admit_mount_view(view).map(|_| ());
        }
        if let Some(material) = held.replaced.clone() {
            let node = held.node.clone();
            let OverlayKind::File {
                content: Some(content),
            } = node.kind
            else {
                return Err(granary_fuse::WriteError::Invalid);
            };
            if let Err(error) = self.materialize_once(&node, Some(&material)) {
                self.completion_tokens.remove(content);
                return Err(error);
            }
            self.completion_tokens.completed(content);
            return Ok(());
        }
        // Exclusive backend ownership keeps the holds intact across preparation.
        // Restore the object on both success and typed failure.
        let mut held = self
            .objects
            .remove(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        let result = self.materialize(&mut held.node);
        self.objects.insert(object, held);
        result
    }

    fn prepare_detach(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<(), granary_fuse::WriteError> {
        self.check_mount_view()?;
        let query = self
            .mediator
            .overlay_transaction(|overlay| overlay.query_path_inode(path))
            .map_err(|error| write_error(&error))?;
        if matches!(query, crate::overlay_store::OverlayQuery::Missing) {
            return Ok(());
        }
        if let Some(inode) = query_value(query)? {
            if self.objects.contains_key(&inode) {
                // The held entry already owns the preparation context. Its refresh
                // still admits readiness and checks the current inverse association.
                self.prepare_object(inode)?;
            } else if self
                .mediator
                .leased(inode)
                .map_err(|error| write_error(&error))?
            {
                self.prepare_overlay(path)?;
            }
        }
        Ok(())
    }

    fn read_object(
        &mut self,
        object: u64,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, granary_fuse::WriteError> {
        if length > granary_vfs::READ_MAX_BYTES as usize {
            return Err(granary_fuse::WriteError::Invalid);
        }
        self.check_mount_view()?;
        self.refresh_object(object)?;
        let held = self
            .objects
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        let node = &held.node;
        let wanted = node.size.saturating_sub(offset).min(length as u64);
        let content = match node.kind {
            OverlayKind::File { content } => content,
            _ => None,
        };
        if held.replaced.is_some() {
            // The opened content is read by its id: the path now names
            // another file, and the base no longer holds this one.
            let content = content.ok_or(granary_fuse::WriteError::Invalid)?;
            let result = self
                .mediator
                .with(|local| {
                    let mut immutable = local.immutable_content()?;
                    Ok(read_chunks(offset, wanted, |at, length| {
                        immutable.read_content(content, at, length)
                    })?)
                })
                .map_err(|error| write_error(&error));
            if matches!(
                result,
                Err(granary_fuse::WriteError::Backend(
                    granary_fuse::MountError::Unavailable | granary_fuse::MountError::Corrupt
                ))
            ) {
                self.completion_tokens.remove(content);
            }
            return result;
        }
        let enforce_base = self.view_state != sync::MountViewState::Direct;
        let result = self
            .mediator
            .with(|local| {
                let pin = sync::pinned(local)?;
                local.guard_view()?;
                local.overlay_transaction(|overlay| {
                    let (_, view) = overlay.preparation_view(node)?;
                    if enforce_base && (view.base_id, view.base_seq) != (pin.base_id, pin.base_seq)
                    {
                        return Ok((view, None));
                    }
                    let bytes = read_chunks(offset, wanted, |at, length| {
                        if let Some(stage) = node.stage_id {
                            overlay.read_stage(stage, at, length)
                        } else {
                            overlay.read_base(&node.path, at, length)
                        }
                    })?;
                    Ok((view, Some(bytes)))
                })
            })
            .map_err(|error| write_error(&error));
        match result {
            Ok((view, Some(bytes))) => {
                self.admit_mount_view(view)?;
                Ok(bytes)
            }
            Ok((view, None)) => {
                self.admit_mount_view(view)?;
                Err(granary_fuse::WriteError::Backend(
                    granary_fuse::MountError::Io,
                ))
            }
            Err(error) => {
                self.admit_mediator_view()?;
                if matches!(
                    error,
                    granary_fuse::WriteError::Backend(
                        granary_fuse::MountError::Unavailable | granary_fuse::MountError::Corrupt
                    )
                ) && let Some(content) = content
                {
                    self.completion_tokens.remove(content);
                }
                Err(error)
            }
        }
    }

    fn prepare_overlay(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<(), granary_fuse::WriteError> {
        self.check_mount_view()?;
        let mut node = self.path_entry(path)?;
        self.materialize(&mut node)
    }

    fn overlay_setattr(
        &mut self,
        path: &[granary_core::manifest::Name],
        size: Option<u64>,
        exec: Option<bool>,
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        use granary_fuse::WriteError as E;
        self.check_mount_view()?;
        let mut node = self.path_entry(path)?;
        if !matches!(node.kind, OverlayKind::File { .. }) {
            return Err(E::IsDirectory);
        }
        if size.is_some_and(|size| size > granary_core::overlay_journal::SIZE_MAX) {
            return Err(E::TooBig);
        }
        if size.is_some() {
            self.materialize(&mut node)?;
            if node.path != path {
                return Err(E::Missing);
            }
        }
        let exec = exec.filter(|exec| *exec != node.exec);
        let change = exec
            .map(|exec| journal_location(&node.path).map(|at| (exec, at)))
            .transpose()?;
        let result = if let Some(size) = size {
            let mut truncated = false;
            let (stage, result) = self.change_staged(&node, |overlay, stage| {
                set_size_and_exec(overlay, stage, size, change, &mut truncated)
            });
            if truncated {
                node.stage_id = stage;
                node.size = size;
                if let Some(held) = self.objects.get_mut(&node.inode) {
                    held.node.size = size;
                }
            }
            result
        } else {
            set_exec(&self.mediator, change)
        };
        result?;
        if let Some(exec) = exec {
            node.exec = exec;
            if let Some(held) = self.objects.get_mut(&node.inode) {
                held.node.exec = exec;
            }
        }
        #[cfg(test)]
        if self.setattr_release_after_effect {
            self.mediator
                .phase_for_test(granary_core::overlay_ownership::Phase::Releasing)
                .map_err(|error| write_error(&error))?;
        }
        // Compare the owned result with authority even after a metadata-only
        // effect; the comparison also admits readiness and index consistency.
        let (query, modified) = self
            .mediator
            .overlay_transaction(|overlay| {
                let query = overlay.query_inode_change(&node)?;
                Ok((query, overlay.modified(node.inode)))
            })
            .map_err(|error| write_error(&error))?;
        if let Some(current) = query_value(query)? {
            node = current;
        }
        Ok(query_metadata(crate::overlay_store::OverlayQueryEntry {
            entry: Some(node),
            nlink: 1,
            modified,
        }))
    }
    fn overlay_mutate(
        &mut self,
        operation: granary_fuse::OverlayMutation<'_>,
    ) -> Result<(), granary_fuse::WriteError> {
        self.mutate(operation)
    }

    /// Ends reporting and finishes the writable session's coordination and cache.
    fn shutdown(&mut self) -> Result<(), String> {
        self.end_reporting();
        drop(self.notices.take());
        if let Some(shutdown) = self.shutdown.clone() {
            // Close the cache after the controller answers, even if it lost
            // the sequence. The handle reports the outcome, so only the
            // cache's result is returned.
            let outcome = shutdown.begin(crate::sync::Trigger::SessionEnd).outcome;
            let cache = granary_fuse::MountBackend::shutdown(&mut self.session);
            if !outcome.released() {
                crate::observe::OperatorDiagnostic::writable_shutdown_coordination_failed(
                    outcome.class(),
                    cache.is_ok(),
                )
                .emit();
            }
            return cache;
        }
        // With no engine attached nothing can be flushed: a store that still
        // owes the authority an answer is reported.
        let coordination = self.mediator.check_quiescent();
        let cache = granary_fuse::MountBackend::shutdown(&mut self.session);
        match (coordination, cache) {
            (Ok(()), result) => result,
            (Err(error), cache) => {
                crate::observe::OperatorDiagnostic::writable_shutdown_coordination_failed(
                    coordination_class(&error),
                    cache.is_ok(),
                )
                .emit();
                Err(format!(
                    "WritableShutdownCoordinationFailed: {error}; cache={}",
                    cache.err().unwrap_or_else(|| "closed".to_owned())
                ))
            }
        }
    }
    /// Ends reporting and abandons the session without a clean cache close.
    fn abandon(&mut self) {
        self.end_reporting();
        drop(self.notices.take());
        granary_fuse::MountBackend::abandon(&mut self.session);
    }
}

/// Open a writable mount through every admission gate, including local custody.
/// # Errors
/// The first ordered startup refusal, with its stable session failure event.
pub fn start_writable(
    input: &WritableStart<'_>,
    clock: &(impl Clock + Clone + 'static),
    rng: &mut impl Rng,
    random: &mut (impl SecureRandom + Send),
    sink: &mut dyn crate::LocalReporter,
) -> Result<WritableReadiness<HttpStore, crate::OverlayDisk>, WritableStartError> {
    start_with(
        input,
        cfg!(target_os = "linux"),
        || {
            let (key, spare, credential) = load_local(input)?;
            let scope = input
                .scope
                .as_ref()
                .ok_or_else(|| refusal("WritableCredentialsRequired"))?;
            scope
                .digest()
                .map_err(|_| refusal("WritableCredentialsRequired"))?;
            let base = std::str::from_utf8(&scope.authority_base)
                .map_err(|_| refusal("WritableCredentialsRequired"))?;
            let remote = HttpStore::with_client_credential(
                base,
                scope.pins.clone(),
                &crate::AmbientNetwork,
                Some(credential),
            )
            .map_err(|_| refusal("WritableCredentialInputRefused"))?;
            Ok((key, spare, metered_remote(&remote)))
        },
        |store: &Store| crate::OverlayDisk::new(store.publication_root(), input.euid),
        random,
        clock,
        rng,
        sink,
    )
}

pub(crate) fn metered_remote(remote: &HttpStore) -> HttpStore {
    remote.with_metrics(crate::ClientMetrics::new(
        &mut granary_net::secure_random::OsSecureRandom::new(),
    ))
}

/// The signing key and its spare from the seed, read once, and the client
/// credential.
pub(crate) fn load_local(
    input: &WritableStart<'_>,
) -> Result<(SigningKey, SigningKey, crate::ClientCredential), WritableStartError> {
    let seed = input
        .seed
        .ok_or_else(|| refusal("WritableSigningKeyRequired"))?;
    let store = input
        .store
        .ok_or_else(|| refusal("WritableStoreRequired"))?;
    check_managed_paths(seed, input.credential_key, store, input.cache)?;
    let loaded = crate::load_existing_signing_key_with_spare(seed, input.euid)
        .map_err(|_| refusal("WritableKeyInputRefused"))?;
    let credential = crate::ClientCredential::from_configured(
        input.certificate,
        input.credential_key,
        input.euid,
    )
    .map_err(|_| refusal("WritableCredentialInputRefused"))?
    .ok_or_else(|| refusal("WritableCredentialsRequired"))?;
    if loaded.seed_identity == credential.key_file_identity() {
        return Err(refusal("WritableCredentialInputRefused"));
    }
    let spare = loaded
        .spare
        .ok_or_else(|| refusal("WritableKeyInputRefused"))?;
    Ok((loaded.key, spare, credential))
}

#[expect(
    clippy::disallowed_methods,
    reason = "read-only managed path resolution for support sources and key comparisons before \
              any writable state is created"
)]
/// Resolve a managed input through its real existing ancestors.
///
/// # Errors
///
/// Refuses an unreadable path or a missing leaf below a symlinked ancestor.
#[doc(hidden)]
pub fn managed_path(path: &Path) -> Result<std::path::PathBuf, WritableStartError> {
    match std::fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for ancestor in path.ancestors() {
                if std::fs::symlink_metadata(ancestor)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
                {
                    return Err(refusal("WritableKeyInputRefused"));
                }
            }
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let leaf = path
                .file_name()
                .ok_or_else(|| refusal("WritableKeyInputRefused"))?;
            Ok(managed_path(parent)?.join(leaf))
        }
        Err(_) => Err(refusal("WritableKeyInputRefused")),
    }
}
fn check_managed_paths(
    seed: &Path,
    tls: Option<&Path>,
    store: &Path,
    cache: Option<&Path>,
) -> Result<(), WritableStartError> {
    let store = managed_path(store)?;
    let cache = cache.map(managed_path).transpose()?;
    if cache
        .as_ref()
        .is_some_and(|cache| cache.starts_with(&store) || store.starts_with(cache))
    {
        return Err(refusal("WritableKeyInputRefused"));
    }
    let mut sidecar = seed.as_os_str().to_owned();
    sidecar.push(".pub");
    for path in [Some(seed), Some(Path::new(&sidecar)), tls]
        .into_iter()
        .flatten()
    {
        let path = managed_path(path)?;
        if std::iter::once(&store)
            .chain(cache.iter())
            .any(|root| path.starts_with(root) || root.starts_with(&path))
        {
            return Err(refusal("WritableKeyInputRefused"));
        }
    }
    Ok(())
}

/// Execute common admission with deterministic custody and transport seams.
/// The loader must use existing-file custody and path separation, and load the
/// credential before constructing the pinned authority pool. It may not create keys.
/// It returns the signing key, its spare from the same seed bytes, and the authority.
/// It receives no serving/ownership permission; equality is checked here before requests.
/// # Errors
/// The first failed gate, with a stable session failure event.
#[expect(
    clippy::too_many_arguments,
    reason = "ordered inputs plus explicit host, custody, storage, entropy, clock, jitter and output seams"
)]
pub(crate) fn start_with<R, P>(
    input: &WritableStart<'_>,
    linux: bool,
    load: impl FnOnce() -> Result<(SigningKey, SigningKey, R), WritableStartError>,
    io: impl FnOnce(&Store) -> P,
    random: &mut (impl SecureRandom + Send),
    clock: &(impl Clock + Clone + 'static),
    rng: &mut impl Rng,
    sink: &mut dyn crate::LocalReporter,
) -> Result<WritableReadiness<R, P>, WritableStartError>
where
    R: WritableAuthority + crate::SyncRemote + crate::AuthorityTransport + Sync + 'static,
    P: OverlayIo + Clone + Send + Sync + 'static,
{
    let result = check_rails(input, linux)
        .and_then(|()| start_inner(input, load, io, random, clock, rng, sink));
    if let Err(error) = &result {
        observe::op_failed(OperationKind::Session, error.class());
    }
    result
}

/// Admit a writable mount using the single root key bound to its signer.
#[expect(
    clippy::too_many_lines,
    reason = "one visible ordered admission sequence with explicit deterministic seams"
)]
fn start_inner<R, P>(
    input: &WritableStart<'_>,
    load: impl FnOnce() -> Result<(SigningKey, SigningKey, R), WritableStartError>,
    io: impl FnOnce(&Store) -> P,
    random: &mut (impl SecureRandom + Send),
    clock: &(impl Clock + Clone + 'static),
    rng: &mut impl Rng,
    sink: &mut dyn crate::LocalReporter,
) -> Result<WritableReadiness<R, P>, WritableStartError>
where
    R: WritableAuthority + crate::SyncRemote + crate::AuthorityTransport + Sync + 'static,
    P: OverlayIo + Clone + Send + Sync + 'static,
{
    let public = input.check_posture()?;
    input
        .seed
        .ok_or_else(|| refusal("WritableSigningKeyRequired"))?;
    if input.certificate.is_none() || input.credential_key.is_none() || input.scope.is_none() {
        return Err(refusal("WritableCredentialsRequired"));
    }
    let store_path = input
        .store
        .ok_or_else(|| refusal("WritableStoreRequired"))?;
    let cache_path = input.cache.ok_or_else(|| refusal("CacheDirRequired"))?;
    let scope = input
        .scope
        .as_ref()
        .ok_or_else(|| refusal("WritableCredentialsRequired"))?;
    crate::RootVerifier::trusting(public)
        .map_err(|error| WritableStartError::ReadView(MountError::Anchor(error)))?;
    let (key, spare, mut remote) = load()?;
    if key.public_key() != &public {
        return Err(refusal("WritableKeyMismatch"));
    }
    let start_runtime = finish::StartRuntime::new(new_start_runtime()?);
    let runtime = start_runtime.get()?;
    match runtime.block_on(remote.writable_status(&input.volume)) {
        Ok(StatusResponse::Observed(_)) => (),
        Ok(StatusResponse::Refused(StatusRefusal::UnknownTarget)) => {
            return Err(refusal("WritableAuthorityRequired"));
        }
        Ok(StatusResponse::Refused(StatusRefusal::UnknownVolume)) => {
            return Err(refusal("WritableVolumeUnserved"));
        }
        Ok(StatusResponse::Refused(StatusRefusal::NoLog)) => {
            return Err(refusal("WritableAuthorityUninitialised"));
        }
        Err(AuthorityError::Transport(error)) if error.is_handshake_refused() => {
            return Err(WritableStartError::RefusedBecause {
                name: "WritableAuthorityUnavailable",
                class: FailureClass::Unavailable,
                reason: HANDSHAKE_REFUSED_REMEDY.to_owned(),
            });
        }
        Ok(StatusResponse::ServiceUnavailable(_) | StatusResponse::Internal)
        | Err(AuthorityError::Transport(_) | AuthorityError::Elapsed) => {
            return Err(unavailable("WritableAuthorityUnavailable"));
        }
        _ => return Err(invalid("WritableDiscoveryInvalid")),
    }
    let keys = TrustedKeys::new([public]).map_err(|_| invalid("SyncBase"))?;
    {
        let reply = readback(&remote, runtime, scope, &input.volume, &keys, None)?;
        judge_readback(&reply, &input.volume, &keys)?;
    }
    // The store stays locked from here on, so no other start can create local
    // state for another scope after this check. It precedes every cache change
    // and refuses local state of another scope, alone or beside this scope's.
    let mut store = Store::open_for_writable_mount(store_path).map_err(|error| match error {
        StoreOpenError::RootMode { path, mode } => WritableStartError::StoreRootMode { path, mode },
        StoreOpenError::Store(error) => refusal_because("WritableStoreInputRefused", error),
    })?;
    let mut io = io(&store);
    check_store_scope(&store, &mut io, scope, &input.volume)?;
    let missing_commit = crate::writable_store::find_unpublished_commit(
        &mut store,
        &mut io,
        scope,
        &input.volume,
        input.euid,
    );
    check_store_at_root(&store)?;
    let mut acknowledged_missing_commit = None;
    if let Some(missing) = missing_commit? {
        let publication_id = missing.record.publication_id;
        let other_changes = missing.writer_with_other_work.is_some();
        if !other_changes || input.acknowledge_missing_commit != Some(publication_id) {
            observe::recover(observe::RecoverEvent::JournalBlocked(
                "unpublished-commit-missing",
            ));
            return Err(WritableStartError::UnpublishedCommit {
                publication_id,
                other_changes,
            });
        }
        acknowledged_missing_commit = Some(publication_id);
    }
    if let Ok(scope_digest) = scope.digest() {
        let hint = crate::overlay_store::upload_progress::file_name(&scope_digest, &input.volume);
        crate::overlay_store::upload_progress::remove_temporary(
            &mut io,
            store.publication_root(),
            &hint,
        );
    }
    admit_saved_progress(&mut store, &mut io, scope, &input.volume, input.euid)?;
    if input.reset_floor {
        let mut cache = Cache::open(cache_path, input.cache_quota, &input.cache_origin)
            .map_err(|error| WritableStartError::ReadView(MountError::Cache(error)))?;
        let reset = cache.reset_mount_anchor(&input.volume);
        let close = Cache::close(cache);
        reset.map_err(|error| refusal_because("WritableResetFloorRefused", error))?;
        close.map_err(|error| refusal_because("WritableResetFloorRefused", error.unquoted()))?;
    }
    // The head and the cache are checked before the authority sees an
    // ownership change.
    let mut session = open_base_session(&remote, input, public, None, cache_path, sink)?;
    // The session opened on a runtime of its own while nothing drove these
    // connections, so the server may have closed them unseen.
    remote = remote.read_facade();
    let store_root = store.publication_root().to_owned();
    let mut mediator = WritableStore::new(
        store,
        OverlayConfig {
            scope: scope.clone(),
            volume: input.volume.clone(),
            euid: input.euid,
            cap: input.overlay_cap_bytes,
            ownership_completion_reserve: granary_core::overlay_ownership::REPLACEMENT_RESERVE,
            instance: [0; 16],
        },
        io.clone(),
        random,
        start_faults(),
        |doc, prefix| verifies(&public, doc, prefix),
    )
    .map_err(|error| name_replaced_store::<WritableStartError>(error, &store_root))?;
    mediator.acknowledged_missing_commit = acknowledged_missing_commit;
    mediator.check_refusal_report_custody()?;
    // Its bytes would count against the cap of the first saved request.
    mediator.remove_interrupted_journal_temporary()?;
    crate::recovery::preflight_residual(&mut mediator, &remote, &keys, runtime, || {
        crate::TokioSyncRuntime
            .now()
            .checked_add(finish::phase_bound())
            .ok_or_else(|| crate::sync::refused("SyncDeadline"))
    })?;
    mediator.set_contention_threshold(input.contention_threshold);
    mediator.construction_workspace_bytes = input.construction_workspace_bytes;
    if let Some(metrics) = session.metrics() {
        mediator.set_metrics(metrics.clone());
    }
    settle_retained(
        &mut mediator,
        clock,
        selected_history_refusal,
        |mediator, request, landed_replay| {
            drive_inner(
                mediator,
                &remote,
                runtime,
                scope,
                request,
                &keys,
                clock,
                rng,
                landed_replay,
                None,
            )
        },
    )?;
    // Dispose old callers before any new succession can replace the selected
    // receipt that identifies their exact retained Register evidence.
    for capture in mediator.reopened_captures()? {
        mediator.fail_reopened_capture(&capture)?;
    }
    let mut fresh_succession = false;
    if mediator.has_unresolved_ordinary_registration()
        || (mediator.landed_replay()?.is_some() && mediator.selection_may_need_proof()?)
    {
        let prepare = |mediator: &mut WritableStore<P>, attempted: Option<u64>| {
            let reply = readback(&remote, runtime, scope, &input.volume, &keys, None)?;
            let observed = scoped_readback(&reply, scope, &input.volume, &keys)?;
            let row = unique_writer_row(&observed.rows, mediator.writer_uuid())?;
            if let Some(generation) = attempted {
                if row.is_none_or(|row| row.generation <= generation) {
                    return Err(refusal("WritableRecoveryRequired"));
                }
            } else {
                let current = intent::decode_receipt(&mediator.snapshot().current)
                    .map_err(|_| refusal("WritableRecoveryRequired"))?;
                if mediator.snapshot().phase != Phase::Unowned
                    && row.is_none_or(|row| row.epoch > current.epoch)
                {
                    // Only the authority can fence the stale owner.
                    return Ok(mediator.prepare_succession(clock)?);
                }
            }
            let row = row.ok_or_else(|| refusal("WritableRecoveryRequired"))?;
            Ok(
                mediator.prepare_succession_from_row(row, clock, |doc, prefix| {
                    verifies(&public, doc, prefix)
                })?,
            )
        };
        let request = prepare(&mut mediator, None)?;
        let attempted_generation = match intent::decode_ownership(request.bytes())
            .map_err(|_| invalid("WritableIntentDiscoveryInvalid"))?
            .mode
        {
            intent::OwnershipMode::Takeover { generation, .. } => generation,
            intent::OwnershipMode::Acquire { .. } => {
                return Err(invalid("WritableIntentDiscoveryInvalid"));
            }
        };
        let first = drive(
            &mut mediator,
            &remote,
            runtime,
            scope,
            &request,
            &keys,
            clock,
            rng,
            None,
        );
        if matches!(
            &first,
            Err(WritableStartError::Coordination(
                CoordinationError::Refused("IntentSelectionChanged")
            ))
        ) {
            let retry = prepare(&mut mediator, Some(attempted_generation))?;
            drive(
                &mut mediator,
                &remote,
                runtime,
                scope,
                &retry,
                &keys,
                clock,
                rng,
                None,
            )?;
        } else {
            first?;
        }
        fresh_succession = true;
    }
    if !fresh_succession && mediator.snapshot().phase != Phase::Unowned {
        let request = mediator.prepare_succession(clock)?;
        drive(
            &mut mediator,
            &remote,
            runtime,
            scope,
            &request,
            &keys,
            clock,
            rng,
            None,
        )?;
    }
    // A retained or new takeover can settle to Unowned in this invocation.
    if mediator.snapshot().phase == Phase::Unowned {
        if mediator.has_unresolved_ordinary_registration()
            || (mediator.has_selected_ordinary_recovery_evidence()
                && mediator.dirty_journal_base()?.is_some())
        {
            return Err(refusal("WritableRecoveryRequired"));
        }
        let reply = readback(&remote, runtime, scope, &input.volume, &keys, None)?;
        let observed = scoped_readback(&reply, scope, &input.volume, &keys)?;
        if observed
            .rows
            .iter()
            .any(|row| row.writer == mediator.writer_uuid())
        {
            return Err(refusal("WritableRecoveryRequired"));
        }
        let request = mediator.prepare_acquire(observed.cursor, clock)?;
        drive(
            &mut mediator,
            &remote,
            runtime,
            scope,
            &request,
            &keys,
            clock,
            rng,
            None,
        )?;
    }
    // Replay work or a saved clean cut on the journal's own authenticated base.
    let finish_base = match mediator.dirty_journal_base()? {
        Some(base) => Some(base),
        None => mediator
            .check_clean_selected_history()
            .map_err(selected_history_refusal)?
            .map(|header| (header.base_root, header.base_seq)),
    };
    if let Some(base) = finish_base {
        // The phase's own session takes the cache, and the serving session
        // opens on the head finishing produced.
        finish::close_session(session)?;
        mediator = finish::finish_interrupted_shutdown(
            finish::Inputs {
                input,
                cache_path,
                remote: &remote,
                runtime,
                public,
                key: &key,
                spare,
                clock,
            },
            base,
            mediator,
            io.clone(),
            random,
            rng,
            sink,
        )?;
        // Interrupted finishing can record a refusal before the new handoff.
        mediator.check_refusal_report_custody()?;
        session = open_base_session(&remote, input, public, None, cache_path, sink)?;
    }
    mediator
        .check_clean_selected_history()
        .map_err(selected_history_refusal)?;
    let base_id = GrainId::of(&session.pre.root_bytes);
    let mut prepared = session.pre.doc.clone();
    let base_seq = prepared.seq;
    let pin_nodes = session.pre.nodes.clone();
    let mut snapshot = session
        .snapshot(input.policy)
        .map_err(|_| invalid("WritableSnapshotRefused"))?;
    let start_time = crate::overlay_store::start_time(snapshot.timestamp(), clock);
    snapshot
        .set_shown_time(start_time)
        .map_err(|_| invalid("WritableSnapshotRefused"))?;
    let base = overlay_base(&snapshot, input.construction_workspace_bytes)?;
    let pin_files = pinned_files(&snapshot, &base)?;
    let header = JournalHeader {
        version: JournalVersion::CURRENT,
        writer: mediator.writer_uuid(),
        base_root: base_id,
        base_seq,
        next_stage_id: 1,
        receipt_generation: 0,
    };
    // The verdict on the registered root precedes the overlay's open, so a
    // start that refuses leaves the journal on its own base.
    let registered = mediator.snapshot().root.clone();
    if !registered.is_empty() {
        let selected = root::decode_root(&registered).map_err(|_| invalid("IntentPreparedRoot"))?;
        if mediator.has_unanswered_selected_prefix() {
            return Err(refusal("WritableRecoveryRequired"));
        }
        if !same_tree(&selected, &prepared)
            && !registered_root_published(
                &remote,
                runtime,
                &input.volume,
                &public,
                &registered,
                &selected,
            )?
        {
            return Err(refusal("WritableRecoveryRequired"));
        }
    }
    mediator.clear_selected_ordinary_recovery_evidence()?;
    let carry_forward = carry_permitted(
        &mediator.retained_requests(),
        mediator.publication_unsettled()?,
    );
    mediator.open_overlay_local(header, base.clone(), io, carry_forward)?;
    for request in mediator.retained_requests() {
        if request.operation() != Operation::Register {
            return Err(refusal("WritableRecoveryRequired"));
        }
        drive(
            &mut mediator,
            &remote,
            runtime,
            scope,
            &request,
            &keys,
            clock,
            rng,
            None,
        )?;
    }
    mediator.check_initial_state()?;
    // The mount serves writes only on a journal of the current version.
    mediator.upgrade_journal()?;
    let _ = mediator.remove_upload_progress();
    prepared.seq = base_seq
        .checked_add(1)
        .filter(|seq| *seq < u64::MAX)
        .ok_or_else(|| refusal("WritableRecoveryRequired"))?;
    prepared.parent = Some(base_id);
    prepared.writer_uuid = mediator.writer_uuid();
    prepared.timestamp = clock.now();
    prepared.sigs.clear();
    let prefix = root::signing_prefix_of(&prepared).map_err(|_| invalid("IntentPreparedRoot"))?;
    prepared.sigs.push(RootSig {
        key_id: key.key_id(),
        sig: key.sign(&prefix),
    });
    let signer = CheckedSigner {
        key: Some(key),
        public,
    };
    let bytes = root::encode_root(&prepared).map_err(|_| invalid("IntentPreparedRoot"))?;
    let request = mediator.prepare_registration(&bytes, vec![], clock, |doc, prefix| {
        verifies(&signer.public, doc, prefix)
    })?;
    drive(
        &mut mediator,
        &remote,
        runtime,
        scope,
        &request,
        &keys,
        clock,
        rng,
        None,
    )?;
    mediator.check_readiness()?;
    let receipt = intent::decode_receipt(&mediator.snapshot().current)
        .map_err(|_| invalid("IntentReceipt"))?;
    let owner = (mediator.writer_uuid(), receipt.epoch, receipt.instance);
    let initial_view = finish::session_view(&session, pin_nodes, pin_files);
    let initial_metadata_size = initial_view.metadata_size();
    mediator.bind_mount(std::sync::Arc::new(initial_view));
    mediator.start_times(std::sync::Arc::new(clock.clone()), start_time);
    // Nothing below can fail: only a start that succeeds warns.
    mediator.warn_if_tree_above_cap();
    let report_state =
        sync::ReportState::new(session.pre.doc.seq, input.construction_workspace_bytes);
    Ok(WritableReadiness {
        mount: WritableMount {
            session,
            mediator: SharedWritableStore::new(mediator),
            signer,
            owner,
            view_state: sync::MountViewState::Direct,
            initial_metadata_size,
            report_state: std::sync::Arc::new(std::sync::Mutex::new(report_state)),
            view_binding: None,
            notices: None,
            view_boundary: None,
            sync_profile: input.sync_profile,
            view: input.view,
            live_driver: false,
            #[cfg(test)]
            live_options: crate::SyncOptions::default(),
            sync_jobs: None,
            shrink_jobs: None,
            shutdown: None,
            shutdown_bound: crate::sync::DEFAULT_SHUTDOWN_BOUND,
            objects: std::collections::BTreeMap::new(),
            completion_tokens: CompletionTokens::default(),
            #[cfg(test)]
            planning_changes_remaining: 0,
            #[cfg(test)]
            planning_attempts: 0,
            #[cfg(test)]
            materialization_passes: 0,
            #[cfg(test)]
            planning_work_boundaries: Vec::new(),
            #[cfg(test)]
            planning_replace: false,
            #[cfg(test)]
            planning_move: None,
            #[cfg(test)]
            setattr_release_after_effect: false,
            #[cfg(test)]
            planning_hook: None,
            #[cfg(test)]
            before_materialize_hook: None,
            #[cfg(test)]
            after_view_hook: None,
        },
        snapshot,
        base: (input.volume.clone(), base_seq, base_id),
        owner,
        mountpoint: input.mountpoint.to_owned(),
    })
}

/// Open the verified base for writable startup or recovery. Startup discovers
/// the head, and recovery selects the journal's sequence.
fn open_base_session<R: WritableAuthority>(
    remote: &R,
    input: &WritableStart<'_>,
    public: [u8; 32],
    seq: Option<u64>,
    cache_path: &Path,
    sink: &mut dyn crate::LocalReporter,
) -> Result<MountSession<R>, WritableStartError> {
    MountSession::open(
        remote.read_facade(),
        input.volume.clone(),
        Some(Box::new(public)),
        None,
        false,
        seq,
        cache_path,
        input.cache_quota,
        &input.cache_origin,
        crate::MountOpenOptions {
            sharing: input.options,
            manifest_prefetch: false,
            existing_cache_only: false,
            retryable_startup: false,
        },
        sink,
    )
    .map_err(WritableStartError::ReadView)
}

/// Whether a start may carry a clean journal forward: no request is retained,
/// whose journal record or outcome may still be owed, and no publication is
/// unsettled. Either keeps the journal on its base, where the start's later
/// refusal finds it.
pub(crate) fn carry_permitted(retained: &[PendingIntent], publication_unsettled: bool) -> bool {
    retained.is_empty() && !publication_unsettled
}

/// Whether two roots name the same tree: manifest root, binmap index, sheaf
/// head and chunker spec.
fn same_tree(a: &RootDoc, b: &RootDoc) -> bool {
    a.manifest_root == b.manifest_root
        && a.binmap_index == b.binmap_index
        && a.sheaf_head == b.sheaf_head
        && a.chunker_spec == b.chunker_spec
}

/// Whether every byte acknowledged under the registered prepared root `bytes`
/// is in a root the store has published and verified under `public`: the
/// root itself at its seq, which a landing's refresh registers, or else its
/// parent at the seq below holding the same tree, which a start registers.
/// The parent is tried only when another root, or none, holds the root's seq.
/// # Errors
/// `WritableAuthorityUnavailable` for a read a retry can clear, and
/// `WritableDiscoveryInvalid` for a malformed or refused answer, or a root
/// that does not verify at a published seq.
fn registered_root_published<R: RootStore>(
    remote: &R,
    runtime: &tokio::runtime::Runtime,
    volume: &VolumeName,
    public: &[u8; 32],
    bytes: &[u8],
    doc: &RootDoc,
) -> Result<bool, WritableStartError> {
    let trusted =
        crypto::TrustedKeys::new([*public]).map_err(|_| invalid("WritableDiscoveryInvalid"))?;
    let read = |seq, expected| {
        runtime.block_on(crate::sync::PublishedRoot::read(
            remote,
            volume,
            seq,
            Some(expected),
            &trusted,
        ))
    };
    match read(doc.seq, GrainId::of(bytes)) {
        Ok(_) => return Ok(true),
        Err(CoordinationError::Refused("ViewRootUnpublished" | "ViewRootMismatch")) => {}
        Err(error) => return Err(published_read_refusal(&error)),
    }
    let (Some(parent), Some(seq)) = (doc.parent, doc.seq.checked_sub(1).filter(|seq| *seq > 0))
    else {
        return Ok(false);
    };
    match read(seq, parent) {
        Ok(published) => Ok(same_tree(published.doc(), doc)),
        Err(CoordinationError::Refused("ViewRootUnpublished" | "ViewRootMismatch")) => Ok(false),
        Err(error) => Err(published_read_refusal(&error)),
    }
}

/// The start's refusal for a published-root read that failed other than by
/// naming no root or another root: retryable for a transient store answer,
/// permanent until investigated for every other.
fn published_read_refusal(error: &CoordinationError) -> WritableStartError {
    if matches!(error, CoordinationError::Refused("ViewRootUnavailable")) {
        unavailable("WritableAuthorityUnavailable")
    } else {
        invalid("WritableDiscoveryInvalid")
    }
}

/// Read the authority snapshot within the remaining budget.
fn readback<R: WritableAuthority>(
    remote: &R,
    runtime: &tokio::runtime::Runtime,
    scope: &Scope,
    volume: &VolumeName,
    trusted: &TrustedKeys,
    deadline: Option<tokio::time::Instant>,
) -> Result<IntentReply, WritableStartError> {
    run_before(
        runtime,
        deadline,
        remote.writable_readback(scope, volume, trusted),
    )?
    .map_err(crate::writable_store::readback_transport_error)
    .map_err(readback_error)
}

fn readback_error(error: CoordinationError) -> WritableStartError {
    match error {
        CoordinationError::Refused(name) => {
            WritableStartError::Refused(name, coordination_class(&error))
        }
        error => error.into(),
    }
}

/// Judge the snapshot and require it to belong to this scope and volume.
fn scoped_readback<'a>(
    reply: &'a IntentReply,
    scope: &Scope,
    volume: &VolumeName,
    trusted: &TrustedKeys,
) -> Result<intent::Readback<'a>, WritableStartError> {
    let observed = judge_readback(reply, volume, trusted)?;
    crate::writable_store::check_readback_scope(reply, scope, volume).map_err(readback_error)?;
    Ok(observed)
}

/// Verify every live row before exposing any of the snapshot.
fn judge_readback<'a>(
    reply: &'a IntentReply,
    volume: &VolumeName,
    trusted: &TrustedKeys,
) -> Result<intent::Readback<'a>, WritableStartError> {
    crate::writable_store::judge_readback(reply, volume, |doc, prefix| {
        crypto::check_signatures(doc, prefix, trusted).is_ok()
    })
    .map_err(readback_error)
}

pub(crate) fn unique_writer_row<'rows, 'root>(
    rows: &'rows [intent::ReadbackRow<'root>],
    writer: [u8; 16],
) -> Result<Option<&'rows intent::ReadbackRow<'root>>, WritableStartError> {
    let mut matching = rows.iter().filter(|row| row.writer == writer);
    let row = matching.next();
    if matching.next().is_some() {
        return Err(invalid("WritableIntentDiscoveryInvalid"));
    }
    Ok(row)
}

/// Settle a retained request outside landed replay.
#[expect(
    clippy::too_many_arguments,
    reason = "retained request and deterministic clock/RNG/transport seams"
)]
fn drive<R: WritableAuthority, P: OverlayIo>(
    mediator: &mut WritableStore<P>,
    remote: &R,
    runtime: &tokio::runtime::Runtime,
    scope: &Scope,
    request: &PendingIntent,
    trusted: &TrustedKeys,
    clock: &impl Clock,
    rng: &mut impl Rng,
    deadline: Option<tokio::time::Instant>,
) -> Result<(), WritableStartError> {
    drive_inner(
        mediator, remote, runtime, scope, request, trusted, clock, rng, false, deadline,
    )
}

/// Settle retained requests before transferring ownership. Resolve Release
/// eligibility, then retire any expired handshake. Stop if expiry restored
/// a fence. Otherwise drive exact handshake and Release bytes, checking local
/// debt before replaying an Acquire. Defer a refresh that needs proof until
/// the finisher can replay the journal. The drive flag marks a landed refresh.
fn settle_retained<P: OverlayIo>(
    mediator: &mut WritableStore<P>,
    clock: &impl Clock,
    refuse_history: fn(crate::SelectedProofError) -> WritableStartError,
    mut drive: impl FnMut(&mut WritableStore<P>, &PendingIntent, bool) -> Result<(), WritableStartError>,
) -> Result<(), WritableStartError> {
    mediator.settle_expired_release(clock)?;
    mediator.settle_expired_handshake(clock)?;
    if mediator.snapshot().phase == Phase::Fenced {
        return Ok(());
    }
    for request in mediator.retained_requests().into_iter().filter(|request| {
        matches!(
            request.operation(),
            Operation::Ownership | Operation::Release
        )
    }) {
        if request.operation() == Operation::Ownership
            && intent::decode_ownership(request.bytes())
                .is_ok_and(|request| matches!(request.mode, intent::OwnershipMode::Acquire { .. }))
        {
            mediator.check_acquisition_debt()?;
        }
        if request.operation() == Operation::Release {
            mediator
                .check_clean_selected_history()
                .map_err(refuse_history)?;
            if mediator.selection_may_need_proof()? {
                shared_finish::check_selected_before_send(false, None, None)?;
            }
        }
        drive(mediator, &request, false)?;
        if mediator.snapshot().phase == Phase::Fenced {
            return Ok(());
        }
    }
    // Defer a refresh that could replace an unanswered selection. A
    // conditional takeover binds the observed selection before journal replay.
    if let Some(replay) = mediator.landed_replay()?
        && shared_finish::check_selected_before_send(
            !mediator.selection_may_need_proof()?,
            None,
            None,
        )
        .is_ok()
    {
        drive(mediator, replay.request(), true)?;
    }
    Ok(())
}

/// The prologue of an explicit recovery on a store that holds a carrier: its
/// retained requests settle as a start settles them, so a crash after an
/// adoption resumes the same takeover bytes. A matched landed refresh settles
/// before succession when the selection needs no proof. An expired handshake is retired before
/// driving retained requests, and its retained fence stops the drive. A
/// carrier fenced on entry is left as it is, and a settlement answered by a
/// displacement of a release or landed refresh leaves its fenced carrier
/// for classification. A displaced ownership handshake stops the prologue.
/// # Errors
/// As the start's settlement, except a release or landed refresh's persisted
/// displacement.
pub fn recovery_prologue<R: WritableAuthority, P: OverlayIo>(
    mediator: &mut WritableStore<P>,
    remote: &R,
    runtime: &tokio::runtime::Runtime,
    scope: &Scope,
    trusted: &TrustedKeys,
    clock: &impl Clock,
    rng: &mut impl Rng,
) -> Result<(), WritableStartError> {
    settle_recovery(mediator, clock, |mediator, request, landed_replay| {
        drive_inner(
            mediator,
            remote,
            runtime,
            scope,
            request,
            trusted,
            clock,
            rng,
            landed_replay,
            None,
        )
    })
    .map_err(|error| match error {
        WritableStartError::Coordination(CoordinationError::Overlay(
            OverlayError::SelectedProof(detail),
        )) => selected_history_refusal(detail),
        error => error,
    })
}

/// Settles retained ownership, release and eligible landed refresh requests.
pub(crate) fn settle_recovery<P: OverlayIo>(
    mediator: &mut WritableStore<P>,
    clock: &impl Clock,
    drive: impl FnMut(&mut WritableStore<P>, &PendingIntent, bool) -> Result<(), WritableStartError>,
) -> Result<(), WritableStartError> {
    if mediator.snapshot().phase == Phase::Fenced {
        return Ok(());
    }
    let mut drive = drive;
    settle_retained(
        mediator,
        clock,
        |error| CoordinationError::Overlay(OverlayError::SelectedProof(error)).into(),
        |mediator, request, landed_replay| match drive(mediator, request, landed_replay) {
            Err(WritableStartError::Coordination(CoordinationError::Fenced { .. }))
                if (request.operation() == Operation::Release || landed_replay)
                    && mediator.snapshot().phase == Phase::Fenced =>
            {
                Ok(())
            }
            settled => settled,
        },
    )
}

pub(crate) fn run_before<T: Send>(
    runtime: &tokio::runtime::Runtime,
    deadline: Option<tokio::time::Instant>,
    work: impl std::future::Future<Output = T> + Send,
) -> Result<T, WritableStartError> {
    let Some(deadline) = deadline else {
        return Ok(runtime.block_on(work));
    };
    runtime
        .block_on(crate::TokioSyncRuntime.timeout_at(deadline, work))
        .map_err(|_| crate::sync::refused("SyncDeadline").into())
}

pub(crate) fn check_deadline(
    deadline: Option<tokio::time::Instant>,
) -> Result<(), WritableStartError> {
    if deadline.is_some_and(|deadline| crate::TokioSyncRuntime.now() >= deadline) {
        return Err(crate::sync::refused("SyncDeadline").into());
    }
    Ok(())
}

/// Settle a retained request. Release supplies a fixed monotonic deadline,
/// capped by any enclosing deadline. With a deadline, early dispatch admission
/// waits at least 10 ms or the remaining wall-clock delay, whichever is longer,
/// without spending an attempt. Check the deadline on wake.
/// Without a deadline, dispatch admission is single-pass and an early retry
/// returns `IntentRetryNotEligible`. Landed replay keeps its existing wall-clock
/// retry horizon.
#[expect(
    clippy::too_many_arguments,
    reason = "retained request and deterministic clock/RNG/transport seams"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one retained-request loop keeps the fixed start deadline, expiry readback, wait, send and completion order visible"
)]
pub(crate) fn drive_inner<R: WritableAuthority, P: OverlayIo>(
    mediator: &mut WritableStore<P>,
    remote: &R,
    runtime: &tokio::runtime::Runtime,
    scope: &Scope,
    request: &PendingIntent,
    trusted: &TrustedKeys,
    clock: &impl Clock,
    rng: &mut impl Rng,
    landed_replay: bool,
    deadline: Option<tokio::time::Instant>,
) -> Result<(), WritableStartError> {
    // A carrier has one Release slot. Its retained settlement uses one
    // monotonic budget through all waits and sends, independent of wall ticks.
    let release = request.operation() == Operation::Release;
    let deadline = if release {
        let bound = crate::TokioSyncRuntime
            .now()
            .checked_add(crate::DEFAULT_RESOLUTION_BOUND)
            .ok_or_else(|| refusal("IntentDeadlineOverflow"))?;
        Some(deadline.map_or(bound, |outer| outer.min(bound)))
    } else {
        deadline
    };
    let rewait = deadline.is_some();
    let now_millis = || {
        crate::writable_store::clock_millis(clock.now())
            .ok_or_else(|| refusal("IntentClockInvalid"))
    };
    let replay_deadline = if landed_replay {
        let started = now_millis()?;
        Some(
            started
                .checked_add(
                    u64::try_from(crate::DEFAULT_RESOLUTION_BOUND.as_millis())
                        .map_err(|_| refusal("IntentDeadlineOverflow"))?,
                )
                .ok_or_else(|| refusal("IntentDeadlineOverflow"))?,
        )
    } else {
        None
    };
    'settle: loop {
        check_deadline(deadline)?;
        let classification = if landed_replay {
            Some(
                mediator
                    .landed_replay()?
                    .ok_or_else(|| refusal("IntentRequestNotRetained"))?,
            )
        } else {
            None
        };
        let (eligible, pending_expires) = mediator
            .snapshot()
            .pending
            .iter()
            .find(|pending| pending.body == request.bytes())
            .map(|pending| (pending.eligible, pending.expires))
            .ok_or_else(|| refusal("IntentRequestNotRetained"))?;
        let expires = classification.as_ref().map_or(
            pending_expires,
            crate::writable_store::LandedReplay::expires,
        );
        let now = now_millis()?;
        if landed_replay && now >= expires {
            let reply = readback(remote, runtime, scope, request.volume(), trusted, deadline)?;
            crate::writable_store::check_readback_scope(&reply, request.scope(), request.volume())
                .map_err(readback_error)?;
            let observed = judge_readback(&reply, request.volume(), trusted)?;
            let row = unique_writer_row(&observed.rows, mediator.writer_uuid())?;
            mediator.settle_expired_landed_replay(
                classification
                    .as_ref()
                    .ok_or_else(|| refusal("IntentRequestNotRetained"))?,
                row,
                clock,
            )?;
            return Ok(());
        }
        if let Some(replay_deadline) = replay_deadline {
            if let Some(wait) =
                crate::writable_store::landed_replay_delay_ms(now, eligible, replay_deadline)?
            {
                run_before(runtime, deadline, remote.writable_wait(wait))?;
                continue;
            }
        } else if eligible > now {
            run_before(runtime, deadline, remote.writable_wait(eligible - now))?;
            if release {
                continue;
            }
        }
        check_deadline(deadline)?;
        if rewait {
            while let Some(delay) = mediator.dispatch_inner(request, clock, landed_replay)? {
                let wait = delay.max(crate::writable_store::MIN_RETRY_WAIT_MS);
                run_before(runtime, deadline, remote.writable_wait(wait))?;
                check_deadline(deadline)?;
                if landed_replay {
                    continue 'settle;
                }
            }
        } else if landed_replay {
            mediator.dispatch_landed_replay(request, clock)?;
        } else {
            mediator.dispatch(request, clock)?;
        }
        check_deadline(deadline)?;
        let started = clock.now();
        let answer = run_before(
            runtime,
            deadline,
            remote.writable_send(scope, request, trusted),
        )?;
        let delay = answer
            .as_ref()
            .ok()
            .and_then(|reply| reply.retry_after())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(1000);
        let completion = if landed_replay {
            mediator.complete_landed_replay(
                request,
                answer.as_ref().map_err(|error| *error),
                clock,
                rng,
                delay,
                elapsed(started, clock.now()),
            )?
        } else {
            mediator.complete(
                request,
                answer.as_ref().map_err(|error| *error),
                clock,
                rng,
                delay,
                elapsed(started, clock.now()),
            )?
        };
        check_deadline(deadline)?;
        match completion {
            IntentCompletion::Accepted(_) | IntentCompletion::TakeoverAbsent => return Ok(()),
            IntentCompletion::Overtaken(_) => return Err(refusal("WritableRecoveryRequired")),
            IntentCompletion::Unknown => (),
        }
    }
}

fn elapsed(start: root::Timestamp, end: root::Timestamp) -> Option<std::time::Duration> {
    let nanos =
        |time: root::Timestamp| i128::from(time.secs) * 1_000_000_000 + i128::from(time.nanos);
    u64::try_from(nanos(end) - nanos(start))
        .ok()
        .map(std::time::Duration::from_nanos)
}
/// The overlay base entries of `snapshot`, each with its own inode from 2
/// up. A directory named at several paths is expanded at each of them, so
/// one copy of the entries is charged against `workspace_bytes` as they are
/// built.
///
/// # Errors
/// `SyncWorkspaceExhausted` before an entry that passes `workspace_bytes`,
/// or the directory it names, is kept. `WritableSnapshotRefused` for a tree
/// that cannot be read or holds a kind an overlay cannot hold.
pub(crate) fn overlay_base(
    snapshot: &granary_vfs::Snapshot,
    workspace_bytes: u64,
) -> Result<Vec<OverlayEntry>, WritableStartError> {
    use crate::overlay_store::retained_entry_bytes;
    use crate::writable_store::capture::push_overlay_base_entry;
    use granary_core::manifest::{DirEntry, Name};

    let root = snapshot.manifest_root();
    let budget = crate::sync::Budget::new(&(), workspace_bytes, None);
    let mut queue = vec![(root, Vec::new())];
    let mut result = Vec::new();
    let invalid_snapshot = || invalid("WritableSnapshotRefused");
    while let Some((directory, path)) = queue.pop() {
        let mut failure = None;
        let listing = snapshot.readdir(&directory, &directory, 2, |entry| {
            failure = Name::new(entry.name)
                .map_err(|_| invalid_snapshot())
                .and_then(|name| {
                    let count = result.len();
                    push_overlay_base_entry(
                        &path,
                        DirEntry {
                            name,
                            kind: entry.kind,
                        },
                        |_, _| {
                            u64::try_from(count)
                                .ok()
                                .and_then(|count| count.checked_add(2))
                                .ok_or_else(invalid_snapshot)
                        },
                        |entry| {
                            budget
                                .charge_reserved(retained_entry_bytes(entry))
                                .map_err(WritableStartError::from)
                        },
                        invalid_snapshot,
                        &mut queue,
                        &mut result,
                    )
                })
                .err();
            failure.is_some()
        });
        if let Some(error) = failure {
            return Err(error);
        }
        listing.map_err(|_| invalid_snapshot())?;
    }
    Ok(result)
}

fn mediated_capacity<P: OverlayIo>(
    overlay: &mut crate::WritableOverlay<'_, P>,
) -> Result<crate::OverlayObservation, OverlayError> {
    overlay.observation()
}

/// The root and every entry, from one observation.
fn mediated_nodes<P: OverlayIo>(
    overlay: &mut crate::WritableOverlay<'_, P>,
) -> Result<Vec<granary_fuse::OverlayNode>, OverlayError> {
    let entries = overlay.entries()?;
    let mut nodes = vec![root_node(
        overlay.modified(crate::overlay_store::ROOT_INODE),
    )];
    nodes.extend(entries.into_iter().map(|entry| {
        let modified = overlay.modified(entry.inode);
        overlay_node(entry, modified)
    }));
    Ok(nodes)
}

pub(crate) fn write_error(error: &CoordinationError) -> granary_fuse::WriteError {
    use granary_fuse::{MountError as E, WriteError};
    let error = match error {
        CoordinationError::Refused("ViewPending") => E::Io,
        CoordinationError::Fenced { .. } | CoordinationError::CommitFenced { .. } => E::Stale,
        CoordinationError::Overlay(OverlayError::PendingShrink) => {
            return WriteError::PendingShrink;
        }
        CoordinationError::Overlay(
            OverlayError::NoSpace | OverlayError::Refused("OverlayCapacityExhausted"),
        ) => E::NoSpace,
        CoordinationError::Overlay(OverlayError::MutationsClosed) => E::Closing,
        CoordinationError::Overlay(OverlayError::ContentCorrupt) => E::Corrupt,
        CoordinationError::Overlay(OverlayError::ContentUnavailable) => E::Unavailable,
        CoordinationError::Overlay(OverlayError::Io(error)) => match error.kind() {
            std::io::ErrorKind::PermissionDenied => E::Access,
            std::io::ErrorKind::StorageFull => E::NoSpace,
            std::io::ErrorKind::QuotaExceeded => E::Quota,
            _ => E::Io,
        },
        _ => match coordination_class(error) {
            FailureClass::Conflict => E::Stale,
            FailureClass::Corrupt => E::Corrupt,
            FailureClass::Unavailable => E::Unavailable,
            FailureClass::Refused => E::Access,
            FailureClass::Io | FailureClass::Internal => E::Io,
        },
    };
    WriteError::Backend(error)
}

pub(crate) fn mount_error(error: granary_fuse::WriteError) -> granary_fuse::MountError {
    match error {
        granary_fuse::WriteError::Backend(mount_error) => mount_error,
        _ => granary_fuse::MountError::Io,
    }
}

/// Read `[offset, offset + wanted)` in chunks no content read refuses for
/// their size; a short chunk is corrupt, as `wanted` never passes the end.
fn read_chunks(
    offset: u64,
    wanted: u64,
    mut chunk: impl FnMut(u64, usize) -> Result<Vec<u8>, OverlayError>,
) -> Result<Vec<u8>, OverlayError> {
    let mut bytes = Vec::new();
    let mut read = 0;
    while read < wanted {
        let length = usize::try_from((wanted - read).min(65536))
            .map_err(|_| OverlayError::ContentCorrupt)?;
        let at = offset
            .checked_add(read)
            .ok_or(OverlayError::ContentCorrupt)?;
        let next = chunk(at, length)?;
        if next.len() != length {
            return Err(OverlayError::ContentCorrupt);
        }
        read += next.len() as u64;
        bytes.extend(next);
    }
    Ok(bytes)
}

fn query_value<T>(
    query: crate::overlay_store::OverlayQuery<T>,
) -> Result<T, granary_fuse::WriteError> {
    use crate::overlay_store::OverlayQuery;
    use granary_fuse::{MountError, WriteError};
    match query {
        OverlayQuery::Found(value) => Ok(value),
        OverlayQuery::Missing => Err(WriteError::Missing),
        OverlayQuery::NotDirectory => Err(WriteError::NotDirectory),
        OverlayQuery::Changed => Err(WriteError::Backend(MountError::PlanningExhausted)),
    }
}

fn query_metadata(query: crate::overlay_store::OverlayQueryEntry) -> granary_fuse::OverlayMetadata {
    let inode = query
        .entry
        .as_ref()
        .map_or(crate::overlay_store::ROOT_INODE, |entry| entry.inode);
    let node = if let Some(entry) = query.entry {
        overlay_node(entry, query.modified)
    } else {
        root_node(query.modified)
    };
    granary_fuse::OverlayMetadata {
        inode,
        node,
        nlink: query.nlink,
    }
}

/// The root directory, which has no entry.
fn root_node(modified: Option<granary_core::sheaf::Timestamp>) -> granary_fuse::OverlayNode {
    granary_fuse::OverlayNode {
        path: Vec::new(),
        kind: granary_vfs::NodeKind::Dir,
        size: 4096,
        exec: false,
        stage: None,
        modified,
    }
}

/// `entry` as the adapter shows it, last changed at `modified`.
fn overlay_node(
    entry: OverlayEntry,
    modified: Option<granary_core::sheaf::Timestamp>,
) -> granary_fuse::OverlayNode {
    let (kind, size) = match entry.kind {
        OverlayKind::File { .. } => (granary_vfs::NodeKind::File, entry.size),
        OverlayKind::Directory => (granary_vfs::NodeKind::Dir, 4096),
        OverlayKind::Symlink { target } => {
            (granary_vfs::NodeKind::Symlink, u64::from(target.wire_len()))
        }
    };
    granary_fuse::OverlayNode {
        path: entry.path,
        kind,
        size,
        exec: entry.exec,
        stage: entry.stage_id,
        modified,
    }
}

/// The current size of the stage an open object holds when `query` found no
/// name for the object. A deferred truncate changes the stage without the
/// open object, and a detached object has no namespace entry to refresh from.
fn detached_size<P: OverlayIo, T>(
    overlay: &mut crate::WritableOverlay<'_, P>,
    query: &crate::OverlayQuery<T>,
    stage: Option<u64>,
) -> Result<Option<u64>, OverlayError> {
    match stage {
        Some(stage) if matches!(query, crate::OverlayQuery::Missing) => {
            overlay.query_stage_size(stage).map(Some)
        }
        _ => Ok(None),
    }
}

/// Where [`change_staged`] finds a file's stage.
enum StageSource {
    Stage(u64),
    CopyUp(granary_core::overlay_journal::Location),
}

/// Give `node` a stage and run `change` on it in one acquisition of the
/// mediator. When `change` succeeds, a seal or a shutdown's latch, which take
/// the mediator too, finds the copy-up together with the change, or neither.
/// A file with no stage is copied up from content that is already local.
/// `handles` moves that many open handles, and the holds of any lease, onto
/// the stage first; `None` leaves the holds as they are.
///
/// Nothing is rolled back. The stage comes back beside the result once the
/// file is staged and held, even when `change` then refuses: the copy-up, the
/// holds and whatever `change` had already journaled stay. The copy-up and
/// the change are separate journal appends, so a crash can fall between them
/// and leave the first alone.
fn change_staged<P: OverlayIo, T>(
    mediator: &SharedWritableStore<P>,
    completions: &mut CompletionTokens,
    node: &OverlayEntry,
    handles: Option<u64>,
    change: impl FnOnce(&mut crate::WritableOverlay<'_, P>, u64) -> Result<T, OverlayError>,
) -> (Option<u64>, Result<T, granary_fuse::WriteError>) {
    let source = match node.stage_id {
        Some(stage) => StageSource::Stage(stage),
        None => match journal_location(&node.path) {
            Ok(at) => StageSource::CopyUp(at),
            Err(error) => return (None, Err(error)),
        },
    };
    let mut copying = false;
    let mut staged = None;
    let result = mediator.with(|store| {
        store.guard_view()?;
        let stage = match source {
            StageSource::Stage(stage) => stage,
            StageSource::CopyUp(at) => {
                copying = true;
                let stage = store.overlay_transaction(|overlay| overlay.copy_up(at))?;
                copying = false;
                stage
            }
        };
        if let Some(handles) = handles {
            store.promote_holds(node, handles)?;
        }
        staged = Some(stage);
        store.overlay_transaction(|overlay| change(overlay, stage))
    });
    if copying
        && matches!(
            result,
            Err(CoordinationError::Overlay(
                OverlayError::ContentUnavailable | OverlayError::ContentCorrupt
            ))
        )
        && let OverlayKind::File {
            content: Some(content),
        } = node.kind
    {
        completions.remove(content);
    }
    (staged, result.map_err(|error| write_error(&error)))
}

/// Truncate a stage and record an exec change, if there is one, in the
/// caller's transaction. When both succeed, a shutdown's latch finds neither
/// or both. Nothing is rolled back: `truncated` is set once the truncate
/// lands, and the truncate stays when the exec change then refuses. The two
/// are separate journal appends, so a crash can fall between them.
fn set_size_and_exec<P: OverlayIo>(
    overlay: &mut crate::WritableOverlay<'_, P>,
    stage: u64,
    size: u64,
    exec: Option<(bool, granary_core::overlay_journal::Location)>,
    truncated: &mut bool,
) -> Result<(), OverlayError> {
    overlay.truncate(stage, size)?;
    *truncated = true;
    if let Some((exec, at)) = exec {
        overlay
            .namespace_record(granary_core::overlay_journal::Record::SetattrExec { at, exec })?;
    }
    Ok(())
}

/// Record an exec change on its own. Nothing to do runs no transaction.
fn set_exec<P: OverlayIo>(
    mediator: &SharedWritableStore<P>,
    exec: Option<(bool, granary_core::overlay_journal::Location)>,
) -> Result<(), granary_fuse::WriteError> {
    let Some((exec, at)) = exec else {
        return Ok(());
    };
    mediator
        .overlay_transaction(|overlay| {
            overlay
                .namespace_record(granary_core::overlay_journal::Record::SetattrExec { at, exec })
                .map(|_| ())
        })
        .map_err(|error| write_error(&error))
}

fn journal_location(
    path: &[granary_core::manifest::Name],
) -> Result<granary_core::overlay_journal::Location, granary_fuse::WriteError> {
    let (name, parent) = path.split_last().ok_or(granary_fuse::WriteError::Invalid)?;
    Ok(granary_core::overlay_journal::Location {
        name: name.clone(),
        parent: granary_core::overlay_journal::Parent::new(parent.to_vec())
            .map_err(|_| granary_fuse::WriteError::Invalid)?,
    })
}

fn pinned_files(
    snapshot: &granary_vfs::Snapshot,
    base: &[OverlayEntry],
) -> Result<
    std::collections::BTreeMap<GrainId, (u64, granary_core::manifest::FileGrains)>,
    WritableStartError,
> {
    use granary_core::manifest::EntryKind;
    let mut files = std::collections::BTreeMap::new();
    for node in base {
        if let OverlayKind::File { content: Some(id) } = node.kind {
            let mut directory = snapshot.manifest_root();
            let (last, parents) = node
                .path
                .split_last()
                .ok_or_else(|| invalid("WritableSnapshotRefused"))?;
            for parent in parents {
                let entry = snapshot
                    .lookup(&directory, parent.as_bytes())
                    .map_err(|_| invalid("WritableSnapshotRefused"))?;
                let EntryKind::Dir { child } = entry.kind else {
                    return Err(invalid("WritableSnapshotRefused"));
                };
                directory = child;
            }
            let entry = snapshot
                .lookup(&directory, last.as_bytes())
                .map_err(|_| invalid("WritableSnapshotRefused"))?;
            let EntryKind::File { size, grains, .. } = entry.kind else {
                return Err(invalid("WritableSnapshotRefused"));
            };
            files.insert(id, (size, grains));
        }
    }
    Ok(files)
}

impl<R: RootStore + BinStore + Send + 'static, P: OverlayIo + Send + 'static> WritableMount<R, P> {
    #[cfg(test)]
    pub(crate) fn object_attached_for_test(&self, object: u64) -> Option<bool> {
        self.objects.get(&object).map(|held| held.attached)
    }

    fn path_entry(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<OverlayEntry, granary_fuse::WriteError> {
        self.mediator
            .overlay_transaction(|overlay| overlay.query_path(path))
            .map_err(|error| write_error(&error))
            .and_then(query_value)?
            .entry
            .ok_or(granary_fuse::WriteError::Missing)
    }

    fn child_entry(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<
        (
            granary_core::overlay_journal::Location,
            Option<OverlayEntry>,
        ),
        granary_fuse::WriteError,
    > {
        let at = journal_location(path)?;
        let query = self
            .mediator
            .overlay_transaction(|overlay| overlay.query_lookup(at.parent.names(), &at.name))
            .map_err(|error| write_error(&error))?;
        if matches!(query, crate::overlay_store::OverlayQuery::Missing) {
            // Distinguish an absent child from an absent parent before admission.
            self.mediator
                .overlay_transaction(|overlay| overlay.query_has_children(at.parent.names()))
                .map_err(|error| write_error(&error))
                .and_then(query_value)?;
            return Ok((at, None));
        }
        Ok((at, query_value(query)?.entry))
    }

    fn has_children(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<bool, granary_fuse::WriteError> {
        self.mediator
            .overlay_transaction(|overlay| overlay.query_has_children(path))
            .map_err(|error| write_error(&error))
            .and_then(query_value)
    }

    fn refresh_object(&mut self, object: u64) -> Result<(), granary_fuse::WriteError> {
        let stage = self
            .objects
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?
            .held_stage();
        let (query, detached_size, modified) = self
            .mediator
            .overlay_transaction(|overlay| {
                let query = overlay.query_inode(object)?;
                let size = detached_size(overlay, &query, stage)?;
                Ok((query, size, overlay.modified(object)))
            })
            .map_err(|error| write_error(&error))?;
        let held = self
            .objects
            .get_mut(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        if held.replaced.is_none() {
            held.modified = modified;
        }
        if matches!(query, crate::overlay_store::OverlayQuery::Missing) {
            held.detach(detached_size);
        } else if held.attached {
            held.node = query_value(query)?
                .entry
                .ok_or(granary_fuse::WriteError::Missing)?;
        } else {
            // Once detached, a held stage never acquires a namespace occupant.
            query_value(query)?;
        }
        Ok(())
    }

    fn refresh_bound_object(&mut self, object: u64) -> Result<(), granary_fuse::WriteError> {
        let held = self
            .objects
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        let (expected, stage) = (&held.node, held.held_stage());
        let (query, view, detached_size) = self
            .mediator
            .overlay_transaction(|overlay| {
                let (query, view) = overlay.preparation_view(expected)?;
                let size = detached_size(overlay, &query, stage)?;
                Ok((query, view, size))
            })
            .map_err(|error| write_error(&error))?;
        self.admit_mount_view(view)?;
        let held = self
            .objects
            .get_mut(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        if matches!(query, crate::overlay_store::OverlayQuery::Missing) {
            held.detach(detached_size);
        } else {
            let changed = query_value(query)?;
            if held.attached
                && let Some(node) = changed
            {
                held.node = node;
            }
        }
        Ok(())
    }

    fn bound_mutate(
        &mut self,
        object: u64,
        size: Option<u64>,
        exec: Option<bool>,
        write: Option<(u64, &[u8], bool)>,
    ) -> Result<(), granary_fuse::WriteError> {
        self.refresh_bound_object(object)?;
        let held = self
            .objects
            .get_mut(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        let attached = held.attached;
        let result = Self::bound_file_effect(
            &self.mediator,
            &mut self.completion_tokens,
            held,
            size,
            exec,
            write,
        );
        if attached {
            // Refresh after partial effects and typed refusals too.
            self.refresh_bound_object(object)?;
        }
        result
    }

    /// [`change_staged`] for an open object, which keeps the stage and its
    /// holds even when `change` refuses.
    fn bound_change<T>(
        mediator: &SharedWritableStore<P>,
        completions: &mut CompletionTokens,
        held: &mut OpenObject,
        change: impl FnOnce(&mut crate::WritableOverlay<'_, P>, u64) -> Result<T, OverlayError>,
    ) -> Result<T, granary_fuse::WriteError> {
        if !held.attached && held.node.stage_id.is_none() {
            return Err(granary_fuse::WriteError::Invalid);
        }
        // Every handle keeps its hold on the single shared stage.
        let handles = (held.attached && !held.stage_holds).then_some(held.handles);
        let (staged, result) = change_staged(mediator, completions, &held.node, handles, change);
        if handles.is_some() && staged.is_some() {
            held.node.stage_id = staged;
            held.stage_holds = true;
        }
        result
    }

    fn bound_file_effect(
        mediator: &SharedWritableStore<P>,
        completions: &mut CompletionTokens,
        held: &mut OpenObject,
        size: Option<u64>,
        exec: Option<bool>,
        write: Option<(u64, &[u8], bool)>,
    ) -> Result<(), granary_fuse::WriteError> {
        use granary_fuse::WriteError as E;
        if held.replaced.is_some() {
            return Err(E::Backend(granary_fuse::MountError::Stale));
        }
        if !held.attached && exec.is_some_and(|exec| exec != held.node.exec) {
            return Err(E::Unsupported);
        }
        if held.attached {
            mediator
                .check_readiness()
                .map_err(|error| write_error(&error))?;
            if size.is_some_and(|size| size > granary_core::overlay_journal::SIZE_MAX) {
                return Err(E::TooBig);
            }
        }
        let mut new_size = held.node.size;
        if let Some((offset, bytes, append)) = write {
            let offset = if append { new_size } else { offset };
            if bytes.len() as u64 > granary_core::overlay_journal::EXTENT_LEN_MAX {
                return Err(E::Invalid);
            }
            let end = offset.checked_add(bytes.len() as u64).ok_or(E::Invalid)?;
            if offset > granary_core::overlay_journal::SIZE_MAX
                || end > granary_core::overlay_journal::SIZE_MAX
            {
                return Err(E::TooBig);
            }
            if held.attached && bytes.is_empty() {
                return Ok(());
            }
            Self::bound_change(mediator, completions, held, |overlay, stage| {
                overlay.write(stage, offset, bytes)
            })?;
            if !bytes.is_empty() {
                new_size = new_size.max(end);
            }
        }
        if size.is_some_and(|size| size > granary_core::overlay_journal::SIZE_MAX) {
            return Err(E::TooBig);
        }
        let exec = exec.filter(|exec| held.attached && *exec != held.node.exec);
        let change = exec
            .map(|exec| journal_location(&held.node.path).map(|at| (exec, at)))
            .transpose()?;
        let result = if let Some(size) = size {
            let mut truncated = false;
            let result = Self::bound_change(mediator, completions, held, |overlay, stage| {
                set_size_and_exec(overlay, stage, size, change, &mut truncated)
            });
            if truncated {
                new_size = size;
            }
            result
        } else {
            set_exec(mediator, change)
        };
        held.node.size = new_size;
        result?;
        if let Some(exec) = exec {
            held.node.exec = exec;
        }
        Ok(())
    }

    fn view_error(&mut self, error: &CoordinationError) -> granary_fuse::WriteError {
        if matches!(error, CoordinationError::Refused("ViewPending")) {
            let _ = self.admit_mediator_view();
        }
        write_error(error)
    }

    fn materialize(&mut self, node: &mut OverlayEntry) -> Result<(), granary_fuse::WriteError> {
        self.check_mount_view()?;
        if node.stage_id.is_some() {
            return Ok(());
        }
        for _ in 0..3 {
            #[cfg(test)]
            {
                self.planning_attempts += 1;
                self.planning_work_boundaries
                    .push(crate::overlay_store::work::query_snapshot());
            }
            let (current, view) = self
                .mediator
                .overlay_transaction(|overlay| overlay.preparation_view(node))
                .map_err(|error| self.view_error(&error))?;
            let view = self.admit_mount_view(view)?;
            if let Some(current) = query_value(current)? {
                *node = current;
            }
            if node.stage_id.is_some() {
                return Ok(());
            }
            let OverlayKind::File {
                content: Some(content),
            } = node.kind
            else {
                return Err(granary_fuse::WriteError::Invalid);
            };
            #[cfg(test)]
            if let Some(mut hook) = self.before_materialize_hook.take() {
                hook(&self.mediator);
            }
            if let Err(error) = self.materialize_once(node, None) {
                self.completion_tokens.remove(content);
                return Err(error);
            }
            #[cfg(test)]
            self.change_planning_context(node)?;
            let (current, after_view) = self
                .mediator
                .overlay_transaction(|overlay| overlay.preparation_view(node))
                .map_err(|error| self.view_error(&error))?;
            let after_view = self.admit_mount_view(after_view)?;
            let current = query_value(current)?;
            if after_view.generation != view.generation {
                if let Some(current) = current {
                    *node = current;
                }
                continue;
            }
            let Some(current) = current else {
                self.completion_tokens.completed(content);
                return Ok(());
            };
            *node = current;
        }
        Err(granary_fuse::WriteError::Backend(
            granary_fuse::MountError::PlanningExhausted,
        ))
    }

    #[cfg(test)]
    fn change_planning_context(
        &mut self,
        node: &OverlayEntry,
    ) -> Result<(), granary_fuse::WriteError> {
        if let Some(mut hook) = self.planning_hook.take() {
            hook(&self.mediator);
        }
        if self.planning_replace {
            self.planning_replace = false;
            let at = journal_location(&node.path)?;
            self.mediator
                .overlay_transaction(|overlay| {
                    overlay.namespace_record(granary_core::overlay_journal::Record::Delete {
                        at: at.clone(),
                        kind: granary_core::overlay_journal::DeleteKind::File {
                            stage_id: node.stage_id,
                        },
                    })?;
                    overlay.create_file(at, false)?;
                    Ok(())
                })
                .map_err(|error| write_error(&error))?;
        }
        if let Some(path) = self.planning_move.take() {
            let from = journal_location(&node.path)?;
            let to = journal_location(&path)?;
            self.mediator
                .overlay_transaction(|overlay| {
                    overlay
                        .namespace_record(granary_core::overlay_journal::Record::Move { from, to })
                })
                .map_err(|error| write_error(&error))?;
        }
        if self.planning_changes_remaining > 0 {
            self.planning_changes_remaining -= 1;
            let at = journal_location(&node.path)?;
            self.mediator
                .overlay_transaction(|overlay| {
                    overlay.namespace_record(granary_core::overlay_journal::Record::SetattrExec {
                        at,
                        exec: !node.exec,
                    })
                })
                .map_err(|error| write_error(&error))?;
        }
        Ok(())
    }

    /// Store `node`'s clean content locally from the view's material, or
    /// from `replaced`, the material a replaced object opened in. Each list
    /// node is stored once however many lists name it, and each grain is
    /// probed once however many references repeat it, so the work is bounded
    /// by the file's distinct nodes and grains, not by its references. No
    /// offset is computed here: reads place each reference from the stored
    /// lists.
    #[expect(
        clippy::too_many_lines,
        reason = "one walk from payload to grains, from either material"
    )]
    fn materialize_once(
        &mut self,
        node: &OverlayEntry,
        replaced: Option<&crate::writable_store::ViewContext>,
    ) -> Result<(), granary_fuse::WriteError> {
        use granary_core::encoding::{ObjectType, open_envelope};
        use granary_core::manifest::{FileGrains, decode_grain_list_index, decode_grain_list_leaf};
        use granary_fuse::{MountError, WriteError};
        if node.stage_id.is_some() {
            return Ok(());
        }
        let OverlayKind::File {
            content: Some(content),
        } = node.kind
        else {
            return Err(WriteError::Invalid);
        };
        // The pin is read before admission, so a missing or mismatched file
        // is answered without latching the view or clearing tokens.
        let pinned;
        let pin = if let Some(material) = replaced {
            material
        } else {
            pinned = self
                .mediator
                .with(|local| sync::pinned(local))
                .map_err(|error| write_error(&error))?;
            &*pinned
        };
        let (size, grains) = pin
            .pin_files
            .get(&content)
            .ok_or(WriteError::Backend(MountError::Unavailable))?;
        if *size != node.size {
            return Err(WriteError::Backend(MountError::Corrupt));
        }
        self.admit_mediator_view()?;
        if self.completion_tokens.contains(content) {
            return Ok(());
        }
        let (size, grains) = (*size, grains.clone());
        #[cfg(test)]
        {
            self.materialization_passes += 1;
        }
        let payload = granary_core::manifest::node::file_payload(size, &grains)
            .map_err(|_| WriteError::Backend(MountError::Corrupt))?;
        self.mediator
            .put_immutable(content, &payload)
            .map_err(|error| write_error(&error))?;
        let mut refs = Vec::new();
        let mut grain_ids = std::collections::BTreeSet::new();
        let mut keep = |listed: Vec<granary_core::manifest::GrainRef>| {
            refs.extend(
                listed
                    .into_iter()
                    .filter(|grain| grain_ids.insert(grain.id)),
            );
        };
        let mut lists = Vec::new();
        let mut expanded = std::collections::BTreeSet::new();
        match grains {
            FileGrains::Inline(inline) => keep(inline),
            FileGrains::Spill { root, .. } => lists.push((root, 0u32)),
        }
        while let Some((id, depth)) = lists.pop() {
            if depth > granary_core::manifest::DEPTH_MAX {
                return Err(WriteError::Backend(MountError::Corrupt));
            }
            if !expanded.insert(id) {
                continue;
            }
            #[cfg(test)]
            PREPARATION_WORK.with(|cell| {
                let (lists, probes) = cell.get();
                cell.set((lists + 1, probes));
            });
            let bytes = pin
                .pin_nodes
                .get(&id)
                .ok_or(WriteError::Backend(MountError::Unavailable))?;
            self.mediator
                .put_immutable(id, bytes)
                .map_err(|error| write_error(&error))?;
            let (object_type, body) =
                open_envelope(bytes).map_err(|_| WriteError::Backend(MountError::Corrupt))?;
            match object_type {
                ObjectType::GrainListLeaf => keep(
                    decode_grain_list_leaf(body)
                        .map_err(|_| WriteError::Backend(MountError::Corrupt))?,
                ),
                ObjectType::GrainListIndex => {
                    for child in decode_grain_list_index(body)
                        .map_err(|_| WriteError::Backend(MountError::Corrupt))?
                    {
                        if !expanded.contains(&child.child) {
                            lists.push((child.child, depth + 1));
                        }
                    }
                }
                _ => return Err(WriteError::Backend(MountError::Corrupt)),
            }
        }
        // Grains resolve through the pin's binmap, which a landing moves.
        let binmap = (&pin.entries, &*pin.bins);
        for grain in refs {
            #[cfg(test)]
            PREPARATION_WORK.with(|cell| {
                let (lists, probes) = cell.get();
                cell.set((lists, probes + 1));
            });
            let present = self
                .mediator
                .overlay_transaction(|overlay| Ok(overlay.content_exists(&grain.id)))
                .map_err(|error| write_error(&error))?;
            if !present {
                // Transport and cache access run with no mediator facade alive.
                let bytes = self
                    .session
                    .fetch_mapped_grain(Some(binmap), &grain.id, grain.unpacked_len)
                    .map_err(|_| WriteError::Backend(MountError::Unavailable))?;
                self.mediator
                    .put_immutable(grain.id, &bytes)
                    .map_err(|error| write_error(&error))?;
            }
        }
        Ok(())
    }

    /// Whether an open object or a sync's lease still needs the file at
    /// `inode` once its name is gone.
    fn open_or_leased(&self, inode: u64) -> Result<bool, granary_fuse::WriteError> {
        if self.objects.contains_key(&inode) {
            return Ok(true);
        }
        self.mediator
            .leased(inode)
            .map_err(|error| write_error(&error))
    }

    /// [`change_staged`] for the file at `node`, whose open object, if it has
    /// one, keeps the stage and its holds even when `change` refuses.
    fn change_staged<T>(
        &mut self,
        node: &OverlayEntry,
        change: impl FnOnce(&mut crate::WritableOverlay<'_, P>, u64) -> Result<T, OverlayError>,
    ) -> (Option<u64>, Result<T, granary_fuse::WriteError>) {
        let handles = self
            .objects
            .get(&node.inode)
            .filter(|object| !object.stage_holds)
            .map_or(0, |object| object.handles);
        let (staged, result) = change_staged(
            &self.mediator,
            &mut self.completion_tokens,
            node,
            Some(handles),
            change,
        );
        if staged.is_some()
            && let Some(object) = self.objects.get_mut(&node.inode)
        {
            object.node.stage_id = staged;
            object.stage_holds = true;
        }
        (staged, result)
    }

    /// Applies an overlay mutation after checking the mount view.
    #[expect(
        clippy::too_many_lines,
        reason = "validate each supported operation before its mediated journal effect"
    )]
    fn mutate(
        &mut self,
        operation: granary_fuse::OverlayMutation<'_>,
    ) -> Result<(), granary_fuse::WriteError> {
        use granary_core::overlay_journal::{
            CreateKind, DeleteKind, EXTENT_LEN_MAX, Record, SIZE_MAX,
        };
        use granary_fuse::{FUSE_SERVE_LIMITS, OverlayMutation as M, WriteError as E};
        use granary_vfs::NodeKind;
        self.check_mount_view()?;
        match operation {
            M::BoundWrite {
                object,
                offset,
                bytes,
                append,
            } => return self.bound_mutate(object, None, None, Some((offset, bytes, append))),
            M::BoundSetattr { object, size, exec } => {
                return self.bound_mutate(object, size, exec, None);
            }
            M::Symlink { path, target } => {
                let (at, existing) = self.child_entry(path)?;
                if existing.is_some() {
                    return Err(E::Exists);
                }
                if target.as_bytes().len() > FUSE_SERVE_LIMITS.readlink_target_max_bytes {
                    return Err(E::Invalid);
                }
                self.mediator
                    .overlay_transaction(|overlay| {
                        overlay.namespace_record(Record::Create {
                            at,
                            kind: CreateKind::Symlink {
                                target: target.clone(),
                            },
                        })
                    })
                    .map_err(|error| write_error(&error))?;
            }
            M::Create { path, kind, exec } => {
                if kind == NodeKind::Symlink {
                    return Err(E::Unsupported);
                }
                let (at, existing) = self.child_entry(path)?;
                if existing.is_some() {
                    return Err(E::Exists);
                }
                self.mediator
                    .overlay_transaction(|overlay| match kind {
                        NodeKind::File => overlay.create_file(at, exec).map(|_| ()),
                        NodeKind::Dir => overlay
                            .namespace_record(Record::Create {
                                at,
                                kind: CreateKind::Dir,
                            })
                            .map(|_| ()),
                        NodeKind::Symlink => {
                            Err(OverlayError::refused("unsupported creation kind"))
                        }
                    })
                    .map_err(|error| write_error(&error))?;
            }
            M::Write {
                path,
                offset,
                bytes,
                append,
            } => {
                let node = self.path_entry(path)?;
                if !matches!(node.kind, OverlayKind::File { .. }) {
                    return Err(E::IsDirectory);
                }
                let offset = if append { node.size } else { offset };
                if bytes.len() as u64 > EXTENT_LEN_MAX {
                    return Err(E::Invalid);
                }
                let end = offset.checked_add(bytes.len() as u64).ok_or(E::Invalid)?;
                if offset > SIZE_MAX || end > SIZE_MAX {
                    return Err(E::TooBig);
                }
                if bytes.is_empty() {
                    return Ok(());
                }
                self.change_staged(&node, |overlay, stage| overlay.write(stage, offset, bytes))
                    .1?;
            }
            M::Setattr { path, size, exec } => {
                let node = self.path_entry(path)?;
                if !matches!(node.kind, OverlayKind::File { .. }) {
                    return Err(E::IsDirectory);
                }
                if size.is_some_and(|size| size > SIZE_MAX) {
                    return Err(E::TooBig);
                }
                let change = exec
                    .filter(|exec| *exec != node.exec)
                    .map(|exec| journal_location(path).map(|at| (exec, at)))
                    .transpose()?;
                if let Some(size) = size {
                    self.change_staged(&node, |overlay, stage| {
                        set_size_and_exec(overlay, stage, size, change, &mut false)
                    })
                    .1?;
                } else {
                    set_exec(&self.mediator, change)?;
                }
            }
            M::Remove { path, directory } => {
                let (at, node) = self.child_entry(path)?;
                let node = node.ok_or(E::Missing)?;
                let kind = match (&node.kind, directory) {
                    (OverlayKind::Directory, true) => {
                        if self.has_children(path)? {
                            return Err(E::NotEmpty);
                        }
                        DeleteKind::Dir
                    }
                    (OverlayKind::Directory, false) => return Err(E::IsDirectory),
                    (_, true) => return Err(E::NotDirectory),
                    (OverlayKind::File { .. }, false) => {
                        if self.open_or_leased(node.inode)? {
                            return self
                                .change_staged(&node, |overlay, stage| {
                                    let kind = DeleteKind::File {
                                        stage_id: Some(stage),
                                    };
                                    overlay
                                        .namespace_record(Record::Delete { at, kind })
                                        .map(|_| ())
                                })
                                .1;
                        }
                        DeleteKind::File {
                            stage_id: node.stage_id,
                        }
                    }
                    (OverlayKind::Symlink { .. }, false) => DeleteKind::Symlink,
                };
                self.mediator
                    .overlay_transaction(|overlay| {
                        overlay
                            .namespace_record(Record::Delete { at, kind })
                            .map(|_| ())
                    })
                    .map_err(|error| write_error(&error))?;
            }
            M::Rename {
                from,
                to,
                no_replace,
            } => {
                let (from_at, source) = self.child_entry(from)?;
                let (to_at, target) = self.child_entry(to)?;
                let source = source.ok_or(E::Missing)?;
                if no_replace && target.is_some() {
                    return Err(E::Exists);
                }
                if from == to {
                    return Ok(());
                }
                if to.starts_with(from) {
                    return Err(E::Invalid);
                }
                if let Some(target) = &target {
                    match (&source.kind, &target.kind) {
                        (OverlayKind::Directory, OverlayKind::Directory) => {
                            if self.has_children(to)? {
                                return Err(E::NotEmpty);
                            }
                        }
                        (OverlayKind::Directory, _) => return Err(E::NotDirectory),
                        (_, OverlayKind::Directory) => return Err(E::IsDirectory),
                        _ => (),
                    }
                }
                if let Some(target) = &target
                    && matches!(target.kind, OverlayKind::File { .. })
                    && self.open_or_leased(target.inode)?
                {
                    return self
                        .change_staged(target, |overlay, _| {
                            overlay
                                .namespace_record(Record::Replace {
                                    from: from_at,
                                    to: to_at,
                                })
                                .map(|_| ())
                        })
                        .1;
                }
                let record = if target.is_some() {
                    Record::Replace {
                        from: from_at,
                        to: to_at,
                    }
                } else {
                    Record::Move {
                        from: from_at,
                        to: to_at,
                    }
                };
                self.mediator
                    .overlay_transaction(|overlay| overlay.namespace_record(record).map(|_| ()))
                    .map_err(|error| write_error(&error))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
