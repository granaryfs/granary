// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Durable publication ownership under the store lock. This module performs no
//! network operations. A successful write has crossed every durability barrier.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsFd as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};

use granary_core::hash::GrainId;
use granary_core::retained_submission::{self as codec, Scope, Submission};
use granary_core::root::VolumeName;
use granary_core::terminal_text::{one_line, shell_word};

use crate::fsguard::at;
use crate::store::{Store, StoreError, check_store_marker};
use crate::{custody, fsguard};

use self::archive::{archive_read_error, require_settled_archives};

/// A refusal always names the record or path component being inspected.
#[derive(Debug)]
pub struct PublicationStoreError {
    pub path: PathBuf,
    pub reason: String,
    pub kind: PublicationStoreErrorKind,
}
/// Typed publication refusals; validation and persistence errors retain their reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationStoreErrorKind {
    /// Concurrent namespace changes prevent this commit.
    Conflict,
    /// A commit boundary or ownership fence stopped the journal; no namespace
    /// change was observed.
    Fenced,
    /// Remote ancestry or immutable content could not be verified.
    Unavailable,
    /// A local filesystem operation could not complete.
    Io,
    /// An I/O failure checking mount state before a new publication can begin.
    MountStateIo,
    /// Authenticated retained state disagrees with its reconstructed commit.
    Corrupt,
    /// The recovery's remote history or immutable content failed verification.
    RemoteIntegrity,
    /// The merged tree passes a limit of the overlay journal, so a writable
    /// mount could not hold it. The reason gives the count and the limit.
    PathLimit,
    Refused,
    Abandoned,
    MissingPublication,
    /// Valid state prevents the requested publication selection.
    Selection,
    /// The selected publication was saved with a different set of TLS pins.
    TlsPinsMismatch,
    /// One incomplete live publication prevents a direct write.
    AuthorityRecovery(Box<crate::PublicationHandle>),
    /// The volume's mount state in this store prevents a new publication.
    LocalWork(LocalWorkRefusal),
}
/// Why a volume's mount state prevents a new publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalWorkRefusal {
    /// A mount or a recovery of `writer` is unfinished. Its recovery comes first.
    Unfinished { writer: [u8; 16] },
    /// A takeover of the lost `writer` ended without a grant, or was displaced
    /// after it. Only a recovery
    /// that consents to the takeover again can publish the lost change.
    GivenUp { writer: [u8; 16] },
    /// The in-use `writer` file remains without `ownership` or a journal.
    /// Staging files may remain. A takeover stopped early or `ownership` was lost.
    OwnershipMissing { writer: [u8; 16] },
    /// A mount-state file or folder is missing or fails a content, type, owner
    /// or permissions check.
    Damaged,
    /// The mount state was written with other TLS pins. These are recorded
    /// values, not verified for this connection.
    OtherPins {
        recorded: Box<Scope>,
        writer: [u8; 16],
    },
}
impl LocalWorkRefusal {
    /// This refusal about the file or folder at `path`.
    pub(crate) fn at(self, path: &Path, reason: impl std::fmt::Display) -> PublicationStoreError {
        let mut result = error(path, reason);
        result.kind = PublicationStoreErrorKind::LocalWork(self);
        result
    }
}
impl std::fmt::Display for PublicationStoreError {
    /// Renders the path on one terminal line before the refusal reason.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = one_line(&self.path.to_string_lossy());
        write!(f, "{path}: {}", self.reason)
    }
}
impl std::error::Error for PublicationStoreError {}
fn error(path: &Path, reason: impl std::fmt::Display) -> PublicationStoreError {
    PublicationStoreError {
        path: path.to_owned(),
        reason: reason.to_string(),
        kind: PublicationStoreErrorKind::Refused,
    }
}

/// Classifies record read failures under the retained-load or stricter custody policy.
type ReadFailure = fn(&Path, &io::Error) -> PublicationStoreError;

/// The selection policy for a durable publication load.
#[derive(Debug, Clone, Copy)]
pub(crate) enum LoadSelection {
    Resume,
    Begin,
    ExplicitNew,
}

fn retained_read_error(path: &Path, error: &io::Error) -> PublicationStoreError {
    let kind = if error.kind() == io::ErrorKind::InvalidData {
        PublicationStoreErrorKind::Refused
    } else {
        PublicationStoreErrorKind::Io
    };
    PublicationStoreError {
        path: path.to_owned(),
        reason: error.to_string(),
        kind,
    }
}

fn selection_error(path: &Path, reason: &str) -> PublicationStoreError {
    let mut result = error(path, reason);
    result.kind = PublicationStoreErrorKind::Selection;
    result
}

#[derive(Debug, PartialEq, Eq)]
enum Broken {
    RelativePath,
    ParentComponent,
    AncestorOwner,
    AncestorWritable,
    RootOwner,
    RootWritable,
}
impl Broken {
    /// Explain the failed custody check and give a chmod command for a printable path.
    fn reason(&self, path: &Path) -> String {
        let reason = match self {
            Self::RelativePath => "store path must be absolute",
            Self::ParentComponent => "store path contains ..; spell the path without ..",
            Self::AncestorOwner => "store ancestor must be owned by root or the effective uid",
            Self::RootOwner => "store root must be owned by the effective uid",
            Self::AncestorWritable => {
                "store ancestor is group/other-writable without the sticky bit"
            }
            Self::RootWritable => "store root is group/other-writable",
        };
        if matches!(self, Self::AncestorWritable | Self::RootWritable)
            && let Some(path) = shell_word(path.as_os_str())
        {
            format!("{reason}; chmod go-w {path}")
        } else {
            reason.to_owned()
        }
    }
}
fn judge_shape(path: &Path) -> Result<(), Broken> {
    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(Broken::ParentComponent);
    }
    if !path.is_absolute() {
        return Err(Broken::RelativePath);
    }
    Ok(())
}
fn judge_ancestor(uid: u32, mode: u32, euid: u32) -> Result<(), Broken> {
    if uid != 0 && uid != euid {
        return Err(Broken::AncestorOwner);
    }
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(Broken::AncestorWritable);
    }
    Ok(())
}
/// Requires the effective UID to own the root and forbids group and other writes.
fn judge_root(uid: u32, mode: u32, euid: u32) -> Result<(), Broken> {
    if uid != euid {
        return Err(Broken::RootOwner);
    }
    if mode & 0o022 != 0 {
        return Err(Broken::RootWritable);
    }
    Ok(())
}

/// A symlink or a non-directory component is custody and says how to fix it;
/// any other failure is classified as a read of an archive is.
fn directory_open_error(path: &Path, err: &io::Error) -> PublicationStoreError {
    match err.raw_os_error() {
        Some(libc::ELOOP) => error(path, format!("{err}; name the symlink target directly")),
        Some(libc::ENOTDIR) => error(path, format!("{err}; component is not a directory")),
        _ => archive_read_error(path, err),
    }
}

/// A validated canonical record with its location, including foreign scopes.
#[derive(Debug, Clone)]
struct LocatedSubmission {
    path: PathBuf,
    submission: Submission,
}

/// Validated selection evidence for a route without an authority scope.
#[derive(Debug, Clone)]
pub struct DirectPublicationSelection {
    /// Completed live records, with their validated canonical locations.
    pub completed: Vec<(PathBuf, Submission)>,
    /// Archives whose full durability barriers have been re-established.
    pub archives: Vec<ArchiveEvidence>,
}

/// Borrowing the Store holds its exclusive lock. Mutating calls require `&mut`
/// and any persistence error disables further writes on this handle.
#[derive(Debug)]
pub struct PublicationStore<'a> {
    store: &'a mut Store,
    disk: Disk,
    poisoned: bool,
}
impl Store {
    /// Access durable publications while borrowing this store's exclusive lock.
    /// `euid` is the effective uid captured by the caller's platform seam.
    /// Walk the absolute path from `/`, refusing parent components, symlinks,
    /// untrusted ancestors and granting ACLs. The effective uid must own the
    /// root, which must not grant group/other write permission, even if sticky.
    /// # Errors
    /// An untrusted path component or root; unprotected publication directories;
    /// or an enumeration or temporary-cleanup failure.
    pub fn publications(
        &mut self,
        euid: u32,
    ) -> Result<PublicationStore<'_>, PublicationStoreError> {
        self.publications_with(euid, true)
    }

    /// Returns the unique saved scope with a live completion for this root.
    ///
    /// This is diagnostic evidence only. It neither verifies the remote root
    /// nor admits resuming or starting a publication in that scope.
    ///
    /// # Errors
    /// Store readiness, discard custody, or record enumeration failure.
    pub fn observe_completion_scope(
        &mut self,
        euid: u32,
        volume: &VolumeName,
        root: GrainId,
    ) -> Result<Option<Scope>, PublicationStoreError> {
        let journal = self.publications_read_only(euid)?;
        journal.ready()?;
        journal.guard_discard(volume)?;
        let mut scopes = journal
            .enumerate(volume, archive_read_error)?
            .into_iter()
            .filter_map(|LocatedSubmission { submission, .. }| {
                if matches!(submission.phase, codec::Phase::Complete(done) if done.id == root) {
                    Some(submission.scope)
                } else {
                    None
                }
            });
        let scope = scopes.next();
        Ok(if scopes.next().is_none() { scope } else { None })
    }

    pub(crate) fn publications_read_only(
        &mut self,
        euid: u32,
    ) -> Result<PublicationStore<'_>, PublicationStoreError> {
        self.publications_with(euid, false)
    }

    fn publications_with(
        &mut self,
        euid: u32,
        clean_temporaries: bool,
    ) -> Result<PublicationStore<'_>, PublicationStoreError> {
        let disk = Disk {
            euid,
            temporary: self.publication_temporary,
            #[cfg(test)]
            fail_directory_sync: None,
            #[cfg(test)]
            fail_move: None,
            #[cfg(test)]
            fail_file_sync: self.publication_fail_file_sync,
            #[cfg(test)]
            fail_marker_sync: false,
            #[cfg(test)]
            fail_directory_open: self.publication_fail_directory.open.clone(),
            #[cfg(test)]
            fail_directory_open_after: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            fail_directory_read: self.publication_fail_directory.read.clone(),
        };
        disk.walk_root(self.publication_root())?;
        let claims = if clean_temporaries {
            let root = self.publication_root();
            let mut io = crate::OverlayDisk::new(root, euid);
            crate::overlay_discard::claims::scan(&mut io, root)
                .map_err(|e| selection_error(root, &e.to_string()))?
        } else {
            std::collections::BTreeMap::new()
        };
        let publications = self.publication_root().join("publications");
        match disk.directory(&publications, true) {
            Ok(_) => {
                for scope in scope_directories(&disk, &publications)
                    .map_err(|e| archive_read_error(&publications, &e))?
                {
                    disk.directory(&scope, true)
                        .map_err(|e| directory_open_error(&scope, &e))?;
                    if clean_temporaries {
                        remove_temporaries(&disk, &scope, |volume| claims.contains_key(volume))?;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(directory_open_error(&publications, &e)),
        }
        let poisoned = self.publication_poisoned;
        Ok(PublicationStore {
            store: self,
            disk,
            poisoned,
        })
    }
}
impl PublicationStore<'_> {
    /// The history point of the store under this handle.
    pub(crate) fn history(&self) -> &std::sync::Arc<crate::store::HistoryArea> {
        self.store.history()
    }
}
impl Drop for PublicationStore<'_> {
    fn drop(&mut self) {
        self.store.publication_poisoned |= self.poisoned;
        self.store.publication_temporary = self.disk.temporary;
    }
}
impl PublicationStore<'_> {
    #[cfg(test)]
    pub(crate) fn inject_selected_for_test(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
        record: Option<&Submission>,
    ) -> Result<(), PublicationStoreError> {
        let path = self.path(scope, volume)?;
        if let Some(record) = record {
            return self.persist(&path, record);
        }
        self.disk.unlink(&path).map_err(|e| error(&path, e))?;
        let parent = path.parent().ok_or_else(|| error(&path, "missing scope"))?;
        self.disk
            .sync_directory(parent)
            .map_err(|e| error(parent, e))
    }

    pub(crate) fn check_generic_resume(
        &mut self,
        record: &Submission,
    ) -> Result<(), PublicationStoreError> {
        use crate::OverlayIo as _;
        use granary_core::overlay_journal as journal;
        self.ready()?;
        self.guard_discard(&record.volume)?;
        let root = self.store.publication_root();
        let area = crate::overlay_store::area_path(root, &record.scope, &record.volume)
            .map_err(|e| error(root, e))?;
        let path = area.join("journal");
        let mut disk = crate::OverlayDisk::new(root, self.disk.euid);
        match disk.directory(&area) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(error(&area, e)),
        }
        crate::overlay_store::settle_area(&mut disk, &crate::FaultControl::default(), &area)
            .map_err(|e| match e {
                crate::OverlayError::Io(e) => retained_read_error(&area, &e),
                e => error(&area, e),
            })?;
        let length = disk
            .length(&path)
            .map_err(|e| error(&path, e))?
            .ok_or_else(|| error(&path, "overlay journal missing from existing area"))?;
        let length = usize::try_from(length)
            .ok()
            .filter(|n| *n <= journal::JOURNAL_MAX)
            .ok_or_else(|| error(&path, "overlay journal exceeds cap"))?;
        let bytes = disk
            .read_at(&path, 0, length)
            .map_err(|e| error(&path, e))?;
        let scan = journal::scan_journal(&bytes).map_err(|e| error(&path, e))?;
        if bytes.len() != length || scan.end != journal::JournalEnd::Clean {
            return Err(error(&path, "overlay journal requires recovery"));
        }
        if let Some(progress) = scan.state.commit_progress(&record.publication_id) {
            if progress.fenced {
                return Err(error(
                    &path,
                    crate::CoordinationError::CommitFenced {
                        publication: record.publication_id,
                    },
                ));
            }
            return Err(error(&path, "publication belongs to an open mount commit"));
        }
        Ok(())
    }
    /// Borrow content access while keeping this publication selection and the
    /// Store's exclusive lock alive through direct harvest and commit.
    #[must_use]
    pub fn content_store(&self) -> &Store {
        self.store
    }

    /// Guard a direct route without inventing an authority scope. Incomplete
    /// live state in any scope refuses; archives require explicit new intent.
    /// A refusal for a single incomplete record includes its saved handle.
    /// The caller must keep this Store's lock through harvest and publication.
    /// # Errors
    /// Invalid custody, corrupt evidence, incomplete live state, unacknowledged
    /// archives or a failed archive durability barrier.
    pub fn select_direct(
        &mut self,
        volume: &VolumeName,
        explicit_new: Option<MayLandAcknowledgement>,
    ) -> Result<DirectPublicationSelection, PublicationStoreError> {
        self.ready()?;
        self.guard_discard(volume)?;
        if let Some(acknowledgement) = explicit_new {
            self.acknowledge(acknowledgement)?;
        }
        let live = self.enumerate(volume, retained_read_error)?;
        let archives = self.selection_archives(volume, None, None)?;
        let mut incomplete = live.iter().filter(|r| !r.submission.is_complete());
        if let Some(record) = incomplete.next() {
            let mut refusal = selection_error(
                &record.path,
                "incomplete live publication requires authority recovery",
            );
            if incomplete.next().is_none() {
                refusal.kind = PublicationStoreErrorKind::AuthorityRecovery(Box::new(
                    crate::PublicationHandle {
                        scope: record.submission.scope.clone(),
                        volume: volume.clone(),
                        publication_id: record.submission.publication_id,
                    },
                ));
            }
            return Err(refusal);
        }
        if explicit_new.is_none()
            && let Some(archive) = archives.iter().find(|a| !a.settled)
        {
            let mut refusal = error(
                &archive.path,
                "abandoned publication; explicit new acknowledgement required",
            );
            refusal.kind = PublicationStoreErrorKind::Abandoned;
            return Err(refusal);
        }
        Ok(DirectPublicationSelection {
            completed: live.into_iter().map(|r| (r.path, r.submission)).collect(),
            archives,
        })
    }
    /// Refuse to begin a publication while the volume's mount state in this
    /// scope holds unfinished work of a mount or a recovery. Continuing a saved
    /// publication needs no such check. A publication under another scope has a
    /// record of its own, so this record stays for the recovery.
    /// # Errors
    /// Returns `LocalWork` for a mount-state refusal, `MountStateIo` for I/O
    /// while checking mount state, or `Selection` for an overlay discard claim.
    /// Store readiness and invalid scope paths can also fail.
    pub fn check_no_local_work(
        &self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<(), PublicationStoreError> {
        self.ready()?;
        self.guard_discard(volume)?;
        let root = self.root();
        let area =
            crate::overlay_store::area_path(root, scope, volume).map_err(|e| error(root, e))?;
        crate::writable_store::check_no_local_work(
            &mut crate::OverlayDisk::new(root, self.disk.euid),
            &crate::FaultControl::default(),
            &area,
            scope,
            volume,
        )
    }
    fn guard_discard(&self, volume: &VolumeName) -> Result<(), PublicationStoreError> {
        let root = self.root();
        self.disk.walk_root(root)?;
        let mut io = crate::OverlayDisk::new(root, self.disk.euid);
        crate::overlay_discard::claims::gate(&mut io, root, volume)
            .map_err(|e| selection_error(root, &e.to_string()))
    }

    fn root(&self) -> &Path {
        self.store.publication_root()
    }
    fn path(&self, scope: &Scope, volume: &VolumeName) -> Result<PathBuf, PublicationStoreError> {
        let digest = scope.digest().map_err(|e| error(self.root(), e))?;
        Ok(self
            .root()
            .join("publications")
            .join(digest)
            .join(format!("{}.sub", volume.as_str())))
    }
    /// Enumerate this volume in every scope, refusing corrupt or foreign files.
    /// Leftover temporaries are never interpreted as canonical records.
    /// # Errors
    /// A protected-directory, read, size, decode or path/scope binding failure.
    fn enumerate(
        &self,
        volume: &VolumeName,
        failure: ReadFailure,
    ) -> Result<Vec<LocatedSubmission>, PublicationStoreError> {
        let publications = self.root().join("publications");
        self.disk.walk_root(self.root())?;
        self.disk
            .directory(self.root(), false)
            .map_err(|e| directory_open_error(self.root(), &e))?;
        match self.disk.directory(&publications, true) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(directory_open_error(&publications, &e)),
        }
        let mut records = Vec::new();
        for directory in scope_directories(&self.disk, &publications)
            .map_err(|e| archive_read_error(&publications, &e))?
        {
            self.disk
                .directory(&directory, true)
                .map_err(|e| directory_open_error(&directory, &e))?;
            let path = directory.join(format!("{}.sub", volume.as_str()));
            if let Some(submission) = self.read(&path, volume, failure)? {
                let expected = self.path(&submission.scope, &submission.volume)?;
                if expected != path || submission.volume != *volume {
                    return Err(error(&path, "record scope or volume disagrees with path"));
                }
                records.push(LocatedSubmission { path, submission });
            }
        }
        records.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(records)
    }
    fn read(
        &self,
        path: &Path,
        volume: &VolumeName,
        failure: ReadFailure,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        let file = match fsguard::open_sole_regular_read(path, "a retained submission") {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return match self.read_archive_duplicate(path, volume) {
                    Ok(Some(record)) => Ok(Some(record)),
                    _ => Err(failure(path, &e)),
                };
            }
        };
        protected(&file, path, self.disk.euid, Some(0o600)).map_err(|e| error(path, e))?;
        let length = file.metadata().map_err(|e| failure(path, &e))?.len();
        let bytes = read_bounded(file, length).map_err(|e| failure(path, &e))?;
        codec::decode(&bytes).map(Some).map_err(|e| error(path, e))
    }
    /// Resume only the exact scope. Any other unresolved scope for this volume
    /// refuses, even if the requested scope has no record. Every returned record
    /// has crossed a fresh full-generation barrier.
    /// # Errors
    /// Enumeration, scope, generation exhaustion or persistence failure.
    pub fn load(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.load_selected(scope, volume, LoadSelection::Resume)
    }
    /// Read the exact scope's record without writing: unlike [`Self::load`]
    /// no generation barrier is crossed and no archive is re-established, so
    /// the record must not be acted on before a `load`.
    /// # Errors
    /// Poison, enumeration, scope or an unresolved record under another scope.
    #[cfg_attr(test, track_caller)]
    pub fn observe(
        &self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.ready()?;
        #[cfg(test)]
        tracing::trace!(
            caller = std::panic::Location::caller().file(),
            "observe retained submission"
        );
        self.inspect(scope, volume, archive_read_error, LoadSelection::Resume)
    }

    /// Loads a publication across a generation barrier after checking admission.
    /// An explicit new selection returns unfinished work for refusal without rewriting it.
    pub(crate) fn load_selected(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
        selection: LoadSelection,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.ready()?;
        self.guard_discard(volume)?;
        let path = self.path(scope, volume)?;
        let retained = self
            .inspect(scope, volume, retained_read_error, selection)?
            .map(|record| {
                record
                    .generation
                    .checked_add(1)
                    .map(|generation| (record, generation))
                    .ok_or_else(|| error(&path, "generation exhausted"))
            })
            .transpose()?;
        if !matches!(selection, LoadSelection::Resume)
            && retained
                .as_ref()
                .is_none_or(|(record, _)| record.is_complete())
        {
            self.check_no_local_work(scope, volume)?;
        }
        let archives = self.selection_archives(volume, None, None)?;
        let Some((mut record, generation)) = retained else {
            if !matches!(selection, LoadSelection::ExplicitNew) {
                require_settled_archives(archives.iter().map(|a| (a.path.as_path(), a.settled)))?;
            }
            return Ok(None);
        };
        if matches!(selection, LoadSelection::ExplicitNew) && !record.is_complete() {
            return Ok(Some(record));
        }
        record.generation = generation;
        #[cfg(feature = "publish-restart-tests")]
        crate::publish_restart::point("load", "before", &record).map_err(|e| error(&path, e))?;
        self.persist(&path, &record)?;
        #[cfg(feature = "publish-restart-tests")]
        crate::publish_restart::point("load", "after", &record).map_err(|e| error(&path, e))?;
        Ok(Some(record))
    }
    /// Validate and re-sync the selected record and archives without rewriting
    /// them, cleaning them up or advancing the generation. The record may be
    /// reported or used to refuse an operation. Call [`Self::load`] before
    /// acting on it.
    /// # Errors
    /// The enumeration, selection and archive failures of `load`. Unlike `load`,
    /// a read of the record, an open or listing of a store directory, or a failed
    /// barrier is an I/O failure only when the device, the filesystem or a kernel
    /// resource failed; a custody or shape failure is a refusal. Neither poisons
    /// this handle.
    pub fn inspect_selected(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.inspect_selected_with(scope, volume, true, LoadSelection::Resume)
    }

    /// Inspects a publish selection without advancing its generation.
    /// Checks mount state if there is no saved publication to resume or if the
    /// selected record was written with different pins.
    /// # Errors
    /// The failures of [`Self::inspect_selected`] and [`Self::check_no_local_work`].
    pub fn inspect_for_begin(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        let retained = self.inspect_selected_with(scope, volume, true, LoadSelection::Begin)?;
        if retained.is_none() {
            self.check_no_local_work(scope, volume)?;
        }
        Ok(retained)
    }

    /// Check for incomplete live work without crossing a durability barrier.
    /// Only admission may rely on this observation. Acting on a record requires a load.
    pub(crate) fn observe_unsettled(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<bool, PublicationStoreError> {
        Ok(self
            .inspect_selected_with(scope, volume, false, LoadSelection::Resume)?
            .is_some_and(|record| !record.is_complete()))
    }

    /// Validate the selection. With `resync`, sync its records again; see
    /// [`Self::resync_records`] for what that proves. A begin selection checks
    /// mount state before refusing a pin mismatch.
    fn inspect_selected_with(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
        resync: bool,
        selection: LoadSelection,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        self.ready()?;
        self.guard_discard(volume)?;
        let path = self.path(scope, volume)?;
        let failure: ReadFailure = if resync {
            archive_read_error
        } else {
            // Admission preserves load's classification of live record read failures.
            retained_read_error
        };
        let retained = self.inspect(scope, volume, failure, selection)?;
        if let Some(record) = &retained {
            record
                .generation
                .checked_add(1)
                .ok_or_else(|| error(&path, "generation exhausted"))?;
        }
        let archives = self.inspect_selection_archives(volume, None, None, failure)?;
        if resync {
            let mut resynced: Vec<&Path> = archives.iter().map(|a| a.path.as_path()).collect();
            resynced.extend(retained.as_ref().map(|_| path.as_path()));
            self.resync_records(&resynced)?;
        } else if !archives.is_empty() || retained.is_some() {
            // A load checks marker custody at its first barrier, archives before live.
            let first = archives.first().map_or(&path, |archive| &archive.path);
            self.disk
                .open_marker(self.root())
                .map_err(|e| error(first, e))?;
        }
        if retained.is_none() {
            require_settled_archives(archives.iter().map(|a| (a.path.as_path(), a.settled)))?;
        }
        Ok(retained)
    }
    /// Finds the exact scope and refuses conflicting records. A begin can
    /// report the mount-state refusal before a retained-record pin mismatch.
    fn inspect(
        &self,
        scope: &Scope,
        volume: &VolumeName,
        failure: ReadFailure,
        selection: LoadSelection,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        let path = self.path(scope, volume)?;
        let mut found = None;
        for record in self.enumerate(volume, failure)? {
            if record.path == path {
                if record.submission.scope != *scope {
                    let mut refusal = selection_error(&record.path, "requested scope mismatch");
                    // Pins are part of the scope but excluded from its directory digest.
                    if record.submission.scope.pins != scope.pins {
                        if !matches!(selection, LoadSelection::Resume) {
                            self.check_no_local_work(scope, volume)?;
                        }
                        refusal.kind = PublicationStoreErrorKind::TlsPinsMismatch;
                        refusal.reason = "the TLS pins differ from the saved publication".into();
                    }
                    return Err(refusal);
                }
                found = Some(record.submission);
            } else if !record.submission.is_complete()
                && !crate::sync::terminal_non_landing(&record.submission)
            {
                return Err(selection_error(
                    &record.path,
                    "non-complete publication under another scope",
                ));
            }
        }
        Ok(found)
    }
    /// Begin an explicitly new logical publication. An unfinished publication
    /// under any scope of the volume refuses, unless `terminal_non_landing`
    /// accepts it. A publication ID refuses if a live record of the volume, or
    /// an archive of the volume or the scope, has it. The new record replaces
    /// one under the same scope; records under other scopes stay.
    ///
    /// The publication coordinator and writable mount or recovery code use
    /// this to persist the first record. Before calling it for a new source
    /// publication, select the record with `PublicationJournal::load_for_begin`
    /// or [`Self::load_for_new`] to check mount state.
    /// # Errors
    /// Format, scope, generation, ownership or persistence failure.
    pub fn begin(&mut self, record: &Submission) -> Result<(), PublicationStoreError> {
        self.ready()?;
        self.guard_discard(&record.volume)?;
        let path = self.path(&record.scope, &record.volume)?;
        if record.generation != 1 {
            return Err(error(&path, "initial generation must be one"));
        }
        codec::encode(record).map_err(|e| error(&path, e))?;
        let digest = record.scope.digest().map_err(|e| error(&path, e))?;
        for prior in self.enumerate(&record.volume, retained_read_error)? {
            if !prior.submission.is_complete()
                && !crate::sync::terminal_non_landing(&prior.submission)
            {
                return Err(error(&prior.path, "publication is not complete"));
            }
            if prior.submission.publication_id == record.publication_id {
                return Err(error(&prior.path, "publication identity already exists"));
            }
        }
        self.selection_archives(&record.volume, Some(&digest), Some(record.publication_id))?;
        self.persist(&path, record)
    }
    /// Replace a generation of the same publication and preserve frozen intent,
    /// except that the replacement may clear `source_directory`.
    /// The caller owns candidate release proofs and continuation transitions.
    /// # Errors
    /// Stale generation, changed identity/intent, terminal completion, or I/O.
    pub fn replace(
        &mut self,
        expected_generation: u64,
        record: &Submission,
    ) -> Result<(), PublicationStoreError> {
        self.ready()?;
        self.guard_discard(&record.volume)?;
        let path = self.path(&record.scope, &record.volume)?;
        let old = self
            .inspect(
                &record.scope,
                &record.volume,
                retained_read_error,
                LoadSelection::Resume,
            )?
            .ok_or_else(|| error(&path, "no retained publication"))?;
        if old.is_complete() {
            return Err(error(&path, "completion is terminal"));
        }
        if old.generation != expected_generation
            || expected_generation.checked_add(1) != Some(record.generation)
        {
            return Err(error(&path, "stale or exhausted generation"));
        }
        let mut frozen = old.frozen;
        if record.frozen.source_directory.is_none() {
            frozen.source_directory = None;
        }
        if old.publication_id != record.publication_id || frozen != record.frozen {
            return Err(error(
                &path,
                "publication identity or frozen intent changed",
            ));
        }
        codec::encode(record).map_err(|e| error(&path, e))?;
        self.selection_archives(&record.volume, None, None)?;
        self.persist(&path, record)
    }
    /// Revalidate and write a fresh complete generation after the store is
    /// reopened. A failed write poisons the store, and this refuses until then:
    /// poison survives facade recreation for the store lifetime. Even a
    /// completed record crosses a new full barrier before reporting completion.
    /// # Errors
    /// Missing, corrupt or foreign record, generation exhaustion, or persistence.
    pub fn recover(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Submission, PublicationStoreError> {
        let path = self.path(scope, volume)?;
        self.load(scope, volume)?
            .ok_or_else(|| error(&path, "no retained publication"))
    }
    fn persist(&mut self, path: &Path, record: &Submission) -> Result<(), PublicationStoreError> {
        if self.poisoned {
            return Err(error(
                path,
                "persistence failed; reload and write a fresh generation",
            ));
        }
        let bytes = codec::encode(record).map_err(|e| error(path, e))?;
        let root = self.root().to_owned();
        // Set before the first filesystem mutation. No failure path restores it.
        self.poisoned = true;
        durable_replace(&mut self.disk, &root, path, &bytes).map_err(|e| error(path, e))?;
        self.poisoned = false;
        Ok(())
    }
}

impl granary_core::grainsource::GrainSource for PublicationStore<'_> {
    fn get(
        &self,
        id: &granary_core::hash::GrainId,
    ) -> Result<Vec<u8>, granary_core::grainsource::GrainSourceError> {
        granary_core::grainsource::GrainSource::get(self.store, id)
    }
    fn has(&self, id: &granary_core::hash::GrainId) -> bool {
        granary_core::grainsource::GrainSource::has(self.store, id)
    }
}

fn read_bounded(reader: impl Read, length: u64) -> io::Result<Vec<u8>> {
    let too_large = || io::Error::new(io::ErrorKind::InvalidData, codec::Error::TooLarge);
    if length > codec::MAX_BYTES as u64 {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    reader
        .take(codec::MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > codec::MAX_BYTES {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Checks that `file` has the caller's owner, the access bits `mode` (or, for
/// `None`, no write access for others) and no ACL that grants access.
pub(crate) fn protected(file: &File, path: &Path, euid: u32, mode: Option<u32>) -> io::Result<()> {
    let meta = file.metadata()?;
    if meta.uid() != euid {
        return Err(io::Error::other("wrong owner"));
    }
    if mode.map_or(meta.mode() & 0o022 != 0, |mode| meta.mode() & 0o777 != mode) {
        return Err(io::Error::other("unprotected mode"));
    }
    let what = if mode == Some(0o600) {
        "a retained submission record"
    } else {
        "a publication directory"
    };
    custody::refuse_granting_acl_on_fd(file.as_fd(), path, what).map_err(io::Error::other)
}
#[expect(
    clippy::disallowed_methods,
    reason = "enumerate only a guarded owner-controlled publications directory; every child is separately opened O_DIRECTORY|O_NOFOLLOW and checked before any record access"
)]
fn scope_directories(disk: &Disk, path: &Path) -> io::Result<Vec<PathBuf>> {
    #[cfg(test)]
    disk.injected_read_failure(path)?;
    #[cfg(not(test))]
    let _ = disk;
    let mut directories = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        if !granary_core::retained_archive::is_scope_digest(text.as_bytes()) {
            continue;
        }
        directories.push(entry.path());
    }
    Ok(directories)
}

// Only names produced by Disk::create are eligible; neither lookalikes nor
// canonical records are recovery scratch. Unlink never follows a leaf symlink.
#[expect(
    clippy::disallowed_methods,
    reason = "under the exclusive store lock, enumerate a guarded private scope and unlink only exact store temporary names; never follow entries or recurse"
)]
fn remove_temporaries(
    disk: &Disk,
    scope: &Path,
    frozen: impl Fn(&VolumeName) -> bool,
) -> Result<(), PublicationStoreError> {
    let listing = fs::read_dir(scope);
    #[cfg(test)]
    let listing = disk.injected_read_failure(scope).and(listing);
    #[cfg(not(test))]
    let _ = disk;
    for entry in listing.map_err(|e| archive_read_error(scope, &e))? {
        let entry = entry.map_err(|e| archive_read_error(scope, &e))?;
        let name = entry.file_name();
        if let Some(volume) = name.to_str().and_then(crate::overlay_discard::temporary)
            && !frozen(&volume)
        {
            fs::remove_file(entry.path()).map_err(|e| error(scope, e))?;
        }
    }
    Ok(())
}

// Every persistence cut is a seam operation. Tests maintain separate volatile
// data, synced file contents and durable directory entries behind this trait.
trait Persistence {
    type File;
    fn sync_marker(&mut self, root: &Path) -> io::Result<()>;
    fn ensure_directory(&mut self, path: &Path) -> io::Result<()>;
    fn sync_directory(&mut self, path: &Path) -> io::Result<()>;
    fn create(&mut self, canonical: &Path) -> io::Result<(PathBuf, Self::File)>;
    fn write(&mut self, file: &mut Self::File, bytes: &[u8]) -> io::Result<()>;
    fn sync_file(&mut self, file: &Self::File) -> io::Result<()>;
    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()>;
    fn open_record(&mut self, path: &Path) -> io::Result<Self::File>;
    fn rename_no_replace(&mut self, from: &Path, to: &Path) -> io::Result<()>;
    fn unlink(&mut self, path: &Path) -> io::Result<()>;
}
fn durable_replace<F: Persistence>(
    fs: &mut F,
    root: &Path,
    path: &Path,
    bytes: &[u8],
) -> io::Result<()> {
    // The validated root is absolute; `/` is its own durability parent.
    let parent = if root == Path::new("/") {
        root
    } else {
        root.parent()
            .ok_or_else(|| io::Error::other("missing store parent"))?
    };
    let publications = root.join("publications");
    let scope = path
        .parent()
        .ok_or_else(|| io::Error::other("missing scope"))?;
    #[cfg(feature = "publish-restart-tests")]
    let record = crate::publish_restart::persistence_record(bytes)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("marker-sync", "before", record.as_ref())?;
    fs.sync_marker(root)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("marker-sync", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("root-sync", "before", record.as_ref())?;
    fs.sync_directory(root)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("root-sync", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("parent-sync", "before", record.as_ref())?;
    fs.sync_directory(parent)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("parent-sync", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("publications-create", "before", record.as_ref())?;
    fs.ensure_directory(&publications)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("publications-create", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("publications-root-sync", "before", record.as_ref())?;
    fs.sync_directory(root)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("publications-root-sync", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("scope-create", "before", record.as_ref())?;
    fs.ensure_directory(scope)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("scope-create", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("publications-sync", "before", record.as_ref())?;
    fs.sync_directory(&publications)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("publications-sync", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("temporary-create", "before", record.as_ref())?;
    let (temporary, mut file) = fs.create(path)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("temporary-create", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("temporary-write", "before", record.as_ref())?;
    fs.write(&mut file, bytes)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("temporary-write", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("temporary-sync", "before", record.as_ref())?;
    fs.sync_file(&file)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("temporary-sync", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("temporary-install", "before", record.as_ref())?;
    fs.rename(&temporary, path)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("temporary-install", "after", record.as_ref())?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("scope-sync", "before", record.as_ref())?;
    fs.sync_directory(scope)?;
    #[cfg(feature = "publish-restart-tests")]
    crate::publish_restart::persistence_point("scope-sync", "after", record.as_ref())?;
    Ok(())
}
#[derive(Debug)]
struct Disk {
    euid: u32,
    temporary: u64,
    #[cfg(test)]
    fail_directory_sync: Option<PathBuf>,
    #[cfg(test)]
    fail_move: Option<(i32, bool)>,
    #[cfg(test)]
    fail_file_sync: bool,
    #[cfg(test)]
    fail_marker_sync: bool,
    #[cfg(test)]
    fail_directory_open: Option<PathBuf>,
    // Opens of `fail_directory_open` that succeed before the fault fires, so a
    // path opened twice in one call can fail at its later open.
    #[cfg(test)]
    fail_directory_open_after: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    fail_directory_read: Option<PathBuf>,
}

fn ancestor_read_requirement(root: &Path, ancestor: &Path) -> Option<&'static str> {
    if root.parent() == Some(ancestor) {
        Some(
            "Cannot open the store's parent directory. Check search permission on its ancestors and read permission on the parent for writes that need to sync it.",
        )
    } else if cfg!(target_vendor = "apple") {
        Some("an ancestor that cannot be read cannot have its ACL checked")
    } else {
        None
    }
}

/// Admission policy for the descriptor-relative store path walk.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlRootOpen {
    /// Create missing path components and sync their parents.
    Create,
    /// Open the existing directory without syncing its parents.
    Existing,
    /// Open the existing directory and sync its parents after identifying a store marker.
    RequireMarker,
}

/// A store root mode refusal or an ordinary store failure.
#[derive(Debug)]
pub(crate) enum StoreOpenError {
    RootMode { path: PathBuf, mode: u32 },
    Store(StoreError),
}

impl From<StoreError> for StoreOpenError {
    /// Wraps an ordinary store failure without changing its details.
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Opens the control root under ordinary store custody rules.
pub(crate) fn open_control_root(
    root: &Path,
    euid: u32,
    mode: ControlRootOpen,
) -> Result<File, StoreError> {
    match walk_control_root(root, euid, mode) {
        Ok((directory, _)) => Ok(directory),
        Err(StoreOpenError::RootMode { path, .. }) => {
            Err(control_refusal(&path, &Broken::RootWritable.reason(&path)))
        }
        Err(StoreOpenError::Store(error)) => Err(error),
    }
}

/// Open the root under custody, applying the selected creation and sync policy.
/// A device change or an unreadable parent ends the existing private suffix
/// eligible for syncing. Creation syncs each new name before descending.
/// Returns the held root and the metadata used to check it.
pub(crate) fn walk_control_root(
    root: &Path,
    euid: u32,
    mode: ControlRootOpen,
) -> Result<(File, fs::Metadata), StoreOpenError> {
    judge_shape(root).map_err(|broken| control_refusal(root, &broken.reason(root)))?;
    let mut prefix = PathBuf::from("/");
    let mut components = root.components().skip(1).peekable();
    let is_root = components.peek().is_none();
    let mut directory = if is_root || ancestor_read_requirement(root, &prefix).is_some() {
        fsguard::open_directory(&prefix)
    } else {
        at::anchor(&prefix, false)
    }
    .map_err(|err| control_open_error(root, &prefix, err))?;
    let mut metadata = check_control_directory(&directory, &prefix, is_root, euid)?;
    let mut pending = Vec::new();
    while let Some(component) = components.next() {
        prefix.push(component);
        let is_root = components.peek().is_none();
        let leaf = component.as_os_str();
        let open_child = |parent: &File| {
            if is_root || ancestor_read_requirement(root, &prefix).is_some() {
                at::directory(parent, leaf)
            } else {
                at::search_directory(parent, leaf)
            }
        };
        let parent_path = prefix.parent().unwrap_or(&prefix);
        let open_error = |err| control_open_error(root, &prefix, err);
        directory = match open_child(&directory) {
            Err(err)
                if mode == ControlRootOpen::Create && err.kind() == io::ErrorKind::NotFound =>
            {
                sync_existing_parents(&mut pending, parent_path)?;
                create_control_child(&directory, leaf, &prefix, |parent| {
                    let child = open_child(parent).map_err(open_error)?;
                    metadata = check_control_directory(&child, &prefix, is_root, euid)?;
                    Ok(child)
                })?
            }
            Err(err)
                if mode == ControlRootOpen::RequireMarker
                    && err.kind() == io::ErrorKind::NotFound =>
            {
                return Err(StoreError::MissingStore {
                    path: root.to_owned(),
                }
                .into());
            }
            Err(err) => return Err(open_error(err).into()),
            Ok(child) => {
                let meta = check_control_directory(&child, &prefix, is_root, euid)?;
                // A previous creator may have stopped between mkdir and fsync.
                // Keep only the suffix it could have made, pinned in walk order.
                let parent = if mode == ControlRootOpen::Existing {
                    None
                } else {
                    existing_parent(&directory, metadata.dev(), &meta, euid)
                        .map_err(|source| open_parent_error(parent_path, source))?
                };
                metadata = meta;
                match parent {
                    Some(parent) => pending.push(parent),
                    None => pending.clear(),
                }
                child
            }
        };
    }
    if mode == ControlRootOpen::RequireMarker {
        check_store_marker(&directory, root)?;
    }
    if mode != ControlRootOpen::Existing {
        sync_existing_parents(&mut pending, root)?;
    }
    Ok((directory, metadata))
}

/// Create a store path component with the failing operation and path in each I/O error.
fn create_control_child(
    parent: &File,
    leaf: &std::ffi::OsStr,
    path: &Path,
    open_checked: impl FnOnce(&File) -> Result<File, StoreOpenError>,
) -> Result<File, StoreOpenError> {
    let parent_path = path.parent().unwrap_or(path);
    at::create_child(
        parent,
        leaf,
        open_checked,
        |source| open_parent_error(parent_path, source).into(),
        |source| {
            StoreError::Io {
                context: format!("create {}", path.display()),
                source,
            }
            .into()
        },
        |parent| {
            at::sync_parent_all(parent).map_err(|source| {
                StoreError::Io {
                    context: format!("sync {}", parent_path.display()),
                    source,
                }
                .into()
            })
        },
    )
}

/// Identify the readable reopen that precedes a parent sync.
fn open_parent_error(path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        context: format!("open {} for sync", path.display()),
        source,
    }
}

/// Open the parent for syncing if the walk could have made this existing child.
fn existing_parent(
    parent: &File,
    parent_device: u64,
    child: &fs::Metadata,
    euid: u32,
) -> io::Result<Option<File>> {
    if child.dev() != parent_device || child.uid() != euid || child.mode() & 0o077 != 0 {
        return Ok(None);
    }
    at::readable_parent(parent)
}

/// Sync held parents from the outermost through the parent of `last_child`.
fn sync_existing_parents(parents: &mut Vec<File>, last_child: &Path) -> Result<(), StoreError> {
    let mut pending = parents.drain(..);
    while let Some(parent) = pending.next() {
        at::sync_parent_all(&parent).map_err(|source| {
            let path = last_child
                .ancestors()
                .skip(1)
                .nth(pending.len())
                .unwrap_or(last_child);
            StoreError::Io {
                context: format!("sync {}", path.display()),
                source,
            }
        })?;
    }
    Ok(())
}

/// Check directory custody and return the metadata used for the judgment.
fn check_control_directory(
    directory: &File,
    path: &Path,
    is_root: bool,
    euid: u32,
) -> Result<fs::Metadata, StoreOpenError> {
    let metadata = directory.metadata().map_err(|source| StoreError::Io {
        context: format!("inspect {}", path.display()),
        source,
    })?;
    let (judgment, what) = if is_root {
        (
            judge_root(metadata.uid(), metadata.mode(), euid),
            "the store root",
        )
    } else {
        (
            judge_ancestor(metadata.uid(), metadata.mode(), euid),
            "a store ancestor",
        )
    };
    judgment.map_err(|broken| match broken {
        Broken::RootWritable => StoreOpenError::RootMode {
            path: path.to_owned(),
            mode: metadata.mode() & 0o777,
        },
        _ => control_refusal(path, &broken.reason(path)).into(),
    })?;
    custody::refuse_granting_directory_acl_on_fd(directory.as_fd(), path, what)
        .map_err(|reason| control_refusal(path, &reason))?;
    Ok(metadata)
}

/// Builds the store-open refusal with a single-line path prefix.
fn control_refusal(path: &Path, reason: &str) -> StoreError {
    let path = one_line(&path.to_string_lossy());
    StoreError::Incompatible {
        detail: format!("{path}: {reason}"),
    }
}

fn control_open_error(root: &Path, path: &Path, source: io::Error) -> StoreError {
    if path != root
        && source.raw_os_error() == Some(libc::EACCES)
        && let Some(reason) = ancestor_read_requirement(root, path)
    {
        return control_refusal(path, reason);
    }
    if matches!(source.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
        return StoreError::Incompatible {
            detail: directory_open_error(path, &source).to_string(),
        };
    }
    StoreError::Io {
        context: format!("open {}", path.display()),
        source,
    }
}

/// Reuse the publication ancestry guarantee without opening or cleaning publications.
pub(crate) fn check_control_root(root: &Path, euid: u32) -> Result<(), PublicationStoreError> {
    Disk {
        euid,
        temporary: 0,
        #[cfg(test)]
        fail_directory_sync: None,
        #[cfg(test)]
        fail_move: None,
        #[cfg(test)]
        fail_file_sync: false,
        #[cfg(test)]
        fail_marker_sync: false,
        #[cfg(test)]
        fail_directory_open: None,
        #[cfg(test)]
        fail_directory_open_after: std::sync::atomic::AtomicUsize::new(0),
        #[cfg(test)]
        fail_directory_read: None,
    }
    .walk_root(root)
}
impl Disk {
    /// Open the singly linked store marker under a checked root.
    fn open_marker(&self, root: &Path) -> io::Result<File> {
        self.directory(root, false)?;
        fsguard::open_sole_regular_read(&root.join(crate::store::MARKER_NAME), "the store marker")
    }

    fn walk_root(&self, root: &Path) -> Result<(), PublicationStoreError> {
        judge_shape(root).map_err(|broken| error(root, broken.reason(root)))?;
        let mut prefix = PathBuf::new();
        for component in root.components() {
            prefix.push(component.as_os_str());
            if prefix == root {
                self.directory(&prefix, false)
                    .map_err(|e| directory_open_error(&prefix, &e))?;
            } else {
                let file = match fsguard::open_directory(&prefix) {
                    Ok(file) => file,
                    Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                        let meta = fs::symlink_metadata(&prefix).map_err(|e| error(&prefix, e))?;
                        if meta.file_type().is_symlink() {
                            return Err(directory_open_error(
                                &prefix,
                                &io::Error::from_raw_os_error(libc::ELOOP),
                            ));
                        }
                        if !meta.is_dir() {
                            return Err(directory_open_error(
                                &prefix,
                                &io::Error::from_raw_os_error(libc::ENOTDIR),
                            ));
                        }
                        judge_ancestor(meta.uid(), meta.mode(), self.euid)
                            .map_err(|broken| error(&prefix, broken.reason(&prefix)))?;
                        if let Some(reason) = ancestor_read_requirement(root, &prefix) {
                            return Err(error(&prefix, reason));
                        }
                        continue;
                    }
                    Err(e) => return Err(directory_open_error(&prefix, &e)),
                };
                let meta = file.metadata().map_err(|e| error(&prefix, e))?;
                judge_ancestor(meta.uid(), meta.mode(), self.euid)
                    .map_err(|broken| error(&prefix, broken.reason(&prefix)))?;
                custody::refuse_granting_directory_acl_on_fd(
                    file.as_fd(),
                    &prefix,
                    "a store ancestor",
                )
                .map_err(|e| error(&prefix, e))?;
            }
            // Only root or the effective uid can replace a checked component.
            // Dropping its descriptor leaves later path resolution trustworthy.
        }
        Ok(())
    }

    #[cfg(test)]
    fn injected_read_failure(&self, path: &Path) -> io::Result<()> {
        if self.fail_directory_read.as_deref() == Some(path) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(())
    }

    fn directory(&self, path: &Path, private: bool) -> io::Result<File> {
        #[cfg(test)]
        if self.fail_directory_open.as_deref() == Some(path) {
            use std::sync::atomic::Ordering::Relaxed;
            let passes = self.fail_directory_open_after.load(Relaxed);
            if passes == 0 {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            self.fail_directory_open_after.store(passes - 1, Relaxed);
        }
        let file = fsguard::open_directory(path)?;
        if private {
            protected(&file, path, self.euid, Some(0o700))?;
        } else {
            let meta = file.metadata()?;
            judge_root(meta.uid(), meta.mode(), self.euid)
                .map_err(|broken| io::Error::other(broken.reason(path)))?;
            custody::refuse_granting_directory_acl_on_fd(file.as_fd(), path, "the store root")
                .map_err(io::Error::other)?;
        }
        Ok(file)
    }
}
#[cfg(test)]
std::thread_local! {
    /// Publication barriers attempted on this thread, including marker and directory syncs.
    pub(crate) static PUBLICATION_SYNC_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl Persistence for Disk {
    type File = File;
    /// Sync the store marker under the checked root.
    fn sync_marker(&mut self, root: &Path) -> io::Result<()> {
        #[cfg(test)]
        PUBLICATION_SYNC_COUNT.set(PUBLICATION_SYNC_COUNT.get() + 1);
        #[cfg(test)]
        if self.fail_marker_sync {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        self.open_marker(root)?.sync_all()
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "create one private directory beneath the checked store root or validated private publications directory; never recursive or following a final symlink, and validate the opened directory even on AlreadyExists"
    )]
    fn ensure_directory(&mut self, path: &Path) -> io::Result<()> {
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        self.directory(path, true)?;
        Ok(())
    }
    /// Sync the directory entries at a publication barrier.
    fn sync_directory(&mut self, path: &Path) -> io::Result<()> {
        #[cfg(test)]
        PUBLICATION_SYNC_COUNT.set(PUBLICATION_SYNC_COUNT.get() + 1);
        #[cfg(test)]
        if self.fail_directory_sync.as_deref() == Some(path) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        // Ancestors outside the private subtree may be shared (e.g. /tmp).
        // No writes traverse them here: sync the exact opened descriptor.
        fsguard::open_directory(path)?.sync_all()
    }
    fn create(&mut self, canonical: &Path) -> io::Result<(PathBuf, File)> {
        loop {
            self.temporary = self
                .temporary
                .checked_add(1)
                .ok_or_else(|| io::Error::other("temporary counter exhausted"))?;
            let path = canonical.with_extension(format!("sub.tmp-{}", self.temporary));
            match fsguard::create_regular_exclusive(&path) {
                Ok(file) => {
                    protected(&file, &path, self.euid, Some(0o600))?;
                    return Ok((path, file));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }
    fn write(&mut self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }
    /// Sync a staged submission or a reopened record.
    fn sync_file(&mut self, file: &File) -> io::Result<()> {
        #[cfg(test)]
        PUBLICATION_SYNC_COUNT.set(PUBLICATION_SYNC_COUNT.get() + 1);
        #[cfg(test)]
        if self.fail_file_sync {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        file.sync_all()
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "atomic same-directory replacement under the borrowed exclusive store lock, after guarded exclusive creation, full write and file sync; the private owner-controlled directory excludes other-uid replanting"
    )]
    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }
    fn open_record(&mut self, path: &Path) -> io::Result<File> {
        self.open_archive_record(path)
    }
    fn rename_no_replace(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        #[cfg(test)]
        if let Some((errno, after)) = self.fail_move {
            if after {
                self.native_move(from, to)?;
            }
            return Err(io::Error::from_raw_os_error(errno));
        }
        self.native_move(from, to)
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "unlink only the exact duplicate live name under the borrowed lock after archive durability, or the descriptor-checked regular nlink=2 same-inode archive pair after protected custody and requested incomplete content validation; never follow a leaf or recurse"
    )]
    fn unlink(&mut self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }
}

#[cfg(test)]
mod tests;

mod archive;
pub use archive::{
    AbandonAcknowledgement, Abandonment, ArchiveEvidence, MayLandAcknowledgement, PinDifference,
};
