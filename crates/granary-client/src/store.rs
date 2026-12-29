// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Grain-per-file local store: content-hash fanout CAS (git/CVMFS
//! idiom), uncompressed bytes, atomic writes. Presence is not an integrity or
//! durability claim — reads are hash-verified.

use std::ffi::OsStr;
use std::fs::{self, File, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::fsguard::{self, MarkerProbe, at, file_identity};
use crate::lock::LockedFile;
use crate::publication_store::{ControlRootOpen, StoreOpenError, walk_control_root};

use granary_core::grainsource::{GrainSource, GrainSourceError};
use granary_core::hash::GrainId;
use granary_core::thresh::CHUNKER_SPEC;
use granary_store::bounds::META_MAX_BYTES;

mod history;
pub(crate) use history::HistoryArea;
#[cfg(test)]
pub(crate) use history::tests::{UNUSABLE, plant_unusable};

/// Store format version (marker file). Bump = migration event.
pub(crate) const STORE_VERSION: u32 = 1;
pub const MARKER_NAME: &str = "granary-store";

/// Bound on the marker file read — mirrors `cache.rs`'s
/// identical `MARKER_MAX_BYTES`; a real marker is well under 100 bytes,
/// 64 KiB is generous headroom. `is_store_marker`'s
/// positive-identification guard and `Store::open`'s own compatibility
/// read are both bounded by it; an unbounded `fs::read_to_string`
/// would allocate proportionally to whatever an attacker-writable file
/// happens to hold.
const MARKER_MAX_BYTES: u64 = 64 * 1024;

#[derive(Debug)]
pub enum StoreError {
    Io {
        context: String,
        source: io::Error,
    },
    /// The directory is missing or has no identifying store marker.
    MissingStore {
        path: PathBuf,
    },
    /// Store custody or marker validation refused the open.
    Incompatible {
        detail: String,
    },
    /// Another process holds the lock.
    Locked,
    /// Stored bytes do not hash back to the id they were filed under
    /// (read path = hash-verified).
    Corrupt {
        id: GrainId,
    },
}

impl std::fmt::Display for StoreError {
    /// Render the store error for an operator.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::MissingStore { path } => write!(f, "no store was found at {}", path.display()),
            Self::Incompatible { detail } => write!(f, "incompatible store: {detail}"),
            Self::Locked => write!(f, "store is in use by another gran process"),
            Self::Corrupt { id } => write!(f, "stored bytes for {id} fail hash verification"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Opens the detail of a marker mismatch, which goes on to quote the marker file.
pub(crate) const MARKER_MISMATCH: &str = "marker mismatch:";

impl StoreError {
    /// The error's text without the marker content a mismatch quotes.
    #[must_use]
    pub fn unquoted(&self) -> String {
        match self {
            Self::Incompatible { detail } if detail.starts_with(MARKER_MISMATCH) => {
                "incompatible store marker; use a store compatible with this build".to_owned()
            }
            _ => self.to_string(),
        }
    }

    /// The closed class this error reports under, derived from the error itself.
    pub(crate) fn failure_class(&self) -> crate::FailureClass {
        match self {
            Self::Io { .. } => crate::FailureClass::Io,
            Self::Locked => crate::FailureClass::Conflict,
            Self::Incompatible { .. } | Self::MissingStore { .. } => crate::FailureClass::Refused,
            Self::Corrupt { .. } => crate::FailureClass::Corrupt,
        }
    }
}

fn io_err(context: impl Into<String>) -> impl FnOnce(io::Error) -> StoreError {
    let context = context.into();
    move |source| StoreError::Io { context, source }
}

/// Rendered marker contents — store version, chunker specification and hash algorithm.
/// Plain `key value` lines; NOT a hashed format (no consensus claim).
fn marker_contents() -> String {
    format!("granary-store-version {STORE_VERSION}\nchunker {CHUNKER_SPEC}\nhash blake3\n")
}

/// Whether `path` looks like a `GranaryFS` store marker, for the CLI's
/// swapped-argument guard.
///
/// Deliberately NOT byte-equality with the rendered marker body (see
/// `marker_contents`, private — the whole-blob comparison belongs to
/// [`Store::open`], not to this guard). Two requirements pull against
/// each other and this is the shape that satisfies both:
///
/// * A source tree that merely contains a file NAMED `granary-store`
///   must not be refused — the reason existence alone is not enough.
/// * A store whose marker was written by a DIFFERENT build must still
///   be recognised as a store. The marker embeds `CHUNKER_SPEC`,
///   so a change to that specification changes the marker, and every
///   store written under a different specification has a marker
///   byte-equality rejects — which would walk straight back into the
///   swapped-argument failure for exactly the stores this tool created.
///
/// So the test is the marker's stable IDENTIFYING line, not the whole
/// blob: the file's first line must be the `granary-store-version`
/// key. [`Store::open`] keeps its strict byte-equality check — the
/// guard's job is "is this a store?", `open`'s job is "is it a store I
/// can use?", and conflating them is what broke.
///
/// An unreadable `path` is `false`: this is a positive identification,
/// so anything it cannot read is simply not a marker. Bounded:
/// an oversized file — even one starting with the right prefix — is
/// refused the same way an unreadable one is, never read past the
/// module's 64 KiB marker bound.
#[must_use]
pub fn is_store_marker(path: &Path) -> bool {
    matches!(probe_store_marker(path), MarkerProbe::Present)
}

/// [`is_store_marker`]'s tri-state form, for `gran verify`'s root-type
/// detection — see [`MarkerProbe`] for why the boolean is not enough
/// there. Every caller that only needs "is this a store?"
/// (`gran harvest`'s source check) keeps the boolean.
#[must_use]
pub(crate) fn probe_store_marker(path: &Path) -> MarkerProbe {
    marker_probe(read_marker_bounded(path))
}

/// [`probe_store_marker`] relative to an anchored verify root.
pub(crate) fn probe_store_marker_at(root: &File, display_root: &Path) -> MarkerProbe {
    marker_probe(read_marker_bounded_at(root, display_root))
}

/// Check the marker on the held root before writer preparation.
pub(crate) fn check_store_marker(root: &File, display_root: &Path) -> Result<(), StoreError> {
    let marker = read_marker_bounded_at(root, display_root);
    match &marker {
        Ok(Some(found)) if found == &marker_contents() => return Ok(()),
        Err(StoreError::Io { .. }) => return marker.map(|_| ()),
        _ => {}
    }
    match at::kind(root, OsStr::new("overlay")) {
        Ok(_) => {
            let problem = if matches!(marker, Ok(None)) {
                "missing"
            } else {
                "damaged"
            };
            return Err(StoreError::Incompatible {
                detail: format!(
                    "the granary-store marker is {problem} at {}, and the store still holds overlay data",
                    display_root.display()
                ),
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(io_err(format!(
                "inspect {}/overlay",
                display_root.display()
            ))(error));
        }
    }
    match marker? {
        Some(found) if has_marker_key(&found) => Ok(()),
        _ => Err(StoreError::MissingStore {
            path: display_root.to_owned(),
        }),
    }
}

/// Classify a bounded marker read for callers that only need identification.
fn marker_probe(read: Result<Option<String>, StoreError>) -> MarkerProbe {
    match read {
        Ok(Some(found)) if has_marker_key(&found) => MarkerProbe::Present,
        // A readable file that is not this marker counts as absent. As
        // unreadable, a stray file in a cache root would refuse the root.
        Ok(_) => MarkerProbe::Absent,
        Err(_) => MarkerProbe::Unreadable,
    }
}

/// The marker's first key — the part that identifies the FILE as a
/// `GranaryFS` store marker regardless of which build wrote it.
const MARKER_KEY: &str = "granary-store-version ";

/// Identify a store marker independently of its version or tuple.
fn has_marker_key(contents: &str) -> bool {
    contents
        .lines()
        .next()
        .is_some_and(|line| line.starts_with(MARKER_KEY))
}

/// Read a marker through the guarded path open and enforce its byte bound.
fn read_marker_bounded(path: &Path) -> Result<Option<String>, StoreError> {
    // `fsguard`, not a bare `File::open`: a marker name is a path this
    // process rebuilds under a directory it may not own, so the open
    // must refuse a symlink and must not BLOCK on a FIFO. See that
    // module for why a byte cap is no defence against the second.
    read_opened_marker(fsguard::open_regular_read(path))
}

/// [`read_marker_bounded`] under an anchored root: the marker is opened
/// relative to the held descriptor, never by a path resolved again.
fn read_marker_bounded_at(root: &File, display_root: &Path) -> Result<Option<String>, StoreError> {
    read_opened_marker(fsguard::at::regular_read(
        root,
        std::ffi::OsStr::new(MARKER_NAME),
        &display_root.join(MARKER_NAME),
    ))
}

/// Read a guarded marker with a byte cap, distinguishing absence from refusal.
fn read_opened_marker(opened: io::Result<File>) -> Result<Option<String>, StoreError> {
    let f = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        // `fsguard` reports InvalidData when it opens a non-regular
        // file. A symlink fails the O_NOFOLLOW open with ELOOP, whose
        // corresponding ErrorKind is unstable on the pinned toolchain.
        // Neither counts as absent: `Store::open` creates a store when
        // the marker is absent.
        Err(e)
            if e.kind() == io::ErrorKind::InvalidData || e.raw_os_error() == Some(libc::ELOOP) =>
        {
            return Err(StoreError::Incompatible {
                detail: "marker is not a regular file".to_owned(),
            });
        }
        Err(e) => return Err(io_err("read marker")(e)),
    };
    let mut buf = Vec::new();
    // `take(CAP + 1)`: bounds the bytes actually read regardless of the
    // file's real size, and the `+ 1` is what lets the check below tell
    // "exactly CAP" (legal) from "over" (incompatible) without reading
    // past CAP + 1 bytes.
    f.take(MARKER_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(io_err("read marker"))?;
    if buf.len() as u64 > MARKER_MAX_BYTES {
        // The text has a fixed size and never repeats the file's content.
        return Err(StoreError::Incompatible {
            detail: format!("marker exceeds {MARKER_MAX_BYTES} bytes"),
        });
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| StoreError::Incompatible {
            detail: "marker is not utf-8".to_owned(),
        })
}

/// An open store with the exclusive writer lock held (flock via
/// `File::try_lock`). On drop, `Store::lock` attempts an explicit unlock
/// before closing the descriptor, unless a save of the history point still
/// runs: that save holds the lock until it ends. Unlock errors are ignored.
/// On Linux and macOS, close alone can leave the lock held while a child
/// still has an inherited descriptor open before exec, so an immediate reopen
/// can see `StoreError::Locked`.
pub struct Store {
    root: PathBuf,
    directory: Arc<File>,
    lock: Arc<LockedFile>,
    history: Arc<HistoryArea>,
    write_open_pending: bool,
    pub(crate) publication_poisoned: bool,
    pub(crate) publication_temporary: u64,
    /// Every publication facade opened on this store fails its file syncs.
    #[cfg(test)]
    pub(crate) publication_fail_file_sync: bool,
    /// Every publication facade opened on this store fails these directories.
    #[cfg(test)]
    pub(crate) publication_fail_directory: DirectoryFaults,
}

pub(crate) struct RefusalReportBinding {
    root: PathBuf,
    directory: File,
    lock_identity: (u64, u64),
}

impl RefusalReportBinding {
    pub(crate) fn reopen(&self) -> Result<Store, StoreError> {
        let (store, _) = Store::open_existing(&self.root)?;
        let same_root = same_file(&self.directory, &store.directory)
            .map_err(io_err("report directory binding"))?;
        let same_lock = self.lock_identity
            == file_identity(store.lock.file()).map_err(io_err("report lock binding"))?;
        if !same_root || !same_lock {
            return Err(StoreError::Incompatible {
                detail: "refusal report store binding changed".into(),
            });
        }
        Ok(store)
    }
}

/// Whether two open files are the same file on the same filesystem.
fn same_file(a: &File, b: &File) -> io::Result<bool> {
    Ok(file_identity(a)? == file_identity(b)?)
}

fn check_control_file(file: &File, path: &Path, uid: u32, mode: u32) -> Result<(), StoreError> {
    use std::os::fd::AsFd as _;
    let meta = file
        .metadata()
        .map_err(io_err("inspect existing control file"))?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o7777 != mode {
        return Err(io_err("store custody")(io::Error::other(
            "untrusted control file",
        )));
    }
    crate::custody::refuse_granting_acl_on_fd(file.as_fd(), path, "store control file")
        .map_err(|_| io_err("store custody")(io::Error::other("control file ACL")))?;
    Ok(())
}

/// The directories whose open or enumeration a publication facade fails.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct DirectoryFaults {
    pub(crate) open: Option<PathBuf>,
    pub(crate) read: Option<PathBuf>,
}

/// Hand-written: the derive would print
/// `lock: LockedFile(File { fd: 3, path: … })`, and the fd number
/// depends on how many files the process had open, which is not a
/// property of the store.
impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

fn absolute_store_root(root: &Path) -> io::Result<PathBuf> {
    if root.is_absolute() {
        return Ok(root.to_owned());
    }
    // getcwd is physical, so leading parent components can be popped exactly.
    // Interior parents may follow symlinks and must remain for the walk to refuse.
    let mut absolute = std::env::current_dir()?;
    let mut components = root.components();
    while matches!(
        components.clone().next(),
        Some(Component::CurDir | Component::ParentDir)
    ) {
        if components.next() == Some(Component::ParentDir) {
            absolute.pop();
        }
    }
    absolute.push(components.as_path());
    Ok(absolute)
}

/// Open the control root with the caller's creation and marker policy.
fn open_control_root(root: &Path, mode: ControlRootOpen) -> Result<File, StoreError> {
    crate::publication_store::open_control_root(root, nix::unistd::geteuid().as_raw(), mode)
}

fn lock_exclusive(lock: &File) -> Result<(), StoreError> {
    match lock.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(StoreError::Locked),
        Err(TryLockError::Error(e)) => Err(io_err("flock")(e)),
    }
}

impl Store {
    /// The absolute root [`Store::open`] resolved, which an overlay io over
    /// this store is rooted at.
    #[must_use]
    pub fn publication_root(&self) -> &Path {
        &self.root
    }

    /// Create or open a store under verified path custody. Each missing path
    /// component requires a readable parent, which is synced before descent.
    /// To cover interrupted creation, also sync the parents of the existing
    /// suffix owned by the effective uid with no group or other permissions.
    /// An unreadable parent or a change of device between parent and child
    /// ends that suffix. Existing permissions and the on-disk format are preserved.
    ///
    /// # Errors
    /// [`StoreError::Locked`] if another writer holds the lock,
    /// [`StoreError::Incompatible`] for a custody or marker refusal, or
    /// [`StoreError::Io`] if a filesystem operation fails.
    pub fn open(root: &Path) -> Result<Self, StoreError> {
        Self::open_writer(root, ControlRootOpen::Create)
    }

    /// Open a marked store with the same lock, repairs and sweep as [`Self::open`].
    ///
    /// # Errors
    /// [`StoreError::MissingStore`] if the directory is absent or it has
    /// neither an identifying marker nor overlay data,
    /// [`StoreError::Locked`] if another writer holds the lock,
    /// [`StoreError::Incompatible`] for a custody or marker refusal, or
    /// [`StoreError::Io`] if a filesystem operation fails.
    pub fn open_existing_for_write(root: &Path) -> Result<Self, StoreError> {
        Self::open_writer(root, ControlRootOpen::RequireMarker)
    }

    /// Locks a marked store for recovery admission before repairing its write controls.
    /// Supply the returned store to the recovery command. Direct writes must
    /// wait for recovery to admit the saved evidence and settle the write controls.
    ///
    /// # Errors
    /// [`StoreError::MissingStore`] for an absent store or marker,
    /// [`StoreError::Locked`] when another writer holds the lock,
    /// [`StoreError::Incompatible`] for custody refusal, or [`StoreError::Io`] for I/O failure.
    pub fn open_existing_for_recovery(root: &Path) -> Result<Self, StoreError> {
        let root = Self::root_for_open(root)?;
        let directory = open_control_root(&root, ControlRootOpen::RequireMarker)?;
        Self::open_for_admission(root, directory, ControlRootOpen::RequireMarker)
    }

    /// Opens a writable mount store whose held root has access bits 0700.
    pub(crate) fn open_for_writable_mount(root: &Path) -> Result<Self, StoreOpenError> {
        let root = Self::root_for_open(root)?;
        let (directory, metadata) = walk_control_root(
            &root,
            nix::unistd::geteuid().as_raw(),
            ControlRootOpen::Create,
        )?;
        let mode = metadata.mode() & 0o777;
        if mode != 0o700 {
            return Err(StoreOpenError::RootMode { path: root, mode });
        }
        Self::open_for_admission(root, directory, ControlRootOpen::Create)
            .map_err(StoreOpenError::from)
    }

    /// Takes or creates the lock for evidence admission, deferring repairs and the staging sweep.
    fn open_for_admission(
        root: PathBuf,
        directory: File,
        mode: ControlRootOpen,
    ) -> Result<Self, StoreError> {
        let expected = marker_contents();
        if read_marker_bounded_at(&directory, &root)?.as_ref() != Some(&expected) {
            return Self::open_at(root, directory, mode);
        }
        let lock = Self::lock_for_write(&root, &directory)?;
        if read_marker_bounded_at(&directory, &root)?.as_ref() != Some(&expected) {
            return Err(StoreError::Incompatible {
                detail: "store marker changed while taking the lock".into(),
            });
        }
        let mut store = Self::locked(root, directory, lock);
        store.write_open_pending = true;
        Ok(store)
    }

    /// Repairs the write controls and sweeps CAS temporaries after admission.
    pub(crate) fn settle_write_open(&mut self) -> Result<(), StoreError> {
        if self.write_open_pending {
            drop(Self::write_directories(&self.root, &self.directory)?);
            Self::normalize_write_lock(&self.root, &self.lock)?;
            sweep_established_txn(&self.directory, &self.root)?;
            self.write_open_pending = false;
        }
        Ok(())
    }

    /// Prepare the store for writes after applying the root admission policy.
    fn open_writer(root: &Path, mode: ControlRootOpen) -> Result<Self, StoreError> {
        let root = Self::root_for_open(root)?;
        let directory = open_control_root(&root, mode)?;
        Self::open_at(root, directory, mode)
    }

    /// Resolves and normalizes the nonempty root for a store open.
    fn root_for_open(root: &Path) -> Result<PathBuf, StoreError> {
        #[cfg(test)]
        OPENS.set(OPENS.get() + 1);
        if root.as_os_str().is_empty() {
            return Err(io_err("store root")(io::Error::new(
                io::ErrorKind::InvalidInput,
                "store root must not be empty",
            )));
        }
        Ok(absolute_store_root(root)
            .map_err(io_err("current directory"))?
            .components()
            .collect())
    }

    /// Initializes or opens store contents relative to the checked root descriptor.
    fn open_at(root: PathBuf, directory: File, mode: ControlRootOpen) -> Result<Self, StoreError> {
        let (txn, objects) = Self::write_directories(&root, &directory)?;
        let lock = Self::lock_for_write(&root, &directory)?;
        Self::normalize_write_lock(&root, &lock)?;
        let expected = marker_contents();
        let create = match read_marker_bounded_at(&directory, &root)? {
            Some(found) if found == expected => false,
            Some(found) => {
                return Err(StoreError::Incompatible {
                    detail: format!(
                        "{MARKER_MISMATCH}\n--- store\n{found}--- expected\n{expected}"
                    ),
                });
            }
            None if mode == ControlRootOpen::RequireMarker => {
                return Err(StoreError::MissingStore { path: root });
            }
            None => {
                // No marker: create a store here only if the location
                // is fresh. Pre-existing objects mean a foreign
                // directory or a store whose marker was lost/tampered —
                // refuse rather than silently adopt them under a
                // possibly-different chunker/hash tuple. Harvest
                // writes objects only after open() succeeds, so a
                // legitimately-interrupted create never has any.
                if at::entry_names(&objects)
                    .map_err(io_err("read objects/"))?
                    .next()
                    .is_some()
                {
                    return Err(StoreError::Incompatible {
                        detail: "objects present with no marker (not a GranaryFS store)".to_owned(),
                    });
                }
                true
            }
        };
        if create {
            atomic_write(
                &txn,
                &directory,
                OsStr::new(MARKER_NAME),
                expected.as_bytes(),
            )
            .map_err(io_err(format!(
                "atomic write {}/{}",
                root.display(),
                MARKER_NAME
            )))?;
        } else {
            sweep_established_txn(&directory, &root)?;
        }
        Ok(Self::locked(root, directory, lock))
    }

    /// Opens or creates the two directories used by CAS writes.
    fn write_directories(root: &Path, directory: &File) -> Result<(File, File), StoreError> {
        let txn = create_structural_dir(directory, OsStr::new("txn"))
            .map_err(io_err(format!("open {}/txn", root.display())))?;
        let objects = create_structural_dir(directory, OsStr::new("objects"))
            .map_err(io_err(format!("open {}/objects", root.display())))?;
        Ok((txn, objects))
    }

    /// Takes the exclusive lock on the store's singly linked lock file.
    fn lock_for_write(root: &Path, directory: &File) -> Result<LockedFile, StoreError> {
        let lock_path = root.join("lock");
        let lock = at::regular_write(directory, OsStr::new("lock"), &lock_path, false)
            .map_err(io_err(format!("open {}", lock_path.display())))?;
        lock_exclusive(&lock)?;
        Ok(LockedFile::new(lock))
    }

    /// Normalizes the lock file only while holding its exclusive lock.
    fn normalize_write_lock(root: &Path, lock: &LockedFile) -> Result<(), StoreError> {
        fsguard::normalize_regular_lock(lock.file())
            .map_err(io_err(format!("normalize {}", root.join("lock").display())))
    }

    /// Take the existing lock and verify the store without a create, repair or sweep.
    pub(crate) fn open_existing(root: &Path) -> Result<(Self, File), StoreError> {
        if root.as_os_str().is_empty() {
            return Err(io_err("store path")(io::Error::other("empty store path")));
        }
        let root: PathBuf = absolute_store_root(root)
            .map_err(io_err("store path"))?
            .components()
            .collect();
        if root.parent().is_none() {
            return Err(io_err("store path")(io::Error::other(
                "missing store directory",
            )));
        }
        let uid = nix::unistd::geteuid().as_raw();
        let directory = open_control_root(&root, ControlRootOpen::Existing)?;
        let open = |leaf, mode| {
            let fd = nix::fcntl::openat(
                &directory,
                leaf,
                nix::fcntl::OFlag::O_RDONLY
                    | nix::fcntl::OFlag::O_NOFOLLOW
                    | nix::fcntl::OFlag::O_NONBLOCK
                    | nix::fcntl::OFlag::O_CLOEXEC,
                nix::sys::stat::Mode::empty(),
            )
            .map_err(|e| io_err("open existing control file")(e.into()))?;
            let file = File::from(fd);
            check_control_file(&file, &root.join(leaf), uid, mode)?;
            Ok(file)
        };
        let lock = open("lock", 0o600)?;
        lock_exclusive(&lock)?;
        // Wrapped before the fallible marker read below for the same
        // reason `open` wraps it: a custody or marker refusal must
        // still release the lock explicitly, not by close alone.
        let lock = LockedFile::new(lock);
        let mut bytes = Vec::new();
        open(MARKER_NAME, 0o444)?
            .take(MARKER_MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io_err("read existing store marker"))?;
        if bytes != marker_contents().as_bytes() {
            return Err(StoreError::Incompatible {
                detail: "invalid existing store marker".to_owned(),
            });
        }
        let store_directory = directory.try_clone().map_err(io_err("retain store root"))?;
        Ok((Self::locked(root, store_directory, lock), directory))
    }

    /// Whether the store's path still names the directory this store holds
    /// locked. It does not after a rename or a mount over the path, also when
    /// the path is missing now.
    ///
    /// # Errors
    /// The path exists and cannot be opened as a directory, or a directory
    /// cannot be inspected.
    pub(crate) fn is_at_root(&self) -> io::Result<bool> {
        match fsguard::open_directory(&self.root) {
            Ok(directory) => same_file(&self.directory, &directory),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Identifies the directory and lock through their held descriptors.
    pub(crate) fn file_identities(&self) -> io::Result<[(u64, u64); 2]> {
        Ok([
            file_identity(&self.directory)?,
            file_identity(self.lock.file())?,
        ])
    }

    /// Retain the directory binding without retaining an open copy of the flock.
    pub(crate) fn refusal_report_binding(&self) -> Result<RefusalReportBinding, StoreError> {
        Ok(RefusalReportBinding {
            root: self.root.clone(),
            directory: self
                .directory
                .try_clone()
                .map_err(io_err("retain report directory"))?,
            lock_identity: file_identity(self.lock.file())
                .map_err(io_err("identify report lock"))?,
        })
    }

    pub(crate) fn lock_refusal_delivery(&self) -> Result<LockedFile, StoreError> {
        use nix::fcntl::{OFlag, openat};
        use nix::sys::stat::Mode;
        let name = "refusal-report.lock";
        let flags = OFlag::O_RDWR | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        let mode = Mode::S_IRUSR | Mode::S_IWUSR;
        let open_error =
            |error: nix::errno::Errno| io_err("open refusal report delivery lock")(error.into());
        let file = match openat(
            &self.directory,
            name,
            flags | OFlag::O_CREAT | OFlag::O_EXCL,
            mode,
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                // Normalize only the inode this call created, which may
                // have inherited a more restrictive process umask.
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(io_err("set refusal report delivery lock mode"))?;
                file
            }
            Err(nix::errno::Errno::EEXIST) => {
                File::from(openat(&self.directory, name, flags, Mode::empty()).map_err(open_error)?)
            }
            Err(error) => return Err(open_error(error)),
        };
        let path = self.root.join(name);
        check_control_file(&file, &path, nix::unistd::geteuid().as_raw(), 0o600)?;
        lock_exclusive(&file)?;
        let locked = LockedFile::new(file);
        let named = at::regular_read(&self.directory, OsStr::new(name), &path)
            .map_err(io_err("reopen refusal report delivery lock"))?;
        if file_identity(locked.file()).map_err(io_err("identify held delivery lock"))?
            != file_identity(&named).map_err(io_err("identify named delivery lock"))?
        {
            return Err(StoreError::Incompatible {
                detail: "refusal report delivery lock changed".into(),
            });
        }
        Ok(locked)
    }

    /// The history point of this open store, shared by all its checks.
    pub(crate) fn history(&self) -> &Arc<HistoryArea> {
        &self.history
    }

    fn locked(root: PathBuf, directory: File, lock: LockedFile) -> Self {
        let (directory, lock) = (Arc::new(directory), Arc::new(lock));
        Self {
            root,
            history: Arc::new(HistoryArea::new(&directory, &lock)),
            write_open_pending: false,
            directory,
            lock,
            publication_poisoned: false,
            publication_temporary: 0,
            #[cfg(test)]
            publication_fail_file_sync: false,
            #[cfg(test)]
            publication_fail_directory: DirectoryFaults::default(),
        }
    }

    /// `gran verify`'s own entry point for a STORE root — does
    /// NOT reuse [`Self::open`]'s pipeline: creates nothing and takes NO
    /// LOCK. A store's objects are write-once (`put` never modifies or
    /// deletes an existing object, and this store never evicts), so a
    /// lockless read is exactly as safe as the cache's own lockless
    /// object-read path — the only mutator that could race a walk is
    /// `put`, which only ever ADDS a new, previously-absent object.
    /// Bounds the marker read the same way [`Self::open`] now does.
    /// Unlike the cache, the store marker carries no origin line
    /// to exempt — this compares it byte-exactly, whole. Refuses a
    /// symlinked `objects/` before the caller ever walks it (see
    /// [`refuse_symlinked_verify_dir`]) — the verify walk itself lives
    /// in `verify.rs`'s `scan_objects`, which refuses one again on its
    /// own regardless of what this open already checked.
    ///
    /// # Errors
    /// [`StoreError::Incompatible`] when the marker is absent, over the
    /// size bound, not a regular file, not UTF-8, or disagrees with this
    /// build's store version, chunker specification or hash algorithm;
    /// [`StoreError::Io`] for anything else, including a symlinked
    /// `objects/`.
    ///
    /// Every read is relative to `root`, the verify run's anchored root
    /// descriptor; `display_root` only names it in diagnostics.
    pub(crate) fn open_for_verify(root: &File, display_root: &Path) -> Result<(), StoreError> {
        let expected = marker_contents();
        match read_marker_bounded_at(root, display_root)? {
            Some(found) if found == expected => {}
            Some(found) => {
                return Err(StoreError::Incompatible {
                    detail: format!(
                        "{MARKER_MISMATCH}\n--- store\n{found}--- expected\n{expected}"
                    ),
                });
            }
            None => {
                return Err(StoreError::Incompatible {
                    detail: "marker absent (no writer has initialized this store)".to_owned(),
                });
            }
        }
        refuse_symlinked_verify_dir(root, "objects", "verify: stat objects/")
    }

    fn object_path(&self, id: &GrainId) -> PathBuf {
        crate::cache::object_path(&self.root, id)
    }

    fn open_fanout(&self, fanout: &Path, create: bool) -> Result<File, StoreError> {
        let name = fanout.file_name().ok_or_else(|| {
            io_err("classify object fanout")(io::Error::other("missing fanout name"))
        })?;
        let objects = at::search_directory(&self.directory, OsStr::new("objects"))
            .map_err(io_err("open objects/"))?;
        let directory = if create {
            create_structural_dir(&objects, name)
        } else {
            at::search_directory(&objects, name)
        };
        directory.map_err(io_err("classify object fanout"))
    }

    /// Presence check. Existence only — not an integrity claim. Publish
    /// uses it as a pre-flight over the objects it is about to pack, so
    /// a store missing one of them fails BEFORE any upload.
    ///
    /// Only [`ObjectLeaf::Regular`] is `true`. Both other answers are
    /// `false` and that is the fail-closed direction for a pre-flight:
    /// a `false` makes the caller refuse before uploading, while a
    /// `true` on a leaf that is not really an object would send the
    /// publish on. A foreign or unclassifiable leaf is warned about,
    /// because "absent" and "there is something wrong at this name" are
    /// very different operator problems.
    pub(crate) fn has(&self, id: &GrainId) -> bool {
        let path = self.object_path(id);
        let Some((fanout, leaf)) = path.parent().zip(path.file_name()) else {
            crate::observe::OperatorDiagnostic::store_an_object_path_has_no_fanout_parent_reporting().emit_paths(&[crate::observe::PathSlot::Path("path", crate::LogPath::file(&path))]);
            return false;
        };
        let directory = match self.open_fanout(fanout, false) {
            Ok(directory) => directory,
            Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return false;
            }
            Err(error) => {
                crate::observe::OperatorDiagnostic::store_an_object_fanout_is_not_a_real_directory(
                    error.failure_class(),
                )
                .emit_paths(&[crate::observe::PathSlot::Path(
                    "fanout",
                    crate::LogPath::directory(fanout),
                )]);
                return false;
            }
        };
        match classify_object_leaf(&directory, leaf) {
            Ok(ObjectLeaf::Regular) => true,
            Ok(ObjectLeaf::Absent) => false,
            Ok(ObjectLeaf::Foreign) => {
                crate::observe::OperatorDiagnostic::store_an_object_leaf_is_not_a_regular_file()
                    .emit_paths(&[crate::observe::PathSlot::Path(
                        "path",
                        crate::LogPath::file(&path),
                    )]);
                false
            }
            Err(_) => {
                crate::observe::OperatorDiagnostic::store_an_object_leaf_could_not_be_classified_reporting(crate::FailureClass::Io).emit_paths(&[crate::observe::PathSlot::Path("path", crate::LogPath::file(&path))]);
                false
            }
        }
    }

    /// Write an object if absent. Returns true if it was NOVEL, and false if
    /// a regular file is already at its name. That file is not checked; see
    /// [`Self::repair`]. `bytes` must hash to `id`: only a debug assertion
    /// checks that.
    /// Atomic: `O_EXCL` staging in `txn/`, fsync, chmod 0444, rename.
    ///
    /// # Errors
    /// [`StoreError::Io`] for a foreign or unclassifiable leaf, or an I/O failure.
    pub(crate) fn put(&self, id: &GrainId, bytes: &[u8]) -> Result<bool, StoreError> {
        self.put_inner(id, bytes, false)
    }

    /// Restores an absent object or atomically replaces a hash-corrupt regular
    /// file. A valid object stays in place. If an existing leaf exceeds
    /// `META_MAX_BYTES`, repair returns an error and leaves the file in place.
    /// Other read errors propagate.
    pub(crate) fn repair(&self, id: &GrainId, bytes: &[u8]) -> Result<(), StoreError> {
        if GrainId::of(bytes) != *id {
            return Err(StoreError::Corrupt { id: *id });
        }
        self.put_inner(id, bytes, true).map(|_| ())
    }

    /// Writes through a held fanout directory and reports whether it wrote.
    fn put_inner(&self, id: &GrainId, bytes: &[u8], repair: bool) -> Result<bool, StoreError> {
        debug_assert_eq!(GrainId::of(bytes), *id);
        let dest = self.object_path(id);
        let (fanout, leaf) = dest.parent().zip(dest.file_name()).ok_or_else(|| {
            io_err("classify object fanout")(io::Error::other(
                "an object path has no fanout parent",
            ))
        })?;
        let directory = self.open_fanout(fanout, true).inspect_err(|error| {
            crate::observe::OperatorDiagnostic::store_put_the_object_fanout_is_not_a_real(
                error.failure_class(),
            )
            .emit_paths(&[crate::observe::PathSlot::Path(
                "fanout",
                crate::LogPath::directory(fanout),
            )]);
        })?;
        match classify_object_leaf(&directory, leaf).map_err(io_err("classify object leaf"))? {
            ObjectLeaf::Regular if repair => match self.get(id) {
                Ok(_) => return Ok(false),
                Err(StoreError::Corrupt { .. }) => {}
                Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            },
            ObjectLeaf::Regular => return Ok(false),
            ObjectLeaf::Foreign => {
                crate::observe::OperatorDiagnostic::store_put_an_object_leaf_is_not_a_regular()
                    .emit_paths(&[crate::observe::PathSlot::Path(
                        "path",
                        crate::LogPath::file(&dest),
                    )]);
                return Err(io_err("classify object leaf")(io::Error::other(format!(
                    "{} is not a regular file; the store never creates anything else at an object leaf, so it is foreign",
                    dest.display()
                ))));
            }
            ObjectLeaf::Absent => {}
        }
        let txn = at::search_directory(&self.directory, OsStr::new("txn"))
            .map_err(io_err("open txn/"))?;
        atomic_write(&txn, &directory, leaf, bytes)
            .map_err(io_err(format!("atomic write {}", dest.display())))?;
        Ok(true)
    }

    /// Read an object fully, hash-verified (read path = verified).
    ///
    /// # Errors
    /// [`StoreError::Io`] for an I/O failure, [`StoreError::Corrupt`] when
    /// the bytes do not address `id`.
    pub(crate) fn get(&self, id: &GrainId) -> Result<Vec<u8>, StoreError> {
        let path = self.object_path(id);
        let (fanout, leaf) = path.parent().zip(path.file_name()).ok_or_else(|| {
            io_err("classify object fanout")(io::Error::other(
                "an object path has no fanout parent",
            ))
        })?;
        #[cfg(test)]
        crate::fsguard::before_directory_open(fanout);
        let directory = self.open_fanout(fanout, false).inspect_err(|error| {
            if !matches!(error, StoreError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound) {
                crate::observe::OperatorDiagnostic::store_get_the_object_fanout_is_not_a_real(
                    error.failure_class(),
                )
                .emit_paths(&[crate::observe::PathSlot::Path(
                    "fanout", crate::LogPath::directory(fanout),
                )]);
            }
        })?;
        let mut buf = Vec::new();
        let context = format!("read {}", path.display());
        let f = at::regular_read(&directory, leaf, &path).map_err(io_err(&context))?;
        // Bound the bytes ACTUALLY read, not only metadata observed before
        // the read: the leaf can be changed by an unsupported concurrent
        // root writer, and `take(CAP + 1)` remains safe in that case. The
        // extra byte distinguishes exactly-at-cap from oversized.
        f.take(META_MAX_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(io_err(&context))?;
        if buf.len() as u64 > META_MAX_BYTES {
            return Err(io_err(context)(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("object exceeds {META_MAX_BYTES} bytes"),
            )));
        }
        if GrainId::of(&buf) != *id {
            return Err(StoreError::Corrupt { id: *id });
        }
        Ok(buf)
    }
}

/// A non-following lookup distinguishes a foreign leaf from an absent one.
enum ObjectLeaf {
    /// A regular file: the object is present (existence only — this is
    /// not an integrity claim; `get` hash-verifies).
    Regular,
    /// Something is there and it is not a regular file.
    Foreign,
    /// Nothing at the name.
    Absent,
}

fn classify_object_leaf(directory: &File, name: &OsStr) -> io::Result<ObjectLeaf> {
    match at::kind(directory, name) {
        Ok(at::EntryKind::Regular) => Ok(ObjectLeaf::Regular),
        Ok(_) => Ok(ObjectLeaf::Foreign),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ObjectLeaf::Absent),
        Err(e) => Err(e),
    }
}

/// Sweep orphaned staging names in an established store under its writer lock.
/// Directories and entries whose type cannot be determined remain untouched.
fn sweep_established_txn(directory: &File, root: &Path) -> Result<(), StoreError> {
    let txn_dir = root.join("txn");
    let txn = at::directory(directory, OsStr::new("txn")).map_err(|error| {
        if matches!(error.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) {
            crate::observe::OperatorDiagnostic::store_established_open_txn_is_not_a_real_directory(
            )
            .emit_paths(&[crate::observe::PathSlot::Path(
                "path",
                crate::LogPath::directory(&txn_dir),
            )]);
        }
        io_err("open txn/")(error)
    })?;
    let mut swept = 0_u64;
    let mut skipped = 0_u64;
    for name in at::entry_names(&txn).map_err(io_err("read txn/"))? {
        let name = name.map_err(io_err("read txn/ entry"))?;
        if !matches!(at::kind(&txn, &name), Ok(kind) if kind != at::EntryKind::Directory) {
            continue;
        }
        if at::unlink_file(&txn, &name).is_ok() {
            swept = swept.saturating_add(1);
        } else {
            skipped = skipped.saturating_add(1);
            let path = txn_dir.join(name);
            crate::observe::OperatorDiagnostic::store_established_open_an_orphaned_txn_entry_could_not(crate::FailureClass::Io).emit_paths(&[crate::observe::PathSlot::Path("path", crate::LogPath::directory(&path))]);
        }
    }
    if swept > 0 || skipped > 0 {
        crate::observe::OperatorDiagnostic::store_established_open_swept_orphaned_txn_staging_files(swept, skipped).emit();
    }
    Ok(())
}

/// Open a structural directory, creating a single missing component under the held parent.
fn create_structural_dir(parent: &File, name: &OsStr) -> io::Result<File> {
    match at::search_directory(parent, name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mode = nix::sys::stat::Mode::from_bits_truncate(0o755);
            at::make_directory(parent, name, mode)?;
            at::search_directory(parent, name)
        }
        result => result,
    }
}

/// The verify path's own structural-directory guard: refuses a symlink
/// the same way [`create_structural_dir`] does, but never creates
/// anything — a verify open must not repair a missing directory, only
/// classify or refuse it. A non-following `fstatat` of `name` directly
/// under the anchored `root` descriptor, so a symlinked `objects/` is
/// refused with this diagnostic before the walk's own non-following open.
/// Exhaustive on the result and FAIL CLOSED on the unexpected arm —
/// `is_ok_and` would treat a transient error (`EIO`, `EACCES`) as "not a
/// symlink" and let the caller proceed as if the directory were safe.
fn refuse_symlinked_verify_dir(
    root: &File,
    name: &str,
    context: impl Into<String>,
) -> Result<(), StoreError> {
    let context = context.into();
    match fsguard::at::is_symlink(root, std::ffi::OsStr::new(name)) {
        Ok(true) => Err(io_err(context)(io::Error::other(
            "a verify-path structural store directory is a symlink; refusing to walk or write \
             through it",
        ))),
        Ok(false) => Ok(()),
        Err(e) => Err(io_err(context)(e)),
    }
}

/// The io kinds this maps by name, as an IN-CRATE vocabulary.
///
/// `ErrorKind`'s own `Debug` is not a fixed vocabulary: `Uncategorized`
/// is std's unstable catch-all for every errno std has not yet named, it
/// was spelled `Other` before Rust 1.53, and its membership shrinks as
/// std names new kinds. Rendering it directly would make the text
/// toolchain-version-dependent and collapse `EIO`, `ENOSPC` and `EMFILE`
/// into one indistinguishable string — in an artifact that is compared
/// byte-for-byte across processes.
fn io_kind_name(kind: io::ErrorKind) -> &'static str {
    match kind {
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::IsADirectory => "is a directory",
        io::ErrorKind::NotADirectory => "not a directory",
        io::ErrorKind::InvalidData => "invalid data",
        io::ErrorKind::UnexpectedEof => "unexpected eof",
        // Everything else, INCLUDING Uncategorized, renders as one
        // stable word. A caller needing the distinction has the id and
        // the store; the artifact needs stability.
        _ => "io error",
    }
}

/// Map a [`StoreError`] into the pure [`GrainSourceError`].
///
/// Two properties this exists to hold, neither of which
/// `Backend(e.to_string())` would: `Missing` stays REACHABLE (the io
/// kind is what distinguishes an absent object), and no filesystem path
/// reaches the rendering — the mapping reads `source.kind()` and the
/// id, never `context` and never `io::Error`'s own `Display`, whose text
/// is locale-sensitive on glibc.
///
/// Structural damage — a regular file where a fanout DIRECTORY belongs,
/// say — classifies as `Backend`, not `Missing`, even though no object
/// exists at the id. That is deliberate: `Missing` invites a caller to
/// treat the store as merely un-harvested, and a damaged store is not
/// that.
fn grain_source_error(id: &GrainId, e: &StoreError) -> GrainSourceError {
    match e {
        StoreError::Corrupt { id: corrupt } => GrainSourceError::Corrupt(*corrupt),
        StoreError::Io { source, .. } => match source.kind() {
            io::ErrorKind::NotFound => GrainSourceError::Missing(*id),
            kind => GrainSourceError::Backend(format!("{} reading {id}", io_kind_name(kind))),
        },
        // Open errors use fixed descriptions to keep filesystem detail out of artifacts.
        StoreError::MissingStore { .. } => GrainSourceError::Backend("store is missing".to_owned()),
        StoreError::Incompatible { .. } => {
            GrainSourceError::Backend("incompatible store".to_owned())
        }
        StoreError::Locked => GrainSourceError::Backend("store is locked".to_owned()),
    }
}

impl GrainSource for Store {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        Store::get(self, id).map_err(|e| grain_source_error(id, &e))
    }

    fn has(&self, id: &GrainId) -> bool {
        Store::has(self, id)
    }
}

/// Reserve a staging name exclusively, sync its body, then make it
/// read-only before moving it into the held destination directory.
/// If an interrupted move cannot be verified, report the error and clean
/// up only the staging name. The destination may already be published.
#[expect(
    clippy::disallowed_methods,
    reason = "process id namespaces staging files against other processes, with no effect on object identity or on-disk bytes"
)]
fn atomic_write(staging: &File, destination: &File, leaf: &OsStr, bytes: &[u8]) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = format!(
        "{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    atomic_write_named(staging, OsStr::new(&unique), destination, leaf, bytes)
}

/// Does [`atomic_write`] through the staging name the caller chose. An
/// existing file of that name is left alone and fails the write.
fn atomic_write_named(
    staging: &File,
    name: &OsStr,
    destination: &File,
    leaf: &OsStr,
    bytes: &[u8],
) -> io::Result<()> {
    let mut file = at::regular_write(staging, name, Path::new(name), true)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        file.set_permissions(fs::Permissions::from_mode(0o444))?;
        at::rename_file(&file, staging, name, destination, leaf)
    })();
    if result.is_err() {
        let _ = at::unlink_file(staging, name);
    }
    result
}

#[cfg(test)]
std::thread_local! {
    static OPENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many stores this thread has opened.
#[cfg(test)]
pub(crate) fn opens_for_test() -> u64 {
    OPENS.get()
}

#[cfg(test)]
mod tests;
