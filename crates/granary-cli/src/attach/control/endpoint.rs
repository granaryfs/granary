// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Protected Linux rendezvous directories and lifetime socket ownership.

use granary_client::{open_directory, open_regular_read};
use granary_core::hash::GrainId;
use std::{
    fs::{self, File},
    io,
    os::{
        fd::AsRawFd as _,
        unix::{
            ffi::OsStrExt as _,
            fs::{
                DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
                PermissionsExt as _,
            },
            net::UnixListener,
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};

fn refused(what: &'static str) -> io::Error {
    io::Error::other(what)
}

/// The runtime directory for the unmount controls.
const UMOUNT: &str = "granary-umount";
/// The runtime directory for the lock of `gran prepare-mount`.
const PREPARE: &str = "granary-prepare";

/// The runtime directory with the control files of this user.
pub(in crate::attach) fn directory_name(owner: u32) -> PathBuf {
    Path::new("/run").join(below_run(owner, UMOUNT))
}
fn below_run(owner: u32, name: &str) -> PathBuf {
    if owner == 0 {
        PathBuf::from(name)
    } else {
        PathBuf::from(format!("user/{owner}/{name}"))
    }
}
fn socket_stem(namespace: (u64, u64), target: &Path) -> String {
    let mut bytes = b"granary-umount-path-v1\0".to_vec();
    bytes.extend_from_slice(&namespace.0.to_be_bytes());
    bytes.extend_from_slice(&namespace.1.to_be_bytes());
    bytes.extend_from_slice(target.as_os_str().as_bytes());
    GrainId::of(&bytes).digest_hex()
}
pub(super) fn socket_name(namespace: (u64, u64), target: &Path) -> String {
    format!("{}.sock", socket_stem(namespace, target))
}
pub(super) fn support_socket_name(namespace: (u64, u64), target: &Path) -> String {
    let stem = socket_stem(namespace, target)
        .chars()
        .take(56)
        .collect::<String>();
    format!("{stem}.support.sock")
}
/// A path to the relative `name` in `dir`, valid only while `dir` is open.
pub(in crate::attach) fn alias(dir: &File, name: impl AsRef<Path>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name)
}
fn pathname(path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= 108 || bytes.contains(&0) {
        return Err(refused(
            "refusing: control socket pathname exceeds Linux limit or contains NUL",
        ));
    }
    Ok(())
}
fn ancestor(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_dir() || granary_client::check_owner_mode(&meta, 0, 0o022).is_err() {
        return Err(refused(
            "refusing: insecure root-owned control runtime ancestor",
        ));
    }
    Ok(())
}
fn private(file: &File, owner: u32) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o7777 != 0o700 {
        return Err(refused(
            "refusing: control runtime directory requires its owner and mode 0700",
        ));
    }
    Ok(())
}

/// Whether an opened file is regular, has one link, belongs to `owner` and has mode 0600.
fn is_private_file(file: &File, owner: u32) -> io::Result<bool> {
    let meta = file.metadata()?;
    Ok(meta.is_file() && meta.nlink() == 1 && meta.uid() == owner && meta.mode() & 0o7777 == 0o600)
}

const LOCK_REFUSAL: &str =
    "refusing: control lock requires a sole regular owner-owned mode 0600 file";

fn claim_lock(lock: File, owner: u32) -> io::Result<File> {
    if !is_private_file(&lock, owner)? {
        return Err(refused(LOCK_REFUSAL));
    }
    lock.try_lock()
        .map_err(|_| refused("refusing: control endpoint is locked by another daemon"))?;
    Ok(lock)
}

#[expect(
    clippy::disallowed_methods,
    reason = "open a runtime lock intact with nofollow/nonblocking and mode 0600 on creation; claim_lock and lock_preparation verify the opened descriptor before exclusive acquisition, with no truncation or permission repair"
)]
fn open_lock_file(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn open_lock(path: &Path, owner: u32) -> io::Result<File> {
    claim_lock(open_lock_file(path)?, owner)
}

/// Waits for the lock of an open file. `None` if it is still held after `timeout`.
fn wait_for_lock(lock: File, timeout: Duration) -> io::Result<Option<File>> {
    let (locked, wait) = std::sync::mpsc::channel();
    // `File::lock` has no timeout. After one, the thread drops the lock as
    // soon as it gets it, or ends with this process.
    std::thread::Builder::new()
        .name("granary-mount-lock".into())
        .spawn(move || {
            let _ = locked.send(lock.lock().map(|()| lock));
        })?;
    wait.recv_timeout(timeout).ok().transpose()
}

/// Takes the lock under which `owner` creates the directories of volumes that
/// are mounted at boot. `None` if it is still held after `timeout`.
///
/// The lock file is never removed, so all callers lock the same one.
pub(in crate::attach) fn lock_preparation(
    run: &Path,
    owner: u32,
    timeout: Duration,
) -> io::Result<Option<File>> {
    let directory = Directory::open_named(run, owner, PREPARE, true)?;
    let lock = open_lock_file(&alias(&directory.fd, "lock"))?;
    if !is_private_file(&lock, owner)? {
        return Err(refused(LOCK_REFUSAL));
    }
    wait_for_lock(lock, timeout)
}

/// Opens an existing file that is private to `owner`, or refuses it with
/// `refusal`. That also stands in for the text of [`open_regular_read`], which
/// names the path through `/proc/self/fd`.
fn open_private(path: &Path, owner: u32, refusal: &'static str) -> io::Result<File> {
    match open_regular_read(path) {
        Ok(file) if is_private_file(&file, owner)? => Ok(file),
        Err(error) if error.kind() != io::ErrorKind::InvalidData => Err(error),
        Ok(_) | Err(_) => Err(refused(refusal)),
    }
}

pub(super) struct Directory {
    fd: File,
    original: PathBuf,
    owner: u32,
}
impl Directory {
    pub(super) fn open(owner: u32, create: bool) -> io::Result<Self> {
        Self::open_under(Path::new("/run"), owner, create)
    }
    pub(super) fn open_under(run_path: &Path, owner: u32, create: bool) -> io::Result<Self> {
        Self::open_named(run_path, owner, UMOUNT, create)
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "create only the private child through its pinned checked parent, atomically at 0700; never repair existing permissions"
    )]
    fn open_named(run_path: &Path, owner: u32, name: &str, create: bool) -> io::Result<Self> {
        let run = open_directory(run_path)?;
        ancestor(&run)?;
        let parent = if owner == 0 {
            run
        } else {
            let users = open_directory(&alias(&run, "user"))?;
            ancestor(&users)?;
            let user = open_directory(&alias(&users, owner.to_string()))?;
            private(&user, owner)?;
            user
        };
        let child = alias(&parent, name);
        if create {
            match fs::DirBuilder::new().mode(0o700).create(&child) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
        let fd = open_directory(&child)?;
        private(&fd, owner)?;
        let directory = Self {
            fd,
            original: run_path.join(below_run(owner, name)),
            owner,
        };
        directory.recheck()?;
        Ok(directory)
    }
    fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            fd: self.fd.try_clone()?,
            original: self.original.clone(),
            owner: self.owner,
        })
    }
    fn recheck(&self) -> io::Result<()> {
        let current = open_directory(&self.original)?;
        private(&current, self.owner)?;
        private(&self.fd, self.owner)?;
        let actual = current.metadata()?;
        let pinned = self.fd.metadata()?;
        if (actual.dev(), actual.ino()) != (pinned.dev(), pinned.ino()) {
            return Err(refused(
                "refusing: control runtime directory binding changed",
            ));
        }
        Ok(())
    }
    pub(super) fn connect_path(
        &self,
        name: &str,
        owner: u32,
    ) -> io::Result<(PathBuf, fs::Metadata)> {
        self.recheck()?;
        let path = alias(&self.fd, name);
        pathname(&self.original.join(name))?;
        pathname(&path)?;
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_socket() || meta.uid() != owner || meta.mode() & 0o7777 != 0o600 {
            return Err(refused(
                "refusing: control endpoint requires an owner-owned mode 0600 socket",
            ));
        }
        Ok((path, meta))
    }
    pub(super) fn recheck_socket(&self, name: &str, before: &fs::Metadata) -> io::Result<()> {
        self.recheck()?;
        let after = fs::symlink_metadata(alias(&self.fd, name))?;
        if !after.file_type().is_socket()
            || after.uid() != self.owner
            || after.mode() & 0o7777 != 0o600
        {
            return Err(refused(
                "refusing: control endpoint requires an owner-owned mode 0600 socket",
            ));
        }
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(refused("refusing: control socket inode changed"));
        }
        Ok(())
    }
    pub(super) fn connection_absent(
        &self,
        name: &str,
        before: &fs::Metadata,
        error: &io::Error,
    ) -> bool {
        if !matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        ) {
            return false;
        }
        match self.recheck() {
            Err(check) => {
                error.kind() == io::ErrorKind::NotFound && check.kind() == io::ErrorKind::NotFound
            }
            Ok(()) if error.kind() == io::ErrorKind::NotFound => {
                fs::symlink_metadata(alias(&self.fd, name))
                    .is_err_and(|check| check.kind() == io::ErrorKind::NotFound)
            }
            Ok(()) => self.recheck_socket(name, before).is_ok(),
        }
    }
}

pub(super) struct Endpoint {
    directory: Directory,
    name: String,
    inode: (u64, u64),
    listener: Option<UnixListener>,
    // Dropped last, after the socket file is gone. A listener that was taken can
    // still be open then.
    lock: File,
}
impl Endpoint {
    pub(super) fn bind(owner: u32, namespace: (u64, u64), target: &Path) -> io::Result<Self> {
        Self::bind_in(Directory::open(owner, true)?, owner, namespace, target)
    }
    pub(super) fn bind_support(
        owner: u32,
        namespace: (u64, u64),
        target: &Path,
    ) -> io::Result<Self> {
        Self::bind_named(Directory::open(owner, true)?, owner, || {
            support_socket_name(namespace, target)
        })
    }
    pub(super) fn bind_in(
        directory: Directory,
        owner: u32,
        namespace: (u64, u64),
        target: &Path,
    ) -> io::Result<Self> {
        Self::bind_named(directory, owner, || socket_name(namespace, target))
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "nontruncating nofollow/nonblocking lock open; descriptor owner/type/mode/link checks precede exclusive try_lock, stale socket removal and bind beneath the pinned private directory"
    )]
    fn bind_named(
        directory: Directory,
        owner: u32,
        name: impl FnOnce() -> String,
    ) -> io::Result<Self> {
        private(&directory.fd, owner)?;
        let name = name();
        let lock_name = name.replace(".sock", ".lock");
        let lock = open_lock(&alias(&directory.fd, lock_name), owner)?;
        directory.recheck()?;
        let path = alias(&directory.fd, &name);
        pathname(&directory.original.join(&name))?;
        pathname(&path)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() && meta.uid() == owner => {
                fs::remove_file(&path)?;
            }
            Ok(_) => {
                return Err(refused(
                    "refusing: stale endpoint is not a same-owner socket",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        let meta = fs::symlink_metadata(&path)?;
        let mut endpoint = Self {
            directory,
            name,
            inode: (meta.dev(), meta.ino()),
            listener: Some(listener),
            lock,
        };
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        endpoint.directory.connect_path(&endpoint.name, owner)?;
        endpoint.directory.recheck_socket(&endpoint.name, &meta)?;
        if let Some(listener) = &mut endpoint.listener {
            listener.set_nonblocking(true)?;
        }
        Ok(endpoint)
    }
    pub(super) fn take_listener(&mut self) -> io::Result<UnixListener> {
        self.listener
            .take()
            .ok_or_else(|| refused("control listener already taken"))
    }
    /// The daemon's own hold on the lock, with the record file in the same
    /// pinned directory.
    pub(super) fn custody(&self) -> io::Result<MountCustody> {
        Ok(MountCustody {
            record: MountRecordFile {
                directory: self.directory.try_clone()?,
                stem: self.name.trim_end_matches(".sock").to_owned(),
            },
            alive: None,
            // One lock with two holders: it is free when both are dropped. The
            // endpoint is dropped before the daemon's result goes out.
            _lock: self.lock.try_clone()?,
        })
    }
}
impl Drop for Endpoint {
    #[expect(
        clippy::disallowed_methods,
        reason = "unlink only the socket inode remembered beneath the pinned directory, under the held lifetime lock, after closing a listener that was not taken; never touch a replacement directory"
    )]
    fn drop(&mut self) {
        drop(self.listener.take());
        let path = alias(&self.directory.fd, &self.name);
        if fs::symlink_metadata(&path).is_ok_and(|meta| {
            meta.file_type().is_socket() && (meta.dev(), meta.ino()) == self.inode
        }) {
            let _ = fs::remove_file(path);
        }
    }
}

/// What a daemon keeps from before its mount as long as that can be served.
///
/// The control thread drops its [`Endpoint`] when it fails, and the mount goes
/// on. So the lock needs a holder of its own: once it is free, `gran umount`
/// takes the mount for a dead one.
pub(in crate::attach) struct MountCustody {
    pub record: MountRecordFile,
    /// The locked record, once it is written.
    pub alive: Option<File>,
    _lock: File,
}

/// The file that says which mount at one path belongs to its serving process.
///
/// It lies beside the control socket and its lock. The process that holds the
/// lock is the only one that writes or removes it. The directory stays pinned,
/// so writing never walks a path that the new mount may cover.
pub(in crate::attach) struct MountRecordFile {
    directory: Directory,
    stem: String,
}
/// What a record says about one mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::attach) enum RecordState {
    /// There is none.
    Missing,
    /// Another version of `gran` wrote it.
    OtherForm,
    /// It describes a mount that was here before.
    OtherMount,
    /// The serving process still runs.
    Running {
        /// Its control socket is there. This does not say that it answers.
        has_socket: bool,
    },
    /// The serving process has ended.
    Ended,
}

impl MountRecordFile {
    /// Opens the runtime directory of `owner`, which must exist, for the mount at `target`.
    pub(in crate::attach) fn open_for(
        owner: u32,
        namespace: (u64, u64),
        target: &Path,
    ) -> io::Result<Self> {
        Ok(Self {
            directory: Directory::open(owner, false)?,
            stem: socket_stem(namespace, target),
        })
    }
    fn path(&self, suffix: &str) -> PathBuf {
        alias(&self.directory.fd, format!("{}.{suffix}", self.stem))
    }
    /// Replaces the record. It appears complete or not at all.
    ///
    /// The returned file holds an exclusive lock on the new record. Its holder
    /// keeps it as long as it can serve the mount, because `gran status` takes
    /// a free lock for the end of the process. The lock belongs to the open
    /// file, and the standard library opens it so that no program which this
    /// process starts inherits it.
    #[expect(
        clippy::disallowed_methods,
        reason = "writes a new nofollow mode 0600 file beneath the pinned private directory, under the lifetime lock that MountCustody holds, and renames it over the record of an earlier mount"
    )]
    pub(in crate::attach) fn write(&self, record: &[u8]) -> io::Result<File> {
        use io::Write as _;
        let staged = self.path("mount.new");
        // One left by a process that was killed here.
        match fs::remove_file(&staged) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => (),
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(record)?;
        // Before anyone can find it.
        file.try_lock()?;
        fs::rename(&staged, self.path("mount"))?;
        Ok(file)
    }
    /// Removes the record of a mount that is gone.
    #[expect(
        clippy::disallowed_methods,
        reason = "unlinks only this target's record beneath the pinned private directory, under its lock"
    )]
    pub(in crate::attach) fn remove(&self) -> io::Result<()> {
        fs::remove_file(self.path("mount"))
    }
    /// Whether the record holds exactly these bytes.
    ///
    /// # Errors
    /// Fails if the record is missing, is not a file that is private to its
    /// owner, or cannot be read.
    pub(in crate::attach) fn holds(&self, record: &[u8]) -> io::Result<bool> {
        Ok(self.read(record.len())?.1 == record)
    }
    /// The open record and its first bytes, one more than `length`.
    fn read(&self, length: usize) -> io::Result<(File, Vec<u8>)> {
        use io::Read as _;
        let file = open_private(
            &self.path("mount"),
            self.directory.owner,
            "the record of the mount is not a sole regular owner-owned mode 0600 file",
        )?;
        let mut saved = Vec::new();
        let limit = u64::try_from(length).unwrap_or(u64::MAX);
        (&file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut saved)?;
        Ok((file, saved))
    }
    /// What the record says about the mount that `record` describes.
    ///
    /// It takes a shared lock for a moment and never waits. Several commands can
    /// hold it at once, and nobody else needs it: `gran mount` locks a new file,
    /// and `gran umount` uses the lock of the path.
    ///
    /// # Errors
    /// Fails if the record is not a file that is private to its owner, or cannot
    /// be read or locked.
    pub(in crate::attach) fn state(&self, record: &[u8]) -> io::Result<RecordState> {
        let (file, saved) = match self.read(record.len()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(RecordState::Missing);
            }
            read => read?,
        };
        if saved != record {
            let form = |text: &[u8]| text.split(|&byte| byte == b'\n').next().map(<[u8]>::to_vec);
            return Ok(if form(&saved) == form(record) {
                RecordState::OtherMount
            } else {
                RecordState::OtherForm
            });
        }
        match file.try_lock_shared() {
            Ok(()) => Ok(RecordState::Ended),
            Err(fs::TryLockError::WouldBlock) => Ok(RecordState::Running {
                has_socket: match fs::symlink_metadata(self.path("sock")) {
                    Ok(meta) => meta.file_type().is_socket(),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                    Err(error) => return Err(error),
                },
            }),
            Err(fs::TryLockError::Error(error)) => Err(error),
        }
    }
    /// Takes the lock that the serving process holds as long as the mount can be
    /// served. `None` if it is still held after `timeout`.
    pub(in crate::attach) fn lock_within(&self, timeout: Duration) -> io::Result<Option<File>> {
        let lock = open_private(&self.path("lock"), self.directory.owner, LOCK_REFUSAL)?;
        wait_for_lock(lock, timeout)
    }
}

#[cfg(test)]
mod tests;
