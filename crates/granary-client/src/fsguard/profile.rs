// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Descriptor custody for local profile records.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, TryLockError};
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{OFlag, openat, renameat};
use nix::sys::stat::{Mode, fchmod, mkdirat};
use nix::unistd::{UnlinkatFlags, fsync, unlinkat};

use super::{at, check_sole_regular, open_directory};
use crate::custody::{refuse_granting_acl_on_fd, refuse_granting_directory_acl_on_fd};
use crate::lock::LockedFile;
use crate::profile_store::{ProfileLocation, ProfileStoreError};

const LOCK: &str = ".import.lock";
const STAGE: &str = ".import.tmp";
const PRIVATE_MODE: Mode = Mode::S_IRUSR.union(Mode::S_IWUSR);
const OPEN_PRIVATE: OFlag = OFlag::O_NOFOLLOW
    .union(OFlag::O_CLOEXEC)
    .union(OFlag::O_NONBLOCK);
// Cap the work of a read even when the record keeps being replaced.
pub(crate) const MAX_REOPENS: usize = 128;

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SaveFault {
    BeforeRename,
    DirectorySync,
}

pub(crate) struct ProfileDirectory {
    directory: File,
    path: PathBuf,
    euid: u32,
    // Derived stores keep the checked base pinned alongside the final directory.
    _base: Option<File>,
}

impl ProfileDirectory {
    pub(crate) fn open(
        location: &ProfileLocation,
        euid: u32,
        create: bool,
    ) -> Result<Option<Self>, ProfileStoreError> {
        let children: &[&str] = match location {
            ProfileLocation::XdgConfig(_) => &["granary", "profiles"],
            ProfileLocation::Home(_) => &[".config", "granary", "profiles"],
            ProfileLocation::Override(_) => &[],
        };
        let path = location.base();
        if !path.is_absolute() {
            return Err(unsafe_location(path, "the profile base must be absolute"));
        }
        let path = at::nofollow_path(path).map_err(|error| unsafe_location(path, &error))?;
        let Some(base) = open_base(location, path, euid, create)? else {
            return Ok(None);
        };
        let mut path = path.to_owned();
        let mut child_directory = None;
        for child in children {
            path.push(child);
            let parent = child_directory.as_ref().unwrap_or(&base);
            let mask = if *child == ".config" { 0o022 } else { 0o077 };
            let Some(child_file) =
                open_child(parent, OsStr::new(child), &path, euid, mask, create)?
            else {
                return Ok(None);
            };
            child_directory = Some(child_file);
        }
        let (directory, base) = match child_directory {
            Some(child) => (child, Some(base)),
            None => (base, None),
        };
        Ok(Some(Self {
            directory,
            path,
            euid,
            _base: base,
        }))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn names(&self) -> Result<Vec<OsString>, ProfileStoreError> {
        at::names(&self.directory).map_err(|error| pre_rename_io(&self.path, error))
    }

    pub(crate) fn read(
        &self,
        leaf: &str,
        limit: usize,
        #[cfg(test)] mut after_open: impl FnMut(),
    ) -> Result<Option<Vec<u8>>, ProfileStoreError> {
        let path = self.path.join(leaf);
        let leaf = OsStr::new(leaf);
        for _ in 0..=MAX_REOPENS {
            let file = match at::regular_read(&self.directory, leaf, &path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(read_open_error(&path, error)),
            };
            #[cfg(test)]
            after_open();
            let meta = file
                .metadata()
                .map_err(|error| pre_rename_io(&path, error))?;
            if meta.nlink() == 0 {
                // Linux rename can drop the overwritten inode's last link
                // before moving the cached dentry. Wait through that window
                // before judging whether the name still reaches this inode.
                #[cfg(target_os = "linux")]
                at::wait_for_rename(&self.directory)
                    .map_err(|error| pre_rename_io(&path, error))?;
                match at::stat(&self.directory, leaf) {
                    Ok(current) => {
                        #[expect(
                            clippy::unnecessary_cast,
                            reason = "stat field widths vary across targets"
                        )]
                        #[cfg_attr(
                            target_vendor = "apple",
                            expect(
                                clippy::cast_sign_loss,
                                reason = "match MetadataExt::dev's sign extension"
                            )
                        )]
                        let identity = (current.st_dev as u64, current.st_ino as u64);
                        if identity != (meta.dev(), meta.ino()) {
                            continue;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(pre_rename_io(&path, error)),
                }
            }
            check_regular(&file, &meta, &path, self.euid)
                .map_err(|error| unsafe_target(&path, &error))?;
            let mut bytes = Vec::new();
            file.take(limit as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| pre_rename_io(&path, error))?;
            return Ok(Some(bytes));
        }
        Err(ProfileStoreError::Conflict { path })
    }

    pub(crate) fn try_lock(&self) -> Result<LockedFile, ProfileStoreError> {
        let path = self.path.join(LOCK);
        let flags = OPEN_PRIVATE | OFlag::O_RDWR;
        let (fd, created) = match at::retrying(|| {
            openat(
                &self.directory,
                LOCK,
                flags | OFlag::O_CREAT | OFlag::O_EXCL,
                PRIVATE_MODE,
            )
        }) {
            Ok(fd) => (fd, true),
            Err(Errno::EEXIST) => (
                at::retrying(|| openat(&self.directory, LOCK, flags, Mode::empty()))
                    .map_err(|error| unsafe_location(&path, &error))?,
                false,
            ),
            Err(error) => return Err(pre_rename_io(&path, error)),
        };
        let file = File::from(fd);
        check_import_file(&file, &path, self.euid)?;
        if created {
            at::retrying(|| fchmod(&file, PRIVATE_MODE))
                .map_err(|error| pre_rename_io(&path, error))?;
        }
        match file.try_lock() {
            Ok(()) => Ok(LockedFile::new(file)),
            Err(TryLockError::WouldBlock) => Err(ProfileStoreError::LockBusy),
            Err(TryLockError::Error(error)) => Err(pre_rename_io(&path, error)),
        }
    }

    /// Publish under the import lock after the caller has revalidated the target.
    pub(crate) fn publish(
        &self,
        leaf: &str,
        bytes: &[u8],
        #[cfg(test)] fault: Option<SaveFault>,
    ) -> Result<(), ProfileStoreError> {
        let stage_path = self.path.join(STAGE);
        let stage_io = |error: io::Error| pre_rename_io(&stage_path, error);
        match at::retrying(|| unlinkat(&self.directory, STAGE, UnlinkatFlags::NoRemoveDir)) {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(error) => return Err(stage_io(error.into())),
        }
        let fd = at::retrying(|| {
            openat(
                &self.directory,
                STAGE,
                OPEN_PRIVATE | OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
                PRIVATE_MODE,
            )
        })
        .map_err(|error| stage_io(error.into()))?;
        let mut file = File::from(fd);
        check_import_file(&file, &stage_path, self.euid)?;
        at::retrying(|| fchmod(&file, PRIVATE_MODE)).map_err(|error| stage_io(error.into()))?;
        file.write_all(bytes).map_err(stage_io)?;
        file.sync_all().map_err(stage_io)?;

        #[cfg(test)]
        if fault == Some(SaveFault::BeforeRename) {
            return Err(stage_io(Errno::EIO.into()));
        }
        let path = self.path.join(leaf);
        at::retrying(|| renameat(&self.directory, STAGE, &self.directory, leaf))
            .map_err(|error| pre_rename_io(&path, error))?;
        #[cfg(test)]
        let sync_result = if fault == Some(SaveFault::DirectorySync) {
            Err(Errno::EIO)
        } else {
            at::retrying(|| fsync(&self.directory))
        };
        #[cfg(not(test))]
        let sync_result = at::retrying(|| fsync(&self.directory));
        sync_result.map_err(|error| ProfileStoreError::PostRenameSync {
            path,
            source: error.into(),
        })
    }
}

fn open_base(
    location: &ProfileLocation,
    path: &Path,
    euid: u32,
    create: bool,
) -> Result<Option<File>, ProfileStoreError> {
    let is_override = matches!(location, ProfileLocation::Override(_));
    if is_override && let (Some(parent_path), Some(leaf)) = (path.parent(), path.file_name()) {
        let parent =
            at::anchor(parent_path, true).map_err(|error| unsafe_location(parent_path, &error))?;
        return open_child(&parent, leaf, path, euid, 0o077, create);
    }
    match open_directory(path) {
        Ok(file) => {
            check_directory(&file, path, euid, if is_override { 0o077 } else { 0o022 })?;
            if create && matches!(location, ProfileLocation::XdgConfig(_)) {
                sync_xdg_parents(&file, path, euid)?;
            }
            Ok(Some(file))
        }
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && matches!(location, ProfileLocation::XdgConfig(_)) =>
        {
            if create {
                create_xdg_base(path, euid).map(Some)
            } else {
                Ok(None)
            }
        }
        Err(error) => Err(unsafe_location(path, &error)),
    }
}

fn open_child(
    parent: &File,
    leaf: &OsStr,
    path: &Path,
    euid: u32,
    mask: u32,
    create: bool,
) -> Result<Option<File>, ProfileStoreError> {
    match at::directory(parent, leaf) {
        Ok(file) => {
            check_directory(&file, path, euid, mask)?;
            if create {
                // Another importer may have made this link visible before
                // syncing it, or stopped before syncing it at all.
                if let Some(sync_dir) = readable_parent(parent, path)? {
                    at::retrying(|| fsync(&sync_dir))
                        .map_err(|error| pre_rename_io(path, error))?;
                }
            }
            Ok(Some(file))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if create {
                create_child(parent, leaf, path, euid, mask).map(Some)
            } else {
                Ok(None)
            }
        }
        Err(error) => Err(unsafe_location(path, &error)),
    }
}

fn create_child(
    parent: &File,
    leaf: &OsStr,
    path: &Path,
    euid: u32,
    mask: u32,
) -> Result<File, ProfileStoreError> {
    // Pin a syncable parent before making a new link visible. This also
    // handles the override's parent, which was initially opened for search.
    let parent =
        at::directory(parent, OsStr::new(".")).map_err(|error| pre_rename_io(path, error))?;
    match at::retrying(|| mkdirat(&parent, leaf, Mode::S_IRWXU)) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(error) => return Err(pre_rename_io(path, error)),
    }
    let file = at::directory(&parent, leaf).map_err(|error| unsafe_location(path, &error))?;
    check_directory(&file, path, euid, mask)?;
    at::retrying(|| fsync(&parent)).map_err(|error| pre_rename_io(path, error))?;
    Ok(file)
}

fn readable_parent(parent: &File, path: &Path) -> Result<Option<File>, ProfileStoreError> {
    match at::directory(parent, OsStr::new(".")) {
        Ok(reader) => Ok(Some(reader)),
        // An existing override can have a search-only parent. Creation
        // requires a readable parent so it can sync the newly made link.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(None),
        Err(error) => Err(pre_rename_io(path, error)),
    }
}

/// Flush the links of an existing XDG suffix that another save could have
/// created. Walk the physical parents of the held descriptor, stopping as
/// soon as a link could not have been made by this store's creation path.
fn sync_xdg_parents(base: &File, path: &Path, euid: u32) -> Result<(), ProfileStoreError> {
    let mut ancestor = None;
    loop {
        let child = ancestor.as_ref().unwrap_or(base);
        let child_meta = child
            .metadata()
            .map_err(|error| pre_rename_io(path, error))?;
        if child_meta.mode() & 0o077 != 0 {
            return Ok(());
        }
        let parent = match at::directory(child, OsStr::new("..")) {
            Ok(parent) => parent,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
            Err(error) => return Err(pre_rename_io(path, error)),
        };
        let meta = parent
            .metadata()
            .map_err(|error| pre_rename_io(path, error))?;
        if check_owner_mode(&meta, euid, 0o022).is_err()
            || (meta.dev(), meta.ino()) == (child_meta.dev(), child_meta.ino())
        {
            return Ok(());
        }
        at::retrying(|| fsync(&parent)).map_err(|error| pre_rename_io(path, error))?;
        ancestor = Some(parent);
    }
}

fn create_xdg_base(base: &Path, euid: u32) -> Result<File, ProfileStoreError> {
    let mut missing = Vec::new();
    let mut path = base;
    let directory = loop {
        let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) else {
            return Err(unsafe_location(
                path,
                "no existing XDG ancestor with a normal suffix",
            ));
        };
        missing.push(leaf);
        path = parent;
        match at::anchor(path, true) {
            Ok(directory) => break directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(unsafe_location(path, &error)),
        }
    };
    let mut directory = at::directory(&directory, OsStr::new("."))
        .map_err(|error| unsafe_location(path, &error))?;
    check_directory(&directory, path, euid, 0o022)?;
    sync_xdg_parents(&directory, path, euid)?;
    let mut path = path.to_owned();
    for leaf in missing.into_iter().rev() {
        path.push(leaf);
        directory = create_child(&directory, leaf, &path, euid, 0o022)?;
    }
    Ok(directory)
}

fn check_directory(
    file: &File,
    path: &Path,
    euid: u32,
    forbidden_mode: u32,
) -> Result<(), ProfileStoreError> {
    let meta = file
        .metadata()
        .map_err(|error| unsafe_location(path, &error))?;
    check_owner_mode(&meta, euid, forbidden_mode).map_err(|error| unsafe_location(path, &error))?;
    refuse_granting_directory_acl_on_fd(file.as_fd(), path, "a profile directory")
        .map_err(|error| unsafe_location(path, &error))
}

fn check_import_file(file: &File, path: &Path, euid: u32) -> Result<(), ProfileStoreError> {
    let meta = file
        .metadata()
        .map_err(|error| pre_rename_io(path, error))?;
    check_regular(file, &meta, path, euid).map_err(|error| unsafe_location(path, &error))
}

fn check_regular(file: &File, meta: &Metadata, path: &Path, euid: u32) -> io::Result<()> {
    check_sole_regular(meta, path, "a profile store file")?;
    check_owner_mode(meta, euid, 0o077)?;
    refuse_granting_acl_on_fd(file.as_fd(), path, "a profile store file").map_err(io::Error::other)
}

fn check_owner_mode(meta: &Metadata, euid: u32, forbidden_mode: u32) -> io::Result<()> {
    if meta.uid() != euid {
        return Err(io::Error::other(format!(
            "entry is owned by uid {}, expected {euid}",
            meta.uid()
        )));
    }
    let mode = meta.mode() & 0o777;
    if mode & forbidden_mode != 0 {
        return Err(io::Error::other(format!(
            "permissions {mode:03o} grant unsafe access to group or other"
        )));
    }
    Ok(())
}

fn unsafe_location(path: &Path, reason: &(impl ToString + ?Sized)) -> ProfileStoreError {
    ProfileStoreError::UnsafeLocation {
        path: path.to_owned(),
        reason: reason.to_string(),
    }
}

fn read_open_error(path: &Path, error: io::Error) -> ProfileStoreError {
    // Operational failures do not show that the profile needs quarantine.
    match error.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE | libc::EIO | libc::ESTALE) => pre_rename_io(path, error),
        _ => unsafe_target(path, &error),
    }
}

fn unsafe_target(path: &Path, reason: &(impl ToString + ?Sized)) -> ProfileStoreError {
    ProfileStoreError::UnsafeTarget {
        path: path.to_owned(),
        reason: reason.to_string(),
    }
}

fn pre_rename_io(path: &Path, source: impl Into<io::Error>) -> ProfileStoreError {
    ProfileStoreError::PreRenameIo {
        path: path.to_owned(),
        source: source.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_open_reports_operational_errors_as_io() {
        let path = Path::new("/profiles/example.card");
        for errno in [libc::EMFILE, libc::ENFILE, libc::EIO, libc::ESTALE] {
            let error = read_open_error(path, io::Error::from_raw_os_error(errno));
            match error {
                ProfileStoreError::PreRenameIo {
                    path: reported,
                    source,
                } => {
                    assert_eq!(reported, path);
                    assert_eq!(source.raw_os_error(), Some(errno));
                }
                other => panic!("expected I/O failure for errno {errno}, got {other:?}"),
            }
        }
    }

    #[test]
    fn profile_open_preserves_unsafe_target_errors() {
        let path = Path::new("/profiles/example.card");
        let error = read_open_error(
            path,
            io::Error::new(io::ErrorKind::InvalidData, "not a regular file"),
        );
        assert!(matches!(
            error,
            ProfileStoreError::UnsafeTarget { path: reported, .. } if reported == path
        ));
    }
}
