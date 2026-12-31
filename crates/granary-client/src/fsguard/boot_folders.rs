// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The mountpoint and cache of a configured volume that is mounted at boot.
//!
//! Every directory below a base is opened under its held parent without
//! following a symbolic link, and all checks run on that descriptor. A
//! directory that exists is checked and never repaired.
//!
//! The mounts and caches are later used by their paths. That is safe because
//! every directory from the root to a base belongs to the owner, who is root in
//! a real system, and nobody else can write to it. So no other user can put
//! something else at any part of a path, and a symbolic link on the way to a
//! base was made by the owner.

use std::ffi::{CString, OsStr, OsString};
use std::fmt;
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use nix::errno::Errno;
use nix::sys::stat::{Mode, fchmod, umask};
use nix::unistd::{UnlinkatFlags, unlinkat};

use super::at;
use super::{check_owner, check_owner_mode};
use crate::ConfiguredVolume;

pub(crate) mod access;

/// As many as the kernel follows in one path.
const MAX_LINKS: usize = 40;

/// Give only this user access to every file and directory that this process
/// creates from now on, as `UMask=0077` does in a systemd unit.
pub fn use_private_umask() {
    umask(Mode::S_IRWXG | Mode::S_IRWXO);
}

/// The two base directories for volumes that are mounted at boot.
#[derive(Debug, Clone)]
pub struct BootFolders {
    root: PathBuf,
    mounts: PathBuf,
    caches: PathBuf,
    owner: u32,
}

/// A directory of a volume that is missing, unsafe or unreadable.
#[derive(Debug)]
pub enum BootFolderError {
    /// A base directory does not exist. It is never created here, because its
    /// filesystem may be missing.
    MissingBase {
        /// The path of the directory.
        path: PathBuf,
    },
    /// A directory below a base directory does not exist.
    Missing {
        /// The path of the directory.
        path: PathBuf,
        /// The volume that needs it.
        volume: ConfiguredVolume,
    },
    /// An entry that must not be used.
    Unsafe {
        /// The path of the entry.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// An operation on the entry failed.
    Io {
        /// The path of the entry.
        path: PathBuf,
        /// The failure.
        source: io::Error,
    },
}

impl fmt::Display for BootFolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingBase { path } => write!(
                f,
                "{path} is missing. If its filesystem is mounted, create it with sudo mkdir -m \
                 755 {path}",
                path = path.display()
            ),
            Self::Missing { path, volume } => write!(
                f,
                "{} is missing. Run `gran prepare-mount {volume}`",
                path.display()
            ),
            Self::Unsafe { path, reason } => write!(f, "{}: {reason}", path.display()),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for BootFolderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::MissingBase { .. } | Self::Missing { .. } | Self::Unsafe { .. } => None,
        }
    }
}

/// What an existing directory may allow, and the mode of a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// On the way to a mountpoint: every user goes through it, only root writes.
    MountParent,
    /// On the way to a cache: only root writes.
    CacheParent,
    /// Only root has access, and there are no entries.
    Mountpoint,
    /// Only root writes. The caller applies the manual emptiness policy.
    ManualMountpoint,
    /// Only root has access.
    Cache,
}

impl Rule {
    const fn new_mode(self) -> Mode {
        match self {
            Self::MountParent | Self::CacheParent => Mode::from_bits_truncate(0o755),
            Self::Mountpoint | Self::ManualMountpoint => Mode::from_bits_truncate(0o500),
            Self::Cache => Mode::from_bits_truncate(0o700),
        }
    }
}

/// A point at which the tests stop or change the directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The directory is open and not checked yet.
    Opened,
    /// The directory exists under its temporary name.
    Created,
    /// The temporary directory has no ACL any more.
    AclsRemoved,
    /// The temporary directory has its final mode.
    ModeSet,
    /// The directory has its final name.
    Renamed,
}

type OnStep<'a> = dyn FnMut(Step, &Path) -> io::Result<()> + 'a;

/// What to do with a directory that does not exist.
enum Missing<'a, 'b> {
    /// Check what exists, up to here.
    Stop,
    Create(&'a mut OnStep<'b>),
    /// The volume is for the message.
    Refuse(&'a ConfiguredVolume),
}

struct Folder {
    file: File,
    path: PathBuf,
}

impl BootFolders {
    /// `owner` is the user who must own every directory. The base directories
    /// `mounts` and `caches` are absolute paths below `root`, which is `/` in a
    /// real system. Every directory from `root` to a base is checked.
    #[must_use]
    pub fn new(root: PathBuf, mounts: PathBuf, caches: PathBuf, owner: u32) -> Self {
        Self {
            root,
            mounts,
            caches,
            owner,
        }
    }

    /// Check all directories of `volume` and create the missing ones below the
    /// base directories. Nothing is created if one that exists is refused. If a
    /// creation fails later, the directories that were finished before it stay,
    /// and the next call goes on from there.
    ///
    /// The caller must hold a lock that keeps every other caller out.
    ///
    /// # Errors
    /// The first directory that is refused or cannot be created.
    pub fn prepare(&self, volume: &ConfiguredVolume) -> Result<(), BootFolderError> {
        self.prepare_with(volume, &mut |_, _| Ok(()))
    }

    fn prepare_with(
        &self,
        volume: &ConfiguredVolume,
        on_step: &mut OnStep<'_>,
    ) -> Result<(), BootFolderError> {
        self.visit(volume, &mut Missing::Stop)?;
        self.visit(volume, &mut Missing::Create(on_step))
    }

    /// Check all directories of `volume` as [`Self::prepare`] does, and create
    /// nothing.
    ///
    /// # Errors
    /// The first directory that is missing or refused.
    pub fn check(&self, volume: &ConfiguredVolume) -> Result<(), BootFolderError> {
        self.visit(volume, &mut Missing::Refuse(volume))
    }

    /// Check only the cache of `volume` and the directories above it, as
    /// [`Self::check`] does.
    ///
    /// # Errors
    /// The first of these directories that is missing or refused.
    pub fn check_cache(&self, volume: &ConfiguredVolume) -> Result<(), BootFolderError> {
        self.visit_cache(volume, &mut Missing::Refuse(volume))
    }

    /// Checks the mountpoint path for manual startup. Returns `false` if the
    /// organization or volume directory is missing.
    ///
    /// # Errors
    /// The base is missing or a directory cannot be safely opened or checked.
    pub fn check_mountpoint(&self, volume: &ConfiguredVolume) -> Result<bool, BootFolderError> {
        self.visit_mountpoint(volume, Rule::ManualMountpoint, &mut Missing::Stop)
    }

    /// Creates the missing directories for a manual mount. The caller holds the
    /// preparation lock and checks whether an existing mountpoint must be empty.
    ///
    /// # Errors
    /// The first directory that is refused or cannot be created.
    pub fn prepare_mountpoint(&self, volume: &ConfiguredVolume) -> Result<(), BootFolderError> {
        self.visit_mountpoint(
            volume,
            Rule::ManualMountpoint,
            &mut Missing::Create(&mut |_, _| Ok(())),
        )
        .map(drop)
    }

    /// Visits the mountpoint and then the cache.
    fn visit(
        &self,
        volume: &ConfiguredVolume,
        missing: &mut Missing<'_, '_>,
    ) -> Result<(), BootFolderError> {
        self.visit_mountpoint(volume, Rule::Mountpoint, missing)?;
        self.visit_cache(volume, missing)
    }

    /// Visits only the mountpoint path, using the supplied admission rule for the leaf.
    fn visit_mountpoint(
        &self,
        volume: &ConfiguredVolume,
        leaf: Rule,
        missing: &mut Missing<'_, '_>,
    ) -> Result<bool, BootFolderError> {
        self.visit_below(&self.mounts, volume, [Rule::MountParent, leaf], missing)
    }

    /// Visits only the cache path.
    fn visit_cache(
        &self,
        volume: &ConfiguredVolume,
        missing: &mut Missing<'_, '_>,
    ) -> Result<(), BootFolderError> {
        let rules = [Rule::CacheParent, Rule::Cache];
        self.visit_below(&self.caches, volume, rules, missing)
            .map(drop)
    }

    /// Visits the organization and volume directories. Returns `false` if a read-only walk stops at a missing directory.
    fn visit_below(
        &self,
        base: &Path,
        volume: &ConfiguredVolume,
        [parent, leaf]: [Rule; 2],
        missing: &mut Missing<'_, '_>,
    ) -> Result<bool, BootFolderError> {
        let mut folder = self.base(base, parent)?;
        for (name, rule) in [
            (volume.organization().as_str(), parent),
            (volume.volume().as_str(), leaf),
        ] {
            match self.child(&folder, OsStr::new(name), rule, missing)? {
                Some(child) => folder = child,
                None => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Check each directory from the configured root through the base. None of them
    /// is ever created.
    fn base(&self, path: &Path, rule: Rule) -> Result<Folder, BootFolderError> {
        let failed = |error: io::Error| {
            if error.kind() == io::ErrorKind::NotFound {
                BootFolderError::MissingBase {
                    path: path.to_owned(),
                }
            } else {
                open_error(path, error)
            }
        };
        let (parent, name) = path
            .strip_prefix(&self.root)
            .ok()
            .and_then(|path| path.parent().zip(path.file_name()))
            .ok_or_else(|| failed(io::ErrorKind::InvalidInput.into()))?;
        let parent = self.way_to(parent, &failed)?;
        let file = at::directory(&parent, name).map_err(failed)?;
        self.checked(file, path.to_owned(), rule)
    }

    /// Open the directory at `path` below the root. Every directory on the way
    /// must belong to the owner, and nobody else may write to it. A symbolic
    /// link is followed one step at a time, so that this holds for each
    /// directory that its target goes through.
    fn way_to(
        &self,
        path: &Path,
        failed: &dyn Fn(io::Error) -> BootFolderError,
    ) -> Result<File, BootFolderError> {
        let check = |file: File, path: PathBuf| {
            self.check_owner_mode_of(&metadata_of(&file, &path)?, &path, 0o022)?;
            Ok(Folder { file, path })
        };
        let root = at::anchor(&self.root, true).map_err(failed)?;
        let mut way = vec![check(root, self.root.clone())?];
        let mut links = 0;
        let mut rest = path.to_owned();
        loop {
            let mut parts = rest.components();
            let Some(part) = parts.next() else { break };
            let mut next = parts.as_path().to_owned();
            let Some(folder) = way.last() else { break };
            match part {
                Component::Normal(name) => match at::search_directory(&folder.file, name) {
                    Ok(file) => {
                        let path = folder.path.join(name);
                        way.push(check(file, path)?);
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Err(failed(error));
                    }
                    Err(error) => {
                        let path = folder.path.join(name);
                        if !matches!(at::is_symlink(&folder.file, name), Ok(true)) {
                            return Err(open_error(&path, error));
                        }
                        links += 1;
                        if links > MAX_LINKS {
                            let error = io::Error::from_raw_os_error(libc::ELOOP);
                            return Err(io_error(&path, error));
                        }
                        let target = at::read_link(&folder.file, name).map_err(failed)?;
                        next = Path::new(&target).join(next);
                    }
                },
                Component::ParentDir if way.len() > 1 => drop(way.pop()),
                Component::RootDir => way.truncate(1),
                Component::ParentDir | Component::CurDir | Component::Prefix(_) => {}
            }
            rest = next;
        }
        way.pop()
            .map(|folder| folder.file)
            .ok_or_else(|| failed(io::ErrorKind::NotFound.into()))
    }

    /// Open and check the directory `name` below `parent`. If it does not exist,
    /// `missing` decides, and `None` means that the look ends there.
    fn child(
        &self,
        parent: &Folder,
        name: &OsStr,
        rule: Rule,
        missing: &mut Missing<'_, '_>,
    ) -> Result<Option<Folder>, BootFolderError> {
        let path = parent.path.join(name);
        match at::directory(&parent.file, name) {
            Ok(file) => {
                if let Missing::Create(on_step) = missing {
                    on_step(Step::Opened, &path).map_err(|error| io_error(&path, error))?;
                }
                self.checked(file, path, rule).map(Some)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => match missing {
                Missing::Stop => Ok(None),
                Missing::Create(on_step) => {
                    self.create(parent, name, path, rule, on_step).map(Some)
                }
                Missing::Refuse(volume) => Err(BootFolderError::Missing {
                    path,
                    volume: (*volume).clone(),
                }),
            },
            Err(error) => Err(open_error(&path, error)),
        }
    }

    /// Create `name` so that a stop at any point leaves either nothing, a
    /// temporary directory or the finished one.
    fn create(
        &self,
        parent: &Folder,
        name: &OsStr,
        path: PathBuf,
        rule: Rule,
        on_step: &mut OnStep<'_>,
    ) -> Result<Folder, BootFolderError> {
        // No organization or volume can start with a dot.
        let mut temporary = OsString::from(".");
        temporary.push(name);
        temporary.push(".new");
        let temporary_path = parent.path.join(&temporary);
        self.remove_leftover(parent, &temporary, &temporary_path)?;

        let failed = |error| io_error(&temporary_path, error);
        let file = at::create_private_directory(&parent.file, &temporary).map_err(failed)?;
        on_step(Step::Created, &temporary_path).map_err(failed)?;
        access::remove_acls(&file).map_err(failed)?;
        on_step(Step::AclsRemoved, &temporary_path).map_err(failed)?;
        fchmod(&file, rule.new_mode()).map_err(|error| failed(error.into()))?;
        on_step(Step::ModeSet, &temporary_path).map_err(failed)?;
        let new_rule = if rule == Rule::ManualMountpoint {
            Rule::Mountpoint
        } else {
            rule
        };
        let folder = self.checked(file, temporary_path.clone(), new_rule)?;
        let renamed = rename_new(&folder.file, &parent.file, &temporary, name)
            .map_err(|error| io_error(&path, error))?;
        if !renamed {
            // A directory can be installed by a caller that does not take the lock.
            self.remove_leftover(parent, &temporary, &temporary_path)?;
            let file =
                at::directory(&parent.file, name).map_err(|error| open_error(&path, error))?;
            return self.checked(file, path, rule);
        }
        on_step(Step::Renamed, &path).map_err(|error| io_error(&path, error))?;
        Ok(Folder { path, ..folder })
    }

    /// Remove an empty temporary directory of the owner, which a stopped
    /// [`Self::create`] left. Refuse everything else at that name.
    ///
    /// It is not opened, because an access list from its parent can deny that
    /// even to its owner.
    fn remove_leftover(
        &self,
        parent: &Folder,
        name: &OsStr,
        path: &Path,
    ) -> Result<(), BootFolderError> {
        let stat = match at::stat(&parent.file, name) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io_error(path, error)),
        };
        if at::stat_kind(&stat) != at::EntryKind::Directory {
            return Err(open_error(
                path,
                io::Error::from_raw_os_error(libc::ENOTDIR),
            ));
        }
        check_owner(stat.st_uid, self.owner)
            .map_err(|error| unsafe_entry(path, error.to_string()))?;
        match unlinkat(&parent.file, name, UnlinkatFlags::RemoveDir) {
            Ok(()) => Ok(()),
            Err(Errno::ENOTEMPTY | Errno::EEXIST) => Err(not_empty(path)),
            Err(error) => Err(io_error(path, error.into())),
        }
    }

    /// Accept an open directory only if its owner, mode and access list fit
    /// `rule`. A boot mountpoint or staged mountpoint must also be empty.
    fn checked(&self, file: File, path: PathBuf, rule: Rule) -> Result<Folder, BootFolderError> {
        let metadata = metadata_of(&file, &path)?;
        // `Access` judges the mode, whose group bits can be the mask of an ACL.
        self.check_owner_mode_of(&metadata, &path, 0)?;
        let access =
            access::Access::of(&file, &metadata).map_err(|error| io_error(&path, error))?;
        let reason = match rule {
            Rule::MountParent | Rule::CacheParent | Rule::ManualMountpoint
                if access.others_can_write() =>
            {
                Some("other users can write to it")
            }
            Rule::MountParent if !access.everyone_can_search() => {
                Some("not every user can go through it")
            }
            Rule::Mountpoint | Rule::Cache if access.others_have_access() => {
                Some("other users have access to it")
            }
            _ => None,
        };
        if let Some(reason) = reason {
            return Err(unsafe_entry(&path, reason.to_owned()));
        }
        if rule == Rule::Cache {
            // `cache::paths::check_cache_root` judges the mode alone, so a mask
            // that allows writing is refused although nobody else has access.
            self.check_owner_mode_of(&metadata, &path, 0o022)?;
        }
        if rule == Rule::Mountpoint {
            check_empty(&file, &path)?;
        }
        Ok(Folder { file, path })
    }

    /// The owner must be right, and none of the `forbidden` bits may be set.
    fn check_owner_mode_of(
        &self,
        metadata: &Metadata,
        path: &Path,
        forbidden: u32,
    ) -> Result<(), BootFolderError> {
        check_owner_mode(metadata, self.owner, forbidden)
            .map_err(|error| unsafe_entry(path, error.to_string()))
    }
}

fn metadata_of(file: &File, path: &Path) -> Result<Metadata, BootFolderError> {
    file.metadata().map_err(|error| io_error(path, error))
}

fn check_empty(directory: &File, path: &Path) -> Result<(), BootFolderError> {
    match at::entry_names(directory).and_then(|mut names| names.next().transpose()) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(not_empty(path)),
        Err(error) => Err(io_error(path, error)),
    }
}

fn not_empty(path: &Path) -> BootFolderError {
    unsafe_entry(path, "it is not empty".to_owned())
}

/// Give the held directory `from` its name `to` and replace nothing. Returns
/// `false` if the name exists.
///
/// Linux before 3.15 and some filesystems cannot rename like that. There, an
/// empty directory that appears between the look and the rename is replaced.
fn rename_new(directory: &File, parent: &File, from: &OsStr, to: &OsStr) -> io::Result<bool> {
    rename_new_with(directory, parent, from, to, at::native_no_replace)
}

fn rename_new_with(
    directory: &File,
    parent: &File,
    from: &OsStr,
    to: &OsStr,
    native: impl FnOnce(&File, &CString, &CString) -> io::Result<()>,
) -> io::Result<bool> {
    let c_name = |name: &OsStr| CString::new(name.as_bytes()).map_err(io::Error::from);
    match native(parent, &c_name(from)?, &c_name(to)?) {
        Ok(()) => return Ok(true),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) => {}
        Err(error) => return Err(error),
    }
    match at::stat(parent, to) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            at::rename_file(directory, parent, from, parent, to).map(|()| true)
        }
        Err(error) => Err(error),
    }
}

/// The error of an open that takes only a directory and follows no symbolic
/// link. An entry of another kind is unsafe, and anything else is a failure.
fn open_error(path: &Path, error: io::Error) -> BootFolderError {
    // `O_DIRECTORY` reports `ENOTDIR` for a symbolic link too.
    match error.raw_os_error() {
        Some(libc::ENOTDIR | libc::ELOOP) => unsafe_entry(
            path,
            "not a directory, or a symbolic link to one".to_owned(),
        ),
        _ => io_error(path, error),
    }
}

fn unsafe_entry(path: &Path, reason: String) -> BootFolderError {
    BootFolderError::Unsafe {
        path: path.to_owned(),
        reason,
    }
}

fn io_error(path: &Path, source: io::Error) -> BootFolderError {
    BootFolderError::Io {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests;
