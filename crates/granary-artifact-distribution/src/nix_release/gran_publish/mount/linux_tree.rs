// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

use crate::Mount;
use granary_dir_stream::DirStream;
use nix::fcntl::{AtFlags, OFlag, open, openat};
use nix::sys::stat::{FileStat, Mode, SFlag, dev_t, fstat, fstatat, major, minor};

use super::{MountedEntry, MountedTree};

const OPEN_FLAGS: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC)
    .union(OFlag::O_NONBLOCK);

#[derive(Debug)]
pub struct LinuxTree {
    pub(super) mountpoint: PathBuf,
    pub(super) mount: Mount,
}

#[derive(Debug)]
pub struct Directory {
    fd: OwnedFd,
    device: dev_t,
}

impl MountedTree for LinuxTree {
    type Directory = Directory;
    type Reader = File;

    fn open_root(&self) -> io::Result<Directory> {
        let fd = open(
            &self.mountpoint,
            OPEN_FLAGS | OFlag::O_DIRECTORY,
            Mode::empty(),
        )?;
        let device = fstat(&fd)?.st_dev;
        if mount_id(&fd)? != self.mount.id
            || format!("{}:{}", major(device), minor(device)) != self.mount.device
        {
            return Err(io::Error::other(
                "opened root differs from the verified GranaryFS mount",
            ));
        }
        Ok(Directory { fd, device })
    }

    fn children(
        &self,
        directory: &Directory,
        mut visit: impl FnMut(&OsStr) -> io::Result<()>,
    ) -> io::Result<()> {
        for record in DirStream::open_fresh(&directory.fd)? {
            let record = record?;
            let name = record.name.to_bytes();
            if name != b"." && name != b".." {
                visit(OsStr::from_bytes(name))?;
            }
        }
        Ok(())
    }

    fn open_child(
        &self,
        directory: &Directory,
        name: &OsStr,
    ) -> io::Result<MountedEntry<Directory, File>> {
        let before = fstatat(&directory.fd, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
        let kind = entry_kind(&before)?;
        if before.st_dev != directory.device {
            return Err(io::Error::other("entry crosses a mount or device boundary"));
        }
        let flags = if kind == SFlag::S_IFDIR {
            OPEN_FLAGS | OFlag::O_DIRECTORY
        } else {
            OPEN_FLAGS
        };
        let fd = openat(&directory.fd, name, flags, Mode::empty())?;
        let after = fstat(&fd)?;
        if after.st_dev != directory.device || mount_id(&fd)? != self.mount.id {
            return Err(io::Error::other("entry crosses a mount or device boundary"));
        }
        if entry_kind(&after)? != kind || after.st_ino != before.st_ino {
            return Err(io::Error::other("entry changed while opening"));
        }
        if kind == SFlag::S_IFDIR {
            Ok(MountedEntry::Directory(Directory {
                fd,
                device: after.st_dev,
            }))
        } else {
            let len = u64::try_from(after.st_size).map_err(io::Error::other)?;
            Ok(MountedEntry::File(File::from(fd), len))
        }
    }
}

fn entry_kind(stat: &FileStat) -> io::Result<SFlag> {
    let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
    // GranaryFS's VFS reports one link for every file. The link count check
    // protects local filesystems, which expose the actual link count.
    if kind == SFlag::S_IFDIR || (kind == SFlag::S_IFREG && stat.st_nlink == 1) {
        Ok(kind)
    } else {
        Err(io::Error::other("linked or special entry"))
    }
}

/// The ID of the mount that holds `fd`. Linux can give it out again when that
/// mount is gone.
pub(super) fn mount_id(fd: &OwnedFd) -> io::Result<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
        .ok_or_else(|| io::Error::other("missing descriptor mount ID"))
}

#[cfg(test)]
mod tests;
