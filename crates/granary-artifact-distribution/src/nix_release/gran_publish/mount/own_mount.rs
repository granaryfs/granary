// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The mount of a verifier child, and whether it is gone.
//!
//! Linux gives the ID and the device number of a mount that is gone to another
//! mount at once. So a mount of another process can have both.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags, openat2, statx};
use rustix::io::Errno;

use super::linux_tree::mount_id;
use crate::{Mount, mounted};

/// `STATX_MNT_ID_UNIQUE` of `linux/stat.h`. This rustix version has no name for it.
const MNT_ID_UNIQUE: StatxFlags = StatxFlags::from_bits_retain(0x4000);

/// How often to look for a mount that disappears while it is examined.
const LOOKS: usize = 3;

/// How often to look up a path in the kernel's cache. Another mount or a rename
/// at the same moment can make one lookup fail.
const LOOKUPS: usize = 10;

#[derive(Debug)]
pub(super) struct OwnMount {
    mount: Mount,
    /// The mount ID that Linux never gives out again. Kernels before 6.8 have
    /// none.
    unique: Option<u64>,
}

impl OwnMount {
    /// Remember the mount that was found at `mountpoint`.
    pub(super) fn new(mount: Mount, mountpoint: &Path) -> Self {
        let unique = unique_id(mountpoint, mount.id);
        Self { mount, unique }
    }

    /// Whether `found` is another mount. `unique` gives its unique ID, and is
    /// asked only if that can decide.
    fn was_replaced_by(&self, found: &Mount, unique: impl FnOnce() -> Option<u64>) -> bool {
        let another_unique = |own| unique().is_some_and(|found| found != own);
        self.mount != *found || self.unique.is_some_and(another_unique)
    }

    /// Whether this mount is still in the mount table, at any path.
    ///
    /// A mount with our ID is another one if its device or filesystem differs,
    /// because a mount keeps both. If they are the same, only the unique ID can
    /// tell. Without it, or if it cannot be read, the answer is `true`: that can
    /// be wrong for the `GranaryFS` mount of another process, but no mount of
    /// ours is reported as gone.
    ///
    /// # Errors
    /// The mount table cannot be read, is incomplete or malformed.
    pub(super) fn is_present(&self) -> io::Result<bool> {
        self.is_present_in(|| fs::read("/proc/self/mountinfo"), unique_id)
    }

    fn is_present_in(
        &self,
        mut table: impl FnMut() -> io::Result<Vec<u8>>,
        mut unique_at: impl FnMut(&Path, u64) -> Option<u64>,
    ) -> io::Result<bool> {
        for _ in 0..LOOKS {
            let Some(mountpoint) = mountpoint_of(&table()?, &self.mount)? else {
                return Ok(false);
            };
            let Some(own) = self.unique else { break };
            if let Some(found) = unique_at(&mountpoint, self.mount.id) {
                return Ok(found == own);
            }
        }
        Ok(true)
    }
}

/// Detach the mount at `mountpoint`, if there is one.
///
/// Before readiness there is no `own`, and the fresh private mountpoint is the
/// only identity available.
///
/// # Errors
/// The mount table cannot be read, the mount replaced `own`, or the detach
/// failed.
pub(super) fn detach(own: Option<&OwnMount>, mountpoint: &Path) -> io::Result<()> {
    // granary-fuse's detach falls back to `fusermount3 -u -z` when `umount2` is
    // refused with EPERM, so an unprivileged publisher can also detach a
    // `fuse.gran` mount its crashed child left.
    let unmount = |path: &Path| granary_fuse::detach_unmount(path).map_err(io::Error::other);
    detach_with(own, mountpoint, mounted, unique_id, unmount)
}

fn detach_with(
    own: Option<&OwnMount>,
    mountpoint: &Path,
    mounted: impl FnOnce(&Path) -> io::Result<Option<Mount>>,
    unique_at: impl FnOnce(&Path, u64) -> Option<u64>,
    unmount: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let Some(found) = mounted(mountpoint)? else {
        return Ok(());
    };
    let unique = || unique_at(mountpoint, found.id);
    if own.is_some_and(|own| own.was_replaced_by(&found, unique)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to detach a replaced mount",
        ));
    }
    unmount(mountpoint)
}

/// Where the `GranaryFS` mount with the ID and the device of `mount` is.
fn mountpoint_of(table: &[u8], mount: &Mount) -> io::Result<Option<PathBuf>> {
    granary_fuse::mountinfo_rows(table)?
        .iter()
        .find(|row| {
            let (major, minor) = row.device;
            u64::from(row.mount_id) == mount.id
                && format!("{major}:{minor}") == mount.device
                && matches!(row.filesystem, b"fuse" | b"fuse.gran")
                && row.source == b"gran"
        })
        .map(granary_fuse::MountRow::mount_point)
        .transpose()
}

/// The unique ID of the mount at `path`, if that is the one with this `id` and
/// the kernel answers.
///
/// It never waits for the process of a FUSE mount, also not for one on the way
/// to `path`: the kernel looks only in its cache. A path that is not there has
/// no answer. Every kernel with unique IDs has this kind of lookup.
fn unique_id(path: &Path, id: u64) -> Option<u64> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mount = (0..LOOKUPS)
        .map(|_| openat2(CWD, path, flags, Mode::empty(), ResolveFlags::CACHED))
        .find(|opened| !matches!(opened, Err(Errno::AGAIN)))?
        .ok()?;
    if mount_id(&mount).ok()? != id {
        return None;
    }
    let flags = AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC;
    let stat = statx(&mount, "", flags, MNT_ID_UNIQUE).ok()?;
    // An older kernel ignores the question and leaves out this bit.
    (stat.stx_mask & MNT_ID_UNIQUE.bits() != 0).then_some(stat.stx_mnt_id)
}

#[cfg(test)]
mod tests;
