// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! How a FUSE session ended, judged from what its owner saw at the end.
//!
//! fuser treats only `ENODEV` from the `/dev/fuse` read as a clean end. A read
//! that has just dequeued a request when the kernel tears the connection down
//! returns `ECONNABORTED` instead, even with `FUSE_ABORT_ERROR` not negotiated
//! (`fuse_dev_do_read` in the kernel's `fs/fuse/dev.c`), so an unmount that
//! raced the last queued requests ends the session with that error. Whether
//! such an end is a failure depends on whether the mount is still in the
//! table, and the table is the one thing fuser cannot see. This module is the
//! single place that decides it: the mount tests' cleanup and `gran mount`'s
//! daemon both call [`classify_session_end`].
//!
//! The mount table is read from `/proc/self/mountinfo`, never by a `stat` of
//! the mount point, which would be a request to a possibly stuck daemon.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use granary_core::secure_random::{EntropyUnavailable, SecureRandom};

/// The pinned writable abort file of an attested FUSE connection.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug)]
pub struct FuseAbort(std::fs::File);

#[cfg(any(test, target_os = "linux"))]
impl FuseAbort {
    /// Ends this connection if the kernel still has it.
    ///
    /// # Errors
    ///
    /// Returns the error from writing the fusectl command.
    pub fn abort(mut self) -> io::Result<()> {
        use std::io::Write as _;

        self.0.write_all(b"1")
    }
}

/// Pins the fusectl directory and returns its mount ID, without a request to a
/// filesystem that is mounted over it or over a directory above.
#[cfg(target_os = "linux")]
fn open_fusectl() -> io::Result<(std::os::fd::OwnedFd, u64)> {
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::Mode;

    // Resolve only one component at a time. O_PATH skips the inode's open
    // operation, and the next lookup starts only in a verified kernel filesystem.
    let flags = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut directory = open("/sys", flags, Mode::empty())?;
    let sys_id = check_mount_filesystem(&directory, b"sysfs")?;
    for name in ["fs", "fuse"] {
        let child = openat(&directory, name, flags, Mode::empty())?;
        if mount_id(&child)? != sys_id {
            return Err(io::ErrorKind::Unsupported.into());
        }
        directory = child;
    }
    let control = openat(&directory, "connections", flags, Mode::empty())?;
    let control_id = check_mount_filesystem(&control, b"fusectl")?;
    Ok((control, control_id))
}

/// Pins the directory of connection `minor` below the fusectl directory
/// `control`, whose mount ID is `control_id`, without a request to a filesystem
/// that is mounted over it.
#[cfg(target_os = "linux")]
fn open_connection(
    control: &std::os::fd::OwnedFd,
    control_id: u64,
    minor: u32,
) -> io::Result<std::os::fd::OwnedFd> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::Mode;

    let connection = openat(
        control,
        minor.to_string().as_str(),
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    // Not as NotFound, which says that the directory itself is missing.
    if mount_id(&connection).map_err(io::Error::other)? != control_id {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(connection)
}

/// Returns the descriptor's mount ID after checking in mountinfo that it is the
/// whole of this filesystem type, not a bind mount of one of its folders.
#[cfg(target_os = "linux")]
fn check_mount_filesystem(fd: &std::os::fd::OwnedFd, filesystem: &[u8]) -> io::Result<u64> {
    let id = mount_id(fd)?;
    if !mountinfo_rows(&read_mountinfo()?)?.iter().any(|row| {
        u64::from(row.mount_id) == id && row.filesystem == filesystem && row.root == b"/"
    }) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(id)
}

/// Reads the mount ID of a pinned descriptor, including for bind mounts.
///
/// Linux can reuse the ID once the mount is gone.
///
/// # Errors
///
/// Fails if fdinfo is inaccessible or lacks a numeric mount ID.
#[cfg(target_os = "linux")]
pub fn mount_id(fd: &std::os::fd::OwnedFd) -> io::Result<u64> {
    use std::os::fd::AsRawFd as _;

    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
        .ok_or_else(|| io::Error::other("missing descriptor mount ID"))
}

#[doc(hidden)]
pub mod fuzz_probe;

/// What a session's owner observed once the session's thread ended.
#[derive(Debug)]
pub struct SessionEndEvidence {
    /// The owner's own unmount, or its fallback detach when the unmount
    /// failed; `Ok(())` when the kernel ended the session without one.
    pub unmount: io::Result<()>,
    /// What the session's event loop returned.
    pub joined: io::Result<()>,
    /// Whether the owner wrote the connection's fusectl `abort` to end it.
    pub forced: bool,
    /// Whether the mount is still in the mount table, read after the join.
    pub listed: io::Result<bool>,
}

/// The verdict on a session's end.
#[derive(Debug)]
pub enum SessionEnd {
    /// The session ended and its mount is gone.
    Clean,
    /// The owner had to abort the connection to end the session.
    Forced,
    /// The mount is still listed, or could not be checked, and the owner's
    /// unmount failed.
    UnmountFailed(io::Error),
    /// The event loop ended with an error that is not a teardown race.
    Failed(io::Error),
    /// The event loop ended cleanly but the mount is still listed.
    Survived,
    /// The event loop ended cleanly but the mount table could not be read.
    Unverified(io::Error),
}

impl SessionEnd {
    /// The verdict as a plain result: `Ok` only for [`SessionEnd::Clean`].
    ///
    /// # Errors
    ///
    /// [`SessionEnd::Forced`] is `TimedOut`, [`SessionEnd::Survived`] is an
    /// `Other` error, and every other non-clean verdict returns the error it
    /// carries.
    pub fn into_result(self) -> io::Result<()> {
        match self {
            Self::Clean => Ok(()),
            Self::Forced => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the FUSE session ended only through a connection abort",
            )),
            Self::Survived => Err(io::Error::other("the mount survived its unmount")),
            Self::UnmountFailed(error) | Self::Failed(error) | Self::Unverified(error) => {
                Err(error)
            }
        }
    }
}

/// Classifies a session's end, first match wins:
///
/// 1. `forced`: [`SessionEnd::Forced`], whatever else was seen.
/// 2. The mount is gone (`listed` is `Ok(false)`): [`SessionEnd::Failed`] for
///    a joined error other than `ECONNABORTED`, else [`SessionEnd::Clean`]
///    **whatever the unmount answered**. The row is gone, so a failed unmount
///    only means someone else's detach got there first, and an `ECONNABORTED`
///    is the teardown race this module exists for.
/// 3. The mount is listed (`Ok(true)`): [`SessionEnd::UnmountFailed`] for an
///    unmount error, else [`SessionEnd::Failed`] for a joined error,
///    `ECONNABORTED` included, else [`SessionEnd::Survived`].
/// 4. The table could not be read: as rule 3, but a clean join is
///    [`SessionEnd::Unverified`]. An unread table never classifies clean.
///
/// The `ECONNABORTED` exception holds only while `FUSE_ABORT_ERROR` stays
/// un-negotiated: with it, every end-of-connection read would answer that
/// error. The capability decision asserts that at compile time.
#[must_use]
pub fn classify_session_end(evidence: SessionEndEvidence) -> SessionEnd {
    let SessionEndEvidence {
        unmount,
        joined,
        forced,
        listed,
    } = evidence;
    if forced {
        return SessionEnd::Forced;
    }
    let listed = match listed {
        Ok(false) => {
            return match joined {
                Err(error) if error.raw_os_error() != Some(fuser::Errno::ECONNABORTED.code()) => {
                    SessionEnd::Failed(error)
                }
                Ok(()) | Err(_) => SessionEnd::Clean,
            };
        }
        Ok(true) => None,
        Err(unreadable) => Some(unreadable),
    };
    match (unmount, joined, listed) {
        (Err(error), _, _) => SessionEnd::UnmountFailed(error),
        (Ok(()), Err(error), _) => SessionEnd::Failed(error),
        (Ok(()), Ok(()), None) => SessionEnd::Survived,
        (Ok(()), Ok(()), Some(unreadable)) => SessionEnd::Unverified(unreadable),
    }
}

/// What the daemon should do before a path unmount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnmountAction {
    /// Attempt the path operation.
    Proceed,
    /// The original mount is gone and the path has no mount.
    AlreadyGone,
    /// The original mount is gone and another mount occupies the path.
    LeaveReplacement,
}

/// A random number that tells one FUSE mount from every other mount.
///
/// It is the mount's `max_read` option. The kernel keeps the option with the
/// superblock, shows it in the mount table until the last mount is gone, and a
/// remount does not change it. Mount IDs and device numbers are freed with the
/// mount and used again at once.
///
/// `max_read` is an upper limit for one read request. Every mark is far above
/// the page limit that the kernel applies too, so it changes no reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountMark(u32);

impl MountMark {
    /// Every mark lies from here to the largest `i32`. Linux 3.10 and 4.18
    /// parse `max_read` as a signed number and refuse larger ones.
    const LOWEST: u32 = 1 << 30;

    /// Draws a fresh mark.
    ///
    /// # Errors
    ///
    /// [`EntropyUnavailable`] when no randomness could be drawn.
    pub fn draw(secure: &mut impl SecureRandom) -> Result<Self, EntropyUnavailable> {
        let mut random = [0; 4];
        secure.fill(&mut random)?;
        // The low 30 bits stay random, and the bit above them is set.
        Ok(Self(
            (u32::from_ne_bytes(random) % Self::LOWEST) + Self::LOWEST,
        ))
    }

    /// The number that the mount table shows for this mark.
    #[must_use]
    pub const fn number(self) -> u32 {
        self.0
    }

    /// The mount option that puts this mark on a new mount.
    #[must_use]
    pub fn mount_option(self) -> fuser::MountOption {
        fuser::MountOption::CUSTOM(format!("max_read={self}"))
    }
}

impl std::fmt::Display for MountMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A FUSE mount, identified by its superblock's device number and its
/// [`MountMark`].
///
/// The anonymous device is fixed for the connection's life and kept across a
/// `mount --move` or a renamed parent, so [`MountIdentity::listed`] still
/// answers `true` for a mount that lives on at another path; a path test would
/// read such a mount as gone. Only `fuse` and `fuse.*` count. A `fuseblk`
/// superblock carries its block device's number, never an anonymous one.
/// The device number is used again soon after the mount is gone. The mark tells
/// such a later mount apart. A mount that showed no mark when it was captured
/// matches only a row with the same device and no mark.
/// See [`MountIdentity::check_unmount_target`] for the limit of this identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountIdentity {
    device: (u32, u32),
    mark: Option<MountMark>,
}

impl MountIdentity {
    /// The identity of the FUSE mount at `path`, from `/proc/self/mountinfo`.
    ///
    /// When several mounts are stacked at `path`, the top one is taken: the
    /// row that no other row at `path` names as its parent.
    ///
    /// # Errors
    ///
    /// Fails when mountinfo cannot be read or parsed, when no row's mount
    /// point is `path`, when the rows at `path` have no top, or when the
    /// mount on top is not FUSE.
    pub fn capture(path: &Path) -> io::Result<Self> {
        Self::capture_in(&read_mountinfo()?, path)
    }

    /// The mark that the mount table showed for this mount.
    #[must_use]
    pub fn mark(&self) -> Option<MountMark> {
        self.mark
    }

    /// Checks the top mount and the original mount in one mountinfo snapshot.
    ///
    /// Linux allocates the lowest free anonymous device number, making
    /// immediate reuse likely. If neither mount has a mark, a new FUSE mount
    /// reusing that number can cause a false failure in [`Self::listed`], and
    /// at the same path it can wrongly authorize an unmount here. A subsequent
    /// path operation also resolves the path separately from this check.
    ///
    /// # Errors
    ///
    /// Fails if the table cannot be read or parsed, or if this mount is still
    /// listed but cannot be confirmed on top at `path`.
    pub fn check_unmount_target(&self, path: &Path) -> io::Result<UnmountAction> {
        self.check_unmount_target_in(&read_mountinfo()?, path)
    }

    /// Decides whether to unmount from a single complete mountinfo body.
    fn check_unmount_target_in(&self, mountinfo: &[u8], path: &Path) -> io::Result<UnmountAction> {
        let rows = mountinfo_rows(mountinfo)?;
        let listed = rows.iter().any(|row| self.matches_row(row));
        let at_path = rows_at(rows, path)?;
        if !listed {
            return Ok(if at_path.is_empty() {
                UnmountAction::AlreadyGone
            } else {
                UnmountAction::LeaveReplacement
            });
        }
        if &Self::capture_from_rows(&at_path, path)? != self {
            return Err(io::Error::other("the top mount has changed"));
        }
        Ok(UnmountAction::Proceed)
    }

    /// Whether any mountinfo row, at any path, still carries this mount's
    /// device and mark with a FUSE filesystem type.
    ///
    /// # Errors
    ///
    /// Fails when mountinfo cannot be read or parsed; "could not look" is
    /// never reported as "not listed".
    pub fn listed(&self) -> io::Result<bool> {
        self.listed_in(&read_mountinfo()?)
    }

    /// Whether this mount's connection directory still exists in fusectl.
    ///
    /// The directory is keyed by the anonymous device's minor. Reuse can
    /// only make a closed connection appear alive.
    ///
    /// # Errors
    ///
    /// Fails if fusectl is unavailable, or if the connection directory is covered
    /// by another mount or cannot be checked.
    #[cfg(target_os = "linux")]
    pub fn connection_alive(&self) -> io::Result<bool> {
        let (control, control_id) = open_fusectl()?;
        // Check relative to the verified directory even if its mount is replaced.
        let (_, minor) = self.device;
        match open_connection(&control, control_id, minor) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Pins the abort file while this marked mount is still on top at `path`.
    ///
    /// # Errors
    ///
    /// Fails for an unmarked or non-anonymous device, inaccessible fusectl,
    /// a mount crossing within fusectl, or a failed mount attestation.
    #[cfg(target_os = "linux")]
    pub fn open_abort(&self, path: &Path) -> io::Result<FuseAbort> {
        use nix::fcntl::{OFlag, open, openat};
        use nix::sys::stat::Mode;
        use std::os::fd::AsRawFd as _;

        let (major, minor) = self.device;
        if major != 0 || self.mark.is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (control, control_id) = open_fusectl()?;
        let connection = open_connection(&control, control_id, minor)?;
        let abort = openat(
            &connection,
            "abort",
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;
        if mount_id(&abort)? != control_id
            || self.check_unmount_target(path)? != UnmountAction::Proceed
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        // The procfs magic link opens the pinned fusectl inode even if a
        // mount has since covered its name. Keep the path fd alive through open.
        let abort = open(
            format!("/proc/self/fd/{}", abort.as_raw_fd()).as_str(),
            OFlag::O_WRONLY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;
        Ok(FuseAbort(abort.into()))
    }

    /// Whether a FUSE row carrying this mount's device and mark is mounted at
    /// `path`.
    ///
    /// For an owner that never moves its mount, such as a test fixture on its
    /// own scratch path: a concurrent mount without a mark that took over a
    /// freed device number sits at its own path, so it cannot answer `true`
    /// here.
    ///
    /// # Errors
    ///
    /// Fails when mountinfo cannot be read or parsed; "could not look" is
    /// never reported as "not listed".
    pub fn listed_at(&self, path: &Path) -> io::Result<bool> {
        self.listed_at_in(&read_mountinfo()?, path)
    }

    /// Captures the top FUSE mount from a complete mountinfo snapshot.
    fn capture_in(mountinfo: &[u8], path: &Path) -> io::Result<Self> {
        Self::capture_from_rows(&mountinfo_rows_at(mountinfo, path)?, path)
    }

    /// Selects the top FUSE mount among the rows at the decoded path.
    fn capture_from_rows(at_path: &[MountRow<'_>], path: &Path) -> io::Result<Self> {
        if at_path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no mount at {} in /proc/self/mountinfo", path.display()),
            ));
        }
        let row = at_path
            .iter()
            .rev()
            .find(|row| !at_path.iter().any(|other| other.parent_id == row.mount_id))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the mounts at {} in /proc/self/mountinfo have no top one",
                        path.display()
                    ),
                )
            })?;
        if !row.fuse {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the mount at {} is not a FUSE mount", path.display()),
            ));
        }
        Ok(Self::of_row(row))
    }

    /// The identity of the mount that `row` lists.
    #[must_use]
    pub fn of_row(row: &MountRow<'_>) -> Self {
        Self {
            device: row.device,
            mark: row.mark(),
        }
    }

    /// Matches only FUSE rows with the captured device and mark.
    #[must_use]
    pub fn matches_row(&self, row: &MountRow<'_>) -> bool {
        row.fuse && Self::of_row(row) == *self
    }

    /// Checks all layers at the path, including covered mounts.
    fn listed_at_in(&self, mountinfo: &[u8], path: &Path) -> io::Result<bool> {
        Ok(mountinfo_rows_at(mountinfo, path)?
            .iter()
            .any(|row| self.matches_row(row)))
    }

    /// Checks every path in the supplied table for this mount.
    fn listed_in(&self, mountinfo: &[u8]) -> io::Result<bool> {
        Ok(mountinfo_rows(mountinfo)?
            .iter()
            .any(|row| self.matches_row(row)))
    }
}

pub(super) fn read_mountinfo() -> io::Result<Vec<u8>> {
    std::fs::read("/proc/self/mountinfo")
}

/// One `/proc/self/mountinfo` row, as far as this module reads it.
#[derive(Debug)]
pub struct MountRow<'a> {
    /// Field 1. Linux gives the ID of a mount that ended to a later one, so an
    /// ID alone does not identify a mount across two tables.
    pub mount_id: u32,
    /// Field 2, the mount this one is attached to, on top of it or inside it.
    pub parent_id: u32,
    /// Field 3, `major:minor`.
    pub device: (u32, u32),
    /// Field 4, the part of the filesystem that is mounted, as kernel-escaped
    /// bytes. A bind mount of a folder has another root than `/`.
    pub root: &'a [u8],
    /// Field 5 as the kernel wrote it, its escapes already checked; decoded
    /// only where a path is compared or [`MountRow::mount_point`] is called.
    mount_point: &'a [u8],
    /// The filesystem type after the separator.
    pub filesystem: &'a [u8],
    /// Whether the filesystem type after the separator is `fuse` or `fuse.*`.
    pub fuse: bool,
    /// Mount source after the separator, as kernel-escaped bytes.
    pub source: &'a [u8],
    /// Superblock options after source.
    pub super_options: &'a [u8],
}

impl MountRow<'_> {
    /// The mark among the superblock options. `None` without a `max_read` or
    /// with one outside the range of a [`MountMark`].
    fn mark(&self) -> Option<MountMark> {
        self.super_options
            .split(|&b| b == b',')
            .find_map(|option| option.strip_prefix(b"max_read="))
            .and_then(decimal)
            .filter(|number| (MountMark::LOWEST..=i32::MAX.unsigned_abs()).contains(number))
            .map(MountMark)
    }

    /// Whether the decoded mount point is exactly `path`'s bytes.
    ///
    /// # Errors
    /// Refuses a mount point that the kernel would not write.
    pub fn is_at(&self, path: &Path) -> io::Result<bool> {
        use std::os::unix::ffi::OsStrExt as _;
        Ok(mountinfo_unescape(self.mount_point)? == path.as_os_str().as_bytes())
    }

    /// The mount point, with the kernel's escapes decoded.
    ///
    /// # Errors
    /// An escape is not well formed.
    pub fn mount_point(&self) -> io::Result<PathBuf> {
        use std::os::unix::ffi::OsStringExt as _;
        mountinfo_unescape(self.mount_point).map(|path| OsString::from_vec(path).into())
    }
}

/// Checked rows at exactly the decoded target bytes.
///
/// # Errors
/// Refuses an empty, malformed or torn mountinfo body, including unrelated rows.
pub fn mountinfo_rows_at<'a>(mountinfo: &'a [u8], path: &Path) -> io::Result<Vec<MountRow<'a>>> {
    rows_at(mountinfo_rows(mountinfo)?, path)
}

/// Selects rows whose decoded mount point is exactly `path`'s bytes.
fn rows_at<'a>(rows: Vec<MountRow<'a>>, path: &Path) -> io::Result<Vec<MountRow<'a>>> {
    let mut selected = Vec::new();
    for row in rows {
        if row.is_at(path)? {
            selected.push(row);
        }
    }
    Ok(selected)
}

/// Whether some mountinfo row's mount point decodes to exactly `path`'s
/// bytes, on literal bytes so it is testable with no mount at all.
#[cfg(test)]
pub(crate) fn mountinfo_lists(mountinfo: &[u8], path: &Path) -> io::Result<bool> {
    Ok(!mountinfo_rows_at(mountinfo, path)?.is_empty())
}

/// Parses every row of a mountinfo body, refusing the body if any row is not
/// one the kernel writes.
///
/// **Bytes, never `&str`.** The kernel escapes exactly four bytes in the
/// mount-point field — space, tab, newline and backslash — as `\ooo`
/// (`seq_path_root` with `" \t\n\\"` in `fs/proc_namespace.c`, through
/// `mangle_path` in `fs/seq_file.c`) and writes every OTHER byte raw, so an
/// unrelated mount whose path holds a non-UTF-8 byte must not make THIS
/// check unverifiable. The comparison is byte-for-byte with no lossy step.
///
/// **Strict, over every line.** A backslash that does not open a
/// three-octal-digit escape, a mount or parent id that is not a decimal
/// number, or a device field that is not `major:minor`, cannot occur on a
/// healthy row, so either is reported as `Err` rather than
/// passed through, whichever line it is on: an `Err` is what keeps a caller
/// from reading "gone" out of a row it does not understand, and a lenient
/// decode would be a guess in the direction that declares a live mount gone.
///
/// # Errors
/// The body is empty, malformed or torn.
pub fn mountinfo_rows(mountinfo: &[u8]) -> io::Result<Vec<MountRow<'_>>> {
    let mut rows = Vec::new();
    for line in mountinfo.split_inclusive(|&b| b == b'\n') {
        // The kernel ends every row with a newline, so a last line without
        // one is a torn read even when it has every field.
        let terminated = line.ends_with(b"\n");
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        // Validate the WHOLE row's structure, not one truncation shape.
        // `proc_pid_mountinfo(5)`:
        //   mount_id parent_id major:minor root mount_point mount_options
        //   [optional_fields...] - fstype mount_source super_options
        // so a complete row has at least SIX fields through `mount_options`
        // BEFORE the mandatory bare `-` separator, and at least THREE after
        // it (fstype, source, super_options). Any nonempty line that is not
        // a complete row is a TORN read — a partial line a mid-file cut left
        // — and is refused, never mined for a mount point. Validating the
        // row STRUCTURE covers a missing separator, a short trailing row and
        // a row cut just after the separator together.
        let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
        let separator = fields.iter().position(|field| *field == b"-");
        // `>= 6` fields before the separator (mount_point is field 5,
        // index 4; mount_options is field 6, index 5), `>= 3` after it.
        // The root is never empty, the mount point is a path, and the
        // options begin with `ro` or `rw`. Together these refuse a row whose
        // extra or missing space moved another field into the mount point.
        let complete = terminated
            && separator.is_some_and(|sep| sep >= 6 && fields.len() >= sep + 4)
            && fields.get(3).is_some_and(|root| !root.is_empty())
            && fields.get(4).is_some_and(|field| field.starts_with(b"/"))
            && fields
                .get(5)
                .and_then(|options| options.split(|&b| b == b',').next())
                .is_some_and(|access| access == b"ro" || access == b"rw");
        // `.get()`, never indexing — this workspace denies
        // `clippy::indexing_slicing`; `complete` guarantees each field, and
        // the `else` is a defensive refusal rather than a proof the branch
        // is unreachable.
        let (
            Some(&mount_id),
            Some(&parent_id),
            Some(&device),
            Some(&root),
            Some(&mount_point),
            Some(&fstype),
            Some(&source),
            Some(&super_options),
            true,
        ) = (
            fields.first(),
            fields.get(1),
            fields.get(2),
            fields.get(3),
            fields.get(4),
            separator.and_then(|sep| fields.get(sep + 1)),
            separator.and_then(|sep| fields.get(sep + 2)),
            separator.and_then(|sep| fields.get(sep + 3)),
            complete,
        )
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated or malformed /proc/self/mountinfo row (not a complete mount line: a \
                 bare ` - ` separator with >= 6 fields before and >= 3 after, a root, an \
                 absolute mount point, ro or rw options and a final newline); refusing to \
                 report a mount state from a torn read",
            ));
        };
        check_escapes(mount_point)?;
        rows.push(MountRow {
            mount_id: parse_id(mount_id)?,
            parent_id: parse_id(parent_id)?,
            device: parse_device(device)?,
            root,
            mount_point,
            filesystem: fstype,
            fuse: fstype == b"fuse" || fstype.starts_with(b"fuse."),
            source,
            super_options,
        });
    }
    // A live process's `/proc/self/mountinfo` ALWAYS lists at least the root
    // mount, so a readable body with no complete row at all is not a valid
    // mountinfo — an empty or truncated read, not a real "nothing is
    // mounted". Reporting it as an empty table would be fail-OPEN: a caller
    // would read "gone" from a body that verified nothing.
    //
    // A truncation cut EXACTLY at a row boundary (whole rows, the last one
    // complete, but the wanted row never emitted) is the one shape no
    // content check can detect — but it cannot arise through the production
    // reader: `std::fs::read`'s `read_to_end` returns the COMPLETE seq_file
    // or an `Err`, never a partial `Ok` (seq_file emits whole records and
    // signals EOF only at the true end). A partial byte slice reaching here
    // is a test construction, and the complete-row check above refuses every
    // partial shape below a row boundary.
    if rows.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "/proc/self/mountinfo had no complete mount row (empty or truncated read); refusing \
             to report a mount state from it",
        ));
    }
    Ok(rows)
}

/// A plain unsigned decimal, as the kernel writes every number in a row.
fn decimal(digits: &[u8]) -> Option<u32> {
    std::str::from_utf8(digits)
        .ok()
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
}

/// Field 1 or 2, a mount id.
fn parse_id(field: &[u8]) -> io::Result<u32> {
    decimal(field).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "malformed /proc/self/mountinfo mount id {:?}",
                String::from_utf8_lossy(field)
            ),
        )
    })
}

/// Field 3, `major:minor`, both decimal, as the kernel writes it (`%u:%u`).
fn parse_device(field: &[u8]) -> io::Result<(u32, u32)> {
    let mut parts = field.splitn(2, |&b| b == b':');
    match (
        parts.next().and_then(decimal),
        parts.next().and_then(decimal),
    ) {
        (Some(major), Some(minor)) => Ok((major, minor)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "malformed /proc/self/mountinfo device field {:?} (not major:minor)",
                String::from_utf8_lossy(field)
            ),
        )),
    }
}

/// Checks one mount-point field's escapes without decoding it: every
/// backslash must open a well-formed `\ooo`, per [`mountinfo_rows`].
fn check_escapes(field: &[u8]) -> io::Result<()> {
    let mut i = 0_usize;
    while let Some(&b) = field.get(i) {
        if b == b'\\' {
            if octal_escape_at(field, i).is_none() {
                return Err(malformed_escape(field, i));
            }
            i += 4;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn malformed_escape(field: &[u8], i: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "malformed escape at byte {i} of mountinfo mount-point field {:?}",
            String::from_utf8_lossy(field)
        ),
    )
}

/// Decodes one mount-point field: every `\ooo` becomes its byte, every
/// other byte passes through unchanged (bytes in, bytes out — no UTF-8
/// requirement and no lossy step). A backslash that is not the start of a
/// well-formed escape is an `Err` naming the field, per [`mountinfo_rows`].
fn mountinfo_unescape(field: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0_usize;
    while let Some(&b) = field.get(i) {
        if b == b'\\' {
            let decoded = octal_escape_at(field, i).ok_or_else(|| malformed_escape(field, i))?;
            out.push(decoded);
            i += 4;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

/// The octal escape at `bytes[i..]`: `bytes[i]` is `\` and the three bytes
/// after it are octal digits with the FIRST in `0..=3` — `\377` is the
/// largest byte, and admitting `4..=7` would let `(d1 - b'0') * 64` exceed
/// a `u8`. `None` otherwise, including when fewer than three bytes follow.
/// `.get()` throughout, never indexing.
fn octal_escape_at(bytes: &[u8], i: usize) -> Option<u8> {
    if *bytes.get(i)? != b'\\' {
        return None;
    }
    let d1 = *bytes.get(i + 1)?;
    let d2 = *bytes.get(i + 2)?;
    let d3 = *bytes.get(i + 3)?;
    if !(b'0'..=b'3').contains(&d1) || !(b'0'..=b'7').contains(&d2) || !(b'0'..=b'7').contains(&d3)
    {
        return None;
    }
    Some((d1 - b'0') * 64 + (d2 - b'0') * 8 + (d3 - b'0'))
}

#[cfg(test)]
mod tests;
