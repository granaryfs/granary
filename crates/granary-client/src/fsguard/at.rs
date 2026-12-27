// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Descriptor-relative operations under a held directory descriptor.
//!
//! The path-based primitives in the parent refuse a symlink at the FINAL
//! component only; every intermediate component is resolved again by name
//! on every call. These take a held directory and ONE leaf name, so a
//! caller that anchors a root once and descends one component at a time
//! keeps reading the opened directory after a rename. A replacement at
//! its old path is outside that walk. Every open carries
//! `O_CLOEXEC`. Opens of caller-supplied names carry `O_NOFOLLOW` except
//! for `anchor(path, true)`, which follows a final symlink to its directory
//! target. [`DirStream::open_fresh`] opens only `.`, which cannot be a
//! symlink. Regular-file opens also carry `O_NONBLOCK`, so a FIFO fails
//! promptly.
//!
//! [`regular_read`] reports `NotFound` for an absent leaf and `InvalidData`
//! naming `display` for an opened non-regular file. On Linux and macOS a
//! final symlink gives `ELOOP` for that read and `ENOTDIR` for directory
//! opens that refuse links. [`regular_write`] creates an absent leaf.
//! Exclusive creation reports `EEXIST` for any existing name, including a symlink.

use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use granary_dir_stream::DirStream;
use nix::errno::Errno;
#[cfg(not(test))]
use nix::fcntl::renameat;
use nix::fcntl::{AtFlags, OFlag, openat, readlinkat};
use nix::sys::stat::{FchmodatFlags, FileStat, Mode, fchmod, fchmodat, fstat, fstatat, mkdirat};
use nix::unistd::UnlinkatFlags;
#[cfg(not(test))]
use nix::unistd::unlinkat;
#[cfg(test)]
use tests::{renameat, unlinkat};

mod stream;

#[cfg(test)]
pub(crate) use tests::{FAIL_PARENT_SYNC, FAIL_REGULAR_WRITE_OPEN, PARENT_SYNCS, ParentSync};

const NOFOLLOW: OFlag = OFlag::O_NOFOLLOW.union(OFlag::O_CLOEXEC).union(LARGEFILE);

/// 32-bit glibc's `openat` is the narrow-offset ABI: without
/// `O_LARGEFILE` a file larger than 2 GiB fails to open with `EOVERFLOW`.
/// nix 0.31.3 calls `libc::openat` with the flags as given, where the
/// `std::fs::File::open` this replaced calls `open64`, so the flag is
/// added here. Every other target has 64-bit offsets already.
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
const LARGEFILE: OFlag = OFlag::O_LARGEFILE;
#[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32")))]
const LARGEFILE: OFlag = OFlag::empty();

/// How a directory that is only TRAVERSED is opened: for search, so the
/// open needs search permission on it and never read permission, as a
/// path-based lookup through it needed. Linux has `O_PATH`, Apple
/// platforms `O_SEARCH`; elsewhere (FreeBSD, illumos and other unix
/// targets, none of which CI builds) a plain read-only open is the
/// fallback, so there a root or `index/` with search but no read
/// permission is refused where the path-based walk read it. A directory
/// that is LISTED is opened with [`directory`].
///
/// Search access is checked when the directory is opened and held by the
/// descriptor from then on: on macOS a later `chmod` that revokes search
/// permission does not stop lookups through an `O_SEARCH` descriptor, where
/// a path-based lookup would then fail with `EACCES`. That is by design:
/// the anchored directory is the one judged, as it was when anchored.
#[cfg(any(target_os = "linux", target_os = "android"))]
const SEARCH: OFlag = OFlag::O_PATH;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const SEARCH: OFlag = OFlag::O_SEARCH;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
const SEARCH: OFlag = OFlag::O_RDONLY;

/// What a directory entry is, decided without following it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Directory,
    Regular,
    Symlink,
    /// A FIFO, socket, device or anything else that is none of the above.
    Other,
}

/// One entry of [`list`]: its name, and its kind or the error that left
/// the kind undetermined.
pub(crate) type Listed = (OsString, io::Result<EntryKind>);

/// Open `path` as a directory to anchor descriptor-relative work.
/// With `follow = false`, strip trailing slashes and refuse a final
/// symlink with `O_DIRECTORY | O_NOFOLLOW` (`ENOTDIR` on Linux and macOS).
/// With `follow = true`, `O_DIRECTORY` opens the link's directory target.
/// Either way the result is pinned: later work never resolves `path`
/// again.
///
/// # Errors
/// Whatever the open reports, including `ENOTDIR` for anything that is
/// not a directory.
pub(crate) fn anchor(path: &Path, follow: bool) -> io::Result<File> {
    let flags = SEARCH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | LARGEFILE;
    if follow {
        return Ok(File::from(retrying(|| {
            nix::fcntl::open(path, flags, Mode::empty())
        })?));
    }
    let trimmed = nofollow_path(path)?;
    Ok(File::from(retrying(|| {
        nix::fcntl::open(trimmed, flags | OFlag::O_NOFOLLOW, Mode::empty())
    })?))
}

/// Preserve native ancestor spelling while making a no-follow leaf open bind.
pub(crate) fn nofollow_path(path: &Path) -> io::Result<&Path> {
    // A trailing slash makes the kernel resolve a final symlink even under
    // `O_NOFOLLOW` (`link/` names the link's target), so it is removed
    // first; `/` itself stays `/`.
    let bytes = path.as_os_str().as_bytes();
    let trimmed = match bytes.iter().rposition(|&byte| byte != b'/') {
        Some(last) => bytes.get(..=last).unwrap_or(bytes),
        None if bytes.is_empty() => bytes,
        None => b"/",
    };
    // A final `.` or `..` after another component (`link/.`, `link/..`)
    // is not a symlink, so `O_NOFOLLOW` would not bind and the kernel
    // would resolve `link` on the way: refused rather than followed.
    if trimmed.ends_with(b"/.") || trimmed.ends_with(b"/..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path ending in `/.` or `/..` cannot be anchored without following",
        ));
    }
    Ok(Path::new(OsStr::from_bytes(trimmed)))
}

/// Open the directory `name` directly under `parent` for search only,
/// refusing a symlink: for a directory whose files are opened by name but
/// which is never listed (see [`SEARCH`]).
///
/// # Errors
/// Whatever `openat` reports, including `NotFound` and `ENOTDIR` for a
/// regular file. Every platform branch pairs `O_NOFOLLOW` with
/// `O_DIRECTORY`. Linux and macOS also report `ENOTDIR` for a symlink.
pub(crate) fn search_directory(parent: &File, name: &OsStr) -> io::Result<File> {
    Ok(File::from(retrying(|| {
        openat(
            parent,
            name,
            NOFOLLOW | SEARCH | OFlag::O_DIRECTORY,
            Mode::empty(),
        )
    })?))
}

/// Open the directory `name` directly under `parent`, refusing a symlink.
///
/// # Errors
/// Whatever `openat` reports, including `NotFound` and `ENOTDIR` for a
/// regular file or, on Linux and macOS, a symlink.
pub(crate) fn directory(parent: &impl AsFd, name: &OsStr) -> io::Result<File> {
    Ok(File::from(retrying(|| {
        openat(
            parent,
            name,
            NOFOLLOW | OFlag::O_RDONLY | OFlag::O_DIRECTORY,
            Mode::empty(),
        )
    })?))
}

/// Make one directory entry beneath the held parent. The caller opens and
/// checks that entry before using it, including when another creator won.
pub(crate) fn make_directory(parent: &File, name: &OsStr, mode: Mode) -> io::Result<()> {
    match retrying(|| mkdirat(parent, name, mode)) {
        Ok(()) | Err(Errno::EEXIST) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Create a directory that must not exist yet and open it. The mode is exactly
/// 0700 whatever the umask, which could otherwise keep even the owner out.
/// The caller must hold a private parent so the new name cannot be replaced
/// between creation and the mode change.
pub(crate) fn create_private_directory(parent: &File, name: &OsStr) -> io::Result<File> {
    retrying(|| mkdirat(parent, name, Mode::S_IRWXU))?;
    retrying(|| fchmodat(parent, name, Mode::S_IRWXU, FchmodatFlags::FollowSymlink))?;
    directory(parent, name)
}

/// Create a file that must not exist yet, with exactly mode 0600.
pub(crate) fn create_private_file(parent: &File, name: &OsStr) -> io::Result<File> {
    let mode = Mode::S_IRUSR | Mode::S_IWUSR;
    let file = regular_write_with_mode(parent, name, Path::new(name), true, mode)?;
    retrying(|| fchmod(&file, mode))?;
    Ok(file)
}

/// Create a private directory, open and check it, then run the caller's parent sync.
/// Pin a readable parent before mkdir even when the walk holds only search access.
pub(crate) fn create_child<E>(
    parent: &File,
    leaf: &OsStr,
    open_checked: impl FnOnce(&File) -> Result<File, E>,
    open_parent_error: impl FnOnce(io::Error) -> E,
    create_error: impl FnOnce(io::Error) -> E,
    sync: impl FnOnce(&File) -> Result<(), E>,
) -> Result<File, E> {
    let parent = directory(parent, OsStr::new(".")).map_err(open_parent_error)?;
    make_directory(&parent, leaf, Mode::S_IRWXU).map_err(create_error)?;
    let file = open_checked(&parent)?;
    sync(&parent)?;
    Ok(file)
}

/// Open a held parent for syncing an existing name, allowing search-only access.
pub(crate) fn readable_parent(parent: &File) -> io::Result<Option<File>> {
    match directory(parent, OsStr::new(".")) {
        Ok(reader) => Ok(Some(reader)),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(None),
        Err(error) => Err(error),
    }
}

/// Sync profile directory entries with plain fsync, including on Apple.
pub(super) fn sync_parent(parent: &File) -> io::Result<()> {
    #[cfg(test)]
    tests::before_parent_sync(parent, ParentSync::Fsync)?;
    Ok(retrying(|| nix::unistd::fsync(parent))?)
}

/// Sync directory entries with the same barrier as a store publication.
pub(crate) fn sync_parent_all(parent: &File) -> io::Result<()> {
    #[cfg(test)]
    tests::before_parent_sync(parent, ParentSync::SyncAll)?;
    parent.sync_all()
}

/// Open or create a singly linked writable file at a held directory.
/// Existing files are opened intact; exclusive creation reserves a fresh name.
pub(crate) fn regular_write(
    parent: &File,
    name: &OsStr,
    display: &Path,
    exclusive: bool,
) -> io::Result<File> {
    regular_write_with_mode(
        parent,
        name,
        display,
        exclusive,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )
}

/// Apply the requested mode under the umask only when creating a new file.
pub(super) fn regular_write_with_mode(
    parent: &File,
    name: &OsStr,
    display: &Path,
    exclusive: bool,
    mode: Mode,
) -> io::Result<File> {
    let mut flags = NOFOLLOW | OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_NONBLOCK;
    if exclusive {
        flags |= OFlag::O_EXCL;
    }
    #[cfg(test)]
    if let Some(error) = FAIL_REGULAR_WRITE_OPEN.take() {
        return Err(error.into());
    }
    let fd = retrying(|| openat(parent, name, flags, mode))?;
    super::refuse_non_sole_regular(File::from(fd), display, "a writable structural file")
}

/// An interrupted mutation may already have consumed the source name.
/// Only a retry's `ENOENT` permits checking whether the operation completed.
fn retry_mutation(
    call: impl Fn() -> nix::Result<()>,
    completed: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    match call() {
        Err(Errno::EINTR) => {}
        result => return result.map_err(Into::into),
    }
    match retrying(call) {
        Err(Errno::ENOENT) if completed()? => Ok(()),
        result => result.map_err(Into::into),
    }
}

/// Move the open staged file between two held directories. Keep its descriptor
/// live so a different file at the destination cannot reuse its inode.
pub(crate) fn rename_file(
    staged: &File,
    from_directory: &File,
    from: &OsStr,
    to_directory: &File,
    to: &OsStr,
) -> io::Result<()> {
    retry_mutation(
        || renameat(from_directory, from, to_directory, to),
        || entry_matches_file(staged, to_directory, to),
    )
}

/// Move a leaf within the held directory without replacing an existing entry.
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "native descriptor-relative no-replace rename within a held directory; shared directory descriptor and owned NUL-terminated leaf names"
)]
pub(crate) fn native_no_replace(directory: &File, from: &CString, to: &CString) -> io::Result<()> {
    // SAFETY: directory is held open; both pointers are owned,
    // NUL-terminated strings alive throughout the syscall. No pointer is retained.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            directory.as_raw_fd(),
            from.as_ptr(),
            directory.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    rename_result(result)
}

/// Move a leaf within the held directory without replacing an existing entry.
#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "native descriptor-relative exclusive rename within a held directory with the shared directory descriptor and owned NUL-terminated leaf names"
)]
pub(crate) fn native_no_replace(directory: &File, from: &CString, to: &CString) -> io::Result<()> {
    // SAFETY: directory is held open; both pointers refer to owned
    // NUL-terminated leaf names alive throughout the call. No pointer is retained.
    let result = unsafe {
        libc::renameatx_np(
            directory.as_raw_fd(),
            from.as_ptr(),
            directory.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    rename_result(result.into())
}

/// Capture the native rename error before another call can change errno.
fn rename_result(result: libc::c_long) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Check whether the leaf still names the held file without following a symlink.
pub(super) fn entry_matches_file(file: &File, directory: &File, name: &OsStr) -> io::Result<bool> {
    let expected = retrying(|| fstat(file))?;
    let actual = stat(directory, name)?;
    Ok((actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino))
}

/// Remove a non-directory name under a held directory.
pub(crate) fn unlink_file(directory: &File, name: &OsStr) -> io::Result<()> {
    retry_mutation(
        || unlinkat(directory, name, UnlinkatFlags::NoRemoveDir),
        || Ok(true), // Absence alone satisfies unlink.
    )
}

/// Open the regular file `name` directly under `parent` for reading,
/// with the parent's [`super::open_regular_read`] discipline.
///
/// # Errors
/// Whatever `openat` reports (including `NotFound` and `ELOOP`), or
/// `InvalidData` naming `display` when the descriptor is not a regular
/// file.
pub(crate) fn regular_read(parent: &File, name: &OsStr, display: &Path) -> io::Result<File> {
    let file = File::from(retrying(|| {
        openat(
            parent,
            name,
            NOFOLLOW | OFlag::O_RDONLY | OFlag::O_NONBLOCK,
            Mode::empty(),
        )
    })?);
    super::refuse_non_regular(file, display)
}

/// The kind of `name` under `parent`, from a non-following `fstatat`.
///
/// On 32-bit glibc targets whose libc build keeps 32-bit time and file
/// offsets (libc 0.2's default there), nix's `fstatat` reaches the narrow
/// `fstatat`, which fails with `EOVERFLOW` for an inode number or size
/// that does not fit, where Rust std uses `statx` or `fstatat64`. No such
/// target is built or tested; the error is reported like any other.
///
/// # Errors
/// Whatever `fstatat` reports, `NotFound` included.
pub(crate) fn kind(parent: &File, name: &OsStr) -> io::Result<EntryKind> {
    Ok(stat_kind(&stat(parent, name)?))
}

/// Stat `name` under the held directory without following a symlink.
pub(super) fn stat(parent: &File, name: &OsStr) -> io::Result<FileStat> {
    Ok(retrying(|| {
        fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW)
    })?)
}

/// Wait for a Linux rename holding this directory's inode lock to finish.
#[cfg(target_os = "linux")]
pub(super) fn wait_for_rename(parent: &File) -> io::Result<()> {
    // The first readdir on a fresh stream calls getdents, whose directory
    // iteration takes the inode lock shared. Rename holds it exclusively
    // through the dcache update. One raw read suffices, even at end of stream.
    loop {
        let mut entries = DirStream::open_fresh(parent)?;
        match entries.next().transpose() {
            // DirStream ends after an error, so retry with a fresh stream.
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result.map(|_| ()),
        }
    }
}

pub(crate) fn stat_kind(stat: &FileStat) -> EntryKind {
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFDIR => EntryKind::Directory,
        libc::S_IFREG => EntryKind::Regular,
        libc::S_IFLNK => EntryKind::Symlink,
        _ => EntryKind::Other,
    }
}

/// Whether `name` directly under `parent` is a symlink, without following
/// it. An absent `name` is `Ok(false)`: the structural-directory guards
/// that share this let a missing directory through to the caller's own
/// handling. Every other `fstatat` failure is the caller's to refuse —
/// treating one as "not a symlink" would fail open.
///
/// # Errors
/// Whatever `fstatat` reports, except `NotFound`.
pub(crate) fn is_symlink(parent: &File, name: &OsStr) -> io::Result<bool> {
    match kind(parent, name) {
        Ok(found) => Ok(found == EntryKind::Symlink),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Iterate names through a fresh reader of the pinned directory.
/// Its independent open file description leaves the held handle's offset alone.
pub(crate) fn entry_names(parent: &File) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
    Ok(stream::entries(DirStream::open_fresh(parent)?).map(|entry| entry.map(|entry| entry.name)))
}

/// Uses the stream kind or stats the name without following links.
fn listed_kind(parent: &File, name: &OsStr, reported: Option<EntryKind>) -> io::Result<EntryKind> {
    match reported {
        Some(found) => Ok(found),
        None => kind(parent, name),
    }
}

/// Lists entries with the inode reported by the pinned parent directory.
///
/// # Errors
/// Opening the fresh directory stream can fail. Each entry keeps its own
/// read or stat error.
pub(crate) fn entries_with_inodes(
    parent: &File,
) -> io::Result<impl Iterator<Item = io::Result<(OsString, EntryKind, u64)>>> {
    Ok(
        stream::entries(DirStream::open_fresh(parent)?).map(|entry| {
            let entry = entry?;
            let found = listed_kind(parent, &entry.name, entry.kind)?;
            Ok((entry.name, found, entry.ino))
        }),
    )
}

/// Reads a symbolic link directly under the pinned parent.
///
/// # Errors
/// Returns the error from `readlinkat` if the entry cannot be read as a link.
pub(crate) fn read_link(parent: &File, name: &OsStr) -> io::Result<OsString> {
    Ok(retrying(|| readlinkat(parent, name))?)
}

/// Finds the first entry outside an unmarked root's initial layout.
/// Only empty structural directories and an empty, singly linked regular
/// `lock` may precede the marker. Report a directory's first occupant by name.
pub(crate) fn find_unexpected_initial_entry(
    root: &File,
    directories: &[&str],
) -> io::Result<Option<PathBuf>> {
    for name in entry_names(root)? {
        let name = name?;
        #[cfg(test)]
        super::before_directory_open(Path::new(&name));
        let metadata = match stat(root, &name) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if name == "lock" {
            if stat_kind(&metadata) == EntryKind::Regular
                && metadata.st_nlink == 1
                && metadata.st_size == 0
            {
                continue;
            }
        } else if directories.iter().any(|dir| name == *dir)
            && stat_kind(&metadata) == EntryKind::Directory
        {
            let child = directory(root, &name)?;
            if let Some(entry) = entry_names(&child)?.next() {
                return Ok(Some(Path::new(&name).join(entry?)));
            }
            continue;
        }
        return Ok(Some(name.into()));
    }
    Ok(None)
}

/// Collect the entries of a pinned directory without their metadata.
pub(crate) fn names(parent: &File) -> io::Result<Vec<OsString>> {
    entry_names(parent)?.collect()
}

/// Collect at most `limit + 1` names, with an extra name indicating truncation.
pub(crate) fn names_bounded(parent: &File, limit: usize) -> io::Result<Vec<OsString>> {
    entry_names(parent)?.take(limit.saturating_add(1)).collect()
}

/// List the pinned directory from the beginning, excluding `.` and `..`.
/// Each entry's kind is taken from the stream or determined by a
/// non-following [`kind`] relative to the same pinned directory.
/// An error from the stream is yielded once and ends the listing.
///
/// # Errors
/// The stream failed to open or rewind. Each entry keeps its own
/// read or stat error.
///
/// # Safety
/// Until this call returns, no operation outside the stream may change
/// the directory's open file description's offset or status flags through
/// any descriptor. Operations such as `fstatat` or `openat` with the
/// handle as dirfd are permitted.
#[expect(
    unsafe_code,
    reason = "full listings stream a duplicate of the caller's readable directory descriptor"
)]
pub(crate) unsafe fn list(directory: &File) -> io::Result<Vec<io::Result<Listed>>> {
    let mut listed = Vec::new();
    // SAFETY: the caller preserves the shared offset and status flags
    // while this function holds the stream. The stats use only fstatat.
    let entries = unsafe { stream::open_rewound(directory) }?;
    for entry in through_first_error(entries) {
        match entry {
            Err(error) => listed.push(Err(error)),
            Ok(stream::Entry {
                name, kind: found, ..
            }) => {
                let found = listed_kind(directory, &name, found);
                listed.push(Ok((name, found)));
            }
        }
    }
    Ok(listed)
}

type Statted = (OsString, io::Result<FileStat>);

/// Stat up to `limit` entries from the readable descriptor, excluding
/// `.` and `..`. An extra name marks the list as capped without statting it.
///
/// # Errors
/// The stream failed to open or read. Each entry keeps its own stat error.
///
/// # Safety
/// Until this call returns, the caller must uphold the same offset and
/// status flag requirements as for [`list`].
#[expect(
    unsafe_code,
    reason = "bounded listings stream a duplicate of the caller's readable directory descriptor"
)]
pub(crate) unsafe fn list_bounded(
    directory: &File,
    limit: usize,
) -> io::Result<(Vec<Statted>, bool)> {
    // SAFETY: the caller preserves the shared offset and status flags.
    // stat_bounded only uses the handle for fstatat and drops the stream.
    let entries = unsafe { stream::open_rewound(directory) }?;
    let names = entries.map(|entry| entry.map(|entry| entry.name));
    stat_bounded(directory, names, limit)
}

fn stat_bounded(
    directory: &File,
    names: impl IntoIterator<Item = io::Result<OsString>>,
    limit: usize,
) -> io::Result<(Vec<Statted>, bool)> {
    let mut listed = Vec::new();
    for name in through_first_error(names) {
        let name = name?;
        if listed.len() == limit {
            return Ok((listed, true));
        }
        let stat = stat(directory, &name);
        listed.push((name, stat));
    }
    Ok((listed, false))
}

/// Yield `entries` up to and including the first `Err`, then stop
/// without asking the source for another item.
///
/// The directory reader already ends at its first failure, as
/// `std::fs::ReadDir` does; this makes the rule the listing's own, so a
/// reader that retried after a failure (nix's does) could neither loop on
/// a persistent one (`EIO`, `ESTALE`) nor block on a hung filesystem after
/// it. The failure itself is still yielded for the caller to report.
fn through_first_error<T, E, I: IntoIterator<Item = Result<T, E>>>(
    entries: I,
) -> ThroughFirstError<I::IntoIter> {
    ThroughFirstError {
        entries: entries.into_iter(),
        failed: false,
    }
}

/// [`through_first_error`]'s iterator.
struct ThroughFirstError<I> {
    entries: I,
    failed: bool,
}

impl<T, E, I: Iterator<Item = Result<T, E>>> Iterator for ThroughFirstError<I> {
    type Item = Result<T, E>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let entry = self.entries.next()?;
        self.failed = entry.is_err();
        Some(entry)
    }
}

/// Retry `call` on `EINTR`, as std's `cvt_r` does for interrupted syscalls.
pub(super) fn retrying<T>(mut call: impl FnMut() -> nix::Result<T>) -> nix::Result<T> {
    loop {
        match call() {
            Err(Errno::EINTR) => {}
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests;
