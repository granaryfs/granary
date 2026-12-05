// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The directory stream [`super::list`] reads.
//!
//! A directory record is variable-length: libc's records may end well
//! before `size_of::<dirent>()`, so forming a `&dirent` to one can reach
//! past its allocation, which is undefined behaviour. nix 0.31.3's `Dir`
//! forms exactly that reference on every platform and leaks its
//! descriptor when `fdopendir` fails, and rustix 1.1.6's libc backend
//! forms it too. rustix's `linux_raw` backend does not, but which backend
//! a build gets is decided by rustix's features and cfgs, which a
//! downstream build can change by feature unification; this crate cannot
//! test for it. So every unix target uses the one reader below, over
//! `fdopendir`/`readdir`, reading `d_name` and `d_type` through raw field
//! pointers as Rust std's Linux `ReadDir::next` does
//! (library/std/src/sys/fs/unix.rs, rustc 1.97.1: `readdir64` on
//! glibc Linux, `readdir` on musl and elsewhere). std's macOS branch uses
//! `readdir_r` into an owned `dirent`; `readdir_r` is deprecated there,
//! and `readdir` read field-by-field is sound on every target this crate
//! builds.
//!
//! The reader works on a close-on-exec duplicate of the held descriptor
//! (`File::try_clone` duplicates with `F_DUPFD_CLOEXEC`) rather than a
//! fresh `openat(".")`, which would need search permission the listing
//! itself never needed. It rewinds the duplicate first, because the
//! duplicate shares the held descriptor's position, and it ends at its
//! first failure, as std's `ReadDir` does.
//!
//! An error is whatever libc's `readdir` reports through `errno`; a libc
//! that maps a kernel error to end-of-stream (glibc treats `ENOENT` from
//! `getdents64` as the end, for a directory removed while open) does so
//! here exactly as it does for `std::fs::read_dir`, which this listing
//! replaced.

use std::ffi::OsString;

use super::EntryKind;

/// One directory entry other than `.` and `..`: its name, and its kind
/// when the stream reported one (`None`: the caller decides it by a
/// non-following stat).
pub(super) struct Entry {
    pub(super) name: OsString,
    pub(super) kind: Option<EntryKind>,
}

pub(super) use libc_stream::open;

/// The kind a record's `d_type` states, or `None` when the caller must
/// decide it by a non-following stat. As Rust std's `DirEntry::file_type`
/// (library/std/src/sys/fs/unix.rs, rustc 1.97.1): the seven named types
/// are taken as stated, and every other value, `DT_UNKNOWN`, `DT_WHT` or
/// one this libc does not name, falls back to the stat.
pub(super) fn kind_of(d_type: u8) -> Option<EntryKind> {
    match d_type {
        libc::DT_DIR => Some(EntryKind::Directory),
        libc::DT_REG => Some(EntryKind::Regular),
        libc::DT_LNK => Some(EntryKind::Symlink),
        libc::DT_FIFO | libc::DT_CHR | libc::DT_BLK | libc::DT_SOCK => Some(EntryKind::Other),
        _ => None,
    }
}

/// The reader: the one audited FFI boundary for listing a held directory
/// descriptor.
#[expect(
    unsafe_code,
    reason = "listing a held directory descriptor needs fdopendir/readdir/closedir FFI, \
              because nix and rustix's libc backend both form a full dirent reference to a \
              variable-length record; this module is the single audited boundary for those \
              calls and reads fields by raw pointer as Rust std's ReadDir does"
)]
mod libc_stream {
    use std::ffi::{CStr, OsStr};
    use std::fs::File;
    use std::io;
    use std::marker::PhantomData;
    use std::os::fd::{AsRawFd as _, IntoRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::ptr::NonNull;

    use nix::errno::Errno;

    use super::Entry;

    // The same selection as Rust std's sys/fs/unix.rs: glibc Linux reads
    // `dirent64` records through `readdir64`; musl and other targets read
    // `dirent` through `readdir`.
    #[cfg(not(all(target_os = "linux", not(target_env = "musl"))))]
    use libc::readdir;
    #[cfg(all(target_os = "linux", not(target_env = "musl")))]
    use libc::readdir64 as readdir;

    /// An open `DIR*`, closed on drop. `readdir` on one `DIR*` from two
    /// threads is a data race, and libc 0.2 still declares `DIR` `Send`
    /// and `Sync` (deprecated impls), so `NonNull<DIR>` alone would be
    /// both. The raw-pointer marker makes `Stream` neither: it is opened,
    /// read and dropped on one thread.
    pub(in crate::fsguard::at) struct Stream {
        dir: NonNull<libc::DIR>,
        ended: bool,
        _single_thread: PhantomData<*const ()>,
    }

    /// A stream over `directory`, from its first entry.
    ///
    /// # Errors
    /// The duplicate failed, or `fdopendir` refused it (the duplicate is
    /// then closed: it is released to the stream only on success).
    pub(in crate::fsguard::at) fn open(directory: &File) -> io::Result<Stream> {
        let duplicate = OwnedFd::from(directory.try_clone()?);
        // SAFETY: `duplicate` is an open descriptor this function owns.
        // On failure fdopendir leaves it open and `duplicate` closes it
        // when dropped; on success the stream owns it from here, so it is
        // released from `duplicate` below and closed only by `closedir`.
        let dir = unsafe { libc::fdopendir(duplicate.as_raw_fd()) };
        let Some(dir) = NonNull::new(dir) else {
            return Err(io::Error::last_os_error());
        };
        let _owned_by_stream = duplicate.into_raw_fd();
        // SAFETY: `dir` is the live stream just opened. The duplicate
        // shares the held descriptor's position, so the listing starts
        // from the first entry whatever an earlier reader left behind.
        unsafe { libc::rewinddir(dir.as_ptr()) };
        Ok(Stream {
            dir,
            ended: false,
            _single_thread: PhantomData,
        })
    }

    impl Iterator for Stream {
        type Item = io::Result<Entry>;

        fn next(&mut self) -> Option<Self::Item> {
            loop {
                if self.ended {
                    return None;
                }
                // `readdir` reports an error only through errno, so it is
                // cleared first to tell an error from the end.
                Errno::clear();
                // SAFETY: `self.dir` is live until drop and read from one
                // thread: the `PhantomData<*const ()>` marker makes
                // `Stream` neither `Send` nor `Sync`.
                let record = unsafe { readdir(self.dir.as_ptr()) };
                if record.is_null() {
                    self.ended = true;
                    return match Errno::last_raw() {
                        0 => None,
                        error => Some(Err(io::Error::from_raw_os_error(error))),
                    };
                }
                // SAFETY: as Rust std's `ReadDir::next`: the record may be
                // shorter than `size_of::<dirent>()`, so no `&dirent` is
                // formed. `&raw const (*record).d_name` is only a byte
                // offset to the field, `d_name` is NUL-terminated within
                // the record, and `(*record).d_type` reads that one byte.
                // The name is copied before the next `readdir` reuses the
                // record.
                let (name, d_type) = unsafe {
                    (
                        CStr::from_ptr((&raw const (*record).d_name).cast()),
                        (*record).d_type,
                    )
                };
                let name = name.to_bytes();
                if matches!(name, b"." | b"..") {
                    continue;
                }
                return Some(Ok(Entry {
                    name: OsStr::from_bytes(name).to_owned(),
                    kind: super::kind_of(d_type),
                }));
            }
        }
    }

    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: `self.dir` is live and closed exactly once, here;
            // closing it closes the duplicate it owns.
            let _ = unsafe { libc::closedir(self.dir.as_ptr()) };
        }
    }
}
