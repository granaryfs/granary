// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Raw directory records from an owned descriptor, starting at its
//! current offset.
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
//! [`DirStream::from_owned`] passes the descriptor to `fdopendir` and
//! transfers ownership on success. POSIX and Darwin leave the stream's
//! behavior undefined if a caller changes the state of the open file
//! description through an alias. The constructor requires the caller
//! to preserve that state while the stream is live.
//!
//! The stream ends at its first failure, as std's `ReadDir` does: a
//! caller that keeps polling after an `Err` gets `None`, never another
//! `readdir` — nix's iterator reads again after an error and can loop on
//! a persistent `EIO`. Every record is yielded, `.` and `..` included,
//! with its raw `d_type` byte: what a caller does with the dot entries
//! and which `d_type` values it takes as stated are its own decision. An
//! error is whatever libc's `readdir` reports through `errno`; a libc
//! that maps a kernel error to end-of-stream (glibc treats `ENOENT` from
//! `getdents64` as the end, for a directory removed while open) does so
//! here exactly as it does for `std::fs::read_dir`.

pub use libc_stream::{DirRecord, DirStream};

/// The reader: this crate's one audited FFI boundary for listing a held
/// directory descriptor, and its whole public surface.
#[expect(
    unsafe_code,
    reason = "listing a held directory descriptor needs fdopendir/readdir/closedir FFI, \
              because nix and rustix's libc backend both form a full dirent reference to a \
              variable-length record; this module is the single audited boundary for those \
              calls and reads fields by raw pointer as Rust std's ReadDir does"
)]
mod libc_stream {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::os::fd::{AsRawFd as _, IntoRawFd as _, OwnedFd};
    use std::ptr::NonNull;

    use nix::errno::Errno;

    // The same selection as Rust std's sys/fs/unix.rs: glibc Linux reads
    // `dirent64` records through `readdir64`; musl and other targets read
    // `dirent` through `readdir`. The record type follows the symbol in
    // the same two cfg branches: `readdir64` returns `*mut dirent64`,
    // `readdir` returns `*mut dirent`, and the two types are not the same
    // struct.
    #[cfg(not(all(target_os = "linux", not(target_env = "musl"))))]
    use libc::readdir;
    #[cfg(all(target_os = "linux", not(target_env = "musl")))]
    use libc::readdir64 as readdir;
    #[cfg(not(all(target_os = "linux", not(target_env = "musl"))))]
    type Record = libc::dirent;
    #[cfg(all(target_os = "linux", not(target_env = "musl")))]
    type Record = libc::dirent64;

    /// One raw directory record: its name and the raw `d_type` byte the
    /// stream reported. `.` and `..` are records like any other.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DirRecord {
        /// The record's name, NUL-terminated bytes copied from the record
        /// before the next `readdir` reuses it.
        pub name: CString,
        /// The record's `d_type` byte, taken as stated: the caller
        /// decides which values it accepts (the seven named types, with
        /// `DT_UNKNOWN`, `DT_WHT` and anything else statted or refused,
        /// per caller).
        pub d_type: u8,
    }

    /// A directory stream that owns the descriptor it reads.
    ///
    /// Not `Send` or `Sync`: `readdir` on one `DIR*` from two threads is
    /// a data race. The `NonNull<libc::DIR>` field is the compile-time
    /// proof — core declares `NonNull` unconditionally `!Send` and
    /// `!Sync`, whatever the target — so the stream is opened, read and
    /// dropped on one thread.
    pub struct DirStream {
        dir: NonNull<libc::DIR>,
        ended: bool,
    }

    impl DirStream {
        /// Open a stream over the supplied directory descriptor.
        /// Rewind the descriptor before calling to list the whole directory.
        ///
        /// On success, `closedir` closes the transferred descriptor
        /// when the stream is dropped.
        ///
        /// # Errors
        /// Returns the error from `fdopendir` on failure. The supplied
        /// [`OwnedFd`] closes the descriptor in that case.
        ///
        /// # Safety
        /// From this call until the stream is dropped, the caller must
        /// ensure that no operation outside the stream changes the open
        /// file description's offset or status flags, including through
        /// duplicates.
        /// Offset-neutral uses of a duplicate, such as `fstatat` or
        /// `openat` with it as the dirfd, are permitted.
        pub unsafe fn from_owned(fd: OwnedFd) -> io::Result<Self> {
            let dir = retrying(|| {
                // SAFETY: fd is open and owned here, and the caller
                // preserves the shared offset and status flags. On
                // failure fdopendir leaves the descriptor with fd.
                let dir = unsafe { libc::fdopendir(fd.as_raw_fd()) };
                NonNull::new(dir).ok_or_else(io::Error::last_os_error)
            })?;
            // Transfer ownership only once fdopendir succeeds.
            let _owned_by_stream = fd.into_raw_fd();
            Ok(Self { dir, ended: false })
        }
    }

    /// Retry an interrupted call, as std does for opens.
    fn retrying<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        loop {
            match call() {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                done => return done,
            }
        }
    }

    impl Iterator for DirStream {
        type Item = io::Result<DirRecord>;

        fn next(&mut self) -> Option<Self::Item> {
            if self.ended {
                return None;
            }
            // `readdir` reports an error only through errno, so it is
            // cleared first to tell an error from the end.
            clear_errno();
            let record = read(self.dir);
            if record.is_null() {
                self.ended = true;
                return match last_error() {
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
            Some(Ok(DirRecord {
                name: CString::from(name),
                d_type,
            }))
        }
    }

    /// One `readdir` call, at the boundary the tests inject a failure
    /// at: the test-only `fault` module makes this return null with its
    /// errno set — the exact shape a failed `readdir` has here — so the
    /// handling after the call runs unchanged.
    fn read(dir: NonNull<libc::DIR>) -> *mut Record {
        #[cfg(test)]
        {
            fault::READS.with(|reads| reads.set(reads.get() + 1));
            if let Some(error) = fault::NEXT_ERROR.take() {
                Errno::set_raw(error);
                return std::ptr::null_mut();
            }
        }
        // SAFETY: `dir` is live until drop and read from one thread:
        // the `NonNull` field makes `DirStream` neither `Send` nor
        // `Sync`.
        unsafe { readdir(dir.as_ptr()) }
    }

    /// Clear errno before the `readdir` call, so a null return can tell
    /// an error from the end. The test seam counts the call, which is
    /// how the post-error test proves a poll after the failure touches
    /// no libc state at all, errno included.
    fn clear_errno() {
        #[cfg(test)]
        fault::ERRNO_CALLS.with(|calls| calls.set(calls.get() + 1));
        Errno::clear();
    }

    /// The errno `readdir` left behind, read once at the null return;
    /// counted through the same seam for the same proof.
    fn last_error() -> i32 {
        #[cfg(test)]
        fault::ERRNO_CALLS.with(|calls| calls.set(calls.get() + 1));
        Errno::last_raw()
    }

    impl Drop for DirStream {
        fn drop(&mut self) {
            // SAFETY: `self.dir` is live and closed exactly once, here;
            // closing it closes the descriptor it owns.
            let _ = unsafe { libc::closedir(self.dir.as_ptr()) };
        }
    }

    impl std::fmt::Debug for DirStream {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("DirStream").finish_non_exhaustive()
        }
    }

    /// The fault seam `read` and the errno accessors consult in test
    /// builds: a one-shot null return with the armed errno, delivered
    /// at the call boundary, and the two counts a test asserts on to
    /// prove the production path calls neither `readdir` nor the errno
    /// accessor after a failure.
    #[cfg(test)]
    pub(crate) mod fault {
        use std::cell::Cell;

        thread_local! {
            /// The errno the next `read` fails with, if any.
            pub(crate) static NEXT_ERROR: Cell<Option<i32>> = const { Cell::new(None) };
            /// How many times `read` ran.
            pub(crate) static READS: Cell<u64> = const { Cell::new(0) };
            /// How many times the production path touched errno through
            /// `clear_errno` and `last_error`.
            pub(crate) static ERRNO_CALLS: Cell<u64> = const { Cell::new(0) };
        }

        /// Arm the next `read` to fail with `errno`, once.
        pub(crate) fn arm(errno: i32) {
            NEXT_ERROR.set(Some(errno));
        }

        /// How many times `read` has run on this thread.
        pub(crate) fn reads() -> u64 {
            READS.with(Cell::get)
        }

        /// How many times the production path has touched errno on this
        /// thread.
        pub(crate) fn errno_calls() -> u64 {
            ERRNO_CALLS.with(Cell::get)
        }
    }
}

#[cfg(test)]
mod tests;
