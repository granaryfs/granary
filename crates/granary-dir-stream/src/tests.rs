// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the directory stream. Out-of-line: the crate's
//! non-test artifact has consumers (`granary-client` and `granary-server`
//! list through it),
//! so the tests live at `tests.rs` beside the one module they exercise,
//! the sibling-directory form.
//!
//! [`ScratchDir`] removes the directory holding each fixture on drop.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;

use super::libc_stream::fault;
use super::{DirRecord, DirStream};

/// A uniquely named directory under the system temporary directory,
/// removed on drop.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        #[expect(
            clippy::disallowed_methods,
            reason = "the workspace's lint policy bans `std::process::id` as AMBIENT INPUT, because the preimage \
                      of a hashed or signed value must take a `WriterIdentity` instead. Here it is a \
                      SCRATCH-DIRECTORY NAME and nothing else (`granary-dir-stream-test-<pid>-<counter>` under \
                      the temp dir, created and removed by this fixture), and it is load-bearing for correctness \
                      there: the counter beside it is per-process, and every test binary runs in its own process, \
                      so without the pid two concurrent runs generate the same name and share one directory. It \
                      reaches no hashed or signed value, and nothing under test reads it"
        )]
        let path = std::env::temp_dir().join(format!(
            "granary-dir-stream-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap_or_else(|error| panic!("{error}"));
        Self(path)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Open a readable directory descriptor with `O_DIRECTORY` and `O_CLOEXEC`.
/// The fixture trusts its scratch path and follows symlinks.
fn open_directory(path: &Path) -> io::Result<OwnedFd> {
    Ok(open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?)
}

/// An empty regular file `name` under `root`, created with the caller's
/// umask: the tests list names, not contents.
fn touch(root: &Path, name: &OsStr) {
    let file = open(
        &root.join(name),
        OFlag::O_CREAT | OFlag::O_WRONLY | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )
    .unwrap_or_else(|error| panic!("{error}"));
    drop(file);
}

#[expect(
    unsafe_code,
    reason = "the stream takes ownership of a freshly opened fixture descriptor with no aliases"
)]
fn open_stream(path: &Path) -> io::Result<DirStream> {
    let fd = open_directory(path)?;
    // SAFETY: this open created a new file description with no aliases.
    unsafe { DirStream::from_owned(fd) }
}

/// Probe the descriptor's original file identity, even if another test
/// reused its number. The fixture is the only opener of that inode.
#[expect(
    unsafe_code,
    reason = "fstat probes the descriptor number without borrowing a possibly closed descriptor"
)]
fn fd_identity(fd: RawFd) -> io::Result<(libc::dev_t, libc::ino_t)> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the output points to writable storage for a stat.
    // fstat accepts a stale descriptor number and reports EBADF if free.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized the output.
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_dev, stat.st_ino))
}

fn assert_fd_closed(fd: RawFd, original: (libc::dev_t, libc::ino_t)) {
    match fd_identity(fd) {
        Ok(identity) => assert_ne!(identity, original, "the original descriptor is still open"),
        Err(error) => assert_eq!(error.raw_os_error(), Some(libc::EBADF)),
    }
}

/// List the fixture independently to get the raw `d_type` bytes.
/// `std::fs::DirEntry::file_type` can stat an entry with `DT_UNKNOWN`.
#[expect(
    unsafe_code,
    reason = "an independent opendir/readdir listing supplies the raw d_type oracle"
)]
fn libc_entry_types(path: &Path) -> BTreeMap<Vec<u8>, u8> {
    struct OpenDir(NonNull<libc::DIR>);

    impl Drop for OpenDir {
        fn drop(&mut self) {
            // SAFETY: this guard owns the live stream and closes it once.
            let _ = unsafe { libc::closedir(self.0.as_ptr()) };
        }
    }

    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is a live NUL-terminated string for the call.
    let dir = unsafe { libc::opendir(path.as_ptr()) };
    let dir =
        OpenDir(NonNull::new(dir).unwrap_or_else(|| panic!("{}", io::Error::last_os_error())));

    let mut entries = BTreeMap::new();
    loop {
        Errno::clear();
        // SAFETY: the stream is live and used only by this thread.
        let record = unsafe { libc::readdir(dir.0.as_ptr()) };
        if record.is_null() {
            assert_eq!(Errno::last_raw(), 0, "readdir failed");
            return entries;
        }
        // SAFETY: readdir returned a live record with a NUL-terminated
        // name. Read only those fields and copy the name before the next
        // call, since the record may be shorter than a full dirent.
        let (name, d_type) = unsafe {
            let name = CStr::from_ptr((&raw const (*record).d_name).cast());
            (name.to_bytes().to_vec(), (*record).d_type)
        };
        assert!(entries.insert(name, d_type).is_none(), "repeated entry");
    }
}

/// Plant six hundred ~200-byte names, a directory and a link under
/// `root`, enough to span several glibc 32 KiB `readdir` fills and many
/// macOS 4 KiB fills, and return every entry's raw `d_type` as an
/// independent listing reports it.
fn plant_refill_sized_listing(root: &Path) -> BTreeMap<Vec<u8>, u8> {
    for index in 0..600 {
        let mut name = format!("entry-{index:04}-").into_bytes();
        name.resize(200, b'x');
        touch(root, OsStr::from_bytes(&name));
    }
    fs::create_dir(root.join("sub")).unwrap();
    symlink("sub", root.join("link")).unwrap();
    let expected = libc_entry_types(root);
    assert_eq!(expected.len(), 604);
    expected
}

/// The transferred descriptor must survive multiple readdir buffer
/// fills and close on drop.
#[test]
#[expect(
    unsafe_code,
    reason = "transfer the descriptor whose lifetime this test observes across refills"
)]
fn a_listing_keeps_the_fd_across_refills_and_closes_it_on_drop() {
    let scratch = ScratchDir::new();
    let mut expected = plant_refill_sized_listing(&scratch.0);

    let fd = open_directory(&scratch.0).unwrap();
    let raw = fd.as_raw_fd();
    let original = fd_identity(raw).unwrap();
    // SAFETY: the just-opened descriptor has no aliases.
    let mut stream = unsafe { DirStream::from_owned(fd) }.unwrap();
    assert_eq!(fd_identity(raw).unwrap(), original);
    for record in &mut stream {
        let record = record.unwrap();
        let kind = expected
            .remove(record.name.as_bytes())
            .unwrap_or_else(|| panic!("unexpected or repeated entry: {:?}", record.name));
        assert_eq!(record.d_type, kind, "wrong d_type for {:?}", record.name);
    }
    assert!(expected.is_empty(), "some entries were skipped");
    assert_eq!(fd_identity(raw).unwrap(), original);
    drop(stream);
    assert_fd_closed(raw, original);
}

/// The stream yields `.` and `..` as records, for the caller to handle:
/// the verifier drops them, and a caller that must see them counts them.
#[test]
fn a_stream_reports_the_dot_entries() {
    let scratch = ScratchDir::new();
    touch(&scratch.0, OsStr::new("file"));
    let records = open_stream(&scratch.0)
        .unwrap_or_else(|error| panic!("{error}"))
        .collect::<io::Result<Vec<DirRecord>>>()
        .unwrap_or_else(|error| panic!("{error}"));
    let mut dot_entries: Vec<&[u8]> = records
        .iter()
        .map(|record| record.name.as_bytes())
        .filter(|name| matches!(*name, b"." | b".."))
        .collect();
    dot_entries.sort_unstable();
    assert_eq!(
        dot_entries,
        [b".".as_slice(), b"..".as_slice()],
        "both structural entries are reported, each exactly once"
    );
}

/// Each record's name is owned bytes, copied before the next read: the
/// records are collected, the stream is dropped — its `DIR*` closed, the
/// buffer it read through gone — and every name still holds exactly the
/// bytes the entry was created with. A name that is not UTF-8 is those
/// bytes too; Linux only, because APFS refuses such names.
#[test]
fn record_names_are_owned_bytes_surviving_the_stream() {
    let scratch = ScratchDir::new();
    let planted: &[&[u8]] = &[
        b"alpha",
        b"beta",
        #[cfg(target_os = "linux")]
        b"odd-\xff\xfe",
    ];
    for name in planted {
        touch(&scratch.0, OsStr::from_bytes(name));
    }
    let records = open_stream(&scratch.0)
        .unwrap()
        .collect::<io::Result<Vec<_>>>()
        .unwrap();
    let mut names: Vec<&[u8]> = records
        .iter()
        .map(|record| record.name.as_bytes())
        .filter(|name| !matches!(*name, b"." | b".."))
        .collect();
    names.sort_unstable();
    assert_eq!(names, planted);
}

#[test]
#[expect(
    unsafe_code,
    reason = "offer a regular file descriptor to verify it closes on refusal"
)]
fn a_stream_refusing_a_regular_file_closes_the_descriptor() {
    let scratch = ScratchDir::new();
    let path = scratch.0.join("file");
    touch(&scratch.0, OsStr::new("file"));
    let file = File::open(&path).unwrap();
    let raw = file.as_raw_fd();
    let original = fd_identity(raw).unwrap();
    // SAFETY: the just-opened descriptor has no aliases.
    let error = unsafe { DirStream::from_owned(file.into()) }.expect_err("regular file");
    assert_fd_closed(raw, original);
    assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
}

/// Whether this process can list a directory with all permissions removed.
fn bypasses_permissions() -> bool {
    let probe = ScratchDir::new();
    fs::set_permissions(&probe.0, fs::Permissions::from_mode(0o000)).unwrap();
    let bypass = fs::read_dir(&probe.0).is_ok();
    fs::set_permissions(&probe.0, fs::Permissions::from_mode(0o755)).unwrap();
    bypass
}

#[test]
fn a_directory_with_read_but_no_search_lists() {
    if bypasses_permissions() {
        eprintln!("skipping read-without-search test: process bypasses directory permissions");
        return;
    }
    let scratch = ScratchDir::new();
    let sub = scratch.0.join("sub");
    fs::create_dir(&sub).unwrap();
    touch(&sub, OsStr::new("file"));
    let original = fs::metadata(&sub).unwrap().permissions();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o400)).unwrap();
    let records = open_stream(&sub).and_then(Iterator::collect::<io::Result<Vec<_>>>);
    fs::set_permissions(&sub, original).unwrap();
    assert!(
        records
            .unwrap()
            .iter()
            .any(|record| record.name.as_bytes() == b"file"),
        "a directory that is readable but not searchable must still list"
    );
}

/// A new stream over the same description starts where the drained
/// stream left it. Rewinding belongs to the caller.
#[test]
#[expect(
    unsafe_code,
    reason = "open two streams sequentially over the same fixture file description"
)]
fn a_stream_starts_at_the_current_directory_offset() {
    let scratch = ScratchDir::new();
    touch(&scratch.0, OsStr::new("file"));
    let held = open_directory(&scratch.0).unwrap();
    let names = |records: Vec<DirRecord>| -> BTreeSet<Vec<u8>> {
        records
            .into_iter()
            .map(|record| record.name.into_bytes())
            .collect()
    };

    // Draining a fresh `.` to EOF while the held description is at its
    // start must leave the held offset alone: a stream that shared the
    // caller's description would leave the held listing below empty.
    let drained = names(
        DirStream::open_fresh(&held)
            .unwrap()
            .collect::<io::Result<Vec<_>>>()
            .unwrap(),
    );
    let every_entry = BTreeSet::from([b".".to_vec(), b"..".to_vec(), b"file".to_vec()]);
    assert_eq!(drained, every_entry);

    let duplicate = held.try_clone().unwrap();
    // SAFETY: held is idle until the first stream is collected and dropped.
    let first = unsafe { DirStream::from_owned(duplicate) }
        .unwrap()
        .collect::<io::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        names(first),
        every_entry,
        "the held description still lists every entry from its start"
    );

    // A fresh `.` is a description of its own: it lists from the first
    // entry although the held description is at EOF, and leaves the
    // held offset where it was.
    let fresh = DirStream::open_fresh(&held)
        .unwrap()
        .collect::<io::Result<Vec<_>>>()
        .unwrap();
    assert!(fresh.iter().any(|record| record.name.as_bytes() == b"file"));

    // SAFETY: the first stream was dropped by collect, the fresh stream
    // read its own description, and held is now the only descriptor of
    // this description.
    let mut second = unsafe { DirStream::from_owned(held) }.unwrap();
    assert!(
        second.next().is_none(),
        "the directory offset is already at EOF"
    );
}

/// The safe constructor lists a directory that takes several `readdir`
/// buffer fills, every record once with the `d_type` an independent
/// listing reports, and leaves the caller's descriptor open and its own.
#[test]
fn a_fresh_stream_lists_a_large_directory_across_refills() {
    let scratch = ScratchDir::new();
    let mut expected = plant_refill_sized_listing(&scratch.0);

    let held = open_directory(&scratch.0).unwrap();
    let original = fd_identity(held.as_raw_fd()).unwrap();
    for record in DirStream::open_fresh(&held).unwrap() {
        let record = record.unwrap();
        let kind = expected
            .remove(record.name.as_bytes())
            .unwrap_or_else(|| panic!("unexpected or repeated entry: {:?}", record.name));
        assert_eq!(record.d_type, kind, "wrong d_type for {:?}", record.name);
    }
    assert!(expected.is_empty(), "some entries were skipped");
    assert_eq!(fd_identity(held.as_raw_fd()).unwrap(), original);
}

/// A name that is not UTF-8 comes through the safe constructor as the
/// exact bytes it was created with. Linux only: APFS refuses such names.
#[cfg(target_os = "linux")]
#[test]
fn a_fresh_stream_reports_a_non_utf8_name_as_its_bytes() {
    let scratch = ScratchDir::new();
    touch(&scratch.0, OsStr::from_bytes(b"odd-\xff\xfe"));
    let held = open_directory(&scratch.0).unwrap();
    let names: Vec<Vec<u8>> = DirStream::open_fresh(&held)
        .unwrap()
        .map(|record| record.unwrap().name.into_bytes())
        .filter(|name| !matches!(name.as_slice(), b"." | b".."))
        .collect();
    assert_eq!(names, [b"odd-\xff\xfe".to_vec()]);
}

/// An `openat` the kernel refuses is returned as its error: a held
/// descriptor of a regular file has no `.` to open. The caller's
/// descriptor is borrowed, so it stays open.
#[test]
fn a_fresh_open_refused_by_openat_returns_the_error() {
    let scratch = ScratchDir::new();
    touch(&scratch.0, OsStr::new("file"));
    let file = File::open(scratch.0.join("file")).unwrap();
    let original = fd_identity(file.as_raw_fd()).unwrap();
    let error = DirStream::open_fresh(&file).expect_err("a regular file has no `.`");
    assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
    assert_eq!(fd_identity(file.as_raw_fd()).unwrap(), original);
}

#[test]
fn a_fresh_open_retries_interrupted_fdopendir() {
    let scratch = ScratchDir::new();
    touch(&scratch.0, OsStr::new("entry"));
    let held = open_directory(&scratch.0).unwrap();
    fault::arm_open(libc::EINTR);
    let mut stream = DirStream::open_fresh(&held).unwrap();
    assert!(fault::REFUSED_FD.take().is_some());
    assert!(stream.any(|record| record.unwrap().name.as_bytes() == b"entry"));
}

/// When `fdopendir` refuses the fresh descriptor, that descriptor is
/// closed and the error is returned. The refusal is injected at the
/// `fdopendir` call, which records the descriptor number it was handed;
/// a fresh, read-only `O_DIRECTORY` descriptor gives the real call no
/// reason to fail.
#[test]
fn a_fresh_open_refused_by_fdopendir_closes_the_fresh_descriptor() {
    struct DisarmOpenFault;

    impl Drop for DisarmOpenFault {
        fn drop(&mut self) {
            fault::NEXT_OPEN_ERROR.set(None);
            fault::REFUSED_FD.set(None);
        }
    }

    let scratch = ScratchDir::new();
    let held = open_directory(&scratch.0).unwrap();
    let original = fd_identity(held.as_raw_fd()).unwrap();
    let _disarm = DisarmOpenFault;
    fault::arm_open(libc::ENOMEM);
    let error = DirStream::open_fresh(&held).expect_err("the injected fdopendir refusal");
    assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));
    let refused = fault::REFUSED_FD
        .take()
        .unwrap_or_else(|| panic!("the refusal must be delivered at fdopendir"));
    assert_ne!(
        refused,
        held.as_raw_fd(),
        "fdopendir got a fresh descriptor"
    );
    assert_fd_closed(refused, original);
    assert_eq!(fd_identity(held.as_raw_fd()).unwrap(), original);
}

/// An injected null return with `errno = EIO`, delivered at the
/// `readdir` call boundary, ends the stream: the failure is yielded once
/// and the polls after it call nothing — no `readdir`, no errno accessor
/// — where nix's `Dir` iterator reads again after an error and can loop
/// on a persistent one. The fault is one-shot and the two counts are
/// pinned at the boundary (the failing read is the third), so a fault
/// that bypassed the production null handling — or a stream that dropped
/// its `ended = true`, or one that kept clearing errno first — would
/// move one of them.
#[test]
fn a_read_error_ends_the_stream_and_nothing_is_called_after_it() {
    struct DisarmReadFault;

    impl Drop for DisarmReadFault {
        fn drop(&mut self) {
            fault::NEXT_ERROR.set(None);
        }
    }

    let scratch = ScratchDir::new();
    for name in ["a", "b", "c"] {
        touch(&scratch.0, OsStr::new(name));
    }
    let reads_before = fault::reads();
    let mut stream = open_stream(&scratch.0).unwrap_or_else(|error| panic!("{error}"));
    for _ in 0..2 {
        stream
            .next()
            .unwrap_or_else(|| panic!("two records precede the injected failure"))
            .unwrap_or_else(|error| panic!("{error}"));
    }
    let _disarm = DisarmReadFault;
    fault::arm(libc::EIO);
    let error = stream
        .next()
        .unwrap_or_else(|| panic!("the injected failure"))
        .expect_err("EIO after two records");
    assert_eq!(error.raw_os_error(), Some(libc::EIO));
    assert_eq!(
        fault::reads() - reads_before,
        3,
        "the failure must be delivered at the readdir call boundary, as the third read"
    );
    let (reads, errno_calls) = (fault::reads(), fault::errno_calls());
    assert!(stream.next().is_none());
    assert!(stream.next().is_none());
    assert_eq!(
        (fault::reads(), fault::errno_calls()),
        (reads, errno_calls),
        "a poll after the failure must call neither readdir nor the errno accessor"
    );
}
