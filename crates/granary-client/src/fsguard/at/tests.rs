// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use std::ffi::OsStr;
use std::io::Seek as _;
use std::os::unix::ffi::OsStrExt as _;
use std::{fs, io};

use nix::errno::Errno;

use super::{
    EntryKind, Listed, directory, entry_names, list, names, retrying, through_first_error,
};

/// A directory stream whose `readdir` keeps failing (nix retries after
/// every failure) still ends: the first failure is yielded and nothing
/// after it is read.
#[test]
fn a_persistently_failing_stream_ends_at_its_first_failure() {
    let entries = [Ok(1), Ok(2)]
        .into_iter()
        .chain(std::iter::repeat_with(|| Err("EIO")));
    let listed: Vec<Result<i32, &str>> = through_first_error(entries).collect();
    assert_eq!(listed, vec![Ok(1), Ok(2), Err("EIO")]);
}

/// A stream with no failure is yielded whole.
#[test]
fn a_clean_stream_is_yielded_whole() {
    let listed: Vec<Result<i32, &str>> = through_first_error([Ok(1), Ok(2), Ok(3)]).collect();
    assert_eq!(listed, vec![Ok(1), Ok(2), Ok(3)]);
}

/// Nothing is read after the first failure: a stream that could still
/// produce entries after an error (or block on a hung filesystem) is not
/// asked for another one.
#[test]
fn nothing_is_pulled_after_the_first_failure() {
    let pulls = std::cell::Cell::new(0_u32);
    let source = std::iter::from_fn(|| {
        pulls.set(pulls.get() + 1);
        Some(match pulls.get() {
            1 | 2 => Ok(pulls.get()),
            3 => Err("EIO"),
            _ => Ok(99),
        })
    });
    let listed: Vec<Result<u32, &str>> = through_first_error(source).collect();
    assert_eq!(listed, vec![Ok(1), Ok(2), Err("EIO")]);
    assert_eq!(
        pulls.get(),
        3,
        "the stream was read again after its failure"
    );
}

/// An interrupted call is made again, as std's `cvt_r` does; any other
/// failure is returned at once.
#[test]
fn an_interrupted_call_is_retried_and_other_failures_are_not() {
    let calls = std::cell::Cell::new(0_u32);
    let result = retrying(|| {
        calls.set(calls.get() + 1);
        if calls.get() < 3 {
            Err(Errno::EINTR)
        } else {
            Ok(calls.get())
        }
    });
    assert_eq!((result, calls.get()), (Ok(3), 3));

    calls.set(0);
    let result: nix::Result<u32> = retrying(|| {
        calls.set(calls.get() + 1);
        Err(Errno::EACCES)
    });
    assert_eq!((result, calls.get()), (Err(Errno::EACCES), 1));
}

use crate::overlay_test_support::ScratchDir;

#[derive(Clone, Copy)]
enum Interrupt {
    Before,
    After,
}

std::thread_local! {
    static INTERRUPT_NEXT: std::cell::Cell<Option<Interrupt>> = const { std::cell::Cell::new(None) };
    static CAPTURE: std::cell::Cell<Option<ParentSync>> = const { std::cell::Cell::new(None) };
    pub(crate) static PARENT_SYNCS: std::cell::RefCell<Vec<(u64, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
    pub(crate) static FAIL_PARENT_SYNC: std::cell::Cell<Option<(u64, u64)>> = const { std::cell::Cell::new(None) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParentSync {
    Fsync,
    SyncAll,
}

impl ParentSync {
    /// Record parent syncs on this thread and check the requested operation.
    #[track_caller]
    pub(crate) fn capture(self) -> impl Drop {
        struct Guard(std::marker::PhantomData<std::rc::Rc<()>>);
        impl Drop for Guard {
            /// Disarm the fault and discard unconsumed events even during unwinding.
            fn drop(&mut self) {
                CAPTURE.set(None);
                FAIL_PARENT_SYNC.set(None);
                PARENT_SYNCS.take();
            }
        }
        assert!(CAPTURE.get().is_none());
        CAPTURE.set(Some(self));
        Guard(std::marker::PhantomData)
    }
}

/// Record the held parent and fail once at the selected directory.
pub(super) fn before_parent_sync(parent: &fs::File, operation: ParentSync) -> io::Result<()> {
    let Some(expected) = CAPTURE.get() else {
        return Ok(());
    };
    assert_eq!(operation, expected);
    let identity = crate::fsguard::file_identity(parent)?;
    PARENT_SYNCS.with_borrow_mut(|log| log.push(identity));
    if FAIL_PARENT_SYNC.get() == Some(identity) {
        FAIL_PARENT_SYNC.set(None);
        return Err(Errno::EIO.into());
    }
    Ok(())
}

fn interrupt_once(call: impl FnOnce() -> nix::Result<()>) -> nix::Result<()> {
    match INTERRUPT_NEXT.take() {
        Some(Interrupt::Before) => Err(Errno::EINTR),
        Some(Interrupt::After) => {
            call()?;
            Err(Errno::EINTR)
        }
        None => call(),
    }
}

pub(super) fn renameat(
    from_directory: &fs::File,
    from: &OsStr,
    to_directory: &fs::File,
    to: &OsStr,
) -> nix::Result<()> {
    interrupt_once(|| nix::fcntl::renameat(from_directory, from, to_directory, to))
}

pub(super) fn unlinkat(
    directory: &fs::File,
    name: &OsStr,
    flags: nix::unistd::UnlinkatFlags,
) -> nix::Result<()> {
    interrupt_once(|| nix::unistd::unlinkat(directory, name, flags))
}

#[test]
fn interrupted_rename_publishes_the_staged_file() -> io::Result<()> {
    let root = ScratchDir::new();
    let directory = held(&root);
    fs::write(root.0.join("stage"), b"content")?;
    let staged = fs::File::open(root.0.join("stage"))?;
    INTERRUPT_NEXT.set(Some(Interrupt::Before));
    super::rename_file(
        &staged,
        &directory,
        OsStr::new("stage"),
        &directory,
        OsStr::new("final"),
    )?;
    assert_eq!(fs::read(root.0.join("final"))?, b"content");
    assert!(!root.0.join("stage").try_exists()?);
    Ok(())
}

#[test]
fn interrupted_unlink_removes_the_staged_file() -> io::Result<()> {
    let root = ScratchDir::new();
    let directory = held(&root);
    fs::write(root.0.join("stage"), b"content")?;
    INTERRUPT_NEXT.set(Some(Interrupt::Before));
    super::unlink_file(&directory, OsStr::new("stage"))?;
    assert!(!root.0.join("stage").try_exists()?);
    Ok(())
}

#[test]
fn interrupted_rename_recognizes_a_completed_move_across_directories() -> io::Result<()> {
    let root = ScratchDir::new();
    let directory = held(&root);
    fs::create_dir(root.0.join("txn"))?;
    let txn = super::directory(&directory, OsStr::new("txn"))?;
    fs::write(root.0.join("txn/stage"), b"content")?;
    let staged = fs::File::open(root.0.join("txn/stage"))?;
    fs::write(root.0.join("final"), b"old")?;
    INTERRUPT_NEXT.set(Some(Interrupt::After));
    super::rename_file(
        &staged,
        &txn,
        OsStr::new("stage"),
        &directory,
        OsStr::new("final"),
    )?;
    assert_eq!(fs::read(root.0.join("final"))?, b"content");
    assert!(!root.0.join("txn/stage").try_exists()?);
    Ok(())
}

#[test]
fn interrupted_rename_rejects_a_different_file_with_identical_bytes() -> io::Result<()> {
    let root = ScratchDir::new();
    let directory = held(&root);
    fs::write(root.0.join("stage"), b"content")?;
    let staged = fs::File::open(root.0.join("stage"))?;
    fs::remove_file(root.0.join("stage"))?;
    fs::write(root.0.join("final"), b"content")?;
    INTERRUPT_NEXT.set(Some(Interrupt::Before));
    let error = super::rename_file(
        &staged,
        &directory,
        OsStr::new("stage"),
        &directory,
        OsStr::new("final"),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    Ok(())
}

#[test]
fn interrupted_unlink_recognizes_a_completed_removal() -> io::Result<()> {
    let root = ScratchDir::new();
    let directory = held(&root);
    let stage = OsStr::new("stage");
    fs::write(root.0.join(stage), b"content")?;
    INTERRUPT_NEXT.set(Some(Interrupt::After));
    super::unlink_file(&directory, stage)?;
    assert!(!root.0.join(stage).try_exists()?);
    assert_eq!(
        super::unlink_file(&directory, stage).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    Ok(())
}

/// `root`, opened for reading through its parent, as verify opens a
/// directory it lists.
fn held(root: &ScratchDir) -> fs::File {
    let parent = super::anchor(root.0.parent().unwrap_or_else(|| panic!("no parent")), true)
        .unwrap_or_else(|e| panic!("{e}"));
    let name = root.0.file_name().unwrap_or_else(|| panic!("no name"));
    directory(&parent, name).unwrap_or_else(|e| panic!("{e}"))
}

/// An entry removed after listing no longer occupies the unmarked root.
#[test]
fn initial_layout_skips_a_directory_that_vanishes_before_stat() -> io::Result<()> {
    let root = ScratchDir::new();
    let txn = root.0.join("txn");
    fs::create_dir(&txn)?;
    let dir = held(&root);
    assert_eq!(names(&dir)?, ["txn"]);
    crate::fsguard::DIRECTORY_OPEN_HOOK.with_borrow_mut(|hook| {
        *hook = Some(("txn".into(), Box::new(move || fs::remove_dir(txn).unwrap())));
    });
    assert_eq!(super::find_unexpected_initial_entry(&dir, &["txn"])?, None);
    assert!(names(&dir)?.is_empty());
    Ok(())
}

#[test]
fn name_listings_use_independent_readers_of_the_pinned_directory() -> io::Result<()> {
    let root = ScratchDir::new();
    let original = root.0.join("original");
    fs::create_dir(&original)?;
    fs::write(original.join("first"), b"")?;
    fs::create_dir(original.join("second"))?;
    let pinned = directory(&held(&root), OsStr::new("original"))?;
    fs::rename(&original, root.0.join("moved"))?;
    fs::create_dir(&original)?;
    fs::write(original.join("replacement"), b"")?;

    let initial_offset = (&pinned).stream_position()?;
    let mut reader = entry_names(&pinned)?;
    let first = reader
        .next()
        .unwrap_or_else(|| panic!("the listing has no entries"))?;
    assert_eq!((&pinned).stream_position()?, initial_offset);
    let mut second_listing = names(&pinned)?;
    second_listing.sort_unstable();
    assert_eq!(second_listing, ["first", "second"]);

    let mut first_listing = std::iter::once(Ok(first))
        .chain(reader)
        .collect::<io::Result<Vec<_>>>()?;
    first_listing.sort_unstable();
    assert_eq!(first_listing, second_listing);
    assert_eq!((&pinned).stream_position()?, initial_offset);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn name_listing_preserves_non_utf8_bytes() -> io::Result<()> {
    let root = ScratchDir::new();
    let name = OsStr::from_bytes(b"odd-\xff");
    fs::write(root.0.join(name), b"")?;
    assert_eq!(names(&held(&root))?, [name]);
    Ok(())
}

/// Every entry's name and kind, sorted, failing the test on any error.
fn names_and_kinds(listed: io::Result<Vec<io::Result<Listed>>>) -> Vec<(Vec<u8>, EntryKind)> {
    let mut names: Vec<(Vec<u8>, EntryKind)> = listed
        .unwrap_or_else(|e| panic!("{e}"))
        .into_iter()
        .map(|entry| {
            let (name, kind) = entry.unwrap_or_else(|e| panic!("{e}"));
            (
                name.as_bytes().to_vec(),
                kind.unwrap_or_else(|e| panic!("{e}")),
            )
        })
        .collect();
    names.sort_by(|left, right| left.0.cmp(&right.0));
    names
}

/// A listing names every entry once with its kind, never `.` or `..`, and
/// a second listing of the same held descriptor starts from the beginning.
#[test]
#[expect(
    unsafe_code,
    reason = "the repeated listings use the same fixture handle sequentially"
)]
fn a_listing_names_each_entry_with_its_kind_and_repeats() {
    let root = ScratchDir::new();
    fs::create_dir(root.0.join("sub")).unwrap_or_else(|e| panic!("{e}"));
    fs::write(root.0.join("file"), b"x").unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink("file", root.0.join("link")).unwrap_or_else(|e| panic!("{e}"));
    let held = held(&root);
    let expected = vec![
        (b"file".to_vec(), EntryKind::Regular),
        (b"link".to_vec(), EntryKind::Symlink),
        (b"sub".to_vec(), EntryKind::Directory),
    ];
    let list_names = || {
        // SAFETY: the fixture handle was just opened and remains unaliased.
        names_and_kinds(unsafe { list(&held) })
    };
    assert_eq!(list_names(), expected);
    assert_eq!(
        list_names(),
        expected,
        "a second listing must start from the beginning"
    );
}

/// Names are bytes, not text: a name that is not UTF-8 is listed exactly.
/// Linux only: APFS refuses names that are not UTF-8.
#[cfg(target_os = "linux")]
#[test]
#[expect(
    unsafe_code,
    reason = "the byte-name listing uses an unaliased fixture handle"
)]
fn a_listing_keeps_names_that_are_not_utf8() {
    let root = ScratchDir::new();
    fs::write(root.0.join(OsStr::from_bytes(b"odd-\xff")), b"x").unwrap_or_else(|e| panic!("{e}"));
    let held = held(&root);
    // SAFETY: the fixture handle was just opened and remains unaliased.
    let listed = unsafe { list(&held) };
    assert_eq!(
        names_and_kinds(listed),
        vec![(b"odd-\xff".to_vec(), EntryKind::Regular)]
    );
}

/// A record's `d_type` is taken as stated only for the seven named types;
/// `DT_UNKNOWN`, `DT_WHT` (14 on BSD and macOS) and any value this libc
/// does not name fall back to a non-following stat, as Rust std does.
#[test]
fn only_named_d_types_are_taken_as_stated() {
    use super::stream::kind_of;
    assert_eq!(kind_of(libc::DT_DIR), Some(EntryKind::Directory));
    assert_eq!(kind_of(libc::DT_REG), Some(EntryKind::Regular));
    assert_eq!(kind_of(libc::DT_LNK), Some(EntryKind::Symlink));
    for other in [libc::DT_FIFO, libc::DT_CHR, libc::DT_BLK, libc::DT_SOCK] {
        assert_eq!(kind_of(other), Some(EntryKind::Other), "d_type {other}");
    }
    for fallback in [libc::DT_UNKNOWN, 14, 200, u8::MAX] {
        assert_eq!(
            kind_of(fallback),
            None,
            "d_type {fallback} must fall back to a stat"
        );
    }
}

#[test]
fn bounded_stats_keep_a_vanished_entry_and_stop_at_a_stream_error() {
    let root = ScratchDir::new();
    fs::write(root.0.join("present"), b"x").unwrap_or_else(|e| panic!("{e}"));
    let dir = held(&root);
    let entries = [
        Ok("vanished".into()),
        Ok("present".into()),
        Err(io::Error::other("directory read failed")),
    ]
    .into_iter()
    .chain(std::iter::from_fn(|| {
        panic!("read after the stream failed")
    }));
    assert_eq!(
        super::stat_bounded(&dir, entries, 3)
            .unwrap_err()
            .to_string(),
        "directory read failed"
    );

    let (rows, capped) =
        super::stat_bounded(&dir, [Ok("vanished".into()), Ok("present".into())], 2)
            .unwrap_or_else(|e| panic!("{e}"));
    assert!(!capped);
    let mut rows = rows.into_iter();
    let (name, failed) = rows.next().unwrap_or_else(|| panic!("no entry"));
    assert_eq!(name, "vanished");
    assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::NotFound);
    let (name, stat) = rows.next().unwrap_or_else(|| panic!("no entry"));
    assert_eq!(name, "present");
    assert_eq!(stat.unwrap_or_else(|e| panic!("{e}")).st_size, 1);
    assert!(rows.next().is_none());
}
