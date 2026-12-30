// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use nix::sys::stat::SFlag;

use std::cell::RefCell;
use std::fs::FileTimes;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use super::*;

/// A scratch directory for one test, canonical: the anchor, to hold the
/// state directory `state`. Under `TMPDIR`, which the Linux venue points
/// at an ext4 filesystem.
pub(in crate::authority) fn scratch() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    #[expect(
        clippy::disallowed_methods,
        reason = "`std::process::id` is banned as ambient input to a hashed or signed value. Here it \
                  names a scratch directory and nothing else, so two test binaries running at once \
                  do not share one; nothing under test reads it"
    )]
    let pid = std::process::id();
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "granary-file-log-{pid}-{}",
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A provisioned state directory, `state` in a fresh scratch directory:
/// empty, mode `0o700`, as the operator provisions it.
pub(in crate::authority) fn state_dir() -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let state = scratch().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    state
}

/// Open a regular file for the entry inspection tests.
fn fixture() -> File {
    File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap()
}

/// Inspect an entry with the supplied type and optional change of identity.
fn inspect(mode: SFlag, swapped: Option<bool>) -> (bool, String, Vec<&'static str>) {
    let file = fixture();
    let mut before = nix::sys::stat::fstat(&file).unwrap();
    before.st_mode = mode.bits();
    let mut after = NixOps.fstat(&file).unwrap();
    if let Some(device) = swapped {
        if device {
            after.dev += 1;
        } else {
            after.ino += 1;
        }
    }
    let calls = RefCell::new(Vec::new());
    let result = inspect_time_entry(
        c"entry-under-test",
        || {
            calls.borrow_mut().push("stat-no-follow");
            Ok(before)
        },
        || {
            calls.borrow_mut().push("open");
            file.try_clone()
        },
        |_| {
            calls.borrow_mut().push("fstat");
            Ok(after)
        },
    );
    (
        result.is_ok(),
        result.err().map(|e| e.to_string()).unwrap_or_default(),
        calls.into_inner(),
    )
}

/// Assert that the supplied entry type is refused before it is opened.
fn refused_type(mode: SFlag) {
    let (ok, text, _) = inspect(SFlag::S_IFREG, None);
    assert_eq!((ok, text), (true, String::new()));
    let (ok, text, calls) = inspect(mode, None);
    assert_eq!(
        (
            ok,
            text.contains("entry-under-test") && text.contains("not a regular file or directory"),
            calls
        ),
        (false, true, vec!["stat-no-follow"]),
        "entry type {mode:?}: {text}"
    );
}

#[test]
fn symlink_refused_without_open() {
    refused_type(SFlag::S_IFLNK);
}
#[test]
fn fifo_refused_without_open() {
    refused_type(SFlag::S_IFIFO);
}
#[test]
fn character_device_refused_without_open() {
    refused_type(SFlag::S_IFCHR);
}
#[test]
fn block_device_refused_without_open() {
    refused_type(SFlag::S_IFBLK);
}
#[test]
fn socket_refused_without_open() {
    refused_type(SFlag::S_IFSOCK);
}

#[test]
fn entry_identity_swap_refuses() {
    assert!(inspect(SFlag::S_IFREG, None).0);
    for device in [false, true] {
        let (ok, text, calls) = inspect(SFlag::S_IFREG, Some(device));
        assert_eq!(
            (
                ok,
                text.contains("entry-under-test") && text.contains("changed identity"),
                calls
            ),
            (false, true, vec!["stat-no-follow", "open", "fstat"]),
            "device={device}: {text}"
        );
    }
}

#[test]
fn file_ctime_survives_reset_mtime() {
    let state = state_dir();
    let path = state.join("reset-mtime");
    let file = File::create(&path).unwrap();
    file.set_times(
        FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(100)),
    )
    .unwrap();
    let stat = NixOps.fstat(&file).unwrap();
    assert_eq!(stat.mtime, (100, 0), "reset premise: {stat:?}");
    assert!(stat.ctime > (101, 0), "ctime premise: {stat:?}");
    let ops = StdFileOps::for_verb(&state, true).unwrap();
    let mut times = ops.state_times().unwrap();
    // Isolate the file observation from the newly provisioned root's ctime.
    times.directories = vec![(99, 0)];
    assert_eq!(
        (times.files.clone(), times.check(101).is_err()),
        (vec![stat.mtime.max(stat.ctime)], true),
        "observed {times:?}; file {stat:?}"
    );
    let later_mtime = stat.ctime.0 + 60;
    file.set_times(FileTimes::new().set_modified(
        SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(later_mtime).unwrap()),
    ))
    .unwrap();
    let stat = NixOps.fstat(&file).unwrap();
    assert!(stat.mtime > stat.ctime, "later-mtime premise: {stat:?}");
    let mut times = ops.state_times().unwrap();
    times.directories = vec![(99, 0)];
    assert_eq!(
        (times.files.clone(), times.check(later_mtime).is_err()),
        (vec![stat.mtime], true),
        "observed {times:?}; file {stat:?}"
    );
}

/// A name in the state directory that the listing reports for these
/// tests: not UTF-8 on Linux, where the kernel takes any bytes; ASCII
/// elsewhere, because APFS refuses such names.
fn listed_name(stem: &str) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt as _;
    let mut name = stem.as_bytes().to_vec();
    if cfg!(target_os = "linux") {
        name.extend_from_slice(b"-\xff\xfe");
    }
    std::ffi::OsString::from_vec(name)
}

/// The empty-or-occupied check skips `.` and `..` and nothing else: any
/// other entry occupies the directory, whatever its type and whether
/// or not its name is UTF-8, and is never opened or statted.
#[test]
fn dir_state_skips_only_the_dot_entries() {
    let state = state_dir();
    let ops = StdFileOps::for_verb(&state, true).unwrap();
    assert_eq!(ops.dir_state().unwrap(), DirState::Empty);

    std::fs::write(state.join(listed_name("file")), b"").unwrap();
    assert_eq!(ops.dir_state().unwrap(), DirState::Occupied);

    let state = state_dir();
    let ops = StdFileOps::for_verb(&state, true).unwrap();
    std::os::unix::fs::symlink("nowhere", state.join(listed_name("dangling"))).unwrap();
    assert_eq!(ops.dir_state().unwrap(), DirState::Occupied);

    let state = state_dir();
    let ops = StdFileOps::for_verb(&state, true).unwrap();
    std::fs::create_dir(state.join(listed_name("dir"))).unwrap();
    assert_eq!(ops.dir_state().unwrap(), DirState::Occupied);
}

/// The unfence timestamp walk lists every directory under the state
/// directory and skips each one's `.` and `..`: a file in a
/// subdirectory and a file whose name is not UTF-8 are both observed,
/// and only the two directories under the state root are recorded.
#[test]
fn state_times_walks_every_directory_and_skips_the_dot_entries() {
    let state = state_dir();
    let sub = state.join(listed_name("sub"));
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join("inner"), b"inner").unwrap();
    std::fs::write(state.join(listed_name("outer")), b"outer").unwrap();
    let ops = StdFileOps::for_verb(&state, true).unwrap();
    let times = ops.state_times().unwrap();
    assert_eq!(
        (times.directories.len(), times.files.len()),
        (2, 2),
        "observed {times:?}"
    );
}

/// An entry the walk lists that is neither a regular file nor a
/// directory refuses the walk, named by its lossy rendering.
#[test]
fn state_times_refuses_a_listed_symlink_by_name() {
    let state = state_dir();
    let name = listed_name("link");
    std::os::unix::fs::symlink("nowhere", state.join(&name)).unwrap();
    let ops = StdFileOps::for_verb(&state, true).unwrap();
    let error = ops.state_times().unwrap_err().to_string();
    assert!(
        error.contains(&format!("`{}`", name.to_string_lossy()))
            && error.contains("not a regular file or directory"),
        "{error}"
    );
}
