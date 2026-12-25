// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use super::*;
use crate::fsguard::testutil::{create_dir, remove_file, set_mode, symlink, write};
use crate::store::tests::ScratchDir;
use crate::{Store, StoreError};
use granary_core::hash::GrainId;
use granary_core::root::VolumeName;
use std::fs;
use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

type Hook = Box<dyn FnOnce() -> io::Result<()> + Send>;

/// Failures and delays of the history file, for tests of its callers too.
#[derive(Default)]
pub(crate) struct Faults {
    pub(crate) fail_reads: AtomicBool,
    pub(crate) reads: AtomicUsize,
    pub(crate) after_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub(crate) before_write: Mutex<Option<Hook>>,
    pub(crate) writes: AtomicUsize,
}

impl std::fmt::Debug for Faults {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Faults").finish_non_exhaustive()
    }
}

impl Faults {
    /// Counts the read attempt and applies a configured failure.
    pub(super) fn read(&self) -> io::Result<()> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if self.fail_reads.load(Ordering::Relaxed) {
            return Err(io::Error::other("injected history read failure"));
        }
        Ok(())
    }

    /// Runs the one-shot hook after the file's bytes have been read.
    pub(super) fn after_read(&self) {
        let hook = self.after_read.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Counts the write attempt and runs the one-shot hook before I/O.
    pub(super) fn write(&self) -> io::Result<()> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        let hook = self.before_write.lock().unwrap().take();
        hook.map_or(Ok(()), |hook| hook())
    }
}

/// Builds the history binding for a fixture volume.
fn binding(volume: &[u8]) -> HistoryBinding {
    let scope = crate::recovery::tests::record().scope;
    let volume = VolumeName::from_bytes(volume).unwrap();
    HistoryBinding::new(&scope, &volume, [[7; 32]]).unwrap()
}

fn point(seq: u64) -> HistoryPoint {
    HistoryPoint {
        seq: NonZeroU64::new(seq).unwrap(),
        root: GrainId::of(&seq.to_be_bytes()),
    }
}

fn put_point(store: &Store, seq: u64) {
    store.history().put(binding(b"v"), point(seq));
}

/// Things at the name `history` that the client must leave alone.
pub(crate) const UNUSABLE: [&str; 4] = ["file", "symlink", "open to others", "no access"];

/// Something planted by [`plant_unusable`]. Dropping it lets the scratch
/// directory be removed.
pub(crate) struct Planted(Option<PathBuf>);

impl Drop for Planted {
    fn drop(&mut self) {
        if let Some(directory) = &self.0 {
            set_mode(directory, 0o700);
        }
    }
}

/// Plants one of [`UNUSABLE`] in the store at `root`.
pub(crate) fn plant_unusable(root: &Path, case: &str) -> Planted {
    let directory = root.join(DIRECTORY);
    let restore = match case {
        "file" => {
            write(&directory, b"foreign");
            None
        }
        "symlink" => {
            symlink(Path::new("/nonexistent/history"), &directory);
            None
        }
        "open to others" | "no access" => {
            create_dir(&directory);
            set_mode(&directory, if case == "no access" { 0 } else { 0o777 });
            Some(directory)
        }
        _ => panic!("unknown case {case}"),
    };
    Planted(restore)
}

/// A scratch store and the paths of its history files.
struct Paths {
    scratch: ScratchDir,
    directory: PathBuf,
    file: PathBuf,
    staged: PathBuf,
}

impl Paths {
    fn new() -> Self {
        let scratch = ScratchDir::new();
        let leaf = binding(b"v").to_hex();
        let directory = scratch.0.join("history");
        Self {
            file: directory.join(&leaf),
            staged: scratch.0.join("txn").join(format!("history-{leaf}")),
            directory,
            scratch,
        }
    }

    fn open(&self) -> Store {
        Store::open(&self.scratch.0).unwrap()
    }

    /// Reads the point as a new process does.
    fn reopened(&self) -> Option<HistoryPoint> {
        self.open().history().load(binding(b"v"))
    }

    fn move_directory_away(&self) -> PathBuf {
        let away = self.scratch.0.join("away");
        fs::rename(&self.directory, &away).unwrap();
        away
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn a_saved_point_survives_the_process_and_belongs_to_one_binding() {
    let paths = Paths::new();
    let store = paths.open();
    assert_eq!(store.history().load(binding(b"v")), None);
    assert!(!paths.directory.exists(), "a read creates nothing");
    put_point(&store, 9);
    // A lower number replaces a higher one, in memory and in the file.
    put_point(&store, 4);
    assert_eq!(store.history().load(binding(b"v")), Some(point(4)));
    assert_eq!(store.history().load(binding(b"w")), None);
    drop(store);
    assert_eq!(paths.reopened(), Some(point(4)));
    assert_eq!(paths.open().history().load(binding(b"w")), None);
    assert_eq!(mode(&paths.directory) & 0o777, 0o700);
    assert_eq!(mode(&paths.file), 0o444);
}

/// Anything wrong with the file or its directory reads as no point, and
/// nothing is saved into a directory that others can change.
#[test]
fn an_untrusted_file_or_directory_is_no_point() {
    type Damage = fn(&Paths);
    let cases: [(&str, bool, Damage); 9] = [
        ("file mode", true, |p| set_mode(&p.file, 0o644)),
        ("second link", true, |p| {
            fs::hard_link(&p.file, p.scratch.0.join("second")).unwrap();
        }),
        ("file symlink", true, |p| {
            let target = p.scratch.0.join("target");
            fs::rename(&p.file, &target).unwrap();
            symlink(&target, &p.file);
        }),
        ("longer file", true, |p| {
            let mut bytes = fs::read(&p.file).unwrap();
            bytes.push(0);
            remove_file(&p.file);
            write(&p.file, &bytes);
            set_mode(&p.file, 0o444);
        }),
        ("directory at the file name", false, |p| {
            remove_file(&p.file);
            create_dir(&p.file);
        }),
        ("directory open to others", false, |p| {
            set_mode(&p.directory, 0o770);
        }),
        ("directory symlink", false, |p| {
            symlink(&p.move_directory_away(), &p.directory);
        }),
        ("directory is a file", false, |p| {
            p.move_directory_away();
            write(&p.directory, b"foreign");
        }),
        ("directory without access", false, |p| {
            set_mode(&p.directory, 0);
        }),
    ];
    for (case, repairs, damage) in cases {
        let paths = Paths::new();
        put_point(&paths.open(), 3);
        let original = fs::read(&paths.file).unwrap();
        damage(&paths);
        assert_eq!(paths.reopened(), None, "{case}");
        let contents = || {
            let mut names = at::names(&File::open(&paths.directory).unwrap()).unwrap();
            names.sort();
            (names, fs::read(&paths.file).unwrap())
        };
        let before =
            matches!(case, "directory open to others" | "directory symlink").then(contents);
        let store = paths.open();
        put_point(&store, 5);
        assert_eq!(
            fs::symlink_metadata(&paths.staged).unwrap_err().kind(),
            io::ErrorKind::NotFound,
            "{case}: the staging name must be absent before reopening"
        );
        if let Some(before) = before {
            assert_eq!(before, contents(), "{case}");
        }
        assert_eq!(store.history().load(binding(b"v")), Some(point(5)));
        let id = GrainId::of(b"object");
        assert!(store.put(&id, b"object").unwrap(), "{case}");
        drop(store);
        assert_eq!(paths.reopened(), repairs.then(|| point(5)), "{case}");
        if paths.directory.is_dir() {
            set_mode(&paths.directory, 0o700);
        }
        if case == "directory without access" {
            assert_eq!(fs::read(&paths.file).unwrap(), original, "{case}");
        }
    }
}

/// An open can fail before the kernel checks whether the name is taken.
#[test]
fn a_failed_staging_open_leaves_the_existing_file_alone() {
    let scratch = ScratchDir::new();
    let directory = File::open(&scratch.0).unwrap();
    let staged = scratch.0.join("staged");
    write(&staged, b"an existing file");
    at::FAIL_REGULAR_WRITE_OPEN.set(Some(nix::errno::Errno::EMFILE));
    let error = atomic_write_named(
        &directory,
        OsStr::new("staged"),
        &directory,
        OsStr::new("published"),
        b"new bytes",
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
    assert_eq!(fs::read(staged).unwrap(), b"an existing file");
}

/// The first failure ends the saves of this open store, and its memory goes on.
#[test]
fn a_failed_save_is_the_last_one_and_leaves_one_staging_file_at_most() {
    let paths = Paths::new();
    put_point(&paths.open(), 1);
    let store = paths.open();
    // A leftover that cannot be unlinked.
    create_dir(&paths.staged);
    put_point(&store, 2);
    fs::remove_dir(&paths.staged).unwrap();
    put_point(&store, 3);
    assert_eq!(store.history().faults.writes.load(Ordering::Relaxed), 1);
    assert_eq!(store.history().load(binding(b"v")), Some(point(3)));
    assert!(!store.publication_poisoned);
    drop(store);
    assert_eq!(paths.reopened(), Some(point(1)));

    let store = paths.open();
    write(&paths.staged, b"left by an earlier save");
    put_point(&store, 4);
    drop(store);
    assert!(!paths.staged.exists());
    assert_eq!(paths.reopened(), Some(point(4)));
}

/// A save holds the store lock, and only while it is pending.
#[test]
fn a_pending_save_keeps_the_store_locked_and_excludes_a_second_one() {
    let paths = Paths::new();
    let store = paths.open();
    let area = Arc::clone(store.history());
    let pending = area.remember(binding(b"v"), point(1)).unwrap();
    assert!(area.remember(binding(b"v"), point(2)).is_none());
    drop(store);
    assert!(matches!(
        Store::open(&paths.scratch.0),
        Err(StoreError::Locked)
    ));
    pending.write();
    assert_eq!(paths.reopened(), Some(point(1)));
    assert!(
        area.remember(binding(b"v"), point(3)).is_none(),
        "a closed store saves nothing"
    );
    assert_eq!(area.load(binding(b"v")), Some(point(3)));
    assert_eq!(paths.reopened(), Some(point(1)));

    // A save that is dropped unwritten makes room for the next one.
    let store = paths.open();
    drop(store.history().remember(binding(b"v"), point(4)));
    put_point(&store, 5);
    drop(store);
    assert_eq!(paths.reopened(), Some(point(5)));
}
