// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::cache` — the client cache: a persistent,
//! crash-safe, single-writer/lockless-reader disk cache of fetched
//! objects, roots and anchors.
//!
//! Out-of-line: `granary-client`'s non-test artifact has other
//! workspace crates depending on it (`granary-sim`,
//! `granary-server`, `granary-cli`) and its own `tests/` directory
//! (`crates/granary-client/tests/`), so the module's own tests move
//! out of the parent file while it keeps its path and declares
//! `#[cfg(test)] pub(crate) mod tests;` — the sibling-directory form.
#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use super::*;
use crate::overlay_test_support::origin;
// `JournalTail` was `cache.rs`'s until the `index_load` child took its
// only production user; its one remaining caller is the row below.
use granary_core::cacheindex::JournalTail;
// `PermissionsExt` was `cache.rs`'s until the `write` child took its
// only production user (`StagedWrite`); its remaining callers are the
// `from_mode` rows below, so the import follows them here.
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

mod damaged_objects;
mod syncs;

std::thread_local! {
    static AFTER_UNMARKED_CHECK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// Runs what a test placed after the check of a directory without a marker.
pub(super) fn unmarked_root_checked() {
    if let Some(step) = AFTER_UNMARKED_CHECK.take() {
        step();
    }
}

// ---------------------------------------------------------- fixtures

#[derive(Clone, Default)]
pub(super) struct WarnCounter(pub(super) Arc<AtomicUsize>);
impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarnCounter {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if *event.metadata().level() == tracing::Level::WARN {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

pub(super) struct ScratchDir(pub(super) PathBuf);

impl ScratchDir {
    pub(super) fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        #[expect(
            clippy::disallowed_methods,
            reason = "the crate's lint policy bans `std::process::id` as AMBIENT INPUT, because the preimage of a \
                      hashed or signed value must take a `WriterIdentity` instead. Here it is a SCRATCH-DIRECTORY NAME \
                      and nothing else (`granary-cache-test-<pid>-<counter>` under the temp dir, created and removed \
                      by this fixture), and it is load-bearing for correctness there: the counter beside it is \
                      per-process, and every test binary runs in its own process, so without the pid two concurrent \
                      runs generate the same name and share one directory. It reaches no hashed or signed value, and \
                      nothing under test reads it: the cache's own hashed values are object digests and index bytes, \
                      none of which carry a path"
        )]
        let dir = std::env::temp_dir().join(format!(
            "granary-cache-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .unwrap_or_else(|e| panic!("{e}"));
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            make_tree_writable(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn make_tree_writable(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
            if path.is_dir() {
                make_tree_writable(&path);
            }
        }
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
}

#[test]
fn a_new_cache_root_is_owner_only_and_lock_and_guard_stay_private() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let cache = open(&root, 1_000_000);
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700,
        "a root this open creates"
    );
    for name in ["lock", "guard"] {
        assert_eq!(
            fs::metadata(root.join(name)).unwrap().permissions().mode() & 0o777,
            0o600,
            "{name} create"
        );
    }
    drop(cache);
    fs::write(root.join("guard"), b"").unwrap();
    for name in ["lock", "guard"] {
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let _cache = open(&root, 1_000_000);
    for name in ["lock", "guard"] {
        assert_eq!(
            fs::metadata(root.join(name)).unwrap().permissions().mode() & 0o777,
            0o600,
            "{name} reopen"
        );
    }
}

/// Verify that a foreign marker protects the entire folder, including a writable lock.
#[track_caller]
fn assert_foreign_marker_refused(contents: Option<&str>) {
    let dir = ScratchDir::new();
    let lock = dir.0.join("lock");
    fs::write(&lock, b"user data").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
    let marker = dir.0.join(MARKER_NAME);
    if let Some(text) = contents {
        fs::write(&marker, text).unwrap();
    } else {
        fs::create_dir(&marker).unwrap();
    }
    let mode = |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode();
    let modes = || [mode(&dir.0), mode(&marker), mode(&lock)];
    let before = modes();
    let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("foreign marker");
    if let Some(text) = contents {
        assert!(matches!(err, CacheError::Incompatible { .. }), "{err}");
        assert_eq!(fs::read_to_string(&marker).unwrap(), text);
    } else {
        assert!(matches!(err, CacheError::Io { .. }), "{err}");
        assert!(fs::read_dir(&marker).unwrap().next().is_none());
    }
    assert_eq!(fs::read(&lock).unwrap(), b"user data");
    assert_eq!(modes(), before);
    let root = fsguard::at::anchor(&dir.0, true).unwrap();
    let mut names = fsguard::at::names(&root).unwrap();
    names.sort();
    assert_eq!(names, [MARKER_NAME, "lock"]);
}

#[test]
fn a_directory_at_the_marker_name_leaves_the_folder_untouched() {
    assert_foreign_marker_refused(None);
}

#[test]
fn another_origins_marker_leaves_the_folder_untouched() {
    let mut other = origin();
    other.endpoint_url.push_str("/other");
    assert_foreign_marker_refused(Some(&marker_contents(&other)));
}

/// A single regular lock with contents cannot be first-open scaffolding.
#[test]
fn an_unmarked_cache_refuses_a_nonempty_lock_alone() {
    let dir = ScratchDir::new();
    let lock = dir.0.join("lock");
    fs::write(&lock, b"keep").unwrap();
    let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("nonempty lock");
    assert!(matches!(err, CacheError::Incompatible { .. }), "{err}");
    assert_eq!(fs::read(lock).unwrap(), b"keep");
    assert!(!dir.0.join(MARKER_NAME).exists());
}

/// The first writer publishes its marker while the other opener scans txn/.
#[test]
fn a_marker_installed_during_the_scan_allows_a_matching_writer() {
    let dir = ScratchDir::new();
    let txn = dir.0.join("txn");
    fs::create_dir(&txn).unwrap();
    let marker = dir.0.join(MARKER_NAME);
    let staged = StagedWrite::stage(
        &dir.0,
        marker_contents(&origin()).as_bytes(),
        &AtomicU64::new(0),
        0o644,
    )
    .unwrap();
    fsguard::DIRECTORY_OPEN_HOOK.with_borrow_mut(|hook| {
        *hook = Some((
            "txn".into(),
            Box::new(move || {
                staged.rename_into(&marker).unwrap();
                fs::write(txn.join("12345-1"), b"orphan").unwrap();
            }),
        ));
    });
    let cache = open(&dir.0, 1_000_000);
    assert!(fsguard::DIRECTORY_OPEN_HOOK.with_borrow(Option::is_none));
    assert!(!cache.is_read_only_degraded());
    assert!(!dir.0.join("txn/12345-1").exists());
}

/// Accept every subset of the directories and lock, including an empty root.
#[test]
fn an_unmarked_cache_accepts_each_partial_layout() {
    let dirs = ["objects", "txn", "index", "anchors", "roots"];
    for mask in 0..(1 << (dirs.len() + 1)) {
        let dir = ScratchDir::new();
        for (bit, name) in dirs.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                fs::create_dir(dir.0.join(name)).unwrap();
            }
        }
        if mask & (1 << dirs.len()) != 0 {
            fs::write(dir.0.join("lock"), b"").unwrap();
        }
        let cache = open(&dir.0, 1_000_000);
        assert!(!cache.is_read_only_degraded());
        assert!(dir.0.join(MARKER_NAME).is_file());
    }
}

/// A mistaken cache path must leave every user file and its mode intact.
#[test]
fn an_unmarked_cache_refuses_user_files_before_creating_anything() {
    let dir = ScratchDir::new();
    fs::create_dir(dir.0.join("txn")).unwrap();
    let files = ["lock", "guard", "txn/notes", "other"];
    for name in files {
        let path = dir.0.join(name);
        fs::write(&path, name).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let root = fsguard::at::anchor(&dir.0, true).unwrap();
    let mut before = fsguard::at::names(&root).unwrap();
    before.sort();
    assert_eq!(before, ["guard", "lock", "other", "txn"]);

    let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("user files must be refused");
    assert!(matches!(err, CacheError::Incompatible { .. }), "{err}");
    assert_eq!(err.failure_class(), crate::FailureClass::Refused);
    let mut after = fsguard::at::names(&root).unwrap();
    after.sort();
    assert_eq!(after, before);
    for name in files {
        let path = dir.0.join(name);
        assert_eq!(fs::read(&path).unwrap(), name.as_bytes());
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }
}

/// The structural names alone do not make an interrupted first open.
#[test]
fn an_unmarked_cache_checks_entry_kinds_and_lock_links() {
    let outside = ScratchDir::new();
    let target = outside.0.join("empty");
    fs::write(&target, b"").unwrap();
    for name in ["lock", "index", "guard", ".DS_Store", "lost+found"] {
        let dir = ScratchDir::new();
        let path = dir.0.join(name);
        match name {
            "lock" => fs::hard_link(&target, &path).unwrap(),
            "index" => std::os::unix::fs::symlink(&outside.0, &path).unwrap(),
            "lost+found" => fs::create_dir(&path).unwrap(),
            _ => fs::write(&path, b"").unwrap(),
        }
        assert!(fs::symlink_metadata(&path).is_ok());
        let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("foreign entry");
        assert!(matches!(err, CacheError::Incompatible { .. }), "{err}");
        assert!(err.to_string().contains(name), "{err}");
        assert!(!dir.0.join("objects").exists());
    }
}

/// An object needs a marker even when its bytes match its name.
#[test]
fn an_unmarked_cache_refuses_a_cached_object() {
    let dir = ScratchDir::new();
    let (id, bytes) = id_of(1);
    plant_unindexed_object(&dir.0, &id, &bytes);
    let path = object_path(&dir.0, &id);
    assert_eq!(fs::read(&path).unwrap(), bytes);

    let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("must not adopt objects");
    assert!(matches!(err, CacheError::Incompatible { .. }), "{err}");
    assert!(err.to_string().contains("objects/"), "{err}");
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert!(!dir.0.join(MARKER_NAME).exists());
    assert!(!dir.0.join("lock").exists());
}

/// Losing the marker must not bind an existing freshness floor to another origin.
#[test]
fn an_unmarked_cache_preserves_the_saved_minimum() {
    let dir = ScratchDir::new();
    let volume = vol("saved-floor");
    let mut cache = open(&dir.0, 1_000_000);
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    assert_eq!(cache.read_anchor(&volume).unwrap().unwrap().seq, 5);
    cache.close().unwrap();
    let path = anchor_path(&dir.0, &volume);
    let saved = fs::read(&path).unwrap();
    fs::remove_file(dir.0.join(MARKER_NAME)).unwrap();

    let mut other = origin();
    other.endpoint_url.push_str("/other");
    let err = open_with(&dir.0, 1_000_000, &other).expect_err("must not replace a lost marker");
    let CacheError::Incompatible { detail } = err else {
        panic!("{err}");
    };
    for part in [
        "nothing was changed",
        "empty folder",
        "saved minimum versions",
        "replay",
        "do not delete",
    ] {
        assert!(detail.contains(part), "{detail}");
    }
    assert_eq!(fs::read(path).unwrap(), saved);
    assert!(!dir.0.join(MARKER_NAME).exists());
    assert!(!dir.0.join("guard").exists());
}

/// A contender cannot initialize the cache or change the first writer's lock.
#[test]
fn an_unmarked_cache_with_a_busy_lock_refuses_without_chmod() {
    let dir = ScratchDir::new();
    let lock = dir.0.join("lock");
    let holder = File::create(&lock).unwrap();
    holder
        .set_permissions(fs::Permissions::from_mode(0o640))
        .unwrap();
    holder.try_lock().unwrap();
    let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("marker absent");
    assert!(matches!(err, CacheError::Incompatible { .. }), "{err}");
    assert!(err.to_string().contains("marker absent"), "{err}");
    assert!(err.to_string().contains("try again"), "{err}");
    assert!(!dir.0.join(MARKER_NAME).exists());
    assert_eq!(
        fs::metadata(lock).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

/// The second check can refuse after this opener has created the lock.
#[test]
fn an_unmarked_cache_recheck_accounts_for_a_new_lock() {
    let dir = ScratchDir::new();
    let lock = dir.0.join("lock");
    assert!(!lock.exists());
    let guard = dir.0.join("guard");
    let planted = guard.clone();
    PATH_READ_POST_STAT_HOOKS
        .lock()
        .unwrap()
        .push(PathReadPostStatHook {
            path: dir.0.clone(),
            action: Box::new(move || fs::write(planted, b"keep")),
        });
    let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("late guard");
    assert!(matches!(err, CacheError::Incompatible { .. }), "{err}");
    assert!(lock.is_file());
    assert_eq!(fs::read(guard).unwrap(), b"keep");
    assert!(!err.to_string().contains("nothing was changed"), "{err}");
    assert!(err.to_string().contains("try again"), "{err}");
}

/// Simulate a first writer leaving staging between the initial check and flock.
#[test]
fn an_unmarked_cache_rechecks_under_lock_before_normalizing_it() {
    let dir = ScratchDir::new();
    fs::create_dir(dir.0.join("txn")).unwrap();
    let lock = dir.0.join("lock");
    fs::write(&lock, b"").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        fs::metadata(&lock).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let staged = dir.0.join("txn/12345-0");
    let staging = staged.clone();
    PATH_READ_POST_STAT_HOOKS
        .lock()
        .unwrap()
        .push(PathReadPostStatHook {
            path: dir.0.clone(),
            action: Box::new(move || fs::write(staging, marker_contents(&origin()))),
        });

    let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("must not sweep staged marker");
    assert!(matches!(err, CacheError::Incompatible { .. }), "{err}");
    assert!(
        err.to_string().contains(&dir.0.display().to_string()),
        "{err}"
    );
    assert!(err.to_string().contains("txn/12345-0"), "{err}");
    assert!(err.to_string().contains("try again"), "{err}");
    assert!(!dir.0.join("objects").exists());
    assert_eq!(
        fs::read_to_string(staged).unwrap(),
        marker_contents(&origin())
    );
    assert_eq!(
        fs::metadata(lock).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert!(!dir.0.join(MARKER_NAME).exists());
    assert!(!dir.0.join("guard").exists());
}

/// Reading the saved minimums without opening the cache finds what an open
/// cache reports, also while that cache holds the lock.
#[test]
fn saved_minimums_are_read_without_opening_the_cache() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let volume = VolumeName::new("vol".to_owned()).unwrap();
    let inspect = |origin: &CacheOrigin| Cache::inspect_saved_minimums(&root, origin, &volume);
    assert_eq!(inspect(&origin()).unwrap(), None);
    assert!(!root.exists());

    // A first open that stopped early has no marker and no minimum.
    fs::create_dir_all(root.join("anchors")).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(inspect(&origin()).unwrap(), None);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);

    let mut cache = open(&root, 1_000_000);
    let none = SavedMinimums {
        mount: None,
        shared: None,
    };
    assert_eq!(inspect(&origin()).unwrap(), Some(none));
    assert_eq!(none.lowest_accepted(), None);
    for (mount, shared, lowest) in [(3, 5, 5), (9, 5, 9)] {
        cache.raise_mount_anchor(&volume, mount).unwrap();
        cache.raise_anchor(&volume, Some(shared), HintUpdate::Unchanged);
        let expected = SavedMinimums {
            mount: Some(mount),
            shared: Some(shared),
        };
        assert_eq!(cache.saved_minimums(&volume).unwrap(), expected);
        assert_eq!(inspect(&origin()).unwrap(), Some(expected));
        assert_eq!(expected.lowest_accepted(), Some(lowest));
    }
    drop(cache);

    let other = CacheOrigin {
        endpoint_url: "https://other.example".to_owned(),
        ..origin()
    };
    assert!(inspect(&other).unwrap_err().is_marker_mismatch());
    fs::remove_file(root.join(MARKER_NAME)).unwrap();
    let error = inspect(&origin()).unwrap_err().to_string();
    assert!(error.contains("nothing was changed"), "{error}");
    assert!(!root.join(MARKER_NAME).exists());
}

/// A first open that finishes while the directory is inspected is not missed.
#[test]
fn a_cache_that_appears_during_the_inspection_gives_its_minimum() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let volume = VolumeName::new("vol".to_owned()).unwrap();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let (opened, name) = (root.clone(), volume.clone());
    AFTER_UNMARKED_CHECK.set(Some(Box::new(move || {
        open(&opened, 1_000_000)
            .raise_mount_anchor(&name, 7)
            .unwrap();
    })));
    let found = Cache::inspect_saved_minimums(&root, &origin(), &volume).unwrap();
    assert_eq!(found.and_then(SavedMinimums::lowest_accepted), Some(7));
}

/// The strict reader refuses each kind of damage in either record by its path,
/// also if the other record is good.
#[test]
fn a_damaged_record_is_refused_by_the_strict_reader() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let volume = VolumeName::new("vol".to_owned()).unwrap();
    let inspect = || Cache::inspect_intact_saved_minimums(&root, &origin(), &volume);
    assert_eq!(inspect().unwrap(), None);
    drop(open(&root, 1_000_000));
    assert_eq!(inspect().unwrap().unwrap().lowest_accepted(), None);
    let (mount, shared) = (
        mount_anchor_path(&root, &volume),
        anchor_path(&root, &volume),
    );
    let good = format!("seq {:020}\n", 7);
    let hint = format!("seq {0:020}\nhint {0:020} token 1\n", 9);
    let unknown = format!("{good}note 1\n");
    for (record, other, floor) in [
        (&mount, &shared, "mount-private floor"),
        (&shared, &mount, "shared floor"),
    ] {
        fs::write(other, &good).unwrap();
        let long = "7".repeat(1 << 20);
        for damage in ["", "seq 7\n", &long, &hint, &unknown] {
            fs::write(record, damage).unwrap();
            // Only the shared record can hold a hint, and the higher one counts.
            if damage == hint && *record == shared {
                assert_eq!(inspect().unwrap().unwrap().lowest_accepted(), Some(9));
                continue;
            }
            let expected = format!("read {floor} {}: the record is damaged", record.display());
            assert_eq!(inspect().unwrap_err().to_string(), expected);
        }
        fs::remove_file(record).unwrap();
        fs::create_dir(record).unwrap();
        assert!(
            inspect()
                .unwrap_err()
                .to_string()
                .ends_with("the record is damaged")
        );
        fs::remove_dir(record).unwrap();
        assert_eq!(inspect().unwrap().unwrap().lowest_accepted(), Some(7));
        fs::remove_file(other).unwrap();
    }
}

/// A damaged record supplies no minimum and an unreadable one is an error, for
/// an open cache and for a read without opening it.
#[test]
fn both_readers_of_the_saved_minimums_treat_records_alike() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let volume = VolumeName::new("vol".to_owned()).unwrap();
    let mut cache = open(&root, 1_000_000);
    cache.raise_mount_anchor(&volume, 7).unwrap();
    let record = mount_anchor_path(&root, &volume);
    let mount = |found: Result<SavedMinimums, CacheError>| found.map(|found| found.mount);
    let inspect =
        || Cache::inspect_saved_minimums(&root, &origin(), &volume).map(|found| found.unwrap());
    assert_eq!(mount(inspect()).unwrap(), Some(7));
    fs::write(&record, b"damaged").unwrap();
    assert_eq!(mount(inspect()).unwrap(), None);
    assert_eq!(mount(cache.saved_minimums(&volume)).unwrap(), None);

    // Each record on its own cannot be read.
    cache.raise_mount_anchor(&volume, 7).unwrap();
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    for (mount_private, context) in [
        (true, "read mount-private floor"),
        (false, "read shared floor"),
    ] {
        for read in [
            &(|| inspect().unwrap_err()) as &dyn Fn() -> CacheError,
            &|| cache.saved_minimums(&volume).unwrap_err(),
        ] {
            let used = cache.fail_anchor_read(&volume, mount_private);
            let error = read().to_string();
            assert!(used(), "{context}");
            assert!(error.contains(context), "{error}");
        }
    }

    // The directory of the records is replaced by a file.
    fs::remove_dir_all(root.join("anchors")).unwrap();
    fs::write(root.join("anchors"), b"").unwrap();
    inspect().unwrap_err();
    cache.saved_minimums(&volume).unwrap_err();
    fs::remove_file(root.join("anchors")).unwrap();
    std::os::unix::fs::symlink(&scratch.0, root.join("anchors")).unwrap();
    assert!(inspect().unwrap_err().to_string().contains("symlink"));
}

/// A cache with a marker always has the directory of its records. Without it,
/// only the reader that reports the minimums refuses.
#[test]
fn a_cache_that_lost_its_records_has_no_minimum_to_report() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let volume = VolumeName::new("vol".to_owned()).unwrap();
    drop(open(&root, 1_000_000));
    let ordinary = || Cache::inspect_saved_minimums(&root, &origin(), &volume);
    let intact = || Cache::inspect_intact_saved_minimums(&root, &origin(), &volume);
    let none = SavedMinimums {
        mount: None,
        shared: None,
    };
    assert_eq!(intact().unwrap(), Some(none));
    fs::remove_dir(root.join("anchors")).unwrap();
    assert_eq!(ordinary().unwrap(), Some(none));
    let error = intact().unwrap_err().to_string();
    let expected = format!("stat {}: ", root.join("anchors").display());
    assert!(error.starts_with(&expected), "{error}");
}

#[test]
fn an_existing_cache_is_opened_and_a_missing_one_is_not_created() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("parent/cache");
    let open_existing = || Cache::open_existing(&root, 1_000_000, &origin());
    let error = open_existing().err().unwrap();
    assert!(
        matches!(&error, CacheError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound),
        "{error}"
    );
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    Cache::close(open_existing().unwrap()).unwrap();
    Cache::close(open_existing().unwrap()).unwrap();
}

#[test]
fn a_cache_root_must_belong_to_the_effective_user_or_root() {
    use paths::check_cache_root_permissions;

    let euid = 1001;
    check_cache_root_permissions(euid, euid, 0o700).unwrap();
    check_cache_root_permissions(0, euid, 0o755).unwrap();
    for (owner, user, mode) in [(1002, euid, 0o700), (1002, 0, 0o700), (0, euid, 0o775)] {
        assert!(
            matches!(
                check_cache_root_permissions(owner, user, mode),
                Err(CacheError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied
            ),
            "owner {owner}, effective user {user}, mode {mode:o} must refuse"
        );
    }
}

fn assert_cache_root_refused(root: &Path) {
    let refusal = open_with(root, 1_000_000, &origin());
    assert!(
        matches!(&refusal, Err(CacheError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied),
        "expected permission denial for {}, got {:?}",
        root.display(),
        refusal.map(|_| ())
    );
    assert!(
        fs::read_dir(root).unwrap().next().is_none(),
        "refusal must leave {} empty",
        root.display()
    );
}

#[test]
fn a_symlinked_cache_root_checks_the_target_permissions() {
    let scratch = ScratchDir::new();
    let target = scratch.0.join("target");
    let link = scratch.0.join("cache");
    fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    fs::set_permissions(&target, fs::Permissions::from_mode(0o775)).unwrap();
    assert_cache_root_refused(&link);
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let _cache = open(&link, 1_000_000);
    assert!(target.join("lock").is_file());
}

/// A root that group or others can write lets another user swap a
/// structural directory for a symlink under the path-based sweep, so it
/// refuses. An existing owner-only or read-only-shared root keeps its mode.
#[test]
fn a_cache_root_writable_by_group_or_others_refuses_to_open() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    fs::create_dir(&root).unwrap();
    for mode in [0o770, 0o707, 0o777, 0o1777] {
        fs::set_permissions(&root, fs::Permissions::from_mode(mode)).unwrap();
        assert_cache_root_refused(&root);
    }
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let _cache = open(&root, 1_000_000);
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o755,
        "an existing root keeps its mode"
    );
}

/// A duplicate descriptor of the cache's writer lock: a second
/// descriptor for the lock file's open file description, held open
/// past the cache's own release point. What the rows below establish
/// is the reference mechanism: a plain close leaves the flock held
/// while another descriptor of the same open file description is
/// open, and an explicit `LOCK_UN` releases it. A child launched by a
/// concurrent test holding an inherited descriptor is the likely way
/// such a reference existed in #110's intermittent `WouldBlock` —
/// `std::process::Command` spawns the child with `posix_spawn`, or
/// fork+exec when `posix_spawn` cannot run (a `pre_exec` closure,
/// uid/gid or group changes, …), and either way the child inherits
/// the parent's open descriptors until the exec applies
/// close-on-exec — but the rows prove the mechanism, not the launch,
/// and not which launch held the reference in either failure.
#[expect(
    clippy::used_underscore_binding,
    reason = "the `_lock` name is the field's own; the test reads it to duplicate the descriptor"
)]
fn duplicate_writer_lock(cache: &Cache) -> File {
    let Mode::Writer(w) = &cache.mode else {
        panic!("the cache must hold the writer lock");
    };
    w._lock
        .file()
        .try_clone()
        .unwrap_or_else(|e| panic!("try_clone lock: {e}"))
}

/// The writer lock is released by the cache's destruction — really
/// released, even while another descriptor for the lock file's open
/// file description is still open. That is the lock-lifetime half of
/// #110: `flock`'s `LOCK_UN` releases the lock while a duplicate
/// descriptor holds it open, and a plain close leaves it held while
/// one is; a cache dropped while such a duplicate exists (however it
/// arose — [`duplicate_writer_lock`] gives the likely launch path)
/// must not leave its flock held on that copy, or the next
/// same-process open would see `WouldBlock` and degrade instead of
/// taking the lock. This row holds the copy open, deterministically,
/// while the cache drops.
#[test]
fn an_open_copy_of_the_lock_descriptor_does_not_keep_the_writer_lock_after_drop() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let cache = open(&root, 1_000_000);
    let inherited = duplicate_writer_lock(&cache);
    drop(cache);
    let reopened = open(&root, 1_000_000);
    assert!(
        !reopened.is_read_only_degraded(),
        "the writer lock must be released when the cache is dropped, even while an open copy \
         of its lock descriptor exists"
    );
    drop(reopened);
    drop(inherited);
}

/// [`Cache::close`] is the same release point: it ends by dropping
/// the writer state, so the explicit unlock must cover it exactly as
/// it covers a bare drop.
#[test]
fn an_open_copy_of_the_lock_descriptor_does_not_keep_the_writer_lock_after_close() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let cache = open(&root, 1_000_000);
    let inherited = duplicate_writer_lock(&cache);
    cache.close().unwrap_or_else(|e| panic!("{e}"));
    let reopened = open(&root, 1_000_000);
    assert!(
        !reopened.is_read_only_degraded(),
        "the writer lock must be released when the cache is closed, even while an open copy \
         of its lock descriptor exists"
    );
    drop(reopened);
    drop(inherited);
}

/// Verify's own lock has the same lifetime discipline: callers that
/// verify twice (several verify tests run `run_capture` twice)
/// reacquire it, so its release must not wait on a second descriptor
/// of the same open file description either. The first verify's lock
/// descriptor is duplicated while the lock is held, the verify ends,
/// and the second verify must still take the lock — not degrade to
/// report-only on the duplicate's account.
#[test]
#[expect(
    clippy::used_underscore_binding,
    reason = "the `_lock` name is the field's own; the test reads it to duplicate the descriptor"
)]
fn an_open_copy_of_the_lock_descriptor_does_not_keep_the_verify_lock_after_verify() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("cache");
    let cache = open(&root, 1_000_000);
    cache.close().unwrap_or_else(|e| panic!("{e}"));
    let anchored = crate::fsguard::at::anchor(&root, false).unwrap_or_else(|e| panic!("{e}"));
    let first = Cache::open_for_verify(&anchored, &root).unwrap_or_else(|e| panic!("{e}"));
    let VerifyCache::WithIndex { _lock, .. } = &first else {
        panic!("a freshly closed cache must verify with its index");
    };
    let inherited = _lock
        .file()
        .try_clone()
        .unwrap_or_else(|e| panic!("try_clone lock: {e}"));
    drop(first);
    let second = Cache::open_for_verify(&anchored, &root).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        matches!(second, VerifyCache::WithIndex { .. }),
        "verify's lock must be released when the verify ends, even while an open copy of its \
         lock descriptor exists"
    );
    drop(second);
    drop(inherited);
}

fn vol(s: &str) -> VolumeName {
    VolumeName::new(s.to_owned()).unwrap_or_else(|e| panic!("{e}"))
}

/// A `FreeSpace` reporting a fixed, injected reading — the seam's
/// test double, matching `Clock`/`Rng`'s pinned-value pattern.
struct FixedFreeSpace(FreeSpaceInfo);

pub(crate) fn fixed_free_space(info: FreeSpaceInfo) -> Box<dyn FreeSpace> {
    Box::new(FixedFreeSpace(info))
}

impl FreeSpace for FixedFreeSpace {
    fn free_space(&self) -> io::Result<FreeSpaceInfo> {
        Ok(self.0)
    }
}

/// A `FreeSpace` that reports plenty AND counts its queries — the
/// seam doubling as an observer, so a test can assert that a
/// fail-closed path returned BEFORE the free-space precheck rather
/// than merely producing the same on-disk outcome by a later
/// refusal — a distinction the on-disk outcome cannot make, since
/// a later step often refuses the same input and leaves the same
/// disk state.
#[derive(Clone)]
struct CountingFreeSpace(std::sync::Arc<AtomicU64>);

impl CountingFreeSpace {
    fn new() -> Self {
        Self(std::sync::Arc::new(AtomicU64::new(0)))
    }
    fn count(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    fn reset(&self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

impl FreeSpace for CountingFreeSpace {
    fn free_space(&self) -> io::Result<FreeSpaceInfo> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(FreeSpaceInfo {
            free_bytes: 1_000_000_000_000,
            capacity_bytes: 2_000_000_000_000,
        })
    }
}

pub(super) fn read_index_fixture(root: &Path, file: &str) -> Vec<u8> {
    let path = root.join("index").join(file);
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

pub(super) fn corrupt_index_snapshot(root: &Path) {
    let path = root.join("index").join("snapshot");
    fs::write(&path, b"not a valid snapshot")
        .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

pub(super) fn tear_insert_record(root: &Path, record_number: usize) {
    let mut bytes = read_index_fixture(root, "journal");
    let insert_record_len = cacheindex::encode_record(&Record::Insert {
        id: GrainId::of(b""),
        size: 0,
    })
    .len();
    let record_end = cacheindex::ENVELOPE_LEN + insert_record_len * record_number;
    bytes[record_end - 1] ^= 0xff;
    let path = root.join("index").join("journal");
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

pub(super) fn symlink_index_directory(root: &Path, elsewhere: &Path) {
    let index = root.join("index");
    let target = elsewhere.join("index");
    fs::rename(&index, &target).unwrap_or_else(|e| panic!("move {}: {e}", index.display()));
    std::os::unix::fs::symlink(&target, &index)
        .unwrap_or_else(|e| panic!("link {}: {e}", index.display()));
}

pub(super) fn remove_index_directory(index: &Path) {
    fs::remove_dir_all(index).unwrap_or_else(|e| panic!("remove {}: {e}", index.display()));
}

fn remove_snapshot(root: &Path) -> PathBuf {
    let snapshot = root.join("index").join("snapshot");
    fs::remove_file(&snapshot).unwrap_or_else(|e| panic!("{e}"));
    snapshot
}

pub(super) fn symlink_snapshot(root: &Path, target: &Path) -> PathBuf {
    let snapshot = remove_snapshot(root);
    plant_file_symlink(
        &snapshot,
        target,
        b"forged content from outside the cache root",
    );
    snapshot
}

pub(super) fn replace_snapshot_with_fifo(root: &Path) -> PathBuf {
    let snapshot = remove_snapshot(root);
    crate::fsguard::testutil::mkfifo(&snapshot);
    snapshot
}

fn create_object_fanout(root: &Path, id: &GrainId) -> PathBuf {
    let path = object_path(root, id);
    let fanout = path
        .parent()
        .unwrap_or_else(|| panic!("object path has a fanout"));
    fs::create_dir_all(fanout).unwrap_or_else(|e| panic!("{e}"));
    path
}

/// Plant object bytes without recording an insert in the journal.
pub(crate) fn plant_unindexed_object(root: &Path, id: &GrainId, bytes: &[u8]) {
    let path = create_object_fanout(root, id);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("{e}"));
}

/// Make `bytes` the file at the object's name, or leave no file there.
pub(crate) fn replace_object(root: &Path, id: &GrainId, bytes: Option<&[u8]>) {
    let path = object_path(root, id);
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => panic!("{e}"),
        _ => {}
    }
    if let Some(bytes) = bytes {
        plant_unindexed_object(root, id, bytes);
    }
}

pub(super) fn symlink_object_leaf(
    root: &Path,
    id: &GrainId,
    target: &Path,
    bytes: &[u8],
) -> PathBuf {
    let leaf = create_object_fanout(root, id);
    plant_file_symlink(&leaf, target, bytes);
    leaf
}

fn plant_file_symlink(link: &Path, target: &Path, bytes: &[u8]) {
    fs::write(target, bytes).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(target, link).unwrap_or_else(|e| panic!("{e}"));
}

/// Comfortably above any watermark this suite exercises — every
/// test that is not ITSELF testing the free-space gate uses this,
/// never the real filesystem's free space (which a constrained CI
/// sandbox could put under 1 GiB, silently no-opping every insert
/// in a test that never meant to exercise the gate at all).
pub(crate) fn plenty() -> Box<dyn FreeSpace> {
    fixed_free_space(FreeSpaceInfo {
        free_bytes: 1_000_000_000_000,
        capacity_bytes: 2_000_000_000_000,
    })
}

/// Opens a fixture cache with the test origin and ample free space.
pub(crate) fn open(dir: &Path, quota: u64) -> Cache {
    Cache::open_with_free_space(dir, quota, &origin(), plenty()).unwrap_or_else(|e| panic!("{e}"))
}

fn open_with(dir: &Path, quota: u64, o: &CacheOrigin) -> Result<Cache, CacheError> {
    Cache::open_with_free_space(dir, quota, o, plenty())
}

pub(super) const OBJECT_FIXTURE_BYTES: u32 = 64;

pub(super) fn id_of(byte: u8) -> (GrainId, Vec<u8>) {
    let bytes = vec![byte; OBJECT_FIXTURE_BYTES as usize];
    (GrainId::of(&bytes), bytes)
}

fn insert_fixture_objects<const N: usize>(cache: &mut Cache, seeds: [u8; N]) -> [GrainId; N] {
    seeds.map(|seed| {
        let (id, bytes) = id_of(seed);
        cache.insert(&id, &bytes);
        id
    })
}

pub(super) fn flush_and_drop_inserts<const N: usize>(root: &Path, seeds: [u8; N]) -> [GrainId; N] {
    let mut cache = open(root, 1_000_000);
    let ids = insert_fixture_objects(&mut cache, seeds);
    force_flush(&mut cache);
    drop(cache); // Unclean close leaves the guard present.
    ids
}

/// Opens a fixture cache, inserts the seeded objects and closes it cleanly.
pub(crate) fn close_with_inserts<const N: usize>(root: &Path, seeds: [u8; N]) -> [GrainId; N] {
    let mut cache = open(root, 1_000_000);
    let ids = insert_fixture_objects(&mut cache, seeds);
    cache.close().unwrap_or_else(|e| panic!("{e}"));
    ids
}

#[track_caller]
fn assert_cold_rebuild(root: &Path, [id1, id2]: [GrainId; 2], walk_message: &str) {
    let reopened = open(root, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert!(w.walk_reads.load(Ordering::Relaxed) > 0, "{walk_message}");
    assert!(w.live.contains_key(&id1));
    assert!(w.live.contains_key(&id2));
    // Two objects let the test check lexicographic LRU order.
    let lru = w.entries_lru();
    let mut sorted = lru.clone();
    sorted.sort_unstable_by_key(|(e, _)| *e);
    assert_eq!(lru, sorted);
}

/// `n` ids whose fanout directories are pairwise DIFFERENT, and the
/// fanout each one lands in. Chosen by CONSTRUCTION rather than by
/// hoping literal seeds happen to collide the right way: a fixture
/// that makes one fanout unusable proves nothing if another object
/// in the same test lands under it, because that object's own
/// fanout creation would repair the plant.
fn ids_in_distinct_fanouts(root: &Path, n: usize) -> Vec<(GrainId, Vec<u8>, PathBuf)> {
    let mut picked: Vec<(GrainId, Vec<u8>, PathBuf)> = Vec::new();
    for byte in 0..=u8::MAX {
        if picked.len() == n {
            break;
        }
        let (id, bytes) = id_of(byte);
        let Some(fanout) = object_path(root, &id).parent().map(Path::to_path_buf) else {
            continue;
        };
        if picked.iter().all(|(_, _, f)| *f != fanout) {
            picked.push((id, bytes, fanout));
        }
    }
    assert_eq!(
        picked.len(),
        n,
        "control: 256 single-byte seeds must yield {n} distinct fanouts"
    );
    picked
}

fn force_flush(cache: &mut Cache) {
    if let Mode::Writer(w) = &mut cache.mode {
        w.flush_journal_buffer().unwrap_or_else(|e| panic!("{e}"));
    }
}

// -------------------------------------------------------- unit rows

// ------------------------------------------- the CLI's origin digests

/// **Order-independence and dedup are properties of the
/// CANONICALIZATION, not of the hash** — two permutations
/// of the same pin set, and a set with a pin repeated, must all
/// digest identically; a genuinely different set must not.
#[test]
fn pin_set_digest_is_order_independent_and_deduplicates() {
    let a = [0x11_u8; 32];
    let b = [0x22_u8; 32];
    let c = [0x33_u8; 32];
    let forward = CacheOrigin::pin_set_digest(&[a, b, c]);
    let reversed = CacheOrigin::pin_set_digest(&[c, b, a]);
    let shuffled = CacheOrigin::pin_set_digest(&[b, c, a]);
    assert_eq!(forward, reversed, "order must not move the digest");
    assert_eq!(forward, shuffled, "order must not move the digest");

    let duplicated = CacheOrigin::pin_set_digest(&[a, b, c, b]);
    assert_eq!(
        forward, duplicated,
        "a repeated pin must not move the digest — the count in the preimage is the \
         CANONICALIZED (post-dedup) count"
    );

    let different = CacheOrigin::pin_set_digest(&[a, b]);
    assert_ne!(
        forward, different,
        "a genuinely different pin set must digest differently"
    );
}

/// Reimplements the pin preimage (`b"granary-cache-origin-pins-v1"` ++ canonicalized count (`u64` BE) ++ sorted, deduplicated 32-byte pins) literally, as its own oracle —
/// `writer_uuid`'s own golden-vector test (`publish.rs`) uses the same
/// shape: a silent reordering of the concatenation inside
/// `pin_set_digest` would pass every OTHER row in this file (they only
/// compare the function against itself) but fail this one.
#[test]
fn pin_set_digest_matches_the_frozen_preimage() {
    let a = [0x11_u8; 32];
    let b = [0x22_u8; 32];
    let mut expected_seed = Vec::new();
    expected_seed.extend_from_slice(b"granary-cache-origin-pins-v1");
    expected_seed.extend_from_slice(&2u64.to_be_bytes());
    expected_seed.extend_from_slice(&a);
    expected_seed.extend_from_slice(&b);
    let expected = *GrainId::of(&expected_seed).digest();
    assert_eq!(CacheOrigin::pin_set_digest(&[a, b]), expected);
    // SORTED order in the preimage: `[b, a]` as input must canonicalize
    // to the same (sorted) preimage as `[a, b]`, not `[b, a]`'s own
    // concatenation order.
    assert_eq!(CacheOrigin::pin_set_digest(&[b, a]), expected);
}

#[test]
fn pin_set_digest_of_the_empty_set_is_stable_and_distinct() {
    let empty = CacheOrigin::pin_set_digest(&[]);
    let one = CacheOrigin::pin_set_digest(&[[0x11_u8; 32]]);
    assert_ne!(empty, one);
    assert_eq!(empty, CacheOrigin::pin_set_digest(&[]));
}

#[test]
fn root_key_digest_is_deterministic_and_sensitive_to_the_key() {
    let a = [0xAA_u8; 32];
    let b = [0xBB_u8; 32];
    assert_eq!(
        CacheOrigin::root_key_digest(&a),
        CacheOrigin::root_key_digest(&a)
    );
    assert_ne!(
        CacheOrigin::root_key_digest(&a),
        CacheOrigin::root_key_digest(&b)
    );
    // And distinct from `pin_set_digest`'s domain — the two preimages
    // must not collide merely because both ultimately wrap 32-byte
    // values; the leading domain separator is what keeps them apart.
    assert_ne!(
        CacheOrigin::root_key_digest(&a),
        CacheOrigin::pin_set_digest(&[a])
    );
}

/// Reimplements the root-key preimage (`b"granary-cache-origin-rootkey-v1"` ++ the 32 raw public-key bytes) literally, as its own
/// oracle — the twin of `pin_set_digest_matches_the_frozen_preimage`.
/// Without it the root-key SEPARATOR is pinned by NO test: the
/// domain-separation row above (`…sensitive_to_the_key`) detects the
/// pin-vs-rootkey difference via the STRUCTURE — `pin_set_digest`'s
/// 8-byte count field makes the preimages different lengths — so it
/// stays green even if `root_key_digest`'s separator is swapped to the
/// pin one (a quality-lane mutation). This oracle goes red on any
/// separator or structure drift.
#[test]
fn root_key_digest_matches_the_frozen_preimage() {
    let a = [0x11_u8; 32];
    let mut expected_seed = Vec::new();
    expected_seed.extend_from_slice(b"granary-cache-origin-rootkey-v1");
    expected_seed.extend_from_slice(&a);
    let expected = *GrainId::of(&expected_seed).digest();
    assert_eq!(CacheOrigin::root_key_digest(&a), expected);
}

/// A pre-planted symlinked structural dir
/// (`index -> ../elsewhere`) must be REFUSED, not followed —
/// `create_dir_all` would follow it into a real dir and every
/// subsequent structural write would land OUTSIDE the cache root (on
/// the publish path, that publishes the cache's own index files as
/// volume content). Asserts BOTH the refusal AND that nothing was
/// written through the link.
#[test]
fn open_refuses_a_symlinked_structural_dir() {
    let scratch = ScratchDir::new();
    let cache_root = scratch.0.join("cache");
    let elsewhere = scratch.0.join("elsewhere");
    close_with_inserts(&cache_root, []);
    remove_index_directory(&cache_root.join("index"));
    fs::create_dir_all(&elsewhere).unwrap_or_else(|e| panic!("{e}"));
    // `cache/index -> ../elsewhere` — a symlink to a real dir, exactly
    // what `create_dir_all` would follow and return `Ok` for.
    std::os::unix::fs::symlink(&elsewhere, cache_root.join("index"))
        .unwrap_or_else(|e| panic!("{e}"));

    let err = Cache::open_with_free_space(&cache_root, 1_000_000, &origin(), plenty())
        .expect_err("a symlinked structural dir must be refused, not followed");
    assert!(
        matches!(err, CacheError::Io { .. }),
        "the refusal is an Io-context error naming the structural dir: {err}"
    );
    assert!(
        fs::read_dir(&elsewhere)
            .unwrap_or_else(|e| panic!("{e}"))
            .next()
            .is_none(),
        "the cache must not have written any file THROUGH the symlink into the target dir"
    );
}

/// An endpoint URL long enough to render a
/// marker over `MARKER_MAX_BYTES` is refused at WRITE time (open),
/// symmetric with the reopen bound — never a dir that opens once and
/// then can never be reopened.
#[test]
fn open_refuses_an_endpoint_that_overflows_the_marker_bound() {
    let scratch = ScratchDir::new();
    let huge = "x".repeat(usize::try_from(MARKER_MAX_BYTES).unwrap_or(usize::MAX) + 1);
    let origin = CacheOrigin {
        endpoint_url: format!("https://{huge}/"),
        pin_set_digest: [0x11; 32],
        root_key_id: None,
    };
    let err = Cache::open_with_free_space(&scratch.0, 1_000_000, &origin, plenty())
        .expect_err("an over-long endpoint must be refused at open, not on the next reopen");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );
}

// ------------------------------------------------------ TDD: basics

#[test]
fn a_cache_hit_roundtrips_and_is_hash_verified() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(1);
    assert_eq!(cache.get(&id), None);
    cache.insert(&id, &bytes);
    assert_eq!(cache.get(&id), Some(bytes));
}

#[test]
fn a_flipped_byte_is_a_miss_and_the_writer_unlinks_it() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(2);
    cache.insert(&id, &bytes);
    let path = object_path(&dir.0, &id);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    let mut tampered = bytes.clone();
    if let Some(b) = tampered.get_mut(0) {
        *b ^= 0xFF;
    }
    fs::write(&path, &tampered).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(cache.get(&id), None, "a hash mismatch must be a miss");
    assert!(!path.exists(), "the writer must unlink the corrupt file");
    // The corrupt gate really fired (not a vacuous pass): the index
    // no longer carries the id either.
    if let Mode::Writer(w) = &cache.mode {
        assert!(!w.live.contains_key(&id));
    } else {
        panic!("expected writer mode");
    }
}

/// `O_NOFOLLOW` protects only the object name itself. A symlink at
/// `objects/<2hex>` must be refused before opening the final component,
/// or corrupt-object eviction unlinks a real file outside the cache.
/// The outside file exists at the exact 64-hex name and has the wrong
/// hash, so lookup reaches the destructive branch instead of vacuously
/// returning `NotFound`.
#[test]
fn get_does_not_unlink_through_a_symlinked_fanout() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, expected) = id_of(0x42);
    let object = object_path(&dir.0, &id);
    let fanout = object
        .parent()
        .unwrap_or_else(|| panic!("an object path always has a fanout parent"));

    let outside = ScratchDir::new();
    let file_name = object
        .file_name()
        .unwrap_or_else(|| panic!("an object path always has a final component"));
    let victim = outside.0.join(file_name);
    let corrupt = b"outside file with the wrong hash";
    assert_ne!(
        GrainId::of(corrupt),
        id,
        "fixture bytes must force the hash-mismatch eviction branch"
    );
    assert_eq!(expected.len(), 64, "positive control for the expected id");
    fs::write(&victim, corrupt).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&outside.0, fanout).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        cache.get(&id),
        None,
        "a foreign fanout is still a cache miss"
    );
    assert!(
        victim.exists(),
        "a cache miss must never unlink the resolved object outside the cache"
    );
}

#[test]
fn quota_eviction_evicts_lru_single_objects() {
    let dir = ScratchDir::new();
    let (id1, b1) = id_of(1);
    let (id2, b2) = id_of(2);
    let (id3, b3) = id_of(3);
    let (id4, b4) = id_of(4);
    let object_len = b1.len() as u64;
    let mut cache = open(&dir.0, object_len * 3);
    // What a reader without the cache sees after each change.
    let used = cache.used_bytes().unwrap();
    let used = || used.load(Ordering::Relaxed) / object_len;

    assert_eq!(used(), 0);
    cache.insert(&id1, &b1);
    assert_eq!(used(), 1);
    cache.insert(&id2, &b2);
    cache.insert(&id3, &b3);
    cache.insert(&id4, &b4);
    assert_eq!(used(), 3);
    force_flush(&mut cache);

    assert_eq!(
        cache.get(&id1),
        None,
        "the least-recently-used entry must be evicted"
    );
    assert_eq!(cache.get(&id2), Some(b2));
    assert_eq!(cache.get(&id3), Some(b3));
    assert_eq!(cache.get(&id4), Some(b4));

    if let Mode::Writer(w) = &cache.mode {
        assert_eq!(w.live.len(), 3);
        assert!(!w.live.contains_key(&id1));
    } else {
        panic!("expected writer mode");
    }

    // The task text's own claim: "journal shows the evict".
    let journal_bytes = read_index_fixture(&dir.0, "journal");
    let (records, _tail) =
        cacheindex::decode_journal(&journal_bytes).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        records
            .iter()
            .any(|r| matches!(r, Record::Evict { id } if *id == id1)),
        "the journal must record the eviction of the LRU id"
    );
}

#[test]
fn quota_eviction_can_recover_from_an_initial_watermark_refusal() {
    struct EvictionAwareFreeSpace {
        lru_path: PathBuf,
        before_evict: FreeSpaceInfo,
        after_evict: FreeSpaceInfo,
    }

    impl FreeSpace for EvictionAwareFreeSpace {
        fn free_space(&self) -> io::Result<FreeSpaceInfo> {
            Ok(if self.lru_path.exists() {
                self.before_evict
            } else {
                self.after_evict
            })
        }
    }

    let dir = ScratchDir::new();
    let (old_id, old_bytes) = id_of(3);
    let (new_id, new_bytes) = id_of(4);
    let len = old_bytes.len() as u64;
    let capacity_bytes = 40 * WATERMARK_MIN_BYTES;
    let watermark = watermark_bytes(capacity_bytes);
    let before_evict = FreeSpaceInfo {
        free_bytes: watermark.saturating_add(len).saturating_sub(1),
        capacity_bytes,
    };
    let after_evict = FreeSpaceInfo {
        free_bytes: before_evict.free_bytes.saturating_add(len),
        capacity_bytes,
    };
    let old_path = object_path(&dir.0, &old_id);
    let seam = EvictionAwareFreeSpace {
        lru_path: old_path.clone(),
        before_evict,
        after_evict,
    };
    let mut cache = Cache::open_with_free_space(&dir.0, len, &origin(), Box::new(seam))
        .unwrap_or_else(|e| panic!("{e}"));

    cache.insert(&old_id, &old_bytes);
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert!(
        !free_space_precheck(w.free_space.as_ref(), len),
        "control: while the LRU file exists, the proposed write must be one byte short"
    );

    cache.insert(&new_id, &new_bytes);

    assert!(
        !old_path.exists(),
        "the quota eviction must run despite the initial watermark refusal"
    );
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert!(
        free_space_precheck(w.free_space.as_ref(), len),
        "control: unlinking the LRU file must make exactly enough modeled room"
    );
    assert_eq!(cache.get(&new_id), Some(new_bytes));
}

#[test]
fn the_free_space_gate_refuses_and_the_read_still_succeeds() {
    let dir = ScratchDir::new();
    let under_watermark = Box::new(FixedFreeSpace(FreeSpaceInfo {
        free_bytes: 100, // far below the 1 GiB floor
        capacity_bytes: 1_000_000_000_000,
    }));
    let mut cache = Cache::open_with_free_space(&dir.0, u64::MAX, &origin(), under_watermark)
        .unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = id_of(5);

    cache.insert(&id, &bytes);

    assert_eq!(cache.get(&id), None, "the insert must have been skipped");
    // The caller's own copy of the bytes is completely unaffected —
    // the cache's refusal never fails the caller's read.
    assert_eq!(bytes, vec![5u8; 64]);
}

#[test]
fn an_unclean_close_replays_the_journal_without_a_rescan() {
    let dir = ScratchDir::new();
    let [id1, id2] = flush_and_drop_inserts(&dir.0, [10, 11]);

    assert!(
        dir.0.join("guard").exists(),
        "the guard must survive an unclean exit"
    );

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.walk_reads.load(Ordering::Relaxed),
        0,
        "an ordinary crash must not walk"
    );
    assert!(w.live.contains_key(&id1));
    assert!(w.live.contains_key(&id2));
}

// `abandon` is the NAMED counterpart of a
// bare drop — proof that it performs no clean-close sequence at all,
// modelled on the unclean-close test just above (which already
// proves bare destruction leaves the guard). This one pins the
// NAMED path and additionally proves the journal itself is
// untouched: not merely "guard survives" but "nothing was flushed
// or compacted".
#[test]
fn abandon_leaves_the_guard_and_does_not_touch_the_journal() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id1, b1) = id_of(40);
    cache.insert(&id1, &b1);
    force_flush(&mut cache);

    let journal_path = dir.0.join("index").join("journal");
    let len_before = fs::metadata(&journal_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .len();

    cache.abandon();

    assert!(
        dir.0.join("guard").exists(),
        "abandon must leave the crash guard on disk"
    );
    let len_after = fs::metadata(&journal_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert_eq!(
        len_after, len_before,
        "abandon must not flush or compact the journal"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one startup table keeps the case setup and ordered directory hooks together"
)]
fn startup_syncs_index_and_cache_root_before_opening_the_journal_for_append() {
    #[derive(Debug)]
    enum Startup {
        FirstCreation,
        Unclean,
        NewJournal,
        Rebuild,
        RefusedRebuild,
        Clean,
    }

    for case in [
        Startup::FirstCreation,
        Startup::Unclean,
        Startup::NewJournal,
        Startup::Rebuild,
        Startup::RefusedRebuild,
        Startup::Clean,
    ] {
        let dir = ScratchDir::new();
        let index = dir.0.join("index");
        let journal = index.join("journal");
        let first_creation = matches!(case, Startup::FirstCreation);
        let rebuild = match case {
            Startup::Rebuild => {
                let [id] = close_with_inserts(&dir.0, [80]);
                let original_journal = read_index_fixture(&dir.0, "journal");
                assert!(original_journal.len() > cacheindex::ENVELOPE_LEN);
                Some((dir.0.clone(), id, original_journal))
            }
            Startup::FirstCreation => None,
            _ => {
                let cache = open(&dir.0, 1_000_000);
                if matches!(case, Startup::Unclean) {
                    cache.abandon();
                } else {
                    cache.close().unwrap();
                }
                None
            }
        };
        if matches!(case, Startup::Rebuild | Startup::RefusedRebuild) {
            corrupt_index_snapshot(&dir.0);
        }
        if matches!(case, Startup::NewJournal | Startup::RefusedRebuild) {
            fs::remove_file(&journal).unwrap();
        }
        let free_space = if matches!(case, Startup::RefusedRebuild) {
            fixed_free_space(FreeSpaceInfo {
                free_bytes: 0,
                capacity_bytes: 2 * WATERMARK_MIN_BYTES,
            })
        } else {
            plenty()
        };

        // If the append open has yet to run, removing the name makes it fail.
        let hook = &crate::fsguard::DIRECTORY_OPEN_HOOK;
        let first_journal = journal.clone();
        let first_root = dir.0.clone();
        let at_root: (_, Box<dyn FnOnce()>) = (
            dir.0.canonicalize().unwrap(),
            Box::new(move || fs::remove_file(journal).unwrap()),
        );
        let before_append: (_, Box<dyn FnOnce()>) = (
            index.clone(),
            Box::new(move || hook.with_borrow_mut(|slot| *slot = Some(at_root))),
        );
        hook.with_borrow_mut(|slot| {
            *slot = Some(
                if matches!(case, Startup::Clean) {
                    (index, Box::new(|| panic!("clean reopen synced index/")))
                } else if first_creation || rebuild.is_some() {
                    (
                        index,
                        Box::new(move || {
                            if first_creation {
                                assert_eq!(
                                    fs::symlink_metadata(first_journal).unwrap_err().kind(),
                                    io::ErrorKind::NotFound,
                                    "the snapshot must be synced before creating the first journal"
                                );
                                assert_eq!(
                                    cacheindex::decode_snapshot(&read_index_fixture(&first_root, "snapshot")).unwrap(),
                                    [],
                                    "the empty snapshot must exist before its directory sync"
                                );
                            }
                            if let Some((root, id, original_journal)) = rebuild {
                                let snapshot = read_index_fixture(&root, "snapshot");
                                assert_eq!(
                                    cacheindex::decode_snapshot(&snapshot)
                                        .expect("the rebuilt snapshot must decode before journal replacement"),
                                    [(id, OBJECT_FIXTURE_BYTES)]
                                );
                                assert_eq!(
                                    read_index_fixture(&root, "journal"),
                                    original_journal,
                                    "the original journal must survive until the rebuilt snapshot is synced"
                                );
                            }
                            hook.with_borrow_mut(|slot| *slot = Some(before_append));
                        }),
                    )
                } else {
                    before_append
                },
            );
        });
        let result = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), free_space);
        let hook_pending = hook.with_borrow_mut(|slot| slot.take().is_some());

        if matches!(case, Startup::Clean) {
            assert!(hook_pending, "{case:?}: unexpected directory sync");
            result.unwrap().close().unwrap();
        } else {
            assert!(
                matches!(&result, Err(CacheError::Io { context, source })
                    if context == "open journal" && source.kind() == io::ErrorKind::NotFound),
                "{case:?}: expected the index and root syncs before the journal append open, got {result:?}"
            );
            assert!(!hook_pending, "{case:?}: a directory sync was skipped");
        }
    }
}

#[test]
fn startup_refuses_the_writer_if_index_directory_sync_fails() {
    let dir = ScratchDir::new();
    open(&dir.0, 1_000_000).abandon();
    let index = dir.0.join("index");
    let displaced = dir.0.join("displaced-index");
    let hook = &crate::fsguard::DIRECTORY_OPEN_HOOK;
    hook.with_borrow_mut(|slot| {
        let index = index.clone();
        let displaced = displaced.clone();
        *slot = Some((
            index.clone(),
            Box::new(move || fs::rename(index, displaced).unwrap()),
        ));
    });

    let result = open_with(&dir.0, 1_000_000, &origin());
    drop(hook.with_borrow_mut(Option::take));
    assert!(
        matches!(&result, Err(CacheError::Io { context, source })
            if context == "fsync index/ before opening journal"
                && source.kind() == io::ErrorKind::NotFound),
        "expected the directory sync error, got {result:?}"
    );
    assert!(fs::symlink_metadata(dir.0.join("guard")).unwrap().is_file());
    fs::rename(displaced, index).unwrap();
    let reopened = open(&dir.0, 1_000_000);
    assert!(!reopened.is_read_only_degraded());
    reopened.close().unwrap();
}

#[test]
fn first_creation_retries_a_failed_cache_root_sync() {
    let dir = ScratchDir::new();
    let target = dir.0.canonicalize().unwrap().join("real-cache");
    let displaced = dir.0.join("displaced-cache");
    let link = dir.0.join("cache-link");
    fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let hook = &crate::fsguard::DIRECTORY_OPEN_HOOK;
    for first_open in [true, false] {
        hook.with_borrow_mut(|slot| {
            let target = target.clone();
            let displaced = displaced.clone();
            *slot = Some((
                target.clone(),
                Box::new(move || fs::rename(target, displaced).unwrap()),
            ));
        });
        let result = open_with(&link, 1_000_000, &origin());
        drop(hook.with_borrow_mut(Option::take));
        assert!(
            matches!(&result, Err(CacheError::Io { context, source })
                if context == "fsync cache root" && source.kind() == io::ErrorKind::NotFound),
            "expected a cache root sync failure (first open: {first_open}), got {result:?}"
        );
        assert!(
            fs::symlink_metadata(displaced.join("guard"))
                .unwrap()
                .is_file()
        );
        fs::rename(&displaced, &target).unwrap();
    }

    open(&link, 1_000_000).close().unwrap();
    assert!(!target.join("guard").exists());
    hook.with_borrow_mut(|slot| {
        *slot = Some((
            target,
            Box::new(|| panic!("clean reopen synced the cache root")),
        ));
    });
    let reopened = open(&link, 1_000_000);
    assert!(hook.with_borrow_mut(|slot| slot.take().is_some()));
    reopened.close().unwrap();
}

#[test]
fn presence_probe_reports_absence_links_and_stat_errors() {
    let dir = ScratchDir::new();
    let path = dir.0.join("guard");
    assert!(!entry_present(&path, "stat guard").unwrap());
    std::os::unix::fs::symlink("missing", &path).unwrap();
    assert!(entry_present(&path, "stat guard").unwrap());
    fs::remove_file(&path).unwrap();
    fs::write(&path, []).unwrap();
    for operation in ["stat guard", "stat journal"] {
        let err = entry_present(&path.join("child"), operation).unwrap_err();
        assert!(matches!(err, CacheError::Io { context, source }
            if context == operation && source.kind() == io::ErrorKind::NotADirectory));
    }
}

/// A marked cache reaches the guarded open even with a dangling guard symlink.
#[test]
fn startup_refuses_a_symlinked_guard_at_the_guard_open() {
    let dir = ScratchDir::new();
    close_with_inserts(&dir.0, []);
    let guard = dir.0.join("guard");
    std::os::unix::fs::symlink("guard", &guard).unwrap();

    let result = open_with(&dir.0, 1_000_000, &origin());

    assert!(
        matches!(&result, Err(CacheError::Io { context, .. }) if context == "create guard"),
        "expected the guarded open to refuse the symlink, got {result:?}"
    );
    assert_eq!(fs::read_link(&guard).unwrap(), Path::new("guard"));
}

#[test]
fn a_torn_journal_record_is_a_trusted_prefix_not_a_rebuild() {
    let dir = ScratchDir::new();
    let [id1, id2] = flush_and_drop_inserts(&dir.0, [20, 21]);

    // Flip the LAST byte of the second record's check — a
    // complete-length record whose integrity still fails must
    // truncate at record 2's own start, leaving record 1 intact.
    tear_insert_record(&dir.0, 2);

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.walk_reads.load(Ordering::Relaxed),
        0,
        "a torn record is a clean decode, never a rebuild trigger"
    );
    assert!(w.live.contains_key(&id1), "the trusted prefix must survive");
    assert!(
        !w.live.contains_key(&id2),
        "the torn record must not be adopted"
    );
}

#[test]
fn a_corrupt_snapshot_falls_back_to_the_cold_rebuild() {
    let dir = ScratchDir::new();
    let ids = close_with_inserts(&dir.0, [30, 31]);

    corrupt_index_snapshot(&dir.0);

    assert_cold_rebuild(&dir.0, ids, "a corrupt snapshot must trigger the walk");
}

#[test]
fn a_corrupt_journal_envelope_falls_back_to_the_cold_rebuild() {
    let dir = ScratchDir::new();
    let ids = close_with_inserts(&dir.0, [40, 41]);

    let journal_path = dir.0.join("index").join("journal");
    fs::write(&journal_path, b"XXXXnotamagic").unwrap_or_else(|e| panic!("{e}"));

    assert_cold_rebuild(&dir.0, ids, "a bad journal envelope must trigger the walk");
}

#[test]
fn a_second_writer_degrades_to_read_only() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = ScratchDir::new();
    let mut writer = open(&dir.0, 1_000_000);
    assert!(
        !writer.is_read_only_degraded(),
        "a writer-mode cache must not report degraded"
    );
    // Insert BEFORE the second opener connects — without this, the
    // "serves hits" claim below is vacuous: `get() == None` would
    // prove nothing about whether the degraded path can serve a
    // real hit at all.
    let (id, bytes) = id_of(50);
    writer.insert(&id, &bytes);

    let counter = WarnCounter::default();
    let subscriber = tracing_subscriber::registry().with(counter.clone());
    let second =
        tracing::subscriber::with_default(subscriber, || open_with(&dir.0, 1_000_000, &origin()));
    let mut second = second.unwrap_or_else(|e| panic!("{e}"));

    assert!(
        second.is_read_only_degraded(),
        "a cache that lost the lock race must report degraded"
    );
    assert_eq!(
        counter.0.load(Ordering::SeqCst),
        1,
        "exactly one warning must fire"
    );

    assert_eq!(
        second.get(&id),
        Some(bytes),
        "the degraded opener must still serve an existing hit, hash-verified"
    );

    let (other_id, other_bytes) = id_of(51);
    second.insert(&other_id, &other_bytes); // silent no-op
    assert_eq!(
        second.get(&other_id),
        None,
        "the insert must not have happened"
    );
}

#[test]
fn a_reader_mid_eviction_completes_or_misses_cleanly() {
    let dir = ScratchDir::new();
    let (id1, b1) = id_of(60);
    let (id2, b2) = id_of(61);
    let object_len = b1.len() as u64;
    let mut cache = open(&dir.0, object_len); // room for exactly one

    cache.insert(&id1, &b1);
    let path1 = object_path(&dir.0, &id1);
    let mut open_handle = File::open(&path1).unwrap_or_else(|e| panic!("{e}"));

    cache.insert(&id2, &b2); // evicts id1 (LRU) to make room

    // POSIX: the already-open descriptor keeps working after the
    // unlink — a reader racing an eviction never sees a torn read.
    let mut via_open_handle = Vec::new();
    open_handle
        .read_to_end(&mut via_open_handle)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(via_open_handle, b1);

    // A FRESH lookup after the eviction is a clean miss, never an
    // error or a torn read.
    assert_eq!(cache.get(&id1), None);
    assert_eq!(cache.get(&id2), Some(b2));
}

#[test]
fn the_marker_handshake_refuses_a_foreign_tuple() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    let marker_path = dir.0.join(MARKER_NAME);
    let mut contents = fs::read_to_string(&marker_path).unwrap_or_else(|e| panic!("{e}"));
    contents = contents.replace("chunker fastcdc-v2020/4.0.1", "chunker fastcdc-v2020/9.9.9");
    fs::write(&marker_path, contents).unwrap_or_else(|e| panic!("{e}"));

    let err = open_with(&dir.0, 1_000_000, &origin()).expect_err("a foreign tuple must be refused");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );
}

/// Origin mismatches are refused whether the lock is free or held.
#[test]
fn a_foreign_origin_is_refused() {
    let dir = ScratchDir::new();
    let a = origin();
    let b = CacheOrigin {
        endpoint_url: "https://other.invalid/".to_owned(),
        ..origin()
    };

    drop(open_with(&dir.0, 1_000_000, &a).unwrap_or_else(|e| panic!("{e}")));
    let err =
        open_with(&dir.0, 1_000_000, &b).expect_err("a foreign origin must be refused (lock free)");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );

    let dir2 = ScratchDir::new();
    let _writer_a = open_with(&dir2.0, 1_000_000, &a).unwrap_or_else(|e| panic!("{e}"));
    let err2 = open_with(&dir2.0, 1_000_000, &b)
        .expect_err("a foreign origin must be refused (lock held)");
    assert!(
        matches!(err2, CacheError::Incompatible { .. }),
        "got {err2:?}"
    );
}

// ------------------------------------------------------- unit rows

#[test]
fn an_oversized_file_is_a_miss() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000_000);
    let (id, bytes) = id_of(70);
    // Insert normally FIRST, so there is a real `live` entry to
    // check for a ghost survivor — a planted-but-never-indexed id
    // cannot demonstrate that the oversized branch evicts, only that
    // it unlinks.
    cache.insert(&id, &bytes);
    let path = object_path(&dir.0, &id);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    let oversized = vec![0u8; usize::try_from(META_MAX_BYTES).unwrap_or(usize::MAX) + 1];
    fs::write(&path, &oversized).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        cache.get(&id),
        None,
        "a file over META_MAX_BYTES is a miss before any read"
    );
    assert!(!path.exists(), "the writer must unlink the oversized file");
    if let Mode::Writer(w) = &cache.mode {
        assert!(
            !w.live.contains_key(&id),
            "the oversized branch must evict the index entry, not leave a ghost that still \
             counts against quota"
        );
    } else {
        panic!("expected writer mode");
    }
}

/// The oversized branch drops the index entry and refunds its bytes
/// even when the unlink fails: the entry and the charge always go
/// together, because `total_bytes` is the sum of `live`'s sizes.
/// What stays behind is a residue on disk that no entry names —
/// `gran verify` reports it, and the accounting under-counts the
/// cache until it is cleared.
#[test]
fn an_oversized_object_whose_unlink_fails_is_still_evicted_and_refunded() {
    let oversized = vec![0u8; usize::try_from(META_MAX_BYTES).unwrap_or(usize::MAX) + 1];

    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000_000);
    let (id, bytes) = id_of(71);
    cache.insert(&id, &bytes);
    let path = object_path(&dir.0, &id);
    let fanout = path
        .parent()
        .unwrap_or_else(|| panic!("an object path always has a fanout parent"))
        .to_path_buf();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&path, &oversized).unwrap_or_else(|e| panic!("{e}"));
    // Unlink permission comes from the DIRECTORY, so this is what
    // makes the unlink fail while the file stays readable.
    fs::set_permissions(&fanout, fs::Permissions::from_mode(0o555))
        .unwrap_or_else(|e| panic!("{e}"));

    let got = cache.get(&id);
    let restored = fs::set_permissions(&fanout, fs::Permissions::from_mode(0o755));

    assert_eq!(got, None, "an oversized file is a miss either way");
    assert!(
        path.exists(),
        "control: the unlink really did fail — if the file is gone this test proves \
         nothing about the residue"
    );
    if let Mode::Writer(w) = &cache.mode {
        assert!(
            !w.live.contains_key(&id),
            "the index entry goes — the object is unusable whatever happened to the name"
        );
        assert_eq!(
            w.total_bytes, 0,
            "and its bytes go with it: the entry and the charge are one thing, and the \
             file left on disk is the residue gran verify reports"
        );
    } else {
        panic!("expected writer mode");
    }
    restored.unwrap_or_else(|e| panic!("{e}"));
}

/// The hash-mismatch twin of the row above, and the other caller
/// of `evict_id`.
#[test]
fn a_corrupt_object_whose_unlink_fails_is_still_evicted_and_refunded() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(72);
    cache.insert(&id, &bytes);
    let path = object_path(&dir.0, &id);
    let fanout = path
        .parent()
        .unwrap_or_else(|| panic!("an object path always has a fanout parent"))
        .to_path_buf();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap_or_else(|e| panic!("{e}"));
    // Same length, different content: the id no longer addresses
    // what is at the name.
    fs::write(&path, vec![0xFFu8; bytes.len()]).unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&fanout, fs::Permissions::from_mode(0o555))
        .unwrap_or_else(|e| panic!("{e}"));

    let got = cache.get(&id);
    let restored = fs::set_permissions(&fanout, fs::Permissions::from_mode(0o755));

    assert_eq!(got, None, "a corrupt object is a miss");
    assert!(
        path.exists(),
        "control: the unlink really did fail — the file is still on disk"
    );
    if let Mode::Writer(w) = &cache.mode {
        assert!(
            !w.live.contains_key(&id),
            "the index entry goes — the bytes at that name failed verification"
        );
        assert_eq!(
            w.total_bytes, 0,
            "and its bytes go with it, leaving the residue on disk for gran verify"
        );
        let shown = cache.used_bytes().unwrap();
        assert_eq!(shown.load(Ordering::Relaxed), 0, "without another insert");
    } else {
        panic!("expected writer mode");
    }
    restored.unwrap_or_else(|e| panic!("{e}"));
}

/// The cache names even reserved sequences without filtering them.
#[test]
fn root_bytes_path_keeps_the_volume_and_twenty_digit_leaf() {
    let root = Path::new("cache");
    let volume = vol("alpha");
    for (seq, leaf) in [
        (0, "00000000000000000000"),
        (42, "00000000000000000042"),
        (u64::MAX, "18446744073709551615"),
    ] {
        assert_eq!(
            root_bytes_path(root, &volume, seq),
            root.join("roots/alpha").join(leaf)
        );
    }
}

#[test]
fn roots_put_get_roundtrip_with_the_20_digit_leaf() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("root-conf-cache");
    let bytes = b"a verified root document".to_vec();

    assert_eq!(cache.get_root_bytes(&v, 1), None);
    cache.put_root_bytes(&v, 1, &bytes);
    assert_eq!(cache.get_root_bytes(&v, 1), Some(bytes.clone()));

    let leaf = dir
        .0
        .join("roots")
        .join(v.as_str())
        .join("00000000000000000001");
    assert!(
        leaf.exists(),
        "the seq leaf must be the 20-digit zero-padded form"
    );
    assert_eq!(fs::read(&leaf).unwrap_or_else(|e| panic!("{e}")), bytes);
}

#[test]
fn the_free_space_gate_refuses_a_root_write_too() {
    let dir = ScratchDir::new();
    let under_watermark = Box::new(FixedFreeSpace(FreeSpaceInfo {
        free_bytes: 100,
        capacity_bytes: 1_000_000_000_000,
    }));
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), under_watermark)
        .unwrap_or_else(|e| panic!("{e}"));
    let v = vol("root-conf-refuse");
    cache.put_root_bytes(&v, 1, b"root bytes");
    assert_eq!(
        cache.get_root_bytes(&v, 1),
        None,
        "the root write must have been skipped"
    );
}

#[test]
fn the_walk_skips_a_foreign_name_and_a_mismatched_fanout_and_an_oversized_file() {
    let dir = ScratchDir::new();
    {
        let cache = open(&dir.0, 1_000_000);
        drop(cache); // establish the marker + directory layout
    }

    let objects = dir.0.join("objects");
    // A legitimate, correctly-placed small object.
    let (good_id, good_bytes) = id_of(80);
    plant_unindexed_object(&dir.0, &good_id, &good_bytes);

    // A non-hex file name under a legitimate fanout dir.
    fs::create_dir_all(objects.join("ab")).unwrap_or_else(|e| panic!("{e}"));
    fs::write(objects.join("ab").join("not-a-digest.txt"), b"nope")
        .unwrap_or_else(|e| panic!("{e}"));

    // A valid 64-hex name placed under the WRONG fanout directory.
    let (mismatched_id, mismatched_bytes) = id_of(81);
    let real_hex = mismatched_id.digest_hex();
    fs::create_dir_all(objects.join("00")).unwrap_or_else(|e| panic!("{e}"));
    fs::write(objects.join("00").join(&real_hex), &mismatched_bytes)
        .unwrap_or_else(|e| panic!("{e}"));

    // An oversized but otherwise well-formed entry.
    let (big_id, _) = id_of(82);
    let oversized = vec![0u8; usize::try_from(META_MAX_BYTES).unwrap_or(usize::MAX) + 1];
    plant_unindexed_object(&dir.0, &big_id, &oversized);

    // Force the cold rebuild walk.
    corrupt_index_snapshot(&dir.0);

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert!(w.walk_reads.load(Ordering::Relaxed) > 0);
    assert_eq!(
        w.live.len(),
        1,
        "only the one legitimate object must be adopted"
    );
    assert_eq!(w.entries_lru().first().map(|(e, _)| *e), Some(good_id));
}

// ---------------------------------------------------- more unit rows

#[test]
fn writer_open_sweeps_orphaned_txn_staging() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish the marker + directory layout

    let orphan = dir.0.join("txn").join("12345-0");
    fs::write(&orphan, b"orphaned staging from a crashed writer").unwrap_or_else(|e| panic!("{e}"));
    assert!(orphan.exists());

    drop(open(&dir.0, 1_000_000));
    assert!(
        !orphan.exists(),
        "a writer open must sweep orphaned txn/ staging"
    );
}

/// A SYMLINK planted at a staging name must be cleared like every
/// other non-directory entry, and its target must survive.
///
/// Leaving it is a permanent wedge, not a conservative choice.
/// `atomic_write` stages under `<pid>-<counter>`, and the OS reuses
/// numeric pids while every fresh process restarts its counter at
/// zero — so a link planted at `txn/<pid>-0` makes `create_new`
/// fail `EEXIST` for that pid forever, and the sweep is the only
/// thing that ever clears the name. Removing it is safe for exactly
/// the reason the sweep can be trusted at all: `remove_file` never
/// follows its FINAL component, so the link NAME is unlinked and
/// the target is untouched. The directory half of this row is what
/// pins the one entry the sweep still leaves: a directory.
#[test]
fn writer_open_sweeps_a_symlinked_txn_entry_without_following_it() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    let outside = ScratchDir::new();
    let victim = outside.0.join("someone-elses-file");
    fs::write(&victim, b"must survive byte for byte").unwrap_or_else(|e| panic!("{e}"));

    let planted = dir.0.join("txn").join("12345-0");
    std::os::unix::fs::symlink(&victim, &planted).unwrap_or_else(|e| panic!("{e}"));

    drop(open(&dir.0, 1_000_000));

    assert!(
        fs::symlink_metadata(&planted).is_err(),
        "a symlink at a staging name wedges create_new EEXIST for that pid forever; the \
         sweep must remove the NAME"
    );
    assert_eq!(
        fs::read(&victim).unwrap_or_else(|e| panic!("{e}")),
        b"must survive byte for byte".to_vec(),
        "and remove_file must not have followed the link — the target is untouched"
    );

    // A DIRECTORY under txn/ is an anomaly, not staging, and must
    // still be left alone: the sweep widens to symlinks, not
    // to everything.
    let subdir = dir.0.join("txn").join("a-directory");
    fs::create_dir(&subdir).unwrap_or_else(|e| panic!("{e}"));
    drop(open(&dir.0, 1_000_000));
    assert!(
        fs::symlink_metadata(&subdir)
            .unwrap_or_else(|e| panic!("{e}"))
            .file_type()
            .is_dir(),
        "a directory under txn/ must not be swept"
    );
}

/// The symlink's twin. A FIFO (or a socket, or a device node) at
/// `txn/<pid>-0` wedges `create_new` with `EEXIST` for that pid
/// exactly as a symlink does, and `unlink(2)` removes all of them —
/// so "a symlink and a regular file" was never the right line. The
/// line is DIRECTORY: that one entry is an anomaly rather than
/// staging and is deliberately left alone.
#[test]
fn writer_open_sweeps_a_fifo_at_a_staging_name_and_still_leaves_a_directory() {
    use std::os::unix::fs::FileTypeExt as _;

    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    let planted = dir.0.join("txn").join("12345-0");
    crate::fsguard::testutil::mkfifo(&planted);
    assert!(
        fs::symlink_metadata(&planted).is_ok_and(|meta| meta.file_type().is_fifo()),
        "control: the plant really is a FIFO, not a regular file"
    );
    let subdir = dir.0.join("txn").join("a-directory");
    fs::create_dir(&subdir).unwrap_or_else(|e| panic!("{e}"));

    drop(open(&dir.0, 1_000_000));

    assert!(
        fs::symlink_metadata(&planted).is_err(),
        "a FIFO at a staging name wedges create_new EEXIST for that pid forever and unlink \
         removes it; the sweep must clear the NAME"
    );
    assert!(
        fs::symlink_metadata(&subdir)
            .unwrap_or_else(|e| panic!("{e}"))
            .file_type()
            .is_dir(),
        "a directory under txn/ is the one plant the sweep leaves alone"
    );
}

/// An entry the sweep cannot remove must be skipped, never
/// propagated: one such name would otherwise fail every writer open
/// of this cache forever, where the entry on its own only wedges
/// the single staging name it occupies. Unlink permission comes
/// from the DIRECTORY, not the entry, so a `0o555` `txn/` is the
/// portable way to make one name un-sweepable while leaving it
/// readable — and it is also the shape where nothing at all can be
/// staged, which the open deliberately does not detect: a write
/// that cannot stage warns per write (see the sweep's own doc).
#[test]
fn a_txn_entry_that_cannot_be_unlinked_is_skipped_not_propagated() {
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    let txn = dir.0.join("txn");
    let planted = txn.join("12345-0");
    crate::fsguard::testutil::mkfifo(&planted);
    assert!(
        fs::symlink_metadata(&planted).is_ok_and(|meta| meta.file_type().is_fifo()),
        "control: the plant really is a FIFO, not a regular file"
    );
    fs::set_permissions(&txn, fs::Permissions::from_mode(0o555)).unwrap_or_else(|e| panic!("{e}"));

    let opened = open_with(&dir.0, 1_000_000, &origin());
    let restored = fs::set_permissions(&txn, fs::Permissions::from_mode(0o755));

    assert!(
        opened.is_ok(),
        "an entry the sweep cannot remove must be skipped, never propagated — one such \
         name would otherwise wedge every writer open of this cache forever: {:?}",
        opened.err()
    );
    restored.unwrap_or_else(|e| panic!("{e}"));
    assert!(
        fs::symlink_metadata(&planted).is_ok_and(|meta| meta.file_type().is_fifo()),
        "control: the plant really was un-sweepable — if it is gone this test proved \
         nothing about the skip"
    );
    drop(opened);
}

#[test]
fn a_degraded_opener_never_sweeps_txn() {
    let dir = ScratchDir::new();
    let _writer = open(&dir.0, 1_000_000); // holds the exclusive lock

    let leftover = dir.0.join("txn").join("67890-0");
    fs::write(&leftover, b"the live writer's own staging file").unwrap_or_else(|e| panic!("{e}"));

    let _degraded = open_with(&dir.0, 1_000_000, &origin()).unwrap_or_else(|e| panic!("{e}"));
    assert!(leftover.exists(), "a degraded opener must never sweep txn/");
}

#[test]
fn an_oversized_root_file_is_a_miss() {
    let dir = ScratchDir::new();
    let cache = open(&dir.0, 1_000_000);
    let v = vol("root-conf-oversized");
    let leaf_dir = dir.0.join("roots").join(v.as_str());
    fs::create_dir_all(&leaf_dir).unwrap_or_else(|e| panic!("{e}"));
    let leaf = leaf_dir.join("00000000000000000001");
    let oversized = vec![0u8; usize::try_from(ROOT_MAX_BYTES).unwrap_or(usize::MAX) + 1];
    fs::write(&leaf, &oversized).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        cache.get_root_bytes(&v, 1),
        None,
        "a root over ROOT_MAX_BYTES is a miss before any content read"
    );
    // Read-side only: unlike an oversized OBJECT, an oversized
    // root is never unlinked — roots are never swept.
    assert!(
        leaf.exists(),
        "the oversized root file must NOT be unlinked"
    );
}

#[test]
fn a_whitespace_endpoint_url_is_refused_before_any_disk_touch() {
    let dir = ScratchDir::new();
    let bad = CacheOrigin {
        endpoint_url: "https://exa mple.invalid/".to_owned(),
        ..origin()
    };

    let err = Cache::open_with_free_space(&dir.0, 1_000_000, &bad, plenty())
        .expect_err("an endpoint_url with an embedded space must be refused");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );

    assert!(
        !dir.0.join("lock").exists(),
        "the grammar check must run before any disk touch"
    );
    assert!(!dir.0.join("objects").exists());
    assert!(!dir.0.join(MARKER_NAME).exists());
}

// ------------------------------------------- cold-rebuild edge rows

#[test]
fn ql_an_oversized_snapshot_triggers_the_cold_rebuild_walk() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish the marker + directory layout

    // A sparse file: cheap (no real content written), but its
    // metadata().len() alone must already refuse it, before any
    // read is attempted.
    let snapshot_path = dir.0.join("index").join("snapshot");
    let f = File::create(&snapshot_path).unwrap_or_else(|e| panic!("{e}"));
    f.set_len(INDEX_FILE_MAX_BYTES + 1)
        .unwrap_or_else(|e| panic!("{e}"));
    drop(f);

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert!(
        w.walk_reads.load(Ordering::Relaxed) > 0,
        "an over-cap snapshot must route through the cold rebuild walk before any read"
    );
}

#[test]
fn ql_an_oversized_journal_triggers_the_cold_rebuild_walk() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    // A journal that is FULLY decodable on its own (a clean EOF,
    // zero torn records — every record is a valid no-op touch of
    // an id nobody ever inserted) but exceeds INDEX_FILE_MAX_BYTES.
    // Without the cap this would replay clean (walk_reads == 0);
    // the cap alone must route it to the walk instead.
    let (absent_id, _) = id_of(99);
    let touch_count = (INDEX_FILE_MAX_BYTES / 37) + 100_000; // 37 B/touch record; comfortably over the cap
    let mut body = Vec::new();
    for _ in 0..touch_count {
        cacheindex::encode_record_into(&mut body, &Record::Touch { id: absent_id });
    }
    let mut full = Vec::new();
    full.extend_from_slice(&cacheindex::MAGIC);
    full.extend_from_slice(&cacheindex::VERSION.to_be_bytes());
    full.push(2); // journal kind
    full.extend_from_slice(&body);
    assert!(
        full.len() as u64 > INDEX_FILE_MAX_BYTES,
        "fixture must actually exceed the cap"
    );

    // Sanity: taken alone (no size cap applied), this journal IS
    // fully, cleanly decodable — the size cap is the ONLY thing
    // that can be routing this to the walk, not a decode failure.
    let (records, tail) = cacheindex::decode_journal(&full).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        records.len(),
        usize::try_from(touch_count).unwrap_or(usize::MAX)
    );
    assert_eq!(tail, JournalTail::CleanEof);

    fs::write(dir.0.join("index").join("journal"), &full).unwrap_or_else(|e| panic!("{e}"));

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert!(
        w.walk_reads.load(Ordering::Relaxed) > 0,
        "an over-cap journal must route through the cold rebuild walk, not a clean replay \
         (without the cap this would replay clean, walk_reads == 0)"
    );
}

#[test]
fn ql_a_reinserted_id_is_counted_once() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(100);
    cache.insert(&id, &bytes);
    let after_first = if let Mode::Writer(w) = &cache.mode {
        w.total_bytes
    } else {
        panic!("expected writer mode");
    };

    // The second `insert` of the SAME id replaces the file with the
    // same bytes, so total_bytes must not move at all, let alone
    // double-count.
    cache.insert(&id, &bytes);
    if let Mode::Writer(w) = &cache.mode {
        assert_eq!(
            w.total_bytes, after_first,
            "a reinsert must count the id exactly once"
        );
        assert_eq!(w.live.len(), 1);
    } else {
        panic!("expected writer mode");
    }
}

#[test]
fn a_symlinked_object_path_is_a_miss() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new(); // outside the cache root entirely
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(90);

    let outside_file = outside.0.join("planted");
    symlink_object_leaf(&dir.0, &id, &outside_file, &bytes);

    assert_eq!(
        cache.get(&id),
        None,
        "a symlink at an object path must be a miss, never a followed read"
    );
}

#[test]
fn get_refuses_an_object_fifo_swapped_in_after_lstat_without_blocking() {
    let dir = ScratchDir::new();
    let mut seeded = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(216);
    seeded.insert(&id, &bytes);
    assert_eq!(
        seeded.get(&id),
        Some(bytes),
        "positive control: the exact object path must be readable while it is regular"
    );
    seeded.close().unwrap_or_else(|e| panic!("{e}"));

    let path = object_path(&dir.0, &id);
    let hook_fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_by_hook = hook_fired.clone();
    let swapped_path = path.clone();
    let mut hooks = PATH_READ_POST_STAT_HOOKS
        .lock()
        .unwrap_or_else(|e| panic!("{e}"));
    hooks.push(PathReadPostStatHook {
        path,
        action: Box::new(move || {
            fs::remove_file(&swapped_path).unwrap_or_else(|e| panic!("{e}"));
            crate::fsguard::testutil::mkfifo(&swapped_path);
            fired_by_hook.store(true, Ordering::SeqCst);
            Ok(())
        }),
    });
    drop(hooks);

    let cache_root = dir.0.clone();
    let (result, before, after) = crate::fsguard::testutil::within_deadline(
        "Cache::get after an object leaf is swapped to a FIFO",
        move || {
            let mut cache = open(&cache_root, 1_000_000);
            let before = (writer_totals(&cache), journal_record_counts(&cache));
            let result = cache.get(&id);
            let after = (writer_totals(&cache), journal_record_counts(&cache));
            (result, before, after)
        },
    );

    assert!(
        hook_fired.load(Ordering::SeqCst),
        "control: the regular object must have been replaced immediately before its open"
    );
    assert_eq!(result, None, "a FIFO object must remain a cache miss");
    assert_eq!(before.0, (1, u64::from(OBJECT_FIXTURE_BYTES)), "control");
    assert_eq!(after, before, "only a missing file drops its record");
}

/// A foreign entry at an object leaf is replaced by the write
/// itself. `atomic_write`'s final `rename` replaces a non-directory
/// `dest` atomically and never follows it — POSIX `rename(2)`
/// replaces the LINK, not its target — so no separate deletion
/// primitive is needed and none exists. The classification's job at
/// this arm is to say so in a `warn!` before the write runs. The
/// fanout here is a REAL directory, so it is the LEAF decision
/// under test and not the fanout guard.
#[test]
fn insert_replaces_a_foreign_object_leaf_through_the_atomic_rename() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(214);
    let victim = outside.0.join("victim");
    let victim_bytes = b"outside bytes must remain unchanged".to_vec();
    let path = symlink_object_leaf(&dir.0, &id, &victim, &victim_bytes);
    let parent = path
        .parent()
        .unwrap_or_else(|| panic!("an object path always has a fanout parent"));
    assert_eq!(
        cache.get(&id),
        None,
        "control: the planted symlink must be a cache miss before insert"
    );
    assert!(
        fs::symlink_metadata(parent).is_ok_and(|meta| meta.is_dir()),
        "control: the fanout is a real directory, so the leaf is what is under test"
    );

    cache.insert(&id, &bytes);

    assert!(
        fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()),
        "the rename must replace the planted link — declining leaves the object \
         uncacheable forever, since nothing else clears the name"
    );
    assert_eq!(
        fs::read(&victim).unwrap_or_else(|e| panic!("{e}")),
        victim_bytes,
        "and the link's TARGET is untouched: rename replaces the link, never what it \
         points at"
    );
    assert_eq!(
        cache.get(&id),
        Some(bytes.clone()),
        "the object is cached, so the next read is a hit rather than another origin fetch"
    );
}

/// A DIRECTORY at the object leaf is the one foreign shape the
/// write cannot replace: `rename(2)` refuses a directory `dest`
/// (`EISDIR`/`ENOTEMPTY`), and no unlink can clear one either. So
/// the classification declines IMMEDIATELY, before the quota check
/// and before eviction — a call that can never write must not have
/// deleted other objects to make room it will never use.
#[test]
fn insert_declines_a_directory_at_the_object_leaf_before_evicting_anything() {
    let dir = ScratchDir::new();
    let picks = ids_in_distinct_fanouts(&dir.0, 2);
    let pick = |i: usize| {
        picks
            .get(i)
            .cloned()
            .unwrap_or_else(|| panic!("pick {i} is present by construction"))
    };
    let (lru_id, lru_bytes, _) = pick(0);
    let (blocked_id, blocked_bytes, _) = pick(1);
    let object_len = lru_bytes.len() as u64;

    // Room for exactly one object, so an insert that reaches the
    // eviction loop takes the one already there.
    let mut cache = open(&dir.0, object_len);
    cache.insert(&lru_id, &lru_bytes);
    assert_eq!(
        cache.get(&lru_id),
        Some(lru_bytes.clone()),
        "control: the cache really holds the object the decline must not cost"
    );

    let path = object_path(&dir.0, &blocked_id);
    fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{e}"));
    let inside = path.join("someone-elses-file");
    fs::write(&inside, b"must survive").unwrap_or_else(|e| panic!("{e}"));

    cache.insert(&blocked_id, &blocked_bytes);

    assert_eq!(
        cache.get(&lru_id),
        Some(lru_bytes),
        "an insert that can never write must decline BEFORE eviction: evicting first \
         spends the cache's contents on a write that never happens"
    );
    assert!(
        fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()),
        "a leaf no write can replace must be left exactly where it is"
    );
    assert_eq!(
        fs::read(&inside).unwrap_or_else(|e| panic!("{e}")),
        b"must survive".to_vec(),
        "and nothing under it may have been touched"
    );
    assert_eq!(cache.get(&blocked_id), None, "the object stays uncached");
}

/// The count and the charged bytes the writer index currently
/// holds — the pair an eviction moves and a decline must not.
fn writer_totals(cache: &Cache) -> (usize, u64) {
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    (w.live.len(), w.total_bytes)
}

/// The writer trims before any cache access. A lock contender can still read
/// every object, and the trim leaves roots and freshness state alone.
#[test]
fn opening_with_a_smaller_quota_trims_the_lru_only_in_writer_mode() {
    let dir = ScratchDir::new();
    let (old_id, old_bytes) = id_of(1);
    let (new_id, new_bytes) = id_of(2);
    let quota = new_bytes.len() as u64;
    let volume = vol("trim");
    let hint = PersistedHint {
        seq: 7,
        token: "\"trim\"".into(),
        stamp_secs: 10,
    };
    let mut writer = open(&dir.0, quota * 2);
    writer.insert(&new_id, &new_bytes);
    writer.insert(&old_id, &old_bytes);
    assert_eq!(writer.get(&new_id), Some(new_bytes.clone()));
    writer.put_root_bytes(&volume, 7, b"stored root");
    writer.raise_anchor(&volume, Some(7), HintUpdate::Replace(hint.clone()));
    writer.raise_mount_anchor(&volume, 7).unwrap();
    writer.maintain();
    let journal = read_index_fixture(&dir.0, "journal");

    let mut reader = open(&dir.0, quota);
    assert!(reader.is_read_only_degraded());
    assert_eq!(reader.get(&old_id), Some(old_bytes));
    assert_eq!(reader.get(&new_id), Some(new_bytes.clone()));
    reader.close().unwrap();
    assert_eq!(read_index_fixture(&dir.0, "journal"), journal);
    assert_eq!(writer_totals(&writer), (2, quota * 2));
    writer.close().unwrap();

    let mut trimmed = open(&dir.0, quota);
    assert_eq!(writer_totals(&trimmed), (1, quota));
    assert!(!object_path(&dir.0, &old_id).exists());
    assert_eq!(trimmed.get(&new_id), Some(new_bytes));
    assert_eq!(
        trimmed.get_root_bytes(&volume, 7).as_deref(),
        Some(&b"stored root"[..])
    );
    let anchor = trimmed.read_anchor(&volume).unwrap().unwrap();
    assert_eq!((anchor.seq, anchor.hint), (7, Some(hint)));
    assert_eq!(trimmed.read_mount_anchor(&volume).unwrap(), Some(7));
    // Lose the buffered eviction as in an unclean stop. The unlinked file
    // is still absent, and reopening can settle the index again.
    trimmed.abandon();
    let reopened = open(&dir.0, quota);
    assert_eq!(writer_totals(&reopened), (1, quota));
    reopened.close().unwrap();

    let root = crate::verify::VerifyRoot::open(&dir.0).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        crate::verify::run_verify_root(&root, &mut out, &mut err),
        0,
        "{out:?} {err:?}"
    );
}

/// How many journal records there are, and how many of them are still in
/// the buffer.
fn journal_record_counts(cache: &Cache) -> (u64, u64) {
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    (w.journal_total_records, w.journal_buf_records)
}

/// Reopen after an object reached its final name without a journal record.
#[track_caller]
fn open_with_unindexed_object(root: &Path, quota: u64) -> (Cache, GrainId, Vec<u8>) {
    let cache = open(root, quota);
    let (id, bytes) = id_of(1);
    plant_unindexed_object(root, &id, &bytes);
    cache.abandon();
    let reopened = open(root, quota);
    assert_eq!(writer_totals(&reopened), (0, 0));
    (reopened, id, bytes)
}

/// A hit counts the object without evicting. The next insert returns to the quota.
#[test]
fn a_hit_charges_an_unindexed_object_and_evicts_nothing() {
    let dir = ScratchDir::new();
    let quota = u64::from(OBJECT_FIXTURE_BYTES);
    let (mut cache, id, bytes) = open_with_unindexed_object(&dir.0, quota);
    let (old, old_bytes) = id_of(2);
    cache.insert(&old, &old_bytes);

    assert_eq!(cache.get(&id), Some(bytes));
    assert_eq!(writer_totals(&cache), (2, 2 * quota));
    assert_eq!(cache.get(&old), Some(old_bytes));
    let [new] = insert_fixture_objects(&mut cache, [3]);
    assert_eq!(writer_totals(&cache), (1, quota));
    assert_eq!(cache.get(&id), None);
    assert_eq!(cache.get(&old), None);
    assert!(cache.get(&new).is_some());
}

/// A verified hit corrects a stale size, and the journal keeps the correction.
#[test]
fn a_hit_corrects_the_recorded_size_of_a_listed_object() {
    let dir = ScratchDir::new();
    let size = u64::from(OBJECT_FIXTURE_BYTES);
    let quota = 2 * size;
    let (id, bytes) = id_of(1);
    let [other] = close_with_inserts(&dir.0, [2]);
    plant_unindexed_object(&dir.0, &id, b"damaged");
    corrupt_index_snapshot(&dir.0);

    // The rebuild lists the damaged file by its length on disk. The
    // records that would correct it are lost with the process.
    let mut cache = open(&dir.0, quota);
    assert_eq!(writer_totals(&cache), (2, size + 7));
    let fanout = object_path(&dir.0, &id).parent().unwrap().to_path_buf();
    fs::set_permissions(&fanout, fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(cache.get(&id), None);
    fs::set_permissions(&fanout, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        cache.insert_with_outcome(&id, &bytes),
        InsertOutcome::Cached
    );
    cache.abandon();

    let mut cache = open(&dir.0, quota);
    assert_eq!(writer_totals(&cache), (2, size + 7));
    assert_eq!(cache.get(&id), Some(bytes));
    assert_eq!(writer_totals(&cache), (2, quota));
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let reopened = open(&dir.0, quota);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(w.walk_reads.load(Ordering::Relaxed), 0);
    assert_eq!(writer_totals(&reopened), (2, quota));
    assert_eq!(
        w.entries_lru(),
        [(other, OBJECT_FIXTURE_BYTES), (id, OBJECT_FIXTURE_BYTES)]
    );
}

/// Inserting fetched bytes replaces a damaged unlisted file and charges the new bytes.
#[test]
fn insert_replaces_a_damaged_unindexed_object() {
    let dir = ScratchDir::new();
    let quota = u64::from(OBJECT_FIXTURE_BYTES);
    let mut cache = open(&dir.0, quota);
    let (id, bytes) = id_of(1);
    plant_unindexed_object(&dir.0, &id, b"damaged");

    assert_eq!(
        cache.insert_with_outcome(&id, &bytes),
        InsertOutcome::Cached
    );
    assert_eq!(fs::read(object_path(&dir.0, &id)).unwrap(), bytes);
    assert_eq!(writer_totals(&cache), (1, quota));
    assert_eq!(cache.get(&id), Some(bytes));
}

/// The read bound limits the supplied bytes a later hit can serve, not the file they replace.
#[test]
fn insert_replaces_an_oversized_unindexed_object() {
    let dir = ScratchDir::new();
    let quota = u64::from(OBJECT_FIXTURE_BYTES);
    let mut cache = open(&dir.0, quota);
    let (id, bytes) = id_of(1);
    let oversized = vec![0u8; usize::try_from(META_MAX_BYTES).unwrap_or(usize::MAX) + 1];
    plant_unindexed_object(&dir.0, &id, &oversized);

    assert_eq!(
        cache.insert_with_outcome(&id, &bytes),
        InsertOutcome::Cached
    );
    assert_eq!(fs::read(object_path(&dir.0, &id)).unwrap(), bytes);
    assert_eq!(writer_totals(&cache), (1, quota));
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let mut reopened = open(&dir.0, quota);
    assert_eq!(writer_totals(&reopened), (1, quota));
    assert_eq!(reopened.get(&id), Some(bytes));
}

/// Exercise the same access below, at and above the rebuild's entry limit.
#[track_caller]
fn check_adoption_cap(access: fn(&mut Cache, &GrainId, &[u8])) {
    let size = u64::from(OBJECT_FIXTURE_BYTES);
    for (adoption_cap, should_adopt) in [(3, true), (2, false), (1, false)] {
        let dir = ScratchDir::new();
        let (mut cache, id, bytes) = open_with_unindexed_object(&dir.0, 3 * size);
        insert_fixture_objects(&mut cache, [2, 3]);
        let Mode::Writer(w) = &mut cache.mode else {
            panic!("expected writer mode");
        };
        w.adoption_cap = adoption_cap;
        let mut expected = w.entries_lru();
        let records = w.journal_total_records;

        access(&mut cache, &id, &bytes);
        assert_eq!(fs::read(object_path(&dir.0, &id)).unwrap(), bytes);
        let Mode::Writer(w) = &cache.mode else {
            panic!("expected writer mode");
        };
        if should_adopt {
            expected.push((id, OBJECT_FIXTURE_BYTES));
            assert_eq!(writer_totals(&cache), (3, 3 * size));
        } else {
            assert_eq!(writer_totals(&cache), (2, 2 * size));
            assert_eq!(w.journal_total_records, records);
        }
        assert_eq!(w.entries_lru(), expected);
    }
}

/// A verified hit still returns the bytes when adoption would exceed the cap.
#[test]
fn a_hit_respects_the_adoption_cap() {
    check_adoption_cap(|cache, id, bytes| assert_eq!(cache.get(id).as_deref(), Some(bytes)));
}

/// An existing file still counts as cached when adoption would exceed the cap.
#[test]
fn insert_respects_the_adoption_cap() {
    check_adoption_cap(|cache, id, bytes| {
        assert_eq!(cache.insert_with_outcome(id, bytes), InsertOutcome::Cached);
    });
}

/// Both orders of access share one charge. An insert replaces the file and
/// journals its record even after a hit listed the object.
#[test]
fn a_hit_and_insert_charge_an_unindexed_object_once() {
    for hit_first in [true, false] {
        let dir = ScratchDir::new();
        let size = u64::from(OBJECT_FIXTURE_BYTES);
        let (mut cache, id, bytes) = open_with_unindexed_object(&dir.0, size * 2);
        if hit_first {
            assert_eq!(cache.get(&id).as_ref(), Some(&bytes));
        }
        cache.insert(&id, &bytes);
        if !hit_first {
            assert_eq!(cache.get(&id), Some(bytes));
        }
        assert_eq!(writer_totals(&cache), (1, size));
        let Mode::Writer(w) = &cache.mode else {
            panic!("expected writer mode");
        };
        let (records, tail) = cacheindex::replay_journal(&w.journal_buf);
        assert_eq!(tail, JournalTail::CleanEof);
        let insert = Record::Insert {
            id,
            size: OBJECT_FIXTURE_BYTES,
        };
        if hit_first {
            assert_eq!(records, [insert, insert]);
        } else {
            assert_eq!(records, [insert, Record::Touch { id }]);
        }
    }
}

/// Journal replay must recover the charge before another read can mask a miss.
#[test]
fn an_unindexed_object_is_listed_on_reopen_after_a_hit_or_insert() {
    for hit in [true, false] {
        let dir = ScratchDir::new();
        let quota = u64::from(OBJECT_FIXTURE_BYTES);
        let (mut cache, id, bytes) = open_with_unindexed_object(&dir.0, quota);
        if hit {
            assert_eq!(cache.get(&id), Some(bytes));
        } else {
            cache.insert(&id, &bytes);
        }
        cache.close().unwrap_or_else(|e| panic!("{e}"));
        let reopened = open(&dir.0, quota);
        let Mode::Writer(w) = &reopened.mode else {
            panic!("expected writer mode");
        };
        assert_eq!(w.walk_reads.load(Ordering::Relaxed), 0);
        assert_eq!(writer_totals(&reopened), (1, quota));
        assert_eq!(w.entries_lru(), [(id, OBJECT_FIXTURE_BYTES)]);
    }
}

/// Listing an object larger than the quota would drain the cache at the next insert.
#[test]
fn a_hit_leaves_an_unindexed_object_over_quota_unlisted() {
    let dir = ScratchDir::new();
    let (mut cache, id, bytes) = open_with_unindexed_object(&dir.0, 1);
    let small = GrainId::of(b"x");
    cache.insert(&small, b"x");
    for _ in 0..2 {
        assert_eq!(cache.get(&id).as_ref(), Some(&bytes));
    }
    assert_eq!(writer_totals(&cache), (1, 1));
    assert_eq!(cache.get(&small), Some(b"x".to_vec()));
}

/// An over-quota insert leaves the unlisted file and the LRU intact.
#[test]
fn insert_leaves_an_unindexed_object_over_quota() {
    let dir = ScratchDir::new();
    let (mut cache, id, bytes) = open_with_unindexed_object(&dir.0, 2);
    let [first, second] = [b"x", b"y"].map(|data| {
        let small = GrainId::of(data);
        cache.insert(&small, data);
        small
    });
    assert_eq!(writer_totals(&cache), (2, 2));

    assert_eq!(cache.insert_with_outcome(&id, &bytes), InsertOutcome::Quota);
    assert_eq!(fs::read(object_path(&dir.0, &id)).unwrap(), bytes);
    assert_eq!(writer_totals(&cache), (2, 2));
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(w.entries_lru(), [(first, 1), (second, 1)]);
    assert_eq!(cache.get(&first), Some(b"x".to_vec()));
    assert_eq!(cache.get(&second), Some(b"y".to_vec()));
}

/// The degraded opener leaves the unlisted file and journal alone.
#[test]
fn a_degraded_opener_does_not_charge_an_unindexed_object() {
    let dir = ScratchDir::new();
    let quota = u64::from(OBJECT_FIXTURE_BYTES);
    let (writer, id, bytes) = open_with_unindexed_object(&dir.0, quota);
    let journal = read_index_fixture(&dir.0, "journal");
    let mut reader = open(&dir.0, quota);
    assert!(reader.is_read_only_degraded());
    assert_eq!(reader.get(&id).as_ref(), Some(&bytes));
    assert_eq!(
        reader.insert_with_outcome(&id, &bytes),
        InsertOutcome::Degraded
    );
    reader.close().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_index_fixture(&dir.0, "journal"), journal);
    assert!(object_path(&dir.0, &id).exists());
    assert_eq!(writer_totals(&writer), (0, 0));
}

/// **A write that cannot even be STAGED must evict nothing.**
///
/// Staging BEFORE the eviction is what keeps a cache that cannot
/// write merely non-caching rather than DRAINING: an insert that
/// evicted first would spend the cache's contents on a write that
/// can never land, and each repeat would spend more, down to the
/// room the largest attempted insert needs.
///
/// **The plant is a NON-DIRECTORY at `txn/`, not a `0o555` `txn/`.**
/// A `0o555` `txn/` is the shape an operator actually meets — the
/// one `sweep_orphaned_txn_files`' own doc names, where every
/// staging `create_new` fails and the open deliberately does not
/// detect it — but it is not a refusal a TEST can rely on: a process
/// running as root, or a filesystem that ignores mode bits, writes
/// into it anyway, and the row would then go green having asserted
/// nothing. A regular file at the `txn` name makes staging's
/// `create_new` fail `ENOTDIR` for every uid on every filesystem, so
/// this regression is refused deterministically or not at all.
#[test]
fn an_insert_that_cannot_stage_evicts_nothing() {
    let dir = ScratchDir::new();
    let picks = ids_in_distinct_fanouts(&dir.0, 2);
    let pick = |i: usize| {
        picks
            .get(i)
            .cloned()
            .unwrap_or_else(|| panic!("pick {i} is present by construction"))
    };
    let (lru_id, lru_bytes, _) = pick(0);
    let (new_id, new_bytes, _) = pick(1);
    let object_len = lru_bytes.len() as u64;

    // Room for exactly one object, so the second insert must reach
    // the eviction loop and take the one already there.
    let mut cache = open(&dir.0, object_len);
    cache.insert(&lru_id, &lru_bytes);
    assert_eq!(
        cache.get(&lru_id),
        Some(lru_bytes.clone()),
        "control: the cache really holds the object the decline must not cost"
    );

    // The cache is already open and holds its lock, so nothing
    // re-sweeps or re-creates `txn/` behind this: the plant stands
    // for the rest of the row.
    let txn = dir.0.join("txn");
    fs::remove_dir_all(&txn).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&txn, b"a regular file where txn/ would be").unwrap_or_else(|e| panic!("{e}"));
    assert!(
        fs::symlink_metadata(&txn).is_ok_and(|m| m.file_type().is_file()),
        "control: the plant must really be a non-directory, or nothing below refuses"
    );
    // And the refusal itself, measured rather than assumed: no uid
    // and no filesystem lets a name be created UNDER a regular file.
    assert!(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(txn.join("stageability-probe"))
            .is_err(),
        "control: staging under the plant must be impossible, or the row asserts nothing"
    );

    let before = writer_totals(&cache);

    cache.insert(&new_id, &new_bytes);

    assert_eq!(
        writer_totals(&cache),
        before,
        "an insert that cannot stage must leave the index exactly as it found it — \
         both the object count and the charged bytes"
    );
    assert_eq!(
        cache.get(&lru_id),
        Some(lru_bytes),
        "and the LRU object itself must still be on disk and readable"
    );
    assert_eq!(cache.get(&new_id), None, "while nothing new was cached");
}

/// **A non-directory at `objects/<2hex>` is FOREIGN, and both paths
/// say so.** The cache creates nothing but a directory at an object
/// fanout, so a regular file (or a FIFO, or a socket) there belongs
/// to something else and no object of this cache can exist beneath
/// it. `Store::open_fanout` likewise refuses that entry when opening
/// the store fanout as a directory.
///
/// The failure this closes is SILENCE, not unsafety. A read under
/// such a fanout fails `ENOTDIR` inside `open_regular_read`; treated
/// as an ordinary miss, every object in that fanout would be
/// permanently uncacheable and permanently un-servable with nothing
/// in the log to say why — an operator sees a cache that is simply
/// never warm. Both the read and the write must NAME it.
#[test]
fn a_non_directory_object_fanout_is_foreign_to_both_the_read_and_the_write() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = ScratchDir::new();
    let picks = ids_in_distinct_fanouts(&dir.0, 2);
    let pick = |i: usize| {
        picks
            .get(i)
            .cloned()
            .unwrap_or_else(|| panic!("pick {i} is present by construction"))
    };
    let (lru_id, lru_bytes, _) = pick(0);
    let (blocked_id, blocked_bytes, blocked_fanout) = pick(1);
    let object_len = lru_bytes.len() as u64;

    // Room for exactly one object, so an insert that got past the
    // guard would reach the eviction loop and take the one already
    // there — which is what the untouched totals below refute.
    let mut cache = open(&dir.0, object_len);
    cache.insert(&lru_id, &lru_bytes);
    assert_eq!(
        cache.get(&lru_id),
        Some(lru_bytes.clone()),
        "control: the cache really holds the object the refusal must not cost"
    );

    let planted = b"a regular file where a fanout directory would be".to_vec();
    fs::write(&blocked_fanout, &planted).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        fs::symlink_metadata(&blocked_fanout).is_ok_and(|m| m.file_type().is_file()),
        "control: the plant is a REGULAR FILE, not the symlink the other rows use"
    );

    let before = writer_totals(&cache);
    let counter = WarnCounter::default();
    let subscriber = tracing_subscriber::registry().with(counter.clone());
    let served = tracing::subscriber::with_default(subscriber, || {
        let served = cache.get(&blocked_id);
        cache.insert(&blocked_id, &blocked_bytes);
        served
    });

    assert_eq!(served, None, "a foreign fanout can never serve a hit");
    assert_eq!(
        counter.0.load(Ordering::SeqCst),
        2,
        "the READ and the WRITE must each say the fanout is foreign — one warning means \
         the read is still a silent miss, which is the whole defect"
    );
    assert_eq!(
        writer_totals(&cache),
        before,
        "and the refused insert evicts nothing: the guard runs before the staging and \
         before the eviction loop"
    );
    assert_eq!(
        cache.get(&lru_id),
        Some(lru_bytes),
        "the object that was already cached is still there"
    );
    assert_eq!(
        fs::read(&blocked_fanout).unwrap_or_else(|e| panic!("{e}")),
        planted,
        "and the planted file itself is untouched — nothing here removes or replaces it"
    );
}

/// The fanout guard runs BEFORE the leaf is stat'ed or touched at
/// all. With `objects/<2hex>` pre-planted as a link to an outside
/// directory, a leaf-first `insert` would classify — and then let
/// its atomic rename REPLACE — `<outside>/<64hex>`, a path in
/// someone else's tree that the cache never created.
#[test]
fn insert_refuses_a_symlinked_fanout_before_it_touches_the_leaf() {
    use std::os::unix::fs::FileTypeExt as _;

    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(219);
    let path = object_path(&dir.0, &id);
    let fanout = path
        .parent()
        .unwrap_or_else(|| panic!("an object path always has a fanout parent"))
        .to_path_buf();
    let objects = fanout
        .parent()
        .unwrap_or_else(|| panic!("a fanout always has an objects/ parent"))
        .to_path_buf();
    fs::create_dir_all(&objects).unwrap_or_else(|e| panic!("{e}"));

    // Named exactly as the object would be, so a leaf-first insert
    // reaches it: a FIFO, which is not a regular file, so a
    // leaf-first classification would call it foreign and let the
    // write replace the name.
    let escaped = outside.0.join(id.digest_hex());
    crate::fsguard::testutil::mkfifo(&escaped);
    std::os::unix::fs::symlink(&outside.0, &fanout).unwrap_or_else(|e| panic!("{e}"));

    cache.insert(&id, &bytes);

    assert!(
        fs::symlink_metadata(&escaped).is_ok_and(|meta| meta.file_type().is_fifo()),
        "insert must not classify or replace what the fanout symlink resolves to"
    );
    assert!(
        fs::symlink_metadata(&fanout).is_ok_and(|meta| meta.file_type().is_symlink()),
        "the refusal leaves the planted fanout symlink in place"
    );
    assert_eq!(cache.get(&id), None, "and nothing was cached");
}

#[test]
fn insert_refuses_a_symlinked_second_level_object_fanout() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(215);
    let path = object_path(&dir.0, &id);
    let fanout = path
        .parent()
        .unwrap_or_else(|| panic!("an object path must have a fanout parent"));

    cache.insert(&id, &bytes);
    assert_eq!(
        cache.get(&id),
        Some(bytes.clone()),
        "positive control: this cache and object fanout must accept an ordinary insert"
    );
    fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));
    fs::remove_dir(fanout).unwrap_or_else(|e| panic!("{e}"));

    std::os::unix::fs::symlink(&outside.0, fanout).unwrap_or_else(|e| panic!("{e}"));
    let escaped = outside.0.join(id.digest_hex());
    cache.insert(&id, &bytes);

    assert!(
        !escaped.exists(),
        "cache insert must refuse the second-level fanout symlink rather than rename the \
         object through it"
    );
    assert!(
        fs::symlink_metadata(fanout).is_ok_and(|meta| meta.file_type().is_symlink()),
        "the refusal must leave the planted fanout symlink in place"
    );
}

/// A STATIC fanout swap plus this cache's own valid index is enough
/// to make quota eviction delete another content-addressed tree's
/// object. `remove_file` never follows its FINAL component, but it
/// does follow `objects/<2hex>` when that component is a symlink, and
/// content addressing puts the same bytes at the same relative path
/// in every CAS — so the index cache A wrote for itself already names
/// a file that exists over in B. Nothing races: the swap is on disk
/// before A is reopened.
#[test]
fn eviction_does_not_unlink_an_object_through_a_symlinked_fanout() {
    let a = ScratchDir::new();
    let b = ScratchDir::new();
    let (id, bytes) = id_of(217);
    let (other_id, other_bytes) = id_of(218);
    let object_len = bytes.len() as u64;

    let a_object = object_path(&a.0, &id);
    let b_object = object_path(&b.0, &id);
    let fanout_of = |p: &Path| {
        p.parent()
            .unwrap_or_else(|| panic!("an object path always has a fanout parent"))
            .to_path_buf()
    };
    let a_fanout = fanout_of(&a_object);
    let b_fanout = fanout_of(&b_object);
    assert_ne!(
        a_fanout,
        fanout_of(&object_path(&a.0, &other_id)),
        "control: the evicting insert must land in a DIFFERENT fanout, so its own \
         fanout creation cannot be what repairs or replaces the swapped one"
    );

    // The victim: a second CAS holding the same content id.
    let mut cache_b = open(&b.0, 1_000_000);
    cache_b.insert(&id, &bytes);
    assert_eq!(
        cache_b.get(&id),
        Some(bytes.clone()),
        "control: cache B must really hold the object"
    );
    cache_b.close().unwrap_or_else(|e| panic!("{e}"));

    // Cache A writes the same object, so the index it persists names
    // it — a valid index, written by the cache itself.
    let mut cache_a = open(&a.0, 1_000_000);
    cache_a.insert(&id, &bytes);
    assert_eq!(
        cache_a.get(&id),
        Some(bytes.clone()),
        "control: cache A must really hold the object"
    );
    cache_a.close().unwrap_or_else(|e| panic!("{e}"));

    // The swap: A's fanout DIRECTORY becomes a link into B's.
    fs::remove_file(&a_object).unwrap_or_else(|e| panic!("{e}"));
    fs::remove_dir(&a_fanout).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&b_fanout, &a_fanout).unwrap_or_else(|e| panic!("{e}"));

    // Reopened under a quota that makes the very next insert evict.
    let mut cache_a = open(&a.0, object_len);
    cache_a.insert(&other_id, &other_bytes);

    assert!(
        b_object.exists(),
        "quota eviction must not unlink another cache's object through a symlinked \
         fanout directory"
    );
    assert_eq!(
        fs::read(&b_object).unwrap_or_else(|e| panic!("{e}")),
        bytes,
        "the victim object must be byte-for-byte intact"
    );
    assert!(
        fs::symlink_metadata(&a_fanout).is_ok_and(|m| m.file_type().is_symlink()),
        "the refusal leaves the planted fanout symlink in place; nothing repairs it"
    );
}

/// A fanout the eviction cannot ACT on: `objects/<2hex>` replaced by
/// a regular FILE, so every unlink beneath it fails `ENOTDIR`. The
/// entry is dropped and refunded exactly as a successful eviction
/// would, and NOTHING on disk is touched — the planted entry is
/// left where it is, because this cache reports and does not
/// repair. The failed unlink is reported as residue even though
/// the regular file at the fanout name has no children.
#[test]
fn eviction_drops_an_entry_whose_fanout_it_cannot_classify_without_touching_the_disk() {
    let dir = ScratchDir::new();
    let (id, bytes) = id_of(220);
    let (other_id, other_bytes) = id_of(221);
    let object_len = bytes.len() as u64;
    let other_len = other_bytes.len() as u64;
    let object = object_path(&dir.0, &id);
    let fanout = object
        .parent()
        .unwrap_or_else(|| panic!("an object path always has a fanout parent"))
        .to_path_buf();
    assert_ne!(
        fanout,
        object_path(&dir.0, &other_id)
            .parent()
            .unwrap_or_else(|| panic!("an object path always has a fanout parent"))
            .to_path_buf(),
        "control: the evicting insert must land in a DIFFERENT fanout, so its own fanout \
         creation cannot be what repairs the planted one"
    );

    let mut cache = open(&dir.0, 1_000_000);
    cache.insert(&id, &bytes);
    assert_eq!(
        cache.get(&id),
        Some(bytes.clone()),
        "control: the cache must really hold the object the index names"
    );
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    // A regular FILE where the fanout directory was: not a symlink,
    // so the symlink guard says nothing about it, and every path
    // operation beneath it fails ENOTDIR.
    fs::remove_file(&object).unwrap_or_else(|e| panic!("{e}"));
    fs::remove_dir(&fanout).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&fanout, b"not a directory").unwrap_or_else(|e| panic!("{e}"));

    // Reopened under a quota that makes the very next insert evict.
    let mut cache = open(&dir.0, object_len);
    cache.insert(&other_id, &other_bytes);

    if let Mode::Writer(w) = &cache.mode {
        assert!(
            !w.live.contains_key(&id),
            "the entry goes: an eviction that stops on a fanout it cannot classify stops \
             there on every later call too, because that entry is by_seq's head every time"
        );
        assert_eq!(
            w.total_bytes, other_len,
            "its bytes are refunded with it, and what is charged is the object just \
             written"
        );
        assert!(
            w.live.contains_key(&other_id),
            "so the insert that needed the room SUCCEEDS"
        );
    } else {
        panic!("expected writer mode");
    }
    assert_eq!(
        fs::read(&fanout).unwrap_or_else(|e| panic!("{e}")),
        b"not a directory".to_vec(),
        "and the planted entry is untouched — the cache reports, it does not repair"
    );
    assert_eq!(
        cache.get(&other_id),
        Some(other_bytes),
        "the object really was cached, not just indexed"
    );
}

/// A foreign leaf is replaced by `atomic_write`'s final rename and
/// by nothing else, so an insert that never reaches that rename
/// must leave the name exactly as it found it. An object larger
/// than the whole quota can never be cached — the size gate
/// declines above the write — so both the planted name and the
/// cache's existing contents survive an insert that has no
/// successful outcome at all.
#[test]
fn an_insert_declined_for_size_never_reaches_the_rename_that_replaces_the_leaf() {
    let dir = ScratchDir::new();
    let (small_id, small_bytes) = id_of(80);
    let quota = small_bytes.len() as u64;
    let huge_bytes = vec![9u8; small_bytes.len() * 2];
    let huge_id = GrainId::of(&huge_bytes);
    assert!(
        huge_bytes.len() as u64 > quota,
        "control: the object must be larger than the whole quota"
    );

    let mut cache = open(&dir.0, quota);
    let victim = dir.0.join("victim");
    let dest = symlink_object_leaf(&dir.0, &huge_id, &victim, b"the planted link's target");
    cache.insert(&small_id, &small_bytes);
    cache.insert(&huge_id, &huge_bytes);

    assert!(
        fs::symlink_metadata(&dest).is_ok_and(|m| m.file_type().is_symlink()),
        "an insert that can never succeed must not have reached the rename that replaces \
         the name"
    );
    assert_eq!(
        fs::read(&victim).unwrap_or_else(|e| panic!("{e}")),
        b"the planted link's target".to_vec(),
        "control: nothing followed the planted link either way"
    );
    assert_eq!(
        cache.get(&small_id),
        Some(small_bytes),
        "control: the unfittable insert must not have flushed the cache to make room it \
         can never use"
    );
}

/// The root twin: `put_root_bytes` replaces a foreign leaf only
/// through `atomic_write`'s rename, which sits BELOW the watermark
/// — so a write the watermark refuses has changed nothing at the
/// name.
#[test]
fn a_root_write_refused_by_the_watermark_never_reaches_the_rename_that_replaces_the_leaf() {
    let dir = ScratchDir::new();
    let v = vol("root-replace-order");
    let bytes = b"a verified root document".to_vec();

    // Free space sitting exactly ON the watermark: any write at all
    // is refused.
    let capacity_bytes = 40 * WATERMARK_MIN_BYTES;
    let seam = FixedFreeSpace(FreeSpaceInfo {
        free_bytes: watermark_bytes(capacity_bytes),
        capacity_bytes,
    });
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(seam))
        .unwrap_or_else(|e| panic!("{e}"));
    if let Mode::Writer(w) = &cache.mode {
        assert!(
            !free_space_precheck(w.free_space.as_ref(), bytes.len() as u64),
            "control: the watermark must really refuse this write"
        );
    } else {
        panic!("expected writer mode");
    }

    let victim = dir.0.join("victim");
    let dest = root_bytes_path(&dir.0, &v, 7);
    let volume_dir = dest
        .parent()
        .unwrap_or_else(|| panic!("a root path always has a volume parent"));
    fs::create_dir_all(volume_dir).unwrap_or_else(|e| panic!("{e}"));
    plant_file_symlink(&dest, &victim, b"the planted link's target");
    cache.put_root_bytes(&v, 7, &bytes);

    assert!(
        fs::symlink_metadata(&dest).is_ok_and(|m| m.file_type().is_symlink()),
        "a root write the watermark refuses must not have reached the rename that \
         replaces the name"
    );
    assert_eq!(
        fs::read(&victim).unwrap_or_else(|e| panic!("{e}")),
        b"the planted link's target".to_vec(),
        "control: nothing followed the planted link either way"
    );
}

/// An object the cache cannot unlink must not be able to decline
/// anything. Eviction takes `by_seq`'s head, attempts the unlink,
/// and drops the entry — refunding its bytes — whatever the unlink
/// did, so the pressured insert always makes progress. A failed
/// unlink leaves a RESIDUE: a file on disk that no index entry
/// names, which `gran verify` reports as `adopted` and which makes
/// the accounting an under-count until removed, replaced or adopted. That costs
/// disk, not the cache's ability to insert; keeping the entry
/// instead costs every later insert, because that same object is
/// the head every time.
#[test]
fn eviction_drops_the_entry_for_an_object_it_cannot_unlink_and_leaves_a_residue() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = ScratchDir::new();
    let picks = ids_in_distinct_fanouts(&dir.0, 3);
    let pick = |i: usize| {
        picks
            .get(i)
            .cloned()
            .unwrap_or_else(|| panic!("pick {i} is present by construction"))
    };
    let (residue_id, residue_bytes, residue_fanout) = pick(0);
    let (evictable_id, evictable_bytes, _) = pick(1);
    let (fresh_id, fresh_bytes, _) = pick(2);
    let object_len = residue_bytes.len() as u64;
    let residue_object = object_path(&dir.0, &residue_id);

    // Room for exactly two objects, so the third insert has to evict.
    let mut cache = open(&dir.0, object_len * 2);
    cache.insert(&residue_id, &residue_bytes);
    cache.insert(&evictable_id, &evictable_bytes);
    assert!(
        residue_object.exists(),
        "control: the object that is about to become un-unlinkable is really cached"
    );

    // Unlink needs write permission on the DIRECTORY, not on the
    // entry, so this makes exactly one object permanently
    // un-unlinkable while leaving it readable.
    fs::set_permissions(&residue_fanout, fs::Permissions::from_mode(0o555))
        .unwrap_or_else(|e| panic!("{e}"));
    cache.insert(&fresh_id, &fresh_bytes);
    let restored = fs::set_permissions(&residue_fanout, fs::Permissions::from_mode(0o755));

    if let Mode::Writer(w) = &cache.mode {
        assert!(
            !w.live.contains_key(&residue_id),
            "the entry goes whatever the unlink did: an eviction one un-unlinkable object \
             can stop declines every later insert too, since that object is by_seq's head \
             every time"
        );
        assert_eq!(
            w.total_bytes,
            object_len * 2,
            "and its bytes go with it — total_bytes is the sum of live's sizes, so an \
             entry dropped without its refund makes that untrue"
        );
        assert!(
            w.live.contains_key(&fresh_id),
            "so the quota-pressured insert SUCCEEDS"
        );
        assert!(
            w.live.contains_key(&evictable_id),
            "and only the head was taken: the loop stops as soon as the write fits"
        );
    } else {
        panic!("expected writer mode");
    }
    restored.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        fs::read(&residue_object).unwrap_or_else(|e| panic!("{e}")),
        residue_bytes,
        "the residue: the file is still on disk and byte-identical, named by no index \
         entry until the writer readmits it"
    );
}

/// A damaged file in a read-only fanout stays unlisted across retries.
#[test]
fn insert_keeps_damage_unlisted_when_the_fanout_prevents_replacement() {
    let dir = ScratchDir::new();
    let [damaged, oldest, healthy] = ids_in_distinct_fanouts(&dir.0, 3).try_into().unwrap();
    let (id, bytes, fanout) = damaged;
    let (oldest_id, oldest_bytes, _) = oldest;
    let (healthy_id, healthy_bytes, _) = healthy;
    let size = u64::from(OBJECT_FIXTURE_BYTES);
    let mut cache = open(&dir.0, 2 * size);
    cache.insert(&id, &bytes);
    cache.insert(&oldest_id, &oldest_bytes);
    let path = object_path(&dir.0, &id);
    let damaged_bytes = vec![b'x'; bytes.len()];
    replace_object(&dir.0, &id, Some(&damaged_bytes));
    fs::set_permissions(&fanout, fs::Permissions::from_mode(0o555)).unwrap();

    assert_eq!(cache.get(&id), None);
    assert_eq!(fs::read(&path).unwrap(), damaged_bytes, "unlink failed");
    assert_eq!(writer_totals(&cache), (1, size));
    cache.insert(&healthy_id, &healthy_bytes);
    assert_eq!(writer_totals(&cache), (2, 2 * size));

    for _ in 0..3 {
        let outcome = cache.insert_with_outcome(&id, &bytes);
        let Mode::Writer(w) = &cache.mode else {
            panic!("expected writer mode");
        };
        assert_eq!(w.entries_lru(), [(healthy_id, OBJECT_FIXTURE_BYTES)]);
        assert_eq!(writer_totals(&cache), (1, size));
        assert_eq!(outcome, InsertOutcome::Failed);
        assert_eq!(cache.get(&id), None);
    }
    assert_eq!(fs::read(&path).unwrap(), damaged_bytes);
    assert_eq!(cache.get(&healthy_id), Some(healthy_bytes));
}

#[test]
fn ql_oversized_file_that_hashes_to_its_id_is_refused_before_read() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000_000);
    let bytes = vec![0u8; usize::try_from(META_MAX_BYTES).unwrap_or(usize::MAX) + 1];
    let id = GrainId::of(&bytes); // the id genuinely matches these bytes
    let path = object_path(&dir.0, &id);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
    }
    fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        cache.get(&id),
        None,
        "a file over META_MAX_BYTES is refused by the SIZE gate alone — its bytes genuinely \
         hash to the claimed id, so only the size check (never a hash mismatch) can be \
         refusing it here"
    );
    assert!(!path.exists(), "the writer must unlink the oversized file");
}

struct ErringFreeSpace;

pub(crate) fn erring_free_space() -> Box<dyn FreeSpace> {
    Box::new(ErringFreeSpace)
}

impl FreeSpace for ErringFreeSpace {
    fn free_space(&self) -> io::Result<FreeSpaceInfo> {
        Err(io::Error::other("simulated free-space query failure"))
    }
}

#[test]
fn ql_free_space_query_error_is_fail_safe() {
    let dir = ScratchDir::new();
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), erring_free_space())
        .unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = id_of(91);

    cache.insert(&id, &bytes);

    assert_eq!(
        cache.get(&id),
        None,
        "a free-space query failure must refuse the write, never assume there is room"
    );
}

#[test]
fn ql_a_write_after_a_torn_tail_survives_the_next_reopen() {
    let dir = ScratchDir::new();
    flush_and_drop_inserts(&dir.0, [92]);

    // Tear the ONLY record's check byte — the trusted prefix is
    // then empty, so the next writer open must TRUNCATE the
    // physical file down to the envelope before appending anything
    // new (the "ignored TruncateTo" mutant would append after the
    // garbage instead, silently losing every later write on the
    // NEXT reopen).
    tear_insert_record(&dir.0, 1);

    let mut reopened = open(&dir.0, 1_000_000);
    let (id2, b2) = id_of(93);
    reopened.insert(&id2, &b2);
    reopened.close().unwrap_or_else(|e| panic!("{e}"));

    let third = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &third.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.walk_reads.load(Ordering::Relaxed),
        0,
        "no walk should have been needed"
    );
    assert!(
        w.live.contains_key(&id2),
        "the write made AFTER the torn tail must survive the reopen AFTER that — proving \
         the truncation actually happened rather than appending past the garbage"
    );
}

#[test]
fn a_failed_journal_write_rolls_back_its_partial_record() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let [id1, id2] = insert_fixture_objects(&mut cache, [212, 213]);

    let journal_path = dir.0.join("index").join("journal");
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    let known_good_len = w.journal_len;
    let buffered_len = w.journal_buf.len();
    let partial_len = 5;
    assert!(
        partial_len < buffered_len,
        "control: the injected write must be a strict, non-empty prefix"
    );
    w.journal_write_fail_after = Some(partial_len);
    let result = w.flush_journal_buffer();
    assert!(result.is_err(), "control: the injected write must fail");
    assert_eq!(
        w.journal_buf.len(),
        buffered_len,
        "a failed flush must keep the complete records buffered for retry"
    );
    assert_eq!(
        w.journal_len, known_good_len,
        "failed bytes must never advance the trusted journal length"
    );
    assert_eq!(
        fs::metadata(&journal_path)
            .unwrap_or_else(|e| panic!("{e}"))
            .len(),
        known_good_len,
        "the physical journal must be truncated back to its last-known-good length"
    );

    w.flush_journal_buffer().unwrap_or_else(|e| panic!("{e}"));
    drop(cache);

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert!(
        w.live.contains_key(&id1) && w.live.contains_key(&id2),
        "control: after the successful retry and reopen, every buffered record must replay"
    );
}

#[test]
fn ql_a_read_promotes_recency_so_the_true_lru_is_evicted() {
    let dir = ScratchDir::new();
    let (a_id, a_bytes) = id_of(94);
    let (b_id, b_bytes) = id_of(95);
    let (c_id, c_bytes) = id_of(96);
    let (d_id, d_bytes) = id_of(97);
    let object_len = a_bytes.len() as u64;
    let mut cache = open(&dir.0, object_len * 3);

    cache.insert(&a_id, &a_bytes);
    cache.insert(&b_id, &b_bytes);
    cache.insert(&c_id, &c_bytes);
    assert_eq!(cache.get(&a_id), Some(a_bytes.clone())); // promotes A to most-recent
    cache.insert(&d_id, &d_bytes); // must evict B (now the true LRU), never A

    assert_eq!(
        cache.get(&a_id),
        Some(a_bytes),
        "A was just read; it must survive"
    );
    assert_eq!(
        cache.get(&b_id),
        None,
        "B is now the true LRU and must be evicted"
    );
    assert_eq!(cache.get(&c_id), Some(c_bytes));
    assert_eq!(cache.get(&d_id), Some(d_bytes));
}

/// **What this pins, precisely: the state AFTER `close`**, with enough
/// touches to have crossed `JOURNAL_COMPACT_RECORDS` before `close`
/// ever runs. It does NOT, on its own, distinguish "inline
/// compaction fired mid-session" from "nothing fired until `close`'s
/// own `maybe_compact` did" — `close` calls `maybe_compact` too, so the
/// post-close journal is envelope-only either way, and a version of
/// this test that deleted the inline call entirely would still
/// pass it. The mid-session property — that touches ALONE
/// compact the journal before `close` ever runs — is pinned separately,
/// by `touches_alone_compact_the_journal_before_close_ever_runs` below,
/// which asserts mid-session and ends in `abandon()` so no close can
/// run at all.
#[test]
fn ql_many_touches_trigger_compaction() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(98);
    cache.insert(&id, &bytes); // record 1 of the journal

    // 1 (the insert above) + 65_536 touches = 65_537 total records,
    // crossing JOURNAL_COMPACT_RECORDS (65_536) on the LAST touch.
    for _ in 0..65_536u32 {
        assert_eq!(cache.get(&id), Some(bytes.clone()));
    }

    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let journal_bytes = read_index_fixture(&dir.0, "journal");
    assert_eq!(
        journal_bytes.len(),
        cacheindex::ENVELOPE_LEN,
        "compaction must reset the journal to envelope-only"
    );

    let snapshot_bytes = read_index_fixture(&dir.0, "snapshot");
    let entries = cacheindex::decode_snapshot(&snapshot_bytes).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        entries,
        vec![(id, u32::try_from(bytes.len()).unwrap_or(u32::MAX))]
    );

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.walk_reads.load(Ordering::Relaxed),
        0,
        "a clean compacted state must replay without walking"
    );
    assert!(w.live.contains_key(&id));
}

/// The inline compaction requirement
/// — a long-lived, read-mostly mount compacts its own journal
/// without ever calling `close` — had NO test that could tell it
/// apart from `close`'s own `maybe_compact`:
/// `ql_many_touches_trigger_compaction` above always calls `close`
/// before it looks at the journal, so mutant M1 (delete the
/// `maybe_compact` call inside `append_journal_record`) and mutant
/// M10 (make compaction fire only for `Record::Insert`, so `Touch`
/// — the dominant driver for a read-only mount — no longer triggers
/// it) both pass every existing test in this suite; `close`'s own
/// compaction papers over either deletion identically. This test
/// observes the journal MID-SESSION, with NOTHING closed, so only
/// the inline trigger inside `append_journal_record` (reached here
/// through `touch_id`) can be responsible for what it sees; it ends
/// in `abandon()` rather than `close()` so no close can run at all,
/// at any point, including via `Drop`.
#[test]
fn touches_alone_compact_the_journal_before_close_ever_runs() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(98);
    cache.insert(&id, &bytes);
    for _ in 0..65_536u32 {
        assert_eq!(cache.get(&id), Some(bytes.clone()));
    }
    // NOTHING has closed this cache. The trigger under test is the
    // one inside `append_journal_record`, reached from `touch_id`.
    let journal_len = fs::metadata(dir.0.join("index").join("journal"))
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert_eq!(
        journal_len,
        cacheindex::ENVELOPE_LEN as u64,
        "touches alone must compact the journal mid-session, with no close()"
    );
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.journal_total_records, 0,
        "the inline compaction must have reset the record counter mid-session"
    );
    cache.abandon();
}

// --------------------------------------------------- Cache::maintain

/// A closed, on-disk cache whose journal already holds more than
/// `JOURNAL_COMPACT_RECORDS` records for ONE real, hash-verifiable
/// object — built by a real `insert()` (one stored object, one
/// `Insert` record), then extended by appending many valid `Touch`
/// records for that SAME id directly to the on-disk journal file.
///
/// This is deliberately NOT built by calling `insert`/`get` enough
/// times to cross the threshold live: the inline-trigger step makes
/// `append_journal_record` itself compact inline the instant a LIVE
/// call crosses the threshold (see `ql_many_touches_trigger_compaction`
/// above), so a live session can never be observed sitting over
/// threshold with nothing having compacted it yet. Appending the extra
/// records straight to the file reaches that state the ONLY other way
/// it arises in practice: `load_index`'s replay on `open` sets
/// `journal_total_records` directly from the decoded count, never
/// through `append_journal_record` — matching a mount that reopens an
/// old, already-oversized journal (say, one whose earlier compaction
/// was declined by a free-space refusal that has since cleared) and has
/// not yet served a single request.
fn seed_cache_over_the_compaction_threshold(dir: &Path) -> (GrainId, Vec<u8>) {
    let (id, bytes) = id_of(77);
    let mut seed = open(dir, 1_000_000);
    seed.insert(&id, &bytes); // one stored object + one Insert record
    seed.close().unwrap_or_else(|e| panic!("{e}"));

    let journal_path = dir.join("index").join("journal");
    let mut journal_bytes = fs::read(&journal_path).unwrap_or_else(|e| panic!("{e}"));
    // 1 (the insert above) + JOURNAL_COMPACT_RECORDS touches = one
    // more than the threshold, every one a valid, replayable touch
    // of a LIVE id.
    for _ in 0..JOURNAL_COMPACT_RECORDS {
        cacheindex::encode_record_into(&mut journal_bytes, &Record::Touch { id });
    }
    assert!(
        journal_bytes.len() as u64 <= INDEX_FILE_MAX_BYTES,
        "control: the fixture must stay under the cold-rebuild-walk cap, or this would be \
         testing the walk instead of compaction"
    );
    fs::write(&journal_path, &journal_bytes).unwrap_or_else(|e| panic!("{e}"));
    (id, bytes)
}

/// Both the call and the no-call control. A fresh session opened onto an
/// already-over-threshold journal (see the fixture doc above)
/// compacts it when `maintain()` is called and NOTHING else touches
/// the cache in between; the identical fixture, opened the same
/// way but with `maintain()` never called and no `get`/`insert`
/// either (either would append a journal record and trigger
/// inline compaction, which is not what this half tests),
/// stays exactly as oversized as the fixture left it.
#[test]
fn maintain_compacts_an_already_over_threshold_journal_and_a_call_free_session_does_not() {
    let with_dir = ScratchDir::new();
    let (id, bytes) = seed_cache_over_the_compaction_threshold(&with_dir.0);
    let mut with_maintain = open(&with_dir.0, 1_000_000);
    {
        let Mode::Writer(w) = &with_maintain.mode else {
            panic!("expected writer mode");
        };
        assert!(
            w.journal_total_records > JOURNAL_COMPACT_RECORDS,
            "control: the fixture must already be over threshold at open, before maintain() \
             ever runs"
        );
    }

    with_maintain.maintain();

    let compacted_journal_bytes = read_index_fixture(&with_dir.0, "journal");
    assert_eq!(
        compacted_journal_bytes.len(),
        cacheindex::ENVELOPE_LEN,
        "maintain() must compact an already-over-threshold journal down to envelope-only"
    );
    assert_eq!(
        with_maintain.get(&id),
        Some(bytes.clone()),
        "the cache must still serve the object correctly after maintain() compacts"
    );

    let without_dir = ScratchDir::new();
    seed_cache_over_the_compaction_threshold(&without_dir.0);
    let oversized_len = fs::metadata(without_dir.0.join("index").join("journal"))
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert!(
        oversized_len > cacheindex::ENVELOPE_LEN as u64,
        "control: the fixture itself must be oversized before the no-maintain half even opens it"
    );
    let no_maintain = open(&without_dir.0, 1_000_000);
    no_maintain.abandon(); // never call maintain(), never get/insert
    let untouched_journal_len = fs::metadata(without_dir.0.join("index").join("journal"))
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert_eq!(
        untouched_journal_len, oversized_len,
        "without maintain(), an already-over-threshold journal must stay exactly as it was"
    );
}

/// `maintain()` on a read-only-degraded cache must be
/// a silent no-op — the same `Mode::Writer`/`Mode::ReadOnlyDegraded`
/// mechanism every other mutator already uses (`insert`,
/// `raise_anchor`, ...), reused rather than re-derived.
#[test]
fn maintain_is_a_no_op_in_read_only_degraded_mode() {
    let dir = ScratchDir::new();
    // Held for the whole test so the second opener below stays
    // degraded throughout.
    let _writer = open(&dir.0, 1_000_000);

    let mut degraded = open_with(&dir.0, 1_000_000, &origin()).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        degraded.is_read_only_degraded(),
        "control: the second opener must be degraded"
    );

    degraded.maintain(); // must not panic

    assert!(
        degraded.is_read_only_degraded(),
        "maintain() must not change a degraded cache's mode"
    );
}

/// A `maintain()` whose write fails must leave the
/// cache usable — the next `get` and `insert` still work, matching
/// every other cache write's existing contract (a failure is logged,
/// never fatal, and never corrupts the in-memory index).
#[test]
fn maintain_after_a_failed_write_leaves_the_cache_usable() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(200);
    cache.insert(&id, &bytes);

    let buffered_len = {
        let Mode::Writer(w) = &mut cache.mode else {
            panic!("expected writer mode");
        };
        let buffered_len = w.journal_buf.len();
        w.journal_write_fail_after = Some(0); // fail the flush outright
        buffered_len
    };
    assert!(
        buffered_len > 0,
        "control: something must be buffered for maintain()'s flush to fail on"
    );

    cache.maintain(); // must log and swallow the failure, never panic

    let (id2, bytes2) = id_of(201);
    cache.insert(&id2, &bytes2);
    assert_eq!(
        cache.get(&id2),
        Some(bytes2),
        "insert after a failed maintain() must still work"
    );
    assert_eq!(
        cache.get(&id),
        Some(bytes),
        "a pre-existing entry must still be readable after a failed maintain()"
    );
}

/// Mutant M6 (`maintain()`
/// compacts but never flushes) survives every existing test: every
/// test that calls `maintain()` above either crosses a compaction
/// threshold (so `compact()`'s own journal-truncate reopen
/// incidentally leaves nothing buffered) or asserts nothing about
/// `journal_buf` at all. This test keeps the journal deliberately
/// UNDER both thresholds — so compaction cannot run and cannot mask
/// the flush — and pins a control FIRST: the insert must leave a
/// record BUFFERED, with nothing yet on the physical journal file,
/// before `maintain()` ever runs.
#[test]
fn maintain_flushes_buffered_records_when_compaction_does_not_run() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, bytes) = id_of(210);
    cache.insert(&id, &bytes);

    let journal_path = dir.0.join("index").join("journal");
    let before = fs::metadata(&journal_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    {
        let Mode::Writer(w) = &cache.mode else {
            panic!("expected writer mode");
        };
        assert!(
            !w.journal_buf.is_empty(),
            "control: the insert must leave a record BUFFERED, not yet on disk"
        );
        assert!(
            w.journal_total_records <= JOURNAL_COMPACT_RECORDS
                && w.journal_len <= JOURNAL_COMPACT_BYTES,
            "control: must be UNDER threshold, so compaction cannot mask the flush"
        );
    }
    assert_eq!(
        before,
        cacheindex::ENVELOPE_LEN as u64,
        "control: nothing has reached the journal file yet"
    );

    cache.maintain();

    let after = fs::metadata(&journal_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert!(
        after > before,
        "maintain() must FLUSH the buffered records to disk even when compaction does \
         not run (before={before}, after={after})"
    );
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.journal_buf.len(),
        0,
        "the buffer must be empty after maintain()"
    );
    cache.abandon();
}

/// `compact`'s free-space-refusal LATCH holds a refused compaction
/// until the journal grows: a tracked touch/evict/insert with no new
/// flush does not re-run the whole `compact`
/// body after a refusal. Each retry would perform a full snapshot
/// encode plus two free-space queries, and past the first precheck
/// a staged write, fsync, and rename too. This test asserts that the
/// refusal is latched by counting the calls entering `compact`
/// (`compaction_attempts`, a
/// `#[cfg(test)]` counter on `WriterState` following the
/// `walk_reads`/`anchor_writes` idiom of this module) — the direct
/// measure of the property under test, which needs no `FreeSpace` fake
/// of its own. The journal is already over BOTH
/// thresholds (`seed_cache_over_the_compaction_threshold`), every
/// `get` below is a HIT (so every one reaches `append_journal_record`
/// via `touch_id`), and the free-space seam refuses every write, so
/// every attempt this test could observe is a genuine refusal, never
/// a success that would reset the counters on its own.
#[test]
fn qa_probe_every_hit_pays_a_full_compaction_under_a_sustained_refusal() {
    let dir = ScratchDir::new();
    let (id, bytes) = seed_cache_over_the_compaction_threshold(&dir.0);

    let refusing = Box::new(FixedFreeSpace(FreeSpaceInfo {
        free_bytes: 100, // far below the watermark floor — every precheck refuses
        capacity_bytes: 1_000_000_000_000,
    }));
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), refusing)
        .unwrap_or_else(|e| panic!("{e}"));

    for _ in 0..20 {
        assert_eq!(cache.get(&id), Some(bytes.clone()));
    }

    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.compaction_attempts.load(Ordering::Relaxed),
        1,
        "the latch must allow exactly one compaction attempt per flush, not one per hit \
         (before refusal retries were latched, this was 20 — one per hit)"
    );
    cache.abandon();
}

/// The latch must guard the ERROR door too, not only the two
/// free-space refusals. A genuine `Err` — here, a simulated
/// snapshot-write failure, deliberately NOT the free-space watermark
/// and NOT the reopen failure `journal_broken` latches onto (a
/// separate mechanism) — must set `compaction_stalled_at`. Otherwise
/// every later tracked touch or eviction re-runs the whole `compact`
/// body. This is the error-door counterpart of the refusal-door
/// test
/// `qa_probe_every_hit_pays_a_full_compaction_under_a_sustained_refusal`
/// above, which checks the same latch
/// on the refusal door.
///
/// EXECUTED mutation: making `maybe_compact` clear the latch before
/// calling `compact` and simply propagate its `Result<(), _>` leaves
/// `compaction_attempts` at 20 here, as observed in the executed
/// mutation.
#[test]
fn qa_probe_every_hit_pays_a_full_compaction_under_a_sustained_error() {
    let dir = ScratchDir::new();
    let (id, bytes) = seed_cache_over_the_compaction_threshold(&dir.0);
    let mut cache = open(&dir.0, 1_000_000);
    {
        let Mode::Writer(w) = &mut cache.mode else {
            panic!("expected writer mode");
        };
        w.compact_snapshot_write_fail = true;
    }

    for _ in 0..20 {
        assert_eq!(cache.get(&id), Some(bytes.clone()));
    }

    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.compaction_attempts.load(Ordering::Relaxed),
        1,
        "the latch must guard the ERROR door too — one compaction attempt per flush, not \
         one per hit (before errors were latched, a genuine Err left the latch \
         cleared and every hit re-ran compact)"
    );
    cache.abandon();
}

#[test]
fn compaction_snapshot_sync_failure_keeps_the_old_journal_writable() {
    let dir = ScratchDir::new();
    let (id, _) = seed_cache_over_the_compaction_threshold(&dir.0);
    let index = dir.0.join("index");
    let snapshot_path = index.join("snapshot");
    let journal_path = index.join("journal");
    let old_snapshot = fs::read(&snapshot_path).unwrap();
    let old_journal = fs::read(&journal_path).unwrap();
    let mut cache = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    w.compact_directory_sync = Some(|index| {
        let snapshot = fs::read(index.join("snapshot")).unwrap();
        let (id, _) = id_of(77);
        assert_eq!(
            cacheindex::decode_snapshot(&snapshot).unwrap(),
            [(id, OBJECT_FIXTURE_BYTES)]
        );
        assert!(fs::read(index.join("journal")).unwrap().len() > cacheindex::ENVELOPE_LEN);
        Err(io::Error::other("injected snapshot directory sync failure"))
    });
    let err = w
        .maybe_compact(&dir.0)
        .expect_err("snapshot directory sync failure must be reported");
    assert!(
        matches!(err, CacheError::Io { source, .. } if source.to_string() == "injected snapshot directory sync failure")
    );
    assert_eq!(w.compaction_stalled_at, Some(w.journal_len));
    assert!(!w.journal_broken);
    assert_eq!(fs::read(&journal_path).unwrap(), old_journal);

    let [later_id] = insert_fixture_objects(&mut cache, [78]);
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    w.flush_journal_buffer().unwrap();
    let mut expected = old_journal;
    cacheindex::encode_record_into(
        &mut expected,
        &Record::Insert {
            id: later_id,
            size: OBJECT_FIXTURE_BYTES,
        },
    );
    assert_eq!(fs::read(journal_path).unwrap(), expected);
    cache.abandon();

    // The failed barrier allows either snapshot to survive a crash.
    for snapshot in [fs::read(&snapshot_path).unwrap(), old_snapshot] {
        fs::write(&snapshot_path, snapshot).unwrap();
        let reopened = open(&dir.0, 1_000_000);
        let Mode::Writer(w) = &reopened.mode else {
            panic!("expected writer mode");
        };
        assert_eq!(w.walk_reads.load(Ordering::Relaxed), 0);
        assert_eq!(w.live.len(), 2);
        assert!(w.live.contains_key(&id));
        assert!(w.live.contains_key(&later_id));
        assert_eq!(w.total_bytes, 2 * u64::from(OBJECT_FIXTURE_BYTES));
    }
}

#[test]
fn compaction_journal_sync_failure_disables_the_unlinked_handle() {
    let dir = ScratchDir::new();
    let (id, bytes) = seed_cache_over_the_compaction_threshold(&dir.0);
    let journal_path = dir.0.join("index/journal");
    let old_journal = fs::read(&journal_path).unwrap();
    let mut cache = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    w.compaction_stalled_at = Some(w.journal_len);
    w.append_journal_record(&Record::Touch { id });
    let buffered = w.journal_buf.clone();
    assert!(!buffered.is_empty());
    let old_descriptor_len = w.journal_file.metadata().unwrap().len();
    w.compact_directory_sync = Some(|index| {
        let snapshot = fs::read(index.join("snapshot")).unwrap();
        let (id, _) = id_of(77);
        assert_eq!(
            cacheindex::decode_snapshot(&snapshot).unwrap(),
            [(id, OBJECT_FIXTURE_BYTES)]
        );
        if fs::read(index.join("journal")).unwrap() == empty_journal_bytes() {
            return Err(io::Error::other("injected journal directory sync failure"));
        }
        sync_index_directory(index)
    });
    let err = w
        .maybe_compact(&dir.0)
        .expect_err("journal directory sync failure must be reported");
    assert!(
        matches!(err, CacheError::Io { source, .. } if source.to_string() == "injected journal directory sync failure")
    );
    assert_eq!(w.compaction_stalled_at, Some(w.journal_len));
    assert!(w.journal_broken);
    assert_eq!(fs::read(&journal_path).unwrap(), empty_journal_bytes());

    assert_eq!(cache.get(&id), Some(bytes));
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(w.journal_buf, buffered);
    w.flush_journal_buffer().unwrap();
    assert_eq!(w.journal_file.metadata().unwrap().len(), old_descriptor_len);
    assert_eq!(w.journal_buf, buffered);
    assert_eq!(fs::read(&journal_path).unwrap(), empty_journal_bytes());
    // Keep close's explicit retry from changing the files being checked.
    w.compact_snapshot_write_fail = true;
    let err = cache
        .close()
        .expect_err("close must report the broken journal");
    assert!(
        matches!(err, CacheError::Io { context, .. } if context.contains("journal replacement attempt failed"))
    );
    assert!(fs::symlink_metadata(dir.0.join("guard")).unwrap().is_file());

    // The snapshot is durable. Either journal name can survive this cut.
    for journal in [fs::read(&journal_path).unwrap(), old_journal] {
        fs::write(&journal_path, journal).unwrap();
        let reopened = open(&dir.0, 1_000_000);
        let Mode::Writer(w) = &reopened.mode else {
            panic!("expected writer mode");
        };
        assert_eq!(w.walk_reads.load(Ordering::Relaxed), 0);
        assert_eq!(w.live.len(), 1);
        assert!(w.live.contains_key(&id));
        assert_eq!(w.total_bytes, u64::from(OBJECT_FIXTURE_BYTES));
    }
}

/// A journal rename that reports an error may still have happened, so the
/// session stops writing to the handle it holds and keeps the guard.
#[test]
fn compaction_journal_rename_failure_disables_the_old_handle() {
    let dir = ScratchDir::new();
    let (id, _) = seed_cache_over_the_compaction_threshold(&dir.0);
    let mut cache = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    let old_descriptor_len = w.journal_file.metadata().unwrap().len();
    // A directory at the journal name makes the rename itself fail.
    w.compact_directory_sync = Some(|index| {
        fs::remove_file(index.join("journal"))?;
        fs::create_dir(index.join("journal"))
    });
    let err = w
        .maybe_compact(&dir.0)
        .expect_err("journal rename failure must be reported");
    assert!(matches!(&err, CacheError::Io { context, .. } if context.starts_with("atomic write")));
    assert!(w.journal_broken);
    w.append_journal_record(&Record::Touch { id });
    assert!(w.journal_buf.is_empty());
    w.flush_journal_buffer().unwrap();
    assert_eq!(w.journal_file.metadata().unwrap().len(), old_descriptor_len);

    // Keep close's explicit retry from masking the latch.
    w.compact_snapshot_write_fail = true;
    let err = cache
        .close()
        .expect_err("close must report the broken journal");
    assert!(
        matches!(err, CacheError::Io { context, .. } if context.contains("journal replacement attempt failed"))
    );
    assert!(fs::symlink_metadata(dir.0.join("guard")).unwrap().is_file());
}

/// A failed journal
/// reopen mid-session must not be survivable-and-silent. Forces the
/// reopen failure `compact` hits after the fresh empty envelope has
/// already been renamed over `index/journal` (`journal_reopen_fail`,
/// the same style as `journal_write_fail_after`), then checks both
/// halves of the `journal_broken` state: (a) a later
/// `append_journal_record` call (via another cache hit) must not
/// write into the now-orphaned journal — `journal_buf`'s length must
/// not move at all, not merely "not reach disk" — and (b)
/// `Cache::close` must report the loss as an `Err`, not silently
/// succeed (a `Cache::close` returning `Ok` while the on-disk journal
/// was unwritable from partway through the session onward).
#[test]
fn a_failed_journal_reopen_stops_writes_and_close_reports_it() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = ScratchDir::new();
    let (id, bytes) = seed_cache_over_the_compaction_threshold(&dir.0);
    let mut cache = open(&dir.0, 1_000_000);
    {
        let Mode::Writer(w) = &mut cache.mode else {
            panic!("expected writer mode");
        };
        w.journal_reopen_fail = true;
    }

    // A hit crosses the (already-crossed) threshold and triggers the
    // automatic compaction attempt, which fails at the reopen step.
    assert_eq!(cache.get(&id), Some(bytes.clone()));

    let buffered_before = {
        let Mode::Writer(w) = &mut cache.mode else {
            panic!("expected writer mode");
        };
        assert!(
            w.journal_broken,
            "control: the reopen failure must have set journal_broken"
        );
        w.journal_buf.len()
    };

    // (a) a subsequent append_journal_record call must not write —
    // not even into the in-memory buffer, let alone the orphaned
    // file.
    assert_eq!(cache.get(&id), Some(bytes.clone()));
    {
        let Mode::Writer(w) = &cache.mode else {
            panic!("expected writer mode");
        };
        assert_eq!(
            w.journal_buf.len(),
            buffered_before,
            "append_journal_record must refuse to buffer (let alone write) a record once \
             the journal is broken"
        );
    }

    // Allow close's retry to replace and reopen the journal.
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    w.journal_reopen_fail = false;
    let journal = dir.0.join("index/journal");
    let before_retry = fs::symlink_metadata(&journal).unwrap().ino();
    let err = cache
        .close()
        .expect_err("close must report a broken journal, not silently succeed");
    let CacheError::Io { context, .. } = &err else {
        panic!("got {err:?}, expected a named CacheError::Io reporting the lost journal");
    };
    assert!(
        context.contains("journal replacement attempt failed"),
        "got context {context:?}, expected close's own report about the failed journal \
         replacement, not compact's own raw reopen-failure message"
    );
    assert_ne!(fs::symlink_metadata(&journal).unwrap().ino(), before_retry);
    assert_eq!(read_index_fixture(&dir.0, "journal"), empty_journal_bytes());
    assert!(fs::symlink_metadata(dir.0.join("guard")).unwrap().is_file());
}

/// The first replacement failure of a session can happen inside `close`
/// itself, with no earlier append refused. The report must hold there too.
#[test]
fn close_reports_a_journal_replacement_that_first_fails_in_close() {
    let dir = ScratchDir::new();
    seed_cache_over_the_compaction_threshold(&dir.0);
    let mut cache = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    assert!(!w.journal_broken);
    w.journal_reopen_fail = true;
    let err = cache
        .close()
        .expect_err("close must report its own failed journal replacement");
    let CacheError::Io { context, .. } = &err else {
        panic!("got {err:?}, expected a named CacheError::Io");
    };
    assert_eq!(
        context,
        "cache journal appends stopped after a journal replacement attempt failed; \
         some cache changes may be missing from the on-disk index"
    );
    assert!(fs::symlink_metadata(dir.0.join("guard")).unwrap().is_file());
}

/// The hot-path retry latch must
/// not gag an EXPLICIT call. `maintain()` is a caller saying "try
/// now" — it must ignore a stale refusal latch and try again,
/// because the caller may know the world has changed even though
/// this idle cache's own `journal_len` never moved to invalidate
/// the latch on its own. `maintain()` calls `maybe_compact` directly,
/// not the hot path's latched `maybe_compact_throttled`: otherwise a
/// second explicit call after free space cleared would be gagged. The
/// latch key (`journal_len`) cannot change on a cache that served
/// nothing in between, so a throttled call would still match the stale
/// entry and return `Ok(())` without re-querying free space.
/// This test requires the explicit call to try again.
#[test]
fn maintain_ignores_and_clears_a_stale_refusal_latch() {
    let dir = ScratchDir::new();
    let (id, bytes) = seed_cache_over_the_compaction_threshold(&dir.0);

    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(true)); // refusing from the start
    let free_space = SwitchableFreeSpace {
        plenty: FreeSpaceInfo {
            free_bytes: 1_000_000_000_000,
            capacity_bytes: 2_000_000_000_000,
        },
        refusing: FreeSpaceInfo {
            free_bytes: 100,
            capacity_bytes: 1_000_000_000_000,
        },
        refuse: refuse.clone(),
    };
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(free_space))
        .unwrap_or_else(|e| panic!("{e}"));

    cache.maintain(); // refused by the watermark; the latch is set at the current journal_len

    let refused_len = fs::metadata(dir.0.join("index").join("journal"))
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert!(
        refused_len > cacheindex::ENVELOPE_LEN as u64,
        "control: the first maintain() must have been genuinely refused by the watermark, \
         not silently succeeded"
    );

    // Another process frees disk space. This cache is idle: nothing
    // touches the journal, so journal_len does not move.
    refuse.store(false, Ordering::SeqCst);

    cache.maintain(); // the EXPLICIT call must ignore the stale latch and try again

    let compacted_len = fs::metadata(dir.0.join("index").join("journal"))
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert_eq!(
        compacted_len,
        cacheindex::ENVELOPE_LEN as u64,
        "an explicit maintain() must compact once free space clears, even though \
         journal_len never changed since the refusal that set the latch — before this \
         fix, the latch (matching on journal_len alone) gagged this second, explicit call \
         exactly the way it must gag the automatic hot-path one, and the oversized journal \
         survived a cleared refusal"
    );
    assert_eq!(
        cache.get(&id),
        Some(bytes),
        "the cache must still serve the object correctly after the explicit compaction"
    );
    cache.abandon();
}

/// The same explicit-call retry property at
/// `close()`. `close` consumes the cache, so this uses its own fresh
/// instance rather than test 1's — `maintain()` still sets the latch
/// under refusal first, exactly as above, so `close()` is the one
/// call being asked whether it honours or ignores a STALE latch.
#[test]
fn close_ignores_and_clears_a_stale_refusal_latch() {
    let dir = ScratchDir::new();
    let (id, _bytes) = seed_cache_over_the_compaction_threshold(&dir.0);

    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(true)); // refusing from the start
    let free_space = SwitchableFreeSpace {
        plenty: FreeSpaceInfo {
            free_bytes: 1_000_000_000_000,
            capacity_bytes: 2_000_000_000_000,
        },
        refusing: FreeSpaceInfo {
            free_bytes: 100,
            capacity_bytes: 1_000_000_000_000,
        },
        refuse: refuse.clone(),
    };
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(free_space))
        .unwrap_or_else(|e| panic!("{e}"));

    cache.maintain(); // refused by the watermark; the latch is set at the current journal_len

    let refused_len = fs::metadata(dir.0.join("index").join("journal"))
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert!(
        refused_len > cacheindex::ENVELOPE_LEN as u64,
        "control: the maintain() above must have been genuinely refused by the watermark, \
         not silently succeeded"
    );

    // Another process frees disk space. This cache is idle: nothing
    // touches the journal, so journal_len does not move.
    refuse.store(false, Ordering::SeqCst);

    cache.close().unwrap_or_else(|e| panic!("{e}")); // the EXPLICIT close() must ignore the stale latch

    let compacted_len = fs::metadata(dir.0.join("index").join("journal"))
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    assert_eq!(
        compacted_len,
        cacheindex::ENVELOPE_LEN as u64,
        "close() must compact once free space clears, even though journal_len never moved \
         since the earlier maintain() call's refusal set the latch — a clean shutdown must \
         not leave an oversized journal behind just because an idle cache's own latch key \
         never changed"
    );

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert!(w.live.contains_key(&id));
}

/// The byte-threshold-only fixture is unreachable; the next paragraph
/// explains why this uses the record threshold. Mutant M9 (delete
/// `close`'s own `maybe_compact` call) survives every existing test
/// because `append_journal_record`'s inline compaction
/// already catches every threshold crossing an append itself can
/// produce, the instant it happens
/// (`touches_alone_compact_the_journal_before_close_ever_runs`
/// above). The ONE case the inline trigger structurally cannot catch
/// is a journal already over threshold when THIS session opened it,
/// with no append happening this session at all — `close`'s own
/// explicit call is the only thing that can compact that.
///
/// The brief's literal framing for this item — "buffer records so
/// only the final flush crosses the BYTE threshold, staying under
/// the record threshold throughout" — is not reachable with this
/// format's fixed record sizes: `JOURNAL_COMPACT_RECORDS` (65,536)
/// times the largest encoded record (`Insert`: 1 tag + 32 digest + 4
/// size + 4 check = 41 bytes) is 2,686,976 bytes, which is UNDER
/// `JOURNAL_COMPACT_BYTES` (4 MiB = 4,194,304 bytes). So the
/// record-count threshold is always crossed — and caught inline —
/// strictly before the byte threshold ever could be; there is no
/// sequence of real records that crosses the byte threshold while
/// the record count stays at or under its own threshold. This test
/// pins mutant M9 by the record axis instead, using the same
/// already-over-threshold-at-open fixture used above
/// for `maintain()`, with `close()` in place of `maintain()` and
/// zero `get`/`insert` calls in between so the inline trigger has no
/// opportunity to run at all this session.
#[test]
fn close_compacts_an_already_over_threshold_journal_with_no_activity_this_session() {
    let dir = ScratchDir::new();
    let (id, _bytes) = seed_cache_over_the_compaction_threshold(&dir.0);
    let cache = open(&dir.0, 1_000_000);
    {
        let Mode::Writer(w) = &cache.mode else {
            panic!("expected writer mode");
        };
        assert!(
            w.journal_total_records > JOURNAL_COMPACT_RECORDS,
            "control: the fixture must already be over threshold at open, before close() \
             ever runs and with no get/insert in between"
        );
    }

    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let journal_bytes = read_index_fixture(&dir.0, "journal");
    assert_eq!(
        journal_bytes.len(),
        cacheindex::ENVELOPE_LEN,
        "close() must compact an already-over-threshold journal even with ZERO get/insert \
         calls this session — the inline trigger never ran, so only close()'s own \
         maybe_compact call can be responsible"
    );

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert!(w.live.contains_key(&id));
}

/// Mutant M4′ (initialise
/// `WriterState.root` from a NONEXISTENT path, so every compaction
/// `Err`s and the counters stay untouched) survives because nothing
/// pins that the field actually names the cache's OWN root — every
/// existing test that exercises it does so only through operations
/// that use it validly, never checking the value itself. (The
/// `w.root` vs `self.root` choice inside `maintain()` is a
/// DIFFERENT, TRULY EQUIVALENT mutant — both come from the same
/// `&Path` binding in `open_with_free_space`, and nothing ever
/// reassigns either field — not hunted here.) This is a PROVENANCE
/// pin, not a behaviour test: the cheapest honest assertion is a
/// direct field read compared against `Cache::root()`.
#[test]
fn writer_state_root_names_the_cache_own_root() {
    let dir = ScratchDir::new();
    let cache = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.root.as_path(),
        cache.root(),
        "WriterState.root must name this cache's own root"
    );
}

#[test]
fn ql_a_degraded_opener_refuses_an_absent_marker() {
    let dir = ScratchDir::new();
    let _writer = open(&dir.0, 1_000_000); // holds the lock; marker already written

    fs::remove_file(dir.0.join(MARKER_NAME)).unwrap_or_else(|e| panic!("{e}"));

    let err = open_with(&dir.0, 1_000_000, &origin())
        .expect_err("a degraded opener must refuse an absent marker, never silently adopt");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );
}

#[test]
fn ql_an_object_larger_than_the_quota_does_not_flush_the_cache() {
    let dir = ScratchDir::new();
    let (small_id, small_bytes) = id_of(1);
    let quota = small_bytes.len() as u64; // room for exactly the small object
    let mut cache = open(&dir.0, quota);
    cache.insert(&small_id, &small_bytes);
    assert_eq!(cache.get(&small_id), Some(small_bytes.clone()));

    let huge_len = usize::try_from(quota).unwrap_or(usize::MAX) * 2;
    let huge_bytes = vec![7u8; huge_len];
    let huge_id = GrainId::of(&huge_bytes);
    cache.insert(&huge_id, &huge_bytes);

    assert_eq!(
        cache.get(&huge_id),
        None,
        "an object larger than the whole quota must be refused"
    );
    assert_eq!(
        cache.get(&small_id),
        Some(small_bytes),
        "the pre-existing entry must survive — an unfittable insert must not flush it to \
         make room it can never use"
    );
}

/// A `FreeSpace` double whose answer can be flipped mid-test via a shared
/// `Arc<AtomicBool>` — needed because `pp_close_with_buffer_and_free_space_refusal`
/// needs plenty of room during `insert` and a refusal only at `close`.
/// `Arc<AtomicBool>`, not `Rc<Cell<bool>>`: `FreeSpace: Send` now, and an `Rc` is
/// never `Send` regardless of what it wraps.
struct SwitchableFreeSpace {
    plenty: FreeSpaceInfo,
    refusing: FreeSpaceInfo,
    refuse: Arc<std::sync::atomic::AtomicBool>,
}
impl FreeSpace for SwitchableFreeSpace {
    fn free_space(&self) -> io::Result<FreeSpaceInfo> {
        Ok(if self.refuse.load(Ordering::SeqCst) {
            self.refusing
        } else {
            self.plenty
        })
    }
}

/// A refused flush at close can leave an object unlisted on reopen.
#[test]
fn pp_close_with_buffer_and_free_space_refusal() {
    let dir = ScratchDir::new();
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let free_space = SwitchableFreeSpace {
        plenty: FreeSpaceInfo {
            free_bytes: 1_000_000_000_000,
            capacity_bytes: 2_000_000_000_000,
        },
        refusing: FreeSpaceInfo {
            free_bytes: 100,
            capacity_bytes: 1_000_000_000_000,
        },
        refuse: refuse.clone(),
    };
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(free_space))
        .unwrap_or_else(|e| panic!("{e}"));

    let (id, bytes) = id_of(99);
    cache.insert(&id, &bytes); // buffered insert record, well under the 4 KiB flush threshold
    assert!(
        object_path(&dir.0, &id).exists(),
        "the object itself is ALREADY in place (rename)"
    );

    refuse.store(true, Ordering::SeqCst); // every write is now refused by the watermark
    cache.close().unwrap_or_else(|e| panic!("{e}")); // close() itself must still return Ok

    assert!(
        object_path(&dir.0, &id).exists(),
        "the object survives on disk regardless of the refusal"
    );

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(
        w.walk_reads.load(Ordering::Relaxed),
        0,
        "the refusal must not force a walk"
    );
    assert!(
        !w.live.contains_key(&id),
        "the insert refused at close never reached the journal, so the object is \
         unindexed before the writer next accesses it"
    );
}

#[test]
fn ql_a_refused_journal_reset_does_not_crash_the_next_open() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish the marker + directory layout

    // An untrustworthy (over-cap) snapshot forces the cold rebuild
    // walk, with the journal ABSENT going in — the walk's own
    // journal-reset write is what a sustained refusal can leave
    // unwritten.
    let snapshot_path = dir.0.join("index").join("snapshot");
    let f = File::create(&snapshot_path).unwrap_or_else(|e| panic!("{e}"));
    f.set_len(INDEX_FILE_MAX_BYTES + 1)
        .unwrap_or_else(|e| panic!("{e}"));
    drop(f);
    fs::remove_file(dir.0.join("index").join("journal")).unwrap_or_else(|e| panic!("{e}"));

    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(true)); // refusing from the very first open
    let free_space = SwitchableFreeSpace {
        plenty: FreeSpaceInfo {
            free_bytes: 1_000_000_000_000,
            capacity_bytes: 2_000_000_000_000,
        },
        refusing: FreeSpaceInfo {
            free_bytes: 100,
            capacity_bytes: 1_000_000_000_000,
        },
        refuse: refuse.clone(),
    };

    // The walk's journal-reset write is refused by the watermark,
    // leaving the journal genuinely absent; the open must still
    // succeed, not die with CacheError::Io (the journal open, NotFound).
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(free_space))
        .unwrap_or_else(|e| {
            panic!(
                "open must succeed as writer even when the walk's own journal-reset \
                     write was refused: {e}"
            )
        });

    refuse.store(false, Ordering::SeqCst); // restore plenty of room
    let (id, bytes) = id_of(102);
    cache.insert(&id, &bytes);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let reopened = open(&dir.0, 1_000_000);
    let Mode::Writer(w) = &reopened.mode else {
        panic!("expected writer mode");
    };
    assert!(
        w.live.contains_key(&id),
        "the insert made after the recovery must survive the next reopen"
    );
}

#[test]
fn a_symlinked_root_path_is_a_miss() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new(); // outside the cache root entirely
    let cache = open(&dir.0, 1_000_000);
    let v = vol("root-conf-symlink");

    let outside_file = outside.0.join("planted-root");
    let leaf_dir = dir.0.join("roots").join(v.as_str());
    fs::create_dir_all(&leaf_dir).unwrap_or_else(|e| panic!("{e}"));
    let leaf = leaf_dir.join("00000000000000000001");
    plant_file_symlink(&leaf, &outside_file, b"not a real cached root");

    assert_eq!(
        cache.get_root_bytes(&v, 1),
        None,
        "a symlink at a root path must be a miss, never a followed read"
    );
}

/// Asserts that reading root 1 of `volume` is a miss, with one warning about
/// its volume directory if `reported` and none otherwise.
#[track_caller]
fn assert_root_read_misses(cache: &Cache, volume: &VolumeName, reported: bool) {
    let warnings = crate::observe::tests::capture(crate::LogFormat::Json, "warn", || {
        assert_eq!(cache.get_root_bytes(volume, 1), None);
    });
    assert_eq!(warnings.len(), usize::from(reported), "{warnings:?}");
    for line in &warnings {
        for field in [
            r#""event":"client.cache.root_read_bad_volume_dir""#,
            r#""seq":1"#,
            r#""error":"io""#,
        ] {
            assert!(line.contains(field), "{field}: {line}");
        }
    }
}

/// A missing volume is a quiet miss. A link to a readable copy must warn and miss.
#[test]
fn get_root_bytes_refuses_a_symlinked_volume_directory() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("root-read-symlink");
    let bytes = b"root bytes";
    cache.put_root_bytes(&v, 1, bytes);
    assert_eq!(cache.get_root_bytes(&v, 1), Some(bytes.to_vec()));

    let path = root_bytes_path(&dir.0, &v, 1);
    let volume_dir = path
        .parent()
        .expect("a root path must have a volume parent");
    let copy = outside
        .0
        .join(path.file_name().expect("a root path must have a leaf"));
    fs::copy(&path, copy).unwrap_or_else(|e| panic!("{e}"));
    fs::remove_dir_all(volume_dir).unwrap_or_else(|e| panic!("{e}"));

    assert_root_read_misses(&cache, &v, false);
    std::os::unix::fs::symlink(&outside.0, volume_dir).unwrap_or_else(|e| panic!("{e}"));
    assert_root_read_misses(&cache, &v, true);
}

/// A file in place of roots/ makes the volume stat fail with ENOTDIR.
#[test]
fn get_root_bytes_warns_and_misses_on_a_volume_stat_error() {
    let dir = ScratchDir::new();
    let cache = open(&dir.0, 1_000_000);
    let v = vol("root-read-stat");
    let roots = dir.0.join("roots");
    assert_root_read_misses(&cache, &v, false);
    fs::remove_dir(&roots).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&roots, b"not a directory").unwrap_or_else(|e| panic!("{e}"));
    assert_root_read_misses(&cache, &v, true);
}

#[test]
fn get_root_bytes_refuses_a_symlink_swapped_in_after_lstat() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    let v = vol("root-open-symlink-swap");
    let path = root_bytes_path(&dir.0, &v, 1);
    let expected = b"verified root bytes";
    let mut seeded = open(&dir.0, 1_000_000);
    seeded.put_root_bytes(&v, 1, expected);
    assert_eq!(
        seeded.get_root_bytes(&v, 1),
        Some(expected.to_vec()),
        "positive control: the exact root path must be readable while it is regular"
    );
    seeded.close().unwrap_or_else(|e| panic!("{e}"));

    let victim = outside.0.join("attacker-root");
    let victim_bytes = b"attacker-selected root bytes".to_vec();
    fs::write(&victim, &victim_bytes).unwrap_or_else(|e| panic!("{e}"));
    let hook_fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_by_hook = hook_fired.clone();
    let swapped_path = path.clone();
    let mut hooks = PATH_READ_POST_STAT_HOOKS
        .lock()
        .unwrap_or_else(|e| panic!("{e}"));
    hooks.push(PathReadPostStatHook {
        path: path.clone(),
        action: Box::new(move || {
            fs::remove_file(&swapped_path).unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(&victim, &swapped_path).unwrap_or_else(|e| panic!("{e}"));
            fired_by_hook.store(true, Ordering::SeqCst);
            Ok(())
        }),
    });
    drop(hooks);

    let cache = open(&dir.0, 1_000_000);
    let result = cache.get_root_bytes(&v, 1);

    assert!(
        hook_fired.load(Ordering::SeqCst),
        "control: the regular root must have been replaced immediately before its open"
    );
    assert_eq!(
        result, None,
        "a swapped-in root symlink must be a miss, never followed to unverified bytes"
    );
    assert!(
        fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()),
        "control: the planted symlink must remain at the root path"
    );
}

#[test]
fn put_root_bytes_refuses_a_symlinked_second_level_volume_dir() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("root-volume-dir-symlink");
    let bytes = b"verified signed root bytes";
    let path = root_bytes_path(&dir.0, &v, 1);
    let volume_dir = path
        .parent()
        .unwrap_or_else(|| panic!("a root path must have a volume parent"));

    cache.put_root_bytes(&v, 1, bytes);
    assert_eq!(
        fs::read(&path).unwrap_or_else(|e| panic!("{e}")),
        bytes,
        "positive control: this cache and volume dir must accept an ordinary root write"
    );
    fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));
    fs::remove_dir(volume_dir).unwrap_or_else(|e| panic!("{e}"));

    std::os::unix::fs::symlink(&outside.0, volume_dir).unwrap_or_else(|e| panic!("{e}"));
    let escaped = outside.0.join("00000000000000000001");
    cache.put_root_bytes(&v, 1, bytes);

    assert!(
        !escaped.exists(),
        "cache root writes must refuse the second-level volume symlink rather than rename \
         through it"
    );
    assert!(
        fs::symlink_metadata(volume_dir).is_ok_and(|meta| meta.file_type().is_symlink()),
        "the refusal must leave the planted volume-dir symlink in place"
    );
}

/// A DANGLING symlink at the leaf is where a following check and a
/// non-following one diverge observably: `exists()` reports a
/// dangling symlink as ABSENT (its target does not exist), so a
/// following check cannot tell this state from an empty name at all.
/// `fs::symlink_metadata` never follows, so the entry is seen for
/// what it is — FOREIGN, since this cache writes only regular files
/// at a root leaf — and the write says so before replacing it.
/// `atomic_write`'s `rename` is what clears it, atomically and
/// without following it.
#[test]
fn put_root_bytes_replaces_a_dangling_symlink_through_the_atomic_rename() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("root-leaf-dangling-symlink");
    let bytes = b"verified signed root bytes";
    let path = root_bytes_path(&dir.0, &v, 1);
    let volume_dir = path
        .parent()
        .unwrap_or_else(|| panic!("a root path must have a volume parent"));
    fs::create_dir_all(volume_dir).unwrap_or_else(|e| panic!("{e}"));
    let nowhere = dir.0.join("nowhere-does-not-exist");
    std::os::unix::fs::symlink(&nowhere, &path).unwrap_or_else(|e| panic!("{e}"));

    cache.put_root_bytes(&v, 1, bytes);

    assert!(
        fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()),
        "the rename must replace the planted link — declining leaves this root \
         permanently uncacheable, since nothing else clears the name"
    );
    assert_eq!(
        cache.get_root_bytes(&v, 1),
        Some(bytes.to_vec()),
        "and the root is readable afterwards"
    );
    assert!(
        !nowhere.exists(),
        "the dangling target is not created by anything here"
    );
}

/// The non-dangling twin, and the property that makes the replace
/// safe: `rename(2)` replaces the NAME at `dest` and never follows
/// it, so a link planted at the leaf is replaced and the file it
/// pointed at stays byte-identical. The volume DIRECTORY is
/// classified non-followingly first, so nothing here reaches
/// outside the cache root either.
#[test]
fn put_root_bytes_replaces_a_foreign_leaf_through_the_atomic_rename() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("root-leaf-foreign-symlink");
    let bytes = b"verified signed root bytes";
    let path = root_bytes_path(&dir.0, &v, 1);
    let volume_dir = path
        .parent()
        .unwrap_or_else(|| panic!("a root path must have a volume parent"));
    fs::create_dir_all(volume_dir).unwrap_or_else(|e| panic!("{e}"));
    let victim = outside.0.join("someone-elses-file");
    let victim_bytes = b"outside bytes must remain unchanged";
    plant_file_symlink(&path, &victim, victim_bytes);
    assert!(
        fs::symlink_metadata(volume_dir).is_ok_and(|meta| meta.is_dir()),
        "control: the volume directory is real, so it is the LEAF decision under test"
    );

    cache.put_root_bytes(&v, 1, bytes);

    assert!(
        fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()),
        "the rename must replace the planted link and write the root in its place"
    );
    assert_eq!(
        fs::read(&victim).unwrap_or_else(|e| panic!("{e}")),
        victim_bytes,
        "and the link's TARGET is untouched: rename replaces the link, never what it \
         points at"
    );
    assert_eq!(
        cache.get_root_bytes(&v, 1),
        Some(bytes.to_vec()),
        "the root is readable afterwards"
    );
}

/// A DIRECTORY at a root leaf is the one foreign shape no write can
/// replace, so the classification declines and says so rather than
/// leaving the failure to `atomic_write`'s rename.
#[test]
fn put_root_bytes_declines_a_directory_at_the_leaf() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("root-leaf-directory");
    let path = root_bytes_path(&dir.0, &v, 1);
    fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{e}"));
    let inside = path.join("someone-elses-file");
    fs::write(&inside, b"must survive").unwrap_or_else(|e| panic!("{e}"));

    cache.put_root_bytes(&v, 1, b"verified signed root bytes");

    assert!(
        fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()),
        "a leaf no write can replace must be left exactly where it is"
    );
    assert_eq!(
        fs::read(&inside).unwrap_or_else(|e| panic!("{e}")),
        b"must survive".to_vec(),
        "and nothing under it may have been touched"
    );
    assert_eq!(cache.get_root_bytes(&v, 1), None, "the root stays uncached");
}

/// `symlink_metadata(&dest).is_ok()` splits the world in two where
/// there are THREE answers. An `Err` that is
/// not `NotFound` — `ENOTDIR` because a path component is a regular
/// file, `EACCES` on a locked-down parent, any transient I/O
/// failure — was folded into "absent", so put-if-absent went on to
/// write. That matters because the write does not re-check: if the
/// condition clears before `atomic_write`'s `rename`, the rename
/// REPLACES an existing root. The classification now uses the
/// three-way shape (`Ok` present, `Err(NotFound)` absent, anything
/// else warn and return), so an unreadable `dest` fails CLOSED.
///
/// `ENOTDIR` is the reachable, deterministic member of the class:
/// a regular FILE where the volume directory should be.
#[test]
fn put_root_bytes_refuses_when_the_leaf_cannot_be_classified_at_all() {
    let dir = ScratchDir::new();
    let counter = CountingFreeSpace::new();
    let mut cache =
        Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(counter.clone()))
            .unwrap_or_else(|e| panic!("{e}"));
    counter.reset(); // ignore whatever `open` itself queried
    let v = vol("root-leaf-unclassifiable");
    let path = root_bytes_path(&dir.0, &v, 1);
    let volume_dir = path
        .parent()
        .unwrap_or_else(|| panic!("a root path must have a volume parent"));
    let grandparent = volume_dir
        .parent()
        .unwrap_or_else(|| panic!("a volume dir must have a parent"));
    fs::create_dir_all(grandparent).unwrap_or_else(|e| panic!("{e}"));
    // A regular FILE where the volume DIRECTORY belongs: every
    // stat of anything below it now fails ENOTDIR, not NotFound.
    fs::write(volume_dir, b"not a directory").unwrap_or_else(|e| panic!("{e}"));
    let err = fs::symlink_metadata(&path)
        .expect_err("fixture precondition: the leaf must not be classifiable");
    assert_ne!(
        err.kind(),
        io::ErrorKind::NotFound,
        "fixture precondition: the error must NOT be NotFound — that is the whole point of \
         this test, and a NotFound here would make it a duplicate of the absent case: {err}"
    );

    cache.put_root_bytes(&v, 1, b"verified signed root bytes");

    // The observable is that the function RETURNED AT THE
    // CLASSIFICATION, not that the bytes failed to land. Asserting
    // only the latter proves nothing: with the leaf folded into
    // "absent", `create_structural_dir` refuses the same ENOTDIR
    // one step later and the on-disk outcome is identical — this
    // test passed against the unfixed code until it counted the
    // precheck instead. The precheck is the first thing past the
    // classification, so a zero count is the fail-closed proof.
    assert_eq!(
        counter.count(),
        0,
        "an unclassifiable leaf must return AT the put-if-absent classification: nothing \
         past it may run, because nothing past it re-checks the leaf before \
         atomic_write's rename replaces whatever is there"
    );
    assert_eq!(
        fs::read(volume_dir).unwrap_or_else(|e| panic!("{e}")),
        b"not a directory".to_vec(),
        "and nothing on disk was touched, with no panic"
    );
}

#[test]
fn ql_the_journal_buffer_is_bounded_under_sustained_refusal() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = ScratchDir::new();
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let free_space = SwitchableFreeSpace {
        plenty: FreeSpaceInfo {
            free_bytes: 1_000_000_000_000,
            capacity_bytes: 2_000_000_000_000,
        },
        refusing: FreeSpaceInfo {
            free_bytes: 100,
            capacity_bytes: 1_000_000_000_000,
        },
        refuse: refuse.clone(),
    };
    let mut cache = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(free_space))
        .unwrap_or_else(|e| panic!("{e}"));
    let (id, bytes) = id_of(103);
    cache.insert(&id, &bytes);
    refuse.store(true, Ordering::SeqCst); // every subsequent flush is refused, sustained

    let counter = WarnCounter::default();
    let subscriber = tracing_subscriber::registry().with(counter.clone());
    tracing::subscriber::with_default(subscriber, || {
        for _ in 0..1800 {
            assert_eq!(cache.get(&id), Some(bytes.clone()));
        }
    });

    if let Mode::Writer(w) = &cache.mode {
        assert!(
            w.journal_buf.len() <= JOURNAL_BUF_MAX_BYTES,
            "the buffer must never grow past its cap"
        );
    } else {
        panic!("expected writer mode");
    }
    assert_eq!(
        counter.0.load(Ordering::SeqCst),
        1,
        "exactly one drop-warning must fire for one cap-crossing"
    );
}

#[test]
fn a_marker_over_the_size_bound_is_incompatible() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish a valid marker first

    let marker_path = dir.0.join(MARKER_NAME);
    let oversized = vec![b'x'; usize::try_from(MARKER_MAX_BYTES).unwrap_or(usize::MAX) + 1];
    fs::write(&marker_path, &oversized).unwrap_or_else(|e| panic!("{e}"));

    let err = open_with(&dir.0, 1_000_000, &origin())
        .expect_err("an over-cap marker must be refused, not read unbounded");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );
}

#[test]
fn open_refuses_a_preexisting_symlinked_txn_dir() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish the marker + directory layout

    let outside = ScratchDir::new();
    let outside_file = outside.0.join("do-not-delete");
    fs::write(&outside_file, b"must survive").unwrap_or_else(|e| panic!("{e}"));

    let txn_path = dir.0.join("txn");
    fs::remove_dir_all(&txn_path).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&outside.0, &txn_path).unwrap_or_else(|e| panic!("{e}"));

    let err = open_with(&dir.0, 1_000_000, &origin())
        .expect_err("a txn/ symlink present at open must refuse the cache");
    assert!(
        matches!(err, CacheError::Io { .. }),
        "the structural refusal must retain I/O context: {err}"
    );

    assert!(
        outside_file.exists(),
        "a refused symlinked txn/ must never delete outside the cache root"
    );
}

#[test]
fn a_symlinked_lock_path_fails_cleanly_without_truncating_the_target() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish the marker + directory layout

    let outside = ScratchDir::new();
    let outside_file = outside.0.join("do-not-truncate");
    let lock_path = dir.0.join("lock");
    fs::remove_file(&lock_path).unwrap_or_else(|e| panic!("{e}"));
    plant_file_symlink(&lock_path, &outside_file, b"must survive intact");

    let err = open_with(&dir.0, 1_000_000, &origin())
        .expect_err("a symlinked lock path must refuse (O_NOFOLLOW), never follow");
    assert!(matches!(err, CacheError::Io { .. }), "got {err:?}");
    assert_eq!(
        fs::read(&outside_file).unwrap_or_else(|e| panic!("{e}")),
        b"must survive intact",
        "O_NOFOLLOW must refuse before any truncation, not after"
    );
}

/// The cold rebuild skips symlinked fanouts. Verify also rejects them using
/// entry kinds from the descriptor-relative listing in `scan_objects`.
/// Check the live index before quota pressure could drop an incorrectly
/// adopted entry. Eviction independently refuses to unlink through a
/// symlinked fanout in `unlink_object_leaf`.
#[test]
fn cold_rebuild_never_adopts_through_a_symlinked_fanout_directory() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establishes objects/, txn/, index/, the initial empty snapshot+journal

    let (id, bytes) = id_of(77);
    let dir_hex = &id.digest_hex()[..2];
    let fanout = dir.0.join("objects").join(dir_hex);
    std::os::unix::fs::symlink(&outside.0, &fanout).unwrap_or_else(|e| panic!("{e}"));
    let victim_path = outside.0.join(id.digest_hex());
    let victim_bytes = b"must never be adopted or removed by the cache".to_vec();
    fs::write(&victim_path, &victim_bytes).unwrap_or_else(|e| panic!("{e}"));
    let _ = &bytes; // the planted content need not match the real id; structure alone must not be adopted

    // A present journal without a snapshot sends `load_index` down the
    // cold-rebuild path.
    remove_snapshot(&dir.0);

    let mut cache = open(&dir.0, 200); // tiny quota: the inserts below must force LRU eviction
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert!(
        w.walk_reads.load(Ordering::Relaxed) > 0,
        "control: the missing snapshot must trigger the rebuild walk"
    );
    assert!(
        !w.live.contains_key(&id),
        "a symlinked fanout must contribute no object to the rebuilt index"
    );
    for byte in 0u8..8 {
        let (oid, obytes) = id_of(30u8.wrapping_add(byte));
        cache.insert(&oid, &obytes);
    }

    assert!(
        victim_path.exists(),
        "quota pressure must leave the file outside the cache intact"
    );
    assert_eq!(
        fs::read(&victim_path).unwrap_or_else(|e| panic!("{e}")),
        victim_bytes,
        "quota pressure must leave the bytes outside the cache intact"
    );
}

/// C17a: the journal's APPEND open followed symlinks, and the
/// guard in front of it is `journal_path.exists()`, which follows
/// them too — so a link whose target exists skipped the creation
/// write that would have REPLACED it, and every subsequent journal
/// record was appended THROUGH the link, outside the cache root.
///
/// **The free-space fixture is not decoration — it is what makes
/// the defect reachable, and writing this test is what proved it.**
/// With plenty of space the cold-rebuild walk's journal reset
/// `atomic_write`s over the path, and its `rename` REPLACES the
/// symlink rather than following it; the victim is safe by
/// accident and `Cache::open` succeeds. The link only survives to
/// the append open when that reset is refused by the watermark
/// (or is planted between the index read and the open). So the
/// watermark refusal is the precondition, and under it the open
/// must fail ELOOP rather than append through.
#[test]
fn a_symlinked_journal_is_refused_and_never_appended_through() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    let outside = ScratchDir::new();
    let victim = outside.0.join("someone-elses-file");
    let journal_path = dir.0.join("index").join("journal");
    fs::remove_file(&journal_path).unwrap_or_else(|e| panic!("{e}"));
    plant_file_symlink(&journal_path, &victim, b"must survive byte for byte");

    // Under the watermark, so the walk's journal reset is refused
    // and the planted link is still there when the append open runs.
    let under_watermark: Box<dyn FreeSpace> = Box::new(FixedFreeSpace(FreeSpaceInfo {
        free_bytes: 1,
        capacity_bytes: 2 * 1024 * 1024 * 1024,
    }));
    let opened = Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), under_watermark);
    assert!(
        opened.is_err(),
        "a symlinked journal is tampered state; opening the cache must refuse, never open \
         it for append and write cache records through the link"
    );
    assert_eq!(
        fs::read(&victim).unwrap_or_else(|e| panic!("{e}")),
        b"must survive byte for byte".to_vec(),
        "the victim file must be byte-identical"
    );
    assert!(
        fs::symlink_metadata(&journal_path)
            .unwrap_or_else(|e| panic!("{e}"))
            .file_type()
            .is_symlink(),
        "fixture precondition: the link must still be in place at the append open — if a \
         write replaced it, this test is no longer exercising the defect"
    );
}

/// A DANGLING symlink at `index/journal` must be REFUSED on an
/// ordinary open — one with AMPLE free space, i.e. the open every
/// real deployment performs.
///
/// **The free-space fixture is the whole point of this test, and an
/// under-watermark one hides the defect.** A dangling link at that
/// name classifies as `Untrustworthy` (the `O_NOFOLLOW` read fails
/// `ELOOP`), which sends `load_index` to the cold rebuild — and the
/// rebuild's own snapshot+journal `atomic_write` is a `rename` onto
/// the name, which REPLACES the planted link before any later
/// presence check can ever see it. Under a watermark that rebuild
/// write is refused, the link survives to the append open, and the
/// test passes without exercising the ordinary path at all. So the
/// refusal has to happen BEFORE any rebuild write: `load_index`
/// classifies both index names first and refuses a non-regular
/// entry outright.
///
/// Both halves are asserted: `Cache::open` fails, AND the planted
/// link is still in place with nothing created at its target — a
/// refusal that erased the tampered state on the way to refusing
/// would be the defect wearing a refusal's clothes.
#[test]
fn a_dangling_symlinked_journal_is_refused_rather_than_silently_replaced() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    let outside = ScratchDir::new();
    let never_created = outside.0.join("target-that-does-not-exist");
    assert!(
        fs::symlink_metadata(&never_created).is_err(),
        "fixture precondition: the link's target must NOT exist — a live target makes this \
         test a duplicate of the one below, which is exactly how the gap survived"
    );

    let journal_path = dir.0.join("index").join("journal");
    fs::remove_file(&journal_path).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&never_created, &journal_path).unwrap_or_else(|e| panic!("{e}"));

    // AMPLE space: the ordinary open, with the cold rebuild's own
    // writes fully enabled and nothing suppressing them. The
    // counting seam is the ORDERING observable — the rebuild's
    // snapshot+journal write is gated by the free-space precheck,
    // so a refusal that happens before any rebuild write leaves the
    // query count at zero (`a_foreign_entry_at_the_snapshot_name_…`
    // carries the positive control that this counter does move).
    let counting = CountingFreeSpace::new();
    let opened =
        Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(counting.clone()));
    assert_eq!(
        counting.count(),
        0,
        "the refusal must come BEFORE the cold rebuild's own writes — nothing past the \
         classification may run, because the rebuild's rename replaces the planted entry"
    );
    assert!(
        opened.is_err(),
        "a DANGLING symlink at index/journal is tampered state exactly as a live one is; \
         opening the cache must refuse, never classify it absent and replace it"
    );
    assert!(
        fs::symlink_metadata(&journal_path)
            .unwrap_or_else(|e| panic!("{e}"))
            .file_type()
            .is_symlink(),
        "the planted link must still be in place — if a rebuild write replaced it, the \
         tampered state was erased instead of reported and this is the defect"
    );
    assert!(
        fs::symlink_metadata(&never_created).is_err(),
        "and nothing may have been created AT the link's target either"
    );
}

/// The same rule for the OTHER index name, and for a non-symlink
/// foreign entry: a DIRECTORY at `index/snapshot` must be refused
/// before the rebuild's snapshot write, not walked around.
///
/// This row also carries the POSITIVE CONTROL for the ordering
/// assertion both these tests rest on: after the refusal, the same
/// cache with a merely CORRUPT (not foreign) snapshot is reopened
/// and the free-space counter MUST move — otherwise "the counter
/// stayed at zero" would prove nothing about ordering, only that
/// the seam is never consulted at all.
#[test]
fn a_foreign_entry_at_the_snapshot_name_is_refused_before_any_rebuild_write() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    let snapshot_path = remove_snapshot(&dir.0);
    fs::create_dir(&snapshot_path).unwrap_or_else(|e| panic!("{e}"));

    let counting = CountingFreeSpace::new();
    let opened =
        Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(counting.clone()));
    assert!(
        opened.is_err(),
        "a directory at index/snapshot is foreign; the open must refuse rather than treat \
         it as an unreadable snapshot and rebuild over it"
    );
    assert_eq!(
        counting.count(),
        0,
        "and it must refuse BEFORE the cold rebuild's free-space-gated writes"
    );
    assert!(
        fs::symlink_metadata(&snapshot_path)
            .unwrap_or_else(|e| panic!("{e}"))
            .file_type()
            .is_dir(),
        "and the foreign entry must still be there, reported rather than removed"
    );

    // CONTROL: a corrupt-but-REGULAR snapshot is the ordinary
    // rebuild trigger, and it does reach the free-space seam.
    fs::remove_dir(&snapshot_path).unwrap_or_else(|e| panic!("{e}"));
    corrupt_index_snapshot(&dir.0);
    counting.reset();
    drop(Cache::open_with_free_space(
        &dir.0,
        1_000_000,
        &origin(),
        Box::new(counting.clone()),
    ));
    assert!(
        counting.count() > 0,
        "control: an ordinary cold rebuild DOES query the free-space seam, so a zero count \
         above is evidence of ordering rather than of an unused seam"
    );
}

// ---------------------------------------------- anchor discipline rows

#[test]
fn a_successful_anchor_replacement_fsyncs_its_destination_directory() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let volume = vol("durable-anchor");
    assert_eq!(cache.anchor_directory_fsync_count(), 0);

    cache.raise_anchor(&volume, Some(1), HintUpdate::Unchanged);

    assert_eq!(
        cache.anchor_write_count(),
        1,
        "control: one rename occurred"
    );
    assert_eq!(
        cache.anchor_directory_fsync_count(),
        1,
        "the successful anchor rename must be followed by one destination-directory fsync"
    );
}

#[test]
fn mount_anchor_retries_a_failed_anchors_directory_sync() {
    let dir = ScratchDir::new();
    check_mount_anchor_sync_retry(&dir.0, dir.0.join("anchors"), "anchors/");
}

#[test]
fn mount_anchor_retries_a_failed_cache_root_sync_through_a_symlink() {
    let dir = ScratchDir::new();
    let target = dir.0.join("real-cache");
    drop(open(&target, 1_000_000));
    let link = dir.0.join("cache-link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    check_mount_anchor_sync_retry(&link, target.canonicalize().unwrap(), "cache root");
}

fn check_mount_anchor_sync_retry(root: &Path, fail: PathBuf, context: &str) {
    let volume = vol("mount-anchor-sync");
    let mut cache = open(root, 1_000_000);
    cache.fail_anchor_sync(Some(fail.clone()));
    let error = cache
        .raise_mount_anchor(&volume, 5)
        .expect_err("a rename followed by a sync failure must return an error");
    assert!(error.contains("injected directory sync failure"), "{error}");
    assert_eq!(cache.read_mount_anchor(&volume).unwrap(), Some(5));
    let error = cache
        .raise_mount_anchor(&volume, 5)
        .expect_err("an unchanged floor must retry the failed sync in the same session");
    assert!(error.contains("injected directory sync failure"), "{error}");

    drop(cache);
    let mut cache = open(root, 1_000_000);
    cache.fail_anchor_sync(Some(fail.clone()));
    let error = cache
        .raise_mount_anchor(&volume, 5)
        .expect_err("an unchanged floor must retry the failed sync after reopening");
    assert!(error.contains("injected directory sync failure"), "{error}");
    assert!(error.contains(context), "{error}");
    cache.fail_anchor_sync(None);
    cache.raise_mount_anchor(&volume, 5).unwrap();
    assert_eq!(cache.mount_anchor_write_count(), 0);

    cache.fail_anchor_sync(Some(fail));
    cache
        .raise_mount_anchor(&volume, 5)
        .expect("a repeat in a synced session must skip the directory syncs");
    cache
        .raise_mount_anchor(&volume, 6)
        .expect_err("a new rename must sync even in a previously synced session");
    cache
        .raise_mount_anchor(&volume, 6)
        .expect_err("a failed write must invalidate the session's earlier sync");
    cache.fail_anchor_sync(None);
    cache.raise_mount_anchor(&volume, 6).unwrap();
}

#[test]
fn reset_mount_anchor_retries_a_failed_anchors_directory_sync() {
    let dir = ScratchDir::new();
    check_mount_anchor_reset_sync_retry(&dir.0, dir.0.join("anchors"));
}

#[test]
fn reset_mount_anchor_retries_a_failed_cache_root_sync() {
    let dir = ScratchDir::new();
    check_mount_anchor_reset_sync_retry(&dir.0, dir.0.canonicalize().unwrap());
}

fn check_mount_anchor_reset_sync_retry(root: &Path, fail: PathBuf) {
    let volume = vol("mount-anchor-reset-sync");
    let mut cache = open(root, 1_000_000);
    cache.raise_mount_anchor(&volume, 5).unwrap();
    cache.fail_anchor_sync(Some(fail.clone()));
    let error = cache
        .reset_mount_anchor(&volume)
        .expect_err("an unlink followed by a sync failure must return an error");
    assert!(error.contains("injected directory sync failure"), "{error}");
    assert_eq!(cache.read_mount_anchor(&volume).unwrap(), None);
    let error = cache
        .reset_mount_anchor(&volume)
        .expect_err("reset must retry the failed sync when the floor is already absent");
    assert!(error.contains("injected directory sync failure"), "{error}");

    drop(cache);
    let mut cache = open(root, 1_000_000);
    cache.fail_anchor_sync(Some(fail));
    let error = cache
        .reset_mount_anchor(&volume)
        .expect_err("reset must retry the failed sync after reopening");
    assert!(error.contains("injected directory sync failure"), "{error}");
    cache.fail_anchor_sync(None);
    cache.reset_mount_anchor(&volume).unwrap();
    assert_eq!(cache.read_mount_anchor(&volume).unwrap(), None);
}

#[test]
fn shared_anchor_retries_a_failed_sync_without_rewriting_the_file() {
    let dir = ScratchDir::new();
    let volume = vol("shared-anchor-sync");
    let mut cache = open(&dir.0, 1_000_000);
    cache.fail_anchor_sync(Some(dir.0.join("anchors")));
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    assert_eq!(cache.anchor_directory_fsync_count(), 0);
    assert_eq!(cache.read_anchor(&volume).unwrap().map(|a| a.seq), Some(5));

    cache.fail_anchor_sync(None);
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    assert_eq!(
        cache.anchor_directory_fsync_count(),
        1,
        "an unchanged shared floor must retry the failed directory sync"
    );
    assert_eq!(cache.anchor_write_count(), 0);
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    assert_eq!(cache.anchor_directory_fsync_count(), 1);
}

#[test]
fn shared_anchor_retries_a_failed_cache_root_sync_after_reopening() {
    let dir = ScratchDir::new();
    let volume = vol("shared-anchor-root-sync");
    let cache_root = dir.0.canonicalize().unwrap();
    let mut cache = open(&dir.0, 1_000_000);
    cache.fail_anchor_sync(Some(cache_root.clone()));
    // Each attempt syncs `anchors/` and then fails on the cache root.
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    assert_eq!(cache.anchor_directory_fsync_count(), 2);

    drop(cache);
    let mut cache = open(&dir.0, 1_000_000);
    cache.fail_anchor_sync(Some(cache_root));
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    assert_eq!(cache.anchor_directory_fsync_count(), 2);
    cache.fail_anchor_sync(None);
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    assert_eq!(cache.anchor_directory_fsync_count(), 3);
    assert_eq!(cache.anchor_write_count(), 0);
}

#[test]
fn a_failed_shared_anchor_sync_makes_the_mount_anchor_sync_again() {
    let dir = ScratchDir::new();
    let volume = vol("cross-anchor-sync");
    let anchors = dir.0.join("anchors");
    let mut cache = open(&dir.0, 1_000_000);
    cache.raise_mount_anchor(&volume, 5).unwrap();
    cache.fail_anchor_sync(Some(anchors));
    cache
        .raise_mount_anchor(&volume, 5)
        .expect("the mount floor is already synced");
    cache.raise_anchor(&volume, Some(5), HintUpdate::Unchanged);
    let error = cache
        .raise_mount_anchor(&volume, 5)
        .expect_err("a failed sync for one anchor must clear the shared session flag");
    assert!(error.contains("injected directory sync failure"), "{error}");
    cache.fail_anchor_sync(None);
    cache.raise_mount_anchor(&volume, 5).unwrap();
}

impl Cache {
    /// Injects EIO once before the selected anchor opens, even as root.
    /// The returned check removes an unused hook and reports whether it fired.
    pub(crate) fn fail_anchor_read(
        &self,
        volume: &VolumeName,
        mount_private: bool,
    ) -> impl FnOnce() -> bool + use<> {
        let path = if mount_private {
            mount_anchor_path(&self.root, volume)
        } else {
            anchor_path(&self.root, volume)
        };
        PATH_READ_POST_STAT_HOOKS
            .lock()
            .unwrap()
            .push(PathReadPostStatHook {
                path: path.clone(),
                action: Box::new(|| Err(io::Error::from_raw_os_error(libc::EIO))),
            });
        move || {
            PATH_READ_POST_STAT_HOOKS
                .lock()
                .unwrap()
                .extract_if(.., |hook| hook.path == path)
                .next()
                .is_none()
        }
    }
}

/// A best-effort raise must leave the saved bytes alone on a read error.
#[test]
fn shared_anchor_read_failure_skips_the_write() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("shared-read");
    cache.raise_anchor(&v, Some(16), HintUpdate::Unchanged);
    let path = anchor_path(&dir.0, &v);
    let before = fs::read(&path).unwrap();
    assert_eq!(cache.anchor_write_count(), 1);
    let fired = cache.fail_anchor_read(&v, false);
    cache.raise_anchor(&v, Some(3), HintUpdate::Unchanged);
    assert!(fired());
    assert_eq!(fs::read(path).unwrap(), before);
    assert_eq!(cache.anchor_write_count(), 1);
}

/// Even a reserved candidate must not hide a failed floor read.
#[test]
fn mount_anchor_read_failure_refuses_the_raise() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("mount-read");
    cache.raise_mount_anchor(&v, 16).unwrap();
    let path = mount_anchor_path(&dir.0, &v);
    let before = fs::read(&path).unwrap();
    for seq in [3, 0] {
        let fired = cache.fail_anchor_read(&v, true);
        let result = cache.raise_mount_anchor(&v, seq);
        assert!(fired());
        result.expect_err("unreadable floor");
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(cache.mount_anchor_write_count(), 1);
    }
}

#[test]
fn a_fifo_anchor_is_treated_as_absent_without_blocking_the_writer() {
    let dir = ScratchDir::new();
    let volume = vol("fifo-anchor");
    let anchor_path = anchor_path(&dir.0, &volume);
    let mut seeded = open(&dir.0, 1_000_000);
    seeded.raise_anchor(&volume, Some(16), HintUpdate::Unchanged);
    seeded.close().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        fs::symlink_metadata(&anchor_path).is_ok_and(|meta| meta.is_file()),
        "control: the pre-stat anchor entry must be a regular file"
    );

    let hook_fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_by_hook = hook_fired.clone();
    let swapped_path = anchor_path.clone();
    let mut hooks = PATH_READ_POST_STAT_HOOKS
        .lock()
        .unwrap_or_else(|e| panic!("{e}"));
    hooks.push(PathReadPostStatHook {
        path: anchor_path.clone(),
        action: Box::new(move || {
            fs::remove_file(&swapped_path).unwrap_or_else(|e| panic!("{e}"));
            crate::fsguard::testutil::mkfifo(&swapped_path);
            fired_by_hook.store(true, Ordering::SeqCst);
            Ok(())
        }),
    });
    drop(hooks);

    let cache_root = dir.0.clone();
    let result = crate::fsguard::testutil::within_deadline(
        "raise_anchor while the writer flock is held and the anchor path is a FIFO",
        move || -> Result<Option<HeadAnchor>, String> {
            let mut cache =
                Cache::open_with_free_space(&cache_root, 1_000_000, &origin(), plenty())
                    .map_err(|e| e.to_string())?;
            let volume = vol("fifo-anchor");
            cache.raise_anchor(&volume, Some(17), HintUpdate::Unchanged);
            cache.read_anchor(&volume).map_err(|e| e.to_string())
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));

    assert!(
        hook_fired.load(Ordering::SeqCst),
        "control: the regular file must have been swapped after stat and before open"
    );
    assert_eq!(result.map(|anchor| anchor.seq), Some(17));
    assert!(
        fs::symlink_metadata(&anchor_path).is_ok_and(|meta| meta.is_file()),
        "the foreign FIFO must be atomically replaced by a regular anchor file"
    );
}

/// An unpersistable REPLACEMENT hint must RETAIN the prior good
/// hint, not erase it — a store that briefly answers a malformed
/// `ETag` (or one that momentarily fails the strict grammar for any
/// other reason) must not cost the reader the last GOOD hint it had.
#[test]
fn an_unpersistable_replacement_keeps_the_prior_good_hint() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("replacement-hint-vol");

    cache.raise_anchor(
        &v,
        Some(5),
        HintUpdate::Replace(PersistedHint {
            seq: 5,
            token: "good".to_owned(),
            stamp_secs: 100,
        }),
    );
    let before = cache
        .read_anchor(&v)
        .unwrap()
        .and_then(|a| a.hint)
        .unwrap_or_else(|| panic!("a good hint must persist"));
    assert_eq!(before.token, "good");

    // A malformed (space-containing) token — unpersistable, but the
    // floor candidate is unchanged (5) so this call is otherwise a
    // pure hint replacement attempt.
    cache.raise_anchor(
        &v,
        Some(5),
        HintUpdate::Replace(PersistedHint {
            seq: 5,
            token: "bad token".to_owned(),
            stamp_secs: 200,
        }),
    );

    let anchor = cache
        .read_anchor(&v)
        .unwrap()
        .unwrap_or_else(|| panic!("the anchor must still exist"));
    assert_eq!(anchor.seq, 5, "the floor must be unaffected");
    let hint = anchor
        .hint
        .unwrap_or_else(|| panic!("the PRIOR good hint must survive, not be erased"));
    assert_eq!(
        hint.token, "good",
        "an unpersistable replacement must RETAIN the prior good hint, not erase it"
    );
    assert_eq!(
        hint.stamp_secs, 100,
        "the retained hint must be the OLD one, not a mix with the failed replacement"
    );
}

/// An EMPTY token (the expected shape on an `ETag`-less backend
/// — `granary-store`'s `HintToken(String::new())` fabrication) must
/// not warn; a genuinely MALFORMED non-empty token still does.
#[test]
fn an_empty_token_omits_the_hint_line_without_warning() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("empty-token-vol");

    let counter = WarnCounter::default();
    let subscriber = tracing_subscriber::registry().with(counter.clone());
    tracing::subscriber::with_default(subscriber, || {
        cache.raise_anchor(
            &v,
            Some(9),
            HintUpdate::Replace(PersistedHint {
                seq: 9,
                token: String::new(),
                stamp_secs: 1,
            }),
        );
    });

    assert_eq!(
        counter.0.load(Ordering::SeqCst),
        0,
        "an EMPTY token is an expected backend state (an ETag-less store), not a warning"
    );
    let anchor = cache
        .read_anchor(&v)
        .unwrap()
        .unwrap_or_else(|| panic!("the floor must still write"));
    assert_eq!(anchor.seq, 9);
    assert_eq!(
        anchor.hint, None,
        "an unpersistable (empty) token must still omit the hint line"
    );

    // Contrast: a genuinely MALFORMED non-empty token still warns.
    let counter2 = WarnCounter::default();
    let subscriber2 = tracing_subscriber::registry().with(counter2.clone());
    tracing::subscriber::with_default(subscriber2, || {
        cache.raise_anchor(
            &v,
            Some(10),
            HintUpdate::Replace(PersistedHint {
                seq: 10,
                token: "has space".to_owned(),
                stamp_secs: 2,
            }),
        );
    });
    assert_eq!(
        counter2.0.load(Ordering::SeqCst),
        1,
        "a genuinely malformed non-empty token must still warn"
    );
}

/// The anchor floor write is EXEMPT from the free-space
/// watermark — a full-LRU steady state (the ORDINARY case, not an
/// edge case) must never silently disable rollback protection. Contrasted against
/// an ordinary object insert, which the SAME watermark still
/// refuses.
#[test]
fn the_anchor_floor_rises_even_under_the_free_space_watermark() {
    struct NoFreeSpace;
    impl FreeSpace for NoFreeSpace {
        fn free_space(&self) -> io::Result<FreeSpaceInfo> {
            Ok(FreeSpaceInfo {
                free_bytes: 0,
                capacity_bytes: 1_000_000_000,
            })
        }
    }

    let dir = ScratchDir::new();
    let mut cache =
        Cache::open_with_free_space(&dir.0, 1_000_000, &origin(), Box::new(NoFreeSpace))
            .unwrap_or_else(|e| panic!("{e}"));
    let v = vol("watermark-floor-vol");

    cache.raise_anchor(&v, Some(7), HintUpdate::Unchanged);
    assert_eq!(
        cache.read_anchor(&v).unwrap().map(|a| a.seq),
        Some(7),
        "the anchor floor must rise even when the free-space watermark refuses every \
         other write"
    );

    // Contrast: an ordinary object insert IS still refused by the
    // same watermark — the exemption is anchor-specific, not global.
    let (id, bytes) = id_of(210);
    cache.insert(&id, &bytes);
    assert_eq!(
        cache.get(&id),
        None,
        "an object insert must still be refused by the watermark"
    );
}

/// The anchor render/parse round-trip property, as a seeded deterministic
/// sweep (`granary_core::rng`'s own precedent — a seed and a `below`
/// draw, not the `proptest` crate this workspace has not adopted in
/// this crate) over arbitrary VALID `HeadAnchor`/`PersistedHint`
/// values: `render_anchor_bytes` then `parse_anchor_bytes` must
/// recover the identical value, and re-rendering that must reproduce
/// the identical bytes. The inverse direction from
/// `crate::fuzz_probe::anchor_decode_probe`'s canonical-form check
/// (decode-then-encode, over arbitrary bytes); this is
/// encode-then-decode, over arbitrary VALID values.
#[test]
fn a_seeded_sweep_of_valid_anchors_round_trips_through_render_and_parse() {
    use granary_core::rng::{Rng as _, SeededRng};

    fn random_non_reserved_seq(rng: &mut SeededRng) -> u64 {
        loop {
            // `below` excludes its bound, so `u64::MAX` never comes
            // out of it on its own — only the `0` half of the
            // reserved class needs the retry loop.
            let candidate = rng.below(u64::MAX);
            if !is_reserved_seq(candidate) {
                return candidate;
            }
        }
    }

    fn random_token(rng: &mut SeededRng) -> String {
        let alphabet: Vec<u8> = (ANCHOR_TOKEN_MIN_BYTE..=ANCHOR_TOKEN_MAX_BYTE).collect();
        let max_len_minus_one = u64::try_from(ANCHOR_TOKEN_MAX_LEN - 1).unwrap_or(0);
        let len = usize::try_from(1 + rng.below(max_len_minus_one)).unwrap_or(1);
        let alphabet_len = u64::try_from(alphabet.len()).unwrap_or(1);
        (0..len)
            .map(|_| {
                let idx = usize::try_from(rng.below(alphabet_len)).unwrap_or(0);
                char::from(*alphabet.get(idx).unwrap_or(&ANCHOR_TOKEN_MIN_BYTE))
            })
            .collect()
    }

    // `i64::MAX` fits `u64` exactly (never a truncating cast); the
    // `unwrap_or` branch is unreachable, kept only to avoid an `as`.
    let stamp_ceiling = u64::try_from(i64::MAX).unwrap_or(u64::MAX);

    let mut rng = SeededRng::new(0xA17C_0812);
    for _ in 0..2000 {
        let seq = random_non_reserved_seq(&mut rng);
        let hint = if rng.below(2) == 0 {
            None
        } else {
            Some(PersistedHint {
                seq: random_non_reserved_seq(&mut rng),
                token: random_token(&mut rng),
                stamp_secs: i64::try_from(rng.below(stamp_ceiling)).unwrap_or(0),
            })
        };

        let bytes = render_anchor_bytes(seq, hint.as_ref());
        let decoded = parse_anchor_bytes(&bytes)
            .unwrap_or_else(|| panic!("a value this writer produced must parse back: {seq}"));
        assert_eq!(decoded.seq, seq);
        assert_eq!(decoded.hint, hint);
        let re = render_anchor_bytes(decoded.seq, decoded.hint.as_ref());
        assert_eq!(re, bytes, "render -> parse -> render must be stable");
    }
}

// --------------------------------------------------- mount anchor

/// The mount anchor lives at `anchors/<volume>.mount`. If some
/// volume `V` could be literally named `"<name>.mount"`, its SHARED
/// anchor `anchors/V` would sit at the exact path this crate uses
/// for the MOUNT anchor of the volume named `"<name>"`. Pinned here
/// as a test, not just asserted in a comment: [`VolumeName`]'s
/// DNS-1123 grammar (`[a-z0-9-]` only, `root.rs`'s
/// `volume_name_is_a_dns_1123_label` already covers the general
/// `BadByte` case) has no `.` byte to give a volume name, so this
/// collision is impossible today — this test is what stops a LATER
/// widening of that grammar (e.g. a hierarchical volume name) from
/// silently reopening it.
#[test]
fn a_volume_name_can_never_collide_with_the_mount_anchor_suffix() {
    assert!(
        matches!(
            VolumeName::new("some-volume.mount".to_owned()),
            Err(granary_core::root::VolumeNameError::BadByte { byte: b'.' })
        ),
        "a volume literally named \"<name>.mount\" must be impossible, or the mount \
         anchor's naming scheme can collide with a shared anchor"
    );
}

/// Root eviction refuses a SYMLINKED volume directory.
///
/// `unlink` does not follow its final component, but it follows every
/// intermediate one — the "a NOFOLLOW guard covers one component, not
/// the path" shape this repo already paid for on `UMOUNT_NOFOLLOW`. With
/// `roots/<volume>` planted as a symlink, eviction would delete a file
/// outside the cache entirely. `put_root_bytes` has refused this since
/// it was written; the eviction path is new and needed the same guard.
#[test]
fn root_eviction_refuses_a_symlinked_volume_directory() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    // The filename is built the SAME way production builds it. A
    // hand-typed literal of the wrong width makes the unlink a no-op and
    // the test passes whether the guard exists or not — which is exactly
    // what the mutation probe caught on the first attempt.
    let victim = outside.0.join(granary_core::rootstore::format_hint_body(7));
    std::fs::write(&victim, b"a file that belongs to someone else")
        .unwrap_or_else(|e| panic!("{e}"));

    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("evict-vol");
    // Plant the symlink where the volume's root directory would be.
    let roots_dir = dir.0.join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap_or_else(|e| panic!("{e}"));
    let planted = roots_dir.join("evict-vol");
    if planted.exists() {
        std::fs::remove_dir_all(&planted).unwrap_or_else(|e| panic!("{e}"));
    }
    std::os::unix::fs::symlink(&outside.0, &planted).unwrap_or_else(|e| panic!("{e}"));

    cache.evict_root_bytes(&v, 7);

    assert!(
        victim.exists(),
        "eviction followed a symlinked volume directory and deleted a file outside the cache"
    );
}

/// The no-write-when-unchanged skip, made OBSERVABLE. Bytes on disk
/// cannot tell "skipped" from "wrote the identical bytes again", which
/// is exactly why `anchor_writes` exists for the shared anchor; the
/// mount anchor has its own skip and needed its own counter.
#[test]
fn raising_the_mount_anchor_to_an_unchanged_seq_skips_the_write() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("m-skip-vol");

    cache
        .raise_mount_anchor(&v, 9)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cache.mount_anchor_write_count(), 1);

    // Same seq: nothing to do.
    cache
        .raise_mount_anchor(&v, 9)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        cache.mount_anchor_write_count(),
        1,
        "an unchanged seq must SKIP the rename, not rewrite identical bytes"
    );

    // Lower seq: the max is unchanged, so also nothing to do.
    cache
        .raise_mount_anchor(&v, 4)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cache.mount_anchor_write_count(), 1);

    // Higher seq: a real write.
    cache
        .raise_mount_anchor(&v, 11)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cache.mount_anchor_write_count(), 2);
    assert_eq!(cache.read_mount_anchor(&v).unwrap(), Some(11));
}

/// A floor that cannot be written REPORTS, and a reset that cannot
/// happen REPORTS. Both are security-bearing rather than best-effort:
/// the first silently disarms the only rollback defence these modes
/// have, and the second tells an operator a floor is gone when it is
/// not. Built by planting a DIRECTORY where each file belongs.
#[test]
fn a_mount_anchor_write_and_reset_that_cannot_happen_are_reported() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("m-fail-vol");
    let planted = dir.0.join("anchors").join("m-fail-vol.mount");
    std::fs::create_dir_all(&planted).unwrap_or_else(|e| panic!("{e}"));

    let err = cache
        .raise_mount_anchor(&v, 5)
        .expect_err("a floor that cannot be persisted must be reported");
    assert!(
        err.contains("mount-private floor"),
        "the error must name what could not be stored: {err}"
    );

    let err = cache
        .reset_mount_anchor(&v)
        .expect_err("a reset that cannot happen must be reported");
    assert!(
        err.contains("cannot remove"),
        "the error must name the failed action: {err}"
    );
}

/// The DEGRADED refusal of `reset_mount_anchor` is reached the
/// same way three shipped `mount::tests` rows reach degraded mode — a
/// second `Cache::open` on a directory whose writer lock is already held
/// in THIS process. Stable at full suite concurrency (three full runs);
/// the refusal must name `read-only-degraded`, never accept the reset.
#[test]
fn resetting_the_mount_anchor_in_degraded_mode_is_refused_not_silent() {
    let dir = ScratchDir::new();
    let v = vol("m-degraded-vol");
    let _holder = open(&dir.0, 1_000_000);
    let mut degraded = open(&dir.0, 1_000_000);
    assert!(
        degraded.is_read_only_degraded(),
        "the second open must be read-only-degraded, or this test proves nothing"
    );
    let err = degraded
        .reset_mount_anchor(&v)
        .expect_err("a degraded cache cannot clear a floor and must say so");
    assert!(
        err.contains("read-only-degraded"),
        "the refusal must name the condition: {err}"
    );
}

/// An absent-class candidate must not REPLACE a live
/// floor. `parse_anchor_seq` refuses a reserved seq on READ, so
/// persisting one leaves a file that is present and invalid — the
/// rollback defence silently gone. Pins `raise_mount_anchor`'s
/// `is_reserved_seq` refusal, which nothing else did.
///
/// **The `0` half above constrains nothing on its own.** `v`'s floor
/// is pre-seeded at 5, so `existing.map_or(seq, |e| e.max(seq))` is
/// `max(5, 0) == 5` and the `existing == Some(new_seq)` no-op skip
/// returns before the branch the guard protects is ever reached —
/// `if seq == u64::MAX` (never checking 0 at all) passes this loop
/// identically. `v2` below has NO pre-seeded floor, so
/// `raise_mount_anchor(&v2, 0)` reaches that branch for real. This
/// asserts on the FILE — present-and-invalid (the narrowed guard)
/// vs. genuinely absent (the real one) — because that is the actual
/// HARM: `parse_anchor_seq` refuses a reserved seq on READ, so a
/// persisted 0 leaves the rollback defence present and invalid
/// rather than merely unraised. Running the narrowed-guard mutation
/// also moves `mount_anchor_write_count` because it reaches
/// `fetch_add`, so the counter is not the only discriminator. Do NOT
/// read that movement as licence to replace the file-existence
/// assertion with a counter check: the replacement would stop naming
/// the actual harm.
/// The file assertion is therefore load-bearing.
#[test]
fn an_absent_class_candidate_never_replaces_a_live_mount_floor() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("m-reserved-vol");
    cache
        .raise_mount_anchor(&v, 5)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cache.read_mount_anchor(&v).unwrap(), Some(5));
    for candidate in [0_u64, u64::MAX] {
        cache
            .raise_mount_anchor(&v, candidate)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            cache.read_mount_anchor(&v).unwrap(),
            Some(5),
            "candidate {candidate} is absent-class and must not disturb the live floor"
        );
    }

    // A SECOND volume, no pre-seeded floor: the `0` half's real
    // hazard. `existing` starts `None`, so a narrowed guard that only
    // checks `u64::MAX` would let `new_seq = existing.map_or(0, ...) == 0`
    // through to the write, leaving `anchors/<v2>.mount` PRESENT and
    // INVALID (`read_mount_anchor` still answers `Ok(None)`, because
    // `parse_anchor_seq` refuses a reserved seq on read too — a
    // present-but-invalid file is worse than an absent one: it
    // looks like a floor was persisted when it was not).
    let v2 = vol("m-reserved-vol-fresh");
    assert_eq!(
        cache.read_mount_anchor(&v2).unwrap(),
        None,
        "fixture precondition: v2 must start with no floor at all"
    );
    cache
        .raise_mount_anchor(&v2, 0)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        cache.read_mount_anchor(&v2).unwrap(),
        None,
        "seq 0 on a volume with no existing floor must still be refused"
    );
    let v2_path = mount_anchor_path(&dir.0, &v2);
    assert!(
        !v2_path.exists(),
        "seq 0 must never even create anchors/<volume>.mount — {} exists",
        v2_path.display()
    );
}

/// `--reset-floor` on an ABSENT floor is success, not an error: absent
/// is the goal state. The control for the test above, which would
/// otherwise pass against an implementation that reports every reset.
#[test]
fn resetting_an_absent_mount_anchor_is_success() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("m-absent-vol");
    cache
        .reset_mount_anchor(&v)
        .unwrap_or_else(|e| panic!("absent is the goal state, not a failure: {e}"));
    assert_eq!(cache.read_mount_anchor(&v).unwrap(), None);
}

#[test]
fn mount_anchor_round_trips_and_keeps_the_monotonic_max() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("anchor-round-trip-vol");

    assert_eq!(
        cache.read_mount_anchor(&v).unwrap(),
        None,
        "no mount anchor exists before the first raise"
    );

    cache
        .raise_mount_anchor(&v, 7)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cache.read_mount_anchor(&v).unwrap(), Some(7));

    cache
        .raise_mount_anchor(&v, 3)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        cache.read_mount_anchor(&v).unwrap(),
        Some(7),
        "a lower candidate must never lower the mount-private floor (monotonic max)"
    );

    cache
        .raise_mount_anchor(&v, 12)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        cache.read_mount_anchor(&v).unwrap(),
        Some(12),
        "a higher candidate must still raise it"
    );
}

/// R3/R6's whole point: the mount-private floor and the shared
/// `gran cat` floor are two independent write sites. Raising either
/// one must never move the other, in either direction.
#[test]
fn the_mount_anchor_and_the_shared_anchor_are_independent() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let v = vol("anchor-independence-vol");

    cache
        .raise_mount_anchor(&v, 9)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cache.read_mount_anchor(&v).unwrap(), Some(9));
    assert_eq!(
        cache.read_anchor(&v).unwrap(),
        None,
        "raising the mount-private floor must not create or move the shared anchor"
    );

    cache.raise_anchor(&v, Some(20), HintUpdate::Unchanged);
    assert_eq!(cache.read_anchor(&v).unwrap().map(|a| a.seq), Some(20));
    assert_eq!(
        cache.read_mount_anchor(&v).unwrap(),
        Some(9),
        "raising the shared floor must not move the mount-private one, even to a strictly \
         higher seq"
    );
}

/// The mount anchor is a floor and NEVER a hint. A file carrying
/// a `hint` line — a shape this module's OWN renderer can
/// produce for the SHARED anchor — is a grammar deviation for
/// the mount anchor's own narrower grammar and must be refused
/// WHOLE, never accepted with the hint silently dropped.
#[test]
fn a_mount_anchor_file_carrying_a_hint_is_refused_whole() {
    let dir = ScratchDir::new();
    let cache = open(&dir.0, 1_000_000);
    let v = vol("anchor-with-hint-vol");
    let path = mount_anchor_path(&dir.0, &v);

    let bytes = render_anchor_bytes(
        9,
        Some(&PersistedHint {
            seq: 9,
            token: "etag".to_owned(),
            stamp_secs: 100,
        }),
    );
    fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        cache.read_mount_anchor(&v).unwrap(),
        None,
        "a mount anchor carrying a hint line must be refused whole, never accepted with \
         the hint silently ignored"
    );
}

/// The mount anchor reuses the shared anchor's strict grammar
/// wholesale (no second parser). Every malformed shape enumerated by
/// `parse_anchor_bytes` must
/// degrade this file to absent too.
#[test]
fn a_mount_anchor_rejects_every_malformed_shape_the_shared_parser_does() {
    let dir = ScratchDir::new();
    let cache = open(&dir.0, 1_000_000);
    let v = vol("anchor-malformed-vol");
    let path = mount_anchor_path(&dir.0, &v);

    let long_seq = format!("0{}7", "0".repeat(ANCHOR_SEQ_WIDTH));
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("short (fewer than 20 digits)", b"seq 7\n".to_vec()),
        (
            "long (more than 20 digits)",
            format!("seq {long_seq}\n").into_bytes(),
        ),
        ("wrong prefix", b"anchor 00000000000000000007\n".to_vec()),
        (
            "trailing bytes after the line",
            b"seq 00000000000000000007\nx".to_vec(),
        ),
        ("no trailing newline", b"seq 00000000000000000007".to_vec()),
        (
            "non-digit in the seq field",
            b"seq 0000000000000000000x\n".to_vec(),
        ),
        (
            "reserved seq zero (absent-class)",
            format!("seq {}\n", "0".repeat(ANCHOR_SEQ_WIDTH)).into_bytes(),
        ),
        (
            "reserved seq u64::MAX (absent-class)",
            format!("seq {}\n", u64::MAX).into_bytes(),
        ),
        ("non-UTF-8 bytes", b"seq 0000000000000000000\xff\n".to_vec()),
    ];

    for (label, bytes) in cases {
        fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            cache.read_mount_anchor(&v).unwrap(),
            None,
            "malformed shape must degrade the whole mount anchor file to absent: {label}"
        );
    }
}

/// The size bound: an over-cap file must read as absent — and it
/// must do so BECAUSE of the size check specifically, not merely as
/// an accident of the strict parse also failing (this format's own
/// legal shapes never exceed ~600 bytes, so any over-cap file also
/// fails the strict grammar regardless — the size check is what
/// stops the read itself from ever growing unbounded on
/// attacker-writable disk, which a bare `None` return cannot show on
/// its own). Asserted by capturing the SPECIFIC warning message
/// `read_anchor_bytes_bounded` emits for the size case, distinct
/// from the generic "failed strict parse" one.
#[test]
fn an_oversized_mount_anchor_is_refused_by_the_size_bound_specifically() {
    #[derive(Clone, Default)]
    struct MessageCapture(Arc<std::sync::Mutex<Vec<String>>>);

    struct MessageVisitor<'a>(&'a mut Option<String>);
    impl tracing::field::Visit for MessageVisitor<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                *self.0 = Some(format!("{value:?}"));
            }
        }
    }
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for MessageCapture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut msg = None;
                event.record(&mut MessageVisitor(&mut msg));
                if let Some(m) = msg {
                    self.0.lock().unwrap_or_else(|e| panic!("{e}")).push(m);
                }
            }
        }
    }
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = ScratchDir::new();
    let cache = open(&dir.0, 1_000_000);
    let v = vol("anchor-oversized-vol");
    let path = mount_anchor_path(&dir.0, &v);

    let cap = usize::try_from(ANCHOR_FILE_MAX_BYTES).unwrap_or(usize::MAX);
    let oversized = vec![b'0'; cap + 1];
    fs::write(&path, &oversized).unwrap_or_else(|e| panic!("{e}"));

    let capture = MessageCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let result =
        tracing::subscriber::with_default(subscriber, || cache.read_mount_anchor(&v).unwrap());

    assert_eq!(
        result, None,
        "an over-cap mount anchor file must read as absent"
    );
    let messages = capture.0.lock().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        messages
            .iter()
            .any(|m| m.contains("exceeds the size bound")),
        "the size bound specifically (not an incidental parse failure) must be what \
         refuses an over-cap file; messages seen: {messages:?}"
    );
}

/// A degraded process never writes an anchor of either kind (matches
/// `insert`'s own pattern) — same `Mode::Writer`/`Mode::ReadOnlyDegraded`
/// mechanism [`Cache::raise_anchor`] already uses, reused rather than
/// re-derived.
#[test]
fn raise_mount_anchor_is_a_no_op_in_read_only_degraded_mode() {
    let dir = ScratchDir::new();
    // Held for the whole test (dropped last, declared first) so the
    // second opener below stays degraded throughout.
    let writer = open(&dir.0, 1_000_000);
    let v = vol("anchor-degraded-vol");

    let mut degraded = open_with(&dir.0, 1_000_000, &origin()).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        degraded.is_read_only_degraded(),
        "control: the second opener must be degraded"
    );

    degraded
        .raise_mount_anchor(&v, 5)
        .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(
        degraded.read_mount_anchor(&v).unwrap(),
        None,
        "a degraded process must never write a mount anchor"
    );
    assert_eq!(
        writer.read_mount_anchor(&v).unwrap(),
        None,
        "the writer sees no mount anchor either, proving the degraded call truly wrote \
         nothing rather than writing somewhere the degraded handle itself cannot see"
    );
}

// ---------------------------------------------------- open_for_verify

#[test]
fn open_for_verify_loads_a_trusted_index_when_the_lock_is_free() {
    let dir = ScratchDir::new();
    let (id1, b1) = id_of(60);
    let mut cache = open(&dir.0, 1_000_000);
    cache.insert(&id1, &b1);
    cache.close().unwrap_or_else(|e| panic!("{e}"));

    let vc = open_for_verify_path(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    let VerifyCache::WithIndex { index, .. } = vc else {
        panic!("expected index mode when the lock is free");
    };
    let VerifyIndex::Trusted(index) = index else {
        panic!("a healthy cache's index must be TRUSTED, not reported as damaged: {index:?}");
    };
    assert!(index.entries.iter().any(|(id, _)| *id == id1));
}

#[test]
fn open_for_verify_is_report_only_when_the_lock_is_held() {
    let dir = ScratchDir::new();
    let holder = open(&dir.0, 1_000_000); // keep the writer lock held

    let vc = open_for_verify_path(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        matches!(vc, VerifyCache::ReportOnly),
        "a held lock must yield report-only, never a block or a mutation"
    );
    drop(holder);
}

#[test]
fn open_for_verify_creates_nothing_on_a_bare_directory() {
    let dir = ScratchDir::new(); // exists, but no marker/lock/etc.
    let err = open_for_verify_path(&dir.0)
        .expect_err("a bare directory with no cache marker must be refused");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );
    assert!(
        !dir.0.join("lock").exists(),
        "open_for_verify must create nothing"
    );
    assert!(
        !dir.0.join("index").exists(),
        "open_for_verify must create nothing"
    );
}

/// The spec-named negative: a FOREIGN tuple must be
/// refused through THIS entry point specifically, not merely
/// through `open`.
#[test]
fn a_foreign_tuple_is_refused_through_open_for_verify() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish a real cache + marker

    let marker_path = dir.0.join(MARKER_NAME);
    let contents = fs::read_to_string(&marker_path).unwrap_or_else(|e| panic!("{e}"));
    let tampered = contents.replacen("chunker ", "chunker FOREIGN-", 1);
    assert_ne!(
        contents, tampered,
        "the test must actually change the tuple"
    );
    fs::write(&marker_path, tampered).unwrap_or_else(|e| panic!("{e}"));

    let err = open_for_verify_path(&dir.0)
        .expect_err("a foreign chunker tuple must be refused through open_for_verify");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );
}

/// `open_for_verify`'s whole point on the origin line: its VALUE is
/// never compared — only its presence and shape. A marker whose
/// origin differs from anything (there is no `CacheOrigin` argument
/// to differ FROM) must still open cleanly.
#[test]
fn open_for_verify_ignores_the_origin_value() {
    let dir = ScratchDir::new();
    let odd_origin = CacheOrigin {
        endpoint_url: "https://totally-different.invalid/".to_owned(),
        pin_set_digest: [0x99; 32],
        root_key_id: Some([0x77; 32]),
    };
    drop(open_with(&dir.0, 1_000_000, &odd_origin).unwrap_or_else(|e| panic!("{e}")));

    let vc = open_for_verify_path(&dir.0)
        .unwrap_or_else(|e| panic!("an unusual-but-well-formed origin must still open: {e}"));
    assert!(matches!(vc, VerifyCache::WithIndex { .. }));
}

#[test]
fn open_for_verify_refuses_a_missing_origin_line() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));
    let marker_path = dir.0.join(MARKER_NAME);
    let contents = fs::read_to_string(&marker_path).unwrap_or_else(|e| panic!("{e}"));
    let tuple_only: String = contents.lines().take(3).collect::<Vec<_>>().join("\n") + "\n";
    fs::write(&marker_path, tuple_only).unwrap_or_else(|e| panic!("{e}"));

    let err =
        open_for_verify_path(&dir.0).expect_err("a marker with no origin line must be refused");
    assert!(
        matches!(err, CacheError::Incompatible { .. }),
        "got {err:?}"
    );
}

#[test]
fn open_for_verify_refuses_a_symlinked_lock() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));
    let outside = ScratchDir::new();
    let outside_file = outside.0.join("do-not-touch");
    let lock_path = dir.0.join("lock");
    fs::remove_file(&lock_path).unwrap_or_else(|e| panic!("{e}"));
    plant_file_symlink(&lock_path, &outside_file, b"must survive");

    let err =
        open_for_verify_path(&dir.0).expect_err("a symlinked lock must be refused (O_NOFOLLOW)");
    assert!(matches!(err, CacheError::Io { .. }), "got {err:?}");
    assert_eq!(
        fs::read(&outside_file).unwrap_or_else(|e| panic!("{e}")),
        b"must survive"
    );
}

/// `open_for_verify`'s own symlinked-`objects/` guard — checked
/// before `lock` is even opened, so the refusal happens whether or
/// not anyone would otherwise win the lock.
#[test]
fn open_for_verify_refuses_a_symlinked_objects_dir() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));
    fs::remove_dir_all(dir.0.join("objects")).unwrap_or_else(|e| panic!("{e}"));
    let elsewhere = ScratchDir::new();
    std::os::unix::fs::symlink(&elsewhere.0, dir.0.join("objects"))
        .unwrap_or_else(|e| panic!("{e}"));

    let err =
        open_for_verify_path(&dir.0).expect_err("a symlinked objects/ must be refused, not walked");
    assert!(matches!(err, CacheError::Io { .. }), "got {err:?}");
}

/// The `index/` half of the same guard.
#[test]
fn open_for_verify_refuses_a_symlinked_index_dir() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));
    let elsewhere = ScratchDir::new();
    symlink_index_directory(&dir.0, &elsewhere.0);

    let err = open_for_verify_path(&dir.0)
        .expect_err("a symlinked index/ must be refused, not read or written through");
    assert!(matches!(err, CacheError::Io { .. }), "got {err:?}");
}

/// `txn/` is refused on the same terms as `objects/` and `index/`,
/// and this row exists to keep the guard TOTAL over the structural
/// directories rather than over the ones an exploit was written for
/// first. `atomic_write` stages the reconciled snapshot here, so a
/// symlinked `txn/` puts a verify-authored temp file inside the
/// linked-to directory even though the rename destination is
/// separately guarded.
#[test]
fn open_for_verify_refuses_a_symlinked_txn_dir() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));
    fs::remove_dir_all(dir.0.join("txn")).unwrap_or_else(|e| panic!("{e}"));
    let elsewhere = ScratchDir::new();
    let victim = elsewhere.0.join("keep-me");
    fs::write(&victim, b"untouched").unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&elsewhere.0, dir.0.join("txn")).unwrap_or_else(|e| panic!("{e}"));

    let err = open_for_verify_path(&dir.0)
        .expect_err("a symlinked txn/ must be refused, not staged through");
    assert!(matches!(err, CacheError::Io { .. }), "got {err:?}");
    assert!(
        victim.exists(),
        "the refusal must happen before anything is staged in the linked-to directory"
    );
}

const fn assert_send<T: Send>() {}
const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

#[test]
fn a_cache_can_live_in_a_fuse_filesystem() {
    // `fuser::Filesystem` is `Send + Sync + 'static`. The mount holds the
    // cache behind one mutex, so `Cache: Send` is the load-bearing half;
    // `Mutex<Cache>` supplies `Sync`.
    assert_send::<Cache>();
    assert_send_sync_static::<std::sync::Mutex<Cache>>();
}

#[test]
fn a_cache_error_reports_the_class_its_own_variant_names() {
    let io = CacheError::Io {
        context: String::new(),
        source: io::Error::from(io::ErrorKind::PermissionDenied),
    };
    let incompatible = CacheError::Incompatible {
        detail: String::new(),
    };
    assert_eq!(
        io.failure_class(),
        crate::FailureClass::Io,
        "cache error class: io"
    );
    assert_eq!(
        incompatible.failure_class(),
        crate::FailureClass::Refused,
        "cache error class: incompatible"
    );
}

#[test]
fn bundle_projection_uses_writer_counters_or_degraded_tag_without_io() {
    use granary_core::support::BundleCache;
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 17);
    let Mode::Writer(writer) = &mut cache.mode else {
        panic!("writer fixture unavailable");
    };
    writer.total_bytes = 19;
    writer.journal_len = 23;
    writer.live.insert(GrainId::of(b"first-object"), (1, 3));
    writer.live.insert(GrainId::of(b"second-object"), (2, 5));
    cache.root = PathBuf::from("not-an-existing-cache-root");
    assert!(
        cache.bundle_projection()
            == BundleCache::Writer {
                quota_bytes: 17,
                total_bytes: 19,
                live_objects: 2,
                journal_bytes: 23
            },
        "support cache projection lost or inferred counters"
    );
    cache.mode = Mode::ReadOnlyDegraded;
    assert!(
        cache.bundle_projection() == BundleCache::ReadOnlyDegraded,
        "degraded cache invented writer counters"
    );
}

/// The verify open anchored the way `gran verify` anchors it.
fn open_for_verify_path(root: &Path) -> Result<VerifyCache, CacheError> {
    let anchored = crate::fsguard::at::anchor(root, true).unwrap_or_else(|e| panic!("{e}"));
    Cache::open_for_verify(&anchored, root)
}

impl Cache {
    /// Count just this object's pre-open hooks. A third read also trips the
    /// test if an extra deferral occurs before the second completed hit.
    pub(crate) fn count_walk_reads(&self, id: &GrainId) -> impl FnOnce() -> u64 + use<> {
        let path = object_path(&self.root, id);
        let count = Arc::new(AtomicU64::new(0));
        let mut hooks = PATH_READ_POST_STAT_HOOKS
            .lock()
            .unwrap_or_else(|e| panic!("{e}"));
        for _ in 0..3 {
            let seen = count.clone();
            hooks.push(PathReadPostStatHook {
                path: path.clone(),
                action: Box::new(move || {
                    seen.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }),
            });
        }
        move || {
            PATH_READ_POST_STAT_HOOKS
                .lock()
                .unwrap_or_else(|e| panic!("{e}"))
                .retain(|hook| hook.path != path);
            count.load(Ordering::Relaxed)
        }
    }
}
