// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::harvest` — walking a source tree,
//! chunking+hashing files, building the manifest content tree
//! and writing grains + manifest objects into the
//! local store.
//!
//! Out-of-line: `granary-client`'s non-test artifact has other
//! workspace crates depending on it (`granary-sim`,
//! `granary-server`, `granary-cli`) and its own `tests/` directory
//! (`crates/granary-client/tests/`), so the module's own tests move
//! out of the parent file while it keeps its path and declares
//! `#[cfg(test)] mod tests;` — the sibling-directory form.
#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use super::*;
use crate::fsguard::testutil::{remove_file, set_mode, symlink};

struct ScratchDir(PathBuf);
impl ScratchDir {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        #[expect(
            clippy::disallowed_methods,
            reason = "the lint row this licenses bans `std::process::id` as AMBIENT INPUT, because the preimage of a \
            hashed or signed value must take a `WriterIdentity` instead. Here it is a SCRATCH-DIRECTORY NAME \
            and nothing else (`granary-harvest-test-<pid>-<counter>` under the temp dir, created and removed by \
            this fixture), and it is load-bearing for correctness there: the counter beside it is \
            per-process, and every test binary runs in its own process, so without the pid two concurrent \
            runs generate the same name and share one directory. It reaches no hashed or signed value, and \
            nothing under test reads it: the rows here assert what the harvest walk found and what it wrote, \
            against a tree this fixture built, and the scratch NAME is an input to neither"
        )]
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|e| panic!("{e}"))
            .join(format!(
                "granary-harvest-test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        Self(dir)
    }
}
impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A bare `fs::File::open` on the source-tree path — no `O_NONBLOCK` —
/// so a FIFO at that path (a swap between classification and open in
/// production; planted directly here to exercise the open itself)
/// BLOCKS the harvest thread forever. `at::regular_read`
/// closes it, the same class the cache's own structural opens are
/// closed against — and `within_deadline` turns a regression back
/// into this test failing loudly rather than `nextest` hanging at
/// 0% CPU.
#[test]
fn harvest_file_on_a_fifo_refuses_promptly_rather_than_hanging() {
    let store_dir = ScratchDir::new();
    let store = Store::open(&store_dir.0).unwrap_or_else(|e| panic!("{e}"));
    let source_dir = ScratchDir::new();
    let fifo_path = source_dir.0.join("looks-like-a-regular-file");
    crate::fsguard::testutil::mkfifo(&fifo_path);
    let ino = std::fs::symlink_metadata(&fifo_path)
        .unwrap_or_else(|e| panic!("{e}"))
        .ino();

    let result = crate::fsguard::testutil::within_deadline("harvest_file on a FIFO", move || {
        let mut stats = HarvestStats::default();
        let directory = fsguard::open_directory(&source_dir.0).unwrap();
        harvest_file(
            &directory,
            fifo_path.file_name().unwrap(),
            &fifo_path,
            ino,
            &store,
            &mut stats,
            &[],
        )
    });

    assert!(
        result.is_err(),
        "a FIFO must be refused, never opened as file content"
    );
}

/// The descriptor's identity survives writes, chmod and rename of that folder.
#[test]
fn source_identity_follows_the_harvested_directory() {
    let scratch = ScratchDir::new();
    let store = Store::open(&scratch.0.join("store")).unwrap();
    let source = scratch.0.join("source");
    fs::create_dir(&source).unwrap();
    let file = source.join("file");
    fs::write(&file, b"before").unwrap();
    let capture = |source: &Path| harvest_source_directory(source, &store, &[]).unwrap();
    let before = capture(&source);
    let identity = before.directory.unwrap();
    let directory = fsguard::open_directory(&source).unwrap();
    let metadata = directory.metadata().unwrap();
    assert_eq!(identity.dev, metadata.dev());
    assert_eq!(identity.ino, metadata.ino());
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{AtFlags, StatxFlags, statx};
        let stat = statx(&directory, "", AtFlags::EMPTY_PATH, StatxFlags::BTIME).unwrap();
        assert_ne!(stat.stx_mask & StatxFlags::BTIME.bits(), 0);
        let time = stat.stx_btime;
        assert_eq!(
            identity.created_ns,
            i128::from(time.tv_sec) * 1_000_000_000 + i128::from(time.tv_nsec)
        );
    }
    #[cfg(target_os = "macos")]
    assert_eq!(
        u128::try_from(identity.created_ns).unwrap(),
        metadata
            .created()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    );
    fs::write(&file, b"after").unwrap();
    let changed = capture(&source);
    assert_eq!(changed.directory, before.directory);
    assert_ne!(changed.manifest, before.manifest);
    set_mode(&source, 0o700);
    assert_eq!(capture(&source).directory, before.directory);
    let moved = scratch.0.join("moved");
    fs::rename(&source, &moved).unwrap();
    assert_eq!(capture(&moved).directory, before.directory);

    fs::create_dir(&source).unwrap();
    fs::write(&file, b"before").unwrap();
    let replacement = capture(&source);
    assert_ne!(replacement.directory, before.directory);
    assert_eq!(replacement.manifest, before.manifest);
}

/// Recreating a directory removes continuity even if every file is identical.
#[test]
fn recreated_directory_has_no_continuity() {
    let scratch = ScratchDir::new();
    let store = Store::open(&scratch.0.join("store")).unwrap();
    let source = scratch.0.join("source");
    for bytes in [b"same".as_slice(), b"other".as_slice()] {
        fs::create_dir(&source).unwrap();
        let file = source.join("file");
        fs::write(&file, b"same").unwrap();
        let before = harvest_source_directory(&source, &store, &[]).unwrap();
        assert!(before.directory.is_some());
        wait_for_clock_tick(&scratch.0.join("clock"));
        fs::remove_dir_all(&source).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(&file, bytes).unwrap();
        let after = harvest_source_directory(&source, &store, &[]).unwrap();
        assert!(after.directory.unwrap().created_ns > before.directory.unwrap().created_ns);
        assert_eq!(before.manifest == after.manifest, bytes == b"same");
        fs::remove_dir_all(&source).unwrap();
    }
}

/// An unsupported creation timestamp leaves no device-and-inode fallback.
#[test]
fn missing_creation_time_yields_no_source_evidence() {
    let source = ScratchDir::new();
    let directory = fsguard::open_directory(&source.0).unwrap();
    let metadata = directory.metadata().unwrap();
    assert_eq!(source_directory_identity(&metadata, None), None);
    assert_eq!(source_directory_identity(&metadata, Some(0)), None);
    assert_eq!(source_directory_identity(&metadata, Some(-1)), None);
}

/// A harvest records relative, absolute and broken link targets as written.
#[test]
fn links_inside_the_source_are_harvested_as_links() {
    let scratch = ScratchDir::new();
    let store = Store::open(&scratch.0.join("store")).unwrap();
    let source = scratch.0.join("source");
    fs::create_dir(&source).unwrap();
    let file = source.join("file");
    fs::write(&file, b"file contents").unwrap();
    let links = [
        ("absolute", file),
        ("broken", PathBuf::from("missing")),
        ("relative", PathBuf::from("file")),
    ];
    for (name, target) in &links {
        symlink(target, &source.join(name));
    }
    let harvest = harvest_source_directory(&source, &store, &[]).unwrap();
    let (entries, _) =
        tree::validate_dir_btree(&harvest.manifest, &|id| store.get(id).ok()).unwrap();
    assert_eq!(harvest.stats.symlinks, 3);
    for (name, target) in &links {
        let entry = entries
            .iter()
            .find(|entry| entry.name.as_bytes() == name.as_bytes())
            .unwrap();
        assert_eq!(
            entry.kind,
            EntryKind::Symlink {
                target: SymlinkTarget::new(target.as_os_str().as_bytes().to_vec()).unwrap()
            },
        );
    }
}

/// The source accepts a trailing slash while a final link without one is refused.
#[test]
fn source_path_keeps_trailing_slash_and_final_symlink_semantics() {
    let scratch = ScratchDir::new();
    let store = Store::open(&scratch.0.join("store")).unwrap();
    let source = scratch.0.join("source");
    fs::create_dir(&source).unwrap();
    let alias = scratch.0.join("alias");
    symlink(&source, &alias);
    let read = |path: &Path| harvest_source_directory(path, &store, &[]);
    let expected = read(&source).unwrap();
    for path in [source, alias.clone()] {
        let mut path = path.into_os_string();
        path.push("/");
        let captured = read(Path::new(&path)).unwrap();
        assert_eq!(captured.manifest, expected.manifest);
        assert_eq!(captured.directory, expected.directory);
    }
    assert!(matches!(
        read(&alias),
        Err(HarvestError::NotADirectory { .. })
    ));
}

/// A file moved from a folder not yet read into one already read is in
/// neither listing. The walk refuses instead of returning a tree without it.
#[test]
fn a_file_moved_between_folders_during_the_walk_is_refused() {
    /// Every file below the store's folder counts, also an unfinished one.
    fn store_file_count(dir: &Path) -> usize {
        std::fs::read_dir(dir).map_or(0, |entries| {
            entries
                .flatten()
                .map(|entry| {
                    if entry.path().is_dir() {
                        store_file_count(&entry.path())
                    } else {
                        1
                    }
                })
                .sum()
        })
    }
    // The first walk stores what it reads. If it stored `b/lib.so`, or saw the
    // move while it looked at one folder or at that file, the move did not come
    // between the two listings: that run shows nothing.
    let result = (0..20).find_map(|_| {
        let (source, store_dir) = (ScratchDir::new(), ScratchDir::new());
        let store = Store::open(&store_dir.0).unwrap();
        for dir in ["a", "b"] {
            std::fs::create_dir(source.0.join(dir)).unwrap();
        }
        for i in 0..400 {
            std::fs::write(source.0.join(format!("a/f{i:03}")), format!("content {i}")).unwrap();
        }
        std::fs::write(source.0.join("b/lib.so"), b"library").unwrap();
        let before = store_file_count(&store_dir.0);
        std::thread::scope(|scope| {
            let walk = scope.spawn(|| harvest(&source.0, &store));
            // The first stored file shows that `a` is listed.
            while store_file_count(&store_dir.0) == before && !walk.is_finished() {}
            std::fs::rename(source.0.join("b/lib.so"), source.0.join("a/lib.so")).unwrap();
            match walk.join().unwrap() {
                _ if store.has(&GrainId::of(b"library")) => None,
                Err(HarvestError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    None
                }
                Err(HarvestError::ChangedDuringHarvest { path }) if path != source.0 => None,
                result => Some(result),
            }
        })
    });
    let result = result.expect("premise: a move during the walk");
    assert!(
        matches!(result, Err(HarvestError::ChangedDuringHarvest { .. })),
        "{result:?}"
    );
}

/// Waits until the file system gives a later time than it gave the files made
/// so far, and panics if 5,000 looks do not show one. `probe` is a file outside
/// their tree.
#[track_caller]
fn wait_for_clock_tick(probe: &Path) {
    let touch = || {
        std::fs::write(probe, b"probe").unwrap();
        let metadata = std::fs::symlink_metadata(probe).unwrap();
        (metadata.ctime(), metadata.ctime_nsec())
    };
    let first = touch();
    let later = (0..5_000).any(|_| {
        crate::overlay_test_support::block_for_test(std::time::Duration::from_millis(1));
        touch() > first
    });
    assert!(later, "premise: the clock of the file system moves");
}

/// The metadata walk sees each single change, and an unchanged tree harvests
/// to the same root twice.
#[test]
fn each_change_of_a_tree_changes_its_fingerprint() {
    type Change = fn(&Path);
    let changes: [(&str, Change); 10] = [
        ("move into another folder", |root| {
            std::fs::rename(root.join("b/file"), root.join("a/moved")).unwrap();
        }),
        ("new file", |root| {
            std::fs::write(root.join("b/new"), b"new").unwrap();
        }),
        ("deleted file", |root| remove_file(&root.join("b/file"))),
        // The names and the files are the same again; only the folder's times differ.
        ("new file deleted again", |root| {
            std::fs::write(root.join("b/new"), b"new").unwrap();
            remove_file(&root.join("b/new"));
        }),
        ("new empty folder", |root| {
            std::fs::create_dir(root.join("a/empty")).unwrap();
        }),
        ("same length, old modification time", |root| {
            let path = root.join("b/file");
            let old = std::fs::symlink_metadata(&path).unwrap();
            std::fs::write(&path, b"other").unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(old.modified().unwrap()).unwrap();
            let new = std::fs::symlink_metadata(&path).unwrap();
            assert_eq!(
                (new.ino(), new.len(), new.modified().unwrap()),
                (old.ino(), old.len(), old.modified().unwrap()),
                "premise: only the status-change time can differ"
            );
        }),
        ("execute bit", |root| {
            let path = root.join("b/file");
            set_mode(&path, 0o755);
            let new = std::fs::symlink_metadata(&path).unwrap();
            // The change also moves the status-change time, so look at the mode itself.
            assert_eq!(entry_state(&new)[3], i128::from(new.mode()));
        }),
        ("other link target", |root| {
            symlink(Path::new("b"), &root.join("new"));
            std::fs::rename(root.join("new"), root.join("link")).unwrap();
        }),
        ("file replaced by a folder", |root| {
            remove_file(&root.join("b/file"));
            std::fs::create_dir(root.join("b/file")).unwrap();
        }),
        ("folder replaced", |root| {
            std::fs::rename(root.join("a/sub"), root.join("old")).unwrap();
            std::fs::create_dir(root.join("a/sub")).unwrap();
            std::fs::rename(root.join("old/deep"), root.join("a/sub/deep")).unwrap();
            std::fs::remove_dir(root.join("old")).unwrap();
        }),
    ];
    for (what, change) in changes {
        let (source, store_dir) = (ScratchDir::new(), ScratchDir::new());
        let store = Store::open(&store_dir.0).unwrap();
        std::fs::create_dir_all(source.0.join("a/sub")).unwrap();
        std::fs::create_dir(source.0.join("b")).unwrap();
        std::fs::write(source.0.join("a/sub/deep"), b"deep").unwrap();
        std::fs::write(source.0.join("b/file"), b"bytes").unwrap();
        set_mode(&source.0.join("b/file"), 0o644);
        symlink(Path::new("a"), &source.0.join("link"));

        let (root, _) = harvest(&source.0, &store).unwrap();
        assert_eq!(harvest(&source.0, &store).unwrap().0, root, "{what}");
        let before = fingerprint_tree(&source.0).unwrap();
        assert_eq!(fingerprint_tree(&source.0).unwrap(), before, "{what}");
        wait_for_clock_tick(&store_dir.0.join("probe"));
        change(&source.0);
        assert_ne!(fingerprint_tree(&source.0).unwrap(), before, "{what}");
    }
}
