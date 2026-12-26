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
/// BLOCKS the harvest thread forever. `fsguard::open_regular_read`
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
        harvest_file(&fifo_path, ino, &store, &mut stats, &[])
    });

    assert!(
        result.is_err(),
        "a FIFO must be refused, never opened as file content"
    );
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
