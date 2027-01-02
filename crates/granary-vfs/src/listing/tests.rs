// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::listing` — the `dir_and_parent`
//! directory-descent primitive that `readdir`/`readdirplus`/`opendir`
//! share, and the place at which an open directory goes on.
//!
//! Out-of-line: `granary-vfs`'s non-test artifact has
//! workspace consumers (`granary-client`, `granary-fuse`),
//! so the module's own tests move out of the parent file
//! while it keeps its path and declares `#[cfg(test)] mod
//! tests;` — the sibling-directory form.

use super::{FolderListing, dir_and_parent};
use crate::{
    Attr, Entry, GrainSlice, InodeTable, NodeKind, ReaderError, Snapshot, Version, VersionId,
};
use granary_core::hash::GrainId;
use granary_core::manifest::{DirEntry, EntryKind, FileGrains, Name, TreeStats, build_dir};
use granary_core::sheaf::Timestamp;
use std::collections::BTreeMap;
use std::sync::Mutex;

// Shared with `granary-fuse::listing`'s own test module — COPIED, not
// moved: the twenty tests that stay there need these too.
fn file(name: &[u8]) -> DirEntry {
    DirEntry {
        name: Name::new(name.to_vec()).expect("fixture name is valid"),
        kind: EntryKind::File {
            exec: false,
            size: 0,
            grains: FileGrains::Inline(Vec::new()),
        },
    }
}

fn dir(name: &[u8], child: GrainId) -> DirEntry {
    DirEntry {
        name: Name::new(name.to_vec()).expect("fixture name is valid"),
        kind: EntryKind::Dir { child },
    }
}

// The one place that calls `Snapshot::new` with this fixture's six
// arguments — `snapshot` and the multi-level tests below all go
// through this, rather than each rebuilding the identical call
// inline.
fn snapshot_from_nodes(nodes: BTreeMap<GrainId, Vec<u8>>, root: GrainId) -> Snapshot {
    Snapshot::new(
        nodes,
        root,
        Timestamp { secs: 1, nanos: 2 },
        TreeStats::default(),
        crate::AttrPolicy { uid: 3, gid: 4 },
        crate::ServeLimits::UNBOUNDED,
    )
    .expect("fixture snapshot indexes")
}

fn snapshot(entries: &[DirEntry]) -> (Snapshot, GrainId) {
    let built = build_dir(entries).expect("fixture directory builds");
    let root = built.root;
    let nodes = built.nodes.into_iter().collect::<BTreeMap<_, _>>();
    let snapshot = snapshot_from_nodes(nodes, root);
    (snapshot, root)
}

#[test]
fn dir_and_parent_of_the_root_is_the_root_twice() {
    let (snapshot, root) = snapshot(&[file(b"f")]);
    let table = InodeTable::new(VersionId::FIRST.folder(root), 1, 1);
    assert_eq!(
        dir_and_parent(&table, &snapshot, 1),
        Ok((VersionId::FIRST.folder(root), VersionId::FIRST.folder(root))),
        "the root is its own parent"
    );
}

#[test]
fn dir_and_parent_descends_three_levels_of_disjoint_names() {
    // root -> "a" -> "b" -> "c" (a leaf file), every level's own
    // entries are DISJOINT from its ancestors', so listing the wrong
    // (parent's) node is visible rather than accidentally correct.
    let leaf_dir = build_dir(&[file(b"only-in-c")]).expect("leaf dir builds");
    let middle_entries = [dir(b"c", leaf_dir.root)];
    let middle_dir = build_dir(&middle_entries).expect("middle dir builds");
    let top_entries = [dir(b"b", middle_dir.root), file(b"only-in-a")];
    let top_dir = build_dir(&top_entries).expect("top dir builds");
    let root_entries = [dir(b"a", top_dir.root), file(b"only-in-root")];
    let root_tree = build_dir(&root_entries).expect("root builds");
    let mut nodes = leaf_dir.nodes.into_iter().collect::<BTreeMap<_, _>>();
    nodes.extend(middle_dir.nodes);
    nodes.extend(top_dir.nodes);
    nodes.extend(root_tree.nodes);
    let snap = snapshot_from_nodes(nodes, root_tree.root);

    let mut table = InodeTable::new(VersionId::FIRST.folder(root_tree.root), 1, 1);
    let (a_ino, _) = table
        .lookup(
            vec![b"a".to_vec()],
            VersionId::FIRST.folder(root_tree.root),
            NodeKind::Dir,
        )
        .expect("a resolves");
    let (b_ino, _) = table
        .lookup(
            vec![b"a".to_vec(), b"b".to_vec()],
            VersionId::FIRST.folder(top_dir.root),
            NodeKind::Dir,
        )
        .expect("b resolves");

    assert_eq!(
        dir_and_parent(&table, &snap, a_ino),
        Ok((
            VersionId::FIRST.folder(top_dir.root),
            VersionId::FIRST.folder(root_tree.root)
        )),
        "a's own node and root as parent"
    );
    assert_eq!(
        dir_and_parent(&table, &snap, b_ino),
        Ok((
            VersionId::FIRST.folder(middle_dir.root),
            VersionId::FIRST.folder(top_dir.root)
        )),
        "b's own node (not a's!) and a as parent"
    );
}

#[test]
fn dir_and_parent_distinguishes_identical_content_by_path() {
    // Two distinct paths, "x/shared" and "y/shared", point at
    // byte-identical (and therefore GrainId-identical) empty
    // directories. dir_and_parent must still report the correct,
    // DIFFERENT parent for each, even though `dir` is the same value
    // for both.
    let shared = build_dir(&[]).expect("shared child builds");
    let x_entries = [dir(b"shared", shared.root)];
    let x = build_dir(&x_entries).expect("x builds");
    let y_entries = [dir(b"shared", shared.root)];
    let y = build_dir(&y_entries).expect("y builds");
    let root_entries = [dir(b"x", x.root), dir(b"y", y.root)];
    let root_tree = build_dir(&root_entries).expect("root builds");
    let mut nodes = shared.nodes.into_iter().collect::<BTreeMap<_, _>>();
    nodes.extend(x.nodes);
    nodes.extend(y.nodes);
    nodes.extend(root_tree.nodes);
    let snap = snapshot_from_nodes(nodes, root_tree.root);

    let mut table = InodeTable::new(VersionId::FIRST.folder(root_tree.root), 1, 1);
    let (x_shared_ino, _) = table
        .lookup(
            vec![b"x".to_vec(), b"shared".to_vec()],
            VersionId::FIRST.folder(x.root),
            NodeKind::Dir,
        )
        .expect("x/shared resolves");
    let (y_shared_ino, _) = table
        .lookup(
            vec![b"y".to_vec(), b"shared".to_vec()],
            VersionId::FIRST.folder(y.root),
            NodeKind::Dir,
        )
        .expect("y/shared resolves");

    assert_eq!(
        dir_and_parent(&table, &snap, x_shared_ino),
        Ok((
            VersionId::FIRST.folder(shared.root),
            VersionId::FIRST.folder(x.root)
        ))
    );
    assert_eq!(
        dir_and_parent(&table, &snap, y_shared_ino),
        Ok((
            VersionId::FIRST.folder(shared.root),
            VersionId::FIRST.folder(y.root)
        )),
        "identical content must not blur per-path parent identity"
    );
}

#[test]
fn dir_and_parent_refuses_a_path_whose_entry_is_not_actually_a_directory() {
    // A24: the `_ => Err(Inconsistent)` fallback arm (any entry kind
    // other than Dir) collapsed to `_ => Ok((VersionId::FIRST.folder(parent), VersionId::FIRST.folder(parent)))`. This
    // constructs the mismatch directly: the table records `f`'s row as
    // a Dir, but the manifest entry at that path is a File.
    let (snap, root) = snapshot(&[file(b"f")]);
    let mut table = InodeTable::new(VersionId::FIRST.folder(root), 1, 1);
    let (f_ino, _) = table
        .lookup(
            vec![b"f".to_vec()],
            VersionId::FIRST.folder(root),
            NodeKind::Dir,
        )
        .expect("lookup itself does not validate the kind it is told");
    assert_eq!(
        dir_and_parent(&table, &snap, f_ino),
        Err(ReaderError::Inconsistent),
        "A24: a path whose manifest entry is not a directory must be refused, not treated \
         as its own parent"
    );
}

/// A version with one folder, which records where each walk begins.
#[derive(Debug)]
struct OneFolder {
    folder: GrainId,
    entries: Vec<DirEntry>,
    walks: Mutex<Vec<Option<Vec<u8>>>>,
}

impl OneFolder {
    fn new(names: &[&str]) -> Self {
        Self {
            folder: GrainId::of(b"folder"),
            entries: names.iter().map(|name| file(name.as_bytes())).collect(),
            walks: Mutex::default(),
        }
    }

    /// Where the walks since the last call began.
    fn walks(&self) -> Vec<Option<Vec<u8>>> {
        std::mem::take(&mut self.walks.lock().expect("no walk panics"))
    }
}

impl Version for OneFolder {
    fn top_folder(&self) -> GrainId {
        self.folder
    }

    fn lookup(&self, _folder: &GrainId, _name: &[u8]) -> Result<Entry, ReaderError> {
        unreachable!("a listing finds its entries by walking")
    }

    fn entries_from(
        &self,
        folder: &GrainId,
        after: Option<&[u8]>,
        emit: &mut dyn FnMut(DirEntry) -> bool,
    ) -> Result<(), ReaderError> {
        if *folder != self.folder {
            return Err(ReaderError::Inconsistent);
        }
        let mut walks = self.walks.lock().expect("no walk panics");
        walks.push(after.map(<[u8]>::to_vec));
        for entry in &self.entries {
            if after.is_none_or(|after| entry.name.as_bytes() > after) && emit(entry.clone()) {
                break;
            }
        }
        Ok(())
    }

    fn read_plan(
        &self,
        _grains: &FileGrains,
        _declared_size: u64,
        _offset: u64,
        _size: u32,
    ) -> Result<Vec<GrainSlice>, ReaderError> {
        unreachable!("a listing reads no file")
    }

    fn attr_for(&self, _entry: &Entry, _ino: u64, _generation: u64) -> Result<Attr, ReaderError> {
        unreachable!("a listing asks for no attributes")
    }
}

/// Lists from `position` into a reply with room for `room` entries, and
/// answers their names and positions.
fn reply(
    listing: &mut FolderListing,
    version: &dyn Version,
    position: u64,
    room: usize,
) -> Vec<(String, u64)> {
    let top = VersionId::FIRST.folder(version.top_folder());
    let folders = listing.folders(position).unwrap_or((top, top));
    let mut taken = Vec::new();
    listing
        .list(version, folders, position, |entry| {
            if taken.len() == room {
                return true;
            }
            let name = String::from_utf8(entry.name).expect("fixture names are text");
            taken.push((name, entry.next));
            false
        })
        .expect("the folder lists");
    taken
}

/// The same answer with names that are only borrowed.
fn named(taken: &[(String, u64)]) -> Vec<(&str, u64)> {
    taken
        .iter()
        .map(|(name, next)| (name.as_str(), *next))
        .collect()
}

#[test]
fn a_listing_goes_on_after_the_last_name_it_gave_out() {
    let version = OneFolder::new(&["a", "b", "c", "d", "e"]);
    let mut listing = FolderListing::default();

    let first = reply(&mut listing, &version, 0, 4);
    assert_eq!(named(&first), [(".", 1), ("..", 2), ("a", 3), ("b", 4)]);
    // The first walk only makes sure that the folder can be read.
    assert_eq!(version.walks(), [None, None]);

    let second = reply(&mut listing, &version, 4, 2);
    assert_eq!(named(&second), [("c", 5), ("d", 6)]);
    assert_eq!(version.walks(), [Some(b"b".to_vec())]);

    assert_eq!(named(&reply(&mut listing, &version, 6, 9)), [("e", 7)]);
    assert_eq!(version.walks(), [Some(b"d".to_vec())]);

    assert!(reply(&mut listing, &version, 7, 9).is_empty());
    assert_eq!(version.walks(), [Some(b"e".to_vec())]);
}

#[test]
fn a_listing_goes_on_from_any_entry_of_its_last_reply() {
    let version = OneFolder::new(&["a", "b", "c", "d", "e"]);
    let mut listing = FolderListing::default();
    reply(&mut listing, &version, 0, 4);
    reply(&mut listing, &version, 4, 2);
    version.walks();

    // The host dropped the second entry of the reply, then the whole reply.
    assert_eq!(named(&reply(&mut listing, &version, 5, 1)), [("d", 6)]);
    assert_eq!(version.walks(), [Some(b"c".to_vec())]);
    assert_eq!(named(&reply(&mut listing, &version, 5, 1)), [("d", 6)]);
    assert_eq!(version.walks(), [Some(b"c".to_vec())]);
}

#[test]
fn a_listing_answers_a_position_that_its_last_reply_did_not_give_out() {
    let version = OneFolder::new(&["a", "b", "c", "d", "e"]);
    for position in [3, 4, 6] {
        let expected = reply(&mut FolderListing::default(), &version, 0, 9)
            .into_iter()
            .filter(|(_name, next)| *next > position)
            .collect::<Vec<_>>();
        // A handle that listed nothing yet, as after a restart of the host.
        let mut fresh = FolderListing::default();
        assert_eq!(reply(&mut fresh, &version, position, 9), expected);
        // A handle that is somewhere else in the folder.
        let mut elsewhere = FolderListing::default();
        reply(&mut elsewhere, &version, 5, 1);
        assert_eq!(reply(&mut elsewhere, &version, position, 9), expected);
    }
}

#[test]
fn a_listing_past_the_end_is_empty() {
    let version = OneFolder::new(&["a"]);
    for position in [3, 4, 5, u64::MAX] {
        let mut listing = FolderListing::default();
        assert!(reply(&mut listing, &version, position, 9).is_empty());
        // It also goes back to the start.
        assert_eq!(reply(&mut listing, &version, 0, 9).len(), 3);
    }
}

#[test]
fn a_reply_with_room_for_the_dots_alone_goes_on_with_the_first_entry() {
    let version = OneFolder::new(&["a"]);
    let mut listing = FolderListing::default();
    assert_eq!(named(&reply(&mut listing, &version, 0, 1)), [(".", 1)]);
    assert_eq!(named(&reply(&mut listing, &version, 1, 1)), [("..", 2)]);
    assert_eq!(named(&reply(&mut listing, &version, 2, 1)), [("a", 3)]);

    let empty = OneFolder::new(&[]);
    let mut listing = FolderListing::default();
    let taken = reply(&mut listing, &empty, 0, 9);
    assert_eq!(named(&taken), [(".", 1), ("..", 2)]);
    assert!(reply(&mut listing, &empty, 2, 9).is_empty());
}

#[test]
fn a_listing_stays_in_the_version_of_its_first_entry_until_it_starts_again() {
    let top = GrainId::of(b"folder");
    let (old, new) = (VersionId(0).folder(top), VersionId(1).folder(top));
    let version = OneFolder::new(&["a"]);
    let mut listing = FolderListing::default();
    assert_eq!(listing.folders(0), None);
    assert_eq!(listing.folders(3), None, "nothing was listed yet");

    for (position, folder) in [(0, old), (0, new)] {
        listing
            .list(&version, (folder, folder), position, |_| false)
            .expect("the folder lists");
        assert_eq!(listing.folders(3), Some((folder, folder)));
        assert_eq!(listing.folders(0), None, "the start is always the present");
    }
}

#[test]
fn a_folder_that_cannot_be_read_gives_no_entry_at_all() {
    let version = OneFolder::new(&["a"]);
    let missing = VersionId::FIRST.folder(GrainId::of(b"missing"));
    for position in [0, 1, 2, 3] {
        let mut given = 0;
        let listed = FolderListing::default().list(&version, (missing, missing), position, |_| {
            given += 1;
            false
        });
        assert_eq!(listed, Err(ReaderError::Inconsistent), "from {position}");
        assert_eq!(given, 0, "from {position}");
    }
}

#[test]
fn a_listing_of_a_snapshot_equals_its_readdir_from_every_position() {
    let names = (0..600).map(|number| format!("entry-{number:04}"));
    let entries = names.map(|name| file(name.as_bytes())).collect::<Vec<_>>();
    let (snapshot, root) = snapshot(&entries);
    for room in [1, 2, 7, 129, 700] {
        let mut listing = FolderListing::default();
        let mut position = 0;
        loop {
            let taken = reply(&mut listing, &snapshot, position, room);
            let mut expected = Vec::new();
            snapshot
                .readdir(&root, &root, position, |entry| {
                    let name = String::from_utf8(entry.name).expect("fixture names are text");
                    expected.push((name, entry.next));
                    expected.len() == room
                })
                .expect("the folder lists");
            assert_eq!(taken, expected, "from {position} with room for {room}");
            let Some((_name, next)) = taken.last() else {
                break;
            };
            position = *next;
        }
        assert_eq!(position, 602);
    }
}
