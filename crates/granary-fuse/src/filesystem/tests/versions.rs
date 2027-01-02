// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A mount with two versions. No mount gets a second version yet, so these
//! tests add it, and show that everything keeps to the version it came from.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime};

use fuser::INodeNo;
use granary_core::hash::GrainId;
use granary_core::manifest::{
    DirEntry, EntryKind, FileGrains, GrainRef, Name, TreeStats, build_dir, build_grain_list,
};
use granary_core::sheaf::Timestamp;
use granary_vfs::{
    Attr, AttrPolicy, GrainFetch, GrainUnavailable, HandleKind, InodeTable, NodeKind, Snapshot,
    VersionId,
};

use super::{TestBackend, dir};
use crate::filesystem::GranaryFs;
use crate::filesystem::versions::ServedVersion;
use crate::{
    DirPlusSink, DirSink, FUSE_SERVE_LIMITS, MountBackend, ReadContent, ReadGrain, ReadPass,
    SharedBackend, SinkOutcome,
};

/// The names in both folders of a version, and what its files say.
struct Fixture {
    names: [&'static str; 4],
    text: &'static str,
    secs: u64,
}

const OLD: Fixture = Fixture {
    names: ["a", "b", "c", "d"],
    text: "old",
    secs: 100,
};
const NEW: Fixture = Fixture {
    names: ["a", "b2", "c", "new"],
    text: "the new one",
    secs: 200,
};

/// Its pieces do not fit into the entry of the file, so a read needs the nodes
/// of the file's own version.
const LONG: &str = "c";

impl Fixture {
    fn content(&self, name: &str) -> Vec<u8> {
        let text = format!("{name}: {}", self.text);
        text.repeat(if name == LONG { 40 } else { 1 }).into_bytes()
    }

    /// The pieces of a file: one byte each in a long one, or the whole.
    fn pieces(&self, name: &str) -> Vec<Vec<u8>> {
        let content = self.content(name);
        let size = if name == LONG { 1 } else { content.len() };
        content.chunks(size).map(<[u8]>::to_vec).collect()
    }

    fn time(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(self.secs)
    }

    /// A top folder with the files and with `docs`, which has them too.
    fn snapshot(&self) -> Snapshot {
        let mut nodes = BTreeMap::new();
        let files = self.names.map(|name| {
            let pieces = self.pieces(name);
            let grains = pieces
                .iter()
                .map(|piece| GrainRef {
                    id: GrainId::of(piece),
                    unpacked_len: u32::try_from(piece.len()).expect("fixture length fits"),
                })
                .collect::<Vec<_>>();
            let grains = if name == LONG {
                let list = build_grain_list(&grains).expect("fixture list builds");
                nodes.extend(list.nodes);
                FileGrains::Spill {
                    grain_count: u32::try_from(grains.len()).expect("fixture count fits"),
                    root: list.root,
                }
            } else {
                FileGrains::Inline(grains)
            };
            DirEntry {
                name: Name::new(name.into()).expect("fixture name is valid"),
                kind: EntryKind::File {
                    exec: false,
                    size: u64::try_from(self.content(name).len()).expect("fixture length fits"),
                    grains,
                },
            }
        });
        let docs = build_dir(&files).expect("fixture folder builds");
        let mut entries = files.to_vec();
        entries.push(dir(b"docs", docs.root));
        entries.sort_by(|one, other| one.name.cmp(&other.name));
        let top = build_dir(&entries).expect("fixture folder builds");
        nodes.extend(docs.nodes.into_iter().chain(top.nodes));
        Snapshot::new(
            nodes,
            top.root,
            Timestamp {
                secs: i64::try_from(self.secs).expect("fixture time fits"),
                nanos: 0,
            },
            TreeStats::default(),
            AttrPolicy { uid: 3, gid: 4 },
            FUSE_SERVE_LIMITS,
        )
        .expect("fixture snapshot indexes")
    }

    /// The names of a folder of this version, as a listing gives them.
    fn listed(&self, docs: bool) -> Vec<String> {
        let mut names = self.names.map(str::to_owned).to_vec();
        names.extend(docs.then(|| "docs".to_owned()));
        names.sort();
        [".", ".."]
            .map(str::to_owned)
            .into_iter()
            .chain(names)
            .collect()
    }
}

fn backend() -> TestBackend {
    let mut backend = TestBackend::default();
    backend.grains = [OLD, NEW]
        .iter()
        .flat_map(|version| version.names.map(|name| version.pieces(name)))
        .flatten()
        .map(|piece| (GrainId::of(&piece), piece))
        .collect::<BTreeMap<_, _>>();
    backend
}

/// A mount that began with [`OLD`] and also holds [`NEW`], with the inode of
/// `docs` in each.
fn two_versions() -> (GranaryFs<TestBackend>, [INodeNo; 2]) {
    two_versions_over(backend())
}

/// [`two_versions`], reading through `backend`.
fn two_versions_over<B: MountBackend>(backend: B) -> (GranaryFs<B>, [INodeNo; 2]) {
    let fs = GranaryFs::new(
        OLD.snapshot(),
        backend,
        1,
        crate::MountWritability::ReadOnly,
    )
    .expect("fixture snapshot admits the adapter's limits");
    let old = INodeNo(attr(&fs, INodeNo::ROOT, "docs").0.ino);
    let (new, _generation) = fs
        .with_inner(|inner| {
            let top = inner.versions.add(ServedVersion {
                reader: Arc::new(NEW.snapshot()),
                time: NEW.time(),
            });
            let path = vec![b"versions".to_vec(), b"2".to_vec(), b"docs".to_vec()];
            inner.inodes.lookup(path, top, NodeKind::Dir)
        })
        .expect("the inode is added");
    (fs, [old, INodeNo(new)])
}

/// The attributes and the time of `name` in `folder`.
fn attr<B: MountBackend>(fs: &GranaryFs<B>, folder: INodeNo, name: &str) -> (Attr, SystemTime) {
    let bent = fs
        .lookup_entry(folder, name.as_bytes())
        .expect("the name is in the folder");
    (*bent, bent.host_time())
}

/// Takes `room` entries, and how the listing goes on after them.
struct Reply {
    room: usize,
    names: Vec<String>,
    times: Vec<SystemTime>,
    next: u64,
}

impl Reply {
    fn new(room: usize) -> Self {
        Self {
            room,
            names: Vec::new(),
            times: Vec::new(),
            next: 0,
        }
    }

    fn take(&mut self, name: &[u8], next: u64) -> SinkOutcome {
        if self.names.len() == self.room {
            return SinkOutcome::Full;
        }
        let name = String::from_utf8(name.to_vec()).expect("fixture names are text");
        self.names.push(name);
        self.next = next;
        SinkOutcome::Added
    }
}

impl DirSink for Reply {
    fn offer(&mut self, _ino: u64, _kind: fuser::FileType, name: &[u8], next: u64) -> SinkOutcome {
        self.take(name, next)
    }
}

impl DirPlusSink for Reply {
    fn offer(&mut self, _attr: Attr, _name: &[u8], _next: u64) -> SinkOutcome {
        unreachable!("a mount gives each entry the time of its version")
    }

    fn offer_timed(
        &mut self,
        _attr: Attr,
        time: SystemTime,
        name: &[u8],
        next: u64,
    ) -> SinkOutcome {
        let outcome = self.take(name, next);
        if outcome == SinkOutcome::Added {
            self.times.push(time);
        }
        outcome
    }
}

#[test]
fn a_name_is_found_in_the_version_of_its_folder() {
    let (fs, docs) = two_versions();
    for (folder, version, other) in [(docs[0], OLD, NEW), (docs[1], NEW, OLD)] {
        let shown = fs.getattr_attr(folder).expect("the folder has attributes");
        assert_eq!(
            (shown.kind, shown.host_time()),
            (NodeKind::Dir, version.time())
        );
        for name in version.names {
            let size = u64::try_from(version.content(name).len()).expect("fixture length fits");
            let (found, time) = attr(&fs, folder, name);
            assert_eq!((found.size, time), (size, version.time()), "{name}");
            let again = fs
                .getattr_attr(INodeNo(found.ino))
                .expect("the file has attributes");
            assert_eq!((*again, again.host_time()), (found, time), "{name}");
        }
        for name in other.names {
            let found = fs.lookup_entry(folder, name.as_bytes()).is_ok();
            assert_eq!(found, version.names.contains(&name), "{name}");
        }
    }
    let [old, new] = docs.map(|folder| attr(&fs, folder, "a").0.ino);
    assert_ne!(old, new, "one inode number for two contents");
}

/// The inode of each file in `docs`, and what it says.
fn files<B: MountBackend>(fs: &GranaryFs<B>, docs: [INodeNo; 2]) -> Vec<(INodeNo, Vec<u8>)> {
    let versions = [(docs[0], OLD), (docs[1], NEW)];
    let files = versions.iter().flat_map(|(folder, version)| {
        version.names.map(|name| {
            (
                INodeNo(attr(fs, *folder, name).0.ino),
                version.content(name),
            )
        })
    });
    files.collect()
}

#[test]
fn a_file_is_read_from_its_version_under_the_lock() {
    let (fs, docs) = two_versions();
    for (ino, content) in files(&fs, docs) {
        assert_eq!(fs.read_bytes(ino, 0, 4096), Ok(content));
    }
}

#[test]
fn a_file_is_read_from_its_version_after_the_lock() {
    // This backend hands out its content, so the read releases the lock.
    let (fs, docs) = two_versions_over(SharedBackend::new(backend()));
    for (ino, content) in files(&fs, docs) {
        assert_eq!(fs.read_bytes(ino, 0, 4096), Ok(content));
    }
}

/// Content that is never in a local cache, so only the workers can read it.
#[derive(Debug)]
struct Remote {
    backend: Mutex<TestBackend>,
    downloads: Arc<AtomicUsize>,
}

impl ReadContent for Remote {
    fn fetch_grain(
        &self,
        id: &GrainId,
        size: u32,
        pass: ReadPass,
    ) -> Result<ReadGrain, GrainUnavailable> {
        if pass == ReadPass::Local {
            return Ok(ReadGrain::Miss);
        }
        self.downloads.fetch_add(1, Ordering::SeqCst);
        let mut backend = self.backend.lock().expect("no download panics");
        backend.grain(id, size).map(ReadGrain::Ready)
    }
}

#[test]
fn a_file_is_read_from_its_version_by_the_workers() {
    let (mut fs, docs) = two_versions();
    let downloads = Arc::new(AtomicUsize::new(0));
    let content = Remote {
        backend: Mutex::new(backend()),
        downloads: downloads.clone(),
    };
    let _stop = fs
        .start_read_pool(Box::new(content), Box::new(|| {}))
        .expect("the workers start");
    for (ino, content) in files(&fs, docs) {
        let fh = fs
            .open_flags_handle(ino, fuser::OpenFlags(0))
            .expect("the file opens");
        let (reply, answer) = mpsc::channel();
        let pool = fs.read_pool.as_ref().expect("the workers started");
        fs.dispatch_read(pool, ino, fh, 0, 4096, move |result| {
            let _ = reply.send(result);
        });
        let answer = answer.recv_timeout(Duration::from_secs(10));
        assert_eq!(answer, Ok(Ok(content)));
        assert_ne!(downloads.swap(0, Ordering::SeqCst), 0, "no worker read it");
    }
}

#[test]
fn two_folders_are_listed_side_by_side_from_their_versions() {
    let (fs, docs) = two_versions();
    let handles = docs.map(|folder| fs.opendir_handle(folder).expect("the folder opens"));
    for plus in [false, true] {
        let mut names = [Vec::new(), Vec::new()];
        let mut positions = [0, 0];
        for _ in 0..6 {
            for (at, version) in [OLD, NEW].iter().enumerate() {
                let mut reply = Reply::new(1);
                let (folder, handle, position) = (docs[at], handles[at], positions[at]);
                if plus {
                    fs.directory_entries_plus_handle(folder.0, handle, position, &mut reply)
                } else {
                    fs.directory_entries_handle(folder.0, handle, position, &mut reply)
                }
                .expect("the folder lists");
                assert!(reply.times.iter().all(|time| *time == version.time()));
                assert_eq!(reply.times.len(), usize::from(plus));
                names[at].append(&mut reply.names);
                positions[at] = reply.next;
            }
        }
        assert_eq!(names, [OLD, NEW].map(|version| version.listed(false)));
    }
}

#[test]
fn a_listing_ends_in_the_version_in_which_it_began() {
    for plus in [false, true] {
        let (fs, _docs) = two_versions();
        let handle = fs
            .opendir_handle(INodeNo::ROOT)
            .expect("the top folder opens");
        let list = |position, room| {
            let mut reply = Reply::new(room);
            if plus {
                fs.directory_entries_plus_handle(1, handle, position, &mut reply)
            } else {
                fs.directory_entries_handle(1, handle, position, &mut reply)
            }
            .expect("the folder lists");
            reply
        };
        let mut began = list(0, 4);
        // The top folder now belongs to the later version. This makes a new
        // table, because `InodeTable::lookup` keeps a path that it has in the
        // version where it found it first, so no path can move to another one.
        fs.with_inner(|inner| {
            let top = inner.versions.get(VersionId(1))?.reader.top_folder();
            inner.inodes = InodeTable::new(VersionId(1).folder(top), 1, 1);
            Ok(())
        })
        .expect("the mount is open");

        let mut rest = list(began.next, 9);
        assert!(rest.times.iter().all(|time| *time == OLD.time()));
        began.names.append(&mut rest.names);
        assert_eq!(began.names, OLD.listed(true));

        let again = list(0, 9);
        assert!(again.times.iter().all(|time| *time == NEW.time()));
        assert_eq!(again.names, NEW.listed(true));
    }
}

#[test]
fn a_closed_folder_keeps_no_listing() {
    let (fs, docs) = two_versions();
    for folder in docs {
        let handle = fs.opendir_handle(folder).expect("the folder opens");
        fs.directory_entries_handle(folder.0, handle, 0, &mut Reply::new(2))
            .expect("the folder lists");
        fs.release_handle(handle, HandleKind::Directory)
            .expect("the folder closes");
    }
    let listings = fs.with_inner(|inner| Ok(inner.folder_listings.len()));
    assert_eq!(listings, Ok(0));
}
