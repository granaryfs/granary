// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Harvest: list opened directories in raw-byte name order, record link
//! targets without following links inside the tree, chunk and hash files, build the
//! manifest content tree, write grains + manifest objects
//! into the local store. Deterministic: same tree bytes → same root.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::time::UNIX_EPOCH;

use granary_core::hash::{GrainId, GrainIdHasher, HashAlgorithm};
use granary_core::manifest::{
    self, DirEntry, EntryKind, FileGrains, GrainRef, Name, SymlinkTarget, tree,
};
use granary_core::retained_submission::SourceDirectoryIdentity;
use granary_core::thresh;

use crate::fsguard::{self, at};
use crate::store::{Store, StoreError};

#[derive(Debug, Default, Clone, Copy)]
pub struct HarvestStats {
    pub dirs: u64,
    pub files: u64,
    pub symlinks: u64,
    pub grains_total: u64,
    pub grains_novel: u64,
    pub bytes_total: u64,
    pub bytes_novel: u64,
    pub nodes_total: u64,
    pub nodes_novel: u64,
}

/// Stable Unix identity captured from an already-open regular-file
/// descriptor. A path can gain another name (hard link, rename, or a
/// namespace alias), but every name that reaches the same file still
/// resolves to this `(st_dev, st_ino)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    dev: u64,
    ino: u64,
}

impl FileIdentity {
    /// Capture identity from the held descriptor, never from a path that
    /// could be replaced between the check and the later harvest.
    ///
    /// # Errors
    /// Whatever the descriptor's `fstat` reports.
    pub fn from_file(file: &fs::File) -> std::io::Result<Self> {
        Ok(Self::from_metadata(&file.metadata()?))
    }

    /// Copies the device and inode from one metadata observation.
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }

    fn matches(self, metadata: &fs::Metadata) -> bool {
        metadata.dev() == self.dev && metadata.ino() == self.ino
    }
}

#[derive(Debug)]
pub enum HarvestError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Store(StoreError),
    /// Reject at write: a bad name in the SOURCE tree fails the
    /// harvest loudly (includes `.gran*` — documented behaviour).
    BadName {
        path: PathBuf,
        why: String,
    },
    BadSymlink {
        path: PathBuf,
        why: String,
    },
    /// fifo/socket/device/unknown — v1 harvests reject special files.
    SpecialFile {
        path: PathBuf,
    },
    /// The source changed while it was read. `path` is an entry that differs
    /// between two looks at it or is gone, or the source itself if the walk
    /// that checks the whole tree saw another tree than the one that read it.
    ChangedDuringHarvest {
        path: PathBuf,
    },
    /// A file with more than `u32::MAX` grains is not representable in
    /// manifest v1 (checked, never truncated).
    TooManyGrains {
        path: PathBuf,
    },
    /// v1 harvests one filesystem: a child directory on a different
    /// device is rejected, not crossed (restic --one-file-system
    /// precedent; mount-crossing identity is ambiguous — readdir sees
    /// the covered dir, lstat the mounted root).
    MountBoundary {
        path: PathBuf,
    },
    Build(manifest::EncodeNodeError),
    /// The root `source` argument itself is not a directory — a stable
    /// condition (a symlink-to-dir or a plain-file path; macOS `/tmp` and
    /// many user paths are themselves symlinks), not a race, which is
    /// `ChangedDuringHarvest`.
    NotADirectory {
        path: PathBuf,
    },
    /// A caller-protected private key file reached the
    /// source under another path name. Refuse the whole harvest before
    /// reading it; silently omitting a named source entry would publish a
    /// tree different from the operator's input.
    RefusedFileIdentity {
        path: PathBuf,
    },
}

impl std::fmt::Display for HarvestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Store(e) => write!(f, "store: {e}"),
            // BadName and BadSymlink share one rendering — the `why`
            // text already names the rule (match_same_arms).
            Self::BadName { path, why } | Self::BadSymlink { path, why } => {
                write!(f, "{}: {why}", path.display())
            }
            Self::SpecialFile { path } => {
                write!(
                    f,
                    "{}: special file (fifo/socket/device) — not harvestable in v1",
                    path.display()
                )
            }
            Self::ChangedDuringHarvest { path } => {
                let mut shown = String::new();
                crate::local_report::escaped_path(&mut shown, path);
                write!(
                    f,
                    "{shown}: changed while it was read; run the same command again when no program writes there, or use a snapshot of the source"
                )
            }
            Self::TooManyGrains { path } => {
                write!(
                    f,
                    "{}: file exceeds u32::MAX grains — not representable in manifest v1",
                    path.display()
                )
            }
            Self::MountBoundary { path } => {
                write!(
                    f,
                    "{}: mount boundary — v1 harvests one filesystem at a time",
                    path.display()
                )
            }
            Self::Build(e) => write!(f, "manifest build: {e}"),
            Self::NotADirectory { path } => {
                write!(
                    f,
                    "{}: source is not a directory (symlinks are never followed — pass the resolved path)",
                    path.display()
                )
            }
            Self::RefusedFileIdentity { path } => {
                write!(
                    f,
                    "{}: source file is protected private key material; refusing harvest",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for HarvestError {}

impl From<StoreError> for HarvestError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<manifest::EncodeNodeError> for HarvestError {
    fn from(e: manifest::EncodeNodeError) -> Self {
        Self::Build(e)
    }
}

/// Harvest `source` into `store`; returns (root id, stats).
///
/// # Errors
/// Any [`HarvestError`]. The source tree's own shape produces most of
/// them — [`HarvestError::NotADirectory`] for a `source` that is not one,
/// [`HarvestError::BadName`] for names that are empty, exceed 255 bytes,
/// contain NUL or `/`, equal `.` or `..`, or start with `.gran`;
/// [`HarvestError::BadSymlink`] for targets that are empty, exceed
/// 4096 bytes, or contain NUL; [`HarvestError::SpecialFile`] for a
/// fifo/socket/device,
/// [`HarvestError::MountBoundary`] for a child on another filesystem, and
/// [`HarvestError::ChangedDuringHarvest`] when a check finds that the tree
/// changed underneath the walk. [`HarvestError::Store`] and
/// [`HarvestError::Io`] carry the local store's and the filesystem's own
/// failures. Objects already written when one of these fires STAY in the
/// store: it is content-addressed, so a partial harvest is a prefix of a
/// complete one, never a corruption of it.
pub fn harvest(source: &Path, store: &Store) -> Result<(GrainId, HarvestStats), HarvestError> {
    harvest_excluding_files(source, store, &[])
}

/// Harvest while refusing any regular file whose opened descriptor has
/// `refused`'s identity. This is the publish-side entry point: the CLI
/// captures the private seed's identity from the descriptor used to load
/// it, then supplies it here so a later hard link cannot evade path-name
/// nesting checks.
///
/// # Errors
/// The same errors as [`harvest`], plus
/// [`HarvestError::RefusedFileIdentity`] when the protected file is found.
#[doc(hidden)]
pub fn harvest_excluding_file(
    source: &Path,
    store: &Store,
    refused: FileIdentity,
) -> Result<(GrainId, HarvestStats), HarvestError> {
    harvest_excluding_files(source, store, &[refused])
}

/// Harvest while refusing every descriptor identity in `refused`.
/// Duplicate identities are harmless; a match refuses the whole harvest before reading.
///
/// # Errors
/// The errors from [`harvest`], including [`HarvestError::RefusedFileIdentity`].
pub fn harvest_excluding_files(
    source: &Path,
    store: &Store,
    refused: &[FileIdentity],
) -> Result<(GrainId, HarvestStats), HarvestError> {
    harvest_source_directory(source, store, refused).map(|tree| (tree.manifest, tree.stats))
}

/// A captured tree and optional identity of the directory it was read from.
#[derive(Debug, Clone, Copy)]
pub struct HarvestedSource {
    /// Root of the captured manifest.
    pub manifest: GrainId,
    /// Work performed while harvesting.
    pub stats: HarvestStats,
    /// Evidence from the descriptor that anchored the source listing.
    pub directory: Option<SourceDirectoryIdentity>,
}

/// Harvests the source once and captures directory identity when available.
///
/// # Errors
/// The same errors as [`harvest_excluding_files`].
pub fn harvest_source_directory(
    source: &Path,
    store: &Store,
    refused: &[FileIdentity],
) -> Result<HarvestedSource, HarvestError> {
    let mut stats = HarvestStats::default();
    let (manifest, directory) = harvest_tree(source, store, &mut stats, refused)?;
    stats.dirs += 1;
    Ok(HarvestedSource {
        manifest,
        stats,
        directory,
    })
}

/// Combines the open descriptor's device and inode with its creation time.
fn source_directory_identity(
    metadata: &fs::Metadata,
    created_ns: Option<i128>,
) -> Option<SourceDirectoryIdentity> {
    let FileIdentity { dev, ino } = FileIdentity::from_metadata(metadata);
    let created_ns = created_ns?;
    // Zero and negative values can stand for an unavailable creation time.
    (created_ns > 0).then_some(SourceDirectoryIdentity {
        dev,
        ino,
        created_ns,
    })
}

/// Reads birth time from the open directory even on Linux musl.
#[cfg(target_os = "linux")]
fn source_creation_time_ns(directory: &fs::File, _: &fs::Metadata) -> Option<i128> {
    use rustix::fs::{AtFlags, StatxFlags, statx};
    let probe = statx(directory, "", AtFlags::EMPTY_PATH, StatxFlags::BTIME).ok()?;
    let time = probe.stx_btime;
    (probe.stx_mask & StatxFlags::BTIME.bits() != 0)
        .then_some(i128::from(time.tv_sec) * 1_000_000_000 + i128::from(time.tv_nsec))
}

/// Reads birth time from the open directory's metadata.
#[cfg(target_os = "macos")]
fn source_creation_time_ns(_: &fs::File, metadata: &fs::Metadata) -> Option<i128> {
    match metadata.created().ok()?.duration_since(UNIX_EPOCH) {
        Ok(since) => i128::try_from(since.as_nanos()).ok(),
        Err(before) => i128::try_from(before.duration().as_nanos())
            .ok()?
            .checked_neg(),
    }
}

/// One directory in flight on the nesting worklist: its entry slots in
/// canonical name order, plus the cursor parked on the subdirectory
/// currently being descended into.
struct DirFrame {
    /// This directory's own device, which every child is checked
    /// against for the mount boundary.
    dev: u64,
    slots: Vec<Slot>,
    cursor: usize,
}

struct Slot {
    name: Name,
    kind: SlotKind,
}

enum SlotKind {
    /// Fully classified — a file, a symlink, or a finished subdirectory.
    Ready(EntryKind),
    /// A subdirectory the worklist has not descended into yet. `ino` is
    /// this entry's inode in THIS directory's readdir listing, carried
    /// so the descent can run the same identity tripwire the recursive
    /// walk ran at the same point.
    Sub { path: PathBuf, ino: u64 },
}

impl DirFrame {
    /// The next subdirectory to descend into, leaving the cursor parked
    /// on its slot so [`DirFrame::fill`] knows where the child id goes.
    fn next_sub(&mut self) -> Option<(PathBuf, u64, u64)> {
        loop {
            match self.slots.get(self.cursor) {
                Some(Slot {
                    kind: SlotKind::Sub { path, ino },
                    ..
                }) => return Some((path.clone(), self.dev, *ino)),
                Some(_) => self.cursor = self.cursor.saturating_add(1),
                None => return None,
            }
        }
    }

    /// Land a finished child's id in the parked slot and step past it.
    fn fill(&mut self, child: GrainId) {
        if let Some(slot) = self.slots.get_mut(self.cursor) {
            slot.kind = SlotKind::Ready(EntryKind::Dir { child });
        }
        self.cursor = self.cursor.saturating_add(1);
    }
}

/// Harvest the whole tree under `source`, deepest directories first.
///
/// Directory NESTING is an explicit WORKLIST, not native-stack
/// recursion. How deep a source tree can go is the platform's
/// `PATH_MAX` divided by the entry-name length — about 510 levels on
/// macOS's 1024 with one-byte names, about four times that on Linux's
/// 4096 — and a recursive walk answered the deep end of that range
/// with a stack overflow, which is SIGABRT and not a `HarvestError`.
/// The same shape `granary_core::manifest::validate_dir_tree` carries
/// for the same trees, on the reading side.
///
/// `frame` is always a live directory and `stack` holds only its
/// ancestors, so no arm of the loop can observe an empty worklist.
///
/// This walk lists a folder once, so an entry that moves from a folder not
/// yet listed into one already listed is in neither. A second walk of the
/// metadata therefore compares the whole tree with what this walk saw. The
/// times of each folder are part of it, so a move that changes them is seen
/// even if it is undone and repeated during the second walk. A change that
/// leaves the same metadata stays unseen, such as a write of the same length
/// within one clock tick of the file system.
fn harvest_tree(
    source: &Path,
    store: &Store,
    stats: &mut HarvestStats,
    refused: &[FileIdentity],
) -> Result<(GrainId, Option<SourceDirectoryIdentity>), HarvestError> {
    let mut seen = GrainIdHasher::new(HashAlgorithm::Blake3);
    let listing = list_dir(source, None, &mut seen)?;
    let created_ns = source_creation_time_ns(&listing.directory, &listing.metadata);
    let directory = source_directory_identity(&listing.metadata, created_ns);
    let mut frame = harvest_listing(listing, store, stats, refused, &mut seen)?;
    let mut stack: Vec<DirFrame> = Vec::new();
    let root = loop {
        if let Some((path, dev, ino)) = frame.next_sub() {
            stack.push(frame);
            let listing = list_dir(&path, Some((dev, ino)), &mut seen)?;
            frame = harvest_listing(listing, store, stats, refused, &mut seen)?;
            continue;
        }
        let id = close_dir(frame, store, stats)?;
        match stack.pop() {
            Some(mut parent) => {
                parent.fill(id);
                frame = parent;
            }
            None => break id,
        }
    };
    let seen = seen.finalize();
    let changed = match fingerprint_tree(source) {
        Ok(now) if now == seen => return Ok((root, directory)),
        Ok(_) => source.to_owned(),
        // What the first walk read is gone.
        Err(HarvestError::Io { path, source })
            if matches!(
                source.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            path
        }
        Err(HarvestError::NotADirectory { path }) => path,
        Err(error) => return Err(error),
    };
    Err(HarvestError::ChangedDuringHarvest { path: changed })
}

/// The fingerprint of the tree under `source` from its metadata alone, in
/// the order of [`harvest_tree`]: the entries of a directory, then its
/// subdirectories depth first. `pending` holds only directories beside the
/// current path.
fn fingerprint_tree(source: &Path) -> Result<GrainId, HarvestError> {
    let mut seen = GrainIdHasher::new(HashAlgorithm::Blake3);
    let mut pending: Vec<(PathBuf, Option<(u64, u64)>)> = vec![(source.to_owned(), None)];
    while let Some((dir, expected)) = pending.pop() {
        let listing = list_dir(&dir, expected, &mut seen)?;
        let mut subs = Vec::new();
        for ListedEntry {
            path, kind, ino, ..
        } in listing.entries
        {
            if kind == at::EntryKind::Directory {
                subs.push((path, Some((listing.metadata.dev(), ino))));
                continue;
            }
            let metadata =
                fs::symlink_metadata(&path).map_err(|source| HarvestError::Io { path, source })?;
            add_entry(&mut seen, &metadata);
        }
        pending.extend(subs.into_iter().rev());
    }
    Ok(seen.finalize())
}

/// Add the state of one entry to a tree fingerprint.
fn add_entry(seen: &mut GrainIdHasher, metadata: &fs::Metadata) {
    for value in entry_state(metadata) {
        seen.update(&value.to_le_bytes());
    }
}

/// What must stay equal between two looks at an entry: its identity, length,
/// mode (which holds the type and the execute bits), modification time and
/// status-change time. The last one also moves when a program puts an old
/// modification time back. Both times of a folder move when an entry is
/// added, removed or renamed in it.
fn entry_state(metadata: &fs::Metadata) -> [i128; 8] {
    [
        metadata.dev().into(),
        metadata.ino().into(),
        metadata.len().into(),
        metadata.mode().into(),
        metadata.mtime().into(),
        metadata.mtime_nsec().into(),
        metadata.ctime().into(),
        metadata.ctime_nsec().into(),
    ]
}

/// Build and store one directory's manifest nodes, once every slot is
/// classified. Returns its root id — the id the parent's `Dir` entry
/// names.
fn close_dir(
    frame: DirFrame,
    store: &Store,
    stats: &mut HarvestStats,
) -> Result<GrainId, HarvestError> {
    let mut entries: Vec<DirEntry> = Vec::with_capacity(frame.slots.len());
    for slot in frame.slots {
        match slot.kind {
            SlotKind::Ready(kind) => entries.push(DirEntry {
                name: slot.name,
                kind,
            }),
            // Unreachable: a frame is closed only once `next_sub` has
            // walked past every slot, and the driver fills each `Sub`
            // as it passes. Reported LOUDLY rather than papered over
            // with a placeholder id — a manifest is consensus bytes,
            // and a silently wrong one is worse than a failed harvest.
            SlotKind::Sub { path, .. } => {
                return Err(HarvestError::ChangedDuringHarvest { path });
            }
        }
    }
    let built = tree::build_dir(&entries)?;
    for (id, bytes) in &built.nodes {
        stats.nodes_total += 1;
        if store.put(id, bytes)? {
            stats.nodes_novel += 1;
        }
    }
    Ok(built.root)
}

/// One directory as a walk lists it.
struct Listing {
    directory: fs::File,
    metadata: fs::Metadata,
    /// In raw-byte name order.
    entries: Vec<ListedEntry>,
}

struct ListedEntry {
    name: Vec<u8>,
    path: PathBuf,
    kind: at::EntryKind,
    ino: u64,
}

/// Checks the source type before harvest. A final symlink is refused when
/// the path names the link itself. A trailing slash can resolve its target.
///
/// # Errors
/// [`HarvestError::NotADirectory`], or [`HarvestError::Io`] when the source
/// cannot be examined.
pub fn check_source_directory(source: &Path) -> Result<(), HarvestError> {
    source_metadata(source).map(|_| ())
}

/// Reads source metadata without following a final symlink named by the path.
fn source_metadata(source: &Path) -> Result<fs::Metadata, HarvestError> {
    let path = || source.to_owned();
    let metadata = fs::symlink_metadata(source).map_err(|source| HarvestError::Io {
        path: path(),
        source,
    })?;
    if metadata.file_type().is_dir() {
        Ok(metadata)
    } else {
        Err(HarvestError::NotADirectory { path: path() })
    }
}

/// List `dir` in raw-byte name order and add its state and its entries'
/// names and inodes, and which ones are directories, to `seen`.
///
/// `expected`: the parent's device and the inode this directory had in the
/// parent's readdir — identity is re-checked before reading so a dir
/// swapped for a symlink between classification and descent is caught
/// (`ChangedDuringHarvest`), not followed. The root call passes None
/// (the user-given path is trusted as given). List via the open directory
/// and bracket the listing with path checks for the two-pass fingerprint.
fn list_dir(
    dir: &Path,
    expected: Option<(u64, u64)>,
    seen: &mut GrainIdHasher,
) -> Result<Listing, HarvestError> {
    let io = |source| HarvestError::Io {
        path: dir.to_owned(),
        source,
    };
    let pre = if expected.is_none() {
        source_metadata(dir)?
    } else {
        fs::symlink_metadata(dir).map_err(io)?
    };
    if !pre.file_type().is_dir() {
        // Only a CHILD gets here: its type moved between this dir's readdir
        // listing and its own descent, which IS a race.
        return Err(HarvestError::ChangedDuringHarvest {
            path: dir.to_owned(),
        });
    }
    if let Some((dev, ino)) = expected {
        if pre.dev() != dev {
            return Err(HarvestError::MountBoundary {
                path: dir.to_owned(),
            });
        }
        if pre.ino() != ino {
            return Err(HarvestError::ChangedDuringHarvest {
                path: dir.to_owned(),
            });
        }
    }
    let directory = fsguard::open_directory(dir).map_err(io)?;
    let metadata = directory.metadata().map_err(io)?;
    if entry_state(&metadata) != entry_state(&pre) {
        return Err(HarvestError::ChangedDuringHarvest {
            path: dir.to_owned(),
        });
    }
    let mut entries = Vec::new();
    for entry in at::entries_with_inodes(&directory).map_err(io)? {
        let (name, kind, ino) = entry.map_err(io)?;
        entries.push(ListedEntry {
            path: dir.join(&name),
            name: name.into_vec(),
            kind,
            ino,
        });
    }
    let post = fs::symlink_metadata(dir).map_err(io)?;
    if entry_state(&post) != entry_state(&pre) {
        return Err(HarvestError::ChangedDuringHarvest {
            path: dir.to_owned(),
        });
    }
    // Raw memcmp; unstable is fine — names in one dir are unique.
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    add_entry(seen, &pre);
    seen.update(&(entries.len() as u64).to_le_bytes());
    for entry in &entries {
        seen.update(&(entry.name.len() as u64).to_le_bytes());
        seen.update(&entry.name);
        seen.update(&[u8::from(entry.kind == at::EntryKind::Directory)]);
        seen.update(&entry.ino.to_le_bytes());
    }
    Ok(Listing {
        directory,
        metadata,
        entries,
    })
}

/// Reads a pinned directory's files and symlinks into the store, leaving
/// its subdirectories to the caller's worklist.
fn harvest_listing(
    listing: Listing,
    store: &Store,
    stats: &mut HarvestStats,
    refused: &[FileIdentity],
    seen: &mut GrainIdHasher,
) -> Result<DirFrame, HarvestError> {
    let mut slots: Vec<Slot> = Vec::with_capacity(listing.entries.len());
    for ListedEntry {
        name,
        path,
        kind,
        ino,
    } in listing.entries
    {
        let name = Name::new(name).map_err(|e| HarvestError::BadName {
            path: path.clone(),
            why: e.to_string(),
        })?;
        if kind == at::EntryKind::Directory {
            stats.dirs += 1;
            // The descent is the caller's WORKLIST, not this stack:
            // nesting is the one dimension of a source tree with no
            // bound of its own, and recursing here put it on the
            // native stack. Everything else about this entry is
            // classified now, in name order.
            slots.push(Slot {
                name,
                kind: SlotKind::Sub { path, ino },
            });
            continue;
        }
        let leaf = OsStr::from_bytes(name.as_bytes());
        let (kind, metadata) = match kind {
            at::EntryKind::Symlink => {
                stats.symlinks += 1;
                harvest_symlink(&listing.directory, leaf, &path, ino)?
            }
            at::EntryKind::Regular => {
                stats.files += 1;
                harvest_file(&listing.directory, leaf, &path, ino, store, stats, refused)?
            }
            _ => return Err(HarvestError::SpecialFile { path }),
        };
        add_entry(seen, &metadata);
        slots.push(Slot {
            name,
            kind: SlotKind::Ready(kind),
        });
    }
    Ok(DirFrame {
        dev: listing.metadata.dev(),
        slots,
        cursor: 0,
    })
}

/// Reads and checks a symlink from the pinned directory.
fn harvest_symlink(
    directory: &fs::File,
    leaf: &OsStr,
    path: &Path,
    ino: u64,
) -> Result<(EntryKind, fs::Metadata), HarvestError> {
    let io = |source| HarvestError::Io {
        path: path.to_owned(),
        source,
    };
    let pre = fs::symlink_metadata(path).map_err(io)?;
    if !pre.file_type().is_symlink() || pre.ino() != ino {
        return Err(HarvestError::ChangedDuringHarvest {
            path: path.to_owned(),
        });
    }
    let target = at::read_link(directory, leaf).map_err(io)?;
    let post = fs::symlink_metadata(path).map_err(io)?;
    if entry_state(&post) != entry_state(&pre) {
        return Err(HarvestError::ChangedDuringHarvest {
            path: path.to_owned(),
        });
    }
    let target = SymlinkTarget::new(target.into_vec()).map_err(|e| HarvestError::BadSymlink {
        path: path.to_owned(),
        why: e.to_string(),
    })?;
    Ok((EntryKind::Symlink { target }, post))
}

/// Reads one file from the pinned directory and checks its open handle
/// against the listing and the metadata used for the tree fingerprint.
fn harvest_file(
    directory: &fs::File,
    leaf: &OsStr,
    path: &Path,
    ino: u64,
    store: &Store,
    stats: &mut HarvestStats,
    refused: &[FileIdentity],
) -> Result<(EntryKind, fs::Metadata), HarvestError> {
    let io = |source| HarvestError::Io {
        path: path.to_owned(),
        source,
    };
    let pre = fs::symlink_metadata(path).map_err(io)?;
    if pre.ino() != ino {
        return Err(HarvestError::ChangedDuringHarvest {
            path: path.to_owned(),
        });
    }
    let exec = pre.permissions().mode() & 0o111 != 0; // any exec bit (git's actual rule)
    let file = at::regular_read(directory, leaf, path).map_err(io)?;
    // Identity check on the OPEN handle (fstat) vs the pre-read lstat:
    // an entry swapped for a symlink between classification and open
    // has a different (dev, ino) on the handle — immune to the ABA
    // restore-the-path race a post-open path stat would miss.
    let opened = file.metadata().map_err(io)?;
    if !opened.file_type().is_file() || opened.dev() != pre.dev() || opened.ino() != pre.ino() {
        return Err(HarvestError::ChangedDuringHarvest {
            path: path.to_owned(),
        });
    }
    if refused.iter().any(|identity| identity.matches(&opened)) {
        return Err(HarvestError::RefusedFileIdentity {
            path: path.to_owned(),
        });
    }
    let mut refs: Vec<GrainRef> = Vec::new();
    let mut size: u64 = 0;
    for grain in thresh::grains_streaming(&file) {
        let g = grain.map_err(|e| HarvestError::Io {
            path: path.to_owned(),
            source: std::io::Error::other(e.to_string()),
        })?;
        let id = GrainId::of(&g.data);
        stats.grains_total += 1;
        size += g.data.len() as u64;
        stats.bytes_total += g.data.len() as u64;
        if store.put(&id, &g.data)? {
            stats.grains_novel += 1;
            stats.bytes_novel += g.data.len() as u64;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "grain length <= thresh::MAX_GRAIN (2 MiB), far inside u32"
        )]
        refs.push(GrainRef {
            id,
            unpacked_len: g.data.len() as u32,
        });
    }
    // Post-read coherence on the SAME handle (fstat, not a path stat).
    // Residual, documented: a same-length in-place write that leaves both
    // times equal, within one clock tick of the filesystem, can pass
    // (quiescent-tree contract — loud detection where cheap).
    let post = file.metadata().map_err(io)?;
    if entry_state(&post) != entry_state(&pre) {
        return Err(HarvestError::ChangedDuringHarvest {
            path: path.to_owned(),
        });
    }
    let grains = if refs.len() <= manifest::FILE_INLINE_MAX_REFS as usize {
        FileGrains::Inline(refs)
    } else {
        let built = tree::build_grain_list(&refs)?;
        for (id, bytes) in &built.nodes {
            stats.nodes_total += 1;
            if store.put(id, bytes)? {
                stats.nodes_novel += 1;
            }
        }
        let grain_count = u32::try_from(refs.len()).map_err(|_| HarvestError::TooManyGrains {
            path: path.to_owned(),
        })?;
        FileGrains::Spill {
            grain_count,
            root: built.root,
        }
    };
    Ok((EntryKind::File { exec, size, grains }, post))
}

#[cfg(test)]
mod tests;
