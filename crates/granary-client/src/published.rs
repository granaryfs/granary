// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A read-only browser for ONE explicitly chosen published revision:
//! its folders, its file metadata and a bounded preview of a file's
//! first bytes, with no cache, no mount and no other sequence.
//!
//! **What opening checks.** [`PublishedRevision::open`] runs the same two
//! stages the mount runs, and stops where the mount stops:
//! [`crate::resolve::resolve_root`] (the root at exactly the named seq,
//! its signature under a keyed [`RootVerifier`], or integrity only
//! without one), then [`crate::resolve::preamble`] (binmap, sheaf and the
//! WHOLE manifest tree, under the shared metadata budget). It adds the
//! seq-1 sheaf base check, which reads nothing. It does NOT walk
//! ancestry (`check_chain`), as the mount does not: what is displayed is
//! hash-checked against this revision's own root either way, but a
//! revision whose link to the one below it is broken still opens here,
//! where `gran cat` refuses it. Nothing here can say whether this is the
//! latest revision, or whether this root matches one served earlier.
//!
//! **What reading checks.** File bytes are read only through
//! [`granary_vfs::Snapshot::read_at`], over a cache-free grain source that
//! applies the mount's own per-grain contract (hash and exact declared
//! length, through [`crate::mount::fetch_checked_grain`]).
//!
//! **Preview cost is planned before it is paid.** A preview shows at most
//! [`PREVIEW_MAX_BYTES`], but a grain is fetched and checked whole, and
//! the bytes TRANSFERRED for a grain are its binmap `comp_len`, which the
//! format bounds only by `FRAME_COMP_MAX`, independently of the grain's
//! declared length. [`PublishedRevision::plan_preview`] reports the grain
//! count and the summed transfer from resident metadata, making no
//! request, so a caller can ask before an expensive preview.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use granary_core::binmap::ShardEntry;
use granary_core::binstore::BinStore;
use granary_core::hash::GrainId;
use granary_core::manifest::{EntryKind, FileGrains, Name};
use granary_core::root::{Timestamp, VolumeName};
use granary_core::rootstore::{RootStore, is_reserved_seq};
use granary_vfs::{
    AttrPolicy, GrainFetch, GrainUnavailable, ReaderError, ServeLimits, Snapshot, SnapshotError,
};

use crate::fetcher::{FetchState, Fetcher};
use crate::mount::{binmap_want, fetch_checked_grain};
use crate::resolve::{
    MetadataBudget, ResolveError, RootVerifier, check_chain_base, preamble, resolve_root,
};

/// The most bytes a preview shows: the first 64 KiB of a file.
pub const PREVIEW_MAX_BYTES: u32 = 64 * 1024;

/// One published revision, opened and checked, held in memory.
///
/// Owns a current-thread runtime, as [`crate::MountSession`] does, so
/// every method is synchronous. Holds no cache and writes nothing.
pub struct PublishedRevision<R> {
    remote: R,
    runtime: tokio::runtime::Runtime,
    fetch_state: FetchState,
    snapshot: Snapshot,
    entries: BTreeMap<GrainId, ShardEntry>,
    bins: Vec<[u8; 32]>,
    info: RevisionInfo,
}

impl<R> std::fmt::Debug for PublishedRevision<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishedRevision")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

/// What was opened, and how its root was accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionInfo {
    pub volume: VolumeName,
    pub seq: u64,
    /// The id of the root bytes exactly as stored.
    pub root_id: GrainId,
    pub manifest_root: GrainId,
    /// The root's publication timestamp, as the root states it.
    pub published: Timestamp,
    /// `true` when the root's signature was checked against a configured
    /// key; `false` in integrity-only mode, where the root is what SOME
    /// writer published.
    pub signature_checked: bool,
}

/// One folder entry. Names and targets are raw bytes: a caller that
/// prints them must escape them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub name: Vec<u8>,
    pub kind: ListingKind,
}

/// What a folder entry is, from the manifest alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListingKind {
    Dir,
    /// A regular file: its logical size and executable intent.
    File {
        size: u64,
        exec: bool,
    },
    /// A symbolic link and its target, never followed.
    Symlink {
        target: Vec<u8>,
    },
}

/// One page of a folder listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingPage {
    pub entries: Vec<Listing>,
    /// The cursor to pass to [`PublishedRevision::list`] for the next
    /// page, or `None` when this page reached the end of the folder.
    pub next: Option<u64>,
}

/// What a preview would cost, from resident metadata alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreviewPlan {
    /// The file's logical size, as the manifest declares it.
    pub file_size: u64,
    /// The bytes the preview would show: `min(file_size, PREVIEW_MAX_BYTES)`.
    pub shown_bytes: u64,
    /// The grains the preview would fetch, one range request each. Like
    /// every fetch in this crate, a request that fails transiently is
    /// retried (at most four attempts in all), so this is the count of
    /// grains, not a bound on attempts.
    pub grains: usize,
    /// The bytes those requests would transfer: the sum of each planned
    /// grain's binmap `comp_len`.
    pub transfer_bytes: u64,
}

/// A file's first bytes. `bytes.len() < file_size` means the preview is
/// a prefix; any text or binary judgement describes the prefix only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub bytes: Vec<u8>,
    pub file_size: u64,
}

/// Why a revision did not open.
#[derive(Debug)]
pub enum OpenError {
    /// 0 and `u64::MAX` are never a revision; refused before any request.
    ReservedSeq { seq: u64 },
    /// The reader's own runtime could not be built.
    Runtime(String),
    /// The root, binmap, sheaf or tree did not resolve.
    Resolve(ResolveError),
    /// The resolved tree could not be indexed for browsing.
    Snapshot(SnapshotError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReservedSeq { seq } => write!(
                f,
                "seq {seq} is reserved and never a revision; the usable range is \
                 1 ..= 18446744073709551614"
            ),
            Self::Runtime(message) => write!(f, "could not start the reader's runtime: {message}"),
            Self::Resolve(error) => error.fmt(f),
            Self::Snapshot(error) => write!(f, "the revision cannot be browsed: {error}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<ResolveError> for OpenError {
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

/// Why a listing or preview failed.
#[derive(Debug)]
pub enum BrowseError {
    /// A path component does not exist.
    NotFound,
    /// A path component that must be a folder is not one.
    NotADirectory,
    /// A preview was asked of something that is not a regular file.
    NotAFile,
    /// A preview saw the caller's cancel flag set at one of its checks.
    Cancelled,
    /// A grain could not be fetched, or failed its hash or length check.
    Grain(String),
    /// The tree or read plan disagreed with the checked structure, or a
    /// read bound refused the request (for example more than
    /// [`granary_vfs::READ_MAX_GRAINS`] grains).
    Reader(ReaderError),
}

impl std::fmt::Display for BrowseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("no such entry in this revision"),
            Self::NotADirectory => f.write_str("not a folder"),
            Self::NotAFile => f.write_str("not a regular file"),
            Self::Cancelled => f.write_str("preview cancelled"),
            Self::Grain(message) => write!(f, "file content could not be read: {message}"),
            Self::Reader(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for BrowseError {}

impl From<ReaderError> for BrowseError {
    fn from(error: ReaderError) -> Self {
        match error {
            ReaderError::NotFound => Self::NotFound,
            other => Self::Reader(other),
        }
    }
}

impl<R: RootStore + BinStore + Sync> PublishedRevision<R> {
    /// Open exactly `seq` of `volume`, checking its root under `verifier`
    /// and its whole tree structure. Never consults a cache, never asks
    /// for the head, and never tries another seq.
    ///
    /// # Errors
    /// [`OpenError::ReservedSeq`] before any request for 0 or
    /// `u64::MAX`; [`OpenError::Runtime`] when the reader's own runtime
    /// cannot be built; [`OpenError::Resolve`] for anything
    /// `resolve_root`/`preamble` refuse (no root at `seq`, a bad
    /// signature, a broken structure, `MetadataBudgetExceeded`), or a
    /// seq-1 sheaf that names a parent; [`OpenError::Snapshot`] when the
    /// tree cannot be indexed (for example a FIFO or socket entry).
    pub fn open(
        remote: R,
        volume: VolumeName,
        seq: u64,
        verifier: &RootVerifier,
    ) -> Result<Self, OpenError> {
        if is_reserved_seq(seq) {
            return Err(OpenError::ReservedSeq { seq });
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| OpenError::Runtime(e.to_string()))?;
        // No cache and no degraded source: an explicit seq is read from
        // the wire or not at all.
        let (root_bytes, doc) = runtime.block_on(resolve_root(
            &remote,
            None,
            None,
            volume.as_str(),
            seq,
            verifier,
        ))?;
        let mut fetch_state = FetchState::new().map_err(|e| ResolveError::Fetch {
            what: "fetcher init",
            message: e.to_string(),
        })?;
        let mut budget = MetadataBudget::default();
        let mut pre = runtime.block_on(async {
            let mut fetcher = Fetcher::new(&remote, &mut fetch_state);
            preamble(
                &mut fetcher,
                None,
                volume.as_str(),
                root_bytes,
                doc,
                &mut budget,
                false,
            )
            .await
        })?;
        if seq == 1 {
            check_chain_base(pre.sheaf.parent)?;
        }
        let info = RevisionInfo {
            volume,
            seq,
            root_id: GrainId::of(&pre.root_bytes),
            manifest_root: pre.doc.manifest_root,
            published: pre.doc.timestamp,
            signature_checked: verifier.is_verifying(),
        };
        // `UNBOUNDED`: this reader serves no `readlink` reply, so it
        // admits every symlink target the format allows. The attribute
        // policy is unused here (nothing asks for synthesised owners).
        let snapshot = Snapshot::new(
            std::mem::take(&mut pre.nodes),
            pre.doc.manifest_root,
            pre.doc.timestamp,
            pre.tree,
            AttrPolicy { uid: 0, gid: 0 },
            ServeLimits::UNBOUNDED,
        )
        .map_err(OpenError::Snapshot)?;
        Ok(Self {
            remote,
            runtime,
            fetch_state,
            snapshot,
            entries: pre.entries,
            bins: pre.bins,
            info,
        })
    }

    /// What was opened, and how.
    #[must_use]
    pub const fn info(&self) -> &RevisionInfo {
        &self.info
    }

    /// List up to `max` entries of the folder at `path` (empty for the
    /// revision's top folder), starting at cursor `from`. A cursor is a
    /// zero-based entry index plus 2. Cursors 0 and 1 represent `.` and
    /// `..` in the snapshot and both start this listing at the first
    /// ordinary entry. Makes no request. A `max` of 0 is taken as 1, so a
    /// page that is not the last always holds an entry and its `next`
    /// cursor always moves forward.
    ///
    /// # Errors
    /// [`BrowseError::NotFound`] or [`BrowseError::NotADirectory`] for a
    /// bad path; [`BrowseError::Reader`] when the tree disagrees with its
    /// own checked structure.
    pub fn list(&self, path: &[Name], from: u64, max: usize) -> Result<ListingPage, BrowseError> {
        let dir = self.folder(path)?;
        // Cursors 0 and 1 are the synthesised `.` and `..`, which a
        // browser does not show.
        let start = from.max(2);
        let max = max.max(1);
        let mut entries = Vec::new();
        let mut next = None;
        let mut resume = start;
        let mut failure = None;
        self.snapshot.readdir(&dir, &dir, start, |entry| {
            if entries.len() >= max {
                next = Some(resume);
                return true;
            }
            resume = entry.next;
            match listing_kind(entry.kind) {
                Ok(kind) => {
                    entries.push(Listing {
                        name: entry.name,
                        kind,
                    });
                    false
                }
                Err(error) => {
                    failure = Some(error);
                    true
                }
            }
        })?;
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(ListingPage { entries, next })
    }

    /// What previewing the file at `path` would fetch. Makes no request.
    ///
    /// # Errors
    /// As [`Self::preview`], except that it never fetches and so never
    /// returns [`BrowseError::Grain`] or [`BrowseError::Cancelled`].
    pub fn plan_preview(&self, path: &[Name]) -> Result<PreviewPlan, BrowseError> {
        let (grains, file_size) = self.file(path)?;
        let plan = self
            .snapshot
            .read_plan(&grains, file_size, 0, PREVIEW_MAX_BYTES)?;
        let mut transfer_bytes = 0_u64;
        for slice in &plan {
            let entry = self
                .entries
                .get(&slice.id)
                .ok_or(BrowseError::Reader(ReaderError::Inconsistent))?;
            transfer_bytes = transfer_bytes
                .checked_add(u64::from(entry.comp_len))
                .ok_or(BrowseError::Reader(ReaderError::Inconsistent))?;
        }
        Ok(PreviewPlan {
            file_size,
            shown_bytes: file_size.min(u64::from(PREVIEW_MAX_BYTES)),
            grains: plan.len(),
            transfer_bytes,
        })
    }

    /// Read the first [`PREVIEW_MAX_BYTES`] of the file at `path`,
    /// fetching each needed grain whole and checking its hash and exact
    /// length. `cancel` is checked before the path is looked up, before
    /// every grain fetch and once the lookup and read are over; a flag set
    /// before that last check makes the preview return
    /// [`BrowseError::Cancelled`] whatever else happened, and one set after
    /// it is not seen. A fetch already in flight runs to its end.
    ///
    /// # Errors
    /// [`BrowseError::Cancelled`] when a check sees `cancel` set; otherwise
    /// [`BrowseError::NotFound`], [`BrowseError::NotADirectory`] or
    /// [`BrowseError::NotAFile`] for a bad path, [`BrowseError::Grain`]
    /// when a grain cannot be fetched or fails its checks, and
    /// [`BrowseError::Reader`] when the path lookup or the read plan
    /// disagrees with the checked structure, or a read bound refuses it.
    pub fn preview(&mut self, path: &[Name], cancel: &AtomicBool) -> Result<Preview, BrowseError> {
        if cancel.load(Ordering::Acquire) {
            return Err(BrowseError::Cancelled);
        }
        let result = self.read_preview(path, cancel);
        // Cancellation wins over whatever the lookup and read produced,
        // bytes or a failure, so a cancelled preview always reports itself
        // as one.
        if cancel.load(Ordering::Acquire) {
            return Err(BrowseError::Cancelled);
        }
        result
    }

    /// [`Self::preview`]'s lookup and read, between its cancel checks.
    fn read_preview(&mut self, path: &[Name], cancel: &AtomicBool) -> Result<Preview, BrowseError> {
        let (grains, file_size) = self.file(path)?;
        let mut source = Grains {
            remote: &self.remote,
            runtime: &self.runtime,
            fetch_state: &mut self.fetch_state,
            entries: &self.entries,
            bins: &self.bins,
            cancel,
            failure: None,
        };
        let read = self
            .snapshot
            .read_at(&mut source, &grains, file_size, 0, PREVIEW_MAX_BYTES);
        match read {
            Ok(bytes) => Ok(Preview { bytes, file_size }),
            // `read_at` reports every source failure as one variant; the
            // source kept the reason.
            Err(ReaderError::GrainUnavailable) => Err(source
                .failure
                .take()
                .unwrap_or(BrowseError::Reader(ReaderError::GrainUnavailable))),
            Err(other) => Err(other.into()),
        }
    }

    /// The folder id at `path`, walking only through folders.
    fn folder(&self, path: &[Name]) -> Result<GrainId, BrowseError> {
        let mut dir = self.info.manifest_root;
        for name in path {
            match self.snapshot.lookup(&dir, name.as_bytes())?.kind {
                EntryKind::Dir { child } => dir = child,
                _ => return Err(BrowseError::NotADirectory),
            }
        }
        Ok(dir)
    }

    /// The grain list and declared size of the regular file at `path`.
    fn file(&self, path: &[Name]) -> Result<(FileGrains, u64), BrowseError> {
        let (name, parents) = path.split_last().ok_or(BrowseError::NotAFile)?;
        let dir = self.folder(parents)?;
        match self.snapshot.lookup(&dir, name.as_bytes())?.kind {
            EntryKind::File { size, grains, .. } => Ok((grains, size)),
            _ => Err(BrowseError::NotAFile),
        }
    }
}

/// A folder entry's kind as the browser shows it. FIFO and socket
/// entries cannot reach here: [`Snapshot::new`] refuses a tree holding
/// either, so meeting one is an inconsistency.
fn listing_kind(kind: EntryKind) -> Result<ListingKind, BrowseError> {
    match kind {
        EntryKind::Dir { .. } => Ok(ListingKind::Dir),
        EntryKind::File { size, exec, .. } => Ok(ListingKind::File { size, exec }),
        EntryKind::Symlink { target } => Ok(ListingKind::Symlink {
            target: target.as_bytes().to_vec(),
        }),
        EntryKind::Fifo | EntryKind::Socket => Err(BrowseError::Reader(ReaderError::Inconsistent)),
    }
}

/// The cache-free grain source one preview reads through.
struct Grains<'a, R> {
    remote: &'a R,
    runtime: &'a tokio::runtime::Runtime,
    fetch_state: &'a mut FetchState,
    entries: &'a BTreeMap<GrainId, ShardEntry>,
    bins: &'a [[u8; 32]],
    cancel: &'a AtomicBool,
    /// Why the last grain failed, kept because `read_at` reports every
    /// source failure as `ReaderError::GrainUnavailable`.
    failure: Option<BrowseError>,
}

impl<R: BinStore + Sync> GrainFetch for Grains<'_, R> {
    fn grain(&mut self, id: &GrainId, unpacked_len: u32) -> Result<Vec<u8>, GrainUnavailable> {
        if self.cancel.load(Ordering::Acquire) {
            self.failure = Some(BrowseError::Cancelled);
            return Err(GrainUnavailable::new("preview cancelled"));
        }
        let fetched = self.fetch(id, unpacked_len);
        if let Err(error) = &fetched {
            self.failure = Some(BrowseError::Grain(error.to_string()));
        }
        fetched
    }
}

impl<R: BinStore + Sync> Grains<'_, R> {
    fn fetch(&mut self, id: &GrainId, unpacked_len: u32) -> Result<Vec<u8>, GrainUnavailable> {
        let want = binmap_want((self.entries, self.bins), id, unpacked_len)?;
        // `None`: this reader has no cache, by design. The mount refuses
        // `None` because there it would hide a use after shutdown.
        fetch_checked_grain(
            self.runtime,
            Fetcher::new(self.remote, self.fetch_state),
            None,
            want,
            id,
            unpacked_len,
        )
        .map(|(bytes, _)| bytes)
    }
}

#[cfg(test)]
mod tests;
