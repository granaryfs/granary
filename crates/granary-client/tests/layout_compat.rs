// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The shipped reader must resolve the same signed tree from either
//! bin layout.
//!
//! The same source tree is published twice, into two separate in-memory
//! buckets, under one volume name and one signing key:
//!
//! * **legacy**: `granary_client::publish` as it ships. Its locality
//!   order is manifest traversal order, so directory nodes sit between
//!   the file grains they name.
//! * **manifest-first** groups all nine manifest nodes in one leading
//!   bin and all content grains in the next. The frames are unchanged.
//!   Both layouts use `binfmt::plan_bins` and `binfmt::encode_bin`.
//!   The test rebuilds the binmap, bin table and root, re-signs the
//!   root with the same key and reuses the sheaf unchanged.
//!
//! Production reader and writer code is untouched. The re-pack is
//! test-only and lives in this file.
//!
//! Each layout is checked the same way ([`check_layout`]): every bin
//! decodes inside the frozen v1 caps, the root's signature verifies over
//! the signed prefix of the stored root, a verified whole-tree resolve
//! returns the same objects and tree stats, and every regular file reads
//! back byte for byte by path. The active test also pins a cold
//! `MountSession::open` under `--root-key` trust to 15 setup calls (one
//! LIST and 14 GETs) for each layout.
//!
//! Within one test process the two ignored tests serialize access to the
//! fixture directory; separate processes must run one after the other.
//! Run the export first to populate it. A combined run may read first.
//! The tests use only public API that is unchanged since
//! `v0.0.1-trial.1`, so this file can be copied into a checkout of that
//! tag to run the released reader over bytes this tree's writer and
//! re-pack produced:
//!
//! ```text
//! GRANARY_LAYOUT_FIXTURE=/tmp/layout-fixture \
//!   cargo test -p granary-client --test layout_compat -- --ignored --exact write_packed_fixture
//! git worktree add /tmp/granary-trial1 v0.0.1-trial.1
//! cp crates/granary-client/tests/layout_compat.rs /tmp/granary-trial1/crates/granary-client/tests/
//! cd /tmp/granary-trial1 && GRANARY_LAYOUT_FIXTURE=/tmp/layout-fixture \
//!   cargo test -p granary-client --test layout_compat -- --ignored --exact read_packed_fixture
//! ```
#![cfg(unix)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use granary_core::binfmt::{self, FramePlan, PackedFrame};
use granary_core::binmap::{self, ShardEntry};
use granary_core::binstore::BinStore;
use granary_core::grainsource::GrainSource;
use granary_core::hash::{DIGEST_LEN, GrainId, HashAlgorithm};
use granary_core::identity::WriterIdentity;
use granary_core::manifest::{Name, TreeStats, validate_dir_tree};
use granary_core::root::{self, RootSig, Timestamp, VolumeName};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};
use granary_core::testkit;
use granary_store::backend::GranaryStore;
use granary_store::crypto::{self, SigningKey};
use object_store::memory::InMemory;

use granary_client::{
    CacheOrigin, ClientMetrics, MountMetrics, MountOptions, MountSession, Policy, ResolveTarget,
    RootVerifier, Store,
};

// ------------------------------------------------------------- constants

const VOLUME: &str = "layout-compat";
/// Pinned so the root bytes, and therefore the setup trace, are the same
/// on every run and on both sides of the trial.1 comparison.
const KEY_SEED: [u8; 32] = [0x54; 32];
const WRITER: [u8; 16] = *b"layout-compat-01";
const PUBLISHED_AT: i64 = 1_765_000_000;
const FIXTURE_ENV: &str = "GRANARY_LAYOUT_FIXTURE";
// Both ignored tests use the same directory when run together.
static FIXTURE_LOCK: Mutex<()> = Mutex::new(());
const LEGACY: &str = "legacy";
const MANIFEST_FIRST: &str = "manifest-first";
/// Files in `many/`: past `DIR_LEAF_MAX_ENTRIES` (256), so that
/// directory is a B-tree of two leaves under one interior node.
const MANY_FILES: usize = 300;

// ------------------------------------------------------------- scratch

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        // Store custody checks physical ancestors. The sticky bit lets
        // /tmp pass even though it is writable by group and other.
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|e| panic!("canonicalize temp directory: {e}"));
        Self::new_in(&base, &COUNTER)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "std::process::id separates scratch directory names across test processes"
    )]
    fn new_in(base: &Path, counter: &AtomicU64) -> Self {
        let process = std::process::id();
        loop {
            let n = counter.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("granary-layout-compat-{process}-{n}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Self(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("create {}: {e}", dir.display()),
            }
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn scratch_dir_skips_an_existing_candidate_and_cleans_up_only_its_own_directory() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = ScratchDir::new();
    let occupied = ScratchDir::new_in(&base.0, &AtomicU64::new(0));
    let sentinel = occupied.path("sentinel");
    std::fs::write(&sentinel, b"keep").unwrap_or_else(|e| panic!("{e}"));

    // Restart the counter to force a collision even when other tests run in parallel.
    let created = ScratchDir::new_in(&base.0, &AtomicU64::new(0));
    assert_ne!(created.0, occupied.0);
    let path = created.0.clone();
    let metadata = path.metadata().unwrap_or_else(|e| panic!("{e}"));
    assert!(metadata.is_dir());
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
    drop(created);

    assert!(!path.try_exists().unwrap_or_else(|e| panic!("{e}")));
    assert_eq!(
        std::fs::read(sentinel).unwrap_or_else(|e| panic!("{e}")),
        b"keep"
    );
}

// ------------------------------------------------------------- the tree

/// Every regular file of the fixture, by path, with its bytes. The one
/// list both the publish source and the read-back oracle come from.
///
/// `src/core/big.bin` is 1.5 MB of xorshift bytes, so the chunker cuts
/// it into several grains held inline. `many/` has [`MANY_FILES`]
/// entries, so it is a two-level directory B-tree.
fn expected_files() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert(
        "README.md".to_owned(),
        b"layout compatibility fixture\n".to_vec(),
    );
    files.insert("docs/guide.txt".to_owned(), testkit::fill(0x154A, 20_000));
    files.insert(
        "src/core/big.bin".to_owned(),
        testkit::fill(0x154B, 1_500_000),
    );
    files.insert("src/core/small.txt".to_owned(), b"small\n".to_vec());
    files.insert("src/util/one.txt".to_owned(), b"one\n".to_vec());
    files.insert("src/util/two.txt".to_owned(), b"two\n".to_vec());
    for i in 0..MANY_FILES {
        files.insert(format!("many/f{i:03}"), format!("entry {i}\n").into_bytes());
    }
    files
}

/// Build a tree of regular files, directories (including an empty one)
/// and a symlink under `root`.
fn build_source(root: &Path) {
    for (path, bytes) in expected_files() {
        let path = root.join(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(path, bytes).unwrap_or_else(|e| panic!("{e}"));
    }
    std::fs::create_dir_all(root.join("empty")).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink("README.md", root.join("link")).unwrap_or_else(|e| panic!("{e}"));
}

fn volume() -> VolumeName {
    VolumeName::new(VOLUME.to_owned()).unwrap_or_else(|e| panic!("{e}"))
}

fn signing_key() -> SigningKey {
    SigningKey::from_seed(&KEY_SEED).unwrap_or_else(|e| panic!("{e}"))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| panic!("{e}"))
}

// ------------------------------------------------------------- recording remote

/// One store call, as the reader or the writer made it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    ReadHint,
    MaxSeq,
    MaxSeqAbove(u64),
    GetRoot(u64),
    GetMeta(GrainId),
    GetBinRange {
        digest: [u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    },
    PutRoot(u64, Vec<u8>),
    WriteHint(u64),
    PutMeta(GrainId, Vec<u8>),
    PutBin([u8; DIGEST_LEN], Vec<u8>),
}

/// A delegating `RootStore + BinStore` that records every call in
/// order. The log is behind an `Arc` because `MountSession::open` takes
/// the remote by value.
struct Recorder<R> {
    inner: R,
    log: Arc<Mutex<Vec<Call>>>,
}

impl<R> Recorder<R> {
    fn new(inner: R) -> (Self, Arc<Mutex<Vec<Call>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                log: Arc::clone(&log),
            },
            log,
        )
    }

    fn push(&self, call: Call) {
        lock(&self.log).push(call);
    }
}

impl<R: RootStore> RootStore for Recorder<R> {
    async fn put_root(&self, volume: &str, seq: u64, bytes: Vec<u8>) -> Result<(), RootStoreError> {
        self.push(Call::PutRoot(seq, bytes.clone()));
        self.inner.put_root(volume, seq, bytes).await
    }

    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.push(Call::GetRoot(seq));
        self.inner.get_root(volume, seq).await
    }

    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        self.push(Call::ReadHint);
        self.inner.read_hint(volume, cached).await
    }

    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.push(Call::WriteHint(seq));
        self.inner.write_hint(volume, seq).await
    }

    async fn max_seq(&self, volume: &str) -> Result<Option<u64>, RootStoreError> {
        self.push(Call::MaxSeq);
        self.inner.max_seq(volume).await
    }

    async fn max_seq_above(&self, volume: &str, floor: u64) -> Result<Option<u64>, RootStoreError> {
        self.push(Call::MaxSeqAbove(floor));
        self.inner.max_seq_above(volume, floor).await
    }
}

impl<R: BinStore> BinStore for Recorder<R> {
    async fn put_bin(
        &self,
        digest: &[u8; DIGEST_LEN],
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.push(Call::PutBin(*digest, bytes.clone()));
        self.inner.put_bin(digest, bytes).await
    }

    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.push(Call::PutMeta(*id, bytes.clone()));
        self.inner.put_meta(volume, id, bytes).await
    }

    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        self.push(Call::GetMeta(*id));
        self.inner.get_meta(volume, id).await
    }

    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.push(Call::GetBinRange {
            digest: *digest,
            offset,
            len,
        });
        self.inner.get_bin_range(digest, offset, len).await
    }
}

impl<R> MountMetrics for Recorder<R> {
    fn client_metrics(&self) -> Option<&ClientMetrics> {
        None
    }
}

/// The writes a publication made, in order: what a fixture exports and
/// what [`load`] replays into a fresh bucket.
fn writes(log: &[Call]) -> Vec<Call> {
    log.iter()
        .filter(|c| {
            matches!(
                c,
                Call::PutRoot(..) | Call::WriteHint(_) | Call::PutMeta(..) | Call::PutBin(..)
            )
        })
        .cloned()
        .collect()
}

/// A fresh bucket holding exactly `writes`, replayed through the store's
/// own put calls.
fn load(writes: &[Call]) -> Arc<InMemory> {
    let mem = Arc::new(InMemory::new());
    let remote = GranaryStore::new(Arc::clone(&mem));
    runtime().block_on(async {
        for w in writes {
            match w {
                Call::PutRoot(seq, bytes) => remote
                    .put_root(VOLUME, *seq, bytes.clone())
                    .await
                    .unwrap_or_else(|e| panic!("{e}")),
                Call::WriteHint(seq) => remote
                    .write_hint(VOLUME, *seq)
                    .await
                    .unwrap_or_else(|e| panic!("{e}")),
                Call::PutMeta(id, bytes) => {
                    remote
                        .put_meta(VOLUME, id, bytes.clone())
                        .await
                        .unwrap_or_else(|e| panic!("{e}"));
                }
                Call::PutBin(digest, bytes) => {
                    remote
                        .put_bin(digest, bytes.clone())
                        .await
                        .unwrap_or_else(|e| panic!("{e}"));
                }
                other => panic!("not a write: {other:?}"),
            }
        }
    });
    mem
}

// ------------------------------------------------------------- the two writers

/// The legacy layout: `granary_client::publish` as it ships. Returns
/// the writes it made.
fn publish_legacy(scratch: &ScratchDir) -> Vec<Call> {
    let source = scratch.path("source");
    build_source(&source);
    let (remote, log) = Recorder::new(GranaryStore::new(Arc::new(InMemory::new())));
    let store = Store::open(&scratch.path("store")).unwrap_or_else(|e| panic!("{e}"));
    let summary = runtime()
        .block_on(granary_client::publish(
            &remote,
            &store,
            &source,
            &volume(),
            &signing_key(),
            &WriterIdentity::from_bytes(WRITER),
            Timestamp {
                secs: PUBLISHED_AT,
                nanos: 0,
            },
            Policy::default(),
        ))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(summary.seq, 1, "fixture precondition: a first publish");
    writes(&lock(&log))
}

/// The ids of every manifest STRUCTURE node under `root`: exactly what
/// `validate_dir_tree` asks its fetch for, which is never grain content.
fn manifest_nodes(source: &dyn GrainSource, root: &GrainId) -> BTreeSet<GrainId> {
    let asked = RefCell::new(BTreeSet::new());
    validate_dir_tree(root, &|id| {
        asked.borrow_mut().insert(*id);
        source.get(id).ok()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    asked.into_inner()
}

/// Pack `frames` in the order given, through the production planner and
/// encoder.
fn pack(frames: &[(PackedFrame, FramePlan)]) -> Vec<Vec<u8>> {
    let plans: Vec<FramePlan> = frames.iter().map(|(_, p)| *p).collect();
    let ranges = binfmt::plan_bins(&plans).unwrap_or_else(|e| panic!("{e}"));
    ranges
        .into_iter()
        .map(|range| {
            let group: Vec<PackedFrame> = frames
                .get(range)
                .unwrap_or_else(|| panic!("planner range inside its input"))
                .iter()
                .map(|(f, _)| f.clone())
                .collect();
            binfmt::encode_bin(&group).unwrap_or_else(|e| panic!("{e}"))
        })
        .collect()
}

/// The manifest-first layout: the legacy publication's frames, read back
/// by exact extent and re-packed with all nine manifest nodes in one
/// leading bin. Returns the writes it made.
///
/// Everything the reader checks is rebuilt from production encoders:
/// bins (`plan_bins`, `encode_bin`), shards, bin table and index (the
/// `binmap` encoders, at the legacy routing width), and the root
/// (`signing_prefix_of`, `encode_root`), signed with the same key. The
/// root keeps every legacy field except `binmap_index` and its
/// signature, and the sheaf is the legacy sheaf, byte for byte.
#[expect(
    clippy::too_many_lines,
    reason = "one linear re-pack, read top to bottom like the publish path it mirrors"
)]
fn repack_manifest_first(legacy_writes: &[Call], store: &dyn GrainSource) -> Vec<Call> {
    let legacy = GranaryStore::new(load(legacy_writes));
    let (out, log) = Recorder::new(GranaryStore::new(Arc::new(InMemory::new())));
    let key = signing_key();
    runtime().block_on(async {
        let root_bytes = legacy
            .get_root(VOLUME, 1)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("legacy root at seq 1"));
        let doc = root::decode_root(&root_bytes).unwrap_or_else(|e| panic!("{e}"));
        let meta = |id: GrainId| {
            let legacy = &legacy;
            async move {
                legacy
                    .get_meta(VOLUME, &id)
                    .await
                    .unwrap_or_else(|e| panic!("{e}"))
            }
        };
        let index = binmap::decode_binmap_index(&meta(doc.binmap_index).await)
            .unwrap_or_else(|e| panic!("{e}"));
        let table = binmap::decode_bin_table(&meta(index.bin_table).await)
            .unwrap_or_else(|e| panic!("{e}"));
        let mut entries: Vec<ShardEntry> = Vec::new();
        for shard in &index.shards {
            entries.extend(
                binmap::decode_shard(&meta(*shard).await).unwrap_or_else(|e| panic!("{e}")),
            );
        }
        // Legacy placement order: bin by bin, frame by frame.
        entries.sort_by_key(|e| (e.bin_ordinal, e.offset));

        let nodes = manifest_nodes(store, &doc.manifest_root);
        let mut node_frames = Vec::new();
        let mut content_frames = Vec::new();
        for e in &entries {
            let digest = table
                .get(e.bin_ordinal as usize)
                .unwrap_or_else(|| panic!("ordinal inside the table"));
            let frame = legacy
                .get_bin_range(digest, e.offset, e.comp_len)
                .await
                .unwrap_or_else(|err| panic!("{err}"));
            let header = binfmt::decode_frame_header(&frame).unwrap_or_else(|err| panic!("{err}"));
            let item = (
                PackedFrame { id: e.id, frame },
                FramePlan {
                    comp_len: e.comp_len,
                    unpacked_len: header.unpacked_len,
                },
            );
            if nodes.contains(&e.id) {
                node_frames.push(item);
            } else {
                content_frames.push(item);
            }
        }
        assert_eq!(
            node_frames.len(),
            nodes.len(),
            "every manifest node is mapped by the legacy binmap"
        );

        let mut bins = pack(&node_frames);
        bins.extend(pack(&content_frames));
        let mut digests = Vec::with_capacity(bins.len());
        let mut new_entries = Vec::with_capacity(entries.len());
        for (ordinal, bin) in bins.into_iter().enumerate() {
            let digest = *GrainId::of(&bin).digest();
            let bin_ordinal = u32::try_from(ordinal).unwrap_or_else(|e| panic!("{e}"));
            for e in binfmt::decode_bin(&bin).unwrap_or_else(|e| panic!("{e}")) {
                new_entries.push(ShardEntry {
                    id: e.id,
                    bin_ordinal,
                    offset: e.offset,
                    comp_len: e.comp_len,
                });
            }
            out.put_bin(&digest, bin)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            digests.push(digest);
        }
        assert_eq!(
            new_entries.len(),
            entries.len(),
            "the same objects, re-placed"
        );

        let mut buckets: Vec<Vec<ShardEntry>> = vec![Vec::new(); 1usize << index.prefix_bits];
        for e in new_entries {
            buckets
                .get_mut(binmap::shard_for(&e.id, index.prefix_bits))
                .unwrap_or_else(|| panic!("shard inside the routing width"))
                .push(e);
        }
        let mut shard_ids = Vec::with_capacity(buckets.len());
        for mut bucket in buckets {
            bucket.sort_by_key(|e| e.id.to_bytes());
            let bytes = binmap::encode_shard(&bucket).unwrap_or_else(|e| panic!("{e}"));
            let id = GrainId::of(&bytes);
            out.put_meta(VOLUME, &id, bytes)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            shard_ids.push(id);
        }
        let table_bytes = binmap::encode_bin_table(&digests).unwrap_or_else(|e| panic!("{e}"));
        let table_id = GrainId::of(&table_bytes);
        out.put_meta(VOLUME, &table_id, table_bytes)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let index_bytes = binmap::encode_binmap_index(index.prefix_bits, table_id, &shard_ids)
            .unwrap_or_else(|e| panic!("{e}"));
        let index_id = GrainId::of(&index_bytes);
        out.put_meta(VOLUME, &index_id, index_bytes)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        out.put_meta(VOLUME, &doc.sheaf_head, meta(doc.sheaf_head).await)
            .await
            .unwrap_or_else(|e| panic!("{e}"));

        let mut new_doc = doc.clone();
        new_doc.binmap_index = index_id;
        new_doc.sigs = Vec::new();
        let prefix = root::signing_prefix_of(&new_doc).unwrap_or_else(|e| panic!("{e}"));
        new_doc.sigs.push(RootSig {
            key_id: key.key_id(),
            sig: key.sign(&prefix),
        });
        let new_root = root::encode_root(&new_doc).unwrap_or_else(|e| panic!("{e}"));
        out.put_root(VOLUME, 1, new_root)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        out.write_hint(VOLUME, 1)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    });
    writes(&lock(&log))
}

/// Both layouts of the one fixture tree: `(name, writes)`.
fn build_both() -> Vec<(&'static str, Vec<Call>)> {
    let scratch = ScratchDir::new();
    let legacy = publish_legacy(&scratch);
    let store = Store::open(&scratch.path("store")).unwrap_or_else(|e| panic!("{e}"));
    let manifest_first = repack_manifest_first(&legacy, &store);
    vec![(LEGACY, legacy), (MANIFEST_FIRST, manifest_first)]
}

// ------------------------------------------------------------- the checks

/// What [`check_layout`] measured for one layout.
#[derive(Debug)]
struct LayoutReport {
    manifest_root: GrainId,
    objects: BTreeMap<GrainId, Vec<u8>>,
    stats: TreeStats,
    /// Bins in table order, with how many frames each holds.
    bin_frames: Vec<usize>,
    /// The cold mount's setup calls, rendered one per line (see
    /// [`render_setup`]).
    setup: Vec<String>,
    /// How many of those were `get_bin_range` calls.
    range_gets: usize,
    /// The manifest-node extents, as `(bin ordinal, offset, len)`, in
    /// placement order.
    node_extents: Vec<(u32, u64, u32)>,
}

/// One layout, end to end, through the reader this file is compiled
/// against.
#[expect(
    clippy::too_many_lines,
    reason = "the checks share one bucket, one key and one decoded root"
)]
fn check_layout(name: &str, writes: &[Call]) -> LayoutReport {
    let key = signing_key();
    let public = *key.public_key();

    // 1. Every bin decodes, hashes to its digest and stays inside the
    // frozen v1 caps.
    let mut bin_frames_by_digest = BTreeMap::new();
    for w in writes {
        if let Call::PutBin(digest, bytes) = w {
            assert_eq!(GrainId::of(bytes).digest(), digest, "{name}: bin digest");
            assert!(
                bytes.len() as u64 <= binfmt::BIN_MAX_BYTES,
                "{name}: bin over BIN_MAX_BYTES"
            );
            let index = binfmt::decode_bin(bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                index.len() <= binfmt::MAX_GRAINS_PER_BIN as usize,
                "{name}: bin over MAX_GRAINS_PER_BIN"
            );
            bin_frames_by_digest.insert(*digest, index.len());
        }
    }

    let mem = load(writes);
    let rt = runtime();

    // 2. The signed root: the signature over the stored prefix, under
    // the publishing key.
    let remote = GranaryStore::new(Arc::clone(&mem));
    let root_bytes = rt
        .block_on(remote.get_root(VOLUME, 1))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .unwrap_or_else(|| panic!("{name}: root at seq 1"));
    let doc = root::decode_root(&root_bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
    let [sig] = doc.sigs.as_slice() else {
        panic!("{name}: one signature, got {}", doc.sigs.len());
    };
    assert_eq!(
        sig.key_id,
        key.key_id(),
        "{name}: signed by the fixture key"
    );
    let prefix = root::signed_prefix(&root_bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
    crypto::verify(&public, prefix, &sig.sig)
        .unwrap_or_else(|e| panic!("{name}: root signature: {e:?}"));

    // 3. Logical contents through the verified reader: the whole tree,
    // then every regular file by path.
    let verifier = RootVerifier::trusting(public).unwrap_or_else(|e| panic!("{name}: {e}"));
    let mut objects = BTreeMap::new();
    let outcome = rt
        .block_on(granary_client::resolve_at_verified(
            &remote,
            VOLUME,
            1,
            &verifier,
            None,
            ResolveTarget::WholeTree,
            &mut |id: GrainId, bytes: &[u8]| -> Result<(), String> {
                assert_eq!(GrainId::of(bytes), id, "{name}: whole-tree object digest");
                objects.insert(id, bytes.to_vec());
                Ok(())
            },
        ))
        .unwrap_or_else(|e| panic!("{name}: whole-tree resolve: {e}"));
    // On the first publication every binmap entry belongs to this tree.
    assert!(
        objects.keys().eq(outcome.entries.keys()),
        "{name}: whole-tree IDs differ from binmap ({} emitted, {} mapped)",
        objects.len(),
        outcome.entries.len()
    );
    let stats = validate_dir_tree(&outcome.doc.manifest_root, &|id| objects.get(id).cloned())
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(outcome.tree, stats, "{name}: whole-tree statistics");
    let expected = expected_files();
    assert_eq!(stats.files, expected.len() as u64, "{name}: regular files");
    assert_eq!(stats.symlinks, 1, "{name}: symlinks");
    for (path, want) in &expected {
        let names: Vec<Name> = path
            .split('/')
            .map(|part| Name::new(part.as_bytes().to_vec()).unwrap_or_else(|e| panic!("{e}")))
            .collect();
        let mut got = Vec::new();
        rt.block_on(granary_client::resolve_at_verified(
            &remote,
            VOLUME,
            1,
            &verifier,
            None,
            ResolveTarget::Path(&names),
            &mut |_id: GrainId, bytes: &[u8]| -> Result<(), String> {
                got.extend_from_slice(bytes);
                Ok(())
            },
        ))
        .unwrap_or_else(|e| panic!("{name}: read {path}: {e}"));
        assert!(got == *want, "{name}: {path} reads back different bytes");
    }

    // 4. Placement, from the layout's own binmap.
    let bin_frames: Vec<usize> = outcome
        .bins
        .iter()
        .map(|d| {
            *bin_frames_by_digest
                .get(d)
                .unwrap_or_else(|| panic!("{name}: table names an unwritten bin"))
        })
        .collect();
    let nodes = manifest_nodes(&MapSource(&objects), &outcome.doc.manifest_root);
    let mut node_extents: Vec<(u32, u64, u32)> = nodes
        .iter()
        .map(|id| {
            let e = outcome
                .entries
                .get(id)
                .unwrap_or_else(|| panic!("{name}: node {id} unmapped"));
            (e.bin_ordinal, e.offset, e.comp_len)
        })
        .collect();
    node_extents.sort_unstable();
    drop(rt);

    // 5. A cold mount under `--root-key` trust: fresh cache, discovered
    // head, every store call recorded.
    let cache = ScratchDir::new();
    let (recorder, log) = Recorder::new(GranaryStore::new(Arc::clone(&mem)));
    let origin = CacheOrigin {
        endpoint_url: "https://layout-compat.invalid/".to_owned(),
        pin_set_digest: [0x11; 32],
        root_key_id: Some(CacheOrigin::root_key_digest(&public)),
    };
    let session = MountSession::open(
        recorder,
        volume(),
        Some(Box::new(public)),
        None,
        false,
        None,
        &cache.path("cache"),
        256 * 1024 * 1024,
        &origin,
        MountOptions::default(),
        &mut std::io::sink(),
    )
    .unwrap_or_else(|e| panic!("{name}: cold mount: {e}"));
    drop(session);
    let calls = lock(&log).clone();
    let range_gets = calls
        .iter()
        .filter(|c| matches!(c, Call::GetBinRange { .. }))
        .count();
    let setup = render_setup(&calls, &outcome, &nodes);

    // Every structure range the mount asked for is one node's exact
    // extent, each asked for once, and nothing else was ranged.
    let mut asked: Vec<(u32, u64, u32)> = calls
        .iter()
        .filter_map(|c| match c {
            Call::GetBinRange {
                digest,
                offset,
                len,
            } => Some((ordinal_of(&outcome.bins, digest), *offset, *len)),
            _ => None,
        })
        .collect();
    asked.sort_unstable();
    assert_eq!(
        asked, node_extents,
        "{name}: the cold mount ranges exactly the manifest nodes, once each"
    );

    LayoutReport {
        manifest_root: outcome.doc.manifest_root,
        objects,
        stats,
        bin_frames,
        setup,
        range_gets,
        node_extents,
    }
}

/// A `GrainSource` over a resolved object map.
struct MapSource<'a>(&'a BTreeMap<GrainId, Vec<u8>>);

impl GrainSource for MapSource<'_> {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, granary_core::grainsource::GrainSourceError> {
        self.0
            .get(id)
            .cloned()
            .ok_or(granary_core::grainsource::GrainSourceError::Missing(*id))
    }

    fn has(&self, id: &GrainId) -> bool {
        self.0.contains_key(id)
    }
}

fn ordinal_of(bins: &[[u8; DIGEST_LEN]], digest: &[u8; DIGEST_LEN]) -> u32 {
    let at = bins
        .iter()
        .position(|d| d == digest)
        .unwrap_or_else(|| panic!("ranged bin is in the table"));
    u32::try_from(at).unwrap_or_else(|e| panic!("{e}"))
}

/// The setup calls, one line each, in the order made, except that the
/// structure range GETs are listed sorted by (bin, offset): the reader
/// may issue its prefetch in any order, and the comparison with the
/// trial.1 reader should not depend on it. Ids are named by role, and
/// bins by table ordinal, so the trace reads the same for both layouts
/// wherever the reader behaves the same.
fn render_setup(
    calls: &[Call],
    outcome: &granary_client::ResolveOutcome,
    nodes: &BTreeSet<GrainId>,
) -> Vec<String> {
    let by_extent: BTreeMap<(u32, u64), GrainId> = outcome
        .entries
        .values()
        .map(|e| ((e.bin_ordinal, e.offset), e.id))
        .collect();
    let mut lines = Vec::new();
    let mut ranges = Vec::new();
    for c in calls {
        match c {
            Call::ReadHint => lines.push("GET hint".to_owned()),
            Call::MaxSeq => lines.push("LIST roots (max_seq)".to_owned()),
            Call::MaxSeqAbove(floor) => lines.push(format!("LIST roots above {floor}")),
            Call::GetRoot(seq) => lines.push(format!("GET root seq={seq}")),
            Call::GetMeta(id) => {
                let role = if *id == outcome.doc.binmap_index {
                    "binmap index".to_owned()
                } else if *id == outcome.bin_table {
                    "bin table".to_owned()
                } else if *id == outcome.doc.sheaf_head {
                    "sheaf".to_owned()
                } else if let Some(i) = outcome.shard_ids.iter().position(|s| s == id) {
                    format!("binmap shard {i}")
                } else {
                    format!("unknown {id}")
                };
                lines.push(format!("GET meta {role}"));
            }
            Call::GetBinRange {
                digest,
                offset,
                len,
            } => {
                let ordinal = ordinal_of(&outcome.bins, digest);
                let what = match by_extent.get(&(ordinal, *offset)) {
                    Some(id) if nodes.contains(id) => "manifest node",
                    Some(_) => "content grain",
                    None => "unmapped extent",
                };
                ranges.push((ordinal, *offset, *len, what));
            }
            other => lines.push(format!("unexpected write {other:?}")),
        }
    }
    ranges.sort_unstable();
    for (ordinal, offset, len, what) in ranges {
        lines.push(format!("GET bin {ordinal} bytes {offset}+{len} ({what})"));
    }
    lines
}

/// Moving interleaved manifest nodes into a single leading bin must
/// preserve the logical tree and the reader's setup call pattern.
fn compare(legacy: &LayoutReport, manifest_first: &LayoutReport) {
    // The same logical tree: one manifest root, the same verified
    // objects, the same stats.
    assert_eq!(legacy.manifest_root, manifest_first.manifest_root);
    assert!(
        legacy.objects == manifest_first.objects,
        "both layouts resolve the same objects"
    );
    assert_eq!(legacy.stats, manifest_first.stats);

    // Fixture shape: the legacy layout really interleaves (its nodes
    // are NOT one contiguous run), and the re-pack really separates
    // (one leading bin holding the nodes and nothing else, its frames
    // back to back).
    assert!(
        !contiguous(&legacy.node_extents),
        "fixture precondition: legacy nodes are interleaved with content"
    );
    assert!(
        manifest_first.node_extents.iter().all(|e| e.0 == 0),
        "manifest-first: every node in bin 0"
    );
    assert_eq!(
        manifest_first.bin_frames.first().copied(),
        Some(manifest_first.node_extents.len()),
        "manifest-first: bin 0 holds the nodes and nothing else"
    );
    assert!(
        contiguous(&manifest_first.node_extents),
        "manifest-first: the nodes are one contiguous span"
    );

    // Today's reader fetches by exact extent, so placement changes
    // neither which setup calls it makes nor how many.
    assert_eq!(legacy.range_gets, manifest_first.range_gets);
    assert_eq!(legacy.setup.len(), manifest_first.setup.len());
    let head = |r: &LayoutReport| -> Vec<String> {
        r.setup
            .iter()
            .filter(|l| !l.starts_with("GET bin "))
            .cloned()
            .collect()
    };
    assert_eq!(head(legacy), head(manifest_first));
}

/// Whether the extents are one back-to-back run in a single bin.
fn contiguous(extents: &[(u32, u64, u32)]) -> bool {
    extents.windows(2).all(|w| match w {
        [(b0, o0, l0), (b1, o1, _)] => b0 == b1 && o0 + u64::from(*l0) == *o1,
        _ => true,
    })
}

// ------------------------------------------------------------- rows

/// Both layouts must resolve the same signed tree with 15 cold-mount setup calls.
#[test]
fn legacy_and_manifest_first_layouts_resolve_the_same_signed_tree() {
    let both = build_both();
    let [(_, legacy), (_, manifest_first)] = both.as_slice() else {
        panic!("two layouts");
    };
    let legacy = check_layout(LEGACY, legacy);
    let manifest_first = check_layout(MANIFEST_FIRST, manifest_first);
    compare(&legacy, &manifest_first);

    // The pinned shape of this fixture's cold mount.
    let expected_head = [
        "LIST roots (max_seq)",
        "GET root seq=1",
        "GET meta binmap index",
        "GET meta bin table",
        "GET meta binmap shard 0",
        "GET meta sheaf",
    ];
    for report in [&legacy, &manifest_first] {
        let head: Vec<&str> = report
            .setup
            .iter()
            .map(String::as_str)
            .filter(|l| !l.starts_with("GET bin "))
            .collect();
        assert_eq!(head, expected_head, "the non-range setup calls");
        assert_eq!(report.range_gets, 9, "one range GET per manifest node");
        assert_eq!(
            report.setup.len(),
            15,
            "15 setup calls (one LIST and 14 GETs)"
        );
    }
    assert_eq!(legacy.bin_frames, vec![317], "legacy: one mixed bin");
    assert_eq!(
        manifest_first.bin_frames,
        vec![9, 308],
        "manifest-first: a node bin, then a content bin"
    );
}

/// Export both packings, plus the setup trace this tree's reader made
/// for each, under `$GRANARY_LAYOUT_FIXTURE`.
#[test]
#[ignore = "writes a fixture directory; run by hand for the trial.1 comparison"]
fn write_packed_fixture() {
    let _guard = lock(&FIXTURE_LOCK);
    let out = fixture_dir();
    for (name, writes) in build_both() {
        let report = check_layout(name, &writes);
        let dir = out.join(name);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let mut ops = String::new();
        for (i, w) in writes.iter().enumerate() {
            let file = format!("{i:04}.obj");
            let line = match w {
                Call::PutRoot(seq, bytes) => {
                    std::fs::write(dir.join(&file), bytes).unwrap_or_else(|e| panic!("{e}"));
                    format!("root {seq} {file}")
                }
                Call::WriteHint(seq) => format!("hint {seq}"),
                Call::PutMeta(id, bytes) => {
                    std::fs::write(dir.join(&file), bytes).unwrap_or_else(|e| panic!("{e}"));
                    format!("meta {id} {file}")
                }
                Call::PutBin(digest, bytes) => {
                    std::fs::write(dir.join(&file), bytes).unwrap_or_else(|e| panic!("{e}"));
                    let id = GrainId::from_parts(HashAlgorithm::Blake3, *digest);
                    format!("bin {id} {file}")
                }
                other => panic!("not a write: {other:?}"),
            };
            let _ = writeln!(ops, "{line}");
        }
        std::fs::write(dir.join("ops.txt"), ops).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("setup-gets.txt"), report.setup.join("\n") + "\n")
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

/// Read both exported packings with the reader this file is compiled
/// against, run every [`check_layout`] check, and require the same setup
/// trace the writing tree's reader recorded.
#[test]
#[ignore = "reads a fixture directory written by write_packed_fixture"]
fn read_packed_fixture() {
    let _guard = lock(&FIXTURE_LOCK);
    let root = fixture_dir();
    let mut reports = Vec::new();
    for name in [LEGACY, MANIFEST_FIRST] {
        let dir = root.join(name);
        let ops = std::fs::read_to_string(dir.join("ops.txt")).unwrap_or_else(|e| panic!("{e}"));
        let read = |file: &str| std::fs::read(dir.join(file)).unwrap_or_else(|e| panic!("{e}"));
        let writes: Vec<Call> = ops
            .lines()
            .map(|line| {
                let parts: Vec<&str> = line.split(' ').collect();
                match parts.as_slice() {
                    ["root", seq, file] => {
                        Call::PutRoot(seq.parse().unwrap_or_else(|e| panic!("{e}")), read(file))
                    }
                    ["hint", seq] => Call::WriteHint(seq.parse().unwrap_or_else(|e| panic!("{e}"))),
                    ["meta", id, file] => {
                        Call::PutMeta(id.parse().unwrap_or_else(|e| panic!("{e:?}")), read(file))
                    }
                    ["bin", id, file] => {
                        let id: GrainId = id.parse().unwrap_or_else(|e| panic!("{e:?}"));
                        Call::PutBin(*id.digest(), read(file))
                    }
                    _ => panic!("bad ops line: {line}"),
                }
            })
            .collect();
        let report = check_layout(name, &writes);
        let recorded =
            std::fs::read_to_string(dir.join("setup-gets.txt")).unwrap_or_else(|e| panic!("{e}"));
        let recorded: Vec<&str> = recorded.lines().collect();
        assert_eq!(
            report.setup, recorded,
            "{name}: this reader's setup calls differ from the recorded ones"
        );
        reports.push(report);
    }
    let [legacy, manifest_first] = reports.as_slice() else {
        panic!("two layouts");
    };
    compare(legacy, manifest_first);
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(
        std::env::var_os(FIXTURE_ENV)
            .unwrap_or_else(|| panic!("set {FIXTURE_ENV} to the fixture directory")),
    )
}
