// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Cold-metadata scale harness: what a reader must fetch and validate
//! before first use, as the published namespace grows.
//!
//! A tree is generated on disk, published with today's writer into an
//! in-process `InMemory` bucket, and opened with
//! [`granary_client::PublishedRevision::open`] — `resolve_root` then
//! `preamble`, the same pair `MountSession::open` runs (a mount adds one
//! head-discovery call). Every read the open makes goes through a
//! counting remote that can also add a fixed delay per call, so the
//! harness reports, per row:
//!
//! - store calls and bytes by operation (`get_meta` is the binmap index,
//!   bin table, every shard and the sheaf; `get_bin_range` during open is
//!   one manifest structure node each);
//! - binmap entries and structure nodes, and the resolve's own metadata
//!   budget charge computed from them (the `budget.rs` model);
//! - peak concurrent calls, wall time with and without the per-call
//!   delay, and the number of sequential waves (maximal runs of calls
//!   that overlap in time), which is the round-trip count a cold open
//!   pays on a slow link;
//! - the calls a sample of touched files adds after open;
//! - optionally, the same tree split into one volume per top-level
//!   group, opening only the groups a client touches.
//!
//! What this does NOT measure: HTTP, TLS, a real server, the FUSE
//! layer or kernel caches. Counts are store calls, the same unit as
//! `layout_compat`'s rows (#165); the per-call delay is an emulated
//! round trip on one thread, not netem. Resident memory is read from
//! `/proc/self/status` on Linux and is a process-wide proxy.
//!
//! The fast row runs in the normal suite. The sweep is `#[ignore]`d and
//! driven by environment variables:
//!
//! ```sh
//! GRANARY_SCALE_OUT=/tmp/scale.jsonl GRANARY_SCALE_ROWS=default \
//!   cargo test --release -p granary-client --test metadata_scale -- \
//!   --ignored --nocapture --exact metadata_scale_sweep
//! ```
//!
//! `GRANARY_SCALE_ROWS` is `default` or a `;`-separated list of rows,
//! each `name,groups,depth,branch,files_per_dir,file_bytes,dup_permille,prefix_bits`.
//! `GRANARY_SCALE_SOURCE=<dir>` publishes an existing directory instead
//! (one row; groups are its top-level entries). `GRANARY_SCALE_DELAY_MS`
//! (default 2) sets the emulated per-call delay, `GRANARY_SCALE_TOUCH`
//! (default 50, per mille) the touched-file sample, and
//! `GRANARY_SCALE_GROUP_TOUCH` (default 1) how many group volumes the
//! split comparison opens.

#![cfg(unix)]
#![expect(
    clippy::disallowed_methods,
    reason = "measurement harness: wall time and an emulated per-call delay are what it measures, and fixtures use bare fs calls on their own scratch directories"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use granary_core::binmap::{BINMAP_FIXED_HEADER_LEN, SHARD_ENTRY_LEN};
use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::identity::WriterIdentity;
use granary_core::manifest::Name;
use granary_core::root::{Timestamp, VolumeName};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};
use granary_store::backend::GranaryStore;
use granary_store::crypto::SigningKey;
use object_store::memory::InMemory;

use granary_client::{Policy, PublishedRevision, RootVerifier, Store};

// ------------------------------------------------------------- constants

const KEY_SEED: [u8; 32] = [0xD4; 32];
const WRITER: [u8; 16] = *b"metadata-scale01";
const PUBLISHED_AT: i64 = 1_765_400_000;
const FLAT: &str = "scale-flat";

/// `resolve/budget.rs`'s model, copied so the harness can report the
/// charge a resolve made without reaching into the crate. The fast row
/// does not assert these: they are the reader's policy, not this file's.
const METADATA_BUDGET_BYTES: u64 = 256 * 1024 * 1024;
const ENTRY_COST_BYTES: u64 = 128;
const NODE_COST_BYTES: u64 = 512;

// ------------------------------------------------------------- scratch

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|e| panic!("{e}"));
        let dir = base.join(format!(
            "granary-metadata-scale-{}-{tag}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {
            make_writable(&self.0);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn make_writable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() && !p.is_symlink() {
            make_writable(&p);
        } else if !p.is_symlink() {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644));
        }
    }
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

fn signing_key() -> SigningKey {
    SigningKey::from_seed(&KEY_SEED).unwrap_or_else(|e| panic!("{e}"))
}

fn volume(name: &str) -> VolumeName {
    VolumeName::new(name.to_owned()).unwrap_or_else(|e| panic!("{e}"))
}

// ------------------------------------------------------------- counting remote

/// Calls and bytes per read operation, and how many were in flight at
/// once. Writes pass through uncounted: publication is not measured.
#[derive(Default)]
struct Stats {
    ops: Mutex<BTreeMap<&'static str, (u64, u64)>>,
    /// Bytes of every `get_meta` answer, kept so shard and index sizes
    /// can be read back without decoding.
    meta_sizes: Mutex<Vec<usize>>,
    inflight: AtomicUsize,
    high_water: AtomicUsize,
    /// Start and end of every read, for the overlap count below.
    spans: Mutex<Vec<(Instant, Instant)>>,
}

impl Stats {
    /// Maximal runs of reads whose spans overlap: under a per-call delay
    /// each run is one round trip on the critical path, however many
    /// reads it holds.
    fn waves(&self) -> u64 {
        let mut spans = lock(&self.spans).clone();
        spans.sort();
        let mut waves = 0;
        let mut end: Option<Instant> = None;
        for (s, e) in spans {
            match end {
                Some(cur) if s <= cur => end = Some(cur.max(e)),
                _ => {
                    waves += 1;
                    end = Some(e);
                }
            }
        }
        waves
    }

    fn enter(&self) {
        let now = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
        self.high_water.fetch_max(now, Ordering::SeqCst);
    }

    fn leave(&self, start: Instant, op: &'static str, bytes: usize) {
        lock(&self.spans).push((start, Instant::now()));
        self.inflight.fetch_sub(1, Ordering::SeqCst);
        let mut ops = lock(&self.ops);
        let slot = ops.entry(op).or_insert((0, 0));
        slot.0 += 1;
        slot.1 += bytes as u64;
    }

    fn calls(&self, op: &str) -> u64 {
        lock(&self.ops).get(op).map_or(0, |s| s.0)
    }

    fn bytes(&self, op: &str) -> u64 {
        lock(&self.ops).get(op).map_or(0, |s| s.1)
    }

    fn total_calls(&self) -> u64 {
        lock(&self.ops).values().map(|s| s.0).sum()
    }

    fn total_bytes(&self) -> u64 {
        lock(&self.ops).values().map(|s| s.1).sum()
    }

    fn ops_json(&self) -> String {
        let ops = lock(&self.ops);
        let parts: Vec<String> = ops
            .iter()
            .map(|(k, (c, b))| format!("\"{k}\":{{\"calls\":{c},\"bytes\":{b}}}"))
            .collect();
        format!("{{{}}}", parts.join(","))
    }
}

/// A delegating remote over one shared bucket: counts every read and,
/// when `delay` is non-zero, holds each one for that long before the
/// bucket answers. The delay is per call, so calls the reader issues
/// together overlap and calls it issues one after another add up.
struct Remote {
    inner: GranaryStore<Arc<InMemory>>,
    stats: Arc<Stats>,
    delay: Duration,
}

impl Remote {
    fn new(mem: &Arc<InMemory>, stats: &Arc<Stats>, delay: Duration) -> Self {
        Self {
            inner: GranaryStore::new(Arc::clone(mem)),
            stats: Arc::clone(stats),
            delay,
        }
    }

    async fn hold(&self) -> Instant {
        let start = Instant::now();
        self.stats.enter();
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        start
    }
}

impl RootStore for Remote {
    async fn put_root(&self, volume: &str, seq: u64, bytes: Vec<u8>) -> Result<(), RootStoreError> {
        self.inner.put_root(volume, seq, bytes).await
    }

    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        let t = self.hold().await;
        let r = self.inner.get_root(volume, seq).await;
        let n = r.as_ref().ok().and_then(Option::as_ref).map_or(0, Vec::len);
        self.stats.leave(t, "get_root", n);
        r
    }

    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        let t = self.hold().await;
        let r = self.inner.read_hint(volume, cached).await;
        self.stats.leave(t, "read_hint", 0);
        r
    }

    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.inner.write_hint(volume, seq).await
    }

    async fn max_seq(&self, volume: &str) -> Result<Option<u64>, RootStoreError> {
        let t = self.hold().await;
        let r = self.inner.max_seq(volume).await;
        self.stats.leave(t, "max_seq", 0);
        r
    }

    async fn max_seq_above(&self, volume: &str, floor: u64) -> Result<Option<u64>, RootStoreError> {
        let t = self.hold().await;
        let r = self.inner.max_seq_above(volume, floor).await;
        self.stats.leave(t, "max_seq_above", 0);
        r
    }
}

impl BinStore for Remote {
    async fn put_bin(
        &self,
        digest: &[u8; DIGEST_LEN],
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.inner.put_bin(digest, bytes).await
    }

    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.inner.put_meta(volume, id, bytes).await
    }

    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        let t = self.hold().await;
        let r = self.inner.get_meta(volume, id).await;
        let n = r.as_ref().map_or(0, Vec::len);
        lock(&self.stats.meta_sizes).push(n);
        self.stats.leave(t, "get_meta", n);
        r
    }

    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        let t = self.hold().await;
        let r = self.inner.get_bin_range(digest, offset, len).await;
        let n = r.as_ref().map_or(0, Vec::len);
        self.stats.leave(t, "get_bin_range", n);
        r
    }
}

// ------------------------------------------------------------- tree shape

/// One generated tree. `groups` top-level directories stand in for store
/// objects; each holds a directory tree `depth` levels deep with
/// `branch` children per level and `files_per_dir` files in each leaf
/// directory. File contents are unique unless `dup_permille` of them
/// are drawn from 16 shared bodies.
#[derive(Clone, Debug)]
struct Shape {
    name: String,
    groups: u32,
    depth: u32,
    branch: u32,
    files_per_dir: u32,
    file_bytes: u32,
    dup_permille: u32,
    prefix_bits: u8,
}

impl Shape {
    fn parse(row: &str) -> Self {
        let f: Vec<&str> = row.split(',').map(str::trim).collect();
        let n = |i: usize| -> u32 {
            f.get(i)
                .unwrap_or_else(|| panic!("row {row:?}: missing field {i}"))
                .parse()
                .unwrap_or_else(|e| panic!("row {row:?} field {i}: {e}"))
        };
        Self {
            name: (*f.first().unwrap_or(&"row")).to_owned(),
            groups: n(1),
            depth: n(2),
            branch: n(3),
            files_per_dir: n(4),
            file_bytes: n(5),
            dup_permille: n(6),
            prefix_bits: u8::try_from(n(7)).unwrap_or_else(|e| panic!("{e}")),
        }
    }

    fn leaf_dirs_per_group(&self) -> u64 {
        u64::from(self.branch).pow(self.depth)
    }

    fn files(&self) -> u64 {
        u64::from(self.groups) * self.leaf_dirs_per_group() * u64::from(self.files_per_dir)
    }
}

/// A small deterministic mixer, so every byte of the tree is a function
/// of the shape alone.
const fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

fn body(shape: &Shape, index: u64, label: &str) -> Vec<u8> {
    let len = shape.file_bytes.max(1) as usize;
    let shared = mix(index) % 1000 < u64::from(shape.dup_permille);
    let seed = if shared { mix(index) % 16 } else { index };
    let head = if shared {
        format!("shared body {seed}\n")
    } else {
        format!("{label}\n")
    };
    let mut out = head.into_bytes();
    let mut x = mix(seed ^ 0x5ca1_ab1e);
    while out.len() < len {
        x = mix(x);
        // Printable, so a file reads like source text and compresses
        // like it rather than like noise.
        out.push(b'a' + u8::try_from(x % 26).unwrap_or(0));
        if x.is_multiple_of(61) {
            out.push(b'\n');
        }
    }
    out.truncate(len.max(1));
    out
}

/// Write `shape` under `root` and return every regular file's path
/// relative to it, in creation order.
fn build_tree(root: &Path, shape: &Shape) -> Vec<Vec<String>> {
    let mut files = Vec::new();
    let mut index: u64 = 0;
    for g in 0..shape.groups {
        let group = format!("{:032x}-pkg{g}", u128::from(mix(u64::from(g))));
        for leaf in 0..shape.leaf_dirs_per_group() {
            let mut rel = vec![group.clone()];
            let mut rest = leaf;
            for _ in 0..shape.depth {
                rel.push(format!("d{}", rest % u64::from(shape.branch)));
                rest /= u64::from(shape.branch);
            }
            let dir = rel.iter().fold(root.to_path_buf(), |p, c| p.join(c));
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
            for i in 0..shape.files_per_dir {
                let name = format!("m{i}.py");
                let mut path = rel.clone();
                path.push(name.clone());
                std::fs::write(dir.join(&name), body(shape, index, &path.join("/")))
                    .unwrap_or_else(|e| panic!("{e}"));
                files.push(path);
                index += 1;
            }
        }
    }
    files
}

/// Every regular file under `root`, relative, sorted.
fn list_files(root: &Path) -> Vec<Vec<String>> {
    fn walk(dir: &Path, rel: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .flatten()
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let ft = e.file_type().unwrap_or_else(|e| panic!("{e}"));
            rel.push(name);
            if ft.is_dir() {
                walk(&e.path(), rel, out);
            } else if ft.is_file() {
                out.push(rel.clone());
            }
            rel.pop();
        }
    }
    let mut out = Vec::new();
    walk(root, &mut Vec::new(), &mut out);
    out
}

// ------------------------------------------------------------- publish and open

struct Published {
    mem: Arc<InMemory>,
    bins_uploaded: u64,
    shards_total: u64,
    prefix_bits: u8,
    novel_objects: u64,
    publish_ms: u128,
}

fn publish(
    scratch: &ScratchDir,
    mem: &Arc<InMemory>,
    source: &Path,
    vol: &str,
    prefix_bits: u8,
) -> Published {
    let stats = Arc::new(Stats::default());
    let remote = Remote::new(mem, &stats, Duration::ZERO);
    let store =
        Store::open(&scratch.path(&format!("store-{vol}"))).unwrap_or_else(|e| panic!("{e}"));
    let policy = Policy {
        min_prefix_bits: prefix_bits,
    };
    let t0 = Instant::now();
    let summary = runtime()
        .block_on(granary_client::publish(
            &remote,
            &store,
            source,
            &volume(vol),
            &signing_key(),
            &WriterIdentity::from_bytes(WRITER),
            Timestamp {
                secs: PUBLISHED_AT,
                nanos: 0,
            },
            policy,
        ))
        .unwrap_or_else(|e| panic!("publish {vol}: {e}"));
    assert_eq!(summary.seq, 1, "fixture precondition: a first publish");
    Published {
        mem: Arc::clone(mem),
        bins_uploaded: summary.bins_uploaded,
        shards_total: summary.shards_total,
        prefix_bits: summary.prefix_bits,
        novel_objects: summary.novel_objects,
        publish_ms: t0.elapsed().as_millis(),
    }
}

fn verifier() -> RootVerifier {
    RootVerifier::trusting(*signing_key().public_key()).unwrap_or_else(|e| panic!("{e}"))
}

/// Resident set size in KiB, Linux only.
fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

/// One open of `vol`, measured.
struct Open {
    revision: PublishedRevision<Remote>,
    stats: Arc<Stats>,
    wall: Duration,
    rss_delta_kib: Option<i64>,
}

fn open(mem: &Arc<InMemory>, vol: &str, delay: Duration) -> Open {
    try_open(mem, vol, delay).unwrap_or_else(|(e, _)| panic!("open {vol}: {e}"))
}

/// [`open`], returning a refusal with the calls made before it.
fn try_open(mem: &Arc<InMemory>, vol: &str, delay: Duration) -> Result<Open, (String, Arc<Stats>)> {
    let stats = Arc::new(Stats::default());
    let remote = Remote::new(mem, &stats, delay);
    let before = rss_kib();
    let t0 = Instant::now();
    let revision = match PublishedRevision::open(remote, volume(vol), 1, &verifier()) {
        Ok(r) => r,
        Err(e) => return Err((format!("{e:?}"), stats)),
    };
    let wall = t0.elapsed();
    let rss_delta_kib = match (before, rss_kib()) {
        (Some(b), Some(a)) => Some(i64::try_from(a).unwrap_or(0) - i64::try_from(b).unwrap_or(0)),
        _ => None,
    };
    Ok(Open {
        revision,
        stats,
        wall,
        rss_delta_kib,
    })
}

/// What an open retained, from its own calls: binmap entries from the
/// shard sizes, structure nodes from the bin-range count (each node is
/// fetched once on open, which the fast row checks).
struct Retained {
    shards: u64,
    entries: u64,
    nodes: u64,
    meta_bytes: u64,
    node_bytes: u64,
    budget_charge: u64,
}

fn retained(stats: &Stats) -> Retained {
    let sizes = lock(&stats.meta_sizes).clone();
    // Order on open: index, table, shards..., sheaf.
    let shard_sizes: Vec<usize> = if sizes.len() >= 3 {
        sizes.get(2..sizes.len() - 1).unwrap_or_default().to_vec()
    } else {
        Vec::new()
    };
    let entries: u64 = shard_sizes
        .iter()
        .map(|s| (s.saturating_sub(BINMAP_FIXED_HEADER_LEN) / SHARD_ENTRY_LEN) as u64)
        .sum();
    let nodes = stats.calls("get_bin_range");
    let meta_bytes = stats.bytes("get_meta");
    let node_bytes = stats.bytes("get_bin_range");
    Retained {
        shards: shard_sizes.len() as u64,
        entries,
        nodes,
        meta_bytes,
        node_bytes,
        budget_charge: meta_bytes
            + node_bytes
            + entries * ENTRY_COST_BYTES
            + nodes * NODE_COST_BYTES,
    }
}

fn names(path: &[String]) -> Vec<Name> {
    path.iter()
        .map(|c| Name::new(c.as_bytes().to_vec()).unwrap_or_else(|e| panic!("{c}: {e}")))
        .collect()
}

/// Read a deterministic sample of `files` (`touch_permille` of them,
/// at least one) through the open revision; return the calls and bytes
/// the reads added and how many files were read.
fn touch(o: &mut Open, files: &[Vec<String>], touch_permille: u64) -> (u64, u64, u64) {
    let calls0 = o.stats.total_calls();
    let bytes0 = o.stats.total_bytes();
    let cancel = AtomicBool::new(false);
    let step = if touch_permille == 0 {
        0
    } else {
        (1000 / touch_permille.min(1000)).max(1)
    };
    let mut read = 0;
    if step > 0 {
        for (i, f) in files.iter().enumerate() {
            if (i as u64).is_multiple_of(step) {
                let p = o
                    .revision
                    .preview(&names(f), &cancel)
                    .unwrap_or_else(|e| panic!("preview {f:?}: {e:?}"));
                assert!(p.file_size > 0 || p.bytes.is_empty());
                read += 1;
            }
        }
    }
    (
        o.stats.total_calls() - calls0,
        o.stats.total_bytes() - bytes0,
        read,
    )
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ------------------------------------------------------------- one row

#[derive(Default)]
struct Row {
    json: String,
    open_calls: u64,
    open_get_meta: u64,
    open_bin_ranges: u64,
    shards: u64,
    touch_calls: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "one row's whole measurement, in order"
)]
fn measure(
    name: &str,
    source: &Path,
    files: &[Vec<String>],
    groups: &[String],
    shape: Option<&Shape>,
    prefix_bits: u8,
) -> Row {
    let scratch = ScratchDir::new("pub");
    let delay = Duration::from_millis(env_u64("GRANARY_SCALE_DELAY_MS", 2));
    let touch_permille = env_u64("GRANARY_SCALE_TOUCH", 50);
    let group_touch = env_u64("GRANARY_SCALE_GROUP_TOUCH", 1);
    let split = std::env::var("GRANARY_SCALE_SPLIT").map_or(true, |v| v != "0");

    let mem = Arc::new(InMemory::new());
    let flat = publish(&scratch, &mem, source, FLAT, prefix_bits);

    // Undelayed open: counts, memory proxy, CPU-bound wall time. A
    // refusal (the metadata budget, at the top of the sweep) is a
    // result, recorded with the calls made before it.
    let mut o0 = match try_open(&flat.mem, FLAT, Duration::ZERO) {
        Ok(o) => o,
        Err((error, stats)) => {
            let r = retained(&stats);
            let json = format!(
                "{{\"row\":\"{name}\",\"label\":\"deterministic fixture, in-process InMemory store, store calls not HTTP\",\"files\":{},\"publish\":{{\"ms\":{},\"shards_total\":{},\"prefix_bits\":{},\"novel_objects\":{}}},\"open_refused\":{{\"error\":{:?},\"calls\":{},\"by_op\":{},\"shards_fetched\":{},\"binmap_entries_fetched\":{},\"structure_nodes_fetched\":{},\"budget_charge_at_refusal_approx\":{},\"meta_sizes\":{:?}}}}}",
                files.len(),
                flat.publish_ms,
                flat.shards_total,
                flat.prefix_bits,
                flat.novel_objects,
                error,
                stats.total_calls(),
                stats.ops_json(),
                r.shards,
                r.entries,
                r.nodes,
                r.budget_charge,
                lock(&stats.meta_sizes).clone(),
            );
            return Row {
                json,
                ..Row::default()
            };
        }
    };
    let r = retained(&o0.stats);
    let open_calls = o0.stats.total_calls();
    let open_json = o0.stats.ops_json();
    let open_bytes = o0.stats.total_bytes();
    let high_fast = o0.stats.high_water.load(Ordering::SeqCst);
    let open_get_meta = o0.stats.calls("get_meta");
    let (touch_calls, touch_bytes, touched) = touch(&mut o0, files, touch_permille);
    let wall_fast = o0.wall;
    let rss = o0.rss_delta_kib;
    drop(o0);

    // Delayed open: the same calls, each held `delay`.
    let od = open(&flat.mem, FLAT, delay);
    let wall_slow = od.wall;
    let high_slow = od.stats.high_water.load(Ordering::SeqCst);
    let waves = od.stats.waves();
    assert_eq!(
        od.stats.total_calls(),
        open_calls,
        "a delayed open makes the same calls"
    );
    drop(od);
    let seq_rtts = if delay.is_zero() {
        0.0
    } else {
        wall_slow.saturating_sub(wall_fast).as_secs_f64() / delay.as_secs_f64()
    };

    // Split: one volume per top-level group; open `group_touch` of them.
    let mut split_json = String::from("null");
    if split && groups.len() > 1 {
        let smem = Arc::new(InMemory::new());
        let take = usize::try_from(group_touch)
            .unwrap_or(1)
            .clamp(1, groups.len());
        let mut calls = 0;
        let mut bytes = 0;
        let mut nodes = 0;
        let mut charge = 0;
        let mut split_wall_fast = Duration::ZERO;
        let mut split_wall_slow = Duration::ZERO;
        let mut publish_ms = 0;
        for (gi, g) in groups.iter().take(take).enumerate() {
            let gsrc = source.join(g);
            // A volume per group: its tree is the group's own contents.
            let vol = format!("scale-group-{gi}");
            let p = publish(&scratch, &smem, &gsrc, &vol, 0);
            publish_ms += p.publish_ms;
            let og = open(&smem, &vol, Duration::ZERO);
            let rg = retained(&og.stats);
            calls += og.stats.total_calls();
            bytes += og.stats.total_bytes();
            nodes += rg.nodes;
            charge += rg.budget_charge;
            split_wall_fast += og.wall;
            drop(og);
            let ogd = open(&smem, &vol, delay);
            split_wall_slow += ogd.wall;
        }
        split_json = format!(
            "{{\"groups_opened\":{take},\"calls\":{calls},\"bytes\":{bytes},\"nodes\":{nodes},\"budget_charge\":{charge},\"wall_ms\":{:.3},\"wall_delayed_ms\":{:.3},\"publish_ms\":{publish_ms}}}",
            split_wall_fast.as_secs_f64() * 1e3,
            split_wall_slow.as_secs_f64() * 1e3,
        );
    }

    let shape_json = shape.map_or_else(
        || "null".to_owned(),
        |s| {
            format!(
                "{{\"groups\":{},\"depth\":{},\"branch\":{},\"files_per_dir\":{},\"file_bytes\":{},\"dup_permille\":{},\"prefix_bits_min\":{}}}",
                s.groups, s.depth, s.branch, s.files_per_dir, s.file_bytes, s.dup_permille, s.prefix_bits
            )
        },
    );
    let json = format!(
        concat!(
            "{{\"row\":\"{name}\",\"label\":\"deterministic fixture, in-process InMemory store, store calls not HTTP\",",
            "\"shape\":{shape},\"files\":{files},\"top_level_groups\":{groups},",
            "\"publish\":{{\"ms\":{pms},\"bins_uploaded\":{bins},\"shards_total\":{st},\"prefix_bits\":{pb},\"novel_objects\":{novel}}},",
            "\"open\":{{\"calls\":{oc},\"bytes\":{ob},\"by_op\":{oj},\"inflight_high_water\":{h0},",
            "\"shards\":{sh},\"binmap_entries\":{en},\"structure_nodes\":{nd},\"meta_bytes\":{mb},\"node_bytes\":{nb},",
            "\"budget_charge\":{bc},\"budget_fraction\":{bf:.4},\"rss_delta_kib\":{rss},",
            "\"wall_ms\":{w0:.3},\"delay_ms\":{dl},\"wall_delayed_ms\":{wd:.3},\"inflight_high_water_delayed\":{hd},\"sequential_rtts_est\":{sr:.1},\"sequential_waves\":{wv}}},",
            "\"touch\":{{\"permille\":{tp},\"files_read\":{tr},\"calls\":{tc},\"bytes\":{tb}}},",
            "\"split\":{split}}}"
        ),
        name = name,
        shape = shape_json,
        files = files.len(),
        groups = groups.len(),
        pms = flat.publish_ms,
        bins = flat.bins_uploaded,
        st = flat.shards_total,
        pb = flat.prefix_bits,
        novel = flat.novel_objects,
        oc = open_calls,
        ob = open_bytes,
        oj = open_json,
        h0 = high_fast,
        sh = r.shards,
        en = r.entries,
        nd = r.nodes,
        mb = r.meta_bytes,
        nb = r.node_bytes,
        bc = r.budget_charge,
        bf = ratio(r.budget_charge, METADATA_BUDGET_BYTES),
        rss = rss.map_or_else(|| "null".to_owned(), |v| v.to_string()),
        w0 = wall_fast.as_secs_f64() * 1e3,
        dl = delay.as_millis(),
        wd = wall_slow.as_secs_f64() * 1e3,
        hd = high_slow,
        sr = seq_rtts,
        wv = waves,
        tp = touch_permille,
        tr = touched,
        tc = touch_calls,
        tb = touch_bytes,
        split = split_json,
    );
    Row {
        json,
        open_calls,
        open_get_meta,
        open_bin_ranges: r.nodes,
        shards: r.shards,
        touch_calls,
    }
}

fn measure_shape(shape: &Shape) -> Row {
    let scratch = ScratchDir::new("src");
    let source = scratch.path("source");
    let files = build_tree(&source, shape);
    assert_eq!(files.len() as u64, shape.files());
    let groups = top_level(&source);
    measure(
        &shape.name,
        &source,
        &files,
        &groups,
        Some(shape),
        shape.prefix_bits,
    )
}

fn top_level(root: &Path) -> Vec<String> {
    let mut g: Vec<String> = std::fs::read_dir(root)
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    g.sort();
    g
}

fn emit(row: &Row) {
    println!("SCALE-ROW {}", row.json);
    if let Ok(out) = std::env::var("GRANARY_SCALE_OUT") {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&out)
            .unwrap_or_else(|e| panic!("{out}: {e}"));
        writeln!(f, "{}", row.json).unwrap_or_else(|e| panic!("{e}"));
    }
}

/// The sweep's default rows: path count at fixed shape, then depth and
/// fan-out at a fixed path count, then shards and bins.
const DEFAULT_ROWS: &str = concat!(
    "n1k,10,1,10,10,600,0,0;",
    "n10k,100,1,10,10,600,0,0;",
    "n30k,300,1,10,10,600,0,0;",
    "n100k,1000,1,10,10,600,0,0;",
    "deep0-10k,100,0,1,100,600,0,0;",
    "deep3-10k,10,3,10,1,600,0,0;",
    "wide-10k,1,1,4,2500,600,0,0;",
    "dup90-10k,100,1,10,10,600,900,0;",
    "shards4-10k,100,1,10,10,600,0,2;",
    "shards64-10k,100,1,10,10,600,0,6;",
    "bins-10k-big,100,1,10,10,40000,0,0"
);

// ------------------------------------------------------------- rows

/// The fast row, in the normal suite: a small tree, and the properties
/// the sweep's numbers rest on.
#[test]
fn open_fetches_whole_namespace_metadata_before_first_use() {
    let small = Shape::parse("fast,8,1,3,4,300,0,0");
    let big = Shape::parse("fast-2x,16,1,3,4,300,0,0");
    let a = measure_shape(&small);
    let b = measure_shape(&big);
    // Index, table, every shard and the sheaf, before any read.
    assert_eq!(a.open_get_meta, 3 + a.shards);
    // Every structure node is fetched on open, and only those: doubling
    // the namespace roughly doubles them, while the touched sample's
    // reads are separate calls that come after.
    assert!(a.open_bin_ranges > 0);
    assert!(
        b.open_bin_ranges > a.open_bin_ranges * 3 / 2,
        "structure fetched on open grows with the namespace: {} vs {}",
        a.open_bin_ranges,
        b.open_bin_ranges
    );
    assert!(a.touch_calls > 0, "touched files cost reads after open");
    assert!(b.open_calls > a.open_calls);
    emit(&a);
    emit(&b);
}

#[test]
#[ignore = "sweep: run explicitly, see the module doc"]
fn metadata_scale_sweep() {
    if let Ok(src) = std::env::var("GRANARY_SCALE_SOURCE") {
        let source = PathBuf::from(&src);
        let files = list_files(&source);
        let groups = top_level(&source);
        let name = std::env::var("GRANARY_SCALE_NAME").unwrap_or_else(|_| "source".to_owned());
        let prefix_bits = u8::try_from(env_u64("GRANARY_SCALE_PREFIX_BITS", 0)).unwrap_or(0);
        emit(&measure(&name, &source, &files, &groups, None, prefix_bits));
        return;
    }
    let rows = match std::env::var("GRANARY_SCALE_ROWS") {
        Ok(v) if v != "default" => v,
        _ => DEFAULT_ROWS.to_owned(),
    };
    for row in rows.split(';').filter(|r| !r.trim().is_empty()) {
        emit(&measure_shape(&Shape::parse(row)));
    }
}

/// `num / den` for reporting; the counts here are far below 2^52.
#[expect(
    clippy::cast_precision_loss,
    reason = "report-only ratio of small counts"
)]
fn ratio(num: u64, den: u64) -> f64 {
    num as f64 / den as f64
}
