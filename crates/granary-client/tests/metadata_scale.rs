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
//! - binmap entries, structure range calls and compressed frame bytes;
//! - peak concurrent calls, wall time with and without the per-call
//!   delay, and groups of reads connected by overlapping spans;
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
//! each `name,groups,depth,branch,files_per_dir,file_bytes,dup_permille,prefix_bits`
//! with an optional ninth field, `name_len`, that pads every generated
//! directory and file name to at least that many bytes (0, the default,
//! leaves them unpadded; at most `NAME_MAX`).
//! `GRANARY_SCALE_SOURCE=<dir>` publishes an existing directory instead
//! (one row; groups are its top-level entries). `GRANARY_SCALE_DELAY_MS`
//! (default 2) sets the emulated per-call delay, `GRANARY_SCALE_TOUCH`
//! (default 50, per mille) the touched-file sample, and
//! `GRANARY_SCALE_GROUP_TOUCH` (default 1) how many group volumes the
//! split comparison opens.

#![cfg(unix)]
#![expect(
    clippy::disallowed_methods,
    reason = "measurement fixtures use bare fs calls on their own scratch directories"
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
use granary_core::manifest::name::NAME_MAX;
use granary_core::root::{Timestamp, VolumeName};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};
use granary_store::backend::GranaryStore;
use granary_store::crypto::SigningKey;
use object_store::memory::InMemory;

use granary_client::{Policy, PublishedRevision, RootVerifier, Store};

#[expect(
    dead_code,
    reason = "this suite's wrapper also removes read-only directories"
)]
mod scratch;

// ------------------------------------------------------------- constants

const KEY_SEED: [u8; 32] = [0xD4; 32];
const WRITER: [u8; 16] = *b"metadata-scale01";
const PUBLISHED_AT: i64 = 1_765_400_000;
const FLAT: &str = "scale-flat";

// ------------------------------------------------------------- scratch

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|e| panic!("{e}"));
        Self::new_in(&base, tag)
    }

    fn new_in(base: &Path, tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let prefix = format!("granary-metadata-scale-{tag}");
        Self(
            scratch::create_private(base, &prefix, &COUNTER)
                .unwrap_or_else(|(dir, e)| panic!("create {}: {e}", dir.display())),
        )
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

const SCALE_SCRATCH_UMASK_CHILD: &str = "GRANARY_SCALE_SCRATCH_UMASK_CHILD";
const SCALE_SCRATCH_CHILD_ARGS: [&str; 4] = [
    "--ignored",
    "--exact",
    "scale_scratch_permissions_in_child",
    "--nocapture",
];

#[track_caller]
fn run_scale_scratch_child(mask: &str) {
    let parent = ScratchDir::new_in(&std::env::temp_dir(), "permissions-parent");
    // A Linux default POSIX ACL can override umask for newly created directories.
    #[cfg(target_os = "linux")]
    match rustix::fs::removexattr(&parent.0, "system.posix_acl_default") {
        Ok(()) | Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => {}
        Err(error) => panic!("clear default ACL on {}: {error}", parent.0.display()),
    }

    // The shell sets a known umask in the subprocess before starting libtest.
    let output = std::process::Command::new("/bin/sh")
        .args(["-c", "umask \"$1\" && shift && exec \"$@\"", "sh", mask])
        .arg(std::env::current_exe().unwrap_or_else(|e| panic!("locate test executable: {e}")))
        .args(SCALE_SCRATCH_CHILD_ARGS)
        .env(SCALE_SCRATCH_UMASK_CHILD, mask)
        .env("TMPDIR", &parent.0)
        .output()
        .unwrap_or_else(|e| panic!("run scratch permission test: {e}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let witness = format!("verified scratch directory mode 700 with umask {mask}");
    assert!(
        output.status.success() && stdout.contains(&witness),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn scale_scratch_directory_is_private() {
    run_scale_scratch_child("000");
}

#[test]
fn scale_scratch_child_preserves_umask() {
    run_scale_scratch_child("022");
    run_scale_scratch_child("077");
}

#[test]
#[ignore = "the scratch tests run this in a child with its own umask"]
fn scale_scratch_permissions_in_child() {
    use nix::sys::stat::{Mode, umask};
    use std::os::unix::fs::PermissionsExt as _;

    // Ignore bulk runs of ignored tests, even when they inherit the marker.
    if !std::env::args_os().skip(1).eq(SCALE_SCRATCH_CHILD_ARGS) {
        return;
    }

    let expected = match std::env::var(SCALE_SCRATCH_UMASK_CHILD).as_deref() {
        Ok("000") => Mode::empty(),
        Ok("022") => Mode::S_IWGRP | Mode::S_IWOTH,
        Ok("077") => Mode::S_IRWXG | Mode::S_IRWXO,
        _ => return,
    };
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    if expected.is_empty() {
        let plain = std::env::temp_dir().join("plain");
        std::fs::create_dir(&plain).unwrap();
        assert_ne!(
            mode(&plain) & 0o077,
            0,
            "plain create_dir under umask 000 must grant group or other permissions"
        );
    }

    let before = umask(expected).bits();
    assert_eq!(
        before,
        expected.bits(),
        "scratch child started with umask {before:03o}"
    );
    let scratch = ScratchDir::new("permissions");
    let after = umask(expected).bits();
    assert_eq!(
        after, before,
        "scratch allocation changed umask from {before:03o} to {after:03o}"
    );

    let directory_mode = mode(&scratch.0);
    assert_eq!(
        directory_mode, 0o700,
        "scratch directory mode was {directory_mode:o}"
    );

    println!("verified scratch directory mode {directory_mode:o} with umask {after:03o}");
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

#[expect(
    clippy::disallowed_methods,
    reason = "the scale harness measures wall time and overlap of real store calls"
)]
fn sample_time() -> Instant {
    Instant::now()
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
    /// A chain of overlapping spans forms one group even when its first
    /// and last calls are sequential. This cannot measure critical-path depth.
    fn overlap_groups(&self) -> u64 {
        let mut spans = lock(&self.spans).clone();
        spans.sort();
        let mut groups = 0;
        let mut end: Option<Instant> = None;
        for (s, e) in spans {
            match end {
                Some(cur) if s <= cur => end = Some(cur.max(e)),
                _ => {
                    groups += 1;
                    end = Some(e);
                }
            }
        }
        groups
    }

    fn enter(&self) {
        let now = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
        self.high_water.fetch_max(now, Ordering::SeqCst);
    }

    fn leave(&self, start: Instant, op: &'static str, bytes: usize) {
        lock(&self.spans).push((start, sample_time()));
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
        let start = sample_time();
        self.stats.enter();
        if !self.delay.is_zero() {
            #[expect(
                clippy::disallowed_methods,
                reason = "the delayed measurement models one round trip per store call"
            )]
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
        if r.is_ok() {
            lock(&self.stats.meta_sizes).push(n);
        }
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
/// directory. `dup_permille` of the files are drawn from 16 shared bodies.
/// Unshared bodies begin with the unpadded path, truncated if necessary to
/// `file_bytes.max(1)` bytes. Every generated name is padded to at least
/// `name_len` bytes.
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
    name_len: u32,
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
            name: row_name((*f.first().unwrap_or(&"row")).to_owned()),
            groups: n(1),
            depth: n(2),
            branch: n(3),
            files_per_dir: n(4),
            file_bytes: n(5),
            dup_permille: n(6),
            prefix_bits: u8::try_from(n(7)).unwrap_or_else(|e| panic!("{e}")),
            name_len: f.get(8).map_or(0, |_| {
                let len = n(8);
                assert!(
                    len as usize <= NAME_MAX,
                    "row {row:?}: name_len {len} is above NAME_MAX ({NAME_MAX})"
                );
                len
            }),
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

/// Appends deterministic lowercase filler before the suffix to reach at
/// least `len` bytes. Every stem ends in a digit and the filler has none, so
/// padded names stay distinct.
fn padded(stem: &str, suffix: &str, len: u32) -> String {
    let fill = (len as usize).saturating_sub(stem.len() + suffix.len());
    let mut x = stem.bytes().fold(0x6e61_6d65, |h, b| mix(h ^ u64::from(b)));
    let filler: String = (0..fill)
        .map(|_| {
            x = mix(x);
            char::from(b'a' + u8::try_from(x % 26).unwrap_or(0))
        })
        .collect();
    format!("{stem}{filler}{suffix}")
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
            // `plain` is the unpadded path. It labels each body, so file
            // contents do not depend on `name_len`.
            let mut plain = vec![group.clone()];
            let mut rel = vec![padded(&group, "", shape.name_len)];
            let mut rest = leaf;
            for _ in 0..shape.depth {
                let stem = format!("d{}", rest % u64::from(shape.branch));
                rel.push(padded(&stem, "", shape.name_len));
                plain.push(stem);
                rest /= u64::from(shape.branch);
            }
            let dir = rel.iter().fold(root.to_path_buf(), |p, c| p.join(c));
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
            for i in 0..shape.files_per_dir {
                let name = padded(&format!("m{i}"), ".py", shape.name_len);
                let mut label = plain.clone();
                label.push(format!("m{i}.py"));
                std::fs::write(dir.join(&name), body(shape, index, &label.join("/")))
                    .unwrap_or_else(|e| panic!("{e}"));
                let mut path = rel.clone();
                path.push(name);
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
    let t0 = sample_time();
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
    let t0 = sample_time();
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

/// Store traffic before first use, including any speculative range reads.
struct Fetched {
    shards: u64,
    entries: u64,
    ranges: u64,
    meta_bytes: u64,
    compressed_bytes: u64,
}

fn fetched(stats: &Stats, published_shards: u64) -> Fetched {
    // The preamble reads index, table, all published shards, then sheaf.
    // On refusal the completed prefix may end anywhere in the shard list.
    let sizes = lock(&stats.meta_sizes);
    let shard_sizes = sizes
        .iter()
        .skip(2)
        .take(usize::try_from(published_shards).unwrap_or(usize::MAX));
    let shards = shard_sizes.len() as u64;
    let entries: u64 = shard_sizes
        .map(|s| (s.saturating_sub(BINMAP_FIXED_HEADER_LEN) / SHARD_ENTRY_LEN) as u64)
        .sum();
    Fetched {
        shards,
        entries,
        ranges: stats.calls("get_bin_range"),
        meta_bytes: stats.bytes("get_meta"),
        compressed_bytes: stats.bytes("get_bin_range"),
    }
}

fn names(path: &[String]) -> Vec<Name> {
    path.iter()
        .map(|c| Name::new(c.as_bytes().to_vec()).unwrap_or_else(|e| panic!("{c}: {e}")))
        .collect()
}

/// A row name is written into JSON unescaped, so it is limited to
/// characters that need no escaping.
fn row_name(name: String) -> String {
    assert!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "row name {name:?}: use ASCII letters, digits, '-', '_' or '.'"
    );
    name
}

/// Read a deterministic, evenly spread sample of `files`
/// (`touch_permille` of them, rounded down, at least one) through the
/// open revision; return the calls and bytes the reads added and how
/// many files were read.
fn touch(o: &mut Open, files: &[Vec<String>], touch_permille: u64) -> (u64, u64, u64) {
    let calls0 = o.stats.total_calls();
    let bytes0 = o.stats.total_bytes();
    let cancel = AtomicBool::new(false);
    let permille = touch_permille.min(1000);
    // File i is read when the running quota floor(i * permille / 1000)
    // steps up, so exactly floor(n * permille / 1000) files are read.
    let picked = |i: u64| (i + 1) * permille / 1000 > i * permille / 1000;
    let any = (0..files.len() as u64).any(picked);
    let mut read = 0;
    if permille > 0 {
        for (i, f) in files.iter().enumerate() {
            if picked(i as u64) || (!any && i == 0) {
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

#[derive(Clone, Copy)]
struct Measurement {
    delay: Duration,
    touch_permille: u64,
    group_touch: u64,
    split: bool,
}

const FAST: Measurement = Measurement {
    delay: Duration::from_millis(2),
    touch_permille: 50,
    group_touch: 1,
    split: true,
};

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
    published_shards: u64,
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
    measurement: Measurement,
) -> Row {
    let scratch = ScratchDir::new("pub");
    let Measurement {
        delay,
        touch_permille,
        group_touch,
        split,
    } = measurement;
    let mem = Arc::new(InMemory::new());
    let flat = publish(&scratch, &mem, source, FLAT, prefix_bits);

    // Undelayed open: counts, memory proxy, CPU-bound wall time. A
    // refusal (the metadata budget, at the top of the sweep) is a
    // result, recorded with the calls made before it.
    let mut o0 = match try_open(&flat.mem, FLAT, Duration::ZERO) {
        Ok(o) => o,
        Err((error, stats)) => {
            let r = fetched(&stats, flat.shards_total);
            let json = format!(
                "{{\"row\":\"{name}\",\"label\":\"deterministic fixture, in-process InMemory store, store calls not HTTP\",\"files\":{},\"publish\":{{\"ms\":{},\"shards_total\":{},\"prefix_bits\":{},\"novel_objects\":{}}},\"open_refused\":{{\"error\":{:?},\"calls\":{},\"by_op\":{},\"shards_fetched\":{},\"binmap_entries_fetched\":{},\"structure_range_calls\":{},\"compressed_structure_bytes\":{},\"meta_sizes\":{:?}}}}}",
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
                r.ranges,
                r.compressed_bytes,
                lock(&stats.meta_sizes).clone(),
            );
            return Row {
                json,
                ..Row::default()
            };
        }
    };
    let r = fetched(&o0.stats, flat.shards_total);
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
    let overlap_groups = od.stats.overlap_groups();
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
        let mut ranges = 0;
        let mut compressed_bytes = 0;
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
            calls += og.stats.total_calls();
            bytes += og.stats.total_bytes();
            ranges += og.stats.calls("get_bin_range");
            compressed_bytes += og.stats.bytes("get_bin_range");
            split_wall_fast += og.wall;
            drop(og);
            let ogd = open(&smem, &vol, delay);
            split_wall_slow += ogd.wall;
        }
        split_json = format!(
            "{{\"groups_opened\":{take},\"calls\":{calls},\"bytes\":{bytes},\"structure_range_calls\":{ranges},\"compressed_structure_bytes\":{compressed_bytes},\"wall_ms\":{:.3},\"wall_delayed_ms\":{:.3},\"publish_ms\":{publish_ms}}}",
            split_wall_fast.as_secs_f64() * 1e3,
            split_wall_slow.as_secs_f64() * 1e3,
        );
    }

    let shape_json = shape.map_or_else(
        || "null".to_owned(),
        |s| {
            format!(
                "{{\"groups\":{},\"depth\":{},\"branch\":{},\"files_per_dir\":{},\"file_bytes\":{},\"dup_permille\":{},\"prefix_bits_min\":{},\"name_len\":{}}}",
                s.groups, s.depth, s.branch, s.files_per_dir, s.file_bytes, s.dup_permille, s.prefix_bits, s.name_len
            )
        },
    );
    let json = format!(
        concat!(
            "{{\"row\":\"{name}\",\"label\":\"deterministic fixture, in-process InMemory store, store calls not HTTP\",",
            "\"shape\":{shape},\"files\":{files},\"top_level_groups\":{groups},",
            "\"publish\":{{\"ms\":{pms},\"bins_uploaded\":{bins},\"shards_total\":{st},\"prefix_bits\":{pb},\"novel_objects\":{novel}}},",
            "\"open\":{{\"calls\":{oc},\"bytes\":{ob},\"by_op\":{oj},\"inflight_high_water\":{h0},",
            "\"shards\":{sh},\"binmap_entries\":{en},\"structure_range_calls\":{nd},\"meta_bytes\":{mb},\"compressed_structure_bytes\":{nb},",
            "\"rss_delta_kib\":{rss},",
            "\"wall_ms\":{w0:.3},\"delay_ms\":{dl},\"wall_delayed_ms\":{wd:.3},\"inflight_high_water_delayed\":{hd},\"sequential_rtts_est\":{sr:.1},\"overlap_groups\":{wv}}},",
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
        nd = r.ranges,
        mb = r.meta_bytes,
        nb = r.compressed_bytes,
        rss = rss.map_or_else(|| "null".to_owned(), |v| v.to_string()),
        w0 = wall_fast.as_secs_f64() * 1e3,
        dl = delay.as_millis(),
        wd = wall_slow.as_secs_f64() * 1e3,
        hd = high_slow,
        sr = seq_rtts,
        wv = overlap_groups,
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
        open_bin_ranges: r.ranges,
        published_shards: flat.shards_total,
        touch_calls,
    }
}

fn measure_shape(shape: &Shape, measurement: Measurement) -> Row {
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
        measurement,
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
    let small = Shape::parse("fast,8,1,3,4,300,0,2");
    let big = Shape::parse("fast-2x,16,1,3,4,300,0,2");
    let a = measure_shape(&small, FAST);
    let b = measure_shape(&big, FAST);
    // Index, table, every shard and the sheaf, before any read.
    for row in [&a, &b] {
        assert_eq!(row.open_get_meta, 3 + row.published_shards);
    }
    // Doubling the namespace roughly doubles the open's structure reads.
    assert!(a.open_bin_ranges > 0);
    assert!(
        b.open_bin_ranges > a.open_bin_ranges * 3 / 2,
        "structure fetched on open grows with the namespace: {} vs {}",
        a.open_bin_ranges,
        b.open_bin_ranges
    );
    assert!(a.touch_calls > 0, "touched files cost reads after open");
    assert!(b.open_calls > a.open_calls);
    println!("SCALE-ROW {}", a.json);
    println!("SCALE-ROW {}", b.json);
}

/// A row's ninth field pads every generated name, so a long-name tree
/// can be repeated with the sweep; without it, names keep their length.
#[test]
fn row_name_length_pads_every_generated_name() {
    for (row, name_len) in [
        ("names,3,2,2,2,40,0,0,120", 120),
        ("names-plain,3,2,2,2,40,0,0", 0),
        ("names-zero,3,2,2,2,40,0,0,0", 0),
        ("names-short,1,1,11,11,40,0,0,10", 10),
        ("names-max,1,1,11,11,40,0,0,255", 255),
    ] {
        let shape = &Shape::parse(row);
        let scratch = ScratchDir::new("names");
        let source = scratch.path("source");
        let files = build_tree(&source, shape);
        assert_eq!(files.len() as u64, shape.files());
        let mut written = list_files(&source);
        written.sort();
        let mut expected = files.clone();
        expected.sort();
        assert_eq!(written, expected, "{row}: names collide");

        let unpadded = Shape {
            name_len: 0,
            ..shape.clone()
        };
        let originals = build_tree(&scratch.path("unpadded"), &unpadded);
        let group = format!("{:032x}-pkg0", u128::from(mix(0)));
        if shape.depth == 2 {
            assert_eq!(originals[0], [group.as_str(), "d0", "d0", "m0.py"]);
        } else {
            let last = originals
                .last()
                .unwrap_or_else(|| panic!("{row}: no files"));
            assert_eq!(*last, [group.as_str(), "d10", "m10.py"]);
        }
        assert_eq!(files.len(), originals.len());
        for (path, original) in files.iter().zip(&originals) {
            assert_eq!(path.len(), original.len());
            for (component, original) in path.iter().zip(original) {
                assert_eq!(
                    component.len(),
                    original.len().max(name_len),
                    "{row}: {component}"
                );
                let (padded, original) = (Path::new(component), Path::new(original));
                assert_eq!(padded.extension(), original.extension(), "{row}");
                let stem = original.file_stem().and_then(std::ffi::OsStr::to_str);
                let stem = stem.unwrap_or_else(|| panic!("{row}: {}", original.display()));
                assert!(component.starts_with(stem), "{row}: {component}");
            }
        }
    }
}

/// Padding preserves file contents. The digest pins the unpadded fixture's
/// bytes.
#[test]
fn row_name_length_keeps_file_contents() {
    let contents = |row: &str| -> Vec<Vec<u8>> {
        let shape = Shape::parse(row);
        let scratch = ScratchDir::new("contents");
        let source = scratch.path("source");
        build_tree(&source, &shape)
            .iter()
            .map(|f| {
                let path = f.iter().fold(source.clone(), |p, c| p.join(c));
                std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            })
            .collect()
    };
    let plain = contents("contents,2,1,2,3,100,0,0");
    for name_len in [0, 10, 120, 255] {
        let padded = contents(&format!("contents,2,1,2,3,100,0,0,{name_len}"));
        let mut distinct = padded.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), padded.len(), "padded files share contents");
        assert!(
            padded == plain,
            "padding to {name_len} changed file contents"
        );
    }
    assert_eq!(
        GrainId::of(&plain.concat()).to_string(),
        "blake3:82f76bd945f83475d6d2caeef464a46e65e0bf89edb5de60901665293f51af93",
        "unpadded contents changed"
    );
}

#[test]
#[should_panic(expected = "name_len 256 is above NAME_MAX")]
fn row_name_length_above_name_max_is_refused() {
    Shape::parse("names,1,0,1,1,40,0,0,256");
}

#[test]
#[should_panic(expected = "field 8: invalid digit found in string")]
fn row_name_length_must_be_a_number() {
    Shape::parse("names,1,0,1,1,40,0,0,long");
}

#[test]
#[ignore = "sweep: run explicitly, see the module doc"]
fn metadata_scale_sweep() {
    let measurement = Measurement {
        delay: Duration::from_millis(env_u64("GRANARY_SCALE_DELAY_MS", 2)),
        touch_permille: env_u64("GRANARY_SCALE_TOUCH", FAST.touch_permille),
        group_touch: env_u64("GRANARY_SCALE_GROUP_TOUCH", FAST.group_touch),
        split: std::env::var("GRANARY_SCALE_SPLIT").map_or(true, |v| v != "0"),
    };
    if let Ok(src) = std::env::var("GRANARY_SCALE_SOURCE") {
        let source = PathBuf::from(&src);
        let files = list_files(&source);
        let groups = top_level(&source);
        let name =
            row_name(std::env::var("GRANARY_SCALE_NAME").unwrap_or_else(|_| "source".to_owned()));
        let prefix_bits = u8::try_from(env_u64("GRANARY_SCALE_PREFIX_BITS", 0)).unwrap_or(0);
        emit(&measure(
            &name,
            &source,
            &files,
            &groups,
            None,
            prefix_bits,
            measurement,
        ));
        return;
    }
    let rows = match std::env::var("GRANARY_SCALE_ROWS") {
        Ok(v) if v != "default" => v,
        _ => DEFAULT_ROWS.to_owned(),
    };
    for row in rows.split(';').filter(|r| !r.trim().is_empty()) {
        emit(&measure_shape(&Shape::parse(row), measurement));
    }
}
