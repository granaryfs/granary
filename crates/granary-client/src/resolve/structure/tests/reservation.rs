// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Measure per-frame declarations, pooled decoded bytes and demand charges.

use super::*;
use crate::cache::tests::replace_object;
use crate::resolve::{
    self,
    tests::{WalkCache, stamp, volume},
};
use crate::verified_grains::VerifiedGrains;
use granary_core::root;
use granary_store::crypto::SigningKey;

#[derive(Clone, Copy)]
struct Row {
    decoded: usize,
    frame: u32,
    links: usize,
    repeat: bool,
}

impl Row {
    const fn new(decoded: usize, frame: u32, links: usize) -> Self {
        Self {
            decoded,
            frame,
            links,
            repeat: false,
        }
    }

    // One isolated SHAKE256 invocation per fixture. The compressible
    // control runs in the ordinary suite without Python.
    fn targets(self, siblings: usize) -> Vec<u8> {
        if self.repeat {
            return Vec::new();
        }
        let count = siblings * self.links;
        let output = std::process::Command::new("python3")
            .args(["-I", "-S", "-c",
                r"import hashlib, sys
for name in sys.argv[1:]:
    sys.stdout.buffer.write(hashlib.shake_256(name.encode('ascii')).digest(4096).replace(b'\0', b'\1'))"])
            .args((0..count).map(link_name))
            .output().unwrap_or_else(|e| panic!("{e}"));
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), count * 4096);
        output.stdout
    }

    fn entries(self, sibling: usize, targets: &[u8]) -> Vec<DirEntry> {
        let mut entries = Vec::new();
        let target_bytes = self.decoded - 14 - 8 * self.links;
        for i in 0..self.links {
            let index = sibling * self.links + i;
            let len = target_bytes / self.links
                + if i + 1 == self.links {
                    target_bytes % self.links
                } else {
                    0
                };
            let target = if self.repeat {
                vec![b'x'; len]
            } else {
                targets[index * 4096..index * 4096 + len].to_vec()
            };
            entries.push(DirEntry {
                name: Name::new(link_name(index).into_bytes()).unwrap_or_else(|e| panic!("{e}")),
                kind: ManifestEntryKind::Symlink {
                    target: manifest::SymlinkTarget::new(target).unwrap_or_else(|e| panic!("{e}")),
                },
            });
        }
        entries
    }

    fn leaf(self, sibling: usize, targets: &[u8]) -> manifest::BuiltTree {
        let built =
            manifest::build_dir(&self.entries(sibling, targets)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(built.nodes.len(), 1);
        assert_eq!(built.nodes[0].1.len(), self.decoded);
        built
    }
}

const LARGE: Row = Row::new(130_958, 130_979, 32);
const COMPRESSIBLE: Row = Row {
    frame: 155,
    repeat: true,
    ..LARGE
};
const ROWS: [Row; 6] = [
    Row::new(65_486, 65_505, 16),
    Row::new(65_535, 65_554, 16),
    Row::new(65_536, 65_555, 16),
    Row::new(65_537, 65_556, 16),
    LARGE,
    COMPRESSIBLE,
];

fn link_name(index: usize) -> String {
    format!(
        "{}{:03}",
        if index < 1000 { 's' } else { 't' },
        index % 1000
    )
}

#[tokio::test]
#[ignore = "offline reservation measurements, requires Python 3"]
async fn a1_decoded_boundary_and_failed_hint_suppression() {
    for (name, prefetch) in MODES {
        for row in ROWS {
            let mut tree = SeededTree::new();
            let mut codec = GrainCodec::new().unwrap_or_else(|e| panic!("{e}"));
            let leaf = row.leaf(0, &row.targets(1));
            tree.seed_all(&mut codec, &leaf.nodes);
            let id = leaf.root;
            assert_eq!(tree.entries[&id].comp_len, row.frame);
            let mut state = PoolState::default();
            let mut fetch = FetchState::new().unwrap_or_else(|e| panic!("{e:?}"));
            let mut fetcher = Fetcher::new(&tree.seam, &mut fetch);
            let mut scratch = WalkCache::new();
            let mut frontier = prefetch.then(Frontier::default);
            // Only the 155-byte frame expands beyond both the 64 KiB
            // floor and its own compressed length.
            let fits = !prefetch || row.frame != COMPRESSIBLE.frame;
            for pass in 0..2 {
                let admits = prefetch_structure_nodes(
                    &mut fetcher,
                    Some(&mut scratch.cache),
                    &tree.entries,
                    &tree.bins,
                    &mut state.nodes,
                    &mut state.pool,
                    &mut state.used,
                    &mut state.order,
                    &mut state.tried,
                    vec![(id, false)],
                    &state.demoted,
                    frontier.as_mut(),
                )
                .await;
                println!(
                    "A1 decoded={} frame={} {name} pass={pass} admits={admits} pool={} gets={} tried={}",
                    row.decoded,
                    row.frame,
                    state.used,
                    tree.calls(&id),
                    state.tried.contains(&id)
                );
                assert_eq!(admits, usize::from(fits && pass == 0));
                assert_eq!(tree.calls(&id), 1);
                assert_eq!(state.tried.contains(&id), !fits);
                assert_eq!(state.pool.get(&id), fits.then_some(&leaf.nodes[0].1));
                assert_eq!(state.used, if fits { row.decoded as u64 } else { 0 });
                assert_eq!(scratch.cache.get(&id).as_ref(), Some(&leaf.nodes[0].1));
            }
            assert_eq!(fetch.counters().wants_bin, 1);
            assert_eq!(tree.seam.ranges(), (1, u64::from(row.frame)));
            assert_eq!(fetch.counters().cache_hits, 0);
        }
    }
}

const MODES: [(&str, bool); 2] = [("off", false), ("frontier", true)];

#[derive(Default)]
pub(in crate::resolve) struct Peaks {
    pub(in crate::resolve) meta: u64,
    pub(in crate::resolve) retained: u64,
    pub(in crate::resolve) walks: u64,
    pub(in crate::resolve) frontier_walks: u64,
    pub(in crate::resolve) round: u64,
    pub(in crate::resolve) pool: u64,
    pub(in crate::resolve) reserved: u64,
    pub(in crate::resolve) declared: u64,
    // Sum of the current batch's declarations, zero during demand.
    pub(in crate::resolve) hint_charge: u64,
    pub(in crate::resolve) by_extent: BTreeMap<([u8; DIGEST_LEN], u64), u64>,
    by_id: BTreeMap<GrainId, u32>,
    pub(in crate::resolve) active: u64,
    groups: u64,
    decoded: BTreeMap<GrainId, usize>,
}

tokio::task_local! {
    pub(in crate::resolve) static PEAKS: RefCell<Peaks>;
}

#[derive(Debug)]
pub(crate) struct ManifestWalkStats {
    pub(crate) last_rounds: u64,
    pub(crate) peak_reserved: u64,
    pub(crate) walks: u64,
    pub(crate) frontier_walks: u64,
}

pub(crate) fn observe_manifest_walk<T>(f: impl FnOnce() -> T) -> (T, ManifestWalkStats) {
    PEAKS.sync_scope(RefCell::default(), || {
        let result = f();
        let peaks = PEAKS.with(RefCell::take);
        (
            result,
            ManifestWalkStats {
                last_rounds: peaks.round,
                peak_reserved: peaks.reserved,
                walks: peaks.walks,
                frontier_walks: peaks.frontier_walks,
            },
        )
    })
}

struct Fixture {
    tree: SeededTree,
    objects: BTreeMap<GrainId, Vec<u8>>,
    children: Vec<GrainId>,
}

impl Fixture {
    fn siblings(row: Row, n: usize) -> Self {
        let mut objects = BTreeMap::new();
        let mut entries = Vec::new();
        let mut children = Vec::new();
        let targets = row.targets(n);
        for i in 0..n {
            let leaf = row.leaf(i, &targets);
            let name = if n == 1 {
                "d".into()
            } else {
                format!("d{i:02}")
            };
            entries.push(dir_entry(name.as_bytes(), leaf.root));
            children.push(leaf.root);
            objects.extend(leaf.nodes);
        }
        let parent = manifest::build_dir(&entries).unwrap_or_else(|e| panic!("{e}"));
        objects.extend(parent.nodes);
        let fixture = Self::new(objects, parent.root, children);
        for id in &fixture.children {
            assert_eq!(fixture.tree.entries[id].comp_len, row.frame);
        }
        fixture
    }

    fn new(objects: BTreeMap<GrainId, Vec<u8>>, root: GrainId, children: Vec<GrainId>) -> Self {
        let mut tree = SeededTree::new();
        let mut codec = GrainCodec::new().unwrap_or_else(|e| panic!("{e}"));
        for (id, bytes) in &objects {
            assert_eq!(tree.seed(&mut codec, bytes), *id);
        }
        tree.root = root;
        Self {
            tree,
            objects,
            children,
        }
    }
}

async fn walk(
    f: &Fixture,
    prefetch: bool,
    cache: Option<&mut Cache>,
    budget: &mut MetadataBudget,
) -> (Peaks, Result<TreeStats, ResolveError>, u64) {
    let mut state = FetchState::new().unwrap_or_else(|e| panic!("{e:?}"));
    let mut fetcher = Fetcher::new(&f.tree.seam, &mut state);
    let (peaks, result) = PEAKS
        .scope(RefCell::default(), async {
            let result = fetch_tree_structure(
                &mut fetcher,
                cache,
                &f.tree.entries,
                &f.tree.bins,
                &f.tree.root,
                budget,
                prefetch,
                None,
            )
            .await;
            (PEAKS.with(RefCell::take), result)
        })
        .await;
    let result = result.map(|(nodes, stats, visited)| {
        assert_eq!(visited, f.objects.keys().copied().collect());
        assert_eq!(nodes, f.objects);
        let expected = manifest::validate_dir_tree(&f.tree.root, &|id| f.objects.get(id).cloned())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(stats, expected);
        assert_eq!(
            budget.retained_total(),
            f.tree.len.values().sum::<u64>() + 512 * nodes.len() as u64
        );
        stats
    });
    assert!(peaks.reserved <= POOL_CAP_BYTES && peaks.pool <= POOL_CAP_BYTES);
    assert!(peaks.meta <= METADATA_BUDGET_BYTES && peaks.meta >= budget.retained_total());
    (peaks, result, state.counters().cache_hits)
}

#[tokio::test]
#[ignore = "offline reservation measurements, requires Python 3"]
async fn a2_cold_two_node_walk() {
    for row in ROWS {
        for (name, prefetch) in MODES {
            let f = Fixture::siblings(row, 1);
            let mut budget = MetadataBudget::default();
            let (peaks, result, hits) =
                walk(&f, prefetch, Some(&mut WalkCache::new().cache), &mut budget).await;
            let stats = result.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(stats.symlinks, row.links as u64);
            let wide = prefetch && row.frame == COMPRESSIBLE.frame;
            let admitted = prefetch && !wide;
            let root = f.tree.root;
            let child = f.children[0];
            let r = f.tree.entries[&root].comp_len;
            let c = row.frame;
            let counts = f.tree.seam.ranges();
            println!(
                "A2 decoded={} frame={c} {name} {peaks} retained={} ranges={counts:?} hits={hits} R={r}",
                row.decoded,
                budget.retained_total()
            );
            assert_eq!(counts, (2, u64::from(r + c)));
            let charge = if prefetch {
                u64::from(c.max(65_536))
            } else {
                0
            };
            assert_eq!((peaks.declared, peaks.reserved), (charge, charge));
            assert_eq!(hits, u64::from(wide));
            assert_eq!(peaks.round, if admitted { 2 } else { 3 });
            assert_eq!(peaks.pool, if admitted { row.decoded as u64 } else { 0 });
            assert_eq!(peaks.meta, f.tree.len_of(&root) + 512 + 6_423_054);
            assert_eq!(f.tree.calls(&root), 1);
            assert_eq!(f.tree.calls(&child), 1);
        }
    }
}

#[tokio::test]
#[ignore = "offline reservation measurements, requires Python 3"]
async fn a3_window_and_oversized_siblings() {
    // All frontier children fit one batch, even when the last request
    // must wait for a slot in the 32-request window.
    for (n, rounds) in [(1, [3, 2]), (8, [3, 2]), (32, [5, 2]), (33, [5, 2])] {
        for ((name, prefetch), round) in MODES.into_iter().zip(rounds) {
            let f = Fixture::siblings(LARGE, n);
            let mut budget = MetadataBudget::default();
            let (p, result, hits) =
                walk(&f, prefetch, Some(&mut WalkCache::new().cache), &mut budget).await;
            let stats = result.unwrap_or_else(|e| panic!("{e}"));
            let count = n as u64;
            assert_eq!(stats.symlinks, 32 * count);
            let ranges = f.tree.seam.ranges();
            let wire = f.tree.seam.high_water_bytes();
            let r = u64::from(f.tree.entries[&f.tree.root].comp_len);
            println!(
                "A3 n={n} {name} {p} retained={} ranges={ranges:?} hits={hits} R={r} wire={wire}",
                budget.retained_total()
            );
            assert_eq!(ranges, (1 + count, r + count * 130_979));
            assert_eq!(hits, 0);
            assert_eq!(p.round, round);
            assert_eq!(f.tree.calls(&f.tree.root), 1);
            for id in &f.children {
                assert_eq!(f.tree.calls(id), 1);
            }
            let depth = if prefetch {
                count.min(32)
            } else {
                (count - 1).min(10)
            };
            assert_eq!(wire, depth.max(1) * 130_979);
            let charge = if prefetch { 130_979 } else { 6_422_542 };
            let batch = if prefetch { count } else { depth };
            assert_eq!(p.declared, depth * charge);
            assert_eq!(p.reserved, batch * charge);
            assert_eq!(p.pool, batch * 130_958);
        }
    }
}

#[tokio::test]
#[ignore = "offline reservation measurements, requires Python 3"]
async fn a4_validation_stops_before_oversized_sibling() {
    let fault = manifest::encode_grain_list_leaf(&[GrainRef {
        id: GrainId::of(b"misfiled-leaf-grain"),
        unpacked_len: 1,
    }])
    .unwrap_or_else(|e| panic!("{e}"));
    let bad = GrainId::of(&fault);
    let leaf = LARGE.leaf(0, &LARGE.targets(1));
    let id = leaf.root;
    let parent = manifest::build_dir(&[dir_entry(b"a", bad), dir_entry(b"d", id)])
        .unwrap_or_else(|e| panic!("{e}"));
    let root = parent.root;
    let mut objects = BTreeMap::from([(bad, fault)]);
    objects.extend(leaf.nodes);
    objects.extend(parent.nodes);
    for (name, prefetch) in MODES {
        let f = Fixture::new(objects.clone(), root, vec![id]);
        assert_eq!(f.tree.entries[&id].comp_len, LARGE.frame);
        let mut budget = MetadataBudget::default();
        let mut scratch = WalkCache::new();
        let (p, result, hits) = walk(&f, prefetch, Some(&mut scratch.cache), &mut budget).await;
        assert!(
            matches!(result, Err(ResolveError::Tree {
            root: r, source: ValidateError::WrongObjectType {id: failed}
        }) if r == root && failed == bad),
            "{result:?}"
        );
        assert_eq!(hits, 0);
        let wasted = f.tree.calls(&id);
        let decoded = p.decoded.get(&id).copied().unwrap_or_default();
        println!(
            "A4 {name} {p} retained={} ranges={:?} wasted={wasted} decoded={decoded} error={result:?}",
            budget.retained_total(),
            f.tree.seam.ranges()
        );
        assert_eq!(p.round, if prefetch { 2 } else { 3 });
        assert_eq!(wasted, 1);
        assert_eq!(f.tree.calls(&bad), 1);
        assert_eq!(f.tree.calls(&root), 1);
        assert_eq!(
            f.tree.seam.ranges(),
            (
                3,
                f.tree.entries.values().map(|e| u64::from(e.comp_len)).sum()
            )
        );
        assert_eq!(decoded, 130_958);
        if prefetch {
            assert_eq!((p.declared, p.reserved), (196_515, 196_515));
            assert_eq!(p.pool, f.tree.len_of(&bad) + 130_958);
        }
        // Speculation may populate disk even though validation stops before demand.
        assert_eq!(scratch.cache.get(&id).as_ref(), Some(&objects[&id]));
        assert_eq!(
            budget.retained_total(),
            f.tree.len_of(&root) + f.tree.len_of(&bad) + 1024
        );
    }
}

pub(in crate::resolve::structure) fn observe_round(round: u64, pool_used: u64, frontier: bool) {
    let _ = PEAKS.try_with(|peaks| {
        let mut peaks = peaks.borrow_mut();
        if round == 1 {
            peaks.walks += 1;
            peaks.frontier_walks += u64::from(frontier);
            peaks.decoded.clear();
        }
        peaks.round = round;
        peaks.pool = peaks.pool.max(pool_used);
    });
}

impl Peaks {
    pub(in crate::resolve::structure) fn observe_hints(&mut self, wants: &[Want], reserved: u64) {
        self.reserved = self.reserved.max(reserved);
        self.groups += 1;
        self.hint_charge = 0;
        self.by_extent.clear();
        self.by_id.clear();
        for want in wants {
            let Want::BinRange {
                id,
                digest,
                offset,
                unpacked_len,
                ..
            } = want
            else {
                panic!("expected a structure range");
            };
            let charge = u64::from(*unpacked_len);
            self.hint_charge += charge;
            assert!(self.by_extent.insert((*digest, *offset), charge).is_none());
            assert!(self.by_id.insert(*id, *unpacked_len).is_none());
        }
        assert!(self.hint_charge <= reserved);
    }

    // For cold walks both outcomes prove a completed decompression and ID
    // check. Retain only lengths so the probe never holds decoded buffers.
    pub(in crate::resolve::structure) fn observe_results(
        &mut self,
        results: &BTreeMap<GrainId, Result<Vec<u8>, FetchError>>,
    ) {
        assert_eq!(results.len(), self.by_id.len());
        for (id, outcome) in results {
            let charge = self.by_id[id];
            let len = match outcome {
                Ok(bytes) => {
                    assert!(bytes.len() <= charge as usize);
                    bytes.len()
                }
                Err(FetchError::OverDeclared { got, declared, .. }) => {
                    assert_eq!(*declared, charge);
                    assert!(*got > *declared as usize);
                    *got
                }
                Err(e) => panic!("unexpected hint failure: {e:?}"),
            };
            assert!(
                self.decoded.insert(*id, len).is_none(),
                "repeated hint {id}"
            );
        }
    }
}

impl std::fmt::Display for Peaks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "round={} pool={} reserved={} meta={} declared={} groups={}",
            self.round, self.pool, self.reserved, self.meta, self.declared, self.groups
        )
    }
}

// Split at 129/128. Both leaves are ordinary entering hints. In the
// queued case both fit, so the next Need enters "a" with "d" queued
// before the frontier can expand either pooled leaf.
fn ordinary(queued: bool) -> Fixture {
    let mut entries = Vec::new();
    let mut objects = BTreeMap::new();
    let mut missing = None;
    if queued {
        let small = manifest::build_dir(&[]).unwrap_or_else(|e| panic!("{e}"));
        let big = LARGE.leaf(0, &LARGE.targets(1));
        entries.push(dir_entry(b"a", small.root));
        entries.push(dir_entry(b"d", big.root));
        missing = Some((small.root, big.root));
        objects.extend(small.nodes);
        objects.extend(big.nodes);
    }
    for i in entries.len()..if queued { 257 } else { 129 } {
        entries.push(DirEntry {
            name: Name::new(format!("e{i:03}").into_bytes()).unwrap_or_else(|e| panic!("{e}")),
            kind: ManifestEntryKind::Fifo,
        });
    }
    if !queued {
        let wide = Row {
            links: 128,
            ..LARGE
        };
        entries.extend(wide.entries(0, &wide.targets(1)));
    }
    let parent = manifest::build_dir(&entries).unwrap_or_else(|e| panic!("{e}"));
    let root = parent.root;
    let id = missing.map_or(parent.nodes[1].0, |(_, big)| big);
    objects.extend(parent.nodes);
    let f = Fixture::new(objects, root, vec![id]);
    assert_eq!(f.tree.len_of(&id), 130_958);
    assert_eq!(f.tree.entries[&id].comp_len, 130_979);
    let mut cursor = manifest::TreeCursor::new(root);
    assert!(matches!(cursor.resume(&|_| None), Ok(Step::Need(r)) if r == root));
    let mut resident = BTreeMap::from([(root, f.objects[&root].clone())]);
    if let Some((small, _)) = missing {
        resident = f.objects.clone();
        resident.remove(&small);
        resident.remove(&id);
        assert!(
            matches!(cursor.resume(&|i| resident.get(i).cloned()), Ok(Step::Need(i)) if i == small)
        );
        resident.insert(small, f.objects[&small].clone());
    }
    let (hints, _) = hints_for_round(&cursor, &resident, &BTreeMap::new());
    assert!(hints.contains(&(id, queued)));
    f
}

#[tokio::test]
#[ignore = "offline reservation measurements, requires Python 3"]
async fn a5_ordinary_cursor_hints() {
    for queued in [false, true] {
        for (name, prefetch) in MODES {
            let f = ordinary(queued);
            let id = f.children[0];
            let mut budget = MetadataBudget::default();
            let (p, result, hits) =
                walk(&f, prefetch, Some(&mut WalkCache::new().cache), &mut budget).await;
            result.unwrap_or_else(|e| panic!("{e}"));
            let ranges = f.tree.seam.ranges();
            let unique: u64 = f.tree.entries.values().map(|e| u64::from(e.comp_len)).sum();
            println!(
                "A5 queued={queued} {name} {p} retained={} ranges={ranges:?} hits={hits} unique={unique}",
                budget.retained_total()
            );
            assert_eq!(p.decoded.get(&id), Some(&130_958));
            assert_eq!(p.round, 2 + u64::from(queued));
            assert_eq!(ranges, (f.objects.len() as u64, unique));
            assert_eq!(hits, 0);
            for key in f.objects.keys() {
                assert_eq!(f.tree.calls(key), 1);
            }
        }
    }
}

// A compressible child needs no Python fixture and exercises both cache
// paths in the ordinary resolver suite. The demand read must leave it warm.
#[tokio::test]
async fn a_wide_hint_is_cached_before_demand_without_a_second_get() {
    let mut scratch = WalkCache::new();
    for warm in [false, true] {
        let f = Fixture::siblings(COMPRESSIBLE, 1);
        let mut budget = MetadataBudget::default();
        let reads = scratch.cache.count_walk_reads(&f.children[0]);
        let (p, result, hits) = walk(&f, true, Some(&mut scratch.cache), &mut budget).await;
        result.unwrap_or_else(|e| panic!("{e}"));
        // The pre-open hook counts the cold hint's miss as well as
        // demand's verified hit. A warm child gets only the latter.
        assert_eq!(reads(), if warm { 1 } else { 2 });
        assert_eq!((p.round, p.groups, p.pool), (3, u64::from(!warm), 0));
        assert_eq!(f.tree.calls(&f.children[0]), usize::from(!warm));
        assert_eq!(hits, if warm { 2 } else { 1 });
    }
}

#[tokio::test]
async fn degraded_cache_keeps_the_cursor_walk() {
    let mut writer = WalkCache::new();
    for warm in [false, true] {
        for (_, prefetch) in MODES {
            let f = Fixture::siblings(COMPRESSIBLE, 1);
            let child = f.children[0];
            if warm {
                writer.cache.insert(&child, &f.objects[&child]);
            }
            let mut reader = Cache::open(
                writer.cache.root(),
                1024 * 1024 * 1024,
                &crate::overlay_test_support::origin(),
            )
            .unwrap_or_else(|e| panic!("{e}"));
            assert!(reader.is_read_only_degraded());
            let reads = reader.count_walk_reads(&child);
            let (p, result, hits) = walk(
                &f,
                prefetch,
                Some(&mut reader),
                &mut MetadataBudget::default(),
            )
            .await;
            result.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!((p.round, p.groups, p.pool), (3, 0, 0));
            assert_eq!((reads(), hits), (1, u64::from(warm)));
            assert_eq!(f.tree.calls(&f.tree.root), 1);
            assert_eq!(f.tree.calls(&child), usize::from(!warm));
            assert_eq!(f.tree.seam.ranges(), if warm { (1, 68) } else { (2, 223) });
        }
    }
}

// Three small leaves and one whose inline refs alone compress to more
// than 64 KiB. Only the cold children may contribute to the hint batch.
#[tokio::test]
async fn frontier_reserves_the_large_frame_and_skips_cached_small_nodes() {
    for warm in [false, true] {
        let (root, leaves, bytes) = four_subdirs(0);
        let children = leaves.each_ref().map(|(id, _)| *id);
        let mut objects = BTreeMap::from(leaves);
        objects.insert(root, bytes);
        let f = Fixture::new(objects, root, children.to_vec());
        let large = children[3];
        let frame = u64::from(f.tree.entries[&large].comp_len);
        assert!(frame > 65_536 && frame < f.tree.len_of(&large));
        let mut scratch = WalkCache::new();
        let mut reads = Vec::new();
        if warm {
            for id in &children[..3] {
                scratch.cache.insert(id, &f.objects[id]);
                reads.push(scratch.cache.count_walk_reads(id));
            }
        }
        let (p, result, hits) = walk(
            &f,
            true,
            Some(&mut scratch.cache),
            &mut MetadataBudget::default(),
        )
        .await;
        result.unwrap_or_else(|e| panic!("{e}"));
        let charge = if warm { frame } else { frame + 3 * 65_536 };
        assert_eq!((p.groups, p.declared, p.reserved), (1, charge, charge));
        assert_eq!(p.decoded.get(&large), Some(&f.objects[&large].len()));
        assert_eq!(f.tree.calls(&large), 1);
        // The large leaf exceeds its declaration and is read on demand.
        assert_eq!(hits, if warm { 4 } else { 1 });
        for read in reads {
            assert_eq!(read(), 1);
        }
        for id in &children[..3] {
            assert_eq!(p.decoded.contains_key(id), !warm);
            assert_eq!(f.tree.calls(id), usize::from(!warm));
        }
    }
}

// A healthy object outside the writer index (a crash before its journal
// record, or past the rebuild's adoption cap) is still in the cache. The
// frontier leaves it to demand, which reads and verifies it once.
#[tokio::test]
async fn frontier_leaves_an_unindexed_cached_node_to_demand() {
    let f = Fixture::siblings(COMPRESSIBLE, 1);
    let child = f.children[0];
    let mut scratch = WalkCache::new();
    crate::cache::tests::plant_unindexed_object(&scratch.scratch.0, &child, &f.objects[&child]);
    let reads = scratch.cache.count_walk_reads(&child);
    let (p, result, hits) = walk(
        &f,
        true,
        Some(&mut scratch.cache),
        &mut MetadataBudget::default(),
    )
    .await;
    result.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(f.tree.calls(&child), 0);
    assert_eq!((reads(), hits, p.groups), (1, 1, 0));
}

// A cached file that is empty or whose size contradicts its record is worth
// fetching ahead.
// The fetch still reads the cache first, so a good file that has only a wrong
// record needs no request.
#[tokio::test]
async fn frontier_fetches_a_node_whose_cached_size_contradicts_its_record() {
    let f = Fixture::siblings(COMPRESSIBLE, 1);
    let child = f.children[0];
    let good = &f.objects[&child];
    for (planted, recorded, gets) in [
        (&good[..5], Some(good.len()), 1),
        (&[][..], Some(good.len()), 1),
        (&[][..], None, 1),
        (&good[..], Some(5), 0),
    ] {
        let mut scratch = WalkCache::new();
        replace_object(&scratch.scratch.0, &child, Some(planted));
        if let Some(size) = recorded {
            scratch
                .cache
                .record_insert_for_test(&child, u32::try_from(size).unwrap());
        }
        let before = f.tree.calls(&child);
        let (p, result, _) = walk(
            &f,
            true,
            Some(&mut scratch.cache),
            &mut MetadataBudget::default(),
        )
        .await;
        result.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(p.groups, 1, "planted {} bytes", planted.len());
        assert_eq!(f.tree.calls(&child) - before, gets);
        assert_eq!(scratch.cache.get(&child).as_ref(), Some(good));
    }
}

#[tokio::test]
async fn frontier_leaves_a_frame_above_the_node_ceiling_to_demand() {
    let mut f = Fixture::siblings(COMPRESSIBLE, 1);
    let child = f.children[0];
    // The bin cannot supply this extent. Only demand should discover that.
    let width = MANIFEST_NODE_MAX_BYTES + 1;
    f.tree
        .entries
        .get_mut(&child)
        .unwrap_or_else(|| panic!("missing child"))
        .comp_len = width;
    let (p, result, hits) = walk(
        &f,
        true,
        Some(&mut WalkCache::new().cache),
        &mut MetadataBudget::default(),
    )
    .await;
    assert!(matches!(result, Err(ResolveError::Missing { id, .. }) if id == child));
    assert_eq!(
        (p.round, p.groups, p.reserved, p.declared, hits),
        (2, 0, 0, 0, 0)
    );
    assert_eq!(f.tree.calls(&child), 1);
    assert_eq!(f.tree.seam.ranges(), (2, 68 + u64::from(width)));
}

#[tokio::test]
#[ignore = "offline reservation measurements, requires Python 3"]
async fn a6_warm_oversized_child() {
    for (name, prefetch) in MODES {
        let f = Fixture::siblings(LARGE, 1);
        let id = f.children[0];
        let mut budget = MetadataBudget::default();
        let mut scratch = WalkCache::new();
        scratch.cache.insert(&id, &f.objects[&id]);
        let reads = scratch.cache.count_walk_reads(&id);
        let (p, result, hits) = walk(&f, prefetch, Some(&mut scratch.cache), &mut budget).await;
        result.unwrap_or_else(|e| panic!("{e}"));
        let reads = reads();
        let ranges = f.tree.seam.ranges();
        println!(
            "A6 {name} {p} retained={} ranges={ranges:?} reads={reads} hits={hits}",
            budget.retained_total()
        );
        assert_eq!(f.tree.calls(&id), 0);
        assert_eq!(
            ranges,
            (1, u64::from(f.tree.entries[&f.tree.root].comp_len))
        );
        // Each hit requires a successful Cache::get, which reads the object
        // and compares GrainId::of(&buf) with the requested ID exactly once.
        assert_eq!((reads, hits), (1, 1));
        assert_eq!(p.round, 3);
        assert_eq!(p.pool, 0);
    }
}

// With frontier prefetch disabled and no cache, the ordinary cursor walk
// demands the parent and child extents at full charge.
#[tokio::test]
async fn ordinary_walk_demands_parent_then_child_without_frontier_requests() {
    let f = Fixture::siblings(COMPRESSIBLE, 1);
    let (p, result, hits) = walk(&f, false, None, &mut MetadataBudget::default()).await;
    result.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((p.round, p.groups, p.pool, hits), (3, 0, 0, 0));
    assert_eq!(f.tree.calls(&f.tree.root), 1);
    assert_eq!(f.tree.calls(&f.children[0]), 1);
    assert_eq!(f.tree.seam.ranges(), (2, 223));
}

#[tokio::test]
async fn reduced_prefetch_pipelines_two_hundred_small_frontier_hints() {
    let mut entries = Vec::new();
    let mut objects = BTreeMap::new();
    for i in 0..200 {
        let (id, bytes) = one_leaf_dir(i, 1, 1);
        assert!(bytes.len() <= 65_536);
        entries.push(dir_entry(format!("d{i:03}").as_bytes(), id));
        objects.insert(id, bytes);
    }
    let parent = manifest::build_dir(&entries).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(parent.nodes.len(), 1);
    objects.extend(parent.nodes);
    let f = Fixture::new(objects, parent.root, Vec::new());
    let mut budget = MetadataBudget::default();
    let mut scratch = WalkCache::new();
    let (p, result, hits) = walk(&f, true, Some(&mut scratch.cache), &mut budget).await;
    result.unwrap_or_else(|e| panic!("{e}"));
    let ranges = f.tree.seam.ranges();
    println!("small n=200 prefetch-reduced {p} ranges={ranges:?} hits={hits}");
    assert_eq!(p.decoded.len(), 200);
    assert_eq!(
        (p.round, p.groups, p.declared, ranges.0),
        (2, 1, 2_097_152, 201)
    );
    assert_eq!(hits, 0);
}

// Without a writable cache a wide verified hint has nowhere to wait for
// demand, so the option keeps the cursor walk: one GET per node.
#[tokio::test]
async fn a_cacheless_walk_keeps_the_cursor_walk() {
    let f = Fixture::siblings(COMPRESSIBLE, 1);
    let (p, result, hits) = walk(&f, true, None, &mut MetadataBudget::default()).await;
    result.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((p.round, p.groups, p.pool, hits), (3, 0, 0, 0));
    assert_eq!(f.tree.calls(&f.children[0]), 1);
    assert_eq!(f.tree.seam.ranges(), (2, 223));
}

/// Prepare the fixture's tree as `gran publish` does, over an empty volume.
async fn prepared(
    store: &FakeSeam,
    f: &Fixture,
    key: &SigningKey,
) -> Result<crate::Prepared, crate::PublishError> {
    crate::prepare_from_manifest(
        store,
        &VerifiedGrains::new(&f.objects),
        f.tree.root,
        crate::HarvestStats::default(),
        &volume(),
        key,
        &granary_core::identity::WriterIdentity::from_bytes([0x15; 16]),
        stamp(),
        crate::Policy::default(),
    )
    .await
}

async fn published(f: &Fixture, key: &SigningKey) -> (FakeSeam, Vec<u8>) {
    let mut store = FakeSeam::default();
    store.accept_writes = true;
    let prepared = prepared(&store, f, key)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let bytes = prepared.root_bytes.clone();
    let summary = crate::publish::commit(&store, prepared)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(summary.novel_objects, f.objects.len() as u64);
    assert_eq!(summary.seq, 1);
    assert!(summary.hint_written);
    store.accept_writes = false;
    (store, bytes)
}

/// A directory with one file whose grain list is spilled into its own node.
fn spilled_file() -> Fixture {
    let mut objects = BTreeMap::new();
    let refs: Vec<_> = (0..=manifest::FILE_INLINE_MAX_REFS)
        .map(|i| {
            let grain = i.to_be_bytes().to_vec();
            let id = GrainId::of(&grain);
            objects.insert(id, grain);
            manifest::GrainRef {
                id,
                unpacked_len: 4,
            }
        })
        .collect();
    let list = manifest::build_grain_list(&refs).unwrap();
    let parent = manifest::build_dir(&[DirEntry {
        name: Name::new(b"f".to_vec()).unwrap(),
        kind: ManifestEntryKind::File {
            exec: false,
            size: 4 * refs.len() as u64,
            grains: manifest::FileGrains::Spill {
                grain_count: u32::try_from(refs.len()).unwrap(),
                root: list.root,
            },
        },
    }])
    .unwrap();
    objects.extend(list.nodes);
    objects.extend(parent.nodes);
    Fixture::new(objects, parent.root, vec![list.root])
}

/// 96 folders of 32 symlinks each, with nodes of about 128 KiB.
fn wide() -> Fixture {
    let mut objects = BTreeMap::new();
    let mut folders = Vec::new();
    for folder in 0..96 {
        let links: Vec<_> = (0..32)
            .map(|link| DirEntry {
                name: Name::new(format!("s{folder:02}{link:02}").into_bytes()).unwrap(),
                kind: ManifestEntryKind::Symlink {
                    target: manifest::SymlinkTarget::new(vec![b'x'; 4_000]).unwrap(),
                },
            })
            .collect();
        let leaf = manifest::build_dir(&links).unwrap();
        folders.push(dir_entry(format!("d{folder:02}").as_bytes(), leaf.root));
        objects.extend(leaf.nodes);
    }
    let parent = manifest::build_dir(&folders).unwrap();
    objects.extend(parent.nodes);
    Fixture::new(objects, parent.root, Vec::new())
}

/// `gran publish` and a resolve charge the same total for the same version.
/// The publisher never admits a version that the resolve refuses. It refuses
/// one that the resolve admits only within one node's size of the budget,
/// because it takes the smallest node last. A refusal uploads nothing.
/// The highest total is the sheaf read's for the two small versions, and
/// the last structure node's for the wide one. Case count 3.
#[tokio::test]
async fn a_publisher_never_admits_a_version_that_a_resolve_refuses() {
    use crate::PublishError;
    use crate::resolve::publisher;

    let key = SigningKey::from_seed(&[0x54; 32]).unwrap();
    let verifier = resolve::RootVerifier::trusting(*key.public_key()).unwrap();
    for (what, f, by_nodes) in [
        ("one folder", Fixture::siblings(COMPRESSIBLE, 1), false),
        ("spilled file", spilled_file(), false),
        ("wide", wide(), true),
    ] {
        let (store, bytes) = published(&f, &key).await;
        let charged = publisher::total();
        let read = async |start: u64| {
            let mut budget = MetadataBudget {
                retained_bytes: start,
                ..MetadataBudget::default()
            };
            let mut state = FetchState::new().unwrap();
            let vol = volume();
            let (raw, doc) = resolve::resolve_root(&store, None, None, vol.as_str(), 1, &verifier)
                .await
                .unwrap();
            assert_eq!(raw, bytes);
            PEAKS
                .scope(RefCell::default(), async {
                    resolve::preamble(
                        &mut Fetcher::new(&store, &mut state),
                        None,
                        vol.as_str(),
                        raw,
                        doc,
                        &mut budget,
                        false,
                    )
                    .await
                    .map(|_| (budget.retained_total(), PEAKS.with(RefCell::take).meta))
                })
                .await
        };
        let (total, highest) = read(0).await.unwrap();
        assert_eq!(charged, total, "{what}");
        let lengths = || {
            f.objects
                .values()
                .filter(|bytes| granary_core::encoding::open_envelope(bytes).is_ok())
                .map(|bytes| bytes.len() as u64)
        };
        let (least, most) = (lengths().min().unwrap(), lengths().max().unwrap());
        let last_node = total - least + u64::from(manifest::MANIFEST_NODE_MAX_BYTES);
        assert_eq!(last_node > highest, by_nodes, "premise: {what}");
        let publisher_highest = highest.max(last_node);
        assert!(publisher_highest - highest < most, "{what}");
        let (stricter, limit) = (
            METADATA_BUDGET_BYTES - publisher_highest,
            METADATA_BUDGET_BYTES - highest,
        );
        for start in [0, stricter, stricter + 1, limit, limit + 1] {
            let mut target = FakeSeam::default();
            target.accept_writes = true;
            let _start = publisher::start_at(start);
            match prepared(&target, &f, &key).await {
                Ok(_) => assert!(start <= stricter, "{what} from {start}"),
                Err(PublishError::MetadataBudgetExceeded { attempted }) => {
                    assert!(start > stricter, "{what} from {start}");
                    assert!(attempted > METADATA_BUDGET_BYTES, "{what} from {start}");
                    assert_eq!(target.written(), 0, "{what} from {start}");
                }
                Err(other) => panic!("{what} from {start}: {other}"),
            }
            match read(start).await {
                Ok((sum, _)) => assert_eq!((start <= limit, sum), (true, start + total)),
                Err(ResolveError::MetadataBudgetExceeded { .. }) => assert!(start > limit),
                Err(other) => panic!("{what} from {start}: {other}"),
            }
        }
    }
}

#[tokio::test]
#[ignore = "offline reservation measurements, requires Python 3"]
async fn a7_writer_and_resolver_objects() {
    let key = SigningKey::from_seed(&[0x54; 32]).unwrap_or_else(|e| panic!("{e}"));
    let verifier =
        resolve::RootVerifier::trusting(*key.public_key()).unwrap_or_else(|e| panic!("{e}"));
    for row in ROWS {
        let f = Fixture::siblings(row, 1);
        let (store, bytes) = published(&f, &key).await;
        let mut baseline = None;
        for (name, prefetch) in MODES {
            let (before, wire) = store.ranges();
            let mut budget = MetadataBudget::default();
            let mut state = FetchState::new().unwrap_or_else(|e| panic!("{e:?}"));
            let mut fetcher = Fetcher::new(&store, &mut state);
            let vol = volume();
            let (raw, doc) = resolve::resolve_root(&store, None, None, vol.as_str(), 1, &verifier)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(raw, bytes);
            let mut bad = doc.clone();
            bad.sigs[0].sig[0] ^= 1;
            let bad = root::encode_root(&bad).unwrap_or_else(|e| panic!("{e}"));
            assert!(matches!(
                verifier.check_head(vol.as_str(), 1, &bad),
                Err(ResolveError::BadSignature { .. })
            ));
            let (p, pre) = PEAKS
                .scope(RefCell::default(), async {
                    let pre = resolve::preamble(
                        &mut fetcher,
                        Some(&mut WalkCache::new().cache),
                        vol.as_str(),
                        raw,
                        doc,
                        &mut budget,
                        prefetch,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{e}"));
                    (PEAKS.with(RefCell::take), pre)
                })
                .await;
            assert_eq!(pre.root_bytes, bytes);
            assert_eq!(pre.doc.manifest_root, f.tree.root);
            assert_eq!(pre.nodes, f.objects);
            assert_eq!(pre.entries.len(), 2);
            let child = f.children[0];
            assert_eq!(pre.entries[&child].comp_len, row.frame);
            assert_eq!(
                pre.entries[&f.tree.root].comp_len,
                f.tree.entries[&f.tree.root].comp_len
            );
            let (entries, _) =
                manifest::validate_dir_btree(&child, &|id| pre.nodes.get(id).cloned())
                    .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(entries, row.entries(0, &row.targets(1)));
            assert_eq!(
                pre.tree,
                TreeStats {
                    dirs: 2,
                    symlinks: row.links as u64,
                    entries: row.links as u64 + 1,
                    ..TreeStats::default()
                }
            );
            let retained = budget.retained_total();
            let current = (
                pre.doc.clone(),
                pre.entries.clone(),
                pre.bins.clone(),
                pre.tree,
                retained,
            );
            assert_eq!(baseline.get_or_insert_with(|| current.clone()), &current);
            let (after, body) = store.ranges();
            let ranges = (after - before, body - wire);
            println!(
                "A7 decoded={} frame={} {name} {p} retained={retained} ranges={ranges:?} verified_root={} manifest={}",
                row.decoded,
                row.frame,
                GrainId::of(&bytes),
                pre.doc.manifest_root
            );
            assert!(p.meta >= retained && p.meta <= METADATA_BUDGET_BYTES);
            assert!(p.pool <= POOL_CAP_BYTES && p.reserved <= POOL_CAP_BYTES);
            let parent = u64::from(pre.entries[&f.tree.root].comp_len);
            let oversized = prefetch && row.frame == COMPRESSIBLE.frame;
            assert_eq!(ranges, (2, parent + u64::from(row.frame)));
            assert_eq!(state.counters().cache_hits, u64::from(oversized));
            assert_eq!(p.round, if prefetch && !oversized { 2 } else { 3 });
            if row.frame == LARGE.frame {
                tight(&store, &pre, name, prefetch).await;
            }
        }
    }
}

// Prime the structure walk directly. The preamble's 16 MiB metadata
// admission would otherwise leave room for both structure nodes.
async fn tight(store: &FakeSeam, pre: &resolve::Preamble, name: &str, prefetch: bool) {
    let root = pre.doc.manifest_root;
    let retained = METADATA_BUDGET_BYTES - 6_423_054 + 1;
    let mut budget = MetadataBudget {
        retained_bytes: retained - 512 - pre.nodes[&root].len() as u64,
        ..MetadataBudget::default()
    };
    let mut state = FetchState::new().unwrap_or_else(|e| panic!("{e:?}"));
    let mut fetcher = Fetcher::new(store, &mut state);
    let (start, bytes) = store.ranges();
    let (p, result) = PEAKS
        .scope(RefCell::default(), async {
            let result = fetch_tree_structure(
                &mut fetcher,
                Some(&mut WalkCache::new().cache),
                &pre.entries,
                &pre.bins,
                &root,
                &mut budget,
                prefetch,
                None,
            )
            .await;
            (PEAKS.with(RefCell::take), result)
        })
        .await;
    let (end, body) = store.ranges();
    let ranges = (end - start, body - bytes);
    println!(
        "A7 tight {name} {p} retained={} ranges={ranges:?} error={:?}",
        budget.retained_total(),
        result.as_ref().err()
    );
    assert!(
        matches!(result, Err(ResolveError::MetadataBudgetExceeded { attempted })
        if attempted == METADATA_BUDGET_BYTES + 1)
    );
    assert_eq!(budget.retained_total(), retained);
    assert_eq!(
        p.meta,
        METADATA_BUDGET_BYTES + 1 - 512 - pre.nodes[&root].len() as u64
    );
    assert_eq!(p.round, 2);
    let r = u64::from(pre.entries[&root].comp_len);
    let hinted = u64::from(prefetch);
    assert_eq!(ranges, (1 + hinted, r + hinted * 130_979));
    // The frontier pools the child, but promotion still charges the full
    // node ceiling and fails at exactly the same prefix as demand.
    assert_eq!(p.pool, hinted * 130_958);
    assert_eq!(p.reserved, hinted * 130_979);
}
