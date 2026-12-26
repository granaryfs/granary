// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::cache::tests::{erring_free_space, fixed_free_space, replace_object};
use crate::cache::{FreeSpace, FreeSpaceInfo, object_path};
use crate::fetcher::tests::frame_for;
use crate::observe::tests::capture;
use granary_core::manifest::{FileGrains, GrainRef};
use granary_core::support::BundleCache;
use granary_fuse::MountBackend;
use granary_store::codec::GrainCodec;
use std::sync::Mutex;

const MIB: usize = 1024 * 1024;
const QUOTA: u64 = 64 * 1024 * 1024;

fn under_watermark() -> Box<dyn FreeSpace> {
    fixed_free_space(FreeSpaceInfo {
        capacity_bytes: 1_077_936_128,
        free_bytes: 1_069_547_520,
    })
}

fn above_watermark() -> Box<dyn FreeSpace> {
    fixed_free_space(FreeSpaceInfo {
        capacity_bytes: 1_077_936_128,
        free_bytes: 1_077_936_128,
    })
}

struct Reads {
    session: MountSession<Authority>,
    snapshot: Snapshot,
    state: Arc<Mutex<AuthorityState>>,
    pause: Arc<RangeReadPause>,
    dir: ScratchDir,
}

impl Reads {
    fn new() -> Self {
        let tree = PublishedTree::publish("ram-reads");
        Self::open(&tree, scratch_cache_dir(), under_watermark(), QUOTA)
    }

    fn open(tree: &PublishedTree, dir: ScratchDir, space: Box<dyn FreeSpace>, quota: u64) -> Self {
        let state = Arc::new(Mutex::new(AuthorityState::default()));
        let pause = RangeReadPause::unarmed();
        let remote = Authority::new(tree, &state)
            .with_publication()
            .with_range_pause(pause.clone());
        let setup = scratch_cache_dir();
        let mut session = MountSession::open(
            remote,
            tree.volume.clone(),
            None,
            Some(tree.manifest_root),
            false,
            None,
            &setup.0,
            QUOTA,
            &origin(),
            MountOptions::default(),
            &mut Vec::new(),
        )
        .unwrap();
        let snapshot = session.snapshot(AttrPolicy { uid: 0, gid: 0 }).unwrap();
        // Isolate the content cache and GET counts from preamble admission.
        session.cache.take().unwrap().close().unwrap();
        session.cache = Some(Cache::open_with_free_space(&dir.0, quota, &origin(), space).unwrap());
        state.lock().unwrap().ranges.clear();
        Self {
            session,
            snapshot,
            state,
            pause,
            dir,
        }
    }

    fn grain(&mut self, tag: u8, len: usize) -> GrainRef {
        let (id, frame, unpacked_len) = frame_for(&mut GrainCodec::new().unwrap(), &vec![tag; len]);
        let digest = *GrainId::of(&frame).digest();
        let comp_len = u32::try_from(frame.len()).unwrap();
        self.session
            .runtime
            .block_on(self.session.remote.put_bin(&digest, frame))
            .unwrap();
        let bin_ordinal = u32::try_from(self.session.pre.bins.len()).unwrap();
        self.session.pre.bins.push(digest);
        self.session.pre.entries.insert(
            id,
            ShardEntry {
                id,
                bin_ordinal,
                offset: 0,
                comp_len,
            },
        );
        GrainRef { id, unpacked_len }
    }

    fn gets(&self, expected: usize) {
        assert_eq!(self.state.lock().unwrap().ranges.len(), expected);
        assert!(self.session.ram.len() <= 8);
        assert!(self.session.ram.bytes <= 4_194_304);
    }

    fn read(&mut self, grain: GrainRef, tag: u8, gets: usize) {
        let len = grain.unpacked_len;
        let bytes = self
            .snapshot
            .read_at(
                &mut self.session,
                &FileGrains::Inline(vec![grain]),
                u64::from(len),
                0,
                len,
            )
            .unwrap();
        assert_eq!(bytes.as_slice(), vec![tag; len as usize].as_slice());
        self.gets(gets);
    }

    fn refused(&self, grain: GrainRef) {
        assert!(!object_path(&self.dir.0, &grain.id).try_exists().unwrap());
        assert!(matches!(
            self.session.bundle_cache().unwrap(),
            BundleCache::Writer {
                live_objects: 0,
                total_bytes: 0,
                ..
            }
        ));
    }

    fn report(&mut self, expected: &[(&str, u64)]) {
        assert_teardown(expected, || {
            self.session.shutdown().unwrap();
            self.session.shutdown().unwrap();
        });
        assert_eq!((self.session.ram.len(), self.session.ram.bytes), (0, 0));
    }
}

fn assert_teardown(expected: &[(&str, u64)], body: impl FnOnce()) {
    let events = Events::default();
    let subscriber = crate::subscriber(
        crate::LogFormat::Json,
        tracing_subscriber::EnvFilter::new("info"),
        events.clone(),
    );
    tracing::subscriber::with_default(subscriber, body);
    let reports = events.lines_of(TEARDOWN_EVENT);
    assert_eq!(reports.len(), 1, "{reports:?}");
    for &(field, value) in expected {
        assert_eq!(counter(&reports[0], field), value, "{field}");
    }
}

#[test]
fn failed_reservations_preserve_residents_and_eviction_order() {
    let mut ram = crate::mount::ram::RetainedGrains::default();
    let refused = Some(InsertOutcome::Watermark);
    for tag in b'A'..=b'H' {
        ram.retain_if_refused(GrainId::of(&[tag]), &[tag], refused);
    }
    let next = GrainId::of(b"new");
    for sizes in [(1, usize::MAX), (usize::MAX, 3)] {
        ram.reserve_sizes = Some(sizes);
        ram.retain_if_refused(next, b"new", refused);
        assert_eq!((ram.len(), ram.bytes, ram.evictions), (8, 8, 0));
        assert_eq!((ram.peak_entries, ram.peak_bytes), (8, 8));
        assert!(!ram.contains(&next));
        for tag in b'A'..=b'H' {
            assert!(ram.contains(&GrainId::of(&[tag])));
        }
    }
    ram.retain_if_refused(next, b"new", refused);
    assert_eq!((ram.len(), ram.bytes, ram.evictions), (8, 10, 1));
    assert!(!ram.contains(&GrainId::of(b"A")));
    assert!(ram.contains(&next));
}

#[test]
fn entry_pressure_promotes_hits_and_retries_evicted_grains() {
    let mut reads = Reads::new();
    let grains: Vec<_> = (b'A'..=b'I').map(|tag| reads.grain(tag, MIB / 4)).collect();
    let lines = capture(crate::LogFormat::Json, "debug", || {
        for (index, tag) in (b'A'..=b'H').enumerate() {
            reads.read(grains[index], tag, index + 1);
            reads.refused(grains[index]);
        }
        for (index, tag) in (b'A'..=b'H').enumerate() {
            reads.read(grains[index], tag, 8);
        }
        assert_eq!(reads.session.ram.hits, 8);
        assert_eq!(reads.session.ram.bytes, 2_097_152);
        reads.read(grains[0], b'A', 8);
        reads.read(grains[8], b'I', 9);
        reads.refused(grains[8]);
        reads.read(grains[1], b'B', 10);
        reads.refused(grains[1]);
        assert_eq!(reads.session.ram.hits, 9);
    });
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("client.cache.insert_low_space"))
            .count(),
        10
    );
    reads.state.lock().unwrap().ranges_offline = true;
    reads.read(grains[1], b'B', 10);
    assert!(
        reads
            .session
            .fetch_grain(&grains[2].id, grains[2].unpacked_len)
            .is_err()
    );
    reads.gets(11);
    reads.report(&[
        ("ram_hits", 10),
        ("ram_misses", 11),
        ("ram_evictions", 2),
        ("ram_entries", 8),
        ("ram_bytes", 2_097_152),
        ("ram_peak_entries", 8),
        ("ram_peak_bytes", 2_097_152),
        ("ram_max_entries", 8),
        ("ram_max_bytes", 4_194_304),
        ("cache_hits", 0),
    ]);
}

#[test]
fn byte_pressure_evicts_before_the_entry_limit() {
    let mut reads = Reads::new();
    let grains: Vec<_> = (b'A'..=b'E').map(|tag| reads.grain(tag, MIB)).collect();
    for (index, tag) in (b'A'..=b'E').enumerate() {
        reads.read(grains[index], tag, index + 1);
        reads.refused(grains[index]);
    }
    reads.read(grains[1], b'B', 5);
    reads.read(grains[0], b'A', 6);
    reads.state.lock().unwrap().ranges_offline = true;
    assert!(
        reads
            .session
            .fetch_grain(&grains[2].id, grains[2].unpacked_len)
            .is_err()
    );
    reads.gets(7);
    reads.report(&[
        ("ram_hits", 1),
        ("ram_evictions", 2),
        ("ram_peak_entries", 4),
        ("ram_entries", 4),
        ("ram_bytes", 4_194_304),
        ("ram_peak_bytes", 4_194_304),
    ]);
}

#[test]
fn oversized_bypass_preserves_residents_and_recency() {
    let mut reads = Reads::new();
    let grains: Vec<_> = (b'A'..=b'E').map(|tag| reads.grain(tag, MIB)).collect();
    for (index, tag) in (b'A'..=b'D').enumerate() {
        reads.read(grains[index], tag, index + 1);
    }
    let big = reads.grain(b'X', 5 * MIB);
    let lines = capture(crate::LogFormat::Json, "debug", || {
        for count in [5, 6] {
            reads.read(big, b'X', count);
            reads.refused(big);
            assert_eq!(reads.session.ram.evictions, 0);
            assert_eq!(reads.session.ram.bytes, 4_194_304);
        }
    });
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("client.cache.insert_low_space"))
            .count(),
        2
    );
    reads.read(grains[4], b'E', 7);
    for (index, tag) in (b'B'..=b'D').enumerate() {
        reads.read(grains[index + 1], tag, 7);
    }
    reads.read(grains[0], b'A', 8);
    reads.report(&[
        ("ram_oversized_bypasses", 2),
        ("ram_evictions", 2),
        ("ram_bytes", 4_194_304),
    ]);
}

#[test]
fn retained_reads_survive_an_outage_until_shutdown() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    reads.read(grain, b'A', 1);
    reads.state.lock().unwrap().ranges_offline = true;
    reads.read(grain, b'A', 1);
    reads.session.shutdown().unwrap();
    assert_eq!((reads.session.ram.len(), reads.session.ram.bytes), (0, 0));
    assert!(
        reads
            .session
            .fetch_grain(&grain.id, 512)
            .unwrap_err()
            .to_string()
            .contains("shut down")
    );
    reads.gets(1);
}

#[test]
fn verification_and_binmap_checks_apply_before_retention_and_on_hits() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    reads.state.lock().unwrap().next_range_fault = Some(RangeFault::Corrupt);
    assert!(reads.session.fetch_grain(&grain.id, 512).is_err());
    reads.gets(1);
    for (declared, count) in [(511, 2), (513, 3)] {
        assert!(reads.session.fetch_grain(&grain.id, declared).is_err());
        reads.gets(count);
    }
    reads.read(grain, b'A', 4);
    for declared in [511, 513] {
        assert!(reads.session.fetch_grain(&grain.id, declared).is_err());
        reads.gets(4);
    }
    reads.read(grain, b'A', 4);
    reads.session.pre.entries.remove(&grain.id);
    assert!(reads.session.fetch_grain(&grain.id, 512).is_err());
    reads.gets(4);
    reads.refused(grain);
    reads.report(&[("ram_hits", 1), ("ram_entries", 1)]);
}

#[test]
fn failed_space_query_refuses_disk_and_retention_ends_with_session() {
    let tree = PublishedTree::publish("ram-query");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), erring_free_space(), QUOTA);
    let grain = reads.grain(b'A', 512);
    reads.read(grain, b'A', 1);
    reads.read(grain, b'A', 1);
    reads.refused(grain);
    reads.report(&[("ram_hits", 1), ("ram_entries", 1)]);
    let mut next = Reads::open(&tree, reads.dir, erring_free_space(), QUOTA);
    let grain = next.grain(b'A', 512);
    next.read(grain, b'A', 1);
    next.refused(grain);
}

#[test]
fn sufficient_space_admits_to_disk_and_survives_reopen_without_ram() {
    let tree = PublishedTree::publish("ram-disk");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    let grain = reads.grain(b'A', 512);
    reads.read(grain, b'A', 1);
    assert!(object_path(&reads.dir.0, &grain.id).try_exists().unwrap());
    reads.read(grain, b'A', 1);
    reads.report(&[
        ("cache_hits", 1),
        ("ram_misses", 2),
        ("ram_hits", 0),
        ("ram_peak_bytes", 0),
    ]);
    let mut next = Reads::open(&tree, reads.dir, above_watermark(), QUOTA);
    let grain = next.grain(b'A', 512);
    next.state.lock().unwrap().ranges_offline = true;
    next.read(grain, b'A', 0);
    next.report(&[
        ("cache_hits", 1),
        ("ram_misses", 1),
        ("ram_hits", 0),
        ("ram_peak_bytes", 0),
    ]);
}

#[test]
fn quota_refusal_does_not_fill_ram() {
    let tree = PublishedTree::publish("ram-quota");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), under_watermark(), 128);
    let grain = reads.grain(b'A', 512);
    reads.read(grain, b'A', 1);
    reads.read(grain, b'A', 2);
    reads.refused(grain);
    reads.report(&[("ram_hits", 0), ("ram_entries", 0)]);
}

#[test]
fn writable_mapping_bypasses_ram() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    let entries = reads.session.pre.entries.clone();
    let bins = reads.session.pre.bins.clone();
    for count in [1, 2] {
        let bytes = reads
            .session
            .fetch_mapped_grain(Some((&entries, &bins)), &grain.id, 512)
            .unwrap();
        assert_eq!(bytes, vec![b'A'; 512]);
        reads.gets(count);
    }
    reads.read(grain, b'A', 3);
    reads.read(grain, b'A', 3);
    reads.report(&[("ram_hits", 1), ("ram_misses", 1)]);
}

#[test]
fn competing_adapter_reads_share_one_refused_grain() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    reads.pause.arm();
    let fs = granary_fuse::GranaryFs::new(
        reads.snapshot,
        reads.session,
        1,
        granary_fuse::MountWritability::ReadOnly,
    )
    .unwrap();
    let gate = fs.view_handle();
    // Use the adapter's actual backend lock without a kernel mount.
    let read = || {
        gate.try_install(|session, _| session.fetch_grain(&grain.id, 512).unwrap())
            .unwrap_or_else(|_| panic!("adapter gone"))
    };
    std::thread::scope(|scope| {
        let first = scope.spawn(read);
        if !reads.pause.wait_entered() {
            reads.pause.release();
            panic!("first reader timed out before reaching the pause");
        }
        let second = scope.spawn(|| {
            let busy = matches!(
                gate.try_observe(|_| ()),
                Err((granary_fuse::SlotBusy::Taken, _))
            );
            reads.pause.release();
            assert!(busy);
            read()
        });
        for thread in [first, second] {
            assert_eq!(thread.join().unwrap(), vec![b'A'; 512]);
        }
    });
    assert_eq!(reads.state.lock().unwrap().ranges.len(), 1);
    let totals = gate
        .try_observe(|session| (session.ram.hits, session.ram.len(), session.ram.bytes))
        .ok();
    assert_eq!(totals, Some((1, 1, 512)));
}

#[test]
fn degraded_cache_cannot_populate_ram() {
    let tree = PublishedTree::publish("ram-degraded");
    let dir = scratch_cache_dir();
    let writer = Cache::open_with_free_space(&dir.0, QUOTA, &origin(), under_watermark()).unwrap();
    let mut reads = Reads::open(&tree, dir, under_watermark(), QUOTA);
    assert!(
        reads
            .session
            .cache
            .as_ref()
            .unwrap()
            .is_read_only_degraded()
    );
    let grain = reads.grain(b'A', 512);
    reads.read(grain, b'A', 1);
    reads.read(grain, b'A', 2);
    reads.report(&[("ram_hits", 0), ("ram_entries", 0)]);
    writer.close().unwrap();
}

#[test]
fn failed_staging_does_not_populate_ram() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    std::fs::remove_dir(reads.dir.0.join("txn")).unwrap();
    reads.read(grain, b'A', 1);
    reads.read(grain, b'A', 2);
    reads.refused(grain);
    reads.report(&[("ram_hits", 0), ("ram_entries", 0)]);
}

#[test]
fn drop_reports_retained_storage_once() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    reads.read(grain, b'A', 1);
    assert_teardown(&[("ram_bytes", 512)], || drop(reads.session));
}

#[test]
fn writable_reads_of_the_opening_view_bypass_retained_content() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    reads.read(grain, b'A', 1);
    for count in [2, 3] {
        let bytes = reads
            .session
            .fetch_mapped_grain(None, &grain.id, 512)
            .unwrap();
        assert_eq!(bytes, vec![b'A'; 512]);
        reads.gets(count);
    }
    reads.report(&[("ram_hits", 0), ("ram_misses", 1)]);
}

#[test]
fn touching_watermark_reuses_merged_grains_offline() {
    check_touching_reuse(under_watermark(), None, 1);
}

#[test]
fn touching_watermark_reuses_exact_recovery_after_a_corrupt_probe() {
    check_touching_reuse(erring_free_space(), Some(RangeFault::Corrupt), 3);
}

fn check_touching_reuse(space: Box<dyn FreeSpace>, fault: Option<RangeFault>, calls: usize) {
    let tree = PublishedTree::publish("ram-touching");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), space, QUOTA);
    let (packed, index, pair) = pair_bin();
    install_pair_bin(&mut reads.session, &tree.remote, &packed, &index);
    reads.session.merge_exact_reads = true;
    reads.state.lock().unwrap().next_range_fault = fault;
    let grains = pair.map(|slice| GrainRef {
        id: slice.id,
        unpacked_len: slice.unpacked_len,
    });
    let file = FileGrains::Inline(grains.to_vec());
    let expected = PAIR_BYTES.concat();
    let len = u32::try_from(expected.len()).unwrap();
    for offline in [false, true] {
        reads.state.lock().unwrap().ranges_offline = offline;
        let bytes = reads
            .snapshot
            .read_at(&mut reads.session, &file, u64::from(len), 0, len)
            .unwrap();
        assert_eq!(bytes, expected);
        reads.gets(calls);
        for grain in grains {
            reads.refused(grain);
        }
    }
    reads.report(&[
        ("ram_entries", 2),
        ("ram_misses", 2),
        ("ram_hits", 2),
        ("wants_total", 2),
        ("cache_misses", 2),
        ("cache_hits", 0),
        ("origin_requests_total", calls as u64),
    ]);
}

#[test]
fn touching_watermark_retains_only_the_refused_grain_and_declines_a_partial_hit() {
    use granary_vfs::GrainFetch as _;
    let tree = PublishedTree::publish("ram-touching-mixed");
    // The 16-byte first grain exceeds quota. Only the 15-byte second reaches the watermark.
    let mut reads = Reads::open(&tree, scratch_cache_dir(), under_watermark(), 15);
    let (packed, index, [first, second]) = pair_bin();
    install_pair_bin(&mut reads.session, &tree.remote, &packed, &index);
    reads.session.merge_exact_reads = true;
    let bytes = reads.session.grain_pair(first, second).unwrap().unwrap();
    assert_eq!(bytes, PAIR_BYTES);
    assert_eq!(reads.session.ram.len(), 1);
    assert_eq!(reads.session.grain_pair(first, second), None);
    reads.state.lock().unwrap().ranges_offline = true;
    assert_eq!(
        reads
            .session
            .grain(&second.id, second.unpacked_len)
            .unwrap(),
        PAIR_BYTES[1]
    );
    reads.gets(1);
    reads.report(&[("ram_misses", 2), ("ram_hits", 1), ("cache_misses", 2)]);
}

#[test]
fn touching_watermark_declines_a_reversed_partial_hit_without_promotion() {
    use granary_vfs::GrainFetch as _;
    let tree = PublishedTree::publish("ram-touching-lru");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), under_watermark(), QUOTA);
    let (packed, index, [first, second]) = pair_bin();
    install_pair_bin(&mut reads.session, &tree.remote, &packed, &index);
    reads.session.merge_exact_reads = true;
    assert_eq!(
        reads
            .session
            .grain(&second.id, second.unpacked_len)
            .unwrap(),
        PAIR_BYTES[1]
    );
    // Fill the other seven slots so that promoting the resident changes the victim.
    for (index, tag) in (b'A'..=b'G').enumerate() {
        let grain = reads.grain(tag, 512);
        reads.read(grain, tag, index + 2);
    }
    assert_eq!(reads.session.grain_pair(first, second), None);
    assert_eq!(reads.session.grain_pair(second, first), None);
    let next = reads.grain(b'H', 512);
    reads.read(next, b'H', 9);
    assert!(!reads.session.ram.contains(&second.id));
    reads.report(&[("ram_evictions", 1), ("ram_hits", 0), ("ram_misses", 9)]);
}

/// Missing and damaged cached objects are downloaded again when the store
/// answers, and refused when it does not. A good file with a wrong record is
/// read from the cache, also when touching pairs are merged.
#[test]
fn reads_repair_missing_and_damaged_cached_objects() {
    use granary_vfs::GrainFetch as _;

    let tree = PublishedTree::publish("damaged-objects");
    let [left, right] = PAIR_BYTES;
    let full = u32::try_from(left.len()).unwrap();
    let wrong = vec![b'x'; left.len()];
    // Whether the pair is merged depends on both names being empty or absent.
    for (planted, recorded, merged) in [
        (None, Some(full), true),
        (None, None, true),
        (Some(&b""[..]), Some(full), true),
        (Some(&b""[..]), None, true),
        (Some(&left[..5]), Some(full), false),
        (Some(&left[..5]), Some(5), false),
        (Some(&left[..5]), None, false),
        (Some(&wrong[..]), Some(full), false),
        (Some(&wrong[..]), None, false),
        (Some(left), Some(5), false),
    ] {
        let context = format!("planted={planted:?} recorded={recorded:?}");
        let good = planted == Some(left);
        let mut reads = Reads::open(&tree, scratch_cache_dir(), crate::cache::plenty(), QUOTA);
        let (packed, index, [first, second]) = pair_bin();
        install_pair_bin(&mut reads.session, &tree.remote, &packed, &index);
        reads.session.merge_exact_reads = true;
        let damage = |reads: &mut Reads| {
            replace_object(&reads.dir.0, &first.id, planted);
            if let Some(size) = recorded {
                let cache = reads.session.cache.as_mut().unwrap();
                cache.record_insert_for_test(&first.id, size);
            }
        };

        damage(&mut reads);
        reads.state.lock().unwrap().ranges_offline = true;
        let offline = reads.session.grain(&first.id, first.unpacked_len);
        if good {
            assert_eq!(offline.unwrap(), left, "{context}");
            // Nothing in memory may answer the online reads below.
            assert_eq!(reads.session.ram.len(), 0, "{context}");
        } else {
            let error = offline.unwrap_err().to_string();
            assert!(
                error.contains("range transport disabled"),
                "{context}: {error}"
            );
            // The failed read already took the record of the unusable file.
            assert!(matches!(
                reads.session.bundle_cache().unwrap(),
                BundleCache::Writer {
                    live_objects: 0,
                    total_bytes: 0,
                    ..
                }
            ));
        }

        damage(&mut reads);
        reads.state.lock().unwrap().ranges_offline = false;
        reads.state.lock().unwrap().ranges.clear();
        let pair = reads.session.grain_pair(first, second);
        assert_eq!(pair.is_some(), merged, "{context}");
        if let Some(bytes) = pair {
            assert_eq!(bytes.unwrap(), PAIR_BYTES, "{context}");
        }
        assert_eq!(
            reads.session.grain(&first.id, first.unpacked_len).unwrap(),
            left,
            "{context}"
        );
        reads.gets(usize::from(!good));
        assert_eq!(
            reads
                .session
                .grain(&second.id, second.unpacked_len)
                .unwrap(),
            right,
            "{context}"
        );

        // Both objects are charged with their true sizes.
        assert!(
            matches!(
                reads.session.bundle_cache().unwrap(),
                BundleCache::Writer { live_objects: 2, total_bytes, .. }
                    if total_bytes == (left.len() + right.len()) as u64
            ),
            "{context}"
        );
        reads.session.cache.take().unwrap().close().unwrap();
        let mut reopened = crate::cache::tests::open(&reads.dir.0, QUOTA);
        assert_eq!(reopened.get(&first.id).as_deref(), Some(left), "{context}");
        assert_eq!(
            std::fs::read(object_path(&reads.dir.0, &first.id)).unwrap(),
            left,
            "{context}"
        );
    }
}
