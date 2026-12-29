// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::cache::tests::{erring_free_space, fixed_free_space, replace_object};
use crate::cache::{FreeSpace, FreeSpaceInfo, object_path};
use crate::fetcher::tests::frame_for;
use crate::observe::tests::capture;
use crate::{InstantClock, MonotonicClock as _};
use granary_core::manifest::{FileGrains, GrainRef};
use granary_core::support::{BundleCache, BundleRefusal};
use granary_fuse::MountBackend;
use granary_store::codec::GrainCodec;
use granary_vfs::GrainFetch as _;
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
        session
            .lock_content_cache()
            .cache
            .take()
            .unwrap()
            .close()
            .unwrap();
        session.lock_content_cache().cache =
            Some(Cache::open_with_free_space(&dir.0, quota, &origin(), space).unwrap());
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
        let bin_ordinal = u32::try_from(self.session.bins.len()).unwrap();
        Arc::make_mut(&mut self.session.bins).push(digest);
        Arc::make_mut(&mut self.session.entries).insert(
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
        assert!(self.session.lock_content_cache().ram.len() <= 8);
        assert!(self.session.lock_content_cache().ram.bytes <= 4_194_304);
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
        let local = self.session.lock_content_cache();
        assert_eq!((local.ram.len(), local.ram.bytes), (0, 0));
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
        assert_eq!(reads.session.lock_content_cache().ram.hits, 8);
        assert_eq!(reads.session.lock_content_cache().ram.bytes, 2_097_152);
        reads.read(grains[0], b'A', 8);
        reads.read(grains[8], b'I', 9);
        reads.refused(grains[8]);
        reads.read(grains[1], b'B', 10);
        reads.refused(grains[1]);
        assert_eq!(reads.session.lock_content_cache().ram.hits, 9);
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
            assert_eq!(reads.session.lock_content_cache().ram.evictions, 0);
            assert_eq!(reads.session.lock_content_cache().ram.bytes, 4_194_304);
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
    {
        let local = reads.session.lock_content_cache();
        assert_eq!((local.ram.len(), local.ram.bytes), (0, 0));
    }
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
    Arc::make_mut(&mut reads.session.entries).remove(&grain.id);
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
    let entries = reads.session.entries.clone();
    let bins = reads.session.bins.clone();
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
fn writable_short_grain_is_inserted_before_the_length_refusal() {
    let tree = PublishedTree::publish("writable-short-grain");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    let grain = reads.grain(b'A', 512);
    assert!(
        reads
            .session
            .fetch_mapped_grain(None, &grain.id, 513)
            .is_err()
    );
    assert!(object_path(&reads.dir.0, &grain.id).try_exists().unwrap());
    reads.state.lock().unwrap().ranges_offline = true;
    assert_eq!(
        reads
            .session
            .fetch_mapped_grain(None, &grain.id, 512)
            .unwrap(),
        vec![b'A'; 512]
    );
    reads.gets(1);
}

#[test]
fn teardown_stops_owned_content_before_releasing_the_cache() {
    for abandon in [false, true] {
        let tree = PublishedTree::publish("owned-content-teardown");
        let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
        let grain = reads.grain(b'A', 512);
        let local = Arc::clone(reads.session.local.as_ref().unwrap());
        let mut leader = reads.session.content().unwrap();
        let mut follower = reads.session.content().unwrap();
        let mut late = reads.session.content().unwrap();
        let (done, completed) = std::sync::mpsc::channel();
        let (closed, closure) = std::sync::mpsc::channel();
        reads.pause.arm();
        std::thread::scope(|scope| {
            let done_first = done.clone();
            scope.spawn(move || done_first.send(leader.grain(&grain.id, 512)).unwrap());
            let entered = reads.pause.wait_entered();
            scope.spawn(move || done.send(follower.grain(&grain.id, 512)).unwrap());
            let joined = wait_for_download_condition(|| {
                local.try_lock().is_ok_and(|local| local.ram.misses == 2)
            });
            let session = &mut reads.session;
            scope.spawn(move || {
                assert_teardown(&[("origin_requests_total", 1)], || {
                    if abandon {
                        session.abandon();
                    } else {
                        session.shutdown().unwrap();
                    }
                });
                closed.send(()).unwrap();
            });
            let teardown = closure.recv_timeout(Duration::from_secs(2));
            let first = completed.recv_timeout(Duration::from_secs(2));
            let second = completed.recv_timeout(Duration::from_secs(2));
            reads.pause.release();
            assert!(entered && joined);
            teardown.expect("teardown waited for the paused store");
            for result in [first, second] {
                assert_eq!(
                    result.expect("teardown did not wake an owned reader"),
                    Err(GrainUnavailable::new(super::super::READ_STOPPED))
                );
            }
        });
        assert!(late.grain(&grain.id, 512).is_err());
        assert_eq!(reads.dir.0.join("guard").exists(), abandon);
        let writer =
            Cache::open_with_free_space(&reads.dir.0, QUOTA, &origin(), above_watermark()).unwrap();
        assert!(!writer.is_read_only_degraded());
        writer.close().unwrap();
        reads.gets(1);
    }
}

/// A poisoned cache is abandoned and shutdown reports the poison once.
#[test]
fn shutdown_reports_poison_and_keeps_the_crash_marker() {
    let mut reads = Reads::new();
    poison_cache_lock(reads.session.local.as_ref().unwrap());

    let result = reads.session.shutdown();
    assert!(reads.dir.0.join("guard").exists());
    assert_eq!(result, Err(super::super::content::POISONED.to_owned()));
    reads.session.shutdown().unwrap();
}

/// Panics in a separate cache operation while it owns the local mutex.
fn poison_cache_lock(local: &Mutex<ContentCache>) {
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let _held = local.lock().unwrap();
            panic!("local cache operation panicked");
        });
        assert!(worker.join().is_err());
    });
}

/// The read-only backend's support projection refuses a held cache lock.
#[test]
fn mount_bundle_cache_times_out_while_the_cache_lock_is_held() {
    let reads = Reads::new();
    assert!(matches!(
        reads.session.bundle_cache(),
        Ok(BundleCache::Writer { .. })
    ));
    let local = Arc::clone(reads.session.local.as_ref().unwrap());
    let held = local.lock().unwrap();
    let (done, completed) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let session = reads.session;
        scope.spawn(move || done.send(session.bundle_cache()).unwrap());
        let result = completed.recv_timeout(Duration::from_secs(2));
        drop(held);
        assert_eq!(
            result.expect("support collection waited for the cache lock"),
            Err(BundleRefusal::TimedOut)
        );
    });
}

/// Checks the warning and crash marker when a local read outlasts abandon.
#[test]
fn abandon_returns_while_a_local_operation_still_holds_the_cache() {
    assert_cache_drain_timeout(true);
}

/// Shutdown reports a drain timeout once and leaves the crash marker.
#[test]
fn shutdown_reports_a_cache_drain_timeout_once() {
    assert_cache_drain_timeout(false);
}

/// Shutdown uses its full drain budget while a download stays registered.
#[test]
fn shutdown_times_out_while_a_download_remains_registered() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    let mut reader = reads.session.content().unwrap();
    let local = Arc::clone(reads.session.local.as_ref().unwrap());
    let (done, completed) = std::sync::mpsc::channel();
    reads.pause.arm();
    // Hold the store poll before it can yield at the cancellable pause.
    let held = reads.pause.entered.0.lock().unwrap();
    std::thread::scope(|scope| {
        let read = scope.spawn(move || reader.grain(&grain.id, 512));
        let started =
            wait_for_download_condition(|| !reads.state.lock().unwrap().ranges.is_empty());
        let registered = local
            .try_lock()
            .is_ok_and(|local| !local.downloads_are_idle());
        let session = &mut reads.session;
        scope.spawn(move || {
            let clock = InstantClock::default();
            let start = clock.start().unwrap();
            let result = session.shutdown();
            done.send((result, clock.elapsed(&start).unwrap())).unwrap();
        });
        let result = completed.recv_timeout(Duration::from_secs(2));
        drop(held);
        reads.pause.release();

        assert!(
            started && registered,
            "the store poll did not hold a registered download"
        );
        let (result, elapsed) = result.expect("shutdown waited for the download to retire");
        assert_eq!(
            result.unwrap_err(),
            "mount downloads did not drain before cache shutdown"
        );
        assert!(
            elapsed >= Duration::from_secs(1),
            "shutdown returned before the one-second drain budget elapsed: {elapsed:?}"
        );
        assert!(read.join().unwrap().is_err());
    });
    assert!(reads.dir.0.join("guard").exists());
}

/// Checks bounded teardown while a local operation holds the cache lock.
#[track_caller]
fn assert_cache_drain_timeout(abandon: bool) {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    let mut idle = reads.session.content().unwrap();
    let local = Arc::clone(reads.session.local.as_ref().unwrap());
    let held = local.lock().unwrap();
    let (done, completed) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (result, reports) = crate::local_report::reports_of(|| {
                let mut session = reads.session;
                let first = if abandon {
                    session.abandon();
                    Ok(())
                } else {
                    session.shutdown()
                };
                (first, session.shutdown())
            });
            done.send((result, reports)).unwrap();
        });
        let returned = completed.recv_timeout(Duration::from_secs(2));
        let retained = held.cache.is_some();
        drop(held);
        let ((first, second), reports) =
            returned.expect("teardown waited indefinitely for the cache lock");
        if abandon {
            first.unwrap();
        } else {
            assert_eq!(
                first.unwrap_err(),
                "mount downloads did not drain before cache shutdown"
            );
        }
        second.unwrap();
        assert_eq!(
            reports,
            [
                "mount session shutdown: warning: cache operations did not drain before the timeout\n"
            ]
        );
        assert!(retained);
    });
    drop(local);
    assert!(
        reads.dir.0.join("guard").exists(),
        "the last reader cleared the crash marker"
    );
    let writer =
        Cache::open_with_free_space(&reads.dir.0, QUOTA, &origin(), above_watermark()).unwrap();
    assert!(!writer.is_read_only_degraded());
    assert!(idle.grain(&grain.id, 512).is_err());
    writer.close().unwrap();
}

/// Checks retirement for both outcomes while a reader holds publication.
#[test]
fn completed_download_is_removed_before_its_outcome_is_published() {
    for corrupt in [false, true] {
        let mut reads = Reads::new();
        let grain = reads.grain(b'A', 512);
        let mut leader = reads.session.content().unwrap();
        let mut late = reads.session.content().unwrap();
        let want = binmap_want(
            (&reads.session.entries, &reads.session.bins),
            &grain.id,
            512,
        )
        .unwrap();
        if corrupt {
            reads.state.lock().unwrap().next_range_fault = Some(RangeFault::Corrupt);
        }
        let local = reads.session.local.as_ref().unwrap();
        reads.pause.arm();
        std::thread::scope(|scope| {
            let first = scope.spawn(move || leader.grain(&grain.id, 512));
            let entered = reads.pause.wait_entered();
            let receiver = local
                .try_lock()
                .ok()
                .and_then(|local| local.download_result(&want));
            let outcome = receiver.as_ref().map(|receiver| receiver.borrow());
            reads.pause.release();
            let retired = wait_for_download_condition(|| {
                local
                    .try_lock()
                    .is_ok_and(|local| local.download_result(&want).is_none())
            });
            let late_result = if retired && receiver.is_some() && !corrupt {
                let (done, completed) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    let _ = done.send(late.grain(&grain.id, 512));
                });
                Some(completed.recv_timeout(Duration::from_secs(2)))
            } else {
                None
            };
            drop(outcome);
            assert!(entered && receiver.is_some());
            assert!(
                retired,
                "the completed want was still registered during publication"
            );
            let first = first.join().unwrap();
            if corrupt {
                assert!(first.is_err());
            } else {
                assert_eq!(first.unwrap(), vec![b'A'; 512]);
                assert_eq!(
                    late_result
                        .unwrap()
                        .expect("the late reader waited for publication"),
                    Ok(vec![b'A'; 512])
                );
            }
        });
        if corrupt {
            reads.read(grain, b'A', 2);
        } else {
            reads.gets(1);
        }
    }
}

#[test]
fn late_mount_success_keeps_the_effect_of_another_download_shedding() {
    use crate::fetcher::FETCH_WINDOW;

    let mut reads = Reads::new();
    let reduced = read_short_while_long_is_held(&mut reads, Some(RangeFault::Unavailable));
    assert_eq!(reduced, FETCH_WINDOW / 2 + 1);
    reads.gets(3);
    reads.report(&[
        ("window", (FETCH_WINDOW / 2 + 2) as u64),
        ("origin_sheds", 1),
    ]);
}

#[test]
fn touching_pair_experiment_uses_the_serial_adapter_path() {
    let tree = PublishedTree::publish("serial-touching");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    let (packed, index, pair) = pair_bin();
    install_pair_bin(&mut reads.session, &tree.remote, &packed, &index);
    let earlier = reads.session.content().unwrap();
    reads.session.merge_exact_reads = true;
    assert!(
        reads.session.content().is_none(),
        "pair session lent an independent handle"
    );
    assert!(
        reads.session.grain_pair(pair[0], pair[1]).is_none(),
        "pair admitted while an earlier handle could still read"
    );
    drop(earlier);
    assert!(reads.session.grain_pair(pair[0], pair[1]).unwrap().is_ok());
    reads.gets(1);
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
        .try_observe(|session| {
            let local = session.lock_content_cache();
            (local.ram.hits, local.ram.len(), local.ram.bytes)
        })
        .ok();
    assert_eq!(totals, Some((1, 1, 512)));
}

/// A cold read must leave both local cache tiers accessible to other readers.
#[test]
fn stalled_download_leaves_local_cache_reads_free() {
    let tree = PublishedTree::publish("stalled-local-cache");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    let disk = reads.grain(b'D', 512);
    let memory = reads.grain(b'M', 512);
    let cold = reads.grain(b'C', 512);
    reads.read(disk, b'D', 1);
    reads.session.lock_content_cache().ram.retain_if_refused(
        memory.id,
        &[b'M'; 512],
        Some(InsertOutcome::Watermark),
    );
    let mut backend = reads.session;
    let (start, begin) = std::sync::mpsc::channel();
    let (done, result) = std::sync::mpsc::channel();
    reads.pause.arm();
    std::thread::scope(|scope| {
        let mut leader = backend.content().unwrap();
        let mut hits = backend.content().unwrap();
        let first = scope.spawn(move || leader.grain(&cold.id, 512));
        let entered = reads.pause.wait_entered();
        let second = scope.spawn(move || {
            start.send(()).unwrap();
            done.send([hits.grain(&disk.id, 512), hits.grain(&memory.id, 512)])
                .unwrap();
        });
        let started = begin.recv_timeout(Duration::from_secs(2));
        let cached = result.recv_timeout(Duration::from_secs(2));
        reads.pause.release();
        assert!(entered, "cold reader did not reach the store");
        started.unwrap();
        let [disk, memory] = cached.expect("local cache reads stalled behind the download");
        assert_eq!(disk.unwrap(), vec![b'D'; 512]);
        assert_eq!(memory.unwrap(), vec![b'M'; 512]);
        assert_eq!(first.join().unwrap().unwrap(), vec![b'C'; 512]);
        second.join().unwrap();
    });
    assert_eq!(reads.state.lock().unwrap().ranges.len(), 2);
}

/// Real FUSE reads of two cached files and a fresh directory listing finish
/// while two distinct cold ranges are still held by the authority.
#[cfg(target_os = "linux")]
#[test]
fn linux_mount_answers_local_reads_and_listing_during_downloads() {
    use super::writable::session_guard::SessionGuard;

    if !Path::new("/dev/fuse").exists() {
        eprintln!(
            "SKIPPED-NO-DEV-FUSE linux_mount_answers_local_reads_and_listing_during_downloads"
        );
        return;
    }
    let disk = b"warm disk content";
    let memory = b"warm memory content";
    let cold = b"another cold file";
    let tree = PublishedTree::publish_with_files(
        "mounted-downloads",
        &[("disk", disk), ("memory", memory), ("cold", cold)],
    );
    let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    assert_eq!(
        reads
            .session
            .fetch_grain(&GrainId::of(disk), u32::try_from(disk.len()).unwrap())
            .unwrap()
            .as_slice(),
        disk
    );
    reads.session.lock_content_cache().ram.retain_if_refused(
        GrainId::of(memory),
        memory,
        Some(InsertOutcome::Watermark),
    );
    let paths = Paths::new();
    let mut config = granary_fuse::session_config(false);
    config.n_threads = Some(4);
    let mounted = granary_fuse::spawn_session(
        reads.snapshot,
        reads.session,
        1,
        granary_fuse::MountWritability::ReadOnly,
        &paths.mountpoint,
        &config,
    )
    .unwrap();
    let mut mounted = SessionGuard::new(mounted, &paths.mountpoint);
    reads.pause.arm();
    std::thread::scope(|scope| {
        let first = scope.spawn(|| std::fs::read(paths.mountpoint.join("f.txt")));
        let second = scope.spawn(|| std::fs::read(paths.mountpoint.join("cold")));
        let overlap = wait_for_download_condition(|| reads.state.lock().unwrap().ranges.len() == 3);
        let (done, complete) = std::sync::mpsc::channel();
        let mountpoint = &paths.mountpoint;
        scope.spawn(move || {
            let result = (|| -> std::io::Result<_> {
                let listing = std::fs::read_dir(mountpoint)?
                    .map(|entry| entry.map(|entry| entry.file_name()))
                    .collect::<std::io::Result<Vec<_>>>()?;
                let disk = std::fs::read(mountpoint.join("disk"))?;
                let memory = std::fs::read(mountpoint.join("memory"))?;
                Ok((listing, disk, memory))
            })();
            done.send(result).unwrap();
        });
        let cached = complete.recv_timeout(Duration::from_secs(2));
        reads.pause.release();
        assert!(
            overlap,
            "the authority did not see both FUSE downloads while held"
        );
        let (listing, disk_hit, memory_hit) = cached.expect("local FUSE probes stalled").unwrap();
        assert!(listing.iter().any(|name| name == "cold"));
        assert_eq!(disk_hit.as_slice(), disk);
        assert_eq!(memory_hit.as_slice(), memory);
        assert_eq!(first.join().unwrap().unwrap(), FILE_CONTENT);
        assert_eq!(second.join().unwrap().unwrap().as_slice(), cold);
    });
    assert_eq!(reads.state.lock().unwrap().ranges.len(), 3);
    mounted.finish().unwrap();
}

/// Distinct maximal grains reach the authority while their responses are held.
#[test]
fn distinct_mount_downloads_overlap() {
    let mut reads = Reads::new();
    let grains: Vec<_> = (b'A'..=b'H').map(|tag| reads.grain(tag, 8 * MIB)).collect();
    let ninth = reads.grain(b'I', 512);
    let mut backend = reads.session;
    reads.pause.arm();
    let observed = std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for (grain, tag) in grains.into_iter().zip(b'A'..=b'H') {
            let mut content = backend.content().unwrap();
            workers.push(scope.spawn(move || {
                assert_eq!(
                    content.grain(&grain.id, grain.unpacked_len).unwrap(),
                    vec![tag; 8 * MIB]
                );
            }));
        }
        // The fixture records a range before awaiting release. If calls are
        // serialized this deadline expires with only one observed request.
        let observed =
            wait_for_download_condition(|| reads.state.lock().unwrap().ranges.len() == 8);
        let peak = backend
            .local
            .as_ref()
            .unwrap()
            .try_lock()
            .ok()
            .map(|local| local.fetch_state.inflight_high_water());
        let (done, completed) = std::sync::mpsc::channel();
        let mut excess = backend.content().unwrap();
        scope.spawn(move || {
            done.send(excess.grain(&ninth.id, ninth.unpacked_len))
                .unwrap();
        });
        let refused = completed.recv_timeout(Duration::from_secs(2));
        let requests = reads.state.lock().unwrap().ranges.len();
        reads.pause.release();
        assert_eq!(peak, Some(8), "peak active downloads");
        assert_eq!(requests, 8, "the ninth want reached the authority");
        assert_eq!(
            refused
                .expect("the ninth want did not return")
                .unwrap_err()
                .to_string(),
            "mount download limit reached"
        );
        for worker in workers {
            worker.join().unwrap();
        }
        observed
    });
    assert!(
        observed,
        "the authority did not see eight overlapping ranges"
    );
}

/// Equal wants share one request and one outcome, including validation and cache errors.
#[test]
fn overlapping_equal_mount_downloads_share_the_checked_outcome() {
    for (wrong_hash, poisoned) in [(false, false), (true, false), (false, true)] {
        let tree = PublishedTree::publish("overlapping-grain");
        let quota = if wrong_hash || poisoned { QUOTA } else { 128 };
        let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), quota);
        let grain = reads.grain(b'A', 512);
        if wrong_hash {
            let wrong = reads.grain(b'B', 512);
            let entry = reads.session.entries[&wrong.id];
            Arc::make_mut(&mut reads.session.entries).insert(grain.id, entry);
        }
        let local = Arc::clone(reads.session.local.as_ref().unwrap());
        let mut backend = reads.session;
        let mut leader = backend.content().unwrap();
        let mut follower = backend.content().unwrap();
        reads.pause.arm();
        std::thread::scope(|scope| {
            let first = scope.spawn(move || leader.grain(&grain.id, 512));
            let entered = reads.pause.wait_entered();
            let second = scope.spawn(move || follower.grain(&grain.id, 512));
            let started = wait_for_download_condition(|| {
                local.try_lock().is_ok_and(|local| local.ram.misses == 2)
            });
            if poisoned && started {
                poison_cache_lock(&local);
            }
            reads.pause.release();
            assert!(entered);
            assert!(started, "the second reader did not reach the local cache");
            let first = first.join().unwrap();
            let second = second.join().unwrap();
            assert_eq!(first, second);
            if poisoned {
                assert_eq!(
                    first,
                    Err(GrainUnavailable::new(super::super::content::POISONED))
                );
            } else if wrong_hash {
                assert!(first.is_err());
            } else {
                assert_eq!(first.unwrap(), vec![b'A'; 512]);
            }
        });
        assert_eq!(reads.state.lock().unwrap().ranges.len(), 1);
        assert!(!object_path(&reads.dir.0, &grain.id).try_exists().unwrap());
    }
}

/// A frame with the right hash and a shorter length than requested is discarded.
#[test]
fn short_mount_download_is_never_inserted() {
    let tree = PublishedTree::publish("short-grain");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    let grain = reads.grain(b'A', 512);
    assert!(reads.session.fetch_grain(&grain.id, 513).is_err());
    assert!(!object_path(&reads.dir.0, &grain.id).try_exists().unwrap());
    reads.read(grain, b'A', 2);
}

/// Overlapping reads of the same grain check their own declared lengths.
#[test]
fn overlapping_mount_downloads_check_different_lengths() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    let mut correct = reads.session.content().unwrap();
    let mut incorrect = reads.session.content().unwrap();
    let local = reads.session.local.as_ref().unwrap();
    reads.pause.arm();
    std::thread::scope(|scope| {
        let first = scope.spawn(move || correct.grain(&grain.id, 512));
        let entered = reads.pause.wait_entered();
        let second = scope.spawn(move || incorrect.grain(&grain.id, 513));
        let overlapped = wait_for_download_condition(|| {
            local.try_lock().is_ok_and(|local| local.ram.misses == 2)
        });
        reads.pause.release();

        assert!(entered && overlapped);
        assert_eq!(first.join().unwrap().unwrap(), vec![b'A'; 512]);
        assert!(
            second.join().unwrap().is_err(),
            "the 513-byte read accepted the 512-byte result"
        );
    });
    reads.gets(2);
}

/// A stop receiver can only be changed while no content handle is live.
#[test]
fn read_stop_refuses_changes_while_a_content_handle_is_live() {
    let mut reads = Reads::new();
    let grain = reads.grain(b'A', 512);
    let (_active, running) = tokio::sync::watch::channel(false);
    let (_stop, stopped) = tokio::sync::watch::channel(true);

    for installed in [None, Some(running)] {
        if let Some(installed) = installed {
            reads.session.set_read_stop(installed).unwrap();
        }
        let handle = reads.session.content().unwrap();
        let refused = reads.session.set_read_stop(stopped.clone());
        assert_eq!(
            reads.session.fetch_grain(&grain.id, 512).unwrap(),
            vec![b'A'; 512],
            "the proposed receiver affected the session while a handle was live"
        );
        assert!(refused.is_err());
        let error = refused.unwrap_err();
        let error: &(dyn std::error::Error + Send + Sync + 'static) = &error;
        assert_eq!(
            error.to_string(),
            "drop all content handles before setting the mount read stop receiver"
        );
        drop(handle);
    }
    reads.session.set_read_stop(stopped).unwrap();
    assert_eq!(
        reads.session.content().unwrap().grain(&grain.id, 512),
        Err(GrainUnavailable::new(super::super::READ_STOPPED))
    );
}

/// Polls a test witness with enough time for a caller to release a held read on failure.
fn wait_for_download_condition(mut ready: impl FnMut() -> bool) -> bool {
    (0..200).any(|_| {
        if ready() {
            return true;
        }
        crate::overlay_test_support::block_for_test(Duration::from_millis(10));
        false
    })
}

/// A short read can finish before an already pending read on the same runtime.
#[test]
fn short_mount_download_finishes_before_the_held_download() {
    let mut reads = Reads::new();
    read_short_while_long_is_held(&mut reads, None);
    reads.gets(2);
}

/// Confirms the short read can finish independently and samples the window while the long read waits.
#[track_caller]
fn read_short_while_long_is_held(reads: &mut Reads, fault: Option<RangeFault>) -> usize {
    let slow = reads.grain(b'L', MIB);
    let fast = reads.grain(b'S', 512);
    let mut long = reads.session.content().unwrap();
    let mut short = reads.session.content().unwrap();
    let (done, completed) = std::sync::mpsc::channel();
    reads.pause.arm();
    assert!(
        !reads.pause.disarm_after_entry(Duration::ZERO),
        "disarmed before a download reached the pause"
    );
    std::thread::scope(|scope| {
        let first = scope.spawn(move || long.grain(&slow.id, slow.unpacked_len));
        let entered = reads.pause.disarm_after_entry(Duration::from_secs(10));
        reads.state.lock().unwrap().next_range_fault = fault;
        scope.spawn(move || done.send(short.grain(&fast.id, fast.unpacked_len)).unwrap());
        let fast_bytes = completed.recv_timeout(Duration::from_secs(2));
        let window = reads
            .session
            .local
            .as_ref()
            .unwrap()
            .try_lock()
            .ok()
            .map(|local| local.fetch_state.window());
        let pending = !first.is_finished();
        reads.pause.release();
        assert!(entered && pending);
        assert_eq!(fast_bytes.unwrap().unwrap(), vec![b'S'; 512]);
        assert_eq!(first.join().unwrap().unwrap(), vec![b'L'; MIB]);
        window.unwrap()
    })
}

/// A leader panic is marked before joined readers wake, and stop also frees its slot.
#[test]
fn panic_and_stop_release_joined_mount_downloads() {
    use granary_fuse::{ReadContent as _, ReadGrain, ReadPass};
    use std::sync::atomic::{AtomicBool, Ordering};

    for panic in [false, true] {
        let mut reads = Reads::new();
        let grain = reads.grain(b'A', 512);
        if panic {
            reads.state.lock().unwrap().next_range_fault = Some(RangeFault::Panic);
        }
        let (stop, stopped) = tokio::sync::watch::channel(false);
        reads.session.set_read_stop(stopped).unwrap();
        let local = Arc::clone(reads.session.local.as_ref().unwrap());
        let mut leader = reads.session.clone_content().unwrap();
        let mut follower = reads.session.content().unwrap();
        let seen = Arc::new(AtomicBool::new(false));
        let mark = Arc::clone(&seen);
        let observed = Arc::clone(&local);
        let (cleanup, cleaned) = std::sync::mpsc::channel();
        leader.set_panic_notify(Box::new(move || {
            // Report to the test thread so a failed check cannot panic during unwind.
            let idle = observed.try_lock().map(|cache| cache.downloads_are_idle());
            let _ = cleanup.send(idle.ok());
            mark.store(true, Ordering::Release);
        }));
        reads.pause.arm();
        let (done, completed) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let first = scope.spawn(move || leader.grain(&grain.id, 512));
            let entered = reads.pause.wait_entered();
            let seen_by_follower = Arc::clone(&seen);
            scope.spawn(move || {
                let result = follower.grain(&grain.id, 512);
                let _ = done.send((result, seen_by_follower.load(Ordering::Acquire)));
            });
            let joined = wait_for_download_condition(|| {
                local.try_lock().is_ok_and(|local| local.ram.misses == 2)
            });
            let (resumed, resume) = std::sync::mpsc::channel();
            let mut parked = false;
            if panic {
                let content = reads.session.clone_read_content().unwrap();
                let (probe, probed) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    let _ = probe.send(content.fetch_grain(
                        &grain.id,
                        512,
                        ReadPass::Download {
                            may_park: true,
                            replay: false,
                        },
                    ));
                });
                if let Ok(Ok(ReadGrain::Pending(subscribe))) =
                    probed.recv_timeout(Duration::from_secs(2))
                {
                    subscribe(Box::new(move |success| {
                        let _ = resumed.send((success, seen.load(Ordering::Acquire)));
                    }));
                    parked = true;
                }
                reads.pause.release();
            } else {
                stop.send_replace(true);
            }
            let second = completed.recv_timeout(Duration::from_secs(2));
            // Release both sources of waiting even if a check fails.
            stop.send_replace(true);
            reads.pause.release();
            assert!(entered && joined);
            let first = first.join();
            assert!(!panic || parked, "parked pass waited");
            let expected_cleanup = panic.then_some(Some(true));
            assert_eq!(cleaned.try_recv().ok(), expected_cleanup);
            let (second, seen_at_reply) = second.unwrap();
            let second = second.unwrap_err();
            if panic {
                assert!(first.is_err());
                assert!(second.to_string().contains("panic"));
                assert_eq!(
                    resume.recv_timeout(Duration::from_secs(2)),
                    Ok((false, true))
                );
                assert!(seen_at_reply, "synchronous reply preceded mark");
            } else {
                assert!(!seen_at_reply);
                assert_eq!(first.unwrap(), Err(second.clone()));
                assert_eq!(second, GrainUnavailable::new(super::super::READ_STOPPED));
            }
        });
        assert_eq!(reads.state.lock().unwrap().ranges.len(), 1);
        let (_restart, restarted) = tokio::sync::watch::channel(false);
        reads.session.set_read_stop(restarted).unwrap();
        assert_eq!(
            reads.session.fetch_grain(&grain.id, 512).unwrap(),
            vec![b'A'; 512]
        );
        reads.gets(2);
        reads.report(&[("origin_requests_total", 2)]);
    }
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
            .lock_content_cache()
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
    assert_eq!(reads.session.lock_content_cache().ram.len(), 1);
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
    assert!(!reads.session.lock_content_cache().ram.contains(&second.id));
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
                let mut local = reads.session.lock_content_cache();
                let cache = local.cache.as_mut().unwrap();
                cache.record_insert_for_test(&first.id, size);
            }
        };

        damage(&mut reads);
        reads.state.lock().unwrap().ranges_offline = true;
        let offline = reads.session.grain(&first.id, first.unpacked_len);
        if good {
            assert_eq!(offline.unwrap(), left, "{context}");
            // Nothing in memory may answer the online reads below.
            assert_eq!(reads.session.lock_content_cache().ram.len(), 0, "{context}");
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
        reads
            .session
            .lock_content_cache()
            .cache
            .take()
            .unwrap()
            .close()
            .unwrap();
        let mut reopened = crate::cache::tests::open(&reads.dir.0, QUOTA);
        assert_eq!(reopened.get(&first.id).as_deref(), Some(left), "{context}");
        assert_eq!(
            std::fs::read(object_path(&reads.dir.0, &first.id)).unwrap(),
            left,
            "{context}"
        );
    }
}

/// A speculative miss records no work until a worker takes the want.
#[test]
fn pooled_cold_want_counts_once() {
    use granary_fuse::{ReadGrain, ReadPass};

    let mut reads = Reads::new();
    let grain = reads.grain(b'C', 512);
    let content = reads.session.clone_read_content().unwrap();
    let before = reads.session.lock_content_cache().fetch_state.counters();
    assert!(matches!(
        content
            .fetch_grain(&grain.id, 512, ReadPass::Local)
            .unwrap(),
        ReadGrain::Miss
    ));
    {
        let local = reads.session.lock_content_cache();
        assert_eq!(local.fetch_state.counters().wants_bin, before.wants_bin);
        assert_eq!(local.ram.misses, 0);
    }
    assert!(matches!(
        content.fetch_grain(&grain.id, 512, ReadPass::Download { may_park: true, replay: false }).unwrap(),
        ReadGrain::Ready(bytes) if bytes == vec![b'C'; 512]
    ));
    let local = reads.session.lock_content_cache();
    let after = local.fetch_state.counters();
    assert_eq!(after.wants_bin - before.wants_bin, 1);
    assert_eq!(after.cache_misses - before.cache_misses, 1);
    assert_eq!(local.ram.misses, 1);
    drop(local);
    reads.gets(1);
}

/// Replaying a cached prefix leaves its disk and RAM counters at one probe.
#[test]
fn pooled_read_counts_each_position_once_across_three_grains() {
    use granary_fuse::{ReadGrain, ReadPass};

    let tree = PublishedTree::publish("pooled-accounting");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    let disk = reads.grain(b'D', 512);
    let ram = reads.grain(b'R', 512);
    let cold = reads.grain(b'C', 512);
    reads.read(disk, b'D', 1);
    let (before, ram_misses) = {
        let mut local = reads.session.lock_content_cache();
        local
            .ram
            .retain_if_refused(ram.id, &[b'R'; 512], Some(InsertOutcome::Watermark));
        (local.fetch_state.counters(), local.ram.misses)
    };
    let source = reads.session.clone_read_content().unwrap();
    for pass in [
        ReadPass::Local,
        ReadPass::Download {
            may_park: true,
            replay: true,
        },
    ] {
        for (grain, tag) in [(disk, b'D'), (ram, b'R')] {
            assert!(matches!(source.fetch_grain(&grain.id, 512, pass).unwrap(),
                ReadGrain::Ready(bytes) if bytes == vec![tag; 512]));
        }
        if pass == ReadPass::Local {
            assert!(matches!(
                source.fetch_grain(&cold.id, 512, pass).unwrap(),
                ReadGrain::Miss
            ));
        }
    }
    let pass = ReadPass::Download {
        may_park: true,
        replay: false,
    };
    assert!(matches!(source.fetch_grain(&cold.id, 512, pass).unwrap(),
        ReadGrain::Ready(bytes) if bytes == vec![b'C'; 512]));
    let local = reads.session.lock_content_cache();
    let after = local.fetch_state.counters();
    assert_eq!(after.wants_bin - before.wants_bin, 2);
    assert_eq!(after.cache_hits - before.cache_hits, 1);
    assert_eq!(after.cache_misses - before.cache_misses, 1);
    assert_eq!(local.ram.hits, 1);
    assert_eq!(local.ram.misses - ram_misses, 2);
}

/// A parked grain reports the checked outcome even when it cannot enter the cache.
#[test]
fn pooled_content_publishes_one_checked_outcome_to_parked_readers() {
    use granary_fuse::{ReadGrain, ReadPass};
    for fault in [None, Some(RangeFault::Corrupt), Some(RangeFault::Panic)] {
        let tree = PublishedTree::publish("parked-outcome");
        let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), 128);
        let grain = reads.grain(b'A', 512);
        let before = reads.session.lock_content_cache().fetch_state.counters();
        let succeeded = fault.is_none();
        let panicked = matches!(fault, Some(RangeFault::Panic));
        reads.state.lock().unwrap().next_range_fault = fault;
        let content = reads.session.clone_read_content().unwrap();
        let local = content
            .fetch_grain(&grain.id, 512, ReadPass::Local)
            .unwrap();
        assert!(matches!(local, ReadGrain::Miss));
        reads.gets(0);
        reads.pause.arm();
        let (send, receive) = std::sync::mpsc::channel();
        let first = std::thread::spawn(move || {
            content.fetch_grain(
                &grain.id,
                512,
                ReadPass::Download {
                    may_park: true,
                    replay: false,
                },
            )
        });
        let entered = reads.pause.wait_entered();
        let content = reads.session.clone_read_content().unwrap();
        let (probes, probe_results) = std::sync::mpsc::channel();
        let follower = std::thread::spawn(move || {
            let joined = content.fetch_grain(
                &grain.id,
                512,
                ReadPass::Download {
                    may_park: true,
                    replay: false,
                },
            );
            let late = content.fetch_grain(
                &grain.id,
                512,
                ReadPass::Download {
                    may_park: true,
                    replay: false,
                },
            );
            let _ = probes.send((joined, late));
        });
        let results = probe_results.recv_timeout(Duration::from_secs(2));
        // Exercise registration both before and after completion.
        let (late_send, late_receive) = std::sync::mpsc::channel();
        let late = results.map(|(joined, late)| {
            if let Ok(ReadGrain::Pending(subscribe)) = joined {
                subscribe(Box::new(move |outcome| send.send(outcome).unwrap()));
            }
            late
        });
        reads.pause.release();
        let first = first.join();
        follower.join().unwrap();
        assert!(entered);
        let ReadGrain::Pending(late) = late
            .expect("the joiners waited for the held download")
            .unwrap()
        else {
            panic!("the late reader did not park at the held download");
        };
        let joined = receive.recv_timeout(Duration::from_secs(2)).unwrap();
        late(Box::new(move |outcome| late_send.send(outcome).unwrap()));
        assert_eq!(
            late_receive.recv_timeout(Duration::from_secs(2)).unwrap(),
            joined
        );
        assert_eq!(joined, succeeded);
        if panicked {
            assert!(first.is_err());
        } else if succeeded {
            assert!(
                matches!(first.unwrap().unwrap(), ReadGrain::Ready(bytes) if bytes == vec![b'A'; 512])
            );
        } else {
            assert!(first.unwrap().is_err());
        }
        assert!(!object_path(&reads.dir.0, &grain.id).exists());
        reads.gets(1);
        let after = reads.session.lock_content_cache().fetch_state.counters();
        assert_eq!(after.wants_bin - before.wants_bin, 1);
    }
}

/// One original GET and at most 31 repeats when neither cache can admit an 8 MiB grain.
#[test]
fn pooled_refused_max_grain_can_be_downloaded_once_per_reader() {
    use granary_fuse::{ReadGrain, ReadPass};

    let tree = PublishedTree::publish("refused-max-grain");
    let mut reads = Reads::open(&tree, scratch_cache_dir(), under_watermark(), QUOTA);
    let grain = reads.grain(b'R', 8 * MIB);
    let before = reads.session.lock_content_cache().fetch_state.counters();
    let content = reads.session.clone_read_content().unwrap();
    let first = reads.session.clone_read_content().unwrap();
    let pass = ReadPass::Download {
        may_park: true,
        replay: false,
    };
    reads.pause.arm();
    let leader = std::thread::spawn(move || first.fetch_grain(&grain.id, grain.unpacked_len, pass));
    let entered = reads.pause.wait_entered();
    let want = binmap_want(
        (&reads.session.entries, &reads.session.bins),
        &grain.id,
        grain.unpacked_len,
    )
    .unwrap();
    let publication = reads.session.lock_content_cache().download_result(&want);
    let (send, joined) = std::sync::mpsc::channel();
    let mut parked = 0;
    if entered {
        for _ in 0..31 {
            let result = content.fetch_grain(&grain.id, grain.unpacked_len, pass);
            if let Ok(ReadGrain::Pending(subscribe)) = result {
                let send = send.clone();
                subscribe(Box::new(move |success| {
                    let _ = send.send(success);
                }));
                parked += 1;
            }
        }
    }
    reads.pause.release();
    assert_eq!(parked, 31);
    assert!(
        matches!(leader.join().unwrap().unwrap(), ReadGrain::Ready(bytes)
        if bytes.len() == 8 * MIB && bytes.iter().all(|byte| *byte == b'R'))
    );
    reads.gets(1);
    let shared = reads.session.lock_content_cache().fetch_state.counters();
    let publication = publication.unwrap();
    let payload = Arc::downgrade(publication.borrow().as_ref().unwrap().as_ref().unwrap());
    drop(publication);
    assert!(
        payload.upgrade().is_none(),
        "published payload remained live with 31 waiters"
    );
    // Serialize final passes to realize the upper bound: each sees the cache
    // refusal after the previous worker has retired its download.
    let pass = ReadPass::Download {
        may_park: false,
        replay: true,
    };
    for _ in 0..31 {
        assert!(joined.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(
            matches!(content.fetch_grain(&grain.id, grain.unpacked_len, pass).unwrap(),
            ReadGrain::Ready(bytes) if bytes.len() == 8 * MIB && bytes.iter().all(|byte| *byte == b'R'))
        );
    }
    reads.gets(32);
    reads.refused(grain);
    let cache = reads.session.lock_content_cache();
    let after = cache.fetch_state.counters();
    assert_eq!(after.wants_bin - shared.wants_bin, 31);
    assert_eq!(after.wants_bin - before.wants_bin, 32);
    assert_eq!(after.cache_hits - before.cache_hits, 0);
    assert_eq!(after.cache_misses - before.cache_misses, 32);
    assert_eq!(after.origin_requests - before.origin_requests, 32);
    assert_eq!(cache.ram.bytes, 0);
    assert_eq!(cache.ram.misses, 32);
    assert_eq!(cache.ram.oversized_bypasses, 32);
}

/// A resumed reader joins a new download of its uncached grain on its own thread.
#[test]
fn pooled_resumed_read_joins_a_fresh_download_until_completion_or_stop() {
    use granary_fuse::{ReadContent as _, ReadGrain, ReadPass};

    for stop_while_joined in [false, true] {
        let tree = PublishedTree::publish("resumed-join");
        let mut reads = Reads::open(&tree, scratch_cache_dir(), under_watermark(), QUOTA);
        let grain = reads.grain(b'R', 8 * MIB);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        reads.session.set_read_stop(stopped).unwrap();
        let content = reads.session.clone_read_content().unwrap();
        let leader = reads.session.clone_read_content().unwrap();
        let pass = ReadPass::Download {
            may_park: true,
            replay: false,
        };
        reads.pause.arm();
        let first =
            std::thread::spawn(move || leader.fetch_grain(&grain.id, grain.unpacked_len, pass));
        let entered = reads.pause.wait_entered();
        let parked = entered.then(|| content.fetch_grain(&grain.id, grain.unpacked_len, pass));
        let (resumed, resume) = std::sync::mpsc::channel();
        let subscribed = if let Some(Ok(ReadGrain::Pending(subscribe))) = parked {
            subscribe(Box::new(move |success| resumed.send(success).unwrap()));
            true
        } else {
            false
        };
        reads.pause.release();
        assert!(matches!(
            first.join().unwrap().unwrap(),
            ReadGrain::Ready(_)
        ));
        assert!(subscribed && resume.recv_timeout(Duration::from_secs(2)).unwrap());
        reads.refused(grain);

        // Re-arm the transport with a fresh pause while keeping the same caches and mapping.
        let pause = RangeReadPause::armed();
        reads.session.remote = Arc::new(
            Authority::new(&tree, &reads.state)
                .with_publication()
                .with_range_pause(pause.clone()),
        );
        let mut leader = reads.session.clone_content().unwrap();
        // The resumed reader must stop while the new download stays held.
        leader.read_stop = None;
        let (done, completed) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let fresh =
                scope.spawn(move || leader.fetch_grain(&grain.id, grain.unpacked_len, pass));
            let entered = pause.wait_entered();
            let receivers = stop.receiver_count();
            scope.spawn(move || {
                let pass = ReadPass::Download {
                    may_park: false,
                    replay: true,
                };
                let _ = done.send(content.fetch_grain(&grain.id, grain.unpacked_len, pass));
            });
            // The synchronous wait clones the stop receiver for as long as it waits.
            let joined = wait_for_download_condition(|| stop.receiver_count() > receivers);
            let pending = completed.try_recv();
            if stop_while_joined {
                stop.send_replace(true);
            } else {
                pause.release();
            }
            let outcome = completed.recv_timeout(Duration::from_secs(2));
            pause.release();
            assert!(
                entered && joined,
                "the resumed reader did not wait on the new download"
            );
            assert!(matches!(pending, Err(std::sync::mpsc::TryRecvError::Empty)));
            let result = outcome.unwrap();
            if stop_while_joined {
                assert_eq!(
                    result.unwrap_err(),
                    GrainUnavailable::new(super::super::READ_STOPPED)
                );
            } else {
                assert!(matches!(
                    result.unwrap(), ReadGrain::Ready(bytes) if bytes.len() == 8 * MIB && bytes.iter().all(|byte| *byte == b'R')
                ));
            }
            assert!(matches!(
                fresh.join().unwrap().unwrap(),
                ReadGrain::Ready(_)
            ));
        });
        reads.gets(2);
    }
}

#[cfg(target_os = "linux")]
mod read_pool_linux;
