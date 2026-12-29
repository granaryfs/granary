// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Exercises cold and warm reads through a real kernel FUSE session.

use super::*;
use crate::mount::tests::writable::session_guard::SessionGuard;

const READERS: usize = 32;
const WAIT: Duration = Duration::from_secs(3);

/// Skips ordinary runs without FUSE and requires it in the mounted CI suite.
#[track_caller]
fn venue(name: &str) -> bool {
    if Path::new("/dev/fuse").exists() {
        return true;
    }
    assert!(
        std::env::var_os("GRANARY_SYNC_WIRE_VENUE").is_none(),
        "missing venue evidence for {name}: /dev/fuse unavailable"
    );
    eprintln!("SKIPPED-NO-DEV-FUSE {name}");
    false
}

/// Starts the pooled adapter on the fixture's pinned snapshot and cache.
fn mount_pool(
    mut session: MountSession<Authority>,
    snapshot: Snapshot,
    paths: &Paths,
    notify_panic: impl Fn() + Send + Sync + 'static,
) -> (SessionGuard, impl Fn()) {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    session.set_read_stop(stopped).unwrap();
    let content = session.clone_read_content().unwrap();
    let mut filesystem = granary_fuse::GranaryFs::new(
        snapshot,
        session,
        1,
        granary_fuse::MountWritability::ReadOnly,
    )
    .unwrap();
    filesystem.on_worker_panic(Box::new(notify_panic));
    let stop = filesystem
        .start_read_pool(
            content,
            Box::new(move || {
                stop.send_replace(true);
            }),
        )
        .unwrap();
    let mut config = granary_fuse::session_config(false);
    config.n_threads = Some(4);
    let mounted =
        granary_fuse::spawn_filesystem(filesystem, &paths.mountpoint, &config, |_| Ok(())).unwrap();
    (SessionGuard::new(mounted, &paths.mountpoint), stop)
}

/// Gives each concurrent cold read a distinct inode and grain in the authority.
fn cold_files() -> [(String, [u8; 512]); READERS] {
    std::array::from_fn(|n| (format!("cold-{n}"), [u8::try_from(n).unwrap(); 512]))
}

/// Holds all eight origin calls while fresh metadata, RAM and disk probes answer.
#[test]
fn writable_linux_ro_pool_serves_local_reads_while_32_cold_reads_wait() {
    if !venue("writable_linux_ro_pool_serves_local_reads_while_32_cold_reads_wait") {
        return;
    }
    let cold = cold_files();
    let mut files: Vec<_> = cold
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let disk = b"cached on disk";
    let memory = b"retained in memory";
    files.extend([("disk", disk.as_slice()), ("memory", memory.as_slice())]);
    let tree = PublishedTree::publish_with_files("pooled-local-reads", &files);
    let mut reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    assert_eq!(
        reads
            .session
            .fetch_grain(&GrainId::of(disk), u32::try_from(disk.len()).unwrap())
            .unwrap(),
        disk
    );
    reads.session.lock_content_cache().ram.retain_if_refused(
        GrainId::of(memory),
        memory,
        Some(InsertOutcome::Watermark),
    );
    reads.state.lock().unwrap().ranges.clear();
    let local = Arc::clone(reads.session.local.as_ref().unwrap());
    let paths = Paths::new();
    let (mut mounted, _) = mount_pool(reads.session, reads.snapshot, &paths, || {});
    reads.pause.arm();
    std::thread::scope(|scope| {
        let cold_reads: Vec<_> = cold
            .iter()
            .map(|(name, _)| {
                let path = paths.mountpoint.join(name);
                scope.spawn(move || std::fs::read(path))
            })
            .collect();
        let dispatched = wait_for_download_condition(|| {
            reads.state.lock().unwrap().ranges.len() == 8
                && local
                    .try_lock()
                    .is_ok_and(|cache| cache.local_read_misses >= READERS)
        });
        let (done, answer) = std::sync::mpsc::channel();
        let mountpoint = &paths.mountpoint;
        scope.spawn(move || {
            let result = (|| -> std::io::Result<_> {
                let len = std::fs::metadata(mountpoint.join("disk"))?.len();
                let listing = std::fs::read_dir(mountpoint)?
                    .collect::<std::io::Result<Vec<_>>>()?
                    .len();
                Ok((
                    len,
                    listing,
                    std::fs::read(mountpoint.join("disk"))?,
                    std::fs::read(mountpoint.join("memory"))?,
                ))
            })();
            let _ = done.send(result);
        });
        let answer = answer.recv_timeout(WAIT);
        let held = reads.state.lock().unwrap().ranges.len();
        reads.pause.release();
        assert!(
            dispatched,
            "the authority did not see eight downloads with 32 cold callbacks dispatched"
        );
        assert_eq!(held, 8);
        let (size, listed, disk_hit, ram_hit) = answer
            .expect("a local FUSE probe waited for the origin")
            .unwrap();
        assert_eq!(size, disk.len() as u64);
        assert!(listed >= READERS + 2);
        assert_eq!(disk_hit, disk);
        assert_eq!(ram_hit, memory);
        for (reader, (_, bytes)) in cold_reads.into_iter().zip(cold) {
            assert_eq!(reader.join().unwrap().unwrap(), bytes);
        }
    });
    assert_eq!(reads.state.lock().unwrap().ranges.len(), READERS);
    mounted.finish().unwrap();
}

/// Joiners release their seats and reuse the result kept in the local caches.
#[test]
fn writable_linux_ro_pool_serves_an_unrelated_short_read_while_equal_reads_are_parked() {
    if !venue("writable_linux_ro_pool_serves_an_unrelated_short_read_while_equal_reads_are_parked")
    {
        return;
    }
    let shared = [b'S'; 512];
    let short = [b'Q'; 512];
    let names: Vec<_> = (0..12).map(|n| format!("shared-{n}")).collect();
    let mut files: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), shared.as_slice()))
        .collect();
    files.push(("short", short.as_slice()));
    let tree = PublishedTree::publish_with_files("pooled-joiners", &files);
    let reads = Reads::open(&tree, scratch_cache_dir(), under_watermark(), QUOTA);
    let local = Arc::clone(reads.session.local.as_ref().unwrap());
    let paths = Paths::new();
    let (mut mounted, _) = mount_pool(reads.session, reads.snapshot, &paths, || {});
    reads.pause.arm();
    std::thread::scope(|scope| {
        let readers: Vec<_> = names
            .iter()
            .map(|name| {
                let path = paths.mountpoint.join(name);
                scope.spawn(move || std::fs::read(path))
            })
            .collect();
        let parked = wait_for_download_condition(|| {
            local
                .try_lock()
                .is_ok_and(|cache| cache.parked_read_count() == names.len() - 1)
        });
        if !reads.pause.disarm_after_entry(WAIT) {
            reads.pause.release();
            panic!("the shared download did not reach the transport pause");
        }
        let (send, received) = std::sync::mpsc::channel();
        let path = paths.mountpoint.join("short");
        scope.spawn(move || {
            let _ = send.send(std::fs::read(path));
        });
        let answer = received.recv_timeout(WAIT);
        reads.pause.release();
        assert!(parked, "a joiner held a download seat");
        assert_eq!(
            answer
                .expect("short read waited for the held grain")
                .unwrap(),
            short
        );
        for reader in readers {
            assert_eq!(reader.join().unwrap().unwrap(), shared);
        }
    });
    assert_eq!(reads.state.lock().unwrap().ranges.len(), 2);
    mounted.finish().unwrap();
}

/// Stop answers waiting replies and cancels the transport calls already in progress.
#[test]
fn writable_linux_ro_pool_stop_drains_waiting_and_active_reads() {
    if !venue("writable_linux_ro_pool_stop_drains_waiting_and_active_reads") {
        return;
    }
    let cold = cold_files();
    let files: Vec<_> = cold
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let tree = PublishedTree::publish_with_files("pooled-stop", &files);
    let reads = Reads::open(&tree, scratch_cache_dir(), above_watermark(), QUOTA);
    let local = Arc::clone(reads.session.local.as_ref().unwrap());
    let paths = Paths::new();
    let (mut mounted, stop) = mount_pool(reads.session, reads.snapshot, &paths, || {});
    reads.pause.arm();
    std::thread::scope(|scope| {
        let (reply, replies) = std::sync::mpsc::channel();
        for (name, _) in cold {
            let path = paths.mountpoint.join(name);
            let reply = reply.clone();
            scope.spawn(move || {
                let _ = reply.send(std::fs::read(path));
            });
        }
        let queued = wait_for_download_condition(|| {
            reads.state.lock().unwrap().ranges.len() == 8
                && local
                    .try_lock()
                    .is_ok_and(|cache| cache.local_read_misses >= READERS)
        });
        stop();
        let outcomes: Vec<_> = (0..READERS).map(|_| replies.recv_timeout(WAIT)).collect();
        // Release the fixture even if stop failed so readers cannot strand the test.
        reads.pause.release();
        assert!(queued, "both queued and active reads are required");
        for outcome in outcomes {
            assert_eq!(
                outcome
                    .expect("stop stranded a read")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EIO)
            );
        }
    });
    assert_eq!(reads.state.lock().unwrap().ranges.len(), 8);
    mounted.finish().unwrap();
    assert!(!reads.dir.0.join("guard").exists());
}

/// Unmount observes the pool panic before deciding whether to clean the cache.
#[test]
fn writable_linux_ro_pool_panic_leaves_the_cache_guard_during_unmount() {
    if !venue("writable_linux_ro_pool_panic_leaves_the_cache_guard_during_unmount") {
        return;
    }
    let reads = Reads::new();
    let paths = Paths::new();
    let (notify, panic) = std::sync::mpsc::channel();
    let (release_worker, finish_unwind) = std::sync::mpsc::channel();
    let finish_unwind = Mutex::new(finish_unwind);
    let (mut mounted, _) = mount_pool(reads.session, reads.snapshot, &paths, move || {
        let _ = notify.send(());
        // Keep the worker unwinding while the supervisor starts unmount.
        let _ = finish_unwind.lock().unwrap().recv_timeout(WAIT * 2);
    });
    let identity = granary_fuse::MountIdentity::capture(&paths.mountpoint).unwrap();
    reads.state.lock().unwrap().next_range_fault = Some(RangeFault::Panic);
    reads.pause.arm();
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| std::fs::read(paths.mountpoint.join("f.txt")));
        let entered = reads.pause.wait_entered();
        reads.pause.release();
        assert!(entered);
        panic
            .recv_timeout(WAIT)
            .expect("pool panic was not reported");
        let unmount = scope.spawn(|| mounted.finish());
        let detached = wait_for_download_condition(|| matches!(identity.listed(), Ok(false)));
        let blocked = !unmount.is_finished();
        let _ = release_worker.send(());
        unmount.join().unwrap().unwrap();
        assert!(
            detached && blocked,
            "unmount did not overlap the pool unwind"
        );
        assert!(reader.join().unwrap().is_err());
    });
    assert!(reads.dir.0.join("guard").exists());
}
