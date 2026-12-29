// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A landing installed as the kernel's view: identities kept and re-keyed,
//! held descriptors on replaced paths, and a closed view's revocation.

use super::super::super::commit_lane::{
    publish_head, publish_source,
    view_install::{Latch, ReleaseOnDrop},
};
use super::*;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

/// How long a row waits for a detached revocation to reach the kernel.
const REVOKE_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// A library attachment warns for the initial view or its first qualifying own commit.
#[test]
fn writable_linux_view_warns_about_served_metadata() {
    if !venue("writable_linux_view_warns_about_served_metadata") {
        return;
    }
    let identity = "mount::tests::writable::mounted::sync::view::writable_linux_view_warns_about_served_metadata";
    if !crate::test_child::in_test_child(identity, |_| {}) {
        return;
    }
    let reports = crate::local_report::local_capture();
    for route in ["start", "own commit", "failed attachment"] {
        let paths = Paths::new();
        let tree = mounted_operation_tree();
        let (ready, state, _) = attempt(&input(&tree, &paths), &tree, "valid", &Events::default());
        let mut ready = ready.unwrap();
        let commit = (route == "own commit").then(|| {
            let remote = Arc::new(Authority::new(&tree, &state).with_publication());
            let content = Arc::new(
                ready
                    .backend_for_test()
                    .sync_content(remote.clone())
                    .unwrap(),
            );
            let (runtime, _, engine) = attach_engine(
                &mut ready,
                remote,
                &content,
                &state,
                None,
                MountedRuntime::Accelerated,
            );
            let root = read_published(&tree, &tree.volume, tree.seq);
            let (pre, _) = runtime
                .block_on(crate::resolve::preamble_with_charge(&tree.remote, &root, 0))
                .unwrap();
            let size =
                crate::resolve::MetadataSize::new(pre.bins.len(), pre.entries.len(), &pre.nodes);
            let offset = 192 * 1_048_576 - size.binmap_bytes - size.structure_bytes - 1;
            (runtime, engine, offset)
        });
        let offset = commit
            .as_ref()
            .map_or(192 * 1_048_576, |(_, _, offset)| *offset);
        ready
            .backend_for_test()
            .set_metadata_offset_for_test(offset);
        let baseline = reports.len();
        let attachment = ready.attach();
        if route == "failed attachment" {
            std::fs::remove_dir(&paths.mountpoint).unwrap();
            assert!(attachment.mount(1).is_err());
            assert!(
                reports
                    .since(baseline)
                    .iter()
                    .all(|line| !line.contains("uses about"))
            );
            continue;
        }
        let mut session = SessionGuard::new(attachment.mount(1).unwrap(), &paths.mountpoint);
        assert_eq!(
            std::fs::read(paths.mountpoint.join("f.txt")).unwrap(),
            FILE_CONTENT
        );
        let seq = if let Some((runtime, engine, _)) = &commit {
            assert!(
                reports
                    .since(baseline)
                    .iter()
                    .all(|line| !line.contains("uses about"))
            );
            let file = paths.mountpoint.join("published-by-the-mount");
            std::fs::write(&file, b"adds new metadata").unwrap();
            let lane = construct_commit(engine, runtime, 70).unwrap();
            assert!(landed(&drive_commit(engine, runtime, &lane, 80)));
            assert_eq!(std::fs::read(file).unwrap(), b"adds new metadata");
            remote_seq(&tree, runtime)
        } else {
            tree.seq
        };
        session.finish().unwrap();
        let warnings: Vec<_> = reports
            .since(baseline)
            .into_iter()
            .filter(|line| line.contains("uses about"))
            .collect();
        assert_eq!(warnings.len(), 1, "{route}: {warnings:?}");
        assert!(warnings[0].contains(&format!("version {seq} uses about")));
    }
}

/// Every path under `root` with its inode number and modification time.
fn identities(root: &Path) -> BTreeMap<std::path::PathBuf, (u64, i64, i64)> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                pending.push(path.clone());
            }
            found.insert(
                path,
                (metadata.ino(), metadata.mtime(), metadata.mtime_nsec()),
            );
        }
    }
    found
}

pub(super) fn errno<T>(result: std::io::Result<T>) -> Result<(), Option<i32>> {
    result.map(drop).map_err(|error| error.raw_os_error())
}

fn daemon_reads(fixture: &SyncMount) -> usize {
    fixture
        .observer
        .callback_results()
        .iter()
        .filter(|(callback, _)| matches!(callback, Callback::Read))
        .count()
}

/// Plant a root at `seq`, validly signed by the volume's key, in the
/// mount's cache, so a landing there is an equivocation.
fn plant_equivocation(fixture: &SyncMount, seq: u64) {
    let forged = super::super::super::super::sign_root(
        &fixture.tree,
        &fixture.tree.key,
        &fixture.tree.volume,
        seq,
        1,
        [0xAA; 16],
    );
    let path = fixture
        .paths
        .cache
        .join("roots")
        .join(fixture.tree.volume.as_str())
        .join(format!("{seq:020}"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, forged).unwrap();
}

/// What a held descriptor whose pages the kernel caches sees when a landing
/// closes the view: (its second read before the landing was answered from
/// the cache, the landing's refusal, a later read reached the daemon as a
/// READ, that read's answer). The pages are not dropped first: only the
/// revocation can make the read reach the daemon.
fn revoked_read(fixture: &SyncMount, route: &str) -> (bool, String, bool, Result<(), Option<i32>>) {
    let file = fixture.file();
    file.write_at(b"commit-route", 0).unwrap();
    let mut buffer = [0_u8; 8];
    file.read_at(&mut buffer, 0).unwrap();
    let before = daemon_reads(fixture);
    file.read_at(&mut buffer, 0).unwrap();
    let cached = daemon_reads(fixture) == before;
    let lane = fixture.construct_commit(70).unwrap();
    if route == "after_switch" {
        fixture.faults().arm(
            "fuse.view.install",
            "after_switch",
            1,
            crate::FaultAction::Fail,
        );
    } else {
        plant_equivocation(fixture, 2);
    }
    let result = fixture.drive_commit(&lane, 80);
    let outcome = result
        .as_ref()
        .err()
        .map_or_else(|| "landed".to_owned(), ToString::to_string);
    let (reached, answer) = read_after_revocation(fixture, &file);
    (cached, outcome, reached, answer)
}

/// Reads a cached descriptor until invalidation brings its READ to the daemon.
fn read_after_revocation(
    fixture: &SyncMount,
    file: &std::fs::File,
) -> (bool, Result<(), Option<i32>>) {
    let deadline = std::time::Instant::now() + REVOKE_BOUND;
    let mut buffer = [0_u8; 8];
    loop {
        let reads = daemon_reads(fixture);
        let answer = errno(file.read_at(&mut buffer, 0));
        if daemon_reads(fixture) > reads {
            return (true, answer);
        }
        if std::time::Instant::now() >= deadline {
            return (false, answer);
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn writable_linux_view_notifier_reaches_the_kernel() {
    if !venue("writable_linux_view_notifier_reaches_the_kernel") {
        return;
    }
    let fixture = SyncMount::new(sync_deadline());
    let (cached, outcome, reached, _) = revoked_read(&fixture, "after_switch");
    assert_eq!(
        (cached, outcome.as_str(), reached),
        (true, "landed", true),
        "(premise: a cached read sent no READ; the landing stands; after the \
         invalidation the held read reached the daemon)"
    );
    fixture.finish();
}

#[test]
fn writable_linux_view_closed_view_revokes_held_pages() {
    if !venue("writable_linux_view_closed_view_revokes_held_pages") {
        return;
    }
    let deadline = sync_deadline();
    let mut cases = 0;
    for (route, expected) in [
        ("after_switch", "landed"),
        ("equivocation", "intent refused: ViewRootEquivocation"),
    ] {
        let fixture = SyncMount::new(deadline);
        let second = std::fs::File::open(fixture.paths.mountpoint.join("sub/g.txt")).unwrap();
        let mut buffer = [0_u8; 8];
        second.read_exact_at(&mut buffer, 0).unwrap();
        let before = daemon_reads(&fixture);
        second.read_exact_at(&mut buffer, 0).unwrap();
        assert_eq!(
            daemon_reads(&fixture),
            before,
            "{route}: second inode is cached"
        );
        let observed = revoked_read(&fixture, route);
        assert_eq!(
            observed,
            (true, expected.to_owned(), true, Err(Some(5))),
            "{route}: (premise: a cached read sent no READ; the landing's outcome; the held \
             read reached the daemon; its answer)"
        );
        assert_eq!(
            read_after_revocation(&fixture, &second),
            (true, Err(Some(5))),
            "{route}: the second held inode must also lose its cached pages"
        );
        drop(second);
        fixture.finish();
        cases += 1;
    }
    assert_eq!(cases, 2);
}

#[test]
fn writable_linux_view_own_landing_keeps_identities_and_held_handles() {
    if !venue("writable_linux_view_own_landing_keeps_identities_and_held_handles") {
        return;
    }
    let fixture = SyncMount::new(sync_deadline());
    let file = fixture.file();
    file.write_at(b"commit-route", 0).unwrap();
    let before = identities(&fixture.paths.mountpoint);
    let lane = fixture.construct_commit(70).unwrap();
    let first = fixture.drive_commit(&lane, 80);
    let after = identities(&fixture.paths.mountpoint);
    let written = errno(file.write_at(b"after-landing", 0));
    let mut read = [0_u8; 13];
    let reread = errno(file.read_exact_at(&mut read, 0));
    let lane = fixture.construct_commit(71).unwrap();
    let second = fixture.drive_commit(&lane, 81);
    assert_eq!(
        (
            landed(&first),
            before.len() > 4 && before == after,
            written,
            reread,
            read.as_slice(),
            landed(&second),
            fixture.remote_seq(),
            fixture.bytes(b"f.txt").starts_with(b"after-landing"),
        ),
        (
            true,
            true,
            Ok(()),
            Ok(()),
            b"after-landing".as_slice(),
            true,
            3,
            true
        ),
        "an own landing moves no inode or time; the held descriptor keeps reading and \
         writing, and the next commit carries its write: before {before:?}, after {after:?}"
    );
    drop(file);
    fixture.finish();
}

#[test]
fn writable_linux_view_coalescer_landing_installs() {
    if !venue("writable_linux_view_coalescer_landing_installs") {
        return;
    }
    let fixture = SyncMount::live(sync_deadline(), crate::SyncOptions::default());
    let file = fixture.file();
    file.write_at(b"live-commit", 0).unwrap();
    drop(file);
    let before = identities(&fixture.paths.mountpoint);
    fixture.mark_close();
    fixture.wait("live landing", || super::remote::pin_seq(&fixture) == 2);
    fixture.assert_saw_commit();
    let after = identities(&fixture.paths.mountpoint);
    let file = fixture.file();
    let sync = errno(file.sync_all());
    assert_eq!(
        (
            before == after,
            super::remote::pin_seq(&fixture),
            fixture.remote_seq(),
            sync,
        ),
        (true, 2, 2, Ok(())),
        "(identities and times as after the write, served sequence, authority sequence, \
         later fsync)"
    );
    drop(file);
    fixture.finish();
}

/// The output of `command`, which must succeed.
fn succeeds(command: &mut Command) -> String {
    let output = command.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{command:?}: {text}");
    text
}

/// Write a makefile whose `built` is a copy of `f.txt`.
fn write_makefile(root: &Path) {
    std::fs::write(root.join("Makefile"), "built: f.txt\n\tcat f.txt > built\n").unwrap();
}

/// Run `make` in `root`; the bytes of `built` after it.
fn build(root: &Path) -> Vec<u8> {
    succeeds(Command::new("make").arg("-C").arg(root).arg("built"));
    std::fs::read(root.join("built")).unwrap()
}

/// `path`'s modification time, which its change time must equal.
fn modified(path: &Path) -> (i64, i64) {
    let metadata = std::fs::metadata(path).unwrap();
    let modified = (metadata.mtime(), metadata.mtime_nsec());
    assert_eq!(modified, (metadata.ctime(), metadata.ctime_nsec()));
    modified
}

/// Edits that keep a file's length move its time, so `make` rebuilds after
/// each: a write, and a store through a shared mapping once `msync` returns.
#[test]
fn writable_linux_make_rebuilds_after_edits_of_equal_length() {
    if !venue("writable_linux_make_rebuilds_after_edits_of_equal_length") {
        return;
    }
    let fixture = SyncMount::new(sync_deadline());
    let root = &fixture.paths.mountpoint;
    let source = root.join("f.txt");
    write_makefile(root);
    let size = std::fs::metadata(&source).unwrap().size();

    let first = build(root);
    let start = modified(&source);
    let file = fixture.file();
    file.write_at(b"WRITE", 0).unwrap();
    drop(file);
    let written = modified(&source);
    let second = build(root);
    succeeds(
        Command::new("python3")
            .arg("-c")
            .arg(
                "import mmap,sys\nf=open(sys.argv[1],'r+b')\nm=mmap.mmap(f.fileno(),0)\n\
                 m[0:5]=b'STORE'\nm.flush()\nm.close()\nf.close()",
            )
            .arg(&source),
    );
    let stored = modified(&source);
    let third = build(root);
    assert_eq!(
        (
            first.starts_with(b"WRITE"),
            second.starts_with(b"WRITE"),
            third.starts_with(b"STORE"),
            start < written && written < stored,
            std::fs::metadata(&source).unwrap().size() == size,
        ),
        (false, true, true, true, true),
        "(first build, after the write, after the mapped store, times rise, same length): \
         {start:?}, {written:?}, {stored:?}"
    );
    fixture.finish();
}

/// Another writer's version of a source is newer than what was built here
/// before it arrived, so `make` rebuilds. It was signed far ahead of the
/// fixture's clock, and that time is not shown.
#[test]
fn writable_linux_make_rebuilds_after_another_writers_change() {
    if !venue("writable_linux_make_rebuilds_after_another_writers_change") {
        return;
    }
    let fixture = SyncMount::live(sync_deadline(), crate::SyncOptions::default());
    let root = &fixture.paths.mountpoint;
    let (source, built) = (root.join("f.txt"), root.join("built"));
    write_makefile(root);
    let first = build(root);
    fixture.wait("the build's landing", || {
        super::remote::pin_seq(&fixture) == fixture.remote_seq()
            && fixture
                .mediator
                .with(crate::writable_store::WritableStore::adoption_ready)
                .unwrap()
    });
    let before = (modified(&source), modified(&built));
    let mut foreign = FILE_CONTENT.to_vec();
    foreign[..5].copy_from_slice(b"OTHER");
    let head = publish_source(&fixture.tree, &fixture.runtime, |head| {
        write_operation_source(head, &foreign);
        for name in ["Makefile", "built"] {
            std::fs::copy(root.join(name), head.join(name)).unwrap();
        }
    });
    // The first open picks the head up.
    let arrived = std::fs::read(&source).unwrap();
    let after = (modified(&source), modified(&built));
    let second = build(root);
    assert_eq!(
        (
            first.starts_with(b"OTHER"),
            arrived == foreign,
            super::remote::pin_seq(&fixture) >= head,
            before.0 < before.1 && before.1 == after.1 && after.1 < after.0,
            after.0.0 < stamp().secs,
            second == foreign,
        ),
        (false, true, true, true, true, true),
        "(first build, the head's bytes, its pin, the source is older than the build and then \
         newer, not at the signed time, the second build): {before:?}, {after:?}"
    );
    fixture.finish();
}

/// Git's own probe for its untracked cache accepts the mount: each file or
/// directory made or removed moves the time of the directory that holds it.
#[test]
fn writable_linux_git_accepts_directory_times() {
    if !venue("writable_linux_git_accepts_directory_times") {
        return;
    }
    let fixture = SyncMount::new(sync_deadline());
    let repository = fixture.paths.cache.join("probe.git");
    succeeds(
        Command::new("git")
            .args(["init", "--quiet", "--bare"])
            .arg(&repository),
    );
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        // Git compares whole seconds and waits between its steps, so the
        // fixture's clock has to run.
        scope.spawn(|| {
            let started = std::time::Instant::now();
            let base = fixture.state.lock().unwrap().tick;
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap();
                fixture.state.lock().unwrap().tick = base + elapsed;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        let probed = Command::new("git")
            .arg("--git-dir")
            .arg(&repository)
            .arg("--work-tree")
            .arg(&fixture.paths.mountpoint)
            .args(["update-index", "--test-untracked-cache"])
            .current_dir(&fixture.paths.mountpoint)
            .output();
        stop.store(true, std::sync::atomic::Ordering::Release);
        let probed = probed.unwrap();
        assert!(probed.status.success(), "{probed:?}");
    });
    fixture.finish();
}

#[test]
fn writable_linux_view_refresh_window_serves_reads_and_writes() {
    if !venue("writable_linux_view_refresh_window_serves_reads_and_writes") {
        return;
    }
    let fixture = SyncMount::live(sync_deadline(), crate::SyncOptions::default());
    let faults = fixture.faults();
    faults.arm(
        "sync.commit",
        "landed_refresh",
        1,
        crate::FaultAction::Block,
    );
    let _resume = Resume(faults.clone());
    let first = fixture.file();
    first.write_at(b"refresh-base", 0).unwrap();
    drop(first);
    fixture.wait("landed-refresh fault", || {
        faults
            .sync_fired()
            .iter()
            .any(|event| event.name == "sync.commit" && event.phase == "landed_refresh")
    });
    let root = &fixture.paths.mountpoint;
    let listed = std::fs::read_dir(root)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map(drop);
    let metadata = std::fs::metadata(root.join("f.txt")).map(drop);
    let second = fixture.file();
    let written = second.write_at(b"refresh-window", 0).map(drop);
    let held = super::remote::pin_seq(&fixture);
    faults.resume();
    fixture.wait("refreshed landing", || {
        super::remote::pin_seq(&fixture) == 2
    });
    let installed = super::remote::pin_seq(&fixture);
    let synced = second.sync_all();
    fixture.wait("carried landing", || super::remote::pin_seq(&fixture) == 3);
    let carried = fixture.bytes(b"f.txt").starts_with(b"refresh-window");
    assert_eq!(
        (
            errno(listed),
            errno(metadata),
            errno(written),
            held,
            installed,
            errno(synced),
            fixture.remote_seq(),
            carried,
        ),
        (Ok(()), Ok(()), Ok(()), 1, 2, Ok(()), 3, true,),
        "(listing, metadata and second-handle write in the held refresh; pinned landing; \
         next commit and its carried write)"
    );
    drop(second);
    fixture.finish();
}

#[test]
fn writable_linux_view_unknown_outcome_keeps_view_until_landing() {
    if !venue("writable_linux_view_unknown_outcome_keeps_view_until_landing") {
        return;
    }
    let options = crate::SyncOptions {
        resolution_bound: std::time::Duration::from_secs(3),
        quiesce_delay: std::time::Duration::ZERO,
        max_coalesce_delay: std::time::Duration::ZERO,
        ..crate::SyncOptions::default()
    };
    // The fsync below waits its whole 30 seconds, so the watchdog gets as much more.
    let deadline = sync_deadline() + crate::DEFAULT_RESOLUTION_BOUND;
    let fixture = SyncMount::live_unscaled(deadline, options);
    // The landed publication's reply never arrives: only the resolution bound ends its wait.
    fixture.state.lock().unwrap().reply_delay = Some(std::time::Duration::MAX);
    // Holds the live loop after takeover and before its next construction, so
    // the recovered view is observed before any later landing can move it.
    let coalescer = Arc::new(Latch::default());
    let _release_coalescer = ReleaseOnDrop(&coalescer);
    // Keep live recovery from sharing the root-read interval attributed to fsync.
    let retry_held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let held = Arc::clone(&retry_held);
    let (release_retry, released) = std::sync::mpsc::sync_channel(0);
    fixture.engine.after_live_retry_read_for_test(move || {
        held.store(true, std::sync::atomic::Ordering::Release);
        released.recv().unwrap();
    });
    let root = fixture.paths.mountpoint.clone();
    let file = fixture.file();
    file.write_at(b"unknown-outcome", 0).unwrap();
    let inode = file.metadata().unwrap().ino();
    drop(file);
    fixture.mark_close();
    let staged = fixture.bytes(b"f.txt");

    fixture.wait("held live retry", || {
        retry_held.load(std::sync::atomic::Ordering::Acquire)
    });
    assert_eq!(
        (
            fixture.remote_seq(),
            fixture.engine.live_pauses_for_test().is_empty(),
        ),
        (2, false),
        "the held retry follows the unknown-outcome publication and pause"
    );
    let faults = fixture.faults();
    faults.trace_sync();
    let refused = RootStoreError::Backend("connection refused".to_owned());
    fixture.state.lock().unwrap().root_fault.insert(2, refused);
    let unresolved_view = (
        super::remote::pin_seq(&fixture),
        std::fs::metadata(root.join("f.txt")).unwrap().ino(),
        fixture.bytes(b"f.txt"),
        super::remote::view_xattr(&root),
    );
    let root_reads_before_fsync = fixture.state.lock().unwrap().root_reads;
    let unresolved_fsync = errno(fixture.file().sync_all());
    let root_reads_during_fsync =
        fixture.state.lock().unwrap().root_reads - root_reads_before_fsync;
    let unresolved = (
        unresolved_view,
        unresolved_fsync,
        fixture.observer.sync_results(),
        faults
            .sync_fired()
            .iter()
            .any(|event| event.name == "sync.commit_wait" && event.phase == "before"),
        root_reads_during_fsync,
    );
    fixture.state.lock().unwrap().root_fault.remove(&2);
    coalescer.arm();
    let latch = Arc::clone(&coalescer);
    fixture
        .engine
        .before_live_read_for_test(move || latch.hold());
    release_retry.send(()).unwrap();
    fixture.wait("held coalescer after takeover", || coalescer.is_entered());
    let landed = (
        super::remote::pin_seq(&fixture),
        super::remote::view_xattr(&root),
        errno(fixture.file().sync_all()),
    );
    coalescer.release();
    assert_eq!(
        (unresolved, landed),
        (
            (
                (1, inode, staged, "fresh:1".to_owned()),
                Err(Some(5)),
                vec![(
                    Callback::Fsync,
                    CallbackOutcome::Failed(granary_fuse::MountError::Unavailable),
                )],
                true,
                0,
            ),
            (2, "fresh:2".to_owned(), Ok(())),
        ),
        "(((served sequence, inode, bytes, view label), fsync, recorded fsync, waited for the \
         commit, root reads during fsync) while the landed publication's reply is unresolved; \
         (served sequence, view label, fsync) with the coalescer held after recovery)"
    );
    fixture.finish();
}

#[test]
fn writable_linux_view_resolution_bound_outlives_pre_publish_stall() {
    if !venue("writable_linux_view_resolution_bound_outlives_pre_publish_stall") {
        return;
    }
    let resolution_bound = std::time::Duration::from_secs(3);
    let pre_publish_hold = std::time::Duration::from_millis(400);
    let dispatch_margin = resolution_bound.saturating_sub(pre_publish_hold);
    let options = crate::SyncOptions {
        resolution_bound,
        quiesce_delay: std::time::Duration::ZERO,
        max_coalesce_delay: std::time::Duration::ZERO,
        ..crate::SyncOptions::default()
    };
    let fixture = SyncMount::live_unscaled(sync_deadline(), options);
    fixture.state.lock().unwrap().reply_delay = Some(std::time::Duration::from_secs(6));
    let faults = fixture.faults();
    faults.arm_repeated(
        "sync.commit",
        "before_submit",
        std::num::NonZeroU64::new(2).unwrap(),
        crate::FaultAction::Block,
    );
    let _resume = Resume(faults.clone());
    let file = fixture.file();
    file.write_at(b"bounded-stall", 0).unwrap();
    drop(file);
    fixture.wait("pre-publish stall", || {
        faults
            .sync_fired()
            .iter()
            .any(|event| event.name == "sync.commit" && event.phase == "before_submit")
    });
    std::thread::sleep(pre_publish_hold);
    faults.resume_one();
    fixture.wait("unknown-outcome pause", || {
        !fixture.engine.live_pauses_for_test().is_empty()
    });
    let records = fixture.timeline_records();
    let output = records.join("\n");
    let unavailable = records
        .iter()
        .filter(|line| {
            line.contains("\"event\":\"op.failed\"")
                && line.contains("\"kind\":\"commit\"")
                && line.contains("\"class\":\"unavailable\"")
        })
        .count();
    let published = output.matches("\"event\":\"op.publish_bound\"").count();
    assert_eq!(
        (unavailable, fixture.remote_seq(), published),
        (1, 2, 1),
        "(unavailable commit failures, authority sequence, bounded publications) at the first \
         live pause with {dispatch_margin:?} dispatch margin; events={output}"
    );
    fixture.finish();
}

#[test]
fn writable_linux_view_production_start_commits_on_its_own() {
    if !venue("writable_linux_view_production_start_commits_on_its_own") {
        return;
    }
    let paths = Arc::new(Paths::new());
    let tree = mounted_operation_tree();
    let parts = writable_fixture_core(
        crate::SyncProfile::default(),
        crate::ViewMode::Default,
        None,
        true,
        None,
        &paths,
        &tree,
        |ready, _, state, _| {
            let mut attachment = ready.attach();
            let runtime = attachment
                .start_sync(Arc::new(Time(state.clone())))
                .map_err(|error| format!("{error:?}"))?;
            let shutdown = attachment
                .shutdown_handle()
                .ok_or_else(|| "the production start has no shutdown".to_owned())?;
            Ok((attachment, runtime, shutdown))
        },
    )
    .unwrap();
    let WritableFixtureCore {
        mut attachment,
        sync_runtime,
        control,
        shutdown,
    } = parts;
    let state = Arc::clone(control.state());
    let faults = control.faults().clone();
    let mediator = control.mediator().clone();
    let sends = state.lock().unwrap().sends.len();
    let binding = attachment.backend.take_view_binding().unwrap();
    let (backend, observer) = indexed::observed(attachment.backend, None);
    observer.capture_events();
    let session = granary_fuse::spawn_writable_session(
        attachment.snapshot,
        backend,
        1,
        &paths.mountpoint,
        &granary_fuse::writable_session_config(),
        |view| {
            binding
                .bind(view, indexed::Measured::backend)
                .map_err(|error| std::io::Error::other(error.to_string()))
        },
    )
    .unwrap();
    let recovery = faults.clone();
    let mut mount = SessionGuard::with_recovery(
        session,
        &paths.mountpoint,
        session_guard::TEST_BOUND,
        session_guard::engine_join_bound(None),
        move || recovery.resume(),
    );
    std::fs::write(paths.mountpoint.join("production-live.txt"), b"live").unwrap();
    let started = std::time::Instant::now();
    loop {
        let landed = state.lock().unwrap().sends.len() > sends;
        let installed = mediator
            .with(|store| store.mount_base().map(|(_, seq)| seq == 2))
            .unwrap();
        if landed && installed {
            break;
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the production binding did not commit and install"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    mount.finish().unwrap();
    drop(sync_runtime);
    assert_eq!(
        shutdown.report().map(|report| report.outcome),
        Some(crate::ShutdownOutcome::Clean),
        "the production runtime's bounded shutdown"
    );
}

#[test]
fn writable_linux_view_rebased_landing_rekeys_head_changed_paths() {
    if !venue("writable_linux_view_rebased_landing_rekeys_head_changed_paths") {
        return;
    }
    let fixture = SyncMount::new(sync_deadline());
    let root = fixture.paths.mountpoint.clone();
    // The local change is on a path the head leaves alone.
    std::fs::write(root.join("local.txt"), b"local").unwrap();
    let mut same_size = FILE_CONTENT.to_vec();
    same_size[..4].copy_from_slice(b"head");
    let resized = b"a head file of another size\n".to_vec();
    let open = |name: &str| {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join(name))
            .unwrap()
    };
    let held = [
        ("sub/g.txt", open("sub/g.txt"), same_size.clone()),
        ("f.txt", open("f.txt"), resized.clone()),
    ];
    let inodes: Vec<_> = held
        .iter()
        .map(|(_, file, _)| file.metadata().unwrap().ino())
        .collect();
    let lane = fixture.construct_commit(70).unwrap();
    publish_head(&fixture.tree, &fixture.runtime, &resized, |source| {
        std::fs::write(source.join("sub/g.txt"), &same_size).unwrap();
    });
    let result = fixture.drive_commit(&lane, 80);
    assert!(
        landed(&result) && fixture.remote_seq() == 3,
        "premise: a rebased landing; got {result:?}"
    );
    let mut observed = Vec::new();
    for ((name, file, new), old_ino) in held.iter().zip(inodes) {
        let mut old = vec![0_u8; FILE_CONTENT.len()];
        let read = errno(file.read_exact_at(&mut old, 0));
        observed.push((
            *name,
            std::fs::metadata(root.join(name)).unwrap().ino() != old_ino,
            std::fs::read(root.join(name)).unwrap() == *new,
            read,
            old == FILE_CONTENT,
            errno(file.write_at(b"stale", 0)),
            errno(file.set_len(3)),
            errno(file.set_permissions(std::fs::Permissions::from_mode(0o755))),
        ));
    }
    let stale = Err(Some(116));
    assert_eq!(
        observed,
        vec![
            ("sub/g.txt", true, true, Ok(()), true, stale, stale, stale),
            ("f.txt", true, true, Ok(()), true, stale, stale, stale),
        ],
        "(fresh inode, fresh open reads the head, held read, held bytes are the old, write, \
         ftruncate, fchmod)"
    );
    drop(held);
    fixture.finish();
}

#[test]
fn writable_linux_view_local_rename_then_landing_keeps_target_identity() {
    if !venue("writable_linux_view_local_rename_then_landing_keeps_target_identity") {
        return;
    }
    let fixture = SyncMount::new(sync_deadline());
    let root = fixture.paths.mountpoint.clone();
    std::fs::rename(root.join("sub/g.txt"), root.join("sub/renamed.txt")).unwrap();
    let target = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("sub/renamed.txt"))
        .unwrap();
    let ino = target.metadata().unwrap().ino();
    let lane = fixture.construct_commit(70).unwrap();
    let result = fixture.drive_commit(&lane, 80);
    assert_eq!(
        (
            landed(&result),
            std::fs::metadata(root.join("sub/renamed.txt"))
                .unwrap()
                .ino()
                == ino,
            errno(target.write_at(b"kept", 0)),
            errno(target.metadata()),
        ),
        (true, true, Ok(()), Ok(())),
        "a local rename's target keeps its identity, and its held descriptor stays attached"
    );
    drop(target);
    fixture.finish();
}

/// An inode the mount's own rebased landing replaced answers `ESTALE` at
/// OPEN, as one a pickup replaced does. A path open never meets it: the
/// kernel's revalidating LOOKUP finds the new inode, so the daemon answers
/// that open's one OPEN. An open of the held descriptor's `/proc` link
/// reaches the replaced inode itself and answers `ESTALE`.
#[test]
fn writable_linux_view_own_landing_replaced_inode_answers_estale_at_open() {
    use std::os::fd::AsRawFd as _;
    if !venue("writable_linux_view_own_landing_replaced_inode_answers_estale_at_open") {
        return;
    }
    let fixture = SyncMount::new(sync_deadline());
    let root = fixture.paths.mountpoint.clone();
    std::fs::write(root.join("local.txt"), b"local").unwrap();
    let held = std::fs::File::open(root.join("sub/g.txt")).unwrap();
    let mut same_size = FILE_CONTENT.to_vec();
    same_size[..4].copy_from_slice(b"head");
    let lane = fixture.construct_commit(70).unwrap();
    publish_head(&fixture.tree, &fixture.runtime, FILE_CONTENT, |source| {
        std::fs::write(source.join("sub/g.txt"), &same_size).unwrap();
    });
    let result = fixture.drive_commit(&lane, 80);
    assert!(
        landed(&result) && fixture.remote_seq() == 3,
        "premise: a rebased landing; got {result:?}"
    );
    let from = fixture.observer.callback_results().len();
    let fresh = std::fs::read(root.join("sub/g.txt")).map_err(|error| error.raw_os_error());
    let path_opens = super::remote::opens_since(&fixture, from);
    let link = format!("/proc/self/fd/{}", held.as_raw_fd());
    let via_link = errno(std::fs::File::open(link));
    assert_eq!(
        (fresh, path_opens, via_link),
        (Ok(same_size), vec![CallbackOutcome::Ok], Err(Some(116))),
        "(a path open reads the head's bytes, the daemon's OPENs for it, an open of the held \
         descriptor's link)"
    );
    drop(held);
    fixture.finish();
}

/// The engine's landings are bound to the view before the session serves a
/// request, so no landing can take the hook-less path and no preparation can
/// return its slot before the install's waker is registered. A refused bind
/// leaves no mount behind.
#[test]
fn writable_linux_view_binds_before_the_session_serves() {
    if !venue("writable_linux_view_binds_before_the_session_serves") {
        return;
    }
    let fixture = SyncMount::with_hook(sync_deadline(), Hook::Probed);
    let bound = (fixture.served_at_bind, fixture.view_probe());
    fixture.finish();

    let paths = Paths::new();
    let tree = mounted_operation_tree();
    let cfg = input(&tree, &paths);
    let (ready, _, _) = attempt(&cfg, &tree, "valid", &Events::default());
    let attachment = ready.unwrap().attach();
    let refused = granary_fuse::spawn_writable_session(
        attachment.snapshot,
        attachment.backend,
        1,
        &paths.mountpoint,
        &granary_fuse::writable_session_config(),
        |_| Err(std::io::Error::other("bind refused")),
    )
    .map(drop)
    .map_err(|error| error.to_string());
    let mountpoint = paths.mountpoint.to_string_lossy().into_owned();
    let mounted = std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .any(|line| line.split(' ').nth(4) == Some(mountpoint.as_str()));
    assert_eq!(
        (bound, refused, mounted),
        (
            (Some(false), [Ok(()); 3]),
            Err("bind refused".to_owned()),
            false
        ),
        "((the session answered at the bind, the bound mount serves), a refused bind, its \
         mount left behind)"
    );
}

/// Repeated strict mounted reads probe the same refused head before adopting a later head.
#[test]
fn writable_linux_view_reports_refused_version() {
    if !venue("writable_linux_view_reports_refused_version") {
        return;
    }
    let identity =
        "mount::tests::writable::mounted::sync::view::writable_linux_view_reports_refused_version";
    if !crate::test_child::in_test_child(identity, |_| {}) {
        return;
    }
    let reports = crate::local_report::local_capture();
    let fixture = SyncMount::strict(sync_deadline());
    let path = fixture.paths.mountpoint.join("f.txt");
    let held = std::fs::File::open(&path).unwrap();
    let served = fixture.tree.seq;
    let candidate = u64::MAX - 1;
    let baseline = reports.len();
    fixture.state.lock().unwrap().listed_head_override = Some(candidate);
    for read in 1..=2 {
        let probes = fixture.state.lock().unwrap().probes;
        assert_eq!(std::fs::read(&path).unwrap(), FILE_CONTENT);
        let state = fixture.state.lock().unwrap();
        assert_eq!(state.listed_head_override, Some(candidate));
        assert!(state.probes > probes, "read {read} did not probe the head");
    }
    fixture.state.lock().unwrap().listed_head_override = None;
    let mut foreign = FILE_CONTENT.to_vec();
    foreign[..5].copy_from_slice(b"OTHER");
    let published = publish_source(&fixture.tree, &fixture.runtime, |source| {
        write_operation_source(source, &foreign);
    });
    assert_eq!(std::fs::read(&path).unwrap(), foreign);
    assert_eq!(super::remote::pin_seq(&fixture), published);
    let mut old = vec![0; FILE_CONTENT.len()];
    held.read_exact_at(&mut old, 0).unwrap();
    assert_eq!(old, FILE_CONTENT);
    drop(held);
    let volume = fixture.tree.volume.clone();
    fixture.finish();
    assert_eq!(
        reports.since(baseline),
        [format!(
            "gran mount: warning: volume \"{}\": version {candidate} is not taken over because its version number is outside the range a writable mount can use. This mount stays on version {served}. Check that the authority is reporting the current version.\n",
            volume.as_str(),
        )]
    );
}
