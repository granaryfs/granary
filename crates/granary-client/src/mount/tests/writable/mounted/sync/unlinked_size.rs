// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The size of an open file that lost its name around a truncate that waited
//! for a commit, through the kernel and its cached pages.

use super::super::super::commit_lane::{shutdown::wait_fired, start_construct_commit};
use super::endings::HANG;
use super::*;

/// The kernel holds the file's pages when the delayed truncate answers, and
/// cuts them to the size in that answer.
#[test]
fn writable_linux_unlinked_file_has_its_new_size_after_a_waiting_truncate() {
    use std::io::{Read as _, Seek as _, Write as _};
    if !venue("writable_linux_unlinked_file_has_its_new_size_after_a_waiting_truncate") {
        return;
    }
    let fixture = SyncMount::new(sync_deadline());
    let path = fixture.paths.mountpoint.join("temporary");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.write_all(b"0123456789").unwrap();
    // `take` keeps `read_to_end` from asking for the file's size first.
    let whole = |mut file: &std::fs::File| {
        let mut bytes = Vec::new();
        file.rewind().unwrap();
        file.take(u64::MAX).read_to_end(&mut bytes).unwrap();
        bytes
    };
    assert_eq!(whole(&file), b"0123456789", "premise: the pages are cached");
    let second = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let faults = fixture.faults();
    faults.arm("sync.commit", "captured", 1, crate::FaultAction::Block);
    let resume = Resume(faults.clone());
    // The commit, not an fsync of this file: the kernel would hold the
    // truncate behind that fsync, and it would not reach the mount.
    let commit = start_construct_commit(&fixture.engine, &fixture.runtime, 70);
    wait_fired(&faults, "sync.commit", "captured");
    // Tracing records the later points without a block, and the commit stays
    // held until the resume.
    faults.trace_sync();
    std::fs::remove_file(&path).unwrap();
    let (sender, reply) = mpsc::channel();
    let shrink_file = second.try_clone().unwrap();
    // Not joined: a truncate that never returns must not outlast the wait below.
    drop(std::thread::spawn(move || {
        let result = shrink_file.set_len(4);
        // Closed before the answer, so the unmount finds no open file.
        drop(shrink_file);
        let _ = sender.send(result);
    }));
    // The truncate has reached the mount, found the content held and
    // registered for its wake.
    wait_fired(&faults, "sync.floor", "checked");
    assert!(
        matches!(reply.try_recv(), Err(mpsc::TryRecvError::Empty)),
        "premise: the truncate still waits"
    );
    drop(resume);
    reply.recv_timeout(HANG).unwrap().unwrap();
    commit.recv_timeout(HANG).unwrap().unwrap();
    assert_eq!(whole(&file), b"0123", "a read across the new end");
    assert_eq!(
        [&file, &second].map(|handle| handle.metadata().unwrap().len()),
        [4, 4]
    );
    file.write_all(b"XY").unwrap();
    assert_eq!(whole(&second), b"0123XY", "after an append");
    second.set_len(9).unwrap();
    assert_eq!(whole(&file), b"0123XY\0\0\0", "after growing again");
    drop((file, second));
    fixture.finish();
}
