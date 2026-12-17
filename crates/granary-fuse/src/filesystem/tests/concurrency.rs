// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! #217: a read-only read that waits on the network does not hold the
//! adapter, so other callbacks answer meanwhile.

use super::{GranaryFs, TestBackend};
use crate::{FUSE_SERVE_LIMITS, MountBackend, SharedBackend};
use fuser::INodeNo;
use granary_core::hash::GrainId;
use granary_core::manifest::{
    DirEntry, EntryKind, FileGrains, GrainRef, Name, TreeStats, build_dir,
};
use granary_core::sheaf::Timestamp;
use granary_vfs::{AttrPolicy, Snapshot};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier, mpsc};
use std::time::Duration;

const BYTES: &[u8] = b"grain";

/// root -> {"data" (one grain), "other" (empty file)}, read through a
/// [`SharedBackend`] whose fetch can be stalled.
fn stalled_mount(
    stall: bool,
) -> (
    GranaryFs<SharedBackend<TestBackend>>,
    Arc<(Barrier, Barrier)>,
) {
    let id = GrainId::of(BYTES);
    let file = |name: &[u8], grains: Vec<GrainRef>, size: u64| DirEntry {
        name: Name::new(name.to_vec()).expect("fixture name is valid"),
        kind: EntryKind::File {
            exec: false,
            size,
            grains: FileGrains::Inline(grains),
        },
    };
    let len = u32::try_from(BYTES.len()).expect("fits");
    let tree = build_dir(&[
        file(
            b"data",
            vec![GrainRef {
                id,
                unpacked_len: len,
            }],
            u64::from(len),
        ),
        file(b"other", Vec::new(), 0),
    ])
    .expect("fixture directory builds");
    let snapshot = Snapshot::new(
        tree.nodes.into_iter().collect(),
        tree.root,
        Timestamp { secs: 1, nanos: 2 },
        TreeStats::default(),
        AttrPolicy { uid: 3, gid: 4 },
        FUSE_SERVE_LIMITS,
    )
    .expect("fixture snapshot indexes");
    let gate = Arc::new((Barrier::new(2), Barrier::new(2)));
    let mut backend = TestBackend::default();
    backend.grains.insert(id, BYTES.to_vec());
    backend.stall = stall.then(|| Arc::clone(&gate));
    let fs = GranaryFs::new(
        snapshot,
        SharedBackend::new(backend),
        1,
        crate::MountWritability::ReadOnly,
    )
    .expect("fixture snapshot admits the adapter's limits");
    (fs, gate)
}

#[test]
fn a_lookup_and_getattr_answer_while_a_read_waits_on_its_grain() {
    let (fs, gate) = stalled_mount(true);
    let data = fs
        .lookup_entry(INodeNo::ROOT, b"data")
        .map_err(super::super::ReplyError::errno)
        .expect("data resolves");
    let fs = &fs;
    std::thread::scope(|scope| {
        let reader = scope.spawn(move || fs.read_bytes(INodeNo(data.ino), 0, 64));
        // The read is now inside its fetch.
        gate.0.wait();
        let (sent, answered) = mpsc::channel();
        scope.spawn(move || {
            let lookup = fs.lookup_entry(INodeNo::ROOT, b"other").is_ok();
            let attr = fs.getattr_attr(INodeNo(data.ino)).is_ok();
            let _ = sent.send((lookup, attr));
        });
        let during = answered.recv_timeout(Duration::from_secs(5));
        // Let the fetch finish whatever happened above, so a failure
        // reports rather than hangs.
        gate.1.wait();
        let bytes = reader
            .join()
            .expect("reader joins")
            .map_err(super::super::ReplyError::errno)
            .expect("the stalled read completes");
        assert_eq!(bytes, BYTES);
        assert_eq!(
            during.ok(),
            Some((true, true)),
            "lookup and getattr must answer while the read waits on its grain"
        );
    });
}

#[test]
fn a_shared_backend_serves_reads() {
    let (fs, _) = stalled_mount(false);
    let data = fs
        .lookup_entry(INodeNo::ROOT, b"data")
        .map_err(super::super::ReplyError::errno)
        .expect("data resolves");
    let bytes = fs
        .read_bytes(INodeNo(data.ino), 0, 64)
        .map_err(super::super::ReplyError::errno)
        .expect("read completes");
    assert_eq!(bytes, BYTES);
}

/// A panic inside a content fetch poisons only the shared backend's lock,
/// which the adapter cannot see. Shutdown must then abandon the backend
/// (no clean close), as the adapter does for its own poisoned lock.
#[test]
fn a_poisoned_shared_backend_abandons_at_shutdown() {
    let backend = TestBackend::default();
    let (shutdowns, closes) = (
        Arc::clone(&backend.shutdown_calls),
        Arc::clone(&backend.drop_closes),
    );
    let mut shared = SharedBackend::new(backend);
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        shared.with(|_| panic!("a fetch panicked"));
    }));
    assert!(poisoned.is_err());
    assert!(
        shared.shutdown().is_err(),
        "a poisoned backend reports failure"
    );
    drop(shared);
    assert_eq!(shutdowns.load(Ordering::SeqCst), 0, "no clean shutdown");
    assert_eq!(
        closes.load(Ordering::SeqCst),
        0,
        "abandon disarmed the close"
    );
}

/// The support bundle must not wait behind a read: while the backend is
/// held, `try_with` reports it busy, and after a panic it reports poison,
/// matching the adapter's own `try_observe`.
#[test]
fn try_with_reports_a_held_or_poisoned_backend_without_waiting() {
    let shared = SharedBackend::new(TestBackend::default());
    assert_eq!(shared.try_with(|_| 7), Ok(7));
    assert_eq!(
        shared.with(|_| shared.try_with(|_| ())),
        Some(Err(crate::SlotBusy::Taken))
    );
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        shared.with(|_| panic!("a fetch panicked"));
    }));
    assert!(poisoned.is_err());
    assert_eq!(shared.try_with(|_| ()), Err(crate::SlotBusy::Poisoned));
}

#[test]
fn a_backend_without_a_content_handle_is_read_under_the_lock() {
    assert!(TestBackend::default().content().is_none());
}
