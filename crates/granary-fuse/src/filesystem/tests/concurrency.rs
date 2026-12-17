// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! #217: a read-only read that waits on the network does not hold the
//! adapter, so other callbacks answer meanwhile.

use super::{GranaryFs, Stall, TestBackend};
use crate::{FUSE_SERVE_LIMITS, MountBackend, SharedBackend};
use fuser::INodeNo;
use granary_core::hash::GrainId;
use granary_core::manifest::{
    DirEntry, EntryKind, FileGrains, GrainRef, Name, TreeStats, build_dir,
};
use granary_core::sheaf::Timestamp;
use granary_vfs::{AttrPolicy, Snapshot};
use std::fmt::Debug;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

const BYTES: &[u8] = b"grain";

/// How long a driver waits for the read to reach its fetch.
const ENTRY_WAIT: Duration = Duration::from_secs(5);

/// A backend holding `BYTES` whose `grain` signals the returned receiver,
/// then waits until the returned sender sends or is dropped.
fn stalled_backend() -> (TestBackend, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (entered, on_entry) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let mut backend = TestBackend::default();
    backend.grains.insert(GrainId::of(BYTES), BYTES.to_vec());
    backend.stall = Some(Arc::new(Stall {
        entered,
        release: Mutex::new(released),
    }));
    (backend, on_entry, release)
}

/// root -> {"data" (one grain), "other" (empty file)} over `backend`.
fn mount<B: MountBackend>(backend: B, writability: crate::MountWritability) -> GranaryFs<B> {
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
    GranaryFs::new(snapshot, backend, 1, writability)
        .expect("fixture snapshot admits the adapter's limits")
}

fn ino_of<B: MountBackend>(fs: &GranaryFs<B>, name: &[u8]) -> INodeNo {
    INodeNo(
        fs.lookup_entry(INodeNo::ROOT, name)
            .map_err(super::super::ReplyError::errno)
            .expect("fixture name resolves")
            .ino,
    )
}

/// Runs `read` on its own thread and, once its fetch signals entry, runs
/// `during` on this one. The sole release sender is dropped on every exit,
/// before the join, so a failing check never leaves the fetch waiting. If
/// the read never reaches its fetch, the error names what the reader did.
fn while_a_read_waits<R: Send + Debug, T>(
    entered: &mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    read: impl FnOnce() -> R + Send,
    during: impl FnOnce() -> T,
) -> Result<(T, R), String> {
    std::thread::scope(|scope| {
        let reader = scope.spawn(read);
        let release = release;
        // Wait for entry in short slices, stopping early if the reader
        // has already exited: then no fetch is coming.
        let slice = Duration::from_millis(10);
        let mut slices = ENTRY_WAIT.as_millis() / slice.as_millis();
        let observed = loop {
            match entered.recv_timeout(slice) {
                Ok(()) => break Ok(during()),
                Err(_) if reader.is_finished() => break Err("the reader exited first"),
                Err(_) if slices == 0 => break Err("timed out"),
                Err(_) => slices -= 1,
            }
        };
        drop(release);
        let outcome = reader.join().map_err(|panic| {
            panic
                .downcast_ref::<&str>()
                .map(ToString::to_string)
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "a non-text panic".to_owned())
        });
        match (observed, outcome) {
            (Ok(observed), Ok(read)) => Ok((observed, read)),
            (Ok(_), Err(panic)) => Err(format!("the reader panicked after entry: {panic}")),
            (Err(wait), Ok(read)) => Err(format!(
                "the read never reached its fetch ({wait}); it returned {read:?}"
            )),
            (Err(wait), Err(panic)) => Err(format!(
                "the read never reached its fetch ({wait}); it panicked: {panic}"
            )),
        }
    })
}

#[test]
fn a_lookup_and_getattr_answer_while_a_read_waits_on_its_grain() {
    let (backend, entered, release) = stalled_backend();
    let fs = mount(
        SharedBackend::new(backend),
        crate::MountWritability::ReadOnly,
    );
    let data = ino_of(&fs, b"data");
    let probe = fs.view_handle();
    let (during, read) = while_a_read_waits(
        &entered,
        release,
        || fs.read_bytes(data, 0, 64),
        || {
            // Only call into the adapter once its gate is seen free, so a
            // regression fails here instead of waiting on the fetch.
            let free = probe.try_observe(|_| ()).map_err(|(busy, _)| busy);
            free.map(|()| {
                (
                    fs.lookup_entry(INodeNo::ROOT, b"other").is_ok(),
                    fs.getattr_attr(data).is_ok(),
                )
            })
        },
    )
    .expect("the read reaches its fetch");
    assert_eq!(
        read.map_err(super::super::ReplyError::errno),
        Ok(BYTES.to_vec())
    );
    assert_eq!(
        during,
        Ok((true, true)),
        "lookup and getattr must answer while the read waits on its grain"
    );
}

#[test]
fn a_shared_backend_serves_reads() {
    let mut backend = TestBackend::default();
    backend.grains.insert(GrainId::of(BYTES), BYTES.to_vec());
    let fs = mount(
        SharedBackend::new(backend),
        crate::MountWritability::ReadOnly,
    );
    let data = ino_of(&fs, b"data");
    let bytes = fs
        .read_bytes(data, 0, 64)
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

/// A plain backend offers no content handle, so a read-only read fetches
/// inside the adapter gate: the gate stays taken until the fetch returns. A
/// fallback that released the gate before fetching would let the
/// observation through.
#[test]
fn a_backend_without_a_content_handle_is_read_under_the_lock() {
    let (backend, entered, release) = stalled_backend();
    let fs = mount(backend, crate::MountWritability::ReadOnly);
    let data = ino_of(&fs, b"data");
    let probe = fs.view_handle();
    let (observed, read) = while_a_read_waits(
        &entered,
        release,
        || fs.read_bytes(data, 0, 64),
        || probe.try_observe(|_| ()).map_err(|(busy, _)| busy),
    )
    .expect("the read reaches its fetch");
    assert_eq!(
        read.map_err(super::super::ReplyError::errno),
        Ok(BYTES.to_vec())
    );
    assert_eq!(observed, Err(crate::SlotBusy::Taken));
}

/// A writable snapshot fixture never asks for the content handle, even over
/// a backend that offers one: its read stays inside the adapter gate.
#[test]
fn a_writable_mount_reads_under_the_lock_even_with_a_content_handle() {
    let (backend, entered, release) = stalled_backend();
    let fs = mount(
        SharedBackend::new(backend),
        crate::MountWritability::Writable,
    );
    let data = ino_of(&fs, b"data");
    let fh = fs
        .open_flags_handle(data, fuser::OpenFlags(0))
        .map_err(super::super::ReplyError::errno)
        .expect("data opens read-only");
    let probe = fs.view_handle();
    let (observed, read) = while_a_read_waits(
        &entered,
        release,
        || fs.read_handle_bytes(data, fh, 0, 64),
        || probe.try_observe(|_| ()).map_err(|(busy, _)| busy),
    )
    .expect("the read reaches its fetch");
    assert_eq!(
        read.map_err(super::super::ReplyError::errno),
        Ok(BYTES.to_vec())
    );
    assert_eq!(observed, Err(crate::SlotBusy::Taken));
}

/// The driver itself is bounded: a read that fails before it reaches
/// `grain` returns the reader's error instead of waiting for an entry that
/// never comes.
#[test]
fn the_stall_driver_reports_a_read_that_never_reaches_its_fetch() {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let (backend, entered, release) = stalled_backend();
        let fs = mount(
            SharedBackend::new(backend),
            crate::MountWritability::ReadOnly,
        );
        let outcome = while_a_read_waits(
            &entered,
            release,
            || {
                fs.read_bytes(INodeNo(999), 0, 64)
                    .map_err(super::super::ReplyError::errno)
            },
            || (),
        );
        let _ = done.send(outcome.map(|_| ()));
    });
    let outcome = finished
        .recv_timeout(ENTRY_WAIT / 2)
        .expect("the driver sees the reader exit well inside its own bound");
    let error = outcome.expect_err("an unregistered inode never reaches the fetch");
    let eio = format!("{:?}", Err::<Vec<u8>, _>(fuser::Errno::EIO));
    assert!(error.contains(&eio), "{error}");
}
