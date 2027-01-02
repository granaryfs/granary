// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A read-only read that waits on the network does not hold the
//! adapter, so other callbacks answer meanwhile.

use super::{GranaryFs, LiveSink, Stall, TestBackend, read_snapshot};
use crate::{MountBackend, SharedBackend};
use fuser::INodeNo;
use granary_core::hash::GrainId;
use granary_vfs::{GrainFetch, GrainSlice, ReaderError};
use std::fmt::Debug;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

const BYTES: &[u8] = b"grain";
const LEN: u32 = 5;

/// How long a driver waits for the read to reach its fetch.
const ENTRY_WAIT: Duration = Duration::from_secs(5);

#[test]
fn cold_read_returns_its_callback_before_the_fetch_finishes() {
    let (backend, entered, release) = stalled_backend();
    let mut fs = mount(TestBackend::default(), crate::MountWritability::ReadOnly);
    let _stop = fs
        .start_read_pool(
            Box::new(StalledContent(Mutex::new(backend))),
            Box::new(|| {}),
        )
        .unwrap();
    let ino = ino_of(&fs, b"leaf");
    let fh = fs.open_flags_handle(ino, fuser::OpenFlags(0)).unwrap();
    let (returned, callback) = mpsc::channel();
    let (reply, bytes) = mpsc::channel();
    let (early, bytes) = while_a_read_waits(
        &entered,
        release,
        move || {
            fs.dispatch_read(
                fs.read_pool.as_ref().unwrap(),
                ino,
                fh,
                0,
                LEN,
                move |result| {
                    reply.send(result).unwrap();
                },
            );
            returned.send(()).unwrap();
            bytes.recv_timeout(ENTRY_WAIT).unwrap()
        },
        || callback.recv_timeout(ENTRY_WAIT / 5).is_ok(),
    )
    .unwrap();
    assert!(early, "the FUSE callback held its thread during the fetch");
    assert_eq!(bytes.unwrap(), BYTES);
}

/// A pooled reply must be attempted before its completion is observed.
#[test]
fn pooled_handle_error_completes_after_reply() {
    let mut fs = mount(TestBackend::default(), crate::MountWritability::ReadOnly);
    let observer = Arc::new(super::Replies::default());
    fs.observer = Some(observer.clone());
    let _stop = fs
        .start_read_pool(Box::new(StalledContent(Mutex::default())), Box::new(|| {}))
        .unwrap();
    let during_reply = observer.clone();
    fs.dispatch_read(
        fs.read_pool.as_ref().unwrap(),
        INodeNo::ROOT,
        fuser::FileHandle(0),
        0,
        LEN,
        move |result| {
            assert_eq!(result, Err(fuser::Errno::EBADF));
            assert!(
                during_reply.0.lock().unwrap().is_empty(),
                "completion preceded the reply"
            );
        },
    );
    assert_eq!(observer.0.lock().unwrap().len(), 1);
}

/// A local probe that unwinds still sends and counts one terminal error.
#[test]
fn pooled_local_probe_panic_completes_the_read() {
    let mut fs = mount(TestBackend::default(), crate::MountWritability::ReadOnly);
    let mut content = TestBackend::default();
    content.panics = true;
    let _stop = fs
        .start_read_pool(
            Box::new(StalledContent(Mutex::new(content))),
            Box::new(|| {}),
        )
        .unwrap();
    let ino = ino_of(&fs, b"leaf");
    let fh = fs.open_flags_handle(ino, fuser::OpenFlags(0)).unwrap();
    let observer = Arc::new(super::Replies::default());
    fs.observer = Some(observer.clone());
    let (reply, result) = mpsc::channel();
    let panic = Arc::clone(&fs.worker_panic);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fs.dispatch_read(
            fs.read_pool.as_ref().unwrap(),
            ino,
            fh,
            0,
            LEN,
            move |outcome| {
                let _ = reply.send((outcome, panic.seen()));
            },
        );
    }));
    assert!(panicked.is_err());
    assert!(fs.worker_panic.seen());
    assert_eq!(
        *observer.0.lock().unwrap(),
        [(
            crate::Callback::Read,
            crate::CallbackOutcome::Failed(crate::MountError::Io)
        )]
    );
    assert_eq!(result.try_recv(), Ok((Err(fuser::Errno::EIO), true)));
}

/// Records the owned and terminal observations in the same stream as the reply.
#[derive(Debug)]
struct ReadObservations(Arc<Mutex<Vec<&'static str>>>);

impl crate::CallbackObserver for ReadObservations {
    fn begin(&self, _: crate::Callback) -> Option<Box<dyn crate::CallbackScope>> {
        None
    }

    fn captured(&self, _: crate::Callback) -> Option<Box<dyn crate::DeferredCallbackScope>> {
        Some(Box::new(Self(self.0.clone())))
    }

    fn completed(&self, callback: crate::Callback, outcome: crate::CallbackOutcome) {
        assert_eq!(callback, crate::Callback::Read);
        assert_eq!(outcome, crate::CallbackOutcome::Ok);
        self.0.lock().unwrap().push("completion");
    }
}

impl crate::DeferredCallbackScope for ReadObservations {
    fn completed(self: Box<Self>, outcome: crate::CallbackOutcome) {
        assert_eq!(outcome, crate::CallbackOutcome::Ok);
        self.0.lock().unwrap().push("scope");
    }
}

/// Both cache hits and deferred reads close their captured observation after the reply.
#[test]
fn pooled_reads_complete_the_observation_after_sending() {
    for delayed in [false, true] {
        let (mut backend, entered, release) = stalled_backend();
        if !delayed {
            backend.stall = None;
        }
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut fs = mount(TestBackend::default(), crate::MountWritability::ReadOnly);
        fs.observer = Some(Arc::new(ReadObservations(events.clone())));
        let _stop = fs
            .start_read_pool(
                Box::new(StalledContent(Mutex::new(backend))),
                Box::new(|| {}),
            )
            .unwrap();
        let ino = ino_of(&fs, b"leaf");
        let fh = fs.open_flags_handle(ino, fuser::OpenFlags(0)).unwrap();
        let (replied, reply) = mpsc::channel();
        let observed = events.clone();
        fs.dispatch_read(
            fs.read_pool.as_ref().unwrap(),
            ino,
            fh,
            0,
            LEN,
            move |result| {
                let mut events = observed.lock().unwrap();
                assert!(events.is_empty(), "the observation ended before the reply");
                events.push("reply");
                replied.send(result).unwrap();
            },
        );
        if delayed {
            entered.recv_timeout(ENTRY_WAIT).unwrap();
            assert!(events.lock().unwrap().is_empty());
            release.send(()).unwrap();
        }
        assert_eq!(reply.recv_timeout(ENTRY_WAIT).unwrap().unwrap(), BYTES);
        assert!(fs.read_pool.as_mut().unwrap().drain());
        assert_eq!(*events.lock().unwrap(), ["reply", "scope", "completion"]);
    }
}

#[derive(Debug)]
pub(super) struct StalledContent(pub(super) Mutex<TestBackend>);

impl crate::ReadContent for StalledContent {
    fn fetch_grain(
        &self,
        id: &GrainId,
        size: u32,
        pass: crate::ReadPass,
    ) -> Result<crate::ReadGrain, granary_vfs::GrainUnavailable> {
        let mut backend = self.0.lock().unwrap();
        if pass == crate::ReadPass::Local && backend.stall.is_some() {
            Ok(crate::ReadGrain::Miss)
        } else {
            backend.grain(id, size).map(crate::ReadGrain::Ready)
        }
    }
}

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

/// Wraps the single-grain fixture with the selected backend and mount mode.
fn mount<B: MountBackend>(backend: B, writability: crate::MountWritability) -> GranaryFs<B> {
    GranaryFs::new(read_snapshot(BYTES), backend, 1, writability)
        .expect("fixture snapshot admits the adapter's limits")
}

/// Looks up a fixture entry and returns its kernel inode.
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
        let release_fetch = release;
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
        drop(release_fetch);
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
fn metadata_callbacks_answer_while_a_read_waits_on_its_grain() {
    let (backend, entered, release) = stalled_backend();
    let fs = mount(
        SharedBackend::new(backend),
        crate::MountWritability::ReadOnly,
    );
    let data = ino_of(&fs, b"leaf");
    let dir = fs.opendir_handle(INodeNo::ROOT).unwrap();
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
                let mut listing = LiveSink::default();
                (
                    fs.lookup_entry(INodeNo::ROOT, b"leaf").is_ok(),
                    fs.getattr_attr(data).is_ok(),
                    fs.open_flags_handle(data, fuser::OpenFlags(0)).is_ok(),
                    fs.directory_entries_handle(u64::from(INodeNo::ROOT), dir, 0, &mut listing)
                        .is_ok()
                        && listing.plain.iter().any(|(_, _, name, _)| name == b"leaf"),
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
        Ok((true, true, true, true)),
        "lookup, getattr, open and readdir must answer during a fetch"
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
    let data = ino_of(&fs, b"leaf");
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
        let _: Result<(), _> = shared.try_observe(|_| panic!("a fetch panicked"));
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
/// held, `try_observe` reports it busy, and after a panic it reports poison,
/// matching the adapter's own `ViewHandle::try_observe`.
#[test]
fn try_observe_reports_a_held_or_poisoned_backend_without_waiting() {
    let shared = SharedBackend::new(TestBackend::default());
    assert_eq!(shared.try_observe(|_| 7), Ok(7));
    assert_eq!(
        shared.try_observe(|_| shared.try_observe(|_| ())),
        Ok(Err(crate::SlotBusy::Taken))
    );
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<(), _> = shared.try_observe(|_| panic!("a fetch panicked"));
    }));
    assert!(poisoned.is_err());
    assert_eq!(shared.try_observe(|_| ()), Err(crate::SlotBusy::Poisoned));
}

/// A plain backend offers no content handle, so a read-only read fetches
/// inside the adapter gate: the gate stays taken until the fetch returns. A
/// fallback that released the gate before fetching would let the
/// observation through.
#[test]
fn a_backend_without_a_content_handle_is_read_under_the_lock() {
    let (backend, entered, release) = stalled_backend();
    let fs = mount(backend, crate::MountWritability::ReadOnly);
    let data = ino_of(&fs, b"leaf");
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
    let data = ino_of(&fs, b"leaf");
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

/// The shared backend refuses retained handles after either terminal operation,
/// even when the wrapped backend would still supply grains.
#[test]
fn a_content_handle_kept_past_shutdown_or_abandon_is_refused() {
    let slice = GrainSlice {
        id: GrainId::of(BYTES),
        unpacked_len: LEN,
        skip: 0,
        take: LEN,
    };
    for abandon in [false, true] {
        let mut backend = TestBackend::default();
        backend.grains.insert(slice.id, BYTES.to_vec());
        backend.pairs = true;
        let shutdowns = Arc::clone(&backend.shutdown_calls);
        let closes = Arc::clone(&backend.drop_closes);
        let mut shared = SharedBackend::new(backend);
        let mut content = shared.content().expect("a shared backend offers a handle");
        assert_eq!(content.grain(&slice.id, LEN).unwrap(), BYTES);
        assert_eq!(
            content.grain_pair(slice, slice).unwrap().unwrap(),
            [BYTES.to_vec(), BYTES.to_vec()]
        );
        if abandon {
            shared.abandon();
        } else {
            shared.shutdown().unwrap();
        }
        drop(shared);
        assert!(content.grain(&slice.id, LEN).is_err());
        assert!(matches!(content.grain_pair(slice, slice), Some(Err(_))));
        drop(content);
        assert_eq!(shutdowns.load(Ordering::SeqCst), usize::from(!abandon));
        assert_eq!(closes.load(Ordering::SeqCst), 0);
    }
}

/// Both adapter entry points refuse after a writable callback panics between locks.
#[test]
fn a_writable_callback_panic_refuses_both_adapter_entries() {
    let fs = mount(TestBackend::default(), crate::MountWritability::Writable);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fs.unimplemented(crate::Callback::Flush, |_| {
            panic!("simulated reply panic outside the adapter gate");
        });
    }));
    assert!(panic.is_err());
    assert!(!fs.inner.is_poisoned());
    assert!(matches!(
        fs.with_inner(|_| Ok(())),
        Err(ReaderError::Inconsistent)
    ));
    assert_eq!(
        fs.write_inner(|_| Ok(()))
            .map_err(super::super::ReplyError::errno),
        Err(fuser::Errno::EIO)
    );
}

#[test]
fn shutdown_waits_for_a_fetch_in_progress() {
    let (backend, entered, release) = stalled_backend();
    let shutdowns = Arc::clone(&backend.shutdown_calls);
    let mut shared = SharedBackend::new(backend);
    let mut content = shared.content().expect("a shared backend offers a handle");
    let (done, finished) = mpsc::channel();
    let (waiting, fetched) = while_a_read_waits(
        &entered,
        release,
        move || content.grain(&GrainId::of(BYTES), LEN),
        || {
            std::thread::spawn(move || {
                let _ = done.send(shared.shutdown());
            });
            let early = finished.recv_timeout(Duration::from_millis(100));
            (early, shutdowns.load(Ordering::SeqCst))
        },
    )
    .expect("the fetch starts");
    assert_eq!(waiting, (Err(mpsc::RecvTimeoutError::Timeout), 0));
    assert_eq!(fetched.ok(), Some(BYTES.to_vec()));
    assert_eq!(finished.recv_timeout(ENTRY_WAIT), Ok(Ok(())));
    assert_eq!(shutdowns.load(Ordering::SeqCst), 1);
}

/// A fetch panic leaves the adapter lock clean. Its panic watch still
/// refuses later lookups and reads, and destroy abandons the backend.
#[test]
fn a_panic_in_a_reads_fetch_spares_the_adapter_and_abandons_at_destroy() {
    let mut backend = TestBackend::default();
    backend.panics = true;
    let (shutdowns, closes) = (
        Arc::clone(&backend.shutdown_calls),
        Arc::clone(&backend.drop_closes),
    );
    let mut fs = mount(
        SharedBackend::new(backend),
        crate::MountWritability::ReadOnly,
    );
    let data = ino_of(&fs, b"leaf");
    let panicked = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let _watch = fs.worker_panic.watch();
                fs.read_bytes(data, 0, 64).is_ok()
            })
            .join()
            .is_err()
    });
    assert!(panicked, "the fetch panicked");
    assert!(!fs.inner.is_poisoned(), "the adapter's lock is clean");
    assert_eq!(
        fs.lookup_entry(INodeNo::ROOT, b"leaf")
            .err()
            .map(super::super::ReplyError::errno),
        Some(fuser::Errno::EIO)
    );
    assert_eq!(
        fs.read_bytes(data, 0, 64)
            .map_err(super::super::ReplyError::errno),
        Err(fuser::Errno::EIO)
    );
    fuser::Filesystem::destroy(&mut fs);
    drop(fs);
    assert_eq!(
        (
            shutdowns.load(Ordering::SeqCst),
            closes.load(Ordering::SeqCst)
        ),
        (0, 0),
        "(shutdowns, closes on drop)"
    );
}

/// A fetch released by the drain can panic after destroy's first panic check.
#[test]
fn a_panic_during_read_pool_drain_abandons_at_destroy() {
    let (mut content, entered, release) = stalled_backend();
    content.panics = true;
    let backend = TestBackend::default();
    let shutdowns = Arc::clone(&backend.shutdown_calls);
    let closes = Arc::clone(&backend.drop_closes);
    let mut fs = mount(backend, crate::MountWritability::ReadOnly);
    let _stop = fs
        .start_read_pool(
            Box::new(StalledContent(Mutex::new(content))),
            Box::new(move || {
                let _ = release.send(());
            }),
        )
        .unwrap();
    let ino = ino_of(&fs, b"leaf");
    let fh = fs.open_flags_handle(ino, fuser::OpenFlags(0)).unwrap();
    let (reply, result) = mpsc::channel();
    fs.dispatch_read(
        fs.read_pool.as_ref().unwrap(),
        ino,
        fh,
        0,
        LEN,
        move |outcome| {
            let _ = reply.send(outcome);
        },
    );
    entered.recv_timeout(ENTRY_WAIT).unwrap();
    assert!(!fs.worker_panic.seen());
    fuser::Filesystem::destroy(&mut fs);
    assert!(fs.worker_panic.seen());
    assert_eq!(
        result.recv_timeout(ENTRY_WAIT).unwrap(),
        Err(fuser::Errno::EIO)
    );
    drop(fs);
    assert_eq!(
        (
            shutdowns.load(Ordering::SeqCst),
            closes.load(Ordering::SeqCst)
        ),
        (0, 0),
        "(shutdowns, closes on drop)"
    );
}

/// A grain that arrives after a different callback panics is not served.
#[test]
fn a_released_read_refuses_its_bytes_after_another_callback_panics() {
    let (backend, entered, release) = stalled_backend();
    let fs = mount(
        SharedBackend::new(backend),
        crate::MountWritability::ReadOnly,
    );
    let data = ino_of(&fs, b"leaf");
    let (panicked, read) = while_a_read_waits(
        &entered,
        release,
        || fs.read_bytes(data, 0, 64),
        || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _watch = fs.worker_panic.watch();
                panic!("simulated callback panic");
            }))
            .is_err()
        },
    )
    .expect("the read reaches its fetch");
    assert!(panicked);
    assert_eq!(
        read.map_err(super::super::ReplyError::errno),
        Err(fuser::Errno::EIO)
    );
}

/// A successful download replies EIO if another callback has panicked.
#[test]
fn pooled_read_refuses_downloaded_bytes_after_another_callback_panics() {
    let (backend, entered, release) = stalled_backend();
    let mut fs = mount(TestBackend::default(), crate::MountWritability::ReadOnly);
    let _stop = fs
        .start_read_pool(
            Box::new(StalledContent(Mutex::new(backend))),
            Box::new(|| {}),
        )
        .unwrap();
    let ino = ino_of(&fs, b"leaf");
    let fh = fs.open_flags_handle(ino, fuser::OpenFlags(0)).unwrap();
    let (reply, result) = mpsc::channel();
    fs.dispatch_read(
        fs.read_pool.as_ref().unwrap(),
        ino,
        fh,
        0,
        LEN,
        move |outcome| {
            let _ = reply.send(outcome);
        },
    );
    entered.recv_timeout(ENTRY_WAIT).unwrap();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _watch = fs.begin(crate::Callback::Getattr);
        panic!("simulated callback panic");
    }));
    assert!(panicked.is_err() && fs.worker_panic.seen());
    release.send(()).unwrap();
    assert_eq!(
        result.recv_timeout(ENTRY_WAIT).unwrap(),
        Err(fuser::Errno::EIO)
    );
}

/// A callback can panic with neither lock held, after its fetch returned.
/// The panic is reported once, and `destroy` still abandons the backend.
#[test]
fn a_panic_with_no_lock_held_is_reported_once_and_abandons_at_destroy() {
    let backend = TestBackend::default();
    let (shutdowns, closes) = (
        Arc::clone(&backend.shutdown_calls),
        Arc::clone(&backend.drop_closes),
    );
    let mut fs = mount(
        SharedBackend::new(backend),
        crate::MountWritability::ReadOnly,
    );
    let (told, reports) = mpsc::channel();
    let dir = fs.opendir_handle(INodeNo::ROOT).unwrap();
    fs.on_worker_panic(Box::new(move || {
        let _ = told.send(());
    }));
    drop(fs.begin(crate::Callback::Read));
    assert_eq!(reports.try_recv(), Err(mpsc::TryRecvError::Empty));
    for _ in 0..2 {
        let panicked = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = fs.begin(crate::Callback::Read);
                    panic!("simulated panic after a fetch");
                })
                .join()
                .is_err()
        });
        assert!(panicked);
    }
    assert_eq!(reports.try_recv(), Ok(()));
    assert_eq!(reports.try_recv(), Err(mpsc::TryRecvError::Empty));
    assert!(!fs.inner.is_poisoned());
    assert_eq!(
        fs.statfs_dispatch()
            .map_err(super::super::ReplyError::errno),
        Err(fuser::Errno::EIO)
    );
    let mut listing = LiveSink::default();
    assert_eq!(
        fs.directory_entries_handle(u64::from(INodeNo::ROOT), dir, 0, &mut listing)
            .map_err(super::super::ReplyError::errno),
        Err(fuser::Errno::EIO)
    );
    assert!(listing.plain.is_empty());
    fuser::Filesystem::destroy(&mut fs);
    drop(fs);
    assert_eq!(
        (
            shutdowns.load(Ordering::SeqCst),
            closes.load(Ordering::SeqCst)
        ),
        (0, 0),
        "(shutdowns, closes on drop)"
    );
}

/// Both ways into a shared backend pass a pair on whole. A dropped override
/// would answer `None`, which only costs a second fetch and so shows nowhere
/// else.
#[test]
fn a_shared_backend_forwards_grain_pairs() {
    let mut backend = TestBackend::default();
    backend.pairs = true;
    let slice = |bytes: &[u8]| GrainSlice {
        id: GrainId::of(bytes),
        unpacked_len: u32::try_from(bytes.len()).expect("fits"),
        skip: 0,
        take: u32::try_from(bytes.len()).expect("fits"),
    };
    for bytes in [BYTES, b"other grain"] {
        backend.grains.insert(GrainId::of(bytes), bytes.to_vec());
    }
    let mut shared = SharedBackend::new(backend);
    let mut content = shared.content().expect("a shared backend offers a handle");
    let expected = Some([BYTES.to_vec(), b"other grain".to_vec()]);
    for fetch in [&mut shared as &mut dyn GrainFetch, &mut *content] {
        let pair = fetch.grain_pair(slice(BYTES), slice(b"other grain"));
        assert_eq!(pair.and_then(Result::ok), expected);
    }
}

/// A resumed directory observation keeps the caller's exclusive name bound.
#[test]
fn a_shared_backend_forwards_the_directory_resume_bound() {
    let fs = super::mutable_adapter(true);
    let inner = fs.inner.lock().unwrap().take().unwrap();
    let mut shared = SharedBackend::new(inner.backend);
    let after = granary_core::manifest::Name::new(b"leaf".to_vec()).unwrap();
    let directory = shared.overlay_directory(&[], Some(&after)).unwrap();
    assert_eq!(directory.cursor, (Vec::new(), Some(after)));
}
