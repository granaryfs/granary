// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_core::manifest::GrainRef;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Barrier, mpsc};

const WAIT: Duration = Duration::from_secs(3);

#[derive(Debug)]
struct Gate {
    entered: mpsc::Sender<GrainId>,
    permits: Mutex<usize>,
    changed: Condvar,
}

impl Gate {
    /// Lets the specified number of held downloads finish.
    fn release(&self, count: usize) {
        *self.permits.lock().unwrap() = count;
        self.changed.notify_all();
    }
}

impl ReadContent for Arc<Gate> {
    fn fetch_grain(
        &self,
        id: &GrainId,
        _: u32,
        _: ReadPass,
    ) -> Result<ReadGrain, GrainUnavailable> {
        self.entered.send(*id).unwrap();
        let mut permits = self
            .changed
            .wait_while(self.permits.lock().unwrap(), |count| *count == 0)
            .unwrap();
        *permits -= 1;
        Ok(ReadGrain::Ready(b"grain".to_vec()))
    }
}

/// Builds a pinned file description with the grain named by the fixture.
fn file_with_grain(id: GrainId) -> Arc<ReadFile> {
    Arc::new(ReadFile {
        grains: FileGrains::Inline(vec![GrainRef {
            id,
            unpacked_len: 5,
        }]),
        size: 5,
    })
}

/// Queues a read and retains only a terminal result on the test side.
fn submit(
    pool: &ReadPool,
    id: u64,
    file: &Arc<ReadFile>,
    replies: &mpsc::Sender<(u64, Result<Vec<u8>, fuser::Errno>)>,
) {
    let replies = replies.clone();
    pool.queue.push(Read {
        file: Arc::clone(file),
        offset: 0,
        size: u32::try_from(file.size).unwrap(),
        accounted: 0,
        resumed: None,
        reply: Some(Box::new(move |outcome| {
            let _ = replies.send((id, outcome.map_err(ReplyError::errno)));
        })),
    });
}

#[test]
fn eight_downloads_leave_an_uncapped_fifo_for_waiting_reads() {
    let (entered, started) = mpsc::channel();
    let gate = Arc::new(Gate {
        entered,
        permits: Mutex::new(0),
        changed: Condvar::new(),
    });
    let cancel = Arc::clone(&gate);
    let mut pool = ReadPool::new(
        Arc::new(super::super::tests::read_snapshot(b"grain")),
        Box::new(Arc::clone(&gate)),
        Arc::default(),
        Box::new(move || cancel.release(10_008)),
    )
    .unwrap();
    let (send, receive) = mpsc::channel();
    let active = file_with_grain(GrainId::of(b"grain"));
    let first_waiter = file_with_grain(GrainId::of(b"first"));
    let tail = file_with_grain(GrainId::of(b"later"));
    for id in 0..8 {
        submit(&pool, id, &active, &send);
    }
    for _ in 0..8 {
        assert_eq!(started.recv_timeout(WAIT).unwrap(), GrainId::of(b"grain"));
    }
    submit(&pool, 8, &first_waiter, &send);
    for count in [1_000, 10_000] {
        let already_queued = pool.queue.line().ready.len();
        for id in already_queued..count {
            submit(&pool, 8 + u64::try_from(id).unwrap(), &tail, &send);
        }
        let (waiting, bytes) = {
            let line = pool.queue.line();
            (line.ready.len(), line.ready.capacity() * size_of::<Read>())
        };
        eprintln!(
            "{waiting} waiting reads, {bytes} bytes in ready storage, {} bytes per ready record",
            size_of::<Read>()
        );
        #[cfg(target_os = "linux")]
        if let Ok(status) = std::fs::read_to_string("/proc/self/status")
            && let Some(rss) = status.lines().find(|line| line.starts_with("VmRSS:"))
        {
            eprintln!("{waiting} waiting reads, {rss}");
        }
        assert_eq!(waiting, count);
        assert!(bytes <= 256 * count);
        assert!(started.try_recv().is_err(), "a ninth download got through");
        assert!(receive.try_recv().is_err(), "a waiting read was refused");
    }
    gate.release(1);
    assert_eq!(started.recv_timeout(WAIT).unwrap(), GrainId::of(b"first"));
    let (id, finished) = receive.recv_timeout(WAIT).unwrap();
    assert!(id < 8);
    assert_eq!(finished.unwrap(), b"grain");
    assert!(pool.drain());
    let mut ids: Vec<_> = receive
        .try_iter()
        .map(|(id, result)| {
            assert_eq!(result, Err(fuser::Errno::EIO));
            id
        })
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        (0..10_008).filter(|other| *other != id).collect::<Vec<_>>()
    );
}

/// The first pass can park halfway through; the final pass has no retained cache.
#[derive(Debug)]
struct RefusedContent {
    held: Arc<Gate>,
    parked: mpsc::Sender<crate::GrainCompletion>,
}

impl ReadContent for RefusedContent {
    fn fetch_grain(
        &self,
        id: &GrainId,
        size: u32,
        pass: ReadPass,
    ) -> Result<ReadGrain, GrainUnavailable> {
        if *id == GrainId::of(b"held!") {
            return self.held.fetch_grain(id, size, pass);
        }
        if let ReadPass::Download { may_park, replay } = pass {
            let in_prefix = *id == GrainId::of(b"left!") || *id == GrainId::of(b"shared");
            assert_eq!(replay, !may_park && in_prefix, "replay for grain {id}");
        }
        if *id == GrainId::of(b"left!") {
            return Ok(ReadGrain::Ready(b"left!".to_vec()));
        }
        if matches!(pass, ReadPass::Download { may_park: true, .. }) {
            let parked = self.parked.clone();
            return Ok(ReadGrain::Pending(Box::new(move |resume| {
                let _ = parked.send(resume);
            })));
        }
        let bytes = if *id == GrainId::of(b"shared") {
            b"shared".as_slice()
        } else {
            b"right"
        };
        Ok(ReadGrain::Ready(bytes.to_vec()))
    }
}

/// Records whether each fetch repeats an already counted grain.
#[derive(Debug, Default)]
struct ReplayLog(Mutex<Vec<bool>>);

impl ReadContent for ReplayLog {
    fn fetch_grain(
        &self,
        id: &GrainId,
        _size: u32,
        pass: ReadPass,
    ) -> Result<ReadGrain, GrainUnavailable> {
        let ReadPass::Download { replay, .. } = pass else {
            panic!("expected a download pass for {id}");
        };
        self.0.lock().unwrap().push(replay);
        Ok(ReadGrain::Ready(b"grain".to_vec()))
    }
}

/// The first download after a local probe and the final one both repeat only
/// the grains that an earlier pass counted.
#[test]
fn download_passes_replay_only_the_counted_prefix() {
    for may_park in [true, false] {
        let content = ReplayLog::default();
        let mut fetch = ReadFetch {
            content: &content,
            pass: ReadPass::Download {
                may_park,
                replay: false,
            },
            index: 0,
            accounted: 1,
            incomplete: None,
        };
        for _ in 0..2 {
            fetch.grain(&GrainId::of(b"grain"), 5).unwrap();
        }
        assert_eq!(
            *content.0.lock().unwrap(),
            [true, false],
            "may_park {may_park}"
        );
    }
}

/// Held workers leave resumed reads in the line and stop races the remaining subscriptions.
#[test]
fn multigrain_reads_park_once_and_stop_ends_each_request() {
    let (entered, started) = mpsc::channel();
    let (parked, subscriptions) = mpsc::channel();
    let gate = Arc::new(Gate {
        entered,
        permits: Mutex::new(0),
        changed: Condvar::new(),
    });
    let cancel = gate.clone();
    let mut pool = ReadPool::new(
        Arc::new(super::super::tests::read_snapshot(b"grain")),
        Box::new(RefusedContent {
            held: gate.clone(),
            parked,
        }),
        Arc::default(),
        Box::new(move || cancel.release(8)),
    )
    .unwrap();
    let file = Arc::new(ReadFile {
        grains: FileGrains::Inline(
            [b"left!".as_slice(), b"shared", b"right"]
                .into_iter()
                .map(|bytes| GrainRef {
                    id: GrainId::of(bytes),
                    unpacked_len: u32::try_from(bytes.len()).unwrap(),
                })
                .collect(),
        ),
        size: 16,
    });
    let (send, replies) = mpsc::channel();
    for id in 0..32 {
        submit(&pool, id, &file, &send);
    }
    let mut subscriptions: Vec<_> = (0..32)
        .map(|_| subscriptions.recv_timeout(WAIT).unwrap())
        .collect();
    assert_eq!(pool.queue.line().parked.len(), 32);
    let held = file_with_grain(GrainId::of(b"held!"));
    for id in 32..40 {
        submit(&pool, id, &held, &send);
    }
    for _ in 0..8 {
        started.recv_timeout(WAIT).unwrap();
    }
    for publish in subscriptions.drain(..16) {
        publish(true);
    }
    {
        let line = pool.queue.line();
        assert_eq!((line.ready.len(), line.parked.len()), (16, 16));
        // All 32 waiters share the same pinned description and have only inline
        // scheduling metadata and one terminal closure.
        assert!(
            line.ready
                .iter()
                .chain(line.parked.values())
                .all(|read| Arc::ptr_eq(&read.file, &file))
        );
    }
    assert!(replies.try_recv().is_err());
    gate.release(1);
    let mut seen = BTreeSet::new();
    while seen.len() != 17 {
        let (id, result) = replies.recv_timeout(WAIT).unwrap();
        let expected = if id < 32 {
            b"left!sharedright".as_slice()
        } else {
            b"grain"
        };
        assert_eq!(result.unwrap(), expected);
        assert!(seen.insert(id));
    }
    let barrier = Barrier::new(2);
    let stop = pool.stop_hook();
    thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            for publish in subscriptions {
                publish(true);
            }
        });
        barrier.wait();
        stop();
    });
    assert!(pool.drain());
    for (id, result) in replies.try_iter() {
        match result {
            Ok(bytes) => assert_eq!(bytes, b"left!sharedright"),
            Err(error) => assert_eq!(error, fuser::Errno::EIO),
        }
        assert!(seen.insert(id));
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        (0..40).collect::<Vec<_>>()
    );
    assert_eq!(Arc::strong_count(&file), 1);
}

/// A parked read returns EIO on download failure even if fetching again would work.
#[test]
fn a_parked_read_does_not_retry_a_failed_download() {
    let (entered, started) = mpsc::channel();
    let (parked, subscriptions) = mpsc::channel();
    let panic = Arc::<WorkerPanic>::default();
    let mut pool = ReadPool::new(
        Arc::new(super::super::tests::read_snapshot(b"grain")),
        Box::new(RefusedContent {
            held: Arc::new(Gate {
                entered,
                permits: Mutex::new(0),
                changed: Condvar::new(),
            }),
            parked,
        }),
        Arc::clone(&panic),
        Box::new(|| {}),
    )
    .unwrap();
    let (send, replies) = mpsc::channel();
    submit(&pool, 0, &file_with_grain(GrainId::of(b"right")), &send);
    subscriptions.recv_timeout(WAIT).unwrap()(false);
    // A second fetch would panic in RefusedContent, which also answers EIO.
    assert_eq!(
        replies.recv_timeout(WAIT).unwrap(),
        (0, Err(fuser::Errno::EIO))
    );
    assert!(started.try_recv().is_err());
    assert!(pool.drain());
    assert!(!panic.seen(), "the failed grain was fetched again");
}

#[derive(Debug)]
struct PanickingContent;

impl ReadContent for PanickingContent {
    /// Panics for the first read's grain and can otherwise serve the follow-up read.
    fn fetch_grain(
        &self,
        id: &GrainId,
        _: u32,
        _: ReadPass,
    ) -> Result<ReadGrain, GrainUnavailable> {
        assert_ne!(*id, GrainId::of(b"panic"), "test download panicked");
        Ok(ReadGrain::Ready(b"grain".to_vec()))
    }
}

/// The reply from a panicking fetch must expose the panic before a retry can enter.
#[test]
fn a_panicking_download_marks_the_panic_before_replying() {
    let panic = Arc::<WorkerPanic>::default();
    let mut pool = ReadPool::new(
        Arc::new(super::super::tests::read_snapshot(b"grain")),
        Box::new(PanickingContent),
        Arc::clone(&panic),
        Box::new(|| {}),
    )
    .unwrap();
    let (reply, panicked_read) = mpsc::channel();
    let (release, keep_reply_open) = mpsc::channel::<()>();
    pool.queue.push(Read {
        file: file_with_grain(GrainId::of(b"panic")),
        offset: 0,
        size: 5,
        accounted: 0,
        resumed: None,
        reply: Some(Box::new(move |result| {
            let _ = reply.send((result.map_err(ReplyError::errno), panic.seen()));
            // Give the follow-up read a chance to enter before the worker stops the pool.
            let _ = keep_reply_open.recv_timeout(WAIT);
        })),
    });
    let (panicked_result, seen_at_reply) = panicked_read.recv_timeout(WAIT).unwrap();
    let (send, replies) = mpsc::channel();
    submit(&pool, 0, &file_with_grain(GrainId::of(b"grain")), &send);
    let retry = replies.recv_timeout(WAIT);
    drop(release);
    assert!(pool.drain());
    assert_eq!(panicked_result, Err(fuser::Errno::EIO));
    assert!(seen_at_reply, "EIO preceded the panic mark");
    assert_eq!(retry.unwrap(), (0, Err(fuser::Errno::EIO)));
}

struct JoinedPanicContent {
    panic_notify: Option<Arc<dyn Fn() + Send + Sync>>,
    woke: mpsc::Sender<()>,
}

impl std::fmt::Debug for JoinedPanicContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinedPanicContent").finish_non_exhaustive()
    }
}

impl ReadContent for JoinedPanicContent {
    fn set_panic_notify(&mut self, notify: Box<dyn Fn() + Send + Sync>) {
        self.panic_notify = Some(Arc::from(notify));
    }

    /// Reports an already caught download panic when the joined read subscribes.
    fn fetch_grain(&self, _: &GrainId, _: u32, _: ReadPass) -> Result<ReadGrain, GrainUnavailable> {
        let notify = self.panic_notify.clone();
        let woke = self.woke.clone();
        Ok(ReadGrain::Pending(Box::new(move |resume| {
            if let Some(notify) = notify {
                notify();
            }
            resume(false);
            let _ = woke.send(());
        })))
    }
}

/// A parked reader observes the panic reported through the hook installed by the pool.
#[test]
fn a_joined_download_marks_the_panic_before_replying() {
    let panic = Arc::<WorkerPanic>::default();
    let (woke, waking) = mpsc::channel();
    let mut pool = ReadPool::new(
        Arc::new(super::super::tests::read_snapshot(b"grain")),
        Box::new(JoinedPanicContent {
            panic_notify: None,
            woke,
        }),
        Arc::clone(&panic),
        Box::new(|| {}),
    )
    .unwrap();
    let (reply, joined) = mpsc::channel();
    pool.queue.push(Read {
        file: file_with_grain(GrainId::of(b"grain")),
        offset: 0,
        size: 5,
        accounted: 0,
        resumed: None,
        reply: Some(Box::new(move |result| {
            let _ = reply.send((result.map_err(ReplyError::errno), panic.seen()));
        })),
    });
    // A successful mark stops workers from popping the resumed read.
    // Drain then discards it, so wait for the wake before stopping the pool.
    waking.recv_timeout(WAIT).unwrap();
    assert!(pool.drain());
    let (result, seen_at_reply) = joined.recv_timeout(WAIT).unwrap();
    assert_eq!(result, Err(fuser::Errno::EIO));
    assert!(seen_at_reply, "joined EIO preceded the panic mark");
}

/// Finishing after the deadline still counts as a late drain.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the fixture must hold a real worker past the real mount drain deadline"
)]
fn a_worker_ending_after_the_deadline_makes_the_drain_late() {
    let (entered, started) = mpsc::channel();
    let gate = Arc::new(Gate {
        entered,
        permits: Mutex::new(0),
        changed: Condvar::new(),
    });
    let release = Arc::clone(&gate);
    let delay_stop = Arc::new(AtomicBool::new(true));
    let delay = Arc::clone(&delay_stop);
    let mut pool = ReadPool::new(
        Arc::new(super::super::tests::read_snapshot(b"grain")),
        Box::new(gate),
        Arc::default(),
        Box::new(move || {
            if delay.swap(false, Ordering::Relaxed) {
                thread::sleep(DRAIN_TIMEOUT);
                release.release(1);
            }
        }),
    )
    .unwrap();
    let (send, replies) = mpsc::channel();
    submit(&pool, 0, &file_with_grain(GrainId::of(b"grain")), &send);
    started.recv_timeout(WAIT).unwrap();
    let drained = pool.drain();
    assert_eq!(
        replies.recv_timeout(WAIT).unwrap(),
        (0, Err(fuser::Errno::EIO))
    );
    assert!(!drained, "the worker missed the deadline");
    if !pool.workers.is_empty() {
        // If the first drain saw an unfinished thread, exercise the verdict
        // again once every handle is joinable and the budget still expires.
        let started = Instant::now();
        while pool.workers.iter().any(|worker| !worker.is_finished()) {
            assert!(started.elapsed() < WAIT, "a stopped worker did not finish");
            thread::sleep(Duration::from_millis(5));
        }
        delay_stop.store(true, Ordering::Relaxed);
        assert!(!pool.drain(), "joined workers missed the drain deadline");
    }
    assert!(pool.workers.is_empty());
}

/// A panicking stop reply still lets destroy observe that every worker has ended.
#[test]
fn panic_in_a_stop_reply_does_not_wait_for_the_drain_deadline() {
    let (entered, started) = mpsc::channel();
    let gate = Arc::new(Gate {
        entered,
        permits: Mutex::new(0),
        changed: Condvar::new(),
    });
    let mut pool = ReadPool::new(
        Arc::new(super::super::tests::read_snapshot(b"grain")),
        Box::new(Arc::clone(&gate)),
        Arc::default(),
        Box::new(move || gate.release(8)),
    )
    .unwrap();
    let (send, receive) = mpsc::channel();
    let active = file_with_grain(GrainId::of(b"grain"));
    for id in 0..8 {
        submit(&pool, id, &active, &send);
    }
    for _ in 0..8 {
        started.recv_timeout(WAIT).unwrap();
    }
    pool.queue.push(Read {
        file: active.clone(),
        offset: 0,
        size: 5,
        accounted: 0,
        resumed: None,
        reply: Some(Box::new(|_| panic!("test stop reply panicked"))),
    });
    submit(&pool, 9, &active, &send);
    assert!(pool.drain(), "stop replies exhausted the drain deadline");
    assert!(pool.queue.panic.seen());
    assert_eq!(receive.try_iter().count(), 9);
}

/// A waiting reply can stay blocked past the drain verdict without holding the stop caller.
#[test]
fn blocked_stop_reply_leaves_the_caller_free_to_report_a_timeout() {
    let (entered, started) = mpsc::channel();
    let (parked, subscriptions) = mpsc::channel();
    let mut pool = ReadPool::new(
        Arc::new(super::super::tests::read_snapshot(b"grain")),
        Box::new(RefusedContent {
            held: Arc::new(Gate {
                entered,
                permits: Mutex::new(0),
                changed: Condvar::new(),
            }),
            parked,
        }),
        Arc::default(),
        Box::new(|| {}),
    )
    .unwrap();
    let (entered, replying) = mpsc::channel();
    let (release, held) = mpsc::channel::<()>();
    pool.queue.push(Read {
        file: file_with_grain(GrainId::of(b"grain")),
        offset: 0,
        size: 5,
        accounted: 0,
        resumed: None,
        reply: Some(Box::new(move |result| {
            let _ = entered.send(result.map_err(ReplyError::errno));
            let _ = held.recv();
        })),
    });
    let _resume = subscriptions.recv_timeout(WAIT).unwrap();
    assert!(started.try_recv().is_err());
    let (return_from_stop, stopped) = mpsc::channel();
    let (verdict, drained) = mpsc::channel();
    let caller = thread::spawn(move || {
        pool.stop_hook()();
        let _ = return_from_stop.send(());
        let _ = verdict.send(pool.drain());
    });
    let reply = replying.recv_timeout(WAIT);
    let stop = stopped.recv_timeout(WAIT);
    let drain = stop.map(|()| drained.recv_timeout(DRAIN_TIMEOUT + WAIT));
    drop(release);
    caller.join().unwrap();
    assert_eq!(reply.unwrap(), Err(fuser::Errno::EIO));
    assert!(
        !drain
            .expect("the stop caller blocked in the reply")
            .unwrap()
    );
}
