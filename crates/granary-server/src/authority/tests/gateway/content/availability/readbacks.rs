// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Intent readbacks that wait for a busy volume: what they hold, and what is
//! served beside them.

use super::*;
use crate::adapter::READ_PERMITS;
use crate::authority::IntentOperation;
use crate::authority::content::store::BinGate;
use crate::authority::intent::tests as fixture;
use crate::authority::start::{INBOX, READBACK_PLACES};
use crate::authority::tests::intents::EventLayer;
use std::pin::pin;
use tokio::sync::Semaphore;
use tokio::time::Instant;

const BIN: &[u8] = b"one bin of another volume";

/// An engine over volumes `a` and `b` whose next check of `submission`, for
/// `a`, stops at a bin read until `gate` lets it go on.
struct Gated {
    fx: Fx,
    run: tokio::sync::Mutex<tokio::task::JoinSet<RunEnd>>,
    gate: Arc<BinGate>,
    submission: Submission,
    candidate: Vec<u8>,
}

impl Gated {
    async fn new() -> Self {
        let volumes = [a(), b()];
        let backend = Arc::new(InMemory::new());
        let (mut fx, initial) = Fx::with_backend(
            true,
            &[],
            &[],
            &volumes,
            Some((backend.clone(), ValidationLimits::default())),
        )
        .await;
        let mut run = spawn_driver(initial);
        for volume in &volumes {
            fx.handle.initialise(volume).await.unwrap();
        }
        fx.service.maintain_intents().await.unwrap();
        fx.handle.stop().await;
        run.join_next().await.unwrap().unwrap();

        let mut objects = Objects::default();
        let tree = objects.tree(&[]);
        let candidate = prepare(&fx.store, &objects, tree).await;
        let digest = *GrainId::of(BIN).digest();
        assert!(fx.store.put_bin(&digest, BIN.to_vec()).await.unwrap());
        let gate = Arc::new(BinGate {
            digest: first_bin(&fx.store, &a(), &candidate).await,
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
        });
        let mut parts = fx.parts();
        parts.admission = crate::Admission::memory(backend);
        parts.admission.bin_gate = Some(gate.clone());
        let Log::File(log, _) = &fx.log else {
            unreachable!("the fixture was built on the file log")
        };
        let inventory = configs(&volumes)
            .into_iter()
            .map(|config| config.with_intents(log.intent_store()))
            .collect();
        let (handle, driver) = start(parts, boot(2), inventory).await.unwrap();
        fx.service =
            fx.service_with_budget(handle.clone(), crate::adapter::WRITE_BODY_BUDGET_BYTES);
        fx.handle = handle;
        let run = spawn_driver(driver);

        let bytes = fx.log.read(&a()).await.unwrap().unwrap();
        let Classified::Log { envelope, .. } = classify(&bytes, &a()).unwrap() else {
            panic!("premise: an initialised log")
        };
        let submission = submission_at(envelope.epoch(), &a(), 1, &candidate);
        Self {
            fx,
            run: tokio::sync::Mutex::new(run),
            gate,
            submission,
            candidate,
        }
    }

    /// Poll `submitting` until its check waits at the gate.
    async fn enter(&self, submitting: Pin<&mut impl Future<Output = Answer>>) {
        let entered = pin!(self.gate.entered.acquire());
        let raced = crate::race::race(submitting, entered);
        match tokio::time::timeout(Duration::from_secs(5), raced)
            .await
            .unwrap()
        {
            crate::race::Raced::First(answer) => panic!("answered before its check: {answer:?}"),
            crate::race::Raced::Second(permit) => permit.unwrap().forget(),
        }
    }

    async fn readback(&self, volume: &VolumeName) -> Response<ResponsePieces> {
        let path = format!("/volume/{}/intent", volume.as_str());
        self.fx.send(request("GET", &path, Full::default())).await
    }

    async fn bin(&self) -> u16 {
        self.fx
            .status(
                &format!("/bin/{}", GrainId::of(BIN).digest_hex()),
                Some(BIN.len()),
            )
            .await
    }

    async fn stop(&self) {
        self.fx.handle.stop().await;
        self.run.lock().await.join_next().await.unwrap().unwrap();
    }
}

/// The free readback places and the free inbox slots of `volume`.
fn free_places_and_slots(handle: &AuthorityHandle, volume: &VolumeName) -> (usize, usize) {
    (
        handle.readback_places_available(volume),
        handle.inbox_slots_available(volume),
    )
}

/// Poll `waiting` until `reached`. None of them may answer.
async fn poll_until<F: Future + Unpin>(waiting: &mut [F], reached: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !reached() {
            std::future::poll_fn(|cx| {
                for read in &mut *waiting {
                    assert!(pin!(read).poll(cx).is_pending(), "a request answered");
                }
                Poll::Ready(())
            })
            .await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the requests get there");
}

/// The answer to `read` on a paused clock, without any time passing. The clock
/// stands still while a task can run or an enrollment lookup is on the blocking
/// pool, so it moves only if `read` waits for a timer.
#[expect(
    clippy::disallowed_methods,
    reason = "read the runtime's paused clock to show that no time passes"
)]
async fn answer_at_once<F: Future>(read: F) -> F::Output {
    let started = Instant::now();
    let answer = tokio::time::timeout(Duration::from_mins(1), read)
        .await
        .expect("the readback answers");
    assert_eq!(started.elapsed(), Duration::ZERO, "the readback waited");
    answer
}

/// Seven or eight readbacks of a busy volume leave every read permit free. A
/// bin, metadata of the busy volume and a readback of another volume are
/// served, and a ninth readback of the busy volume is refused 5 seconds after
/// its arrival, of which its enrollment lookup took one.
#[tokio::test]
async fn reads_are_served_beside_waiting_readbacks_of_a_busy_volume() {
    for readbacks in [READBACK_PLACES - 1, READBACK_PLACES] {
        let gated = Gated::new().await;
        let fx = &gated.fx;
        check(&gated.readback(&a()).await, 200, None);
        assert_eq!(gated.bin().await, 206, "premise: an idle server serves it");
        let mut submitting = pin!(fx.handle.submit(gated.submission.clone()));
        gated.enter(submitting.as_mut()).await;

        let mut waiting: Vec<_> = (0..readbacks)
            .map(|_| Box::pin(async { gated.readback(&a()).await }))
            .collect();
        poll_until(&mut waiting, || {
            free_places_and_slots(&fx.handle, &a())
                == (READBACK_PLACES - readbacks, INBOX - readbacks)
        })
        .await;
        assert_eq!(
            fx.service.read_permits_handle().available_permits(),
            READ_PERMITS
        );

        assert_eq!(gated.bin().await, 206);
        let index = root::decode_root(&gated.candidate).unwrap().binmap_index;
        let meta = format!("/volume/{}/meta/{index}", a().as_str());
        assert_eq!(fx.status(&meta, None).await, 200);
        check(&gated.readback(&b()).await, 200, None);
        if readbacks == READBACK_PLACES {
            ninth_is_refused(&gated).await;
        }

        gated.gate.release.add_permits(8);
        assert!(matches!(submitting.await, Answer::Accepted { .. }));
        for read in waiting {
            check(&read.await, 200, None);
        }
        assert_eq!(
            free_places_and_slots(&fx.handle, &a()),
            (READBACK_PLACES, INBOX)
        );
        gated.stop().await;
    }
}

/// One more readback of `a`, whose places are taken, on a paused clock.
#[expect(
    clippy::disallowed_methods,
    reason = "measure the wait on the runtime's paused clock"
)]
async fn ninth_is_refused(gated: &Gated) {
    let lookup = gated.fx.hold_lookup();
    // The paused clock stands still while a lookup is on the blocking pool.
    tokio::time::pause();
    let started = Instant::now();
    let mut ninth = Box::pin(async { gated.readback(&a()).await });
    std::future::poll_fn(|cx| {
        assert!(ninth.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(gated.fx.reader.active_lookups(), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(lookup);
    check(&ninth.await, 503, Some("unavailable"));
    let waited = started.elapsed();
    let limit = crate::adapter::VERIFY_PERMIT_MAX_WAIT;
    assert!(
        (limit..limit + Duration::from_millis(100)).contains(&waited),
        "{waited:?}"
    );
    tokio::time::resume();
}

/// Waves of cancelled readbacks take at most eight slots of the inbox, so a
/// publication enters it, and the worker frees every place it reaches.
#[tokio::test]
async fn cancelled_readbacks_leave_room_in_the_inbox() {
    let gated = Gated::new().await;
    let fx = &gated.fx;
    let mut submitting = pin!(fx.handle.submit(gated.submission.clone()));
    gated.enter(submitting.as_mut()).await;
    let mut first: Vec<_> = (0..READBACK_PLACES)
        .map(|_| Box::pin(async { gated.readback(&a()).await }))
        .collect();
    poll_until(&mut first, || {
        free_places_and_slots(&fx.handle, &a()) == (0, INBOX - READBACK_PLACES)
    })
    .await;
    drop(first);
    for _ in 0..2 {
        let lookups = fx.reader.snapshot().sequence;
        let mut wave: Vec<_> = (0..READBACK_PLACES)
            .map(|_| Box::pin(async { gated.readback(&a()).await }))
            .collect();
        // Past their lookups, these wait for a place.
        poll_until(&mut wave, || {
            fx.reader.snapshot().sequence > lookups
                && fx.reader.active_lookups() == 0
                && fx.service.read_permits_handle().available_permits() == READ_PERMITS
        })
        .await;
        drop(wave);
        assert_eq!(
            free_places_and_slots(&fx.handle, &a()),
            (0, INBOX - READBACK_PLACES)
        );
    }
    let mut behind = vec![Box::pin(fx.handle.submit(gated.submission.clone()))];
    poll_until(&mut behind, || {
        free_places_and_slots(&fx.handle, &a()) == (0, INBOX - READBACK_PLACES - 1)
    })
    .await;
    gated.gate.release.add_permits(8);
    assert!(matches!(submitting.await, Answer::Accepted { .. }));
    let _answered = behind.remove(0).await;
    assert_eq!(
        free_places_and_slots(&fx.handle, &a()),
        (READBACK_PLACES, INBOX)
    );
    check(&gated.readback(&a()).await, 200, None);
    gated.stop().await;
}

/// A readback refused at the reply limit leaves its place with the queued
/// request.
#[tokio::test]
async fn a_readback_past_the_reply_limit_keeps_its_place() {
    let mut gated = Gated::new().await;
    gated.fx = gated.fx.with_dispatch_deadline(Duration::from_secs(1));
    let fx = &gated.fx;
    let mut submitting = pin!(fx.handle.submit(gated.submission.clone()));
    gated.enter(submitting.as_mut()).await;
    // The paused clock stands still while a lookup is on the blocking pool, so
    // only the wait for the worker moves it.
    tokio::time::pause();
    for taken in 1..=2 {
        check(&gated.readback(&a()).await, 503, Some("unavailable"));
        let free = (READBACK_PLACES - taken, INBOX - taken);
        assert_eq!(free_places_and_slots(&fx.handle, &a()), free);
    }
    tokio::time::resume();
    gated.gate.release.add_permits(8);
    assert!(matches!(submitting.await, Answer::Accepted { .. }));
    check(&gated.readback(&a()).await, 200, None);
    assert_eq!(
        free_places_and_slots(&fx.handle, &a()),
        (READBACK_PLACES, INBOX)
    );
    gated.stop().await;
}

/// A readback cancelled while the inbox is full never entered it, and frees
/// its place at once.
#[tokio::test]
async fn a_readback_cancelled_before_the_send_frees_its_place() {
    let gated = Gated::new().await;
    let handle = &gated.fx.handle;
    let volume = a();
    let mut submitting = pin!(handle.submit(gated.submission.clone()));
    gated.enter(submitting.as_mut()).await;
    // Acquires of sixteen writers, each with the cursor the one before leaves.
    let mut full: Vec<_> = (1..)
        .zip(0..)
        .take(INBOX)
        .map(|(writer, cursor)| {
            let acquire = fixture::acquire(writer, 2, cursor);
            Box::pin(handle.intent(&volume, PRINCIPAL, IntentOperation::Ownership, acquire))
        })
        .collect();
    poll_until(&mut full, || {
        free_places_and_slots(handle, &volume) == (READBACK_PLACES, 0)
    })
    .await;
    let mut late = vec![Box::pin(async {
        let place = handle.acquire_readback_place(&volume).await;
        handle.readback(&volume, PRINCIPAL, place).await
    })];
    poll_until(&mut late, || {
        free_places_and_slots(handle, &volume) == (READBACK_PLACES - 1, 0)
    })
    .await;
    drop(late);
    assert_eq!(free_places_and_slots(handle, &volume), (READBACK_PLACES, 0));
    gated.gate.release.add_permits(8);
    assert!(matches!(submitting.await, Answer::Accepted { .. }));
    for acquire in full {
        assert_eq!(acquire.await.status().as_u16(), 200);
    }
    gated.stop().await;
}

/// Readbacks through the public method take places too, so they leave half of
/// the inbox free.
#[tokio::test]
async fn readbacks_through_the_public_method_take_places() {
    let gated = Gated::new().await;
    let handle = &gated.fx.handle;
    let volume = a();
    let mut submitting = pin!(handle.submit(gated.submission.clone()));
    gated.enter(submitting.as_mut()).await;
    let mut reads: Vec<_> = (0..INBOX)
        .map(|_| Box::pin(handle.intent(&volume, PRINCIPAL, IntentOperation::Readback, vec![])))
        .collect();
    poll_until(&mut reads, || {
        handle.readback_places_available(&volume) == 0
    })
    .await;
    assert_eq!(
        free_places_and_slots(handle, &volume),
        (0, INBOX - READBACK_PLACES)
    );
    gated.gate.release.add_permits(8);
    assert!(matches!(submitting.await, Answer::Accepted { .. }));
    for read in reads {
        assert_eq!(read.await.status().as_u16(), 200);
    }
    gated.stop().await;
}

/// With every place taken, a fence answers a readback that waits for one, and
/// one that comes later, without waiting.
#[tokio::test]
async fn a_fence_answers_readbacks_that_find_no_place() {
    use crate::authority::gate::{Fence, FenceCause, LogCall, LogGate};
    let gated = Gated::new().await;
    let fx = &gated.fx;
    let mut submitting = pin!(fx.handle.submit(gated.submission.clone()));
    gated.enter(submitting.as_mut()).await;
    let mut waiting: Vec<_> = (0..READBACK_PLACES)
        .map(|_| Box::pin(async { gated.readback(&a()).await }))
        .collect();
    poll_until(&mut waiting, || {
        fx.handle.readback_places_available(&a()) == 0
    })
    .await;
    let lookups = fx.reader.snapshot().sequence;
    let mut ninth = vec![Box::pin(async { gated.readback(&a()).await })];
    poll_until(&mut ninth, || {
        fx.reader.snapshot().sequence > lookups
            && fx.service.read_permits_handle().available_permits() == READ_PERMITS
    })
    .await;

    tokio::time::pause();
    let fence = Fence {
        call: LogCall::Append,
        volume: Some(b()),
        cause: FenceCause::Dropped,
    };
    let gate = LogGate::default();
    gate.fence(&fx.handle.inner.shared.fence, fence).await;
    check(&answer_at_once(ninth.remove(0)).await, 503, Some("fenced"));
    // The worker still waits at its read, with all places in its queue.
    assert_eq!(fx.handle.readback_places_available(&a()), 0);
    let late = answer_at_once(Box::pin(gated.readback(&a()))).await;
    check(&late, 503, Some("fenced"));
    tokio::time::resume();
    gated.stop().await;
}

/// With every place taken, a readback that comes after the stop began is
/// answered at its first poll, before the worker runs again.
#[tokio::test]
async fn a_stop_answers_a_later_readback_that_finds_no_place() {
    let gated = Gated::new().await;
    let handle = &gated.fx.handle;
    let volume = a();
    let read = || Box::pin(handle.intent(&volume, PRINCIPAL, IntentOperation::Readback, vec![]));
    let mut submitting = pin!(handle.submit(gated.submission.clone()));
    gated.enter(submitting.as_mut()).await;
    let mut waiting: Vec<_> = (0..READBACK_PLACES).map(|_| read()).collect();
    poll_until(&mut waiting, || {
        handle.readback_places_available(&volume) == 0
    })
    .await;
    handle.inner.shared.stop.request();
    let mut late = read();
    let answer = std::future::poll_fn(|cx| Poll::Ready(late.as_mut().poll(cx))).await;
    let Poll::Ready(answer) = answer else {
        panic!("the readback waits for a place")
    };
    assert_eq!(answer.error(), Some(crate::ErrorToken::Stopped));
    assert_eq!(handle.readback_places_available(&volume), 0);
    gated.stop().await;
}

/// The worker's end answers a readback that waits for a place, although
/// answers that nobody has taken still hold every place.
#[tokio::test]
async fn a_completed_stop_answers_a_readback_behind_untaken_answers() {
    let gated = Gated::new().await;
    let handle = &gated.fx.handle;
    let volume = a();
    let read = || Box::pin(handle.intent(&volume, PRINCIPAL, IntentOperation::Readback, vec![]));
    let mut answered: Vec<_> = (0..READBACK_PLACES).map(|_| read()).collect();
    poll_until(&mut answered, || {
        handle.readback_places_available(&volume) == 0
    })
    .await;
    // The worker takes requests in order, so it has answered all eight.
    handle.report(Duration::from_secs(5)).await.unwrap();
    assert_eq!(free_places_and_slots(handle, &volume), (0, INBOX));
    // In a task of its own, so that only a wake-up can poll it again.
    let (waits, waiting) = tokio::sync::oneshot::channel();
    let mut waits = Some(waits);
    let handle = handle.clone();
    let ninth = crate::loopback::spawn(async move {
        let volume = a();
        let mut read = pin!(handle.intent(&volume, PRINCIPAL, IntentOperation::Readback, vec![]));
        std::future::poll_fn(|cx| {
            let answer = read.as_mut().poll(cx);
            if let Some(waits) = waits.take() {
                assert!(answer.is_pending());
                waits.send(()).unwrap();
            }
            answer
        })
        .await
    });
    waiting.await.unwrap();
    gated.stop().await;
    let answer = tokio::time::timeout(Duration::from_secs(5), ninth)
        .await
        .expect("the stop ends the wait")
        .unwrap();
    assert_eq!(answer.error(), Some(crate::ErrorToken::Stopped));
    for read in answered {
        assert_eq!(read.await.status().as_u16(), 200);
    }
}

/// The lookup is not cut off. If the 5 seconds end during it and a place is
/// free, the readback is served.
#[tokio::test]
async fn a_lookup_that_passes_the_cutoff_still_takes_a_free_place() {
    let gated = Gated::new().await;
    let fx = &gated.fx;
    let permits = fx.service.read_permits_handle();
    let held = permits
        .acquire_many(u32::try_from(READ_PERMITS).unwrap())
        .await
        .unwrap();
    let lookup = fx.hold_lookup();
    tokio::time::pause();
    let mut read = Box::pin(async { gated.readback(&a()).await });
    let mut poll_once = async || {
        std::future::poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    };
    poll_once().await;
    tokio::time::advance(Duration::from_secs(4)).await;
    drop(held);
    poll_once().await;
    assert_eq!(fx.reader.active_lookups(), 1, "premise: the lookup began");
    tokio::time::advance(Duration::from_millis(1500)).await;
    poll_once().await;
    drop(lookup);
    check(&answer_at_once(read).await, 200, None);
    tokio::time::resume();
    gated.stop().await;
}

/// The worker drops a cancelled readback without work, with no entry open and
/// beside an open one, and still executes a cancelled ownership request.
#[tokio::test]
async fn the_worker_skips_cancelled_readbacks_and_executes_cancelled_writes() {
    use tracing_subscriber::prelude::*;
    for entry_open in [false, true] {
        let gated = Gated::new().await;
        let fx = &gated.fx;
        gated.gate.release.add_permits(8);
        let closed = fx.store.root_put_gate.lock().await;
        let mut submitting = pin!(fx.handle.submit(gated.submission.clone()));
        if entry_open {
            poll_until(&mut [submitting.as_mut()], || {
                fx.store.root_puts.load(Ordering::Relaxed) > 0
            })
            .await;
        }
        let observed = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(EventLayer(Arc::clone(&observed)));
        let default = tracing::subscriber::set_default(subscriber);
        {
            let volume = a();
            let readback = async {
                let place = fx.handle.acquire_readback_place(&a()).await;
                fx.handle.readback(&a(), PRINCIPAL, place).await
            };
            let acquire = fx.handle.intent(
                &volume,
                PRINCIPAL,
                IntentOperation::Ownership,
                fixture::acquire(1, 2, 0),
            );
            let (mut readback, mut acquire) = (pin!(readback), pin!(acquire));
            std::future::poll_fn(|cx| {
                assert!(readback.as_mut().poll(cx).is_pending());
                assert!(acquire.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        assert_eq!(
            free_places_and_slots(&fx.handle, &a()),
            (READBACK_PLACES - 1, INBOX - 2)
        );
        // The next request is answered after both.
        let again = fixture::acquire(1, 3, 0);
        let second = fx
            .handle
            .intent(&a(), PRINCIPAL, IntentOperation::Ownership, again)
            .await;
        drop(default);
        assert_eq!(
            second.status().as_u16(),
            409,
            "the cancelled acquire took the writer"
        );
        assert_eq!(
            free_places_and_slots(&fx.handle, &a()),
            (READBACK_PLACES, INBOX)
        );
        let begun: Vec<_> = observed
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.get("event").is_some_and(|name| name == "op.begin"))
            .filter_map(|event| event.get("kind").cloned())
            .filter(|kind| kind.starts_with("intent"))
            .collect();
        let ownership = IntentOperation::Ownership.kind();
        assert_eq!(begun, [ownership, ownership], "entry open: {entry_open}");
        drop(closed);
        assert!(matches!(submitting.await, Answer::Accepted { .. }));
        gated.stop().await;
    }
}
