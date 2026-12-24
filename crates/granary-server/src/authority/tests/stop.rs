// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A stop beside a submission: it ends the checks, which only read, and
//! never the decision's append.

use std::cell::Cell;

use crate::race::{Raced, race};

use super::*;

/// Submit `sub`, ask for the stop once the store's held read is reached,
/// and let the read return only when the stop has had time to be
/// observed. The answer, and whether the read was released before it came.
async fn stop_during_the_held_read(
    handle: AuthorityHandle,
    store: TestStore,
    sub: Submission,
) -> (Answer, bool) {
    let released = Cell::new(false);
    let mut submitting = pin!(handle.submit(sub));
    let mut stopping = pin!(async {
        while !store.hold_reached() {
            yield_once().await;
        }
        let mut stop = pin!(handle.stop());
        let mut patience = pin!(async {
            for _ in 0..64 {
                yield_once().await;
            }
        });
        let _ = race(stop.as_mut(), patience.as_mut()).await;
        released.set(true);
        store.release();
    });
    let answer = match race(submitting.as_mut(), stopping.as_mut()).await {
        Raced::First(answer) => answer,
        Raced::Second(()) => submitting.await,
    };
    (answer, released.get())
}

/// Start `world` again in the same boot and submit `sub` until its
/// candidate has landed.
fn restart_and_land(world: &World, sub: Submission) {
    let (handle, driver) = world.start(&[a()]);
    let (_, answer) = run_beside(0, driver, async move {
        // The first answer may be the acceptance.
        handle.submit(sub.clone()).await;
        let answer = settle(&handle, &sub).await;
        handle.stop().await;
        answer
    });
    assert!(matches!(answer, Answer::Landed { .. }), "{answer:?}");
}

/// A stop ends a submission that waits for the head's read, whether its
/// candidate is new or already recorded. Nothing is written, and the same
/// submission gets its answer after a restart in the same boot.
#[test]
fn a_stop_ends_a_submission_that_is_still_reading() {
    for recorded in [false, true] {
        let c1 = good_root(&a(), 1, None, 1);
        let c2 = good_root(&a(), 2, Some(GrainId::of(&c1)), 2);
        let d1 = decision_of(1, 1, &c1);
        let records = [d1.clone(), attestation(&d1), landed(&d1)];
        let world = World::with_records(&a(), &records, Faults::none());
        world.plant(&a(), 1, &c1);
        let sub = if recorded {
            submission(&a(), 1, &c1)
        } else {
            submission(&a(), 2, &c2)
        };
        for seed_n in 0..8 {
            world.store.hold_read(&a(), 1);
            let (handle, driver) = world.start(&[a()]);
            let client = stop_during_the_held_read(handle, world.store.clone(), sub.clone());
            let (end, seen) = run_beside(seed_n, driver, client);
            let context = format!("recorded {recorded}, seed {seed_n}");
            assert_eq!(seen, (Answer::Stopped, false), "{context}");
            assert_eq!(end, RunEnd::Stopped, "{context}");
            assert_eq!(committed(&world.log, &a()), records, "{context}");
            assert_eq!(marker_says(&world.log), Some(RunMarker::Clean), "{context}");
        }

        let puts = world.puts(&a(), 1).len();
        restart_and_land(&world, sub);
        assert_eq!(world.puts(&a(), 1).len(), puts, "nothing sent for seq 1");
        assert_eq!(world.puts(&a(), 2).len(), usize::from(!recorded));
        if recorded {
            assert_eq!(committed(&world.log, &a()), records, "no new record");
        }
        assert_eq!(world.log.violations(), []);
    }
}

/// Checks that complete when the stop arrives are decided: the read is
/// released and the stop asked for in one poll of the client, so the
/// worker's next poll finds both.
#[test]
fn checks_that_complete_with_the_stop_are_decided() {
    for seed_n in 0..8 {
        let c1 = good_root(&a(), 1, None, 1);
        let c2 = good_root(&a(), 2, Some(GrainId::of(&c1)), 2);
        let world = World::with_empty_logs(&[a()], Faults::none());
        world.plant(&a(), 1, &c1);
        world.store.hold_read(&a(), 1);
        let (handle, driver) = world.start(&[a()]);
        let store = world.store.clone();
        let sub = submission(&a(), 2, &c2);
        let (end, answer) = run_beside(seed_n, driver, async move {
            let mut submitting = pin!(handle.submit(sub));
            let mut stopping = pin!(async {
                while !store.hold_reached() {
                    yield_once().await;
                }
                store.release();
                handle.stop().await
            });
            match race(submitting.as_mut(), stopping.as_mut()).await {
                Raced::First(answer) => answer,
                Raced::Second(_) => submitting.await,
            }
        });
        assert_eq!(end, RunEnd::Stopped, "seed {seed_n}");
        assert!(
            matches!(answer, Answer::Accepted { .. }),
            "seed {seed_n}: {answer:?}"
        );
        let d = decision_of(1, 2, &c2);
        assert_eq!(
            committed(&world.log, &a()),
            [d.clone(), attestation(&d)],
            "seed {seed_n}"
        );
        assert_eq!(world.log.violations(), [], "seed {seed_n}");
    }
}

/// A stop during the decision's append lets the append finish, and the
/// submitter may be gone by then: the decision is in the log, the marker
/// is clean, and the next start publishes the candidate once.
#[test]
fn a_stop_during_the_decision_append_keeps_the_decision() {
    let mut mid_append = 0;
    for seed_n in 0..24 {
        let c1 = good_root(&a(), 1, None, 1);
        let world = World::with_empty_logs(&[a()], Faults::none());
        let (handle, driver) = world.start(&[a()]);
        let sub = submission(&a(), 1, &c1);
        let again = sub.clone();
        let before = world.log.steps();
        let probe = Arc::clone(&world.log);
        let delay = seed_n % 3;
        let (end, at) = run_beside(seed_n, driver, async move {
            {
                let mut submitting = pin!(handle.submit(sub));
                let mut begun = pin!(async {
                    while probe.steps() == before {
                        yield_once().await;
                    }
                    for _ in 0..delay {
                        yield_once().await;
                    }
                });
                // Leaving this block drops the submitter's reply.
                let _ = race(submitting.as_mut(), begun.as_mut()).await;
            }
            let at = probe.steps();
            handle.stop().await;
            at
        });
        // The append is the first log call and takes four steps.
        if at < before + 4 {
            mid_append += 1;
        }
        assert_eq!(end, RunEnd::Stopped, "seed {seed_n}");
        assert_eq!(
            committed(&world.log, &a()).first(),
            Some(&decision_of(1, 1, &c1)),
            "seed {seed_n}"
        );
        assert_eq!(marker_says(&world.log), Some(RunMarker::Clean));

        restart_and_land(&world, again);
        assert_eq!(world.log.violations(), [], "seed {seed_n}");
    }
    assert!(
        mid_append > 0,
        "no stop landed mid-append: the check is vacuous"
    );
}

/// A fence without a stop ends a submission that is still reading, at the
/// worker's next poll. The test polls by hand, because the fence does not
/// wake a waiting worker directly, and never releases the read.
#[test]
fn a_fence_alone_ends_a_submission_that_is_still_reading() {
    let c1 = good_root(&a(), 1, None, 1);
    let c2 = good_root(&a(), 2, Some(GrainId::of(&c1)), 2);
    let world = World::with_empty_logs(&[a()], Faults::none());
    world.plant(&a(), 1, &c1);
    world.store.hold_read(&a(), 1);
    let (handle, driver) = world.start(&[a()]);
    let shared = Arc::clone(&driver.shared);
    let fence = Fence {
        call: LogCall::Append,
        volume: Some(b()),
        cause: FenceCause::Dropped,
    };
    let mut cx = Context::from_waker(Waker::noop());
    let mut run = pin!(driver.run());
    let mut submitting = pin!(handle.submit(submission(&a(), 2, &c2)));
    for _ in 0..64 {
        assert!(submitting.as_mut().poll(&mut cx).is_pending());
        assert!(run.as_mut().poll(&mut cx).is_pending());
    }
    assert!(world.store.hold_reached(), "premise: the check reads");

    let gate = LogGate::default();
    let mut fencing = pin!(gate.fence(&shared.fence, fence));
    assert!(fencing.as_mut().poll(&mut cx).is_ready());
    let _ = run.as_mut().poll(&mut cx);
    assert_eq!(
        submitting.as_mut().poll(&mut cx),
        Poll::Ready(Answer::Fenced)
    );
    assert_eq!(committed(&world.log, &a()), []);
}

/// A fence set while a submission reads wins over a later stop: the
/// answer is `Fenced`, no clean marker is written, and a start in the
/// same boot refuses.
#[test]
fn a_fenced_engine_stopped_during_a_read_leaves_no_clean_marker() {
    let c1 = good_root(&a(), 1, None, 1);
    let c2 = good_root(&a(), 2, Some(GrainId::of(&c1)), 2);
    let world = World::with_empty_logs(&[a()], Faults::none());
    world.plant(&a(), 1, &c1);
    world.store.hold_read(&a(), 1);
    let (handle, driver) = world.start(&[a()]);
    let shared = Arc::clone(&driver.shared);
    let fence = Fence {
        call: LogCall::Append,
        volume: Some(b()),
        cause: FenceCause::Dropped,
    };
    let set = fence.clone();
    let store = world.store.clone();
    let sub = submission(&a(), 2, &c2);
    let (end, seen) = run_beside(0, driver, async move {
        let held = store.clone();
        let mut stopped = pin!(stop_during_the_held_read(handle, store, sub));
        let mut fencing = pin!(async {
            while !held.hold_reached() {
                yield_once().await;
            }
            LogGate::default().fence(&shared.fence, set).await
        });
        match race(fencing.as_mut(), stopped.as_mut()).await {
            Raced::First(_) => stopped.await,
            Raced::Second(seen) => seen,
        }
    });
    assert_eq!(seen, (Answer::Fenced, false));
    assert_eq!(end, RunEnd::Fenced(fence));
    assert_eq!(committed(&world.log, &a()), []);
    assert_eq!(marker_says(&world.log), Some(RunMarker::Running(boot(1))));
    assert_eq!(
        start_on(&world.log, boot(1), &[a()]).unwrap_err(),
        StartRefused::RunningInThisBoot
    );
}
