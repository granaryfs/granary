// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::sync::HeadAdopter;

/// Closes through the engine, including its notice handoff.
fn close(fixture: &BoundMount) {
    fixture
        .runtime
        .block_on(fixture.engine.close(crate::sync::refused("TestClose")))
        .unwrap();
}

/// An install can finish on the only blocking worker while a notice is held.
#[test]
fn revocation_leaves_the_only_blocking_worker_for_install() {
    let fixture = BoundMount::with_runtime(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap(),
    );
    fixture.gate.close_inodes.lock().unwrap().push_back(vec![4]);
    let hold = &fixture.gate.send_hold;
    hold.arm();
    std::thread::scope(|threads| {
        let _release = ReleaseOnDrop(hold);
        let fixture = &fixture;
        threads.spawn(move || close(fixture));
        assert!(hold.entered(), "the first notice did not start");

        // Simulate a taken slot on the second close's first install attempt.
        fixture
            .gate
            .forced
            .lock()
            .unwrap()
            .push_back(Forced::Busy(SlotBusy::Taken));
        threads.spawn(move || close(fixture));
        assert!(
            eventually(|| fixture.gate.attempts.load(Ordering::SeqCst) == 2),
            "the second close could not reach the adapter while the notice was held"
        );
        let returned = fixture.gate.waker.lock().unwrap().clone().unwrap();
        returned();
        assert!(
            eventually(|| fixture.gate.finished.load(Ordering::SeqCst) == 2),
            "the second install did not finish while the notice was held"
        );
    });
}

/// Later closes share a pending invalidation for the same inode and cannot
/// overtake the close whose notifier is held.
#[test]
fn revocation_orders_closes_and_coalesces_pending_inodes() {
    let fixture = BoundMount::new();
    fixture
        .gate
        .close_inodes
        .lock()
        .unwrap()
        .extend([vec![4, 5, 6], vec![4, 5, 6], vec![6, 7]]);
    let hold = &fixture.gate.send_hold;
    hold.arm();
    let _release = ReleaseOnDrop(hold);
    close(&fixture);
    assert!(hold.entered());
    close(&fixture);
    close(&fixture);
    hold.release();
    assert!(eventually(|| fixture
        .gate
        .notices
        .lock()
        .unwrap()
        .contains(&7)));
    assert_eq!(*fixture.gate.notices.lock().unwrap(), [4, 5, 6, 4, 7]);
}

/// A failure on the middle inode leaves the last inode eligible to send.
#[test]
fn revocation_continues_after_a_failed_inode() {
    let fixture = BoundMount::new();
    fixture
        .gate
        .close_inodes
        .lock()
        .unwrap()
        .push_back(vec![4, 5, 6]);
    fixture.gate.failed_inodes.lock().unwrap().push(5);
    close(&fixture);
    assert!(
        eventually(|| fixture.gate.notices.lock().unwrap().contains(&6)),
        "a failure on inode 5 skipped inode 6"
    );
    assert_eq!(*fixture.gate.notices.lock().unwrap(), [4, 5, 6]);
}

/// A panic is reported as a failed notice and the same worker drains the next one.
#[test]
fn revocation_continues_after_a_panicking_notice() {
    let fixture = BoundMount::new();
    fixture
        .gate
        .close_inodes
        .lock()
        .unwrap()
        .push_back(vec![4, 5]);
    *fixture.gate.panicking_inode.lock().unwrap() = Some(4);
    let events = Events::default();
    {
        let _subscriber = events.guard();
        close(&fixture);
    }
    assert!(
        eventually(|| fixture.gate.notices.lock().unwrap().contains(&5)),
        "a panic on inode 4 skipped inode 5"
    );
    let failures = events.lines_of("op.failed");
    assert_eq!(
        failures
            .iter()
            .filter(|line| line.contains(r#""kind":"view""#) && line.contains(r#""class":"io""#))
            .count(),
        1,
        "{failures:?}"
    );
}

/// The worker reports once per close under that close's operation. A pending
/// inode shared with a second close belongs to the first, whose only failure it is.
/// A third close without a failure reports nothing.
#[test]
fn revocation_failure_keeps_the_operation_context() {
    let fixture = BoundMount::new();
    fixture
        .gate
        .close_inodes
        .lock()
        .unwrap()
        .extend([vec![4, 5], vec![5, 6, 7], vec![8, 9]]);
    fixture.gate.failed_inodes.lock().unwrap().extend([5, 6, 7]);
    let hold = &fixture.gate.send_hold;
    hold.arm();
    let _release = ReleaseOnDrop(hold);
    let events = Events::default();
    let first = crate::CorrelationId::draw(&mut Entropy(96)).unwrap();
    let second = crate::CorrelationId::draw(&mut Entropy(97)).unwrap();
    let third = crate::CorrelationId::draw(&mut Entropy(98)).unwrap();
    assert_ne!(first, second);
    {
        let _subscriber = events.guard();
        crate::operation_span(crate::OperationKind::View, &first).in_scope(|| close(&fixture));
        assert!(hold.entered());
        crate::operation_span(crate::OperationKind::View, &second).in_scope(|| close(&fixture));
        crate::operation_span(crate::OperationKind::View, &third).in_scope(|| close(&fixture));
    }
    hold.release();
    // The worker has already handled inode 8 when it starts inode 9.
    assert!(
        eventually(|| fixture.gate.notices.lock().unwrap().contains(&9)),
        "the notice worker did not reach inode 9"
    );
    assert_eq!(*fixture.gate.notices.lock().unwrap(), [4, 5, 6, 7, 8, 9]);
    let failures: Vec<_> = events
        .lines_of("op.failed")
        .into_iter()
        .filter(|line| line.contains(r#""kind":"view""#) && line.contains(r#""class":"io""#))
        .collect();
    assert_eq!(failures.len(), 2, "{failures:?}");
    for (failure, id) in failures.iter().zip([first, second]) {
        assert!(failure.contains(&format!(r#""op":"{id}""#)), "{failures:?}");
    }
    let writer = Arc::downgrade(&events.0);
    drop(events);
    assert!(
        eventually(|| writer.upgrade().is_none()),
        "a drained queue retained the subscriber"
    );
}

/// Production binding hands off the real view handle's notifier, so the
/// projected handle inside the engine hook cannot retain it after teardown.
#[test]
fn revocation_binding_releases_the_view_handle_notifier_when_the_mount_ends() {
    use granary_fuse::MountBackend as _;
    for abandon in [false, true] {
        let (fixture, binding) = BoundMount::unbound(multi_thread());
        let mut handle = fixture.view_handle();
        handle.set_notifier(fixture.gate.clone());
        binding.bind(handle, |mount| mount).unwrap();
        assert!(
            Arc::strong_count(&fixture.gate) > 1,
            "binding discarded the notifier"
        );
        fixture
            .with_mount(|mount| {
                if abandon {
                    mount.abandon();
                } else {
                    let _ = mount.shutdown();
                }
            })
            .unwrap();
        assert_eq!(
            Arc::strong_count(&fixture.gate),
            1,
            "the bound hook retained the notifier"
        );
    }
}

/// Shutdown and abandonment discard queued notices before the held send returns.
#[test]
fn revocation_discards_unsent_notices_when_the_mount_ends() {
    use granary_fuse::MountBackend as _;
    for abandon in [false, true] {
        let fixture = BoundMount::new();
        fixture
            .gate
            .close_inodes
            .lock()
            .unwrap()
            .extend([vec![4, 5], vec![4, 5]]);
        let hold = &fixture.gate.send_hold;
        hold.arm();
        let retained = std::thread::scope(|threads| {
            let _release = ReleaseOnDrop(hold);
            close(&fixture);
            assert!(hold.entered());
            let pending = Events::default();
            let writer = Arc::downgrade(&pending.0);
            {
                let _subscriber = pending.guard();
                close(&fixture);
            }
            drop(pending);
            assert!(
                writer.upgrade().is_some(),
                "the queued inode must retain its context"
            );
            let (ended, end) = std::sync::mpsc::channel();
            let fixture = &fixture;
            threads.spawn(move || {
                fixture
                    .with_mount(|mount| {
                        if abandon {
                            mount.abandon();
                        } else {
                            let _ = mount.shutdown();
                        }
                    })
                    .unwrap();
                ended.send(()).unwrap();
            });
            end.recv_timeout(BOUND)
                .expect("mount teardown waited for the held notice");
            assert!(
                writer.upgrade().is_none(),
                "teardown retained a waiting inode"
            );
            Arc::strong_count(&fixture.gate)
        });
        assert_eq!(
            retained, 3,
            "only the fixture, engine hook and held send retain the gate"
        );
        assert!(eventually(|| Arc::strong_count(&fixture.gate) == 2));
        assert_eq!(*fixture.gate.notices.lock().unwrap(), [4]);
    }
}
