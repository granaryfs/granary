// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A stop that arrives while a publication's content is checked.

use super::*;
use crate::authority::content::store::BinGate;
use crate::config::tests::both;
use crate::run_authority_host;
use crate::serve::EXIT_DRAINED;
use granary_net::accept::{SHUTDOWN_DEADLINE, ShutdownOutcome};
use std::pin::pin;
use tokio::sync::{Semaphore, oneshot};

/// Start again in the boot of the stopped run, and check that `candidate`
/// lands there as the volume's only version.
async fn restart_and_land(fx: &mut Fx, candidate: &[u8]) {
    assert_eq!(decisions(&fx.records().await), 0, "the check wrote nothing");
    let (handle, driver) = start(fx.parts(), boot(2), configs(&[a()])).await.unwrap();
    fx.handle = handle;
    let mut run = spawn_driver(driver);
    land(fx, false, 1, candidate).await;
    assert_eq!(decisions(&fx.records().await), 1);
    assert_eq!(fx.store.max_seq(a().as_str()).await.unwrap(), Some(1));
    fx.handle.stop().await;
    run.join_next().await.unwrap().unwrap();
}

/// The real host, signalled while a bin read that never returns holds a
/// check: it ends within its shutdown budget.
#[tokio::test]
async fn a_stop_during_a_content_read_leaves_a_clean_marker() {
    let backend = Arc::new(InMemory::new());
    let (mut fx, initial) = Fx::with_content(backend.clone(), ValidationLimits::default()).await;
    let mut run = spawn_driver(initial);
    fx.handle.stop().await;
    run.join_next().await.unwrap().unwrap();
    let mut objects = Objects::default();
    let tree = objects.tree(&[]);
    let candidate = prepare(&fx.store, &objects, tree).await;
    let gate = Arc::new(BinGate {
        digest: first_bin(&fx.store, &a(), &candidate).await,
        entered: Semaphore::new(0),
        release: Semaphore::new(0),
    });
    let mut parts = fx.parts();
    parts.admission = crate::Admission::memory(backend);
    parts.admission.bin_gate = Some(gate.clone());

    let (serving, handle) = oneshot::channel();
    let (signal, signalled) = oneshot::channel::<()>();
    let host = run_authority_host(
        boot(2),
        move |seat| async move {
            if let Some(driver) = seat.start(parts, configs(&[a()])).await {
                let _end = driver.run().await;
            }
        },
        move |handle, mut shutdown| {
            serving.send(handle).unwrap();
            Ok::<_, String>(async move {
                shutdown.wait_for(|asked| *asked).await.unwrap();
                Ok(ShutdownOutcome::Drained)
            })
        },
        async move { signalled.await.unwrap() },
        SHUTDOWN_DEADLINE,
        crate::unfence_step(&fx.state_dir, fx.config.accept_unsupported_filesystem),
    );
    let client = async {
        let handle = handle.await.unwrap();
        let signalling = async {
            gate.entered.acquire().await.unwrap().forget();
            signal.send(()).unwrap();
        };
        let submitting = handle.submit(gateway_submission(1, &candidate));
        both(submitting, signalling).await.0
    };
    let (exit, answer) = tokio::time::timeout(SHUTDOWN_DEADLINE, both(host, client))
        .await
        .expect("the stop ends the check");
    assert_eq!(exit.code, EXIT_DRAINED, "{exit:?}");
    assert_eq!(answer, Answer::Stopped);
    restart_and_land(&mut fx, &candidate).await;
}

/// A publication that waits for the only slot ends with the stop, while the
/// slot is still taken. The test holds the slot, not a worker that the stop
/// would end too.
#[tokio::test]
async fn a_stop_ends_a_publication_that_waits_for_a_slot() {
    let backend = Arc::new(InMemory::new());
    let (mut fx, initial) = Fx::with_content(backend.clone(), ValidationLimits::default()).await;
    let mut objects = Objects::default();
    let tree = objects.tree(&[]);
    let candidate = prepare(&fx.store, &objects, tree).await;
    let admission = crate::Admission::memory(backend).with_limits(ValidationLimits::default(), 1);
    let driver = restart(&mut fx, initial, admission, &[a()]).await;
    let running = driver.shared.admission.as_ref().unwrap().config.clone();
    let mut slot = running.preflight(Arc::new(FixedClock)).unwrap().unwrap();
    assert!(!running.acquire(&mut slot).await.unwrap(), "a free slot");
    let end = {
        let mut run = pin!(driver.run());
        let mut waiting = pin!(submit(&fx, 1, &candidate));
        // The in-memory store answers at once, so these polls take the
        // submission to its wait for the slot.
        for _ in 0..64 {
            std::future::poll_fn(|cx| {
                assert!(waiting.as_mut().poll(cx).is_pending());
                assert!(run.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            tokio::task::yield_now().await;
        }
        let ended = both(both(run, fx.handle.stop()), waiting);
        let ((end, _), answer) = tokio::time::timeout(Duration::from_secs(5), ended)
            .await
            .expect("the stop ends the wait");
        assert_eq!(answer, Answer::Stopped);
        end
    };
    assert_eq!(end, RunEnd::Stopped);
    drop(slot);
    restart_and_land(&mut fx, &candidate).await;
}
