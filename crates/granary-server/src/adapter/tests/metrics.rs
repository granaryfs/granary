// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Metrics for adapter requests and the observed origin store.

use super::*;
use crate::measurement::report_timing;
use crate::metrics::tests::{assert_limits, new_metrics, sample};
use crate::metrics::{Limit, MetricsMode, TEST_CLOCK_READS};
use granary_net::accept::{AcceptConfig, ConnectionEvent, ConnectionObserver};

/// Full budgets and moves that only fit after releasing the old buffer shed identically.
#[tokio::test(start_paused = true)]
async fn upload_growth_refusal_preserves_the_wire_result() {
    use super::upload_pace::Schedule;

    let granule = WRITE_BUDGET_GRANULE_BYTES;
    let frame = usize::try_from(granule).unwrap();
    let target = format!("/bin/{}", hex64(&[0xCC; DIGEST_LEN]));
    for limit in [0, granule, 2 * granule] {
        let metrics = Arc::new(new_metrics(MetricsMode::Standalone));
        let mut service =
            GrainService::new(Arc::new(StalledSeam::default()), "", TEST_WORKER_THREADS)
                .with_metrics(metrics.clone());
        service.write_budget = Arc::new(WriteBudget::new(limit));
        let frames = Schedule::new(vec![(0, frame), (0, 1)], true);
        let response = service
            .request_for_test(Request::put(&target).body(frames).unwrap())
            .await;
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{limit}"
        );
        assert_eq!(token(&response).as_deref(), Some("unavailable"));
        assert_limits(&metrics, &[(Limit::WriteBodyBudget, 1)]);
        assert_eq!(service.write_budget().in_flight(), 0);
    }
}

/// A declared bin cap costs nothing before the first frame, and a growing upload
/// returns its charge when dropped between frames.
#[tokio::test(start_paused = true)]
async fn upload_declared_length_and_cancellation() {
    use super::upload_pace::Schedule;

    let service = GrainService::new(Arc::new(StalledSeam::default()), "", TEST_WORKER_THREADS);
    let granule = WRITE_BUDGET_GRANULE_BYTES;
    let frame = usize::try_from(granule).unwrap();
    let target = format!("/bin/{}", hex64(&[0xCC; DIGEST_LEN]));
    for (frames, expected) in [
        (vec![], 0),
        (vec![(0, 1)], granule),
        // The second allocation is frame + 1 and the third doubles it.
        (vec![(0, 1), (0, frame), (0, frame)], 3 * granule),
    ] {
        {
            let request = Request::put(&target)
                .header(hyper::header::CONTENT_LENGTH, BIN_MAX_BYTES)
                .body(Schedule::new(frames, false))
                .unwrap();
            let mut response = pin!(service.request_for_test(request));
            assert!(
                timeout(Duration::from_millis(5), &mut response)
                    .await
                    .is_err()
            );
            assert_eq!(service.write_budget().in_flight(), expected);
        }
        assert_eq!(service.write_budget().in_flight(), 0);
    }
}

/// Exercises the origin wrapper with success, absence, conflict, failure, and drop.
#[tokio::test]
async fn storage_metrics_record_origin_calls() {
    use crate::metrics::tests::assert_storage;
    use crate::metrics::{ObservedStore, StorageOperation::*, StorageResult::*};
    for log in ["off", "info"] {
        let (_, _, subscriber) = capturing_under(log);
        let _default = tracing::subscriber::set_default(subscriber);
        let metrics = Arc::new(new_metrics(MetricsMode::Standalone));
        let store = ObservedStore::new(FakeSeam::default(), Some(metrics.clone()));
        let data = vec![1, 2, 3];
        let id = GrainId::of(&data);
        let v = "example";
        let unobserved = ObservedStore::new(FakeSeam::default(), None);
        let before = TEST_CLOCK_READS.get();
        assert!(unobserved.put_bin(id.digest(), data.clone()).await.unwrap());
        assert_eq!(
            unobserved.get_bin_range(id.digest(), 0, 3).await.unwrap(),
            data
        );
        assert_eq!(TEST_CLOCK_READS.get(), before);
        assert!(store.put_bin(id.digest(), data.clone()).await.unwrap());
        assert!(!store.put_bin(id.digest(), data.clone()).await.unwrap());
        assert_eq!(store.get_bin_range(id.digest(), 0, 3).await.unwrap(), data);
        let absent = GrainId::of(b"absent");
        assert!(matches!(
            store.get_bin_range(absent.digest(), 0, 3).await,
            Err(RootStoreError::NotFound)
        ));
        assert!(store.put_meta(v, &id, data.clone()).await.unwrap());
        assert_eq!(store.get_meta(v, &id).await.unwrap(), data);
        assert!(matches!(
            store.get_meta(v, &absent).await,
            Err(RootStoreError::NotFound)
        ));
        store.put_root(v, 1, data.clone()).await.unwrap();
        assert!(matches!(
            store.put_root(v, 1, data.clone()).await,
            Err(RootStoreError::AlreadyExists)
        ));
        assert_eq!(store.get_root(v, 1).await.unwrap(), Some(data));
        assert_eq!(store.get_root(v, 2).await.unwrap(), None);
        assert_eq!(store.max_seq(v).await.unwrap(), Some(1));
        assert_eq!(store.max_seq_above(v, 1).await.unwrap(), None);
        assert!(matches!(
            store.read_hint(v, None).await.unwrap(),
            HintRead::Missing
        ));
        store.write_hint(v, 1).await.unwrap();
        let HintRead::Current { seq: 1, token } = store.read_hint(v, None).await.unwrap() else {
            panic!("expected the written hint and its token");
        };
        assert!(matches!(
            store.read_hint(v, Some(&token)).await.unwrap(),
            HintRead::NotModified
        ));
        let error_text = "series-origin-error-543";
        let broken = ObservedStore::new(
            FakeSeam::with_root_read_error(RootStoreError::Backend(error_text.into())),
            Some(metrics.clone()),
        );
        assert!(matches!(
            broken.get_root(v, 1).await,
            Err(RootStoreError::Backend(_))
        ));
        let stalled = ObservedStore::new(StalledSeam::default(), Some(metrics.clone()));
        drop(stalled.get_root(v, 1));
        {
            let mut read = pin!(stalled.get_root(v, 1));
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert_storage(
            &metrics,
            &[
                (PutBin, Ok, 2),
                (GetBinRange, Ok, 1),
                (GetBinRange, Missing, 1),
                (PutMeta, Ok, 1),
                (GetMeta, Ok, 1),
                (GetMeta, Missing, 1),
                (PutRoot, Ok, 1),
                (PutRoot, Conflict, 1),
                (GetRoot, Ok, 1),
                (GetRoot, Missing, 1),
                (GetRoot, Error, 1),
                (MaxSeq, Ok, 1),
                (MaxSeq, Missing, 1),
                (ReadHint, Missing, 1),
                (ReadHint, Ok, 2),
                (WriteHint, Ok, 1),
                (GetRoot, Cancelled, 1),
            ],
        );
        let text = metrics
            .snapshot(crate::metrics::tests::sources())
            .render_prometheus()
            .unwrap();
        assert!(!text.contains(error_text));
    }
}

/// Polls a request through the first body poll and cancels it before it can answer.
async fn cancel_while_draining<R: RootStore + BinStore>(
    service: &GrainService<R>,
    request: hyper::http::request::Builder,
) {
    let body = HeldBody::default();
    let polled = Arc::clone(&body.polled);
    let req = request.body(body).unwrap();
    let mut future = pin!(service.request_for_test(req));
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        assert!(polled.load(Ordering::SeqCst));
        Poll::Ready(())
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn request_metrics_count_completion_and_cancellations() {
    const HINT: &str = "/volume/example/hint";
    for log in ["off", "info"] {
        let (capture, _, subscriber) = capturing_under(log);
        let _default = tracing::subscriber::set_default(subscriber);
        let metrics = Arc::new(new_metrics(MetricsMode::Standalone));
        let store = Arc::new(FakeSeam::default());
        store.write_hint("example", 1).await.unwrap();
        let mut service =
            GrainService::new(store, "", TEST_WORKER_THREADS).with_metrics(metrics.clone());
        service.max_extent = Some(1);
        let wire = service.wire_bytes();
        let config = AcceptConfig {
            max_connections: 17,
            ..AcceptConfig::default()
        };
        let get = service
            .clone()
            .request_for_test(Request::get(HINT).body(body(vec![0; 7])).unwrap())
            .await;
        assert_eq!(get.status(), 200);
        assert_eq!(body_of(get), b"00000000000000000001".as_slice());
        cancel_while_draining(&service, Request::get("/absent")).await;
        cancel_while_draining(&service, Request::get(HINT)).await;
        cancel_while_draining(
            &service,
            Request::get(format!("/bin/{}", hex64(&[0; DIGEST_LEN]))).header(RANGE, "bytes=0-7"),
        )
        .await;
        assert_limits(&metrics, &[]);

        let refused = service
            .request_for_test(Request::get("/absent").body(body(vec![0; 3])).unwrap())
            .await;
        assert_eq!(refused.status(), 404);
        let render = || {
            metrics
                .snapshot(wire.metrics_sources(&metrics, &config, None))
                .render_prometheus()
                .unwrap()
        };
        let text = render();
        let cells = [
            "requests_total{operation=\"read_hint\",result=\"ok\"}",
            "requests_total{operation=\"read_hint\",result=\"cancelled\"}",
            "requests_total{operation=\"unknown\",result=\"cancelled\"}",
            "requests_total{operation=\"unknown\",result=\"refused\"}",
        ];
        assert_eq!(
            cells.map(|cell| sample(&text, cell)),
            [1, 1, 2, 1],
            "{log}, {cells:?}"
        );
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with("granary_server_requests_total{"))
                .filter(|line| !line.ends_with(" 0"))
                .count(),
            cells.len(),
        );
        for (operation, count) in [("read_hint", 2), ("unknown", 3)] {
            let cell = format!("request_duration_seconds_count{{operation=\"{operation}\"}}");
            assert_eq!(sample(&text, &cell), count);
        }
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with("granary_server_request_duration_seconds_count{"))
                .filter(|line| !line.ends_with(" 0"))
                .count(),
            2,
        );
        assert_eq!(
            sample(&text, "transport_body_bytes_total{direction=\"up\"}"),
            10
        );
        assert_eq!(
            sample(&text, "transport_body_bytes_total{direction=\"down\"}"),
            20
        );
        assert_eq!(sample(&text, "connections"), 0);
        assert_eq!(sample(&text, "connection_limit"), 17);
        metrics.record_connection_event(ConnectionEvent::Admitted);
        assert_eq!(sample(&render(), "connections"), 1);
        metrics.record_connection_event(ConnectionEvent::Closed);
        assert_eq!(render(), text);
        assert_eq!(wire.totals().request_bytes, Some(10));
        assert_eq!(wire.totals().response_bytes_produced, 20);
        assert_eq!(
            capture.read().served.len(),
            if log == "info" { 2 } else { 0 }
        );
    }
}

#[tokio::test]
async fn request_metrics_off_reads_no_metrics_clock() {
    let store = Arc::new(FakeSeam::default());
    store.write_hint("example", 1).await.unwrap();
    let off = GrainService::new(store, "", TEST_WORKER_THREADS);
    let on = off
        .clone()
        .with_metrics(Arc::new(new_metrics(MetricsMode::Standalone)));
    for (uri, status) in [("/absent", 404), ("/volume/example/hint", 200)] {
        let request = || Request::get(uri).body(body(Vec::new())).unwrap();
        let before = TEST_CLOCK_READS.get();
        assert_eq!(off.request_for_test(request()).await.status(), status);
        assert_eq!(TEST_CLOCK_READS.get(), before);
        assert_eq!(on.request_for_test(request()).await.status(), status);
        assert_eq!(TEST_CLOCK_READS.get(), before + 2);
    }
}

#[tokio::test(start_paused = true)]
async fn request_metrics_common_limit_refusals() {
    for log in ["off", "info"] {
        let (_, _, subscriber) = capturing_under(log);
        let _default = tracing::subscriber::set_default(subscriber);
        let target = format!("/bin/{}", hex64(&[0xCC; DIGEST_LEN]));
        for (limit, wanted) in [
            (Limit::ExtentBytes, 400),
            (Limit::ReadResponseBudget, 503),
            (Limit::ReadPermit, 503),
            (Limit::VerifyPermit, 503),
        ] {
            let metrics = Arc::new(new_metrics(MetricsMode::Standalone));
            let mut service = GrainService::new(Arc::new(RoomySeam), "", TEST_WORKER_THREADS)
                .with_metrics(metrics.clone());
            service.permit_wait = Duration::from_millis(10);
            let response = match limit {
                Limit::ExtentBytes => {
                    service.max_extent = Some(1);
                    service
                        .request_for_test(range_request(&target, "bytes=0-7"))
                        .await
                }
                Limit::ReadResponseBudget => {
                    service.read_budget = Arc::new(ReadBudget::new(0));
                    service
                        .request_for_test(range_request(&target, "bytes=0-2000"))
                        .await
                }
                Limit::ReadPermit => {
                    let pool = service.read_permits_handle();
                    let _held = pool
                        .try_acquire_many(pool.available_permits().try_into().unwrap())
                        .unwrap();
                    service
                        .request_for_test(range_request(&target, "bytes=0-7"))
                        .await
                }
                Limit::VerifyPermit => {
                    let pool = service.verify_permits_handle();
                    let _held = pool
                        .try_acquire_many(pool.available_permits().try_into().unwrap())
                        .unwrap();
                    service
                        .request_for_test(Request::put(&target).body(body(vec![0])).unwrap())
                        .await
                }
                _ => unreachable!(),
            };
            assert_eq!(response.status(), wanted, "{log}, {limit:?}");
            assert_limits(&metrics, &[(limit, 1)]);
        }
    }
}

/// Stops requests parked on a permit before the permit timer can expire.
#[tokio::test(start_paused = true)]
async fn request_metrics_permit_drain_has_no_limit_refusal() {
    let target = format!("/bin/{}", hex64(&[0xCC; DIGEST_LEN]));
    for reading in [true, false] {
        let metrics = Arc::new(new_metrics(MetricsMode::Standalone));
        let service = GrainService::new(Arc::new(RoomySeam), "", TEST_WORKER_THREADS)
            .with_metrics(metrics.clone());
        let (pool, req) = if reading {
            (
                service.read_permits_handle(),
                range_request(&target, "bytes=0-7"),
            )
        } else {
            (
                service.verify_permits_handle(),
                Request::put(&target).body(body(vec![0])).unwrap(),
            )
        };
        let _held = pool
            .try_acquire_many(pool.available_permits().try_into().unwrap())
            .unwrap();
        let mut response = pin!(service.request_for_test(req));
        assert!(
            response
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        service.draining().begin();
        assert_eq!(response.await.status(), 503);
        assert_limits(&metrics, &[]);
    }
}

#[tokio::test]
#[ignore = "adapter timing, use the command in the server metrics README"]
#[expect(
    clippy::disallowed_methods,
    reason = "this benchmark measures elapsed wall time"
)]
async fn metrics_adapter_cost() {
    const REQUESTS: u128 = 250_000;
    let store = Arc::new(FakeSeam::default());
    store.write_hint("example", 1).await.unwrap();
    let off = GrainService::new(store, "", TEST_WORKER_THREADS);
    let on = off
        .clone()
        .with_metrics(Arc::new(new_metrics(MetricsMode::Standalone)));
    let request = || {
        Request::get("/volume/example/hint")
            .body(body(Vec::new()))
            .unwrap()
    };
    let run = async |service: &GrainService<FakeSeam>, count| {
        let start = std::time::Instant::now();
        for _ in 0..count {
            let response = service
                .request_for_test(std::hint::black_box(request()))
                .await;
            assert_eq!(response.status(), 200);
            std::hint::black_box(body_of(response));
        }
        start.elapsed().as_nanos() * 1_000 / count
    };
    let (mut off_times, mut on_times) = ([0; 7], [0; 7]);
    for service in [&off, &on] {
        run(service, 1_000).await;
    }
    for (round, (off_time, on_time)) in off_times.iter_mut().zip(&mut on_times).enumerate() {
        if round % 2 == 0 {
            *off_time = run(&off, REQUESTS).await;
            *on_time = run(&on, REQUESTS).await;
        } else {
            *on_time = run(&on, REQUESTS).await;
            *off_time = run(&off, REQUESTS).await;
        }
    }
    for (mode, samples) in [("off", off_times), ("on", on_times)] {
        report_timing(&format!(
            "{mode} {samples:?}, median {} ps per request",
            crate::quantile(&samples, 50).unwrap()
        ));
    }
}

/// Native range budget refusals report the same limit with or without the shield.
/// The budget must be empty while the service and any shield are still alive.
#[tokio::test]
async fn native_range_reservation_refusals_use_the_response_budget_metric() {
    const PIECE: usize = 256 * 1024;
    use crate::metrics::{StorageOperation, StorageResult, tests::assert_storage};

    for (shielded, capacity) in [(false, 0), (true, 0), (true, PIECE + 32 * 1024)] {
        let metrics = Arc::new(new_metrics(MetricsMode::Standalone));
        let store = crate::metrics::ObservedStore::new(
            granary_store::backend::GranaryStore::new(object_store::memory::InMemory::new()),
            Some(metrics.clone()),
        );
        let target = plant_bin(&store, vec![7; 2 * PIECE]).await;
        let range = format!("bytes=0-{}", 2 * PIECE - 1);
        let request = range_request(&target, &range);
        let budget = Arc::new(ReadBudget::new(capacity as u64));
        let mut shielded_service;
        let mut direct_service;
        let (response, live_budget, shield) = if shielded {
            let shield = Arc::new(ShieldedStore::new(
                store,
                ShieldConfig {
                    mode: ShieldMode::Retain,
                    max_extent: u32::try_from(PIECE).unwrap(),
                    max_fills: 1,
                    max_waiters_per_fill: 1,
                    retain_max_bytes: PIECE as u64,
                    retain_max_entries: 1,
                },
            ));
            shielded_service = GrainService::new(shield.clone(), "", TEST_WORKER_THREADS)
                .with_bin_range_pieces()
                .with_metrics(metrics.clone());
            shielded_service.read_budget = budget;
            (
                shielded_service.request_for_test(request).await,
                shielded_service.read_budget(),
                Some(shield),
            )
        } else {
            direct_service = GrainService::new(Arc::new(store), "", TEST_WORKER_THREADS)
                .with_bin_range_pieces()
                .with_metrics(metrics.clone());
            direct_service.read_budget = budget;
            (
                direct_service.request_for_test(request).await,
                direct_service.read_budget(),
                None,
            )
        };
        assert_eq!(
            response.status(),
            503,
            "shielded={shielded}, capacity={capacity}"
        );
        assert_eq!(token(&response).as_deref(), Some("unavailable"));
        assert!(response.headers().get(CONTENT_RANGE).is_none());
        assert!(body_of(response).is_empty());
        assert_eq!(
            live_budget.in_flight(),
            0,
            "shielded={shielded}, capacity={capacity}"
        );
        assert_limits(&metrics, &[(Limit::ReadResponseBudget, 1)]);
        assert_storage(
            &metrics,
            &[
                (StorageOperation::PutBin, StorageResult::Ok, 1),
                (StorageOperation::GetBinRange, StorageResult::Cancelled, 1),
            ],
        );
        if let Some(shield) = shield {
            assert_eq!(shield.stats().native_bytes(), 0);
        }
    }
}
