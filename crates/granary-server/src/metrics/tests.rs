// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use crate::measurement::report_timing;
use granary_net::metrics_listener::Failure;
use granary_sim::secure_random::SeededSecureRandom;
use std::sync::Arc;

const SHIELD: MetricsMode = MetricsMode::Shield {
    ceiling: 3,
    retain: 2,
    delivery_pin: 1,
};

/// Installs a thread-local tracing filter for a metrics test until the guard drops.
pub(crate) fn set_log_filter(level: &str) -> tracing::subscriber::DefaultGuard {
    use tracing_subscriber::prelude::*;
    let subscriber = tracing_subscriber::registry().with(tracing_subscriber::EnvFilter::new(level));
    tracing::subscriber::set_default(subscriber)
}

/// Creates a fresh recorder with a deterministic incarnation.
pub(crate) fn new_metrics(mode: MetricsMode) -> ServerMetrics {
    ServerMetrics::new(mode, &mut SeededSecureRandom::for_incarnation(543, 0)).unwrap()
}

/// Supplies idle readings from the external producers for recorder tests.
pub(crate) fn sources() -> MetricsSources<'static> {
    MetricsSources {
        request_bytes: Some(0),
        response_bytes_produced: Some(0),
        connections: 0,
        connection_limit: 0,
        shield: None,
        #[cfg(feature = "measure-bodies")]
        counted_body_bytes: None,
    }
}

/// Removes the source licence header from an exposition fixture.
fn golden(text: &str) -> &str {
    text.splitn(3, '\n').nth(2).unwrap()
}

/// Asserts exact Prometheus text and unique sample identities.
#[track_caller]
fn assert_golden(text: &str, fragments: &[&str], count: usize) {
    use std::collections::BTreeSet;

    let samples = text.lines().filter(|line| !line.starts_with('#'));
    let mut identities = BTreeSet::new();
    for line in samples {
        let (identity, _) = line.rsplit_once(' ').unwrap();
        assert!(identities.insert(identity), "duplicate sample {identity}");
    }
    assert_eq!(identities.len(), count);
    assert_eq!(text, fragments.concat());
}

/// Checks the fixed catalogue and rejects authority-only observations in other modes.
#[test]
fn metrics_plain_series_census() {
    // Common: schema, incarnation, overflow, listener, scrapes, HTTP classes,
    // histogram (13 finite + Inf + sum + count), bytes, store, limits, connections.
    let common = 1 + 4 + 6 + 1 + 4 + 16 * 5 + 16 * (13 + 1 + 2) + 2 + 10 * 5 + 8 + 2 + 3;
    let authority_count = common + 1 + 10 + 5 + 2;
    let shield_unsampled = common + 1 + 3;
    let shield_count = shield_unsampled + 13 + 6;
    assert_eq!((common, authority_count, shield_count), (417, 435, 440));

    let common_text = golden(include_str!("tests/common.prom"));
    let common_tail = golden(include_str!("tests/common-tail.prom"));
    let authority_limits = golden(include_str!("tests/authority-limits.prom"));
    let authority_text = golden(include_str!("tests/authority.prom"));
    let shield_text = golden(include_str!("tests/shield.prom"));
    let shield_sample = golden(include_str!("tests/shield-sample.prom"));

    for (mode, count, fragments) in [
        (
            MetricsMode::Standalone,
            common,
            vec![common_text, common_tail],
        ),
        (
            MetricsMode::Authority,
            authority_count,
            vec![common_text, authority_limits, common_tail, authority_text],
        ),
        (
            SHIELD,
            shield_unsampled,
            vec![common_text, common_tail, shield_text],
        ),
    ] {
        let mut metrics = new_metrics(mode);
        if mode != MetricsMode::Authority {
            metrics.record_limit_refusal(Limit::PrincipalInFlight);
            assert_eq!(
                metrics.limits[Limit::PrincipalInFlight as usize].load(Relaxed),
                0
            );
            metrics.record_publication_submission(Some(&Answer::NoLog));
        }
        metrics.incarnation = [0x0001_0203, 0x0405_0607, 0x0809_0a0b, 0x0c0d_0e0f];
        let output = metrics.snapshot(sources()).render_prometheus().unwrap();
        assert_golden(&output, &fragments, count);
    }

    let mut metrics = new_metrics(SHIELD);
    metrics.incarnation = [0x0001_0203, 0x0405_0607, 0x0809_0a0b, 0x0c0d_0e0f];
    let mut shield = ShieldMetrics::default();
    shield.record(&ShieldStats::default());
    let output = metrics
        .snapshot(MetricsSources {
            shield: Some(&shield),
            ..sources()
        })
        .render_prometheus()
        .unwrap();
    assert_golden(
        &output,
        &[common_text, common_tail, shield_text, shield_sample],
        shield_count,
    );
}

#[test]
fn metrics_incarnation_preserves_the_complete_draw() {
    let mut random = SeededSecureRandom::for_incarnation(543, 0);
    let mut bytes = [0; 16];
    random.fill(&mut bytes).unwrap();
    let [a, b, c, d] = new_metrics(MetricsMode::Standalone).incarnation;
    let incarnation =
        (u128::from(a) << 96) | (u128::from(b) << 64) | (u128::from(c) << 32) | u128::from(d);
    assert_eq!(incarnation.to_be_bytes(), bytes);
}

/// Exercises the exposition bounds using the widest valid values.
#[test]
fn metrics_maximum_values_fit_exposition_bounds() {
    let largest = INVALID - 1;
    let shield = ShieldMetrics {
        sample: Some(ShieldSample {
            counters: [largest; 13],
            gauges: [u64::MAX; 6],
        }),
    };
    for (mode, expected, max_bytes) in [
        (MetricsMode::Standalone, 417, 41_689),
        (MetricsMode::Authority, 435, 43_509),
        (
            MetricsMode::Shield {
                ceiling: u64::MAX,
                retain: u64::MAX,
                delivery_pin: u64::MAX,
            },
            440,
            45_985,
        ),
    ] {
        let mut metrics = new_metrics(mode);
        metrics.incarnation = [u32::MAX; 4];
        for counter in metrics
            .requests
            .iter()
            .flatten()
            .chain(metrics.storage.iter().flatten())
            .chain(&metrics.limits)
            .chain(&metrics.connection_ends)
            .chain(&metrics.scrapes)
        {
            counter.store(largest, Relaxed);
        }
        if let Some(publication) = &metrics.publication {
            for counter in publication.submissions.iter().chain(&publication.decisions) {
                counter.store(largest, Relaxed);
            }
        }
        for histogram in &metrics.duration {
            // This puts the largest valid cumulative count on every bucket line.
            histogram.buckets[0].store(largest, Relaxed);
            histogram.sum_us.store(largest, Relaxed);
        }
        let output = metrics
            .snapshot(MetricsSources {
                request_bytes: Some(largest),
                response_bytes_produced: Some(largest),
                connections: u64::MAX,
                connection_limit: u64::MAX,
                shield: Some(&shield),
                #[cfg(feature = "measure-bodies")]
                counted_body_bytes: Some((u64::MAX, u64::MAX)),
            })
            .render_prometheus()
            .unwrap();
        let mut sample_count = 0;
        let mut metadata_count = 0;
        #[cfg(feature = "measure-bodies")]
        for kind in ["upload", "answer"] {
            let sample = format!("granary_server_counted_{kind}_bytes {}", u64::MAX);
            assert!(
                output.lines().any(|line| line == sample),
                "missing {sample}"
            );
        }
        for line in output.lines() {
            if line.starts_with('#') {
                metadata_count += 1;
                assert!(line.len() < 160, "{line}");
            } else {
                sample_count += 1;
                assert!(line.len() < 128, "{line}");
            }
        }
        let measuring = usize::from(cfg!(feature = "measure-bodies"));
        let body_series = 2 * measuring;
        assert_eq!(sample_count, expected + body_series);
        assert!(METRICS_MAX_SERIES - sample_count >= 72 - body_series);
        assert!(metadata_count <= 2 * (33 + body_series));
        assert_eq!(output.len(), max_bytes + 390 * measuring);
        assert!(output.len() < 65_536 && output.ends_with('\n'));
    }
}

/// The documented families and histogram bounds match the live catalogue.
#[test]
fn metrics_guide_matches_catalogue() {
    use std::collections::{BTreeMap, BTreeSet};

    let mut shield = ShieldMetrics::default();
    shield.record(&ShieldStats::default());
    let mut expected = BTreeMap::<_, (&str, BTreeSet<&str>, &str)>::new();
    let mut outputs = Vec::new();
    for mode in [MetricsMode::Authority, SHIELD] {
        outputs.push(
            new_metrics(mode)
                .snapshot(MetricsSources {
                    shield: (mode == SHIELD).then_some(&shield),
                    ..sources()
                })
                .render_prometheus()
                .unwrap(),
        );
    }
    for line in outputs.iter().flat_map(|text| text.lines()) {
        if let Some(type_line) = line.strip_prefix("# TYPE granary_server_") {
            let (name, kind) = type_line.split_once(' ').unwrap();
            expected.entry(name).or_default().0 = kind;
        } else if let Some(help_line) = line.strip_prefix("# HELP granary_server_") {
            let (name, help) = help_line.split_once(' ').unwrap();
            expected.entry(name).or_default().2 = help;
        } else if let Some(sample) = line.strip_prefix("granary_server_")
            && let Some((name, fields)) = sample.split_once('{')
        {
            let name = ["_bucket", "_sum", "_count"]
                .iter()
                .find_map(|suffix| name.strip_suffix(suffix))
                .unwrap_or(name);
            let (fields, _) = fields.split_once('}').unwrap();
            expected.entry(name).or_default().1.extend(
                fields
                    .split(',')
                    .map(|field| field.split_once('=').unwrap().0),
            );
        }
    }

    let doc = include_str!("../../../../docs/operating-the-server.md");
    let bounds = outputs[0]
        .lines()
        .filter_map(|line| line.strip_prefix("granary_server_request_duration_seconds_bucket{"))
        .filter_map(|line| line.split_once("le=\""))
        .map(|(_, bound)| bound.split_once('"').unwrap().0)
        .filter(|&bound| bound != "+Inf")
        .collect::<BTreeSet<_>>();
    let documented: BTreeSet<_> = doc
        .split_once("finite bounds of ")
        .unwrap()
        .1
        .split_once(" seconds.")
        .unwrap()
        .0
        .split([',', ' ', '\n'])
        .filter(|word| !word.is_empty() && *word != "and")
        .collect();
    assert_eq!(documented, bounds);
    let mut actual = BTreeMap::new();
    for line in doc
        .lines()
        .filter_map(|line| line.strip_prefix("| `granary_server_"))
    {
        let mut cells = line.split('|').map(str::trim);
        let name = cells.next().unwrap().trim_end_matches('`');
        let kind = cells.next().unwrap();
        let unit = cells.next().unwrap();
        let labels = cells.next().unwrap();
        let help = cells.next().unwrap();
        let labels = labels
            .split(',')
            .map(|label| label.trim().trim_matches('`'))
            .filter(|label| *label != "—")
            .collect();
        let expected_unit = if name.contains("_bytes") {
            "bytes"
        } else if name.ends_with("_seconds") {
            "seconds"
        } else if name == "metrics_incarnation" {
            "32-bit word"
        } else if name.starts_with("metrics_") && kind == "gauge" {
            "unitless"
        } else {
            "count"
        };
        assert_eq!(unit, expected_unit, "{name}");
        assert!(
            actual.insert(name, (kind, labels, help)).is_none(),
            "{name}"
        );
    }
    assert_eq!(actual, expected);
}

#[test]
fn metrics_duration_has_inclusive_nanosecond_boundaries() {
    // Independent integer endpoints in nanoseconds.
    for (index, bound) in [
        1_000_000,
        5_000_000,
        10_000_000,
        25_000_000,
        50_000_000,
        100_000_000,
        250_000_000,
        500_000_000,
        1_000_000_000,
        5_000_000_000,
        10_000_000_000,
        30_000_000_000,
        60_000_000_000,
    ]
    .into_iter()
    .enumerate()
    {
        let histogram = Histogram::default();
        for value in [bound - 1, bound, bound + 1] {
            histogram.record(Duration::from_nanos(value));
        }
        let mut expected = [0; 14];
        expected[index] = 2;
        expected[index + 1] = 1;
        let snapshot = histogram.snapshot();
        assert_eq!(snapshot.buckets, expected);
        assert_eq!(snapshot.sum_us, 3 * bound / 1_000 - 1);
    }
}

/// Checks sticky invalidity and omission of affected samples.
/// Omits exactly the invalid series, including after a producer recovers.
#[tokio::test]
async fn metrics_exhaustion_is_sticky_and_omits_only_affected_samples() {
    use granary_core::binstore::BinStore as _;
    use granary_store::shield::{ShieldConfig, ShieldMode};
    let metrics = new_metrics(SHIELD);
    let requests = &metrics.requests[OperationKind::GetRoot as usize][RequestResult::Ok as usize];
    requests.store(INVALID - 1, Relaxed);
    add(requests, 1);
    add(requests, 1);
    assert_eq!(requests.load(Relaxed), INVALID);
    let histogram = &metrics.duration[OperationKind::GetRoot as usize];
    histogram.buckets[0].store(INVALID - 1, Relaxed);
    // The total can be invalid even when every individual bucket is valid.
    histogram.buckets[1].store(1, Relaxed);
    let exhausted_sum = &metrics.duration[OperationKind::GetMeta as usize];
    exhausted_sum.sum_us.store(INVALID - 1, Relaxed);
    exhausted_sum.record(Duration::from_micros(1));
    let oversized_duration = &metrics.duration[OperationKind::PutRoot as usize];
    oversized_duration.record(Duration::MAX);
    assert_eq!(oversized_duration.sum_us.load(Relaxed), INVALID);
    assert_eq!(
        oversized_duration.buckets[BUCKET_COUNT - 1].load(Relaxed),
        1
    );

    let mut before_wrap = [0; 13];
    before_wrap[0] = 1;
    let mut shield = ShieldMetrics {
        sample: Some(ShieldSample {
            counters: before_wrap,
            gauges: [1; 6],
        }),
    };
    // A wrapping producer regressing at a scrape also becomes sticky invalid.
    shield.record(&ShieldStats::default());
    let store = ShieldedStore::new(
        granary_store::backend::GranaryStore::new(Arc::new(object_store::memory::InMemory::new())),
        ShieldConfig {
            mode: ShieldMode::Collapse,
            max_extent: 1,
            max_fills: 1,
            max_waiters_per_fill: 1,
            retain_max_bytes: 0,
            retain_max_entries: 0,
        },
    );
    for _ in 0..2 {
        assert!(store.get_bin_range(&[0; 32], 0, 1).await.is_err());
    }
    let recovered = store.stats();
    assert_eq!(recovered.requests(), 2);
    shield.record(&recovered);
    metrics.duration[OperationKind::GetBinRange as usize].record(Duration::from_millis(1));

    let text = metrics
        .snapshot(MetricsSources {
            request_bytes: None,
            response_bytes_produced: Some(53),
            shield: Some(&shield),
            ..sources()
        })
        .render_prometheus()
        .unwrap();
    for group in ["requests", "request_duration", "transport", "shield"] {
        assert!(text.contains(&format!(
            "granary_server_metrics_overflow{{group=\"{group}\"}} 1\n"
        )));
    }
    assert!(!text.contains("granary_server_requests_total{operation=\"get_root\",result=\"ok\"}"));
    assert!(
        text.contains(
            "granary_server_requests_total{operation=\"get_root\",result=\"failed\"} 0\n"
        )
    );
    assert!(!text.lines().any(|line| {
        line.starts_with("granary_server_request_duration_seconds_")
            && ["get_root", "get_meta", "put_root"]
                .iter()
                .any(|operation| line.contains(operation))
    }));
    assert_eq!(
        sample(
            &text,
            "request_duration_seconds_count{operation=\"get_bin_range\"}"
        ),
        1
    );
    assert!(!text.contains("granary_server_transport_body_bytes_total{direction=\"up\"}"));
    assert!(text.contains("granary_server_transport_body_bytes_total{direction=\"down\"} 53\n"));
    assert!(!text.contains("\ngranary_server_shield_requests_total "));
    assert!(text.contains("granary_server_shield_origin_reads_total 2\n"));
    assert!(text.contains("granary_server_shield_active_fills 0\n"));
}

/// Checks the overflow predicates separately when two sources share a group.
#[test]
fn metrics_reports_overflow_for_each_source() {
    let metrics = new_metrics(MetricsMode::Authority);
    let publication = metrics.publication.as_ref().unwrap();
    let storage =
        &metrics.storage[StorageOperation::GetBinRange as usize][StorageResult::Ok as usize];
    let limit = &metrics.limits[Limit::PrincipalInFlight as usize];
    let connection_end = &metrics.connection_ends[ConnectionLimit::TlsHandshake as usize];
    let scrape = &metrics.scrapes[Scrape::Ok as usize];
    let submission = &publication.submissions[SubmissionResult::Landed as usize];
    let decision = &publication.decisions[DecisionResult::Landed as usize];

    let groups = ["storage", "limits", "scrapes", "publication", "transport"];
    for (counter, expected) in [
        (storage, [1, 0, 0, 0, 0]),
        (limit, [0, 1, 0, 0, 0]),
        (connection_end, [0, 1, 0, 0, 0]),
        (scrape, [0, 0, 1, 0, 0]),
        (submission, [0, 0, 0, 1, 0]),
        (decision, [0, 0, 0, 1, 0]),
    ] {
        counter.store(INVALID, Relaxed);
        let text = metrics.snapshot(sources()).render_prometheus().unwrap();
        let overflow =
            groups.map(|group| sample(&text, &format!("metrics_overflow{{group=\"{group}\"}}")));
        assert_eq!(overflow, expected, "{groups:?}");
        counter.store(0, Relaxed);
    }
    for response_bytes_produced in [None, Some(INVALID)] {
        let text = metrics
            .snapshot(MetricsSources {
                request_bytes: Some(37),
                response_bytes_produced,
                ..sources()
            })
            .render_prometheus()
            .unwrap();
        assert_eq!(
            groups.map(|group| sample(&text, &format!("metrics_overflow{{group=\"{group}\"}}"))),
            [0, 0, 0, 0, 1],
        );
        assert_eq!(
            sample(&text, "transport_body_bytes_total{direction=\"up\"}"),
            37
        );
        assert!(!text.contains("granary_server_transport_body_bytes_total{direction=\"down\"}"));
    }
    let text = metrics
        .snapshot(MetricsSources {
            request_bytes: Some(INVALID),
            response_bytes_produced: Some(53),
            ..sources()
        })
        .render_prometheus()
        .unwrap();
    assert_eq!(
        groups.map(|group| sample(&text, &format!("metrics_overflow{{group=\"{group}\"}}"))),
        [0, 0, 0, 0, 1],
    );
    assert_eq!(
        sample(&text, "transport_body_bytes_total{direction=\"down\"}"),
        53
    );
    assert!(!text.contains("granary_server_transport_body_bytes_total{direction=\"up\"}"));
}

/// Checks common limits and connection gauges outside authority mode.
#[test]
fn metrics_renders_common_limits_and_connection_gauges() {
    for mode in [MetricsMode::Standalone, SHIELD] {
        let metrics = new_metrics(mode);
        // An inactive cell must not affect either the exposition or its overflow flag.
        metrics.limits[Limit::PrincipalInFlight as usize].store(INVALID, Relaxed);
        for (index, &limit) in Limit::ALL.iter().take(Limit::COMMON_COUNT).enumerate() {
            for _ in 0..=index {
                metrics.record_limit_refusal(limit);
            }
        }
        let text = metrics
            .snapshot(MetricsSources {
                connections: 3,
                connection_limit: 17,
                ..sources()
            })
            .render_prometheus()
            .unwrap();
        for (index, limit) in Limit::ALL.iter().take(Limit::COMMON_COUNT).enumerate() {
            let series = format!("limit_refusals_total{{limit=\"{}\"}}", limit.as_str());
            assert_eq!(
                sample(&text, &series),
                (index + 1) as u64,
                "{mode:?}, {series}"
            );
        }
        assert_eq!(sample(&text, "connections"), 3);
        assert_eq!(sample(&text, "connection_limit"), 17);
        assert_eq!(sample(&text, "metrics_overflow{group=\"limits\"}"), 0);
        assert!(!text.contains("limit_refusals_total{limit=\"principal_in_flight\"}"));
    }
}

/// Checks real guard completion against cumulative buckets and a fixed-point sum.
#[test]
fn metrics_renders_elapsed_request_durations() {
    let metrics = new_metrics(MetricsMode::Standalone);
    let base = monotonic_now();
    let after_two_ms = base + Duration::from_millis(2);
    for (start, end) in [
        (after_two_ms, base),
        (base, after_two_ms),
        (base, base + Duration::from_micros(998_005)),
    ] {
        TEST_NOW.set(Some(start));
        let mut request = RequestObservation::start(Some(&metrics)).unwrap();
        request.set_operation(OperationKind::GetRoot);
        TEST_NOW.set(Some(end));
        request.finish(StatusCode::OK);
        TEST_NOW.set(None);
    }
    let text = metrics.snapshot(sources()).render_prometheus().unwrap();
    for (bound, count) in [
        ("0.001", 1),
        ("0.005", 2),
        ("0.5", 2),
        ("1", 3),
        ("+Inf", 3),
    ] {
        let series =
            format!("request_duration_seconds_bucket{{operation=\"get_root\",le=\"{bound}\"}}");
        assert_eq!(sample(&text, &series), count, "{series}");
    }
    assert!(text.lines().any(|line| {
        line == "granary_server_request_duration_seconds_sum{operation=\"get_root\"} 1.000005"
    }));
    assert_eq!(
        sample(
            &text,
            "request_duration_seconds_count{operation=\"get_root\"}"
        ),
        3
    );
}

/// Checks an intermediate snapshot and exact totals from concurrent writers.
#[test]
fn metrics_concurrent_recording_copies_matching_count_and_infinite_bucket() {
    const THREADS: usize = 4;
    const REQUESTS: usize = 2_000;
    let metrics = new_metrics(MetricsMode::Standalone);
    let barrier = std::sync::Barrier::new(THREADS + 1);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                barrier.wait();
                for index in 0..REQUESTS {
                    let mut request = RequestObservation::start(Some(&metrics)).unwrap();
                    request.set_operation(OperationKind::GetBinRange);
                    request.finish(StatusCode::PARTIAL_CONTENT);
                    metrics.record_storage_call(StorageOperation::GetBinRange, StorageResult::Ok);
                    if index == 0 {
                        barrier.wait();
                        barrier.wait();
                    }
                }
            });
        }
        barrier.wait();
        barrier.wait();
        let middle = metrics.snapshot(sources());
        barrier.wait();
        assert_eq!(
            sample(
                &middle.render_prometheus().unwrap(),
                "request_duration_seconds_count{operation=\"get_bin_range\"}"
            ),
            THREADS as u64
        );
        for _ in 0..16 {
            let text = metrics.snapshot(sources()).render_prometheus().unwrap();
            assert_eq!(
                sample(
                    &text,
                    "request_duration_seconds_bucket{operation=\"get_bin_range\",le=\"+Inf\"}"
                ),
                sample(
                    &text,
                    "request_duration_seconds_count{operation=\"get_bin_range\"}"
                ),
            );
        }
    });
    let text = metrics.snapshot(sources()).render_prometheus().unwrap();
    for series in [
        "requests_total{operation=\"get_bin_range\",result=\"ok\"}",
        "storage_calls_total{operation=\"get_bin_range\",result=\"ok\"}",
        "request_duration_seconds_count{operation=\"get_bin_range\"}",
        "request_duration_seconds_bucket{operation=\"get_bin_range\",le=\"+Inf\"}",
    ] {
        assert_eq!(sample(&text, series), (THREADS * REQUESTS) as u64);
    }
}

/// Reads the u64 value of one sample in test exposition, failing on absence.
#[track_caller]
pub(crate) fn sample(text: &str, series: &str) -> u64 {
    let prefix = format!("granary_server_{series} ");
    text.lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("missing {series}"))
        .parse()
        .unwrap()
}

/// Checks every storage cell against the expected nonzero counts.
#[track_caller]
pub(crate) fn assert_storage(
    metrics: &ServerMetrics,
    expected: &[(StorageOperation, StorageResult, u64)],
) {
    let text = metrics.snapshot(sources()).render_prometheus().unwrap();
    for &operation in StorageOperation::ALL {
        for &result in StorageResult::ALL {
            let want = expected
                .iter()
                .find(|&&(op, res, _)| (op, res) == (operation, result))
                .map_or(0, |&(_, _, count)| count);
            let series = format!(
                "storage_calls_total{{operation=\"{}\",result=\"{}\"}}",
                operation.as_str(),
                result.as_str(),
            );
            assert_eq!(sample(&text, &series), want, "{series}");
        }
    }
}

#[test]
fn metrics_records_terminal_http_results_and_cancellations() {
    let metrics = new_metrics(MetricsMode::Standalone);
    assert!(RequestObservation::start(None).is_none());
    drop(RequestObservation::start(Some(&metrics)));
    for status in [
        StatusCode::OK,
        StatusCode::NOT_MODIFIED,
        StatusCode::BAD_REQUEST,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::CONTINUE,
    ] {
        let mut request = RequestObservation::start(Some(&metrics)).unwrap();
        request.set_operation(OperationKind::GetRoot);
        request.set_operation(OperationKind::PutRoot);
        request.finish(status);
    }
    let mut cancelled = RequestObservation::start(Some(&metrics)).unwrap();
    cancelled.set_operation(OperationKind::GetRoot);
    drop(cancelled);
    let text = metrics.snapshot(sources()).render_prometheus().unwrap();
    for result in ["ok", "redirect", "refused", "failed", "cancelled"] {
        assert_eq!(
            sample(
                &text,
                &format!("requests_total{{operation=\"get_root\",result=\"{result}\"}}")
            ),
            1
        );
    }
    assert_eq!(
        sample(
            &text,
            "requests_total{operation=\"unknown\",result=\"cancelled\"}"
        ),
        1
    );
    assert_eq!(
        sample(
            &text,
            "request_duration_seconds_count{operation=\"get_root\"}"
        ),
        5
    );
    assert_eq!(
        sample(
            &text,
            "request_duration_seconds_count{operation=\"put_root\"}"
        ),
        0
    );
}

/// Checks listener transitions and typed observations from the authority mode.
#[test]
fn metrics_typed_sources_record_independent_observations() {
    let metrics = new_metrics(MetricsMode::Authority);
    metrics.record_listener_event(Event::Started);
    metrics.record_listener_event(Event::Scrape(ScrapeResult::Ok));
    metrics.record_listener_event(Event::Scrape(ScrapeResult::Refused));
    metrics.record_listener_event(Event::Scrape(ScrapeResult::Limited));
    metrics.record_listener_event(Event::Scrape(ScrapeResult::Failed));
    metrics.record_listener_event(Event::Scrape(ScrapeResult::Cancelled));
    metrics.record_limit_refusal(Limit::PrincipalInFlight);
    metrics.record_connection_limit_end(ConnectionLimit::TlsHandshake);
    let text = metrics.snapshot(sources()).render_prometheus().unwrap();
    for series in [
        "metrics_listener_up",
        "metrics_scrapes_total{result=\"ok\"}",
        "metrics_scrapes_total{result=\"refused\"}",
        "metrics_scrapes_total{result=\"limited\"}",
        "limit_refusals_total{limit=\"principal_in_flight\"}",
        "connection_limit_ends_total{limit=\"tls_handshake\"}",
    ] {
        assert_eq!(sample(&text, series), 1);
    }
    assert_eq!(sample(&text, "metrics_scrapes_total{result=\"failed\"}"), 2);
    metrics.record_listener_event(Event::Stopped);
    let text = metrics.snapshot(sources()).render_prometheus().unwrap();
    assert_eq!(sample(&text, "metrics_listener_up"), 0);
    metrics.record_listener_event(Event::Started);
    metrics.record_listener_event(Event::Failed(Failure::Internal));
    let text = metrics.snapshot(sources()).render_prometheus().unwrap();
    assert_eq!(sample(&text, "metrics_listener_up"), 0);
}

/// Compares request observation without I/O or scrapes, including test clock bookkeeping.
#[test]
#[ignore = "recorder timing, use the command in the server metrics README"]
fn metrics_recorder_cost() {
    use std::hint::black_box;

    const REQUESTS: usize = 250_000;
    const REPEATS: usize = 7;
    let metrics = new_metrics(MetricsMode::Standalone);

    let run = |recorder, workers| {
        let barrier = std::sync::Barrier::new(workers);
        let barrier = &barrier;
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(move || {
                        barrier.wait();
                        let start = monotonic_now();
                        for _ in 0..REQUESTS {
                            let mut request = RequestObservation::start(black_box(recorder));
                            let operation = black_box(OperationKind::GetRoot);
                            if let Some(request) = &mut request {
                                request.set_operation(operation);
                            }
                            let status = black_box(StatusCode::OK);
                            if let Some(request) = request {
                                request.finish(status);
                            }
                        }
                        start.elapsed()
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .max()
                .unwrap()
                .as_nanos()
                * 1_000
                / REQUESTS as u128
        })
    };

    for workers in [1, 4] {
        run(None, workers);
        run(Some(&metrics), workers);
        let mut off = [0; REPEATS];
        let mut on = [0; REPEATS];
        for (round, (off, on)) in off.iter_mut().zip(&mut on).enumerate() {
            if round % 2 == 0 {
                *off = run(None, workers);
                *on = run(Some(&metrics), workers);
            } else {
                *on = run(Some(&metrics), workers);
                *off = run(None, workers);
            }
        }
        let median_off = crate::quantile(&off, 50).unwrap();
        let median_on = crate::quantile(&on, 50).unwrap();
        report_timing(&format!(
            "{workers} workers, {REQUESTS} requests per worker, picoseconds per request per worker: off {off:?}, median {median_off}; on {on:?}, median {median_on}",
        ));
    }
    report_scrape_cost();
}

/// Measures copying and rendering separately from observation and TLS.
fn report_scrape_cost() {
    const SCRAPES: u128 = 128;
    let mut shield = ShieldMetrics::default();
    shield.record(&ShieldStats::default());
    for mode in [MetricsMode::Standalone, MetricsMode::Authority, SHIELD] {
        let recorder = new_metrics(mode);
        let scrape = || {
            recorder
                .snapshot(MetricsSources {
                    shield: (mode == SHIELD).then_some(&shield),
                    ..sources()
                })
                .render_prometheus()
                .unwrap()
        };
        std::hint::black_box(scrape());
        let samples = [(); 7].map(|()| {
            let start = monotonic_now();
            for _ in 0..SCRAPES {
                std::hint::black_box(scrape());
            }
            start.elapsed().as_nanos() / SCRAPES
        });
        report_timing(&format!(
            "{mode:?}: snapshot plus render, ns per scrape {samples:?}, median {}",
            crate::quantile(&samples, 50).unwrap()
        ));
    }
}

/// Checks every limit cell, including the zero cells for causes that lost precedence.
#[track_caller]
pub(crate) fn assert_limits(metrics: &ServerMetrics, expected: &[(Limit, u64)]) {
    for &limit in Limit::ALL {
        let count = expected
            .iter()
            .find(|(candidate, _)| *candidate == limit)
            .map_or(0, |(_, count)| *count);
        assert_eq!(
            metrics.limits[limit as usize].load(Relaxed),
            count,
            "{limit:?}"
        );
    }
}

/// Checks the recorder's occupancy and the mapping from data connection events.
#[test]
fn metrics_connection_events_sample_resident_tasks_and_ends() {
    use granary_net::accept::{ConnectionEvent::*, ConnectionObserver};
    let metrics = new_metrics(MetricsMode::Standalone);
    metrics.record_connection_event(Admitted);
    metrics.record_connection_event(Admitted);
    assert_eq!(metrics.connection_count(), 2);
    metrics.record_connection_event(TlsHandshakeTimeout);
    metrics.record_connection_event(Closed);
    assert_eq!(metrics.connection_count(), 1);
    for event in [HeaderOrPrefaceTimeout, LifetimeExpired, LifetimeExpired] {
        metrics.record_connection_event(event);
    }
    metrics.record_connection_event(Closed);
    metrics.record_connection_event(Closed);
    let text = metrics
        .snapshot(MetricsSources {
            connections: metrics.connection_count(),
            connection_limit: 2,
            ..sources()
        })
        .render_prometheus()
        .unwrap();
    assert_eq!(sample(&text, "connections"), 0);
    assert_eq!(sample(&text, "connection_limit"), 2);
    for (limit, count) in [
        ("tls_handshake", 1),
        ("header_or_preface", 1),
        ("lifetime", 2),
    ] {
        let cell = format!("connection_limit_ends_total{{limit=\"{limit}\"}}");
        assert_eq!(sample(&text, &cell), count);
    }
}
