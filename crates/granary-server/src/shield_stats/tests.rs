// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::BTreeMap;
use std::pin::{Pin, pin};
use std::sync::Mutex;
use std::task::Poll;

use granary_core::rootstore::RootStoreError;
use granary_core::{
    binstore::BinStore as _,
    hash::{DIGEST_LEN, GrainId},
};
use granary_server::config::shield::ShieldOrigin;
use granary_server::metrics::{
    MetricsMode, MetricsSources, ObservedStore, ServerMetrics, ShieldMetrics,
};
use granary_sim::secure_random::SeededSecureRandom;
use granary_store::crypto::TrustedKeys;
use granary_store::shield::{DeliveryPin, ShieldConfig, ShieldMode, ShieldStats};
use object_store::limit::LimitStore;
use object_store::memory::InMemory;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt as _};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};

use super::*;
use crate::scratch::scratch;
use crate::shield_test_release as release;

type Counters = BTreeMap<String, u64>;
type Samples = Arc<Mutex<Vec<(Level, Counters)>>>;

struct Reports(Samples);

#[derive(Default)]
struct NumericFields(Counters);

impl Visit for NumericFields {
    fn record_debug(&mut self, _field: &Field, _value: &dyn std::fmt::Debug) {}

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value);
    }
}

impl<S: Subscriber> Layer<S> for Reports {
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        if event.metadata().target() == "granary_server::shield_stats" {
            let mut fields = NumericFields::default();
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), fields.0));
        }
    }
}

fn config(mode: ShieldMode) -> ShieldConfig {
    ShieldConfig {
        mode,
        max_extent: 1024,
        max_fills: 1,
        max_waiters_per_fill: 1,
        retain_max_bytes: 0,
        retain_max_entries: 0,
    }
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::disallowed_methods,
    reason = "the paused runtime drives the report interval"
)]
async fn shield_stats_reports_every_ten_seconds_and_skips_missed_ticks() {
    let store = Arc::new(ShieldedStore::new(
        ShieldOrigin::new(Arc::new(InMemory::new())),
        config(ShieldMode::PassThrough),
    ));
    assert!(store.metrics_stats().is_none());
    let reports = Samples::default();
    let subscriber = tracing_subscriber::registry().with(Reports(reports.clone()));
    let _default = tracing::subscriber::set_default(subscriber);
    let count = || reports.lock().unwrap().len();
    until_shutdown(
        async {
            tokio::time::sleep(Duration::from_millis(9_999)).await;
            assert_eq!(count(), 0);
            tokio::time::sleep(Duration::from_millis(2)).await;
            assert_eq!(count(), 1);

            // Pass the ticks at 20, 30 and 40 seconds without polling the reporter.
            tokio::time::advance(Duration::from_secs(35)).await;
            tokio::time::sleep(Duration::from_millis(2)).await;
            assert_eq!(count(), 2);
            tokio::time::sleep(Duration::from_millis(4_996)).await;
            assert_eq!(count(), 2);
            tokio::time::sleep(Duration::from_millis(2)).await;
            assert_eq!(count(), 3);
        },
        store,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn shield_stats_reports_completed_collapse_at_info() -> Result<(), Box<dyn std::error::Error>>
{
    let origin = Arc::new(LimitStore::new(InMemory::new(), 1));
    let store = Arc::new(ShieldedStore::new(
        ShieldOrigin::new(origin.clone()),
        config(ShieldMode::Collapse),
    ));
    let data = b"frame";
    let id = GrainId::of(data);
    store.put_bin(id.digest(), data.to_vec()).await?;
    let gate = Path::from("held-read");
    origin.put(&gate, data.as_slice().into()).await?;
    // The unconsumed response holds the sole origin permit while the two reads overlap.
    let held = origin.get(&gate).await?;
    let mut leader = pin!(store.get_bin_range(id.digest(), 0, 5));
    let mut follower = pin!(store.get_bin_range(id.digest(), 0, 5));
    park([leader.as_mut(), follower.as_mut()]).await;
    assert_eq!(store.stats().active_waiters(), 1);
    drop(held);
    assert_eq!(leader.await?, data);
    assert_eq!(follower.await?, data);

    assert_info_report(store.clone(), &[("collapsed", 1)]).await;
    Ok(())
}

/// Supplies zero data-source values for a shield-only sample.
fn sources(shield: &ShieldMetrics) -> MetricsSources<'_> {
    MetricsSources {
        request_bytes: Some(0),
        response_bytes_produced: Some(0),
        connections: 0,
        connection_limit: 0,
        shield: Some(shield),
        #[cfg(feature = "measure-bodies")]
        counted_body_bytes: None,
    }
}

/// Samples live occupancy through a fill, a dropped follower, and an eviction.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one shield and recorder track occupancy through the whole fill and eviction sequence"
)]
async fn shield_metrics_sample_miss_join_hit_and_direct_read()
-> Result<(), Box<dyn std::error::Error>> {
    for log in ["off", "info"] {
        let subscriber =
            tracing_subscriber::registry().with(tracing_subscriber::EnvFilter::new(log));
        let _default = tracing::subscriber::set_default(subscriber);
        let metrics = Arc::new(ServerMetrics::new(
            MetricsMode::Shield {
                ceiling: 7,
                retain: 7,
                delivery_pin: 0,
            },
            &mut SeededSecureRandom::for_incarnation(543, 0),
        )?);
        let origin = Arc::new(LimitStore::new(InMemory::new(), 1));
        let observed = ObservedStore::new(ShieldOrigin::new(origin.clone()), Some(metrics.clone()));
        let store = ShieldedStore::builder(
            observed,
            ShieldConfig {
                max_extent: 5,
                retain_max_bytes: 7,
                retain_max_entries: 1,
                ..config(ShieldMode::Retain)
            },
        )
        .memory_ceiling(7)
        .metrics(true)
        .build();
        let data = b"frame-data";
        let id = GrainId::of(data);
        store.put_bin(id.digest(), data.to_vec()).await?;
        let gate = Path::from("held-read");
        origin.put(&gate, b"gate".as_slice().into()).await?;
        let held = origin.get(&gate).await?;
        let mut leader = pin!(store.get_bin_range(id.digest(), 0, 5));
        let mut follower = pin!(store.get_bin_range(id.digest(), 0, 5));
        park([leader.as_mut(), follower.as_mut()]).await;

        let mut shield = ShieldMetrics::default();
        let mut check = |lines: &[&str]| {
            shield.sample(&store);
            let text = metrics
                .snapshot(sources(&shield))
                .render_prometheus()
                .unwrap();
            for &line in lines {
                assert!(
                    text.lines()
                        .any(|row| row.strip_prefix("granary_server_") == Some(line)),
                    "{line}"
                );
            }
        };
        check(&[
            "shield_requests_total 2",
            "shield_origin_reads_total 1",
            "shield_active_fills 1",
            "shield_active_waiters 1",
        ]);
        drop(held);
        assert_eq!(leader.await?, &data[..5]);
        assert_eq!(follower.await?, &data[..5]);
        assert_eq!(store.get_bin_range(id.digest(), 0, 5).await?, &data[..5]);
        assert_eq!(store.get_bin_range(id.digest(), 0, 10).await?, data);
        check(&[
            "shield_requests_total 4",
            "shield_origin_reads_total 2",
            "shield_hits_total 1",
            "shield_collapsed_total 1",
            "shield_active_fills 0",
            "shield_active_waiters 0",
            "shield_resident_entries 1",
            "shield_resident_bytes 5",
            "storage_calls_total{operation=\"get_bin_range\",result=\"ok\"} 2",
        ]);

        // The new reservation evicts the five-byte entry before the origin can answer.
        let held = origin.get(&gate).await?;
        let mut leader = pin!(store.get_bin_range(id.digest(), 5, 3));
        let mut follower = Box::pin(store.get_bin_range(id.digest(), 5, 3));
        park([leader.as_mut(), follower.as_mut()]).await;
        check(&[
            "shield_evictions_total 1",
            "shield_active_fills 1",
            "shield_active_waiters 1",
            "shield_resident_entries 0",
            "shield_resident_bytes 0",
        ]);
        drop(follower);
        check(&[
            "shield_collapsed_total 1",
            "shield_active_fills 1",
            "shield_active_waiters 0",
            "shield_resident_entries 0",
            "shield_resident_bytes 0",
        ]);
        drop(held);
        assert_eq!(leader.await?, &data[5..8]);
        check(&[
            "shield_active_fills 0",
            "shield_active_waiters 0",
            "shield_resident_entries 1",
            "shield_resident_bytes 3",
        ]);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::disallowed_methods,
    reason = "a test process owns its release fixture directory"
)]
async fn shield_stats_reports_fill_rejection_eviction_and_budget_bypass_at_info()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("granary-shield-stats-{}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let origin = Arc::new(InMemory::new());
    let seeded = release::seed(origin.clone(), &dir).await;
    std::fs::remove_dir_all(dir)?;
    let (root, manifest) = seeded?;
    let manifest = release::frame(&origin, manifest).await?;
    let frame = release::frame(&origin, GrainId::of(release::CONTENT)).await?;
    let keys = TrustedKeys::new([*release::signer().public_key()])?;
    let build = |ceiling| {
        ShieldedStore::builder(
            ShieldOrigin::new(origin.clone()),
            ShieldConfig {
                retain_max_bytes: 1024,
                retain_max_entries: 1,
                ..config(ShieldMode::Retain)
            },
        )
        .memory_ceiling(ceiling)
        .build_verified_pinned(release::VOLUME, 1, &keys, root, 100, 0)
    };
    let store = Arc::new(build(4096).await?);

    // Keep the frame's length while invalidating its contents after verification.
    let original = origin.get(&frame.location).await?.bytes().await?;
    origin
        .put(&frame.location, vec![0; original.len()].into())
        .await?;
    let len = usize::try_from(frame.len)?;
    assert_eq!(
        store
            .get_bin_range(frame.bin.digest(), frame.offset, frame.len)
            .await?,
        vec![0; len]
    );
    origin.put(&frame.location, original.into()).await?;
    // The second verified extent displaces the first from the one-entry cache.
    for selected in [&frame, &manifest] {
        assert_eq!(
            store
                .get_bin_range(selected.bin.digest(), selected.offset, selected.len)
                .await?,
            selected.bytes
        );
    }
    assert_info_report(
        store,
        &[
            ("fills", 3),
            ("verified_fills", 2),
            ("rejected_fills", 1),
            ("evictions", 1),
            ("bypass_budget_full", 0),
            ("native_bytes", u64::from(frame.len)),
        ],
    )
    .await;

    // The encoded frame fits by itself, but a fill also needs decode scratch.
    let store = Arc::new(build(u64::from(frame.len)).await?);
    for _ in 0..2 {
        assert_eq!(
            store
                .get_bin_range(frame.bin.digest(), frame.offset, frame.len)
                .await?,
            frame.bytes
        );
    }
    assert_info_report(
        store,
        &[
            ("fills", 0),
            ("verified_fills", 0),
            ("rejected_fills", 0),
            ("evictions", 0),
            ("bypass_budget_full", 2),
            ("native_bytes", 2 * u64::from(frame.len)),
        ],
    )
    .await;
    Ok(())
}

// Prometheus series suffixes paired with their source stats fields.
const SHIELD_METRIC_FIELDS: [(&str, &str); 19] = [
    ("requests_total", "requests"),
    ("origin_reads_total", "origin_reads"),
    ("hits_total", "hits"),
    ("collapsed_total", "collapsed"),
    ("fills_total", "fills"),
    ("evictions_total", "evictions"),
    (
        "delivery_cap_fallback_copies_total",
        "delivery_cap_fallback_copies",
    ),
    (
        "fill_verifications_total{result=\"verified\"}",
        "verified_fills",
    ),
    (
        "fill_verifications_total{result=\"rejected\"}",
        "rejected_fills",
    ),
    (
        "budget_bypasses_total{reason=\"fill_reservation\"}",
        "fill_reservation_denied",
    ),
    (
        "budget_bypasses_total{reason=\"decode_scratch\"}",
        "decode_scratch_denied",
    ),
    ("copied_out_bytes_total", "copied_out_bytes"),
    ("native_bytes_total", "native_bytes"),
    ("active_fills", "active_fills"),
    ("active_waiters", "active_waiters"),
    ("resident_entries", "resident_entries"),
    ("resident_bytes", "resident_bytes"),
    ("charged_bytes", "charged_bytes"),
    ("delivery_pinned_bytes", "delivery_pinned_bytes"),
];

// Tracing also carries the policy counters, aggregate budget bypasses and high-water marks.
const SHIELD_LOG_ONLY_FIELDS: [&str; 7] = [
    "bypass_budget_full",
    "fill_limit_bypasses",
    "no_proof_bypasses",
    "peak_charged_bytes",
    "peak_delivery_pinned_bytes",
    "release_removals",
    "waiter_limit_bypasses",
];

/// Checks both exporters against snapshots that distinguish fixed-shield counters.
#[tokio::test(start_paused = true)]
async fn shield_stats_reports_every_field_as_sampled() -> Result<(), Box<dyn std::error::Error>> {
    let mut reports = Vec::new();
    let (delivery, origin, pin, unread) = delivery_scenario().await?;
    // Report while a fill and its two waiters are registered and the pin is held.
    let held = origin.get(&Path::from("held-read")).await?;
    let mut leader = pin!(delivery.get_bin_range(&unread, 0, 20));
    let mut follower = pin!(delivery.get_bin_range(&unread, 0, 20));
    let mut second_follower = pin!(delivery.get_bin_range(&unread, 0, 20));
    let mut waiter_bypass = pin!(delivery.get_bin_range(&unread, 0, 20));
    let mut first_fill_bypass = pin!(delivery.get_bin_range(&unread, 0, 19));
    let mut second_fill_bypass = pin!(delivery.get_bin_range(&unread, 0, 18));
    park([leader.as_mut(), follower.as_mut(), second_follower.as_mut()]).await;
    let stats = delivery.stats();
    assert_eq!((stats.active_fills(), stats.active_waiters()), (1, 2));
    reports.push(assert_report_matches_stats(&delivery).await);

    park([
        waiter_bypass.as_mut(),
        first_fill_bypass.as_mut(),
        second_fill_bypass.as_mut(),
    ])
    .await;
    let limits = assert_report_matches_stats(&delivery).await;
    assert_eq!(limits.1["waiter_limit_bypasses"], 1);
    assert_eq!(limits.1["fill_limit_bypasses"], 2);
    reports.push(limits);

    // Releasing the pin separates the current pinned bytes from their peak.
    drop(pin);
    let stats = delivery.stats();
    assert_eq!(
        (
            stats.delivery_pinned_bytes(),
            stats.peak_delivery_pinned_bytes()
        ),
        (0, 100)
    );
    reports.push(assert_report_matches_stats(&delivery).await);

    // Completing the reads clears both gauges and moves the totals on.
    drop(held);
    leader.await?;
    follower.await?;
    second_follower.await?;
    waiter_bypass.await?;
    first_fill_bypass.await?;
    second_fill_bypass.await?;
    reports.push(assert_report_matches_stats(&delivery).await);

    let dir = scratch("shield-stats-fields");
    let origin = Arc::new(InMemory::new());
    let seeded = release::seed(origin.clone(), dir.path()).await?;
    let verification = verification_scenario(origin, seeded).await?;
    let verification = assert_report_matches_stats(&verification).await;
    assert_eq!(verification.1["no_proof_bypasses"], 5);

    let metrics = ServerMetrics::new(
        MetricsMode::Shield {
            ceiling: 250,
            retain: 1024,
            delivery_pin: 100,
        },
        &mut SeededSecureRandom::for_incarnation(543, 0),
    )?;
    for series in [reports.as_slice(), std::slice::from_ref(&verification)] {
        let mut shield = ShieldMetrics::default();
        for (stats, report) in series {
            shield.record(stats);
            let text = metrics.snapshot(sources(&shield)).render_prometheus()?;
            for (series, field) in SHIELD_METRIC_FIELDS {
                let expected = format!("granary_server_shield_{series} {}", report[field]);
                assert!(
                    text.lines().any(|line| line == expected),
                    "missing {expected}"
                );
            }
        }
    }
    reports.push(verification);
    // The server builds fixed shields, so release_removals can only be zero.
    // Every other field moves, and each pair differs in at least one sample.
    let fields: Vec<_> = stats_fields(&ShieldStats::default()).into_keys().collect();
    assert_eq!(
        SHIELD_METRIC_FIELDS
            .into_iter()
            .map(|(_, field)| field)
            .chain(SHIELD_LOG_ONLY_FIELDS)
            .collect::<std::collections::BTreeSet<_>>(),
        fields.iter().map(String::as_str).collect(),
    );
    for (index, field) in fields.iter().enumerate() {
        assert_eq!(
            reports.iter().any(|(_, report)| report[field] > 0),
            field != "release_removals",
            "unexpected movement for {field}"
        );
        for other in fields.iter().skip(index + 1) {
            assert!(
                reports
                    .iter()
                    .any(|(_, report)| report[field] != report[other]),
                "{field} and {other} are equal in every report"
            );
        }
    }
    Ok(())
}

type Delivered = (
    Arc<ShieldedStore<ShieldOrigin>>,
    Arc<dyn ObjectStore>,
    DeliveryPin,
    [u8; DIGEST_LEN],
);

/// Exercises delivery and budget accounting and returns a pin and an unread bin.
async fn delivery_scenario() -> Result<Delivered, Box<dyn std::error::Error>> {
    let memory: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let origin: Arc<dyn ObjectStore> = Arc::new(LimitStore::new(memory, 1));
    let store = Arc::new(
        ShieldedStore::builder(
            ShieldOrigin::new(origin.clone()),
            ShieldConfig {
                max_waiters_per_fill: 2,
                retain_max_bytes: 1024,
                retain_max_entries: 1,
                ..config(ShieldMode::Retain)
            },
        )
        .memory_ceiling(250)
        .delivery_pin_cap(100)
        .build(),
    );
    let mut bins = Vec::new();
    for (byte, len) in [(1, 100), (2, 100), (3, 200), (4, 20), (5, 20)] {
        let data = vec![byte; len];
        let digest = *GrainId::of(&data).digest();
        store.put_bin(&digest, data.clone()).await?;
        bins.push((digest, data));
    }
    let [pinned, copied, refused, collapsed, parked] = bins.as_slice() else {
        unreachable!("five bins were planted");
    };
    let gate = Path::from("held-read");
    origin.put(&gate, b"gate".as_slice().into()).await?;

    // The first fill takes the whole pin cap, so the second allocation's
    // deliveries fall back to copies, once as a fill and once as a hit.
    let pin = store
        .get_bin_range_body(&pinned.0, 0, 100)
        .await?
        .try_into_pin()
        .map_err(|_| "the first fill was not pinned")?;
    for _ in 0..2 {
        let body = store.get_bin_range_body(&copied.0, 0, 100).await?;
        assert_eq!(body.as_ref(), copied.1.as_slice());
    }
    // The pinned 100 bytes stay, so 200 more cannot fit under 250 even if
    // the retained 100 were evicted.
    for _ in 0..3 {
        assert_eq!(store.get_bin_range(&refused.0, 0, 200).await?, refused.1);
    }

    // The unconsumed response holds the sole origin permit while the reads overlap.
    let held = origin.get(&gate).await?;
    let (leader, follower) = {
        let mut leader = pin!(store.get_bin_range(&collapsed.0, 0, 20));
        let mut follower = pin!(store.get_bin_range(&collapsed.0, 0, 20));
        park([leader.as_mut(), follower.as_mut()]).await;
        drop(held);
        (leader.await?, follower.await?)
    };
    assert_eq!(
        (leader, follower),
        (collapsed.1.clone(), collapsed.1.clone())
    );

    Ok((store, origin, pin, parked.0))
}

/// Poll each read once, in order, and require it to be pending.
async fn park<F: Future, const N: usize>(mut reads: [Pin<&mut F>; N]) {
    std::future::poll_fn(|cx| {
        for read in &mut reads {
            assert!(read.as_mut().poll(cx).is_pending());
        }
        Poll::Ready(())
    })
    .await;
}

/// Rejects a damaged fill three times, admits two verified fills so the
/// second's reservation leaves no room for the first's decode scratch, then
/// verifies the first alone and reads an unproved range.
async fn verification_scenario(
    origin: Arc<InMemory>,
    (root, manifest): (GrainId, GrainId),
) -> Result<Arc<ShieldedStore<ShieldOrigin>>, Box<dyn std::error::Error>> {
    let manifest = release::frame(&origin, manifest).await?;
    let content = release::frame(&origin, GrainId::of(release::CONTENT)).await?;
    let keys = TrustedKeys::new([*release::signer().public_key()])?;
    let limited: Arc<dyn ObjectStore> = Arc::new(LimitStore::new(
        Arc::clone(&origin) as Arc<dyn ObjectStore>,
        1,
    ));
    let build = |ceiling| {
        ShieldedStore::builder(
            ShieldOrigin::new(limited.clone()),
            ShieldConfig {
                max_fills: 2,
                retain_max_bytes: 1024,
                retain_max_entries: 2,
                ..config(ShieldMode::Retain)
            },
        )
        .memory_ceiling(ceiling)
        .build_verified_pinned(release::VOLUME, 1, &keys, root, 100, 0)
    };
    // A verified fill charges its frame and decoded scratch at once.
    let probe = build(1 << 20).await?;
    assert_eq!(read(&probe, &manifest).await?, manifest.bytes);
    let manifest_peak = probe.stats().peak_charged_bytes();
    let content_peak = u64::from(content.len) + u64::try_from(release::CONTENT.len())?;
    assert!(
        u64::from(manifest.len) + content_peak <= manifest_peak,
        "the content fill must fit beside the manifest fill"
    );
    let store = Arc::new(build(manifest_peak).await?);

    // Damage the content, keeping its length, so that verification rejects it.
    let original = origin.get(&content.location).await?.bytes().await?;
    origin
        .put(&content.location, vec![0; original.len()].into())
        .await?;
    let len = usize::try_from(content.len)?;
    for _ in 0..3 {
        assert_eq!(read(&store, &content).await?, vec![0; len]);
    }
    origin.put(&content.location, original.into()).await?;

    let gate = Path::from("held-read");
    origin.put(&gate, b"gate".as_slice().into()).await?;
    let held = limited.get(&gate).await?;
    {
        let mut first = pin!(read(&store, &manifest));
        let mut second = pin!(read(&store, &content));
        park([first.as_mut(), second.as_mut()]).await;
        drop(held);
        assert_eq!(first.await?, manifest.bytes);
        assert_eq!(store.stats().decode_scratch_denied(), 1);
        assert_eq!(second.await?, content.bytes);
    }
    // Alone, the manifest fill has room for its scratch.
    assert_eq!(read(&store, &manifest).await?, manifest.bytes);
    let short = content.len.saturating_sub(1);
    for _ in 0..5 {
        assert_eq!(
            store
                .get_bin_range(content.bin.digest(), content.offset, short)
                .await?,
            content.bytes[..len - 1]
        );
    }
    Ok(store)
}

async fn read(
    store: &ShieldedStore<ShieldOrigin>,
    frame: &release::Frame,
) -> Result<Vec<u8>, RootStoreError> {
    store
        .get_bin_range(frame.bin.digest(), frame.offset, frame.len)
        .await
}

/// Assert that the report carries exactly the sampled snapshot's fields
/// and values, and return the snapshot and report.
async fn assert_report_matches_stats(
    store: &Arc<ShieldedStore<ShieldOrigin>>,
) -> (ShieldStats, Counters) {
    let reported = info_report(Arc::clone(store)).await;
    let stats = store.stats();
    assert_eq!(reported, stats_fields(&stats));
    (stats, reported)
}

/// Every [`ShieldStats`] field with its value, read from the derived `Debug`
/// form. A field added to the struct is therefore expected in the event.
fn stats_fields(stats: &ShieldStats) -> Counters {
    let debug = format!("{stats:?}");
    debug
        .strip_prefix("ShieldStats { ")
        .and_then(|fields| fields.strip_suffix(" }"))
        .unwrap_or_else(|| panic!("unexpected debug form: {debug}"))
        .split(", ")
        .map(|field| {
            let (name, value) = field
                .split_once(": ")
                .unwrap_or_else(|| panic!("unexpected field: {field}"));
            let value = value
                .parse()
                .unwrap_or_else(|error| panic!("{field}: {error}"));
            (name.to_owned(), value)
        })
        .collect()
}

#[expect(
    clippy::disallowed_methods,
    reason = "the paused runtime drives the report interval"
)]
async fn info_report(store: Arc<ShieldedStore<ShieldOrigin>>) -> Counters {
    let reports = Samples::default();
    let subscriber = tracing_subscriber::registry().with(Reports(reports.clone()));
    let _default = tracing::subscriber::set_default(subscriber);
    until_shutdown(tokio::time::sleep(Duration::from_millis(10_002)), store).await;
    let reports = reports.lock().unwrap();
    let [(level, counters)] = reports.as_slice() else {
        panic!("expected one shield stats event, got {reports:?}");
    };
    assert_eq!(*level, Level::INFO);
    counters.clone()
}

async fn assert_info_report(store: Arc<ShieldedStore<ShieldOrigin>>, expected: &[(&str, u64)]) {
    let counters = info_report(store).await;
    for (field, value) in expected {
        assert_eq!(counters.get(*field), Some(value), "{field}: {counters:?}");
    }
}
