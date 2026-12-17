// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::pin::{Pin, pin};
use std::sync::Mutex;
use std::task::Poll;

use granary_core::rootstore::RootStoreError;
use granary_core::{
    binstore::BinStore as _,
    hash::{DIGEST_LEN, GrainId},
};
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
use crate::shield_test_release as release;

type Counters = BTreeMap<&'static str, u64>;
type Samples = Arc<Mutex<Vec<(Level, Counters)>>>;

struct Reports(Samples);

#[derive(Default)]
struct NumericFields(Counters);

impl Visit for NumericFields {
    fn record_debug(&mut self, _field: &Field, _value: &dyn std::fmt::Debug) {}

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name(), value);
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
    park(leader.as_mut(), follower.as_mut()).await;
    assert_eq!(store.stats().active_waiters(), 1);
    drop(held);
    assert_eq!(leader.await?, data);
    assert_eq!(follower.await?, data);

    assert_info_report(store.clone(), &[("collapsed", 1)]).await;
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

#[tokio::test(start_paused = true)]
#[expect(
    clippy::disallowed_methods,
    reason = "a test process owns its release fixture directory"
)]
async fn shield_stats_reports_every_field_as_sampled() -> Result<(), Box<dyn std::error::Error>> {
    let mut moved = BTreeSet::new();
    let (delivery, origin, pin, unread) = delivery_scenario().await?;
    // Report while a fill and its waiter are registered and the pin is held.
    let held = origin.get(&Path::from("held-read")).await?;
    let mut leader = pin!(delivery.get_bin_range(&unread, 0, 20));
    let mut follower = pin!(delivery.get_bin_range(&unread, 0, 20));
    park(leader.as_mut(), follower.as_mut()).await;
    moved.extend(assert_report_matches_stats(&delivery).await);
    drop((held, pin));

    let dir = std::env::temp_dir().join(format!(
        "granary-shield-stats-fields-{}",
        std::process::id()
    ));
    std::fs::create_dir(&dir)?;
    let origin = Arc::new(InMemory::new());
    let seeded = release::seed(origin.clone(), &dir).await;
    std::fs::remove_dir_all(dir)?;
    let verification = verification_scenario(origin, seeded?).await?;
    moved.extend(assert_report_matches_stats(&verification).await);

    let all: BTreeSet<_> = stats_fields(&ShieldStats::default()).into_keys().collect();
    assert_eq!(
        moved,
        all,
        "fields that never moved: {:?}",
        all.difference(&moved)
    );
    Ok(())
}

type Delivered = (
    Arc<ShieldedStore<ShieldOrigin>>,
    Arc<dyn ObjectStore>,
    DeliveryPin,
    [u8; DIGEST_LEN],
);

/// Moves every unverified counter above zero and returns a held delivery
/// pin and an unread bin.
async fn delivery_scenario() -> Result<Delivered, Box<dyn std::error::Error>> {
    let memory: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let origin: Arc<dyn ObjectStore> = Arc::new(LimitStore::new(memory, 1));
    let store = Arc::new(
        ShieldedStore::builder(
            ShieldOrigin::new(origin.clone()),
            ShieldConfig {
                max_fills: 2,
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
    // 200 bytes cannot fit beside the pinned and retained 200 under 250.
    assert_eq!(store.get_bin_range(&refused.0, 0, 200).await?, refused.1);

    // The unconsumed response holds the sole origin permit while the reads overlap.
    let held = origin.get(&gate).await?;
    let (leader, follower) = {
        let mut leader = pin!(store.get_bin_range(&collapsed.0, 0, 20));
        let mut follower = pin!(store.get_bin_range(&collapsed.0, 0, 20));
        park(leader.as_mut(), follower.as_mut()).await;
        drop(held);
        (leader.await?, follower.await?)
    };
    assert_eq!(
        (leader, follower),
        (collapsed.1.clone(), collapsed.1.clone())
    );

    Ok((store, origin, pin, parked.0))
}

/// Poll two reads once each and require both to wait on the origin.
async fn park<A: Future, B: Future>(mut first: Pin<&mut A>, mut second: Pin<&mut B>) {
    std::future::poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        assert!(second.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

/// Rejects one fill, then admits two verified fills so the second's
/// reservation leaves no room for the first's decode scratch.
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

    // Keep the frame's length while invalidating its contents after verification.
    let original = origin.get(&content.location).await?.bytes().await?;
    origin
        .put(&content.location, vec![0; original.len()].into())
        .await?;
    let len = usize::try_from(content.len)?;
    assert_eq!(read(&store, &content).await?, vec![0; len]);
    origin.put(&content.location, original.into()).await?;

    let gate = Path::from("held-read");
    origin.put(&gate, b"gate".as_slice().into()).await?;
    let held = limited.get(&gate).await?;
    {
        let mut first = pin!(read(&store, &manifest));
        let mut second = pin!(read(&store, &content));
        park(first.as_mut(), second.as_mut()).await;
        drop(held);
        assert_eq!(first.await?, manifest.bytes);
        assert_eq!(store.stats().decode_scratch_denied(), 1);
        assert_eq!(second.await?, content.bytes);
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
/// and values, and return the fields that are above zero.
async fn assert_report_matches_stats(
    store: &Arc<ShieldedStore<ShieldOrigin>>,
) -> BTreeSet<&'static str> {
    let reported = info_report(Arc::clone(store)).await;
    let sampled = stats_fields(&store.stats());
    assert_eq!(reported, sampled);
    sampled
        .into_iter()
        .filter_map(|(field, value)| (value > 0).then_some(field))
        .collect()
}

/// Every [`ShieldStats`] accessor under its documented event field name.
fn stats_fields(stats: &ShieldStats) -> Counters {
    let gauge = |value: usize| u64::try_from(value).unwrap();
    Counters::from([
        ("requests", stats.requests()),
        ("origin_reads", stats.origin_reads()),
        ("hits", stats.hits()),
        ("collapsed", stats.collapsed()),
        ("fills", stats.fills()),
        ("verified_fills", stats.verified_fills()),
        ("rejected_fills", stats.rejected_fills()),
        ("evictions", stats.evictions()),
        ("bypass_budget_full", stats.bypass_budget_full()),
        ("fill_reservation_denied", stats.fill_reservation_denied()),
        ("decode_scratch_denied", stats.decode_scratch_denied()),
        ("active_fills", gauge(stats.active_fills())),
        ("active_waiters", gauge(stats.active_waiters())),
        ("resident_bytes", stats.resident_bytes()),
        ("resident_entries", gauge(stats.resident_entries())),
        ("charged_bytes", stats.charged_bytes()),
        ("peak_charged_bytes", stats.peak_charged_bytes()),
        ("copied_out_bytes", stats.copied_out_bytes()),
        (
            "delivery_cap_fallback_copies",
            stats.delivery_cap_fallback_copies(),
        ),
        ("delivery_pinned_bytes", stats.delivery_pinned_bytes()),
        (
            "peak_delivery_pinned_bytes",
            stats.peak_delivery_pinned_bytes(),
        ),
        ("native_bytes", stats.native_bytes()),
    ])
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
        assert_eq!(counters.get(field), Some(value), "{field}: {counters:?}");
    }
}
