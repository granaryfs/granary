// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::Mutex;
use std::task::Poll;

use granary_core::{binstore::BinStore as _, hash::GrainId};
use granary_store::crypto::TrustedKeys;
use granary_store::shield::{ShieldConfig, ShieldMode};
use object_store::ObjectStoreExt as _;
use object_store::limit::LimitStore;
use object_store::memory::InMemory;
use object_store::path::Path;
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
    std::future::poll_fn(|cx| {
        assert!(leader.as_mut().poll(cx).is_pending());
        assert!(follower.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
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

#[expect(
    clippy::disallowed_methods,
    reason = "the paused runtime drives the report interval"
)]
async fn assert_info_report(store: Arc<ShieldedStore<ShieldOrigin>>, expected: &[(&str, u64)]) {
    let reports = Samples::default();
    let subscriber = tracing_subscriber::registry().with(Reports(reports.clone()));
    let _default = tracing::subscriber::set_default(subscriber);
    until_shutdown(tokio::time::sleep(Duration::from_millis(10_002)), store).await;
    let reports = reports.lock().unwrap();
    let [(level, counters)] = reports.as_slice() else {
        panic!("expected one shield stats event, got {reports:?}");
    };
    assert_eq!(*level, Level::INFO);
    for (field, value) in expected {
        assert_eq!(counters.get(field), Some(value), "{field}: {counters:?}");
    }
}
