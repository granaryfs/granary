// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::startup_log_filter;
use std::ffi::OsStr;
use std::sync::{Arc, Mutex};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};

struct RecordLevels(Arc<Mutex<Vec<Level>>>);

impl<S: Subscriber> Layer<S> for RecordLevels {
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        self.0
            .lock()
            .unwrap_or_else(|error| panic!("record event level: {error}"))
            .push(*event.metadata().level());
    }
}

#[test]
fn startup_log_filter_preserves_info_default_and_enables_configured_debug() {
    let info: &[Level] = &[Level::INFO];
    let debug: &[Level] = &[Level::INFO, Level::DEBUG];
    for (value, expected) in [
        (None, info),
        (Some(""), info),
        (Some("probe=debug"), debug),
        (Some("info, probe=debug"), debug),
    ] {
        let filter = startup_log_filter(value.map(OsStr::new))
            .unwrap_or_else(|reason| panic!("RUST_LOG={value:?}: {reason}"));
        let levels = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry()
            .with(RecordLevels(Arc::clone(&levels)))
            .with(filter);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "probe", "info event");
            tracing::debug!(target: "probe", "debug event");
        });
        let recorded = levels
            .lock()
            .unwrap_or_else(|error| panic!("read recorded levels: {error}"));
        assert_eq!(recorded.as_slice(), expected, "RUST_LOG={value:?}");
    }
}
