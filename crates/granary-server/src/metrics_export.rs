// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Composition of the dedicated listener with the live server recorder.

use std::future::{Ready, ready};
use std::sync::{Arc, Mutex};

use granary_net::accept::AcceptConfig;
use granary_net::metrics_listener::{self, Configuration, Endpoint, Event, Failure, Listener};
use granary_net::secure_random::OsSecureRandom;
use granary_server::config::metrics::DISABLE_GUIDANCE;
use granary_server::metrics::{MetricsMode, ServerMetrics, ShieldMetrics};
use granary_server::{GrainService, WireByteHandle};
use granary_store::shield::ShieldedStore;
use tokio::sync::oneshot;

type Renderer = Box<dyn Fn() -> Ready<Result<Vec<u8>, Failure>> + Send + Sync>;

/// Owns a reserved exporter until the serving path drops it at shutdown.
pub(super) struct Export {
    ready: Option<oneshot::Sender<Renderer>>,
    _listener: Listener,
    pub(super) metrics: Arc<ServerMetrics>,
}

impl Export {
    /// Reserves the socket and starts the worker parked on readiness.
    pub(super) fn start(
        endpoint: Endpoint,
        config: Configuration,
        mode: MetricsMode,
    ) -> Result<Self, String> {
        let addr = endpoint.socket_addr();
        let metrics = Arc::new(
            ServerMetrics::new(mode, &mut OsSecureRandom::new()).map_err(|_| {
                format!(
                    "metrics at {addr} could not draw a process incarnation; {DISABLE_GUIDANCE}"
                )
            })?,
        );
        let events = metrics.clone();
        let (ready, renderer) = oneshot::channel::<Renderer>();
        let listener = metrics_listener::start_when_ready(
            config,
            async move { renderer.await.ok() },
            move |event| {
                events.record_listener_event(event);
                if let Event::Failed(class) = event {
                    tracing::error!(%addr, ?class, "metrics exporter failed");
                }
            },
        )
        .map_err(|error| {
            format!("metrics at {addr} could not start ({error}); {DISABLE_GUIDANCE}")
        })?;
        Ok(Self {
            _listener: listener,
            ready: Some(ready),
            metrics,
        })
    }

    /// Installs the same recorder on the adapter and the data connection observer.
    pub(super) fn with_metrics<R>(
        &self,
        service: GrainService<R>,
        accept: &mut AcceptConfig,
    ) -> GrainService<R> {
        accept.observer = Some(self.metrics.clone());
        service.with_metrics(self.metrics.clone())
    }

    /// Supplies the live sources and releases the listener at readiness.
    pub(super) fn ready<B: Send + Sync + 'static>(
        &mut self,
        wire: WireByteHandle,
        config: AcceptConfig,
        shield: Option<Arc<ShieldedStore<B>>>,
    ) {
        if let Some(tx) = self.ready.take() {
            let metrics = self.metrics.clone();
            // Only the dedicated runtime accesses this tracker. Its lock is never
            // shared with a data request or a shield fill.
            let shield = shield.map(|store| (store, Mutex::new(ShieldMetrics::default())));
            let _sent = tx.send(Box::new(move || {
                let snapshot = match &shield {
                    Some((store, tracker)) => {
                        let Ok(mut tracker) = tracker.lock() else {
                            return ready(Err(Failure::Internal));
                        };
                        tracker.sample(store);
                        metrics.snapshot(wire.metrics_sources(&metrics, &config, Some(&tracker)))
                    }
                    None => metrics.snapshot(wire.metrics_sources(&metrics, &config, None)),
                };
                ready(
                    snapshot
                        .render_prometheus()
                        .map(String::into_bytes)
                        .map_err(|_| Failure::Internal),
                )
            }));
        }
    }
}
