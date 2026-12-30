// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::cell::Cell;

use super::*;
use granary_client::{SyncRuntime as _, TokioSyncRuntime};

#[test]
fn startup_wait_classifies_only_typed_outages() {
    use RootStoreError as Store;
    for cause in [
        TransportCause::NameLookup,
        TransportCause::Unreachable,
        TransportCause::ConnectionRefused,
        TransportCause::ConnectionReset,
        TransportCause::TimedOut,
        TransportCause::CutOff,
    ] {
        let error = MountError::Resolve(ResolveError::Remote(Store::Transport {
            cause,
            message: "peer-controlled text".into(),
        }));
        assert!(wait_reason(&error).is_some(), "{cause:?}");
    }
    for status in [429, 500, 502, 503, 504, 505] {
        let error = MountError::Resolve(ResolveError::Remote(Store::UnexpectedStatus {
            status,
            operation: "GET meta",
            token: Some("peer-controlled".into()),
        }));
        assert_eq!(
            wait_reason(&error).is_some(),
            matches!(status, 429 | 502..=504)
        );
    }
    for (error, waits) in [
        (
            Store::Elapsed {
                operation: "GET root",
                after: Duration::from_secs(5),
            },
            true,
        ),
        (Store::Backend("connection reset".into()), false),
        (Store::PeerRefused("pin mismatch".into()), false),
        (Store::NotFound, false),
    ] {
        assert_eq!(
            wait_reason(&MountError::Resolve(ResolveError::Remote(error))).is_some(),
            waits
        );
    }
    for error in [
        ResolveError::NoHead,
        ResolveError::BadSignature { seq: 1 },
        ResolveError::Corrupt {
            what: "manifest node",
            id: granary_core::hash::GrainId::of(b"wrong bytes"),
        },
    ] {
        assert!(wait_reason(&MountError::Resolve(error)).is_none());
    }
}

/// A rejected TLS connection followed by a trusted response or deadline reaches the wait loop.
#[test]
fn startup_wait_uses_the_terminal_result_of_a_resend() {
    use granary_client::{AmbientNetwork, HttpStore, SEAM_DEADLINE_BASE};
    use granary_core::rootstore::RootStore as _;
    use granary_net::http_fixture::{self, LoopbackTls};
    use std::sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    };

    for (stall, reason) in [(false, "HTTP 503"), (true, "request timed out")] {
        let runtime = http_fixture::loopback_runtime();
        let client = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (trusted, pin) = http_fixture::serving_key();
        let peer = Arc::new(OnceLock::<LoopbackTls>::new());
        let answered = Arc::new(tokio::sync::Notify::new());
        let first = AtomicBool::new(true);
        let server = LoopbackTls::start(&runtime, {
            let (peer, answered) = (Arc::clone(&peer), Arc::clone(&answered));
            move || {
                // The fixture has already selected the first connection's untrusted identity.
                if first.swap(false, Ordering::SeqCst) {
                    peer.get().unwrap().replace_acceptor(trusted.clone());
                }
                let answered = Arc::clone(&answered);
                move |request: hyper::Request<_>| {
                    let answered = Arc::clone(&answered);
                    async move {
                        assert_eq!(request.uri().path(), "/volume/tools/max-seq");
                        answered.notify_one();
                        if stall {
                            std::future::pending::<()>().await;
                        }
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(503)
                                .body(http_body_util::Full::default())
                                .unwrap(),
                        )
                    }
                }
            }
        });
        assert_ne!(server.pin, pin);
        let store = HttpStore::new(&server.endpoint, vec![pin], &AmbientNetwork).unwrap();
        peer.set(server).unwrap();

        let name = ConfiguredVolume::parse(b"example.com/tools").unwrap();
        let attempts = Cell::new(0);
        let mut log = Vec::new();
        let result = wait_for_server(
            &name,
            |_| {
                attempts.set(attempts.get() + 1);
                if attempts.get() > 1 {
                    return Ok(());
                }
                let error = client.block_on(async {
                    let clock = TokioSyncRuntime;
                    let driver = stall.then(|| {
                        let answered = Arc::clone(&answered);
                        clock.spawn(async move {
                            TokioSyncRuntime
                                .timeout_at(
                                    TokioSyncRuntime.now() + SEAM_DEADLINE_BASE,
                                    answered.notified(),
                                )
                                .await
                                .expect("the trusted resend reached the server");
                            tokio::time::pause();
                            tokio::time::advance(SEAM_DEADLINE_BASE).await;
                        })
                    });
                    let error = store.max_seq("tools").await.unwrap_err();
                    if let Some(driver) = driver {
                        driver.await.unwrap();
                    }
                    error
                });
                Err(MountError::Resolve(ResolveError::Remote(error)))
            },
            || Ok::<_, ()>(()),
            |_| {},
            || TokioSyncRuntime.now(),
            &mut Edges(0),
            &mut log,
        );
        assert_eq!(peer.get().unwrap().accepts(), 2);
        result.unwrap().unwrap();
        assert_eq!(attempts.get(), 2);
        let log = String::from_utf8(log).unwrap();
        assert!(
            log.contains(&format!("waiting for the server ({reason})")),
            "{log}"
        );
    }
}

/// Supplies one fresh random word per draw, alternating the endpoints.
struct Edges(u64);
impl Rng for Edges {
    fn next_u64(&mut self) -> u64 {
        self.0 += 1;
        if self.0.is_multiple_of(2) {
            u64::MAX
        } else {
            1
        }
    }
}

/// The loop keeps advancing its backoff across discovery, root and preamble errors.
#[test]
fn startup_wait_draws_each_pause_from_the_inclusive_limit() {
    for mut rng in [Edges(0), Edges(1)] {
        let name = ConfiguredVolume::parse(b"example.com/tools").unwrap();
        let discovery = RootStoreError::Transport {
            cause: TransportCause::NameLookup,
            message: "name lookup failed".into(),
        };
        let root = RootStoreError::Unavailable {
            status: 503,
            operation: "GET root",
        };
        let preamble = RootStoreError::Transport {
            cause: TransportCause::CutOff,
            message: "preamble response ended early".into(),
        };
        let mut failures = [&discovery, &root, &discovery, &preamble, &root, &preamble]
            .into_iter()
            .cloned();
        let first_draw = rng.0;
        let mut pauses = Vec::new();
        wait_for_server(
            &name,
            |_| {
                failures.next().map_or(Ok(()), |error| {
                    Err(MountError::Resolve(ResolveError::Remote(error)))
                })
            },
            || Ok::<_, ()>(()),
            |pause| pauses.push(pause),
            || TokioSyncRuntime.now(),
            &mut rng,
            &mut Vec::new(),
        )
        .unwrap()
        .unwrap();
        let limits = [30_000, 60_000, 120_000, 240_000, 300_000, 300_000];
        let expected = limits
            .into_iter()
            .enumerate()
            .map(|(i, limit)| {
                Duration::from_millis(if (first_draw + i as u64).is_multiple_of(2) {
                    0
                } else {
                    limit
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(pauses, expected);
        assert_eq!(rng.0, first_draw + 6);
    }
}

#[test]
fn startup_wait_bounds_journal_lines_and_reports_recovery() {
    let name = ConfiguredVolume::parse(b"example.com/tools").unwrap();
    let now = Cell::new(TokioSyncRuntime.now());
    let attempts = Cell::new(0);
    let checks = Cell::new(0);
    let mut lines = Vec::new();
    let result = wait_for_server(
        &name,
        |_| {
            attempts.set(attempts.get() + 1);
            assert_eq!(checks.get() + 1, attempts.get());
            if attempts.get() == 14 {
                Ok(17)
            } else {
                Err(MountError::Resolve(ResolveError::Remote(
                    RootStoreError::Transport {
                        cause: TransportCause::CutOff,
                        message: "peer-controlled text".into(),
                    },
                )))
            }
        },
        || {
            checks.set(checks.get() + 1);
            Ok::<_, ()>(())
        },
        |_| now.set(now.get() + Duration::from_mins(1)),
        || now.get(),
        &mut Edges(0),
        &mut lines,
    );
    assert_eq!(result.unwrap().unwrap(), 17);
    let lines = String::from_utf8(lines).unwrap();
    assert_eq!(
        lines
            .matches("waiting for the server (connection ended early)")
            .count(),
        3
    );
    assert_eq!(lines.matches("server answered").count(), 1);
    assert_eq!(lines.lines().count(), 4);
    assert!(lines.lines().all(|line| line.contains("example.com/tools")));
}

#[test]
fn startup_wait_checks_the_mount_before_retrying_and_stops_on_local_refusal() {
    let name = ConfiguredVolume::parse(b"example.com/tools").unwrap();
    let attempts = Cell::new(0);
    let result = wait_for_server(
        &name,
        |_| {
            attempts.set(attempts.get() + 1);
            assert_eq!(attempts.get(), 1, "opened despite an occupied mountpoint");
            Err::<(), _>(MountError::Resolve(ResolveError::Remote(
                RootStoreError::Unavailable {
                    status: 503,
                    operation: "max seq",
                },
            )))
        },
        || Err("occupied mountpoint"),
        |_| {},
        || TokioSyncRuntime.now(),
        &mut Edges(0),
        &mut Vec::new(),
    );
    assert_eq!(result.unwrap_err(), "occupied mountpoint");
    assert_eq!(attempts.get(), 1);
}
