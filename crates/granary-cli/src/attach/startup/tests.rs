// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::cell::Cell;

use super::*;
use granary_client::mount_test_fixture::{
    MAX_SEQ_PATH, MOUNT_VOLUME, PAIR_BYTES, ReadRoutes, mount_publication, serve_read,
};
use granary_client::{
    AmbientNetwork, HttpStore, MountOpenOptions, MountSession, SyncRuntime as _, TokioSyncRuntime,
};
use granary_core::root::VolumeName;
use granary_net::http_fixture::{LoopbackTls, loopback_runtime};
use granary_store::crypto::SigningKey;
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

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

/// What the relay does with one connection to the mount's endpoint.
#[derive(Clone, Copy, Debug)]
enum Connection {
    Serve,
    WrongPin,
    UnknownIssuer,
    HandshakeFailure,
    InternalError,
    CutHandshake,
    Unavailable,
    Stall,
}

/// A loopback endpoint whose connections can reach different peers.
struct StartupPeer {
    _runtime: tokio::runtime::Runtime,
    store: HttpStore,
    pin: granary_net::pin::SpkiPin,
    script: Arc<Mutex<VecDeque<Connection>>>,
    accepts: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
    root_key: [u8; 32],
    origin: granary_client::CacheOrigin,
    pair: [granary_vfs::GrainSlice; 2],
}

impl StartupPeer {
    /// Serve the signed fixture with one response per connection and run a scripted TCP relay.
    fn new() -> Self {
        let runtime = loopback_runtime();
        let key = SigningKey::from_seed(&[7; 32]).unwrap();
        let (publication, pair) = mount_publication(&runtime, &key);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&requests);
        let unavailable = Arc::new(AtomicBool::new(false));
        let send_unavailable = Arc::clone(&unavailable);
        let healthy = LoopbackTls::start(&runtime, move || {
            let publication = Arc::clone(&publication);
            let observed = Arc::clone(&observed);
            let unavailable = send_unavailable.swap(false, Ordering::SeqCst);
            move |request: hyper::Request<_>| {
                let publication = Arc::clone(&publication);
                if !unavailable {
                    observed
                        .lock()
                        .unwrap()
                        .push(request.uri().path().to_owned());
                }
                async move {
                    let mut response = if unavailable {
                        hyper::Response::builder()
                            .status(503)
                            .body(http_body_util::Full::default())
                            .unwrap()
                    } else {
                        serve_read(
                            publication.as_ref(),
                            MOUNT_VOLUME,
                            ReadRoutes::Mount,
                            &request,
                        )
                        .await?
                    };
                    response.headers_mut().insert(
                        hyper::header::CONNECTION,
                        hyper::header::HeaderValue::from_static("close"),
                    );
                    Ok::<_, std::io::Error>(response)
                }
            }
        });
        healthy.use_http1();
        let wrong_pin = LoopbackTls::start(&runtime, || {
            |_: hyper::Request<_>| async {
                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                    http_body_util::Full::default(),
                ))
            }
        });
        assert_ne!(healthy.pin, wrong_pin.pin);
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());
        let relay_target =
            |peer: &LoopbackTls| peer.endpoint.strip_prefix("https://").unwrap().to_owned();
        let trusted_target = relay_target(&healthy);
        let wrong_pin_target = relay_target(&wrong_pin);
        let script = Arc::new(Mutex::new(VecDeque::new()));
        let accepts = Arc::new(AtomicUsize::new(0));
        let (steps, count) = (Arc::clone(&script), Arc::clone(&accepts));
        // The listener is owned by this test runtime, as are the individual relays.
        runtime.spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let step = steps
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Connection::Serve);
                if matches!(step, Connection::Unavailable) {
                    unavailable.store(true, Ordering::SeqCst);
                }
                let target = if matches!(step, Connection::WrongPin) {
                    wrong_pin_target.clone()
                } else {
                    trusted_target.clone()
                };
                drop(TokioSyncRuntime.spawn(relay_connection(socket, step, target)));
            }
        });
        let root_key = *key.public_key();
        let origin = crate::cache_origin(&endpoint, &[healthy.pin], Some(&root_key));
        let store = HttpStore::new(&endpoint, vec![healthy.pin], &AmbientNetwork).unwrap();
        Self {
            _runtime: runtime,
            store,
            pin: healthy.pin,
            script,
            accepts,
            requests,
            root_key,
            origin,
            pair,
        }
    }

    /// Open the signed fixture through the same session boundary as the mount command.
    fn open(
        &self,
        cache: &std::path::Path,
        retryable_startup: bool,
        sink: &mut dyn LocalReporter,
    ) -> Result<MountSession<HttpStore>, MountError> {
        let metrics = granary_client::ClientMetrics::new(
            &mut granary_net::secure_random::OsSecureRandom::new(),
        );
        let mut open = |store| {
            MountSession::open(
                store,
                VolumeName::new(MOUNT_VOLUME.to_owned()).unwrap(),
                Some(Box::new(self.root_key)),
                None,
                false,
                None,
                cache,
                1_000_000,
                &self.origin,
                MountOpenOptions {
                    retryable_startup,
                    ..MountOpenOptions::default()
                },
                sink,
            )
        };
        let store = self.store.with_metrics(metrics);
        if retryable_startup {
            store.with_stop_on_tls_refusal(open)
        } else {
            open(store)
        }
    }
}

/// Relay a connection or supply a handshake result before HTTP.
async fn relay_connection(mut client: tokio::net::TcpStream, step: Connection, target: String) {
    match step {
        Connection::UnknownIssuer
        | Connection::HandshakeFailure
        | Connection::InternalError
        | Connection::CutHandshake => {
            let alert = match step {
                Connection::UnknownIssuer => Some(48),    // unknown_ca
                Connection::HandshakeFailure => Some(40), // handshake_failure
                Connection::InternalError => Some(80),    // internal_error
                _ => None,
            };
            // Read the ClientHello's record header before sending a fatal alert.
            if let Some(alert) = alert
                && client.read_exact(&mut [0; 5]).await.is_ok()
            {
                let _ = client.write_all(&[21, 3, 3, 0, 2, 2, alert]).await;
            }
            // Half-close and drain so the cut sends a FIN even with unread input.
            let _ = client.shutdown().await;
            let _ = tokio::io::copy(&mut client, &mut tokio::io::sink()).await;
        }
        Connection::Stall => std::future::pending::<()>().await,
        _ => {
            let mut server = tokio::net::TcpStream::connect(target).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
        }
    }
}

/// Exercise the waiting loop against the real mount open and count its waits.
#[track_caller]
fn open_waiting(
    peer: &StartupPeer,
    cache: &std::path::Path,
    expected_waits: usize,
) -> (Result<MountSession<HttpStore>, MountError>, String) {
    let name = ConfiguredVolume::parse(b"example.com/vol").unwrap();
    let waits = Cell::new(0);
    let mut log = Vec::new();
    let result = wait_for_server(
        &name,
        |sink| peer.open(cache, true, sink),
        || {
            assert!(
                waits.get() <= expected_waits,
                "startup waited after a refusal"
            );
            Ok::<_, ()>(())
        },
        |_| waits.set(waits.get() + 1),
        || TokioSyncRuntime.now(),
        &mut Edges(0),
        &mut log,
    );
    assert_eq!(waits.get(), expected_waits);
    (result.unwrap(), String::from_utf8(log).unwrap())
}

/// Verify that the diagnostic comes from the refusal and its resend stays unused.
#[track_caller]
fn assert_startup_refusal(
    prefix: &[Connection],
    served_paths: &[&str],
    refusal: Connection,
    resend: Connection,
    waits: usize,
) {
    let peer = StartupPeer::new();
    let scratch = crate::tests::ScratchDir::new();
    peer.script
        .lock()
        .unwrap()
        .extend(prefix.iter().copied().chain([refusal, resend]));
    let (result, log) = open_waiting(&peer, &scratch.0.join("cache"), waits);
    let error = result.unwrap_err();
    let text = error.to_string();
    let refusal_text = match refusal {
        Connection::WrongPin => "pin mismatch",
        Connection::UnknownIssuer => "UnknownCA",
        Connection::HandshakeFailure => granary_client::HANDSHAKE_REFUSED_REMEDY,
        _ => unreachable!(),
    };
    assert_eq!(
        peer.accepts.load(Ordering::SeqCst),
        prefix.len() + 1,
        "{text}"
    );
    assert!(text.contains(refusal_text), "{error:?}");
    let requests = peer.requests.lock().unwrap();
    assert_eq!(requests.len(), served_paths.len(), "{requests:?}");
    for (path, prefix) in requests.iter().zip(served_paths) {
        assert!(path.starts_with(prefix), "{path} did not match {prefix}");
    }
    assert_eq!(
        log.matches("waiting for the server (HTTP 503)").count(),
        waits
    );
}

#[test]
fn startup_wait_ends_on_the_first_refusal_during_discovery() {
    for refusal in [
        Connection::WrongPin,
        Connection::UnknownIssuer,
        Connection::HandshakeFailure,
    ] {
        for resend in [Connection::Unavailable, Connection::Stall] {
            assert_startup_refusal(&[], &[], refusal, resend, 0);
        }
    }
}

/// A waiting mount reports the first TLS refusal before resending or waiting.
#[test]
fn mount_wait_for_server_stops_on_the_first_tls_refusal() {
    use super::super::{
        MountRefusal, configured_mount, parse_mount, process_credentials, read_only_mount_attempt,
        read_only_mount_options,
    };

    let peer = StartupPeer::new();
    peer.script
        .lock()
        .unwrap()
        .extend([Connection::WrongPin, Connection::Unavailable]);
    let scratch = crate::tests::ScratchDir::new();
    let (cards, _) = crate::tests::install_mount_card(&scratch.0, "example.com/vol", |card| {
        card.endpoint.clone_from(&peer.origin.endpoint_url);
        card.pins = vec![peer.pin];
        card.publisher_key = peer.root_key;
    });
    // A resend that receives 503 stops at the next mountpoint check.
    let mountpoint = scratch.0.join("missing-mount");
    let credentials = process_credentials();
    let (name, connection) = configured_mount(
        std::ffi::OsStr::new("example.com/vol"),
        Some(&mountpoint),
        credentials.euid,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    let args = parse_mount(&[
        name.to_string().into(),
        mountpoint.into(),
        "--wait-for-server".into(),
    ])
    .unwrap();
    let mut log = Vec::new();
    let reports = std::cell::RefCell::new(Vec::new());
    let result = read_only_mount_attempt(
        &args,
        &connection,
        Some(&name),
        Some(&scratch.0.join("cache")),
        None,
        None,
        &credentials,
        None,
        read_only_mount_options(&args, false, |_| None),
        &mut log,
        &|message| reports.borrow_mut().push(message.to_string()),
    );
    let log = String::from_utf8(log).unwrap();
    let report = reports.into_inner().join("\n");
    assert_eq!(peer.accepts.load(Ordering::SeqCst), 1, "{report}\n{log}");
    assert!(!log.contains("waiting for the server"), "{log}");
    assert!(
        matches!(result, Err(MountRefusal::SessionOpen)),
        "{result:?}"
    );
    assert!(report.contains("pin mismatch"), "{report}");
}

#[test]
fn startup_wait_ends_on_the_first_refusal_during_root_and_tree_loading() {
    use Connection::{Serve, Stall, Unavailable, UnknownIssuer, WrongPin};

    const ROOT: &str = "/volume/vol/root/00000000000000000001";
    const META: &str = "/volume/vol/meta/";
    for (prefix, paths) in [
        (&[Serve][..], &[MAX_SEQ_PATH][..]),
        (&[Serve, Serve][..], &[MAX_SEQ_PATH, ROOT][..]),
        // Index, table, one shard, and sheaf precede the first manifest-node read.
        (
            &[Serve; 6][..],
            &[MAX_SEQ_PATH, ROOT, META, META, META, META][..],
        ),
    ] {
        for refusal in [WrongPin, UnknownIssuer] {
            for resend in [Unavailable, Stall] {
                assert_startup_refusal(prefix, paths, refusal, resend, 0);
            }
        }
    }
}

#[test]
fn startup_wait_ends_on_the_first_refusal_after_an_outage() {
    for refusal in [Connection::WrongPin, Connection::UnknownIssuer] {
        assert_startup_refusal(
            &[Connection::Unavailable],
            &[],
            refusal,
            Connection::Unavailable,
            1,
        );
    }
}

#[test]
fn startup_wait_resends_a_cut_handshake_then_waits() {
    let peer = StartupPeer::new();
    let scratch = crate::tests::ScratchDir::new();
    peer.script
        .lock()
        .unwrap()
        .extend([Connection::CutHandshake, Connection::Unavailable]);
    let (result, log) = open_waiting(&peer, &scratch.0.join("cache"), 1);
    result.unwrap();
    assert!(log.contains("waiting for the server (HTTP 503)"), "{log}");
    assert!(log.contains("server answered"), "{log}");
}

#[test]
fn startup_waits_on_a_cut_resend_after_a_non_refusal_tls_alert() {
    let peer = StartupPeer::new();
    let scratch = crate::tests::ScratchDir::new();
    peer.script
        .lock()
        .unwrap()
        .extend([Connection::InternalError, Connection::CutHandshake]);
    let (result, log) = open_waiting(&peer, &scratch.0.join("cache"), 1);
    result.unwrap();
    assert!(
        log.contains("waiting for the server (connection ended early)"),
        "{log}"
    );
    assert!(log.contains("server answered"), "{log}");
}

#[test]
fn ordinary_mount_resends_after_a_pin_refusal() {
    let peer = StartupPeer::new();
    let scratch = crate::tests::ScratchDir::new();
    peer.script.lock().unwrap().push_back(Connection::WrongPin);
    peer.open(&scratch.0.join("cache"), false, &mut Vec::new())
        .unwrap();
    assert_eq!(peer.requests.lock().unwrap().first().unwrap(), MAX_SEQ_PATH);
}

#[test]
fn a_read_after_startup_wait_resends_after_a_pin_refusal() {
    use granary_vfs::GrainFetch as _;

    let peer = StartupPeer::new();
    let scratch = crate::tests::ScratchDir::new();
    let (result, _) = open_waiting(&peer, &scratch.0.join("cache"), 0);
    let mut session = result.unwrap();
    let before = peer.accepts.load(Ordering::SeqCst);
    peer.script.lock().unwrap().push_back(Connection::WrongPin);
    let [first, _] = peer.pair;
    assert_eq!(
        session.grain(&first.id, first.unpacked_len).unwrap(),
        PAIR_BYTES[0]
    );
    assert_eq!(peer.accepts.load(Ordering::SeqCst), before + 2);
}
