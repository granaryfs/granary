// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran explore --status` against a local pinned-TLS authority fixture.
//!
//! The fixture answers `GET /volume/<name>/status` from a script, encoding
//! observations with `granary_core`'s own status codec. The compiled binary
//! runs in a real pseudo-terminal driven by `fixtures/explore_status_pty.py`.
//! The fixture counts reads, so the test also proves that nothing polls:
//! every read after the first is an explicit R.

#![cfg(unix)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use granary_core::authlog::{EPOCH_LEN, Epoch};
use granary_core::authority_answer::{self, Head, LAST_CANDIDATE_SEQ, OpenPosition, VolumeStatus};
use granary_core::hash::GrainId;
use granary_net::pin::spki_digest;
use granary_net::tls::{ClientAuth, server_tls_config};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const STATUS_MEDIA: &str = "application/vnd.granary.volume-status.v1";

#[derive(Clone, Copy)]
enum Answer {
    Observed(VolumeStatus),
    /// An observation sent only after a delay, so a read stays pending.
    Slow(VolumeStatus),
    /// An observation held far longer than any test step: the view must
    /// exit on Esc without waiting for it.
    Stall(VolumeStatus),
    Identified(u16, &'static str),
    WrongMedia,
    Drop,
}

struct Fixture {
    endpoint: String,
    pin: String,
    reads: Arc<AtomicUsize>,
    paths: Arc<Mutex<Vec<String>>>,
    _runtime: tokio::runtime::Runtime,
}

fn status(seq: u64, open: bool) -> VolumeStatus {
    with_head(
        Some(Head::new(Some((seq, GrainId::of(b"published root"))))),
        open,
    )
}

fn with_head(head: Option<Head>, open: bool) -> VolumeStatus {
    VolumeStatus {
        epoch: Epoch::from_bytes([0x5a; EPOCH_LEN]),
        head,
        open: open.then(|| OpenPosition {
            entry_seq: 12,
            candidate_id: GrainId::of(b"candidate"),
        }),
    }
}

fn respond(answer: Answer) -> Result<Response<Full<Bytes>>, std::io::Error> {
    let response = |code: u16, media: Option<&str>, token: Option<&str>, body: Vec<u8>| {
        let mut builder = Response::builder()
            .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
        if let Some(media) = media {
            builder = builder.header("content-type", media);
        }
        if let Some(token) = token {
            builder = builder.header("granary-error", token);
        }
        builder
            .body(Full::new(Bytes::from(body)))
            .map_err(std::io::Error::other)
    };
    match answer {
        Answer::Observed(value) | Answer::Slow(value) | Answer::Stall(value) => response(
            200,
            Some(STATUS_MEDIA),
            None,
            authority_answer::encode_status(value).map_err(std::io::Error::other)?,
        ),
        Answer::Identified(code, token) => response(code, None, Some(token), Vec::new()),
        Answer::WrongMedia => response(200, Some("text/plain"), None, b"head 99".to_vec()),
        Answer::Drop => Err(std::io::Error::other("fixture drops this connection")),
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the fixture server's accept loop is test harness concurrency the sim never drives, as in granary-client's HTTP harness"
)]
fn serve(script: Vec<Answer>) -> Fixture {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("runtime: {error}"));
    let key = rcgen::KeyPair::generate().unwrap_or_else(|error| panic!("keypair: {error}"));
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap_or_else(|error| panic!("certificate: {error}"));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let cert = params
        .self_signed(&key)
        .unwrap_or_else(|error| panic!("self-sign: {error}"))
        .der()
        .clone();
    let pin = spki_digest(&cert).unwrap_or_else(|error| panic!("pin: {error}"));
    let tls = server_tls_config(
        vec![cert],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        ClientAuth::None,
    )
    .unwrap_or_else(|error| panic!("server tls: {error}"));
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = runtime
        .block_on(TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))))
        .unwrap_or_else(|error| panic!("bind: {error}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|error| panic!("address: {error}"));
    let script = Arc::new(Mutex::new(VecDeque::from(script)));
    let reads = Arc::new(AtomicUsize::new(0));
    let paths = Arc::new(Mutex::new(Vec::new()));
    let (served, logged) = (Arc::clone(&reads), Arc::clone(&paths));
    runtime.spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let (script, served, logged) = (
                Arc::clone(&script),
                Arc::clone(&served),
                Arc::clone(&logged),
            );
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request: Request<Incoming>| {
                    served.fetch_add(1, Ordering::SeqCst);
                    if let Ok(mut paths) = logged.lock() {
                        paths.push(format!("{} {}", request.method(), request.uri().path()));
                    }
                    let answer = script
                        .lock()
                        .ok()
                        .and_then(|mut script| script.pop_front())
                        .unwrap_or(Answer::Identified(500, "internal"));
                    async move {
                        match answer {
                            Answer::Slow(_) => {
                                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                            }
                            Answer::Stall(_) => {
                                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                            }
                            _ => {}
                        }
                        respond(answer)
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    Fixture {
        endpoint: format!("https://{addr}"),
        pin: format!("sha256/{}", granary_net::b64::encode_pin(&pin)),
        reads,
        paths,
        _runtime: runtime,
    }
}

fn drive(fixture: &Fixture, journey: &str) {
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            include_str!("fixtures/explore_status_pty.py"),
            env!("CARGO_BIN_EXE_gran"),
            &fixture.endpoint,
            &fixture.pin,
            journey,
        ])
        .output()
        .unwrap_or_else(|error| panic!("launch Status terminal test: {error}"));
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Build the `gran explore <args>` command the usage-error rows share:
/// stdin closed, TERM a usable terminal type, and the fixture pin exported
/// as `GRANARY_TLS_PINS`, so the missing-pin refusal names the environment
/// it proves is not read. The caller's logging and color preferences are
/// not inherited, as `cli_interface.rs` does it, so the rows always run
/// with the same environment they assert against.
fn explore_command(pin: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gran"));
    for name in [
        "RUST_LOG",
        "GRANARY_LOG_FORMAT",
        "GRANARY_LOG_FILE",
        "GRANARY_LOG_FILTER",
        "GRANARY_LOG_CONFIG",
        "GRANARY_LOG_PATHS",
        "NO_COLOR",
        "TERM",
    ] {
        command.env_remove(name);
    }
    command
        .arg("explore")
        .stdin(Stdio::null())
        .env("TERM", "xterm")
        .env("GRANARY_TLS_PINS", pin);
    command
}

#[test]
fn status_reads_on_open_and_on_r_only_and_keeps_each_state_visible() {
    let fixture = serve(vec![
        Answer::Observed(status(7, false)),
        Answer::Identified(503, "unavailable"),
        Answer::Identified(404, "unknown-volume"),
        Answer::Identified(500, "internal"),
        Answer::WrongMedia,
        // A token that fails the transport's shape check: shown as a
        // malformed answer, and the token never reaches the terminal.
        Answer::Identified(503, "UNAVAILABLE-SECRET"),
        Answer::Drop,
        // Read by an R pressed on a terminal too small to draw the body.
        Answer::Observed(with_head(None, false)),
        Answer::Observed(with_head(Some(Head::new(None)), false)),
        Answer::Observed(status(LAST_CANDIDATE_SEQ, false)),
        // R twice while this read is pending queues exactly one more read.
        Answer::Slow(status(8, false)),
        Answer::Observed(status(10, true)),
        // Esc while this read is in flight exits at once.
        Answer::Stall(status(11, false)),
    ]);
    drive(&fixture, "journey");
    assert_eq!(
        fixture.reads.load(Ordering::SeqCst),
        13,
        "one read on open, one per R, and one for R pressed during a read: {:?}",
        fixture.paths.lock().map(|paths| paths.clone())
    );
    let paths = fixture
        .paths
        .lock()
        .map(|paths| paths.clone())
        .unwrap_or_default();
    assert!(
        paths.iter().all(|path| path == "GET /volume/photos/status"),
        "{paths:?}"
    );
}

#[test]
fn status_trusts_only_the_named_pin_never_granary_tls_pins() {
    let fixture = serve(vec![Answer::Observed(status(7, false))]);
    // The driver names a wrong --pin and puts this server's real pin in
    // GRANARY_TLS_PINS: the handshake must fail, so no request arrives.
    drive(&fixture, "environment");
    assert_eq!(fixture.reads.load(Ordering::SeqCst), 0);
}

#[test]
fn status_reports_a_server_that_stops_answering_as_a_failed_read() {
    let fixture = serve(vec![Answer::Observed(status(2, false))]);
    let endpoint = fixture.endpoint.clone();
    let pin = fixture.pin.clone();
    let reads = Arc::clone(&fixture.reads);
    // Stop the server after the first read by dropping its runtime when the
    // driver signals, through a marker line on its stdout pipe.
    let mut child = Command::new("python3")
        .args([
            "-I",
            "-c",
            include_str!("fixtures/explore_status_pty.py"),
            env!("CARGO_BIN_EXE_gran"),
            &endpoint,
            &pin,
            "stopped",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("launch Status terminal test: {error}"));
    let mut line = String::new();
    let stdout = child
        .stdout
        .take()
        .unwrap_or_else(|| panic!("driver stdout"));
    let mut stdout = std::io::BufReader::new(stdout);
    std::io::BufRead::read_line(&mut stdout, &mut line)
        .unwrap_or_else(|error| panic!("driver marker: {error}"));
    assert_eq!(line.trim(), "observed", "driver must see the first read");
    drop(fixture);
    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("driver stdin"));
    std::io::Write::write_all(&mut stdin, b"stopped\n")
        .unwrap_or_else(|error| panic!("signal driver: {error}"));
    drop(stdin);
    let output = child
        .wait_with_output()
        .unwrap_or_else(|error| panic!("driver: {error}"));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[test]
fn status_outside_a_terminal_and_bad_arguments_are_usage_errors() {
    let pin = format!("sha256/{}", granary_net::b64::encode_pin(&[7; 32]));
    for (args, needle) in [
        (
            vec![
                "--status",
                "photos",
                "--endpoint",
                "https://127.0.0.1:9",
                "--pin",
                &pin,
            ],
            "gran explore: --status requires an interactive terminal",
        ),
        // The transport is built before the terminal check and makes no
        // connection, so a refused endpoint is a usage error here too. Its
        // whole line, with the usage pointer, is asserted by
        // `status_refuses_a_refused_endpoint_or_pin_set_as_a_usage_error`.
        (
            vec![
                "--status",
                "photos",
                "--endpoint",
                "http://127.0.0.1:9",
                "--pin",
                &pin,
            ],
            "gran explore: base url: must be an absolute https:// URL",
        ),
    ] {
        let output = explore_command(&pin)
            .args(&args)
            .output()
            .unwrap_or_else(|error| panic!("gran explore: {error}"));
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            needle.contains("interactive terminal") || !stderr.contains("interactive terminal"),
            "{args:?}: {stderr}"
        );
        assert!(stderr.starts_with(needle), "{args:?}: {stderr}");
    }
    let help = Command::new(env!("CARGO_BIN_EXE_gran"))
        .args(["explore", "--help"])
        .output()
        .unwrap_or_else(|error| panic!("gran explore --help: {error}"));
    assert!(help.status.success());
    assert!(
        String::from_utf8_lossy(&help.stdout)
            .contains("gran explore --status <volume> --endpoint <url> --pin sha256/...")
    );
}

/// Each `--status` parser refusal is one exact line ending in the pointer
/// to --help, asserted whole rather than by prefix.
#[test]
fn status_parser_refusals_are_one_exact_line_with_the_usage_pointer() {
    let pin = format!("sha256/{}", granary_net::b64::encode_pin(&[7; 32]));
    for (args, expected) in [
        (
            vec!["--status", "photos", "--endpoint", "https://127.0.0.1:9"],
            concat!(
                "gran explore: --status needs --pin sha256/...: Status reads over pinned ",
                "TLS only. GRANARY_TLS_PINS is not read here; run 'gran explore --help' ",
                "for usage.\n",
            ),
        ),
        (
            vec!["--status", "photos", "--pin", &pin],
            "gran explore: --status needs --endpoint <url>; run 'gran explore --help' for usage.\n",
        ),
        (
            vec![
                "--status",
                "bad/name",
                "--endpoint",
                "https://h:1",
                "--pin",
                &pin,
            ],
            "gran explore: --status: volume name byte 0x2f (DNS-1123: [a-z0-9-]); run 'gran explore --help' for usage.\n",
        ),
        (
            vec!["--endpoint", "https://h:1", "--pin", &pin],
            "gran explore: --status needs a volume name; run 'gran explore --help' for usage.\n",
        ),
        (
            vec![
                "--status",
                "v",
                "--endpoint",
                "https://h:1",
                "--pin",
                &pin,
                "--root-key",
                "ed25519:00",
            ],
            "gran explore: unknown option --root-key with --status; run 'gran explore --help' for usage.\n",
        ),
    ] {
        let output = explore_command(&pin)
            .args(&args)
            .output()
            .unwrap_or_else(|error| panic!("gran explore: {error}"));
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            expected,
            "{args:?}"
        );
    }
}

#[test]
fn status_refuses_a_refused_endpoint_or_pin_set_as_a_usage_error() {
    // The transport is built before the terminal check and makes no
    // connection, so neither refusal needs a terminal, and both end in the
    // pointer to --help that explore's argument parsing errors carry.
    let pin = format!("sha256/{}", granary_net::b64::encode_pin(&[7; 32]));
    let all_zero = format!("sha256/{}", granary_net::b64::encode_pin(&[0; 32]));
    for (endpoint, pin, expected) in [
        (
            "http://127.0.0.1:9",
            pin.as_str(),
            "gran explore: base url: must be an absolute https:// URL; run 'gran explore --help' for usage.\n",
        ),
        (
            "https://127.0.0.1:9",
            all_zero.as_str(),
            "gran explore: tls pin set: pin set contains the all-zero digest; run 'gran explore --help' for usage.\n",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_gran"))
            .args([
                "explore",
                "--status",
                "photos",
                "--endpoint",
                endpoint,
                "--pin",
                pin,
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("gran explore --status: {error}"));
        assert_eq!(output.status.code(), Some(2), "{endpoint}: {output:?}");
        assert!(output.stdout.is_empty(), "{endpoint}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            expected,
            "{endpoint}"
        );
    }
}
