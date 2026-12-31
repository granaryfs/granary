// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SHIPPED binary drains on SIGTERM and on SIGINT.
//!
//! `CARGO_BIN_EXE_granary-server` exercises the shipped process. Sending
//! a signal after readiness checks that the process routes it to the
//! shutdown channel and drains before exiting.
//!
//! **TWO arms.** `shutdown_trigger` promises SIGTERM *or* SIGINT, and a
//! SIGTERM-only gate leaves half of that unexecuted — a trigger that
//! registered one handler and dropped the other passes a one-armed test
//! while a `^C` in front of an operator kills the process outright.
//!
//! **The signal is delivered by `kill(1)` through
//! `std::process::Command`.** `libc::kill` is unsafe FFI and this
//! workspace forbids `unsafe_code` globally, test targets included, so
//! there is no per-site route to it; `/bin/kill` exists on both CI
//! platforms and needs no dependency at all.
//!
//! **The readiness line is what the test WAITS ON; the
//! registered-before-bound ordering is a READING property.** `main`
//! registers the trigger before it binds and logs, so a line on stderr
//! means the handlers are installed — but a child that registered a
//! moment after logging would still win the race against a spawned
//! `kill(1)` every time. No test here can discriminate the ordering,
//! which is established in `main`. What this file pins is the
//! signal's effect on a server that was demonstrably still running.

#![cfg(unix)]

#[path = "process/exit.rs"]
mod exit;
#[path = "support/http_request.rs"]
mod http_request;
mod mounted;
#[path = "process/output.rs"]
mod output;
#[path = "process/pipe.rs"]
mod pipe;
mod process;
#[path = "process/readiness_event.rs"]
mod readiness_event;
#[path = "support/rust_log.rs"]
mod rust_log;
#[path = "support/scratch.rs"]
mod scratch;
#[path = "fixtures/server_command.rs"]
mod server_command;
#[path = "process/shipped_readiness.rs"]
mod shipped_readiness;
#[path = "process/child_signal.rs"]
mod signal;
#[path = "process/stderr.rs"]
mod stderr;
#[path = "support/stderr_pipe.rs"]
mod stderr_pipe;
#[path = "support/tls.rs"]
mod tls;
#[path = "fixtures/wire_snapshot.rs"]
#[expect(
    dead_code,
    reason = "this target checks refused snapshots and its own upload counters"
)]
mod wire_snapshot;

use std::future::Future;
use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
use std::time::Duration;

use granary_client::{AmbientNetwork, CacheOrigin, HttpStore, MountOptions, MountSession, Policy};
use granary_core::identity::WriterIdentity;
use granary_core::root::{Timestamp, VolumeName};
use granary_net::alpn::ALPN_HTTP11;
use granary_server::EXIT_DRAINED;
use granary_store::crypto::SigningKey;
use output::CommandExt as _;
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use http_request::max_seq_request;
use process::ChildGuard;
use rust_log::{MALFORMED_RUST_LOG, assert_malformed_rust_log_refused};
use scratch::scratch;
use server_command::memory_server_command;
use stderr::{StderrDrain, captured};
use tls::{HOST, connect as tls_connect, connector as tls_connector, mint_into};
use wire_snapshot::request_server_snapshot;

/// The wall bound for readiness, traffic, and stderr waits, and the default exit wait.
const WALL_BOUND: Duration = Duration::from_secs(10);

/// Observe the child before signaling. An idle child must stay alive;
/// an admitted upload must leave the connection open and silent.
const SETTLE: Duration = Duration::from_millis(400);

/// More warnings than `sink::QUEUE_LINES` (1,024) plus the writer's in-flight line.
const TLS_BURST: usize = 2048;

#[test]
fn sigterm_drains_the_shipped_binary() {
    drains_on("TERM", &[]);
}

/// The explicit serving verb reaches readiness and the normal signal drain.
#[test]
fn sigterm_drains_the_explicit_serve_command() {
    drains_on("TERM", &["serve"]);
}

/// Stop the shipped server while a read-only mount session's runtime is parked.
#[test]
fn sigterm_drains_with_an_idle_read_only_mount_session() {
    let dir = scratch("binary-signals-idle-mount");
    let source = scratch("binary-signals-idle-mount-source");
    let cache = scratch("binary-signals-idle-mount-cache");
    std::fs::write(source.path().join("file"), b"mount data").expect("source file");
    let (chain, key) = mint_into(dir.path());
    let cert = CertificateDer::from_pem_file(&chain).expect("server certificate");
    let pin = granary_net::pin::spki_digest(&cert).expect("server pin");
    let mut command = memory_server_command(&chain, &key);
    command.env(
        granary_server::config::ENV_ALLOW_UNAUTHENTICATED_WRITES,
        "true",
    );
    let mut child = spawn_with_stderr(&mut command, Stdio::piped());
    let log = Arc::new(Mutex::new(String::new()));
    let (addr, finished) = read_readiness(&mut child, &log);

    let endpoint = format!("https://{addr}");
    let volume = VolumeName::from_bytes(b"idle-mount").expect("volume");
    let signer = SigningKey::from_seed(&[3; 32]).expect("test signer");
    let store = granary_client::Store::open(&dir.path().join("store")).expect("publisher store");
    {
        let publisher = HttpStore::new(&endpoint, vec![pin], &AmbientNetwork).expect("publisher");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("publisher runtime");
        let summary = runtime
            .block_on(granary_client::publish(
                &publisher,
                &store,
                source.path(),
                &volume,
                &signer,
                &WriterIdentity::from_bytes([1; 16]),
                Timestamp { secs: 1, nanos: 0 },
                Policy::default(),
            ))
            .expect("seed the volume");
        assert_eq!(summary.seq, 1);
    }

    let root_key = *signer.public_key();
    let remote = HttpStore::new(&endpoint, vec![pin], &AmbientNetwork).expect("mount store");
    let origin = CacheOrigin {
        endpoint_url: endpoint,
        pin_set_digest: CacheOrigin::pin_set_digest(&[pin]),
        root_key_id: Some(CacheOrigin::root_key_digest(&root_key)),
    };
    let session = MountSession::open(
        remote,
        volume,
        Some(Box::new(root_key)),
        None,
        false,
        None,
        cache.path(),
        1_073_741_824,
        &origin,
        MountOptions::default(),
        &mut Vec::new(),
    )
    .expect("read-only mount session");

    signal::require_delivery(&child.0, "TERM");
    // Allow for real-time scheduling delays on busy CI workers while still
    // requiring exit before the server's ten-second drain deadline.
    let status = signal::require_exit(&mut child, Duration::from_secs(5), || captured(&log));
    drop(session);
    assert_eq!(status.code(), Some(EXIT_DRAINED), "{}", captured(&log));
    finished.require_eof(WALL_BOUND, &log, "");
}

#[test]
fn sigint_drains_the_shipped_binary() {
    drains_on("INT", &[]);
}

#[test]
fn memory_fixture_reaches_log_validation() -> io::Result<()> {
    let dir = scratch("binary-memory-log-validation");
    let (chain, key) = mint_into(dir.path());
    let output = memory_server_command(&chain, &key)
        .env("RUST_LOG", MALFORMED_RUST_LOG)
        .guarded_output()?;
    assert_malformed_rust_log_refused(output.status, &String::from_utf8_lossy(&output.stderr));
    Ok(())
}

#[test]
fn stderr_pipe_fill_reaches_kernel_backpressure() -> io::Result<()> {
    let dir = scratch("binary-signals-pipe-fill");
    let (_reader, mut writer, _child_writer) = stderr_pipe::open(&dir.path().join("stderr"))?;
    let filled = stderr_pipe::fill(&mut writer);
    assert!(filled >= 4096);
    stderr_pipe::assert_full(&mut writer);
    Ok(())
}

/// Failed TLS handshakes log a warning with readable stderr. With stderr
/// held full through SIGTERM, the server still drains after a burst of failures.
#[test]
fn sigterm_drains_with_stderr_backpressured() {
    let dir = scratch("binary-signals-backpressure");
    let (chain, key) = mint_into(dir.path());
    let mut command = memory_server_command(&chain, &key);
    drain_on_sigterm(&mut command, StderrMode::Readable, 1, None);
    drain_on_sigterm(&mut command, StderrMode::Blocked, TLS_BURST, Some(&chain));
}

#[test]
fn tls_warning_reports_log_loss_after_stderr_resumes() {
    let (_dir, mut command) = signal_fixture("binary-signals-log-loss");
    drain_on_sigterm(&mut command, StderrMode::Resume, TLS_BURST, None);
}

#[tokio::test(start_paused = true)]
async fn resumed_stderr_waits_for_two_tls_warning_lines() {
    const WARNING: &str = concat!(
        r#"{"level":"WARN","fields":{"message":"tls handshake failed"}}"#,
        "\n"
    );

    let log = Arc::new(Mutex::new(WARNING.to_owned()));
    let mut wait = std::pin::pin!(wait_for_tls_warnings(&log, StderrMode::Resume));
    let mut context = Context::from_waker(Waker::noop());
    assert!(
        wait.as_mut().poll(&mut context).is_pending(),
        "one warning may be the writer's in-flight line"
    );

    log.lock().expect("stderr log").push_str(WARNING);
    wait.await;
}

/// Exercise both runtime logging and the direct snapshot refusal with a full pipe.
#[test]
fn sigterm_drains_with_stderr_backpressured_and_a_refused_wire_snapshot() {
    let dir = scratch("binary-signals-backpressure-wire-snapshot");
    let (mut command, chain, snapshot_dest) = refused_snapshot_command(dir.path());
    drain_on_sigterm(&mut command, StderrMode::Blocked, 32, Some(&chain));
    assert_eq!(
        std::fs::read(&snapshot_dest).expect("planted snapshot"),
        PLANTED_SNAPSHOT
    );
}

#[test]
fn sigterm_reports_a_refused_wire_snapshot_with_stderr_drained() {
    const REFUSAL: &str = "wire-snapshot not written: the wire-snapshot destination already exists";

    let dir = scratch("binary-signals-readable-wire-snapshot");
    let (mut command, _, snapshot_dest) = refused_snapshot_command(dir.path());
    let stderr = drain_on_sigterm(&mut command, StderrMode::Readable, 0, None);
    assert!(
        stderr.lines().any(|line| line == REFUSAL),
        "missing {REFUSAL:?} in:\n{stderr}"
    );
    assert_eq!(
        std::fs::read(&snapshot_dest).expect("planted snapshot"),
        PLANTED_SNAPSHOT
    );
}

const PLANTED_SNAPSHOT: &[u8] = b"planted before the server ever starts";

fn refused_snapshot_command(dir: &Path) -> (Command, PathBuf, PathBuf) {
    let (chain, key) = mint_into(dir);
    let snapshot_dest = dir.join("wire-snapshot.json");
    std::fs::write(&snapshot_dest, PLANTED_SNAPSHOT)
        .unwrap_or_else(|error| panic!("planting {}: {error}", snapshot_dest.display()));
    let mut command = memory_server_command(&chain, &key);
    request_server_snapshot(&mut command, &snapshot_dest, "run-1");
    (command, chain, snapshot_dest)
}

fn signal_fixture(label: &str) -> (scratch::ScratchDir, Command) {
    let dir = scratch(label);
    let (chain, key) = mint_into(dir.path());
    (dir, memory_server_command(&chain, &key))
}

#[derive(Clone, Copy, Debug)]
enum StderrMode {
    Readable,
    Blocked,
    Resume,
}

fn drain_on_sigterm(
    command: &mut Command,
    stderr_mode: StderrMode,
    tls_attempts: usize,
    probe_trust: Option<&Path>,
) -> String {
    let backpressured = !matches!(stderr_mode, StderrMode::Readable);
    let dir = scratch("binary-signals-stderr");
    let (reader, writer, child_writer) = stderr_pipe::open(&dir.path().join("stderr"))
        .unwrap_or_else(|error| panic!("opening stderr FIFO: {error}"));
    // Keep a reader for the residue while the diagnostics reader stays paused.
    let residue_reader = matches!(stderr_mode, StderrMode::Blocked).then(|| {
        reader
            .try_clone()
            .unwrap_or_else(|error| panic!("cloning the stderr reader: {error}"))
    });
    let mut writer = backpressured.then_some(writer);
    let mut child = spawn_with_stderr(command, Stdio::from(child_writer));
    // Release the parent's copy so the readable run can see EOF on exit.
    command.stderr(Stdio::null());
    let (hold, paused) = mpsc::channel();
    let log = Arc::new(Mutex::new(String::new()));
    let (addr, finished) =
        shipped_readiness::read(reader, &log, WALL_BOUND, backpressured.then_some(paused));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("TLS probe runtime: {error}"));

    let filled = writer.as_mut().map_or(0, stderr_pipe::fill);
    let probe = runtime.block_on(async {
        tokio::time::timeout(WALL_BOUND, async {
            if tls_attempts != 0 {
                send_bad_tls_traffic(addr, tls_attempts).await;
            }
            match probe_trust {
                Some(trust) => probe_with_full_stderr(addr, trust).await.map(Some),
                None => Ok(None),
            }
        })
        .await
    });
    if tls_attempts != 0 && !backpressured {
        runtime.block_on(wait_for_tls_warnings(&log, stderr_mode));
    }
    wait_until_parked(&mut child, &log);
    if let Some(writer) = &mut writer {
        stderr_pipe::assert_full(writer);
    }
    if matches!(stderr_mode, StderrMode::Resume) {
        drop(writer.take());
        hold.send(())
            .unwrap_or_else(|error| panic!("resuming the stderr reader: {error}"));
        runtime.block_on(async {
            wait_for_tls_warnings(&log, stderr_mode).await;
            send_bad_tls_traffic(addr, 1).await;
            wait_for_stderr(&log, "a TLS warning with a log-loss annotation", |stderr| {
                stderr
                    .lines()
                    .zip(stderr.lines().skip(1))
                    .any(|(line, next)| {
                        is_tls_warning(next)
                            && line
                                .strip_prefix("[lossy log sink: ")
                                .and_then(|count| {
                                    count.strip_suffix(" line(s) dropped under backpressure]")
                                })
                                .and_then(|count| count.parse::<usize>().ok())
                                .is_some_and(|count| count > 0)
                    })
            })
            .await;
        });
    }
    signal::require_delivery(&child.0, "TERM");

    let status = signal::require_exit(&mut child, WALL_BOUND, || captured(&log));
    assert_eq!(status.code(), Some(EXIT_DRAINED), "{}", captured(&log));
    let response = probe
        .unwrap_or_else(|_| panic!("runtime traffic timed out with stderr {stderr_mode:?}"))
        .unwrap_or_else(|error| panic!("runtime request with a full stderr pipe: {error}"));
    if let Some(status) = response {
        assert_eq!(&status, NOT_FOUND_STATUS);
    }
    if let Some(mut reader) = residue_reader {
        drop(writer);
        let mut residue = Vec::new();
        reader
            .read_to_end(&mut residue)
            .unwrap_or_else(|error| panic!("reading stderr residue: {error}"));
        assert!(
            residue.len() >= filled,
            "only {} bytes remained from a {filled}-byte pipe fill",
            residue.len()
        );
    } else {
        finished.require_eof(WALL_BOUND, &log, "");
    }
    drop(hold);
    captured(&log)
}

const NOT_FOUND_STATUS: &[u8] = b"HTTP/1.1 404 ";

async fn probe_with_full_stderr(
    addr: SocketAddr,
    trust: &Path,
) -> io::Result<[u8; NOT_FOUND_STATUS.len()]> {
    let mut stream = tls_connect(addr, &tls_connector(trust, ALPN_HTTP11)).await?;
    // The handler emits its served event before writing the response.
    stream.write_all(&max_seq_request()).await?;
    let mut status = [0; NOT_FOUND_STATUS.len()];
    stream.read_exact(&mut status).await?;
    Ok(status)
}

async fn send_bad_tls_traffic(addr: SocketAddr, attempts: usize) {
    assert!(
        addr.ip().is_loopback(),
        "expected a loopback address: {addr}"
    );
    tokio::time::timeout(WALL_BOUND, async {
        for _ in 0..attempts {
            let mut stream = tokio::net::TcpStream::connect(addr).await?;
            stream.write_all(b"this is not a client hello").await?;
            stream.shutdown().await?;
            // Wait for the peer to close before opening the next connection.
            if let Err(error) = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await
                && error.kind() != io::ErrorKind::ConnectionReset
            {
                return Err(error);
            }
        }
        Ok(())
    })
    .await
    .unwrap_or_else(|_| {
        panic!("{attempts} failed TLS handshakes did not finish within {WALL_BOUND:?}")
    })
    .unwrap_or_else(|error| panic!("sending bad TLS traffic: {error}"));
}

fn is_tls_warning(line: &str) -> bool {
    line.contains(r#""level":"WARN""#) && line.contains(r#""message":"tls handshake failed""#)
}

async fn wait_for_tls_warnings(log: &Arc<Mutex<String>>, stderr_mode: StderrMode) {
    let (warnings_to_skip, expected) = if matches!(stderr_mode, StderrMode::Resume) {
        // The first warning may already be in flight. The second proves the
        // writer took another line from the queue, making room for the probe.
        (1, "two TLS handshake warnings after stderr resumed")
    } else {
        (0, "a TLS handshake warning")
    };
    wait_for_stderr(log, expected, |stderr| {
        stderr
            .lines()
            .filter(|line| is_tls_warning(line))
            .nth(warnings_to_skip)
            .is_some()
    })
    .await;
}

async fn wait_for_stderr(log: &Arc<Mutex<String>>, expected: &str, seen: impl Fn(&str) -> bool) {
    tokio::time::timeout(WALL_BOUND, async {
        let mut poll = tokio::time::interval(Duration::from_millis(10));
        while !seen(&captured(log)) {
            poll.tick().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing {expected} within {WALL_BOUND:?}"));
}

/// The wall bound on the upload arm, which must OUTLAST the drain
/// deadline rather than race it: a server that holds the upload runs the
/// deadline out and exits 3, and this bound has to let that happen so the
/// row reads an exit CODE rather than a timeout.
const UPLOAD_WALL_BOUND: Duration = Duration::from_secs(25);

/// A valid `{grain-id}` for the pending upload.
const GRAIN_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[tokio::test(start_paused = true)]
async fn upload_setup_times_out_when_the_transport_stalls() {
    let connect = std::future::pending::<io::Result<tokio::io::DuplexStream>>();
    let error = tokio::time::timeout(WALL_BOUND + SETTLE, start_upload(connect))
        .await
        .expect("upload setup exceeded its own wall bound")
        .expect_err("stalled upload setup must fail");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn buffered_503_is_rejected_before_sigterm() {
    let (mut client, mut peer) = tokio::io::duplex(128);
    peer.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 503 Service Unavailable\r\n\r\n")
        .await
        .expect("buffer the interim and final responses");

    let log = Arc::new(Mutex::new(String::new()));
    let error = hold_upload_open(&mut client, &log)
        .await
        .expect_err("a 503 before SIGTERM must fail the upload probe");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test(start_paused = true)]
async fn pending_upload_sends_a_chunk_without_ending_the_body() {
    let (mut client, mut peer) = tokio::io::duplex(128);
    peer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        .await
        .expect("allow the upload to start");

    let log = Arc::new(Mutex::new(String::new()));
    hold_upload_open(&mut client, &log)
        .await
        .expect("the peer leaves the upload pending");

    let mut received = [0; 22];
    tokio::time::timeout(WALL_BOUND, peer.read_exact(&mut received))
        .await
        .expect("upload did not send a chunk")
        .expect("read the upload chunk");
    assert_eq!(&received, b"10\r\n0123456789abcdef\r\n");
    assert!(
        tokio::time::timeout(SETTLE, peer.read_u8()).await.is_err(),
        "the upload must stay open with no terminating chunk"
    );
}

/// SIGTERM abandons a pending upload with HTTP 503 and exits drained.
/// The body's accept clock is longer than the shutdown deadline.
#[test]
fn sigterm_drains_during_an_in_flight_upload() {
    let dir = scratch("binary-signals-upload");
    let (chain, key) = mint_into(dir.path());

    let mut command = memory_server_command(&chain, &key);
    let snapshot_dest = dir.path().join("wire-snapshot.json");
    request_server_snapshot(&mut command, &snapshot_dest, "run-1");
    // The open upload must reach write admission before shutdown.
    command.env("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", "true");
    let mut child = spawn_with_stderr(&mut command, Stdio::piped());
    let log = Arc::new(Mutex::new(String::new()));
    let (addr, finished) = read_readiness(&mut child, &log);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("parent runtime: {error}"));

    // The connection outlives the shutdown deliberately: the upload must
    // still be in flight when the drain starts, and a client that has gone
    // away is a connection the server could legitimately have finished
    // with.
    let mut held = runtime.block_on(async {
        let mut stream = start_upload(tls_connect(addr, &tls_connector(&chain, ALPN_HTTP11)))
            .await
            .unwrap_or_else(|error| panic!("starting upload to {addr}: {error}"));
        hold_upload_open(&mut stream, &log)
            .await
            .unwrap_or_else(|error| panic!("holding upload open: {error}\n{}", captured(&log)));
        stream
    });

    signal::require_delivery(&child.0, "TERM");

    let status = signal::require_exit(&mut child, UPLOAD_WALL_BOUND, || captured(&log));
    assert_eq!(
        status.code(),
        Some(EXIT_DRAINED),
        "SIGTERM during an in-flight upload must DRAIN, not {status:?} — the \
         accept clock is longer than the drain deadline, so an upload the \
         drain cannot abandon runs that deadline out and forces the exit \
         path that exists for undrained work\n--- binary stderr ---\n{}",
        captured(&log)
    );

    runtime.block_on(require_upload_response(
        &mut held,
        b"HTTP/1.1 503 ",
        "after SIGTERM",
        &log,
    ));

    // The shutdown total retains frames counted before drain canceled the body read.
    let snapshot = std::fs::read_to_string(snapshot_dest).expect("shutdown wire snapshot");
    assert!(
        snapshot
            .lines()
            .any(|line| line.trim() == r#""request_bytes": 16,"#),
        "the server must count the upload's 16-byte chunk:\n{snapshot}"
    );
    assert!(
        snapshot
            .lines()
            .any(|line| line.trim() == r#""requests_with_body": 1,"#),
        "the upload must reach accept_body before shutdown:\n{snapshot}"
    );

    finished.require_eof(WALL_BOUND, &log, "");
    drop(held);
    drop(runtime);
}

async fn start_upload<S: AsyncWrite + Unpin>(
    connect: impl Future<Output = io::Result<S>>,
) -> io::Result<S> {
    tokio::time::timeout(WALL_BOUND, async {
        let mut stream = connect.await?;
        let head = format!(
            "PUT /bin/{GRAIN_ID} HTTP/1.1\r\nhost: {HOST}\r\ntransfer-encoding: chunked\r\n\
             expect: 100-continue\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
        Ok(stream)
    })
    .await?
}

async fn hold_upload_open(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    log: &Arc<Mutex<String>>,
) -> io::Result<()> {
    // Hyper sends 100 Continue when the handler first polls the body.
    require_upload_response(
        stream,
        b"HTTP/1.1 100 Continue\r\n\r\n",
        "before SIGTERM",
        log,
    )
    .await;
    tokio::time::timeout(WALL_BOUND, async {
        stream.write_all(b"10\r\n0123456789abcdef\r\n").await?;
        stream.flush().await
    })
    .await??;

    // An already buffered final response would also be readable after exit.
    match tokio::time::timeout(SETTLE, stream.read_u8()).await {
        Err(_) => Ok(()),
        Ok(Err(error)) => Err(error),
        Ok(Ok(byte)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected upload response before SIGTERM (first byte {byte:#04x})"),
        )),
    }
}

async fn require_upload_response(
    stream: &mut (impl AsyncRead + Unpin),
    expected: &[u8],
    phase: &str,
    log: &Arc<Mutex<String>>,
) {
    let mut prefix = vec![0; expected.len()];
    tokio::time::timeout(WALL_BOUND, stream.read_exact(&mut prefix))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "no upload response {phase} within {WALL_BOUND:?}\n{}",
                captured(log)
            )
        })
        .unwrap_or_else(|error| panic!("reading the upload response {phase}: {error}"));
    assert_eq!(
        prefix,
        expected,
        "unexpected upload response {phase}: {:?}\n{}",
        String::from_utf8_lossy(&prefix),
        captured(log)
    );
}

/// Wait for readiness and a live child before delivering the signal.
fn drains_on(signal: &str, args: &[&str]) {
    let (_dir, mut command) = signal_fixture(&format!("binary-signals-{signal}"));
    command.args(args);
    let mut child = spawn_with_stderr(&mut command, Stdio::piped());
    let log = Arc::new(Mutex::new(String::new()));
    let (_, finished) = read_readiness(&mut child, &log);

    wait_until_parked(&mut child, &log);

    signal::require_delivery(&child.0, signal);

    let status = signal::require_exit(&mut child, WALL_BOUND, || captured(&log));
    assert_eq!(
        status.code(),
        Some(EXIT_DRAINED),
        "SIG{signal} must drain the binary clean, not {status:?}\n\
         --- binary stderr ---\n{}",
        captured(&log)
    );
    finished.require_eof(WALL_BOUND, &log, "");
}

#[track_caller]
fn wait_until_parked(child: &mut ChildGuard, log: &Arc<Mutex<String>>) {
    // A spurious startup shutdown can leave a zombie with a clean exit code
    // that still accepts kill(1). Allow time for that early exit to surface.
    let parked = signal::require_running(child, SETTLE, |status| {
        format!(
            "the binary exited {status:?} before it received any signal\n\
             --- binary stderr ---\n{}",
            captured(log)
        )
    });
    if let Err(error) = parked {
        panic!("{error}");
    }
}

fn spawn_with_stderr(command: &mut Command, stderr: Stdio) -> ChildGuard {
    ChildGuard(
        command
            // A pipe nobody drains could block the child.
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap_or_else(|error| panic!("spawning the binary: {error}")),
    )
}

fn read_readiness(child: &mut ChildGuard, log: &Arc<Mutex<String>>) -> (SocketAddr, StderrDrain) {
    let Some(stderr) = child.0.stderr.take() else {
        panic!("the binary was spawned without a stderr pipe")
    };
    shipped_readiness::read(stderr, log, WALL_BOUND, None)
}
