// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SHIPPED binary reads the store schema and threads the seam-dispatch
//! deadline into its service, and refuses malformed startup configuration.
//!
//! **A unit-tested `store_from_env` that `main.rs` never calls passes
//! every row in `src/config.rs` and serves nothing.** That is the whole
//! reason this file drives `CARGO_BIN_EXE_granary-server` rather than the
//! library: what is under test is the WIRING — that the composition root
//! asks `config` for the store at all, and that the deadline it gets back
//! reaches the service it builds. Neither fact is visible from inside the
//! crate, and both are exactly what a refactor drops silently.
//!
//! The unshielded `s3:` server starts and signals readiness even if the
//! endpoint never answers. This lets the test verify refusal at the request
//! dispatch deadline. Shielded startup verifies the release before binding.
//!
//! **The endpoint is a listener THIS TEST owns, which accepts and then
//! says nothing.** Not an unroutable address: a blackholed IP depends on
//! the machine's routing table (offline, it is an instant
//! `EHOSTUNREACH`), and a refused port fails fast enough that
//! `object_store`'s retry budget can expire well inside thirty seconds.
//! A socket that is accepted and never answered is a stall this file
//! creates rather than hopes for.
//!
//! **BOTH a read and a write, because they take different routes out of
//! the store.** `object_store`'s retry loop re-runs an idempotent
//! request on its own expiry and gives up on a non-idempotent one
//! (`client/retry.rs`, the `HttpErrorKind::Timeout` arm). A listing is a
//! safe method and is retried, so the seam call stays pending and the dispatch deadline
//! answers; a conditional `PUT` — which is every write this server makes
//! — is marked `idempotent(false)` by `aws/mod.rs`, so its single
//! attempt ERRORS and whatever the store says becomes the wire status.
//! At `object_store` 0.14.1's INHERITED default the store's per-request
//! clock was thirty seconds, the same figure as
//! [`STORE_DISPATCH_DEADLINE`], and the tie went to the inner future:
//! **MEASURED, 2026-08-19**, the write arm returned `HTTP/1.1 500
//! Internal Server Error` with `granary-error: internal` after 30.66 s.
//! `STORE_CLIENT_TIMEOUT` pins that clock ABOVE the dispatch deadline,
//! so the dispatch deadline owns the refusal token on both routes — and the
//! write arm below is the row that says so.
//!
//! **The write arm is `PUT meta`, chosen for what it does NOT engage.**
//! §5.10's `503`/`unavailable` has four producers in this server —
//! dispatch-deadline expiry and three others — and a row that cannot tell them
//! apart proves nothing about the dispatch deadline:
//!
//! - the verify permit — `verifies()` is `Operation::PutBin` and
//!   nothing else, so a `PUT meta` never queues for one;
//! - the write budget and the whole-accept clock — both need the
//!   request content to be large or late, and this one is a few dozen
//!   bytes written and flushed in full before the park proof begins;
//! - and mechanically, both of those render `Drain::Overflowed`, which
//!   puts `Connection: close` on the response. Dispatch-deadline expiry renders
//!   `Drained`. **Asserting the header is ABSENT is therefore the
//!   discriminator**, not decoration — and it also enforces the requirement
//!   to answer a stall with a status rather than tearing the connection down.
//!
//! The write arm sends NO `connection: close` of its own for exactly
//! that reason: hyper echoes the request's close token onto the
//! response, which would make the discriminator unreadable.
//!
//! **Both arms run CONCURRENTLY against one server**, on two connections
//! and two OS threads driving the same runtime. The two seam calls stall
//! inside one thirty-second window instead of two, so the file's cost is
//! one deadline rather than the sum of the arms.
//!
//! **The park proof covers the other direction**: an answer arriving in
//! the first seconds would mean the store failed instead of stalling,
//! and the row goes red rather than passing on the wrong `503`. On the
//! write arm it covers one more thing — §5.3 refuses a `{grain-id}` that
//! does not address the body (`Outcome::address_mismatch`) BEFORE the
//! seam and in microseconds, so a stale body here trips the proof rather
//! than passing on a fast `400`.

#![cfg(unix)]

#[path = "support/http_head.rs"]
mod http_head;
#[path = "process/output.rs"]
mod output;
mod process;
#[path = "process/readiness_event.rs"]
mod readiness_event;
#[path = "fixtures/s3_env.rs"]
mod s3_env;
#[path = "support/scratch.rs"]
mod scratch;
#[path = "fixtures/server_command.rs"]
mod server_command;
#[path = "shipped_store_config/shield.rs"]
mod shield;
#[path = "process/shipped_readiness.rs"]
mod shipped_readiness;
#[path = "process/child_signal.rs"]
mod signal;
#[path = "process/stderr.rs"]
mod stderr;
#[path = "support/tls.rs"]
mod tls;
#[path = "fixtures/wire_snapshot.rs"]
mod wire_snapshot;

use std::io::{BufReader, Read as _};
use std::net::{SocketAddr, TcpListener, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use granary_core::binfmt::{PackedFrame, encode_bin};
use granary_core::hash::GrainId;
use granary_server::EXIT_STARTUP_FAILED;
use granary_server::config::{
    ENV_STORE, ENV_STORE_BUCKET, ENV_STORE_ENDPOINT, STORE_DISPATCH_DEADLINE, STORE_MEMORY,
};
use granary_store::codec::GrainCodec;
use http_head::{HeadEnd, read_http_head};
use output::CommandExt as _;
use process::ChildGuard;
use readiness_event::{READY_KEY, listening_address};
use scratch::scratch as scratch_dir;
use server_command::{memory_server_command, server_command};
use signal::send_signal;
use stderr::captured;
use tls::{HOST, connector as tls_connector, mint_into};
use tokio::io::{AsyncBufRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wire_snapshot::{assert_drained_server_snapshot, request_server_snapshot};

/// How long start-to-readiness may take.
const READY_BOUND: Duration = Duration::from_secs(20);

/// How long the request may take: the dispatch deadline's OWN figure plus slack, and the
/// figure is imported rather than restated so a change to the constant
/// cannot leave this bound describing the old one.
const WRITE_BOUND: Duration = Duration::from_secs(STORE_DISPATCH_DEADLINE.as_secs() + 25);

/// The credential in the ambient proxy URL the S3 row sets; it must never
/// appear in the server's output.
const PROXY_SECRET: &str = "proxy-secret-must-not-print";

/// How long the server must demonstrably stay SILENT before the answer
/// is credited to the deadline. A negative bound on an event a correct
/// server does not produce here, so a short value cannot flake — and an
/// instant `500` from a store that errored rather than stalled trips it.
const PARK_PROOF: Duration = Duration::from_secs(3);

/// **The shipped binary opens an `s3:` store and bounds its dispatch.**
#[test]
fn the_shipped_binary_serves_the_s3_form_and_answers_503_on_a_stalled_store() {
    let dir = scratch_dir("shipped-store-config-s3");
    let (chain, key) = mint_into(dir.path());
    let stall = Stall::listening();

    let mut child = ChildGuard(
        s3_server_command(&chain, &key, stall.addr)
            // The `PUT meta` arm must reach the stalled store: without an
            // authority the binary refuses every write unless opted in.
            .env("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", "true")
            // An ambient proxy the store must ignore, carrying a credential
            // the log must never show. The endpoint is plain HTTP, so this is
            // the variable reqwest would read from the child environment.
            .env(
                "HTTP_PROXY",
                format!("http://proxy-user:{PROXY_SECRET}@127.0.0.1:9"),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("spawning the binary: {error}")),
    );

    let Some(stderr) = child.0.stderr.take() else {
        panic!("the binary was spawned without a stderr pipe")
    };
    let log = Arc::new(Mutex::new(String::new()));
    // Wait for the bound address before probing the configured S3 store.
    let (addr, finished) = shipped_readiness::read(stderr, &log, READY_BOUND, None);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("parent runtime: {error}"));

    // The two arms, issued CONCURRENTLY on their own connections so both
    // seam calls stall inside ONE deadline window. `Handle::block_on`
    // from a plain thread drives each future while the runtime's worker
    // threads carry the reactor; `tokio::join!` would be the obvious
    // spelling and is banned workspace-wide, `tokio::spawn`
    // with it.
    let handle = runtime.handle();
    let read_request = max_seq_request();
    let write_request = meta_write_request("v1");
    let (read_arm, write_arm) = std::thread::scope(|threads| {
        let reader =
            threads.spawn(|| handle.block_on(probe(addr, &chain, "GET max-seq", &read_request)));
        let writer =
            threads.spawn(|| handle.block_on(probe(addr, &chain, "PUT meta", &write_request)));
        (joined(reader.join()), joined(writer.join()))
    });

    the_store_went_direct_and_startup_reported_the_proxy(&stall, &log);

    // THE READ ARM FIRST, and it is a REGRESSION row. This path already
    // answered `503` before the client's own clock was pinned, so a
    // failure here says the pin moved something that was not broken.
    let read_seen = read_arm
        .unwrap_or_else(|reason| panic!("{reason}\n--- binary stderr ---\n{}", captured(&log)));
    assert!(
        read_seen.starts_with("HTTP/1.1 503 "),
        "a store that never answers is §5.10's refusing load, not {read_seen:?}\n\
         --- binary stderr ---\n{}",
        captured(&log)
    );
    assert!(
        read_seen
            .to_ascii_lowercase()
            .contains("granary-error: unavailable"),
        "the §8.2 token must be `unavailable`: {read_seen:?}"
    );

    // THE WRITE ARM must also report the stalled store as unavailable.
    let write_seen = write_arm
        .unwrap_or_else(|reason| panic!("{reason}\n--- binary stderr ---\n{}", captured(&log)));
    assert!(
        write_seen.starts_with("HTTP/1.1 503 "),
        "a write against a store that never answers is §5.10's refusing \
         load — `unavailable` (retry later), never `internal` (this server \
         has a defect). Got {write_seen:?}; the read arm saw {read_seen:?}\n\
         --- binary stderr ---\n{}",
        captured(&log)
    );
    assert!(
        write_seen
            .to_ascii_lowercase()
            .contains("granary-error: unavailable"),
        "the §8.2 token must be `unavailable`: {write_seen:?}"
    );
    // THE DISCRIMINATOR: a stall gets a status. Dispatch-deadline expiry renders
    // `Drain::Drained`; the write budget, the whole-accept clock and
    // every other over-cap refusal render `Drain::Overflowed`, which puts
    // `Connection: close` on the response. Its absence is what says this
    // `503` came from the deadline and not from a shed — and that the
    // answer to a stall is a STATUS rather than a tear-down.
    assert!(
        !write_seen.to_ascii_lowercase().contains("\r\nconnection:"),
        "`Connection: close` means the answer came from an over-cap drain \
         (the write budget or the accept clock), not from the dispatch deadline — and a \
         tear-down is not how a stall is answered: \
         {write_seen:?}"
    );

    stop_s3_child(&mut child, "TERM", &log);
    finished.require_eof(READY_BOUND, &log, "--- binary stderr ---\n");
    drop(runtime);
    drop(stall);
}

fn stop_s3_child(child: &mut ChildGuard, signal: &str, log: &Arc<Mutex<String>>) {
    signal::require_delivery(&child.0, signal);
    let _status = signal::require_exit(child, READY_BOUND, || captured(log));
}

#[test]
fn s3_fixture_refuses_failed_signal_delivery() {
    let mut child = ChildGuard(
        Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap_or_else(|error| panic!("spawning the signal fixture: {error}")),
    );
    let log = Arc::new(Mutex::new(String::new()));
    let failure = std::panic::catch_unwind(move || stop_s3_child(&mut child, "NOT-A-SIGNAL", &log))
        .expect_err("a rejected signal must fail fixture shutdown");
    let message = failure.downcast_ref::<String>().expect("signal diagnostic");
    assert!(message.contains("/bin/kill -NOT-A-SIGNAL"), "{message}");
    assert!(message.contains("failed:"), "{message}");
}

/// **An unknown discriminant refuses to start, naming the variable.**
///
/// The binary must refuse an unknown store form, so this test drives
/// the process entry point with `GRANARY_STORE=disk:`.
#[test]
fn an_unknown_store_form_refuses_to_start_naming_the_variable() {
    let dir = scratch_dir("shipped-store-config-unknown");
    let (chain, key) = mint_into(dir.path());

    // Bound the wait so a binary that accepts the unknown form fails the test promptly.
    let output = output::output_within(
        server_command(&chain, &key).env(ENV_STORE, "disk:"),
        READY_BOUND,
    )
    .unwrap_or_else(|error| panic!("running the binary: {error}"));
    let status = output.status;
    assert_eq!(
        status.code(),
        Some(EXIT_STARTUP_FAILED),
        "a store form this build cannot open is a startup refusal, not {status:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(ENV_STORE),
        "the refusal must name the variable at fault: {stderr}"
    );
    assert!(
        stderr.contains("disk:"),
        "and the value it carried: {stderr}"
    );
}

#[test]
fn unshielded_startup_checks_the_store_before_wire_settings() -> std::io::Result<()> {
    let dir = scratch_dir("shipped-wire-snapshot-store-precedence");
    let (chain, key) = mint_into(dir.path());
    assert_startup_refusal(
        server_command(&chain, &key).env("GRANARY_WIRE_RUN_ID", "incomplete-wire-trio"),
        "startup failed: GRANARY_STORE is not set; it names the store form, \"memory:\" or \"s3:\"",
    )
}

#[test]
fn unshielded_startup_checks_the_s3_endpoint_before_wire_settings() -> std::io::Result<()> {
    let dir = scratch_dir("shipped-wire-snapshot-endpoint-precedence");
    let (chain, key) = mint_into(dir.path());
    let endpoint = "file://127.0.0.1:9/fixture-path?token=fixture-query-token";
    let stderr = startup_refusal(
        server_command(&chain, &key)
            .envs(s3_env::settings(endpoint))
            .env("GRANARY_WIRE_RUN_ID", "incomplete-wire-trio"),
    )?;
    for marker in ["127.0.0.1:9", "fixture-path", "fixture-query-token"] {
        assert!(!stderr.contains(marker), "endpoint echoed at startup");
    }
    let reason = "startup failed: GRANARY_STORE_ENDPOINT carries no scheme this build can open";
    let reported = stderr.lines().any(|line| line.starts_with(reason));
    assert!(reported, "{stderr}");
    Ok(())
}

#[test]
fn unshielded_shutdown_at_readiness_writes_wire_snapshot() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = scratch_dir("shipped-unshielded-wire-snapshot");
    let (chain, key) = mint_into(dir.path());
    let snapshot = dir.path().join("wire-snapshot.json");
    let run_id = "unshielded-readiness-drain";
    let server = spawn_ready_server(
        request_server_snapshot(&mut memory_server_command(&chain, &key), &snapshot, run_id),
        READY_BOUND,
    )?;
    assert_snapshot_after_sigterm(server, &snapshot, run_id, Duration::ZERO, 0)?;
    Ok(())
}

struct ReadyServer {
    child: ChildGuard,
    addr: SocketAddr,
    log: Arc<Mutex<String>>,
}

fn spawn_ready_server(command: &mut Command, bound: Duration) -> std::io::Result<ReadyServer> {
    let mut child = ChildGuard(
        command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let stderr = child
        .0
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("the binary was spawned without a stderr pipe"))?;
    let log = Arc::new(Mutex::new(String::new()));
    let (addr, _finished) = shipped_readiness::read(stderr, &log, bound, None);
    Ok(ReadyServer { child, addr, log })
}

const SIGNAL_SETTLE: Duration = Duration::from_millis(400);

fn require_running_before_signal(child: &mut ChildGuard) -> std::io::Result<()> {
    require_running_for(child, SIGNAL_SETTLE)
}

fn require_running_for(child: &mut ChildGuard, settle: Duration) -> std::io::Result<()> {
    // Signal delivery can succeed for an exited, unreaped child.
    if let Some(status) = child.wait_within(settle)? {
        return Err(std::io::Error::other(format!(
            "the binary exited {status} before the signal"
        )));
    }
    Ok(())
}

#[track_caller]
fn assert_sigterm_drained(child: ChildGuard, log: &Mutex<String>) -> std::io::Result<()> {
    assert_sigterm_drained_with(child, log, SIGNAL_SETTLE, || Ok(()))
}

#[track_caller]
fn assert_sigterm_drained_with(
    mut child: ChildGuard,
    log: &Mutex<String>,
    settle: Duration,
    before_signal: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    require_running_for(&mut child, settle)?;
    before_signal()?;
    signal::send(&child.0, "TERM").map_err(|error| {
        std::io::Error::new(error.kind(), format!("{error}\n{}", captured(log)))
    })?;
    assert_eq!(
        signal::require_exit(&mut child, READY_BOUND, || captured(log)).code(),
        Some(granary_server::EXIT_DRAINED),
        "{}",
        captured(log)
    );
    Ok(())
}

#[test]
fn sigterm_drain_rejects_a_child_that_already_exited_cleanly() -> std::io::Result<()> {
    let mut child = ChildGuard(
        Command::new("/bin/sh")
            .env_clear()
            .args(["-c", "exit 0"])
            .stdout(Stdio::piped())
            .spawn()?,
    );
    // Observe the exit's pipe closure without reaping the child or releasing its PID.
    let mut stdout = child.0.stdout.take().expect("piped child stdout");
    std::io::copy(&mut stdout, &mut std::io::sink())?;
    let error = assert_sigterm_drained(child, &Mutex::new(String::new()))
        .expect_err("a clean exit before SIGTERM does not prove drain");
    assert!(error.to_string().contains("before the signal"), "{error}");
    Ok(())
}

#[track_caller]
fn assert_snapshot_after_sigterm(
    ReadyServer { child, addr, log }: ReadyServer,
    snapshot: &Path,
    run_id: &str,
    settle: Duration,
    response_bytes: u64,
) -> std::io::Result<()> {
    assert_sigterm_drained_with(child, &log, settle, || {
        assert!(
            !snapshot.try_exists()?,
            "wire snapshot already exists before SIGTERM\n{}",
            captured(&log)
        );
        Ok(())
    })?;
    let wire = std::fs::read_to_string(snapshot).unwrap_or_else(|error| {
        panic!(
            "clean drain did not write the wire snapshot: {error}\n{}",
            captured(&log)
        )
    });
    assert_drained_server_snapshot(&wire, run_id, addr, response_bytes);
    Ok(())
}

#[tokio::test]
async fn rejects_malformed_rust_log_before_readiness() {
    let dir = scratch_dir("binary-rust-log");
    let (chain, key) = mint_into(dir.path());
    let connector = tls_connector(&chain);
    let reserved = TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|error| panic!("reserve a loopback address: {error}"));
    let addr = reserved
        .local_addr()
        .unwrap_or_else(|error| panic!("reserved address: {error}"));
    drop(reserved);

    let stderr = dir.path().join("stderr");
    for (value, rejects) in [
        (Some("probe=debug"), false),
        (Some("probe=debug,other=notalevel"), true),
        (Some("probe=debug, é=notalevel"), true),
        (None, false),
    ] {
        let mut command = memory_server_command(&chain, &key);
        command
            .env("GRANARY_LISTEN", addr.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(
                std::fs::File::create(&stderr)
                    .unwrap_or_else(|error| panic!("open fixture stderr: {error}")),
            );
        if let Some(value) = value {
            command.env("RUST_LOG", value);
        } else {
            command.env_remove("RUST_LOG");
        }
        let mut child = process::ChildGuard(
            command
                .spawn()
                .unwrap_or_else(|error| panic!("spawn server with RUST_LOG={value:?}: {error}")),
        );
        let status = tokio::time::timeout(
            READY_BOUND,
            wait_for_tls_or_exit(&mut child, addr, &connector),
        )
        .await
        .unwrap_or_else(|_| panic!("RUST_LOG={value:?}: server neither became ready nor exited"));
        let log = std::fs::read_to_string(&stderr)
            .unwrap_or_else(|error| panic!("read fixture stderr: {error}"));
        if rejects {
            let status = status.unwrap_or_else(|| {
                panic!("RUST_LOG={value:?} reached readiness\n{log}");
            });
            assert_eq!(status.code(), Some(EXIT_STARTUP_FAILED), "{log}");
            assert!(log.contains("malformed RUST_LOG"), "{log}");
            assert!(!log.contains(READY_KEY), "{log}");
        } else {
            assert!(
                status.is_none(),
                "RUST_LOG={value:?} exited: {status:?}\n{log}"
            );
        }
    }
}

/// `probe=debug` filters out the readiness log. Use the fixture certificate
/// to authenticate the listener on the released loopback port.
async fn wait_for_tls_or_exit(
    child: &mut process::ChildGuard,
    addr: SocketAddr,
    connector: &TlsConnector,
) -> Option<ExitStatus> {
    let mut poll = tokio::time::interval(Duration::from_millis(10));
    loop {
        poll.tick().await;
        // Bound each handshake so a listener without the fixture certificate
        // cannot prevent the child exit check.
        if let Ok(Ok(_stream)) =
            tokio::time::timeout(Duration::from_millis(100), tls::connect(addr, connector)).await
        {
            return None;
        }
        if let Some(status) = child
            .0
            .try_wait()
            .unwrap_or_else(|error| panic!("poll server exit: {error}"))
        {
            return Some(status);
        }
    }
}

/// An out-of-vocabulary `GRANARY_WIRE_ROLE` must be reported before
/// listener setup. Both settings are invalid so the diagnostic identifies
/// which validation ran first.
#[test]
fn a_role_outside_the_closed_vocabulary_refuses_to_start_before_serving() {
    let dir = scratch_dir("shipped-wire-snapshot-bad-role");
    let (chain, key) = mint_into(dir.path());
    let snapshot_dest = dir.path().join("wire-snapshot.json");

    let mut command = memory_server_command(&chain, &key);
    request_server_snapshot(&mut command, &snapshot_dest, "run-1");
    let stderr = wire_refusal_before_listening(command.env("GRANARY_WIRE_ROLE", "not-a-real-role"));
    assert!(
        stderr.contains("GRANARY_WIRE_RUN_ID") || stderr.contains("GRANARY_WIRE_ROLE"),
        "the refusal must name the trio at fault: {stderr}"
    );
    assert!(
        stderr.contains("not-a-real-role"),
        "and the value that failed the closed vocabulary: {stderr}"
    );
    assert!(
        !snapshot_dest.exists(),
        "a startup refusal must create no snapshot file — the request \
         never reached write_server_snapshot, and nothing should have \
         written to this path at all"
    );
}

/// **`GRANARY_ALLOW_UNAUTHENTICATED_WRITES` takes `true` or `false` and
/// nothing else.** A misspelled value must not fall back to either
/// meaning: silently read-only would break a trusted loopback publisher,
/// and silently writable would open the store to every TLS peer.
#[test]
fn a_malformed_unauthenticated_writes_value_refuses_to_start_before_serving() {
    let dir = scratch_dir("shipped-unauthenticated-writes-bad-value");
    let (chain, key) = mint_into(dir.path());
    let output = memory_server_command(&chain, &key)
        .env("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", "yes")
        .guarded_output()
        .unwrap_or_else(|error| panic!("running the binary: {error}"));
    assert_eq!(
        output.status.code(),
        Some(EXIT_STARTUP_FAILED),
        "a malformed GRANARY_ALLOW_UNAUTHENTICATED_WRITES must refuse startup: {:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("GRANARY_ALLOW_UNAUTHENTICATED_WRITES: expected `true` or `false`"),
        "the binary must report the malformed value: {stderr}"
    );
}

/// The shipped binary enforces the no-authority write policy on the wire.
#[test]
fn unauthenticated_storage_writes_require_an_explicit_opt_in() {
    let dir = scratch_dir("shipped-unauthenticated-writes-policy");
    let (chain, key) = mint_into(dir.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("parent runtime: {error}"));
    let root = write_request("/volume/v1/root/00000000000000000001", b"opaque root");
    let grain = b"a single grain";
    let mut codec = GrainCodec::new().unwrap_or_else(|error| panic!("grain codec: {error}"));
    let bin = encode_bin(&[PackedFrame {
        id: GrainId::of(grain),
        frame: codec
            .compress_grain(grain)
            .unwrap_or_else(|error| panic!("compressing grain: {error}")),
    }])
    .unwrap_or_else(|error| panic!("encoding bin: {error}"));
    let bin = write_request(&format!("/bin/{}", GrainId::of(&bin).digest_hex()), &bin);
    let meta = meta_write_request("v1");
    let read = format!(
        "GET {} HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\n\r\n",
        meta_path("v1")
    );

    for (setting, write_status, read_status) in [
        (None, 405, 404),
        (Some("false"), 405, 404),
        (Some("true"), 201, 200),
    ] {
        let mut command = memory_server_command(&chain, &key);
        if let Some(value) = setting {
            command.env("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", value);
        }
        let mut child = ChildGuard(
            command
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|error| panic!("spawning the binary: {error}")),
        );
        let Some(stderr) = child.0.stderr.take() else {
            panic!("the binary was spawned without a stderr pipe");
        };
        let log = Arc::new(Mutex::new(String::new()));
        let (addr, finished) = shipped_readiness::read(stderr, &log, READY_BOUND, None);

        // GET meta must reach the store and find the object only if PUT succeeded.
        for (arm, request, expected_status) in [
            ("PUT bin", bin.as_slice(), write_status),
            ("PUT root", root.as_slice(), write_status),
            ("PUT meta", meta.as_slice(), write_status),
            ("GET meta", read.as_bytes(), read_status),
        ] {
            let response = runtime
                .block_on(tls_request_head(addr, &chain, request))
                .unwrap_or_else(|error| {
                    panic!("{arm} under {setting:?}: {error}\n{}", captured(&log))
                });
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected_status} ")),
                "{arm} under {setting:?} must answer {expected_status}: {response}\n{}",
                captured(&log)
            );
            if expected_status == 405 {
                assert!(
                    response
                        .lines()
                        .any(|line| line.eq_ignore_ascii_case("allow: GET")),
                    "{arm} under {setting:?}: {response}"
                );
            }
            if expected_status == 404 {
                assert!(
                    response
                        .lines()
                        .any(|line| line.eq_ignore_ascii_case("granary-error: not-found")),
                    "{response}"
                );
            }
        }
        drop(child);
        finished.require_eof(READY_BOUND, &log, "--- binary stderr ---\n");
    }
}

fn s3_server_command(chain: &Path, key: &Path, endpoint: SocketAddr) -> Command {
    let mut command = server_command(chain, key);
    command.envs(s3_env::settings(&format!("http://{endpoint}")));
    command
}

#[track_caller]
fn assert_startup_refusal(command: &mut Command, expected: &str) -> std::io::Result<()> {
    let stderr = startup_refusal(command)?;
    assert!(
        stderr.lines().any(|line| line == expected),
        "expected {expected:?}, got:\n{stderr}"
    );
    Ok(())
}

#[track_caller]
fn startup_refusal(command: &mut Command) -> std::io::Result<String> {
    let output = command.guarded_output()?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!stderr.contains(READY_KEY), "{stderr}");
    assert_eq!(output.status.code(), Some(EXIT_STARTUP_FAILED), "{stderr}");
    Ok(stderr)
}

#[test]
fn unshielded_s3_startup_requires_a_bucket_name() -> std::io::Result<()> {
    let dir = scratch_dir("shipped-store-config-missing-bucket");
    let (chain, key) = mint_into(dir.path());
    assert_startup_refusal(
        s3_server_command(&chain, &key, SocketAddr::from(([127, 0, 0, 1], 9)))
            .env_remove(ENV_STORE_BUCKET)
            .env("GRANARY_LISTEN", "127.0.0.1:65536"),
        "startup failed: GRANARY_STORE_BUCKET is not set; GRANARY_STORE=\"s3:\" needs it",
    )
}

#[track_caller]
fn wire_refusal_before_listening(command: &mut Command) -> String {
    // If listener setup runs first, the invalid port wins. This witnesses the
    // order even when an immediate process exit could discard a queued log.
    let output = output::output_within(
        command.env("GRANARY_LISTEN", "127.0.0.1:invalid-port"),
        READY_BOUND,
    )
    .unwrap_or_else(|error| panic!("running the binary: {error}"));
    let stderr = String::from_utf8(output.stderr)
        .unwrap_or_else(|error| panic!("reading binary stderr: {error}"));
    assert_eq!(output.status.code(), Some(EXIT_STARTUP_FAILED), "{stderr}");
    assert!(!stderr.contains(READY_KEY), "announced readiness: {stderr}");
    assert!(
        !stderr.contains("startup failed: GRANARY_LISTEN="),
        "listener setup ran before wire snapshot validation: {stderr}"
    );
    stderr
}

/// `GRANARY_WIRE_SNAPSHOT=""` refuses startup before listener setup and
/// names the invalid setting. `write_server_snapshot` also validates the
/// destination before accessing the filesystem at shutdown.
///
/// The listener address is also invalid. The empty destination must win
/// so this row observes wire validation before listener setup.
#[test]
fn an_empty_wire_snapshot_path_refuses_to_start_before_serving() {
    let dir = scratch_dir("shipped-wire-snapshot-empty-path");
    let workdir = dir
        .path()
        .canonicalize()
        .unwrap_or_else(|error| panic!("resolving {}: {error}", dir.path().display()));
    let (chain, key) = mint_into(&workdir);

    let mut command = memory_server_command(&chain, &key);
    request_server_snapshot(&mut command, Path::new(""), "run-1");
    let stderr = wire_refusal_before_listening(command.current_dir(&workdir));
    assert!(
        stderr.contains("GRANARY_WIRE_SNAPSHOT"),
        "the refusal must name the variable at fault: {stderr}"
    );
    assert!(
        stderr.contains("the wire-snapshot destination path is empty"),
        "the refusal must identify the empty destination: {stderr}"
    );
    // Check for startup side effects in the child's working directory.
    let stray: Vec<_> = std::fs::read_dir(&workdir)
        .unwrap_or_else(|error| panic!("reading {}: {error}", workdir.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .collect();
    assert!(
        stray.iter().all(|name| {
            let name = name.to_string_lossy();
            name == "chain.pem" || name == "key.pem"
        }),
        "a startup refusal must create nothing beyond the fixture's own \
         chain/key files: {stray:?}"
    );
}

/// A `GRANARY_WIRE_SNAPSHOT` that is SET but not
/// valid UTF-8 refuses to start, naming the variable — rather than
/// being read the way `std::env::var(..).ok()` reads it, which maps
/// `VarError::NotUnicode` onto the SAME `None` as a genuinely unset
/// variable. With `GRANARY_WIRE_RUN_ID`/`GRANARY_WIRE_ROLE` both
/// genuinely unset, this is the sharpest form of that conflation: read
/// that way, this exact input lands in the `(None, None, None)` arm and
/// the process runs the WHOLE instrumented run uninstrumented and
/// silent, exiting 0.
#[test]
fn a_non_utf8_wire_snapshot_path_refuses_to_start_naming_the_variable() {
    use std::os::unix::ffi::OsStrExt as _;

    let dir = scratch_dir("shipped-wire-snapshot-non-utf8-path");
    let (chain, key) = mint_into(dir.path());
    // A byte string that is not valid UTF-8 in any encoding: 0xFF and
    // 0xFE are not valid UTF-8 leading or continuation bytes anywhere.
    let bad_path = std::ffi::OsStr::from_bytes(b"/tmp/snapshot-\xff\xfe.json");

    let output = output::output_within(
        memory_server_command(&chain, &key).env("GRANARY_WIRE_SNAPSHOT", bad_path),
        READY_BOUND,
    )
    .unwrap_or_else(|error| panic!("running the binary: {error}"));
    let status = output.status;
    assert_eq!(
        status.code(),
        Some(EXIT_STARTUP_FAILED),
        "a set-but-non-UTF-8 GRANARY_WIRE_SNAPSHOT is a startup refusal, not \
         {status:?} — a process that instead bound a listener and served would \
         mean the byte-lossy variable was silently read as UNSET"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("GRANARY_WIRE_SNAPSHOT"),
        "the refusal must name the variable that is set but unreadable: {stderr}"
    );
    assert!(
        stderr.contains("UTF-8") || stderr.contains("utf-8") || stderr.contains("Utf8"),
        "the refusal should say WHY: {stderr}"
    );
}

/// How many refusals are raced at once.
///
/// **Sized by MEASUREMENT, not by taste.** The regression this row
/// exists to catch — `startup_failure` reverted to `tracing::error!`
/// through the lossy sink — loses the reason on a spawn only when the
/// process exits before the sink's writer thread is scheduled, so ONE
/// spawn under an idle machine catches it about once in two hundred
/// tries. `an_unknown_store_form_refuses_to_start_naming_the_variable`
/// is exactly that one spawn, and it stayed green 30/30 targeted and
/// 5/5 full-suite with the regression applied. Contention is the whole
/// instrument: at this fanout the same revert loses the reason on a
/// large fraction of the spawns, and the assertion is over ALL of them.
///
/// **MEASURED, 2026-08-20**, with the revert applied and this row at
/// thirty-two: 11/32, 23/32 and 23/32 spawns exited
/// [`EXIT_STARTUP_FAILED`] with an empty stderr, on three consecutive
/// runs — a per-spawn loss between a third and three quarters, so the
/// row fails on every attempt rather than most of them. Sixteen would
/// very probably do; thirty-two costs 0.6 s instead of 0.4 s and buys
/// the margin, which matters because the alternative to a reliable
/// failure here is a row that reports the regression as a flake. Over
/// the same twenty runs the single-spawn row above passed 20/20 with
/// the identical revert in place.
const REFUSAL_FANOUT: usize = 32;

/// **Every startup refusal reaches the operator, under CONTENTION.**
///
/// An operator holding exit `2` and an empty stderr cannot tell which
/// variable is wrong — every startup failure exits the same
/// [`EXIT_STARTUP_FAILED`], so on this path the reason string is the
/// only discriminator there is. `main.rs` records the measurement that
/// made the direct write necessary; this is its runnable counterpart,
/// because a measurement living only in a doc comment is a claim the
/// suite cannot re-check.
///
/// **Cheap on purpose.** A bad `GRANARY_STORE` discriminant is refused
/// immediately after the TLS material loads, so each child is a
/// sub-hundred-millisecond process and the whole row costs one batch of
/// them rather than a deadline.
///
/// **Every spawn is asserted, not a quorum.** A row that tolerated one
/// silent refusal would be describing the regression rather than
/// catching it.
#[test]
fn every_startup_refusal_carries_its_reason_under_parallel_spawns() {
    let dir = scratch_dir("shipped-store-config-fanout");
    let (chain, key) = mint_into(dir.path());

    // SPAWNED FIRST, ALL OF THEM, then collected: the children have to
    // contend with each other, which they cannot do if each is waited
    // on before the next starts.
    let mut spawned: Vec<Spawned> = (0..REFUSAL_FANOUT)
        .map(|_| Spawned::refusing(&chain, &key))
        .collect();

    // EACH PIPE ON ITS OWN THREAD, AND EVERY CHILD STAYS HERE.
    // `wait_with_output` would read to EOF and reap in one call — and
    // would move the handle into the thread with it, leaving this row
    // nothing to signal on the timeout branch but pids captured at
    // spawn, an unknown subset of which the collectors have already
    // reaped. Draining the pipe is the half that needs a thread; the
    // reap is this thread's, one child at a time, and only once that
    // child's pipe has ended.
    let (sender, receiver) = mpsc::channel();
    for (index, one) in spawned.iter_mut().enumerate() {
        let stderr = one.stderr();
        let sender = sender.clone();
        let _collector = std::thread::spawn(move || {
            let mut read = Vec::new();
            let outcome = BufReader::new(stderr).read_to_end(&mut read);
            let _delivered = sender.send((index, outcome.map(|_count| read)));
        });
    }
    drop(sender);

    // Bound the pipe wait so the test can report when a child never exits
    // and keeps stderr open. Reading the pipe through EOF before reaping
    // captures any reason still in flight when the child exits.
    let mut collected: Vec<(Vec<u8>, ExitStatus)> = Vec::with_capacity(REFUSAL_FANOUT);
    for _ in 0..REFUSAL_FANOUT {
        match receiver.recv_timeout(READY_BOUND) {
            Ok((index, Ok(stderr))) => {
                let one = spawned.get_mut(index).unwrap_or_else(|| {
                    panic!("a collector reported an index this row never spawned: {index}")
                });
                collected.push((stderr, one.reap()));
            }
            Ok((_index, Err(error))) => panic!("reading a refusing binary's stderr: {error}"),
            Err(expired) => {
                let signalled = kill_unreaped(&mut spawned);
                panic!(
                    "only {} of {REFUSAL_FANOUT} refusals finished within \
                     {READY_BOUND:?}: {expired} (SIGKILLed {} still held)",
                    collected.len(),
                    signalled.len()
                );
            }
        }
    }

    let mut silent = 0_usize;
    let mut wrong_code = 0_usize;
    let mut sample = String::new();
    for (stderr, status) in &collected {
        if status.code() != Some(EXIT_STARTUP_FAILED) {
            wrong_code += 1;
        }
        let stderr = String::from_utf8_lossy(stderr);
        if stderr.contains(ENV_STORE) && stderr.contains("disk:") {
            if sample.is_empty() {
                sample = stderr.into_owned();
            }
        } else {
            silent += 1;
        }
    }
    assert_eq!(
        wrong_code, 0,
        "{wrong_code}/{REFUSAL_FANOUT} spawns exited with something other \
         than EXIT_STARTUP_FAILED"
    );
    // POSITIVE CONTROL: at least one refusal was actually read back, so
    // a row that collected nothing at all cannot report success.
    assert!(
        !sample.is_empty(),
        "no spawn produced a readable refusal, so this row read nothing"
    );
    assert_eq!(
        silent, 0,
        "{silent}/{REFUSAL_FANOUT} spawns exited EXIT_STARTUP_FAILED with no \
         reason on stderr — an operator holding exit 2 and an empty stderr \
         cannot tell which variable is wrong. A refusal that reached the \
         operator looks like: {sample}"
    );
}

/// One spawned child of the fanout row, and the pid it was given.
///
/// **The handle is what a signal goes through; the pid is only ever
/// REPORTED.** `None` once the child has been reaped — see
/// [`kill_unreaped`] for why that distinction is the whole of this type.
#[derive(Debug)]
struct Spawned {
    child: Option<Child>,
    pid: u32,
}

impl Spawned {
    /// A child of the shipped binary that refuses its store discriminant
    /// and exits [`EXIT_STARTUP_FAILED`] in under a hundred
    /// milliseconds.
    fn refusing(chain: &Path, key: &Path) -> Self {
        let child = server_command(chain, key)
            .env(ENV_STORE, "disk:")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("spawning the binary: {error}"));
        let pid = child.id();
        Self {
            child: Some(child),
            pid,
        }
    }

    /// This child's stderr pipe, for a draining thread. The CHILD is not
    /// handed over with it.
    fn stderr(&mut self) -> std::process::ChildStderr {
        self.held()
            .stderr
            .take()
            .unwrap_or_else(|| panic!("the binary was spawned without a stderr pipe"))
    }

    /// Wait for this child, CONSUMING the handle — after which its pid
    /// names nothing this row may signal.
    fn reap(&mut self) -> ExitStatus {
        let mut child = self
            .child
            .take()
            .unwrap_or_else(|| panic!("pid {} was reaped twice", self.pid));
        child
            .wait()
            .unwrap_or_else(|error| panic!("waiting for a refusing binary: {error}"))
    }

    fn held(&mut self) -> &mut Child {
        let pid = self.pid;
        self.child
            .as_mut()
            .unwrap_or_else(|| panic!("pid {pid} was already reaped"))
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _killed = child.kill();
            let _reaped = child.wait();
        }
    }
}

/// SIGKILL every child still HELD here, reaping each, and report the
/// pids signalled.
///
/// **Through the handles, never through a list captured at spawn.** A
/// `Child` that has not been waited on keeps its pid reserved: the
/// kernel holds the zombie until somebody reaps it, so the number still
/// names this child and nothing else. A reaped one reserves nothing —
/// the pid goes back to the machine, and the next process to ask may
/// already have it. A cleanup working from spawn-time pids therefore
/// aims `SIGKILL` at whatever now holds those numbers, which on a test
/// machine is another process owned by the same user.
fn kill_unreaped(spawned: &mut [Spawned]) -> Vec<u32> {
    let mut signalled = Vec::new();
    for one in spawned {
        // `take` and not `as_mut`: this both narrows the signal to the
        // children still held and leaves nothing behind for a second
        // pass to signal a second time.
        let Some(mut child) = one.child.take() else {
            continue;
        };
        let _killed = child.kill();
        let _reaped = child.wait();
        signalled.push(one.pid);
    }
    signalled
}

/// **The fanout row's cleanup never signals a pid it has already
/// reaped.**
///
/// The timeout branch SIGKILLs the children that did not finish, and the
/// list it worked from was the pids captured at spawn. By then an
/// unknown subset had been collected — and collecting REAPS, which
/// releases the pid back to the machine. Whatever holds one next is
/// owned by the same user as this test, so the signal lands and an
/// unrelated process dies.
///
/// Three children, one collected exactly as the row collects them. The
/// cleanup must report the two it still holds and nothing else: a
/// cleanup working from spawn-time pids reports three, and the third
/// names a process this test has no claim on.
///
/// **The count is not the assertion — the MEMBERSHIP is.** A row
/// asserting only "two were signalled" passes for a cleanup that
/// signalled the reaped pid and skipped a live one.
#[test]
fn the_fanout_cleanup_never_signals_a_pid_it_has_already_reaped() {
    let dir = scratch_dir("shipped-store-config-cleanup");
    let (chain, key) = mint_into(dir.path());
    let mut spawned: Vec<Spawned> = (0..3).map(|_| Spawned::refusing(&chain, &key)).collect();

    let still_held: Vec<u32> = spawned.iter().skip(1).map(|one| one.pid).collect();
    let (reaped, status) = {
        let first = spawned
            .first_mut()
            .unwrap_or_else(|| panic!("three were spawned"));
        (first.pid, first.reap())
    };
    assert_eq!(
        status.code(),
        Some(EXIT_STARTUP_FAILED),
        "the child must have refused and exited, or it was never reaped \
         and this row proves nothing"
    );

    let signalled = kill_unreaped(&mut spawned);
    assert!(
        !signalled.contains(&reaped),
        "pid {reaped} was reaped before the cleanup ran, so the kernel is \
         free to have handed it to an unrelated process owned by this user \
         — and this cleanup SIGKILLed it: {signalled:?}"
    );
    assert_eq!(
        signalled, still_held,
        "the cleanup signals exactly the children it still holds, in order"
    );
}

/// The store reached its endpoint DIRECTLY: with the ambient proxy honoured,
/// every request would have gone to the dead proxy port and the stub would
/// have seen nothing. And startup said so, naming the variable and never its
/// value.
fn the_store_went_direct_and_startup_reported_the_proxy(stall: &Stall, log: &Arc<Mutex<String>>) {
    let reached = match stall.held.lock() {
        Ok(held) => held.len(),
        Err(poisoned) => poisoned.into_inner().len(),
    };
    assert!(
        reached > 0,
        "the store never contacted its endpoint; an ambient proxy took its requests\n\
             --- binary stderr ---\n{}",
        captured(log)
    );
    let startup = captured(log);
    assert!(
        startup.contains("HTTP_PROXY") && startup.contains("ignored"),
        "startup did not report the ignored proxy variable:\n{startup}"
    );
    assert!(
        !startup.contains(PROXY_SECRET),
        "a proxy variable's VALUE reached the log:\n{startup}"
    );
}

/// A TCP listener that ACCEPTS and then says nothing — a bucket that has
/// stopped answering, built rather than hoped for.
struct Stall {
    addr: SocketAddr,
    /// Every accepted connection, held open. Dropping them would send a
    /// FIN, which is an ANSWER — the peer would see the connection close
    /// and fail fast instead of waiting.
    held: Arc<Mutex<Vec<StdTcpStream>>>,
}

impl Stall {
    fn listening() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .unwrap_or_else(|error| panic!("binding the stall listener: {error}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("the stall listener's address: {error}"));
        let held: Arc<Mutex<Vec<StdTcpStream>>> = Arc::new(Mutex::new(Vec::new()));
        let accepted = Arc::clone(&held);
        let _acceptor = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let mut kept = match accepted.lock() {
                    Ok(kept) => kept,
                    Err(poisoned) => poisoned.into_inner(),
                };
                kept.push(stream);
            }
        });
        Self { addr, held }
    }
}

impl Drop for Stall {
    fn drop(&mut self) {
        if let Ok(mut kept) = self.held.lock() {
            kept.clear();
        }
    }
}

/// §4.2's `max-seq`: a grammatical request with no content, whose
/// handler's FIRST act is a store listing. Every refusal the gate could
/// produce is answered in microseconds, so a slow answer here is a slow
/// STORE and nothing else.
fn max_seq_request() -> Vec<u8> {
    format!("GET /volume/v1/max-seq HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\n\r\n")
        .into_bytes()
}

/// §5.3's `PUT meta`: the WRITE route, and the one the store does not
/// retry.
///
/// The body is a few dozen bytes — far under `META_MAX_BYTES` and under
/// any granule of the write budget — so nothing between the wire
/// and the seam can refuse it, and the whole of it is written before the
/// park proof begins. The `{grain-id}` is computed FROM those bytes
/// because the handler checks the address before it dispatches; a
/// literal here would rot into an instant `400` the moment the body
/// changed, which the park proof would then report rather than silently
/// pass.
///
/// **No `connection: close`.** hyper copies the request's close token
/// onto the response, and the absence of that header is this row's
/// discriminator between the dispatch deadline's `503` and an over-cap drain's.
fn meta_write_request(volume: &str) -> Vec<u8> {
    write_request(&meta_path(volume), META_BODY)
}

fn write_request(path: &str, body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "PUT {path} HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

const META_BODY: &[u8] = b"granary: the shipped write arm's meta object";

fn meta_path(volume: &str) -> String {
    format!("/volume/{volume}/meta/{}", GrainId::of(META_BODY))
}

/// One arm: a fresh connection, the whole request, the PARK PROOF, then
/// the response head.
///
/// Returns `Err` rather than asserting so the caller holds both arms at
/// once and can print each in the other's failure — a write arm that
/// fails while the read arm succeeded is a different defect from both
/// failing, and that distinction is lost if the first panic wins.
async fn probe(
    addr: SocketAddr,
    trust: &Path,
    arm: &str,
    request: &[u8],
) -> Result<String, String> {
    let mut stream = send_tls_request(addr, trust, request)
        .await
        .map_err(|error| format!("{arm}: {error}"))?;

    // PARK PROOF. The request is complete, so a server that was going to
    // answer from anything but the store has already done it. Silence
    // here is the evidence that the request is inside the seam call
    // wrapped by the dispatch deadline.
    let mut peek = [0_u8; 64];
    if let Ok(read) = tokio::time::timeout(PARK_PROOF, stream.read(&mut peek)).await {
        let seen = read.map(|n| String::from_utf8_lossy(peek.get(..n).unwrap_or(&[])).into_owned());
        return Err(format!(
            "{arm}: the server answered within {PARK_PROOF:?}, so this answer \
             is not the dispatch deadline's — and the cause is AMBIGUOUS between at least two \
             states this proof cannot separate: the request never reached the \
             store at all (a gate above the seam refused it), or it reached a \
             store that REFUSED THE ENDPOINT rather than stalling on it — \
             which is what an `http://` endpoint looks like when `allow_http` \
             was dropped, and what a wrong bucket, region or credential shape \
             looks like too. Read the status and the body before crediting \
             either: {seen:?}"
        ));
    }

    tokio::time::timeout(WRITE_BOUND, read_response(&mut stream))
        .await
        .map_err(|_expired| {
            format!(
                "{arm}: no answer within {WRITE_BOUND:?}: the shipped binary is \
                 not threading the {STORE_DISPATCH_DEADLINE:?} dispatch deadline, so a \
                 bucket that stops answering holds the connection open"
            )
        })
}

/// Re-raise a probe thread's panic in the test thread, where the harness
/// attributes it. `tls_connect` and `read_response` still panic on a
/// broken transport, and swallowing that would turn a dead connection
/// into a missing assertion.
fn joined(result: std::thread::Result<Result<String, String>>) -> Result<String, String> {
    match result {
        Ok(seen) => seen,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// Read one HTTP/1.1 response head off the connection.
async fn read_response(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> String {
    let head = read_response_head(&mut tokio::io::BufReader::new(stream))
        .await
        .unwrap_or_else(|error| panic!("reading the response: {error}"));
    String::from_utf8_lossy(&head).into_owned()
}

/// Complete a single request within the fixture bound, including connection setup.
async fn tls_request_head(
    addr: SocketAddr,
    chain: &Path,
    request: &[u8],
) -> std::io::Result<String> {
    tokio::time::timeout(READY_BOUND, async {
        let mut stream = send_tls_request(addr, chain, request).await?;
        Ok(read_response(&mut stream).await)
    })
    .await?
}

async fn send_tls_request(
    addr: SocketAddr,
    chain: &Path,
    request: &[u8],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut stream = tls_connect(addr, chain).await;
    stream.write_all(request).await.map_err(|error| {
        std::io::Error::new(error.kind(), format!("writing the request: {error}"))
    })?;
    stream.flush().await.map_err(|error| {
        std::io::Error::new(error.kind(), format!("flushing the request: {error}"))
    })?;
    Ok(stream)
}

/// Require the terminating blank line and leave any buffered body unread.
async fn read_response_head(stream: &mut (impl AsyncBufRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    match read_http_head(stream, &mut head, None).await? {
        HeadEnd::Terminated => Ok(head),
        HeadEnd::Eof | HeadEnd::Limit => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "incomplete response headers",
        )),
    }
}

#[tokio::test]
async fn response_head_leaves_the_body_unread() -> std::io::Result<()> {
    let response: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde";
    let mut stream = tokio::io::BufReader::new(response);
    let head = read_response_head(&mut stream).await?;
    assert_eq!(head, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await?;
    assert_eq!(body, b"abcde");
    Ok(())
}

#[tokio::test]
async fn response_head_refuses_eof_before_the_header_terminator() {
    let response: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\n";
    let result = read_response_head(&mut tokio::io::BufReader::new(response)).await;
    assert!(
        matches!(result, Err(ref error) if error.kind() == std::io::ErrorKind::UnexpectedEof),
        "{result:?}"
    );
}

async fn tls_connect(addr: SocketAddr, trust: &Path) -> tokio_rustls::client::TlsStream<TcpStream> {
    tls::connect(addr, &tls_connector(trust))
        .await
        .unwrap_or_else(|error| panic!("tls connect to {addr}: {error}"))
}

#[test]
fn shipped_readiness_waits_for_the_listening_event() {
    let stderr = &b"{\"message\":\"starting\",\"addr\":\"127.0.0.1:1234\"}\n\
                     {\"message\":\"listening\",\"addr\":\"127.0.0.1:4321\"}\n"[..];
    let log = Arc::new(Mutex::new(String::new()));
    let (addr, finished) = shipped_readiness::read(stderr, &log, READY_BOUND, None);
    assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], 4321)));
    finished.require_eof(READY_BOUND, &log, "");
}

#[test]
fn shipped_readiness_rejects_an_unbound_port() {
    let readiness = &b"{\"message\":\"listening\",\"addr\":\"127.0.0.1:0\"}\n"[..];
    let log = Arc::new(Mutex::new(String::new()));
    let failure =
        std::panic::catch_unwind(|| shipped_readiness::read(readiness, &log, READY_BOUND, None))
            .expect_err("readiness must report the resolved port");
    let message = failure
        .downcast_ref::<String>()
        .expect("readiness diagnostic");
    assert!(
        message.contains("expected a bound readiness address"),
        "{message}"
    );
}

#[test]
fn shipped_readiness_reports_a_stderr_read_error() {
    let invalid_utf8 = &b"\xff\n"[..];
    let log = Arc::new(Mutex::new(String::new()));
    let failure =
        std::panic::catch_unwind(|| shipped_readiness::read(invalid_utf8, &log, READY_BOUND, None))
            .expect_err("invalid UTF-8 must fail the stderr read");
    let message = failure
        .downcast_ref::<String>()
        .expect("readiness diagnostic");
    assert!(
        message.contains("stream did not contain valid UTF-8"),
        "{message}"
    );
}

/// A fresh directory under cargo's per-crate test temporary.
fn scratch(name: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join(name);
    let _previous = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base)
        .unwrap_or_else(|error| panic!("scratch {}: {error}", base.display()));
    base
}
