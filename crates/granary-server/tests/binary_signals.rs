// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SHIPPED binary drains on SIGTERM and on SIGINT.
//!
//! **`CARGO_BIN_EXE_granary-server`, not a composed harness.** Everything
//! else in this crate drives the library; this drives the artefact a
//! deploy runs, which is the only way to check the parts `main` alone
//! owns — that the environment is read at all, that the trigger is
//! registered before the readiness line goes out, and that a signal
//! reaches the shutdown channel rather than the default disposition.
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

mod mounted;

#[path = "process/output.rs"]
mod output;
#[path = "process/pipe.rs"]
mod pipe;
mod process;
#[path = "process/readiness_event.rs"]
mod readiness_event;
#[path = "process/ready.rs"]
mod ready;
#[path = "fixtures/server_command.rs"]
mod server_command;
#[path = "process/shipped_ready.rs"]
mod shipped_ready;
#[path = "process/signal.rs"]
mod signal;
#[path = "fixtures/wire_snapshot.rs"]
#[expect(
    dead_code,
    reason = "this target plants a refused snapshot and never reads one"
)]
mod wire_snapshot;

use std::io::{BufRead as _, BufReader, PipeReader, PipeWriter, Read as _};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use granary_net::alpn::ALPN_HTTP11;
use granary_server::{EXIT_DRAINED, EXIT_STARTUP_FAILED};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use output::CommandExt as _;
use process::ChildGuard;
use readiness_event::{READY_KEY, listening_address};
use ready::{captured, wait_for_exit};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject as _;
use server_command::memory_server_command;
use shipped_ready::{ReadyServer, require_running_before_signal, spawn_ready_server};
use signal::send_signal;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wire_snapshot::request_server_snapshot;

/// The name the certificate carries. Nothing connects in these two arms —
/// the drain under test is the one with no connections open — but the
/// material still has to be a usable pair or the server never starts.
const HOST: &str = "localhost";

/// The wall bound on start-to-death.
const WALL_BOUND: Duration = Duration::from_secs(10);

#[test]
fn sigterm_drains_the_shipped_binary() {
    drains_on("TERM");
}

#[test]
fn sigint_drains_the_shipped_binary() {
    drains_on("INT");
}

#[test]
fn memory_fixture_reaches_log_validation() -> std::io::Result<()> {
    let (chain, key) = mint_into(&scratch("binary-memory-log-validation"));
    let output = memory_server_command(&chain, &key)
        .env("RUST_LOG", "probe=debug,other=notalevel")
        .guarded_output()?;
    assert_malformed_rust_log(output.status, &String::from_utf8_lossy(&output.stderr));
    Ok(())
}

#[track_caller]
fn assert_malformed_rust_log(status: ExitStatus, log: &str) {
    assert_eq!(status.code(), Some(EXIT_STARTUP_FAILED), "{log}");
    assert!(log.contains("malformed RUST_LOG"), "{log}");
    assert!(!log.contains(READY_KEY), "{log}");
}

#[tokio::test]
async fn rejects_malformed_rust_log_before_readiness() {
    let dir = scratch("binary-rust-log");
    let (chain, key) = mint_into(&dir);
    let connector = tls_connector(&chain);
    let reserved = TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|error| panic!("reserve a loopback address: {error}"));
    let addr = reserved
        .local_addr()
        .unwrap_or_else(|error| panic!("reserved address: {error}"));
    drop(reserved);

    let stderr = dir.join("stderr");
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
            WALL_BOUND,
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
            assert_malformed_rust_log(status, &log);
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
            tokio::time::timeout(Duration::from_millis(100), tls_connect(addr, connector)).await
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

/// SIGTERM still drains after runtime logging faces a full stderr pipe.
#[test]
fn sigterm_drains_with_stderr_backpressured() {
    let dir = scratch("binary-signals-backpressure");
    let (chain, key) = mint_into(&dir);

    assert_backpressured_sigterm_drains(&mut memory_server_command(&chain, &key), &chain);
}

/// Exercise the shipped SIGTERM drain with a full stderr pipe and a
/// snapshot destination that already exists. The snapshot reporter's
/// subprocess test separately fills stderr to a kernel-confirmed bound.
#[test]
fn sigterm_drains_with_stderr_backpressured_and_a_refused_wire_snapshot() {
    let (mut command, chain) =
        refused_snapshot_command("binary-signals-backpressure-wire-snapshot");
    assert_backpressured_sigterm_drains(&mut command, &chain);
}

/// With stderr drained, observe the refusal that the backpressure row
/// cannot require the process to report.
#[test]
fn sigterm_reports_a_refused_wire_snapshot_with_stderr_drained() -> std::io::Result<()> {
    let (mut command, _) = refused_snapshot_command("binary-signals-readable-wire-snapshot");
    let (child, mut reader, writer, _) = spawn_with_stderr(&mut command);
    drop(writer);
    let drain = std::thread::spawn(move || {
        let mut stderr = String::new();
        reader.read_to_string(&mut stderr)?;
        Ok::<_, std::io::Error>(stderr)
    });
    assert_signal_drained(child, "TERM", &Mutex::default());
    let stderr = drain
        .join()
        .unwrap_or_else(|_| panic!("reading server stderr panicked"))?;
    assert!(
        stderr.lines().any(|line| {
            line == "wire-snapshot not written: the wire-snapshot destination already exists"
        }),
        "missing snapshot refusal diagnostic:\n{stderr}"
    );
    Ok(())
}

fn refused_snapshot_command(name: &str) -> (Command, PathBuf) {
    let dir = scratch(name);
    let (chain, key) = mint_into(&dir);
    let snapshot_dest = dir.join("wire-snapshot.json");
    std::fs::write(&snapshot_dest, b"planted before the server ever starts")
        .unwrap_or_else(|error| panic!("planting {}: {error}", snapshot_dest.display()));

    let mut command = memory_server_command(&chain, &key);
    request_server_snapshot(&mut command, &snapshot_dest, "run-1");
    (command, chain)
}

fn spawn_with_stderr(
    command: &mut Command,
) -> (ChildGuard, BufReader<PipeReader>, PipeWriter, SocketAddr) {
    let (stderr, writer) =
        std::io::pipe().unwrap_or_else(|error| panic!("creating stderr pipe: {error}"));
    let mut child = ChildGuard(
        command
            .stdout(Stdio::null())
            .stderr(Stdio::from(writer.try_clone().unwrap_or_else(|error| {
                panic!("cloning stderr pipe writer: {error}")
            })))
            .spawn()
            .unwrap_or_else(|error| panic!("spawning the binary: {error}")),
    );
    // Command retains the configured writer after spawn; close that copy so
    // the reader can observe EOF once the child and our writer are gone.
    command.stderr(Stdio::null());

    // Return the open pipe at readiness so the caller can keep reading
    // or leave it unread to apply backpressure.
    let (ready, wait) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut log = String::new();
        loop {
            let start = log.len();
            match reader.read_line(&mut log) {
                Ok(0) => {
                    let _ = ready.send(Err(log));
                    return;
                }
                Ok(_) => {
                    if let Some(addr) = log.get(start..).and_then(listening_address) {
                        let _ = ready.send(Ok((reader, addr.to_owned())));
                        return;
                    }
                }
                Err(error) => {
                    let _ = ready.send(Err(format!("reading server stderr: {error}\n{log}")));
                    return;
                }
            }
        }
    });
    let (reader, addr) = match wait.recv_timeout(WALL_BOUND) {
        Ok(ready) => ready,
        Err(error) => {
            drop(writer);
            panic!(
                "waiting for readiness: {error}; child status: {:?}; output: {:?}",
                child.0.try_wait(),
                wait.recv_timeout(Duration::from_secs(1))
            )
        }
    }
    .unwrap_or_else(|log| panic!("stderr ended before the readiness line:\n{log}"));
    let addr: SocketAddr = addr
        .parse()
        .unwrap_or_else(|error| panic!("the readiness address {addr:?}: {error}"));
    (child, reader, writer, addr)
}

/// Establish backpressure, then restore the writer's blocking mode.
fn fill_pipe(writer: &mut PipeWriter) -> std::io::Result<usize> {
    let flags = OFlag::from_bits_retain(fcntl(&*writer, FcntlArg::F_GETFL)?);
    fcntl(&*writer, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let bytes = pipe::fill_nonblocking_pipe(writer);
    fcntl(&*writer, FcntlArg::F_SETFL(flags))?;
    Ok(bytes)
}

#[test]
fn stderr_pipe_fill_reaches_kernel_backpressure() -> std::io::Result<()> {
    let (_reader, mut writer) = std::io::pipe()?;
    let filled = fill_pipe(&mut writer)?;
    assert!(filled >= 4096);

    let flags = OFlag::from_bits_retain(fcntl(&writer, FcntlArg::F_GETFL)?);
    fcntl(&writer, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let result = std::io::Write::write(&mut writer, &[0]);
    assert!(
        matches!(result, Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "a one-byte write after the fill must be refused: {result:?}"
    );
    Ok(())
}

fn assert_backpressured_sigterm_drains(command: &mut Command, chain: &Path) {
    let (child, mut reader, mut writer, addr) = spawn_with_stderr(command);
    let filled = fill_pipe(&mut writer)
        .unwrap_or_else(|error| panic!("filling the child's stderr pipe: {error}"));
    drop(writer);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("building parent runtime: {error}"));
    let probe = runtime.block_on(async {
        tokio::time::timeout(WALL_BOUND, async {
            for _ in 0..32 {
                let mut stream = TcpStream::connect(addr).await?;
                stream.write_all(b"this is not a client hello").await?;
                stream.shutdown().await?;
            }

            // The handler emits its served event before writing this
            // response. Keep stderr unread through the probe and drain.
            let mut stream = tls_connect(addr, &tls_connector(chain)).await?;
            stream
                .write_all(b"GET /volume/v1/max-seq HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            let mut status = [0; b"HTTP/1.1 404 ".len()];
            stream.read_exact(&mut status).await?;
            Ok::<_, std::io::Error>(status)
        })
        .await
    });

    assert_signal_drained(child, "TERM", &Mutex::default());
    let status = probe
        .unwrap_or_else(|_| panic!("runtime request timed out with a full stderr pipe"))
        .unwrap_or_else(|error| panic!("runtime request with a full stderr pipe: {error}"));
    assert_eq!(&status, b"HTTP/1.1 404 ");

    let mut residue = Vec::new();
    reader
        .read_to_end(&mut residue)
        .unwrap_or_else(|error| panic!("reading stderr residue: {error}"));
    assert!(
        residue.len() >= filled,
        "only {} bytes remained from a {}-byte pipe fill",
        residue.len(),
        filled
    );
}

/// The wall bound on the upload arm, which must OUTLAST the drain
/// deadline rather than race it: a server that holds the upload runs the
/// deadline out and exits 3, and this bound has to let that happen so the
/// row reads an exit CODE rather than a timeout.
const UPLOAD_WALL_BOUND: Duration = Duration::from_secs(25);

/// How long the parent waits for a response the server must not send
/// while it is still reading the request content. A NEGATIVE bound: the
/// event is one a correct server does not produce here, so a short value
/// cannot flake.
const BEAT: Duration = Duration::from_millis(400);

/// A grammatical `{grain-id}`: sixty-four lowercase hex digits. The
/// content that would hash to it never arrives, which is the point — the
/// row is about a body still in flight, not about what it contains.
const GRAIN_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// SIGTERM during an in-flight UPLOAD drains, rather than running the
/// drain deadline out and killing the process.
///
/// **A regression the write path can introduce and nothing else can
/// see.** While every request was answered before its content was read,
/// the longest a connection could hold the drain was the refusal drain's
/// two seconds, comfortably inside `SHUTDOWN_DEADLINE`. An accepted write
/// is bounded by a clock that is LONGER than that deadline, so an
/// ordinary slow-but-legitimate upload — an honest client on a thin link,
/// not an attacker — keeps its connection resident past the deadline, and
/// the deadline's contract is `std::process::exit`. A deploy would then
/// take the hard-exit path on every SIGTERM that lands during a publish,
/// dropping the rest of the in-flight work with it.
///
/// Silence for [`BEAT`] rules out an immediate answer, but a read-only
/// refusal can spend two seconds draining the body. Check the upload's
/// shutdown 503 on its own connection because stderr can lose records.
#[test]
fn sigterm_drains_during_an_in_flight_upload() {
    const EXPECTED: &[u8] = b"HTTP/1.1 503 ";

    let dir = scratch("binary-signals-upload");
    let (chain, key) = mint_into(&dir);

    let ReadyServer { child, addr, log } = spawn_ready_server(
        memory_server_command(&chain, &key)
            // The open upload must reach write admission before shutdown.
            .env("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", "true"),
        WALL_BOUND,
    )
    .unwrap_or_else(|error| panic!("{error}"));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("parent runtime: {error}"));

    // The connection outlives the shutdown deliberately: the upload must
    // still be in flight when the drain starts, and a client that has gone
    // away is a connection the server could legitimately have finished
    // with.
    let mut held = runtime.block_on(async {
        let mut stream = tls_connect(addr, &tls_connector(&chain))
            .await
            .unwrap_or_else(|error| panic!("TLS connect {addr}: {error}"));
        let head = format!(
            "PUT /bin/{GRAIN_ID} HTTP/1.1\r\nhost: {HOST}\r\ntransfer-encoding: chunked\r\n\r\n"
        );
        // A head and ONE small chunk: enough that the server is inside the
        // counting accept, nowhere near enough to end the body.
        stream
            .write_all(head.as_bytes())
            .await
            .unwrap_or_else(|error| panic!("write head: {error}"));
        stream
            .write_all(b"10\r\n0123456789abcdef\r\n")
            .await
            .unwrap_or_else(|error| panic!("write chunk: {error}"));
        stream
            .flush()
            .await
            .unwrap_or_else(|error| panic!("flush: {error}"));

        let mut sink = [0_u8; 256];
        let answered = tokio::time::timeout(BEAT, stream.read(&mut sink)).await;
        assert!(
            answered.is_err(),
            "the server answered within {BEAT:?}, so the upload is not in \
             flight and the SIGTERM below would land on an idle server: {answered:?}"
        );
        stream
    });

    let pid = child.0.id();
    let delivered =
        send_signal(pid, "TERM").unwrap_or_else(|error| panic!("/bin/kill -TERM: {error}"));
    assert!(delivered.success(), "/bin/kill -TERM {pid} failed");

    let status = wait_for_exit(child, UPLOAD_WALL_BOUND, &log, None);
    assert_eq!(
        status.code(),
        Some(EXIT_DRAINED),
        "SIGTERM during an in-flight upload must DRAIN, not {status:?} — the \
         accept clock is longer than the drain deadline, so an upload the \
         drain cannot abandon runs that deadline out and forces the exit \
         path that exists for undrained work\n--- binary stderr ---\n{}",
        captured(&log)
    );

    let mut prefix = [0_u8; EXPECTED.len()];
    runtime.block_on(async {
        tokio::time::timeout(WALL_BOUND, held.read_exact(&mut prefix))
            .await
            .unwrap_or_else(|_| panic!("no upload response within {WALL_BOUND:?}"))
            .unwrap_or_else(|error| panic!("reading the upload response: {error}"));
    });
    assert_eq!(
        &prefix,
        EXPECTED,
        "shutdown must interrupt an admitted put_bin with 503, got {:?}\n{}",
        String::from_utf8_lossy(&prefix),
        captured(&log)
    );

    drop(held);
    drop(runtime);
}

/// A TLS-1.3 client trusting exactly the anchor `mint_into` wrote, and
/// offering exactly `http/1.1` — the accept path refuses a connection
/// whose negotiated token it does not admit, so the ALPN is not optional.
fn tls_connector(trust: &Path) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    let anchors = CertificateDer::pem_file_iter(trust)
        .unwrap_or_else(|error| panic!("opening {}: {error}", trust.display()));
    for anchor in anchors {
        let anchor = anchor.unwrap_or_else(|error| panic!("reading {}: {error}", trust.display()));
        roots
            .add(anchor)
            .unwrap_or_else(|error| panic!("trusting the anchor: {error}"));
    }
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    TlsConnector::from(Arc::new(config))
}

async fn tls_connect(
    addr: SocketAddr,
    connector: &TlsConnector,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let name = ServerName::try_from(HOST).unwrap_or_else(|error| panic!("server name: {error}"));
    connector
        .connect(name, TcpStream::connect(addr).await?)
        .await
}

/// Start the shipped binary, wait for it to say it is listening, deliver
/// `signal`, and require a clean drained exit.
fn drains_on(signal: &str) {
    let dir = scratch(&format!("binary-signals-{signal}"));
    let (chain, key) = mint_into(&dir);

    let ReadyServer { child, log, .. } =
        spawn_ready_server(&mut memory_server_command(&chain, &key), WALL_BOUND)
            .unwrap_or_else(|error| panic!("{error}"));
    assert_signal_drained(child, signal, &log);
}

#[track_caller]
fn assert_signal_drained(mut child: ChildGuard, signal: &str, log: &Mutex<String>) {
    require_running_before_signal(&mut child)
        .unwrap_or_else(|error| panic!("{error}\n--- binary stderr ---\n{}", captured(log)));

    let pid = child.0.id();
    let delivered =
        send_signal(pid, signal).unwrap_or_else(|error| panic!("/bin/kill -{signal}: {error}"));
    assert!(
        delivered.success(),
        "/bin/kill -{signal} {pid} failed: {delivered:?}"
    );

    let status = wait_for_exit(child, WALL_BOUND, log, None);
    assert_eq!(
        status.code(),
        Some(EXIT_DRAINED),
        "SIG{signal} must drain the binary clean, not {status:?}\n\
         --- binary stderr ---\n{}",
        captured(log)
    );
}

/// Mint a self-signed leaf into `dir` as the PEM pair the binary reads,
/// and return the two paths.
fn mint_into(dir: &Path) -> (PathBuf, PathBuf) {
    let key_pair = rcgen::KeyPair::generate().unwrap_or_else(|error| panic!("keypair: {error}"));
    let mut params = rcgen::CertificateParams::new(vec![HOST.to_owned(), "127.0.0.1".to_owned()])
        .unwrap_or_else(|error| panic!("params: {error}"));
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, HOST);
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let leaf = params
        .self_signed(&key_pair)
        .unwrap_or_else(|error| panic!("self-sign: {error}"));

    let chain = dir.join("chain.pem");
    let key = dir.join("key.pem");
    std::fs::write(&chain, leaf.pem())
        .unwrap_or_else(|error| panic!("writing {}: {error}", chain.display()));
    std::fs::write(&key, key_pair.serialize_pem())
        .unwrap_or_else(|error| panic!("writing {}: {error}", key.display()));
    (chain, key)
}

/// A fresh directory under cargo's per-crate test temporary, which is what
/// keeps a machine-local path out of this source file.
fn scratch(name: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join(name);
    let _previous = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base)
        .unwrap_or_else(|error| panic!("scratch {}: {error}", base.display()));
    base
}
