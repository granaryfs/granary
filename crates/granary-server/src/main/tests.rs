// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::ffi::OsString;
use std::future::{pending, poll_fn};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;

use granary_core::hash::GrainId;
use granary_net::accept::Listener;
use granary_server::config::shield::{
    self, ENV_SHIELD, ENV_SHIELD_CEILING_BYTES, ENV_SHIELD_EXPECT_ROOT, ENV_SHIELD_MAX_WORK,
    ENV_SHIELD_PUBLISHER_KEYS, ENV_SHIELD_SEQ, ENV_SHIELD_VOLUME,
};
use granary_server::{COMMAND_LINE_USAGE, EXIT_IO_FAILED, EXIT_USAGE, EXIT_VERB_DONE};
use granary_store::shield::{ShieldConfig, ShieldMode, ShieldedStore};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use object_store::memory::InMemory;

use super::{
    BASE, GrainService, GranaryStore, OsSecureRandom, Standalone, command_line_code,
    run_unless_shutdown, standalone_write_policy, wire_snapshot_env,
};
use crate::shield_test_release as release;
use output::CommandExt as _;
use wire_snapshot::{assert_drained_server_snapshot, request_server_snapshot};

#[path = "../../tests/process/output.rs"]
mod output;
#[path = "../../tests/process/mod.rs"]
mod process;
#[path = "../../tests/fixtures/shield_config.rs"]
#[expect(dead_code, reason = "the readiness tests use a complete configuration")]
mod shield_config;
#[path = "../../tests/fixtures/wire_snapshot.rs"]
mod wire_snapshot;

const READINESS: &str = "\"message\":\"listening\"";
pub(super) const BOUND_ADDR: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 9000);

#[test]
fn version_words_write_the_package_version() {
    for word in ["--version", "-V", "version"] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = command_line_code(&[OsString::from(word)], &mut out, &mut err);
        assert_eq!(result, (EXIT_VERB_DONE, None), "{word}");
        assert_eq!(
            out,
            concat!("granary-server ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
            "{word}"
        );
        assert!(err.is_empty(), "{word}: {err:?}");
    }
}

#[test]
fn help_words_write_the_full_usage() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = command_line_code(&[OsString::from("unknown")], &mut out, &mut err);
    assert_eq!(result, (EXIT_USAGE, None));
    assert!(out.is_empty());
    let refusal = String::from_utf8(err).unwrap();
    let (message, usage) = refusal.split_once('\n').unwrap();
    assert!(
        message.starts_with("unknown command `unknown`"),
        "{message}"
    );
    assert!(usage.starts_with("usage: granary-server\n"), "{usage}");

    for word in ["--help", "-h"] {
        let mut err = Vec::new();
        let result = command_line_code(&[OsString::from(word)], &mut out, &mut err);
        assert_eq!(result, (EXIT_VERB_DONE, None), "{word}");
        assert_eq!(out, usage.as_bytes(), "{word}");
        assert!(err.is_empty(), "{word}: {err:?}");
        out.clear();
    }
    assert!(usage.contains("       granary-server serve\n"), "{usage}");
    assert!(usage.contains("       granary-server --help\n"), "{usage}");
    assert!(
        usage.contains("       granary-server --version\n"),
        "{usage}"
    );
}

/// Information commands and `serve` report usage when given an extra argument.
#[test]
fn information_words_refuse_an_extra_argument() {
    for word in ["--version", "-V", "version", "--help", "-h", "serve"] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = [word, "extra"].map(OsString::from);
        let result = command_line_code(&args, &mut out, &mut err);
        assert_eq!(result, (EXIT_USAGE, None), "{word}");
        assert!(out.is_empty(), "{word}: {out:?}");
        let refusal = String::from_utf8(err).unwrap();
        let (message, usage) = refusal.split_once('\n').unwrap();
        assert_eq!(
            message,
            format!("{word} takes no arguments, so run granary-server {word}")
        );
        assert_eq!(usage, COMMAND_LINE_USAGE);
    }
}

#[test]
fn information_accepts_a_closed_stdout_pipe() {
    let (reader, mut out) = std::io::pipe().unwrap();
    drop(reader);
    let mut err = Vec::new();
    let result = command_line_code(&[OsString::from("--help")], &mut out, &mut err);
    assert_eq!(result, (EXIT_VERB_DONE, None));
    assert!(err.is_empty(), "{err:?}");
}

#[cfg(unix)]
#[test]
fn information_reports_a_stdout_write_error() {
    let read_only = || std::fs::File::open("/dev/null").unwrap();
    // The first fails while writing, the buffered second one only on flush.
    let outputs: [(&str, Box<dyn std::io::Write>); 2] = [
        ("write", Box::new(read_only())),
        ("flush", Box::new(std::io::BufWriter::new(read_only()))),
    ];
    for (failure, mut out) in outputs {
        let mut err = Vec::new();
        let result = command_line_code(&[OsString::from("--version")], &mut out, &mut err);
        assert_eq!(result, (EXIT_IO_FAILED, None), "{failure}");
        let message = String::from_utf8(err).unwrap();
        assert!(
            message.starts_with("granary-server: cannot write stdout: "),
            "{failure}: {message}"
        );
    }
}

#[tokio::test]
async fn startup_work_without_a_thread_is_an_error() {
    // No address space holds this stack, so the system refuses the thread.
    let worker = std::thread::Builder::new().stack_size(1 << 60);
    let refused = run_unless_shutdown(worker, std::pin::pin!(pending()), || ()).await;
    assert!(refused.is_err());
}

#[tokio::test]
async fn startup_work_that_panics_is_an_error() {
    let worker = std::thread::Builder::new();
    let work = || panic!("startup work failed");
    let stopped = run_unless_shutdown(worker, std::pin::pin!(pending()), work).await;
    assert_eq!(
        stopped.unwrap_err().to_string(),
        "the worker stopped before reporting a result"
    );
}

/// Sends one HTTP request through the service over an in-memory connection.
#[expect(
    clippy::disallowed_methods,
    reason = "the HTTP connection tasks drive both sides of the in-memory transport"
)]
pub(super) async fn through<R: super::RootStore + super::BinStore + 'static>(
    service: GrainService<R>,
    request: Request<Full<Bytes>>,
) -> Result<hyper::Response<Bytes>, Box<dyn std::error::Error>> {
    let (client, server) = tokio::io::duplex(4096);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(server), service),
        );
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(client)).await?;
        tasks.spawn(connection);
        let (parts, body) = sender.send_request(request).await?.into_parts();
        let body = body.collect().await?.to_bytes();
        while let Some(result) = tasks.join_next().await {
            result??;
        }
        Ok::<_, Box<dyn std::error::Error>>(hyper::Response::from_parts(parts, body))
    })
    .await?
}

/// Shielded delivery refuses anonymous metadata writes without storing bytes.
#[tokio::test]
async fn standalone_write_policy_refuses_put_on_shielded_delivery()
-> Result<(), Box<dyn std::error::Error>> {
    let origin = Arc::new(InMemory::new());
    let store = Arc::new(ShieldedStore::new(
        GranaryStore::new(origin.clone()),
        ShieldConfig {
            mode: ShieldMode::Collapse,
            max_extent: 1024,
            max_fills: 1,
            max_waiters_per_fill: 1,
            retain_max_bytes: 0,
            retain_max_entries: 0,
        },
    ));
    let service = GrainService::with_deadline(store, BASE, 2, None).with_shielded_delivery();
    let service = standalone_write_policy(service, false);
    let bytes = Bytes::from_static(b"metadata to write");
    let id = GrainId::of(&bytes);
    let request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/volume/shield-test/meta/{id}"))
        .header(header::HOST, "localhost")
        .body(Full::new(bytes))?;
    let response = through(service, request).await?;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        response
            .headers()
            .get(header::ALLOW)
            .and_then(|allow| allow.to_str().ok()),
        Some("GET")
    );
    assert!(matches!(
        GranaryStore::new(origin).get_meta("shield-test", &id).await,
        Err(granary_core::rootstore::RootStoreError::NotFound)
    ));
    Ok(())
}

#[test]
fn shielded_readiness_observes_shutdown_after_verification()
-> Result<(), Box<dyn std::error::Error>> {
    check_shutdown_at_readiness(
        "shielded_readiness_observes_shutdown_after_verification",
        Readiness::CancelShielded,
    )
}

#[test]
fn unshielded_readiness_drains_with_shutdown_already_pending()
-> Result<(), Box<dyn std::error::Error>> {
    check_shutdown_at_readiness(
        "unshielded_readiness_drains_with_shutdown_already_pending",
        Readiness::DrainPlain,
    )
}

#[test]
fn shielded_readiness_probes_shutdown_before_starting_stats()
-> Result<(), Box<dyn std::error::Error>> {
    check_shutdown_at_readiness(
        "shielded_readiness_probes_shutdown_before_starting_stats",
        Readiness::DrainShielded,
    )
}

#[derive(Clone, Copy)]
enum Readiness {
    CancelShielded,
    DrainPlain,
    DrainShielded,
}

#[expect(
    clippy::disallowed_methods,
    reason = "the process ID isolates the wire snapshot fixture directory"
)]
fn check_shutdown_at_readiness(
    test: &str,
    case: Readiness,
) -> Result<(), Box<dyn std::error::Error>> {
    const SHUTDOWN: &str = "GRANARY_TEST_SHIELDED_READINESS_SHUTDOWN";
    if std::env::var_os(SHUTDOWN).is_some() {
        return serve_at_readiness(case);
    }

    let dir = std::env::temp_dir().join(format!("granary-{test}-{}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let snapshot = dir.join("wire-snapshot.json");
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", &format!("tests::{test}")])
        .env_clear()
        .env(SHUTDOWN, "1");
    if !matches!(case, Readiness::DrainPlain) {
        let origin = Arc::new(InMemory::new());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (root, _) = runtime.block_on(release::seed(origin, &dir))?;
        command.envs(shield_config::shield_env("collapse", root, 1_048_576));
        command.env(granary_server::config::ENV_STORE, "s3:");
    }
    let output = request_server_snapshot(&mut command, &snapshot, test).guarded_output()?;
    let snapshot_exists = snapshot.try_exists()?;
    let wire = std::fs::read_to_string(&snapshot);
    std::fs::remove_dir_all(dir)?;
    assert_eq!(
        output.status.code(),
        Some(granary_server::EXIT_DRAINED),
        "{output:?}"
    );
    let log = String::from_utf8_lossy(&output.stdout);
    assert!(
        log.lines().any(|line| line == "running 1 test"),
        "expected exactly one matching child test: {log}"
    );
    if !matches!(case, Readiness::DrainPlain) {
        assert!(log.contains("origin shield enabled"), "{log}");
    }
    if matches!(case, Readiness::CancelShielded) {
        assert!(!snapshot_exists, "canceled startup wrote a wire snapshot");
        assert!(
            !log.contains(READINESS),
            "shutdown announced readiness: {log}"
        );
        assert!(
            log.contains(
                "\"message\":\"standalone read-only policy refuses storage writes without an authority\""
            ),
            "missing configured write policy: {log}"
        );
    } else {
        let wire = wire.unwrap_or_else(|error| {
            panic!("clean drain did not write the wire snapshot: {error}\n{log}")
        });
        assert_drained_server_snapshot(&wire, test, BOUND_ADDR.into(), 0);
        assert!(
            log.contains(READINESS),
            "startup did not announce readiness: {log}"
        );
    }
    Ok(())
}

fn serve_at_readiness(case: Readiness) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let grant_host = granary_server::DebugGrantHost::new(&mut OsSecureRandom::new())
        .unwrap_or_else(|error| panic!("incarnation: {error}"));
    let (capture, _) = grant_host.subscriber(
        tracing_subscriber::EnvFilter::new("info"),
        granary_server::lossy_stderr(),
        false,
    );
    // Write events synchronously so an immediate exit cannot drop readiness.
    let _subscriber = tracing::subscriber::set_default(tracing_subscriber::fmt().json().finish());
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
    let wire_env = wire_snapshot_env()
        .ok_or_else(|| std::io::Error::other("missing wire snapshot settings"))?;
    let origin = Arc::new(InMemory::new());
    let shield = shield::from_env(false, false)?;
    if shield.is_some() {
        let child_dir = Path::new(&wire_env.0).with_file_name("child-release");
        std::fs::create_dir(&child_dir)?;
        runtime.block_on(release::seed(origin.clone(), &child_dir))?;
    }
    let metrics = runtime.metrics();
    let before = metrics.num_alive_tasks();
    let bound = OnceLock::new();
    let probed = AtomicBool::new(false);
    let signalled = poll_fn(|_| {
        if bound.get().is_none() {
            return Poll::Pending;
        }
        if matches!(case, Readiness::DrainShielded) && !probed.swap(true, Ordering::Relaxed) {
            assert_eq!(
                metrics.num_alive_tasks(),
                before,
                "stats started before readiness"
            );
            return Poll::Pending;
        }
        Poll::Ready(())
    });
    Standalone {
        runtime,
        tls: Arc::new(tls),
        listen: "127.0.0.1:0".to_owned(),
        grant_host,
        capture,
        allow_unauthenticated_writes: false,
        remote_uploads: false,
        shield_wire_env: Some(wire_env),
        export: None,
    }
    .run(
        shield,
        granary_server::metrics::ObservedStore::new(GranaryStore::new(origin), None),
        None,
        2,
        signalled,
        |_runtime, _listen| {
            assert!(bound.set(()).is_ok());
            (IdleListener, BOUND_ADDR.into())
        },
    );
}

struct IdleListener;

impl Listener for IdleListener {
    type Io = tokio::io::DuplexStream;

    async fn accept(&mut self) -> std::io::Result<Self::Io> {
        pending().await
    }
}
