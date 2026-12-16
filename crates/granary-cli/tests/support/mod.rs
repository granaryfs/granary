// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

pub(super) mod publication;

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use granary_core::{overlay_discard::hex, secure_random::SecureRandom as _};
use granary_net::{
    config::{ENV_ROOT_KEYS, ENV_TLS_PINS},
    pin::{SpkiPin, spki_digest},
    secure_random::OsSecureRandom,
    tls::{ClientAuth, server_tls_config},
};
use http_body_util::Full;
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{net::TcpListener, runtime::Runtime};
use tokio_rustls::TlsAcceptor;

pub(super) fn assert_refusal(output: &Output, code: i32, line: &str) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), format!("{line}\n"));
}

pub(super) fn card_fixture(name: &str) -> Vec<u8> {
    granary_net::connection_card::fixtures::fixture(name)
}

pub(super) fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    pairs
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair)
                .unwrap_or_else(|error| panic!("expected ASCII hex: {error}"));
            u8::from_str_radix(pair, 16).unwrap_or_else(|error| panic!("invalid hex: {error}"))
        })
        .collect()
}

/// A `gran` command with no logging or color preference inherited, so the
/// caller's environment cannot change what a row reads back: the scrub
/// keeps that extra output out of the result a row asserts.
pub(super) fn gran_command() -> Command {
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
}

/// Run `gran <args>` without inheriting a logging or color preference, so
/// the caller's environment cannot change the result.
pub(super) fn run(args: &[&str]) -> Output {
    gran_command()
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run gran {args:?}: {error}"))
}

pub(super) fn stdout(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).unwrap_or_else(|error| panic!("decode stdout: {error}"))
}

pub(super) struct Home(pub(super) PathBuf);

impl Home {
    #[expect(
        clippy::disallowed_methods,
        reason = "creates a fresh private home owned by the test"
    )]
    pub(super) fn new() -> Self {
        let mut suffix = [0; 16];
        OsSecureRandom::new()
            .fill(&mut suffix)
            .unwrap_or_else(|error| panic!("choose scratch directory: {error}"));
        let path = std::env::temp_dir().join(format!("gran-profile-test-{}", hex(&suffix)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap_or_else(|error| panic!("create {}: {error}", path.display()));
        Self(path)
    }

    pub(super) fn environment(&self, command: &mut Command) {
        command
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("GRANARY_PROFILE_DIR")
            .env_remove("GRANARY_ENDPOINT")
            .env_remove(ENV_TLS_PINS)
            .env_remove(ENV_ROOT_KEYS)
            .env_remove("GRANARY_ROOT_KEY");
    }

    pub(super) fn command(&self) -> Command {
        let mut command = gran_command();
        self.environment(&mut command);
        command
    }

    pub(super) fn profile(&self, name: &str) -> PathBuf {
        self.0.join(format!(".config/granary/profiles/{name}.card"))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "writes a fixture inside the test-owned home"
    )]
    pub(super) fn file(&self, leaf: &str, bytes: &[u8]) {
        fs::write(self.0.join(leaf), bytes)
            .unwrap_or_else(|error| panic!("write card fixture {leaf}: {error}"));
    }

    pub(super) fn paste(&self, raw: &[u8], options: &[&str]) -> Output {
        let mut python = Command::new("python3");
        self.environment(&mut python);
        python
            .args([
                "-I",
                "-c",
                include_str!("../fixtures/profile_import_pty.py"),
                env!("CARGO_BIN_EXE_gran"),
                std::str::from_utf8(raw).unwrap_or_else(|error| panic!("card fixture: {error}")),
            ])
            .args(options)
            .output()
            .unwrap_or_else(|error| panic!("run profile PTY fixture: {error}"))
    }
}

impl Drop for Home {
    #[expect(
        clippy::disallowed_methods,
        reason = "cleans up the test home after its child processes exit"
    )]
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn loopback_runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("build fixture runtime: {error}"))
}

pub(super) fn serving_key() -> (TlsAcceptor, SpkiPin) {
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
    (TlsAcceptor::from(Arc::new(tls)), pin)
}

pub(super) struct LoopbackTls {
    pub(super) endpoint: String,
    pub(super) pin: SpkiPin,
    acceptor: Arc<Mutex<TlsAcceptor>>,
    accepts: Arc<AtomicUsize>,
}

impl LoopbackTls {
    /// Build a handler for each accepted connection, before starting its TLS handshake.
    #[expect(
        clippy::disallowed_methods,
        reason = "the fixture server's accept loop is test harness concurrency the sim never drives"
    )]
    pub(super) fn start<H, F, E>(
        runtime: &Runtime,
        make_handler: impl Fn() -> H + Send + 'static,
    ) -> Self
    where
        H: Fn(Request<Incoming>) -> F + Send + 'static,
        F: Future<Output = Result<Response<Full<Bytes>>, E>> + Send + 'static,
        E: Into<Box<dyn std::error::Error + Send + Sync>> + 'static,
    {
        let (acceptor, pin) = serving_key();
        let acceptor = Arc::new(Mutex::new(acceptor));
        let accepts = Arc::new(AtomicUsize::new(0));
        let listener = runtime
            .block_on(TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))))
            .unwrap_or_else(|error| panic!("bind: {error}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("address: {error}"));
        let (serving_tls, observed) = (Arc::clone(&acceptor), Arc::clone(&accepts));
        runtime.spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = serving_tls
                    .lock()
                    .unwrap_or_else(|error| panic!("lock fixture TLS: {error}"))
                    .clone();
                observed.fetch_add(1, Ordering::SeqCst);
                let handler = make_handler();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service_fn(handler))
                        .await;
                });
            }
        });
        Self {
            endpoint: format!("https://{addr}"),
            pin,
            acceptor,
            accepts,
        }
    }

    pub(super) fn replace_acceptor(&self, acceptor: TlsAcceptor) {
        *self
            .acceptor
            .lock()
            .unwrap_or_else(|error| panic!("lock fixture TLS: {error}")) = acceptor;
    }

    pub(super) fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}
