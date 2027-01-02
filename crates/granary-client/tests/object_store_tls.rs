// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! TLS handshakes between the S3 connectors of `granary_store` and a local
//! store: key exchange, protocol versions, certificates and HTTP version.
//!
//! The store runs in the test process and serves one connection. The client
//! runs in a child process, because the platform's roots are chosen by
//! `SSL_CERT_FILE` and the process-wide TLS provider can be set only once.
//! Every row runs twice, with and without a process-wide provider that could
//! not complete any of these handshakes.
//!
//! The tests run on Linux, where they choose the roots with `SSL_CERT_FILE`.
//! On macOS the check uses the system's trust settings, which a test must not
//! change.

#![cfg(target_os = "linux")]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; \
              disallowed_methods has no allow-in-tests knob"
)]

use std::io::{self, Read as _};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use granary_net::alpn::{ALPN_H2, ALPN_HTTP11};
use granary_store::backend::{CreateClient, create_once};
use granary_store::http_client::NoRedirectConnector;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use object_store::aws::AmazonS3Builder;
use object_store::path::Path;
use object_store::{ClientConfigKey, ClientOptions, ObjectStoreExt as _, RetryConfig};
use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::version::{TLS12, TLS13};
use rustls::{NamedGroup, ProtocolVersion, ServerConfig, SupportedProtocolVersion};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

mod scratch;
use scratch::ScratchDir;

/// The name the client dials.
const HOST: &str = "localhost";

/// The object's content. An outcome that contains it read the object.
const CONTENT: &str = "stored content";

/// The time limit of one exchange, until the client process has ended.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(20);

const ENV_ENDPOINT: &str = "GRANARY_TEST_STORE_ENDPOINT";
const ENV_CALL: &str = "GRANARY_TEST_STORE_CALL";
const ENV_PROCESS_PROVIDER: &str = "GRANARY_TEST_PROCESS_PROVIDER";

/// Every exchange the store connectors offer, hybrid last.
const ALL_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::SECP384R1,
    kx_group::SECP256R1,
    kx_group::X25519,
    kx_group::X25519MLKEM768,
];

/// One call the child makes.
#[derive(Debug, Clone, Copy)]
enum Call {
    /// A GET with `object_store`'s default HTTP/1-only option.
    Get,
    /// A GET with that option off.
    GetHttp2,
    /// A conditional create through the single-send connector.
    Create,
}

/// What the store does with a request.
#[derive(Debug, Clone, Copy)]
enum Reply {
    Object,
    /// Closes the connection without a response.
    Hangup,
}

/// What the store saw on a connection whose handshake completed.
#[derive(Debug)]
struct Served {
    group: Option<NamedGroup>,
    tls: Option<ProtocolVersion>,
    requests: Vec<(Method, Version)>,
}

// ------------------------------------------------------------- certificates

struct Ca {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    pem: String,
}

fn keypair(algorithm: &'static rcgen::SignatureAlgorithm) -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(algorithm).unwrap_or_else(|e| panic!("keypair: {e}"))
}

fn mint_ca(name: &str, algorithm: &'static rcgen::SignatureAlgorithm) -> Ca {
    let key = keypair(algorithm);
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap_or_else(|e| panic!("ca params: {e}"));
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let pem = params
        .self_signed(&key)
        .unwrap_or_else(|e| panic!("ca: {e}"))
        .pem();
    Ca { params, key, pem }
}

/// Configures a store whose certificate `ca` issued for `name`, offering both
/// HTTP versions.
fn store(
    ca: &Ca,
    name: &str,
    algorithm: &'static rcgen::SignatureAlgorithm,
    groups: &[&'static dyn SupportedKxGroup],
    versions: &[&'static SupportedProtocolVersion],
) -> ServerConfig {
    let key = keypair(algorithm);
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap_or_else(|e| panic!("leaf params: {e}"));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = params
        .signed_by(&key, &rcgen::Issuer::from_params(&ca.params, &ca.key))
        .unwrap_or_else(|e| panic!("leaf: {e}"));
    let provider = CryptoProvider {
        kx_groups: groups.to_vec(),
        ..default_provider()
    };
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap_or_else(|e| panic!("store versions: {e}"))
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap_or_else(|e| panic!("store certificate: {e}"));
    config.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    config
}

// ----------------------------------------------------------------- exchange

/// Serves the next connection until the client closes it. Returns `None` if
/// the handshake fails.
async fn serve_one(listener: &TcpListener, config: ServerConfig, reply: Reply) -> Option<Served> {
    let (socket, _) = listener
        .accept()
        .await
        .unwrap_or_else(|e| panic!("accept: {e}"));
    let tls = TlsAcceptor::from(Arc::new(config))
        .accept(socket)
        .await
        .ok()?;
    let connection = tls.get_ref().1;
    let group = connection
        .negotiated_key_exchange_group()
        .map(SupportedKxGroup::name);
    let version = connection.protocol_version();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let service = service_fn(move |request: Request<Incoming>| {
        seen.lock()
            .unwrap_or_else(|e| panic!("requests lock: {e}"))
            .push((request.method().clone(), request.version()));
        std::future::ready(match reply {
            Reply::Object => Response::builder()
                .header("etag", "\"e\"")
                .header("last-modified", "Thu, 01 Jan 2026 00:00:00 GMT")
                .body(Full::new(Bytes::from_static(CONTENT.as_bytes())))
                .map_err(io::Error::other),
            Reply::Hangup => Err(io::Error::other("hang up")),
        })
    });
    // A hang-up ends the connection with the service's own error.
    let _ = auto::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(tls), service)
        .await;
    let requests = requests
        .lock()
        .unwrap_or_else(|e| panic!("requests lock: {e}"))
        .clone();
    Some(Served {
        group,
        tls: version,
        requests,
    })
}

/// A client process. Dropping it kills the process and collects its exit.
struct ClientProcess(Child);

impl ClientProcess {
    /// Waits for the process to end, without blocking the runtime.
    #[expect(
        clippy::disallowed_methods,
        reason = "a real process ends outside the simulator and the Clock seam"
    )]
    async fn ended(&mut self) {
        while self
            .0
            .try_wait()
            .unwrap_or_else(|e| panic!("look at child: {e}"))
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Ends the process if it still runs. Returns its exit, standard output
    /// and standard error.
    fn finish(mut self) -> (ExitStatus, String, String) {
        let _ = self.0.kill();
        let status = self
            .0
            .wait()
            .unwrap_or_else(|e| panic!("wait for child: {e}"));
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        if let (Some(mut out), Some(mut err)) = (self.0.stdout.take(), self.0.stderr.take()) {
            out.read_to_end(&mut stdout)
                .and_then(|_| err.read_to_end(&mut stderr))
                .unwrap_or_else(|e| panic!("read child output: {e}"));
        }
        (
            status,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    }
}

impl Drop for ClientProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Makes `call` from a child process that trusts only `root`, against a store
/// that serves one connection. Returns what the store saw and the child's
/// outcome, and checks that the client opened no second connection.
async fn exchange(
    config: ServerConfig,
    root: &Ca,
    call: Call,
    reply: Reply,
    process_provider: bool,
) -> (Option<Served>, String) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"))
        .port();
    let scratch = ScratchDir::new("granary-object-store-tls");
    let roots = scratch.path("roots.pem");
    std::fs::write(&roots, &root.pem).unwrap_or_else(|e| panic!("write roots: {e}"));
    let executable = std::env::current_exe().unwrap_or_else(|e| panic!("current exe: {e}"));
    // Declared after `scratch`, so the process ends before its roots go away.
    let mut client = ClientProcess(
        Command::new(executable)
            .args(["--exact", "object_store_call", "--ignored", "--nocapture"])
            .env_remove("SSL_CERT_DIR")
            .env("SSL_CERT_FILE", &roots)
            .env(ENV_ENDPOINT, format!("https://{HOST}:{port}"))
            .env(ENV_CALL, format!("{call:?}"))
            .env(ENV_PROCESS_PROVIDER, process_provider.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn child: {e}")),
    );
    let served = tokio::time::timeout(EXCHANGE_TIMEOUT, async {
        let served = serve_one(&listener, config, reply).await;
        client.ended().await;
        served
    })
    .await;
    let (status, stdout, stderr) = client.finish();
    let report = format!("{status}: {stdout}{stderr}");
    let served = served.unwrap_or_else(|_| panic!("not done after {EXCHANGE_TIMEOUT:?}, {report}"));
    assert!(status.success(), "child failed, {report}");
    let outcome = stdout
        .lines()
        .find_map(|line| line.split_once("OUTCOME ").map(|(_, outcome)| outcome))
        .unwrap_or_else(|| panic!("child reported no outcome: {report}"))
        .to_owned();
    // The child has exited, so a second connection would already be queued.
    let second = listener
        .into_std()
        .and_then(|listener| listener.accept())
        .map_err(|e| e.kind());
    assert!(
        matches!(second, Err(io::ErrorKind::WouldBlock)),
        "the client connected again: {second:?}"
    );
    (served, outcome)
}

/// Reads the object from a store the client must accept. Returns what the
/// store saw with and without a different process-wide provider.
async fn reads(config: ServerConfig, root: &Ca, call: Call) -> [Served; 2] {
    let mut all = Vec::new();
    for process_provider in [false, true] {
        let (served, outcome) =
            exchange(config.clone(), root, call, Reply::Object, process_provider).await;
        assert!(
            outcome.contains(CONTENT),
            "process provider {process_provider}: {outcome}"
        );
        let served =
            served.unwrap_or_else(|| panic!("process provider {process_provider}: no handshake"));
        assert_eq!(served.requests.len(), 1, "{served:?}");
        all.push(served);
    }
    all.try_into()
        .unwrap_or_else(|all| panic!("expected two rows: {all:?}"))
}

/// The child process of [`exchange`]: one call, whose outcome it prints.
#[tokio::test]
#[ignore = "invoked in a subprocess by the tests in this file"]
async fn object_store_call() {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|e| panic!("{name}: {e}"));
    let process_provider = env(ENV_PROCESS_PROVIDER) == "true";
    if process_provider {
        // No store in this file accepts this exchange, and no certificate
        // passes a check without signature algorithms.
        CryptoProvider {
            kx_groups: vec![kx_group::MLKEM1024],
            signature_verification_algorithms: WebPkiSupportedAlgorithms {
                all: &[],
                mapping: &[],
            },
            cipher_suites: vec![cipher_suite::TLS13_AES_128_GCM_SHA256],
            ..default_provider()
        }
        .install_default()
        .unwrap();
    }
    let call = env(ENV_CALL);
    let mut options = ClientOptions::default().with_timeout(Duration::from_secs(10));
    if call == format!("{:?}", Call::GetHttp2) {
        options = options.with_config(ClientConfigKey::Http1Only, "false");
    }
    let builder = AmazonS3Builder::new()
        .with_http_connector(NoRedirectConnector)
        .with_endpoint(env(ENV_ENDPOINT))
        .with_bucket_name("bucket")
        .with_skip_signature(true)
        .with_retry(RetryConfig {
            max_retries: 0,
            ..RetryConfig::default()
        })
        .with_client_options(options);
    let path = Path::from("key");
    if call == format!("{:?}", Call::Create) {
        let client = CreateClient::new(builder).unwrap();
        let outcome = create_once(&client, &path, CONTENT.into()).await;
        println!("OUTCOME {outcome:?}");
    } else {
        let read = match builder.build().unwrap().get(&path).await {
            Ok(object) => object.bytes().await,
            Err(error) => Err(error),
        };
        println!("OUTCOME {read:?}");
    }
    assert_eq!(
        CryptoProvider::get_default().is_some(),
        process_provider,
        "a store connection installed a process-wide provider"
    );
}

// --------------------------------------------------------------------- rows

#[tokio::test]
async fn hybrid_exchange_is_chosen_when_the_store_supports_it() {
    let ca = mint_ca("root", &rcgen::PKCS_ECDSA_P256_SHA256);
    let config = store(
        &ca,
        HOST,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        ALL_GROUPS,
        &[&TLS13, &TLS12],
    );
    for served in reads(config, &ca, Call::Get).await {
        assert_eq!(served.group, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(served.tls, Some(ProtocolVersion::TLSv1_3));
    }
}

#[tokio::test]
async fn a_store_without_the_hybrid_exchange_still_works() {
    let ca = mint_ca("root", &rcgen::PKCS_ECDSA_P256_SHA256);
    for group in [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1] {
        let config = store(
            &ca,
            HOST,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &[group],
            &[&TLS13],
        );
        for served in reads(config, &ca, Call::Get).await {
            assert_eq!(served.group, Some(group.name()));
        }
    }
}

#[tokio::test]
async fn a_store_that_speaks_only_tls_1_2_still_works() {
    let ca = mint_ca("root", &rcgen::PKCS_ECDSA_P256_SHA256);
    let config = store(
        &ca,
        HOST,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        ALL_GROUPS,
        &[&TLS12],
    );
    for served in reads(config, &ca, Call::Get).await {
        assert_eq!(served.tls, Some(ProtocolVersion::TLSv1_2));
    }
}

/// The root and the store's own certificate both use the named algorithm.
#[tokio::test]
async fn rsa_and_other_certificate_types_still_work() {
    for algorithm in [
        &rcgen::PKCS_RSA_SHA256,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ECDSA_P521_SHA512,
        &rcgen::PKCS_ED25519,
    ] {
        let ca = mint_ca("root", algorithm);
        let config = store(&ca, HOST, algorithm, ALL_GROUPS, &[&TLS13]);
        reads(config, &ca, Call::Get).await;
    }
}

#[tokio::test]
async fn untrusted_roots_and_wrong_host_names_are_refused() {
    let algorithm = &rcgen::PKCS_ECDSA_P256_SHA256;
    let (ca, other_ca) = (mint_ca("root", algorithm), mint_ca("other root", algorithm));
    for (issuer, name, reason) in [
        (&other_ca, HOST, "UnknownIssuer"),
        (&ca, "elsewhere.invalid", "NotValidForName"),
    ] {
        let config = store(issuer, name, algorithm, ALL_GROUPS, &[&TLS13, &TLS12]);
        for process_provider in [false, true] {
            let (served, outcome) = exchange(
                config.clone(),
                &ca,
                Call::Get,
                Reply::Object,
                process_provider,
            )
            .await;
            assert!(outcome.contains(reason), "{reason}: {outcome}");
            assert!(served.is_none(), "{reason}: {served:?}");
        }
    }
}

/// The store offers HTTP/2 and HTTP/1.1, so the client's offer decides.
#[tokio::test]
async fn http_version_follows_the_client_option() {
    let ca = mint_ca("root", &rcgen::PKCS_ECDSA_P256_SHA256);
    let config = store(
        &ca,
        HOST,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        ALL_GROUPS,
        &[&TLS13],
    );
    for (call, version) in [
        (Call::Get, Version::HTTP_11),
        (Call::GetHttp2, Version::HTTP_2),
    ] {
        for served in reads(config.clone(), &ca, call).await {
            assert_eq!(served.requests, [(Method::GET, version)], "{call:?}");
        }
    }
}

/// A create whose connection closes without a response is not sent again.
#[tokio::test]
async fn a_create_is_sent_once_over_http1() {
    let ca = mint_ca("root", &rcgen::PKCS_ECDSA_P256_SHA256);
    let config = store(
        &ca,
        HOST,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        ALL_GROUPS,
        &[&TLS13],
    );
    for (reply, expected) in [(Reply::Object, "Created"), (Reply::Hangup, "Unknown")] {
        for process_provider in [false, true] {
            let (served, outcome) =
                exchange(config.clone(), &ca, Call::Create, reply, process_provider).await;
            let row = format!("{reply:?}, process provider {process_provider}: {outcome}");
            assert!(outcome.starts_with(expected), "{row}");
            let served = served.unwrap_or_else(|| panic!("no handshake, {row}"));
            assert_eq!(served.requests, [(Method::PUT, Version::HTTP_11)], "{row}");
        }
    }
}
