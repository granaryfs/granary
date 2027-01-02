// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Pinned loopback TLS and HTTP helpers for client tests.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::{
    bin_range::{BinRangeError, parse_bin_range},
    pin::{SpkiPin, spki_digest},
    tls::{ClientAuth, server_tls_config},
};
use granary_core::hash::{GrainId, ParseGrainIdError};
use http_body_util::Full;
use hyper::{
    HeaderMap, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{CONTENT_RANGE, HeaderValue, RANGE},
    http::response::Builder,
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{net::TcpListener, runtime::Runtime};
use tokio_rustls::TlsAcceptor;

/// Create a runtime for a peer that can answer the client's synchronous calls.
///
/// # Panics
/// Panics if the runtime cannot start.
#[must_use]
pub fn loopback_runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("build fixture runtime: {error}"))
}

/// Issue a self-signed ML-DSA-87 identity and its corresponding SPKI pin.
///
/// # Panics
/// Panics if certificate generation or TLS setup fails.
#[must_use]
pub fn serving_key() -> (TlsAcceptor, SpkiPin) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
        .unwrap_or_else(|error| panic!("keypair: {error}"));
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

/// Generate a self-signed ML-DSA-87 client identity as a PEM certificate and private key.
///
/// # Panics
/// Panics if certificate generation fails.
#[must_use]
pub fn client_identity_pem() -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
        .unwrap_or_else(|error| panic!("keypair: {error}"));
    let mut params = rcgen::CertificateParams::default();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params
        .self_signed(&key)
        .unwrap_or_else(|error| panic!("self-sign: {error}"));
    (cert.pem(), key.serialize_pem())
}

/// An HTTP peer bound to IPv4 loopback with an ephemeral TLS identity.
pub struct LoopbackTls {
    /// Base URL with the assigned port.
    pub endpoint: String,
    /// Pin for the identity installed when the peer started.
    pub pin: SpkiPin,
    acceptor: Arc<Mutex<TlsAcceptor>>,
    accepts: Arc<AtomicUsize>,
}

impl std::fmt::Debug for LoopbackTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackTls")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl LoopbackTls {
    /// Build a handler for each accepted connection, before starting its TLS handshake.
    ///
    /// # Panics
    /// Panics if the peer cannot bind loopback or configure its TLS identity.
    #[expect(
        clippy::disallowed_methods,
        reason = "the fixture server's accept loop is test harness concurrency the sim never drives"
    )]
    pub fn start<H, F, E>(runtime: &Runtime, make_handler: impl Fn() -> H + Send + 'static) -> Self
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

    /// Present a different TLS identity to subsequent connections.
    ///
    /// # Panics
    /// Panics if the fixture's TLS lock is poisoned.
    pub fn replace_acceptor(&self, acceptor: TlsAcceptor) {
        *self
            .acceptor
            .lock()
            .unwrap_or_else(|error| panic!("lock fixture TLS: {error}")) = acceptor;
    }

    /// Offer only HTTP/1.1 on subsequent connections.
    ///
    /// # Panics
    /// Panics if the fixture's TLS lock is poisoned.
    pub fn use_http1(&self) {
        let mut acceptor = self
            .acceptor
            .lock()
            .unwrap_or_else(|error| panic!("lock fixture TLS: {error}"));
        let mut config = acceptor.config().as_ref().clone();
        config.alpn_protocols = vec![crate::alpn::ALPN_HTTP11.to_vec()];
        *acceptor = TlsAcceptor::from(Arc::new(config));
    }

    /// Offer only the X25519 key exchange on subsequent connections, which a
    /// `GranaryFS` client refuses. The identity and its pin stay the same.
    ///
    /// # Panics
    /// Panics if the fixture's TLS lock is poisoned.
    pub fn use_classical_key_exchange(&self) {
        let provider = CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519],
            ..aws_lc_rs::default_provider()
        };
        self.use_tls(provider, &rustls::version::TLS13);
    }

    /// Offer only TLS 1.2 on subsequent connections, which a `GranaryFS` client
    /// refuses. The identity and its pin stay the same.
    ///
    /// # Panics
    /// Panics if the fixture's TLS lock is poisoned.
    pub fn use_tls12(&self) {
        // GranaryFS's provider has no key exchange for TLS 1.2.
        self.use_tls(aws_lc_rs::default_provider(), &rustls::version::TLS12);
    }

    /// Offer the version and key exchange of a `GranaryFS` server again on
    /// subsequent connections.
    ///
    /// # Panics
    /// Panics if the fixture's TLS lock is poisoned.
    pub fn use_granary_tls(&self) {
        self.use_tls(crate::crypto_provider(), &rustls::version::TLS13);
    }

    fn use_tls(
        &self,
        provider: CryptoProvider,
        version: &'static rustls::SupportedProtocolVersion,
    ) {
        let mut acceptor = self
            .acceptor
            .lock()
            .unwrap_or_else(|error| panic!("lock fixture TLS: {error}"));
        let current = acceptor.config();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap_or_else(|error| panic!("server tls: {error}"))
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&current.cert_resolver));
        config.alpn_protocols.clone_from(&current.alpn_protocols);
        *acceptor = TlsAcceptor::from(Arc::new(config));
    }

    /// Number of accepted TCP connections, including failed handshakes.
    #[must_use]
    pub fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}

/// Parse the digest segment of a fixture's `/bin/<digest>` route.
///
/// # Errors
/// Returns the grain ID parse error for a malformed digest.
pub fn bin_id(digest: &str) -> Result<GrainId, ParseGrainIdError> {
    format!("blake3:{digest}").parse()
}

/// A fixture's refusal of a bin read's `Range` request field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinRangeRefusal {
    /// Not exactly one well-formed `bytes=start-end` or `bytes=start-` field.
    Malformed,
    /// The first byte is at or beyond [`granary_core::binfmt::BIN_MAX_BYTES`].
    OffsetBeyondBin,
    /// More bytes than the shipped server's declared extent.
    ExtentTooWide,
}

impl BinRangeRefusal {
    /// The status and `granary-error` token the shipped server sends for this refusal.
    #[must_use]
    pub const fn status_and_token(self) -> (StatusCode, &'static str) {
        match self {
            Self::Malformed => (StatusCode::BAD_REQUEST, "bad-range"),
            Self::OffsetBeyondBin => (StatusCode::RANGE_NOT_SATISFIABLE, "bad-range"),
            Self::ExtentTooWide => (StatusCode::BAD_REQUEST, "extent-too-wide"),
        }
    }
}

/// A single HTTP byte range within the bin and extent limits.
#[derive(Debug, Clone, Copy)]
pub struct BinRange {
    start: u64,
    len: u32,
}

impl BinRange {
    /// Read the one `Range` field of a bin request.
    ///
    /// [`parse_bin_range`] decides the form and the ceiling, as it does for
    /// the shipped server.
    ///
    /// The field must be `bytes=start-end` with decimal digits only and an
    /// end that does not precede the start. An omitted or overflowing end
    /// asks for more than the declared extent, so it is refused as too wide
    /// unless the start is already beyond the bin.
    ///
    /// # Errors
    /// Returns [`BinRangeRefusal::Malformed`] for a missing, repeated or
    /// malformed field, then [`BinRangeRefusal::OffsetBeyondBin`] for a start
    /// at or beyond [`granary_core::binfmt::BIN_MAX_BYTES`], then
    /// [`BinRangeRefusal::ExtentTooWide`] for a range wider than the shipped
    /// server's declared extent.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, BinRangeRefusal> {
        let lines = headers
            .get_all(RANGE)
            .iter()
            .map(HeaderValue::to_str)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| BinRangeRefusal::Malformed)?;
        let requested = parse_bin_range(&lines).map_err(|error| match error {
            BinRangeError::Malformed => BinRangeRefusal::Malformed,
            BinRangeError::OffsetBeyondBin => BinRangeRefusal::OffsetBeyondBin,
        })?;
        let (start, len) = (requested.offset(), requested.byte_count());
        if len > declared_max_extent() {
            return Err(BinRangeRefusal::ExtentTooWide);
        }
        Ok(Self { start, len })
    }

    /// Offset and byte count for the bin store.
    #[must_use]
    pub const fn extent(self) -> (u64, u32) {
        (self.start, self.len)
    }

    /// A partial response for the bytes the store returned, with the total
    /// bin length undisclosed.
    ///
    /// The inclusive end comes from the returned length, so a read cut short
    /// by the end of the bin advertises the bytes it carries. Returns `None`
    /// when no bytes came back, which a range response cannot describe.
    #[must_use]
    pub fn response(self, returned: usize) -> Option<Builder> {
        let end = u64::try_from(returned)
            .ok()?
            .checked_sub(1)
            .and_then(|last| self.start.checked_add(last))?;
        Some(
            Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(CONTENT_RANGE, format!("bytes {}-{end}/*", self.start)),
        )
    }
}

fn declared_max_extent() -> u32 {
    // check-protocol-constants.py checks this declaration against the shipped server.
    include_str!("../../../scripts/protocol-constants.tsv")
        .lines()
        .find_map(|line| line.strip_prefix("Limit\tDECLARED_MAX_EXTENT\t"))
        .and_then(|extent| extent.parse().ok())
        .unwrap_or_else(|| panic!("missing or invalid DECLARED_MAX_EXTENT protocol row"))
}
