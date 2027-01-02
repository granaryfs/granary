// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![expect(
    clippy::disallowed_methods,
    reason = "drive both ends of the transport in tests"
)]

use std::future::{Ready, pending, ready};
use std::sync::atomic::AtomicUsize;

use rcgen::CertifiedKey;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf, duplex};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::*;

const TOKEN: [u8; 64] = [b'a'; 64];
/// Certificate PEM whose body is not base64, so parsing it fails.
const BROKEN_CERT: &str = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
const WATCHDOG: Duration = Duration::from_secs(8);

struct Fixture {
    cert: CertifiedKey<rcgen::KeyPair>,
    endpoint: Endpoint,
}

impl Fixture {
    fn new(endpoint: &str, san: &str) -> Self {
        let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let cert = rcgen::CertificateParams::new(vec![san.to_owned()])
            .unwrap()
            .self_signed(&signing_key)
            .unwrap();
        Self {
            cert: CertifiedKey { cert, signing_key },
            endpoint: endpoint.parse().unwrap(),
        }
    }

    fn config(&self) -> Configuration {
        Configuration::new(
            self.endpoint,
            &TOKEN,
            self.cert.cert.pem().as_bytes(),
            self.cert.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap()
    }

    fn client(&self, offer: Option<&[u8]>) -> TlsConnector {
        self.client_from(crate::crypto_provider(), offer)
    }

    fn client_from(&self, provider: CryptoProvider, offer: Option<&[u8]>) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.cert.der().clone()).unwrap();
        let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols.extend(offer.map(<[u8]>::to_vec));
        TlsConnector::from(Arc::new(client))
    }
}

fn fixture() -> Fixture {
    Fixture::new("127.0.0.1:9900", "127.0.0.1")
}

/// A fixture for a real socket, on a port that was free a moment ago.
fn free_port_fixture() -> Fixture {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = reserved.local_addr().unwrap().to_string();
    Fixture::new(&endpoint, "127.0.0.1")
}

fn report(sender: UnboundedSender<Event>) -> impl Fn(Event) {
    move |event| {
        let _ = sender.send(event);
    }
}

fn render() -> Ready<Result<Vec<u8>, Failure>> {
    ready(Ok(b"one_metric 1\n".to_vec()))
}

/// Deferred startup acknowledges the socket before a renderer is available.
#[tokio::test]
async fn parked_listener_acknowledges_before_renderer_arrives() {
    let fixture = free_port_fixture();
    let (release, parked) = tokio::sync::oneshot::channel::<()>();
    let (result, finished) = mpsc::channel();
    let (tx, mut events) = unbounded_channel();
    let starter = std::thread::spawn(move || {
        let listener = start_when_ready(
            fixture.config(),
            async move { parked.await.ok().map(|()| render) },
            report(tx),
        );
        let _ = result.send(listener);
    });
    let listener = finished.recv_timeout(WATCHDOG).unwrap().unwrap();
    release.send(()).unwrap();
    assert!(matches!(outcome(&mut events).await, Event::Started));
    starter.join().unwrap();
    drop(listener);
    assert!(matches!(outcome(&mut events).await, Event::Stopped));
    assert_eq!(timeout(WATCHDOG, events.recv()).await.unwrap(), None);
}

/// Reports whether a panic drops the callback of the worker.
struct WorkerEnd(mpsc::Sender<bool>);

impl Drop for WorkerEnd {
    fn drop(&mut self) {
        let _ = self.0.send(std::thread::panicking());
    }
}

/// A listener that is dropped while its worker waits for the renderer never
/// starts, and the wait ends without a panic.
#[tokio::test]
async fn parked_listener_ends_quietly_when_it_is_dropped() {
    let fixture = free_port_fixture();
    let (_release, parked) = tokio::sync::oneshot::channel::<()>();
    let (waits, waiting) = mpsc::channel();
    let (ended, end) = mpsc::channel();
    let ended = WorkerEnd(ended);
    let (tx, mut events) = unbounded_channel();
    let notify = report(tx);
    let listener = start_when_ready(
        fixture.config(),
        async move {
            waits.send(()).unwrap();
            parked.await.ok().map(|()| render)
        },
        move |event| {
            let _ = &ended;
            notify(event);
        },
    )
    .unwrap();
    waiting.recv_timeout(WATCHDOG).unwrap();
    drop(listener);
    assert_eq!(timeout(WATCHDOG, events.recv()).await.unwrap(), None);
    assert_eq!(end.recv_timeout(WATCHDOG), Ok(false));
}

async fn connect<I>(
    connector: &TlsConnector,
    endpoint: Endpoint,
    stream: I,
) -> io::Result<TlsStream<I>>
where
    I: AsyncRead + AsyncWrite + Unpin,
{
    connector.connect(endpoint.0.ip().into(), stream).await
}

fn request(
    endpoint: Endpoint,
    method: &str,
    path: &str,
    version: &str,
    auth: &[&[u8]],
    extra: &str,
) -> Vec<u8> {
    let mut head = format!("{method} {path} {version}\r\nHost: {}\r\n", endpoint.0).into_bytes();
    for token in auth {
        head.extend_from_slice(b"Authorization: Bearer ");
        head.extend_from_slice(token);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(extra.as_bytes());
    head.extend_from_slice(b"\r\n");
    head
}

fn get(endpoint: Endpoint, extra: &str) -> Vec<u8> {
    request(endpoint, "GET", "/metrics", "HTTP/1.1", &[&TOKEN], extra)
}

fn padded_head(endpoint: Endpoint, len: usize) -> Vec<u8> {
    let head = get(endpoint, "X-Padding: \r\n");
    get(
        endpoint,
        &format!("X-Padding: {}\r\n", "a".repeat(len - head.len())),
    )
}

async fn read_reply(stream: &mut (impl AsyncRead + Unpin)) -> (Vec<u8>, Option<io::ErrorKind>) {
    let mut response = Vec::new();
    let error = timeout(WATCHDOG, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .err()
        .map(|err| err.kind());
    (response, error)
}

async fn outcome(events: &mut UnboundedReceiver<Event>) -> Event {
    timeout(WATCHDOG, events.recv()).await.unwrap().unwrap()
}

fn assert_reply(reply: &[u8], status: u16, handler: bool) {
    let response = std::str::from_utf8(reply).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        head.lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1)),
        Some(status.to_string().as_str())
    );
    assert_eq!(
        head.lines().any(|line| line == "cache-control: no-store"),
        handler
    );
    if handler {
        assert!(head.lines().any(|line| line == "connection: close"));
        assert!(body.len() <= if status == 200 { MAX_RESPONSE } else { 256 });
    } else {
        assert!(body.is_empty());
    }
}

async fn exchange(
    fixture: &Fixture,
    request: &[u8],
    alpn: Option<&[u8]>,
) -> (Vec<u8>, Option<io::ErrorKind>, Vec<Event>) {
    let (stop, shutdown) = watch::channel(false);
    let (tx, mut events) = unbounded_channel();
    let service = Arc::new(Service::new(fixture.config(), render, report(tx)));
    let (client, server) = duplex(32_768);
    let task = tokio::spawn(connection(server, service, shutdown));
    let mut tls = timeout(
        WATCHDOG,
        connect(&fixture.client(alpn), fixture.endpoint, client),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), alpn);
    tls.write_all(request).await.unwrap();
    let (response, error) = read_reply(&mut tls).await;
    task.await.unwrap();
    drop(stop);
    let mut observed = Vec::new();
    while let Ok(event) = events.try_recv() {
        observed.push(event);
    }
    (response, error, observed)
}

#[test]
fn address_and_peer_profile() {
    for allowed in ["127.0.0.1:1", "[::1]:65535", "[0:0:0:0:0:0:0:1]:9900"] {
        let endpoint: Endpoint = allowed.parse().unwrap();
        assert!(bound_address(endpoint, endpoint.0));
        assert!(peer_address(
            endpoint,
            SocketAddr::new(endpoint.0.ip(), 12345)
        ));
    }
    let v4 = "127.0.0.1:9900".parse().unwrap();
    let v6 = "[::1]:9900".parse().unwrap();
    for denied in [
        "localhost:9900",
        "127.0.0.1:0",
        "[::1]:65536",
        "0.0.0.0:9900",
        "[::]:9900",
        "[::ffff:127.0.0.1]:9900",
        "127.0.0.2:9900",
        "192.0.2.1:9900",
        "[::1%3]:9900",
        "[2001:db8::1]:9900",
    ] {
        assert_eq!(
            denied.parse::<Endpoint>(),
            Err(ConfigurationError::Address),
            "{denied}"
        );
        if let Ok(addr) = denied.parse::<SocketAddr>()
            && addr.port() == 9900
        {
            assert!(
                !bound_address(v4, addr) && !bound_address(v6, addr),
                "{denied}"
            );
            assert!(
                !peer_address(v4, addr) && !peer_address(v6, addr),
                "{denied}"
            );
        }
    }
    assert!(!bound_address(v4, "127.0.0.1:9901".parse().unwrap()));
    assert!(!peer_address(v6, "127.0.0.1:9900".parse().unwrap()));
    assert!(matching_host("127.0.0.1:443".parse().unwrap(), "127.0.0.1"));
    assert!(matching_host(
        "[::1]:443".parse().unwrap(),
        "[0:0:0:0:0:0:0:1]"
    ));
    assert!(!matching_host(v4, "127.0.0.1"));
}

/// The bearer must be exactly 64 lowercase hex digits. Every other token,
/// a file's trailing newline included, is refused as `Token`, and before
/// any TLS material is parsed.
#[test]
fn configuration_refuses_a_noncanonical_token_by_name() {
    let fixture = fixture();
    let cert = fixture.cert.cert.pem();
    let key = fixture.cert.signing_key.serialize_pem();
    let mut newline = TOKEN.to_vec();
    newline.push(b'\n');
    let cases: [(&str, &[u8]); 7] = [
        ("empty", b""),
        ("63 digits", &TOKEN[..63]),
        ("65 digits", &[b'a'; 65]),
        ("trailing newline", &newline),
        ("uppercase", &[b'A'; 64]),
        ("not hex", &[b'g'; 64]),
        ("not UTF-8", &[0xff; 64]),
    ];
    for (label, token) in cases {
        let result = Configuration::new(fixture.endpoint, token, cert.as_bytes(), key.as_bytes());
        assert_eq!(result.err(), Some(ConfigurationError::Token), "{label}");
    }
    assert_eq!(
        Configuration::new(fixture.endpoint, b"", BROKEN_CERT.as_bytes(), b"").err(),
        Some(ConfigurationError::Token),
        "token is checked first"
    );
}

/// Unusable certificate or key PEM is refused as `Tls`, including a key
/// that belongs to a different certificate.
#[test]
fn configuration_refuses_unusable_tls_material_by_name() {
    let other = fixture();
    let fixture = fixture();
    let cert = fixture.cert.cert.pem();
    let key = fixture.cert.signing_key.serialize_pem();
    let other_key = other.cert.signing_key.serialize_pem();
    let cases: [(&str, &str, &str); 5] = [
        ("no certificate", "", &key),
        ("malformed certificate", BROKEN_CERT, &key),
        ("no key", &cert, ""),
        ("certificate as key", &cert, &cert),
        ("key of another certificate", &cert, &other_key),
    ];
    for (label, certificate, private_key) in cases {
        let result = Configuration::new(
            fixture.endpoint,
            &TOKEN,
            certificate.as_bytes(),
            private_key.as_bytes(),
        );
        assert_eq!(result.err(), Some(ConfigurationError::Tls), "{label}");
    }
}

/// The server accepts one trailing newline and requires the exact loopback IP SAN.
#[test]
fn server_metrics_credentials_require_the_listener_ip() {
    let mut token = TOKEN.to_vec();
    token.push(b'\n');
    for (address, san) in [("127.0.0.1:9900", "127.0.0.1"), ("[::1]:9900", "::1")] {
        let f = Fixture::new(address, san);
        let cert = f.cert.cert.pem();
        let key = f.cert.signing_key.serialize_pem();
        assert!(
            Configuration::for_server(f.endpoint, &token, cert.as_bytes(), key.as_bytes()).is_ok()
        );
        let wrong = Fixture::new(address, "localhost");
        assert_eq!(
            Configuration::for_server(
                f.endpoint,
                &token,
                wrong.cert.cert.pem().as_bytes(),
                key.as_bytes()
            )
            .err(),
            Some(ConfigurationError::IpSan)
        );
        assert_eq!(
            Configuration::for_server(
                f.endpoint,
                &token,
                cert.as_bytes(),
                wrong.cert.signing_key.serialize_pem().as_bytes()
            )
            .err(),
            Some(ConfigurationError::KeyMismatch)
        );
    }
    let f = fixture();
    token.push(b'\n');
    assert_eq!(
        Configuration::for_server(
            f.endpoint,
            &token,
            f.cert.cert.pem().as_bytes(),
            f.cert.signing_key.serialize_pem().as_bytes()
        )
        .err(),
        Some(ConfigurationError::Token)
    );
}

/// Both profiles reject bad TLS material, with specific errors in the server profile.
#[test]
fn server_metrics_classifies_bad_pem() {
    let f = fixture();
    let cert = f.cert.cert.pem();
    let key = f.cert.signing_key.serialize_pem();
    for (certificate, private_key, error) in [
        (BROKEN_CERT, key.as_str(), ConfigurationError::Certificate),
        ("", key.as_str(), ConfigurationError::Certificate),
        (
            "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n",
            key.as_str(),
            ConfigurationError::Certificate,
        ),
        (
            &format!("{cert}-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"),
            key.as_str(),
            ConfigurationError::Certificate,
        ),
        (cert.as_str(), BROKEN_CERT, ConfigurationError::Key),
        (
            cert.as_str(),
            "-----BEGIN PRIVATE KEY-----\nYQ==\n-----END PRIVATE KEY-----\n",
            ConfigurationError::Key,
        ),
    ] {
        assert_eq!(
            Configuration::for_server(
                f.endpoint,
                &TOKEN,
                certificate.as_bytes(),
                private_key.as_bytes(),
            )
            .err(),
            Some(error)
        );
        assert_eq!(
            Configuration::new(
                f.endpoint,
                &TOKEN,
                certificate.as_bytes(),
                private_key.as_bytes(),
            )
            .err(),
            Some(ConfigurationError::Tls)
        );
    }
}

/// A fifth active connection waits for the next vacant slot and rate allowance.
#[tokio::test(start_paused = true)]
async fn server_metrics_pauses_accept_at_four_and_paces_the_next_socket() {
    let f = fixture();
    let mut config = f.config();
    config.server_profile = true;
    let (stop, shutdown) = watch::channel(false);
    let (tx, mut events) = unbounded_channel();
    let (opened, mut peers) = unbounded_channel();
    let mut work = std::pin::pin!(worker(
        move |_| {
            let (client, server) = duplex(64);
            opened.send(client).unwrap();
            Poll::Ready(Ok((server, f.endpoint.0)))
        },
        stop.clone(),
        shutdown,
        Arc::new(Service::new(config, render, report(tx))),
    ));
    let mut active = Vec::new();
    for _ in 0..4 {
        std::future::poll_fn(|cx| {
            assert!(work.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        active.push(peers.try_recv().unwrap());
    }
    assert!(peers.try_recv().is_err());
    drop(active.pop());
    tokio::task::yield_now().await;
    std::future::poll_fn(|cx| {
        assert!(work.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert!(peers.try_recv().is_err());
    tokio::time::advance(ACCEPT_SPACING).await;
    std::future::poll_fn(|cx| {
        assert!(work.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    active.push(peers.try_recv().unwrap());
    tokio::time::advance(ACCEPT_SPACING).await;
    std::future::poll_fn(|cx| {
        assert!(work.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert!(
        peers.try_recv().is_err(),
        "the full set must block after pacing ends"
    );
    drop(active.pop());
    tokio::task::yield_now().await;
    std::future::poll_fn(|cx| {
        assert!(work.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let fifth = peers.try_recv().unwrap();
    let connector = f.client(None);
    let _fifth = timeout(ACCEPT_SPACING, connect(&connector, f.endpoint, fifth))
        .await
        .unwrap()
        .unwrap();
    stop.send_replace(true);
    work.await;
    assert_eq!(events.try_recv().unwrap(), Event::Stopped);
}

#[test]
fn admission_reserves_at_most_four_connection_slots() {
    let endpoint = "127.0.0.1:9900".parse().unwrap();
    let peer = "127.0.0.1:12345".parse().unwrap();
    for active in 0..4 {
        assert!(can_admit(endpoint, peer, active));
    }
    assert!(!can_admit(endpoint, peer, 4));
}

#[test]
fn accept_errors_distinguish_connection_failures_from_listener_failures() {
    for kind in [
        io::ErrorKind::Interrupted,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::ConnectionReset,
    ] {
        assert!(retry_accept_error(&kind.into()), "{kind:?}");
    }

    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "aarch64", target_arch = "x86_64")
        )
    ))]
    for (name, linux, macos, retry) in [
        ("EINTR", 4, 4, true),
        ("ECONNABORTED", 103, 53, true),
        ("ECONNRESET", 104, 54, true),
        ("ENETDOWN", 100, 50, true),
        ("EPROTO", 71, 100, true),
        ("ENOPROTOOPT", 92, 42, true),
        ("EHOSTDOWN", 112, 64, true),
        #[cfg(target_os = "linux")]
        ("ENONET", 64, 0, true),
        ("EHOSTUNREACH", 113, 65, true),
        ("EOPNOTSUPP", 95, 102, true),
        ("ENETUNREACH", 101, 51, true),
        ("EMFILE", 24, 24, false),
        ("ENFILE", 23, 23, false),
        ("ENOBUFS", 105, 55, false),
        ("ENOMEM", 12, 12, false),
    ] {
        let errno = if cfg!(target_os = "macos") {
            macos
        } else {
            linux
        };
        assert_eq!(
            retry_accept_error(&io::Error::from_raw_os_error(errno)),
            retry,
            "{name}"
        );
    }
    assert!(!retry_accept_error(&io::Error::from_raw_os_error(i32::MAX)));
}

#[tokio::test]
async fn bearer_and_handler_refusals() {
    let f = fixture();
    let control = get(f.endpoint, "Content-Length: 0\r\n");
    let cases = [
        (200, control),
        (
            401,
            request(f.endpoint, "GET", "/metrics", "HTTP/1.1", &[], ""),
        ),
        (
            401,
            request(
                f.endpoint,
                "GET",
                "/metrics",
                "HTTP/1.1",
                &[&[b'b'; 64]],
                "",
            ),
        ),
        (
            400,
            request(
                f.endpoint,
                "GET",
                "/metrics",
                "HTTP/1.1",
                &[&TOKEN, &TOKEN],
                "",
            ),
        ),
        (
            405,
            request(f.endpoint, "POST", "/metrics", "HTTP/1.1", &[&TOKEN], ""),
        ),
        (
            404,
            request(f.endpoint, "GET", "/metrics?", "HTTP/1.1", &[&TOKEN], ""),
        ),
        (
            404,
            request(f.endpoint, "GET", "/other", "HTTP/1.1", &[&TOKEN], ""),
        ),
        (
            404,
            request(
                f.endpoint,
                "GET",
                "http://127.0.0.1:9900/metrics",
                "HTTP/1.1",
                &[&TOKEN],
                "",
            ),
        ),
        (
            400,
            request(f.endpoint, "GET", "/metrics", "HTTP/1.0", &[&TOKEN], ""),
        ),
        (400, get(f.endpoint, "Host: 127.0.0.1:9900\r\n")),
        (400, get(f.endpoint, "Origin: null\r\n")),
        (400, get(f.endpoint, "Upgrade: websocket\r\n")),
        (400, get(f.endpoint, "Connection: keep-alive, UpGrade\r\n")),
        (
            400,
            get(f.endpoint, "Expect: 100-continue\r\nContent-Length: 1\r\n"),
        ),
        (400, get(f.endpoint, "Expect: 100-continue\r\n")),
        (400, get(f.endpoint, "Transfer-Encoding: chunked\r\n")),
        (400, get(f.endpoint, "Content-Length: 1\r\n")),
    ];
    for (index, (status, request)) in cases.into_iter().enumerate() {
        let (response, error, events) = exchange(&f, &request, Some(b"http/1.1")).await;
        assert!(
            !response.is_empty(),
            "case {index}, expected {status}, close {error:?}"
        );
        let close = if index == 11 {
            Some(io::ErrorKind::UnexpectedEof)
        } else {
            None
        };
        assert_eq!(error, close, "case {index}, expected {status}");
        assert_reply(&response, status, true);
        let result = if status == 200 {
            ScrapeResult::Ok
        } else {
            ScrapeResult::Refused
        };
        assert_eq!(events, [Event::Scrape(result)]);
    }
    let (response, error, events) = exchange(&f, &get(f.endpoint, ""), None).await;
    assert_eq!(error, None);
    assert_reply(&response, 200, true);
    assert_eq!(events, [Event::Scrape(ScrapeResult::Ok)]);
}

#[tokio::test]
async fn fragment_suffix_preserves_route_and_bearer_check() {
    let f = fixture();
    let alpn = Some(b"http/1.1".as_slice());
    let (control, close, events) = exchange(&f, &get(f.endpoint, ""), alpn).await;
    assert_reply(&control, 200, true);
    assert_eq!(close, None);
    assert_eq!(events, [Event::Scrape(ScrapeResult::Ok)]);

    let authorized = request(f.endpoint, "GET", "/metrics#x", "HTTP/1.1", &[&TOKEN], "");
    assert_eq!(
        exchange(&f, &authorized, alpn).await,
        (control, close, events)
    );

    let unauthorized = request(f.endpoint, "GET", "/metrics#x", "HTTP/1.1", &[], "");
    let (response, close, events) = exchange(&f, &unauthorized, alpn).await;
    assert_reply(&response, 401, true);
    assert_eq!(close, None);
    assert_eq!(events, [Event::Scrape(ScrapeResult::Refused)]);
}

#[tokio::test]
async fn parser_refusals_and_independent_header_cap() {
    let f = fixture();
    let control = get(f.endpoint, &"X-Filler: a\r\n".repeat(14));
    let (response, error, events) = exchange(&f, &control, None).await;
    assert_eq!(error, None);
    assert_reply(&response, 200, true);
    assert_eq!(events, [Event::Scrape(ScrapeResult::Ok)]);
    for (status, request) in [
        (431, get(f.endpoint, &"X-Filler: a\r\n".repeat(15))),
        (400, get(f.endpoint, "Content-Length: x\r\n")),
        (
            400,
            get(f.endpoint, "Content-Length: 18446744073709551616\r\n"),
        ),
        (
            400,
            get(f.endpoint, "Content-Length: 0\r\nContent-Length: 1\r\n"),
        ),
        (400, get(f.endpoint, "Transfer-Encoding: gzip\r\n")),
        (
            431,
            get(f.endpoint, "Content-Length: 18446744073709551615\r\n"),
        ),
    ] {
        let (response, error, events) = exchange(&f, &request, None).await;
        assert_eq!(error, None);
        assert_reply(&response, status, false);
        assert_eq!(events, [Event::Scrape(ScrapeResult::Refused)]);
    }
    let (response, error, events) = exchange(&f, b"PRI * HTTP/2.0\r\n\r\n", None).await;
    assert_eq!(error, None);
    assert_reply(&response, 400, false);
    assert_eq!(events, [Event::Scrape(ScrapeResult::Refused)]);
    let (response, error, events) = exchange(&f, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", None).await;
    assert!(response.is_empty());
    assert_eq!(error, Some(io::ErrorKind::UnexpectedEof));
    assert_eq!(events, [Event::Scrape(ScrapeResult::Refused)]);
}

// Reports reads and pending writes so tests can synchronize with the server's I/O.
struct ObservedIo<I>(
    I,
    Option<UnboundedSender<usize>>,
    Option<UnboundedSender<()>>,
);

impl<I: AsyncRead + Unpin> AsyncRead for ObservedIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        if let (Poll::Ready(Ok(())), Some(observed)) = (&result, &self.1) {
            let read = buf.filled().len() - before;
            let _ = observed.send(read);
        }
        result
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for ObservedIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.0).poll_write(cx, bytes);
        if result.is_pending()
            && let Some(blocked) = &self.2
        {
            let _ = blocked.send(());
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn measure_head<I>(f: &Fixture, client: I, server: I, len: usize, split: Option<usize>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = Service::new(f.config(), render, |_| {});
    let (tx, mut rx) = unbounded_channel();
    let worker = tokio::spawn(async move {
        let tls = service.config.acceptor.accept(server).await.unwrap();
        serve_http(ObservedIo(tls, Some(tx), None), &service).await
    });
    let mut client = timeout(
        WATCHDOG,
        connect(&f.client(Some(b"http/1.1")), f.endpoint, client),
    )
    .await
    .unwrap()
    .unwrap();
    let head = padded_head(f.endpoint, len);
    assert_eq!(head.len(), len);
    if let Some(split) = split {
        let (prefix, suffix) = head.split_at(split);
        client.write_all(prefix).await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(timeout(WATCHDOG, rx.recv()).await.unwrap(), Some(split));
        client.write_all(suffix).await.unwrap();
    } else {
        client.write_all(&head).await.unwrap();
    }
    let (response, error) = read_reply(&mut client).await;
    assert_eq!(error, None);
    let outcome = worker.await.unwrap();
    if split.is_none() {
        assert_eq!(rx.recv().await, Some(8192));
    }
    if len == 8192 {
        assert_reply(&response, 200, true);
        assert_eq!(outcome, ScrapeResult::Ok);
    } else {
        assert_reply(&response, 431, false);
        assert_eq!(outcome, ScrapeResult::Refused);
    }
}

#[tokio::test]
async fn tls_head_byte_cap_with_controlled_reads() {
    let f = fixture();
    for len in [8192, 8193] {
        for split in [None, Some(1), Some(2048), Some(8191)] {
            let (client, server) = duplex(32_768);
            measure_head(&f, client, server, len, split).await;
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metrics_linux_tls_head_byte_cap_with_controlled_reads() {
    let f = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for len in [8192, 8193] {
        for split in [None, Some(1), Some(2048), Some(8191)] {
            let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            measure_head(&f, client, server, len, split).await;
        }
    }
}

/// A collector with only a classical key exchange gets no page from either
/// listener, and the listener reports nothing, as for every failed handshake.
/// A collector with rustls's defaults uses X25519MLKEM768.
#[tokio::test]
async fn collector_needs_the_hybrid_key_exchange_in_both_profiles() {
    let f = fixture();
    let cert = f.cert.cert.pem();
    let key = f.cert.signing_key.serialize_pem();
    let server_profile =
        || Configuration::for_server(f.endpoint, &TOKEN, cert.as_bytes(), key.as_bytes()).unwrap();
    let with_groups = |kx_groups| CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    };
    for (profile, config) in [
        ("client", &(|| f.config()) as &dyn Fn() -> Configuration),
        ("server", &server_profile),
    ] {
        for group in [
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ] {
            let (_stop, shutdown) = watch::channel(false);
            let (tx, mut events) = unbounded_channel();
            let service = Arc::new(Service::new(config(), render, report(tx)));
            let (client, server) = duplex(32_768);
            let worker = tokio::spawn(connection(server, service, shutdown));
            let collector = f.client_from(with_groups(vec![group]), None);
            let error = timeout(WATCHDOG, connect(&collector, f.endpoint, client))
                .await
                .unwrap()
                .expect_err("a classical key exchange must be refused");
            assert!(
                crate::pin::is_handshake_failure_alert(&error),
                "{profile}, {:?}: {error:?}",
                group.name()
            );
            timeout(WATCHDOG, worker).await.unwrap().unwrap();
            assert!(events.try_recv().is_err(), "{profile} reported a handshake");
        }

        let (client, server) = duplex(32_768);
        let acceptor = config().acceptor;
        let collector = f.client_from(aws_lc_rs::default_provider(), None);
        let accepting = tokio::spawn(async move { acceptor.accept(server).await });
        let client = timeout(WATCHDOG, connect(&collector, f.endpoint, client))
            .await
            .unwrap()
            .unwrap();
        let _server = timeout(WATCHDOG, accepting)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768),
            "{profile}"
        );
    }
}

#[tokio::test]
async fn tls_trust_ip_san_and_plaintext() {
    let f = fixture();
    let impostor = fixture();
    let wrong_san = Fixture::new("127.0.0.1:9900", "127.0.0.2");
    for (server, client) in [
        (&impostor, f.client(None)),
        (&wrong_san, wrong_san.client(None)),
    ] {
        let (stream, impostor) = duplex(32_768);
        let acceptor = server.config().acceptor;
        let witnessed = tokio::spawn(async move {
            if let Ok(mut tls) = acceptor.accept(impostor).await {
                let mut data = [0; 1];
                return tls.read(&mut data).await.is_ok_and(|read| read > 0);
            }
            false
        });
        let accepted = match timeout(WATCHDOG, connect(&client, f.endpoint, stream))
            .await
            .unwrap()
        {
            Ok(mut client) => {
                let _ = client.write_all(&get(f.endpoint, "")).await;
                true
            }
            Err(_) => false,
        };
        assert!(!accepted);
        assert!(!timeout(WATCHDOG, witnessed).await.unwrap().unwrap());
    }

    let (stop, shutdown) = watch::channel(false);
    let (tx, mut events) = unbounded_channel();
    let renders = Arc::new(AtomicUsize::new(0));
    let source = Arc::clone(&renders);
    let service = Arc::new(Service::new(
        f.config(),
        move || {
            source.fetch_add(1, Ordering::Relaxed);
            render()
        },
        report(tx),
    ));
    let (mut client, server) = duplex(32_768);
    let worker = tokio::spawn(connection(server, Arc::clone(&service), shutdown.clone()));
    client.write_all(&get(f.endpoint, "")).await.unwrap();
    let _ = read_reply(&mut client).await;
    worker.await.unwrap();
    let (client, server) = duplex(32_768);
    let worker = tokio::spawn(connection(server, service, shutdown));
    assert!(
        connect(&f.client(Some(b"h2")), f.endpoint, client)
            .await
            .is_err()
    );
    worker.await.unwrap();
    drop(stop);
    assert_eq!(renders.load(Ordering::Relaxed), 0);
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn cancellation_eof_and_render_failure_are_terminal() {
    let f = fixture();
    let (stop, shutdown) = watch::channel(false);
    let (tx, mut events) = unbounded_channel();
    let (captured, mut captured_rx) = unbounded_channel();
    let service = Arc::new(Service::new(
        f.config(),
        move || {
            let _ = captured.send(());
            pending::<Result<Vec<u8>, Failure>>()
        },
        report(tx),
    ));
    let (client, server) = duplex(32_768);
    let worker = tokio::spawn(connection(server, service, shutdown));
    let mut client = connect(&f.client(None), f.endpoint, client).await.unwrap();
    client.write_all(&get(f.endpoint, "")).await.unwrap();
    timeout(WATCHDOG, captured_rx.recv())
        .await
        .unwrap()
        .unwrap();
    stop.send_replace(true);
    assert_eq!(
        outcome(&mut events).await,
        Event::Scrape(ScrapeResult::Cancelled)
    );
    worker.await.unwrap();
    assert!(events.try_recv().is_err());

    let (_stop, shutdown) = watch::channel(false);
    let (tx, mut events) = unbounded_channel();
    let service = Arc::new(Service::new(
        f.config(),
        || ready(Err(Failure::Internal)),
        report(tx),
    ));
    let (client, server) = duplex(32_768);
    let worker = tokio::spawn(connection(server, Arc::clone(&service), shutdown.clone()));
    let mut client = connect(&f.client(None), f.endpoint, client).await.unwrap();
    client.shutdown().await.unwrap();
    let _ = read_reply(&mut client).await;
    worker.await.unwrap();
    assert_eq!(
        outcome(&mut events).await,
        Event::Scrape(ScrapeResult::Refused)
    );

    for attempt in 0..2 {
        let (client, server) = duplex(32_768);
        let worker = tokio::spawn(connection(server, Arc::clone(&service), shutdown.clone()));
        let mut client = connect(&f.client(None), f.endpoint, client).await.unwrap();
        client.write_all(&get(f.endpoint, "")).await.unwrap();
        let (response, error) = read_reply(&mut client).await;
        assert_eq!(error, None);
        assert_reply(&response, 503, true);
        if attempt == 0 {
            assert_eq!(outcome(&mut events).await, Event::Failed(Failure::Internal));
        }
        assert_eq!(
            outcome(&mut events).await,
            Event::Scrape(ScrapeResult::Failed)
        );
        worker.await.unwrap();
    }
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn render_failure_then_worker_io_failure_emits_both_events() {
    let f = fixture();
    let (stop, shutdown) = watch::channel(false);
    let (tx, mut events) = unbounded_channel();
    let service = Arc::new(Service::new(
        f.config(),
        || ready(Err(Failure::Internal)),
        report(tx),
    ));
    let (arrivals, mut accepting) = unbounded_channel();
    let worker = tokio::spawn(worker(
        move |cx| accepting.poll_recv(cx).map(|result| result.unwrap()),
        stop,
        shutdown,
        service,
    ));

    let (client, server) = duplex(32_768);
    arrivals
        .send(Err(io::ErrorKind::Interrupted.into()))
        .unwrap();
    arrivals.send(Ok((server, f.endpoint.0))).unwrap();
    let mut client = timeout(WATCHDOG, connect(&f.client(None), f.endpoint, client))
        .await
        .unwrap()
        .unwrap();
    client.write_all(&get(f.endpoint, "")).await.unwrap();
    let (response, error) = read_reply(&mut client).await;
    assert_eq!(error, None);
    assert_reply(&response, 503, true);
    assert_eq!(outcome(&mut events).await, Event::Failed(Failure::Internal));
    assert_eq!(
        outcome(&mut events).await,
        Event::Scrape(ScrapeResult::Failed)
    );

    arrivals
        .send(Err(io::Error::other("accept failed")))
        .unwrap();
    assert_eq!(outcome(&mut events).await, Event::Failed(Failure::Io));
    assert_eq!(outcome(&mut events).await, Event::Stopped);
    timeout(WATCHDOG, worker).await.unwrap().unwrap();
    assert!(events.try_recv().is_err());
}

/// The deadline closes idle handshakes, incomplete heads and blocked responses.
#[tokio::test(start_paused = true)]
async fn one_lifetime_covers_handshake_header_and_blocked_write() {
    let f = fixture();
    let (_stop, shutdown) = watch::channel(false);
    let (tx, mut events) = unbounded_channel();
    let (rendered, mut rendering) = unbounded_channel();
    let service = Arc::new(Service::new(
        f.config(),
        move || {
            let _ = rendered.send(());
            ready(Ok(vec![b'a'; MAX_RESPONSE]))
        },
        report(tx),
    ));
    let (mut handshake_peer, server) = duplex(1024);
    let handshake = tokio::spawn(connection(server, Arc::clone(&service), shutdown.clone()));

    let connector = f.client(None);
    let (client, server) = duplex(1024);
    let header = tokio::spawn(connection(server, Arc::clone(&service), shutdown.clone()));
    let mut header_peer = connect(&connector, f.endpoint, client).await.unwrap();
    header_peer
        .write_all(b"GET /metrics HTTP/1.1\r\n")
        .await
        .unwrap();

    let (client, server) = duplex(1024);
    let (blocked, mut pending_write) = unbounded_channel();
    let write = tokio::spawn(connection(
        ObservedIo(server, None, Some(blocked)),
        service,
        shutdown,
    ));
    let mut nonreader = connect(&connector, f.endpoint, client).await.unwrap();
    while pending_write.try_recv().is_ok() {}
    nonreader.write_all(&get(f.endpoint, "")).await.unwrap();
    timeout(WATCHDOG, rendering.recv()).await.unwrap().unwrap();
    timeout(WATCHDOG, pending_write.recv())
        .await
        .unwrap()
        .unwrap();

    let mut byte = [0; 1];
    assert!(
        timeout(Duration::from_millis(50), handshake_peer.read(&mut byte))
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(50), events.recv())
            .await
            .is_err()
    );
    assert_eq!(
        timeout(WATCHDOG, events.recv()).await.ok().flatten(),
        Some(Event::Scrape(ScrapeResult::Limited)),
        "the five-second deadline must close a TLS-admitted stalled connection"
    );
    assert_eq!(
        outcome(&mut events).await,
        Event::Scrape(ScrapeResult::Limited)
    );
    assert_eq!(
        timeout(WATCHDOG, handshake_peer.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    for task in [handshake, header, write] {
        timeout(WATCHDOG, task).await.unwrap().unwrap();
    }
    assert!(events.try_recv().is_err());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metrics_linux_occupied_and_free_ipv4_ipv6() {
    use tokio::net::TcpStream;

    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let held = std::net::TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        let addr = held.local_addr().unwrap();
        let f = Fixture::new(&addr.to_string(), &ip.to_string());
        let (tx, mut events) = unbounded_channel();
        let occupied = start(f.config(), render, report(tx));
        assert!(matches!(
            occupied,
            Err(StartError::Bind(error)) if error.kind() == io::ErrorKind::AddrInUse
        ));
        assert!(events.try_recv().is_err());
        drop(held);
        let (tx, mut events) = unbounded_channel();
        let owner = start(f.config(), render, report(tx)).unwrap();
        assert_eq!(outcome(&mut events).await, Event::Started);
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut tls = timeout(WATCHDOG, connect(&f.client(None), f.endpoint, stream))
            .await
            .unwrap()
            .unwrap();
        tls.write_all(&get(f.endpoint, "")).await.unwrap();
        let (response, error) = read_reply(&mut tls).await;
        assert_eq!(error, None);
        assert_reply(&response, 200, true);
        assert_eq!(outcome(&mut events).await, Event::Scrape(ScrapeResult::Ok));

        if ip.is_ipv4() {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            let stream = socket.connect(addr).await.unwrap();
            assert!(
                timeout(WATCHDOG, connect(&f.client(None), f.endpoint, stream))
                    .await
                    .unwrap()
                    .is_err()
            );
        }
        drop(owner);
        assert_eq!(outcome(&mut events).await, Event::Stopped);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metrics_linux_fifth_connection_closes_and_cancellation_drains() {
    use tokio::net::TcpStream;

    let f = free_port_fixture();
    let addr = f.endpoint.0;

    let (tx, mut events) = unbounded_channel();
    let (entered, mut renders) = unbounded_channel();
    let owner = start(
        f.config(),
        move || {
            let _ = entered.send(());
            pending::<Result<Vec<u8>, Failure>>()
        },
        report(tx),
    )
    .unwrap();
    assert_eq!(outcome(&mut events).await, Event::Started);

    let connector = f.client(None);
    let mut active = Vec::new();
    for _ in 0..4 {
        let socket = TcpStream::connect(addr).await.unwrap();
        let mut tls = timeout(WATCHDOG, connect(&connector, f.endpoint, socket))
            .await
            .unwrap()
            .unwrap();
        tls.write_all(&get(f.endpoint, "")).await.unwrap();
        timeout(WATCHDOG, renders.recv()).await.unwrap().unwrap();
        active.push(tls);
    }
    let fifth = TcpStream::connect(addr).await.unwrap();
    assert!(
        timeout(
            Duration::from_secs(1),
            connect(&connector, f.endpoint, fifth)
        )
        .await
        .unwrap()
        .is_err()
    );
    assert!(events.try_recv().is_err());

    drop(owner);
    for mut tls in active {
        let (response, error) = read_reply(&mut tls).await;
        assert!(response.is_empty());
        assert_eq!(error, Some(io::ErrorKind::UnexpectedEof));
        assert_eq!(
            outcome(&mut events).await,
            Event::Scrape(ScrapeResult::Cancelled)
        );
    }
    assert_eq!(outcome(&mut events).await, Event::Stopped);
    assert!(TcpStream::connect(addr).await.is_err());
}
