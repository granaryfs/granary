// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use granary_net::alpn::ALPN_HTTP11;
use granary_server::metrics::MetricsMode;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use super::tls::{connect, connector, mint_into};

pub(super) const LISTEN: &str = "GRANARY_METRICS_LISTEN";
pub(super) const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(super) const STOP_BOUND: Duration = Duration::from_secs(2);

/// Opens a TLS peer and holds it with an incomplete metrics request.
pub(super) async fn hold_peer(addr: SocketAddr, cert: &Path) -> io::Result<TlsStream<TcpStream>> {
    // Stay below the exporter's five-second lifetime, even at capacity.
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = connect(addr, &connector(cert, ALPN_HTTP11)).await?;
        let partial =
            format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\n");
        stream.write_all(partial.as_bytes()).await?;
        stream.flush().await?;
        Ok(stream)
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "metrics peer did not open in two seconds",
        )
    })?
}

/// Checks that a metrics peer still waits for the end of its request.
#[track_caller]
pub(super) fn assert_peer_held(peer: &mut (impl AsyncRead + Unpin)) {
    let mut byte = [0];
    let mut buf = ReadBuf::new(&mut byte);
    let mut cx = Context::from_waker(Waker::noop());
    let read = Pin::new(peer).poll_read(&mut cx, &mut buf);
    assert!(
        matches!(read, Poll::Pending),
        "metrics peer ended or replied before the checkpoint: {read:?}, {} bytes read",
        buf.filled().len(),
    );
}

/// Checks right after a signal that no peer opened since `opened` had reached
/// the exporter's five-second lifetime, so the signal met a held connection.
#[track_caller]
pub(super) fn assert_signal_met_held_peers(opened: Instant) {
    let held = opened.elapsed();
    assert!(
        held < Duration::from_secs(5),
        "{held:?} passed from the first metrics peer to the check after the signal, so the peers may have ended before it"
    );
}

/// Provisions the exporter while its candidate address is reserved.
pub(super) fn provision_listener(path: &Path) -> io::Result<(SocketAddr, PathBuf)> {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = reserved.local_addr()?;
    let cert = provision(path)?;
    Ok((address, cert))
}

/// Installs a synthetic bearer and a separate loopback TLS pair.
pub(super) fn provision(path: &Path) -> io::Result<PathBuf> {
    std::fs::DirBuilder::new().mode(0o700).create(path)?;
    let (chain, key) = mint_into(path);
    let certificate = path.join("tls.crt");
    let secret_key = path.join("tls.key");
    let token = path.join("token");
    std::fs::rename(chain, &certificate)?;
    std::fs::rename(key, &secret_key)?;
    std::fs::write(&token, format!("{TOKEN}\n"))?;
    for secret in [&token, &secret_key] {
        std::fs::set_permissions(secret, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(certificate)
}

/// Reads one authenticated scrape through the dedicated TLS connection.
pub(super) async fn scrape(
    addr: SocketAddr,
    cert: &Path,
    bound: std::time::Duration,
) -> io::Result<String> {
    tokio::time::timeout(bound, async {
        let mut stream = connect(addr, &connector(cert, ALPN_HTTP11)).await?;
        let request = format!(
            "GET /metrics HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        let mut text = String::new();
        stream.read_to_string(&mut text).await?;
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "incomplete metrics head"))?;
        let mut lines = head.split("\r\n");
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid scrape framing or status",
            )
        };
        let status = lines
            .next()
            .and_then(|line| line.strip_prefix("HTTP/1.1 "))
            .and_then(|line| line.split_once(' '))
            .map(|(status, _)| status);
        if status != Some("200") {
            return Err(invalid());
        }
        let mut length = None;
        for line in lines {
            let (name, value) = line.split_once(':').ok_or_else(invalid)?;
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(invalid());
            }
            if name.eq_ignore_ascii_case("content-length") {
                let value = value.trim();
                if length.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(invalid());
                }
                length = Some(value.parse::<usize>().map_err(|_| invalid())?);
            }
        }
        if length != Some(body.len()) || body.is_empty() || body.len() > 65_536 {
            return Err(invalid());
        }
        Ok(body.to_owned())
    })
    .await?
}

const COMMON: &str = include_str!("../../src/metrics/tests/common.prom");
const COMMON_TAIL: &str = include_str!("../../src/metrics/tests/common-tail.prom");
const AUTHORITY: &str = include_str!("../../src/metrics/tests/authority.prom");
const AUTHORITY_LIMITS: &str = include_str!("../../src/metrics/tests/authority-limits.prom");
const SHIELD: &str = include_str!("../../src/metrics/tests/shield.prom");
const SHIELD_SAMPLE: &str = include_str!("../../src/metrics/tests/shield-sample.prom");

/// Parses all identities, including every label, and fails on duplicate series.
#[expect(clippy::unwrap_used, reason = "a malformed sample fails the test")]
fn parse_series(text: &str) -> BTreeSet<(&str, BTreeMap<&str, &str>)> {
    let mut identities = BTreeSet::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let (identity, value) = line.rsplit_once(' ').unwrap();
        assert!(value.parse::<f64>().unwrap().is_finite(), "{line}");
        let (name, mut labels) = (identity, BTreeMap::new());
        let name = if let Some((name, fields)) = name.split_once('{') {
            let fields = fields.strip_suffix('}').unwrap();
            for field in fields.split(',') {
                let (key, value) = field.split_once('=').unwrap();
                let value = value.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
                assert!(labels.insert(key, value).is_none(), "{line}");
            }
            name
        } else {
            name
        };
        assert!(
            identities.insert((name, labels)),
            "duplicate series {identity}"
        );
    }
    identities
}

/// Checks the shipped series identities, shield budgets and sentinel exclusion.
#[track_caller]
pub(super) fn assert_series(body: &str, mode: MetricsMode, sentinels: &[&str]) {
    let (extra, count): (&[&str], _) = match mode {
        MetricsMode::Standalone => (&[], 417),
        MetricsMode::Authority => (&[AUTHORITY, AUTHORITY_LIMITS], 435),
        MetricsMode::Shield {
            ceiling,
            retain,
            delivery_pin,
        } => {
            for (budget, bytes) in [
                ("ceiling", ceiling),
                ("retain", retain),
                ("delivery_pin", delivery_pin),
            ] {
                let sample = format!(
                    "granary_server_shield_configured_bytes{{budget=\"{budget}\"}} {bytes}"
                );
                assert!(body.lines().any(|line| line == sample), "missing {sample}");
            }
            (&[SHIELD, SHIELD_SAMPLE], 440)
        }
    };
    for sentinel in sentinels {
        assert!(!body.contains(sentinel), "scrape contains {sentinel:?}");
    }
    let measured = if cfg!(feature = "measure-bodies") {
        "granary_server_counted_upload_bytes 0\ngranary_server_counted_answer_bytes 0\n"
    } else {
        ""
    };
    let expected: BTreeSet<_> = [COMMON, COMMON_TAIL, measured]
        .into_iter()
        .chain(extra.iter().copied())
        .flat_map(parse_series)
        .collect();
    assert_eq!(
        expected.len(),
        count + 2 * usize::from(cfg!(feature = "measure-bodies"))
    );
    let actual = parse_series(body);
    let missing: Vec<_> = expected.difference(&actual).collect();
    let extra: Vec<_> = actual.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing {missing:?}, extra {extra:?}"
    );
}
