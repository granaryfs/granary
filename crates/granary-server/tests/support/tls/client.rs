// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Client trust and handshakes for the server's loopback fixtures.

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject as _;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::HOST;

pub(crate) fn load_roots(trust: &Path, context: &str) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let anchors = CertificateDer::pem_file_iter(trust)
        .unwrap_or_else(|error| panic!("opening {}: {error}", trust.display()));
    for anchor in anchors {
        let anchor = anchor.unwrap_or_else(|error| panic!("reading {}: {error}", trust.display()));
        roots
            .add(anchor)
            .unwrap_or_else(|error| panic!("{context}: {error}"));
    }
    roots
}

/// Offers `alpn` as the sole ALPN token, because the accept path requires an
/// admitted token.
pub(super) fn alpn_connector(mut config: ClientConfig, alpn: &[u8]) -> TlsConnector {
    config.alpn_protocols = vec![alpn.to_vec()];
    TlsConnector::from(Arc::new(config))
}

pub(crate) async fn connect_tls(
    connector: &TlsConnector,
    tcp: TcpStream,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let name = ServerName::try_from(HOST).unwrap_or_else(|error| panic!("server name: {error}"));
    connector.connect(name, tcp).await
}
