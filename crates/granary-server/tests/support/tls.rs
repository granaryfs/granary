// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Certificates and client trust for the shipped binary's loopback TLS tests.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[path = "tls/client.rs"]
mod client;
#[path = "tls/leaf.rs"]
mod leaf;

use client::{alpn_connector, connect_tls, load_roots};
pub(super) use leaf::HOST;

/// Mint a self-signed leaf into `dir` as the PEM pair the binary reads,
/// and return the two paths.
pub(super) fn mint_into(dir: &Path) -> (PathBuf, PathBuf) {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
        .unwrap_or_else(|error| panic!("keypair: {error}"));
    let params = leaf::loopback_leaf_params().unwrap_or_else(|error| panic!("params: {error}"));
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

/// A client using Rustls's default TLS versions, trusting the anchor
/// `mint_into` wrote. It offers only the ALPN token `alpn`.
pub(super) fn connector(trust: &Path, alpn: &[u8]) -> TlsConnector {
    let roots = load_roots(trust, "trusting the anchor");
    alpn_connector(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        alpn,
    )
}

pub(super) async fn connect(
    addr: SocketAddr,
    connector: &TlsConnector,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    connect_tls(connector, TcpStream::connect(addr).await?).await
}
