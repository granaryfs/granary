// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::signature::{ML_DSA_87, ML_DSA_87_SIGNING, UnparsedPublicKey};
use granary_net::alpn::ALPN_H2;
use granary_net::pin::{PinnedServerVerifier, SpkiPin, is_pin_rejection, spki_digest};
use granary_net::tls::client_tls_config;
use rustls::server::ParsedCertificate;
use rustls::{ProtocolVersion, ServerConfig, SignatureScheme};
use rustls_pki_types::ServerName;
use tokio::io::DuplexStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

use super::loopback_identity;

/// Runs both sides of TLS over an in-memory stream with a pinned ML-DSA-87 client.
#[expect(
    clippy::disallowed_methods,
    reason = "the TLS accept task drives the server side of the in-memory transport"
)]
async fn tls_handshake(server: ServerConfig, pin: SpkiPin) -> io::Result<TlsStream<DuplexStream>> {
    let mut provider = granary_net::crypto_provider();
    let ml_dsa_87 = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_87)
        .unwrap_or_else(|| panic!("the TLS provider must support ML-DSA-87"));
    provider.signature_verification_algorithms.mapping = std::slice::from_ref(ml_dsa_87);
    let verifier = PinnedServerVerifier::new(vec![pin], Arc::new(provider))
        .unwrap_or_else(|e| panic!("pin set: {e}"));
    let mut config =
        client_tls_config(Arc::new(verifier), None).unwrap_or_else(|e| panic!("client TLS: {e}"));
    config.alpn_protocols = vec![ALPN_H2.to_vec()];

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let connector = TlsConnector::from(Arc::new(config));
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let name = ServerName::from(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
    timeout(Duration::from_secs(5), async {
        let mut tasks = JoinSet::new();
        tasks.spawn(acceptor.accept(server_io));
        let client = connector.connect(name, client_io).await?;
        tasks
            .join_next()
            .await
            .unwrap_or_else(|| panic!("the server TLS task is missing"))
            .unwrap_or_else(|e| panic!("server TLS task: {e}"))
            .unwrap_or_else(|e| panic!("server TLS: {e}"));
        Ok(client)
    })
    .await
    .unwrap_or_else(|_| panic!("loopback TLS handshake timed out"))
}

#[tokio::test]
async fn loopback_identity_negotiates_pinned_ml_dsa_87() {
    let (tls, pin) = loopback_identity().unwrap();
    let stream = tls_handshake(tls, pin).await.unwrap();
    let (_, client) = stream.get_ref();
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    let [leaf] = client.peer_certificates().unwrap() else {
        panic!("expected a single self-signed leaf");
    };
    assert_eq!(spki_digest(leaf).unwrap(), pin);

    // SPKI SEQUENCE header followed by id-ml-dsa-87 (2.16.840.1.101.3.4.3.19)
    // with absent parameters and a 2592-byte public key.
    let prefix = [
        0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x03, 0x13,
    ];
    let spki = ParsedCertificate::try_from(leaf)
        .unwrap()
        .subject_public_key_info();
    assert!(spki.as_ref().starts_with(&prefix));
}

#[tokio::test]
async fn loopback_certificate_carries_its_own_valid_signature() {
    let (tls, pin) = loopback_identity().unwrap();
    let stream = tls_handshake(tls, pin).await.unwrap();
    let leaf = &stream.get_ref().1.peer_certificates().unwrap()[0];
    let spki = ParsedCertificate::try_from(leaf)
        .unwrap()
        .subject_public_key_info();

    // A pinned client does not check this signature. Each length here takes two
    // bytes: the certificate's header and the signed part's header are four bytes.
    let (_, body) = leaf.split_at(4);
    let signed_len = 4 + usize::from(u16::from_be_bytes([body[2], body[3]]));
    let (signed, rest) = body.split_at(signed_len);
    let signature = &rest[rest.len() - ML_DSA_87_SIGNING.signature_len()..];
    UnparsedPublicKey::new(&ML_DSA_87, spki.as_ref())
        .verify(signed, signature)
        .unwrap();
}

#[tokio::test]
async fn loopback_identity_refuses_another_identity_pin() {
    let (tls, pin) = loopback_identity().unwrap();
    let (_, other_pin) = loopback_identity().unwrap();
    assert_ne!(pin, other_pin);
    let error = tls_handshake(tls, other_pin).await.unwrap_err();
    assert!(is_pin_rejection(&error), "{error:?}");
}
