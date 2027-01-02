// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The self-signed TLS identity of a server that only the local host reaches.
//! The demo and the range transport example use it.

use std::error::Error;
use std::net::Ipv4Addr;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use granary_net::pin::{SpkiPin, spki_digest};
use granary_net::tls::{ClientAuth, server_tls_config};
use rcgen::{CertificateParams, PKCS_ML_DSA_87, PublicKeyData, SignatureAlgorithm, SigningKey};
use rustls::ServerConfig;
use rustls_pki_types::PrivatePkcs8KeyDer;

/// An ML-DSA-87 key that signs its own certificate.
///
/// `rcgen::KeyPair` would also link its code for every other key type.
struct LoopbackKey(PqdsaKeyPair);

impl PublicKeyData for LoopbackKey {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ML_DSA_87
    }
}

impl SigningKey for LoopbackKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; ML_DSA_87_SIGNING.signature_len()];
        self.0
            .sign(message, &mut signature)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        Ok(signature)
    }
}

/// Makes a fresh ML-DSA-87 identity for `127.0.0.1` and returns its TLS
/// settings and SPKI pin.
pub(super) fn loopback_identity() -> Result<(ServerConfig, SpkiPin), Box<dyn Error>> {
    let key = LoopbackKey(PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)?);
    let params = CertificateParams::new(vec![Ipv4Addr::LOCALHOST.to_string()])?;
    let cert = params.self_signed(&key)?.into();
    let pin = spki_digest(&cert)?;
    let key = PrivatePkcs8KeyDer::from(key.0.to_pkcs8v1()?.as_ref().to_vec());
    let tls = server_tls_config(vec![cert], key.into(), ClientAuth::None)?;
    Ok((tls, pin))
}

#[cfg(test)]
// The range example imports this module with `#[path]`.
#[path = "loopback_identity/tests.rs"]
mod tests;
