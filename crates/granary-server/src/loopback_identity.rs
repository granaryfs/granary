// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The self-signed TLS identity of a server that only the local host reaches.
//! The demo and the range transport example use it.

use std::error::Error;
use std::net::Ipv4Addr;

use granary_net::pin::{SpkiPin, spki_digest};
use granary_net::tls::{ClientAuth, server_tls_config};
use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_87};
use rustls::ServerConfig;
use rustls_pki_types::PrivatePkcs8KeyDer;

/// Makes a fresh ML-DSA-87 identity for `127.0.0.1` and returns its TLS
/// settings and SPKI pin.
pub(super) fn loopback_identity() -> Result<(ServerConfig, SpkiPin), Box<dyn Error>> {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
    let params = CertificateParams::new(vec![Ipv4Addr::LOCALHOST.to_string()])?;
    let cert = params.self_signed(&key)?.into();
    let pin = spki_digest(&cert)?;
    let key = PrivatePkcs8KeyDer::from(key.serialize_der());
    let tls = server_tls_config(vec![cert], key.into(), ClientAuth::None)?;
    Ok((tls, pin))
}

#[cfg(test)]
// The range example imports this module with `#[path]`.
#[path = "loopback_identity/tests.rs"]
mod tests;
