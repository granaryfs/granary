// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The self-signed TLS identity of a server that only the local host reaches.
//! The demo and the range transport example use it.

use std::error::Error;
use std::net::Ipv4Addr;

use granary_net::pin::{SpkiPin, spki_digest};
use granary_net::tls::{ClientAuth, server_tls_config};
use rustls::ServerConfig;
use rustls_pki_types::PrivatePkcs8KeyDer;

/// Makes a new certificate for `127.0.0.1` and returns the TLS settings that
/// serve it, with the pin that a client needs. The key stays in the settings.
pub(super) fn loopback_identity() -> Result<(ServerConfig, SpkiPin), Box<dyn Error>> {
    let identity = rcgen::generate_simple_self_signed(vec![Ipv4Addr::LOCALHOST.to_string()])?;
    let cert = identity.cert.der().clone();
    let pin = spki_digest(&cert)?;
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let tls = server_tls_config(vec![cert], key.into(), ClientAuth::None)?;
    Ok((tls, pin))
}
