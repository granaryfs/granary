// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! CA-signed certificates for loopback TLS fixtures.

use super::tls_leaf::loopback_leaf_params;

pub(super) struct CaSignedLeaf {
    pub(super) ca: rcgen::Certificate,
    pub(super) leaf: rcgen::Certificate,
    pub(super) leaf_key: rcgen::KeyPair,
}

pub(super) fn mint_ca_signed_leaf(common_name: &str) -> CaSignedLeaf {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
        .unwrap_or_else(|error| panic!("ca keypair: {error}"));
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap_or_else(|error| panic!("ca: {error}"));
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    ca_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    ca_params.not_after = rcgen::date_time_ymd(2099, 1, 1);
    let ca = ca_params
        .self_signed(&ca_key)
        .unwrap_or_else(|error| panic!("ca self-sign: {error}"));

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
        .unwrap_or_else(|error| panic!("leaf keypair: {error}"));
    let leaf_params = loopback_leaf_params().unwrap_or_else(|error| panic!("leaf: {error}"));
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params
        .signed_by(&leaf_key, &issuer)
        .unwrap_or_else(|error| panic!("leaf sign: {error}"));
    CaSignedLeaf { ca, leaf, leaf_key }
}
