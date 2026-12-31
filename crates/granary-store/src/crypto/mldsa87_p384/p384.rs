// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The P-384/SHA-384 component in its fixed-width, low-s wire form.

use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm,
    ParsedPublicKey, Signature,
};
use zeroize::Zeroizing;

use super::{CryptoError, VerifyError};

pub(super) const SCALAR_LEN: usize = 48;
pub(super) const PUBLIC_KEY_LEN: usize = 1 + 2 * SCALAR_LEN;
pub(super) const SIG_LEN: usize = 2 * SCALAR_LEN;
pub(super) const SIGNING_ALGORITHM: &EcdsaSigningAlgorithm = &ECDSA_P384_SHA384_FIXED_SIGNING;

// SEC 2 v2.0, section 2.5.1, base point order n and floor(n/2), in big-endian form.
pub(super) const ORDER: [u8; SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];
pub(super) const HALF_ORDER: [u8; SCALAR_LEN] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef,
    0xac, 0x0d, 0x06, 0xd9, 0x24, 0x58, 0x53, 0xbd, 0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9,
];

/// Imports a scalar into an AWS-LC signing key and derives its public point.
pub(super) fn from_scalar(scalar: &[u8; SCALAR_LEN]) -> Result<EcdsaKeyPair, CryptoError> {
    // RFC 5915 ECPrivateKey containing the version and scalar. AWS-LC takes
    // the curve from SIGNING_ALGORITHM, validates the scalar and derives Q.
    const HEADER: [u8; 7] = [0x30, 53, 0x02, 1, 1, 0x04, 48];
    let mut der = Zeroizing::new([0; HEADER.len() + SCALAR_LEN]);
    let (header, private_key) = der.split_at_mut(HEADER.len());
    header.copy_from_slice(&HEADER);
    private_key.copy_from_slice(scalar);
    EcdsaKeyPair::from_private_key_der(SIGNING_ALGORITHM, der.as_ref())
        .map_err(|_| CryptoError::Backend)
}

/// Signs with the key's configured AWS-LC ECDSA algorithm.
#[expect(
    clippy::disallowed_types,
    reason = "aws-lc-rs 1.18.0 EcdsaKeyPair::sign ignores its ring-compatibility RNG argument; signing draws its own nonce internally"
)]
pub(super) fn sign_backend(key: &EcdsaKeyPair, message: &[u8]) -> Result<Signature, CryptoError> {
    key.sign(&aws_lc_rs::rand::SystemRandom::new(), message)
        .map_err(|_| CryptoError::Backend)
}

/// Signs the message and emits a fixed-width signature with low s.
pub(super) fn sign(key: &EcdsaKeyPair, message: &[u8]) -> Result<[u8; SIG_LEN], CryptoError> {
    let raw = sign_backend(key, message)?;
    let mut signature = raw.as_ref().try_into().map_err(|_| CryptoError::Backend)?;
    normalize_s(&mut signature);
    Ok(signature)
}

/// Reflects a high s into the lower half of the group order.
pub(super) fn normalize_s(signature: &mut [u8; SIG_LEN]) {
    if let Some(s) = signature.last_chunk_mut::<SCALAR_LEN>()
        && *s > HALF_ORDER
    {
        *s = subtract_from_order(s);
    }
}

/// Subtracts an in-range public scalar from the group order.
pub(super) fn subtract_from_order(s: &[u8; SCALAR_LEN]) -> [u8; SCALAR_LEN] {
    let mut difference = ORDER;
    let mut borrow = false;
    for (digit, subtrahend) in difference.iter_mut().zip(s).rev() {
        (*digit, borrow) = digit.borrowing_sub(*subtrahend, borrow);
    }
    difference
}

/// Checks the wire form and parses an uncompressed P-384 point.
pub(super) fn parse_public_key(public: &[u8]) -> Result<ParsedPublicKey, VerifyError> {
    if public.len() != PUBLIC_KEY_LEN || !public.starts_with(&[0x04]) {
        return Err(VerifyError);
    }
    ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public).map_err(|_| VerifyError)
}

/// Verifies a fixed-width low-s signature using an uncompressed P-384 point.
pub(super) fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
    let (r, s) = signature
        .split_last_chunk::<SCALAR_LEN>()
        .ok_or(VerifyError)?;
    if r.len() != SCALAR_LEN || *s > HALF_ORDER {
        return Err(VerifyError);
    }
    // AWS-LC validates the point and checks that both r and s are in 1..n.
    parse_public_key(public)?
        .verify_sig(message, signature)
        .map_err(|_| VerifyError)
}
