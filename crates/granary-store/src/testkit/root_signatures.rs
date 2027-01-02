// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Alternate Ed25519 signatures for the public fixture key.

use aws_lc_rs::digest::{Context, SHA512};
use granary_core::root;

use super::cosigner;

// Little-endian limbs of the scalar order and the clamped SHA-512 expansion
// of the public fixture seed [41; 32], reduced modulo that order.
const ORDER: [u64; 4] = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 1 << 60];
const FIXTURE_SCALAR: [u64; 4] = [
    0x26bf_03d7_aee1_eb92,
    0x069e_00b4_6267_81a7,
    0xe82d_4bd1_f39b_aa23,
    0x0ed5_c441_57c8_ad39,
];

/// Re-signs the unchanged prefix in the public fixture cosigner's slot.
///
/// The fixed nonce applies exclusively to the public fixture key.
///
/// # Panics
/// Panics if the root cannot be decoded or encoded, or lacks the cosigner.
#[must_use]
pub fn resign_cosigned_root(bytes: &[u8]) -> Vec<u8> {
    let cosigner = cosigner();
    let key_id = cosigner.key_id();
    let mut doc = root::decode_root(bytes).unwrap_or_else(|error| panic!("fixture root: {error}"));
    let slot = doc
        .sigs
        .iter_mut()
        .find(|slot| slot.key_id == key_id)
        .unwrap_or_else(|| panic!("fixture root lacks its cosigner"));
    let prefix =
        root::signed_prefix(bytes).unwrap_or_else(|error| panic!("fixture prefix: {error}"));

    // RFC 8032 verification accepts any valid nonce point. Using r = 1
    // gives the encoded base point R and S = 1 + SHA512(R || A || prefix) * a.
    let mut point = [0x66; 32];
    let [first, ..] = &mut point;
    *first = 0x58;
    let mut hash = Context::new(&SHA512);
    hash.update(&point);
    hash.update(cosigner.public_key());
    hash.update(prefix);
    let mut scalar = [0; 4];
    for byte in hash.finish().as_ref().iter().rev() {
        for shift in (0..8).rev() {
            scalar = add_scalars(scalar, scalar);
            if (byte >> shift) & 1 != 0 {
                scalar = add_scalars(scalar, FIXTURE_SCALAR);
            }
        }
    }
    scalar = add_scalars(scalar, [1, 0, 0, 0]);
    let (encoded_point, encoded_scalar) = slot.sig.split_at_mut(32);
    encoded_point.copy_from_slice(&point);
    for (bytes, limb) in encoded_scalar.chunks_exact_mut(8).zip(scalar) {
        bytes.copy_from_slice(&limb.to_le_bytes());
    }
    root::encode_root(&doc).unwrap_or_else(|error| panic!("fixture root: {error}"))
}

/// Adds two reduced little-endian scalars modulo the Ed25519 scalar order.
fn add_scalars(mut left: [u64; 4], right: [u64; 4]) -> [u64; 4] {
    let mut carry = false;
    for (limb, addend) in left.iter_mut().zip(right) {
        (*limb, carry) = limb.carrying_add(addend, carry);
    }
    // Both operands are below ORDER, so the sum fits and needs at most one reduction.
    if left.iter().rev().cmp(ORDER.iter().rev()).is_ge() {
        let mut borrow = false;
        for (limb, subtrahend) in left.iter_mut().zip(ORDER) {
            (*limb, borrow) = limb.borrowing_sub(subtrahend, borrow);
        }
    }
    left
}
