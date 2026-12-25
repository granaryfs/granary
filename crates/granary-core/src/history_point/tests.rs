// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

const GOLDEN_BINDING_HEX: &str = "1061fdaefac6146de9474d6096381290b7de32291d99af937a9156814e7cb692";
const GOLDEN_HEX: &str = "47524e48495354311061fdaefac6146de9474d6096381290b7de32291d99af937a9156814e7cb692\
     0102030405060708abababababababababababababababababababababababababababababababab\
     8c17132b58428b2725130afd857633bbe6cf8fbfe4b86cf5ea1318bf595f3173";

fn scope(base: &[u8], context: &[u8]) -> Scope {
    Scope {
        authority_base: base.to_vec(),
        pins: Vec::new(),
        credential_context: context.to_vec(),
    }
}

fn bind(scope: &Scope, volume: &[u8], publics: &[[u8; 32]]) -> HistoryBinding {
    let volume = VolumeName::from_bytes(volume).unwrap();
    HistoryBinding::new(scope, &volume, publics.iter().copied()).unwrap()
}

fn golden() -> (HistoryBinding, HistoryPoint) {
    let point = HistoryPoint {
        seq: NonZeroU64::new(0x0102_0304_0506_0708).unwrap(),
        root: GrainId::from_parts(HashAlgorithm::Blake3, [0xab; 32]),
    };
    let scope = scope(b"https://authority.example", b"writer");
    (bind(&scope, b"tools", &[[1; 32], [2; 32]]), point)
}

#[test]
fn golden_bytes_are_pinned() {
    let (binding, point) = golden();
    assert_eq!(binding.to_hex(), GOLDEN_BINDING_HEX);
    let bytes = encode_point(binding, point);
    assert_eq!(bytes.len(), POINT_LEN);
    assert_eq!(crate::encoding::hex(&bytes), GOLDEN_HEX);
    assert_eq!(decode_point(binding, &bytes), Some(point));
}

#[test]
fn every_part_of_the_binding_counts_and_key_order_does_not() {
    let (binding, point) = golden();
    let base = scope(b"https://authority.example", b"writer");
    let keys = [[1; 32], [2; 32]];
    assert_eq!(bind(&base, b"tools", &[[2; 32], [1; 32]]), binding);
    let bytes = encode_point(binding, point);
    for other in [
        bind(&scope(b"https://other.example", b"writer"), b"tools", &keys),
        bind(
            &scope(b"https://authority.example", b"other"),
            b"tools",
            &keys,
        ),
        bind(&base, b"tool", &keys),
        bind(&base, b"tools", &keys[..1]),
        bind(&base, b"tools", &[[1; 32], [2; 32], [3; 32]]),
    ] {
        assert_ne!(other, binding);
        assert_eq!(decode_point(other, &bytes), None);
    }
}

#[test]
fn damaged_bytes_are_no_point() {
    let (binding, point) = golden();
    let bytes = encode_point(binding, point);
    for index in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[index] ^= 1;
        assert_eq!(decode_point(binding, &damaged), None, "byte {index}");
        assert_eq!(decode_point(binding, &bytes[..index]), None, "cut {index}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(decode_point(binding, &longer), None);

    // With a correct check, the other rules still hold.
    for (index, value) in [(7, b'2'), (8, bytes[8] ^ 1)] {
        let mut body = bytes[..BODY_LEN].to_vec();
        body[index] = value;
        body.extend_from_slice(&blake3::derive_key(CHECK_CONTEXT, &body.clone()));
        assert_eq!(decode_point(binding, &body), None, "byte {index}");
    }
    let mut zero = bytes[..BODY_LEN].to_vec();
    zero[40..48].fill(0);
    zero.extend_from_slice(&blake3::derive_key(CHECK_CONTEXT, &zero.clone()));
    assert_eq!(decode_point(binding, &zero), None, "version 0");
}
