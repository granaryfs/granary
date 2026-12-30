// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::encoding::record::{FeatureId, Line};
use crate::root::grant::tests::{BIRTH, ordinary_binding};

const NONCE: [u8; 16] = [0x21; 16];
const GENESIS: &[u8] = include_bytes!("../../../fuzz/corpus/record_decode/genesis-setting")
    .split_at(1)
    .1;

/// Assembles an ordinary row with absent or anchor predecessor from literal fields.
fn ordinary_wire(predecessor: bool) -> Vec<u8> {
    let mut bytes = b"GRANARY\0\x7c\x03\x07\0\0\0\0\0\0\0".to_vec();
    bytes.push(if predecessor { 91 } else { 51 });
    bytes.extend_from_slice(&ordinary_binding());
    bytes.extend_from_slice(&[0xff; 8]);
    bytes.push(u8::from(predecessor));
    if predecessor {
        bytes.extend_from_slice(&0_u64.to_be_bytes());
        bytes.extend_from_slice(&[0x51; 16]);
        bytes.extend_from_slice(&[0; 16]);
    }
    bytes.extend_from_slice(&60_000_000_000_u64.to_be_bytes());
    bytes
}

#[test]
fn setting_wire_forms_and_raw_codes_round_trip() {
    let genesis = VolumeSetting {
        binding: RecordScope::BirthNonce(NONCE),
        code: 1,
        predecessor: None,
        value: 30_000_000_000,
    };
    assert_eq!(GENESIS.len(), 53);
    assert_eq!(VolumeSetting::decode(GENESIS), Ok(genesis));
    assert_eq!(genesis.encode().as_deref(), Ok(GENESIS));
    let anchor = Position::new(Line::new(0, [0x51; 16]).unwrap(), 0, 0).unwrap();
    for (predecessor, width) in [(None, 70), (Some(anchor), 110)] {
        let wire = ordinary_wire(predecessor.is_some());
        assert_eq!(wire.len(), width);
        let row = VolumeSetting {
            binding: BIRTH,
            code: u64::MAX,
            predecessor,
            value: 60_000_000_000,
        };
        assert_eq!(VolumeSetting::decode(&wire), Ok(row));
        assert_eq!(row.encode(), Ok(wire));
    }
    let mut wire = ordinary_wire(false);
    wire[53..61].copy_from_slice(&24_u64.to_be_bytes());
    let row = VolumeSetting {
        binding: BIRTH,
        code: 24,
        predecessor: None,
        value: 60_000_000_000,
    };
    assert_eq!(VolumeSetting::decode(&wire), Ok(row));
    assert_eq!(row.encode(), Ok(wire));
}

#[test]
fn setting_refuses_invalid_bindings_in_both_directions() {
    let row = VolumeSetting {
        binding: RecordScope::BirthNonce(NONCE),
        code: 1,
        predecessor: None,
        value: 30_000_000_000,
    };
    let mut zero = GENESIS.to_vec();
    zero[20..36].fill(0);
    let mut inventory = GENESIS.to_vec();
    inventory[19] = 3;
    let anchor = Position::new(Line::new(0, [0x51; 16]).unwrap(), 0, 0).unwrap();
    let mut nonce_with_position = ordinary_wire(true);
    nonce_with_position.drain(36..53);
    nonce_with_position[18] = 74;
    nonce_with_position[19] = 1;
    nonce_with_position[20..36].copy_from_slice(&NONCE);
    for (row, wire, encode_reason, decode_reason) in [
        (
            VolumeSetting {
                binding: RecordScope::BirthNonce([0; 16]),
                ..row
            },
            zero,
            "scoped list identity",
            "scoped list identity",
        ),
        (
            VolumeSetting {
                binding: RecordScope::Inventory(NONCE),
                ..row
            },
            inventory,
            "scoped list row kind",
            "setting birth scope mode",
        ),
        (
            VolumeSetting {
                code: u64::MAX,
                value: 60_000_000_000,
                predecessor: Some(anchor),
                ..row
            },
            nonce_with_position,
            "initial setting predecessor",
            "initial setting predecessor",
        ),
    ] {
        assert_eq!(
            row.encode(),
            Err(DecodeError::Invalid {
                what: encode_reason
            }
            .into())
        );
        assert_eq!(
            VolumeSetting::decode(&wire),
            Err(DecodeError::Invalid {
                what: decode_reason
            }
            .into())
        );
    }
}

#[test]
fn setting_refuses_reserved_tags_before_valid_payloads() {
    let ordinary = ordinary_wire(true);
    for (wire, offset, what, valid) in [
        (GENESIS, 19, "setting birth scope mode", 0..=1),
        (ordinary.as_slice(), 19, "setting birth scope mode", 0..=1),
        (ordinary.as_slice(), 20, "setting birth hash", 1..=1),
        (ordinary.as_slice(), 61, "setting predecessor tag", 0..=1),
    ] {
        let mut bytes = wire.to_vec();
        for tag in (0..=u8::MAX).filter(|tag| !valid.contains(tag)) {
            bytes[offset] = tag;
            assert_eq!(
                VolumeSetting::decode(&bytes),
                Err(DecodeError::Invalid { what }.into()),
                "{what}, tag {tag}"
            );
        }
    }
}

/// Checks the dispatch bytes of the header and the operation that a refusal names.
#[test]
fn setting_reads_only_its_own_kind_version_and_flags() {
    let decode_with = |offset: usize, byte: u8| {
        let mut bytes = GENESIS.to_vec();
        bytes[offset] = byte;
        VolumeSetting::decode(&bytes)
    };
    assert_eq!(
        decode_with(8, 0x70),
        Err(RecordDecodeError::UnexpectedKind { tag: 0x70 })
    );
    assert_eq!(
        decode_with(8, 0x7d),
        Err(RecordDecodeError::UnknownKind { tag: 0x7d })
    );
    for tag in [0x0d, 0x0e] {
        assert_eq!(
            decode_with(8, tag),
            Err(RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ReservedRecordKind(tag),
                operation: RecordOperation::Read,
            })
        );
    }
    for version in (0..=u8::MAX).filter(|version| *version != 3) {
        assert_eq!(
            decode_with(9, version),
            Err(RecordDecodeError::UnknownVersion { version })
        );
    }
    for flags in (0..=u8::MAX).filter(|flags| *flags != 7) {
        assert_eq!(
            decode_with(10, flags),
            Err(RecordDecodeError::InvalidFlags { flags })
        );
    }
}

#[test]
fn setting_refuses_invalid_position_fields() {
    for (range, fill, what) in [
        (70..86, 0, "line id"),
        (86..94, 1, "position entry and index"),
        (94..102, 1, "position entry and index"),
    ] {
        let mut bytes = ordinary_wire(true);
        bytes[range].fill(fill);
        assert_eq!(
            VolumeSetting::decode(&bytes),
            Err(DecodeError::Invalid { what }.into())
        );
    }
}

#[test]
fn setting_requires_exact_framing_and_cap() {
    let without_predecessor = ordinary_wire(false);
    let with_predecessor = ordinary_wire(true);
    for (wire, error) in [
        (GENESIS, DecodeError::TrailingBytes { remaining: 1 }.into()),
        (
            &without_predecessor,
            DecodeError::TrailingBytes { remaining: 1 }.into(),
        ),
        (&with_predecessor, RecordDecodeError::TooLarge),
    ] {
        for length in 0..wire.len() {
            assert_eq!(
                VolumeSetting::decode(&wire[..length]),
                Err(DecodeError::Truncated.into()),
                "cut {length}"
            );
            if length >= 19 {
                let mut short_body = wire[..length].to_vec();
                short_body[11..19].copy_from_slice(&((length - 19) as u64).to_be_bytes());
                assert_eq!(
                    VolumeSetting::decode(&short_body),
                    Err(DecodeError::Truncated.into()),
                    "body cut {length}"
                );
            }
        }
        let mut trailing = wire.to_vec();
        trailing.push(0);
        for byte in 0..=u8::MAX {
            *trailing.last_mut().unwrap() = byte;
            assert_eq!(VolumeSetting::decode(&trailing), Err(error.clone()));
        }
    }
    // The envelope itself is exact, but its body has an extra byte after value.
    let mut extra_body = GENESIS.to_vec();
    extra_body[18] = 35;
    extra_body.push(0);
    assert_eq!(
        VolumeSetting::decode(&extra_body),
        Err(DecodeError::TrailingBytes { remaining: 1 }.into())
    );
}
