// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::encoding::record::{record_envelope, write_bytes};

const COVER: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/cover.bin");
const SLOT: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/slot.bin");

/// Builds an unsigned extraction input by replacing the golden blob region.
fn cover_with_blobs(count: u64, blobs: &[u8]) -> Vec<u8> {
    let mut bytes = COVER[..150].to_vec();
    bytes[11..19].copy_from_slice(&(139 + blobs.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(blobs);
    bytes
}

/// Adds a cover predecessor to the golden frame and adjusts its declared body length.
fn cover_with_predecessor() -> Vec<u8> {
    let mut bytes = COVER.to_vec();
    bytes[76] = 1;
    bytes.splice(77..77, GrainId::of(COVER).to_bytes());
    let declared = u64::from_be_bytes(bytes[11..19].try_into().unwrap());
    bytes[11..19].copy_from_slice(&(declared + 33).to_be_bytes());
    bytes
}

#[test]
fn cover_extracts_prefix_from_short_body() {
    let end = 166 + SLOT.len();
    let mut bytes = COVER[..end].to_vec();
    bytes[11..19].copy_from_slice(&(end as u64 - 19 + 8).to_be_bytes());
    let cover = ControlCover::open(&bytes).unwrap();
    let (slots, status) = cover.slots();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0], SLOT);
    assert_eq!(status, Err(DecodeError::Truncated.into()));
    assert_eq!(
        cover.signed_record().unwrap_err(),
        DecodeError::Truncated.into()
    );
    assert_eq!(cover.position(), Err(DecodeError::Truncated.into()));
}

/// Checks slot dispatch and bound trailers even when the cover body is short.
#[test]
fn short_cover_reports_bad_slot_envelope_and_keeps_later_slot() {
    let mut reserved = SLOT.to_vec();
    reserved[8] = 0x0d;
    let mut trailing = SLOT.to_vec();
    trailing.push(0);
    for (bad_slot, error) in [
        (
            reserved,
            RecordDecodeError::UnsupportedFeature {
                feature: crate::encoding::record::FeatureId::ReservedRecordKind(0x0d),
                operation: RecordOperation::Read,
            },
        ),
        (trailing, DecodeError::TrailingBytes { remaining: 1 }.into()),
    ] {
        let mut blobs = Vec::new();
        for slot in [bad_slot.as_slice(), SLOT] {
            write_bytes(slot, &mut |bytes| blobs.extend_from_slice(bytes));
        }
        let mut bytes = cover_with_blobs(2, &blobs);
        // Keep both slot blobs intact and declare one more byte in the cover body.
        let declared = (bytes.len() - 19 + 1) as u64;
        bytes[11..19].copy_from_slice(&declared.to_be_bytes());
        let (slots, status) = ControlCover::open(&bytes).unwrap().slots();
        assert_eq!(status, Err(error));
        assert_eq!(slots, [SLOT]);
    }
}

#[test]
fn cover_extraction_ignores_damaged_position_and_signature() {
    let mut damaged = COVER.to_vec();
    damaged[19] = 0xff;
    damaged[85] = 0xff;
    damaged[68] = 0x80;
    damaged.truncate(damaged.len() - 64);
    let cover = ControlCover::open(&damaged).unwrap();
    assert_eq!(cover.slots(), (vec![SLOT], Ok(())));
    assert!(cover.position().is_err());
    assert_eq!(
        cover.signed_record().unwrap_err(),
        RecordDecodeError::SignerCount
    );

    damaged[9] = 2;
    assert!(matches!(
        ControlCover::open(&damaged),
        Err(RecordDecodeError::UnknownVersion { version: 2 })
    ));
}

#[test]
fn cover_extraction_stops_at_the_first_bad_length() {
    let mut blobs = Vec::new();
    write_bytes(SLOT, &mut |bytes| blobs.extend_from_slice(bytes));
    let good_end = blobs.len();
    blobs.extend_from_slice(&u64::MAX.to_be_bytes());
    write_bytes(SLOT, &mut |bytes| blobs.extend_from_slice(bytes));
    for count in [2, 3, u64::MAX] {
        let bytes = cover_with_blobs(count, &blobs);
        assert_eq!(
            ControlCover::open(&bytes).unwrap().slots(),
            (
                vec![SLOT],
                Err(DecodeError::CapExceeded {
                    what: "cover slot length",
                    got: u64::MAX,
                    cap: 65_536,
                }
                .into())
            )
        );
    }

    for count in [0, 2] {
        let bytes = cover_with_blobs(count, &blobs[..good_end]);
        assert_eq!(
            ControlCover::open(&bytes).unwrap().slots(),
            (
                vec![SLOT],
                Err(DecodeError::Invalid {
                    what: "cover slot count"
                }
                .into())
            )
        );
    }

    let mut bytes = COVER.to_vec();
    bytes[158..166].copy_from_slice(&1333_u64.to_be_bytes());
    assert_eq!(
        ControlCover::open(&bytes).unwrap().slots(),
        (vec![], Err(DecodeError::Truncated.into()))
    );
}

#[test]
fn cover_extraction_reports_stray_body_byte_after_valid_slot() {
    let mut blobs = Vec::new();
    write_bytes(SLOT, &mut |bytes| blobs.extend_from_slice(bytes));
    blobs.push(0);
    let bytes = cover_with_blobs(1, &blobs);
    assert_eq!(
        ControlCover::open(&bytes).unwrap().slots(),
        (vec![SLOT], Err(DecodeError::Truncated.into()))
    );
}

#[test]
fn cover_extraction_skips_bad_envelopes_at_known_boundaries() {
    let mut bad_magic = SLOT.to_vec();
    bad_magic[0] ^= 1;
    for (bad, error) in [
        (&SLOT[..1331], DecodeError::Truncated),
        (bad_magic.as_slice(), DecodeError::BadMagic),
    ] {
        let mut blobs = Vec::new();
        write_bytes(bad, &mut |bytes| blobs.extend_from_slice(bytes));
        write_bytes(SLOT, &mut |bytes| blobs.extend_from_slice(bytes));
        let bytes = cover_with_blobs(2, &blobs);
        assert_eq!(
            ControlCover::open(&bytes).unwrap().slots(),
            (vec![SLOT], Err(error.into()))
        );
    }
}

#[test]
fn cover_extraction_keeps_bad_magic_before_later_bad_length() {
    let mut bad_magic = SLOT.to_vec();
    bad_magic[0] ^= 1;
    let mut blobs = Vec::new();
    write_bytes(&bad_magic, &mut |bytes| blobs.extend_from_slice(bytes));
    for collected in [&[][..], &[SLOT][..]] {
        let mut blobs = blobs.clone();
        for slot in collected {
            write_bytes(slot, &mut |bytes| blobs.extend_from_slice(bytes));
        }
        blobs.extend_from_slice(&u64::MAX.to_be_bytes());
        let bytes = cover_with_blobs(2 + collected.len() as u64, &blobs);
        assert_eq!(
            ControlCover::open(&bytes).unwrap().slots(),
            (collected.to_vec(), Err(DecodeError::BadMagic.into()))
        );
    }
}

/// Reports a failed reservation after an earlier bad envelope and stops at that slot.
#[test]
fn cover_extraction_stops_on_allocation_failure() {
    let mut bad_magic = SLOT.to_vec();
    bad_magic[0] ^= 1;
    let mut blobs = Vec::new();
    for slot in [bad_magic.as_slice(), SLOT, SLOT, SLOT] {
        write_bytes(slot, &mut |bytes| blobs.extend_from_slice(bytes));
    }
    let bytes = cover_with_blobs(4, &blobs);
    let mut reservations = 0;
    let result = ControlCover::open(&bytes)
        .unwrap()
        .slots_with_reserve(|slots| {
            reservations += 1;
            let additional = if reservations == 2 { usize::MAX } else { 1 };
            slots.try_reserve(additional)
        });
    assert_eq!(result.1, Err(RecordDecodeError::AllocationFailed));
    assert_eq!(result.0, [SLOT]);
    assert_eq!(reservations, 2);
}

/// Pins both inclusive byte caps and the exact sequence past the counting cap.
#[test]
fn cover_extraction_checks_each_byte_bound() {
    let mut expected = Vec::new();
    let mut blobs = Vec::new();
    for (index, len) in (1_u8..=16).zip(std::iter::repeat_n(65_536, 15).chain([65_517])) {
        let header = record_envelope(RecordKind::Slot, 3, len as u64 - 19, 65_536).unwrap();
        let mut slot = header.to_vec();
        slot.resize(len, index);
        write_bytes(&slot, &mut |bytes| blobs.extend_from_slice(bytes));
        expected.push(slot);
    }

    for (len, total) in [(19, 1_048_576), (20, 1_048_577), (65_536, 1_114_093)] {
        let header = record_envelope(RecordKind::Slot, 3, len as u64 - 19, 65_536).unwrap();
        let mut last_slot = header.to_vec();
        last_slot.resize(len, 17);
        let mut blobs = blobs.clone();
        write_bytes(&last_slot, &mut |bytes| blobs.extend_from_slice(bytes));
        let bytes = cover_with_blobs(17, &blobs);
        let (slots, status) = ControlCover::open(&bytes).unwrap().slots();
        let expected: Vec<_> = expected
            .iter()
            .map(Vec::as_slice)
            .chain([last_slot.as_slice()])
            .collect();
        assert!(
            slots == expected,
            "extracted sequence with final slot length {len}"
        );
        let expected_status = if total == 1_048_576 {
            Ok(())
        } else {
            Err(DecodeError::CapExceeded {
                what: "cover slot bytes",
                got: total,
                cap: 1_048_576,
            }
            .into())
        };
        assert_eq!(status, expected_status, "slot length {len}");
    }

    blobs[..8].copy_from_slice(&65_537_u64.to_be_bytes());
    let bytes = cover_with_blobs(17, &blobs);
    let (slots, status) = ControlCover::open(&bytes).unwrap().slots();
    assert!(slots.is_empty());
    assert_eq!(
        status,
        Err(DecodeError::CapExceeded {
            what: "cover slot length",
            got: 65_537,
            cap: 65_536,
        }
        .into())
    );

    let mut bytes = COVER.to_vec();
    bytes.resize(1_130_496, 0);
    assert!(ControlCover::open(&bytes).is_ok());
    bytes.push(0);
    assert!(matches!(
        ControlCover::open(&bytes),
        Err(RecordDecodeError::TooLarge)
    ));
}

/// An unknown predecessor tag leaves the slot boundary undefined.
#[test]
fn cover_refuses_unknown_predecessor_tag() {
    let mut bytes = COVER[..166 + SLOT.len()].to_vec();
    bytes[76] = 2;
    let cover = ControlCover::open(&bytes).unwrap();
    let error = RecordDecodeError::from(DecodeError::Invalid {
        what: "cover predecessor tag",
    });
    assert_eq!(cover.slots(), (vec![], Err(error.clone())));
    assert_eq!(cover.position(), Err(error));
}

/// Complete envelopes with incomplete fixed fields cannot yield slots or a position.
#[test]
fn cover_refuses_truncated_fixed_fields() {
    for (bytes, fixed_end) in [(COVER.to_vec(), 158), (cover_with_predecessor(), 191)] {
        for end in 19..fixed_end {
            let mut prefix = bytes[..end].to_vec();
            prefix[11..19].copy_from_slice(&((end - 19) as u64).to_be_bytes());
            let cover = ControlCover::open(&prefix).unwrap();
            assert_eq!(
                cover.slots(),
                (vec![], Err(DecodeError::Truncated.into())),
                "{end}"
            );
            assert_eq!(
                cover.position(),
                Err(DecodeError::Truncated.into()),
                "{end}"
            );
        }
    }
}

/// Pins positive zero coordinates and independently checks the birth and incarnation.
#[test]
fn cover_zero_matches_checked_birth_and_incarnation() {
    let cover = ControlCover::open(COVER).unwrap();
    let birth = crate::sheaf::take_id(&mut Cursor::new(&COVER[19..52]), "cover birth").unwrap();
    assert!(cover.is_zero(birth, [0x24; 16]));
    assert!(!cover.is_zero(GrainId::of(SLOT), [0x24; 16]));
    assert!(!cover.is_zero(birth, [0x25; 16]));
}

/// Compares against the hash of the exact slot bytes.
#[test]
fn cover_matches_only_the_exact_slot_hash() {
    let cover = ControlCover::open(COVER).unwrap();
    assert!(cover.matches_slot_hash(GrainId::of(SLOT)));
    assert!(!cover.matches_slot_hash(GrainId::of(COVER)));
}

#[test]
fn control_position_checks_coordinate_limit() {
    for offset in [68, 77, 118, 126, 134, 142] {
        let mut bytes = COVER.to_vec();
        bytes[offset..offset + 8].copy_from_slice(&((1_u64 << 63) - 1).to_be_bytes());
        assert!(
            ControlCover::open(&bytes).unwrap().position().is_ok(),
            "{offset}"
        );
        bytes[offset..offset + 8].copy_from_slice(&(1_u64 << 63).to_be_bytes());
        assert_eq!(
            ControlCover::open(&bytes).unwrap().position(),
            Err(DecodeError::Invalid {
                what: "control position"
            }
            .into()),
            "{offset}"
        );
    }
}

#[test]
fn control_position_preserves_distinct_coordinates() {
    let mut bytes = cover_with_predecessor();
    for (offset, coordinate) in [68, 110, 151, 159, 167, 175].into_iter().zip(2_u64..8) {
        bytes[offset..offset + 8].copy_from_slice(&coordinate.to_be_bytes());
    }
    let mut expected = vec![0x24; 16];
    expected.extend_from_slice(&2_u64.to_be_bytes());
    expected.extend_from_slice(&GrainId::of(&bytes).to_bytes());
    expected.extend_from_slice(&3_u64.to_be_bytes());
    expected.extend_from_slice(&GrainId::of(SLOT).to_bytes());
    for coordinate in 4_u64..8 {
        expected.extend_from_slice(&coordinate.to_be_bytes());
    }
    let position = ControlCover::open(&bytes).unwrap().position().unwrap();
    assert_eq!(position.to_bytes().as_slice(), expected);
}

/// Checks zero invariants with all the other zero fields intact.
#[test]
fn cover_zero_refuses_predecessor_and_zero_incarnation() {
    let birth = crate::sheaf::take_id(&mut Cursor::new(&COVER[19..52]), "cover birth").unwrap();
    for (mut bytes, incarnation) in [
        (cover_with_predecessor(), [0x24; 16]),
        (COVER.to_vec(), [0; 16]),
    ] {
        bytes[52..68].copy_from_slice(&incarnation);
        let cover = ControlCover::open(&bytes).unwrap();
        assert_eq!(cover.slots(), (vec![SLOT], Ok(())));
        assert!(
            !cover.is_zero(birth, incarnation),
            "incarnation: {incarnation:?}"
        );
    }
}

/// Checks position fields independently so an earlier error cannot mask a later one.
#[test]
fn control_position_refuses_zero_incarnation_and_bad_slot_hash() {
    for (range, value, what) in [
        (52..68, 0, "control position"),
        (85..86, 0xff, "cover slot hash"),
    ] {
        let mut bytes = COVER.to_vec();
        bytes[range].fill(value);
        let cover = ControlCover::open(&bytes).unwrap();
        assert_eq!(cover.position(), Err(DecodeError::Invalid { what }.into()));
        assert_eq!(cover.slots(), (vec![SLOT], Ok(())));
    }
}
