// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Writes an independent nonzero slot frame whose item body is opaque to the codec.
fn nonzero_frame(item: &[u8]) -> Vec<u8> {
    let mut bytes = b"GRANARY\0\x44\x03\x07".to_vec();
    bytes.extend_from_slice(&(139_u64 + item.len() as u64).to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&[0x10; 32]);
    bytes.extend_from_slice(&[0x22; 16]);
    bytes.extend_from_slice(&2_u64.to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&1_u64.to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&[0x44; 32]);
    bytes.extend_from_slice(&7_u64.to_be_bytes());
    bytes.extend_from_slice(&9_u64.to_be_bytes());
    bytes.extend_from_slice(&[0x33; 16]);
    bytes.extend_from_slice(&(item.len() as u64).to_be_bytes());
    bytes.extend_from_slice(item);
    bytes
}

#[test]
fn nonzero_slot_keeps_exact_coordinates_and_item() {
    let mut item = b"GRANARY\0\x40\x03\x07".to_vec();
    item.resize(140, 0x61);
    let bytes = nonzero_frame(&item);
    let slot = ControlSlot::decode(&bytes).unwrap();
    assert_eq!(slot.birth().digest(), &[0x10; 32]);
    assert_eq!(slot.incarnation(), [0x22; 16]);
    assert_eq!(slot.number(), 2);
    let predecessor = slot.predecessor().unwrap();
    assert_eq!(predecessor.number(), 1);
    assert_eq!(predecessor.hash().digest(), &[0x44; 32]);
    assert_eq!(predecessor.places(), [7, 9]);
    assert_eq!(slot.nonce(), [0x33; 16]);
    assert_eq!(slot.item(), item);
    assert_eq!(slot.encode().unwrap(), bytes);
}

#[test]
fn refuses_wrong_predecessor_number() {
    let mut bytes = nonzero_frame(b"opaque");
    bytes[77..85].copy_from_slice(&0_u64.to_be_bytes());
    assert_eq!(
        ControlSlot::decode(&bytes),
        Err(DecodeError::Invalid {
            what: "slot predecessor"
        }
        .into())
    );
}

#[test]
fn refuses_coordinates_at_the_limit() {
    for (offset, what) in [
        (68, "slot number"),
        (118, "slot predecessor place"),
        (126, "slot predecessor place"),
    ] {
        let mut bytes = nonzero_frame(b"opaque");
        bytes[offset..offset + 8].copy_from_slice(&(1_u64 << 63).to_be_bytes());
        assert_eq!(
            ControlSlot::decode(&bytes),
            Err(DecodeError::Invalid { what }.into()),
            "coordinate at byte {offset}"
        );
    }
}

#[test]
fn rejects_over_cap_slot() {
    let mut item = vec![0x61; 65_378];
    let bytes = nonzero_frame(&item);
    assert_eq!(bytes.len(), 65_536);
    let slot = ControlSlot::decode(&bytes).unwrap();
    assert_eq!(slot.encode().unwrap(), bytes);

    item.push(0x62);
    assert_eq!(
        ControlSlot::new(
            slot.birth(),
            slot.incarnation(),
            slot.number(),
            slot.predecessor().unwrap(),
            slot.nonce(),
            &item,
        ),
        Err(RecordDecodeError::TooLarge)
    );
}

#[test]
fn refuses_input_over_the_frame_limit() {
    let item = vec![0x61; 65_379];
    assert_eq!(
        ControlSlot::decode(&nonzero_frame(&item)),
        Err(RecordDecodeError::TooLarge)
    );
}

#[test]
fn constructs_a_later_slot_at_the_frame_limit() {
    let item = vec![0x61; 65_378];
    let bytes = nonzero_frame(&item);
    let slot = ControlSlot::decode(&bytes).unwrap();
    let predecessor = slot.predecessor().unwrap();
    let predecessor = SlotPredecessor::new(
        predecessor.number(),
        predecessor.hash(),
        predecessor.places(),
    )
    .unwrap();
    let built = ControlSlot::new(
        slot.birth(),
        slot.incarnation(),
        slot.number(),
        predecessor,
        slot.nonce(),
        &item,
    )
    .unwrap();
    assert_eq!(built, slot);
    assert_eq!(built.encode().unwrap(), bytes);
}

#[test]
fn refuses_out_of_range_predecessor_coordinates_at_construction() {
    let bytes = nonzero_frame(b"opaque");
    let predecessor = ControlSlot::decode(&bytes).unwrap().predecessor().unwrap();
    assert_eq!(
        SlotPredecessor::new(1 << 63, predecessor.hash(), [7, 9]),
        Err(DecodeError::Invalid {
            what: "slot predecessor"
        })
    );
    for places in [[1 << 63, 9], [7, 1 << 63]] {
        assert_eq!(
            SlotPredecessor::new(predecessor.number(), predecessor.hash(), places),
            Err(DecodeError::Invalid {
                what: "slot predecessor place"
            })
        );
    }
}

#[test]
fn rejects_over_cap_item_extent() {
    let mut invalid_extent = nonzero_frame(&vec![0x61; 65_378]);
    invalid_extent[150..158].copy_from_slice(&65_379_u64.to_be_bytes());
    assert_eq!(
        ControlSlot::decode(&invalid_extent),
        Err(DecodeError::CapExceeded {
            what: "slot item length",
            got: 65_379,
            cap: 65_378,
        }
        .into())
    );
}

#[test]
fn refuses_noncanonical_flags() {
    let mut bytes = nonzero_frame(b"opaque");
    for flags in (u8::MIN..=u8::MAX).filter(|&flags| flags != 7) {
        bytes[10] = flags;
        assert_eq!(
            ControlSlot::decode(&bytes),
            Err(RecordDecodeError::InvalidFlags { flags })
        );
    }
}

#[test]
fn refuses_a_later_slot_without_a_predecessor() {
    let mut bytes = nonzero_frame(b"opaque");
    bytes[76] = 0;
    bytes.drain(77..134);
    let body_len = (bytes.len() - 19) as u64;
    bytes[11..19].copy_from_slice(&body_len.to_be_bytes());
    assert_eq!(
        ControlSlot::decode(&bytes),
        Err(DecodeError::Invalid {
            what: "slot predecessor"
        }
        .into())
    );
}

#[test]
fn refuses_an_unknown_predecessor_tag() {
    let mut bytes = nonzero_frame(b"opaque");
    bytes[76] = 2;
    assert_eq!(
        ControlSlot::decode(&bytes),
        Err(DecodeError::Invalid {
            what: "slot predecessor tag"
        }
        .into())
    );
}

#[test]
fn refuses_an_empty_item() {
    assert_eq!(
        ControlSlot::decode(&nonzero_frame(b"")),
        Err(DecodeError::Invalid { what: "slot item" }.into())
    );
}

#[test]
fn refuses_either_zero_identity_in_a_later_slot() {
    for start in [52, 134] {
        let mut bytes = nonzero_frame(b"opaque");
        bytes[start..start + 16].fill(0);
        assert_eq!(
            ControlSlot::decode(&bytes),
            Err(DecodeError::Invalid {
                what: "slot incarnation or nonce"
            }
            .into())
        );
    }
}

#[test]
fn refuses_trailing_bytes_after_the_frame() {
    let mut bytes = nonzero_frame(b"opaque");
    bytes.push(0);
    assert_eq!(
        ControlSlot::decode(&bytes),
        Err(DecodeError::TrailingBytes { remaining: 1 }.into())
    );
}

#[test]
fn refuses_trailing_bytes_inside_the_body() {
    let mut bytes = nonzero_frame(b"opaque");
    bytes.push(0);
    let body_len = (bytes.len() - 19) as u64;
    bytes[11..19].copy_from_slice(&body_len.to_be_bytes());
    assert_eq!(
        ControlSlot::decode(&bytes),
        Err(DecodeError::TrailingBytes { remaining: 1 }.into())
    );
}

#[test]
fn accepted_slot_mutations_round_trip_verbatim() {
    let bytes = nonzero_frame(b"opaque");
    for end in 0..bytes.len() {
        assert!(ControlSlot::decode(&bytes[..end]).is_err(), "length {end}");
    }
    for offset in 0..bytes.len() {
        let mut changed = bytes.clone();
        for value in [0, 1, 2, 0x80, 0xff] {
            changed[offset] = value;
            if let Ok(slot) = ControlSlot::decode(&changed) {
                assert_eq!(slot.encode().unwrap(), changed, "byte {offset}");
            }
        }
    }
}
