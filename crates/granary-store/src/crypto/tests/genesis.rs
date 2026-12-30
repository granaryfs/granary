// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use super::{RFC_TEST_1_SEED, SigningKey, hex, key_id};
use crate::crypto::record::{
    RecordVerifyError, SignerRole, VerifiedAuthorityKey, VerifiedAuthoritySet,
    verify_authority_key, verify_authority_set, verify_signatures,
};
use crate::crypto::{KEY_ID_LEN, PUBLIC_KEY_LEN};
use granary_core::encoding::control_slot::{ControlSlot, SLOT_MAX_BYTES, SlotPredecessor};
use granary_core::encoding::{self, Cursor, DecodeError, record::*};
use granary_core::enrollment::{PRINCIPAL_ID_LEN, PrincipalId};
use granary_core::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use granary_core::root::{VOLUME_NAME_MAX, VolumeName};

const GOLDEN_BIRTH: &[u8] = include_bytes!("genesis/fixtures/birth.bin");
const GOLDEN_SLOT: &[u8] = include_bytes!("genesis/fixtures/slot.bin");
const GOLDEN_COVER: &[u8] = include_bytes!("genesis/fixtures/cover.bin");
const GOLDEN_CHILDREN: &[u8] = include_bytes!("genesis/fixtures/children.bin");

#[test]
fn genesis_matches_golden_bytes() {
    let (pins, key) = fixture_pins();
    let fixture = build_genesis(&pins, &key).unwrap();
    assert_eq!(fixture.birth, GOLDEN_BIRTH);
    assert_eq!(fixture.slots[0], fixture.slots[1]);
    assert_eq!(fixture.slots, [GOLDEN_SLOT; 2]);
    assert_eq!(fixture.covers, [GOLDEN_COVER; 3]);
    assert_eq!(
        fixture
            .children
            .values()
            .flatten()
            .copied()
            .collect::<Vec<_>>(),
        GOLDEN_CHILDREN
    );
    let decoded = Genesis::from_golden();
    assert_eq!(
        verify_genesis(&decoded, &pins),
        Ok(hash_record(GOLDEN_BIRTH, BIRTH_MAX_BYTES).unwrap())
    );
    assert_eq!(
        verify_genesis(&fixture, &pins),
        verify_genesis(&decoded, &pins)
    );
}

/// Refuses mismatched birth or recovery pins, inconsistent copies, and foreign slots.
#[test]
fn genesis_rejects_wrong_birth_and_cover() {
    let (pins, key) = fixture_pins();
    let fixture = Genesis::from_golden();

    let mut other = pins.clone();
    other.instance[0] ^= 1;
    assert_eq!(verify_genesis(&fixture, &other), Err(GenesisError::Birth));
    other = pins.clone();
    other.route[0] = b"otherfs";
    assert_eq!(verify_genesis(&fixture, &other), Err(GenesisError::Route));
    other = pins.clone();
    other.birth = hash_record(GOLDEN_SLOT, SLOT_MAX_BYTES).unwrap();
    assert_eq!(verify_genesis(&fixture, &other), Err(GenesisError::Pin));
    other = pins.clone();
    let alternate = witness();
    let changed =
        VerifiedAuthorityKey::from_established(OFFLINE, alternate.key_id, alternate.public)
            .unwrap();
    other.recovery = VerifiedAuthoritySet::from_established(1, vec![changed]).unwrap();
    assert_eq!(
        verify_genesis(&fixture, &other),
        Err(GenesisError::Authority)
    );

    let mut damaged = fixture.clone();
    damaged.slots[1][101] ^= 1;
    assert_eq!(verify_genesis(&damaged, &pins), Err(GenesisError::Copies));
    let mut damaged = fixture.clone();
    damaged.covers[2][1557] ^= 1;
    assert_eq!(verify_genesis(&damaged, &pins), Err(GenesisError::Copies));

    let cover = ControlCover::open_envelope(GOLDEN_COVER).unwrap();
    let mut body = cover.body().to_vec();
    body[56] = 1; // Cover number.
    let mut wrong_number = fixture.clone();
    wrong_number.covers =
        [(); 3].map(|()| push_signed(RecordKind::Cover, &body, &[(OFFLINE, &key)]));
    assert_eq!(
        verify_genesis(&wrong_number, &pins),
        Err(GenesisError::Cover)
    );

    other = pins.clone();
    other.instance[0] ^= 1;
    let foreign = build_genesis(&other, &key).unwrap();
    let mut foreign_slot = fixture.clone();
    let mut body = cover.body()[..139].to_vec();
    body[66..99].copy_from_slice(
        &hash_record(&foreign.slots[0], SLOT_MAX_BYTES)
            .unwrap()
            .to_bytes(),
    );
    push_blob(&mut body, &foreign.slots[0]);
    foreign_slot.covers =
        [(); 3].map(|()| push_signed(RecordKind::Cover, &body, &[(OFFLINE, &key)]));
    assert_eq!(
        verify_genesis(&foreign_slot, &pins),
        Err(GenesisError::Slot)
    );
}

/// Checks threshold counts, signer bindings, and invalid birth and cover signatures.
#[test]
fn genesis_rejects_wrong_signers() {
    let (pins, key) = fixture_pins();
    let fixture = Genesis::from_golden();
    let cover = ControlCover::open_envelope(GOLDEN_COVER).unwrap();

    let mut damaged = fixture.clone();
    damaged.covers = std::array::from_fn(|_| {
        let mut bytes = GOLDEN_COVER.to_vec();
        bytes[1557] ^= 1;
        bytes
    });
    assert_eq!(
        verify_genesis(&damaged, &pins),
        Err(GenesisError::Signature)
    );

    let mut bad_signature = GOLDEN_BIRTH.to_vec();
    bad_signature[1167] ^= 1;
    let mut damaged = fixture;
    damaged.birth = bad_signature;
    assert_eq!(
        verify_genesis(&damaged, &pins),
        Err(GenesisError::Signature)
    );

    let second = SigningKey::from_seed(&[0x41; 32]).unwrap();
    let two_keys = |threshold, principal| {
        let mut signers = [(OFFLINE, &key), (principal, &second)];
        signers.sort_by_key(|(_, key)| key.key_id());
        let keys = signers
            .into_iter()
            .map(|(principal, key)| {
                VerifiedAuthorityKey::from_established(principal, key.key_id(), *key.public_key())
                    .unwrap()
            })
            .collect();
        VerifiedAuthoritySet::from_established(threshold, keys).unwrap()
    };
    let two = two_keys(2, WITNESS);
    let verify = |authority: &VerifiedAuthoritySet, signers: &[(_, &SigningKey)]| {
        let bytes = push_signed(RecordKind::Cover, cover.body(), signers);
        let envelope = ControlCover::open_envelope(&bytes).unwrap();
        verify_signers(&open_signed_record(envelope).unwrap(), authority)
    };
    let both = [(OFFLINE, &key), (WITNESS, &second)];
    assert_eq!(verify(&two, &both), Ok(()));
    assert_eq!(
        verify(&two, &[(OFFLINE, &key)]),
        Err(GenesisError::Authority)
    );
    assert_eq!(
        verify(&two, &[(OFFLINE, &key), (OFFLINE, &second)]),
        Err(GenesisError::Authority)
    );
    assert_eq!(
        verify(&two, &[(OFFLINE, &key), (WITNESS, &key)]),
        Err(GenesisError::Authority)
    );
    assert_eq!(
        verify(&two, &[(OFFLINE, &key), (PUBLISHER, &second)]),
        Err(GenesisError::Authority)
    );
    let one = two_keys(1, WITNESS);
    assert_eq!(verify(&one, &[(OFFLINE, &key)]), Ok(()));
    assert_eq!(verify(&one, &both), Err(GenesisError::Authority));
    assert_eq!(
        verify(
            &two_keys(2, OFFLINE),
            &[(OFFLINE, &key), (OFFLINE, &second)]
        ),
        Ok(())
    );

    let mut damaged = push_signed(RecordKind::Cover, cover.body(), &both);
    *damaged.last_mut().unwrap() ^= 1;
    let envelope = ControlCover::open_envelope(&damaged).unwrap();
    assert_eq!(
        verify_signers(&open_signed_record(envelope).unwrap(), &two),
        Err(GenesisError::Signature)
    );
}

#[test]
fn genesis_checks_cover_signature_before_position() {
    let (pins, _) = fixture_pins();
    let mut fixture = Genesis::from_golden();
    for cover in &mut fixture.covers {
        cover[19 + 56] = 1; // Cover number in the signed body.
    }
    assert_eq!(
        verify_genesis(&fixture, &pins),
        Err(GenesisError::Signature)
    );
}

/// Refuses a bad signature before checking the signed birth's label.
#[test]
fn genesis_checks_birth_signature_before_body() {
    let (pins, _) = fixture_pins();
    let mut fixture = Genesis::from_golden();
    fixture.birth[19 + 8] = b'm'; // The label begins after its length.
    assert_eq!(
        verify_genesis(&fixture, &pins),
        Err(GenesisError::Signature)
    );
}

/// Checks copy equality and signatures before interpreting the cover body.
#[test]
fn genesis_checks_cover_signature_before_body() {
    let (pins, _) = fixture_pins();
    let mut fixture = Genesis::from_golden();
    fixture.covers[0][19 + 57] = 2; // Predecessor flag in the signed body.
    let mismatched = verify_genesis(&fixture, &pins);
    for cover in &mut fixture.covers[1..] {
        cover[19 + 57] = 2;
    }
    assert_eq!(
        (mismatched, verify_genesis(&fixture, &pins)),
        (Err(GenesisError::Copies), Err(GenesisError::Signature))
    );
}

#[test]
fn genesis_rejects_colliding_copy_names() {
    let (pins, key) = fixture_pins();
    for (name, index, route) in [
        ("two list routes", 3, pins.route[2]),
        ("slot and successor", 6, b"list/a/0"),
        ("reading start and successor", 6, b"list/a/1"),
        ("cover and successor", 6, b"cover/0/c"),
        ("cover and closing", 5, b"cover/0"),
        ("closing and successor", 6, b"close/b"),
        ("repair and successor", 6, b"repair/0/8"),
    ] {
        let mut changed = pins.clone();
        changed.route[index] = route;
        let fixture = build_genesis(&changed, &key).unwrap();
        changed.birth = hash_record(&fixture.birth, BIRTH_MAX_BYTES).unwrap();
        assert_eq!(
            verify_genesis(&fixture, &changed),
            Err(GenesisError::Copies),
            "{name}"
        );
    }
}

/// Accepts a shared byte prefix that ends inside a path component.
#[test]
fn genesis_accepts_copy_names_with_shared_component_prefix() {
    let (mut pins, key) = fixture_pins();
    pins.route[6] = b"list/ab";
    let fixture = build_genesis(&pins, &key).unwrap();
    pins.birth = hash_record(&fixture.birth, BIRTH_MAX_BYTES).unwrap();
    assert_eq!(verify_genesis(&fixture, &pins), Ok(pins.birth));
}

#[test]
fn genesis_builder_refuses_empty_route_value() {
    let (mut pins, key) = fixture_pins();
    pins.route[0] = b"";
    assert!(matches!(
        build_genesis(&pins, &key),
        Err(GenesisError::Route)
    ));
}

#[test]
fn signed_genesis_refuses_empty_route_value() {
    let (mut pins, key) = fixture_pins();
    let mut children = Genesis::from_golden().children;
    pins.route[0] = b"";
    let root = OrderedBlock::put(&mut children, &[2], 0xfd, 0, 1, &[Vec::new()]);
    let mut present = Vec::new();
    push_root(&mut present, 0, root);
    let birth =
        open_record_envelope(GOLDEN_BIRTH, RecordKind::Birth, 3, 1, BIRTH_MAX_BYTES).unwrap();
    for (name, empty) in [
        ("absent root", &[0; 9][..]),
        ("present root", present.as_slice()),
    ] {
        let mut body = birth.body().to_vec();
        body.splice(84..126, empty.iter().copied());
        assert_eq!(
            verify_signed_birth_body(&body, &pins, &key, &children),
            Err(GenesisError::Route),
            "{name}"
        );
    }
}

#[test]
fn genesis_preserves_cover_version_error() {
    let (pins, _) = fixture_pins();
    let mut fixture = Genesis::from_golden();
    for cover in &mut fixture.covers {
        cover[9] = 0x7f;
    }
    assert_eq!(
        verify_genesis(&fixture, &pins),
        Err(GenesisError::Record(RecordDecodeError::UnknownVersion {
            version: 0x7f
        }))
    );
}

#[test]
fn slot_build_requires_a_complete_signed_birth() {
    let (pins, _) = fixture_pins();
    let unsigned = &GOLDEN_BIRTH[..GOLDEN_BIRTH.len() - 64];
    assert_eq!(
        ControlSlot::from_birth(unsigned, pins.incarnation),
        Err(RecordDecodeError::SignerCount)
    );
}

#[test]
fn slot_binds_exact_birth_authentication_bytes() {
    let (pins, _) = fixture_pins();
    let mut changed_birth = GOLDEN_BIRTH.to_vec();
    *changed_birth.last_mut().unwrap() ^= 1;
    let changed_slot = ControlSlot::from_birth(&changed_birth, pins.incarnation)
        .unwrap()
        .encode()
        .unwrap();
    let decoded = ControlSlot::decode(&changed_slot).unwrap();
    assert_eq!(decoded.item(), changed_birth);
    assert_eq!(
        decoded.birth(),
        hash_record(&changed_birth, BIRTH_MAX_BYTES).unwrap()
    );
    assert_ne!(decoded.birth(), pins.birth);
    assert_ne!(
        hash_record(&changed_slot, SLOT_MAX_BYTES).unwrap(),
        hash_record(GOLDEN_SLOT, SLOT_MAX_BYTES).unwrap()
    );
    let mut retained_pin = GOLDEN_SLOT.to_vec();
    *retained_pin.last_mut().unwrap() ^= 1;
    assert_eq!(
        ControlSlot::decode(&retained_pin).unwrap().verify_birth(
            GOLDEN_BIRTH,
            pins.birth,
            pins.incarnation
        ),
        Err(DecodeError::Invalid { what: "birth slot" })
    );
}

#[test]
fn genesis_slot_refuses_foreign_binding() {
    let (pins, _) = fixture_pins();
    let refusals = [20, 52].map(|offset| {
        let mut bytes = GOLDEN_SLOT.to_vec();
        bytes[offset] ^= 1;
        if offset == 52 {
            bytes[77] ^= 1; // Keep the nonce equal to the foreign incarnation.
        }
        let slot = ControlSlot::decode(&bytes).unwrap();
        slot.verify_birth(GOLDEN_BIRTH, pins.birth, pins.incarnation)
    });
    assert_eq!(
        refusals,
        [const { Err(DecodeError::Invalid { what: "birth slot" }) }; 2],
        "birth hash and incarnation"
    );
}

#[test]
fn genesis_slot_refuses_a_different_nonzero_nonce() {
    let mut bytes = GOLDEN_SLOT.to_vec();
    bytes[77] ^= 1;
    assert_eq!(
        ControlSlot::decode(&bytes),
        Err(DecodeError::Invalid {
            what: "slot zero nonce"
        }
        .into())
    );
}

#[test]
fn genesis_slot_refuses_a_predecessor_at_zero() {
    let (pins, _) = fixture_pins();
    let mut with_predecessor = GOLDEN_SLOT.to_vec();
    with_predecessor[76] = 1;
    let mut predecessor = 0_u64.to_be_bytes().to_vec();
    predecessor.extend_from_slice(&pins.birth.to_bytes());
    push_u64s(&mut predecessor, [0, 0]);
    with_predecessor.splice(77..77, predecessor);
    let body_len = to_u64(with_predecessor.len() - 19);
    with_predecessor[11..19].copy_from_slice(&body_len.to_be_bytes());
    assert_eq!(
        ControlSlot::decode(&with_predecessor),
        Err(DecodeError::Invalid {
            what: "slot predecessor"
        }
        .into())
    );
}

#[test]
fn genesis_slot_refuses_slot_one_with_matching_birth() {
    let (pins, _) = fixture_pins();
    let predecessor_hash = hash_record(GOLDEN_SLOT, SLOT_MAX_BYTES).unwrap();
    let predecessor = SlotPredecessor::new(0, predecessor_hash, [0, 0]).unwrap();
    let slot = ControlSlot::new(
        pins.birth,
        pins.incarnation,
        1,
        predecessor,
        pins.incarnation,
        GOLDEN_BIRTH,
    )
    .unwrap();
    assert_eq!(
        slot.verify_birth(GOLDEN_BIRTH, pins.birth, pins.incarnation),
        Err(DecodeError::Invalid { what: "birth slot" })
    );
}

#[test]
fn slot_reports_zero_ids_as_slot_errors() {
    let (pins, _) = fixture_pins();
    for start in [
        19 + GRAIN_ID_BINARY_LEN,
        19 + GRAIN_ID_BINARY_LEN + 16 + 8 + 1,
    ] {
        let mut slot = GOLDEN_SLOT.to_vec();
        slot[start..start + 16].fill(0);
        assert_eq!(
            verify_birth_slot(&slot, GOLDEN_BIRTH, pins.birth, pins.incarnation),
            Err(GenesisError::Record(
                DecodeError::Invalid {
                    what: "slot incarnation or nonce"
                }
                .into()
            ))
        );
    }
}

/// Preserves the decoder's refusal reasons and checks the narrower birth cap.
#[test]
fn slot_preserves_genesis_reference_and_length_errors() {
    let (pins, _) = fixture_pins();
    let mut bad_tag = GOLDEN_SLOT.to_vec();
    bad_tag[19] = 0xff;
    let mut unbounded = GOLDEN_SLOT.to_vec();
    unbounded[93..101].copy_from_slice(&u64::MAX.to_be_bytes());
    let mut truncated = GOLDEN_SLOT.to_vec();
    truncated[93..101].copy_from_slice(&to_u64(BIRTH_MAX_BYTES + 1).to_be_bytes());
    let mut trailing = GOLDEN_SLOT.to_vec();
    trailing.push(0);
    let body_len = to_u64(trailing.len() - 19);
    trailing[11..19].copy_from_slice(&body_len.to_be_bytes());
    let mut over_birth_cap = GOLDEN_SLOT.to_vec();
    over_birth_cap.resize(101 + BIRTH_MAX_BYTES + 1, 0x62);
    let body_len = to_u64(over_birth_cap.len() - 19);
    over_birth_cap[11..19].copy_from_slice(&body_len.to_be_bytes());
    over_birth_cap[93..101].copy_from_slice(&to_u64(BIRTH_MAX_BYTES + 1).to_be_bytes());
    let errors = [&bad_tag, &unbounded, &truncated, &trailing, &over_birth_cap]
        .map(|slot| verify_birth_slot(slot, GOLDEN_BIRTH, pins.birth, pins.incarnation));
    assert_eq!(
        errors,
        [
            Err(GenesisError::Record(
                DecodeError::Invalid {
                    what: "slot birth hash"
                }
                .into()
            )),
            Err(GenesisError::Record(
                DecodeError::CapExceeded {
                    what: "slot item length",
                    got: u64::MAX,
                    cap: to_u64(SLOT_MAX_BYTES - 101),
                }
                .into()
            )),
            Err(GenesisError::Record(DecodeError::Truncated.into())),
            Err(GenesisError::Record(
                DecodeError::TrailingBytes { remaining: 1 }.into()
            )),
            Err(GenesisError::Length)
        ]
    );
}

#[test]
fn cover_slots_require_intact_framing() {
    let (pins, _) = fixture_pins();
    let fixture = Genesis::from_golden();
    let birth_hash = hash_record(GOLDEN_BIRTH, BIRTH_MAX_BYTES).unwrap();
    let mut bytes = GOLDEN_COVER.to_vec();
    bytes[1557] ^= 1;
    let cover = ControlCover::open_envelope(&bytes)
        .and_then(ControlCover::open)
        .unwrap();
    let (slots, status) = cover_slots(cover.slots, cover.count);
    assert_eq!(status, Ok(()));
    assert_eq!(slots, [GOLDEN_SLOT]);
    assert_eq!(
        verify_birth_slot(slots[0], &fixture.birth, birth_hash, pins.incarnation),
        Ok(())
    );

    // Cover hash fields and coordinates carry no authority during extraction.
    let mut malformed_position = bytes.clone();
    malformed_position[19] = 0xff;
    malformed_position[85] = 0xff;
    malformed_position[68] = 0x80;
    let cover = ControlCover::open_envelope(&malformed_position)
        .and_then(ControlCover::open)
        .unwrap();
    assert_eq!(
        cover_slots(cover.slots, cover.count),
        (vec![GOLDEN_SLOT], Ok(()))
    );

    for length in [1333_u64, u64::MAX] {
        bytes[158..166].copy_from_slice(&length.to_be_bytes());
        let cover = ControlCover::open_envelope(&bytes)
            .and_then(ControlCover::open)
            .unwrap();
        let (slots, status) = cover_slots(cover.slots, cover.count);
        assert!(slots.is_empty());
        assert_eq!(status, Err(GenesisError::SlotLength));
    }
    bytes[9] = 2;
    assert!(ControlCover::open_envelope(&bytes).is_err());

    let mut blobs = Vec::new();
    push_blob(&mut blobs, GOLDEN_SLOT);
    blobs.extend_from_slice(&u64::MAX.to_be_bytes());
    push_blob(&mut blobs, GOLDEN_SLOT);
    let (slots, status) = cover_slots(Cursor::new(&blobs), 3);
    assert_eq!(slots, [GOLDEN_SLOT]);
    assert_eq!(status, Err(GenesisError::SlotLength));
    let (slots, status) = cover_slots(encoding::Cursor::new(&blobs), 2);
    assert_eq!(slots, [GOLDEN_SLOT]);
    assert_eq!(status, Err(GenesisError::SlotLength));
    let (slots, status) = cover_slots(encoding::Cursor::new(&blobs), u64::MAX);
    assert_eq!(slots, [GOLDEN_SLOT]);
    assert_eq!(status, Err(GenesisError::SlotLength));
}

/// Uses blob boundaries for extraction and the declared count for countability.
#[test]
fn cover_slots_extract_independently_of_count() {
    let mut blobs = Vec::new();
    push_blob(&mut blobs, GOLDEN_SLOT);
    for count in [0, 2] {
        let (slots, status) = cover_slots(Cursor::new(&blobs), count);
        assert_eq!(slots.len(), 1, "declared count {count}");
        assert_eq!(slots[0], GOLDEN_SLOT);
        assert_eq!(status, Err(GenesisError::SlotLength));
    }

    blobs.push(0);
    assert_eq!(
        cover_slots(Cursor::new(&blobs), 1),
        (vec![GOLDEN_SLOT], Err(GenesisError::SlotLength))
    );
}

/// Skips a truncated slot whose enclosing blob still has a valid boundary.
#[test]
fn cover_extracts_later_slots_after_truncated_envelope() {
    let mut blobs = Vec::new();
    push_blob(&mut blobs, &GOLDEN_SLOT[..1331]);
    push_blob(&mut blobs, GOLDEN_SLOT);
    assert_eq!(
        cover_slots(Cursor::new(&blobs), 2),
        (
            vec![GOLDEN_SLOT],
            Err(GenesisError::Record(DecodeError::Truncated.into()))
        )
    );
}

#[test]
fn cover_extracts_later_slots_after_bad_envelope() {
    let (pins, key) = fixture_pins();
    let mut bad = GOLDEN_SLOT.to_vec();
    bad[0] ^= 1;
    let mut body = ControlCover::build(GOLDEN_SLOT, pins.birth, pins.incarnation);
    body.truncate(131); // Everything before the count.
    push_u64s(&mut body, [2]);
    push_blob(&mut body, &bad);
    push_blob(&mut body, GOLDEN_SLOT);
    let bytes = push_signed(RecordKind::Cover, &body, &[(OFFLINE, &key)]);
    let cover = ControlCover::open_envelope(&bytes)
        .and_then(ControlCover::open)
        .unwrap();
    let (slots, status) = cover_slots(cover.slots, cover.count);
    assert_eq!(slots, [GOLDEN_SLOT]);
    assert_eq!(
        status,
        Err(GenesisError::Record(DecodeError::BadMagic.into()))
    );
    assert_eq!(
        verify_birth_slot(slots[0], GOLDEN_BIRTH, pins.birth, pins.incarnation),
        Ok(())
    );

    body.truncate(139 + 8 + bad.len());
    push_u64s(&mut body, [u64::MAX]);
    let bytes = push_signed(RecordKind::Cover, &body, &[(OFFLINE, &key)]);
    let cover = ControlCover::open_envelope(&bytes)
        .and_then(ControlCover::open)
        .unwrap();
    let (slots, status) = cover_slots(cover.slots, cover.count);
    assert!(slots.is_empty());
    assert_eq!(
        status,
        Err(GenesisError::Record(DecodeError::BadMagic.into()))
    );
}

#[test]
fn cover_extracts_all_slots_over_counting_budget() {
    // Sixteen exact-fit blobs consume the budget. The next blob is still
    // independently readable.
    let mut large = record_envelope(RecordKind::Slot, 3, 65517, SLOT_MAX_BYTES)
        .unwrap()
        .to_vec();
    large.resize(SLOT_MAX_BYTES, 0);
    let mut blobs = Vec::new();
    for _ in 0..17 {
        push_blob(&mut blobs, &large);
    }
    let budget = 16 * (8 + SLOT_MAX_BYTES);
    let (slots, status) = cover_slots(Cursor::new(&blobs[..budget]), 16);
    assert_eq!(slots.len(), 16);
    assert_eq!(status, Ok(()));
    let (slots, status) = cover_slots(encoding::Cursor::new(&blobs), 17);
    assert_eq!(slots.len(), 17);
    assert!(slots.iter().all(|slot| *slot == large));
    assert_eq!(status, Err(GenesisError::SlotBytes));
}

#[test]
fn v1_envelope_refuses_test_genesis() {
    for (kind, bytes) in [
        (RecordKind::Birth, GOLDEN_BIRTH),
        (RecordKind::Slot, GOLDEN_SLOT),
        (RecordKind::Cover, GOLDEN_COVER),
    ] {
        assert!(open_record_envelope(bytes, kind, 3, 1, bytes.len()).is_ok());
        assert!(matches!(
            encoding::open_envelope(bytes),
            Err(encoding::DecodeError::UnknownObjectType { .. })
        ));
    }
}

/// Signs a changed birth body and checks the exact received body after its signature.
fn verify_signed_birth_body(
    body: &[u8],
    pins: &GenesisPins,
    key: &SigningKey,
    children: &Children,
) -> Result<(), GenesisError> {
    let bytes = push_signed(RecordKind::Birth, body, &[(OFFLINE, key)]);
    let birth = open_record_envelope(&bytes, RecordKind::Birth, 3, 1, BIRTH_MAX_BYTES).unwrap();
    Birth::verify(birth, pins, children)
}

#[test]
fn signed_birth_checks_rules_and_extensions() {
    let (pins, key) = fixture_pins();
    let mut children = Genesis::from_golden().children;
    let birth =
        open_record_envelope(GOLDEN_BIRTH, RecordKind::Birth, 3, 1, BIRTH_MAX_BYTES).unwrap();
    let mut extensions = Vec::new();
    push_u64s(&mut extensions, [1]);
    extensions.extend_from_slice(&[0x7f, 3, 1]); // Unknown read-required extension.
    push_blob(&mut extensions, b"");
    let mut present_empty = vec![0]; // Ordinary mode.
    push_root(&mut present_empty, 0, pins.birth);
    present_empty.push(0); // Boolean.
    for (name, rules) in [
        ("rules boolean 02", b"\0\0\0\0\0\0\0\0\0\0\x02".as_slice()),
        ("rules mode with absent root", b"\x01\0\0\0\0\0\0\0\0\0\0"),
        (
            "ordinary mode with present empty root",
            present_empty.as_slice(),
        ),
    ] {
        let root = put_child(&mut children, RecordKind::VolumeRules, rules, 63);
        let mut body = birth.body().to_vec();
        body[420..453].copy_from_slice(&root.to_bytes());
        assert_eq!(
            verify_signed_birth_body(&body, &pins, &key, &children),
            Err(GenesisError::Rules),
            "{name}"
        );
    }
    let mut body = birth.body().to_vec();
    body.truncate(body.len() - 8); // Replace the extension count and sequence.
    body.extend_from_slice(&extensions);
    assert_eq!(
        verify_signed_birth_body(&body, &pins, &key, &children),
        Err(GenesisError::Birth)
    );
}

#[test]
fn signed_birth_checks_grant_block_and_rows() {
    let (pins, key) = fixture_pins();
    let mut children = Genesis::from_golden().children;
    let birth =
        open_record_envelope(GOLDEN_BIRTH, RecordKind::Birth, 3, 1, BIRTH_MAX_BYTES).unwrap();
    let scope = nonce_scope(NONCE);
    let foreign = nonce_scope([0x31; 16]);
    let grant = Grant::build(&scope);
    let mut cases = vec![
        (
            "foreign block nonce",
            foreign,
            vec![grant.clone()],
            GenesisError::Block,
        ),
        (
            "foreign row nonce",
            scope,
            vec![Grant::build(&foreign)],
            GenesisError::Grant,
        ),
        ("zero-row block", scope, vec![], GenesisError::Block),
    ];
    for (name, offset, value, error) in [
        ("offline role", 26, 1, GenesisError::Grant),
        ("recovery role", 26, 2, GenesisError::Grant),
        ("landing role", 26, 4, GenesisError::Grant),
        ("publisher principal", 27, 0x12, GenesisError::Grant),
        ("publisher key id", 44, 0xff, GenesisError::Authority),
        ("path scope", 108, 1, GenesisError::Grant),
    ] {
        let mut row = grant.clone();
        row[19 + offset] = value;
        cases.push((name, scope, vec![row], error));
    }
    for (name, block_scope, rows, error) in cases {
        let hash = OrderedBlock::put(
            &mut children,
            &block_scope,
            RecordKind::Grant as u8,
            0,
            1,
            &rows,
        );
        let mut body = birth.body().to_vec();
        body[571..604].copy_from_slice(&hash.to_bytes());
        assert_eq!(
            verify_signed_birth_body(&body, &pins, &key, &children),
            Err(error),
            "{name}"
        );
    }
}

/// Checks authority fields and requires the initial settings to be ordered and unique.
#[test]
fn signed_birth_checks_authority_and_setting_order() {
    let (pins, key) = fixture_pins();
    let mut children = Genesis::from_golden().children;
    let birth =
        open_record_envelope(GOLDEN_BIRTH, RecordKind::Birth, 3, 1, BIRTH_MAX_BYTES).unwrap();
    for end in [455, 463] {
        assert_eq!(
            verify_signed_birth_body(&birth.body()[..end], &pins, &key, &children),
            Err(GenesisError::Encoding)
        );
    }
    let mut body = birth.body().to_vec();
    body[463..471].copy_from_slice(&1024u64.to_be_bytes()); // Offline key count.
    assert_eq!(
        verify_signed_birth_body(&body, &pins, &key, &children),
        Err(GenesisError::Length)
    );

    let mut witness_bytes = Vec::new();
    push_authority_key(&mut witness_bytes, &witness());
    let start = birth
        .body()
        .windows(witness_bytes.len())
        .position(|bytes| bytes == witness_bytes)
        .unwrap();
    let mut body = birth.body().to_vec();
    body[start..start + PRINCIPAL_ID_LEN].copy_from_slice(PUBLISHER.as_bytes());
    assert_eq!(
        verify_signed_birth_body(&body, &pins, &key, &children),
        Err(GenesisError::Birth)
    );

    body[start..start + PRINCIPAL_ID_LEN].copy_from_slice(WITNESS.as_bytes());
    body[start + 17] ^= 1; // First byte of the witness key ID.
    assert_eq!(
        verify_signed_birth_body(&body, &pins, &key, &children),
        Err(GenesisError::Authority)
    );

    let scope = nonce_scope(NONCE);
    let ordered: Vec<_> = initial_settings()
        .map(|setting| setting.build(&scope))
        .collect();
    let mut descending = ordered.clone();
    descending.swap(0, 1);
    let mut duplicate = ordered;
    duplicate[1] = duplicate[0].clone();
    for (name, rows) in [
        ("descending settings", descending),
        ("duplicate setting", duplicate),
    ] {
        let mut root = Vec::new();
        push_list(&mut root, &mut children, &scope, RecordKind::Setting, &rows);
        let mut body = birth.body().to_vec();
        body[849..891].copy_from_slice(&root);
        assert_eq!(
            verify_signed_birth_body(&body, &pins, &key, &children),
            Err(GenesisError::Setting),
            "{name}"
        );
    }
}

#[test]
fn authority_set_verifies_33_and_129_signers() {
    let signing_keys: Vec<_> = (1..=129)
        .map(|id| SigningKey::from_seed(&[id; 32]).unwrap())
        .collect();
    let signers: Vec<_> = (1..=129)
        .map(|id| PrincipalId::from_bytes([id; 16]))
        .zip(&signing_keys)
        .collect();
    let body = ControlCover::open_envelope(GOLDEN_COVER).unwrap().body();
    for threshold in [33, 129] {
        let signers = &signers[..threshold];
        let mut keys: Vec<_> = signers
            .iter()
            .map(|(principal, key)| AuthorityKey {
                principal: *principal,
                key_id: key.key_id(),
                public: *key.public_key(),
            })
            .collect();
        keys.sort_by_key(|key| key.key_id);
        let mut bytes = Vec::new();
        push_authority_set(&mut bytes, threshold, &keys);
        let mut cursor = Cursor::new(&bytes);
        let decoded = AuthoritySet::take(&mut cursor).unwrap();
        cursor.finish().unwrap();
        assert_eq!(decoded.threshold(), threshold);
        assert_eq!(decoded.keys(), keys);

        let cover = push_signed(RecordKind::Cover, body, signers);
        let envelope = ControlCover::open_envelope(&cover).unwrap();
        let signed = open_signed_record(envelope).unwrap();
        assert_eq!(signed.descriptors().len(), threshold);
        let pins = keys
            .iter()
            .map(|key| {
                VerifiedAuthorityKey::from_established(key.principal, key.key_id, key.public)
                    .unwrap()
            })
            .collect();
        let pinned = VerifiedAuthoritySet::from_established(threshold, pins).unwrap();
        assert_eq!(verify_authority_set(&decoded, &pinned), Ok(()));
        assert_eq!(verify_signers(&signed, &pinned), Ok(()));

        bytes[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(
            AuthoritySet::take(&mut Cursor::new(&bytes)),
            Err(DecodeError::Invalid {
                what: "authority key count"
            }
            .into())
        );
    }
}

#[test]
fn declared_authority_id_must_match_raw_key() {
    let (pins, _) = fixture_pins();
    let mut authority = GOLDEN_BIRTH[474..571].to_vec();
    authority[33] ^= 1; // First declared ID byte, leaving the raw key untouched.
    let decoded = AuthoritySet::take(&mut Cursor::new(&authority)).unwrap();
    assert_eq!(
        verify_authority_set(&decoded, &pins.offline).unwrap_err(),
        RecordVerifyError::KeyId
    );
    let offline = pins.offline.as_authority_set();
    let member = &offline.keys()[0];
    let changed =
        VerifiedAuthorityKey::from_established(WITNESS, member.key_id, member.public).unwrap();
    let other = VerifiedAuthoritySet::from_established(1, vec![changed]).unwrap();
    assert_eq!(
        verify_authority_set(offline, &other).unwrap_err(),
        RecordVerifyError::AuthorityPin
    );
}

#[test]
fn record_authority_refuses_zero_public_key() {
    let (pins, _) = fixture_pins();
    let public = [0; 32];
    let zero = AuthorityKey {
        principal: WITNESS,
        key_id: key_id(&public),
        public,
    };
    let mut keys = vec![pins.offline.as_authority_set().keys()[0], zero];
    keys.sort_by_key(|key| key.key_id);
    let mut bytes = Vec::new();
    push_authority_set(&mut bytes, 1, &keys);
    let declared = AuthoritySet::take(&mut Cursor::new(&bytes)).unwrap();
    assert_eq!(
        verify_authority_set(&declared, &pins.offline).unwrap_err(),
        RecordVerifyError::ZeroKey
    );
    assert_eq!(
        VerifiedAuthorityKey::from_established(zero.principal, zero.key_id, zero.public)
            .unwrap_err(),
        RecordVerifyError::ZeroKey
    );
}

/// Checks single-key declarations and binds the head signature to its role, grant, and principal.
#[test]
fn head_signature_requires_exact_role_grant_and_principal() {
    let (pins, key) = fixture_pins();
    let member = &pins.offline.as_authority_set().keys()[0];
    let pinned =
        VerifiedAuthorityKey::from_established(OFFLINE, member.key_id, member.public).unwrap();
    assert_eq!(verify_authority_key(member, &pinned), Ok(()));
    let mut false_id = *member;
    false_id.key_id[0] ^= 1;
    assert_eq!(
        verify_authority_key(&false_id, &pinned),
        Err(RecordVerifyError::KeyId)
    );
    let grant = b"\0\0\0\0\0\0\0\0\x01";
    let other_grant = b"\0\0\0\0\0\0\0\0\x02";
    let body = ControlCover::open_envelope(GOLDEN_COVER).unwrap().body();
    let bytes = push_signed_with_role(RecordKind::Cover, body, &[(OFFLINE, &key)], 6, Some(grant));
    let signed = open_signed_record(ControlCover::open_envelope(&bytes).unwrap()).unwrap();
    let role = |purpose, key, grant_id| SignerRole::Single {
        purpose,
        key,
        grant_id,
    };
    assert!(verify_signatures(&signed, role(6, &pinned, Some(grant))).is_ok());
    assert_eq!(
        verify_signatures(&signed, role(1, &pinned, Some(grant))).unwrap_err(),
        RecordVerifyError::Purpose
    );
    assert_eq!(
        verify_signatures(&signed, role(6, &pinned, Some(other_grant))).unwrap_err(),
        RecordVerifyError::Grant
    );
    let conflicting = AuthorityKey {
        principal: WITNESS,
        ..*member
    };
    assert_eq!(
        verify_authority_key(&conflicting, &pinned).unwrap_err(),
        RecordVerifyError::AuthorityKeyPin
    );
    let other =
        VerifiedAuthorityKey::from_established(WITNESS, member.key_id, member.public).unwrap();
    assert_eq!(
        verify_signatures(&signed, role(6, &other, Some(grant))).unwrap_err(),
        RecordVerifyError::Principal
    );
}

#[test]
fn signature_binds_the_received_envelope() {
    let (pins, _) = fixture_pins();
    // Birth and cover are both signed kinds using the same offline purpose.
    let mut rewrapped = GOLDEN_BIRTH.to_vec();
    rewrapped[8] = 0x45;
    let signed = open_signed_record(ControlCover::open_envelope(&rewrapped).unwrap()).unwrap();
    assert_eq!(
        verify_signers(&signed, &pins.offline),
        Err(GenesisError::Signature)
    );
}

// The independent genesis fixture pins the signed record caps.
const BIRTH_MAX_BYTES: usize = 49_152;
const COVER_MAX_BYTES: usize = 1_130_496;
const ROW_MAX_BYTES: usize = 65_536;
const OFFLINE: PrincipalId = PrincipalId::from_bytes([0x11; 16]);
const WITNESS: PrincipalId = PrincipalId::from_bytes([0x12; 16]);
const PUBLISHER: PrincipalId = PrincipalId::from_bytes([0x13; 16]);

#[derive(Clone)]
struct GenesisPins {
    birth: GrainId,
    instance: [u8; 16],
    incarnation: [u8; 16],
    route: [&'static [u8]; 8],
    offline: VerifiedAuthoritySet,
    recovery: VerifiedAuthoritySet,
}

#[derive(Clone)]
struct Genesis {
    birth: Vec<u8>,
    // Place zero in list a and list b, in route order.
    slots: [Vec<u8>; 2],
    // Cover zero at names a, b and c, in that order.
    covers: [Vec<u8>; 3],
    children: BTreeMap<GrainId, Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
enum GenesisError {
    Authority,
    Birth,
    Block,
    Copies,
    Cover,
    Length,
    Pin,
    Route,
    Signature,
    Slot,
    SlotLength,
    SlotBytes,
    Record(RecordDecodeError),
    Encoding,
    Grant,
    Rules,
    Setting,
}

impl Genesis {
    /// Loads the independently prepared records into their in-memory roles.
    fn from_golden() -> Self {
        let mut children = BTreeMap::new();
        let mut remainder = GOLDEN_CHILDREN;
        while !remainder.is_empty() {
            let body_len = u64::from_be_bytes(remainder[11..19].try_into().unwrap());
            let (record, rest) = remainder.split_at(19 + usize::try_from(body_len).unwrap());
            children.insert(hash_record(record, record.len()).unwrap(), record.to_vec());
            remainder = rest;
        }
        Self {
            birth: GOLDEN_BIRTH.to_vec(),
            slots: [(); 2].map(|()| GOLDEN_SLOT.to_vec()),
            covers: [(); 3].map(|()| GOLDEN_COVER.to_vec()),
            children,
        }
    }
}

/// Builds pins from the fixed genesis fixture values.
fn fixture_pins() -> (GenesisPins, SigningKey) {
    let key = SigningKey::from_seed(&RFC_TEST_1_SEED).unwrap();
    let public = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let offline_key =
        VerifiedAuthorityKey::from_established(OFFLINE, key_id(&public), public).unwrap();
    let offline = VerifiedAuthoritySet::from_established(1, vec![offline_key]).unwrap();
    let pins = GenesisPins {
        birth: hash_record(GOLDEN_BIRTH, BIRTH_MAX_BYTES).unwrap(),
        instance: [0x22; 16],
        incarnation: [0x24; 16],
        route: [
            b"labfs",
            b"lab",
            b"list/a",
            b"list/b",
            b"cover",
            b"close",
            b"successor",
            b"repair",
        ],
        recovery: offline.clone(),
        offline,
    };
    (pins, key)
}

const BLOCK_LEAF_MAX_BYTES: usize = 1_048_758;
const BLOCK_INNER_MAX_BYTES: usize = 710;
const VALUE_LEAF_MAX_BYTES: usize = 65_702;
const COVER_SLOT_BYTES: usize = 1_048_576;
const BLOCK_FANOUT: usize = 16;

const NONCE: [u8; 16] = [0x21; 16];
const LINE: [u8; 16] = [0x23; 16];
const ROUND: [u8; 16] = [0x25; 16];
const PLACE: [u8; 16] = [0x26; 16];
const RECEIPT_INCARNATION: [u8; 16] = [0x27; 16];
const ROLLBACK_DOMAIN: [u8; 16] = [0x28; 16];
const LABEL: &[u8] = b"lab";
const RECEIPT_ROUTE: &[u8] = b"receipt";
const NS_PER_SECOND: u64 = 1_000_000_000;
const DAY: u64 = 86_400 * NS_PER_SECOND;
const SETTINGS: [u64; 24] = [
    30 * NS_PER_SECOND,
    900 * NS_PER_SECOND,
    30 * DAY,
    7 * DAY,
    30 * DAY,
    100_000,
    1_073_741_824,
    NS_PER_SECOND,
    256,
    65_536,
    300 * NS_PER_SECOND,
    7 * DAY,
    7_776_000 * NS_PER_SECOND,
    4,
    4,
    16,
    2 * NS_PER_SECOND,
    31_536_000 * NS_PER_SECOND,
    7 * DAY,
    3600 * NS_PER_SECOND,
    30 * DAY,
    60 * NS_PER_SECOND,
    14 * DAY,
    0,
];

type Children = BTreeMap<GrainId, Vec<u8>>;

impl From<DecodeError> for GenesisError {
    fn from(_: DecodeError) -> Self {
        Self::Encoding
    }
}

impl From<RecordDecodeError> for GenesisError {
    fn from(error: RecordDecodeError) -> Self {
        Self::Record(error)
    }
}

/// Builds the supported ordinary fixture from children through signed birth and cover.
fn build_genesis(pins: &GenesisPins, key: &SigningKey) -> Result<Genesis, GenesisError> {
    let mut children = Children::new();
    let body = Birth::build(pins, &mut children)?;
    let birth = push_signed(RecordKind::Birth, &body, &[(OFFLINE, key)]);
    let birth_slot = ControlSlot::from_birth(&birth, pins.incarnation)?;
    let slot = birth_slot.encode()?;
    let cover_body = ControlCover::build(&slot, birth_slot.birth(), pins.incarnation);
    let cover = push_signed(RecordKind::Cover, &cover_body, &[(OFFLINE, key)]);
    Ok(Genesis {
        birth,
        slots: [slot.clone(), slot],
        covers: [cover.clone(), cover.clone(), cover],
        children,
    })
}

/// Checks an ordinary genesis against the supplied pins and the zero-position copies.
fn verify_genesis(fixture: &Genesis, pins: &GenesisPins) -> Result<GrainId, GenesisError> {
    require(
        fixture.slots[0] == fixture.slots[1]
            && fixture
                .covers
                .iter()
                .all(|bytes| bytes == &fixture.covers[0]),
        GenesisError::Copies,
    )?;

    let birth = open_record_envelope(&fixture.birth, RecordKind::Birth, 3, 1, BIRTH_MAX_BYTES)?;
    Birth::verify(birth, pins, &fixture.children)?;
    let birth_hash = hash_record(&fixture.birth, BIRTH_MAX_BYTES)?;
    require(birth_hash == pins.birth, GenesisError::Pin)?;
    let envelope = ControlCover::open_envelope(&fixture.covers[0])?;
    verify_signers(&open_signed_record(envelope)?, &pins.offline)?;
    let cover = ControlCover::open(envelope)?;
    let (slots, countability) = cover_slots(cover.slots, cover.count);
    countability?;
    for slot in &slots {
        verify_birth_slot(slot, &fixture.birth, birth_hash, pins.incarnation)?;
    }
    verify_birth_slot(
        &fixture.slots[0],
        &fixture.birth,
        birth_hash,
        pins.incarnation,
    )?;
    let slot_hash = hash_record(&fixture.slots[0], SLOT_MAX_BYTES)?;
    require(
        slots.as_slice() == [fixture.slots[0].as_slice()]
            && cover.birth == birth_hash.to_bytes()
            && cover.incarnation == pins.incarnation
            && !cover.has_predecessor
            && cover.coordinates == [0, 0, 0, 0, 1, 1]
            && cover.slot == slot_hash.to_bytes(),
        GenesisError::Cover,
    )?;
    verify_copy_names(&pins.route)?;
    Ok(birth_hash)
}

/// Checks that the six control routes are distinct and never nested.
fn verify_copy_names(route: &[&[u8]; 8]) -> Result<(), GenesisError> {
    let [_, _, list_a, list_b, cover, close, successor, repair] = *route;
    let names = [list_a, list_b, cover, close, successor, repair];
    for (index, &left) in names.iter().enumerate() {
        for &right in names.iter().skip(index + 1) {
            let (shorter, longer) = if left.len() <= right.len() {
                (left, right)
            } else {
                (right, left)
            };
            require(
                !matches!(longer.strip_prefix(shorter), Some([] | [b'/', ..])),
                GenesisError::Copies,
            )?;
        }
    }
    Ok(())
}

/// Checks the offline signatures for the fixture's pinned authority.
fn verify_signers(
    signed: &SignedRecord<'_>,
    authority: &VerifiedAuthoritySet,
) -> Result<(), GenesisError> {
    verify_signatures(
        signed,
        SignerRole::Threshold {
            purpose: 1,
            authority,
        },
    )
    .map_err(|error| match error {
        RecordVerifyError::Signature => GenesisError::Signature,
        _ => GenesisError::Authority,
    })
}

struct Birth;

impl Birth {
    /// Builds the ordinary birth body after its neutral and nonce-scoped children.
    fn build(pins: &GenesisPins, children: &mut Children) -> Result<Vec<u8>, GenesisError> {
        let mut body = Vec::new();
        push_blob(&mut body, LABEL);
        body.extend_from_slice(&NONCE);
        body.extend_from_slice(&pins.instance);
        push_u64s(&mut body, [0]);
        body.extend_from_slice(&LINE);
        body.extend_from_slice(&pins.incarnation);
        body.push(3);
        for component in pins.route {
            push_value(&mut body, children, component)?;
        }
        body.extend_from_slice(&VolumeRules::build(children).to_bytes());
        body.extend_from_slice(&[0, 0]); // Empty folder and absent policy.
        let offline = pins.offline.as_authority_set();
        push_authority_set(&mut body, offline.threshold(), offline.keys());
        body.push(0); // Shared recovery.
        push_u64s(&mut body, [100]);
        body.push(0); // No co-approver.
        let scope = nonce_scope(NONCE);
        push_list(
            &mut body,
            children,
            &scope,
            RecordKind::Grant,
            &[Grant::build(&scope)],
        );
        push_u64s(&mut body, [1, 1, 1024]); // The single reserved range.
        body.extend_from_slice(&[1, 1]); // One witness at the designated place.
        body.extend_from_slice(&PLACE);
        push_u64s(&mut body, [1]);
        body.extend_from_slice(&PLACE);
        body.extend_from_slice(&RECEIPT_INCARNATION);
        body.extend_from_slice(&ROLLBACK_DOMAIN);
        push_authority_key(&mut body, &witness());
        push_value(&mut body, children, RECEIPT_ROUTE)?;
        body.extend_from_slice(&ROUND);
        push_u64s(&mut body, [0]); // No copy IDs.
        let settings: Vec<_> = initial_settings()
            .map(|setting| setting.build(&scope))
            .collect();
        push_list(&mut body, children, &scope, RecordKind::Setting, &settings);
        body.extend_from_slice(&profiles());
        push_u64s(&mut body, [0, 1, 0]); // No features, writer level one, no extensions.
        Ok(body)
    }

    /// Verifies the birth signature before checking the declared authority and other body fields.
    fn verify(
        birth: RecordEnvelope<'_>,
        pins: &GenesisPins,
        children: &Children,
    ) -> Result<(), GenesisError> {
        verify_signers(&open_signed_record(birth)?, &pins.offline)?;
        let mut cursor = Cursor::new(birth.body());
        let label = VolumeName::from_bytes(take_blob(&mut cursor, VOLUME_NAME_MAX)?)
            .map_err(|_| GenesisError::Birth)?;
        require(label.as_str().as_bytes() == LABEL, GenesisError::Birth)?;
        let nonce = take_id(&mut cursor, GenesisError::Birth)?;
        require(
            take_id(&mut cursor, GenesisError::Birth)? == pins.instance
                && cursor.u64()? == 0
                && take_id(&mut cursor, GenesisError::Birth)? == LINE
                && take_id(&mut cursor, GenesisError::Birth)? == pins.incarnation,
            GenesisError::Birth,
        )?;
        require(cursor.u8()? == 3, GenesisError::Route)?;
        for component in pins.route {
            verify_value(&mut cursor, children, component)?;
        }
        VolumeRules::verify(take_ref(&mut cursor)?, children)?;
        require(cursor.take(2)? == [0, 0], GenesisError::Birth)?;
        let offline = AuthoritySet::take(&mut cursor).map_err(|error| match error {
            RecordDecodeError::Decode(DecodeError::Truncated) => GenesisError::Encoding,
            RecordDecodeError::Decode(DecodeError::Invalid {
                what: "authority key count",
            }) => GenesisError::Length,
            _ => GenesisError::Authority,
        })?;
        verify_authority_set(&offline, &pins.offline).map_err(|_| GenesisError::Authority)?;
        require(cursor.u8()? == 0, GenesisError::Authority)?;
        verify_authority_set(&offline, &pins.recovery).map_err(|_| GenesisError::Authority)?;
        require(
            cursor.u64()? == 100 && cursor.u8()? == 0,
            GenesisError::Birth,
        )?;
        let scope = nonce_scope(nonce);
        verify_list(
            &mut cursor,
            children,
            &scope,
            RecordKind::Grant,
            1,
            |_, row| Grant::verify(row, &scope),
        )?;
        require(
            cursor.u64()? == 1 && cursor.u64()? == 1 && cursor.u64()? == 1024,
            GenesisError::Birth,
        )?;
        require(
            cursor.take(2)? == [1, 1]
                && take_id(&mut cursor, GenesisError::Birth)? == PLACE
                && cursor.u64()? == 1
                && take_id(&mut cursor, GenesisError::Birth)? == PLACE
                && take_id(&mut cursor, GenesisError::Birth)? == RECEIPT_INCARNATION
                && take_id(&mut cursor, GenesisError::Birth)? == ROLLBACK_DOMAIN,
            GenesisError::Birth,
        )?;
        check_authority_key(&mut cursor, &witness(), GenesisError::Birth)?;
        verify_value(&mut cursor, children, RECEIPT_ROUTE)?;
        require(
            take_id(&mut cursor, GenesisError::Birth)? == ROUND && cursor.u64()? == 0,
            GenesisError::Birth,
        )?;
        let settings: Vec<_> = initial_settings().collect();
        verify_list(
            &mut cursor,
            children,
            &scope,
            RecordKind::Setting,
            settings.len(),
            |index, row| {
                let expected = settings.get(index).ok_or(GenesisError::Setting)?;
                Setting::verify(row, &scope, expected)
            },
        )?;
        require(
            cursor.take(174)? == profiles()
                && cursor.u64()? == 0
                && cursor.u64()? == 1
                && cursor.u64()? == 0,
            GenesisError::Birth,
        )?;
        cursor.finish()?;
        Ok(())
    }
}

/// Writes the key fields independently of the decoder for fixture comparisons.
fn push_authority_key(out: &mut Vec<u8>, key: &AuthorityKey) {
    out.extend_from_slice(key.principal.as_bytes());
    out.push(1);
    out.extend_from_slice(&key.key_id);
    out.extend_from_slice(&key.public);
}

/// Checks the fixture key encoding and then matches its expected binding.
fn check_authority_key(
    cursor: &mut Cursor<'_>,
    key: &AuthorityKey,
    mismatch: GenesisError,
) -> Result<(), GenesisError> {
    let principal = cursor.take(PRINCIPAL_ID_LEN)?;
    require(cursor.u8()? == 1, GenesisError::Authority)?;
    let id = cursor.take(KEY_ID_LEN)?;
    let public = cursor
        .take(PUBLIC_KEY_LEN)?
        .try_into()
        .map_err(|_| GenesisError::Length)?;
    require(id == key_id(public), GenesisError::Authority)?;
    require(
        principal == key.principal.as_bytes() && public == &key.public,
        mismatch,
    )
}

/// Writes the authority declarations in fixture order, including malformed fixtures.
fn push_authority_set(out: &mut Vec<u8>, threshold: usize, keys: &[AuthorityKey]) {
    push_u64s(out, [to_u64(threshold), to_u64(keys.len())]);
    for key in keys {
        push_authority_key(out, key);
    }
}

struct VolumeRules;

impl VolumeRules {
    /// Stores the neutral ordinary rules object with an absent list and false flag.
    fn build(children: &mut Children) -> GrainId {
        put_child(children, RecordKind::VolumeRules, &[0; 11], 30)
    }

    /// Opens either rules width at the selected hash and checks the ordinary body.
    fn verify(hash: GrainId, children: &Children) -> Result<(), GenesisError> {
        let body = open_child(children, hash, RecordKind::VolumeRules, 63)?;
        require(body == [0; 11], GenesisError::Rules)
    }
}

struct Grant;

impl Grant {
    /// Encodes the first birth grant for the volume publisher.
    fn build(scope: &[u8]) -> Vec<u8> {
        let mut body = scope.to_vec();
        body.push(0);
        push_u64s(&mut body, [1]);
        body.push(3);
        push_authority_key(&mut body, &publisher());
        body.extend_from_slice(&[0; 4]); // Volume scope and three absent options.
        push_u64s(&mut body, [0]);
        encode(RecordKind::Grant, &body, ROW_MAX_BYTES)
    }

    /// Checks the publisher, nonce, birth index, volume scope and empty rights.
    fn verify(bytes: &[u8], scope: &[u8]) -> Result<(), GenesisError> {
        let mut cursor = Cursor::new(
            open_record_envelope(bytes, RecordKind::Grant, 3, 1, ROW_MAX_BYTES)?.body(),
        );
        require(
            cursor.take(scope.len())? == scope
                && cursor.u8()? == 0
                && cursor.u64()? == 1
                && cursor.u8()? == 3,
            GenesisError::Grant,
        )?;
        check_authority_key(&mut cursor, &publisher(), GenesisError::Grant)?;
        require(
            cursor.take(4)? == [0; 4] && cursor.u64()? == 0,
            GenesisError::Grant,
        )?;
        Ok(cursor.finish()?)
    }
}

#[derive(PartialEq, Eq)]
struct Setting {
    code: u64,
    value: u64,
}

impl Setting {
    /// Encodes one initial setting in birth nonce scope with no predecessor.
    fn build(&self, scope: &[u8]) -> Vec<u8> {
        let mut body = scope.to_vec();
        push_u64s(&mut body, [self.code]);
        body.push(0);
        push_u64s(&mut body, [self.value]);
        encode(RecordKind::Setting, &body, ROW_MAX_BYTES)
    }

    /// Checks the expected initial setting at this ordinal.
    fn verify(bytes: &[u8], scope: &[u8], expected: &Self) -> Result<(), GenesisError> {
        let mut cursor = Cursor::new(
            open_record_envelope(bytes, RecordKind::Setting, 3, 1, ROW_MAX_BYTES)?.body(),
        );
        require(cursor.take(scope.len())? == scope, GenesisError::Setting)?;
        let code = cursor.u64()?;
        require(cursor.u8()? == 0, GenesisError::Setting)?;
        let actual = Self {
            code,
            value: cursor.u64()?,
        };
        require(&actual == expected, GenesisError::Setting)?;
        Ok(cursor.finish()?)
    }
}

/// Enumerates the exact defaults in code order, skipping reserved code 24.
fn initial_settings() -> impl Iterator<Item = Setting> {
    (1..=23)
        .chain([25])
        .zip(SETTINGS)
        .map(|(code, value)| Setting { code, value })
}

/// Builds the canonical compatibility profiles bytes for the ordinary test environment.
fn profiles() -> Vec<u8> {
    let mut body = vec![1, 1, 1];
    push_u64s(&mut body, [128, 512, 100, 24, 131_072, 1024, 2048, 958, 64]);
    body.extend_from_slice(&[15, 15, 1]);
    push_u64s(&mut body, [4, 0, 1, 131_072, 262_144, 2_097_152, 1]);
    push_u64s(&mut body, [65_536, 65_536, 1_048_576, 65_536, 8_388_608]);
    body
}

/// Returns the fixed RFC 8032 test 2 witness identity.
fn witness() -> AuthorityKey {
    let public = hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    AuthorityKey {
        principal: WITNESS,
        key_id: key_id(&public),
        public,
    }
}

/// Returns the fixed RFC 8032 test 3 publisher identity.
fn publisher() -> AuthorityKey {
    let public = hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    AuthorityKey {
        principal: PUBLISHER,
        key_id: key_id(&public),
        public,
    }
}

struct OrderedBlock<'a> {
    entries: Cursor<'a>,
    count: u64,
}

impl<'a> OrderedBlock<'a> {
    /// Stores a leaf of length-delimited rows or an inner block of counted refs.
    fn put(
        children: &mut Children,
        scope: &[u8],
        selector: u8,
        height: u8,
        total: u64,
        entries: &[Vec<u8>],
    ) -> GrainId {
        let mut body = scope.to_vec();
        body.extend_from_slice(&[selector, height]);
        push_u64s(&mut body, [total, to_u64(entries.len())]);
        for entry in entries {
            if height == 0 {
                push_blob(&mut body, entry);
            } else {
                body.extend_from_slice(entry);
            }
        }
        put_child(
            children,
            RecordKind::OrderedBlock,
            &body,
            block_cap(scope, height),
        )
    }

    /// Opens an expected block at its typed hash and checks scope and row count.
    fn open(
        children: &'a Children,
        hash: GrainId,
        scope: &[u8],
        selector: u8,
        height: u8,
        total: u64,
    ) -> Result<Self, GenesisError> {
        let body = open_child(
            children,
            hash,
            RecordKind::OrderedBlock,
            block_cap(scope, height),
        )?;
        let mut cursor = Cursor::new(body);
        require(
            cursor.take(scope.len())? == scope
                && cursor.u8()? == selector
                && cursor.u8()? == height
                && cursor.u64()? == total,
            GenesisError::Block,
        )?;
        let count = cursor.u64()?;
        require(
            (1..=to_u64(BLOCK_FANOUT)).contains(&count) && count <= to_u64(cursor.remaining() / 8),
            GenesisError::Block,
        )?;
        Ok(Self {
            entries: cursor,
            count,
        })
    }
}

/// Selects the cap for the fixture's neutral value leaves and nonce-scoped blocks.
fn block_cap(scope: &[u8], height: u8) -> usize {
    if scope == [2] {
        VALUE_LEAF_MAX_BYTES
    } else if height == 0 {
        BLOCK_LEAF_MAX_BYTES
    } else {
        BLOCK_INNER_MAX_BYTES
    }
}

/// Writes a fixture list with a single leaf or a root of ordered leaves.
fn push_list(
    out: &mut Vec<u8>,
    children: &mut Children,
    scope: &[u8],
    kind: RecordKind,
    rows: &[Vec<u8>],
) {
    let total = to_u64(rows.len());
    let root = if rows.len() <= BLOCK_FANOUT {
        OrderedBlock::put(children, scope, kind as u8, 0, total, rows)
    } else {
        let leaves: Vec<_> = rows
            .chunks(BLOCK_FANOUT)
            .map(|rows| {
                let count = to_u64(rows.len());
                let leaf = OrderedBlock::put(children, scope, kind as u8, 0, count, rows);
                let mut entry = count.to_be_bytes().to_vec();
                entry.extend_from_slice(&leaf.to_bytes());
                entry
            })
            .collect();
        OrderedBlock::put(children, scope, kind as u8, 1, total, &leaves)
    };
    push_root(out, total, root);
}

/// Checks canonical fixture list shape, child totals and each row in order.
fn verify_list(
    cursor: &mut Cursor<'_>,
    children: &Children,
    scope: &[u8],
    kind: RecordKind,
    total: usize,
    mut check_row: impl FnMut(usize, &[u8]) -> Result<(), GenesisError>,
) -> Result<(), GenesisError> {
    require(
        cursor.u64()? == to_u64(total) && cursor.u8()? == 1,
        GenesisError::Block,
    )?;
    let root_hash = take_ref(cursor)?;
    let mut next_row = 0_usize;
    let mut check_leaf = |hash, count| {
        let mut block = OrderedBlock::open(children, hash, scope, kind as u8, 0, count)?;
        require(block.count == count, GenesisError::Block)?;
        for _ in 0..count {
            check_row(next_row, take_blob(&mut block.entries, ROW_MAX_BYTES)?)?;
            next_row = next_row.checked_add(1).ok_or(GenesisError::Length)?;
        }
        Ok::<_, GenesisError>(block.entries.finish()?)
    };
    if total <= BLOCK_FANOUT {
        return check_leaf(root_hash, to_u64(total));
    }
    let mut root = OrderedBlock::open(children, root_hash, scope, kind as u8, 1, to_u64(total))?;
    require(
        root.count == to_u64(total.div_ceil(BLOCK_FANOUT)),
        GenesisError::Block,
    )?;
    let mut remaining = to_u64(total);
    for _ in 0..root.count {
        let count = root.entries.u64()?;
        require(
            count == remaining.min(to_u64(BLOCK_FANOUT)),
            GenesisError::Block,
        )?;
        remaining = remaining.checked_sub(count).ok_or(GenesisError::Length)?;
        check_leaf(take_ref(&mut root.entries)?, count)?;
    }
    require(remaining == 0, GenesisError::Block)?;
    Ok(root.entries.finish()?)
}

/// Writes a one-chunk opaque value used by the fixture route.
fn push_value(out: &mut Vec<u8>, children: &mut Children, raw: &[u8]) -> Result<(), GenesisError> {
    require(!raw.is_empty(), GenesisError::Route)?;
    let root = OrderedBlock::put(children, &[2], 0xfd, 0, 1, &[raw.to_vec()]);
    push_root(out, to_u64(raw.len()), root);
    Ok(())
}

/// Resolves the one-chunk route value and compares its bytes with the trusted route.
fn verify_value(
    cursor: &mut Cursor<'_>,
    children: &Children,
    expected: &[u8],
) -> Result<(), GenesisError> {
    require(
        !expected.is_empty() && cursor.u64()? == to_u64(expected.len()) && cursor.u8()? == 1,
        GenesisError::Route,
    )?;
    let mut block = OrderedBlock::open(children, take_ref(cursor)?, &[2], 0xfd, 0, 1)?;
    require(
        block.count == 1 && take_blob(&mut block.entries, 4096)? == expected,
        GenesisError::Route,
    )?;
    Ok(block.entries.finish()?)
}

/// Writes the supplied total and present root of a list or value.
fn push_root(out: &mut Vec<u8>, total: u64, root: GrainId) {
    push_u64s(out, [total]);
    out.push(1);
    out.extend_from_slice(&root.to_bytes());
}

/// Checks the slot against the verified birth, passing through decoder errors intact.
fn verify_birth_slot(
    bytes: &[u8],
    birth: &[u8],
    birth_hash: GrainId,
    incarnation: [u8; 16],
) -> Result<(), GenesisError> {
    let slot = ControlSlot::decode(bytes)?;
    require(slot.item().len() <= BIRTH_MAX_BYTES, GenesisError::Length)?;
    slot.verify_birth(birth, birth_hash, incarnation)
        .map_err(|_| GenesisError::Slot)
}

struct ControlCover<'a> {
    birth: &'a [u8],
    incarnation: &'a [u8],
    has_predecessor: bool,
    slot: &'a [u8],
    coordinates: [u64; 6],
    count: u64,
    slots: Cursor<'a>,
}

impl<'a> ControlCover<'a> {
    /// Builds cover zero's body from its exact slot and birth.
    fn build(slot: &[u8], birth_hash: GrainId, incarnation: [u8; 16]) -> Vec<u8> {
        let mut body = birth_hash.to_bytes().to_vec();
        body.extend_from_slice(&incarnation);
        push_u64s(&mut body, [0]);
        body.push(0); // No predecessor.
        push_u64s(&mut body, [0]);
        body.extend_from_slice(&hash_record(slot, SLOT_MAX_BYTES).unwrap().to_bytes());
        push_u64s(&mut body, [0, 0, 1, 1, 1]);
        push_blob(&mut body, slot);
        body
    }

    /// Delimits the bounded cover envelope for reading or signature verification.
    fn open_envelope(bytes: &'a [u8]) -> Result<RecordEnvelope<'a>, GenesisError> {
        Ok(open_record_envelope(
            bytes,
            RecordKind::Cover,
            3,
            1,
            COVER_MAX_BYTES,
        )?)
    }

    /// Parses cover coordinates and locates the slot blobs without checking signatures.
    fn open(envelope: RecordEnvelope<'a>) -> Result<Self, GenesisError> {
        let mut slots = Cursor::new(envelope.body());
        let birth = slots.take(GRAIN_ID_BINARY_LEN)?;
        let incarnation = slots.take(16)?;
        let number = slots.u64()?;
        let has_predecessor = match slots.u8()? {
            0 => false,
            1 => {
                // Delimit the predecessor even if its digest is invalid.
                slots.take(GRAIN_ID_BINARY_LEN)?;
                true
            }
            _ => return Err(GenesisError::Cover),
        };
        let last = slots.u64()?;
        let slot = slots.take(GRAIN_ID_BINARY_LEN)?;
        let coordinates = [
            number,
            last,
            slots.u64()?,
            slots.u64()?,
            slots.u64()?,
            slots.u64()?,
        ];
        let count = slots.u64()?;
        Ok(Self {
            birth,
            incarnation,
            has_predecessor,
            slot,
            coordinates,
            count,
            slots,
        })
    }
}

/// Collects intact framed slots and reports the first reason the cover cannot count.
///
/// Extraction follows blob lengths to the end of the body or a bad length.
/// A mismatched count, bad slot frame or exceeded byte limit prevents counting.
fn cover_slots(mut cursor: Cursor<'_>, count: u64) -> (Vec<&[u8]>, Result<(), GenesisError>) {
    let mut slots = Vec::new();
    let mut first_error = None;
    let mut total = 0_usize;
    let mut blobs_found = 0_u64;
    while cursor.remaining() != 0 {
        let Ok(slot) = take_blob(&mut cursor, SLOT_MAX_BYTES) else {
            first_error.get_or_insert(GenesisError::SlotLength);
            break;
        };
        blobs_found = blobs_found.saturating_add(1);
        total = total.saturating_add(slot.len());
        if total > COVER_SLOT_BYTES {
            first_error.get_or_insert(GenesisError::SlotBytes);
        }
        match open_record_envelope(slot, RecordKind::Slot, 3, 1, SLOT_MAX_BYTES) {
            Ok(_) => slots.push(slot),
            Err(error) => {
                first_error.get_or_insert(error.into());
            }
        }
    }
    if blobs_found != count {
        first_error.get_or_insert(GenesisError::SlotLength);
    }
    (slots, first_error.map_or(Ok(()), Err))
}

/// Encodes a record body with its envelope, ready for a kind-selected trailer.
fn encode(kind: RecordKind, body: &[u8], cap: usize) -> Vec<u8> {
    let mut bytes = record_envelope(kind, 3, to_u64(body.len()), cap)
        .unwrap()
        .to_vec();
    bytes.extend_from_slice(body);
    bytes
}

/// Encodes a synthetic offline signed record over the prefix through all descriptors.
fn push_signed(kind: RecordKind, body: &[u8], signers: &[(PrincipalId, &SigningKey)]) -> Vec<u8> {
    push_signed_with_role(kind, body, signers, 1, None)
}

/// Encodes and signs a fixture with the supplied purpose and optional grant bytes.
fn push_signed_with_role(
    kind: RecordKind,
    body: &[u8],
    signers: &[(PrincipalId, &SigningKey)],
    purpose: u8,
    grant_id: Option<&[u8]>,
) -> Vec<u8> {
    let cap = if kind == RecordKind::Birth {
        BIRTH_MAX_BYTES
    } else {
        COVER_MAX_BYTES
    };
    let mut bytes = encode(kind, body, cap);
    push_u64s(&mut bytes, [to_u64(signers.len())]);
    let mut signers = signers.to_vec();
    signers.sort_by_key(|(principal, key)| (*principal, key.key_id()));
    for (principal, key) in &signers {
        bytes.push(purpose);
        bytes.extend_from_slice(principal.as_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&key.key_id());
        bytes.push(u8::from(grant_id.is_some()));
        bytes.extend_from_slice(grant_id.unwrap_or_default());
    }
    let signatures: Vec<_> = signers.iter().map(|(_, key)| key.sign(&bytes)).collect();
    bytes.extend_from_slice(signatures.as_flattened());
    assert!(bytes.len() <= cap);
    bytes
}

/// Encodes a child and indexes its exact bytes by digest.
fn put_child(children: &mut Children, kind: RecordKind, body: &[u8], cap: usize) -> GrainId {
    let bytes = encode(kind, body, cap);
    let hash = hash_record(&bytes, cap).unwrap();
    children.insert(hash, bytes);
    hash
}

/// Resolves an in-memory child and checks its expected kind and exact digest.
fn open_child(
    children: &Children,
    hash: GrainId,
    kind: RecordKind,
    cap: usize,
) -> Result<&[u8], GenesisError> {
    let bytes = children.get(&hash).ok_or(GenesisError::Block)?;
    let envelope = open_record_envelope(bytes, kind, 3, 1, cap)?;
    require(hash_record(bytes, cap)? == hash, GenesisError::Block)?;
    Ok(envelope.body())
}

/// Writes fixed-width, big-endian unsigned integers.
fn push_u64s(out: &mut Vec<u8>, values: impl IntoIterator<Item = u64>) {
    out.extend(values.into_iter().flat_map(u64::to_be_bytes));
}

/// Converts a fixture size or count to its wire width.
fn to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap()
}

/// Writes an exact length and its bytes.
fn push_blob(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u64s(out, [to_u64(bytes.len())]);
    out.extend_from_slice(bytes);
}

/// Borrows a length-delimited field under its applicable cap.
fn take_blob<'a>(cursor: &mut Cursor<'a>, cap: usize) -> Result<&'a [u8], GenesisError> {
    let len = usize::try_from(cursor.u64()?).map_err(|_| GenesisError::Length)?;
    require(len <= cap, GenesisError::Length)?;
    Ok(cursor.take(len)?)
}

/// Takes the tagged digest for a reference whose kind is fixed by its field.
fn take_ref(cursor: &mut Cursor<'_>) -> Result<GrainId, GenesisError> {
    GrainId::from_bytes(cursor.take(GRAIN_ID_BINARY_LEN)?).map_err(|_| GenesisError::Block)
}

/// Takes an opaque nonzero ID, using the field's error for zero.
fn take_id(cursor: &mut Cursor<'_>, error: GenesisError) -> Result<[u8; 16], GenesisError> {
    let id = cursor
        .take(16)?
        .try_into()
        .map_err(|_| GenesisError::Length)?;
    require(id != [0; 16], error)?;
    Ok(id)
}

/// Encodes mode 01 followed by the exact birth nonce.
fn nonce_scope(nonce: [u8; 16]) -> [u8; 17] {
    let mut scope = [1; 17];
    scope[1..].copy_from_slice(&nonce);
    scope
}

/// Refuses a failed fixture check with its field-specific error.
fn require(condition: bool, error: GenesisError) -> Result<(), GenesisError> {
    if condition { Ok(()) } else { Err(error) }
}
