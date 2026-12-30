// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::crypto::control_cover::{BirthCoverVerifyError, verify_birth_cover};

/// Checks covers against the independently pinned genesis fixture.
fn verify(
    covers: &[&[u8]],
    slots: [&[u8]; 2],
) -> Result<granary_core::encoding::control_cover::ControlPosition, BirthCoverVerifyError> {
    let (pins, _) = fixture_pins();
    verify_birth_cover(
        covers,
        slots,
        GOLDEN_BIRTH,
        pins.birth,
        pins.incarnation,
        &pins.offline,
    )
}

#[test]
fn cover_zero_proves_exact_position() {
    let position = verify(&[GOLDEN_COVER; 3], [GOLDEN_SLOT; 2]).unwrap();
    let mut expected = vec![0x24; 16];
    push_u64s(&mut expected, [0]);
    expected.extend_from_slice(&GrainId::of(GOLDEN_COVER).to_bytes());
    push_u64s(&mut expected, [0]);
    expected.extend_from_slice(&GrainId::of(GOLDEN_SLOT).to_bytes());
    push_u64s(&mut expected, [0, 0, 1, 1]);
    assert_eq!(expected.len(), 130);
    assert_eq!(position.to_bytes().as_slice(), expected);
}

#[test]
fn cover_zero_needs_all_matching_copies() {
    for covers in [&[GOLDEN_COVER; 2][..], &[GOLDEN_COVER; 4]] {
        assert_eq!(
            verify(covers, [GOLDEN_SLOT; 2]),
            Err(BirthCoverVerifyError::Copies),
            "{} covers",
            covers.len()
        );
    }
    let mut changed_cover = GOLDEN_COVER.to_vec();
    *changed_cover.last_mut().unwrap() ^= 1;
    for index in [1, 2] {
        let mut covers = [GOLDEN_COVER; 3];
        covers[index] = &changed_cover;
        assert_eq!(
            verify(&covers, [GOLDEN_SLOT; 2]),
            Err(BirthCoverVerifyError::Copies),
            "cover {index}"
        );
    }
    let mut changed_slot = GOLDEN_SLOT.to_vec();
    *changed_slot.last_mut().unwrap() ^= 1;
    for other in [&GOLDEN_SLOT[..1331], &changed_slot] {
        assert_eq!(
            verify(&[GOLDEN_COVER; 3], [GOLDEN_SLOT, other]),
            Err(BirthCoverVerifyError::Copies)
        );
    }
}

/// Checks each copy's cap before comparing copies or checking the signature.
#[test]
fn cover_zero_checks_copy_caps_before_comparing_bytes() {
    let mut bad_signature = GOLDEN_COVER.to_vec();
    *bad_signature.last_mut().unwrap() ^= 1;
    let large_cover = vec![0; 1_130_497];
    let large_slot = vec![0; 65_537];
    let too_large = Err(BirthCoverVerifyError::Record(RecordDecodeError::TooLarge));
    for index in 0..3 {
        let mut covers = [bad_signature.as_slice(); 3];
        covers[index] = &large_cover;
        assert_eq!(
            verify(&covers, [GOLDEN_SLOT; 2]),
            too_large,
            "cover {index}"
        );
        assert_eq!(
            verify(&covers, [GOLDEN_SLOT, &GOLDEN_SLOT[..1331]]),
            too_large,
            "cover {index} with different slot copies"
        );
    }
    for index in 0..2 {
        let mut slots = [GOLDEN_SLOT; 2];
        slots[index] = &large_slot;
        assert_eq!(
            verify(&[bad_signature.as_slice(); 3], slots),
            too_large,
            "slot {index}"
        );
        assert_eq!(
            verify(&[GOLDEN_COVER, &bad_signature, GOLDEN_COVER], slots),
            too_large,
            "slot {index} with different cover copies"
        );
    }
}

/// Copies exactly on either cap reach the equality check.
#[test]
fn cover_zero_copy_caps_are_inclusive() {
    let cover = vec![0; 1_130_496];
    let slot = vec![0; 65_536];
    assert_eq!(
        verify(&[GOLDEN_COVER, &cover, GOLDEN_COVER], [GOLDEN_SLOT; 2]),
        Err(BirthCoverVerifyError::Copies)
    );
    assert_eq!(
        verify(&[GOLDEN_COVER; 3], [GOLDEN_SLOT, &slot]),
        Err(BirthCoverVerifyError::Copies)
    );
}

/// Exposes the original typed decode and signature errors to callers.
#[test]
fn cover_verification_error_exposes_its_cause() {
    use std::error::Error as _;

    let record = BirthCoverVerifyError::Record(RecordDecodeError::TooLarge);
    let signer = BirthCoverVerifyError::Signer(RecordVerifyError::Signature);
    assert_eq!(
        record.source().and_then(|error| error.downcast_ref()),
        Some(&RecordDecodeError::TooLarge)
    );
    assert_eq!(
        signer.source().and_then(|error| error.downcast_ref()),
        Some(&RecordVerifyError::Signature)
    );
}

/// Refuses signed framing errors even when the supplied slot is extracted intact.
#[test]
fn cover_zero_requires_countable_slot_framing() {
    let (_, key) = fixture_pins();
    let golden = ControlCover::open_envelope(GOLDEN_COVER).unwrap().body();
    let mut damaged_slot = GOLDEN_SLOT.to_vec();
    damaged_slot[0] ^= 1;
    let mut stray_byte = golden.to_vec();
    stray_byte.push(0);
    let mut wrong_count = golden.to_vec();
    wrong_count[131..139].copy_from_slice(&2_u64.to_be_bytes());
    let mut damaged_extra = wrong_count.clone();
    push_blob(&mut damaged_extra, &damaged_slot);
    for (body, error) in [
        (stray_byte, DecodeError::Truncated),
        (
            wrong_count,
            DecodeError::Invalid {
                what: "cover slot count",
            },
        ),
        (damaged_extra, DecodeError::BadMagic),
    ] {
        let cover = push_signed(RecordKind::Cover, &body, &[(OFFLINE, &key)]);
        assert_eq!(
            verify(&[cover.as_slice(); 3], [GOLDEN_SLOT; 2]),
            Err(BirthCoverVerifyError::Record(error.into()))
        );
    }
}

/// Requires exactly one embedded slot, identical to the individually supplied copies.
#[test]
fn cover_zero_checks_embedded_slot_copies() {
    let (_, key) = fixture_pins();
    let golden = ControlCover::open_envelope(GOLDEN_COVER).unwrap().body();
    let mut different_slot = GOLDEN_SLOT.to_vec();
    different_slot[19] ^= 1;
    for (case, slots) in [
        ("empty", &[][..]),
        ("extra", &[GOLDEN_SLOT, GOLDEN_SLOT][..]),
        ("different", &[different_slot.as_slice()][..]),
    ] {
        let mut body = golden[..131].to_vec();
        push_u64s(&mut body, [slots.len() as u64]);
        for slot in slots {
            push_blob(&mut body, slot);
        }
        let cover = push_signed(RecordKind::Cover, &body, &[(OFFLINE, &key)]);
        assert_eq!(
            verify(&[cover.as_slice(); 3], [GOLDEN_SLOT; 2]),
            Err(BirthCoverVerifyError::Copies),
            "{case}"
        );
    }
}

#[test]
fn cover_zero_refuses_signed_wrong_coordinates() {
    let (_, key) = fixture_pins();
    let body = ControlCover::open_envelope(GOLDEN_COVER).unwrap().body();
    let offsets = [56, 65, 106, 114, 122, 130];
    let results = offsets.map(|offset| {
        let mut changed = body.to_vec();
        changed[offset] ^= 1;
        let cover = push_signed(RecordKind::Cover, &changed, &[(OFFLINE, &key)]);
        (offset, verify(&[cover.as_slice(); 3], [GOLDEN_SLOT; 2]))
    });
    assert_eq!(
        results,
        offsets.map(|offset| (offset, Err(BirthCoverVerifyError::Position)))
    );
}

#[test]
fn birth_cover_refuses_signed_wrong_birth() {
    let (_, key) = fixture_pins();
    let mut changed = ControlCover::open_envelope(GOLDEN_COVER)
        .unwrap()
        .body()
        .to_vec();
    changed[1] ^= 1; // Digest byte of the cover's birth hash.
    let cover = push_signed(RecordKind::Cover, &changed, &[(OFFLINE, &key)]);
    assert_eq!(
        verify(&[cover.as_slice(); 3], [GOLDEN_SLOT; 2]),
        Err(BirthCoverVerifyError::Position)
    );
}

#[test]
fn birth_cover_refuses_signed_wrong_incarnation() {
    let (_, key) = fixture_pins();
    let mut changed = ControlCover::open_envelope(GOLDEN_COVER)
        .unwrap()
        .body()
        .to_vec();
    changed[48] ^= 1; // Different nonzero cover incarnation (0x24 -> 0x25).
    let cover = push_signed(RecordKind::Cover, &changed, &[(OFFLINE, &key)]);
    assert_eq!(
        verify(&[cover.as_slice(); 3], [GOLDEN_SLOT; 2]),
        Err(BirthCoverVerifyError::Position)
    );
}

#[test]
fn cover_zero_requires_offline_signature() {
    let mut bad_signature = GOLDEN_COVER.to_vec();
    *bad_signature.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify(&[bad_signature.as_slice(); 3], [GOLDEN_SLOT; 2]),
        Err(BirthCoverVerifyError::Signer(RecordVerifyError::Signature))
    );
    let other = SigningKey::from_seed(&[0x41; 32]).unwrap();
    let body = ControlCover::open_envelope(GOLDEN_COVER).unwrap().body();
    let cover = push_signed(RecordKind::Cover, body, &[(OFFLINE, &other)]);
    assert_eq!(
        verify(&[cover.as_slice(); 3], [GOLDEN_SLOT; 2]),
        Err(BirthCoverVerifyError::Signer(
            RecordVerifyError::IneligibleKey
        ))
    );
}

#[test]
fn cover_zero_checks_hash_before_decoding_slot() {
    let (_, key) = fixture_pins();
    let mut bad_slot = GOLDEN_SLOT.to_vec();
    bad_slot[19] = 0xff; // Invalid birth hash algorithm inside a complete slot envelope.
    let mut body = ControlCover::open_envelope(GOLDEN_COVER)
        .unwrap()
        .body()
        .to_vec();
    body[147..].copy_from_slice(&bad_slot);
    let cover = push_signed(RecordKind::Cover, &body, &[(OFFLINE, &key)]);
    assert_eq!(
        verify(&[cover.as_slice(); 3], [&bad_slot; 2]),
        Err(BirthCoverVerifyError::SlotHash)
    );
}

#[test]
fn cover_zero_refuses_foreign_and_nonzero_slots() {
    let (mut pins, key) = fixture_pins();
    pins.incarnation[0] ^= 1;
    let foreign = ControlSlot::from_birth(GOLDEN_BIRTH, pins.incarnation)
        .unwrap()
        .encode()
        .unwrap();
    let (pins, _) = fixture_pins();
    let later = ControlSlot::new(
        pins.birth,
        pins.incarnation,
        1,
        SlotPredecessor::new(0, GrainId::of(GOLDEN_SLOT), [0; 2]).unwrap(),
        pins.incarnation,
        GOLDEN_BIRTH,
    )
    .unwrap()
    .encode()
    .unwrap();
    let results = [&foreign, &later].map(|slot| {
        let body = ControlCover::build(slot, pins.birth, pins.incarnation);
        let cover = push_signed(RecordKind::Cover, &body, &[(OFFLINE, &key)]);
        verify(&[cover.as_slice(); 3], [slot; 2])
    });
    assert_eq!(
        results,
        [
            Err(BirthCoverVerifyError::Slot),
            Err(BirthCoverVerifyError::Slot)
        ]
    );
    assert_eq!(
        results[1].as_ref().unwrap_err().to_string(),
        "cover slot must be slot zero for the checked birth and incarnation"
    );
}
