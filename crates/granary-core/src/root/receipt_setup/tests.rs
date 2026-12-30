// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

const GOLDEN: &[u8] =
    include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/lab-receipt-setup");
const PLACE: [u8; 16] = [0x26; 16];
const INCARNATION: [u8; 16] = [0x27; 16];
const ROUND: [u8; 16] = [0x25; 16];
const PLACE_BYTES: usize = 171;
const OTHER_ROUND: [u8; 16] = [0x39; 16];
const GRANT: &[u8] = b"\0\0\0\0\0\0\0\0\x01";

/// Wire tag, mode, designation, place count and encoded byte length.
type ModeCase = (u8, ReceiptMode, Option<[u8; 16]>, u8, usize);

const MODES: [ModeCase; 4] = [
    (1, ReceiptMode::OneOfOne, Some(PLACE), 1, 197),
    (2, ReceiptMode::DesignatedOneOfTwo, Some(PLACE), 2, 368),
    (3, ReceiptMode::BothOfTwo, None, 2, 352),
    (4, ReceiptMode::TwoOfThree, None, 3, 523),
];

/// Writes the fixture form from the pinned ordinary place and independent variants.
fn setup_bytes(mode: u8, designated: Option<[u8; 16]>, count: u8) -> Vec<u8> {
    let mut bytes = vec![mode, u8::from(designated.is_some())];
    bytes.extend(designated.into_iter().flatten());
    bytes.extend_from_slice(&u64::from(count).to_be_bytes());
    for i in 0..count {
        let mut place = GOLDEN[26..].to_vec();
        if i != 0 {
            for offset in [0, 16, 32, 48, 65, 97, 170] {
                place[offset] += i;
            }
        }
        bytes.extend(place);
    }
    bytes
}

#[test]
fn all_modes_use_the_exact_framing() {
    for (tag, mode, designated, count, size) in MODES {
        let wire = setup_bytes(tag, designated, count);
        assert_eq!(wire.len(), size);
        let setup = ReceiptSetup::decode(&wire).unwrap();
        assert_eq!(setup.mode(), mode);
        assert_eq!(setup.designated(), designated);
        assert_eq!(setup.places().len(), usize::from(count));
        assert_eq!(setup.encode(), wire);
        assert_eq!(
            ReceiptSetup::new(mode, designated, setup.places().to_vec()).unwrap(),
            setup
        );
        for end in 0..size {
            assert!(
                ReceiptSetup::decode(&wire[..end]).is_err(),
                "mode {tag}, cut {end}"
            );
        }
        let enclosing = [wire.as_slice(), &ROUND].concat();
        assert!(ReceiptSetup::decode(&enclosing).is_err());
        let mut cursor = Cursor::new(&enclosing);
        assert_eq!(ReceiptSetup::take(&mut cursor).unwrap(), setup);
        assert_eq!(cursor.array::<16>().unwrap(), ROUND);
        cursor.finish().unwrap();
    }
    assert_eq!(setup_bytes(1, Some(PLACE), 1), GOLDEN);
}

#[test]
fn malformed_mode_count_and_presence_are_refused() {
    for mode in (0..=u8::MAX).filter(|mode| !(1..=4).contains(mode)) {
        for (_, _, designation, count, _) in MODES {
            assert_eq!(
                ReceiptSetup::decode(&setup_bytes(mode, designation, count)),
                Err(DecodeError::Invalid {
                    what: "receipt mode",
                }
                .into()),
                "mode {mode}, count {count}",
            );
        }
    }
    for (mode, designation, count) in [
        (1, None, 1),
        (2, None, 2),
        (3, Some(PLACE), 2),
        (4, Some(PLACE), 3),
        (1, Some(OTHER_ROUND), 1),
        (2, Some(OTHER_ROUND), 2),
        (2, Some([0; 16]), 2),
    ] {
        assert!(ReceiptSetup::decode(&setup_bytes(mode, designation, count)).is_err());
    }
    for (mode, _, designation, count, _) in MODES {
        let mut wire = setup_bytes(mode, designation, count);
        let count_offset = if designation.is_some() { 18 } else { 2 };
        let wrong = (0..=4).filter(|&wrong| wrong != u64::from(count));
        for wrong in wrong.chain([u64::MAX]) {
            wire[count_offset..count_offset + 8].copy_from_slice(&wrong.to_be_bytes());
            assert_eq!(
                ReceiptSetup::decode(&wire),
                Err(DecodeError::Invalid {
                    what: "receipt place count",
                }
                .into()),
                "mode {mode}, count {wrong}",
            );
        }
        wire = setup_bytes(mode, designation, count);
        for tag in 2..=u8::MAX {
            wire[1] = tag;
            assert!(ReceiptSetup::decode(&wire).is_err(), "presence {tag}");
        }
    }
}

/// Checks the constructor count separately from the wire count.
#[test]
fn constructor_requires_the_mode_place_count() {
    let mut extra = ReceiptSetup::decode(GOLDEN).unwrap().places()[0];
    extra.place = [0x88; 16];
    extra.rollback_domain = [0x88; 16];
    extra.witness.key_id = [0x88; 32];
    extra.witness.public = [0x88; 32];
    for (tag, mode, designated, count, _) in MODES {
        let setup = ReceiptSetup::decode(&setup_bytes(tag, designated, count)).unwrap();
        let mut fewer = setup.places().to_vec();
        fewer.pop().unwrap();
        let mut more = setup.places().to_vec();
        more.push(extra);
        for places in [fewer, more] {
            let actual = places.len();
            assert_eq!(
                ReceiptSetup::new(mode, designated, places),
                Err(DecodeError::Invalid {
                    what: "receipt place count",
                }),
                "{mode:?} with {actual} places",
            );
        }
    }
}

/// Repeats each independence field, and the whole witness key, for every pair of places.
#[test]
fn every_place_pair_requires_independent_witnesses_and_rollback_domains() {
    for (tag, mode, designated, count, _) in MODES.into_iter().skip(1) {
        let wire = setup_bytes(tag, designated, count);
        let start = if designated.is_some() { 26 } else { 10 };
        for first in 0..usize::from(count) {
            for second in first + 1..usize::from(count) {
                for (offset, width, what) in [
                    (32, 16, "repeated receipt rollback domain"),
                    (65, 32, "repeated receipt witness key"),
                    (97, 32, "repeated receipt witness key"),
                    (65, 64, "repeated receipt witness key"),
                ] {
                    let mut duplicate = wire.clone();
                    let source = start + first * PLACE_BYTES + offset;
                    let target = start + second * PLACE_BYTES + offset;
                    duplicate.copy_within(source..source + width, target);
                    assert_eq!(
                        ReceiptSetup::decode(&duplicate),
                        Err(DecodeError::Invalid { what }.into()),
                        "{mode:?}, places {} and {}, field {offset}",
                        first + 1,
                        second + 1,
                    );
                }
            }
        }
    }
}

/// Checks place order, distinct place IDs, nonzero coordinates and the witness algorithm.
#[test]
fn place_order_and_independence_are_checked() {
    let wire = setup_bytes(4, None, 3);
    let error = |what| Err(DecodeError::Invalid { what }.into());
    for place in 0..2 {
        let start = 10 + place * PLACE_BYTES;
        let mut duplicate = wire.clone();
        duplicate.copy_within(start..start + 16, start + PLACE_BYTES);
        assert_eq!(
            ReceiptSetup::decode(&duplicate),
            error("receipt place order")
        );
        let mut unsorted = wire.clone();
        unsorted[start..start + 16].fill(0x89);
        assert_eq!(
            ReceiptSetup::decode(&unsorted),
            error("receipt place order")
        );
    }
    for place in 0..3 {
        for offset in [0, 16, 32] {
            let start = 10 + place * PLACE_BYTES + offset;
            let mut zero = wire.clone();
            zero[start..start + 16].fill(0);
            assert_eq!(
                ReceiptSetup::decode(&zero),
                error("receipt place coordinates")
            );
        }
    }
    for tag in (0..=u8::MAX).filter(|&tag| tag != 1) {
        let mut malformed = wire.clone();
        malformed[74] = tag;
        assert!(ReceiptSetup::decode(&malformed).is_err());
    }
}

/// Checks that both entry points refuse the empty Value for the route of each place.
#[test]
fn empty_route_is_refused() {
    let error = DecodeError::Invalid {
        what: "empty receipt route value",
    };
    for (tag, mode, designated, count, _) in MODES {
        let wire = setup_bytes(tag, designated, count);
        let start = if designated.is_some() { 26 } else { 10 };
        for place in 0..usize::from(count) {
            let end = start + (place + 1) * PLACE_BYTES;
            let mut empty = wire.clone();
            empty.splice(end - 42..end, RecordValue::default().encode());
            assert_eq!(
                ReceiptSetup::decode(&empty),
                Err(error.clone().into()),
                "{mode:?}, place {}",
                place + 1,
            );
            let mut places = ReceiptSetup::decode(&wire).unwrap().places().to_vec();
            places[place].route = RecordValue::default();
            assert_eq!(
                ReceiptSetup::new(mode, designated, places),
                Err(error.clone()),
                "{mode:?}, place {}",
                place + 1,
            );
        }
    }
}

/// Changes the designation or one field of one place while keeping the setup valid.
#[test]
fn round_checks_the_entire_setup() {
    let error = DecodeError::Invalid {
        what: "receipt setup differs from pin",
    };
    for (tag, mode, designated, count, _) in MODES {
        let wire = setup_bytes(tag, designated, count);
        let setup = ReceiptSetup::decode(&wire).unwrap();
        let scope = ReceiptRound::new(&setup, ROUND).unwrap();
        let start = if designated.is_some() { 26 } else { 10 };
        for place in 0..usize::from(count) {
            // Byte 15 changes the place ID and keeps the order. Byte 136
            // changes only the declared length of the route.
            for offset in [15, 16, 32, 48, 65, 97, 136, 170] {
                if offset == 15 && designated == Some(setup.places()[place].place) {
                    continue;
                }
                let mut different = wire.clone();
                different[start + place * PLACE_BYTES + offset] ^= 0x80;
                let different = ReceiptSetup::decode(&different).unwrap();
                assert_eq!(
                    scope.check_setup(&different, ROUND),
                    Err(error.clone()),
                    "{mode:?}, place {}, field {offset}",
                    place + 1,
                );
            }
        }
        if designated.is_some() && count > 1 {
            let mut different = wire;
            different[2] = setup.places()[1].place[0];
            let different = ReceiptSetup::decode(&different).unwrap();
            assert_eq!(scope.check_setup(&different, ROUND), Err(error.clone()));
        }
    }
}

/// Refuses the other mode of two places although every place is the same.
#[test]
fn round_checks_the_mode_of_equal_places() {
    let designated = ReceiptSetup::decode(&setup_bytes(2, Some(PLACE), 2)).unwrap();
    let both = ReceiptSetup::decode(&setup_bytes(3, None, 2)).unwrap();
    assert_eq!(designated.places(), both.places());
    for (pinned, presented) in [(&designated, &both), (&both, &designated)] {
        assert_eq!(
            ReceiptRound::new(pinned, ROUND)
                .unwrap()
                .check_setup(presented, ROUND),
            Err(DecodeError::Invalid {
                what: "receipt setup differs from pin",
            }),
        );
    }
}

/// Checks round and setup pinning and rejects witness scope and descriptor mismatches.
#[test]
fn round_checks_exact_setup_and_witness_scope() {
    let setup = ReceiptSetup::decode(&setup_bytes(2, Some(PLACE), 2)).unwrap();
    let scope = ReceiptRound::new(&setup, ROUND).unwrap();
    assert!(ReceiptRound::new(&setup, [0; 16]).is_err());
    let decoded_again = ReceiptSetup::decode(&setup.encode()).unwrap();
    assert_eq!(scope.check_setup(&decoded_again, ROUND), Ok(()));
    assert!(scope.check_setup(&setup, OTHER_ROUND).is_err());
    let other_setup = ReceiptSetup::decode(GOLDEN).unwrap();
    assert!(scope.check_setup(&other_setup, ROUND).is_err());

    let signer = SignerDescriptor {
        purpose: 9,
        principal: crate::enrollment::PrincipalId::from_bytes([0x12; 16]),
        key_id: GOLDEN[91..123].try_into().unwrap(),
        grant_id: Some(GRANT),
    };
    // The matched key is an input to signature verification. No signature or save is consumed.
    let matched: &AuthorityKey = scope
        .check_witness(ROUND, PLACE, INCARNATION, signer)
        .unwrap();
    assert_eq!(matched.public, GOLDEN[123..155]);
    let unknown = "unknown receipt place";
    let differs = "receipt witness differs from pin";
    for (round, place, incarnation, signer, what) in [
        (
            OTHER_ROUND,
            PLACE,
            INCARNATION,
            signer,
            "receipt round differs from pin",
        ),
        (ROUND, [0; 16], INCARNATION, signer, unknown),
        (ROUND, [0x88; 16], INCARNATION, signer, unknown),
        (ROUND, PLACE, [0x88; 16], signer, differs),
        (
            ROUND,
            PLACE,
            INCARNATION,
            SignerDescriptor {
                purpose: 5,
                ..signer
            },
            differs,
        ),
        (
            ROUND,
            PLACE,
            INCARNATION,
            SignerDescriptor {
                key_id: &[0x88; 32],
                ..signer
            },
            differs,
        ),
        (
            ROUND,
            PLACE,
            INCARNATION,
            SignerDescriptor {
                principal: crate::enrollment::PrincipalId::from_bytes([0x88; 16]),
                ..signer
            },
            differs,
        ),
    ] {
        assert_eq!(
            scope.check_witness(round, place, incarnation, signer),
            Err(DecodeError::Invalid { what }),
        );
    }
}

/// Checks every place's witness and refuses the descriptor, principal or
/// incarnation of one place at every other place.
#[test]
fn round_matches_the_witness_of_each_place() {
    for (tag, mode, designated, count, _) in MODES.into_iter().skip(1) {
        let setup = ReceiptSetup::decode(&setup_bytes(tag, designated, count)).unwrap();
        let scope = ReceiptRound::new(&setup, ROUND).unwrap();
        for witness_place in setup.places() {
            let signer = SignerDescriptor {
                purpose: 9,
                principal: witness_place.witness.principal,
                key_id: &witness_place.witness.key_id,
                grant_id: Some(GRANT),
            };
            for place in setup.places() {
                let expected = if place.place == witness_place.place {
                    Ok(&place.witness)
                } else {
                    Err(DecodeError::Invalid {
                        what: "receipt witness differs from pin",
                    })
                };
                assert_eq!(
                    scope.check_witness(ROUND, place.place, place.incarnation, signer),
                    expected,
                    "{mode:?}, witness of {:?} presented for {:?}",
                    witness_place.place,
                    place.place,
                );
                if expected.is_err() {
                    let own_principal = SignerDescriptor {
                        principal: place.witness.principal,
                        ..signer
                    };
                    assert_eq!(
                        scope.check_witness(ROUND, place.place, place.incarnation, own_principal),
                        expected,
                        "{mode:?}, key ID of another place",
                    );
                    let own = SignerDescriptor {
                        key_id: &place.witness.key_id,
                        ..signer
                    };
                    assert_eq!(
                        scope.check_witness(ROUND, place.place, place.incarnation, own),
                        expected,
                        "{mode:?}, principal of another place",
                    );
                    let own = SignerDescriptor {
                        principal: place.witness.principal,
                        ..own
                    };
                    assert_eq!(
                        scope.check_witness(ROUND, place.place, witness_place.incarnation, own),
                        expected,
                        "{mode:?}, incarnation of another place",
                    );
                }
            }
        }
    }
}

/// Refuses both a missing and an empty grant on an otherwise matching descriptor.
#[test]
fn witness_requires_a_nonempty_grant() {
    let setup = ReceiptSetup::decode(GOLDEN).unwrap();
    let scope = ReceiptRound::new(&setup, ROUND).unwrap();
    let key = &setup.places()[0].witness;
    let results = [None, Some([].as_slice())].map(|grant_id| {
        scope.check_witness(
            ROUND,
            PLACE,
            INCARNATION,
            SignerDescriptor {
                purpose: 9,
                principal: key.principal,
                key_id: &key.key_id,
                grant_id,
            },
        )
    });
    let error = Err(DecodeError::Invalid {
        what: "receipt witness differs from pin",
    });
    assert_eq!(results, [error.clone(), error]);
}
