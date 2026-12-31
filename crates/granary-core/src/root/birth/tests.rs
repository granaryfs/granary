// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::encoding::parse_hex;
use crate::encoding::record::{AuthorityKey, FeatureId};
use crate::enrollment::PrincipalId;
use crate::lists::RecordValue;
use crate::root::{ReceiptMode, ReceiptPlace, RootLocator, RootProtocol};

/// Ordinary signed birth fixture prefixed by its record probe selector.
pub(in crate::root) const ORDINARY: &[u8] =
    include_bytes!("../../../fuzz/corpus/record_decode/genesis-birth");
const WORKING: &[u8] = include_bytes!("../../../fuzz/corpus/record_decode/working-birth");
const READ: RecordOperation = RecordOperation::Read;

const ORDINARY_BODY_END: usize = 1108;
const WORKING_BODY_END: usize = 1291;

#[test]
fn ordinary_birth_encodes_from_fields() {
    let value = |bytes: &[u8]| {
        RecordValue::build(bytes, |_, _| Ok::<_, std::convert::Infallible>(())).unwrap()
    };
    let nonce = [0x21; 16];
    let scope = RecordScope::BirthNonce(nonce);
    let grants = parse_hex::<42>(
        "00000000000000010101d453ad15a7011315af3583dab686d7b05e74b6fc703a5c128539936e21e02bd9",
    )
    .unwrap();
    let settings = parse_hex::<42>(
        "0000000000000018010162262a6a30d71d7c6724d4eacf76495875d3960872e1350889d5e87c2b526713",
    )
    .unwrap();
    let birth = Birth {
        label: VolumeName::from_bytes(b"lab").unwrap(),
        nonce,
        instance: [0x22; 16],
        line: Line::new(0, [0x23; 16]).unwrap(),
        incarnation: [0x24; 16],
        route: ControlRoute::new(
            RootLocator::new(RootProtocol::ProtectedLocal, value(b"labfs"), value(b"lab")).unwrap(),
            [
                b"list/a".as_slice(),
                b"list/b",
                b"cover",
                b"close",
                b"successor",
                b"repair",
            ]
            .map(value),
        )
        .unwrap(),
        rules: "blake3:1d27aad0861fa0ea25e9ca9ef9faa7bb7132e7de56556ebf662eeb6c987f1ee3"
            .parse()
            .unwrap(),
        offline: AuthoritySet::new(
            1,
            vec![AuthorityKey {
                principal: PrincipalId::from_bytes([0x11; 16]),
                key_id: parse_hex(
                    "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9",
                )
                .unwrap(),
                public: parse_hex(
                    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                )
                .unwrap(),
            }],
        )
        .unwrap(),
        recovery: RecoveryChoice::Shared,
        approval_threshold: NonZeroU64::new(100).unwrap(),
        co_approver: CoApproverChoice::RefuseBroadOrders,
        grants: ScopedList::decode(&grants, scope, ScopedRowKind::Grant).unwrap(),
        number_ranges: vec![(1, 1024)],
        receipt_setup: ReceiptSetup::new(
            ReceiptMode::OneOfOne,
            Some([0x26; 16]),
            vec![ReceiptPlace {
                place: [0x26; 16],
                incarnation: [0x27; 16],
                rollback_domain: [0x28; 16],
                witness: AuthorityKey {
                    principal: PrincipalId::from_bytes([0x12; 16]),
                    key_id: parse_hex(
                        "39f713d0a644253f04529421b9f51b9b08979d08295959c4f3990ee617f5139f",
                    )
                    .unwrap(),
                    public: parse_hex(
                        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                    )
                    .unwrap(),
                },
                route: value(b"receipt"),
            }],
        )
        .unwrap(),
        receipt_round: [0x25; 16],
        copy_ids: &[],
        settings: ScopedList::decode(&settings, scope, ScopedRowKind::Setting).unwrap(),
        profiles: BirthProfiles::Compatibility,
        extensions: Extensions::empty(),
    };
    assert_eq!(birth.encode(READ).unwrap(), ORDINARY[1..=ORDINARY_BODY_END]);
}

/// Frames literal body and trailer test inputs with an independent header.
fn frame(body: &[u8], trailer: &[u8]) -> Vec<u8> {
    let mut bytes = ORDINARY[1..20].to_vec();
    bytes[11..19].copy_from_slice(&(body.len() as u64).to_be_bytes());
    bytes.extend_from_slice(body);
    bytes.extend_from_slice(trailer);
    bytes
}

/// Builds the working fixture independently from ordinary fields and literal replacements.
fn working_fixture(feature_ids: &[u64]) -> Vec<u8> {
    let ordinary = &ORDINARY[1..];
    let mut body = ordinary[19..571].to_vec();
    body.push(1); // Separate recovery.
    body.extend_from_slice(&1_u64.to_be_bytes());
    body.extend_from_slice(&1_u64.to_be_bytes());
    body.extend_from_slice(&[0x14; 16]);
    body.push(1);
    body.extend_from_slice(&[0x29; 32]); // Declared key ID.
    body.extend_from_slice(&[0x30; 32]); // Declared key bytes.
    body.extend_from_slice(&100_u64.to_be_bytes());
    body.push(1);
    body.extend_from_slice(&1_u64.to_be_bytes());
    body.extend_from_slice(&ordinary[581..623]);
    for value in [3_u64, 1, 10, 12, 20, u64::MAX, u64::MAX] {
        body.extend_from_slice(&value.to_be_bytes());
    }
    body.extend_from_slice(&ordinary[647..860]);
    body.extend_from_slice(&2_u64.to_be_bytes());
    body.extend_from_slice(&[0x31; 16]);
    body.extend_from_slice(&[0x32; 16]);
    body.extend_from_slice(&ordinary[868..910]);
    body.extend_from_slice(&[1, 1, 1]);
    for value in [120_u64, 480, 92, 24, 131_072, 1_024, 2_048, 958, 64] {
        body.extend_from_slice(&value.to_be_bytes());
    }
    body.extend_from_slice(&[15, 15, 1]);
    for value in [
        4_u64, 0, 1, 131_072, 262_144, 2_097_152, 1, 65_536, 65_536, 1_048_576, 65_536, 8_388_608,
    ] {
        body.extend_from_slice(&value.to_be_bytes());
    }
    body.extend_from_slice(&(feature_ids.len() as u64).to_be_bytes());
    for feature in feature_ids {
        body.extend_from_slice(&feature.to_be_bytes());
    }
    body.extend_from_slice(&1_u64.to_be_bytes()); // Writer level.
    body.extend_from_slice(&1_u64.to_be_bytes()); // Extension count.
    body.extend_from_slice(b"\x96\x7f\x00\x00\x00\x00\x00\x00\x00\x00\x03ext");
    // The codec checks signature framing without verifying signatures.
    frame(&body, &ordinary[ORDINARY_BODY_END..])
}

/// Asserts the exact decoder refusal for independently framed bytes.
#[track_caller]
fn assert_decode_refused(
    body: &[u8],
    trailer: &[u8],
    op: RecordOperation,
    expected: RecordDecodeError,
) {
    let expected = Err(expected);
    assert_eq!(Birth::decode(&frame(body, trailer), op).map(drop), expected);
}

#[test]
fn both_profile_tuples_match_independent_bytes() {
    assert_eq!(&WORKING[1..], working_fixture(&[]));
    for (bytes, body_end, prefix_end, profile) in [
        (
            &ORDINARY[1..],
            ORDINARY_BODY_END,
            1167,
            BirthProfiles::Compatibility,
        ),
        (
            &WORKING[1..],
            WORKING_BODY_END,
            1350,
            BirthProfiles::Working,
        ),
    ] {
        let (birth, signed, hash) = Birth::decode(bytes, READ).unwrap();
        assert_eq!(birth.profiles, profile);
        assert_eq!(birth.label.as_str(), "lab");
        assert_eq!(birth.approval_threshold.get(), 100);
        assert_eq!(signed.signed_prefix(), &bytes[..prefix_end]);
        assert_eq!(signed.signatures().as_flattened(), &bytes[prefix_end..]);
        assert_eq!(hash, GrainId::of(bytes));
        assert_eq!(birth.encode(READ).unwrap(), bytes[..body_end]);
        for cut in 0..bytes.len() {
            let expected = if cut < body_end + 8 {
                DecodeError::Truncated.into()
            } else {
                RecordDecodeError::SignerCount
            };
            assert_eq!(
                Birth::decode(&bytes[..cut], READ).map(drop),
                Err(expected),
                "cut {cut}"
            );
        }
        for trailing in 0..=u8::MAX {
            let mut body = bytes[19..body_end].to_vec();
            body.push(trailing);
            let mut trailer = bytes[body_end..].to_vec();
            trailer.push(trailing);
            let expected = DecodeError::TrailingBytes { remaining: 1 }.into();
            assert_decode_refused(&body, &bytes[body_end..], READ, expected);
            assert_decode_refused(
                &bytes[19..body_end],
                &trailer,
                READ,
                DecodeError::TrailingBytes { remaining: 1 }.into(),
            );
        }
    }

    let (birth, _, _) = Birth::decode(&WORKING[1..], READ).unwrap();
    assert!(
        matches!(birth.recovery, RecoveryChoice::Separate(ref set) if set.keys()[0].key_id == [0x29; 32])
    );
    assert_eq!(birth.co_approver, CoApproverChoice::Grant(NonZeroU64::MIN));
    assert_eq!(
        birth.number_ranges,
        [(1, 10), (12, 20), (u64::MAX, u64::MAX)]
    );
    assert_eq!(birth.copy_ids, &[[0x31; 16], [0x32; 16]]);
    assert_eq!(birth.extensions.items[0].payload, b"ext");
}

#[test]
fn reserved_body_tags_and_reference_algorithms_refuse_exactly() {
    let ordinary = &ORDINARY[1..];
    let body = &ordinary[19..ORDINARY_BODY_END];
    let trailer = &ordinary[ORDINARY_BODY_END..];
    let working = &WORKING[1..];
    for (offset, valid, field) in [
        (102, 1..=3, "root locator protocol"),
        (439, 1..=1, "birth rules id"),
        (472, 0..=0, "birth empty folder"),
        (473, 0..=0, "birth initial policy"),
        (506, 1..=1, "authority key algorithm"),
        (571, 0..=1, "birth recovery choice"),
        (580, 0..=1, "birth co-approver choice"),
        (589, 0..=1, "ordered root presence"), // Grant list.
        (590, 1..=1, "ordered root id"),       // Grant list.
        (647, 1..=4, "receipt mode"),
        (648, 0..=1, "receipt designation presence"),
        (737, 1..=1, "authority key algorithm"), // Witness.
        (810, 0..=1, "ordered root presence"),   // Receipt route.
        (811, 1..=1, "ordered root id"),
        (876, 0..=1, "ordered root presence"), // Setting list.
        (877, 1..=1, "ordered root id"),
        (910, 1..=1, "birth profiles"),   // Hash algorithm.
        (911, 1..=1, "birth profiles"),   // Signature algorithm.
        (912, 1..=1, "birth profiles"),   // MAC algorithm.
        (985, 15..=15, "birth profiles"), // Folder height.
        (986, 15..=15, "birth profiles"), // File height.
        (987, 1..=1, "birth profiles"),   // Chunker algorithm.
    ]
    .into_iter()
    .chain(
        [111, 153, 195, 237, 279, 321, 363, 405]
            .into_iter()
            .flat_map(|offset| {
                [
                    (offset, 0..=1, "ordered root presence"),
                    (offset + 1, 1..=1, "ordered root id"),
                ]
            }),
    ) {
        for tag in (0..=u8::MAX).filter(|tag| !valid.contains(tag)) {
            let mut bad = body.to_vec();
            bad[offset - 19] = tag;
            assert_decode_refused(&bad, trailer, READ, invalid(field).into());
        }
    }
    // The corresponding algorithm byte within the optional recovery set.
    for tag in (0..=u8::MAX).filter(|&tag| tag != 1) {
        let mut bad = working[19..WORKING_BODY_END].to_vec();
        bad[604 - 19] = tag;
        assert_decode_refused(
            &bad,
            &working[WORKING_BODY_END..],
            READ,
            invalid("authority key algorithm").into(),
        );
    }
    for offset in [
        ORDINARY_BODY_END + 8,
        ORDINARY_BODY_END + 25,
        ORDINARY_BODY_END + 58,
    ] {
        for tag in (0..=u8::MAX).filter(|&tag| tag != ordinary[offset]) {
            let mut bad = trailer.to_vec();
            bad[offset - ORDINARY_BODY_END] = tag;
            assert_decode_refused(body, &bad, READ, RecordDecodeError::InvalidSigner);
        }
    }
}

#[test]
fn decoder_refuses_noncanonical_wire_values() {
    let ordinary = &ORDINARY[1..];
    let (body, trailer) = ordinary[19..].split_at(ORDINARY_BODY_END - 19);
    for (offset, value, field) in [
        (62, 1_u64, "birth line generation"),
        (474, 0, "authority threshold"),
        (482, u64::MAX, "authority key count"),
        (572, 0, "birth approval threshold"),
        (623, 0, "birth number range count"),
        (623, u64::MAX, "birth number range count"),
        (631, 0, "birth number range"),
        (639, 0, "birth number range"),
        (860, u64::MAX, "birth copy id count"),
        (1092, 0, "birth writer level"),
        (1092, 2, "birth writer level"),
    ] {
        let mut bad = body.to_vec();
        bad[offset - 19..offset - 11].copy_from_slice(&value.to_be_bytes());
        assert_decode_refused(&bad, trailer, READ, invalid(field).into());
    }

    for (offset, field) in [
        (30, "birth nonce"),
        (46, "birth instance"),
        (70, "line id"),
        (86, "birth control incarnation"),
        (844, "birth receipt round"),
    ] {
        let mut bad = body.to_vec();
        bad[offset - 19..offset - 3].fill(0);
        assert_decode_refused(&bad, trailer, READ, invalid(field).into());
    }
    for offset in 910..1084 {
        let mut bad = body.to_vec();
        bad[offset - 19] ^= 0xff;
        assert_decode_refused(&bad, trailer, READ, invalid("birth profiles").into());
    }

    let working = &WORKING[1..];
    let (body, trailer) = working[19..].split_at(WORKING_BODY_END - 19);
    for (offset, value, field) in [
        (678, 0_u64, "zero grant index"),
        (752, 11, "birth number range order"), // Adjacent.
        (752, 10, "birth number range order"), // Overlapping.
        (752, 1, "birth number range order"),  // Duplicate start.
        (752, 21, "birth number range"),       // Reversed.
        (760, u64::MAX, "birth number range order"), // Nothing can follow MAX.
        (768, 2, "birth number range order"),  // An out-of-order third start.
    ] {
        let mut bad = body.to_vec();
        bad[offset - 19..offset - 11].copy_from_slice(&value.to_be_bytes());
        assert_decode_refused(&bad, trailer, READ, invalid(field).into());
    }
    for (value, field) in [
        (0, "birth copy id"),
        (0x31, "birth copy id order"),
        (0x30, "birth copy id order"),
    ] {
        let mut bad = body.to_vec();
        bad[1021 - 19..1037 - 19].fill(value);
        assert_decode_refused(&bad, trailer, READ, invalid(field).into());
    }
}

#[test]
fn required_features_and_extensions_refuse_the_requested_operation() {
    let features = working_fixture(&[7, 8]);
    let (body, trailer) = features[19..].split_at(WORKING_BODY_END + 16 - 19);
    for op in [READ, RecordOperation::Decide, RecordOperation::Delete] {
        let mut reserved_kind = ORDINARY[1..].to_vec();
        reserved_kind[8] = 0x0d;
        assert_eq!(
            Birth::decode(&reserved_kind, op).map(drop),
            Err(RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ReservedRecordKind(0x0d),
                operation: op,
            })
        );
        assert_decode_refused(
            body,
            trailer,
            op,
            RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::Number(7),
                operation: op,
            },
        );
    }
    for (ids, field) in [
        ([0, 7], "feature id"),
        ([7, 7], "feature id order"),
        ([8, 7], "feature id order"),
    ] {
        let bad = working_fixture(&ids);
        assert_decode_refused(
            &bad[19..WORKING_BODY_END + 16],
            trailer,
            READ,
            invalid(field).into(),
        );
    }

    let working = &WORKING[1..];
    let (body, trailer) = working[19..].split_at(WORKING_BODY_END - 19);
    for flags in 0..=u8::MAX {
        let mut bad = body.to_vec();
        bad[1279 - 19] = flags;
        for op in [READ, RecordOperation::Decide, RecordOperation::Delete] {
            let expected = if flags > 7 {
                RecordDecodeError::InvalidFlags { flags }
            } else if flags & op as u8 != 0 {
                RecordDecodeError::UnknownVersion { version: 0x7f }
            } else {
                let complete = frame(&bad, trailer);
                let (birth, _, _) = Birth::decode(&complete, op).unwrap();
                assert_eq!(birth.encode(op).unwrap(), complete[..WORKING_BODY_END]);
                continue;
            };
            assert_extension_wire_refused(&bad[1269 - 19..], op, &expected);
            assert_decode_refused(&bad, trailer, op, expected.clone());
            if matches!(expected, RecordDecodeError::UnknownVersion { .. }) {
                let mut supported_grammar = bad.clone();
                supported_grammar[1278 - 19] = 3;
                let expected = RecordDecodeError::UnsupportedFeature {
                    feature: FeatureId::ExtensionKind(0x96),
                    operation: op,
                };
                assert_extension_wire_refused(&supported_grammar[1269 - 19..], op, &expected);
                assert_decode_refused(&supported_grammar, trailer, op, expected);
            }
        }
    }
}

/// Supplies raw extension bytes directly to the encoder to exercise its body reader.
#[track_caller]
fn assert_extension_wire_refused(raw: &[u8], op: RecordOperation, error: &RecordDecodeError) {
    let (mut birth, _, _) = Birth::decode(&ORDINARY[1..], op).unwrap();
    birth.extensions = Extensions {
        raw,
        items: Vec::new(),
    };
    assert_eq!(birth.encode(op).as_ref().map(drop), Err(error));
}

#[test]
fn encoder_requires_extensions_to_match_their_wire_bytes() {
    let (mut birth, _, _) = Birth::decode(&WORKING[1..], READ).unwrap();
    let extensions = birth.extensions.clone();
    let item = extensions.items[0];
    for bad in [
        Extensions {
            raw: Extensions::empty().raw,
            items: vec![item],
        },
        Extensions {
            raw: extensions.raw,
            items: vec![],
        },
        Extensions {
            raw: extensions.raw,
            items: vec![crate::encoding::record::Extension {
                payload: b"bad",
                ..item
            }],
        },
        Extensions {
            raw: extensions.raw,
            items: vec![crate::encoding::record::Extension { raw: &[], ..item }],
        },
    ] {
        birth.extensions = bad;
        assert_eq!(birth.encode(READ), Err(invalid("birth extensions").into()));
    }
    assert_extension_wire_refused(&[0; 7], READ, &DecodeError::Truncated.into());
    assert_extension_wire_refused(
        &[0; 9],
        READ,
        &DecodeError::TrailingBytes { remaining: 1 }.into(),
    );
}

#[test]
fn encoder_refuses_noncanonical_field_values() {
    let (mut birth, _, _) = Birth::decode(&ORDINARY[1..], READ).unwrap();
    let check_id = |birth: Birth<'_>, field| {
        assert_eq!(birth.encode(READ), Err(invalid(field).into()));
    };
    let ordinary = || Birth::decode(&ORDINARY[1..], READ).unwrap().0;
    check_id(
        Birth {
            nonce: [0; 16],
            ..ordinary()
        },
        "birth nonce",
    );
    check_id(
        Birth {
            instance: [0; 16],
            ..ordinary()
        },
        "birth instance",
    );
    check_id(
        Birth {
            incarnation: [0; 16],
            ..ordinary()
        },
        "birth control incarnation",
    );
    check_id(
        Birth {
            receipt_round: [0; 16],
            ..ordinary()
        },
        "birth receipt round",
    );
    for (ranges, field) in [
        (&[][..], "birth number range count"),
        (&[(0, 1)][..], "birth number range"),
        (&[(2, 1)][..], "birth number range"),
        (&[(1, 10), (11, 20)][..], "birth number range order"),
        (&[(1, 10), (10, 20)][..], "birth number range order"),
        (&[(1, 10), (1, 20)][..], "birth number range order"),
        (&[(10, 20), (1, 2)][..], "birth number range order"),
        (
            &[(1, u64::MAX), (u64::MAX, u64::MAX)][..],
            "birth number range order",
        ),
    ] {
        birth.number_ranges = ranges.to_vec();
        assert_eq!(birth.encode(READ), Err(invalid(field).into()));
    }
    birth.number_ranges = vec![(1, 1024)];
    for (ids, field) in [
        (&[[0; 16]][..], "birth copy id"),
        (&[[1; 16], [1; 16]][..], "birth copy id order"),
        (&[[2; 16], [1; 16]][..], "birth copy id order"),
    ] {
        birth.copy_ids = ids;
        assert_eq!(birth.encode(READ), Err(invalid(field).into()));
    }
    birth.copy_ids = &[];
    birth.line = Line::new(1, [0x23; 16]).unwrap();
    assert_eq!(
        birth.encode(READ),
        Err(invalid("birth line generation").into())
    );
}

/// A separate recovery authority equal to the offline one would be a second
/// encoding of the shared choice.
#[test]
fn a_separate_recovery_authority_differs_from_the_offline_one() {
    let error = invalid("birth recovery authority");
    let ordinary = &ORDINARY[1..];
    let mut body = ordinary[19..571].to_vec();
    body.push(1);
    body.extend_from_slice(&ordinary[474..571]);
    body.extend_from_slice(&ordinary[572..ORDINARY_BODY_END]);
    assert_decode_refused(
        &body,
        &ordinary[ORDINARY_BODY_END..],
        READ,
        error.clone().into(),
    );

    let (mut birth, _, _) = Birth::decode(ordinary, READ).unwrap();
    birth.recovery = RecoveryChoice::Separate(birth.offline.clone());
    assert_eq!(birth.encode(READ), Err(error.into()));
}

#[test]
fn encoder_refuses_list_descriptors_in_a_different_scope_or_kind() {
    let (mut birth, _, _) = Birth::decode(&ORDINARY[1..], READ).unwrap();
    let grants = birth.grants;
    birth.grants = ScopedList::decode(
        &grants.encode(),
        RecordScope::BirthNonce([0x99; 16]),
        ScopedRowKind::Grant,
    )
    .unwrap();
    assert_eq!(
        birth.encode(READ),
        Err(invalid("scoped list format").into())
    );

    birth.grants = grants;
    birth.settings = ScopedList::decode(
        &birth.settings.encode(),
        RecordScope::BirthNonce(birth.nonce),
        ScopedRowKind::Grant,
    )
    .unwrap();
    assert_eq!(
        birth.encode(READ),
        Err(invalid("scoped list format").into())
    );
}

#[test]
fn encoder_bounds_variable_size_fields_before_writing() {
    let ordinary = || Birth::decode(&ORDINARY[1..], READ).unwrap().0;
    // 607 keys of 81 bytes exceed the cap.
    let keys = (0..607_u64)
        .map(|index| {
            let mut key_id = [0; 32];
            key_id[..8].copy_from_slice(&index.to_be_bytes());
            AuthorityKey {
                principal: PrincipalId::from_bytes([0x11; 16]),
                key_id,
                public: [0x30; 32],
            }
        })
        .collect();
    let authority = AuthoritySet::new(1, keys).unwrap();
    let mut raw = 12_u64.to_be_bytes().to_vec();
    for kind in 0_u8..12 {
        raw.extend_from_slice(&[kind, 3, 0]);
        raw.extend_from_slice(&4096_u64.to_be_bytes());
        raw.resize(raw.len() + 4096, 0);
    }
    let copy_ids = vec![[1; 16]; 3073];
    let mut bytes = Vec::new();
    // Each field alone exceeds the cap.
    for birth in [
        Birth {
            offline: authority.clone(),
            ..ordinary()
        },
        Birth {
            recovery: RecoveryChoice::Separate(authority),
            ..ordinary()
        },
        Birth {
            number_ranges: vec![(1, 1); 3073],
            ..ordinary()
        },
        Birth {
            copy_ids: &copy_ids,
            ..ordinary()
        },
        Birth {
            extensions: Extensions::take(&mut Cursor::new(&raw), 3, READ).unwrap(),
            ..ordinary()
        },
    ] {
        assert_eq!(
            birth.write_body(&mut bytes),
            Err(RecordDecodeError::TooLarge)
        );
        assert!(bytes.is_empty());
        assert_eq!(birth.encode(READ), Err(RecordDecodeError::TooLarge));
    }

    // 97 bytes of offline keys, 3,064 ranges and 31 bytes of extensions fill the cap.
    let mut raw = 1_u64.to_be_bytes().to_vec();
    raw.extend_from_slice(&[0xa0, 3, 0]);
    raw.extend_from_slice(&12_u64.to_be_bytes());
    raw.resize(31, 0);
    let mut birth = ordinary();
    birth.extensions = Extensions::take(&mut Cursor::new(&raw), 3, READ).unwrap();
    birth.number_ranges = vec![(1, 1); 3064];
    assert_eq!(birth.write_body(&mut bytes), Ok(()));
    birth.number_ranges.push((1, 1));
    bytes.clear();
    assert_eq!(
        birth.write_body(&mut bytes),
        Err(RecordDecodeError::TooLarge)
    );
    assert!(bytes.is_empty());
}

#[test]
fn sequence_counts_are_bounded_by_the_remaining_bytes() {
    // Two entries that end exactly with the input, then a count of three.
    let entries = [1_u64, 1, 3, 3].map(u64::to_be_bytes);
    for count in [2_u64, 3] {
        let mut wire = count.to_be_bytes().to_vec();
        wire.extend_from_slice(entries.as_flattened());
        let ranges = take_number_ranges(&mut Cursor::new(&wire));
        let ids = take_copy_ids(&mut Cursor::new(&wire)).map(<[_]>::as_flattened);
        if count == 2 {
            assert_eq!(ranges, Ok(vec![(1, 1), (3, 3)]));
            assert_eq!(ids, Ok(entries.as_flattened()));
        } else {
            assert_eq!(ranges, Err(invalid("birth number range count").into()));
            assert_eq!(ids, Err(invalid("birth copy id count")));
        }
    }
}

#[test]
fn record_caps_apply_to_the_prefix_and_to_the_complete_record() {
    let ordinary = &ORDINARY[1..];
    let trailer = &ordinary[ORDINARY_BODY_END..];
    for (last_len, prefix_len) in [(2733_usize, 49_029), (2856, 49_152), (2857, 49_153)] {
        let mut raw = 12_u64.to_be_bytes().to_vec();
        for kind in 0_u8..12 {
            let len = if kind == 11 { last_len } else { 4096 };
            raw.extend_from_slice(&[kind, 0x7f, 0]);
            raw.extend_from_slice(&(len as u64).to_be_bytes());
            raw.resize(raw.len() + len, 0);
        }
        let (mut birth, _, _) = Birth::decode(ordinary, READ).unwrap();
        birth.extensions = Extensions::take(&mut Cursor::new(&raw), 3, READ).unwrap();
        let mut body = ordinary[19..1100].to_vec();
        body.extend_from_slice(&raw);
        let prefix = frame(&body, &[]);
        assert_eq!(prefix.len(), prefix_len);
        if prefix_len <= 49_152 {
            assert_eq!(birth.encode(READ).unwrap(), prefix);
        } else {
            assert_eq!(birth.encode(READ), Err(RecordDecodeError::TooLarge));
        }
        let complete = frame(&body, trailer);
        if prefix_len == 49_029 {
            assert_eq!(complete.len(), 49_152);
            Birth::decode(&complete, READ).unwrap();

            // The over-cap check must win over a malformed label or trailer.
            let mut too_long = complete;
            too_long.push(0);
            assert_eq!(
                Birth::decode(&too_long, READ).map(drop),
                Err(RecordDecodeError::TooLarge)
            );
            too_long[27] = b'L';
            assert_eq!(
                Birth::decode(&too_long, READ).map(drop),
                Err(RecordDecodeError::TooLarge)
            );
        } else {
            assert_eq!(
                Birth::decode(&complete, READ).map(drop),
                Err(RecordDecodeError::TooLarge)
            );
        }
    }
}

#[test]
fn embedded_field_caps_apply_at_the_boundary() {
    let ordinary = &ORDINARY[1..];
    let trailer = &ordinary[ORDINARY_BODY_END..];
    for len in [63_u64, 64] {
        let mut body = len.to_be_bytes().to_vec();
        body.resize(body.len() + usize::try_from(len).unwrap(), b'a');
        body.extend_from_slice(&ordinary[30..ORDINARY_BODY_END]);
        if len == 63 {
            let complete = frame(&body, trailer);
            let (birth, _, _) = Birth::decode(&complete, READ).unwrap();
            assert_eq!(birth.encode(READ).unwrap(), frame(&body, &[]));
        } else {
            assert_decode_refused(
                &body,
                trailer,
                READ,
                DecodeError::CapExceeded {
                    what: "birth label",
                    got: 64,
                    cap: 63,
                }
                .into(),
            );
        }
    }
    let mut invalid_label = ordinary[19..ORDINARY_BODY_END].to_vec();
    invalid_label[8] = b'L';
    assert_decode_refused(&invalid_label, trailer, READ, invalid("birth label").into());

    for count in [16_u64, 17] {
        let mut body = ordinary[19..1100].to_vec();
        body.extend_from_slice(&count.to_be_bytes());
        for kind in 0..u8::try_from(count).unwrap() {
            body.extend_from_slice(&[kind, 3, 0]);
            body.extend_from_slice(&0_u64.to_be_bytes());
        }
        if count == 16 {
            let complete = frame(&body, trailer);
            let (birth, _, _) = Birth::decode(&complete, READ).unwrap();
            assert_eq!(birth.encode(READ).unwrap(), frame(&body, &[]));
            for kind in [13, 14] {
                let mut disordered = body.clone();
                disordered[1108 - 19 + 15 * 11] = kind;
                let error = invalid("extension order").into();
                assert_extension_wire_refused(&disordered[1100 - 19..], READ, &error);
                assert_decode_refused(&disordered, trailer, READ, error);
            }
        } else {
            let error = DecodeError::CapExceeded {
                what: "extension count",
                got: 17,
                cap: 16,
            }
            .into();
            assert_extension_wire_refused(&body[1100 - 19..], READ, &error);
            assert_decode_refused(&body, trailer, READ, error);
        }
    }

    for len in [4096_u64, 4097] {
        let mut body = ordinary[19..1100].to_vec();
        body.extend_from_slice(&1_u64.to_be_bytes());
        body.extend_from_slice(&[0xa0, 3, 0]);
        body.extend_from_slice(&len.to_be_bytes());
        body.resize(body.len() + usize::try_from(len).unwrap(), 0);
        if len == 4096 {
            let complete = frame(&body, trailer);
            let (birth, _, _) = Birth::decode(&complete, READ).unwrap();
            assert_eq!(birth.encode(READ).unwrap(), frame(&body, &[]));
        } else {
            let error = DecodeError::CapExceeded {
                what: "extension payload",
                got: 4097,
                cap: 4096,
            }
            .into();
            assert_extension_wire_refused(&body[1100 - 19..], READ, &error);
            assert_decode_refused(&body, trailer, READ, error);
        }
    }
}
