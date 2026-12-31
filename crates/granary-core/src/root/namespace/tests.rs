// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::encoding::record::FeatureId;
use crate::encoding::{DecodeError, parse_hex};
use crate::hash::HashAlgorithm;
use crate::root::{RootProtocol, VolumeNameError};

const CORRECTED: &[u8] =
    include_bytes!("../../../fuzz/corpus/record_decode/lab-provisioned-namespace")
        .split_at(1)
        .1;
const OLD: &[u8] = include_bytes!("../../../fuzz/corpus/record_decode/lab-namespace-test-key-2")
    .split_at(1)
    .1;
const READ: RecordOperation = RecordOperation::Read;
const SIGNATURE_START: usize = 241;
const BODY_END: usize = 182;
const SOURCE_TAG: usize = 181;
const USE_TAG: usize = 95;
const K4: &str = "b14705888f4a68391a09aa5968dd25d16c3bba7bb3b6d15bf354d8dcaae85a47";
const K2: &str = "39f713d0a644253f04529421b9f51b9b08979d08295959c4f3990ee617f5139f";

/// Builds the ordinary expectation from pinned birth and locator coordinates.
fn lab() -> NamespaceIdentity {
    use crate::root::birth::tests::ORDINARY;

    let (birth, _, hash) = crate::root::Birth::decode(&ORDINARY[1..], READ).unwrap();
    NamespaceIdentity {
        birth: hash,
        label: VolumeName::from_bytes(b"lab").unwrap(),
        instance: [0x22; 16],
        namespace: [0x31; 16],
        namespace_use: NamespaceUse::Active,
        locator: birth.route.locator(),
        source_instance: None,
        provisioner: PrincipalId::from_bytes([0x14; 16]),
        provisioner_key_id: parse_hex(K4).unwrap(),
    }
}

/// Replaces the literal source option and updates the declared body length.
fn with_source(tag: u8, instance: Option<[u8; 16]>) -> Vec<u8> {
    let mut bytes = CORRECTED.to_vec();
    bytes[SOURCE_TAG] = tag;
    if let Some(instance) = instance {
        bytes[18] = 179;
        bytes.splice(BODY_END..BODY_END, instance);
    }
    bytes
}

/// Decodes just the declared identity for exact error assertions.
fn decode(bytes: &[u8]) -> Result<NamespaceIdentity, RecordDecodeError> {
    NamespaceIdentity::decode(bytes, READ).map(|(identity, _)| identity)
}

#[test]
fn corrected_and_old_fixtures_decode_and_encode_the_exact_prefix() {
    let expected = lab();
    for (bytes, key) in [(CORRECTED, K4), (OLD, K2)] {
        let from_fields = NamespaceIdentity {
            provisioner_key_id: parse_hex(key).unwrap(),
            ..expected.clone()
        };
        assert_eq!(
            from_fields.encode_signed_prefix().as_deref(),
            Ok(&bytes[..SIGNATURE_START])
        );
        for operation in [READ, RecordOperation::Decide, RecordOperation::Delete] {
            let (decoded, signed) = NamespaceIdentity::decode(bytes, operation).unwrap();
            assert_eq!(decoded, from_fields);
            assert_eq!(signed.signed_prefix(), &bytes[..SIGNATURE_START]);
            assert_eq!(
                signed.signatures().as_flattened(),
                &bytes[SIGNATURE_START..]
            );
        }
    }

    let mut wire = CORRECTED.to_vec();
    wire[SIGNATURE_START..].fill(0);
    let (decoded, signed) = NamespaceIdentity::decode(&wire, READ).unwrap();
    assert_eq!(decoded.check_unverified(&expected), Ok(()));
    assert_eq!(signed.signatures().as_flattened(), &[0; 64]);
}

#[test]
fn old_test_key_is_refused_by_the_independent_pin() {
    let expected = lab();
    assert_eq!(
        decode(CORRECTED).unwrap().check_unverified(&expected),
        Ok(())
    );
    assert_eq!(
        decode(OLD).unwrap().check_unverified(&expected),
        Err(crate::root::invalid("namespace provisioner key id mismatch").into())
    );
}

#[test]
fn each_expected_field_is_compared() {
    let active = lab();
    let mut other_locator = active.locator.encode();
    other_locator[0] = RootProtocol::S3 as u8;
    let copy = NamespaceIdentity {
        namespace_use: NamespaceUse::Backup,
        source_instance: Some([0x33; 16]),
        ..active.clone()
    };
    for (actual, expected, field) in [
        (
            NamespaceIdentity {
                birth: GrainId::from_parts(HashAlgorithm::Blake3, [1; 32]),
                ..active.clone()
            },
            &active,
            "namespace birth mismatch",
        ),
        (
            NamespaceIdentity {
                label: VolumeName::from_bytes(b"other").unwrap(),
                ..active.clone()
            },
            &active,
            "namespace label mismatch",
        ),
        (
            NamespaceIdentity {
                instance: [1; 16],
                ..active.clone()
            },
            &active,
            "namespace instance mismatch",
        ),
        (
            NamespaceIdentity {
                namespace: [1; 16],
                ..active.clone()
            },
            &active,
            "namespace id mismatch",
        ),
        (
            NamespaceIdentity {
                namespace_use: NamespaceUse::Scratch,
                ..active.clone()
            },
            &active,
            "namespace use mismatch",
        ),
        (
            NamespaceIdentity {
                locator: RootLocator::decode(&other_locator).unwrap(),
                ..active.clone()
            },
            &active,
            "namespace root locator mismatch",
        ),
        (
            NamespaceIdentity {
                source_instance: Some([1; 16]),
                ..copy.clone()
            },
            &copy,
            "namespace source instance mismatch",
        ),
        (
            NamespaceIdentity {
                provisioner: PrincipalId::from_bytes([1; 16]),
                ..active.clone()
            },
            &active,
            "namespace provisioner principal mismatch",
        ),
        (
            NamespaceIdentity {
                provisioner_key_id: [1; 32],
                ..active.clone()
            },
            &active,
            "namespace provisioner key id mismatch",
        ),
    ] {
        assert_eq!(
            actual.check_unverified(expected),
            Err(crate::root::invalid(field).into())
        );
    }
}

#[test]
fn comparison_reports_the_first_of_multiple_mismatches() {
    let expected = lab();
    let actual = NamespaceIdentity {
        label: VolumeName::from_bytes(b"other").unwrap(),
        instance: [1; 16],
        namespace: [2; 16],
        provisioner_key_id: [3; 32],
        ..expected.clone()
    };
    assert_eq!(
        actual.check_unverified(&expected),
        Err(crate::root::invalid("namespace label mismatch").into())
    );
}

#[test]
fn backup_and_regional_round_trip_with_the_same_source_instance() {
    let active = lab();
    for (tag, namespace_use) in [(2, NamespaceUse::Backup), (3, NamespaceUse::Regional)] {
        let identity = NamespaceIdentity {
            namespace_use,
            source_instance: Some(active.instance),
            ..active.clone()
        };
        let mut wire = with_source(1, identity.source_instance);
        wire[USE_TAG] = tag;
        let prefix_end = SIGNATURE_START + active.instance.len();
        assert_eq!(
            (identity.encode_signed_prefix().as_deref(), decode(&wire)),
            (Ok(&wire[..prefix_end]), Ok(identity))
        );
    }
}

#[test]
fn roles_encode_and_decode_only_their_specified_source_form() {
    let active = lab();
    for (tag, namespace_use, source_required) in [
        (1, NamespaceUse::Active, false),
        (2, NamespaceUse::Backup, true),
        (3, NamespaceUse::Regional, true),
        (4, NamespaceUse::Scratch, false),
    ] {
        for (presence, source_instance) in [(0, None), (1, Some([0x33; 16]))] {
            let identity = NamespaceIdentity {
                namespace_use,
                source_instance,
                ..active.clone()
            };
            let mut wire = with_source(presence, source_instance);
            wire[USE_TAG] = tag;
            let encoded = identity.encode_signed_prefix();
            let decoded = decode(&wire);
            if source_instance.is_some() == source_required {
                assert_eq!(encoded.as_deref(), Ok(&wire[..wire.len() - 64]));
                assert_eq!(decoded, Ok(identity.clone()));
                if source_required {
                    assert_eq!(
                        decoded.unwrap().check_unverified(&active),
                        Err(crate::root::invalid("namespace use mismatch").into())
                    );
                }
            } else {
                let error = crate::root::invalid("namespace source instance presence").into();
                assert_eq!(encoded, Err(error));
                assert_eq!(
                    decoded,
                    Err(crate::root::invalid("namespace source instance presence").into())
                );
            }
        }
    }
}

#[test]
fn opaque_ids_must_not_be_all_zero() {
    let active = lab();
    let backup = NamespaceIdentity {
        namespace_use: NamespaceUse::Backup,
        source_instance: Some([0x33; 16]),
        ..active.clone()
    };
    let mut backup_wire = with_source(1, backup.source_instance);
    backup_wire[USE_TAG] = 2;
    for (mut bytes, offset, typed, reason) in [
        (
            CORRECTED.to_vec(),
            63,
            NamespaceIdentity {
                instance: [0; 16],
                ..active.clone()
            },
            "namespace instance",
        ),
        (
            CORRECTED.to_vec(),
            79,
            NamespaceIdentity {
                namespace: [0; 16],
                ..active.clone()
            },
            "namespace id",
        ),
        (
            backup_wire,
            182,
            NamespaceIdentity {
                source_instance: Some([0; 16]),
                ..backup.clone()
            },
            "namespace source instance",
        ),
    ] {
        let error: RecordDecodeError = crate::root::invalid(reason).into();
        bytes[offset..offset + 16].fill(0);
        assert_eq!(typed.encode_signed_prefix(), Err(error.clone()));
        assert_eq!(decode(&bytes), Err(error));
        bytes[offset + 15] = 1;
        assert!(decode(&bytes).is_ok(), "{reason}");
    }
}

#[test]
fn reserved_body_tags_are_refused_with_otherwise_valid_fields() {
    for (offset, accepted, reason) in [
        (19, 1..=1, "namespace birth"),
        (USE_TAG, 1..=4, "namespace use"),
        (96, 1..=3, "root locator protocol"),
        (105, 0..=1, "ordered root presence"),
        (106, 1..=1, "ordered root id"),
        (147, 0..=1, "ordered root presence"),
        (148, 1..=1, "ordered root id"),
    ] {
        for tag in (0..=u8::MAX).filter(|tag| !accepted.contains(tag)) {
            let mut wire = CORRECTED.to_vec();
            wire[offset] = tag;
            assert_eq!(
                decode(&wire),
                Err(crate::root::invalid(reason).into()),
                "offset {offset}, tag {tag}"
            );
        }
    }
    for tag in 2..=u8::MAX {
        let mut wire = with_source(tag, Some([0x33; 16]));
        wire[USE_TAG] = 2;
        assert_eq!(
            decode(&wire),
            Err(crate::root::invalid("namespace source instance presence").into()),
            "source tag {tag}"
        );
    }
}

#[test]
fn label_and_complete_frame_caps_are_exact() {
    let mut wire = with_source(1, Some([0x33; 16]));
    wire[USE_TAG] = 2;
    wire[59] = 63;
    wire[18] = 239;
    wire.splice(60..63, [b'a'; 63]);
    let identity = NamespaceIdentity {
        label: VolumeName::from_bytes(&[b'a'; 63]).unwrap(),
        namespace_use: NamespaceUse::Backup,
        source_instance: Some([0x33; 16]),
        ..lab()
    };
    assert_eq!(wire.len(), 381);
    assert_eq!(decode(&wire), Ok(identity.clone()));
    assert_eq!(identity.encode_signed_prefix().as_deref(), Ok(&wire[..317]));
    wire.push(0);
    assert_eq!(decode(&wire), Err(RecordDecodeError::TooLarge));

    let mut wire = CORRECTED.to_vec();
    wire[59] = 64;
    wire[18] = 224;
    wire.splice(60..63, [b'a'; 64]);
    assert_eq!(
        decode(&wire),
        Err(DecodeError::CapExceeded {
            what: "namespace label",
            got: 64,
            cap: 63
        }
        .into())
    );
    assert_eq!(
        VolumeName::from_bytes(&[b'a'; 64]),
        Err(VolumeNameError::TooLong { len: 64 })
    );
}

#[test]
fn invalid_label_and_empty_locator_are_refused() {
    let mut bad = CORRECTED.to_vec();
    bad[60] = b'A';
    assert_eq!(
        decode(&bad),
        Err(crate::root::invalid("namespace label").into())
    );
    assert_eq!(
        VolumeName::from_bytes(b"Abb"),
        Err(VolumeNameError::BadByte { byte: b'A' })
    );

    for (start, end) in [(97, 139), (139, 181)] {
        let mut bad = CORRECTED.to_vec();
        bad[18] = 130;
        bad.splice(start..end, [0; 9]);
        assert_eq!(
            decode(&bad),
            Err(crate::root::invalid("empty root locator value").into())
        );
        let mut bad = CORRECTED.to_vec();
        bad[start..start + 8].fill(0);
        assert_eq!(
            decode(&bad),
            Err(crate::root::invalid("ordered list root").into())
        );
        let mut bad = CORRECTED.to_vec();
        bad[18] = 130;
        bad.splice(start + 8..end, [0]);
        assert_eq!(
            decode(&bad),
            Err(crate::root::invalid("ordered list root").into())
        );
    }
}

#[test]
fn both_fixtures_refuse_every_cut_and_trailing_byte() {
    for bytes in [CORRECTED, OLD] {
        for cut in 0..305 {
            let error = if cut < 190 {
                DecodeError::Truncated.into()
            } else {
                RecordDecodeError::SignerCount
            };
            assert_eq!(decode(&bytes[..cut]), Err(error), "cut {cut}");
        }
        for byte in 0..=u8::MAX {
            let mut trailer = bytes.to_vec();
            trailer.push(byte);
            assert_eq!(
                decode(&trailer),
                Err(DecodeError::TrailingBytes { remaining: 1 }.into()),
                "trailer byte {byte}"
            );
            let mut body = bytes.to_vec();
            body[18] = 164;
            body.insert(BODY_END, byte);
            assert_eq!(
                decode(&body),
                Err(DecodeError::TrailingBytes { remaining: 1 }.into()),
                "body byte {byte}"
            );
        }
    }
}

#[test]
fn envelope_rejects_other_versions_flags_kinds_and_names_reserved_operations() {
    for (offset, canonical) in [(8, 0x12), (9, 3), (10, 7)] {
        for tag in (0..=u8::MAX).filter(|&tag| tag != canonical) {
            let mut wire = CORRECTED.to_vec();
            wire[offset] = tag;
            for operation in [READ, RecordOperation::Decide, RecordOperation::Delete] {
                let error = match offset {
                    9 => RecordDecodeError::UnknownVersion { version: tag },
                    10 => RecordDecodeError::InvalidFlags { flags: tag },
                    _ => match tag {
                        0x0d | 0x0e => RecordDecodeError::UnsupportedFeature {
                            feature: FeatureId::ReservedRecordKind(tag),
                            operation,
                        },
                        0x0b
                        | 0x0c
                        | 0x0f..=0x11
                        | 0x13..=0x15
                        | 0x19
                        | 0x1a
                        | 0x1d
                        | 0x1e
                        | 0x44
                        | 0x45
                        | 0x70
                        | 0x7c
                        | 0x84
                        | 0xaf => RecordDecodeError::UnexpectedKind { tag },
                        _ => RecordDecodeError::UnknownKind { tag },
                    },
                };
                assert_eq!(
                    NamespaceIdentity::decode(&wire, operation).unwrap_err(),
                    error,
                    "offset {offset}, tag {tag}, operation {operation}"
                );
            }
        }
    }
    let mut wire = CORRECTED.to_vec();
    wire[0] = b'g';
    assert_eq!(decode(&wire), Err(DecodeError::BadMagic.into()));
    wire = CORRECTED.to_vec();
    wire[11..19].fill(0xff);
    assert_eq!(decode(&wire), Err(RecordDecodeError::LengthOverflow));
}

#[test]
fn signer_framing_rejects_other_counts_purposes_algorithms_and_grants() {
    for (offset, canonical, error) in [
        (189, 1, RecordDecodeError::SignerCount),
        (190, 15, RecordDecodeError::InvalidSigner),
        (207, 1, RecordDecodeError::InvalidSigner),
        (240, 0, RecordDecodeError::InvalidSigner),
    ] {
        for tag in (0..=u8::MAX).filter(|&tag| tag != canonical) {
            let mut wire = CORRECTED.to_vec();
            wire[offset] = tag;
            if offset == 240 {
                // A complete birth grant follows the changed option tag.
                wire.splice(241..241, [0, 0, 0, 0, 0, 0, 0, 0, 1]);
            }
            assert_eq!(
                decode(&wire),
                Err(error.clone()),
                "offset {offset}, tag {tag}"
            );
        }
    }
}
