// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::encoding::control_cover::COVER_MAX_BYTES;
use crate::encoding::{ObjectType, hex, open_envelope};

const BIRTH: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/birth.bin");
const SLOT: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/slot.bin");
const COVER: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/cover.bin");
const CHILDREN: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/children.bin");
const ORDINARY_RULES: [u8; 30] = *b"GRANARY\x00\x11\x03\x07\x00\x00\x00\x00\x00\x00\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const LEGACY_V1_BIN_TABLE: [u8; 12] = *b"GRANARY\x00\x07\x01\xaa\xbb";
const CARD_IDENTITY_BYTES: [u8; 22] =
    *b"GRANARY\x00\x19\x03\x07\x00\x00\x00\x00\x00\x00\x00\x03\x01\x02\x03";
const PATH_ROW_BYTES: [u8; 21] =
    *b"GRANARY\x00\x84\x03\x07\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00";
const CUSTODY_MARKER_BYTES: &[u8] =
    include_bytes!("../../../fuzz/corpus/record_decode/custody-marker")
        .split_at(1)
        .1;
const AUTHORITY_INVENTORY_BYTES: [u8; 53] = [
    b'G', b'R', b'A', b'N', b'A', b'R', b'Y', 0x00, 0x14, 0x03, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x02, 0x09, 0x0a, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b,
    0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b,
    0x6b, 0x6b, 0x6b, 0x6b, 0x6b,
];
const NAMESPACE_IDENTITY_BYTES: &[u8] =
    include_bytes!("../../../fuzz/corpus/record_decode/namespace-identity")
        .split_at(1)
        .1;
const RESERVED_RECORD_0D: [u8; 19] = *b"GRANARY\x00\x0d\x03\x07\x00\x00\x00\x00\x00\x00\x00\x00";
const RESERVED_RECORD_0E: [u8; 19] = *b"GRANARY\x00\x0e\x03\x07\x00\x00\x00\x00\x00\x00\x00\x00";
const EMPTY_EXTENSIONS: [u8; 8] = [0x00; 8];
const EXT_0D_DECIDE_ONLY: &[u8] = include_bytes!("../../../fuzz/corpus/record_decode/extensions")
    .split_at(2)
    .1;
const EXT_BAD_GRAMMAR: [u8; 19] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00,
];
const EXT_BAD_FLAGS: [u8; 19] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x03, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00,
];
const HEAD_GRANTS: [&[u8]; 3] = [
    b"\x00\0\0\0\0\0\0\0\x01",
    b"\x01\x01hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh",
    b"\x02\x01hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh\0\0\0\0\0\0\0\x01",
];
const ALL_OPERATIONS: [RecordOperation; 3] = [
    RecordOperation::Read,
    RecordOperation::Decide,
    RecordOperation::Delete,
];

/// The encoder's cap includes the signature the caller will append.
#[test]
fn namespace_signing_prefix_leaves_room_for_the_signature() {
    let principal = PrincipalId::from_bytes([0x14; 16]);
    for (cap, expected) in [(380, Err(RecordDecodeError::TooLarge)), (381, Ok(317))] {
        let encoded = encode_provisioner_signed_prefix(principal, &[0; 32], cap, |bytes| {
            bytes.extend_from_slice(&[0; 239]);
        });
        assert_eq!(encoded.map(|bytes| bytes.len()), expected, "cap {cap}");
    }
}

#[test]
fn record_header_and_hash_are_pinned() {
    assert_eq!(
        record_envelope(RecordKind::VolumeRules, 3, 11, 30).unwrap(),
        ORDINARY_RULES[..19]
    );
    assert_eq!(
        open_record_envelope(&ORDINARY_RULES, RecordKind::VolumeRules, 3, 1, 30)
            .unwrap()
            .body(),
        [0; 11]
    );
    assert_eq!(
        hex(&hash_record(COVER, COVER.len()).unwrap().to_bytes()),
        "01c5a70bd9b060e701896f426b9daddff35703dfba49419e6e6e1babcf98a5c5dc"
    );
    assert_ne!(
        hash_record(COVER, COVER.len()).unwrap(),
        hash_record(&COVER[..1557], COVER.len()).unwrap()
    );
    assert_eq!(hash_record(COVER, 1620), Err(RecordDecodeError::TooLarge));
}

#[test]
fn signed_prefix_and_cap_are_exact() {
    for (kind, bytes, signature_start) in [
        (RecordKind::Birth, BIRTH, 1167),
        (RecordKind::Cover, COVER, 1557),
    ] {
        let envelope = open_record_envelope(bytes, kind, 3, 2, bytes.len()).unwrap();
        let record = open_signed_record(envelope).unwrap();
        assert_eq!(record.signed_prefix(), &bytes[..signature_start]);
        assert_eq!(record.signatures()[0], bytes[signature_start..]);
        assert_eq!(record.descriptors()[0].principal.as_bytes(), &[0x11; 16]);
        assert_eq!(
            open_record_envelope(bytes, kind, 3, 2, bytes.len() - 1).unwrap_err(),
            RecordDecodeError::TooLarge
        );
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        let envelope = open_record_envelope(&trailing, kind, 3, 2, trailing.len()).unwrap();
        assert!(matches!(
            open_signed_record(envelope),
            Err(RecordDecodeError::Decode(DecodeError::TrailingBytes {
                remaining: 1
            }))
        ));
    }
    let mut trailing = ORDINARY_RULES.to_vec();
    trailing.push(0);
    assert!(matches!(
        open_record_envelope(&trailing, RecordKind::VolumeRules, 3, 4, trailing.len()),
        Err(RecordDecodeError::Decode(DecodeError::TrailingBytes {
            remaining: 1
        }))
    ));
    let bound = open_record_envelope(&ORDINARY_RULES, RecordKind::VolumeRules, 3, 1, 30).unwrap();
    assert_eq!(
        open_signed_record(bound).unwrap_err(),
        RecordDecodeError::UnsignedKind
    );
}

#[test]
fn record_envelope_prefix_separates_short_bodies_from_complete_envelopes() {
    let declared_len =
        usize::try_from(u64::from_be_bytes(COVER[11..19].try_into().unwrap())).unwrap();
    assert!(matches!(
        open_record_envelope_prefix(COVER, RecordKind::Cover, 3, RecordOperation::Read, COVER_MAX_BYTES),
        Ok(RecordEnvelopePrefix::Complete(envelope)) if envelope.body().len() == declared_len
    ));

    let short = &COVER[..HEADER_LEN + 31];
    assert!(matches!(
        open_record_envelope_prefix(short, RecordKind::Cover, 3, RecordOperation::Read, COVER_MAX_BYTES),
        Ok(RecordEnvelopePrefix::TruncatedBody(body)) if body == &short[HEADER_LEN..]
    ));
    assert_eq!(
        open_record_envelope(short, RecordKind::Cover, 3, 1, COVER_MAX_BYTES).unwrap_err(),
        DecodeError::Truncated.into()
    );
}

/// Applies dispatch and length checks before a short cover can expose its body.
#[test]
fn short_cover_keeps_record_dispatch_error_order() {
    use crate::encoding::control_cover::ControlCover;

    // No body bytes, even though the header declares a nonempty body.
    let short = &COVER[..HEADER_LEN];
    for (name, changes, error) in [
        (
            "magic before version",
            &[(0, 0), (9, 2)][..],
            DecodeError::BadMagic.into(),
        ),
        (
            "version before kind",
            &[(8, 0xff), (9, 2)][..],
            RecordDecodeError::UnknownVersion { version: 2 },
        ),
        (
            "unknown kind before flags",
            &[(8, 0xff), (10, 8)][..],
            RecordDecodeError::UnknownKind { tag: 0xff },
        ),
        (
            "known kind before flags",
            &[(8, 0x13), (10, 8)][..],
            RecordDecodeError::UnexpectedKind { tag: 0x13 },
        ),
        (
            "invalid reserved flags",
            &[(8, 0x0d), (10, 8)][..],
            RecordDecodeError::InvalidFlags { flags: 8 },
        ),
        (
            "reserved kind before length cap",
            &[(8, 0x0e), (15, 1)][..],
            RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ReservedRecordKind(0x0e),
                operation: RecordOperation::Read,
            },
        ),
        (
            "cover flags before length cap",
            &[(10, 1), (15, 1)][..],
            RecordDecodeError::InvalidFlags { flags: 1 },
        ),
        (
            "length cap before truncation",
            &[(15, 1)][..],
            RecordDecodeError::TooLarge,
        ),
    ] {
        let mut bytes = short.to_vec();
        for &(offset, value) in changes {
            bytes[offset] = value;
        }
        assert_eq!(ControlCover::open(&bytes).unwrap_err(), error, "{name}");
        assert_eq!(
            open_record_envelope(&bytes, RecordKind::Cover, 3, 1, COVER_MAX_BYTES).unwrap_err(),
            error,
            "{name}"
        );
    }
}

#[test]
fn signed_record_uses_the_complete_kind_byte_cap() {
    for (kind, golden, cap) in [
        (RecordKind::Birth, BIRTH, 49_152_usize),
        (RecordKind::Cover, COVER, 1_130_496_usize),
    ] {
        let mut bytes = golden.to_vec();
        let additional = cap - bytes.len();
        bytes.splice(19..19, vec![0; additional]);
        let body_len = cap - 19 - (8 + 51 + 64);
        bytes[11..19].copy_from_slice(&(body_len as u64).to_be_bytes());
        let configured_cap = match kind {
            RecordKind::Birth => BIRTH_MAX_BYTES,
            RecordKind::Cover => COVER_MAX_BYTES,
            _ => unreachable!(),
        };
        let envelope = open_record_envelope(&bytes, kind, 3, 1, configured_cap).unwrap();
        assert_eq!(
            open_signed_record(envelope).unwrap().signed_prefix(),
            &bytes[..cap - 64]
        );
        bytes.push(0);
        assert_eq!(
            open_record_envelope(&bytes, kind, 3, 1, configured_cap).unwrap_err(),
            RecordDecodeError::TooLarge
        );
    }
}

#[test]
fn authority_set_checks_count_threshold_algorithm_and_exact_width() {
    let golden = &BIRTH[474..571];
    for offset in 0..golden.len() {
        assert!(
            AuthoritySet::take(&mut Cursor::new(&golden[..offset])).is_err(),
            "cut at {offset}"
        );
    }
    for (offset, value, what) in [
        (7, 0, "authority threshold"),
        (7, 2, "authority threshold"),
        (15, 2, "authority key count"),
        (32, 2, "authority key algorithm"),
    ] {
        let mut bytes = golden.to_vec();
        bytes[offset] = value;
        assert_eq!(
            AuthoritySet::take(&mut Cursor::new(&bytes)).unwrap_err(),
            DecodeError::Invalid { what }.into()
        );
    }
    let mut bytes = golden.to_vec();
    bytes.push(7);
    let mut cursor = Cursor::new(&bytes);
    let set = AuthoritySet::take(&mut cursor).unwrap();
    assert_eq!(cursor.u8(), Ok(7));
    assert_eq!(set.threshold(), 1);
    assert_eq!(set.keys()[0].principal.as_bytes(), &[0x11; 16]);
    assert_eq!(
        hex(&set.keys()[0].public),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
}

#[test]
fn authority_set_writes_threshold_before_count() {
    let entries = [[1; 81], [2; 81]].map(|mut entry| {
        entry[16] = 1; // Algorithm.
        entry
    });
    for threshold in [1, 2] {
        let mut wire = [(threshold as u64).to_be_bytes(), 2_u64.to_be_bytes()].concat();
        wire.extend_from_slice(entries.as_flattened());
        let set = AuthoritySet::take(&mut Cursor::new(&wire)).unwrap();
        assert_eq!((set.threshold(), set.keys().len()), (threshold, 2));
        let mut written = Vec::new();
        set.write(&mut written);
        assert_eq!(written, wire);
        assert_eq!(set.encoded_len(), wire.len());
    }
}

#[test]
fn authority_set_refuses_bad_threshold_before_entries() {
    let mut entry = BIRTH[490..571].to_vec();
    entry[16] = 0; // Invalid algorithm, which must not mask the threshold error.
    for threshold in [0_u64, 2] {
        let mut bytes = [threshold.to_be_bytes(), 1_u64.to_be_bytes()].concat();
        bytes.extend_from_slice(&entry);
        let mut cursor = Cursor::new(&bytes);
        assert_eq!(
            AuthoritySet::take(&mut cursor).unwrap_err(),
            DecodeError::Invalid {
                what: "authority threshold",
            }
            .into()
        );
        assert_eq!(cursor.remaining(), entry.len());
    }
}

#[test]
fn authority_set_refuses_unsorted_or_repeated_key_ids() {
    let first = &BIRTH[490..571];
    let mut second = first.to_vec();
    second[0] ^= 1; // A different principal cannot make the same ID distinct.
    let mut bytes = [1_u64.to_be_bytes(), 2_u64.to_be_bytes()].concat();
    bytes.extend_from_slice(first);
    bytes.extend_from_slice(&second);
    let error = DecodeError::Invalid {
        what: "authority key order",
    }
    .into();
    assert_eq!(
        AuthoritySet::take(&mut Cursor::new(&bytes)).unwrap_err(),
        error
    );

    bytes[33..65].fill(0xff);
    bytes[114..146].fill(0);
    assert_eq!(
        AuthoritySet::take(&mut Cursor::new(&bytes)).unwrap_err(),
        error
    );
    bytes[33..65].fill(0);
    bytes[114..146].fill(0xff);
    assert!(AuthoritySet::take(&mut Cursor::new(&bytes)).is_ok());
}

#[test]
fn dispatch_refuses_other_kinds_versions_and_flags() {
    for byte in 0..=u8::MAX {
        let mut changed = ORDINARY_RULES;
        changed[8] = byte;
        let actual = open_record_envelope(&changed, RecordKind::VolumeRules, 3, 1, 30);
        match byte {
            0x11 => assert!(actual.is_ok()),
            0x0d | 0x0e => assert_eq!(
                actual.unwrap_err(),
                RecordDecodeError::UnsupportedFeature {
                    feature: FeatureId::ReservedRecordKind(byte),
                    operation: RecordOperation::Read,
                }
            ),
            0x0b | 0x0c | 0x0f | 0x10 | 0x12 | 0x13 | 0x14 | 0x15 | 0x19 | 0x1a | 0x1d | 0x1e
            | 0x44 | 0x45 | 0x70 | 0x7c | 0x84 | 0xaf => {
                assert_eq!(
                    actual.unwrap_err(),
                    RecordDecodeError::UnexpectedKind { tag: byte }
                );
            }
            _ => assert_eq!(
                actual.unwrap_err(),
                RecordDecodeError::UnknownKind { tag: byte }
            ),
        }
        changed[8] = 0x11;
        changed[9] = byte;
        let actual = open_record_envelope(&changed, RecordKind::VolumeRules, 3, 1, 30);
        if byte == 3 {
            assert!(actual.is_ok());
        } else {
            assert_eq!(
                actual.unwrap_err(),
                RecordDecodeError::UnknownVersion { version: byte }
            );
            assert_eq!(
                record_envelope(RecordKind::VolumeRules, byte, 11, 30),
                Err(RecordDecodeError::UnknownVersion { version: byte })
            );
        }
        changed[9] = 3;
        changed[10] = byte;
        let actual = open_record_envelope(&changed, RecordKind::VolumeRules, 3, 1, 30);
        if byte == 7 {
            assert!(actual.is_ok());
        } else {
            assert_eq!(
                actual.unwrap_err(),
                RecordDecodeError::InvalidFlags { flags: byte }
            );
        }
    }
    assert_eq!(
        open_record_envelope(&ORDINARY_RULES, RecordKind::VolumeRules, 2, 1, 30).unwrap_err(),
        RecordDecodeError::UnknownVersion { version: 2 }
    );
    for operation in [0, 3, 5, 6, 7, 8, 255] {
        assert_eq!(
            open_record_envelope(&ORDINARY_RULES, RecordKind::VolumeRules, 3, operation, 30)
                .unwrap_err(),
            RecordDecodeError::InvalidOperation { operation }
        );
    }
}

#[test]
fn record_dispatch_reports_version_before_kind() {
    for (bytes, version) in [
        (b"GRANARY\0\x01\x01".as_slice(), 1),
        (b"GRANARY\0\x99\x7f".as_slice(), 0x7f),
        (b"GRANARY\0\x10\x7f".as_slice(), 0x7f),
    ] {
        assert_eq!(
            open_record_envelope(bytes, RecordKind::Cover, 3, 1, 500).unwrap_err(),
            RecordDecodeError::UnknownVersion { version }
        );
    }
}

#[test]
fn record_lengths_and_counts_are_bounded() {
    assert_eq!(
        record_envelope(RecordKind::Birth, 3, u64::MAX, usize::MAX),
        Err(RecordDecodeError::LengthOverflow)
    );
    let mut record = BIRTH.to_vec();
    record[11..19].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        open_record_envelope(&record, RecordKind::Birth, 3, 1, record.len()).unwrap_err(),
        RecordDecodeError::LengthOverflow
    );
    for count in [0_u64, 2, u64::MAX] {
        record.copy_from_slice(BIRTH);
        record[1108..1116].copy_from_slice(&count.to_be_bytes());
        let envelope =
            open_record_envelope(&record, RecordKind::Birth, 3, 1, record.len()).unwrap();
        assert_eq!(
            open_signed_record(envelope).unwrap_err(),
            RecordDecodeError::SignerCount
        );
    }
    let record = synthetic_signed(129, None);
    let envelope = open_record_envelope(&record, RecordKind::Birth, 3, 1, record.len()).unwrap();
    let opened = open_signed_record(envelope).unwrap();
    assert_eq!(opened.descriptors().len(), 129);
    assert_eq!(opened.signatures().len(), 129);
}

/// Constructs an offline birth or a head-signed cover with dummy signatures.
fn synthetic_signed(count: u8, grant: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = b"GRANARY\0\x10\x03\x07\0\0\0\0\0\0\0\0".to_vec();
    if grant.is_some() {
        bytes[8] = RecordKind::Cover as u8;
    }
    bytes.extend_from_slice(&u64::from(count).to_be_bytes());
    for number in 1..=count {
        bytes.push(if grant.is_some() { 6 } else { 1 });
        bytes.extend_from_slice(&[number; 16]);
        bytes.push(1);
        bytes.extend_from_slice(&[number; 32]);
        bytes.push(u8::from(grant.is_some()));
        bytes.extend_from_slice(grant.unwrap_or_default());
    }
    bytes.resize(bytes.len() + usize::from(count) * 64, 0);
    bytes
}

#[test]
fn grant_hash_cuts_report_truncation() {
    for grant in &HEAD_GRANTS[1..] {
        for end in 1..34 {
            let bytes = synthetic_signed(1, Some(&grant[..end]));
            let envelope =
                open_record_envelope(&bytes, RecordKind::Cover, 3, 1, bytes.len()).unwrap();
            assert_eq!(
                open_signed_record(envelope).unwrap_err(),
                RecordDecodeError::Decode(DecodeError::Truncated),
                "grant tag {}, cut after {end} bytes",
                grant[0]
            );
        }
    }
}

#[test]
fn signer_descriptors_are_canonical() {
    let mut bytes = synthetic_signed(2, None);
    let parse = |kind, bytes: &[u8]| {
        open_signed_record(open_record_envelope(bytes, kind, 3, 1, 500).unwrap()).unwrap_err()
    };
    bytes[78..129].copy_from_slice(&synthetic_signed(1, None)[27..78]);
    assert_eq!(
        parse(RecordKind::Birth, &bytes),
        RecordDecodeError::SignerOrder
    );
    bytes[45] = 2; // Same purpose and principal, decreasing key IDs.
    assert_eq!(
        parse(RecordKind::Birth, &bytes),
        RecordDecodeError::SignerOrder
    );
    bytes[28] = 3;
    assert_eq!(
        parse(RecordKind::Birth, &bytes),
        RecordDecodeError::SignerOrder
    );
    for (offset, invalid) in [(27, 6), (44, 2), (77, 1), (77, 2)] {
        let mut bytes = synthetic_signed(1, None);
        bytes[offset] = invalid;
        assert_eq!(
            parse(RecordKind::Birth, &bytes),
            RecordDecodeError::InvalidSigner
        );
    }

    let mut bytes = synthetic_signed(1, None);
    bytes[8] = RecordKind::Cover as u8;
    bytes[27] = 6;
    assert_eq!(
        parse(RecordKind::Cover, &bytes),
        RecordDecodeError::InvalidSigner
    );

    for grant in HEAD_GRANTS {
        let mut bytes = synthetic_signed(1, Some(grant));
        let envelope = open_record_envelope(&bytes, RecordKind::Cover, 3, 1, 500).unwrap();
        assert_eq!(
            open_signed_record(envelope).unwrap().descriptors()[0].grant_id,
            Some(grant)
        );
        bytes[8] = RecordKind::Birth as u8;
        assert_eq!(
            parse(RecordKind::Birth, &bytes),
            RecordDecodeError::InvalidSigner
        );
        bytes[8] = RecordKind::Cover as u8;
        bytes[78] = 3;
        assert_eq!(
            parse(RecordKind::Cover, &bytes),
            RecordDecodeError::InvalidSigner
        );
        bytes[78] = grant[0];
        if grant[0] != 0 {
            for algorithm in [0, 2, 0xff] {
                bytes[79] = algorithm;
                assert_eq!(
                    parse(RecordKind::Cover, &bytes),
                    RecordDecodeError::InvalidSigner
                );
            }
            bytes[79] = grant[1];
        }
        if grant[0] != 1 {
            bytes[78 + grant.len() - 1] = 0;
            assert_eq!(
                parse(RecordKind::Cover, &bytes),
                RecordDecodeError::InvalidSigner
            );
        }
    }
}

/// Re-encodes framed fields and trailer bytes; opaque bodies stay exact.
fn reencode(
    kind: RecordKind,
    bytes: &[u8],
    cap: usize,
    operation: RecordOperation,
) -> Result<Vec<u8>, RecordDecodeError> {
    let envelope = open_record_for_operation(bytes, kind, 3, operation, cap)?;
    let body = envelope.body();
    let mut out = record_envelope(kind, 3, u64::try_from(body.len()).unwrap(), cap)?.to_vec();
    out.extend_from_slice(body);
    match kind.trailer_family() {
        TrailerFamily::Bound => {
            assert_eq!(open_bound_record(envelope)?, body);
        }
        TrailerFamily::Signed => {
            let signed = open_signed_record(envelope)?;
            out.extend_from_slice(
                &u64::try_from(signed.descriptors().len())
                    .unwrap()
                    .to_be_bytes(),
            );
            for descriptor in signed.descriptors() {
                out.push(descriptor.purpose);
                out.extend_from_slice(descriptor.principal.as_bytes());
                out.push(1);
                out.extend_from_slice(descriptor.key_id);
                out.push(u8::from(descriptor.grant_id.is_some()));
                out.extend_from_slice(descriptor.grant_id.unwrap_or_default());
            }
            for signature in signed.signatures() {
                out.extend_from_slice(signature);
            }
        }
        TrailerFamily::Custody => {
            let custody = open_custody_record(envelope)?;
            out.extend_from_slice(custody.checksum());
        }
    }
    Ok(out)
}

#[test]
fn registry_trailer_families_and_legacy_decode_are_preserved() {
    let expected = [
        (0x0b, RecordKind::FolderPart, TrailerFamily::Bound),
        (0x0c, RecordKind::FilePart, TrailerFamily::Bound),
        (0x0f, RecordKind::PlainPiece, TrailerFamily::Bound),
        (0x10, RecordKind::Birth, TrailerFamily::Signed),
        (0x11, RecordKind::VolumeRules, TrailerFamily::Bound),
        (0x12, RecordKind::NamespaceIdentity, TrailerFamily::Signed),
        (0x13, RecordKind::CustodyMarker, TrailerFamily::Custody),
        (0x14, RecordKind::AuthorityInventory, TrailerFamily::Custody),
        (0x15, RecordKind::OrderedBlock, TrailerFamily::Bound),
        (0x19, RecordKind::CardIdentity, TrailerFamily::Bound),
        (0x1a, RecordKind::RuleRow, TrailerFamily::Bound),
        (0x1d, RecordKind::DependencyRow, TrailerFamily::Bound),
        (0x1e, RecordKind::PackageFacts, TrailerFamily::Bound),
        (0x44, RecordKind::Slot, TrailerFamily::Bound),
        (0x45, RecordKind::Cover, TrailerFamily::Signed),
        (0x70, RecordKind::Grant, TrailerFamily::Bound),
        (0x7c, RecordKind::Setting, TrailerFamily::Bound),
        (0x84, RecordKind::PathRow, TrailerFamily::Bound),
        (0xaf, RecordKind::FactRow, TrailerFamily::Bound),
    ];
    for (tag, kind, family) in expected {
        assert_eq!(kind as u8, tag);
        assert_eq!(RecordKind::from_tag(tag), Ok(kind));
        assert_eq!(kind.trailer_family(), family);
    }

    let (object_type, mut cursor) = open_envelope(&LEGACY_V1_BIN_TABLE).unwrap();
    assert_eq!(object_type, ObjectType::BinTable);
    assert_eq!(cursor.take(2).unwrap(), b"\xaa\xbb");
    assert_eq!(cursor.finish(), Ok(()));
    assert_eq!(
        open_envelope(b"GRANARY\x00\x09\x03").unwrap_err(),
        DecodeError::UnknownVersion { version: 3 }
    );
    assert!(open_envelope(&ORDINARY_RULES).is_err());
    assert_eq!(
        open_record_for_operation(
            &LEGACY_V1_BIN_TABLE,
            RecordKind::VolumeRules,
            3,
            RecordOperation::Read,
            LEGACY_V1_BIN_TABLE.len(),
        )
        .unwrap_err(),
        RecordDecodeError::UnknownVersion { version: 1 }
    );
}

#[test]
fn bound_encoder_checks_kind_reservation_and_cap() {
    const CAP: usize = HEADER_LEN + 1;
    let encode = |kind, cap, body: &[u8]| {
        encode_bound_record(kind, cap, |bytes| bytes.extend_from_slice(body))
    };
    let mut expected = b"GRANARY\0\x7c\x03\x07\0\0\0\0\0\0\0\x01".to_vec();
    expected.push(0xa5);
    assert_eq!(encode(RecordKind::Setting, CAP, &[0xa5]), Ok(expected));
    assert_eq!(
        encode(RecordKind::Setting, CAP, &[0xa5; 2]),
        Err(RecordDecodeError::TooLarge)
    );
    assert_eq!(
        encode(RecordKind::Setting, usize::MAX, &[0xa5]),
        Err(RecordDecodeError::AllocationFailed)
    );
    for (kind, got) in [
        (RecordKind::Birth, TrailerFamily::Signed),
        (RecordKind::CustodyMarker, TrailerFamily::Custody),
    ] {
        assert_eq!(
            encode(kind, CAP, &[0xa5]),
            Err(RecordDecodeError::WrongTrailerFamily {
                expected: TrailerFamily::Bound,
                got
            })
        );
    }
}

#[test]
fn bound_dispatch_rejects_signed_and_custody_openers() {
    for operation in ALL_OPERATIONS {
        let bound = open_record_for_operation(
            &CARD_IDENTITY_BYTES,
            RecordKind::CardIdentity,
            3,
            operation,
            CARD_IDENTITY_BYTES.len(),
        )
        .unwrap();
        assert_eq!(open_bound_record(bound), Ok(b"\x01\x02\x03".as_slice()));
        assert_eq!(
            open_custody_record(bound).unwrap_err(),
            RecordDecodeError::WrongTrailerFamily {
                expected: TrailerFamily::Custody,
                got: TrailerFamily::Bound,
            }
        );
        assert_eq!(
            open_signed_record(bound).unwrap_err(),
            RecordDecodeError::UnsignedKind
        );

        let path_row = open_record_for_operation(
            &PATH_ROW_BYTES,
            RecordKind::PathRow,
            3,
            operation,
            PATH_ROW_BYTES.len(),
        )
        .unwrap();
        assert_eq!(open_bound_record(path_row), Ok(b"\x00\x00".as_slice()));
    }
}

#[test]
fn namespace_identity_dispatch_enforces_signed_trailer_and_provisioner() {
    for operation in ALL_OPERATIONS {
        let envelope = open_record_for_operation(
            NAMESPACE_IDENTITY_BYTES,
            RecordKind::NamespaceIdentity,
            3,
            operation,
            NAMESPACE_IDENTITY_BYTES.len(),
        )
        .unwrap();
        assert_eq!(
            open_bound_record(envelope).unwrap_err(),
            RecordDecodeError::WrongTrailerFamily {
                expected: TrailerFamily::Bound,
                got: TrailerFamily::Signed,
            }
        );
        assert_eq!(
            open_custody_record(envelope).unwrap_err(),
            RecordDecodeError::WrongTrailerFamily {
                expected: TrailerFamily::Custody,
                got: TrailerFamily::Signed,
            }
        );
        let signed = open_signed_record(envelope).unwrap();
        assert_eq!(signed.signed_prefix(), &NAMESPACE_IDENTITY_BYTES[..80]);
        assert_eq!(signed.signatures(), &[[0x33; 64]]);
        assert_eq!(signed.descriptors().len(), 1);
        assert_eq!(signed.descriptors()[0].purpose, 0x0f);
        assert_eq!(signed.descriptors()[0].principal.as_bytes(), &[0x14; 16]);
        assert_eq!(signed.descriptors()[0].key_id, &[0x22; 32]);
        assert_eq!(signed.descriptors()[0].grant_id, None);
    }

    let mut wrong_purpose = NAMESPACE_IDENTITY_BYTES.to_vec();
    wrong_purpose[29] = 0x01;
    let envelope = open_record_for_operation(
        &wrong_purpose,
        RecordKind::NamespaceIdentity,
        3,
        RecordOperation::Read,
        wrong_purpose.len(),
    )
    .unwrap();
    assert_eq!(
        open_signed_record(envelope).unwrap_err(),
        RecordDecodeError::InvalidSigner
    );

    let mut two_signers = NAMESPACE_IDENTITY_BYTES[..80].to_vec();
    two_signers[28] = 2;
    two_signers.extend_from_slice(&NAMESPACE_IDENTITY_BYTES[29..80]);
    two_signers[81] = 0x15;
    two_signers.extend_from_slice(&[0x33; 128]);
    let envelope = open_record_for_operation(
        &two_signers,
        RecordKind::NamespaceIdentity,
        3,
        RecordOperation::Read,
        two_signers.len(),
    )
    .unwrap();
    assert_eq!(
        open_signed_record(envelope).unwrap_err(),
        RecordDecodeError::SignerCount
    );
}

#[test]
fn birth_and_cover_refuse_provisioner_purpose() {
    for kind in [RecordKind::Birth, RecordKind::Cover] {
        let mut bytes = synthetic_signed(1, None);
        bytes[8] = kind as u8;
        bytes[27] = PROVISIONER_PURPOSE;
        let envelope =
            open_record_for_operation(&bytes, kind, 3, RecordOperation::Read, bytes.len()).unwrap();
        assert_eq!(
            open_signed_record(envelope).unwrap_err(),
            RecordDecodeError::InvalidSigner,
            "{kind:?} accepted provisioner purpose"
        );
    }
}

#[test]
fn custody_dispatch_enforces_checksum_width_and_trailer_family() {
    assert_eq!(CUSTODY_CHECKSUM_CONTEXT, "granary storage custody marker");
    let cases = [
        (
            RecordKind::CustodyMarker,
            CUSTODY_MARKER_BYTES,
            b"\x01\x02\x03\x04".as_slice(),
            [0x5a; 32],
            23_usize,
        ),
        (
            RecordKind::AuthorityInventory,
            AUTHORITY_INVENTORY_BYTES.as_slice(),
            b"\x09\x0a".as_slice(),
            [0x6b; 32],
            21_usize,
        ),
    ];
    for operation in ALL_OPERATIONS {
        for (kind, bytes, expected_body, expected_checksum, prefix_len) in cases {
            let envelope =
                open_record_for_operation(bytes, kind, 3, operation, bytes.len()).unwrap();
            assert_eq!(envelope.body(), expected_body);
            let custody = open_custody_record(envelope).unwrap();
            assert_eq!(custody.authenticated_prefix(), &bytes[..prefix_len]);
            assert_eq!(custody.checksum(), &expected_checksum);
            assert_eq!(
                open_bound_record(envelope).unwrap_err(),
                RecordDecodeError::WrongTrailerFamily {
                    expected: TrailerFamily::Bound,
                    got: TrailerFamily::Custody,
                }
            );
            assert_eq!(
                open_signed_record(envelope).unwrap_err(),
                RecordDecodeError::WrongTrailerFamily {
                    expected: TrailerFamily::Signed,
                    got: TrailerFamily::Custody,
                }
            );
        }
    }

    assert_eq!(
        open_record_for_operation(
            &CUSTODY_MARKER_BYTES[..54],
            RecordKind::CustodyMarker,
            3,
            RecordOperation::Read,
            55,
        )
        .unwrap_err(),
        RecordDecodeError::Decode(DecodeError::Truncated)
    );
    let mut custody_trailing = CUSTODY_MARKER_BYTES.to_vec();
    custody_trailing.push(0);
    assert_eq!(
        open_record_for_operation(
            &custody_trailing,
            RecordKind::CustodyMarker,
            3,
            RecordOperation::Read,
            custody_trailing.len(),
        )
        .unwrap_err(),
        RecordDecodeError::Decode(DecodeError::TrailingBytes { remaining: 1 })
    );
}

/// Refuses reserved outer record kinds across all defined flag bits (`0x00..=0x07`)
/// and rejects unknown flag bits as invalid flags.
#[test]
fn reserved_record_kinds_refuse_as_unsupported_feature() {
    for operation in ALL_OPERATIONS {
        for (template, tag) in [(RESERVED_RECORD_0D, 0x0d), (RESERVED_RECORD_0E, 0x0e)] {
            for flags in 0..=OPERATION_FLAGS {
                let mut bytes = template;
                bytes[10] = flags;
                assert_eq!(
                    open_record_for_operation(
                        &bytes,
                        RecordKind::FolderPart,
                        3,
                        operation,
                        bytes.len(),
                    )
                    .unwrap_err(),
                    RecordDecodeError::UnsupportedFeature {
                        feature: FeatureId::ReservedRecordKind(tag),
                        operation,
                    },
                    "tag {tag:#04x}, flags {flags:#04x}, {operation}"
                );
            }
        }
    }

    let mut bad_reserved_flags = RESERVED_RECORD_0D;
    bad_reserved_flags[10] = 0x08;
    assert_eq!(
        open_record_for_operation(
            &bad_reserved_flags,
            RecordKind::FolderPart,
            3,
            RecordOperation::Read,
            bad_reserved_flags.len(),
        )
        .unwrap_err(),
        RecordDecodeError::InvalidFlags { flags: 0x08 }
    );
}

/// Checks feature ID set counts, zero IDs, duplicate and descending order,
/// and operation refusal.
#[test]
fn feature_id_sets_check_identity_and_operation() {
    let empty_ids: [u8; 8] = [0; 8];
    let one_id: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    let zero_id: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let dup_ids: [u8; 24] = [
        0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2,
    ];
    let desc_ids: [u8; 24] = [
        0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1,
    ];
    for operation in ALL_OPERATIONS {
        let mut cursor = Cursor::new(&empty_ids);
        assert_eq!(take_required_feature_ids(&mut cursor, operation), Ok(()));
        assert_eq!(cursor.finish(), Ok(()));

        let mut cursor = Cursor::new(&one_id);
        assert_eq!(
            take_required_feature_ids(&mut cursor, operation),
            Err(RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::Number(1),
                operation,
            })
        );
    }
    assert_eq!(
        take_required_feature_ids(&mut Cursor::new(&zero_id), RecordOperation::Read),
        Err(RecordDecodeError::Decode(DecodeError::Invalid {
            what: "feature id",
        }))
    );
    for out_of_order in [&dup_ids, &desc_ids] {
        assert_eq!(
            take_required_feature_ids(&mut Cursor::new(out_of_order), RecordOperation::Read),
            Err(RecordDecodeError::Decode(DecodeError::Invalid {
                what: "feature id order",
            }))
        );
    }
}

#[test]
fn record_extensions_preserve_optional_bytes_and_refuse_required_entries() {
    let mut empty_cursor = Cursor::new(&EMPTY_EXTENSIONS);
    let empty = Extensions::take(&mut empty_cursor, 3, RecordOperation::Read).unwrap();
    assert_eq!(empty_cursor.finish(), Ok(()));
    assert!(empty.items.is_empty());
    assert_eq!(empty.raw, &EMPTY_EXTENSIONS);

    assert_eq!(
        Extensions::take(
            &mut Cursor::new(EXT_0D_DECIDE_ONLY),
            3,
            RecordOperation::Decide,
        )
        .unwrap_err(),
        RecordDecodeError::UnsupportedFeature {
            feature: FeatureId::ExtensionKind(0x0d),
            operation: RecordOperation::Decide,
        }
    );

    for operation in [RecordOperation::Read, RecordOperation::Delete] {
        let mut cursor = Cursor::new(EXT_0D_DECIDE_ONLY);
        let preserved = Extensions::take(&mut cursor, 3, operation).unwrap();
        assert_eq!(cursor.finish(), Ok(()));
        assert_eq!(preserved.raw, EXT_0D_DECIDE_ONLY);
        assert_eq!(preserved.items.len(), 1);
        assert_eq!(preserved.items[0].kind, 0x0d);
        assert_eq!(preserved.items[0].grammar, 3);
        assert_eq!(preserved.items[0].flags, 2);
        assert_eq!(preserved.items[0].payload, b"\xde\xad");
        assert_eq!(preserved.items[0].raw, &EXT_0D_DECIDE_ONLY[8..]);
    }

    assert_eq!(
        Extensions::take(
            &mut Cursor::new(&EMPTY_EXTENSIONS),
            2,
            RecordOperation::Read
        )
        .unwrap_err(),
        RecordDecodeError::UnknownVersion { version: 2 }
    );
    assert_eq!(
        Extensions::take(&mut Cursor::new(&EXT_BAD_GRAMMAR), 3, RecordOperation::Read).unwrap_err(),
        RecordDecodeError::UnknownVersion { version: 4 }
    );
    assert_eq!(
        Extensions::take(&mut Cursor::new(&EXT_BAD_FLAGS), 3, RecordOperation::Read).unwrap_err(),
        RecordDecodeError::InvalidFlags { flags: 0x08 }
    );
}

#[test]
fn extension_count_is_bounded() {
    let mut bytes = 16_u64.to_be_bytes().to_vec();
    for kind in 0..16 {
        bytes.extend_from_slice(&[kind, 3, 0]);
        write_bytes(&[], &mut |part| bytes.extend_from_slice(part));
    }
    let parsed = Extensions::take(&mut Cursor::new(&bytes), 3, RecordOperation::Read).unwrap();
    assert_eq!(parsed.items.len(), 16);
    assert_eq!(parsed.raw, bytes);
    bytes[7] = 17;
    bytes.extend_from_slice(&[16, 3, 0]);
    write_bytes(&[], &mut |part| bytes.extend_from_slice(part));
    assert_eq!(
        Extensions::take(&mut Cursor::new(&bytes), 3, RecordOperation::Read).unwrap_err(),
        DecodeError::CapExceeded {
            what: "extension count",
            got: 17,
            cap: 16
        }
        .into()
    );
}

#[test]
fn extension_payload_is_bounded() {
    let mut bytes = 1_u64.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0x20, 3, 0]);
    write_bytes(&vec![0xa5; 4096], &mut |part| bytes.extend_from_slice(part));
    let parsed = Extensions::take(&mut Cursor::new(&bytes), 3, RecordOperation::Read).unwrap();
    assert_eq!(parsed.items[0].payload, &bytes[19..]);
    assert_eq!(parsed.items[0].raw, &bytes[8..]);
    bytes[18] = 1;
    bytes.push(0xff);
    assert_eq!(
        Extensions::take(&mut Cursor::new(&bytes), 3, RecordOperation::Read).unwrap_err(),
        DecodeError::CapExceeded {
            what: "extension payload",
            got: 4097,
            cap: 4096
        }
        .into()
    );
}

#[test]
fn extension_kinds_must_increase() {
    let mut bytes = 2_u64.to_be_bytes().to_vec();
    for kind in [0xfe, 0xff] {
        bytes.extend_from_slice(&[kind, 3, 0]);
        write_bytes(&[], &mut |part| bytes.extend_from_slice(part));
    }
    assert_eq!(
        Extensions::take(&mut Cursor::new(&bytes), 3, RecordOperation::Read)
            .unwrap()
            .raw,
        bytes
    );
    for kind in [0xfe, 0xfd] {
        bytes[19] = kind;
        assert_eq!(
            Extensions::take(&mut Cursor::new(&bytes), 3, RecordOperation::Read).unwrap_err(),
            DecodeError::Invalid {
                what: "extension order"
            }
            .into(),
            "second kind {kind:#04x}"
        );
    }
}

/// Validates every extension frame before refusing an earlier required entry.
#[test]
fn extensions_validate_all_frames_before_refusing_required() {
    let mut bytes = 2_u64.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0x10, 3, 1]);
    write_bytes(&[], &mut |part| bytes.extend_from_slice(part));
    bytes.extend_from_slice(&[0x11, 3, 0]);
    write_bytes(&[], &mut |part| bytes.extend_from_slice(part));

    let mut cursor = Cursor::new(&bytes);
    assert_eq!(
        Extensions::take(&mut cursor, 3, RecordOperation::Read).unwrap_err(),
        RecordDecodeError::UnsupportedFeature {
            feature: FeatureId::ExtensionKind(0x10),
            operation: RecordOperation::Read,
        }
    );
    assert_eq!(cursor.finish(), Ok(()));

    let mut unsorted = bytes.clone();
    unsorted[19] = 0x10;
    assert_eq!(
        Extensions::take(&mut Cursor::new(&unsorted), 3, RecordOperation::Read).unwrap_err(),
        DecodeError::Invalid {
            what: "extension order",
        }
        .into()
    );

    let mut bad_flags = bytes.clone();
    bad_flags[21] = 0x08;
    assert_eq!(
        Extensions::take(&mut Cursor::new(&bad_flags), 3, RecordOperation::Read).unwrap_err(),
        RecordDecodeError::InvalidFlags { flags: 0x08 }
    );

    let mut truncated = bytes;
    truncated[29] = 1;
    assert_eq!(
        Extensions::take(&mut Cursor::new(&truncated), 3, RecordOperation::Read).unwrap_err(),
        DecodeError::Truncated.into()
    );
}

/// Enumerates the independent genesis children, including nonce-scoped leaf rows.
pub(crate) fn genesis_child_records() -> Vec<(RecordKind, &'static [u8])> {
    let mut examples = Vec::new();
    let mut children = CHILDREN;
    while !children.is_empty() {
        let kind = RecordKind::from_tag(children[8]).unwrap();
        let len =
            19 + usize::try_from(u64::from_be_bytes(children[11..19].try_into().unwrap())).unwrap();
        let (record, rest) = children.split_at(len);
        examples.push((kind, record));
        if kind == RecordKind::OrderedBlock && record[19] == 1 && record[37] == 0 {
            let mut rows = Cursor::new(&record[54..]);
            while rows.remaining() != 0 {
                let row_len = usize::try_from(rows.u64().unwrap()).unwrap();
                let row = rows.take(row_len).unwrap();
                examples.push((RecordKind::from_tag(row[8]).unwrap(), row));
            }
        }
        children = rest;
    }
    examples
}

/// Checks all genesis settings against the independent rows and then alters each ordinal.
#[test]
fn genesis_settings_must_match_the_complete_initial_list() {
    use std::convert::Infallible;

    use crate::lists::read::ListReadError;
    use crate::lists::{ListDecodeError, RecordScope, ScopedList, ScopedRowKind};
    use crate::root::VolumeSetting;

    let nonce = [0x21; 16];
    let blocks: std::collections::BTreeMap<_, _> = genesis_child_records()
        .into_iter()
        .filter(|(kind, _)| *kind == RecordKind::OrderedBlock)
        .map(|(_, bytes)| (hash_record(bytes, bytes.len()).unwrap(), bytes))
        .collect();
    // In the independent birth fixture the descriptor follows the empty copy-ID set.
    let list = ScopedList::decode(
        &BIRTH[868..910],
        RecordScope::BirthNonce(nonce),
        ScopedRowKind::Setting,
    )
    .unwrap();
    let rows: Vec<_> = list
        .rows(
            24,
            |hash, cap| {
                Ok::<_, Infallible>(blocks.get(&hash).copied().filter(|row| row.len() <= cap))
            },
            |bytes, _| {
                let row = VolumeSetting::decode(bytes)
                    .map_err(|err| ListReadError::Decode(ListDecodeError::Record(err)))?;
                assert_eq!(row.encode().as_deref(), Ok(bytes));
                Ok((row, row.code))
            },
            |left, right, _| Ok(left.cmp(right)),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), 24);
    assert_eq!(VolumeSetting::check_initial_settings(nonce, &rows), Ok(()));

    let mismatch = Err(DecodeError::Invalid {
        what: "initial volume settings",
    });
    for index in 0..rows.len() {
        let mut missing = rows.clone();
        missing.remove(index);
        assert_eq!(
            VolumeSetting::check_initial_settings(nonce, &missing),
            mismatch
        );

        let mut repeated = rows.clone();
        repeated[index] = rows[(index + 1) % rows.len()];
        assert_eq!(
            VolumeSetting::check_initial_settings(nonce, &repeated),
            mismatch
        );

        let mut exchanged = rows.clone();
        exchanged.swap(index, (index + 1) % rows.len());
        assert_eq!(
            VolumeSetting::check_initial_settings(nonce, &exchanged),
            mismatch
        );

        let mut changed = rows.clone();
        changed[index].value ^= 1;
        assert_eq!(
            VolumeSetting::check_initial_settings(nonce, &changed),
            mismatch
        );

        for code in [0, 24, u64::MAX] {
            let mut unknown = rows.clone();
            unknown[index].code = code;
            assert_eq!(
                VolumeSetting::check_initial_settings(nonce, &unknown),
                mismatch
            );
        }
    }
    let mut extra = rows.clone();
    extra.push(rows[0]);
    assert_eq!(
        VolumeSetting::check_initial_settings(nonce, &extra),
        mismatch
    );
    assert_eq!(
        VolumeSetting::check_initial_settings([0x22; 16], &rows),
        mismatch
    );

    let mut zero_nonce = rows.clone();
    for row in &mut zero_nonce {
        row.binding = RecordScope::BirthNonce([0; 16]);
    }
    assert_eq!(
        VolumeSetting::check_initial_settings([0; 16], &zero_nonce),
        Err(DecodeError::Invalid {
            what: "scoped list identity"
        })
    );

    let mut with_predecessor = rows;
    with_predecessor[0].predecessor =
        Some(Position::new(Line::new(0, [0x23; 16]).unwrap(), 0, 0).unwrap());
    assert_eq!(
        VolumeSetting::check_initial_settings(nonce, &with_predecessor),
        mismatch
    );
}

#[test]
fn record_byte_changes_are_canonical() {
    let head_covers = HEAD_GRANTS.map(|grant| synthetic_signed(1, Some(grant)));
    let mut examples = vec![
        (RecordKind::Birth, BIRTH),
        (RecordKind::Slot, SLOT),
        (RecordKind::Cover, COVER),
        (RecordKind::NamespaceIdentity, NAMESPACE_IDENTITY_BYTES),
        (RecordKind::CustodyMarker, CUSTODY_MARKER_BYTES),
        (RecordKind::AuthorityInventory, &AUTHORITY_INVENTORY_BYTES),
        (RecordKind::CardIdentity, &CARD_IDENTITY_BYTES),
        (RecordKind::PathRow, &PATH_ROW_BYTES),
    ];
    examples.extend(
        head_covers
            .iter()
            .map(|bytes| (RecordKind::Cover, bytes.as_slice())),
    );
    examples.extend(genesis_child_records());
    for (kind, bytes) in examples {
        for operation in ALL_OPERATIONS {
            let cap = bytes.len() + 1;
            assert_eq!(reencode(kind, bytes, cap, operation).unwrap(), bytes);
            for end in 0..bytes.len() {
                assert!(
                    reencode(kind, &bytes[..end], cap, operation).is_err(),
                    "{kind:?}, {operation}, cut at {end}"
                );
            }
            let mut changed = bytes.to_vec();
            for (offset, &original) in bytes.iter().enumerate() {
                for replacement in [
                    0,
                    1,
                    0x7f,
                    0x80,
                    0xff,
                    original.wrapping_add(1),
                    original.wrapping_sub(1),
                ] {
                    changed[offset] = replacement;
                    if let Ok(round_trip) = reencode(kind, &changed, cap, operation) {
                        assert_eq!(
                            round_trip, changed,
                            "{kind:?}, {operation}, byte {offset} set to {replacement:02x}"
                        );
                    }
                }
                changed[offset] = original;
            }
        }
    }
}

/// Checks the fixed position vectors and rejects noncanonical fields.
#[test]
fn common_position_bytes_are_canonical() {
    let line_bytes = [7_u64.to_be_bytes().as_slice(), &[0x51; 16]].concat();
    let pos_bytes = [&line_bytes[..], &12_u64.to_be_bytes(), &3_u64.to_be_bytes()].concat();
    let enclosing = [&[0][..], &pos_bytes].concat();
    let established = [&[1][..], &pos_bytes, &[0x30, 1], &[0x92; 32]].concat();
    let anchor = |generation: u64, kind| {
        [
            &[1][..],
            &generation.to_be_bytes(),
            &[0x51; 16],
            &[0; 16],
            &[kind, 1],
            &[0x92; 32],
        ]
        .concat()
    };
    let (birth, reset) = (anchor(0, 0x10), anchor(7, 0x51));
    let line = Line::new(7, [0x51; 16]).unwrap();
    let pos = Position::new(line, 12, 3).unwrap();
    assert_eq!(line.to_bytes().as_slice(), line_bytes);
    assert_eq!(pos.to_bytes().as_slice(), pos_bytes);
    for bytes in [&enclosing, &established, &birth, &reset] {
        let mut cursor = Cursor::new(bytes);
        let evidence = PositionEvidence::take(&mut cursor).unwrap();
        cursor.finish().unwrap();
        let mut actual = Vec::new();
        evidence.write(&mut |field| actual.extend_from_slice(field));
        assert_eq!(&actual, bytes);
        for cut in 0..bytes.len() {
            assert!(
                PositionEvidence::take(&mut Cursor::new(&bytes[..cut])).is_err(),
                "cut {cut}"
            );
        }
    }
    for (offset, replacement) in [(0, 2), (41, 0x10), (42, 2)] {
        let mut bad = established.clone();
        bad[offset] = replacement;
        assert!(
            PositionEvidence::take(&mut Cursor::new(&bad)).is_err(),
            "offset {offset}"
        );
    }
    let mut bad = enclosing.clone();
    bad[9..25].fill(0);
    assert!(
        PositionEvidence::take(&mut Cursor::new(&bad)).is_err(),
        "zero id"
    );
    for start in [25, 33] {
        let mut bad = enclosing.clone();
        bad[start..start + 8].fill(0);
        assert!(
            PositionEvidence::take(&mut Cursor::new(&bad)).is_err(),
            "zero at {start}"
        );
    }
    let max = Position::new(Line::new(u64::MAX, [1; 16]).unwrap(), u64::MAX, u64::MAX).unwrap();
    assert_eq!(Position::take(&mut Cursor::new(&max.to_bytes())), Ok(max));
}

/// Checks the custody checksum against exact received domain and body bytes.
#[test]
fn custody_checksum_binds_the_received_domain_and_body() {
    let prefix = &CUSTODY_MARKER_BYTES[..23];
    let checksum = blake3::derive_key("granary storage custody marker", prefix);
    let bytes = [prefix, &checksum].concat();
    let verifies = |bytes: &[u8], kind, domain| {
        open_record_for_operation(bytes, kind, 3, RecordOperation::Read, 55)
            .and_then(open_custody_record)
            .is_ok_and(|opened| {
                blake3::derive_key(domain, opened.authenticated_prefix()) == *opened.checksum()
            })
    };
    assert!(verifies(
        &bytes,
        RecordKind::CustodyMarker,
        CUSTODY_CHECKSUM_CONTEXT
    ));
    assert!(!verifies(
        &bytes,
        RecordKind::CustodyMarker,
        "other context"
    ));
    for offset in [9, 10, 18, 19, 22, 23, 54] {
        let mut damaged = bytes.clone();
        damaged[offset] ^= 1;
        assert!(
            !verifies(
                &damaged,
                RecordKind::CustodyMarker,
                CUSTODY_CHECKSUM_CONTEXT
            ),
            "offset {offset}"
        );
    }
    let mut other_kind = bytes.clone();
    other_kind[8] = 0x14;
    assert!(!verifies(
        &other_kind,
        RecordKind::AuthorityInventory,
        CUSTODY_CHECKSUM_CONTEXT
    ));
}

#[test]
fn record_encoder_frames_any_kind_within_the_cap() {
    let body = b"body";
    let cap = 23;
    let write_body = |bytes: &mut Vec<u8>| {
        bytes.extend_from_slice(body);
        Ok(())
    };
    for (kind, tag) in [
        (RecordKind::Birth, 0x10),
        (RecordKind::Slot, 0x44),
        (RecordKind::CustodyMarker, 0x13),
    ] {
        let encoded = encode_record(kind, cap, write_body).unwrap();
        assert_eq!(&encoded[..8], b"GRANARY\0");
        assert_eq!(
            &encoded[8..],
            &[tag, 3, 7, 0, 0, 0, 0, 0, 0, 0, 4, b'b', b'o', b'd', b'y']
        );
        assert_eq!(
            encode_record(kind, cap - 1, write_body),
            Err(RecordDecodeError::TooLarge)
        );
    }
    assert_eq!(
        encode_bound_record(RecordKind::Birth, cap, |_| panic!(
            "writer called for signed kind"
        )),
        Err(RecordDecodeError::WrongTrailerFamily {
            expected: TrailerFamily::Bound,
            got: TrailerFamily::Signed
        })
    );
    assert_eq!(
        encode_record(RecordKind::Birth, usize::MAX, |_| panic!(
            "writer called after reservation failure"
        )),
        Err(RecordDecodeError::AllocationFailed)
    );
    assert_eq!(
        encode_record(RecordKind::Birth, cap, |_| Err(
            DecodeError::Truncated.into()
        )),
        Err(DecodeError::Truncated.into())
    );
}

#[test]
fn birth_codec_matches_store_fixture_and_names_its_rules() {
    use crate::root::Birth;

    let (birth, _, _) = Birth::decode(BIRTH, RecordOperation::Read).unwrap();
    assert_eq!(birth.encode(RecordOperation::Read).unwrap(), BIRTH[..1108]);
    assert_eq!(birth.line.generation(), 0);
    let (_, rules) = genesis_child_records()
        .into_iter()
        .find(|(kind, _)| *kind == RecordKind::VolumeRules)
        .unwrap();
    assert_eq!(birth.rules, hash_record(rules, 30).unwrap());

    let mut authority = Vec::new();
    birth.offline.write(&mut authority);
    assert_eq!(authority, BIRTH[474..571]);
    assert_eq!(birth.offline.encoded_len(), 97);
}
