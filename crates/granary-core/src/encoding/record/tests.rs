// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::encoding::hex;

const BIRTH: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/birth.bin");
const SLOT: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/slot.bin");
const COVER: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/cover.bin");
const CHILDREN: &[u8] =
    include_bytes!("../../../../granary-store/src/crypto/tests/genesis/fixtures/children.bin");
const ORDINARY_RULES: [u8; 30] = *b"GRANARY\x00\x11\x03\x07\x00\x00\x00\x00\x00\x00\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const HEAD_GRANTS: [&[u8]; 3] = [
    b"\x00\0\0\0\0\0\0\0\x01",
    b"\x01\x01hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh",
    b"\x02\x01hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh\0\0\0\0\0\0\0\x01",
];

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
            0x0b | 0x0c | 0x0f | 0x10 | 0x15 | 0x1a | 0x1d | 0x1e | 0x44 | 0x45 | 0x70 | 0x7c
            | 0xaf => {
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

/// Re-encodes framed fields and signer descriptors; opaque bodies stay exact.
fn reencode(kind: RecordKind, bytes: &[u8], cap: usize) -> Result<Vec<u8>, RecordDecodeError> {
    let envelope = open_record_envelope(bytes, kind, 3, 1, cap)?;
    let body = envelope.body();
    let mut out = record_envelope(kind, 3, u64::try_from(body.len()).unwrap(), cap)?.to_vec();
    out.extend_from_slice(body);
    if matches!(kind, RecordKind::Birth | RecordKind::Cover) {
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
    Ok(out)
}

#[test]
fn record_byte_changes_are_canonical() {
    let head_covers = HEAD_GRANTS.map(|grant| synthetic_signed(1, Some(grant)));
    let mut examples = vec![
        (RecordKind::Birth, BIRTH),
        (RecordKind::Slot, SLOT),
        (RecordKind::Cover, COVER),
    ];
    examples.extend(
        head_covers
            .iter()
            .map(|bytes| (RecordKind::Cover, bytes.as_slice())),
    );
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
    for (kind, bytes) in examples {
        let cap = bytes.len() + 1;
        assert_eq!(reencode(kind, bytes, cap).unwrap(), bytes);
        for end in 0..bytes.len() {
            assert!(
                reencode(kind, &bytes[..end], cap).is_err(),
                "{kind:?}, cut at {end}"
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
                if let Ok(round_trip) = reencode(kind, &changed, cap) {
                    assert_eq!(
                        round_trip, changed,
                        "{kind:?}, byte {offset} set to {replacement:02x}"
                    );
                }
            }
            changed[offset] = original;
        }
    }
}
