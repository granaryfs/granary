// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Tests for alpha root framing, signing boundaries and header validation.

use super::*;
use crate::root::{Timestamp, VolumeName};
use crate::sheaf::PRESENCE_PRESENT;

const ALPHA_CASES: [(SignatureSuite, u8, u8, usize, usize, usize); 2] = [
    (SignatureSuite::Mldsa87, 1, 3, 2592, 4627, 7761),
    (SignatureSuite::Mldsa87P384, 2, 5, 2689, 4723, 7954),
];

/// Returns a fixed first-version vector with synthetic evidence.
pub(crate) fn alpha_vector(suite: u8) -> Vec<u8> {
    match suite {
        1 => include_bytes!("../../../fuzz/corpus/root_decode/seed-alpha-standard").to_vec(),
        2 => include_bytes!("../../../fuzz/corpus/root_decode/seed-alpha-hybrid").to_vec(),
        _ => panic!("no alpha vector for suite {suite}"),
    }
}

#[test]
fn alpha_fixed_vectors_round_trip_and_borrow_received_bytes() {
    for (suite, tag, alg, key_len, sig_len, _) in ALPHA_CASES {
        let bytes = alpha_vector(tag);
        let decoded = decode_root(&bytes).expect("alpha vector decodes");
        let doc = &decoded.doc;
        assert_eq!(doc.header.volume.as_str(), "v");
        assert_eq!(doc.header.seq, 1);
        assert_eq!(doc.header.parent, None);
        assert_eq!(doc.header.writer_uuid, [0x11; 16]);
        assert_eq!(doc.header.epoch, 2);
        assert_eq!(doc.header.timestamp, Timestamp { secs: -3, nanos: 4 });
        assert_eq!(doc.header.chunker_spec, "c");
        assert_eq!(
            doc.header.manifest_root.to_bytes(),
            [vec![1], vec![0x55; 32]].concat().as_slice()
        );
        assert_eq!(
            doc.header.binmap_index.to_bytes(),
            [vec![1], vec![0x66; 32]].concat().as_slice()
        );
        assert_eq!(
            doc.header.sheaf_head.to_bytes(),
            [vec![1], vec![0x77; 32]].concat().as_slice()
        );
        assert_eq!(doc.suite, suite);
        assert_eq!(doc.fingerprint.algorithm() as u8, alg);
        assert_eq!(doc.fingerprint.digest(), &[0x88; 32]);
        assert_eq!(doc.public_key, vec![0x99; key_len]);
        assert_eq!(doc.signature, vec![0xaa; sig_len]);
        assert!(std::ptr::eq(
            decoded.signed_prefix,
            std::ptr::from_ref(&bytes[..193])
        ));
        assert!(std::ptr::eq(
            doc.public_key,
            std::ptr::from_ref(&bytes[193..193 + key_len])
        ));
        assert!(std::ptr::eq(
            doc.signature,
            std::ptr::from_ref(&bytes[193 + key_len..])
        ));
        assert_eq!(decoded.id(), GrainId::of(&bytes));
        assert_eq!(
            signing_prefix_of(&doc.header, doc.suite, doc.fingerprint).unwrap(),
            &bytes[..193]
        );
        assert_eq!(encode_root(doc).unwrap(), bytes);

        let mut changed = bytes.clone();
        *changed.last_mut().unwrap() ^= 1;
        let altered = decode_root(&changed).unwrap();
        assert_eq!(altered.signed_prefix, decoded.signed_prefix);
        assert_ne!(altered.id(), decoded.id());
    }
}

#[test]
fn alpha_rejects_invalid_selectors_and_zero_key_id() {
    for (_, tag, alg, _, _, _) in ALPHA_CASES {
        let mut bytes = alpha_vector(tag);
        for pair in [
            [0, alg],
            [0xf0, alg],
            [0xff, alg],
            [tag, 0],
            [tag, 1],
            [tag, 2],
            [tag, 4],
            [tag, 6],
            [tag, 0xff],
            [3 - tag, alg],
        ] {
            bytes[159..161].copy_from_slice(&pair);
            assert!(
                matches!(
                    decode_root(&bytes),
                    Err(DecodeAlphaRootError::Decode(DecodeError::Invalid { .. }))
                ),
                "{pair:02x?}"
            );
        }
        bytes[159..161].copy_from_slice(&[tag, alg]);
        bytes[161..193].fill(0);
        assert!(matches!(
            decode_root(&bytes),
            Err(DecodeAlphaRootError::Decode(DecodeError::Invalid { .. }))
        ));
    }
}

#[test]
fn alpha_rejects_truncated_and_surplus_frames() {
    for (_, tag, _, _, _, _) in ALPHA_CASES {
        let mut bytes = alpha_vector(tag);
        for end in 0..bytes.len() {
            assert!(
                matches!(
                    decode_root(&bytes[..end]),
                    Err(DecodeAlphaRootError::Decode(DecodeError::Truncated))
                ),
                "length {end}"
            );
        }
        bytes.push(0);
        assert!(matches!(
            decode_root(&bytes),
            Err(DecodeAlphaRootError::Decode(DecodeError::TrailingBytes {
                remaining: 1
            }))
        ));
    }
}

#[test]
fn alpha_rejects_invalid_shared_header_fields() {
    let good = alpha_vector(1);
    // A present parent includes a complete reference before the writer UUID.
    let parent = [&[PRESENCE_PRESENT], &good[59..92]].concat();
    let zero_with_parent = [&[0], parent.as_slice()].concat();
    let parent_seq = "root parent/seq cross-rule (parent absent iff seq == 1)";
    for (range, field, what) in [
        (10..12, &[0][..], "root volume_name empty"),
        (11..12, b"V", "root volume_name byte (DNS-1123: [a-z0-9-])"),
        (19..21, &zero_with_parent, "root seq zero"),
        (19..20, &[2], parent_seq),
        (20..21, &parent, parent_seq),
        (20..21, &[2], "root parent presence byte"),
        (53..54, &[0xff], "timestamp nanos (>= 1e9)"),
        (57..59, &[0], "root chunker_spec empty"),
        (58..59, &[0xff], "root chunker_spec (invalid UTF-8)"),
        (59..60, &[2], "root manifest_root grain id"),
        (92..93, &[1], "reserved metadata_root presence"),
        (93..94, &[2], "root binmap_index grain id"),
        (126..127, &[2], "root sheaf_head grain id"),
    ] {
        let mut bytes = good.clone();
        drop(bytes.splice(range, field.iter().copied()));
        assert_eq!(
            decode_root(&bytes).unwrap_err(),
            DecodeAlphaRootError::Decode(DecodeError::Invalid { what }),
        );
    }
}

#[test]
fn alpha_encoder_checks_header_selector_and_evidence_lengths() {
    let bytes = alpha_vector(1);
    let decoded = decode_root(&bytes).unwrap();
    let doc = decoded.doc;
    let mut bad = doc.clone();
    bad.header.seq = 0;
    assert_eq!(
        encode_root(&bad),
        Err(EncodeAlphaRootError::Header(EncodeRootError::SeqZero))
    );
    bad.header = doc.header.clone();
    bad.suite = SignatureSuite::Mldsa87P384;
    assert_eq!(
        signing_prefix_of(&bad.header, bad.suite, bad.fingerprint),
        Err(EncodeAlphaRootError::AlgorithmMismatch)
    );
    bad.suite = doc.suite;
    bad.public_key = &doc.public_key[1..];
    assert_eq!(encode_root(&bad), Err(EncodeAlphaRootError::EvidenceLength));
    bad.public_key = doc.public_key;
    bad.signature = &doc.signature[1..];
    assert_eq!(encode_root(&bad), Err(EncodeAlphaRootError::EvidenceLength));
}

#[test]
fn alpha_maxima_and_sequence_head_policy_are_independent() {
    for (_, tag, _, _, _, frame_max) in ALPHA_CASES {
        let bytes = alpha_vector(tag);
        let mut doc = decode_root(&bytes).unwrap().doc;
        doc.header.volume = VolumeName::new("v".repeat(63)).unwrap();
        doc.header.chunker_spec = "c".repeat(255);
        doc.header.parent = Some(GrainId::of(b"parent"));
        for seq in [u64::MAX - 1, u64::MAX] {
            doc.header.seq = seq;
            let frame = encode_root(&doc).unwrap();
            assert_eq!(frame.len(), frame_max);
            let decoded = decode_root(&frame).unwrap();
            assert_eq!(decoded.signed_prefix.len(), 542);
            assert_eq!(decoded.doc, doc);
            assert_eq!(crate::rootstore::is_reserved_seq(seq), seq == u64::MAX);
        }
    }
    assert_eq!(ROOT_MAX_BYTES, 65_536);
}

#[test]
fn decode_alpha_root_error_exposes_underlying_decode_source() {
    use std::error::Error as _;

    assert!(DecodeAlphaRootError::LegacyFormat.source().is_none());
    let wrapped = DecodeAlphaRootError::Decode(DecodeError::Truncated);
    let source = wrapped
        .source()
        .expect("Decode variant must expose DecodeError as source");
    assert_eq!(
        source.downcast_ref::<DecodeError>(),
        Some(&DecodeError::Truncated)
    );
}
