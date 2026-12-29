// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::error::Error;

use crate::encoding::record::RecordDecodeError;

use super::*;

const PIECE_Z: &[u8; 20] = b"GRANARY\0\x0f\x03\x07\0\0\0\0\0\0\0\x01z";
#[rustfmt::skip]
const LEAF: &[u8; 93] = &[
    // Envelope: magic, kind, version, flags and 74 body bytes.
    b'G', b'R', b'A', b'N', b'A', b'R', b'Y', 0, 0x0c, 3, 7, 0, 0, 0, 0, 0, 0, 0, 74,
    // Height.
    0,
    // Total bytes.
    0, 0, 0, 0, 0, 0, 0, 2,
    // Total pieces.
    0, 0, 0, 0, 0, 0, 0, 2,
    // Row count.
    0, 0, 0, 0, 0, 0, 0, 1,
    // Piece ID: tag and digest of PIECE_Z.
    1, 0x6a, 0xc7, 0xee, 0xaa, 0x5c, 0xe9, 0xbb, 0x75, 0xfe, 0x6c, 0xcc, 0x58, 0x57, 0x7e, 0x0f,
    0x09, 0x1b, 0x82, 0xb5, 0x4c, 0x70, 0x71, 0xd0, 0x58, 0xbd, 0xc7, 0x2a, 0x09, 0x47, 0x55, 0xaa,
    0xeb,
    // Piece length.
    0, 0, 0, 0, 0, 0, 0, 1,
    // Repeat count.
    0, 0, 0, 0, 0, 0, 0, 2,
];
#[rustfmt::skip]
const UPPER: &[u8; 93] = &[
    // Envelope: magic, kind, version, flags and 74 body bytes.
    b'G', b'R', b'A', b'N', b'A', b'R', b'Y', 0, 0x0c, 3, 7, 0, 0, 0, 0, 0, 0, 0, 74,
    // Height.
    1,
    // Total bytes.
    0, 0, 0, 0, 0, 0, 0, 2,
    // Total pieces.
    0, 0, 0, 0, 0, 0, 0, 2,
    // Row count.
    0, 0, 0, 0, 0, 0, 0, 1,
    // Child ID: tag and digest of LEAF.
    1, 0xdb, 0x54, 0x4d, 0xd4, 0xdc, 0x3d, 0x83, 0x41, 0xcf, 0x3b, 0xa5, 0x57, 0x54, 0xbd, 0x0c,
    0xd4, 0x67, 0xc4, 0x50, 0x19, 0x7e, 0x1a, 0x43, 0xe3, 0x08, 0xf1, 0xed, 0xeb, 0x7f, 0x2b, 0x47,
    0xf9,
    // Child bytes.
    0, 0, 0, 0, 0, 0, 0, 2,
    // Child pieces.
    0, 0, 0, 0, 0, 0, 0, 2,
];

/// Pins both file part forms and their saved replay inputs.
#[test]
fn file_part_matches_forms_bytes() {
    assert_eq!(
        LEAF,
        include_bytes!("../../../fuzz/corpus/list_parts_decode/leaf-repeat")
    );
    assert_eq!(
        UPPER,
        include_bytes!("../../../fuzz/corpus/list_parts_decode/upper-unary")
    );
    let totals = FileTotals {
        byte_count: 2,
        piece_count: 2,
    };
    let leaf = FilePart::Leaf(vec![FileRow {
        id: GrainId::of(PIECE_Z),
        length: 1,
        repeat_count: 2,
    }]);
    let upper = FilePart::Upper {
        height: 1,
        rows: vec![FileChild {
            id: GrainId::of(LEAF),
            totals,
        }],
    };
    for (part, expected) in [(leaf, LEAF), (upper, UPPER)] {
        assert_eq!(part.encode().unwrap(), expected);
        assert_eq!(FilePart::decode(expected), Ok(part));
    }
}

/// Compares piece verification against framed and raw identities and lengths.
#[test]
fn piece_identity_uses_the_virtual_envelope() {
    let header = record_envelope(RecordKind::PlainPiece, 3, 1, 2_097_171).unwrap();
    assert_eq!(header, PIECE_Z[..19]);
    let framed_id = GrainId::of(PIECE_Z);
    let raw_id = GrainId::of(b"z");
    assert_ne!(
        raw_id, framed_id,
        "legacy raw identity must refuse the framed id"
    );
    assert_eq!(hash_piece(b"z"), Ok(framed_id));
    assert_eq!(verify_piece(b"z", framed_id, 1), Ok(()));
    assert_eq!(
        verify_piece(b"z", raw_id, 1),
        Err(ListDecodeError::PieceIdMismatch)
    );
    assert_eq!(
        verify_piece(b"z", framed_id, 2),
        Err(ListDecodeError::PieceLengthMismatch)
    );
    assert_eq!(
        verify_piece(b"x", framed_id, 1),
        Err(ListDecodeError::PieceIdMismatch)
    );
}

/// Checks the maximum payload and isolates the empty and oversized payload errors.
#[test]
fn piece_payload_bounds_are_exact() {
    let bytes = vec![0; 2_097_153];
    let id = hash_piece(&bytes[..2_097_152]).unwrap();
    assert_eq!(verify_piece(&bytes[..2_097_152], id, 2_097_152), Ok(()));
    for (payload, length) in [(&[][..], 0), (bytes.as_slice(), 2_097_153)] {
        assert_eq!(
            (hash_piece(payload), verify_piece(payload, id, length)),
            (
                Err(ListEncodeError::PieceLength),
                Err(ListDecodeError::InvalidValue(ListEncodeError::PieceLength)),
            ),
            "payload length {length}"
        );
    }
}

/// Checks exact frame, row count and height limits on the paths that can reach them.
#[test]
fn file_part_row_height_and_byte_caps_are_exact() {
    let rows: Vec<_> = (0u64..2_049)
        .map(|index| FileRow {
            id: GrainId::of(&index.to_be_bytes()),
            length: 2_097_152,
            repeat_count: 1,
        })
        .collect();
    let full = FilePart::Leaf(rows[..2_048].to_vec());
    let wire = full.encode().unwrap();
    assert_eq!(wire.len(), 100_396);
    assert_eq!(FilePart::decode(&wire), Ok(full));
    assert_eq!(
        FilePart::decode(&[wire, vec![0]].concat()),
        Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
    );
    let mut over_count = *LEAF;
    over_count[36..44].copy_from_slice(&2_049u64.to_be_bytes());
    // A complete 2,049-row frame would hit the byte cap before the row-count check.
    assert_eq!(
        (FilePart::decode(&over_count), FilePart::Leaf(rows).encode()),
        (
            Err(ListDecodeError::InvalidValue(ListEncodeError::RowCount)),
            Err(ListEncodeError::RowCount),
        ),
        "one row over the cap"
    );

    let mut high = *UPPER;
    high[19] = 15;
    let part = FilePart::decode(&high).unwrap();
    assert_eq!(part.encode().unwrap(), high);
    let FilePart::Upper { height, rows } = part else {
        unreachable!("the height-15 part is an upper part");
    };
    assert_eq!(height, 15);
    high[19] = 16;
    assert_eq!(
        (
            FilePart::decode(&high),
            FilePart::Upper {
                height: 16,
                rows: rows.clone()
            }
            .encode()
        ),
        (
            Err(ListDecodeError::InvalidValue(ListEncodeError::Height)),
            Err(ListEncodeError::Height),
        ),
        "height 16"
    );
    assert_eq!(
        FilePart::Upper { height: 0, rows }.encode(),
        Err(ListEncodeError::Height)
    );

    let mut empty = LEAF[..44].to_vec();
    empty[11..19].copy_from_slice(&25u64.to_be_bytes());
    empty[20..44].fill(0);
    assert_eq!(
        (
            FilePart::decode(&empty),
            FilePart::Leaf(Vec::new()).encode()
        ),
        (
            Err(ListDecodeError::InvalidValue(ListEncodeError::RowCount)),
            Err(ListEncodeError::RowCount),
        ),
        "zero rows"
    );
}

/// Pins the framing, cursor, row count or totals error for each altered field.
#[test]
fn file_part_refuses_bad_wire_fields() {
    use ListDecodeError::{Decode, InvalidValue, Record, TotalsMismatch};

    let cases: &[(&str, usize, &[u8], ListDecodeError)] = &[
        (
            "bad magic",
            0,
            &[0x7f],
            Record(RecordDecodeError::Decode(DecodeError::BadMagic)),
        ),
        (
            "version 02",
            9,
            &[2],
            Record(RecordDecodeError::UnknownVersion { version: 2 }),
        ),
        (
            "version 7f",
            9,
            &[0x7f],
            Record(RecordDecodeError::UnknownVersion { version: 0x7f }),
        ),
        (
            "wrong kind",
            8,
            &[0x0f],
            Record(RecordDecodeError::UnexpectedKind { tag: 0x0f }),
        ),
        (
            "bad flags",
            10,
            &[1],
            Record(RecordDecodeError::InvalidFlags { flags: 1 }),
        ),
        (
            "body length overflow",
            11,
            &u64::MAX.to_be_bytes(),
            Record(RecordDecodeError::LengthOverflow),
        ),
        ("wrong byte total", 20, &3u64.to_be_bytes(), TotalsMismatch),
        ("wrong piece total", 28, &3u64.to_be_bytes(), TotalsMismatch),
        (
            "huge count",
            36,
            &u64::MAX.to_be_bytes(),
            InvalidValue(ListEncodeError::RowCount),
        ),
        (
            "count cannot fit",
            36,
            &2u64.to_be_bytes(),
            Decode(DecodeError::Truncated),
        ),
        (
            "unknown hash tag",
            44,
            &[0xff],
            Decode(DecodeError::Invalid { what: "piece id" }),
        ),
    ];
    for (name, offset, field, error) in cases {
        let mut wire = *LEAF;
        wire[*offset..offset + field.len()].copy_from_slice(field);
        assert_eq!(FilePart::decode(&wire), Err(error.clone()), "{name}");
    }
}

/// Distinguishes incomplete envelopes and rows from extra bytes at either boundary.
#[test]
fn file_part_refuses_missing_and_trailing_bytes() {
    for len in 0..LEAF.len() {
        assert_eq!(
            FilePart::decode(&LEAF[..len]),
            Err(ListDecodeError::Record(RecordDecodeError::Decode(
                DecodeError::Truncated
            ))),
            "truncated frame at length {len}"
        );
    }
    let mut extra = [LEAF.as_slice(), &[0]].concat();
    let trailing = DecodeError::TrailingBytes { remaining: 1 };
    assert_eq!(
        FilePart::decode(&extra),
        Err(ListDecodeError::Record(RecordDecodeError::Decode(
            trailing.clone()
        )))
    );
    extra[11..19].copy_from_slice(&75u64.to_be_bytes());
    assert_eq!(
        FilePart::decode(&extra),
        Err(ListDecodeError::Decode(trailing))
    );
    // Keep the envelope intact and truncate only the last row field.
    let mut short = LEAF[..92].to_vec();
    short[11..19].copy_from_slice(&73u64.to_be_bytes());
    let mut missing_tag = LEAF.to_vec();
    missing_tag.remove(44);
    missing_tag[11..19].copy_from_slice(&73u64.to_be_bytes());
    let mut narrow_length = [&LEAF[..77], &LEAF[81..]].concat();
    narrow_length[11..19].copy_from_slice(&70u64.to_be_bytes());
    for wire in [short, missing_tag, narrow_length] {
        assert_eq!(
            FilePart::decode(&wire),
            Err(ListDecodeError::Decode(DecodeError::Truncated))
        );
    }
}

/// Uses matching totals so each malformed run fails its own value check.
#[test]
fn file_part_refuses_bad_run_values_on_both_paths() {
    let id = GrainId::of(PIECE_Z);
    for (length, repeat_count, error) in [
        (0u64, 2u64, ListEncodeError::PieceLength),
        (2_097_153, 2, ListEncodeError::PieceLength),
        (1, 0, ListEncodeError::ZeroRepeats),
    ] {
        let mut wire = *LEAF;
        wire[20..28].copy_from_slice(&(length * repeat_count).to_be_bytes());
        wire[28..36].copy_from_slice(&repeat_count.to_be_bytes());
        wire[77..85].copy_from_slice(&length.to_be_bytes());
        wire[85..93].copy_from_slice(&repeat_count.to_be_bytes());
        let part = FilePart::Leaf(vec![FileRow {
            id,
            length,
            repeat_count,
        }]);
        assert_eq!(
            (FilePart::decode(&wire), part.encode()),
            (
                Err(ListDecodeError::InvalidValue(error.clone())),
                Err(error)
            ),
            "length {length}, repeat count {repeat_count}"
        );
    }
}

/// Checks adjacent-run rules and overflow when adding valid row totals.
#[test]
fn file_part_refuses_bad_runs_on_both_paths() {
    let cases = [
        (ListEncodeError::UnmergedRows, [(1, 1), (1, 1)], true, 2),
        (
            ListEncodeError::ConflictingLengths,
            [(1, 1), (2, 1)],
            true,
            3,
        ),
        (
            ListEncodeError::TotalsOverflow,
            [(1, u64::MAX), (1, 1)],
            false,
            u64::MAX,
        ),
    ];
    for (error, fields, same_id, byte_count) in cases {
        let mut wire = LEAF.to_vec();
        wire[11..19].copy_from_slice(&123u64.to_be_bytes());
        wire[20..28].copy_from_slice(&byte_count.to_be_bytes());
        wire[36..44].copy_from_slice(&2u64.to_be_bytes());
        let mut rows = Vec::new();
        wire.truncate(44);
        for (position, (length, repeat_count)) in fields.into_iter().enumerate() {
            let id = if same_id || position == 0 {
                GrainId::of(PIECE_Z)
            } else {
                GrainId::of(b"distinct")
            };
            wire.extend_from_slice(&id.to_bytes());
            wire.extend_from_slice(&u64::to_be_bytes(length));
            wire.extend_from_slice(&repeat_count.to_be_bytes());
            rows.push(FileRow {
                id,
                length,
                repeat_count,
            });
        }
        assert_eq!(
            FilePart::decode(&wire),
            Err(ListDecodeError::InvalidValue(error.clone()))
        );
        assert_eq!(FilePart::Leaf(rows).encode(), Err(error));
    }
}

/// Isolates multiplication overflow in a single run on both codec paths.
#[test]
fn file_part_refuses_run_multiplication_overflow_on_both_paths() {
    let part = FilePart::Leaf(vec![FileRow {
        id: GrainId::of(PIECE_Z),
        length: 2,
        repeat_count: u64::MAX,
    }]);
    let mut wire = *LEAF;
    wire[28..36].copy_from_slice(&u64::MAX.to_be_bytes());
    wire[77..85].copy_from_slice(&2u64.to_be_bytes());
    wire[85..93].copy_from_slice(&u64::MAX.to_be_bytes());
    // Match each incorrect product so the decoder's totals check cannot mask it.
    let [wrapped, saturated] = [u64::MAX - 1, u64::MAX].map(|byte_count| {
        wire[20..28].copy_from_slice(&byte_count.to_be_bytes());
        FilePart::decode(&wire)
    });
    assert_eq!(
        (part.encode(), wrapped, saturated),
        (
            Err(ListEncodeError::TotalsOverflow),
            Err(ListDecodeError::InvalidValue(
                ListEncodeError::TotalsOverflow
            )),
            Err(ListDecodeError::InvalidValue(
                ListEncodeError::TotalsOverflow
            )),
        )
    );
}

/// Checks child totals on both paths, including saturation and overflow boundaries.
#[test]
fn file_part_refuses_bad_child_summaries_and_overflow() {
    let id = GrainId::of(LEAF);
    for (bytes, pieces) in [(0u64, 0u64), (1, 0), (1, 2), (2_097_153, 1)] {
        let mut wire = *UPPER;
        wire[20..28].copy_from_slice(&bytes.to_be_bytes());
        wire[28..36].copy_from_slice(&pieces.to_be_bytes());
        wire[77..85].copy_from_slice(&bytes.to_be_bytes());
        wire[85..93].copy_from_slice(&pieces.to_be_bytes());
        let part = FilePart::Upper {
            height: 1,
            rows: vec![FileChild {
                id,
                totals: FileTotals {
                    byte_count: bytes,
                    piece_count: pieces,
                },
            }],
        };
        assert_eq!(
            (FilePart::decode(&wire), part.encode()),
            (
                Err(ListDecodeError::InvalidValue(ListEncodeError::ChildTotals)),
                Err(ListEncodeError::ChildTotals),
            ),
            "{bytes} bytes, {pieces} pieces"
        );
    }

    let mut unary = *UPPER;
    unary[20..36].fill(0xff);
    unary[77..93].fill(0xff);
    let max = FileChild {
        id: GrainId::of(b"max totals child"),
        totals: FileTotals {
            byte_count: u64::MAX,
            piece_count: u64::MAX,
        },
    };
    unary[44..77].copy_from_slice(&max.id.to_bytes());
    let part = FilePart::Upper {
        height: 1,
        rows: vec![max],
    };
    assert_eq!(part.encode().unwrap(), unary);
    assert_eq!(FilePart::decode(&unary), Ok(part));

    let mut wire = [unary.as_slice(), &UPPER[44..]].concat();
    wire[11..19].copy_from_slice(&123u64.to_be_bytes());
    wire[36..44].copy_from_slice(&2u64.to_be_bytes());
    let part = FilePart::Upper {
        height: 1,
        rows: vec![
            max,
            FileChild {
                id,
                totals: FileTotals {
                    byte_count: 2,
                    piece_count: 2,
                },
            },
        ],
    };
    assert_eq!(
        (FilePart::decode(&wire), part.encode()),
        (
            Err(ListDecodeError::InvalidValue(
                ListEncodeError::TotalsOverflow
            )),
            Err(ListEncodeError::TotalsOverflow),
        )
    );
}

/// Checks that wrapper errors expose their concrete causes and leaf errors end the chain.
#[test]
fn list_errors_preserve_their_sources() {
    let decode = DecodeError::BadMagic;
    let framed = RecordDecodeError::Decode(decode.clone());
    let encode = ListEncodeError::Record(framed.clone());
    let from_record = ListDecodeError::Record(framed.clone());
    let from_cursor = ListDecodeError::Decode(decode.clone());
    let from_value = ListDecodeError::InvalidValue(encode.clone());
    assert_eq!(
        from_record
            .source()
            .and_then(|error| error.downcast_ref::<RecordDecodeError>()),
        Some(&framed)
    );
    assert_eq!(
        from_cursor
            .source()
            .and_then(|error| error.downcast_ref::<DecodeError>()),
        Some(&decode)
    );
    assert_eq!(
        from_value
            .source()
            .and_then(|error| error.downcast_ref::<ListEncodeError>()),
        Some(&encode)
    );
    assert_eq!(
        encode
            .source()
            .and_then(|error| error.downcast_ref::<RecordDecodeError>()),
        Some(&framed)
    );
    assert!(ListEncodeError::Height.source().is_none());
    assert!(ListDecodeError::TotalsMismatch.source().is_none());
}
