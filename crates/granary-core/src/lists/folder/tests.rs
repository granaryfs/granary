// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::lists::build::folder::tests::entry;
use crate::lists::file::{FileRoot, FileTotals};
use crate::lists::tests::{COPIED_FIELD_BYTES, FAIL_FIELD_RESERVATION};
use crate::manifest::NameError;

const LINK: &[u8; 72] = b"GRANARY\0\x0b\x03\x07\0\0\0\0\0\0\0\x35\0\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\x01a\x04\0\0\0\0\0\0\0\0\x01z";
const EXACT_FIT: &[u8; 131_072] =
    include_bytes!("../../../fuzz/corpus/list_parts_decode/folder-exact-fit");
const UPPER: &[u8; 372] = include_bytes!("../../../fuzz/corpus/list_parts_decode/folder-upper");
const PROFILES: [FolderProfile; 2] = [FolderProfile::WORKING, FolderProfile::COMPATIBILITY];
const ID: [u8; 33] = [1; 33];

/// Checks mtime precedence and comparison of otherwise identical occurrences.
#[test]
fn effective_mtime_prefers_explicit_then_retained_then_publication() {
    let mut first = entry(Name::new(b"member".to_vec()).unwrap(), 0);
    first.kind = FolderEntryKind::File {
        executable: false,
        content: FileContent::Empty,
    };
    first.mtime = None;
    let retained = Timestamp { secs: 10, nanos: 0 };
    let publication = Timestamp { secs: 20, nanos: 0 };
    let explicit = Timestamp { secs: 30, nanos: 0 };
    assert_eq!(first.effective_mtime(publication, None), publication);
    assert_eq!(first.effective_mtime(publication, Some(retained)), retained);
    let mut next = first.clone();
    next.mtime = Some(explicit);
    assert_eq!(next.effective_mtime(publication, Some(retained)), explicit);
    assert_eq!(next.effective_mtime(publication, None), explicit);
    let comparable = |mut row: FolderEntry| {
        row.mtime = Some(row.effective_mtime(publication, Some(retained)));
        row
    };
    assert_ne!(comparable(first.clone()), comparable(next.clone()));
    next.mtime = Some(retained);
    assert_eq!(comparable(first.clone()), comparable(next.clone()));
    next.kind = FolderEntryKind::File {
        executable: true,
        content: FileContent::Empty,
    };
    assert_ne!(comparable(first), comparable(next));
}

/// Assembles a fixture from independently specified header values and raw row bytes.
fn frame(height: u8, totals: [u64; 3], count: u64, rows: &[u8]) -> Vec<u8> {
    let mut wire = b"GRANARY\0\x0b\x03\x07".to_vec();
    wire.extend_from_slice(&(33 + rows.len() as u64).to_be_bytes());
    wire.push(height);
    for field in totals.into_iter().chain([count]) {
        wire.extend_from_slice(&field.to_be_bytes());
    }
    wire.extend_from_slice(rows);
    wire
}

/// Adds one u64-length-prefixed fixture field.
fn field(row: &mut Vec<u8>, bytes: &[u8]) {
    row.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    row.extend_from_slice(bytes);
}

/// Appends an upper row with the fixture ID and the given separator and counts.
fn upper_row(rows: &mut Vec<u8>, name: &[u8], totals: [u64; 3]) {
    rows.extend_from_slice(&ID);
    field(rows, name);
    for count in totals {
        rows.extend_from_slice(&count.to_be_bytes());
    }
}

/// Checks both directions against the independently assembled wire.
#[track_caller]
fn assert_wire(part: &FolderPart, wire: &[u8]) {
    for profile in PROFILES {
        assert_eq!(part.encode(profile).unwrap(), wire);
        assert_eq!(
            FolderPart::decode(wire, profile, RecordOperation::Read).as_ref(),
            Ok(part)
        );
    }
}

/// Pins both part shapes and the field order of every occurrence arm.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "independent byte fixtures for every arm"
)]
fn folder_part_matches_forms_bytes() {
    let link = FolderPart::Leaf(vec![FolderEntry {
        name: Name::new(b"a".to_vec()).unwrap(),
        policy: None,
        mtime: None,
        kind: FolderEntryKind::Symlink(SymlinkTarget::new(b"z".to_vec()).unwrap()),
    }]);
    assert_wire(&link, LINK);
    assert_eq!(
        LINK,
        include_bytes!("../../../fuzz/corpus/list_parts_decode/folder-link")
    );

    let id = GrainId::from_bytes(&ID).unwrap();
    let folder_totals = FolderTotals {
        name_count: 2,
        byte_count: 4,
        piece_count: 2,
    };
    let file_totals = FileTotals {
        byte_count: 4,
        piece_count: 2,
    };
    let mut folder_list = vec![1];
    folder_list.extend_from_slice(&ID);
    folder_list.push(1);
    for value in [2u64, 4, 2] {
        folder_list.extend_from_slice(&value.to_be_bytes());
    }
    let mut file_list = vec![2];
    file_list.extend_from_slice(&ID);
    file_list.push(0);
    for value in [4u64, 2] {
        file_list.extend_from_slice(&value.to_be_bytes());
    }
    let mut piece = vec![1];
    piece.extend_from_slice(&ID);
    piece.extend_from_slice(&4u64.to_be_bytes());
    let mut target = b"../missing/".to_vec();
    target.resize(4096, 0xfe);
    let mut target_field = Vec::new();
    field(&mut target_field, &target);
    let cases = [
        (
            0x01,
            vec![0],
            FolderEntryKind::Folder(FolderContent::Empty),
            [1, 0, 0],
        ),
        (
            0x01,
            folder_list,
            FolderEntryKind::Folder(FolderContent::List(FolderRoot {
                id,
                height: 1,
                totals: folder_totals,
            })),
            [3, 4, 2],
        ),
        (
            0x02,
            vec![0],
            FolderEntryKind::File {
                executable: false,
                content: FileContent::Empty,
            },
            [1, 0, 0],
        ),
        (
            0x03,
            piece,
            FolderEntryKind::File {
                executable: true,
                content: FileContent::Piece { id, length: 4 },
            },
            [1, 4, 1],
        ),
        (
            0x02,
            file_list,
            FolderEntryKind::File {
                executable: false,
                content: FileContent::List(FileRoot {
                    id,
                    height: 0,
                    totals: file_totals,
                }),
            },
            [1, 4, 2],
        ),
        (
            0x04,
            target_field,
            FolderEntryKind::Symlink(SymlinkTarget::new(target).unwrap()),
            [1, 0, 0],
        ),
        (
            0xff,
            vec![0x7f, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x80, 0],
            FolderEntryKind::Unknown {
                tag: 0xff,
                grammar: 0x7f,
                flags: 0,
                payload: vec![0x80, 0],
            },
            [1, 0, 0],
        ),
    ];
    let name = Name::new(vec![0xfe; 255]).unwrap();
    for (tag, payload, kind, totals) in cases {
        let mut row = Vec::new();
        field(&mut row, name.as_bytes());
        row.extend_from_slice(&[tag, 3]);
        row.extend_from_slice(&0x1_0000_0001u64.to_be_bytes());
        row.extend_from_slice(&(-2i64).to_be_bytes());
        row.extend_from_slice(&999_999_999u32.to_be_bytes());
        row.extend_from_slice(&payload);
        assert_wire(
            &FolderPart::Leaf(vec![FolderEntry {
                name: name.clone(),
                policy: NonZeroU64::new(0x1_0000_0001),
                mtime: Some(Timestamp {
                    secs: -2,
                    nanos: 999_999_999,
                }),
                kind,
            }]),
            &frame(0, totals, 1, &row),
        );
    }

    let mut row = Vec::new();
    upper_row(&mut row, name.as_bytes(), [2, 4, 2]);
    let upper = frame(15, [2, 4, 2], 1, &row);
    assert_eq!(&upper, UPPER);
    assert_wire(
        &FolderPart::Upper {
            height: 15,
            rows: vec![FolderChild {
                id,
                first_name: name,
                totals: folder_totals,
            }],
        },
        &upper,
    );
}

/// Pins the selected profile's row limit and the frame cap before magic validation.
#[test]
fn folder_caps_use_selected_profile() {
    let compat = FolderProfile::COMPATIBILITY;
    let working = FolderProfile::WORKING;
    for (profile, tuple) in [
        (working, [120, 480, 92, 24, 131_072]),
        (compat, [128, 512, 100, 24, 131_072]),
    ] {
        assert_eq!(
            [
                profile.mean_rows(),
                profile.row_limit() as u64,
                profile.divisor(),
                profile.look_back(),
                profile.byte_limit() as u64,
            ],
            tuple
        );
    }
    let mut rows = Vec::new();
    for index in 0..481 {
        field(&mut rows, format!("{index:03}").as_bytes());
        rows.extend_from_slice(&[1, 0, 0]);
    }
    let wire = frame(0, [481, 0, 0], 481, &rows);
    assert_eq!(
        wire,
        include_bytes!("../../../fuzz/corpus/list_parts_decode/folder-compat")
    );
    let part = FolderPart::decode(&wire, compat, RecordOperation::Read).unwrap();
    assert_eq!(part.encode(compat).unwrap(), wire);
    assert!(FolderPart::decode(&wire, working, RecordOperation::Read).is_err());
    assert!(part.encode(working).is_err());

    for extra in [0, 1] {
        let mut rows = Vec::new();
        let mut entries = Vec::new();
        for index in 0..32 {
            let name = format!("{index:02}");
            // 31 full targets and one shorter one; each row has 20 fixed bytes.
            let target = vec![b'z'; if index == 31 { 3404 + extra } else { 4096 }];
            field(&mut rows, name.as_bytes());
            rows.extend_from_slice(&[4, 0]);
            field(&mut rows, &target);
            entries.push(FolderEntry {
                name: Name::new(name.into_bytes()).unwrap(),
                policy: None,
                mtime: None,
                kind: FolderEntryKind::Symlink(SymlinkTarget::new(target).unwrap()),
            });
        }
        let wire = frame(0, [32, 0, 0], 32, &rows);
        assert_eq!(wire.len(), 131_072 + extra);
        let part = FolderPart::Leaf(entries);
        if extra == 0 {
            assert_eq!(&wire, EXACT_FIT);
            assert_wire(&part, &wire);
        } else {
            let mut bad_magic = wire.clone();
            bad_magic[7] = 1;
            for profile in PROFILES {
                assert!(part.encode(profile).is_err());
                for oversized in [&wire, &bad_magic] {
                    assert_eq!(
                        FolderPart::decode(oversized, profile, RecordOperation::Read),
                        Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
                    );
                }
            }
        }
    }
}

/// Refuses invalid magic, kind, version and flags in complete frames.
#[test]
fn folder_part_refuses_bad_headers() {
    for (offset, byte, expected) in [
        (7, 1, RecordDecodeError::Decode(DecodeError::BadMagic)),
        (8, 0x0c, RecordDecodeError::UnexpectedKind { tag: 0x0c }),
        (9, 1, RecordDecodeError::UnknownVersion { version: 1 }),
        (9, 2, RecordDecodeError::UnknownVersion { version: 2 }),
        (9, 0x7f, RecordDecodeError::UnknownVersion { version: 0x7f }),
        (10, 0, RecordDecodeError::InvalidFlags { flags: 0 }),
        (10, 0x87, RecordDecodeError::InvalidFlags { flags: 0x87 }),
    ] {
        let mut bad = *LINK;
        bad[offset] = byte;
        assert_eq!(
            FolderPart::decode(&bad, FolderProfile::WORKING, RecordOperation::Read),
            Err(ListDecodeError::Record(expected)),
            "offset {offset}, byte {byte}"
        );
    }
}

/// Reports an invalid symlink name before reading a truncated target.
#[test]
fn folder_symlink_checks_name_before_target() {
    let mut bad = *LINK;
    bad[60] = b'.';
    bad[70] = 2;
    assert_eq!(
        FolderPart::decode(&bad, FolderProfile::WORKING, RecordOperation::Read),
        Err(ListDecodeError::Name(NameError::Dot))
    );
}

/// Reports the invalid name even when the row ends before the kind byte.
#[test]
fn folder_entry_checks_name_before_missing_kind() {
    let mut row = Vec::new();
    field(&mut row, b".gran");
    assert_eq!(
        FolderPart::decode(
            &frame(0, [1, 0, 0], 1, &row),
            FolderProfile::WORKING,
            RecordOperation::Read,
        ),
        Err(ListDecodeError::Name(NameError::GranPrefix))
    );
}

/// Refuses invalid part heights and an empty part independently of row validation.
#[test]
fn folder_part_refuses_invalid_shape() {
    let profile = FolderProfile::WORKING;
    let FolderPart::Upper { rows, .. } =
        FolderPart::decode(UPPER, profile, RecordOperation::Read).unwrap()
    else {
        panic!("expected an upper part");
    };
    for (height, what) in [(0, "upper folder part height"), (16, "folder part height")] {
        let part = FolderPart::Upper {
            height,
            rows: rows.clone(),
        };
        assert_eq!(part.encode(profile), Err(invalid(what)));
    }
    assert_eq!(
        FolderPart::Leaf(Vec::new()).encode(profile),
        Err(invalid("folder part row count"))
    );
    for (wire, what) in [
        (frame(16, [2, 4, 2], 1, &UPPER[52..]), "folder part height"),
        (frame(0, [0, 0, 0], 0, &[]), "folder part row count"),
    ] {
        assert_eq!(
            FolderPart::decode(&wire, profile, RecordOperation::Read),
            Err(ListDecodeError::InvalidValue(invalid(what)))
        );
    }
}

/// Refuses duplicate and descending upper separators when encoding and decoding.
#[test]
fn folder_part_refuses_upper_row_name_order() {
    let profile = FolderProfile::WORKING;
    let id = GrainId::from_bytes(&ID).unwrap();
    let totals = FolderTotals {
        name_count: 1,
        ..FolderTotals::default()
    };
    for names in [[b"a", b"a"], [b"b", b"a"]] {
        let mut wire_rows = Vec::new();
        let mut rows = Vec::new();
        for name in names {
            upper_row(&mut wire_rows, name, [1, 0, 0]);
            rows.push(FolderChild {
                id,
                first_name: Name::new(name.to_vec()).unwrap(),
                totals,
            });
        }
        let part = FolderPart::Upper { height: 1, rows };
        let error = ListEncodeError::Folder(DecodeError::Invalid {
            what: "folder row name order",
        });
        assert_eq!(part.encode(profile), Err(error.clone()), "{names:?}");
        assert_eq!(
            FolderPart::decode(
                &frame(1, [2, 0, 0], 2, &wire_rows),
                profile,
                RecordOperation::Read,
            ),
            Err(ListDecodeError::InvalidValue(error)),
            "{names:?}"
        );
    }
}

/// Applies row-width and name-length bounds before validating name bytes.
#[test]
fn folder_part_checks_row_width_and_name_length() {
    for (name, error) in [
        (b"".as_slice(), DecodeError::Truncated),
        (
            [b'a'; 256].as_slice(),
            DecodeError::CapExceeded {
                what: "folder name length",
                got: 256,
                cap: 255,
            },
        ),
    ] {
        let mut leaf = Vec::new();
        field(&mut leaf, name);
        leaf.extend_from_slice(&[1, 0, 0]);
        let mut upper = Vec::new();
        upper_row(&mut upper, name, [1, 0, 0]);
        for (height, row) in [(0, leaf), (1, upper)] {
            assert_eq!(
                FolderPart::decode(
                    &frame(height, [1, 0, 0], 1, &row),
                    FolderProfile::WORKING,
                    RecordOperation::Read,
                ),
                Err(ListDecodeError::Decode(error.clone())),
                "height {height}, name length {}",
                name.len()
            );
        }
    }
}

/// Checks that a long field's cap is applied before reading its contents.
#[test]
fn folder_part_checks_long_field_length_before_copy() {
    let mut bad = *LINK;
    for (length, error) in [
        (
            u64::MAX,
            DecodeError::CapExceeded {
                what: "symlink target length",
                got: u64::MAX,
                cap: 4096,
            },
        ),
        (2, DecodeError::Truncated),
    ] {
        bad[63..71].copy_from_slice(&length.to_be_bytes());
        assert_eq!(
            FolderPart::decode(&bad, FolderProfile::WORKING, RecordOperation::Read),
            Err(ListDecodeError::Decode(error))
        );
    }
}

/// Refuses malformed headers, row fields, ordering and totals.
#[test]
fn folder_part_refuses_bad_frames_and_rows() {
    let profile = FolderProfile::WORKING;
    let decode = |wire: &[u8]| FolderPart::decode(wire, profile, RecordOperation::Read);
    assert!(decode(LINK).is_ok());
    for (offset, byte) in [
        (27, 2),
        (44, 0xff),
        (52, 0xff),
        (60, 0),
        (60, b'/'),
        (61, 5),
        (61, 6),
        (62, 4),
        (71, 0),
    ] {
        let mut bad = *LINK;
        bad[offset] = byte;
        assert!(decode(&bad).is_err(), "offset {offset}, byte {byte}");
    }
    for end in 0..LINK.len() {
        assert!(decode(&LINK[..end]).is_err(), "prefix of {end} bytes");
    }
    let mut trailing = LINK.to_vec();
    trailing.push(0);
    assert_eq!(
        decode(&trailing),
        Err(ListDecodeError::Record(RecordDecodeError::Decode(
            DecodeError::TrailingBytes { remaining: 1 }
        )))
    );
    assert_eq!(
        decode(&frame(0, [1, 0, 0], 1, &trailing[52..])),
        Err(ListDecodeError::Decode(DecodeError::TrailingBytes {
            remaining: 1
        }))
    );
    assert!(decode(b"GRANARY\0\x01\x01\0\0\0\0").is_err());

    let mut row = b"\0\0\0\0\0\0\0\x01a\x01\x01".to_vec();
    row.extend_from_slice(&[0; 9]);
    assert!(decode(&frame(0, [1, 0, 0], 1, &row)).is_err());

    let mut row = b"\0\0\0\0\0\0\0\x01a\x02\0\x01".to_vec();
    row.extend_from_slice(&ID);
    row.extend_from_slice(&1u64.to_be_bytes());
    assert!(decode(&frame(0, [1, 1, 1], 1, &row)).is_ok());
    for totals in [[1, 2, 1], [1, 1, 2]] {
        assert_eq!(
            decode(&frame(0, totals, 1, &row)),
            Err(ListDecodeError::FolderTotalsMismatch),
            "declared totals {totals:?}"
        );
    }
    for (algorithm, length) in [(0x02, 1u64), (1, 0), (1, 2_097_153)] {
        row[12] = algorithm;
        row[45..].copy_from_slice(&length.to_be_bytes());
        assert!(decode(&frame(0, [1, length, 1], 1, &row)).is_err());
    }
    let repeated = LINK[52..].repeat(2);
    assert!(decode(&frame(0, [2, 0, 0], 2, &repeated)).is_err());
    let mut reversed = repeated;
    reversed[8] = b'b';
    assert!(decode(&frame(0, [2, 0, 0], 2, &reversed)).is_err());

    for (first, second) in [
        ([u64::MAX, 0, 0], [1u64, 0, 0]),
        ([1, u64::MAX, u64::MAX], [1, 1, 1]),
    ] {
        let mut upper = Vec::new();
        upper_row(&mut upper, b"a", first);
        assert!(decode(&frame(1, first, 1, &upper)).is_ok());
        upper_row(&mut upper, b"b", second);
        let error = decode(&frame(1, [0, 0, 0], 2, &upper)).unwrap_err();
        assert_eq!(
            error,
            ListDecodeError::InvalidValue(ListEncodeError::FolderTotalsOverflow)
        );
        assert_eq!(error.to_string(), "folder totals overflow");
    }
}

/// Refuses unknown ordinary entry and folder content tags in complete rows.
#[test]
fn folder_entry_refuses_invalid_tags() {
    for (fields, what) in [
        ([7, 0, 0], "folder entry kind"),
        ([1, 0, 2], "folder content tag"),
    ] {
        let mut row = Vec::new();
        field(&mut row, b"a");
        row.extend_from_slice(&fields);
        assert_eq!(
            FolderPart::decode(
                &frame(0, [1, 0, 0], 1, &row),
                FolderProfile::WORKING,
                RecordOperation::Read,
            ),
            Err(ListDecodeError::Decode(DecodeError::Invalid { what }))
        );
    }
}

/// Refuses nanoseconds outside their range when encoding and reading an entry.
#[test]
fn folder_entry_refuses_invalid_mtime() {
    let profile = FolderProfile::WORKING;
    let part = FolderPart::Leaf(vec![FolderEntry {
        name: Name::new(b"a".to_vec()).unwrap(),
        policy: None,
        mtime: Some(Timestamp {
            secs: 0,
            nanos: 1_000_000_000,
        }),
        kind: FolderEntryKind::Folder(FolderContent::Empty),
    }]);
    assert_eq!(part.encode(profile), Err(invalid("folder entry mtime")));

    let mut row = Vec::new();
    field(&mut row, b"a");
    row.extend_from_slice(&[1, 2]);
    row.extend_from_slice(&0i64.to_be_bytes());
    row.extend_from_slice(&1_000_000_000u32.to_be_bytes());
    row.push(0);
    assert_eq!(
        FolderPart::decode(
            &frame(0, [1, 0, 0], 1, &row),
            profile,
            RecordOperation::Read
        ),
        Err(ListDecodeError::Decode(DecodeError::Invalid {
            what: "timestamp nanos (>= 1e9)",
        }))
    );
}

/// Reports invalid name and file counts on an upper folder row.
#[test]
fn folder_part_reports_invalid_child_totals() {
    let profile = FolderProfile::WORKING;
    for totals in [[1, 1, 0], [1, 0, 1]] {
        let mut row = Vec::new();
        upper_row(&mut row, b"a", totals);
        let error = FolderPart::decode(&frame(1, totals, 1, &row), profile, RecordOperation::Read)
            .unwrap_err();
        assert_eq!(
            error,
            ListDecodeError::InvalidValue(ListEncodeError::FolderChildTotals)
        );
        assert_eq!(error.to_string(), "invalid folder child totals");
    }
    let mut row = Vec::new();
    upper_row(&mut row, b"a", [0, 0, 0]);
    assert_eq!(
        FolderPart::decode(
            &frame(1, [0, 0, 0], 1, &row),
            profile,
            RecordOperation::Read
        ),
        Err(ListDecodeError::InvalidValue(invalid(
            "folder subtree name count"
        )))
    );
}

/// Refuses unregistered grain ID tags in folder roots and upper child rows.
#[test]
fn folder_part_refuses_invalid_child_ids() {
    let mut upper = Vec::new();
    upper_row(&mut upper, b"a", [1, 0, 0]);
    upper[0] = 0;

    let mut root = Vec::new();
    field(&mut root, b"a");
    root.extend_from_slice(&[1, 0, 1, 0]); // Folder, no options, list root, bad ID tag.
    root.extend_from_slice(&ID[1..]);
    root.push(0);
    root.extend_from_slice(&1u64.to_be_bytes());
    root.extend_from_slice(&[0; 16]);
    for (wire, what) in [
        (frame(0, [2, 0, 0], 1, &root), "folder root id"),
        (frame(1, [1, 0, 0], 1, &upper), "folder child id"),
    ] {
        assert_eq!(
            FolderPart::decode(&wire, FolderProfile::WORKING, RecordOperation::Read),
            Err(ListDecodeError::Decode(DecodeError::Invalid { what }))
        );
    }
}

/// Checks the errors exposed for invalid but bounded fields.
#[test]
fn folder_part_preserves_name_and_symlink_target_errors() {
    use std::error::Error;

    use crate::manifest::SymlinkTargetError;

    let decode = |row: &[u8]| {
        FolderPart::decode(
            &frame(0, [1, 0, 0], 1, row),
            FolderProfile::WORKING,
            RecordOperation::Read,
        )
        .unwrap_err()
    };
    for (name, expected) in [
        (b".".as_slice(), NameError::Dot),
        (b".gran".as_slice(), NameError::GranPrefix),
    ] {
        let mut row = Vec::new();
        field(&mut row, name);
        row.extend_from_slice(&[1, 0, 0]);
        let error = decode(&row);
        assert_eq!(
            error.source().and_then(|error| error.downcast_ref()),
            Some(&expected),
            "{error:?}"
        );
    }
    let mut extension = Vec::new();
    field(&mut extension, b".gran");
    extension.extend_from_slice(&[0x80, 0, 0xa1, 0]);
    field(&mut extension, b"");
    let mut upper = Vec::new();
    upper_row(&mut upper, b".gran", [1, 0, 0]);
    for (height, row) in [(0, extension), (1, upper)] {
        assert_eq!(
            FolderPart::decode(
                &frame(height, [1, 0, 0], 1, &row),
                FolderProfile::WORKING,
                RecordOperation::Read,
            ),
            Err(ListDecodeError::Name(NameError::GranPrefix)),
            "height {height}"
        );
    }
    let mut bad = *LINK;
    bad[71] = 0;
    let error = decode(&bad[52..]);
    assert_eq!(
        error.source().and_then(|error| error.downcast_ref()),
        Some(&SymlinkTargetError::Nul),
        "{error:?}"
    );
}

/// Pins the minimum name count and maximum height of a folder root.
#[test]
fn folder_list_root_requires_names_for_its_height() {
    let mut row = b"\0\0\0\0\0\0\0\x01a\x01\0\x01".to_vec();
    row.extend_from_slice(&ID);
    let root_fields = row.len();
    for (height, names, error) in [
        (0, 1u64, None),
        (0, 0, Some("folder subtree name count")),
        (1, 1, Some("folder subtree name count")),
        (1, 2, None),
        (15, 2, None),
        (16, 2, Some("folder root height")),
    ] {
        row.truncate(root_fields);
        row.push(height);
        row.extend_from_slice(&names.to_be_bytes());
        row.extend_from_slice(&[0; 16]);
        let wire = frame(0, [1 + names, 0, 0], 1, &row);
        let result = FolderPart::decode(&wire, FolderProfile::WORKING, RecordOperation::Read);
        if let Some(what) = error {
            assert_eq!(
                result,
                Err(ListDecodeError::InvalidValue(invalid(what))),
                "height {height}, names {names}"
            );
        } else {
            assert_eq!(
                result.unwrap().encode(FolderProfile::WORKING).unwrap(),
                wire
            );
        }
    }
}

/// Refuses a list reference for a file that must carry its one piece inline.
#[test]
fn file_list_root_refuses_one_piece() {
    let mut row = b"\0\0\0\0\0\0\0\x01a\x02\0\x02".to_vec();
    row.extend_from_slice(&ID);
    row.push(0);
    row.extend_from_slice(&1u64.to_be_bytes());
    row.extend_from_slice(&1u64.to_be_bytes());
    assert_eq!(
        FolderPart::decode(
            &frame(0, [1, 1, 1], 1, &row),
            FolderProfile::WORKING,
            RecordOperation::Read,
        ),
        Err(ListDecodeError::InvalidValue(ListEncodeError::ChildTotals))
    );
}

/// Refuses reserved bits before interpreting the operation or copying fields.
#[test]
fn folder_extension_checks_reserved_flags_before_operation_and_payload() {
    let mut row = *b"\0\0\0\0\0\0\0\x01a\x80\0\xa1\x81";
    for name in *b"a." {
        row[8] = name;
        let wire = frame(0, [1, 0, 0], 1, &row);
        for operation in [
            RecordOperation::Read,
            RecordOperation::Decide,
            RecordOperation::Delete,
        ] {
            assert_eq!(
                FolderPart::decode(&wire, FolderProfile::WORKING, operation),
                Err(ListDecodeError::InvalidValue(invalid(
                    "folder extension framing"
                ))),
                "{operation:?}, name byte {name}"
            );
        }
    }
}

/// Refuses reserved extension flags before copying even a valid name.
#[test]
fn folder_extension_checks_reserved_flags_before_copying_name() {
    let row = b"\0\0\0\0\0\0\0\x01a\x80\0\xa1\x80";
    let wire = frame(0, [1, 0, 0], 1, row);
    COPIED_FIELD_BYTES.set(false);
    let decoded = FolderPart::decode(&wire, FolderProfile::WORKING, RecordOperation::Read);
    assert_eq!(
        decoded,
        Err(ListDecodeError::InvalidValue(invalid(
            "folder extension framing"
        )))
    );
    assert!(
        !COPIED_FIELD_BYTES.get(),
        "copied bytes before checking flags"
    );
}

/// Refuses extension values with an ordinary tag or reserved flags on encode.
#[test]
fn folder_extension_refuses_invalid_tag_and_flags_on_encode() {
    for (tag, flags) in [(4, 0), (0x80, 0x80)] {
        let part = FolderPart::Leaf(vec![FolderEntry {
            name: Name::new(b"a".to_vec()).unwrap(),
            policy: None,
            mtime: None,
            kind: FolderEntryKind::Unknown {
                tag,
                grammar: 0xa1,
                flags,
                payload: Vec::new(),
            },
        }]);
        assert_eq!(
            part.encode(FolderProfile::WORKING),
            Err(invalid("folder extension framing")),
            "tag {tag:#x}, flags {flags:#x}"
        );
    }
}

/// Accepts a full extension payload and refuses one byte above the limit.
#[test]
fn folder_extension_checks_payload_length() {
    let profile = FolderProfile::WORKING;
    for length in [4096, 4097] {
        let payload = vec![0xff; length];
        let mut row = Vec::new();
        field(&mut row, b"a");
        row.extend_from_slice(&[0x80, 0, 0xa1, 0]);
        field(&mut row, &payload);
        let wire = frame(0, [1, 0, 0], 1, &row);
        let part = FolderPart::Leaf(vec![FolderEntry {
            name: Name::new(b"a".to_vec()).unwrap(),
            policy: None,
            mtime: None,
            kind: FolderEntryKind::Unknown {
                tag: 0x80,
                grammar: 0xa1,
                flags: 0,
                payload,
            },
        }]);
        if length == 4096 {
            assert_wire(&part, &wire);
        } else {
            assert_eq!(
                part.encode(profile),
                Err(invalid("folder extension framing"))
            );
            assert_eq!(
                FolderPart::decode(&wire, profile, RecordOperation::Read),
                Err(ListDecodeError::Decode(DecodeError::CapExceeded {
                    what: "folder extension length",
                    got: 4097,
                    cap: 4096,
                }))
            );
        }
    }
}

/// Pins file allocation diagnostics and cross-kind errors on both sides of the file cap.
#[test]
fn file_part_reports_file_allocation_and_known_other_kind() {
    use crate::lists::file::FilePart;

    assert_eq!(
        FilePart::decode(LINK),
        Err(ListDecodeError::Record(RecordDecodeError::UnexpectedKind {
            tag: 0x0b
        }))
    );
    assert_eq!(
        FilePart::decode(EXACT_FIT),
        Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
    );
    assert_eq!(
        ListEncodeError::AllocationFailed.to_string(),
        "could not reserve space for file list data"
    );
    assert_eq!(
        ListDecodeError::AllocationFailed.to_string(),
        "could not reserve space for file part rows"
    );
}

/// Pins the allocation error of folder decoding, and the texts of both
/// allocation errors.
#[test]
fn folder_part_reports_folder_allocation_errors() {
    for wire in [&LINK[..], UPPER] {
        FAIL_FIELD_RESERVATION.set(Some(0));
        assert_eq!(
            FolderPart::decode(wire, FolderProfile::WORKING, RecordOperation::Read),
            Err(ListDecodeError::FolderAllocationFailed)
        );
    }
    assert_eq!(
        ListEncodeError::FolderAllocationFailed.to_string(),
        "could not reserve space for folder part bytes"
    );
    assert_eq!(
        ListDecodeError::FolderAllocationFailed.to_string(),
        "could not reserve space for folder part fields"
    );
}

/// Refuses required reserved folder entry tags before reading extension payloads.
#[test]
fn folder_decoder_refuses_reserved_entries_before_reading_their_payload() {
    use crate::encoding::record::FeatureId;

    let profile = FolderProfile::WORKING;
    for (operation, bit) in [
        (RecordOperation::Read, 1),
        (RecordOperation::Decide, 2),
        (RecordOperation::Delete, 4),
    ] {
        for tag in [0x05, 0x06, 0x80, 0x81, 0x82, 0x83] {
            let mut row = Vec::new();
            field(&mut row, b"a");
            row.extend_from_slice(&[tag, 0, 3, bit]);
            let wire = frame(0, [1, 0, 0], 1, &row);
            assert_eq!(
                FolderPart::decode(&wire, profile, operation),
                Err(ListDecodeError::Record(
                    RecordDecodeError::UnsupportedFeature {
                        feature: FeatureId::ReservedFolderEntry(tag),
                        operation,
                    }
                )),
                "tag {tag:#04x}, {operation}"
            );
        }
    }
}

/// Refuses reserved folder entry tags 0x05 and 0x06 with only `[tag, mask]` or
/// with zero flags.
#[test]
fn folder_decoder_refuses_reserved_0x05_0x06_with_zero_flags() {
    use crate::encoding::record::FeatureId;

    let profile = FolderProfile::WORKING;
    for operation in [
        RecordOperation::Read,
        RecordOperation::Decide,
        RecordOperation::Delete,
    ] {
        for tag in [0x05, 0x06] {
            let expected = ListDecodeError::Record(RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ReservedFolderEntry(tag),
                operation,
            });
            assert_eq!(
                Extension::take_folder_entry(&mut Cursor::new(&[]), tag, operation),
                Err(expected.clone()),
                "direct empty cursor, tag {tag:#04x}, {operation}"
            );
            // A 2-byte name meets MIN_LEAF_ROW_LEN (12) so the 2-byte [tag, mask]
            // row reaches Extension::take_folder_entry with an empty cursor.
            for (name, suffix) in [
                (b"ab".as_slice(), [tag, 0].as_slice()),
                (b"a".as_slice(), [tag, 0, 3, 0].as_slice()),
                (
                    b"a".as_slice(),
                    [tag, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0].as_slice(),
                ),
            ] {
                let mut row = Vec::new();
                field(&mut row, name);
                row.extend_from_slice(suffix);
                let wire = frame(0, [1, 0, 0], 1, &row);
                assert_eq!(
                    FolderPart::decode(&wire, profile, operation),
                    Err(expected.clone()),
                    "tag {tag:#04x}, {operation}, len {}",
                    suffix.len()
                );
            }
        }
    }
}

#[test]
fn folder_extension_raw_starts_at_grammar() {
    let raw = b"\xa1\x05\0\0\0\0\0\0\0\x02\0\xff";
    let mut bytes = raw.to_vec();
    bytes.push(0xa5);
    let cursor = &mut Cursor::new(&bytes);
    let extension = Extension::take_folder_entry(cursor, 0x80, RecordOperation::Decide).unwrap();
    assert_eq!(extension.kind, 0x80);
    assert_eq!(extension.raw, raw);
    assert_eq!(extension.payload, b"\0\xff");
    assert_eq!(cursor.u8(), Ok(0xa5));

    assert_eq!(
        Extension::take_folder_entry(&mut Cursor::new(raw), 0x84, RecordOperation::Read),
        Err(ListDecodeError::RequiredFolderExtension {
            tag: 0x84,
            grammar: 0xa1
        })
    );
}

#[test]
fn folder_extensions_refuse_required_operations_and_unknown_totals() {
    let profile = FolderProfile::WORKING;
    let mut row = b"\0\0\0\0\0\0\0\x01a\x80\0\xa1\0".to_vec();
    field(&mut row, b"\0\xff");
    for flags in 0..=8 {
        row[12] = flags;
        let wire = frame(0, [1, 0, 0], 1, &row);
        if flags == 1 {
            assert_eq!(
                wire,
                include_bytes!("../../../fuzz/corpus/list_parts_decode/folder-required")
            );
        }
        for (op, bit) in [
            (RecordOperation::Read, 1),
            (RecordOperation::Decide, 2),
            (RecordOperation::Delete, 4),
        ] {
            let decoded = FolderPart::decode(&wire, profile, op);
            if flags & bit != 0 {
                assert_eq!(
                    decoded,
                    Err(ListDecodeError::Record(
                        RecordDecodeError::UnsupportedFeature {
                            feature: crate::encoding::record::FeatureId::ReservedFolderEntry(0x80),
                            operation: op,
                        }
                    ))
                );
            } else if flags & 1 != 0 {
                assert_eq!(
                    decoded,
                    Err(ListDecodeError::InvalidValue(
                        ListEncodeError::UnknownFolderTotals { tag: 0x80 }
                    ))
                );
            } else if flags == 8 {
                assert!(decoded.is_err());
            } else {
                assert_eq!(decoded.unwrap().encode(profile).unwrap(), wire);
            }
        }
    }
    row[12] = 0;
    row.insert(11, 0x81); // A second kind byte is not part of the extension frame.
    assert!(
        FolderPart::decode(
            &frame(0, [1, 0, 0], 1, &row),
            profile,
            RecordOperation::Read
        )
        .is_err()
    );
}
