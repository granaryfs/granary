// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;

use super::*;
use crate::encoding::record::RecordDecodeError;
use crate::lists::path::tests::build as build_path;
use crate::lists::tests::{
    FAIL_RECORD_RESERVATION, LEAF, Parts, block, child_rows, fetch, ordered_leaf, put, sink,
};
use crate::manifest::Name;

const ORDINARY: &[u8] = include_bytes!("../../../fuzz/corpus/list_rows_decode/ordinary-volume");
const ROW: &[u8] = include_bytes!("../../../fuzz/corpus/list_rows_decode/root-rule");
const SELECTED: &[u8] = include_bytes!("../../../fuzz/corpus/list_rows_decode/one-rule-volume");

#[test]
fn rule_encoders_report_record_reservation_failure() {
    let row = RuleRow::decode(ROW).unwrap();
    let encoders: [&dyn Fn() -> _; 2] = [&|| VolumeRules::default().encode(), &|| row.encode()];
    for encode in encoders {
        FAIL_RECORD_RESERVATION.set(true);
        let encoded = encode();
        FAIL_RECORD_RESERVATION.set(false);
        let error = encoded.unwrap_err();
        assert_eq!(error, ListEncodeError::OrderedBlockAllocationFailed);
        assert_eq!(error.to_string(), "could not reserve space for list data");
    }
}

#[test]
fn rule_records_match_fixed_bytes() {
    assert_eq!(VolumeRules::default().encode().unwrap(), ORDINARY);
    assert_eq!(VolumeRules::decode(ORDINARY), Ok(VolumeRules::default()));
    let row = RuleRow {
        path: TreePath::default(),
        kind: RuleKind::GrowingFolder,
    };
    assert_eq!(row.encode().unwrap(), ROW);
    assert_eq!(RuleRow::decode(ROW), Ok(row));

    let mut parts = Parts::new();
    let rules = build([(Vec::new(), row.kind)], true, &mut parts).unwrap();
    assert_eq!(rules.encode().unwrap(), SELECTED);
    let rules = VolumeRules::decode(SELECTED).unwrap();
    assert_eq!(
        rules
            .rows(fetch(&parts))
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        [row]
    );
}

#[test]
fn rule_volume_mode_list_and_bool_matrix() {
    for mode in 0..=2 {
        for present in [false, true] {
            for flag in 0..=2 {
                let mut bytes = volume(
                    mode,
                    present.then(|| GrainId::of(ROW)),
                    u64::from(present),
                    flag,
                );
                let decoded = VolumeRules::decode(&bytes);
                let accepted = matches!((mode, present, flag), (0, false, 0) | (1, true, 0 | 1));
                assert_eq!(decoded.is_ok(), accepted, "{mode} {present} {flag}");
                if let Ok(value) = decoded {
                    assert_eq!(value.prohibit_fixed_name_reassignment(), flag == 1);
                    assert_eq!(value.encode().unwrap(), bytes);
                    bytes.push(0);
                    assert!(VolumeRules::decode(&bytes).is_err());
                }
            }
        }
    }
    assert!(VolumeRules::decode(&volume(1, Some(GrainId::of(ROW)), 0, 0)).is_err());
    assert!(VolumeRules::decode(&volume(1, None, 1, 0)).is_err());
    let mut parts = Parts::new();
    assert_eq!(
        build([], false, &mut parts).unwrap(),
        VolumeRules::default()
    );
    assert!(matches!(
        build([], true, &mut parts),
        Err(ListBuildError::Value(ListEncodeError::VolumeRules(
            DecodeError::Invalid {
                what: "volume rules mode, list or reassignment flag"
            }
        )))
    ));
    assert!(parts.is_empty());
}

#[test]
fn rule_volume_refuses_trailing_body_bytes() {
    let mut bytes = ORDINARY.to_vec();
    bytes.push(0);
    bytes[11..HEADER_LEN].copy_from_slice(&12u64.to_be_bytes());
    assert_eq!(
        VolumeRules::decode(&bytes),
        Err(ListDecodeError::Decode(DecodeError::TrailingBytes {
            remaining: 1
        }))
    );
}

#[test]
fn rule_builder_orders_raw_paths_across_blocks() {
    let kinds = [
        RuleKind::GrowingFolder,
        RuleKind::FixedMember,
        RuleKind::MovingLink,
        RuleKind::SafeRemovalFolder,
    ];
    for count in [1u16, 16, 17, 257] {
        let declarations = (0..count)
            .rev()
            .map(|i| {
                let mut path = vec![Name::new(vec![0xff]).unwrap(); 16];
                if i > 0 {
                    // The first key is the prefix. All other differences start in the next name block.
                    path.push(
                        Name::new(vec![
                            0x80 + u8::try_from(i / 16).unwrap(),
                            0x80 + u8::try_from(i % 16).unwrap(),
                        ])
                        .unwrap(),
                    );
                }
                (path, kinds[usize::from(i) % kinds.len()])
            })
            .collect::<Vec<_>>();
        let mut expected = declarations.clone();
        expected.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let mut parts = Parts::new();
        let rules = build(declarations, false, &mut parts).unwrap();
        assert!(!rules.prohibit_fixed_name_reassignment());
        let rows = rules
            .rows(fetch(&parts))
            .map(|row| {
                let row = row.unwrap();
                (
                    row.path
                        .names(fetch(&parts))
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap(),
                    row.kind,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(rows, expected);
    }
}

#[test]
fn rule_builder_stops_building_paths_after_rule_block_sink_failure() {
    let declarations = (b'a'..=b'q')
        .rev()
        .map(|byte| (vec![Name::new(vec![byte]).unwrap()], RuleKind::FixedMember));
    let mut path_blocks = 0;
    let result = VolumeRules::build(declarations, false, |_, bytes| {
        if super::super::ordered::OrderedBlock::<RuleRow>::decode(bytes).is_ok() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        path_blocks += 1;
        Ok(())
    });
    assert!(
        matches!(result, Err(ListBuildError::Sink(error)) if error.kind() == io::ErrorKind::Interrupted)
    );
    assert_eq!(path_blocks, 16);
}

#[test]
fn rule_builder_refuses_unrepresentable_declaration_count() {
    let declarations = std::iter::repeat_n((Vec::new(), RuleKind::FixedMember), usize::MAX)
        .inspect(|_| panic!("polled an iterator whose declaration count cannot fit"));
    let mut parts = Parts::new();
    let error = build(declarations, false, &mut parts).unwrap_err();
    assert!(matches!(
        error,
        ListBuildError::Value(ListEncodeError::OrderedBlockAllocationFailed)
    ));
    assert_eq!(error.to_string(), "could not reserve space for list data");
    assert!(parts.is_empty());
}

#[test]
fn rule_builder_rejects_duplicate_paths_with_either_kind() {
    let name = Name::new(vec![0xff]).unwrap();
    for kind in [RuleKind::FixedMember, RuleKind::MovingLink] {
        let mut parts = Parts::new();
        assert!(matches!(
            build(
                [
                    (vec![name.clone()], RuleKind::FixedMember),
                    (vec![name.clone()], kind),
                ],
                false,
                &mut parts
            ),
            Err(ListBuildError::Value(ListEncodeError::DuplicateRulePath))
        ));
        assert!(parts.is_empty());
    }
}

#[test]
fn rule_reader_refuses_duplicate_paths_and_inversions_on_borders() {
    let mut parts = Parts::new();
    let rows = (1..=16)
        .map(|byte| {
            let path = build_path([Name::new(vec![byte]).unwrap()], &mut parts);
            RuleRow {
                path,
                kind: RuleKind::FixedMember,
            }
        })
        .collect::<Vec<_>>();
    let equal = RuleRow {
        kind: RuleKind::MovingLink,
        ..rows[15]
    };
    let first = rows[0].encode().unwrap();
    let last = equal.encode().unwrap();
    let leaf = put(
        &mut parts,
        rule_leaf(rows.iter().map(|row| row.encode().unwrap())),
    );
    let duplicate = put(
        &mut parts,
        rule_leaf([first.clone(), first.clone(), rows[1].encode().unwrap()]),
    );
    expect_error(&parts, duplicate, 3, 1, &ListDecodeError::DuplicateRulePath);
    for (bytes, error) in [
        (last, ListDecodeError::DuplicateRulePath),
        (first, ListDecodeError::RulePathOrder),
    ] {
        let tail = put(&mut parts, rule_leaf([bytes]));
        let mut root = block(1, 17, 2, &child_rows(&[(16, leaf), (1, tail)]));
        root[20] = 0x1a;
        let root = put(&mut parts, root);
        expect_error(&parts, root, 17, 16, &error);
    }
}

#[test]
fn rule_reader_refuses_wrong_selector_row_kind_and_framing() {
    let mut parts = Parts::new();
    let wrong_selector = put(&mut parts, LEAF.to_vec());
    expect_error(
        &parts,
        wrong_selector,
        1,
        0,
        &DecodeError::Invalid {
            what: "ordered block selector",
        }
        .into(),
    );
    let mut zero = ROW.to_vec();
    zero[28] = 0;
    let mut unknown = ROW.to_vec();
    unknown[28] = 5;
    let mut trailing = ROW.to_vec();
    trailing.push(0);
    let mut trailing_body = trailing.clone();
    trailing_body[11..HEADER_LEN].copy_from_slice(&11u64.to_be_bytes());
    for (row, error) in [
        (
            ORDINARY.to_vec(),
            ListDecodeError::Record(RecordDecodeError::UnexpectedKind { tag: 0x11 }),
        ),
        (zero, ListDecodeError::UnknownRule { tag: 0 }),
        (unknown, ListDecodeError::UnknownRule { tag: 5 }),
        (
            vec![0; 63],
            DecodeError::CapExceeded {
                what: "ordered rule row",
                got: 63,
                cap: 62,
            }
            .into(),
        ),
        (
            trailing,
            ListDecodeError::Record(RecordDecodeError::Decode(DecodeError::TrailingBytes {
                remaining: 1,
            })),
        ),
        (
            trailing_body,
            ListDecodeError::Decode(DecodeError::TrailingBytes { remaining: 1 }),
        ),
    ] {
        let root = put(&mut parts, rule_leaf([row]));
        expect_error(&parts, root, 1, 0, &error);
    }
}

#[test]
fn rule_reader_checks_name_blocks_even_for_a_single_path() {
    let mut parts = Parts::new();
    let path = build_path([Name::new(b"a".to_vec()).unwrap()], &mut parts);
    let missing = path.root().unwrap();
    parts.remove(&missing).unwrap();
    let row = RuleRow {
        path,
        kind: RuleKind::SafeRemovalFolder,
    };
    let root = put(&mut parts, rule_leaf([row.encode().unwrap()]));
    let rules = VolumeRules::decode(&volume(1, Some(root), 1, 0)).unwrap();
    let mut rows = rules.rows(fetch(&parts));
    assert!(matches!(rows.next(), Some(Err(ListReadError::MissingPart { id })) if id == missing));
    assert!(rows.next().is_none());
}

#[test]
fn rule_reader_checks_name_blocks_after_order_is_decided() {
    let mut parts = Parts::new();
    let kind = RuleKind::FixedMember;
    let prefix = (b'b'..=b'q').map(|byte| (vec![Name::new(vec![byte]).unwrap()], kind));
    let mut incomplete = vec![Name::new(b"z".to_vec()).unwrap(); 16];
    incomplete.push(Name::new(b"a".to_vec()).unwrap());
    let tail = vec![Name::new(b"zz".to_vec()).unwrap()];
    let rules = build(
        prefix.chain([(incomplete, kind), (tail, kind)]),
        false,
        &mut parts,
    )
    .unwrap();
    let missing = GrainId::of(LEAF);
    parts.remove(&missing).unwrap();

    let mut fetched_missing = false;
    let mut rows = rules.rows(|id, cap| {
        assert!(
            !fetched_missing,
            "fetched a block after the missing name leaf"
        );
        fetched_missing = id == missing;
        fetch(&parts)(id, cap)
    });
    for _ in 0..16 {
        rows.next().unwrap().unwrap();
    }
    let found = rows.next();
    assert!(
        matches!(found, Some(Err(ListReadError::MissingPart { id })) if id == missing),
        "expected the missing name leaf, got {found:?}"
    );
    assert!(rows.next().is_none());
    assert!(rows.next().is_none());
}

#[test]
fn rule_block_cap_matches_the_maximum_leaf_width() {
    let path = TreePath::decode(include_bytes!(
        "../../../fuzz/corpus/ordered_blocks_decode/one-name-path"
    ))
    .unwrap();
    for (tag, kind) in [
        (1, RuleKind::GrowingFolder),
        (2, RuleKind::FixedMember),
        (3, RuleKind::MovingLink),
        (4, RuleKind::SafeRemovalFolder),
    ] {
        let row = RuleRow { path, kind };
        let bytes = row.encode().unwrap();
        assert_eq!(bytes.len(), 62);
        assert_eq!(bytes[61], tag);
        assert_eq!(RuleRow::decode(&bytes), Ok(row));
    }
    let row = RuleRow {
        path,
        kind: RuleKind::SafeRemovalFolder,
    }
    .encode()
    .unwrap();
    let leaf = rule_leaf(std::iter::repeat_n(row, 16));
    assert_eq!(leaf.len(), 1_158);
    assert!(super::super::ordered::OrderedBlock::<RuleRow>::decode(&leaf).is_ok());
    let mut oversized = leaf;
    oversized.push(0);
    oversized[17..19].copy_from_slice(&1_140u16.to_be_bytes());
    assert!(matches!(
        super::super::ordered::OrderedBlock::<RuleRow>::decode(&oversized),
        Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
    ));
}

#[test]
fn rule_reader_stops_after_source_error_missing_block_or_wrong_hash() {
    let bytes = rule_leaf([ROW.to_vec()]);
    let id = GrainId::of(&bytes);
    let rules = VolumeRules::decode(&volume(1, Some(id), 1, 0)).unwrap();
    for case in 0..3 {
        let mut calls = 0;
        let mut rows = rules.rows(|requested, cap| {
            calls += 1;
            assert_eq!((requested, cap), (id, 1_158));
            match case {
                0 => Err(io::Error::other("test source failure")),
                1 => Ok(None),
                _ => Ok(Some(LEAF)),
            }
        });
        let error = rows.next().unwrap().unwrap_err();
        assert!(match (case, error) {
            (0, ListReadError::Fetch { id: actual, error }) =>
                actual == id && error.to_string() == "test source failure",
            (1, ListReadError::MissingPart { id: missing }) => missing == id,
            (2, ListReadError::HashMismatch { expected, actual }) =>
                expected == id && actual == GrainId::of(LEAF),
            _ => false,
        });
        assert!(rows.next().is_none());
        drop(rows);
        assert_eq!(calls, 1);
    }
}

/// Writes the descriptor independently, including combinations that the codec must refuse.
fn volume(mode: u8, root: Option<GrainId>, count: u64, flag: u8) -> Vec<u8> {
    let mut bytes = if root.is_some() { SELECTED } else { ORDINARY }.to_vec();
    bytes[19] = mode;
    bytes[20..28].copy_from_slice(&count.to_be_bytes());
    if let Some(root) = root {
        bytes[29..62].copy_from_slice(&root.to_bytes());
    }
    *bytes.last_mut().unwrap() = flag;
    bytes
}

/// Frames rule row blobs without validating their bytes or order.
fn rule_leaf(rows: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    ordered_leaf(0x1a, rows)
}

/// Builds rules and records the bytes delivered by the sink.
fn build(
    rows: impl IntoIterator<Item = (Vec<Name>, RuleKind)>,
    flag: bool,
    parts: &mut Parts,
) -> Result<VolumeRules, ListBuildError<io::Error>> {
    VolumeRules::build(rows, flag, sink(parts))
}

/// Checks the valid prefix, exact refusal and absence of further fetches.
#[track_caller]
fn expect_error(
    parts: &Parts,
    root: GrainId,
    count: u64,
    prefix: usize,
    expected: &ListDecodeError,
) {
    let rules = VolumeRules::decode(&volume(1, Some(root), count, 0)).unwrap();
    let calls = std::cell::Cell::new(0);
    let mut rows = rules.rows(|id, cap| {
        calls.set(calls.get() + 1);
        if id == root {
            assert_eq!(cap, if count <= 16 { 1_158 } else { 694 });
            Ok(parts.get(&id).map(Vec::as_slice))
        } else {
            fetch(parts)(id, cap)
        }
    });
    for _ in 0..prefix {
        rows.next().unwrap().unwrap();
    }
    let found = rows.next();
    assert!(
        matches!(&found, Some(Err(ListReadError::Decode(error))) if error == expected),
        "expected {expected:?}, got {found:?}"
    );
    let before = calls.get();
    assert!(rows.next().is_none());
    assert_eq!(calls.get(), before);
}
