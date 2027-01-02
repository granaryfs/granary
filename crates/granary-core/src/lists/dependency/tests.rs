// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{DependencyValidationError, PACKAGE_FACTS_CAP, validate_dependencies};
use crate::encoding::DecodeError;
use crate::encoding::record::{
    HEADER_LEN, RecordDecodeError, RecordKind, RecordOperation::Decide, record_envelope,
    write_bytes,
};
use crate::hash::GrainId;
use crate::lists::build::ListBuildError;
use crate::lists::build::folder::tests::entry;
use crate::lists::build::tests::{build as build_file, row};
use crate::lists::dependency::{
    DependencyList, DependencyRow, DependencyTarget, FactRow, PackageFacts,
};
use crate::lists::fetch::ListReadError;
use crate::lists::file::{FileContent, FileRoot, FileTotals};
use crate::lists::folder::{
    FolderContent, FolderEntry, FolderEntryKind, FolderProfile, FolderRoot, FolderTotals,
};
use crate::lists::path::{TreePath, tests::build as build_path};
use crate::lists::rules::{RuleKind, VolumeRules};
use crate::lists::tests::{
    FAIL_FIELD_RESERVATION, LEAF, Parts, block, child_rows, fetch as source, ordered_leaf, put,
    sink,
};
use crate::lists::validate::folder_tests::{
    build as build_folder, extension, fetch as folder_source,
};
use crate::lists::validate::{ListValidationError, ValidatedTree, validate_tree};
use crate::lists::{ListDecodeError, ListEncodeError};
use crate::manifest::{Name, SymlinkTarget};
use crate::sheaf::push_optional_id;
use std::cell::Cell;
use std::convert::Infallible;
use std::error::Error;
use std::io;

const FACT: &[u8] = b"GRANARY\0\xaf\x03\x07\0\0\0\0\0\0\0\x11\0\0\0\0\0\0\0\x01k\0\0\0\0\0\0\0\0";
const FACTS: &[u8] = include_bytes!("../../../fuzz/corpus/list_rows_decode/one-fact-package");
const REGULAR: DependencyTarget = DependencyTarget::File {
    executable: false,
    content: FileContent::Empty,
};

#[test]
fn fact_and_package_fixed_bytes() {
    let row = FactRow::new("k".into(), vec![]).unwrap();
    assert_eq!(FACT.len(), 36);
    assert_eq!(
        FACT,
        include_bytes!("../../../fuzz/corpus/list_rows_decode/empty-value-fact")
    );
    assert_eq!(row.encode().unwrap(), FACT);
    assert_eq!(FactRow::decode(FACT), Ok(row.clone()));

    let leaf = ordered_leaf(0xaf, [FACT]);
    assert_eq!(
        leaf,
        include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/one-fact-leaf")
    );
    let mut bytes = b"GRANARY\0\x1e\x03\x07\0\0\0\0\0\0\0\x2a\0\0\0\0\0\0\0\x01\x01".to_vec();
    bytes.extend_from_slice(&GrainId::of(&leaf).to_bytes());
    assert_eq!(bytes.len(), 61);
    assert_eq!(bytes, FACTS);
    let facts = PackageFacts::build([row.clone()], |id, emitted| {
        assert_eq!(id, GrainId::of(&leaf));
        assert_eq!(emitted, leaf);
        Ok::<_, io::Error>(())
    })
    .unwrap();
    assert_eq!(facts.encode().unwrap(), bytes);
    assert_eq!(PackageFacts::decode(&bytes), Ok(facts));
    assert_eq!(
        facts
            .rows(|_, _| Ok::<_, io::Error>(Some(&leaf)))
            .next()
            .unwrap()
            .unwrap(),
        row
    );
}

#[test]
fn fact_decode_reports_field_reservation_failures() {
    for skip in [0, 1] {
        FAIL_FIELD_RESERVATION.set(Some(skip));
        let decoded = FactRow::decode(FACT);
        FAIL_FIELD_RESERVATION.set(None);
        assert_eq!(decoded, Err(ListDecodeError::OrderedBlockAllocationFailed));
    }
}

#[test]
fn package_facts_rows_reports_key_reservation_failure_and_stops() {
    let mut parts = Parts::new();
    let facts = PackageFacts::build(
        ["k", "z"].map(|key| FactRow::new(key.into(), vec![1]).unwrap()),
        sink(&mut parts),
    )
    .unwrap();
    let reads = Cell::new(0);
    let mut rows = facts.rows(|id, cap| {
        reads.set(reads.get() + 1);
        source(&parts)(id, cap)
    });
    // Decoding the two rows copies both fields of each before retaining the first key.
    FAIL_FIELD_RESERVATION.set(Some(4));
    let first = rows.next();
    FAIL_FIELD_RESERVATION.set(None);
    assert!(
        matches!(
            first,
            Some(Err(ListReadError::Decode(
                ListDecodeError::OrderedBlockAllocationFailed
            )))
        ),
        "{first:?}"
    );
    assert!(rows.next().is_none());
    assert_eq!(reads.get(), 1);
}

#[test]
fn dependency_fixed_bytes_use_the_dependency_tags() {
    let mut parts = Parts::new();
    let member = build_path([Name::new(b"a".to_vec()).unwrap()], &mut parts);
    let dependency = build_path([Name::new(b"b".to_vec()).unwrap()], &mut parts);
    let dependency_leaf =
        include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/one-dependency-leaf");
    assert_eq!(
        ordered_leaf(
            0x1d,
            [include_bytes!(
                "../../../fuzz/corpus/list_rows_decode/dependency-empty-file"
            )]
        ),
        dependency_leaf
    );
    let mut paths = descriptor(1, Some(GrainId::of(LEAF)));
    let mut b_leaf = LEAF.to_vec();
    *b_leaf.last_mut().unwrap() = b'b';
    paths.extend(descriptor(1, Some(GrainId::of(&b_leaf))));
    for (target, suffix, fixture) in [
        (
            REGULAR,
            &[1, 0, 0][..],
            include_bytes!("../../../fuzz/corpus/list_rows_decode/dependency-empty-file")
                .as_slice(),
        ),
        (
            DependencyTarget::File {
                executable: true,
                content: FileContent::Empty,
            },
            &[2, 0, 0],
            include_bytes!("../../../fuzz/corpus/list_rows_decode/dependency-empty-executable")
                .as_slice(),
        ),
        (
            DependencyTarget::Folder(FolderContent::Empty),
            &[3, 0, 0],
            include_bytes!("../../../fuzz/corpus/list_rows_decode/dependency-empty-folder")
                .as_slice(),
        ),
        (
            DependencyTarget::Symlink(SymlinkTarget::new(b"z".to_vec()).unwrap()),
            &[4, 0, 0, 0, 0, 0, 0, 0, 1, b'z', 0],
            include_bytes!("../../../fuzz/corpus/list_rows_decode/dependency-link").as_slice(),
        ),
    ] {
        let row = DependencyRow {
            member,
            dependency,
            target,
            facts: None,
        };
        let mut body = paths.clone();
        body.extend_from_slice(suffix);
        let bytes = frame(0x1d, &body);
        assert_eq!(fixture, bytes);
        assert_eq!(row.encode().unwrap(), bytes);
        assert_eq!(DependencyRow::decode(&bytes), Ok(row.clone()));

        let facts = GrainId::of(FACTS);
        let present = DependencyRow {
            facts: Some(facts),
            ..row
        };
        *body.last_mut().unwrap() = 1;
        body.extend_from_slice(&facts.to_bytes());
        let bytes = frame(0x1d, &body);
        assert_eq!(present.encode().unwrap(), bytes);
        assert_eq!(DependencyRow::decode(&bytes), Ok(present));
    }
}

#[test]
fn dependency_fixed_bytes_for_nonempty_content() {
    let id = GrainId::of(b"content");
    for (target, tags, fields) in [
        (
            DependencyTarget::File {
                executable: false,
                content: FileContent::Piece { id, length: 7 },
            },
            [1, 1],
            b"\0\0\0\0\0\0\0\x07\0".as_slice(),
        ),
        (
            DependencyTarget::File {
                executable: true,
                content: FileContent::List(FileRoot {
                    id,
                    height: 0,
                    totals: FileTotals {
                        byte_count: 7,
                        piece_count: 2,
                    },
                }),
            },
            [2, 2],
            b"\0\0\0\0\0\0\0\0\x07\0\0\0\0\0\0\0\x02\0".as_slice(),
        ),
        (
            DependencyTarget::Folder(FolderContent::List(FolderRoot {
                id,
                height: 0,
                totals: FolderTotals {
                    name_count: 3,
                    byte_count: 7,
                    piece_count: 2,
                },
            })),
            [3, 1],
            b"\0\0\0\0\0\0\0\0\x03\0\0\0\0\0\0\0\x07\0\0\0\0\0\0\0\x02\0".as_slice(),
        ),
    ] {
        let row = DependencyRow {
            member: TreePath::default(),
            dependency: TreePath::default(),
            target,
            facts: None,
        };
        let body = [&[0; 18][..], &tags, &id.to_bytes(), fields].concat();
        let bytes = frame(0x1d, &body);
        assert_eq!(row.encode().unwrap(), bytes);
        assert_eq!(
            DependencyRow::decode(&bytes),
            Ok(row),
            "content tags {tags:?}"
        );
    }
}

#[test]
fn fact_fields_refuse_noncanonical_bytes() {
    for (key, length) in [
        (&b""[..], 0),
        (&b"k\0"[..], 0),
        (&[0xff][..], 0),
        (&[b'a'; 256][..], 0),
        (&b"k"[..], 4_097),
    ] {
        let mut body = Vec::new();
        write_bytes(key, &mut |field| body.extend_from_slice(field));
        write_bytes(&vec![0; length], &mut |field| body.extend_from_slice(field));
        assert!(
            FactRow::decode(&frame(0xaf, &body)).is_err(),
            "key length {}, value length {length}",
            key.len()
        );
    }
    assert!(FactRow::new(String::new(), vec![]).is_err());
    assert!(FactRow::new("k\0".into(), vec![]).is_err());
    assert!(FactRow::new("k".repeat(256), vec![]).is_err());
    assert!(FactRow::new("k".into(), vec![0; 4_097]).is_err());
    let maximum = FactRow::new("k".repeat(255), vec![0xff; 4_096]).unwrap();
    let mut bytes = maximum.encode().unwrap();
    assert_eq!(bytes.len(), 4_386);
    assert_eq!(FactRow::decode(&bytes), Ok(maximum));
    bytes.push(0);
    assert_eq!(
        FactRow::decode(&bytes),
        Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
    );
    assert!(FactRow::decode(&frame(0xaf, &[&FACT[HEADER_LEN..], &[0]].concat())).is_err());
}

/// Checks the multibyte key limit and round-trips the entire accepted row.
#[test]
fn fact_multibyte_key_at_byte_limit_round_trips() {
    let key = "é".repeat(127) + "a";
    let value = [0xff];
    let row = FactRow::new(key.clone(), value.to_vec()).unwrap();
    let decoded = FactRow::decode(&row.encode().unwrap()).unwrap();
    assert_eq!(decoded, row);
    assert_eq!(decoded.key(), key);
    assert_eq!(decoded.value(), value);
    assert_eq!(
        FactRow::new("é".repeat(128), vec![]),
        Err(ListEncodeError::InvalidField(DecodeError::Invalid {
            what: "fact key"
        }))
    );
}

#[test]
fn dependencies_refuse_invalid_type_payload_option_and_trailing_bytes() {
    let paths = [0; 18];
    let mut too_long = vec![4];
    write_bytes(&vec![b'z'; 4_097], &mut |field| {
        too_long.extend_from_slice(field);
    });
    too_long.push(0);
    for suffix in [
        &[0, 0, 0][..],
        &[5, 0, 0],
        &[3, 2, 0],
        &[1, 3, 0],
        &[4, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &too_long,
        &[1, 0, 2],
        &[1, 0, 0, 0],
        // A piece with length zero has no canonical nonempty file representation.
        &[&[1, 1][..], &GrainId::of(b"piece").to_bytes(), &[0; 9]].concat(),
        // A list arm cannot encode an empty folder.
        &[&[3, 1][..], &GrainId::of(b"folder").to_bytes(), &[0; 26]].concat(),
    ] {
        assert!(
            DependencyRow::decode(&frame(0x1d, &[paths.as_slice(), suffix].concat())).is_err(),
            "suffix starts with {:?}",
            suffix.get(..3)
        );
    }

    let path = TreePath::decode(&descriptor(1, Some(GrainId::of(LEAF)))).unwrap();
    let row = DependencyRow {
        member: path,
        dependency: path,
        target: DependencyTarget::Symlink(SymlinkTarget::new(vec![b'z'; 4_096]).unwrap()),
        facts: Some(GrainId::of(b"facts")),
    };
    let mut bytes = row.encode().unwrap();
    assert_eq!(bytes.len(), 4_242);
    assert_eq!(DependencyRow::decode(&bytes), Ok(row));
    bytes.push(0);
    assert_eq!(
        DependencyRow::decode(&bytes),
        Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
    );
}

#[test]
fn dependency_encoders_refuse_noncanonical_target_values() {
    let id = GrainId::of(b"target");
    for target in [
        DependencyTarget::File {
            executable: false,
            content: FileContent::Piece { id, length: 0 },
        },
        DependencyTarget::Folder(FolderContent::List(FolderRoot {
            id,
            height: 0,
            totals: FolderTotals::default(),
        })),
    ] {
        let row = DependencyRow {
            member: TreePath::default(),
            dependency: TreePath::default(),
            target,
            facts: None,
        };
        assert!(row.encode().is_err());
        let name = Name::new(b"a".to_vec()).unwrap();
        assert!(
            DependencyList::build(
                [
                    ((vec![name.clone()], vec![name.clone()]), REGULAR, None),
                    (
                        (vec![name.clone(), name.clone()], vec![name]),
                        row.target,
                        None
                    ),
                ],
                |_, _| -> Result<(), io::Error> { panic!("emitted invalid target") },
            )
            .is_err()
        );
    }
}

#[test]
fn empty_facts_refuse_and_empty_dependencies_round_trip() {
    assert!(PackageFacts::decode(&frame(0x1e, &[0; 9])).is_err());
    let mut sink = |_, _: &[u8]| -> Result<(), io::Error> { panic!("empty input emitted a block") };
    assert!(PackageFacts::build([], &mut sink).is_err());
    let list = DependencyList::build([], &mut sink).unwrap();
    assert_eq!(list.encode(), [0; 9]);
    assert_eq!(DependencyList::decode(&[0; 9]), Ok(list));
    assert!(
        list.rows(|_, _| -> Result<Option<Vec<u8>>, io::Error> {
            panic!("empty input fetched a block")
        })
        .next()
        .is_none()
    );
}

#[test]
fn both_builders_sort_by_bytes_across_leaves() {
    for count in [1u16, 16, 17, 257] {
        let rows = (0..count)
            .map(|i| FactRow::new(format!("k{i:03}"), i.to_be_bytes().to_vec()).unwrap())
            .collect::<Vec<_>>();
        let mut parts = Parts::new();
        let facts = PackageFacts::build(rows.iter().rev().cloned(), sink(&mut parts)).unwrap();
        let walked = facts
            .rows(source(&parts))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(walked, rows);

        let names = (1..=count)
            .map(|i| Name::new(format!("d{i:03}").into_bytes()).unwrap())
            .collect::<Vec<_>>();
        let list = DependencyList::build(
            names
                .iter()
                .rev()
                .map(|name| ((vec![], vec![name.clone()]), REGULAR, None)),
            sink(&mut parts),
        )
        .unwrap();
        let walked = list
            .rows(source(&parts))
            .map(|row| {
                row.unwrap()
                    .dependency
                    .names(source(&parts))
                    .next()
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let mut expected = names;
        expected.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        assert_eq!(walked, expected);
    }
}

#[test]
fn builders_order_prefixes_and_paths_that_differ_in_the_second_leaf() {
    let mut parts = Parts::new();
    let facts = PackageFacts::build(
        ["é", "z", "aa", "a"].map(|key| FactRow::new(key.into(), vec![]).unwrap()),
        sink(&mut parts),
    )
    .unwrap();
    let keys = facts
        .rows(source(&parts))
        .map(|row| row.unwrap().key().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(keys, ["a", "aa", "z", "é"]);
    let a = Name::new(vec![b'a']).unwrap();
    let mut low = vec![a.clone(); 16];
    let mut high = low.clone();
    low.push(Name::new(b"aa".to_vec()).unwrap());
    high.push(Name::new(vec![0xff]).unwrap());
    let paths = [vec![a], low, high];
    let list = DependencyList::build(
        paths
            .iter()
            .rev()
            .map(|path| ((path.clone(), path.clone()), REGULAR, None)),
        sink(&mut parts),
    )
    .unwrap();
    let walked = list
        .rows(source(&parts))
        .map(|row| {
            row.unwrap()
                .member
                .names(source(&parts))
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(walked, paths);
}

/// Checks that a descriptor round trip preserves every declaration in member-first order.
#[test]
fn dependency_builder_sorts_by_member_before_dependency() {
    let mut parts = Parts::new();
    let [a, b, z] = b"abz".map(|byte| Name::new(vec![byte]).unwrap());
    let expected = [
        (
            (vec![a.clone()], vec![b.clone()]),
            DependencyTarget::File {
                executable: true,
                content: FileContent::Empty,
            },
            Some(GrainId::of(FACTS)),
        ),
        (
            (vec![a.clone()], vec![z.clone()]),
            DependencyTarget::Folder(FolderContent::Empty),
            None,
        ),
        (
            (vec![b.clone()], vec![a]),
            DependencyTarget::Symlink(SymlinkTarget::new(b"z".to_vec()).unwrap()),
            None,
        ),
        (
            (vec![z], vec![b]),
            DependencyTarget::File {
                executable: false,
                content: FileContent::Piece {
                    id: GrainId::of(b"content"),
                    length: 7,
                },
            },
            Some(GrainId::of(b"other facts")),
        ),
    ];
    let list = DependencyList::build(expected.iter().rev().cloned(), sink(&mut parts)).unwrap();
    let list = DependencyList::decode(&list.encode()).unwrap();
    let actual = list
        .rows(source(&parts))
        .map(|row| {
            let row = row.unwrap();
            let [member, dependency] = [row.member, row.dependency].map(|path| {
                path.names(source(&parts))
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap()
            });
            ((member, dependency), row.target, row.facts)
        })
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn dependency_reader_orders_by_member_before_dependency() {
    let mut parts = Parts::new();
    let [a, b, z] = b"abz".map(|byte| build_path([Name::new(vec![byte]).unwrap()], &mut parts));
    let [first, second] = [(a, z), (b, a)].map(|(member, dependency)| {
        DependencyRow {
            member,
            dependency,
            target: REGULAR,
            facts: None,
        }
        .encode()
        .unwrap()
    });
    let root = put(&mut parts, ordered_leaf(0x1d, [&first, &second]));
    assert_eq!(
        walk(0x1d, 2, root, source(&parts))
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .len(),
        2
    );
    let root = put(&mut parts, ordered_leaf(0x1d, [&second, &first]));
    assert_refusal(&parts, 0x1d, 2, root, 1, "dependency path pair order");
}

/// Checks that each builder reports its own duplicate error before emitting any blocks.
#[test]
fn builders_refuse_duplicate_keys_before_delivering_blocks() {
    let fact = FactRow::new("k".into(), vec![]).unwrap();
    let fact_with_value = FactRow::new("k".into(), vec![1]).unwrap();
    let mut sink_calls = 0;
    let facts = PackageFacts::build([fact, fact_with_value], |_, _| {
        sink_calls += 1;
        Ok::<_, Infallible>(())
    });
    assert_eq!(sink_calls, 0);

    let row = ((vec![], vec![]), REGULAR, None);
    let dependencies = DependencyList::build(
        [row.clone(), (row.0, row.1, Some(GrainId::of(b"facts")))],
        |_, _| {
            sink_calls += 1;
            Ok::<_, Infallible>(())
        },
    );
    assert_eq!(sink_calls, 0);
    assert_eq!(
        (facts, dependencies),
        (
            Err(ListBuildError::Value(ListEncodeError::DuplicateFactKey)),
            Err(ListBuildError::Value(ListEncodeError::DuplicateDependency))
        )
    );
}

/// Exercises the impossible lower-bound guard before the first reservation.
#[test]
fn builders_report_reservation_failure() {
    let facts =
        std::iter::repeat_n((), usize::MAX).map(|()| panic!("polled an unrepresentable count"));
    let dependencies =
        std::iter::repeat_n((), usize::MAX).map(|()| panic!("polled an unrepresentable count"));
    let sink = |_, _: &[u8]| Ok::<_, io::Error>(());
    assert!(matches!(
        PackageFacts::build(facts, sink),
        Err(ListBuildError::Value(
            ListEncodeError::OrderedBlockAllocationFailed
        ))
    ));
    assert!(matches!(
        DependencyList::build(dependencies, sink),
        Err(ListBuildError::Value(
            ListEncodeError::OrderedBlockAllocationFailed
        ))
    ));
}

#[test]
fn readers_refuse_duplicates_and_inversions_with_valid_block_ids() {
    let mut parts = Parts::new();
    for selector in [0xaf, 0x1d] {
        let rows = (1u8..=17)
            .map(|i| {
                if selector == 0xaf {
                    FactRow::new(format!("{i:02}"), vec![])
                        .unwrap()
                        .encode()
                        .unwrap()
                } else {
                    let path = build_path([Name::new(vec![i]).unwrap()], &mut parts);
                    DependencyRow {
                        member: TreePath::default(),
                        dependency: path,
                        target: REGULAR,
                        facts: None,
                    }
                    .encode()
                    .unwrap()
                }
            })
            .collect::<Vec<_>>();
        let left = put(&mut parts, ordered_leaf(selector, &rows[..16]));
        let (duplicate, inversion) = if selector == 0xaf {
            ("duplicate fact key", "fact key order")
        } else {
            (
                "duplicate dependency path pair",
                "dependency path pair order",
            )
        };
        // Exercise key equality with different payloads within and across leaves.
        for (index, prefix) in [(1, 1), (15, 16)] {
            let first = &rows[index];
            let mut cases = vec![(first.clone(), duplicate), (rows[0].clone(), inversion)];
            if selector == 0xaf {
                let row = FactRow::decode(first).unwrap();
                let changed = FactRow::new(row.key().into(), vec![1]).unwrap();
                cases.push((changed.encode().unwrap(), duplicate));
            } else {
                let row = DependencyRow::decode(first).unwrap();
                let changed_target = DependencyRow {
                    target: DependencyTarget::Folder(FolderContent::Empty),
                    ..row
                };
                let changed_facts = DependencyRow {
                    facts: Some(GrainId::of(FACTS)),
                    ..row
                };
                cases.push((changed_target.encode().unwrap(), duplicate));
                cases.push((changed_facts.encode().unwrap(), duplicate));
            }
            for (failing, expected) in cases {
                let (root, count) = if prefix == 1 {
                    (
                        put(
                            &mut parts,
                            ordered_leaf(selector, [first, &failing, &rows[16]]),
                        ),
                        3,
                    )
                } else {
                    let tail = put(&mut parts, ordered_leaf(selector, [&failing, &rows[16]]));
                    let mut root = block(1, 18, 2, &child_rows(&[(16, left), (2, tail)]));
                    root[20] = selector;
                    (put(&mut parts, root), 18)
                };
                assert_refusal(&parts, selector, count, root, prefix, expected);
            }
        }
    }
}

#[test]
fn readers_refuse_wrong_selector_and_record_kind_with_valid_ids() {
    let mut parts = Parts::new();
    let mut dependency = vec![0; 18];
    dependency.extend([1, 0, 0]);
    let dependency = frame(0x1d, &dependency);
    let fact = FactRow::new("key-length".into(), vec![])
        .unwrap()
        .encode()
        .unwrap();
    for (selector, data, other, other_data, cap) in [
        (0xaf, fact.as_slice(), 0x1d, dependency.as_slice(), 70_342),
        (0x1d, dependency.as_slice(), 0xaf, fact.as_slice(), 68_038),
    ] {
        for (leaf, expected) in [
            (
                ordered_leaf(other, [data]),
                DecodeError::Invalid {
                    what: "ordered block selector",
                }
                .into(),
            ),
            (
                ordered_leaf(selector, [other_data]),
                ListDecodeError::Record(RecordDecodeError::UnexpectedKind { tag: other }),
            ),
        ] {
            let root = put(&mut parts, leaf);
            let mut rows = walk(selector, 1, root, |id, actual_cap| {
                assert_eq!((id, actual_cap), (root, cap));
                Ok(Some(parts[&id].as_slice()))
            });
            assert!(
                matches!(rows.next(), Some(Err(ListReadError::Decode(error))) if error == expected)
            );
            assert!(rows.next().is_none());
        }
    }
}

#[test]
fn readers_stop_after_source_error_missing_block_or_wrong_id() {
    let mut dependency = vec![0; 18];
    dependency.extend([1, 0, 0]);
    let dependency = frame(0x1d, &dependency);
    for (selector, row, cap) in [(0xaf, FACT, 70_342), (0x1d, dependency.as_slice(), 68_038)] {
        let id = GrainId::of(&ordered_leaf(selector, [row]));
        for case in 0..3 {
            let calls = Cell::new(0);
            let fetch = |requested, actual_cap| {
                calls.set(calls.get() + 1);
                assert_eq!((requested, actual_cap), (id, cap));
                match case {
                    0 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                    1 => Ok(None),
                    _ => Ok(Some(LEAF)),
                }
            };
            let mut rows = walk(selector, 1, id, fetch);
            assert!(match (case, rows.next().unwrap().unwrap_err()) {
                (0, ListReadError::Fetch { id: actual, error }) =>
                    actual == id && error.kind() == io::ErrorKind::Interrupted,
                (1, ListReadError::MissingPart { id: actual }) => actual == id,
                (2, ListReadError::HashMismatch { expected, actual }) =>
                    expected == id && actual == GrainId::of(LEAF),
                _ => false,
            });
            assert!(rows.next().is_none());
            assert_eq!(calls.get(), 1);
        }
    }
}

#[test]
fn source_failure_does_not_visit_a_later_leaf() {
    let mut parts = Parts::new();
    let mut leaves = (1..=33).map(|i| {
        FactRow::new(format!("{i:02}"), vec![])
            .unwrap()
            .encode()
            .unwrap()
    });
    let first = put(&mut parts, ordered_leaf(0xaf, leaves.by_ref().take(16)));
    let failing = put(&mut parts, ordered_leaf(0xaf, leaves.by_ref().take(16)));
    let last = put(&mut parts, ordered_leaf(0xaf, leaves));
    let mut root = block(
        1,
        33,
        3,
        &child_rows(&[(16, first), (16, failing), (1, last)]),
    );
    root[20] = 0xaf;
    let root = put(&mut parts, root);

    let reads = Cell::new(0);
    let mut rows = walk(0xaf, 33, root, |id, cap| {
        reads.set(reads.get() + 1);
        if id == failing {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        source(&parts)(id, cap)
    });
    for _ in 0..16 {
        rows.next().unwrap().unwrap();
    }
    assert!(matches!(rows.next(), Some(Err(ListReadError::Fetch { id, .. })) if id == failing));
    assert!(rows.next().is_none());
    assert_eq!(reads.get(), 3);
}

#[test]
fn dependency_reader_checks_both_paths_even_in_the_first_row() {
    for missing_member in [false, true] {
        let mut parts = Parts::new();
        let mut row = DependencyRow {
            member: TreePath::default(),
            dependency: TreePath::default(),
            target: REGULAR,
            facts: None,
        };
        let missing = TreePath::decode(&descriptor(1, Some(GrainId::of(LEAF)))).unwrap();
        if missing_member {
            row.member = missing;
        } else {
            row.dependency = missing;
        }
        let root = put(&mut parts, ordered_leaf(0x1d, [&row.encode().unwrap()]));
        let mut walked = walk(0x1d, 1, root, source(&parts));
        assert!(
            matches!(walked.next(), Some(Err(ListReadError::MissingPart { id })) if Some(id) == missing.root())
        );
        assert!(walked.next().is_none());
    }
}

#[test]
fn dependency_reader_checks_later_path_suffixes() {
    let mut parts = Parts::new();
    let [a, z] = b"az".map(|byte| build_path([Name::new(vec![byte]).unwrap()], &mut parts));
    let [b, c] = b"bc".map(|byte| Name::new(vec![byte]).unwrap());
    let bad_leaves = [&b, &c].map(|name| build_path([name.clone()], &mut parts).root().unwrap());
    let member = build_path(std::iter::repeat_n(b, 17), &mut parts);
    let dependency = build_path(std::iter::repeat_n(c, 17), &mut parts);
    let rows = [(a, z), (member, dependency), (z, a)].map(|(member, dependency)| {
        DependencyRow {
            member,
            dependency,
            target: REGULAR,
            facts: None,
        }
        .encode()
        .unwrap()
    });
    let root = put(&mut parts, ordered_leaf(0x1d, rows));
    let refused = bad_leaves.map(|leaf| {
        [None, Some(LEAF)].map(|replacement| {
            let reads = Cell::new(0);
            let mut rows = walk(0x1d, 3, root, |id, cap| {
                reads.set(reads.get() + 1);
                if id == leaf {
                    Ok(replacement)
                } else {
                    source(&parts)(id, cap)
                }
            });
            assert!(matches!(rows.next(), Some(Ok(()))));
            let second = rows.next();
            let before = reads.get();
            assert!(rows.next().is_none());
            assert!(rows.next().is_none());
            assert_eq!(reads.get(), before);
            match (second, replacement) {
                (Some(Err(ListReadError::MissingPart { id })), None) => id == leaf,
                (Some(Err(ListReadError::HashMismatch { expected, actual })), Some(bytes)) => {
                    expected == leaf && actual == GrainId::of(bytes)
                }
                _ => false,
            }
        })
    });
    // Each path must refuse both the missing leaf and the leaf with the wrong ID.
    assert_eq!(refused, [[true, true], [true, true]]);
}

/// Checks the valid prefix, then requires the specified decode refusal and no further fetches.
#[track_caller]
fn assert_refusal(
    parts: &Parts,
    selector: u8,
    count: u64,
    id: GrainId,
    prefix: usize,
    what: &'static str,
) {
    let calls = Cell::new(0);
    let mut rows = walk(selector, count, id, |id, cap| {
        calls.set(calls.get() + 1);
        source(parts)(id, cap)
    });
    for _ in 0..prefix {
        rows.next().unwrap().unwrap();
    }
    let refused = rows.next();
    assert!(
        matches!(refused, Some(Err(ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid { what: actual })))) if actual == what),
        "expected {what}, got {refused:?}"
    );
    let before = calls.get();
    assert!(rows.next().is_none());
    assert_eq!(calls.get(), before);
}

/// Projects either row type to a unit result for shared refusal assertions.
fn walk<'a>(
    selector: u8,
    count: u64,
    root: GrainId,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<&'a [u8]>, io::Error> + 'a,
) -> Box<dyn Iterator<Item = Result<(), ListReadError<io::Error>>> + 'a> {
    let list = descriptor(count, Some(root));
    if selector == 0xaf {
        Box::new(
            PackageFacts::decode(&frame(0x1e, &list))
                .unwrap()
                .rows(fetch)
                .map(|row| row.map(drop)),
        )
    } else {
        Box::new(
            DependencyList::decode(&list)
                .unwrap()
                .rows(fetch)
                .map(|row| row.map(drop)),
        )
    }
}

/// Writes a test frame for the supplied raw kind and fields.
fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = record_envelope(RecordKind::RuleRow, 3, body.len() as u64, usize::MAX)
        .unwrap()
        .to_vec();
    bytes[8] = kind;
    bytes.extend_from_slice(body);
    bytes
}

/// Writes the independently supplied list count and optional ID.
fn descriptor(count: u64, root: Option<GrainId>) -> Vec<u8> {
    let mut bytes = count.to_be_bytes().to_vec();
    push_optional_id(&mut bytes, root.as_ref());
    bytes
}

const PROFILE: FolderProfile = FolderProfile::WORKING;

/// Creates a folder occurrence with the shared entry defaults.
fn occurrence(name: &str, kind: FolderEntryKind) -> FolderEntry {
    FolderEntry {
        kind,
        ..entry(Name::new(name.as_bytes().to_vec()).unwrap(), 0)
    }
}

/// Supplies candidate list bytes within a fixed fixture read budget.
fn candidate_source<'a>(
    parts: &'a Parts,
    budget: usize,
) -> impl Fn(GrainId, usize) -> Result<Option<&'a [u8]>, io::Error> {
    let remaining = Cell::new(budget);
    move |id, cap| {
        remaining.set(
            remaining
                .get()
                .checked_sub(1)
                .ok_or_else(|| io::Error::other("fixture read budget exhausted"))?,
        );
        if cap == PROFILE.byte_limit() {
            return folder_source(PROFILE, parts)(id, cap);
        }
        if cap == PACKAGE_FACTS_CAP {
            let bytes = parts.get(&id).map(Vec::as_slice);
            assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
            return Ok(bytes);
        }
        source(parts)(id, cap)
    }
}

/// Checks a resulting tree with no file pieces in the fixture.
fn checked(root: FolderContent, parts: &Parts) -> ValidatedTree {
    validate_tree(root, PROFILE, Decide, folder_source(PROFILE, parts), |_| {
        unreachable!("fixture uses no pieces")
    })
    .unwrap()
}

/// Accepts a complete cycle and refuses missing members and targets.
#[test]
fn dependency_cycle_uses_one_checked_final_tree() {
    let regular = FolderEntryKind::File {
        executable: false,
        content: FileContent::Empty,
    };
    let a = occurrence("a", regular.clone());
    let b = occurrence("b", regular);
    let (root, mut parts) = build_folder(PROFILE, [a.clone(), b.clone()]);
    let (only_a, a_parts) = build_folder(PROFILE, [a.clone()]);
    let (only_b, b_parts) = build_folder(PROFILE, [b.clone()]);
    parts.extend(a_parts);
    parts.extend(b_parts);
    let deps = DependencyList::build(
        [
            ((vec![a.name.clone()], vec![b.name.clone()]), REGULAR, None),
            ((vec![b.name], vec![a.name]), REGULAR, None),
        ],
        sink(&mut parts),
    )
    .unwrap();
    let rules = VolumeRules::default();
    validate_dependencies(
        &checked(root, &parts),
        rules,
        Some(deps),
        candidate_source(&parts, 128),
    )
    .unwrap();
    for (root, missing) in [(only_a, b"b"), (only_b, b"a")] {
        let path = build_path([Name::new(missing.to_vec()).unwrap()], &mut parts);
        assert!(matches!(
            validate_dependencies(&checked(root, &parts), rules, Some(deps), candidate_source(&parts, 128)),
            Err(DependencyValidationError::MissingPath { path: got }) if got == path
        ));
    }
    // A single edge has no reverse edge that could report the same missing path.
    let a = Name::new(b"a".to_vec()).unwrap();
    let b = Name::new(b"b".to_vec()).unwrap();
    let outbound = DependencyList::build(
        [((vec![a.clone()], vec![b.clone()]), REGULAR, None)],
        sink(&mut parts),
    )
    .unwrap();
    for (root, missing) in [(only_b, a), (only_a, b)] {
        let path = build_path([missing], &mut parts);
        assert!(matches!(
            validate_dependencies(&checked(root, &parts), rules, Some(outbound), candidate_source(&parts, 64)),
            Err(DependencyValidationError::MissingPath { path: got }) if got == path
        ));
    }
    validate_dependencies(
        &checked(FolderContent::Empty, &parts),
        rules,
        Some(DependencyList::default()),
        candidate_source(&parts, 0),
    )
    .unwrap();
}

/// Checks target kind, executable status and content against the final entry.
#[test]
fn dependency_targets_match_exact_kind_and_content() {
    let link = SymlinkTarget::new(b"../missing".to_vec()).unwrap();
    let file = occurrence(
        "file",
        FolderEntryKind::File {
            executable: true,
            content: FileContent::Empty,
        },
    );
    let one_byte = |byte| build_file([row(byte)]).0;
    let data_target = |byte| DependencyTarget::File {
        executable: false,
        content: one_byte(byte),
    };
    let data = occurrence(
        "data",
        FolderEntryKind::File {
            executable: false,
            content: one_byte(b'y'),
        },
    );
    let folder = occurrence("folder", FolderEntryKind::Folder(FolderContent::Empty));
    let link_entry = occurrence("link", FolderEntryKind::Symlink(link.clone()));
    let data_name = data.name.clone();
    let link_name = link_entry.name.clone();
    let file_name = file.name.clone();
    let folder_name = folder.name.clone();
    let (root, mut parts) = build_folder(PROFILE, [data, file, folder, link_entry]);
    let rules = VolumeRules::default();
    let tree = validate_tree(
        root,
        PROFILE,
        Decide,
        folder_source(PROFILE, &parts),
        |_| Ok(1),
    )
    .unwrap();
    for (name, target, matches_tree) in [
        (data_name.clone(), data_target(b'y'), true),
        (data_name, data_target(b'x'), false),
        (
            file_name.clone(),
            DependencyTarget::File {
                executable: true,
                content: FileContent::Empty,
            },
            true,
        ),
        (file_name.clone(), REGULAR, false),
        (
            file_name.clone(),
            DependencyTarget::File {
                executable: true,
                content: one_byte(b'x'),
            },
            false,
        ),
        (
            file_name,
            DependencyTarget::Folder(FolderContent::Empty),
            false,
        ),
        (
            folder_name.clone(),
            DependencyTarget::Folder(FolderContent::Empty),
            true,
        ),
        (folder_name, DependencyTarget::Folder(root), false),
        (link_name.clone(), DependencyTarget::Symlink(link), true),
        (
            link_name,
            DependencyTarget::Symlink(SymlinkTarget::new(b"../absents".to_vec()).unwrap()),
            false,
        ),
    ] {
        let path = build_path([name.clone()], &mut parts);
        let deps = DependencyList::build([((vec![], vec![name]), target, None)], sink(&mut parts))
            .unwrap();
        let result = validate_dependencies(&tree, rules, Some(deps), candidate_source(&parts, 64));
        if matches_tree {
            result.unwrap();
        } else {
            assert!(
                matches!(result, Err(DependencyValidationError::TargetMismatch { path: got }) if got == path)
            );
        }
    }
}

/// Walks folders and refuses traversal through files or links and paths naming opaque entries.
#[test]
fn dependency_paths_are_checked_without_following_links_or_opaque_entries() {
    enum PathFailure {
        NotFolder,
        OpaquePath,
    }

    let link = occurrence(
        "link",
        FolderEntryKind::Symlink(SymlinkTarget::new(b"real".to_vec()).unwrap()),
    );
    let opaque = occurrence("opaque", extension(0));
    let file = occurrence(
        "file",
        FolderEntryKind::File {
            executable: false,
            content: FileContent::Empty,
        },
    );
    let (nested, mut parts) = build_folder(PROFILE, [file.clone()]);
    let real = occurrence("real", FolderEntryKind::Folder(nested));
    let (root, outer) = build_folder(PROFILE, [link.clone(), opaque.clone(), real.clone()]);
    parts.extend(outer);
    let tree = checked(root, &parts);
    for (names, failure) in [
        (vec![real.name.clone(), file.name.clone()], None),
        (
            vec![real.name, file.name.clone(), file.name.clone()],
            Some(PathFailure::NotFolder),
        ),
        (
            vec![link.name, file.name.clone()],
            Some(PathFailure::NotFolder),
        ),
        (vec![opaque.name.clone()], Some(PathFailure::OpaquePath)),
        (vec![opaque.name, file.name], Some(PathFailure::OpaquePath)),
    ] {
        let path = build_path(names.clone(), &mut parts);
        let deps =
            DependencyList::build([((vec![], names), REGULAR, None)], sink(&mut parts)).unwrap();
        let result = validate_dependencies(
            &tree,
            VolumeRules::default(),
            Some(deps),
            candidate_source(&parts, 64),
        );
        match failure {
            None => result.unwrap(),
            Some(PathFailure::OpaquePath) => assert!(
                matches!(result, Err(DependencyValidationError::OpaquePath { path: got }) if got == path)
            ),
            Some(PathFailure::NotFolder) => assert!(
                matches!(result, Err(DependencyValidationError::NotFolder { path: got }) if got == path)
            ),
        }
    }
}

/// Propagates source budget exhaustion and refuses changed bytes under the checked root ID.
#[test]
fn dependency_validation_refuses_stale_tree_reads_and_source_budget_exhaustion() {
    let a = occurrence("a", FolderEntryKind::Folder(FolderContent::Empty));
    let (root, mut parts) = build_folder(PROFILE, [a.clone()]);
    let tree = checked(root, &parts);
    let deps = DependencyList::build(
        [(
            (vec![], vec![a.name]),
            DependencyTarget::Folder(FolderContent::Empty),
            None,
        )],
        sink(&mut parts),
    )
    .unwrap();
    let FolderContent::List(root) = root else {
        unreachable!()
    };
    let (other, mut other_parts) = build_folder(
        PROFILE,
        [occurrence(
            "b",
            FolderEntryKind::Folder(FolderContent::Empty),
        )],
    );
    let FolderContent::List(other) = other else {
        unreachable!()
    };
    assert!(matches!(
        validate_dependencies(&tree, VolumeRules::default(), Some(deps), candidate_source(&parts, 0)),
        Err(DependencyValidationError::Read(ListReadError::Fetch { error, .. }))
            if error.to_string() == "fixture read budget exhausted"
    ));
    parts.insert(root.id, other_parts.remove(&other.id).unwrap());
    assert!(matches!(
        validate_dependencies(&tree, VolumeRules::default(), Some(deps), candidate_source(&parts, 64)),
        Err(DependencyValidationError::Folder(ListValidationError::Read(ListReadError::HashMismatch { expected, actual })))
            if expected == root.id && actual == other.id
    ));
}

/// Requires a list for safe removal even before other rules, and checks later edges in it.
#[test]
fn safe_removal_requires_and_validates_dependency_list() {
    let member = occurrence("member", FolderEntryKind::Folder(FolderContent::Empty));
    let (root, mut parts) = build_folder(PROFILE, [member.clone()]);
    let rules = VolumeRules::build(
        [(vec![], RuleKind::SafeRemovalFolder)],
        false,
        sink(&mut parts),
    )
    .unwrap();
    let tree = checked(root, &parts);
    assert!(matches!(
        validate_dependencies(&tree, rules, None, candidate_source(&parts, 16)),
        Err(DependencyValidationError::MissingDependencyList)
    ));
    let fixed = (vec![member.name.clone()], RuleKind::FixedMember);
    let with_later_rule = VolumeRules::build(
        [(vec![], RuleKind::SafeRemovalFolder), fixed.clone()],
        false,
        sink(&mut parts),
    )
    .unwrap();
    assert!(matches!(
        validate_dependencies(&tree, with_later_rule, None, candidate_source(&parts, 16)),
        Err(DependencyValidationError::MissingDependencyList)
    ));
    let ordinary = VolumeRules::build([fixed], false, sink(&mut parts)).unwrap();
    validate_dependencies(&tree, ordinary, None, candidate_source(&parts, 16)).unwrap();
    validate_dependencies(
        &tree,
        rules,
        Some(DependencyList::default()),
        candidate_source(&parts, 16),
    )
    .unwrap();
    let member_path = build_path([member.name.clone()], &mut parts);
    let wrong_edge = DependencyList::build(
        [
            ((vec![], vec![]), DependencyTarget::Folder(root), None),
            ((vec![], vec![member.name]), REGULAR, None),
        ],
        sink(&mut parts),
    )
    .unwrap();
    assert!(matches!(
        validate_dependencies(&tree, rules, Some(wrong_edge), candidate_source(&parts, 64)),
        Err(DependencyValidationError::TargetMismatch { path }) if path == member_path
    ));
    validate_dependencies(
        &tree,
        VolumeRules::default(),
        None,
        candidate_source(&parts, 0),
    )
    .unwrap();
}

/// Checks each rule against each supported entry kind and refuses an absent path.
#[test]
fn volume_rules_are_checked_against_the_final_tree() {
    let link = occurrence(
        "link",
        FolderEntryKind::Symlink(SymlinkTarget::new(b"missing".to_vec()).unwrap()),
    );
    let file = occurrence(
        "file",
        FolderEntryKind::File {
            executable: false,
            content: FileContent::Empty,
        },
    );
    let folder = occurrence("folder", FolderEntryKind::Folder(FolderContent::Empty));
    let link_name = link.name.clone();
    let cases = [
        (folder.name.clone(), [true, false, true, true]),
        (file.name.clone(), [true, false, false, false]),
        (link.name.clone(), [true, true, false, false]),
    ];
    let (root, mut parts) = build_folder(PROFILE, [file, folder, link]);
    let tree = checked(root, &parts);
    let kinds = [
        RuleKind::FixedMember,
        RuleKind::MovingLink,
        RuleKind::GrowingFolder,
        RuleKind::SafeRemovalFolder,
    ];
    for (name, expected) in cases {
        let path = build_path([name.clone()], &mut parts);
        for (kind, applies) in kinds.into_iter().zip(expected) {
            let rules =
                VolumeRules::build([(vec![name.clone()], kind)], false, sink(&mut parts)).unwrap();
            // Only a safe-removal rule needs a dependency list.
            let deps = (kind == RuleKind::SafeRemovalFolder).then(DependencyList::default);
            let result = validate_dependencies(&tree, rules, deps, candidate_source(&parts, 64));
            if applies {
                assert!(result.is_ok(), "{kind:?} on {name:?}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(DependencyValidationError::RuleKindMismatch { path: got, kind: got_kind }) if got == path && got_kind == kind),
                    "{kind:?} on {name:?}: {result:?}"
                );
            }
        }
    }
    let path = build_path([link_name.clone()], &mut parts);
    let rules = VolumeRules::build(
        [
            (vec![], RuleKind::GrowingFolder),
            (vec![link_name], RuleKind::MovingLink),
        ],
        false,
        sink(&mut parts),
    )
    .unwrap();
    assert!(matches!(
        validate_dependencies(&checked(FolderContent::Empty, &parts), rules, None, candidate_source(&parts, 64)),
        Err(DependencyValidationError::MissingPath { path: got }) if got == path
    ));
}

/// Checks that a structurally accepted opaque entry cannot satisfy a fixed-member rule.
#[test]
fn fixed_member_rule_refuses_opaque_entry() {
    let opaque = occurrence("opaque", extension(0));
    let (root, mut parts) = build_folder(PROFILE, [opaque.clone()]);
    let tree = checked(root, &parts);
    let path = build_path([opaque.name.clone()], &mut parts);
    let rules = VolumeRules::build(
        [(vec![opaque.name], RuleKind::FixedMember)],
        false,
        sink(&mut parts),
    )
    .unwrap();
    assert!(matches!(
        validate_dependencies(&tree, rules, None, candidate_source(&parts, 64)),
        Err(DependencyValidationError::OpaquePath { path: got }) if got == path
    ));
}

/// Refuses a duplicate edge or fact key after a valid first row.
#[test]
fn dependency_validation_consumes_duplicate_edges_and_fact_rows() {
    let mut parts = Parts::new();
    let tree = checked(FolderContent::Empty, &parts);
    let row = DependencyRow {
        member: TreePath::default(),
        dependency: TreePath::default(),
        target: DependencyTarget::Folder(FolderContent::Empty),
        facts: None,
    };
    let bytes = row.encode().unwrap();
    let id = put(&mut parts, ordered_leaf(0x1d, [&bytes, &bytes]));
    let deps = DependencyList::decode(&descriptor(2, Some(id))).unwrap();
    assert!(matches!(
        validate_dependencies(
            &tree,
            VolumeRules::default(),
            Some(deps),
            candidate_source(&parts, 64)
        ),
        Err(DependencyValidationError::Read(ListReadError::Decode(
            ListDecodeError::Decode(DecodeError::Invalid {
                what: "duplicate dependency path pair"
            })
        )))
    ));
    let id = put(&mut parts, ordered_leaf(0xaf, [FACT, FACT]));
    let facts = frame(0x1e, &descriptor(2, Some(id)));
    let id = put(&mut parts, facts);
    let deps = DependencyList::build([((vec![], vec![]), row.target, Some(id))], sink(&mut parts))
        .unwrap();
    assert!(matches!(
        validate_dependencies(
            &tree,
            VolumeRules::default(),
            Some(deps),
            candidate_source(&parts, 64)
        ),
        Err(DependencyValidationError::Read(ListReadError::Decode(
            ListDecodeError::Decode(DecodeError::Invalid {
                what: "duplicate fact key"
            })
        )))
    ));
}

/// Requires each referenced facts record and checks its byte cap and identity.
#[test]
fn dependency_validation_requires_facts_and_checks_identity() {
    let mut parts = Parts::new();
    let facts = PackageFacts::build(
        [FactRow::new("pkg".into(), vec![1]).unwrap()],
        sink(&mut parts),
    )
    .unwrap();
    let bytes = facts.encode().unwrap();
    let id = GrainId::of(&bytes);
    let deps = DependencyList::build(
        [(
            (vec![], vec![]),
            DependencyTarget::Folder(FolderContent::Empty),
            Some(id),
        )],
        sink(&mut parts),
    )
    .unwrap();
    let tree = checked(FolderContent::Empty, &parts);
    let rules = VolumeRules::default();
    assert!(matches!(
        validate_dependencies(&tree, rules, Some(deps), candidate_source(&parts, 64)),
        Err(DependencyValidationError::Read(ListReadError::MissingPart { id: got })) if got == id
    ));
    // Undecodable bytes show that identity is checked before decoding.
    for wrong in [FACTS.to_vec(), vec![0]] {
        parts.insert(id, wrong);
        assert!(matches!(
            validate_dependencies(&tree, rules, Some(deps), candidate_source(&parts, 64)),
            Err(DependencyValidationError::Read(ListReadError::HashMismatch { expected, .. })) if expected == id
        ));
    }
    {
        let oversized = [0; FACTS.len() + 1];
        let bounded = candidate_source(&parts, 64);
        let fetch = |requested, cap| {
            if requested == id {
                assert_eq!(cap, FACTS.len());
                Ok(Some(oversized.as_slice()))
            } else {
                bounded(requested, cap)
            }
        };
        assert!(matches!(
            validate_dependencies(&tree, rules, Some(deps), fetch),
            Err(DependencyValidationError::Read(ListReadError::Decode(
                ListDecodeError::Record(RecordDecodeError::TooLarge)
            )))
        ));
    }
    parts.insert(id, bytes);
    validate_dependencies(&tree, rules, Some(deps), candidate_source(&parts, 64)).unwrap();
}

/// Preserves both typed causes with a distinct message at the dependency boundary.
#[test]
fn dependency_validation_errors_add_context_to_their_sources() {
    let read = DependencyValidationError::<Infallible>::Read(ListReadError::MissingPart {
        id: GrainId::of(b"missing"),
    });
    let folder =
        DependencyValidationError::<Infallible>::Folder(ListValidationError::FolderMissingCut {
            height: 0,
        });
    let read_cause = read.source().unwrap();
    let folder_cause = folder.source().unwrap();
    assert!(read_cause.is::<ListReadError<Infallible>>());
    assert!(folder_cause.is::<ListValidationError<Infallible>>());
    assert_ne!(read.to_string(), read_cause.to_string());
    assert_ne!(folder.to_string(), folder_cause.to_string());
}
