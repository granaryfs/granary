// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::io;
use std::iter::from_fn;

use super::*;
use crate::encoding::DecodeError;
use crate::encoding::record::RecordDecodeError;
use crate::lists::build::folder::tests::name;
use crate::lists::tests::{
    COPIED_FIELD_BYTES, FAIL_FIELD_RESERVATION, FULL_LEAF, LEAF, Parts, block, child_rows, fetch,
    put,
};
use crate::sheaf::push_optional_id;

const EMPTY: &[u8] = include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/empty-path");
const ONE: &[u8] = include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/one-name-path");
const SEVENTEEN: &[u8] =
    include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/seventeen-name-path");
const INNER: &[u8] =
    include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/seventeen-name-inner");
const MAX_LEAF: &[u8] = include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/maximum-leaf");

/// Stores the builder's output under its supplied IDs.
pub(in crate::lists) fn build(
    names: impl IntoIterator<Item = Name>,
    parts: &mut Parts,
) -> TreePath {
    TreePath::build(names, |id, bytes| {
        parts.insert(id, bytes.to_vec());
        Ok::<_, io::Error>(())
    })
    .unwrap()
}

#[test]
fn tree_path_crosses_blocks_without_legacy_caps() {
    for (length, height, visits) in [
        (0, 0, 0),
        (1, 0, 1),
        (15, 0, 1),
        (16, 0, 1),
        (17, 1, 3),
        (65, 1, 6),
        (255, 1, 17),
        (256, 1, 17),
        (257, 2, 20),
    ] {
        let names: Vec<_> = (0..length).map(|i| name(i % 19, 255, |_| true)).collect();
        let mut parts = Parts::new();
        let path = build(names.iter().cloned(), &mut parts);
        let path = TreePath::decode(&path.encode()).unwrap();
        assert_eq!(path.component_count(), length as u64);
        let fetches = Cell::new(0);
        let mut walked = path.names(|id, cap| {
            fetches.set(fetches.get() + 1);
            fetch(&parts)(id, cap)
        });
        assert_eq!(fetches.get(), 0);
        assert_eq!(walked.next().transpose().unwrap().as_ref(), names.first());
        assert_eq!(fetches.get(), if length == 0 { 0 } else { height + 1 });
        assert_eq!(
            walked.collect::<Result<Vec<_>, _>>().unwrap(),
            names.get(1..).unwrap_or(&[])
        );
        assert_eq!(fetches.get(), visits);
        if length == 65 {
            assert!(parts.values().map(Vec::len).sum::<usize>() > 16_384);
        }
    }
}

#[test]
fn tree_path_fixed_bytes() {
    for (length, descriptor, blocks) in [
        (0, EMPTY, &[][..]),
        (1, ONE, &[LEAF][..]),
        (17, SEVENTEEN, &[FULL_LEAF, LEAF, INNER][..]),
    ] {
        let a = Name::new(b"a".to_vec()).unwrap();
        let mut emitted = Vec::new();
        let path = TreePath::build(std::iter::repeat_n(a, length), |id, bytes| {
            assert_eq!(id, GrainId::of(bytes));
            emitted.push(bytes.to_vec());
            Ok::<_, io::Error>(())
        })
        .unwrap();
        assert_eq!(emitted, blocks);
        assert_eq!(path.encode(), descriptor);
        assert_eq!(TreePath::decode(descriptor), Ok(path));
    }
}

#[test]
fn tree_path_compares_actual_name_bytes_and_prefixes() {
    let a = Name::new(b"a".to_vec()).unwrap();
    let mut left = vec![a; 17];
    let mut right = left.clone();
    left.push(Name::new(b"aa".to_vec()).unwrap());
    right.push(Name::new(b"z".to_vec()).unwrap());
    let mut high = left.clone();
    high[17] = Name::new(vec![0x80]).unwrap();
    let mut longer = left.clone();
    longer.push(left[0].clone());
    let short = [Name::new(b"z".to_vec()).unwrap()];
    let pair = [left[0].clone(), Name::new(b"b".to_vec()).unwrap()];
    let second_byte = [Name::new(b"ab".to_vec()).unwrap()];
    let candidates = [
        &[][..],
        &left[..16],
        &left[..17],
        &left,
        &right,
        &high,
        &longer,
        &short,
        &pair,
        &left[17..],
        &second_byte,
    ];
    let mut parts = Parts::new();
    let paths: Vec<_> = candidates
        .iter()
        .map(|names| build(names.iter().cloned(), &mut parts))
        .collect();
    for (a, names_a) in paths.iter().zip(candidates) {
        for (b, names_b) in paths.iter().zip(candidates) {
            let expected = names_a
                .iter()
                .map(Name::as_bytes)
                .cmp(names_b.iter().map(Name::as_bytes));
            assert_eq!(a.compare(*b, fetch(&parts)).unwrap(), expected);
        }
    }
}

#[test]
fn tree_path_compares_equal_descriptors_without_fetching() {
    let path = TreePath::decode(SEVENTEEN).unwrap();
    assert_eq!(
        path.compare(path, |id, _| -> Result<Option<&[u8]>, io::Error> {
            panic!("compared equal descriptors by fetching {id:?}");
        })
        .unwrap(),
        Ordering::Equal
    );
}

#[test]
fn tree_path_compare_stops_at_the_first_leaf_difference() {
    let left = TreePath::decode(SEVENTEEN).unwrap();
    let mut parts = Parts::new();
    put(&mut parts, INNER.to_vec());
    put(&mut parts, FULL_LEAF.to_vec());
    let right = build(
        std::iter::repeat_n(Name::new(b"z".to_vec()).unwrap(), 16)
            .chain([Name::new(b"a".to_vec()).unwrap()]),
        &mut parts,
    );
    let later = GrainId::of(LEAF);
    parts.remove(&later).unwrap();
    assert_eq!(
        left.compare(right, |id, cap| {
            assert_ne!(id, later, "fetched a later leaf before deciding order");
            fetch(&parts)(id, cap)
        })
        .unwrap(),
        Ordering::Less
    );
}

#[test]
fn tree_path_compare_stops_at_the_end_of_a_matching_prefix() {
    let mut parts = Parts::new();
    let full = put(&mut parts, FULL_LEAF.to_vec());
    put(&mut parts, INNER.to_vec());
    let prefix = descriptor(16, full);
    let longer = TreePath::decode(SEVENTEEN).unwrap();

    let source = |id, cap| {
        assert_ne!(
            id,
            GrainId::of(LEAF),
            "fetched a leaf after the shorter path"
        );
        fetch(&parts)(id, cap)
    };
    let forward = prefix.compare(longer, source);
    let reverse = longer.compare(prefix, source);
    assert!(
        matches!(
            (&forward, &reverse),
            (Ok(Ordering::Less), Ok(Ordering::Greater))
        ),
        "{forward:?}, {reverse:?}"
    );
}

#[test]
fn tree_path_leaf_releases_spare_name_capacity() {
    for capacity in [1, 8_192] {
        let mut bytes = Vec::with_capacity(capacity);
        bytes.push(b'a');
        COPIED_FIELD_BYTES.set(false);
        TreePath::build([Name::new(bytes).unwrap()], |_, bytes| {
            assert_eq!(bytes, LEAF);
            Ok::<_, io::Error>(())
        })
        .unwrap();
        assert_eq!(COPIED_FIELD_BYTES.get(), capacity > 1);
    }
}

#[test]
fn bounded_path_name_retains_only_its_byte_length() {
    for capacity in [1, 8_192] {
        let mut bytes = Vec::with_capacity(capacity);
        bytes.push(b'a');
        let original = bytes.as_ptr();
        let name = into_bounded_name(
            Name::new(bytes).unwrap(),
            ListEncodeError::OrderedBlockAllocationFailed,
        )
        .unwrap();
        assert_eq!(name.as_bytes(), b"a");
        assert_eq!(name.capacity(), 1);
        assert_eq!(name.as_bytes().as_ptr() == original, capacity == 1);
    }
}

#[test]
fn tree_path_build_stops_polling_after_sink_failure() {
    let name = Name::new(b"a".to_vec()).unwrap();
    let mut polled = 0;
    let source = from_fn(|| {
        polled += 1;
        assert!(polled <= 16, "polled the source after a full leaf");
        Some(name.clone())
    });
    let built = TreePath::build(source, |_, bytes| {
        assert_eq!(bytes, FULL_LEAF);
        Err(io::Error::from(io::ErrorKind::Interrupted))
    });
    assert!(
        matches!(built, Err(ListBuildError::Sink(error)) if error.kind() == io::ErrorKind::Interrupted)
    );
    assert_eq!(polled, 16);
}

#[test]
fn tree_path_build_name_reservation_reports_ordered_block_error() {
    let mut bytes = Vec::with_capacity(8_192);
    bytes.push(b'a');
    let name = Name::new(bytes).unwrap();
    FAIL_FIELD_RESERVATION.set(Some(0));
    let error = TreePath::build([name], |_, _| -> Result<(), io::Error> {
        panic!("delivered a leaf after its name reservation failed");
    })
    .unwrap_err();
    assert!(matches!(
        error,
        ListBuildError::Value(ListEncodeError::OrderedBlockAllocationFailed)
    ));
}

/// Decodes a present descriptor for the supplied count and ID.
pub(super) fn descriptor(total: u64, id: GrainId) -> TreePath {
    let mut bytes = total.to_be_bytes().to_vec();
    push_optional_id(&mut bytes, Some(&id));
    TreePath::decode(&bytes).unwrap()
}

/// Accepts just the requested prefix and one error, with no later fetch or value.
#[track_caller]
fn read_error(path: TreePath, parts: &Parts, prefix: usize) -> ListReadError<io::Error> {
    let fetches = Cell::new(0);
    let mut walk = path.names(|id, _| {
        fetches.set(fetches.get() + 1);
        Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice))
    });
    for _ in 0..prefix {
        assert!(matches!(walk.next(), Some(Ok(_))));
    }
    let error = walk.next().unwrap().unwrap_err();
    let before = fetches.get();
    assert!(walk.next().is_none());
    assert!(walk.next().is_none());
    assert_eq!(fetches.get(), before);
    error
}

#[test]
fn tree_path_refuses_wrong_scope_selector_and_height() {
    let mut parts = Parts::new();
    for (offset, tag, field) in [
        (19, 0, "ordered block scope"),
        (20, 0xfd, "ordered block selector"),
    ] {
        let mut wrong = LEAF.to_vec();
        wrong[offset] = tag;
        let id = put(&mut parts, wrong);
        assert!(matches!(
            read_error(descriptor(1, id), &parts, 0),
            ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid { what })) if what == field
        ));
    }
    let leaf = put(&mut parts, LEAF.to_vec());
    let unary = put(&mut parts, block(1, 1, 1, &child_rows(&[(1, leaf)])));
    assert!(matches!(read_error(descriptor(1, unary), &parts, 0),
        ListReadError::HeightMismatch { id } if id == unary));

    let full = put(&mut parts, FULL_LEAF.to_vec());
    let root = put(
        &mut parts,
        block(1, 17, 2, &child_rows(&[(16, full), (1, unary)])),
    );
    assert!(matches!(read_error(descriptor(17, root), &parts, 16),
        ListReadError::HeightMismatch { id } if id == unary));

    let full_upper = put(
        &mut parts,
        block(1, 256, 16, &child_rows(&[(16, full); 16])),
    );
    let root = put(
        &mut parts,
        block(2, 257, 2, &child_rows(&[(256, full_upper), (1, leaf)])),
    );
    assert!(matches!(read_error(descriptor(257, root), &parts, 256),
        ListReadError::HeightMismatch { id } if id == leaf));
}

#[test]
fn tree_path_refuses_noncanonical_children() {
    let mut parts = Parts::new();
    let leaf = put(&mut parts, LEAF.to_vec());
    let full = put(&mut parts, FULL_LEAF.to_vec());
    for children in [
        vec![(16, full), (0, leaf)],
        vec![(1, leaf), (16, full)], // a short leaf in the middle
    ] {
        let root = put(&mut parts, block(1, 17, 2, &child_rows(&children)));
        assert!(matches!(
            read_error(descriptor(17, root), &parts, 0),
            ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid {
                what: "ordered child count"
            }))
        ));
    }
    for children in [vec![(16, full)], vec![(16, full), (1, leaf), (1, leaf)]] {
        let root = put(
            &mut parts,
            block(1, 17, children.len() as u64, &child_rows(&children)),
        );
        assert!(matches!(
            read_error(descriptor(17, root), &parts, 0),
            ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid {
                what: "ordered block row count"
            }))
        ));
    }
    let root = put(
        &mut parts,
        block(1, 17, 2, &child_rows(&[(16, full), (1, full)])),
    );
    assert!(matches!(read_error(descriptor(17, root), &parts, 16),
        ListReadError::TotalsMismatch { id } if id == full));
}

#[test]
fn tree_path_refuses_missing_short_and_wrong_bytes() {
    let mut parts = Parts::new();
    let leaf = GrainId::of(LEAF);
    assert!(matches!(read_error(descriptor(1, leaf), &parts, 0),
        ListReadError::MissingPart { id } if id == leaf));
    let short = put(&mut parts, LEAF[..LEAF.len() - 1].to_vec());
    assert!(matches!(
        read_error(descriptor(1, short), &parts, 0),
        ListReadError::Decode(ListDecodeError::Record(RecordDecodeError::Decode(
            DecodeError::Truncated
        )))
    ));
    let mut trailing = LEAF.to_vec();
    trailing.push(0);
    trailing[18] += 1;
    let extra = put(&mut parts, trailing);
    assert!(matches!(
        read_error(descriptor(1, extra), &parts, 0),
        ListReadError::Decode(ListDecodeError::Decode(DecodeError::TrailingBytes {
            remaining: 1
        }))
    ));
    parts.insert(leaf, vec![0; 2]);
    assert!(matches!(read_error(descriptor(1, leaf), &parts, 0),
        ListReadError::HashMismatch { expected, .. } if expected == leaf));
}

#[test]
fn tree_path_refuses_rule_row_kind() {
    let mut parts = Parts::new();
    let mut bytes = LEAF.to_vec();
    bytes[8] = 0x1a;
    let id = put(&mut parts, bytes);
    let error = read_error(descriptor(1, id), &parts, 0);
    assert!(
        matches!(
            error,
            ListReadError::Decode(ListDecodeError::Record(RecordDecodeError::UnexpectedKind {
                tag: 0x1a
            }))
        ),
        "expected a registered kind mismatch, got {error:?}"
    );
}

#[test]
fn tree_path_flags_bad_descriptor_and_leaf_rows() {
    let mut parts = Parts::new();
    for bytes in [
        &ONE[..41],
        &[ONE, &[0]].concat(),
        &[&ONE[..8], &[0]].concat(),
        &[&EMPTY[..8], &ONE[8..]].concat(),
        &[&EMPTY[..8], &[2]].concat(),
    ] {
        assert!(TreePath::decode(bytes).is_err());
    }
    for (bytes, expected) in [
        (
            block(0, 1, 0, &[]),
            DecodeError::Invalid {
                what: "ordered block row count",
            },
        ),
        (
            block(0, 1, u64::MAX, &[]),
            DecodeError::Invalid {
                what: "ordered block row count",
            },
        ),
        (
            block(
                0,
                1,
                1,
                &[&11u64.to_be_bytes()[..], &1u64.to_be_bytes(), b"aXX"].concat(),
            ),
            DecodeError::TrailingBytes { remaining: 2 },
        ),
    ] {
        let id = put(&mut parts, bytes);
        let got = read_error(descriptor(1, id), &parts, 0);
        assert!(
            matches!(got,
            ListReadError::Decode(ListDecodeError::Decode(ref error)) if *error == expected),
            "{got:?}"
        );
    }
    let mut slash = LEAF.to_vec();
    *slash.last_mut().unwrap() = b'/';
    let id = put(&mut parts, slash);
    assert!(matches!(
        read_error(descriptor(1, id), &parts, 0),
        ListReadError::Decode(ListDecodeError::Name(crate::manifest::NameError::Slash))
    ));
}

#[test]
fn tree_path_checks_caps_before_using_parts() {
    let mut parts = Parts::new();
    let full = put(&mut parts, MAX_LEAF.to_vec());
    let mut oversize = MAX_LEAF.to_vec();
    oversize.push(0);
    let leaf = put(&mut parts, oversize);
    let inner = put(
        &mut parts,
        block(1, 256, 16, &child_rows(&[(16, full); 16])),
    );
    assert_eq!(parts[&inner].len(), 694);
    let names = descriptor(256, inner)
        .names(fetch(&parts))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(names.len(), 256);
    assert!(names.iter().all(|name| name.as_bytes() == [0xff; 255]));
    let mut oversize = parts[&inner].clone();
    oversize.push(0);
    oversize[17..19].copy_from_slice(&676u16.to_be_bytes());
    let upper = put(&mut parts, oversize);
    for (total, id) in [(16, leaf), (256, upper)] {
        assert!(matches!(
            read_error(descriptor(total, id), &parts, 0),
            ListReadError::Decode(ListDecodeError::Record(RecordDecodeError::TooLarge))
        ));
    }
}

#[test]
fn tree_path_u64_max_needs_only_one_branch_to_report_missing_child() {
    let missing = GrainId::of(b"missing");
    let mut parts = Parts::new();
    let mut children = [(1 << 60, missing); 16];
    children[15].0 -= 1;
    let root = put(&mut parts, block(15, u64::MAX, 16, &child_rows(&children)));
    let path = descriptor(u64::MAX, root);
    let calls = Cell::new(0);
    let mut walk = path.names(|id, cap| {
        calls.set(calls.get() + 1);
        assert_eq!(cap, 694);
        fetch(&parts)(id, cap)
    });
    assert!(matches!(walk.next(), Some(Err(ListReadError::MissingPart { id })) if id == missing));
    assert!(walk.next().is_none());
    assert_eq!(calls.get(), 2);
}

#[test]
fn tree_path_fetch_failure_stops_one_walk_and_allows_retry() {
    let path = TreePath::decode(SEVENTEEN).unwrap();
    let mut parts = Parts::new();
    for bytes in [LEAF, FULL_LEAF, INNER] {
        put(&mut parts, bytes.to_vec());
    }
    let child = GrainId::of(FULL_LEAF);
    let mut fail_once = true;
    let mut source = |id, cap| {
        if id == child && std::mem::take(&mut fail_once) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        fetch(&parts)(id, cap)
    };
    {
        let mut walk = path.names(&mut source);
        assert!(
            matches!(walk.next(), Some(Err(ListReadError::Fetch { id, error })) if id == child && error.kind() == io::ErrorKind::Interrupted)
        );
        assert!(walk.next().is_none());
    }
    assert_eq!(
        path.names(&mut source)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .len(),
        17
    );
}
