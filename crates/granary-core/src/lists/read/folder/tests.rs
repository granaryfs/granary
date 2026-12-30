// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::io;

use crate::encoding::record::{RecordDecodeError, RecordOperation::Read};
use crate::lists::build::folder::tests::{entry, name, raw};
use crate::lists::folder::FolderProfile;
use crate::lists::validate::folder_tests::{build, fetch, natural_rows};
use crate::lists::validate::validate_folder;

use super::*;

/// Checks exact and gap selection and crosses upper boundaries in both directions.
#[test]
fn folder_part_seek_and_step_cross_upper_borders() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = natural_rows(15_651, 2).collect();
    let (content, parts) = build(profile, rows.iter().cloned());
    let calls = Cell::new(0);
    let mut source = |id, cap| {
        calls.set(calls.get() + 1);
        fetch(profile, &parts)(id, cap)
    };
    let folder = validate_folder(content, profile, Read, &mut source).unwrap();
    assert_eq!(folder.root().unwrap().height, 3);
    let before_first = Name::new(b"!".to_vec()).unwrap();
    for height in 0..=3 {
        let (left, part) = FolderPartAt::seek(&folder, height, None, &mut source)
            .unwrap()
            .unwrap();
        assert_eq!(left.root().height, height);
        assert_eq!(left.first_name(), &rows[0].name);
        assert_eq!(part.first_name(), Some(left.first_name()));
        assert!(left.previous_part(&mut source).unwrap().is_none());
        if height == 0 {
            assert_eq!(left.next_name(), Some(&rows[25].name));
            let (next, _) = left.next_part(&mut source).unwrap().unwrap();
            assert_eq!(next.first_name(), &rows[25].name);
            assert_eq!(next.next_name(), Some(&rows[50].name));
            let (third, _) = next.next_part(&mut source).unwrap().unwrap();
            assert_eq!(third.first_name(), &rows[50].name);
            calls.set(0);
            let (previous, _) = third.previous_part(&mut source).unwrap().unwrap();
            assert_eq!(previous.root(), next.root());
            assert_eq!(previous.next_name(), Some(third.first_name()));
            assert_eq!(calls.get(), 5);
        }
        calls.set(0);
        assert!(
            FolderPartAt::seek(&folder, height, Some(&before_first), &mut source)
                .unwrap()
                .is_none(),
            "before the first name there is no covering part"
        );
        assert_eq!(calls.get(), 1);
    }

    for (height, stride) in [(0, 25), (1, 625), (2, 15_625)] {
        calls.set(0);
        let (right, _) = FolderPartAt::seek(&folder, height, Some(&rows[15_625].name), &mut source)
            .unwrap()
            .unwrap();
        assert_eq!(right.first_name(), &rows[15_625].name);
        let path_reads = 4 - usize::from(height);
        assert_eq!(calls.get(), path_reads);
        calls.set(0);
        let (left, _) = right.previous_part(&mut source).unwrap().unwrap();
        assert_eq!(left.first_name(), &rows[15_625 - stride].name);
        assert_eq!(left.next_name(), Some(right.first_name()));
        assert_eq!(calls.get(), 2 * path_reads - 1);
        calls.set(0);
        let (again, _) = left.next_part(&mut source).unwrap().unwrap();
        assert_eq!(again.root(), right.root());
        assert_eq!(calls.get(), path_reads);
        let gap = name(31_249, 17, |_| true);
        let (inside, _) = FolderPartAt::seek(&folder, height, Some(&gap), &mut source)
            .unwrap()
            .unwrap();
        assert_eq!(inside.root(), left.root());
        assert_eq!(
            inside.next_name(),
            Some(right.first_name()),
            "right border may come from a higher ancestor"
        );
    }

    let (tail, _) = FolderPartAt::seek(&folder, 0, Some(&rows[15_650].name), &mut source)
        .unwrap()
        .unwrap();
    assert_eq!(tail.first_name(), &rows[15_650].name);
    let (previous, _) = tail.previous_part(&mut source).unwrap().unwrap();
    assert_eq!(previous.first_name(), &rows[15_625].name);
    assert!(tail.next_name().is_none());
    assert!(tail.next_part(&mut source).unwrap().is_none());
    assert!(
        FolderPartAt::seek(&folder, 4, None, &mut source)
            .unwrap()
            .is_none()
    );
}

/// Steps backward into an upper part with only one child and forward out of it.
#[test]
fn folder_part_steps_across_a_one_child_upper_part() {
    let profile = FolderProfile::WORKING;
    let only_child = 25 * profile.row_limit();
    let after = only_child + 25;
    // The upper row cap cuts before this child, and its natural end cuts after it.
    let rows: Vec<_> = (0..=after)
        .map(|i| {
            entry(
                name(i, 17, |key| {
                    let divisor = profile.divisor();
                    raw(0, key, divisor) == (i % 25 == 24)
                        && (i % 25 != 0 || raw(1, key, divisor) == (i == only_child))
                }),
                0,
            )
        })
        .collect();
    let (content, parts) = build(profile, rows.iter().cloned());
    let mut source = fetch(profile, &parts);
    let folder = validate_folder(content, profile, Read, &mut source).unwrap();
    let (_, upper) = FolderPartAt::seek(&folder, 1, Some(&rows[only_child].name), &mut source)
        .unwrap()
        .unwrap();
    assert!(matches!(upper, FolderPart::Upper { rows, .. } if rows.len() == 1));
    let (right, _) = FolderPartAt::seek(&folder, 0, Some(&rows[after].name), &mut source)
        .unwrap()
        .unwrap();
    let (previous, _) = right.previous_part(&mut source).unwrap().unwrap();
    assert_eq!(previous.first_name(), &rows[only_child].name);
    assert_eq!(previous.next_name(), Some(&rows[after].name));
    let (next, _) = previous.next_part(&mut source).unwrap().unwrap();
    assert_eq!(next.root(), right.root());
}

/// Seeks an empty list and a leaf root, and checks both ends of the leaf root.
#[test]
fn folder_part_seeks_empty_and_leaf_roots() {
    let profile = FolderProfile::WORKING;
    let (content, parts) = build(profile, []);
    let folder = validate_folder(content, profile, Read, fetch(profile, &parts)).unwrap();
    assert!(
        FolderPartAt::seek(&folder, 0, None, &mut |_,
                                                   _|
         -> Result<
            Option<&[u8]>,
            io::Error,
        > {
            panic!("empty folder must not fetch")
        })
        .unwrap()
        .is_none()
    );

    let rows: Vec<_> = natural_rows(2, 0).collect();
    let (content, parts) = build(profile, rows.iter().cloned());
    let mut source = fetch(profile, &parts);
    let folder = validate_folder(content, profile, Read, &mut source).unwrap();
    for key in [None, Some(&rows[1].name)] {
        let (at, part) = FolderPartAt::seek(&folder, 0, key, &mut source)
            .unwrap()
            .unwrap();
        assert_eq!(at.root(), folder.root().unwrap());
        assert_eq!(at.first_name(), &rows[0].name);
        assert_eq!(part, FolderPart::Leaf(rows.clone()));
        assert!(at.previous_part(&mut source).unwrap().is_none());
        assert_eq!(at.next_name(), None);
        assert!(at.next_part(&mut source).unwrap().is_none());
    }
}

/// Checks the fetch cap, hash and immediate cessation at a required missing or corrupt part.
#[test]
fn folder_part_seek_stops_at_a_required_read_failure() {
    let profile = FolderProfile::WORKING;
    let (content, parts) = build(profile, natural_rows(627, 2));
    let mut source = fetch(profile, &parts);
    let folder = validate_folder(content, profile, Read, &mut source).unwrap();
    let (upper, _) = FolderPartAt::seek(&folder, 1, None, &mut source)
        .unwrap()
        .unwrap();
    let target = upper.root().id;
    let root = folder.root().unwrap().id;
    let oversized = vec![0; profile.byte_limit() + 1];
    for replacement in [None, Some(&[0xff][..]), Some(oversized.as_slice())] {
        let mut calls = Vec::new();
        let result = FolderPartAt::seek(&folder, 0, None, &mut |id, cap| {
            assert_eq!(cap, profile.byte_limit());
            calls.push(id);
            if id == target {
                Ok(replacement)
            } else {
                source(id, cap)
            }
        });
        match replacement {
            None => {
                assert!(matches!(result, Err(ListReadError::MissingPart { id }) if id == target));
            }
            Some(bytes) if bytes.len() > profile.byte_limit() => assert!(matches!(
                result,
                Err(ListReadError::Decode(ListDecodeError::Record(
                    RecordDecodeError::TooLarge
                )))
            )),
            Some(_) => assert!(
                matches!(result, Err(ListReadError::HashMismatch { expected, .. }) if expected == target),
                "verify the fetched identity before decode: {result:?}"
            ),
        }
        assert_eq!(calls, [root, target]);
    }
    let mut calls = Vec::new();
    let result = FolderPartAt::seek(&folder, 0, None, &mut |id, cap| {
        calls.push(id);
        if id == target {
            Err(io::Error::other("cancelled"))
        } else {
            source(id, cap)
        }
    });
    assert!(
        matches!(result, Err(ListReadError::Fetch { id, error }) if id == target && error.to_string() == "cancelled")
    );
    assert_eq!(calls, [root, target]);
}
