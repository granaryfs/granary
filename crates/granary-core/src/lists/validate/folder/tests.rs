// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroU64;

use crate::encoding::record::RecordOperation::{Decide, Delete, Read};
use crate::lists::build::build_folder;
use crate::lists::build::folder::tests::{entry, name, raw};
use crate::lists::folder::{FolderChild, FolderEntry, FolderEntryKind, FolderPart, FolderTotals};
use crate::lists::read::{FolderPartAt, entries_from, lookup};
use crate::lists::{ListDecodeError, ListEncodeError, MAX_HEIGHT};
use crate::manifest::Name;

use super::*;

type Parts = BTreeMap<GrainId, Vec<u8>>;
const PROFILE: FolderProfile = FolderProfile::WORKING;

/// Stores a part encoded under the selected profile and returns its addressed summary.
#[track_caller]
pub(in crate::lists::validate) fn put(
    profile: FolderProfile,
    parts: &mut Parts,
    part: &FolderPart,
) -> FolderChild {
    let (bytes, totals) = part.encode_with_totals(profile).unwrap();
    let id = GrainId::of(&bytes);
    parts.insert(id, bytes);
    let first_name = match part {
        FolderPart::Leaf(rows) => &rows[0].name,
        FolderPart::Upper { rows, .. } => &rows[0].first_name,
    };
    FolderChild {
        id,
        first_name: first_name.clone(),
        totals,
    }
}

/// Builds a real list and collects all its emitted parts.
pub(in crate::lists) fn build(
    profile: FolderProfile,
    rows: impl IntoIterator<Item = FolderEntry>,
) -> (FolderContent, Parts) {
    let mut parts = Parts::new();
    let content = build_folder(profile, rows.into_iter().map(Ok), |id, bytes| {
        parts.insert(id, bytes.to_vec());
        Ok::<_, io::Error>(())
    })
    .unwrap();
    (content, parts)
}

/// Supplies bounded bytes from the fixture map.
pub(in crate::lists) fn fetch<'a>(
    profile: FolderProfile,
    parts: &'a Parts,
) -> impl Fn(GrainId, usize) -> Result<Option<&'a [u8]>, io::Error> {
    move |id, cap| {
        assert_eq!(cap, profile.byte_limit());
        let bytes = parts.get(&id).map(Vec::as_slice);
        assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
        Ok(bytes)
    }
}

/// Names the rehashed upper part as the root of a list.
pub(in crate::lists::validate) fn upper(
    profile: FolderProfile,
    parts: &mut Parts,
    height: u8,
    rows: Vec<FolderChild>,
) -> FolderContent {
    let root = put(profile, parts, &FolderPart::Upper { height, rows });
    FolderContent::List(FolderRoot {
        id: root.id,
        height,
        totals: root.totals,
    })
}

/// Places natural cuts every 25 rows at each controlled height.
pub(in crate::lists) fn natural_rows(
    count: usize,
    height: u8,
) -> impl Iterator<Item = FolderEntry> {
    (0..count).map(move |i| {
        entry(
            name(i * 2, 17, |n| {
                (0..=height).all(|h| {
                    let stride = 25_usize.pow(u32::from(h));
                    i % stride != 0 || raw(h, n, PROFILE.divisor()) == (i / stride % 25 == 24)
                })
            }),
            0,
        )
    })
}

#[test]
fn folder_reads_match_sorted_map_and_fetch_each_part_once() {
    for profile in [PROFILE, FolderProfile::COMPATIBILITY] {
        for (count, width, link) in [
            (0, 17, 0),
            (1, 17, 0),
            (25, 17, 0),
            (601, 17, 0),
            (900, 255, 4096),
        ] {
            let rows: Vec<_> = (1..=count)
                .map(|i| entry(name(i * 2, width, |_| true), link))
                .collect();
            let oracle: BTreeMap<_, _> = rows.iter().map(|row| (&row.name, row)).collect();
            let (content, parts) = build(profile, rows.iter().cloned());
            let calls = Cell::new(0);
            let source = |id, cap| {
                calls.set(calls.get() + 1);
                fetch(profile, &parts)(id, cap)
            };
            let folder = validate_folder(content, profile, Read, source).unwrap();
            assert_eq!(calls.get(), parts.len());
            for start in [
                None,
                Some(name(1, 17, |_| true)),
                rows.get(1).map(|row| row.name.clone()),
                Some(name(3, 17, |_| true)),
                Some(name(count * 2 + 1, 17, |_| true)),
            ] {
                calls.set(0);
                let iter = entries_from(&folder, start.as_ref(), source);
                assert_eq!(calls.get(), 0);
                let got: Vec<_> = iter.map(Result::unwrap).collect();
                let expected: Vec<_> = oracle
                    .iter()
                    .filter(|(key, _)| start.as_ref().is_none_or(|start| **key >= start))
                    .map(|(_, &row)| row.clone())
                    .collect();
                assert_eq!(
                    got.iter().map(|at| &at.entry).collect::<Vec<_>>(),
                    expected.iter().collect::<Vec<_>>()
                );
                for at in &got {
                    let FolderPart::Leaf(rows) =
                        FolderPart::decode(&parts[&at.part_id], profile, Read).unwrap()
                    else {
                        panic!("entry position must identify a leaf");
                    };
                    assert_eq!(rows[at.row_index], at.entry);
                }
                if start.is_none() {
                    assert_eq!(calls.get(), parts.len());
                } else {
                    assert!(calls.get() <= parts.len());
                }
                if let Some(name) = start {
                    calls.set(0);
                    let got = lookup(&folder, &name, source).unwrap();
                    assert_eq!(got.as_ref().map(|at| &at.entry), oracle.get(&name).copied());
                    if let FolderContent::List(root) = content {
                        assert_eq!(calls.get(), usize::from(root.height) + 1);
                    } else {
                        assert_eq!(calls.get(), 0);
                    }
                }
            }
        }
    }
}

#[test]
fn folder_validation_checks_rehashed_edges_and_fetch_failures() {
    let (content, mut parts) = build(PROFILE, natural_rows(52, 1));
    let FolderContent::List(root) = content else {
        panic!("expected list");
    };
    let FolderPart::Upper { height: 1, rows } =
        FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
    else {
        panic!("expected a parent of leaves");
    };
    assert_eq!(rows.len(), 3);
    let mut wrong = rows.clone();
    wrong[0].first_name = name(1, 17, |_| true);
    let bad = upper(PROFILE, &mut parts, 1, wrong);
    assert!(matches!(
        validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts)),
        Err(ListValidationError::SeparatorMismatch { .. })
    ));

    let mut wrong = rows.clone();
    wrong[0].totals.name_count += 1;
    let bad = upper(PROFILE, &mut parts, 1, wrong);
    assert!(matches!(
        validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts)),
        Err(ListValidationError::Read(
            ListReadError::TotalsMismatch { .. }
        ))
    ));

    let bad = upper(PROFILE, &mut parts, 2, rows.clone());
    assert!(matches!(
        validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts)),
        Err(ListValidationError::Read(
            ListReadError::HeightMismatch { .. }
        ))
    ));

    let bad = upper(PROFILE, &mut parts, 1, rows[..1].to_vec());
    let error = validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts)).unwrap_err();
    assert!(matches!(error, ListValidationError::FolderRedundantRoot));
    assert_eq!(error.to_string(), "folder list has a redundant unary root");

    let mut wrong = rows.clone();
    wrong[1].id = wrong[0].id;
    wrong[1].totals = wrong[0].totals;
    let bad = upper(PROFILE, &mut parts, 1, wrong);
    assert!(matches!(
        validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts)),
        Err(ListValidationError::SeparatorMismatch { .. })
    ));

    let id = rows[1].id;
    assert!(
        matches!(validate_folder(content, PROFILE, Read, |key, cap| {
        if key == id { Err(io::Error::other("source refused")) } else { fetch(PROFILE, &parts)(key, cap) }
    }), Err(ListValidationError::Read(ListReadError::Fetch { id: got, error })) if got == id && error.to_string() == "source refused")
    );
    let bytes = parts.remove(&id).unwrap();
    assert!(
        matches!(validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)), Err(ListValidationError::Read(ListReadError::MissingPart { id: got })) if got == id)
    );
    for wrong_bytes in [parts[&rows[0].id].clone(), vec![0xff]] {
        let actual = GrainId::of(&wrong_bytes);
        parts.insert(id, wrong_bytes);
        assert!(
            matches!(validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)), Err(ListValidationError::Read(ListReadError::HashMismatch { expected, actual: got })) if expected == id && got == actual)
        );
    }
    parts.insert(id, bytes);
    let checked = validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)).unwrap();
    let calls = Cell::new(0);
    let mut iter = entries_from(&checked, None, |key, cap| {
        calls.set(calls.get() + 1);
        if key == id {
            Ok(None)
        } else {
            fetch(PROFILE, &parts)(key, cap)
        }
    });
    for _ in 0..25 {
        assert!(iter.next().unwrap().is_ok());
    }
    assert_eq!(calls.get(), 2);
    assert!(matches!(iter.next(), Some(Err(ListReadError::MissingPart { id: got })) if got == id));
    assert!(iter.next().is_none());
    assert!(iter.next().is_none());
    assert_eq!(calls.get(), 3);
}

/// Both read entry points verify the bytes returned after validation.
#[test]
fn folder_reads_refuse_a_substituted_part() {
    let mut row = entry(name(0, 16, |_| true), 0);
    let (content, mut parts) = build(PROFILE, [row.clone()]);
    let FolderContent::List(root) = content else {
        panic!("expected leaf");
    };
    let checked = validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)).unwrap();

    let start = row.name.clone();
    row.policy = NonZeroU64::new(43);
    let substitute = put(PROFILE, &mut parts, &FolderPart::Leaf(vec![row]));
    assert_eq!(substitute.first_name, start);
    assert_eq!(substitute.totals, root.totals);
    assert_ne!(substitute.id, root.id);
    let bytes = parts.remove(&substitute.id).unwrap();
    parts.insert(root.id, bytes);

    let found = lookup(&checked, &start, fetch(PROFILE, &parts));
    let listed = entries_from(&checked, Some(&start), fetch(PROFILE, &parts))
        .next()
        .transpose();
    assert!(
        [&found, &listed].iter().all(|result| matches!(
            result,
            Err(ListReadError::HashMismatch { expected, actual })
                if *expected == root.id && *actual == substitute.id
        )),
        "lookup and listing must check the part ID: lookup {found:?}, listing {listed:?}"
    );
}

#[test]
fn folder_lookup_and_listing_start_at_an_exact_separator() {
    let (content, parts) = build(PROFILE, natural_rows(52, 1));
    let FolderContent::List(root) = content else {
        panic!("expected list");
    };
    let FolderPart::Upper { height: 1, rows } =
        FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
    else {
        panic!("expected a parent of leaves");
    };
    assert_eq!(rows.len(), 3);
    let start = &rows[1].first_name;
    let checked = validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)).unwrap();
    let mut visited = Vec::new();
    let found = lookup(&checked, start, |id, cap| {
        visited.push(id);
        fetch(PROFILE, &parts)(id, cap)
    })
    .unwrap()
    .expect("exact separator must resolve to the first entry in its leaf");
    assert_eq!(found.entry.name, *start);
    assert_eq!(found.part_id, rows[1].id);
    assert_eq!(found.row_index, 0);
    assert_eq!(visited, [root.id, rows[1].id]);

    visited.clear();
    let listed: Vec<_> = entries_from(&checked, Some(start), |id, cap| {
        visited.push(id);
        fetch(PROFILE, &parts)(id, cap)
    })
    .map(Result::unwrap)
    .collect();
    assert_eq!(listed.first(), Some(&found));
    assert_eq!(listed.len(), 27);
    assert_eq!(visited, [root.id, rows[1].id, rows[2].id]);
}

#[test]
fn folder_validation_checks_root_before_fetching() {
    let (content, _) = build(PROFILE, natural_rows(26, 1));
    let FolderContent::List(root) = content else {
        panic!("expected list");
    };
    assert_eq!(root.height, 1);
    for root in [
        FolderRoot {
            height: MAX_HEIGHT + 1,
            ..root
        },
        FolderRoot {
            totals: FolderTotals::default(),
            ..root
        },
        FolderRoot {
            totals: FolderTotals {
                name_count: 1,
                ..root.totals
            },
            ..root
        },
        FolderRoot {
            totals: FolderTotals {
                byte_count: 1,
                ..root.totals
            },
            ..root
        },
    ] {
        let result = validate_folder(
            FolderContent::List(root),
            PROFILE,
            Read,
            |_, _| -> Result<Option<&[u8]>, io::Error> {
                panic!("impossible root must be refused before fetching");
            },
        );
        assert!(matches!(result, Err(ListValidationError::InvalidValue(_))));
    }
}

/// Builds the opaque entry used to exercise each operation bit.
pub(in crate::lists::validate) fn extension(flags: u8) -> FolderEntryKind {
    FolderEntryKind::Unknown {
        tag: 0x80,
        grammar: 8,
        flags,
        payload: vec![0xff, 0],
    }
}

/// Changes the flags of the fixture extension at the end of a leaf.
#[track_caller]
pub(in crate::lists::validate) fn set_extension_flags(bytes: &mut [u8], flags: u8) {
    let flags_at = bytes.len() - 11;
    assert_eq!(bytes[flags_at - 1..=flags_at], [8, 0]);
    bytes[flags_at] = flags;
}

/// Checks operation bits in a root leaf and in a later leaf.
#[test]
fn folder_proof_binds_each_operation_bit() {
    for count in [1, 26] {
        let mut rows: Vec<_> = natural_rows(count, 1).collect();
        let row = rows.last_mut().unwrap();
        row.kind = extension(0);
        let name = row.name.clone();
        let (content, original_parts) = build(PROFILE, rows);
        let FolderContent::List(root) = content else {
            panic!("expected list");
        };
        let children = match FolderPart::decode(&original_parts[&root.id], PROFILE, Read).unwrap() {
            FolderPart::Leaf(rows) if count == 1 => {
                assert_eq!(rows.len(), 1);
                None
            }
            FolderPart::Upper { height: 1, rows } if count == 26 => {
                assert_eq!(rows.len(), 2);
                assert_eq!(rows[1].first_name, name);
                Some(rows)
            }
            part => panic!("unexpected root for {count} rows: {part:?}"),
        };
        let leaf_id = children.as_ref().map_or(root.id, |rows| rows[1].id);
        for flags in [0, 1, 2, 4] {
            let mut parts = original_parts.clone();
            let mut bytes = parts.remove(&leaf_id).unwrap();
            set_extension_flags(&mut bytes, flags);
            let id = GrainId::of(&bytes);
            parts.insert(id, bytes);
            let content = if let Some(mut rows) = children.clone() {
                rows[1].id = id;
                upper(PROFILE, &mut parts, 1, rows)
            } else {
                FolderContent::List(FolderRoot { id, ..root })
            };
            for operation in [Read, Decide, Delete] {
                let checked = validate_folder(content, PROFILE, operation, fetch(PROFILE, &parts));
                if flags & operation as u8 != 0 {
                    assert!(
                        matches!(
                            checked,
                            Err(ListValidationError::Read(ListReadError::Decode(
                                ListDecodeError::Record(crate::encoding::record::RecordDecodeError::UnsupportedFeature {
                                    feature: crate::encoding::record::FeatureId::ReservedFolderEntry(0x80),
                                    operation: required_for,
                                })
                            ))) if required_for == operation
                        ),
                        "{operation:?} must refuse its required extension at root height {}: {checked:?}",
                        root.height
                    );
                } else if flags == 1 {
                    assert!(
                        matches!(
                            checked,
                            Err(ListValidationError::Read(ListReadError::Decode(
                                ListDecodeError::InvalidValue(
                                    ListEncodeError::UnknownFolderTotals { tag: 0x80 }
                                )
                            )))
                        ),
                        "{operation:?} must report the unknown totals at root height {}: {checked:?}",
                        root.height
                    );
                } else {
                    let checked = checked.unwrap();
                    let got = entries_from(&checked, Some(&name), fetch(PROFILE, &parts))
                        .next()
                        .unwrap()
                        .unwrap();
                    assert_eq!(got.entry.kind, extension(flags));
                    assert_eq!(
                        lookup(&checked, &name, fetch(PROFILE, &parts)).unwrap(),
                        Some(got)
                    );
                }
            }
        }
    }
}

#[test]
fn folder_validation_rejects_moved_cuts_at_each_height() {
    for height in 0..=2 {
        let count = 27 * 25_usize.pow(u32::from(height));
        let input: Vec<_> = natural_rows(count, height + 1).collect();
        let (content, mut parts) = build(PROFILE, input.iter().cloned());
        let checked = validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)).unwrap();
        let FolderContent::List(root) = content else {
            panic!("expected list");
        };
        assert_eq!(root.height, height + 1);
        // The start falls in the gap before the first separator of the second child.
        let border = 25_usize.pow(u32::from(height) + 1);
        let start = name(border * 2 - 1, 17, |_| true);
        let calls = Cell::new(0);
        let source = |id, cap| {
            calls.set(calls.get() + 1);
            fetch(PROFILE, &parts)(id, cap)
        };
        assert_eq!(lookup(&checked, &start, source).unwrap(), None);
        assert_eq!(calls.get(), usize::from(root.height) + 1);
        let visited = std::cell::RefCell::new(std::collections::BTreeSet::new());
        let actual = entries_from(&checked, Some(&start), |id, cap| {
            assert!(visited.borrow_mut().insert(id), "fetched {id} twice");
            fetch(PROFILE, &parts)(id, cap)
        })
        .map(|at| at.unwrap().entry);
        assert!(actual.eq(input[border..].iter().cloned()));
        let FolderPart::Upper { rows, .. } =
            FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
        else {
            panic!("expected upper part");
        };
        assert_eq!(rows.len(), 2);
        for late in [false, true] {
            let left = FolderPart::decode(&parts[&rows[0].id], PROFILE, Read).unwrap();
            let right = FolderPart::decode(&parts[&rows[1].id], PROFILE, Read).unwrap();
            // Leave a nonempty tail on either side of the moved boundary.
            let split = if late { 26 } else { 24 };
            let (left, right) = match (left, right) {
                (FolderPart::Leaf(mut a), FolderPart::Leaf(b)) => {
                    a.extend(b);
                    let b = a.split_off(split);
                    (FolderPart::Leaf(a), FolderPart::Leaf(b))
                }
                (FolderPart::Upper { mut rows, .. }, FolderPart::Upper { rows: b, .. }) => {
                    rows.extend(b);
                    let b = rows.split_off(split);
                    (
                        FolderPart::Upper { height, rows },
                        FolderPart::Upper { height, rows: b },
                    )
                }
                _ => panic!("parts must share a height"),
            };
            let a = put(PROFILE, &mut parts, &left);
            let b = put(PROFILE, &mut parts, &right);
            let bad = upper(PROFILE, &mut parts, height + 1, vec![a, b]);
            let result = validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts));
            if late {
                let error = result.unwrap_err();
                assert!(
                    matches!(error, ListValidationError::FolderMissingCut { height: h } if h == height)
                );
                assert_eq!(
                    error.to_string(),
                    format!("missing folder list cut at height {height}")
                );
            } else {
                let error = result.unwrap_err();
                assert!(
                    matches!(error, ListValidationError::FolderUnexpectedCut { height: h } if h == height)
                );
                assert_eq!(
                    error.to_string(),
                    format!("unexpected folder list cut at height {height}")
                );
            }
        }
    }
}

/// Checks the builder's leaf size and refuses a split before the short row.
#[test]
fn folder_validation_checks_next_width_for_a_byte_cut() {
    let rows: Vec<_> = (0..31)
        .map(|i| {
            let (width, link) = if i == 29 { (17, 0) } else { (255, 4096) };
            entry(name(i, width, |n| !raw(0, n, PROFILE.divisor())), link)
        })
        .collect();
    let (content, mut parts) = build(PROFILE, rows.clone());
    let FolderContent::List(root) = content else {
        panic!("expected list");
    };
    let FolderPart::Upper {
        height: 1,
        rows: children,
    } = FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
    else {
        panic!("expected a parent of leaves at the byte cut");
    };
    assert!(
        children
            .iter()
            .map(|child| child.totals.name_count)
            .eq([30, 1])
    );

    // The short row fits after 29 widest links. The next widest link does not.
    let a = put(PROFILE, &mut parts, &FolderPart::Leaf(rows[..29].to_vec()));
    let b = put(PROFILE, &mut parts, &FolderPart::Leaf(rows[29..].to_vec()));
    let bad = upper(PROFILE, &mut parts, 1, vec![a, b]);
    let result = validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts));
    assert!(
        matches!(
            result,
            Err(ListValidationError::FolderUnexpectedCut { height: 0 })
        ),
        "split before short leaf row must be refused: {result:?}"
    );
    validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)).unwrap();
}

/// Checks the forced leaf boundary with quiet rows that fit within the byte cap.
#[test]
fn folder_validation_checks_row_cuts_for_both_profiles() {
    for profile in [PROFILE, FolderProfile::COMPATIBILITY] {
        let limit = profile.row_limit();
        let rows: Vec<_> = (0..=limit)
            .map(|i| entry(name(i, 16, |n| !raw(0, n, profile.divisor())), 0))
            .collect();
        let (content, mut parts) = build(profile, rows.iter().cloned());
        let result = validate_folder(content, profile, Read, fetch(profile, &parts));
        assert!(
            result.is_ok(),
            "{profile:?} must accept its row cut: {result:?}"
        );

        // Both leaves fit the codec's row cap. Only traversal sees the early cut.
        let (left, right) = rows.split_at(limit - 1);
        let a = put(profile, &mut parts, &FolderPart::Leaf(left.to_vec()));
        let b = put(profile, &mut parts, &FolderPart::Leaf(right.to_vec()));
        let bad = upper(profile, &mut parts, 1, vec![a, b]);
        let result = validate_folder(bad, profile, Read, fetch(profile, &parts));
        assert!(
            matches!(
                result,
                Err(ListValidationError::FolderUnexpectedCut { height: 0 })
            ),
            "{profile:?} must refuse the cut one row early: {result:?}"
        );
    }
}

/// Builds a valid height-two list and a variant cut early before a short separator.
pub(in crate::lists::validate) fn short_separator_byte_cut() -> (FolderContent, FolderContent, Parts)
{
    let rows = (0..=410 * 25).map(|i| {
        let width = if i % 25 == 0 && i != 409 * 25 {
            255
        } else {
            17
        };
        entry(
            name(i, width, |n| {
                raw(0, n, PROFILE.divisor()) == (i % 25 == 24) && !raw(1, n, PROFILE.divisor())
            }),
            0,
        )
    });
    let (content, mut parts) = build(PROFILE, rows);
    let FolderContent::List(root) = content else {
        panic!("expected list");
    };
    let FolderPart::Upper { height: 2, rows } =
        FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
    else {
        panic!("expected an upper root over height-one parts");
    };
    assert_eq!(rows.len(), 2);
    let FolderPart::Upper {
        height: 1,
        rows: mut left,
    } = FolderPart::decode(&parts[&rows[0].id], PROFILE, Read).unwrap()
    else {
        panic!("expected left parent");
    };
    let FolderPart::Upper {
        height: 1,
        rows: mut right,
    } = FolderPart::decode(&parts[&rows[1].id], PROFILE, Read).unwrap()
    else {
        panic!("expected right parent");
    };
    assert_eq!(left.len(), 410);
    assert_eq!(right.len(), 1);
    let short = left.pop().unwrap();
    assert_eq!(short.first_name.as_bytes().len(), 17);
    right.insert(0, short);
    let a = put(
        PROFILE,
        &mut parts,
        &FolderPart::Upper {
            height: 1,
            rows: left,
        },
    );
    let b = put(
        PROFILE,
        &mut parts,
        &FolderPart::Upper {
            height: 1,
            rows: right,
        },
    );
    let bad = upper(PROFILE, &mut parts, 2, vec![a, b]);
    (content, bad, parts)
}

/// Checks that the actual separator width determines the upper byte cut.
#[test]
fn folder_validation_checks_next_separator_width_for_a_byte_cut() {
    let (content, bad, parts) = short_separator_byte_cut();
    let result = validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts));
    assert!(
        matches!(
            result,
            Err(ListValidationError::FolderUnexpectedCut { height: 1 })
        ),
        "split before short separator must be refused: {result:?}"
    );
    validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)).unwrap();
}

/// Rehashes a two-child root with one false separator and returns its child's ID.
fn forge_root_separator(
    content: FolderContent,
    parts: &mut Parts,
    index: usize,
    separator: Name,
) -> (FolderContent, GrainId) {
    let FolderContent::List(root) = content else {
        panic!("expected list");
    };
    let FolderPart::Upper { height, mut rows } =
        FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
    else {
        panic!("expected an upper root");
    };
    assert_eq!(rows.len(), 2);
    let child = &mut rows[index];
    let expected = child.id;
    child.first_name = separator;
    (upper(PROFILE, parts, height, rows), expected)
}

/// Refuses a forged upper separator before the checked seek reads any leaf.
#[test]
fn folder_validation_checks_a_separator_above_an_upper_child() {
    let (content, mut parts) = build(PROFILE, natural_rows(627, 2));
    let separator = name(1251, 17, |n| !raw(2, n, PROFILE.divisor()));
    let (bad, expected) = forge_root_separator(content, &mut parts, 1, separator.clone());
    assert!(matches!(bad, FolderContent::List(root) if root.height == 2));
    let result = validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts));
    assert!(
        matches!(result, Err(ListValidationError::SeparatorMismatch { id }) if id == expected),
        "false separator above a height-one child must be refused: {result:?}"
    );
    // Inject the forged reference after the validation boundary to exercise
    // the navigator's own checked descent.
    let forged = ValidatedFolderList {
        content: bad,
        profile: PROFILE,
        operation: Read,
    };
    let mut reads = Vec::new();
    let result = FolderPartAt::seek(&forged, 0, Some(&separator), &mut |id, cap| {
        reads.push(id);
        fetch(PROFILE, &parts)(id, cap)
    });
    assert!(
        matches!(result, Err(ListReadError::SeparatorMismatch { id }) if id == expected),
        "navigator must reject the false separator above an upper child: {result:?}"
    );
    assert_eq!(reads, [forged.root().unwrap().id, expected]);
}

/// Refuses a forged separator on the final edge of a seek to a leaf.
#[test]
fn folder_part_seek_checks_a_separator_above_a_leaf() {
    let (content, mut parts) = build(PROFILE, natural_rows(27, 1));
    let separator = name(51, 17, |_| true);
    let (content, expected) = forge_root_separator(content, &mut parts, 1, separator.clone());
    assert!(matches!(content, FolderContent::List(root) if root.height == 1));
    let forged = ValidatedFolderList {
        content,
        profile: PROFILE,
        operation: Read,
    };
    let result = FolderPartAt::seek(&forged, 0, Some(&separator), &mut fetch(PROFILE, &parts));
    assert!(
        matches!(result, Err(ListReadError::SeparatorMismatch { id }) if id == expected),
        "seek must reject the false leaf separator: {result:?}"
    );
}

/// Refuses a forged separator only encountered on the predecessor's second path.
#[test]
fn folder_part_previous_checks_the_left_sibling_separator() {
    let rows: Vec<_> = natural_rows(627, 2).collect();
    let (content, mut parts) = build(PROFILE, rows.iter().cloned());
    let (content, expected) = forge_root_separator(content, &mut parts, 0, name(1, 17, |_| true));
    assert!(matches!(content, FolderContent::List(root) if root.height == 2));
    let forged = ValidatedFolderList {
        content,
        profile: PROFILE,
        operation: Read,
    };
    let mut source = fetch(PROFILE, &parts);
    let (right, _) = FolderPartAt::seek(&forged, 0, Some(&rows[625].name), &mut source)
        .unwrap()
        .unwrap();
    assert_eq!(right.first_name(), &rows[625].name);
    let root = forged.root().unwrap();
    let FolderPart::Upper { rows: parents, .. } =
        FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
    else {
        panic!("expected an upper root");
    };
    let mut reads = Vec::new();
    let result = right.previous_part(&mut |id, cap| {
        reads.push(id);
        source(id, cap)
    });
    assert!(
        matches!(result, Err(ListReadError::SeparatorMismatch { id }) if id == expected),
        "previous part must reject the false left sibling separator: {result:?}"
    );
    assert_eq!(reads, [root.id, parents[1].id, right.root().id, expected]);
}

/// Rehashes the last leaf of the left parent and both of its ancestors.
fn replace_last_left_entry(
    parts: &mut Parts,
    content: FolderContent,
    new_name: Name,
) -> FolderContent {
    let FolderContent::List(root) = content else {
        panic!("expected list");
    };
    let FolderPart::Upper {
        height: 2,
        rows: mut parents,
    } = FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
    else {
        panic!("expected height two");
    };
    assert_eq!(parents.len(), 2);
    let FolderPart::Upper {
        height: 1,
        rows: mut children,
    } = FolderPart::decode(&parts[&parents[0].id], PROFILE, Read).unwrap()
    else {
        panic!("expected left parent");
    };
    let child = children.last_mut().unwrap();
    let FolderPart::Leaf(mut rows) = FolderPart::decode(&parts[&child.id], PROFILE, Read).unwrap()
    else {
        panic!("expected last left leaf");
    };
    rows.last_mut().unwrap().name = new_name;
    *child = put(PROFILE, parts, &FolderPart::Leaf(rows));
    parents[0] = put(
        PROFILE,
        parts,
        &FolderPart::Upper {
            height: 1,
            rows: children,
        },
    );
    upper(PROFILE, parts, 2, parents)
}

#[test]
fn folder_validation_checks_leaf_order_across_upper_parents() {
    let rows: Vec<_> = natural_rows(627, 2)
        .enumerate()
        .map(|(i, mut row)| {
            if i == 625 {
                row.name = name(i * 2, 17, |n| {
                    raw(0, n, PROFILE.divisor())
                        && !raw(1, n, PROFILE.divisor())
                        && !raw(2, n, PROFILE.divisor())
                });
            }
            row
        })
        .collect();
    let (content, mut parts) = build(PROFILE, rows.iter().cloned());
    validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)).unwrap();
    let greater = name(1251, 17, |n| raw(0, n, PROFILE.divisor()));
    for (bad, what) in [
        (rows[625].name.clone(), "duplicate folder name"),
        (greater, "folder row name order"),
    ] {
        let bad = replace_last_left_entry(&mut parts, content, bad);
        assert!(matches!(
            validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts)),
            Err(ListValidationError::InvalidValue(ListEncodeError::Folder(
                crate::encoding::DecodeError::Invalid { what: reason }
            ))) if reason == what
        ));
    }
}

#[test]
fn folder_validation_carries_changed_left_context_across_upper_parents() {
    let rows = (0..753).map(|i| {
        entry(
            name(i, 255, |n| {
                raw(0, n, PROFILE.divisor()) == (i == 748)
                    && (i % 29 != 0 || raw(1, n, PROFILE.divisor()) == (i == 696))
                    && (i != 749 || !raw(1, n, PROFILE.divisor()))
            }),
            4096,
        )
    });
    let (content, mut parts) = build(PROFILE, rows);
    validate_folder(content, PROFILE, Read, fetch(PROFILE, &parts)).unwrap();
    // The new raw end does not move the forced cut after row 724. It suppresses
    // the raw end at 748 in the next parent's first leaf, invalidating that cut.
    let name = name(724, 255, |n| raw(0, n, PROFILE.divisor()));
    let bad = replace_last_left_entry(&mut parts, content, name);
    assert!(matches!(
        validate_folder(bad, PROFILE, Read, fetch(PROFILE, &parts)),
        Err(ListValidationError::FolderUnexpectedCut { height: 0 })
    ));
}

#[test]
fn folder_stretch_walk_reports_natural_end_and_eof_with_immediate_endpoints() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let forced = profile.row_limit();
        let entries: Vec<_> = (0..forced + 2)
            .map(|i| {
                entry(
                    name(i, 16, |n| {
                        raw(0, n, profile.divisor()) == (i == forced)
                            && !raw(1, n, profile.divisor())
                    }),
                    0,
                )
            })
            .collect();
        let (content, parts) = build(profile, entries.iter().cloned());
        let mut walk = FolderStretchWalk::new::<io::Error>(content, profile, Read).unwrap();
        let mut provider = fetch(profile, &parts);
        let mut stretches = Vec::new();
        let mut count = 0;
        while let Some((name, _)) = walk
            .next_entry(&mut provider, |stretch| {
                stretches.push(stretch);
                Ok(())
            })
            .unwrap()
        {
            assert_eq!(name, &entries[count].name);
            count += 1;
        }
        assert_eq!(count, forced + 2);
        let coordinates: Vec<_> = stretches
            .iter()
            .map(|s| (s.height(), s.row_count(), s.first_name(), s.last_name()))
            .collect();
        assert_eq!(
            coordinates,
            [
                (
                    0,
                    u64::try_from(forced).unwrap() + 1,
                    &entries[0].name,
                    &entries[forced].name
                ),
                (0, 1, &entries[forced + 1].name, &entries[forced + 1].name),
                (1, 3, &entries[0].name, &entries[forced + 1].name),
            ]
        );

        let suppressed = (0..30).map(|i| {
            entry(
                name(i, 16, |n| {
                    raw(0, n, profile.divisor()) == (i == 23 || i == 25)
                }),
                0,
            )
        });
        let (content, parts) = build(profile, suppressed);
        let mut walk = FolderStretchWalk::new::<io::Error>(content, profile, Read).unwrap();
        let mut provider = fetch(profile, &parts);
        let mut counts = Vec::new();
        while walk
            .next_entry(&mut provider, |stretch| {
                counts.push(stretch.row_count());
                Ok(())
            })
            .unwrap()
            .is_some()
        {}
        assert_eq!(counts, [30]);
    }
}
