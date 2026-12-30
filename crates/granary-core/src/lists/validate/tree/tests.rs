// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;

use super::*;
use crate::encoding::MAGIC;
use crate::encoding::record::{
    RecordDecodeError, RecordKind,
    RecordOperation::{Decide, Delete, Read},
};
use crate::lists::build::folder::tests::{entry, name, raw};
use crate::lists::build::tests::{build as build_file, row, with_raw};
use crate::lists::cut::FILE_LOOK_BACK;
use crate::lists::file::{
    FileContent, FilePart, FileRoot, FileRow, FileTotals, MAX_PART_BYTES, hash_piece,
};
use crate::lists::folder::{FolderEntry, FolderEntryKind, FolderPart, FolderRoot};
use crate::lists::read::{ListReadError, entries_from};
use crate::lists::validate::folder::tests::{
    build, extension, natural_rows, put, set_extension_flags, short_separator_byte_cut, upper,
};
use crate::lists::validate::tests::leaf_for_upper_cut;
use crate::lists::validate::validate_folder;
use crate::lists::{ListDecodeError, ListEncodeError};
use crate::rng::{Rng, SeededRng};

mod whole_list_first;

thread_local! {
    static PEAK_RETAINED_ROW_COUNT: Cell<usize> = const { Cell::new(0) };
}

/// Records live list rows in a folder as the walk encounters a subfolder.
pub(super) fn record_retained_row_count(rows: usize) {
    PEAK_RETAINED_ROW_COUNT.set(PEAK_RETAINED_ROW_COUNT.get().max(rows));
}

type Parts = BTreeMap<GrainId, Vec<u8>>;
const PROFILE: FolderProfile = FolderProfile::WORKING;

fn named(index: usize, kind: FolderEntryKind) -> FolderEntry {
    FolderEntry {
        kind,
        ..entry(name(index, 17, |_| true), 0)
    }
}

/// Builds a folder in the shared part store.
fn folder(
    parts: &mut Parts,
    profile: FolderProfile,
    entries: impl IntoIterator<Item = FolderEntry>,
) -> FolderContent {
    let (root, trace) = build(profile, entries);
    parts.extend(trace);
    root
}

/// Wraps a folder in the requested number of single-entry ancestors.
fn nest(parts: &mut Parts, root: FolderContent, depth: usize) -> FolderContent {
    nest_with_profile(parts, PROFILE, root, depth)
}

/// Builds a deep chain using the selected profile at every folder level.
fn nest_with_profile(
    parts: &mut Parts,
    profile: FolderProfile,
    mut root: FolderContent,
    depth: usize,
) -> FolderContent {
    for _ in 0..depth {
        root = folder(parts, profile, [named(0, FolderEntryKind::Folder(root))]);
    }
    root
}

/// Supplies fixture bytes and checks the cap for each record kind.
fn fetch<'a>(
    profile: FolderProfile,
    parts: &'a Parts,
) -> impl Fn(GrainId, usize) -> Result<Option<&'a [u8]>, io::Error> {
    move |id, cap| {
        let bytes = parts.get(&id).map(Vec::as_slice);
        if let Some(bytes) = bytes {
            assert!(bytes.len() <= cap);
            assert_eq!(
                cap,
                if bytes[MAGIC.len()] == RecordKind::FilePart as u8 {
                    MAX_PART_BYTES
                } else {
                    profile.byte_limit()
                }
            );
        }
        Ok(bytes)
    }
}

fn folder_root(content: FolderContent) -> FolderRoot {
    let FolderContent::List(root) = content else {
        panic!("expected folder list")
    };
    root
}

fn file_root(content: FileContent) -> FileRoot {
    let FileContent::List(root) = content else {
        panic!("expected file list")
    };
    root
}

fn file(index: usize, content: FileContent) -> FolderEntry {
    named(
        index,
        FolderEntryKind::File {
            executable: !index.is_multiple_of(2),
            content,
        },
    )
}

/// Rebuilds all folder lists from ordered reads and independently folds their counts.
/// The file totals come from the original builder inputs.
fn rebuild(
    content: FolderContent,
    profile: FolderProfile,
    parts: &Parts,
    files: &[(FileContent, FileTotals)],
) -> (FolderContent, FolderTotals) {
    let checked = validate_folder(content, profile, Read, fetch(profile, parts)).unwrap();
    let mut totals = FolderTotals::default();
    let rebuilt = entries_from(&checked, None, fetch(profile, parts)).map(|at| {
        let mut row = at.unwrap().entry;
        assert!(std::str::from_utf8(row.name.as_bytes()).is_err());
        totals.name_count += 1;
        match &mut row.kind {
            FolderEntryKind::Folder(content) => {
                let (rebuilt, nested) = rebuild(*content, profile, parts, files);
                *content = rebuilt;
                totals.name_count += nested.name_count;
                totals.byte_count += nested.byte_count;
                totals.piece_count += nested.piece_count;
            }
            FolderEntryKind::File { content, .. } => {
                let (_, file) = files
                    .iter()
                    .find(|(reference, _)| reference == content)
                    .unwrap();
                totals.byte_count += file.byte_count;
                totals.piece_count += file.piece_count;
            }
            FolderEntryKind::Symlink(_) | FolderEntryKind::Unknown { .. } => {}
        }
        row
    });
    let (rebuilt, _) = build(profile, rebuilt);
    (rebuilt, totals)
}

/// Builds a stream that cuts at both file heights, using the existing controlled leaf fixture.
fn two_height_rows([a, b, z]: [FileRow; 3]) -> impl Iterator<Item = FileRow> {
    let look_back = usize::from(FILE_LOOK_BACK);
    let rows: Vec<_> = [with_raw(a, false), with_raw(b, false)]
        .into_iter()
        .cycle()
        .take(look_back)
        .chain([with_raw(z, true)])
        .collect();
    let mut parts = Parts::new();
    let quiet = leaf_for_upper_cut(&mut parts, &rows, false);
    let natural = leaf_for_upper_cut(&mut parts, &rows, true);
    let [quiet, natural] = [quiet, natural].map(|child| {
        let FilePart::Leaf(rows) = FilePart::decode(&parts[&child.id]).unwrap() else {
            panic!("expected file leaf");
        };
        rows
    });
    std::iter::repeat_n(quiet.clone(), look_back)
        .chain([natural, quiet])
        .flatten()
}

/// Counts bytes and pieces independently through fresh and shared lists.
#[test]
fn tree_builder_round_trips_both_profiles_with_independent_totals() {
    let [a, b, z] = [b"aa".as_slice(), b"bbb", b"zzzz"].map(|piece| FileRow {
        id: hash_piece(piece).unwrap(),
        length: piece.len() as u64,
        repeat_count: 1,
    });
    let lengths = BTreeMap::from([a, b, z].map(|row| (row.id, row.length)));
    let tall: Vec<_> = two_height_rows([a, b, z]).collect();
    let inputs = [
        vec![],
        vec![a],
        vec![
            FileRow {
                repeat_count: 3,
                ..a
            },
            b,
        ],
        tall[..66].to_vec(),
        tall,
    ];
    for profile in [PROFILE, FolderProfile::COMPATIBILITY] {
        let mut parts = Parts::new();
        let files: Vec<_> = inputs
            .iter()
            .enumerate()
            .map(|(index, rows)| {
                let (content, trace) = build_file(rows.iter().copied());
                if index >= 2 {
                    assert_eq!(usize::from(file_root(content).height), index - 2);
                }
                parts.extend(trace);
                (
                    content,
                    FileTotals {
                        byte_count: rows.iter().map(|row| row.length * row.repeat_count).sum(),
                        piece_count: rows.iter().map(|row| row.repeat_count).sum(),
                    },
                )
            })
            .collect();
        let child = folder(
            &mut parts,
            profile,
            files
                .iter()
                .enumerate()
                .map(|(i, &(content, _))| file(i, content))
                .chain([file(files.len(), files[2].0)]),
        );
        let branch = folder(
            &mut parts,
            profile,
            [named(0, FolderEntryKind::Folder(child))],
        );
        let tree = folder(
            &mut parts,
            profile,
            [
                named(0, FolderEntryKind::Folder(branch)),
                named(1, FolderEntryKind::Folder(branch)),
                entry(name(2, 17, |_| true), 5),
            ]
            .into_iter()
            .chain((3..493).map(|index| {
                let quiet = name(index, 17, |n| {
                    !raw(0, n, PROFILE.divisor())
                        && !raw(0, n, FolderProfile::COMPATIBILITY.divisor())
                });
                entry(quiet, 0)
            })),
        );
        assert_eq!(folder_root(tree).height, u8::from(profile == PROFILE));
        for root in [FolderContent::Empty, child, tree] {
            let checked = validate_tree(root, profile, Read, fetch(profile, &parts), |id| {
                Ok(lengths[&id])
            })
            .unwrap();
            assert_eq!(checked.root(), root);
            assert_eq!(checked.profile(), profile);
            assert_eq!(checked.operation(), Read);
            assert_eq!(
                (checked.root(), checked.totals()),
                rebuild(root, profile, &parts, &files)
            );
        }
    }
    // Each representation must ask for the length of every piece it names.
    for rows in &inputs {
        let (content, trace) = build_file(rows.iter().copied());
        let mut parts: Parts = trace.into_iter().collect();
        let tree = folder(&mut parts, PROFILE, [file(0, content)]);
        for wrong in rows {
            let result = validate_tree(tree, PROFILE, Read, fetch(PROFILE, &parts), |id| {
                Ok(lengths[&id] + u64::from(id == wrong.id))
            });
            assert!(
                matches!(result, Err(ListValidationError::PieceLengthMismatch { id }) if id == wrong.id),
                "{result:?}"
            );
        }
    }
}

/// Refuses a premature height-one byte cut inside an otherwise valid parent.
#[test]
fn tree_refuses_a_premature_byte_cut_in_a_nested_folder() {
    let (good, bad, mut parts) = short_separator_byte_cut();
    let good = nest(&mut parts, good, 1);
    let bad = nest(&mut parts, bad, 1);
    validate_tree(good, PROFILE, Read, fetch(PROFILE, &parts), |_| Ok(1)).unwrap();
    let result = validate_tree(bad, PROFILE, Read, fetch(PROFILE, &parts), |_| Ok(1));
    assert!(
        matches!(
            result,
            Err(ListValidationError::FolderUnexpectedCut { height: 1 })
        ),
        "{result:?}"
    );
}

#[test]
fn tree_walks_deep_folders_on_a_small_stack() {
    std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(|| {
            for profile in [PROFILE, FolderProfile::COMPATIBILITY] {
                let mut parts = Parts::new();
                let root = nest_with_profile(&mut parts, profile, FolderContent::Empty, 350);
                let mut calls = 0;
                let checked = validate_tree(
                    root,
                    profile,
                    Read,
                    |id, cap| {
                        calls += 1;
                        fetch(profile, &parts)(id, cap)
                    },
                    |_| Ok(1),
                )
                .unwrap();
                assert_eq!(checked.totals().name_count, 350);
                assert_eq!(calls, 350);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Checks live suspended rows independently of the number of distinct proofs.
#[track_caller]
fn check_wide_tree(distinct: usize) {
    const WIDTH: usize = 10_000;
    let mut parts = Parts::new();
    let children: Vec<_> = (0..distinct)
        .map(|i| {
            folder(
                &mut parts,
                PROFILE,
                [named(i, FolderEntryKind::Folder(FolderContent::Empty))],
            )
        })
        .collect();
    let root = folder(
        &mut parts,
        PROFILE,
        (0..WIDTH).map(|i| named(i, FolderEntryKind::Folder(children[i % distinct]))),
    );
    let limit = (usize::from(folder_root(root).height) + 1) * PROFILE.row_limit();
    PEAK_RETAINED_ROW_COUNT.set(0);
    let mut fetched = BTreeMap::new();
    let tree = validate_tree(
        root,
        PROFILE,
        Read,
        |id, cap| {
            *fetched.entry(id).or_insert(0) += 1;
            fetch(PROFILE, &parts)(id, cap)
        },
        |_| Ok(1),
    )
    .unwrap();
    let peak = PEAK_RETAINED_ROW_COUNT.get();
    assert!(
        (1..=limit).contains(&peak),
        "{distinct} distinct subfolders retained {peak} rows, limit {limit}"
    );
    assert_eq!(tree.totals().name_count, 20_000);
    assert_eq!(fetched.len(), parts.len());
    assert!(fetched.values().all(|&count| count == 1));
}

#[test]
fn tree_suspends_a_wide_folder_of_shared_subfolders() {
    check_wide_tree(3);
}

#[test]
fn tree_suspends_a_wide_folder_of_distinct_subfolders() {
    check_wide_tree(10_000);
}

#[test]
fn tree_remembers_only_complete_folder_proofs() {
    let mut parts = Parts::new();
    let good = folder_root(nest(&mut parts, FolderContent::Empty, 1));
    let bad = FolderRoot {
        totals: FolderTotals {
            name_count: 2,
            ..good.totals
        },
        ..good
    };
    let root = folder_root(folder(
        &mut parts,
        PROFILE,
        [
            named(0, FolderEntryKind::Folder(FolderContent::List(good))),
            named(1, FolderEntryKind::Folder(FolderContent::List(bad))),
        ],
    ));
    let mut validator = TreeValidator {
        profile: PROFILE,
        operation: Read,
        fetch: fetch(PROFILE, &parts),
        piece_length: |_| Ok(1),
        folders: BTreeMap::new(),
        files: BTreeMap::new(),
    };
    assert!(matches!(
        validator.visit(root),
        Err(ListValidationError::Read(ListReadError::TotalsMismatch { id })) if id == bad.id
    ));
    assert_eq!(validator.folders, BTreeMap::from([(good.id, good)]));
}

#[test]
fn tree_descends_before_checking_a_later_file_in_the_same_part() {
    let mut parts = Parts::new();
    let child = nest(&mut parts, FolderContent::Empty, 1);
    let bad = FileContent::Piece {
        id: row(b'a').id,
        length: 2,
    };
    let tree = folder(
        &mut parts,
        PROFILE,
        [named(0, FolderEntryKind::Folder(child)), file(1, bad)],
    );
    assert_eq!(folder_root(tree).height, 0);
    let mut visited = Vec::new();
    let error = validate_tree(
        tree,
        PROFILE,
        Read,
        |id, cap| {
            visited.push(id);
            fetch(PROFILE, &parts)(id, cap)
        },
        |_| Ok(1),
    )
    .unwrap_err();
    assert!(matches!(error, ListValidationError::PieceLengthMismatch { id } if id == row(b'a').id));
    assert_eq!(visited, [folder_root(tree).id, folder_root(child).id]);
}

#[test]
fn tree_matches_the_previous_walk_on_seeded_valid_and_faulty_trees() {
    let mut rng = SeededRng::new(0x7b);
    for profile in [PROFILE, FolderProfile::COMPATIBILITY] {
        for case in 0..32 {
            let mut parts = Parts::new();
            let (listed, trace) = build_file([row(b'a'), row(b'b')]);
            parts.extend(trace);
            let mut children = vec![FolderContent::Empty];
            for i in 0..8 {
                let child = children[usize::try_from(rng.below(children.len() as u64)).unwrap()];
                let data = if rng.next_u64().is_multiple_of(2) {
                    listed
                } else {
                    FileContent::Piece {
                        id: row(b'c').id,
                        length: 1,
                    }
                };
                children.push(folder(
                    &mut parts,
                    profile,
                    [named(0, FolderEntryKind::Folder(child)), file(1 + i, data)],
                ));
            }
            let count = 2 + usize::try_from(rng.below(600)).unwrap();
            let tree = folder(
                &mut parts,
                profile,
                (0..count).map(|i| {
                    let child =
                        children[usize::try_from(rng.below(children.len() as u64)).unwrap()];
                    named(i, FolderEntryKind::Folder(child))
                }),
            );
            let root = folder_root(tree);
            let expected = whole_list_first::validate(root, profile, &parts).unwrap();
            assert_eq!(
                validate_tree(tree, profile, Read, fetch(profile, &parts), |_| Ok(1))
                    .unwrap()
                    .totals(),
                expected
            );

            let mut bad = folder_root(*children.last().unwrap());
            match case % 3 {
                0 => bad.totals.name_count += 1,
                1 => bad.height += 1,
                _ => {
                    parts.remove(&bad.id).unwrap();
                }
            }
            let tree = folder(
                &mut parts,
                profile,
                [
                    named(0, FolderEntryKind::Folder(tree)),
                    named(1, FolderEntryKind::Folder(FolderContent::List(bad))),
                ],
            );
            assert!(whole_list_first::validate(folder_root(tree), profile, &parts).is_err());
            assert!(validate_tree(tree, profile, Read, fetch(profile, &parts), |_| Ok(1)).is_err());
        }
    }
}

/// Counts each reference even when its proof is fetched only once.
#[test]
fn tree_counts_shared_folders_and_files_at_every_occurrence() {
    let a = FileRow {
        id: hash_piece(b"aa").unwrap(),
        length: 2,
        repeat_count: 1,
    };
    let (content, trace) = build_file([a, row(b'b')]);
    let mut parts: Parts = trace.into_iter().collect();
    let child = folder(&mut parts, PROFILE, [file(0, content), file(1, content)]);
    let sibling = folder(&mut parts, PROFILE, [file(0, content)]);
    let root = folder(
        &mut parts,
        PROFILE,
        (0..1000)
            .map(|_| child)
            .chain([sibling])
            .enumerate()
            .map(|(i, content)| named(i, FolderEntryKind::Folder(content))),
    );
    let mut calls = BTreeMap::new();
    let checked = validate_tree(
        root,
        PROFILE,
        Read,
        |id, cap| {
            *calls.entry(id).or_insert(0) += 1;
            fetch(PROFILE, &parts)(id, cap)
        },
        |id| Ok(if id == a.id { a.length } else { 1 }),
    )
    .unwrap();
    assert_eq!(
        checked.totals(),
        FolderTotals {
            name_count: 3002,
            byte_count: 6003,
            piece_count: 4002
        }
    );
    assert_eq!(calls.get(&folder_root(child).id), Some(&1));
    assert_eq!(calls.get(&file_root(content).id), Some(&1));
}

#[test]
fn tree_refuses_wrong_totals_or_height_after_a_proof_of_the_same_id() {
    let a = FileRow {
        id: hash_piece(b"aa").unwrap(),
        length: 2,
        repeat_count: 1,
    };
    let (content, trace) = build_file([a, row(b'b')]);
    let mut parts: Parts = trace.into_iter().collect();
    let file_ref = file_root(content);
    let child = folder(&mut parts, PROFILE, [file(0, content), file(1, content)]);
    let child_ref = folder_root(child);
    // The last case changes the height, each other case one count.
    for fault in 0..4 {
        let height_fault = fault == 3;
        let mut bad_folder = child_ref;
        let mut bad_file = file_ref;
        match fault {
            0 => bad_folder.totals.name_count += 1,
            1 => {
                bad_folder.totals.byte_count += 1;
                bad_file.totals.byte_count += 1;
            }
            2 => {
                bad_folder.totals.piece_count += 1;
                bad_file.totals.piece_count += 1;
            }
            _ => {
                bad_folder.height += 1;
                bad_file.height += 1;
            }
        }
        let wrong_folder = folder(
            &mut parts,
            PROFILE,
            [
                named(0, FolderEntryKind::Folder(child)),
                named(1, FolderEntryKind::Folder(FolderContent::List(bad_folder))),
            ],
        );
        let wrong_file = folder(
            &mut parts,
            PROFILE,
            [file(0, content), file(1, FileContent::List(bad_file))],
        );
        let mut cases = vec![(wrong_folder, child_ref.id)];
        // A file has no name count, so the first case leaves it unchanged.
        if fault != 0 {
            cases.push((wrong_file, file_ref.id));
        }
        for (root, expected) in cases {
            let shared = nest(&mut parts, root, 5);
            let tree = folder(
                &mut parts,
                PROFILE,
                (0..2).map(|i| named(i, FolderEntryKind::Folder(shared))),
            );
            let result = validate_tree(tree, PROFILE, Read, fetch(PROFILE, &parts), |id| {
                Ok(if id == a.id { a.length } else { 1 })
            });
            assert!(
                match result {
                    Err(ListValidationError::Read(ListReadError::HeightMismatch { id }))
                        if height_fault =>
                        id == expected,
                    Err(ListValidationError::Read(ListReadError::TotalsMismatch { id }))
                        if !height_fault =>
                        id == expected,
                    _ => false,
                },
                "expected the forged claim of {expected} to fail: {result:?}"
            );
        }
    }
}

#[test]
fn tree_refuses_a_known_id_of_the_other_kind() {
    let (content, trace) = build_file([row(b'a'), row(b'b')]);
    let mut parts: Parts = trace.into_iter().collect();
    let file_ref = file_root(content);
    let child = folder(&mut parts, PROFILE, [file(0, content)]);
    let folder_ref = folder_root(child);
    let regular = folder(&mut parts, PROFILE, [file(0, content)]);
    let wrong_folder = folder(
        &mut parts,
        PROFILE,
        [named(
            0,
            FolderEntryKind::Folder(FolderContent::List(FolderRoot {
                id: file_ref.id,
                ..folder_ref
            })),
        )],
    );
    let wrong_file = folder(
        &mut parts,
        PROFILE,
        [file(
            0,
            FileContent::List(FileRoot {
                id: folder_ref.id,
                ..file_ref
            }),
        )],
    );
    for (good, bad, kind) in [
        (regular, wrong_folder, RecordKind::FilePart),
        (child, wrong_file, RecordKind::FolderPart),
    ] {
        let tree = folder(
            &mut parts,
            PROFILE,
            [
                named(0, FolderEntryKind::Folder(good)),
                named(1, FolderEntryKind::Folder(bad)),
            ],
        );
        // The wrong kind can have a different cap from the requested kind.
        let result = validate_tree(
            tree,
            PROFILE,
            Read,
            |id, _| Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice)),
            |_| Ok(1),
        );
        assert!(
            matches!(result, Err(ListValidationError::Read(ListReadError::Decode(ListDecodeError::Record(
            RecordDecodeError::UnexpectedKind { tag }
        )))) if tag == kind as u8),
            "{result:?}"
        );
    }
}

#[test]
fn tree_refuses_conflicting_lengths_in_distant_inline_and_list_occurrences() {
    let a = row(b'a');
    let b = row(b'b');
    for bad_inline in [true, false] {
        let (inline, _) = build_file([FileRow {
            length: if bad_inline { 2 } else { 1 },
            ..a
        }]);
        let (listed, trace) = build_file([
            FileRow {
                length: if bad_inline { 1 } else { 2 },
                ..a
            },
            b,
        ]);
        let mut parts: Parts = trace.into_iter().collect();
        let (good, bad) = if bad_inline {
            (listed, inline)
        } else {
            (inline, listed)
        };
        let left = folder(&mut parts, PROFILE, [file(0, good)]);
        let right = folder(&mut parts, PROFILE, [file(0, bad)]);
        let right = nest(&mut parts, right, 12);
        let tree = folder(
            &mut parts,
            PROFILE,
            [
                named(0, FolderEntryKind::Folder(left)),
                named(1, FolderEntryKind::Folder(right)),
            ],
        );
        let mut comparisons = 0;
        let result = validate_tree(tree, PROFILE, Read, fetch(PROFILE, &parts), |id| {
            if id == a.id {
                comparisons += 1;
            }
            Ok(1)
        });
        assert!(
            matches!(result, Err(ListValidationError::PieceLengthMismatch { id }) if id == a.id),
            "{result:?}"
        );
        assert_eq!(comparisons, 2);
    }
}

#[test]
fn tree_checks_leaf_name_order_after_subfolder_descent() {
    let mut parts = Parts::new();
    let child = nest(&mut parts, FolderContent::Empty, 1);
    let mut left_entries: Vec<_> = natural_rows(27, 1).collect();
    let right_entries = left_entries.split_off(25);
    let last = left_entries.last_mut().unwrap();
    let left_last_name = last.name.clone();
    last.kind = FolderEntryKind::Folder(child);
    let left = put(PROFILE, &mut parts, &FolderPart::Leaf(left_entries));
    let right = put(
        PROFILE,
        &mut parts,
        &FolderPart::Leaf(right_entries.clone()),
    );
    let tree = upper(PROFILE, &mut parts, 1, vec![left.clone(), right]);
    validate_tree(tree, PROFILE, Read, fetch(PROFILE, &parts), |_| Ok(1)).unwrap();

    // The new first name still sorts within the right leaf and after the left separator.
    let inverted = name(47, 17, |n| !raw(0, n, PROFILE.divisor()));
    let results = [left_last_name, inverted].map(|name| {
        let mut entries = right_entries.clone();
        entries[0].name = name;
        let right = put(PROFILE, &mut parts, &FolderPart::Leaf(entries));
        let tree = upper(PROFILE, &mut parts, 1, vec![left.clone(), right]);
        validate_tree(tree, PROFILE, Read, fetch(PROFILE, &parts), |_| Ok(1))
    });
    let reasons = results.each_ref().map(|result| match result {
        Err(ListValidationError::InvalidValue(ListEncodeError::Folder(
            crate::encoding::DecodeError::Invalid { what },
        ))) => Some(*what),
        _ => None,
    });
    assert_eq!(
        reasons,
        [Some("duplicate folder name"), Some("folder row name order")],
        "{results:?}"
    );
}

#[test]
fn tree_checks_cut_context_and_separators_in_nested_lists() {
    for height in [0, 1] {
        let stride = 25_usize.pow(u32::from(height));
        let mut parts = Parts::new();
        let child = nest(&mut parts, FolderContent::Empty, 1);
        let nested = folder(
            &mut parts,
            PROFILE,
            natural_rows(27 * stride, height + 1)
                .enumerate()
                .map(|(i, mut row)| {
                    if i == 0 {
                        row.kind = FolderEntryKind::Folder(child);
                    }
                    row
                }),
        );
        let good = nest(&mut parts, nested, 4);
        validate_tree(good, PROFILE, Read, fetch(PROFILE, &parts), |_| Ok(1)).unwrap();
        let root = folder_root(nested);
        let FolderPart::Upper { mut rows, .. } =
            FolderPart::decode(&parts[&root.id], PROFILE, Read).unwrap()
        else {
            panic!("expected parent of border parts");
        };
        let right = rows[1].clone();
        let left = FolderPart::decode(&parts[&rows[0].id], PROFILE, Read).unwrap();
        // Add a suppressed raw end immediately before the last raw end
        // on the left. The right part stays byte-for-byte identical.
        let changed = name(2 * 23 * stride, 17, |n| {
            raw(height, n, PROFILE.divisor()) && (height == 0 || !raw(0, n, PROFILE.divisor()))
        });
        let left = match left {
            FolderPart::Leaf(mut rows) => {
                rows[23].name = changed;
                FolderPart::Leaf(rows)
            }
            FolderPart::Upper { height, mut rows } => {
                let FolderPart::Leaf(mut leaf) =
                    FolderPart::decode(&parts[&rows[23].id], PROFILE, Read).unwrap()
                else {
                    panic!("expected leaf");
                };
                leaf[0].name = changed;
                rows[23] = put(PROFILE, &mut parts, &FolderPart::Leaf(leaf));
                FolderPart::Upper { height, rows }
            }
        };
        let mut separator = rows.clone();
        separator[1].first_name = name(50 * stride + 1, 17, |n| {
            !raw(height + 1, n, PROFILE.divisor())
        });
        let wrong = upper(PROFILE, &mut parts, root.height, separator);
        let wrong = nest(&mut parts, wrong, 4);
        let result = validate_tree(wrong, PROFILE, Read, fetch(PROFILE, &parts), |_| Ok(1));
        assert!(
            matches!(result, Err(ListValidationError::SeparatorMismatch { id }) if id == right.id),
            "{result:?}"
        );
        rows[0] = put(PROFILE, &mut parts, &left);
        let bad = upper(PROFILE, &mut parts, root.height, rows);
        let bad = nest(&mut parts, bad, 4);
        let mut visited = Vec::new();
        let result = validate_tree(
            bad,
            PROFILE,
            Read,
            |id, cap| {
                visited.push(id);
                fetch(PROFILE, &parts)(id, cap)
            },
            |_| Ok(1),
        );
        assert!(
            matches!(result, Err(ListValidationError::FolderUnexpectedCut { height: got }) if got == height),
            "{result:?}"
        );
        assert!(
            visited.contains(&folder_root(child).id),
            "subfolder must be checked before resuming at height {height}"
        );
    }
}

#[test]
fn tree_checks_extension_bits_deep_in_the_tree() {
    let (content, original) = build(PROFILE, [named(0, extension(0))]);
    let root = folder_root(content);
    for flags in [0, 1, 2, 4] {
        let mut bytes = original[&root.id].clone();
        set_extension_flags(&mut bytes, flags);
        let id = GrainId::of(&bytes);
        let mut parts = Parts::from([(id, bytes)]);
        let tree = nest(
            &mut parts,
            FolderContent::List(FolderRoot { id, ..root }),
            8,
        );
        for operation in [Read, Decide, Delete] {
            let result = validate_tree(tree, PROFILE, operation, fetch(PROFILE, &parts), |_| Ok(1));
            if flags & operation as u8 != 0 {
                assert!(
                    matches!(
                        result,
                        Err(ListValidationError::Read(ListReadError::Decode(
                            ListDecodeError::Record(crate::encoding::record::RecordDecodeError::UnsupportedFeature {
                                    feature: crate::encoding::record::FeatureId::ReservedFolderEntry(0x80),
                                    operation: required_for,
                                })
                        ))) if required_for == operation
                    ),
                    "{result:?}"
                );
            } else if flags == 1 {
                assert!(
                    matches!(
                        result,
                        Err(ListValidationError::Read(ListReadError::Decode(
                            ListDecodeError::InvalidValue(ListEncodeError::UnknownFolderTotals {
                                tag: 0x80
                            })
                        )))
                    ),
                    "{result:?}"
                );
            } else {
                let checked = result.unwrap();
                assert_eq!(checked.operation(), operation);
                assert_eq!(
                    checked.totals(),
                    FolderTotals {
                        name_count: 9,
                        ..FolderTotals::default()
                    }
                );
            }
        }
    }
}

#[test]
fn tree_checks_unchanged_root_again_and_retries_source_failures_next_call() {
    for fail_folder in [true, false] {
        let (content, trace) = build_file([row(b'a'), row(b'b')]);
        let mut parts: Parts = trace.into_iter().collect();
        let branch = folder(&mut parts, PROFILE, [file(0, content)]);
        let late = if fail_folder {
            folder_root(branch).id
        } else {
            file_root(content).id
        };
        let branch = nest(&mut parts, branch, 10);
        let (early, early_parts) = build(PROFILE, natural_rows(100, 1));
        parts.extend(early_parts);
        let tree = folder(
            &mut parts,
            PROFILE,
            [
                named(0, FolderEntryKind::Folder(early)),
                named(1, FolderEntryKind::Folder(branch)),
            ],
        );
        validate_tree(tree, PROFILE, Read, fetch(PROFILE, &parts), |_| Ok(1)).unwrap();

        let mut failed = false;
        let mut late_fetches = 0;
        let mut source = |id, cap| {
            if id == late {
                late_fetches += 1;
                if !failed {
                    failed = true;
                    return Err(io::Error::other("transient fixture error"));
                }
            }
            fetch(PROFILE, &parts)(id, cap)
        };
        let error = validate_tree(tree, PROFILE, Read, &mut source, |_| Ok(1)).unwrap_err();
        assert!(
            matches!(error, ListValidationError::Read(ListReadError::Fetch { id, error })
            if id == late && error.to_string() == "transient fixture error")
        );
        validate_tree(tree, PROFILE, Read, source, |_| Ok(1)).unwrap();
        assert_eq!(late_fetches, 2);

        parts.remove(&late).unwrap();
        let mut visited = Vec::new();
        let error = validate_tree(
            tree,
            PROFILE,
            Read,
            |id, cap| {
                visited.push(id);
                fetch(PROFILE, &parts)(id, cap)
            },
            |_| Ok(1),
        )
        .unwrap_err();
        assert!(
            matches!(error, ListValidationError::Read(ListReadError::MissingPart { id }) if id == late)
        );
        assert!(visited.contains(&folder_root(early).id));
        assert_eq!(visited.last(), Some(&late));
    }
}

#[test]
fn tree_checks_the_id_before_following_a_folder_reference() {
    let mut parts = Parts::new();
    let child = nest(&mut parts, FolderContent::Empty, 1);
    let tree = nest(&mut parts, child, 1);
    let expected = folder_root(child).id;
    let actual = folder_root(tree).id;
    let mut calls = 0;
    let result = validate_tree(
        tree,
        PROFILE,
        Read,
        |_, cap| {
            calls += 1;
            assert!(calls <= 2);
            fetch(PROFILE, &parts)(actual, cap)
        },
        |_| Ok(1),
    );
    assert!(
        matches!(result, Err(ListValidationError::Read(ListReadError::HashMismatch {
        expected: got, actual: returned,
    })) if got == expected && returned == actual),
        "{result:?}"
    );
    assert_eq!(calls, 2);
}
