// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
};

use crate::encoding::record::RecordOperation::{Decide, Delete, Read};
use crate::lists::build::folder::tests::{entry, name, raw};
use crate::lists::folder::{FolderEntryKind, FolderPart, FolderProfile, FolderRoot, FolderTotals};
use crate::lists::read::{FolderPartAt, entries_from};
use crate::lists::validate::{
    ListValidationError,
    folder_tests::{build, fetch, natural_rows},
    validate_folder, validate_folder_change,
};
use crate::rng::{Rng, SeededRng};

use super::*;

#[test]
fn folder_empty_forms_and_final_no_op_are_canonical() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let empty = validate_folder(FolderContent::Empty, profile, Read, |_, _| {
            Ok::<Option<&[u8]>, io::Error>(None)
        })
        .unwrap();
        let row = entry(name(1, 17, |_| true), 0);
        let no_fetch = |_, _| -> Result<Option<&[u8]>, io::Error> {
            panic!("editing an empty folder must not fetch")
        };
        let no_write =
            |_, _: &[u8]| -> Result<(), io::Error> { panic!("an unchanged folder must not write") };
        let (expected, expected_parts) = build(profile, [row.clone()]);
        let mut parts = std::collections::BTreeMap::new();
        let result = change_folder(
            &empty,
            [Ok(FolderChange::Put(row.clone()))],
            no_fetch,
            |id, bytes| {
                parts.insert(id, bytes.to_vec());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(result, expected, "put into empty must build a root");
        assert_eq!(parts, expected_parts);
        let base = validate_folder(result, profile, Read, fetch(profile, &parts)).unwrap();
        assert_eq!(
            change_folder(&base, [], no_fetch, no_write).unwrap(),
            expected
        );
        assert_eq!(
            change_folder(
                &base,
                [Ok(FolderChange::Put(row.clone()))],
                fetch(profile, &parts),
                no_write
            )
            .unwrap(),
            expected
        );
        assert!(
            matches!(change_folder(&empty, [Ok(FolderChange::Remove(row.name.clone()))], no_fetch, no_write), Err(ListChangeError::MissingName(name)) if name == row.name)
        );
    }
}

#[test]
fn folder_change_refuses_bad_inputs_and_propagates_callback_errors() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let old = entry(name(1, 17, |_| true), 0);
        let (before, parts) = build(profile, [old.clone()]);
        let base = validate_folder(before, profile, Read, fetch(profile, &parts)).unwrap();
        for edits in [
            [
                FolderChange::Put(old.clone()),
                FolderChange::Put(old.clone()),
            ],
            [
                FolderChange::Put(old.clone()),
                FolderChange::Remove(old.name.clone()),
            ],
            [
                FolderChange::Remove(old.name.clone()),
                FolderChange::Put(old.clone()),
            ],
            [
                FolderChange::Put(entry(Name::new(vec![255]).unwrap(), 0)),
                FolderChange::Put(old.clone()),
            ],
        ] {
            let result = change_folder(&base, edits.map(Ok), fetch(profile, &parts), |_, _| Ok(()));
            assert!(
                matches!(result, Err(ListChangeError::Value(_))),
                "unordered edits must fail: {result:?}"
            );
        }
        let error = io::Error::other("stop reading edits");
        let result = change_folder(
            &base,
            [Ok(FolderChange::Put(old.clone())), Err(error)],
            fetch(profile, &parts),
            |_, _| Ok(()),
        );
        assert!(
            matches!(result, Err(ListChangeError::Input(error)) if error.to_string() == "stop reading edits")
        );
        let mut updated = old.clone();
        updated.policy = None;
        let (expected, expected_parts) = build(profile, [updated.clone()]);
        let mut writes = std::collections::BTreeMap::new();
        let result = change_folder(
            &base,
            [Ok(FolderChange::Put(updated))],
            fetch(profile, &parts),
            |id, bytes| {
                writes.insert(id, bytes.to_vec());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            result, expected,
            "metadata-only replacement must change the root"
        );
        assert_eq!(writes, expected_parts);
    }
}

/// Compares both the reachable frames and the emitted frames to a complete rebuild.
#[track_caller]
pub(super) fn compare_change(
    profile: FolderProfile,
    rows: Vec<FolderEntry>,
    edits: BTreeMap<Name, Option<FolderEntry>>,
) -> (usize, usize) {
    compare_change_with_denied_parts(profile, rows, edits, &[])
}

/// Checks rebuild parity, new-part delivery and any denied interior reads.
#[track_caller]
fn compare_change_with_denied_parts(
    profile: FolderProfile,
    rows: Vec<FolderEntry>,
    edits: BTreeMap<Name, Option<FolderEntry>>,
    denied: &[GrainId],
) -> (usize, usize) {
    let (before, old_parts) = build(profile, rows.iter().cloned());
    let base = validate_folder(before, profile, Read, fetch(profile, &old_parts)).unwrap();
    let mut final_rows: BTreeMap<_, _> = rows
        .into_iter()
        .map(|row| (row.name.clone(), row))
        .collect();
    let edits: Vec<_> = edits
        .into_iter()
        .map(|(key, row)| {
            if let Some(row) = row {
                final_rows.insert(key, row.clone());
                FolderChange::Put(row)
            } else {
                assert!(final_rows.remove(&key).is_some());
                FolderChange::Remove(key)
            }
        })
        .collect();
    let (expected, expected_parts) = build(profile, final_rows.values().cloned());
    let mut edits = edits.into_iter().map(Ok);
    let mut writes = BTreeMap::new();
    let reads = Cell::new(0);
    let result = change_folder(
        &base,
        edits.by_ref(),
        |id, cap| {
            assert!(!denied.contains(&id), "edit probed a reused interior: {id}");
            reads.set(reads.get() + 1);
            assert!(
                denied.is_empty() || reads.get() < old_parts.len().max(80),
                "editing exhausted the interior-skip fixture's read budget"
            );
            fetch(profile, &old_parts)(id, cap)
        },
        |id, bytes| {
            assert!(!old_parts.contains_key(&id), "old part written again: {id}");
            if let FolderPart::Upper { rows, .. } =
                FolderPart::decode(bytes, profile, Read).unwrap()
            {
                for child in rows {
                    assert!(
                        old_parts.contains_key(&child.id) || writes.contains_key(&child.id),
                        "child must precede parent"
                    );
                }
            }
            assert!(
                writes.insert(id, bytes.to_vec()).is_none(),
                "part delivered twice"
            );
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(edits.len(), 0, "successful edit left unread edits");
    assert_eq!(result, expected, "incremental root differs from rebuild");
    for (id, bytes) in &writes {
        assert_eq!(
            expected_parts.get(id),
            Some(bytes),
            "all writes must be reachable"
        );
    }
    let seen = RefCell::new(BTreeSet::new());
    let source = |id, cap| {
        assert_eq!(cap, profile.byte_limit());
        seen.borrow_mut().insert(id);
        let bytes = writes.get(&id).or_else(|| old_parts.get(&id));
        assert_eq!(bytes, expected_parts.get(&id));
        Ok::<_, io::Error>(bytes.map(Vec::as_slice))
    };
    if !denied.is_empty() {
        let unavailable = validate_folder(result, profile, Read, |id, cap| {
            if denied.contains(&id) {
                Ok(None)
            } else {
                source(id, cap)
            }
        });
        assert!(
            matches!(unavailable, Err(ListValidationError::Read(ListReadError::MissingPart { id })) if denied.contains(&id))
        );
        seen.borrow_mut().clear();
    }
    let result = validate_folder(result, profile, Read, source).unwrap();
    let entries: Vec<_> = entries_from(&result, None, source)
        .map(|item| item.unwrap().entry)
        .collect();
    assert_eq!(entries, final_rows.into_values().collect::<Vec<_>>());
    assert_eq!(seen.into_inner(), expected_parts.into_keys().collect());
    (reads.get(), writes.len())
}

/// Exercises seeded, sparse and dense edits against lists with natural and forced cuts.
fn generated_changes(seeds: u64) {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        for seed in 0..seeds {
            let mut rng = SeededRng::new(seed);
            let count = usize::try_from(rng.below(1800)).unwrap();
            let wide = seed % 2 == 0;
            let mut rows = Vec::new();
            let mut edits = BTreeMap::new();
            for i in 0..count {
                let existing = name(i * 2 + 1, 17, |n| {
                    seed % 4 != 0 || !raw(0, n, profile.divisor())
                });
                let len = if wide {
                    usize::try_from(rng.below(4097)).unwrap()
                } else {
                    0
                };
                let row = entry(existing.clone(), len);
                if rng.below(80) < 3 {
                    edits.insert(
                        existing,
                        (rng.below(2) == 0).then(|| entry(row.name.clone(), 10)),
                    );
                }
                if rng.below(80) < 2 {
                    let inserted = name(i * 2, 17, |_| true);
                    edits.insert(inserted.clone(), Some(entry(inserted, len)));
                }
                rows.push(row);
            }
            compare_change(profile, rows, edits);
        }
    }
}

#[test]
fn folder_generated_changes_match_rebuild() {
    generated_changes(8);
}

/// Growth keeps a reused root as a child, even across multiple new heights.
#[test]
fn folder_change_grows_above_a_reused_root() {
    for (count, prefix, cut_height, old_height, new_height) in [
        (26, 25, 0, 0, 1),
        (51, 50, 0, 0, 1),
        (626, 625, 1, 0, 2),
        (651, 625, 1, 1, 2),
    ] {
        let rows: Vec<_> = natural_rows(count, cut_height).collect();
        let profile = FolderProfile::WORKING;
        let (before, before_parts) = build(profile, rows[prefix..].iter().cloned());
        let (after, after_parts) = build(profile, rows.iter().cloned());
        assert!(matches!(before, FolderContent::List(root)
            if root.height == old_height && after_parts.contains_key(&root.id)));
        assert!(matches!(after, FolderContent::List(root) if root.height == new_height));
        assert_eq!(
            before_parts
                .keys()
                .filter(|id| !after_parts.contains_key(id))
                .count(),
            0
        );
        let edits = rows[..prefix]
            .iter()
            .cloned()
            .map(|row| (row.name.clone(), Some(row)))
            .collect();
        compare_change(profile, rows[prefix..].to_vec(), edits);
    }
}

/// Checks all valid ordered edit sets of at most two names over all subsets.
#[test]
fn folder_short_changes_match_rebuild() {
    let profile = FolderProfile::SMALL;
    let rows: Vec<_> = (0..5).map(|i| entry(name(i, 17, |_| true), 0)).collect();
    for present in 0..1 << rows.len() {
        let base: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(i, _)| present & (1 << i) != 0)
            .map(|(_, row)| row.clone())
            .collect();
        // Two bits per name select keep, remove, put or put with new metadata.
        for choices in 0..1 << (2 * rows.len()) {
            let mut edits = BTreeMap::new();
            let mut valid = true;
            for (i, row) in rows.iter().enumerate() {
                let value = match (choices >> (2 * i)) & 3 {
                    0 => continue,
                    1 if present & (1 << i) != 0 => None,
                    1 => {
                        valid = false;
                        break;
                    }
                    2 => Some(row.clone()),
                    _ => {
                        let mut updated = row.clone();
                        updated.policy = None;
                        Some(updated)
                    }
                };
                edits.insert(row.name.clone(), value);
            }
            if valid && edits.len() <= 2 {
                compare_change(profile, base.clone(), edits);
            }
        }
    }
}

/// Edits on both sides of a reusable gap must be consumed and applied.
#[test]
fn folder_change_consumes_edits_after_rejoining() {
    let rows: Vec<_> = natural_rows(151, 1).collect();
    let edits = [0, 75, 150]
        .into_iter()
        .map(|i| {
            let mut row = rows[i].clone();
            if i != 75 {
                row.policy = None;
            }
            (row.name.clone(), Some(row))
        })
        .collect();
    compare_change(FolderProfile::WORKING, rows, edits);
}

#[test]
#[ignore = "extended seeded cut and edit comparison"]
fn folder_generated_changes_match_rebuild_extended() {
    generated_changes(256);
}

#[test]
fn folder_change_reopens_a_short_predecessor_ending_in_suppressed_raw() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let mut rows: Vec<_> = (0..350)
            .map(|i| {
                let key = name(i, 17, |n| raw(0, n, profile.divisor()) == (i % 24 == 13));
                entry(key, if i == 0 { 414 } else { 316 })
            })
            .collect();
        let long = name(350, 17, |n| !raw(0, n, profile.divisor()));
        let short = name(351, 19, |n| !raw(0, n, profile.divisor()));
        rows.extend([entry(long.clone(), 1945), entry(short, 0)]);
        let (content, parts) = build(profile, rows.iter().cloned());
        let FolderContent::List(root) = content else {
            panic!("expected folder");
        };
        let FolderPart::Upper { rows: children, .. } =
            FolderPart::decode(&parts[&root.id], profile, Read).unwrap()
        else {
            panic!("expected byte split");
        };
        assert_eq!(parts[&children[0].id].len(), 130_000);
        assert_eq!(children[1].first_name, long);
        compare_change(profile, rows, BTreeMap::from([(long, None)]));
    }
}

#[test]
fn folder_changes_at_and_before_the_first_name() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = natural_rows(15_651, 2).collect();
    let first = rows[0].clone();
    let before = entry(Name::new(b"!".to_vec()).unwrap(), 3);
    compare_change(
        profile,
        rows.clone(),
        BTreeMap::from([(before.name.clone(), Some(before.clone()))]),
    );
    let mut replacement = first.clone();
    replacement.mtime = None;
    compare_change(
        profile,
        rows.clone(),
        BTreeMap::from([(first.name.clone(), Some(replacement))]),
    );
    compare_change(
        profile,
        rows.clone(),
        BTreeMap::from([(first.name.clone(), None)]),
    );
    let (content, old_parts) = build(profile, rows);
    let base = validate_folder(content, profile, Read, fetch(profile, &old_parts)).unwrap();
    let result = change_folder(
        &base,
        [Ok(FolderChange::Remove(before.name.clone()))],
        fetch(profile, &old_parts),
        |_, _| panic!("cannot write on a missing first name"),
    );
    assert!(matches!(result, Err(ListChangeError::MissingName(name)) if name == before.name));
}

#[test]
fn folder_changes_visit_a_window_at_each_height() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = natural_rows(15_651, 2).collect();
    let replacement = |i: usize| {
        let mut row = rows[i].clone();
        row.policy = std::num::NonZeroU64::new(43);
        (row.name.clone(), Some(row))
    };
    let old_parts = build(profile, rows.iter().cloned()).1.len();
    let one = compare_change(profile, rows.clone(), BTreeMap::from([replacement(7000)]));
    let spread = compare_change(
        profile,
        rows.clone(),
        BTreeMap::from([replacement(300), replacement(7000), replacement(14500)]),
    );
    let quiet: Vec<_> = (0..8000)
        .map(|i| entry(name(i, 17, |n| !raw(0, n, profile.divisor())), 0))
        .collect();
    let erased = quiet[0].name.clone();
    let worst = compare_change(profile, quiet, BTreeMap::from([(erased, None)]));
    assert!(
        one.0 < old_parts / 4,
        "single change read {one:?} of {old_parts}"
    );
    assert!(
        spread.0 < old_parts / 2,
        "spread changes read {spread:?} of {old_parts}"
    );
    assert!(
        worst.1 >= 16,
        "deleting the first quiet row shifts cuts through EOF"
    );
    eprintln!("reads/writes one {one:?}, spread {spread:?}, worst {worst:?}");
}

#[test]
fn folder_change_holds_an_upper_byte_cut_open_at_the_stop() {
    let profile = FolderProfile::WORKING;
    for full in [false, true] {
        let mut rows = Vec::new();
        for child in 0..410 {
            let count = if child == 409 && full {
                profile.row_limit()
            } else {
                25
            };
            for index in 0..count {
                let end = count == 25 && index == 24;
                let width = if index == 0 { 255 } else { 17 };
                let key = if child == 0 && index == 0 {
                    (b'0'..=b'9')
                        .map(|digit| Name::new(vec![b'!', b'!', digit]).unwrap())
                        .find(|n| !raw(0, n, profile.divisor()) && !raw(1, n, profile.divisor()))
                        .unwrap()
                } else {
                    name(rows.len(), width, |n| {
                        raw(0, n, profile.divisor()) == end && !raw(1, n, profile.divisor())
                    })
                };
                rows.push(entry(key, 0));
            }
        }
        let long = name(rows.len(), 255, |n| !raw(1, n, profile.divisor()));
        rows.push(entry(long.clone(), 0));
        rows.push(entry(Name::new(b"z".to_vec()).unwrap(), 0));
        let (content, parts) = build(profile, rows.iter().cloned());
        let FolderContent::List(root) = content else {
            panic!("expected upper root");
        };
        let FolderPart::Upper {
            height: 2,
            rows: children,
        } = FolderPart::decode(&parts[&root.id], profile, Read).unwrap()
        else {
            panic!("expected height two");
        };
        assert_eq!(parts[&children[0].id].len(), 131_000);
        let mut replace = rows[1].clone();
        replace.policy = std::num::NonZeroU64::new(43);
        compare_change(
            profile,
            rows,
            BTreeMap::from([(replace.name.clone(), Some(replace)), (long, None)]),
        );
    }
}

#[test]
fn folder_change_appends_grows_and_collapses() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let rows: Vec<_> = (0..=profile.row_limit())
            .map(|i| entry(name(i, 17, |n| !raw(0, n, profile.divisor())), 0))
            .collect();
        for count in [profile.row_limit() - 1, profile.row_limit()] {
            let added = rows[count].clone();
            compare_change(
                profile,
                rows[..count].to_vec(),
                BTreeMap::from([(added.name.clone(), Some(added))]),
            );
        }
        let removals: BTreeMap<_, _> = rows.iter().map(|row| (row.name.clone(), None)).collect();
        compare_change(profile, rows.clone(), removals.clone());
        let mut collapse = removals;
        collapse.remove(&rows.last().unwrap().name);
        compare_change(profile, rows, collapse);
    }
}

#[test]
fn folder_change_uses_the_final_width_at_the_byte_limit() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let mut rows: Vec<_> = (0..31)
            .map(|i| entry(name(i, 17, |n| !raw(0, n, profile.divisor())), 4096))
            .collect();
        let key = name(rows.len(), 17, |n| !raw(0, n, profile.divisor()));
        // The 52-byte header and 31 rows of 4,151 bytes leave 2,339 bytes.
        rows.push(entry(key.clone(), 2283));
        for (target_len, height) in [(2284, 0), (2285, 1)] {
            let row = entry(key.clone(), target_len);
            let mut expected_rows = rows.clone();
            *expected_rows.last_mut().unwrap() = row.clone();
            let (expected, parts) = build(profile, expected_rows);
            let FolderContent::List(expected) = expected else {
                panic!("expected nonempty result");
            };
            assert_eq!(expected.height, height, "incorrect byte-cut fixture");
            if height == 0 {
                assert_eq!(parts[&expected.id].len(), profile.byte_limit());
            }
            compare_change(
                profile,
                rows.clone(),
                BTreeMap::from([(key.clone(), Some(row))]),
            );
        }
        // Shortening the previous row makes the untouched successor fit.
        // Equal quiet lengths are insufficient to reuse that right part.
        *rows.last_mut().unwrap() = entry(key, 2285);
        let shortened = entry(rows[30].name.clone(), 4095);
        compare_change(
            profile,
            rows,
            BTreeMap::from([(shortened.name.clone(), Some(shortened))]),
        );
    }
}

#[test]
fn folder_change_keeps_suppressed_raw_ends_across_forced_cuts() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let rows: Vec<_> = (0..96)
            .map(|i| {
                entry(
                    name(i * 2, 17, |key| {
                        raw(0, key, profile.divisor()) == matches!(i, 23 | 47 | 71)
                    }),
                    4096,
                )
            })
            .collect();
        let added = entry(
            name(2 * 24 + 1, 17, |key| !raw(0, key, profile.divisor())),
            4096,
        );
        compare_change(
            profile,
            rows.clone(),
            BTreeMap::from([(added.name.clone(), Some(added.clone()))]),
        );
        let mut with_added = rows.clone();
        with_added.insert(25, added.clone());
        compare_change(profile, with_added, BTreeMap::from([(added.name, None)]));
        // Reopen the second part for this edit. The first part's suppressed
        // raw ending at row 23 still suppresses the raw end at row 47.
        let mut same = rows[70].clone();
        same.policy = std::num::NonZeroU64::new(43);
        compare_change(
            profile,
            rows,
            BTreeMap::from([(same.name.clone(), Some(same))]),
        );
    }
}

#[test]
fn folder_change_rejoins_an_empty_buffer_only_with_equal_history() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let rows: Vec<_> = if profile == FolderProfile::WORKING {
            natural_rows(131, 1).collect()
        } else {
            (0..131)
                .map(|i| {
                    entry(
                        name(i, 17, |n| raw(0, n, profile.divisor()) == (i % 25 == 24)),
                        0,
                    )
                })
                .collect()
        };
        let (before, parts) = build(profile, rows.iter().cloned());
        let base = validate_folder(before, profile, Read, fetch(profile, &parts)).unwrap();
        let (interior, _) =
            FolderPartAt::seek(&base, 0, Some(&rows[50].name), &mut fetch(profile, &parts))
                .unwrap()
                .unwrap();
        let deleted = rows[..25]
            .iter()
            .map(|row| (row.name.clone(), None))
            .collect();
        compare_change_with_denied_parts(profile, rows, deleted, &[interior.root().id]);

        let cap = profile.row_limit();
        let rows: Vec<_> = (0..cap + 3)
            .map(|i| {
                entry(
                    name(i, 17, |key| raw(0, key, profile.divisor()) == (i == cap)),
                    0,
                )
            })
            .collect();
        let deleted = rows[..cap]
            .iter()
            .map(|row| (row.name.clone(), None))
            .collect();
        compare_change(profile, rows, deleted);

        let rows: Vec<_> = (0..cap + 30)
            .map(|i| {
                entry(
                    name(i, 17, |key| {
                        raw(0, key, profile.divisor()) == (i == cap + 24 || i == cap + 25)
                    }),
                    0,
                )
            })
            .collect();
        // The full first part stays in place. Removing the short natural
        // part leaves an empty buffer with 24 quiet rows instead of zero.
        let deleted = rows[cap..cap + 25]
            .iter()
            .map(|row| (row.name.clone(), None))
            .collect();
        compare_change(profile, rows, deleted);
    }
}

#[test]
fn folder_change_elides_a_recut_natural_predecessor() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = natural_rows(131, 1).collect();
    let mut row = rows[50].clone();
    row.policy = std::num::NonZeroU64::new(43);
    let (_, writes) = compare_change(
        profile,
        rows,
        BTreeMap::from([(row.name.clone(), Some(row))]),
    );
    assert_eq!(
        writes, 2,
        "only the replacement leaf and its parent may be written"
    );
}

#[test]
fn folder_change_refuses_invalid_values_and_total_overflow() {
    let profile = FolderProfile::WORKING;
    let valid = entry(name(0, 17, |_| true), 0);
    let mut bad_time = valid.clone();
    bad_time.mtime.as_mut().unwrap().nanos = 1_000_000_000;
    let mut overflowing = valid.clone();
    overflowing.kind = FolderEntryKind::Folder(FolderContent::List(FolderRoot {
        id: GrainId::of(b"opaque nested folder"),
        height: 0,
        totals: FolderTotals {
            name_count: u64::MAX,
            byte_count: 0,
            piece_count: 0,
        },
    }));
    let no_fetch = |_, _| -> io::Result<Option<&[u8]>> {
        panic!("invalid first edit must fail before any fetch")
    };
    let (before, parts) = build(profile, [valid]);
    let base = validate_folder(before, profile, Read, fetch(profile, &parts)).unwrap();
    for row in [bad_time, overflowing] {
        assert!(matches!(
            change_folder(
                &base,
                [
                    Ok(FolderChange::Put(row)),
                    Err(io::Error::other("invalid first edit must stop input")),
                ],
                no_fetch,
                |_, _| panic!("invalid edit must fail before any write"),
            ),
            Err(ListChangeError::Value(_))
        ));
    }
}

#[test]
fn folder_change_does_not_apply_stretch_admission() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = (0..32 * profile.row_limit())
        .map(|i| entry(name(i, 17, |n| !raw(0, n, profile.divisor())), 0))
        .collect();
    let added = entry(name(rows.len(), 17, |n| !raw(0, n, profile.divisor())), 0);
    compare_change(
        profile,
        rows,
        BTreeMap::from([(added.name.clone(), Some(added))]),
    );
}

#[test]
fn folder_change_projects_a_third_edit_and_skips_interior_parts() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = natural_rows(15_651, 2).collect();
    let (content, parts) = build(profile, rows.iter().cloned());
    let base = validate_folder(content, profile, Read, fetch(profile, &parts)).unwrap();
    let mut source = fetch(profile, &parts);
    // Edit two and three straddle a height-one border. The third edit
    // reopens a leaf whose parent must be included in the upper restart.
    let edits = BTreeMap::from([300, 6950, 7575].map(|index| {
        let mut row = rows[index].clone();
        row.policy = std::num::NonZeroU64::new(43);
        (row.name.clone(), Some(row))
    }));
    let denied = [(0, 3000), (1, 4375)].map(|(height, index)| {
        FolderPartAt::seek(&base, height, Some(&rows[index].name), &mut source)
            .unwrap()
            .unwrap()
            .0
            .root()
            .id
    });
    let (reads, writes) = compare_change_with_denied_parts(profile, rows, edits, &denied);
    assert!(reads < parts.len() / 2);
    assert_eq!(writes, 8);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Callback {
    Input,
    Fetch(GrainId),
    Sink(GrainId),
}

/// Checks that each callback failure retains its type and referenced part.
#[track_caller]
fn assert_callback_failure(
    call: Callback,
    mode: usize,
    result: Result<FolderContent, ListChangeError<io::Error>>,
) {
    match (call, mode, result) {
        (Callback::Input, 0, Err(ListChangeError::Input(error)))
        | (Callback::Sink(_), 0, Err(ListChangeError::Sink(error))) => {
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        }
        (
            Callback::Fetch(expected),
            0,
            Err(ListChangeError::Read(ListReadError::Fetch { id, error })),
        ) => {
            assert_eq!(id, expected);
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        }
        (
            Callback::Fetch(expected),
            1,
            Err(ListChangeError::Read(ListReadError::MissingPart { id })),
        )
        | (
            Callback::Fetch(expected),
            2,
            Err(ListChangeError::Read(ListReadError::HashMismatch { expected: id, .. })),
        ) => {
            assert_eq!(id, expected);
        }
        (
            Callback::Fetch(_),
            3,
            Err(ListChangeError::Read(ListReadError::Decode(
                crate::lists::ListDecodeError::Record(
                    crate::encoding::record::RecordDecodeError::TooLarge,
                ),
            ))),
        ) => {}
        (_, _, result) => panic!("wrong failure for {call:?} mode {mode}: {result:?}"),
    }
}

#[test]
fn folder_change_stops_at_the_first_callback_failure() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = natural_rows(1_301, 2).collect();
    let (before, parts) = build(profile, rows.iter().cloned());
    let base = validate_folder(before, profile, Read, fetch(profile, &parts)).unwrap();
    let mut edits = [5, 130, 1250].map(|index| {
        let mut row = rows[index].clone();
        row.policy = None;
        FolderChange::Put(row)
    });
    let oversized = vec![0; profile.byte_limit() + 1];
    let run = |edits: &[FolderChange], fault: Option<(usize, usize)>| {
        let calls = RefCell::new(Vec::new());
        let observe = |call| {
            let mut calls = calls.borrow_mut();
            calls.push(call);
            fault
                .filter(|(at, _)| *at == calls.len() - 1)
                .map(|(_, mode)| mode)
        };
        let cancelled = || io::Error::new(io::ErrorKind::Interrupted, "cancelled");
        let result = change_folder(
            &base,
            edits.iter().cloned().map(|edit| {
                if observe(Callback::Input).is_some() {
                    Err(cancelled())
                } else {
                    Ok(edit)
                }
            }),
            |id, cap| match observe(Callback::Fetch(id)) {
                Some(0) => Err(cancelled()),
                Some(1) => Ok(None),
                Some(2) => Ok(parts
                    .iter()
                    .find(|(key, _)| **key != id)
                    .map(|(_, bytes)| bytes.as_slice())),
                Some(3) => Ok(Some(oversized.as_slice())),
                _ => fetch(profile, &parts)(id, cap),
            },
            |id, _| {
                if observe(Callback::Sink(id)).is_some() {
                    Err(cancelled())
                } else {
                    Ok(())
                }
            },
        );
        (result, calls.into_inner())
    };
    let (result, trace) = run(&edits, None);
    let mut expected = rows.clone();
    for (index, edit) in [5, 130, 1250].into_iter().zip(edits.iter()) {
        let FolderChange::Put(row) = edit else {
            panic!("expected replacement");
        };
        expected[index] = row.clone();
    }
    assert_eq!(result.unwrap(), build(profile, expected).0);
    let first_sink = trace
        .iter()
        .position(|call| matches!(call, Callback::Sink(_)))
        .unwrap();
    assert!(trace[first_sink + 1..].contains(&Callback::Input));
    assert!(
        trace[first_sink + 1..]
            .iter()
            .any(|call| matches!(call, Callback::Fetch(_)))
    );
    for (index, call) in trace.iter().enumerate() {
        let modes = if matches!(call, Callback::Fetch(_)) {
            4
        } else {
            1
        };
        for mode in 0..modes {
            let (result, calls) = run(&edits, Some((index, mode)));
            assert_eq!(calls, trace[..=index], "callback after failure at {index}");
            assert_callback_failure(*call, mode, result);
        }
    }
    edits.reverse();
    assert!(matches!(
        run(&edits, None).0,
        Err(ListChangeError::Value(_))
    ));
}

/// Preserves untouched opaque fields and refuses edits that require understanding them.
#[test]
fn folder_change_preserves_opaque_fields_and_refuses_protected_edits() {
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        let mut opaque = entry(name(0, 17, |_| true), 0);
        opaque.kind = FolderEntryKind::Unknown {
            tag: 0xa4,
            grammar: 2,
            flags: Delete as u8,
            payload: vec![0, 255, 10, 0],
        };
        let mut neighbor = entry(name(2, 17, |_| true), 0);
        compare_change(
            profile,
            vec![opaque.clone(), neighbor.clone()],
            BTreeMap::from([(neighbor.name.clone(), None)]),
        );
        let (root, parts) = build(profile, [opaque.clone(), neighbor.clone()]);
        for operation in [Read, Decide] {
            let base = validate_folder(root, profile, operation, fetch(profile, &parts)).unwrap();
            let source = fetch(profile, &parts);
            let sink = |_, _: &[u8]| panic!("refused edit must not deliver a part");
            let plain = entry(opaque.name.clone(), 0);
            for edit in [
                FolderChange::Remove(opaque.name.clone()),
                FolderChange::Put(plain),
            ] {
                assert!(
                    matches!(change_folder(&base, [Ok(edit)], &source, sink), Err(ListChangeError::UnknownRemove(name)) if name == opaque.name)
                );
            }
            let unknown = opaque.clone();
            let owned_name = unknown.name.as_bytes().as_ptr();
            let result = change_folder(
                &base,
                [Ok(FolderChange::Put(unknown))],
                |_, _| -> io::Result<Option<&[u8]>> { panic!("unknown put must not fetch") },
                sink,
            );
            let Err(ListChangeError::UnknownPut(name)) = result else {
                panic!("expected UnknownPut, got {result:?}");
            };
            assert_eq!(name, opaque.name);
            assert_eq!(name.as_bytes().as_ptr(), owned_name);
        }
        assert!(validate_folder(root, profile, Delete, fetch(profile, &parts)).is_err());
        neighbor.policy = None;
        let base = validate_folder(root, profile, Read, fetch(profile, &parts)).unwrap();
        let fail = change_folder(
            &base,
            [Ok(FolderChange::Put(neighbor))],
            |_, _| Ok::<Option<&[u8]>, io::Error>(None),
            |_, _| panic!("required read failed"),
        );
        assert!(matches!(
            fail,
            Err(ListChangeError::Read(ListReadError::MissingPart { .. }))
        ));
    }
}

/// Replays an edit through a matching cut and leaves inherited interior reads to the full walk.
#[test]
fn folder_change_matches_full_rebuild_at_first_matching_cut() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = natural_rows(131, 1).collect();
    let (old, base_parts) = build(profile, rows.iter().cloned());
    let base = validate_folder(old, profile, Read, fetch(profile, &base_parts)).unwrap();
    let base_leaf = |name| {
        FolderPartAt::seek(&base, 0, Some(name), &mut fetch(profile, &base_parts))
            .unwrap()
            .unwrap()
            .0
            .root()
            .id
    };
    let interior = base_leaf(&rows[100].name);
    let mut replacement = rows[25].clone();
    replacement.policy = std::num::NonZeroU64::new(43);
    let (candidate, parts) = build(
        profile,
        [replacement.clone()]
            .into_iter()
            .chain(rows[26..].iter().cloned()),
    );
    let edits = || {
        rows[..25]
            .iter()
            .map(|row| Ok(FolderChange::Remove(row.name.clone())))
            .chain([Ok(FolderChange::Put(replacement.clone()))])
    };
    let base_source = |id, cap| {
        if id == interior {
            return Ok(None);
        }
        fetch(profile, &base_parts)(id, cap)
    };
    let source = |id, cap| {
        if id == interior {
            return Ok(None);
        }
        fetch(profile, &parts)(id, cap)
    };
    let checked = validate_folder_change(&base, candidate, edits(), base_source, source)
        .expect("a checked interior across a matching cut should not be reread");
    let FolderContent::List(root) = candidate else {
        panic!("expected an upper root");
    };
    assert_eq!(checked.root(), Some(root));
    assert!(root.height > 0);
    assert!(matches!(validate_folder(candidate, profile, Read, source),
        Err(ListValidationError::Read(ListReadError::MissingPart { id })) if id == interior));

    let border = base_leaf(&rows[0].name);
    assert!(matches!(
        validate_folder_change(&base, candidate, edits(), |id, cap| {
            if id == border {
                Ok(None)
            } else {
                fetch(profile, &base_parts)(id, cap)
            }
        }, fetch(profile, &parts)),
        Err(ListChangeError::Read(ListReadError::MissingPart { id })) if id == border
    ));

    let leaf = FolderPartAt::seek(
        &checked,
        0,
        Some(&replacement.name),
        &mut fetch(profile, &parts),
    )
    .unwrap()
    .unwrap()
    .0
    .root()
    .id;
    assert_ne!(leaf, root.id);
    assert!(!base_parts.contains_key(&leaf));
    for omitted in [root.id, leaf] {
        let missing = validate_folder_change(&base, candidate, edits(), base_source, |id, cap| {
            if id == omitted {
                Ok(None)
            } else {
                fetch(profile, &parts)(id, cap)
            }
        });
        assert!(matches!(
            missing,
            Err(ListChangeError::Read(ListReadError::MissingPart { id })) if id == omitted
        ));
        let wrong = validate_folder_change(&base, candidate, edits(), base_source, |id, cap| {
            fetch(profile, &parts)(if id == omitted { interior } else { id }, cap)
        });
        assert!(
            matches!(
                wrong,
                Err(ListChangeError::Read(ListReadError::HashMismatch { expected, actual }))
                    if expected == omitted && actual == interior
            ),
            "expected a hash mismatch for {omitted}, got {wrong:?}"
        );
    }
}

/// Rejects an unrelated but canonical result for a declared edit.
#[test]
fn folder_change_refuses_a_canonical_root_for_different_edits() {
    let profile = FolderProfile::WORKING;
    let [first, second] = [0, 1].map(|i| entry(name(i, 17, |_| true), 0));
    let (old, base_parts) = build(profile, [first.clone(), second.clone()]);
    let base = validate_folder(old, profile, Read, fetch(profile, &base_parts)).unwrap();
    let (candidate, mut parts) = build(profile, [first.clone()]);
    parts.extend(build(profile, [second]).1);
    let result = validate_folder_change(
        &base,
        candidate,
        [Ok(FolderChange::Remove(first.name))],
        fetch(profile, &base_parts),
        fetch(profile, &parts),
    );
    assert!(matches!(result, Err(ListChangeError::FolderChangeMismatch)));
}
