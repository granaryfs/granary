// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::num::NonZeroU64;

use crate::encoding::record::RecordOperation;
use crate::hash::GrainId;
use crate::lists::build::{ListBuildError, build_folder};
use crate::lists::file::{FileContent, FileRoot, FileTotals};
use crate::lists::folder::{
    FolderChild, FolderContent, FolderEntry, FolderEntryKind, FolderPart, FolderProfile,
    FolderRoot, FolderTotals,
};
use crate::lists::{ListEncodeError, MAX_HEIGHT};
use crate::manifest::{Name, SymlinkTarget};
use crate::sheaf::Timestamp;
use crate::testkit::list_parts_decode_probe;

use super::{
    Level, emit_folder, finish_upper, folder_limits, into_bounded_entry, invalid, push_child,
};
use crate::lists::cut::NaturalEnds;
use crate::rng::{Rng, SeededRng};

const PROFILES: [(FolderProfile, usize, u64); 2] = [
    (FolderProfile::WORKING, 480, 92),
    (FolderProfile::COMPATIBILITY, 512, 100),
];
const PART_BYTES: usize = 131_072;
const HEADER_BYTES: usize = 52;
type Trace = super::super::tests::Trace;

/// Computes the folder cut predicate from the wire specification.
pub(in crate::lists) fn raw(height: u8, name: &Name, divisor: u64) -> bool {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"granary-folder-list-cut\0");
    hasher.update(&[height]);
    hasher.update(name.as_bytes());
    u64::from_le_bytes(hasher.finalize().as_bytes()[..8].try_into().unwrap()) % divisor == 0
}

/// Picks a sorted name by varying bytes after the fixed-width ordinal.
pub(in crate::lists) fn name(index: usize, width: usize, accept: impl Fn(&Name) -> bool) -> Name {
    for salt in 0..=u32::MAX {
        let mut bytes = format!("{index:08x}{salt:08x}").into_bytes();
        bytes.resize(width, 0x80);
        let name = Name::new(bytes).unwrap();
        if accept(&name) {
            return name;
        }
    }
    panic!("no name for ordinal {index}");
}

/// Forms an empty folder occurrence or a link with maximum optional fields.
pub(in crate::lists) fn entry(name: Name, target_len: usize) -> FolderEntry {
    let kind = if target_len == 0 {
        FolderEntryKind::Folder(FolderContent::Empty)
    } else {
        FolderEntryKind::Symlink(SymlinkTarget::new(vec![b'z'; target_len]).unwrap())
    };
    FolderEntry {
        name,
        policy: NonZeroU64::new(42),
        mtime: Some(Timestamp { secs: -2, nanos: 3 }),
        kind,
    }
}

/// Scans one whole height, using an explicit preceding-row window.
fn ranges<R>(
    rows: &[R],
    height: u8,
    limit: usize,
    divisor: u64,
    key: impl Fn(&R) -> &Name,
    width: impl Fn(&R) -> usize,
) -> Vec<std::ops::Range<usize>> {
    let ends: Vec<_> = rows
        .iter()
        .map(|row| raw(height, key(row), divisor))
        .collect();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut bytes = HEADER_BYTES;
    for (i, row) in rows.iter().enumerate() {
        let width = width(row);
        if i - start == limit || bytes + width > PART_BYTES {
            parts.push(start..i);
            start = i;
            bytes = HEADER_BYTES;
        }
        bytes += width;
        if ends[i] && i >= 24 && !ends[i - 24..i].contains(&true) {
            parts.push(start..i + 1);
            start = i + 1;
            bytes = HEADER_BYTES;
        }
    }
    if start != rows.len() {
        parts.push(start..rows.len());
    }
    parts
}

/// Counts an occurrence's declared contents without the part codec.
fn occurrence_totals(row: &FolderEntry) -> FolderTotals {
    let mut totals = FolderTotals {
        name_count: 1,
        byte_count: 0,
        piece_count: 0,
    };
    match row.kind {
        FolderEntryKind::Folder(FolderContent::List(root)) => {
            totals.name_count += root.totals.name_count;
            totals.byte_count = root.totals.byte_count;
            totals.piece_count = root.totals.piece_count;
        }
        FolderEntryKind::File {
            content: FileContent::Piece { length, .. },
            ..
        } => {
            totals.byte_count = length;
            totals.piece_count = 1;
        }
        FolderEntryKind::File {
            content: FileContent::List(root),
            ..
        } => {
            totals.byte_count = root.totals.byte_count;
            totals.piece_count = root.totals.piece_count;
        }
        _ => {}
    }
    totals
}

/// Counts the row independently of the encoder's field writer.
fn entry_width(row: &FolderEntry) -> usize {
    8 + row.name.as_bytes().len()
        + 2
        + 8 * usize::from(row.policy.is_some())
        + 12 * usize::from(row.mtime.is_some())
        + match &row.kind {
            FolderEntryKind::Folder(FolderContent::Empty)
            | FolderEntryKind::File {
                content: FileContent::Empty,
                ..
            } => 1,
            FolderEntryKind::Folder(FolderContent::List(_)) => 59,
            FolderEntryKind::File {
                content: FileContent::Piece { .. },
                ..
            } => 42,
            FolderEntryKind::File {
                content: FileContent::List(_),
                ..
            } => 51,
            FolderEntryKind::Symlink(target) => 8 + target.as_bytes().len(),
            FolderEntryKind::Unknown { payload, .. } => 10 + payload.len(),
        }
}

/// Sums fixture totals for a reference at the next height.
fn sum(totals: impl Iterator<Item = FolderTotals>) -> FolderTotals {
    totals.fold(FolderTotals::default(), |a, b| FolderTotals {
        name_count: a.name_count + b.name_count,
        byte_count: a.byte_count + b.byte_count,
        piece_count: a.piece_count + b.piece_count,
    })
}

/// Builds with the oracle, then checks each emitted frame and delivery order.
#[track_caller]
fn compare(
    entries: &[FolderEntry],
    profile: FolderProfile,
    limit: usize,
    divisor: u64,
) -> (FolderRoot, Trace) {
    use std::collections::BTreeMap;

    let mut trace = Vec::new();
    let result = build_folder(profile, entries.iter().cloned().map(Ok), |id, bytes| {
        list_parts_decode_probe(bytes);
        assert_eq!(id, GrainId::of(bytes));
        trace.push((id, bytes.to_vec()));
        Ok::<_, ListEncodeError>(())
    })
    .unwrap();
    let mut remaining: BTreeMap<_, _> = trace
        .iter()
        .enumerate()
        .map(|(i, (id, bytes))| (*id, (i, bytes.as_slice())))
        .collect();
    assert_eq!(
        remaining.len(),
        trace.len(),
        "fixture parts have distinct first names or heights"
    );
    let mut oracle_emit = |part: FolderPart, first_name: Name, totals, size, children: &[usize]| {
        let bytes = part.encode(profile).unwrap();
        assert_eq!(bytes.len(), size, "independent full part width");
        let id = GrainId::of(&bytes);
        let (i, actual) = remaining
            .remove(&id)
            .expect("oracle part was not delivered");
        assert_eq!(actual, bytes);
        assert_eq!(
            FolderPart::decode(actual, profile, RecordOperation::Read),
            Ok(part),
            "emitted folder part must decode for reading"
        );
        assert!(children.iter().all(|child| *child < i));
        (
            FolderChild {
                id,
                first_name,
                totals,
            },
            i,
        )
    };
    let mut children: Vec<_> = ranges(entries, 0, limit, divisor, |row| &row.name, entry_width)
        .into_iter()
        .map(|range| {
            let rows = &entries[range];
            oracle_emit(
                FolderPart::Leaf(rows.to_vec()),
                rows[0].name.clone(),
                sum(rows.iter().map(occurrence_totals)),
                HEADER_BYTES + rows.iter().map(entry_width).sum::<usize>(),
                &[],
            )
        })
        .collect();
    let mut height = 0;
    while children.len() > 1 {
        height += 1;
        children = ranges(
            &children,
            height,
            limit,
            divisor,
            |(row, _)| &row.first_name,
            |(row, _)| 65 + row.first_name.as_bytes().len(),
        )
        .into_iter()
        .map(|range| {
            let rows = &children[range];
            oracle_emit(
                FolderPart::Upper {
                    height,
                    rows: rows.iter().map(|(row, _)| row.clone()).collect(),
                },
                rows[0].0.first_name.clone(),
                sum(rows.iter().map(|(row, _)| row.totals)),
                HEADER_BYTES
                    + rows
                        .iter()
                        .map(|(row, _)| 65 + row.first_name.as_bytes().len())
                        .sum::<usize>(),
                &rows.iter().map(|(_, i)| *i).collect::<Vec<_>>(),
            )
        })
        .collect();
    }
    let root = FolderRoot {
        id: children[0].0.id,
        height,
        totals: children[0].0.totals,
    };
    assert_eq!(result, FolderContent::List(root));
    assert!(remaining.is_empty(), "extra output is unreachable");
    (root, trace)
}

/// Checks both sides of exact byte fit at the leaf and at a parent separator.
#[test]
fn folder_build_checks_full_encoded_size() {
    for (profile, limit, divisor) in PROFILES {
        let name_at = |i, width| name(i, width, |n| !raw(0, n, divisor) && !raw(1, n, divisor));
        for over in [0, 1] {
            let mut entries: Vec<_> = (0..29).map(|i| entry(name_at(i, 255), 4096)).collect();
            entries.push(entry(
                name_at(29, 255),
                PART_BYTES - HEADER_BYTES - 29 * 4389 - 293 + over,
            ));
            let (root, trace) = compare(&entries, profile, limit, divisor);
            assert_eq!(root.height, u8::try_from(over).unwrap());
            assert_eq!(
                trace[0].1.len(),
                PART_BYTES - over * (PART_BYTES - 52 - 29 * 4389)
            );
        }

        for over in [0, 1] {
            let entries: Vec<_> = (0..=409 * 29)
                .map(|i| {
                    entry(
                        name_at(i, if i == 409 * 29 { 75 + over } else { 255 }),
                        4096,
                    )
                })
                .collect();
            let (root, trace) = compare(&entries, profile, limit, divisor);
            assert_eq!(root.height, 1 + u8::try_from(over).unwrap());
            if over == 0 {
                assert_eq!(trace.last().unwrap().1.len(), PART_BYTES);
            } else {
                let unary = &trace[trace.len() - 2].1;
                assert!(matches!(
                    FolderPart::decode(unary, profile, RecordOperation::Read).unwrap(),
                    FolderPart::Upper { height: 1, rows } if rows.len() == 1
                ));
            }
        }
    }
}

/// Pins start, suppression, exact look-back and EOF across forced leaf cuts.
#[test]
fn folder_build_keeps_leaf_history_across_forced_cuts() {
    for (profile, limit, divisor) in PROFILES {
        let entries: Vec<_> = (0..61)
            .map(|i| {
                let n = name(i, 255, |n| {
                    raw(0, n, divisor) == matches!(i, 0 | 10 | 34 | 59)
                });
                entry(n, 4096)
            })
            .collect();
        let (_, trace) = compare(&entries, profile, limit, divisor);
        let leaf_counts: Vec<_> = trace
            .iter()
            .filter_map(|(_, bytes)| {
                match FolderPart::decode(bytes, profile, RecordOperation::Read).unwrap() {
                    FolderPart::Leaf(rows) => Some(rows.len()),
                    FolderPart::Upper { .. } => None,
                }
            })
            .collect();
        // Raw end 59 has 24 quiet predecessors, but only one since the cut.
        assert_eq!(leaf_counts, [29, 29, 2, 1]);
    }
}

/// A quiet forced cut keeps the next height-one raw end eligible.
#[test]
fn folder_build_keeps_raw_history_across_forced_cuts() {
    for (profile, limit, divisor) in PROFILES {
        let entries: Vec<_> = (0..459 * 29)
            .map(|i| {
                let upper_end = i / 29 == 409;
                let n = name(i, 255, |n| {
                    !raw(0, n, divisor) && (i % 29 != 0 || raw(1, n, divisor) == upper_end)
                });
                entry(n, 4096)
            })
            .collect();
        let (root, trace) = compare(&entries, profile, limit, divisor);
        assert_eq!(root.height, 2);
        let upper_counts: Vec<_> = trace
            .iter()
            .filter_map(|(_, bytes)| {
                match FolderPart::decode(bytes, profile, RecordOperation::Read).unwrap() {
                    FolderPart::Upper { height: 1, rows } => Some(rows.len()),
                    _ => None,
                }
            })
            .collect();
        assert_eq!(upper_counts, [409, 1, 49]);
    }
}

/// Checks both profile row limits and stretches of more than 32 parts without natural ends.
#[test]
fn folder_build_keeps_long_stretches() {
    for (profile, limit, divisor) in PROFILES {
        let short = |i| entry(name(i, 16, |n| !raw(0, n, divisor)), 0);
        for count in [limit - 1, limit, limit + 1] {
            let entries: Vec<_> = (0..count).map(short).collect();
            let (root, _) = compare(&entries, profile, limit, divisor);
            assert_eq!(root.height, u8::from(count > limit));
        }
        for count in [1100, 32 * limit + 1] {
            let entries: Vec<_> = (0..count)
                .map(|i| {
                    entry(
                        name(i, 16, |n| !raw(0, n, divisor) && !raw(1, n, divisor)),
                        4096,
                    )
                })
                .collect();
            let (root, trace) = compare(&entries, profile, limit, divisor);
            assert_eq!(root.totals.name_count, count as u64);
            assert!(trace.len() > 32);
            assert_eq!(root.height, if count == 1100 { 1 } else { 2 });
        }
    }
}

/// Forms a distinct synthetic child with one name and no file data.
pub(in crate::lists) fn child(first_name: Name) -> FolderChild {
    FolderChild {
        id: GrainId::of(first_name.as_bytes()),
        first_name,
        totals: FolderTotals {
            name_count: 1,
            ..FolderTotals::default()
        },
    }
}

/// A height-two raw end cuts after quiet rows, including across a forced cut.
#[test]
fn folder_build_cuts_at_height_two() {
    for (profile, limit, divisor) in PROFILES {
        let limits = folder_limits(profile).unwrap();
        for (raw_end, borders) in [(24, &[0, 25][..]), (limit, &[0, limit, limit + 1][..])] {
            let mut upper = vec![Level::with_look_back(limits.look_back)];
            let mut trace = Vec::new();
            let mut sink = |_, bytes: &[u8]| {
                trace.push(FolderPart::decode(bytes, profile, RecordOperation::Read).unwrap());
                Ok::<_, ListEncodeError>(())
            };
            let rows: Vec<_> = (0..raw_end + 2)
                .map(|i| {
                    child(name(i, 16, |n| {
                        !raw(1, n, divisor) && raw(2, n, divisor) == (i == raw_end)
                    }))
                })
                .collect();
            for row in &rows {
                push_child(&mut upper, &limits, &profile, &mut sink, 2, row.clone()).unwrap();
            }
            let expected: Vec<_> = borders
                .windows(2)
                .map(|border| FolderPart::Upper {
                    height: 2,
                    rows: rows[border[0]..border[1]].to_vec(),
                })
                .collect();
            assert_eq!(trace, expected);
            assert_eq!(upper[1].rows, rows[raw_end + 1..]);
        }
    }
}

/// Reopens the leaf cutter at real part boundaries and compares every delivery with a full build.
#[test]
fn folder_cut_state_restores_across_forced_and_natural_cuts() {
    compare_restored_cut_state(24);
}

/// Exercises the same cut-state comparison over more deterministic inputs.
#[test]
#[ignore = "extended seeded cut-state comparison"]
fn folder_cut_state_restores_across_more_seeded_cuts() {
    compare_restored_cut_state(512);
}

/// Compares restored and continuous cut state over both folder profiles.
#[track_caller]
fn compare_restored_cut_state(seeds: u64) {
    for (profile, limit, divisor) in PROFILES {
        let limits = folder_limits(profile).unwrap();
        for seed in 0..seeds {
            let mut rng = SeededRng::new(seed);
            let rows: Vec<_> = (0..limit + 51)
                .map(|index| {
                    let end = match seed {
                        0 => index == limit,
                        1 => matches!(index, 23 | 47 | 72),
                        _ => rng.below(65) == 0,
                    };
                    let width = if seed % 2 == 0 {
                        0
                    } else {
                        3500 + usize::try_from(rng.below(597)).unwrap()
                    };
                    entry(name(index, 17, |key| raw(0, key, divisor) == end), width)
                })
                .collect();
            let (expected, expected_trace) = compare(&rows, profile, limit, divisor);
            let mut leaf = Level::with_look_back(limits.look_back);
            let mut upper = Vec::new();
            let mut trace = Vec::new();
            let mut sink = |id, bytes: &[u8]| {
                trace.push((id, bytes.to_vec()));
                Ok::<_, ListEncodeError>(())
            };
            for (index, row) in rows.iter().enumerate() {
                let width = super::entry_width(row).unwrap();
                if leaf.cut_before(width, &limits).unwrap() {
                    let child =
                        emit_folder(profile, FolderPart::Leaf(leaf.take()), &mut sink).unwrap();
                    push_child(&mut upper, &limits, &profile, &mut sink, 1, child).unwrap();
                    let quiet = rows[..index]
                        .iter()
                        .rev()
                        .take(usize::from(limits.look_back))
                        .take_while(|row| !raw(0, &row.name, divisor))
                        .count();
                    let quiet = u8::try_from(quiet).unwrap();
                    assert_eq!(leaf.quiet_run_len(), quiet);
                    leaf =
                        Level::with_ends(NaturalEnds::from_quiet_run_len(limits.look_back, quiet));
                    assert_eq!(leaf.row_count(), 0);
                }
                let end = raw(0, &row.name, divisor);
                leaf.push(row.clone(), width, end, &limits).unwrap();
            }
            let child = emit_folder(profile, FolderPart::Leaf(leaf.take()), &mut sink).unwrap();
            push_child(&mut upper, &limits, &profile, &mut sink, 1, child).unwrap();
            let (height, child) = finish_upper(&mut upper, &limits, &profile, &mut sink)
                .unwrap()
                .unwrap();
            assert_eq!(
                FolderRoot {
                    id: child.id,
                    height,
                    totals: child.totals
                },
                expected,
                "profile {profile:?}, seed {seed}: restored cuts must give the rebuild root"
            );
            assert_eq!(
                trace, expected_trace,
                "profile {profile:?}, seed {seed}: reachable bytes and delivery order"
            );
        }
    }
}

/// The greatest height can be emitted as a root, and a second child above it is refused.
#[test]
fn folder_build_enforces_height_limit() {
    for (profile, _, _) in PROFILES {
        let limits = folder_limits(profile).unwrap();
        let mut upper = Vec::new();
        let mut trace = Vec::new();
        let mut sink = |id, bytes: &[u8]| {
            trace.push((
                id,
                FolderPart::decode(bytes, profile, RecordOperation::Read).unwrap(),
            ));
            Ok::<_, ListEncodeError>(())
        };
        for height in 1..=MAX_HEIGHT {
            let row = child(name(usize::from(MAX_HEIGHT - height), 16, |_| true));
            push_child(&mut upper, &limits, &profile, &mut sink, height, row).unwrap();
        }
        let (height, root) = finish_upper(&mut upper, &limits, &profile, &mut sink)
            .unwrap()
            .unwrap();
        assert_eq!(height, MAX_HEIGHT);
        assert_eq!(root.totals.name_count, u64::from(MAX_HEIGHT));

        // The elided root leaves the slot above the limit empty. One child
        // can occupy that slot, but two would require an overheight part.
        let refused = child(name(usize::from(MAX_HEIGHT) + 1, 16, |_| true));
        push_child(
            &mut upper,
            &limits,
            &profile,
            &mut sink,
            MAX_HEIGHT + 1,
            root.clone(),
        )
        .unwrap();
        assert_eq!(
            push_child(
                &mut upper,
                &limits,
                &profile,
                &mut sink,
                MAX_HEIGHT + 1,
                refused
            ),
            Err(ListBuildError::Value(invalid("folder part height")))
        );
        assert_eq!(trace.len(), usize::from(MAX_HEIGHT));
        let (id, part) = trace.last().unwrap();
        assert_eq!(*id, root.id);
        assert!(matches!(part, FolderPart::Upper { height: MAX_HEIGHT, rows } if rows.len() == 2));
    }
}

/// Retains compact name and target allocations and releases oversized backing storage.
#[test]
fn folder_build_bounds_entry_storage() {
    for capacity in [16, 8192] {
        let mut bytes = Vec::with_capacity(capacity);
        bytes.extend_from_slice(b"abcdefghijklmnop");
        let mut target = Vec::with_capacity(capacity);
        target.extend_from_slice(&bytes);
        let original = (bytes.as_ptr(), target.as_ptr());
        let row = FolderEntry {
            kind: FolderEntryKind::Symlink(SymlinkTarget::new(target).unwrap()),
            ..entry(Name::new(bytes).unwrap(), 0)
        };
        let bounded = into_bounded_entry(row).unwrap();
        let FolderEntryKind::Symlink(target) = bounded.kind else {
            panic!("expected a symlink");
        };
        assert_eq!(bounded.name.as_bytes(), b"abcdefghijklmnop");
        assert_eq!(target.as_bytes(), bounded.name.as_bytes());
        assert_eq!(
            (
                bounded.name.as_bytes().as_ptr() == original.0,
                target.as_bytes().as_ptr() == original.1,
            ),
            (capacity == 16, capacity == 16),
            "retained name and target allocations"
        );
        assert_eq!(bounded.name.capacity(), 16);
        assert_eq!(target.capacity(), 16);
    }
}

/// Covers each content arm and feeds the same entries by different iterators.
#[test]
fn folder_build_is_independent_of_input_splits() {
    let id = GrainId::of(b"fixture");
    let kinds = [
        FolderEntryKind::Folder(FolderContent::Empty),
        FolderEntryKind::Folder(FolderContent::List(FolderRoot {
            id,
            height: 0,
            totals: FolderTotals {
                name_count: 3,
                byte_count: 7,
                piece_count: 2,
            },
        })),
        FolderEntryKind::File {
            executable: false,
            content: FileContent::Empty,
        },
        FolderEntryKind::File {
            executable: true,
            content: FileContent::Piece { id, length: 3 },
        },
        FolderEntryKind::File {
            executable: false,
            content: FileContent::List(FileRoot {
                id,
                height: 0,
                totals: FileTotals {
                    byte_count: 7,
                    piece_count: 2,
                },
            }),
        },
        FolderEntryKind::Symlink(SymlinkTarget::new(b"../z".to_vec()).unwrap()),
        FolderEntryKind::Unknown {
            tag: 0xff,
            grammar: 7,
            flags: 6,
            payload: vec![0; 4096],
        },
    ];
    for (profile, limit, divisor) in PROFILES {
        let entries: Vec<_> = (0..950)
            .map(|i| FolderEntry {
                name: name(i, 255, |_| true),
                policy: (i % 2 == 0).then(|| NonZeroU64::new(1).unwrap()),
                mtime: (i % 3 == 0).then_some(Timestamp { secs: 3, nanos: 1 }),
                kind: kinds[i % kinds.len()].clone(),
            })
            .collect();
        let (root, expected) = compare(&entries, profile, limit, divisor);
        let mut actual = Vec::new();
        assert_eq!(
            build_folder(
                profile,
                entries.chunks(13).flatten().cloned().map(Ok),
                |id, bytes| {
                    actual.push((id, bytes.to_vec()));
                    Ok::<_, ListEncodeError>(())
                }
            )
            .unwrap(),
            FolderContent::List(root)
        );
        assert_eq!(actual, expected);
        let unsigned = [b'a', b'z', 0x80].map(|b| entry(Name::new(vec![b]).unwrap(), 0));
        compare(&unsigned, profile, limit, divisor);
        assert_eq!(
            build_folder(profile, [], |_, _| -> Result<(), ListEncodeError> {
                panic!("empty folder did not need a delivery")
            })
            .unwrap(),
            FolderContent::Empty
        );
    }
}

/// Checks order across a flushed part, unknown totals and callback failure.
#[test]
fn folder_build_refuses_bad_input_and_stops() {
    for (profile, _, divisor) in PROFILES {
        let make = |i| entry(name(i, 255, |n| !raw(0, n, divisor)), 4096);
        for bad in [56, 57] {
            let mut writes = 0;
            let result = build_folder(profile, (0..58).chain([bad]).map(make).map(Ok), |_, _| {
                writes += 1;
                Ok::<_, io::Error>(())
            });
            assert!(matches!(
                result,
                Err(ListBuildError::Value(ListEncodeError::Folder(_)))
            ));
            assert_eq!(writes, 1);
        }
        let bad = FolderEntry {
            kind: FolderEntryKind::Unknown {
                tag: 0x80,
                grammar: 2,
                flags: 1,
                payload: vec![],
            },
            ..make(0)
        };
        assert!(matches!(
            build_folder(profile, [Ok(bad)], |_, _| Ok::<_, io::Error>(())),
            Err(ListBuildError::Value(
                ListEncodeError::UnknownFolderTotals { tag: 0x80 }
            ))
        ));
        let input = [Err(io::Error::other("input"))]
            .into_iter()
            .chain(std::iter::from_fn(|| {
                panic!("input was polled after failure")
            }));
        assert!(matches!(
            build_folder(profile, input, |_, _| panic!("sink called after input failure")),
            Err(ListBuildError::Input(e)) if e.to_string() == "input"
        ));
        let rows = (0..30).map(make).map(Ok).chain(std::iter::from_fn(|| {
            panic!("input was polled after sink failure")
        }));
        assert!(matches!(
            build_folder(profile, rows, |_, _| Err(io::Error::other("sink"))),
            Err(ListBuildError::Sink(e)) if e.to_string() == "sink"
        ));
    }
}

/// Builds quiet rows with a large file at each end of the sequence.
fn folder_overflow_entries(divisor: u64, distance: usize, totals: FileTotals) -> Vec<FolderEntry> {
    (0..=distance)
        .map(|i| {
            let name = name(i, 255, |n| !raw(0, n, divisor) && !raw(1, n, divisor));
            if i == 0 || i == distance {
                FolderEntry {
                    kind: FolderEntryKind::File {
                        executable: false,
                        content: FileContent::List(FileRoot {
                            id: GrainId::of(b"large"),
                            height: 0,
                            totals,
                        }),
                    },
                    ..entry(name, 0)
                }
            } else {
                entry(name, 4096)
            }
        })
        .collect()
}

/// Refuses overflowing leaf totals before any sink call.
#[test]
fn folder_build_refuses_leaf_overflow() {
    for (profile, _, divisor) in PROFILES {
        let rows = folder_overflow_entries(
            divisor,
            1,
            FileTotals {
                byte_count: u64::MAX,
                piece_count: 1 << 63,
            },
        );
        assert_eq!(
            build_folder(
                profile,
                rows.into_iter().map(Ok),
                |_, _| -> Result<(), ListEncodeError> {
                    panic!("sink called for an overflowing leaf")
                }
            ),
            Err(ListBuildError::Value(ListEncodeError::FolderTotalsOverflow))
        );
    }
}

/// Delivers exactly the two valid leaves before refusing the overflowing parent.
#[track_caller]
fn assert_folder_parent_overflow(piece_count: u64) {
    for (profile, _, divisor) in PROFILES {
        let rows = folder_overflow_entries(
            divisor,
            31,
            FileTotals {
                byte_count: 1 << 63,
                piece_count,
            },
        );
        // The second leaf holds the last wide link and the final file.
        let expected = [
            FolderPart::Leaf(rows[..30].to_vec()),
            FolderPart::Leaf(rows[30..].to_vec()),
        ];
        let mut delivered = Vec::new();
        assert_eq!(
            build_folder(profile, rows.into_iter().map(Ok), |_, bytes| {
                assert!(
                    delivered.len() < expected.len(),
                    "sink called after both leaves"
                );
                delivered.push(FolderPart::decode(bytes, profile, RecordOperation::Read).unwrap());
                Ok::<_, ListEncodeError>(())
            }),
            Err(ListBuildError::Value(ListEncodeError::FolderTotalsOverflow))
        );
        assert_eq!(delivered, expected);
    }
}

#[test]
fn folder_build_refuses_parent_byte_overflow() {
    assert_folder_parent_overflow(1 << 62);
}

#[test]
fn folder_build_refuses_parent_piece_overflow() {
    // Valid totals require at least one byte per piece, so bytes overflow too.
    assert_folder_parent_overflow(1 << 63);
}

/// Refuses a read-required extension before its width can trigger delivery.
#[test]
fn folder_build_refuses_invalid_entry_before_cut() {
    for (profile, _, divisor) in PROFILES {
        let make = |i| entry(name(i, 255, |n| !raw(0, n, divisor)), 4096);
        let bad = FolderEntry {
            kind: FolderEntryKind::Unknown {
                tag: 0x80,
                grammar: 2,
                flags: 1,
                payload: vec![0; 4096],
            },
            ..entry(name(29, 255, |_| true), 0)
        };
        let entries = (0..29)
            .map(make)
            .chain([bad])
            .map(Ok)
            .chain(std::iter::from_fn(|| {
                panic!("input polled after invalid entry")
            }));
        assert_eq!(
            build_folder(profile, entries, |_, _| -> Result<(), ListEncodeError> {
                panic!("sink called for a cut after invalid entry")
            }),
            Err(ListBuildError::Value(
                ListEncodeError::UnknownFolderTotals { tag: 0x80 }
            ))
        );
    }
}

/// Measures a generated maximum-width stretch without retaining input or output.
#[test]
#[ignore = "standalone peak RSS measurement"]
fn folder_build_memory() {
    let count: usize = std::env::var("GRANARY_FOLDER_MEMORY_ROWS")
        .unwrap()
        .parse()
        .unwrap();
    let profile_index: usize = std::env::var("GRANARY_FOLDER_MEMORY_PROFILE")
        .unwrap()
        .parse()
        .unwrap();
    let (profile, _, divisor) = PROFILES[profile_index];
    let mut calls = 0;
    let mut bytes = 0;
    let mut heights = [0; 16];
    let input = (0..count).map(|i| {
        let name = name(i, 255, |n| !raw(0, n, divisor));
        Ok(FolderEntry {
            kind: FolderEntryKind::Unknown {
                tag: 0xff,
                grammar: 2,
                flags: 0,
                payload: vec![0; 4096],
            },
            ..entry(name, 0)
        })
    });
    let FolderContent::List(root) = build_folder(profile, input, |_, part| {
        calls += 1;
        bytes += part.len();
        heights[usize::from(part[19])] += 1;
        Ok::<_, ListEncodeError>(())
    })
    .unwrap() else {
        panic!("expected a nonempty folder");
    };
    assert_eq!(root.totals.name_count, count as u64);
    assert_eq!(calls, heights.iter().sum::<usize>());
    // Distinct ordered separators at each height make every delivered frame distinct.
    println!("{count} rows, {calls} calls, parts by height {heights:?}, {bytes} bytes");
    println!(
        "entry {}, child {}, leaf level {}, upper level {}",
        size_of::<FolderEntry>(),
        size_of::<FolderChild>(),
        size_of::<super::Level<FolderEntry>>(),
        size_of::<super::Level<FolderChild>>(),
    );
}
