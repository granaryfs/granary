// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use super::*;
use crate::lists::file::FileTotals;
use crate::lists::file::hash_piece;

const LEAF: &[u8] = include_bytes!("../../../fuzz/corpus/list_parts_decode/leaf-repeat");
const UPPER: &[u8] = include_bytes!("../../../fuzz/corpus/list_parts_decode/upper-built");
pub(in crate::lists) type Trace = Vec<(GrainId, Vec<u8>)>;

/// A failed reservation leaves the rows and their byte count intact.
#[test]
fn level_push_preserves_bytes_on_reserve_failure() {
    let mut level = Level::new();
    // Zero-sized rows reach the capacity-overflow path without allocating.
    level.rows = vec![(); usize::MAX];
    level.bytes = 5;
    assert_eq!(
        level.push((), 1, false, &FILE_LIMITS),
        Err(ListEncodeError::AllocationFailed)
    );
    assert_eq!(level.rows.len(), usize::MAX);
    assert_eq!(level.bytes, 5);
}

/// Forms a single one-byte occurrence using the plain-piece identity.
pub(in crate::lists) fn row(byte: u8) -> FileRow {
    FileRow {
        id: hash_piece(&[byte]).unwrap(),
        length: 1,
        repeat_count: 1,
    }
}

/// Varies a row's repeat count until its raw-end decision matches.
#[track_caller]
pub(in crate::lists) fn with_raw(mut candidate: FileRow, raw: bool) -> FileRow {
    candidate.repeat_count = (1..10_000)
        .find(|&repeat_count| {
            let probe = FileRow {
                repeat_count,
                ..candidate
            };
            file_raw_end(0, |hasher| probe.write(&mut |bytes| hasher.update(bytes))) == raw
        })
        .unwrap();
    candidate
}

/// Gives the complete sink trace, in delivery order.
pub(in crate::lists) fn build(rows: impl IntoIterator<Item = FileRow>) -> (FileContent, Trace) {
    let mut trace = Vec::new();
    let content = build_file(rows.into_iter().map(Ok), |id, bytes| {
        trace.push((id, bytes.to_vec()));
        Ok::<_, ListEncodeError>(())
    })
    .unwrap();
    (content, trace)
}

/// Checks inline forms and the exact trace of the leaf and upper-root forms.
#[test]
fn file_build_uses_canonical_root() {
    let z = row(b'z');
    assert_eq!(build([]), (FileContent::Empty, vec![]));
    assert_eq!(
        build([FileRow { length: 3, ..z }]),
        (
            FileContent::Piece {
                id: z.id,
                length: 3
            },
            vec![]
        )
    );
    let expected_root = FileRoot {
        id: GrainId::of(LEAF),
        height: 0,
        totals: FileTotals {
            byte_count: 2,
            piece_count: 2,
        },
    };
    assert_eq!(
        build([z, z]),
        (
            FileContent::List(expected_root),
            vec![(expected_root.id, LEAF.to_vec())]
        )
    );
    assert_eq!(
        build([z, z]),
        build([FileRow {
            repeat_count: 2,
            ..z
        }])
    );

    let rows: Vec<_> = [z, row(b'a')].into_iter().cycle().take(4097).collect();
    let mut expected_trace = Vec::new();
    let mut children = Vec::new();
    // The alternating rows cut at the 2048-row cap twice, leaving one row.
    for leaf in rows.chunks(2048) {
        let bytes = FilePart::Leaf(leaf.to_vec()).encode().unwrap();
        let id = GrainId::of(&bytes);
        expected_trace.push((id, bytes));
        children.push(FileChild {
            id,
            totals: FileTotals {
                byte_count: leaf.len() as u64,
                piece_count: leaf.len() as u64,
            },
        });
    }
    let upper = FilePart::Upper {
        height: 1,
        rows: children,
    };
    let bytes = upper.encode().unwrap();
    assert_eq!(FilePart::decode(&bytes).unwrap(), upper);
    assert_eq!(bytes, UPPER, "the stored example is not this root");
    let root = FileRoot {
        id: GrainId::of(&bytes),
        height: 1,
        totals: FileTotals {
            byte_count: 4097,
            piece_count: 4097,
        },
    };
    expected_trace.push((root.id, bytes));
    assert_eq!(build(rows), (FileContent::List(root), expected_trace));
}

/// Checks refusal of invalid runs and overflowing run or leaf totals.
#[test]
fn file_build_refuses_invalid_runs_and_overflow() {
    let z = row(b'z');
    let a = row(b'a');
    let cases = [
        (
            vec![FileRow { length: 0, ..z }],
            ListEncodeError::PieceLength,
        ),
        (
            vec![FileRow {
                length: 2_097_153,
                ..z
            }],
            ListEncodeError::PieceLength,
        ),
        (
            vec![
                z,
                FileRow {
                    repeat_count: 0,
                    ..z
                },
            ],
            ListEncodeError::ZeroRepeats,
        ),
        (
            vec![z, FileRow { length: 2, ..z }],
            ListEncodeError::ConflictingLengths,
        ),
        (
            vec![FileRow {
                repeat_count: u64::MAX,
                length: 2,
                ..z
            }],
            ListEncodeError::TotalsOverflow,
        ),
        (
            vec![
                FileRow {
                    repeat_count: u64::MAX,
                    ..z
                },
                z,
            ],
            ListEncodeError::TotalsOverflow,
        ),
        (
            vec![
                FileRow {
                    repeat_count: u64::MAX,
                    ..z
                },
                a,
            ],
            ListEncodeError::TotalsOverflow,
        ),
    ];
    for (rows, error) in cases {
        let result = build_file(
            rows.into_iter().map(Ok),
            |_, _| Ok::<_, ListEncodeError>(()),
        );
        assert_eq!(result, Err(ListBuildError::Value(error)));
    }
}

/// A merged run's byte count must be checked before asking for another row.
#[test]
fn file_build_refuses_merged_run_overflow_before_reading_next_row() {
    let run = FileRow {
        length: 2,
        ..row(b'z')
    };
    let rows = [
        FileRow {
            repeat_count: u64::MAX / 2,
            ..run
        },
        run,
    ]
    .into_iter()
    .map(Ok)
    .chain(std::iter::once_with(|| {
        panic!("read after merged run overflow")
    }));
    assert_eq!(
        build_file(rows, |_, _| Ok::<_, ListEncodeError>(())),
        Err(ListBuildError::Value(ListEncodeError::TotalsOverflow))
    );
}

/// Two encodable leaves overflow only when their parent sums their totals.
#[test]
fn file_build_refuses_overflow_between_leaves() {
    let z = row(b'z');
    let first: Vec<_> = [z, row(b'a')].into_iter().cycle().take(2048).collect();
    let last = FileRow {
        repeat_count: u64::MAX,
        ..z
    };
    let rows = first.iter().copied().chain([last]);
    let mut delivered = Vec::new();
    assert_eq!(
        build_file(rows.map(Ok), |_, bytes| {
            delivered.push(FilePart::decode(bytes).unwrap());
            Ok::<_, ListEncodeError>(())
        }),
        Err(ListBuildError::Value(ListEncodeError::TotalsOverflow))
    );
    assert_eq!(
        delivered,
        [FilePart::Leaf(first), FilePart::Leaf(vec![last])]
    );
}

/// An invalid incoming run must be refused before the pending run can cause a cut.
#[test]
fn file_build_refuses_incoming_run_before_delivery() {
    let a = row(b'a');
    let z = row(b'z');
    for (incoming, error) in [
        (a, ListEncodeError::TotalsOverflow),
        (z, ListEncodeError::ConflictingLengths),
    ] {
        let rows = [z, a].into_iter().cycle().take(2049).chain([FileRow {
            length: 2,
            repeat_count: u64::MAX,
            ..incoming
        }]);
        let mut writes = 0;
        assert_eq!(
            build_file(rows.map(Ok), |_, _| {
                writes += 1;
                Err(ListEncodeError::AllocationFailed)
            }),
            Err(ListBuildError::Value(error))
        );
        assert_eq!(writes, 0);
    }
}

/// Checks that neither failure retries its callback or resumes reading input.
#[test]
fn file_build_stops_after_callback_failure() {
    let mut rows = [Ok(row(b'z')), Err(ListEncodeError::PieceLength)]
        .into_iter()
        .chain(std::iter::from_fn(|| panic!("read after input failure")));
    assert_eq!(
        build_file(rows.by_ref(), |_, _| panic!(
            "sink called after input failure"
        )),
        Err(ListBuildError::Input(ListEncodeError::PieceLength))
    );
    let read = Cell::new(0);
    let rows = [row(b'a'), row(b'z')].into_iter().cycle().map(|row| {
        read.set(read.get() + 1);
        assert!(read.get() <= 2050, "read ahead of first part");
        Ok(row)
    });
    let writes = Cell::new(0);
    assert_eq!(
        build_file(rows, |_, _| {
            writes.set(writes.get() + 1);
            Err(ListEncodeError::AllocationFailed)
        }),
        Err(ListBuildError::Sink(ListEncodeError::AllocationFailed))
    );
    assert_eq!(writes.get(), 1);
}

/// Scans every raw decision and looks back over the complete row sequence.
pub(in crate::lists) fn cut_oracle(raw: &[bool]) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut start = 0;
    for (i, &end) in raw.iter().enumerate() {
        if i - start == 2048 {
            sizes.push(i - start);
            start = i;
        }
        if end && i >= 64 && !raw[i - 64..i].contains(&true) {
            sizes.push(i + 1 - start);
            start = i + 1;
        }
    }
    if start < raw.len() {
        sizes.push(raw.len() - start);
    }
    sizes
}

/// Hashes a cut key independently of the streaming cutter and row encoder.
fn oracle_raw(height: u8, key: &[u8]) -> bool {
    let hash = blake3::hash(&[b"granary-file-list-cut\0".as_slice(), &[height], key].concat());
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap()) % 958 == 0
}

/// Forms the 49-byte leaf key without using the codec.
fn oracle_leaf_key(row: FileRow) -> Vec<u8> {
    [
        row.id.to_bytes().as_slice(),
        &row.length.to_be_bytes(),
        &row.repeat_count.to_be_bytes(),
    ]
    .concat()
}

/// Compares leaf and height-dependent upper cuts to a whole-level scanner.
#[test]
fn file_cuts_match_previous_rows_oracle() {
    let cells: Vec<_> = (0..10_000u64)
        .map(|i| FileRow {
            id: hash_piece(&i.to_be_bytes()).unwrap(),
            length: 8,
            repeat_count: 1 + i % 5,
        })
        .collect();
    let expected = cut_oracle(
        &cells
            .iter()
            .map(|&row| oracle_raw(0, &oracle_leaf_key(row)))
            .collect::<Vec<_>>(),
    );
    let (_, trace) = build(cells.iter().copied());
    let actual: Vec<_> = trace
        .iter()
        .filter_map(|(_, bytes)| match FilePart::decode(bytes).unwrap() {
            FilePart::Leaf(rows) => Some(rows.len()),
            FilePart::Upper { .. } => None,
        })
        .collect();
    assert_eq!(actual, expected);

    let rows: Vec<_> = cells
        .iter()
        .map(|row| FileChild {
            id: row.id,
            totals: FileTotals {
                byte_count: 8,
                piece_count: 1,
            },
        })
        .collect();
    for (height, rows) in [(1, rows.as_slice()), (2, &rows[..72]), (3, rows.as_slice())] {
        let expected = cut_oracle(
            &rows
                .iter()
                .map(|row| oracle_raw(height, &row.id.to_bytes()))
                .collect::<Vec<_>>(),
        );
        if height == 2 {
            assert_eq!(expected, [71, 1]);
        }
        let mut actual = Vec::new();
        let received = Cell::new(0);
        let mut emitted = 0;
        let mut builder = FileBuilder::new(|_: GrainId, bytes: &[u8]| {
            if let FilePart::Upper {
                height: part_height,
                rows,
            } = FilePart::decode(bytes).unwrap()
                && part_height == height
            {
                emitted += rows.len();
                assert!(
                    received.get() - emitted <= 1,
                    "buffered past one upper part"
                );
                actual.push(rows.len());
            }
            Ok::<_, ListEncodeError>(())
        });
        let index = usize::from(height - 1);
        builder.upper.resize_with(index, Level::new);
        for &row in rows {
            received.set(received.get() + 1);
            builder.push_child(height, row).unwrap();
        }
        if height == 1 {
            builder.finish().unwrap();
        } else {
            // Direct insertion leaves lower levels empty. Count this height's
            // pending part alongside the parts the builder has emitted.
            let pending = builder.upper[index].rows.len();
            actual.push(pending);
        }
        assert_eq!(actual, expected, "upper part sizes at height {height}");
    }
}

/// Confirms a suppressed raw end at a forced border and a run spanning it.
#[test]
fn file_cut_keeps_history_and_runs_at_forced_border() {
    let mut candidates = (0..10_000u64).map(|i| FileRow {
        id: hash_piece(&i.to_be_bytes()).unwrap(),
        length: 8,
        repeat_count: 1,
    });
    let raw = candidates
        .find(|&row| oracle_raw(0, &oracle_leaf_key(row)))
        .unwrap();
    let mut quiet = candidates.filter(|&row| !oracle_raw(0, &oracle_leaf_key(row)));
    let a = quiet.next().unwrap();
    let b = quiet.next().unwrap();
    let repeat = quiet
        .find(|row| {
            !oracle_raw(
                0,
                &oracle_leaf_key(FileRow {
                    repeat_count: 2,
                    ..*row
                }),
            )
        })
        .unwrap();
    let rows: Vec<_> = [a, b]
        .into_iter()
        .cycle()
        .take(2115)
        .enumerate()
        .map(|(i, row)| if i % 64 == 0 { raw } else { row })
        .collect();
    // Raw ends 64 apart remain suppressed through the forced boundary at 2048.
    let (_, trace) = build(rows);
    let sizes: Vec<_> = trace
        .iter()
        .filter_map(|(_, bytes)| match FilePart::decode(bytes).unwrap() {
            FilePart::Leaf(rows) => Some(rows.len()),
            FilePart::Upper { .. } => None,
        })
        .collect();
    assert_eq!(sizes, [2048, 67]);

    let mut rows: Vec<_> = [a, b].into_iter().cycle().take(2051).collect();
    rows[2049] = raw;
    let (_, trace) = build(rows);
    assert_eq!(
        FilePart::decode(&trace[1].1).unwrap(),
        FilePart::Leaf(vec![a, raw])
    );

    let mut rows: Vec<_> = [a, b].into_iter().cycle().take(2047).collect();
    rows.extend([repeat, repeat, a]);
    let (_, trace) = build(rows);
    assert_eq!(
        FilePart::decode(&trace[0].1).unwrap(),
        FilePart::Leaf(
            [a, b]
                .into_iter()
                .cycle()
                .take(2047)
                .chain([FileRow {
                    repeat_count: 2,
                    ..repeat
                }])
                .collect()
        ),
    );
    assert_eq!(
        FilePart::decode(&trace[1].1).unwrap(),
        FilePart::Leaf(vec![a])
    );
}

/// A required unary EOF remainder is retained when another part shares its height.
#[test]
fn file_build_preserves_unary_remainder_below_root() {
    let child = |i: u64| FileChild {
        id: hash_piece(&i.to_be_bytes()).unwrap(),
        totals: FileTotals {
            byte_count: 1,
            piece_count: 1,
        },
    };
    let quiet = (0..10_000u64)
        .map(child)
        .find(|row| !oracle_raw(1, &row.id.to_bytes()))
        .unwrap();
    let raw = (0..10_000u64)
        .map(child)
        .find(|row| oracle_raw(1, &row.id.to_bytes()))
        .unwrap();
    let mut trace = Vec::new();
    let mut builder = FileBuilder::new(|id, bytes: &[u8]| {
        trace.push((id, FilePart::decode(bytes).unwrap()));
        Ok::<_, ListEncodeError>(())
    });
    for row in std::iter::repeat_n(quiet, 64).chain([raw, quiet]) {
        builder.push_child(1, row).unwrap();
    }
    let FileContent::List(root) = builder.finish().unwrap() else {
        panic!("expected list");
    };
    assert_eq!(root.height, 2);
    assert_eq!(trace.len(), 3);
    assert_eq!(
        trace[1].1,
        FilePart::Upper {
            height: 1,
            rows: vec![quiet]
        }
    );
    let FilePart::Upper { height: 2, rows } = &trace[2].1 else {
        panic!("expected upper root");
    };
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        [trace[0].0, trace[1].0]
    );
    assert_eq!(root.id, trace[2].0);
}

/// One incoming run flushes three completed levels in children-first order.
#[test]
fn file_build_promotes_cascading_cuts() {
    let a = row(b'a');
    let z = row(b'z');
    let trace = RefCell::new(Vec::new());
    let mut builder = FileBuilder::new(|id, bytes: &[u8]| {
        assert_eq!(id, GrainId::of(bytes));
        trace
            .borrow_mut()
            .push((id, FilePart::decode(bytes).unwrap()));
        Ok::<_, ListEncodeError>(())
    });
    let leaf = builder
        .emit(&FilePart::Leaf(vec![FileRow {
            repeat_count: 2,
            ..z
        }]))
        .unwrap();
    let upper = builder
        .emit(&FilePart::Upper {
            height: 1,
            rows: vec![leaf, leaf],
        })
        .unwrap();
    builder.push_child(1, leaf).unwrap();
    builder.push_child(2, upper).unwrap();
    builder.push(a).unwrap();
    builder.push_run(z).unwrap();

    // Seed the three pending cuts to exercise propagation without a large tree.
    builder.leaf.natural_end = true;
    builder.upper[0].natural_end = true;
    builder.upper[1].natural_end = true;
    builder.push_run(a).unwrap();
    {
        let trace = trace.borrow();
        assert!(matches!(
            &trace[2..],
            [
                (_, FilePart::Leaf(_)),
                (_, FilePart::Upper { height: 1, .. }),
                (_, FilePart::Upper { height: 2, .. })
            ]
        ));
    }

    let FileContent::List(root) = builder.finish().unwrap() else {
        panic!("expected a list");
    };
    let trace = trace.into_inner();
    assert_eq!(root.id, trace.last().unwrap().0);
    assert_eq!(root.height, 3);
    assert_eq!(
        root.totals,
        FileTotals {
            byte_count: 9,
            piece_count: 9
        }
    );

    let mut delivered = BTreeSet::new();
    for (id, part) in &trace {
        if let FilePart::Upper { rows, .. } = part {
            assert!(rows.iter().all(|row| delivered.contains(&row.id)));
        }
        delivered.insert(*id);
    }
    let mut reachable = BTreeSet::from([root.id]);
    for (id, part) in trace.iter().rev() {
        assert!(reachable.contains(id), "unreachable delivered part");
        if let FilePart::Upper { rows, .. } = part {
            reachable.extend(rows.iter().map(|row| row.id));
        }
    }
}

/// A singleton above the height limit names the root, and a second child is refused.
#[test]
fn file_build_refuses_second_child_above_height_limit() {
    let child = FileChild {
        id: row(b'z').id,
        totals: FileTotals {
            byte_count: 1,
            piece_count: 1,
        },
    };
    let mut trace = Vec::new();
    let mut builder = FileBuilder::new(|id, bytes: &[u8]| {
        trace.push((id, FilePart::decode(bytes).unwrap()));
        Ok::<_, ListEncodeError>(())
    });
    // Synthetic child references let each level finish with small totals.
    for height in 1..=MAX_HEIGHT {
        builder.push_child(height, child).unwrap();
    }
    let FileContent::List(root) = builder.finish().unwrap() else {
        panic!("expected a list");
    };
    let (id, part) = trace.last().unwrap();
    assert!(matches!(part, FilePart::Upper { height: 15, .. }));
    assert_eq!(root.id, *id);
    assert_eq!(root.height, 15);
    assert_eq!(
        root.totals,
        FileTotals {
            byte_count: 15,
            piece_count: 15
        }
    );
    assert_eq!(trace.len(), 15);

    let mut heights = Vec::new();
    let mut builder = FileBuilder::new(|_, bytes: &[u8]| {
        let FilePart::Upper { height, .. } = FilePart::decode(bytes).unwrap() else {
            panic!("expected an upper part");
        };
        heights.push(height);
        Ok::<_, ListEncodeError>(())
    });
    builder
        .upper
        .resize_with(usize::from(MAX_HEIGHT), Level::new);
    let first = builder.emit(part).unwrap();
    builder.push_child(16, first).unwrap();
    let second = builder.emit(part).unwrap();
    assert_eq!(
        builder.push_child(16, second),
        Err(ListBuildError::Value(ListEncodeError::Height))
    );
    assert_eq!(heights, [15, 15]);
}

/// Checks root totals and every delivery when runs are split beside cuts.
#[test]
fn file_build_is_independent_of_input_splits() {
    let candidates = (0..10_000u64).map(|i| FileRow {
        id: hash_piece(&i.to_be_bytes()).unwrap(),
        length: 8,
        repeat_count: 4,
    });
    let natural = candidates
        .clone()
        .find(|&row| oracle_raw(0, &oracle_leaf_key(row)))
        .unwrap();
    let mut quiet = candidates.filter(|&row| !oracle_raw(0, &oracle_leaf_key(row)));
    let before = quiet.next().unwrap();
    let after = quiet.next().unwrap();
    let mut rows: Vec<_> = [row(b'a'), row(b'z')]
        .into_iter()
        .cycle()
        .take(2115)
        .collect();
    rows[63..=65].copy_from_slice(&[before, natural, after]);
    rows[2112..=2113].copy_from_slice(&[before, after]);
    let expected = build(rows.iter().copied());
    let FileContent::List(root) = expected.0 else {
        panic!("expected file list");
    };
    // Five four-occurrence, eight-byte runs replace five one-byte rows.
    assert_eq!(
        root.totals,
        FileTotals {
            byte_count: 2_270,
            piece_count: 2_130,
        }
    );
    let leaf_sizes: Vec<_> = expected
        .1
        .iter()
        .filter_map(|(_, bytes)| match FilePart::decode(bytes).unwrap() {
            FilePart::Leaf(rows) => Some(rows.len()),
            FilePart::Upper { .. } => None,
        })
        .collect();
    assert_eq!(leaf_sizes, [65, 2048, 2]);

    for split in 1..4 {
        let mut split_rows = Vec::new();
        for &row in &rows {
            if row.repeat_count == 4 {
                split_rows.extend([
                    FileRow {
                        repeat_count: split,
                        ..row
                    },
                    FileRow {
                        repeat_count: 4 - split,
                        ..row
                    },
                ]);
            } else {
                split_rows.push(row);
            }
        }
        assert!(
            build(split_rows) == expected,
            "different trace at split {split}"
        );
    }
    for count in 2..=128 {
        let z = row(b'z');
        assert_eq!(
            build([FileRow {
                repeat_count: 128,
                ..z
            }]),
            build([
                FileRow {
                    repeat_count: count - 1,
                    ..z
                },
                FileRow {
                    repeat_count: 129 - count,
                    ..z
                }
            ])
        );
    }
}

/// Forces long stretches and checks the builder emits before consuming the stream.
#[test]
fn file_build_streams_one_hundred_thousand_rows() {
    let read = Cell::new(0);
    let mut writes = 0;
    let a = row(b'a');
    let z = row(b'z');
    let input = [a, z].into_iter().cycle().take(100_000).map(|row| {
        read.set(read.get() + 1);
        Ok(row)
    });
    let result = build_file(input, |_, bytes| {
        if let FilePart::Leaf(rows) = FilePart::decode(bytes).unwrap() {
            writes += rows.len();
            assert!(
                read.get() - writes <= 2,
                "buffered past one leaf and a pending run"
            );
        }
        Ok::<_, ListEncodeError>(())
    })
    .unwrap();
    assert_eq!(writes, 100_000);
    let FileContent::List(root) = result else {
        panic!("expected file list");
    };
    assert_eq!(root.totals.byte_count, 100_000);
    assert_eq!(root.totals.piece_count, 100_000);
}
