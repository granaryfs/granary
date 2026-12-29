// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;

use super::{ListReadError, PieceAt, piece_at};
use crate::lists::build::tests::{build, row, with_raw};
use crate::lists::file::{FileContent, FilePart, FileRow, MAX_ROWS, hash_piece};
use crate::lists::validate::validate_file;

/// Checks large repeated runs, piece boundaries, and reads at or beyond EOF.
#[test]
fn piece_at_does_not_expand_repeats() {
    let middle = FileRow {
        id: hash_piece(b"abc").unwrap(),
        length: 3,
        repeat_count: 1 << 60,
    };
    let start = row(b'x');
    let end = row(b'y');
    let (file, trace) = build([start, middle, end]);
    let FileContent::List(root) = file else {
        panic!("expected list")
    };
    let (id, bytes) = &trace[0];
    let checked = validate_file(
        file,
        |_, _| Ok::<_, io::Error>(Some(bytes.as_slice())),
        |id| Ok(if id == middle.id { 3 } else { 1 }),
    )
    .unwrap();

    let after = 1 + middle.repeat_count * 3;
    for (offset, expected) in [
        (0, Some((start, 0))),
        (1, Some((middle, 0))),
        (3, Some((middle, 2))),
        (4, Some((middle, 0))),
        (after - 1, Some((middle, 2))),
        (after, Some((end, 0))),
        (after + 1, None),
        (u64::MAX, None),
    ] {
        let calls = Cell::new(0);
        let got = piece_at(&checked, offset, |requested, _| {
            calls.set(calls.get() + 1);
            assert_eq!(requested, *id);
            Ok::<_, io::Error>(Some(bytes.as_slice()))
        })
        .unwrap();
        assert_eq!(
            got,
            expected.map(|(row, offset_in_piece)| PieceAt {
                id: row.id,
                length: row.length,
                offset_in_piece
            })
        );
        assert_eq!(calls.get(), usize::from(offset < root.totals.byte_count));
    }
}

/// Checks exact reads across distinct children, byte verification, and inline reads.
#[test]
fn piece_at_reads_only_the_selected_path_and_rechecks_bytes() {
    let [first, middle, last] = [b"zz".as_slice(), b"aaa", b"last"].map(|piece| {
        with_raw(
            FileRow {
                id: hash_piece(piece).unwrap(),
                length: piece.len() as u64,
                repeat_count: 1,
            },
            false,
        )
    });
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    // Two full quiet leaves force the cuts before the middle and last children.
    let (file, trace) = build(
        [first, a]
            .into_iter()
            .cycle()
            .take(MAX_ROWS)
            .chain([middle, b].into_iter().cycle().take(MAX_ROWS))
            .chain([last]),
    );
    let FileContent::List(root) = file else {
        panic!("expected list");
    };
    assert_eq!(root.height, 1);
    let parts: BTreeMap<_, _> = trace.into_iter().collect();
    let FilePart::Upper { rows, .. } = FilePart::decode(&parts[&root.id]).unwrap() else {
        panic!("expected upper part");
    };
    let [left, center, right] = rows.as_slice() else {
        panic!("expected three children");
    };
    assert!(left.id != center.id && left.id != right.id && center.id != right.id);

    let fetch = |id, cap| {
        let bytes = parts.get(&id).map(Vec::as_slice);
        assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
        Ok::<_, io::Error>(bytes)
    };
    let length = |id| {
        let row = [first, a, middle, b, last]
            .into_iter()
            .find(|row| row.id == id)
            .unwrap();
        Ok::<_, io::Error>(row.length)
    };
    let checked = validate_file(file, fetch, length).unwrap();
    let center_start = left.totals.byte_count;
    let right_start = center_start + center.totals.byte_count;
    for (start, child, piece, inside) in [
        (0, left, first, 1),
        (center_start, center, middle, 2),
        (right_start, right, last, 3),
    ] {
        // Offset 0 is the first byte of the child, so a lookup of a neighbour fails here.
        for offset_in_piece in [0, inside] {
            let offset = start + offset_in_piece;
            let mut fetched = Vec::new();
            let result = piece_at(&checked, offset, |id, cap| {
                fetched.push(id);
                fetch(id, cap)
            });
            assert_eq!(fetched, [root.id, child.id], "child at byte {offset}");
            assert_eq!(
                result.unwrap(),
                Some(PieceAt {
                    id: piece.id,
                    length: piece.length,
                    offset_in_piece,
                })
            );
        }
    }

    let result = piece_at(&checked, 0, |_, _| {
        Ok::<_, io::Error>(Some(parts[&right.id].as_slice()))
    });
    assert!(
        matches!(result, Err(ListReadError::HashMismatch { expected, actual })
            if expected == root.id && actual == right.id)
    );

    let inline = validate_file(
        FileContent::Piece {
            id: first.id,
            length: first.length,
        },
        fetch,
        length,
    )
    .unwrap();
    let empty = validate_file(FileContent::Empty, fetch, length).unwrap();
    let no_fetch = |_, _| -> Result<Option<&[u8]>, io::Error> { panic!("unexpected fetch") };
    assert_eq!(
        piece_at(&inline, 1, no_fetch).unwrap(),
        Some(PieceAt {
            id: first.id,
            length: first.length,
            offset_in_piece: 1,
        })
    );
    assert_eq!(piece_at(&inline, first.length, no_fetch).unwrap(), None);
    assert_eq!(piece_at(&empty, 0, no_fetch).unwrap(), None);
}
