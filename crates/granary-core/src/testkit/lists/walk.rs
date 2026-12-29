// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::convert::Infallible;

use crate::hash::GrainId;
use crate::lists::build::build_file;
use crate::lists::file::{
    FileChild, FileContent, FilePart, FileRoot, FileRow, FileTotals, hash_piece,
};
use crate::lists::read::{ListReadError, PieceAt, piece_at};
use crate::lists::validate::{ListValidationError, validate_file};

/// Compares bounded file-list walks with a flat oracle and a rehashed bad edge.
///
/// # Panics
/// Panics if the builder output cannot validate, a point read disagrees with
/// the oracle, or validation fails to identify the mismatched child totals.
pub fn list_walk_probe(data: &[u8]) {
    let Some((&flags, data)) = data.split_first() else {
        return;
    };
    let rows: Vec<_> = data
        .iter()
        .take(64)
        .map(|&byte| {
            let length = 1 + usize::from((byte >> 2) % 4);
            let plain = [byte; 4];
            let piece = plain
                .get(..length)
                .unwrap_or_else(|| panic!("bounded piece length"));
            FileRow {
                id: hash_piece(piece).unwrap_or_else(|error| panic!("bounded piece: {error}")),
                length: length as u64,
                repeat_count: 1 + u64::from(byte % 4),
            }
        })
        .collect();
    let mut parts = BTreeMap::<GrainId, Vec<u8>>::new();
    let content = build_file(rows.iter().copied().map(Ok), |id, bytes| {
        parts.insert(id, bytes.to_vec());
        Ok::<_, Infallible>(())
    })
    .unwrap_or_else(|error| panic!("bounded input must build: {error}"));

    let mut points = Vec::new();
    let mut lengths = BTreeMap::new();
    let sampled_offset = flags >> 1;
    let sampled_run = usize::from(sampled_offset).checked_rem(rows.len());
    let mut run_start = None;
    for (index, row) in rows.iter().enumerate() {
        // Sampling a run also reaches boundaries beyond the raw flag offset.
        if Some(index) == sampled_run {
            run_start = Some(points.len() as u64);
        }
        lengths.insert(row.id, row.length);
        for _ in 0..row.repeat_count {
            points.extend((0..row.length).map(|offset_in_piece| PieceAt {
                id: row.id,
                length: row.length,
                offset_in_piece,
            }));
        }
    }
    let length = points.len() as u64;
    let piece_length = |id| {
        Ok(lengths
            .get(&id)
            .copied()
            .unwrap_or_else(|| panic!("unrecognized piece: {id}")))
    };
    let fetch = |id, cap| {
        let bytes = parts.get(&id).map(Vec::as_slice);
        assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
        Ok::<_, Infallible>(bytes)
    };
    let checked = validate_file(content, fetch, piece_length)
        .unwrap_or_else(|error| panic!("builder output must validate: {error}"));
    assert_eq!(
        checked.totals(),
        FileTotals {
            byte_count: length,
            piece_count: rows.iter().map(|row| row.repeat_count).sum(),
        }
    );
    for offset in [
        0,
        u64::from(sampled_offset),
        length.saturating_sub(1),
        length,
        u64::MAX,
    ]
    .into_iter()
    .chain(run_start)
    {
        let expected = usize::try_from(offset)
            .ok()
            .and_then(|index| points.get(index))
            .copied();
        let actual = piece_at(&checked, offset, fetch)
            .unwrap_or_else(|error| panic!("validated file must be readable: {error}"));
        assert_eq!(actual, expected);
    }

    if flags & 1 == 1
        && let FileContent::List(root) = content
    {
        check_rehashed_edge(root, fetch, piece_length);
    }
}

/// Asserts that a bad child total fails even when the parent has a fresh ID.
fn check_rehashed_edge<'a>(
    root: FileRoot,
    fetch: impl Fn(GrainId, usize) -> Result<Option<&'a [u8]>, Infallible>,
    piece_length: impl FnMut(GrainId) -> Result<u64, Infallible>,
) {
    // All prepared content fits one leaf and at most 1,024 logical bytes.
    let mut wrong = FileChild {
        id: root.id,
        totals: root.totals,
    };
    wrong.totals.byte_count = root.totals.byte_count.saturating_add(1);
    let upper = FilePart::Upper {
        height: 1,
        rows: vec![
            wrong,
            FileChild {
                id: root.id,
                totals: root.totals,
            },
        ],
    };
    let bytes = upper
        .encode()
        .unwrap_or_else(|error| panic!("locally valid parent: {error}"));
    let id = GrainId::of(&bytes);
    let forged = FileContent::List(FileRoot {
        id,
        height: 1,
        totals: FileTotals {
            byte_count: root.totals.byte_count.saturating_mul(2).saturating_add(1),
            piece_count: root.totals.piece_count.saturating_mul(2),
        },
    });
    let result = validate_file(
        forged,
        |requested, cap| {
            if requested == id {
                Ok(Some(bytes.as_slice()))
            } else {
                fetch(requested, cap)
            }
        },
        piece_length,
    );
    assert!(
        matches!(result, Err(ListValidationError::Read(ListReadError::TotalsMismatch { id })) if id == root.id)
    );
}
