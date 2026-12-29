// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;

use super::{ListValidationError, ValidatedFileList, validate_file};
use crate::encoding::record::HEADER_LEN;
use crate::hash::GrainId;
use crate::lists::build::tests::{build, row, with_raw};
use crate::lists::cut::{FILE_LOOK_BACK, file_raw_end};
use crate::lists::file::{FileChild, FileContent, FilePart, FileRoot, FileRow, MAX_ROWS};
use crate::lists::read::ListReadError;
use crate::lists::{ListDecodeError, ListEncodeError};

#[test]
fn file_validation_preserves_cut_and_root_diagnostics() {
    for (error, message) in [
        (
            ListValidationError::<io::Error>::RedundantRoot,
            "file list has a redundant unary root",
        ),
        (
            ListValidationError::UnexpectedCut { height: 1 },
            "unexpected file list cut at height 1",
        ),
        (
            ListValidationError::MissingCut { height: 2 },
            "missing file list cut at height 2",
        ),
    ] {
        assert_eq!(error.to_string(), message);
    }
}

type Parts = BTreeMap<GrainId, Vec<u8>>;

/// Encodes and addresses a locally valid fixture part with fresh totals.
#[track_caller]
fn put(parts: &mut Parts, part: &FilePart) -> FileChild {
    let (bytes, totals) = part.encode_with_totals().unwrap();
    let id = GrainId::of(&bytes);
    parts.insert(id, bytes);
    FileChild { id, totals }
}

/// Names an addressed part as the root of a file occurrence.
fn content(height: u8, child: FileChild) -> FileContent {
    FileContent::List(FileRoot {
        height,
        id: child.id,
        totals: child.totals,
    })
}

/// Validates against the one-byte evidence used by the named fixtures.
#[track_caller]
fn validate(
    content: FileContent,
    parts: &Parts,
) -> Result<ValidatedFileList, ListValidationError<io::Error>> {
    validate_file(
        content,
        |id, cap| {
            assert_eq!(cap, crate::lists::file::MAX_PART_BYTES);
            let bytes = parts.get(&id).map(Vec::as_slice);
            assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
            Ok(bytes)
        },
        |_| Ok(1),
    )
}

#[test]
fn builder_and_validator_agree_for_varied_files() {
    // Vary the row stream, including empty, inline, merged runs, and
    // lists with natural or forced cuts and a short final part.
    for (seed, count) in [0, 1, 2, 64, 65, 2048, 2049, 8192, 16000]
        .into_iter()
        .enumerate()
    {
        let input: Vec<_> = crate::testkit::fill(seed as u64, count)
            .into_iter()
            .enumerate()
            .map(|(i, byte)| FileRow {
                repeat_count: 1 + (i % 7) as u64,
                ..row(byte)
            })
            .collect();
        let (file, trace) = build(input.iter().copied());
        let checked = validate(file, &trace.into_iter().collect()).unwrap();
        assert_eq!(
            checked.totals().byte_count,
            input.iter().map(|run| run.repeat_count).sum()
        );
        assert_eq!(checked.totals().piece_count, checked.totals().byte_count);
    }
}

#[test]
fn file_validation_rejects_nonadjacent_length_conflicts() {
    let a = row(b'a');
    let b = row(b'b');
    let mut parts = Parts::new();
    let root = put(
        &mut parts,
        &FilePart::Leaf(vec![a, b, FileRow { length: 2, ..a }]),
    );
    let calls = Cell::new(0);
    let result = validate_file(
        content(0, root),
        |id, _| Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice)),
        |_| {
            calls.set(calls.get() + 1);
            Ok(1)
        },
    );
    assert!(matches!(result, Err(ListValidationError::PieceLengthMismatch { id }) if id == a.id));
    assert_eq!(calls.get(), 3);

    let inline = FileContent::Piece {
        id: a.id,
        length: 2,
    };
    assert!(
        matches!(validate(inline, &parts), Err(ListValidationError::PieceLengthMismatch { id }) if id == a.id)
    );

    let left = put(
        &mut parts,
        &FilePart::Leaf([a, b].into_iter().cycle().take(MAX_ROWS).collect()),
    );
    let right = put(
        &mut parts,
        &FilePart::Leaf(vec![FileRow { length: 2, ..a }]),
    );
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![left, right],
        },
    );
    assert!(
        matches!(validate(content(1, root), &parts), Err(ListValidationError::PieceLengthMismatch { id }) if id == a.id)
    );
}

/// Varies a quiet first run until the leaf ID has the desired upper cut decision.
#[track_caller]
pub(super) fn leaf_for_upper_cut(parts: &mut Parts, rows: &[FileRow], raw: bool) -> FileChild {
    (1..20_000)
        .find_map(|repeat_count| {
            let mut leaf = rows.to_vec();
            leaf[0].repeat_count = repeat_count;
            if file_raw_end(0, |hasher| leaf[0].write(&mut |bytes| hasher.update(bytes))) {
                return None;
            }
            let (bytes, totals) = FilePart::Leaf(leaf).encode_with_totals().unwrap();
            let id = GrainId::of(&bytes);
            (file_raw_end(1, |hasher| hasher.update(&id.to_bytes())) == raw).then(|| {
                parts.insert(id, bytes);
                FileChild { id, totals }
            })
        })
        .unwrap()
}

#[test]
fn file_validation_checks_cross_parent_repeat() {
    let quiet_count = usize::from(FILE_LOOK_BACK);
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let rows: Vec<_> = [a, b]
        .into_iter()
        .cycle()
        .take(quiet_count)
        .chain([raw])
        .collect();
    let mut parts = Parts::new();
    let quiet = leaf_for_upper_cut(&mut parts, &rows, false);
    // This final leaf in the left parent cuts naturally at both heights.
    let natural = leaf_for_upper_cut(&mut parts, &rows, true);
    let parent = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: std::iter::repeat_n(quiet, quiet_count)
                .chain([natural])
                .collect(),
        },
    );
    let good_tail = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![quiet],
        },
    );
    let good_root = put(
        &mut parts,
        &FilePart::Upper {
            height: 2,
            rows: vec![parent, good_tail],
        },
    );
    validate(content(2, good_root), &parts).unwrap();

    // Moving the last child to the right parent cuts the left one too early.
    let short_parent = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![quiet; quiet_count],
        },
    );
    let long_tail = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![natural, quiet],
        },
    );
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 2,
            rows: vec![short_parent, long_tail],
        },
    );
    assert!(matches!(
        validate(content(2, root), &parts),
        Err(ListValidationError::UnexpectedCut { height: 1 })
    ));

    let joined = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: std::iter::repeat_n(quiet, quiet_count)
                .chain([natural, quiet])
                .collect(),
        },
    );
    assert!(matches!(
        validate(content(1, joined), &parts),
        Err(ListValidationError::MissingCut { height: 1 })
    ));

    let duplicate = put(&mut parts, &FilePart::Leaf(vec![raw]));
    let tail = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![duplicate],
        },
    );
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 2,
            rows: vec![parent, tail],
        },
    );
    assert!(matches!(
        validate(content(2, root), &parts),
        Err(ListValidationError::InvalidValue(
            ListEncodeError::UnmergedRows
        ))
    ));
}

/// Checks that a quiet forced leaf lets the first raw end in the next parent cut.
#[test]
fn file_validation_carries_leaf_history_across_parents() {
    let look_back = usize::from(FILE_LOOK_BACK);
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let quiet_rows = [a, b].into_iter().cycle();
    let prefix: Vec<_> = quiet_rows.clone().take(look_back).chain([raw]).collect();
    let full: Vec<_> = quiet_rows.take(MAX_ROWS).collect();
    let mut parts = Parts::new();
    let prefix = leaf_for_upper_cut(&mut parts, &prefix, false);
    let full = leaf_for_upper_cut(&mut parts, &full, true);
    let FilePart::Leaf(prefix_rows) = FilePart::decode(&parts[&prefix.id]).unwrap() else {
        panic!("expected a prefix leaf");
    };
    let FilePart::Leaf(full_rows) = FilePart::decode(&parts[&full.id]).unwrap() else {
        panic!("expected a forced leaf");
    };

    // The full quiet leaf forces a leaf cut and its ID ends the left parent.
    let (rebuilt, trace) = build(
        std::iter::repeat_n(prefix_rows.iter().copied(), look_back)
            .flatten()
            .chain(full_rows)
            .chain([raw, a]),
    );
    let mut parts: Parts = trace.into_iter().collect();
    let FileContent::List(root) = rebuilt else {
        panic!("expected a rebuilt list");
    };
    assert_eq!(root.height, 2);
    let FilePart::Upper { mut rows, .. } = FilePart::decode(&parts[&root.id]).unwrap() else {
        panic!("expected an upper root");
    };
    assert_eq!(rows.len(), 2);
    let FilePart::Upper { rows: left, .. } = FilePart::decode(&parts[&rows[0].id]).unwrap() else {
        panic!("expected a left parent");
    };
    assert_eq!(left.last(), Some(&full));

    let first = put(&mut parts, &FilePart::Leaf(vec![raw]));
    let next = put(&mut parts, &FilePart::Leaf(vec![a]));
    let right = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![first, next],
        },
    );
    assert_eq!(rows[1], right);

    let joined = put(&mut parts, &FilePart::Leaf(vec![raw, a]));
    rows[1] = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![joined],
        },
    );
    let rehashed = put(&mut parts, &FilePart::Upper { height: 2, rows });
    let result = validate(content(2, rehashed), &parts);
    assert!(
        matches!(result, Err(ListValidationError::MissingCut { height: 0 })),
        "joined leaf should be missing its initial cut: {result:?}"
    );
    validate(rebuilt, &parts).unwrap();
}

/// Checks forced borders, repeated leaf visits, and look-back across leaves.
#[test]
fn file_validation_checks_cuts_and_look_back() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let mut parts = Parts::new();
    let quiet: Vec<_> = [a, b].into_iter().cycle().take(MAX_ROWS).collect();

    let full = put(&mut parts, &FilePart::Leaf(quiet.clone()));
    let tail = put(&mut parts, &FilePart::Leaf(vec![a]));
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![full, full, tail],
        },
    );
    let mut full_fetches = 0;
    validate_file(
        content(1, root),
        |id, cap| {
            assert_eq!(cap, crate::lists::file::MAX_PART_BYTES);
            full_fetches += usize::from(id == full.id);
            let bytes = parts.get(&id).map(Vec::as_slice);
            assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
            Ok::<_, io::Error>(bytes)
        },
        |_| Ok(1),
    )
    .unwrap();
    assert_eq!(full_fetches, 2);
    let swapped = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![tail, full],
        },
    );
    assert!(matches!(
        validate(content(1, swapped), &parts),
        Err(ListValidationError::UnexpectedCut { height: 0 })
    ));

    let short = put(&mut parts, &FilePart::Leaf(quiet[..MAX_ROWS - 1].to_vec()));
    let appended = put(&mut parts, &FilePart::Leaf(vec![b, a]));
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![short, appended],
        },
    );
    assert!(matches!(
        validate(content(1, root), &parts),
        Err(ListValidationError::UnexpectedCut { height: 0 })
    ));

    let mut raw_left = quiet.clone();
    raw_left[MAX_ROWS - 2] = raw;
    // Recent raw ends are suppressed, but the last of them still affects
    // the first raw end to the right of the forced border.
    for i in (0..MAX_ROWS - 2).step_by(usize::from(FILE_LOOK_BACK)) {
        raw_left[i] = raw;
    }
    let left = put(&mut parts, &FilePart::Leaf(raw_left.clone()));
    let right = put(&mut parts, &FilePart::Leaf(vec![raw, a]));
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![left, right],
        },
    );
    validate(content(1, root), &parts).unwrap();

    // Replace the last raw end and its predecessors near the cut with
    // quiet rows, so the next raw end must now cut the right part.
    let window_start = MAX_ROWS - usize::from(FILE_LOOK_BACK);
    raw_left[window_start..].copy_from_slice(&quiet[window_start..]);
    let left = put(&mut parts, &FilePart::Leaf(raw_left));
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![left, right],
        },
    );
    assert!(matches!(
        validate(content(1, root), &parts),
        Err(ListValidationError::MissingCut { height: 0 })
    ));
}

/// Checks root shape, child summaries, and hash and decode failures.
#[test]
fn file_validation_checks_edges() {
    let mut parts = Parts::new();
    let singleton = put(&mut parts, &FilePart::Leaf(vec![row(b'a')]));
    assert!(matches!(
        validate(content(0, singleton), &parts),
        Err(ListValidationError::InvalidValue(
            ListEncodeError::ChildTotals
        ))
    ));

    let leaf = put(&mut parts, &FilePart::Leaf(vec![row(b'a'), row(b'b')]));
    let unary = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![leaf],
        },
    );
    assert!(matches!(
        validate(content(1, unary), &parts),
        Err(ListValidationError::RedundantRoot)
    ));
    assert!(matches!(
        validate(content(1, leaf), &parts),
        Err(ListValidationError::Read(
            ListReadError::HeightMismatch { .. }
        ))
    ));
    let wrong_height = put(
        &mut parts,
        &FilePart::Upper {
            height: 2,
            rows: vec![leaf, leaf],
        },
    );
    assert!(
        matches!(validate(content(2, wrong_height), &parts), Err(ListValidationError::Read(ListReadError::HeightMismatch { id })) if id == leaf.id)
    );

    let mut wrong_child = leaf;
    wrong_child.totals.byte_count += 1;
    let parent = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![wrong_child, leaf],
        },
    );
    assert!(matches!(
        validate(content(1, parent), &parts),
        Err(ListValidationError::Read(
            ListReadError::TotalsMismatch { .. }
        ))
    ));

    let mut bad_bytes = parts[&leaf.id].clone();
    // Byte total ends immediately before the piece total in the part header.
    bad_bytes[HEADER_LEN + 8] ^= 1;
    let bad_id = GrainId::of(&bad_bytes);
    parts.insert(bad_id, bad_bytes);
    assert!(matches!(
        validate(content(0, FileChild { id: bad_id, ..leaf }), &parts),
        Err(ListValidationError::Read(ListReadError::Decode(
            ListDecodeError::TotalsMismatch
        )))
    ));

    let mut bad_length = parts[&leaf.id].clone();
    // The last byte in the envelope's body length field.
    bad_length[HEADER_LEN - 1] ^= 1;
    let bad_id = GrainId::of(&bad_length);
    parts.insert(bad_id, bad_length);
    assert!(matches!(
        validate(content(0, FileChild { id: bad_id, ..leaf }), &parts),
        Err(ListValidationError::Read(ListReadError::Decode(
            ListDecodeError::Record(_)
        )))
    ));
    let result = validate_file(
        content(0, leaf),
        |_, _| Ok::<_, io::Error>(Some(parts[&bad_id].as_slice())),
        |_| Ok(1),
    );
    assert!(
        matches!(result, Err(ListValidationError::Read(ListReadError::HashMismatch { expected, actual })) if expected == leaf.id && actual == bad_id),
        "malformed bytes under the wrong ID should fail the hash check: {result:?}"
    );
    let oversized = vec![0; crate::lists::file::MAX_PART_BYTES + 1];
    let result = validate_file(
        content(0, leaf),
        |_, _| Ok::<_, io::Error>(Some(oversized.as_slice())),
        |_| Ok(1),
    );
    assert!(matches!(
        result,
        Err(ListValidationError::Read(ListReadError::Decode(
            ListDecodeError::Record(crate::encoding::record::RecordDecodeError::TooLarge)
        )))
    ));
}

#[test]
fn file_validation_reports_source_errors_and_wrong_bytes() {
    let mut parts = Parts::new();
    let leaf = put(&mut parts, &FilePart::Leaf(vec![row(b'a'), row(b'b')]));
    let other = put(&mut parts, &FilePart::Leaf(vec![row(b'c'), row(b'd')]));
    let result = validate_file(
        content(0, leaf),
        |_, _| Ok::<_, io::Error>(Some(parts[&other.id].as_slice())),
        |_| Ok(1),
    );
    assert!(matches!(
        result,
        Err(ListValidationError::Read(
            ListReadError::HashMismatch { .. }
        ))
    ));
    let result = validate_file::<io::Error, &[u8]>(
        content(0, leaf),
        |_, _| Err(io::Error::from(io::ErrorKind::Interrupted)),
        |_| Ok(1),
    );
    assert!(
        matches!(result, Err(ListValidationError::Read(ListReadError::Fetch { error, .. })) if error.kind() == io::ErrorKind::Interrupted)
    );
    assert!(
        matches!(validate(content(0, leaf), &Parts::new()), Err(ListValidationError::Read(ListReadError::MissingPart { id })) if id == leaf.id)
    );

    let result = validate_file(
        content(0, leaf),
        |_, _| Ok(Some(parts[&leaf.id].as_slice())),
        |_| Err(io::Error::from(io::ErrorKind::NotFound)),
    );
    assert!(
        matches!(result, Err(ListValidationError::PieceLength { error, .. }) if error.kind() == io::ErrorKind::NotFound)
    );
}

/// Checks piece-count mismatches independently of byte counts at both heights.
#[test]
fn file_validation_rejects_wrong_piece_count() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let results = [
        (0, build([row(b'a'), row(b'b'), row(b'c')])),
        (1, build([a, b].into_iter().cycle().take(MAX_ROWS + 1))),
    ]
    .map(|(height, (file, trace))| {
        let FileContent::List(mut root) = file else {
            panic!("expected list");
        };
        assert_eq!(root.height, height);
        let parts = trace.into_iter().collect();
        validate(file, &parts).unwrap();
        root.totals.piece_count -= 1;
        let result = validate(FileContent::List(root), &parts);
        let mismatch = matches!(
            result,
            Err(ListValidationError::Read(ListReadError::TotalsMismatch { id })) if id == root.id
        );
        (mismatch, result)
    });
    assert!(
        results.iter().all(|(mismatch, _)| *mismatch),
        "wrong piece counts should fail for the leaf and upper roots: {results:?}"
    );
}
