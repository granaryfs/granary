// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;

use super::{
    FileCuts, ListValidationError, ValidatedFileList, validate_file, validate_file_change,
};
use crate::encoding::record::HEADER_LEN;
use crate::hash::GrainId;
use crate::lists::build::tests::{build, cut_oracle, row, with_raw};
use crate::lists::cut::{FILE_LOOK_BACK, file_raw_end};
use crate::lists::fetch::fetch_file_part;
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

/// Decoding uses the same borrowed view as the identity check.
#[test]
fn file_part_decodes_the_verified_byte_view() {
    struct PartBytes<'a> {
        bytes: &'a [u8],
        views: &'a Cell<usize>,
    }

    impl AsRef<[u8]> for PartBytes<'_> {
        /// Counts byte views without changing the buffer.
        fn as_ref(&self) -> &[u8] {
            self.views.set(self.views.get().saturating_add(1));
            self.bytes
        }
    }

    let part = FilePart::Leaf(vec![row(b'a'), row(b'b')]);
    let mut parts = Parts::new();
    let FileContent::List(root) = content(0, put(&mut parts, &part)) else {
        unreachable!("fixture has a list root");
    };
    let views = Cell::new(0);
    let decoded = fetch_file_part(root, &mut |id, _| {
        Ok::<_, io::Error>(parts.get(&id).map(|bytes| PartBytes {
            bytes,
            views: &views,
        }))
    })
    .unwrap();
    assert_eq!(decoded, part);
    assert_eq!(
        views.get(),
        1,
        "verification and decoding must share a byte view"
    );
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

/// Checks cuts across upper parents and refuses to promote a verified unary child.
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
    let put_upper = |parts: &mut Parts, height, rows| put(parts, &FilePart::Upper { height, rows });
    let good_tail = put_upper(&mut parts, 1, vec![quiet]);
    let good_root = put_upper(&mut parts, 2, vec![parent, good_tail]);
    let base = validate(content(2, good_root), &parts).unwrap();
    let promoted = validate_file_change(
        &base,
        content(1, good_tail),
        |id, _| Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice)),
        |_| Ok(1),
    );
    assert!(
        matches!(promoted, Err(ListValidationError::RedundantRoot)),
        "{promoted:?}"
    );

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

/// Checks forced borders, shared leaf reads, and look-back across leaves.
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
    assert_eq!(full_fetches, 1);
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

/// A height-three file visits each distinct part once and keeps evidence for successive changes.
#[test]
fn file_validation_reads_each_repeated_part_once() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let mut parts = Parts::new();
    let mut upper_child = put(
        &mut parts,
        &FilePart::Leaf([a, b].into_iter().cycle().take(MAX_ROWS).collect()),
    );
    for height in 1..=2 {
        upper_child = put(
            &mut parts,
            &FilePart::Upper {
                height,
                rows: vec![upper_child; MAX_ROWS],
            },
        );
    }
    let put_root = |parts: &mut Parts, row_count| {
        put(
            parts,
            &FilePart::Upper {
                height: 3,
                rows: vec![upper_child; row_count],
            },
        )
    };
    let root = put_root(&mut parts, MAX_ROWS);
    let mut fetched = Vec::new();
    let mut lengths = 0;
    let result = validate_file(
        content(3, root),
        |id, _| {
            fetched.push(id);
            if fetched.len() > 4 {
                return Err(io::Error::other("fetch budget exceeded"));
            }
            Ok(parts.get(&id).map(Vec::as_slice))
        },
        |_| {
            lengths += 1;
            Ok(1)
        },
    );
    fetched.sort_unstable();
    assert_eq!(fetched, parts.keys().copied().collect::<Vec<_>>());
    assert_eq!(lengths, MAX_ROWS);
    let base = result.unwrap();
    assert_eq!(base.totals(), root.totals);

    // Only the replacement roots are visible to the change validator.
    let mut roots = Parts::new();
    let first = put_root(&mut roots, 3);
    let second = put_root(&mut roots, 2);
    let check_change = |proof: &ValidatedFileList, root: FileChild| {
        validate_file_change(
            proof,
            content(3, root),
            |id, cap| {
                assert_eq!(cap, crate::lists::file::MAX_PART_BYTES);
                Ok(roots.get(&id).map(Vec::as_slice))
            },
            |_| Err(io::Error::other("inherited piece length was requested")),
        )
    };
    let first_proof = check_change(&base, first).expect("reuse the full proof's upper child");
    let second_proof =
        check_change(&first_proof, second).expect("reuse the change proof's upper child");

    assert!(base.parts.keys().eq(parts.keys()));
    for (proof, root) in [(&first_proof, first), (&second_proof, second)] {
        let mut expected = [root.id, upper_child.id];
        expected.sort_unstable();
        assert!(proof.parts.keys().copied().eq(expected));
        assert_eq!(proof.totals(), root.totals);
    }
    for proof in [&base, &first_proof, &second_proof] {
        assert!(format!("{proof:?}").contains(&format!("{:?}", proof.parts)));
    }
}

/// Rechecks the remembered leaf's first raw end under the actual predecessor.
#[test]
fn file_validation_rechecks_a_repeated_leafs_cut() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let mut parts = Parts::new();
    let mut rows: Vec<_> = [a, b].into_iter().cycle().take(MAX_ROWS).collect();
    rows[0] = raw;
    let leaf = put(&mut parts, &FilePart::Leaf(rows));
    validate(content(0, leaf), &parts).unwrap();
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![leaf, leaf],
        },
    );
    assert!(matches!(
        validate(content(1, root), &parts),
        Err(ListValidationError::MissingCut { height: 0 })
    ));
}

/// Reused upper parts recheck descendant cuts and leave their actual last leaf row.
#[test]
fn file_validation_rechecks_descendant_cuts_on_an_upper_hit() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let suppressed = with_raw(row(b'y'), true);
    let mut parts = Parts::new();
    let window = usize::from(FILE_LOOK_BACK);
    let quiet: Vec<_> = [a, b].into_iter().cycle().take(MAX_ROWS).collect();
    let full = leaf_for_upper_cut(&mut parts, &quiet, false);
    let end = leaf_for_upper_cut(&mut parts, &quiet, true);
    let reset = put(&mut parts, &FilePart::Leaf(vec![raw]));
    let mut recent = quiet;
    for offset in (window - 1..MAX_ROWS).step_by(window) {
        recent[offset] = suppressed;
    }
    let recent = leaf_for_upper_cut(&mut parts, &recent, true);
    let mut prefix = vec![full; window];
    prefix.push(end);
    let left = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: prefix.clone(),
        },
    );
    // This natural leaf cut resets the history before the forced recent leaf.
    prefix[window - 1] = reset;
    prefix[window] = recent;
    let middle = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: prefix.clone(),
        },
    );
    prefix[0] = reset;
    prefix[window - 1] = full;
    prefix[window] = end;
    let shared = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: prefix,
        },
    );
    // At the second shared occurrence, the saved last row is b. The first
    // descendant's last row is raw and would match the next shared part's first row.
    for children in [[left, shared, left, shared], [left, shared, shared, shared]] {
        let good = put(
            &mut parts,
            &FilePart::Upper {
                height: 2,
                rows: children.to_vec(),
            },
        );
        validate(content(2, good), &parts).unwrap();
    }
    let bad = put(
        &mut parts,
        &FilePart::Upper {
            height: 2,
            rows: vec![left, shared, middle, shared],
        },
    );
    let result = validate(content(2, bad), &parts);
    assert!(
        matches!(
            result,
            Err(ListValidationError::UnexpectedCut { height: 0 })
        ),
        "{result:?}"
    );
}

/// Rechecks a remembered upper part's own cuts after its first occurrence fills the look-back.
#[test]
fn file_validation_rechecks_own_cut_on_an_upper_hit() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let rows: Vec<_> = [a, b]
        .into_iter()
        .cycle()
        .take(usize::from(FILE_LOOK_BACK))
        .chain([raw])
        .collect();
    let mut parts = Parts::new();
    let natural = leaf_for_upper_cut(&mut parts, &rows, true);
    let quiet = leaf_for_upper_cut(&mut parts, &rows, false);
    let upper = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: [natural]
                .into_iter()
                .chain(std::iter::repeat_n(quiet, MAX_ROWS - 1))
                .collect(),
        },
    );
    validate(content(1, upper), &parts).unwrap();
    let root = put(
        &mut parts,
        &FilePart::Upper {
            height: 2,
            rows: vec![upper, upper],
        },
    );
    let file = content(2, root);
    assert!(!validate_without_memory(file, &parts));
    let result = validate(file, &parts);
    assert!(
        matches!(result, Err(ListValidationError::MissingCut { height: 1 })),
        "{result:?}"
    );
}

/// A span can end at its short quiet tail only if its initial raw end can cut.
#[test]
fn file_cuts_append_checks_eof_only_span() {
    let mut cuts = FileCuts::summarize::<io::Error>(0, [true].into_iter()).unwrap();
    let full = FileCuts::summarize::<io::Error>(0, [false; MAX_ROWS].into_iter()).unwrap();
    let tail = FileCuts::summarize::<io::Error>(0, [false].into_iter()).unwrap();
    cuts.append(full);
    cuts.append(tail);

    let mut quiet = Some(FILE_LOOK_BACK);
    cuts.apply::<io::Error>(0, &mut quiet).unwrap();
    assert_eq!(quiet, None);

    let mut quiet = Some(FILE_LOOK_BACK - 1);
    assert!(matches!(
        cuts.apply::<io::Error>(0, &mut quiet),
        Err(ListValidationError::UnexpectedCut { height: 0 })
    ));
}

/// Checks an EOF-only tail, incoming height and totals, and the leaf boundary on cache hits.
#[test]
fn file_validation_rechecks_remembered_edges() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let mut parts = Parts::new();
    let quiet: Vec<_> = [a, b].into_iter().cycle().take(MAX_ROWS).collect();
    let full = leaf_for_upper_cut(&mut parts, &quiet, false);
    let natural = put(&mut parts, &FilePart::Leaf(vec![raw]));
    let tail = put(&mut parts, &FilePart::Leaf(vec![a]));
    // The same raw row cuts the first time, but lands in look-back the second time.
    // A forced leaf ending on a suppressed raw end leaves zero quiet rows.
    let mut recent = quiet.clone();
    let suppressed = with_raw(row(b'y'), true);
    for offset in (usize::from(FILE_LOOK_BACK) - 1..MAX_ROWS).step_by(usize::from(FILE_LOOK_BACK)) {
        recent[offset] = suppressed;
    }
    let recent = leaf_for_upper_cut(&mut parts, &recent, false);
    let mut natural_tail = vec![full, natural, recent, natural];
    let short_last = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: natural_tail.clone(),
        },
    );
    validate(content(1, short_last), &parts).unwrap();
    natural_tail.push(tail);
    let short_middle = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: natural_tail,
        },
    );
    assert!(matches!(
        validate(content(1, short_middle), &parts),
        Err(ListValidationError::UnexpectedCut { height: 0 })
    ));

    let mut same_piece = quiet.clone();
    same_piece[MAX_ROWS - 1] = a;
    same_piece[MAX_ROWS - 2] = with_raw(row(b'c'), false);
    let same_piece = leaf_for_upper_cut(&mut parts, &same_piece, false);
    let repeated = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![full, same_piece, full],
        },
    );
    assert!(matches!(
        validate(content(1, repeated), &parts),
        Err(ListValidationError::InvalidValue(
            ListEncodeError::UnmergedRows
        ))
    ));

    let mut other = quiet;
    other[MAX_ROWS - 1] = with_raw(row(b'c'), false);
    let other = put(&mut parts, &FilePart::Leaf(other));
    let same_tail = put(&mut parts, &FilePart::Leaf(vec![b]));
    let repeated_before_tail = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![full, other, full, same_tail],
        },
    );
    assert!(matches!(
        validate(content(1, repeated_before_tail), &parts),
        Err(ListValidationError::InvalidValue(
            ListEncodeError::UnmergedRows
        ))
    ));

    let mut wrong_totals = full;
    wrong_totals.totals.byte_count += 1;
    let totals_root = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![full, wrong_totals],
        },
    );
    assert!(matches!(
        validate(content(1, totals_root), &parts),
        Err(ListValidationError::Read(ListReadError::TotalsMismatch { id })) if id == full.id
    ));
    let upper = put(
        &mut parts,
        &FilePart::Upper {
            height: 1,
            rows: vec![full],
        },
    );
    let height_root = put(
        &mut parts,
        &FilePart::Upper {
            height: 2,
            rows: vec![upper, full],
        },
    );
    assert!(matches!(
        validate(content(2, height_root), &parts),
        Err(ListValidationError::Read(ListReadError::HeightMismatch { id })) if id == full.id
    ));
}

/// Walks every reference and compares each level's boundaries with a flat cut scan.
fn validate_without_memory(file: FileContent, parts: &Parts) -> bool {
    type Levels = BTreeMap<u8, (Vec<bool>, Vec<usize>)>;

    /// Expands references in row order while collecting each height's raw ends and part sizes.
    fn walk(
        root: FileRoot,
        is_root: bool,
        parts: &Parts,
        levels: &mut Levels,
        previous: &mut Option<FileRow>,
    ) -> Option<()> {
        let part = fetch_file_part(root, &mut |id, _| {
            Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice))
        })
        .ok()?;
        let (decisions, sizes) = levels.entry(root.height).or_default();
        match part {
            FilePart::Leaf(rows) => {
                sizes.push(rows.len());
                for row in rows {
                    if row.length != 1 || previous.is_some_and(|prev| prev.id == row.id) {
                        return None;
                    }
                    *previous = Some(row);
                    decisions.push(file_raw_end(0, |hasher| {
                        row.write(&mut |bytes| hasher.update(bytes));
                    }));
                }
            }
            FilePart::Upper { height, rows } => {
                if is_root && rows.len() == 1 {
                    return None;
                }
                sizes.push(rows.len());
                decisions.extend(
                    rows.iter().map(|row| {
                        file_raw_end(height, |hasher| hasher.update(&row.id.to_bytes()))
                    }),
                );
                for row in rows {
                    walk(
                        FileRoot {
                            id: row.id,
                            height: height - 1,
                            totals: row.totals,
                        },
                        false,
                        parts,
                        levels,
                        previous,
                    )?;
                }
            }
        }
        Some(())
    }

    let FileContent::List(root) = file else {
        panic!("expected list fixture")
    };
    let mut levels = Levels::new();
    file.validate_totals().is_ok()
        && walk(root, true, parts, &mut levels, &mut None).is_some()
        && levels
            .values()
            .all(|(raw, sizes)| cut_oracle(raw) == *sizes)
}

/// Compares valid and faulty repeated leaves for every incoming quiet length.
#[test]
fn file_validation_matches_flat_oracle_at_all_quiet_lengths() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let suppressed = with_raw(row(b'y'), true);
    let mut parts = Parts::new();
    let quiet: Vec<_> = [a, b].into_iter().cycle().take(MAX_ROWS).collect();
    let reset = put(&mut parts, &FilePart::Leaf(vec![raw]));
    let window = usize::from(FILE_LOOK_BACK);
    let random = crate::testkit::fill(0x7a, 4 * (window + 1));
    let mut accepted = 0;
    let mut refused = 0;
    for incoming in 0..=window {
        let mut prefix = quiet.clone();
        if incoming < window {
            let last = MAX_ROWS - 1 - incoming;
            for index in (last % window..=last).step_by(window) {
                prefix[index] = suppressed;
            }
        }
        let prefix = put(&mut parts, &FilePart::Leaf(prefix));
        for &byte in &random[4 * incoming..4 * (incoming + 1)] {
            let mut rows = quiet.clone();
            let offset = usize::from(byte) % window;
            rows[offset] = raw;
            let leaf = put(&mut parts, &FilePart::Leaf(rows));
            let root = put(
                &mut parts,
                &FilePart::Upper {
                    height: 1,
                    rows: vec![leaf, reset, prefix, leaf],
                },
            );
            let file = content(1, root);
            let expected = validate_without_memory(file, &parts);
            assert_eq!(expected, incoming + offset < window);
            assert_eq!(
                validate(file, &parts).is_ok(),
                expected,
                "quiet={incoming}, byte={byte}"
            );
            accepted += usize::from(expected);
            refused += usize::from(!expected);
        }
    }
    assert!(
        accepted > 65 && refused > 65,
        "{accepted} accepted, {refused} refused"
    );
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

/// Reuses a shifted forced part and looks up its first piece after a prefix with a repeated run.
#[test]
fn file_change_checks_shifted_repeat_and_unchanged_border() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let c = with_raw(row(b'c'), false);
    let repeated: Vec<_> = [a, b].into_iter().cycle().take(MAX_ROWS).collect();
    let (base, trace) = build(repeated.iter().copied());
    let mut parts: Parts = trace.into_iter().collect();
    let base_proof = validate(base, &parts).unwrap();
    let FileContent::List(inherited) = base else {
        unreachable!("a full leaf is a list");
    };
    let mut prefix: Vec<_> = [c, b].into_iter().cycle().take(MAX_ROWS).collect();
    prefix[0] = (2..10_000)
        .map(|repeat_count| FileRow { repeat_count, ..c })
        .find(|row| !file_raw_end(0, |hasher| row.write(&mut |bytes| hasher.update(bytes))))
        .unwrap();
    let shifted_offset = prefix.iter().map(|row| row.repeat_count).sum();
    let (candidate, trace) = build(prefix.iter().chain(&repeated).copied());
    parts.extend(trace);
    let full = validate(candidate, &parts).unwrap();
    let checked = validate_file_change(
        &base_proof,
        candidate,
        |id, _| Ok::<_, io::Error>((id != inherited.id).then(|| parts[&id].as_slice())),
        |_| Ok(1),
    )
    .expect("a shifted checked leaf should not need to be reread");
    assert_eq!(checked.totals(), full.totals());
    assert_eq!(
        crate::lists::read::piece_at(&checked, shifted_offset, |id, _| {
            Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice))
        })
        .unwrap()
        .unwrap()
        .id,
        a.id,
    );

    let tail = put(&mut parts, &FilePart::Leaf(vec![b]));
    let prefix = put(&mut parts, &FilePart::Leaf(repeated));
    let bad = content(
        1,
        put(
            &mut parts,
            &FilePart::Upper {
                height: 1,
                rows: vec![prefix, tail],
            },
        ),
    );
    assert!(matches!(
        validate_file_change(
            &base_proof,
            bad,
            |id, _| Ok::<_, io::Error>((id != inherited.id).then(|| parts[&id].as_slice())),
            |_| Ok(1),
        ),
        Err(ListValidationError::InvalidValue(
            ListEncodeError::UnmergedRows
        )),
    ));
}

/// Rechecks a prior EOF when a checked short leaf becomes a nonfinal part.
#[test]
fn file_change_rechecks_stale_eof() {
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let mut parts = Parts::new();
    let old = put(&mut parts, &FilePart::Leaf(vec![a, b]));
    let proof = validate(content(0, old), &parts).unwrap();
    let right = put(&mut parts, &FilePart::Leaf(vec![a]));
    let candidate = content(
        1,
        put(
            &mut parts,
            &FilePart::Upper {
                height: 1,
                rows: vec![old, right],
            },
        ),
    );
    assert!(matches!(
        validate_file_change(
            &proof,
            candidate,
            |id, _| Ok::<_, io::Error>((id != old.id).then(|| parts[&id].as_slice())),
            |_| Ok(1),
        ),
        Err(ListValidationError::UnexpectedCut { height: 0 }),
    ));
}

/// Refuses a shifted part whose first raw end now requires an interior cut.
#[test]
fn file_change_rechecks_incoming_cut_history() {
    let mut parts = Parts::new();
    let a = with_raw(row(b'a'), false);
    let b = with_raw(row(b'b'), false);
    let raw = with_raw(row(b'z'), true);
    let inherited = put(&mut parts, &FilePart::Leaf(vec![raw, a]));
    let base = validate(content(0, inherited), &parts).unwrap();
    let prefix = put(
        &mut parts,
        &FilePart::Leaf([a, b].into_iter().cycle().take(MAX_ROWS).collect()),
    );
    let candidate = content(
        1,
        put(
            &mut parts,
            &FilePart::Upper {
                height: 1,
                rows: vec![prefix, inherited],
            },
        ),
    );
    assert!(matches!(
        validate_file_change(
            &base,
            candidate,
            |id, _| Ok::<_, io::Error>((id != inherited.id).then(|| parts[&id].as_slice())),
            |_| Ok(1),
        ),
        Err(ListValidationError::MissingCut { height: 0 }),
    ));
}
