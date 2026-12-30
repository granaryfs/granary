// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Checks the entry and generation constraints on end kinds.
#[test]
fn end_kind_matches_entry_and_generation() {
    let birth_line = Line::new(0, [1; 16]).unwrap();
    let reset_line = Line::new(1, [2; 16]).unwrap();
    let hash = GrainId::of(b"end");
    let cases = [
        ("birth at generation zero", birth_line, 0, 0, 0x10, true),
        ("reset at later generation", reset_line, 0, 0, 0x51, true),
        ("entry on birth line", birth_line, 1, 1, 0x30, true),
        ("entry on reset line", reset_line, 1, 1, 0x30, true),
        ("birth at later generation", reset_line, 0, 0, 0x10, false),
        ("reset at generation zero", birth_line, 0, 0, 0x51, false),
        ("reset at nonzero entry", reset_line, 1, 1, 0x51, false),
        ("birth at nonzero entry", birth_line, 1, 1, 0x10, false),
        ("entry kind at birth anchor", birth_line, 0, 0, 0x30, false),
        ("entry kind at reset anchor", reset_line, 0, 0, 0x30, false),
        (
            "unknown kind at birth anchor",
            birth_line,
            0,
            0,
            0x00,
            false,
        ),
        (
            "unknown kind at reset anchor",
            reset_line,
            0,
            0,
            0xff,
            false,
        ),
    ];
    for (case, line, entry, index, kind, accepted) in cases {
        let position = Position::new(line, entry, index).unwrap();
        assert_eq!(End::new(position, kind, hash).is_ok(), accepted, "{case}");
    }
}

/// Resolves inclusion at the row's position against the independently proved end.
#[test]
fn enclosing_proof_matches_the_row() {
    const REFUSED: Result<End, DecodeError> = Err(DecodeError::Invalid {
        what: "enclosing position proof",
    });

    let line = Line::new(0, [1; 16]).unwrap();
    let other_line = Line::new(0, [2; 16]).unwrap();
    let reset_line = Line::new(1, [1; 16]).unwrap();
    let position = |line, entry, index| Position::new(line, entry, index).unwrap();
    let hash = GrainId::of(b"enclosing");
    let end = End::new(position(line, 8, 3), 0x30, hash).unwrap();
    let birth = position(line, 0, 0);
    let reset = position(reset_line, 0, 0);
    let birth_end = End::new(birth, 0x10, hash).unwrap();
    let reset_end = End::new(reset, 0x51, hash).unwrap();
    let cases = [
        ("first decision", position(line, 8, 1), Some(end), Ok(end)),
        ("middle decision", position(line, 8, 2), Some(end), Ok(end)),
        ("last decision", position(line, 8, 3), Some(end), Ok(end)),
        (
            "different line id",
            position(other_line, 8, 3),
            Some(end),
            REFUSED,
        ),
        (
            "different generation",
            position(reset_line, 8, 3),
            Some(end),
            REFUSED,
        ),
        ("entry after end", position(line, 9, 3), Some(end), REFUSED),
        ("entry before end", position(line, 7, 3), Some(end), REFUSED),
        ("index above end", position(line, 8, 4), Some(end), REFUSED),
        ("missing proof", position(line, 8, 3), None, REFUSED),
        ("selected reset", reset, Some(reset_end), Ok(reset_end)),
        ("birth end", birth, Some(birth_end), REFUSED),
    ];
    for (case, row, proof, expected) in cases {
        let evidence = PositionEvidence::Enclosing(row);
        assert_eq!(
            evidence.verify_enclosing(|asked| {
                assert_eq!(asked, row, "{case}");
                proof
            }),
            expected,
            "{case}"
        );
    }
    assert_eq!(
        PositionEvidence::Established(end).verify_enclosing(|_| panic!("wrong arm reached proof")),
        REFUSED
    );
}

/// Checks the entire predecessor identity and the order within a line.
#[test]
fn predecessor_proof_matches_the_end() {
    const REFUSED: Result<End, DecodeError> = Err(DecodeError::Invalid {
        what: "established position proof",
    });

    let line = Line::new(0, [1; 16]).unwrap();
    let other_line = Line::new(1, [2; 16]).unwrap();
    let later_line = Line::new(1, [1; 16]).unwrap();
    let sibling_line = Line::new(0, [2; 16]).unwrap();
    let enclosing = Position::new(line, 8, 2).unwrap();
    let hash = GrainId::of(b"predecessor");
    let entry_end = |line, entry, index| {
        End::new(Position::new(line, entry, index).unwrap(), 0x30, hash).unwrap()
    };
    let end = entry_end(line, 7, 4);
    let same_entry = entry_end(line, 8, 1);
    let later_entry = entry_end(line, 9, 1);
    let other_line_end = entry_end(other_line, 8, 1);
    let sibling_end = entry_end(sibling_line, 8, 1);
    let later_line_end = entry_end(later_line, 8, 1);
    let birth = End::new(Position::new(line, 0, 0).unwrap(), 0x10, hash).unwrap();
    // The constructor ties kind to position. Alter only the kind here to
    // exercise the identity comparison independently of that invariant.
    let wrong_kind = End {
        kind: 0x51,
        ..birth
    };
    let wrong_hash = End {
        hash: GrainId::of(b"other"),
        ..end
    };
    let cases = [
        ("earlier entry", end, Some(end), Ok(end)),
        ("birth predecessor", birth, Some(birth), Ok(birth)),
        ("different index", end, Some(entry_end(line, 7, 3)), REFUSED),
        ("different entry", end, Some(entry_end(line, 6, 4)), REFUSED),
        (
            "different generation",
            end,
            Some(entry_end(later_line, 7, 4)),
            REFUSED,
        ),
        (
            "different line id",
            end,
            Some(entry_end(sibling_line, 7, 4)),
            REFUSED,
        ),
        ("different kind", birth, Some(wrong_kind), REFUSED),
        ("different hash", end, Some(wrong_hash), REFUSED),
        ("same entry", same_entry, Some(same_entry), REFUSED),
        ("later entry", later_entry, Some(later_entry), REFUSED),
        (
            "same entry on another line",
            other_line_end,
            Some(other_line_end),
            Ok(other_line_end),
        ),
        (
            "same entry and generation, other line id",
            sibling_end,
            Some(sibling_end),
            Ok(sibling_end),
        ),
        (
            "same entry and line id, other generation",
            later_line_end,
            Some(later_line_end),
            Ok(later_line_end),
        ),
        ("missing proof", end, None, REFUSED),
    ];
    for (case, predecessor, proof, expected) in cases {
        assert_eq!(
            PositionEvidence::Established(predecessor).verify_predecessor(enclosing, proof),
            expected,
            "{case}"
        );
    }
    assert_eq!(
        PositionEvidence::Enclosing(enclosing).verify_predecessor(enclosing, Some(end)),
        REFUSED
    );
}
