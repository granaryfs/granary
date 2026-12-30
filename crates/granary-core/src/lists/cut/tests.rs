// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A quiet run longer than the window still permits the next raw end to cut.
#[test]
fn natural_ends_cap_restored_quiet_runs() {
    let mut ends = NaturalEnds::from_quiet_run_len(24, 25);
    assert_eq!(ends.quiet_run_len(), 24);
    assert!(ends.push(true));
    assert!(!ends.push(true));
}

/// Pins the virtual start and the effect of suppressed raw ends.
#[test]
fn natural_ends_include_start_and_suppressed_rows() {
    assert!(
        !NaturalEnds::new(64).push(true),
        "row zero cannot end a stretch"
    );
    let mut early = NaturalEnds::new(64);
    for _ in 0..63 {
        assert!(!early.push(false));
    }
    assert!(!early.push(true), "row 63 cannot end a stretch");

    let mut ends = NaturalEnds::new(64);
    for _ in 0..64 {
        assert!(!ends.push(false));
    }
    assert!(ends.push(true), "first natural end can be row 64");
    for _ in 0..63 {
        assert!(!ends.push(false));
    }
    assert!(
        !ends.push(true),
        "row 64 still falls in the preceding window"
    );
    for _ in 0..63 {
        assert!(!ends.push(false));
    }
    assert!(
        !ends.push(true),
        "the suppressed raw end resets the look-back"
    );
    for _ in 0..64 {
        assert!(!ends.push(false));
    }
    assert!(ends.push(true));
}
