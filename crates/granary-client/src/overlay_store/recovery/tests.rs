// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn rollback_extent_sequence_must_be_above_sync() {
    let cases = [9, 10, 11].map(|seq| extent_above_acknowledgements(seq, 10, 0));
    assert_eq!(cases, [false, false, true], "sync cutoff is exclusive");
}

#[test]
fn rollback_extent_sequence_must_be_above_boundary() {
    let cases = [9, 10, 11].map(|seq| extent_above_acknowledgements(seq, 0, 10));
    assert_eq!(cases, [false, false, true], "boundary cutoff is exclusive");
}
