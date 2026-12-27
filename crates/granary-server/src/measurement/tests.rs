// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;

#[test]
fn quantile_uses_nearest_rank_and_checks_population() {
    assert_eq!(quantile(&[1, 2, 3, 4], 50), Ok(2));
    assert_eq!(quantile(&[], 50), Err("no successful samples"));
    assert!(quantile(&[1], 0).is_err());
    assert!(quantile(&[1], 101).is_err());
}

#[test]
fn nearest_rank_handles_full_width_populations() {
    assert_eq!(nearest_rank(usize::MAX, 100), Ok(usize::MAX));
    assert_eq!(nearest_rank(usize::MAX, 50), Ok(usize::MAX / 2 + 1));
}
