// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the parent module's reading of a record's `d_type`.
#![cfg(test)]

use super::*;

/// A record's `d_type` is taken as stated only for the seven named types;
/// `DT_UNKNOWN`, `DT_WHT` (14 on BSD and macOS) and any value this libc
/// does not name fall back to a non-following stat, as Rust std does.
#[test]
fn only_named_d_types_are_taken_as_stated() {
    assert_eq!(kind_of(libc::DT_DIR), Some(EntryKind::Directory));
    assert_eq!(kind_of(libc::DT_REG), Some(EntryKind::Regular));
    assert_eq!(kind_of(libc::DT_LNK), Some(EntryKind::Symlink));
    for other in [libc::DT_FIFO, libc::DT_CHR, libc::DT_BLK, libc::DT_SOCK] {
        assert_eq!(kind_of(other), Some(EntryKind::Other), "d_type {other}");
    }
    for fallback in [libc::DT_UNKNOWN, 14, 200, u8::MAX] {
        assert_eq!(
            kind_of(fallback),
            None,
            "d_type {fallback} must fall back to a stat"
        );
    }
}
