// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn range(digest: u8, offset: u64, compressed: u32) -> Want {
    Want::BinRange {
        id: GrainId::of(&offset.to_le_bytes()),
        digest: [digest; DIGEST_LEN],
        offset,
        comp_len: compressed,
        unpacked_len: 1,
    }
}

#[test]
fn admits_touching_ranges_only_within_one_bin_and_the_cap() {
    let first = range(1, 100, 50);
    assert!(TouchingPair::new(&first, &range(1, 150, 524_238)).is_some());
    assert!(TouchingPair::new(&first, &range(1, 150, 524_239)).is_none());
    assert!(TouchingPair::new(&first, &range(2, 150, 10)).is_none());
    assert!(TouchingPair::new(&first, &range(1, 149, 10)).is_none());
    assert!(TouchingPair::new(&first, &range(1, 151, 10)).is_none());
    assert!(TouchingPair::new(&range(1, u64::MAX - 50, 50), &range(1, u64::MAX, 1)).is_none());
}
