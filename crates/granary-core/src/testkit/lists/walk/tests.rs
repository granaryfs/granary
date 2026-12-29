// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::WalkInput;

#[test]
fn file_offsets_keep_all_seven_bits_independent_of_walk_kind() {
    for offset in 0..=127 {
        let flags = (offset << 1) | 1;
        assert!(
            matches!(
                WalkInput::parse(&[0, flags, b'a']),
                Some(WalkInput::File { offset: got, rehash: true, rows: [b'a'] }) if got == offset
            ),
            "file offset {offset} must reach the file walk with its row data"
        );
        assert!(
            matches!(
                WalkInput::parse(&[1, flags, b'a']),
                Some(WalkInput::Folder { flags: got, rows: [b'a'] }) if got == flags
            ),
            "the same flags and rows must also be usable for a folder walk"
        );
    }
}
