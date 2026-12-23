// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn clipped_text_ends_at_the_last_character_boundary_within_64_bytes() {
    let ascii = "a".repeat(63);
    for (text, expected) in [
        (ascii.clone(), ascii.clone()),
        (format!("{ascii}b"), format!("{ascii}b")),
        (format!("{ascii}bc"), format!("{ascii}b")),
        // Two bytes at 63 and 64, so byte 64 is inside the character.
        (format!("{ascii}\u{e9}c"), ascii.clone()),
    ] {
        assert_eq!(clipped(&text), expected, "{text}");
    }
}
