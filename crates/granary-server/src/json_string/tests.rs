// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;

#[test]
fn json_string_preserves_snapshot_spelling() {
    assert_eq!(
        json_string("\"\\\n\r\t\u{1}\u{7f}\u{85}é"),
        "\"\\\"\\\\\\n\\r\\t\\u0001\u{7f}\u{85}é\""
    );
}
