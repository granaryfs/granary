// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#[test]
fn one_line_escapes_control_characters_and_keeps_printable_text() {
    assert_eq!(
        super::one_line("gran verify: unknown flag --bad\nextra\r\u{1b}[31m\tend"),
        "gran verify: unknown flag --bad\\nextra\\r\\u{1b}[31m\\tend"
    );
    assert_eq!(super::one_line("café ünïcode – ok"), "café ünïcode – ok");
    assert_eq!(
        super::one_line("a\u{85}b\u{2028}c\u{2029}d"),
        "a\\u{85}b\\u{2028}c\\u{2029}d"
    );
    assert_eq!(super::one_line("a\u{2028}b").lines().count(), 1);
}
