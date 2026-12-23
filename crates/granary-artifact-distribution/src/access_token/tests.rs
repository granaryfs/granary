// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::token_digest;

#[test]
fn token_digest_requires_bounded_hex_and_keeps_case() {
    for (value, accepted) in [
        (String::new(), false),
        ("a".repeat(31), false),
        ("a".repeat(32), true),
        ("a".repeat(256), true),
        ("a".repeat(257), false),
        ("0123456789abcdefABCDEF".repeat(2), true),
        (format!("{}g", "a".repeat(31)), false),
        (format!("{}\n", "a".repeat(32)), false),
    ] {
        let value = value.as_bytes();
        assert_eq!(
            token_digest(value),
            accepted.then(|| blake3::hash(value)),
            "{}",
            value.escape_ascii()
        );
    }
    assert_ne!(
        token_digest("ab".repeat(16).as_bytes()),
        token_digest("AB".repeat(16).as_bytes())
    );
}
