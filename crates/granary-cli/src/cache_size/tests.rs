// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// The inclusive byte range leaves room for the largest possible reserve.
#[test]
fn cache_size_checks_both_bounds() {
    for valid in [MIN_BYTES, MAX_BYTES] {
        assert_eq!(
            CacheSize::parse(OsStr::new(&valid.to_string())).map(CacheSize::bytes),
            Ok(valid)
        );
    }
    for invalid in [0, MIN_BYTES - 1, MAX_BYTES + 1] {
        let error = CacheSize::parse(OsStr::new(&invalid.to_string())).unwrap_err();
        assert!(error.contains("--cache-size"), "{error}");
    }
}

/// Binary suffixes multiply exactly and reject malformed or overflowing values.
#[test]
fn cache_size_accepts_only_whole_bytes_mib_or_gib() {
    for (text, bytes) in [("16MiB", MIN_BYTES), ("20GiB", 20 * GIB)] {
        assert_eq!(
            CacheSize::parse(OsStr::new(text)).map(CacheSize::bytes),
            Ok(bytes)
        );
    }
    for text in [
        "16MB",
        "1.5GiB",
        "+20GiB",
        "20 GiB",
        "GiB",
        "18446744073709551616",
        "17179869184GiB",
    ] {
        let error = CacheSize::parse(OsStr::new(text)).unwrap_err();
        assert!(error.contains("--cache-size"), "{text}: {error}");
    }
}
