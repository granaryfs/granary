// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::testkit` — the shared source-line check and the
//! re-encoding check of the record decode probe.
//!
//! Out-of-line: `granary-core`'s non-test artifact has workspace consumers,
//! so the module's own tests live beside it and the parent declares
//! `#[cfg(test)] mod tests;`.

use super::*;

/// Every case whose answer is wrong is reported, not only the first.
#[test]
fn contains_uncommented_checks_individual_lines() {
    const STEP: &str = "cargo fmt --check";
    let misses = [
        // Comment lines, whatever their indentation.
        ("#cargo fmt --check\n", STEP),
        ("    # cargo fmt --check\n", STEP),
        ("\t# cargo fmt --check\n", STEP),
        (
            "name: lint\n# cargo fmt --check\nsteps:\n \t# cargo fmt --check\n  - run: cargo doc\n",
            STEP,
        ),
        // A needle split across lines, with and without the line break in it.
        ("name: fuzz-\nartifacts\n", "fuzz-artifacts"),
        ("- run: cargo fmt\n--check\n", STEP),
        ("- run: cargo fmt\n--check\n", "cargo fmt\n--check"),
        // Nothing active to match, even for an empty needle.
        ("", STEP),
        ("", ""),
        ("# name: lint\n", ""),
    ];
    let hits = [
        // A late line in CRLF text, inside other text, with no final newline.
        (
            "# cargo fmt --check\r\nname: lint\r\n\t# cargo fmt\r\n  - run: cargo fmt --check --locked",
            STEP,
        ),
        // Text from an inline `#` on is ordinary text.
        ("uses: tool#pinned\n", "tool#pinned"),
        ("- run: true # cargo fmt --check\n", STEP),
        // Leading spaces in the needle are significant.
        ("jobs:\n  lint:\n", "  lint:"),
        // An empty needle matches any active line.
        ("name: lint\n", ""),
    ];
    let wrong_hits: Vec<_> = misses
        .iter()
        .filter(|(body, needle)| contains_uncommented(body, needle))
        .collect();
    let wrong_misses: Vec<_> = hits
        .iter()
        .filter(|(body, needle)| !contains_uncommented(body, needle))
        .collect();
    assert!(
        wrong_hits.is_empty() && wrong_misses.is_empty(),
        "must not match: {wrong_hits:?}; must match: {wrong_misses:?}"
    );
}

/// Equal bytes give the kind, and a failed allocation is an answer and no panic.
#[test]
fn record_reencoding_returns_the_kind_or_the_allocation_failure() {
    assert_eq!(
        check_record_reencoding(b"row", RecordKind::Setting, Ok(b"row".to_vec())),
        Ok(RecordKind::Setting)
    );
    assert_eq!(
        check_record_reencoding(
            b"row",
            RecordKind::Setting,
            Err(RecordDecodeError::AllocationFailed)
        ),
        Err(RecordDecodeError::AllocationFailed)
    );
}

#[test]
#[should_panic(expected = "canonical-form violation (Setting)")]
fn record_reencoding_to_other_bytes_panics() {
    let _ = check_record_reencoding(b"row", RecordKind::Setting, Ok(b"raw".to_vec()));
}

#[test]
#[should_panic(expected = "decoded Setting cannot be re-encoded")]
fn record_reencoding_failure_panics() {
    let _ = check_record_reencoding(
        b"row",
        RecordKind::Setting,
        Err(RecordDecodeError::TooLarge),
    );
}

/// Preserves concrete record and field errors and labels an unmapped list error.
#[test]
fn record_probe_error_preserves_decode_failures() {
    use crate::encoding::DecodeError;
    use crate::lists::ListDecodeError;

    let field = "custody inventory member";
    assert_eq!(
        record_probe_error(ListDecodeError::Record(RecordDecodeError::TooLarge), field),
        RecordDecodeError::TooLarge,
    );
    assert_eq!(
        record_probe_error(ListDecodeError::Decode(DecodeError::Truncated), field),
        DecodeError::Truncated.into(),
    );
    assert_eq!(
        record_probe_error(ListDecodeError::TotalsMismatch, field),
        DecodeError::Invalid { what: field }.into(),
    );
}
