// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

pub(crate) use granary_client::observability_scan::{scan, scan_reads};

pub(crate) const SECRETS: &[&str] = &[
    "seed-endpoint-731",
    "seed-bucket-732",
    "seed-region-733",
    "seed-scope-734",
    "seed-principal-735",
    "seed-volume-736",
    "seed-digest-737",
    "seed-key-identity-738",
    "seed-certificate-path-739",
    "seed-token-740",
    "seed-key-bytes-741",
    "seed-provider-error-742",
    "seed-escaped-743\n\"\\\u{1b}",
];
pub(crate) const ORDINARY: &[&str] = &[
    "seed-directory-744/seed-basename-745",
    "seed-basename-745",
    "seed-entry-746",
];

#[test]
fn encoded_scanner_pairs_each_representation_with_clean_and_missing_controls() {
    assert_eq!(
        granary_client::observability_scan::assert_scan_controls(SECRETS, ORDINARY),
        112,
        "nonempty encoding control inventory"
    );
    // A path-only literal, so these lines fail if this module scans one
    // corpus when the caller asked for the other.
    let leak = Err("seeded material reached a protected surface");
    let path = ["seed-directory-744/seed-basename-745".to_owned()];
    assert_eq!(scan(&path, ORDINARY), leak);
    assert_eq!(scan(&path, SECRETS), Ok(()));
    assert_eq!(
        scan_reads([Ok(path[0].clone())], ORDINARY),
        leak.map(|()| Vec::new())
    );
    assert_eq!(
        scan_reads([Ok(path[0].clone())], SECRETS),
        Ok(path.to_vec())
    );
}
