// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

pub(super) fn store_settings(endpoint: &str) -> [(&str, &str); 4] {
    [
        ("GRANARY_STORE", "s3:"),
        ("GRANARY_STORE_BUCKET", "granary"),
        ("GRANARY_STORE_ENDPOINT", endpoint),
        ("GRANARY_STORE_REGION", "us-east-1"),
    ]
}

/// Baseline S3 settings for config lookups and shipped-binary fixtures.
pub(super) fn settings(endpoint: &str) -> Vec<(&str, &str)> {
    store_settings(endpoint)
        .into_iter()
        .chain([
            ("AWS_ACCESS_KEY_ID", "an-id"),
            ("AWS_SECRET_ACCESS_KEY", "a-secret"),
        ])
        .collect()
}
