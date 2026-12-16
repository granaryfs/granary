// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/// Complete authority settings for checks before authority file reads.
pub(crate) const SETTINGS: [(&str, &str); 6] = [
    ("GRANARY_AUTHORITY", "single-process"),
    ("GRANARY_AUTHORITY_STATE_DIR", "/var/lib/granary/authority"),
    (
        "GRANARY_AUTHORITY_ENROLLMENT_DIR",
        "/etc/granary/enrollment",
    ),
    ("GRANARY_AUTHORITY_CLIENT_CA", "/etc/granary/client-ca.pem"),
    ("GRANARY_AUTHORITY_VOLUMES", "alpha"),
    (
        "GRANARY_AUTHORITY_VOLUME_ALPHA_PUBLISHER_KEYS",
        "ed25519:0101010101010101010101010101010101010101010101010101010101010101",
    ),
];
