// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

/// A receipt for `release-a` that expires at `expires_at`.
pub(crate) fn receipt(expires_at: u64) -> serde_json::Value {
    json!({
        "version": 1, "required": [], "id": "release-a", "scope": "build",
        "adapter": "nix-cache", "adapter_version": "1", "origin": "test-origin",
        "volume": "packages", "sequence": 1, "publisher": "test-publisher",
        "root": format!("blake3:{}", "a".repeat(64)),
        "evidence": format!("blake3:{}", "b".repeat(64)),
        "expires_at": expires_at
    })
}
