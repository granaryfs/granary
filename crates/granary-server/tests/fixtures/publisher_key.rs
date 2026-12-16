// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/// A publisher key setting whose 32 bytes are all `byte`.
pub(crate) fn repeated_publisher_key(byte: u8) -> String {
    format!("ed25519:{}", format!("{byte:02x}").repeat(32))
}
