// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use crate::lists::file::FilePart;

/// Exercises file-part decoding and checks exact re-encoding of accepted input.
///
/// # Panics
/// Panics if an accepted part cannot reproduce its input bytes.
pub fn list_parts_decode_probe(data: &[u8]) {
    if let Ok(part) = FilePart::decode(data) {
        assert_eq!(part.encode().as_deref(), Ok(data));
    }
}
