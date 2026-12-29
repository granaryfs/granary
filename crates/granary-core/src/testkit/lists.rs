// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use crate::encoding::record::RecordOperation;
use crate::lists::file::FilePart;
use crate::lists::folder::{FolderPart, FolderProfile};

mod walk;
pub use walk::list_walk_probe;

/// Exercises file and folder part decoding and checks exact re-encoding of accepted input.
///
/// # Panics
/// Panics if an accepted part cannot reproduce its input bytes.
pub fn list_parts_decode_probe(data: &[u8]) {
    if let Ok(part) = FilePart::decode(data) {
        assert_eq!(part.encode().as_deref(), Ok(data));
    }
    for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
        for operation in [
            RecordOperation::Read,
            RecordOperation::Decide,
            RecordOperation::Delete,
        ] {
            if let Ok(part) = FolderPart::decode(data, profile, operation) {
                assert_eq!(part.encode(profile).as_deref(), Ok(data));
            }
        }
    }
}
