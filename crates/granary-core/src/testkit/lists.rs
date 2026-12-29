// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use crate::encoding::record::RecordOperation;
use crate::lists::file::FilePart;
use crate::lists::folder::{FolderPart, FolderProfile};
use crate::lists::ordered::OrderedBlock;
use crate::lists::path::TreePath;
use crate::lists::rules::{RuleRow, VolumeRules};
use crate::manifest::Name;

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

/// Exercises ordered name blocks, ordered rule blocks and path descriptor decoding.
///
/// # Panics
/// Panics if an accepted block or descriptor fails to reproduce its input bytes.
pub fn ordered_blocks_decode_probe(data: &[u8]) {
    if let Ok((block, _, total)) = OrderedBlock::<Name>::decode(data) {
        assert_eq!(block.encode(), Ok((data.to_vec(), total)));
    }
    if let Ok((block, _, total)) = OrderedBlock::<RuleRow>::decode(data) {
        assert_eq!(block.encode(), Ok((data.to_vec(), total)));
    }
    if let Ok(path) = TreePath::decode(data) {
        assert_eq!(path.encode(), data);
    }
}

/// Exercises neutral rule row and volume rules descriptor decoding.
///
/// # Panics
/// Panics if an accepted record fails to reproduce its input bytes.
pub fn list_rows_decode_probe(data: &[u8]) {
    if let Ok(row) = RuleRow::decode(data) {
        assert_eq!(row.encode().as_deref(), Ok(data));
    }
    if let Ok(rules) = VolumeRules::decode(data) {
        assert_eq!(rules.encode().as_deref(), Ok(data));
    }
}
