// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use crate::encoding::record::RecordOperation;
use crate::lists::RecordValue;
use crate::lists::dependency::{DependencyRow, FactRow, PackageFacts};
use crate::lists::file::FilePart;
use crate::lists::folder::{FolderPart, FolderProfile};
use crate::lists::ordered::{OrderedBlock, OrderedRow, ValueChunk};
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

/// Exercises neutral ordered blocks, path descriptors and record value descriptors.
///
/// # Panics
/// Panics if an accepted block or descriptor fails to reproduce its input bytes.
pub fn ordered_blocks_decode_probe(data: &[u8]) {
    probe_ordered_block::<Name>(data);
    probe_ordered_block::<RuleRow>(data);
    probe_ordered_block::<DependencyRow>(data);
    probe_ordered_block::<FactRow>(data);
    probe_ordered_block::<ValueChunk<'_>>(data);
    if let Ok(path) = TreePath::decode(data) {
        assert_eq!(path.encode(), data);
    }
    if let Ok(value) = RecordValue::decode(data) {
        assert_eq!(value.encode(), data);
    }
}

/// Checks that an accepted block reproduces its exact bytes and row count.
fn probe_ordered_block<T: OrderedRow>(data: &[u8]) {
    if let Ok((block, _, total)) = OrderedBlock::<T>::decode(data) {
        assert_eq!(block.encode(), Ok((data.to_vec(), total)));
    }
}

/// Exercises neutral rule, dependency and package fact records.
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
    if let Ok(row) = DependencyRow::decode(data) {
        assert_eq!(row.encode().as_deref(), Ok(data));
    }
    if let Ok(facts) = PackageFacts::decode(data) {
        assert_eq!(facts.encode().as_deref(), Ok(data));
    }
    if let Ok(row) = FactRow::decode(data) {
        assert_eq!(row.encode().as_deref(), Ok(data));
    }
}
