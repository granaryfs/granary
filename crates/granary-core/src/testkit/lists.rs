// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use crate::encoding::record::RecordOperation;
use crate::lists::RecordValue;
use crate::lists::dependency::{DependencyRow, FactRow, PackageFacts};
use crate::lists::file::FilePart;
use crate::lists::folder::{FolderPart, FolderProfile};
use crate::lists::ordered::{NeutralRow, OrderedBlock, ValueChunk, scoped_block_decode_probe};
use crate::lists::path::TreePath;
use crate::lists::rules::{RuleRow, VolumeRules};
use crate::manifest::Name;

mod walk;
pub use walk::list_walk_probe;

/// Scoped-block and value-codec outcomes reported by [`ordered_blocks_decode_probe`] for one input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderedBlocksProbeOutcome {
    /// Whether the input decoded and canonically re-encoded as a record value block.
    pub value_block: bool,
    /// Whether the input decoded and canonically re-encoded as a record value descriptor.
    pub value_descriptor: bool,
    /// Whether the input decoded and canonically re-encoded as a scoped ordered block under one of
    /// the fixed probe scopes.
    pub scoped_block: bool,
}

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

/// Exercises scoped and neutral ordered blocks, path descriptors and record value descriptors.
///
/// Returns whether the input was accepted as a record value block, a record value descriptor or a
/// scoped ordered block under one of the fixed probe scopes.
///
/// # Panics
/// Panics if an accepted block or descriptor fails to reproduce its input bytes.
#[must_use]
pub fn ordered_blocks_decode_probe(data: &[u8]) -> OrderedBlocksProbeOutcome {
    let scoped_block = scoped_block_decode_probe(data);
    let _ = probe_ordered_block::<Name>(data);
    let _ = probe_ordered_block::<RuleRow>(data);
    let _ = probe_ordered_block::<DependencyRow>(data);
    let _ = probe_ordered_block::<FactRow>(data);
    let value_block = probe_ordered_block::<ValueChunk<'_>>(data);
    if let Ok(path) = TreePath::decode(data) {
        assert_eq!(path.encode(), data);
    }
    let value_descriptor = if let Ok(value) = RecordValue::decode(data) {
        assert_eq!(value.encode(), data);
        true
    } else {
        false
    };
    OrderedBlocksProbeOutcome {
        value_block,
        value_descriptor,
        scoped_block,
    }
}

/// Checks that an accepted block reproduces its exact bytes and row count.
///
/// Returns `true` when `data` decoded as an `OrderedBlock<T>` and `false` when decoding rejected it.
fn probe_ordered_block<T: NeutralRow>(data: &[u8]) -> bool {
    if let Ok((block, _, total)) = OrderedBlock::<T>::decode(data) {
        assert_eq!(block.encode(), Ok((data.to_vec(), total)));
        return true;
    }
    false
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
