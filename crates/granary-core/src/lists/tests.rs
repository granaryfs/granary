// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use crate::encoding::record::{RecordKind, record_envelope};
use crate::hash::GrainId;

pub(super) const LEAF: &[u8] =
    include_bytes!("../../fuzz/corpus/ordered_blocks_decode/one-name-leaf");
pub(super) const FULL_LEAF: &[u8] =
    include_bytes!("../../fuzz/corpus/ordered_blocks_decode/sixteen-name-leaf");

std::thread_local! {
    /// Whether a bounded field was copied on this thread.
    pub(super) static COPIED_FIELD_BYTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    /// Makes the next bounded field reservation fail with capacity overflow.
    pub(super) static FAIL_FIELD_RESERVATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Constructs a well-framed block with independent body fields for refusal tests.
pub(super) fn block(height: u8, total: u64, count: u64, rows: &[u8]) -> Vec<u8> {
    let mut body = vec![2, 0xfc, height];
    body.extend_from_slice(&total.to_be_bytes());
    body.extend_from_slice(&count.to_be_bytes());
    body.extend_from_slice(rows);
    let mut bytes = record_envelope(RecordKind::OrderedBlock, 3, body.len() as u64, usize::MAX)
        .unwrap()
        .to_vec();
    bytes.extend_from_slice(&body);
    bytes
}

/// Constructs inner rows without enforcing their count or shape rules.
pub(super) fn child_rows(children: &[(u64, GrainId)]) -> Vec<u8> {
    let mut rows = Vec::new();
    for (count, id) in children {
        rows.extend_from_slice(&count.to_be_bytes());
        rows.extend_from_slice(&id.to_bytes());
    }
    rows
}
