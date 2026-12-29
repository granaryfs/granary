// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::io;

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

pub(super) type Parts = BTreeMap<GrainId, Vec<u8>>;

/// Returns the stored bytes and checks the expected complete cap on each fetch.
pub(super) fn fetch<'a>(
    parts: &'a Parts,
) -> impl Fn(GrainId, usize) -> Result<Option<&'a [u8]>, io::Error> {
    move |id, cap| {
        let bytes = parts.get(&id).map(Vec::as_slice);
        if let Some(bytes) = bytes {
            assert!(bytes.len() <= cap);
            assert_eq!(
                cap,
                match (bytes[20], bytes[21]) {
                    (_, 1..) => 694,
                    (0x1a, 0) => 1_158,
                    _ => 4_374,
                }
            );
        }
        Ok(bytes)
    }
}

/// Keeps fixture bytes under the ID of the complete frame.
pub(super) fn put(parts: &mut Parts, bytes: Vec<u8>) -> GrainId {
    let id = GrainId::of(&bytes);
    parts.insert(id, bytes);
    id
}
