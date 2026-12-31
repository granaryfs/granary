// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::io;

use crate::encoding::record::{RecordKind, record_envelope, write_bytes};
use crate::hash::GrainId;

pub(super) const LEAF: &[u8] =
    include_bytes!("../../fuzz/corpus/ordered_blocks_decode/one-name-leaf");
pub(super) const FULL_LEAF: &[u8] =
    include_bytes!("../../fuzz/corpus/ordered_blocks_decode/sixteen-name-leaf");

/// Checks that the shared count diagnostic covers rows and parts.
#[test]
fn row_count_error_message_mentions_rows_and_parts() {
    assert_eq!(
        super::ListEncodeError::RowCount.to_string(),
        "invalid list row or part count"
    );
}

std::thread_local! {
    /// Whether a bounded field was copied on this thread.
    pub(super) static COPIED_FIELD_BYTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    /// Number of bounded field reservations to skip before injecting capacity overflow.
    pub(super) static FAIL_FIELD_RESERVATION: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };

    /// Makes the next row vector reservation fail with capacity overflow.
    pub(super) static FAIL_ROW_RESERVATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    /// Makes the next record reservation fail with capacity overflow.
    pub(super) static FAIL_RECORD_RESERVATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Returns `usize::MAX` for the selected field reservation and otherwise preserves its length.
pub(super) fn field_reservation_capacity(len: usize) -> usize {
    match FAIL_FIELD_RESERVATION.get() {
        Some(0) => {
            FAIL_FIELD_RESERVATION.set(None);
            usize::MAX
        }
        Some(remaining) => {
            FAIL_FIELD_RESERVATION.set(Some(remaining - 1));
            len
        }
        None => len,
    }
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

pub(crate) type Parts = BTreeMap<GrainId, Vec<u8>>;

/// Returns the stored bytes and checks the expected complete cap on each fetch.
pub(crate) fn fetch<'a>(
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
                    (0x1d, 0) => 68_038,
                    (0xaf, 0) => 70_342,
                    (0xfd, 0) => 65_702,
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

/// Frames ordered leaf rows without validating their bytes or order.
pub(crate) fn ordered_leaf(
    selector: u8,
    rows: impl IntoIterator<Item = impl AsRef<[u8]>>,
) -> Vec<u8> {
    let mut fields = Vec::new();
    let mut count = 0;
    for row in rows {
        write_bytes(row.as_ref(), &mut |field| fields.extend_from_slice(field));
        count += 1;
    }
    let mut bytes = block(0, count, count, &fields);
    bytes[20] = selector;
    bytes
}

/// Stores emitted blocks after checking their supplied IDs.
pub(crate) fn sink(parts: &mut Parts) -> impl FnMut(GrainId, &[u8]) -> Result<(), io::Error> {
    |id, bytes| {
        assert_eq!(id, put(parts, bytes.to_vec()));
        Ok(())
    }
}
