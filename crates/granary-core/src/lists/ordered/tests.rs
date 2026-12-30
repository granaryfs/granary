// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::lists::tests::{
    FAIL_FIELD_RESERVATION, FAIL_RECORD_RESERVATION, FULL_LEAF, LEAF, block, child_rows,
};

#[test]
fn ordered_block_name_reservation_reports_ordered_block_error() {
    FAIL_FIELD_RESERVATION.set(Some(0));
    assert_eq!(
        OrderedBlock::<Name>::decode(LEAF).unwrap_err(),
        ListDecodeError::OrderedBlockAllocationFailed
    );
}

#[test]
fn ordered_block_encode_reports_record_reservation_failure() {
    let (block, _, _) = OrderedBlock::<Name>::decode(LEAF).unwrap();
    FAIL_RECORD_RESERVATION.set(true);
    let encoded = block.encode();
    FAIL_RECORD_RESERVATION.set(false);
    assert_eq!(encoded, Err(ListEncodeError::OrderedBlockAllocationFailed));
}

#[test]
fn ordered_block_decoder_rejects_out_of_range_heights() {
    let rows = child_rows(&[(1, GrainId::of(LEAF))]);
    for height in [16, 255] {
        assert!(matches!(
            OrderedBlock::<Name>::decode(&block(height, 1, 1, &rows)),
            Err(ListDecodeError::Decode(DecodeError::Invalid {
                what: "ordered block height"
            }))
        ));
    }
}

#[test]
fn ordered_block_decoder_rejects_seventeen_names_with_matching_total() {
    let name_row = &LEAF[38..];
    assert!(matches!(
        OrderedBlock::<Name>::decode(&block(0, 17, 17, &name_row.repeat(17))),
        Err(ListDecodeError::Decode(DecodeError::Invalid {
            what: "ordered block row count"
        }))
    ));
}

#[test]
fn ordered_block_decoder_rejects_zero_rows_with_matching_total() {
    assert!(matches!(
        OrderedBlock::<Name>::decode(&block(0, 0, 0, &[])),
        Err(ListDecodeError::Decode(DecodeError::Invalid {
            what: "ordered block row count"
        }))
    ));
}

#[test]
fn ordered_block_decoder_rejects_oversized_inner_blocks() {
    let child = GrainId::of(FULL_LEAF);
    let mut bytes = block(1, 256, 16, &child_rows(&[(16, child); 16]));
    assert!(OrderedBlock::<Name>::decode(&bytes).is_ok());
    // The extra byte is declared, so only the cap can refuse it as too large.
    bytes.push(0);
    bytes[17..19].copy_from_slice(&676u16.to_be_bytes());
    assert!(matches!(
        OrderedBlock::<Name>::decode(&bytes),
        Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
    ));
}

#[test]
fn ordered_block_encoder_rejects_seventeen_children_with_matching_total() {
    let child = OrderedChild {
        id: GrainId::of(FULL_LEAF),
        component_count: 16,
    };
    let inner = OrderedBlock::<Name>::Inner {
        height: 1,
        children: vec![child; 17],
    };
    assert_eq!(
        inner.encode(),
        Err(ListEncodeError::OrderedBlock(DecodeError::Invalid {
            what: "ordered block row count"
        }))
    );
}

#[test]
fn ordered_block_encoder_rejects_component_count_overflow() {
    let child = OrderedChild {
        id: GrainId::of(FULL_LEAF),
        component_count: 1 << 60,
    };
    let inner = OrderedBlock::<Name>::Inner {
        height: 15,
        children: vec![child; 16],
    };
    assert_eq!(inner.encode(), Err(ListEncodeError::PathCountOverflow));
}
