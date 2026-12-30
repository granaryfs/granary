// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::lists::ordered::{OrderedBlock, tests::ordered_descriptor};
use crate::lists::tests::{
    FAIL_FIELD_RESERVATION, Parts, block, child_rows, fetch, ordered_leaf, put, sink,
};
use std::cell::Cell;
use std::convert::Infallible;
use std::io;

std::thread_local! {
    /// Forces capacity overflow at the next result buffer reservation on this thread.
    pub(super) static FAIL_VALUE_RESERVATION: Cell<bool> = const { Cell::new(false) };
}

/// Checks empty bytes and the canonical wire layout across the first leaf boundary.
#[test]
fn ordered_value_fixed_bytes() {
    // These descriptors and block IDs come from the wire fields and raw chunks.
    const EMPTY: &[u8] = &[0; 9];
    const SHORT: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x02\x01\x01\
        \xae\x5a\x32\x78\x25\x63\xe6\xaf\x76\xa0\x6f\x51\x9d\x0d\x2f\x15\
        \x06\x5f\x7e\x78\x48\xe9\xce\x28\xe7\xab\xf3\x20\xd6\xc5\x12\x29";
    const FULL: &[u8] = b"\x00\x00\x00\x00\x00\x01\x00\x00\x01\x01\
        \xbd\xa3\xf8\x83\x7e\x3e\x9b\x5b\xd4\x1a\x18\x22\xe7\x5e\x6f\xcd\
        \x14\x3c\x78\x13\x26\xde\xb9\x4a\xa0\xd9\x84\x3a\x40\xf9\x35\x43";
    const MULTI: &[u8] = b"\x00\x00\x00\x00\x00\x01\x00\x02\x01\x01\
        \x3c\x75\xc5\x40\xd1\xa0\x9f\x23\x50\x3d\xd1\x3c\x28\xf5\x14\x9a\
        \xa1\x00\xb5\x2d\x3d\xd1\xc0\xdd\x62\x62\xcd\xd7\x76\xdc\x71\xdc";
    const SHORT_ID: &str =
        "blake3:ae5a32782563e6af76a06f519d0d2f15065f7e7848e9ce28e7abf320d6c51229";
    const FULL_ID: &str = "blake3:bda3f8837e3e9b5bd41a1822e75e6fcd143c781326deb94aa0d9843a40f93543";
    const ROOT_ID: &str = "blake3:3c75c540d1a09f23503dd13c28f5149aa100b52d3dd1c0dd6262cdd776dc71dc";

    let full: Vec<_> = (0..16).flat_map(|index| [index; 4096]).collect();
    let final_chunk = [0, 0xff];
    let multi = [full.as_slice(), &final_chunk].concat();

    for (raw, descriptor, blocks) in [
        (&[][..], EMPTY, &[][..]),
        (&final_chunk, SHORT, &[SHORT_ID][..]),
        (full.as_slice(), FULL, &[FULL_ID][..]),
        (&multi, MULTI, &[FULL_ID, SHORT_ID, ROOT_ID][..]),
    ] {
        let mut parts = Parts::new();
        let mut emitted = Vec::new();
        let value = {
            let mut store = sink(&mut parts);
            RecordValue::build(raw, |id, bytes| {
                emitted.push(id.to_string());
                store(id, bytes)
            })
            .unwrap()
        };
        assert_eq!(emitted, blocks);
        assert_eq!(value.encode(), descriptor);
        let decoded = RecordValue::decode(descriptor).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(
            decoded.resolve(raw.len() as u64, fetch(&parts)).unwrap(),
            raw
        );
    }
}

/// Refuses noncanonical empty descriptors and unknown options or hash tags.
#[test]
fn ordered_value_checks_descriptor() {
    let mut bad_option = [0; 9];
    bad_option[8] = 2;
    let mut bad_hash = ordered_descriptor(1, GrainId::of(b"x"));
    bad_hash[9] = 0x7f;
    for (bytes, error) in [
        (
            [1u64.to_be_bytes().as_slice(), &[0]].concat(),
            DecodeError::Invalid {
                what: "ordered list root",
            },
        ),
        (
            ordered_descriptor(0, GrainId::of(b"x")),
            DecodeError::Invalid {
                what: "ordered list root",
            },
        ),
        (
            bad_option.to_vec(),
            DecodeError::Invalid {
                what: "ordered root presence",
            },
        ),
        (
            bad_hash,
            DecodeError::Invalid {
                what: "ordered root id",
            },
        ),
        (vec![0; 8], DecodeError::Truncated),
        (vec![0; 10], DecodeError::TrailingBytes { remaining: 1 }),
    ] {
        assert_eq!(RecordValue::decode(&bytes), Err(error.into()));
    }
}

/// Stores a neutral record value inner block with the supplied child descriptors.
fn value_inner(parts: &mut Parts, height: u8, children: &[(u64, GrainId)]) -> GrainId {
    let total = children.iter().map(|(count, _)| count).sum();
    let mut bytes = block(height, total, children.len() as u64, &child_rows(children));
    bytes[20] = 0xfd;
    put(parts, bytes)
}

/// Stores a record value leaf of sixteen full chunks.
fn full_value_leaf(parts: &mut Parts) -> GrainId {
    let chunk = [0x80; 4096];
    put(parts, ordered_leaf(0xfd, [&chunk; 16]))
}

/// Checks that the advertised byte total fixes the final chunk's exact length.
#[test]
fn ordered_value_checks_final_chunk() {
    let mut parts = Parts::new();
    let first = full_value_leaf(&mut parts);
    for (byte_len, chunk) in [(65_539, b"ab".as_slice()), (65_538, b"abc".as_slice())] {
        let last = put(&mut parts, ordered_leaf(0xfd, [chunk]));
        let root = value_inner(&mut parts, 1, &[(16, first), (1, last)]);
        let value = RecordValue::decode(&ordered_descriptor(byte_len, root)).unwrap();
        let result = value
            .resolve(byte_len, fetch(&parts))
            .map(|bytes| bytes.len());
        assert!(
            matches!(
                result,
                Err(ListReadError::Decode(ListDecodeError::Decode(
                    DecodeError::Invalid {
                        what: "record value chunk length"
                    }
                )))
            ),
            "descriptor length {byte_len} with final chunk length {}: {result:?}",
            chunk.len()
        );
    }
}

/// Refuses a short nonfinal chunk even when the total byte count matches.
#[test]
fn ordered_value_checks_nonfinal_chunk() {
    let mut parts = Parts::new();
    let full = [0x80; 4096];
    let mut rows = [full.as_slice(); 16];
    rows[3] = &full[..4095];
    let first = put(&mut parts, ordered_leaf(0xfd, rows));
    let last = put(&mut parts, ordered_leaf(0xfd, [b"abc"]));
    let root = value_inner(&mut parts, 1, &[(16, first), (1, last)]);
    let value = RecordValue::decode(&ordered_descriptor(65_538, root)).unwrap();
    let mut fetched = Vec::new();
    assert!(matches!(
        value.resolve(65_538, |id, cap| {
            fetched.push(id);
            fetch(&parts)(id, cap)
        }),
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "record value chunk length"
            }
        )))
    ));
    assert_eq!(fetched, [root, first]);
}

/// Checks the selector even on the last child, using the record value leaf fetch cap.
#[test]
fn ordered_value_checks_last_selector() {
    let mut parts = Parts::new();
    let first = full_value_leaf(&mut parts);
    let last = put(&mut parts, ordered_leaf(0xfc, [b"ab"]));
    let root = value_inner(&mut parts, 1, &[(16, first), (1, last)]);
    let value = RecordValue::decode(&ordered_descriptor(65_538, root)).unwrap();
    assert!(matches!(
        value.resolve(u64::MAX, |id, cap| {
            assert_eq!(cap, if id == root { 694 } else { 65_702 });
            Ok::<_, Infallible>(parts.get(&id))
        }),
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "ordered block selector"
            }
        )))
    ));
}

/// Refuses an absent last child even when every earlier chunk is available.
#[test]
fn ordered_value_needs_the_last_child() {
    let mut parts = Parts::new();
    let first = full_value_leaf(&mut parts);
    let last = GrainId::of(&ordered_leaf(0xfd, [b"ab"]));
    let root = value_inner(&mut parts, 1, &[(16, first), (1, last)]);
    let value = RecordValue::decode(&ordered_descriptor(65_538, root)).unwrap();
    assert!(matches!(
        value.resolve(u64::MAX, fetch(&parts)),
        Err(ListReadError::MissingPart { id }) if id == last
    ));
}

/// Verifies the complete last child's hash before decoding it.
#[test]
fn ordered_value_checks_last_hash() {
    let mut parts = Parts::new();
    let first = full_value_leaf(&mut parts);
    let mut tampered = ordered_leaf(0xfd, [b"ab"]);
    let last = GrainId::of(&tampered);
    // Leave the frame header intact so decoding would fail on the short body.
    tampered.truncate(tampered.len() - 1);
    let tampered_id = GrainId::of(&tampered);
    parts.insert(last, tampered);
    let root = value_inner(&mut parts, 1, &[(16, first), (1, last)]);
    let value = RecordValue::decode(&ordered_descriptor(65_538, root)).unwrap();
    let result = value
        .resolve(u64::MAX, fetch(&parts))
        .map(|bytes| bytes.len());
    assert!(
        matches!(result, Err(ListReadError::HashMismatch { expected, actual })
            if expected == last && actual == tampered_id),
        "{result:?}"
    );
}

/// Checks the last child's row count even when its hash matches the reference.
#[test]
fn ordered_value_checks_last_count() {
    let mut parts = Parts::new();
    let first = full_value_leaf(&mut parts);
    let last = put(&mut parts, ordered_leaf(0xfd, [b"a", b"b"]));
    let root = value_inner(&mut parts, 1, &[(16, first), (1, last)]);
    let value = RecordValue::decode(&ordered_descriptor(65_538, root)).unwrap();
    assert!(matches!(
        value.resolve(u64::MAX, fetch(&parts)),
        Err(ListReadError::TotalsMismatch { id }) if id == last
    ));
}

/// Rejects a locally well-formed root that wraps the shortest tree.
#[test]
fn ordered_value_needs_the_shortest_tree() {
    let mut parts = Parts::new();
    let first = full_value_leaf(&mut parts);
    let last = put(&mut parts, ordered_leaf(0xfd, [b"ab"]));
    let inner = value_inner(&mut parts, 1, &[(16, first), (1, last)]);
    let root = value_inner(&mut parts, 2, &[(17, inner)]);
    let value = RecordValue::decode(&ordered_descriptor(65_538, root)).unwrap();
    assert!(matches!(
        value.resolve(u64::MAX, fetch(&parts)),
        Err(ListReadError::HeightMismatch { id }) if id == root
    ));
}

/// Checks that a reservation failure after staging one leaf leaves the sink untouched.
#[test]
fn ordered_value_reserves_before_delivery() {
    let raw = vec![0x80; 65_537];
    let mut sink_calls = 0;
    FAIL_FIELD_RESERVATION.set(Some(1));
    let result = RecordValue::build(&raw, |_, _| {
        sink_calls += 1;
        Ok::<_, Infallible>(())
    });
    FAIL_FIELD_RESERVATION.set(None);
    assert_eq!(
        result,
        Err(ListBuildError::Value(
            ListEncodeError::OrderedBlockAllocationFailed
        ))
    );
    assert_eq!(sink_calls, 0);
}

/// Accepts a value at the byte limit and refuses it one byte over before fetching.
#[test]
fn ordered_value_checks_byte_limit() {
    let mut parts = Parts::new();
    let leaf = include_bytes!("../../../../fuzz/corpus/ordered_blocks_decode/one-value-leaf");
    let root = put(&mut parts, leaf.to_vec());
    let value = RecordValue::decode(&ordered_descriptor(3, root)).unwrap();
    let over_limit = value.resolve(2, |_, _| -> Result<Option<&[u8]>, Infallible> {
        panic!("one-byte-over-limit value reached fetch");
    });
    assert!(matches!(
        over_limit,
        Err(ListReadError::ValueTooLong { len: 3, max: 2 })
    ));
    assert_eq!(value.resolve(3, fetch(&parts)).unwrap(), b"abc");
}

/// Refuses 4 GiB described by five distinct blocks before requesting any of them.
#[test]
fn ordered_value_refuses_oversized_result_without_fetching() {
    let mut parts = Parts::new();
    let mut root = full_value_leaf(&mut parts);
    for (height, child_count) in [(1, 16), (2, 256), (3, 4096), (4, 65_536)] {
        root = value_inner(&mut parts, height, &[(child_count, root); 16]);
        let (_, actual_height, count) =
            OrderedBlock::<ValueChunk<'_>>::decode(&parts[&root]).unwrap();
        assert_eq!((actual_height, count), (height, child_count * 16));
    }
    assert_eq!(parts.len(), 5);
    let byte_len = 1u64 << 32;
    let max_bytes = 65_536;
    let value = RecordValue::decode(&ordered_descriptor(byte_len, root)).unwrap();
    let result = value.resolve(max_bytes, |_, _| -> Result<Option<&[u8]>, Infallible> {
        panic!("over-limit value reached fetch");
    });
    assert!(matches!(
        result,
        Err(ListReadError::ValueTooLong { len, max }) if len == byte_len && max == max_bytes
    ));
}

/// Distinguishes a result buffer reservation failure from a block decode failure.
#[test]
fn ordered_value_reports_result_reservation_failure() {
    let mut parts = Parts::new();
    let value = RecordValue::build(b"ab", sink(&mut parts)).unwrap();
    FAIL_VALUE_RESERVATION.set(true);
    let result = value.resolve(2, fetch(&parts));
    FAIL_VALUE_RESERVATION.set(false);
    assert!(matches!(
        result,
        Err(ListReadError::Decode(
            ListDecodeError::OrderedValueAllocationFailed
        ))
    ));
}

/// Preserves the first sink error and stops delivery.
#[test]
fn ordered_value_stops_at_sink_error() {
    let mut ids = Vec::new();
    let expected = full_value_leaf(&mut Parts::new());
    let raw = vec![0x80; 65_537];
    let result = RecordValue::build(&raw, |id, _| {
        ids.push(id);
        Err(io::Error::other("stop delivery"))
    });
    assert!(
        matches!(result, Err(ListBuildError::Sink(error)) if error.to_string() == "stop delivery")
    );
    assert_eq!(ids, [expected]);
}

/// Refuses invalid chunk widths when decoding a leaf without a value descriptor.
#[test]
fn ordered_value_block_checks_chunk_lengths() {
    // A later nonempty row lets the block's minimum-width check reach the empty row.
    assert!(matches!(
        OrderedBlock::<ValueChunk<'_>>::decode(&ordered_leaf(0xfd, [b"".as_slice(), b"ab"])),
        Err(ListDecodeError::Decode(DecodeError::Invalid {
            what: "record value chunk length"
        }))
    ));
    assert!(matches!(
        OrderedBlock::<ValueChunk<'_>>::decode(&ordered_leaf(0xfd, [[0; 4097]])),
        Err(ListDecodeError::Decode(DecodeError::CapExceeded {
            what: "record value chunk",
            got: 4097,
            cap: 4096
        }))
    ));
}

/// Round-trips a value of two identical full leaves at the caller's exact byte limit.
#[test]
fn ordered_value_round_trips_two_equal_full_leaves_at_exact_limit() {
    let leaf_raw: Vec<_> = (0..16u8).flat_map(|index| [index; 4096]).collect();
    let raw = [leaf_raw.as_slice(), leaf_raw.as_slice()].concat();
    assert_eq!(raw.len(), 131_072);
    let mut expected_parts = Parts::new();
    let expected_leaf_id = put(
        &mut expected_parts,
        ordered_leaf(0xfd, (0..16u8).map(|index| [index; 4096])),
    );
    let expected_root_id = value_inner(
        &mut expected_parts,
        1,
        &[(16, expected_leaf_id), (16, expected_leaf_id)],
    );
    let expected_descriptor = ordered_descriptor(131_072, expected_root_id);

    let mut parts = Parts::new();
    let mut emitted = Vec::new();
    let value = {
        let mut store = sink(&mut parts);
        RecordValue::build(&raw, |id, bytes| {
            emitted.push(id);
            store(id, bytes)
        })
        .unwrap()
    };
    assert_eq!(
        emitted,
        [expected_leaf_id, expected_leaf_id, expected_root_id]
    );
    assert_eq!(parts, expected_parts);
    assert_eq!(value.encode(), expected_descriptor);

    let decoded = RecordValue::decode(&expected_descriptor).unwrap();
    assert_eq!(decoded, value);
    let over_limit = decoded.resolve(131_071, |_, _| -> Result<Option<&[u8]>, Infallible> {
        panic!("one-byte-over-limit value reached fetch");
    });
    assert!(matches!(
        over_limit,
        Err(ListReadError::ValueTooLong {
            len: 131_072,
            max: 131_071
        })
    ));
    let mut fetched = Vec::new();
    let resolved = decoded
        .resolve(131_072, |id, cap| {
            fetched.push((id, cap));
            fetch(&parts)(id, cap)
        })
        .unwrap();
    assert_eq!(resolved, raw);
    assert_eq!(
        fetched,
        [
            (expected_root_id, 694),
            (expected_leaf_id, 65_702),
            (expected_leaf_id, 65_702),
        ]
    );
}
