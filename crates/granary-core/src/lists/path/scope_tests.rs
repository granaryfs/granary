// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;

use super::*;
use crate::encoding::DecodeError;
use crate::hash::HashAlgorithm;
use crate::lists::tests::{LEAF, Parts, ordered_leaf, put, sink};
use crate::lists::{RecordScope, ScopedList, ScopedRowKind};
use crate::sheaf::push_optional_id;

const BIRTH: RecordScope =
    RecordScope::Birth(GrainId::from_parts(HashAlgorithm::Blake3, [0x91; 32]));
const NONCE: RecordScope = RecordScope::BirthNonce([0x21; 16]);
const BIRTH_ROW: &[u8] =
    include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/one-birth-path-row");
const NONCE_ROW: &[u8] =
    include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/one-nonce-path-row");
const NONCE_LEAF: &[u8] =
    include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/one-nonce-path-leaf");

/// Reads the fixture's stored parts and checks its complete-block request caps.
fn source(parts: &Parts, id: GrainId, cap: usize) -> Result<Option<&[u8]>, io::Error> {
    let bytes = parts.get(&id).map(Vec::as_slice);
    if let Some(bytes) = bytes {
        let expected = match bytes[19] {
            0 if bytes[54] == 0 => 1_048_775,
            0 => 727,
            1 if bytes[37] == 0 => 1_048_758,
            1 => 710,
            2 => return crate::lists::tests::fetch(parts)(id, cap),
            mode => panic!("unexpected block mode {mode}"),
        };
        assert_eq!(cap, expected);
    }
    Ok(bytes)
}

/// Builds fixture paths with the existing neutral-name builder.
fn path(parts: &mut Parts, components: &[&[u8]]) -> TreePath {
    tests::build(
        components
            .iter()
            .map(|name| Name::new(name.to_vec()).unwrap()),
        parts,
    )
}

/// Builds scoped blocks while leaving each row available for independent mutation.
fn list(parts: &mut Parts, scope: RecordScope, rows: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    ScopedList::build(scope, ScopedRowKind::Path, rows, sink(parts))
        .unwrap()
        .encode()
}

/// Encodes a nonce row independently of the path-row codec.
fn nonce_row(path: TreePath) -> Vec<u8> {
    let descriptor = path.encode();
    let mut row = NONCE_ROW[..36].to_vec();
    row[11..19].copy_from_slice(&(17 + descriptor.len() as u64).to_be_bytes());
    row.extend(descriptor);
    row
}

#[test]
fn path_row_codec_uses_canonical_birth_and_nonce_bytes() {
    assert_eq!(BIRTH_ROW.len(), 95);
    assert_eq!(NONCE_ROW.len(), 78);
    let path = TreePath::decode(include_bytes!(
        "../../../fuzz/corpus/ordered_blocks_decode/one-name-path"
    ))
    .unwrap();
    for (bytes, scope) in [(BIRTH_ROW, BIRTH), (NONCE_ROW, NONCE)] {
        let expected = PathRow { scope, path };
        assert_eq!(PathRow::decode(bytes), Ok(expected));
        assert_eq!(expected.encode().as_deref(), Ok(bytes));
        for end in 0..bytes.len() {
            assert!(PathRow::decode(&bytes[..end]).is_err(), "cut at {end}");
        }
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(PathRow::decode(&trailing).is_err());
    }
}

#[test]
fn path_row_codec_refuses_every_reserved_mode_and_empty_identity_or_path() {
    for mode in 2..=u8::MAX {
        let mut row = NONCE_ROW.to_vec();
        row[19] = mode;
        assert!(PathRow::decode(&row).is_err(), "mode {mode:02x}");
    }
    let mut zero = NONCE_ROW.to_vec();
    zero[20..36].fill(0);
    assert!(PathRow::decode(&zero).is_err());
    let mut wrong_hash = BIRTH_ROW.to_vec();
    wrong_hash[20] = 0;
    assert!(PathRow::decode(&wrong_hash).is_err());
    assert!(PathRow::decode(&nonce_row(TreePath::default())).is_err());
    for (scope, path) in [
        (NONCE, TreePath::default()),
        (
            RecordScope::BirthNonce([0; 16]),
            TreePath::decode(&NONCE_ROW[36..]).unwrap(),
        ),
        (
            RecordScope::Inventory([0x21; 16]),
            TreePath::decode(&NONCE_ROW[36..]).unwrap(),
        ),
    ] {
        assert!(PathRow { scope, path }.encode().is_err());
    }
}

#[test]
fn path_scope_checks_the_rooted_a_fixture_and_proof_before_fetch() {
    let mut parts = Parts::new();
    let leaf = put(&mut parts, NONCE_LEAF.to_vec());
    let name = put(&mut parts, LEAF.to_vec());
    let mut descriptor = 1u64.to_be_bytes().to_vec();
    push_optional_id(&mut descriptor, Some(&leaf));
    let grant_scope = descriptor.as_slice();

    // The caller's proof fixture distinguishes inclusion, purpose, active state and expiry.
    for (grant, rooted, purpose, active, expiry_proved, expected_ok) in [
        (1, true, 3, true, true, true),
        (2, true, 3, true, true, false),
        (1, false, 3, true, true, false),
        (1, true, 6, true, true, false),
        (1, true, 3, false, true, false),
        (1, true, 3, true, false, false),
    ] {
        let mut proved = false;
        let mut fetched = Vec::new();
        let result = verify_path_scope(
            NONCE,
            &descriptor,
            1,
            1,
            |scope, list| {
                proved = true;
                scope == NONCE
                    && list == grant_scope
                    && grant == 1
                    && rooted
                    && purpose == 3
                    && active
                    && expiry_proved
            },
            |id, cap| {
                fetched.push(id);
                source(&parts, id, cap)
            },
        );
        assert_eq!(result.is_ok(), expected_ok);
        assert!(proved);
        assert_eq!(
            fetched,
            if expected_ok {
                vec![leaf, name]
            } else {
                vec![]
            }
        );
    }

    let mut different_list = descriptor.clone();
    different_list[41] ^= 1;
    assert!(
        verify_path_scope(
            NONCE,
            &different_list,
            1,
            1,
            |scope, list| scope == NONCE && list == grant_scope,
            |id, _| -> Result<Option<&[u8]>, io::Error> {
                panic!("fetched {id} under a foreign list")
            },
        )
        .is_err()
    );
}

#[test]
fn path_row_codec_preserves_every_accepted_single_byte_mutation() {
    for base in [BIRTH_ROW, NONCE_ROW] {
        for offset in 0..base.len() {
            for byte in 0..=u8::MAX {
                let mut bytes = base.to_vec();
                bytes[offset] = byte;
                if let Ok(row) = PathRow::decode(&bytes) {
                    assert_eq!(
                        row.encode().as_deref(),
                        Ok(bytes.as_slice()),
                        "offset {offset}, byte {byte}"
                    );
                }
            }
        }
    }
}

#[test]
fn path_scope_checks_row_and_component_limits_before_their_first_fetch() {
    let mut parts = Parts::new();
    let repeated = path(&mut parts, &[b"a", b"a"]);
    let descriptor = list(&mut parts, NONCE, [nonce_row(repeated)]);
    let leaf = GrainId::from_bytes(&descriptor[9..]).unwrap();
    for (rows, components, expected_visits) in [(1, 2, 2), (0, 2, 0), (1, 1, 1)] {
        let mut fetched = Vec::new();
        let result = verify_path_scope(
            NONCE,
            &descriptor,
            rows,
            components,
            |_, _| true,
            |id, cap| {
                fetched.push(id);
                source(&parts, id, cap)
            },
        );
        match (rows, components) {
            (0, _) => assert!(matches!(
                result,
                Err(ListReadError::TooManyRows { count: 1, max: 0 })
            )),
            (_, 1) => assert!(matches!(
                result,
                Err(ListReadError::TooManyRows { count: 2, max: 1 })
            )),
            _ => assert!(result.is_ok(), "{result:?}"),
        }
        assert_eq!(fetched.len(), expected_visits);
        if let Some(first) = fetched.first() {
            assert_eq!(*first, leaf);
        }
    }
    assert!(matches!(
        verify_path_scope(
            NONCE,
            &[0; 9],
            1,
            1,
            |_, _| true,
            |id, cap| source(&parts, id, cap)
        ),
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "empty grant path list"
            }
        )))
    ));
}

#[test]
fn path_scope_binds_each_row_to_the_block_scope() {
    for (scope, wrong, good) in [(NONCE, BIRTH_ROW, NONCE_ROW), (BIRTH, NONCE_ROW, BIRTH_ROW)] {
        let mut parts = Parts::new();
        put(&mut parts, LEAF.to_vec());
        let valid = list(&mut parts, scope, [good.to_vec()]);
        assert!(
            verify_path_scope(
                scope,
                &valid,
                1,
                1,
                |_, _| true,
                |id, cap| source(&parts, id, cap)
            )
            .is_ok()
        );
        let mut foreign = good.to_vec();
        foreign[21] ^= 1;
        for bytes in [wrong, foreign.as_slice()] {
            let invalid = list(&mut parts, scope, [bytes.to_vec()]);
            assert!(matches!(
                verify_path_scope(
                    scope,
                    &invalid,
                    1,
                    1,
                    |_, _| true,
                    |id, cap| source(&parts, id, cap)
                ),
                Err(ListReadError::Decode(ListDecodeError::Decode(
                    DecodeError::Invalid {
                        what: "grant path row scope"
                    }
                )))
            ));
        }
    }
}

#[test]
fn path_scope_distinguishes_component_prefixes_duplicates_and_order() {
    let mut parts = Parts::new();
    let a = path(&mut parts, &[b"a"]);
    let ab = path(&mut parts, &[b"ab"]);
    let az = path(&mut parts, &[b"a", b"z"]);
    for (paths, error) in [
        ([a, ab], None),
        ([az, ab], None),
        ([az, a], Some("nested grant path")),
        ([a, a], Some("duplicate scoped row")),
        ([a, az], Some("nested grant path")),
        ([ab, az], Some("scoped row order")),
    ] {
        let descriptor = list(&mut parts, NONCE, paths.map(nonce_row));
        let result = verify_path_scope(
            NONCE,
            &descriptor,
            2,
            2,
            |_, _| true,
            |id, cap| source(&parts, id, cap),
        );
        match error {
            None => assert!(result.is_ok(), "{result:?}"),
            Some(expected) => assert!(
                matches!(result, Err(ListReadError::Decode(ListDecodeError::Decode(
                DecodeError::Invalid { what }
            ))) if what == expected),
                "{result:?}"
            ),
        }
    }
}

#[test]
fn path_rows_refuse_reserved_fields_directly_and_through_the_grant_reader() {
    let mut parts = Parts::new();
    put(&mut parts, LEAF.to_vec());
    for (base, scope, option_at, hash_at) in
        [(BIRTH_ROW, BIRTH, 61, 20), (NONCE_ROW, NONCE, 44, 45)]
    {
        for (offset, valid) in [
            (19, vec![0, 1]),
            (option_at, vec![1]),
            (hash_at, vec![1]),
            (option_at + 1, vec![1]),
        ] {
            for value in 0..=u8::MAX {
                if valid.contains(&value) {
                    continue;
                }
                let mut bytes = base.to_vec();
                bytes[offset] = value;
                assert!(
                    PathRow::decode(&bytes).is_err(),
                    "offset {offset}, value {value}"
                );
                let descriptor = list(&mut parts, scope, [bytes]);
                assert!(
                    verify_path_scope(
                        scope,
                        &descriptor,
                        1,
                        1,
                        |_, _| true,
                        |id, cap| source(&parts, id, cap)
                    )
                    .is_err(),
                    "offset {offset}, value {value}"
                );
            }
        }
    }
}

#[test]
fn path_row_framing_and_size_are_strict() {
    for base in [BIRTH_ROW, NONCE_ROW] {
        for (offset, value) in [
            (0, 0),
            (8, 0x1a),
            (9, 1),
            (9, 2),
            (10, 0),
            (10, 0xff),
            (18, 0xff),
        ] {
            let mut bytes = base.to_vec();
            bytes[offset] = value;
            assert!(
                PathRow::decode(&bytes).is_err(),
                "offset {offset}, value {value}"
            );
        }
        let mut trailing = base.to_vec();
        trailing.push(0);
        trailing[18] += 1;
        assert!(PathRow::decode(&trailing).is_err());
    }
    let mut oversized = BIRTH_ROW.to_vec();
    oversized.push(0);
    oversized[18] += 1;
    assert!(matches!(
        PathRow::decode(&oversized),
        Err(ListDecodeError::Record(
            crate::encoding::record::RecordDecodeError::TooLarge
        ))
    ));
    crate::lists::tests::FAIL_RECORD_RESERVATION.set(true);
    assert!(matches!(
        PathRow::decode(NONCE_ROW).unwrap().encode(),
        Err(ListEncodeError::OrderedBlockAllocationFailed)
    ));
}

#[test]
fn path_rows_accept_nonce_with_zero_bytes_and_refuse_empty_birth_paths() {
    let path = PathRow::decode(NONCE_ROW).unwrap().path;
    let mut id = [0; 16];
    id[15] = 1;
    let row = PathRow {
        scope: RecordScope::BirthNonce(id),
        path,
    };
    assert_eq!(PathRow::decode(&row.encode().unwrap()), Ok(row));
    assert!(
        PathRow {
            scope: BIRTH,
            path: TreePath::default()
        }
        .encode()
        .is_err()
    );
    let mut empty = BIRTH_ROW[..53].to_vec();
    empty.extend([0; 9]);
    empty[18] = 43;
    assert!(PathRow::decode(&empty).is_err());
    for (scope, bytes) in [(BIRTH, empty), (NONCE, nonce_row(TreePath::default()))] {
        let mut parts = Parts::new();
        let descriptor = list(&mut parts, scope, [bytes]);
        assert!(
            verify_path_scope(
                scope,
                &descriptor,
                1,
                1,
                |_, _| true,
                |id, cap| source(&parts, id, cap)
            )
            .is_err()
        );
    }
}

#[test]
fn path_scope_validates_suffixes_and_allows_long_repeated_components() {
    let mut parts = Parts::new();
    let long = path(&mut parts, &vec![&[b'a'; 255][..]; 65]);
    let descriptor = list(&mut parts, NONCE, [nonce_row(long)]);
    assert!(
        verify_path_scope(
            NONCE,
            &descriptor,
            1,
            65,
            |_, _| true,
            |id, cap| source(&parts, id, cap)
        )
        .is_ok()
    );
    assert!(matches!(
        verify_path_scope(
            NONCE,
            &descriptor,
            1,
            64,
            |_, _| true,
            |id, cap| source(&parts, id, cap)
        ),
        Err(ListReadError::TooManyRows { count: 65, max: 64 })
    ));

    // The first component decides order; the invalid seventeenth component must still be read.
    let first = path(&mut parts, &[b"a"]);
    let after = path(&mut parts, &[b"zz"]);
    let prefix = path(&mut parts, &[b"z"]);
    let invalid = put(&mut parts, ordered_leaf(0xfc, [b"\0\0\0\0\0\0\0\x01/"]));
    let full = path(&mut parts, &vec![&b"z"[..]; 16]).root().unwrap();
    let root = put(
        &mut parts,
        crate::lists::tests::block(
            1,
            17,
            2,
            &crate::lists::tests::child_rows(&[(16, full), (1, invalid)]),
        ),
    );
    let bad = tests::descriptor(17, root);
    for paths in [[first, bad], [after, bad], [prefix, bad], [bad, bad]] {
        let descriptor = list(&mut parts, NONCE, paths.map(nonce_row));
        assert!(matches!(
            verify_path_scope(
                NONCE,
                &descriptor,
                2,
                17,
                |_, _| true,
                |id, cap| source(&parts, id, cap)
            ),
            Err(ListReadError::Decode(ListDecodeError::Name(_)))
        ));
    }
}

#[test]
fn path_scope_checks_names_before_ordering() {
    let mut parts = Parts::new();
    let good = path(&mut parts, &[b"z"]);
    let invalid = put(&mut parts, ordered_leaf(0xfc, [b"\0\0\0\0\0\0\0\x01/"]));
    let descriptor = list(
        &mut parts,
        NONCE,
        [nonce_row(good), nonce_row(tests::descriptor(1, invalid))],
    );
    assert!(matches!(
        verify_path_scope(
            NONCE,
            &descriptor,
            2,
            1,
            |_, _| true,
            |id, cap| source(&parts, id, cap)
        ),
        Err(ListReadError::Decode(ListDecodeError::Name(_)))
    ));
}

/// Names are read again for the comparison, and a failure there is not an order.
#[test]
fn path_scope_reports_a_missing_name_in_the_comparison() {
    let mut parts = Parts::new();
    let descending = [&b"b"[..], b"a"].map(|name| path(&mut parts, &[name]));
    let [b, a] = descending.map(|path| path.root().unwrap());
    let descriptor = list(&mut parts, NONCE, descending.map(nonce_row));
    let leaf = GrainId::from_bytes(&descriptor[9..]).unwrap();
    let reads = [leaf, b, a, b, a];
    for (missing_at, &missing) in reads.iter().enumerate() {
        let mut fetched = Vec::new();
        let result = verify_path_scope(
            NONCE,
            &descriptor,
            2,
            1,
            |_, _| true,
            |id, cap| {
                fetched.push(id);
                if fetched.len() > missing_at {
                    return Ok(None);
                }
                source(&parts, id, cap)
            },
        );
        assert!(
            matches!(result, Err(ListReadError::MissingPart { id }) if id == missing),
            "read {missing_at}: {result:?}"
        );
        assert_eq!(fetched, reads[..=missing_at]);
    }
}

#[test]
fn path_scope_checks_the_last_leaf_and_the_order_across_its_boundary() {
    let mut parts = Parts::new();
    let first: Vec<_> = (b'a'..=b'p')
        .map(|name| nonce_row(path(&mut parts, &[&[name]])))
        .collect();
    let last = nonce_row(path(&mut parts, &[b"q"]));
    let final_leaf = list(&mut parts, NONCE, [last.clone()]);
    let id = GrainId::from_bytes(&final_leaf[9..]).unwrap();
    let descriptor = list(
        &mut parts,
        NONCE,
        first.iter().cloned().chain([last.clone()]),
    );
    let read = |descriptor: &[u8], parts: &Parts| {
        verify_path_scope(
            NONCE,
            descriptor,
            17,
            1,
            |_, _| true,
            |id, cap| source(parts, id, cap),
        )
    };
    assert!(read(&descriptor, &parts).is_ok());
    let leaf = parts.remove(&id).unwrap();
    assert!(
        matches!(read(&descriptor, &parts), Err(ListReadError::MissingPart { id: missing }) if missing == id)
    );

    let mut foreign = leaf.clone();
    foreign[20] ^= 1;
    let foreign_id = put(&mut parts, foreign.clone());
    parts.insert(id, foreign);
    assert!(matches!(read(&descriptor, &parts),
        Err(ListReadError::HashMismatch { expected, actual }) if (expected, actual) == (id, foreign_id)
    ));

    let root = GrainId::from_bytes(&descriptor[9..]).unwrap();
    let mut foreign_root = parts[&root].clone();
    let last_id_at = foreign_root.len() - 33;
    foreign_root[last_id_at..].copy_from_slice(&foreign_id.to_bytes());
    let foreign_root_id = put(&mut parts, foreign_root);
    let mut wrong_scope = descriptor.clone();
    wrong_scope[9..].copy_from_slice(&foreign_root_id.to_bytes());
    assert!(matches!(
        read(&wrong_scope, &parts),
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "ordered block scope"
            }
        )))
    ));

    let duplicate = list(
        &mut parts,
        NONCE,
        first.iter().cloned().chain([first.last().unwrap().clone()]),
    );
    assert!(matches!(
        read(&duplicate, &parts),
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "duplicate scoped row"
            }
        )))
    ));
}
