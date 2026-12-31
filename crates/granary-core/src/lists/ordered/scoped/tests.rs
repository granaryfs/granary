// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::super::{OrderedBlock, RecordDecodeError, tests::ordered_descriptor};
use super::*;
use crate::lists::tests::{
    FAIL_ROW_RESERVATION, LEAF, Parts, block, child_rows, ordered_leaf, put, sink,
};
use crate::manifest::Name;
use std::io;

const NONCE: [u8; 16] = [0x73; 16];

/// Independent wire bytes, representative selector and exact block caps for one record scope.
struct ScopeFixture {
    scope: RecordScope,
    wire: Vec<u8>,
    kind: ScopedRowKind,
    selector: u8,
    leaf_cap: usize,
    inner_cap: usize,
}

/// Returns independent fixtures for all three record scopes with literal cap values.
fn scope_fixtures() -> [ScopeFixture; 3] {
    let birth = GrainId::of(b"birth");
    [
        ScopeFixture {
            scope: RecordScope::Birth(birth),
            wire: [[0].as_slice(), &birth.to_bytes()].concat(),
            kind: ScopedRowKind::Grant,
            selector: 0x70,
            leaf_cap: 1_048_775,
            inner_cap: 727,
        },
        ScopeFixture {
            scope: RecordScope::BirthNonce(NONCE),
            wire: [[1].as_slice(), &NONCE].concat(),
            kind: ScopedRowKind::Setting,
            selector: 0x7c,
            leaf_cap: 1_048_758,
            inner_cap: 710,
        },
        ScopeFixture {
            scope: RecordScope::Inventory(NONCE),
            wire: [[3].as_slice(), &NONCE].concat(),
            kind: ScopedRowKind::CustodyMember,
            selector: 0xfb,
            leaf_cap: 1_048_758,
            inner_cap: 710,
        },
    ]
}

/// Inserts independently supplied scope bytes before the selector in a fixture block.
fn scoped_block(mut bytes: Vec<u8>, scope: &[u8], selector: u8) -> Vec<u8> {
    bytes[19] = scope[0];
    bytes[20] = selector;
    bytes.splice(20..20, scope[1..].iter().copied());
    let body_len = (bytes.len() - 19) as u64;
    bytes[11..19].copy_from_slice(&body_len.to_be_bytes());
    bytes
}

/// Uses the fixture row as its own test key.
fn key<F>(bytes: &[u8], _: &mut F) -> Result<(u8, u8), ListReadError<io::Error>> {
    match bytes {
        [key] => Ok((*key, *key)),
        _ => Err(ListReadError::Decode(
            DecodeError::Invalid {
                what: "fixture key width",
            }
            .into(),
        )),
    }
}

/// Uses a two-byte big-endian fixture row as its own test key.
fn key_u16<F>(bytes: &[u8], _: &mut F) -> Result<(u16, u16), ListReadError<io::Error>> {
    match bytes {
        [hi, lo] => {
            let value = u16::from_be_bytes([*hi, *lo]);
            Ok((value, value))
        }
        _ => Err(ListReadError::Decode(
            DecodeError::Invalid {
                what: "fixture key width",
            }
            .into(),
        )),
    }
}

#[test]
fn scoped_modes_and_selectors_match_independent_leaf_bytes() {
    let [birth, nonce, inventory] = scope_fixtures();
    let cases = [
        (
            birth.scope,
            birth.wire.as_slice(),
            birth.kind,
            birth.selector,
            birth.leaf_cap,
        ),
        (
            birth.scope,
            birth.wire.as_slice(),
            ScopedRowKind::ProjectionRoot,
            0xfe,
            birth.leaf_cap,
        ),
        (
            nonce.scope,
            nonce.wire.as_slice(),
            nonce.kind,
            nonce.selector,
            nonce.leaf_cap,
        ),
        (
            nonce.scope,
            nonce.wire.as_slice(),
            ScopedRowKind::Path,
            0x84,
            nonce.leaf_cap,
        ),
        (
            inventory.scope,
            inventory.wire.as_slice(),
            inventory.kind,
            inventory.selector,
            inventory.leaf_cap,
        ),
    ];
    for (scope, wire, kind, selector, expected_cap) in cases {
        let leaf = scoped_block(ordered_leaf(selector, [[42]]), wire, selector);
        let id = GrainId::of(&leaf);
        let mut deliveries = 0;
        let list = ScopedList::build(scope, kind, [vec![42]], |actual, bytes| {
            deliveries += 1;
            assert_eq!(actual, id);
            assert_eq!(bytes, leaf);
            Ok::<_, io::Error>(())
        })
        .unwrap();
        assert_eq!(deliveries, 1);
        assert_eq!(list.encode(), ordered_descriptor(1, id));
        let list = ScopedList::decode(&ordered_descriptor(1, id), scope, kind).unwrap();
        let mut fetches = 0;
        let result = list
            .rows(
                1,
                |actual, cap| {
                    fetches += 1;
                    assert_eq!(actual, id);
                    assert_eq!(cap, expected_cap);
                    Ok(Some(leaf.as_slice()))
                },
                key,
                |a, b, _| Ok(a.cmp(b)),
            )
            .unwrap()
            .collect::<Result<Vec<_>, _>>();
        assert_eq!(result.unwrap(), [42]);
        assert_eq!(fetches, 1);
    }
}

#[test]
fn scoped_list_checks_each_child_before_yielding_its_rows() {
    let scope = [[1].as_slice(), &NONCE].concat();
    let foreign = [[1].as_slice(), &[0x74; 16]].concat();
    let tag = 0x70;
    let mut parts = Parts::new();
    let first = put(
        &mut parts,
        scoped_block(ordered_leaf(tag, (0..16).map(|n| [n])), &scope, tag),
    );
    let tail = put(
        &mut parts,
        scoped_block(ordered_leaf(tag, [[32]]), &scope, tag),
    );
    for (bytes, expected) in [
        (
            scoped_block(ordered_leaf(tag, (16..32).map(|n| [n])), &foreign, tag),
            "ordered block scope",
        ),
        (
            scoped_block(ordered_leaf(tag, (16..32).map(|n| [n])), &scope, 0x7c),
            "ordered block selector",
        ),
        (
            scoped_block(block(1, 16, 1, &child_rows(&[(16, first)])), &scope, tag),
            "height",
        ),
        (
            scoped_block(ordered_leaf(tag, (16..31).map(|n| [n])), &scope, tag),
            "totals",
        ),
        (
            scoped_block(
                ordered_leaf(tag, std::iter::once([15]).chain((17..32).map(|n| [n]))),
                &scope,
                tag,
            ),
            "duplicate scoped row",
        ),
        (
            scoped_block(
                ordered_leaf(tag, std::iter::once([14]).chain((17..32).map(|n| [n]))),
                &scope,
                tag,
            ),
            "scoped row order",
        ),
        (vec![], "missing"),
        (vec![0xff], "hash"),
    ] {
        assert_child_refused(&mut parts, &scope, first, tail, &bytes, expected);
    }
}

/// Refuses wrong-scope and wrong-selector inner children at height one in a height-two tree.
#[test]
fn scoped_list_refuses_wrong_scope_and_selector_on_inner_children() {
    let scope = [[1].as_slice(), &NONCE].concat();
    let foreign = [[1].as_slice(), &[0x74; 16]].concat();
    let tag = 0x70;
    let mut parts = Parts::new();
    let leaves: Vec<_> = (0u16..16)
        .map(|chunk| {
            let start = chunk * 16;
            let leaf = scoped_block(
                ordered_leaf(tag, (start..start + 16).map(u16::to_be_bytes)),
                &scope,
                tag,
            );
            (16, put(&mut parts, leaf))
        })
        .collect();
    let tail_leaf = put(
        &mut parts,
        scoped_block(ordered_leaf(tag, [256u16.to_be_bytes()]), &scope, tag),
    );
    let tail_inner = put(
        &mut parts,
        scoped_block(block(1, 1, 1, &child_rows(&[(1, tail_leaf)])), &scope, tag),
    );

    let valid_inner = put(
        &mut parts,
        scoped_block(block(1, 256, 16, &child_rows(&leaves)), &scope, tag),
    );
    let valid_root = put(
        &mut parts,
        scoped_block(
            block(
                2,
                257,
                2,
                &child_rows(&[(256, valid_inner), (1, tail_inner)]),
            ),
            &scope,
            tag,
        ),
    );
    let valid_rows: Vec<u16> = ScopedList::decode(
        &ordered_descriptor(257, valid_root),
        RecordScope::BirthNonce(NONCE),
        ScopedRowKind::Grant,
    )
    .unwrap()
    .rows(
        257,
        |id, _| Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice)),
        key_u16,
        |a, b, _| Ok(a.cmp(b)),
    )
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
    assert_eq!(valid_rows, (0u16..257).collect::<Vec<_>>());

    for (bad_scope, bad_selector, expected) in [
        (foreign.as_slice(), tag, "ordered block scope"),
        (scope.as_slice(), 0x7c, "ordered block selector"),
    ] {
        let bad_inner = put(
            &mut parts,
            scoped_block(
                block(1, 256, 16, &child_rows(&leaves)),
                bad_scope,
                bad_selector,
            ),
        );
        assert_inner_child_refused(&mut parts, &scope, bad_inner, tail_inner, expected);
    }
}

/// Verifies that a bad height-one inner child yields one refusal before any leaf or sibling fetch.
#[track_caller]
fn assert_inner_child_refused(
    parts: &mut Parts,
    scope: &[u8],
    bad_inner: GrainId,
    tail_inner: GrainId,
    expected: &str,
) {
    let root = put(
        parts,
        scoped_block(
            block(2, 257, 2, &child_rows(&[(256, bad_inner), (1, tail_inner)])),
            scope,
            0x70,
        ),
    );
    let list = ScopedList::decode(
        &ordered_descriptor(257, root),
        RecordScope::BirthNonce(NONCE),
        ScopedRowKind::Grant,
    )
    .unwrap();
    let mut fetches = Vec::new();
    let mut rows = list
        .rows(
            257,
            |id, cap| {
                fetches.push((id, cap));
                Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice))
            },
            key_u16,
            |a, b, _| Ok(a.cmp(b)),
        )
        .unwrap();
    let error = rows.next().unwrap().expect_err(expected);
    assert!(
        matches!(
            error,
            ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid {
                what: actual
            })) if actual == expected
        ),
        "{expected}: {error:?}"
    );
    assert!(rows.next().is_none(), "walk continued after {expected}");
    drop(rows);
    assert_eq!(fetches, [(root, 710), (bad_inner, 710)]);
}

/// Verifies that a bad middle child yields one refusal and leaves its sibling unread.
#[track_caller]
fn assert_child_refused(
    parts: &mut Parts,
    scope: &[u8],
    first: GrainId,
    tail: GrainId,
    bytes: &[u8],
    expected: &str,
) {
    let child = if expected == "missing" || expected == "hash" {
        GrainId::of(b"absent")
    } else {
        put(parts, bytes.to_vec())
    };
    let root = put(
        parts,
        scoped_block(
            block(
                1,
                33,
                3,
                &child_rows(&[(16, first), (16, child), (1, tail)]),
            ),
            scope,
            0x70,
        ),
    );
    let list = ScopedList::decode(
        &ordered_descriptor(33, root),
        RecordScope::BirthNonce(NONCE),
        ScopedRowKind::Grant,
    )
    .unwrap();
    let mut fetches = Vec::new();
    let mut rows = list
        .rows(
            33,
            |id, cap| {
                fetches.push((id, cap));
                Ok(if id == child && expected == "hash" {
                    Some(bytes)
                } else {
                    parts.get(&id).map(Vec::as_slice)
                })
            },
            key,
            |a, b, _| Ok(a.cmp(b)),
        )
        .unwrap();
    for n in 0..16 {
        assert_eq!(rows.next().unwrap().unwrap(), n);
    }
    let error = rows.next().unwrap().expect_err(expected);
    match expected {
        "missing" => assert!(matches!(error, ListReadError::MissingPart { id } if id == child)),
        "hash" => assert!(
            matches!(error, ListReadError::HashMismatch { expected: id, .. } if id == child)
        ),
        "height" => {
            assert!(matches!(error, ListReadError::HeightMismatch { id } if id == child));
        }
        "totals" => {
            assert!(matches!(error, ListReadError::TotalsMismatch { id } if id == child));
        }
        what => assert!(
            matches!(error, ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid { what: actual })) if actual == what),
            "{error:?}"
        ),
    }
    assert!(rows.next().is_none(), "walk continued after {expected}");
    drop(rows);
    assert_eq!(
        fetches,
        [(root, 710), (first, 1_048_758), (child, 1_048_758)]
    );
}

/// Refuses a hashed leaf at an expected inner height before calling the caller's row decoder.
#[test]
fn scoped_list_checks_root_height_before_yielding_rows() {
    let wire = [[1].as_slice(), &NONCE].concat();
    let leaf = scoped_block(ordered_leaf(0x70, (0..16).map(|n| [n])), &wire, 0x70);
    let first = GrainId::of(&leaf);
    let list = ScopedList::decode(
        &ordered_descriptor(17, first),
        RecordScope::BirthNonce(NONCE),
        ScopedRowKind::Grant,
    )
    .unwrap();
    let mut rows = list
        .rows(
            17,
            |id, _| Ok((id == first).then_some(leaf.as_slice())),
            |_, _| -> Result<(u8, u8), ListReadError<io::Error>> {
                panic!("row decoder ran for a root with the wrong height");
            },
            |a, b, _| Ok(a.cmp(b)),
        )
        .unwrap();
    assert!(matches!(rows.next(), Some(Err(ListReadError::HeightMismatch { id })) if id == first));
    assert!(rows.next().is_none());
}

/// Covers the complete selector table and reserves the all-zero scoped identities on decode and build.
#[test]
fn scoped_selector_matrix_is_exact() {
    use ScopedRowKind::{CustodyMember, Grant, Path, ProjectionRoot, Setting};
    const BAD_KIND: Option<&str> = Some("scoped list row kind");
    const BAD_ID: Option<&str> = Some("scoped list identity");
    let empty = [0; 9];
    for (scope, refusals) in [
        (
            RecordScope::Birth(GrainId::of(b"birth")),
            [None, None, None, BAD_KIND, None],
        ),
        (
            RecordScope::BirthNonce(NONCE),
            [None, None, None, BAD_KIND, BAD_KIND],
        ),
        (
            RecordScope::Inventory(NONCE),
            [BAD_KIND, BAD_KIND, BAD_KIND, None, BAD_KIND],
        ),
        (
            RecordScope::BirthNonce([0; 16]),
            [BAD_ID, BAD_ID, BAD_ID, BAD_KIND, BAD_KIND],
        ),
        (
            RecordScope::Inventory([0; 16]),
            [BAD_KIND, BAD_KIND, BAD_KIND, BAD_ID, BAD_KIND],
        ),
    ] {
        for (selector, refusal) in [Grant, Setting, Path, CustodyMember, ProjectionRoot]
            .into_iter()
            .zip(refusals)
        {
            let decoded = ScopedList::decode(&empty, scope, selector);
            let mut deliveries = 0;
            let built = ScopedList::build(scope, selector, [vec![1]], |_, _| {
                assert!(
                    refusal.is_none(),
                    "invalid scope/selector reached sink for {scope:?} {selector:?}"
                );
                deliveries += 1;
                Ok::<_, io::Error>(())
            });
            match refusal {
                None => {
                    assert_eq!(
                        decoded.unwrap().encode(),
                        empty,
                        "decode {scope:?} {selector:?}"
                    );
                    assert!(built.is_ok(), "build {scope:?} {selector:?}");
                    assert_eq!(deliveries, 1, "build deliveries {scope:?} {selector:?}");
                }
                Some(what) => {
                    assert!(
                        matches!(
                            decoded,
                            Err(ListDecodeError::Decode(DecodeError::Invalid { what: actual }))
                                if actual == what
                        ),
                        "decode {scope:?} {selector:?}: {decoded:?}"
                    );
                    assert!(
                        matches!(
                            built,
                            Err(ListBuildError::Value(ListEncodeError::OrderedBlock(
                                DecodeError::Invalid { what: actual }
                            ))) if actual == what
                        ),
                        "build {scope:?} {selector:?}: {built:?}"
                    );
                    assert_eq!(deliveries, 0);
                }
            }
        }
    }
}

/// Refuses empty and overwide rows during build while accepting the exact maximum width.
#[test]
fn scoped_list_build_checks_row_width() {
    for row in [vec![], vec![0; 65_537]] {
        let len = row.len();
        let result = ScopedList::build(
            RecordScope::BirthNonce(NONCE),
            ScopedRowKind::Grant,
            [row],
            |_, _| -> Result<(), io::Error> {
                panic!("invalid row of {len} bytes reached sink");
            },
        );
        assert!(
            matches!(
                result,
                Err(ListBuildError::Value(ListEncodeError::OrderedBlock(
                    DecodeError::Invalid {
                        what: "scoped row length"
                    }
                )))
            ),
            "row len {len}: {result:?}"
        );
    }
    let mut parts = Parts::new();
    let max_row = vec![0x5a; 65_536];
    let list = ScopedList::build(
        RecordScope::BirthNonce(NONCE),
        ScopedRowKind::Grant,
        [max_row.clone()],
        sink(&mut parts),
    )
    .unwrap();
    let rows: Vec<Vec<u8>> = list
        .rows(
            1,
            |id, _| Ok::<_, io::Error>(parts.get(&id).map(Vec::as_slice)),
            |bytes, _| Ok((bytes.to_vec(), ())),
            |a, b, _| Ok(a.cmp(b)),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows, [max_row]);
}

/// Refuses counts above the caller's bound without any fetch or row callback.
#[test]
fn scoped_limit_applies_before_the_first_fetch() {
    let id = GrainId::of(b"never fetched");
    let list = ScopedList::decode(
        &ordered_descriptor(2, id),
        RecordScope::BirthNonce(NONCE),
        ScopedRowKind::Grant,
    )
    .unwrap();
    let result = list.rows(
        1,
        |_, _| -> Result<Option<&[u8]>, io::Error> {
            panic!("fetched a block above the row limit");
        },
        key,
        |a, b, _| Ok(a.cmp(b)),
    );
    assert!(matches!(
        result,
        Err(ListReadError::TooManyRows { count: 2, max: 1 })
    ));
}

/// Distinguishes the exact leaf and inner caps, including 33-byte and 16-byte scope bytes.
#[test]
fn scoped_block_caps_and_row_width_are_exact() {
    for ScopeFixture {
        scope,
        wire,
        kind,
        selector,
        leaf_cap,
        inner_cap,
    } in scope_fixtures()
    {
        let format = BlockFormat::scoped(scope, kind).unwrap();
        for (block_bytes, cap) in [
            (
                scoped_block(
                    ordered_leaf(selector, (0..16).map(|n| vec![n; 65_536])),
                    &wire,
                    selector,
                ),
                leaf_cap,
            ),
            (
                scoped_block(
                    block(1, 256, 16, &child_rows(&[(16, GrainId::of(LEAF)); 16])),
                    &wire,
                    selector,
                ),
                inner_cap,
            ),
        ] {
            assert_eq!(block_bytes.len(), cap, "{scope:?}");
            assert!(
                OrderedBlock::<ScopedRow>::decode_with_format(&block_bytes, format).is_ok(),
                "{scope:?} cap {cap}"
            );
            let mut over = block_bytes;
            over.push(0);
            let len = (over.len() - 19) as u64;
            over[11..19].copy_from_slice(&len.to_be_bytes());
            assert!(
                matches!(
                    OrderedBlock::<ScopedRow>::decode_with_format(&over, format),
                    Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
                ),
                "{scope:?} over cap {cap}"
            );
        }
        let overwide = scoped_block(ordered_leaf(selector, [vec![0; 65_537]]), &wire, selector);
        assert!(matches!(
            OrderedBlock::<ScopedRow>::decode_with_format(&overwide, format),
            Err(ListDecodeError::Decode(DecodeError::CapExceeded {
                got: 65_537,
                cap: 65_536,
                ..
            }))
        ));
    }
}

/// Reads a full 16-child inner block through `ScopedList::rows` and checks inner and leaf fetch caps for every scope.
#[test]
fn scoped_rows_enforces_exact_inner_and_leaf_fetch_caps_for_every_scope() {
    for ScopeFixture {
        scope,
        wire,
        kind,
        selector,
        leaf_cap,
        inner_cap,
    } in scope_fixtures()
    {
        let mut parts = Parts::new();
        let mut children = Vec::new();
        for chunk in 0u8..16 {
            let start = chunk * 16;
            let leaf = scoped_block(
                ordered_leaf(selector, (start..=start + 15).map(|n| [n])),
                &wire,
                selector,
            );
            children.push((16, put(&mut parts, leaf)));
        }
        let inner_bytes = scoped_block(block(1, 256, 16, &child_rows(&children)), &wire, selector);
        assert_eq!(inner_bytes.len(), inner_cap, "{scope:?}");
        let root = put(&mut parts, inner_bytes);
        let list = ScopedList::decode(&ordered_descriptor(256, root), scope, kind).unwrap();
        let mut fetches = Vec::new();
        let rows: Vec<u8> = list
            .rows(
                256,
                |id, cap| {
                    fetches.push((id, cap));
                    Ok(parts.get(&id).map(Vec::as_slice))
                },
                key,
                |a, b, _| Ok(a.cmp(b)),
            )
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, (0u8..=255).collect::<Vec<_>>(), "{scope:?}");
        let expected_fetches: Vec<_> = std::iter::once((root, inner_cap))
            .chain(children.into_iter().map(|(_, id)| (id, leaf_cap)))
            .collect();
        assert_eq!(fetches, expected_fetches, "{scope:?}");
    }
}

/// Refuses empty scoped rows during block decoding at both minimum-width and row checks.
#[test]
fn scoped_block_decode_refuses_empty_rows() {
    let wire = [[1].as_slice(), &NONCE].concat();
    let format = BlockFormat::scoped(RecordScope::BirthNonce(NONCE), ScopedRowKind::Grant).unwrap();
    // A later nonempty row lets the block's minimum-width check reach the empty row.
    let empty_pair = scoped_block(ordered_leaf(0x70, [b"".as_slice(), b"ab"]), &wire, 0x70);
    assert!(matches!(
        OrderedBlock::<ScopedRow>::decode_with_format(&empty_pair, format),
        Err(ListDecodeError::Decode(DecodeError::Invalid {
            what: "scoped row length"
        }))
    ));
    let empty_single = scoped_block(ordered_leaf(0x70, [b"".as_slice()]), &wire, 0x70);
    assert!(matches!(
        OrderedBlock::<ScopedRow>::decode_with_format(&empty_single, format),
        Err(ListDecodeError::Decode(DecodeError::Truncated))
    ));
}

/// Requires exact immutable block framing regardless of the consuming row codec.
#[test]
fn scoped_blocks_refuse_wrong_header_and_trailer() {
    let wire = [[1].as_slice(), &NONCE].concat();
    let valid = scoped_block(ordered_leaf(0x70, [[42]]), &wire, 0x70);
    let format = BlockFormat::scoped(RecordScope::BirthNonce(NONCE), ScopedRowKind::Grant).unwrap();
    let mut trailer = valid.clone();
    trailer.push(0);
    assert!(OrderedBlock::<ScopedRow>::decode_with_format(&trailer, format).is_err());
    for (offset, wrong) in [(8, 0x70), (9, 1), (10, 1), (19, 2), (36, 0xff)] {
        let mut invalid = valid.clone();
        invalid[offset] = wrong;
        assert!(
            OrderedBlock::<ScopedRow>::decode_with_format(&invalid, format).is_err(),
            "byte {offset}"
        );
    }
}

/// Validates complete path keys before the comparator can skip a suffix.
#[test]
fn scoped_paths_keep_long_repeated_components_and_verify_the_suffix() {
    use crate::lists::path::{TreePath, tests::build};
    let mut parts = Parts::new();
    let short = build([Name::new(vec![1]).unwrap()], &mut parts);
    let names: Vec<_> = (0x80..=0xbf)
        .chain([0xbf])
        .map(|byte| Name::new(vec![byte; 255]).unwrap())
        .collect();
    assert_eq!(names.len(), 65);
    assert!(
        names
            .iter()
            .map(|name| name.as_bytes().len())
            .sum::<usize>()
            > 16_384
    );
    assert_eq!(names[63], names[64]);
    let long = build(names, &mut parts);
    let suffix_bytes = ordered_leaf(
        0xfc,
        [Name::new(vec![0xbf; 255]).unwrap().encode().unwrap()],
    );
    let suffix = GrainId::of(&suffix_bytes);
    assert!(parts.contains_key(&suffix));
    let list = ScopedList::build(
        RecordScope::BirthNonce(NONCE),
        ScopedRowKind::Path,
        [short.encode(), long.encode()],
        sink(&mut parts),
    )
    .unwrap();

    for corrupt_suffix in [false, true] {
        let malformed = [0xff];
        let fetch = |id, _| -> Result<Option<&[u8]>, io::Error> {
            Ok(if corrupt_suffix && id == suffix {
                Some(malformed.as_slice())
            } else {
                parts.get(&id).map(Vec::as_slice)
            })
        };
        let mut rows = list
            .rows(
                2,
                fetch,
                |bytes, fetch| {
                    let path = TreePath::decode(bytes).map_err(ListReadError::Decode)?;
                    path.validate(fetch)?;
                    Ok((path, path))
                },
                |a, b, fetch| a.compare(*b, fetch),
            )
            .unwrap();
        assert_eq!(rows.next().unwrap().unwrap(), short);
        let second = rows.next().unwrap();
        if corrupt_suffix {
            assert!(
                matches!(second, Err(ListReadError::HashMismatch { expected, .. }) if expected == suffix)
            );
        } else {
            assert_eq!(second.unwrap(), long);
        }
        assert!(rows.next().is_none());
    }
}

/// Checks the standalone decoder consumes the entire descriptor.
#[test]
fn scoped_descriptor_rejects_trailing_bytes() {
    let scope = RecordScope::BirthNonce(NONCE);
    let refusals =
        [vec![0; 9], ordered_descriptor(1, GrainId::of(b"path root"))].map(|mut descriptor| {
            assert!(ScopedList::decode(&descriptor, scope, ScopedRowKind::Path).is_ok());
            descriptor.push(0);
            ScopedList::decode(&descriptor, scope, ScopedRowKind::Path).map(|_| ())
        });
    let trailing = ListDecodeError::Decode(DecodeError::TrailingBytes { remaining: 1 });
    assert_eq!(refusals, [Err(trailing.clone()), Err(trailing)]);
}

/// Enforces the tighter leaf cap even if a fetch supplies more bytes.
#[test]
fn scoped_rows_bounded_checks_returned_block_size() {
    let [_, _, fixture] = scope_fixtures();
    let leaf = scoped_block(
        ordered_leaf(fixture.selector, (0..16).map(|n| [n])),
        &fixture.wire,
        fixture.selector,
    );
    let cap = leaf.len();
    let mut oversized = leaf.clone();
    oversized.push(0);
    for bytes in [leaf, oversized] {
        let id = GrainId::of(&bytes);
        let list =
            ScopedList::decode(&ordered_descriptor(16, id), fixture.scope, fixture.kind).unwrap();
        let result = list
            .rows_bounded(
                16,
                RecordOperation::Read,
                Some((1, 1)),
                |seen, limit| {
                    assert_eq!((seen, limit), (id, cap));
                    Ok::<_, io::Error>(Some(bytes.as_slice()))
                },
                key,
                |a, b, _| Ok(a.cmp(b)),
            )
            .unwrap()
            .collect::<Result<Vec<_>, _>>();
        if bytes.len() == cap {
            assert_eq!(result.unwrap(), (0..16).collect::<Vec<_>>());
        } else {
            assert!(matches!(
                result,
                Err(ListReadError::Decode(ListDecodeError::Record(
                    RecordDecodeError::TooLarge
                )))
            ));
        }
    }
}

#[test]
fn scoped_rows_bounded_checks_the_complete_leaf_before_reserving_rows() {
    let [_, fixture, _] = scope_fixtures();
    let mut trailing = ordered_leaf(fixture.selector, [[1], [2]]);
    trailing.push(0);
    let oversized = vec![0; SCOPED_ROW_MAX_BYTES + 1];
    for (leaf, max, expected) in [
        (
            trailing,
            1,
            ListDecodeError::Decode(DecodeError::TrailingBytes { remaining: 1 }),
        ),
        (
            ordered_leaf(fixture.selector, [&oversized, &oversized]),
            oversized.len(),
            ListDecodeError::Record(RecordDecodeError::TooLarge),
        ),
    ] {
        let leaf = scoped_block(leaf, &fixture.wire, fixture.selector);
        let list = ScopedList::decode(
            &ordered_descriptor(2, GrainId::of(&leaf)),
            fixture.scope,
            fixture.kind,
        )
        .unwrap();
        let mut rows = list
            .rows_bounded(
                2,
                RecordOperation::Read,
                Some((1, max)),
                |_, _| Ok::<_, io::Error>(Some(leaf.as_slice())),
                key,
                |a, b, _| Ok(a.cmp(b)),
            )
            .unwrap();
        FAIL_ROW_RESERVATION.set(true);
        let result = rows.next().unwrap();
        let pending = FAIL_ROW_RESERVATION.replace(false);
        assert!(
            matches!(&result, Err(ListReadError::Decode(error)) if *error == expected),
            "expected {expected:?}, got {result:?}"
        );
        assert!(pending);
    }
}
