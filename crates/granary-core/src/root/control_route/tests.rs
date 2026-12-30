// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::lists::tests::{Parts, fetch, ordered_leaf, sink};
use crate::testkit::LAB_CONTROL_ROUTE as LAB;

const LAB_HASH_BYTES: [u8; 33] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21,
];

const LAB_HASH_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021";

/// Builds Value children from the independently supplied lab settings.
fn fixture(config: &ControlRouteConfig<'_>) -> (ControlRoute, Parts) {
    let mut parts = Parts::new();
    let mut value = |raw| RecordValue::build(raw, sink(&mut parts)).unwrap();
    let locator = RootLocator::new(
        config.location.protocol,
        value(config.location.namespace),
        value(config.location.root),
    )
    .unwrap();
    let route = ControlRoute::new(locator, config.members.map(value)).unwrap();
    (route, parts)
}

/// Builds the fixed tagged hash used across repair-lane tests.
fn lab_hash() -> GrainId {
    GrainId::from_bytes(&LAB_HASH_BYTES).unwrap()
}

#[test]
fn lab_route_matches_the_frozen_descriptor_bytes() {
    let golden = include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/lab-control-route");
    let (route, _) = fixture(&LAB);
    assert_eq!(golden.len(), 337);
    assert_eq!(route.encode(), golden);
    assert_eq!(ControlRoute::decode(golden).unwrap(), route);
    let locator = include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/lab-root-locator");
    assert_eq!(locator.len(), 85);
    assert_eq!(route.locator().encode(), locator);
    assert_eq!(RootLocator::decode(locator).unwrap(), route.locator());
    for end in 0..golden.len() {
        assert!(ControlRoute::decode(&golden[..end]).is_err(), "cut {end}");
    }
    for end in 0..locator.len() {
        assert!(RootLocator::decode(&locator[..end]).is_err(), "cut {end}");
    }
    for extra in [0, 1, 0xff] {
        assert!(ControlRoute::decode(&[golden.as_slice(), &[extra]].concat()).is_err());
    }
    assert!(RootLocator::decode(&[locator.as_slice(), &[0]].concat()).is_err());
}

/// Verifies `take` reads only the locator or route and leaves following record fields unread.
#[test]
fn take_reads_locator_and_route_without_consuming_trailing_fields() {
    let (route, _) = fixture(&LAB);
    let tail = b"next-record-field";

    let locator_bytes = [route.locator().encode().as_slice(), tail].concat();
    let mut cursor = Cursor::new(&locator_bytes);
    assert_eq!(RootLocator::take(&mut cursor).unwrap(), route.locator());
    assert_eq!(cursor.take(tail.len()).unwrap(), tail);
    assert!(cursor.finish().is_ok());

    let route_bytes = [route.encode().as_slice(), tail].concat();
    let mut cursor = Cursor::new(&route_bytes);
    assert_eq!(ControlRoute::take(&mut cursor).unwrap(), route);
    assert_eq!(cursor.take(tail.len()).unwrap(), tail);
    assert!(cursor.finish().is_ok());
}

/// Accepts one-byte namespace, root and member values through codec and admission.
#[test]
fn route_accepts_one_byte_namespace_root_and_members() {
    let config = ControlRouteConfig {
        location: RootLocation {
            protocol: RootProtocol::ProtectedLocal,
            namespace: b"n",
            root: b"r",
        },
        members: [b"a", b"b", b"c", b"d", b"e", b"f"],
        numbered_kinds: &[b"k"],
    };
    let (route, parts) = fixture(&config);
    assert_eq!(
        RootLocator::decode(&route.locator().encode()).unwrap(),
        route.locator()
    );
    assert_eq!(ControlRoute::decode(&route.encode()).unwrap(), route);
    assert!(
        route
            .locator()
            .check(config.location, fetch(&parts))
            .is_ok()
    );
    assert!(route.check(&config, fetch(&parts)).is_ok());
}

/// Pins the protocol byte mapping for both encoding and decoding and the nonempty descriptor requirement.
#[test]
fn route_refuses_reserved_protocols_and_every_empty_value() {
    let (route, _) = fixture(&LAB);
    for (protocol, byte) in [
        (RootProtocol::S3, 1u8),
        (RootProtocol::PinnedTls, 2),
        (RootProtocol::ProtectedLocal, 3),
    ] {
        let locator =
            RootLocator::new(protocol, route.locator().namespace, route.locator().root).unwrap();
        let with_protocol = ControlRoute::new(locator, route.members).unwrap();
        let encoded_locator = locator.encode();
        let encoded_route = with_protocol.encode();
        assert_eq!(encoded_locator[0], byte);
        assert_eq!(encoded_route[0], byte);
        assert_eq!(&encoded_locator[1..], &route.locator().encode()[1..]);
        assert_eq!(&encoded_route[1..], &route.encode()[1..]);
    }
    for protocol in u8::MIN..=u8::MAX {
        let mut encoded = route.encode();
        encoded[0] = protocol;
        let expected = match protocol {
            1 => Some(RootProtocol::S3),
            2 => Some(RootProtocol::PinnedTls),
            3 => Some(RootProtocol::ProtectedLocal),
            _ => None,
        };
        assert_eq!(
            RootLocator::decode(&encoded[..85]).ok().map(|l| l.protocol),
            expected
        );
        assert_eq!(
            ControlRoute::decode(&encoded)
                .ok()
                .map(|r| r.locator().protocol),
            expected
        );
    }
    for field in 0..8 {
        let mut encoded = route.encode();
        let start = 1 + field * 42;
        encoded.splice(start..start + 42, [0; 9]);
        assert!(ControlRoute::decode(&encoded).is_err(), "field {field}");
        if field < 2 {
            assert!(RootLocator::decode(&encoded[..52]).is_err());
            let mut locator = route.locator();
            if field == 0 {
                locator.namespace = RecordValue::default();
            } else {
                locator.root = RecordValue::default();
            }
            assert!(RootLocator::new(locator.protocol, locator.namespace, locator.root).is_err());
        } else {
            let mut members = route.members;
            members[field - 2] = RecordValue::default();
            assert!(ControlRoute::new(route.locator(), members).is_err());
        }
    }
}

/// Accepts a matching locator and refuses locator or member mismatches.
#[test]
fn route_checks_the_exact_locator_and_member_order() {
    let (route, parts) = fixture(&LAB);
    assert!(route.locator().check(LAB.location, fetch(&parts)).is_ok());
    let mut other = LAB;
    let mut swapped = route;
    swapped.members.swap(0, 1);
    assert!(matches!(
        swapped.check(&LAB, fetch(&parts)),
        Err(ControlRouteError::Mismatch)
    ));
    other.location.namespace = b"labFS";
    assert!(matches!(
        route.locator().check(other.location, fetch(&parts)),
        Err(ControlRouteError::Mismatch)
    ));
    assert!(matches!(
        route.check(&other, fetch(&parts)),
        Err(ControlRouteError::Mismatch)
    ));
    other = LAB;
    other.location.root = b"bin";
    assert!(matches!(
        route.locator().check(other.location, fetch(&parts)),
        Err(ControlRouteError::Mismatch)
    ));
    assert!(matches!(
        route.check(&other, fetch(&parts)),
        Err(ControlRouteError::Mismatch)
    ));
    for protocol in [RootProtocol::S3, RootProtocol::PinnedTls] {
        other = LAB;
        other.location.protocol = protocol;
        let mut calls = 0;
        assert!(matches!(
            route.check(&other, |id, cap| {
                calls += 1;
                fetch(&parts)(id, cap)
            }),
            Err(ControlRouteError::Mismatch)
        ));
        assert_eq!(calls, 0, "route protocol {protocol:?}");
        assert!(matches!(
            route.locator().check(other.location, |id, cap| {
                calls += 1;
                fetch(&parts)(id, cap)
            }),
            Err(ControlRouteError::Mismatch)
        ));
        assert_eq!(calls, 0, "locator protocol {protocol:?}");
    }
    for (index, substitute) in [
        &b"list/c"[..],
        b"list/d",
        b"covez",
        b"closz",
        b"successoz",
        b"repaiz",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(substitute.len(), LAB.members[index].len());
        let mut other = LAB;
        other.members[index] = substitute;
        let mut calls = 0;
        assert!(
            matches!(
                route.check(&other, |id, cap| {
                    calls += 1;
                    fetch(&parts)(id, cap)
                }),
                Err(ControlRouteError::Mismatch)
            ),
            "member {index}"
        );
        assert_eq!(calls, index + 3, "member {index}");
    }
}

/// Refuses each of the eight configured fields when one byte shorter or longer without fetching.
#[test]
fn route_refuses_every_mismatched_configured_length_before_fetching() {
    #[derive(Clone, Copy, Debug)]
    enum Field {
        Namespace,
        Root,
        Member(usize),
    }

    let (route, parts) = fixture(&LAB);
    let cases: [(Field, &[u8], &[u8]); 8] = [
        (Field::Namespace, b"labf", b"labfsx"),
        (Field::Root, b"la", b"labx"),
        (Field::Member(0), b"lis/a", b"list/aa"),
        (Field::Member(1), b"lis/b", b"list/bb"),
        (Field::Member(2), b"cove", b"coverx"),
        (Field::Member(3), b"clos", b"closex"),
        (Field::Member(4), b"successo", b"successorx"),
        (Field::Member(5), b"repai", b"repairx"),
    ];

    for (field, shorter, longer) in cases {
        let original = match field {
            Field::Namespace => LAB.location.namespace,
            Field::Root => LAB.location.root,
            Field::Member(index) => LAB.members[index],
        };
        assert_eq!(shorter.len() + 1, original.len(), "{field:?} shorter");
        assert_eq!(longer.len(), original.len() + 1, "{field:?} longer");

        for (kind, configured) in [("shorter", shorter), ("longer", longer)] {
            let mut other = LAB;
            match field {
                Field::Namespace => other.location.namespace = configured,
                Field::Root => other.location.root = configured,
                Field::Member(index) => other.members[index] = configured,
            }
            let mut calls = 0;
            let result = route.check(&other, |id, cap| {
                calls += 1;
                fetch(&parts)(id, cap)
            });
            assert!(
                matches!(result, Err(ControlRouteError::Mismatch)),
                "{field:?} {kind}: {result:?}"
            );
            assert_eq!(calls, 0, "{field:?} {kind} fetched before length check");

            if matches!(field, Field::Namespace | Field::Root) {
                let mut locator_calls = 0;
                let locator_result = route.locator().check(other.location, |id, cap| {
                    locator_calls += 1;
                    fetch(&parts)(id, cap)
                });
                assert!(
                    matches!(locator_result, Err(ControlRouteError::Mismatch)),
                    "locator {field:?} {kind}: {locator_result:?}"
                );
                assert_eq!(
                    locator_calls, 0,
                    "locator {field:?} {kind} fetched before length check"
                );
            }
        }
    }
}

#[test]
fn route_checks_every_limit_before_fetching_and_needs_the_final_chunk() {
    let raw = [vec![b'r'; 65_536], b"xy".to_vec()].concat();
    let mut config = LAB;
    config.members[5] = &raw[..65_537];
    let (route, mut parts) = fixture(&config);
    for configured in [&raw[..65_536], raw.as_slice()] {
        let mut other = config;
        other.members[5] = configured;
        let mut calls = 0;
        let result = route.check(&other, |id, cap| {
            calls += 1;
            fetch(&parts)(id, cap)
        });
        assert!(matches!(result, Err(ControlRouteError::Mismatch)));
        assert_eq!(calls, 0);
    }
    assert!(route.check(&config, fetch(&parts)).is_ok());
    let different_final = [vec![b'r'; 65_536], b"y".to_vec()].concat();
    let mut other = config;
    other.members[5] = &different_final;
    assert_eq!(other.members[5].len(), config.members[5].len());
    assert!(matches!(
        route.check(&other, fetch(&parts)),
        Err(ControlRouteError::Mismatch)
    ));
    assert!(matches!(
        route.check(&config, |_, _| {
            Err::<Option<&[u8]>, _>(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"))
        }),
        Err(ControlRouteError::Value(ListReadError::Fetch { error, .. }))
            if error.kind() == std::io::ErrorKind::TimedOut
    ));
    let last = GrainId::of(&ordered_leaf(0xfd, [b"x"]));
    assert!(parts.remove(&last).is_some());
    assert!(matches!(
        route.check(&config, fetch(&parts)),
        Err(ControlRouteError::Value(ListReadError::MissingPart { id })) if id == last
    ));
}

/// Refuses equal or nested families across all pairs of route members, `identity`, and a numbered
/// kind in every valid direction, including ASCII case differences.
#[test]
fn route_refuses_equal_and_nested_storage_families() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Family {
        Member(usize),
        Identity,
        Kind,
    }

    const FAMILIES: [Family; 8] = [
        Family::Member(0),
        Family::Member(1),
        Family::Member(2),
        Family::Member(3),
        Family::Member(4),
        Family::Member(5),
        Family::Identity,
        Family::Kind,
    ];

    let mut admitted = Vec::new();
    let mut check_overlap = |config: ControlRouteConfig<'_>, label: String| {
        let (route, parts) = fixture(&config);
        if !matches!(
            route.check(&config, fetch(&parts)),
            Err(ControlRouteError::Layout(DecodeError::Invalid {
                what: "overlapping control storage prefixes"
            }))
        ) {
            admitted.push(label);
        }
    };

    for parent in FAMILIES {
        let base: &[u8] = match parent {
            Family::Member(index) => LAB.members[index],
            Family::Identity => b"identity",
            Family::Kind => b"serving",
        };
        let nested = [base, b"/sub"].concat();
        for child in FAMILIES {
            if parent == child {
                continue;
            }
            match child {
                Family::Member(index) => {
                    for (rel, value) in [("equal", base), ("nested", nested.as_slice())] {
                        let mut config = LAB;
                        config.members[index] = value;
                        check_overlap(config, format!("{parent:?} -> {child:?} ({rel})"));
                    }
                }
                Family::Kind if !base.contains(&b'/') => {
                    let config = ControlRouteConfig {
                        numbered_kinds: &[base],
                        ..LAB
                    };
                    check_overlap(config, format!("{parent:?} -> {child:?} (equal)"));
                }
                // `identity` is fixed and kinds are single-component; remaining directions are
                // exercised when `parent` is `Identity` or `Kind`.
                Family::Kind | Family::Identity => {}
            }
        }
    }
    for (index, name) in [
        (0, &b"list"[..]),
        (1, b"LIST/A"),
        (0, b"LIST"),
        (2, b"List/A/0"),
        (4, b"IDENTITY"),
        (2, b"Serving/extra"),
    ] {
        let mut config = LAB;
        config.members[index] = name;
        check_overlap(
            config,
            format!("case {index}: {}", String::from_utf8_lossy(name)),
        );
    }
    for kinds in [
        [&b"export"[..], &b"export"[..]],
        [b"export", b"EXPORT"],
        [b"COVER", b"new"],
        [b"identity", b"new"],
        [b"IDENTITY", b"new"],
    ] {
        let config = ControlRouteConfig {
            numbered_kinds: &kinds,
            ..LAB
        };
        check_overlap(config, format!("kinds: {kinds:?}"));
    }
    assert!(
        admitted.is_empty(),
        "admitted overlapping prefixes: {admitted:?}"
    );
    let mut config = LAB;
    config.members[1] = b"LIST/ab";
    let (route, parts) = fixture(&config);
    assert!(route.check(&config, fetch(&parts)).is_ok());
}

/// Refuses each route member equal to or below a numbered kind that is not the first.
#[test]
fn route_refuses_members_below_a_later_numbered_kind() {
    for candidate in [&b"export"[..], b"EXPORT", b"export/opaque"] {
        for index in 0..LAB.members.len() {
            let mut config = ControlRouteConfig {
                numbered_kinds: &[b"serving", b"export"],
                ..LAB
            };
            config.members[index] = candidate;
            let (route, parts) = fixture(&config);
            assert!(
                matches!(
                    route.check(&config, fetch(&parts)),
                    Err(ControlRouteError::Layout(DecodeError::Invalid {
                        what: "overlapping control storage prefixes"
                    }))
                ),
                "member {index} candidate {candidate:?}"
            );
        }
    }
}

const INVALID_PATHS: &[&[u8]] = &[
    b"",
    b"/lab",
    b"lab/",
    b"lab//sub",
    b".",
    b"..",
    b"lab/./sub",
    b"lab/../sub",
    b"lab.",
    b"lab./sub",
    b"lab/sub.",
    b".state.",
    b"lab\0x",
    b"lab\\x",
    b"lab%2fx",
    b"lab x",
    b"lab\x01x",
    b"lab\xffx",
];

const INVALID_NUMBER_SUFFIXES: &[&str] = &[
    "0",
    "00000000000000000",
    "FFFFFFFFFFFFFFFF",
    "x/0000000000000000",
    "0000000000000000/",
    "0000000000000000/extra",
    "ffffffffffffffff/",
    "ffffffffffffffff/extra",
];

/// Exercises each path position through admission, including all six members,
/// and verifies malformed roots fail before any fetch.
#[test]
fn route_refuses_malformed_storage_paths() {
    for &bad in INVALID_PATHS {
        let mut config = LAB;
        config.location.root = bad;
        let (route, parts) = fixture(if bad.is_empty() { &LAB } else { &config });
        let mut calls = 0;
        assert!(
            matches!(
                route.check(&config, |id, cap| {
                    calls += 1;
                    fetch(&parts)(id, cap)
                }),
                Err(ControlRouteError::Layout(_))
            ),
            "root {bad:?}"
        );
        assert_eq!(calls, 0, "root {bad:?}");
        assert!(
            matches!(
                route.locator().check(config.location, |id, cap| {
                    calls += 1;
                    fetch(&parts)(id, cap)
                }),
                Err(ControlRouteError::Layout(_))
            ),
            "locator root {bad:?}"
        );
        assert_eq!(calls, 0, "locator root {bad:?}");

        for i in 0..LAB.members.len() {
            let mut config = LAB;
            config.members[i] = bad;
            let (route, parts) = fixture(if bad.is_empty() { &LAB } else { &config });
            assert!(
                matches!(
                    route.check(&config, fetch(&parts)),
                    Err(ControlRouteError::Layout(_))
                ),
                "member {i}: {bad:?}"
            );
        }
    }
}

/// Uses matching descriptors so a Value mismatch cannot mask an invalid kind,
/// and verifies invalid kinds fail before any fetch.
#[test]
fn route_refuses_malformed_numbered_kinds() {
    let (route, parts) = fixture(&LAB);
    for &bad in INVALID_PATHS.iter().chain([&b"valid/path"[..]].iter()) {
        let config = ControlRouteConfig {
            numbered_kinds: &[bad],
            ..LAB
        };
        let mut calls = 0;
        assert!(
            matches!(
                route.check(&config, |id, cap| {
                    calls += 1;
                    fetch(&parts)(id, cap)
                }),
                Err(ControlRouteError::Layout(_))
            ),
            "kind {bad:?}"
        );
        assert_eq!(calls, 0, "kind {bad:?}");
    }
}

/// Exercises the scope check after the route has already been admitted.
#[test]
fn layout_refuses_malformed_numbered_scopes() {
    let (route, parts) = fixture(&LAB);
    let layout = route.check(&LAB, fetch(&parts)).unwrap();
    for &bad in INVALID_PATHS
        .iter()
        .chain([&b"valid/path"[..], b"SITE-A", b"site-A", b"v1.S_C-2"].iter())
    {
        assert!(
            layout.numbered_scope(b"serving", bad).is_err(),
            "scope {bad:?}"
        );
    }
}

/// Verifies local admission precedes even the namespace read.
#[test]
fn route_checks_layout_before_fetching_values() {
    let (route, parts) = fixture(&LAB);
    let config = ControlRouteConfig {
        numbered_kinds: &[b"cover"],
        ..LAB
    };
    let mut calls = 0;
    let result = route.check(&config, |id, cap| {
        calls += 1;
        fetch(&parts)(id, cap)
    });
    assert!(matches!(result, Err(ControlRouteError::Layout(_))));
    assert_eq!(calls, 0);
}

/// Pins the exact spelling of storage paths and keeps the opaque namespace separate.
#[test]
fn layout_preserves_path_components_and_exact_namespace_bytes() {
    let mut config = LAB;
    config.location.root = b"Lab-1/vol_2.v1";
    config.location.namespace = b"Bucket%/\xff";
    config.members[0] = b"group/LIST/A";
    let (route, parts) = fixture(&config);
    let layout = route.check(&config, fetch(&parts)).unwrap();
    assert_eq!(layout.identity_name().unwrap(), b"Lab-1/vol_2.v1/identity");
    assert_eq!(
        layout.list_prefix(ControlList::A).unwrap(),
        b"Lab-1/vol_2.v1/group/LIST/A/"
    );
    let scope = layout.numbered_scope(b"serving", b"v1.s_c-2").unwrap();
    assert_eq!(scope.prefix(), b"Lab-1/vol_2.v1/serving/v1.s_c-2/");
    config.location.namespace = b"bucket%/\xff";
    assert!(matches!(
        route.check(&config, fetch(&parts)),
        Err(ControlRouteError::Mismatch)
    ));
}

/// Keeps periods inside or at the start of a component legal in every position.
#[test]
fn layout_allows_interior_and_leading_periods() {
    let config = ControlRouteConfig {
        location: RootLocation {
            root: b".state/v1.2",
            ..LAB.location
        },
        members: [
            b".list/v1.2",
            b"list.v1/.b",
            b".cover",
            b"close.v1",
            b".successor/v1.2",
            b"repair.v1/.state",
        ],
        numbered_kinds: &[b"v1.2", b".state"],
    };
    let (route, parts) = fixture(&config);
    let layout = route.check(&config, fetch(&parts)).unwrap();
    assert_eq!(
        layout.numbered_scope(b"v1.2", b".state").unwrap().prefix(),
        b".state/v1.2/v1.2/.state/"
    );
    assert_eq!(
        layout.numbered_scope(b".state", b"v1.2").unwrap().prefix(),
        b".state/v1.2/.state/v1.2/"
    );
}

/// Pins the layout's exact outputs and the accepted spelling of numbered names.
#[test]
fn layout_constructs_only_names_in_exact_prefixes_and_lanes() {
    let (route, parts) = fixture(&LAB);
    let layout = route.check(&LAB, fetch(&parts)).unwrap();
    assert_eq!(layout.identity_name().unwrap(), b"lab/identity");
    assert_eq!(layout.list_prefix(ControlList::A).unwrap(), b"lab/list/a/");
    assert_eq!(layout.list_prefix(ControlList::B).unwrap(), b"lab/list/b/");
    assert_eq!(layout.cover_prefix().unwrap(), b"lab/cover/");
    let scope = layout.numbered_scope(b"serving", b"opaque").unwrap();
    assert_eq!(scope.prefix(), b"lab/serving/opaque/");
    for (number, name) in [
        (0, &b"lab/serving/opaque/ffffffffffffffff"[..]),
        (1, b"lab/serving/opaque/fffffffffffffffe"),
        (u64::MAX, b"lab/serving/opaque/0000000000000000"),
    ] {
        assert_eq!(scope.name(number).unwrap(), name);
        assert_eq!(scope.parse_number(name), Some(number));
    }
    for suffix in INVALID_NUMBER_SUFFIXES {
        assert_eq!(
            scope.parse_number(&[scope.prefix(), suffix.as_bytes()].concat()),
            None,
            "scope suffix {suffix}"
        );
    }
    for other_name in [
        &b"lab/serving/other/ffffffffffffffff"[..],
        b"lab/export/opaque/ffffffffffffffff",
    ] {
        assert_eq!(scope.parse_number(other_name), None);
    }
    assert!(layout.numbered_scope(b"unconfigured", b"opaque").is_err());
    let hash = lab_hash();
    let repair_one = layout.repair_lane(&hash, 1).unwrap();
    let repair_eight = layout.repair_lane(&hash, 8).unwrap();
    assert_eq!(
        repair_one.name(0).unwrap(),
        format!("lab/repair/{LAB_HASH_HEX}/1/0000000000000000").into_bytes()
    );
    let repair_root = format!("lab/repair/{LAB_HASH_HEX}");
    for (lane, prefix) in [
        (
            layout
                .closing_lane(ControlList::A, ClosingForm::Closing)
                .unwrap(),
            b"lab/close/a/closing/".to_vec(),
        ),
        (
            layout
                .closing_lane(ControlList::A, ClosingForm::Last)
                .unwrap(),
            b"lab/close/a/last/".to_vec(),
        ),
        (
            layout
                .closing_lane(ControlList::B, ClosingForm::Closing)
                .unwrap(),
            b"lab/close/b/closing/".to_vec(),
        ),
        (
            layout
                .closing_lane(ControlList::B, ClosingForm::Last)
                .unwrap(),
            b"lab/close/b/last/".to_vec(),
        ),
        (layout.successor_lane().unwrap(), b"lab/successor/".to_vec()),
        (repair_one, format!("{repair_root}/1/").into_bytes()),
        (repair_eight, format!("{repair_root}/8/").into_bytes()),
    ] {
        assert_eq!(lane.prefix(), prefix);
        for (number, suffix) in [
            (0, "0000000000000000"),
            (1, "0000000000000001"),
            (u64::MAX, "ffffffffffffffff"),
        ] {
            let name = [prefix.as_slice(), suffix.as_bytes()].concat();
            assert_eq!(lane.name(number).unwrap(), name);
            assert_eq!(lane.parse_number(&name), Some(number));
        }
        for suffix in INVALID_NUMBER_SUFFIXES {
            assert_eq!(
                lane.parse_number(&[prefix.as_slice(), suffix.as_bytes()].concat()),
                None
            );
        }
        assert_eq!(
            lane.parse_number(b"lab/serving/opaque/0000000000000000"),
            None
        );
        assert_eq!(scope.parse_number(lane.prefix()), None);
    }
}

/// Refuses wrong prefixes of the exact same length for numbered scopes and copy lanes.
#[test]
fn layout_refuses_equal_length_wrong_prefixes() {
    let (route, parts) = fixture(&LAB);
    let layout = route.check(&LAB, fetch(&parts)).unwrap();

    let scope = layout.numbered_scope(b"serving", b"opaque").unwrap();
    let scope_valid = scope.name(0).unwrap();
    for wrong in [
        &b"lab/serving/secret/ffffffffffffffff"[..],
        b"lab/archive/opaque/ffffffffffffffff",
        b"bin/serving/opaque/ffffffffffffffff",
    ] {
        assert_eq!(wrong.len(), scope_valid.len());
        assert_eq!(scope.parse_number(wrong), None);
    }

    for form in [ClosingForm::Closing, ClosingForm::Last] {
        let left = layout.closing_lane(ControlList::A, form).unwrap();
        let right = layout.closing_lane(ControlList::B, form).unwrap();
        for (lane, other) in [(&left, &right), (&right, &left)] {
            let wrong = other.name(0).unwrap();
            assert_eq!(wrong.len(), lane.name(0).unwrap().len());
            assert_eq!(lane.parse_number(&wrong), None);
        }
    }

    let successor = layout.successor_lane().unwrap();
    let wrong_successor = b"lab/successoz/0000000000000000";
    assert_eq!(wrong_successor.len(), successor.name(0).unwrap().len());
    assert_eq!(successor.parse_number(wrong_successor), None);

    let mut raw_hash = LAB_HASH_BYTES;
    let hash = lab_hash();
    raw_hash[32] ^= 1;
    let other_hash = GrainId::from_bytes(&raw_hash).unwrap();
    let repair_one = layout.repair_lane(&hash, 1).unwrap();
    let repair_eight = layout.repair_lane(&hash, 8).unwrap();
    let repair_other_hash = layout.repair_lane(&other_hash, 1).unwrap();
    for (lane, other) in [
        (&repair_one, &repair_eight),
        (&repair_eight, &repair_one),
        (&repair_one, &repair_other_hash),
        (&repair_other_hash, &repair_one),
    ] {
        let wrong = other.name(0).unwrap();
        assert_eq!(wrong.len(), lane.name(0).unwrap().len());
        assert_eq!(lane.parse_number(&wrong), None);
    }
}

/// Accepts every repair position from 1 to 8 and refuses positions outside that range.
#[test]
fn layout_accepts_every_repair_position_and_refuses_bounds() {
    let (route, parts) = fixture(&LAB);
    let layout = route.check(&LAB, fetch(&parts)).unwrap();
    let hash = lab_hash();
    for invalid_pos in [0u8, 9, u8::MAX] {
        assert!(
            layout.repair_lane(&hash, invalid_pos).is_err(),
            "position {invalid_pos}"
        );
    }
    for position in 1u8..=8 {
        let lane = layout.repair_lane(&hash, position).unwrap();
        let prefix = format!("lab/repair/{LAB_HASH_HEX}/{position}/").into_bytes();
        assert_eq!(lane.prefix(), prefix, "position {position}");
        let name = [prefix.as_slice(), b"0000000000000000"].concat();
        assert_eq!(lane.name(0).unwrap(), name, "position {position}");
        assert_eq!(lane.parse_number(&name), Some(0), "position {position}");
    }
}

/// Refuses ASCII case-only differences in numbered kinds and storage-name prefixes,
/// while accepting a configured uppercase kind under its exact spelling.
#[test]
fn layout_refuses_case_only_kind_and_prefix_differences() {
    let (route, parts) = fixture(&LAB);
    let layout = route.check(&LAB, fetch(&parts)).unwrap();
    for kind in [&b"Serving"[..], b"SERVING", b"Export", b"EXPORT"] {
        assert!(layout.numbered_scope(kind, b"opaque").is_err(), "{kind:?}");
    }

    let upper_config = ControlRouteConfig {
        numbered_kinds: &[b"Serving"],
        ..LAB
    };
    let upper_layout = route.check(&upper_config, fetch(&parts)).unwrap();
    assert_eq!(
        upper_layout
            .numbered_scope(b"Serving", b"opaque")
            .unwrap()
            .prefix(),
        b"lab/Serving/opaque/"
    );
    assert!(upper_layout.numbered_scope(b"serving", b"opaque").is_err());

    let scope = layout.numbered_scope(b"serving", b"opaque").unwrap();
    let scope_len = scope.name(0).unwrap().len();
    for wrong in [
        &b"LAB/serving/opaque/ffffffffffffffff"[..],
        b"lab/Serving/opaque/ffffffffffffffff",
        b"lab/serving/Opaque/ffffffffffffffff",
    ] {
        assert_eq!(wrong.len(), scope_len);
        assert_eq!(scope.parse_number(wrong), None);
    }

    let hash = lab_hash();
    let repair_upper_root = format!("LAB/repair/{LAB_HASH_HEX}/1/0000000000000000");
    let repair_upper_member = format!("lab/Repair/{LAB_HASH_HEX}/1/0000000000000000");
    let repair_upper_hash = format!(
        "lab/repair/{}/1/0000000000000000",
        LAB_HASH_HEX.to_ascii_uppercase()
    );
    let lane_cases: [(CopyLane, &[&[u8]]); 3] = [
        (
            layout.successor_lane().unwrap(),
            &[
                b"LAB/successor/0000000000000000",
                b"lab/Successor/0000000000000000",
            ],
        ),
        (
            layout
                .closing_lane(ControlList::A, ClosingForm::Closing)
                .unwrap(),
            &[
                b"LAB/close/a/closing/0000000000000000",
                b"lab/Close/a/closing/0000000000000000",
                b"lab/close/A/closing/0000000000000000",
                b"lab/close/a/Closing/0000000000000000",
            ],
        ),
        (
            layout.repair_lane(&hash, 1).unwrap(),
            &[
                repair_upper_root.as_bytes(),
                repair_upper_member.as_bytes(),
                repair_upper_hash.as_bytes(),
            ],
        ),
    ];
    for (lane, wrong_names) in lane_cases {
        let expected_len = lane.name(0).unwrap().len();
        for &wrong in wrong_names {
            assert_eq!(wrong.len(), expected_len);
            assert_eq!(lane.parse_number(wrong), None);
        }
    }
}

/// Pins `Display` messages and `Error::source()` for every `ControlRouteError` variant.
#[test]
fn control_route_error_formats_and_exposes_sources() {
    let mismatch: ControlRouteError<std::io::Error> = ControlRouteError::Mismatch;
    assert_eq!(
        mismatch.to_string(),
        "control route differs from configured location or members"
    );
    assert!(mismatch.source().is_none());

    let value =
        ControlRouteError::<std::io::Error>::Value(ListReadError::ValueTooLong { len: 5, max: 4 });
    assert_eq!(
        value.to_string(),
        "record value of 5 bytes exceeds its 4-byte limit"
    );
    assert!(matches!(
        value
            .source()
            .and_then(|source| source.downcast_ref::<ListReadError<std::io::Error>>()),
        Some(ListReadError::ValueTooLong { len: 5, max: 4 })
    ));

    let layout_inner = DecodeError::Invalid {
        what: "control storage root",
    };
    let layout: ControlRouteError<std::io::Error> = ControlRouteError::Layout(layout_inner.clone());
    assert_eq!(layout.to_string(), "invalid control storage root");
    assert_eq!(
        layout
            .source()
            .and_then(|source| source.downcast_ref::<DecodeError>()),
        Some(&layout_inner)
    );
}
