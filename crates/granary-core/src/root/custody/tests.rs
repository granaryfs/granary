// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::convert::Infallible;

use super::*;
use crate::encoding::record::{BIRTH_MAX_BYTES, genesis_child_records};
use crate::lists::tests::{FAIL_FIELD_RESERVATION, FAIL_ROW_RESERVATION, Parts, sink};
use crate::root::Birth;
use crate::root::birth::tests::ORDINARY;
use crate::root::grant::tests::{BIRTH, ordinary_binding};
use crate::testkit::LAB_CONTROL_ROUTE;

const READ: RecordOperation = RecordOperation::Read;
const WRITE: RecordOperation = RecordOperation::Decide;
const MARKER: &[u8] = include_bytes!("../../../fuzz/corpus/record_decode/lab-directory-custody")
    .split_at(1)
    .1;
// Header, inventory ID, directory ID, list count and root, then checksum.
const INVENTORY: &[u8] = b"GRANARY\0\x14\x03\x07\0\0\0\0\0\0\0\x4a\
    2222222222222222\
    3333333333333333\
    \0\0\0\0\0\0\0\x01\x01\
    \x01\xc0\x0a\x12\x7d\xb0\x24\x7a\x82\xf8\x77\x33\xe4\x67\x08\x1b\
    \xa5\x07\x96\xcf\x43\xaa\xa2\xc0\xbf\xf2\x79\xb6\x06\x8e\xc6\x59\xe5\
    \x03\x9e\x07\x90\x06\x53\x19\xfc\x36\xd9\x51\xa1\x26\xc8\x3e\xa9\
    \x55\x70\xf5\xe6\x7b\xc1\x5f\x18\x5d\x72\xf8\x62\x61\x11\xc2\x93";
// Birth, label, namespace, instance, use, directory, namespace identity, then locator.
const INLINE_MEMBER: &[u8] = b"\
    \x01\x50\x2c\x3d\xf9\xa0\xf6\x6f\xd0\x0f\x4c\xaa\xa3\x79\x64\xb9\
    \x54\x75\xe0\xac\x4a\x36\xca\xdf\x31\xe9\xd4\xe2\x68\xf5\x6c\x29\x78\
    \0\0\0\0\0\0\0\x03lab\
    1111111111111111\
    \x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\
    \x01\
    3333333333333333\
    \x01\x82\x42\x7c\x13\x64\x13\x82\x19\xee\x47\x6a\x92\xad\x96\xb4\
    \x75\x8e\xa3\x04\x3e\x20\xe1\xfc\xcc\x88\x58\x5d\xd6\xc3\xef\x0a\x0f\
    \x03\
    \0\0\0\0\0\0\0\x05\x01\x01\xb0\xfc\x9a\xa1\xa0\x4f\x0c\x49\x28\xd8\
    \xd2\x79\x79\x07\x78\x74\x1b\x11\xfa\xfc\xff\xc9\xb1\x63\xc2\xb5\x0a\xff\x10\x39\x0a\xf0\
    \0\0\0\0\0\0\0\x03\x01\x01\xf3\xf8\xce\x23\xa0\x9f\x49\x23\xa1\x81\
    \xb1\xc5\x1a\xe8\xb6\x07\x44\x97\xce\xe7\xf9\xcb\xca\x7c\xaf\x48\xad\x78\x93\x27\x05\x78";
const LEAF: &[u8] = include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/lab-custody-block");
const NAMESPACE: &[u8] =
    include_bytes!("../../../fuzz/corpus/record_decode/lab-provisioned-namespace")
        .split_at(1)
        .1;
const BIRTH_BYTES: &[u8] = ORDINARY.split_at(1).1;

/// Reuses the ordinary birth's route and independently supplied directory identities.
fn lab() -> (CustodyMarker, CustodyMember) {
    let (birth, _, _) = Birth::decode(BIRTH_BYTES, READ).unwrap();
    let binding = CustodyBinding {
        birth: hash_record(BIRTH_BYTES, BIRTH_MAX_BYTES).unwrap(),
        label: birth.label,
        instance: [0x22; 16],
        namespace: [0x31; 16],
        directory_use: DirectoryUse::Authority,
        directory: [0x33; 16],
        namespace_identity: hash_record(NAMESPACE, 381).unwrap(),
    };
    let marker = CustodyMarker {
        binding: binding.clone(),
        inventory: Some(hash_record(INVENTORY, 125).unwrap()),
    };
    let member = CustodyMember {
        binding,
        locator: birth.route.locator(),
    };
    (marker, member)
}

/// Builds a checksummed test record from literal body bytes.
fn checked_body(kind: RecordKind, body: &[u8]) -> Vec<u8> {
    let cap = body.len() + 51;
    let mut wire = encode_record(kind, cap, |bytes| {
        bytes.extend_from_slice(body);
        Ok(())
    })
    .unwrap();
    wire.extend(blake3::derive_key("granary storage custody marker", &wire));
    wire
}

/// Builds a new correctly checksummed record from a one-field body edit.
fn change_custody_body(input: &[u8], kind: RecordKind, edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut body = input[19..input.len() - 32].to_vec();
    edit(&mut body);
    checked_body(kind, &body)
}

#[test]
fn lab_custody_matches_the_complete_wire_fixtures() {
    let (marker, member) = lab();
    let parts = genesis_child_records();
    let (birth, _, _) = Birth::decode(BIRTH_BYTES, READ).unwrap();
    let layout = birth
        .route
        .check(&LAB_CONTROL_ROUTE, |id, cap| {
            Ok::<_, Infallible>(parts.iter().find_map(|(kind, bytes)| {
                (*kind == RecordKind::OrderedBlock && hash_record(bytes, cap) == Ok(id))
                    .then_some(*bytes)
            }))
        })
        .unwrap();
    assert_eq!(layout.identity_name().unwrap(), b"lab/identity");
    assert_eq!(marker.encode().unwrap(), MARKER);
    assert_eq!(CustodyMarker::decode(MARKER, READ), Ok(marker.clone()));
    assert_eq!(member.encode().unwrap(), INLINE_MEMBER);
    assert_eq!(CustodyMember::decode(INLINE_MEMBER), Ok(member.clone()));

    let inventory = AuthorityInventory::build(
        [0x32; 16],
        [0x33; 16],
        std::slice::from_ref(&member),
        |id, data| {
            assert_eq!(hash_record(LEAF, 4518), Ok(id));
            assert_eq!(data, LEAF);
            Ok::<_, Infallible>(())
        },
    )
    .unwrap();
    assert_eq!(inventory.encode().unwrap(), INVENTORY);
    assert_eq!(AuthorityInventory::decode(INVENTORY, READ), Ok(inventory));

    verify_custody(MARKER, READ, &marker).unwrap();
    AuthorityInventory::verify(
        INVENTORY,
        READ,
        &marker,
        [0x32; 16],
        &[member],
        |id, cap| {
            assert_eq!(hash_record(LEAF, 4518), Ok(id));
            assert_eq!(cap, 4518);
            Ok::<_, Infallible>(Some(LEAF))
        },
    )
    .unwrap();
}

#[test]
fn marker_refuses_copies_and_every_changed_expected_field() {
    let (marker, _) = lab();
    let mut variants = Vec::new();
    for changed in [
        CustodyBinding {
            birth: marker.binding.namespace_identity,
            ..marker.binding.clone()
        },
        CustodyBinding {
            label: VolumeName::from_bytes(b"foreign").unwrap(),
            ..marker.binding.clone()
        },
        CustodyBinding {
            directory: [0x39; 16],
            ..marker.binding.clone()
        },
        CustodyBinding {
            instance: [0x38; 16],
            ..marker.binding.clone()
        },
        CustodyBinding {
            namespace: [0x37; 16],
            ..marker.binding.clone()
        },
        CustodyBinding {
            namespace_identity: marker.binding.birth,
            ..marker.binding.clone()
        },
    ] {
        variants.push(CustodyMarker {
            binding: changed,
            ..marker.clone()
        });
    }
    variants.push(CustodyMarker {
        inventory: Some(marker.binding.birth),
        ..marker.clone()
    });
    for other in variants {
        let copy = other.encode().unwrap();
        assert_eq!(CustodyMarker::decode(&copy, READ), Ok(other));
        assert_eq!(
            verify_custody(&copy, READ, &marker),
            Err(invalid("custody marker mismatch").into())
        );
    }
    let missing = CustodyMarker {
        binding: CustodyBinding {
            directory_use: DirectoryUse::Cache,
            ..marker.binding.clone()
        },
        inventory: None,
    };
    assert_eq!(
        verify_custody(&missing.encode().unwrap(), READ, &marker),
        Err(invalid("custody marker mismatch").into()),
    );
}

#[test]
fn checksums_cover_the_received_envelopes_and_bodies() {
    for (kind, wire) in [
        (RecordKind::CustodyMarker, MARKER),
        (RecordKind::AuthorityInventory, INVENTORY),
    ] {
        for offset in [19, wire.len() - 1] {
            let mut bad = wire.to_vec();
            bad[offset] ^= 1;
            let error = match kind {
                RecordKind::CustodyMarker => CustodyMarker::decode(&bad, READ).unwrap_err(),
                _ => AuthorityInventory::decode(&bad, READ).unwrap_err(),
            };
            assert_eq!(error, invalid("custody checksum").into(), "offset {offset}");
        }
    }
}

#[test]
fn marker_and_member_refuse_zero_identities_in_both_directions() {
    let (marker, member) = lab();
    for (field, marker_offset, member_offset) in [
        ("custody instance", 44, 60),
        ("custody namespace", 60, 44),
        ("custody directory", 77, 77),
    ] {
        let mut marker = marker.clone();
        let mut member = member.clone();
        for binding in [&mut marker.binding, &mut member.binding] {
            match field {
                "custody instance" => binding.instance = [0; 16],
                "custody namespace" => binding.namespace = [0; 16],
                _ => binding.directory = [0; 16],
            }
        }
        let error = invalid(field);
        assert_eq!(marker.encode(), Err(error.clone().into()));
        assert_eq!(member.encode(), Err(error.clone().into()));
        let wire = change_custody_body(MARKER, RecordKind::CustodyMarker, |body| {
            body[marker_offset..marker_offset + 16].fill(0);
        });
        assert_eq!(
            CustodyMarker::decode(&wire, READ),
            Err(error.clone().into())
        );
        let mut wire = INLINE_MEMBER.to_vec();
        wire[member_offset..member_offset + 16].fill(0);
        assert_eq!(CustodyMember::decode(&wire), Err(error.into()));
    }
}

#[test]
fn authority_use_and_inventory_presence_agree_in_both_directions() {
    let (mut marker, _) = lab();
    let error = invalid("custody inventory presence");
    marker.inventory = None;
    assert_eq!(marker.encode(), Err(error.clone().into()));
    let wire = change_custody_body(MARKER, RecordKind::CustodyMarker, |body| {
        body[93] = 0;
        body.drain(94..127);
    });
    assert_eq!(
        CustodyMarker::decode(&wire, READ),
        Err(error.clone().into())
    );
    let (mut marker, _) = lab();
    for (tag, use_) in [
        (2, DirectoryUse::Store),
        (3, DirectoryUse::Cache),
        (4, DirectoryUse::Receipt),
        (5, DirectoryUse::Export),
        (6, DirectoryUse::Backup),
        (7, DirectoryUse::Diagnostics),
    ] {
        marker.binding.directory_use = use_;
        assert_eq!(marker.encode(), Err(error.clone().into()));
        let wire = change_custody_body(MARKER, RecordKind::CustodyMarker, |body| body[76] = tag);
        assert_eq!(
            CustodyMarker::decode(&wire, READ),
            Err(error.clone().into())
        );
    }
}

#[test]
fn reserved_custody_fields_refuse_an_otherwise_valid_value() {
    for (offset, allowed, name) in [
        (0, 1..=1, "custody birth"),
        (76, 1..=7, "custody directory use"),
        (93, 0..=1, "custody inventory option"),
        (94, 1..=1, "custody inventory"),
        (127, 1..=1, "custody namespace identity"),
    ] {
        for tag in (0..=255).filter(|tag| !allowed.contains(tag)) {
            let wire =
                change_custody_body(MARKER, RecordKind::CustodyMarker, |body| body[offset] = tag);
            assert_eq!(
                CustodyMarker::decode(&wire, READ),
                Err(invalid(name).into()),
                "{name}, {tag}"
            );
        }
    }
    for (offset, allowed, name) in [
        (0, 1..=1, "custody birth"),
        (76, 1..=7, "custody directory use"),
        (93, 1..=1, "custody namespace identity"),
        (126, 1..=3, "root locator protocol"),
        (136, 1..=1, "ordered root id"),
        (178, 1..=1, "ordered root id"),
    ] {
        for tag in (0..=255).filter(|tag| !allowed.contains(tag)) {
            let mut wire = INLINE_MEMBER.to_vec();
            wire[offset] = tag;
            assert_eq!(
                CustodyMember::decode(&wire),
                Err(invalid(name).into()),
                "{name}, {tag}"
            );
        }
    }
}

#[test]
fn custody_checks_name_the_requested_operation() {
    for (kind, wire) in [
        (RecordKind::CustodyMarker, MARKER),
        (RecordKind::AuthorityInventory, INVENTORY),
    ] {
        for operation in [READ, WRITE, RecordOperation::Delete] {
            let mut bad = wire.to_vec();
            bad[8] = 0x0e;
            let error = match kind {
                RecordKind::CustodyMarker => CustodyMarker::decode(&bad, operation).unwrap_err(),
                _ => AuthorityInventory::decode(&bad, operation).unwrap_err(),
            };
            assert_eq!(
                error,
                RecordDecodeError::UnsupportedFeature {
                    feature: crate::encoding::record::FeatureId::ReservedRecordKind(0x0e),
                    operation,
                }
            );
        }
    }
}

#[test]
fn custody_caps_fit_at_the_limit_and_refuse_one_more_byte() {
    let (mut marker, mut member) = lab();
    marker.binding.label = VolumeName::from_bytes(&[b'a'; 63]).unwrap();
    member.binding.label = marker.binding.label.clone();
    let mut marker_bytes = marker.encode().unwrap();
    let mut member_bytes = member.encode().unwrap();
    assert_eq!(marker_bytes.len(), 271);
    assert_eq!(member_bytes.len(), 271);
    assert_eq!(CustodyMarker::decode(&marker_bytes, READ), Ok(marker));
    assert_eq!(CustodyMember::decode(&member_bytes), Ok(member));
    marker_bytes.push(0);
    member_bytes.push(0);
    assert_eq!(
        CustodyMarker::decode(&marker_bytes, READ),
        Err(RecordDecodeError::TooLarge)
    );
    assert_eq!(
        CustodyMember::decode(&member_bytes),
        Err(ListDecodeError::Record(RecordDecodeError::TooLarge))
    );
    let mut bad = INVENTORY.to_vec();
    bad.push(0);
    assert_eq!(
        AuthorityInventory::decode(&bad, READ),
        Err(RecordDecodeError::TooLarge)
    );
}

#[test]
fn inventory_refuses_a_missing_final_block_and_each_last_member_difference() {
    let (mut marker, member) = lab();
    let mut members = (1..=129_u16)
        .map(|index| {
            let mut row = member.clone();
            row.binding.directory[..2].copy_from_slice(&index.to_be_bytes());
            row
        })
        .collect::<Vec<_>>();
    let mut blocks = Parts::new();
    let mut last = None;
    let inventory = AuthorityInventory::build([0x32; 16], [0x33; 16], &members, |id, data| {
        blocks.insert(id, data.to_vec());
        if data[37] == 0 {
            last = Some(id);
        }
        Ok::<_, Infallible>(())
    })
    .unwrap()
    .encode()
    .unwrap();
    marker.inventory = Some(hash_record(&inventory, 125).unwrap());

    let fetch = |id, _: usize| Ok::<_, Infallible>(blocks.get(&id));
    AuthorityInventory::verify(&inventory, READ, &marker, [0x32; 16], &members, fetch).unwrap();
    let last = last.unwrap();
    let missing = AuthorityInventory::verify(
        &inventory,
        READ,
        &marker,
        [0x32; 16],
        &members,
        |id, cap| {
            if id == last { Ok(None) } else { fetch(id, cap) }
        },
    );
    assert!(matches!(missing, Err(ListReadError::MissingPart { id }) if id == last));

    let final_row = members.pop().unwrap();
    let no_fetch = |_, _| -> Result<Option<&Vec<u8>>, Infallible> {
        panic!("member count mismatch reached the block fetch")
    };
    let extra =
        AuthorityInventory::verify(&inventory, READ, &marker, [0x32; 16], &members, no_fetch);
    assert!(matches!(
        extra,
        Err(ListReadError::TooManyRows {
            count: 129,
            max: 128
        })
    ));
    members.push(final_row.clone());
    members.push(member.clone());
    let missing =
        AuthorityInventory::verify(&inventory, READ, &marker, [0x32; 16], &members, no_fetch);
    assert!(matches!(
        missing,
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "missing custody inventory member"
            }
        )))
    ));
    members.pop();
    let mut foreign = final_row.clone();
    foreign.binding.namespace = [0x45; 16];
    let mut locator = final_row.locator.encode();
    locator[0] = 1;
    let other_route = RootLocator::decode(&locator).unwrap();
    for last_row in [
        foreign,
        CustodyMember {
            locator: other_route,
            ..final_row
        },
    ] {
        *members.last_mut().unwrap() = last_row;
        let different =
            AuthorityInventory::verify(&inventory, READ, &marker, [0x32; 16], &members, fetch);
        assert!(matches!(
            different,
            Err(ListReadError::Decode(ListDecodeError::Decode(
                DecodeError::Invalid {
                    what: "custody inventory member mismatch"
                }
            )))
        ));
    }
}

#[test]
fn grant_birth_reference_uses_the_same_hash_wire_field() {
    let (_, mut member) = lab();
    let RecordScope::Birth(birth) = BIRTH else {
        unreachable!()
    };
    member.binding.birth = birth;
    assert_eq!(&member.encode().unwrap()[..33], &ordinary_binding()[1..]);
}

#[test]
fn inventory_refuses_each_wrong_root_coordinate_before_fetch() {
    let (marker, _) = lab();
    let no_fetch = |_, _| -> Result<Option<&[u8]>, Infallible> {
        panic!("wrong root reached the block fetch")
    };
    let verify = |wire, expected: &CustodyMarker, id| {
        AuthorityInventory::verify(wire, READ, expected, id, &[], no_fetch).unwrap_err()
    };
    for (changed_marker, id, field) in [
        (
            CustodyMarker {
                inventory: Some(marker.binding.birth),
                ..marker.clone()
            },
            [0x32; 16],
            "custody inventory reference",
        ),
        (
            CustodyMarker {
                binding: CustodyBinding {
                    directory: [0x43; 16],
                    ..marker.binding.clone()
                },
                ..marker.clone()
            },
            [0x32; 16],
            "custody inventory identity mismatch",
        ),
        (
            marker.clone(),
            [0x43; 16],
            "custody inventory identity mismatch",
        ),
        (
            CustodyMarker {
                binding: CustodyBinding {
                    directory_use: DirectoryUse::Cache,
                    ..marker.binding.clone()
                },
                ..marker.clone()
            },
            [0x32; 16],
            "custody inventory presence",
        ),
    ] {
        assert!(
            matches!(
                verify(INVENTORY, &changed_marker, id),
                ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid { what })) if what == field
            ),
            "{field}"
        );
    }
}

#[test]
fn inventory_requires_a_valid_expected_marker_with_an_inventory_before_decoding() {
    let (mut marker, _) = lab();
    marker.inventory = None;
    for (directory_use, field) in [
        (DirectoryUse::Authority, "custody inventory presence"),
        (DirectoryUse::Cache, "custody inventory reference"),
    ] {
        marker.binding.directory_use = directory_use;
        let result = AuthorityInventory::verify(
            &[],
            READ,
            &marker,
            [0x32; 16],
            &[],
            |_, _| -> Result<Option<&[u8]>, Infallible> {
                panic!("missing inventory reference reached the block fetch")
            },
        );
        assert!(
            matches!(&result, Err(ListReadError::Decode(ListDecodeError::Decode(error)))
                if *error == invalid(field)),
            "expected {field}, got {result:?}"
        );
    }
}

#[test]
fn inventory_rejects_invalid_descriptor_fields_and_member_order() {
    let (_, member) = lab();
    let build = |id, directory, members: &[CustodyMember]| {
        AuthorityInventory::build(id, directory, members, |_, _| Ok::<_, Infallible>(()))
    };
    for (offset, id, dir, field) in [
        (0, [0; 16], [0x33; 16], "scoped list identity"),
        (16, [0x32; 16], [0; 16], "custody inventory directory"),
    ] {
        assert_eq!(
            build(id, dir, std::slice::from_ref(&member)),
            Err(ListBuildError::Value(if offset == 0 {
                ListEncodeError::OrderedBlock(invalid(field))
            } else {
                ListEncodeError::InvalidField(invalid(field))
            })),
        );
        let wire = change_custody_body(INVENTORY, RecordKind::AuthorityInventory, |body| {
            body[offset..offset + 16].fill(0);
        });
        assert_eq!(
            AuthorityInventory::decode(&wire, READ),
            Err(invalid(field).into())
        );
    }
    for (offset, field, allowed) in [
        (40, "ordered root presence", 0..=1),
        (41, "ordered root id", 1..=1),
    ] {
        for tag in (0..=255).filter(|tag| !allowed.contains(tag)) {
            let wire = change_custody_body(INVENTORY, RecordKind::AuthorityInventory, |body| {
                body[offset] = tag;
            });
            assert_eq!(
                AuthorityInventory::decode(&wire, READ),
                Err(invalid(field).into()),
                "{field}, {tag}"
            );
        }
    }

    let mut later = member.clone();
    later.binding.directory = [0x34; 16];
    for (members, field) in [
        ([later, member.clone()], "scoped row order"),
        ([member.clone(), member], "duplicate scoped row"),
    ] {
        assert_eq!(
            build([0x32; 16], [0x33; 16], &members),
            Err(ListBuildError::Value(ListEncodeError::InvalidField(
                invalid("custody inventory member order")
            ))),
        );

        // Build the deliberately unordered block through the low-level byte API.
        let mut parts = Parts::new();
        let list = ScopedList::build(
            RecordScope::Inventory([0x32; 16]),
            ScopedRowKind::CustodyMember,
            members.iter().map(|member| member.encode().unwrap()),
            sink(&mut parts),
        )
        .unwrap();
        let wire = change_custody_body(INVENTORY, RecordKind::AuthorityInventory, |body| {
            body.truncate(32);
            body.extend_from_slice(&list.encode());
        });
        let (mut marker, _) = lab();
        marker.inventory = Some(hash_record(&wire, 125).unwrap());
        let result =
            AuthorityInventory::verify(&wire, READ, &marker, [0x32; 16], &members, |id, _| {
                Ok::<_, Infallible>(parts.get(&id))
            });
        assert!(
            matches!(
                result,
                Err(ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid { what }))) if what == field
            ),
            "{result:?}"
        );
    }
}

#[test]
fn inventory_leaf_cap_covers_the_whole_block() {
    let (mut marker, mut member) = lab();
    member.binding.label = VolumeName::from_bytes(&[b'a'; 63]).unwrap();
    let members = (1..=16)
        .map(|n| {
            let mut row = member.clone();
            row.binding.directory = [n; 16];
            row
        })
        .collect::<Vec<_>>();
    let mut leaf = Vec::new();
    let inventory = AuthorityInventory::build([0x32; 16], [0x33; 16], &members, |_, bytes| {
        leaf.extend_from_slice(bytes);
        Ok::<_, Infallible>(())
    })
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(leaf.len(), 4518);
    marker.inventory = Some(hash_record(&inventory, 125).unwrap());
    let verify = |wire: &[u8], inventory: &[u8], marker: &CustodyMarker| {
        AuthorityInventory::verify(inventory, READ, marker, [0x32; 16], &members, |_, cap| {
            assert_eq!(cap, 4518);
            Ok::<_, Infallible>(Some(wire))
        })
    };
    verify(&leaf, &inventory, &marker).unwrap();
    leaf.push(0);
    let hash = hash_record(&leaf, 4519).unwrap();
    let bad = change_custody_body(&inventory, RecordKind::AuthorityInventory, |body| {
        body[41..74].copy_from_slice(&hash.to_bytes());
    });
    marker.inventory = Some(hash_record(&bad, 125).unwrap());
    assert!(matches!(
        verify(&leaf, &bad, &marker),
        Err(ListReadError::Decode(ListDecodeError::Record(
            RecordDecodeError::TooLarge
        )))
    ));
}

#[test]
fn shared_checksum_codec_checks_the_domain_and_received_prefix() {
    let wire = checked_body(RecordKind::CustodyMarker, b"body");
    let encoded = encode_checked(RecordKind::CustodyMarker, 55, |bytes| {
        bytes.extend_from_slice(b"body");
    })
    .unwrap();
    assert_eq!(encoded, wire);
    assert_eq!(
        encode_checked(RecordKind::CustodyMarker, 54, |bytes| bytes
            .extend_from_slice(b"body")),
        Err(RecordDecodeError::TooLarge),
    );
    let mut cursor = open_checked(&wire, RecordKind::CustodyMarker, READ, 55).unwrap();
    assert_eq!(cursor.take(4).unwrap(), b"body");
    cursor.finish().unwrap();
    let mut corrupt = wire;
    corrupt[19] ^= 1;
    assert!(matches!(
        open_checked(&corrupt, RecordKind::CustodyMarker, READ, 55),
        Err(RecordDecodeError::Decode(DecodeError::Invalid {
            what: "custody checksum"
        }))
    ));
}

#[test]
fn inventory_member_key_orders_birth_then_use_then_directory() {
    use crate::hash::HashAlgorithm;

    let (_, member) = lab();
    let members = [
        (1, DirectoryUse::Authority, 8),
        (1, DirectoryUse::Authority, 9),
        (1, DirectoryUse::Cache, 1),
        (2, DirectoryUse::Authority, 1),
    ]
    .map(|(hash, directory_use, directory)| CustodyMember {
        binding: CustodyBinding {
            birth: GrainId::from_parts(HashAlgorithm::Blake3, [hash; 32]),
            directory_use,
            directory: [directory; 16],
            ..member.binding.clone()
        },
        locator: member.locator,
    });
    let build = |rows: &[CustodyMember]| {
        AuthorityInventory::build([0x32; 16], [0x33; 16], rows, |_, _| Ok::<_, Infallible>(()))
    };
    build(&members).unwrap();
    for index in 0..3 {
        let mut swapped = members.clone();
        swapped.swap(index, index + 1);
        assert_eq!(
            build(&swapped),
            Err(ListBuildError::Value(ListEncodeError::InvalidField(
                invalid("custody inventory member order")
            ))),
        );
    }
}

#[test]
fn custody_labels_respect_the_volume_label_contract() {
    for (length, label, error) in [
        (3_u64, *b"-ab", invalid("custody label")),
        (0, *b"abc", invalid("custody label")),
        (
            64,
            *b"abc",
            DecodeError::CapExceeded {
                what: "custody label",
                got: 64,
                cap: 63,
            },
        ),
    ] {
        let wire = change_custody_body(MARKER, RecordKind::CustodyMarker, |body| {
            body[33..41].copy_from_slice(&length.to_be_bytes());
            body[41..44].copy_from_slice(&label);
        });
        assert_eq!(
            CustodyMarker::decode(&wire, READ),
            Err(error.clone().into())
        );
        let mut wire = INLINE_MEMBER.to_vec();
        wire[33..41].copy_from_slice(&length.to_be_bytes());
        wire[41..44].copy_from_slice(&label);
        assert_eq!(CustodyMember::decode(&wire), Err(error.into()));
    }
}

#[test]
fn leaf_proof_refuses_foreign_scope_selector_hash_and_trailing_bytes() {
    let (mut marker, member) = lab();
    for (offset, value, field) in [
        (19, 1, "ordered block scope"),
        (20, 0x34, "ordered block scope"),
        (36, 0x84, "ordered block selector"),
    ] {
        let mut leaf = LEAF.to_vec();
        leaf[offset] = value;
        let id = hash_record(&leaf, 4518).unwrap();
        let wire = change_custody_body(INVENTORY, RecordKind::AuthorityInventory, |body| {
            body[41..74].copy_from_slice(&id.to_bytes());
        });
        marker.inventory = Some(hash_record(&wire, 125).unwrap());
        let result = AuthorityInventory::verify(
            &wire,
            READ,
            &marker,
            [0x32; 16],
            std::slice::from_ref(&member),
            |_, _| Ok::<_, Infallible>(Some(&leaf)),
        );
        assert!(
            matches!(result, Err(ListReadError::Decode(ListDecodeError::Decode(DecodeError::Invalid { what }))) if what == field),
            "{result:?}"
        );
    }
    let (marker, _) = lab();
    let mut extra = LEAF.to_vec();
    extra.push(0);
    let proof = AuthorityInventory::verify(
        INVENTORY,
        READ,
        &marker,
        [0x32; 16],
        std::slice::from_ref(&member),
        |_, _| Ok::<_, Infallible>(Some(&extra)),
    );
    assert!(matches!(proof, Err(ListReadError::HashMismatch { .. })));
    let id = hash_record(&extra, 4518).unwrap();
    let wire = change_custody_body(INVENTORY, RecordKind::AuthorityInventory, |body| {
        body[41..74].copy_from_slice(&id.to_bytes());
    });
    let marker = CustodyMarker {
        inventory: Some(hash_record(&wire, 125).unwrap()),
        ..marker
    };
    let proof = AuthorityInventory::verify(&wire, READ, &marker, [0x32; 16], &[member], |_, _| {
        Ok::<_, Infallible>(Some(&extra))
    });
    assert!(matches!(
        proof,
        Err(ListReadError::Decode(ListDecodeError::Record(
            RecordDecodeError::Decode(DecodeError::TrailingBytes { remaining: 1 })
        )))
    ));
}

#[test]
fn custody_decoders_refuse_bytes_inside_the_boundaries() {
    let wire = change_custody_body(MARKER, RecordKind::CustodyMarker, |body| body.push(0));
    assert_eq!(
        CustodyMarker::decode(&wire, READ),
        Err(DecodeError::TrailingBytes { remaining: 1 }.into())
    );

    let mut row = INLINE_MEMBER.to_vec();
    row.push(0);
    assert_eq!(
        CustodyMember::decode(&row),
        Err(DecodeError::TrailingBytes { remaining: 1 }.into())
    );

    let (mut marker, _) = lab();
    let empty = AuthorityInventory::build(
        [0x32; 16],
        [0x33; 16],
        &[],
        |_, _| -> Result<(), Infallible> { panic!("an empty list contains no blocks") },
    )
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(&empty[51..60], &[0; 9]);
    assert_eq!(empty.len(), 92);
    marker.inventory = Some(hash_record(&empty, 125).unwrap());
    AuthorityInventory::verify(
        &empty,
        READ,
        &marker,
        [0x32; 16],
        &[],
        |_, _| -> Result<Option<&[u8]>, Infallible> { panic!("an empty list contains no blocks") },
    )
    .unwrap();
    let wire = change_custody_body(&empty, RecordKind::AuthorityInventory, |body| body.push(0));
    assert_eq!(
        AuthorityInventory::decode(&wire, READ),
        Err(DecodeError::TrailingBytes { remaining: 1 }.into())
    );
}

/// Reuses the inventory fixture with a hash that references the supplied leaf.
fn verify_leaf(
    leaf: &[u8],
    operation: RecordOperation,
    member: CustodyMember,
) -> Result<(), ListReadError<Infallible>> {
    let (mut marker, _) = lab();
    let wire = change_custody_body(INVENTORY, RecordKind::AuthorityInventory, |body| {
        body[41..74].copy_from_slice(&GrainId::of(leaf).to_bytes());
    });
    marker.inventory = Some(GrainId::of(&wire));
    AuthorityInventory::verify(&wire, operation, &marker, [0x32; 16], &[member], |_, _| {
        Ok(Some(leaf))
    })
}

/// Reframes one inventory leaf row with an independently chosen length.
fn leaf_with_member_len(len: usize) -> Vec<u8> {
    let mut leaf = LEAF.to_vec();
    leaf.resize(62 + len, 0);
    let body_len = (leaf.len() - 19) as u64;
    leaf[11..19].copy_from_slice(&body_len.to_be_bytes());
    leaf[54..62].copy_from_slice(&(len as u64).to_be_bytes());
    leaf
}

#[test]
fn inventory_rejects_oversized_members_before_copy() {
    let leaf = leaf_with_member_len(272);
    assert_eq!(leaf.len(), 334);
    FAIL_FIELD_RESERVATION.set(Some(0));
    let result = verify_leaf(&leaf, READ, lab().1);
    let pending = FAIL_FIELD_RESERVATION.replace(None);
    assert!(
        matches!(
            result,
            Err(ListReadError::Decode(ListDecodeError::Record(
                RecordDecodeError::TooLarge
            )))
        ),
        "{result:?}"
    );
    assert_eq!(pending, Some(0));
}

#[test]
fn inventory_checks_widths_before_row_reservation() {
    let mut short_with_padding = leaf_with_member_len(208);
    short_with_padding.push(0);
    short_with_padding[11..19].copy_from_slice(&252_u64.to_be_bytes());
    for (leaf, expected) in [
        (
            leaf_with_member_len(272),
            ListDecodeError::Record(RecordDecodeError::TooLarge),
        ),
        (
            leaf_with_member_len(208),
            ListDecodeError::Decode(DecodeError::Truncated),
        ),
        (
            short_with_padding,
            ListDecodeError::Decode(invalid("scoped row length")),
        ),
        (LEAF.to_vec(), ListDecodeError::OrderedBlockAllocationFailed),
    ] {
        FAIL_ROW_RESERVATION.set(true);
        let result = verify_leaf(&leaf, READ, lab().1);
        let pending = FAIL_ROW_RESERVATION.replace(false);
        assert!(
            matches!(&result, Err(ListReadError::Decode(error)) if *error == expected),
            "{result:?}"
        );
        assert_eq!(
            pending,
            expected != ListDecodeError::OrderedBlockAllocationFailed
        );
    }
}

#[test]
fn inventory_block_refusal_reports_the_requested_operation() {
    let mut leaf = LEAF.to_vec();
    leaf[8] = 0x0e;
    for operation in [READ, WRITE, RecordOperation::Delete] {
        let result = verify_leaf(&leaf, operation, lab().1);
        assert!(
            matches!(result, Err(ListReadError::Decode(ListDecodeError::Record(
            RecordDecodeError::UnsupportedFeature {
                feature: crate::encoding::record::FeatureId::ReservedRecordKind(0x0e),
                operation: actual,
            }
        ))) if actual == operation),
            "{result:?}"
        );
    }
}

#[test]
fn inventory_rejects_zero_identity_before_checking_members() {
    let (_, member) = lab();
    assert_eq!(
        AuthorityInventory::build(
            [0; 16],
            [0x33; 16],
            &[member.clone(), member],
            |_, _| -> Result<(), Infallible> { panic!("invalid inventory reached the block sink") }
        ),
        Err(ListBuildError::Value(ListEncodeError::OrderedBlock(
            invalid("scoped list identity")
        ))),
    );
}

#[test]
fn verify_custody_validates_the_expected_marker_first() {
    let (mut marker, _) = lab();
    marker.inventory = None;
    assert_eq!(
        verify_custody(&[], READ, &marker),
        Err(invalid("custody inventory presence").into()),
    );
    assert_eq!(
        verify_custody(MARKER, READ, &marker),
        Err(invalid("custody inventory presence").into()),
    );
}

#[test]
fn inventory_refuses_a_row_after_the_last_expected_member() {
    let (_, member) = lab();
    assert!(matches!(
        AuthorityInventory::verify_members::<Infallible>(
            &[member.clone(), member.clone()],
            [Ok(member.clone())].into_iter()
        ),
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "missing custody inventory member"
            }
        )))
    ));
    let extra = [Ok(member.clone()), Ok(member.clone())];
    assert!(matches!(
        AuthorityInventory::verify_members::<Infallible>(
            std::slice::from_ref(&member),
            extra.into_iter()
        ),
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "additional custody inventory member"
            }
        )))
    ));
    let trailing_error = [
        Ok(member.clone()),
        Err(inventory_error(DecodeError::Truncated)),
    ];
    assert!(matches!(
        AuthorityInventory::verify_members::<Infallible>(&[member], trailing_error.into_iter()),
        Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Truncated
        )))
    ));
}

#[test]
fn marker_header_fields_and_checksum_match_literal_bytes() {
    let (marker, _) = lab();
    let bytes = marker.encode().unwrap();
    assert_eq!(&bytes[..19], b"GRANARY\0\x13\x03\x07\0\0\0\0\0\0\0\xa0");
    assert_eq!(
        &bytes[19..52],
        &[
            0x01, 0x50, 0x2c, 0x3d, 0xf9, 0xa0, 0xf6, 0x6f, 0xd0, 0x0f, 0x4c, 0xaa, 0xa3, 0x79,
            0x64, 0xb9, 0x54, 0x75, 0xe0, 0xac, 0x4a, 0x36, 0xca, 0xdf, 0x31, 0xe9, 0xd4, 0xe2,
            0x68, 0xf5, 0x6c, 0x29, 0x78,
        ]
    );
    assert_eq!(&bytes[52..63], b"\0\0\0\0\0\0\0\x03lab");
    assert_eq!(&bytes[63..79], &[0x22; 16]);
    assert_eq!(&bytes[79..95], &[0x31; 16]);
    assert_eq!(bytes[95], 0x01);
    assert_eq!(&bytes[96..112], &[0x33; 16]);
    assert_eq!(
        &bytes[112..146],
        &[
            0x01, 0x01, 0xdd, 0xa3, 0xda, 0x8d, 0x06, 0xd1, 0x52, 0x8e, 0x6b, 0xd0, 0xf4, 0x6f,
            0x4b, 0x0f, 0x70, 0x33, 0x74, 0x83, 0xf0, 0xaa, 0x46, 0x9c, 0x1a, 0x5a, 0x3b, 0x41,
            0x63, 0x45, 0xf0, 0x91, 0x81, 0xc4,
        ]
    );
    assert_eq!(
        &bytes[146..179],
        &[
            0x01, 0x82, 0x42, 0x7c, 0x13, 0x64, 0x13, 0x82, 0x19, 0xee, 0x47, 0x6a, 0x92, 0xad,
            0x96, 0xb4, 0x75, 0x8e, 0xa3, 0x04, 0x3e, 0x20, 0xe1, 0xfc, 0xcc, 0x88, 0x58, 0x5d,
            0xd6, 0xc3, 0xef, 0x0a, 0x0f,
        ]
    );
    assert_eq!(
        &bytes[179..],
        &[
            0x64, 0xa1, 0xeb, 0x4d, 0x75, 0x77, 0x7c, 0xdf, 0xb6, 0x52, 0xc4, 0x01, 0x64, 0x32,
            0x7e, 0xaa, 0x94, 0x03, 0x85, 0x5b, 0x03, 0xcc, 0xec, 0x6d, 0xc8, 0xba, 0xda, 0x47,
            0xaf, 0x69, 0xcf, 0xfb,
        ]
    );
}

#[test]
fn directory_use_tags_match_literal_bytes_in_both_directions() {
    let (marker, mut member) = lab();
    for (tag, use_) in [
        (0x01, DirectoryUse::Authority),
        (0x02, DirectoryUse::Store),
        (0x03, DirectoryUse::Cache),
        (0x04, DirectoryUse::Receipt),
        (0x05, DirectoryUse::Export),
        (0x06, DirectoryUse::Backup),
        (0x07, DirectoryUse::Diagnostics),
    ] {
        let mut expected = marker.clone();
        expected.binding.directory_use = use_;
        if tag != 0x01 {
            expected.inventory = None;
        }
        let received = change_custody_body(MARKER, RecordKind::CustodyMarker, |body| {
            body[76] = tag;
            if tag != 0x01 {
                body[93] = 0x00;
                body.drain(94..127);
            }
        });
        assert_eq!(CustodyMarker::decode(&received, READ), Ok(expected.clone()));
        assert_eq!(expected.encode().unwrap()[95], tag);

        let mut inline = INLINE_MEMBER.to_vec();
        inline[76] = tag;
        member.binding.directory_use = use_;
        assert_eq!(CustodyMember::decode(&inline), Ok(member.clone()));
        assert_eq!(member.encode().unwrap()[76], tag);
    }
}

#[test]
fn inventory_accepts_a_member_at_its_minimum_width() {
    let (_, mut member) = lab();
    member.binding.label = VolumeName::from_bytes(b"a").unwrap();
    let mut leaf = LEAF.to_vec();
    leaf[95..103].copy_from_slice(&1_u64.to_be_bytes());
    leaf.drain(104..106);
    leaf[103] = b'a';
    leaf[11..19].copy_from_slice(&252_u64.to_be_bytes());
    leaf[54..62].copy_from_slice(&209_u64.to_be_bytes());
    assert_eq!(&leaf[62..], member.encode().unwrap());
    verify_leaf(&leaf, READ, member).unwrap();
}
