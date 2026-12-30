// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::enrollment::PrincipalId;

const SEED: &[u8] = include_bytes!("../../../fuzz/corpus/record_decode/lab-publisher-grant");
const NONCE: RecordScope = RecordScope::BirthNonce([0x21; 16]);
/// The birth hash scope of ordinary rows.
pub(in crate::root) const BIRTH: RecordScope = RecordScope::Birth(GrainId::from_parts(
    crate::hash::HashAlgorithm::Blake3,
    [0x31; 32],
));

/// Builds the declared publisher from fixed fixture values.
fn publisher() -> Grant {
    Grant {
        binding: NONCE,
        identity: GrantIdentity::Birth(NonZeroU64::MIN),
        role: Role::Publisher,
        holder: AuthorityKey {
            principal: PrincipalId::from_bytes([0x13; 16]),
            key_id: SEED[64..96].try_into().unwrap(),
            public: SEED[96..128].try_into().unwrap(),
        },
        scope: GrantScope::Volume,
        active: None,
        expiry: None,
        end: None,
        rights: 0,
    }
}

/// Assembles one record from independent wire fields.
fn wire(binding: &[u8], identity: &[u8], role: u8, scope_and_times: &[u8], rights: u64) -> Vec<u8> {
    let mut bytes = b"GRANARY\0\x70\x03\x07".to_vec();
    let body_len = binding.len() + identity.len() + 1 + 81 + scope_and_times.len() + 8;
    bytes.extend_from_slice(&(body_len as u64).to_be_bytes());
    bytes.extend_from_slice(binding);
    bytes.extend_from_slice(identity);
    bytes.push(role);
    bytes.extend_from_slice(&SEED[47..128]);
    bytes.extend_from_slice(scope_and_times);
    bytes.extend_from_slice(&rights.to_be_bytes());
    bytes
}

/// Returns the nonce, birth index, holder and scope of the ordinary fixture.
fn birth_wire(role: u8, scope_and_times: &[u8], rights: u64) -> Vec<u8> {
    wire(&SEED[20..37], &SEED[37..46], role, scope_and_times, rights)
}

#[test]
fn ordinary_birth_has_the_fixed_bytes() {
    let expected = publisher();
    assert_eq!(Grant::decode(&SEED[1..]), Ok(expected));
    assert_eq!(expected.encode().as_deref(), Ok(&SEED[1..]));
    assert_eq!(birth_wire(3, &[0; 4], 0), &SEED[1..]);
}

#[test]
fn rights_for_each_role_are_exact_on_both_paths() {
    const TABLE: [&[u64]; 16] = [
        &[],
        &[],
        &[],
        &[0, 0x200],
        &[0, 0x200],
        &[0x200],
        &[0x400, 0x600, 0xa00, 0xe00],
        &[0, 0x200],
        &[0, 0x200],
        &[0, 0x200],
        &[0, 0x200],
        &[0, 0x200],
        &[0, 0x200],
        &[0, 0x200],
        &[0, 0x200],
        &[0, 0x200],
    ];
    for tag in 0..=u8::MAX {
        let accepted = TABLE.get(usize::from(tag)).copied().unwrap_or_default();
        let check = |rights| {
            let bytes = birth_wire(tag, &[0; 4], rights);
            let decoded = Grant::decode(&bytes);
            let encoded = Role::from_tag(tag)
                .map_err(RecordDecodeError::from)
                .and_then(|role| {
                    Grant {
                        role,
                        rights,
                        ..publisher()
                    }
                    .encode()
                });
            let expected = accepted.contains(&rights);
            assert_eq!(
                decoded.is_ok(),
                expected,
                "decode role {tag:02x}, rights {rights:016x}"
            );
            assert_eq!(
                encoded.is_ok(),
                expected,
                "encode role {tag:02x}, rights {rights:016x}"
            );
            if let Ok(grant) = decoded {
                assert_eq!(grant.role as u8, tag);
                assert_eq!(grant.rights, rights);
                assert_eq!(encoded.unwrap(), bytes);
            }
        };
        for rights in [0, 0x200, 0x400, 0x600, 0x800, 0xa00, 0xc00, 0xe00] {
            check(rights);
        }
        if !accepted.is_empty() {
            for bit in 0..64 {
                check(1 << bit);
            }
        }
        for &rights in accepted {
            for bit in 0..64 {
                check(rights | (1 << bit));
            }
        }
    }
}

#[test]
fn grant_ids_have_three_distinct_positive_forms() {
    let hash = GrainId::from_parts(crate::hash::HashAlgorithm::Blake3, [0x44; 32]);
    let mut counted = vec![1, 1];
    counted.extend_from_slice(&[0x44; 32]);
    let mut reset = counted.clone();
    reset[0] = 2;
    reset.extend_from_slice(&u64::MAX.to_be_bytes());
    for (expected, bytes) in [
        (
            GrantId::Birth(NonZeroU64::MIN),
            [0, 0, 0, 0, 0, 0, 0, 0, 1].to_vec(),
        ),
        (GrantId::Counted(hash), counted),
        (
            GrantId::Reset {
                reset: hash,
                index: NonZeroU64::MAX,
            },
            reset,
        ),
    ] {
        let mut cursor = Cursor::new(&bytes);
        assert_eq!(GrantId::take(&mut cursor), Ok(expected));
        assert_eq!(cursor.finish(), Ok(()));
        let mut encoded = Vec::new();
        expected.write(&mut encoded);
        assert_eq!(encoded, bytes);
        for end in 0..bytes.len() {
            assert!(GrantId::take(&mut Cursor::new(&bytes[..end])).is_err());
        }
        if bytes[0] != 1 {
            let mut zero = bytes.clone();
            let end = zero.len();
            zero[end - 8..].fill(0);
            assert!(GrantId::take(&mut Cursor::new(&zero)).is_err());
        }
        if bytes[0] != 0 {
            for algorithm in (0..=u8::MAX).filter(|byte| *byte != 1) {
                let mut bad = bytes.clone();
                bad[1] = algorithm;
                assert!(GrantId::take(&mut Cursor::new(&bad)).is_err());
            }
        }
        for tag in 3..=u8::MAX {
            let mut reserved = bytes.clone();
            reserved[0] = tag;
            assert_eq!(
                GrantId::take(&mut Cursor::new(&reserved)),
                Err(invalid("grant id form")),
                "tag {tag:02x} before the fields of form {}",
                bytes[0]
            );
        }
    }
}

/// Returns [`BIRTH`] as it appears in a row.
pub(in crate::root) fn ordinary_binding() -> Vec<u8> {
    let mut wire = vec![0, 1];
    wire.extend_from_slice(&[0x31; 32]);
    wire
}

/// Provides each identity and its exact wire field.
fn grant_identities() -> [(GrantIdentity, Vec<u8>); 5] {
    let mut index = vec![2];
    index.extend_from_slice(&1_u64.to_be_bytes());
    let hash = GrainId::from_parts(crate::hash::HashAlgorithm::Blake3, [0x44; 32]);
    let mut counted = vec![3, 1];
    counted.extend_from_slice(&[0x44; 32]);
    let mut reset = counted.clone();
    reset[0] = 4;
    reset.extend_from_slice(&u64::MAX.to_be_bytes());
    [
        (GrantIdentity::Birth(NonZeroU64::MIN), SEED[37..46].to_vec()),
        (GrantIdentity::EnclosingCounted, vec![1]),
        (GrantIdentity::EnclosingReset(NonZeroU64::MIN), index),
        (GrantIdentity::EstablishedCounted(hash), counted),
        (
            GrantIdentity::EstablishedReset {
                reset: hash,
                index: NonZeroU64::MAX,
            },
            reset,
        ),
    ]
}

/// Rejects reserved identity tags, zero indices and reserved counted hash algorithms.
#[test]
fn grant_identity_rejects_reserved_fields() {
    let ordinary = ordinary_binding();
    for (_, mut bytes) in grant_identities() {
        for tag in 5..=u8::MAX {
            let mut reserved = bytes.clone();
            reserved[0] = tag;
            assert_eq!(
                Grant::decode(&wire(&ordinary, &reserved, 3, &[0; 4], 0)),
                Err(invalid("grant identity form").into()),
                "tag {tag:02x} before the fields of identity {}",
                bytes[0]
            );
        }
        match bytes[0] {
            0 | 2 | 4 => {
                let end = bytes.len();
                bytes[end - 8..].fill(0);
                assert!(Grant::decode(&wire(&ordinary, &bytes, 3, &[0; 4], 0)).is_err());
            }
            3 => {
                assert!(Grant::decode(&wire(&ordinary, &bytes, 3, &[0; 4], 0)).is_ok());
                for algorithm in (0..=u8::MAX).filter(|tag| *tag != 1) {
                    bytes[1] = algorithm;
                    assert_eq!(
                        Grant::decode(&wire(&ordinary, &bytes, 3, &[0; 4], 0)),
                        Err(invalid("counted grant hash").into()),
                        "counted identity algorithm {algorithm:02x}"
                    );
                }
            }
            _ => {}
        }
    }
    assert!(Grant::decode(&wire(&SEED[20..37], &[0; 9], 3, &[0; 4], 0)).is_err());
}

#[test]
fn grant_references_follow_the_binding_and_identity_matrix() {
    // Within each mode, rows are identity tags 00 to 04. Columns are
    // neither reference, active only, end only, and both.
    const TABLE: [[[bool; 4]; 5]; 2] = [
        [
            [true, false, true, false],
            [true, false, false, false],
            [true, false, false, false],
            [true, true, true, true],
            [true, true, true, true],
        ],
        [
            [true, false, false, false],
            [false, false, false, false],
            [false, false, false, false],
            [false, false, false, false],
            [false, false, false, false],
        ],
    ];
    let ordinary = ordinary_binding();
    let reference = GrantReference {
        kind: 0x40,
        id: GrainId::from_parts(crate::hash::HashAlgorithm::Blake3, [0x44; 32]),
    };
    for ((binding, wire_binding), expectations) in
        [(BIRTH, ordinary.as_slice()), (NONCE, &SEED[20..37])]
            .into_iter()
            .zip(TABLE)
    {
        for ((identity, bytes), expectations) in grant_identities().into_iter().zip(expectations) {
            for ((active, end), accepted) in
                [(false, false), (true, false), (false, true), (true, true)]
                    .into_iter()
                    .zip(expectations)
            {
                let mut fields = vec![0];
                for present in [active, false, end] {
                    fields.push(u8::from(present));
                    if present {
                        fields.extend_from_slice(&[0x40, 1]);
                        fields.extend_from_slice(&[0x44; 32]);
                    }
                }
                let value = Grant {
                    binding,
                    identity,
                    active: active.then_some(reference),
                    end: end.then_some(reference),
                    ..publisher()
                };
                let row = wire(wire_binding, &bytes, 3, &fields, 0);
                let decoded = Grant::decode(&row);
                let encoded = value.encode();
                let case = (binding, identity, active, end);
                assert_eq!(decoded.is_ok(), accepted, "decode {case:?}");
                assert_eq!(encoded.is_ok(), accepted, "encode {case:?}");
                if accepted {
                    assert_eq!(decoded, Ok(value), "decode {case:?}");
                    assert_eq!(encoded, Ok(row), "encode {case:?}");
                }
            }
        }
    }
}

/// Returns a fixed nonempty descriptor for exercising path-list framing.
fn path_descriptor() -> Vec<u8> {
    let mut descriptor = vec![0, 0, 0, 0, 0, 0, 0, 1, 1, 1];
    descriptor.extend_from_slice(&[0x52; 32]);
    descriptor
}

#[test]
fn scopes_bind_to_their_declared_fields() {
    let descriptor = path_descriptor();
    let paths = ScopedList::decode(&descriptor, NONCE, ScopedRowKind::Path).unwrap();
    let mut path = vec![1];
    path.extend_from_slice(&descriptor);
    let mut line = vec![2];
    line.extend_from_slice(&[0x40; 16]);
    line.extend_from_slice(&9_u64.to_be_bytes());
    line.extend_from_slice(&[0x23; 16]);
    let mut site = vec![3];
    site.extend_from_slice(&[0x51; 16]);
    let mut actions = vec![4, 0x1f, 1];
    actions.extend_from_slice(&descriptor);
    for (scope, mut fields) in [
        (GrantScope::Paths(paths), path),
        (
            GrantScope::Instance {
                instance: [0x40; 16],
                line: Line::new(9, [0x23; 16]).unwrap(),
            },
            line,
        ),
        (GrantScope::Site([0x51; 16]), site),
        (
            GrantScope::Actions {
                actions: 0x1f,
                paths: Some(paths),
            },
            actions,
        ),
        (
            GrantScope::Actions {
                actions: 1,
                paths: None,
            },
            vec![4, 1, 0],
        ),
    ] {
        fields.extend_from_slice(&[0; 3]);
        let expected = Grant {
            scope,
            ..publisher()
        };
        let row = birth_wire(3, &fields, 0);
        assert_eq!(Grant::decode(&row), Ok(expected));
        assert_eq!(expected.encode(), Ok(row));
    }
}

#[test]
fn path_descriptors_require_nonempty_matching_lists() {
    let descriptor = path_descriptor();
    let foreign = ScopedList::decode(
        &descriptor,
        RecordScope::BirthNonce([0x24; 16]),
        ScopedRowKind::Path,
    )
    .unwrap();
    let wrong_kind = ScopedList::decode(&descriptor, NONCE, ScopedRowKind::Grant).unwrap();
    let empty = ScopedList::decode(&[0; 9], NONCE, ScopedRowKind::Path).unwrap();
    for invalid_paths in [foreign, wrong_kind, empty] {
        for scope in [
            GrantScope::Paths(invalid_paths),
            GrantScope::Actions {
                actions: 1,
                paths: Some(invalid_paths),
            },
        ] {
            assert!(
                Grant {
                    scope,
                    ..publisher()
                }
                .encode()
                .is_err()
            );
        }
    }
    assert!(Grant::decode(&birth_wire(3, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0)).is_err());
    let mut empty_actions = vec![4, 1, 1];
    empty_actions.extend_from_slice(&[0; 12]);
    assert!(Grant::decode(&birth_wire(3, &empty_actions, 0)).is_err());
}

#[test]
fn scopes_refuse_reserved_actions_and_zero_coordinates() {
    let descriptor = path_descriptor();
    let paths = ScopedList::decode(&descriptor, NONCE, ScopedRowKind::Path).unwrap();
    for actions in 0..=u8::MAX {
        let expected = (1..=0x1f).contains(&actions);
        for paths in [None, Some(paths)] {
            let mut fields = vec![4, actions, u8::from(paths.is_some())];
            if paths.is_some() {
                fields.extend_from_slice(&descriptor);
            }
            fields.extend_from_slice(&[0; 3]);
            let scope = GrantScope::Actions { actions, paths };
            assert_eq!(
                Grant {
                    scope,
                    ..publisher()
                }
                .encode()
                .is_ok(),
                expected
            );
            assert_eq!(Grant::decode(&birth_wire(3, &fields, 0)).is_ok(), expected);
        }
    }
    for mut fields in [
        vec![0],
        [&[1], descriptor.as_slice()].concat(),
        [&[2_u8] as &[u8], &[0x40; 16], &[0; 8], &[0x23; 16]].concat(),
        [&[3_u8] as &[u8], &[0x40; 16]].concat(),
        vec![4, 1, 0],
        [&[4, 1, 1], descriptor.as_slice()].concat(),
    ] {
        fields.extend_from_slice(&[0; 3]);
        assert!(Grant::decode(&birth_wire(3, &fields, 0)).is_ok());
        let form = fields[0];
        for tag in 5..=u8::MAX {
            fields[0] = tag;
            assert_eq!(
                Grant::decode(&birth_wire(3, &fields, 0)),
                Err(invalid("grant scope").into()),
                "tag {tag:02x} before the fields of scope {form}"
            );
        }
    }
    let line = Line::new(0, [0x23; 16]).unwrap();
    for (scope, fields) in [
        (
            GrantScope::Instance {
                instance: [0; 16],
                line,
            },
            {
                let mut fields = vec![2];
                fields.extend_from_slice(&[0; 24]);
                fields.extend_from_slice(&[0x23; 16]);
                fields.extend_from_slice(&[0; 3]);
                fields
            },
        ),
        (GrantScope::Site([0; 16]), {
            let mut fields = vec![3];
            fields.extend_from_slice(&[0; 19]);
            fields
        }),
    ] {
        assert!(
            Grant {
                scope,
                ..publisher()
            }
            .encode()
            .is_err()
        );
        assert!(Grant::decode(&birth_wire(3, &fields, 0)).is_err());
    }
    let mut bad_line = vec![2];
    bad_line.extend_from_slice(&[0x40; 16]);
    bad_line.extend_from_slice(&[0; 27]);
    assert!(Grant::decode(&birth_wire(3, &bad_line, 0)).is_err());
}

#[test]
fn expiry_is_a_declared_bound_even_at_birth() {
    for (clock_domain, start, end, valid) in [
        ([0x71; 16], 9_u64, 9_u64, true),
        ([0x71; 16], 9, 10, true),
        ([0x71; 16], 9, 8, false),
        ([0; 16], 9, 10, false),
    ] {
        let mut times = vec![0, 0, 1];
        times.extend_from_slice(&clock_domain);
        for field in [start, end, 12, 13] {
            times.extend_from_slice(&field.to_be_bytes());
        }
        times.push(0);
        let row = birth_wire(3, &times, 0);
        let expiry = Some(GrantBound {
            clock_domain,
            start,
            end,
            allowance: 12,
            max_request_life: 13,
        });
        let expected = Grant {
            expiry,
            ..publisher()
        };
        if valid {
            assert_eq!(Grant::decode(&row), Ok(expected));
            assert_eq!(expected.encode(), Ok(row));
        } else {
            assert!(Grant::decode(&row).is_err());
            assert!(expected.encode().is_err());
        }
    }
}

#[test]
fn grant_rejects_reserved_and_short_fields() {
    let bytes = &SEED[1..];
    for end in 0..bytes.len() {
        assert!(Grant::decode(&bytes[..end]).is_err(), "cut at {end}");
        if end >= 19 {
            let mut short = bytes[..end].to_vec();
            short[11..19].copy_from_slice(&((end - 19) as u64).to_be_bytes());
            assert!(Grant::decode(&short).is_err(), "body cut at {end}");
        }
    }
    for (at, accepted) in [(8, 0x70), (9, 3), (10, 7), (62, 1)] {
        for tag in (0..=u8::MAX).filter(|byte| *byte != accepted) {
            let mut invalid = bytes.to_vec();
            invalid[at] = tag;
            assert!(Grant::decode(&invalid).is_err(), "byte {at} = {tag:02x}");
        }
    }
    for tag in 2..=u8::MAX {
        let mut row = bytes.to_vec();
        row[19] = tag;
        assert!(Grant::decode(&row).is_err(), "record scope mode {tag}");
        for at in 1..=3 {
            let mut times = [0; 4];
            times[at] = tag;
            assert!(
                Grant::decode(&birth_wire(3, &times, 0)).is_err(),
                "option {at}, tag {tag}"
            );
        }
        assert!(Grant::decode(&birth_wire(3, &[4, 1, tag, 0, 0, 0], 0)).is_err());
    }
    let mut zero = bytes.to_vec();
    zero[20..36].fill(0);
    assert!(Grant::decode(&zero).is_err());
    for binding in [
        RecordScope::BirthNonce([0; 16]),
        RecordScope::Inventory([0x21; 16]),
    ] {
        assert!(
            Grant {
                binding,
                ..publisher()
            }
            .encode()
            .is_err()
        );
    }
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert!(Grant::decode(&extra).is_err());
    extra[18] += 1;
    assert!(Grant::decode(&extra).is_err());
}

/// Rejects every reserved option tag even when a valid payload follows.
#[test]
fn grant_rejects_reserved_presence_before_valid_values() {
    let seed = include_bytes!("../../../fuzz/corpus/record_decode/established-scoped-grant");
    let bytes = &seed[1..];
    assert!(Grant::decode(bytes).is_ok());
    for (at, field) in [
        (179, "paths"),
        (222, "active"),
        (257, "expiry"),
        (306, "end"),
    ] {
        assert_eq!(bytes[at], 1, "{field} offset");
        let mut row = bytes.to_vec();
        for tag in 2..=u8::MAX {
            row[at] = tag;
            assert_eq!(
                Grant::decode(&row),
                Err(invalid("grant option tag").into()),
                "{field} presence {tag:02x}"
            );
        }
    }
}

/// Exercises both ends of the frame cap and every reference in the widest row.
#[test]
fn maximum_grant_and_reference_algorithms_are_bounded() {
    use crate::hash::HashAlgorithm;

    let binding = ordinary_binding();
    let mut identity = vec![4, 1];
    identity.extend_from_slice(&[0x44; 32]);
    identity.extend_from_slice(&u64::MAX.to_be_bytes());
    let mut descriptor = u64::MAX.to_be_bytes().to_vec();
    descriptor.extend_from_slice(&[1, 1]);
    descriptor.extend_from_slice(&[0x52; 32]);
    let mut fields = vec![4, 0x1f, 1];
    fields.extend_from_slice(&descriptor);
    fields.extend_from_slice(&[1, 0x40, 1]);
    fields.extend_from_slice(&[0x61; 32]);
    fields.push(1);
    fields.extend_from_slice(&[0x71; 16]);
    for clock in [0, u64::MAX, 12, 13] {
        fields.extend_from_slice(&clock.to_be_bytes());
    }
    fields.extend_from_slice(&[1, 0x51, 1]);
    fields.extend_from_slice(&[0x62; 32]);
    let expected = Grant {
        binding: BIRTH,
        identity: GrantIdentity::EstablishedReset {
            reset: GrainId::from_parts(HashAlgorithm::Blake3, [0x44; 32]),
            index: NonZeroU64::MAX,
        },
        scope: GrantScope::Actions {
            actions: 0x1f,
            paths: Some(ScopedList::decode(&descriptor, BIRTH, ScopedRowKind::Path).unwrap()),
        },
        active: Some(GrantReference {
            kind: 0x40,
            id: GrainId::from_parts(HashAlgorithm::Blake3, [0x61; 32]),
        }),
        expiry: Some(GrantBound {
            clock_domain: [0x71; 16],
            start: 0,
            end: u64::MAX,
            allowance: 12,
            max_request_life: 13,
        }),
        end: Some(GrantReference {
            kind: 0x51,
            id: GrainId::from_parts(HashAlgorithm::Blake3, [0x62; 32]),
        }),
        ..publisher()
    };
    let bytes = wire(&binding, &identity, 3, &fields, 0);
    assert_eq!(bytes.len(), 349);
    let seed = include_bytes!("../../../fuzz/corpus/record_decode/established-scoped-grant");
    assert_eq!(bytes, &seed[1..]);
    assert_eq!(Grant::decode(&bytes), Ok(expected));
    assert_eq!(expected.encode(), Ok(bytes.clone()));

    for (at, field) in [
        (20, "birth hash"),
        (54, "reset hash"),
        (189, "path root"),
        (224, "activation hash"),
        (308, "end hash"),
    ] {
        assert_eq!(bytes[at], 1, "{field} offset");
        for algorithm in (0..=u8::MAX).filter(|tag| *tag != 1) {
            let mut bad = bytes.clone();
            bad[at] = algorithm;
            assert!(
                Grant::decode(&bad).is_err(),
                "{field} algorithm {algorithm}"
            );
        }
    }
    let mut extra = bytes;
    extra.push(0);
    assert_eq!(Grant::decode(&extra), Err(RecordDecodeError::TooLarge));
}

/// Preserves declarations whose applicability is decided by the enclosing proof.
#[test]
fn grant_exposes_declared_subject_and_coordinates() {
    let mut bytes = SEED[1..].to_vec();
    bytes[20] = 0x31;
    bytes[44] = 2;
    bytes[45] = 4;
    bytes[46] = 0x12;
    let grant = Grant::decode(&bytes).unwrap();
    let mut nonce = [0x21; 16];
    nonce[0] = 0x31;
    assert_eq!(grant.binding, RecordScope::BirthNonce(nonce));
    assert_eq!(
        grant.identity,
        GrantIdentity::Birth(NonZeroU64::new(2).unwrap())
    );
    assert_eq!(grant.role, Role::Landing);
    let mut holder = [0x13; 16];
    holder[0] = 0x12;
    assert_eq!(grant.holder.principal, PrincipalId::from_bytes(holder));

    let mut fields = vec![2];
    fields.extend_from_slice(&[0x41; 16]);
    fields.extend_from_slice(&1_u64.to_be_bytes());
    fields.extend_from_slice(&[0x52; 16]);
    fields.extend_from_slice(&[0; 3]);
    assert_eq!(
        Grant::decode(&birth_wire(3, &fields, 0)).unwrap().scope,
        GrantScope::Instance {
            instance: [0x41; 16],
            line: Line::new(1, [0x52; 16]).unwrap()
        },
    );
}

/// Checks both path descriptors against the existing rooted path and name blocks.
#[test]
fn grant_path_lists_use_the_rooted_path_rows() {
    use std::convert::Infallible;

    use crate::lists::path::verify_path_scope;

    let path = include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/one-nonce-path-leaf");
    let name = include_bytes!("../../../fuzz/corpus/ordered_blocks_decode/one-name-leaf");
    let path_id = GrainId::of(path);
    let name_id = GrainId::of(name);
    let mut descriptor = vec![0, 0, 0, 0, 0, 0, 0, 1, 1];
    descriptor.extend_from_slice(&path_id.to_bytes());

    for mut fields in [vec![1], vec![4, 1, 1]] {
        fields.extend_from_slice(&descriptor);
        fields.extend_from_slice(&[0; 3]);
        let grant = Grant::decode(&birth_wire(3, &fields, 0)).unwrap();
        let paths = match grant.scope {
            GrantScope::Paths(paths)
            | GrantScope::Actions {
                paths: Some(paths), ..
            } => paths,
            scope => panic!("expected a path list, got {scope:?}"),
        };
        assert_eq!(paths.encode(), descriptor);

        let mut fetched = Vec::new();
        let result = verify_path_scope(
            grant.binding,
            &paths.encode(),
            1,
            1,
            |binding, bytes| binding == NONCE && bytes == descriptor,
            |id, cap| {
                fetched.push(id);
                Ok::<_, Infallible>(
                    [(path_id, path.as_slice()), (name_id, name.as_slice())]
                        .into_iter()
                        .find_map(|(expected, bytes)| {
                            (id == expected && bytes.len() <= cap).then_some(bytes)
                        }),
                )
            },
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(fetched, [path_id, name_id]);
    }
}
