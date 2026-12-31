// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::{convert::Infallible, num::NonZeroU64};

use granary_core::encoding::record::{
    AuthoritySet, Extensions, FeatureId, Line, Position, RecordDecodeError, RecordKind,
    RecordOperation, open_custody_record, open_record_for_operation, open_signed_record,
    record_envelope, take_required_feature_ids,
};
use granary_core::encoding::{Cursor, DecodeError};
use granary_core::enrollment::{PRINCIPAL_ID_LEN, PrincipalId};
use granary_core::hash::{DIGEST_LEN, GrainId, HashAlgorithm};
use granary_core::lists::folder::{FolderEntry, FolderEntryKind, FolderPart, FolderProfile};
use granary_core::lists::{ListDecodeError, RecordScope, RecordValue, ScopedList, ScopedRowKind};
use granary_core::manifest::Name;
use granary_core::root::{
    Birth, BirthProfiles, CoApproverChoice, NamespaceIdentity, NamespaceUse, RecoveryChoice,
    RootLocator, RootProtocol, VolumeName, VolumeSetting,
};
use granary_core::testkit::record_decode_probe;
use proptest::prelude::*;

const OPERATIONS: [(RecordOperation, u8); 3] = [
    (RecordOperation::Read, 1),
    (RecordOperation::Decide, 2),
    (RecordOperation::Delete, 4),
];

const CUSTODY_KINDS: [RecordKind; 2] = [RecordKind::CustodyMarker, RecordKind::AuthorityInventory];
/// The ordinary birth after one selector byte. Its signed trailer starts at 1109.
const BIRTH_SEED: &[u8] =
    include_bytes!("../../granary-core/fuzz/corpus/record_decode/genesis-birth");
const PROVISIONER_PURPOSE: u8 = 0x0f;
const ED25519_ALGORITHM: u8 = 1;
const SIGNATURE_LEN: usize = 64;

const FOLDER_OPTIONAL_FLAGS: [(RecordOperation, u8, u8); 8] = [
    (RecordOperation::Read, 1, 0),
    (RecordOperation::Read, 1, 2),
    (RecordOperation::Read, 1, 4),
    (RecordOperation::Read, 1, 6),
    (RecordOperation::Decide, 2, 0),
    (RecordOperation::Decide, 2, 4),
    (RecordOperation::Delete, 4, 0),
    (RecordOperation::Delete, 4, 2),
];

proptest! {
    #[test]
    fn optional_extensions_preserve_frames_and_refuse_when_required(
        fields in proptest::collection::btree_map(
            any::<u8>(),
            (any::<u8>(), 0..8_u8, proptest::collection::vec(any::<u8>(), 0..128)),
            1..=16,
        ),
        (operation, bit) in prop::sample::select(OPERATIONS.to_vec()),
    ) {
        let mut bytes = (fields.len() as u64).to_be_bytes().to_vec();
        let mut frames = Vec::new();
        for (&kind, (grammar, flags, payload)) in &fields {
            let start = bytes.len();
            bytes.extend_from_slice(&[kind, *grammar, flags & !bit]);
            bytes.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            bytes.extend_from_slice(payload);
            frames.push(start..bytes.len());
        }
        let mut cursor = Cursor::new(&bytes);
        let decoded = Extensions::take(&mut cursor, 3, operation).unwrap();
        prop_assert_eq!(cursor.finish(), Ok(()));
        prop_assert_eq!(decoded.raw, bytes.as_slice());
        prop_assert_eq!(decoded.items.len(), fields.len());
        for ((item, range), (&kind, (grammar, flags, payload))) in
            decoded.items.iter().zip(&frames).zip(&fields)
        {
            prop_assert_eq!((item.kind, item.grammar, item.flags), (kind, *grammar, flags & !bit));
            prop_assert_eq!(item.payload, payload);
            prop_assert_eq!(item.raw, &bytes[range.clone()]);
        }
        let last = frames.last().unwrap().start;
        bytes[last + 2] |= bit;
        let error = if bytes[last + 1] == 3 {
            RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ExtensionKind(bytes[last]),
                operation,
            }
        } else {
            RecordDecodeError::UnknownVersion { version: bytes[last + 1] }
        };
        prop_assert_eq!(Extensions::take(&mut Cursor::new(&bytes), 3, operation), Err(error));
    }

    #[test]
    fn folder_extensions_round_trip_and_refuse_required_operations(
        kind in 0x80..=0x83_u8,
        grammar in any::<u8>(),
        payload in proptest::collection::vec(any::<u8>(), 0..128),
        (operation, bit, optional_flags) in prop::sample::select(FOLDER_OPTIONAL_FLAGS.to_vec()),
    ) {
        let profile = FolderProfile::WORKING;
        let part = FolderPart::Leaf(vec![FolderEntry {
            name: Name::new(b"a".to_vec()).unwrap(),
            policy: None,
            mtime: None,
            kind: FolderEntryKind::Unknown {
                tag: kind,
                grammar,
                flags: optional_flags,
                payload,
            },
        }]);
        let mut bytes = part.encode(profile).unwrap();
        let decoded = FolderPart::decode(&bytes, profile, operation).unwrap();
        prop_assert_eq!(&decoded, &part);
        prop_assert_eq!(decoded.encode(profile).unwrap(), &bytes[..]);

        // 19-byte envelope, 33-byte leaf header, 9-byte name, kind, mask, grammar.
        prop_assert_eq!(bytes[64], optional_flags);
        bytes[64] |= bit;
        prop_assert_eq!(
            FolderPart::decode(&bytes, profile, operation),
            Err(ListDecodeError::Record(RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ReservedFolderEntry(kind), operation,
            }))
        );
    }

    #[test]
    fn feature_ids_validate_the_whole_set_before_refusing(
        ids in proptest::collection::btree_set(1..=u64::MAX, 2..64),
        (operation, _) in prop::sample::select(OPERATIONS.to_vec()),
    ) {
        let mut bytes = (ids.len() as u64).to_be_bytes().to_vec();
        for id in &ids {
            bytes.extend_from_slice(&id.to_be_bytes());
        }
        let mut cursor = Cursor::new(&bytes);
        prop_assert_eq!(
            take_required_feature_ids(&mut cursor, operation),
            Err(RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::Number(*ids.first().unwrap()), operation,
            })
        );
        prop_assert_eq!(cursor.finish(), Ok(()));

        let last = bytes.len() - 8;
        let penult = last - 8;
        let mut tail = ids.iter().rev();
        let max_id = *tail.next().unwrap();
        let penult_id = *tail.next().unwrap();
        bytes[last..].copy_from_slice(&penult_id.to_be_bytes());
        prop_assert_eq!(
            take_required_feature_ids(&mut Cursor::new(&bytes), operation),
            Err(DecodeError::Invalid { what: "feature id order" }.into())
        );
        bytes[penult..last].copy_from_slice(&max_id.to_be_bytes());
        prop_assert_eq!(
            take_required_feature_ids(&mut Cursor::new(&bytes), operation),
            Err(DecodeError::Invalid { what: "feature id order" }.into())
        );
        bytes[last..].fill(0);
        prop_assert_eq!(
            take_required_feature_ids(&mut Cursor::new(&bytes), operation),
            Err(DecodeError::Invalid { what: "feature id" }.into())
        );
    }

    /// Builds valid namespace-identity and custody frames with generated bodies
    /// and verifies that opening each reproduces its exact header, body, and
    /// trailer bytes.
    #[test]
    fn namespace_identity_and_custody_frames_round_trip(
        body in proptest::collection::vec(any::<u8>(), 0..256),
        principal in any::<[u8; PRINCIPAL_ID_LEN]>(),
        key_id in any::<[u8; DIGEST_LEN]>(),
        signature_halves in any::<[[u8; 32]; 2]>(),
        checksum in any::<[u8; DIGEST_LEN]>(),
        custody_kind in prop::sample::select(CUSTODY_KINDS.to_vec()),
        (operation, _) in prop::sample::select(OPERATIONS.to_vec()),
    ) {
        let mut signature = [0_u8; SIGNATURE_LEN];
        signature[..32].copy_from_slice(&signature_halves[0]);
        signature[32..].copy_from_slice(&signature_halves[1]);

        let header = record_envelope(
            RecordKind::NamespaceIdentity,
            3,
            body.len() as u64,
            usize::MAX,
        )
        .unwrap();
        let mut signed_bytes = header.to_vec();
        signed_bytes.extend_from_slice(&body);
        signed_bytes.extend_from_slice(&1_u64.to_be_bytes());
        signed_bytes.push(PROVISIONER_PURPOSE);
        signed_bytes.extend_from_slice(&principal);
        signed_bytes.push(ED25519_ALGORITHM);
        signed_bytes.extend_from_slice(&key_id);
        signed_bytes.push(0);
        let prefix_len = signed_bytes.len();
        signed_bytes.extend_from_slice(&signature);

        let envelope = open_record_for_operation(
            &signed_bytes,
            RecordKind::NamespaceIdentity,
            3,
            operation,
            signed_bytes.len(),
        )
        .unwrap();
        prop_assert_eq!(envelope.body(), body.as_slice());
        let signed = open_signed_record(envelope).unwrap();
        prop_assert_eq!(signed.signed_prefix(), &signed_bytes[..prefix_len]);
        prop_assert_eq!(signed.descriptors().len(), 1);
        let descriptor = signed.descriptors()[0];
        prop_assert_eq!(descriptor.purpose, PROVISIONER_PURPOSE);
        prop_assert_eq!(descriptor.principal.as_bytes(), &principal);
        prop_assert_eq!(descriptor.key_id, &key_id);
        prop_assert_eq!(descriptor.grant_id, None);
        prop_assert_eq!(signed.signatures(), &[signature]);
        let mut rebuilt_signed = signed.signed_prefix().to_vec();
        rebuilt_signed.extend_from_slice(&signed.signatures()[0]);
        prop_assert_eq!(rebuilt_signed, signed_bytes);

        let custody_header =
            record_envelope(custody_kind, 3, body.len() as u64, usize::MAX).unwrap();
        let mut custody_bytes = custody_header.to_vec();
        custody_bytes.extend_from_slice(&body);
        let auth_prefix_len = custody_bytes.len();
        custody_bytes.extend_from_slice(&checksum);

        let custody_envelope = open_record_for_operation(
            &custody_bytes,
            custody_kind,
            3,
            operation,
            custody_bytes.len(),
        )
        .unwrap();
        prop_assert_eq!(custody_envelope.body(), body.as_slice());
        let custody = open_custody_record(custody_envelope).unwrap();
        prop_assert_eq!(
            custody.authenticated_prefix(),
            &custody_bytes[..auth_prefix_len]
        );
        prop_assert_eq!(custody.checksum(), &checksum);
        let mut rebuilt_custody = custody.authenticated_prefix().to_vec();
        rebuilt_custody.extend_from_slice(custody.checksum());
        prop_assert_eq!(rebuilt_custody, custody_bytes);
    }

    #[test]
    fn setting_records_round_trip(
        bytes in any::<[u8; 32]>(),
        nonce in any::<[u8; 16]>().prop_filter("nonzero nonce", |id| *id != [0; 16]),
        position in prop::option::of((
            any::<u64>(),
            prop_oneof![Just((0, 0)), (1..=u64::MAX, 1..=u64::MAX)],
        )),
        code in any::<u64>(),
        value in any::<u64>(),
        genesis in any::<bool>(),
    ) {
        let (binding, predecessor) = if genesis {
            (RecordScope::BirthNonce(nonce), None)
        } else {
            (
                RecordScope::Birth(GrainId::from_parts(HashAlgorithm::Blake3, bytes)),
                position.map(|(generation, (entry, index))| {
                    Position::new(Line::new(generation, nonce).unwrap(), entry, index).unwrap()
                }),
            )
        };
        let setting = VolumeSetting { binding, code, predecessor, value };
        prop_assert_eq!(VolumeSetting::decode(&setting.encode().unwrap()), Ok(setting));
    }

    #[test]
    fn valid_births_round_trip(
        nonce in 1_u8..,
        steps in proptest::collection::vec((2_u64..1 << 40, 0_u64..1 << 40), 1..8),
        copies in proptest::collection::btree_set(prop::array::uniform16(1_u8..), 0..8),
        threshold in 1_u64..,
        co_approver in proptest::option::of(1_u64..),
        separate in any::<bool>(),
        working in any::<bool>(),
    ) {
        let read = RecordOperation::Read;
        // The first byte of the seed selects a probe.
        let (mut birth, _, _) = Birth::decode(&BIRTH_SEED[1..], read).unwrap();
        birth.nonce = [nonce; 16];
        let list = |list: ScopedList, kind| {
            ScopedList::decode(&list.encode(), RecordScope::BirthNonce([nonce; 16]), kind).unwrap()
        };
        birth.grants = list(birth.grants, ScopedRowKind::Grant);
        birth.settings = list(birth.settings, ScopedRowKind::Setting);
        let mut end = 0;
        birth.number_ranges = steps
            .into_iter()
            .map(|(gap, len)| {
                let first = end + gap;
                end = first + len;
                (first, end)
            })
            .collect();
        let copies: Vec<_> = copies.into_iter().collect();
        birth.copy_ids = &copies;
        birth.approval_threshold = NonZeroU64::new(threshold).unwrap();
        if let Some(index) = co_approver {
            birth.co_approver = CoApproverChoice::Grant(NonZeroU64::new(index).unwrap());
        }
        if separate {
            let keys = birth.receipt_setup.places().iter().map(|place| place.witness).collect();
            birth.recovery = RecoveryChoice::Separate(AuthoritySet::new(1, keys).unwrap());
        }
        if working {
            birth.profiles = BirthProfiles::Working;
        }

        let prefix = birth.encode(read).unwrap();
        let signed = [&prefix, &BIRTH_SEED[1109..]].concat();
        let (decoded, _, _) = Birth::decode(&signed, read).unwrap();
        prop_assert_eq!(format!("{decoded:?}"), format!("{birth:?}"));
        prop_assert_eq!(decoded.encode(read).unwrap(), prefix);
    }

    /// Checks typed claims and exact signed bytes for every namespace use.
    #[test]
    fn namespace_identities_round_trip(
        birth in any::<[u8; DIGEST_LEN]>(),
        label in "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?",
        ids in prop::array::uniform3(
            any::<[u8; 16]>().prop_filter("nonzero instance or namespace ID", |id| *id != [0; 16]),
        ),
        protocol in prop::sample::select(vec![
            RootProtocol::S3, RootProtocol::PinnedTls, RootProtocol::ProtectedLocal,
        ]),
        location in any::<[[u8; 16]; 2]>(),
        principal in any::<[u8; PRINCIPAL_ID_LEN]>(),
        key_id in any::<[u8; DIGEST_LEN]>(),
        signature in any::<[u8; SIGNATURE_LEN]>(),
        (operation, _) in prop::sample::select(OPERATIONS.to_vec()),
    ) {
        let [instance, namespace, source] = ids;
        let [location_namespace, root] = location.map(|bytes| {
            RecordValue::build(&bytes, |_, _| Ok::<_, Infallible>(())).unwrap()
        });
        let locator = RootLocator::new(protocol, location_namespace, root).unwrap();
        let label = VolumeName::new(label).unwrap();
        for (namespace_use, source_instance) in [
            (NamespaceUse::Active, None),
            (NamespaceUse::Backup, Some(source)),
            (NamespaceUse::Regional, Some(source)),
            (NamespaceUse::Scratch, None),
        ] {
            let identity = NamespaceIdentity {
                birth: GrainId::from_parts(HashAlgorithm::Blake3, birth),
                label: label.clone(),
                instance,
                namespace,
                namespace_use,
                locator,
                source_instance,
                provisioner: PrincipalId::from_bytes(principal),
                provisioner_key_id: key_id,
            };
            let prefix = identity.encode_signed_prefix().unwrap();
            let bytes = [prefix.as_slice(), &signature].concat();
            let (decoded, signed) = NamespaceIdentity::decode(&bytes, operation).unwrap();
            prop_assert_eq!(&decoded, &identity);
            prop_assert_eq!(signed.signed_prefix(), prefix.as_slice());
            prop_assert_eq!(signed.signatures(), &[signature]);
            prop_assert_eq!(decoded.encode_signed_prefix().unwrap(), prefix);
        }
    }

    /// Runs every record-field probe for each generated payload.
    #[test]
    fn arbitrary_record_field_decode_is_total(
        bytes in proptest::collection::vec(any::<u8>(), 0..8192),
    ) {
        let mut input = vec![0];
        input.extend(bytes);
        for selector in 4..=20 {
            input[0] = selector;
            prop_assert!(record_decode_probe(&input).is_some(), "missing selector {}", selector);
        }
    }
}
