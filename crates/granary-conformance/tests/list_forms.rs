// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::num::NonZeroU64;

use granary_core::encoding::record::RecordOperation;
use granary_core::hash::GrainId;
use granary_core::lists::file::{FileChild, FileContent, FilePart, FileRoot, FileRow, FileTotals};
use granary_core::lists::folder::{
    FolderChild, FolderContent, FolderEntry, FolderEntryKind, FolderPart, FolderProfile,
    FolderRoot, FolderTotals,
};
use granary_core::manifest::{Name, SymlinkTarget};
use granary_core::sheaf::Timestamp;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn file_parts_round_trip(
        height in 1u8..=15,
        fields in proptest::collection::vec((1u64..=2_097_152, 1u64..=1000), 1..64),
    ) {
        let leaf = FilePart::Leaf(fields.iter().enumerate().map(|(index, &(length, repeat_count))| {
            FileRow { id: GrainId::of(&index.to_be_bytes()), length, repeat_count }
        }).collect());
        let upper = FilePart::Upper {
            height,
            rows: fields.iter().enumerate().map(|(index, &(length, repeat_count))| {
                FileChild {
                    id: GrainId::of(&index.to_be_bytes()),
                    totals: FileTotals { byte_count: length * repeat_count, piece_count: repeat_count },
                }
            }).collect(),
        };
        for part in [leaf, upper] {
            let wire = part.encode().unwrap();
            let decoded = FilePart::decode(&wire).unwrap();
            prop_assert_eq!(&decoded, &part);
            prop_assert_eq!(decoded.encode().unwrap(), wire);
        }
    }

    #[test]
    fn arbitrary_file_part_decode_is_total(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
        granary_core::testkit::list_parts_decode_probe(&bytes);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn folder_parts_round_trip(
        height in 1u8..=15,
        fields in proptest::collection::vec(
            (0u8..9, any::<u64>(), any::<i64>(), 0u32..1_000_000_000, 1u64..=2_097_152),
            1..64,
        ),
    ) {
        let totals = FolderTotals { name_count: 2, byte_count: 3, piece_count: 2 };
        let leaf = FolderPart::Leaf(fields.iter().enumerate().map(|(index, &(arm, policy, secs, nanos, length))| {
            let name = Name::new(format!("{index:02}").into_bytes()).unwrap();
            let id = GrainId::of(name.as_bytes());
            let kind = match arm {
                0 => FolderEntryKind::Folder(FolderContent::Empty),
                1 => FolderEntryKind::Folder(FolderContent::List(FolderRoot { id, height, totals })),
                2 => FolderEntryKind::File { executable: false, content: FileContent::Empty },
                3 | 4 => FolderEntryKind::File { executable: arm == 4, content: FileContent::Piece { id, length } },
                5 => FolderEntryKind::File {
                    executable: true,
                    content: FileContent::List(FileRoot {
                        id, height, totals: FileTotals { byte_count: length * 2, piece_count: 2 },
                    }),
                },
                6 => FolderEntryKind::Symlink(SymlinkTarget::new(b"../missing".to_vec()).unwrap()),
                _ => FolderEntryKind::Unknown {
                    tag: 0x80 | arm, grammar: 0x55, flags: if arm == 7 { 2 } else { 4 },
                    payload: length.to_be_bytes().to_vec(),
                },
            };
            FolderEntry { name, kind, policy: NonZeroU64::new(policy), mtime: (policy % 2 == 0).then_some(Timestamp { secs, nanos }) }
        }).collect());
        let upper = FolderPart::Upper {
            height,
            rows: (0..fields.len()).map(|index| {
                let first_name = Name::new(format!("{index:02}").into_bytes()).unwrap();
                FolderChild { id: GrainId::of(first_name.as_bytes()), first_name, totals }
            }).collect(),
        };
        for part in [leaf, upper] {
            for profile in [FolderProfile::WORKING, FolderProfile::COMPATIBILITY] {
                let wire = part.encode(profile).unwrap();
                let decoded = FolderPart::decode(&wire, profile, RecordOperation::Read).unwrap();
                prop_assert_eq!(&decoded, &part);
                prop_assert_eq!(decoded.encode(profile).unwrap(), wire);
            }
        }
    }
}
