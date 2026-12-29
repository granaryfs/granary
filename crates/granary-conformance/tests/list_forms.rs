// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use granary_core::hash::GrainId;
use granary_core::lists::file::{FileChild, FilePart, FileRow, FileTotals};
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
