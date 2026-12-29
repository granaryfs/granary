// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::overlay_test_support::{file_create_record, location, path_names, recreate};
use granary_core::rng::{Rng as _, SeededRng};

/// Inserting an empty named file counts before any stage is bound.
#[test]
fn an_unbound_empty_entry_contributes_to_unpublished_work() {
    let mut namespace = Namespace::base(&[]).unwrap();
    let p = path_names(b"file");
    namespace
        .insert_entry(&p, OverlayKind::File { content: None }, false)
        .unwrap();
    assert_eq!(
        namespace.unpublished_work(),
        UnpublishedWork {
            file_count: 1,
            bytes: 0,
            changes: true
        }
    );
    namespace.bind(1, p.clone(), 0, None).unwrap();
    assert_eq!(namespace.unpublished_work().file_count, 1);
    namespace.detach(&p).unwrap();
    assert_eq!(namespace.unpublished_work().file_count, 0);
    namespace
        .insert_entry(&p, OverlayKind::File { content: None }, false)
        .unwrap();
    namespace.detach(&p).unwrap();
    assert_eq!(namespace.unpublished_work().file_count, 0);
}

/// The kept totals equal a full walk after mixed namespace and stage records.
#[test]
fn unpublished_totals_match_a_full_count_after_seeded_records() {
    let mut namespace = Namespace::base(&[]).unwrap();
    let mut rng = SeededRng::new(43);
    let mut id = 0;
    let paths: [&[u8]; 4] = [b"one", b"two", b"three", b"four"];
    for _ in 0..128 {
        let path = paths[usize::try_from(rng.below(4)).unwrap()];
        let entry = namespace.entries.get(&path_names(path));
        let record = if let Some(entry) = entry {
            let stage_id = entry.stage_id.unwrap();
            match rng.below(3) {
                0 => Record::Truncate {
                    stage_id,
                    new_size: rng.below(100),
                },
                1 => Record::Delete {
                    at: location(path),
                    kind: DeleteKind::File {
                        stage_id: Some(stage_id),
                    },
                },
                _ => Record::SetattrExec {
                    at: location(path),
                    exec: !entry.exec,
                },
            }
        } else {
            id += 1;
            if rng.below(2) == 0 {
                file_create_record(path, id)
            } else {
                recreate(
                    Some(location(path)),
                    id,
                    Some(RecreateAnchor {
                        content: GrainId::of(b"a"),
                        size: 1,
                    }),
                )
            }
        };
        namespace.fold(&record).unwrap();
        let (count, size) = namespace
            .entries
            .values()
            .filter(|entry| matches!(entry.kind, OverlayKind::File { content: None }))
            .fold((0, 0), |(count, size), entry| {
                (count + 1, size + entry.size)
            });
        assert_eq!(
            namespace.unpublished_work(),
            UnpublishedWork {
                file_count: count,
                bytes: size,
                changes: true
            },
            "{record:?}"
        );
    }
}
