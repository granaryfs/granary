// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Which cache writes wait for the disk: roots, anchors and the index do,
//! objects do not.
#![cfg(test)]

use super::*;

/// How many syncs `body` makes on this thread.
fn syncs_of(body: impl FnOnce()) -> u64 {
    let before = fsync_count_for_test();
    body();
    fsync_count_for_test() - before
}

/// Objects cost no sync of their own, whether they are new or replaced.
/// Only the journal is synced, once for each full buffer and at the close.
#[test]
fn objects_are_stored_without_a_sync() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let insert_all = |cache: &mut Cache| {
        for byte in 0..=u8::MAX {
            let (id, bytes) = id_of(byte);
            assert_eq!(
                cache.insert_with_outcome(&id, &bytes),
                InsertOutcome::Cached
            );
        }
    };
    let record = cacheindex::encode_record(&Record::Insert {
        id: id_of(0).0,
        size: OBJECT_FIXTURE_BYTES,
    });
    let records_per_flush = JOURNAL_GROUP_FLUSH_BYTES.div_ceil(record.len());
    let flushes = (2 * 256 / records_per_flush) as u64;
    assert!(flushes > 0 && flushes < 10, "control: {flushes}");

    let syncs = syncs_of(|| {
        insert_all(&mut cache);
        insert_all(&mut cache);
    });
    assert_eq!(syncs, flushes);
    assert_eq!(
        syncs_of(|| cache.close().unwrap_or_else(|e| panic!("{e}"))),
        1,
        "the rest of the journal"
    );
}

/// Each write that must survive a power cut syncs its file. An anchor also
/// syncs `anchors/` and the cache root. A compaction syncs `index/` after
/// the rename of the snapshot and again after that of the journal.
#[test]
fn roots_anchors_and_the_index_are_synced() {
    let dir = ScratchDir::new();
    seed_cache_over_the_compaction_threshold(&dir.0);
    let mut cache = open(&dir.0, 1_000_000);
    let volume = vol("synced");

    assert_eq!(syncs_of(|| cache.put_root_bytes(&volume, 1, b"root")), 1);
    assert_eq!(
        syncs_of(|| cache.raise_anchor(&volume, Some(1), HintUpdate::Unchanged)),
        3
    );
    assert_eq!(
        syncs_of(|| {
            cache
                .raise_mount_anchor(&volume, 1)
                .unwrap_or_else(|e| panic!("{e}"));
        }),
        3
    );
    assert_eq!(syncs_of(|| cache.maintain()), 4);
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(w.compaction_attempts.load(Ordering::Relaxed), 1);
}
