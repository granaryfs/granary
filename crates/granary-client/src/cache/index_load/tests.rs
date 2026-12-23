// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::cache::index_load` — index recovery: the bounded
//! readers, the per-entry admission rule, the capped walk and the two load
//! paths.
//!
#![cfg(test)]

use std::ffi::OsStr;

use crate::cache::tests::{
    OBJECT_FIXTURE_BYTES, ScratchDir, WarnCounter, close_with_inserts, corrupt_index_snapshot,
    fixed_free_space, flush_and_drop_inserts, id_of, open, plant_unindexed_object, plenty,
    read_index_fixture, remove_index_directory, replace_snapshot_with_fifo,
    symlink_index_directory, symlink_object_leaf, symlink_snapshot, tear_insert_record,
};
use crate::cache::{WATERMARK_MIN_BYTES, space::FreeSpaceInfo};

use super::*;

#[test]
fn cold_rebuild_encodes_descending_entries_in_id_order() {
    let (first, _) = id_of(30);
    let (last, _) = id_of(31);
    assert!(
        last > first,
        "fixture must reach the encoder in descending ID order"
    );
    let expected = [(first, 1), (last, 2)];
    let mut entries = [expected[1], expected[0]];

    let snapshot = encode_rebuilt_snapshot(&mut entries).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(cacheindex::decode_snapshot(&snapshot).unwrap(), expected);
    assert_eq!(entries, expected, "the live index must use the same order");
}

#[test]
fn an_empty_journal_round_trips_through_decode_journal() {
    let bytes = empty_journal_bytes();
    let (records, tail) = cacheindex::decode_journal(&bytes).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(records, Vec::new());
    assert_eq!(tail, JournalTail::CleanEof);
}

#[test]
fn load_index_requests_a_directory_sync_when_it_writes_the_journal() {
    for (case, remove, writes_journal) in [
        ("first creation", &["snapshot", "journal"][..], true),
        ("snapshot without journal", &["journal"][..], true),
        ("rebuild", &["snapshot"][..], true),
        ("clean pair", &[][..], false),
    ] {
        let dir = ScratchDir::new();
        close_with_inserts(&dir.0, [80]);
        let journal_before = read_index_fixture(&dir.0, "journal");
        let index = crate::fsguard::at::anchor(&dir.0.join("index"), true).unwrap();
        for name in remove {
            crate::fsguard::at::unlink_file(&index, OsStr::new(name)).unwrap();
        }

        let (_, plan, _) = load_index(
            &dir.0,
            &AtomicU64::new(0),
            &AtomicU64::new(0),
            plenty().as_ref(),
            false,
        )
        .unwrap();
        assert!(
            matches!(
                (plan, writes_journal),
                (JournalOpenPlan::SyncDirectory, true) | (JournalOpenPlan::OpenAtEnd, false)
            ),
            "{case}: wrong journal open plan"
        );
        let expected = if writes_journal {
            empty_journal_bytes()
        } else {
            journal_before
        };
        assert_eq!(read_index_fixture(&dir.0, "journal"), expected, "{case}");
    }
}

#[test]
fn load_index_read_only_never_rewrites_a_corrupt_snapshot() {
    let dir = ScratchDir::new();
    let [_id] = close_with_inserts(&dir.0, [70]);

    corrupt_index_snapshot(&dir.0);
    let before = read_index_fixture(&dir.0, "snapshot");

    // A snapshot that exists and cannot be decoded is untrusted.
    match load_index_read_only_path(&dir.0).unwrap_or_else(|e| panic!("{e}")) {
        VerifyIndex::Untrusted { rel_path, .. } => assert_eq!(rel_path, "index/snapshot"),
        VerifyIndex::Trusted(state) => panic!(
            "a corrupt snapshot must never read as a trustworthy index — folding it to \
             empty is what let a damaged cache verify clean: {:?}",
            state.entries
        ),
    }
    let after = read_index_fixture(&dir.0, "snapshot");
    assert_eq!(before, after, "load_index_read_only must never write");
}

/// `index/` swapped for a symlink after `open_for_verify`'s structural
/// check is the same tamper that check refuses, so the loader refuses it
/// too (cannot-open), rather than reporting `index/snapshot` as an
/// untrustworthy finding and exiting 1.
#[test]
fn load_index_read_only_refuses_an_index_symlinked_after_the_structural_check() {
    let dir = ScratchDir::new();
    let [_id] = close_with_inserts(&dir.0, [72]);
    let elsewhere = ScratchDir::new();
    symlink_index_directory(&dir.0, &elsewhere.0);
    match load_index_read_only_path(&dir.0) {
        Err(CacheError::Io { context, .. }) => assert_eq!(context, "verify: stat index/"),
        other => panic!("a symlinked index/ must be refused, got {other:?}"),
    }
}

#[test]
fn load_index_read_only_accepts_an_initialized_cache_without_index() {
    let absent = ScratchDir::new();
    drop(open(&absent.0, 1_000_000));
    let index = absent.0.join("index");
    assert!(crate::fsguard::at::anchor(&index, true).is_ok());
    remove_index_directory(&index);
    let error = crate::fsguard::at::anchor(&index, true).expect_err("removed the index directory");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    match load_index_read_only_path(&absent.0) {
        Ok(VerifyIndex::Trusted(state)) => assert!(state.entries.is_empty()),
        other => panic!("an absent index/ is the empty state, got {other:?}"),
    }
}

/// A TORN TAIL is not the same as an untrustworthy journal.
/// `decode_journal` reports exactly how far the clean prefix runs,
/// and the fold uses only that — so the pair is still TRUSTED and
/// the trusted prefix is what gets compared. Nothing truncates the
/// file: the torn tail is the next WRITER's business, and this path
/// has no writer.
#[test]
fn a_torn_journal_tail_is_trusted_up_to_its_clean_prefix() {
    let dir = ScratchDir::new();
    let [id1, id2] = flush_and_drop_inserts(&dir.0, [80, 81]);

    tear_insert_record(&dir.0, 2);

    let before = read_index_fixture(&dir.0, "journal");
    let VerifyIndex::Trusted(index) =
        load_index_read_only_path(&dir.0).unwrap_or_else(|e| panic!("{e}"))
    else {
        panic!("a torn TAIL is a decodable prefix, not an untrustworthy journal");
    };
    assert!(
        index.entries.iter().any(|(id, _)| *id == id1),
        "the trusted prefix must survive"
    );
    assert!(
        !index.entries.iter().any(|(id, _)| *id == id2),
        "the torn record must not be adopted"
    );
    assert_eq!(
        read_index_fixture(&dir.0, "journal"),
        before,
        "and the tear is left exactly as found — this path never truncates"
    );
}

fn load_index_read_only_path(root: &Path) -> Result<VerifyIndex, CacheError> {
    let anchored = crate::fsguard::at::anchor(root, true).unwrap_or_else(|e| panic!("{e}"));
    load_index_read_only(&anchored, root)
}

/// `index/snapshot` and `index/journal` must be opened
/// `O_NOFOLLOW`, the same as `lock`/`guard` — a planted symlink
/// there must never be read through, regardless of what is on the
/// other side (an attacker-controlled file outside the cache root
/// could otherwise be substituted for the trusted index).
#[test]
fn read_index_file_bounded_refuses_a_symlinked_snapshot() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish a real snapshot/journal

    let outside = ScratchDir::new();
    let snapshot_path = symlink_snapshot(&dir.0, &outside.0.join("forged-snapshot"));

    assert!(
        matches!(
            read_index_file_bounded(&snapshot_path, "snapshot"),
            IndexFileRead::Untrustworthy
        ),
        "a symlinked index file must never be read through (O_NOFOLLOW)"
    );
}

#[test]
fn the_walk_adoption_cap_stops_adopting_and_warns() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000)); // establish the marker + directory layout

    // Four legitimate, distinct, correctly-fanned-out objects.
    for byte in 0u8..4 {
        let (id, bytes) = id_of(120u8.wrapping_add(byte));
        plant_unindexed_object(&dir.0, &id, &bytes);
    }

    let walk_reads = AtomicU64::new(0);
    let txn_counter = AtomicU64::new(0);
    let free_space = plenty();

    let counter = WarnCounter::default();
    let subscriber = tracing_subscriber::registry().with(counter.clone());
    let (state, plan) = tracing::subscriber::with_default(subscriber, || {
        cold_rebuild_walk_capped(&dir.0, &walk_reads, &txn_counter, free_space.as_ref(), 2)
            .unwrap_or_else(|e| panic!("{e}"))
    });

    assert!(matches!(plan, JournalOpenPlan::SyncDirectory));
    assert_eq!(
        state.entries.len(),
        2,
        "adoption must stop at the injected cap, not adopt all four"
    );
    assert!(
        counter.0.load(Ordering::SeqCst) >= 1,
        "the cap being reached must warn"
    );
}

/// A symlinked leaf is ineligible for adoption even inside a real fanout.
/// `admit_walk_entry` uses `DirEntry::metadata`, which reads the leaf's own
/// metadata without following the symlink.
#[test]
fn cold_rebuild_never_adopts_a_symlinked_leaf_inside_a_real_fanout_directory() {
    let dir = ScratchDir::new();
    let outside = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));

    let (id, bytes) = id_of(88);
    symlink_object_leaf(&dir.0, &id, &outside.0.join("victim"), &bytes);

    let walk_reads = AtomicU64::new(0);
    let txn_counter = AtomicU64::new(0);
    let free_space = plenty();
    let (state, plan) = cold_rebuild_walk(&dir.0, &walk_reads, &txn_counter, free_space.as_ref())
        .unwrap_or_else(|e| panic!("{e}"));

    assert!(matches!(plan, JournalOpenPlan::SyncDirectory));
    assert!(
        state.entries.iter().all(|(eid, _)| *eid != id),
        "a symlinked leaf must never be adopted into the index, real bytes behind it or not"
    );
}

/// Cold rebuild checks the snapshot and journal's combined footprint.
/// Free space here can admit the journal alone, so this test catches a
/// separate journal reset that leaves a stale snapshot authoritative.
#[test]
fn a_refused_snapshot_rewrite_never_empties_the_journal_on_its_own() {
    let dir = ScratchDir::new();
    let ids = flush_and_drop_inserts(&dir.0, [198, 199]);

    // Enough objects that the snapshot is comfortably larger than
    // the journal envelope the watermark must still admit.
    for byte in 0u8..8 {
        let (id, bytes) = id_of(200u8.wrapping_add(byte));
        plant_unindexed_object(&dir.0, &id, &bytes);
    }

    let journal_before = read_index_fixture(&dir.0, "journal");
    let (records, tail) = cacheindex::decode_journal(&journal_before)
        .unwrap_or_else(|e| panic!("decode fixture journal: {e}"));
    assert_eq!(
        records,
        ids.map(|id| cacheindex::Record::Insert {
            id,
            size: OBJECT_FIXTURE_BYTES,
        })
    );
    assert_eq!(tail, JournalTail::CleanEof);
    let snapshot_before = read_index_fixture(&dir.0, "snapshot");

    // Leave room above the watermark for the journal envelope alone.
    let journal_len = empty_journal_bytes().len() as u64;
    let free_space: Box<dyn FreeSpace> = fixed_free_space(FreeSpaceInfo {
        free_bytes: WATERMARK_MIN_BYTES + journal_len + 8,
        capacity_bytes: 2 * WATERMARK_MIN_BYTES,
    });
    assert!(
        free_space_precheck(free_space.as_ref(), journal_len),
        "fixture precondition: the journal envelope alone must be ADMITTED"
    );
    assert!(
        !free_space_precheck(free_space.as_ref(), snapshot_before.len() as u64 + 512),
        "fixture precondition: a snapshot-sized write must be REFUSED"
    );

    let walk_reads = AtomicU64::new(0);
    let txn_counter = AtomicU64::new(0);
    let (_, plan) = cold_rebuild_walk(&dir.0, &walk_reads, &txn_counter, free_space.as_ref())
        .unwrap_or_else(|e| panic!("{e}"));

    assert!(matches!(plan, JournalOpenPlan::OpenAtEnd));
    assert_eq!(
        read_index_fixture(&dir.0, "journal"),
        journal_before,
        "a refused snapshot rewrite must leave the journal ALONE — emptying it on its own \
         is the data-loss window the combined precheck closes"
    );
    assert_eq!(
        read_index_fixture(&dir.0, "snapshot"),
        snapshot_before,
        "the combined precheck's refusal must leave the snapshot untouched too"
    );
}

/// The bounded reader must refuse a FIFO promptly. The outer layout check
/// can refuse it before the reader runs, so call the reader directly with
/// a deadline that also catches a blocking open.
#[test]
fn a_fifo_index_file_is_untrustworthy_promptly_rather_than_blocking() {
    let dir = ScratchDir::new();
    drop(open(&dir.0, 1_000_000));
    let snapshot_path = replace_snapshot_with_fifo(&dir.0);

    let read = crate::fsguard::testutil::within_deadline(
        "read_index_file_bounded on a FIFO snapshot",
        move || read_index_file_bounded(&snapshot_path, "snapshot"),
    );
    assert!(
        matches!(read, IndexFileRead::Untrustworthy),
        "a FIFO at an index path is the untrustworthy class, never Absent and never a \
         blocking open"
    );
}
