// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Object files and index records that disagree, as a crash can leave
//! them: what a read, an insert and the presence checks do with each, and
//! what the cache is charged for afterwards.
#![cfg(test)]

use super::*;

const SIZE: u64 = OBJECT_FIXTURE_BYTES as u64;
const NEIGHBOUR: u8 = 9;

/// What is on disk under the name of the object whose bytes are `[1; 64]`.
#[derive(Debug, Clone, Copy)]
enum Leaf {
    Absent,
    Empty,
    Short,
    WrongBytes,
    Good,
}

impl Leaf {
    fn bytes(self) -> Option<Vec<u8>> {
        match self {
            Self::Absent => None,
            Self::Empty => Some(Vec::new()),
            Self::Short => Some(b"short".to_vec()),
            Self::WrongBytes => Some(id_of(2).1),
            Self::Good => Some(id_of(1).1),
        }
    }
}

/// One pair of object file and recorded size, with the expected answers.
#[derive(Debug, Clone, Copy)]
struct Row {
    leaf: Leaf,
    recorded: Option<u32>,
    definitely_missing: bool,
    probably_missing: bool,
}

const fn row(leaf: Leaf, recorded: Option<u32>, definitely: bool, probably: bool) -> Row {
    Row {
        leaf,
        recorded,
        definitely_missing: definitely,
        probably_missing: probably,
    }
}

const ROWS: [Row; 12] = [
    row(Leaf::Absent, Some(OBJECT_FIXTURE_BYTES), true, true),
    row(Leaf::Absent, None, true, true),
    row(Leaf::Empty, Some(OBJECT_FIXTURE_BYTES), true, true),
    row(Leaf::Empty, None, true, true),
    row(Leaf::Short, Some(OBJECT_FIXTURE_BYTES), false, true),
    // A rebuild recorded the short length, so the sizes agree.
    row(Leaf::Short, Some(5), false, false),
    row(Leaf::Short, None, false, false),
    row(Leaf::WrongBytes, Some(OBJECT_FIXTURE_BYTES), false, false),
    row(Leaf::WrongBytes, None, false, false),
    row(Leaf::Good, Some(OBJECT_FIXTURE_BYTES), false, false),
    row(Leaf::Good, Some(5), false, true),
    row(Leaf::Good, None, false, false),
];

/// A closed cache holding the row's object state and one good neighbour.
fn close_with_row(root: &Path, row: Row) -> (GrainId, Vec<u8>) {
    let (id, bytes) = id_of(1);
    let mut cache = open(root, 1_000_000);
    insert_fixture_objects(&mut cache, [NEIGHBOUR]);
    replace_object(root, &id, row.leaf.bytes().as_deref());
    if let Some(size) = row.recorded {
        cache.record_insert_for_test(&id, size);
    }
    cache.close().unwrap_or_else(|e| panic!("{e}"));
    (id, bytes)
}

/// Reopen a closed cache from its journal, without a rebuild.
#[track_caller]
fn reopen(root: &Path) -> Cache {
    let cache = open(root, 1_000_000);
    let Mode::Writer(w) = &cache.mode else {
        panic!("expected writer mode");
    };
    assert_eq!(w.walk_reads.load(Ordering::Relaxed), 0);
    cache
}

/// What the cache is charged for the row's object, beyond its neighbour.
#[track_caller]
fn charged(cache: &Cache) -> Option<u64> {
    let (count, bytes) = writer_totals(cache);
    let own = bytes - SIZE;
    match count {
        1 => {
            assert_eq!(own, 0);
            None
        }
        2 => Some(own),
        _ => panic!("unexpected record count {count}"),
    }
}

/// After an insert, with or without a read before it, every row has a good
/// file and its charge. After a read alone, a good file is charged at its
/// size, and any other file is gone together with its record and charge.
/// Both states survive closing and reopening the cache.
#[test]
fn a_writer_repairs_each_file_and_record_mismatch() {
    for row in ROWS {
        for (read, insert) in [(true, false), (false, true), (true, true)] {
            let context = format!("{row:?} read={read} insert={insert}");
            let dir = ScratchDir::new();
            let (id, bytes) = close_with_row(&dir.0, row);
            let good = matches!(row.leaf, Leaf::Good);
            let mut cache = reopen(&dir.0);
            assert_eq!(charged(&cache), row.recorded.map(u64::from), "{context}");
            assert_eq!(
                (cache.definitely_missing(&id), cache.probably_missing(&id)),
                (row.definitely_missing, row.probably_missing),
                "{context}"
            );
            let mut stored = good;
            if read {
                assert_eq!(cache.get(&id), good.then(|| bytes.clone()), "{context}");
                assert_eq!(charged(&cache), good.then_some(SIZE), "{context}");
                assert_eq!(object_path(&dir.0, &id).exists(), good, "{context}");
            }
            if insert {
                assert_eq!(
                    cache.insert_with_outcome(&id, &bytes),
                    InsertOutcome::Cached,
                    "{context}"
                );
                stored = true;
                assert_eq!(charged(&cache), Some(SIZE), "{context}");
                assert_eq!(
                    fs::read(object_path(&dir.0, &id)).unwrap(),
                    bytes,
                    "{context}"
                );
            }
            cache.close().unwrap_or_else(|e| panic!("{e}"));

            let mut cache = reopen(&dir.0);
            assert_eq!(charged(&cache), stored.then_some(SIZE), "{context}");
            assert_eq!(cache.get(&id), stored.then_some(bytes), "{context}");
            assert_eq!(charged(&cache), stored.then_some(SIZE), "{context}");
            assert!(cache.get(&id_of(NEIGHBOUR).0).is_some(), "{context}");
        }
    }
}

/// A read-only cache serves a good file, misses on the rest and changes nothing.
#[test]
fn a_read_only_cache_leaves_each_mismatch_alone() {
    for row in ROWS {
        let dir = ScratchDir::new();
        let (id, bytes) = close_with_row(&dir.0, row);
        let writer = reopen(&dir.0);
        let journal = read_index_fixture(&dir.0, "journal");
        let mut reader = open(&dir.0, 1_000_000);
        assert!(reader.is_read_only_degraded());

        assert!(!reader.definitely_missing(&id), "{row:?}");
        assert!(!reader.probably_missing(&id), "{row:?}");
        let good = matches!(row.leaf, Leaf::Good);
        for _ in 0..2 {
            assert_eq!(reader.get(&id), good.then(|| bytes.clone()), "{row:?}");
            assert_eq!(
                reader.insert_with_outcome(&id, &bytes),
                InsertOutcome::Degraded
            );
        }
        reader.close().unwrap_or_else(|e| panic!("{e}"));

        assert_eq!(
            fs::read(object_path(&dir.0, &id)).ok(),
            row.leaf.bytes(),
            "{row:?}"
        );
        assert_eq!(read_index_fixture(&dir.0, "journal"), journal, "{row:?}");
        assert_eq!(charged(&writer), row.recorded.map(u64::from), "{row:?}");
    }
}

/// A dangling symlink at an object's name is not an absent object. A read
/// misses and leaves the link and the index record alone.
#[test]
fn a_dangling_symlink_keeps_its_record() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    let (id, _) = id_of(1);
    let path = create_object_fanout(&dir.0, &id);
    std::os::unix::fs::symlink(dir.0.join("no such file"), &path).unwrap();
    cache.record_insert_for_test(&id, OBJECT_FIXTURE_BYTES);
    let before = journal_record_counts(&cache);

    assert!(!cache.definitely_missing(&id));
    assert!(!cache.probably_missing(&id));
    assert_eq!(cache.get(&id), None);
    assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    assert_eq!(writer_totals(&cache), (1, SIZE));
    assert_eq!(journal_record_counts(&cache), before);
}

/// A miss on an object that has no record writes nothing to the journal.
#[test]
fn a_cold_miss_journals_nothing() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    assert_eq!(cache.get(&id_of(1).0), None);
    assert_eq!(journal_record_counts(&cache), (0, 0));
}

/// Eviction refunds a record whose file is already gone and goes on to the
/// next object when that refund is not enough.
#[test]
fn eviction_continues_past_a_missing_file() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 2 * SIZE + 5);
    cache.record_insert_for_test(&id_of(1).0, 5);
    let [oldest, kept] = insert_fixture_objects(&mut cache, [2, 3]);
    assert_eq!(writer_totals(&cache), (3, 2 * SIZE + 5));

    let [new] = insert_fixture_objects(&mut cache, [4]);
    assert_eq!(writer_totals(&cache), (2, 2 * SIZE));
    assert!(!object_path(&dir.0, &oldest).exists());
    assert!(cache.get(&kept).is_some());
    assert!(cache.get(&new).is_some());
}

/// A full cache replaces a file in the room it is already charged for.
#[test]
fn a_replacement_that_fits_in_place_evicts_nothing() {
    for (leaf, recorded) in [
        (Leaf::Absent, OBJECT_FIXTURE_BYTES),
        (Leaf::WrongBytes, OBJECT_FIXTURE_BYTES),
        (Leaf::Short, OBJECT_FIXTURE_BYTES),
        (Leaf::Short, 5),
    ] {
        let dir = ScratchDir::new();
        let mut cache = open(&dir.0, 2 * SIZE);
        // The neighbour is the older entry, so eviction would take it first.
        let [neighbour] = insert_fixture_objects(&mut cache, [NEIGHBOUR]);
        let (id, bytes) = id_of(1);
        replace_object(&dir.0, &id, leaf.bytes().as_deref());
        cache.record_insert_for_test(&id, recorded);

        cache.insert(&id, &bytes);
        assert_eq!(writer_totals(&cache), (2, 2 * SIZE), "{leaf:?}");
        assert!(cache.get(&neighbour).is_some(), "{leaf:?}");
        assert_eq!(cache.get(&id), Some(bytes), "{leaf:?}");
    }
}

/// A replacement larger than its old charge evicts only what the growth
/// needs, also when the replaced object is itself the oldest entry. The
/// older neighbour is smaller than the new object, so its room is enough
/// only together with the old charge.
#[test]
fn a_replacement_that_grows_evicts_for_the_difference() {
    const HALF: u32 = OBJECT_FIXTURE_BYTES / 2;
    for replaced_is_oldest in [false, true] {
        let dir = ScratchDir::new();
        let mut cache = open(&dir.0, 2 * SIZE);
        let (id, bytes) = id_of(1);
        let (small, _) = id_of(2);
        replace_object(&dir.0, &id, Leaf::Short.bytes().as_deref());
        replace_object(&dir.0, &small, Leaf::Short.bytes().as_deref());
        if replaced_is_oldest {
            cache.record_insert_for_test(&id, HALF);
        }
        cache.record_insert_for_test(&small, HALF);
        let [newer] = insert_fixture_objects(&mut cache, [NEIGHBOUR]);
        if !replaced_is_oldest {
            cache.record_insert_for_test(&id, HALF);
        }
        assert_eq!(writer_totals(&cache), (3, 2 * SIZE));

        assert_eq!(
            cache.insert_with_outcome(&id, &bytes),
            InsertOutcome::Cached
        );
        assert_eq!(writer_totals(&cache), (2, 2 * SIZE));
        assert!(!object_path(&dir.0, &small).exists());
        assert!(cache.get(&newer).is_some());
        assert_eq!(cache.get(&id), Some(bytes));
    }
}

/// The replaced charge is free only once. When eviction takes the replaced
/// object itself, the rest of the room must come from the next one.
#[test]
fn evicting_the_replaced_object_does_not_free_its_charge_twice() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 2 * SIZE - 3);
    let (id, bytes) = id_of(1);
    plant_unindexed_object(&dir.0, &id, b"short");
    cache.record_insert_for_test(&id, 5);
    let [neighbour] = insert_fixture_objects(&mut cache, [NEIGHBOUR]);

    cache.insert(&id, &bytes);
    assert_eq!(writer_totals(&cache), (1, SIZE));
    assert!(!object_path(&dir.0, &neighbour).exists());
    assert_eq!(cache.get(&id), Some(bytes));
}

/// An object whose size the index cannot record is refused before anything
/// is written or evicted, whatever is at its name. The object fits the
/// quota only without the neighbour. If the size is checked any later, the
/// unlisted file at the adoption cap ends the insert as cached.
#[test]
fn an_object_too_large_for_the_index_changes_nothing() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, SIZE);
    let (id, bytes) = id_of(1);
    let [neighbour] = insert_fixture_objects(&mut cache, [NEIGHBOUR]);
    plant_unindexed_object(&dir.0, &id, b"short");
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    w.adoption_cap = 1;

    let warnings = crate::observe::tests::capture(crate::LogFormat::Json, "warn", || {
        assert_eq!(
            w.insert_with_index_limit(&cache.root, &id, &bytes, OBJECT_FIXTURE_BYTES - 1),
            InsertOutcome::Failed
        );
    });
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains(r#""event":"client.cache.insert_unindexable_size""#));
    assert!(object_path(&dir.0, &neighbour).exists());
    assert_eq!(writer_totals(&cache), (1, SIZE));
    let left = fs::symlink_metadata(object_path(&dir.0, &id)).unwrap();
    assert_eq!(left.len(), 5);
}

/// An empty file is replaced even at the adoption cap. A caller that trusts
/// `definitely_missing` never reads it, so nothing else would remove it.
#[test]
fn insert_replaces_an_empty_file_at_the_adoption_cap() {
    let dir = ScratchDir::new();
    let mut cache = open(&dir.0, 1_000_000);
    insert_fixture_objects(&mut cache, [NEIGHBOUR]);
    let Mode::Writer(w) = &mut cache.mode else {
        panic!("expected writer mode");
    };
    w.adoption_cap = 1;
    let (id, bytes) = id_of(1);
    plant_unindexed_object(&dir.0, &id, b"");

    cache.insert(&id, &bytes);
    assert_eq!(cache.get(&id), Some(bytes));
    assert_eq!(charged(&cache), Some(SIZE));
}
