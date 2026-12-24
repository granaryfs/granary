// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A file that was rolled back, written and fsynced again stays open while
//! another file's published sync lands. The replacement journal must name the
//! newest fsynced content as the file's checkpoint, not the older rollback.
//!
//! The overlay is used directly after replay, which keeps the rollback record
//! in the journal. A mount finishes such a journal before it serves.

use super::*;
use crate::test_events::Events;
use granary_core::overlay_journal::{MarkState, STAGING_HEADER_LEN, StagingHeader};

/// The content that the journal alone names as the newest durable one of
/// `stage`: its last receipt, else its last rollback, else its bound base. A
/// rollback without an anchor is to empty content.
fn checkpoint(f: &Fixture, stage: u64) -> String {
    let (mut base, mut rollback, mut mark) = (None, None, None);
    granary_core::overlay_journal::scan_journal_with(&live(&f.io, "journal"), |_, record| {
        match record {
            Record::StageBind {
                stage_id,
                staged_size,
                base_content,
                ..
            } if *stage_id == stage => base = Some((Some(*base_content), *staged_size)),
            Record::RecreateFile {
                stage_id, anchor, ..
            } if *stage_id == stage => {
                base = Some(anchor.map_or((None, 0), |a| (Some(a.content), a.size)));
            }
            Record::StageRollback {
                stage_id, anchor, ..
            } if *stage_id == stage => {
                rollback = Some(anchor.map_or((None, 0), |a| (Some(a.content), a.size)));
            }
            Record::FileSynced {
                stage_id,
                synced_size,
                content,
                ..
            } if *stage_id == stage => mark = Some((Some(*content), *synced_size)),
            _ => {}
        }
    })
    .unwrap();
    let (content, size) = mark.or(rollback).or(base).unwrap();
    let bytes = content.map_or_else(Vec::new, |content| {
        f.content
            .read_content(content, 0, usize::try_from(size).unwrap())
            .unwrap()
    });
    String::from_utf8(bytes).unwrap()
}

/// Write over `stage`, keep the journal record in a power cut but not the
/// bytes, and restart, which rolls the file back to its checkpoint.
fn roll_back(rt: &tokio::runtime::Runtime, f: Fixture, stage: u64, lost: &[u8]) -> Fixture {
    published::settle_disk(&f.io);
    published::write(&f, stage, 0, lost);
    fsyncdir(rt, &f);
    persist(&f);
    let f = restart(rt, f).unwrap();
    persist(&f);
    f
}

/// An open file `y` with `BBBB` as its newest fsync, after an fsync of `AAAA`
/// and, if `rolled_back`, a rollback to it.
fn synced_twice(rt: &tokio::runtime::Runtime, rolled_back: bool) -> (Fixture, u64) {
    let mut f = rt.block_on(Fixture::new());
    fsyncdir(rt, &f);
    let y = f.create("y", b"AAAA");
    fsync(rt, &f, y).unwrap();
    if rolled_back {
        f = roll_back(rt, f, y, b"XXXX");
    }
    published::write(&f, y, 0, b"BBBB");
    fsync(rt, &f, y).unwrap();
    published::hold(&f, "y");
    assert_eq!(
        (rollback_count(&live(&f.io, "journal")), checkpoint(&f, y)),
        (usize::from(rolled_back), "BBBB".to_owned()),
        "premise"
    );
    (f, y)
}

/// Create the file `name` and run a published sync that selects it.
fn land(rt: &tokio::runtime::Runtime, f: &Fixture, name: &str, seed: u8) {
    let stage = f.create(name, name.as_bytes());
    rt.block_on(published::published(
        f,
        SyncTarget::Stage(stage),
        seed,
        SyncOptions::default(),
    ))
    .unwrap();
    persist(f);
}

/// How the process ends after the landing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// The journal ends after the first record of an overwrite.
    CutOverwrite,
    /// A power failure keeps the record of a write and loses its bytes.
    LostWrite,
    /// The file has the bytes of an overwrite and the journal no record of it.
    BeforeRecord,
}

fn end_after(rt: &tokio::runtime::Runtime, f: &Fixture, y: u64, end: End, damaged: bool) {
    let stage = format!("{y:016x}");
    published::settle_disk(&f.io);
    match end {
        End::CutOverwrite => {
            let before = records(&live(&f.io, "journal")).len();
            published::write(f, y, 1, b"zz");
            let journal = live(&f.io, "journal");
            let cut = (1..journal.len())
                .find(|&cut| records(&journal[..cut.max(117)]).len() == before + 1)
                .unwrap();
            published::settle_disk(&f.io);
            f.io.mutate_recovered("journal", |journal| journal.truncate(cut));
        }
        End::LostWrite => {
            published::write(f, y, 0, b"CCCC");
            fsyncdir(rt, f);
        }
        End::BeforeRecord => f.io.mutate_recovered(&stage, |body| {
            body[STAGING_HEADER_LEN..][..4].copy_from_slice(b"CCCC");
        }),
    }
    if damaged {
        f.io.mutate_recovered(&stage, |body| {
            let header = StagingHeader::decode(&body[..STAGING_HEADER_LEN]).unwrap();
            let MarkState::Present(mark) = header.mark else {
                panic!("premise: the staged file has a mark");
            };
            let size = mark.synced_size.to_be_bytes();
            let at = body[..STAGING_HEADER_LEN]
                .windows(size.len())
                .rposition(|bytes| bytes == size)
                .unwrap();
            body[at] ^= 1;
            assert_eq!(
                StagingHeader::decode(&body[..STAGING_HEADER_LEN])
                    .unwrap()
                    .mark,
                MarkState::Damaged
            );
        });
    }
    persist(f);
}

/// The next start returns to the newest fsync, or keeps the write over it,
/// with and without an older rollback. It reports each rollback.
#[test]
fn a_restart_after_a_projected_landing_uses_the_newest_fsync() {
    let rt = rt();
    let mut outcomes = Vec::new();
    let mut expected = Vec::new();
    for rolled_back in [false, true] {
        for (end, damaged, read, reports) in [
            (End::CutOverwrite, false, "BzzB", 0),
            (End::LostWrite, false, "BBBB", 1),
            (End::LostWrite, true, "BBBB", 1),
            (End::BeforeRecord, false, "BBBB", 1),
            (End::BeforeRecord, true, "BBBB", 1),
        ] {
            let (f, y) = synced_twice(&rt, rolled_back);
            land(&rt, &f, "x", 90);
            let named = checkpoint(&f, y);
            end_after(&rt, &f, y, end, damaged);
            let events = Events::default();
            let guard = events.guard();
            let result = restart(&rt, f).map(|f| {
                persist(&f);
                let local = text(published::local_file(&f, "y").as_deref());
                rt.block_on(published::commit_all(&f, 110));
                (local, text(published::head_file(&f, "y").as_deref()))
            });
            drop(guard);
            let row = (rolled_back, end, damaged);
            outcomes.push((
                row,
                named,
                result,
                events.lines_of("overlay.stage_rolled_back").len(),
            ));
            let read = text(Some(read.as_bytes()));
            expected.push((row, "BBBB".to_owned(), Ok((read.clone(), read)), reports));
        }
    }
    assert_eq!(outcomes, expected);
}

/// `gran recover` publishes the overwrite over the newest fsync.
#[test]
fn recovery_after_a_projected_landing_uses_the_newest_fsync() {
    let rt = rt();
    for rolled_back in [false, true] {
        let (f, y) = synced_twice(&rt, rolled_back);
        land(&rt, &f, "x", 90);
        end_after(&rt, &f, y, End::CutOverwrite, false);
        let Fixture {
            _scratch: scratch,
            io,
            store,
            engine,
            remote,
            ..
        } = f;
        drop(engine);
        let local = Arc::into_inner(store).unwrap().into_inner().unwrap();
        let writer = local.writer_uuid();
        drop(local);
        io.crash();
        recovery_outcome(
            &scratch,
            &io,
            &remote,
            &rt,
            writer,
            None,
            None,
            FaultControl::default(),
        )
        .unwrap();
        let head = remote
            .published
            .lock()
            .unwrap()
            .last_key_value()
            .unwrap()
            .1
            .clone();
        let doc = granary_core::root::decode_root(&head).unwrap();
        let objects = remote.objects.read_objects(doc.binmap_index).unwrap();
        assert_eq!(
            text(Some(&cut_file(&objects, &head, "y"))),
            r#""BzzB""#,
            "rolled_back={rolled_back}"
        );
    }
}

#[test]
fn a_second_projected_landing_keeps_the_newest_fsync() {
    let rt = rt();
    let (f, y) = synced_twice(&rt, true);
    let mut seen = Vec::new();
    for (name, seed) in [("x", 90), ("v", 100)] {
        land(&rt, &f, name, seed);
        seen.push(checkpoint(&f, y));
    }
    assert_eq!(seen, ["BBBB", "BBBB"]);
}

#[test]
fn a_projected_landing_keeps_the_newest_fsync_of_an_unlinked_open_file() {
    let rt = rt();
    let (f, y) = synced_twice(&rt, true);
    f.store
        .lock()
        .unwrap()
        .overlay_transaction(|t| {
            t.namespace_record(Record::Delete {
                at: crate::overlay_store::tests::incremental::loc("y"),
                kind: granary_core::overlay_journal::DeleteKind::File { stage_id: Some(y) },
            })
        })
        .unwrap();
    land(&rt, &f, "x", 90);
    assert_eq!(checkpoint(&f, y), "BBBB");
}

/// `v` has a newer receipt than `y`. After a landing carried both, `v` is
/// closed and leaves the journal by its own publication. `y` syncs again.
#[test]
fn a_carried_file_keeps_its_older_fsync_when_a_newer_one_leaves() {
    let rt = rt();
    let (f, y) = synced_twice(&rt, true);
    let v = f.create("v", b"v-data");
    fsync(&rt, &f, v).unwrap();
    published::hold(&f, "v");
    land(&rt, &f, "x", 90);
    f.store
        .lock()
        .unwrap()
        .overlay_transaction(|t| t.close_stage(v))
        .unwrap();
    rt.block_on(published::published(
        &f,
        SyncTarget::Stage(v),
        100,
        SyncOptions::default(),
    ))
    .unwrap();
    persist(&f);
    let staged = format!("{v:016x}");
    assert!(
        f.io.0
            .lock()
            .unwrap()
            .names
            .keys()
            .all(|path| !path.ends_with(&staged)),
        "premise: v is retired"
    );
    assert_eq!(checkpoint(&f, y), "BBBB");
    published::write(&f, y, 0, b"DDDD");
    fsync(&rt, &f, y).unwrap();
    assert_eq!(checkpoint(&f, y), "DDDD");
}

/// A published file is fsynced, cut shorter and fsynced again. Another file's
/// landing must install, although the projection's file is the shorter one.
#[test]
fn a_projected_landing_carries_a_file_cut_between_two_fsyncs() {
    for rolled_back in [false, true] {
        let rt = rt();
        let mut f = rt.block_on(Fixture::new());
        f.create("y", b"abcdefgh");
        rt.block_on(published::commit_all(&f, 80));
        persist(&f);
        let y = copy_up_y(&f);
        if rolled_back {
            f = roll_back(&rt, f, y, b"X");
        }
        published::hold(&f, "y");
        published::write(&f, y, 0, b"Z");
        fsync(&rt, &f, y).unwrap();
        truncate(&f, y, 4);
        fsync(&rt, &f, y).unwrap();
        assert_eq!(
            rollback_count(&live(&f.io, "journal")),
            usize::from(rolled_back),
            "premise"
        );
        land(&rt, &f, "x", 90);
        assert_eq!(checkpoint(&f, y), "Zbcd");
        let f = restart(&rt, f).unwrap();
        assert_eq!(
            published::local_file(&f, "y").as_deref(),
            Some(&b"Zbcd"[..])
        );
    }
}

/// An fsync stopped between its mark in the staged file and its receipt. The
/// landing publishes the journal's checkpoint, not the mark, and the next
/// start keeps the newer staged bytes.
#[test]
fn a_projected_landing_ignores_a_mark_that_has_no_receipt() {
    let rt = rt();
    for (rolled_back, receipt) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut f = rt.block_on(Fixture::new());
        fsyncdir(&rt, &f);
        let y = f.create("y", b"AAAA");
        fsync(&rt, &f, y).unwrap();
        if rolled_back {
            f = roll_back(&rt, f, y, b"XXXX");
        }
        if receipt {
            published::write(&f, y, 0, b"BBBB");
            fsync(&rt, &f, y).unwrap();
        }
        published::write(&f, y, 0, b"CCCCCC");
        let faults = f.store.lock().unwrap().fault_control();
        faults.arm("overlay.mark.sync", "after", 1, FaultAction::Crash);
        fsync(&rt, &f, y).unwrap_err();
        let fired: Vec<_> = faults.fired().iter().map(|e| (e.name, e.phase)).collect();
        assert_eq!(fired, [("overlay.mark.sync", "after")]);
        persist(&f);
        published::settle_disk(&f.io);
        let staged = live(&f.io, &format!("{y:016x}"));
        let header = StagingHeader::decode(&staged[..STAGING_HEADER_LEN]).unwrap();
        let MarkState::Present(mark) = header.mark else {
            panic!("premise: the staged file has a mark");
        };
        assert_eq!(
            f.content.read_content(mark.content, 0, 6).unwrap(),
            b"CCCCCC",
            "premise: the mark names the content that has no receipt"
        );
        let f = restart(&rt, f).unwrap();
        persist(&f);
        published::hold(&f, "y");
        let want = if receipt { "BBBB" } else { "AAAA" };
        assert_eq!(checkpoint(&f, y), want, "premise");
        land(&rt, &f, "x", 90);
        assert_eq!(
            (
                checkpoint(&f, y),
                published::head_file(&f, "y"),
                restart(&rt, f).map(|f| published::local_file(&f, "y")),
            ),
            (
                want.to_owned(),
                Some(want.as_bytes().to_vec()),
                Ok(Some(b"CCCCCC".to_vec()))
            ),
            "rolled_back={rolled_back} receipt={receipt}"
        );
    }
}

/// An fsync that starts while another file's landing is not yet installed
/// waits for it, so its receipt is in the replacement journal.
#[test]
fn an_fsync_during_a_projected_landing_is_recorded_after_it() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let f = rt.block_on(Fixture::new());
    fsyncdir(&rt, &f);
    let y = f.create("y", b"AAAA");
    fsync(&rt, &f, y).unwrap();
    published::hold(&f, "y");
    let x = f.create("x", b"x-data");
    let faults = f.store.lock().unwrap().fault_control();
    let _resume = published::ResumeOnDrop(&faults);
    rt.block_on(async {
        faults.arm("sync.commit", "landed_readback", 1, FaultAction::Block);
        let landing = f.engine.sync_published(
            projected::seal(SyncTarget::Stage(x)),
            SyncOptions::default(),
            Entropy(90),
        );
        fired(&faults, "sync.commit", "landed_readback").await;
        published::write(&f, y, 0, b"BBBB");
        faults.arm("sync.commit_wait", "before", 1, FaultAction::Block);
        let waiter = f.engine.sync(SyncTarget::Stage(y), SyncOptions::default());
        fired(&faults, "sync.commit_wait", "before").await;
        faults.resume();
        landing.wait().await.unwrap();
        waiter.wait().await.unwrap();
    });
    let journal = records(&live(&f.io, "journal"));
    assert!(
        journal
            .iter()
            .all(|record| !record.contains("ProjectedBoundary")),
        "premise: the landing is installed: {journal:?}"
    );
    assert_eq!(mark_bytes(&f, y).as_deref(), Some(&b"BBBB"[..]));
}

/// A commit that begins while an admitted fsync waits for its registration
/// lets it finish first, so the receipt comes before the boundary.
#[test]
fn a_commit_boundary_comes_after_the_receipt_of_an_admitted_fsync() {
    let rt = rt();
    for (projected, want) in [(true, "ABCD"), (false, "WXYZ")] {
        let f = rt.block_on(Fixture::new());
        fsyncdir(&rt, &f);
        let y = f.create("y", b"ABCD");
        published::hold(&f, "y");
        let order = Arc::new(Mutex::new(Vec::new()));
        rt.block_on(async {
            f.remote.hold_first.store(true, Ordering::Relaxed);
            let waiter = f.engine.sync(SyncTarget::Stage(y), SyncOptions::default());
            f.remote.entered.notified().await;
            published::write(&f, y, 0, b"WXYZ");
            let (seen, io) = (order.clone(), f.io.clone());
            *f.remote.publication_observer.lock().unwrap() = Some(Box::new(move || {
                *seen.lock().unwrap() = records(&live(&io, "journal"));
            }));
            let mut commit = std::pin::pin!(async {
                if projected {
                    let x = f.create("x", b"x-data");
                    published::published(&f, SyncTarget::Stage(x), 90, SyncOptions::default())
                        .await
                        .unwrap();
                } else {
                    published::commit_all(&f, 90).await;
                }
            });
            // Paused time advances only once the runtime has nothing to run.
            tokio::time::pause();
            let early = tokio::time::timeout(Duration::from_nanos(1), commit.as_mut()).await;
            assert!(early.is_err(), "the commit did not wait for the fsync");
            let waiting = records(&live(&f.io, "journal"));
            assert!(
                waiting.iter().all(|record| !record.contains("Boundary")),
                "a boundary before the receipt: {waiting:?}"
            );
            f.remote.release.notify_one();
            commit.await;
            tokio::time::resume();
            waiter.wait().await.unwrap();
        });
        let order: Vec<_> = order
            .lock()
            .unwrap()
            .iter()
            .filter_map(|record| record.split_once(':'))
            .map(|(_, kind)| kind.to_owned())
            .filter(|kind| kind == "FileSynced" || kind.ends_with("Boundary"))
            .collect();
        // A published sync also records the receipt of the file it publishes.
        let expected: &[&str] = if projected {
            &["FileSynced", "FileSynced", "ProjectedBoundary"]
        } else {
            &["FileSynced", "CommitBoundary"]
        };
        assert_eq!(
            (order, checkpoint(&f, y), published::head_file(&f, "y")),
            (
                expected.iter().map(|kind| (*kind).to_owned()).collect(),
                want.to_owned(),
                Some(want.as_bytes().to_vec())
            )
        );
    }
}
