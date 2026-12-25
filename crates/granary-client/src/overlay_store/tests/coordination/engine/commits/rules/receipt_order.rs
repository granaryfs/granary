// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Where an fsync's receipt stands in the journal beside another file's
//! publication. A receipt behind a boundary is always of newer content than the
//! boundary covers, and none stands between a projected boundary and its
//! installed landing. Replay and the landing rely on both.

use super::torn_operation::{checkpoint, fsync, fsyncdir, live, mark_bytes, records, rt};
use super::*;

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
/// lets it finish first, so the receipt comes before the boundary. A whole-tree
/// commit admits no other fsync while it waits.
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
            let late =
                (!projected).then(|| f.engine.sync(SyncTarget::Stage(y), SyncOptions::default()));
            if late.is_some() {
                // Let the later fsync run until it waits too.
                let early = tokio::time::timeout(Duration::from_nanos(1), commit.as_mut()).await;
                assert!(early.is_err(), "the commit did not wait for the fsync");
            }
            f.remote.release.notify_one();
            commit.await;
            tokio::time::resume();
            waiter.wait().await.unwrap();
            if let Some(late) = late {
                late.wait().await.unwrap();
            }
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
