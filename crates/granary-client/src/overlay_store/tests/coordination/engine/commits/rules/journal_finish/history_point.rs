// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! Recovery of an open journal over a long published history.

use super::*;
use crate::{RecoveryCommandError, RecoveryOutcome, WritableStartError};
use budget::long_history::{construct, history, long_history, lose_base, reads};
use budget::{drive, outcome, saved};
use granary_core::history_point::HistoryBinding;

/// What the store of a recovery holds under `history`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Recorded {
    Nothing,
    /// Written by the mount, whose last commit had lost its base.
    ByMount,
    Unusable(&'static str),
}

/// A commit the server never wrote, on a store whose process ended.
struct Interrupted {
    runtime: tokio::runtime::Runtime,
    store: SuffixRecovery,
    binding: HistoryBinding,
}

impl Interrupted {
    /// Exhausts the mount's send budget without a write and reopens its store.
    fn new(runtime: tokio::runtime::Runtime, f: Fixture) -> Self {
        let lane = runtime.block_on(construct(&f, "ours", 70));
        // Work after the commit keeps the journal open.
        f.create("later", b"not committed");
        f.remote
            .publication_plan
            .lock()
            .unwrap()
            .extend([COUNTED_NO_WRITE; 8]);
        let result = runtime.block_on(drive(&f, &lane, &mut Delay));
        assert_eq!(outcome(&result), "Exhausted", "{result:?}");
        let record = saved(&f);
        let binding =
            HistoryBinding::new(&record.scope, &record.volume, trusted().publics()).unwrap();
        published::settle_disk(&f.io);
        let store = SuffixRecovery::reopen(f);
        Self {
            runtime,
            store,
            binding,
        }
    }

    /// Runs `gran recover` once, as a new process.
    fn recover(&self) -> Result<RecoveryOutcome, RecoveryCommandError> {
        self.store
            .recover(&self.runtime, false, FaultControl::default())
    }

    /// The recorded version, as a new process reads it.
    fn recorded(&self) -> Option<u64> {
        let store = Store::open(&self.store.scratch.0).unwrap();
        let point = store.history().load(self.binding);
        point.map(|point| point.seq.get())
    }

    fn head(&self) -> u64 {
        *self
            .store
            .remote
            .published
            .lock()
            .unwrap()
            .last_key_value()
            .unwrap()
            .0
    }
}

/// The reads of a recovery that settles the commit and publishes all work.
fn recovery_reads(versions: usize, history: Recorded) -> (u64, usize) {
    let runtime = crate::overlay_test_support::paused_runtime();
    let f = runtime.block_on(long_history(versions));
    if history == Recorded::ByMount {
        let lane = runtime.block_on(construct(&f, "first", 60));
        lose_base(&f);
        let result = runtime.block_on(drive(&f, &lane, &mut Delay));
        assert_eq!(outcome(&result), "Landed", "{result:?}");
    }
    let cut = Interrupted::new(runtime, f);
    let _planted = match history {
        Recorded::Unusable(case) => Some(crate::store::plant_unusable(&cut.store.scratch.0, case)),
        _ => None,
    };
    assert_eq!(cut.recorded().is_some(), history == Recorded::ByMount);
    let head_before = cut.head();
    let before = reads(&cut.store.remote);
    assert!(matches!(
        cut.recover().unwrap(),
        RecoveryOutcome::JournalFinished { base_seq } if base_seq > head_before && base_seq == cut.head()
    ));
    let after = reads(&cut.store.remote);
    let recorded = cut.recorded();
    if let Recorded::Unusable(case) = history {
        assert_eq!(recorded, None, "{case}");
    } else {
        assert_eq!(recorded, Some(cut.head() - 1), "the base is recorded");
    }
    (after.0 - before.0, after.1 - before.1)
}

/// Classifying the selection and preparing the final publication share one
/// history walk. With a point from the mount, the read count stays constant
/// as the history grows.
#[test]
fn a_recovery_reads_the_history_at_most_once() {
    let short = recovery_reads(3, Recorded::Nothing);
    let long = recovery_reads(11, Recorded::Nothing);
    // The eight extra versions cost one root and one sheaf read each.
    assert_eq!((long.0 - short.0, long.1 - short.1), (8, 8));
    let short_saved = recovery_reads(3, Recorded::ByMount);
    let long_saved = recovery_reads(11, Recorded::ByMount);
    assert_eq!(
        (
            long_saved.0.abs_diff(short_saved.0),
            long_saved.1.abs_diff(short_saved.1)
        ),
        (0, 0),
        "extra root and sheaf reads with a point: short {short_saved:?}, long {long_saved:?}"
    );
    for case in crate::store::UNUSABLE {
        assert_eq!(recovery_reads(3, Recorded::Unusable(case)), short, "{case}");
    }
}

/// Publishes versions of another writer, each with the tree of the first,
/// until there are `versions`.
async fn publish_foreign_versions(f: &Fixture, versions: usize) {
    use granary_core::{binstore::BinStore as _, root, sheaf};
    let remote = &f.remote;
    let first = remote.published.lock().unwrap()[&1].clone();
    let mut doc = root::decode_root(&first).unwrap();
    let volume = doc.volume.clone();
    let commit = remote
        .objects
        .get_meta(volume.as_str(), &doc.sheaf_head)
        .await
        .unwrap();
    let mut commit = sheaf::decode_sheaf(&commit).unwrap();
    let mut parent = GrainId::of(&first);
    for seq in 2..=u64::try_from(versions).unwrap() {
        commit.parent = Some(doc.sheaf_head);
        let bytes = sheaf::encode_sheaf(&commit).unwrap();
        doc.sheaf_head = GrainId::of(&bytes);
        remote.objects.overwrite_meta(doc.sheaf_head, bytes);
        doc.seq = seq;
        doc.parent = Some(parent);
        doc.writer_uuid = [77; 16];
        let root = super::super::super::rebase::signed(doc.clone());
        parent = GrainId::of(&root);
        remote.published.lock().unwrap().insert(seq, root);
    }
}

/// Recovers an open journal on 10,000 versions with 20 ms root probes. A
/// point at the parent of the landed version makes one run enough. Without
/// a record, runs of 30 seconds each continue one another.
#[test]
fn recoveries_of_ten_thousand_versions_continue_one_another() {
    const VERSIONS: usize = 10_000;
    for recorded in [true, false] {
        let runtime = crate::overlay_test_support::paused_runtime();
        let f = runtime.block_on(Fixture::new());
        runtime.block_on(publish_foreign_versions(&f, VERSIONS - 1));
        let lane = runtime.block_on(construct(&f, "first", 60));
        if !recorded {
            // The occupied version 2 forces a rebase in both cases. Here
            // the point stays in memory and is lost when the store reopens.
            *history(&f).faults.before_write.lock().unwrap() = Some(Box::new(|| {
                Err(std::io::Error::other("injected history save failure"))
            }));
        }
        let result = runtime.block_on(drive(&f, &lane, &mut Delay));
        assert_eq!(outcome(&result), "Landed", "{result:?}");
        assert_eq!(f.remote.published.lock().unwrap().len(), VERSIONS);
        let cut = Interrupted::new(runtime, f);
        let initial_head = cut.head();
        let initial_point = cut.recorded();
        assert_eq!(initial_point, recorded.then(|| initial_head - 1));
        cut.store.remote.every_probe_ms.store(20, Ordering::Relaxed);
        let mut runs = Vec::new();
        for _ in 0..10 {
            let started = cut.runtime.block_on(async { TokioSyncRuntime.now() });
            let head = cut.head();
            let before = reads(&cut.store.remote);
            let result = cut.recover();
            let after = reads(&cut.store.remote);
            let now = cut.runtime.block_on(async { TokioSyncRuntime.now() });
            let finished = result.is_ok();
            runs.push((
                now.duration_since(started),
                after.0 - before.0,
                after.1 - before.1,
                cut.recorded(),
                head,
                result,
            ));
            if finished {
                break;
            }
        }
        assert_eq!(runs.len(), if recorded { 1 } else { 7 }, "{runs:?}");
        let (last, early) = runs.split_last().unwrap();
        let deadline = Duration::from_secs(30);
        let mut previous_point = initial_point;
        for (elapsed, _, _, point, _, result) in early {
            assert!(
                *elapsed >= deadline
                    && matches!(
                        result,
                        Err(
                            RecoveryCommandError::Coordination(CoordinationError::Refused(
                                "SyncDeadline"
                            )) | RecoveryCommandError::Start(WritableStartError::Coordination(
                                CoordinationError::Refused("SyncDeadline")
                            ))
                        )
                    ),
                "{runs:?}"
            );
            assert!(*point > previous_point, "{runs:?}");
            previous_point = *point;
        }
        let (elapsed, _, _, _, head_before, result) = last;
        let head = cut.head();
        assert!(
            *elapsed < deadline
                && head > *head_before
                && matches!(result, Ok(RecoveryOutcome::JournalFinished { base_seq }) if *base_seq == head),
            "{runs:?}"
        );
        let root = cut.store.remote.published.lock().unwrap()[&head].clone();
        let names = cut
            .runtime
            .block_on(super::super::super::selected::landed_names(
                &cut.store.remote,
                &root,
            ));
        assert_eq!(
            names,
            [b"first".to_vec(), b"later".to_vec(), b"ours".to_vec()]
        );
    }
}
