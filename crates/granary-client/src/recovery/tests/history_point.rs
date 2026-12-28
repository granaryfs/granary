// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The walk from the saved history point up to the head.

use super::selected_history::History;
use super::*;
use granary_core::history_point::{HistoryBinding, HistoryPoint};
use granary_store::crypto::TrustedKeys;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// A volume with its history, and the point that outlives each check.
struct Volume {
    history: History,
    transport: Transport,
    keys: TrustedKeys,
    saved: SavedPoint,
}

impl Volume {
    async fn new(versions: u64) -> Self {
        let history = History::new(versions, versions).await;
        let transport = history.seed.clone();
        transport.remote.lock().unwrap().roots = history.roots.clone();
        Self {
            keys: TrustedKeys::new([*history.key.public_key()]).unwrap(),
            saved: SavedPoint::default(),
            history,
            transport,
        }
    }

    fn point(&self, seq: u64) -> HistoryPoint {
        HistoryPoint {
            seq: NonZeroU64::new(seq).unwrap(),
            root: GrainId::of(&self.history.roots[&seq]),
        }
    }

    fn set_saved(&self, point: Option<HistoryPoint>) {
        let record = record();
        let binding =
            HistoryBinding::new(&record.scope, &record.volume, self.keys.publics()).unwrap();
        *self.saved.lock().unwrap() = point.map(|point| (binding, point));
    }

    fn saved(&self) -> Option<HistoryPoint> {
        self.saved.lock().unwrap().map(|(_, point)| point)
    }

    /// Checks the head once. Returns the result, the root probes and the saves.
    async fn check(
        &self,
        save_time: Duration,
    ) -> (Result<u64, RecoveryError>, usize, Vec<HistoryPoint>) {
        let mut journal = Journal::new(Arc::default());
        journal.history = Some(self.saved.clone());
        journal.history_save_time = save_time;
        let before = self.transport.remote.lock().unwrap().probes;
        let result = self.check_base(&mut journal).await;
        let probes = self.transport.remote.lock().unwrap().probes - before;
        (result, probes, journal.history_saves)
    }

    /// Checks the published base using this journal's history point.
    async fn check_base(
        &self,
        journal: &mut impl PublicationJournal,
    ) -> Result<u64, RecoveryError> {
        let record = record();
        preparation::verify_base(
            &self.transport,
            journal,
            &record.scope,
            &record.volume,
            &self.keys,
            preparation::BaseHistory::Numbered(None),
        )
        .await
        .map(|base| base.target_seq() - 1)
    }
}

/// A cache entry with the wrong bytes cannot replace a signed chain link.
#[tokio::test]
async fn cached_selection_history_checks_damaged_and_foreign_roots() {
    let volume = Volume::new(4).await;
    volume.set_saved(Some(volume.point(4)));
    let selected = &volume.history.roots[&2];
    let writer = root::decode_root(selected).unwrap().writer_uuid;
    let record = record();
    let mut foreign = root::decode_root(&volume.history.roots[&3]).unwrap();
    foreign.volume = granary_core::root::VolumeName::new("another-volume".into()).unwrap();
    let untrusted = SigningKey::from_seed(&[47; 32]).unwrap();
    for wrong in [
        b"damaged".to_vec(),
        sign_doc(foreign, &volume.history.key),
        sign_doc(
            root::decode_root(&volume.history.roots[&3]).unwrap(),
            &untrusted,
        ),
    ] {
        let mut journal = Journal::new(Arc::default());
        journal.history = Some(volume.saved.clone());
        journal.objects.insert(volume.point(3).root, wrong);
        let classify = async |journal: &mut Journal| {
            coordinator::selected_relation(
                &volume.transport,
                journal,
                &volume.keys,
                &record.scope,
                &record.volume,
                (writer, selected),
                coordinator::SelectionProof::ExactCached,
            )
            .await
        };
        let numbered = volume
            .transport
            .remote
            .lock()
            .unwrap()
            .roots
            .remove(&3)
            .unwrap();
        let result = classify(&mut journal).await.unwrap();
        assert!(matches!(result.relation, crate::HeadRelation::Corrupt));
        volume
            .transport
            .remote
            .lock()
            .unwrap()
            .roots
            .insert(3, numbered);
        let result = classify(&mut journal).await.unwrap();
        assert!(matches!(
            result.relation,
            crate::HeadRelation::Subsumed { by_seq: 2, .. }
        ));
    }
}

/// Exact head equality settles a selection even if its parent cannot be read.
#[tokio::test]
async fn selected_head_needs_no_parent_probe() {
    let volume = Volume::new(2).await;
    volume.set_saved(Some(volume.point(2)));
    let selected = &volume.history.roots[&2];
    let writer = root::decode_root(selected).unwrap().writer_uuid;
    let record = record();
    let mut observed = Vec::new();
    for parent_present in [true, false] {
        if !parent_present {
            volume.transport.remote.lock().unwrap().roots.remove(&1);
        }
        let mut journal = Journal::new(Arc::default());
        journal.history = Some(volume.saved.clone());
        let before = volume.transport.remote.lock().unwrap().probes;
        let result = coordinator::selected_relation(
            &volume.transport,
            &mut journal,
            &volume.keys,
            &record.scope,
            &record.volume,
            (writer, selected),
            coordinator::SelectionProof::ExactCached,
        )
        .await
        .unwrap();
        observed.push((
            parent_present,
            result.relation,
            volume.transport.remote.lock().unwrap().probes - before,
        ));
    }
    assert_eq!(
        observed,
        [true, false].map(|parent_present| (
            parent_present,
            crate::HeadRelation::Subsumed {
                by_seq: 2,
                by_root: volume.point(2).root
            },
            1
        ))
    );
}

/// Resuming a parentless selection reads its cached links all the way to version 1.
#[tokio::test]
async fn parentless_selection_reuses_cached_history() {
    const HEAD: u64 = 128;
    let volume = Volume::new(HEAD).await;
    volume.set_saved(Some(volume.point(HEAD)));
    let selected = &volume.history.roots[&1];
    let writer = root::decode_root(selected).unwrap().writer_uuid;
    let record = record();
    let mut journal = Journal::new(Arc::default());
    journal.history = Some(volume.saved.clone());
    journal.objects.extend(
        volume
            .history
            .roots
            .values()
            .map(|bytes| (GrainId::of(bytes), bytes.clone())),
    );
    let result = coordinator::selected_relation(
        &volume.transport,
        &mut journal,
        &volume.keys,
        &record.scope,
        &record.volume,
        (writer, selected),
        coordinator::SelectionProof::ExactCached,
    )
    .await
    .unwrap();
    assert_eq!(
        result.relation,
        crate::HeadRelation::Subsumed {
            by_seq: 1,
            by_root: volume.point(1).root
        }
    );
    assert_eq!(volume.transport.remote.lock().unwrap().probes, 1);
}

/// A history walk stops at an unavailable link even if older numbered roots exist.
#[tokio::test]
async fn selection_history_stops_at_the_first_missing_link() {
    let volume = Volume::new(32).await;
    volume.set_saved(Some(volume.point(32)));
    let selected = &volume.history.roots[&2];
    let writer = root::decode_root(selected).unwrap().writer_uuid;
    let record = record();
    let mut journal = Journal::new(Arc::default());
    journal.history = Some(volume.saved.clone());
    volume
        .transport
        .remote
        .lock()
        .unwrap()
        .roots
        .remove(&31)
        .unwrap();
    let result = coordinator::selected_relation(
        &volume.transport,
        &mut journal,
        &volume.keys,
        &record.scope,
        &record.volume,
        (writer, selected),
        coordinator::SelectionProof::ExactCached,
    )
    .await
    .unwrap();
    assert!(matches!(result.relation, crate::HeadRelation::Corrupt));
    assert_eq!(volume.transport.remote.lock().unwrap().probes, 2);
}

/// A corrupt local history object does not block a published manifest witness.
#[tokio::test]
async fn manifest_selection_uses_verified_history_despite_a_corrupt_cache_entry() {
    let volume = Volume::new(4).await;
    volume.set_saved(Some(volume.point(4)));
    let selected = &volume.history.roots[&3];
    let writer = root::decode_root(selected).unwrap().writer_uuid;
    let record = record();
    let mut journal = Journal::new(Arc::default());
    journal.history = Some(volume.saved.clone());
    let parent = volume.point(2).root;
    journal.objects.insert(parent, b"corrupt".to_vec());
    let result = coordinator::selected_relation(
        &volume.transport,
        &mut journal,
        &volume.keys,
        &record.scope,
        &record.volume,
        (writer, selected),
        coordinator::SelectionProof::Manifest,
    )
    .await
    .unwrap();
    assert!(matches!(
        result.relation,
        crate::HeadRelation::Subsumed { by_seq: 4, .. }
    ));
    assert_eq!(journal.objects[&parent], b"corrupt");
}

#[tokio::test]
async fn a_disk_hit_avoids_a_second_read_when_checking_the_same_head() {
    const HEAD: u64 = 5;
    let volume = Volume::new(HEAD).await;
    let record = record();
    let binding =
        HistoryBinding::new(&record.scope, &record.volume, volume.keys.publics()).unwrap();
    let scratch = crate::overlay_test_support::ScratchDir::new();
    crate::Store::open(&scratch.0)
        .unwrap()
        .history()
        .put(binding, volume.point(HEAD));

    let mut store = crate::Store::open(&scratch.0).unwrap();
    let area = Arc::clone(store.history());
    let mut journal = store.publications(nix::unistd::geteuid().as_raw()).unwrap();
    let before = volume.transport.remote.lock().unwrap().probes;
    assert_eq!(volume.check_base(&mut journal).await.unwrap(), HEAD);
    area.faults.fail_reads.store(true, Ordering::Relaxed);
    assert_eq!(volume.check_base(&mut journal).await.unwrap(), HEAD);
    assert_eq!(volume.transport.remote.lock().unwrap().probes - before, 2);
    assert_eq!(area.faults.reads.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_check_refuses_a_wrong_commit_parent_just_above_the_saved_point() {
    const HEAD: u64 = 5;
    let volume = Volume::new(HEAD).await;
    volume.set_saved(Some(volume.point(HEAD - 1)));
    replace_sheaf_parent(
        &volume.transport,
        HEAD,
        GrainId::of(b"unrelated sheaf"),
        &volume.history.key,
    );
    let (result, probes, saves) = volume.check(Duration::ZERO).await;
    assert!(
        matches!(
            result,
            Err(RecoveryError::RemoteIntegrity("sheaf ancestry mismatch"))
        ),
        "{result:?}"
    );
    assert_eq!(probes, 2);
    assert!(saves.is_empty());
}

/// Counts root probes from the saved version through the head, or from
/// version 1 when there is no saved point.
#[tokio::test]
async fn a_check_probes_roots_from_the_saved_point_through_the_head() {
    let volume = Volume::new(20).await;
    for (saved, probes) in [
        (None, 20),
        (Some(20), 1),
        (Some(19), 2),
        (Some(12), 9),
        (Some(1), 20),
    ] {
        volume.set_saved(saved.map(|seq| volume.point(seq)));
        let (result, read, _) = volume.check(Duration::ZERO).await;
        assert_eq!((result.unwrap(), read), (20, probes), "saved {saved:?}");
        assert_eq!(volume.saved(), Some(volume.point(20)), "saved {saved:?}");
    }
}

/// A point above the head, on another root or for other keys is not used, and
/// the first version that is checked replaces it.
#[tokio::test(start_paused = true)]
async fn a_point_that_does_not_fit_costs_a_whole_check() {
    let volume = Volume::new(6).await;
    let foreign = HistoryPoint {
        seq: NonZeroU64::new(4).unwrap(),
        root: GrainId::of(b"another history"),
    };
    let later = HistoryPoint {
        seq: NonZeroU64::new(9).unwrap(),
        ..foreign
    };
    let equal = HistoryPoint {
        seq: NonZeroU64::new(6).unwrap(),
        ..foreign
    };
    for (point, probes) in [(foreign, 7), (later, 6), (equal, 6)] {
        volume.set_saved(Some(point));
        let (result, read, saves) = volume.check(Duration::ZERO).await;
        assert_eq!((result.unwrap(), read), (6, probes), "{point:?}");
        assert_eq!(saves, [volume.point(1), volume.point(6)], "{point:?}");
    }
    let record = record();
    let binding = HistoryBinding::new(&record.scope, &record.volume, [[5; 32]]).unwrap();
    *volume.saved.lock().unwrap() = Some((binding, volume.point(6)));
    assert_eq!(volume.check(Duration::ZERO).await.1, 6, "other keys");
}

#[derive(Debug, Clone, Copy)]
enum Damage {
    RootMissing,
    RootReplaced,
    RootWriterChanged,
    SheafMissing,
    SheafReplaced,
}

/// A check matches the root of an older saved version. It skips that
/// version's sheaf and every earlier version, so damage there goes unnoticed.
#[tokio::test]
async fn a_check_misses_damage_in_skipped_history() {
    const HEAD: u64 = 5;
    let volume = Volume::new(HEAD).await;
    let (roots, meta) = {
        let remote = volume.transport.remote.lock().unwrap();
        (remote.roots.clone(), remote.meta.clone())
    };
    for damage in [
        Damage::RootMissing,
        Damage::RootReplaced,
        Damage::RootWriterChanged,
        Damage::SheafMissing,
        Damage::SheafReplaced,
    ] {
        for seq in 1..HEAD {
            for saved in 0..=HEAD {
                {
                    let mut remote = volume.transport.remote.lock().unwrap();
                    remote.roots.clone_from(&roots);
                    remote.meta.clone_from(&meta);
                    let mut doc = root::decode_root(&roots[&seq]).unwrap();
                    match damage {
                        Damage::RootMissing => {
                            remote.roots.remove(&seq);
                        }
                        Damage::RootReplaced => {
                            doc.timestamp.secs += 1;
                            remote.roots.insert(seq, sign_doc(doc, &volume.history.key));
                        }
                        Damage::RootWriterChanged => {
                            doc.writer_uuid = [32; 16];
                            remote.roots.insert(seq, sign_doc(doc, &volume.history.key));
                        }
                        Damage::SheafMissing => {
                            remote.meta.remove(&doc.sheaf_head);
                        }
                        Damage::SheafReplaced => {
                            remote.meta.insert(doc.sheaf_head, vec![0]);
                        }
                    }
                }
                let point = (saved > 0).then(|| volume.point(saved));
                volume.set_saved(point);
                let (result, ..) = volume.check(Duration::ZERO).await;
                let on_point =
                    matches!(damage, Damage::SheafMissing | Damage::SheafReplaced) && saved == seq;
                assert_eq!(
                    result.is_ok(),
                    saved > seq || on_point,
                    "{damage:?} at {seq}, saved {saved}: {result:?}"
                );
                if matches!(damage, Damage::RootWriterChanged) && saved <= seq {
                    assert!(
                        matches!(
                            result,
                            Err(RecoveryError::RemoteIntegrity("root ancestry mismatch"))
                        ),
                        "{damage:?} at {seq}, saved {saved}: {result:?}"
                    );
                }
                if result.is_err() && saved > 0 && saved < seq {
                    let kept = volume.saved().unwrap();
                    // A root with another writer still names its parents, so it
                    // can be saved. The version above it refuses the check.
                    if matches!(damage, Damage::RootWriterChanged) && saved + 1 == seq {
                        assert_eq!(kept.seq.get(), seq);
                        assert_ne!(kept, volume.point(seq));
                    } else {
                        assert!(kept.seq.get() < seq, "{damage:?} at {seq}: {kept:?}");
                        assert_eq!(kept, volume.point(kept.seq.get()));
                    }
                }
            }
        }
    }
}

/// Every call that checks one version makes progress, also when the first
/// point is higher than the head and cannot be used.
#[tokio::test(start_paused = true)]
async fn a_check_that_is_cut_off_goes_on_from_its_last_point() {
    let volume = Volume::new(12).await;
    let above = HistoryPoint {
        seq: NonZeroU64::new(40).unwrap(),
        root: GrainId::of(b"a later version"),
    };
    // One probe takes longer than a second, or a whole call takes less.
    for (probe_ms, limit_ms) in [(1_100, 3_500), (100, 350), (100, 900)] {
        for first in [None, Some(above)] {
            volume.set_saved(first);
            volume.transport.remote.lock().unwrap().probe_time = Duration::from_millis(probe_ms);
            let mut reached = 0;
            let mut calls = 0;
            loop {
                calls += 1;
                assert!(calls <= 12, "{probe_ms} ms, {first:?}: stuck at {reached}");
                let limit = Duration::from_millis(limit_ms);
                let call = volume.check(Duration::ZERO);
                if let Ok((result, ..)) = tokio::time::timeout(limit, call).await {
                    assert_eq!(result.unwrap(), 12);
                    break;
                }
                let point = volume.saved().unwrap();
                assert_eq!(point, volume.point(point.seq.get()));
                assert!(point.seq.get() > reached, "no progress past {reached}");
                reached = point.seq.get();
            }
            assert!(calls > 1, "the limit cut nothing off");
            assert_eq!(volume.saved(), Some(volume.point(12)));
        }
    }
}

/// 25 s of history leave room for other work in the 30 s of a recovery, even
/// if each save takes 250 ms.
#[tokio::test(start_paused = true)]
async fn slow_saves_take_a_small_part_of_the_check() {
    let volume = Volume::new(100).await;
    volume.transport.remote.lock().unwrap().probe_time = Duration::from_millis(250);
    let started = crate::SyncRuntime::now(&crate::TokioSyncRuntime);
    let (result, _, saves) = volume.check(Duration::from_millis(250)).await;
    let elapsed = started.elapsed();
    assert_eq!(result.unwrap(), 100);
    assert!(elapsed <= Duration::from_secs(28), "{elapsed:?}");
    assert!(saves.len() > 5, "{saves:?}");

    // Fast saves come about once a second.
    volume.set_saved(None);
    let (_, _, saves) = volume.check(Duration::ZERO).await;
    assert_eq!(saves.len(), 26);
}
