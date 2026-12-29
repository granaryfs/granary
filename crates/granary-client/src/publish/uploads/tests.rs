// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::WritableAuthority as _;
use crate::overlay_store::upload_progress::tests::upload_progress_file;
use crate::overlay_test_support::{
    Authority, AuthorityState, BinPutFault, BinPuts, PublishedTree, bin_put_attempt_count,
    paused_runtime, stamp,
};
use crate::publish::{AcceptedManifest, Policy, RemoteState, accept_from_state};
use crate::verified_grains::VerifiedGrains;
use granary_core::manifest::{self, DirEntry, EntryKind, FileGrains, GrainRef, Name};
use granary_core::root::VolumeName;
use granary_core::rootstore::RootStoreError;
use granary_core::testkit::fill;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Runs the authority's in-memory store under a paused link clock.
fn with_link<T>(test: impl AsyncFnOnce(Authority, Arc<Mutex<AuthorityState>>) -> T) -> T {
    let tree = PublishedTree::publish("upload-fixture");
    let state = Arc::new(Mutex::new(AuthorityState {
        bin_puts: Some(BinPuts::default()),
        ..AuthorityState::default()
    }));
    let remote = Authority::new(&tree, &state).with_publication();
    paused_runtime().block_on(test(remote, state))
}

/// Gives an upload test synchronous access to its remembered progress.
#[expect(clippy::type_complexity, reason = "the closure type of `UploadAccess`")]
fn upload_access(
    uploads: &Mutex<Uploads>,
) -> impl Fn(&mut dyn FnMut(&mut Uploads)) -> Result<(), PublishError> + Sync + '_ {
    |change| {
        change(&mut uploads.lock().unwrap());
        Ok(())
    }
}

/// Tracks progress without a separate PUT guard in packing tests.
fn tracked(access: UploadAccess<'_>) -> UploadContext<'_> {
    UploadContext {
        access: Some(access),
        ..Default::default()
    }
}

/// Builds verified source bytes in the supplied selection order.
fn objects(bytes: impl IntoIterator<Item = Vec<u8>>) -> (Vec<GrainId>, BTreeMap<GrainId, Vec<u8>>) {
    bytes
        .into_iter()
        .map(|bytes| {
            let id = GrainId::of(&bytes);
            (id, (id, bytes))
        })
        .unzip()
}

/// Verifies the range at a single uploaded mapping against the expected length and ID.
async fn read_entry(
    remote: &Authority,
    bins: &[Digest],
    entry: &ShardEntry,
    unpacked_len: usize,
) -> Vec<u8> {
    let frame = remote
        .get_bin_range(
            &bins[entry.bin_ordinal as usize],
            entry.offset,
            entry.comp_len,
        )
        .await
        .unwrap();
    crate::fetcher::verify_bin_range_frame(
        entry.id,
        entry.comp_len,
        u32::try_from(unpacked_len).unwrap(),
        &frame,
        &mut GrainCodec::new().unwrap(),
    )
    .unwrap()
}

/// Adds a file manifest for the selected grains to the test source.
fn file_manifest(ids: &[GrainId], objects: &mut BTreeMap<GrainId, Vec<u8>>) -> GrainId {
    let refs: Vec<_> = ids
        .iter()
        .map(|id| GrainRef {
            id: *id,
            unpacked_len: u32::try_from(objects[id].len()).unwrap(),
        })
        .collect();
    let tree = manifest::build_dir(&[DirEntry {
        name: Name::new(b"file".to_vec()).unwrap(),
        kind: EntryKind::File {
            exec: false,
            size: refs.iter().map(|grain| u64::from(grain.unpacked_len)).sum(),
            grains: FileGrains::Inline(refs),
        },
    }])
    .unwrap();
    objects.extend(tree.nodes);
    tree.root
}

/// Lands the manifest and resolves its file through the verified reader with a cold cache.
async fn assert_landed_file(
    remote: &Authority,
    volume: &VolumeName,
    accepted: AcceptedManifest,
    ids: &[GrainId],
    objects: &BTreeMap<GrainId, Vec<u8>>,
) {
    let key = granary_store::crypto::SigningKey::from_seed(&[5; 32]).unwrap();
    let mut doc = accepted.doc;
    doc.writer_uuid = [5; 16];
    let seq = doc.seq;
    super::super::commit(
        remote,
        super::super::Prepared {
            volume: volume.clone(),
            seq,
            parent: doc
                .parent
                .map(|id| crate::VolumeVersion { seq: seq - 1, id }),
            root_bytes: granary_store::testkit::sign_root(doc, &key),
            summary: accepted.summary,
        },
    )
    .await
    .unwrap();
    let verifier = crate::RootVerifier::trusting(*key.public_key()).unwrap();
    let reader = remote.read_facade();
    let mut expected = ids.iter();
    crate::resolve_at_verified(
        &reader,
        volume.as_str(),
        seq,
        &verifier,
        None,
        crate::ResolveTarget::Path(&[Name::new(b"file".to_vec()).unwrap()]),
        &mut |id, bytes| {
            assert_eq!(expected.next(), Some(&id));
            assert_eq!(bytes, objects[&id]);
            Ok(())
        },
    )
    .await
    .unwrap();
    assert!(expected.next().is_none());
}

/// Exercises the full acceptance and verification path on a paced link.
fn stable_uploads(rate: usize) {
    with_link(async |remote, state| {
        let (ids, mut objects) = objects((1..=40).map(|seed| fill(seed, 1024 * 1024)));
        let root = file_manifest(&ids, &mut objects);
        let source = VerifiedGrains::new(&objects);
        let volume = crate::overlay_test_support::vol("uploads");
        state
            .lock()
            .unwrap()
            .bin_puts
            .as_mut()
            .unwrap()
            .bytes_per_sec = Some(rate);
        let uploads = Mutex::new(Uploads::default());
        let access = upload_access(&uploads);
        let mut finished = None;
        for attempt in 0..24 {
            let result = tokio::time::timeout(
                Duration::from_secs(30),
                accept_from_state(
                    &remote,
                    &source,
                    root,
                    crate::HarvestStats::default(),
                    &volume,
                    stamp(),
                    Policy::default(),
                    RemoteState::empty(),
                    UploadMode::KeepAll(tracked(&access)),
                ),
            )
            .await;
            if attempt == 0 {
                assert!(
                    result.is_err(),
                    "the first large bin must miss its deadline"
                );
                let uploads = uploads.lock().unwrap();
                assert!(uploads.small);
                assert!(uploads.pending.is_empty());
            }
            if let Ok(accepted) = result {
                finished = Some(accepted.unwrap());
                break;
            }
        }
        let accepted = finished.expect("stable data lands across tries");
        let summary = accepted.summary;
        assert_eq!(summary.novel_objects, objects.len() as u64);
        assert_eq!(
            summary.novel_bytes,
            objects
                .values()
                .map(|bytes| bytes.len() as u64)
                .sum::<u64>()
        );
        {
            let state = state.lock().unwrap();
            let attempts = &state.bin_puts.as_ref().unwrap().attempts;
            let mut confirmed = BTreeSet::new();
            assert!(attempts[0].len as u64 > binfmt::BIN_RETRY_TARGET_BYTES);
            for put in &attempts[1..] {
                assert!(
                    put.len as u64
                        <= binfmt::BIN_RETRY_TARGET_BYTES + binfmt::BIN_FIXED_HEADER_LEN as u64
                );
                assert!(
                    !confirmed.contains(&put.digest),
                    "confirmed bin was sent again"
                );
                if put.stored.is_some() {
                    confirmed.insert(put.digest);
                }
            }
            assert!(confirmed.len() > 1);
        }
        assert_landed_file(&remote, &volume, accepted, &ids, &objects).await;
    });
}

#[test]
fn stable_uploads_at_1000_kib() {
    stable_uploads(1000 * 1024);
}

#[test]
fn stable_uploads_at_300_kib() {
    stable_uploads(300 * 1024);
}

#[test]
fn stable_uploads_at_200_kib() {
    stable_uploads(200 * 1024);
}

#[test]
fn small_plan_survives_a_503_and_a_lost_answer() {
    with_link(async |remote, state| {
        let (ids, objects) = objects((1..=4).map(|seed| fill(seed, 2 * 1024 * 1024)));
        let source = VerifiedGrains::new(&objects);
        let uploads = Mutex::new(Uploads::default());
        let access = upload_access(&uploads);
        let ship = || upload_bins(&remote, &source, &ids, &[], tracked(&access), |_| Ok(()));
        {
            let mut state = state.lock().unwrap();
            let trace = state.bin_puts.as_mut().unwrap();
            trace
                .faults
                .insert(0, BinPutFault::Delay(Duration::from_secs(31)));
            trace.faults.insert(2, BinPutFault::Unavailable);
            trace.faults.insert(3, BinPutFault::LoseAnswer);
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(30), ship())
                .await
                .is_err()
        );
        assert!(uploads.lock().unwrap().pending.is_empty());
        assert!(matches!(
            ship().await,
            Err(PublishError::Remote(
                granary_core::rootstore::RootStoreError::Unavailable { status: 503, .. }
            ))
        ));
        assert_eq!(uploads.lock().unwrap().accepted.len(), 1);
        let pending = uploads.lock().unwrap().pending.clone();
        assert_eq!(pending.len(), 3);
        assert!(
            tokio::time::timeout(Duration::from_secs(30), ship())
                .await
                .is_err()
        );
        assert_eq!(uploads.lock().unwrap().pending, pending);
        let result = ship().await.unwrap();
        assert_eq!(
            (result.planned, result.stored, result.entries.len()),
            (3, 2, 4)
        );
        let state = state.lock().unwrap();
        let puts = &state.bin_puts.as_ref().unwrap().attempts;
        assert!(puts[0].len as u64 > binfmt::BIN_RETRY_TARGET_BYTES);
        assert_eq!(puts[2].digest, puts[3].digest);
        assert_eq!(puts[3].digest, puts[4].digest);
        assert_eq!(puts[4].stored, Some(false));
        assert_eq!(result.stored_bytes, (puts[5].len + puts[6].len) as u64);
        assert_eq!(
            puts.iter()
                .filter(|put| put.digest == puts[1].digest)
                .count(),
            1
        );
    });
}

#[test]
fn selection_keeps_one_record_per_new_piece() {
    let piece = GrainId::of(b"piece");
    let order = Uploads::default().select(&[piece, piece], None);
    assert_eq!(order.pieces, [piece]);
}

#[test]
fn a_changed_selection_reorders_the_plan_from_a_failed_put() {
    with_link(async |remote, state| {
        let (ids, objects) = objects((1..=11).map(|seed| fill(seed, 1024 * 1024)));
        let source = VerifiedGrains::new(&objects);
        let uploads = Mutex::new(Uploads {
            small: true,
            ..Uploads::default()
        });
        let access = upload_access(&uploads);
        {
            let mut state = state.lock().unwrap();
            let faults = &mut state.bin_puts.as_mut().unwrap().faults;
            faults.insert(0, BinPutFault::Unavailable);
            faults.insert(4, BinPutFault::Delay(Duration::from_secs(31)));
        }
        let first_group_survivors = [ids[0], ids[2]];
        // Drop one piece from the first group and put two new pieces first.
        let selected = [&ids[9..], &first_group_survivors, &ids[3..9]].concat();
        let ship = |selected| {
            upload_bins(
                &remote,
                &source,
                selected,
                &[],
                tracked(&access),
                |_| Ok(()),
            )
        };
        assert!(matches!(
            ship(&ids[..9]).await,
            Err(PublishError::Remote(
                granary_core::rootstore::RootStoreError::Unavailable { status: 503, .. }
            ))
        ));
        assert!(
            tokio::time::timeout(Duration::from_secs(30), ship(&selected))
                .await
                .is_err()
        );
        let landed = ship(&selected).await.unwrap();
        assert_eq!(landed.entries.len(), selected.len());
        assert_eq!(landed.planned, 1);
        let state = state.lock().unwrap();
        let puts = &state.bin_puts.as_ref().unwrap().attempts;
        assert_eq!(
            puts.iter()
                .map(|put| put.pieces.as_slice())
                .collect::<Vec<_>>(),
            [
                &ids[..3],
                &ids[3..6],
                &ids[6..9],
                &first_group_survivors,
                &ids[9..],
                &ids[9..]
            ]
        );
    });
}

#[test]
fn pruning_releases_accepted_entries_and_a_forgotten_piece_is_sent_again() {
    with_link(async |remote, state| {
        let (ids, objects) = objects((1u8..=20).map(|i| vec![i]));
        let source = VerifiedGrains::new(&objects);
        let uploads = Mutex::new(Uploads::default());
        let access = upload_access(&uploads);
        for replacement in ids[8..].chunks_exact(4) {
            let before = bin_put_attempt_count(&state);
            upload_bins(&remote, &source, &ids[..8], &[], tracked(&access), |_| {
                Ok(())
            })
            .await
            .unwrap();
            let needed = [vec![ids[0]], replacement.to_vec()].concat();
            let uploaded =
                upload_bins(&remote, &source, &needed, &[], tracked(&access), |_| Ok(()))
                    .await
                    .unwrap();
            {
                let records = uploads.lock().unwrap();
                let retained = &records.accepted[0].1;
                assert_eq!(retained.len(), 1);
                assert_eq!(retained[0].id, ids[0]);
                assert_eq!(records.accepted.len(), 2);
            }
            assert_eq!(bin_put_attempt_count(&state) - before, 2);
            let base = super::super::shards::State::from_full(RemoteState::empty());
            let policy = Policy::default();
            let built =
                super::super::shards::build(&base, &uploaded.bins, &uploaded.entries, policy)
                    .unwrap();
            super::super::shards::verify(
                &base,
                &uploaded.bins,
                &uploaded.entries,
                &needed,
                policy,
                built,
            )
            .unwrap();
            for entry in &uploaded.entries {
                assert_eq!(
                    read_entry(&remote, &uploaded.bins, entry, objects[&entry.id].len()).await,
                    objects[&entry.id]
                );
            }
        }
        let uploaded = upload_bins(&remote, &source, &ids[1..2], &[], tracked(&access), |_| {
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(uploaded.planned, 1);
        assert_eq!(uploads.lock().unwrap().accepted.len(), 1);
        assert_eq!(
            read_entry(
                &remote,
                &uploaded.bins,
                &uploaded.entries[0],
                objects[&ids[1]].len()
            )
            .await,
            objects[&ids[1]]
        );
    });
}

#[test]
fn exact_capacity_precedes_puts_and_existing_ordinals_supply_mappings() {
    with_link(async |remote, state| {
        let target = usize::try_from(binfmt::BIN_RETRY_TARGET_BYTES).unwrap();
        let (ids, objects) = objects([fill(1, target), fill(2, target)]);
        let source = VerifiedGrains::new(&objects);
        let uploads = Mutex::new(Uploads {
            small: true,
            ..Uploads::default()
        });
        let access = upload_access(&uploads);
        let mut bins = crate::publish::full_bin_table();
        assert!(
            matches!(upload_bins(&remote, &source, &ids, &bins, tracked(&access), |_| Ok(())).await,
            Err(PublishError::EncodeBinmap(EncodeBinmapError::TooManyBins { count }))
                if count == BIN_TABLE_MAX_BINS as usize + 1)
        );
        assert_eq!(bin_put_attempt_count(&state), 0);
        bins.pop().unwrap();
        let seed = upload_bins(&remote, &source, &ids[..1], &[], tracked(&access), |_| {
            Ok(())
        })
        .await
        .unwrap();
        bins[4] = seed.bins[0];
        let accepted = upload_bins(&remote, &source, &ids, &bins, tracked(&access), |_| Ok(()))
            .await
            .unwrap();
        assert_eq!(accepted.bins.len(), BIN_TABLE_MAX_BINS as usize);
        assert_eq!(accepted.entries[0].bin_ordinal, 4);
        assert_eq!(accepted.planned, 1);
        let fresh = Mutex::new(Uploads {
            small: true,
            ..Uploads::default()
        });
        let replay = upload_access(&fresh);
        let uploaded = upload_bins(
            &remote,
            &source,
            &ids,
            &accepted.bins,
            tracked(&replay),
            |_| Ok(()),
        )
        .await
        .unwrap();
        assert_eq!((uploaded.planned, uploaded.stored), (2, 0));
        assert_eq!(uploaded.bins, accepted.bins);
        assert_eq!(uploaded.entries, accepted.entries);
        let mut bins = Vec::new();
        let mut ordinals = BTreeMap::new();
        for digest in [seed.bins[0]; 2] {
            assert_eq!(register_bin(&mut bins, &mut ordinals, digest).unwrap(), 0);
        }
        assert_eq!(bins, seed.bins);
    });
}

/// A tracked retry can use the last slot if normal packing fits the selection.
#[test]
fn capacity_replans_small_or_remembered_bins_with_the_normal_target() {
    with_link(async |remote, state| {
        let target = usize::try_from(binfmt::BIN_RETRY_TARGET_BYTES).unwrap();
        let (ids, objects) = objects([fill(1, target), fill(2, target)]);
        let source = VerifiedGrains::new(&objects);
        let mut bins = crate::publish::full_bin_table();
        bins.pop().unwrap();
        for remember in [false, true] {
            let uploads = Mutex::new(Uploads {
                small: !remember,
                ..Uploads::default()
            });
            let access = upload_access(&uploads);
            let ship = |selected, base| {
                upload_bins(&remote, &source, selected, base, tracked(&access), |_| {
                    Ok(())
                })
            };
            if remember {
                ship(&ids[..1], &[]).await.unwrap();
            }
            let before = bin_put_attempt_count(&state);
            let uploaded = ship(&ids, &bins).await.unwrap();
            assert_eq!(uploaded.planned, 1);
            assert_eq!(uploaded.bins.len(), BIN_TABLE_MAX_BINS as usize);
            assert_eq!(uploaded.entries.len(), ids.len());
            assert!(
                uploaded
                    .entries
                    .iter()
                    .all(|entry| entry.bin_ordinal == BIN_TABLE_MAX_BINS - 1)
            );
            let trace = state.lock().unwrap();
            let puts = &trace.bin_puts.as_ref().unwrap().attempts;
            assert_eq!(puts.len(), before + 1);
            assert_eq!(puts[before].pieces, ids);
            let uploads = uploads.lock().unwrap();
            assert!(!uploads.small);
            assert!(uploads.pending.is_empty());
            assert_eq!(uploads.accepted.len(), 1);
            assert_eq!(uploads.accepted[0].0, puts[before].digest);
        }
    });
}

#[test]
fn generic_upload_uses_the_first_ordinal_and_keeps_its_puts_at_capacity() {
    for bin_by_bin in [false, true] {
        with_link(async |remote, state| {
            let (ids, objects) = objects([vec![1], vec![2]]);
            let source = VerifiedGrains::new(&objects);
            let upload = async |ids: &[GrainId], base: &[Digest]| {
                let mode = if bin_by_bin {
                    UploadMode::BinByBin
                } else {
                    UploadMode::KeepAll(UploadContext::default())
                };
                mode.upload(&remote, &source, ids, base, |_| Ok(())).await
            };
            let first = upload(&ids[..1], &[]).await.unwrap();
            let base = vec![first.bins[0]; BIN_TABLE_MAX_BINS as usize];
            let reused = upload(&ids[..1], &base).await.unwrap();
            assert_eq!(reused.entries, first.entries);
            assert_eq!(reused.bins, base);
            let added = upload(&ids[1..], &base).await;
            let state = state.lock().unwrap();
            let puts = &state.bin_puts.as_ref().unwrap().attempts;
            assert_eq!(puts.len(), 2, "the overflowing bin reached storage");
            assert!(
                matches!(added, Err(PublishError::EncodeBinmap(EncodeBinmapError::TooManyBins { count }))
                if count == BIN_TABLE_MAX_BINS as usize + 1)
            );
            assert_eq!(puts[1].stored, Some(false));
        });
    }
}

#[test]
fn expiring_put_stays_pending_until_the_caller_times_out() {
    with_link(async |remote, state| {
        state
            .lock()
            .unwrap()
            .bin_puts
            .as_mut()
            .unwrap()
            .faults
            .insert(0, BinPutFault::Expire(Duration::ZERO));
        let (ids, objects) = objects([vec![1]]);
        let source = VerifiedGrains::new(&objects);
        let put = upload_bins(
            &remote,
            &source,
            &ids,
            &[],
            UploadContext::default(),
            |_| Ok(()),
        );
        let result = tokio::time::timeout(Duration::from_secs(1), put).await;
        assert!(
            result.is_err(),
            "the expiring PUT answered before the caller timed out"
        );
        assert_eq!(bin_put_attempt_count(&state), 1);
    });
}

#[test]
fn running_upload_marks_small_before_the_put_guard_and_restores_on_refusal() {
    with_link(async |remote, state| {
        let (ids, objects) = objects([vec![1]]);
        let uploads = Mutex::new(Uploads::default());
        let access = upload_access(&uploads);
        let check_put = |_| {
            assert!(
                uploads.lock().unwrap().small,
                "PUT guard ran before the mark"
            );
            Err(PublishError::BadPlan)
        };
        let context = UploadContext {
            check_put: Some(&check_put),
            ..tracked(&access)
        };
        let result = upload_bins(
            &remote,
            &VerifiedGrains::new(&objects),
            &ids,
            &[],
            context,
            |_| Ok(()),
        )
        .await;
        assert!(matches!(result, Err(PublishError::BadPlan)));
        assert!(
            !uploads.lock().unwrap().small,
            "PUT refusal left the mark set"
        );
        assert_eq!(bin_put_attempt_count(&state), 0);
    });
}

#[test]
fn durable_upload_checks_the_deadline_after_saving_the_marker() {
    with_link(async |remote, state| {
        let (_scratch, file) = upload_progress_file();
        let (ids, objects) = objects([vec![1]]);
        let check_put = |_| {
            if file.load().unwrap().small() {
                return Err(PublishError::Coordination(Box::new(crate::sync::refused(
                    "SyncDeadline",
                ))));
            }
            Ok(())
        };
        let context = UploadContext {
            check_put: Some(&check_put),
            progress: Some(&file),
            ..Default::default()
        };
        let result = upload_bins(
            &remote,
            &VerifiedGrains::new(&objects),
            &ids,
            &[],
            context,
            |_| Ok(()),
        )
        .await;
        assert_eq!(
            bin_put_attempt_count(&state),
            0,
            "PUT began after the deadline"
        );
        assert!(
            matches!(result, Err(PublishError::Coordination(error)) if matches!(*error, crate::CoordinationError::Refused("SyncDeadline")))
        );
    });
}

/// An expired deadline refuses before writing the in-flight marker.
#[test]
fn durable_upload_expired_before_marker_leaves_no_marker() {
    with_link(async |remote, state| {
        let (_scratch, file) = upload_progress_file();
        let (ids, objects) = objects([vec![1]]);
        let check_put = |_| {
            Err(PublishError::Coordination(Box::new(crate::sync::refused(
                "SyncDeadline",
            ))))
        };
        let result = upload_bins(
            &remote,
            &VerifiedGrains::new(&objects),
            &ids,
            &[],
            UploadContext {
                check_put: Some(&check_put),
                progress: Some(&file),
                ..Default::default()
            },
            |_| Ok(()),
        )
        .await;
        assert!(
            matches!(result, Err(PublishError::Coordination(error)) if matches!(*error, crate::CoordinationError::Refused("SyncDeadline")))
        );
        assert_eq!(bin_put_attempt_count(&state), 0);
        assert!(
            !file.load().unwrap().small(),
            "expired upload saved a marker"
        );
    });
}

#[test]
fn repacked_confirmation_preserves_the_rest_of_an_old_bin() {
    with_link(async |remote, state| {
        let (_scratch, file) = upload_progress_file();
        let (ids, objects) = objects((1..=9).map(|seed| fill(seed, 8 * 1024 * 1024)));
        let source = VerifiedGrains::new(&objects);
        let mut base = crate::publish::full_bin_table();
        base.truncate(base.len() - 2);
        let ship = |selected, base, check_put| {
            upload_bins(
                &remote,
                &source,
                selected,
                base,
                UploadContext {
                    check_put,
                    progress: Some(&file),
                    ..Default::default()
                },
                |_| Ok(()),
            )
        };
        let old_a = [ids[0], ids[8]];
        let a = ship(&old_a, &[], None).await.unwrap();
        ship(&ids[1..2], &[], None).await.unwrap();
        assert_eq!(bin_put_attempt_count(&state), 2);
        let check_put = |_| {
            if bin_put_attempt_count(&state) == 3 {
                return Err(PublishError::Coordination(Box::new(crate::sync::refused(
                    "SyncDeadline",
                ))));
            }
            Ok(())
        };
        let result = ship(&ids, &base, Some(&check_put)).await;
        assert!(
            matches!(result, Err(PublishError::Coordination(error)) if matches!(*error, crate::CoordinationError::Refused("SyncDeadline")))
        );
        let fresh = {
            let state = state.lock().unwrap();
            let puts = &state.bin_puts.as_ref().unwrap().attempts;
            assert_eq!(puts.len(), 3);
            assert_eq!(puts[2].pieces, ids[..8]);
            puts[2].digest
        };
        let resumed = ship(&ids, &base, None).await.unwrap();
        assert_eq!(
            bin_put_attempt_count(&state),
            3,
            "restart resent a confirmed grain"
        );
        assert_eq!(resumed.bins.len(), BIN_TABLE_MAX_BINS as usize);
        for entry in resumed.entries {
            let expected = if entry.id == ids[8] { a.bins[0] } else { fresh };
            assert_eq!(resumed.bins[entry.bin_ordinal as usize], expected);
        }
    });
}

#[test]
fn an_oversized_inline_file_grain_has_a_bin_to_itself() {
    with_link(async |remote, state| {
        let children: Vec<_> = (1..=u64::from(manifest::GRAINLIST_INDEX_MAX_CHILDREN))
            .map(|count| manifest::GrainListIndexChild {
                child: GrainId::of(&count.to_be_bytes()),
                cum_ref_count: count,
                cum_unpacked_len: count,
            })
            .collect();
        // Use encoded index bytes as an oversized file payload.
        let node = manifest::encode_grain_list_index(&children).unwrap();
        let (ids, mut objects) = objects([vec![1], node, vec![2]]);
        let root = file_manifest(&ids, &mut objects);
        let source = VerifiedGrains::new(&objects);
        let volume = crate::overlay_test_support::vol("uploads");
        let uploads = Mutex::new(Uploads {
            small: true,
            ..Uploads::default()
        });
        let access = upload_access(&uploads);
        state
            .lock()
            .unwrap()
            .bin_puts
            .as_mut()
            .unwrap()
            .bytes_per_sec = Some(200 * 1024);
        let uploaded = tokio::time::timeout(
            Duration::from_secs(40),
            accept_from_state(
                &remote,
                &source,
                root,
                crate::HarvestStats::default(),
                &volume,
                stamp(),
                Policy::default(),
                RemoteState::empty(),
                UploadMode::KeepAll(tracked(&access)),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        {
            let state = state.lock().unwrap();
            let puts = &state.bin_puts.as_ref().unwrap().attempts;
            assert_eq!(puts.len(), 3);
            assert!(
                puts[1].len as u64
                    > binfmt::BIN_RETRY_TARGET_BYTES + binfmt::BIN_FIXED_HEADER_LEN as u64
            );
            assert_eq!(puts[1].pieces, ids[1..2]);
        }
        // Verify the standalone frame through its accepted extent.
        let entry = uploaded.mapped[&ids[1]];
        assert_eq!(entry.bin_ordinal as usize, 1);
        let bins = state
            .lock()
            .unwrap()
            .bin_puts
            .as_ref()
            .unwrap()
            .attempts
            .iter()
            .map(|put| put.digest)
            .collect::<Vec<_>>();
        assert_eq!(
            read_entry(&remote, &bins, &entry, objects[&ids[1]].len()).await,
            objects[&ids[1]]
        );
    });
}

#[test]
fn uncut_tracked_and_generic_preparation_match_bins_and_metadata() {
    let (ids, mut objects) = objects([b"data for the tree".to_vec()]);
    let root = file_manifest(&ids, &mut objects);
    let prepare = |track| {
        with_link(async |remote, state| {
            let source = VerifiedGrains::new(&objects);
            let volume = crate::overlay_test_support::vol("uploads");
            let uploads = Mutex::new(Uploads::default());
            let access = upload_access(&uploads);
            let summary = if track {
                accept_from_state(
                    &remote,
                    &source,
                    root,
                    crate::HarvestStats::default(),
                    &volume,
                    stamp(),
                    Policy::default(),
                    RemoteState::empty(),
                    UploadMode::KeepAll(tracked(&access)),
                )
                .await
                .unwrap()
                .summary
            } else {
                super::super::prepare_from_state(
                    &remote,
                    &source,
                    root,
                    crate::HarvestStats::default(),
                    &volume,
                    &granary_store::crypto::SigningKey::from_seed(&[5; 32]).unwrap(),
                    &granary_core::identity::WriterIdentity::from_bytes([5; 16]),
                    stamp(),
                    Policy::default(),
                    RemoteState::empty(),
                    super::super::ReaderBudget::Unchecked,
                )
                .await
                .unwrap()
                .summary
            };
            let trace = state.lock().unwrap().bin_puts.take().unwrap();
            assert_eq!(trace.attempts.len(), 1);
            assert!(!trace.meta.is_empty());
            // Each trace lists content IDs in request order within its object kind.
            (trace.attempts, trace.meta, format!("{summary:?}"))
        })
    };
    assert_eq!(prepare(true), prepare(false));
}

#[test]
fn thousands_of_selected_frames_can_exhaust_a_link_deadline() {
    with_link(async |remote, state| {
        let changed = 4_000usize;
        let (ids, objects) = objects(
            std::iter::once(vec![1]).chain((1..=changed as u64).map(|seed| fill(seed, 512))),
        );
        assert_eq!(objects.len(), ids.len());
        let source = VerifiedGrains::new(&objects);
        let uploads = Mutex::new(Uploads {
            small: true,
            ..Uploads::default()
        });
        let access = upload_access(&uploads);
        state
            .lock()
            .unwrap()
            .bin_puts
            .as_mut()
            .unwrap()
            .bytes_per_sec = Some(200 * 1024);
        let ship = || upload_bins(&remote, &source, &ids, &[], tracked(&access), |_| Ok(()));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), ship())
                .await
                .is_err()
        );
        let result = ship().await.unwrap();
        let mapped: Vec<_> = result.entries.iter().map(|entry| entry.id).collect();
        assert_eq!(mapped, ids);
        let state = state.lock().unwrap();
        let puts = &state.bin_puts.as_ref().unwrap().attempts;
        assert_eq!(puts.len(), 2);
        assert_eq!(puts[0].stored, None);
        assert_eq!(puts[1].stored, Some(true));
        assert_eq!(puts[0].digest, puts[1].digest);
        assert_eq!(puts[0].pieces, ids);
        assert_eq!(puts[1].pieces, ids);
    });
}

/// What happened, with the number of compressed objects in memory.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    /// The object with this number was read.
    Read(u64, usize),
    /// The upload of a bin was awaited.
    Put(usize),
}

/// Makes test objects on request and keeps uploaded bins.
struct Pieces {
    /// Progress of the competing task, sampled by presence checks and reads.
    turns: Arc<AtomicU64>,
    presence_turns: Mutex<Vec<u64>>,
    turns_seen: Mutex<Vec<u64>>,
    make: fn(u64) -> Vec<u8>,
    numbers: BTreeMap<GrainId, u64>,
    events: Mutex<Vec<Event>>,
    bins: Mutex<BTreeMap<Digest, Vec<u8>>>,
}

const PIECE: usize = 8 * 1024 * 1024;

impl Pieces {
    fn new(make: fn(u64) -> Vec<u8>, count: u64) -> (Vec<GrainId>, Self) {
        let ids: Vec<_> = (0..count).map(|n| GrainId::of(&make(n))).collect();
        let pieces = Self {
            turns: Arc::default(),
            presence_turns: Mutex::default(),
            turns_seen: Mutex::default(),
            make,
            numbers: ids.iter().copied().zip(0..).collect(),
            events: Mutex::default(),
            bins: Mutex::default(),
        };
        (ids, pieces)
    }

    fn take_events(&self) -> Vec<Event> {
        std::mem::take(&mut self.events.lock().unwrap())
    }
}

impl GrainSource for Pieces {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        let number = self.numbers[id];
        self.events
            .lock()
            .unwrap()
            .push(Event::Read(number, kept::count()));
        self.turns_seen
            .lock()
            .unwrap()
            .push(self.turns.load(Ordering::Relaxed));
        Ok((self.make)(number))
    }
    fn has(&self, id: &GrainId) -> bool {
        self.presence_turns
            .lock()
            .unwrap()
            .push(self.turns.load(Ordering::Relaxed));
        self.numbers.contains_key(id)
    }
}

impl BinStore for Pieces {
    /// Records the PUT's turn before suspending to sample frame retention.
    async fn put_bin(&self, digest: &Digest, bytes: Vec<u8>) -> Result<bool, RootStoreError> {
        self.turns_seen
            .lock()
            .unwrap()
            .push(self.turns.load(Ordering::Relaxed));
        // The caller waits here, so this counts what it keeps meanwhile.
        tokio::task::yield_now().await;
        self.events.lock().unwrap().push(Event::Put(kept::count()));
        Ok(self.bins.lock().unwrap().insert(*digest, bytes).is_none())
    }
    async fn put_meta(&self, _: &str, _: &GrainId, _: Vec<u8>) -> Result<bool, RootStoreError> {
        panic!("only bins are uploaded")
    }
    async fn get_meta(&self, _: &str, _: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        panic!("only bins are uploaded")
    }
    async fn get_bin_range(&self, _: &Digest, _: u64, _: u32) -> Result<Vec<u8>, RootStoreError> {
        panic!("only bins are uploaded")
    }
}

/// Test instrumentation can release a counted frame on another thread.
#[test]
fn compressed_frame_can_drop_on_another_thread() {
    let _scope = kept::Scope::new();
    let bytes = b"frame";
    let (frame, _) =
        pack_frame(&mut GrainCodec::new().unwrap(), GrainId::of(bytes), bytes).unwrap();
    assert_eq!(kept::count(), 1);
    std::thread::spawn(move || drop(frame)).join().unwrap();
    assert_eq!(kept::count(), 0);
}

/// Counts and packs one bin's compressed frames at a time, with no frames
/// remaining while a bin upload is awaited.
#[tokio::test]
async fn bin_by_bin_keeps_the_compressed_objects_of_one_bin() {
    let _scope = kept::Scope::new();
    let (ids, pieces) = Pieces::new(
        |n| {
            if n < 17 {
                fill(n + 1, PIECE)
            } else {
                vec![n.to_le_bytes()[0]; PIECE]
            }
        },
        24,
    );
    let checks = Mutex::new(Vec::new());
    let uploaded = upload_bin_by_bin(&pieces, &pieces, &ids, &[], |count| {
        checks.lock().unwrap().push(count);
        if count > 3 {
            return Err(PublishError::MetadataBudgetExceeded {
                attempted: count as u64,
            });
        }
        Ok(())
    })
    .await
    .unwrap();
    assert!(matches!(
        checks.into_inner().unwrap().as_slice(),
        [4..=usize::MAX, 3]
    ));
    // Eight random pieces fill a bin. The ninth is read after the upload.
    let mut expected: Vec<_> = (0..24).map(|n| Event::Read(n, 0)).collect();
    for uploading in [false, true] {
        for bin in [0..8, 8..16, 16..24] {
            let first = bin.start;
            expected.extend(bin.map(|n| Event::Read(n, usize::try_from(n - first).unwrap())));
            if uploading {
                expected.push(Event::Put(0));
            }
        }
    }
    assert_eq!(pieces.take_events(), expected);
    assert_eq!(kept::count(), 0);
    assert_eq!((uploaded.planned, uploaded.stored), (3, 3));
    assert_eq!(uploaded.novel_bytes, 24 * PIECE as u64);

    let context = UploadContext::default();
    let kept = upload_bins(&pieces, &pieces, &ids, &[], context, |_| Ok(()))
        .await
        .unwrap();
    assert_eq!(
        (kept.planned, kept.stored),
        (3, 0),
        "both make the same bins"
    );
    assert_eq!(kept.bins, uploaded.bins);
    assert_eq!(kept.entries, uploaded.entries);
}

/// A competing task gets a turn within 64 presence checks and between object reads.
#[tokio::test]
async fn packing_leaves_turns_to_other_tasks() {
    let (ids, pieces) = Pieces::new(|n| n.to_le_bytes().to_vec(), 257);
    let turns = Arc::clone(&pieces.turns);
    let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
    let competing = crate::SyncRuntime::spawn(&crate::TokioSyncRuntime, async move {
        while matches!(
            stopped.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ) {
            turns.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });
    let calls = AtomicU64::new(0);
    let exact_only = |bins| {
        if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            return Err(PublishError::MetadataBudgetExceeded {
                attempted: bins as u64,
            });
        }
        Ok(())
    };
    let uploaded = upload_bin_by_bin(&pieces, &pieces, &ids, &[], exact_only).await;
    drop(stop);
    competing.await.unwrap();
    assert_eq!(uploaded.unwrap().planned, 1);
    let presence = pieces.presence_turns.lock().unwrap();
    assert_eq!(presence.len(), ids.len());
    for (index, checks) in presence.windows(65).enumerate() {
        assert!(
            checks[0] < checks[64],
            "no turn in 64 presence checks starting at check {}",
            index + 1
        );
    }
    let seen = pieces.turns_seen.lock().unwrap();
    // Three read passes and the final PUT, sampled before the PUT itself yields.
    assert_eq!(seen.len(), 3 * ids.len() + 1);
    for (index, pair) in seen.windows(2).enumerate() {
        assert!(
            pair[0] < pair[1],
            "no turn after object {} in read pass {}",
            index % ids.len() + 1,
            index / ids.len() + 1
        );
    }
}

/// A batched presence check reports the first missing object in input order.
#[tokio::test]
async fn presence_scan_reports_the_first_missing_object() {
    let (ids, mut pieces) = Pieces::new(|n| n.to_le_bytes().to_vec(), 257);
    for id in [&ids[192], &ids[224]] {
        pieces.numbers.remove(id);
    }
    let result = upload_bin_by_bin(&pieces, &pieces, &ids, &[], |_| Ok(())).await;
    assert!(matches!(result, Err(PublishError::MissingObject { id }) if id == ids[192]));
    assert!(pieces.take_events().is_empty());
}

/// Ten pieces of one repeated byte: before they are compressed, two bins could
/// be needed, but one holds them.
#[tokio::test]
async fn only_the_exact_number_of_bins_refuses_a_publication() {
    let (ids, pieces) = Pieces::new(|n| vec![n.to_le_bytes()[0]; PIECE], 10);
    let asked = Mutex::new(Vec::new());
    let accept_up_to = |most: usize| {
        let asked = &asked;
        move |bins: usize| {
            asked.lock().unwrap().push(bins);
            if bins <= most {
                return Ok(());
            }
            Err(PublishError::MetadataBudgetExceeded {
                attempted: bins as u64,
            })
        }
    };

    let error = upload_bin_by_bin(&pieces, &pieces, &ids, &[], accept_up_to(0))
        .await
        .err();
    assert!(
        matches!(
            error,
            Some(PublishError::MetadataBudgetExceeded { attempted: 1 })
        ),
        "{error:?}"
    );
    assert_eq!(std::mem::take(&mut *asked.lock().unwrap()), [2, 1]);
    assert!(
        !pieces
            .take_events()
            .iter()
            .any(|event| matches!(event, Event::Put(_)))
    );

    // With one bin accepted, the bound is refused and the objects are
    // compressed once more for the exact number. With two, the bound is enough.
    for (most, expected, reads) in [(1, vec![2, 1], 30), (2, vec![2], 20)] {
        let uploaded = upload_bin_by_bin(&pieces, &pieces, &ids, &[], accept_up_to(most))
            .await
            .unwrap();
        assert_eq!(uploaded.planned, 1);
        assert_eq!(std::mem::take(&mut *asked.lock().unwrap()), expected);
        assert_eq!(pieces.take_events().len(), reads + 1);
    }

    // The readers accept the table as it is and no further bin. The planned
    // bin is in the table already.
    let packed = upload_bin_by_bin(&pieces, &pieces, &ids, &[], |_| Ok(()))
        .await
        .unwrap();
    let uploaded = upload_bin_by_bin(&pieces, &pieces, &ids, &packed.bins, accept_up_to(1))
        .await
        .unwrap();
    assert_eq!(uploaded.bins, packed.bins);
    assert_eq!(std::mem::take(&mut *asked.lock().unwrap()), [3, 1]);

    // The table of bins has one free place.
    let mut base = crate::publish::full_bin_table();
    base.truncate(BIN_TABLE_MAX_BINS as usize - 1);
    let uploaded = upload_bin_by_bin(&pieces, &pieces, &ids, &base, |_| Ok(()))
        .await
        .unwrap();
    assert_eq!(uploaded.bins.len(), BIN_TABLE_MAX_BINS as usize);
}
