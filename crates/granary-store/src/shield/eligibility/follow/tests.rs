// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{DECODER_BYTES, FollowWalk, FrameRow, READ_DIAGNOSTIC_BYTES};
use crate::crypto::check_head;
use crate::shield::eligibility::tests::{Layout, VOLUME, release};
use crate::shield::eligibility::{Source, VerificationArtifact, VerificationError};
use crate::shield::policy::CheckControl;
use crate::shield::tests::{Origin, poll_once};
use crate::shield::{Budget, Key};
use granary_core::binmap::{
    BINMAP_FIXED_HEADER_LEN, BINMAP_INDEX_FIXED_HEADER_LEN, SHARD_ENTRY_LEN, ShardEntry,
    decode_bin_table, decode_binmap_index, decode_shard,
};
use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GRAIN_ID_BINARY_LEN, GrainId};
use granary_core::manifest::GrainRef;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Waker;
use std::time::Duration;

/// Compares each decoded metadata vector with its charge while both are live.
async fn assert_metadata_capacity(source: &mut Source<'_, Origin>, id: GrainId, budget: &Budget) {
    let (index, index_charge) = source
        .meta(
            VOLUME,
            id,
            BINMAP_INDEX_FIXED_HEADER_LEN + GRAIN_ID_BINARY_LEN,
            GRAIN_ID_BINARY_LEN,
            size_of::<GrainId>(),
            decode_binmap_index,
        )
        .await
        .unwrap();
    assert_eq!(
        index_charge.as_ref().unwrap().bytes,
        (index.shards.capacity() * size_of::<GrainId>()) as u64
    );
    let (table, table_charge) = source
        .meta(
            VOLUME,
            index.bin_table,
            BINMAP_FIXED_HEADER_LEN,
            DIGEST_LEN,
            DIGEST_LEN + super::map_row_bytes(DIGEST_LEN),
            decode_bin_table,
        )
        .await
        .unwrap();
    assert!(table_charge.as_ref().unwrap().bytes >= (table.capacity() * DIGEST_LEN) as u64);
    let (shard, shard_charge) = source
        .meta(
            VOLUME,
            index.shards[0],
            BINMAP_FIXED_HEADER_LEN,
            SHARD_ENTRY_LEN,
            size_of::<ShardEntry>(),
            decode_shard,
        )
        .await
        .unwrap();
    assert_eq!(
        shard_charge.as_ref().unwrap().bytes,
        (shard.capacity() * size_of::<ShardEntry>()) as u64
    );
    drop((
        index,
        index_charge,
        table,
        table_charge,
        shard,
        shard_charge,
    ));
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn charges_owned_capacities_and_conversion_overlap() {
    let fixture = release(1, Layout::Normal);
    let doc = check_head(
        fixture.origin.root.as_ref().unwrap(),
        VOLUME,
        1,
        &fixture.keys,
    )
    .unwrap();
    let budget = Arc::new(Budget::new(512 * 1024 * 1024, 0));
    let stopped = AtomicBool::new(false);
    let control = CheckControl::new(&stopped, Duration::from_mins(1)).unwrap();
    let mut source = Source::new(&fixture.origin, 100);
    source.follow = Some(FollowWalk::new(&control, &budget).unwrap());

    let id = doc.binmap_index;
    assert_metadata_capacity(&mut source, id, &budget).await;
    source.read_map(VOLUME, id).await.unwrap();
    let decode_reserve = source
        .follow
        .as_ref()
        .unwrap()
        .reserve_cursor_decode()
        .unwrap();
    let node = source
        .follow_node(doc.manifest_root, fixture.node)
        .await
        .unwrap();
    assert!(decode_reserve.bytes >= node.capacity() as u64);
    {
        let second_node = source
            .follow_node(doc.manifest_root, fixture.node)
            .await
            .unwrap();
        assert_eq!(second_node, node);
    }
    let follow = source.follow.as_ref().unwrap();
    assert_eq!(follow.decoders_created, 1);
    let (decoder, decoder_charge) = follow.decoder.as_ref().unwrap();
    assert_eq!(decoder_charge.bytes, DECODER_BYTES);
    assert!(decoder.sizeof() as u64 <= decoder_charge.bytes);
    assert!(follow.extents.bytes >= (source.extents.len() * size_of::<(GrainId, Key)>()) as u64);
    assert!(
        follow.lengths.bytes >= (source.lengths.len() * size_of::<(GrainId, Option<u32>)>()) as u64
    );
    let extents = source.extents.len();
    let unpacked_len = u32::try_from(node.len()).unwrap();
    drop((node, decode_reserve));
    source.follow.as_mut().unwrap().finish_cursor();

    let map_bytes = budget.charged.load(Ordering::SeqCst);
    budget.peak.store(map_bytes, Ordering::SeqCst);
    let (frames, charge) = source.into_sorted_frames().unwrap();
    assert_eq!(frames.capacity(), extents);
    assert_eq!(
        frames.as_slice(),
        &[(
            fixture.node,
            Some(GrainRef {
                id: doc.manifest_root,
                unpacked_len,
            })
        )]
    );
    let capacity = (frames.capacity() * size_of::<FrameRow>()) as u64;
    assert_eq!(charge.bytes, capacity);
    assert_eq!(budget.peak.load(Ordering::SeqCst), map_bytes + capacity);
    assert_eq!(budget.charged.load(Ordering::SeqCst), capacity);
    drop((frames, charge));
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn exhaustion_and_cancelled_read_release_their_reservations() {
    let origin = Origin::new(false);
    let digest = origin.plant(b"memory", 16);
    let id = GrainId::from_parts(granary_core::hash::HashAlgorithm::Blake3, digest);
    let stopped = AtomicBool::new(false);
    let control = CheckControl::new(&stopped, Duration::from_mins(1)).unwrap();
    let budget = Arc::new(Budget::new(48 + READ_DIAGNOSTIC_BYTES as u64, 0));
    let follow = FollowWalk::new(&control, &budget).unwrap();

    let (bytes, held) = follow
        .read(16, VerificationArtifact::ManifestBin(id), async {
            Ok(Vec::with_capacity(16))
        })
        .await
        .unwrap();
    assert_eq!(held.bytes, bytes.capacity() as u64);
    assert!(matches!(
        follow
            .read(
                16,
                VerificationArtifact::ManifestBin(id),
                origin.get_bin_range(&digest, 0, 16),
            )
            .await,
        Err(VerificationError::UnauthenticatedRead)
    ));
    assert_eq!(origin.reads.load(Ordering::SeqCst), 0);
    assert_eq!(
        budget.charged.load(Ordering::SeqCst),
        bytes.capacity() as u64
    );
    drop((bytes, held));

    let mut parked = Box::pin(follow.read(
        16,
        VerificationArtifact::ManifestBin(id),
        origin.get_bin_range(&digest, 0, 16),
    ));
    assert!(poll_once(parked.as_mut(), Waker::noop()).is_pending());
    assert_eq!(
        budget.charged.load(Ordering::SeqCst),
        48 + READ_DIAGNOSTIC_BYTES as u64
    );
    drop(parked);
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
    assert_eq!(
        budget.peak.load(Ordering::SeqCst),
        48 + READ_DIAGNOSTIC_BYTES as u64
    );
}

#[tokio::test]
async fn conversion_refuses_when_only_the_input_maps_fit() {
    let fixture = release(1, Layout::Normal);
    let id = GrainId::of(b"node");
    let map_bytes = super::map_row_bytes(size_of::<GrainId>() + size_of::<Key>())
        + super::map_row_bytes(size_of::<GrainId>() + size_of::<Option<u32>>());
    let budget = Arc::new(Budget::new(map_bytes as u64, 0));
    let stopped = AtomicBool::new(false);
    let control = CheckControl::new(&stopped, Duration::from_mins(1)).unwrap();
    let mut source = Source::new(&fixture.origin, 100);
    source.follow = Some(FollowWalk::new(&control, &budget).unwrap());
    source.follow.as_mut().unwrap().reserve_extents(1).unwrap();
    source.extents.insert(id, fixture.node);
    source
        .record(GrainRef {
            id,
            unpacked_len: 4,
        })
        .unwrap();
    assert_eq!(budget.charged.load(Ordering::SeqCst), map_bytes as u64);
    assert!(matches!(
        source.into_sorted_frames(),
        Err(VerificationError::MemoryExhausted)
    ));
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
}

/// A content deadline expires a parked manifest read after the binmap has loaded.
#[tokio::test(start_paused = true)]
async fn content_deadline_expires_during_manifest_read() {
    let fixture = release(1, Layout::Normal);
    let doc = check_head(
        fixture.origin.root.as_ref().unwrap(),
        VOLUME,
        1,
        &fixture.keys,
    )
    .unwrap();
    fixture.origin.gate.close();
    let timeout = Duration::from_secs(1);
    let stopped = AtomicBool::new(false);
    #[expect(
        clippy::disallowed_methods,
        reason = "measure the read deadline using this test's paused Tokio clock"
    )]
    let started = tokio::time::Instant::now();
    let control = CheckControl::new(&stopped, timeout).unwrap();
    let budget = Arc::new(Budget::new(512 * 1024 * 1024, 0));
    let mut source = Source::new(&fixture.origin, 100);
    source.follow = Some(FollowWalk::new(&control, &budget).unwrap());

    let mut walk = Box::pin(source.walk(VOLUME, doc.binmap_index, doc.manifest_root));
    assert!(poll_once(walk.as_mut(), Waker::noop()).is_pending());
    assert_eq!(fixture.origin.reads.load(Ordering::SeqCst), 1);
    let result = tokio::time::timeout(timeout + Duration::from_secs(1), walk).await;
    assert!(
        matches!(result, Ok(Err(VerificationError::UnauthenticatedRead))),
        "expected the manifest read to expire, got {result:?}"
    );
    let elapsed = started.elapsed();
    // Tokio rounds timer deadlines up to the next millisecond tick.
    assert!(
        (timeout..=timeout + Duration::from_millis(1)).contains(&elapsed),
        "manifest read expired after {elapsed:?}, expected {timeout:?} within one timer tick"
    );
}

#[tokio::test]
async fn stopped_content_does_not_start_another_object() {
    let origin = Origin::new(true);
    let digest = origin.plant(b"stop", 16);
    let id = GrainId::from_parts(granary_core::hash::HashAlgorithm::Blake3, digest);
    let budget = Arc::new(Budget::new(48 + READ_DIAGNOSTIC_BYTES as u64, 0));
    let stopped = AtomicBool::new(false);
    let control = CheckControl::new(&stopped, Duration::from_mins(1)).unwrap();
    let follow = FollowWalk::new(&control, &budget).unwrap();
    follow
        .read(
            16,
            VerificationArtifact::ManifestBin(id),
            origin.get_bin_range(&digest, 0, 16),
        )
        .await
        .unwrap();
    stopped.store(true, Ordering::Release);
    assert!(matches!(
        follow
            .read(
                16,
                VerificationArtifact::ManifestBin(id),
                origin.get_bin_range(&digest, 0, 16),
            )
            .await,
        Err(VerificationError::Interrupted)
    ));
    assert_eq!(origin.reads.load(Ordering::SeqCst), 1);
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn followed_read_reserves_and_bounds_its_diagnostic() {
    use granary_core::rootstore::RootStoreError;

    const LIMIT: usize = 1024;
    const CAP: u64 = 16;
    let stopped = AtomicBool::new(false);
    let control = CheckControl::new(&stopped, Duration::from_mins(1)).unwrap();
    let artifact = || VerificationArtifact::ManifestBin(GrainId::of(b"diagnostic"));
    let text = format!("a{}", "🦀".repeat(LIMIT));
    // Deliberately leave spare capacity even after the length is cut.
    let mut message = String::with_capacity(2 * text.len());
    message.push_str(&text);
    let budget = Arc::new(Budget::new(3 * CAP + LIMIT as u64, 0));
    let follow = FollowWalk::new(&control, &budget).unwrap();
    let error = follow
        .read(CAP, artifact(), async {
            Err(RootStoreError::Backend(message))
        })
        .await
        .err()
        .unwrap();
    let VerificationError::ArtifactRead {
        source: RootStoreError::Backend(retained),
        ..
    } = error
    else {
        panic!("expected a typed backend diagnostic");
    };
    assert!(
        retained == text[..text.floor_char_boundary(LIMIT)],
        "retained {} diagnostic bytes",
        retained.len()
    );
    assert!(retained.capacity() <= LIMIT);
    assert_eq!(budget.peak.load(Ordering::SeqCst), 3 * CAP + LIMIT as u64);
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);

    let budget = Arc::new(Budget::new(3 * CAP + LIMIT as u64 - 1, 0));
    let follow = FollowWalk::new(&control, &budget).unwrap();
    let result = follow
        .read(CAP, artifact(), async {
            panic!("read started without room for its error")
        })
        .await;
    assert!(matches!(
        result,
        Err(VerificationError::UnauthenticatedRead)
    ));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConversionPhase {
    Join,
    Heapify,
    Sort,
    Compact,
}

type ConversionHook = Box<dyn FnMut(ConversionPhase, usize)>;
thread_local! {
    static CONVERSION_HOOK: std::cell::RefCell<Option<ConversionHook>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Lets a test issue cancellation on an interior row of a conversion phase.
pub(super) fn run_test_hook(phase: ConversionPhase, row: usize) {
    CONVERSION_HOOK.with_borrow_mut(|hook| {
        if let Some(callback) = hook {
            callback(phase, row);
        }
    });
}

#[tokio::test]
async fn conversion_stops_at_an_interior_row_of_each_phase() {
    const ROWS: usize = 1024;
    let fixture = release(1, Layout::Normal);
    let mut missed = Vec::new();
    for phase in [
        ConversionPhase::Join,
        ConversionPhase::Heapify,
        ConversionPhase::Sort,
        ConversionPhase::Compact,
    ] {
        let stopped = Arc::new(AtomicBool::new(false));
        let control = CheckControl::new(&stopped, Duration::from_mins(1)).unwrap();
        let budget = Arc::new(Budget::new(8 * 1024 * 1024, 0));
        let mut source = Source::new(&fixture.origin, ROWS as u64);
        source.follow = Some(FollowWalk::new(&control, &budget).unwrap());
        source
            .follow
            .as_mut()
            .unwrap()
            .reserve_extents(ROWS)
            .unwrap();
        for offset in 0..ROWS {
            let id = GrainId::of(&offset.to_be_bytes());
            // A single collision group exercises the inner scan of compaction.
            source.extents.insert(id, fixture.node);
        }
        let signal = Arc::clone(&stopped);
        let last_row = std::rc::Rc::new(std::cell::Cell::new(None));
        let trace = last_row.clone();
        CONVERSION_HOOK.with_borrow_mut(|hook| {
            *hook = Some(Box::new(move |stage, row| {
                trace.set(Some((stage, row)));
                if stage == phase && row == 256 {
                    signal.store(true, Ordering::Release);
                }
            }));
        });
        let result = source.into_sorted_frames();
        CONVERSION_HOOK.with_borrow_mut(|hook| *hook = None);
        if !matches!(result, Err(VerificationError::Interrupted))
            || last_row.get() != Some((phase, 256))
        {
            missed.push(phase);
        }
        drop(result);
        assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
    }
    assert!(missed.is_empty(), "missed conversion stops in {missed:?}");
}

#[test]
fn conversion_matches_fixed_proofs_across_batches() {
    const ROWS: usize = 1025;
    let fixture = release(1, Layout::Normal);
    let budget = Arc::new(Budget::new(8 * 1024 * 1024, 0));
    let stopped = AtomicBool::new(false);
    let control = CheckControl::new(&stopped, Duration::from_mins(1)).unwrap();
    let mut followed = Source::new(&fixture.origin, ROWS as u64);
    let mut fixed = Source::new(&fixture.origin, ROWS as u64);
    followed.follow = Some(FollowWalk::new(&control, &budget).unwrap());
    followed
        .follow
        .as_mut()
        .unwrap()
        .reserve_extents(ROWS)
        .unwrap();
    for row in 0..ROWS {
        let id = GrainId::of(&row.to_be_bytes());
        let mut place = fixture.node;
        place.offset = ((row * 97) % 877) as u64;
        followed.extents.insert(id, place);
        fixed.extents.insert(id, place);
        if row % 3 != 0 {
            let grain = GrainRef {
                id,
                unpacked_len: 7,
            };
            followed.record(grain).unwrap();
            fixed.record(grain).unwrap();
        }
    }
    let expected = fixed.into_frames();
    let (frames, _) = followed.into_sorted_frames().unwrap();
    assert!(
        frames
            .iter()
            .copied()
            .eq(expected.into_iter().map(|(key, grain)| (key, Some(grain))))
    );
    assert_eq!(frames.capacity(), ROWS);
}

#[test]
fn insufficient_fixed_cursor_reserve_is_a_check_limit() {
    use crate::shield::ReleaseCheckError;

    let stopped = AtomicBool::new(false);
    let control = CheckControl::new(&stopped, Duration::from_mins(1)).unwrap();
    let budget = Arc::new(Budget::new(0, 0));
    let follow = FollowWalk::new(&control, &budget).unwrap();
    let error = follow.reserve_cursor_decode().err().unwrap();
    assert!(matches!(
        ReleaseCheckError::from(error),
        ReleaseCheckError::Limit
    ));
}
