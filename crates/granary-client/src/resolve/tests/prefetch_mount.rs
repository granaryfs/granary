// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The manifest prefetch option at a real read-only mount open: every
//! read is recorded, and the walk's rounds and peak speculative
//! reservation are observed across default and opt-out opens.

use std::sync::{Arc, Mutex};

use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};

use crate::mount::tests::prime_preamble_cache;
use crate::overlay_test_support::{PublishedTree, ScratchDir, remote_handle};
use crate::resolve::observe_manifest_walk;
use crate::{ClientMetrics, MountMetrics, MountOpenOptions, MountOptions, MountSession};

/// The read-only session consumes the option during open. Reopen the
/// same two-directory tree with fresh caches to catch cross-mount state.
#[test]
fn manifest_prefetch_is_local_to_one_mount_open() {
    let tree = PublishedTree::publish_nested("frontier-mount");
    let mut baseline = None;
    let mut observations = Vec::new();
    for options in [
        MountOpenOptions::default(),
        MountOpenOptions {
            sharing: MountOptions::default(),
            manifest_prefetch: false,
            existing_cache_only: false,
            retryable_startup: false,
        },
        MountOptions::default().into(),
    ] {
        let cache = ScratchDir::new();
        let (calls, walk) = open_read_only(&tree, &cache, options, "cold");
        assert_eq!(
            calls
                .iter()
                .filter(|c| matches!(c, Call::GetBinRange { .. }))
                .count(),
            2
        );
        assert_eq!(baseline.get_or_insert_with(|| calls.clone()), &calls);
        observations.push(walk);
    }
    assert_eq!(observations, [(2, 65_536), (3, 0), (2, 65_536)]);
}

/// Retryable opens demand every node so a speculative failure cannot disappear.
#[test]
fn retryable_startup_walks_without_speculative_reads() {
    use super::volume;
    use crate::resolve::structure::four_subdir_mount_store;

    let cache = ScratchDir::new();
    let (remote, _) = Recorder::new(four_subdir_mount_store());
    let (session, walk) = observe_manifest_walk(|| {
        MountSession::open(
            remote,
            volume(),
            None,
            None,
            true,
            Some(1),
            &cache.0,
            256 * 1024 * 1024,
            &crate::overlay_test_support::origin(),
            MountOpenOptions {
                retryable_startup: true,
                ..MountOpenOptions::default()
            },
            &mut std::io::sink(),
        )
        .unwrap_or_else(|e| panic!("{e}"))
    });
    assert_eq!(session.structure_node_count(), 5);
    assert_eq!(
        (
            walk.walks,
            walk.frontier_walks,
            walk.last_rounds,
            walk.peak_reserved
        ),
        (1, 0, 6, 0)
    );
}

/// A fresh mount over a warm disk cache asks the store for the same
/// requests with the manifest prefetch on as with it off. Each arm opens
/// cold, then reopens over the same cache directory with the same option.
/// The test primes that cache explicitly between the two opens, because on
/// a nearly full disk the cold open's own inserts are refused.
/// The cold opens differ, so the prefetch is in play: the prefetching walk
/// reserves a speculative fetch for the child directory. On the warm
/// reopen both arms read only the head and the root record, and neither
/// walk reserves speculative bytes, because every structure node is
/// already in the cache.
#[test]
fn warm_remount_does_the_same_store_work_with_manifest_prefetch_on_and_off() {
    let tree = PublishedTree::publish_nested("frontier-remount");
    let mut cold = Vec::new();
    let mut warm = Vec::new();
    for manifest_prefetch in [true, false] {
        let options = || MountOpenOptions {
            sharing: MountOptions::default(),
            manifest_prefetch,
            existing_cache_only: false,
            retryable_startup: false,
        };
        let cache = ScratchDir::new();
        let (_, cold_walk) = open_read_only(&tree, &cache, options(), "cold");
        prime_preamble_cache(&tree, &cache);
        let (calls, (rounds, reserved)) = open_read_only(&tree, &cache, options(), "warm");
        cold.push(cold_walk);
        warm.push((calls, rounds, reserved));
    }
    assert_eq!(cold, [(2, 65_536), (3, 0)], "the prefetch was in play");
    let head_and_root = vec![
        Call::MaxSeq,
        Call::GetRoot(tree.volume.as_str().to_owned(), tree.seq),
    ];
    assert_eq!(
        warm,
        [(head_and_root.clone(), 3, 0), (head_and_root, 3, 0)],
        "warm remount store requests, walk rounds and speculative bytes, \
         prefetch on then off"
    );
}

/// Opens `tree` read-only over `cache` with `options`, and returns the
/// requests the open made and its manifest walk's round count and peak
/// speculative reservation. Asserts that the open walks the manifest once,
/// and that the walk enables frontier prefetch exactly when `options` asks
/// for it.
fn open_read_only(
    tree: &PublishedTree,
    cache: &ScratchDir,
    options: MountOpenOptions,
    pass: &str,
) -> (Vec<Call>, (u64, u64)) {
    let (remote, log) = Recorder::new(remote_handle(&tree.mem));
    let ((), walk) = observe_manifest_walk(|| {
        let session = MountSession::open(
            remote,
            tree.volume.clone(),
            Some(Box::new(*tree.key.public_key())),
            None,
            false,
            None,
            &cache.0,
            256 * 1024 * 1024,
            &crate::overlay_test_support::origin(),
            options,
            &mut std::io::sink(),
        )
        .unwrap_or_else(|e| panic!("{pass} mount: {e}"));
        assert_eq!(session.startup_sequence(), tree.seq);
        assert!(session.structure_node(&tree.manifest_root).is_some());
        assert_eq!(session.structure_node_count(), 2);
    });
    assert_eq!(
        (walk.walks, walk.frontier_walks),
        (
            1,
            u64::from(options.manifest_prefetch && !options.retryable_startup)
        )
    );
    let calls = lock(&log).clone();
    (calls, (walk.last_rounds, walk.peak_reserved))
}

#[tokio::test]
async fn recorder_traces_failed_root_and_metadata_reads() {
    let (remote, log) = Recorder::new(remote_handle(&Arc::default()));
    let id = GrainId::of(b"missing metadata");
    assert!(matches!(
        remote.get_root("", 7).await,
        Err(RootStoreError::InvalidVolume { .. })
    ));
    assert_eq!(
        remote.get_meta("frontier-mount", &id).await,
        Err(RootStoreError::NotFound)
    );
    assert_eq!(
        *lock(&log),
        [
            Call::GetRoot(String::new(), 7),
            Call::GetMeta("frontier-mount".to_owned(), id),
        ]
    );
}

#[tokio::test]
async fn recorder_traces_a_missing_root() {
    let (remote, log) = Recorder::new(remote_handle(&Arc::default()));
    assert_eq!(remote.get_root("frontier-mount", 7).await, Ok(None));
    assert_eq!(*lock(&log), [Call::GetRoot("frontier-mount".to_owned(), 7)]);
}

#[tokio::test(start_paused = true)]
async fn recorder_traces_reads_in_request_order() {
    use std::future::Future as _;
    use std::pin::pin;
    use std::task::{Context, Waker};
    use std::time::Duration;

    use granary_store::backend::GranaryStore;
    use object_store::memory::InMemory;
    use object_store::throttle::{ThrottleConfig, ThrottledStore};

    let (remote, log) = Recorder::new(GranaryStore::new(ThrottledStore::new(
        InMemory::new(),
        ThrottleConfig {
            wait_get_per_call: Duration::from_secs(1),
            ..ThrottleConfig::default()
        },
    )));
    let volume = "frontier-mount";
    let id = GrainId::of(b"missing metadata");
    let mut root = pin!(remote.get_root(volume, 7));
    let mut meta = pin!(remote.get_meta(volume, &id));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(root.as_mut().poll(&mut cx).is_pending());
    assert!(meta.as_mut().poll(&mut cx).is_pending());
    let expected = [
        Call::GetRoot(volume.to_owned(), 7),
        Call::GetMeta(volume.to_owned(), id),
    ];
    assert_eq!(*lock(&log), expected, "both reads are still pending");

    // Complete the second request first while the root future stays unpolled.
    assert_eq!(meta.await, Err(RootStoreError::NotFound));
    assert_eq!(root.await, Ok(None));
    assert_eq!(*lock(&log), expected);
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| panic!("{e}"))
}

// ------------------------------------------------------------- recording remote

/// One store call, as the reader made it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    ReadHint,
    MaxSeq,
    MaxSeqAbove(u64),
    GetRoot(String, u64),
    GetMeta(String, GrainId),
    GetBinRange {
        digest: [u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    },
}

/// A delegating `RootStore + BinStore` that records each read before
/// forwarding it. A write stops the test. The log is behind an `Arc` because
/// `MountSession::open` takes the remote by value.
struct Recorder<R> {
    inner: R,
    log: Arc<Mutex<Vec<Call>>>,
}

impl<R> Recorder<R> {
    fn new(inner: R) -> (Self, Arc<Mutex<Vec<Call>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                log: Arc::clone(&log),
            },
            log,
        )
    }

    fn push(&self, call: Call) {
        lock(&self.log).push(call);
    }
}

impl<R: RootStore> RootStore for Recorder<R> {
    async fn put_root(
        &self,
        _volume: &str,
        _seq: u64,
        _bytes: Vec<u8>,
    ) -> Result<(), RootStoreError> {
        unimplemented!("the mount never writes")
    }

    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.push(Call::GetRoot(volume.to_owned(), seq));
        self.inner.get_root(volume, seq).await
    }

    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        self.push(Call::ReadHint);
        self.inner.read_hint(volume, cached).await
    }

    async fn write_hint(&self, _volume: &str, _seq: u64) -> Result<(), RootStoreError> {
        unimplemented!("the mount never writes")
    }

    async fn max_seq(&self, volume: &str) -> Result<Option<u64>, RootStoreError> {
        self.push(Call::MaxSeq);
        self.inner.max_seq(volume).await
    }

    async fn max_seq_above(&self, volume: &str, floor: u64) -> Result<Option<u64>, RootStoreError> {
        self.push(Call::MaxSeqAbove(floor));
        self.inner.max_seq_above(volume, floor).await
    }
}

impl<R: BinStore> BinStore for Recorder<R> {
    async fn put_bin(
        &self,
        _digest: &[u8; DIGEST_LEN],
        _bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        unimplemented!("the mount never writes")
    }

    async fn put_meta(
        &self,
        _volume: &str,
        _id: &GrainId,
        _bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        unimplemented!("the mount never writes")
    }

    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        self.push(Call::GetMeta(volume.to_owned(), *id));
        self.inner.get_meta(volume, id).await
    }

    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.push(Call::GetBinRange {
            digest: *digest,
            offset,
            len,
        });
        let bytes = self.inner.get_bin_range(digest, offset, len).await?;
        assert_eq!(bytes.len(), len as usize);
        Ok(bytes)
    }
}

impl<R> MountMetrics for Recorder<R> {
    fn client_metrics(&self) -> Option<&ClientMetrics> {
        None
    }
}
