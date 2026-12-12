// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The manifest prefetch option at a real read-only mount open: every
//! request is recorded, and the walk's rounds and peak speculative
//! reservation are observed, with the option off, on, and off again.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};

use crate::overlay_test_support::{PublishedTree, ScratchDir, remote_handle};
use crate::resolve::structure::PEAKS;
use crate::{ClientMetrics, MountMetrics, MountOpenOptions, MountOptions, MountSession};

/// The read-only session consumes the option during open. Reopen the
/// same two-directory tree with fresh caches to catch cross-mount state.
#[test]
fn manifest_prefetch_is_local_to_one_mount_open() {
    let tree = PublishedTree::publish_nested("frontier-mount");
    let mut baseline = None;
    for prefetch in [false, true, false] {
        let cache = ScratchDir::new();
        let (remote, log) = Recorder::new(remote_handle(&tree.mem));
        let mut options = MountOpenOptions::from(MountOptions::default());
        if prefetch {
            options.manifest_prefetch = true;
        }
        let peak = PEAKS.sync_scope(RefCell::default(), || {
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
            .unwrap_or_else(|e| panic!("cold mount: {e}"));
            drop(session);
            PEAKS.with(RefCell::take)
        });
        let calls = lock(&log).clone();
        assert_eq!(
            calls
                .iter()
                .filter(|c| matches!(c, Call::GetBinRange { .. }))
                .count(),
            2
        );
        assert_eq!(baseline.get_or_insert_with(|| calls.clone()), &calls);
        assert_eq!(
            (peak.round, peak.reserved),
            if prefetch { (2, 65_536) } else { (3, 0) }
        );
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| panic!("{e}"))
}

// ------------------------------------------------------------- recording remote

/// One store call, as the reader or the writer made it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    ReadHint,
    MaxSeq,
    MaxSeqAbove(u64),
    GetRoot(u64, Vec<u8>),
    GetMeta(GrainId, usize),
    GetBinRange {
        digest: [u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    },
    PutRoot(u64, Vec<u8>),
    WriteHint(u64),
    PutMeta(GrainId, Vec<u8>),
    PutBin([u8; DIGEST_LEN], Vec<u8>),
}

/// A delegating `RootStore + BinStore` that records every call in
/// order. The log is behind an `Arc` because `MountSession::open` takes
/// the remote by value.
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
    async fn put_root(&self, volume: &str, seq: u64, bytes: Vec<u8>) -> Result<(), RootStoreError> {
        self.push(Call::PutRoot(seq, bytes.clone()));
        self.inner.put_root(volume, seq, bytes).await
    }

    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        let bytes = self.inner.get_root(volume, seq).await?;
        self.push(Call::GetRoot(
            seq,
            bytes.clone().unwrap_or_else(|| panic!("missing root")),
        ));
        Ok(bytes)
    }

    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        self.push(Call::ReadHint);
        self.inner.read_hint(volume, cached).await
    }

    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.push(Call::WriteHint(seq));
        self.inner.write_hint(volume, seq).await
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
        digest: &[u8; DIGEST_LEN],
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.push(Call::PutBin(*digest, bytes.clone()));
        self.inner.put_bin(digest, bytes).await
    }

    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.push(Call::PutMeta(*id, bytes.clone()));
        self.inner.put_meta(volume, id, bytes).await
    }

    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        let bytes = self.inner.get_meta(volume, id).await?;
        self.push(Call::GetMeta(*id, bytes.len()));
        Ok(bytes)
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
