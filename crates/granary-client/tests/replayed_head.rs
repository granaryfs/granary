// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What a read-only mount detects when a reachable server replays an
//! old, validly signed head (#132).
//!
//! One volume is published at seq 1. A copy of the bucket taken at that
//! point stands in for a server that keeps answering with seq 1. The
//! live bucket then gets seq 2. Every mount uses `--root-key` trust, so
//! each root it accepts carries a valid signature.
//!
//! The test pins the behaviour that `docs/operating-a-mount.md`
//! ("A reachable server can replay an old head") describes:
//!
//! * a discovery mount on a cache that has seen seq 2 refuses the
//!   replayed seq 1 at the mount-private floor;
//! * an explicit `--seq 1` against the live server is accepted on the
//!   same cache and leaves that floor at 2;
//! * a discovery mount on a fresh cache accepts the replayed seq 1, and
//!   accepts it again once its own floor is 1, because only a lower
//!   sequence is refused.
#![cfg(unix)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use granary_core::identity::WriterIdentity;
use granary_core::root::{Timestamp, VolumeName};
use granary_store::backend::GranaryStore;
use granary_store::crypto::SigningKey;
use object_store::memory::InMemory;

use granary_client::{
    CacheOrigin, FloorKind, MountError, MountOptions, MountSession, Policy, Store,
};

mod scratch;

const VOLUME: &str = "replayed-head";
const KEY_SEED: [u8; 32] = [0x32; 32];
const WRITER: [u8; 16] = *b"replayed-head-01";
const PUBLISHED_AT: i64 = 1_765_000_000;
const CACHE_QUOTA: u64 = 64 * 1024 * 1024;

struct ScratchDir(PathBuf);

impl ScratchDir {
    #[expect(
        clippy::disallowed_methods,
        reason = "std::process::id separates scratch directory names across test processes"
    )]
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        // Store custody checks physical ancestors. The sticky bit lets
        // /tmp pass even though it is writable by group and other.
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|e| panic!("canonicalize temp directory: {e}"));
        let prefix = format!("granary-replayed-head-{}", std::process::id());
        Self(
            scratch::create_private(&base, &prefix, &COUNTER)
                .unwrap_or_else(|(dir, e)| panic!("create {}: {e}", dir.display())),
        )
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn volume() -> VolumeName {
    VolumeName::new(VOLUME.to_owned()).unwrap_or_else(|e| panic!("{e}"))
}

fn signing_key() -> SigningKey {
    SigningKey::from_seed(&KEY_SEED).unwrap_or_else(|e| panic!("{e}"))
}

fn publish(remote: &Arc<InMemory>, store: &Store, source: &Path, secs: i64) -> u64 {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"))
        .block_on(granary_client::publish(
            &GranaryStore::new(Arc::clone(remote)),
            store,
            source,
            &volume(),
            &signing_key(),
            &WriterIdentity::from_bytes(WRITER),
            Timestamp { secs, nanos: 0 },
            Policy::default(),
        ))
        .unwrap_or_else(|e| panic!("publish: {e}"))
        .seq
}

/// Open a `--root-key` mount of [`VOLUME`] from `remote` on `cache_dir`,
/// at `seq` or by discovery, and return the sequence it serves.
fn mount(remote: &Arc<InMemory>, cache_dir: &Path, seq: Option<u64>) -> Result<u64, MountError> {
    let public = *signing_key().public_key();
    let origin = CacheOrigin {
        endpoint_url: "https://replayed-head.invalid/".to_owned(),
        pin_set_digest: [0x32; 32],
        root_key_id: Some(CacheOrigin::root_key_digest(&public)),
    };
    MountSession::open(
        GranaryStore::new(Arc::clone(remote)),
        volume(),
        Some(Box::new(public)),
        None,
        false,
        seq,
        cache_dir,
        CACHE_QUOTA,
        &origin,
        MountOptions::default(),
        &mut std::io::sink(),
    )
    .map(|session| session.startup_sequence())
}

/// [`mount`], which must succeed.
fn served(remote: &Arc<InMemory>, cache_dir: &Path, seq: Option<u64>) -> u64 {
    mount(remote, cache_dir, seq).unwrap_or_else(|e| panic!("mount: {e}"))
}

#[test]
fn floors_refuse_a_replayed_head_only_below_what_this_cache_has_seen() {
    let scratch = ScratchDir::new();
    let source = scratch.path("source");
    std::fs::create_dir_all(&source).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(source.join("release.txt"), b"one\n").unwrap_or_else(|e| panic!("{e}"));
    let store = Store::open(&scratch.path("store")).unwrap_or_else(|e| panic!("{e}"));

    let live = Arc::new(InMemory::new());
    assert_eq!(publish(&live, &store, &source, PUBLISHED_AT), 1);
    // A server frozen at seq 1: it answers discovery with 1 and serves
    // that root's valid signature and content for as long as it runs.
    let replay = Arc::new(live.fork());
    std::fs::write(source.join("release.txt"), b"two\n").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(publish(&live, &store, &source, PUBLISHED_AT + 60), 2);

    // Cache A has seen seq 2, so its mount-private floor is 2.
    let seen = scratch.path("cache-seen");
    assert_eq!(served(&live, &seen, None), 2);

    // Discovery from the replaying server is refused at that floor.
    match mount(&replay, &seen, None) {
        Err(MountError::StaleHead {
            candidate: 1,
            mount_floor: 2,
            shared_floor: 0,
            kind: FloorKind::MountPrivate,
            ..
        }) => {}
        other => panic!("expected StaleHead at the mount-private floor, got {other:?}"),
    }

    // An explicit --seq is a user command: no floor comparison...
    assert_eq!(served(&live, &seen, Some(1)), 1);
    // ...and it does not lower the floor, so discovery is still refused.
    assert!(
        matches!(
            mount(&replay, &seen, None),
            Err(MountError::StaleHead {
                candidate: 1,
                mount_floor: 2,
                ..
            })
        ),
        "a --seq 1 mount must leave the floor at 2"
    );

    // Cache B has never seen seq 2: the replay is accepted, and accepted
    // again once its own floor is 1, because only a lower seq is refused.
    let fresh = scratch.path("cache-fresh");
    assert_eq!(served(&replay, &fresh, None), 1);
    assert_eq!(served(&replay, &fresh, None), 1);
    // The live server still moves that cache forward.
    assert_eq!(served(&live, &fresh, None), 2);
}
