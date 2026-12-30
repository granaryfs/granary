// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Signed read-only mount fixture with two manifest nodes and a reserved FIFO.

use std::{ffi::OsString, path::Path, sync::Arc};

pub use crate::publish::fixtures::{ReadRoutes, serve_read};
use crate::verified_grains::VerifiedGrains;
use granary_core::{hash::GrainId, overlay_discard::hex, root::VolumeName};
use granary_net::http_fixture::LoopbackTls;
use granary_store::{backend::GranaryStore, crypto::SigningKey};
use granary_vfs::GrainSlice;
use object_store::memory::InMemory;

/// Completed walk fields when the child manifest node arrived as a hint.
pub const PREFETCH_WALK: &str = "round=2 outcome=done needs=1 hints=1 admits=1";
/// Completed walk fields when both manifest nodes were requested explicitly.
pub const ORDINARY_WALK: &str = "round=3 outcome=done needs=2 hints=0 admits=0";
/// The head-discovery route for this fixture's volume.
pub const MAX_SEQ_PATH: &str = "/volume/vol/max-seq";

/// Assert that a text trace contains exactly the expected completed mount walk.
///
/// # Panics
/// Panics if any completed walk is missing, unexpected, or repeated.
#[track_caller]
pub fn assert_completed_walk(trace: &str, expected_walk: &str) {
    let walks: Vec<_> = trace
        .lines()
        .filter_map(|line| {
            let (_, fields) = line.split_once("granary_client::resolve: ")?;
            let fields = fields
                .strip_prefix(r#"event="client.structure.walk" "#)
                .unwrap_or(fields)
                .strip_prefix("structure walk ")?;
            let (walk, _) = fields.split_once(" pool_len=")?;
            let walk = walk.replace(r#"outcome="done""#, "outcome=done");
            walk.contains(" outcome=done ").then_some(walk)
        })
        .collect();
    assert_eq!(walks, [expected_walk], "{trace}");
}

/// Serve the fixture publication and return the peer, root key, and touching pair.
///
/// # Panics
/// Panics if the publication cannot be created or the loopback peer cannot start.
pub fn serve_mount_publication(
    runtime: &tokio::runtime::Runtime,
    observe_request: impl Fn(&str) + Clone + Send + 'static,
) -> (LoopbackTls, String, [GrainSlice; 2]) {
    let key = SigningKey::from_seed(&[7; 32])
        .unwrap_or_else(|error| panic!("create fixture signing key: {error}"));
    let (remote, pair) = mount_publication(runtime, &key);
    let server = LoopbackTls::start(runtime, move || {
        let remote = Arc::clone(&remote);
        let observe_request = observe_request.clone();
        move |request: hyper::Request<_>| {
            observe_request(request.uri().path());
            let remote = Arc::clone(&remote);
            async move { serve_read(remote.as_ref(), MOUNT_VOLUME, ReadRoutes::Mount, &request).await }
        }
    });
    let root_key = format!("ed25519:{}", hex(key.public_key()));
    (server, root_key, pair)
}

/// The published volume name.
pub const MOUNT_VOLUME: &str = "vol";

// The native and helper command-line builders describe `gran mount` and
// `mount.gran` operands, but they live here because the CLI cannot share a
// module between its unit tests and its integration tests. `granary-cli` is a
// binary-only crate, so its integration tests cannot import its unit-test
// code, and the source-closure gate in `scripts/check-fsguard-sites.sh` pins
// its target paths and refuses the `#[path]` module or `include!` that would
// splice one file into both. This fixture is already the one module both
// test targets import.

/// Build native mount operands for the fixture volume.
#[must_use]
pub fn native_mount_argv<'a>(
    mountpoint: &Path,
    endpoint: &str,
    pin: &str,
    root_key: &str,
    cache: &Path,
    extra: impl IntoIterator<Item = &'a str>,
    truncate_read: bool,
) -> Vec<OsString> {
    let mut argv = vec![
        MOUNT_VOLUME.into(),
        mountpoint.into(),
        "--endpoint".into(),
        endpoint.into(),
        "--pin".into(),
        pin.into(),
        "--root-key".into(),
        root_key.into(),
        "--cache-dir".into(),
        cache.into(),
    ];
    argv.extend(extra.into_iter().map(OsString::from));
    if truncate_read {
        argv.extend([
            OsString::from("--breakage"),
            OsString::from("truncate-read"),
        ]);
    }
    argv
}

/// Build foreground helper operands for the fixture volume.
#[must_use]
pub fn mount_gran_argv(
    mountpoint: &Path,
    endpoint: &str,
    pin: &str,
    root_key: &str,
    extra: &[&str],
) -> [OsString; 4] {
    let mut options = format!("endpoint={endpoint},pin={pin},root_key={root_key},foreground");
    for option in extra {
        options.push(',');
        options.push_str(option);
    }
    [
        OsString::from(MOUNT_VOLUME),
        mountpoint.into(),
        OsString::from("-o"),
        options.into(),
    ]
}

/// Plaintext of the touching file grains in publication order.
pub const PAIR_BYTES: [&[u8]; 2] = [b"first frame", b"second frame"];

/// Build the signed mount fixture and return its store and touching pair.
///
/// # Panics
/// Panics if the publication cannot be created.
pub fn mount_publication(
    runtime: &tokio::runtime::Runtime,
    key: &SigningKey,
) -> (Arc<GranaryStore<InMemory>>, [GrainSlice; 2]) {
    use granary_core::{
        identity::WriterIdentity,
        manifest::{DirEntry, EntryKind, FileGrains, GrainRef, Name, build_dir},
        root::Timestamp,
    };

    let remote = Arc::new(GranaryStore::new(InMemory::new()));
    let pair = PAIR_BYTES.map(|bytes| {
        let len = u32::try_from(bytes.len())
            .unwrap_or_else(|error| panic!("fixture grain length: {error}"));
        GrainSlice {
            id: GrainId::of(bytes),
            unpacked_len: len,
            skip: 0,
            take: len,
        }
    });
    // These consecutive file grains pack into touching ranges. The FIFO
    // refuses snapshot construction after the walk and before FUSE.
    let name = |bytes: &[u8]| {
        Name::new(bytes.to_vec()).unwrap_or_else(|error| panic!("fixture entry name: {error}"))
    };
    let sub = build_dir(&[
        DirEntry {
            name: name(b"file"),
            kind: EntryKind::File {
                exec: false,
                size: pair.iter().map(|slice| u64::from(slice.unpacked_len)).sum(),
                grains: FileGrains::Inline(
                    pair.map(|slice| GrainRef {
                        id: slice.id,
                        unpacked_len: slice.unpacked_len,
                    })
                    .to_vec(),
                ),
            },
        },
        DirEntry {
            name: name(b"pipe"),
            kind: EntryKind::Fifo,
        },
    ])
    .unwrap_or_else(|error| panic!("build fixture subdirectory: {error}"));
    let root = build_dir(&[DirEntry {
        name: name(b"sub"),
        kind: EntryKind::Dir { child: sub.root },
    }])
    .unwrap_or_else(|error| panic!("build fixture root directory: {error}"));
    let objects = root
        .nodes
        .into_iter()
        .chain(sub.nodes)
        .chain(
            pair.into_iter()
                .zip(PAIR_BYTES)
                .map(|(slice, bytes)| (slice.id, bytes.to_vec())),
        )
        .collect();
    let source = VerifiedGrains::new(&objects);
    let volume = VolumeName::from_bytes(MOUNT_VOLUME.as_bytes())
        .unwrap_or_else(|error| panic!("fixture volume name: {error}"));
    runtime.block_on(async {
        let prepared = crate::prepare_from_manifest(
            remote.as_ref(),
            &source,
            root.root,
            crate::HarvestStats::default(),
            &volume,
            key,
            &WriterIdentity::from_bytes(*b"prefetch-fixture"),
            Timestamp {
                secs: 1_760_000_000,
                nanos: 0,
            },
            crate::Policy::default(),
        )
        .await
        .unwrap_or_else(|error| panic!("prepare fixture publication: {error}"));
        crate::commit(remote.as_ref(), prepared)
            .await
            .unwrap_or_else(|error| panic!("commit fixture publication: {error}"));
    });
    (remote, pair)
}

#[cfg(test)]
mod tests;
