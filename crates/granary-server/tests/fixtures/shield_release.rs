// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::future::poll_fn;
use std::path::Path;
use std::sync::Arc;

use granary_client::{Policy, Store, publish};
use granary_core::binfmt::{decode_bin, frame_bytes};
use granary_core::hash::GrainId;
use granary_core::identity::WriterIdentity;
use granary_core::overlay_discard::hex;
use granary_core::root::{VolumeName, decode_root};
use granary_core::rootstore::RootStore as _;
use granary_core::sheaf::Timestamp;
use granary_store::backend::GranaryStore;
use granary_store::crypto::SigningKey;
use hyper::body::Bytes;
use object_store::memory::InMemory;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, ObjectStoreExt};

pub(crate) const VOLUME: &str = "shield-test";
pub(crate) const CONTENT: &[u8] = b"the retained frame\n";

pub(crate) fn signer() -> SigningKey {
    SigningKey::from_seed(&[3; 32]).unwrap_or_else(|error| panic!("{error}"))
}

pub(crate) fn publisher_key() -> String {
    format!("ed25519:{}", hex(signer().public_key()))
}

/// Publish through the real client and return the signed root and manifest IDs.
pub(crate) async fn seed(
    origin: Arc<InMemory>,
    dir: &Path,
) -> Result<(GrainId, GrainId), Box<dyn std::error::Error>> {
    let dir = dir.canonicalize()?;
    let source = dir.join("source");
    std::fs::create_dir(&source)?;
    std::fs::write(source.join("file"), CONTENT)?;
    let remote = GranaryStore::new(origin);
    let summary = publish(
        &remote,
        &Store::open(&dir.join("store"))?,
        &source,
        &VolumeName::from_bytes(VOLUME.as_bytes())?,
        &signer(),
        &WriterIdentity::from_bytes([1; 16]),
        Timestamp { secs: 1, nanos: 0 },
        Policy::default(),
    )
    .await?;
    assert_eq!(summary.seq, 1);
    let root = remote
        .get_root(VOLUME, summary.seq)
        .await?
        .unwrap_or_else(|| panic!("published root missing"));
    Ok((GrainId::of(&root), decode_root(&root)?.manifest_root))
}

pub(crate) struct Frame {
    pub(crate) bin: GrainId,
    pub(crate) offset: u64,
    pub(crate) len: u32,
    pub(crate) bytes: Vec<u8>,
    pub(crate) location: ObjectPath,
}

/// The one bin that `origin` holds, with its location. The bytes are shared
/// with the store.
pub(super) async fn only_bin(
    origin: &InMemory,
) -> Result<(ObjectPath, Bytes), Box<dyn std::error::Error>> {
    let mut bins = origin.list(Some(&ObjectPath::from("bins")));
    let bin = poll_fn(|cx| bins.as_mut().poll_next(cx))
        .await
        .ok_or("published bin missing")??;
    assert!(poll_fn(|cx| bins.as_mut().poll_next(cx)).await.is_none());
    let bytes = origin.get(&bin.location).await?.bytes().await?;
    Ok((bin.location, bytes))
}

pub(crate) async fn frame(
    origin: &InMemory,
    id: GrainId,
) -> Result<Frame, Box<dyn std::error::Error>> {
    let (location, bytes) = only_bin(origin).await?;
    let index = decode_bin(&bytes)?;
    let extent = index
        .iter()
        .find(|entry| entry.id == id)
        .ok_or("published frame missing")?;
    Ok(Frame {
        bin: GrainId::of(&bytes),
        offset: extent.offset,
        len: extent.comp_len,
        bytes: frame_bytes(&bytes, extent)?.to_vec(),
        location,
    })
}
