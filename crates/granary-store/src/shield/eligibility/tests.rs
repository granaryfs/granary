// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{Key, ShieldedStore, VerificationError, check_frame};
use crate::codec::{CodecError, GrainCodec};
use crate::crypto::{HeadError, SigningKey, TrustedKeys, draft, signed_root};
use crate::shield::{
    AdoptError, ShieldMode, lock,
    tests::{Origin, ReadFault, block_on, cfg, clone_budget, expect_pin, poll_once},
};
use crate::verify::tests::honest_bin;
use granary_core::binfmt::{FRAME_HEADER_LEN, decode_bin, encode_frame_header};
use granary_core::binmap::{ShardEntry, encode_bin_table, encode_binmap_index, encode_shard};
use granary_core::binstore::BinStore;
use granary_core::encoding::DecodeError;
use granary_core::hash::GrainId;
use granary_core::manifest::{
    DirEntry, EntryKind, FileGrains, GrainRef, MANIFEST_NODE_MAX_BYTES, Name, ValidateError,
    encode_dir_leaf, encode_grain_list_leaf,
};
use granary_core::rootstore::RootStoreError;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Waker;

thread_local! {
    pub(super) static FAIL_NEXT_CODEC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

const SHARED: &[u8] = b"shared";
const OLD: &[u8] = b"before";
const NEW: &[u8] = b"after!";
pub(super) const VOLUME: &str = "test";

fn reference(grain: &[u8]) -> GrainRef {
    GrainRef {
        id: GrainId::of(grain),
        unpacked_len: u32::try_from(grain.len()).unwrap_or_else(|e| panic!("{e}")),
    }
}

fn node(content: &[u8], conflict: bool) -> Vec<u8> {
    let mut refs = vec![reference(SHARED), reference(content)];
    if conflict {
        let mut other = reference(content);
        other.unpacked_len += 1;
        refs.extend([other, reference(content)]);
    }
    encode_dir_leaf(&[DirEntry {
        name: Name::new(b"file".to_vec()).unwrap_or_else(|e| panic!("{e}")),
        kind: EntryKind::File {
            exec: false,
            size: refs.iter().map(|g| u64::from(g.unpacked_len)).sum(),
            grains: FileGrains::Inline(refs),
        },
    }])
    .unwrap_or_else(|e| panic!("{e}"))
}

pub(super) struct Release {
    pub(super) origin: Origin,
    pub(super) keys: TrustedKeys,
    seq: u64,
    root: GrainId,
    shared: Key,
    old: Key,
    new: Key,
    pub(super) node: Key,
}

impl Release {
    fn build(self, ceiling: u64, work: u64) -> Result<ShieldedStore<Origin>, VerificationError> {
        self.build_with_refill(ceiling, work, 0)
    }

    fn build_with_refill(
        self,
        ceiling: u64,
        work: u64,
        refill: u8,
    ) -> Result<ShieldedStore<Origin>, VerificationError> {
        self.build_with_cap(ceiling, work, refill, 0)
    }

    fn build_with_cap(
        self,
        ceiling: u64,
        work: u64,
        refill: u8,
        cap: u64,
    ) -> Result<ShieldedStore<Origin>, VerificationError> {
        block_on(
            ShieldedStore::builder(self.origin, cfg(ShieldMode::Retain))
                .memory_ceiling(ceiling)
                .delivery_pin_cap(cap)
                .build_verified(VOLUME, self.seq, &self.keys, work, refill),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Layout {
    Normal,
    Conflict,
    Duplicate,
    Misrouted,
    BadOrdinal,
    OverstatedTable,
    ShortNode,
    Missing(GrainId),
}

// Both releases use the same bin. Only the signed manifest selects
// which of the two file versions the shield may share.
pub(super) fn release(seq: u64, layout: Layout) -> Release {
    release_with_parent(seq, layout, (seq > 1).then(|| GrainId::of(b"parent")))
}

fn release_with_parent(seq: u64, layout: Layout, parent: Option<GrainId>) -> Release {
    let first = node(OLD, layout == Layout::Conflict);
    let second = node(NEW, false);
    release_with_nodes(seq, layout, parent, &first, &second)
}

fn release_with_nodes(
    seq: u64,
    layout: Layout,
    parent: Option<GrainId>,
    first: &[u8],
    second: &[u8],
) -> Release {
    let mut origin = Origin::new(true);
    let manifest_root = GrainId::of(if seq == 1 { first } else { second });
    let bin = honest_bin(&[SHARED, OLD, NEW, first, second].map(<[u8]>::to_vec));
    let digest = *GrainId::of(&bin).digest();
    let index = decode_bin(&bin).unwrap_or_else(|e| panic!("{e}"));
    lock(&origin.bins).insert(digest, bin);
    let key = |id| {
        let e = index
            .iter()
            .find(|e| e.id == id)
            .unwrap_or_else(|| panic!("missing entry for {id}"));
        Key {
            digest,
            offset: e.offset,
            len: e.comp_len,
        }
    };
    let old = key(GrainId::of(OLD));
    let mut entries: Vec<_> = index
        .iter()
        .filter(|e| layout != Layout::Missing(e.id))
        .map(|e| ShardEntry {
            id: e.id,
            bin_ordinal: 0,
            offset: e.offset,
            comp_len: e.comp_len,
        })
        .collect();
    for entry in &mut entries {
        if entry.id == GrainId::of(NEW) && layout == Layout::Duplicate {
            entry.offset = old.offset;
            entry.comp_len = old.len;
        }
        if entry.id == manifest_root && layout == Layout::ShortNode {
            entry.comp_len += 1;
        }
        if layout == Layout::BadOrdinal {
            entry.bin_ordinal = 1;
        }
    }
    entries.sort_by_key(|e| e.id);
    let mut meta = |bytes: Vec<u8>| {
        let id = GrainId::of(&bytes);
        origin.meta.insert(id, bytes);
        id
    };
    let mut table = encode_bin_table(&[digest]).unwrap_or_else(|e| panic!("{e}"));
    if layout == Layout::OverstatedTable {
        table.truncate(granary_core::binmap::BINMAP_FIXED_HEADER_LEN);
    }
    let table = meta(table);
    let shard = meta(encode_shard(&entries).unwrap_or_else(|e| panic!("{e}")));
    let index = if layout == Layout::Misrouted {
        encode_binmap_index(1, table, &[shard, shard])
    } else {
        encode_binmap_index(0, table, &[shard])
    };
    let mut doc = draft(VOLUME, seq, parent);
    doc.manifest_root = manifest_root;
    doc.binmap_index = meta(index.unwrap_or_else(|e| panic!("{e}")));
    let signer = SigningKey::from_seed(&[3; 32]).unwrap_or_else(|e| panic!("{e}"));
    let bytes = signed_root(doc, &[&signer]);
    let root = GrainId::of(&bytes);
    origin.root = Some(bytes);
    Release {
        origin,
        keys: TrustedKeys::new([*signer.public_key()]).unwrap_or_else(|e| panic!("{e}")),
        seq,
        root,
        shared: key(GrainId::of(SHARED)),
        old,
        new: key(GrainId::of(NEW)),
        node: key(manifest_root),
    }
}

fn read(store: &ShieldedStore<Origin>, key: Key) -> Vec<u8> {
    block_on(store.get_bin_range(&key.digest, key.offset, key.len))
        .unwrap_or_else(|e| panic!("{e}"))
}

fn assert_origin_reads(store: &ShieldedStore<Origin>, key: Key, expected: u64) -> Vec<u8> {
    let before = store.inner.reads.load(Ordering::SeqCst);
    let bytes = read(store, key);
    assert_eq!(bytes, read(store, key));
    assert_eq!(
        store.inner.reads.load(Ordering::SeqCst),
        before + expected,
        "{key:?}"
    );
    bytes
}

#[test]
fn pending_shield_shares_only_after_the_configured_release_is_verified() {
    let a = release(1, Layout::Normal);
    let (shared, root) = (a.shared, a.root);
    let shield = ShieldedStore::builder(a.origin, cfg(ShieldMode::Retain))
        .metrics(true)
        .build_pending(VOLUME.into(), 1, a.keys, root);

    assert_eq!(shield.release(), None);
    shield.inner.gate.close();
    let mut first = std::pin::pin!(shield.get_bin_range(&shared.digest, shared.offset, shared.len));
    let mut second =
        std::pin::pin!(shield.get_bin_range(&shared.digest, shared.offset, shared.len));
    assert!(poll_once(first.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(second.as_mut(), Waker::noop()).is_pending());
    assert_eq!(shield.stats().origin_reads(), 2);
    shield.inner.gate.open();
    let bytes = block_on(first).unwrap();
    assert_eq!(block_on(second), Ok(bytes.clone()));
    let pending = shield.stats();
    assert_eq!(pending.no_proof_bypasses(), 2);
    assert_eq!(pending.fills(), 0);
    assert_eq!(shield.metrics_stats(), Some(pending));

    assert!(matches!(
        block_on(shield.check_configured_release(0, 0)),
        Err(VerificationError::WorkExhausted)
    ));
    assert_eq!(shield.release(), None);
    let check = block_on(shield.check_configured_release(10_000, 0))
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("pending shield must check its configured release"));
    assert_eq!(shield.release(), None);
    assert_eq!(shield.adopt(check), Ok(()));
    assert_eq!(shield.release(), Some((VOLUME.to_owned(), 1, root)));
    assert_eq!(assert_origin_reads(&shield, shared, 1), bytes);
    assert_eq!(shield.stats().no_proof_bypasses(), 2);
}

#[test]
fn verified_evidence_is_bound_to_its_shield_instance() {
    let origin_a = release(1, Layout::Normal);
    let origin_b = release(1, Layout::Normal);
    let origin_c = release(1, Layout::Normal);
    let configured = (VOLUME.to_owned(), 1, origin_a.root);
    let shield = ShieldedStore::builder(origin_a.origin, cfg(ShieldMode::Retain)).build_pending(
        configured.0.clone(),
        configured.1,
        origin_a.keys,
        configured.2,
    );
    let other = ShieldedStore::builder(origin_b.origin, cfg(ShieldMode::Retain)).build_pending(
        configured.0.clone(),
        configured.1,
        origin_b.keys,
        configured.2,
    );
    let fixed = origin_c.build(10_000, 10_000).unwrap();
    assert!(matches!(
        block_on(fixed.check_configured_release(10_000, 0)),
        Ok(None)
    ));

    let check = || {
        block_on(shield.check_configured_release(10_000, 0))
            .unwrap()
            .unwrap()
    };
    assert_eq!(other.adopt(check()), Err(AdoptError::WrongStore));
    assert_eq!(other.release(), None);
    assert_eq!(fixed.adopt(check()), Err(AdoptError::FixedPolicy));
    assert_eq!(fixed.release(), Some(configured));
}

#[test]
fn a_store_is_pinned_to_one_release_and_a_new_release_needs_a_new_store() {
    let a = release(1, Layout::Normal);
    let b = release(2, Layout::Normal);
    assert_eq!((a.shared, a.old, a.new), (b.shared, b.old, b.new));
    let (shared, old, new, node) = (a.shared, a.old, a.new, a.node);
    let (first, second) = (a.root, b.root);
    let one = a.build(4096, 100).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(one.release(), Some((VOLUME.to_owned(), 1, first)));
    assert_eq!(one.inner.reads.load(Ordering::SeqCst), 1);
    for (key, reads) in [(shared, 1), (old, 1), (new, 2), (node, 1)] {
        assert_origin_reads(&one, key, reads);
    }
    let warm = one.stats();
    assert_eq!(
        (warm.verified_fills(), warm.hits(), warm.origin_reads()),
        (3, 3, 5)
    );
    assert_eq!(warm.native_bytes(), 2 * u64::from(new.len));
    let two = b.build(1024, 100).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(two.release(), Some((VOLUME.to_owned(), 2, second)));
    assert_eq!(two.stats().charged_bytes(), 0);
    for (key, reads) in [(old, 2), (shared, 1), (new, 1)] {
        assert_origin_reads(&two, key, reads);
    }
    let st = two.stats();
    assert_eq!(
        (st.verified_fills(), st.hits(), st.origin_reads()),
        (2, 2, 4)
    );
    assert_eq!(st.native_bytes(), 2 * u64::from(old.len));
    assert_eq!(one.stats(), warm);
    assert_eq!(
        ShieldedStore::new(Origin::new(true), cfg(ShieldMode::Retain)).release(),
        None
    );
}

#[cfg(feature = "backend")]
#[tokio::test]
async fn pinned_shield_discovers_the_new_origin_head_without_repinning()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::backend::GranaryStore;
    use granary_core::rootstore::{HintRead, RootStore};
    use object_store::memory::InMemory;

    let Release {
        origin: fixture,
        keys,
        root: first,
        old,
        new,
        ..
    } = release(1, Layout::Normal);
    let origin = Arc::new(InMemory::new());
    let publisher = GranaryStore::new(origin.clone());
    for (digest, bytes) in fixture.bins.into_inner()? {
        publisher.put_bin(&digest, bytes).await?;
    }
    for (id, bytes) in fixture.meta {
        publisher.put_meta(VOLUME, &id, bytes).await?;
    }
    publisher
        .put_root(VOLUME, 1, fixture.root.ok_or("missing first fixture root")?)
        .await?;
    publisher.write_hint(VOLUME, 1).await?;
    let build = |pin| {
        ShieldedStore::builder(GranaryStore::new(origin.clone()), cfg(ShieldMode::Retain))
            .memory_ceiling(4096)
            .build_verified_pinned(VOLUME, 1, &keys, pin, 100, 0)
    };
    let wrong_pin = GrainId::of(b"a different signed root");
    assert!(matches!(
        build(wrong_pin).await,
        Err(VerificationError::RootHashMismatch { expected, verified })
            if expected == wrong_pin && verified == first
    ));
    let shield = build(first).await?;
    assert_eq!(shield.get_root(VOLUME, 2).await?, None);
    assert_eq!(shield.max_seq(VOLUME).await?, Some(1));
    assert_eq!(shield.max_seq_above(VOLUME, 1).await?, None);
    let HintRead::Current { seq: 1, token } = shield.read_hint(VOLUME, None).await? else {
        panic!("expected the first release hint");
    };
    let retained = shield
        .get_bin_range(&old.digest, old.offset, old.len)
        .await?;

    let second = release_with_parent(2, Layout::Normal, Some(first));
    let signed_root = second.origin.root.ok_or("missing second fixture root")?;
    publisher.put_root(VOLUME, 2, signed_root.clone()).await?;
    publisher.write_hint(VOLUME, 2).await?;

    assert_eq!(shield.get_root(VOLUME, 2).await?, Some(signed_root));
    assert!(matches!(
        shield.read_hint(VOLUME, Some(&token)).await?,
        HintRead::Current { seq: 2, token: updated } if updated != token
    ));
    assert_eq!(shield.max_seq(VOLUME).await?, Some(2));
    assert_eq!(shield.max_seq_above(VOLUME, 1).await?, Some(2));
    assert_eq!(shield.release(), Some((VOLUME.to_owned(), 1, first)));
    assert_eq!(
        shield
            .get_bin_range(&old.digest, old.offset, old.len)
            .await?,
        retained
    );
    let mut codec = GrainCodec::new()?;
    for _ in 0..2 {
        let frame = shield
            .get_bin_range(&new.digest, new.offset, new.len)
            .await?;
        assert_eq!(codec.decompress_frame(&frame)?, NEW);
    }
    let stats = shield.stats();
    assert_eq!(
        (stats.hits(), stats.verified_fills(), stats.origin_reads()),
        (1, 1, 3)
    );
    Ok(())
}

#[test]
fn signed_release_retains_the_refill() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = release(1, Layout::Normal);
    let key = fixture.old;
    let store = fixture.build_with_refill(1024, 100, 1)?;
    store.inner.corrupt_next.store(1, Ordering::SeqCst);
    let bytes = assert_origin_reads(&store, key, 2);
    assert_eq!(GrainCodec::new()?.decompress_frame(&bytes)?, OLD);
    let st = store.stats();
    assert_eq!(
        (st.rejected_fills(), st.verified_fills(), st.hits()),
        (1, 1, 1)
    );
    Ok(())
}

#[test]
fn an_old_release_delivery_owner_outlives_its_store_and_releases_both_charges() {
    let a = release(1, Layout::Normal);
    let b = release(2, Layout::Normal);
    let (common, old_only) = (a.shared, a.old);
    assert_eq!((common, old_only), (b.shared, b.old));
    let bytes = u64::from(common.len);
    let one = a
        .build_with_cap(4096, 100, 0, bytes)
        .unwrap_or_else(|e| panic!("{e}"));
    let body = |store: &ShieldedStore<Origin>, key: Key| {
        block_on(store.get_bin_range_body(&key.digest, key.offset, key.len))
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let old_bytes = read(&one, old_only);
    let old = expect_pin(body(&one, common));
    let budget = clone_budget(&one);
    assert_eq!(one.stats().charged_bytes(), bytes + u64::from(old_only.len));

    let two = b
        .build_with_cap(1024, 100, 0, bytes)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(one.release(), two.release());
    let native = body(&two, old_only).try_into_pin().unwrap_err();
    assert_eq!(native, old_bytes);
    assert_eq!(two.stats().native_bytes(), u64::from(old_only.len));
    assert_eq!(two.stats().charged_bytes(), 0);
    assert_eq!(two.stats().delivery_pinned_bytes(), 0);
    let fresh = expect_pin(body(&two, common));
    assert_ne!(old.as_ref().as_ptr(), fresh.as_ref().as_ptr());
    let filled = two.stats();
    assert_eq!(
        (
            filled.verified_fills(),
            filled.hits(),
            filled.origin_reads()
        ),
        (1, 0, 2)
    );
    assert_eq!(filled.charged_bytes(), bytes);
    assert_eq!(filled.delivery_pinned_bytes(), bytes);
    assert_eq!(filled.copied_out_bytes(), 0);

    drop(one);
    assert_eq!(old.as_ref(), fresh.as_ref());
    assert_eq!(budget.charged.load(Ordering::SeqCst), bytes);
    assert_eq!(budget.delivery_pinned.load(Ordering::SeqCst), bytes);
    drop(old);
    assert_eq!(budget.charged.load(Ordering::SeqCst), 0);
    assert_eq!(budget.delivery_pinned.load(Ordering::SeqCst), 0);
    assert_eq!(two.stats().delivery_pinned_bytes(), bytes);
    drop(fresh);
    assert_eq!(two.stats().delivery_pinned_bytes(), 0);
}

#[test]
fn codec_failure_returns_native_bytes_without_rejection_or_refill() {
    let fixture = release(1, Layout::Normal);
    let key = fixture.old;
    let store = fixture
        .build_with_refill(1024, 100, 1)
        .unwrap_or_else(|e| panic!("{e}"));
    FAIL_NEXT_CODEC.set(true);
    let bytes = read(&store, key);
    let st = store.stats();
    assert_eq!(
        (st.rejected_fills(), st.origin_reads(), st.verified_fills()),
        (0, 1, 0)
    );
    assert_eq!(
        (st.native_bytes(), st.charged_bytes()),
        (u64::from(key.len), 0)
    );
    assert_eq!(bytes, read(&store, key));
    assert_eq!(store.stats().verified_fills(), 1);
}

#[test]
fn oversized_node_is_refused_before_codec_creation() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = release(1, Layout::Normal);
    let key = fixture.node;
    let start = usize::try_from(key.offset)?;
    lock(&fixture.origin.bins)
        .get_mut(&key.digest)
        .and_then(|bin| bin.get_mut(start..start + FRAME_HEADER_LEN))
        .ok_or("missing node header")?
        .copy_from_slice(&encode_frame_header(MANIFEST_NODE_MAX_BYTES + 1)?);
    FAIL_NEXT_CODEC.set(true);
    assert!(matches!(
        fixture.build(1024, 100),
        Err(VerificationError::Walk(ValidateError::CorruptObject { .. }))
    ));
    assert!(FAIL_NEXT_CODEC.replace(false));
    Ok(())
}

#[test]
fn manifest_codec_failure_is_reported_by_build_verified() {
    let fixture = release(1, Layout::Normal);
    FAIL_NEXT_CODEC.set(true);
    assert!(matches!(
        fixture.build(1024, 100),
        Err(VerificationError::Codec(CodecError::Zstd(_)))
    ));
}

#[test]
fn missing_root_is_reported_by_build_verified() {
    let mut fixture = release(1, Layout::Normal);
    fixture.origin.fault = Some(ReadFault::MissingRoot);
    assert!(matches!(
        fixture.build(1024, 100),
        Err(VerificationError::MissingRoot)
    ));
}

#[test]
fn root_and_metadata_store_failures_are_reported_by_build_verified() {
    for (fault, expected) in [
        (ReadFault::RootError, "injected root failure"),
        (ReadFault::MetaError, "injected metadata failure"),
    ] {
        let mut fixture = release(1, Layout::Normal);
        fixture.origin.fault = Some(fault);
        let error = fixture.build(1024, 100).err();
        assert!(
            matches!(
                &error,
                Some(VerificationError::Store(RootStoreError::Backend(message)))
                    if message == expected
            ),
            "expected Store({expected}), got {error:?}"
        );
    }
}

#[test]
fn manifest_store_failure_is_reported_by_build_verified() {
    let fixture = release(1, Layout::Normal);
    fixture.origin.fail_next.store(1, Ordering::SeqCst);
    let error = fixture.build(1024, 100).err();
    assert!(
        matches!(
            &error,
            Some(VerificationError::Store(RootStoreError::Backend(message)))
                if message == "injected origin failure"
        ),
        "expected Store(injected origin failure), got {error:?}"
    );
}

#[test]
fn overstated_table_count_is_a_decode_error_with_work_for_the_bytes_present() {
    // Two reads and one shard ID cover the index and a header-only table.
    assert!(matches!(
        release(1, Layout::OverstatedTable).build(1024, 3),
        Err(VerificationError::Metadata(DecodeError::Truncated))
    ));
}

#[test]
fn zero_work_refuses_before_any_binmap_read() {
    let fixture = release(1, Layout::Normal);
    let reads = Arc::clone(&fixture.origin.meta_reads);
    assert!(fixture.build(1024, 0).is_err());
    assert_eq!(reads.load(Ordering::SeqCst), 0);
}

#[test]
fn mismatched_root_pin_refuses_before_any_binmap_read() {
    let mut fixture = release(1, Layout::Normal);
    fixture.origin.fault = Some(ReadFault::MetaError);
    let reads = Arc::clone(&fixture.origin.meta_reads);
    let expected = GrainId::of(b"a different signed root");
    let result = block_on(
        ShieldedStore::builder(fixture.origin, cfg(ShieldMode::Retain))
            .memory_ceiling(1024)
            .build_verified_pinned(VOLUME, fixture.seq, &fixture.keys, expected, 100, 0),
    );
    assert!(matches!(
        result,
        Err(VerificationError::RootHashMismatch { expected: pin, verified })
            if pin == expected && verified == fixture.root
    ));
    assert_eq!(reads.load(Ordering::SeqCst), 0);
}

#[test]
fn work_exhausted_by_the_bin_table_prevents_shard_reads() {
    let fixture = release(1, Layout::Normal);
    let reads = Arc::clone(&fixture.origin.meta_reads);
    // Two reads, one shard ID in the index and one bin digest.
    assert!(fixture.build(1024, 4).is_err());
    assert_eq!(reads.load(Ordering::SeqCst), 2);
}

#[test]
fn shard_rows_are_charged_before_ordinal_validation() {
    // Five units reach the shard but leave no work for its rows.
    let result = release(1, Layout::BadOrdinal).build(1024, 5);
    assert!(matches!(result, Err(VerificationError::WorkExhausted)));
}

#[test]
fn repeated_grain_list_references_each_cost_work() -> Result<(), Box<dyn std::error::Error>> {
    let grain = reference(SHARED);
    let leaf = encode_grain_list_leaf(&[grain; 256])?;
    let dir = encode_dir_leaf(&[DirEntry {
        name: Name::new(b"file".to_vec())?,
        kind: EntryKind::File {
            exec: false,
            size: u64::from(grain.unpacked_len)
                .checked_mul(256)
                .ok_or("file size overflow")?,
            grains: FileGrains::Spill {
                grain_count: 256,
                root: GrainId::of(&leaf),
            },
        },
    }])?;
    let fixture = || release_with_nodes(1, Layout::Normal, None, &dir, &leaf);
    fixture().build(1024, 300)?;
    assert!(matches!(
        fixture().build(1024, 100),
        Err(VerificationError::WorkExhausted)
    ));
    Ok(())
}

#[test]
fn verified_constructor_refuses_an_incomplete_or_untrusted_walk() {
    for layout in [Layout::BadOrdinal, Layout::Misrouted] {
        assert!(release(1, layout).build(1024, 100).is_err());
    }
    // Only the final frame can overhang the end of the bin.
    assert!(matches!(
        release(2, Layout::ShortNode).build(1024, 100),
        Err(VerificationError::Walk(ValidateError::CorruptObject { .. }))
    ));
    let missing = GrainId::of(OLD);
    assert!(matches!(
        release(1, Layout::Missing(missing)).build(1024, 100),
        Err(VerificationError::Walk(ValidateError::MissingObject { id })) if id == missing
    ));
    for work in [0, 5] {
        assert!(release(1, Layout::Normal).build(1024, work).is_err());
    }
    let mut wrong = release(1, Layout::Normal);
    wrong.seq = 2;
    assert!(wrong.build(1024, 100).is_err());
    let mut stranger = release(1, Layout::Normal);
    let key = SigningKey::from_seed(&[7; 32]).unwrap_or_else(|e| panic!("{e}"));
    stranger.keys = TrustedKeys::new([*key.public_key()]).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        stranger.build(1024, 100),
        Err(VerificationError::Root(HeadError::NoTrustedSlot))
    ));
    let mut damaged = release(1, Layout::Normal);
    *damaged
        .origin
        .root
        .as_mut()
        .and_then(|bytes| bytes.last_mut())
        .unwrap_or_else(|| panic!("missing root bytes")) ^= 1;
    assert!(damaged.build(1024, 100).is_err());
    let fixture = release(1, Layout::Normal);
    assert_eq!(fixture.origin.meta.len(), 3);
    for id in fixture.origin.meta.keys() {
        let mut damaged = release(1, Layout::Normal);
        *damaged
            .origin
            .meta
            .get_mut(id)
            .and_then(|bytes| bytes.last_mut())
            .unwrap_or_else(|| panic!("missing metadata for {id}")) ^= 1;
        assert!(
            matches!(damaged.build(1024, 100), Err(VerificationError::MetadataHashMismatch { id: got }) if got == *id)
        );
    }
    let damaged = release(1, Layout::Normal);
    damaged.origin.corrupt_next.store(1, Ordering::SeqCst);
    assert!(matches!(
        damaged.build(1024, 100),
        Err(VerificationError::Walk(ValidateError::CorruptObject { .. }))
    ));
}

#[test]
fn conflicting_lengths_and_extent_claims_are_never_shared() {
    for layout in [Layout::Conflict, Layout::Duplicate] {
        let fixture = release(1, layout);
        let (old, shared) = (fixture.old, fixture.shared);
        let store = fixture.build(1024, 100).unwrap_or_else(|e| panic!("{e}"));
        assert_origin_reads(&store, old, 2);
        assert_origin_reads(&store, shared, 1);
        let st = store.stats();
        assert_eq!(
            (st.hits(), st.verified_fills(), st.native_bytes()),
            (1, 1, 2 * u64::from(old.len))
        );
    }
}

#[test]
fn exact_frame_admission_checks_the_bytes_returned_and_reserves_decoded_length() {
    let fixture = release(1, Layout::Normal);
    let key = fixture.old;
    let full = u64::from(key.len) + u64::from(reference(OLD).unpacked_len);
    let denied = fixture
        .build(full - 1, 100)
        .unwrap_or_else(|e| panic!("{e}"));
    let original = read(&denied, key);
    assert_eq!(
        (
            denied.stats().bypass_budget_full(),
            denied.stats().charged_bytes()
        ),
        (1, 0)
    );

    let store = release(1, Layout::Normal)
        .build(full, 100)
        .unwrap_or_else(|e| panic!("{e}"));
    store.inner.corrupt_next.store(1, Ordering::SeqCst);
    assert_ne!(read(&store, key), original);
    assert_eq!(
        (
            store.stats().rejected_fills(),
            store.stats().charged_bytes()
        ),
        (1, 0)
    );
    assert_eq!(read(&store, key), original);
    assert_eq!(read(&store, key), original);
    let st = store.stats();
    assert_eq!(
        (st.peak_charged_bytes(), st.charged_bytes(), st.hits()),
        (full, u64::from(key.len), 1)
    );
}

#[test]
fn check_frame_accepts_exactly_the_named_grain() -> Result<(), CodecError> {
    let mut codec = GrainCodec::new()?;
    let bytes = codec.compress_grain(OLD)?;
    let expected = reference(OLD);
    assert!(check_frame(expected, &bytes)?);
    assert!(!check_frame(reference(NEW), &bytes)?);
    for unpacked_len in [expected.unpacked_len - 1, expected.unpacked_len + 1] {
        let wrong = GrainRef {
            unpacked_len,
            ..expected
        };
        FAIL_NEXT_CODEC.set(true);
        assert!(!check_frame(wrong, &bytes)?);
        assert!(FAIL_NEXT_CODEC.replace(false));
    }
    for end in 0..bytes.len() {
        assert!(!check_frame(expected, &bytes[..end])?);
    }
    let mut joined = bytes.clone();
    joined.extend_from_slice(&bytes[FRAME_HEADER_LEN..]);
    assert!(!check_frame(expected, &joined)?);
    Ok(())
}

#[cfg(feature = "backend")]
mod following;
