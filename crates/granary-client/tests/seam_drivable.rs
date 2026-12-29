// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The publish seam is drivable by a SECOND implementation — no
//! filesystem, no `object_store`, no `GranaryStore`.
//!
//! This is the property the simulator's whole shape rests on:
//! `prepare_from_manifest` is generic over `RootStore + BinStore`
//! and `GrainSource` precisely so a simulator can drive it against
//! fakes. Every other test in this crate drives it against the real
//! adapters, which monomorphises the generic function but proves
//! nothing about a second implementation — the bounds could quietly
//! grow a requirement only `GranaryStore` and `Store` satisfy, and
//! everything would stay green until the simulator was written.
//!
//! So the fakes here are deliberately minimal and deliberately dumb:
//! `BTreeMap`s behind a `Mutex`, with no knowledge of publish's flow. If
//! this file stops compiling, the seam has stopped being a seam.
//!
//! It doubles as the only coverage of [`PublishError::Source`], the arm
//! the pure local surface produces.

#![cfg(unix)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

mod degraded;

use std::collections::BTreeMap;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use granary_client::{
    AnchorError, Cache, CacheOrigin, FreeSpace, FreeSpaceInfo, HeadContext, HintUpdate, Policy,
    PublishError, ResolveError, ResolveOutcome, ResolveTarget, RootVerifier, commit,
    prepare_from_manifest, resolve_at, resolve_at_verified, resolve_head, resolve_head_verified,
};
use granary_core::binfmt;
use granary_core::binstore::BinStore;
use granary_core::clock::Clock;
use granary_core::grainsource::{GrainSource, GrainSourceError};
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::identity::WriterIdentity;
use granary_core::manifest::{self, EntryKind, validate_dir_tree};
use granary_core::rng::SeededRng;
use granary_core::root::{self, Timestamp, VolumeName};
use granary_core::rootstore::{
    HintRead, HintToken, RefusalKind, RootStore, RootStoreError, filter_above,
};
use granary_core::sheaf;
use granary_core::support::BundleCache;
use granary_core::testkit;
use granary_store::crypto::{self, SigningKey};
use tracing_subscriber::layer::SubscriberExt as _;

// ----------------------------------------------------------------- fakes

#[derive(Debug, Default)]
struct FakeRemote {
    roots: Mutex<BTreeMap<(String, u64), Vec<u8>>>,
    hints: Mutex<BTreeMap<String, (u64, u64)>>,
    bins: Mutex<BTreeMap<[u8; DIGEST_LEN], Vec<u8>>>,
    meta: Mutex<BTreeMap<(String, GrainId), Vec<u8>>>,
    /// Degraded mode: when set, every `RootStore`/`BinStore`
    /// method refuses with this error before touching any of the
    /// maps above — the "the server just went down" fault the
    /// degraded-read tests below drive. `None` (the `Default`)
    /// changes nothing for every OTHER test in this file.
    refuse: Mutex<Option<RootStoreError>>,
    /// One line for each attempted upload, in order: its kind, its name and
    /// the hash of its bytes.
    puts: Mutex<Vec<String>>,
}

fn poisoned<T>(_: T) -> RootStoreError {
    RootStoreError::Backend("fake mutex poisoned".to_owned())
}

impl FakeRemote {
    /// Flip the seam to refusing every call with a
    /// TRANSPORT-DOWN error (`RootStoreError::Backend`) —
    /// the shape degraded mode's fallback is meant to catch.
    fn go_down(&self) {
        self.refuse_with(RootStoreError::Backend("the server is down".to_owned()));
    }

    /// Flip the seam to refusing every call with `err` specifically —
    /// what `a_non_transport_error_does_not_trigger_a_degraded_attempt`
    /// needs to plant a non-transport-down refusal.
    fn refuse_with(&self, err: RootStoreError) {
        *self
            .refuse
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(err);
    }

    fn record(&self, kind: &str, name: impl std::fmt::Display, bytes: &[u8]) {
        self.puts
            .lock()
            .unwrap_or_else(|e| panic!("{e}"))
            .push(format!("{kind} {name} {}", GrainId::of(bytes)));
    }

    /// Takes the upload rows for the publication byte fixtures.
    ///
    /// These fixtures keep the hint's position and sequence with their original
    /// empty-body marker. The attempt log itself records the wire body.
    fn take_puts(&self) -> Vec<String> {
        let mut puts = std::mem::take(&mut *self.puts.lock().unwrap_or_else(|e| panic!("{e}")));
        for row in &mut puts {
            if row.starts_with("hint ")
                && let Some((name, _)) = row.rsplit_once(' ')
            {
                *row = format!("{name} {}", GrainId::of(&[]));
            }
        }
        puts
    }

    /// The one gate every trait method below calls first.
    fn check_up(&self) -> Result<(), RootStoreError> {
        match &*self
            .refuse
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }
}

/// The name→key boundary is a CONTRACT obligation on every
/// implementation, not the adapter's private business. A fake
/// that skips it accepts names production refuses.
fn checked(volume: &str) -> Result<(), RootStoreError> {
    VolumeName::new(volume.to_owned())
        .map(|_| ())
        .map_err(|e| RootStoreError::InvalidVolume {
            reason: e.to_string(),
        })
}

impl RootStore for FakeRemote {
    async fn put_root(&self, volume: &str, seq: u64, bytes: Vec<u8>) -> Result<(), RootStoreError> {
        self.record("root", seq, &bytes);
        self.check_up()?;
        checked(volume)?;
        let mut roots = self.roots.lock().map_err(poisoned)?;
        match roots.entry((volume.to_owned(), seq)) {
            std::collections::btree_map::Entry::Occupied(_) => Err(RootStoreError::AlreadyExists),
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(bytes);
                Ok(())
            }
        }
    }

    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.check_up()?;
        checked(volume)?;
        Ok(self
            .roots
            .lock()
            .map_err(poisoned)?
            .get(&(volume.to_owned(), seq))
            .cloned())
    }

    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        self.check_up()?;
        checked(volume)?;
        let hints = self.hints.lock().map_err(poisoned)?;
        match hints.get(volume) {
            // Seq 0 names a root that cannot exist, so it is never a head.
            None | Some(&(0, _)) => Ok(HintRead::Missing),
            Some(&(seq, version)) => {
                let token = HintToken(version.to_string());
                if cached == Some(&token) {
                    Ok(HintRead::NotModified)
                } else {
                    Ok(HintRead::Current { seq, token })
                }
            }
        }
    }

    /// Logs the hint body before checking whether the write is allowed.
    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        let body = granary_core::rootstore::format_hint_body(seq);
        self.record("hint", seq, body.as_bytes());
        self.check_up()?;
        checked(volume)?;
        let mut hints = self.hints.lock().map_err(poisoned)?;
        let next = hints.get(volume).map_or(1, |&(_, v)| v + 1);
        hints.insert(volume.to_owned(), (seq, next));
        Ok(())
    }

    async fn max_seq(&self, volume: &str) -> Result<Option<u64>, RootStoreError> {
        self.check_up()?;
        checked(volume)?;
        Ok(self
            .roots
            .lock()
            .map_err(poisoned)?
            .keys()
            .filter(|(v, _)| v == volume)
            .map(|(_, s)| *s)
            // Neither reserved end of the range is ever a head: seq 0
            // nor u64::MAX. A fifth
            // implementation of the contract, so it carries the contract.
            .filter(|&s| s != 0 && s != u64::MAX)
            .max())
    }

    async fn max_seq_above(&self, volume: &str, floor: u64) -> Result<Option<u64>, RootStoreError> {
        Ok(filter_above(self.max_seq(volume).await?, floor))
    }
}

/// Even a refused hint PUT records the wire body's digest.
#[tokio::test]
async fn refused_hint_upload_is_recorded() {
    let remote = FakeRemote::default();
    remote.go_down();
    assert!(matches!(
        remote.write_hint("vol", 7).await,
        Err(RootStoreError::Backend(_))
    ));
    assert_eq!(
        *remote.puts.lock().unwrap(),
        [format!("hint 7 {}", GrainId::of(b"00000000000000000007"))]
    );
}

impl FakeRemote {
    /// Drop the root at `seq`. The only way to build a TRUNCATED chain:
    /// [`RootStore`] has no delete, because nothing in production removes
    /// a root — the shape still has to be reachable from a test, since a
    /// bucket someone else can write is exactly where it comes from.
    fn remove_root(&self, volume: &str, seq: u64) {
        self.roots
            .lock()
            .unwrap_or_else(|e| panic!("{e}"))
            .remove(&(volume.to_owned(), seq));
    }
}

impl BinStore for FakeRemote {
    async fn put_bin(
        &self,
        digest: &[u8; DIGEST_LEN],
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.record("bin", hex32(digest), &bytes);
        self.check_up()?;
        let mut bins = self.bins.lock().map_err(poisoned)?;
        Ok(bins.insert(*digest, bytes).is_none())
    }

    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.record("meta", id, &bytes);
        self.check_up()?;
        checked(volume)?;
        let mut meta = self.meta.lock().map_err(poisoned)?;
        Ok(meta.insert((volume.to_owned(), *id), bytes).is_none())
    }

    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        self.check_up()?;
        checked(volume)?;
        self.meta
            .lock()
            .map_err(poisoned)?
            .get(&(volume.to_owned(), *id))
            .cloned()
            .ok_or(RootStoreError::NotFound)
    }

    async fn get_bin_range(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.check_up()?;
        let end = offset
            .checked_add(u64::from(len))
            .ok_or(RootStoreError::RangeOverflow)?;
        let bins = self.bins.lock().map_err(poisoned)?;
        let bytes = bins.get(digest).ok_or(RootStoreError::NotFound)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= bytes.len() || len == 0 {
            return Err(RootStoreError::Backend("invalid range".to_owned()));
        }
        let stop = usize::try_from(end).unwrap_or(usize::MAX).min(bytes.len());
        Ok(bytes.get(start..stop).unwrap_or_default().to_vec())
    }
}

#[derive(Debug, Default)]
struct FakeSource {
    objects: Mutex<BTreeMap<GrainId, Vec<u8>>>,
}

impl FakeSource {
    fn put(&self, bytes: Vec<u8>) -> GrainId {
        let id = GrainId::of(&bytes);
        self.insert_raw(id, bytes);
        id
    }

    /// Store bytes under an id they do NOT hash to — the only way to
    /// reach [`GrainSourceError::Corrupt`] through a fake.
    fn insert_raw(&self, id: GrainId, bytes: Vec<u8>) {
        self.objects
            .lock()
            .unwrap_or_else(|e| panic!("{e}"))
            .insert(id, bytes);
    }
}

impl GrainSource for FakeSource {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        let objects = self
            .objects
            .lock()
            .map_err(|_| GrainSourceError::Backend("fake mutex poisoned".to_owned()))?;
        let bytes = objects.get(id).ok_or(GrainSourceError::Missing(*id))?;
        if GrainId::of(bytes) == *id {
            Ok(bytes.clone())
        } else {
            Err(GrainSourceError::Corrupt(*id))
        }
    }

    fn has(&self, id: &GrainId) -> bool {
        self.objects
            .lock()
            .is_ok_and(|objects| objects.contains_key(id))
    }
}

// ------------------------------------------------------------- fixtures

fn key() -> SigningKey {
    SigningKey::from_seed(&[7u8; 32]).unwrap_or_else(|e| panic!("{e}"))
}

fn identity() -> WriterIdentity {
    WriterIdentity::from_bytes(*b"seam-drivable-16")
}

fn now() -> Timestamp {
    Timestamp {
        secs: 1_760_000_000,
        nanos: 0,
    }
}

fn volume() -> VolumeName {
    VolumeName::new("seam-vol".to_owned()).unwrap_or_else(|e| panic!("{e}"))
}

/// A pinned clock for every `HeadContext` this file builds — matches
/// `now()`'s own "a constant, not a clock read" reasoning: nothing here
/// exercises hint freshness itself (that is `head.rs`'s own test module's
/// job), so a fixed reading keeps every row deterministic.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        now()
    }
}

/// A fresh discovery context for a single call — this file's tests are
/// about the resolve ORACLE, not about head discovery mechanics, so each
/// call gets an unseeded-but-deterministic (fixed-seed) context of its
/// own rather than sharing one across independent assertions.
fn head_ctx() -> HeadContext {
    HeadContext::new(Box::new(FixedClock), Box::new(SeededRng::new(1)))
}

/// A one-file manifest tree built entirely in memory: the grain, then a
/// directory leaf naming it. No harvest, no filesystem.
fn seed_tree(source: &FakeSource) -> GrainId {
    let body = b"a grain that never touched a disk".to_vec();
    let len = u32::try_from(body.len()).unwrap_or_else(|e| panic!("{e}"));
    let grain = source.put(body);
    let entries = vec![manifest::DirEntry {
        name: manifest::Name::new(b"f".to_vec()).unwrap_or_else(|e| panic!("{e}")),
        kind: EntryKind::File {
            exec: false,
            size: u64::from(len),
            grains: manifest::FileGrains::Inline(vec![manifest::GrainRef {
                id: grain,
                unpacked_len: len,
            }]),
        },
    }];
    let leaf = manifest::encode_dir_leaf(&entries).unwrap_or_else(|e| panic!("{e}"));
    source.put(leaf)
}

/// One honest publish through the fakes, resolved. The seq-1 volume
/// every chain fixture below extends.
async fn published_volume() -> (FakeRemote, ResolveOutcome) {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);
    let prepared = prepare_from_manifest(
        &remote,
        &source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    commit(&remote, prepared)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let view = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("a committed volume must resolve: {e}"));
    (remote, view)
}

/// A link of the chain as the store holds it: the root bytes exactly as
/// put, plus both decoded documents.
///
/// The next link is built from THIS, never from a re-resolution, because
/// half these fixtures are deliberately broken and resolving them is the
/// thing under test.
struct Link {
    root_bytes: Vec<u8>,
    doc: root::RootDoc,
    sheaf: sheaf::SheafDoc,
}

fn link(view: &ResolveOutcome) -> Link {
    Link {
        root_bytes: view.root_bytes.clone(),
        doc: view.doc.clone(),
        sheaf: view.sheaf.clone(),
    }
}

/// A link that has not been stored yet, so a test can break exactly one
/// field of it and nothing else.
struct Draft {
    doc: root::RootDoc,
    sheaf: sheaf::SheafDoc,
}

impl Draft {
    /// The next link after `prev`, chaining correctly on BOTH chains:
    /// the root's parent is the previous root's STORED BYTES, the
    /// sheaf's parent is the previous root's `sheaf_head`. Same tree,
    /// same binmap — a dedup-only republish, which is the cheapest
    /// honest link there is.
    ///
    /// The signature is left as the previous root's and is therefore
    /// wrong. The oracle does not check it and does not need to (module
    /// docs): these are structural fixtures, not authenticity ones.
    fn after(prev: &Link) -> Self {
        Self {
            doc: root::RootDoc {
                seq: prev.doc.seq + 1,
                parent: Some(GrainId::of(&prev.root_bytes)),
                epoch: prev.doc.epoch + 1,
                ..prev.doc.clone()
            },
            sheaf: sheaf::SheafDoc {
                parent: Some(prev.doc.sheaf_head),
                ..prev.sheaf.clone()
            },
        }
    }

    /// Encode and store: the sheaf first, then the root pointing at the
    /// id the stored sheaf bytes actually hash to. `put_root` is
    /// put-if-absent, so an occupied seq must be removed first.
    async fn store(self, remote: &FakeRemote) -> Link {
        self.store_signed_by(remote, None).await
    }

    /// [`Self::store`], with the root signed by `signer` over its own
    /// signing prefix once the sheaf head is settled. `None` keeps the
    /// previous root's (now wrong) signature slots.
    async fn store_signed_by(mut self, remote: &FakeRemote, signer: Option<&SigningKey>) -> Link {
        let sheaf_bytes = sheaf::encode_sheaf(&self.sheaf).unwrap_or_else(|e| panic!("{e}"));
        let sheaf_head = GrainId::of(&sheaf_bytes);
        remote
            .put_meta(volume().as_str(), &sheaf_head, sheaf_bytes)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        self.doc.sheaf_head = sheaf_head;
        if let Some(signer) = signer {
            let prefix = root::signing_prefix_of(&self.doc).unwrap_or_else(|e| panic!("{e}"));
            self.doc.sigs = vec![root::RootSig {
                key_id: signer.key_id(),
                sig: signer.sign(&prefix),
            }];
        }
        let root_bytes = root::encode_root(&self.doc).unwrap_or_else(|e| panic!("{e}"));
        remote
            .put_root(volume().as_str(), self.doc.seq, root_bytes.clone())
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        Link {
            root_bytes,
            doc: self.doc,
            sheaf: self.sheaf,
        }
    }
}

/// A trust anchor for a key a test HOLDS, so every honest call site
/// spells the refusal path once here rather than fifteen times.
///
/// `RootVerifier::trusting` is fallible on purpose — the all-zero key is
/// refused (`AnchorError::ZeroKey`) — and a real key is never that
/// value, so this unwrap is the "cannot happen" arm rather than a
/// swallowed error.
fn anchor(public: &[u8; 32]) -> RootVerifier {
    RootVerifier::trusting(*public).unwrap_or_else(|e| panic!("a real key is an anchor: {e}"))
}

/// Sixty-four lowercase hex digits, so a pinned key id reads as the
/// value an operator would see.
fn hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0F] {
            out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('?'));
        }
    }
    out
}

// ---------------------------------------------------------------- tests

/// The load-bearing one: a publish end to end against fakes only.
#[tokio::test]
async fn the_seam_publishes_against_fakes_with_no_filesystem_and_no_object_store() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);

    let prepared = prepare_from_manifest(
        &remote,
        &source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("prepare_from_manifest: {e}"));

    assert_eq!(prepared.seq(), 1, "a fresh volume starts at seq 1");
    let root_bytes = prepared.root_bytes.clone();

    let summary = commit(&remote, prepared)
        .await
        .unwrap_or_else(|e| panic!("commit: {e}"));
    assert_eq!(summary.seq, 1);

    // The root is readable back THROUGH THE TRAIT and decodes.
    let stored = remote
        .get_root(volume().as_str(), 1)
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("no root at seq 1"));
    assert_eq!(stored, root_bytes, "committed bytes are the prepared bytes");
    let doc = root::decode_root(&stored).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(doc.manifest_root, manifest_root);
    assert!(doc.parent.is_none(), "seq 1 has no parent");
}

/// A republish through the same fakes: the chain links, which is the
/// property scenario 2 will lean on.
#[tokio::test]
async fn a_republish_against_fakes_advances_the_seq_and_links_the_chain() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);

    let mut first_root = Vec::new();
    for expected_seq in 1..=2u64 {
        let prepared = prepare_from_manifest(
            &remote,
            &source,
            manifest_root,
            granary_client::HarvestStats::default(),
            &volume(),
            &key(),
            &identity(),
            now(),
            Policy::default(),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(prepared.seq(), expected_seq);
        if expected_seq == 1 {
            first_root = prepared.root_bytes.clone();
        }
        commit(&remote, prepared)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    }

    let second = remote
        .get_root(volume().as_str(), 2)
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("no root at seq 2"));
    let doc = root::decode_root(&second).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        doc.parent,
        Some(GrainId::of(&first_root)),
        "the chain must link to the previous root's bytes"
    );
}

/// `PublishError::Source` is what the pure local surface produces, and
/// nothing else in the suite reaches it.
#[tokio::test]
async fn a_local_object_missing_from_the_seam_surfaces_as_source_missing() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    // A manifest root nothing was ever stored under.
    let absent = GrainId::of(b"never stored");

    let err = prepare_from_manifest(
        &remote,
        &source,
        absent,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .expect_err("an absent manifest root cannot publish");
    assert!(
        matches!(err, PublishError::Source(GrainSourceError::Missing(id)) if id == absent),
        "expected Source(Missing), got {err:?}"
    );
}

#[tokio::test]
async fn a_corrupt_local_object_surfaces_as_source_corrupt() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);
    // Replace the root's bytes with something that does not hash to it.
    source.insert_raw(manifest_root, b"not what this id names".to_vec());

    let err = prepare_from_manifest(
        &remote,
        &source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .expect_err("a corrupt manifest root cannot publish");
    assert!(
        matches!(err, PublishError::Source(GrainSourceError::Corrupt(id)) if id == manifest_root),
        "expected Source(Corrupt), got {err:?}"
    );
}

/// Packs like [`binfmt::plan_bins`] into bins of up to 64 MiB, so a test
/// needs few pieces of this size to fill several.
const PIECE: usize = 8 * 1024 * 1024;

/// A [`FakeSource`] that makes pieces of [`PIECE`] equal bytes on request,
/// so that 1 GiB of them needs no memory.
#[derive(Debug, Default)]
struct FilledSource {
    objects: FakeSource,
    filled: BTreeMap<GrainId, u8>,
}

impl GrainSource for FilledSource {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        self.filled
            .get(id)
            .map_or_else(|| self.objects.get(id), |&byte| Ok(vec![byte; PIECE]))
    }

    fn has(&self, id: &GrainId) -> bool {
        self.filled.contains_key(id) || self.objects.has(id)
    }
}

fn piece(source: &FakeSource, bytes: Vec<u8>) -> manifest::GrainRef {
    let unpacked_len = u32::try_from(bytes.len()).unwrap_or_else(|e| panic!("{e}"));
    manifest::GrainRef {
        id: source.put(bytes),
        unpacked_len,
    }
}

fn entry(name: &str, kind: EntryKind) -> manifest::DirEntry {
    manifest::DirEntry {
        name: manifest::Name::new(name.as_bytes().to_vec()).unwrap_or_else(|e| panic!("{e}")),
        kind,
    }
}

/// A file of these pieces, with its list in the folder or in nodes of its own.
fn file(source: &FakeSource, name: &str, pieces: Vec<manifest::GrainRef>) -> manifest::DirEntry {
    let size = pieces.iter().map(|p| u64::from(p.unpacked_len)).sum();
    let grains = if pieces.len() <= manifest::FILE_INLINE_MAX_REFS as usize {
        manifest::FileGrains::Inline(pieces)
    } else {
        let list = manifest::build_grain_list(&pieces).unwrap_or_else(|e| panic!("{e}"));
        manifest::FileGrains::Spill {
            grain_count: u32::try_from(pieces.len()).unwrap_or_else(|e| panic!("{e}")),
            root: store_nodes(source, list),
        }
    };
    entry(
        name,
        EntryKind::File {
            exec: false,
            size,
            grains,
        },
    )
}

fn folder(source: &FakeSource, entries: &[manifest::DirEntry]) -> GrainId {
    let tree = manifest::build_dir(entries).unwrap_or_else(|e| panic!("{e}"));
    store_nodes(source, tree)
}

fn store_nodes(source: &FakeSource, tree: manifest::BuiltTree) -> GrainId {
    for (_, bytes) in tree.nodes {
        source.put(bytes);
    }
    tree.root
}

/// Prepares and commits a version of the tree at `manifest_root`.
async fn publish(
    remote: &FakeRemote,
    source: &dyn GrainSource,
    manifest_root: GrainId,
) -> Result<granary_client::PublishSummary, PublishError> {
    let prepared = prepare_from_manifest(
        remote,
        source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await?;
    commit(remote, prepared).await
}

/// The objects in each bin of `puts`, in the order of the uploads.
fn bins_of(remote: &FakeRemote, puts: &[String]) -> Vec<Vec<binfmt::BinIndexEntry>> {
    let bins = remote.bins.lock().unwrap_or_else(|e| panic!("{e}"));
    puts.iter()
        .filter_map(|line| line.strip_prefix("bin "))
        .map(|line| {
            let (_, bytes) = bins
                .iter()
                .find(|(digest, _)| line.starts_with(&hex32(digest)))
                .unwrap_or_else(|| panic!("no bin for {line}"));
            binfmt::decode_bin(bytes).unwrap_or_else(|e| panic!("{e}"))
        })
        .collect()
}

/// Whether each bin but the last is full by its compressed length, by its
/// number of objects, and by its unpacked length with the next object.
fn closing_reasons(
    bins: &[Vec<binfmt::BinIndexEntry>],
    source: &FilledSource,
) -> Vec<(bool, bool, bool)> {
    let unpacked_len = |entry: &binfmt::BinIndexEntry| {
        let bytes = source.get(&entry.id).unwrap_or_else(|e| panic!("{e}"));
        bytes.len() as u64
    };
    bins.iter()
        .zip(bins.iter().skip(1))
        .map(|(bin, next)| {
            let packed: u64 = bin.iter().map(|entry| u64::from(entry.comp_len)).sum();
            let unpacked: u64 = bin.iter().chain(next.first()).map(unpacked_len).sum();
            (
                packed >= binfmt::BIN_TARGET_BYTES,
                bin.len() == binfmt::MAX_GRAINS_PER_BIN as usize,
                unpacked > binfmt::BIN_UNPACKED_TARGET_BYTES,
            )
        })
        .collect()
}

/// The bin, shard, bin table, index, sheaf and signed-root digests and upload
/// order stay the same. The final hint is checked by sequence and a fixture
/// marker for its body.
///
/// The version has a parent with a bin of its own, and closes one bin for
/// each reason that [`binfmt::plan_bins`] has. Its objects are fixed, so a
/// change of these hashes is a change of what a publication uploads.
#[tokio::test]
async fn publication_bytes_are_unchanged() {
    let remote = FakeRemote::default();
    let mut source = FilledSource::default();
    let kept = folder(
        &source.objects,
        &[file(
            &source.objects,
            "kept",
            vec![piece(&source.objects, testkit::fill(0x415, 100_000))],
        )],
    );
    let base = folder(
        &source.objects,
        &[entry("kept", EntryKind::Dir { child: kept })],
    );
    publish(&remote, &source, base)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut base_puts = remote.take_puts();
    assert_eq!(bins_of(&remote, &base_puts).len(), 1);

    let packed = (1..=10)
        .map(|seed| piece(&source.objects, testkit::fill(seed, PIECE)))
        .collect();
    let many: Vec<_> = (0..70_000u32)
        .map(|i| {
            let bytes = format!("small file {i}").into_bytes();
            file(
                &source.objects,
                &format!("{i:05}"),
                vec![piece(&source.objects, bytes)],
            )
        })
        .collect();
    let unpacked = (0..130)
        .map(|byte| {
            let id = GrainId::of(&vec![byte; PIECE]);
            source.filled.insert(id, byte);
            manifest::GrainRef {
                id,
                unpacked_len: u32::try_from(PIECE).unwrap_or_else(|e| panic!("{e}")),
            }
        })
        .collect();
    let root = folder(
        &source.objects,
        &[
            file(&source.objects, "a", packed),
            entry(
                "b",
                EntryKind::Dir {
                    child: folder(&source.objects, &many),
                },
            ),
            file(&source.objects, "c", unpacked),
            entry("kept", EntryKind::Dir { child: kept }),
        ],
    );
    publish(&remote, &source, root)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut puts = remote.take_puts();

    let closed = closing_reasons(&bins_of(&remote, &puts), &source);
    assert_eq!(
        closed,
        [
            (true, false, false),
            (false, true, false),
            (false, false, true)
        ],
        "each reason must close a bin of its own"
    );

    // The hint comes last. The hashes are of everything before it.
    for (puts, seq) in [(&mut base_puts, 1), (&mut puts, 2)] {
        let hint = puts.pop().unwrap_or_else(|| panic!("no uploads"));
        assert_eq!(hint, format!("hint {seq} {}", GrainId::of(&[])));
    }
    let hash = |lines: &[String]| GrainId::of(lines.join("\n").as_bytes()).to_string();
    assert_eq!(
        (base_puts.len(), hash(&base_puts)),
        (
            6,
            "blake3:9207b5db200dab741b8d1a90e52e668ffa9abaa9953054b964a3ccb8c0c0744f".to_owned()
        )
    );
    assert_eq!(
        (puts.len(), hash(&puts)),
        (
            12,
            "blake3:fc92e8bcc54372b5307e3ae476140e43b6a67e42bf67de64f944bc0184ac3619".to_owned()
        )
    );
}

/// Ten random pieces of [`PIECE`] in one file: more than one bin holds.
fn two_bins(source: &FakeSource) -> (GrainId, GrainId) {
    let pieces: Vec<_> = (1..=10)
        .map(|seed| piece(source, testkit::fill(seed, PIECE)))
        .collect();
    let last = pieces.last().unwrap_or_else(|| panic!("no pieces")).id;
    let root = folder(source, &[file(source, "large", pieces)]);
    (root, last)
}

/// An object of a later bin is found missing or damaged before anything is
/// uploaded, and the newest version stays the newest.
#[tokio::test]
async fn a_bad_object_of_a_later_bin_stops_the_publication_before_any_upload() {
    let healthy = FakeRemote::default();
    let source = FakeSource::default();
    let (root, last) = two_bins(&source);
    publish(&healthy, &source, root)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let bins = bins_of(&healthy, &healthy.take_puts());
    assert_eq!(bins.len(), 2);
    assert!(bins[1].iter().any(|entry| entry.id == last));

    let (remote, before) = published_volume().await;
    remote.take_puts();
    let stored = source.get(&last).unwrap_or_else(|e| panic!("{e}"));
    let mut damaged = stored.clone();
    damaged[PIECE / 2] ^= 1;
    for bytes in [None, Some(damaged)] {
        source
            .objects
            .lock()
            .unwrap_or_else(|e| panic!("{e}"))
            .remove(&last);
        let missing = bytes.is_none();
        if let Some(bytes) = bytes {
            source.insert_raw(last, bytes);
        }
        let error = publish(&remote, &source, root)
            .await
            .expect_err("the last piece cannot be published");
        let named = match &error {
            PublishError::MissingObject { id } if missing => id,
            PublishError::Source(GrainSourceError::Corrupt(id)) if !missing => id,
            other => panic!("{other:?}"),
        };
        assert_eq!(*named, last);
        assert_eq!(remote.take_puts(), [""; 0]);
        assert_eq!(
            remote.max_seq(volume().as_str()).await.ok().flatten(),
            Some(before.doc.seq)
        );
    }

    source.insert_raw(last, stored);
    publish(&remote, &source, root)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
}

/// The resolve oracle runs over a SECOND implementation of the seams:
/// the same body that reads a real bucket resolves a volume that only
/// ever existed in `BTreeMap`s, all the way down to the grain bytes.
///
/// The depth is the point. An oracle that stopped at the metadata layer
/// — "the head decodes", or an object count — cannot see an object
/// uploaded in the wrong order, because the head still names ids that
/// still resolve. Only a full read-back through `get_bin_range` does.
#[tokio::test]
async fn the_oracle_resolves_a_publish_end_to_end_through_the_seam() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);

    let prepared = prepare_from_manifest(
        &remote,
        &source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    commit(&remote, prepared)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let mut objects: BTreeMap<GrainId, Vec<u8>> = BTreeMap::new();
    let mut sink = |id: GrainId, bytes: &[u8]| -> Result<(), String> {
        objects.insert(id, bytes.to_vec());
        Ok(())
    };
    let resolved = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut sink,
    )
    .await
    .unwrap_or_else(|e| panic!("a committed volume must resolve: {e}"));
    assert_eq!(resolved.seq, 1);
    assert_eq!(resolved.doc.manifest_root, manifest_root);
    assert_eq!(resolved.sheaf.manifest_root, manifest_root);
    // Every object came back through a range read, decompressed and
    // re-hashed — so the tree validates over REMOTE bytes only.
    let stats = validate_dir_tree(&manifest_root, &|id| objects.get(id).cloned())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, 33);
    assert_eq!(
        objects.keys().copied().collect::<Vec<GrainId>>(),
        resolved.entries.keys().copied().collect::<Vec<GrainId>>(),
        "every binmap entry must have been fetched"
    );
}

/// "Resolves completely" has to mean the HEAD'S TREE resolves, not
/// merely that every object the binmap happens to list came back.
///
/// A head naming a manifest root the binmap does not map is a volume
/// that cannot be read at all — and it is exactly the shape an ordering
/// defect produces, because the root is written last and names objects
/// an earlier step was supposed to have uploaded. An oracle that only
/// fetched the binmap's own entries would call this volume resolved: the
/// entries all fetch, the count is right, the head decodes.
#[tokio::test]
async fn a_head_naming_an_unmapped_manifest_root_does_not_resolve() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);

    let prepared = prepare_from_manifest(
        &remote,
        &source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    commit(&remote, prepared)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    // Seq 2: the same binmap, and a commit record that AGREES with the
    // head about which tree was published — an ordering defect leaves
    // the root and its sheaf consistent, and only the objects missing.
    // Reusing seq 1's sheaf would instead plant a second, different
    // defect and let the oracle refuse this volume without ever walking
    // the tree. The signature is now wrong, which the oracle does not
    // check and does not need to — this is a structural claim, not an
    // authenticity one.
    let resolved = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    let unmapped = GrainId::of(b"a manifest root the binmap never mapped");
    let mut sheaf = resolved.sheaf.clone();
    sheaf.manifest_root = unmapped;
    // A seq-2 sheaf chains to seq 1's. Cloning seq 1's record leaves it
    // parentless, which is a SECOND defect and not the one this test
    // names — a fixture broken two ways stops proving which break the
    // assertion caught.
    sheaf.parent = Some(resolved.doc.sheaf_head);
    let sheaf_bytes = sheaf::encode_sheaf(&sheaf).unwrap_or_else(|e| panic!("{e}"));
    let sheaf_head = GrainId::of(&sheaf_bytes);
    remote
        .put_meta(volume().as_str(), &sheaf_head, sheaf_bytes)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut doc = resolved.doc.clone();
    doc.seq = 2;
    doc.parent = Some(GrainId::of(&resolved.root_bytes));
    doc.epoch = 2;
    doc.manifest_root = unmapped;
    doc.sheaf_head = sheaf_head;
    let bytes = root::encode_root(&doc).unwrap_or_else(|e| panic!("{e}"));
    remote
        .put_root(volume().as_str(), 2, bytes)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let err = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a head whose tree is not there must not resolve");
    assert!(
        matches!(err, ResolveError::Tree { .. }),
        "expected a tree failure, got {err:?}"
    );
}

/// A manifest may declare a length its grain does not have, and nothing
/// below the oracle catches it. The encoder checks a file's `size`
/// against the sum of its declared lengths; the tree walk checks
/// declared lengths against a grain list's own cumulative bookkeeping.
/// Both are agreements AMONG manifest nodes. Neither consults the bytes,
/// because the walk fetches manifest nodes and an inline grain reference
/// is a leaf it never opens.
///
/// The oracle is the one place holding both the declaration and the
/// object, so it is the one place the disagreement is visible. Left
/// unchecked, every content address verifies, every decode succeeds, and
/// the resolution reports a file whose bytes are not there — a reader
/// assembling it lands on offsets the grain does not have.
#[tokio::test]
async fn a_grain_shorter_than_the_manifest_declares_does_not_resolve() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();

    // One byte of payload, declared as 8 MiB, with `size` set to match
    // the declaration — which is all the encoder compares it against.
    let declared = manifest::GRAIN_UNPACKED_MAX;
    let grain = source.put(b"x".to_vec());
    let entries = vec![manifest::DirEntry {
        name: manifest::Name::new(b"f".to_vec()).unwrap_or_else(|e| panic!("{e}")),
        kind: EntryKind::File {
            exec: false,
            size: u64::from(declared),
            grains: manifest::FileGrains::Inline(vec![manifest::GrainRef {
                id: grain,
                unpacked_len: declared,
            }]),
        },
    }];
    let leaf = manifest::encode_dir_leaf(&entries).unwrap_or_else(|e| panic!("{e}"));
    let manifest_root = source.put(leaf);

    // The honest publish path takes it: prepare and commit move grains
    // by id, and never compare a declared length to the bytes either.
    let prepared = prepare_from_manifest(
        &remote,
        &source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    commit(&remote, prepared)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let err = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a grain shorter than its declaration must not resolve");
    assert!(
        matches!(
            err,
            ResolveError::GrainLenMismatch { id, node, want, got }
                if id == grain && node == manifest_root && want == declared && got == 1
        ),
        "expected a grain-length mismatch, got {err:?}"
    );
}

/// A signature says who wrote a document, never what it belongs to —
/// which is why the root's volume and seq are cross-checked against the
/// key it was fetched from. The commit record needs the same treatment
/// for the same reason.
///
/// This sheaf is impeccable: correctly encoded, stored under the id its
/// own bytes hash to, named by the root that was fetched. It describes a
/// different published tree. Content addressing cannot tell the two
/// apart — it proves a document is intact, never that it belongs to the
/// document naming it — so without the cross-check the oracle reports a
/// complete resolution whose commit record is for another volume state.
#[tokio::test]
async fn a_sheaf_describing_a_different_tree_does_not_resolve() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);

    let prepared = prepare_from_manifest(
        &remote,
        &source,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    commit(&remote, prepared)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let resolved = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    // A valid commit record for a tree this root does not name.
    let other_tree = GrainId::of(b"a tree this root never published");
    let mut sheaf = resolved.sheaf.clone();
    sheaf.manifest_root = other_tree;
    // A seq-2 sheaf chains to seq 1's. Cloning seq 1's record leaves it
    // parentless, which is a SECOND defect and not the one this test
    // names — a fixture broken two ways stops proving which break the
    // assertion caught.
    sheaf.parent = Some(resolved.doc.sheaf_head);
    let sheaf_bytes = sheaf::encode_sheaf(&sheaf).unwrap_or_else(|e| panic!("{e}"));
    let sheaf_head = GrainId::of(&sheaf_bytes);
    remote
        .put_meta(volume().as_str(), &sheaf_head, sheaf_bytes)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    // Seq 2: the honest tree, the honest binmap, that commit record.
    let mut doc = resolved.doc.clone();
    doc.seq = 2;
    doc.parent = Some(GrainId::of(&resolved.root_bytes));
    doc.epoch = 2;
    doc.sheaf_head = sheaf_head;
    let bytes = root::encode_root(&doc).unwrap_or_else(|e| panic!("{e}"));
    remote
        .put_root(volume().as_str(), 2, bytes)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let err = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a sheaf describing another tree must not resolve");
    assert!(
        matches!(
            err,
            ResolveError::SheafTreeMismatch { root, sheaf }
                if root == manifest_root && sheaf == other_tree
        ),
        "expected a sheaf/root tree mismatch, got {err:?}"
    );
}

/// A volume with no head is an OUTCOME, not a panic — and it is the
/// common one under a crash sweep, where most crash points leave the
/// head unchanged. The helper this oracle replaces panicked here, which
/// is why it could not express "resolves completely or has no head" at
/// all.
#[tokio::test]
async fn a_volume_with_no_head_resolves_to_no_head_rather_than_panicking() {
    let remote = FakeRemote::default();
    assert!(
        matches!(
            resolve_head(
                &remote,
                volume().as_str(),
                &head_ctx(),
                None,
                ResolveTarget::WholeTree,
                &mut |_, _| Ok(())
            )
            .await,
            Err(ResolveError::NoHead)
        ),
        "an unpublished volume must resolve to NoHead"
    );
    assert!(
        matches!(
            resolve_at(
                &remote,
                volume().as_str(),
                7,
                None,
                ResolveTarget::WholeTree,
                &mut |_, _| Ok(())
            )
            .await,
            Err(ResolveError::NoHead)
        ),
        "an absent seq must resolve to NoHead"
    );
}

/// A root's `parent` is a CLAIM about ancestry, and an intact root
/// makes it just as convincingly as a forged one — the id is inside the
/// signed prefix, so it is well-formed either way, and every other check
/// the oracle runs is confined to a single seq. Nothing but a comparison
/// against the root actually stored below can tell the two apart.
///
/// Left unchecked, a volume whose history is a fabrication
/// resolves `Ok`, which is what "resolves completely" would then
/// mean to a grain server ingesting a chain it did not write.
#[tokio::test]
async fn a_root_naming_a_fabricated_parent_does_not_resolve() {
    let (remote, view1) = published_volume().await;

    let mut draft = Draft::after(&link(&view1));
    draft.doc.parent = Some(GrainId::of(b"a root this volume never published"));
    draft.store(&remote).await;

    let err = resolve_at(
        &remote,
        volume().as_str(),
        2,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a root naming a parent that is not there must not resolve");
    assert!(
        matches!(
            err,
            ResolveError::ParentMismatch { seq: 2, expected, .. }
                if expected == GrainId::of(&view1.root_bytes)
        ),
        "expected a parent mismatch naming seq 1's root, got {err:?}"
    );
}

/// The commit chain forking underneath an intact ROOT chain. Every root
/// links correctly, every object is present and hashes, and the sheaf at
/// seq 2 descends from a commit record this volume never published — so
/// the history the sheaf chain tells and the history the roots tell are
/// different histories.
///
/// The root-parent check above cannot see it: it never opens the sheaf.
/// The within-seq `SheafTreeMismatch` cannot either: this sheaf names
/// the right tree.
#[tokio::test]
async fn a_sheaf_chain_fork_does_not_resolve() {
    let (remote, view1) = published_volume().await;

    let mut draft = Draft::after(&link(&view1));
    draft.sheaf.parent = Some(GrainId::of(b"a commit record on another chain"));
    draft.store(&remote).await;

    let err = resolve_at(
        &remote,
        volume().as_str(),
        2,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a sheaf descending from another chain must not resolve");
    assert!(
        matches!(
            err,
            ResolveError::SheafChainMismatch { seq: 2, expected, .. }
                if expected == Some(view1.doc.sheaf_head)
        ),
        "expected a sheaf-chain mismatch against seq 1's sheaf head, got {err:?}"
    );
}

/// A truncated chain is a BROKEN volume and must never classify as an
/// empty one. The distinction is the whole reason `ChainBroken` exists
/// as its own variant: a sweep asserts "resolves completely **or** has
/// no head", so a missing ancestor reported as `NoHead` would be read as
/// the legitimate unpublished state and PASS that property — with two
/// published seqs sitting in the bucket.
#[tokio::test]
async fn a_missing_ancestor_is_chain_broken_and_never_no_head() {
    let (remote, view1) = published_volume().await;
    let l2 = Draft::after(&link(&view1)).store(&remote).await;
    Draft::after(&l2).store(&remote).await;

    remote.remove_root(volume().as_str(), 1);

    let err = resolve_at(
        &remote,
        volume().as_str(),
        3,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a chain missing an ancestor must not resolve");
    assert!(
        matches!(err, ResolveError::ChainBroken { seq: 1 }),
        "expected the absent ancestor to be named, got {err:?}"
    );
    assert!(
        !matches!(err, ResolveError::NoHead),
        "a truncated chain is broken, not headless: {err:?}"
    );
}

/// What makes "full walk" a claim rather than a hope. The chain is three
/// links long and the break is in the OLDEST one — a walk that checked
/// only the newest link, or only the link below the head, passes this
/// test's setup and reports a volume whose earliest commit descends from
/// nothing this volume published.
///
/// Everything above the break chains correctly, so the error's `seq` is
/// also the assertion that the walk got all the way down before it
/// stopped.
#[tokio::test]
async fn the_chain_walk_reaches_the_oldest_link() {
    let (remote, view1) = published_volume().await;
    let mut broken = Draft::after(&link(&view1));
    broken.sheaf.parent = Some(GrainId::of(b"a commit record on another chain"));
    let l2 = broken.store(&remote).await;
    Draft::after(&l2).store(&remote).await;

    let err = resolve_at(
        &remote,
        volume().as_str(),
        3,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a break at the oldest link must not resolve");
    assert!(
        matches!(
            err,
            ResolveError::SheafChainMismatch { seq: 2, expected, .. }
                if expected == Some(view1.doc.sheaf_head)
        ),
        "expected the walk to reach seq 2's link, got {err:?}"
    );
}

/// The base of the chain. A first commit is parentless by definition
/// (`SheafDoc::parent` — "`None` only for a volume's first commit"), and
/// nothing below the oracle enforces it: the sheaf format accepts a
/// parent at any position, and the ROOT decoder's parent/seq cross-rule
/// covers only the root's own parent, never the sheaf's.
///
/// Without this check the walk terminates one link early on every
/// volume, and a chain whose seq-1 commit claims a predecessor —
/// history spliced onto a volume that has none — resolves `Ok`.
#[tokio::test]
async fn a_first_commit_sheaf_must_be_parentless() {
    let (remote, view1) = published_volume().await;

    let draft = Draft {
        doc: view1.doc.clone(),
        sheaf: sheaf::SheafDoc {
            parent: Some(GrainId::of(b"a commit before the first commit")),
            ..view1.sheaf.clone()
        },
    };
    // Replace, rather than extend: `put_root` is put-if-absent.
    remote.remove_root(volume().as_str(), 1);
    draft.store(&remote).await;

    let err = resolve_at(
        &remote,
        volume().as_str(),
        1,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a first commit claiming a predecessor must not resolve");
    assert!(
        matches!(
            err,
            ResolveError::SheafChainMismatch {
                seq: 1,
                expected: None,
                ..
            }
        ),
        "expected seq 1's sheaf to be required parentless, got {err:?}"
    );
}

/// The positive control the four tests above are worthless without: a
/// chain that is correct at every link resolves at EVERY seq, including
/// the head whose walk covers all three links.
///
/// A walk that refused something legitimate would leave every one of
/// them passing — they only ever assert that a resolution failed.
#[tokio::test]
async fn a_correct_three_link_chain_resolves_at_every_seq() {
    let (remote, view1) = published_volume().await;
    let l2 = Draft::after(&link(&view1)).store(&remote).await;
    Draft::after(&l2).store(&remote).await;

    for seq in 1..=3u64 {
        let view = resolve_at(
            &remote,
            volume().as_str(),
            seq,
            None,
            ResolveTarget::WholeTree,
            &mut |_, _| Ok(()),
        )
        .await
        .unwrap_or_else(|e| panic!("a correctly chained volume must resolve at seq {seq}: {e}"));
        assert_eq!(view.seq, seq);
    }
}

/// A head-only reader's behaviour, pinned: the signers of a head's
/// ancestors are never checked, and the signer of a root that is itself the
/// head of a resolve always is. Seq 1 is signed only by K1, seq 2 only by
/// K2 and seq 3 by K3. A reader trusting K3 alone resolves seq 3, by seq and
/// by head discovery, walking the chain through the K1 and K2 roots, because
/// the head's signature covers the parent id and the walk binds each
/// ancestor by content. The same reader resolving seq 1 or seq 2 as the head
/// refuses each with `UnknownSigner`, since the signature is checked on
/// whichever root is the head. Trusting K1 or K2 alone refuses seq 3 the
/// same way, so the pass is not an unverified read in disguise.
#[tokio::test]
async fn a_head_only_reader_ignores_the_signers_of_ancestors() {
    let (k1, k2, k3) = (
        key(),
        SigningKey::from_seed(&[8_u8; 32]),
        SigningKey::from_seed(&[9_u8; 32]),
    );
    let (k2, k3) = (
        k2.unwrap_or_else(|e| panic!("{e}")),
        k3.unwrap_or_else(|e| panic!("{e}")),
    );
    // `published_volume` signs seq 1 with `key()`, which is K1.
    let (remote, view1) = published_volume().await;
    let l2 = Draft::after(&link(&view1))
        .store_signed_by(&remote, Some(&k2))
        .await;
    Draft::after(&l2).store_signed_by(&remote, Some(&k3)).await;

    let reader = anchor(k3.public_key());
    let by_seq = resolve_at_verified(
        &remote,
        volume().as_str(),
        3,
        &reader,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("a head signed by the trusted key must resolve: {e}"));
    assert_eq!(by_seq.seq, 3);
    let by_head = resolve_head_verified(
        &remote,
        volume().as_str(),
        &reader,
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("head discovery must resolve the same chain: {e}"));
    assert_eq!(by_head.seq, 3);

    for ancestor_seq in [1_u64, 2] {
        let err = resolve_at_verified(
            &remote,
            volume().as_str(),
            ancestor_seq,
            &reader,
            None,
            ResolveTarget::WholeTree,
            &mut |_, _| Ok(()),
        )
        .await
        .expect_err(
            "an ancestor is refused when it is itself the head and its signer is untrusted",
        );
        assert!(
            matches!(err, ResolveError::UnknownSigner { seq } if seq == ancestor_seq),
            "the K3-only reader resolving seq {ancestor_seq} as the head: expected \
             UnknownSigner, got {err:?}"
        );
    }

    for (name, untrusted) in [("K1", &k1), ("K2", &k2)] {
        let err = resolve_at_verified(
            &remote,
            volume().as_str(),
            3,
            &anchor(untrusted.public_key()),
            None,
            ResolveTarget::WholeTree,
            &mut |_, _| Ok(()),
        )
        .await
        .expect_err("a head signed by nobody the reader trusts must not resolve");
        assert!(
            matches!(err, ResolveError::UnknownSigner { seq: 3 }),
            "trusting {name} alone: expected the head's signer to be refused, got {err:?}"
        );
    }
}

// ------------------------------------------------------------- scratch dir

/// Test-only scratch dir for `Cache::open`'s disk-backed structures:
/// unique per test, removed on drop.
struct ScratchDir(PathBuf);

impl ScratchDir {
    #[expect(
        clippy::disallowed_methods,
        reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
    )]
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "granary-seam-drivable-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .unwrap_or_else(|e| panic!("{e}"));
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cache_origin() -> CacheOrigin {
    CacheOrigin {
        endpoint_url: "https://example.invalid/".to_owned(),
        pin_set_digest: [0x22; 32],
        root_key_id: None,
    }
}

// A warm resolve can persist its anchor but skip the root and objects when
// the host is below the free-space watermark. The receipt test needs both.
struct FixedFreeSpace;

impl FreeSpace for FixedFreeSpace {
    fn free_space(&self) -> std::io::Result<FreeSpaceInfo> {
        Ok(FreeSpaceInfo {
            free_bytes: 8 << 30,
            capacity_bytes: 16 << 30,
        })
    }
}

fn fresh_cache(dir: &ScratchDir) -> Cache {
    Cache::open(&dir.0, 1024 * 1024 * 1024, &cache_origin()).unwrap_or_else(|e| panic!("{e}"))
}

fn fresh_cache_with_room(dir: &ScratchDir) -> Cache {
    Cache::open_with_free_space(
        &dir.0,
        1024 * 1024 * 1024,
        &cache_origin(),
        Box::new(FixedFreeSpace),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

/// Both `cache.put_root_bytes` call sites — the head's, at
/// `resolve_at_verified`'s own tail once the whole resolve verifies, and
/// the ancestor's, inside `check_chain`'s loop over every seq below the
/// head — must independently fire. A seq-2 chain resolved once with a
/// cache present leaves BOTH seqs readable straight back out of the
/// cache, with no further wire call: `Cache::get_root_bytes` is a plain,
/// synchronous, disk-backed lookup, never a network read, so reading it
/// twice here proves the write happened rather than proving anything
/// about a second resolve.
///
/// Two independent assertions, one per write site, so dropping EITHER
/// call (two distinct mutants) is caught: dropping the head's write
/// leaves seq 2 absent while seq 1 (written by `check_chain`) still
/// shows; dropping the ancestor's write leaves seq 1 absent while seq 2
/// (written by the caller) still shows.
#[tokio::test]
async fn a_cached_chain_serves_head_and_ancestor_roots() {
    let (remote, view1) = published_volume().await;
    let l2 = Draft::after(&link(&view1)).store(&remote).await;

    let scratch = ScratchDir::new();
    let mut cache = fresh_cache(&scratch);

    resolve_at(
        &remote,
        volume().as_str(),
        2,
        Some(&mut cache),
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("a correctly chained volume must resolve: {e}"));

    assert_eq!(
        cache.get_root_bytes(&volume(), 2),
        Some(l2.root_bytes.clone()),
        "the HEAD's root bytes must be written to the cache once the whole \
         resolve verifies"
    );
    assert_eq!(
        cache.get_root_bytes(&volume(), 1),
        Some(view1.root_bytes.clone()),
        "the ANCESTOR's root bytes must be written to the cache by \
         check_chain's own walk, independently of the head's write"
    );
}

/// `check_chain` runs LAST among the validation checks and BEFORE
/// emission (`resolve.rs`'s module doc, `resolve_at_verified`'s own
/// comment at the call site) — the one step that reaches an external
/// consumer must never run before the whole history, ancestor chain
/// included, has verified. A counting sink over the SAME missing-
/// ancestor fixture `a_missing_ancestor_is_chain_broken_and_never_no_head`
/// uses proves it: zero bytes may reach the sink before `ChainBroken`
/// surfaces, whether tree-structure bytes (a `WholeTree` target also
/// emits every structure node) or content grains.
#[tokio::test]
async fn a_broken_ancestor_emits_nothing() {
    let (remote, view1) = published_volume().await;
    let l2 = Draft::after(&link(&view1)).store(&remote).await;
    Draft::after(&l2).store(&remote).await;

    remote.remove_root(volume().as_str(), 1);

    let mut sink_bytes: usize = 0;
    let err = resolve_at(
        &remote,
        volume().as_str(),
        3,
        None,
        ResolveTarget::WholeTree,
        &mut |_, bytes| {
            sink_bytes += bytes.len();
            Ok(())
        },
    )
    .await
    .expect_err("a chain missing an ancestor must not resolve");
    assert!(
        matches!(err, ResolveError::ChainBroken { seq: 1 }),
        "expected the absent ancestor to be named, got {err:?}"
    );
    assert_eq!(
        sink_bytes, 0,
        "no bytes — structure or content — may reach the sink before the \
         ancestor chain is verified"
    );
}

/// What a reader with a configured root key does, and what it
/// does NOT do.
///
/// **Four states, and the middle two are the ones a rejection-only suite
/// cannot separate.** A root signed by the configured key resolves; a
/// root signed by SOMEBODY ELSE is `UnknownSigner` — the slot is not
/// there to check, which is a different fact from a check that failed;
/// the configured key's own slot with one byte of signature flipped is
/// `BadSignature`; and the unverified anchor reads the very same
/// mutated volume without complaint, which is what proves the refusals
/// above came from the verifier rather than from the oracle's own
/// structural checks.
///
/// **The anchor is CONSTRUCTED, not chosen per call.** `resolve_at` is
/// the `unverified()` wrapper and nothing else, so there is no call
/// shape that skips a configured verifier — the last assertion here
/// names that wrapper explicitly so a future overload cannot quietly
/// make the anchor an argument again.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one signer/anchor fixture checked through five distinct resolve calls in turn \
              (trusted, stranger, flipped signature, unverified, plain) — splitting the arms \
              loses the shared fixture each one is checked against, and the sink/target \
              params padded every call by three lines"
)]
async fn resolve_at_verified_accepts_the_configured_signer_and_rejects_a_stranger() {
    let (remote, view1) = published_volume().await;
    let trusted = anchor(key().public_key());
    assert!(
        trusted.is_verifying(),
        "a configured anchor must actually check something"
    );

    let view = resolve_at_verified(
        &remote,
        volume().as_str(),
        1,
        &trusted,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the volume's own signer must verify: {e}"));
    assert_eq!(view.seq, 1);
    let head = resolve_head_verified(
        &remote,
        volume().as_str(),
        &trusted,
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the head path must verify the same way: {e}"));
    assert_eq!(head.seq, 1);

    let stranger = SigningKey::from_seed(&[9_u8; 32]).unwrap_or_else(|e| panic!("{e}"));
    let stranger_anchor = anchor(stranger.public_key());
    let err = resolve_at_verified(
        &remote,
        volume().as_str(),
        1,
        &stranger_anchor,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a root no configured key signed must not resolve");
    assert!(
        matches!(err, ResolveError::UnknownSigner { seq: 1 }),
        "expected the absent slot to be named, got {err:?}"
    );

    // The configured key's OWN slot, one signature byte flipped: the
    // key_id still matches, so this reaches the crypto call the row
    // above never gets to.
    let mut mutated = view1.root_bytes.clone();
    if let Some(byte) = mutated.last_mut() {
        *byte ^= 0x01;
    }
    assert_ne!(mutated, view1.root_bytes, "the flip must change the bytes");
    remote.remove_root(volume().as_str(), 1);
    remote
        .put_root(volume().as_str(), 1, mutated)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let err = resolve_at_verified(
        &remote,
        volume().as_str(),
        1,
        &trusted,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a flipped signature must not resolve");
    assert!(
        matches!(err, ResolveError::BadSignature { seq: 1 }),
        "expected the failed check to be named, got {err:?}"
    );

    // The SAME store, read with no anchor: still a structurally whole
    // volume. Without this the two refusals above would be consistent
    // with an oracle that simply stopped resolving this store at all.
    let unverified = resolve_at_verified(
        &remote,
        volume().as_str(),
        1,
        &RootVerifier::unverified(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the unverified anchor reads the same volume: {e}"));
    assert_eq!(unverified.seq, 1);
    let plain = resolve_at(
        &remote,
        volume().as_str(),
        1,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("`resolve_at` is the unverified wrapper: {e}"));
    assert_eq!(plain.seq, 1);
    let plain_head = resolve_head(
        &remote,
        volume().as_str(),
        &head_ctx(),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("`resolve_head` is the unverified wrapper: {e}"));
    assert_eq!(plain_head.seq, 1);
}

/// **The all-zero public key is a FAIL-OPEN SENTINEL, and this
/// row is the forgery a zeroed anchor admits.**
///
/// `granary_net::pin::PinnedServerVerifier::new` refuses the all-zero
/// DIGEST for a stated reason — it "is exactly what an unset, zeroed
/// configuration field looks like — so accepting it is how a fail-open
/// default reaches production". The signing-key counterpart to the TLS pin
/// shipped without the mirror, and here the consequence is sharper than
/// a dead anchor.
///
/// **A zeroed key does not refuse everything; it accepts forgeries.**
/// The all-zero encoding decodes `y = 0`, so `x² = -1`, which has a
/// root in `F_p` — a VALID curve point, of ORDER 4. Under RFC 8032's
/// non-cofactored verification `[S]B = R + [h]A`, an all-zero signature
/// reads `identity = R + [h]A` with both terms inside that order-4
/// subgroup, which holds for roughly one message in four. The forged
/// root below carries ONE slot: the publicly computable `key_id`
/// `SHA256(32 zero bytes)`, and sixty-four zero bytes as the signature.
/// No private key exists for it, and none was used to build it.
///
/// **The fixture is a MEASURED forgery, not a hoped-for one.** One root
/// in four is not all of them, so a fixture landing in the other three
/// quarters would assert nothing while still looking like this test —
/// which is why the `crypto::verify` line below is an ASSERTION and not
/// a comment. It fails loudly if a change to the published fixture
/// moves the signed prefix off an accepting one, rather than leaving
/// this row quietly proving nothing.
///
/// **Measured before the guard existed**, on this exact fixture:
/// `resolve_at_verified` under `trusting([0u8; 32])` returned
/// `Ok(seq 1)` — a volume resolved completely off a root nobody signed.
/// The guard is what makes that anchor unconstructible.
#[tokio::test]
async fn the_all_zero_root_key_is_refused_and_the_forgery_it_admits_is_real() {
    let (remote, view1) = published_volume().await;
    let zero_key = [0_u8; 32];

    // The slot a forger writes. `key_id` here is public arithmetic over
    // public bytes — pinned as a literal so this row states the value an
    // operator's zeroed field files itself under, rather than deriving
    // both sides of the comparison from one call.
    let forged_key_id = crypto::key_id(&zero_key);
    assert_eq!(
        hex32(&forged_key_id),
        "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
        "SHA-256 of thirty-two zero bytes is a public constant; addressing \
         the slot costs a forger nothing"
    );
    let forged = root::encode_root(&root::RootDoc {
        sigs: vec![root::RootSig {
            key_id: forged_key_id,
            sig: [0_u8; 64],
        }],
        ..view1.doc.clone()
    })
    .unwrap_or_else(|e| panic!("{e}"));

    // THE EVIDENCE. Not "a zero signature might verify" — this one does,
    // over these exact bytes, at the crypto layer, with the all-zero
    // public key. Everything below is only meaningful because of it.
    let prefix = root::signed_prefix(&forged).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        crypto::verify(&zero_key, prefix, &[0_u8; 64]),
        Ok(()),
        "this fixture is supposed to BE a working forgery; if the zero \
         signature no longer verifies over it, the prefix moved into the \
         three-quarters where it would not have and this row proves nothing"
    );

    // The forged root REPLACES the honest one. The unverified anchor
    // still resolves the volume completely, so every refusal below is
    // the anchor's doing rather than a store this test broke.
    remote.remove_root(volume().as_str(), 1);
    remote
        .put_root(volume().as_str(), 1, forged)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let carried = resolve_at(
        &remote,
        volume().as_str(),
        1,
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .unwrap_or_else(|e| panic!("the forged root is structurally whole: {e}"));
    assert_eq!(carried.seq, 1);

    // THE GUARD. The only anchor whose `key_id` matches that slot cannot
    // be built, so no call shape reaches `resolve_at_verified` with it.
    assert!(
        matches!(RootVerifier::trusting(zero_key), Err(AnchorError::ZeroKey)),
        "a zeroed configuration field must not become a trust anchor"
    );

    // And the honest anchor names the forged slot for what it is.
    let err = resolve_at_verified(
        &remote,
        volume().as_str(),
        1,
        &anchor(key().public_key()),
        None,
        ResolveTarget::WholeTree,
        &mut |_, _| Ok(()),
    )
    .await
    .expect_err("a root the configured key did not sign must not resolve");
    assert!(
        matches!(err, ResolveError::UnknownSigner { seq: 1 }),
        "expected the absent slot to be named, got {err:?}"
    );
}

/// **The READER's slot match compares all thirty-two `key_id` bytes.**
///
/// `granary_core::root` carries the ENCODER-side sibling —
/// `encoder_accepts_key_ids_sharing_every_byte_but_the_last`, whose note
/// records that narrowing that scan to `key_id[0]` left 231/231 green
/// until the test existed. The reader half is the key-id lookup inside
/// `granary_store::crypto::check_head` (`TrustedKeys`'s slot match); this
/// row drives it through the reader, so narrowing that compare to
/// `key_id[0]` turns it red.
///
/// **It matters because `key_id` is NOT signed.** `signed_prefix` stops
/// before the signature section, so the slot's `key_id` is attacker- or
/// corruption-writable on a root whose signature is otherwise perfect,
/// and a narrowed compare is wrong in both directions:
///
/// - **DENIAL.** A garbage first slot the narrowed compare matches is
///   the slot that gets verified, and it does not verify, so a correctly
///   signed root reads as `BadSignature`.
/// - **ACCEPTANCE.** Rewriting a signed root's slot `key_id` leaves the
///   signature verifying under the configured key, so a narrowed reader
///   accepts a slot addressed to a key it does not hold — which the full
///   compare refuses as `UnknownSigner`.
///
/// **EVERY BYTE POSITION, not a favourite one.** A row that only flipped
/// the last byte would pass a compare that read `key_id[31]` alone, and
/// one that only flipped the first would pass a compare that read
/// `key_id[0]` — the hole is not closed by picking a different single
/// byte, it is closed by covering all of them. Each iteration below
/// differs from the anchor's `key_id` in EXACTLY ONE position, so any
/// compare that omits position `i` matches the decoy at `i` and goes
/// red. That makes this exhaustive against every proper subset of the
/// thirty-two bytes, which is the whole accept set a narrowing can
/// choose from. Sixty-four resolutions, tens of milliseconds.
#[tokio::test]
async fn the_reader_matches_every_byte_of_a_key_id() {
    let (remote, view1) = published_volume().await;
    let trusted = anchor(key().public_key());
    let honest = *view1
        .doc
        .sigs
        .first()
        .unwrap_or_else(|| panic!("a published root carries its signer's slot"));
    assert_eq!(
        honest.key_id,
        key().key_id(),
        "the fixture's slot must be the configured key's, or neither arm \
         below is about the compare"
    );

    for at in 0..honest.key_id.len() {
        // ARM 1 — DENIAL. A decoy differing at exactly `at`, placed
        // FIRST so a compare omitting `at` returns it from `find`,
        // carrying a signature that does not verify. The anchor's own
        // slot follows, untouched.
        let mut decoy = honest;
        decoy.key_id[at] ^= 0x01;
        decoy.sig[0] ^= 0x01;
        assert_eq!(
            decoy
                .key_id
                .iter()
                .zip(honest.key_id.iter())
                .filter(|(d, h)| d != h)
                .count(),
            1,
            "the decoy must differ in exactly one position, not {at} and others"
        );
        let two_slots = root::encode_root(&root::RootDoc {
            sigs: vec![decoy, honest],
            ..view1.doc.clone()
        })
        .unwrap_or_else(|e| panic!("{e}"));
        remote.remove_root(volume().as_str(), 1);
        remote
            .put_root(volume().as_str(), 1, two_slots)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let view = resolve_at_verified(
            &remote,
            volume().as_str(),
            1,
            &trusted,
            None,
            ResolveTarget::WholeTree,
            &mut |_, _| Ok(()),
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "byte {at}: the configured key's own slot is in this root; a \
                     compare that skipped byte {at} would have taken the decoy \
                     instead: {e}"
            )
        });
        assert_eq!(view.seq, 1);

        // ARM 2 — ACCEPTANCE. One slot, the REAL signature, and a
        // `key_id` rewritten at exactly `at`. `key_id` is outside the
        // signed prefix, so the signature still verifies — the only
        // thing between this root and a reader is the compare.
        let mut relabelled = honest;
        relabelled.key_id[at] ^= 0x01;
        let mislabelled = root::encode_root(&root::RootDoc {
            sigs: vec![relabelled],
            ..view1.doc.clone()
        })
        .unwrap_or_else(|e| panic!("{e}"));
        let prefix = root::signed_prefix(&mislabelled).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            crypto::verify(key().public_key(), prefix, &relabelled.sig),
            Ok(()),
            "byte {at}: the rewrite must leave the signature VALID, or this \
             arm is the BadSignature row rather than the compare's"
        );
        remote.remove_root(volume().as_str(), 1);
        remote
            .put_root(volume().as_str(), 1, mislabelled)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let err = match resolve_at_verified(
            &remote,
            volume().as_str(),
            1,
            &trusted,
            None,
            ResolveTarget::WholeTree,
            &mut |_, _| Ok(()),
        )
        .await
        {
            Ok(view) => panic!(
                "byte {at}: a slot addressed to a key_id this reader does not \
                 hold resolved anyway, at seq {}",
                view.seq
            ),
            Err(err) => err,
        };
        assert!(
            matches!(err, ResolveError::UnknownSigner { seq: 1 }),
            "byte {at}: expected the slot to be unmatched, got {err:?}"
        );
    }
}

/// **Authenticating the whole chain rests on `parent` being INSIDE the signed
/// prefix — this is the runnable half of a claim that was only prose.**
///
/// `granary_store::crypto::check_head` and `check_chain` both rest on ONE
/// signature authenticating the whole history, because `check_chain` binds
/// each ancestor to its child by `GrainId::of(&parent_bytes)` against a
/// `parent` field the head's signature covers. Both would
/// go on working after a format change that moved the signature
/// boundary above `parent`: the chain would quietly stop being
/// authenticated and every existing row would stay green, because no
/// row anywhere asserts where that boundary sits relative to `parent`.
///
/// A thirty-three-byte pattern (presence byte plus the id) is not
/// something a two-hundred-and-fifty-six-byte prefix carries by
/// coincidence, so a containment search is a sound instrument here and
/// needs no offset arithmetic duplicated out of `granary_core::root`.
#[tokio::test]
async fn a_roots_parent_is_covered_by_its_own_signature() {
    let (remote, view1) = published_volume().await;
    let l2 = Draft::after(&link(&view1)).store(&remote).await;
    let parent = l2
        .doc
        .parent
        .unwrap_or_else(|| panic!("a seq-2 root names its parent"));
    assert_eq!(
        parent,
        GrainId::of(&view1.root_bytes),
        "the fixture must chain by PREIMAGE over the stored ancestor bytes, \
         or this row is not about the property check_chain relies on"
    );

    let prefix = root::signed_prefix(&l2.root_bytes).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        prefix.len() < l2.root_bytes.len(),
        "the signed prefix must be a STRICT prefix, or `inside it` is vacuous"
    );
    let encoded = parent.to_bytes();
    assert!(
        prefix.windows(encoded.len()).any(|w| w == encoded),
        "the parent id is outside the signed prefix, so a root's claim about \
         its own ancestry is unsigned — and the head's single signature then \
         authenticates the head alone, not the chain (see \
         `check_chain`)"
    );
}

/// The dyn-compatibility `GrainSource`'s docs promise is only real if
/// consumers write `+ ?Sized`. This is the assertion that keeps it true.
#[tokio::test]
async fn the_local_seam_is_reachable_through_dyn() {
    let remote = FakeRemote::default();
    let source = FakeSource::default();
    let manifest_root = seed_tree(&source);
    let dynamic: &dyn GrainSource = &source;

    let prepared = prepare_from_manifest(
        &remote,
        dynamic,
        manifest_root,
        granary_client::HarvestStats::default(),
        &volume(),
        &key(),
        &identity(),
        now(),
        Policy::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(prepared.seq(), 1);
}

/// What happens to the object that a [`ChangingSource`] changes.
#[derive(Debug, Clone, Copy)]
enum Change {
    Gone,
    Damaged,
    /// The store hands out the damaged bytes without checking them.
    Unchecked,
    /// The store cannot be read, which says nothing about the object.
    Unreadable,
}

/// A store in which one object changes once the first bin is uploaded.
struct ChangingSource<'a> {
    objects: &'a FakeSource,
    remote: &'a FakeRemote,
    changed: GrainId,
    change: Change,
}

impl GrainSource for ChangingSource<'_> {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        let mut bytes = self.objects.get(id)?;
        let uploading = !self
            .remote
            .puts
            .lock()
            .unwrap_or_else(|e| panic!("{e}"))
            .is_empty();
        if !uploading || *id != self.changed {
            return Ok(bytes);
        }
        match self.change {
            Change::Gone => Err(GrainSourceError::Missing(*id)),
            Change::Damaged => Err(GrainSourceError::Corrupt(*id)),
            Change::Unreadable => Err(GrainSourceError::Backend("disk".to_owned())),
            Change::Unchecked => {
                *bytes.last_mut().unwrap_or_else(|| panic!("no bytes")) ^= 1;
                Ok(bytes)
            }
        }
    }

    fn has(&self, id: &GrainId) -> bool {
        self.objects.has(id)
    }
}

/// An object of the second bin changes after the first bin is stored. Nothing
/// more is uploaded, and the next run publishes the same bytes as a run that
/// was not disturbed.
#[tokio::test]
async fn an_object_that_changes_between_two_bins_is_never_published() {
    let undisturbed = FakeRemote::default();
    let source = FakeSource::default();
    let (root, last) = two_bins(&source);
    publish(&undisturbed, &source, root)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let puts = undisturbed.take_puts();
    assert!(puts[1].starts_with("bin "), "{puts:?}");

    for change in [
        Change::Gone,
        Change::Damaged,
        Change::Unchecked,
        Change::Unreadable,
    ] {
        let remote = FakeRemote::default();
        let changing = ChangingSource {
            objects: &source,
            remote: &remote,
            changed: last,
            change,
        };
        let error = publish(&remote, &changing, root)
            .await
            .expect_err("the second bin cannot be packed");
        let expected = match change {
            Change::Unreadable => {
                matches!(&error, PublishError::Source(GrainSourceError::Backend(why)) if why == "disk")
            }
            _ => matches!(error, PublishError::LocalObjectChanged { id } if id == last),
        };
        assert!(expected, "{change:?}: {error:?}");
        assert_eq!(remote.take_puts(), puts[..1], "{change:?}");
        assert!(matches!(remote.max_seq(volume().as_str()).await, Ok(None)));

        let summary = publish(&remote, &source, root)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((summary.bins_planned, summary.bins_uploaded), (2, 1));
        assert_eq!(remote.take_puts(), puts, "{change:?}");
    }
}
