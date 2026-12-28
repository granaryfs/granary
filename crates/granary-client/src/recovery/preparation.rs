// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthorityTransport, PublicationJournal, RecoveredObjects, RecoveryError, RecoveryParts,
};
use crate::{
    OwnedCandidate, Policy, PublishError,
    publish::{self, AcceptedManifest, RemoteState},
};
use granary_core::{
    encoding::{self, ObjectType},
    grainsource::{GrainSource, GrainSourceError},
    hash::GrainId,
    history_point::{HistoryBinding, HistoryPoint},
    identity::WriterIdentity,
    manifest::{self, EntryKind, FileGrains},
    retained_submission::{FrozenIntent, Scope},
    root::{self, VolumeName},
    sheaf,
};
use granary_store::{
    codec::GrainCodec,
    crypto::{self, TrustedKeys},
};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::time::Duration;

/// The minimum pause before another ancestor save. The head is saved separately.
const HISTORY_SAVE_INTERVAL: Duration = Duration::from_secs(1);
/// Ancestor saves are spaced by at least this multiple of the preceding save's
/// duration so repeated saves use less of the attempt's time.
const HISTORY_SAVE_SHARE: u32 = 10;

/// A head, ancestry, sheaf chain and binmap verified with publisher trust.
/// Private fields keep unverified diagnostics out of preparation.
#[derive(Debug)]
pub(super) struct VerifiedBase {
    volume: VolumeName,
    state: RemoteState,
    head: Vec<u8>,
}

impl VerifiedBase {
    pub(super) fn into_state(self) -> RemoteState {
        self.state
    }

    /// Returns the authenticated head bytes and the state derived from them.
    pub(super) fn into_head(self) -> (Vec<u8>, RemoteState) {
        (self.head, self.state)
    }
    #[must_use]
    pub(super) fn target_seq(&self) -> u64 {
        self.state.seq
    }
}

/// The only version a publication may start from, or `None` for an empty volume.
#[derive(Debug, Clone, Copy)]
pub(super) struct RequiredParent(pub(super) Option<GrainId>);

/// Numbered verification may constrain the parent; recovery can resume from cached history.
#[derive(Debug, Clone, Copy)]
pub(super) enum BaseHistory {
    Numbered(Option<RequiredParent>),
    Cached,
}

/// Verifies the current publish base and its history. The head's signature
/// and sheaf are always checked. To resume from an older saved version, the
/// check matches its root against the saved hash, skips its sheaf and all
/// earlier versions, and checks the links to the head. If a parent is required,
/// check it before loading the binmap.
/// With history caching enabled, keep the validated root bytes for a resumed proof.
pub(super) async fn verify_base<T: AuthorityTransport, J: PublicationJournal>(
    remote: &T,
    journal: &mut J,
    scope: &Scope,
    volume: &VolumeName,
    keys: &TrustedKeys,
    history: BaseHistory,
) -> Result<VerifiedBase, RecoveryError> {
    let (required_parent, cache_history) = match history {
        BaseHistory::Numbered(parent) => (parent, false),
        BaseHistory::Cached => (None, true),
    };
    let Some(seq) = remote.max_seq(volume.as_str()).await? else {
        if root::is_reserved_volume_name(volume) {
            return Err(RecoveryError::Invalid("reserved volume name"));
        }
        if let Some(RequiredParent(Some(_))) = required_parent {
            return Err(RecoveryError::ParentChanged(None));
        }
        return Ok(VerifiedBase {
            volume: volume.clone(),
            state: RemoteState::empty(),
            head: Vec::new(),
        });
    };
    let target = granary_core::authority_answer::next_seq(Some(seq)).ok_or(
        RecoveryError::RemoteIntegrity("candidate sequence exhausted"),
    )?;
    let head = remote
        .probe_root_once(volume.as_str(), seq)
        .await?
        .ok_or(RecoveryError::RemoteIntegrity("listed head missing"))?;
    let doc = crypto::check_head(&head, volume.as_str(), seq, keys)
        .map_err(|_| RecoveryError::RemoteIntegrity("untrusted head"))?;
    let commit = read_sheaf(remote, volume, &doc, "head sheaf mismatch").await?;
    let binding = HistoryBinding::new(scope, volume, keys.publics())?;
    let version = Version {
        point: HistoryPoint {
            seq: NonZeroU64::new(seq).ok_or(RecoveryError::RemoteIntegrity("head is version 0"))?,
            root: GrainId::of(&head),
        },
        doc,
        commit,
    };
    verify_history(remote, journal, binding, volume, &version, cache_history).await?;
    if cache_history {
        cache_history_root(journal, &version.point.root, &head)?;
    }
    if let Some(RequiredParent(parent)) = required_parent
        && parent != Some(version.point.root)
    {
        return Err(RecoveryError::ParentChanged(Some(crate::VolumeVersion {
            seq,
            id: version.point.root,
        })));
    }
    let state = publish::state_from_checked_head(remote, &head, &version.doc, || Ok(())).await?;
    if state.seq != target {
        return Err(RecoveryError::RemoteIntegrity(
            "candidate sequence mismatch",
        ));
    }
    Ok(VerifiedBase {
        volume: volume.clone(),
        state,
        head,
    })
}

/// Caches an authenticated history root while preserving a corrupt local copy.
pub(super) fn cache_history_root(
    journal: &mut impl PublicationJournal,
    id: &GrainId,
    bytes: &[u8],
) -> Result<(), RecoveryError> {
    match journal.put_recovered(id, bytes) {
        Ok(()) => Ok(()),
        Err(error) if error.kind == crate::PublicationStoreErrorKind::Corrupt => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// A root and its sheaf, which agree with each other.
struct Version {
    point: HistoryPoint,
    doc: root::RootDoc,
    commit: sheaf::SheafDoc,
}

impl Version {
    /// Reads version `seq`. Nothing links it to a trusted head yet.
    async fn read<T: AuthorityTransport>(
        remote: &T,
        volume: &VolumeName,
        seq: NonZeroU64,
    ) -> Result<(Self, Vec<u8>), RecoveryError> {
        let bytes = remote
            .probe_root_once(volume.as_str(), seq.get())
            .await?
            .ok_or(RecoveryError::RemoteIntegrity("ancestor missing"))?;
        let doc = root::decode_expected(&bytes, volume.as_str(), seq.get())
            .map_err(|_| RecoveryError::RemoteIntegrity("root ancestry mismatch"))?;
        let commit = read_sheaf(remote, volume, &doc, "ancestor sheaf mismatch").await?;
        Ok((
            Self {
                point: HistoryPoint {
                    seq,
                    root: GrainId::of(&bytes),
                },
                doc,
                commit,
            },
            bytes,
        ))
    }

    /// Checks that this version names the root and sheaf of the one below it,
    /// or none if it is the first.
    fn check_parent(&self, below: Option<Below>) -> Result<(), RecoveryError> {
        if self.doc.parent != below.map(|below| below.root) {
            return Err(RecoveryError::RemoteIntegrity("root ancestry mismatch"));
        }
        if self.commit.parent != below.map(|below| below.sheaf) {
            return Err(RecoveryError::RemoteIntegrity(if below.is_some() {
                "sheaf ancestry mismatch"
            } else {
                "first sheaf has parent"
            }));
        }
        Ok(())
    }

    /// Returns the root and sheaf IDs the next version must name.
    fn to_below(&self) -> Below {
        Below {
            root: self.point.root,
            sheaf: self.doc.sheaf_head,
        }
    }
}

/// What the next version must name as its parents.
#[derive(Clone, Copy)]
struct Below {
    root: GrainId,
    sheaf: GrainId,
}

/// Checks the links to the trusted `head`, starting at version 1 or at a
/// saved point. An older saved point is usable if its root still matches.
/// The walk uses that root's sheaf ID and skips reading the sheaf itself.
/// Progress is recorded as the walk advances so a later check can resume.
async fn verify_history<T: AuthorityTransport, J: PublicationJournal>(
    remote: &T,
    journal: &mut J,
    binding: HistoryBinding,
    volume: &VolumeName,
    head: &Version,
    cache_history: bool,
) -> Result<(), RecoveryError> {
    let saved = journal.load_history(binding).await;
    if saved == Some(head.point) {
        return Ok(());
    }
    let mut below = None;
    let mut first = NonZeroU64::MIN;
    if let Some(point) = saved.filter(|point| point.seq < head.point.seq) {
        let bytes = if cache_history && let Ok(bytes) = journal.get(&point.root) {
            Some(bytes)
        } else {
            remote
                .probe_root_once(volume.as_str(), point.seq.get())
                .await?
        };
        if let Some(bytes) = bytes
            && let Ok(doc) =
                root::check_link(Some(point.root), &bytes, volume.as_str(), point.seq.get())
        {
            below = Some(Below {
                root: point.root,
                sheaf: doc.sheaf_head,
            });
            first = point.seq.saturating_add(1);
        }
    }
    // The first version is saved at once: a call that has time for no more
    // still makes progress.
    let mut next_save = None;
    for seq in first.get()..head.point.seq.get() {
        let seq = NonZeroU64::new(seq).ok_or(RecoveryError::Invalid("version 0"))?;
        let (version, bytes) = Version::read(remote, volume, seq).await?;
        version.check_parent(below)?;
        below = Some(version.to_below());
        if cache_history {
            cache_history_root(journal, &version.point.root, &bytes)?;
        }
        let started = journal.now();
        if next_save.is_none_or(|due| started >= due) {
            journal.put_history(binding, version.point).await;
            let ended = journal.now();
            let pause = ended
                .saturating_duration_since(started)
                .saturating_mul(HISTORY_SAVE_SHARE)
                .max(HISTORY_SAVE_INTERVAL);
            next_save = ended.checked_add(pause);
        }
        if cache_history {
            tokio::task::yield_now().await;
        }
    }
    head.check_parent(below)?;
    journal.put_history(binding, head.point).await;
    Ok(())
}

/// Reads the root's sheaf and checks its content address, tree and timestamp.
async fn read_sheaf<T: AuthorityTransport>(
    remote: &T,
    volume: &VolumeName,
    doc: &root::RootDoc,
    mismatch: &'static str,
) -> Result<sheaf::SheafDoc, RecoveryError> {
    let id = doc.sheaf_head;
    let bytes = remote.get_meta(volume.as_str(), &id).await?;
    if GrainId::of(&bytes) != id {
        return Err(RecoveryError::RemoteIntegrity("sheaf hash mismatch"));
    }
    let commit = sheaf::decode_sheaf(&bytes)
        .map_err(|_| RecoveryError::RemoteIntegrity("malformed sheaf"))?;
    if commit.manifest_root != doc.manifest_root || commit.timestamp != doc.timestamp {
        return Err(RecoveryError::RemoteIntegrity(mismatch));
    }
    Ok(commit)
}

/// Verified overlay; corrupt local files are never overwritten.
#[derive(Debug, Default)]
pub(crate) struct VerifiedObjects {
    pub(crate) retained: BTreeMap<GrainId, Vec<u8>>,
    verified_lengths: BTreeMap<GrainId, usize>,
}
impl VerifiedObjects {
    pub(super) fn overlay<'a, G: GrainSource>(&'a self, local: &'a G) -> Overlay<'a, G> {
        Overlay {
            local,
            objects: self,
        }
    }
}
pub(super) struct Overlay<'a, G> {
    local: &'a G,
    objects: &'a VerifiedObjects,
}
impl<G: GrainSource> GrainSource for Overlay<'_, G> {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        if let Some(bytes) = self.objects.retained.get(id) {
            return Ok(bytes.clone());
        }
        match self.local.get(id) {
            Ok(bytes)
                if self.objects.verified_lengths.get(id) == Some(&bytes.len())
                    && GrainId::of(&bytes) == *id =>
            {
                Ok(bytes)
            }
            Ok(_) => Err(GrainSourceError::Corrupt(*id)),
            Err(error) => Err(error),
        }
    }
    fn has(&self, id: &GrainId) -> bool {
        self.objects.retained.contains_key(id) || self.local.has(id)
    }
}
enum Item {
    Node(GrainId),
    Grain(GrainId, u32),
}

/// Authenticates the frozen root and restores objects unless the merge does so itself.
pub(super) async fn reconstruct<T: AuthorityTransport, J: PublicationJournal>(
    p: &mut RecoveryParts<'_, T, J>,
    volume: &VolumeName,
    frozen: &FrozenIntent,
) -> Result<VerifiedObjects, RecoveryError> {
    let doc = root::decode_root(&frozen.initial_root)
        .map_err(|_| RecoveryError::Invalid("malformed frozen root"))?;
    crypto::check_head(
        &frozen.initial_root,
        volume.as_str(),
        doc.seq,
        p.publisher_keys,
    )
    .map_err(|_| RecoveryError::Invalid("untrusted frozen root"))?;
    if let Some(objects) = p.journal.recovered() {
        // The live lane verifies both inputs under one workspace budget.
        // prepare checks its resulting verified set before packing.
        if objects.verifies_frozen {
            return Ok(VerifiedObjects::default());
        }
        let state = publish::state_from_head(
            p.transport,
            volume,
            doc.seq,
            &frozen.initial_root,
            p.publisher_keys,
        )
        .await?;
        load_structure(p.transport, &mut *p.journal, &state, doc.manifest_root).await?;
        return Ok(VerifiedObjects {
            retained: BTreeMap::new(),
            verified_lengths: recovered(&mut *p.journal)?.verified.clone(),
        });
    }
    closure(p, volume, doc.manifest_root, Some(frozen)).await
}

pub(super) async fn closure<T: AuthorityTransport, J: PublicationJournal>(
    p: &mut RecoveryParts<'_, T, J>,
    volume: &VolumeName,
    manifest: GrainId,
    frozen: Option<&FrozenIntent>,
) -> Result<VerifiedObjects, RecoveryError> {
    read_closure(
        p.transport,
        &*p.journal,
        p.publisher_keys,
        volume,
        manifest,
        frozen,
    )
    .await
}

pub(crate) async fn read_closure<T: granary_core::binstore::BinStore, L: GrainSource + ?Sized>(
    remote: &T,
    local: &L,
    keys: &TrustedKeys,
    volume: &VolumeName,
    manifest: GrainId,
    frozen: Option<&FrozenIntent>,
) -> Result<VerifiedObjects, RecoveryError> {
    read_closure_charged(remote, local, keys, volume, manifest, frozen, |_| Ok(())).await
}

/// Verifies the full closure, charging retained nodes and fetched grains.
pub(super) async fn read_closure_charged<
    T: granary_core::binstore::BinStore,
    L: GrainSource + ?Sized,
>(
    remote: &T,
    local: &L,
    keys: &TrustedKeys,
    volume: &VolumeName,
    manifest: GrainId,
    frozen: Option<&FrozenIntent>,
    mut charge: impl FnMut(usize) -> Result<(), RecoveryError>,
) -> Result<VerifiedObjects, RecoveryError> {
    let mut objects = VerifiedObjects::default();
    let mut expanded = BTreeSet::new();
    let mut work = vec![Item::Node(manifest)];
    let mut index = None;
    let mut codec = GrainCodec::new().map_err(|_| RecoveryError::Invalid("codec unavailable"))?;
    while let Some(item) = work.pop() {
        let (id, cap, length) = match item {
            Item::Node(id) => (id, manifest::MANIFEST_NODE_MAX_BYTES, None),
            Item::Grain(id, len) => (id, len, Some(len)),
        };
        if let (Some(length), Some(&verified_length)) = (length, objects.verified_lengths.get(&id))
        {
            if verified_length != length as usize {
                return Err(RecoveryError::Invalid("grain length mismatch"));
            }
            continue;
        }
        let (bytes, recovered) = if let Some(bytes) = objects.retained.get(&id) {
            (bytes.clone(), false)
        } else {
            match local.get(&id) {
                Ok(bytes) if GrainId::of(&bytes) == id => (bytes, false),
                Ok(_) | Err(GrainSourceError::Missing(_) | GrainSourceError::Corrupt(_)) => {
                    let frozen =
                        frozen.ok_or(RecoveryError::Invalid("initial content unavailable"))?;
                    if index.is_none() {
                        let doc = root::decode_root(&frozen.initial_root)
                            .map_err(|_| RecoveryError::Invalid("frozen root"))?;
                        index = Some(
                            publish::state_from_head(
                                remote,
                                volume,
                                doc.seq,
                                &frozen.initial_root,
                                keys,
                            )
                            .await?,
                        );
                    }
                    let state = index
                        .as_ref()
                        .ok_or(RecoveryError::Invalid("missing frozen index"))?;
                    (
                        fetch_mapped(remote, state, &mut codec, &id, cap, || Ok(())).await?,
                        true,
                    )
                }
                Err(_) => return Err(RecoveryError::Invalid("local content read failed")),
            }
        };
        if (length.is_none() || recovered) && !objects.retained.contains_key(&id) {
            charge(bytes.len())?;
        }
        if bytes.len() > cap as usize || (recovered && GrainId::of(&bytes) != id) {
            return Err(RecoveryError::Invalid("frozen object hash or cap mismatch"));
        }
        if let Some(length) = length {
            if bytes.len() != length as usize {
                return Err(RecoveryError::Invalid("grain length mismatch"));
            }
        } else if expanded.insert(id) {
            work.extend(children(&bytes)?);
        }
        objects.verified_lengths.insert(id, bytes.len());
        // Local file grains remain on disk; only nodes and recovered objects
        // need retained bytes for manifest validation and the preparation overlay.
        if length.is_none() || recovered {
            objects.retained.insert(id, bytes);
        }
    }
    manifest::validate_dir_tree(&manifest, &|id| objects.retained.get(id).cloned())
        .map_err(|_| RecoveryError::Invalid("invalid frozen manifest structure"))?;
    Ok(objects)
}
/// Fetches one mapped extent, checking admission before each range request.
/// The signed binmap selects the frame. Its declared expansion is checked
/// against `cap` before the codec allocates it. A short
/// answer is never stitched: the whole extent is read once more, as the
/// [`BinStore::get_bin_range`](granary_core::binstore::BinStore::get_bin_range)
/// contract asks, and an extent still short, or one answered long, is the
/// remote's failure.
async fn fetch_mapped<T: granary_core::binstore::BinStore>(
    remote: &T,
    state: &RemoteState,
    codec: &mut GrainCodec,
    id: &GrainId,
    cap: u32,
    before_read: impl Fn() -> Result<(), granary_core::rootstore::RootStoreError>,
) -> Result<Vec<u8>, RecoveryError> {
    let entry = state
        .known
        .get(id)
        .ok_or(RecoveryError::Invalid("frozen object unmapped"))?;
    let digest = state
        .bins
        .get(entry.bin_ordinal as usize)
        .ok_or(RecoveryError::Invalid("frozen bin ordinal"))?;
    before_read()?;
    let mut frame = remote
        .get_bin_range(digest, entry.offset, entry.comp_len)
        .await?;
    if frame.len() < entry.comp_len as usize {
        before_read()?;
        frame = remote
            .get_bin_range(digest, entry.offset, entry.comp_len)
            .await?;
    }
    if frame.len() > entry.comp_len as usize {
        return Err(RecoveryError::RemoteIntegrity("long frozen extent"));
    }
    if frame.len() < entry.comp_len as usize {
        return Err(RecoveryError::RemoteIntegrity("short frozen extent"));
    }
    // Check the declared expansion before the codec allocates it.
    let declared = granary_core::binfmt::decode_frame_header(&frame)
        .map_err(|_| RecoveryError::Invalid("frozen frame header"))?;
    if declared.unpacked_len > cap {
        return Err(RecoveryError::Invalid("frozen object exceeds declaration"));
    }
    codec
        .decompress_frame(&frame)
        .map_err(|_| RecoveryError::Invalid("corrupt frozen frame"))
}

fn recovered<J: PublicationJournal>(
    journal: &mut J,
) -> Result<&mut RecoveredObjects, RecoveryError> {
    journal
        .recovered()
        .ok_or(RecoveryError::Invalid("journal holds no recovered set"))
}

/// Walk only `manifest`'s structure nodes through `state`, the signed binmap
/// of the root naming it. Each node must be mapped; it is read from the
/// journal's store or fetched, hash- and cap-checked, and every reference it
/// makes must be mapped. After the whole tree validates, each node is stored
/// and joins the verified set, and each file's payload is recorded. File
/// grains are never fetched: their references are returned with lengths.
pub(super) async fn load_structure<T: granary_core::binstore::BinStore, J: PublicationJournal>(
    remote: &T,
    journal: &mut J,
    state: &RemoteState,
    manifest: GrainId,
) -> Result<BTreeMap<GrainId, u32>, RecoveryError> {
    load_structure_with_payloads(
        remote,
        journal,
        state,
        manifest,
        |journal, id, bytes| journal.put_recovered(id, bytes).map_err(Into::into),
        |_, _, _| Ok(()),
    )
    .await
}

/// Validates the structure before passing its nodes and canonical file payloads to the caller.
/// # Cancellation safety
/// Dropping the read leaves the local store unchanged.
pub(super) async fn load_structure_with_payloads<
    T: granary_core::binstore::BinStore,
    J: PublicationJournal,
>(
    remote: &T,
    journal: &mut J,
    state: &RemoteState,
    manifest: GrainId,
    mut node_ready: impl FnMut(&mut J, &GrainId, &[u8]) -> Result<(), RecoveryError>,
    mut payload_ready: impl FnMut(&mut J, &GrainId, &[u8]) -> Result<(), RecoveryError>,
) -> Result<BTreeMap<GrainId, u32>, RecoveryError> {
    let mut nodes = BTreeMap::new();
    let grains = read_structure(
        remote,
        journal,
        state,
        manifest,
        &mut nodes,
        None,
        || Ok(()),
    )
    .await?;
    for (id, bytes) in nodes {
        for (size, file) in files(&bytes)? {
            let payload = manifest::node::file_payload(size, &file)
                .map_err(|_| RecoveryError::Invalid("malformed manifest node"))?;
            let id = GrainId::of(&payload);
            payload_ready(journal, &id, &payload)?;
            recovered(journal)?.payloads.insert(id, file);
        }
        node_ready(journal, &id, &bytes)?;
        recovered(journal)?.verified.insert(id, bytes.len());
    }
    Ok(grains)
}

/// Validates a mapped tree, trusting nodes already in `nodes` as verified,
/// and returns the lengths of its unopened file grains.
/// Start each operation with an empty map. Each root checks all mappings,
/// including references in nodes reused from an earlier call.
/// A live rebase charges new encoded nodes before insertion and reserves
/// entry slots per path before the caller expands the validated tree.
pub(crate) async fn read_structure<T: granary_core::binstore::BinStore, L: GrainSource + ?Sized>(
    remote: &T,
    local: &L,
    state: &RemoteState,
    manifest: GrainId,
    nodes: &mut BTreeMap<GrainId, Vec<u8>>,
    budget: Option<&crate::sync::Budget<'_, ()>>,
    before_read: impl Fn() -> Result<(), granary_core::rootstore::RootStoreError>,
) -> Result<BTreeMap<GrainId, u32>, RecoveryError> {
    use std::collections::btree_map::Entry;
    let mut codec = GrainCodec::new().map_err(|_| RecoveryError::Invalid("codec unavailable"))?;
    let mut seen = BTreeSet::new();
    let mut grains = BTreeMap::new();
    let mut work = vec![manifest];
    while let Some(id) = work.pop() {
        if !seen.insert(id) {
            continue;
        }
        if !state.known.contains_key(&id) {
            return Err(RecoveryError::Invalid("structure node unmapped"));
        }
        let bytes = match nodes.entry(id) {
            Entry::Occupied(node) => node.into_mut(),
            Entry::Vacant(node) => {
                let bytes = match local.get(&id) {
                    Ok(bytes) if GrainId::of(&bytes) == id => bytes,
                    Ok(_) | Err(GrainSourceError::Missing(_) | GrainSourceError::Corrupt(_)) => {
                        fetch_mapped(
                            remote,
                            state,
                            &mut codec,
                            &id,
                            manifest::MANIFEST_NODE_MAX_BYTES,
                            &before_read,
                        )
                        .await?
                    }
                    Err(_) => return Err(RecoveryError::Invalid("local content read failed")),
                };
                if bytes.len() > manifest::MANIFEST_NODE_MAX_BYTES as usize
                    || GrainId::of(&bytes) != id
                {
                    return Err(RecoveryError::Invalid(
                        "structure node hash or cap mismatch",
                    ));
                }
                if let Some(budget) = budget {
                    budget
                        .charge_reserved(bytes.len() as u64)
                        .map_err(|_| RecoveryError::Refused("SyncWorkspaceExhausted"))?;
                }
                node.insert(bytes)
            }
        };
        if !crate::sync::contained(bytes, &state.known) {
            return Err(RecoveryError::Invalid("structure reference unmapped"));
        }
        for item in children(bytes)? {
            match item {
                Item::Node(child) => work.push(child),
                Item::Grain(grain, length) => {
                    if grains
                        .insert(grain, length)
                        .is_some_and(|old| old != length)
                    {
                        return Err(RecoveryError::Invalid("grain length mismatch"));
                    }
                }
            }
        }
    }
    let totals = manifest::validate_dir_tree(&manifest, &|id| nodes.get(id).cloned())
        .map_err(|_| RecoveryError::Invalid("invalid structure manifest"))?;
    if let Some(budget) = budget {
        // A shared directory expands once per path in the overlay.
        let bytes = usize::try_from(totals.entries)
            .ok()
            .and_then(|n| n.checked_mul(std::mem::size_of::<crate::OverlayEntry>()))
            .ok_or(RecoveryError::Refused("SyncWorkspaceExhausted"))?;
        budget
            .charge_reserved(bytes as u64)
            .map_err(|_| RecoveryError::Refused("SyncWorkspaceExhausted"))?;
    }
    Ok(grains)
}
fn files(bytes: &[u8]) -> Result<Vec<(u64, FileGrains)>, RecoveryError> {
    let invalid = |_| RecoveryError::Invalid("malformed manifest node");
    let (kind, cursor) = encoding::open_envelope(bytes).map_err(invalid)?;
    if kind != ObjectType::DirLeaf {
        return Ok(Vec::new());
    }
    Ok(manifest::decode_dir_leaf(cursor)
        .map_err(invalid)?
        .into_iter()
        .filter_map(|entry| match entry.kind {
            EntryKind::File { size, grains, .. } => Some((size, grains)),
            _ => None,
        })
        .collect())
}

/// Verifies a novel grain against its mapped ID and exact length.
/// The flag distinguishes a fetched replacement from an intact local copy.
pub(crate) async fn read_novel<T: granary_core::binstore::BinStore, L: GrainSource>(
    remote: &T,
    local: &L,
    prepared: &RemoteState,
    codec: &mut GrainCodec,
    id: GrainId,
    length: u32,
    before_read: impl Fn() -> Result<(), granary_core::rootstore::RootStoreError>,
) -> Result<(Vec<u8>, bool), RecoveryError> {
    if !prepared.known.contains_key(&id) {
        return Err(RecoveryError::Invalid("novel grain unmapped"));
    }
    let (bytes, fetched) = match local.get(&id) {
        Ok(bytes) if GrainId::of(&bytes) == id => (bytes, false),
        Ok(_) | Err(GrainSourceError::Missing(_) | GrainSourceError::Corrupt(_)) => (
            fetch_mapped(remote, prepared, codec, &id, length, before_read).await?,
            true,
        ),
        Err(_) => return Err(RecoveryError::Invalid("local content read failed")),
    };
    if bytes.len() != length as usize || (fetched && GrainId::of(&bytes) != id) {
        return Err(RecoveryError::Invalid(
            "novel grain hash or length mismatch",
        ));
    }
    Ok((bytes, fetched))
}

/// Store the prepared root's file grains that its parent's binmap lacks,
/// each a member of the prepared root's own binmap, read from the journal's
/// store or fetched, and hash- and length-checked before it is stored.
/// Their total raw length uses the configured local workspace policy; this
/// counter does not reserve memory.
pub(super) async fn stage_novel<T: granary_core::binstore::BinStore, J: PublicationJournal>(
    remote: &T,
    journal: &mut J,
    prepared: &RemoteState,
    parent: &BTreeMap<GrainId, granary_core::binmap::ShardEntry>,
    grains: &BTreeMap<GrainId, u32>,
    bound: u64,
) -> Result<(), RecoveryError> {
    let mut codec = GrainCodec::new().map_err(|_| RecoveryError::Invalid("codec unavailable"))?;
    let mut total: u64 = 0;
    for (&id, &length) in grains {
        if parent.contains_key(&id) || recovered(journal)?.verified.contains_key(&id) {
            continue;
        }
        total = total.saturating_add(u64::from(length));
        if total > bound {
            return Err(RecoveryError::Refused("SyncWorkspaceExhausted"));
        }
        let (bytes, _) =
            read_novel(remote, journal, prepared, &mut codec, id, length, || Ok(())).await?;
        journal.put_recovered(&id, &bytes)?;
        recovered(journal)?.verified.insert(id, bytes.len());
    }
    Ok(())
}

/// Admit a merged manifest only through `head`'s signed binmap or the
/// journal's verified set: every node is a member of one, hash-checked as
/// read from the journal's store, and every reference it makes is too.
pub(super) fn check_recovered<J: PublicationJournal>(
    journal: &mut J,
    head: &BTreeMap<GrainId, granary_core::binmap::ShardEntry>,
    manifest: GrainId,
) -> Result<VerifiedObjects, RecoveryError> {
    let objects = recovered(journal)?;
    // Each live merge supplies a fresh set. Lost-store recovery accumulates
    // evidence across roots and may need it again on the next attempt.
    let verified = if objects.verifies_frozen {
        std::mem::take(&mut objects.verified)
    } else {
        objects.verified.clone()
    };
    let source: &J = journal;
    let admitted = |id: &GrainId| head.contains_key(id) || verified.contains_key(id);
    manifest::validate_dir_tree(&manifest, &|id| {
        if !admitted(id) {
            return None;
        }
        let bytes = source.get(id).ok()?;
        (GrainId::of(&bytes) == *id && crate::sync::contained_by(&bytes, &admitted))
            .then_some(bytes)
    })
    .map_err(|_| RecoveryError::Invalid("merged manifest outside the verified set"))?;
    Ok(VerifiedObjects {
        retained: BTreeMap::new(),
        verified_lengths: verified,
    })
}
fn children(bytes: &[u8]) -> Result<Vec<Item>, RecoveryError> {
    let invalid = |_| RecoveryError::Invalid("malformed manifest node");
    let (kind, cursor) = encoding::open_envelope(bytes).map_err(invalid)?;
    let mut out = Vec::new();
    match kind {
        ObjectType::DirLeaf => {
            for entry in manifest::decode_dir_leaf(cursor).map_err(invalid)? {
                match entry.kind {
                    EntryKind::Dir { child } => {
                        out.push(Item::Node(child));
                    }
                    EntryKind::File { grains, .. } => match grains {
                        FileGrains::Inline(refs) => {
                            out.extend(refs.into_iter().map(|r| Item::Grain(r.id, r.unpacked_len)));
                        }
                        FileGrains::Spill { root, .. } => out.push(Item::Node(root)),
                    },
                    EntryKind::Symlink { .. } | EntryKind::Fifo | EntryKind::Socket => {}
                }
            }
        }
        ObjectType::DirInterior => out.extend(
            manifest::decode_dir_interior(cursor)
                .map_err(invalid)?
                .into_iter()
                .map(|c| Item::Node(c.child)),
        ),
        ObjectType::GrainListLeaf => out.extend(
            manifest::decode_grain_list_leaf(cursor)
                .map_err(invalid)?
                .into_iter()
                .map(|r| Item::Grain(r.id, r.unpacked_len)),
        ),
        ObjectType::GrainListIndex => out.extend(
            manifest::decode_grain_list_index(cursor)
                .map_err(invalid)?
                .into_iter()
                .map(|c| Item::Node(c.child)),
        ),
        _ => return Err(RecoveryError::Invalid("object is not a manifest node")),
    }
    Ok(out)
}

type RebaseFuture = Pin<Box<dyn Future<Output = Result<AcceptedManifest, PublishError>> + Send>>;

/// Accepts verified rebase inputs under the caller's execution and upload policy.
pub(crate) type AcceptRebase<'a> = &'a (dyn Fn(RebaseInput) -> RebaseFuture + Sync);

/// Owns the verified inputs so the live mount can accept them on its worker.
pub(crate) struct RebaseInput {
    objects: VerifiedObjects,
    manifest: GrainId,
    volume: VolumeName,
    now: granary_core::root::Timestamp,
    policy: Policy,
    state: RemoteState,
}

impl RebaseInput {
    /// Accepts the merged manifest against the verified base.
    ///
    /// # Errors
    /// Invalid or unavailable content, upload refusal or invalid mappings.
    ///
    /// # Cancellation safety
    /// A dropped call can leave immutable uploads but creates no submission.
    pub(crate) async fn accept(
        self,
        remote: &impl granary_core::binstore::BinStore,
        local: &impl GrainSource,
        uploads: publish::uploads::UploadContext<'_>,
    ) -> Result<AcceptedManifest, PublishError> {
        publish::accept_from_state(
            remote,
            &self.objects.overlay(local),
            self.manifest,
            crate::HarvestStats::default(),
            &self.volume,
            self.now,
            self.policy,
            self.state,
            uploads,
        )
        .await
    }
}

/// Prepares a signed candidate from the merged manifest and verified content.
pub(super) async fn prepare<T: AuthorityTransport, J: PublicationJournal>(
    p: &mut RecoveryParts<'_, T, J>,
    objects: VerifiedObjects,
    base: VerifiedBase,
    frozen: &FrozenIntent,
    writer: Option<[u8; 16]>,
    accept_rebase: Option<AcceptRebase<'_>>,
) -> Result<OwnedCandidate, RecoveryError> {
    let doc = root::decode_root(&frozen.initial_root)
        .map_err(|_| RecoveryError::Invalid("frozen root"))?;
    let policy = Policy {
        min_prefix_bits: frozen.min_prefix_bits,
    };
    let manifest = p
        .journal
        .rebase_manifest(frozen, base.state.parent, base.state.seq)
        .await?;
    // A recovered set grew during the rebase, even when the merge reproduced
    // the frozen manifest, so its check always reads the set as it is now.
    let objects = if p.journal.recovered().is_some() {
        check_recovered(&mut *p.journal, &base.state.known, manifest)?
    } else if manifest == doc.manifest_root {
        objects
    } else {
        closure(p, &base.volume, manifest, None).await?
    };
    let volume = base.volume;
    let bytes = if let Some(writer) = writer {
        let input = RebaseInput {
            objects,
            manifest,
            volume: volume.clone(),
            now: p.clock.now(),
            policy,
            state: base.state,
        };
        let accepted = if let Some(accept) = accept_rebase {
            accept(input).await?
        } else {
            input
                .accept(
                    p.transport,
                    &*p.journal,
                    publish::uploads::UploadContext::default(),
                )
                .await?
        };
        let mut doc = accepted.doc;
        doc.writer_uuid = writer;
        let prefix =
            root::signing_prefix_of(&doc).map_err(|_| RecoveryError::Invalid("prepared root"))?;
        doc.sigs.push(root::RootSig {
            key_id: p.signer.key_id(),
            sig: p.signer.sign(&prefix),
        });
        root::encode_root(&doc).map_err(|_| RecoveryError::Invalid("prepared root"))?
    } else {
        publish::prepare_from_state(
            p.transport,
            &objects.overlay(&*p.journal),
            manifest,
            crate::HarvestStats::default(),
            &volume,
            p.signer,
            &WriterIdentity::from_bytes(frozen.writer_identity),
            p.clock.now(),
            policy,
            base.state,
            publish::ReaderBudget::Unchecked,
        )
        .await?
        .root_bytes
    };
    OwnedCandidate::new(volume.as_str(), bytes.into())
        .map_err(|_| RecoveryError::Invalid("prepared candidate"))
}
