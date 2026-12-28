// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Authenticated ranges from the mediator-owned immutable object store.

use super::{ContentSource, OverlayError, OverlayIo, OverlayStore, OwnershipStatus, Store};
use super::{error::defer_missing, verified_range::VerifiedRangeCache};
use crate::store::StoreError;
use granary_core::encoding::{Cursor, ObjectType, open_envelope};
use granary_core::hash::GrainId;
use granary_core::manifest::{self, EntryKind, FileGrains, GrainRef};
use std::{collections::BTreeMap, sync::Arc};

// Compact proofs have a separate fixed budget. Each entry covers a verified
// subtree, so repeated references need neither another decode nor another walk.
const MAX_PROVED_LISTS: usize = 262_144;

#[derive(Default)]
struct ReadChecks<'a> {
    missing: Option<GrainId>,
    verified: Option<VerifiedObjects>,
    deadline: Option<(tokio::time::Instant, &'a dyn Fn() -> tokio::time::Instant)>,
}

#[derive(Default)]
struct VerifiedObjects {
    ranges: VerifiedRangeCache,
    list_heights: BTreeMap<(GrainId, u64, u64), u32>,
}

impl ReadChecks<'_> {
    /// Checks the deadline before replay work or an authenticated object read.
    fn check_deadline(&self) -> Result<(), OverlayError> {
        if self
            .deadline
            .is_some_and(|(deadline, now)| now() >= deadline)
        {
            return Err(OverlayError::ReplayDeadline);
        }
        Ok(())
    }
}

pub(crate) struct LocalContent<'a> {
    store: &'a Store,
    payload: Option<(GrainId, u64, Arc<FileGrains>)>,
    memo: Option<&'a mut VerifiedRangeCache>,
    expected_size: Option<u64>,
    checks: ReadChecks<'a>,
}

impl<'a> LocalContent<'a> {
    /// Reads authenticated local objects without a resident range cache.
    pub(crate) fn new(store: &'a Store) -> Self {
        Self {
            store,
            payload: None,
            memo: None,
            expected_size: None,
            checks: ReadChecks::default(),
        }
    }

    /// Reuses authenticated local range reads for one namespace size.
    pub(crate) fn with_cache(
        store: &'a Store,
        memo: &'a mut VerifiedRangeCache,
        expected_size: Option<u64>,
    ) -> Self {
        Self {
            store,
            payload: None,
            memo: Some(memo),
            expected_size,
            checks: ReadChecks::default(),
        }
    }

    pub(crate) const fn missing_id(&self) -> Option<GrainId> {
        self.checks.missing
    }

    /// Caches verified lists and grains that fit the range cache for the checkpoint walk.
    pub(crate) fn track_verified_objects(&mut self) {
        self.checks.verified = Some(VerifiedObjects::default());
    }

    /// Bounds verification and admission to replay repair with the caller's clock.
    pub(crate) fn set_replay_deadline(
        &mut self,
        deadline: tokio::time::Instant,
        now: &'a dyn Fn() -> tokio::time::Instant,
    ) {
        self.checks.deadline = Some((deadline, now));
    }

    /// Loads and decodes the canonical file payload.
    pub(crate) fn payload(
        &mut self,
        content: GrainId,
    ) -> Result<(u64, Arc<FileGrains>), OverlayError> {
        self.checks.check_deadline()?;
        if let Some((id, size, grains)) = &self.payload
            && *id == content
        {
            return Ok((*size, grains.clone()));
        }
        if let Some((size, grains)) = self.memo.as_deref().and_then(|memo| memo.payload(content)) {
            if size > granary_core::overlay_journal::SIZE_MAX
                || self.expected_size.is_some_and(|expected| expected != size)
            {
                return Err(OverlayError::ContentCorrupt);
            }
            self.payload = Some((content, size, Arc::clone(&grains)));
            return Ok((size, grains));
        }
        let bytes = object(self.store, content, &mut self.checks.missing)?;
        #[cfg(test)]
        METADATA_VISITS.with(|cell| {
            let (payloads, lists) = cell.get();
            cell.set((payloads + 1, lists));
        });
        // The stored content identity addresses the canonical file payload,
        // without a name or exec tag. Supply only that framing to the existing
        // strict leaf decoder; no separate payload accept predicate is needed.
        let mut body = 1u32.to_be_bytes().to_vec();
        body.extend_from_slice(&[1, b'f', manifest::node::ENTRY_TAG_FILE]);
        body.extend_from_slice(&bytes);
        let entries = manifest::decode_dir_leaf(Cursor::new(&body))
            .map_err(|_| OverlayError::ContentCorrupt)?;
        let EntryKind::File { size, grains, .. } =
            &entries.first().ok_or(OverlayError::ContentCorrupt)?.kind
        else {
            return Err(OverlayError::ContentCorrupt);
        };
        if *size > granary_core::overlay_journal::SIZE_MAX
            || self.expected_size.is_some_and(|expected| expected != *size)
        {
            return Err(OverlayError::ContentCorrupt);
        }
        let grains = Arc::new(grains.clone());
        self.payload = Some((content, *size, Arc::clone(&grains)));
        Ok((*size, grains))
    }
}

/// Verifies the stored file payload and its exact declared size.
pub(super) fn verify_content_size(
    source: &mut LocalContent<'_>,
    content: GrainId,
    size: u64,
) -> Result<(), OverlayError> {
    let (declared, grains) = source.payload(content)?;
    if declared != size
        || (size == 0 && !matches!(grains.as_ref(), FileGrains::Inline(refs) if refs.is_empty()))
    {
        return Err(OverlayError::ContentCorrupt);
    }
    Ok(())
}

impl<P: OverlayIo> OverlayStore<P> {
    pub(crate) fn copy_up_local(
        &mut self,
        store: &Store,
        ownership: &OwnershipStatus,
        at: granary_core::overlay_journal::Location,
    ) -> Result<u64, OverlayError> {
        self.ready_to_serve(store, ownership)?;
        let size = self
            .namespace
            .entries
            .get(&super::state::path(&at))
            .ok_or_else(|| OverlayError::refused("copy-up missing"))?
            .size;
        let mut source = LocalContent::new(store);
        source.expected_size = Some(size);
        let content = self
            .namespace
            .entries
            .get(&super::state::path(&at))
            .and_then(|entry| match entry.kind {
                super::OverlayKind::File { content } => content,
                _ => None,
            })
            .ok_or_else(|| OverlayError::refused("copy-up content missing"))?;
        source.payload(content)?;
        self.ready(store, ownership)?;
        self.copy_up_ready(at, &mut source)
    }

    pub(crate) fn read_base_local(
        &mut self,
        store: &Store,
        ownership: &OwnershipStatus,
        path: &[manifest::Name],
        offset: u64,
        length: usize,
        memo: &mut VerifiedRangeCache,
    ) -> Result<Vec<u8>, OverlayError> {
        self.ready_to_serve(store, ownership)?;
        let size = self
            .namespace
            .entries
            .get(path)
            .ok_or_else(|| OverlayError::refused("base read missing"))?
            .size;
        let mut source = LocalContent::with_cache(store, memo, Some(size));
        self.ready(store, ownership)?;
        self.read_base_ready(path, offset, length, &mut source)
    }
}

impl ContentSource for LocalContent<'_> {
    fn check_replay_deadline(&self) -> Result<(), OverlayError> {
        self.checks.check_deadline()
    }

    fn begin_replay_repair(&mut self) -> Result<(), OverlayError> {
        self.check_replay_deadline()?;
        self.checks.deadline = None;
        Ok(())
    }

    /// Verifies a checkpoint and defers absent objects while checking their siblings.
    fn verify_checkpoint(&mut self, content: GrainId, expected: u64) -> Result<(), OverlayError> {
        verify_content_size(self, content, expected)?;
        let (size, grains) = self.payload(content)?;
        match grains.as_ref() {
            FileGrains::Inline(refs) => {
                range_from_refs(
                    self.store,
                    &mut self.memo,
                    &mut self.checks,
                    refs,
                    size,
                    0,
                    size,
                    &mut None,
                )?;
            }
            FileGrains::Spill { grain_count, root } => {
                range_from_list(
                    self.store,
                    &mut self.memo,
                    &mut self.checks,
                    *root,
                    u64::from(*grain_count),
                    size,
                    0,
                    size,
                    1,
                    &mut None,
                )?;
            }
        }
        self.checks.check_deadline()
    }

    /// Reads the exact range while verifying the file payload, list bounds and grains.
    fn read_verified(
        &mut self,
        content: GrainId,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, OverlayError> {
        if length > super::BUFFER {
            return Err(OverlayError::ContentCorrupt);
        }
        let (size, grains) = self.payload(content)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(length as u64)
            .ok_or(OverlayError::ContentCorrupt)?;
        if end > size {
            return Err(OverlayError::ContentCorrupt);
        }
        let mut output = Vec::with_capacity(length);
        let mut destination = Some(&mut output);
        match grains.as_ref() {
            FileGrains::Inline(refs) => {
                range_from_refs(
                    self.store,
                    &mut self.memo,
                    &mut self.checks,
                    refs,
                    size,
                    offset,
                    end,
                    &mut destination,
                )?;
            }
            FileGrains::Spill { grain_count, root } => {
                range_from_list(
                    self.store,
                    &mut self.memo,
                    &mut self.checks,
                    *root,
                    u64::from(*grain_count),
                    size,
                    offset,
                    end,
                    1,
                    &mut destination,
                )?;
            }
        }
        if output.len() != length {
            return Err(OverlayError::ContentCorrupt);
        }
        if let Some(memo) = self.memo.as_deref_mut() {
            memo.insert_payload(content, size, grains);
        }
        Ok(output)
    }
}

/// Read a verified object and record its ID if it is absent.
fn object(
    store: &Store,
    id: GrainId,
    missing: &mut Option<GrainId>,
) -> Result<Vec<u8>, OverlayError> {
    let result = store.get(&id).map_err(|error| match error {
        StoreError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            *missing = Some(id);
            OverlayError::ContentUnavailable
        }
        StoreError::Io { source, .. } => OverlayError::Io(source),
        StoreError::Corrupt { .. }
        | StoreError::MissingStore { .. }
        | StoreError::Incompatible { .. }
        | StoreError::Locked => OverlayError::ContentCorrupt,
    });
    #[cfg(test)]
    LOCAL_READ_WORK.with(|cell| {
        let (reads, bytes) = cell.get();
        cell.set((reads + 1, bytes + result.as_ref().map_or(0, Vec::len)));
    });
    result
}

#[cfg(test)]
std::thread_local! {
    static LOCAL_READ_WORK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    static METADATA_VISITS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
pub(crate) fn measure_metadata_visits<T>(action: impl FnOnce() -> T) -> (T, (usize, usize)) {
    let before = METADATA_VISITS.get();
    let answer = action();
    let after = METADATA_VISITS.get();
    (answer, (after.0 - before.0, after.1 - before.1))
}

#[cfg(test)]
pub(crate) fn measure_local_reads<T>(action: impl FnOnce() -> T) -> (T, (usize, usize)) {
    let before = LOCAL_READ_WORK.get();
    let answer = action();
    let after = LOCAL_READ_WORK.get();
    (answer, (after.0 - before.0, after.1 - before.1))
}

#[expect(
    clippy::too_many_arguments,
    reason = "one bounded inline range with memoized cache and missing-object tracking"
)]
/// Verifies the intersecting grains and copies their requested bytes when a destination exists.
fn range_from_refs(
    store: &Store,
    memo: &mut Option<&mut VerifiedRangeCache>,
    checks: &mut ReadChecks<'_>,
    refs: &[GrainRef],
    size: u64,
    offset: u64,
    end: u64,
    output: &mut Option<&mut Vec<u8>>,
) -> Result<(), OverlayError> {
    let total = refs.iter().try_fold(0u64, |sum, r| {
        sum.checked_add(u64::from(r.unpacked_len))
            .ok_or(OverlayError::ContentCorrupt)
    })?;
    if total != size {
        return Err(OverlayError::ContentCorrupt);
    }
    let mut start = 0u64;
    let mut missing = false;
    for r in refs {
        let next = start
            .checked_add(u64::from(r.unpacked_len))
            .ok_or(OverlayError::ContentCorrupt)?;
        if start < end && next > offset {
            checks.check_deadline()?;
            let bytes = if let Some(bytes) = memo
                .as_deref()
                .and_then(|memo| memo.grain(r.id, r.unpacked_len))
                .or_else(|| checks.verified.as_ref()?.ranges.grain(r.id, r.unpacked_len))
            {
                bytes
            } else {
                let Some(bytes) = defer_missing(
                    object(store, r.id, &mut checks.missing),
                    output.is_none().then_some(&mut missing),
                )?
                else {
                    start = next;
                    continue;
                };
                Arc::<[u8]>::from(bytes)
            };
            if bytes.len() as u64 != u64::from(r.unpacked_len) {
                return Err(OverlayError::ContentCorrupt);
            }
            if let Some(output) = output.as_deref_mut() {
                let from = usize::try_from(offset.saturating_sub(start))
                    .map_err(|_| OverlayError::ContentCorrupt)?;
                let to = usize::try_from(end.min(next) - start)
                    .map_err(|_| OverlayError::ContentCorrupt)?;
                output.extend_from_slice(bytes.get(from..to).ok_or(OverlayError::ContentCorrupt)?);
            }
            if let Some(verified) = &mut checks.verified {
                verified
                    .ranges
                    .insert_grain(r.id, r.unpacked_len, Arc::clone(&bytes));
            }
            if let Some(memo) = memo.as_deref_mut() {
                memo.insert_grain(r.id, r.unpacked_len, bytes);
            }
        }
        start = next;
    }
    if missing {
        return Err(OverlayError::ContentUnavailable);
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "one bounded range with the pinned parent aggregates and tree depth"
)]
/// Verifies intersecting children and returns their maximum depth below this node.
fn range_from_list(
    store: &Store,
    memo: &mut Option<&mut VerifiedRangeCache>,
    checks: &mut ReadChecks<'_>,
    id: GrainId,
    count: u64,
    size: u64,
    offset: u64,
    end: u64,
    depth: u32,
    output: &mut Option<&mut Vec<u8>>,
) -> Result<u32, OverlayError> {
    checks.check_deadline()?;
    if depth > manifest::DEPTH_MAX {
        return Err(OverlayError::ContentCorrupt);
    }
    let full = output.is_none() && offset == 0 && end == size;
    let key = (id, count, size);
    if full
        && let Some(proof) = &checks.verified
        && let Some(&height) = proof.list_heights.get(&key)
    {
        return if depth + height <= manifest::DEPTH_MAX {
            Ok(height)
        } else {
            Err(OverlayError::ContentCorrupt)
        };
    }
    let bytes = if let Some(bytes) = checks
        .verified
        .as_ref()
        .and_then(|verified| verified.ranges.list(id))
        .or_else(|| memo.as_deref().and_then(|memo| memo.list(id)))
    {
        bytes
    } else {
        Arc::<[u8]>::from(object(store, id, &mut checks.missing)?)
    };
    let (kind, cursor) = open_envelope(&bytes).map_err(|_| OverlayError::ContentCorrupt)?;
    #[cfg(test)]
    METADATA_VISITS.with(|cell| {
        let (payloads, lists) = cell.get();
        cell.set((payloads, lists + 1));
    });
    let mut height = 0;
    let mut missing = false;
    match kind {
        ObjectType::GrainListLeaf => {
            let refs = manifest::decode_grain_list_leaf(cursor)
                .map_err(|_| OverlayError::ContentCorrupt)?;
            if refs.len() as u64 != count {
                return Err(OverlayError::ContentCorrupt);
            }
            range_from_refs(store, memo, checks, &refs, size, offset, end, output)?;
        }
        ObjectType::GrainListIndex => {
            let children = decode_list_children(cursor, count, size)?;
            let (mut start, mut previous_count) = (0, 0);
            for child in children {
                if start < end && child.cum_unpacked_len > offset {
                    let child_height = range_from_list(
                        store,
                        memo,
                        checks,
                        child.child,
                        child
                            .cum_ref_count
                            .checked_sub(previous_count)
                            .ok_or(OverlayError::ContentCorrupt)?,
                        child
                            .cum_unpacked_len
                            .checked_sub(start)
                            .ok_or(OverlayError::ContentCorrupt)?,
                        offset.saturating_sub(start),
                        end.min(child.cum_unpacked_len) - start,
                        depth + 1,
                        output,
                    );
                    if let Some(child_height) =
                        defer_missing(child_height, full.then_some(&mut missing))?
                    {
                        height = height.max(child_height + 1);
                    }
                }
                start = child.cum_unpacked_len;
                previous_count = child.cum_ref_count;
            }
        }
        _ => return Err(OverlayError::ContentCorrupt),
    }
    if missing {
        return Err(OverlayError::ContentUnavailable);
    }
    if let Some(verified) = &mut checks.verified {
        if full {
            if verified.list_heights.len() >= MAX_PROVED_LISTS {
                return Err(OverlayError::ProofTableFull);
            }
            verified.list_heights.insert(key, height);
        }
        verified.ranges.insert_list(id, Arc::clone(&bytes));
    }
    if let Some(memo) = memo.as_deref_mut() {
        memo.insert_list(id, bytes);
    }
    Ok(height)
}

/// Decodes an index whose aggregate totals match its parent.
fn decode_list_children(
    cursor: Cursor<'_>,
    count: u64,
    size: u64,
) -> Result<Vec<manifest::node::GrainListIndexChild>, OverlayError> {
    let children =
        manifest::decode_grain_list_index(cursor).map_err(|_| OverlayError::ContentCorrupt)?;
    if children
        .first()
        .is_none_or(|c| c.cum_ref_count == 0 || c.cum_unpacked_len == 0)
        || children
            .last()
            .map(|c| (c.cum_ref_count, c.cum_unpacked_len))
            != Some((count, size))
    {
        return Err(OverlayError::ContentCorrupt);
    }
    Ok(children)
}
