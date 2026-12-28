// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Reconstruct a retained commit's merge from its immutable inputs.

use super::drive_maps::{DriveMaps, MapReader, drive_maps_limit};
use super::reporting::Conflict;
use super::{
    Arc, BTreeMap, Clock, CoordinationError, GrainId, LocalContent, MonotonicClock, OverlayIo,
    RetainedCommit, RootStore, Submission, SyncContent, SyncEngine, SyncRemote, SyncRuntime,
    VerifiedBase, bounded, driver, follows, refused, verify_commit_entries,
};
use crate::sync::PublishedRoot;
use granary_core::{retained_submission::FrozenIntent, root};

#[cfg(test)]
mod tests;

pub(super) enum MergePurpose {
    Verification(Conflict),
    /// A rebase about to dispatch, with the anchors of a projected lane's
    /// residual: the merged base must equal the projection at each.
    Attempt(Conflict, Option<crate::overlay_store::ResidualAnchors>),
}

/// Owns the worker's map reference and drops it before releasing the driver.
struct MergeReadGuard {
    maps: Arc<DriveMaps>,
    _driver: driver::DriverGuard,
}

impl<P, R, S, C, M, E> SyncEngine<P, R, S, C, M, E>
where
    P: OverlayIo + Send + 'static,
    R: SyncRemote + RootStore + 'static,
    S: SyncContent + 'static,
    C: Clock + 'static,
    M: MonotonicClock + 'static,
    E: SyncRuntime + 'static,
{
    /// Checks that a captured successor can merge before its retention consumes omission consent.
    pub(super) async fn check_consent_merge(
        self: &Arc<Self>,
        capture: &super::CommitCapture,
        record: &Submission,
    ) -> Result<(), CoordinationError> {
        if !self.local(|local| Ok(local.acknowledged_missing_commit.is_some()))? {
            return Ok(());
        }
        let volume = record.volume.as_str();
        let deadline = capture.deadline;
        let seq = bounded(self.runtime.as_ref(), deadline, self.remote.max_seq(volume))
            .await?
            .map_err(|error| CoordinationError::Recovery(error.into()))?
            .ok_or_else(|| refused("SyncCommitRebaseUnavailable"))?;
        let next = granary_core::authority_answer::next_seq(Some(seq))
            .ok_or_else(|| refused("SyncCommitExhausted"))?;
        let head = bounded(
            self.runtime.as_ref(),
            deadline,
            PublishedRoot::read(
                self.remote.as_ref(),
                &record.volume,
                seq,
                None,
                &self.trusted,
            ),
        )
        .await??;
        let initial = root::decode_root(&record.frozen.initial_root)
            .map_err(|_| refused("SyncCommitSignature"))?;
        let parent = Some(head.id());
        if (parent, next) == (initial.parent, initial.seq) {
            return Ok(());
        }
        if next <= initial.seq {
            return Err(refused("SyncCommitRebaseUnavailable"));
        }
        self.merge_commit_manifest(
            &record.frozen,
            capture.capture.entries(),
            (parent, next),
            Some(head),
            None,
            deadline,
            MergePurpose::Verification(Conflict::default()),
            None,
            &Arc::new(DriveMaps::new(record.volume.clone())),
        )
        .await?;
        Ok(())
    }

    pub(super) fn commit_error(
        &self,
        error: CoordinationError,
        lane: &RetainedCommit,
    ) -> CoordinationError {
        self.lane_error(error, lane.publication, &lane.observation)
    }

    /// [`Self::commit_error`] from the two parts of the lane it reads.
    pub(super) fn lane_error(
        &self,
        error: CoordinationError,
        publication: [u8; 16],
        observation: &std::sync::Mutex<super::reporting::State>,
    ) -> CoordinationError {
        if matches!(
            &error,
            CoordinationError::Recovery(crate::RecoveryError::Journal(
                crate::PublicationStoreError {
                    kind: crate::PublicationStoreErrorKind::Fenced,
                    ..
                }
            ))
        ) {
            // The journal only fences the lane's own publication.
            CoordinationError::CommitFenced { publication }
        } else if matches!(
            &error,
            CoordinationError::Overlay(crate::OverlayError::Conflict)
                | CoordinationError::Recovery(crate::RecoveryError::Journal(
                    crate::PublicationStoreError {
                        kind: crate::PublicationStoreErrorKind::Conflict,
                        ..
                    }
                ))
        ) {
            if let Ok(mut state) = observation.lock() {
                state.terminal = Some(crate::CommitResult::Conflict);
            }
            self.local(|local| Ok(local.fence_commit_conflict()))
                .unwrap_or_else(|error| error)
        } else {
            error
        }
    }

    /// Verifies the retained candidates and checks the outgoing rebase
    /// against any supplied residual anchors. `maps` serves the binmaps that
    /// an earlier merge of this drive has read.
    pub(super) async fn verify_commit_record(
        self: &Arc<Self>,
        record: &Submission,
        entries: &[crate::OverlayEntry],
        deadline: tokio::time::Instant,
        conflict: &Conflict,
        mut anchors: Option<crate::overlay_store::ResidualAnchors>,
        maps: &Arc<DriveMaps>,
    ) -> Result<(), CoordinationError> {
        granary_core::retained_submission::validate(record)
            .map_err(|_| refused("SyncCommitRecord"))?;
        let initial = root::decode_root(&record.frozen.initial_root)
            .map_err(|_| refused("SyncCommitSignature"))?;
        let writer = self.local(|local| Ok(local.writer_uuid()))?;
        granary_store::crypto::check_head(
            &record.frozen.initial_root,
            record.volume.as_str(),
            initial.seq,
            &self.trusted,
        )
        .map_err(|_| refused("SyncCommitSignature"))?;
        let base = self
            .base
            .lock()
            .map_err(|_| refused("SyncBasePoisoned"))?
            .clone();
        if initial.writer_uuid != writer
            || initial.parent != Some(base.id())
            || !follows(base.seq(), initial.seq)
        {
            return Err(refused("SyncCommitCandidateBinding"));
        }
        for candidate in &record.candidates {
            let doc = granary_store::crypto::check_head(
                &candidate.root,
                record.volume.as_str(),
                candidate.seq,
                &self.trusted,
            )
            .map_err(|_| refused("SyncCommitSignature"))?;
            if doc.writer_uuid != writer {
                return Err(refused("SyncCommitCandidateBinding"));
            }
            if candidate.number > 1 && doc.seq > initial.seq {
                self.merge_commit_manifest(
                        &record.frozen,
                        entries,
                        (doc.parent, doc.seq),
                        None,
                        Some(doc.manifest_root),
                        deadline,
                        // New work can touch a remote path after the rebase
                        // was retained. Check only the candidate being sent.
                        if matches!(record.phase, granary_core::retained_submission::Phase::AwaitingAnswer { candidate: number, .. } if number == candidate.number)
                            && anchors.is_some()
                        {
                            MergePurpose::Attempt(conflict.clone(), anchors.take())
                        } else {
                            MergePurpose::Verification(conflict.clone())
                        },
                        None,
                        maps,
                    )
                    .await?;
            } else {
                if doc.seq != initial.seq || doc.parent != initial.parent {
                    return Err(refused("SyncCommitCandidateBinding"));
                }
                // A later candidate's merge authenticates the frozen namespace
                // after restoring its structure from the retained root.
                if record
                    .candidates
                    .iter()
                    .any(|c| c.number > 1 && c.seq > initial.seq)
                {
                    continue;
                }
                let engine = self.clone();
                let entries = entries.to_vec();
                self.runtime
                    .blocking(move || {
                        let content = engine
                            .content
                            .with_deadline(engine.runtime.clone(), deadline);
                        verify_commit_entries(doc.manifest_root, &entries, &content, None)
                    })
                    .await
                    .map_err(|_| refused("SyncMaterializationLost"))??;
            }
        }
        Ok(())
    }

    /// Loads mapped nodes and selects the frozen root's novel grain references,
    /// reading binmaps through `maps`.
    /// Only the frozen input supplies its parent. A competing head may already
    /// contain one of our new grains, so it cannot establish novelty.
    async fn load_commit_structure(
        &self,
        bytes: &[u8],
        base: Option<&VerifiedBase>,
        budget: &crate::sync::Budget<'_, ()>,
        nodes: &mut BTreeMap<GrainId, Vec<u8>>,
        deadline: tokio::time::Instant,
        maps: &MapReader<'_, R>,
    ) -> Result<(crate::publish::RemoteState, BTreeMap<GrainId, u32>), CoordinationError> {
        let doc = root::decode_root(bytes).map_err(|_| refused("SyncCommitSignature"))?;
        let unavailable = || {
            if self.runtime.now() >= deadline {
                refused("SyncDeadline")
            } else {
                refused("SyncCommitRebaseUnavailable")
            }
        };
        let remote = self.remote.as_ref();
        // The enclosing bound checks each poll. A ready transport may
        // start several reads in one poll, including a short-read retry.
        let before_read =
            || super::super::check_object_attempt(self.runtime.as_ref(), deadline, None);
        let load = async |bytes: &[u8], seq| {
            let checked =
                granary_store::crypto::check_head(bytes, self.volume.as_str(), seq, &self.trusted)
                    .map_err(|_| unavailable())?;
            crate::publish::state_from_checked_head(maps, bytes, &checked, before_read)
                .await
                .map_err(|_| unavailable())
        };
        let state = load(bytes, doc.seq).await?;
        let mut grains = crate::recovery::read_structure(
            remote,
            &LocalContent(self.content.as_ref()),
            &state,
            doc.manifest_root,
            nodes,
            Some(budget),
            before_read,
        )
        .await
        .map_err(|error| match error {
            crate::RecoveryError::Refused("SyncWorkspaceExhausted") => {
                refused("SyncWorkspaceExhausted")
            }
            _ => unavailable(),
        })?;
        if self.runtime.now() >= deadline {
            return Err(refused("SyncDeadline"));
        }
        if let Some(base) = base {
            let parent = load(base.bytes(), base.seq()).await?;
            grains.retain(|id, _| !parent.known.contains_key(id));
        }
        Ok((state, grains))
    }

    /// Verifies the capture's novel grains locally, storing each mapped
    /// replacement before opening the next grain.
    async fn restore_novel(
        &self,
        state: &crate::publish::RemoteState,
        novel: BTreeMap<GrainId, u32>,
        deadline: tokio::time::Instant,
    ) -> Result<BTreeMap<GrainId, usize>, CoordinationError> {
        use crate::RecoveryError;
        let mut verified = BTreeMap::new();
        let mut codec = granary_store::codec::GrainCodec::new()
            .map_err(|_| refused("SyncCommitRebaseUnavailable"))?;
        let local = LocalContent(self.content.as_ref());
        for (id, length) in novel {
            if self.runtime.now() >= deadline {
                return Err(refused("SyncDeadline"));
            }
            let result = crate::recovery::read_novel(
                self.remote.as_ref(),
                &local,
                state,
                &mut codec,
                id,
                length,
                || super::super::check_object_attempt(self.runtime.as_ref(), deadline, None),
            )
            .await;
            if self.runtime.now() >= deadline {
                return Err(refused("SyncDeadline"));
            }
            let (bytes, fetched) = result.map_err(|error| match error {
                RecoveryError::Invalid("local content read failed") => {
                    refused("SyncCommitRebaseUnavailable")
                }
                RecoveryError::Remote(error)
                    if matches!(
                        super::readback_refusal(&error),
                        CoordinationError::Refused("ViewRootUnavailable")
                    ) =>
                {
                    refused("SyncCommitRebaseUnavailable")
                }
                _ => refused("SyncCommitRebaseManifest"),
            })?;
            if fetched {
                let stored = self.content.repair_grain(id, &bytes);
                if self.runtime.now() >= deadline {
                    return Err(refused("SyncDeadline"));
                }
                stored?;
            }
            verified.insert(id, bytes.len());
        }
        Ok(verified)
    }

    /// Recomputes the merge and returns verified object lengths for publication.
    /// The worker that reads the inputs shares `maps` and holds the commit
    /// driver, so no other drive starts while it runs past a caller that
    /// stopped waiting. `drive` identifies the caller of a new merge so the
    /// refusal can say whether a running mount will retry it. A checked head
    /// can be supplied when the caller already read the target parent.
    #[expect(
        clippy::too_many_arguments,
        reason = "the retained inputs, the expected result, its bound and the drive's maps are independent"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "one operation authenticates ancestry, verifies the inputs and reconstructs the merge"
    )]
    pub(super) async fn merge_commit_manifest(
        self: &Arc<Self>,
        frozen: &FrozenIntent,
        entries: &[crate::OverlayEntry],
        (parent, seq): (Option<GrainId>, u64),
        published_head: Option<PublishedRoot>,
        expected_manifest: Option<GrainId>,
        deadline: tokio::time::Instant,
        purpose: MergePurpose,
        drive: Option<super::CommitDrive>,
        maps: &Arc<DriveMaps>,
    ) -> Result<(GrainId, BTreeMap<GrainId, usize>), CoordinationError> {
        let initial =
            root::decode_root(&frozen.initial_root).map_err(|_| refused("SyncCommitSignature"))?;
        let base = self
            .base
            .lock()
            .map_err(|_| refused("SyncBasePoisoned"))?
            .clone();
        if initial.parent != Some(base.id()) || !follows(base.seq(), initial.seq) {
            return Err(refused("SyncCommitRebaseManifest"));
        }
        let head_seq = seq
            .checked_sub(1)
            .filter(|n| *n >= base.seq())
            .ok_or_else(|| refused("SyncCommitRebaseManifest"))?;
        let mut expected = parent;
        let mut head = None;
        if seq > initial.seq {
            for n in (base.seq()..=head_seq).rev() {
                if n == head_seq
                    && let Some(published) = &published_head
                {
                    if published.seq() != n
                        || published.volume() != &initial.volume
                        || Some(published.id()) != expected
                    {
                        return Err(refused("SyncCommitRebaseUnavailable"));
                    }
                    expected = published.doc().parent;
                    head = Some(published.bytes().to_vec());
                    continue;
                }
                let bytes = bounded(
                    self.runtime.as_ref(),
                    deadline,
                    self.remote.get_root(initial.volume.as_str(), n),
                )
                .await?
                .map_err(|_| refused("SyncCommitRebaseUnavailable"))?
                .ok_or_else(|| refused("SyncCommitRebaseUnavailable"))?;
                let doc = granary_store::crypto::check_head(
                    &bytes,
                    initial.volume.as_str(),
                    n,
                    &self.trusted,
                )
                .map_err(|_| refused("SyncCommitRebaseUnavailable"))?;
                if Some(GrainId::of(&bytes)) != expected
                    || (n == base.seq() && expected != Some(base.id()))
                {
                    return Err(refused("SyncCommitRebaseUnavailable"));
                }
                expected = doc.parent;
                if head.is_none() {
                    head = Some(bytes);
                }
            }
        }
        let limit = self
            .state
            .lock()
            .map_err(|_| refused("SyncStatePoisoned"))?
            .commit_workspace
            .as_ref()
            .ok_or_else(|| refused("SyncCommitContext"))?
            .bytes;
        let budget = crate::sync::Budget::new(&(), limit, None);
        let maps_limit = drive_maps_limit(limit);
        #[cfg(test)]
        let maps_limit = self.drive_maps_limit.get().copied().unwrap_or(maps_limit);
        let read = MergeReadGuard {
            maps: maps.clone(),
            _driver: driver::DriverGuard::share(&self.commit_driver, &self.floor_changed),
        };
        let engine = self.clone();
        let frozen = frozen.initial_root.clone();
        let parent_base = base.clone();
        let (head, recovered, budget, verified) = self
            .runtime
            .blocking_async(move || async move {
                // Capture the whole guard even if the future is never polled.
                let read = read;
                let reader = MapReader {
                    remote: engine.remote.as_ref(),
                    maps: &read.maps,
                    limit: maps_limit,
                };
                let mut nodes = BTreeMap::new();
                let (state, novel) = bounded(
                    engine.runtime.as_ref(),
                    deadline,
                    engine.load_commit_structure(
                        &frozen,
                        Some(&parent_base),
                        &budget,
                        &mut nodes,
                        deadline,
                        &reader,
                    ),
                )
                .await??;
                let verified = match bounded(
                    engine.runtime.as_ref(),
                    deadline,
                    engine.restore_novel(&state, novel, deadline),
                )
                .await?
                {
                    Ok(verified) => Some(verified),
                    // Recompute a retained manifest even when file data is
                    // unavailable so a forged candidate still fails as corrupt.
                    Err(CoordinationError::Refused("SyncCommitRebaseUnavailable"))
                        if expected_manifest.is_some() && head.is_some() =>
                    {
                        None
                    }
                    Err(error) => return Err(error),
                };
                drop(state);
                let head = if let Some(bytes) = head {
                    let (state, _) = bounded(
                        engine.runtime.as_ref(),
                        deadline,
                        engine.load_commit_structure(
                            &bytes, None, &budget, &mut nodes, deadline, &reader,
                        ),
                    )
                    .await??;
                    Some((bytes, state))
                } else {
                    None
                };
                Ok::<_, CoordinationError>((head, nodes, budget, verified))
            })
            .await
            .map_err(|_| refused("SyncMaterializationLost"))??;
        let engine = self.clone();
        let entries = entries.to_vec();
        self.runtime
            .blocking(move || {
                let content = engine
                    .content
                    .with_deadline(engine.runtime.clone(), deadline);
                let intact = verified.is_some();
                let mut verified = verified.unwrap_or_default();
                for (id, node) in recovered {
                    if engine.runtime.now() >= deadline {
                        return Err(refused("SyncDeadline"));
                    }
                    content.put_object(id, &node)?;
                    verified.insert(id, node.len());
                }
                let Some((bytes, state)) = head else {
                    return Ok((initial.manifest_root, verified));
                };
                verify_commit_entries(initial.manifest_root, &entries, &content, None).map_err(
                    |error| match error {
                        CoordinationError::Refused("SyncCommitManifest")
                        | CoordinationError::Overlay(
                            crate::OverlayError::CaptureCoverageLost
                            | crate::OverlayError::ContentUnavailable,
                        ) => refused("SyncCommitRebaseUnavailable"),
                        _ => error,
                    },
                )?;
                let local = driver::build_landed_entries(initial.manifest_root, &entries, &content)
                    .map_err(|_| refused("SyncCommitRebaseUnavailable"))?;
                let head = VerifiedBase::attach_validated(
                    bytes,
                    initial.volume.as_str(),
                    &engine.trusted,
                    &content,
                    state,
                )
                .map_err(|_| refused("SyncCommitRebaseUnavailable"))?;
                // Resolve remote file payloads for canonical reconstruction, including
                // files absent from the lane and files whose kind the head changed.
                driver::build_landed_entries(head.manifest_root(), &[], &content)
                    .map_err(|_| refused("SyncCommitRebaseUnavailable"))?;
                let conflict = |path: &[granary_core::manifest::Name]| {
                    // A diagnostic recomputation with missing evidence must
                    // neither report a path nor fence the lane.
                    if !intact {
                        return refused("SyncCommitRebaseUnavailable");
                    }
                    let reporter = match &purpose {
                        MergePurpose::Attempt(reporter, _) => {
                            engine.metrics.record_rebase_conflict();
                            reporter
                        }
                        MergePurpose::Verification(reporter) => reporter,
                    };
                    reporter.record(crate::local_report::namespace_path(path));
                    CoordinationError::Overlay(crate::OverlayError::Conflict)
                };
                let merged = crate::merge_manifests(base.manifest_root(), &local, &head, &content)
                    .map_err(|error| match error {
                        crate::RebaseError::Conflict(overlap) => conflict(&overlap.path),
                        crate::RebaseError::InvalidManifest => {
                            refused("SyncCommitRebaseUnavailable")
                        }
                    })?;
                // The residual replays over this base only where it equals the
                // projection; refuse before the rebased candidate can land.
                if let MergePurpose::Attempt(_, Some(anchors)) = &purpose
                    && let Some(path) = anchors.mismatch(&local, &merged)
                {
                    return Err(conflict(&path));
                }
                // The mount must be able to hold what lands, so a new candidate
                // past a journal limit is refused before it is prepared. An
                // expected manifest names a candidate that may already have landed.
                if expected_manifest.is_none() {
                    crate::overlay_store::validate_tree_paths(&merged, |path, passed| {
                        // A lost store lock fails the commit on its own.
                        let _ = engine.local(|local| {
                            use crate::local_report::{CapRetry, PathLimitAction};
                            let command = local.refusal_command();
                            let mounted = matches!(
                                (drive, command),
                                (
                                    Some(
                                        super::CommitDrive::Background(_)
                                            | super::CommitDrive::Mount(_)
                                    ),
                                    CapRetry::Mount
                                )
                            ) && !local.mutations_closed();
                            let action = if mounted {
                                PathLimitAction::ResumeCommit
                            } else {
                                PathLimitAction::Retry(command)
                            };
                            local.warn_path_limit(path, passed, action);
                            Ok(())
                        });
                    })?;
                }
                let (manifest, nodes) = crate::sync::objects::entries_tree_with_reuse(
                    &merged,
                    &content,
                    |id| {
                        content
                            .payload(id)
                            .map_err(|_| crate::PublishError::BadPlan)
                    },
                    |id, len| {
                        if verified.contains_key(id) {
                            return Ok(true);
                        }
                        budget
                            .charge_reserved(len as u64)
                            .map_err(|error| budget.publication_error(error))?;
                        Ok(false)
                    },
                )
                .map_err(|_| {
                    if budget
                        .workspace_refused
                        .load(std::sync::atomic::Ordering::Acquire)
                    {
                        refused("SyncWorkspaceExhausted")
                    } else {
                        refused("SyncCommitRebaseUnavailable")
                    }
                })?;
                if expected_manifest.is_some_and(|expected| expected != manifest) {
                    return Err(refused("SyncCommitRebaseManifest"));
                }
                if !intact {
                    return Err(refused("SyncCommitRebaseUnavailable"));
                }
                for (id, bytes) in nodes {
                    content.put_object(id, &bytes)?;
                    verified.insert(id, bytes.len());
                }
                Ok((manifest, verified))
            })
            .await
            .map_err(|_| refused("SyncMaterializationLost"))?
    }
}
