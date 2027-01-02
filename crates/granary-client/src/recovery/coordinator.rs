// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthorityTransport, MISSING_PROBE_ROOT, Overtaken, PublicationHandle, PublicationJournal,
    PublicationOutcome, PublicationResult, RecoveryError, RecoveryIntent, RecoveryParts,
    clear_pruned_response, compare, deferred_answer_pending,
    preparation::{self, RequiredParent},
    probe, retire,
    types::{
        CommitAttemptBudget, DISPATCH_ATTEMPTS, MAX_RESEND_BACKOFF, MAX_UNAVAILABLE_EXEMPTIONS,
    },
};
use crate::{
    AuthorityError, CheckedConflict, OwnedCandidate, Policy, PublishRefusal, PublishRequest,
    PublishResponse, ServiceReason, StatusResponse,
    authority_transport::{AnswerDisagreement, answer_tuple, check_answer},
    observe::{RecoverEvent, recover},
};
use granary_core::{
    authlog::Epoch,
    authority_answer::{self, Bound, PublishAnswer},
    hash::GrainId,
    identity::WriterIdentity,
    retained_submission::{
        self as retained, Candidate, Completion, Evidence, FrozenIntent, LastResponse, Phase,
        Probe, ProbeReason, RequestIdentity, Role, Scope, Submission,
    },
    root::{self, VolumeName},
    rootstore::{RefusalKind, RootStoreError},
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Obtain the coordinator's checked bootstrap without creating a publication.
/// A non-observed answer is returned as `RecoveryError::Bootstrap`; no POST or
/// journal mutation is possible. Callers still own route and write admission.
/// # Errors
/// Transport failure or a checked bootstrap refusal/service response.
/// # Cancellation safety
/// Dropping abandons only a read and creates no retained submission.
pub async fn bootstrap_publication<T: AuthorityTransport>(
    transport: &T,
    volume: &VolumeName,
) -> Result<crate::CheckedStatus, RecoveryError> {
    match transport.status_once(volume.as_str()).await? {
        StatusResponse::Observed(status) => Ok(status),
        other => Err(RecoveryError::Bootstrap(Box::new(other))),
    }
}

/// Prepare an explicitly new publication, after acquiring publication access and
/// harvesting into the borrowed journal's store. Journal admission precedes
/// bootstrap and uploads. Resume pending state with `resume_publication`.
/// The tree replaces the version verified during preparation. Use
/// [`begin_publication_on_parent`] to require a specific parent.
/// # Errors
/// As for [`begin_publication_on_parent`], but never [`RecoveryError::ParentChanged`].
/// # Cancellation safety
/// As for [`begin_publication_on_parent`].
pub async fn begin_publication<T: AuthorityTransport, J: PublicationJournal>(
    p: RecoveryParts<'_, T, J>,
    scope: Scope,
    volume: VolumeName,
    manifest: GrainId,
    policy: Policy,
) -> Result<PublicationResult, RecoveryError> {
    begin_whole_tree(
        p,
        scope,
        volume,
        WholeTreeSource::Manifest(manifest),
        policy,
        None,
    )
    .await
}

/// Prepare an explicitly new whole-tree publication on `parent`, the root id of
/// the version that was newest before the source was read, or `None` for an
/// empty volume. It never replaces any other version. The caller has acquired
/// publication access and harvested into the borrowed journal's store. Existing
/// pending state refuses before bootstrap or uploads; use its handle with
/// [`resume_publication`].
/// # Errors
/// [`RecoveryError::ParentChanged`] before a publication is saved when `parent`
/// is not the newest version any more.
/// Journal refusal, bootstrap failure, unavailable entropy or invalid content/trust,
/// and a version whose metadata check exceeds the budget of a reader.
/// # Cancellation safety
/// Before the initial barrier no POST is eligible. Afterwards the retained phase
/// is authoritative and resuming never harvests source files.
pub async fn begin_publication_on_parent<T: AuthorityTransport, J: PublicationJournal>(
    p: RecoveryParts<'_, T, J>,
    scope: Scope,
    volume: VolumeName,
    manifest: GrainId,
    policy: Policy,
    parent: Option<GrainId>,
) -> Result<PublicationResult, RecoveryError> {
    let required = RequiredParent(parent);
    begin_whole_tree(
        p,
        scope,
        volume,
        WholeTreeSource::Manifest(manifest),
        policy,
        Some(required),
    )
    .await
}

/// Selects how a harvested publication starts in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarvestedPublicationStart {
    /// Load the selected journal before preparation.
    New,
    /// Check the finished record before preparation and load it only after preparation succeeds.
    ReplaceCompletion,
}

/// Begins a whole-tree CLI publication and saves its harvested source evidence.
///
/// # Errors
/// As for [`begin_publication_on_parent`]. Replacing a completion also refuses
/// if the journal cannot admit replacement of the selected finished record.
///
/// # Cancellation safety
/// As for [`begin_publication_on_parent`]. The source evidence crosses the
/// initial journal barrier with the publication ID.
pub async fn begin_harvested_publication_on_parent<T: AuthorityTransport, J: PublicationJournal>(
    p: RecoveryParts<'_, T, J>,
    scope: Scope,
    volume: VolumeName,
    source: crate::HarvestedSource,
    policy: Policy,
    parent: Option<GrainId>,
    start: HarvestedPublicationStart,
) -> Result<PublicationResult, RecoveryError> {
    begin_whole_tree(
        p,
        scope,
        volume,
        WholeTreeSource::Harvested(source, start),
        policy,
        Some(RequiredParent(parent)),
    )
    .await
}

/// A whole tree either supplied by ID or captured for the checked CLI route.
enum WholeTreeSource {
    Manifest(GrainId),
    Harvested(crate::HarvestedSource, HarvestedPublicationStart),
}

/// Verifies the newest version and any required parent, then saves and drives a
/// publication on that version.
async fn begin_whole_tree<T: AuthorityTransport, J: PublicationJournal>(
    mut p: RecoveryParts<'_, T, J>,
    scope: Scope,
    volume: VolumeName,
    source: WholeTreeSource,
    policy: Policy,
    required_parent: Option<RequiredParent>,
) -> Result<PublicationResult, RecoveryError> {
    scope.digest()?;
    if policy.min_prefix_bits > 12 {
        return Err(RecoveryError::Invalid("invalid preparation policy"));
    }
    let (manifest, source_directory, start) = match source {
        WholeTreeSource::Manifest(manifest) => (manifest, None, HarvestedPublicationStart::New),
        WholeTreeSource::Harvested(source, start) => (source.manifest, source.directory, start),
    };
    let replacing_completion = start == HarvestedPublicationStart::ReplaceCompletion;
    let retained_epoch = if replacing_completion {
        p.journal.check_can_replace_completion(&scope, &volume)?;
        None
    } else {
        load_retained_epoch_for_begin(p.journal, &scope, &volume)?
    };
    let status = bootstrap_publication(p.transport, &volume).await?;
    let publication_id = draw(&mut p)?;
    let writer_identity = draw(&mut p)?;
    let operation = draw(&mut p)?;
    let base = preparation::verify_base(
        p.transport,
        &mut *p.journal,
        &scope,
        &volume,
        p.publisher_keys,
        preparation::BaseHistory::Numbered(required_parent),
    )
    .await?;
    let objects = preparation::closure(&mut p, &volume, manifest, None).await?;
    let prepared = crate::publish::prepare_from_state(
        p.transport,
        &objects.overlay(&*p.journal),
        manifest,
        crate::HarvestStats::default(),
        &volume,
        p.signer,
        &WriterIdentity::from_bytes(writer_identity),
        p.clock.now(),
        policy,
        base.into_state(),
        crate::publish::ReaderBudget::Checked,
    )
    .await?;
    let owned = OwnedCandidate::new(volume.as_str(), prepared.root_bytes.clone().into())
        .map_err(|_| RecoveryError::Invalid("prepared candidate"))?;
    // Keep the finished generation intact if preparation fails.
    let retained_epoch = if replacing_completion {
        load_retained_epoch_for_begin(p.journal, &scope, &volume)?
    } else {
        retained_epoch
    };
    let epoch = retained_epoch
        .unwrap_or(status.observation().epoch)
        .to_bytes();
    let identity = RequestIdentity { epoch, operation };
    let mut record = Submission {
        generation: 1,
        publication_id,
        scope,
        volume,
        frozen: FrozenIntent {
            source_directory,
            writer_identity,
            min_prefix_bits: policy.min_prefix_bits,
            initial_root: prepared.root_bytes,
        },
        current: Some(identity),
        candidates: vec![new_candidate(1, identity, &owned)],
        phase: Phase::Ready,
        last_response: None,
        unavailable_exemptions: 0,
    };
    #[cfg(feature = "publish-restart-tests")]
    restart_point("begin", "before", &record)?;
    p.journal.begin(&record)?;
    #[cfg(feature = "publish-restart-tests")]
    restart_point("begin", "after", &record)?;
    drive(
        &mut p,
        &mut record,
        false,
        None,
        RecoveryIntent::Continue,
        None,
        None,
    )
    .await
}

/// Loads through the begin barrier and carries forward a completed record's epoch.
fn load_retained_epoch_for_begin(
    journal: &mut impl PublicationJournal,
    scope: &Scope,
    volume: &VolumeName,
) -> Result<Option<Epoch>, RecoveryError> {
    match journal.load_for_begin(scope, volume)? {
        Some(Submission {
            phase: Phase::Complete(done),
            ..
        }) => Ok(done.epoch_knowledge()),
        Some(_) => Err(RecoveryError::Invalid("publication is not complete")),
        None => Ok(None),
    }
}

/// Retain and submit an already signed prepared root without constructing a
/// replacement. The caller supplies the adopted store writer; the verified head
/// must still be this root's own parent. Journal admission precedes bootstrap
/// and uploads.
/// # Errors
/// Foreign writer/base, invalid signatures or closure, unresolved publication,
/// entropy, transport or persistence failure.
pub async fn begin_exact_publication<T: AuthorityTransport, J: PublicationJournal>(
    mut p: RecoveryParts<'_, T, J>,
    scope: Scope,
    volume: VolumeName,
    writer: [u8; 16],
    bytes: Vec<u8>,
) -> Result<PublicationResult, RecoveryError> {
    scope.digest()?;
    if p.journal
        .load_for_begin(&scope, &volume)?
        .is_some_and(|r| !r.is_complete())
    {
        return Err(RecoveryError::Invalid("publication is not complete"));
    }
    let doc = granary_core::root::decode_root(&bytes)
        .map_err(|_| RecoveryError::Invalid("exact prepared root"))?;
    granary_store::crypto::check_head(&bytes, volume.as_str(), doc.seq, p.publisher_keys)
        .map_err(|_| RecoveryError::Invalid("exact prepared signature"))?;
    if doc.writer_uuid != writer {
        return Err(RecoveryError::Invalid("exact prepared writer"));
    }
    let status = bootstrap_publication(p.transport, &volume).await?;
    let base = preparation::verify_base(
        p.transport,
        &mut *p.journal,
        &scope,
        &volume,
        p.publisher_keys,
        preparation::BaseHistory::Numbered(None),
    )
    .await?
    .into_state();
    if doc.seq != base.seq || doc.parent != base.parent {
        return Err(RecoveryError::Invalid("exact prepared parent changed"));
    }
    let frozen = FrozenIntent {
        source_directory: None,
        writer_identity: writer,
        min_prefix_bits: 0,
        initial_root: bytes.clone(),
    };
    preparation::reconstruct(&mut p, &volume, &frozen).await?;
    let owned = OwnedCandidate::new(volume.as_str(), bytes.into())
        .map_err(|_| RecoveryError::Invalid("exact prepared candidate"))?;
    let identity = RequestIdentity {
        epoch: status.observation().epoch.to_bytes(),
        operation: draw(&mut p)?,
    };
    let mut record = Submission {
        generation: 1,
        publication_id: draw(&mut p)?,
        scope,
        volume,
        frozen,
        current: Some(identity),
        candidates: vec![new_candidate(1, identity, &owned)],
        phase: Phase::Ready,
        last_response: None,
        unavailable_exemptions: 0,
    };
    p.journal.begin(&record)?;
    drive(
        &mut p,
        &mut record,
        true,
        None,
        RecoveryIntent::Continue,
        None,
        None,
    )
    .await
}

/// What an explicit recovery of a selected prepared root found or drove.
#[derive(Debug)]
pub enum SelectedPublication {
    /// The verified chain contains the prepared root or an equal manifest.
    Subsumed { by_seq: u64, by_root: GrainId },
    /// The verified chain does not reach the prepared root's parent.
    Stale,
    /// The prepared root, exact on its parent or merged onto the head.
    Driven(Box<PublicationResult>),
}

/// Classify a selected prepared root against the verified head before any
/// diff, then publish it exactly onto its unchanged parent, or merged against
/// that parent onto the head and signed with `writer`. The journal must hold
/// a recovered set, so no file grain outside the prepared root's delta is read.
/// # Errors
/// A journal without a recovered set, a writer other than the recovering
/// store's own, an unresolved publication, an untrusted or foreign prepared
/// root, a broken remote chain, a merge conflict, entropy, transport or
/// persistence failure.
pub async fn begin_selected_publication<T: AuthorityTransport, J: PublicationJournal>(
    mut p: RecoveryParts<'_, T, J>,
    scope: Scope,
    volume: VolumeName,
    writer: [u8; 16],
    bytes: Vec<u8>,
) -> Result<SelectedPublication, RecoveryError> {
    scope.digest()?;
    let Some(recovered) = p.journal.recovered() else {
        return Err(RecoveryError::Invalid(
            "selected publication needs a recovered set",
        ));
    };
    // Every candidate is signed as `writer`, and only the store's own writer
    // holds the grant its retained writes require.
    if recovered.writer != Some(writer) {
        return Err(RecoveryError::Invalid("selected writer"));
    }
    if p.journal
        .load(&scope, &volume)?
        .is_some_and(|r| !r.is_complete())
    {
        return Err(RecoveryError::Invalid("publication is not complete"));
    }
    let SelectedRelation {
        prepared,
        head,
        relation,
        ..
    } = selected_relation(
        p.transport,
        &mut *p.journal,
        p.publisher_keys,
        &scope,
        &volume,
        (writer, &bytes),
        SelectionProof::Manifest,
    )
    .await?;
    match relation {
        crate::HeadRelation::Subsumed { by_seq, by_root } => {
            recover(subsumed_event(prepared.id(), head, by_seq, by_root));
            Ok(SelectedPublication::Subsumed { by_seq, by_root })
        }
        crate::HeadRelation::Stale => {
            recover(RecoverEvent::Stale);
            Ok(SelectedPublication::Stale)
        }
        crate::HeadRelation::Corrupt => {
            Err(RecoveryError::RemoteIntegrity("prepared root ancestry"))
        }
        crate::HeadRelation::NeedsRebase { chain } if chain.is_empty() => {
            let result = begin_exact_publication(p, scope, volume, writer, bytes).await?;
            report_landing(&result, None);
            Ok(SelectedPublication::Driven(Box::new(result)))
        }
        crate::HeadRelation::NeedsRebase { chain } => {
            // Candidate 1 must carry the frozen manifest, so the exact root
            // is retained unsent and the first drive cycle rebases it, as a
            // stale-base answer would: the merged candidate is the second.
            let status = bootstrap_publication(p.transport, &volume).await?;
            let identity = RequestIdentity {
                epoch: status.observation().epoch.to_bytes(),
                operation: draw(&mut p)?,
            };
            let mut record = Submission {
                generation: 1,
                publication_id: draw(&mut p)?,
                scope,
                volume,
                frozen: FrozenIntent {
                    source_directory: None,
                    writer_identity: writer,
                    min_prefix_bits: 0,
                    initial_root: bytes,
                },
                current: Some(identity),
                candidates: vec![new_candidate(1, identity, &prepared)],
                phase: Phase::Rebase,
                last_response: None,
                unavailable_exemptions: 0,
            };
            p.journal.begin(&record)?;
            let result = drive(
                &mut p,
                &mut record,
                false,
                Some(writer),
                RecoveryIntent::ExplicitRecovery,
                None,
                None,
            )
            .await?;
            report_landing(&result, Some(chain.len()));
            Ok(SelectedPublication::Driven(Box::new(result)))
        }
    }
}

/// Report a selected publication's landing, and the chain it was merged
/// across when it was rebased.
fn report_landing(result: &PublicationResult, chain_len: Option<usize>) {
    let PublicationOutcome::Landed(done) = &result.outcome else {
        return;
    };
    if let Ok(doc) = root::decode_root(&done.root) {
        recover(RecoverEvent::Landed(doc.seq));
    }
    if let Some(len) = chain_len.and_then(|len| u64::try_from(len).ok()) {
        recover(RecoverEvent::Rebased(len));
    }
}

pub(super) fn subsumed_event(
    prepared: GrainId,
    head: Option<u64>,
    by_seq: u64,
    by_root: GrainId,
) -> RecoverEvent {
    let relation = match (by_root == prepared, Some(by_seq) == head) {
        (false, _) => crate::SubsumedRelation::Later,
        (true, true) => crate::SubsumedRelation::Equal,
        (true, false) => crate::SubsumedRelation::Descendant,
    };
    RecoverEvent::Subsumed(relation, by_seq)
}

/// The selected candidate's relation to the verified head.
#[derive(Debug)]
pub(crate) struct SelectedRelation {
    pub(super) prepared: OwnedCandidate,
    pub(super) head: Option<u64>,
    pub(crate) relation: crate::HeadRelation,
    pub(crate) head_bytes: Vec<u8>,
    pub(crate) parent_bytes: Option<Vec<u8>>,
}

/// The publication evidence required to classify a saved selection.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SelectionProof {
    Manifest,
    Exact,
    ExactCached,
}

/// Classify the selected prepared root without creating a publication. The
/// head's structure and ancestor roots share the publication path's verification.
/// A clean selection can resume from previously cached, hash-linked roots.
/// # Cancellation safety
/// Dropping leaves verified immutable objects available to the next attempt.
pub(crate) async fn selected_relation<T: AuthorityTransport, J: PublicationJournal>(
    transport: &T,
    journal: &mut J,
    keys: &granary_store::crypto::TrustedKeys,
    scope: &Scope,
    volume: &VolumeName,
    (writer, bytes): ([u8; 16], &[u8]),
    proof: SelectionProof,
) -> Result<SelectedRelation, RecoveryError> {
    let doc = granary_core::root::decode_root(bytes)
        .map_err(|_| RecoveryError::Invalid("exact prepared root"))?;
    granary_store::crypto::check_head(bytes, volume.as_str(), doc.seq, keys)
        .map_err(|_| RecoveryError::Invalid("exact prepared signature"))?;
    if doc.writer_uuid != writer {
        return Err(RecoveryError::Invalid("exact prepared writer"));
    }
    let prepared = OwnedCandidate::new(volume.as_str(), bytes.to_vec().into())
        .map_err(|_| RecoveryError::Invalid("exact prepared candidate"))?;
    let resume_history = matches!(proof, SelectionProof::ExactCached);
    let (head_bytes, state) = preparation::verify_base(
        transport,
        journal,
        scope,
        volume,
        keys,
        if resume_history {
            preparation::BaseHistory::Cached
        } else {
            preparation::BaseHistory::Numbered(None)
        },
    )
    .await?
    .into_head();
    let head = state.seq.checked_sub(1);
    let exact = !matches!(proof, SelectionProof::Manifest);
    let mut parent_bytes = None;
    let relation = match (state.parent, head) {
        (Some(head_id), Some(_)) => {
            let head_doc = root::decode_root(&head_bytes)
                .map_err(|_| RecoveryError::RemoteIntegrity("untrusted head"))?;
            preparation::read_structure(
                transport,
                journal,
                &state,
                head_doc.manifest_root,
                &mut BTreeMap::new(),
                None,
                || Ok(()),
            )
            .await?;
            let walk =
                crate::sync::rebase::HeadWalk::new(prepared.id(), &doc, head_doc, head_id, exact);
            let (relation, parent) = read_selection_ancestors(
                transport,
                journal,
                volume,
                walk,
                resume_history,
                doc.parent,
            )
            .await?;
            if resume_history {
                parent_bytes =
                    parent.or_else(|| (doc.parent == Some(head_id)).then(|| head_bytes.clone()));
            }
            relation
        }
        _ if doc.seq == 1 && doc.parent.is_none() => {
            crate::HeadRelation::NeedsRebase { chain: vec![] }
        }
        _ => {
            return Err(RecoveryError::RemoteIntegrity(
                "empty authority for parented prepared root",
            ));
        }
    };
    Ok(SelectedRelation {
        prepared,
        head,
        relation,
        head_bytes,
        parent_bytes,
    })
}

/// Classifies the chain below the verified head, retaining the parent when resuming from cache.
/// # Cancellation safety
/// Dropping leaves any completed cache writes available on retry.
async fn read_selection_ancestors<T: AuthorityTransport, J: PublicationJournal>(
    transport: &T,
    journal: &mut J,
    volume: &VolumeName,
    mut walk: crate::sync::rebase::HeadWalk,
    resume_history: bool,
    selected_parent: Option<GrainId>,
) -> Result<(crate::HeadRelation, Option<Vec<u8>>), RecoveryError> {
    let mut parent = None;
    while let Some((seq, expected)) = walk.next_link() {
        let Some(id) = expected else {
            return Ok((crate::HeadRelation::Corrupt, None));
        };
        let bytes = if resume_history
            && let Ok(bytes) = journal.get(&id)
            && walk.advance(&bytes)
        {
            tokio::task::yield_now().await;
            bytes
        } else {
            let Some(bytes) = transport.probe_root_once(volume.as_str(), seq).await? else {
                return Ok((crate::HeadRelation::Corrupt, None));
            };
            if !walk.advance(&bytes) {
                return Err(RecoveryError::RemoteIntegrity("prepared root ancestry"));
            }
            preparation::cache_history_root(journal, &id, &bytes)?;
            bytes
        };
        if resume_history && selected_parent == Some(id) {
            parent = Some(bytes);
        }
    }
    Ok((walk.into_relation(), parent))
}

/// Continue the exact publication selected by its local handle. Completion is
/// terminal. A loaded rebase, interrupted probe or retained unresolved probe
/// requires explicit recovery, except that a saved alternate reply makes even
/// ordinary continuation check the store without dispatch. A completed check
/// that restores Ready allows ordinary continuation.
/// # Errors
/// Ownership, identity, format, persistence or entropy failure. No journal error
/// is followed by network work on the failed handle.
/// # Cancellation safety
/// The full-generation barriers record every send and catalogue probe first.
/// Cancellation therefore leaves retained uncertainty or an interrupted probe.
pub async fn resume_publication<T: AuthorityTransport, J: PublicationJournal>(
    p: RecoveryParts<'_, T, J>,
    handle: &PublicationHandle,
    intent: RecoveryIntent,
) -> Result<PublicationResult, RecoveryError> {
    resume_publication_mode(p, handle, intent, false, None, None, None).await
}

/// Resume an exact prepared candidate; changed parents require a separate
/// recovery decision. This entry never constructs or signs a replacement.
/// # Errors
/// Invalid retained writer/signatures, ownership, format, transport or persistence.
pub async fn resume_exact_publication<T: AuthorityTransport, J: PublicationJournal>(
    p: RecoveryParts<'_, T, J>,
    handle: &PublicationHandle,
    intent: RecoveryIntent,
) -> Result<PublicationResult, RecoveryError> {
    resume_publication_mode(p, handle, intent, true, None, None, None).await
}

/// Resumes a retained store publication for the given writer.
pub(crate) async fn resume_store_publication<T: AuthorityTransport, J: PublicationJournal>(
    p: RecoveryParts<'_, T, J>,
    handle: &PublicationHandle,
    intent: RecoveryIntent,
    writer: [u8; 16],
    budget: Option<CommitAttemptBudget>,
    accept_rebase: Option<preparation::AcceptRebase<'_>>,
) -> Result<PublicationResult, RecoveryError> {
    resume_publication_mode(
        p,
        handle,
        intent,
        false,
        Some(writer),
        budget,
        accept_rebase,
    )
    .await
}

/// Resumes a retained publication as a commit of `writer`, which may be prepared
/// again on a newer version. It exists for the simulator, whose crate cannot
/// call `resume_store_publication`; no command uses it.
/// # Errors
/// As for [`resume_publication`], and a candidate that names another writer.
/// # Cancellation safety
/// As for [`resume_publication`].
#[doc(hidden)]
pub async fn resume_commit_publication<T: AuthorityTransport, J: PublicationJournal>(
    p: RecoveryParts<'_, T, J>,
    handle: &PublicationHandle,
    intent: RecoveryIntent,
    writer: [u8; 16],
) -> Result<PublicationResult, RecoveryError> {
    resume_store_publication(p, handle, intent, writer, None, None).await
}

/// Loads and verifies the retained publication before driving it.
async fn resume_publication_mode<T: AuthorityTransport, J: PublicationJournal>(
    mut p: RecoveryParts<'_, T, J>,
    handle: &PublicationHandle,
    intent: RecoveryIntent,
    exact: bool,
    writer: Option<[u8; 16]>,
    budget: Option<CommitAttemptBudget>,
    accept_rebase: Option<preparation::AcceptRebase<'_>>,
) -> Result<PublicationResult, RecoveryError> {
    let mut record = p
        .journal
        .load(&handle.scope, &handle.volume)?
        .ok_or(RecoveryError::Invalid("no retained publication"))?;
    retained::validate(&record)?;
    if record.publication_id != handle.publication_id
        || record.scope != handle.scope
        || record.volume != handle.volume
    {
        return Err(RecoveryError::Invalid("publication handle mismatch"));
    }
    if writer.is_none() {
        p.journal.check_generic_resume(&record)?;
        let initial =
            root::decode_root(&record.frozen.initial_root).map_err(retained::Error::from)?;
        for candidate in &record.candidates {
            let doc = root::decode_root(&candidate.root).map_err(retained::Error::from)?;
            if doc.manifest_root != initial.manifest_root {
                return Err(retained::Error::Invalid("frozen manifest").into());
            }
        }
    }
    if exact || writer.is_some() {
        for candidate in &record.candidates {
            let doc = granary_store::crypto::check_head(
                &candidate.root,
                record.volume.as_str(),
                candidate.seq,
                p.publisher_keys,
            )
            .map_err(|_| RecoveryError::Invalid("exact prepared signature"))?;
            if doc.writer_uuid != writer.unwrap_or(record.frozen.writer_identity) {
                return Err(RecoveryError::Invalid("exact prepared writer"));
            }
        }
    }
    if record.is_complete() {
        return Ok(result(&record, PublicationOutcome::Pending, None, None));
    }
    if writer.is_some() {
        // A writer-owned continuation can merge other changes into the whole tree.
        record.frozen.source_directory = None;
    }
    Box::pin(drive(
        &mut p,
        &mut record,
        exact,
        writer,
        intent,
        budget,
        accept_rebase,
    ))
    .await
}

fn draw<T, J>(p: &mut RecoveryParts<'_, T, J>) -> Result<[u8; 16], RecoveryError> {
    let mut bytes = [0; 16];
    p.secure.fill(&mut bytes)?;
    Ok(bytes)
}
fn new_candidate(number: u64, request: RequestIdentity, owned: &OwnedCandidate) -> Candidate {
    Candidate {
        number,
        role: Role::Active,
        request,
        seq: owned.seq(),
        id: owned.id(),
        root: owned.bytes().to_vec(),
        evidence: Evidence::default(),
    }
}
#[cfg(feature = "publish-restart-tests")]
fn restart_point(cut: &str, side: &str, record: &Submission) -> Result<(), RecoveryError> {
    crate::publish_restart::point(cut, side, record).map_err(|e| {
        crate::PublicationStoreError {
            path: std::path::PathBuf::new(),
            reason: e.to_string(),
            kind: crate::PublicationStoreErrorKind::Refused,
        }
        .into()
    })
}

async fn save<J: PublicationJournal>(
    journal: &mut J,
    record: &mut Submission,
) -> Result<(), RecoveryError> {
    let cut = match record.phase {
        Phase::ProbeStarted(_) => Some("probe-save"),
        Phase::AwaitingAnswer { .. } => Some("attempt-save"),
        _ => None,
    };
    save_at(journal, record, cut).await
}

async fn save_at<J: PublicationJournal>(
    journal: &mut J,
    record: &mut Submission,
    cut: Option<&str>,
) -> Result<(), RecoveryError> {
    #[cfg(not(feature = "publish-restart-tests"))]
    let _ = cut;
    let old = record.generation;
    record.generation = old.checked_add(1).ok_or(retained::Error::Exhausted)?;
    retained::validate(record)?;
    #[cfg(feature = "publish-restart-tests")]
    if let Some(cut) = cut {
        restart_point(cut, "before", record)?;
    }
    journal.replace(old, record).await?;
    #[cfg(feature = "publish-restart-tests")]
    if let Some(cut) = cut {
        restart_point(cut, "after", record)?;
    }
    Ok(())
}
async fn save_answer<J: PublicationJournal>(
    journal: &mut J,
    record: &mut Submission,
) -> Result<(), RecoveryError> {
    let cut = match record.phase {
        Phase::Complete(_) => "complete-save",
        Phase::EpochRecovery { .. } => "epoch-save",
        _ => "answer-save",
    };
    save_at(journal, record, Some(cut)).await
}
/// Builds the authority request with the history owned by the candidate's operation.
fn request(record: &Submission, candidate: &Candidate) -> Result<PublishRequest, RecoveryError> {
    let owned = OwnedCandidate::new(record.volume.as_str(), candidate.root.clone().into())
        .map_err(|_| RecoveryError::Invalid("retained candidate"))?;
    let mut ids = BTreeSet::new();
    let mut history = Vec::new();
    for c in record
        .candidates
        .iter()
        .filter(|c| c.request == candidate.request)
    {
        if ids.insert(c.id) {
            history.push(
                OwnedCandidate::new(record.volume.as_str(), c.root.clone().into())
                    .map_err(|_| RecoveryError::Invalid("retained history"))?,
            );
        }
    }
    PublishRequest::new(
        record.volume.as_str(),
        Epoch::from_bytes(candidate.request.epoch),
        &candidate.request.operation,
        owned,
        history,
    )
    .map_err(|_| RecoveryError::Invalid("retained request"))
}

pub(super) fn result(
    record: &Submission,
    outcome: PublicationOutcome,
    response: Option<PublishResponse>,
    diagnostic: Option<String>,
) -> PublicationResult {
    let outcome = if let Phase::Complete(done) = &record.phase {
        PublicationOutcome::Landed(done.clone())
    } else {
        outcome
    };
    PublicationResult {
        #[cfg(feature = "publish-restart-tests")]
        restart_record: Some(record.clone()),
        handle: PublicationHandle {
            scope: record.scope.clone(),
            volume: record.volume.clone(),
            publication_id: record.publication_id,
        },
        uncertain: super::publication_uncertain(record),
        outcome,
        stored_root: None,
        response,
        diagnostic,
        overtaken_by: None,
        lost_object: None,
    }
}
/// Whether the active candidate of a whole-tree publication has another parent
/// than the tree was started on. An older client prepared such a replacement;
/// it would remove the files of the version it was prepared on.
fn replaces_other_version(record: &Submission) -> Result<bool, RecoveryError> {
    let parent = |bytes: &[u8]| root::decode_root(bytes).map(|doc| doc.parent);
    let started_on = parent(&record.frozen.initial_root).map_err(retained::Error::from)?;
    for candidate in &record.candidates {
        if candidate.role == Role::Active
            && parent(&candidate.root).map_err(retained::Error::from)? != started_on
        {
            return Ok(true);
        }
    }
    Ok(false)
}
/// Stops a whole-tree publication whose parent is not the newest version any
/// more. `foreign` holds the slots in which a verified chain has a version that
/// is not ours. The result is refused when every saved candidate was never
/// decided or has its slot in `foreign`: none of them can land. Otherwise an
/// earlier attempt may have landed or may still land.
fn overtaken(
    record: &Submission,
    response: Option<PublishResponse>,
    newest: Option<crate::VolumeVersion>,
    foreign: &BTreeMap<u64, GrainId>,
) -> PublicationResult {
    let may_land = record
        .candidates
        .iter()
        .any(|c| !c.evidence.never_decided() && !foreign.contains_key(&c.seq));
    PublicationResult {
        overtaken_by: Some(Overtaken { newest }),
        uncertain: may_land,
        ..result(
            record,
            if may_land {
                PublicationOutcome::Unresolved
            } else {
                PublicationOutcome::Refused
            },
            response,
            Some(RecoveryError::ParentChanged(newest).to_string()),
        )
    }
}
fn same_slot(record: &Submission, target: u64) -> bool {
    record
        .candidates
        .iter()
        .filter(|c| c.role == Role::Retired)
        .all(|c| c.seq == target)
}

/// Fresh foreign occupancy for one exact current request. Never persisted.
#[derive(Debug, Clone, Copy)]
pub(super) struct ExactRetry {
    pub(super) number: u64,
    pub(super) request: RequestIdentity,
    pub(super) seq: u64,
    pub(super) id: GrainId,
    pub(super) foreign: GrainId,
}

struct Barrier {
    retry: Option<ExactRetry>,
    landing: Option<Box<probe::VerifiedLanding>>,
    /// The slots of the verified chain, when none of them holds a candidate.
    foreign: BTreeMap<u64, GrainId>,
}

enum BarrierOutcome {
    Ready(Barrier),
    Unresolved,
    Invalid(RecoveryError),
}

pub(super) enum DeferredReplay {
    Applied { landing: Option<(u64, GrainId)> },
    Unresolved,
    Invalid(RecoveryError),
}

#[derive(Clone, Copy)]
struct DeferredAnswer {
    number: u64,
    answer: PublishResponse,
    claimed: (u64, GrainId),
}

/// A retained deferred answer that cannot be replayed, and whether recording
/// it credited the candidate's `proved_no_write`.
struct DeferredRefusal {
    error: RecoveryError,
    wrote_nothing: bool,
}
impl From<RecoveryError> for DeferredRefusal {
    fn from(error: RecoveryError) -> Self {
        Self {
            error,
            wrote_nothing: false,
        }
    }
}

/// Decides whether a read error is integrity for both deferred paths.
pub(super) fn classify_deferred_read(failure: &RootStoreError) -> Option<&'static str> {
    matches!(
        failure,
        RootStoreError::RefusedResponse {
            kind: RefusalKind::OverCap,
            ..
        }
    )
    .then_some("untrusted probe head")
}

fn deferred_occupancy(record: &Submission) -> Result<Option<DeferredAnswer>, DeferredRefusal> {
    if !deferred_answer_pending(record) {
        return Ok(None);
    }
    let Some(response) = &record.last_response else {
        return Ok(None);
    };
    let Some(active) = record
        .candidates
        .iter()
        .find(|candidate| candidate.role == Role::Active && candidate.number == response.candidate)
    else {
        return Ok(None);
    };
    if response.answer.is_empty() {
        return Ok(None);
    }
    let answer = authority_answer::decode(&response.answer)
        .map_err(|_| RecoveryError::Invalid("checked answer decoding"))?;
    let (status, token) = answer_tuple(answer);
    if response.status != status || response.token != token.unwrap_or("").as_bytes() {
        return Err(RecoveryError::Invalid("checked answer identification").into());
    }
    // A retained answer an older client accepted fails closed with the rule
    // it now breaks. Recording it credited no-write exactly when it was a
    // conflict: the 409 answers, each of which `request_wrote_nothing` counts.
    let answer =
        check_answer(&request(record, active)?, answer).map_err(|reason| DeferredRefusal {
            error: RecoveryError::Invalid(reason.reason()),
            wrote_nothing: answer_tuple(answer).0 == 409,
        })?;
    match answer {
        PublishResponse::Lost(lost) => Ok(Some(DeferredAnswer {
            number: active.number,
            answer,
            claimed: (active.seq, lost.occupant()),
        })),
        PublishResponse::Conflict(CheckedConflict::StaleBase(head)) => {
            Ok(head.root.map(|claimed| DeferredAnswer {
                number: active.number,
                answer,
                claimed,
            }))
        }
        _ => Ok(None),
    }
}

async fn end_deferred_invalid<J: PublicationJournal>(
    journal: &mut J,
    record: &mut Submission,
    wrote_nothing: bool,
    error: RecoveryError,
) -> Result<BarrierOutcome, RecoveryError> {
    if wrote_nothing {
        let response = record
            .last_response
            .as_ref()
            .ok_or(RecoveryError::Invalid("deferred answer absent"))?;
        let evidence = &mut record
            .candidates
            .iter_mut()
            .find(|candidate| candidate.number == response.candidate)
            .ok_or(RecoveryError::Invalid("answer candidate absent"))?
            .evidence;
        evidence.proved_no_write = evidence
            .proved_no_write
            .checked_sub(1)
            .ok_or(RecoveryError::Invalid("deferred no-write evidence"))?;
    }
    record.last_response = None;
    record.phase = Phase::Ready;
    save_answer(journal, record).await?;
    Ok(BarrierOutcome::Invalid(error))
}

/// Probe every catalogue slot and the complete current chain in one cycle.
/// Empty observations never release an entry, and classification follows the
/// complete verified walk.
#[expect(
    clippy::too_many_lines,
    reason = "one durable probe cycle keeps every save and read in protocol order"
)]
async fn barrier<T: AuthorityTransport, J: PublicationJournal>(
    transport: &T,
    journal: &mut J,
    publisher_keys: &granary_store::crypto::TrustedKeys,
    record: &mut Submission,
) -> Result<BarrierOutcome, RecoveryError> {
    let seqs = probe::candidate_seqs(record);
    let Some(candidate_first) = seqs.first().copied() else {
        return Ok(BarrierOutcome::Ready(Barrier {
            retry: None,
            landing: None,
            foreign: BTreeMap::new(),
        }));
    };
    let last = seqs.last().copied().unwrap_or(candidate_first);
    let pending = deferred_answer_pending(record);
    let deferred = if pending {
        match deferred_occupancy(record) {
            Ok(Some(deferred)) => Some(deferred),
            Ok(None) => {
                return end_deferred_invalid(
                    journal,
                    record,
                    false,
                    RecoveryError::Invalid("checked answer classification"),
                )
                .await;
            }
            Err(refusal) => {
                return end_deferred_invalid(journal, record, refusal.wrote_nothing, refusal.error)
                    .await;
            }
        }
    } else {
        None
    };
    let first = deferred
        .map(|answer| answer.claimed.0)
        .map_or(candidate_first, |seq| candidate_first.min(seq));
    let destination = record.phase.clone();
    let mut needs_rebase = matches!(destination, Phase::Rebase | Phase::ProbeStarted(_));
    let mut retry = None;
    let mut roots = BTreeMap::new();
    for &seq in &seqs {
        let probe = Probe {
            cycle: record.generation,
            seq,
            reason: ProbeReason::Started,
        };
        if deferred.is_none() {
            record.phase = Phase::ProbeStarted(probe);
        }
        if deferred.is_some() {
            save_at(journal, record, Some("probe-save")).await?;
        } else {
            save(journal, record).await?;
        }
        let observation = transport.probe_root_once(record.volume.as_str(), seq).await;
        #[cfg(feature = "publish-restart-tests")]
        restart_point("probe-delivered", "after", record)?;
        let bytes = match observation {
            Ok(Some(bytes))
                if u64::try_from(bytes.len())
                    .is_ok_and(|len| len <= granary_core::root::ROOT_MAX_BYTES) =>
            {
                Some(bytes)
            }
            Ok(None) => None,
            Ok(Some(_)) if deferred.is_some() => {
                return end_deferred_invalid(
                    journal,
                    record,
                    deferred.is_some_and(|answer| answer.answer.request_wrote_nothing()),
                    RecoveryError::RemoteIntegrity("untrusted probe head"),
                )
                .await;
            }
            Err(error)
                if deferred.is_some()
                    && let Some(diagnostic) = classify_deferred_read(&error) =>
            {
                return end_deferred_invalid(
                    journal,
                    record,
                    deferred.is_some_and(|answer| answer.answer.request_wrote_nothing()),
                    RecoveryError::RemoteIntegrity(diagnostic),
                )
                .await;
            }
            _ => {
                record.phase = destination;
                save_at(journal, record, Some("probe-result")).await?;
                return Ok(BarrierOutcome::Unresolved);
            }
        };
        record.phase = destination.clone();
        if let Some(bytes) = bytes {
            roots.insert(seq, bytes);
        }
        if seq != last {
            #[cfg(feature = "publish-restart-tests")]
            restart_point("probe-result", "before", record)?;
            save(journal, record).await?;
            #[cfg(feature = "publish-restart-tests")]
            restart_point("probe-result", "after", record)?;
        }
    }
    let (mut head, head_unavailable) = match transport.max_seq(record.volume.as_str()).await {
        Ok(head) => (head, false),
        Err(_) => (None, true),
    };
    let observed = roots.last_key_value().map(|(seq, _)| *seq);
    if !head_unavailable && let Some(observed) = observed {
        head = Some(head.map_or(observed, |head| head.max(observed)));
    }
    #[expect(
        clippy::nonminimal_bool,
        reason = "the pinned compiler does not provide Option::is_none_or"
    )]
    let listing_unavailable = (head_unavailable && (deferred.is_some() || observed.is_some()))
        || deferred.is_some_and(|answer| !head.is_some_and(|head| head >= answer.claimed.0));
    if listing_unavailable {
        record.phase = destination;
        save_at(journal, record, Some("probe-result")).await?;
        return Ok(BarrierOutcome::Unresolved);
    }
    // The numbered read loop has already restored the saved phase.
    let verified = match head {
        Some(head) if head >= first => {
            let walked = probe::walk_chain(
                record,
                probe::ProbeMode::Live,
                head,
                first,
                &roots,
                publisher_keys,
                |seq| transport.probe_root_once(record.volume.as_str(), seq),
            )
            .await;
            match walked {
                Err(error @ RecoveryError::MissingHeadSigner(_)) if deferred.is_some() => {
                    return Err(error);
                }
                Err(error) if deferred.is_some() => {
                    return end_deferred_invalid(
                        journal,
                        record,
                        deferred.is_some_and(|answer| answer.answer.request_wrote_nothing()),
                        error,
                    )
                    .await;
                }
                Err(error) => {
                    save_at(journal, record, Some("probe-result")).await?;
                    return Err(error);
                }
                Ok(Ok(verified)) => verified,
                Ok(Err(probe::ChainReadError::Missing)) if deferred.is_none() => {
                    save_at(journal, record, Some("probe-result")).await?;
                    return Err(RecoveryError::RemoteIntegrity(MISSING_PROBE_ROOT));
                }
                Ok(Err(probe::ChainReadError::Read(error)))
                    if deferred.is_some()
                        && let Some(diagnostic) = classify_deferred_read(&error) =>
                {
                    return end_deferred_invalid(
                        journal,
                        record,
                        deferred.is_some_and(|answer| answer.answer.request_wrote_nothing()),
                        RecoveryError::RemoteIntegrity(diagnostic),
                    )
                    .await;
                }
                Ok(Err(probe::ChainReadError::Missing | probe::ChainReadError::Read(_))) => {
                    save_at(journal, record, Some("probe-result")).await?;
                    return Ok(BarrierOutcome::Unresolved);
                }
            }
        }
        _ => probe::VerifiedChain {
            landing: None,
            occupants: Vec::new(),
        },
    };
    if let Some(answer) = deferred
        && !verified.occupants.contains(&answer.claimed)
    {
        return end_deferred_invalid(
            journal,
            record,
            answer.answer.request_wrote_nothing(),
            RecoveryError::RemoteIntegrity("stored landing mismatch"),
        )
        .await;
    }
    let winner = verified.landing.as_ref();
    let mut foreign = BTreeMap::new();
    if winner.is_none() {
        for (seq, id) in &verified.occupants {
            foreign.insert(*seq, *id);
            if let Some(active) = record
                .candidates
                .iter()
                .find(|c| c.role == Role::Active && c.seq == *seq && c.id != *id)
            {
                if active.evidence.never_decided() {
                    needs_rebase = true;
                } else {
                    retry = Some(ExactRetry {
                        number: active.number,
                        request: active.request,
                        seq: *seq,
                        id: active.id,
                        foreign: *id,
                    });
                }
            }
        }
    }
    let landing = if let Some(deferred) = deferred {
        let candidate = record
            .candidates
            .iter()
            .find(|candidate| candidate.number == deferred.number)
            .cloned()
            .ok_or(RecoveryError::Invalid("answer candidate absent"))?;
        let mut next = record.clone();
        next.phase = Phase::Ready;
        let occupancy = AnswerOccupancy::Verified(Box::new(verified));
        if let Err(error) = apply_answer_classification(
            &mut next,
            &candidate,
            deferred.answer,
            retry.as_ref(),
            &occupancy,
        ) {
            return end_deferred_invalid(
                journal,
                record,
                deferred.answer.request_wrote_nothing(),
                error,
            )
            .await;
        }
        *record = next;
        occupancy.into_landing()
    } else {
        compare(record, winner, verified.occupants.iter().copied());
        if !record.is_complete() {
            record.phase = if retry.is_some() {
                Phase::Ready
            } else if needs_rebase && saved_admission_refusal(record).is_none() {
                Phase::Rebase
            } else {
                destination
            };
        }
        verified.landing
    };
    #[cfg(feature = "publish-restart-tests")]
    restart_point("probe-result", "before", record)?;
    save(journal, record).await?;
    #[cfg(feature = "publish-restart-tests")]
    restart_point("probe-result", "after", record)?;
    Ok(BarrierOutcome::Ready(Barrier {
        retry,
        landing: landing.map(Box::new),
        foreign,
    }))
}

pub(super) async fn replay_deferred_answer<T: AuthorityTransport, J: PublicationJournal>(
    transport: &T,
    journal: &mut J,
    record: &mut Submission,
    publisher_keys: &granary_store::crypto::TrustedKeys,
) -> Result<DeferredReplay, RecoveryError> {
    if !deferred_answer_pending(record) {
        return Err(RecoveryError::Invalid("deferred answer absent"));
    }
    match Box::pin(barrier(transport, journal, publisher_keys, record)).await? {
        BarrierOutcome::Ready(Barrier { landing, .. }) => Ok(DeferredReplay::Applied {
            landing: landing.map(|landing| (landing.candidate.seq, landing.stored_id)),
        }),
        BarrierOutcome::Unresolved => Ok(DeferredReplay::Unresolved),
        BarrierOutcome::Invalid(error) => Ok(DeferredReplay::Invalid(error)),
    }
}

#[derive(Debug)]
pub(super) enum SendFailure {
    Authority(AuthorityError),
    Invalid(String),
    Deferred(PublishResponse, String),
}

enum AnswerOccupancy {
    NotApplicable,
    Verified(Box<probe::VerifiedChain>),
    Deferred(String),
    Unverified(RecoveryError),
}

impl AnswerOccupancy {
    /// Takes the landing proved by this answer's numbered-root evidence.
    fn into_landing(self) -> Option<probe::VerifiedLanding> {
        match self {
            Self::Verified(chain) => chain.landing,
            _ => None,
        }
    }

    /// Whether an answer is retained while its numbered-root evidence is unresolved.
    fn is_deferred(&self) -> bool {
        matches!(self, Self::Deferred(_) | Self::Unverified(_))
    }
}

/// Checks whether observed IDs disagree with any previously verified slot.
fn contradicts_occupancy(
    prior: Option<&BTreeMap<u64, GrainId>>,
    mut observed: impl Iterator<Item = (u64, GrainId)>,
) -> bool {
    prior.is_some_and(|slots| {
        observed.any(|(seq, id)| slots.get(&seq).is_some_and(|prior| *prior != id))
    })
}

/// Checks an answer against verified occupancy or reads the chain it claims.
#[expect(
    clippy::too_many_lines,
    reason = "checks reply claims before I/O and classifies the chain evidence together"
)]
async fn answer_occupancy<T: AuthorityTransport>(
    transport: &T,
    record: &Submission,
    active: &Candidate,
    answer: PublishResponse,
    retry: Option<&ExactRetry>,
    foreign: Option<&BTreeMap<u64, GrainId>>,
    keys: &granary_store::crypto::TrustedKeys,
) -> Result<AnswerOccupancy, RecoveryError> {
    let landing = match answer {
        PublishResponse::Landed(landed) => Some((
            landed.receipt(),
            "landed receipt contradicts foreign occupancy",
        )),
        PublishResponse::Conflict(CheckedConflict::OperationBound(bound)) => match bound.bound() {
            Bound::Landed(receipt) => {
                Some((receipt, "bound landing contradicts foreign occupancy"))
            }
            Bound::Open { .. } => None,
        },
        _ => None,
    };
    if let Some((receipt, diagnostic)) = landing
        && contradicts_occupancy(
            foreign,
            std::iter::once((receipt.root_seq, receipt.stored_id)),
        )
    {
        return Err(RecoveryError::Invalid(diagnostic));
    }
    if retry.is_some_and(|witness| match answer {
        PublishResponse::Lost(lost) => lost.occupant() != witness.foreign,
        PublishResponse::Conflict(CheckedConflict::StaleBase(head)) => head
            .root
            .is_some_and(|(seq, id)| seq == witness.seq && id != witness.foreign),
        _ => false,
    }) {
        return Ok(AnswerOccupancy::NotApplicable);
    }
    let claimed = match answer {
        PublishResponse::Lost(lost) => Some((active.seq, lost.occupant())),
        PublishResponse::Conflict(CheckedConflict::StaleBase(head))
            if head.root.is_none() && foreign.is_some_and(|slots| !slots.is_empty()) =>
        {
            return Err(RecoveryError::Invalid(
                "stale head contradicts foreign occupancy",
            ));
        }
        PublishResponse::Conflict(CheckedConflict::StaleBase(head)) => head.root,
        _ => None,
    };
    let Some((claimed_seq, expected_id)) = claimed else {
        return Ok(AnswerOccupancy::NotApplicable);
    };
    if contradicts_occupancy(foreign, std::iter::once((claimed_seq, expected_id))) {
        return Err(RecoveryError::Invalid(
            "answer contradicts verified occupancy",
        ));
    }
    let claimed_root = match transport
        .probe_root_once(record.volume.as_str(), claimed_seq)
        .await
    {
        Ok(Some(bytes))
            if u64::try_from(bytes.len())
                .is_ok_and(|len| len <= granary_core::root::ROOT_MAX_BYTES) =>
        {
            bytes
        }
        Ok(Some(_)) => return Err(RecoveryError::RemoteIntegrity("untrusted probe head")),
        Ok(None) => return Ok(AnswerOccupancy::Deferred(MISSING_PROBE_ROOT.into())),
        Err(error) if let Some(diagnostic) = classify_deferred_read(&error) => {
            return Err(RecoveryError::RemoteIntegrity(diagnostic));
        }
        Err(error) => return Ok(AnswerOccupancy::Deferred(error.to_string())),
    };
    if GrainId::of(&claimed_root) != expected_id {
        return Err(RecoveryError::RemoteIntegrity("stored landing mismatch"));
    }
    let head = match transport.max_seq(record.volume.as_str()).await {
        Ok(Some(head)) if head >= claimed_seq => head,
        Ok(_) => return Ok(AnswerOccupancy::Deferred(MISSING_PROBE_ROOT.into())),
        Err(error) => return Ok(AnswerOccupancy::Deferred(error.to_string())),
    };
    let first = probe::candidate_floor(record, true)?.min(claimed_seq);
    let roots = BTreeMap::from([(claimed_seq, claimed_root)]);
    match probe::walk_chain(
        record,
        probe::ProbeMode::Live,
        head,
        first,
        &roots,
        keys,
        |seq| transport.probe_root_once(record.volume.as_str(), seq),
    )
    .await
    {
        Err(error @ RecoveryError::MissingHeadSigner(_)) => Ok(AnswerOccupancy::Unverified(error)),
        Err(error) => Err(error),
        Ok(Ok(verified)) if contradicts_occupancy(foreign, verified.occupants.iter().copied()) => {
            Err(RecoveryError::RemoteIntegrity(
                "the store changed a verified version",
            ))
        }
        Ok(Ok(verified)) => Ok(AnswerOccupancy::Verified(Box::new(verified))),
        Ok(Err(probe::ChainReadError::Missing)) => {
            Ok(AnswerOccupancy::Deferred(MISSING_PROBE_ROOT.into()))
        }
        Ok(Err(probe::ChainReadError::Read(error)))
            if let Some(diagnostic) = classify_deferred_read(&error) =>
        {
            Err(RecoveryError::RemoteIntegrity(diagnostic))
        }
        Ok(Err(probe::ChainReadError::Read(error))) => {
            Ok(AnswerOccupancy::Deferred(error.to_string()))
        }
    }
}

async fn save_invalid_answer<J: PublicationJournal>(
    journal: &mut J,
    record: &mut Submission,
    number: u64,
    attempt: u64,
    answer: PublishResponse,
    error: &RecoveryError,
) -> Result<Result<(PublishResponse, Option<Vec<u8>>), SendFailure>, RecoveryError> {
    record
        .candidates
        .iter_mut()
        .find(|candidate| candidate.number == number)
        .ok_or(RecoveryError::Invalid("answer candidate absent"))?
        .evidence
        .answer(
            attempt,
            false,
            matches!(
                answer,
                PublishResponse::Landed(_)
                    | PublishResponse::Lost(_)
                    | PublishResponse::Accepted(_)
                    | PublishResponse::Open(_)
                    | PublishResponse::Conflict(CheckedConflict::OperationBound(_))
            ),
        )?;
    record.phase = Phase::Ready;
    save_answer(journal, record).await?;
    let diagnostic = match answer {
        PublishResponse::Conflict(CheckedConflict::EpochMismatch(epoch, _)) => {
            format!("{error}: {epoch:?}")
        }
        _ => error.to_string(),
    };
    Ok(Err(SendFailure::Invalid(diagnostic)))
}

/// One retained attempt, dispatch and saved answer. Hooks preserve the drive's
/// event order; no caller holds a journal transaction across the transport.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the transport, durable state, witness and fault hooks keep one checked send in protocol order"
)]
pub(super) async fn send_once<T: AuthorityTransport, J: PublicationJournal>(
    transport: &T,
    journal: &mut J,
    record: &mut Submission,
    active: &Candidate,
    retry: Option<&ExactRetry>,
    foreign: Option<&BTreeMap<u64, GrainId>>,
    keys: &granary_store::crypto::TrustedKeys,
    before_send: impl FnOnce(&mut J) + Send,
    after_send: impl FnOnce() + Send,
) -> Result<Result<(PublishResponse, Option<Vec<u8>>), SendFailure>, RecoveryError> {
    let req = request(record, active)?;
    let c = record
        .candidates
        .iter_mut()
        .find(|c| c.number == active.number)
        .ok_or(RecoveryError::Invalid("active candidate absent"))?;
    let attempt = c.evidence.start()?;
    record.phase = Phase::AwaitingAnswer {
        candidate: active.number,
        attempt,
    };
    record.last_response = None;
    save(journal, record).await?;
    #[cfg(feature = "publish-restart-tests")]
    restart_point("dispatch", "before", record)?;
    before_send(journal);
    let answer = transport.publish_once(&req).await;
    #[cfg(feature = "publish-restart-tests")]
    restart_point("dispatch", "after", record)?;
    after_send();
    match answer {
        Ok(answer) => {
            let occupancy =
                match answer_occupancy(transport, record, active, answer, retry, foreign, keys)
                    .await
                {
                    Ok(occupancy) => occupancy,
                    Err(error) => {
                        return save_invalid_answer(
                            journal,
                            record,
                            active.number,
                            attempt,
                            answer,
                            &error,
                        )
                        .await;
                    }
                };
            let mut next = record.clone();
            if let Err(error) = apply_answer_with_retry(
                &mut next,
                active.number,
                attempt,
                answer,
                retry,
                &occupancy,
            ) {
                // Discard every partial answer transition. An inconsistent
                // checked answer supplies no no-write proof or release.
                // Preserve its decision claim even when validation fails.
                return save_invalid_answer(
                    journal,
                    record,
                    active.number,
                    attempt,
                    answer,
                    &error,
                )
                .await;
            }
            // Only a valid answer sets a wait or earns an exemption. The wait
            // comes before the save, so a drive cut there still keeps it.
            if let PublishResponse::RateLimited {
                retry_after: Some(retry_after),
            } = answer
            {
                journal.defer_resend(retry_after);
            }
            let asks_to_wait = match answer {
                PublishResponse::ServiceUnavailable(ServiceReason::Unavailable)
                | PublishResponse::RateLimited { .. } => true,
                // Under foreign occupancy this decision can no longer land.
                PublishResponse::Accepted(_) | PublishResponse::Open(_) => retry.is_none(),
                _ => false,
            };
            if asks_to_wait
                && next.unavailable_exemptions < MAX_UNAVAILABLE_EXEMPTIONS
                && journal.unavailable_window_open(answer)
            {
                next.unavailable_exemptions += 1;
            }
            *record = next;
            save_answer(journal, record).await?;
            match occupancy {
                AnswerOccupancy::Deferred(diagnostic) => {
                    Ok(Err(SendFailure::Deferred(answer, diagnostic)))
                }
                AnswerOccupancy::Unverified(error) => Err(error),
                occupancy => Ok(Ok((
                    answer,
                    occupancy.into_landing().map(|landing| landing.stored_root),
                ))),
            }
        }
        Err(AuthorityError::AlternateCandidate(wire)) => {
            save_alternate_answer(journal, record, active.number, attempt, *wire).await?;
            Err(AuthorityError::AlternateCandidate(wire).into())
        }
        Err(error) => {
            record.phase = Phase::Ready;
            save_answer(journal, record).await?;
            Ok(Err(SendFailure::Authority(error)))
        }
    }
}

/// Retains the reply and its attempt without crediting a decision or no-write proof.
async fn save_alternate_answer<J: PublicationJournal>(
    journal: &mut J,
    record: &mut Submission,
    number: u64,
    attempt: u64,
    wire: PublishAnswer,
) -> Result<(), RecoveryError> {
    let (status, _) = crate::authority_transport::answer_tuple(wire);
    record
        .candidates
        .iter_mut()
        .find(|candidate| candidate.number == number)
        .ok_or(RecoveryError::Invalid("answer candidate absent"))?
        .evidence
        .answer(attempt, false, false)?;
    record.last_response = Some(LastResponse {
        candidate: number,
        attempt,
        status,
        token: Vec::new(),
        answer: granary_core::authority_answer::encode(wire)
            .map_err(|_| RecoveryError::Invalid("answer encoding"))?,
    });
    record.phase = Phase::Ready;
    save_answer(journal, record).await
}

/// Rechecks a retained mismatch without treating the reply as an owned receipt.
pub(super) fn saved_alternate_candidate(record: &Submission) -> Option<PublishAnswer> {
    let response = record.last_response.as_ref()?;
    let candidate = record
        .candidates
        .iter()
        .find(|c| c.number == response.candidate)?;
    let wire = granary_core::authority_answer::decode(&response.answer).ok()?;
    (candidate.role == Role::Active
        && record.current == Some(candidate.request)
        && candidate.evidence.started == response.attempt
        && response.token.is_empty()
        && crate::authority_transport::answer_tuple(wire) == (response.status, None)
        && request(record, candidate).is_ok_and(|request| {
            matches!(
                check_answer(&request, wire),
                Err(AnswerDisagreement::AlternateCandidate(_))
            )
        }))
    .then_some(wire)
}

/// Finds the refusal for the active candidate or a repair awaiting replacement.
pub(super) fn saved_admission_refusal(record: &Submission) -> Option<(PublishRefusal, &Candidate)> {
    saved_refusal_candidate(record)
        .filter(|(_, candidate)| candidate.role == Role::Active || saved_reference_refusal(record))
}

/// Finds the candidate whose latest attempt received the saved admission refusal.
pub(super) fn saved_refusal_candidate(record: &Submission) -> Option<(PublishRefusal, &Candidate)> {
    let answer = record.last_response.as_ref()?;
    let refusal = match (answer.status, answer.token.as_slice()) {
        (400, b"missing-reference") => PublishRefusal::MissingReference,
        (400, b"invalid-reference") => PublishRefusal::InvalidReference,
        (413, b"publish-work-limit") => PublishRefusal::PublishWorkLimit,
        _ => return None,
    };
    let candidate = record.candidates.iter().find(|candidate| {
        candidate.number == answer.candidate
            && candidate.evidence.started == answer.attempt
            && candidate.evidence.last_answered_attempt == answer.attempt
    })?;
    Some((refusal, candidate))
}

/// Finds the current candidate named by the saved reference refusal, including history.
pub(super) fn saved_reference_refusal_candidate(record: &Submission) -> Option<&Candidate> {
    let (refusal, candidate) = saved_refusal_candidate(record)?;
    (matches!(
        refusal,
        PublishRefusal::MissingReference | PublishRefusal::InvalidReference
    ) && candidate.role != Role::Retired
        && Some(candidate.request) == record.current)
        .then_some(candidate)
}

/// Whether the saved refusal still applies to the active candidate or a repair awaiting one.
pub(crate) fn saved_reference_refusal(record: &Submission) -> bool {
    saved_reference_refusal_candidate(record).is_some_and(|candidate| {
        candidate.role == Role::Active || !record.candidates.iter().any(|c| c.role == Role::Active)
    })
}

/// Recognizes a begun reference repair whose replacement has never been reserved.
/// The source refusal distinguishes it from an ordinary unsent rebase candidate.
pub(crate) fn reference_repair_pending(record: &Submission) -> bool {
    saved_reference_refusal_candidate(record).is_some_and(|source| {
        source.role == Role::History
            && record
                .candidates
                .iter()
                .find(|c| c.role == Role::Active)
                .is_none_or(|replacement| replacement.evidence.started == 0)
    })
}

/// Invalidates upload hints before saving the no-active repair transition.
async fn begin_reference_repair<J: PublicationJournal>(
    journal: &mut J,
    record: &mut Submission,
) -> Result<bool, RecoveryError> {
    let pending = reference_repair_pending(record);
    if !saved_reference_refusal(record) {
        return Ok(false);
    }
    if !journal.begin_reference_repair(pending).await? {
        return Ok(false);
    }
    if !pending {
        for candidate in &mut record.candidates {
            if candidate.role == Role::Active {
                candidate.role = Role::History;
            }
        }
        record.phase = Phase::Rebase;
        save_at(journal, record, None).await?;
    }
    Ok(true)
}

/// Continues a retained submission through its journal and dispatch barriers.
#[expect(
    clippy::too_many_lines,
    reason = "one serialized continuation loop exposes every journal-before-network cut"
)]
async fn drive<T: AuthorityTransport, J: PublicationJournal>(
    p: &mut RecoveryParts<'_, T, J>,
    record: &mut Submission,
    exact: bool,
    writer: Option<[u8; 16]>,
    intent: RecoveryIntent,
    budget: Option<CommitAttemptBudget>,
    accept_rebase: Option<preparation::AcceptRebase<'_>>,
) -> Result<PublicationResult, RecoveryError> {
    let mut resume = Some(intent);
    let mut sends = 0_u32;
    let mut exempt_sends = 0_u64;
    let mut bound = None;
    let mut response = None;
    let mut retry_reason = crate::RetryReason::Transient;
    let mut repairing = false;
    let repair_lane = !exact && writer.is_some();
    loop {
        if record.is_complete() {
            return Ok(result(record, PublicationOutcome::Pending, response, None));
        }
        if let Some(answer) = saved_alternate_candidate(record) {
            // The reply bars dispatch. Only the numbered store can prove a landing.
            if let BarrierOutcome::Ready(Barrier {
                landing, foreign, ..
            }) = Box::pin(barrier(p.transport, p.journal, p.publisher_keys, record)).await?
            {
                if record.is_complete() {
                    return Ok(PublicationResult {
                        stored_root: landing.map(|landing| landing.stored_root),
                        ..result(record, PublicationOutcome::Pending, response, None)
                    });
                }
                if !exact
                    && writer.is_none()
                    && !foreign.is_empty()
                    && probe::possibly_written_candidates(record)
                        .all(|c| foreign.contains_key(&c.seq))
                {
                    return Ok(PublicationResult {
                        uncertain: false,
                        ..result(
                            record,
                            PublicationOutcome::Unresolved,
                            response,
                            Some("the authority replied with a different signed root, and the numbered store proves this publication did not land".into()),
                        )
                    });
                }
            }
            return Err(AuthorityError::AlternateCandidate(Box::new(answer)).into());
        }
        let classification_owed = deferred_answer_pending(record);
        let saved_refusal =
            saved_admission_refusal(record).map(|(refusal, _)| PublishResponse::Refused(refusal));
        let attempts = p.journal.commit_attempts(record.publication_id)?;
        let charged = if let Some(attempts) = attempts {
            sends = u32::try_from(attempts).unwrap_or(u32::MAX);
            budget.map_or(attempts, |budget| budget.charged_attempts(attempts, record))
        } else {
            u64::from(sends)
        };
        let exhausted = charged >= u64::from(DISPATCH_ATTEMPTS);
        // Exact recovery checks for a landing even after an earlier probe saved Rebase.
        // A saved refusal goes through Ready below, which checks the store too.
        let reprobe_exact = exact
            && resume == Some(RecoveryIntent::ExplicitRecovery)
            && saved_refusal.is_none()
            && matches!(record.phase, Phase::ProbeStarted(_) | Phase::Rebase);
        if exhausted && !classification_owed && saved_refusal.is_none() && !reprobe_exact {
            return Ok(result(record, PublicationOutcome::Pending, response, None));
        }
        if let Some(intent) = resume.take() {
            match record.phase {
                Phase::ProbeStarted(_) | Phase::Unresolved(_) | Phase::Rebase
                    if intent == RecoveryIntent::Continue =>
                {
                    return Ok(result(
                        record,
                        PublicationOutcome::Unresolved,
                        saved_refusal,
                        Some(
                            match record.phase {
                                Phase::ProbeStarted(_) => {
                                    "probe interrupted; explicit recovery required"
                                }
                                Phase::Unresolved(_) => {
                                    "probe unresolved; explicit recovery required"
                                }
                                _ => "loaded rebase; explicit recovery required",
                            }
                            .into(),
                        ),
                    ));
                }
                Phase::ProbeStarted(_) | Phase::Unresolved(_)
                    if !classification_owed && !reprobe_exact =>
                {
                    record.phase = if record.candidates.iter().any(|c| c.role == Role::Active)
                        && (saved_refusal.is_some() || reference_repair_pending(record))
                    {
                        Phase::Ready
                    } else {
                        Phase::Rebase
                    };
                    save(p.journal, record).await?;
                }
                _ => {}
            }
        }
        if matches!(record.phase, Phase::AwaitingAnswer { .. }) {
            record.phase = Phase::Ready;
            save(p.journal, record).await?;
        }
        if exact
            && !reprobe_exact
            && matches!(record.phase, Phase::Rebase | Phase::EpochRecovery { .. })
        {
            return Ok(result(
                record,
                PublicationOutcome::Unresolved,
                response,
                Some("exact candidate requires unchanged parent".into()),
            ));
        }
        if let Phase::EpochRecovery { epoch } = record.phase {
            let operation = draw(p)?;
            if record
                .candidates
                .iter()
                .any(|c| c.request.operation == operation)
            {
                return Err(RecoveryError::Invalid("operation identity repeated"));
            }
            record.current = Some(RequestIdentity { epoch, operation });
            record.phase = Phase::Rebase;
            save_at(p.journal, record, Some("operation-save")).await?;
        }
        let barrier = Box::pin(barrier(p.transport, p.journal, p.publisher_keys, record)).await?;
        let (retry, foreign, landing) = match barrier {
            BarrierOutcome::Ready(Barrier {
                retry,
                foreign,
                landing,
            }) => (retry, foreign, landing),
            BarrierOutcome::Unresolved => {
                return Ok(result(
                    record,
                    PublicationOutcome::Unresolved,
                    response.or(saved_refusal),
                    Some("probe unresolved".into()),
                ));
            }
            BarrierOutcome::Invalid(error) => {
                return Ok(result(
                    record,
                    PublicationOutcome::BackendError,
                    None,
                    Some(error.to_string()),
                ));
            }
        };
        if record.is_complete() {
            return Ok(PublicationResult {
                stored_root: landing.map(|landing| landing.stored_root),
                ..result(record, PublicationOutcome::Pending, response, None)
            });
        }
        // A saved, unreserved replacement needs only the ordinary send barrier.
        let pending_repair = reference_repair_pending(record) && saved_reference_refusal(record);
        let repair_allowed = p.journal.permits_reference_repair();
        if repair_lane
            && (pending_repair && !repairing
                || !pending_repair && repair_allowed && saved_reference_refusal(record))
        {
            let full = record
                .candidates
                .iter()
                .filter(|c| c.evidence.started != 0)
                .count()
                >= retained::MAX_CANDIDATES;
            if full {
                return Ok(result(
                    record,
                    PublicationOutcome::Unresolved,
                    response.or(saved_refusal),
                    Some("candidate capacity exhausted".into()),
                ));
            }
            if !exhausted && repair_allowed {
                p.journal
                    .check_dispatch_deadline(record.frozen.initial_root.len() as u64)?;
                repairing = begin_reference_repair(p.journal, record).await?;
            }
            if pending_repair && !repairing {
                return Ok(result(
                    record,
                    PublicationOutcome::Unresolved,
                    response.or(saved_refusal),
                    None,
                ));
            }
        }
        if matches!(record.phase, Phase::Ready)
            && let Some((refusal, _)) = saved_admission_refusal(record)
        {
            return Ok(result(
                record,
                PublicationOutcome::Refused,
                Some(PublishResponse::Refused(refusal)),
                None,
            ));
        }
        if classification_owed && retry.is_some() && matches!(record.phase, Phase::Ready) {
            return Ok(result(
                record,
                PublicationOutcome::Unresolved,
                response,
                Some("stale retry release was not proven".into()),
            ));
        }
        if exhausted {
            return Ok(result(record, PublicationOutcome::Pending, response, None));
        }
        // A saved replacement on another version is never sent, not even as the
        // exact retry of an earlier send: every send below comes after this
        // check. The probe above still finds it if it landed.
        if writer.is_none()
            && matches!(record.phase, Phase::Ready)
            && replaces_other_version(record)?
        {
            record.phase = Phase::Rebase;
            save(p.journal, record).await?;
        }
        if reprobe_exact || matches!(record.phase, Phase::Rebase) {
            if exact {
                return Ok(result(
                    record,
                    PublicationOutcome::Unresolved,
                    response,
                    Some("exact candidate requires unchanged parent".into()),
                ));
            }
            // The saved count precedes each send, so a zero proves that none was
            // made. Only a candidate that may have been sent must be kept.
            let sent = |c: &Candidate| c.evidence.started != 0;
            let full =
                record.candidates.iter().filter(|c| sent(c)).count() >= retained::MAX_CANDIDATES;
            let prepared = async {
                // A full record takes no other candidate. A whole tree checks
                // first whether another version overtook it.
                if full && writer.is_some() {
                    return Ok(None);
                }
                // A mount or recovery merges onto the new version. A whole
                // tree may replace only its original parent.
                let required_parent = if writer.is_none() {
                    let initial = root::decode_root(&record.frozen.initial_root)
                        .map_err(retained::Error::from)?;
                    Some(RequiredParent(initial.parent))
                } else {
                    None
                };
                let base = preparation::verify_base(
                    p.transport,
                    &mut *p.journal,
                    &record.scope,
                    &record.volume,
                    p.publisher_keys,
                    preparation::BaseHistory::Numbered(required_parent),
                )
                .await?;
                if full {
                    return Ok(None);
                }
                if !same_slot(record, base.target_seq()) {
                    return Err(RecoveryError::Invalid(
                        "unresolved retired candidate is not at target",
                    ));
                }
                let objects = preparation::reconstruct(p, &record.volume, &record.frozen).await?;
                preparation::prepare(p, objects, base, &record.frozen, writer, accept_rebase)
                    .await
                    .map(Some)
            }
            .await;
            // A live journal also holds verified objects, but a broken
            // remote chain must return to its driver as an unresolved result.
            let lost_store = p
                .journal
                .recovered()
                .is_some_and(|set| !set.verifies_frozen);
            let owned = match prepared {
                Ok(Some(c)) => c,
                Ok(None) => {
                    return Ok(result(
                        record,
                        PublicationOutcome::Unresolved,
                        response,
                        Some("candidate capacity exhausted".into()),
                    ));
                }
                Err(RecoveryError::ParentChanged(newest)) => {
                    return Ok(overtaken(record, response, newest, &foreign));
                }
                Err(error @ RecoveryError::Preparation(crate::PublishError::Coordination(_))) => {
                    return Err(error);
                }
                Err(error @ RecoveryError::RemoteIntegrity(_)) if lost_store => return Err(error),
                Err(RecoveryError::Journal(crate::PublicationStoreError {
                    kind: crate::PublicationStoreErrorKind::RemoteIntegrity,
                    ..
                })) => return Err(RecoveryError::RemoteIntegrity("recovery merge")),
                Err(
                    error @ RecoveryError::Journal(crate::PublicationStoreError {
                        kind:
                            crate::PublicationStoreErrorKind::Conflict
                            | crate::PublicationStoreErrorKind::Fenced
                            | crate::PublicationStoreErrorKind::PathLimit,
                        ..
                    }),
                ) => return Err(error),
                Err(
                    error @ RecoveryError::Journal(crate::PublicationStoreError {
                        kind: crate::PublicationStoreErrorKind::Corrupt,
                        ..
                    }),
                ) if lost_store => return Err(error),
                Err(error @ RecoveryError::Journal(_)) if attempts.is_some() => return Err(error),
                Err(e) => {
                    let lost_object = match &e {
                        RecoveryError::Preparation(crate::PublishError::LocalObjectChanged {
                            id,
                        }) => Some(*id),
                        _ => None,
                    };
                    return Ok(PublicationResult {
                        lost_object,
                        ..result(
                            record,
                            PublicationOutcome::Unresolved,
                            response,
                            Some(e.to_string()),
                        )
                    });
                }
            };
            let number = record.next_rebase_candidate_number()?;
            let identity = record
                .current
                .ok_or(RecoveryError::Invalid("no current identity"))?;
            // The number above still follows the last candidate dropped here.
            record.candidates.retain(sent);
            for c in &mut record.candidates {
                if c.role == Role::Active {
                    c.role = Role::History;
                }
            }
            record.phase = Phase::Ready;
            record.insert_candidate(new_candidate(number, identity, &owned))?;
            save_at(p.journal, record, Some("replacement-save")).await?;
            // Re-preparation can issue many reads/uploads. Its earlier empty
            // observation is not a substitute for the fresh send barrier.
            continue;
        }
        let active = record
            .candidates
            .iter()
            .find(|c| c.role == Role::Active)
            .cloned()
            .ok_or(RecoveryError::Invalid("no active candidate"))?;
        // Rebase preparation can outlive the response that triggered it. The
        // unsent candidate's sequence still identifies its first dispatch.
        if active.evidence.started == 0
            && root::decode_root(&record.frozen.initial_root)
                .is_ok_and(|initial| active.seq > initial.seq)
        {
            retry_reason = crate::RetryReason::Conflict;
        }
        if !same_slot(record, active.seq) {
            return Ok(result(
                record,
                PublicationOutcome::Unresolved,
                response,
                Some("unresolved retired candidate is not at target".into()),
            ));
        }
        // The caller's delay may have returned before the wait was over.
        if !p.journal.resend_wait().is_zero() {
            return Ok(result(record, PublicationOutcome::Pending, response, None));
        }
        if record.unavailable_exemptions < MAX_UNAVAILABLE_EXEMPTIONS
            || p.journal.check_dispatch_deadline_at_cap()
        {
            p.journal
                .check_dispatch_deadline(active.root.len() as u64)?;
        }
        sends = sends.saturating_add(1);
        let previous_exemptions = record.unavailable_exemptions;
        let answer = send_once(
            p.transport,
            p.journal,
            record,
            &active,
            retry.as_ref(),
            Some(&foreign),
            p.publisher_keys,
            |journal| {
                if attempts.is_some() && sends > 1 {
                    journal.retry(sends, retry_reason);
                }
                retry_reason = crate::RetryReason::Transient;
                if bound != Some(active.request.operation) {
                    bound = Some(active.request.operation);
                    crate::observe::publish_bound(
                        crate::observe::PublishOperationId::from_retained(active.request.operation),
                    );
                }
            },
            || {},
        )
        .await;
        let answer = match answer {
            Err(RecoveryError::Authority(AuthorityError::AlternateCandidate(_))) => continue,
            other => other?,
        };
        match answer {
            Ok((answer, stored_root)) => {
                response = Some(answer);
                if record.is_complete() {
                    return Ok(PublicationResult {
                        stored_root,
                        ..result(record, PublicationOutcome::Pending, response, None)
                    });
                }
                if p.journal.resend_wait() > MAX_RESEND_BACKOFF {
                    return Ok(result(record, PublicationOutcome::Pending, response, None));
                }
                if matches!(
                    answer,
                    PublishResponse::Conflict(CheckedConflict::StaleBase(_))
                ) {
                    retry_reason = crate::RetryReason::Conflict;
                }
                if retry.is_some()
                    && matches!(
                        answer,
                        PublishResponse::Accepted(_) | PublishResponse::Open(_)
                    )
                {
                    return Ok(result(
                        record,
                        PublicationOutcome::Pending,
                        response,
                        Some("open entry under foreign occupancy: possible wedge, repaired out of band".into()),
                    ));
                }
                if retry.is_some()
                    && matches!(
                        answer,
                        PublishResponse::Conflict(CheckedConflict::StaleBase(_))
                    )
                    && matches!(record.phase, Phase::Ready)
                {
                    return Ok(result(
                        record,
                        PublicationOutcome::Unresolved,
                        response,
                        Some("stale retry release was not proven".into()),
                    ));
                }
                if matches!(
                    answer,
                    PublishResponse::Refused(_)
                        | PublishResponse::Conflict(CheckedConflict::VolumeDamaged)
                ) {
                    if repair_lane
                        && p.journal.permits_reference_repair()
                        && saved_reference_refusal(record)
                    {
                        continue;
                    }
                    return Ok(result(record, PublicationOutcome::Refused, response, None));
                }
            }
            Err(SendFailure::Invalid(diagnostic)) => {
                return Ok(result(
                    record,
                    PublicationOutcome::BackendError,
                    None,
                    Some(diagnostic),
                ));
            }
            Err(SendFailure::Authority(error)) => {
                let transient = matches!(
                    &error,
                    AuthorityError::Transport(_) | AuthorityError::Elapsed
                ) || matches!(&error, AuthorityError::Backend(e)
                        if (e.status() == 429 || (500..600).contains(&e.status())) && e.kind() == crate::ProtocolErrorKind::MissingToken);
                if attempts.is_some() && transient {
                    response = None;
                } else if matches!(
                    error,
                    AuthorityError::Backend(_) | AuthorityError::Request(_)
                ) {
                    return Ok(result(
                        record,
                        PublicationOutcome::BackendError,
                        None,
                        Some(error.to_string()),
                    ));
                } else {
                    return Ok(result(
                        record,
                        PublicationOutcome::Pending,
                        None,
                        Some(error.to_string()),
                    ));
                }
            }
            Err(SendFailure::Deferred(answer, diagnostic)) => {
                return Ok(result(
                    record,
                    PublicationOutcome::Unresolved,
                    Some(answer),
                    Some(diagnostic),
                ));
            }
        }
        let charged = if record.unavailable_exemptions > previous_exemptions {
            exempt_sends += 1;
            charged
        } else {
            charged + 1
        };
        if !record.is_complete() && charged < u64::from(DISPATCH_ATTEMPTS) {
            let step = (charged + exempt_sends).min(7);
            let ceiling =
                Duration::from_millis(40_u64.saturating_mul(1_u64 << step)).min(MAX_RESEND_BACKOFF);
            let duration = p.delay.jitter(ceiling).min(ceiling);
            let duration = duration.max(p.journal.resend_wait());
            p.delay.wait(duration).await;
        }
    }
}

fn complete_receipt(
    record: &mut Submission,
    receipt: granary_core::authority_answer::Receipt,
) -> Result<(), RecoveryError> {
    let c = record
        .candidates
        .iter()
        .find(|c| {
            c.id == receipt.stored_id
                && c.seq == receipt.root_seq
                && c.request.epoch == receipt.position.epoch.to_bytes()
        })
        .ok_or(RecoveryError::Invalid("receipt is not owned"))?;
    record.phase = Phase::Complete(Completion {
        seq: c.seq,
        id: c.id,
        root: c.root.clone(),
        receipt: Some(receipt),
    });
    record.current = None;
    Ok(())
}
fn apply_answer_with_retry(
    record: &mut Submission,
    number: u64,
    attempt: u64,
    answer: PublishResponse,
    retry: Option<&ExactRetry>,
    occupancy: &AnswerOccupancy,
) -> Result<(), RecoveryError> {
    let candidate = {
        let candidate = record
            .candidates
            .iter_mut()
            .find(|c| c.number == number)
            .ok_or(RecoveryError::Invalid("answer candidate absent"))?;
        candidate.evidence.answer(
            attempt,
            answer.request_wrote_nothing(),
            matches!(
                answer,
                PublishResponse::Accepted(_)
                    | PublishResponse::Open(_)
                    | PublishResponse::Lost(_)
                    | PublishResponse::Landed(_)
            ),
        )?;
        candidate.clone()
    };
    let (status, token) = answer.identification();
    let bytes = answer_bytes(answer)?;
    record.last_response = Some(LastResponse {
        candidate: number,
        attempt,
        status,
        token: token.unwrap_or("").as_bytes().to_vec(),
        answer: bytes,
    });
    record.phase = Phase::Ready;
    apply_answer_classification(record, &candidate, answer, retry, occupancy)?;
    if occupancy.is_deferred() {
        record.phase = Phase::Unresolved(Probe {
            cycle: record.generation,
            seq: candidate.seq,
            reason: ProbeReason::ContentUnavailable,
        });
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one answer successor keeps evidence and destination atomic"
)]
fn apply_answer_classification(
    record: &mut Submission,
    candidate: &Candidate,
    answer: PublishResponse,
    retry: Option<&ExactRetry>,
    occupancy: &AnswerOccupancy,
) -> Result<(), RecoveryError> {
    let seq = candidate.seq;
    let identity = candidate.request;
    let id = candidate.id;
    if let Some(witness) = retry
        && (witness.number != candidate.number
            || witness.request != identity
            || witness.seq != seq
            || witness.id != id
            || record.current != Some(identity))
    {
        return Err(RecoveryError::Invalid(
            "retry witness does not match request",
        ));
    }
    match answer {
        PublishResponse::Landed(landed) => {
            if retry.is_some() {
                return Err(RecoveryError::Invalid(
                    "landed receipt contradicts foreign occupancy",
                ));
            }
            complete_receipt(record, landed.receipt())?;
        }
        PublishResponse::Lost(lost) => {
            if retry.is_some_and(|witness| lost.occupant() != witness.foreign) {
                return Err(RecoveryError::Invalid(
                    "lost occupant contradicts foreign occupancy",
                ));
            }
            let deferred = occupancy.is_deferred();
            if let AnswerOccupancy::Verified(verified) = occupancy {
                compare(
                    record,
                    verified.landing.as_ref(),
                    verified.occupants.iter().copied(),
                );
            } else if !deferred {
                return Err(RecoveryError::Invalid("answer occupancy missing"));
            }
            if !record.is_complete() && !deferred {
                // A durable lost outcome closes these exact bytes for this
                // epoch and operation, including any unanswered earlier attempt.
                record.candidates.retain(|c| {
                    !(c.id == lost.decision().candidate_id()
                        && Some(c.request) == record.current
                        && c.role != Role::Retired)
                });
                record.phase = Phase::Rebase;
            }
        }
        PublishResponse::Conflict(CheckedConflict::StaleBase(head)) => {
            if let Some(witness) = retry
                && head.root.is_some_and(|(head_seq, head_id)| {
                    head_seq == witness.seq && head_id != witness.foreign
                })
            {
                return Err(RecoveryError::Invalid(
                    "stale head contradicts foreign occupancy",
                ));
            }
            let deferred = occupancy.is_deferred();
            if head.root.is_some() {
                if let AnswerOccupancy::Verified(verified) = occupancy {
                    compare(
                        record,
                        verified.landing.as_ref(),
                        verified.occupants.iter().copied(),
                    );
                } else if !deferred {
                    return Err(RecoveryError::Invalid("answer occupancy missing"));
                }
            }
            if !record.is_complete() && !deferred {
                if retry.is_some()
                    && record.candidates.iter().any(|c| {
                        c.id == id
                            && c.request == identity
                            && c.role != Role::Retired
                            && c.evidence.decision_seen
                    })
                {
                    return Err(RecoveryError::Invalid(
                        "stale answer contradicts decision evidence",
                    ));
                }
                if let Some(witness) = retry {
                    if head.root.is_some_and(|(head_seq, head_id)| {
                        head_seq >= seq && (head_seq != seq || head_id == witness.foreign)
                    }) {
                        record.candidates.retain(|c| {
                            !(c.id == id && c.request == identity && c.role != Role::Retired)
                        });
                        record.phase = Phase::Rebase;
                    }
                } else {
                    record.phase = Phase::Rebase;
                }
            }
        }
        PublishResponse::Conflict(CheckedConflict::EpochMismatch(epoch, _)) => {
            if record
                .candidates
                .iter()
                .any(|c| c.role == Role::Retired && c.request.epoch == epoch.to_bytes())
            {
                return Err(RecoveryError::Invalid("authority reused a retired epoch"));
            }
            retire(record, epoch.to_bytes());
        }
        PublishResponse::Conflict(CheckedConflict::OperationBound(bound)) => match bound.bound() {
            Bound::Open { candidate_id, .. } => record.activate_bound(candidate_id)?,
            Bound::Landed(receipt) => {
                record.activate_bound(receipt.stored_id)?;
                complete_receipt(record, receipt)?;
            }
        },
        _ => {}
    }
    clear_pruned_response(record);
    Ok(())
}
#[cfg(test)]
pub(super) fn apply_answer(
    record: &mut Submission,
    number: u64,
    attempt: u64,
    answer: PublishResponse,
) -> Result<(), RecoveryError> {
    let claimed = match answer {
        PublishResponse::Lost(lost) => record
            .candidates
            .iter()
            .find(|candidate| candidate.number == number)
            .map(|candidate| (candidate.seq, lost.occupant())),
        PublishResponse::Conflict(CheckedConflict::StaleBase(head)) => head.root,
        _ => None,
    };
    let occupancy = claimed.map_or(AnswerOccupancy::NotApplicable, |(seq, id)| {
        let landing = record
            .candidates
            .iter()
            .find(|candidate| (candidate.seq, candidate.id) == (seq, id))
            .cloned()
            .map(|candidate| probe::VerifiedLanding {
                stored_root: candidate.root.clone(),
                stored_id: id,
                candidate,
            });
        AnswerOccupancy::Verified(Box::new(probe::VerifiedChain {
            landing,
            occupants: vec![(seq, id)],
        }))
    });
    apply_answer_with_retry(record, number, attempt, answer, None, &occupancy)
}

fn answer_bytes(answer: PublishResponse) -> Result<Vec<u8>, RecoveryError> {
    let wire = match answer {
        PublishResponse::Landed(l) => PublishAnswer::Landed {
            receipt: l.receipt(),
            head: l.head(),
        },
        PublishResponse::Lost(l) => PublishAnswer::Lost {
            position: l.decision().position(),
            candidate_id: l.decision().candidate_id(),
            occupant: l.occupant(),
            head: l.head(),
        },
        PublishResponse::Accepted(d) => PublishAnswer::Accepted {
            position: d.position(),
            candidate_id: d.candidate_id(),
        },
        PublishResponse::Open(d) => PublishAnswer::Open {
            position: d.position(),
            candidate_id: d.candidate_id(),
        },
        PublishResponse::Conflict(c) => match c {
            CheckedConflict::StaleBase(h) => PublishAnswer::StaleBase(h),
            CheckedConflict::OperationBound(b) => PublishAnswer::OperationBound(b.bound()),
            CheckedConflict::NotDecided(position, candidate_id) => PublishAnswer::NotDecided {
                position,
                candidate_id,
            },
            CheckedConflict::EpochMismatch(epoch, head) => {
                PublishAnswer::EpochMismatch { epoch, head }
            }
            CheckedConflict::VolumeDamaged => PublishAnswer::VolumeDamaged,
        },
        _ => return Ok(Vec::new()),
    };
    authority_answer::encode(wire).map_err(|_| RecoveryError::Invalid("checked answer encoding"))
}
