// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Read-only settlement of candidates that may have reached the authority.

use super::{AuthorityTransport, RecoveryError, coordinator::classify_deferred_read};
use granary_core::{
    hash::GrainId,
    retained_submission::{self, Scope, Submission},
    root,
    rootstore::{RootStore, RootStoreError},
};
use granary_store::crypto::{self, TrustedKeys};
use std::collections::{BTreeMap, BTreeSet};

/// Probe-only chain evidence binding the complete possibly-written set and
/// the journal's dispatch count.
#[derive(Debug)]
pub struct NeverLandedProof {
    publication: [u8; 16],
    candidate: GrainId,
    attempts: u64,
    scope: Scope,
    candidates: Vec<(u64, GrainId)>,
    pub(super) occupants: BTreeMap<u64, GrainId>,
}
impl NeverLandedProof {
    pub(crate) fn matches(&self, publication: [u8; 16], candidate: GrainId, attempts: u64) -> bool {
        (self.publication, self.candidate, self.attempts) == (publication, candidate, attempts)
    }
    /// Checks the proof against the current catalogue and classification state.
    pub(crate) fn matches_submission(&self, record: &Submission) -> bool {
        !record.is_complete()
            && !super::deferred_answer_pending(record)
            && self.scope == record.scope
            && self.matches(
                record.publication_id,
                GrainId::of(&record.frozen.initial_root),
                self.attempts,
            )
            && self.candidates == possibly_written(record)
    }
}

#[derive(Debug)]
pub enum ProbeOutcome {
    Landed {
        candidate: retained_submission::Candidate,
        stored_root: Vec<u8>,
        stored_id: GrainId,
    },
    NeverLanded(NeverLandedProof),
    Unresolved {
        seq: u64,
        /// Occupants authenticated by a completed walk.
        occupants: BTreeMap<u64, GrainId>,
    },
}

#[derive(Debug)]
pub(super) struct VerifiedLanding {
    pub(super) candidate: retained_submission::Candidate,
    pub(super) stored_root: Vec<u8>,
    pub(super) stored_id: GrainId,
}

#[derive(Debug)]
pub(super) struct VerifiedChain {
    pub(super) landing: Option<VerifiedLanding>,
    pub(super) occupants: Vec<(u64, GrainId)>,
}

pub(super) enum ChainReadError<E> {
    Missing,
    Read(E),
}

/// Walk the publisher-verified chain for only the possibly-written set.
/// Return the highest matching candidate with its stored envelope after the walk.
/// # Errors
/// Invalid retained input, failed reads or unverifiable chain evidence.
/// # Cancellation safety
/// Dropping abandons reads; the probe has no journal or mutating operation.
pub async fn probe_submission<T: AuthorityTransport>(
    remote: &T,
    record: &Submission,
    attempts: u64,
    keys: &TrustedKeys,
) -> Result<ProbeOutcome, RecoveryError> {
    retained_submission::validate(record)?;
    if possibly_written_candidates(record).next().is_none() {
        return Err(RecoveryError::Invalid(
            "probe has no possibly-written candidates",
        ));
    }
    if record.is_complete() {
        return Err(RecoveryError::Invalid(
            "probe requires incomplete submission",
        ));
    }
    probe_candidates(remote, record, attempts, keys, ProbeMode::Recovery, |seq| {
        remote.probe_root_once(record.volume.as_str(), seq)
    })
    .await
}

/// Recover a terminal candidate's stored envelope without changing Completion.
/// A receipt or journalled landing pins the exact stored ID. A receiptless
/// completion pins the stored ID when it records an ID distinct from its candidate's.
/// No envelope is returned while the listing is behind the completed seq.
///
/// # Errors
/// The journal is invalid, a read fails or the current chain cannot prove the landing.
///
/// # Cancellation safety
/// Dropping abandons only reads.
pub async fn refetch_landing<T: RootStore>(
    remote: &T,
    record: &Submission,
    expected: Option<(u64, GrainId)>,
    keys: &TrustedKeys,
) -> Result<Option<(Vec<u8>, GrainId)>, RecoveryError> {
    let retained_submission::Phase::Complete(done) = &record.phase else {
        return Err(RecoveryError::Invalid(
            "landing requires complete submission",
        ));
    };
    match probe_candidates(remote, record, 0, keys, ProbeMode::Refetch, |seq| {
        remote.get_root(record.volume.as_str(), seq)
    })
    .await?
    {
        ProbeOutcome::Landed {
            candidate,
            stored_root,
            stored_id,
        } => {
            if expected.is_some_and(|expected| expected != (candidate.seq, stored_id)) {
                return Err(RecoveryError::RemoteIntegrity("stored landing mismatch"));
            }
            Ok(Some((stored_root, stored_id)))
        }
        ProbeOutcome::NeverLanded(_) => Err(RecoveryError::LandingConflict(done.seq)),
        ProbeOutcome::Unresolved { .. } => Ok(None),
    }
}

/// Verifies a numbered head envelope at the retained completion's sequence.
///
/// # Errors
/// Invalid retained state or an untrusted or conflicting envelope.
pub fn verify_landing_at_head(
    record: &Submission,
    head: &[u8],
    keys: &TrustedKeys,
) -> Result<(), RecoveryError> {
    retained_submission::validate(record)?;
    let retained_submission::Phase::Complete(done) = &record.phase else {
        return Err(RecoveryError::Invalid(
            "landing requires complete submission",
        ));
    };
    crypto::check_head(head, record.volume.as_str(), done.seq, keys)
        .map_err(|_| RecoveryError::RemoteIntegrity("untrusted probe head"))?;
    if !super::completion_matches_landing(record, done.seq, GrainId::of(head))
        || !root::same_signed_prefix(&done.root, head)
    {
        return Err(RecoveryError::LandingConflict(done.seq));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum ProbeMode {
    Live,
    Recovery,
    Refetch,
    Archive { witness_seq: Option<u64> },
}

/// Archive reads accept lagging or absent numbered roots as unresolved.
/// # Errors
/// Invalid retained input, unavailable head or contradictory verified evidence.
/// # Cancellation safety
/// Cancelling abandons only reads.
pub(crate) async fn probe_archive(
    remote: &impl AuthorityTransport,
    record: &Submission,
    attempts: u64,
    witness_seq: Option<u64>,
    keys: &TrustedKeys,
) -> Result<ProbeOutcome, RecoveryError> {
    probe_candidates(
        remote,
        record,
        attempts,
        keys,
        ProbeMode::Archive { witness_seq },
        |seq| remote.probe_root_once(record.volume.as_str(), seq),
    )
    .await
}

/// Probes the selected candidates and retains occupancy from a completed walk.
async fn probe_candidates<T: RootStore, F, Fut>(
    remote: &T,
    record: &Submission,
    attempts: u64,
    keys: &TrustedKeys,
    mode: ProbeMode,
    read: F,
) -> Result<ProbeOutcome, RecoveryError>
where
    F: Fn(u64) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<u8>>, RootStoreError>>,
{
    retained_submission::validate(record)?;
    let deferred = super::deferred_probe(record);
    let selected = selected_candidates(record, false);
    let candidates: Vec<_> = selected.iter().map(|c| (c.seq, c.id)).collect();
    let candidate_floor = candidate_floor(record, false)?;
    let witness_seq = match mode {
        ProbeMode::Archive { witness_seq } => witness_seq,
        _ => None,
    };
    let first = witness_seq.map_or(candidate_floor, |seq| seq.min(candidate_floor));
    let unresolved = deferred.map_or(first, |probe| probe.seq);
    let mut known = BTreeMap::new();
    if deferred.is_some() {
        for seq in candidate_seqs(record) {
            match read(seq).await {
                Ok(Some(bytes))
                    if u64::try_from(bytes.len()).is_ok_and(|len| len <= root::ROOT_MAX_BYTES) =>
                {
                    known.insert(seq, bytes);
                }
                Ok(None) => {}
                Err(error) if let Some(diagnostic) = classify_deferred_read(&error) => {
                    return Err(RecoveryError::RemoteIntegrity(diagnostic));
                }
                Ok(Some(_)) => return Err(RecoveryError::RemoteIntegrity("untrusted probe head")),
                Err(_) => return Ok(unresolved_probe(unresolved, BTreeMap::new())),
            }
        }
    }
    let head = match remote.max_seq(record.volume.as_str()).await {
        Ok(head) => head,
        Err(_) if deferred.is_some() => {
            return Ok(unresolved_probe(unresolved, BTreeMap::new()));
        }
        Err(error) => return Err(error.into()),
    };
    let head = head.max(known.last_key_value().map(|(seq, _)| *seq));
    let Some(head) =
        head.filter(|head| *head >= first && witness_seq.is_none_or(|seq| seq <= *head))
    else {
        return Ok(unresolved_probe(unresolved, BTreeMap::new()));
    };
    let verified = match walk_chain(record, mode, head, first, &known, keys, read).await? {
        Ok(verified) => verified,
        Err(error) if deferred.is_some() || matches!(mode, ProbeMode::Archive { .. }) => {
            if let ChainReadError::Read(error) = error
                && let Some(diagnostic) = classify_deferred_read(&error)
            {
                return Err(RecoveryError::RemoteIntegrity(diagnostic));
            }
            return Ok(unresolved_probe(unresolved, BTreeMap::new()));
        }
        Err(ChainReadError::Missing) => {
            return Err(RecoveryError::RemoteIntegrity(super::MISSING_PROBE_ROOT));
        }
        Err(ChainReadError::Read(error)) => return Err(error.into()),
    };
    if let Some(landed) = verified.landing {
        return Ok(ProbeOutcome::Landed {
            candidate: landed.candidate,
            stored_root: landed.stored_root,
            stored_id: landed.stored_id,
        });
    }
    if witness_seq.is_some() {
        return Err(RecoveryError::RemoteIntegrity(
            "journal landing witness mismatch",
        ));
    }
    if let Some(seq) = candidates
        .iter()
        .map(|(seq, _)| *seq)
        .filter(|seq| *seq > head)
        .min()
    {
        return Ok(unresolved_probe(
            seq,
            verified.occupants.into_iter().collect(),
        ));
    }
    Ok(ProbeOutcome::NeverLanded(NeverLandedProof {
        publication: record.publication_id,
        candidate: GrainId::of(&record.frozen.initial_root),
        attempts,
        scope: record.scope.clone(),
        candidates,
        occupants: verified.occupants.into_iter().collect(),
    }))
}

/// Reports an unresolved slot with any occupancy proved by the walk.
fn unresolved_probe(seq: u64, occupants: BTreeMap<u64, GrainId>) -> ProbeOutcome {
    ProbeOutcome::Unresolved { seq, occupants }
}

fn selected_candidates(record: &Submission, live: bool) -> Vec<&retained_submission::Candidate> {
    match &record.phase {
        retained_submission::Phase::Complete(_) => {
            record.completion_candidate().into_iter().collect()
        }
        _ if live => record.candidates.iter().collect(),
        _ => possibly_written_candidates(record).collect(),
    }
}

/// Returns the distinct retained candidate sequences in ascending order.
pub(crate) fn candidate_seqs(record: &Submission) -> BTreeSet<u64> {
    record
        .candidates
        .iter()
        .map(|candidate| candidate.seq)
        .collect()
}

pub(super) fn candidate_floor(record: &Submission, live: bool) -> Result<u64, RecoveryError> {
    selected_candidates(record, live)
        .into_iter()
        .map(|candidate| candidate.seq)
        .min()
        .ok_or(RecoveryError::Invalid(
            "probe has no possibly-written candidates",
        ))
}

/// Reads and verifies the numbered chain and compares its candidates with the retained record.
pub(super) async fn walk_chain<F, Fut, E>(
    record: &Submission,
    mode: ProbeMode,
    head: u64,
    first: u64,
    known: &BTreeMap<u64, Vec<u8>>,
    keys: &TrustedKeys,
    mut read: F,
) -> Result<Result<VerifiedChain, ChainReadError<E>>, RecoveryError>
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<u8>>, E>>,
{
    let selected = selected_candidates(record, matches!(mode, ProbeMode::Live));
    let mut parent = None;
    let mut landing = None;
    let mut occupants = Vec::new();
    for seq in (first..=head).rev() {
        let fetched;
        let bytes = if let Some(bytes) = known.get(&seq) {
            bytes
        } else {
            fetched = match read(seq).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return Ok(Err(ChainReadError::Missing)),
                Err(error) => return Ok(Err(ChainReadError::Read(error))),
            };
            &fetched
        };
        if !u64::try_from(bytes.len()).is_ok_and(|len| len <= root::ROOT_MAX_BYTES) {
            return Err(RecoveryError::RemoteIntegrity("untrusted probe head"));
        }
        let doc = if seq == head {
            match crypto::check_head(bytes, record.volume.as_str(), seq, keys) {
                Ok(doc) => doc,
                Err(crypto::HeadError::NoTrustedSlot) => {
                    let doc = root::decode_root(bytes)
                        .map_err(|_| RecoveryError::RemoteIntegrity("untrusted probe head"))?;
                    let missing = crypto::missing_root_signer(&doc, keys)
                        .ok_or(RecoveryError::RemoteIntegrity("untrusted probe head"))?;
                    return Err(if record.is_complete() {
                        RecoveryError::UntrustedHead(seq, GrainId::of(bytes), missing)
                    } else {
                        RecoveryError::MissingHeadSigner(missing)
                    });
                }
                Err(_) => return Err(RecoveryError::RemoteIntegrity("untrusted probe head")),
            }
        } else {
            root::check_link(parent, bytes, record.volume.as_str(), seq)
                .map_err(|_| RecoveryError::RemoteIntegrity("probe ancestry mismatch"))?
        };
        let stored_id = GrainId::of(bytes);
        if matches!(mode, ProbeMode::Refetch)
            && let retained_submission::Phase::Complete(done) = &record.phase
            && seq == done.seq
            && !super::completion_matches_landing(record, seq, stored_id)
        {
            return Err(RecoveryError::LandingConflict(seq));
        }
        if landing.is_none()
            && let Some(candidate) =
                retained_submission::matching_candidate(selected.iter().copied(), seq, bytes)
                    .map_err(|_| RecoveryError::RemoteIntegrity("ambiguous probe candidate"))?
        {
            landing = Some(VerifiedLanding {
                candidate: candidate.clone(),
                stored_root: bytes.clone(),
                stored_id,
            });
        }
        occupants.push((seq, stored_id));
        parent = doc.parent;
    }
    Ok(Ok(VerifiedChain { landing, occupants }))
}

/// Read the exact stored envelope and bind it to a possibly written candidate.
pub(super) async fn read_landing_candidate<'a, T: RootStore>(
    remote: &T,
    record: &'a Submission,
    seq: u64,
    id: GrainId,
    keys: &TrustedKeys,
) -> Result<
    (
        crate::sync::PublishedRoot,
        &'a retained_submission::Candidate,
    ),
    super::RecoveryCommandError,
> {
    let root =
        crate::sync::PublishedRoot::read(remote, &record.volume, seq, Some(id), keys).await?;
    let matched = retained_submission::matching_candidate(
        possibly_written_candidates(record),
        seq,
        root.bytes(),
    )
    .map_err(|_| RecoveryError::RemoteIntegrity("ambiguous probe candidate"))?
    .ok_or_else(|| crate::sync::refused("SyncCommitLandingBinding"))?;
    Ok((root, matched))
}

fn possibly_written(record: &Submission) -> Vec<(u64, GrainId)> {
    possibly_written_candidates(record)
        .map(|c| (c.seq, c.id))
        .collect()
}

pub(super) fn possibly_written_candidates(
    record: &Submission,
) -> impl Iterator<Item = &retained_submission::Candidate> + Clone {
    record
        .candidates
        .iter()
        .filter(|c| !c.evidence.never_decided())
}
