// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Journal-bound landing repair, without publication dispatch.

use super::{
    AuthorityTransport, PublicationJournal, RecoveryCommandError, RecoveryJournal, refetch_landing,
};
use crate::sync::refused;
use crate::{OverlayIo, RecoveryCommit, WritableStore};
use granary_core::{
    hash::GrainId,
    retained_submission::{Completion, Phase, Submission},
};
use granary_store::crypto::TrustedKeys;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct LandingHooks {
    pub(crate) substitute: Option<Vec<u8>>,
    pub(crate) witness_failure: bool,
    pub(crate) checkpoint_failure: bool,
}

#[cfg(test)]
std::thread_local! {
    static HOOKS: std::cell::RefCell<LandingHooks> = std::cell::RefCell::default();
    static FINISH_SUBSTITUTE: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn landing_hooks_for_test(hooks: LandingHooks) {
    FINISH_SUBSTITUTE.take();
    HOOKS.set(hooks);
}

/// Takes the injected envelope for the local landing binding check.
#[cfg(test)]
pub(crate) fn take_finish_substitute() -> Option<Vec<u8>> {
    FINISH_SUBSTITUTE.take()
}

/// Checks the sequence and any pinned ID. The caller checks the content.
pub(crate) fn completion_matches_landing(record: &Submission, seq: u64, id: GrainId) -> bool {
    let Phase::Complete(done) = &record.phase else {
        return false;
    };
    if let Some(receipt) = done.receipt {
        return (receipt.root_seq, receipt.stored_id) == (seq, id);
    }
    done.seq == seq
        && (done.id == id
            || record
                .completion_candidate()
                .is_some_and(|c| c.id == done.id))
}

/// Authenticate the retained capture and stored landing before engine attachment.
#[expect(
    clippy::too_many_lines,
    reason = "the evidence gate keeps the retained identity, stored witness and checkpoint reads in order"
)]
pub(super) async fn prepare<P: OverlayIo + Send + Sync, T: AuthorityTransport + Sync>(
    store: &mut WritableStore<P>,
    remote: &T,
    keys: &TrustedKeys,
) -> Result<Vec<u8>, RecoveryCommandError> {
    #[cfg(test)]
    let hooks = HOOKS.take();
    store.check_recovery_owner()?;
    let scope = store.snapshot().scope.clone();
    let volume = store.snapshot().volume.clone();
    let commits = store.recovery_commits()?;
    let (boundary, candidate, publication) = commits
        .iter()
        .find_map(|commit| match commit {
            RecoveryCommit::Boundary {
                index,
                candidate,
                publication_id,
                ..
            } => Some((*index, *candidate, *publication_id)),
            RecoveryCommit::Landed { .. } => None,
        })
        .ok_or_else(|| refused("RecoveryLandedEvidenceMissing"))?;
    let mut record = store
        .publication_transaction(|journal| journal.load(&scope, &volume))?
        .filter(|record| {
            record.publication_id == publication
                && GrainId::of(&record.frozen.initial_root) == candidate
        })
        .ok_or_else(|| refused("RecoveryLandedEvidenceMissing"))?;
    let stored = commits.iter().find_map(|commit| match commit {
        RecoveryCommit::Landed {
            boundary_seq,
            root,
            seq,
            ..
        } if *boundary_seq == boundary => Some((*seq, *root)),
        _ => None,
    });
    #[cfg(test)]
    if hooks.witness_failure {
        return Err(super::RecoveryError::Remote(
            granary_core::rootstore::RootStoreError::Backend(
                "injected landing witness failure".into(),
            ),
        )
        .into());
    }
    let landed = if record.is_complete() {
        refetch_landing(remote, &record, stored, keys)
            .await?
            .ok_or_else(|| refused("SyncCommitLandingBinding"))?
    } else {
        let (seq, id) = stored.ok_or_else(|| refused("SyncCommitLandingBinding"))?;
        let (root, _) =
            super::probe::read_landing_candidate(remote, &record, seq, id, keys).await?;
        record.phase = Phase::Complete(Completion {
            seq,
            id: root.id(),
            root: root.bytes().to_vec(),
            receipt: None,
        });
        record.current = None;
        let landed = (root.bytes().to_vec(), root.id());
        let generation = record.generation;
        record.generation = generation
            .checked_add(1)
            .ok_or_else(|| refused("SyncCommitExhausted"))?;
        store.publication_transaction(|journal| journal.replace(generation, &record))?;
        landed
    };
    let (bytes, id) = landed;
    let Phase::Complete(done) = &record.phase else {
        return Err(refused("SyncCommitUnresolved").into());
    };
    let initial = granary_core::root::decode_root(&record.frozen.initial_root)
        .map_err(|_| refused("RecoveryLandedEvidenceMissing"))?;
    let initial = granary_store::crypto::check_head(
        &record.frozen.initial_root,
        volume.as_str(),
        initial.seq,
        keys,
    )
    .map_err(|_| refused("RecoveryLandedEvidenceMissing"))?;
    #[cfg(test)]
    if hooks.checkpoint_failure {
        return Err(super::RecoveryError::Remote(
            granary_core::rootstore::RootStoreError::Backend(
                "injected checkpoint read failure".into(),
            ),
        )
        .into());
    }
    let state = crate::publish::state_from_doc(
        remote,
        &volume,
        &record.frozen.initial_root,
        &initial,
        || Ok(()),
    )
    .await
    .map_err(super::RecoveryError::Preparation)?;
    // The finisher applies the capture's graph charge to the rebuilt entries.
    let mut nodes = std::collections::BTreeMap::new();
    let grains = super::read_structure(
        remote,
        store.recovery_store(),
        &state,
        initial.manifest_root,
        &mut nodes,
        None,
        || Ok(()),
    )
    .await?;
    let mut journal = RecoveryJournal::new(store, remote, keys);
    let (Some(parent), Some(seq)) = (initial.parent, initial.seq.checked_sub(1)) else {
        return Err(refused("RecoveryLandedEvidenceMissing").into());
    };
    let (_, base) = journal
        .load_verified_root_state(&volume, seq, parent)
        .await
        .map_err(|error| match error {
            super::RecoveryError::RemoteIntegrity(
                "recovery root missing" | "recovery root mismatch",
            ) => super::RecoveryError::RemoteIntegrity("prepared root ancestry"),
            error => error,
        })?;
    // The capture can exceed the workspace in file bytes. Finish each
    // repair before reading the next grain so those bytes never accumulate.
    let mut codec = granary_store::codec::GrainCodec::new()
        .map_err(|_| super::RecoveryError::Invalid("codec unavailable"))?;
    for (grain, length) in grains {
        if base.known.contains_key(&grain) {
            continue;
        }
        let (bytes, fetched) = super::preparation::read_novel(
            remote,
            &journal,
            &state,
            &mut codec,
            grain,
            length,
            || Ok(()),
        )
        .await?;
        if fetched {
            journal.repair_grain(&grain, &bytes)?;
        }
    }
    // Replacement is limited to the capture's novel file grains. Structure
    // can be shared with older roots, so preserve corrupt nodes for quarantine.
    for (object, bytes) in nodes {
        journal
            .put_recovered(&object, &bytes)
            .map_err(super::RecoveryError::Journal)?;
    }
    drop(journal);
    if stored.is_none() {
        store.overlay_transaction(|transaction| {
            transaction.record_landed(&crate::LandedProof {
                boundary_seq: boundary,
                landed_root: id,
                landed_seq: done.seq,
                captured_entries: Vec::new(),
                entries: Vec::new(),
            })
        })?;
    }
    #[cfg(test)]
    FINISH_SUBSTITUTE.set(hooks.substitute);
    Ok(bytes)
}
