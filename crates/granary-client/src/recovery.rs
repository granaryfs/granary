// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Durable continuation of a frozen publication across authority epochs.
//!
//! A validated stale-base answer releases an exact current-epoch tuple only
//! after a fresh owned-first barrier witnessed foreign occupancy at its slot,
//! the reported head is at or beyond that slot (with the same foreign id when
//! equal), and no matching current entry has decision evidence.
//! Every accepted exact tuple replays before stale-base can answer, proving
//! no earlier decision. Permanent create-only chain progress prevents
//! a later one.
//! Other answers retain their attempt-local meaning and do not supply this
//! release proof. Unrelated tuples and retired entries are excluded.
//!
//! Same-epoch log restoration from a backup, a second authority process, and
//! out-of-band deletion break these premises.
//! An open entry behind witnessed foreign occupancy ends the invocation
//! pending possible out-of-band repair. The authority lifecycle guide
//! in `docs/operating-the-authority-lifecycle.md` describes safe recovery
//! of authority state.

mod command;
#[cfg(test)]
type ResidualCheck = Box<dyn FnMut() -> Result<(), crate::CoordinationError>>;
#[cfg(test)]
std::thread_local! {
    /// The expiry check a test injects at validation's cooperative boundaries.
    pub(crate) static RESIDUAL_CHECK: std::cell::RefCell<Option<ResidualCheck>> = const { std::cell::RefCell::new(None) };
    pub(crate) static FINISH_DELAYS: std::cell::Cell<(std::time::Duration, std::time::Duration, std::time::Duration)> = const {
        std::cell::Cell::new((std::time::Duration::ZERO, std::time::Duration::ZERO, std::time::Duration::ZERO))
    };
}
mod coordinator;
pub(crate) use command::encoded_path;
pub use command::{
    RecoveryCommand, RecoveryCommandError, RecoveryConflictInventory, RecoveryConflictStage,
    RecoveryOutcome,
};
pub(crate) use coordinator::{SelectedRelation, SelectionProof, resume_store_publication};
mod journal;
pub(crate) use journal::{DirtyWitness, WitnessTree};
mod landing;
pub use journal::RecoveryJournal;
pub(crate) use landing::completion_matches_landing;
#[cfg(test)]
pub(crate) use landing::take_finish_substitute;
#[cfg(test)]
pub(crate) use landing::{LandingHooks, landing_hooks_for_test};
mod preparation;
mod probe;
#[cfg(test)]
pub(crate) use probe::candidate_seqs;
pub(crate) use probe::probe_archive;
pub use probe::{NeverLandedProof, ProbeOutcome, probe_submission};
pub use probe::{refetch_landing, verify_landing_at_head};
mod refusal_reports;
pub use refusal_reports::RefusalReportDeliveryLock;
mod residual;
#[cfg(test)]
pub(crate) use residual::CapturedContent;
#[cfg(test)]
pub(crate) use residual::authenticate_residual_sources;
pub(crate) use residual::{CapturedPayload, ResidualEvidence, ResidualSource, preflight_residual};
mod settlement;
#[cfg(test)]
pub(crate) use preparation::read_closure;
pub(crate) use preparation::{RebaseInput, read_novel, read_structure};
#[cfg(test)]
pub(crate) use settlement::finish_landed_boundary_for_test;
pub(crate) use settlement::reportable_refusal;
pub use settlement::settle_recovery_boundary;
mod types;
#[doc(hidden)]
pub use coordinator::resume_commit_publication;
pub use coordinator::{
    HarvestedPublicationStart, SelectedPublication, begin_exact_publication,
    begin_harvested_publication_on_parent, begin_publication, begin_publication_on_parent,
    begin_selected_publication, bootstrap_publication, resume_exact_publication,
    resume_publication,
};
pub use types::{
    AuthorityTransport, NoWriteProof, Overtaken, PublicationHandle, PublicationJournal,
    PublicationOutcome, PublicationResult, RecoveredObjects, RecoveryBackoff, RecoveryDelay,
    RecoveryError, RecoveryIntent, RecoveryParts, RejectionProof,
};
pub(crate) use types::{
    CommitAttemptBudget, DISPATCH_ATTEMPTS, MAX_UNAVAILABLE_EXEMPTIONS, ReferenceRepairBudget,
    backed_exemptions,
};

pub(crate) use coordinator::{reference_repair_pending, saved_reference_refusal};

use granary_core::hash::GrainId;
use granary_core::retained_submission::{Completion, Phase, Probe, ProbeReason, Role, Submission};

/// Diagnostic for a numbered root that the recovery chain requires.
pub(crate) const MISSING_PROBE_ROOT: &str = "probe chain root missing";

pub(crate) fn retire(record: &mut Submission, epoch: [u8; 16]) {
    record
        .candidates
        .retain(|c| c.role == Role::Retired || !c.evidence.never_decided());
    for candidate in &mut record.candidates {
        candidate.role = Role::Retired;
    }
    record.current = None;
    record.phase = Phase::EpochRecovery { epoch };
    clear_pruned_response(record);
}

fn clear_pruned_response(record: &mut Submission) {
    if record
        .last_response
        .as_ref()
        .is_some_and(|r| !record.candidates.iter().any(|c| c.number == r.candidate))
    {
        record.last_response = None;
    }
}

/// A commit that waits before its next send, reported from its saved record.
pub(crate) fn waiting_result(record: &Submission) -> PublicationResult {
    coordinator::result(record, PublicationOutcome::Pending, None, None)
}

/// Whether retained work may still land or awaits classification of a saved answer.
#[must_use]
pub fn publication_uncertain(record: &Submission) -> bool {
    !record.is_complete()
        && (deferred_answer_pending(record)
            || probe::possibly_written_candidates(record).next().is_some())
}

/// Whether the record is landed or refused, so that a drive sends nothing more.
pub(crate) fn sends_nothing(record: &Submission) -> bool {
    record.is_complete()
        || coordinator::saved_admission_refusal(record).is_some()
        || coordinator::saved_alternate_candidate(record).is_some()
}

pub(crate) fn deferred_answer_pending(record: &Submission) -> bool {
    let Phase::Unresolved(probe) = record.phase else {
        return false;
    };
    if probe.reason != ProbeReason::ContentUnavailable {
        return false;
    }
    record.last_response.as_ref().is_some_and(|response| {
        !response.answer.is_empty()
            && record.candidates.iter().any(|candidate| {
                candidate.role == Role::Active
                    && candidate.number == response.candidate
                    && candidate.seq == probe.seq
            })
    })
}

fn deferred_probe(record: &Submission) -> Option<Probe> {
    let Phase::Unresolved(probe) = record.phase else {
        return None;
    };
    deferred_answer_pending(record).then_some(probe)
}

/// Installs a proved winner or prunes history without losing a repair's saved refusal.
fn compare(
    record: &mut Submission,
    winner: Option<&probe::VerifiedLanding>,
    occupants: impl IntoIterator<Item = (u64, GrainId)>,
) {
    if let Some(winner) = winner {
        record.phase = Phase::Complete(Completion {
            seq: winner.candidate.seq,
            id: winner.stored_id,
            root: winner.stored_root.clone(),
            receipt: None,
        });
        record.current = None;
    } else {
        let repair = coordinator::saved_reference_refusal_candidate(record)
            .filter(|candidate| candidate.role == Role::History)
            .map(|candidate| candidate.number);
        // Occupancy can wedge a current-epoch decision without closing it.
        // Release history only on the same all-submissions proof as retirement.
        for (seq, _) in occupants {
            record.candidates.retain(|c| match c.role {
                Role::Retired => c.seq != seq,
                Role::History => Some(c.number) == repair || !c.evidence.never_decided(),
                Role::Active => true,
            });
        }
        clear_pruned_response(record);
    }
}

#[cfg(test)]
pub(crate) mod tests;
