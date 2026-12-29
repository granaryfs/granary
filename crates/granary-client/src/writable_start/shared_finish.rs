// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bounded finishing of a replayed store on its authenticated recorded base.

use super::{drive, invalid, refusal, unavailable};
use crate::observe::FailureClass;
use crate::recovery::SelectionProof;
use crate::sync::{Cause, CommitDrive, Outcome, RuntimeSeams, refused};
use crate::writable_store::sync_engine::CoalesceState;
use crate::writable_store::{
    SelectedProofError, VerifiedJournalPrefix, publication_blocked_reason,
};
use crate::{
    AuthorityTransport, ClientMetrics, CoordinationError, OverlayIo, PublicationOutcome,
    RecoveryCommit, RecoveryIntent, SharedWritableStore, SyncEngine, SyncOptions, SyncRemote,
    SyncRuntime, TokioSyncRuntime, WritableAuthority, WritableStartError, WritableStore,
};
use granary_core::{
    clock::Clock,
    hash::GrainId,
    overlay_ownership::JournalPrefix,
    rng::Rng,
    root::{self, RootSig},
    secure_random::SecureRandom,
};
use granary_store::crypto::{SigningKey, TrustedKeys, check_signatures};
use std::ops::ControlFlow;
use std::sync::Arc;

#[cfg(test)]
std::thread_local! {
    static FINISH_FUTURE_SIZES: std::cell::Cell<(usize, usize, usize, usize)> = const {
        std::cell::Cell::new((0, 0, 0, 0))
    };
}

#[cfg(test)]
pub(crate) fn finish_future_sizes_for_test() -> (usize, usize, usize, usize) {
    FINISH_FUTURE_SIZES.with(|sizes| sizes.replace((0, 0, 0, 0)))
}

/// Inputs independent of a serving session or cache.
pub(crate) struct FinishInputs<'a, R, C> {
    pub(crate) remote: Arc<R>,
    pub(crate) runtime: &'a tokio::runtime::Runtime,
    pub(crate) key: &'a SigningKey,
    pub(crate) spare: SigningKey,
    pub(crate) clock: Arc<C>,
    pub(crate) metrics: ClientMetrics,
    pub(crate) view_mode: crate::ViewMode,
    pub(crate) deadline: tokio::time::Instant,
    /// The mount start's budget for the finishing engine.
    pub(crate) send_budget: Option<std::time::Duration>,
    pub(crate) landing: Option<Vec<u8>>,
    pub(crate) after_landing: fn(),
    pub(crate) keys: TrustedKeys,
    pub(crate) may_publish: bool,
    pub(crate) reference_repair: crate::recovery::ReferenceRepairBudget,
    /// A transport for classifying a selected dirty-journal root.
    pub(crate) selection_transport: Option<&'a R>,
    /// The saved cut's proof from the replayed journal.
    pub(crate) local_proof: Result<VerifiedJournalPrefix, SelectedProofError>,
    pub(crate) refuse: fn(CoordinationError, bool) -> WritableStartError,
}

/// Finish retained work and at most one residual commit, then detach the engine.
/// The caller's close runs after reporting and before engine teardown.
#[expect(
    clippy::too_many_lines,
    reason = "one ordered finish with explicit local transactions and engine teardown"
)]
pub(crate) fn finish_bound_store<R, P, C>(
    inputs: FinishInputs<'_, R, C>,
    mut mediator: WritableStore<P>,
    random: &mut (impl SecureRandom + Send),
    rng: &mut impl Rng,
    report: impl Fn(Outcome, &WritableStore<P>, bool, &'static str),
    close: impl FnOnce() -> Result<(), WritableStartError>,
) -> Result<(WritableStore<P>, bool), WritableStartError>
where
    R: WritableAuthority + SyncRemote + AuthorityTransport + Sync + 'static,
    P: OverlayIo + Clone + Send + Sync + 'static,
    C: Clock + 'static,
{
    let FinishInputs {
        remote,
        runtime,
        key,
        mut spare,
        clock,
        metrics,
        view_mode,
        deadline,
        send_budget,
        landing,
        after_landing,
        keys,
        may_publish,
        reference_repair,
        selection_transport,
        local_proof,
        refuse,
    } = inputs;
    let workspace_bytes = mediator.construction_workspace_bytes;
    let scope = mediator.snapshot().scope.clone();
    let volume = mediator.snapshot().volume.clone();
    let reason = std::cell::Cell::new("obligations");
    let publication_proved = std::cell::Cell::new(false);
    let mut witness_suffix = false;
    let mut selected_published = false;
    #[cfg(test)]
    let hooks = super::finish::finish_hooks_for_engine_test();
    let steps = (|| {
        super::check_deadline(Some(deadline))?;
        let base = mediator.shutdown_base();
        #[cfg(test)]
        let base = (!super::finish::missing_base_for_test())
            .then_some(base)
            .flatten();
        let base = base.ok_or_else(|| refused("SyncBase"))?;
        // Step 3: fail reopened callers. Keep unresolved requests and selected
        // proof markers, pruning unselected terminal registrations.
        for capture in mediator.reopened_captures()? {
            mediator.fail_reopened_capture(&capture)?;
        }
        // Step 4: a boundary no publication record names was never sent.
        reason.set("publication");
        let commits = mediator.recovery_commits()?;
        let record = {
            let (scope, volume) = (scope.clone(), volume.clone());
            if mediator.has_selected_ordinary_recovery_evidence() {
                mediator.publication_read_transaction(|j| j.observe(&scope, &volume))?
            } else {
                mediator.publication_transaction(|j| j.load(&scope, &volume))?
            }
        };
        let lane = commits.iter().any(|commit| {
            matches!(commit, RecoveryCommit::Boundary { publication_id, .. }
                if record.as_ref().is_some_and(|record| record.publication_id == *publication_id))
        });
        let archived = !lane
            && mediator.has_selected_ordinary_recovery_evidence()
            && matches!(commits.as_slice(), [RecoveryCommit::Boundary { .. }])
            && mediator.recovery_rule()? == crate::RecoveryRule::BoundaryArchived;
        let repair_lane = lane
            && record.as_ref().is_some_and(|r| {
                reference_repair.permits(r.publication_id)
                    && crate::recovery::saved_reference_refusal(r)
            });
        let terminal_lane =
            archived || (lane && record.is_some_and(|r| crate::sync::terminal_non_landing(&r)));
        Ok::<_, WritableStartError>((base, lane, terminal_lane, repair_lane, commits))
    })();
    let (mut base, mut lane, terminal_lane, repair_lane, commits) = match steps {
        Ok(state) => state,
        Err(error) => {
            report(
                super::finish::error_outcome(&error),
                &mediator,
                false,
                reason.get(),
            );
            return Err(finish_step_error(error, refuse));
        }
    };

    let selected_evidence = mediator.has_selected_ordinary_recovery_evidence()
        && mediator.dirty_journal_base()?.is_some();
    let marked = mediator.has_unanswered_selected_prefix();
    let handoff_prefix = mediator.has_recovery_handoff_prefix(base.1);
    let base_equivalent = selected_evidence
        && mediator.mount_pin().is_some_and(|view| {
            (view.base_id, view.base_seq) == base
                && selected_is_base_equivalent(&mediator, &view.base_bytes, &keys, false)
        });
    // A dirty namespace follows the ordinary commit lane after base proof.
    // An equivalent namespace still needs its undo marker until normalization.
    if base_equivalent && !marked && mediator.check_finish_namespace().is_err() {
        mediator.retire_proved_ordinary_recovery_evidence()?;
    }
    let selected = mediator.snapshot().root.clone();
    let landed_selection = marked && mediator.landed_refresh_registered(&selected, false)?;
    let installed_selection = marked && GrainId::of(&selected) == base.0;
    let needs_proof =
        selected_evidence && !base_equivalent && !landed_selection && !installed_selection;
    let clean_selection = !selected_evidence && marked && !selected.is_empty();
    let cut = local_proof
        .ok()
        .filter(|proof| proof.matches_root(&selected));
    let proved_local = cut.map(VerifiedJournalPrefix::prefix);
    let inputs_for_registration = BaseRegistration {
        remote: remote.as_ref(),
        runtime,
        keys: &keys,
        key,
        clock: clock.as_ref(),
        deadline,
    };

    let report_failure = |store: &WritableStore<P>, error: WritableStartError| {
        report(
            super::finish::error_outcome(&error),
            store,
            false,
            reason.get(),
        );
        error
    };
    let proof_failure = |store: &WritableStore<P>, error: WritableStartError| {
        if matches!(
            error,
            WritableStartError::Coordination(CoordinationError::Refused(
                "WritableRecoveryRequired"
            ))
        ) {
            reason.set(match local_proof {
                Err(error) if !clean_selection => error.reason(),
                _ => "selected-root-not-proved-published",
            });
        }
        if (needs_proof || clean_selection || handoff_prefix)
            && matches!(
                error,
                WritableStartError::Coordination(CoordinationError::Recovery(
                    crate::RecoveryError::RemoteIntegrity(_)
                ))
            )
        {
            reason.set("selected-root-damaged");
        }
        report_failure(store, error)
    };
    let unsubmitted =
        !lane && !terminal_lane && matches!(commits.as_slice(), [RecoveryCommit::Boundary { .. }]);
    let selection_unproved = !landed_selection && !installed_selection && proved_local.is_none();
    let repair_needs_proof = selection_unproved && (marked || needs_proof);
    let must_prove_selection =
        (unsubmitted || terminal_lane && may_publish) && marked && selection_unproved;
    if must_prove_selection {
        selected_published = selection_transport
            .map_or(Ok(false), |transport| {
                selected_is_published(&mut mediator, transport, runtime, &keys, deadline)
            })
            .map_err(|error| proof_failure(&mediator, error))?;
        if !selected_published {
            return Err(proof_failure(
                &mediator,
                refused("WritableRecoveryRequired").into(),
            ));
        }
    }
    let repair_permitted = !repair_needs_proof;
    let refused_lane = terminal_lane && !(repair_lane && repair_permitted);
    if unsubmitted {
        mediator
            .reconcile_unsubmitted_commit()
            .map_err(|error| report_failure(&mediator, error.into()))?;
    }
    // A report for the refused publication becomes eligible after its boundary is stripped.
    if refused_lane && may_publish {
        mediator
            .reconcile_commit_rejection()
            .map_err(|error| report_failure(&mediator, error.into()))?;
        lane = false;
    }
    if selected_evidence || (refused_lane && may_publish) {
        reason.set("refusal-report-custody");
        mediator
            .check_refusal_report_custody()
            .map_err(|error| report_failure(&mediator, error.into()))?;
    }

    reason.set("publication");
    let mut clean_head = None;
    if marked
        && !selected_published
        && (clean_selection || needs_proof && (lane || landing.is_some() || !may_publish))
    {
        if let Some(transport) = selection_transport {
            let history = verify_selected_history(
                &mut mediator,
                transport,
                runtime,
                &keys,
                deadline,
                if clean_selection {
                    SelectionProof::ExactCached
                } else {
                    SelectionProof::Exact
                },
            )
            .map_err(|error| proof_failure(&mediator, error))?;
            if let Some(history) = history {
                selected_published =
                    matches!(history.relation, crate::HeadRelation::Subsumed { .. });
                if clean_selection
                    && may_publish
                    && !lane
                    && landing.is_none()
                    && cut.is_some()
                    && (selected_published
                        || matches!(history.relation, crate::HeadRelation::NeedsRebase { .. }))
                    // Exact publication already establishes the tree named by the clean cut.
                    && (history.head_bytes == selected
                        || history.parent_bytes.as_deref().is_some_and(|parent| {
                            selected_is_base_equivalent(&mediator, parent, &keys, true)
                        }))
                    && mediator.check_finish_namespace().is_ok()
                {
                    clean_head = Some(history.head_bytes);
                }
            }
        }
        if clean_head.is_none() {
            check_selected_before_send(selected_published, proved_local, Some(&commits))
                .map_err(|error| proof_failure(&mediator, error.into()))?;
            if (clean_selection || !may_publish) && !selected_published {
                return Err(proof_failure(
                    &mediator,
                    refused("WritableRecoveryRequired").into(),
                ));
            }
        }
    }

    // With no selection proof owed, compare the replay against published trees alone.
    let compare_head = mediator.acknowledged_missing_commit.is_some()
        && !needs_proof
        && !marked
        && !handoff_prefix;
    if let Some(transport) = selection_transport
        && (!base_equivalent || compare_head)
        && !lane
        && landing.is_none()
        && may_publish
        && (compare_head
            || (!mediator.snapshot().root.is_empty()
                && (needs_proof || mediator.recovery_rule()? == crate::RecoveryRule::DirtyJournal)))
    {
        let cut = if compare_head { None } else { cut };
        let mut journal = crate::RecoveryJournal::new(&mut mediator, transport, &keys);
        let witness = super::run_before(runtime, Some(deadline), async {
            if compare_head {
                journal.head_witness().await.map(Some)
            } else {
                journal.dirty_witness(cut.is_some()).await
            }
        })
        .and_then(|result| result.map_err(Into::into))
        .map(|witness| {
            // An earlier, different tree stays on the ordinary rebase path.
            witness.filter(|witness| {
                cut.is_none_or(|proof| proof.matches_manifest(witness.tree.manifest))
            })
        });
        let witness =
            match witness {
                Ok(None)
                | Err(WritableStartError::Coordination(CoordinationError::Refused(
                    "RecoveryStale",
                ))) if handoff_prefix => Err(CoordinationError::Recovery(
                    crate::RecoveryError::RemoteIntegrity("prepared root ancestry"),
                )
                .into()),
                other => other,
            }
            .map_err(|error| proof_failure(&mediator, error))?;
        if let Some(witness) = witness {
            super::check_deadline(Some(deadline))?;
            let foreign = root::decode_root(&witness.tree.view.base_bytes)
                .map_err(|_| proof_failure(&mediator, refused("WritableRecoveryRequired").into()))?
                .writer_uuid
                != mediator.writer_uuid();
            let selected_handoff = (!compare_head && cut.is_none() && selected_evidence && foreign)
                .then(|| {
                    verify_legacy_selection(&mut mediator, transport, runtime, &keys, deadline)
                })
                .transpose()
                .map_err(|error| proof_failure(&mediator, error))?;
            // The whole-tree seal requires serving permission under the closed mutation gate.
            mediator.check_finish_obligations()?;
            mediator.enter_recovery_serving()?;
            if marked || handoff_prefix || compare_head {
                mediator.close_mutations();
            }
            let base_bytes = mediator
                .mount_pin()
                .ok_or_else(|| refused("SyncBase"))?
                .base_bytes
                .clone();
            let base_manifest = if compare_head {
                Some(
                    root::decode_root(&base_bytes)
                        .map_err(|_| refused("SyncBase"))?
                        .manifest_root,
                )
            } else {
                None
            };
            let event = witness.event;
            let shared = SharedWritableStore::new(mediator);
            let content = crate::MountSyncContent::for_recovery(shared.clone(), remote.clone());
            let mut comparison_key = Some(spare);
            let sync_runtime = Arc::new(TokioSyncRuntime);
            let comparison = (|| {
                let (engine, _) = super::run_before(
                    runtime,
                    Some(deadline),
                    SyncEngine::attach_with_runtime(
                        shared.clone_arc(),
                        remote.clone(),
                        Arc::new(content.clone()),
                        clock.clone(),
                        Arc::new(crate::InstantClock::default()),
                        &mut comparison_key,
                        keys.clone(),
                        base_bytes,
                        metrics.clone(),
                        sync_runtime.clone(),
                        None,
                    ),
                )??;
                reason.set("namespace");
                let options = SyncOptions {
                    workspace_bytes,
                    deadline: Some(deadline),
                    ..SyncOptions::default()
                };
                let manifest_matches = if witness.selection.is_none() {
                    let replayed = runtime
                        .block_on(async {
                            tokio::time::timeout_at(deadline, engine.replayed_manifest(options))
                                .await
                        })
                        .map_err(|_| refused("SyncDeadline"))??;
                    replayed == witness.tree.manifest || base_manifest == Some(replayed)
                } else {
                    false
                };
                super::check_deadline(Some(deadline))?;
                // An earlier publication needs a proved cut and the ordinary
                // suffix lane.
                if !manifest_matches {
                    let key = engine.into_comparison_key().ok_or_else(finish_leaked)?;
                    if compare_head {
                        return Ok(ControlFlow::Continue((key, None)));
                    }
                    witness_suffix = true;
                    // On a rerun the authenticated journal base itself proves the empty cut.
                    let installation =
                        if (witness.tree.view.base_id, witness.tree.view.base_seq) == base {
                            None
                        } else {
                            Some(prove_recovered_suffix(
                                &shared,
                                &content,
                                witness,
                                runtime,
                                &sync_runtime,
                                workspace_bytes,
                                deadline,
                            )?)
                        };
                    return Ok(ControlFlow::Continue((key, installation)));
                }
                Ok::<_, WritableStartError>(ControlFlow::Break(witness))
            })();
            drop(content);
            match comparison {
                Ok(ControlFlow::Break(witness)) => {
                    let mut store = detach_finished(shared)?;
                    reason.set("obligations");
                    install_recovered_witness(
                        &inputs_for_registration,
                        &mut store,
                        witness,
                        None,
                        cut,
                        rng,
                        &reason,
                    )
                    .map_err(|error| report_failure(&store, error))?;
                    let _ = store.remove_upload_progress();
                    report(Outcome::Clean, &store, false, reason.get());
                    close()?;
                    if let Some(event) = event {
                        crate::observe::recover(event);
                    }
                    return Ok((store, true));
                }
                Ok(ControlFlow::Continue((returned_key, installation))) => {
                    spare = returned_key;
                    mediator = detach_finished(shared)?;
                    if let Some((witness, mut suffix)) = installation {
                        mediator.check_recovery_owner()?;
                        mediator.check_finish_obligations()?;
                        if granary_core::hash::GrainId::of(&mediator.snapshot().root)
                            != witness.selected
                        {
                            return Err(refused("WritableRecoveryRequired").into());
                        }
                        if cut.is_none() && (suffix.retires_registration() || selected_evidence) {
                            let handoff = if !foreign {
                                witness.tree.view.base_bytes.clone()
                            } else if let Some(published) = selected_handoff {
                                published
                            } else {
                                verify_legacy_selection(
                                    &mut mediator,
                                    transport,
                                    runtime,
                                    &keys,
                                    deadline,
                                )
                                .map_err(|error| proof_failure(&mediator, error))?
                            };
                            let request = mediator.prepare_registration(
                                &handoff,
                                vec![],
                                clock.as_ref(),
                                |doc, prefix| check_signatures(doc, prefix, &keys).is_ok(),
                            )?;
                            suffix.record_handoff(
                                crate::writable_store::sync_engine::generation(&request)?,
                                GrainId::of(&handoff),
                            )?;
                            inputs_for_registration.drive_register(&mut mediator, &request, rng)?;
                            if selected_evidence {
                                mediator.retire_proved_ordinary_recovery_evidence()?;
                            }
                        }
                        base = install_recovered_witness(
                            &inputs_for_registration,
                            &mut mediator,
                            witness,
                            Some(suffix),
                            cut,
                            rng,
                            &reason,
                        )
                        .map_err(|error| report_failure(&mediator, error))?;
                    }
                }
                Err(error) => {
                    let _ = shared.with(|store| {
                        report(
                            super::finish::error_outcome(&error),
                            store,
                            false,
                            reason.get(),
                        );
                        Ok(())
                    });
                    return Err(error);
                }
            }
        } else if needs_proof && proved_local.is_none() {
            return Err(proof_failure(
                &mediator,
                refused("WritableRecoveryRequired").into(),
            ));
        }
    }
    reason.set("publication");
    if needs_proof && !lane && landing.is_none() && !witness_suffix {
        check_selected_before_send(selected_published, proved_local, None)
            .map_err(|error| proof_failure(&mediator, error.into()))?;
    }
    let steps = (|| {
        for request in mediator
            .retained_requests()
            .into_iter()
            .filter(|r| r.operation() == granary_core::overlay_ownership::Operation::Register)
        {
            inputs_for_registration.drive_register(&mut mediator, &request, rng)?;
        }
        // Step 5: what is owed. A lane registers nothing before its own
        // landing's refresh; a journal replay left with nothing owed needs no
        // engine; any other re-registers the carrier's root, never below it.
        if !lane {
            let options = SyncOptions {
                workspace_bytes,
                ..SyncOptions::default()
            };
            // Both an unchanged cut and a verified undo can settle by Register alone.
            if let Some((head, cut)) = clean_head.as_ref().zip(cut) {
                mediator.check_finish_obligations()?;
                if mediator.snapshot().root != selected {
                    return Err(refused("WritableRecoveryRequired").into());
                }
                register_base(
                    &inputs_for_registration,
                    &mut mediator,
                    head,
                    Some(cut),
                    rng,
                )?;
                finish_base_equivalent(&inputs_for_registration, &mut mediator, rng, true)?;
                publication_proved.set(true);
                return Ok(None);
            }
            if may_publish
                && (base_equivalent || cut.is_some() && !witness_suffix)
                && mediator.snapshot().root == selected
                && mediator.check_finish_namespace().is_ok()
            {
                finish_base_equivalent(
                    &inputs_for_registration,
                    &mut mediator,
                    rng,
                    base_equivalent,
                )?;
                publication_proved.set(true);
                return Ok(None);
            }
            let clean =
                mediator.coalesce_state(&options, TokioSyncRuntime.now())? == CoalesceState::Clean;
            if clean || !may_publish {
                let proved = finish_clean(
                    &mut mediator,
                    remote.as_ref(),
                    runtime,
                    key,
                    clock.as_ref(),
                    random,
                    deadline,
                    &keys,
                    selection_transport.is_some(),
                    may_publish,
                    selected_published,
                    &reason,
                )?;
                publication_proved.set(proved);
                reason.set("obligations");
                mediator.check_finish_obligations()?;
                return Ok(None);
            }
            if mediator.snapshot().root.is_empty() {
                let view = mediator.mount_pin().ok_or_else(|| refused("SyncBase"))?;
                register_base(
                    &inputs_for_registration,
                    &mut mediator,
                    &view.base_bytes,
                    None,
                    rng,
                )?;
            } else {
                let installed = mediator.mount_pin().is_some_and(|view| {
                    selected_is_base_equivalent(&mediator, &view.base_bytes, &keys, false)
                });
                if witness_suffix || installed {
                    mediator.retire_finished_journal_prefixes()?;
                }
                let request = mediator.prepare_restated_registration(clock.as_ref(), &keys)?;
                inputs_for_registration.drive_register(&mut mediator, &request, rng)?;
            }
        }
        let view = mediator.mount_pin();
        #[cfg(test)]
        let view = (!super::finish::missing_pin_for_test())
            .then_some(view)
            .flatten();
        let base_bytes = view.ok_or_else(|| refused("SyncBase"))?.base_bytes.clone();
        #[cfg(test)]
        if let Some(delay) = hooks.before_engine_delay {
            crate::overlay_test_support::block_for_test(delay);
        }
        let engine_deadline = if let Some(budget) = send_budget {
            super::check_deadline(Some(deadline))?;
            TokioSyncRuntime
                .now()
                .checked_add(budget)
                .map_or(deadline, |extended| deadline.max(extended))
        } else {
            deadline
        };
        Ok::<_, WritableStartError>(Some((base, base_bytes, engine_deadline)))
    })();
    let (base, base_bytes, engine_deadline) = match steps {
        Ok(Some(engine)) => engine,
        Ok(None) => {
            if mediator.acknowledged_missing_commit.is_some() {
                mediator.check_finish_obligations()?;
                mediator.archive_acknowledged_missing_commit(None)?;
            }
            mediator.retire_finished_journal_prefixes()?;
            let _ = mediator.remove_upload_progress();
            report(Outcome::Clean, &mediator, false, reason.get());
            close()?;
            return Ok((mediator, publication_proved.get()));
        }
        Err(error) => {
            report(
                super::finish::error_outcome(&error),
                &mediator,
                false,
                reason.get(),
            );
            return Err(finish_step_error(error, refuse));
        }
    };
    // One mount-less engine. Only a mount start gets the publish budget.
    // An exact retry can receive its first checked refusal during finishing.
    // Permit repair only with selection proof available without a remote lookup.
    let reference_repair = repair_permitted.then_some(reference_repair);
    mediator.reference_repair = reference_repair.as_ref().is_some_and(|budget| {
        commits.iter().all(|commit| match commit {
            RecoveryCommit::Boundary { publication_id, .. } => budget.permits(*publication_id),
            RecoveryCommit::Landed { .. } => true,
        })
    });
    let reference_repair =
        reference_repair.map(|budget| (budget, mediator.prepare_upload_progress_removal()));
    let upload_progress = mediator.upload_progress_file();
    let shared = SharedWritableStore::new(mediator);
    let engine_remote = remote.clone();
    let content = crate::MountSyncContent::for_recovery(shared.clone(), engine_remote.clone());
    let sync_runtime = Arc::new(TokioSyncRuntime);
    reason.set("publication");
    let finish = async {
        let defaults = SyncOptions::default();
        let options = SyncOptions {
            workspace_bytes,
            deadline: Some(engine_deadline),
            resolution_bound: send_budget.unwrap_or(defaults.resolution_bound),
            ..defaults
        };
        let (engine, _) = SyncEngine::attach_with_runtime(
            shared.clone_arc(),
            engine_remote.clone(),
            Arc::new(content.clone()),
            clock.clone(),
            Arc::new(crate::InstantClock::default()),
            &mut Some(spare),
            keys,
            base_bytes.clone(),
            metrics.clone(),
            sync_runtime.clone(),
            None,
        )
        .await
        .map_err(|error| (error, true, false))?;
        if let Some(file) = upload_progress {
            engine.set_upload_progress(file);
        }
        if let Some((budget, remove)) = reference_repair {
            engine.set_reference_repair(budget, remove);
        }
        #[cfg(test)]
        if let Some(floor) = hooks.dispatch_floor {
            engine.set_start_dispatch_floor_for_test(floor);
        }
        let finish_with = finish_with(
            &engine,
            &shared,
            content,
            engine_remote,
            &sync_runtime,
            &volume,
            view_mode,
            clock.clone(),
            metrics,
            engine_deadline,
            options,
            send_budget.is_some(),
            random,
            landing,
            after_landing,
        );
        #[cfg(test)]
        FINISH_FUTURE_SIZES.with(|sizes| {
            let (bound, _, timeout, selected) = sizes.get();
            sizes.set((
                bound,
                std::mem::size_of_val(&finish_with),
                timeout,
                selected,
            ));
        });
        let finished = finish_with.await;
        let conflict = engine.has_commit_conflict();
        finished
            .map(|()| engine)
            .map_err(|error| (error, false, conflict))
    };
    #[cfg(test)]
    FINISH_FUTURE_SIZES.with(|sizes| {
        let (_, inner, timeout, selected) = sizes.get();
        sizes.set((std::mem::size_of_val(&finish), inner, timeout, selected));
    });
    // The start's runtime's own timer cuts the finish: its future borrows
    // the phase's state, so it is not spawned. It is boxed so the timer
    // carries a pointer, not the phase, and drops the phase inside the
    // runtime.
    let finish = Box::pin(finish);
    let bounded = async { tokio::time::timeout_at(engine_deadline, finish).await };
    #[cfg(test)]
    FINISH_FUTURE_SIZES.with(|sizes| {
        let (bound, inner, _, selected) = sizes.get();
        sizes.set((bound, inner, std::mem::size_of_val(&bounded), selected));
    });
    let finished = runtime
        .block_on(bounded)
        .map_err(|_| (crate::sync::refused("SyncDeadline"), false, false))
        .and_then(std::convert::identity);
    let finished = finished.and_then(|engine| {
        reason.set("obligations");
        shared
            .with(WritableStore::check_finish_obligations)
            .map(|()| engine)
            .map_err(|error| (error, false, false))
    });
    let mut conflict = false;
    let (outcome, result) = match finished {
        Ok(engine) => {
            let current = shared.with(|store| Ok(store.shutdown_base()));
            #[cfg(test)]
            let current = current.map(|current| {
                if super::finish::unchanged_base_for_test() {
                    Some(base)
                } else {
                    current
                }
            });
            match current {
                Ok(Some(now)) if now != base => (Outcome::Committed(now.1), Ok(engine)),
                _ => (
                    Outcome::Incomplete(Cause::Failed(FailureClass::Internal)),
                    Err(WritableStartError::Refused(
                        "WritableRecoveryRequired",
                        FailureClass::Internal,
                    )),
                ),
            }
        }
        Err((error, attaching, proved_conflict)) => {
            conflict = proved_conflict;
            let outcome = match &error {
                CoordinationError::Fenced { .. } | CoordinationError::CommitFenced { .. } => {
                    Outcome::Fenced
                }
                CoordinationError::Refused("SyncDeadline") => Outcome::Incomplete(Cause::Deadline),
                error => Outcome::Incomplete(Cause::Failed(crate::sync::failure_class(error))),
            };
            (outcome, Err(refuse(error, attaching)))
        }
    };
    #[cfg(test)]
    if super::finish::poison_before_report_for_test() {
        let shared = shared.clone_arc();
        let _ = std::thread::spawn(move || {
            let _store = shared.lock().unwrap();
            panic!("poison the finish reporter's mediator");
        })
        .join();
    }
    let reporting = shared.clone_arc();
    let store = reporting
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    report(outcome, &store, conflict, reason.get());
    drop(store);
    drop(reporting);
    let engine = result?;
    #[cfg(test)]
    super::finish::hold_for_test(&engine);
    close()?;
    drop(engine);
    let mut store = detach_finished(shared)?;
    if store.has_unanswered_selected_prefix() {
        store.retire_proved_ordinary_recovery_evidence()?;
    }
    store.retire_finished_journal_prefixes()?;
    // A suffix counts as published only when its ordinary landing installed
    // the exact root selected by the durable refresh.
    if witness_suffix {
        if !store.finish_publication_proved()? {
            return Err(refused("WritableRecoveryRequired").into());
        }
        publication_proved.set(true);
    }
    let _ = store.remove_upload_progress();
    Ok((store, publication_proved.get()))
}

// Recovery admits no more mutations between taking the source and installing
// it. Remote range reads run before the install acquisition.
fn prove_recovered_suffix<R, P>(
    shared: &SharedWritableStore<P>,
    content: &crate::MountSyncContent<R, P>,
    witness: crate::recovery::DirtyWitness,
    runtime: &tokio::runtime::Runtime,
    sync_runtime: &Arc<TokioSyncRuntime>,
    workspace: u64,
    deadline: tokio::time::Instant,
) -> Result<
    (
        crate::recovery::DirtyWitness,
        crate::overlay_store::RecoveredSuffix,
    ),
    WritableStartError,
>
where
    R: SyncRemote + 'static,
    P: OverlayIo + Send + Sync + 'static,
{
    #[expect(
        clippy::redundant_closure_for_method_calls,
        reason = "the method item fixes the overlay borrow's lifetime"
    )]
    let prefix = shared.overlay_transaction(|overlay| overlay.recovery_prefix())?;
    let (witness, suffix) = runtime
        .block_on(async {
            let content = content.with_deadline(sync_runtime.clone(), deadline);
            let proof_runtime = sync_runtime.clone();
            sync_runtime
                .blocking(move || {
                    let suffix = prefix.prove(
                        &witness,
                        &content,
                        |tree, id, offset, length| {
                            content.read_content_in(Some(&tree.view), id, offset, length)
                        },
                        workspace,
                        deadline,
                        proof_runtime.as_ref(),
                    )?;
                    Ok::<_, CoordinationError>((witness, suffix))
                })
                .await
        })
        .map_err(|_| refused("SyncMaterializationLost"))?
        .map_err(|error| match error {
            CoordinationError::Refused("SyncWorkspaceExhausted") => {
                crate::OverlayError::no_space().into()
            }
            error => error,
        })?;
    super::check_deadline(Some(deadline))?;
    Ok((witness, suffix))
}

/// Keeps the cut until the witness handoff is answered, then installs the new journal.
fn install_recovered_witness<R: WritableAuthority, P: OverlayIo, C: Clock>(
    inputs: &BaseRegistration<'_, R, C>,
    store: &mut WritableStore<P>,
    witness: crate::recovery::DirtyWitness,
    mut suffix: Option<crate::overlay_store::RecoveredSuffix>,
    cut: Option<VerifiedJournalPrefix>,
    rng: &mut impl Rng,
    reason: &std::cell::Cell<&'static str>,
) -> Result<(GrainId, u64), WritableStartError> {
    reason.set("obligations");
    store.check_recovery_owner()?;
    store.check_finish_obligations()?;
    let view = witness.tree.view.clone();
    let base = (view.base_id, view.base_seq);
    if let Some(prefix) = cut {
        reason.set("publication");
        let (generation, id) = handoff_recovered_witness(inputs, store, &view, prefix, rng)?;
        if let Some(suffix) = &mut suffix {
            suffix.record_handoff(generation, id)?;
        }
    }
    reason.set("obligations");
    if let Some(suffix) = suffix {
        let change = store
            .overlay_transaction(|overlay| overlay.replace_recovered_suffix(witness, suffix))
            .map_err(|error| match error {
                CoordinationError::Overlay(crate::OverlayError::Refused(
                    "WritableRecoveryRequired",
                )) => refused("WritableRecoveryRequired"),
                error => error,
            })?;
        store.replace_leases(&change.retired);
        store.bind_mount(view);
        return Ok(base);
    }
    if store.shutdown_base() == Some(base) && store.check_finish_namespace().is_ok() {
        store.normalize_finished(true)?;
    } else {
        if store.acknowledged_missing_commit.is_some() {
            crate::overlay_store::validate_tree_paths(&witness.tree.entries, |_, _| {})
                .map_err(CoordinationError::from)?;
            store.archive_acknowledged_missing_commit(None)?;
        }
        store.overlay_transaction(|overlay| overlay.replace_recovered(witness))?;
    }
    if cut.is_some() {
        reason.set("publication");
        register_base(inputs, store, &view.base_bytes, None, rng)?;
    }
    store.retire_finished_journal_prefixes()?;
    store.check_finish_obligations()?;
    Ok(base)
}

fn finish_leaked() -> WritableStartError {
    WritableStartError::Refused("WritableFinishLeaked", FailureClass::Internal)
}

fn finish_step_error(
    error: WritableStartError,
    refuse: fn(CoordinationError, bool) -> WritableStartError,
) -> WritableStartError {
    match error {
        WritableStartError::Coordination(CoordinationError::Refused("SyncDeadline")) => {
            refuse(crate::sync::refused("SyncDeadline"), false)
        }
        error => error,
    }
}

/// Detaches a finishing engine and clears its invocation-only attachment policy.
fn detach_finished<P: OverlayIo>(
    shared: SharedWritableStore<P>,
) -> Result<WritableStore<P>, WritableStartError> {
    let leaked = finish_leaked();
    let Some(mut store) = shared.into_inner() else {
        return Err(leaked);
    };
    if !store.detach_sync_engine() {
        return Err(leaked);
    }
    store.reference_repair = false;
    Ok(store)
}

/// Prove P before semantic normalization; recovery also owes this proof
/// after replay leaves an already canonical journal.
#[expect(
    clippy::too_many_arguments,
    reason = "the store, transport and runtime, signing and trust, clock and entropy, and the caller's bound and publication obligation"
)]
fn finish_clean<R, P, C>(
    store: &mut WritableStore<P>,
    remote: &R,
    runtime: &tokio::runtime::Runtime,
    key: &SigningKey,
    clock: &C,
    secure: &mut (impl SecureRandom + Send),
    deadline: tokio::time::Instant,
    keys: &TrustedKeys,
    settle_prepared: bool,
    may_publish: bool,
    selected_published: bool,
    reason: &std::cell::Cell<&'static str>,
) -> Result<bool, WritableStartError>
where
    R: WritableAuthority + SyncRemote + AuthorityTransport + Sync + 'static,
    P: OverlayIo + Send + Sync + 'static,
    C: Clock,
{
    reason.set("replay");
    let normalize = store.finish_normalization_required()?;
    if !normalize && !settle_prepared {
        return Ok(true);
    }
    reason.set(if may_publish {
        "namespace"
    } else {
        "publication"
    });
    store.check_finish_namespace()?;
    reason.set("publication");
    let mut published = selected_published || store.finish_publication_proved()?;
    if !published {
        if !may_publish {
            return Err(refused("WritableRecoveryRequired").into());
        }
        let scope = store.snapshot().scope.clone();
        let volume = store.snapshot().volume.clone();
        let writer = store.writer_uuid();
        let bytes = store.snapshot().root.clone();
        let record = store.publication_transaction(|j| j.load(&scope, &volume))?;
        // An owed live R is never replaced by classification of P.
        if let Some(blocked) = record.as_ref().and_then(publication_blocked_reason) {
            reason.set(blocked);
            return Err(refused("WritableRecoveryRequired").into());
        }
        #[cfg(test)]
        if FINISH_FUTURE_SIZES.with(|sizes| sizes.get().3 == 0) {
            let transport = crate::overlay_test_support::unreachable_store();
            let mut journal = crate::RecoveryJournal::new(store, &transport, keys);
            let mut delay = RuntimeSeams(&TokioSyncRuntime);
            let measured = selected_publication(
                crate::RecoveryParts {
                    transport: &transport,
                    journal: &mut journal,
                    publisher_keys: keys,
                    signer: key,
                    secure,
                    clock,
                    delay: &mut delay,
                },
                scope.clone(),
                volume.clone(),
                writer,
                bytes.clone(),
                deadline,
            );
            FINISH_FUTURE_SIZES.with(|sizes| {
                let (bound, inner, timeout, _) = sizes.get();
                sizes.set((bound, inner, timeout, std::mem::size_of_val(&measured)));
            });
        }
        let mut journal = crate::RecoveryJournal::new(store, remote, keys);
        let mut delay = RuntimeSeams(&TokioSyncRuntime);
        let selected = selected_publication(
            crate::RecoveryParts {
                transport: remote,
                journal: &mut journal,
                publisher_keys: keys,
                signer: key,
                secure,
                clock,
                delay: &mut delay,
            },
            scope,
            volume,
            writer,
            bytes,
            deadline,
        );
        published = match runtime.block_on(selected)? {
            crate::SelectedPublication::Subsumed { .. } => true,
            crate::SelectedPublication::Stale if settle_prepared => {
                return Err(refused("RecoveryStale").into());
            }
            crate::SelectedPublication::Driven(result)
                if matches!(result.outcome, PublicationOutcome::Landed(_)) =>
            {
                true
            }
            crate::SelectedPublication::Driven(result)
                if settle_prepared || result.lost_object.is_some() =>
            {
                return Err(result.unresolved_error().into());
            }
            crate::SelectedPublication::Stale | crate::SelectedPublication::Driven(_) => false,
        };
    }
    super::check_deadline(Some(deadline))?;
    reason.set("obligations");
    if published && store.has_unanswered_selected_prefix() {
        store.check_finish_obligations()?;
        store.retire_proved_ordinary_recovery_evidence()?;
    }
    if normalize {
        store.normalize_finished(published)?;
    } else if !published {
        return Err(refused("WritableRecoveryRequired").into());
    }
    Ok(published)
}

async fn selected_publication<T: AuthorityTransport, J: crate::PublicationJournal>(
    parts: crate::RecoveryParts<'_, T, J>,
    scope: granary_core::retained_submission::Scope,
    volume: root::VolumeName,
    writer: [u8; 16],
    bytes: Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<crate::SelectedPublication, CoordinationError> {
    tokio::time::timeout_at(
        deadline,
        crate::begin_selected_publication(parts, scope, volume, writer, bytes),
    )
    .await
    .map_err(|_| refused("SyncDeadline"))?
    .map_err(CoordinationError::Recovery)
}

/// The phase's mount-less engine.
type FinishEngine<P, R, C> =
    SyncEngine<P, R, crate::MountSyncContent<R, P>, C, crate::InstantClock>;

/// The finish under the phase's bound: bind the engine's hook over an
/// unattended gate, drive a retained lane to its end or finish its recorded
/// landing, then commit whatever is left once.
#[expect(
    clippy::too_many_arguments,
    reason = "the engine with its store, content, remote and runtime, the inputs and wall clock, metrics, the bound and entropy"
)]
async fn finish_with<R, P, C>(
    engine: &Arc<FinishEngine<P, R, C>>,
    shared: &SharedWritableStore<P>,
    content: crate::MountSyncContent<R, P>,
    remote: Arc<R>,
    sync_runtime: &Arc<TokioSyncRuntime>,
    volume: &granary_core::root::VolumeName,
    view_mode: crate::ViewMode,
    wall: Arc<C>,
    metrics: ClientMetrics,
    deadline: tokio::time::Instant,
    options: SyncOptions,
    start: bool,
    random: &mut (impl SecureRandom + Send),
    landing: Option<Vec<u8>>,
    after_landing: fn(),
) -> Result<(), CoordinationError>
where
    R: WritableAuthority + SyncRemote + AuthorityTransport + Sync + 'static,
    P: OverlayIo + Send + 'static,
    C: Clock + 'static,
{
    let secure: &mut (dyn SecureRandom + Send) = random;
    // The hook's observer is armed and never driven: no boundary runs
    // without an adapter.
    let observer = Arc::new(crate::sync::HeadObserver::new(
        remote,
        sync_runtime.clone(),
        volume.clone(),
        wall,
        view_mode,
        Some(metrics),
    ));
    super::ViewBinding::<R, P>::new(
        engine.clone(),
        content,
        sync_runtime.clone(),
        observer,
        None,
        None,
    )
    .bind_gate(
        Arc::new(super::sync::UnattendedGate::default()),
        granary_fuse::kernel_time,
        None,
    )?;
    engine.install_locally();
    // Step 6a: a retained lane driven under explicit recovery to its end. A
    // landing it recorded and never installed is finished, not submitted
    // again: the coordinator answers a complete record as landed.
    if let Some(landing) = landing {
        engine.finish_recovered_landing(landing, options).await?;
        after_landing();
    } else {
        let drive = if start {
            CommitDrive::Start(RecoveryIntent::ExplicitRecovery)
        } else {
            CommitDrive::Mount(RecoveryIntent::ExplicitRecovery)
        };
        engine.take_over(options, deadline, drive, secure).await?;
    }
    // Step 6b: one commit of whatever is left.
    let now = sync_runtime.now();
    if shared.with(|store| store.coalesce_state(&options, now))? != CoalesceState::Clean {
        let lane = engine.construct_commit(options, secure).await?;
        let drive = if start {
            CommitDrive::Start(RecoveryIntent::Continue)
        } else {
            CommitDrive::Direct(RecoveryIntent::Continue)
        };
        let result = Box::pin(engine.drive_commit_for(
            &lane,
            secure,
            &mut RuntimeSeams(sync_runtime.as_ref()),
            drive,
            options,
        ))
        .await?;
        if !matches!(result.outcome, PublicationOutcome::Landed(_)) {
            if let Some(error) = result.admission_error() {
                return Err(error);
            }
            shared.with(|store| store.sync_admission_open())?;
            return Err(crate::sync::refused("SyncCommitUnresolved"));
        }
    }
    Ok(())
}

/// Requires proof before sending over a selection whose Register is unresolved.
pub(super) fn check_selected_before_send(
    published_or_base: bool,
    local: Option<JournalPrefix>,
    boundary: Option<&[RecoveryCommit]>,
) -> Result<(), CoordinationError> {
    if published_or_base
        || local.is_some_and(|prefix| {
            boundary.is_none_or(|commits| {
                commits.iter().any(|commit| {
                    matches!(commit,
                    RecoveryCommit::Boundary {
                        through_seq, selection: crate::BoundarySelection::Tree, ..
                    } if *through_seq >= prefix.through_seq)
                })
            })
        })
    {
        return Ok(());
    }
    Err(refused("WritableRecoveryRequired"))
}

/// Replays on the calling thread. A failed local content proof may be replaced
/// by exact publication evidence before retrying repairs.
pub(crate) fn replay_boundary<T: AuthorityTransport + Sync, P: OverlayIo + Clone + Send + Sync>(
    store: &mut WritableStore<P>,
    header: granary_core::overlay_journal::JournalHeader,
    (view, entries): (
        Arc<crate::writable_store::ViewContext>,
        Vec<crate::OverlayEntry>,
    ),
    io: P,
    (remote, runtime, keys, deadline): (
        &T,
        &tokio::runtime::Runtime,
        &TrustedKeys,
        tokio::time::Instant,
    ),
    blocked: impl FnOnce(&'static str),
) -> Result<(), WritableStartError> {
    use crate::overlay_store::ReplaySelection;
    super::check_deadline(Some(deadline))?;
    let handoff = store.has_recovery_handoff_prefix(header.base_seq);
    if handoff {
        super::run_before(
            runtime,
            Some(deadline),
            crate::RecoveryJournal::new(store, remote, keys).verify_handoff_history(),
        )?
        .map_err(CoordinationError::Recovery)?;
    }
    let required = store.has_unanswered_selected_prefix() || handoff;
    let prefix = if required {
        match store.selected_journal_prefix() {
            Ok(prefix) => Some(prefix),
            Err(SelectedProofError::NoJournalPrefix | SelectedProofError::NoMatchingRequest)
                if selected_is_base_equivalent(store, &view.base_bytes, keys, false)
                    && let Some(prefix) = store.undo_journal_prefix() =>
            {
                Some(prefix)
            }
            Err(detail) => {
                let selected = store.snapshot().root.clone();
                if matches!(
                    detail,
                    SelectedProofError::NoJournalPrefix | SelectedProofError::NoMatchingRequest
                ) && store.landed_refresh_registered(&selected, false)?
                    && selected_is_published(store, remote, runtime, keys, deadline)?
                {
                    None
                } else {
                    blocked(detail.reason());
                    return Err(if detail == SelectedProofError::Damaged {
                        CoordinationError::Overlay(crate::OverlayError::SelectedProof(detail))
                    } else {
                        refused("WritableRecoveryRequired")
                    }
                    .into());
                }
            }
        }
    } else {
        None
    };
    let result = if let Some(prefix) = prefix {
        let selection = if handoff {
            ReplaySelection::Handoff
        } else {
            ReplaySelection::Local
        }(prefix);
        match store.open_recovery_overlay(
            header,
            Arc::clone(&view),
            entries.clone(),
            io.clone(),
            (deadline, Some(selection)),
        ) {
            Err(CoordinationError::Overlay(crate::OverlayError::SelectedProof(
                SelectedProofError::ContentMissing | SelectedProofError::ContentDamaged,
            ))) if selected_is_published(store, remote, runtime, keys, deadline)? => {
                super::run_before(
                    runtime,
                    Some(deadline),
                    crate::RecoveryJournal::new(store, remote, keys)
                        .repair_published_selection(&view),
                )?
                .map_err(CoordinationError::Recovery)?;
                super::check_deadline(Some(deadline))?;
                store.open_recovery_overlay(
                    header,
                    view,
                    entries,
                    io,
                    (deadline, Some(ReplaySelection::Published(prefix))),
                )
            }
            other => other,
        }
    } else {
        store.open_recovery_overlay(header, view, entries, io, (deadline, None))
    };
    match result {
        Err(CoordinationError::Overlay(crate::OverlayError::ReplayDeadline)) => {
            return Err(refused("SyncDeadline").into());
        }
        Err(CoordinationError::Overlay(crate::OverlayError::SelectedProof(detail))) => {
            blocked(detail.reason());
            return Err(if detail == SelectedProofError::Damaged {
                CoordinationError::Overlay(crate::OverlayError::SelectedProof(detail))
            } else {
                refused("WritableRecoveryRequired")
            }
            .into());
        }
        other => other?,
    }
    Ok(())
}

/// Checks whether the verified head chain contains the exact selected signed root.
pub(crate) fn selected_is_published<T: AuthorityTransport + Sync, P: OverlayIo + Send + Sync>(
    store: &mut WritableStore<P>,
    remote: &T,
    runtime: &tokio::runtime::Runtime,
    keys: &TrustedKeys,
    deadline: tokio::time::Instant,
) -> Result<bool, WritableStartError> {
    Ok(verify_selected_history(
        store,
        remote,
        runtime,
        keys,
        deadline,
        SelectionProof::Exact,
    )?
    .is_some_and(|result| matches!(result.relation, crate::HeadRelation::Subsumed { .. })))
}

/// Classifies signed history within the finish deadline, rejecting a broken chain.
fn verify_selected_history<T: AuthorityTransport + Sync, P: OverlayIo + Send + Sync>(
    store: &mut WritableStore<P>,
    remote: &T,
    runtime: &tokio::runtime::Runtime,
    keys: &TrustedKeys,
    deadline: tokio::time::Instant,
    proof: SelectionProof,
) -> Result<Option<crate::recovery::SelectedRelation>, WritableStartError> {
    let relation = super::run_before(
        runtime,
        Some(deadline),
        crate::RecoveryJournal::new(store, remote, keys).selected_relation(proof),
    )?;
    super::check_deadline(Some(deadline))?;
    match relation {
        Ok(result) if matches!(result.relation, crate::HeadRelation::Corrupt) => Err(
            CoordinationError::Recovery(crate::RecoveryError::RemoteIntegrity(
                "prepared root ancestry",
            ))
            .into(),
        ),
        Ok(result) => Ok(Some(result)),
        Err(crate::RecoveryError::Invalid(_)) => Ok(None),
        Err(error) => Err(CoordinationError::Recovery(error).into()),
    }
}

/// Inputs for registering a published base as this writer's selection.
struct BaseRegistration<'a, R, C> {
    remote: &'a R,
    runtime: &'a tokio::runtime::Runtime,
    keys: &'a TrustedKeys,
    key: &'a SigningKey,
    clock: &'a C,
    deadline: tokio::time::Instant,
}

impl<R: WritableAuthority, C: Clock> BaseRegistration<'_, R, C> {
    /// Drives one Register within this finish's deadline.
    fn drive_register<P: OverlayIo>(
        &self,
        store: &mut WritableStore<P>,
        request: &crate::writable_store::PendingIntent,
        rng: &mut impl Rng,
    ) -> Result<(), WritableStartError> {
        let scope = store.snapshot().scope.clone();
        drive(
            store,
            self.remote,
            self.runtime,
            &scope,
            request,
            self.keys,
            self.clock,
            rng,
            Some(self.deadline),
        )
    }
}

/// Records the witness as the cut's settlement before retiring the old marker.
fn handoff_recovered_witness<R: WritableAuthority, P: OverlayIo, C: Clock>(
    inputs: &BaseRegistration<'_, R, C>,
    store: &mut WritableStore<P>,
    view: &crate::writable_store::ViewContext,
    prefix: VerifiedJournalPrefix,
    rng: &mut impl Rng,
) -> Result<(u64, GrainId), WritableStartError> {
    let registered = register_base(inputs, store, &view.base_bytes, Some(prefix), rng)?;
    store.retire_proved_ordinary_recovery_evidence()?;
    Ok(registered)
}

/// Registers the base's tree at its next sequence and waits for the durable grant.
fn register_base<R: WritableAuthority, P: OverlayIo, C: Clock>(
    inputs: &BaseRegistration<'_, R, C>,
    store: &mut WritableStore<P>,
    base: &[u8],
    prefix: Option<VerifiedJournalPrefix>,
    rng: &mut impl Rng,
) -> Result<(u64, GrainId), WritableStartError> {
    let bytes = base_registration(base, store.writer_uuid(), inputs.key, inputs.clock)?;
    let request = if let Some(prefix) = prefix {
        store.prepare_registration_with_prefix(&bytes, prefix, inputs.clock, inputs.keys)?
    } else {
        store.prepare_registration(&bytes, vec![], inputs.clock, |doc, bytes| {
            check_signatures(doc, bytes, inputs.keys).is_ok()
        })?
    };
    inputs.drive_register(store, &request, rng)?;
    Ok((
        crate::writable_store::sync_engine::generation(&request)?,
        GrainId::of(&bytes),
    ))
}

/// Makes the selection match the journal's published base before normalizing.
fn finish_base_equivalent<R: WritableAuthority, P: OverlayIo, C: Clock>(
    inputs: &BaseRegistration<'_, R, C>,
    store: &mut WritableStore<P>,
    rng: &mut impl Rng,
    already_equivalent: bool,
) -> Result<(), WritableStartError> {
    store.check_finish_namespace()?;
    store.check_finish_obligations()?;
    let view = store.mount_pin().ok_or_else(|| refused("SyncBase"))?;
    if !already_equivalent {
        register_base(inputs, store, &view.base_bytes, None, rng)?;
    }
    store.clear_undo_journal_prefixes()?;
    if store.finish_normalization_required()? {
        store.normalize_finished(true)?;
    }
    store.retire_proved_ordinary_recovery_evidence()?;
    Ok(())
}

/// Loads the exact published selection for a journal without a saved cut.
fn verify_legacy_selection<T: AuthorityTransport + Sync, P: OverlayIo + Send + Sync>(
    store: &mut WritableStore<P>,
    transport: &T,
    runtime: &tokio::runtime::Runtime,
    keys: &TrustedKeys,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, WritableStartError> {
    let selected = &store.snapshot().root;
    let seq = root::decode_root(selected)
        .map_err(|_| refused("WritableRecoveryRequired"))?
        .seq;
    let id = GrainId::of(selected);
    let volume = store.snapshot().volume.clone();
    let journal = crate::RecoveryJournal::new(store, transport, keys);
    super::run_before(
        runtime,
        Some(deadline),
        journal.load_verified_root_state(&volume, seq, id),
    )?
    .map(|(published, _)| published)
    .map_err(|error| match error {
        crate::RecoveryError::RemoteIntegrity(
            "recovery root missing" | "recovery root mismatch",
        ) => refused("WritableRecoveryRequired").into(),
        error => CoordinationError::Recovery(error).into(),
    })
}

/// Verifies the selection is a signed child of the supplied published parent with the same tree.
/// A clean journal needs only manifest equality: a new sheaf or bin map carries no file changes.
fn selected_is_base_equivalent<P: OverlayIo>(
    mediator: &WritableStore<P>,
    base: &[u8],
    keys: &TrustedKeys,
    clean: bool,
) -> bool {
    let bytes = &mediator.snapshot().root;
    let Ok(selected) = root::decode_root(bytes) else {
        return false;
    };
    let Ok(published_base) = root::decode_root(base) else {
        return false;
    };
    published_base
        .seq
        .checked_add(1)
        .is_some_and(|next| next < u64::MAX && selected.seq == next)
        && selected.parent == Some(GrainId::of(base))
        && selected.volume == published_base.volume
        && selected.writer_uuid == mediator.writer_uuid()
        && check_signatures(&selected, bytes, keys).is_ok()
        && if clean {
            selected.manifest_root == published_base.manifest_root
                && check_signatures(&published_base, base, keys).is_ok()
        } else {
            super::same_tree(&selected, &published_base)
        }
}

/// The base's tree re-signed at the base's next seq, as the start registers
/// the head's: the registration a store with no registered root sends.
fn base_registration(
    base: &[u8],
    writer: [u8; 16],
    key: &SigningKey,
    clock: &impl Clock,
) -> Result<Vec<u8>, WritableStartError> {
    let mut prepared = root::decode_root(base).map_err(|_| refused("SyncBase"))?;
    prepared.seq = prepared
        .seq
        .checked_add(1)
        .filter(|seq| *seq < u64::MAX)
        .ok_or_else(|| refusal("WritableRecoveryRequired"))?;
    prepared.parent = Some(GrainId::of(base));
    prepared.writer_uuid = writer;
    prepared.timestamp = clock.now();
    prepared.sigs.clear();
    let prefix = root::signing_prefix_of(&prepared).map_err(|_| invalid("IntentPreparedRoot"))?;
    prepared.sigs.push(RootSig {
        key_id: key.key_id(),
        sig: key.sign(&prefix),
    });
    root::encode_root(&prepared).map_err(|_| invalid("IntentPreparedRoot"))
}

/// Maps a finish error to its writable-start diagnostic.
/// Fences and an unresolved commit found during attachment keep their
/// names. Other errors classed as unavailable by the engine surface as
/// `WritableAuthorityUnavailable`.
pub(super) fn finish_refusal(error: CoordinationError, attaching: bool) -> WritableStartError {
    match error {
        CoordinationError::Fenced { .. } | CoordinationError::CommitFenced { .. } => {
            WritableStartError::Coordination(error)
        }
        CoordinationError::Refused("SyncCommitUnresolved") if attaching => {
            WritableStartError::Coordination(error)
        }
        error if crate::sync::failure_class(&error) == FailureClass::Unavailable => {
            unavailable("WritableAuthorityUnavailable")
        }
        error => WritableStartError::Coordination(error),
    }
}

/// Maps an engine error as a writable start's finish does.
#[cfg(test)]
pub(crate) fn finish_refusal_for_test(
    error: CoordinationError,
    attaching: bool,
) -> WritableStartError {
    finish_refusal(error, attaching)
}

#[cfg(test)]
mod tests;
