// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::{OwnedCandidate, PublishRequest, validate_publish_answer};
use granary_core::authority_answer::{self, Head, Receipt};
use granary_core::retained_submission::{self, MAX_CANDIDATES, Probe, ProbeReason};

fn request_for(r: &Submission, number: u64) -> PublishRequest {
    let c = r.candidates.iter().find(|c| c.number == number).unwrap();
    let owned = OwnedCandidate::new(r.volume.as_str(), c.root.clone().into()).unwrap();
    let mut history = Vec::new();
    for entry in r
        .candidates
        .iter()
        .filter(|entry| entry.request == c.request)
    {
        let candidate = OwnedCandidate::new(r.volume.as_str(), entry.root.clone().into()).unwrap();
        if !history
            .iter()
            .any(|c: &OwnedCandidate| c.id() == candidate.id())
        {
            history.push(candidate);
        }
    }
    PublishRequest::new(
        r.volume.as_str(),
        Epoch::from_bytes(c.request.epoch),
        &c.request.operation,
        owned,
        history,
    )
    .unwrap()
}

fn lost_answer(r: &Submission, number: u64, occupant: GrainId) -> PublishResponse {
    let req = request_for(r, number);
    validate_publish_answer(
        &req,
        200,
        None,
        &authority_answer::encode(PublishAnswer::Lost {
            position: Position {
                epoch: req.epoch(),
                entry_seq: 91,
            },
            candidate_id: req.candidate().id(),
            occupant,
            head: None,
        })
        .unwrap(),
    )
    .unwrap()
}

/// A resend must reject loss or stale-base evidence that rewrites a checked slot.
#[tokio::test]
async fn resend_rejects_loss_and_stale_base_against_verified_occupancy() {
    let mut outcomes = Vec::new();
    for lost in [true, false] {
        let (transport, mut journal, _, keys, _, _) = setup();
        let mut record = record();
        let active = record.candidates[0].clone();
        let mut history = candidate(2, 1, root_bytes(2));
        history.role = Role::History;
        record.candidates.push(history.clone());
        let occupant = foreign(&transport, &record);
        let ProbeOutcome::NeverLanded(proof) = probe_submission(&transport, &record, 8, &keys)
            .await
            .unwrap()
        else {
            panic!("foreign occupant must rule out both retained candidates");
        };
        assert_eq!(proof.occupants.get(&active.seq), Some(&occupant));
        *transport.durable.lock().unwrap() = Some(record.clone());
        {
            let mut remote = transport.remote.lock().unwrap();
            remote
                .roots_on_send
                .push((history.seq, history.root.clone()));
            let plan = if lost {
                Plan::Reply(lost_answer(&record, active.number, history.id))
            } else {
                Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
                    history.seq,
                    history.id,
                )))))
            };
            remote.plans.push_back(plan);
        }
        let result = coordinator::send_once(
            &transport,
            &mut journal,
            &mut record,
            &active,
            None,
            Some(&proof.occupants),
            &keys,
            |_| {},
            || {},
        )
        .await
        .unwrap();
        let durable = transport.durable.lock().unwrap();
        let saved = durable.as_ref().unwrap();
        outcomes.push((
            matches!(result, Err(coordinator::SendFailure::Invalid(_))),
            saved.is_complete(),
            saved
                .candidates
                .iter()
                .map(|c| (c.id, c.role))
                .collect::<Vec<_>>(),
            saved.candidates[0].evidence.proved_no_write,
            transport.remote.lock().unwrap().sends.len(),
        ));
    }
    let active = GrainId::of(&root_bytes(1));
    let history = GrainId::of(&root_bytes(2));
    let refused = (
        true,
        false,
        vec![(active, Role::Active), (history, Role::History)],
        0,
        1,
    );
    assert_eq!(outcomes, [refused.clone(), refused]);
}

/// A stale-base reply cannot replace a previously checked slot or erase the head.
#[tokio::test]
async fn rebased_send_rejects_stale_base_before_reading_the_store() {
    let mut outcomes = Vec::new();
    for case in ["conflict", "empty"] {
        let (transport, mut journal, key, keys, _, _) = setup();
        let mut record = second_root_record();
        let occupied = linked_root(1, None, 5);
        let occupant = GrainId::of(&occupied);
        reparent_candidate(&mut record.candidates[0], occupant, &key);
        freeze_first_candidate(&mut record);
        let active = record.candidates[0].clone();
        *transport.durable.lock().unwrap() = Some(record.clone());
        {
            let mut remote = transport.remote.lock().unwrap();
            remote.roots.insert(1, occupied);
            remote.fail_probe = true;
            let claimed = match case {
                "conflict" => Some((1, GrainId::of(b"other occupant"))),
                _ => None,
            };
            remote
                .plans
                .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(claimed))));
        }
        let result = coordinator::send_once(
            &transport,
            &mut journal,
            &mut record,
            &active,
            None,
            Some(&BTreeMap::from([
                (1, occupant),
                (2, GrainId::of(b"verified successor")),
            ])),
            &keys,
            |_| {},
            || {},
        )
        .await
        .unwrap();
        let saved = transport.durable.lock().unwrap().clone().unwrap();
        let remote = transport.remote.lock().unwrap();
        outcomes.push((
            matches!(result, Err(coordinator::SendFailure::Invalid(_))),
            remote.probes,
            remote.max_seq_calls,
            saved.last_response.is_none(),
            saved.phase,
        ));
    }
    assert_eq!(
        outcomes,
        [
            (true, 0, 0, true, Phase::Ready),
            (true, 0, 0, true, Phase::Ready)
        ]
    );
}

/// A reply's chain walk can reveal that the store changed an authenticated slot.
#[tokio::test]
async fn changed_verified_slot_is_reported_as_store_integrity() {
    let (transport, mut journal, _, keys, _, _) = setup();
    let mut saved = record();
    let active = saved.candidates[0].clone();
    let old = foreign(&transport, &saved);
    let changed = linked_root(1, None, 11);
    let head = linked_root(2, Some(GrainId::of(&changed)), 12);
    *transport.durable.lock().unwrap() = Some(saved.clone());
    {
        let mut remote = transport.remote.lock().unwrap();
        remote
            .plans
            .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
                2,
                GrainId::of(&head),
            ))))));
        remote.roots_on_send = vec![(1, changed), (2, head)];
    }
    let answer = coordinator::send_once(
        &transport,
        &mut journal,
        &mut saved,
        &active,
        None,
        Some(&BTreeMap::from([(1, old)])),
        &keys,
        |_| {},
        || {},
    )
    .await
    .unwrap();
    assert!(
        matches!(answer, Err(coordinator::SendFailure::Invalid(message))
        if message == "the store changed a verified version")
    );
    assert!(!saved.is_complete());
    assert_eq!(transport.remote.lock().unwrap().sends.len(), 1);
}

/// Retained history rules out a stale-base claim before reading the claimed slot.
#[tokio::test]
async fn retained_history_rejects_stale_base_on_dispatch() {
    for (keep_history, diagnostic) in [
        (true, "answer contradicts verified occupancy"),
        (false, "stored landing mismatch"),
    ] {
        let (transport, mut journal, key, _, _, mut delay) = setup();
        let mut record = second_root_record();
        let occupied = linked_root(1, None, 5);
        let occupant = GrainId::of(&occupied);
        reparent_candidate(&mut record.candidates[0], occupant, &key);
        freeze_first_candidate(&mut record);
        if keep_history {
            let mut history = candidate(2, 1, root_bytes(2));
            history.role = Role::History;
            record.candidates.push(history);
        }
        *transport.durable.lock().unwrap() = Some(record.clone());
        {
            let mut remote = transport.remote.lock().unwrap();
            remote.roots.insert(1, occupied);
            remote
                .plans
                .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
                    1,
                    GrainId::of(b"other occupant"),
                ))))));
        }
        let result = resume(
            &transport,
            &mut journal,
            &record,
            RecoveryIntent::Continue,
            &mut delay,
        )
        .await
        .unwrap();
        assert_eq!(
            result.diagnostic.as_deref(),
            Some(diagnostic),
            "history={keep_history}"
        );
        let saved = transport.durable.lock().unwrap().clone().unwrap();
        assert!(saved.last_response.is_none());
        let remote = transport.remote.lock().unwrap();
        assert_eq!(
            (remote.sends.len(), remote.probes, remote.max_seq_calls),
            (1, 2, 1)
        );
        let after_dispatch = &remote.probed_slots[remote.probes_at_send[0]..];
        if keep_history {
            assert!(after_dispatch.is_empty());
        } else {
            assert_eq!(after_dispatch, [1]);
        }
    }
}

/// A first-winner ID that belongs to another envelope is kept without resending.
#[tokio::test]
async fn first_winner_reply_stops_resends_without_settling_the_candidate() {
    let (transport, mut journal, _, _, _, mut delay) = setup();
    let record = record();
    let occupant = foreign(&transport, &record);
    let reply = PublishAnswer::Lost {
        position: Position {
            epoch: Epoch::from_bytes([1; 16]),
            entry_seq: 91,
        },
        candidate_id: GrainId::of(b"first candidate"),
        occupant,
        head: None,
    };
    *transport.durable.lock().unwrap() = Some(record.clone());
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::Wire(reply));
    for intent in [RecoveryIntent::Continue, RecoveryIntent::ExplicitRecovery] {
        let result = resume(&transport, &mut journal, &record, intent, &mut delay)
            .await
            .unwrap();
        assert_eq!(result.outcome, PublicationOutcome::Unresolved);
        assert!(!result.uncertain);
        let durable = transport.durable.lock().unwrap().clone().unwrap();
        assert_eq!(durable.candidates[0].root, record.candidates[0].root);
        assert!(!durable.is_complete());
        assert_eq!(
            durable.last_response.unwrap().answer,
            authority_answer::encode(reply).unwrap()
        );
        assert_eq!(transport.remote.lock().unwrap().sends.len(), 1);
    }
}

/// The store can prove an owned landing after an alternate reply was saved.
#[tokio::test]
async fn alternate_publication_reply_yields_to_a_proven_landing() {
    for (lands_on_send, crash, variant, intent) in [
        (true, false, "exact", RecoveryIntent::Continue),
        (false, false, "exact", RecoveryIntent::Continue),
        (false, true, "resigned", RecoveryIntent::ExplicitRecovery),
        (false, false, "cosigned", RecoveryIntent::Continue),
    ] {
        let (transport, mut journal, _, _, _, mut delay) = setup();
        let mut saved = record();
        let stored = match variant {
            "resigned" => {
                let (retained, stored) = cosigned_envelopes(&saved.candidates[0].root, &cosigner());
                saved.candidates[0] = candidate(1, 1, retained);
                freeze_first_candidate(&mut saved);
                stored
            }
            "cosigned" => {
                granary_store::testkit::cosign_root(&saved.candidates[0].root, &cosigner())
            }
            _ => saved.candidates[0].root.clone(),
        };
        let position = Position {
            epoch: Epoch::from_bytes(saved.candidates[0].request.epoch),
            entry_seq: 91,
        };
        let reply = if lands_on_send {
            PublishAnswer::Accepted {
                position,
                candidate_id: GrainId::of(b"alternate envelope"),
            }
        } else {
            PublishAnswer::Landed {
                receipt: Receipt {
                    position,
                    root_seq: 1,
                    stored_id: if variant == "exact" {
                        GrainId::of(b"alternate envelope")
                    } else {
                        GrainId::of(&stored)
                    },
                },
                head: None,
            }
        };
        if crash {
            journal.fail_at = Some(6); // The saved reply survives the first probe reservation.
        }
        *transport.durable.lock().unwrap() = Some(saved.clone());
        {
            let mut remote = transport.remote.lock().unwrap();
            remote.plans.push_back(Plan::Wire(reply));
            if lands_on_send {
                remote.roots_on_send.push((1, stored.clone()));
            }
        }
        let first = resume(&transport, &mut journal, &saved, intent, &mut delay).await;
        let landed = if lands_on_send {
            first
        } else {
            if crash {
                assert!(matches!(first, Err(RecoveryError::Journal(_))), "{first:?}");
            } else {
                assert!(
                    matches!(first, Err(RecoveryError::Authority(crate::AuthorityError::AlternateCandidate(answer))) if *answer == reply)
                );
                assert_eq!(transport.remote.lock().unwrap().probes, 2);
            }
            let durable = transport.durable.lock().unwrap().clone().unwrap();
            assert_eq!(
                durable.last_response.unwrap().answer,
                authority_answer::encode(reply).unwrap()
            );
            transport
                .remote
                .lock()
                .unwrap()
                .roots
                .insert(1, stored.clone());
            let mut reopened = Journal::new(transport.durable.clone());
            resume(&transport, &mut reopened, &saved, intent, &mut delay).await
        };
        let landed = landed.unwrap();
        assert!(matches!(landed.outcome, PublicationOutcome::Landed(done)
            if done.root == stored && done.id == GrainId::of(&stored) && done.receipt.is_none()));
        assert_eq!(landed.stored_root, Some(stored));
        assert_eq!(transport.remote.lock().unwrap().sends.len(), 1);
    }
}

/// Ordinary continuation checks an interrupted alternate-reply probe without another send.
#[tokio::test]
async fn interrupted_alternate_reply_probe_is_checked_without_dispatch() {
    let (transport, mut journal, _, _, _, mut delay) = setup();
    let saved = record();
    let reply = PublishAnswer::Accepted {
        position: Position {
            epoch: Epoch::from_bytes(saved.candidates[0].request.epoch),
            entry_seq: 91,
        },
        candidate_id: GrainId::of(b"alternate envelope"),
    };
    *transport.durable.lock().unwrap() = Some(saved.clone());
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::Wire(reply));
    journal.fail_at = Some(7); // Cut the result save after the post-reply probe starts.
    let first = resume(
        &transport,
        &mut journal,
        &saved,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await;
    assert!(matches!(first, Err(RecoveryError::Journal(_))), "{first:?}");
    let interrupted = transport.durable.lock().unwrap().clone().unwrap();
    assert!(matches!(interrupted.phase, Phase::ProbeStarted(_)));
    assert_eq!(
        interrupted.last_response.unwrap().answer,
        authority_answer::encode(reply).unwrap()
    );
    let before = {
        let remote = transport.remote.lock().unwrap();
        assert_eq!(remote.sends.len(), 1);
        remote.probes
    };

    let mut reopened = Journal::new(transport.durable.clone());
    let continued = resume(
        &transport,
        &mut reopened,
        &saved,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await;
    let remote = transport.remote.lock().unwrap();
    assert_eq!(remote.sends.len(), 1);
    assert!(
        remote.probes > before,
        "ordinary continuation skipped the numbered probe: {continued:?}"
    );
    assert!(
        matches!(continued, Err(RecoveryError::Authority(crate::AuthorityError::AlternateCandidate(answer))) if *answer == reply)
    );
}

/// Losing the alternate-answer save permits only a resend of the retained request.
#[tokio::test]
async fn alternate_answer_save_failure_retries_the_retained_request() {
    let (transport, mut journal, _, _, _, mut delay) = setup();
    let record = record();
    let occupant = foreign(&transport, &record);
    let reply = PublishAnswer::Lost {
        position: Position {
            epoch: Epoch::from_bytes(record.candidates[0].request.epoch),
            entry_seq: 91,
        },
        candidate_id: GrainId::of(b"first candidate"),
        occupant,
        head: None,
    };
    *transport.durable.lock().unwrap() = Some(record.clone());
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .extend([Plan::Wire(reply), Plan::Wire(reply)]);
    journal.fail_at = Some(5); // load, probe start, probe end, dispatch, answer
    let cut = resume(
        &transport,
        &mut journal,
        &record,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await;
    assert!(matches!(cut, Err(RecoveryError::Journal(_))));
    let saved = transport.durable.lock().unwrap().clone().unwrap();
    assert!(matches!(
        saved.phase,
        Phase::AwaitingAnswer { attempt: 2, .. }
    ));
    assert!(saved.last_response.is_none());

    let mut reopened = Journal::new(transport.durable.clone());
    let resumed = resume(
        &transport,
        &mut reopened,
        &record,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await;
    let resumed = resumed.unwrap();
    assert_eq!(resumed.outcome, PublicationOutcome::Unresolved);
    assert!(!resumed.uncertain);
    let kept = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        kept.last_response.unwrap().answer,
        authority_answer::encode(reply).unwrap()
    );
    let remote = transport.remote.lock().unwrap();
    assert!(
        matches!(remote.sends.as_slice(), [first, second] if first == second && second.3 == saved.candidates[0].root)
    );
}

#[test]
fn lost_releases_every_matching_current_entry_with_unanswered_attempts() {
    let mut r = record();
    r.candidates.first_mut().unwrap().evidence.started = 3;
    let mut twin = r.candidates.first().unwrap().clone();
    twin.number = 2;
    twin.role = Role::History;
    r.candidates.push(twin);
    let mut other = candidate(3, 1, root_bytes(3));
    other.role = Role::History;
    r.candidates.push(other.clone());
    retained_submission::validate(&r).unwrap();
    let current = r.current;
    let answer = lost_answer(&r, 1, GrainId::of(b"foreign occupant"));
    coordinator::apply_answer(&mut r, 1, 3, answer).unwrap();
    assert_eq!(r.candidates, vec![other]);
    assert_eq!(r.current, current);
    assert_eq!(r.phase, Phase::Rebase);
    assert!(r.last_response.is_none());
    retained_submission::validate(&r).unwrap();
}

#[test]
fn lost_release_requires_the_current_request_identity() {
    for current in [
        Some(RequestIdentity {
            epoch: [2; 16],
            operation: [2; 16],
        }),
        Some(RequestIdentity {
            epoch: [1; 16],
            operation: [2; 16],
        }),
        None,
    ] {
        let mut r = record();
        let answer = lost_answer(&r, 1, GrainId::of(b"foreign occupant"));
        let c = r.candidates.first_mut().unwrap();
        c.role = Role::History;
        let id = c.id;
        // Exercise the private transition's identity guard independently of the
        // codec, which refuses non-retired entries under a different current identity.
        r.current = current;
        coordinator::apply_answer(&mut r, 1, 1, answer).unwrap();
        assert!(
            r.candidates.iter().any(|c| c.id == id),
            "current={current:?}"
        );
        assert!(r.last_response.is_some());
    }
}

#[test]
fn lost_release_excludes_retired_entries_independently_of_identity() {
    let mut r = record();
    let answer = lost_answer(&r, 1, GrainId::of(b"foreign occupant"));
    let mut twin = r.candidates.first().unwrap().clone();
    twin.number = 2;
    twin.role = Role::Retired;
    // Isolate the role guard from compare's slot retirement and the codec's
    // retired-epoch rule. This synthetic value is never persisted.
    twin.seq = 2;
    r.candidates.push(twin.clone());
    coordinator::apply_answer(&mut r, 1, 1, answer).unwrap();
    assert_eq!(r.candidates, vec![twin]);
    assert!(r.last_response.is_none());
}

#[test]
fn lost_compares_owned_occupants_before_release_and_keeps_retired_twins() {
    let mut r = record();
    let lost = r.candidates.first().unwrap().clone();
    let mut retired = lost.clone();
    retired.number = 2;
    retired.role = Role::Retired;
    retired.request = RequestIdentity {
        epoch: [2; 16],
        operation: [2; 16],
    };
    r.candidates.push(retired.clone());
    let mut winner = candidate(3, 1, root_bytes(3));
    winner.role = Role::History;
    r.candidates.push(winner.clone());
    retained_submission::validate(&r).unwrap();
    let answer = lost_answer(&r, 1, winner.id);
    coordinator::apply_answer(&mut r, 1, 1, answer).unwrap();
    assert!(matches!(&r.phase, Phase::Complete(done)
        if done.id == winner.id && done.root == winner.root && done.receipt.is_none()));
    assert!(r.candidates.iter().any(|c| c.number == lost.number));
    assert!(r.candidates.contains(&retired));
    assert!(r.last_response.is_some());
    assert_eq!(r.current, None);
    retained_submission::validate(&r).unwrap();
}

#[test]
fn accepted_and_open_history_survives_foreign_occupancy() {
    for open in [false, true] {
        let mut r = record();
        let req = request_for(&r, 1);
        let position = Position {
            epoch: req.epoch(),
            entry_seq: 91,
        };
        let candidate_id = req.candidate().id();
        let wire = if open {
            PublishAnswer::Open {
                position,
                candidate_id,
            }
        } else {
            PublishAnswer::Accepted {
                position,
                candidate_id,
            }
        };
        let answer =
            validate_publish_answer(&req, 202, None, &authority_answer::encode(wire).unwrap())
                .unwrap();
        coordinator::apply_answer(&mut r, 1, 1, answer).unwrap();
        let c = r.candidates.first_mut().unwrap();
        c.role = Role::History;
        let history = c.clone();
        r.candidates.push(candidate(2, 1, root_bytes(2)));
        compare(&mut r, None, [(1, GrainId::of(b"foreign wedge"))]);
        assert!(r.candidates.contains(&history), "open={open}");
        retained_submission::validate(&r).unwrap();
    }
}

#[test]
fn never_decided_history_releases_at_a_different_slot() {
    let mut r = record();
    let mut doc = root::decode_root(&root_bytes(2)).unwrap();
    doc.seq = 2;
    doc.parent = Some(GrainId::of(b"parent"));
    let mut history = candidate(
        2,
        1,
        sign_doc(doc, &SigningKey::from_seed(&[9; 32]).unwrap()),
    );
    history.seq = 2;
    history.role = Role::History;
    history.evidence.answer(1, true, false).unwrap();
    r.candidates.push(history);
    retained_submission::validate(&r).unwrap();
    compare(&mut r, None, [(1, GrainId::of(b"foreign occupant"))]);
    assert_eq!(r.candidates.len(), 1);
    assert_eq!(r.candidates.first().unwrap().number, 1);
    retained_submission::validate(&r).unwrap();
}

#[test]
fn bound_open_and_landed_activate_retained_history_after_a_lost_release() {
    for landed in [false, true] {
        let mut r = record();
        let history = r.candidates.first_mut().unwrap();
        history.role = Role::History;
        history.evidence.answer(1, false, true).unwrap();
        let history = history.clone();
        r.candidates.push(candidate(2, 1, root_bytes(2)));
        let answer = lost_answer(&r, 2, GrainId::of(b"foreign occupant"));
        coordinator::apply_answer(&mut r, 2, 1, answer).unwrap();
        assert_eq!(r.candidates, vec![history.clone()]);
        assert!(r.last_response.is_none());
        retained_submission::validate(&r).unwrap();
        r.candidates.push(candidate(3, 1, root_bytes(3)));
        r.phase = Phase::Ready;
        let req = request_for(&r, 3);
        let position = Position {
            epoch: req.epoch(),
            entry_seq: 91,
        };
        let bound = if landed {
            Bound::Landed(Receipt {
                position,
                root_seq: history.seq,
                stored_id: history.id,
            })
        } else {
            Bound::Open {
                position,
                candidate_id: history.id,
            }
        };
        let answer = validate_publish_answer(
            &req,
            409,
            Some("operation-bound"),
            &authority_answer::encode(PublishAnswer::OperationBound(bound)).unwrap(),
        )
        .unwrap();
        coordinator::apply_answer(&mut r, 3, 1, answer).unwrap();
        assert!(
            r.candidates
                .iter()
                .any(|c| c.id == history.id && c.role == Role::Active)
        );
        if landed {
            assert!(
                matches!(&r.phase, Phase::Complete(done) if done.id == history.id && done.receipt.is_some())
            );
        } else {
            assert_eq!(r.phase, Phase::Ready);
        }
        retained_submission::validate(&r).unwrap();
    }
}

#[tokio::test]
async fn lost_contention_stays_below_capacity() {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let tree = journal.tree();
    let rounds = MAX_CANDIDATES / 8 + 1;
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .extend((0..=rounds * 8).map(|_| Plan::LostContest));
    let mut out = begin_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(1),
            &mut delay,
        ),
        record().scope,
        record().volume,
        tree,
        Policy::default(),
    )
    .await
    .unwrap();
    let current = transport.durable.lock().unwrap().as_ref().unwrap().current;
    for round in 0..=rounds {
        if round != 0 {
            out = resume_as_commit(
                parts(
                    &transport,
                    &mut journal,
                    &key,
                    &keys,
                    &mut entropy,
                    &FixedClock(i64::try_from(round + 1).unwrap()),
                    &mut delay,
                ),
                &out.handle,
                RecoveryIntent::ExplicitRecovery,
            )
            .await;
        }
        assert_eq!(
            out.outcome,
            if round == 0 {
                PublicationOutcome::Refused
            } else {
                PublicationOutcome::Pending
            },
            "round {round}: {out:?}"
        );
        assert!(matches!(out.response, Some(PublishResponse::Lost(_))));
        let durable = transport.durable.lock().unwrap().clone().unwrap();
        assert!(
            durable.candidates.len() < MAX_CANDIDATES,
            "round {round}: catalogue reached capacity"
        );
        assert_eq!(durable.current, current);
        assert_eq!(durable.phase, Phase::Rebase);
        // The unchanged persistent codec accepts Rebase without an active entry.
        let encoded = retained_submission::encode(&durable).unwrap();
        assert_eq!(retained_submission::decode(&encoded).unwrap(), durable);
    }
    let remote = transport.remote.lock().unwrap();
    assert_eq!(remote.sends.len(), rounds * 8 + 1);
    assert!(remote.sends.iter().all(|send| Some(RequestIdentity {
        epoch: send.1,
        operation: send.2.as_slice().try_into().unwrap(),
    }) == current));
    assert!(
        transport
            .durable
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .candidates
            .is_empty()
    );
}

#[tokio::test]
async fn lost_release_clears_uncertainty_and_the_pruned_response() {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let tree = journal.tree();
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::LostContest);
    let out = begin_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(1),
            &mut delay,
        ),
        record().scope,
        record().volume,
        tree,
        Policy::default(),
    )
    .await
    .unwrap();
    assert_eq!(out.outcome, PublicationOutcome::Refused);
    assert!(!out.uncertain);
    assert!(matches!(out.response, Some(PublishResponse::Lost(_))));
    let durable = transport.durable.lock().unwrap().clone().unwrap();
    assert!(durable.candidates.is_empty());
    assert_eq!(durable.phase, Phase::Rebase);
    assert!(durable.last_response.is_none());
    retained_submission::validate(&durable).unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one crash/restart scenario pins repeated unsaved replay and durable release"
)]
async fn unsaved_lost_answers_retry_the_exact_tuple_until_release_is_durable() {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let tree = journal.tree();
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::LostReply);
    let begun = begin_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(1),
            &mut delay,
        ),
        record().scope,
        record().volume,
        tree,
        Policy::default(),
    )
    .await
    .unwrap();
    let r = transport.durable.lock().unwrap().clone().unwrap();
    let c = r.candidates.first().unwrap().clone();
    let mut foreign = root::decode_root(&c.root).unwrap();
    foreign.writer_uuid = [99; 16];
    let foreign = sign_doc(foreign, &key);
    let occupant = GrainId::of(&foreign);
    let wire = PublishAnswer::Lost {
        position: Position {
            epoch: Epoch::from_bytes(c.request.epoch),
            entry_seq: 91,
        },
        candidate_id: c.id,
        occupant,
        head: None,
    };
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::Wire(wire));
    // Load, probe-start, probe-end, attempt, then the lost answer's save.
    journal.fail_at = Some(journal.cuts + 5);
    let failed = resume_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(2),
            &mut delay,
        ),
        &begun.handle,
        RecoveryIntent::Continue,
    )
    .await;
    assert!(matches!(failed, Err(RecoveryError::Journal(_))));
    assert!(journal.poisoned);
    let awaiting = transport.durable.lock().unwrap().clone().unwrap();
    assert!(matches!(
        awaiting.phase,
        Phase::AwaitingAnswer {
            candidate: 1,
            attempt: 2
        }
    ));
    assert_eq!(awaiting.candidates.first().unwrap().root, c.root);
    let sends_before = transport.remote.lock().unwrap().sends.len();
    let probes_before = transport.remote.lock().unwrap().probes;
    assert_eq!(sends_before, 2);
    assert_eq!(probes_before, 3);
    transport
        .remote
        .lock()
        .unwrap()
        .roots
        .insert(c.seq, foreign.clone());
    // A second answer-save interruption must keep the same exact tuple.
    journal = Journal::new(transport.durable.clone());
    journal.fail_at = Some(6); // load, normalize, probe start/end, send, answer
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::Wire(wire));
    let failed = resume_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(3),
            &mut delay,
        ),
        &begun.handle,
        RecoveryIntent::Continue,
    )
    .await;
    assert!(matches!(failed, Err(RecoveryError::Journal(_))));
    assert!(journal.poisoned);
    let awaiting = transport.durable.lock().unwrap().clone().unwrap();
    assert!(matches!(
        awaiting.phase,
        Phase::AwaitingAnswer {
            candidate: 1,
            attempt: 3
        }
    ));
    assert_eq!(awaiting.candidates.len(), 1);
    assert_eq!(awaiting.candidates[0].evidence.last_answered_attempt, 0);
    assert_eq!(transport.remote.lock().unwrap().sends.len(), 3);
    assert_eq!(transport.remote.lock().unwrap().probes, 5);
    assert_eq!(transport.remote.lock().unwrap().max_seq_calls, 5);
    journal = Journal::new(transport.durable.clone());
    transport.remote.lock().unwrap().plans.extend([
        Plan::Wire(wire),
        Plan::Reply(PublishResponse::Refused(crate::PublishRefusal::NotEnrolled)),
    ]);
    let out = resume_as_commit(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(4),
            &mut delay,
        ),
        &begun.handle,
        RecoveryIntent::Continue,
    )
    .await;
    assert_eq!(out.outcome, PublicationOutcome::Refused);
    assert!(!out.uncertain);
    let durable = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(durable.candidates.len(), 1);
    let rebased = durable.candidates.first().unwrap();
    assert_eq!(rebased.role, Role::Active);
    assert_eq!(rebased.seq, c.seq + 1);
    assert_ne!(rebased.id, c.id);
    assert_eq!(rebased.request, c.request);
    assert_eq!(
        root::decode_root(&rebased.root).unwrap().parent,
        Some(occupant)
    );
    assert_eq!(durable.current, r.current);
    retained_submission::validate(&durable).unwrap();
    let remote = transport.remote.lock().unwrap();
    assert_eq!(remote.sends.len(), 5);
    assert!(
        remote
            .sends
            .iter()
            .take(4)
            .all(|send| send == &remote.sends[0])
    );
    assert_eq!(remote.attempts, vec![1, 2, 3, 4, 1]);
    assert_eq!(remote.sends[4].3, rebased.root);
    assert_eq!(remote.roots, BTreeMap::from([(c.seq, foreign)]));
}

async fn resume(
    t: &Transport,
    j: &mut Journal,
    r: &Submission,
    intent: RecoveryIntent,
    delay: &mut Delay,
) -> Result<PublicationResult, RecoveryError> {
    let key = SigningKey::from_seed(&[9; 32]).unwrap();
    let keys =
        granary_store::crypto::TrustedKeys::new([*key.public_key(), *cosigner().public_key()])
            .unwrap();
    resume_publication(
        parts(
            t,
            j,
            &key,
            &keys,
            &mut Entropy::default(),
            &FixedClock(2),
            delay,
        ),
        &handle(r),
        intent,
    )
    .await
}
fn foreign(t: &Transport, r: &Submission) -> GrainId {
    let c = r
        .candidates
        .iter()
        .find(|c| c.role == Role::Active)
        .unwrap();
    let mut doc = root::decode_root(&c.root).unwrap();
    doc.writer_uuid = [99; 16];
    let bytes = sign_doc(doc, &SigningKey::from_seed(&[9; 32]).unwrap());
    let id = GrainId::of(&bytes);
    t.remote.lock().unwrap().roots.insert(c.seq, bytes);
    id
}
fn linked_root(seq: u64, parent: Option<GrainId>, stamp: i64) -> Vec<u8> {
    let mut doc = root::decode_root(&root_bytes(stamp)).unwrap();
    doc.seq = seq;
    doc.parent = parent;
    sign_doc(doc, &SigningKey::from_seed(&[9; 32]).unwrap())
}

fn candidate_shape(record: &Submission) -> Vec<(u64, Role, u64, GrainId, Vec<u8>)> {
    record
        .candidates
        .iter()
        .map(|candidate| {
            (
                candidate.number,
                candidate.role,
                candidate.seq,
                candidate.id,
                candidate.root.clone(),
            )
        })
        .collect()
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the highest-match row includes its exact, variant, ancestor and foreign controls"
)]
async fn live_barrier_selects_highest_variant_before_dispatch() {
    let (transport, mut journal, _, _, _, mut delay) = setup();
    let mut chain = BTreeMap::new();
    let mut parent = None;
    let mut candidate_five = None;
    let mut candidate_seven = None;
    let mut stored_seven = None;
    for seq in 1..=7 {
        let candidate = linked_root(seq, parent, i64::try_from(seq).unwrap());
        let (candidate, stored) = if seq == 5 || seq == 7 {
            cosigned_envelopes(&candidate, &cosigner())
        } else {
            (candidate.clone(), candidate)
        };
        if seq == 5 {
            candidate_five = Some(candidate);
        } else if seq == 7 {
            candidate_seven = Some(candidate);
            stored_seven = Some(stored.clone());
        }
        parent = Some(GrainId::of(&stored));
        chain.insert(seq, stored);
    }
    let candidate_five = candidate_five.unwrap();
    let candidate_seven = candidate_seven.unwrap();
    let stored_seven = stored_seven.unwrap();
    let mut submission = record();
    submission.frozen.initial_root.clone_from(&candidate_five);
    submission.candidates = vec![
        Candidate {
            role: Role::History,
            seq: 5,
            root: candidate_five.clone(),
            id: GrainId::of(&candidate_five),
            ..candidate(1, 1, candidate_five)
        },
        Candidate {
            seq: 7,
            root: candidate_seven.clone(),
            id: GrainId::of(&candidate_seven),
            ..candidate(2, 1, candidate_seven.clone())
        },
    ];
    submission.current = Some(submission.candidates[1].request);
    granary_core::retained_submission::validate(&submission).unwrap();
    *transport.durable.lock().unwrap() = Some(submission.clone());
    transport.remote.lock().unwrap().roots = chain;

    let out = resume(
        &transport,
        &mut journal,
        &submission,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await
    .unwrap();
    let durable = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(out.stored_root.as_deref(), Some(stored_seven.as_slice()));
    let actual = match (&out.outcome, &durable.phase) {
        (PublicationOutcome::Landed(done), Phase::Complete(_)) => {
            let remote = transport.remote.lock().unwrap();
            Some((
                done.id,
                remote.roots.get(&done.seq).map(|bytes| GrainId::of(bytes)),
                remote.sends.len(),
            ))
        }
        _ => None,
    };
    let mut controls = 0;
    for (name, ancestor, envelope) in [
        ("exact-head", false, "exact"),
        ("exact-ancestor", true, "exact"),
        ("foreign", false, "foreign"),
        ("extra-head", false, "extra"),
        ("extra-ancestor", true, "extra"),
        ("reordered-head", false, "reordered"),
        ("reordered-ancestor", true, "reordered"),
    ] {
        let (transport, mut journal, key, _, _, mut delay) = setup();
        let mut record = record();
        let mut doc = root::decode_root(&record.candidates[0].root).unwrap();
        let stored = match envelope {
            "exact" => record.candidates[0].root.clone(),
            "extra" => cosigned_envelopes(&record.candidates[0].root, &cosigner()).1,
            "reordered" => {
                let (retained, stored) =
                    cosigned_envelopes(&record.candidates[0].root, &cosigner());
                record.candidates[0] = candidate(1, 1, retained);
                freeze_first_candidate(&mut record);
                stored
            }
            _ => {
                doc.writer_uuid = [99; 16];
                sign_doc(doc, &key)
            }
        };
        let mut roots = BTreeMap::from([(1, stored.clone())]);
        if ancestor {
            roots.insert(2, linked_root(2, Some(GrainId::of(&stored)), 2));
        }
        *transport.durable.lock().unwrap() = Some(record.clone());
        {
            let mut remote = transport.remote.lock().unwrap();
            remote.roots = roots;
            if matches!(envelope, "foreign" | "extra") {
                remote.plans.push_back(Plan::Reply(PublishResponse::Refused(
                    crate::PublishRefusal::NotEnrolled,
                )));
            }
        }
        let out = resume(
            &transport,
            &mut journal,
            &record,
            RecoveryIntent::Continue,
            &mut delay,
        )
        .await;
        let sends = transport.remote.lock().unwrap().sends.len();
        if envelope == "foreign" {
            assert_eq!(
                (out.unwrap().outcome, sends),
                (PublicationOutcome::Refused, 1),
                "{name}"
            );
        } else {
            let out = out.unwrap();
            assert!(
                matches!(&out.outcome, PublicationOutcome::Landed(done) if done.id == GrainId::of(&stored)),
                "{name}: {out:?}"
            );
            assert_eq!(
                out.stored_root.as_deref(),
                Some(stored.as_slice()),
                "{name}"
            );
            assert_eq!(sends, 0, "{name}");
        }
        controls += 1;
    }
    assert_eq!(controls, 7);
    assert_eq!(
        actual,
        Some((
            GrainId::of(&stored_seven),
            Some(GrainId::of(&stored_seven)),
            0
        )),
        "the highest candidate identity and stored variant must complete before dispatch; outcome={:?}, phase={:?}; {controls} exact/foreign controls passed",
        out.outcome,
        durable.phase
    );
}

#[tokio::test]
async fn candidate_landing_during_probe_is_classified_before_dispatch() {
    let (transport, mut journal, _, _, _, mut delay) = setup();
    let mut record = record();
    let (retained, stored) = cosigned_envelopes(&record.candidates[0].root, &cosigner());
    record.candidates[0] = candidate(1, 1, retained);
    freeze_first_candidate(&mut record);
    let stored_id = GrainId::of(&stored);
    *transport.durable.lock().unwrap() = Some(record.clone());
    transport
        .remote
        .lock()
        .unwrap()
        .roots_on_probe
        .push((record.candidates[0].seq, stored.clone()));

    let out = resume(
        &transport,
        &mut journal,
        &record,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await
    .unwrap();
    assert_eq!(out.stored_root.as_deref(), Some(stored.as_slice()));
    let remote = transport.remote.lock().unwrap();
    assert_eq!(
        (
            out.outcome,
            remote
                .roots
                .get(&record.candidates[0].seq)
                .map(|bytes| GrainId::of(bytes)),
            remote.sends.len(),
            remote.max_seq_calls,
        ),
        (
            PublicationOutcome::Landed(Completion {
                seq: record.candidates[0].seq,
                id: stored_id,
                root: stored.clone(),
                receipt: None,
            }),
            Some(stored_id),
            0,
            1,
        ),
        "a landing exposed by the slot probe must be included in the following head walk"
    );
}

/// A failed middle-version read leaves the saved phase available for ordinary continuation.
#[tokio::test]
async fn chain_walk_read_failure_allows_ordinary_continuation() {
    let (transport, mut journal, _, _, _, mut delay) = setup();
    let record = record();
    let first = &record.candidates[0];
    *transport.durable.lock().unwrap() = Some(record.clone());
    {
        let mut remote = transport.remote.lock().unwrap();
        let middle = linked_root(2, Some(first.id), 2);
        let newest = linked_root(3, Some(GrainId::of(&middle)), 3);
        remote
            .roots
            .extend([(1, first.root.clone()), (2, middle), (3, newest)]);
        // Read the candidate and then the newest version before failing at the middle version.
        remote.fail_probe_at = Some(3);
    }
    let unresolved = resume(
        &transport,
        &mut journal,
        &record,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await
    .unwrap();
    assert_eq!(unresolved.diagnostic.as_deref(), Some("probe unresolved"));
    assert_eq!(
        transport.durable.lock().unwrap().as_ref().unwrap().phase,
        record.phase
    );
    {
        let remote = transport.remote.lock().unwrap();
        assert_eq!((remote.probes, remote.max_seq_calls), (3, 1));
        assert!(remote.sends.is_empty());
    }
    let recovered = resume(
        &transport,
        &mut journal,
        &record,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await
    .unwrap();
    assert!(matches!(recovered.outcome, PublicationOutcome::Landed(done) if done.id == first.id));
    assert!(transport.remote.lock().unwrap().sends.is_empty());
}

/// A missing successor signer leaves ordinary continuation available once trust is restored.
#[tokio::test]
async fn continuation_lands_after_restoring_the_successor_signer() {
    let (transport, mut journal, key, reduced, mut entropy, mut delay) = setup();
    let other = cosigner();
    let record = record();
    let first = &record.candidates[0];
    let successor = sign_doc(
        root::decode_root(&linked_root(2, Some(first.id), 2)).unwrap(),
        &other,
    );
    *transport.durable.lock().unwrap() = Some(record.clone());
    transport
        .remote
        .lock()
        .unwrap()
        .roots
        .extend([(1, first.root.clone()), (2, successor)]);
    let error = resume_exact_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &reduced,
            &mut entropy,
            &FixedClock(2),
            &mut delay,
        ),
        &handle(&record),
        RecoveryIntent::ExplicitRecovery,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        RecoveryError::MissingHeadSigner(missing) if missing.0 == other.key_id()
    ));
    assert_eq!(
        transport.durable.lock().unwrap().as_ref().unwrap().phase,
        record.phase
    );
    let restored =
        granary_store::crypto::TrustedKeys::new([*key.public_key(), *other.public_key()]).unwrap();
    let recovered = resume_exact_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &restored,
            &mut entropy,
            &FixedClock(3),
            &mut delay,
        ),
        &handle(&record),
        RecoveryIntent::Continue,
    )
    .await
    .unwrap();
    assert!(
        matches!(&recovered.outcome, PublicationOutcome::Landed(done) if done.id == first.id),
        "{recovered:?}"
    );
    assert!(transport.remote.lock().unwrap().sends.is_empty());
}

#[tokio::test]
async fn deferred_lost_reclassifies_after_restoring_the_successor_signer() {
    check_deferred_answer_after_restoring_trust(false).await;
}

#[tokio::test]
async fn deferred_stale_reclassifies_after_restoring_the_successor_signer() {
    check_deferred_answer_after_restoring_trust(true).await;
}

/// Replays a deferred answer only after its successor chain can be verified.
#[expect(
    clippy::too_many_lines,
    reason = "one sequence checks the unavailable read, both trust sets and ordinary continuation"
)]
async fn check_deferred_answer_after_restoring_trust(stale: bool) {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let record = if stale {
        let mut record = second_root_record();
        let mut retired = record.candidates[0].clone();
        retired.number = 2;
        retired.role = Role::Retired;
        retired.request = RequestIdentity {
            epoch: [2; 16],
            operation: [2; 16],
        };
        record.candidates.push(retired);
        record
    } else {
        record()
    };
    let foreign = linked_root(1, None, 51 + i64::from(stale));
    let foreign_id = GrainId::of(&foreign);
    *transport.durable.lock().unwrap() = Some(record.clone());
    {
        let mut remote = transport.remote.lock().unwrap();
        remote.roots_on_send.push((1, foreign));
        let plan = if stale {
            Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((1, foreign_id)))))
        } else {
            Plan::Reply(lost_answer(&record, 1, foreign_id))
        };
        remote.plans.push_back(plan);
    }

    let why = format!("stale={stale}: the unavailable answer read must retain accounting and stop");
    let deferred =
        resume_with_deferred_answer(&transport, &mut journal, &mut delay, &record, &why).await;
    assert_eq!(
        deferred.phase,
        Phase::Unresolved(Probe {
            cycle: deferred.generation - 1,
            seq: record.candidates[0].seq,
            reason: ProbeReason::ContentUnavailable,
        }),
        "{why}"
    );
    let continued = resume(
        &transport,
        &mut journal,
        &record,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await
    .unwrap();
    assert_eq!(
        continued.outcome,
        PublicationOutcome::Unresolved,
        "stale={stale}: ordinary continuation must leave explicit recovery owed"
    );
    let other = cosigner();
    let successor = sign_doc(
        root::decode_root(&linked_root(2, Some(foreign_id), 2)).unwrap(),
        &other,
    );
    let successor_id = GrainId::of(&successor);
    transport.remote.lock().unwrap().roots.insert(2, successor);
    let restored =
        granary_store::crypto::TrustedKeys::new([*key.public_key(), *other.public_key()]).unwrap();
    for (trust_restored, trust) in [(false, &keys), (true, &restored)] {
        let result = resume_exact_publication(
            parts(
                &transport,
                &mut journal,
                &key,
                trust,
                &mut entropy,
                &FixedClock(3),
                &mut delay,
            ),
            &handle(&record),
            RecoveryIntent::ExplicitRecovery,
        )
        .await;
        let saved = transport.durable.lock().unwrap().clone().unwrap();
        if trust_restored {
            assert_eq!(result.unwrap().outcome, PublicationOutcome::Unresolved);
            // The verified chain releases the retired twin. An answer about
            // version 1 leaves the active version-2 request ready to retry.
            assert_eq!(
                saved.phase,
                if stale { Phase::Ready } else { Phase::Rebase }
            );
            assert_eq!(saved.last_response.is_some(), stale);
            assert!(!deferred_answer_pending(&saved));
            if stale {
                assert_eq!(saved.last_response, deferred.last_response);
                assert_eq!(saved.candidates, deferred.candidates[..1]);
            }
        } else {
            assert_eq!(saved.phase, deferred.phase, "stale={stale}");
            assert_eq!(saved.last_response, deferred.last_response);
            assert_eq!(saved.candidates, deferred.candidates);
            assert_eq!(
                saved.unavailable_exemptions,
                deferred.unavailable_exemptions
            );
            assert!(
                matches!(result, Err(RecoveryError::MissingHeadSigner(missing)) if missing.0 == other.key_id())
            );
        }
        assert!(matches!(
            transport.remote.lock().unwrap().sends.as_slice(),
            [sent] if sent.3 == record.candidates[0].root
        ));
    }
    if stale {
        let head = Head::new(Some((2, successor_id)));
        let listings_before_retry = {
            let mut remote = transport.remote.lock().unwrap();
            remote
                .plans
                .push_back(Plan::Wire(PublishAnswer::StaleBase(head)));
            remote.max_seq_calls
        };
        let continued = resume_exact_publication(
            parts(
                &transport,
                &mut journal,
                &key,
                &restored,
                &mut entropy,
                &FixedClock(3),
                &mut delay,
            ),
            &handle(&record),
            RecoveryIntent::Continue,
        )
        .await
        .unwrap();
        assert_eq!(continued.outcome, PublicationOutcome::Unresolved);
        let saved = transport.durable.lock().unwrap().clone().unwrap();
        assert_eq!(saved.phase, Phase::Rebase);
        assert!(saved.candidates.is_empty());
        let remote = transport.remote.lock().unwrap();
        assert!(matches!(remote.sends.as_slice(), [first, retry] if retry == first));
        assert!(remote.listings_at_send[1] > listings_before_retry);
    }
}

/// Classifies a deferred loss or stale answer under full trust before another send.
#[tokio::test]
async fn deferred_answers_reclassify_before_phase_rewrite_or_dispatch() {
    for stale in [false, true] {
        let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
        let record = if stale {
            second_root_record()
        } else {
            record()
        };
        let foreign = linked_root(1, None, 51 + i64::from(stale));
        let foreign_id = GrainId::of(&foreign);
        granary_core::retained_submission::validate(&record).unwrap();
        let original = record.candidates[0].root.clone();
        *transport.durable.lock().unwrap() = Some(record.clone());
        {
            let mut remote = transport.remote.lock().unwrap();
            remote.roots_on_send.push((1, foreign));
            if stale {
                remote
                    .plans
                    .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
                        1, foreign_id,
                    ))))));
            } else {
                remote
                    .plans
                    .push_back(Plan::Reply(lost_answer(&record, 1, foreign_id)));
            }
        }

        let why =
            format!("stale={stale}: the unavailable answer read must retain accounting and stop");
        let deferred =
            resume_with_deferred_answer(&transport, &mut journal, &mut delay, &record, &why).await;
        assert_eq!(
            deferred.phase,
            Phase::Unresolved(Probe {
                cycle: deferred.generation - 1,
                seq: record.candidates[0].seq,
                reason: ProbeReason::ContentUnavailable,
            }),
            "{why}"
        );
        let continued = resume(
            &transport,
            &mut journal,
            &record,
            RecoveryIntent::Continue,
            &mut delay,
        )
        .await
        .unwrap();
        assert_eq!(
            continued.outcome,
            PublicationOutcome::Unresolved,
            "stale={stale}: ordinary continuation must leave explicit recovery owed"
        );
        let listings_before_recovery = transport.remote.lock().unwrap().max_seq_calls;
        let classified = resume_exact_publication(
            parts(
                &transport,
                &mut journal,
                &key,
                &keys,
                &mut entropy,
                &FixedClock(3),
                &mut delay,
            ),
            &handle(&record),
            RecoveryIntent::ExplicitRecovery,
        )
        .await
        .unwrap();
        let applied = transport.durable.lock().unwrap().clone().unwrap();
        let remote = transport.remote.lock().unwrap();
        assert_eq!(remote.max_seq_calls, listings_before_recovery + 1);
        assert_eq!(
            (
                classified.outcome,
                applied.phase,
                applied.last_response.is_some(),
                remote.sends.len(),
                remote
                    .sends
                    .iter()
                    .filter(|send| send.3 == original)
                    .count(),
            ),
            (PublicationOutcome::Unresolved, Phase::Rebase, stale, 1, 1,),
            "stale={stale}: explicit recovery must classify before phase rewrite or dispatch"
        );
    }
}

fn deferred_stale_release_case(decision_seen: bool) -> (Submission, Vec<(u64, Vec<u8>)>, Head) {
    let foreign_seq = if decision_seen { 2 } else { 1 };
    let ancestor = decision_seen.then(|| linked_root(1, None, 60));
    let ancestor_id = ancestor.as_ref().map(|bytes| GrainId::of(bytes));
    let foreign = linked_root(foreign_seq, ancestor_id, 61 + i64::from(decision_seen));
    let foreign_id = GrainId::of(&foreign);
    let mut record = record();
    let mut doc = root::decode_root(&record.candidates[0].root).unwrap();
    doc.seq = 2;
    // Without decision evidence the candidate sits on another parent, so it
    // does not extend the foreign head.
    doc.parent = Some(ancestor_id.unwrap_or_else(|| GrainId::of(b"parent")));
    resign_candidate(
        &mut record.candidates[0],
        doc,
        &SigningKey::from_seed(&[9; 32]).unwrap(),
    );
    freeze_first_candidate(&mut record);
    record.candidates[0].evidence.decision_seen = decision_seen;
    retained_submission::validate(&record).unwrap();
    let mut roots = Vec::new();
    if let Some(ancestor) = ancestor {
        roots.push((1, ancestor));
    }
    roots.push((foreign_seq, foreign));
    (record, roots, Head::new(Some((foreign_seq, foreign_id))))
}

async fn defer_stale_release_answer(
    transport: &Transport,
    journal: &mut Journal,
    delay: &mut Delay,
    decision_seen: bool,
) -> Submission {
    let (record, roots, head) = deferred_stale_release_case(decision_seen);
    defer_stale_answer(transport, journal, delay, &record, roots, head).await;
    record
}

async fn resume_with_deferred_answer(
    transport: &Transport,
    journal: &mut Journal,
    delay: &mut Delay,
    record: &Submission,
    why: &str,
) -> Submission {
    transport.remote.lock().unwrap().fail_probe_at = Some(2);
    let first = resume(transport, journal, record, RecoveryIntent::Continue, delay)
        .await
        .unwrap();
    let deferred = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        (
            first.outcome,
            deferred_answer_pending(&deferred),
            transport.remote.lock().unwrap().sends.len(),
        ),
        (PublicationOutcome::Unresolved, true, 1),
        "{why}"
    );
    transport.remote.lock().unwrap().fail_probe_at = None;
    deferred
}

async fn defer_stale_answer(
    transport: &Transport,
    journal: &mut Journal,
    delay: &mut Delay,
    record: &Submission,
    roots: Vec<(u64, Vec<u8>)>,
    head: Head,
) {
    let stale = PublishAnswer::StaleBase(head);
    *transport.durable.lock().unwrap() = Some(record.clone());
    {
        let mut remote = transport.remote.lock().unwrap();
        remote.roots_on_send = roots;
        remote.plans.push_back(Plan::Wire(stale));
    }
    let deferred = resume_with_deferred_answer(
        transport,
        journal,
        delay,
        record,
        "the stale-base answer must be durably deferred after one send",
    )
    .await;
    let candidate = &record.candidates[0];
    // Pin the wire identification independently of the transport's mapping.
    let expected = retained_submission::LastResponse {
        candidate: candidate.number,
        attempt: candidate.evidence.started + 1,
        status: 409,
        token: b"stale-base".to_vec(),
        answer: authority_answer::encode(stale).unwrap(),
    };
    assert_eq!(deferred.last_response.as_ref(), Some(&expected));
}

#[tokio::test]
async fn stored_stale_answer_does_not_bypass_live_release_rules() {
    let mut applied = record();
    let applied_occupant = GrainId::of(b"applied stale occupant");
    let request = request_for(&applied, 1);
    let answer = validate_publish_answer(
        &request,
        409,
        Some("stale-base"),
        &authority_answer::encode(PublishAnswer::StaleBase(Head::new(Some((
            1,
            applied_occupant,
        )))))
        .unwrap(),
    )
    .unwrap();
    coordinator::apply_answer(&mut applied, 1, 1, answer).unwrap();
    assert_eq!(
        (applied.phase.clone(), applied.last_response.is_none()),
        (Phase::Rebase, false),
        "an applied StaleBase marker must remain ineligible for deferred classification"
    );
    let (transport, mut journal, _, _, _, mut delay) = setup();
    *transport.durable.lock().unwrap() = Some(applied.clone());
    transport
        .remote
        .lock()
        .unwrap()
        .roots
        .insert(2, linked_root(2, Some(applied_occupant), 62));
    let error = resume(
        &transport,
        &mut journal,
        &applied,
        RecoveryIntent::ExplicitRecovery,
        &mut delay,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            RecoveryError::RemoteIntegrity("probe chain root missing")
        ),
        "an applied answer must not turn a missing chain root into deferral: {error:?}"
    );

    let mut cases = 1;
    for decision_seen in [false, true] {
        let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
        let record =
            defer_stale_release_answer(&transport, &mut journal, &mut delay, decision_seen).await;
        let second = resume_exact_publication(
            parts(
                &transport,
                &mut journal,
                &key,
                &keys,
                &mut entropy,
                &FixedClock(2),
                &mut delay,
            ),
            &handle(&record),
            RecoveryIntent::ExplicitRecovery,
        )
        .await
        .unwrap();
        let durable = transport.durable.lock().unwrap().clone().unwrap();
        assert_eq!(
            (
                second.outcome,
                durable.phase,
                durable.candidates[0].role,
                durable.candidates[0].evidence.decision_seen,
                durable.last_response.is_some(),
                transport.remote.lock().unwrap().sends.len(),
            ),
            if decision_seen {
                (
                    PublicationOutcome::BackendError,
                    Phase::Ready,
                    Role::Active,
                    true,
                    false,
                    1,
                )
            } else {
                (
                    PublicationOutcome::Unresolved,
                    Phase::Rebase,
                    Role::Active,
                    false,
                    true,
                    1,
                )
            },
            "decision_seen={decision_seen}: deferred StaleBase must reapply the live release rules without resending"
        );
        cases += 1;
    }
    assert_eq!(cases, 3);
}

#[tokio::test]
async fn retained_stale_answer_the_candidate_extends_fails_closed_with_its_rule() {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let record = defer_stale_release_answer(&transport, &mut journal, &mut delay, false).await;
    // An older client retained a stale answer naming the candidate's own
    // parent as the head, which this client refuses on receipt.
    {
        let mut durable = transport.durable.lock().unwrap();
        let retained = durable.as_mut().unwrap();
        assert!(deferred_answer_pending(retained));
        assert_eq!(
            retained.candidates[0].evidence.proved_no_write, 1,
            "recording the stale answer credited no-write"
        );
        let parent = root::decode_root(&retained.candidates[0].root)
            .unwrap()
            .parent;
        retained.last_response.as_mut().unwrap().answer = authority_answer::encode(
            PublishAnswer::StaleBase(Head::new(Some((1, parent.unwrap())))),
        )
        .unwrap();
    }
    let second = resume_exact_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(2),
            &mut delay,
        ),
        &handle(&record),
        RecoveryIntent::ExplicitRecovery,
    )
    .await
    .unwrap();
    let consumed = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        (
            second.outcome,
            second.diagnostic.as_deref(),
            consumed.phase,
            consumed.last_response.is_some(),
            consumed.candidates[0].evidence.proved_no_write,
            transport.remote.lock().unwrap().sends.len(),
        ),
        (
            PublicationOutcome::BackendError,
            Some("stale head extended by the candidate"),
            Phase::Ready,
            false,
            0,
            1,
        ),
        "the retained contradiction must fail closed with its rule, revoke its no-write credit and not resend"
    );
}

#[tokio::test]
async fn deferred_stale_decision_contradiction_ends_once() {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let record = defer_stale_release_answer(&transport, &mut journal, &mut delay, true).await;
    let second = resume_exact_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(2),
            &mut delay,
        ),
        &handle(&record),
        RecoveryIntent::ExplicitRecovery,
    )
    .await
    .unwrap();
    let consumed = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        (
            second.outcome,
            second.diagnostic.as_deref(),
            consumed.phase.clone(),
            consumed.last_response.is_some(),
            transport.remote.lock().unwrap().sends.len(),
        ),
        (
            PublicationOutcome::BackendError,
            Some("stale answer contradicts decision evidence"),
            Phase::Ready,
            false,
            1,
        ),
        "the contradiction must consume the marker without another send"
    );

    {
        let mut remote = transport.remote.lock().unwrap();
        remote.roots.clear();
        remote.fail_probe_at = Some(remote.probes + 1);
    }
    let third = resume_exact_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(3),
            &mut delay,
        ),
        &handle(&record),
        RecoveryIntent::ExplicitRecovery,
    )
    .await
    .unwrap();
    let after = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        after.phase,
        Phase::Ready,
        "the fresh barrier restores Ready"
    );
    assert_eq!(third.outcome, PublicationOutcome::Unresolved);
    assert_eq!(
        (
            after.last_response.is_some(),
            transport.remote.lock().unwrap().sends.len(),
        ),
        (false, 1),
        "the consumed answer must not replay or resend"
    );
}

fn low_head_stale(transport: &Transport, first_stamp: i64, second_stamp: i64) -> Submission {
    let root_one = linked_root(1, None, first_stamp);
    let root_one_id = GrainId::of(&root_one);
    let root_two = linked_root(2, Some(root_one_id), second_stamp);
    let mut record = record();
    let root = linked_root(3, Some(GrainId::of(&root_two)), 1);
    record.candidates[0] = Candidate {
        seq: 3,
        ..candidate(1, 1, root)
    };
    freeze_first_candidate(&mut record);
    retained_submission::validate(&record).unwrap();
    *transport.durable.lock().unwrap() = Some(record.clone());
    {
        let mut remote = transport.remote.lock().unwrap();
        remote.roots.extend([(1, root_one), (2, root_two)]);
        remote
            .plans
            .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
                1,
                root_one_id,
            ))))));
    }

    foreign(transport, &record);
    record
}

#[tokio::test]
async fn applied_stale_answer_is_not_deferred() {
    let (transport, mut journal, _, _, _, mut delay) = setup();
    let record = low_head_stale(&transport, 71, 171);
    let first = resume(
        &transport,
        &mut journal,
        &record,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await
    .unwrap();
    let applied = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        (
            first.outcome,
            applied.phase,
            applied.last_response.is_some(),
            transport.remote.lock().unwrap().sends.len(),
        ),
        (PublicationOutcome::Unresolved, Phase::Ready, true, 1),
        "the low-head exact-retry answer must remain an applied Ready response"
    );
    {
        let mut remote = transport.remote.lock().unwrap();
        remote.fail_probe_at = Some(remote.probes + 2);
        remote.plans.push_back(Plan::Reply(PublishResponse::Refused(
            crate::PublishRefusal::NotEnrolled,
        )));
    }
    let second = resume(
        &transport,
        &mut journal,
        &record,
        RecoveryIntent::ExplicitRecovery,
        &mut delay,
    )
    .await
    .unwrap();
    assert_eq!(
        (second.outcome, transport.remote.lock().unwrap().sends.len(),),
        (PublicationOutcome::Refused, 2),
        "an applied answer must take the ordinary candidate-floor barrier and dispatch path"
    );
}

#[tokio::test]
async fn deferred_low_head_stale_retry_applies_once() {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let record = low_head_stale(&transport, 72, 172);
    resume_with_deferred_answer(
        &transport,
        &mut journal,
        &mut delay,
        &record,
        "the unavailable low-head answer must become one durable owed classification",
    )
    .await;
    let second = resume_exact_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(3),
            &mut delay,
        ),
        &handle(&record),
        RecoveryIntent::ExplicitRecovery,
    )
    .await
    .unwrap();
    let applied = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        (
            second.outcome,
            second.diagnostic.as_deref(),
            applied.phase.clone(),
            applied.last_response.is_some(),
            deferred_answer_pending(&applied),
            transport.remote.lock().unwrap().sends.len(),
        ),
        (
            PublicationOutcome::Unresolved,
            Some("stale retry release was not proven"),
            Phase::Ready,
            true,
            false,
            1,
        ),
        "healthy replay must consume the marker into the ordinary applied destination without resending"
    );
}

#[tokio::test]
async fn deferred_stale_integrity_does_not_prove_no_write() {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let (mut record, roots, answer_id) = answer_integrity_case("id-mismatch");
    record.candidates[0].evidence = retained_submission::Evidence::default();
    retained_submission::validate(&record).unwrap();
    defer_stale_answer(
        &transport,
        &mut journal,
        &mut delay,
        &record,
        roots,
        Head::new(Some((1, answer_id))),
    )
    .await;
    {
        let durable = transport.durable.lock().unwrap();
        assert_eq!(
            durable.as_ref().unwrap().candidates[0]
                .evidence
                .proved_no_write,
            1,
            "deferral must retain the checked stale-base accounting"
        );
    }

    let second = resume_exact_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(3),
            &mut delay,
        ),
        &handle(&record),
        RecoveryIntent::ExplicitRecovery,
    )
    .await
    .unwrap();
    let ended = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        (
            second.outcome,
            second.diagnostic.as_deref(),
            ended.phase.clone(),
            ended.last_response.is_some(),
            ended.candidates[0].evidence.proved_no_write,
            crate::NoWriteProof::from_submission(&ended, 1).is_some(),
        ),
        (
            PublicationOutcome::BackendError,
            Some("stored landing mismatch"),
            Phase::Ready,
            false,
            0,
            false,
        ),
        "an invalid replay must not turn its stale-base answer into release proof"
    );
}

#[tokio::test]
async fn occupied_barrier_defers_when_head_read_is_unavailable() {
    let (transport, mut journal, _, _, _, mut delay) = setup();
    let mut record = record();
    let (retained, stored) = cosigned_envelopes(&record.candidates[0].root, &cosigner());
    record.candidates[0] = candidate(1, 1, retained);
    freeze_first_candidate(&mut record);
    assert_ne!(record.candidates[0].root, stored);
    *transport.durable.lock().unwrap() = Some(record.clone());
    {
        let mut remote = transport.remote.lock().unwrap();
        remote.roots.insert(1, stored);
        remote.fail_max_seq = true;
    }

    let out = resume(
        &transport,
        &mut journal,
        &record,
        RecoveryIntent::Continue,
        &mut delay,
    )
    .await
    .unwrap();
    let durable = transport.durable.lock().unwrap().clone().unwrap();
    assert_eq!(
        (
            out.outcome,
            out.diagnostic.as_deref(),
            candidate_shape(&durable),
            transport.remote.lock().unwrap().sends.len(),
        ),
        (
            PublicationOutcome::Unresolved,
            Some("probe unresolved"),
            candidate_shape(&record),
            0,
        ),
        "an unavailable head read must preserve the occupied catalogue without dispatch"
    );
    assert_eq!(durable.phase, record.phase);
}

/// Builds a retained attempt and numbered history for one checked-answer case.
fn answer_integrity_case(name: &str) -> (Submission, Vec<(u64, Vec<u8>)>, GrainId) {
    let mut record = record();
    let (retained, stored) = cosigned_envelopes(&record.candidates[0].root, &cosigner());
    let alias = match name {
        "ambiguous" => Some(retained.clone()),
        "exact-alias" => Some(stored.clone()),
        "single-signer-alias" => {
            let single = record.candidates[0].root.clone();
            assert!(single != retained && single != stored && retained != stored);
            Some(single)
        }
        _ => None,
    };
    record.candidates[0] = candidate(1, 1, retained);
    freeze_first_candidate(&mut record);
    let mut answer_id = GrainId::of(&stored);
    let mut roots = vec![(1, stored.clone())];
    if name == "id-mismatch" {
        answer_id = GrainId::of(b"different answer occupant");
    } else if name == "off-chain" {
        roots.push((
            2,
            linked_root(2, Some(GrainId::of(b"different ancestor")), 2),
        ));
    } else if let Some(alias_root) = alias {
        let mut alias = Candidate {
            number: 2,
            role: Role::History,
            id: GrainId::of(&alias_root),
            root: alias_root,
            ..record.candidates[0].clone()
        };
        alias.evidence.started = 1;
        record.candidates.push(alias);
    }
    granary_core::retained_submission::validate(&record).unwrap();
    (record, roots, answer_id)
}

#[tokio::test]
async fn live_answer_occupancy_requires_the_exact_verified_chain() {
    let mut cases = 0;
    for name in [
        "valid",
        "id-mismatch",
        "off-chain",
        "missing",
        "ambiguous",
        "exact-alias",
        "single-signer-alias",
    ] {
        let (transport, mut journal, _, _, _, mut delay) = setup();
        let (record, mut roots, answer_id) = answer_integrity_case(name);
        if name == "missing" {
            roots.clear();
        }
        let answer = lost_answer(&record, 1, answer_id);
        *transport.durable.lock().unwrap() = Some(record.clone());
        {
            let mut remote = transport.remote.lock().unwrap();
            remote.roots_on_send = roots;
            remote.plans.push_back(Plan::Reply(answer));
        }

        let out = resume(
            &transport,
            &mut journal,
            &record,
            RecoveryIntent::Continue,
            &mut delay,
        )
        .await
        .unwrap();
        let durable = transport.durable.lock().unwrap().clone().unwrap();
        let sends = transport.remote.lock().unwrap().sends.len();
        let expected_error = match name {
            "id-mismatch" => Some((PublicationOutcome::BackendError, "stored landing mismatch")),
            "off-chain" => Some((PublicationOutcome::BackendError, "probe ancestry mismatch")),
            "missing" => Some((PublicationOutcome::Unresolved, "probe chain root missing")),
            "ambiguous" | "single-signer-alias" => Some((
                PublicationOutcome::BackendError,
                "ambiguous probe candidate",
            )),
            _ => None,
        };
        if let Some((outcome, diagnostic)) = expected_error {
            assert_eq!(
                (
                    out.outcome,
                    out.diagnostic.as_deref(),
                    candidate_shape(&durable),
                    durable.phase.clone(),
                    durable.last_response.is_some(),
                    sends,
                ),
                (
                    outcome,
                    Some(diagnostic),
                    candidate_shape(&record),
                    if name == "missing" {
                        Phase::Unresolved(Probe {
                            cycle: durable.generation - 1,
                            seq: record.candidates[0].seq,
                            reason: ProbeReason::ContentUnavailable,
                        })
                    } else {
                        Phase::Ready
                    },
                    name == "missing",
                    1,
                ),
                "{name}: answer occupancy refusal must preserve the catalogue and stop after one send"
            );
        } else {
            assert!(
                matches!(&out.outcome, PublicationOutcome::Landed(done) if done.id == answer_id && done.receipt.is_none()),
                "{name}: expected stored completion, got outcome={:?}, phase={:?}, sends={sends}",
                out.outcome,
                durable.phase
            );
            assert_eq!(sends, 1, "{name}");
        }
        cases += 1;
    }
    assert_eq!(cases, 7);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the integrity endings and linked control share the deferred replay schedule"
)]
async fn deferred_replay_integrity_errors_end_once() {
    let mut cases = 0;
    for name in [
        "id-mismatch",
        "off-chain",
        "ambiguous",
        "over-cap",
        "over-cap-behind-listing",
        "valid",
    ] {
        let (transport, mut journal, key, _, mut entropy, mut delay) = setup();
        let keys =
            granary_store::crypto::TrustedKeys::new([*key.public_key(), *cosigner().public_key()])
                .unwrap();
        let (record, roots, answer_id) = answer_integrity_case(name);
        *transport.durable.lock().unwrap() = Some(record.clone());
        {
            let mut remote = transport.remote.lock().unwrap();
            remote.roots_on_send = roots;
            remote
                .plans
                .push_back(Plan::Reply(lost_answer(&record, 1, answer_id)));
        }
        resume_with_deferred_answer(&transport, &mut journal, &mut delay, &record, name).await;
        {
            let mut remote = transport.remote.lock().unwrap();
            if name.starts_with("over-cap") {
                remote.over_cap_probe_at = Some(remote.probes + 1);
            }
            remote.fail_max_seq = name == "over-cap-behind-listing";
        }
        let second = resume_exact_publication(
            parts(
                &transport,
                &mut journal,
                &key,
                &keys,
                &mut entropy,
                &FixedClock(7),
                &mut delay,
            ),
            &handle(&record),
            RecoveryIntent::ExplicitRecovery,
        )
        .await
        .unwrap();
        let durable = transport.durable.lock().unwrap().clone().unwrap();
        if name == "valid" {
            assert!(
                matches!(second.outcome, PublicationOutcome::Landed(_)),
                "valid linked replay did not complete: {second:?}"
            );
            assert!(
                durable.last_response.is_some(),
                "valid linked replay discarded the ordinary landed response"
            );
        } else {
            let diagnostic = match name {
                "id-mismatch" => "stored landing mismatch",
                "off-chain" => "probe ancestry mismatch",
                "ambiguous" => "ambiguous probe candidate",
                "over-cap" | "over-cap-behind-listing" => "untrusted probe head",
                _ => unreachable!(),
            };
            assert_eq!(
                (
                    second.outcome,
                    second.diagnostic.as_deref(),
                    durable.phase.clone(),
                    durable.last_response.is_some(),
                    transport.remote.lock().unwrap().sends.len(),
                ),
                (
                    PublicationOutcome::BackendError,
                    Some(diagnostic),
                    Phase::Ready,
                    false,
                    1,
                ),
                "{name}: permanent replay failure must consume its marker once"
            );

            {
                let mut remote = transport.remote.lock().unwrap();
                remote.roots.clear();
                remote.fail_probe_at = Some(remote.probes + 1);
            }
            let third = resume_exact_publication(
                parts(
                    &transport,
                    &mut journal,
                    &key,
                    &keys,
                    &mut entropy,
                    &FixedClock(8),
                    &mut delay,
                ),
                &handle(&record),
                RecoveryIntent::ExplicitRecovery,
            )
            .await
            .unwrap();
            let after = transport.durable.lock().unwrap().clone().unwrap();
            assert_eq!(after.phase, Phase::Ready, "{name}");
            assert_eq!(third.outcome, PublicationOutcome::Unresolved, "{name}");
            assert!(
                after.last_response.is_none(),
                "{name}: marker replayed twice"
            );
        }
        cases += 1;
    }
    assert_eq!(cases, 6);
}

fn wire_open(r: &Submission, open: bool) -> PublishAnswer {
    let c = r
        .candidates
        .iter()
        .find(|c| c.role == Role::Active)
        .unwrap();
    let position = Position {
        epoch: Epoch::from_bytes(c.request.epoch),
        entry_seq: 91,
    };
    if open {
        PublishAnswer::Open {
            position,
            candidate_id: c.id,
        }
    } else {
        PublishAnswer::Accepted {
            position,
            candidate_id: c.id,
        }
    }
}

#[tokio::test]
async fn foreign_uncertain_active_retries_exactly_at_capacity_even_from_rebase() {
    for rebase in [false, true] {
        let (t, mut j, _, _, _, mut delay) = setup();
        let mut r = record();
        for number in 2..=u64::try_from(MAX_CANDIDATES).unwrap() {
            let mut c = candidate(number, 1, root_bytes(i64::try_from(number).unwrap()));
            c.role = Role::History;
            r.candidates.push(c);
        }
        if rebase {
            r.phase = Phase::Rebase;
        }
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        t.remote.lock().unwrap().plans.push_back(Plan::LostReply);
        let out = resume(&t, &mut j, &r, RecoveryIntent::ExplicitRecovery, &mut delay)
            .await
            .unwrap();
        assert_eq!(out.outcome, PublicationOutcome::Pending);
        let remote = t.remote.lock().unwrap();
        assert_eq!(remote.sends.len(), 1);
        assert_eq!(remote.sends[0].3, r.candidates[0].root);
        assert_eq!(remote.sends[0].1, r.current.unwrap().epoch);
        assert_eq!(remote.sends[0].2, r.current.unwrap().operation);
        assert_eq!(remote.attempts, vec![2]);
        assert_eq!(
            (
                remote.max_seq_calls,
                remote.meta_uploads,
                remote.bin_uploads
            ),
            (1, 0, 0)
        );
        assert_eq!(
            t.durable.lock().unwrap().as_ref().unwrap().candidates.len(),
            MAX_CANDIDATES
        );
    }
}

#[tokio::test]
async fn retry_checks_later_owned_slots_and_failed_probes_before_sending() {
    for owned in [false, true] {
        let (t, mut j, key, _, _, mut delay) = setup();
        let mut r = record();
        let mut later = at_seq(2, 2);
        later.role = Role::History;
        r.candidates.push(later.clone());
        let foreign = foreign(&t, &r);
        if owned {
            reparent_candidate(&mut later, foreign, &key);
            r.candidates[1] = later.clone();
            t.remote.lock().unwrap().roots.insert(2, later.root.clone());
        } else {
            t.remote.lock().unwrap().fail_probe_at = Some(2);
        }
        *t.durable.lock().unwrap() = Some(r.clone());
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        if owned {
            assert!(matches!(out.outcome, PublicationOutcome::Landed(done) if done.id == later.id));
        } else {
            assert_eq!(out.outcome, PublicationOutcome::Unresolved);
        }
        assert_eq!(t.remote.lock().unwrap().probes, 2);
        assert!(t.remote.lock().unwrap().sends.is_empty());
    }
}

#[tokio::test]
async fn exact_retry_is_blocked_by_an_empty_retired_slot_above_the_head() {
    for seq in [2, 3] {
        let (t, mut j, _, _, _, mut delay) = setup();
        let mut r = record();
        let mut retired = at_seq(2, seq);
        retired.role = Role::Retired;
        retired.request = RequestIdentity {
            epoch: [2; 16],
            operation: [2; 16],
        };
        r.candidates.push(retired);
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        assert_eq!(out.outcome, PublicationOutcome::Unresolved);
        assert!(t.remote.lock().unwrap().sends.is_empty());
        assert_eq!(t.remote.lock().unwrap().max_seq_calls, 1);
    }
}

#[tokio::test]
async fn later_refusal_service_and_invalid_answers_keep_the_original_retry() {
    for plan in [
        Plan::Reply(PublishResponse::Refused(crate::PublishRefusal::NotEnrolled)),
        Plan::Reply(PublishResponse::RateLimited { retry_after: None }),
        Plan::Reply(PublishResponse::ServiceUnavailable(
            ServiceReason::EnrollmentUnavailable,
        )),
        Plan::Reply(PublishResponse::ServiceUnavailable(
            ServiceReason::Unavailable,
        )),
        Plan::Reply(PublishResponse::Internal),
        Plan::Invalid,
    ] {
        let (t, mut j, _, _, _, mut delay) = setup();
        let r = record();
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        t.remote
            .lock()
            .unwrap()
            .plans
            .extend([plan, Plan::LostReply]);
        resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        t.remote.lock().unwrap().plans.clear();
        t.remote.lock().unwrap().plans.push_back(Plan::LostReply);
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        assert_eq!(out.outcome, PublicationOutcome::Pending);
        let remote = t.remote.lock().unwrap();
        assert!(remote.sends.iter().all(|s| s == &remote.sends[0]));
        assert_eq!(remote.max_seq_calls, remote.probes);
        assert_eq!(
            t.durable.lock().unwrap().as_ref().unwrap().candidates.len(),
            1
        );
    }
}

#[tokio::test]
async fn witnessed_foreign_open_stops_after_one_durable_send() {
    for open in [false, true] {
        let (t, mut j, _, _, _, mut delay) = setup();
        let r = record();
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        t.remote
            .lock()
            .unwrap()
            .plans
            .extend((0..8).map(|_| Plan::Wire(wire_open(&r, open))));
        for invocation in 0..2 {
            let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
                .await
                .unwrap();
            assert_eq!(out.outcome, PublicationOutcome::Pending);
            assert_eq!(
                out.diagnostic.as_deref(),
                Some("open entry under foreign occupancy: possible wedge, repaired out of band")
            );
            assert_eq!(t.remote.lock().unwrap().sends.len(), invocation + 1);
            let durable = t.durable.lock().unwrap().clone().unwrap();
            assert_eq!(durable.phase, Phase::Ready);
            assert_eq!(
                j.cuts,
                5 * (invocation + 1),
                "answer accounting and destination must save one successor"
            );
            assert_eq!(
                durable.generation,
                r.generation + 5 * u64::try_from(invocation + 1).unwrap()
            );
            assert_eq!(
                durable.last_response.as_ref().unwrap().attempt,
                durable.candidates[0].evidence.started
            );
            assert_eq!(
                durable.last_response.as_ref().unwrap().answer,
                authority_answer::encode(wire_open(&r, open)).unwrap()
            );
            assert!(durable.candidates[0].evidence.decision_seen);
            assert_eq!(durable.candidates[0].root, r.candidates[0].root);
            assert!(delay.waits.is_empty());
        }
    }
}

#[tokio::test]
async fn bound_open_activates_history_before_the_next_exact_send() {
    let (t, mut j, _, _, _, mut delay) = setup();
    let mut r = record();
    let mut history = candidate(2, 1, root_bytes(2));
    history.role = Role::History;
    history.evidence.started = 3;
    history.evidence.answer(2, false, true).unwrap();
    r.candidates.push(history.clone());
    *t.durable.lock().unwrap() = Some(r.clone());
    foreign(&t, &r);
    t.remote.lock().unwrap().plans.extend([
        Plan::Wire(PublishAnswer::OperationBound(Bound::Open {
            position: Position {
                epoch: Epoch::from_bytes([1; 16]),
                entry_seq: 91,
            },
            candidate_id: history.id,
        })),
        Plan::LostReply,
    ]);
    let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
        .await
        .unwrap();
    assert_eq!(out.outcome, PublicationOutcome::Pending);
    let remote = t.remote.lock().unwrap();
    assert_eq!(remote.sends[0].3, r.candidates[0].root);
    assert_eq!(remote.sends[1].3, history.root);
    assert_eq!(remote.attempts, vec![2, 4]);
    let durable = t.durable.lock().unwrap().clone().unwrap();
    let active = durable
        .candidates
        .iter()
        .find(|c| c.role == Role::Active)
        .unwrap();
    assert_eq!(active.evidence.last_answered_attempt, 2);
    assert!(active.evidence.decision_seen);
    assert_eq!(
        active.evidence.proved_no_write,
        history.evidence.proved_no_write
    );
}

#[tokio::test]
async fn bound_landing_cannot_overrule_verified_foreign_occupancy() {
    let (t, mut j, _, _, _, mut delay) = setup();
    let mut r = record();
    let mut history = candidate(2, 1, root_bytes(2));
    history.role = Role::History;
    history.evidence.answer(1, false, true).unwrap();
    r.candidates.push(history.clone());
    *t.durable.lock().unwrap() = Some(r.clone());
    foreign(&t, &r);
    t.remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::Wire(PublishAnswer::OperationBound(Bound::Landed(
            Receipt {
                position: Position {
                    epoch: Epoch::from_bytes([1; 16]),
                    entry_seq: 91,
                },
                root_seq: history.seq,
                stored_id: history.id,
            },
        ))));
    let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
        .await
        .unwrap();
    assert_eq!(out.outcome, PublicationOutcome::BackendError);
    let saved = t.durable.lock().unwrap().clone().unwrap();
    assert_eq!(saved.phase, Phase::Ready);
    assert_eq!(candidate_shape(&saved), candidate_shape(&r));
    assert!(saved.last_response.is_none());
    assert_eq!(t.remote.lock().unwrap().sends.len(), 1);
}

#[tokio::test]
async fn forward_stale_releases_unanswered_current_twins_atomically() {
    let (t, mut j, _, _, _, mut delay) = setup();
    let mut r = record();
    r.candidates[0].evidence.started = 3;
    let mut twin = r.candidates[0].clone();
    twin.number = 2;
    twin.role = Role::History;
    r.candidates.push(twin);
    let mut other = candidate(3, 1, root_bytes(3));
    other.role = Role::History;
    r.candidates.push(other.clone());
    *t.durable.lock().unwrap() = Some(r.clone());
    let id = foreign(&t, &r);
    t.remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
            1, id,
        ))))));
    resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
        .await
        .unwrap();
    let durable = t.durable.lock().unwrap().clone().unwrap();
    assert_eq!(durable.candidates, vec![other]);
    assert_eq!(durable.current, r.current);
    assert_eq!(durable.frozen, r.frozen);
    assert_eq!(durable.phase, Phase::Rebase);
    assert!(durable.last_response.is_none());
    let bytes = retained_submission::encode(&durable).unwrap();
    assert_eq!(retained_submission::decode(&bytes).unwrap(), durable);
    assert_eq!(t.remote.lock().unwrap().sends.len(), 1);
}

/// Only a verified, forward-consistent stale head can release an exact retry.
#[tokio::test]
async fn stale_release_requires_a_witness_and_forward_consistent_head() {
    for head_case in 0..5 {
        let (t, mut j, _, _, _, mut delay) = setup();
        let mut r = record();
        r.candidates = vec![at_seq(1, 2)];
        freeze_first_candidate(&mut r);
        *t.durable.lock().unwrap() = Some(r.clone());
        let id = if head_case == 4 {
            GrainId::of(b"foreign")
        } else {
            foreign(&t, &r)
        };
        let forward = (head_case == 3).then(|| linked_root(3, Some(id), 3));
        let head = Head::new(match head_case {
            // The answer lacks a claimed occupant to verify.
            0 => None,
            // An older head cannot establish loss at the candidate slot.
            1 => Some((1, id)),
            // The ID contradicts the occupant already verified at version 2.
            2 => Some((2, GrainId::of(b"different occupant"))),
            // A verified successor extends the observed occupant.
            3 => forward.as_ref().map(|bytes| (3, GrainId::of(bytes))),
            // This head was never present in the store.
            _ => Some((2, id)),
        });
        {
            let mut remote = t.remote.lock().unwrap();
            if let Some(bytes) = forward {
                remote.roots_on_send.push((3, bytes));
            }
            remote
                .plans
                .push_back(Plan::Wire(PublishAnswer::StaleBase(head)));
        }
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        let durable = t.durable.lock().unwrap().clone().unwrap();
        assert_eq!(
            durable.candidates.is_empty(),
            head_case == 3,
            "case={head_case}"
        );
        if head_case < 3 {
            assert_eq!(
                out.outcome,
                if head_case == 1 {
                    PublicationOutcome::Unresolved
                } else {
                    PublicationOutcome::BackendError
                },
                "case={head_case}"
            );
            if head_case == 1 {
                assert_eq!(
                    durable.phase,
                    Phase::Unresolved(Probe {
                        cycle: 5,
                        seq: 2,
                        reason: ProbeReason::ContentUnavailable,
                    }),
                    "case={head_case}"
                );
                assert!(durable.last_response.is_some(), "case={head_case}");
            } else {
                assert_eq!(durable.phase, Phase::Ready, "case={head_case}");
                assert!(durable.last_response.is_none(), "case={head_case}");
            }
            assert!(t.remote.lock().unwrap().max_seq_calls >= 1);
        }
    }
}

#[tokio::test]
async fn witnessed_lost_rejects_conflicting_occupants_before_owned_compare() {
    for owned in [false, true] {
        let (t, mut j, _, _, _, mut delay) = setup();
        let mut r = record();
        let mut history = candidate(2, 1, root_bytes(2));
        history.role = Role::History;
        let occupant = if owned {
            history.id
        } else {
            GrainId::of(b"another foreign root")
        };
        r.candidates.push(history);
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        t.remote
            .lock()
            .unwrap()
            .plans
            .push_back(Plan::Reply(lost_answer(&r, 1, occupant)));
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        assert_eq!(
            out.outcome,
            PublicationOutcome::BackendError,
            "owned={owned}"
        );
        assert_eq!(
            out.diagnostic.as_deref(),
            Some("lost occupant contradicts foreign occupancy")
        );
        let durable = t.durable.lock().unwrap().clone().unwrap();
        assert_eq!(durable.phase, Phase::Ready);
        assert_eq!(durable.candidates.len(), r.candidates.len());
        assert!(durable.last_response.is_none());
        assert_eq!(t.remote.lock().unwrap().sends.len(), 1);
    }
}

#[tokio::test]
async fn witnessed_stale_rejects_conflicting_same_slot_heads_before_owned_compare() {
    for case in 0..4 {
        let (t, mut j, key, _, _, mut delay) = setup();
        let mut r = record();
        let mut history = at_seq(2, if case == 3 { 2 } else { 1 });
        history.role = Role::History;
        let foreign = foreign(&t, &r);
        if case == 3 {
            reparent_candidate(&mut history, foreign, &key);
        }
        let head = match case {
            0 => (1, r.candidates[0].id),
            1 | 3 => (history.seq, history.id),
            _ => (1, GrainId::of(b"another foreign root")),
        };
        r.candidates.push(history.clone());
        *t.durable.lock().unwrap() = Some(r.clone());
        {
            let mut remote = t.remote.lock().unwrap();
            if case == 3 {
                remote.roots_on_send.push((2, history.root.clone()));
            }
            remote
                .plans
                .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some(head)))));
        }
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        let durable = t.durable.lock().unwrap().clone().unwrap();
        if case == 3 {
            assert!(matches!(out.outcome, PublicationOutcome::Landed(c) if c.id == history.id));
        } else {
            assert_eq!(out.outcome, PublicationOutcome::BackendError, "case={case}");
            assert_eq!(
                out.diagnostic.as_deref(),
                Some("stale head contradicts foreign occupancy")
            );
            assert_eq!(durable.phase, Phase::Ready);
            assert_eq!(durable.candidates.len(), r.candidates.len());
            assert!(durable.last_response.is_none());
        }
        assert_eq!(t.remote.lock().unwrap().sends.len(), 1);
    }
}

#[tokio::test]
async fn rejected_decision_answers_block_later_stale_release() {
    for case in 0..4 {
        let (t, mut j, _, _, _, mut delay) = setup();
        let r = record();
        let c = &r.candidates[0];
        let position = Position {
            epoch: Epoch::from_bytes(c.request.epoch),
            entry_seq: 91,
        };
        let unknown = OwnedCandidate::new(r.volume.as_str(), root_bytes(99).into()).unwrap();
        let owned = OwnedCandidate::new(r.volume.as_str(), c.root.clone().into()).unwrap();
        let req = PublishRequest::new(
            r.volume.as_str(),
            position.epoch,
            &c.request.operation,
            owned.clone(),
            vec![owned, unknown.clone()],
        )
        .unwrap();
        let receipt = Receipt {
            position,
            root_seq: c.seq,
            stored_id: if case < 2 { c.id } else { unknown.id() },
        };
        let (status, token, wire) = match case {
            0 => (
                200,
                None,
                PublishAnswer::Landed {
                    receipt,
                    head: None,
                },
            ),
            1 => (
                200,
                None,
                PublishAnswer::Lost {
                    position,
                    candidate_id: c.id,
                    occupant: unknown.id(),
                    head: None,
                },
            ),
            2 => (
                409,
                Some("operation-bound"),
                PublishAnswer::OperationBound(Bound::Open {
                    position,
                    candidate_id: unknown.id(),
                }),
            ),
            _ => (
                409,
                Some("operation-bound"),
                PublishAnswer::OperationBound(Bound::Landed(receipt)),
            ),
        };
        let answer = validate_publish_answer(
            &req,
            status,
            token,
            &authority_answer::encode(wire).unwrap(),
        )
        .unwrap();
        *t.durable.lock().unwrap() = Some(r.clone());
        let id = foreign(&t, &r);
        t.remote
            .lock()
            .unwrap()
            .plans
            .push_back(Plan::Reply(answer));
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        assert_eq!(out.outcome, PublicationOutcome::BackendError, "case={case}");
        let durable = t.durable.lock().unwrap().clone().unwrap();
        assert!(durable.candidates[0].evidence.decision_seen, "case={case}");
        assert!(!durable.candidates[0].evidence.never_decided());
        assert_eq!(durable.candidates[0].evidence.last_answered_attempt, 2);
        assert_eq!(durable.candidates[0].evidence.proved_no_write, 0);
        t.remote
            .lock()
            .unwrap()
            .plans
            .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
                c.seq, id,
            ))))));
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        assert_eq!(
            out.outcome,
            PublicationOutcome::BackendError,
            "later stale case={case}"
        );
        assert_eq!(
            t.durable.lock().unwrap().as_ref().unwrap().candidates.len(),
            1
        );
    }
}

#[tokio::test]
async fn non_retry_stale_rebases_with_decided_candidate_as_uncertain_history() {
    let (t, mut j, key, keys, mut entropy, mut delay) = setup();
    let tree = j.tree();
    t.remote.lock().unwrap().plans.push_back(Plan::LostReply);
    begin_publication(
        parts(
            &t,
            &mut j,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(1),
            &mut delay,
        ),
        record().scope,
        record().volume,
        tree,
        Policy::default(),
    )
    .await
    .unwrap();
    let mut r = t.durable.lock().unwrap().clone().unwrap();
    // A second-root candidate does not extend the empty chain.
    let mut doc = root::decode_root(&r.candidates[0].root).unwrap();
    doc.seq = 2;
    doc.parent = Some(GrainId::of(b"parent"));
    resign_candidate(&mut r.candidates[0], doc, &key);
    r.candidates[0].evidence.decision_seen = true;
    retained_submission::validate(&r).unwrap();
    let original = r.candidates[0].clone();
    *t.durable.lock().unwrap() = Some(r.clone());
    t.remote.lock().unwrap().plans.extend([
        Plan::Wire(PublishAnswer::StaleBase(Head::new(None))),
        Plan::LostReply,
    ]);
    let out = resume_as_commit(
        parts(
            &t,
            &mut j,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(2),
            &mut delay,
        ),
        &handle(&r),
        RecoveryIntent::Continue,
    )
    .await;
    assert_eq!(out.outcome, PublicationOutcome::Pending);
    assert!(out.uncertain);
    let durable = t.durable.lock().unwrap().clone().unwrap();
    let history = durable
        .candidates
        .iter()
        .find(|c| c.id == original.id)
        .unwrap();
    assert_eq!(history.role, Role::History);
    assert!(history.evidence.decision_seen);
    assert_eq!(history.root, original.root);
    assert_eq!(durable.current, r.current);
    let remote = t.remote.lock().unwrap();
    assert_ne!(remote.sends[1].3, remote.sends[2].3);
}

#[tokio::test]
async fn retry_stale_rejects_prior_decision_evidence() {
    let (t, mut j, _, _, _, mut delay) = setup();
    let mut r = record();
    r.candidates[0].evidence.decision_seen = true;
    *t.durable.lock().unwrap() = Some(r.clone());
    let id = foreign(&t, &r);
    t.remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
            1, id,
        ))))));
    let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
        .await
        .unwrap();
    assert_eq!(out.outcome, PublicationOutcome::BackendError);
    assert_eq!(
        out.diagnostic.as_deref(),
        Some("stale answer contradicts decision evidence")
    );
    let durable = t.durable.lock().unwrap().clone().unwrap();
    assert_eq!(durable.phase, Phase::Ready);
    assert_eq!(durable.candidates.len(), 1);
    assert!(durable.candidates[0].evidence.decision_seen);
}

#[tokio::test]
async fn exclusion_matrix_keeps_earlier_uncertainty_without_stale_proof() {
    let r = record();
    for plan in [
        Plan::Reply(PublishResponse::Refused(crate::PublishRefusal::NotEnrolled)),
        Plan::Reply(PublishResponse::RateLimited { retry_after: None }),
        Plan::Reply(PublishResponse::ServiceUnavailable(
            ServiceReason::EnrollmentUnavailable,
        )),
        Plan::Reply(PublishResponse::ServiceUnavailable(
            ServiceReason::Unavailable,
        )),
        Plan::Reply(PublishResponse::Internal),
        Plan::Wire(PublishAnswer::NotDecided {
            position: Position {
                epoch: Epoch::from_bytes([1; 16]),
                entry_seq: 91,
            },
            candidate_id: r.candidates[0].id,
        }),
        Plan::Wire(PublishAnswer::VolumeDamaged),
        mismatch(2),
        Plan::Invalid,
        Plan::LostReply,
    ] {
        let (t, mut j, _, _, _, mut delay) = setup();
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        t.remote.lock().unwrap().fail_probe_at = Some(2);
        t.remote
            .lock()
            .unwrap()
            .plans
            .extend([plan, Plan::LostReply]);
        resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        let durable = t.durable.lock().unwrap().clone().unwrap();
        assert!(
            durable
                .candidates
                .iter()
                .any(|c| c.id == r.candidates[0].id)
        );
        assert_eq!(durable.frozen, r.frozen);
    }
}

#[tokio::test]
async fn decision_seen_or_direct_landed_contradictions_retain_the_tuple() {
    for twin in [false, true] {
        for stale in [false, true] {
            let (t, mut j, _, _, _, mut delay) = setup();
            let mut r = record();
            if stale {
                if twin {
                    let mut c = r.candidates[0].clone();
                    c.number = 2;
                    c.role = Role::History;
                    c.evidence.decision_seen = true;
                    r.candidates.push(c);
                } else {
                    r.candidates[0].evidence.decision_seen = true;
                }
            }
            *t.durable.lock().unwrap() = Some(r.clone());
            let id = foreign(&t, &r);
            t.remote
                .lock()
                .unwrap()
                .plans
                .push_back(Plan::Wire(if stale {
                    PublishAnswer::StaleBase(Head::new(Some((1, id))))
                } else {
                    PublishAnswer::Landed {
                        receipt: Receipt {
                            position: Position {
                                epoch: Epoch::from_bytes([1; 16]),
                                entry_seq: 91,
                            },
                            root_seq: 1,
                            stored_id: r.candidates[0].id,
                        },
                        head: None,
                    }
                }));
            let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
                .await
                .unwrap();
            assert_eq!(out.outcome, PublicationOutcome::BackendError);
            let durable = t.durable.lock().unwrap().clone().unwrap();
            assert_eq!(durable.candidates.len(), r.candidates.len());
            assert_eq!(durable.phase, Phase::Ready);
            assert_eq!(durable.candidates[0].evidence.proved_no_write, 0);
            assert!(durable.last_response.is_none());
        }
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one row pins every foreign-witness transition and the shared retry cadence"
)]
async fn verified_foreign_occupancy_keeps_live_retry_contracts() {
    let mut cases = 0;
    {
        let (t, mut j, key, keys, mut entropy, mut delay) = setup();
        let mut r = record();
        r.candidates[0].evidence.answer(1, true, false).unwrap();
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        let out = resume_exact_publication(
            parts(
                &t,
                &mut j,
                &key,
                &keys,
                &mut entropy,
                &FixedClock(2),
                &mut delay,
            ),
            &handle(&r),
            RecoveryIntent::Continue,
        )
        .await
        .unwrap();
        let durable = t.durable.lock().unwrap().clone().unwrap();
        assert_eq!(
            (
                out.outcome,
                durable.candidates.len(),
                durable.phase,
                t.remote.lock().unwrap().sends.len(),
            ),
            (PublicationOutcome::Unresolved, 1, Phase::Rebase, 0),
            "never-decided foreign occupancy must rebase without a retry"
        );
        cases += 1;
    }
    {
        let (t, mut j, _, _, _, mut delay) = setup();
        let r = record();
        *t.durable.lock().unwrap() = Some(r.clone());
        let occupant = foreign(&t, &r);
        t.remote
            .lock()
            .unwrap()
            .plans
            .push_back(Plan::Reply(lost_answer(&r, 1, occupant)));
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        let durable = t.durable.lock().unwrap().clone().unwrap();
        assert_eq!(
            (
                out.outcome,
                durable.candidates.len(),
                durable.phase,
                t.remote.lock().unwrap().sends.len(),
            ),
            (PublicationOutcome::Unresolved, 0, Phase::Rebase, 1),
            "possibly-written occupancy must retry once and matching Lost must prune/rebase"
        );
        cases += 1;
    }
    for open in [false, true] {
        let (t, mut j, _, _, _, mut delay) = setup();
        let r = record();
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        t.remote
            .lock()
            .unwrap()
            .plans
            .push_back(Plan::Wire(wire_open(&r, open)));
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        assert_eq!(
            (
                out.outcome,
                out.diagnostic.as_deref(),
                t.durable.lock().unwrap().as_ref().unwrap().phase.clone(),
                t.remote.lock().unwrap().sends.len(),
            ),
            (
                PublicationOutcome::Pending,
                Some("open entry under foreign occupancy: possible wedge, repaired out of band"),
                Phase::Ready,
                1,
            ),
            "open={open}: Accepted/Open must keep the existing wedge ending"
        );
        cases += 1;
    }
    {
        let (t, mut j, _, _, _, mut delay) = setup();
        let r = record();
        let c = r.candidates[0].clone();
        *t.durable.lock().unwrap() = Some(r.clone());
        foreign(&t, &r);
        t.remote
            .lock()
            .unwrap()
            .plans
            .push_back(Plan::Wire(PublishAnswer::Landed {
                receipt: Receipt {
                    position: Position {
                        epoch: Epoch::from_bytes(c.request.epoch),
                        entry_seq: 91,
                    },
                    root_seq: c.seq,
                    stored_id: c.id,
                },
                head: None,
            }));
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
            .await
            .unwrap();
        assert_eq!(
            (
                out.outcome,
                out.diagnostic.as_deref(),
                t.durable.lock().unwrap().as_ref().unwrap().phase.clone(),
                t.remote.lock().unwrap().sends.len(),
            ),
            (
                PublicationOutcome::BackendError,
                Some("landed receipt contradicts foreign occupancy"),
                Phase::Ready,
                1,
            )
        );
        cases += 1;
    }
    let (t, mut j, _, _, _, mut delay) = setup();
    let r = record();
    *t.durable.lock().unwrap() = Some(r.clone());
    foreign(&t, &r);
    t.remote
        .lock()
        .unwrap()
        .plans
        .extend((0..8).map(|_| Plan::Reply(PublishResponse::RateLimited { retry_after: None })));
    let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay)
        .await
        .unwrap();
    assert_eq!(out.outcome, PublicationOutcome::Pending);
    let remote = t.remote.lock().unwrap();
    assert_eq!(remote.sends.len(), 8);
    assert_eq!(remote.probes, 8);
    assert!(remote.sends.iter().all(|s| s == &remote.sends[0]));
    assert_eq!(remote.attempts, (2..=9).collect::<Vec<_>>());
    assert_eq!(
        (
            remote.max_seq_calls,
            remote.meta_uploads,
            remote.bin_uploads
        ),
        (8, 0, 0)
    );
    assert_eq!(delay.waits.len(), 7);
    assert_eq!(delay.waits.last(), Some(&std::time::Duration::from_secs(5)));
    assert!(
        delay
            .waits
            .iter()
            .all(|d| *d <= std::time::Duration::from_secs(5))
    );
    cases += 1;
    assert_eq!(cases, 6);
}

#[tokio::test]
async fn retry_journal_failures_stop_before_further_work_and_keep_unsaved_release() {
    for cut in [2, 4, 5] {
        let (t, mut j, _, _, _, mut delay) = setup();
        let r = record();
        *t.durable.lock().unwrap() = Some(r.clone());
        let id = foreign(&t, &r);
        t.remote
            .lock()
            .unwrap()
            .plans
            .push_back(Plan::Wire(PublishAnswer::StaleBase(Head::new(Some((
                1, id,
            ))))));
        j.fail_at = Some(cut);
        let out = resume(&t, &mut j, &r, RecoveryIntent::Continue, &mut delay).await;
        assert!(matches!(out, Err(RecoveryError::Journal(_))));
        assert!(j.poisoned);
        let durable = t.durable.lock().unwrap().clone().unwrap();
        assert_eq!(
            durable.candidates,
            if cut == 5 {
                let mut c = r.candidates[0].clone();
                c.evidence.started = 2;
                vec![c]
            } else {
                r.candidates.clone()
            }
        );
        assert_eq!(t.remote.lock().unwrap().sends.len(), usize::from(cut == 5));
        assert_eq!(
            t.remote.lock().unwrap().max_seq_calls,
            usize::from(cut >= 4) + usize::from(cut == 5)
        );
    }
}

#[tokio::test]
async fn repeated_lost_and_undecided_races_release_without_catalogue_growth() {
    for accepted in [false, true] {
        let (t, mut j, key, keys, mut entropy, mut delay) = setup();
        let tree = j.tree();
        let rounds = MAX_CANDIDATES + 2;
        t.remote.lock().unwrap().plans.extend((0..rounds).map(|_| {
            if accepted {
                Plan::LostContestAndLose
            } else {
                Plan::StaleContestAndLose
            }
        }));
        let mut out = begin_publication(
            parts(
                &t,
                &mut j,
                &key,
                &keys,
                &mut entropy,
                &FixedClock(1),
                &mut delay,
            ),
            record().scope,
            record().volume,
            tree,
            Policy::default(),
        )
        .await
        .unwrap();
        let current = t.durable.lock().unwrap().as_ref().unwrap().current;
        for round in 0..rounds {
            assert_eq!(out.outcome, PublicationOutcome::Pending);
            let durable = t.durable.lock().unwrap().clone().unwrap();
            assert_eq!(durable.candidates.len(), 1, "round={round}");
            assert_eq!(durable.current, current);
            t.remote.lock().unwrap().plans.push_front(Plan::LostReply);
            let interrupted = resume_as_commit(
                parts(
                    &t,
                    &mut j,
                    &key,
                    &keys,
                    &mut entropy,
                    &FixedClock(1),
                    &mut delay,
                ),
                &out.handle,
                RecoveryIntent::Continue,
            )
            .await;
            assert_eq!(interrupted.outcome, PublicationOutcome::Pending);
            let retried = t.durable.lock().unwrap().clone().unwrap();
            assert_eq!(retried.candidates.len(), 1);
            assert_eq!(retried.candidates[0].root, durable.candidates[0].root);
            assert_eq!(retried.candidates[0].request, durable.candidates[0].request);
            assert_eq!(retried.candidates[0].evidence.started, 2);
            if round + 1 == rounds {
                t.remote.lock().unwrap().plans.push_back(Plan::Land);
            }
            out = resume_as_commit(
                parts(
                    &t,
                    &mut j,
                    &key,
                    &keys,
                    &mut entropy,
                    &FixedClock(i64::try_from(round + 2).unwrap()),
                    &mut delay,
                ),
                &out.handle,
                RecoveryIntent::Continue,
            )
            .await;
        }
        assert!(matches!(out.outcome, PublicationOutcome::Landed(_)));
        assert_eq!(t.remote.lock().unwrap().sends.len(), rounds * 3 + 1);
    }
}
