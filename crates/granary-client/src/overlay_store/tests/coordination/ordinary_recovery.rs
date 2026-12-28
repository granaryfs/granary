// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_core::overlay_ownership as ownership;

/// Uses the selected cut among multiple retained markers and reads the clean journal once.
#[test]
fn clean_history_checks_the_selected_marker_in_one_journal_read() {
    let (scratch, io, mut client, mut authority) = serving();
    let prepared = root(client.writer_uuid(), 2);
    let selected = client
        .prepare_registration(&prepared, vec![], &Tick(10), |_, _| true)
        .unwrap();
    client.dispatch(&selected, &Tick(10)).unwrap();
    assert_eq!(authority.send(&selected).status, 200);
    let later = client
        .prepare_registration(&prepared, vec![], &Tick(11), |_, _| true)
        .unwrap();
    client.dispatch(&later, &Tick(11)).unwrap();
    let mut later = client
        .snapshot()
        .pending
        .iter()
        .find(|request| request.body == later.bytes())
        .unwrap()
        .clone();
    let receipt = authority.row.unwrap();
    let takeover = client
        .prepare_succession_from_row(
            &intent::ReadbackRow {
                writer: receipt.writer,
                epoch: receipt.epoch,
                generation: receipt.generation,
                root: &authority.root,
            },
            &Tick(12),
            |_, _| true,
        )
        .unwrap();
    exchange(&mut client, &mut authority, &takeover, 12).unwrap();
    let journal = io.recovered_bytes("journal").unwrap();
    let scan = codec::scan_journal(&journal).unwrap();
    let prefix = ownership::JournalPrefix {
        through_seq: scan.state.next_seq() - 1,
        prefix_digest: scan.state.prefix_digest(),
    };
    let mut wrong = prefix;
    wrong.prefix_digest[0] ^= 1;
    later.terminal = true;
    later.journal_prefix = Some(wrong);
    drop(client);
    io.mutate_recovered("ownership", |bytes| {
        let mut carrier = ownership::decode(bytes).unwrap();
        carrier.pending.retain(|request| request.body != later.body);
        let selected = carrier
            .pending
            .iter_mut()
            .find(|request| request.body == selected.bytes())
            .unwrap();
        assert!(selected.terminal && !selected.answered);
        selected.journal_prefix = Some(prefix);
        carrier.pending.push(later);
        *bytes = ownership::encode(&carrier).unwrap();
    });
    io.crash();
    let mut client = start(&scratch, &io, 30);
    assert_eq!(
        client.snapshot().pending.last().unwrap().journal_prefix,
        Some(wrong)
    );
    let from = io.0.lock().unwrap().trace.len();
    let result = client.check_clean_selected_history();
    assert_eq!(result, Ok(Some(scan.header)));
    assert_eq!(
        io.0.lock().unwrap().trace[from..]
            .iter()
            .filter(|(op, path)| op == "read" && path.ends_with("journal"))
            .count(),
        1,
        "clean admission and the selected digest share one journal read"
    );
}

#[test]
fn accepted_initial_register_from_released_receipt_remains_recoverable() {
    let scratch = Scratch::new();
    let io = SimIo::default();
    let mut client = start(&scratch, &io, 10);
    let mut authority = Authority::default();
    acquire(&mut client, &mut authority);
    open(&mut client, &io);
    let pending = client
        .prepare_registration(&root(client.writer_uuid(), 1), vec![], &Tick(10), |_, _| {
            true
        })
        .unwrap();
    client.dispatch(&pending, &Tick(10)).unwrap();
    assert_eq!(authority.send(&pending).status, 200);
    assert_eq!(
        intent::decode_receipt(&client.snapshot().current)
            .unwrap()
            .state,
        ReceiptState::Released
    );
    assert_ne!(
        client.recovery_rule().unwrap(),
        crate::RecoveryRule::Nothing
    );
    let recorded = authority.row.unwrap();
    let row = intent::ReadbackRow {
        writer: recorded.writer,
        epoch: recorded.epoch,
        generation: recorded.generation,
        root: &authority.root,
    };
    let takeover = client
        .prepare_succession_from_row(&row, &Tick(11), |_, _| true)
        .unwrap();
    assert!(matches!(
        intent::decode_ownership(takeover.bytes()).unwrap().mode,
        OwnershipMode::Takeover { generation, .. } if generation == recorded.generation
    ));
    exchange(&mut client, &mut authority, &takeover, 11).unwrap();
    assert_eq!(
        client.recovery_rule().unwrap(),
        crate::RecoveryRule::Classify
    );
}

#[test]
fn accepted_pending_row_selects_exact_root_without_promoting_current() {
    let (_scratch, _io, mut client, mut authority) = serving();
    let before = client.snapshot().current.clone();
    let old_root = client.snapshot().root.clone();
    let pending_root = root(client.writer_uuid(), 2);
    let pending = client
        .prepare_registration(&pending_root, vec![], &Tick(10), |_, _| true)
        .unwrap();
    client.dispatch(&pending, &Tick(10)).unwrap();
    let accepted = authority.send(&pending);
    assert_eq!(accepted.status, 200);
    let recorded = authority.row.unwrap();
    let row = intent::ReadbackRow {
        writer: recorded.writer,
        epoch: recorded.epoch,
        generation: recorded.generation,
        root: &authority.root,
    };

    let takeover = client
        .prepare_succession_from_row(&row, &Tick(11), |_, _| true)
        .unwrap();
    let selected = intent::decode_ownership(takeover.bytes()).unwrap();
    assert!(matches!(
        selected.mode,
        OwnershipMode::Takeover {
            expected_epoch,
            generation,
            state: ReceiptState::Live { prepared_root_id },
            ..
        } if expected_epoch == recorded.epoch
            && generation == recorded.generation
            && prepared_root_id == GrainId::of(&pending_root)
    ));
    assert_eq!(client.snapshot().current, before);
    assert_eq!(client.snapshot().root, old_root);
    assert_eq!(client.snapshot().selected_root, pending_root);
    assert!(
        !client
            .snapshot()
            .pending
            .iter()
            .find(|p| p.body == pending.bytes())
            .unwrap()
            .terminal
    );

    exchange(&mut client, &mut authority, &takeover, 11).unwrap();
    assert_eq!(client.snapshot().root, pending_root);
    assert!(client.has_selected_ordinary_recovery_evidence());
    assert!(client.snapshot().pending.iter().any(|p| {
        p.body == pending.bytes() && p.terminal && !p.answered && p.context.is_empty()
    }));
    let promoted = intent::decode_receipt(&client.snapshot().current).unwrap();
    assert_eq!(promoted.generation, recorded.generation);
    assert!(promoted.epoch > recorded.epoch);
    assert_eq!(promoted.instance, selected.instance);
    assert!(
        client
            .retained_requests()
            .iter()
            .all(|r| r.bytes() != pending.bytes())
    );
    client.clear_selected_ordinary_recovery_evidence().unwrap();
    assert!(!client.has_selected_ordinary_recovery_evidence());
}

#[test]
fn takeover_retains_only_the_exact_selected_ordinary_register() {
    let (_scratch, _io, mut client, mut authority) = serving();
    let prepared = root(client.writer_uuid(), 2);
    let lower = client
        .prepare_registration(&prepared, vec![], &Tick(10), |_, _| true)
        .unwrap();
    client.dispatch(&lower, &Tick(10)).unwrap();
    let higher = client
        .prepare_registration(&prepared, vec![], &Tick(11), |_, _| true)
        .unwrap();
    client.dispatch(&higher, &Tick(11)).unwrap();
    let answer = authority.send(&higher);
    assert_eq!(answer.status, 200);
    let row = authority.row.unwrap();
    let takeover = client
        .prepare_succession_from_row(
            &intent::ReadbackRow {
                writer: row.writer,
                epoch: row.epoch,
                generation: row.generation,
                root: &authority.root,
            },
            &Tick(12),
            |_, _| true,
        )
        .unwrap();
    client.dispatch(&takeover, &Tick(12)).unwrap();
    let grant = authority.send(&takeover);
    client
        .complete(
            &takeover,
            Ok(&grant),
            &Tick(13),
            &mut SeededRng::new(2),
            0,
            None,
        )
        .unwrap();
    assert!(
        client
            .snapshot()
            .pending
            .iter()
            .any(|p| p.body == higher.bytes())
    );
    assert!(
        client
            .snapshot()
            .pending
            .iter()
            .all(|p| p.body != lower.bytes()),
        "an unselected old-epoch Register must not occupy a marker slot"
    );
}

#[test]
fn failed_reopened_capture_prunes_unselected_terminal_register() {
    let (_scratch, _io, mut client, mut authority) = serving();
    let prepared = root(client.writer_uuid(), 2);
    let lower = client
        .prepare_registration(&prepared, vec![1; 24], &Tick(10), |_, _| true)
        .unwrap();
    client.dispatch(&lower, &Tick(10)).unwrap();
    let higher = client
        .prepare_registration(&prepared, vec![], &Tick(11), |_, _| true)
        .unwrap();
    client.dispatch(&higher, &Tick(11)).unwrap();
    assert_eq!(authority.send(&higher).status, 200);
    let row = authority.row.unwrap();
    let takeover = client
        .prepare_succession_from_row(
            &intent::ReadbackRow {
                writer: row.writer,
                epoch: row.epoch,
                generation: row.generation,
                root: &authority.root,
            },
            &Tick(12),
            |_, _| true,
        )
        .unwrap();
    client.dispatch(&takeover, &Tick(12)).unwrap();
    let grant = authority.send(&takeover);
    client
        .complete(
            &takeover,
            Ok(&grant),
            &Tick(13),
            &mut SeededRng::new(2),
            0,
            None,
        )
        .unwrap();
    let capture = client
        .reopened_captures()
        .unwrap()
        .into_iter()
        .find(|capture| capture.request().bytes() == lower.bytes())
        .unwrap();
    client.fail_reopened_capture(&capture).unwrap();
    assert!(
        client
            .snapshot()
            .pending
            .iter()
            .all(|p| p.body != lower.bytes())
    );
    assert!(
        client
            .snapshot()
            .pending
            .iter()
            .any(|p| p.body == higher.bytes())
    );
}

#[test]
fn exact_current_row_still_requires_a_trusted_root_signature() {
    let (_scratch, _io, mut client, authority) = serving();
    let current = authority.row.unwrap();
    let row = intent::ReadbackRow {
        writer: current.writer,
        epoch: current.epoch,
        generation: current.generation,
        root: &authority.root,
    };
    let before = client.snapshot().clone();
    assert!(
        client
            .prepare_succession_from_row(&row, &Tick(11), |_, _| false)
            .is_err()
    );
    assert_eq!(client.snapshot(), &before);
}

#[test]
fn current_row_takeover_never_selects_unrecorded_pending_root() {
    let (_scratch, _io, mut client, mut authority) = serving();
    let old_root = authority.root.clone();
    let pending_root = root(client.writer_uuid(), 2);
    let pending = client
        .prepare_registration(&pending_root, vec![], &Tick(10), |_, _| true)
        .unwrap();
    client.dispatch(&pending, &Tick(10)).unwrap();
    let recorded = authority.row.unwrap();
    let row = intent::ReadbackRow {
        writer: recorded.writer,
        epoch: recorded.epoch,
        generation: recorded.generation,
        root: &authority.root,
    };

    let takeover = client
        .prepare_succession_from_row(&row, &Tick(11), |_, _| true)
        .unwrap();
    assert_eq!(client.snapshot().selected_root, old_root);
    client.dispatch(&takeover, &Tick(11)).unwrap();
    let grant = authority.send(&takeover);
    client
        .complete(
            &takeover,
            Ok(&grant),
            &Tick(12),
            &mut SeededRng::new(1),
            0,
            None,
        )
        .unwrap();
    assert_eq!(client.snapshot().root, old_root);
    assert!(
        client
            .retained_requests()
            .iter()
            .all(|r| r.bytes() != pending.bytes())
    );
}

#[test]
fn unrepresented_generation_cannot_select_a_pending_root() {
    let (_scratch, _io, mut client, authority) = serving();
    let pending_root = root(client.writer_uuid(), 2);
    client
        .prepare_registration(&pending_root, vec![], &Tick(10), |_, _| true)
        .unwrap();
    let recorded = authority.row.unwrap();
    let row = intent::ReadbackRow {
        writer: recorded.writer,
        epoch: recorded.epoch,
        generation: recorded.generation + 2,
        root: &pending_root,
    };
    let before = client.snapshot().clone();
    assert!(
        client
            .prepare_succession_from_row(&row, &Tick(11), |_, _| true)
            .is_err()
    );
    assert_eq!(client.snapshot(), &before);
}

#[test]
fn expired_highest_pending_row_selects_its_own_root() {
    let (_scratch, _io, mut client, mut authority) = serving();
    let first_root = root(client.writer_uuid(), 2);
    let highest_root = root(client.writer_uuid(), 3);
    for prepared_root in [&first_root, &highest_root] {
        let pending = client
            .prepare_registration(prepared_root, vec![], &Tick(10), |_, _| true)
            .unwrap();
        client.dispatch(&pending, &Tick(10)).unwrap();
        assert_eq!(authority.send(&pending).status, 200);
    }
    let recorded = authority.row.unwrap();
    let row = intent::ReadbackRow {
        writer: recorded.writer,
        epoch: recorded.epoch,
        generation: recorded.generation,
        root: &authority.root,
    };
    let takeover = client
        .prepare_succession_from_row(&row, &Tick(86_400_020), |_, _| true)
        .unwrap();
    let selected = intent::decode_ownership(takeover.bytes()).unwrap();
    assert!(matches!(
        selected.mode,
        OwnershipMode::Takeover { generation, .. } if generation == recorded.generation
    ));
    assert_eq!(client.snapshot().selected_root, highest_root);
    assert_ne!(client.snapshot().selected_root, first_root);
}

#[test]
fn ordinary_register_backend_disagreement_keeps_exact_unanswered_request() {
    for judged_reply in [false, true] {
        let (scratch, io, mut client, _authority) = serving();
        let prepared_root = root(client.writer_uuid(), 2);
        let request = client
            .prepare_registration(&prepared_root, vec![], &Tick(10), |_, _| true)
            .unwrap();
        client.dispatch(&request, &Tick(10)).unwrap();
        let before = client
            .snapshot()
            .pending
            .iter()
            .find(|p| p.body == request.bytes())
            .unwrap()
            .clone();
        let answer = reply(401, Some("no-principal"), None, vec![]);
        let result = client.complete(
            &request,
            if judged_reply {
                Ok(&answer)
            } else {
                Err(IntentTransportError::Backend)
            },
            &Tick(11),
            &mut SeededRng::new(1),
            0,
            None,
        );
        let kept = client
            .snapshot()
            .pending
            .iter()
            .find(|p| p.body == request.bytes())
            .unwrap();
        assert_eq!(
            result.err().map(|error| error.to_string()),
            Some("intent refused: IntentBackendDisagreement".to_owned()),
            "judged_reply={judged_reply}"
        );
        assert_eq!(kept.body, before.body);
        assert_eq!(
            (kept.terminal, kept.answered, kept.attempts),
            (false, false, 1)
        );
        assert!(kept.eligible > before.eligible);
        let eligible = kept.eligible;
        drop(client);
        io.crash();
        let later = start(&scratch, &io, 30);
        let persisted = later
            .snapshot()
            .pending
            .iter()
            .find(|pending| pending.body == request.bytes())
            .unwrap();
        assert_eq!(
            (persisted.terminal, persisted.answered, persisted.eligible),
            (false, false, eligible)
        );
    }
}

#[test]
fn explicit_selection_binds_accepted_pending_to_retained_instance() {
    let (_scratch, _io, mut client, mut authority) = serving();
    let pending_root = root(client.writer_uuid(), 2);
    let request = client
        .prepare_registration(&pending_root, vec![], &Tick(10), |_, _| true)
        .unwrap();
    client.dispatch(&request, &Tick(10)).unwrap();
    assert_eq!(authority.send(&request).status, 200);
    let recorded = authority.row.unwrap();
    let snapshot = client.snapshot();
    assert_eq!(recorded.writer, client.writer_uuid());
    let selected = selection(&snapshot.scope, &snapshot.volume, &authority);
    assert_eq!(selected.selected_receipt().instance, [0; 16]);
    let bound = selected.bind_ordinary(&client, |_, _| true).unwrap();
    assert_eq!(bound.selected_receipt().generation, recorded.generation);
    assert_eq!(
        bound.selected_receipt().instance,
        intent::decode_receipt(&client.snapshot().current)
            .unwrap()
            .instance
    );
}

#[test]
fn explicit_reselection_of_newer_epoch_retains_proof_marker() {
    for same_generation_different_root in [false, true] {
        let (scratch, io, mut client, mut authority) = serving();
        let older = client
            .prepare_registration(
                &root(client.writer_uuid(), 2),
                vec![7],
                &Tick(10),
                |_, _| true,
            )
            .unwrap();
        client.dispatch(&older, &Tick(10)).unwrap();
        let later = client
            .prepare_registration(&root(client.writer_uuid(), 3), vec![], &Tick(11), |_, _| {
                true
            })
            .unwrap();
        client.dispatch(&later, &Tick(11)).unwrap();

        let first_takeover = client.prepare_succession(&Tick(12)).unwrap();
        client.dispatch(&first_takeover, &Tick(12)).unwrap();
        assert_eq!(authority.send(&first_takeover).status, 200);
        assert!(matches!(
            client.complete(
                &first_takeover,
                Err(IntentTransportError::Transport),
                &Tick(13),
                &mut SeededRng::new(1),
                0,
                None,
            ),
            Ok(crate::IntentCompletion::Unknown)
        ));
        if same_generation_different_root {
            let conflicting_root = root(client.writer_uuid(), 99);
            let generation = intent::decode_register(older.bytes(), older.volume(), |_, _| true)
                .unwrap()
                .generation;
            let row = authority.row.as_mut().unwrap();
            row.generation = generation;
            row.state = ReceiptState::Live {
                prepared_root_id: GrainId::of(&conflicting_root),
            };
            authority.root = conflicting_root;
        }
        let superseded = authority.send(&later);
        assert!(matches!(
            client.complete(
                &later,
                Ok(&superseded),
                &Tick(14),
                &mut SeededRng::new(1),
                0,
                None,
            ),
            Err(CoordinationError::Fenced { .. })
        ));
        assert!(client.has_unresolved_ordinary_registration());
        let recorded = authority.row.unwrap();
        let snapshot = client.snapshot();
        assert_eq!(recorded.writer, client.writer_uuid());
        let selected = selection(&snapshot.scope, &snapshot.volume, &authority);
        let selected = selected.bind_ordinary(&client, |_, _| true).unwrap();
        assert_eq!(selected.selected_receipt().epoch, recorded.epoch);
        let acknowledged = selected.acknowledge_takeover(client.writer_uuid()).unwrap();
        let takeover = client.reselect(acknowledged, &Tick(15)).unwrap();
        exchange(&mut client, &mut authority, &takeover, 15).unwrap();
        assert!(client.has_selected_ordinary_recovery_evidence());
        assert!(client.snapshot().pending.iter().any(|pending| {
            pending.body == older.bytes() && pending.terminal && !pending.answered
        }));
        drop(client);
        io.crash();
        let mut reopened = start(&scratch, &io, 40);
        assert!(reopened.has_selected_ordinary_recovery_evidence());
        let capture = reopened.reopened_captures().unwrap().remove(0);
        reopened.fail_reopened_capture(&capture).unwrap();
        assert!(reopened.has_selected_ordinary_recovery_evidence());
    }
}

#[test]
fn later_accepted_generation_retires_backend_request_and_unblocks_release() {
    let (_scratch, _io, mut client, mut authority) = serving();
    let first_root = root(client.writer_uuid(), 2);
    let first = client
        .prepare_registration(&first_root, vec![], &Tick(10), |_, _| true)
        .unwrap();
    client.dispatch(&first, &Tick(10)).unwrap();
    assert!(matches!(
        client.complete(
            &first,
            Err(IntentTransportError::Backend),
            &Tick(11),
            &mut SeededRng::new(1),
            0,
            None,
        ),
        Err(CoordinationError::Refused("IntentBackendDisagreement"))
    ));
    assert!(matches!(
        client.prepare_release(&Tick(12), std::time::Duration::from_secs(5), None),
        Err(CoordinationError::Refused("IntentDrainPending"))
    ));
    let higher_root = root(client.writer_uuid(), 3);
    let higher = client
        .prepare_registration(&higher_root, vec![], &Tick(13), |_, _| true)
        .unwrap();
    exchange(&mut client, &mut authority, &higher, 13).unwrap();
    assert_eq!(client.snapshot().root, higher_root);
    assert!(
        client
            .retained_requests()
            .iter()
            .all(|request| request.bytes() != first.bytes())
    );
    assert!(
        client
            .prepare_release(&Tick(15), std::time::Duration::from_secs(5), None)
            .is_ok()
    );
}

#[test]
fn ordinary_prejudgment_transport_uncertainty_keeps_retry_path() {
    for error in [
        IntentTransportError::Transport,
        IntentTransportError::Unjudged,
        IntentTransportError::Deadline,
    ] {
        let (_scratch, _io, mut client, _authority) = serving();
        let prepared_root = root(client.writer_uuid(), 2);
        let request = client
            .prepare_registration(&prepared_root, vec![], &Tick(10), |_, _| true)
            .unwrap();
        client.dispatch(&request, &Tick(10)).unwrap();
        let result = client.complete(
            &request,
            Err(error),
            &Tick(11),
            &mut SeededRng::new(1),
            0,
            None,
        );
        assert!(
            matches!(result, Ok(crate::IntentCompletion::Unknown)),
            "{error:?}: {result:?}"
        );
        let pending = client
            .snapshot()
            .pending
            .iter()
            .find(|pending| pending.body == request.bytes())
            .unwrap();
        assert!(!pending.terminal && !pending.answered);
        assert!(pending.eligible > 10);
    }
}
