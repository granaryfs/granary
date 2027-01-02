// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::WritableAuthority;
use crate::overlay_store::tests::coordination::local_content::remove_object;
use crate::overlay_test_support::current_thread_runtime;

/// An exhausted publication whose verified landing is durable, but whose
/// owner was displaced before registering the landing.
fn displaced(runtime: &tokio::runtime::Runtime, variant: bool, suffix: bool) -> LandingCut {
    let cut = landing_cut(
        runtime,
        false,
        suffix.then_some(b"suffix".as_slice()),
        variant,
    );
    let stored = super::archived::published(&cut.record, variant, false);
    let candidate = &cut.record.candidates[0];
    cut.remote
        .published
        .lock()
        .unwrap()
        .insert(candidate.seq, stored.clone());
    cut.io.mutate_recovered("journal", |bytes| {
        let scan = codec::scan_journal(bytes).unwrap();
        let boundary = scan.state.open_boundaries().next().unwrap();
        bytes.extend(
            codec::encode_record(
                &scan.header,
                scan.state.next_seq(),
                &Record::LandedCommit {
                    boundary_seq: boundary,
                    landed_root: GrainId::of(&stored),
                    landed_seq: candidate.seq,
                },
            )
            .unwrap(),
        );
    });
    cut.io.crash();
    let mut local = start(&cut.scratch, &cut.io, 160);
    local.phase_for_test(Phase::Fenced).unwrap();
    {
        let mut authority = cut.remote.authority.lock().unwrap();
        authority.cursor += 1;
        let row = authority.row.as_mut().unwrap();
        row.epoch += 1;
        row.instance = [99; 16];
        row.generation = 128;
    }
    assert_eq!(
        local.recovery_rule().unwrap(),
        RecoveryRule::LandedUnowned,
        "displaced landing premise"
    );
    cut
}

#[test]
fn landed_reselection_obtains_a_genuine_refresh_and_keeps_the_residual() {
    let runtime = current_thread_runtime();
    let mut cases = 0;
    for (variant, projected, suffix) in [
        (false, false, true),
        (false, true, true),
        (true, false, true),
        (true, true, true),
        (false, false, false),
    ] {
        let cut = displaced(&runtime, variant, suffix);
        if projected {
            let content = cut
                .content
                .payloads
                .lock()
                .unwrap()
                .iter()
                .find_map(|(id, (size, grains))| {
                    let FileGrains::Inline(refs) = grains else {
                        return None;
                    };
                    (*size == 6 && refs.iter().any(|grain| grain.id == GrainId::of(b"sealed")))
                        .then_some(*id)
                })
                .unwrap();
            project_durable_boundaries(
                &cut.io,
                Some(codec::ProjectedSelection {
                    stage_id: 1,
                    content,
                    size: 6,
                }),
                None,
            );
        }
        let before = cut.remote.publication_sends.lock().unwrap().len();
        let result = boundary_command_with_ack(
            &cut.scratch,
            &cut.io,
            &cut.remote,
            &runtime,
            cut.writer,
            Some(cut.writer),
            None,
            FaultControl::default(),
        );
        let mut local = start(&cut.scratch, &cut.io, 161);
        let root = cut
            .remote
            .published
            .lock()
            .unwrap()
            .last_key_value()
            .unwrap()
            .1
            .clone();
        assert_eq!(
            (
                result.as_ref().map_err(ToString::to_string),
                local.recovery_rule().unwrap(),
                local.snapshot().phase,
                cut.remote.publication_sends.lock().unwrap().len() - before,
                runtime.block_on(super::super::selected::landed_names(&cut.remote, &root)),
                local.snapshot().allocated > 128,
            ),
            (
                Ok(&()),
                RecoveryRule::Nothing,
                Phase::Released,
                usize::from(suffix),
                vec![b"local".to_vec()],
                true
            ),
            "variant={variant}, projected={projected}, suffix={suffix}, cases={}: {result:?}",
            cases + 1
        );
        assert_eq!(
            cut_file(local.recovery_store(), &root, "local"),
            if suffix { b"suffix" } else { b"sealed" }
        );
        cases += 1;
    }
    assert_eq!(cases, 5);
}

#[test]
fn landed_reselection_is_admitted_by_the_store_before_dispatch() {
    let runtime = current_thread_runtime();
    let cut = displaced(&runtime, false, true);
    let before = cut.io.recovered_bytes("journal").unwrap();
    let mut local = start(&cut.scratch, &cut.io, 162);
    let scope = local.snapshot().scope.clone();
    let volume = local.snapshot().volume.clone();
    let reply = runtime
        .block_on(cut.remote.writable_readback(&scope, &volume, &trusted()))
        .unwrap();
    let selection =
        crate::SelectedRecovery::from_readback(scope, volume, cut.writer, &reply, |_, _| true)
            .unwrap();
    let result = local.reselect(
        selection.acknowledge_takeover(cut.writer).unwrap(),
        cut.remote.time.as_ref(),
    );
    assert_eq!(
        (
            result.as_ref().map(|_| ()).map_err(ToString::to_string),
            local.snapshot().phase,
            cut.io.recovered_bytes("journal").unwrap() == before
        ),
        (Ok(()), Phase::Handshake, true),
        "direct admission: {result:?}"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "sibling and binmap controls retain the same exact selection across both retries"
)]
fn landed_reselection_preserves_a_newer_unsubsumed_selection_on_every_retry() {
    let runtime = current_thread_runtime();
    let mut cases = 0;
    for body in [b"new acknowledged bytes".as_slice(), b"sealed"] {
        let cut = displaced(&runtime, false, true);
        // Prepare a sibling over the landing's parent so the ancestry walk runs.
        let (landed_seq, landed) = cut.remote.published.lock().unwrap().pop_last().unwrap();
        let selected = runtime.block_on(super::super::selected::one_file(
            &cut.remote,
            b"selected",
            body,
            cut.writer,
        ));
        cut.remote
            .published
            .lock()
            .unwrap()
            .insert(landed_seq, landed.clone());
        let sel = granary_core::root::decode_root(&selected).unwrap();
        let land = granary_core::root::decode_root(&landed).unwrap();
        assert_eq!(
            (
                sel.seq,
                sel.parent,
                sel.writer_uuid,
                sel.manifest_root == land.manifest_root,
                landed_seq > sel.seq - 1
            ),
            (land.seq, land.parent, land.writer_uuid, false, true),
            "premise: distinct sibling trees of one writer, with a nonempty walk"
        );
        {
            let mut authority = cut.remote.authority.lock().unwrap();
            authority.root = selected.clone();
            authority.row.as_mut().unwrap().state = ReceiptState::Live {
                prepared_root_id: GrainId::of(&selected),
            };
        }
        let before = cut.remote.publication_sends.lock().unwrap().len();
        let events = super::super::selected::Events::default();
        let _events = events.guard();
        let attempts = cut.remote.authority.lock().unwrap().sends.len();
        if body == b"sealed" {
            let objects = cut.remote.objects.read_objects(land.binmap_index).unwrap();
            assert_eq!(
                objects.get(&GrainId::of(body)).unwrap(),
                body,
                "premise: selected grains occur in the landing under another name"
            );
        }
        for acknowledgement in [Some(cut.writer), None] {
            let result = boundary_command_with_ack(
                &cut.scratch,
                &cut.io,
                &cut.remote,
                &runtime,
                cut.writer,
                acknowledgement,
                None,
                FaultControl::default(),
            );
            let mut local = start(&cut.scratch, &cut.io, 163);
            assert_eq!(
                (
                    result.err().map(|error| error.to_string()),
                    local.snapshot().root == selected
                        && cut.remote.authority.lock().unwrap().root == selected,
                    local.recovery_rule().unwrap(),
                    cut.remote.publication_sends.lock().unwrap().len()
                ),
                (
                    Some("intent refused: RecoveryJournalBlocked".into()),
                    true,
                    RecoveryRule::LandedUnrefreshed,
                    before
                ),
                "retry {cases}: the selected root must not be replaced by the older landing"
            );
            assert!(
                events
                    .recover()
                    .iter()
                    .any(|event| event
                        == "journal_blocked reason=selected-root-not-proved-published"),
                "events: {:?}",
                events.recover()
            );
            let authority = cut.remote.authority.lock().unwrap();
            assert_eq!(
                authority.row.as_ref().unwrap().state,
                ReceiptState::Live {
                    prepared_root_id: GrainId::of(&selected)
                }
            );
            let later = &authority.sends[attempts..];
            assert_eq!(
                crate::overlay_test_support::registration_count(later, &sel.volume),
                0,
                "no refresh"
            );
            assert!(
                !later
                    .iter()
                    .any(|bytes| intent::decode_release(bytes).is_ok()),
                "no release"
            );
            cases += 1;
        }
    }
    assert_eq!(cases, 4);
}

#[test]
fn landed_reselection_requires_renewed_matching_consent() {
    let runtime = current_thread_runtime();
    let mut cases = 0;
    for ending in ["no-ack", "wrong-ack", "absent", "released", "changed"] {
        let cut = displaced(&runtime, false, true);
        let journal = cut.io.recovered_bytes("journal").unwrap();
        match ending {
            "absent" => cut.remote.authority.lock().unwrap().row = None,
            "released" => {
                cut.remote
                    .authority
                    .lock()
                    .unwrap()
                    .row
                    .as_mut()
                    .unwrap()
                    .state = ReceiptState::Released;
            }
            "changed" => cut.remote.change_selection.store(true, Ordering::Relaxed),
            _ => (),
        }
        let ack = match ending {
            "no-ack" => None,
            "wrong-ack" => Some([9; 16]),
            _ => Some(cut.writer),
        };
        let sends = cut.remote.publication_sends.lock().unwrap().len();
        let attempts = cut.remote.attempts.lock().unwrap().len();
        let result = boundary_command_with_ack(
            &cut.scratch,
            &cut.io,
            &cut.remote,
            &runtime,
            cut.writer,
            ack,
            None,
            FaultControl::default(),
        );
        let expected = match ending {
            "no-ack" | "wrong-ack" => "intent refused: RecoveryLandedUnowned",
            "changed" => "IntentSelectionChanged",
            _ => "intent refused: IntentSelectedWriterMissing",
        };
        assert_eq!(
            (
                result.err().map(|e| e.to_string()),
                cut.io.recovered_bytes("journal").unwrap() == journal,
                cut.remote.publication_sends.lock().unwrap().len(),
                cut.remote.attempts.lock().unwrap().len()
            ),
            (Some(expected.into()), true, sends, attempts),
            "{ending}, cases={}",
            cases + 1
        );
        cases += 1;
    }
    assert_eq!(cases, 5);
}

#[test]
fn landed_reselection_refresh_recognition_survives_the_grant_and_restart() {
    let runtime = current_thread_runtime();
    let mut cases = 0;
    for phase in ["landed_refresh", "before_replace"] {
        let cut = displaced(&runtime, false, true);
        let faults = FaultControl::default();
        faults.arm("sync.commit", phase, 1, FaultAction::Crash);
        let result = boundary_command_with_ack(
            &cut.scratch,
            &cut.io,
            &cut.remote,
            &runtime,
            cut.writer,
            Some(cut.writer),
            None,
            faults.clone(),
        );
        assert_eq!(
            (result.is_err(), faults.sync_fired().len()),
            (true, 1),
            "{phase}: {result:?}"
        );
        cut.io.crash();
        let mut local = start(&cut.scratch, &cut.io, 164);
        let stored = cut.remote.published.lock().unwrap()[&2].clone();
        assert_eq!(
            local.recovery_rule().unwrap(),
            if phase == "landed_refresh" {
                RecoveryRule::LandedUnrefreshed
            } else {
                RecoveryRule::LandedRefreshed
            }
        );
        if phase == "landed_refresh" {
            let request = local
                .retained_requests()
                .into_iter()
                .find(|request| request.operation() == Operation::Register)
                .unwrap();
            let registered =
                intent::decode_register(request.bytes(), &cut.record.volume, |_, _| true).unwrap();
            let current = intent::decode_receipt(&local.snapshot().current).unwrap();
            assert_eq!(
                (
                    registered.root == stored,
                    registered.epoch == current.epoch,
                    registered.instance == current.instance,
                    registered.generation > 128
                ),
                (true, true, true, true)
            );
        }
        if phase == "before_replace" {
            assert_eq!(
                (
                    local.snapshot().root == stored,
                    local.landed_refresh_registered(&stored, false).unwrap()
                ),
                (true, false)
            );
        }
        drop(local);
        let sends = cut.remote.authority.lock().unwrap().sends.len();
        let result = boundary_command(
            &cut.scratch,
            &cut.io,
            &cut.remote,
            &runtime,
            cut.writer,
            None,
            FaultControl::default(),
        );
        let mut local = start(&cut.scratch, &cut.io, 165);
        assert_eq!(
            (
                result.as_ref().map_err(ToString::to_string),
                local.recovery_rule().unwrap(),
                crate::overlay_test_support::registration_count(
                    &cut.remote.authority.lock().unwrap().sends[sends..],
                    &cut.record.volume
                )
            ),
            (
                Ok(&()),
                RecoveryRule::Nothing,
                if phase == "landed_refresh" { 2 } else { 1 }
            ),
            "{phase}, cases={}: {result:?}",
            cases + 1
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

#[test]
fn landed_reselection_a_displaced_new_refresh_requires_another_acknowledgement() {
    let runtime = current_thread_runtime();
    let mut cases = 0;
    for absent in [false, true] {
        let cut = displaced(&runtime, false, true);
        let faults = FaultControl::default();
        faults.arm("sync.commit", "landed_refresh", 1, FaultAction::Fail);
        let result = boundary_command_with_ack(
            &cut.scratch,
            &cut.io,
            &cut.remote,
            &runtime,
            cut.writer,
            Some(cut.writer),
            None,
            faults.clone(),
        );
        assert_eq!(
            (result.is_err(), faults.sync_fired().len()),
            (true, 1),
            "new refresh cut: {result:?}"
        );
        let sends = cut.remote.publication_sends.lock().unwrap().len();
        {
            let mut authority = cut.remote.authority.lock().unwrap();
            if absent {
                authority.row = None;
            } else {
                authority.cursor += 1;
                authority.row.as_mut().unwrap().epoch += 1;
            }
        }
        let result = boundary_command(
            &cut.scratch,
            &cut.io,
            &cut.remote,
            &runtime,
            cut.writer,
            None,
            FaultControl::default(),
        );
        let mut local = start(&cut.scratch, &cut.io, 166);
        assert_eq!(
            (
                result.err().map(|error| error.to_string()),
                local.snapshot().phase,
                local.recovery_rule().unwrap(),
                cut.remote.publication_sends.lock().unwrap().len()
            ),
            (
                Some("intent refused: RecoveryLandedUnowned".into()),
                Phase::Fenced,
                RecoveryRule::LandedUnowned,
                sends
            ),
            "absent={absent}, cases={}",
            cases + 1
        );
        drop(local);
        if !absent {
            let result = boundary_command_with_ack(
                &cut.scratch,
                &cut.io,
                &cut.remote,
                &runtime,
                cut.writer,
                Some(cut.writer),
                None,
                FaultControl::default(),
            );
            assert!(result.is_ok(), "renewed acknowledgement: {result:?}");
        }
        cases += 1;
    }
    assert_eq!(cases, 2);
}

#[test]
fn landed_reselection_does_not_refresh_when_selected_chain_reads_fail() {
    let runtime = current_thread_runtime();
    let mut cases = 0;
    for fail_read in [false, true] {
        let cut = displaced(&runtime, false, true);
        if fail_read {
            *cut.remote.listing_fault.lock().unwrap() =
                Some(RootStoreError::Backend("selected head unavailable".into()));
        }
        let attempts = cut.remote.attempts.lock().unwrap().len();
        let result = boundary_command_with_ack(
            &cut.scratch,
            &cut.io,
            &cut.remote,
            &runtime,
            cut.writer,
            Some(cut.writer),
            None,
            FaultControl::default(),
        );
        let mut local = start(&cut.scratch, &cut.io, 167);
        if fail_read {
            assert_eq!(
                (
                    result.err().map(|error| error.to_string()),
                    local.recovery_rule().unwrap(),
                    cut.remote.attempts.lock().unwrap().len()
                ),
                (
                    Some("remote: store: selected head unavailable".into()),
                    RecoveryRule::LandedUnrefreshed,
                    attempts
                )
            );
        } else {
            assert_eq!(
                (
                    result.as_ref().map_err(ToString::to_string),
                    local.recovery_rule().unwrap()
                ),
                (Ok(&()), RecoveryRule::Nothing),
                "valid control: {result:?}"
            );
        }
        cases += 1;
    }
    assert_eq!(cases, 2);
}

#[test]
fn landing_with_an_empty_carrier_root_is_blocked_without_sending() {
    let runtime = current_thread_runtime();
    let events = super::super::selected::Events::default();
    let _events = events.guard();
    let fixture = runtime.block_on(cut_at("before_replace", false));
    let (scratch, io, remote, mut local) = fixture.reload_carrier();
    let writer = local.writer_uuid();
    local.set_carrier_root_for_test(Vec::new()).unwrap();
    local.phase_for_test(Phase::Releasing).unwrap();
    local.phase_for_test(Phase::Released).unwrap();
    assert_eq!(
        (
            local.recovery_rule().unwrap(),
            local.snapshot().root.is_empty(),
            local.recovery_released(),
        ),
        (RecoveryRule::LandedRefreshed, true, true),
        "empty-root landing premise: {:?}",
        local.snapshot()
    );
    drop(local);
    let sends = remote.authority.lock().unwrap().sends.len();
    let publications = remote.publication_sends.lock().unwrap().len();
    let result = boundary_command(
        &scratch,
        &io,
        &remote,
        &runtime,
        writer,
        None,
        FaultControl::default(),
    );
    assert_eq!(
        (
            result.err().map(|error| error.to_string()),
            remote.authority.lock().unwrap().sends.len() - sends,
            remote.publication_sends.lock().unwrap().len() - publications,
            events.recover().last().cloned(),
        ),
        (
            Some("intent refused: RecoveryJournalBlocked".into()),
            0,
            0,
            Some("journal_blocked reason=publication".into()),
        ),
        "local evidence failures must use the landing branch's blocked refusal"
    );
}

/// A displaced cut whose authority row selects a re-signed copy of its
/// root, so explicit recovery must prove that selection, and its volume.
fn reselected(runtime: &tokio::runtime::Runtime) -> (LandingCut, granary_core::root::VolumeName) {
    let cut = displaced(runtime, false, true);
    let mut selected =
        granary_core::root::decode_root(&cut.remote.authority.lock().unwrap().root).unwrap();
    let volume = selected.volume.clone();
    selected.timestamp.secs += 1;
    let selected = super::super::rebase::signed(selected);
    {
        let mut authority = cut.remote.authority.lock().unwrap();
        authority.row.as_mut().unwrap().state = ReceiptState::Live {
            prepared_root_id: GrainId::of(&selected),
        };
        authority.root = selected;
    }
    (cut, volume)
}

/// The register intents the cut's authority has received for `volume`.
fn registers(cut: &LandingCut, volume: &granary_core::root::VolumeName) -> usize {
    crate::overlay_test_support::registration_count(
        &cut.remote.authority.lock().unwrap().sends,
        volume,
    )
}

#[test]
fn landed_reselection_refuses_a_corrupt_selected_chain_before_registering() {
    let runtime = current_thread_runtime();
    let (cut, volume) = reselected(&runtime);
    // After selection ancestry verifies, landing preparation reads the
    // prepared root's own parent to identify the inherited grains.
    let probes = cut.remote.probes.load(Ordering::Relaxed);
    cut.remote
        .corrupt_probe
        .store(probes + 5, Ordering::Relaxed);
    let registers = registers(&cut, &volume);
    let publications = cut.remote.publication_sends.lock().unwrap().len();
    let result = boundary_command_with_ack(
        &cut.scratch,
        &cut.io,
        &cut.remote,
        &runtime,
        cut.writer,
        Some(cut.writer),
        None,
        FaultControl::default(),
    );
    let mut local = start(&cut.scratch, &cut.io, 168);
    assert_eq!(
        (
            result.err().map(|error| error.to_string()),
            self::registers(&cut, &volume) - registers,
            cut.remote.publication_sends.lock().unwrap().len() - publications,
            local.recovery_rule().unwrap(),
        ),
        (
            Some("RecoveryRemoteIntegrity: prepared root ancestry".into()),
            0,
            0,
            RecoveryRule::LandedUnrefreshed,
        ),
        "a signed preparation with a corrupt parent must not authorize a refresh"
    );
}

/// Explicit recovery that meets a frozen extent the remote answers short
/// twice refuses with the remote integrity class, whether the boundary's
/// opening walk of the journal base's structure meets it or the proof of
/// the landed selection does in its walk of the head's (where
/// `WritableRecoveryRequired` was the answer for local state), registers
/// nothing, publishes nothing and leaves the landing unrefreshed. In the
/// boundary case, its walk gets both short answers. In the selection-proof
/// case, the boundary walk gets one whole answer, then the proof gets both
/// short answers. Case count 2.
#[test]
fn explicit_recovery_refuses_a_persistently_short_extent_as_remote_integrity() {
    let runtime = current_thread_runtime();
    let mut observed = Vec::new();
    for (case, whole_first) in [("boundary", 0), ("selection proof", 1)] {
        let (cut, volume) = reselected(&runtime);
        cut.remote
            .whole_ranges_first
            .store(whole_first, Ordering::Relaxed);
        cut.remote.short_ranges.store(2, Ordering::Relaxed);
        let before = registers(&cut, &volume);
        let publications = cut.remote.publication_sends.lock().unwrap().len();
        let result = boundary_command_with_ack(
            &cut.scratch,
            &cut.io,
            &cut.remote,
            &runtime,
            cut.writer,
            Some(cut.writer),
            None,
            FaultControl::default(),
        );
        let mut local = start(&cut.scratch, &cut.io, 168);
        observed.push((
            case,
            result.err().map(|error| error.to_string()),
            cut.remote.short_ranges.load(Ordering::Relaxed),
            registers(&cut, &volume) - before,
            cut.remote.publication_sends.lock().unwrap().len() - publications,
            local.recovery_rule().unwrap(),
        ));
    }
    let refusal = Some("RecoveryRemoteIntegrity: short frozen extent".to_owned());
    assert_eq!(
        observed,
        vec![
            (
                "boundary",
                refusal.clone(),
                0,
                0,
                0,
                RecoveryRule::LandedUnrefreshed
            ),
            (
                "selection proof",
                refusal,
                0,
                0,
                0,
                RecoveryRule::LandedUnrefreshed
            ),
        ],
        "(case, refusal, short answers left, registers, publications, rule)"
    );
}

/// Leaves a no-op file recreation and preserves the journal's selection receipts.
/// The fixture must have created stage 1 before this rewrites the journal.
fn record_noop_recreation(io: &SimIo) {
    published::settle_disk(io);
    io.mutate_recovered("journal", |bytes| {
        let mut records = vec![Record::RecreateFile {
            at: None,
            exec: false,
            stage_id: 1,
            anchor: None,
        }];
        let mut header = codec::scan_journal_with(bytes, |_, record| {
            if matches!(record, Record::IntentRegistered { .. }) {
                records.push(record.clone());
            }
        })
        .unwrap()
        .header;
        header.next_stage_id = 2;
        *bytes = codec::encode_journal(&header, &records).unwrap();
    });
}

/// Finishes an ordinary owned journal through the writable-start path.
fn finish_owned_journal(
    runtime: &tokio::runtime::Runtime,
    remote: &Arc<Remote>,
    local: WritableStore<SimIo>,
) -> Result<(WritableStore<SimIo>, bool), crate::WritableStartError> {
    let key = selected::signer();
    crate::writable_start::shared_finish::finish_bound_store(
        crate::writable_start::shared_finish::FinishInputs {
            reference_repair: crate::recovery::ReferenceRepairBudget::new(None),
            remote: remote.clone(),
            runtime,
            key: &key,
            spare: selected::signer(),
            clock: remote.time.clone(),
            metrics: crate::ClientMetrics::new(&mut Entropy(80)),
            view_mode: crate::ViewMode::default(),
            deadline: TokioSyncRuntime.now() + Duration::from_secs(30),
            send_budget: None,
            landing: None,
            after_landing: || {},
            keys: trusted(),
            may_publish: true,
            selection_transport: None,
            local_proof: local.verify_local_selected(),
            refuse: |error, _| crate::WritableStartError::Coordination(error),
        },
        local,
        &mut Entropy(81),
        &mut SeededRng::new(2),
        |_, _, _, _| {},
        || Ok(()),
    )
}

#[test]
fn ordinary_finish_refuses_an_unproved_same_writer_sibling() {
    let runtime = current_thread_runtime();
    let fixture = runtime.block_on(Fixture::new());
    fixture.create("local", b"older acknowledged bytes");
    runtime.block_on(authenticate_registration(&fixture));
    record_noop_recreation(&fixture.io);
    let writer = fixture.store.lock().unwrap().writer_uuid();
    let landed = runtime.block_on(super::super::selected::one_file(
        &fixture.remote,
        b"local",
        b"newer landed bytes",
        writer,
    ));
    fixture.remote.published.lock().unwrap().insert(2, landed);
    let (scratch, io, remote, local) = fixture.reload_carrier();
    let mut local = open_owned_boundary(local, &io, &remote);
    assert!(
        local.finish_normalization_required().unwrap(),
        "premise: no-op history needs finish_clean"
    );
    assert!(
        !local.finish_publication_proved().unwrap(),
        "premise: selection is not published"
    );
    assert_eq!(
        local
            .coalesce_state(&SyncOptions::default(), TokioSyncRuntime.now())
            .unwrap(),
        crate::writable_store::sync_engine::CoalesceState::Clean,
        "premise: finish_clean is reached"
    );
    let selected = local.snapshot().root.clone();
    let before = remote.authority.lock().unwrap().sends.len();
    let events = super::super::selected::Events::default();
    let _events = events.guard();
    let result = finish_owned_journal(&runtime, &remote, local);
    assert_eq!(
        (
            result.is_err(),
            events.recover(),
            remote.publication_sends.lock().unwrap().len(),
            remote.authority.lock().unwrap().root == selected
        ),
        (true, vec!["conflict path=<file>".into()], 0, true),
        "finish: {:?}",
        result.as_ref().err()
    );
    assert!(
        !remote
            .authority
            .lock()
            .unwrap()
            .sends
            .iter()
            .skip(before)
            .any(|bytes| intent::decode_release(bytes).is_ok())
    );
    drop(result);
    drop(start(&scratch, &io, 170));
}

/// Prepares a selection that needs two bins when merged onto a disjoint head.
/// Installs that head after preparing the selection.
async fn selection_requiring_two_bins(remote: &Remote, writer: [u8; 16]) -> (Vec<u8>, GrainId) {
    let last = b"last local grain";
    let files: Vec<_> = (b'a'..=b'i')
        .map(|name| {
            (
                [name],
                granary_core::testkit::fill(u64::from(name), 8 * 1024 * 1024),
            )
        })
        .collect();
    let mut entries: Vec<(&[u8], &[u8])> = files
        .iter()
        .map(|(name, body)| (name.as_slice(), body.as_slice()))
        .collect();
    entries.push((b"z", last));
    let prepared = selected::files(remote, &entries, writer).await;
    let foreign = selected::one_file(remote, b"other", b"foreign bytes", [77; 16]).await;
    remote.published.lock().unwrap().insert(2, foreign);
    (prepared, GrainId::of(last))
}

/// Attempts to remove a local grain, then releases the parked bin upload.
fn lose_object_on_upload(
    runtime: &tokio::runtime::Runtime,
    remote: &Arc<Remote>,
    scratch: &Arc<Scratch>,
    id: GrainId,
) -> impl Future<Output = Result<std::io::Result<()>, crate::SyncRuntimeError>> + use<> {
    let _entered = runtime.enter();
    remote.hold_upload.store(true, Ordering::Relaxed);
    let remote = Arc::clone(remote);
    let scratch = Arc::clone(scratch);
    TokioSyncRuntime.spawn(async move {
        remote.upload_entered.notified().await;
        let removal = TokioSyncRuntime
            .blocking(move || remove_object(&scratch, id))
            .await;
        remote.hold_upload.store(false, Ordering::Relaxed);
        remote.upload_release.notify_one();
        removal.expect("run the local object removal")
    })
}

/// Checks the final diagnostic and the retained, unsent selection after the loss.
#[track_caller]
fn assert_lost_selection(
    error: &CoordinationError,
    local: &mut WritableStore<SimIo>,
    remote: &Remote,
    prepared: &[u8],
    id: GrainId,
) {
    assert!(
        matches!(
            error,
            CoordinationError::Recovery(crate::RecoveryError::Preparation(
                crate::PublishError::LocalObjectChanged { id: lost }
            )) if *lost == id
        ),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        format!(
            "object {id} is gone from the local store or damaged. This run published no version, \
             but may have stored some data. Restore the object before the next try"
        )
    );
    let record = selected::retained(local).expect("keep the rebasing submission");
    assert_eq!(
        record.phase,
        granary_core::retained_submission::Phase::Rebase
    );
    assert_eq!(record.frozen.initial_root, prepared);
    assert!(matches!(
        record.candidates.as_slice(),
        [candidate] if candidate.root == prepared && candidate.evidence.started == 0
    ));
    assert_eq!(local.snapshot().root, prepared);
    assert!(remote.publication_sends.lock().unwrap().is_empty());
    assert!(matches!(
        remote.authority.lock().unwrap().row,
        Some(row) if row.state == (intent::ReceiptState::Live {
            prepared_root_id: GrainId::of(prepared),
        })
    ));
}

/// Runs the same report-delivering recovery entry point as the CLI.
fn recover_with_refusal_reports(
    scratch: &Scratch,
    io: &SimIo,
    remote: &Remote,
    runtime: &tokio::runtime::Runtime,
    writer: [u8; 16],
) -> Result<crate::RecoveryOutcome, crate::RecoveryCommandError> {
    with_recovery_command(
        scratch,
        io,
        remote,
        runtime,
        writer,
        FaultControl::default(),
        |command, key, mut entropy, rng| {
            command
                .run_with_refusal_reports(&remote.time, key, &mut entropy, rng, |reports, _| {
                    (reports.len(), None)
                })
                .0
        },
    )
}

/// Standalone recovery returns the lost ID and keeps its rebasing submission.
#[test]
fn recovery_command_keeps_the_selection_after_an_object_is_lost() {
    let runtime = current_thread_runtime();
    let fx = runtime.block_on(Fixture::new());
    let (prepared, id) =
        runtime.block_on(selection_requiring_two_bins(&fx.remote, selected::WRITER));
    let (scratch, io, local, authority) = selected::granted(&prepared);
    let scratch = Arc::new(scratch);
    drop(local);
    io.crash();
    *fx.remote.authority.lock().unwrap() = authority;
    let loss = lose_object_on_upload(&runtime, &fx.remote, &scratch, id);

    let result =
        recover_with_refusal_reports(&scratch, &io, &fx.remote, &runtime, selected::WRITER);
    assert!(
        !fx.remote.hold_upload.load(Ordering::Relaxed),
        "recovery did not reach the held bin upload: {result:?}"
    );
    runtime
        .block_on(loss)
        .unwrap()
        .expect("remove the local object during upload");
    let error = result.unwrap_err();
    let crate::RecoveryCommandError::Coordination(error) = error else {
        panic!("recovery replaced the lost-object reason: {error:?}");
    };
    assert_lost_selection(
        &error,
        &mut start(&scratch, &io, 170),
        &fx.remote,
        &prepared,
        id,
    );
}

/// Journal recovery returns the lost ID through the command before normalization.
#[test]
fn journal_finish_keeps_the_selection_after_an_object_is_lost() {
    assert_journal_finish_preserves_lost_selection(true);
}

/// Writable startup returns the lost ID before normalizing the journal.
#[test]
fn writable_start_keeps_the_selection_after_an_object_is_lost() {
    assert_journal_finish_preserves_lost_selection(false);
}

/// Checks either journal finish entry point against the same interrupted upload.
#[track_caller]
fn assert_journal_finish_preserves_lost_selection(standalone_recovery: bool) {
    let runtime = current_thread_runtime();
    let fixture = runtime.block_on(Fixture::new());
    fixture.create("local", b"unreferenced staging");
    let writer = fixture.store.lock().unwrap().writer_uuid();
    let (prepared, id) = runtime.block_on(selection_requiring_two_bins(&fixture.remote, writer));
    register_bytes(
        &mut fixture.store.lock().unwrap(),
        &fixture.remote,
        &prepared,
        fixture.remote.time.as_ref(),
    );
    record_noop_recreation(&fixture.io);
    let (scratch, io, remote, local) = fixture.reload_carrier();
    let scratch = Arc::new(scratch);
    let mut local = open_owned_boundary(local, &io, &remote);
    assert!(local.finish_normalization_required().unwrap());
    assert!(local.selection_registration().unwrap().is_some());
    let journal = io.recovered_bytes("journal").unwrap();
    let loss = lose_object_on_upload(&runtime, &remote, &scratch, id);

    let result = if standalone_recovery {
        drop(local);
        recover_with_refusal_reports(&scratch, &io, &remote, &runtime, writer)
            .map(|_| ())
            .map_err(|error| match error {
                crate::RecoveryCommandError::Coordination(error) => error,
                other => panic!("journal recovery replaced the lost-object reason: {other:?}"),
            })
    } else {
        finish_owned_journal(&runtime, &remote, local)
            .map(|_| ())
            .map_err(|error| match error {
                crate::WritableStartError::Coordination(error) => error,
                other => panic!("writable start replaced the lost-object reason: {other:?}"),
            })
    };
    assert!(
        !remote.hold_upload.load(Ordering::Relaxed),
        "journal finish did not reach the held bin upload: {result:?}"
    );
    runtime
        .block_on(loss)
        .unwrap()
        .expect("remove the local object during upload");
    let error = result.expect_err("journal finish must stop at the lost object");
    assert_lost_selection(
        &error,
        &mut start(&scratch, &io, 170),
        &remote,
        &prepared,
        id,
    );
    assert_eq!(
        io.recovered_bytes("journal").as_deref(),
        Some(journal.as_slice())
    );
}

/// A failed unlink still resumes the parked bin upload.
#[test]
fn failed_object_removal_releases_the_upload() {
    use std::task::{Context, Poll, Waker};

    let runtime = current_thread_runtime();
    let fixture = runtime.block_on(Fixture::new());
    let scratch = Arc::new(Scratch::new());
    let missing = GrainId::of(b"object absent from the local store");
    let loss = lose_object_on_upload(&runtime, &fixture.remote, &scratch, missing);
    let bytes = b"bin contents".to_vec();
    let bin = GrainId::of(&bytes);
    let mut upload = std::pin::pin!(fixture.remote.put_bin(bin.digest(), bytes));
    let mut cx = Context::from_waker(Waker::noop());

    assert!(upload.as_mut().poll(&mut cx).is_pending());
    let removal = runtime.block_on(loss);
    assert!(
        matches!(upload.as_mut().poll(&mut cx), Poll::Ready(Ok(true))),
        "the bin upload is still parked after the unlink failed"
    );
    let error = removal.unwrap().expect_err("the local object is absent");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}
