// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::overlay_test_support::{BinPuts, bin_put_attempt_count};
use std::os::unix::fs::PermissionsExt as _;

/// Stages a large test file in mount-sized writes.
fn create_large_file(ready: &mut Readiness, name: &str, bytes: &[u8]) {
    let backend = ready.backend_for_test();
    let mut chunks = bytes.chunks(64 * 1024);
    create(backend, name, chunks.next().unwrap());
    let path = handler_path(name.as_bytes());
    for bytes in chunks {
        backend
            .overlay_mutate(granary_fuse::OverlayMutation::Write {
                path: &path,
                offset: 0,
                bytes,
                append: true,
            })
            .unwrap();
    }
}

#[test]
fn confirmed_uploads_survive_mount_and_recovery_restart() {
    for first_recovery in [false, true] {
        for second_recovery in [false, true] {
            let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
            create(fixture.ready.backend_for_test(), "a", DIRTY);
            let stopped = stop(fixture);
            stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());

            let cut = crate::FaultControl::default();
            cut.arm("sync.node_upload", "before", 2, crate::FaultAction::Fail);
            let first = residual::restart_or_recover(&stopped, first_recovery, &cut);
            assert!(first.is_err(), "construction reached the cut: {first:?}");
            assert_eq!(cut.sync_fired().len(), 1);
            let before = bin_put_attempt_count(&stopped.state);
            assert_eq!(before, 1);
            assert_eq!(
                stopped
                    .state
                    .lock()
                    .unwrap()
                    .bin_puts
                    .as_ref()
                    .unwrap()
                    .attempts[0]
                    .stored,
                Some(true)
            );

            residual::restart_or_recover(
                &stopped,
                second_recovery,
                &crate::FaultControl::default(),
            )
            .unwrap();
            assert_eq!(
                bin_put_attempt_count(&stopped.state),
                before,
                "confirmed bin was sent again, first recovery={first_recovery}, second recovery={second_recovery}"
            );
            assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
        }
    }
}

/// Finds the upload record in the stopped store.
pub(super) fn upload_record(stopped: &Stopped) -> std::path::PathBuf {
    let input = input(&stopped.tree, &stopped.paths);
    let scope = input.scope.as_ref().unwrap().digest().unwrap();
    let name = crate::overlay_store::upload_progress::file_name(&scope, &input.volume);
    stopped.paths.store.join(name)
}

#[test]
fn unanswered_upload_is_recorded_without_a_confirmation() {
    use crate::overlay_test_support::BinPutFault;
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let stopped = stop(fixture);
    let mut trace = BinPuts::default();
    trace.faults.insert(0, BinPutFault::Unavailable);
    stopped.state.lock().unwrap().bin_puts = Some(trace);
    assert!(recover_stopped(&stopped, crate::FaultControl::default()).is_err());
    assert_eq!(bin_put_attempt_count(&stopped.state), 1);
    let record = std::fs::read(upload_record(&stopped)).expect("interrupted PUT left no record");
    assert_eq!(
        record.len(),
        80,
        "an unanswered bin must leave zero index rows"
    );
    assert_eq!(
        &record[10..12],
        &[0, 1],
        "only the in-flight bit should be set"
    );

    recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
    let state = stopped.state.lock().unwrap();
    let attempts = &state.bin_puts.as_ref().unwrap().attempts;
    assert!(
        attempts
            .iter()
            .skip(1)
            .any(|attempt| attempt.pieces.contains(&GrainId::of(DIRTY)))
    );
    assert!(
        !upload_record(&stopped).exists(),
        "landing left an upload record"
    );
}

#[test]
fn corrupt_upload_record_is_replaced() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let stopped = stop(fixture);
    stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
    std::fs::write(upload_record(&stopped), b"truncated").unwrap();
    std::fs::set_permissions(
        upload_record(&stopped),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let cut = crate::FaultControl::default();
    cut.arm("sync.node_upload", "before", 2, crate::FaultAction::Fail);
    assert!(recover_stopped(&stopped, cut.clone()).is_err());
    assert_eq!(cut.sync_fired().len(), 1);
    assert_eq!(bin_put_attempt_count(&stopped.state), 1);
    assert_ne!(
        std::fs::read(upload_record(&stopped)).unwrap(),
        b"truncated"
    );
    recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
    assert_eq!(bin_put_attempt_count(&stopped.state), 1);
    assert!(!upload_record(&stopped).exists());
}

#[test]
fn resume_after_another_writer_publishes() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let stopped = stop(fixture);
    stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
    let cut = crate::FaultControl::default();
    cut.arm("sync.node_upload", "before", 2, crate::FaultAction::Fail);
    assert!(recover_stopped(&stopped, cut.clone()).is_err());
    assert_eq!(cut.sync_fired().len(), 1);
    assert_eq!(bin_put_attempt_count(&stopped.state), 1);
    let runtime = runtime();
    disjoint_head(&stopped.tree, &runtime);
    stopped.state.lock().unwrap().head_seq = remote_seq(&stopped.tree, &runtime);

    recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
    let mut ready = restart(&stopped, &Events::default()).unwrap();
    assert_eq!(read_back(&mut ready, b"a").unwrap(), DIRTY);
    assert_eq!(
        read_back(&mut ready, b"remote.txt").unwrap(),
        FOREIGN_CONTENT
    );
    let state = stopped.state.lock().unwrap();
    let trace = state.bin_puts.as_ref().unwrap();
    assert!(
        trace.attempts.len() > 1,
        "the new directory still needs a PUT"
    );
    let file = GrainId::of(DIRTY);
    assert!(trace.attempts[0].pieces.contains(&file));
    assert!(
        trace.attempts[1..]
            .iter()
            .all(|put| !put.pieces.contains(&file))
    );
}

#[test]
fn upload_progress_cuts_keep_the_journal_recoverable() {
    for (stage, phase, occurrence) in [
        ("overlay.upload_progress", "build", 1),
        ("overlay.upload_progress", "partial", 1),
        ("overlay.upload_progress", "sync", 2),
        ("overlay.upload_progress", "rename", 2),
        ("overlay.upload_progress", "after_rename", 2),
        ("overlay.upload_progress", "dir_sync", 2),
        ("overlay.upload_progress.remove", "before", 1),
        ("overlay.upload_progress.remove", "dir_sync", 1),
    ] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        let stopped = stop(fixture);
        stopped.state.lock().unwrap().bin_puts = Some(BinPuts {
            refuse_meta: stage == "overlay.upload_progress",
            ..BinPuts::default()
        });
        let faults = crate::FaultControl::default();
        faults.arm(stage, phase, occurrence, crate::FaultAction::Crash);
        let record = upload_record(&stopped);
        let temporary = record.with_extension("tmp");
        if stage == "overlay.upload_progress" {
            assert!(recover_stopped(&stopped, faults.clone()).is_err());
            let mut state = stopped.state.lock().unwrap();
            assert_eq!(state.publications.len(), 0);
            let puts = state.bin_puts.as_mut().unwrap();
            assert!(
                !puts.meta.is_empty(),
                "the first recovery did not reach the metadata PUT"
            );
            puts.refuse_meta = false;
            if phase == "partial" {
                assert!(std::fs::metadata(&temporary).unwrap().len() > 0);
            }
            drop(state);
            recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
            assert!(!record.exists());
            assert!(!temporary.exists());
        } else {
            recover_stopped(&stopped, faults.clone()).unwrap();
            assert_eq!(stopped.state.lock().unwrap().publications.len(), 1);
        }
        assert_eq!(faults.fired().len(), 1, "{stage} {phase}");
        assert_eq!(nesting::restart_and_read(&stopped, b"a").unwrap(), DIRTY);
        assert_eq!(stopped.state.lock().unwrap().publications.len(), 1);
        assert!(!record.exists());
        assert!(!temporary.exists());
    }
}

/// The sweep precedes write-open repair on mount and the area barrier on recovery.
#[test]
fn restart_removes_orphaned_upload_record_temporary_before_upload() {
    let mut orphan_after_cut = Vec::new();
    for recover in [false, true] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        let stopped = stop(fixture);
        let temporary = upload_record(&stopped).with_extension("tmp");
        crate::overlay_discard::tests::put(&temporary, b"partial upload record");
        stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
        let cut = crate::FaultControl::default();
        if recover {
            cut.arm("overlay.open.barrier", "area", 1, crate::FaultAction::Fail);
            assert!(residual::restart_or_recover(&stopped, true, &cut).is_err());
            assert_eq!(cut.fired().len(), 1);
        } else {
            // Block deferred write-open at its first directory repair.
            let txn = stopped.paths.store.join("txn");
            std::fs::remove_dir(&txn).unwrap();
            crate::overlay_discard::tests::put(&txn, b"not a staging directory");
            let error = restart_with_faults(&stopped, &cut).err().unwrap();
            assert_eq!(error.name(), "WritableStoreInputRefused");
            assert!(error.to_string().contains("/txn"), "{error}");
        }
        assert_eq!(bin_put_attempt_count(&stopped.state), 0);
        orphan_after_cut.push(temporary.exists());
    }
    assert_eq!(
        orphan_after_cut,
        [false, false],
        "mount or recovery admission left an orphaned temporary"
    );
}

#[test]
fn failed_record_write_uses_small_bins() {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let data = granary_core::testkit::fill(505, 10 * 1024 * 1024);
    create_large_file(&mut fixture.ready, "a", &data);
    let stopped = stop(fixture);
    stopped.state.lock().unwrap().bin_puts = Some(BinPuts::default());
    let faults = crate::FaultControl::default();
    faults.arm(
        "overlay.upload_progress",
        "build",
        1,
        crate::FaultAction::Fail,
    );
    recover_stopped(&stopped, faults.clone()).unwrap();
    assert_eq!(faults.fired().len(), 1);
    let trace = stopped.state.lock().unwrap();
    let puts = &trace.bin_puts.as_ref().unwrap().attempts;
    assert!(puts.len() >= 3);
    assert!(puts.iter().all(|put| put.len as u64
        <= granary_core::binfmt::BIN_RETRY_TARGET_BYTES
            + granary_core::binfmt::BIN_FIXED_HEADER_LEN as u64));
    drop(trace);
    assert_eq!(read_large_file(&stopped, b"a"), GrainId::of(&data));
}

#[test]
fn finishing_repeated_deadlines_advances_past_each_confirmed_bin() {
    use crate::overlay_test_support::BinPutFault;
    for recover in [false, true] {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let data = granary_core::testkit::fill(506, 12 * 1024 * 1024);
        create_large_file(&mut fixture.ready, "a", &data);
        let stopped = stop(fixture);
        let mut trace = BinPuts::default();
        let late = BinPutFault::Expire(std::time::Duration::from_mins(4));
        trace.faults.extend([(0, late), (2, late), (4, late)]);
        stopped.state.lock().unwrap().bin_puts = Some(trace);
        for expected in [1, 3, 5] {
            if recover {
                let error = recover_stopped(&stopped, crate::FaultControl::default()).unwrap_err();
                assert_eq!(error.to_string(), "intent refused: SyncDeadline");
            } else {
                let events = Events::default();
                let error = restart_paused(&stopped, &events)
                    .err()
                    .expect("the unanswered PUT should reach the mount deadline");
                assert_eq!(error.name(), "WritableAuthorityUnavailable", "{error:?}");
                assert_eq!(
                    start_endings(&events),
                    [("start".into(), "incomplete".into(), "deadline".into())]
                );
            }
            assert_eq!(bin_put_attempt_count(&stopped.state), expected);
        }
        residual::restart_or_recover(&stopped, recover, &crate::FaultControl::default()).unwrap();
        let trace = stopped.state.lock().unwrap();
        let puts = &trace.bin_puts.as_ref().unwrap().attempts;
        assert!(puts[0].len > 4 * 1024 * 1024);
        for (at, put) in puts.iter().enumerate().skip(1) {
            assert!(
                put.len as u64
                    <= granary_core::binfmt::BIN_RETRY_TARGET_BYTES
                        + granary_core::binfmt::BIN_FIXED_HEADER_LEN as u64
            );
            if put.stored.is_some() {
                assert!(
                    puts[at + 1..]
                        .iter()
                        .all(|other| other.digest != put.digest)
                );
            }
        }
        drop(trace);
        assert_eq!(read_large_file(&stopped, b"a"), GrainId::of(&data));
    }
}

#[test]
fn stale_in_flight_record_cannot_latch_small_bins_after_landing() {
    use crate::overlay_test_support::BinPutFault;
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let stopped = stop(fixture);
    let mut trace = BinPuts::default();
    trace.faults.insert(0, BinPutFault::Unavailable);
    stopped.state.lock().unwrap().bin_puts = Some(trace);
    assert!(recover_stopped(&stopped, crate::FaultControl::default()).is_err());
    let path = upload_record(&stopped);
    let bytes = std::fs::read(&path).unwrap();
    let permissions = std::fs::metadata(&path).unwrap().permissions();
    recover_stopped(&stopped, crate::FaultControl::default()).unwrap();
    let mut ready = restart(&stopped, &Events::default()).unwrap();
    let fresh = granary_core::testkit::fill(507, 10 * 1024 * 1024);
    create_large_file(&mut ready, "new", &fresh);
    drop(ready);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, permissions).unwrap();
    let before = bin_put_attempt_count(&stopped.state);
    let (header, _) = captured_records(&stopped.paths, &input(&stopped.tree, &stopped.paths));
    recover_with_faults(
        &stopped,
        header.writer,
        None,
        131,
        crate::FaultControl::default(),
    )
    .unwrap();
    let trace = stopped.state.lock().unwrap();
    let puts = &trace.bin_puts.as_ref().unwrap().attempts;
    assert_eq!(puts.len(), before + 1, "stale marker forced small bins");
    assert!(puts[before].len > 4 * 1024 * 1024);
    drop(trace);
    assert_eq!(read_large_file(&stopped, b"new"), GrainId::of(&fresh));
}

/// Reads a landed file to EOF through the restarted mount's bounded reads.
fn read_large_file(stopped: &Stopped, name: &[u8]) -> GrainId {
    let mut ready = restart(stopped, &Events::default()).unwrap();
    let backend = ready.backend_for_test();
    let object = backend.overlay_open(&handler_path(name)).unwrap().unwrap();
    backend.prepare_object(object).unwrap();
    let mut bytes = Vec::new();
    loop {
        let next = backend
            .read_object(object, bytes.len() as u64, 65_536)
            .unwrap();
        if next.is_empty() {
            break;
        }
        bytes.extend_from_slice(&next);
    }
    backend.overlay_close(object).unwrap();
    GrainId::of(&bytes)
}
