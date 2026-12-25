// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A dirty journal's refusals for the cap outside a commit's own reservation
//! tell the operator how many names there are and what the step needed.

use super::*;
use crate::local_report::reports_of;

/// Run `step` with a cap equal to what the overlay already holds, and return
/// its result, the reports it wrote and that cap.
fn at_a_full_cap(
    f: &mut Fixture,
    step: impl FnOnce(&mut Fixture) -> Result<(), OverlayError>,
) -> (Result<(), String>, Vec<String>, u64) {
    let summary = f.overlay.observation(&f.store, &f.owner).unwrap().summary;
    let cap = summary.charged_bytes + summary.reserved_bytes + summary.captured_bytes;
    f.overlay.cap_for_test(cap);
    let (result, reports) = reports_of(|| step(f).map_err(|error| error.to_string()));
    (result, reports, cap)
}

fn refusal(names: usize, cap: u64, minimum: u64) -> (Result<(), String>, Vec<String>, u64) {
    (
        Err(OverlayError::NoSpace.to_string()),
        vec![capacity_warning(
            CapacityWarning::Overlay,
            Some(names as u64),
            cap,
            Some(minimum),
            crate::local_report::CapRetry::Mount,
        )],
        cap,
    )
}

/// The writer record that a start raises before it captures a dirty journal.
#[test]
fn a_refused_ceiling_names_what_it_needed() {
    let mut f = Fixture::new();
    let id = f.create();
    f.write(id, b"not yet published");
    let writer = f.io.bytes(&f.overlay.area.join("writer")).len() as u64;
    let observed = at_a_full_cap(&mut f, |f| f.overlay.raise_ceiling(&mut f.store, 101));
    let cap = observed.2;
    assert_eq!(observed, refusal(1, cap, cap + writer));
}

/// The journal image that drops the boundary of a commit that was never sent.
#[test]
fn a_refused_replacement_names_what_it_needed() {
    let mut f = Fixture::new();
    let id = f.create();
    f.write(id, b"not yet published");
    let capture = f.overlay.capture_boundary(&mut f.store, &f.owner).unwrap();
    let boundary = f
        .overlay
        .record_boundary(
            &mut f.store,
            &f.owner,
            capture,
            GrainId::of(b"unsent"),
            [7; 16],
        )
        .unwrap();
    let charged = f.overlay.charge().unwrap();
    let reserve = f.overlay.config.ownership_completion_reserve;
    f.overlay.cap_for_test(charged + reserve);
    let (result, reports) = reports_of(|| {
        f.overlay
            .replace_rejected(&mut f.store, &f.owner, boundary, [7; 16])
            .map_err(|error| error.to_string())
    });
    f.overlay.cap_for_test(1_048_576);
    f.overlay
        .replace_rejected(&mut f.store, &f.owner, boundary, [7; 16])
        .unwrap();
    let image = f.io.bytes(&f.overlay.journal_path()).len() as u64;
    let cap = charged + reserve;
    assert_eq!((result, reports, cap), refusal(1, cap, cap + image));
}

/// Writes that take the last room while a sync waits for its registration.
/// The sync's record is then refused before the stage's mark is written.
#[test]
fn a_file_sync_refused_after_its_registration_names_what_it_needed() {
    let mut f = Fixture::new();
    let id = f.create();
    f.write(id, b"to be synced");
    let capture = f.overlay.capture(&mut f.store, &f.owner, id).unwrap();
    f.overlay
        .flush_boundary(&mut f.store, &f.owner, &capture)
        .unwrap();
    let room = f.overlay.config.cap;
    let cap = f.overlay.charge().unwrap() + f.overlay.config.ownership_completion_reserve + 4_096;
    f.overlay.cap_for_test(cap);
    let (filled, reports) = reports_of(|| {
        std::iter::repeat_with(|| {
            f.overlay
                .write(&mut f.store, &f.owner, id, 0, b"w")
                .map_err(|error| error.to_string())
        })
        .find_map(Result::err)
    });
    let no_space = OverlayError::NoSpace.to_string();
    assert_eq!(filled.as_ref(), Some(&no_space));
    // The program that writes gets the error itself.
    assert_eq!(reports, Vec::<String>::new());

    let receipt = RegisteredCapture {
        capture,
        writer: [17; 16],
        generation: 1,
        prepared_root: grain(2),
        content: GrainId::of(b"to be synced"),
    };
    let stage = f.io.bytes(&f.overlay.stage_path(id));
    let record = Record::FileSynced {
        stage_id: id,
        synced_size: receipt.capture.size,
        content: receipt.content,
        generation: receipt.generation,
        prepared_root: receipt.prepared_root,
    };
    let (frame, length, completion) = {
        let journal = f.overlay.journal.lock().unwrap();
        let seq = journal.state.next_seq();
        let frame = codec::encode_record(&journal.header, seq, &record).unwrap();
        (
            frame.len() as u64,
            journal.length,
            journal.completion.clone(),
        )
    };
    let held = |measured: Measured| measured.charged + measured.reserved + measured.captured;
    let measured = f.overlay.measure(length + frame, 1, &completion).unwrap();
    let minimum = held(measured) + frame;
    let Some(CapacityExhaustion::Measured(write)) = f.overlay.capacity_exhaustion else {
        panic!("expected a measured write refusal");
    };
    assert_ne!(
        write.charged + write.reserved + write.captured + write.needed,
        minimum,
        "the refused write needed as much"
    );
    let (refused, reports) = reports_of(|| {
        f.overlay
            .record_file_synced(&mut f.store, &f.owner, &receipt)
            .map_err(|error| error.to_string())
    });
    let (_, line, _) = refusal(1, cap, minimum);
    assert_eq!((refused, reports), (Err(no_space), line));
    assert_eq!(f.io.bytes(&f.overlay.stage_path(id)), stage);

    // Nothing is poisoned: with room, the same registration is recorded.
    f.overlay.cap_for_test(room);
    f.overlay
        .record_file_synced(&mut f.store, &f.owner, &receipt)
        .unwrap();
}

#[test]
fn an_overflow_after_a_refused_write_reports_no_finite_minimum() {
    let mut f = Fixture::new();
    let id = f.create();
    f.write(id, b"dirty");
    f.overlay.reserve_engine_graph(1).unwrap();
    let (write, reports, cap) = at_a_full_cap(&mut f, |f| {
        f.overlay
            .write(&mut f.store, &f.owner, id, 0, b"w")
            .map(drop)
    });
    assert_eq!(write, Err(OverlayError::NoSpace.to_string()));
    assert!(reports.is_empty(), "{reports:?}");
    assert!(matches!(
        f.overlay.capacity_exhaustion,
        Some(CapacityExhaustion::Measured(CapacityMeasurement {
            minimum: Some(_),
            ..
        }))
    ));

    let (result, reports) = reports_of(|| f.overlay.reserve_engine_graph(u64::MAX));
    assert!(matches!(result, Err(OverlayError::NoSpace)));
    assert_eq!(
        reports,
        [capacity_warning(
            CapacityWarning::Overlay,
            Some(1),
            cap,
            None,
            crate::local_report::CapRetry::Mount,
        )]
    );
    assert!(f.overlay.capacity_exhaustion.is_none());
}

#[test]
fn installing_a_landing_through_a_plan_resets_the_warning_limit() {
    let mut f = Fixture::new();
    f.create();
    let proof = f.boundary_proof();
    let proof = f.landing(proof);
    let room = f.overlay.config.cap;
    let plan = f
        .overlay
        .prepare_replacement(&mut f.store, &f.owner, proof)
        .unwrap();
    let now = crate::SyncRuntime::now(&crate::TokioSyncRuntime);
    f.overlay
        .install_coalescer(Some(CoalesceClock(Arc::new(move || now))), Arc::default());
    let refuse = |f: &mut Fixture| {
        f.overlay.cap_for_test(1);
        let (result, reports) = reports_of(|| f.overlay.raise_ceiling(&mut f.store, 101));
        assert!(result.is_err(), "{result:?}");
        f.overlay.cap_for_test(room);
        reports
    };
    assert_eq!(refuse(&mut f).len(), 1);
    assert!(refuse(&mut f).is_empty());

    f.overlay
        .install_replacement(&mut f.store, &f.owner, plan)
        .unwrap();
    assert_eq!(refuse(&mut f).len(), 1);
    assert!(refuse(&mut f).is_empty());
}
