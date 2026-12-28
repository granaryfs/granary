// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::super::tests::capture_routine;
use super::*;
use crate::LogFormat;
#[cfg(feature = "overlay-fault-tests")]
use crate::observe::boundary::{
    FaultPhase, OverlayFaultPoint, SyncFaultPhase, SyncFaultPoint, SyncObjectKind,
};
use crate::observe::boundary::{FilterDetail, FilterSource, PublishOperationId, RecoveryClass};
use crate::observe::tests::capture;
use crate::observe::{FilterRejection, LogDestination, OperationKind, Outcome, RetryReason};

mod fixtures;
mod scan;
mod seeded;

/// Every earlier name in the bundle rename table maps to a registered client diagnostic.
#[test]
fn earlier_diagnostic_names_map_to_registered_diagnostics() {
    let mut renames = granary_core::support::bundle_record_renames().peekable();
    assert!(
        renames.peek().is_some(),
        "there are earlier diagnostic names"
    );
    for (earlier, current) in renames {
        assert!(
            SITES.iter().any(|meta| meta.name() == current),
            "{earlier} maps to {current}, which is absent from the client diagnostic sites"
        );
    }
}

#[test]
fn the_detach_target_diagnostic_reports_its_class_and_never_the_path() {
    let lines = capture(LogFormat::Json, "warn", || {
        OperatorDiagnostic::gran_mount_detach_target_unavailable_lazy_detach_cannot_be(
            FailureClass::Unavailable,
        )
        .emit();
    });
    assert_eq!(lines.len(), 1, "the diagnostic must emit");
    assert!(
        lines[0].contains("\"error\":\"unavailable\""),
        "the detach diagnostic lost its failure class: {}",
        lines[0]
    );
}

/// The operator sees which signal stopped a mount, whichever it was.
#[test]
fn the_shutdown_diagnostic_names_each_signal() {
    let names = ["SIGINT", "SIGTERM", "SIGHUP", "other"];
    assert_eq!(
        SignalKind::ALL
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>(),
        names
    );
    for format in [LogFormat::Text, LogFormat::Json] {
        for name in names {
            let lines = capture(format, "info", || {
                OperatorDiagnostic::gran_mount_received_signal_unmounting(
                    SignalKind::from_adapter(name),
                )
                .emit();
            });
            assert!(
                matches!(&lines[..], [line] if line.contains("received signal, unmounting")
                    && line.contains(name)),
                "{name}: {lines:?}"
            );
        }
    }
}

#[test]
fn every_diagnostic_names_the_callsite_its_values_are_built_for() {
    let diagnostics = fixtures::diagnostics();
    assert_eq!(diagnostics.len(), 109, "nonempty exhaustive inventory");
    for diagnostic in diagnostics {
        let event = ClientEvent {
            payload: Payload::Diagnostic(diagnostic.inner),
        };
        assert!(
            std::ptr::eq(event.meta(), event.fields().0),
            "meta and fields disagree for {:?}",
            event.meta().name()
        );
    }
}

#[test]
fn every_diagnostic_schema_admits_its_typed_constructor_in_both_formats() {
    for format in [LogFormat::Text, LogFormat::Json] {
        let lines = capture(format, "trace", || {
            let events = fixtures::diagnostics();
            assert_eq!(
                events.len(),
                109,
                "nonempty exhaustive constructor inventory"
            );
            for event in events {
                event.emit();
            }
        });
        assert_eq!(lines.len(), 109, "no event lost or refused");
        assert!(
            lines
                .iter()
                .all(|line| !line.contains("log.record_refused")),
            "legitimate schemas admitted: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("dropped_records") && line.contains('7'))
        );
        assert!(lines.iter().any(
            |line| line.contains("structure walk") && line.contains("granary_client::resolve")
        ));
        let missing_journal = lines
            .iter()
            .find(|line| line.contains("cache snapshot present with no journal"))
            .expect("the missing-journal warning must emit");
        assert!(
            missing_journal.contains(
                "\"cache snapshot present with no journal. Recreating an empty journal\""
            ),
            "unexpected missing-journal warning: {missing_journal}"
        );
        if format == LogFormat::Text {
            assert!(lines.iter().any(|line| line.contains("INFO granary_client::resolve: structure walk round=7 outcome=need needs=7 hints=7 admits=7 pool_len=7 pool_used=7")), "structure instrument spelling");
        }
    }
}

/// Only the structure walk's `need`/`done` steps are routine progress among
/// the operator diagnostics; every other one reports a result, a warning or
/// a failure, the mount teardown counters included, so `--quiet` keeps it.
#[test]
fn only_structure_walk_steps_are_routine_progress() {
    let routine = capture_routine(|| {
        for event in fixtures::diagnostics() {
            event.emit();
        }
        fixtures::structure_walk(WalkOutcome::Done).emit();
        fixtures::structure_walk(WalkOutcome::Error).emit();
    });
    assert_eq!(routine.len(), 111, "every diagnostic reached the writer");
    let teardown = routine
        .iter()
        .filter(|(line, _)| line.contains("client.mount.read_counters"))
        .collect::<Vec<_>>();
    assert_eq!(teardown.len(), 1, "the teardown counters premise");
    let mut outcomes = Vec::new();
    for (line, is_routine) in &routine {
        if line.contains("structure walk") {
            let outcome = line
                .split_ascii_whitespace()
                .find_map(|field| field.strip_prefix("outcome="))
                .expect("structure walk outcome");
            outcomes.push((outcome, *is_routine));
        } else {
            assert!(!is_routine, "quiet must keep this diagnostic: {line}");
        }
    }
    assert_eq!(outcomes, [("need", true), ("done", true), ("error", false)]);
}
