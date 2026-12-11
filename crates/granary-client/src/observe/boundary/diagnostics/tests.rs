// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
#[cfg(feature = "overlay-fault-tests")]
use crate::observe::boundary::{
    FaultPhase, OverlayFaultPoint, SyncFaultPhase, SyncFaultPoint, SyncObjectKind,
};
use crate::observe::boundary::{FilterDetail, FilterSource, PublishOperationId, RecoveryClass};
use crate::observe::{FilterRejection, LogDestination, OperationKind, Outcome, RetryReason};
use crate::{LogFormat, observe::tests::Capture};
use tracing_subscriber::EnvFilter;

mod fixtures;
mod scan;
mod seeded;

#[test]
fn the_detach_target_diagnostic_reports_its_class_and_never_the_path() {
    let output = Capture::default();
    let subscriber =
        super::super::closed_subscriber(LogFormat::Json, EnvFilter::new("warn"), output.clone());
    tracing::subscriber::with_default(subscriber, || {
        OperatorDiagnostic::gran_mount_detach_target_unavailable_lazy_detach_cannot_be(
            FailureClass::Unavailable,
        )
        .emit();
    });
    let lines = output.lines();
    assert_eq!(lines.len(), 1, "the diagnostic must emit");
    assert!(
        lines[0].contains("\"error\":\"unavailable\""),
        "the detach diagnostic lost its failure class: {}",
        lines[0]
    );
}

#[test]
fn every_diagnostic_names_the_callsite_its_values_are_built_for() {
    let diagnostics = fixtures::diagnostics();
    assert_eq!(diagnostics.len(), 107, "nonempty exhaustive inventory");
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
        let output = Capture::default();
        let subscriber =
            super::super::closed_subscriber(format, EnvFilter::new("trace"), output.clone());
        tracing::subscriber::with_default(subscriber, || {
            let events = fixtures::diagnostics();
            assert_eq!(
                events.len(),
                107,
                "nonempty exhaustive constructor inventory"
            );
            for event in events {
                event.emit();
            }
        });
        let lines = output.lines();
        assert_eq!(lines.len(), 107, "no event lost or refused");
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
        if format == LogFormat::Text {
            assert!(lines.iter().any(|line| line.contains("INFO granary_client::resolve: structure walk round=7 outcome=need needs=7 hints=7 admits=7 pool_len=7 pool_used=7")), "structure instrument spelling");
        }
    }
}

/// Records which events the encoder marks as routine progress, the class
/// `--quiet` hides on a terminal.
#[derive(Clone, Default)]
struct RoutineCapture(std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>);

impl super::super::RecordWriter for RoutineCapture {
    fn write_record(&self, _record: &super::super::LogRecord) {}

    fn write_event(
        &self,
        record: &super::super::LogRecord,
        _level: tracing::Level,
        routine_progress: bool,
    ) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((
                String::from_utf8_lossy(record.as_bytes()).into_owned(),
                routine_progress,
            ));
    }
}

/// Only the structure walk's `need`/`done` steps are routine progress among
/// the operator diagnostics; every other one reports a result, a warning or
/// a failure, the mount teardown counters included, so `--quiet` keeps it.
#[test]
fn only_structure_walk_steps_are_routine_progress() {
    let output = RoutineCapture::default();
    let subscriber =
        super::super::closed_subscriber(LogFormat::Text, EnvFilter::new("trace"), output.clone());
    tracing::subscriber::with_default(subscriber, || {
        for event in fixtures::diagnostics() {
            event.emit();
        }
    });
    let routine = output
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(routine.len(), 107, "every diagnostic reached the writer");
    let teardown = routine
        .iter()
        .filter(|(line, _)| line.contains("teardown.read.path.counters"))
        .collect::<Vec<_>>();
    assert_eq!(teardown.len(), 1, "the teardown counters premise");
    let routine = routine
        .iter()
        .filter(|(_, routine)| *routine)
        .map(|(line, _)| line.as_str())
        .collect::<Vec<_>>();
    assert!(
        routine.iter().all(|line| line.contains("structure walk")),
        "only structure walk steps are routine progress: {routine:?}"
    );
}

/// The overlay sweep reports a completed cleanup (files and bytes removed),
/// a result, so `--quiet` keeps it; the startup `log.config` restatement is
/// routine progress.
#[test]
fn the_overlay_sweep_is_a_result_and_log_config_is_progress() {
    let output = RoutineCapture::default();
    let subscriber =
        super::super::closed_subscriber(LogFormat::Text, EnvFilter::new("trace"), output.clone());
    tracing::subscriber::with_default(subscriber, || {
        crate::observe::overlay_sweep(3, 4096);
        crate::observe::log_config(LogFormat::Text, crate::observe::LogDestination::Stderr);
    });
    let captured = output
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let routine = |needle: &str| {
        captured
            .iter()
            .find(|(line, _)| line.contains(needle))
            .map(|(_, routine)| *routine)
    };
    assert_eq!(routine("overlay"), Some(false), "{captured:?}");
    assert_eq!(routine("log"), Some(true), "{captured:?}");
}
