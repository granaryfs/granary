// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::super::tests::capture_routine;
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
    assert_eq!(routine.len(), 109, "every diagnostic reached the writer");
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

/// The name in a migration table cell, which holds one backticked name.
fn name_cell<'a>(cell: &'a str, line: &str) -> &'a str {
    cell.trim()
        .strip_prefix('`')
        .and_then(|cell| cell.strip_suffix('`'))
        .filter(|name| !name.is_empty() && !name.contains('`'))
        .unwrap_or_else(|| panic!("not a name cell: {line:?}"))
}

/// The operator document publishes core's table of earlier diagnostic names
/// row for row, every row of it a pair of names, and each current name in it
/// is a registered diagnostic.
#[test]
fn the_operator_document_publishes_the_earlier_diagnostic_names() {
    let doc = include_str!("../../../../../../docs/operating-client-observability.md");
    let section = doc
        .split("### Diagnostic names\n")
        .nth(1)
        .and_then(|rest| rest.split("\n#").next())
        .unwrap_or_else(|| panic!("no diagnostic names section"));
    let table: Vec<&str> = section
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        section.lines().filter(|line| line.contains('|')).count(),
        table.len(),
        "the section has one table"
    );
    let mut rows = table.into_iter();
    assert_eq!(rows.next(), Some("| earlier name | current name |"));
    assert_eq!(rows.next(), Some("|---|---|"));
    let mut documented: Vec<(&str, &str)> = rows
        .map(|line| match line.split('|').collect::<Vec<_>>()[..] {
            ["", earlier, current, ""] => (name_cell(earlier, line), name_cell(current, line)),
            _ => panic!("not a two-cell row: {line:?}"),
        })
        .collect();
    let mut core: Vec<(&str, &str)> = granary_core::support::bundle_record_renames().collect();
    documented.sort_unstable();
    core.sort_unstable();
    assert_eq!(core.len(), 105);
    assert_eq!(documented, core);
    let registered: Vec<&str> = super::super::registry()
        .values()
        .map(|meta| meta.name())
        .collect();
    for (_, current) in core {
        assert!(registered.contains(&current), "{current} is not registered");
    }
}
