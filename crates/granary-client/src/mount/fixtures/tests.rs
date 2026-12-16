// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{ORDINARY_WALK, PREFETCH_WALK, assert_completed_walk};
use crate::{LogFormat, OperatorDiagnostic, WalkOutcome, test_events::Events};

#[test]
fn completed_walk_check_reads_real_text_formatters() {
    for stock in [true, false] {
        let output = Events::default();
        let subscriber: Box<dyn tracing::Subscriber + Send + Sync> = if stock {
            Box::new(
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_writer(output.clone())
                    .finish(),
            )
        } else {
            output.formatted(LogFormat::Text)
        };
        let recorded = || String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        tracing::subscriber::with_default(subscriber, || {
            OperatorDiagnostic::structure_walk(1, WalkOutcome::Need, 1, 0, 0, 0, 0).emit();
            let unfinished = recorded();
            assert!(unfinished.contains("structure walk"), "{unfinished}");
            assert!(
                std::panic::catch_unwind(|| assert_completed_walk(&unfinished, PREFETCH_WALK))
                    .is_err(),
                "a trace with zero completed walks satisfied the assertion"
            );

            OperatorDiagnostic::structure_walk(2, WalkOutcome::Done, 1, 1, 1, 0, 0).emit();
            assert_completed_walk(&recorded(), PREFETCH_WALK);
        });
    }
}

#[test]
fn completed_walk_check_rejects_extra_done_events() {
    let expected =
        format!("INFO granary_client::resolve: structure walk {PREFETCH_WALK} pool_len=0");
    let extra = format!("INFO granary_client::resolve: structure walk {ORDINARY_WALK} pool_len=0")
        .replace("outcome=done", r#"outcome="done""#);
    let trace = format!("{expected}\n{extra}");

    assert_completed_walk(&expected, PREFETCH_WALK);
    assert_completed_walk(&extra, ORDINARY_WALK);
    assert!(
        std::panic::catch_unwind(|| assert_completed_walk(&trace, PREFETCH_WALK)).is_err(),
        "the mount assertion accepted an unexpected second completed walk"
    );
}
