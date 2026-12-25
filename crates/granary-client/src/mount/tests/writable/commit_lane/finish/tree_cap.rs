// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A start warns once, from the version it ends on, when no commit of that
//! version fits the overlay cap.

use super::*;
use crate::local_report::reports_of;

/// What a start reported about its cap, and its number of names and minimum.
struct Started {
    warnings: Vec<String>,
    names: u64,
    minimum: u64,
}

/// Run `start` and keep the cap warnings it wrote on this thread.
fn started(start: impl FnOnce() -> Result<Readiness, WritableStartError>) -> Started {
    let (result, mut warnings) = reports_of(start);
    let mut ready = result.unwrap_or_else(|error| panic!("the start is not refused: {error}"));
    let (names, minimum) = ready
        .mediator_for_test()
        .commit_minimum_for_test()
        .unwrap_or_else(|| panic!("a finished start knows its names"));
    warnings.retain(|line| line.starts_with("gran mount: warning: the overlay cap"));
    Started {
        warnings,
        names,
        minimum,
    }
}

/// A first mount of `tree` under `cap`, on its own empty store.
fn first_mount(tree: &PublishedTree, cap: u64) -> Started {
    let paths = Paths::new();
    let input = WritableStart {
        overlay_cap_bytes: cap,
        ..input(tree, &paths)
    };
    started(|| attempt(&input, tree, "valid", &Events::default()).0)
}

/// A restart under `cap` that finishes a landed commit whose head brought in
/// 40 more files, and the names of the version it started from.
fn finishing_start(cap: u64) -> (Started, u64) {
    let remote: Vec<String> = (0..40).map(|n| format!("remote/file-{n:02}")).collect();
    let remote: Vec<&str> = remote.iter().map(String::as_str).collect();
    let (_, stopped) = recorded_landing(crate::SyncProfile::DurablePrepared, &remote, DIRTY, 0);
    let before = first_mount(&mounted_operation_tree(), 268_435_456).names;
    let input = WritableStart {
        overlay_cap_bytes: cap,
        ..input(&stopped.tree, &stopped.paths)
    };
    let start = started(|| restart_with(&input, &stopped.tree, &stopped.state, &Events::default()));
    (start, before)
}

/// The one warning of a start whose cap is one byte below its tree's minimum.
fn assert_one_warning(start: &Started) {
    assert_eq!(
        start.warnings,
        [crate::overlay_store::tests::capacity_warning(
            crate::overlay_store::tests::CapacityWarning::Tree,
            Some(start.names),
            start.minimum - 1,
            Some(start.minimum),
            crate::local_report::CapRetry::Mount,
        )]
    );
}

#[test]
fn a_first_mount_warns_once_below_the_minimum_and_not_at_it() {
    let tree = mounted_operation_tree();
    let roomy = first_mount(&tree, 268_435_456);
    let at = first_mount(&tree, roomy.minimum);
    let below = first_mount(&tree, roomy.minimum - 1);
    assert_eq!(
        (roomy.warnings, at.warnings),
        (Vec::<String>::new(), Vec::<String>::new())
    );
    assert_eq!(below.minimum, roomy.minimum);
    assert_one_warning(&below);
}

/// Finishing an earlier process's landing gives no warning of its own; the
/// one that follows counts the names of the version that the finish ends on.
#[test]
fn a_start_that_finishes_a_landing_warns_from_the_final_version() {
    let (roomy, before) = finishing_start(268_435_456);
    assert!(roomy.names > before + 40, "{} names", roomy.names);
    let (at, _) = finishing_start(roomy.minimum);
    let (below, _) = finishing_start(roomy.minimum - 1);
    assert_eq!(
        (roomy.warnings, at.warnings),
        (Vec::<String>::new(), Vec::<String>::new())
    );
    assert_eq!(below.minimum, roomy.minimum);
    assert_one_warning(&below);
}
