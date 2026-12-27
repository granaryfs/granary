// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Fixtures the unit tests of more than one module use.

use std::fs;
use std::path::PathBuf;

/// Creates the scratch directory of one test, after an attempt to remove what
/// an earlier run left there. `area` names the module under test and `name` the
/// test.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "test scratch-dir naming; disallowed_methods has no allow-in-tests knob"
)]
pub(crate) fn scratch(area: &str, name: &str) -> PathBuf {
    // Process-unique: two `cargo nextest` runs in two worktrees would
    // otherwise delete each other's fixtures.
    let dir = std::env::temp_dir().join(format!(
        "granary-bench-{area}-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}
