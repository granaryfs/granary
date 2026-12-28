// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Reruns one test in a child process, for client and CLI tests that change
//! the state of their whole process.

use std::process::Command;

/// The variable that names, in the child, the test that it runs.
const CHILD: &str = "GRANARY_TEST_CHILD";

/// Returns `true` in a child process that runs only the test `identity`.
///
/// In the parent it starts that child, waits for it and returns `false`, so
/// the caller goes on only when it gets `true`. `identity` is the full name of
/// the calling test, without the crate name. `configure` can change the
/// child's environment first, and can clear it. It must not add arguments:
/// another test name would count as a pass too.
///
/// # Panics
/// Panics in the parent if the child does not start, if it fails, or if it
/// does not run exactly one passing test, as with an outdated `identity`.
#[must_use = "the parent must not run the body of the test"]
#[track_caller]
pub fn in_test_child(identity: &str, configure: impl FnOnce(&mut Command)) -> bool {
    if std::env::var_os(CHILD).is_some_and(|name| name == identity) {
        return true;
    }
    let test_binary = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => panic!("find the test binary: {error}"),
    };
    let mut child = Command::new(test_binary);
    configure(&mut child);
    child
        .args(["--exact", identity, "--nocapture"])
        .env(CHILD, identity);
    let output = match child.output() {
        Ok(output) => output,
        Err(error) => panic!("start {identity} in a child: {error}"),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    // A child that runs no test also exits with 0.
    assert!(
        output.status.success() && stdout.matches("test result: ok. 1 passed;").count() == 1,
        "{identity} in a child: {}\nstdout:\n{stdout}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    false
}
