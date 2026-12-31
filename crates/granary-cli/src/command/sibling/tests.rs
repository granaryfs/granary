// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::io;
use std::process::Command;
use std::time::Duration;

use granary_client::{SyncRuntime as _, TokioSyncRuntime};

use super::super::SERVER_EXECUTABLE;
use super::{
    ExecError, ExecPolicy, VERSION_TIMEOUT, exec_sibling, finish_version_probe, kill_and_reap,
    probe_version, read_server_version, spawn_version_probe,
};
use crate::tests::tainted_only;

/// The server goes through the same process admission as an add-on.
#[test]
fn server_sibling_refuses_set_id_credentials() {
    let error = exec_sibling(
        SERVER_EXECUTABLE,
        &[],
        &tainted_only(),
        ExecPolicy::CheckSelfLink,
    );
    assert!(
        matches!(&error, ExecError::SetId(message) if message.contains("set_id_tainted=true")),
        "{error:?}"
    );
}

/// The version probe refuses set-ID credentials before resolving the sibling.
#[test]
fn version_refuses_set_id_credentials() {
    let version = read_server_version(&tainted_only());
    assert!(matches!(version, Err(ExecError::SetId(_))), "{version:?}");
}

#[test]
fn a_failed_kill_does_not_wait() -> io::Result<()> {
    let mut child = Command::new("/bin/sleep").arg("3").spawn()?;
    let error = kill_and_reap(&mut child, |_| Err(io::ErrorKind::PermissionDenied.into()));
    let status = child.try_wait()?;
    if status.is_none() {
        child.kill()?;
        child.wait()?;
    }
    assert!(
        status.is_none(),
        "wait collected the server after kill failed"
    );
    assert!(matches!(error, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
    Ok(())
}

#[test]
fn version_accepts_a_ready_answer_at_the_deadline() -> io::Result<()> {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "printf 'granary-server 1\\n'"]);
    let (reader, mut child) = spawn_version_probe(command)?;
    assert!(child.wait()?.success());
    let answer = finish_version_probe(reader, child, Duration::ZERO);
    assert_eq!(answer.as_deref(), Some("granary-server 1"));
    Ok(())
}

/// The limit still applies after the server closed its stdout.
#[test]
fn version_reaps_a_sleeping_child_at_the_supplied_timeout() -> io::Result<()> {
    assert_eq!(VERSION_TIMEOUT, Duration::from_secs(1), "docs/cli.md");
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        "printf 'granary-server 1\\n'; exec 1>&-; exec /bin/sleep 9",
    ]);
    let (reader, child) = spawn_version_probe(command)?;
    let pid = child.id().to_string();
    // Longer than the product's limit, so using that one ends too early.
    let timeout = Duration::from_millis(1200);
    let start = TokioSyncRuntime.now().into_std();
    assert_eq!(finish_version_probe(reader, child, timeout), None);
    let elapsed = start.elapsed();
    let still_present = Command::new("/bin/kill").args(["-0", &pid]).output()?;
    assert!(
        !still_present.status.success(),
        "server {pid} was not reaped"
    );
    assert!(
        (timeout..Duration::from_secs(6)).contains(&elapsed),
        "{timeout:?} timeout took {elapsed:?}"
    );
    Ok(())
}

#[test]
fn version_does_not_wait_for_a_descendant_that_holds_stdout() -> io::Result<()> {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "/bin/sleep 9 & printf 'granary-server 1\\n'"]);
    let (reader, mut child) = spawn_version_probe(command)?;
    // The descendant holds stdout once its parent has exited.
    assert!(child.wait()?.success());
    let start = TokioSyncRuntime.now().into_std();
    let answer = finish_version_probe(reader, child, Duration::from_millis(25));
    assert_eq!(answer, None);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    Ok(())
}

/// The byte limit stops an endless writer before the time limit.
#[test]
fn version_reaps_a_child_that_exceeds_the_output_limit() -> std::io::Result<()> {
    let (reader, child) = spawn_version_probe(Command::new("/usr/bin/yes"))?;
    let pid = child.id().to_string();
    let started = TokioSyncRuntime.now().into_std();
    assert_eq!(
        finish_version_probe(reader, child, Duration::from_secs(10)),
        None
    );
    let elapsed = started.elapsed();
    let still_present = Command::new("/bin/kill").args(["-0", &pid]).output()?;
    assert!(
        !still_present.status.success(),
        "server {pid} was not reaped"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "output limit took {elapsed:?}"
    );
    Ok(())
}

#[test]
fn version_accepts_only_one_complete_successful_server_line() {
    let at_limit = format!("granary-server {}", "x".repeat(240));
    let at_limit_script = format!("printf '%s\\n' '{at_limit}'");
    let over_limit_script = format!("printf 'granary-server {}\\n'", "x".repeat(241));
    for (case, body, answer) in [
        ("older", "echo usage >&2; exit 64", None),
        ("silent", "exit 0", None),
        ("wrong word", "printf 'server 1\\n'", None),
        (
            "two lines",
            "printf 'granary-server 1\\ngranary-server 2\\n'",
            None,
        ),
        ("no newline", "printf 'granary-server 1'", None),
        (
            "colour",
            "printf 'granary-server \\033[31m1\\033[0m\\n'",
            None,
        ),
        ("empty", "printf 'granary-server \\n'", None),
        ("spaces", "printf 'granary-server v 1\\n'", None),
        ("non-ASCII", "printf 'granary-server é\\n'", None),
        (
            "failure after a valid line",
            "printf 'granary-server 1\\n'; exit 1",
            None,
        ),
        (
            "at limit",
            at_limit_script.as_str(),
            Some(at_limit.as_str()),
        ),
        ("over limit", over_limit_script.as_str(), None),
    ] {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", body]);
        assert_eq!(
            probe_version(command, Duration::from_secs(10)).as_deref(),
            answer,
            "{case}"
        );
    }
}
