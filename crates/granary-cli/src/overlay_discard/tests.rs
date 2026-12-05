// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

const PROBE_COMPLETED: &str = "discard plan refusal probe completed";

#[test]
fn plan_and_discard_require_distinct_exact_flags() {
    let mut args = ["discard", "--store-dir", "/store", "--scope"]
        .map(OsString::from)
        .to_vec();
    args.push("11".repeat(32).into());
    args.extend(["--volume", "vol"].map(OsString::from));
    assert!(parse(&args).is_err());
    let mut plan = args.clone();
    plan.push("--plan".into());
    assert!(parse(&plan).is_ok_and(|args| args.selection.is_none()));
    args.extend(
        [
            "--writer",
            &"22".repeat(16),
            "--journal-incarnation",
            &"33".repeat(32),
            "--acknowledge-unsynced-loss",
        ]
        .map(OsString::from),
    );
    assert!(parse(&args).is_err());
    args.push("--acknowledge-may-land".into());
    assert!(parse(&args).is_ok_and(|args| args.selection.is_some()));
    args.push("--plan".into());
    assert!(parse(&args).is_err());
}

#[test]
fn discard_plan_refusal_survives_broken_stderr() {
    use std::{
        os::{fd::OwnedFd, unix::net::UnixStream},
        process::{Command, Stdio},
    };

    let (stderr, peer) = UnixStream::pair().unwrap();
    drop(peer);
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "overlay_discard::tests::discard_plan_refusal_probe",
            "--nocapture",
        ])
        .stderr(Stdio::from(OwnedFd::from(stderr)))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.lines().any(|line| line == PROBE_COMPLETED),
        "discard probe did not complete: {stdout}"
    );
}

#[test]
fn discard_plan_refusal_probe() {
    let scratch = crate::tests::ScratchDir::new();
    let args = [
        "discard".into(),
        "--plan".into(),
        "--store-dir".into(),
        scratch.0.join("missing").into_os_string(),
        "--scope".into(),
        "11".repeat(32).into(),
        "--volume".into(),
        "vol".into(),
    ];
    let log = std::sync::Mutex::new(Vec::new());
    assert_eq!(
        invoke_discard(&parse(&args).unwrap(), &log),
        ExitCode::FAILURE
    );
    assert_eq!(
        log.into_inner().unwrap(),
        concat!(
            "{\"level\":\"WARN\",\"target\":\"granary_client::event\",",
            "\"event\":\"overlay.discard_refused\",\"reason\":\"OverlayDiscardMissing\"}\n"
        )
        .as_bytes()
    );
    println!("{PROBE_COMPLETED}");
}

/// A refused discard names its problem, never a value the caller typed.
#[test]
fn discard_refusals_name_the_problem_without_values() {
    let words = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
    let scope = "11".repeat(32);
    let problem = |args: &[&str]| parse(&words(args)).map(drop).unwrap_err().to_string();
    assert_eq!(
        problem(&["discard", "--plan"]),
        "missing --store-dir, --scope, --volume"
    );
    assert_eq!(
        problem(&[
            "discard",
            "--store-dir",
            "/secret/a",
            "--store-dir",
            "/secret/b"
        ]),
        "--store-dir given more than once"
    );
    assert_eq!(
        problem(&["discard", "--store-dir"]),
        "--store-dir needs a value"
    );
    assert_eq!(
        problem(&["discard", "--frobnicate"]),
        "unknown option --frobnicate"
    );
    let operand = problem(&["discard", "/secret/path"]);
    assert_eq!(operand, "unexpected argument");
    assert_eq!(
        problem(&[
            "discard",
            "--plan",
            "--store-dir",
            "/s",
            "--scope",
            "zz",
            "--volume",
            "v"
        ]),
        "invalid value for --scope"
    );
    assert_eq!(
        problem(&[
            "discard",
            "--plan",
            "--store-dir",
            "/s",
            "--scope",
            &scope,
            "--volume",
            "v",
            "--writer",
            &"22".repeat(16)
        ]),
        "--writer not accepted with --plan"
    );
    assert_eq!(
        problem(&[
            "discard",
            "--store-dir",
            "/s",
            "--scope",
            &scope,
            "--volume",
            "v"
        ]),
        "missing --writer, --journal-incarnation, --acknowledge-unsynced-loss, --acknowledge-may-land"
    );
    assert!(!operand.contains("secret"), "{operand}");
}
