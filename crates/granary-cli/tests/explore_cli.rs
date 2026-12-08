// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran explore`: the command catalog, the read-only palette on a real
//! pseudo-terminal, and its refusals without one.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gran"))
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run gran {args:?}: {error}"))
}

fn stdout(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).unwrap_or_else(|error| panic!("decode stdout: {error}"))
}

/// One case of `fixtures/explore_palette_pty.py`, which raises on a failed
/// check.
fn terminal_case(case: &str) {
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            concat!(
                include_str!("fixtures/explore_screen.py"),
                include_str!("fixtures/explore_palette_pty.py"),
            ),
            env!("CARGO_BIN_EXE_gran"),
            case,
        ])
        .output()
        .unwrap_or_else(|error| panic!("launch terminal case {case}: {error}"));
    assert!(
        output.status.success(),
        "{case}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn explore_lists_nested_commands_without_initializing_logging() {
    let list = stdout(run(&["explore", "--list", "overlay"]));
    assert_eq!(
        list,
        concat!(
            "overlay  Inspect, discard, or reconcile local overlays\n",
            "overlay discard  Plan or perform an overlay discard\n",
            "overlay reconcile  Reconcile a retained publication\n"
        )
    );
    assert_eq!(
        stdout(run(&["explore", "--list", "overlay re"])),
        "overlay reconcile  Reconcile a retained publication\n"
    );
    assert!(stdout(run(&["explore", "--list", "Overlay"])).is_empty());

    let all = stdout(run(&["explore", "--list"]));
    assert!(all.lines().any(|line| line.starts_with("explore  ")));
    assert!(all.lines().any(|line| line.starts_with("verify  ")));
    assert!(!all.contains("--candidates"));
    assert_eq!(
        stdout(run(&["--color", "always", "explore", "--list"])),
        all
    );
    let without_logging = Command::new(env!("CARGO_BIN_EXE_gran"))
        .args(["explore", "--list", "overlay"])
        .env("GRANARY_LOG_FORMAT", "invalid")
        .env("GRANARY_LOG_CONFIG", "/no-granary-config-at-this-path")
        .output()
        .unwrap_or_else(|error| panic!("run catalog with invalid logging: {error}"));
    assert_eq!(stdout(without_logging), list);
}

#[test]
fn explore_help_and_completion_come_from_the_catalog() {
    let help = stdout(run(&["explore", "--help"]));
    assert!(help.contains("gran explore --list [<prefix>]"), "{help}");
    assert_eq!(stdout(run(&["help", "explore"])), help);
    assert!(stdout(run(&["--help"])).contains("explore"));
    assert_eq!(
        stdout(run(&["completion", "--candidates", "exp"])),
        "explore\n"
    );
    assert_eq!(
        stdout(run(&["completion", "--candidates", "--l", "explore"])),
        "--list\n"
    );
}

#[test]
fn explore_refuses_other_arguments_as_usage_errors() {
    for args in [
        &["explore", "--something"][..],
        &["explore", "--list", "overlay", "discard"],
        &["explore", "thresh"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "gran explore: unexpected arguments; run 'gran explore --help' for usage.\n",
            "{args:?}"
        );
    }
    for args in [
        &["explore", "--list", "--help"][..],
        &["explore", "--list", "-h"],
        &["explore", "--list", "--list"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "gran explore: --list takes a command name prefix; run 'gran explore --help' for usage.\n",
            "{args:?}"
        );
    }
}

#[test]
fn explore_without_a_terminal_refuses_in_one_line() {
    let output = run(&["explore"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "gran explore: needs an interactive terminal on stdin and stdout; use --list to list commands or --help for usage\n"
    );
}

#[test]
fn explore_refuses_a_bad_logging_value_before_anything_else() {
    let output = run(&["--log-format", "bogus", "explore"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        concat!(
            "gran: --log-format: expected one of text, json; got \"bogus\"; run ",
            "'gran --help' for usage.\n",
        ),
        "{output:?}"
    );
}

#[test]
fn palette_navigates_shows_help_and_survives_resize_in_plain_output() {
    terminal_case("palette-plain");
}

#[test]
fn palette_colors_only_by_the_color_policy() {
    terminal_case("palette-color");
}

#[test]
fn palette_restores_the_terminal_after_an_interrupt_termination_or_quit() {
    terminal_case("palette-interrupt");
}

#[test]
fn palette_restores_the_terminal_across_suspend_and_resume() {
    terminal_case("palette-suspend");
}

#[test]
fn palette_is_not_stopped_without_a_job_control_shell() {
    terminal_case("palette-suspend-orphaned");
}

#[test]
fn palette_exits_on_a_signal_while_the_terminal_stopped_reading() {
    terminal_case("palette-stalled-output");
}

#[test]
fn palette_resumed_in_the_background_ends_instead_of_drawing() {
    terminal_case("palette-resumed-in-background");
}

#[test]
fn palette_ends_when_another_job_takes_the_terminal() {
    terminal_case("palette-foreground-taken");
}

#[test]
fn palette_with_one_side_redirected_exits_2_and_creates_no_log_file() {
    terminal_case("redirected");
}

#[test]
fn thresh_and_verify_on_a_terminal_match_redirected_runs() {
    terminal_case("other-commands");
}

#[test]
fn explore_verify_needs_one_path_and_a_terminal() {
    for args in [
        &["explore", "--verify"][..],
        &["explore", "--verify", ""],
        &["explore", "--verify", "one", "two"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "gran explore: --verify takes one non-empty store or cache path; run 'gran explore --help' for usage.\n",
        );
    }
    // Outside a terminal, before the path is even looked at.
    let output = run(&["explore", "--verify", "private-operand"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "gran explore: --verify needs an interactive terminal on stdin and stdout; use 'gran verify -- PATH' for scripts\n",
    );
}

#[test]
fn verify_from_the_palette_browses_checks_and_returns_to_the_same_selection() {
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            concat!(
                include_str!("fixtures/explore_screen.py"),
                include_str!("fixtures/verify_picker_pty.py"),
            ),
            env!("CARGO_BIN_EXE_gran"),
        ])
        .output()
        .unwrap_or_else(|error| panic!("launch the verify terminal test: {error}"));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// One case of `fixtures/explore_verify_pty.py`, which raises on a failed
/// check.
fn verify_case(case: &str) {
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            concat!(
                include_str!("fixtures/explore_screen.py"),
                include_str!("fixtures/explore_verify_pty.py"),
            ),
            env!("CARGO_BIN_EXE_gran"),
            case,
        ])
        .output()
        .unwrap_or_else(|error| panic!("launch verify case {case}: {error}"));
    assert!(
        output.status.success(),
        "{case}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn explore_verify_on_a_terminal_refuses_a_root_it_cannot_anchor_before_drawing() {
    verify_case("missing");
    // TERM=dumb does not pre-empt the anchoring refusal: the path is
    // anchored before the terminal type is checked.
    verify_case("missing-dumb-term");
    verify_case("non-ascii");
    verify_case("not-a-directory");
    verify_case("symlink");
    verify_case("ends-in-dotdot");
}

#[test]
fn explore_verify_shows_a_corrupt_object_as_a_finding() {
    verify_case("corrupt");
}

#[test]
fn explore_verify_refuses_both_markers_and_neither_as_gran_verify_does() {
    verify_case("both-markers");
    verify_case("neither");
}
