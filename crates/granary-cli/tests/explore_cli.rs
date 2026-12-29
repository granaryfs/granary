// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran explore`: the command catalog, the read-only palette on a real
//! pseudo-terminal, and its refusals without one.

use std::process::Command;

#[expect(
    dead_code,
    reason = "the explore suite uses the command runners from shared test support"
)]
mod support;
use support::{gran_command, run, stdout};

const PALETTE: &str = include_str!("fixtures/explore_palette_pty.py");
const VERIFY: &str = include_str!("fixtures/explore_verify_pty.py");

fn terminal_case(fixture: &str, cases: &[&str]) {
    let screen = include_str!("fixtures/explore_screen.py");
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            &format!("{screen}\n{fixture}"),
            env!("CARGO_BIN_EXE_gran"),
        ])
        .args(cases)
        .env_remove("RUST_LOG")
        .output()
        .unwrap_or_else(|error| panic!("launch terminal case {cases:?}: {error}"));
    assert!(
        output.status.success(),
        "{cases:?}: {}",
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
    let without_logging = gran_command()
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
    terminal_case(PALETTE, &["palette-plain"]);
}

#[test]
fn palette_colors_only_by_the_color_policy() {
    terminal_case(PALETTE, &["palette-color"]);
}

#[test]
fn palette_restores_the_terminal_after_an_interrupt_termination_or_quit() {
    terminal_case(PALETTE, &["palette-interrupt"]);
}

#[test]
fn palette_restores_the_terminal_across_suspend_and_resume() {
    terminal_case(PALETTE, &["palette-suspend"]);
}

#[test]
fn palette_is_not_stopped_without_a_job_control_shell() {
    terminal_case(PALETTE, &["palette-suspend-orphaned"]);
}

#[test]
fn palette_exits_on_a_signal_while_the_terminal_stopped_reading() {
    terminal_case(PALETTE, &["palette-stalled-output"]);
}

#[test]
fn palette_resumed_in_the_background_ends_instead_of_drawing() {
    terminal_case(PALETTE, &["palette-resumed-in-background"]);
}

#[test]
fn palette_ends_when_another_job_takes_the_terminal() {
    terminal_case(PALETTE, &["palette-foreground-taken"]);
}

#[test]
fn palette_with_one_side_redirected_exits_2_and_creates_no_log_file() {
    terminal_case(PALETTE, &["redirected"]);
}

#[test]
fn thresh_and_verify_on_a_terminal_match_redirected_runs() {
    terminal_case(PALETTE, &["other-commands"]);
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
    terminal_case(include_str!("fixtures/verify_picker_pty.py"), &[]);
}

#[test]
fn explore_verify_on_a_terminal_refuses_a_root_it_cannot_anchor_before_drawing() {
    terminal_case(VERIFY, &["missing"]);
    // TERM=dumb does not pre-empt the anchoring refusal: the path is
    // anchored before the terminal type is checked.
    terminal_case(VERIFY, &["missing-dumb-term"]);
    terminal_case(VERIFY, &["non-ascii"]);
    terminal_case(VERIFY, &["not-a-directory"]);
    terminal_case(VERIFY, &["symlink"]);
    terminal_case(VERIFY, &["ends-in-dotdot"]);
}

#[test]
fn explore_verify_shows_a_corrupt_object_as_a_finding() {
    terminal_case(VERIFY, &["corrupt"]);
}

#[test]
fn explore_verify_refuses_both_markers_and_neither_as_gran_verify_does() {
    terminal_case(VERIFY, &["both-markers"]);
    terminal_case(VERIFY, &["neither"]);
}

/// The Verify view shows a marker refusal without drawing its contents.
#[test]
fn explore_verify_hides_incompatible_store_marker_contents() {
    terminal_case(VERIFY, &["incompatible-marker"]);
}

#[test]
fn terminal_wait_rejects_expired_reads_stale_frames_and_status_in_a_path() {
    terminal_case(include_str!("fixtures/explore_screen_checks.py"), &[]);
    terminal_case(PALETTE, &["palette-freshness"]);
}

#[test]
fn status_driver_rejects_a_frame_read_after_its_deadline() {
    terminal_case(
        include_str!("fixtures/explore_status_checks.py"),
        &[include_str!("fixtures/explore_status_pty.py")],
    );
}
