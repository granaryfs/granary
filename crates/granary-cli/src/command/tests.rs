// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
// @file-disposition-lines: 135

#![cfg(test)]

use super::{CAT_OPTIONS, COMMANDS, MOUNT_HELP, OsString, Value};

#[test]
fn profile_cat_refuses_every_trust_option_in_the_catalog() {
    let trust_options: Vec<_> = CAT_OPTIONS
        .iter()
        .filter_map(|&(flag, kind)| matches!(kind, Value::TrustWord).then_some(flag))
        .collect();
    for flag in ["--endpoint", "--pin", "--root-key"] {
        assert!(trust_options.contains(&flag), "missing trust option {flag}");
    }

    for flag in trust_options {
        for args in [
            ["example@demo", "hello", flag, "bad"]
                .map(OsString::from)
                .to_vec(),
            ["example@demo", "hello", &format!("{flag}=bad")]
                .map(OsString::from)
                .to_vec(),
        ] {
            let error = crate::parse_cat(&args).expect_err("profile cat must refuse trust flags");
            assert!(
                error.contains(&format!("conflicts with {flag};")),
                "{args:?}: {error}"
            );
        }
    }
}

/// Each option in a mount usage line is reachable through completion.
#[test]
fn mount_usage_options_have_completion() {
    let mount = COMMANDS
        .iter()
        .find(|command| command.name == "mount")
        .unwrap();
    for usage in mount
        .help
        .lines()
        .filter(|line| line.starts_with("gran mount "))
    {
        for word in usage.split_ascii_whitespace() {
            let option = word.trim_matches(['[', ']', '(', ')']);
            if option.starts_with("--") && option.len() > 2 {
                assert!(
                    mount.options.iter().any(|(name, _)| *name == option),
                    "{option}"
                );
            }
        }
    }
}

/// Mount help is registered, and unmount help distinguishes owner shutdown from root detach.
#[test]
fn catalog_includes_mount_and_umount_help() {
    assert_eq!(
        super::help_for(&[OsString::from("mount")]).as_deref(),
        Some(MOUNT_HELP)
    );
    let help = super::help_for(&[OsString::from("umount")]).unwrap();
    assert!(help.starts_with("gran umount <mountpoint>"), "{help}");
    assert!(help.contains("Linux only."), "{help}");
    let words = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for description in [
        "For the mount owner, request shutdown and wait for the result.",
        "A writable mount may publish pending changes during shutdown.",
        "After a crash, the user who mounted <organization>/<volume> removes that mount with the \
         same command, if gran mount saved its record and nothing uses the mount.",
        "Root detaches another user's mount with source gran without requesting or waiting for \
         shutdown, and refuses one of <organization>/<volume>.",
    ] {
        assert!(
            words.contains(description),
            "missing {description:?}: {help}"
        );
    }
}

#[test]
fn explore_help_describes_the_file_preview_controls() {
    let help = super::help_for(&[OsString::from("explore")]).unwrap();
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for instruction in [
        "P shows the download plan for a preview of up to 64 KiB.",
        "With up to 4 MiB of planned compressed bytes, the preview starts automatically.",
        "For a larger plan, press Enter to download.",
        "Up/Down scroll",
        "Left/Right page",
        "Esc cancels",
        "Once the Esc Status footer has settled, press Escape to",
        "return to Status while cancellation is pending",
    ] {
        assert!(help.contains(instruction), "missing {instruction:?}");
    }
}

/// A help flag consumed as an option value or protected by `--` is an operand.
#[test]
fn recognizes_information_requests_and_leaves_help_operands_alone() {
    let args = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
    for request in [
        &["--version"][..],
        &["help"],
        &["help", "verify"],
        &["verify", "--help"],
        &["support-bundle", "--help"],
        &["support-bundle", "-h"],
        &["completion", "bash"],
    ] {
        assert!(super::request(&args(request)).is_some(), "{request:?}");
    }
    for ordinary in [
        &["thresh", "x"][..],
        &["support-bundle", "--output", "--help"],
        &[
            "support-bundle",
            "--offline",
            "--cache-dir",
            "none",
            "--output",
            "-h",
        ],
        &["verify", "--", "--help"],
    ] {
        assert!(super::request(&args(ordinary)).is_none(), "{ordinary:?}");
    }
}
