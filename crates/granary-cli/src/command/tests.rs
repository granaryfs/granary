// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
// @file-disposition-lines: 80

#![cfg(test)]

use super::{CAT_OPTIONS, MOUNT_HELP, OsString, Value};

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

#[test]
fn catalog_includes_mount_and_umount_help() {
    assert_eq!(
        super::help_for(&[OsString::from("mount")]).as_deref(),
        Some(MOUNT_HELP)
    );
    assert!(
        super::help_for(&[OsString::from("umount")])
            .unwrap()
            .contains("gran umount <mountpoint>")
    );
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
