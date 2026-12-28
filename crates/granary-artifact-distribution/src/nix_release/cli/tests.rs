// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::ffi::OsStringExt as _;

use super::super::tests::NAME;
use super::*;

const KEY: &str = "other-1:ERERERERERERERERERERERERERERERERERERERERERE=";
const OPTIONS: AcceptedOptions = AcceptedOptions {
    single: &["--dir"],
    repeated: &["--pin"],
    switches: &["--write"],
    unknown: "unknown test option",
};

/// Parse `extra` after one root and one key.
fn parse(extra: &[OsString]) -> Result<ReleaseOptions, String> {
    let mut raw = vec![
        "--root".into(),
        format!("/nix/store/{NAME}").into(),
        "--trusted-public-key".into(),
        KEY.into(),
    ];
    raw.extend_from_slice(extra);
    ReleaseOptions::parse(raw, &OPTIONS)
}

fn args<const N: usize>(words: [&str; N]) -> Vec<OsString> {
    words.map(OsString::from).to_vec()
}

#[test]
fn each_kind_of_option_keeps_its_values() {
    let mut options = parse(&args([
        "--pin", "b", "--dir", "/d", "--write", "--pin", "a", "--pin", "a",
    ]))
    .unwrap();
    assert_eq!(options.roots, [StoreBasename::parse(NAME).unwrap()]);
    assert_eq!(options.trusted_public_keys, [KEY.parse().unwrap()]);
    assert!(options.has_switch("--write"));
    let extra = options.given.iter().skip(2);
    let extra: Vec<_> = extra
        .map(|(name, value)| (*name, value.as_deref()))
        .collect();
    assert_eq!(
        extra,
        [
            ("--pin", Some("b")),
            ("--dir", Some("/d")),
            ("--write", None),
            ("--pin", Some("a")),
            ("--pin", Some("a")),
        ]
        .map(|(name, value)| (name, value.map(std::ffi::OsStr::new)))
    );
    assert_eq!(options.take_repeated("--pin"), ["b", "a", "a"]);
    assert_eq!(options.take_required("--dir").unwrap(), "/d");
    assert_eq!(
        options.take_required("--dir").unwrap_err(),
        "--dir is required"
    );

    let mut bare = parse(&[]).unwrap();
    assert!(!bare.has_switch("--write"));
    assert_eq!(bare.take("--dir"), None);
    assert!(bare.take_repeated("--pin").is_empty());
}

#[test]
fn malformed_options_are_refused_with_their_own_name() {
    let not_utf8 = OsString::from_vec(vec![0xff]);
    for (extra, reason) in [
        (args(["--other", "x"]), "unknown test option"),
        (vec![not_utf8.clone()], "unknown test option"),
        (args(["--dir", "/a", "--dir", "/b"]), "duplicate --dir"),
        (args(["--write", "--write"]), "duplicate --write"),
        (args(["--dir"]), "--dir needs a value"),
        (args(["--dir", ""]), "--dir needs a value"),
        (args(["--dir", "--write"]), "--dir needs a value"),
        (
            vec!["--pin".into(), not_utf8.clone()],
            "--pin needs a UTF-8 value",
        ),
        (
            vec!["--root".into(), not_utf8.clone()],
            "--root needs a UTF-8 value",
        ),
    ] {
        assert_eq!(parse(&extra).unwrap_err(), reason, "{extra:?}");
    }
    // A single value is a path in both executables and need not be UTF-8.
    let mut options = parse(&["--dir".into(), not_utf8.clone()]).unwrap();
    assert_eq!(options.take("--dir"), Some(not_utf8));
}

#[test]
fn a_root_and_a_trusted_key_are_both_required() {
    for raw in [
        args([]),
        args(["--trusted-public-key", KEY]),
        args(["--root", &format!("/nix/store/{NAME}")]),
    ] {
        assert_eq!(
            ReleaseOptions::parse(raw.clone(), &OPTIONS).unwrap_err(),
            "at least one --root and --trusted-public-key are required",
            "{raw:?}"
        );
    }
}
