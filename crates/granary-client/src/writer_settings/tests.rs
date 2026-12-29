// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use proptest::prelude::*;

use super::*;

const KEY_A: &str = "ed25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const KEY_B: &str = "ed25519:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const FILE: &str = "/etc/granary/writers/example.com/tools.toml";
const REQUIRED: &str =
    "credential-context='build'\nkey-seed='/seed'\nclient-cert='/cert'\nclient-key='/key'";

/// Parse fixture bytes with the system writer settings path.
fn parse(bytes: &[u8]) -> Result<WriterSettings, SettingsError> {
    WriterSettings::parse(bytes, FILE)
}

/// Check each refusal and retain every mismatch when several cases fail.
#[track_caller]
fn assert_refusals(cases: &[(String, &str)]) {
    let mismatches: Vec<_> = cases
        .iter()
        .filter_map(|(input, expected)| {
            let actual = parse(input.as_bytes())
                .map_or_else(|err| err.to_string(), |_| "accepted".to_owned());
            let expected = format!("{FILE}{expected}");
            (actual != expected).then_some((expected, actual))
        })
        .collect();
    assert!(
        mismatches.is_empty(),
        "expected and actual:\n{mismatches:#?}"
    );
}

/// Syntax and repeated assignments use the reader's position without printing values.
#[test]
fn writer_settings_report_syntax_and_repeated_names() {
    assert_refusals(&[
        (
            format!("{REQUIRED}\noverlay-cap = ]"),
            ":5:15: invalid TOML syntax",
        ),
        (
            format!("{REQUIRED}\nkey-seed='/private-marker'"),
            ":5:1: invalid TOML syntax",
        ),
    ]);
}

/// Unknown names are reported in source order before checking the known settings.
#[test]
fn writer_settings_refuse_unknown_names_and_tables() {
    assert_refusals(&[
        (
            "z-first='private-marker'\na-second=1".to_owned(),
            ":1:1: z-first: unknown setting",
        ),
        (
            format!("{REQUIRED}\n[other]\nx='private-marker'"),
            ":5:2: other: unknown setting",
        ),
        (
            format!("{REQUIRED}\n\"odd\\u001b\"='private-marker'"),
            r":5:1: odd\u{1b}: unknown setting",
        ),
    ]);
}

/// Flat-schema refusals precede missing settings and follow the reader's positions.
#[test]
fn writer_settings_refuse_tables_before_reading_required_values() {
    assert_refusals(&[
        (
            "[store-dir]\nchild='private-marker'".to_owned(),
            ":1:2: store-dir: expected a string",
        ),
        (
            "cache-dir.child='private-marker'\nunknown=1".to_owned(),
            ":1:1: cache-dir: expected a string",
        ),
        (
            "publisher-keys={child='private-marker'}\ncredential-context=1234".to_owned(),
            ":1:1: publisher-keys: expected an array of strings",
        ),
        (
            "z-unknown=1\nstore-dir={}\na-unknown=2".to_owned(),
            ":1:1: z-unknown: unknown setting",
        ),
        (
            "[store-dir.child]\n[unknown]\n[store-dir]".to_owned(),
            ":2:2: unknown: unknown setting",
        ),
    ]);
}

/// Debug keeps every supplied value private, including optional values.
#[test]
fn writer_settings_debug_omits_values() {
    let input = format!(
        "{REQUIRED}\nstore-dir='/store'\ncache-dir='/cache'\noverlay-cap='8GiB'\n\
         construction-workspace='1GiB'\npublisher-keys=['{KEY_A}']"
    );
    let settings = parse(input.as_bytes()).unwrap();
    assert_eq!(format!("{settings:?}"), "WriterSettings { .. }");
}

/// Types are checked at the setting or the offending array element.
#[test]
fn writer_settings_refuse_wrong_types() {
    assert_refusals(&[
        (
            "credential-context=1234".to_owned(),
            ":1:1: credential-context: expected a string",
        ),
        (
            format!("{REQUIRED}\npublisher-keys='private-marker'"),
            ":5:1: publisher-keys: expected an array of strings",
        ),
        (
            format!("{REQUIRED}\npublisher-keys=[\n  1234,\n]"),
            ":6:3: publisher-keys: expected a string",
        ),
        (
            format!("{REQUIRED}\n[store-dir]"),
            ":5:2: store-dir: expected a string",
        ),
        (
            format!("{REQUIRED}\noverlay-cap=44938292"),
            ":5:1: overlay-cap: expected a string",
        ),
    ]);
}

/// Missing settings are reported in schema order, even with other invalid values.
#[test]
fn writer_settings_report_missing_settings() {
    assert_refusals(&[
        (
            "client-key=1234".to_owned(),
            ": credential-context: missing required setting",
        ),
        (
            "credential-context='build'".to_owned(),
            ": key-seed: missing required setting",
        ),
        (
            "credential-context='build'\nkey-seed='/seed'".to_owned(),
            ": client-cert: missing required setting",
        ),
        (
            REQUIRED.lines().take(3).collect::<Vec<_>>().join("\n"),
            ": client-key: missing required setting",
        ),
    ]);
}

/// Size syntax, overflow, range and workspace alignment have fixed diagnostics.
#[test]
fn writer_settings_refuse_bad_sizes() {
    assert_refusals(&[
        (
            format!("{REQUIRED}\noverlay-cap='private-marker'"),
            ":5:1: overlay-cap: expected a whole number without leading zeros followed by KiB, MiB, GiB or TiB",
        ),
        (
            format!("{REQUIRED}\noverlay-cap='18446744073709551615TiB'"),
            ":5:1: overlay-cap: size exceeds the maximum byte count",
        ),
        (
            format!("{REQUIRED}\noverlay-cap='43885KiB'"),
            ":5:1: overlay-cap: size must be at least 44938292 bytes",
        ),
        (
            format!("{REQUIRED}\nconstruction-workspace='1023MiB'"),
            ":5:1: construction-workspace: size must be a whole number of MiB from 1 GiB through 16 GiB",
        ),
        (
            format!("{REQUIRED}\nconstruction-workspace='16385MiB'"),
            ":5:1: construction-workspace: size must be a whole number of MiB from 1 GiB through 16 GiB",
        ),
        (
            format!("{REQUIRED}\nconstruction-workspace='1048577KiB'"),
            ":5:1: construction-workspace: size must be a whole number of MiB from 1 GiB through 16 GiB",
        ),
    ]);
}

/// The credential context and decoded paths must satisfy the writer's value rules.
#[test]
fn writer_settings_refuse_invalid_context_and_paths() {
    let path_reason = ":2:1: key-seed: expected an absolute path without control characters";
    assert_refusals(&[
        (
            REQUIRED.replace("'build'", "'private marker'"),
            ":1:1: credential-context: expected 1–255 ASCII letters, digits, '.', '_' or '-'",
        ),
        (REQUIRED.replace("'/seed'", "'private-marker'"), path_reason),
        (
            REQUIRED.replace("'/seed'", r#""/private\u0000marker""#),
            path_reason,
        ),
        (
            REQUIRED.replace("'/seed'", r#""/private\tmarker""#),
            path_reason,
        ),
        (
            REQUIRED.replace("'/seed'", r#""/private\rmarker""#),
            path_reason,
        ),
        (
            REQUIRED.replace("'/seed'", r#""/private\nmarker""#),
            path_reason,
        ),
        (
            REQUIRED.replace("'/seed'", r#""/private\u0085marker""#),
            path_reason,
        ),
        (
            REQUIRED.replace("'/seed'", r#""/private\u2028marker""#),
            path_reason,
        ),
        (
            REQUIRED.replace("'/seed'", r#""/private\u2029marker""#),
            path_reason,
        ),
    ]);
}

/// Malformed keys and invalid public points are located without printing the key.
#[test]
fn writer_settings_refuse_invalid_publisher_keys() {
    assert_refusals(&[
        (
            format!("{REQUIRED}\npublisher-keys=[\n'{KEY_A}',\n'private-marker']"),
            ":7:1: publisher-keys: expected ed25519: and 64 lowercase hexadecimal digits",
        ),
        (
            format!("{REQUIRED}\npublisher-keys=['ed25519:{}']", "00".repeat(32)),
            ":5:17: publisher-keys: invalid publisher key",
        ),
    ]);
}

/// The size refusal pins the line and column of the first byte past 64 KiB.
#[test]
fn oversized_writer_settings_report_the_first_excess_line() {
    let mut input = "# first line\n".to_owned();
    input.push_str(&"#".repeat(65_535 - input.len()));
    input.push_str("\n# excess\n");
    assert_refusals(&[(input, ":3:1: settings exceed the byte limit")]);
}

/// Missing and empty lists add no keys. Repeated keys stay in the list.
#[test]
fn writer_settings_preserve_empty_and_repeated_key_lists() {
    assert!(
        parse(REQUIRED.as_bytes())
            .unwrap()
            .publisher_keys
            .is_empty()
    );
    let empty = format!("{REQUIRED}\npublisher-keys=[]");
    assert!(parse(empty.as_bytes()).unwrap().publisher_keys.is_empty());
    let repeated = format!("{REQUIRED}\npublisher-keys=['{KEY_B}', '{KEY_A}', '{KEY_B}']");
    assert_eq!(
        parse(repeated.as_bytes()).unwrap().publisher_keys,
        [KEY_B, KEY_A, KEY_B].map(|key| parse_signing_key(key).unwrap())
    );
}

/// File size bounds agree with the options, with an overlay cap in KiB.
#[test]
fn writer_settings_accept_size_boundaries() {
    for (workspace, bytes) in [("1048576KiB", 1 << 30), ("16GiB", 16 << 30)] {
        let input =
            format!("{REQUIRED}\nconstruction-workspace='{workspace}'\noverlay-cap='43886KiB'");
        let settings = parse(input.as_bytes()).unwrap();
        assert_eq!(settings.construction_workspace_bytes, Some(bytes));
        assert_eq!(settings.overlay_cap_bytes, Some(44_939_264));
    }
}

proptest! {
    /// Quoted strings, comments, path punctuation and newline style preserve values.
    #[test]
    fn valid_writer_settings_preserve_values(
        context in "[A-Za-z0-9._-]{1,255}",
        suffix in "[a-zA-Z0-9 =#_-]{0,60}",
        mib in CONSTRUCTION_WORKSPACE_MIB,
        kib in 43_886..=(u64::MAX / 1024),
        crlf in any::<bool>(),
    ) {
        let path = format!("/keys/{suffix}=seed");
        let config = format!(
            "  # writer\n\n  credential-context = '{context}'  \nkey-seed = '{path}'\n\
             client-cert='/cert'\nclient-key='/key'\nstore-dir='/store'\ncache-dir='/cache'\n\
             construction-workspace = '{mib}MiB'\noverlay-cap='{kib}KiB'\n\
             publisher-keys=['{KEY_A}', '{KEY_B}']"
        );
        let config = if crlf { config.replace('\n', "\r\n") } else { config };
        let settings = parse(config.as_bytes()).unwrap();
        prop_assert_eq!(settings.credential_context.as_str(), context);
        prop_assert_eq!(settings.key_seed, PathBuf::from(path));
        prop_assert_eq!(settings.client_cert, PathBuf::from("/cert"));
        prop_assert_eq!(settings.client_key, PathBuf::from("/key"));
        prop_assert_eq!(settings.store_dir, Some(PathBuf::from("/store")));
        prop_assert_eq!(settings.cache_dir, Some(PathBuf::from("/cache")));
        prop_assert_eq!(settings.construction_workspace_bytes, Some(u64::from(mib) * 1024 * 1024));
        prop_assert_eq!(settings.overlay_cap_bytes, Some(kib * 1024));
        prop_assert_eq!(
            settings.publisher_keys, vec![parse_signing_key(KEY_A).unwrap(), parse_signing_key(KEY_B).unwrap()]
        );
    }

    /// Refusals of arbitrary short inputs are single-line and have in-bounds positions when located.
    #[test]
    fn arbitrary_writer_settings_have_bounded_diagnostics(
        bytes in prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..2048),
            any::<String>().prop_map(String::into_bytes),
        ]
    ) {
        if let Err(error) = parse(&bytes) {
            prop_assert_ne!(error.kind(), SettingsErrorKind::TooLong);
            prop_assert_eq!(error.file(), FILE);
            prop_assert_eq!(error.to_string().lines().count(), 1);
            if let Some(position) = error.position() {
                prop_assert!(position.line > 0);
                let line = bytes.split(|&byte| byte == b'\n').nth(position.line - 1);
                prop_assert!(line.is_some_and(|line| (1..=line.len() + 1).contains(&position.column)));
            }
        }
    }
}
