// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The shipping dispatcher consumes activated configuration and redacts values.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

#[expect(
    dead_code,
    reason = "this suite uses only the shared home and refusal fixtures"
)]
mod support;
use support::{Home, assert_refusal};

/// Builds a publish command with a separate source for the store refusal fixtures.
#[expect(
    clippy::disallowed_methods,
    reason = "creates a source directory inside the test-owned home"
)]
fn publish_with_store(home: &Home, store: &str) -> Command {
    let source = home.0.join("source");
    fs::create_dir_all(&source)
        .unwrap_or_else(|error| panic!("create source fixture {}: {error}", source.display()));
    fs::set_permissions(&source, fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|error| panic!("set source fixture mode on {}: {error}", source.display()));
    let mut command = home.command();
    command.env_clear().args([
        "publish",
        store,
        "source",
        "vol",
        "--endpoint",
        "https://test.invalid",
        "--pin",
        &granary_net::config::render_tls_pin(&[1; 32]),
        "--key-seed",
        "seed",
    ]);
    command
}

/// Publish reports the parent that failed the store custody check.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "creates a group-writable ancestor inside the test-owned home"
)]
fn publish_reports_group_writable_store_ancestor() {
    let home = Home::new();
    let parent = home.0.join("shared");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o775)).unwrap();

    let output = publish_with_store(&home, "shared/store").output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.starts_with(&format!(
            "gran publish: local-error: incompatible store: {}: store ancestor is group/other-writable without the sticky bit",
            parent.display()
        )),
        "{stderr}"
    );
}

/// The suggested chmod command keeps the ancestor's spaces inside one shell word.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "creates a group-writable ancestor inside the test-owned home"
)]
fn publish_quotes_store_ancestor_in_chmod() {
    let home = Home::new();
    let parent = home.0.join("shared files");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o775)).unwrap();

    let output = publish_with_store(&home, "shared files/store")
        .output()
        .unwrap();
    assert_refusal(
        &output,
        1,
        &format!(
            "gran publish: local-error: incompatible store: {parent}: store ancestor is group/other-writable without the sticky bit; chmod go-w '{parent}'",
            parent = parent.display()
        ),
    );
}

/// Publish explains why it refuses to adopt objects in an unmarked directory.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "creates a store and objects directory inside the test-owned home"
)]
fn publish_reports_objects_without_store_marker() {
    let home = Home::new();
    for path in ["store", "store/objects"] {
        let path = home.0.join(path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    home.file("store/objects/old-object", b"foreign object");

    let output = publish_with_store(&home, "store").output().unwrap();
    assert_refusal(
        &output,
        1,
        "gran publish: local-error: incompatible store: objects present with no marker (not a GranaryFS store)",
    );
}

/// Both output formats describe marker mismatches without disclosing marker contents.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "creates a store directory inside the test-owned home"
)]
fn publish_redacts_incompatible_store_marker() {
    let home = Home::new();
    let store = home.0.join("store");
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = "PRIVATE_MARKER_SENTINEL";
    let marker = format!("store/{}", granary_client::MARKER_NAME);
    home.file(
        &marker,
        format!("granary-store-version {sentinel}\n").as_bytes(),
    );
    fs::set_permissions(home.0.join(marker), fs::Permissions::from_mode(0o444)).unwrap();

    let diagnostic = "incompatible store: marker mismatch; use a store compatible with this build";
    let mut command = publish_with_store(&home, "store");
    let text = command.output().unwrap();
    let json = command.arg("--json").output().unwrap();
    assert!(
        [&text, &json].into_iter().all(|output| {
            !String::from_utf8_lossy(&output.stdout).contains(sentinel)
                && !String::from_utf8_lossy(&output.stderr).contains(sentinel)
        }),
        "terminal: {text:?}\nJSON: {json:?}"
    );
    assert_refusal(
        &text,
        1,
        &format!("gran publish: local-error: {diagnostic}"),
    );
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let stdout = String::from_utf8_lossy(&json.stdout);
    assert!(
        stdout.starts_with('{') && stdout.ends_with("}\n"),
        "{stdout}"
    );
    assert!(stdout.contains("\"outcome\":\"local-error\""), "{stdout}");
    assert!(stdout.contains("\"exit_code\":1,"), "{stdout}");
    assert!(
        stdout.contains(&format!("\"diagnostic\":\"{diagnostic}\"")),
        "{stdout}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "test owns a seed under a scratch Store's txn directory and verifies refusal precedes its sweep"
)]
fn recovery_dispatch_uses_checked_flags_and_redacts_signing_paths() {
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let scratch = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("gran-recover-dispatch-{}", std::process::id()));
    let store = scratch.join("store");
    drop(granary_client::Store::open(&store).unwrap());
    let seed = store.join("txn/PRIVATE_SEED_SENTINEL");
    std::fs::write(&seed, [0x55; 32]).unwrap();
    let mut cases = 0;
    for (writer, code, refusal, full_line) in [
        (
            "01010101010101010101010101010101",
            1,
            "RecoveryManagedPaths: signing material and store must not nest",
            None,
        ),
        (
            "bad",
            2,
            "--writer must contain exactly 32 lowercase hexadecimal digits",
            Some(concat!(
                "gran recover: --writer must contain exactly 32 lowercase hexadecimal ",
                "digits; run 'gran recover --help' for usage.\n",
            )),
        ),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_gran"))
            .env_clear()
            .arg("recover")
            .arg(&store)
            .args(["vol", "--writer", writer, "--key-seed"])
            .arg(&seed)
            .args([
                "--endpoint",
                "https://test.invalid",
                "--pin",
                &pin,
                "--credential-context",
                "operator",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            (
                output.status.code(),
                stdout.is_empty(),
                stderr.contains(refusal),
                stderr.contains("PRIVATE_SEED_SENTINEL"),
                std::fs::read(&seed).map_err(|error| error.kind())
            ),
            (Some(code), true, true, false, Ok(vec![0x55; 32])),
            "{stdout}{stderr}"
        );
        if let Some(line) = full_line {
            assert_eq!(stderr, line, "{stdout}{stderr}");
        }
        cases += 1;
    }
    assert_eq!(cases, 2);
    std::fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn operational_publish_refusal_captures_stdout_and_stderr_without_values() {
    let sentinel = "PRIVATE_SENTINEL";
    for flag in ["--PRIVATE_SENTINEL", "--PRIVATE_SENTINEL=value"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_gran"))
            .env_clear()
            .args([
                "publish", "store", "source", "vol", flag, sentinel, "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.starts_with('{'));
        assert!(stdout.ends_with("}\n"));
        assert_eq!(stdout.lines().count(), 1);
        assert!(stdout.contains("unknown publish option"));
        for text in [stdout, String::from_utf8(output.stderr).unwrap()] {
            assert!(!text.contains(sentinel));
        }
    }
}
#[test]
fn activated_configuration_and_json_value_position_use_shipping_parser() {
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let base = [
        "publish",
        "store",
        "source",
        "vol",
        "--endpoint",
        "https://test.invalid",
        "--pin",
        &pin,
        "--key-seed",
        "seed",
    ];
    for (extra, expected_json, diagnostic) in [
        (
            vec!["--client-cert", "cert", "--json"],
            true,
            "must be supplied together",
        ),
        (vec!["--client-key", "--json"], false, "needs a value"),
        (
            vec![
                "--credential-context",
                "writer",
                "--publisher-key",
                "invalid",
                "--json",
            ],
            true,
            "--publisher-key",
        ),
        (
            vec!["--abandon", "07070707070707070707070707070707", "--json"],
            true,
            "requires --acknowledge-may-land",
        ),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_gran"))
            .env_clear()
            .args(base)
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(stdout.starts_with('{'), expected_json);
        assert!(
            format!("{stdout}{stderr}").contains(diagnostic),
            "{stdout}{stderr}"
        );
        assert!(!format!("{stdout}{stderr}").contains("unknown publish option"));
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "read the shipping shell parser and write only test-owned success-line fixtures"
)]
fn legacy_script_seq_parser_accepts_seam_marker_and_refuses_ambiguous_logs() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let script = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/m10-propagate.sh"),
    )
    .unwrap();
    let function = script
        .split("parse_stack_seq() {\n")
        .nth(1)
        .unwrap()
        .split_once("\n}\n")
        .unwrap()
        .0;
    // Run the actual function, with the source log supplied on stdin. No
    // stack, credential generation, network or environment discovery runs.
    for (lines, expected) in [
        (
            "generated publishing key: public-fixture\n  seed fixture\n  pub fixture\npublished vol seq 41 epoch 1 route=server-seam\n",
            Some("41\n"),
        ),
        ("published vol seq 42 epoch 2\n", Some("42\n")),
        ("published vol seq 41 epoch 1 route=authority\n", None),
        (
            "published vol seq 41 epoch 1 route=server-seam extra\n",
            None,
        ),
        ("published other seq 41 epoch 1 route=server-seam\n", None),
        (
            "published vol seq 41 epoch 1\npublished vol seq 42 epoch 2 route=server-seam\n",
            None,
        ),
    ] {
        let program = format!(
            "set -eu\ndie() {{ printf '%s\\n' \"$*\" >&2; exit 1; }}\nparse_stack_seq() {{\n{function}\n}}\nlog=$(mktemp)\ntrap 'rm -f \"$log\"' EXIT\ncat > \"$log\"\nparse_stack_seq \"$log\" vol\n"
        );
        let mut child = Command::new("bash")
            .env_clear()
            .args(["-c", &program])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(lines.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(
            output.status.success(),
            expected.is_some(),
            "{lines}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if let Some(expected) = expected {
            assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
        }
    }
}
