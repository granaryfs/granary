// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![expect(
    clippy::disallowed_methods,
    reason = "integration fixtures create, inspect and remove files in their own scratch directories"
)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::process::{Command, Output, Stdio};

use granary_core::{overlay_discard::hex, root::VolumeName};
use granary_net::{
    config::parse_signing_key,
    connection_card::{ProfileName, decode, encode},
};

#[expect(
    dead_code,
    reason = "profile import uses the profile helpers in shared test support"
)]
mod support;
use support::{Home, assert_refusal, card_fixture, gran_command, run, stdout};

const IMPORT: &[&str] = &["profile", "import"];

fn complete(prefix: &str, previous: &[&str]) -> String {
    let mut args = vec!["completion", "--candidates", prefix];
    args.extend(previous);
    stdout(run(&args))
}

#[test]
fn profile_import_help_and_completion() {
    assert!(stdout(run(&["--help"])).contains("profile"));
    let help = stdout(run(&["help", "profile", "import"]));
    assert_eq!(help, stdout(run(&["profile", "import", "--help"])));
    for line in [
        "gran profile import [--name <profile>] [--replace] [[--] <source>]",
        "Profiles on Linux and macOS are stored in $XDG_CONFIG_HOME/granary/profiles, or $HOME/.config/granary/profiles if XDG_CONFIG_HOME is unset, empty or relative.",
        "Set GRANARY_PROFILE_DIR to an absolute directory to override the store location.",
        "Use one unbroken public card from a trusted source, all lowercase or all uppercase.",
        "Use a file or redirected stdin if the card exceeds your terminal's line limit.",
    ] {
        assert!(help.lines().any(|actual| actual == line), "{help}");
    }
    assert_eq!(complete("profi", &[]), "profile\n");
    assert_eq!(complete("imp", &["profile"]), "import\n");
    let flags = complete("--", IMPORT);
    for flag in ["--name", "--name=", "--replace", "--"] {
        assert!(flags.lines().any(|line| line == flag), "{flags:?}");
    }
    for previous in [
        IMPORT,
        &["profile", "import", "--name", "local"],
        &["profile", "import", "--name=local"],
    ] {
        assert_eq!(complete("card", previous), ":files\n");
    }
    let after_marker = &["profile", "import", "--"];
    assert_eq!(complete("-card", after_marker), ":files\n");
    assert_eq!(complete("--name=card", after_marker), ":files\n");
    assert_eq!(complete("--", after_marker), ":files\n");
    assert_eq!(complete("", &["profile", "import", "--", "-card"]), "");
    assert_eq!(complete("", &["profile", "import", "card", "--"]), "");
    assert_eq!(
        complete("", &["profile", "import", "--name", "--replace"]),
        ""
    );
    for logging in [&["--log-format", "json"][..], &["--log-format=json"]] {
        assert_eq!(complete("profi", logging), "");
        let mut previous = logging.to_vec();
        previous.extend(IMPORT);
        assert_eq!(complete("--", &previous), "");
    }
}

#[test]
fn profile_import_refuses_logging_options() {
    let home = Home::new();
    for args in [
        &["--log-file", "unused", "profile", "import"][..],
        &["--log-file=unused", "profile", "import", "--help"],
    ] {
        let mut command = gran_command();
        home.environment(&mut command);
        assert_refusal(
            &command.args(args).output().unwrap(),
            2,
            "gran profile: logging options are not accepted; run 'gran profile --help' for usage.",
        );
        assert!(!home.0.join("unused").exists());
    }
}

#[test]
fn profile_import_parses_sources() {
    for (operands, reason) in [
        (&["--name"][..], "--name needs a value"),
        (&["--name", "--replace"], "--name needs a value"),
        (&["--name=Bad"], "invalid value for --name"),
        (&["--name", "-bad"], "invalid value for --name"),
        (&["--name="], "invalid value for --name"),
        (&["--name=v", "--name", "w"], "--name given more than once"),
        (
            &["--replace", "--replace"],
            "--replace given more than once",
        ),
        (&["--replace=yes"], "--replace does not take a value"),
        (&["--unknown=private-value"], "unknown option"),
        (&["one", "two"], "expected at most one card source"),
        (&["one", "--", "two"], "expected at most one card source"),
    ] {
        let mut args = IMPORT.to_vec();
        args.extend(operands);
        assert_refusal(
            &run(&args),
            2,
            &format!("gran profile import: {reason}; run 'gran profile import --help' for usage."),
        );
    }
}

fn assert_usage_without_stdin(args: &[&str], line: &str) {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};

    let marker = b"profile must leave these stdin bytes unread";
    let (mut writer, mut reader) =
        UnixStream::pair().unwrap_or_else(|error| panic!("create stdin pair: {error}"));
    writer
        .write_all(marker)
        .unwrap_or_else(|error| panic!("write stdin marker: {error}"));
    drop(writer);
    let child_stdin = reader
        .try_clone()
        .unwrap_or_else(|error| panic!("duplicate stdin reader: {error}"));
    let output = gran_command()
        .args(args)
        .stdin(Stdio::from(OwnedFd::from(child_stdin)))
        .output()
        .unwrap_or_else(|error| panic!("run gran {args:?}: {error}"));
    let mut unread = Vec::new();
    reader
        .read_to_end(&mut unread)
        .unwrap_or_else(|error| panic!("check unread stdin: {error}"));
    assert_eq!(unread, marker, "gran {args:?} read stdin");
    assert_refusal(&output, 2, line);
}

#[test]
fn profile_refuses_missing_subcommand() {
    assert_usage_without_stdin(
        &["profile"],
        "gran profile: expected a subcommand; run 'gran profile --help' for usage.",
    );
}

#[test]
fn profile_refuses_unknown_subcommand() {
    assert_usage_without_stdin(
        &["profile", "unknown\n\x1b"],
        "gran profile: unknown subcommand; run 'gran profile --help' for usage.",
    );
}

const ONE_PIN: &str =
    "This card supplies one TLS pin. If it changes, obtain a fresh card from a trusted source.";
const FIRST_SAVE: &str =
    "Compare these fingerprints with your trusted card source before the first read.";
const OLD_KEY_FINGERPRINT: &str =
    "21fe 31df a154 a261 626b f854 046f d227 1b7b ed4b 6abe 45aa 5887 7ef4 7f97 21b9";
const NEW_KEY_FINGERPRINT: &str =
    "39f7 13d0 a644 253f 0452 9421 b9f5 1b9b 0897 9d08 2959 59c4 f399 0ee6 17f5 139f";

fn import(home: &Home) -> Command {
    let mut command = home.command();
    command.args(IMPORT);
    command
}

/// Import the default demo profile through stdin and return the card bytes.
#[track_caller]
fn import_demo_profile(home: &Home) -> Vec<u8> {
    let card = card_fixture("demo-v1");
    success(
        &pipe(&mut import(home), &card),
        "Imported profile demo.",
        "demo",
        "example",
    );
    card
}

fn record(card: &[u8]) -> Vec<u8> {
    [b"granary-profile-v1\n", card, b"\n"].concat()
}

fn pipe(command: &mut Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("spawn gran profile import: {error}"));
    let mut stdin = child
        .stdin
        .take()
        .unwrap_or_else(|| panic!("missing stdin pipe"));
    // An argument or source refusal may close stdin before this write.
    if let Err(error) = stdin.write_all(input) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    drop(stdin);
    child
        .wait_with_output()
        .unwrap_or_else(|error| panic!("collect gran profile import output: {error}"))
}

#[track_caller]
fn success(output: &Output, status: &str, name: &str, volume: &str) -> String {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout)
        .unwrap_or_else(|error| panic!("decode import stdout: {error}"));
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some(status), "{stdout}");
    assert_eq!(lines.next(), Some("mkdir -p './mnt'"), "{stdout}");
    let mount = lines
        .next()
        .unwrap_or_else(|| panic!("missing mount command: {stdout}"));
    assert!(
        mount.starts_with(&format!("gran mount '{volume}' './mnt' ")),
        "{mount}"
    );
    assert_eq!(lines.next(), None, "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr.lines().last(),
        Some(format!("To read a file, run 'gran cat {volume}@{name} PATH' with its path in place of PATH.").as_str()),
        "{stderr}"
    );
    stderr.into_owned()
}

fn assert_lines(stderr: &str, lines: &[&str]) {
    let mut actual = stderr.lines();
    for line in lines {
        assert!(
            actual.any(|item| item == *line),
            "missing or out of order: {line:?}\n{stderr}"
        );
    }
}

#[test]
fn profile_import_sources_are_equivalent() {
    let canonical = card_fixture("expiry-v1");
    let uppercase = card_fixture("expiry-v1-uppercase");
    for (source, output, home) in [
        {
            let home = Home::new();
            let output = home.paste(&uppercase, &[]);
            ("paste", output, home)
        },
        {
            let home = Home::new();
            home.file("grancard-file", &canonical);
            let output = import(&home).arg("grancard-file").output().unwrap();
            ("file", output, home)
        },
        {
            let home = Home::new();
            let raw = [b" \t\r\n\x0b\x0c", uppercase.as_slice(), b" \r\n"].concat();
            let output = pipe(import(&home).arg("-"), &raw);
            ("stdin", output, home)
        },
    ] {
        let stderr = success(&output, "Imported profile demo.", "demo", "example");
        assert_eq!(
            stderr.starts_with("Paste one connection card"),
            source == "paste"
        );
        assert_lines(
            &stderr,
            &[
                "Profile: demo",
                "Endpoint: https://[::1]:8443/gran",
                "Volume: example",
                "TLS pin fingerprints: 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111",
                &format!("Publisher key fingerprint: {OLD_KEY_FINGERPRINT}"),
                ONE_PIN,
                FIRST_SAVE,
            ],
        );
        let target = home.profile("demo");
        assert_eq!(fs::read(&target).unwrap(), record(&canonical), "{source}");
        let before = fs::metadata(&target).unwrap();

        // Different framing and advisory bytes give the same connection settings.
        let no_op = pipe(&mut import(&home), &card_fixture("demo-v1"));
        let stderr = success(
            &no_op,
            "Profile demo already has these connection settings.",
            "demo",
            "example",
        );
        assert!(!stderr.contains(FIRST_SAVE));
        let after = fs::metadata(&target).unwrap();
        assert_eq!(
            (before.ino(), before.modified().unwrap()),
            (after.ino(), after.modified().unwrap())
        );
        assert_eq!(fs::read(&target).unwrap(), record(&canonical));
    }

    let home = Home::new();
    home.file("--name=grancard-file", &canonical);
    let output = import(&home)
        .args(["--", "--name=grancard-file"])
        .output()
        .unwrap();
    success(&output, "Imported profile demo.", "demo", "example");
    assert_eq!(fs::read(home.profile("demo")).unwrap(), record(&canonical));
}

fn card_refusal(output: &Output, reason: &str, command: &str) {
    assert_refusal(
        output,
        1,
        &format!(
            "gran profile import: {reason}; get a valid card through a trusted channel and run '{command}'."
        ),
    );
}

#[test]
fn profile_import_refuses_trailing_input() {
    let home = Home::new();
    let first = import_demo_profile(&home);
    let doubled = [first.as_slice(), b"\n", &card_fixture("expiry-v1"), b"\n"].concat();
    let pasted = home.paste(&doubled, &[]);
    assert_refusal(
        &pasted,
        1,
        concat!(
            "Paste one connection card, then press Enter and Ctrl-D.\n",
            "gran profile import: card must be one unbroken ASCII line; ",
            "get a valid card through a trusted channel and run 'gran profile import'.",
        ),
    );
    assert_eq!(fs::read(home.profile("demo")).unwrap(), record(&first));
    for (raw, reason) in [
        (doubled, "card must be one unbroken ASCII line"),
        (
            card_fixture("appended-text"),
            "card bech32m checksum mismatch",
        ),
        (
            card_fixture("unconsumed-body"),
            "card contains unconsumed body bytes",
        ),
    ] {
        card_refusal(
            &pipe(import(&home).arg("-"), &raw),
            reason,
            "gran profile import",
        );
        assert_eq!(fs::read(home.profile("demo")).unwrap(), record(&first));
    }
}

fn invalid_cards() -> impl Iterator<Item = (Vec<u8>, &'static str)> {
    let matrix = [
        ("bad-bech32m", "card bech32m checksum mismatch"),
        ("bad-sha256", "card sha-256 checksum mismatch"),
        ("unsupported-version", "unsupported card version"),
        (
            "unsupported-critical-field",
            "card contains an unsupported critical field",
        ),
        ("duplicate-field", "card field IDs must increase strictly"),
        ("unconsumed-body", "card contains unconsumed body bytes"),
        ("missing-publisher-key", "card is missing the publisher key"),
        ("endpoint-userinfo", "endpoint userinfo is not permitted"),
        ("endpoint-http", "must be an absolute https:// URL"),
        ("appended-text", "card bech32m checksum mismatch"),
        ("mixed-case", "card mixes uppercase and lowercase"),
        (
            "embedded-whitespace",
            "card must be one unbroken ASCII line",
        ),
        (
            "non-ascii-whitespace",
            "card must be one unbroken ASCII line",
        ),
    ];
    // Each literal encodes a one-field TLV with a zero-width value and both
    // checksums. Refusal must reach the tag check before required-field checks.
    let tags = [
        (
            "grancard-v11qyqqqqrrpfzhwdrnatmk8wfgc449fjdtxqllzfh8gzyqkgxnx8yztywn0gsxf5an",
            "card contains reserved field ID 0",
        ),
        (
            "grancard-v11qxqqqqprn9lc3zd97h4fvxj24fnpfknwsj3a9jfupghrrr79vpp4nh0agv42mfd8",
            "card contains reserved field ID 0",
        ),
        (
            "grancard-v11qyqsqqr4r0w0v029sgz03jmk37eyux877g5n4d2a53ulghttzcnk8j5h95p9u9vl",
            "card field has the wrong critical bit",
        ),
        (
            "grancard-v11qxrsqq88wvgdt7qklz57gvqvxq06wtkp3nddz2h5juk23aha9vjnzl6v4gac945t",
            "card field has the wrong critical bit",
        ),
        (
            "grancard-v11qyyqqqze94wsd7jxvn5vwrlcvcd9796l03v5zyx6hkefvjjep2n65fhy0cpyy5k7",
            "card field has the wrong critical bit",
        ),
        (
            "grancard-v11qyysqqpstswkpdyvy8jzh3ewc2zaz382cawkpvld6cj40zvc86xgd4ujagk28ysw",
            "card field has the wrong critical bit",
        ),
        (
            "grancard-v11qy9qqqyfa05nkf30tpzwzp2fpeppgxu2hyzkse20m4ha3aavguwnugzyhvjxpeae",
            "card field has the wrong critical bit",
        ),
        (
            "grancard-v11qxyqqqrt4r0v7e9zygvdee06dalunxkw20mt6z0p9mvkv2cu2zcvkrurn5rxrxww",
            "card contains an unsupported critical field",
        ),
        (
            "grancard-v11qxysqqzs42jcpsx9rrrq2mts3afna2jfxhcpha38ds9r6lmzmxeee6ce35yys2qq",
            "card contains an unsupported critical field",
        ),
        (
            "grancard-v11qx9qqqp2w3fym559kwdysx7857kz4gkenp27t9j8k4t34a00v6r37zswrgu9g7m8",
            "card contains an unsupported critical field",
        ),
    ];
    matrix
        .into_iter()
        .map(|(name, reason)| (card_fixture(name), reason))
        .chain(tags.map(|(card, reason)| (card.as_bytes().to_vec(), reason)))
        .chain([
            (b"invalid".to_vec(), "card is missing the bech32m separator"),
            (vec![b' '; 1786], "raw card exceeds the byte limit"),
            (vec![b'x'; 1658], "card text exceeds the byte limit"),
        ])
}

#[test]
fn profile_import_refusals_preserve_existing_profile() {
    let existing = Home::new();
    let first = import_demo_profile(&existing);
    let fresh = Home::new();

    for (invalid, reason) in invalid_cards() {
        for home in [&existing, &fresh] {
            card_refusal(
                &pipe(import(home).args(["--replace", "-"]), &invalid),
                reason,
                "gran profile import",
            );
        }
        assert_eq!(fs::read(existing.profile("demo")).unwrap(), record(&first));
        assert!(!fresh.0.join(".config").exists());
    }

    for (options, retry) in [
        (&[][..], "gran profile import"),
        (&["--name", "local"], "gran profile import --name local"),
    ] {
        card_refusal(
            &pipe(import(&fresh).args(options), b"invalid"),
            "card is missing the bech32m separator",
            retry,
        );
        card_refusal(
            &import(&fresh)
                .args(options)
                .arg("missing\n\x1b")
                .output()
                .unwrap(),
            "cannot open card source as a regular file",
            retry,
        );
    }
    assert!(!fresh.0.join(".config").exists());

    let target = existing.profile("demo");
    let quoted = target.to_str().unwrap();
    for mode in [0o640, 0o620, 0o602] {
        fs::set_permissions(&target, fs::Permissions::from_mode(mode)).unwrap();
        assert_refusal(
            &pipe(import(&existing).arg("--replace"), &first),
            1,
            &format!(
                "gran profile import: profile demo is unsafe (permissions {mode:03o} grant unsafe access to group or other); move it aside with mv -i '{quoted}' '{quoted}.unsafe', then run 'gran profile import --name demo' with a trusted card."
            ),
        );
        assert_eq!(fs::read(&target).unwrap(), record(&first));
    }
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    let keyless = record(&card_fixture("missing-publisher-key"));
    fs::write(&target, &keyless).unwrap();
    assert_refusal(
        &pipe(import(&existing).arg("--replace"), &first),
        1,
        &format!(
            "gran profile import: profile demo is missing the publisher key; move it aside with mv -i '{quoted}' '{quoted}.unsafe', then run 'gran profile import --name demo' with a trusted card."
        ),
    );
    assert_eq!(fs::read(&target).unwrap(), keyless);

    // An organization, a safe noncritical extension and ASCII surrounding
    // whitespace remain accepted.
    for (input, canonical) in [
        ("ascii-surrounding", "demo-v1"),
        ("noncritical-extension", "noncritical-extension"),
        ("organization-v1", "organization-v1"),
    ] {
        let home = Home::new();
        success(
            &pipe(&mut import(&home), &card_fixture(input)),
            "Imported profile demo.",
            "demo",
            "example",
        );
        assert_eq!(
            fs::read(home.profile("demo")).unwrap(),
            record(&card_fixture(canonical))
        );
    }
}

#[test]
fn profile_import_keeps_the_saved_line_when_only_organization_differs() {
    let home = Home::new();
    let saved = import_demo_profile(&home);
    success(
        &pipe(&mut import(&home), &card_fixture("organization-v1")),
        "Profile demo already has these connection settings.",
        "demo",
        "example",
    );
    assert_eq!(fs::read(home.profile("demo")).unwrap(), record(&saved));
}

fn assert_replacement_review(stderr: &str) {
    assert_lines(
        stderr,
        &[
            "Profile: local",
            "Old connection settings:",
            "Instance ID: 2424 2424 2424 2424 2424 2424 2424 2424",
            "Endpoint: https://[::1]:8443/gran",
            "Volume: example",
            "TLS pin fingerprints: 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111",
            &format!("Publisher key fingerprint: {OLD_KEY_FINGERPRINT}"),
            "New connection settings:",
            "Instance ID: 3535 3535 3535 3535 3535 3535 3535 3535",
            "Endpoint: https://localhost:9443/new",
            "Volume: pictures",
            "TLS pin fingerprints: 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222, 3333 3333 3333 3333 3333 3333 3333 3333 3333 3333 3333 3333 3333 3333 3333 3333",
            &format!("Publisher key fingerprint: {NEW_KEY_FINGERPRINT}"),
            "Replacing the publisher key changes which signer this profile trusts for volume pictures.",
        ],
    );
    assert!(!stderr.contains(ONE_PIN));
}

fn assert_consumed_stdin_refused(home: &Home, first: &[u8], updated: &[u8]) {
    for options in [&["--replace"][..], &["--replace", "-"], &[], &["-"]] {
        let output = pipe(
            import(home).args(["--name", "local"]).args(options),
            updated,
        );
        assert_eq!(output.status.code(), Some(1), "{options:?}: {output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.lines().last(),
            Some(
                "gran profile import: confirmation needs separate input; save the trusted card to a file and run 'gran profile import --replace --name local ./card.txt'."
            ),
            "{options:?}",
        );
        assert!(!stderr.contains("Type yes"));
        let saved = fs::read(home.profile("local"))
            .unwrap_or_else(|error| panic!("read saved profile after refusal: {error}"));
        assert_eq!(saved, record(first));
    }
}

#[test]
fn profile_import_requires_confirmation() {
    let home = Home::new();
    let first = card_fixture("demo-v1");
    let initial = pipe(import(&home).args(["--name", "local"]), &first);
    assert_lines(
        &success(&initial, "Imported profile local.", "local", "example"),
        &[ONE_PIN, FIRST_SAVE],
    );
    let mut next = decode(&first).unwrap().card().clone();
    next.suggested_profile = ProfileName::parse(b"new-suggestion").unwrap();
    next.instance_id = [0x35; 16];
    "https://localhost:9443/new".clone_into(&mut next.endpoint);
    next.volume = VolumeName::from_bytes(b"pictures").unwrap();
    next.pins = vec![[0x22; 32], [0x33; 32]];
    next.publisher_key = parse_signing_key(
        "ed25519:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    )
    .unwrap();
    let updated = encode(&next).unwrap();
    home.file("card.txt", updated.as_bytes());

    for (options, answer, refusal, prompt) in [
        (
            &[][..],
            b"yes\n".as_slice(),
            "saved connection settings differ",
            false,
        ),
        (
            &["--replace"][..],
            b"no\n".as_slice(),
            "replacement was not confirmed",
            true,
        ),
        (
            &["--replace"][..],
            b"".as_slice(),
            "replacement was not confirmed",
            true,
        ),
        (
            &["--replace"][..],
            b"yes".as_slice(),
            "replacement was not confirmed",
            true,
        ),
        (
            &["--replace"][..],
            b"yes \n".as_slice(),
            "replacement was not confirmed",
            true,
        ),
    ] {
        let output = pipe(
            import(&home)
                .args(["card.txt", "--name=local"])
                .args(options),
            answer,
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.lines().last(),
            Some(format!("gran profile import: {refusal}; review the trusted card and run 'gran profile import --replace --name local' to confirm replacement.").as_str()),
        );
        assert_eq!(
            stderr.contains("Replace profile local? Type yes to confirm.\n"),
            prompt
        );
        assert_replacement_review(&stderr);
        assert_eq!(fs::read(home.profile("local")).unwrap(), record(&first));
    }

    assert_consumed_stdin_refused(&home, &first, updated.as_bytes());

    let output = pipe(
        import(&home).args(["--name=local", "--replace", "card.txt"]),
        b"yes\n",
    );
    let stderr = success(&output, "Replaced profile local.", "local", "pictures");
    assert_lines(&stderr, &["Replace profile local? Type yes to confirm."]);
    assert!(!stderr.contains(FIRST_SAVE));
    assert_eq!(
        fs::read(home.profile("local")).unwrap(),
        record(updated.as_bytes())
    );
    assert!(!home.profile("new-suggestion").exists());

    let output = home.paste(&first, &["--name=local", "--replace"]);
    assert_lines(
        &success(&output, "Replaced profile local.", "local", "example"),
        &[
            "Paste one connection card, then press Enter and Ctrl-D.",
            "Replace profile local? Type yes to confirm.",
        ],
    );
    assert_eq!(fs::read(home.profile("local")).unwrap(), record(&first));
}

#[test]
fn profile_import_reports_independent_overlaps() {
    let home = Home::new();
    let first = card_fixture("demo-v1");
    let mut pin_only = decode(&first).unwrap().card().clone();
    pin_only.publisher_key = parse_signing_key(
        "ed25519:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    )
    .unwrap();
    let mut publisher_only = decode(&first).unwrap().card().clone();
    publisher_only.pins = vec![[0x44; 32]];
    for (name, bytes) in [
        ("pin-only", encode(&pin_only).unwrap()),
        ("key-only", encode(&publisher_only).unwrap()),
    ] {
        success(
            &pipe(import(&home).args(["--name", name]), bytes.as_bytes()),
            &format!("Imported profile {name}."),
            name,
            "example",
        );
    }
    fs::write(home.profile("unavailable"), b"corrupt").unwrap();
    let stderr = success(
        &pipe(&mut import(&home), &first),
        "Imported profile demo.",
        "demo",
        "example",
    );
    assert_lines(
        &stderr,
        &[
            &format!(
                "Warning: Publisher key fingerprint {OLD_KEY_FINGERPRINT} is already saved in profile key-only."
            ),
            "Warning: TLS pin fingerprint 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 is already saved in profile pin-only.",
            "Warning: could not compare 1 saved profile(s).",
        ],
    );
    let warnings: Vec<_> = stderr
        .lines()
        .filter(|line| line.starts_with("Warning:"))
        .collect();
    assert_eq!(warnings.len(), 3, "{stderr}");
}

#[test]
fn profile_import_store_paths() {
    let card = card_fixture("demo-v1");
    let expected = record(&card);
    for xdg in [None, Some(""), Some("relative-config")] {
        let home = Home::new();
        let mut cmd = import(&home);
        if let Some(xdg) = xdg {
            cmd.env("XDG_CONFIG_HOME", xdg);
        }
        let output = pipe(&mut cmd, &card);
        success(&output, "Imported profile demo.", "demo", "example");
        assert_eq!(fs::read(home.profile("demo")).unwrap(), expected);
        assert!(!home.0.join("relative-config").exists());
    }

    let home = Home::new();
    let xdg = home.0.join("config");
    let xdg_store = xdg.join("granary/profiles");
    let output = pipe(
        import(&home)
            .env_remove("HOME")
            .env("XDG_CONFIG_HOME", &xdg)
            .args(["--name", "lower-xdg"]),
        &card,
    );
    success(
        &output,
        "Imported profile lower-xdg.",
        "lower-xdg",
        "example",
    );
    assert_eq!(
        fs::read(xdg_store.join("lower-xdg.card")).unwrap(),
        expected
    );
    assert!(!home.0.join(".config").exists());

    let output = pipe(import(&home).args(["--name=lower-home"]), &card);
    success(
        &output,
        "Imported profile lower-home.",
        "lower-home",
        "example",
    );
    let override_dir = home.0.join("override");
    let output = pipe(
        import(&home)
            .env("XDG_CONFIG_HOME", &xdg)
            .env("GRANARY_PROFILE_DIR", &override_dir),
        &card,
    );
    let stderr = success(&output, "Imported profile demo.", "demo", "example");
    assert!(!stderr.contains("already saved in profile"), "{stderr}");
    assert_eq!(fs::read(override_dir.join("demo.card")).unwrap(), expected);

    for value in ["", "relative-override"] {
        assert_refusal(
            &pipe(
                import(&home)
                    .env("XDG_CONFIG_HOME", &xdg)
                    .env("GRANARY_PROFILE_DIR", value),
                &card,
            ),
            1,
            "gran profile import: GRANARY_PROFILE_DIR must be an absolute path; unset it to use the default store or set it to an absolute private directory, then run 'gran profile import --help'.",
        );
    }
    for value in [None, Some(""), Some("relative-home")] {
        let mut cmd = import(&home);
        match value {
            None => cmd.env_remove("HOME"),
            Some(value) => cmd.env("HOME", value),
        };
        assert_refusal(
            &pipe(&mut cmd, &card),
            1,
            "gran profile import: the default profile store needs an absolute HOME; set XDG_CONFIG_HOME or GRANARY_PROFILE_DIR to an absolute private directory and run 'gran profile import --help'.",
        );
    }

    fs::set_permissions(&xdg, fs::Permissions::from_mode(0o770)).unwrap();
    assert_refusal(
        &pipe(import(&home).env("XDG_CONFIG_HOME", &xdg), &card),
        1,
        "gran profile import: permissions 770 grant unsafe access to group or other; check the selected profile directory or set GRANARY_PROFILE_DIR to an absolute private directory, then run 'gran profile import --help'.",
    );
    assert!(!home.profile("demo").exists());
    assert!(!xdg_store.join("demo.card").exists());
    assert!(!home.0.join("relative-override").exists());
    assert!(!home.0.join("relative-home").exists());
    assert_eq!(
        fs::read(xdg_store.join("lower-xdg.card")).unwrap(),
        expected
    );
    assert_eq!(fs::read(home.profile("lower-home")).unwrap(), expected);
}

#[test]
fn profile_import_refuses_busy_lock() {
    let home = Home::new();
    let card = card_fixture("demo-v1");
    let output = pipe(import(&home).arg("--name=existing"), &card);
    success(&output, "Imported profile existing.", "existing", "example");
    let lock_path = home.profile("existing").with_file_name(".import.lock");
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .unwrap();
    lock.try_lock().unwrap();
    for (name, retry) in [
        (&[][..], "gran profile import"),
        (&["--name", "local"][..], "gran profile import --name local"),
    ] {
        let output = pipe(import(&home).args(name), &card);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        let diagnostic = format!(
            "gran profile import: another import of this profile store is in progress; wait for it to finish and run '{retry}'"
        );
        assert_eq!(stderr.lines().last(), Some(diagnostic.as_str()));
        assert_eq!(
            stderr
                .lines()
                .filter(|line| line.starts_with("gran profile import:"))
                .count(),
            1,
            "{stderr}"
        );
    }
    assert!(!home.profile("demo").exists());
    assert!(!home.profile("local").exists());
    assert_eq!(fs::read(home.profile("existing")).unwrap(), record(&card));
}

#[test]
fn profile_import_accepts_maximum_card_from_file_and_stdin() {
    let card = card_fixture("max-size-extension");
    assert_eq!(card.len(), 1657);
    let file = Home::new();
    file.file("card.txt", &card);
    let stdin = Home::new();
    for (home, output) in [
        (&file, import(&file).arg("card.txt").output().unwrap()),
        (&stdin, pipe(import(&stdin).arg("-"), &card)),
    ] {
        success(&output, "Imported profile demo.", "demo", "example");
        assert_eq!(fs::read(home.profile("demo")).unwrap(), record(&card));
    }
}

#[test]
fn profile_import_prints_shell_safe_explicit_mount() {
    use granary_net::b64::encode_pin;

    let home = Home::new();
    let raw = card_fixture("expiry-v1");
    let mut card = decode(&raw).unwrap().card().clone();
    let endpoint = "https://example.test/a'b;$HOME&(demo)";
    card.endpoint = endpoint.to_owned();
    card.pins = vec![[0x11; 32], [0x22; 32]];
    let encoded = encode(&card).unwrap();
    let pins = format!(
        "sha256/{},sha256/{}",
        encode_pin(&[0x11; 32]),
        encode_pin(&[0x22; 32])
    );
    let publisher = format!("ed25519:{}", hex(&card.publisher_key));

    for status in [
        "Imported profile demo.",
        "Profile demo already has these connection settings.",
    ] {
        let output = pipe(import(&home).arg("-"), encoded.as_bytes());
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<_> = stdout.lines().collect();
        let [actual_status, prepare, mount] = lines.as_slice() else {
            panic!("expected a status and two mount instruction lines: {stdout:?}");
        };
        assert_eq!(*actual_status, status);
        assert_eq!(*prepare, "mkdir -p './mnt'");
        assert_eq!(
            *mount,
            format!(
                "gran mount 'example' './mnt' --endpoint 'https://example.test/a'\\''b;$HOME&(demo)' --pin '{pins}' --root-key '{publisher}' --cache-dir './granary-mount-cache' --foreground"
            ),
        );
        let output = Command::new("/bin/sh")
            .current_dir(&home.0)
            .arg("-c")
            .arg(format!(
                "gran() {{ printf '%s\\000' \"$@\"; }}\n{prepare}\n{mount}"
            ))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert!(home.0.join("mnt").is_dir());
        let argv = output.stdout.strip_suffix(b"\0").unwrap();
        let argv: Vec<_> = argv.split(|byte| *byte == 0).collect();
        assert_eq!(
            argv,
            [
                "mount",
                "example",
                "./mnt",
                "--endpoint",
                endpoint,
                "--pin",
                pins.as_str(),
                "--root-key",
                publisher.as_str(),
                "--cache-dir",
                "./granary-mount-cache",
                "--foreground",
            ]
            .map(str::as_bytes),
        );
    }
}
