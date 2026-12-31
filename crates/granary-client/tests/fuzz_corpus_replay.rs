// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Stable-toolchain replay of every committed client fuzz corpus. The registry
//! must match the manifest, target files, corpus directories and weekly lane.
//! The weekly lane's total budget is checked by the store's corpus replay suite.

#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use std::path::{Path, PathBuf};

use granary_core::{organization::OrganizationName, testkit::contains_uncommented};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Returns the lines of `ci.yml`'s `lint` job that follow its header,
/// each cut at its first `#` so an inline comment cannot satisfy a match.
/// The job ends at the first non-blank line indented less than four spaces,
/// so a step in a later job is never part of the result. A missing header
/// fails the test rather than yielding an empty job.
fn lint_job(ci: &str) -> String {
    let mut lines = ci.lines().skip_while(|l| *l != "  lint:");
    assert!(
        lines.next().is_some(),
        "ci.yml has no `  lint:` job header, so the lint job's steps cannot be read"
    );
    lines
        .take_while(|l| l.trim().is_empty() || l.starts_with("    "))
        .map(|l| l.split_once('#').map_or(l, |(code, _)| code))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every fuzz target this workspace registers, with the probe its libFuzzer
/// target calls. The lane row holds this list equal to the `[[bin]]` names,
/// the target files, the corpus directories and `fuzz.yml`'s run lines, and
/// the replay below walks every entry's corpus through its own probe.
/// Registered validator probe bodies.
type Probe = fn(&[u8]);

const REGISTRY: &[(&str, Probe)] = &[
    (
        "anchor_decode",
        granary_client::fuzz_probe::anchor_decode_probe,
    ),
    (
        "authority_validate",
        granary_client::fuzz_probe::authority_validate_probe,
    ),
    (
        "connection_card_decode",
        granary_client::fuzz_probe::connection_card_decode_probe,
    ),
    (
        "settings_decode",
        granary_client::fuzz_probe::settings_decode_probe,
    ),
    (
        "access_list_decode",
        granary_client::fuzz_probe::access_list_decode_probe,
    ),
    (
        "systemd_instance_decode",
        granary_client::fuzz_probe::systemd_instance_decode_probe,
    ),
    (
        "upload_progress_decode",
        granary_client::fuzz_probe::upload_progress_decode_probe,
    ),
    (
        "writer_settings_decode",
        granary_client::fuzz_probe::writer_settings_decode_probe,
    ),
];

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("corpus")
}

/// The entries of `dir` that satisfy `keep`, by name.
/// An unreadable entry or a name that is not UTF-8 fails the row: skipping
/// either would hide a corpus file from the replay.
fn names_in(dir: &Path, keep: fn(&Path) -> bool) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|e| {
            e.unwrap_or_else(|e| panic!("an entry of {}: {e}", dir.display()))
                .path()
        })
        .filter(|p| keep(p))
        .map(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_else(|| panic!("a name that is not UTF-8: {}", p.display()))
                .to_owned()
        })
        .collect()
}

/// The fuzz target file and the `Cargo.toml` `[[bin]]` entry must both
/// still name this probe — a rename on one side that missed the other
/// would leave `cargo fuzz run` building a binary this test's own
/// registry no longer describes, silently.
#[test]
fn the_fuzz_target_and_manifest_still_name_the_probe() {
    let manifest =
        std::fs::read_to_string(repo_root().join("crates/granary-client/fuzz/Cargo.toml")).unwrap();
    for (name, _) in REGISTRY {
        let target_src = std::fs::read_to_string(
            repo_root().join(format!("crates/granary-client/fuzz/fuzz_targets/{name}.rs")),
        )
        .unwrap();
        let probe = format!("granary_client::fuzz_probe::{name}_probe");
        assert!(
            target_src.contains(&probe),
            "fuzz_targets/{name}.rs must call {probe}: the probe named for this target, by the naming contract the core and store fuzz tests also use"
        );
        assert!(
            manifest.contains(&format!("name = \"{name}\"")),
            "fuzz/Cargo.toml must declare the {name} [[bin]]"
        );
        assert!(
            manifest.contains(&format!("path = \"fuzz_targets/{name}.rs\"")),
            "fuzz/Cargo.toml's {name} [[bin]] must point at the target file"
        );
    }
}

/// PR CI lints the independent fuzz workspace using its own Clippy configuration,
/// and a live `run:` step of the `lint` job checks its formatting. The root
/// `cargo fmt --check` does not read a standalone fuzz workspace.
#[test]
fn the_client_fuzz_workspace_is_wired_into_ci() {
    let ci = read(".github/workflows/ci.yml");
    let lint = lint_job(&ci);
    for workspace in ["granary-core", "granary-client"] {
        let command = format!(
            "cargo clippy --manifest-path crates/{workspace}/fuzz/Cargo.toml --all-targets --locked"
        );
        assert!(
            contains_uncommented(&ci, &command),
            "ci.yml is missing the fuzz lint command for {workspace}: {command}"
        );
        let manifest = format!("crates/{workspace}/fuzz/Cargo.toml");
        let step = format!("- run: cargo fmt --check --manifest-path {manifest}");
        assert!(
            contains_uncommented(&lint, &step),
            "ci.yml's lint job has no live fmt step for {manifest}: {step}"
        );
    }
}

/// Checks the weekly workflow's client targets, input bounds, cache mapping
/// and artifact path. The path must occupy a whole trimmed line so a trailing
/// comment cannot supply it. The core workspace serves as a positive control.
#[test]
fn the_client_fuzz_target_runs_in_the_weekly_lane() {
    let fuzz_yml = read(".github/workflows/fuzz.yml");
    let run_lines: Vec<&str> = fuzz_yml
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && l.contains("cargo fuzz run "))
        .collect();
    let core = run_lines
        .iter()
        .filter(|l| l.contains("cd crates/granary-core "))
        .count();
    assert!(
        core > 0,
        "POSITIVE CONTROL FAILED: no granary-core run line matched `cd crates/granary-core `, \
         so the scoping below is blind"
    );
    let ours: Vec<&str> = run_lines
        .iter()
        .copied()
        .filter(|l| l.contains("cd crates/granary-client "))
        .collect();
    let ran: std::collections::BTreeSet<&str> = ours
        .iter()
        .filter_map(|l| l.split("cargo fuzz run ").nth(1))
        .filter_map(|rest| rest.split_whitespace().next())
        .collect();
    // What this workspace registers: its `[[bin]]` names (the package's own
    // `name` line filtered out) and its target files. Both must equal what runs.
    let manifest = read("crates/granary-client/fuzz/Cargo.toml");
    let bins: std::collections::BTreeSet<String> = manifest
        .lines()
        .filter_map(|l| l.trim().strip_prefix("name = \""))
        .filter_map(|v| v.strip_suffix('"'))
        .filter(|n| *n != "granary-client-fuzz")
        .map(str::to_owned)
        .collect();
    let files: std::collections::BTreeSet<String> = names_in(
        &repo_root().join("crates/granary-client/fuzz/fuzz_targets"),
        |p| p.extension().is_some_and(|e| e == "rs"),
    )
    .into_iter()
    .filter_map(|f| f.strip_suffix(".rs").map(str::to_owned))
    .collect();
    let corpora = names_in(&corpus_root(), Path::is_dir);
    let registered: std::collections::BTreeSet<String> = REGISTRY
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    assert!(
        bins.contains("connection_card_decode") && files.contains("connection_card_decode"),
        "the card decoder must have a fuzz bin and target source"
    );
    assert!(
        ours.contains(&concat!(
            "- run: cd crates/granary-client && cargo fuzz run connection_card_decode ",
            "--target x86_64-unknown-linux-gnu -- -max_total_time=120 -max_len=1786",
        )),
        "the card decoder must run weekly for 120 seconds with a 1,786-byte input bound"
    );
    let ran_owned: std::collections::BTreeSet<String> =
        ran.iter().map(|t| (*t).to_owned()).collect();
    assert!(
        !bins.is_empty(),
        "no [[bin]] was read from the fuzz manifest"
    );
    for (what, set) in [
        ("fuzz/Cargo.toml [[bin]] names", &bins),
        ("fuzz_targets/*.rs", &files),
        ("fuzz/corpus/ directories", &corpora),
        ("fuzz.yml's granary-client run lines", &ran_owned),
    ] {
        assert_eq!(set, &registered, "{what} vs this test's REGISTRY");
    }
    // The flags every run line needs are checked for all workspaces at once,
    // in granary-store's whole-file lane test. What only this workspace knows
    // is each probe's input bound.
    for line in &ours {
        let max_len = line
            .split_whitespace()
            .find_map(|w| w.strip_prefix("-max_len="))
            .unwrap_or_else(|| panic!("run line has no -max_len: {line}"));
        assert_eq!(
            max_len,
            if line.contains("cargo fuzz run anchor_decode ") {
                granary_client::fuzz_probe::ANCHOR_FILE_MAX_BYTES.to_string()
            } else if line.contains("cargo fuzz run connection_card_decode ") {
                granary_client::fuzz_probe::CONNECTION_CARD_DECODE_MAX_BYTES.to_string()
            } else if line.contains("cargo fuzz run settings_decode ") {
                granary_client::fuzz_probe::SETTINGS_DECODE_MAX_BYTES.to_string()
            } else if line.contains("cargo fuzz run access_list_decode ") {
                granary_client::fuzz_probe::ACCESS_LIST_DECODE_MAX_BYTES.to_string()
            } else if line.contains("cargo fuzz run systemd_instance_decode ") {
                granary_client::fuzz_probe::SYSTEMD_INSTANCE_DECODE_MAX_BYTES.to_string()
            } else if line.contains("cargo fuzz run upload_progress_decode ") {
                granary_client::fuzz_probe::UPLOAD_PROGRESS_FUZZ_MAX_BYTES.to_string()
            } else if line.contains("cargo fuzz run writer_settings_decode ") {
                granary_client::writer_settings::WRITER_SETTINGS_MAX.to_string()
            } else {
                granary_client::fuzz_probe::AUTHORITY_VALIDATE_MAX_BYTES.to_string()
            },
            "-max_len must be the registered probe's cap: {line}"
        );
    }
    for ws in ["granary-core", "granary-client"] {
        let control = if ws == "granary-core" {
            "POSITIVE CONTROL FAILED: the granary-core spelling moved, so this check is blind. "
        } else {
            ""
        };
        let cache = format!("crates/{ws}/fuzz -> target");
        assert!(
            contains_uncommented(&fuzz_yml, &cache),
            "{control}rust-cache is missing the workspace mapping `{cache}`"
        );
        let path = format!("path: crates/{ws}/fuzz/artifacts/");
        assert!(
            fuzz_yml.lines().any(|line| line.trim() == path),
            "{control}fuzz.yml is missing the upload path `{path}`. A crash writes its \
             reproducer under its own workspace, so a wrong upload path loses it."
        );
    }
}

/// Every corpus file must replay through the SAME probe the libFuzzer
/// target calls — panic-free (the probe's own canonical-form assertion
/// is the thing under test, not merely "did not crash").
#[test]
fn the_committed_corpus_replays_clean() {
    for (name, probe) in REGISTRY {
        let dir = corpus_root().join(name);
        let files = names_in(&dir, Path::is_file);
        if *name == "connection_card_decode" {
            for seed in [
                "demo-v1",
                "expiry-v1-uppercase",
                "organization-v1",
                "organization-v2",
            ] {
                assert!(files.contains(seed), "missing connection card seed {seed}");
            }
        }
        for file in &files {
            let path = dir.join(file);
            let bytes =
                std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            probe(&bytes);
            if *name == "connection_card_decode" && file == "organization-v1" {
                let decoded = granary_net::connection_card::decode(&bytes).unwrap();
                assert_eq!(
                    decoded
                        .card()
                        .organization
                        .as_ref()
                        .map(OrganizationName::as_str),
                    Some("example.com")
                );
            }
            if *name == "connection_card_decode" && file == "organization-v2" {
                let decoded = granary_net::connection_card::v2::decode(&bytes).unwrap();
                assert_eq!(
                    decoded
                        .card()
                        .organization
                        .as_ref()
                        .map(OrganizationName::as_str),
                    Some("a.b")
                );
                assert_eq!(decoded.card().publisher_fingerprints.len(), 2);
            }
        }
        assert!(
            !files.is_empty(),
            "the corpus dir {} is empty — a positive control with nothing to replay verifies \
             nothing",
            dir.display()
        );
    }
}

/// The probe must never panic on hostile bytes that are NOT in the
/// corpus either — a handful of adversarial shapes the strict anchor grammar
/// must refuse: empty input, non-UTF-8, a truncated line, a wrong-width seq,
/// an absent-class seq value, trailing garbage after a valid file.
#[test]
fn adversarial_shapes_never_panic() {
    let cases: &[&[u8]] = &[
        b"",
        b"\xff\xfe not utf8",
        b"seq 1",
        b"seq 0000000000000000000",   // 19 digits
        b"seq 000000000000000000000", // 21 digits
        b"seq 00000000000000000000",  // reserved: 0
        b"seq 18446744073709551615",  // reserved: u64::MAX
        b"seq 00000000000000000007\ntrailing garbage",
        b"seq 00000000000000000007\nhint 00000000000000000007 with space 1700000000\n",
        b"hint 00000000000000000007 t 1700000000\n", // hint with no seq line
    ];
    for case in cases {
        granary_client::fuzz_probe::anchor_decode_probe(case);
    }
}

/// Pins the signing key corpus outcomes independently of the parser.
#[test]
fn signing_key_corpus_accepts_only_canonical_inputs() {
    let corpus = corpus_root().join("writer_settings_decode");
    for (file, accepted) in [
        ("signing-key-standard", true),
        ("signing-key-hybrid", true),
        ("signing-key-public", true),
        ("signing-key-bad-checksum", false),
        ("signing-key-legacy", false),
        ("signing-key-truncated", false),
        ("signing-key-public-trailing", false),
    ] {
        let bytes = std::fs::read(corpus.join(file)).unwrap();
        assert_eq!(
            granary_store::crypto::signing_key_file::decode_probe(&bytes),
            accepted,
            "{file}"
        );
    }
}
