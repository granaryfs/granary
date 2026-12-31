// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::os::{
    fd::OwnedFd,
    unix::{net::UnixStream, process::CommandExt as _},
};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[expect(
    dead_code,
    reason = "the interface suite uses the command runners from shared test support"
)]
mod support;
use support::{Home, assert_refusal, gran_command, run, stdout};

#[cfg(not(feature = "conformance-breakage"))]
use granary_client::mount_test_fixture::mount_gran_argv;
use granary_client::mount_test_fixture::{
    MAX_SEQ_PATH, ORDINARY_WALK, PREFETCH_WALK, assert_completed_walk, native_mount_argv,
    serve_mount_publication,
};

/// Invalid sizes, and sizes for commands without a default cache folder, are usage errors.
#[test]
fn cache_size_refusals_name_the_option_before_startup() {
    for command in [
        &["mount", "demo", "mountpoint"][..],
        &["mount", "demo", "mountpoint", "--writable"],
        &["cat", "demo", "file"],
        &["cat", "demo@local", "file"],
        &["publish", "store", "source", "demo"],
    ] {
        for options in [
            &["--cache-size", "16MiB"][..],
            &["--cache-size", "0", "--cache-dir", "cache"],
            &["--cache-size", "16777215", "--cache-dir", "cache"],
            &[
                "--cache-size",
                "17524406870024074036",
                "--cache-dir",
                "cache",
            ],
            &["--cache-size", "20GB", "--cache-dir", "cache"],
        ] {
            let args: Vec<_> = command.iter().chain(options).copied().collect();
            let output = run(&args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
            assert!(stderr.contains("--cache-size"), "{args:?}: {stderr}");
            assert!(output.stdout.is_empty(), "{args:?}");
        }
    }
}

#[test]
fn attached_global_values_match_space_values() {
    for request in ["--help", "--version"] {
        assert_eq!(
            stdout(run(&["--color=never", request])),
            stdout(run(&["--color", "never", request]))
        );
    }
    for (args, diagnostic) in [
        (
            &["--color=", "--help"][..],
            "--color: expected auto, always, or never",
        ),
        (
            &["--quiet=true", "--help"],
            "--quiet: does not take a value",
        ),
        (
            &["--log-unknown=private-value", "--help"],
            concat!(
                "--log-unknown: not a logging option; the options are --log-format, ",
                "--log-file, --log-filter, --log-config, --log-paths",
            ),
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            error,
            format!("gran: {diagnostic}; run 'gran --help' for usage.\n"),
            "{output:?}"
        );
        assert!(!error.contains("private-value"), "{error}");
    }
}

#[test]
fn attached_global_values_keep_completion_in_scope() {
    for previous in [
        &["--color=never"][..],
        &["--log-file", "--color=never"],
        &["--log-file=a b=c"],
    ] {
        let mut args = vec!["completion", "--candidates", "veri"];
        args.extend(previous);
        assert_eq!(stdout(run(&args)), "verify\n");
    }
    assert_eq!(
        stdout(run(&["completion", "--candidates", "ne", "--color"])),
        "never\n"
    );
}

/// Help describes the native default and the helper's explicit opt-in.
#[test]
fn mount_help_explains_the_helper_foreground_requirement() {
    let help = stdout(run(&["mount", "--help"]));
    assert!(
        help.contains("gran mount runs in the foreground by default."),
        "{help}"
    );
    assert!(help.contains("[--foreground]"), "{help}");
    assert!(help.contains("mount.gran requires -o foreground"), "{help}");
    assert!(
        help.contains("mount -t gran blocks until unmount"),
        "{help}"
    );
    assert!(
        help.contains("including when it reads an fstab entry"),
        "{help}"
    );
}

/// Both unsupported mount forms exit with a usage error that names mount help.
#[test]
fn mount_wait_for_server_refusal_ends_with_the_next_command() {
    const REFUSAL: &str =
        "gran mount: --wait-for-server is only for read-only card mounts, so run gran help mount";
    let pin = "sha256/q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=";
    let mut args = vec![
        "mount",
        "vol",
        "/mnt",
        "--endpoint",
        "https://127.0.0.1:9",
        "--pin",
        pin,
        "--trust-server",
        "--cache-dir",
        "/var/cache/tools",
        "--wait-for-server",
    ];
    assert_refusal(&run(&args), 2, REFUSAL);
    args.extend(["--writable", "--key-seed", "private-operand-sentinel"]);
    let output = run(&args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    let mut lines = stderr.lines();
    // The diagnostic writer can flush the writable event before or after the refusal.
    let first = lines.next();
    let event = if first == Some(REFUSAL) {
        lines.next()
    } else {
        assert_eq!(lines.next(), Some(REFUSAL), "{stderr}");
        first
    };
    assert!(
        event.is_some_and(|line| {
            line.starts_with(" ERROR op{op=\"cor-")
                && line.trim_end().ends_with(
                    " kind=\"session\" } granary_client::event event=\"op.failed\" kind=\"session\" class=\"refused\"",
                )
        }),
        "{stderr}",
    );
    assert_eq!(lines.next(), None, "{stderr}");
    assert!(!stderr.contains("private-operand-sentinel"), "{stderr}");
}

/// A wrong volume name is a usage error, found after the options are parsed.
#[test]
fn mount_by_a_wrong_name_exits_with_status_2() {
    let mut args = vec!["mount", "EXAMPLE.com/tools", "mountpoint"];
    if cfg!(feature = "conformance-breakage") {
        args.extend(["--breakage", "truncate-read"]);
    }
    let error = granary_client::ConfiguredVolume::parse(b"EXAMPLE.com/tools").unwrap_err();
    for (output, verb) in [
        (run(&args), "mount"),
        (run(&["check", "cards", "EXAMPLE.com/tools"]), "check cards"),
    ] {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(
            stderr.contains(&format!("gran {verb}: {error}")),
            "{stderr}"
        );
    }
}

/// Check is discoverable and rejects wrong use before it reads system cards.
#[test]
fn check_cards_help_and_usage() {
    let when = "Run gran check cards NAME after installing a card or writer settings";
    let overview = stdout(run(&["help"]));
    let summary = "Check installed volume cards and writer settings";
    assert!(overview.contains(summary), "{overview}");
    let group = stdout(run(&["help", "check"]));
    assert_eq!(group, stdout(run(&["check", "--help"])));
    assert_eq!(
        group,
        "gran check <command>\n\n   cards  Check one configured volume or scan all system cards and writer settings\n\nRun 'gran check cards --help'.\n"
    );
    let help = stdout(run(&["help", "check", "cards"]));
    assert!(help.contains("gran check cards [NAME]"), "{help}");
    assert!(help.contains(when), "{help}");
    for args in [
        &["check"][..],
        &["check", "card"],
        &["check", "cards", "example.com/tools", "extra"],
        &["check", "cards", "EXAMPLE.com/tools"],
        &["--log-file", "unused", "check", "cards"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("gran check"),
            "{output:?}"
        );
    }
    for args in [
        &["check", "cards", "--json"][..],
        &["check", "cards", "-"],
        &["check", "cards", "--"],
        &["check", "cards", "example.com/tools", "-x"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "gran check cards: unknown option; run 'gran check cards --help' for usage.\n",
            "{args:?}"
        );
    }
}

/// Writable startup gives the same admission guidance with or without the compatibility switch.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "mount preflight requires Linux")]
fn writable_mount_reaches_admission_with_or_without_foreground() {
    let home = Home::new();
    let mountpoint = Home::new();
    let pin = granary_net::config::render_tls_pin(&[7; 32]);
    let root_key = format!("ed25519:{}", "ab".repeat(32));
    for extra in [&["--writable"][..], &["--writable", "--foreground"]] {
        let output = home
            .command()
            .env_remove("GRANARY_NO_MANIFEST_PREFETCH")
            .arg("mount")
            .args(native_mount_argv(
                &mountpoint.0,
                "https://127.0.0.1:1",
                &pin,
                &root_key,
                &home.0.join("cache"),
                extra.iter().copied(),
                cfg!(feature = "conformance-breakage"),
            ))
            .output()
            .unwrap_or_else(|error| panic!("run gran mount: {error}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{extra:?}: {stderr}");
        assert!(
            stderr.contains(
                "gran mount: Supply the existing seed with --key-seed (WritableSigningKeyRequired)."
            ),
            "{extra:?}: {stderr}"
        );
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "mount preflight requires Linux")]
fn gran_mount_prefetches_the_discovered_head_by_default() {
    assert_mount_walk(MountEntry::Native(&[]), PREFETCH_WALK);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "mount preflight requires Linux")]
fn gran_mount_honors_no_manifest_prefetch() {
    assert_mount_walk(
        MountEntry::Native(&["--no-manifest-prefetch"]),
        ORDINARY_WALK,
    );
}

/// The helper reaches mount preflight without a read-only notice by default.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn mount_gran_argv0_dispatches_by_default() {
    assert_mount_gran_reaches_preflight(&[], 0);
}

/// A switch in either helper operand gives a usage error with the order of the operands.
#[test]
fn mount_gran_operand_refusal_ends_with_the_usage() {
    for operands in [
        ["--wait-for-server", "example.com/tools"],
        ["example.com/tools", "-x"],
    ] {
        let output = Home::new()
            .command()
            .arg0("mount.gran")
            .args(operands)
            .args(["-o", "foreground"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert_eq!(
            stderr.trim_end(),
            "mount.gran: the device and directory must not start with a dash; usage: mount.gran <device> <dir> [-o options]",
        );
    }
}

/// The helper requires an explicit foreground option before opening the cache or sending requests.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn mount_gran_refuses_missing_foreground_before_startup() {
    let runtime = granary_net::http_fixture::loopback_runtime();
    let requested = Arc::new(AtomicBool::new(false));
    let (server, root_key, _) = serve_mount_publication(&runtime, {
        let requested = Arc::clone(&requested);
        move |_| requested.store(true, Ordering::SeqCst)
    });
    let home = Home::new();
    let mountpoint = Home::new();
    let cache = home.0.join("cache");
    let pin = granary_net::config::render_tls_pin(&server.pin);
    let options = format!(
        "endpoint={},pin={pin},root_key={root_key},cache_dir={}",
        server.endpoint,
        cache.display()
    );
    let output = home
        .command()
        .arg0("mount.gran")
        .arg("vol")
        .arg(&mountpoint.0)
        .args(["-o", &options])
        .output()
        .unwrap_or_else(|error| panic!("run mount.gran: {error}"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        stderr,
        "mount.gran: the foreground option is missing. Add foreground to the -o options because mount waits until unmount.\n"
    );
    assert_eq!(
        std::fs::symlink_metadata(&cache).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(!requested.load(Ordering::SeqCst));
}

/// The helper reaches preflight when the manifest prefetch is disabled.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn mount_gran_argv0_dispatches_with_prefetch_opt_out() {
    assert_mount_gran_reaches_preflight(&["no_manifest_prefetch"], 0);
}

/// The helper reports read-only mode once when bare `rw` is supplied.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn mount_gran_reports_read_only_for_rw() {
    for options in [&["ro"][..], &["defaults"]] {
        assert_mount_gran_reaches_preflight(options, 0);
    }
    assert_mount_gran_reaches_preflight(&["rw"], 1);
    assert_mount_gran_reaches_preflight(&["rw", "rw", "ro", "defaults"], 1);
}

/// Checks helper dispatch and stderr at a deliberately missing mountpoint.
#[cfg(not(feature = "conformance-breakage"))]
#[track_caller]
fn assert_mount_gran_reaches_preflight(options: &[&str], notice_count: usize) {
    let home = Home::new();
    let mountpoint = home.0.join("missing-mountpoint");
    let pin = granary_net::config::render_tls_pin(&[7; 32]);
    let root_key = format!("ed25519:{}", "ab".repeat(32));
    let args = mount_gran_argv(&mountpoint, "https://127.0.0.1:1", &pin, &root_key, options);
    let output = home
        .command()
        .arg0("mount.gran")
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run mount.gran: {error}"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "gran mount: {}: no such directory",
            mountpoint.display()
        )),
        "{stderr}"
    );
    assert_eq!(
        stderr
            .lines()
            .filter(|line| *line
                == "mount.gran: rw is ignored; this helper always mounts read-only (use -o ro)")
            .count(),
        notice_count,
        "{stderr}"
    );
}

#[cfg(not(feature = "conformance-breakage"))]
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "mount preflight requires Linux")]
fn mount_gran_prefetches_the_discovered_head_by_default() {
    assert_mount_walk(MountEntry::Helper(&[]), PREFETCH_WALK);
}

#[cfg(not(feature = "conformance-breakage"))]
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "mount preflight requires Linux")]
fn mount_gran_honors_no_manifest_prefetch() {
    assert_mount_walk(MountEntry::Helper(&["no_manifest_prefetch"]), ORDINARY_WALK);
}

#[derive(Clone, Copy)]
enum MountEntry<'a> {
    Native(&'a [&'a str]),
    #[cfg(not(feature = "conformance-breakage"))]
    Helper(&'a [&'a str]),
}

#[track_caller]
fn assert_mount_walk(entry: MountEntry<'_>, expected_walk: &str) {
    let runtime = granary_net::http_fixture::loopback_runtime();
    let discovered_head = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&discovered_head);
    let (server, root_key, _) = serve_mount_publication(&runtime, move |path| {
        if path == MAX_SEQ_PATH {
            observed.store(true, Ordering::Relaxed);
        }
    });
    let pin = granary_net::config::render_tls_pin(&server.pin);
    let home = Home::new();
    let mountpoint = Home::new();
    let mut command = home.command();
    command
        .env_remove("GRANARY_NO_MANIFEST_PREFETCH")
        .env_remove("GRANARY_BENCH_MANIFEST_PREFETCH");
    let cache = home.0.join("cache");
    match entry {
        MountEntry::Native(options) => {
            command
                .args([
                    "--color=never",
                    "--log-format=text",
                    "--log-filter=info",
                    "mount",
                ])
                .args(native_mount_argv(
                    &mountpoint.0,
                    &server.endpoint,
                    &pin,
                    &root_key,
                    &cache,
                    options.iter().copied(),
                    cfg!(feature = "conformance-breakage"),
                ));
        }
        #[cfg(not(feature = "conformance-breakage"))]
        MountEntry::Helper(options) => {
            let cache_option = format!("cache_dir={}", cache.display());
            let mut helper_options = vec![cache_option.as_str()];
            helper_options.extend_from_slice(options);
            command
                .env("GRANARY_LOG_FORMAT", "text")
                .env("GRANARY_LOG_FILTER", "info")
                .arg0("mount.gran")
                .args(mount_gran_argv(
                    &mountpoint.0,
                    &server.endpoint,
                    &pin,
                    &root_key,
                    &helper_options,
                ));
        }
    }
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("run gran mount: {error}"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    // Snapshot construction must refuse the reserved FIFO before FUSE starts.
    assert!(stderr.contains("contains reserved fifo entry"), "{stderr}");
    assert!(discovered_head.load(Ordering::Relaxed), "{stderr}");
    assert_completed_walk(&stderr, expected_walk);
}

#[test]
fn mount_completion_offers_and_walks_past_startup_switches() {
    for (prefix, option) in [
        ("--no-manifest", "--no-manifest-prefetch"),
        ("--wait-for", "--wait-for-server"),
    ] {
        assert_eq!(
            stdout(run(&["completion", "--candidates", prefix, "mount"])),
            format!("{option}\n")
        );
        assert_eq!(
            stdout(run(&[
                "completion",
                "--candidates",
                "--end",
                "mount",
                option
            ])),
            "--endpoint\n"
        );
    }
}

#[test]
fn explore_completion_accepts_the_status_parsers_attached_values() {
    for option in [
        "--status=photos",
        "--endpoint=https://example.test",
        "--pin=sha256/example",
    ] {
        assert_eq!(
            stdout(run(&[
                "completion",
                "--candidates",
                "--end",
                "explore",
                option
            ])),
            "--endpoint\n",
            "{option}"
        );
    }
    assert!(
        stdout(run(&[
            "completion",
            "--candidates",
            "--end",
            "explore",
            "--list=x"
        ]))
        .is_empty()
    );
}

/// A reader that went away is best effort: help and version exit 0 with
/// nothing on stderr, as overlay help always did.
#[test]
fn help_to_a_closed_reader_is_best_effort() {
    for args in [
        &["--help"][..],
        &["--version"],
        &["overlay", "discard", "--help"],
        &["explore", "--list"],
    ] {
        let (closed, writer) =
            UnixStream::pair().unwrap_or_else(|error| panic!("socket pair: {error}"));
        drop(closed);
        let output = gran_command()
            .args(args)
            .stdout(Stdio::from(OwnedFd::from(writer)))
            .output()
            .unwrap_or_else(|error| panic!("run {args:?} with closed stdout: {error}"));
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    }
}

/// Help, the catalog and version report other stdout write failures in one
/// line and exit 1. Linux only: macOS has no `/dev/full`, and std treats
/// `EBADF` on stdout as a sink, so a read-only descriptor would not fail.
#[cfg(target_os = "linux")]
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "opens the /dev/full device as the child's stdout; no fsguard primitive opens a device, and nothing is created or written on disk"
)]
fn help_reports_another_stdout_write_failure() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap_or_else(|error| panic!("open /dev/full: {error}"));
    for args in [
        &["--help"][..],
        &["--version"],
        &["version"],
        &["explore", "--list"],
    ] {
        let stdout = full
            .try_clone()
            .unwrap_or_else(|error| panic!("clone /dev/full: {error}"));
        let output = gran_command()
            .args(args)
            .stdout(Stdio::from(stdout))
            .output()
            .unwrap_or_else(|error| panic!("run {args:?} with /dev/full as stdout: {error}"));
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with("gran: cannot write stdout"),
            "{args:?}: {stderr:?}"
        );
        assert_eq!(stderr.lines().count(), 1, "{args:?}: {stderr:?}");
    }
}

/// Checks that version and command help requests write their output to stdout.
#[test]
fn help_and_version_succeed_on_stdout() {
    let help = stdout(run(&["--help"]));
    assert!(help.contains("GranaryFS distributes versioned filesystem trees."));
    assert!(help.contains("Run a separately installed GranaryFS add-on"));
    assert!(
        help.lines()
            .any(|line| line.trim_start().starts_with("version "))
    );
    assert!(help.contains("thresh") && help.contains("gran help <command>"));
    for args in [["-h"], ["help"]] {
        assert_eq!(stdout(run(&args)), help);
    }
    assert_eq!(stdout(run(&["help", "cat"])), stdout(run(&["cat", "-h"])));
    assert_eq!(
        stdout(run(&["help", "overlay", "reconcile"])),
        stdout(run(&["overlay", "reconcile", "--help"]))
    );
    assert_eq!(stdout(run(&["-V"])), stdout(run(&["--version"])));
    assert_eq!(
        stdout(run(&["--version"])),
        concat!("gran ", env!("CARGO_PKG_VERSION"), "\n")
    );
    for command in [
        "cat",
        "harvest",
        "mount",
        "publish",
        "recover",
        "support-bundle",
        "thresh",
        "umount",
        "verify",
    ] {
        let help = stdout(run(&[command, "--help"]));
        assert!(help.starts_with(&format!("gran {command} ")), "{help}");
    }
    for subcommand in ["discard", "reconcile"] {
        let help = stdout(run(&["overlay", subcommand, "--help"]));
        assert!(help.starts_with(&format!("gran overlay {subcommand} ")));
    }
    let overlay = stdout(run(&["overlay", "--help"]));
    assert!(overlay.starts_with("gran overlay <command>"), "{overlay}");
    assert!(overlay.contains("gran overlay discard --help"), "{overlay}");
    assert!(
        overlay.contains("gran overlay reconcile --help"),
        "{overlay}"
    );
    assert!(!overlay.contains("--store-dir"), "{overlay}");
    assert_eq!(stdout(run(&["help", "overlay"])), overlay);
    let umount = stdout(run(&["umount", "--help"]));
    assert!(umount.contains("For the mount owner"), "{umount}");
    assert_eq!(stdout(run(&["help", "umount"])), umount);
}

#[test]
fn root_key_help_explains_replacement() {
    for command in ["cat", "mount", "explore"] {
        let help = stdout(run(&[command, "--help"]));
        assert!(
            help.contains("--root-key trusts one public key. The last occurrence wins."),
            "{command} --help: {help}"
        );
    }
}

/// A later `--root-key` replaces the trusted key, but an earlier malformed
/// occurrence still refuses, as `docs/cli.md` states under "Publisher
/// public keys".
#[test]
fn root_key_refuses_an_earlier_malformed_occurrence() {
    let valid = format!("ed25519:{}", "ab".repeat(32));
    let pin = granary_net::config::render_tls_pin(&[7; 32]);
    let home = Home::new();
    let mountpoint = home.0.join("mnt");
    for (command, mut args) in [
        (
            "cat",
            vec!["cat".to_owned(), "v".to_owned(), "p".to_owned()],
        ),
        (
            "mount",
            vec![
                "mount".to_owned(),
                "v".to_owned(),
                mountpoint.display().to_string(),
            ],
        ),
    ] {
        args.extend(
            [
                "--endpoint",
                "https://127.0.0.1:1",
                "--pin",
                &pin,
                "--root-key",
                "ed25519:zz",
                "--root-key",
                &valid,
            ]
            .map(str::to_owned),
        );
        let output = home
            .command()
            .args(&args)
            .output()
            .unwrap_or_else(|error| panic!("run gran {command}: {error}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{command}: {stderr}");
        assert!(
            stderr.starts_with(&format!("gran {command}: --root-key: ")),
            "{command}: {stderr}"
        );
    }
}

/// `gran mount` verifies the root with the last `--root-key` only: the
/// fixture's key opens the publication when it comes last, and another
/// valid key given last refuses it even though the right key came first.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "mount preflight requires Linux")]
fn gran_mount_trusts_only_the_last_root_key() {
    let runtime = granary_net::http_fixture::loopback_runtime();
    let (server, root_key, _) = serve_mount_publication(&runtime, |_| {});
    let other_key = format!("ed25519:{}", "cd".repeat(32));
    let pin = granary_net::config::render_tls_pin(&server.pin);
    for (first, last, opens) in [
        (&other_key, &root_key, true),
        (&root_key, &other_key, false),
    ] {
        let home = Home::new();
        let mountpoint = Home::new();
        let output = home
            .command()
            .arg("mount")
            .args(native_mount_argv(
                &mountpoint.0,
                &server.endpoint,
                &pin,
                first,
                &home.0.join("cache"),
                ["--root-key", last.as_str()],
                cfg!(feature = "conformance-breakage"),
            ))
            .output()
            .unwrap_or_else(|error| panic!("run gran mount: {error}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        // The fixture's reserved FIFO is refused only after the root
        // signature check has accepted the publication; a refused root
        // names the missing signature instead.
        assert_eq!(
            stderr.contains("contains reserved fifo entry"),
            opens,
            "last key opens: {opens}: {stderr}"
        );
        assert_eq!(
            stderr.contains("carries no signature from a configured signing key"),
            !opens,
            "last key opens: {opens}: {stderr}"
        );
    }
}

#[test]
fn publisher_key_help_explains_accumulation() {
    for args in [
        &["publish", "--help"][..],
        &["recover", "--help"],
        &["overlay", "reconcile", "--help"],
    ] {
        let help = stdout(run(args));
        assert!(
            help.contains("Repeat --publisher-key to trust multiple public keys."),
            "{args:?}: {help}"
        );
    }
}

/// A command with several usage forms prints every form as a whole line
/// starting at column 0, in both spellings of its help; only the
/// description below the forms is indented.
#[test]
fn multi_form_usage_lines_start_at_column_zero() {
    for (command, forms) in [
        (
            "explore",
            concat!(
                "gran explore [--verify <store-or-cache-root>]\n",
                "gran explore --status <volume> --endpoint <url> --pin sha256/... [--root-key <key>]\n",
                "gran explore --list [<prefix>]\n",
            ),
        ),
        (
            "support-bundle",
            concat!(
                "gran support-bundle <mountpoint> --output <file>\n",
                "gran support-bundle --output <file> --offline --cache-dir <dir|none> ",
                "--overlay-dir <dir|none> --store-dir <dir|none> ",
                "--mountpoint <dir|unknown>\n",
            ),
        ),
    ] {
        for args in [&["help", command][..], &[command, "--help"]] {
            let help = stdout(run(args));
            assert!(
                help.starts_with(forms),
                "{args:?} must start with the usage forms at column 0: {help}"
            );
        }
    }
}

/// `gran help --help`, `gran help -h` and `gran completion --help` are help
/// requests too: each help alias answers exactly what `gran --help`
/// answers, and completion help names the shells.
#[test]
fn help_request_spellings_answer_help_on_stdout() {
    for args in [&["help", "--help"][..], &["help", "-h"]] {
        assert_eq!(stdout(run(args)), stdout(run(&["--help"])), "{args:?}");
    }
    assert_eq!(
        stdout(run(&["completion", "--help"])),
        "gran completion bash|zsh|fish\n"
    );
}

#[test]
fn help_has_short_sections_and_color_respects_the_requested_mode() {
    let plain = stdout(run(&["--help"]));
    assert!(plain.contains("\nUsage\n  gran [options] <command>"));
    assert!(plain.contains("\nCommands\n") && plain.contains("\nOptions\n"));
    assert!(plain.lines().all(|line| line.chars().count() <= 80));
    assert!(!plain.contains('\x1b'));
    assert_eq!(stdout(run(&["--color", "never", "--help"])), plain);

    let styled = stdout(run(&["--color", "always", "--help"]));
    assert!(styled.contains("\x1b[1;32mUsage\x1b[0m"));
    assert!(styled.contains("\x1b[1;36mthresh"));
    let trimmed = styled
        .replace("\x1b[1;32m", "")
        .replace("\x1b[1;36m", "")
        .replace("\x1b[0m", "");
    assert_eq!(trimmed, plain);

    let subcommand = stdout(run(&["--color", "always", "verify", "--help"]));
    assert!(subcommand.contains("\x1b[1;36mgran verify"));

    for request in [&["--version"][..], &["completion", "bash"]] {
        let mut args = vec!["--color", "always"];
        args.extend_from_slice(request);
        assert_eq!(stdout(run(&args)), stdout(run(request)));
    }
}

#[test]
fn help_skips_log_initialization_and_leaves_usage_failures_on_stderr() {
    let output = gran_command()
        .env("GRANARY_LOG_FORMAT", "invalid")
        .args(["--log-filter", "info", "cat", "--help"])
        .output()
        .unwrap_or_else(|error| panic!("run gran: {error}"));
    assert!(stdout(output).contains("gran cat <volume>"));

    for (args, expected) in [
        (
            &["unknown", "--help"][..],
            "gran: unknown command; run 'gran --help' for usage.\n",
        ),
        (
            &["overlay", "unknown", "--help"],
            "gran overlay: unknown command; run 'gran overlay --help' for usage.\n",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            expected,
            "{output:?}"
        );
    }
}

#[test]
fn invalid_arguments_point_to_relevant_help_without_dumping_usage() {
    for (args, diagnostic, help) in [
        (
            &["--log-format", "json"][..],
            "gran: a command is required",
            "gran --help",
        ),
        (&["fake"], "gran: unknown command", "gran --help"),
        (
            &["--fake=private-value"],
            "gran: unknown option",
            "gran --help",
        ),
        (&["help", "fake"], "gran: unknown help topic", "gran --help"),
        (
            &["verify", "--fake"],
            "gran verify: unknown flag --fake",
            "gran verify --help",
        ),
        (
            &["verify", "--inconnu-é"],
            "gran verify: unknown flag --inconnu-é",
            "gran verify --help",
        ),
        (
            &["verify", "one", "two"],
            "gran verify: expected 1 positional argument (store-or-cache root), got 2",
            "gran verify --help",
        ),
        (
            &["thresh"],
            "gran thresh: expected 1 positional argument (file), got 0",
            "gran thresh --help",
        ),
        // mount, umount and recover refuse these while parsing, so nothing
        // is mounted, unmounted or opened. The mount rows leave --writable
        // off, which keeps mount's op.failed event off stderr. mount reads a
        // value for every unknown `--flag`, so the first row gives one and
        // is refused as unknown rather than as "--bogus needs a value".
        (
            &["mount", "--bogus", "private-value"][..],
            "gran mount: unknown flag --bogus",
            "gran mount --help",
        ),
        (
            &["mount", "volume"][..],
            "gran mount: expected 2 positional arguments (volume, mountpoint), got 1",
            "gran mount --help",
        ),
        (
            &["umount", "--bogus"][..],
            "gran umount: unknown flag --bogus",
            "gran umount --help",
        ),
        (
            &["umount"][..],
            "gran umount: expected 1 positional argument (mountpoint), got 0",
            "gran umount --help",
        ),
        (
            &["recover", "--bogus"][..],
            "gran recover: unknown recover option",
            "gran recover --help",
        ),
        // recover checks --credential-context before its operand count, so a
        // valid context is supplied to let this row reach the arity refusal.
        (
            &["recover", "store", "--credential-context", "ctxt"][..],
            "gran recover: expected 2 positional arguments (store-dir, volume), got 1",
            "gran recover --help",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("{diagnostic}; run '{help}' for usage.\n"),
            "{args:?}"
        );
    }
}

#[test]
fn mount_helper_usage_diagnostics_name_the_helper_once() {
    for (args, diagnostic) in [
        (
            &["volume"][..],
            "expected 2 positional arguments (device, dir), got 1",
        ),
        (&["volume", "target", "-o"], "-o needs a value"),
        (
            &["volume", "target", "-o", "unknown=private-value"],
            "unknown -o option unknown",
        ),
        // A device may carry a verb's name: mount.gran has no verbs.
        (&["overlay", "target", "-o"], "-o needs a value"),
        (&["server", "target", "-o"], "-o needs a value"),
        (
            &["support-bundle"],
            "expected 2 positional arguments (device, dir), got 1",
        ),
    ] {
        let output = gran_command()
            .arg0("mount.gran")
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("run mount.gran: {error}"));
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("mount.gran: {diagnostic}; usage: mount.gran <device> <dir> [-o options]\n")
        );
    }
}

/// Bare `gran`, alone or with only `--quiet`, `-q` or `--color`, prints a
/// short orientation on stderr and exits 2; a logging option without a
/// command is still the one-line usage error.
#[test]
fn bare_gran_prints_a_short_orientation() {
    for args in [
        &[][..],
        &["--quiet"],
        &["-q"],
        &["--color", "always"],
        &["--color=never"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "GranaryFS distributes versioned filesystem trees.\n\
             Usage: gran [options] <command>\n\
             Run 'gran --help' for commands and options.\n",
            "{args:?}"
        );
    }
}

/// `-q` is `--quiet`. Each global option is given at most once, and a
/// value-taking global option does not take another global option as its
/// separate value: it is refused as missing, so `--quiet` is never a log
/// file's name and is never silently dropped.
#[test]
fn global_options_are_given_once_and_never_swallow_each_other() {
    assert_eq!(stdout(run(&["-q", "--version"])), "gran 0.0.1\n");
    for (args, diagnostic) in [
        (
            &["--quiet", "--quiet", "--version"][..],
            "--quiet: given more than once",
        ),
        (
            &["-q", "--quiet", "--version"],
            "--quiet: given more than once",
        ),
        (
            &["--color", "never", "--color=always", "--version"],
            "--color: given more than once",
        ),
        (
            &["--log-file", "--quiet", "--version"],
            "--log-file: needs a value",
        ),
        (
            &["--log-file", "-q", "--version"],
            "--log-file: needs a value",
        ),
        (
            &["--log-format", "--color=never", "--version"],
            "--log-format: needs a value",
        ),
        (
            &["--log-filter", "--log-paths=full", "--version"],
            "--log-filter: needs a value",
        ),
        (
            &["--color", "--quiet", "--version"],
            "--color: needs a value",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("gran: {diagnostic}; run 'gran --help' for usage.\n"),
            "{args:?}"
        );
    }
}

/// `gran cat` takes its value options attached too (`--seq=7`); an unknown
/// attached option is named without its value.
#[test]
fn cat_takes_attached_option_values() {
    for (args, expected) in [
        (
            &["cat", "--seq=0", "v", "p"][..],
            concat!(
                "gran cat: --seq: seq 0 is never a head — a root cannot be stored there ",
                "at all, so the usable seq range is 1 ..= 18446744073709551614; run ",
                "'gran cat --help' for usage.\n",
            ),
        ),
        (
            &["cat", "v", "p", "--seq="],
            concat!(
                "gran cat: --seq: \"\" is not a decimal seq — ASCII digits only, with no ",
                "sign, separator or unit; run 'gran cat --help' for usage.\n",
            ),
        ),
        (
            &["cat", "--endpoint=https://example.invalid", "v", "p"],
            concat!(
                "gran cat: --pin sha256/... is required: cat reads through a GranaryFS server ",
                "over pinned TLS, and there is no unpinned route. GRANARY_TLS_PINS is NOT ",
                "read on this path — an exported value does not supply this, deliberately ",
                "(see `parse_cat`); select a saved profile as <volume>@<profile> or supply ",
                "--endpoint and --pin; run 'gran cat --help' for usage.\n",
            ),
        ),
        (
            &["cat", "--bogus=private-value", "v", "p"],
            "gran cat: unknown flag --bogus; run 'gran cat --help' for usage.\n",
        ),
        (
            &["cat", "--=private-value", "v", "p"],
            "gran cat: unknown flag --; run 'gran cat --help' for usage.\n",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr, expected, "{args:?}");
        assert!(!stderr.contains("private-value"), "{args:?}: {stderr:?}");
        assert_eq!(stderr.lines().count(), 1, "{args:?}: {stderr:?}");
    }
}

/// `gran overlay reconcile` names a discard-only switch as unknown before
/// it checks its own required options, so `--plan` is not reported as five
/// missing options.
#[test]
fn reconcile_names_a_discard_switch_before_missing_options() {
    for switch in [
        "--plan",
        "--acknowledge-unsynced-loss",
        "--acknowledge-may-land",
    ] {
        let output = run(&["overlay", "reconcile", switch]);
        assert_eq!(output.status.code(), Some(2), "{switch}");
        assert!(output.stdout.is_empty(), "{switch}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!(
                "gran overlay reconcile: unknown option {switch}; run 'gran overlay reconcile --help' for usage.\n"
            ),
        );
    }
}

#[test]
fn completion_scripts_and_queries_use_the_command_tree() {
    for (shell, marker) in [
        (
            "bash",
            "complete -o bashdefault -o default -F _gran_complete gran",
        ),
        ("zsh", "#compdef gran"),
        ("fish", "complete -c gran"),
    ] {
        assert!(stdout(run(&["completion", shell])).contains(marker));
    }

    for (prefix, words, expected) in [
        ("ve", &["--log-format", "text"][..], "verify\nversion\n"),
        ("rec", &["--quiet", "overlay"][..], "reconcile\n"),
        ("--pub", &["overlay", "reconcile"][..], "--publisher-key\n"),
        ("a", &["--color"][..], "auto\nalways\n"),
        (
            "aut",
            &["publish", "--publish-mode"][..],
            "auto\nauthority\n",
        ),
        ("", &["mount", "vol", "mnt", "--cache-dir"][..], ":files\n"),
        ("b", &["completion"][..], "bash\n"),
        ("--help", &[][..], "--help\n"),
        ("rec", &["help", "overlay"][..], "reconcile\n"),
        ("--", &["overlay", "unknown"][..], ""),
        // A partly typed attached value completes as a whole word.
        ("--color=ne", &[][..], "--color=never\n"),
        (
            "--log-format=",
            &["--quiet"][..],
            "--log-format=text\n--log-format=json\n",
        ),
        ("--log-file=REA", &[][..], ":files:--log-file=\n"),
        // `-q` is a switch like `--quiet`; `cat`'s options complete attached
        // too, and an attached value does not stop later options.
        ("ve", &["-q"][..], "verify\nversion\n"),
        ("--seq=", &["cat"][..], ""),
        // A global option is never another's separate value: here
        // `--log-format=json` is read as the logging option it is, so
        // overlay is not offered.
        ("ov", &["--color", "--log-format=json"][..], ""),
        // After `--`, thresh, harvest and verify complete operands, even a
        // dash-prefixed one, and only as many as they take.
        ("", &["verify", "--"][..], ":files\n"),
        ("-", &["thresh", "--"][..], ":files\n"),
        ("", &["thresh", "--", "a"][..], ""),
        // After a first operand, thresh and harvest read `--` as a path.
        ("", &["harvest", "src", "--"][..], ""),
        ("--cache-dir=x", &["cat"][..], ":files:--cache-dir=\n"),
        ("--pi", &["cat", "--seq=3"][..], "--pin\n"),
        ("--pi", &["cat", "volume@local"][..], ""),
        (
            "--cache",
            &["cat", "volume@local", "file"][..],
            "--cache-dir\n--cache-size\n",
        ),
        // A separate file value spelled like an option is not completed as
        // a file name (`./-x` is the spelling every parser accepts).
        ("-", &["--log-file"][..], ""),
        ("--da", &["overlay", "discard", "--store-dir"][..], ""),
        ("", &["overlay", "discard", "--store-dir"][..], ":files\n"),
        ("--quiet=", &[][..], ""),
        // Overlay refuses logging options, so it is not offered after one.
        ("ov", &[][..], "overlay\n"),
        ("ov", &["--log-format=json"][..], ""),
        ("ov", &["--log-format", "json"][..], ""),
        ("ov", &["--quiet", "--color", "never"][..], "overlay\n"),
        ("dis", &["--log-file", "x.log", "overlay"][..], ""),
        // `cat`'s wire-snapshot trio is offered, and a value after it does
        // not stop later options.
        (
            "--wire",
            &["cat", "v", "p"][..],
            "--wire-snapshot\n--wire-run-id\n--wire-role\n",
        ),
        (
            "--cache",
            &["cat", "v", "p", "--wire-role", "r"][..],
            "--cache-dir\n--cache-size\n",
        ),
    ] {
        let mut args = vec!["completion", "--candidates", prefix];
        args.extend_from_slice(words);
        assert_eq!(stdout(run(&args)), expected, "{args:?}");
    }

    for args in [
        &["completion"][..],
        &["completion", "unknown"],
        &["completion", "bash", "extra"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            concat!(
                "gran completion: expected bash, zsh, or fish; run ",
                "'gran completion --help' for usage.\n",
            ),
            "{args:?}"
        );
    }
}

/// One `bash_completion_completes_a_partly_typed_attached_value` row: the
/// line, the text readline hands over, `COMP_WORDS` as Bash 3.2 and as Bash
/// 4 and later split it, and the replies.
struct BashRow {
    line: &'static str,
    text: &'static str,
    whole: &'static [&'static str],
    split: &'static [&'static str],
    expected: &'static str,
}

impl BashRow {
    const fn new(
        line: &'static str,
        text: &'static str,
        whole: &'static [&'static str],
        split: &'static [&'static str],
        expected: &'static str,
    ) -> Self {
        Self {
            line,
            text,
            whole,
            split,
            expected,
        }
    }
}

fn bash_rows() -> [BashRow; 11] {
    [
        BashRow::new(
            "gran --color=ne",
            "ne",
            &["gran", "--color=ne"],
            &["gran", "--color", "=", "ne"],
            "never\n",
        ),
        // ANSI-C and locale quoting are not decoded: no reply, so bash's own
        // completion acts and no wrong prefix is sent to gran.
        BashRow::new(
            "gran --color=$'ne",
            "ne",
            &["gran", "--color=$'ne"],
            &["gran", "--color", "=", "$'ne"],
            "",
        ),
        BashRow::new(
            "gran --color=$\"ne",
            "ne",
            &["gran", "--color=$\"ne"],
            &["gran", "--color", "=", "$\"ne"],
            "",
        ),
        BashRow::new(
            "gran --color=",
            "",
            &["gran", "--color="],
            &["gran", "--color", "="],
            "auto\nalways\nnever\n",
        ),
        BashRow::new(
            "gran --color ne",
            "ne",
            &["gran", "--color", "ne"],
            &["gran", "--color", "ne"],
            "never\n",
        ),
        BashRow::new(
            "gran --log-file=Car",
            "Car",
            &["gran", "--log-file=Car"],
            &["gran", "--log-file", "=", "Car"],
            "",
        ),
        BashRow::new(
            "gran --log-file Car",
            "Car",
            &["gran", "--log-file", "Car"],
            &["gran", "--log-file", "Car"],
            "",
        ),
        BashRow::new(
            "gran --log-format=json --log-paths=fu",
            "fu",
            &["gran", "--log-format=json", "--log-paths=fu"],
            &[
                "gran",
                "--log-format",
                "=",
                "json",
                "--log-paths",
                "=",
                "fu",
            ],
            "full\n",
        ),
        BashRow::new(
            "gran verify Car",
            "Car",
            &["gran", "verify", "Car"],
            &["gran", "verify", "Car"],
            "",
        ),
        // File name slots reply nothing: bash's own file name completion
        // (`complete -o default`) fills them, quoting as the shell reads.
        // An opening quote: readline hands over the text after it.
        BashRow::new(
            "gran --log-file='Car",
            "Car",
            &["gran", "--log-file='Car"],
            &["gran", "--log-file", "=", "'Car"],
            "",
        ),
        // A completed, quoted attached path does not stop later completion.
        BashRow::new(
            "gran --log-file='Cargo.toml' --col",
            "--col",
            &["gran", "--log-file='Cargo.toml'", "--col"],
            &["gran", "--log-file", "=", "'Cargo.toml'", "--col"],
            "--color\n",
        ),
    ]
}

/// Bash completion of a partly typed `--name=value`, with shell quoting.
/// Readline hands over only the text after the word's last break character
/// and any opening quote, and replaces only that, so a reply holds only that
/// part. Bash 3.2 keeps `--name=value` as one entry of `COMP_WORDS`; Bash 4
/// and later split it at `=`. Each row is driven through `_gran_complete` in
/// both shapes with every Bash found here; the session record holds a
/// readline pty check on 3.2 and 5.3.
#[test]
fn bash_completion_completes_a_partly_typed_attached_value() {
    // The crate directory holds a known file name to complete.
    drive_bash_rows(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        "",
        &bash_rows(),
    );
}

/// Escaped and quoted values: a file name slot replies nothing (bash's
/// own file name completion quotes what it inserts), and a choice value
/// still completes.
/// Run under `set -u`, where Bash before 4.4 treats an empty array as unset
/// (the first word after `gran` has no earlier words).
#[test]
fn bash_completion_handles_escaped_values_under_nounset() {
    // The driver makes its own scratch directory holding the two names, and
    // removes it on exit.
    drive_bash_rows(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        concat!(
            "set -u\n",
            "scratch=$(mktemp -d) && trap 'rm -r \"$scratch\"' EXIT && cd \"$scratch\" &&\n",
            "touch 'space name' '$dollar.txt' || exit 1\n",
        ),
        &[
            BashRow::new(
                r"gran --log-file=space\ n",
                r"space\ n",
                &["gran", r"--log-file=space\ n"],
                &["gran", "--log-file", "=", r"space\ n"],
                "",
            ),
            BashRow::new(
                r"gran --log-file=\$d",
                r"\$d",
                &["gran", r"--log-file=\$d"],
                &["gran", "--log-file", "=", r"\$d"],
                "",
            ),
            BashRow::new(
                r"gran verify space\ n",
                r"space\ n",
                &["gran", "verify", r"space\ n"],
                &["gran", "verify", r"space\ n"],
                "",
            ),
            // `$`, a backslash and a newline in file names are
            // bash's to quote; gran replies nothing for a file name slot.
            BashRow::new(
                r#"gran --log-file="pri"#,
                "pri",
                &["gran", r#"--log-file="pri"#],
                &["gran", "--log-file", "=", r#""pri"#],
                "",
            ),
            BashRow::new(
                r#"gran --log-file="back\s"#,
                r"back\s",
                &["gran", r#"--log-file="back\s"#],
                &["gran", "--log-file", "=", r#""back\s"#],
                "",
            ),
            BashRow::new(
                "gran --color=ne",
                "ne",
                &["gran", "--color=ne"],
                &["gran", "--color", "=", "ne"],
                "never\n",
            ),
            // Inside double quotes bash keeps a backslash before
            // an ordinary character, so `"n\e` is the value `n\e` and matches
            // no color; unquoted, `n\e` is `ne` and completes.
            BashRow::new(
                r#"gran --color="n\e"#,
                r"n\e",
                &["gran", r#"--color="n\e"#],
                &["gran", "--color", "=", r#""n\e"#],
                "",
            ),
            BashRow::new(
                r"gran --color=n\e",
                r"n\e",
                &["gran", r"--color=n\e"],
                &["gran", "--color", "=", r"n\e"],
                "never\n",
            ),
            BashRow::new(
                "gran ver",
                "ver",
                &["gran", "ver"],
                &["gran", "ver"],
                "verify\nversion\n",
            ),
        ],
    );
}

/// The shell's own syntax around the words: a backslash-newline line
/// continuation, and redirections, which are never arguments.
#[test]
fn bash_completion_reads_continuations_and_skips_redirections() {
    drive_bash_rows(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        "",
        &[
            // A backslash and a newline are a line continuation,
            // inside double quotes and out: bash removes both, so the value
            // is `ne` and completes.
            BashRow::new(
                "gran --color=\"n\\\ne",
                "n\\\ne",
                &["gran", "--color=\"n\\\ne"],
                &["gran", "--color", "=", "\"n\\\ne"],
                "never\n",
            ),
            BashRow::new(
                "gran --color=n\\\ne",
                "n\\\ne",
                &["gran", "--color=n\\\ne"],
                &["gran", "--color", "=", "n\\\ne"],
                "never\n",
            ),
            // A redirection is the shell's, never an argument, with
            // its target attached or separate.
            BashRow::new(
                "gran 2>/dev/null --color=ne",
                "ne",
                &["gran", "2>/dev/null", "--color=ne"],
                &["gran", "2", ">", "/dev/null", "--color", "=", "ne"],
                "never\n",
            ),
            BashRow::new(
                "gran > out --color=ne",
                "ne",
                &["gran", ">", "out", "--color=ne"],
                &["gran", ">", "out", "--color", "=", "ne"],
                "never\n",
            ),
            // A process substitution is an argument, with an fd prefix too:
            // here the value of --log-config, so commands are offered.
            BashRow::new(
                "gran --log-config 2>(true) ver",
                "ver",
                &["gran", "--log-config", "2>(true)", "ver"],
                &["gran", "--log-config", "2", ">", "(", "true)", "ver"],
                "verify\nversion\n",
            ),
            BashRow::new(
                "gran --log-config <(true) ver",
                "ver",
                &["gran", "--log-config", "<(true)", "ver"],
                &["gran", "--log-config", "<", "(", "true)", "ver"],
                "verify\nversion\n",
            ),
        ],
    );
}

/// A redirection or its target under the cursor gets no reply and keeps
/// bash's file name fallback: `compopt` (stubbed here to print its call) is
/// not run, where a control line on Bash 4 and later runs it.
#[test]
fn bash_completion_leaves_a_redirection_target_to_bash() {
    let stub = "compopt() { printf 'compopt %s\\n' \"$*\"; }\n";
    let control = BashRow::new(
        "gran --color=ne",
        "ne",
        &["gran", "--color=ne"],
        &["gran", "--color", "=", "ne"],
        "",
    );
    let redirections = [
        BashRow::new(
            "gran 2>/dev/nu",
            "/dev/nu",
            &["gran", "2>/dev/nu"],
            &["gran", "2", ">", "/dev/nu"],
            "",
        ),
        BashRow::new(
            "gran > ver",
            "ver",
            &["gran", ">", "ver"],
            &["gran", ">", "ver"],
            "",
        ),
    ];
    for bash in bash_shells() {
        let modern = Command::new(&bash)
            .args(["-c", "[ \"${BASH_VERSINFO[0]}\" -ge 4 ]"])
            .status()
            .is_ok_and(|status| status.success());
        let control_output = drive_bash_row(&bash, stub, &control, control.whole);
        assert_eq!(
            control_output.contains("compopt +o default"),
            modern,
            "{}: {control_output:?}",
            bash.display()
        );
        for row in &redirections {
            for words in [row.whole, row.split] {
                assert_eq!(
                    drive_bash_row(&bash, stub, row, words),
                    "",
                    "{}: {}",
                    bash.display(),
                    row.line
                );
            }
        }
    }
}

/// Drive each row through `_gran_complete` in both `COMP_WORDS` shapes with
/// every Bash found here, from `dir`, after `prelude`.
fn drive_bash_rows(dir: &std::path::Path, prelude: &str, rows: &[BashRow]) {
    for bash in bash_shells() {
        for row in rows {
            for words in [row.whole, row.split] {
                assert_eq!(
                    drive_bash_row_in(dir, &bash, prelude, row, words),
                    row.expected,
                    "{}: {} as {words:?}",
                    bash.display(),
                    row.line
                );
            }
        }
    }
}

/// Every runnable bash: the usual locations, then every `bash` on PATH,
/// each once. Finding none is a failure, never a vacuous pass.
fn bash_shells() -> Vec<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = [
        "/bin/bash",
        "/usr/bin/bash",
        "/opt/homebrew/bin/bash",
        "/usr/local/bin/bash",
    ]
    .into_iter()
    .map(std::path::PathBuf::from)
    .collect();
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|dir| dir.join("bash")));
    }
    let mut shells: Vec<std::path::PathBuf> = Vec::new();
    for candidate in candidates {
        if !shells.contains(&candidate)
            && Command::new(&candidate)
                .args(["-c", "true"])
                .status()
                .is_ok_and(|status| status.success())
        {
            shells.push(candidate);
        }
    }
    assert!(
        !shells.is_empty(),
        "no runnable bash in the usual locations or on PATH: the bash completion rows cannot run"
    );
    shells
}

/// `drive_bash_row_in` from the crate directory.
fn drive_bash_row(bash: &std::path::Path, prelude: &str, row: &BashRow, words: &[&str]) -> String {
    drive_bash_row_in(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        bash,
        prelude,
        row,
        words,
    )
}

/// One row through `_gran_complete` with `words` as `COMP_WORDS`, from
/// `dir`, after `prelude`: what it prints (its replies, one per line).
fn drive_bash_row_in(
    dir: &std::path::Path,
    bash: &std::path::Path,
    prelude: &str,
    row: &BashRow,
    words: &[&str],
) -> String {
    let gran_dir = std::path::Path::new(env!("CARGO_BIN_EXE_gran"))
        .parent()
        .unwrap_or_else(|| panic!("gran has a directory"))
        .to_owned();
    // `eval`, as the README loads it: Bash 3.2 cannot `source <(...)`.
    let driver = format!(
        r#"{prelude}eval "$(gran completion bash)"
COMP_LINE=$1; COMP_POINT=${{#COMP_LINE}}; text=$2; shift 2
COMP_WORDS=("$@"); COMP_CWORD=$(( ${{#COMP_WORDS[@]}} - 1 ))
_gran_complete gran "$text" "${{COMP_WORDS[COMP_CWORD-1]}}"
for reply in ${{COMPREPLY[@]+"${{COMPREPLY[@]}}"}}; do printf '%s\n' "$reply"; done"#
    );
    let output = Command::new(bash)
        .current_dir(dir)
        .env(
            "PATH",
            format!(
                "{}:{}",
                gran_dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .args(["-c", &driver, "drive", row.line, row.text])
        .args(words)
        .output()
        .unwrap_or_else(|error| panic!("run {}: {error}", bash.display()));
    // A shell error (a nounset abort, a bad regex) must not pass as an
    // empty reply.
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}: {} as {words:?}: {output:?}",
        bash.display(),
        row.line
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn overlay_refuses_logging_options_by_name() {
    for args in [
        &["--log-format", "json", "overlay", "discard", "--plan"][..],
        &["--log-filter=info", "overlay", "reconcile"],
        &[
            "--log-file",
            "/nonexistent-granary-dir/unused.log",
            "overlay",
        ],
        // The refusal precedes help, as the mount guide states.
        &["--log-format", "json", "overlay", "--help"],
        &["--log-filter=info", "overlay", "discard", "-h"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "gran overlay: logging options are not accepted; run 'gran overlay --help' for usage.\n",
            "{args:?}"
        );
    }
}

#[test]
fn publish_json_usage_errors_keep_one_report_on_stdout() {
    const FIELDS: &[&str] = &[
        "\"schema_version\":1,",
        "\"action\":\"publish\",",
        "\"route\":null,",
        "\"volume\":null,",
        "\"publication_id\":null,",
        "\"outcome\":\"usage-error\",",
        "\"exit_code\":2,",
        "\"uncertain\":",
        "\"retention\":",
        "\"routing_evidence\":null,",
        "\"response\":null,",
        "\"diagnostic\":",
        "\"next_action\":null,",
        "\"completion\":null,",
        "\"archive\":null,",
        "\"pin_difference\":null,",
        "\"cache\":",
        "\"hint\":",
        "\"metrics\":",
    ];
    for args in [
        &["publish", "--publish-mode", "invalid", "--json"][..],
        &["publish", "--json", "--publish-mode", "invalid"],
        &["publish", "store", "source", "volume", "--json", "--bogus"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let report = String::from_utf8(output.stdout).unwrap_or_else(|e| panic!("{e}"));
        assert!(report.ends_with("}\n"), "{args:?}: {report}");
        assert_eq!(report.matches('\n').count(), 1, "{args:?}: {report}");
        for field in FIELDS {
            assert!(report.contains(field), "{args:?}: {field} in {report}");
        }
    }

    // A value-taking option consumes the literal `--json`, so no JSON is requested.
    let control = run(&["publish", "--client-key", "--json"]);
    assert_eq!(control.status.code(), Some(2), "{control:?}");
    assert!(control.stdout.is_empty(), "{control:?}");
    assert_eq!(
        String::from_utf8_lossy(&control.stderr),
        "gran publish: usage-error: --client-key needs a value; run 'gran publish --help' for usage.\n"
    );
}

/// The text-mode twin of the JSON-mode `--bogus` row in
/// [`publish_json_usage_errors_keep_one_report_on_stdout`] (the
/// `--PRIVATE_SENTINEL` rows in `publish_configuration.rs` are JSON mode
/// too): one usage line on stderr, exit 2, nothing on stdout.
#[test]
fn publish_text_unknown_option_is_one_usage_line() {
    let output = run(&["publish", "store", "source", "vol", "--bogus"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "gran publish: usage-error: unknown publish option; run 'gran publish --help' for usage.\n"
    );
}

/// A usage error stays one line even when the argument it quotes carries a
/// newline or a terminal escape.
#[test]
fn usage_errors_escape_control_characters() {
    let output = run(&["verify", "--bad\nextra\u{1b}[31m"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "gran verify: unknown flag --bad\\nextra\\u{1b}[31m; run 'gran verify --help' for usage.\n"
    );
}

/// Every help form checks explicit logging values first, the support
/// bundle's included.
#[test]
fn support_bundle_help_checks_logging_values_like_every_help_form() {
    for args in [
        &["--log-format=bogus", "support-bundle", "--help"][..],
        &["--log-format=bogus", "support-bundle", "-h"],
        &["--log-format=bogus", "help", "support-bundle"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.lines().count(), 1, "{args:?}: {stderr:?}");
        assert_eq!(
            stderr,
            concat!(
                "gran: --log-format: expected one of text, json; got \"bogus\"; run ",
                "'gran --help' for usage.\n",
            ),
            "{args:?}"
        );
    }
}

/// An overlay parse failure is one line naming the problem, and never the
/// operand the caller typed.
#[test]
fn overlay_parse_failures_name_the_problem() {
    for (args, expected) in [
        (
            &["overlay", "discard", "--plan"][..],
            "gran overlay discard: missing --store-dir, --scope, --volume; run 'gran overlay discard --help' for usage.\n",
        ),
        (
            &["overlay", "discard", "/private/operand"],
            "gran overlay discard: unexpected argument; run 'gran overlay discard --help' for usage.\n",
        ),
        (
            &["overlay", "reconcile", "--store-dir"],
            "gran overlay reconcile: --store-dir needs a value; run 'gran overlay reconcile --help' for usage.\n",
        ),
        (
            &["overlay", "discard", "--frobnicate"],
            "gran overlay discard: unknown option --frobnicate; run 'gran overlay discard --help' for usage.\n",
        ),
        (
            &["overlay", "discard", "--frobnicate=private-value"],
            "gran overlay discard: unexpected argument; run 'gran overlay discard --help' for usage.\n",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            expected,
            "{args:?}"
        );
    }
}

/// A trailing `--help` that `--output` consumes as its value is not a help
/// request. Early dispatch splits the logging options off and does not check
/// their values for this command, and the check of the output path refuses
/// `--help` (exit 1).
#[test]
fn support_bundle_output_named_help_is_not_a_help_request() {
    let output = run(&[
        "--log-format",
        "bogus",
        "support-bundle",
        "--offline",
        "--cache-dir",
        "none",
        "--overlay-dir",
        "none",
        "--store-dir",
        "none",
        "--mountpoint",
        "unknown",
        "--output",
        "--help",
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "gran: support bundle: invalid output path\n"
    );
}

/// Writes a stand-in shell script and makes it executable.
#[expect(
    clippy::disallowed_methods,
    reason = "writes an executable stand-in inside a test-owned directory"
)]
fn write_script(path: &std::path::Path, script: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(path, script)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
}

/// Checks sibling lookup, launch errors and operand and status forwarding for the add-on.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "copies executables into a test-owned directory"
)]
fn artifact_addon_dispatches_only_to_its_installed_sibling() -> std::io::Result<()> {
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::process::ExitStatusExt as _;

    let home = support::Home::new();
    let cli = install_gran(&home)?;
    let alternate = home.0.join("alternate-bin");
    fs::create_dir(&alternate)?;
    let helper_name = "granary-artifact-admin";
    write_script(&alternate.join(helper_name), "#!/bin/sh\nexit 98\n")?;
    let command = || {
        let mut cmd = Command::new(&cli);
        home.environment(&mut cmd);
        cmd.env("PATH", &alternate);
        cmd
    };
    let root_help = command().arg("--help").output()?;
    assert!(root_help.status.success(), "{root_help:?}");
    assert!(!String::from_utf8_lossy(&root_help.stdout).contains("artifact"));
    let addon_help = command().args(["addon", "--help"]).output()?;
    assert!(addon_help.status.success(), "{addon_help:?}");
    assert!(String::from_utf8_lossy(&addon_help.stdout).contains("optional install"));

    let output = command()
        .args(["addon", "artifact", "--version"])
        .output()?;
    let missing = "gran addon artifact: cannot start granary-artifact-admin; install the artifact add-on beside gran";
    assert_refusal(&output, 127, missing);
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let output = command()
        .args(["addon", "artifact", "--version"])
        .stderr(Stdio::from(writer))
        .output()?;
    assert_eq!(output.status.code(), Some(127), "{output:?}");

    fs::write(home.0.join(helper_name), b"not executable")?;
    let output = command()
        .args(["addon", "artifact", "--version"])
        .output()?;
    assert_eq!(output.status.code(), Some(126), "{output:?}");
    assert!(
        output
            .stderr
            .starts_with(b"gran addon artifact: cannot execute granary-artifact-admin: ")
    );

    write_script(
        &home.0.join(helper_name),
        "#!/nonexistent/granary-test-interpreter\n",
    )?;
    assert_refusal(
        &command()
            .args(["addon", "artifact", "--version"])
            .output()?,
        127,
        missing,
    );

    let help = command().args(["addon", "artifact", "--help"]).output()?;
    assert!(help.status.success(), "{help:?}");
    assert!(String::from_utf8_lossy(&help.stdout).contains("granary-artifact-admin"));
    assert_eq!(
        command()
            .args(["completion", "--candidates", "art", "addon"])
            .output()?
            .stdout,
        b"artifact\n"
    );

    write_script(
        &home.0.join(helper_name),
        "#!/bin/sh\nif [ \"$1\" = signal ]; then kill -TERM $$; fi\nread -r line\nprintf '%s\\n' \"$@\" \"$line\"\nexit 23\n",
    )?;
    let mut child = command()
        .args(["addon", "artifact", "--arg", "with spaces", "--log-format"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"stdin data\n")?;
    }
    let result = child.wait_with_output()?;
    assert_eq!(result.status.code(), Some(23));
    assert_eq!(
        result.stdout,
        b"--arg\nwith spaces\n--log-format\nstdin data\n"
    );
    let result = command().args(["addon", "artifact", "signal"]).output()?;
    assert_eq!(result.status.signal(), Some(libc::SIGTERM));

    for args in [
        &["addon", "../artifact"][..],
        &["--log-format=json", "addon", "artifact", "--version"],
    ] {
        let result = command().args(args).output()?;
        assert_eq!(result.status.code(), Some(2), "{result:?}");
    }
    Ok(())
}

const SERVER_MISSING: &str = "gran server: granary-server is not installed beside gran. Install the granary-server package: https://granaryfs.com/docs/install/server";
const GRAN_VERSION: &str = concat!("gran ", env!("CARGO_PKG_VERSION"), "\n");
const SERVER_VERSION_UNKNOWN: &str = "granary-server (version unknown)\n";

/// Copies gran into the test home so its real sibling can be controlled.
#[expect(
    clippy::disallowed_methods,
    reason = "copies gran into a test-owned directory"
)]
fn install_gran(home: &Home) -> std::io::Result<std::path::PathBuf> {
    let cli = home.0.join("gran");
    std::fs::copy(env!("CARGO_BIN_EXE_gran"), &cli)?;
    Ok(cli)
}

#[test]
fn version_help_describes_the_command() {
    let help = stdout(run(&["help", "version"]));
    assert!(help.starts_with("gran version\n"), "{help}");
    assert!(help.contains("version of the server"), "{help}");
    assert_eq!(help, stdout(run(&["version", "--help"])));
    assert_eq!(
        stdout(run(&["completion", "--candidates", "version", "help"])),
        "version\n"
    );
}

/// Lookup follows gran's real location and ignores PATH and aliases of gran.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "installs and checks stand-ins inside a test-owned directory"
)]
fn version_checks_the_installed_sibling() -> std::io::Result<()> {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    let home = Home::new();
    let cli = install_gran(&home)?;
    let sibling = home.0.join("granary-server");
    let alternate = home.0.join("alternate-bin");
    fs::create_dir(&alternate)?;
    let alias = alternate.join("gran");
    symlink(&cli, &alias)?;
    write_script(
        &alternate.join("granary-server"),
        "#!/bin/sh\n: > wrong-server\nprintf 'granary-server wrong\\n'\n",
    )?;
    let command = || {
        let mut cmd = Command::new(&alias);
        home.environment(&mut cmd);
        cmd.env("PATH", &alternate);
        cmd
    };
    assert_eq!(stdout(command().arg("version").output()?), GRAN_VERSION);
    assert!(!home.0.join("wrong-server").exists());

    for link in [symlink::<&Path, &Path>, fs::hard_link] {
        link(cli.as_path(), sibling.as_path())?;
        assert_eq!(stdout(command().arg("version").output()?), GRAN_VERSION);
        fs::remove_file(&sibling)?;
    }
    home.file("granary-server", b"not executable");
    assert_eq!(
        stdout(command().arg("version").output()?),
        format!("{GRAN_VERSION}{SERVER_VERSION_UNKNOWN}")
    );

    write_script(
        &sibling,
        concat!(
            "#!/bin/sh\n: > started\n",
            "[ \"$#:$1\" = '1:--version' ] || exit 65\n",
            "if IFS= read -r ignored; then exit 66; fi\n",
            "printf 'unused diagnostic\\n' >&2\n",
            "printf 'granary-server 2.3.4+build\\n'\n",
        ),
    )?;
    for flag in ["--version", "-V"] {
        assert_eq!(stdout(command().arg(flag).output()?), GRAN_VERSION);
        assert!(!home.0.join("started").exists(), "{flag}");
    }
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let closed = command()
        .arg("version")
        .stdout(Stdio::from(writer))
        .output()?;
    assert!(
        closed.status.success() && closed.stderr.is_empty(),
        "{closed:?}"
    );
    assert!(!home.0.join("started").exists());

    let input = home.0.join("input");
    home.file("input", b"would be read if stdin was inherited\n");
    let expected = format!("{GRAN_VERSION}granary-server 2.3.4+build\n");
    for args in [
        &["version"][..],
        &[
            "-q",
            "--color=always",
            "--log-file",
            "unused.log",
            "version",
        ],
    ] {
        let result = command()
            .args(args)
            .stdin(Stdio::from(fs::File::open(&input)?))
            .output()?;
        assert_eq!(stdout(result), expected, "{args:?}");
        assert!(home.0.join("started").exists());
        fs::remove_file(home.0.join("started"))?;
    }
    assert!(!home.0.join("unused.log").exists());
    let invalid = command()
        .args(["--log-format=invalid", "version"])
        .output()?;
    assert_eq!(invalid.status.code(), Some(2), "{invalid:?}");
    assert!(invalid.stdout.is_empty());
    assert!(!home.0.join("started").exists());
    Ok(())
}

/// The installed probe can answer with SIGCHLD ignored across exec.
#[test]
fn version_accepts_a_server_line_with_sigchld_ignored() -> std::io::Result<()> {
    let home = Home::new();
    let cli = install_gran(&home)?;
    write_script(
        &home.0.join("granary-server"),
        "#!/bin/sh\nprintf 'granary-server 1\n'\n",
    )?;
    let mut command = Command::new("python3");
    home.environment(&mut command);
    let output = command
        .args([
            "-I",
            "-c",
            include_str!("fixtures/signal_state.py"),
            "SIGCHLD",
            "ignored",
            "open",
            "none",
        ])
        .arg(cli)
        .arg("version")
        .output()?;
    assert_eq!(stdout(output), format!("{GRAN_VERSION}granary-server 1\n"));
    Ok(())
}

/// A file size limit lets the first line through and rejects the second.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "opens the test-owned stdout file"
)]
fn version_reports_a_second_line_write_failure() -> std::io::Result<()> {
    let home = Home::new();
    let cli = install_gran(&home)?;
    write_script(
        &home.0.join("granary-server"),
        "#!/bin/sh\n: > started\nprintf 'granary-server 1\n'\n",
    )?;
    let path = home.0.join("gran.out");
    let mut command = Command::new("python3");
    home.environment(&mut command);
    let output = command
        .args([
            "-I",
            "-c",
            concat!(
                "import os, resource, signal, sys\n",
                "limit = int(sys.argv[2])\n",
                "resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))\n",
                "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n",
                "os.execl(sys.argv[1], sys.argv[1], 'version')\n",
            ),
        ])
        .arg(cli)
        .arg(GRAN_VERSION.len().to_string())
        .stdout(Stdio::from(std::fs::File::create(&path)?))
        .output()?;
    assert_eq!(std::fs::read_to_string(path)?, GRAN_VERSION);
    assert!(home.0.join("started").is_file());
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("gran: cannot write stdout"), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    Ok(())
}

/// A stop sent only to gran is delivered after its server has been reaped.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "opens the test-owned stdout and reads its stand-in process ID"
)]
fn version_flushes_first_and_reaps_the_server_on_a_stop_signal() -> std::io::Result<()> {
    use std::fs;
    use std::os::unix::process::ExitStatusExt as _;
    use std::time::Duration;

    use granary_client::{SyncRuntime as _, TokioSyncRuntime};

    for (name, signal) in [
        ("HUP", libc::SIGHUP),
        ("INT", libc::SIGINT),
        ("TERM", libc::SIGTERM),
    ] {
        let home = Home::new();
        let cli = install_gran(&home)?;
        write_script(
            &home.0.join("granary-server"),
            &format!(
                "#!/bin/sh\nIFS= read -r first < gran.out\n[ \"$first\" = '{}' ] || exit 65\n\
                 printf '%s\\n' \"$$\" > started || exit 66\n\
                 kill -{name} \"$PPID\" || exit 67\nexec /bin/sleep 9\n",
                GRAN_VERSION.trim_end(),
            ),
        )?;
        let output_path = home.0.join("gran.out");
        // The runner may ignore a stop signal, which gran would inherit.
        let mut command = Command::new("python3");
        home.environment(&mut command);
        command
            .args(["-I", "-c", include_str!("fixtures/signal_state.py")])
            .arg(format!("SIG{name}"))
            .args(["default", "open", "none"])
            .arg(cli)
            .arg("version")
            .stdout(Stdio::from(fs::File::create(&output_path)?));
        let start = TokioSyncRuntime.now().into_std();
        let output = command.output()?;
        let elapsed = start.elapsed();
        let pid = fs::read_to_string(home.0.join("started"))?;
        let pid = pid
            .trim()
            .parse::<i32>()
            .ok()
            .filter(|&pid| pid > 1)
            .unwrap_or_else(|| panic!("{name}: expected a server process ID, got {pid:?}"))
            .to_string();
        let still_running = Command::new("/bin/kill").args(["-0", &pid]).output()?;
        assert_eq!(output.status.signal(), Some(signal), "{name}: {output:?}");
        assert!(
            !still_running.status.success(),
            "{name}: server {pid} survived"
        );
        // Well above the limit of one second and below the server's nine.
        assert!(elapsed < Duration::from_secs(5), "{name}: took {elapsed:?}");
        assert_eq!(fs::read_to_string(output_path)?, GRAN_VERSION, "{name}");
    }
    Ok(())
}

/// Checks server lookup, launch errors and in-place replacement with the original operands.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "installs gran and stand-ins inside a test-owned directory"
)]
fn server_execs_only_its_installed_sibling() -> std::io::Result<()> {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::{ffi::OsStrExt as _, fs::symlink, process::ExitStatusExt as _};

    let home = Home::new();
    let cli = install_gran(&home)?;
    let sibling = home.0.join("granary-server");
    let alternate = home.0.join("alternate-bin");
    fs::create_dir(&alternate)?;
    let alias = alternate.join("gran");
    symlink(&cli, &alias)?;
    write_script(&alternate.join("granary-server"), "#!/bin/sh\nexit 98\n")?;
    let command = || {
        let mut cmd = Command::new(&alias);
        home.environment(&mut cmd);
        cmd.env("PATH", &alternate);
        cmd
    };
    assert_refusal(&command().arg("server").output()?, 127, SERVER_MISSING);
    fs::write(&sibling, b"not executable")?;
    let not_executable = command().arg("server").output()?;
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let result = command()
        .arg("server")
        .stderr(Stdio::from(writer))
        .output()?;
    assert_eq!(result.status.code(), Some(126), "{result:?}");
    write_script(&sibling, "#!/nonexistent/granary-test-interpreter\n")?;
    for result in [not_executable, command().arg("server").output()?] {
        assert_eq!(result.status.code(), Some(126), "{result:?}");
        assert!(
            result
                .stderr
                .starts_with(b"gran server: cannot execute granary-server: ")
        );
    }
    fs::remove_file(&sibling)?;

    for link in [symlink::<&std::path::Path, &std::path::Path>, fs::hard_link] {
        link(cli.as_path(), sibling.as_path())?;
        // If gran execs itself, only --help is left, so this fails without looping.
        let result = command().args(["server", "--help"]).output()?;
        assert_eq!(result.status.code(), Some(126), "{result:?}");
        assert!(result.stderr.starts_with(b"gran server: "));
        fs::remove_file(&sibling)?;
    }

    write_script(
        &sibling,
        "#!/bin/sh\ncase \"$1\" in\n  2|64|65|74) exit \"$1\";;\n  serve) echo 'unknown command serve' >&2; exit 64;;\n  signal) kill -TERM $$;;\n  pipe) printf data;;\n  --help) if [ \"$#\" -gt 1 ]; then printf '%s\\000' \"$$\"; fi;;\nesac\nfor arg do printf '%s\\000' \"$arg\"; done\n",
    )?;
    let operands = [
        OsStr::new("--help"),
        OsStr::new("--"),
        OsStr::new(""),
        OsStr::from_bytes(b"\xff"),
    ];
    // The stand-in prefixes its PID when help is followed by other operands.
    let child = command()
        .arg("server")
        .args(operands)
        .stdout(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let result = child.wait_with_output()?;
    assert!(result.status.success(), "{result:?}");
    let expected = [format!("{pid}\0").as_bytes(), b"--help\0--\0\0\xff\0"].concat();
    assert_eq!(result.stdout, expected);
    for (args, expected) in [
        (&["server"][..], &b"--help\0"[..]),
        (&["server", "--help"][..], &b"--help\0"[..]),
        (&["server", "-h"][..], &b"-h\0"[..]),
    ] {
        let result = command().args(args).output()?;
        assert!(result.status.success(), "{result:?}");
        assert_eq!(result.stdout, expected, "{args:?}");
    }
    for code in [2, 64, 65, 74] {
        let result = command().args(["server", &code.to_string()]).output()?;
        assert_eq!(result.status.code(), Some(code), "{result:?}");
    }
    assert_refusal(
        &command().args(["server", "serve"]).output()?,
        64,
        "unknown command serve",
    );
    let result = command().args(["server", "signal"]).output()?;
    assert_eq!(result.status.signal(), Some(libc::SIGTERM), "{result:?}");

    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let result = command()
        .args(["server", "pipe"])
        .stdout(Stdio::from(writer))
        .output()?;
    assert_eq!(result.status.signal(), Some(libc::SIGPIPE), "{result:?}");

    let result = Command::new("/bin/sh")
        .args(["-c", "exec \"$1\" server 65 0<&- 1>&- 2>&-", "sh"])
        .arg(&cli)
        .status()?;
    assert_eq!(result.code(), Some(65));
    Ok(())
}

/// Global options precede the proxy boundary and cannot set up client logging.
#[test]
fn server_refuses_global_options_before_help() {
    let summary = stdout(run(&["help", "server"]));
    assert!(summary.contains("gran server [arguments]"), "{summary}");
    assert!(
        summary.contains("Gran's own options are not accepted before 'server'."),
        "{summary}"
    );
    let home = Home::new();
    let log = home.0.join("unopened.log");
    let log = log.to_str().unwrap();
    for options in [
        &["-q"][..],
        &["--quiet"],
        &["--color", "never"],
        &["--color=never"],
        &["--log-format=json"],
        &["--log-file", log],
        &["--log-filter=info"],
        &["--log-config=/missing"],
        &["--log-paths=full"],
        &["--log-unknown"],
    ] {
        let mut args = options.to_vec();
        args.extend(["server", "--help"]);
        assert_refusal(
            &run(&args),
            2,
            "gran server: global options are not accepted; run 'gran help server' for usage.",
        );
    }
    assert_eq!(
        std::fs::symlink_metadata(log).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        stdout(run(&["--log-file", "server", "--help"])),
        stdout(run(&["--help"]))
    );
}

/// Completion offers the verb only without globals and delegates its operands to the shell.
#[test]
fn server_completion_offers_only_files_after_the_verb() {
    assert_eq!(
        stdout(run(&["completion", "--candidates", "serv"])),
        "server\n"
    );
    for args in [
        &["completion", "--candidates", "serv", "-q"][..],
        &["completion", "--candidates", "serv", "--color=never"],
        &["completion", "--candidates", "serv", "--log-file", "server"],
    ] {
        assert_eq!(stdout(run(args)), "", "{args:?}");
    }
    for args in [
        &["completion", "--candidates", "", "server"][..],
        &["completion", "--candidates", "", "server", "--state-dir"],
        &["completion", "--candidates", "-", "-q", "server", "--"],
        &[
            "completion",
            "--candidates",
            "",
            "--log-file",
            "server",
            "server",
        ],
        &["completion", "--candidates", "", "--log-unknown", "server"],
    ] {
        assert_eq!(stdout(run(args)), ":files\n", "{args:?}");
    }
}
