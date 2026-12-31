// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::attach` — mount parsing, preflight, coordination,
//! detachment verification, and mount help.
//!
//! Out-of-line, at the sibling-directory path
//! `attach/tests.rs`: the parent keeps its path
//! and declares `#[cfg(test)] mod tests;`.
//!
//! The missing-mountpoint dispatch and catalog help checks stay with their
//! subjects in the crate root. `MountScratchDir` lives with the attachment rows
//! and is re-exported for the crate-root dispatch checks.
#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

use super::*;

use crate::tests::{
    a_pin, create_private_dir, install_mount_card, osstr, pause, root_key_str, vol,
};
use crate::usage;
use granary_client::{FloorKind, LocalReport, LocalReporter as _};
use granary_net::http_fixture;
use granary_vfs::{GrainFetch as _, GrainSlice};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use granary_client::mount_test_fixture::{
    MAX_SEQ_PATH, ORDINARY_WALK, PAIR_BYTES, PREFETCH_WALK, assert_completed_walk, mount_gran_argv,
    native_mount_argv, serve_mount_publication,
};

impl MountArgs {
    /// Returns the connection given by explicit options.
    #[track_caller]
    fn explicit(&self) -> &MountConnection {
        let MountTarget::Explicit(connection) = &self.target else {
            panic!("expected explicit mount arguments");
        };
        connection
    }

    /// Lets fixtures alter a parsed explicit connection.
    #[track_caller]
    fn explicit_mut(&mut self) -> &mut MountConnection {
        let MountTarget::Explicit(connection) = &mut self.target else {
            panic!("expected explicit mount arguments");
        };
        connection
    }
}

#[test]
fn writable_mount_refuses_exact_manifest_prefetch_env_opt_out() {
    run_mount_cases(
        "attach::tests::writable_mount_refuses_exact_manifest_prefetch_env_opt_out",
        &[("1", true), ("1 ", false)],
        |child, &(value, _)| {
            child.env("GRANARY_NO_MANIFEST_PREFETCH", value);
        },
        |&(value, refuses)| {
            assert_eq!(
                std::env::var_os("GRANARY_NO_MANIFEST_PREFETCH").as_deref(),
                Some(OsStr::new(value)),
            );
            let dir = MountScratchDir::new();
            let argv = mount_argv_at(
                &dir.0.join("missing-mountpoint"),
                &[
                    "--writable",
                    "--foreground",
                    #[cfg(feature = "conformance-breakage")]
                    "--breakage",
                    #[cfg(feature = "conformance-breakage")]
                    "truncate-read",
                ],
            );
            let ((outcome, diagnostic), records) = emitted_records(|| native_mount_attempt(&argv));
            if refuses {
                assert!(
                    matches!(outcome, Err(MountRefusal::Writable)),
                    "{outcome:?}: {diagnostic}"
                );
                assert_eq!(
                    diagnostic,
                    "gran mount: GRANARY_NO_MANIFEST_PREFETCH=1 is only for read-only mounts"
                );
                assert!(
                    records.iter().any(|record| {
                        record.contains(r#""event":"op.failed""#)
                            && record.contains(r#""kind":"session""#)
                            && record.contains(r#""class":"refused""#)
                    }),
                    "expected an op.failed session refusal, got {records:?}"
                );
            } else {
                assert!(
                    matches!(outcome, Err(MountRefusal::Preflight(_))),
                    "{outcome:?}: {diagnostic}"
                );
            }
        },
    );
}

#[test]
fn read_only_mount_walk_honors_the_environment_opt_out() {
    run_read_only_mount_cases(
        "attach::tests::read_only_mount_walk_honors_the_environment_opt_out",
        &[
            ReadOnlyMountCase::new(None, None, PREFETCH_WALK, false),
            ReadOnlyMountCase::new(Some("1"), None, ORDINARY_WALK, false),
            ReadOnlyMountCase::new(Some("1 "), None, PREFETCH_WALK, false),
            ReadOnlyMountCase {
                retired_prefetch: Some("1"),
                ..ReadOnlyMountCase::new(Some("1"), None, ORDINARY_WALK, false)
            },
        ],
    );
}

// Feature-built mount.gran refuses startup because fstab cannot arm --breakage.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn mount_gran_dispatch_walk_honors_the_helper_opt_out() {
    run_read_only_mount_cases(
        "attach::tests::mount_gran_dispatch_walk_honors_the_helper_opt_out",
        &[
            ReadOnlyMountCase {
                entry: ReadOnlyMountEntry::MountGran { opt_out: false },
                seq: None,
                ..ReadOnlyMountCase::new(None, None, PREFETCH_WALK, false)
            },
            ReadOnlyMountCase {
                entry: ReadOnlyMountEntry::MountGran { opt_out: true },
                seq: None,
                ..ReadOnlyMountCase::new(None, None, ORDINARY_WALK, false)
            },
        ],
    );
}

#[test]
fn read_only_mount_enables_touching_only_for_exactly_one() {
    run_read_only_mount_cases(
        "attach::tests::read_only_mount_enables_touching_only_for_exactly_one",
        &[
            ReadOnlyMountCase::new(None, None, PREFETCH_WALK, false),
            ReadOnlyMountCase::new(None, Some("1"), PREFETCH_WALK, true),
            ReadOnlyMountCase::new(None, Some("1 "), PREFETCH_WALK, false),
            ReadOnlyMountCase::new(Some("1"), None, ORDINARY_WALK, false),
            ReadOnlyMountCase::new(Some("1"), Some("1"), ORDINARY_WALK, true),
            ReadOnlyMountCase::new(Some("1"), Some("1 "), ORDINARY_WALK, false),
        ],
    );
}

#[test]
fn read_only_worker_count_follows_the_pair_experiment() {
    for (touching_pairs, workers) in [(true, 1), (false, 4)] {
        let config = read_only_session_config(false, "gran", touching_pairs);
        assert_eq!(
            config.n_threads,
            Some(workers),
            "touching pairs: {touching_pairs}"
        );
    }
}

enum ReadOnlyMountEntry {
    Native,
    #[cfg(not(feature = "conformance-breakage"))]
    MountGran {
        opt_out: bool,
    },
}

struct ReadOnlyMountCase {
    entry: ReadOnlyMountEntry,
    prefetch_opt_out: Option<&'static str>,
    retired_prefetch: Option<&'static str>,
    seq: Option<&'static str>,
    touching_opt_in: Option<&'static str>,
    walk: &'static str,
    touching: bool,
}

impl ReadOnlyMountCase {
    fn new(
        prefetch_opt_out: Option<&'static str>,
        touching_opt_in: Option<&'static str>,
        walk: &'static str,
        touching: bool,
    ) -> Self {
        Self {
            entry: ReadOnlyMountEntry::Native,
            prefetch_opt_out,
            retired_prefetch: Some("0"),
            seq: Some("1"),
            touching_opt_in,
            walk,
            touching,
        }
    }
}

fn run_read_only_mount_cases(identity: &str, cases: &[ReadOnlyMountCase]) {
    run_mount_cases(
        identity,
        cases,
        |child, case| {
            for (name, value) in [
                ("GRANARY_NO_MANIFEST_PREFETCH", case.prefetch_opt_out),
                ("GRANARY_BENCH_MANIFEST_PREFETCH", case.retired_prefetch),
                ("GRANARY_BENCH_MERGE_EXACT_READS", case.touching_opt_in),
            ] {
                if let Some(value) = value {
                    child.env(name, value);
                } else {
                    child.env_remove(name);
                }
            }
        },
        assert_read_only_mount,
    );
}

fn run_mount_cases<Case>(
    identity: &str,
    cases: &[Case],
    configure: impl Fn(&mut std::process::Command, &Case),
    check: impl FnOnce(&Case),
) {
    for (index, case) in cases.iter().enumerate() {
        if granary_client::test_child::in_test_child(identity, |child| {
            child.env("GRANARY_TEST_MOUNT_CASE", index.to_string());
            configure(child, case);
        }) {
            let case_index = std::env::var("GRANARY_TEST_MOUNT_CASE")
                .unwrap()
                .parse::<usize>()
                .unwrap();
            check(cases.get(case_index).unwrap());
            return;
        }
    }
}

struct MountReadProbe {
    mountpoint: PathBuf,
    pair: [GrainSlice; 2],
    bin_reads: Arc<AtomicUsize>,
    expected_touching: bool,
    expected_cache_bytes: u64,
}

thread_local! {
    static MOUNT_READ_PROBE: RefCell<Option<MountReadProbe>> = const { RefCell::new(None) };
    #[cfg(not(target_os = "linux"))]
    static PREFLIGHT_MOUNTPOINT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

fn probe_applies_to(mountpoint: &Path) -> bool {
    MOUNT_READ_PROBE.with_borrow(|probe| probe.as_ref().is_some_and(|p| p.mountpoint == mountpoint))
}

/// Checks the session and worker configuration handed to the daemon before attachment.
pub(super) fn probe_mount_reads(
    mountpoint: &Path,
    session: &mut MountSession<HttpStore>,
    config: &granary_fuse::SessionConfig,
) {
    if probe_applies_to(mountpoint)
        && let Some(probe) = MOUNT_READ_PROBE.take()
    {
        let workers = if probe.expected_touching { 1 } else { 4 };
        assert_eq!(config.n_threads, Some(workers));
        assert_eq!(
            granary_fuse::MountBackend::content(session).is_some(),
            !probe.expected_touching,
            "a read-only session lends a content handle only with parallel workers"
        );
        assert_eq!(
            session.clone_read_content().is_some(),
            !probe.expected_touching,
            "the touching-range benchmark must not start the download pool"
        );
        assert!(matches!(
            session.bundle_cache(),
            Ok(BundleCache::Writer { quota_bytes, .. }) if quota_bytes == probe.expected_cache_bytes
        ));
        let [first, second] = probe.pair;
        let before = probe.bin_reads.load(Ordering::SeqCst);
        let pair = session.grain_pair(first, second);
        let expected = probe
            .expected_touching
            .then(|| Ok(PAIR_BYTES.map(<[u8]>::to_vec)));
        assert_eq!(pair, expected, "touching pair result");
        assert_eq!(
            probe.bin_reads.load(Ordering::SeqCst) - before,
            usize::from(probe.expected_touching),
            "bin range requests during the touching probe"
        );
    }
}

/// Lets one mountpoint pass the mount table check on non-Linux hosts until it is dropped.
#[cfg(not(target_os = "linux"))]
struct UnmountedFixture;

#[cfg(not(target_os = "linux"))]
impl UnmountedFixture {
    /// Registers `mountpoint` for the current test thread.
    fn new(mountpoint: &Path) -> Self {
        PREFLIGHT_MOUNTPOINT.set(Some(mountpoint.to_owned()));
        Self
    }
}

#[cfg(not(target_os = "linux"))]
impl Drop for UnmountedFixture {
    fn drop(&mut self) {
        PREFLIGHT_MOUNTPOINT.set(None);
    }
}

/// Treats the current test's scratch mountpoint as unmounted on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub(super) fn fixture_mount_table(
    mountpoint: &Path,
    result: Result<PathBuf, MountPreflightError>,
) -> Result<PathBuf, MountPreflightError> {
    match result {
        Err(MountPreflightError::MountCheckUnsupported { .. })
            if probe_applies_to(mountpoint)
                || PREFLIGHT_MOUNTPOINT.with_borrow(|p| p.as_deref() == Some(mountpoint)) =>
        {
            Ok(std::fs::canonicalize(mountpoint).unwrap())
        }
        result => result,
    }
}

/// Exercises the read-only startup path with the loopback publication fixture.
#[track_caller]
fn assert_read_only_mount(case: &ReadOnlyMountCase) {
    use granary_net::config::render_tls_pin;

    let dir = MountScratchDir::new();
    let scratch = std::fs::canonicalize(&dir.0).unwrap();
    let mountpoint = scratch.join("mount");
    std::fs::create_dir(&mountpoint).unwrap();
    let runtime = http_fixture::loopback_runtime();
    let requests = Arc::new(AtomicUsize::new(0));
    let bin_reads = Arc::clone(&requests);
    let max_seq_requests = Arc::new(AtomicUsize::new(0));
    let count_max_seq = Arc::clone(&max_seq_requests);
    let (server, root_key, pair) = serve_mount_publication(&runtime, move |path| {
        if path == MAX_SEQ_PATH {
            count_max_seq.fetch_add(1, Ordering::SeqCst);
        } else if path.starts_with("/bin/") {
            bin_reads.fetch_add(1, Ordering::SeqCst);
        }
    });

    let pin = render_tls_pin(&server.pin);
    let cache = scratch.join("cache");
    let trace = scratch.join("mount.log");
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(Mutex::new(std::fs::File::create(&trace).unwrap()))
        .finish();
    MOUNT_READ_PROBE.set(Some(MountReadProbe {
        mountpoint: mountpoint.clone(),
        pair,
        bin_reads: requests,
        expected_touching: case.touching,
        expected_cache_bytes: match case.entry {
            ReadOnlyMountEntry::Native => CacheSize::default().bytes(),
            #[cfg(not(feature = "conformance-breakage"))]
            ReadOnlyMountEntry::MountGran { .. } => 20 * 1024 * 1024 * 1024,
        },
    }));
    tracing::subscriber::with_default(subscriber, || match case.entry {
        ReadOnlyMountEntry::Native => {
            let argv = native_mount_argv(
                &mountpoint,
                &server.endpoint,
                &pin,
                &root_key,
                &cache,
                case.seq.map(|seq| ["--seq", seq]).into_iter().flatten(),
                cfg!(feature = "conformance-breakage"),
            );
            assert_native_mount_reaches_snapshot_refusal(&argv);
        }
        #[cfg(not(feature = "conformance-breakage"))]
        ReadOnlyMountEntry::MountGran { opt_out } => {
            let cache = format!("cache_dir={}", cache.to_str().unwrap());
            let mut options = vec![cache.as_str(), "cache_size=20GiB"];
            if opt_out {
                options.push("no_manifest_prefetch");
            }
            let argv = mount_gran_argv(&mountpoint, &server.endpoint, &pin, &root_key, &options);
            assert_eq!(
                crate::cmd_mount_gran(&argv, &mut Vec::new()),
                mount_exit_code(MountOutcome::RuntimeFailure)
            );
        }
    });
    assert_eq!(
        max_seq_requests.load(Ordering::SeqCst) > 0,
        case.seq.is_none(),
        "head discovery requests for --seq {:?}",
        case.seq
    );
    assert!(
        MOUNT_READ_PROBE.take().is_none(),
        "read-only session did not reach the probe"
    );
    let trace = std::fs::read_to_string(trace).unwrap();
    assert_completed_walk(&trace, case.walk);
}

/// Parse native mount operands and attempt the mount as this process,
/// returning the outcome and the last diagnostic the attempt reported.
#[track_caller]
fn native_mount_attempt(argv: &[OsString]) -> (Result<MountOutcome, MountRefusal>, String) {
    let mount = parse_mount(argv).unwrap();
    let diagnostic = RefCell::new(String::new());
    let outcome = mount_attempt_with_credentials(
        &mount,
        &process_credentials(),
        &mut std::io::sink(),
        &|message| *diagnostic.borrow_mut() = message.to_string(),
    );
    (outcome, diagnostic.into_inner())
}

#[track_caller]
fn assert_native_mount_reaches_snapshot_refusal(argv: &[OsString]) {
    let (outcome, diagnostic) = native_mount_attempt(argv);
    assert!(
        matches!(outcome, Err(MountRefusal::Snapshot)),
        "{outcome:?}: {diagnostic}"
    );
    assert!(
        diagnostic.contains("contains reserved fifo entry"),
        "{diagnostic}"
    );
}

#[test]
fn manifest_prefetch_defaults_on_with_exact_read_only_opt_outs() {
    for (flags, value, enabled) in [
        (&[][..], None, true),
        (&[], Some(""), true),
        (&[], Some("0"), true),
        (&[], Some("true"), true),
        (&[], Some("1 "), true),
        (&[], Some("1"), false),
        (&["--no-manifest-prefetch"], None, false),
        (&["--no-manifest-prefetch"], Some("1"), false),
    ] {
        let args = parse_mount(&mount_argv(
            &[&["--trust-server", "--allow-other"], flags].concat(),
        ))
        .unwrap();
        let options = read_only_mount_options(&args, false, |key| {
            assert_eq!(key, "GRANARY_NO_MANIFEST_PREFETCH");
            value.map(OsString::from)
        });
        assert_eq!(options.manifest_prefetch, enabled, "{flags:?}, {value:?}");
        assert!(options.sharing.allow_other);
        assert!(!options.sharing.allow_root);
    }
}

#[test]
fn mount_gran_translates_manifest_prefetch_opt_out_and_refuses_a_value() {
    let argv = fixed_mount_gran_argv;
    for mode in [&[][..], &["ro"]] {
        let default = parse_mount_gran(&argv(mode)).unwrap();
        assert!(read_only_mount_options(&default, false, |_| None).manifest_prefetch);
        assert!(!read_only_mount_options(&default, false, |_| None).existing_cache_only);
        assert!(read_only_mount_options(&default, true, |_| None).existing_cache_only);

        let options = [mode, &["no_manifest_prefetch"]].concat();
        let parsed = parse_mount_gran(&argv(&options)).unwrap();
        let prefetch = read_only_mount_options(&parsed, false, |_| None).manifest_prefetch;
        assert!(!prefetch);
        assert!(
            discovery_command(&parsed, parsed.explicit(), prefetch, None)
                .unwrap()
                .ends_with(" --no-manifest-prefetch")
        );
    }
    assert_eq!(
        parse_mount_gran(&argv(&["no_manifest_prefetch=1"])).unwrap_err(),
        "mount.gran: -o no_manifest_prefetch takes no value"
    );
}

#[test]
fn mount_help_describes_manifest_prefetch_opt_out_and_expiry() {
    for text in [
        "--no-manifest-prefetch",
        "no_manifest_prefetch",
        "GRANARY_NO_MANIFEST_PREFETCH=1",
        "#246",
        "when the warm-cache issue (#247) closes or at the first tagged release, whichever comes first",
    ] {
        assert!(MOUNT_HELP.contains(text), "help must mention {text}");
    }
}

#[test]
fn construction_workspace_mount_flag_has_checked_writable_policy() {
    let key = root_key_str();
    let mut cases = 0;
    for (value, expected) in [
        ("1024", 1_073_741_824),
        ("2048", 2_147_483_648),
        ("16384", 17_179_869_184),
    ] {
        let args = parse_mount(&mount_argv(&[
            "--writable",
            "--root-key",
            &key,
            "--construction-workspace-mib",
            value,
        ]))
        .unwrap();
        assert_eq!(args.construction_workspace_bytes, expected);
        cases += 1;
    }
    for value in ["1023", "16385"] {
        let error = parse_mount(&mount_argv(&[
            "--writable",
            "--root-key",
            &key,
            "--construction-workspace-mib",
            value,
        ]))
        .err();
        assert_eq!(
            error.as_deref(),
            Some("--construction-workspace-mib must be between 1024 and 16384 MiB")
        );
        cases += 1;
    }
    for value in ["bad", "18446744073709551616"] {
        let error = parse_mount(&mount_argv(&[
            "--writable",
            "--root-key",
            &key,
            "--construction-workspace-mib",
            value,
        ]))
        .err();
        assert_eq!(
            error,
            Some(format!(
                "--construction-workspace-mib: {value:?} is not a u32"
            ))
        );
        cases += 1;
    }
    assert_eq!(
        parse_mount(&mount_argv(&[
            "--root-key",
            &key,
            "--construction-workspace-mib",
            "1024"
        ]))
        .err()
        .as_deref(),
        Some("writable operands require --writable")
    );
    assert_eq!(
        parse_mount(&mount_argv(&["--writable", "--root-key", &key]))
            .unwrap()
            .construction_workspace_bytes,
        1_073_741_824
    );
    assert_eq!(cases, 7);
}

#[test]
fn overlay_cap_mount_flag_is_runtime_only_and_checked() {
    let key = root_key_str();
    let parse = |value: Option<&str>| {
        let mut operands = vec!["--writable", "--root-key", key.as_str()];
        if let Some(value) = value {
            operands.extend(["--overlay-cap-bytes", value]);
        }
        parse_mount(&mount_argv(&operands))
    };
    let configured = parse(Some("268435456")).unwrap();
    let later_default = parse(None).unwrap();
    let minimum = parse(Some("44938292")).unwrap();
    let below = parse(Some("44938291")).err().unwrap();
    assert_eq!(
        (
            configured.overlay_cap_bytes,
            later_default.overlay_cap_bytes,
            minimum.overlay_cap_bytes,
            below.as_str(),
        ),
        (
            268_435_456,
            134_217_728,
            44_938_292,
            "--overlay-cap-bytes must be at least 44938292 bytes",
        )
    );
}

#[cfg(feature = "overlay-fault-tests")]
mod bounded_unmount;

#[test]
fn control_start_reports_resolution_refusal() {
    let mut cases = 0;
    for available in [true, false] {
        let target = if available {
            DetachTarget::Resolved(PathBuf::from("/mount"))
        } else {
            DetachTarget::Unavailable(VerifyRefusal::io("parent lookup refused".into()))
        };
        let starts = std::cell::Cell::new(0);
        let mut lines = Vec::new();
        let control = start_control(
            &target,
            |path| {
                assert_eq!(path, Path::new("/mount"));
                starts.set(starts.get() + 1);
                Ok(7)
            },
            |line| lines.push(line.to_string()),
        );
        assert_eq!(
            (control, starts.get(), lines),
            if available {
                (Some(7), 1, vec![])
            } else {
                (
                    None,
                    0,
                    vec![
                        "gran mount: control endpoint unavailable: parent lookup refused"
                            .to_owned(),
                    ],
                )
            }
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

#[test]
fn support_start_reports_a_fixed_fatal_refusal() {
    let resolved = DetachTarget::Resolved(PathBuf::from("/mount"));
    let unavailable = DetachTarget::Unavailable(VerifyRefusal::io("path detail".into()));
    let mut cases = 0;

    for target in [&unavailable, &resolved] {
        let mut lines = Vec::new();
        let result = start_support(
            target,
            |_| Err::<u8, _>(std::io::Error::other("injected detail")),
            |line| lines.push(line.to_string()),
        );
        assert_eq!(
            (result, lines),
            (
                None,
                vec!["gran mount: support producer unavailable".to_owned()]
            )
        );
        cases += 1;
    }

    let mut lines = Vec::new();
    assert_eq!(
        start_support(&resolved, |_| Ok(9), |line| lines.push(line.to_string())),
        Some(9)
    );
    assert!(lines.is_empty());
    cases += 1;
    assert_eq!(cases, 3);
}

/// The one mount without a name that `owner` has at a path, with this device.
fn control_mount(owner: u32, device: &str) -> mount_table::ControlMount {
    let table = format!("3 1 {device} / /mnt rw - fuse.gran gran rw,user_id={owner}\n");
    let mounts =
        mount_table::control_mounts_in(table.as_bytes(), Path::new("/mnt"), (1, 2)).unwrap();
    mounts[0]
}

#[test]
fn support_reply_mount_state_must_match_the_requesters_mountinfo() {
    let scratch = MountScratchDir::new();
    let target = scratch.0.join("mount");
    let row = control_mount(6, "4:5");
    let key = row.key;
    let mounted = granary_core::support_trigger::MountState::Mounted {
        mountpoint: (7, 8),
        key,
    };
    let absent = granary_core::support_trigger::MountState::Absent;
    let archive = crate::support_bundle::offline_archive(
        granary_core::sheaf::Timestamp { secs: 1, nanos: 0 },
        crate::support_bundle::writer_version().unwrap(),
        false,
        false,
    )
    .unwrap();
    let cases = [
        (mounted, vec![row], Ok(())),
        (absent, Vec::new(), Ok(())),
        (mounted, Vec::new(), Err(SupportRequestFailure::Malformed)),
        (absent, vec![row], Err(SupportRequestFailure::Malformed)),
    ];
    let observed = cases
        .into_iter()
        .map(|(header, rows, expected)| {
            let result = request_support_bundle_with(
                &target,
                6,
                |_| {
                    Ok((
                        granary_core::support_trigger::SourceLayout {
                            mount: header,
                            roots: Vec::new(),
                        },
                        archive.clone(),
                    ))
                },
                |_| Ok(rows.clone()),
            )
            .map(|_| ());
            assert_eq!(result, expected, "header={header:?}, rows={rows:?}");
            result
        })
        .count();
    assert_eq!(observed, 4);
}

/// Check that live support uses one resolved target and reports mountinfo failure.
#[test]
fn support_request_resolution_and_mountinfo_failures_use_the_live_contract() {
    use std::os::unix::fs::symlink;

    let scratch = MountScratchDir::new();
    let real_parent = scratch.0.join("real");
    std::fs::create_dir(&real_parent).unwrap();
    let linked_parent = scratch.0.join("linked");
    symlink(&real_parent, &linked_parent).unwrap();
    let expected = real_parent.join("mount");
    let resolved_expected = std::fs::canonicalize(&real_parent).unwrap().join("mount");
    let archive = crate::support_bundle::offline_archive(
        granary_core::sheaf::Timestamp { secs: 1, nanos: 0 },
        crate::support_bundle::writer_version().unwrap(),
        false,
        false,
    )
    .unwrap();
    let layout = granary_core::support_trigger::SourceLayout {
        mount: granary_core::support_trigger::MountState::Absent,
        roots: Vec::new(),
    };
    let relative = relative_from_current(&expected);
    let trailing = PathBuf::from(format!("{}/", expected.display()));
    let symlinked = linked_parent.join("mount");
    let mut cases = 0;
    for spelling in [&expected, &relative, &trailing, &symlinked] {
        let requested = std::cell::RefCell::new(None);
        let observed = std::cell::RefCell::new(None);
        let (resolved, _, _) = request_support_bundle_with(
            spelling,
            6,
            |path| {
                requested.replace(Some(path.to_path_buf()));
                Ok((layout.clone(), archive.clone()))
            },
            |path| {
                observed.replace(Some(path.to_path_buf()));
                Ok(Vec::new())
            },
        )
        .unwrap();
        assert_eq!(
            (resolved, requested.into_inner(), observed.into_inner(),),
            (
                resolved_expected.clone(),
                Some(resolved_expected.clone()),
                Some(resolved_expected.clone()),
            ),
            "spelling={spelling:?}"
        );
        cases += 1;
    }
    assert_eq!(cases, 4);

    assert_eq!(
        request_support_bundle_with(
            &expected,
            6,
            |_| Ok((layout, archive)),
            |_| Err(std::io::Error::other("injected mountinfo failure")),
        )
        .unwrap_err(),
        SupportRequestFailure::Unavailable
    );
}

#[test]
fn control_mount_capture_keeps_refusal_detail() {
    let mount = control_mount(5, "0:4");
    let mut cases = 0;
    for reason in [
        None,
        Some("refusing: the target carries a mount that is not GranaryFS's"),
        Some("refusing: missing, duplicate or malformed FUSE user_id"),
        Some("refusing: mountinfo exceeded its read bound"),
    ] {
        let observed =
            reason.map_or_else(|| Ok(vec![mount]), |why| Err(std::io::Error::other(why)));
        let mut lines = Vec::new();
        let key = control_mount_key(observed, 5, |line| lines.push(line.to_string()));
        assert_eq!(
            (key, lines),
            reason.map_or_else(
                || (Some(mount.key), vec![]),
                |why| (
                    None,
                    vec![format!(
                        "gran mount: control mount identity/owner capture failed: {why}"
                    )]
                )
            )
        );
        cases += 1;
    }
    assert_eq!(cases, 4);
}

#[test]
fn control_service_errors_are_reported_without_stopping_mount() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "attach::tests::control_service_error_notice_child",
            "--nocapture",
        ])
        .env("GRANARY_TEST_CONTROL_NOTICE", "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        (
            output.status.success(),
            stderr
                .matches("control service failed (InvalidInput)")
                .count(),
            stderr
                .matches("control accept failed (Interrupted); retrying")
                .count()
        ),
        (true, 3, 1),
        "child stderr={stderr}"
    );
    assert_eq!(
        stderr
            .matches("the mount and signal path remain available")
            .count(),
        3
    );
}

#[test]
fn control_mount_capture_refuses_ambiguous_rows() {
    let mount = control_mount(5, "0:4");
    let mut cases = 0;
    for (mounts, reason) in [
        (vec![mount], None),
        (
            vec![],
            Some("expected exactly one GranaryFS FUSE row, found 0"),
        ),
        (
            vec![mount, mount],
            Some("expected exactly one GranaryFS FUSE row, found 2"),
        ),
        (
            vec![mount_table::ControlMount { owner: 6, ..mount }],
            Some("kernel FUSE owner 6 differs from admitted owner 5"),
        ),
    ] {
        let mut lines = Vec::new();
        let key = control_mount_key(Ok(mounts), 5, |line| lines.push(line.to_string()));
        assert_eq!(
            (key, lines),
            reason.map_or_else(
                || (Some(mount.key), vec![]),
                |reason| (
                    None,
                    vec![format!(
                        "gran mount: control mount identity/owner capture failed: {reason}"
                    )]
                )
            )
        );
        cases += 1;
    }
    assert_eq!(cases, 4);
}

/// Drives service errors through the coordinator without a real mount.
#[test]
fn control_service_error_notice_child() {
    if std::env::var_os("GRANARY_TEST_CONTROL_NOTICE").is_none() {
        return;
    }
    let fatal = Exit::ControlError {
        kind: std::io::ErrorKind::InvalidInput,
        fatal: true,
    };
    let (send, receive) = std::sync::mpsc::channel();
    for event in [
        fatal,
        Exit::ControlError {
            kind: std::io::ErrorKind::Interrupted,
            fatal: false,
        },
        Exit::ControlUmount,
        fatal,
        Exit::Outcome(granary_client::ShutdownReport::lost()),
        fatal,
        Exit::SessionEnded,
    ] {
        send.send(event).unwrap();
    }
    let starts = std::cell::Cell::new(0);
    let expires = std::cell::Cell::new(0);
    let result = run_coordinator(
        &receive,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        Some(EngineStop {
            start: |_| {
                starts.set(starts.get() + 1);
                Ok(())
            },
            expire: || expires.set(expires.get() + 1),
        }),
        || Ok(()),
        || panic!("unexpected fallback detach"),
        || 7,
        std::time::Duration::from_secs(5),
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(
        (
            result.arm,
            result.joined,
            starts.get(),
            expires.get(),
            receive.try_iter().count()
        ),
        (Exit::ControlUmount, Some(7), 1, 0, 0)
    );
}

#[test]
fn shutdown_fenced_status_preserves_counts() {
    let mut cases = 0;
    for (residue, counts) in [
        (
            Some(granary_client::Residue {
                files: 3,
                bytes: 912,
                operations: 5,
            }),
            "3 files (912 bytes) unsynced, 5 operations uncommitted",
        ),
        (None, "what was left could not be read"),
    ] {
        let report = granary_client::ShutdownReport {
            outcome: granary_client::ShutdownOutcome::Fenced,
            cut: None,
            residue,
            elapsed_ms: 12,
        };
        assert_eq!(
            mount_status_line(
                "gran umount",
                Some((Some(report), Path::new("store"))),
                MountOutcome::Fenced
            ),
            format!(
                "gran umount: shutdown fenced after 12 ms: {counts}; the authority refused this mount's ownership or its commit; the overlay is kept in store: preserve it; recovery is explicit; daemon fenced (exit 5)"
            )
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

#[test]
fn shutdown_unknown_cut_is_not_invented() {
    let report = granary_client::ShutdownReport {
        outcome: granary_client::ShutdownOutcome::Incomplete(
            granary_client::ShutdownCause::Deadline,
        ),
        cut: None,
        residue: None,
        elapsed_ms: 12,
    };
    let line =
        shutdown_status_line("gran mount", Some((Some(report), Path::new("store")))).unwrap();
    assert!(
        line.contains("shutdown stopped; the cut was not recorded"),
        "status: {line}"
    );
}

#[test]
fn control_subscription_does_not_reset_grace() {
    let (send, receive) = std::sync::mpsc::channel();
    for _ in 0..11 {
        send.send(Exit::ControlUmount).unwrap();
    }
    let ticks = std::cell::Cell::new(0_u32);
    let start = granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime);
    let coordinated = run_coordinator(
        &receive,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        None::<NoEngine>,
        || Ok(()),
        || Ok(()),
        || (),
        std::time::Duration::from_millis(50),
        || {
            let tick = ticks.get();
            ticks.set(tick + 1);
            start + std::time::Duration::from_millis(u64::from(tick) * 10)
        },
    );
    assert_eq!(
        (
            coordinated.joined.is_none(),
            ticks.get(),
            receive.try_iter().count()
        ),
        (true, 6, 6)
    );
}

/// Checks which request starts shutdown and which later signals expire it.
#[test]
fn control_signal_orders() {
    let mut cases = 0;
    for (events, expected_trigger, expected_expiry) in [
        (
            vec![
                Exit::ControlUmount,
                Exit::Signal("SIGTERM"),
                Exit::ControlUmount,
            ],
            Some(granary_client::ShutdownTrigger::Umount),
            1,
        ),
        (
            vec![Exit::Signal("SIGTERM"), Exit::ControlUmount],
            Some(granary_client::ShutdownTrigger::Signal),
            0,
        ),
        (
            vec![Exit::Teardown, Exit::ControlUmount, Exit::Signal("SIGTERM")],
            Some(granary_client::ShutdownTrigger::Umount),
            1,
        ),
        (vec![Exit::SessionEnded, Exit::ControlUmount], None, 0),
        (
            vec![Exit::Hangup, Exit::Hangup, Exit::Hangup],
            Some(granary_client::ShutdownTrigger::Signal),
            0,
        ),
        (
            vec![Exit::Hangup, Exit::Hangup, Exit::Signal("SIGTERM")],
            Some(granary_client::ShutdownTrigger::Signal),
            1,
        ),
        (
            vec![Exit::Signal("SIGTERM"), Exit::Hangup],
            Some(granary_client::ShutdownTrigger::Signal),
            0,
        ),
        (
            vec![Exit::ControlUmount, Exit::Hangup],
            Some(granary_client::ShutdownTrigger::Umount),
            0,
        ),
    ] {
        let (send, receive) = std::sync::mpsc::channel();
        for event in events {
            send.send(event).unwrap();
        }
        let trigger = std::cell::Cell::new(None);
        let expiry = std::cell::Cell::new(0);
        let begins = std::cell::Cell::new(0);
        let coordinated = run_coordinator(
            &receive,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            Some(EngineStop {
                start: |started| {
                    trigger.set(Some(started));
                    begins.set(begins.get() + 1);
                    send.send(Exit::Outcome(committed())).unwrap();
                    Ok(())
                },
                expire: || expiry.set(expiry.get() + 1),
            }),
            || {
                send.send(Exit::SessionEnded).unwrap();
                Ok(())
            },
            || Ok(()),
            || (),
            SHORT_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        assert_eq!(
            (
                trigger.get(),
                begins.get(),
                expiry.get(),
                coordinated.report,
                coordinated.joined.is_some()
            ),
            (
                expected_trigger,
                usize::from(expected_trigger.is_some()),
                expected_expiry,
                expected_trigger.map(|_| committed()),
                true
            )
        );
        cases += 1;
    }
    assert_eq!(cases, 8);
}

/// While `destroy` runs its own sequence, a SIGHUP neither cuts it nor ends
/// the wait for it.
#[test]
fn a_hangup_while_draining_waits_for_destroy() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Hangup).unwrap();
    let calls = Calls::default();
    let (started, expired, joins) = (calls.clone(), calls.clone(), calls.clone());
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        Some(EngineStop {
            start: move |_| {
                started.push("start");
                Err(std::io::Error::other("no thread"))
            },
            expire: move || expired.push("expire"),
        }),
        unmounting(
            &calls,
            &tx,
            vec![
                Exit::Hangup,
                Exit::Teardown,
                Exit::Hangup,
                Exit::SessionEnded,
            ],
        ),
        || unreachable!("the plain unmount succeeded"),
        move || joins.push("join"),
        LONG_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(
        (
            calls.taken(),
            coordinated.joined.is_some(),
            coordinated.signals
        ),
        (vec!["start", "unmount", "join"], true, 1),
        "(calls, joined, signals)"
    );
}

#[test]
fn control_fallback_never_retargets_after_stop() {
    let mut cases = 0;
    for absent_before_stop in [true, false] {
        for detach in [MountOutcome::Clean, MountOutcome::RuntimeFailure] {
            let attempts = std::cell::Cell::new(0);
            let detaches = std::cell::Cell::new(0);
            let lines = std::cell::RefCell::new(Vec::new());
            let outcome = owner_umount(
                || {
                    attempts.set(attempts.get() + 1);
                    Err(control::Failure { absent_before_stop })
                },
                || {
                    detaches.set(detaches.get() + 1);
                    detach
                },
                &|line| lines.borrow_mut().push(line.to_owned()),
            );
            let expected = if absent_before_stop && detach == MountOutcome::Clean {
                vec!["gran umount: detached; shutdown outcome unavailable".to_owned()]
            } else {
                Vec::new()
            };
            assert_eq!(
                (outcome, attempts.get(), detaches.get(), lines.into_inner()),
                (
                    MountOutcome::RuntimeFailure,
                    1,
                    usize::from(absent_before_stop),
                    expected
                )
            );
            cases += 1;
        }
    }
    assert_eq!(cases, 4);
}

// ============================================================
// gran mount: parse
// ============================================================

// ---------------------------------------------- Step 1: parse_mount

#[test]
fn mount_helper_keeps_writable_operands_unknown() {
    let argv = fixed_mount_gran_argv;
    let mut cases = 0;
    for (unsupported, option) in [
        ("writable", "writable"),
        ("key_seed=synthetic-seed", "key_seed"),
        ("view=strict", "view"),
        ("writable,no_manifest_prefetch", "writable"),
        ("no_manifest_prefetch,writable", "writable"),
    ] {
        let accepted = parse_mount_gran(&argv(&[])).unwrap();
        assert_eq!(
            (
                accepted.explicit().trust_server,
                accepted.explicit().manifest_root,
                accepted.allow_other,
                accepted.seq
            ),
            (false, None, false, None)
        );
        let refused = parse_mount_gran(&argv(&[unsupported])).unwrap_err();
        assert_eq!(
            refused,
            format!("mount.gran: unknown -o option {option}"),
            "{unsupported}"
        );
        cases += 1;
    }
    assert_eq!(cases, 5);
}

#[test]
fn mount_view_option_is_writable_only_and_strict_only() {
    let key = root_key_str();
    let default =
        parse_mount(&mount_argv(&["--writable", "--root-key", &key])).map(|args| args.view);
    let strict = parse_mount(&mount_argv(&[
        "--writable",
        "--view",
        "strict",
        "--root-key",
        &key,
    ]))
    .map(|args| args.view);
    let read_only = parse_mount(&mount_argv(&["--view", "strict", "--root-key", &key])).err();
    let read_only_after = parse_mount(&mount_argv(&[
        "--view",
        "strict",
        "--writable",
        "--root-key",
        &key,
    ]))
    .map(|args| args.view);
    let loose = parse_mount(&mount_argv(&[
        "--writable",
        "--view",
        "loose",
        "--root-key",
        &key,
    ]))
    .err();
    let helper = parse_mount_gran(&[
        osstr("vol"),
        osstr("/mnt"),
        osstr("-o"),
        osstr(&format!(
            "endpoint=https://h,pin={},root_key={key},foreground,view=strict",
            a_pin()
        )),
    ])
    .err();
    assert_eq!(
        (
            default,
            strict,
            read_only.as_deref(),
            read_only_after,
            loose.as_deref(),
            helper
                .as_deref()
                .is_some_and(|err| err.contains("unknown") && err.contains("view")),
            MOUNT_HELP.contains("--view strict:"),
        ),
        (
            Ok(granary_client::ViewMode::Default),
            Ok(granary_client::ViewMode::Strict),
            Some("writable operands require --writable"),
            Ok(granary_client::ViewMode::Strict),
            Some("--view: \"loose\" is not \"strict\""),
            true,
            true,
        )
    );
}

/// `--shutdown-bound` is writable-only, defaults to thirty seconds, and
/// takes 1 to 3600 seconds through the checked parser; zero, past an hour,
/// or not a number is a usage error, and so is the flag without
/// `--writable`.
#[test]
fn shutdown_bound_flag() {
    let key = root_key_str();
    let bound = |extra: &[&str]| {
        let mut argv = vec!["--writable", "--root-key", key.as_str()];
        argv.extend_from_slice(extra);
        parse_mount(&mount_argv(&argv)).map(|args| args.shutdown_bound)
    };
    let read_only = parse_mount(&mount_argv(&["--shutdown-bound", "10", "--root-key", &key])).err();
    assert_eq!(
        (
            bound(&[]),
            bound(&["--shutdown-bound", "1"]),
            bound(&["--shutdown-bound", "3600"]),
            bound(&["--shutdown-bound", "0"]),
            bound(&["--shutdown-bound", "3601"]),
            bound(&["--shutdown-bound", "x"]),
            read_only.as_deref(),
        ),
        (
            Ok(30),
            Ok(1),
            Ok(3600),
            Err("--shutdown-bound: 0 is not between 1 and 3600 seconds".to_owned()),
            Err("--shutdown-bound: 3601 is not between 1 and 3600 seconds".to_owned()),
            Err("--shutdown-bound: \"x\" is not a u32".to_owned()),
            Some("writable operands require --writable"),
        )
    );
}

/// `vol /mnt --endpoint https://h --pin <a_pin>`, plus whatever the
/// caller adds — mirrors `publish_argv`'s own shape. Callers still
/// need to add a trust-mode flag: `parse_mount` requires one, and a
/// shared baseline that already picked one would hide tests of the
/// exclusivity rule itself.
pub(crate) fn mount_argv(extra: &[&str]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = ["vol", "/mnt", "--endpoint", "https://h", "--pin"]
        .iter()
        .map(|s| osstr(s))
        .collect();
    argv.push(osstr(&a_pin()));
    argv.extend(extra.iter().map(|s| osstr(s)));
    argv
}

/// `mount.gran` operands for the fixture volume at `/mnt`, with a fixed
/// endpoint, pin and root key, plus the caller's `-o` options.
fn fixed_mount_gran_argv(options: &[&str]) -> [OsString; 4] {
    mount_gran_argv(
        Path::new("/mnt"),
        "https://h",
        &a_pin(),
        &root_key_str(),
        options,
    )
}

/// A configured mount can use its card's default cache directory.
#[test]
fn configured_mount_accepts_cache_size_without_an_explicit_directory() {
    let args = parse_mount(&["example.com/tools", "--cache-size", "20GiB"].map(osstr)).unwrap();
    assert!(matches!(args.target, MountTarget::Configured { .. }));
    assert!(args.cache_dir.is_none());
    assert_eq!(args.cache_size.bytes(), 20 * 1024 * 1024 * 1024);
}

#[test]
fn mount_wait_for_server_accepts_a_card_and_a_boot_instance() {
    for argv in [
        vec!["example.com/tools", "--wait-for-server"],
        vec![
            "--systemd-instance",
            "--wait-for-server",
            "--",
            "example.com-tools",
        ],
    ] {
        let args = parse_mount(&argv.into_iter().map(osstr).collect::<Vec<_>>()).unwrap();
        assert!(matches!(args.target, MountTarget::Configured { .. }));
        assert!(
            args.retry_flags
                .iter()
                .any(|(flag, _)| flag == "--wait-for-server")
        );
    }
}

/// A read-only startup uses the retry safeguards exactly when waiting is enabled.
#[test]
fn read_only_mount_options_follow_wait_for_server() {
    for (argv, expected) in [
        (&["example.com/tools"][..], false),
        (&["example.com/tools", "--wait-for-server"], true),
    ] {
        let args = parse_mount(&argv.iter().copied().map(osstr).collect::<Vec<_>>()).unwrap();
        let options = read_only_mount_options(&args, false, |_| None);
        assert_eq!(options.retryable_startup, expected, "{argv:?}");
    }
}

/// Waiting is reserved for read-only mounts by card.
#[test]
fn mount_wait_for_server_refuses_explicit_and_writable_mounts() {
    let key = root_key_str();
    let card = [
        "example.com/tools",
        "/mount here",
        "--writable",
        "--wait-for-server",
    ];
    for args in [
        mount_argv(&["--root-key", &key, "--wait-for-server"]),
        mount_argv(&[
            "--root-key",
            &key,
            "--cache-dir",
            "/cache",
            "--wait-for-server",
        ]),
        card.map(osstr).to_vec(),
        mount_argv(&["--writable", "--wait-for-server"]),
    ] {
        assert_eq!(
            parse_mount(&args).unwrap_err(),
            "--wait-for-server is only for read-only card mounts, so run gran help mount",
        );
    }
    assert_eq!(
        parse_mount(&["example.com/tools", "--wait-for-server=yes"].map(osstr)).unwrap_err(),
        "--wait-for-server takes no value",
    );
}

/// The helper refuses switches in either required operand before translating options.
#[test]
fn mount_gran_refuses_a_switch_as_an_operand() {
    for switch in ["--wait-for-server", "--unknown", "-x"] {
        for (device, dir) in [(switch, "example.com/tools"), ("example.com/tools", switch)] {
            let args = [device, dir, "-o", "foreground"].map(osstr);
            assert_eq!(
                parse_mount_gran(&args).map(|_| ()).unwrap_err(),
                "mount.gran: the device and directory must not start with a dash",
                "{args:?}",
            );
        }
    }
}

/// Mount help and the operating guide describe prefetch and boot waits.
#[test]
fn mount_wait_for_server_help_and_guide_explain_boot_waiting() {
    assert!(MOUNT_HELP.contains("--wait-for-server skips manifest prefetch"));
    assert!(
        MOUNT_HELP.contains("For other read-only mounts, use these temporary opt-outs (#246):")
    );
    let cli = include_str!("../../../../docs/cli.md");
    assert!(cli.contains(
        "gran mount --systemd-instance --allow-other --wait-for-server -- example.com-tools"
    ));
    let guide = include_str!("../../../../docs/operating-a-mount.md");
    assert!(guide.contains("Mounts with `--wait-for-server` skip manifest prefetch"));
    let boot = guide.split_once("## Mount at boot").unwrap().1;
    for text in [
        "--wait-for-server",
        "300 seconds",
        "request time",
        "#change-a-card",
    ] {
        assert!(boot.contains(text), "{text}");
    }
}

/// The startup receipt reports the effective limit using the writer's counters.
#[test]
fn mount_reports_indexed_usage_and_limit() {
    let mut receipt = Vec::new();
    report_cache_size(
        &mut receipt,
        Ok(BundleCache::Writer {
            total_bytes: 1234,
            quota_bytes: 20 * 1024 * 1024 * 1024,
            live_objects: 1,
            journal_bytes: 7,
        }),
        CacheSize::default(),
    );
    assert_eq!(
        receipt,
        b"gran mount: Cache uses 1234 bytes, limit 21474836480 bytes.\n"
    );
}

/// The same trio, again, on `gran mount`.
#[test]
fn mount_parses_the_wire_snapshot_trio_when_all_three_are_given() {
    let parsed = parse_mount(&mount_argv(&[
        "--trust-server",
        "--wire-snapshot",
        "/tmp/snap.json",
        "--wire-run-id",
        "run-1",
        "--wire-role",
        "client-1",
    ]))
    .unwrap_or_else(|e| panic!("{e}"));
    let wire = parsed.wire.expect("all three given");
    assert_eq!(wire.path, PathBuf::from("/tmp/snap.json"));
    assert_eq!(wire.run_id, "run-1");
    assert_eq!(wire.role, "client-1");
}

/// A PARTIAL trio is refused on `gran mount` too.
#[test]
fn mount_refuses_a_partial_wire_snapshot_trio() {
    let err = parse_mount(&mount_argv(&[
        "--trust-server",
        "--wire-snapshot",
        "/tmp/snap.json",
    ]))
    .expect_err("path given, run-id and role absent");
    assert!(
        err.contains("--wire-run-id") && err.contains("--wire-role"),
        "got: {err}"
    );
}

/// **An invalid wire-role VALUE must be refused on
/// `gran mount` — the exact motivating case.** `gran
/// mount --wire-role clientt-1` (note the typo) must
/// be refused before mounting anything, not just at
/// unmount when the snapshot is finally written.
#[test]
fn mount_refuses_a_bad_role_value_before_doing_any_work() {
    let err = parse_mount(&mount_argv(&[
        "--trust-server",
        "--wire-snapshot",
        "/tmp/snap.json",
        "--wire-run-id",
        "run-1",
        "--wire-role",
        "clientt-1",
    ]))
    .expect_err("clientt-1 is not in the closed role vocabulary");
    assert!(
        err.contains("vocabulary"),
        "the refusal must be traceable to SnapshotError::UnknownRole specifically \
         (its Display text is the only one of the four value-refusal variants that \
         contains \"vocabulary\"), not merely to SOME value error, got: {err}"
    );
}

#[test]
fn parse_mount_happy_path_with_root_key() {
    let key = root_key_str();
    let args = mount_argv(&[
        "--root-key",
        &key,
        "--cache-dir",
        "/c",
        "--seq",
        "5",
        "--uid",
        "1000",
        "--gid",
        "1000",
    ]);
    let parsed = parse_mount(&args).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(parsed.explicit().volume, vol("vol"));
    assert_eq!(parsed.explicit().mountpoint, PathBuf::from("/mnt"));
    assert_eq!(parsed.explicit().endpoint, "https://h");
    assert_eq!(parsed.explicit().tls_pins.len(), 1);
    assert!(
        parsed.explicit().root_key.is_some(),
        "root_key must be populated"
    );
    assert!(parsed.explicit().manifest_root.is_none());
    assert!(!parsed.explicit().trust_server);
    assert_eq!(parsed.cache_dir, Some(PathBuf::from("/c")));
    assert_eq!(parsed.seq, Some(5));
    assert_eq!(parsed.uid, Some(1000));
    assert_eq!(parsed.gid, Some(1000));
    assert!(!parsed.allow_other);
    assert!(!parsed.reset_floor);
    assert!(!parsed.force);
}

#[test]
fn parse_mount_preserves_non_utf8_relative_mountpoints_with_equals() {
    use std::os::unix::ffi::OsStrExt as _;

    for bytes in [
        b"--build=\xff".as_slice(),
        b"--cache-dir=\xff",
        b"--no-manifest-prefetch=\xff",
    ] {
        let mountpoint = Path::new(OsStr::from_bytes(bytes));
        let args = mount_argv_at(mountpoint, &["--trust-server"]);
        let parsed = parse_mount(&args).unwrap();
        assert_eq!(parsed.explicit().mountpoint, mountpoint);
        assert!(!parsed.no_manifest_prefetch);
    }
}

#[test]
fn parse_mount_manifest_root_parses_a_grain_id() {
    let id = GrainId::of(b"parse-mount-manifest-root-test");
    let args = mount_argv(&["--manifest-root", &id.to_string()]);
    let parsed = parse_mount(&args).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(parsed.explicit().manifest_root, Some(id));
    assert!(parsed.explicit().root_key.is_none());
    assert!(!parsed.explicit().trust_server);
}

#[test]
fn parse_mount_trust_server_is_valueless() {
    let args = mount_argv(&["--trust-server"]);
    let parsed = parse_mount(&args).unwrap_or_else(|e| panic!("{e}"));
    assert!(parsed.explicit().trust_server);
}

#[test]
fn parse_mount_support_bundle_is_a_valueless_opt_in() {
    let default = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
    let parsed = parse_mount(&mount_argv(&["--trust-server", "--support-bundle"])).unwrap();
    assert!(!default.support_bundle);
    assert!(parsed.support_bundle);
    assert!(
        MOUNT_HELP.contains("[--support-bundle]"),
        "the opt-in must be advertised in gran mount help"
    );
}

/// THE quirk the brief names. `parse_cat` (this crate's other
/// hand-rolled parser with no valueless flag) makes EVERY
/// `--`-prefixed token consume the next argument; `gran mount` has
/// six valueless flags exercised here, each special-cased BEFORE the
/// value-taking branch or a flag placed right before `--endpoint`
/// silently eats it. This row was run against the parser without that
/// special-casing, and failed.
#[test]
fn parse_mount_valueless_flags_do_not_eat_the_next_argument() {
    let key = root_key_str();
    // Every valueless flag in this row is placed before a value-taking
    // one, in one invocation: if any of the six were NOT
    // special-cased, its neighbour's value would be swallowed and
    // either a required field would come back `None`/empty or the
    // positional count would come out wrong.
    let args: Vec<OsString> = [
        "vol",
        "/mnt",
        "--trust-server",
        "--allow-other",
        "--foreground",
        "--reset-floor",
        "--force",
        "--support-bundle",
        "--endpoint",
        "https://h",
        "--pin",
    ]
    .iter()
    .map(|s| osstr(s))
    .chain(std::iter::once(osstr(&a_pin())))
    .collect();
    let _ = key; // trust-server is the mode; root-key unused here
    let parsed = parse_mount(&args).unwrap_or_else(|e| panic!("{e}"));
    assert!(parsed.explicit().trust_server);
    assert!(parsed.allow_other);
    assert!(parsed.reset_floor);
    assert!(parsed.force);
    assert!(parsed.support_bundle);
    assert_eq!(
        parsed.explicit().endpoint,
        "https://h",
        "a swallowed --endpoint is the exact failure mode the ordering guards against"
    );
    assert_eq!(
        parsed.explicit().tls_pins.len(),
        1,
        "--pin's value must not have been eaten either"
    );
}

#[test]
fn parse_mount_requires_a_trust_mode() {
    let args = mount_argv(&[]);
    let err = parse_mount(&args).expect_err("no trust mode must be refused");
    assert!(
        err.contains("--root-key")
            && err.contains("--manifest-root")
            && err.contains("--trust-server"),
        "the refusal must name all three options, got: {err}"
    );
}

#[test]
fn parse_mount_refuses_two_trust_modes_at_once() {
    let key = root_key_str();
    let args = mount_argv(&["--root-key", &key, "--trust-server"]);
    let err = parse_mount(&args).expect_err("two trust modes must be refused");
    assert!(err.contains("exactly one"), "got: {err}");
}

#[test]
fn parse_mount_refuses_three_trust_modes_at_once() {
    let key = root_key_str();
    let id = GrainId::of(b"parse-mount-three-trust-modes");
    let args = mount_argv(&[
        "--root-key",
        &key,
        "--manifest-root",
        &id.to_string(),
        "--trust-server",
    ]);
    let err = parse_mount(&args).expect_err("three trust modes must be refused");
    assert!(err.contains("exactly one"), "got: {err}");
}

#[test]
fn parse_mount_pin_is_required() {
    let key = root_key_str();
    let args: Vec<OsString> = ["vol", "/mnt", "--endpoint", "https://h", "--root-key", &key]
        .iter()
        .map(|s| osstr(s))
        .collect();
    let err = parse_mount(&args).expect_err("no --pin must be refused");
    assert!(
        err.starts_with(
            "--pin sha256/... is required: gran mount reads through a GranaryFS server"
        ),
        "got: {err}"
    );
}

#[test]
fn parse_mount_refuses_explicit_blank_pins_with_mount_advice() {
    for blank in ["", "   "] {
        let args = mount_argv(&["--trust-server", "--pin", blank]);
        let err = parse_mount(&args).expect_err("an explicit blank --pin must be refused");
        assert!(
            err.starts_with("--pin: names no pins")
                && err.contains("`gran mount` reads only through a pinned GranaryFS server"),
            "the refusal must name the flag and mount's transport, got: {err}"
        );
    }
}

#[test]
fn parse_mount_reuses_parse_cat_seq_and_refuses_the_two_reserved_seqs() {
    let key = root_key_str();
    let zero = mount_argv(&["--root-key", &key, "--seq", "0"]);
    let err0 = parse_mount(&zero).expect_err("seq 0 must be refused");
    let cat_err0 = parse_cat_seq("0").expect_err("parse_cat_seq must refuse seq 0 too");
    assert_eq!(
        err0, cat_err0,
        "identical error text is the proof parse_mount calls parse_cat_seq rather than a \
         second parser that could drift from it"
    );

    let max = mount_argv(&["--root-key", &key, "--seq", &u64::MAX.to_string()]);
    let err_max = parse_mount(&max).expect_err("u64::MAX must be refused");
    let cat_err_max =
        parse_cat_seq(&u64::MAX.to_string()).expect_err("parse_cat_seq must refuse u64::MAX too");
    assert_eq!(err_max, cat_err_max);
}

#[test]
fn parse_mount_reset_floor_and_force_parse_independently() {
    let key = root_key_str();
    let args = mount_argv(&["--root-key", &key, "--reset-floor"]);
    let parsed = parse_mount(&args).unwrap_or_else(|e| panic!("{e}"));
    assert!(parsed.reset_floor);
    assert!(!parsed.force, "--reset-floor must not also set --force");

    let args = mount_argv(&["--root-key", &key, "--force"]);
    let parsed = parse_mount(&args).unwrap_or_else(|e| panic!("{e}"));
    assert!(parsed.force);
    assert!(
        !parsed.reset_floor,
        "--force must not also set --reset-floor"
    );
}

#[test]
fn parse_mount_uid_gid_reject_non_numeric() {
    let key = root_key_str();
    let args = mount_argv(&["--root-key", &key, "--uid", "not-a-number"]);
    let err = parse_mount(&args).expect_err("a non-numeric --uid must be refused");
    assert!(err.contains("--uid"), "got: {err}");
}

#[test]
fn parse_mount_unknown_flag_refused() {
    let key = root_key_str();
    let args = mount_argv(&["--root-key", &key, "--not-a-real-flag", "x"]);
    let err = parse_mount(&args).expect_err("an unknown flag must be refused");
    assert!(err.contains("--not-a-real-flag"), "got: {err}");
}

// ------------------------------- Explicit --breakage flag arming

#[cfg(feature = "conformance-breakage")]
#[test]
fn parse_mount_breakage_accepts_a_known_variant() {
    let key = root_key_str();
    let args = mount_argv(&["--root-key", &key, "--breakage", "follow-symlink"]);
    let parsed = parse_mount(&args).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(parsed.breakage, Some(granary_fuse::Breakage::FollowSymlink));
}

#[cfg(feature = "conformance-breakage")]
#[test]
fn parse_mount_breakage_refuses_an_unknown_variant_naming_the_accepted_set() {
    let key = root_key_str();
    let args = mount_argv(&["--root-key", &key, "--breakage", "not-a-real-variant"]);
    let err = parse_mount(&args).expect_err("an unknown --breakage value must be refused");
    assert!(err.contains("not-a-real-variant"), "got: {err}");
    assert!(
        err.contains("follow-symlink"),
        "the refusal must name the accepted set, got: {err}"
    );
}

// `parse_mount` PARSES `--breakage` into
// `MountArgs.breakage`; it must NOT refuse on absence (that moved to
// `mount_attempt_with_credentials` — see
// `mount_attempt_with_credentials_refuses_missing_breakage_before_set_id_and_regardless_of_entry_point`
// below, immediately before the Item-2 tests).
#[cfg(feature = "conformance-breakage")]
#[test]
fn parse_mount_leaves_breakage_none_and_does_not_refuse_when_absent() {
    let key = root_key_str();
    let mut args: Vec<OsString> = ["vol", "/mnt", "--endpoint", "https://h", "--pin"]
        .iter()
        .map(|s| osstr(s))
        .collect();
    args.push(osstr(&a_pin()));
    args.push(osstr("--root-key"));
    args.push(osstr(&key));
    let parsed = parse_mount(&args).unwrap_or_else(|e| panic!("parse_mount must not refuse: {e}"));
    assert_eq!(parsed.breakage, None);
}

// fact 1 (already true, no new mechanism): a NORMAL (non-feature)
// build's `other => Err(...)` arm already refuses `--breakage` as an
// unknown flag; feature builds instead require explicit arming. This
// pins that, it does not add anything.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn parse_mount_breakage_flag_is_unknown_on_a_normal_build() {
    let key = root_key_str();
    let args = mount_argv(&["--root-key", &key, "--breakage", "x"]);
    let err = parse_mount(&args).expect_err("--breakage must be refused on a non-feature build");
    assert!(err.contains("unknown flag --breakage"), "got: {err}");
}

#[cfg(feature = "conformance-breakage")]
#[test]
fn breakage_banner_formats_the_exact_grepped_string() {
    assert_eq!(
        breakage_banner("follow-symlink"),
        "BREAKAGE ACTIVE: follow-symlink"
    );
}

#[test]
fn breakage_banner_reaches_the_protected_sink_with_logging_off() {
    struct Buffer(std::sync::mpsc::Sender<Vec<u8>>);
    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .send(bytes.to_vec())
                .expect("buffer receiver is held");
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let (sink, mut worker) = crate::sink::sink_to_writer(Buffer(tx));
    let mut log = sink.writer(crate::sink::Stream::Protected);
    let subscriber = granary_client::closed_subscriber(
        granary_client::LogFormat::Text,
        tracing_subscriber::EnvFilter::new("off"),
        sink.clone(),
    );
    tracing::subscriber::with_default(subscriber, || {
        emit_breakage_banner("follow-symlink", &mut log);
    });
    // Observe delivery with the writer still alive and without a flush.
    let delivered = rx.recv_timeout(std::time::Duration::from_secs(2));
    worker.close();
    assert_eq!(
        delivered.as_deref(),
        Ok(b"BREAKAGE ACTIVE: follow-symlink\n".as_slice()),
        "the banner must reach the protected sink even with logging off"
    );
}

#[test]
fn parse_mount_wrong_positional_count_refused() {
    let err = parse_mount(&[osstr("only-one")]).expect_err("one positional must be refused");
    assert!(err.contains("expected 2 positional"), "got: {err}");
}

// --------------------------------------------- Step 1: parse_umount

#[test]
fn parse_umount_happy_path() {
    let parsed = parse_umount(&[osstr("/mnt")]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(parsed, PathBuf::from("/mnt"));
}

#[test]
fn parse_umount_refuses_any_flag() {
    let err = parse_umount(&[osstr("/mnt"), osstr("--force")]).expect_err("umount takes no flags");
    assert!(err.contains("--force"), "got: {err}");
}

#[test]
fn parse_umount_refuses_wrong_positional_count() {
    let err = parse_umount(&[]).expect_err("zero positionals must be refused");
    assert!(err.contains("expected 1 positional"), "got: {err}");
}

// ---------------------------------------------- Step 2: argv[0] dispatch

#[test]
fn invoked_as_mount_gran_matches_the_file_name_only() {
    assert!(invoked_as_mount_gran(OsStr::new("/sbin/mount.gran")));
    assert!(invoked_as_mount_gran(OsStr::new("mount.gran")));
    assert!(invoked_as_mount_gran(OsStr::new("./mount.gran")));
    assert!(!invoked_as_mount_gran(OsStr::new("/usr/local/bin/gran")));
    assert!(!invoked_as_mount_gran(OsStr::new("mount.gran2")));
    assert!(!invoked_as_mount_gran(OsStr::new("gmount.gran/gran")));
}

#[test]
fn parse_mount_gran_argv_parses_device_dir_and_repeated_o() {
    let args: Vec<OsString> = [
        "vol",
        "/mnt",
        "-o",
        "root_key=ed25519:aa,endpoint=https://h",
        "-o",
        "allow_other,pin=sha256/xx",
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let parsed = parse_mount_gran_argv(&args).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(parsed.device, osstr("vol"));
    assert_eq!(parsed.dir, osstr("/mnt"));
    assert_eq!(
        parsed.options,
        vec![
            ("root_key".to_owned(), Some("ed25519:aa".to_owned())),
            ("endpoint".to_owned(), Some("https://h".to_owned())),
            ("allow_other".to_owned(), None),
            ("pin".to_owned(), Some("sha256/xx".to_owned())),
        ],
        "two -o occurrences must ACCUMULATE, matching mount(8) itself"
    );
}

#[test]
fn parse_mount_gran_argv_dangling_o_refused() {
    let err = parse_mount_gran_argv(&[osstr("vol"), osstr("/mnt"), osstr("-o")])
        .expect_err("a dangling -o must be refused");
    assert!(err.contains("-o needs a value"), "got: {err}");
}

/// The translation itself, checked field-by-field against a native
/// invocation carrying the equivalent flags — the property under
/// test is that the two produce the SAME `MountArgs`, not merely
/// that `parse_mount_gran` returns `Ok`.
#[test]
fn parse_mount_gran_translates_the_o_list_to_native_flags() {
    let key = root_key_str();
    let native_args: Vec<OsString> = [
        "vol",
        "/mnt",
        "--endpoint",
        "https://h",
        "--pin",
        &a_pin(),
        "--root-key",
        &key,
        "--seq",
        "9",
        "--uid",
        "7",
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let native = parse_mount(&native_args).unwrap_or_else(|e| panic!("{e}"));

    let mount_gran_args: Vec<OsString> = [
        "vol",
        "/mnt",
        "-o",
        &format!(
            "endpoint=https://h,pin={},root_key={key},seq=9,uid=7,foreground",
            a_pin()
        ),
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let translated = parse_mount_gran(&mount_gran_args).unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(translated.explicit().volume, native.explicit().volume);
    assert_eq!(
        translated.explicit().mountpoint,
        native.explicit().mountpoint
    );
    assert_eq!(translated.explicit().endpoint, native.explicit().endpoint);
    assert_eq!(translated.explicit().tls_pins, native.explicit().tls_pins);
    assert_eq!(translated.explicit().root_key, native.explicit().root_key);
    assert_eq!(translated.seq, native.seq);
    assert_eq!(translated.uid, native.uid);
    assert_eq!(translated.no_manifest_prefetch, native.no_manifest_prefetch);
    // Neither invocation here arms `breakage`: the native one omits
    // `--breakage`, and the `-o breakage=` vocabulary was
    // REVERTED — see `parse_mount_gran`'s own doc. The
    // equivalence this test proves must hold on the new field too:
    // both are unarmed, and it is `mount_attempt_with_credentials`,
    // not either parser, that refuses that later.
    #[cfg(feature = "conformance-breakage")]
    {
        assert_eq!(native.breakage, None);
        assert_eq!(translated.breakage, None);
    }
}

#[test]
fn parse_mount_gran_valueless_o_options_translate() {
    let key = root_key_str();
    let args: Vec<OsString> = [
        "vol",
        "/mnt",
        "-o",
        &format!(
            "endpoint=https://h,pin={},root_key={key},allow_other,foreground,reset_floor,force",
            a_pin()
        ),
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let parsed = parse_mount_gran(&args).unwrap_or_else(|e| panic!("{e}"));
    assert!(parsed.allow_other);
    assert!(!parsed.mount_gran_missing_foreground);
    assert!(parsed.reset_floor);
    assert!(parsed.force);
}

/// A machine-wide entry point requires `--root-key`. This
/// is the property [`parse_mount`] does NOT enforce on its own —
/// `--trust-server` alone is a perfectly valid native mount — so the
/// refusal has to be proven at the `mount.gran` layer specifically.
#[test]
fn parse_mount_gran_refuses_trust_server() {
    let args: Vec<OsString> = [
        "vol",
        "/mnt",
        "-o",
        &format!("endpoint=https://h,pin={},trust_server", a_pin()),
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let err = parse_mount_gran(&args).expect_err("mount.gran must refuse --trust-server");
    assert!(
        err.contains("--trust-server") && err.contains("--root-key"),
        "got: {err}"
    );
}

#[test]
fn parse_mount_gran_refuses_manifest_root() {
    let id = GrainId::of(b"parse-mount-gran-refuses-manifest-root");
    let args: Vec<OsString> = [
        "vol",
        "/mnt",
        "-o",
        &format!("endpoint=https://h,pin={},manifest_root={id}", a_pin()),
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let err = parse_mount_gran(&args).expect_err("mount.gran must refuse --manifest-root");
    assert!(
        err.contains("--manifest-root") && err.contains("--root-key"),
        "got: {err}"
    );
}

#[test]
fn parse_mount_gran_accepts_root_key() {
    let key = root_key_str();
    let args: Vec<OsString> = [
        "vol",
        "/mnt",
        "-o",
        &format!("endpoint=https://h,pin={},root_key={key}", a_pin()),
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let parsed = parse_mount_gran(&args).unwrap_or_else(|e| panic!("{e}"));
    assert!(parsed.explicit().root_key.is_some());
}

#[test]
fn parse_mount_gran_unknown_o_key_refused() {
    let args: Vec<OsString> = ["vol", "/mnt", "-o", "not_a_real_option=x"]
        .iter()
        .map(|s| osstr(s))
        .collect();
    let err = parse_mount_gran(&args).expect_err("an unknown -o key must be refused");
    assert!(err.contains("not_a_real_option"), "got: {err}");
}

/// The rule "do not re-add the `-o breakage=`
/// vocabulary" was prose with no gate — a
/// re-added arm would pass 804/804, because the equivalence test
/// pins `breakage: None` on both sides without ever SUPPLYING the
/// option. This test does supply it, on BOTH builds (not cfg'd to
/// the feature at all, deliberately: the refusal reason differs —
/// feature-off, `granary_fuse::Breakage` does not exist so the key
/// can only ever be unknown; feature-on, the key must STILL be
/// unknown even though the TYPE exists, because the one and
/// only arming vocabulary is `gran mount --breakage <name>`, never
/// an `-o` option a real fstab line could reach unsupervised — see
/// `mount_attempt_with_credentials`'s own doc on why that path was
/// rejected).
#[test]
fn parse_mount_gran_never_accepts_a_breakage_o_key() {
    // An OTHERWISE-VALID invocation (root_key + endpoint + pin) so
    // that a re-added vocabulary would flip this to Ok — not to a
    // DIFFERENT Err (e.g. a missing --pin) that could pass this
    // test's own assertion for the wrong reason.
    let key = root_key_str();
    let args: Vec<OsString> = [
        "vol",
        "/mnt",
        "-o",
        &format!(
            "endpoint=https://h,pin={},root_key={key},breakage=truncate-read",
            a_pin()
        ),
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let err = parse_mount_gran(&args)
        .expect_err("mount.gran must refuse a breakage= option on every build");
    // The refusal must identify the rejected `-o` key: a
    // bare `err.contains("breakage")` passes for the WRONG reason
    // on a feature-OFF build if the vocabulary were ever re-added —
    // a re-added `-o breakage=` arm that translates to `--breakage`
    // would make `parse_mount` answer `unknown flag --breakage`,
    // which ALSO contains "breakage", so the substring check cannot
    // tell "mount.gran refused the -o KEY" apart from "mount.gran
    // accepted the key and parse_mount refused the translated FLAG
    // instead" — the exact failure mode this test exists to catch.
    // Assert the SHAPE `parse_mount_gran` itself produces for an
    // unknown `-o` option instead (`(other, _) => Err(format!(
    // "mount.gran: unknown -o option {other}"))`), which the two
    // failure modes cannot both produce.
    assert_eq!(
        err, "mount.gran: unknown -o option breakage",
        "the refusal must be mount.gran's OWN \"unknown -o option\" shape, not merely \
         contain the word \"breakage\" somewhere (which a re-added vocabulary that \
         translates to --breakage would ALSO produce, via parse_mount's \"unknown flag\" \
         message, on a feature-off build) — got: {err}"
    );
}

#[test]
fn parse_mount_gran_ro_with_value_reports_that_ro_takes_no_value() {
    let args: Vec<OsString> = ["vol", "/mnt", "-o", "ro=1"]
        .iter()
        .map(|s| osstr(s))
        .collect();
    assert_eq!(
        parse_mount_gran(&args).expect_err("ro takes no value"),
        "mount.gran: -o ro takes no value"
    );
}

/// Generic default options preserve the helper's read-only mode.
#[test]
fn parse_mount_gran_generic_defaults_keep_mount_read_only() {
    let control = parse_mount_gran(&fixed_mount_gran_argv(&["ro"])).unwrap();
    assert!(!control.explicit().writable);

    assert_eq!(
        [&["rw"][..], &["defaults"], &["rw", "defaults"]].map(|options| {
            parse_mount_gran(&fixed_mount_gran_argv(options)).map(|args| args.explicit().writable)
        }),
        [Ok(false), Ok(false), Ok(false)]
    );
    assert_eq!(
        ["_netdev", "nofail", "nosuid", "nodev"].map(|option| {
            parse_mount_gran(&fixed_mount_gran_argv(&[option]))
                .map(|args| (args.explicit().writable, args.mount_gran_rw))
        }),
        [const { Ok((false, false)) }; 4]
    );
    for option in ["noexec", "noatime", "user", "x-systemd.automount"] {
        assert_eq!(
            parse_mount_gran(&fixed_mount_gran_argv(&[option])).unwrap_err(),
            format!("mount.gran: unknown -o option {option}")
        );
    }
}

/// The helper names each malformed value shape in its refusal.
#[test]
fn parse_mount_gran_value_shape_mismatches_are_named() {
    // A valueless option given a value.
    let args: Vec<OsString> = ["vol", "/mnt", "-o", "allow_other=yes"]
        .iter()
        .map(|s| osstr(s))
        .collect();
    let err = parse_mount_gran(&args).expect_err("allow_other takes no value");
    assert!(
        err.contains("allow_other") && err.contains("no value"),
        "got: {err}"
    );

    // A value-required option given none.
    let args: Vec<OsString> = ["vol", "/mnt", "-o", "endpoint"]
        .iter()
        .map(|s| osstr(s))
        .collect();
    let err = parse_mount_gran(&args).expect_err("endpoint needs a value");
    assert!(
        err.contains("endpoint") && err.contains("needs a value"),
        "got: {err}"
    );

    for option in ["rw", "defaults", "_netdev", "nofail", "nosuid", "nodev"] {
        let value = format!("{option}=1");
        assert_eq!(
            parse_mount_gran(&fixed_mount_gran_argv(&[&value])).unwrap_err(),
            format!("mount.gran: -o {option} takes no value")
        );
    }
}

// -------------------------------------------------- Step 3: pre-flight

/// A fixture matching every other scratch-dir test in this file:
/// pid + a per-process counter, so two tests in one binary never
/// collide.
pub(crate) struct MountScratchDir(pub(crate) PathBuf);
impl MountScratchDir {
    pub(crate) fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        // Matches this file's own `ScratchDir::new` precedent exactly:
        // the wholesale `mod tests` licence above covers the FS rows
        // (create_dir_all below), but `std::process::id` is a
        // DIFFERENT, non-fs row of the same lint (ambient process input)
        // and needs its own narrow reason rather than riding on the
        // fs-labelled wholesale one.
        #[expect(
            clippy::disallowed_methods,
            reason = "the lint row this licenses bans `std::process::id` as AMBIENT INPUT, because \
                      the preimage of a hashed or signed value must take a `WriterIdentity` \
                      instead. Here it is a SCRATCH-DIRECTORY NAME and nothing else \
                      (`granary-mount-preflight-test-<pid>-<counter>` under the temp dir, \
                      created and removed by this fixture); the counter beside it is \
                      per-process, so without the pid two concurrent test runs would generate \
                      the same name and share one directory. It reaches no hashed or signed \
                      value, and nothing under test reads it"
        )]
        let dir = std::env::temp_dir().join(format!(
            "granary-mount-preflight-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        Self(dir)
    }
}
impl Drop for MountScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The pre-flight's error contract, pinned directly: EACH refusal names the
/// condition it found, in words an operator can act on, and every
/// variant is exercised here — including `AlreadyMounted`, which no
/// OTHER test on this box constructs (its only production producer,
/// `refuse_if_already_mounted`'s Linux arm, does not compile here).
#[test]
fn mount_preflight_error_display_names_every_condition() {
    let p = PathBuf::from("/mnt/x");
    let cases: Vec<(MountPreflightError, &str)> = vec![
        (
            MountPreflightError::NotFound(p.clone()),
            "no such directory",
        ),
        (
            MountPreflightError::NotADirectory(p.clone()),
            "not a directory",
        ),
        (MountPreflightError::Symlink(p.clone()), "symlink"),
        (
            MountPreflightError::AlreadyMounted(p.clone()),
            "already a mount point",
        ),
        (MountPreflightError::NotEmpty(p.clone()), "not empty"),
        (
            MountPreflightError::MountCheckUnsupported { os: "plan9" },
            "plan9",
        ),
        (
            MountPreflightError::Io {
                path: p.clone(),
                detail: "boom".to_owned(),
            },
            "boom",
        ),
    ];
    for (err, needle) in cases {
        let rendered = err.to_string();
        assert!(
            rendered.contains(needle),
            "expected {rendered:?} to contain {needle:?}"
        );
    }
    assert_eq!(
        MountPreflightError::RootNestsWithMountpoint {
            flag: "--cache-dir",
            root: p.join("cache\nnext"),
            mountpoint: p.clone(),
        }
        .to_string(),
        "cache directory (--cache-dir or -o cache_dir=...) '/mnt/x/cache\\nnext' resolves to \
         a path that overlaps mountpoint '/mnt/x'. Use another mountpoint to keep using this \
         directory. Or choose a directory that does not overlap the mountpoint (a new cache \
         starts without saved minimum versions)"
    );
    assert_eq!(
        MountPreflightError::RootNestsWithMountpoint {
            flag: "--store-dir",
            root: p.clone(),
            mountpoint: p.join("mount\nnext"),
        }
        .to_string(),
        "store directory (--store-dir) '/mnt/x' resolves to a path that overlaps mountpoint \
         '/mnt/x/mount\\nnext'. Use another mountpoint to keep using this directory. Or choose \
         a directory that does not overlap the mountpoint (a new store leaves unpublished \
         changes in the old store)"
    );
    assert_eq!(
        MountPreflightError::RootResolutionFailed {
            flag: "--cache-dir",
            root: PathBuf::from("cache"),
            mountpoint: p.clone(),
            source: std::io::Error::other("boom\nnext"),
        }
        .to_string(),
        "cannot resolve cache directory (--cache-dir or -o cache_dir=...) 'cache' (boom\\nnext). \
         Correct the path. If you use another directory, a new cache starts without saved \
         minimum versions"
    );
    assert_eq!(
        MountPreflightError::RootResolutionFailed {
            flag: "--store-dir",
            root: PathBuf::from("store"),
            mountpoint: p.join("mount\nnext"),
            source: std::io::Error::other("boom"),
        }
        .to_string(),
        "cannot resolve store directory (--store-dir) 'store' (boom). Correct the path. \
         If you use another directory, a new store leaves unpublished changes in the old store"
    );
}

#[test]
fn mount_preflight_refuses_a_missing_mountpoint() {
    let dir = MountScratchDir::new();
    let missing = dir.0.join("nope");
    let err = mount_preflight(&missing, false, || None, None, MountpointPreflight::Resolve)
        .expect_err("a missing path must be refused");
    assert!(matches!(err, MountPreflightError::NotFound(p) if p == missing));
}

#[test]
fn mount_preflight_refuses_a_plain_file() {
    let dir = MountScratchDir::new();
    let file = dir.0.join("plain");
    std::fs::write(&file, b"x").unwrap_or_else(|e| panic!("{e}"));
    let err = mount_preflight(&file, false, || None, None, MountpointPreflight::Resolve)
        .expect_err("a non-directory must be refused");
    assert!(matches!(err, MountPreflightError::NotADirectory(p) if p == file));
}

#[test]
fn mount_preflight_refuses_a_symlinked_mountpoint() {
    let dir = MountScratchDir::new();
    let target = dir.0.join("real");
    std::fs::create_dir_all(&target).unwrap_or_else(|e| panic!("{e}"));
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap_or_else(|e| panic!("{e}"));
    for suffix in ["", "/", "/."] {
        let spelled = PathBuf::from(format!("{}{suffix}", link.display()));
        let err = mount_preflight(&spelled, false, || None, None, MountpointPreflight::Resolve)
            .expect_err("a symlink must be refused");
        assert!(
            matches!(err, MountPreflightError::Symlink(p) if p == spelled),
            "symlink spelling {spelled:?} must have its own refusal"
        );
    }
}

#[test]
fn mount_preflight_names_the_platform_when_the_mount_check_is_unsupported() {
    // An existing directory lets preflight reach the platform-specific mount check.
    let dir = MountScratchDir::new();
    let err = mount_preflight(&dir.0, false, || None, None, MountpointPreflight::Resolve);
    if cfg!(target_os = "linux") {
        // Linux implements the mount check, so it cannot report this refusal.
        return;
    }
    match err {
        Err(MountPreflightError::MountCheckUnsupported { os }) => {
            assert_eq!(os, std::env::consts::OS);
        }
        other => panic!("expected MountCheckUnsupported, got {other:?}"),
    }
}

// refuse_if_nonempty is exercised directly, decoupled from the
// platform gate above (which refuses before ever reaching it on
// this box).
#[test]
fn first_entry_verdict_separates_an_io_error_from_a_non_empty_directory() {
    let path = Path::new("/mnt/probe");
    assert!(first_entry_verdict::<()>(None, path).is_ok());
    assert!(matches!(
        first_entry_verdict(Some(Ok(())), path),
        Err(MountPreflightError::NotEmpty(p)) if p == path
    ));
    // A failed enumeration must report `Io`, so it cannot be mistaken
    // for a completed emptiness check.
    let failed = first_entry_verdict::<()>(
        Some(Err(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        ))),
        path,
    );
    assert!(
        matches!(&failed, Err(MountPreflightError::Io { path: p, .. }) if p == path),
        "a failed enumeration must be an Io refusal naming the real condition, \
         never NotEmpty: {failed:?}"
    );
}

#[test]
fn refuse_if_nonempty_accepts_an_empty_directory() {
    let dir = MountScratchDir::new();
    refuse_if_nonempty(&dir.0).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn refuse_if_nonempty_refuses_a_directory_with_one_entry() {
    let dir = MountScratchDir::new();
    std::fs::write(dir.0.join("leftover"), b"x").unwrap_or_else(|e| panic!("{e}"));
    let err = refuse_if_nonempty(&dir.0).expect_err("a non-empty directory must be refused");
    assert!(matches!(err, MountPreflightError::NotEmpty(p) if p == dir.0));
}

// ------------------------------------- `gran umount` (Step 7)

/// A real, existing directory resolves — the ordinary
/// case this function exists to feed `findmnt`'s own absolute TARGET
/// column.
#[test]
fn resolve_for_verification_succeeds_on_a_real_directory() {
    let dir = MountScratchDir::new();
    let resolved = resolve_for_verification(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    assert!(resolved.is_absolute());
}

/// Resolution must fail closed even when only the parent is resolved:
/// a path whose PARENT cannot be resolved is a REFUSAL, never a
/// silent fallback to the argument as given. This test puts the
/// missing component in the parent, which is the part being resolved.
#[test]
fn resolve_for_verification_refuses_rather_than_falling_back() {
    let dir = MountScratchDir::new();
    let missing_parent = dir.0.join("does-not-exist").join("mountpoint");
    let err = resolve_for_verification(&missing_parent).expect_err(
        "a path whose parent cannot be canonicalized must be refused, not silently kept",
    );
    assert!(err.message.contains("could not resolve"));
    assert_eq!(
        err.class,
        granary_client::FailureClass::Io,
        "verification refusal class: resolution failure"
    );
}

/// A path that names no mountpoint is a policy refusal, not an I/O failure.
#[test]
fn resolve_for_verification_classifies_a_root_as_refused() {
    let err = resolve_for_verification(Path::new("/"))
        .expect_err("a filesystem root does not name a mountpoint");
    assert_eq!(
        err.class,
        granary_client::FailureClass::Refused,
        "verification refusal class: no mountpoint"
    );
}

/// The mountpoint's FINAL
/// component must be taken LITERALLY, never dereferenced through —
/// `granary-fuse/src/unmount.rs`'s own doc names exactly why
/// (dereferencing a live FUSE mountpoint crosses into the mounted
/// filesystem, which may be wedged: `ENOTCONN` on an aborted mount,
/// a HANG on an unanswered one). A symlink at the final component is
/// the portable, observable stand-in here for "a wedged mount would
/// otherwise be touched": if this function dereferenced it (the
/// prior, whole-target-`canonicalize` version did), the result would
/// be the symlink's TARGET directory; taking it literally, the
/// result is the symlink's own name, joined onto its (real,
/// canonicalized) parent.
#[test]
fn resolve_for_verification_does_not_dereference_the_final_component() {
    let dir = MountScratchDir::new();
    let real_target = dir.0.join("real-target");
    std::fs::create_dir_all(&real_target).unwrap_or_else(|e| panic!("{e}"));
    let link = dir.0.join("mnt-link");
    std::os::unix::fs::symlink(&real_target, &link).unwrap_or_else(|e| panic!("{e}"));

    let resolved = resolve_for_verification(&link).unwrap_or_else(|e| panic!("{e}"));

    let canonical_dir = std::fs::canonicalize(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        resolved,
        canonical_dir.join("mnt-link"),
        "the final component must be taken literally (never dereferenced) — resolving it \
         would canonicalize the whole target, which is forbidden because it can \
         cross into a wedged mount"
    );
}

/// The detach fallback must work for a mount made through a
/// symlinked ANCESTOR (not the final component, which the test above
/// already pins) — `gran mount /tmp/link/x` where `/tmp/link ->
/// /real`. `detach_unmount`'s own `resolve_target` (granary-fuse)
/// canonicalizes the parent and refuses when it disagrees with the
/// LEXICAL parent (`UnmountError::ParentNotCanonical`); handing it
/// the raw, symlink-through mountpoint would hit that refusal
/// precisely in the case the EBUSY fallback exists for.
/// `detach_target_for` must hand back the CANONICAL form instead, so
/// `resolve_target`'s own check is trivially satisfied (a canonical
/// path's parent already equals its own canonicalization).
///
/// EXECUTED mutation: capturing the raw mountpoint again (no
/// `resolve_for_verification` call) leaves this red — see the
/// session report for the quoted run.
#[test]
fn detach_target_for_resolves_through_a_symlinked_ancestor() {
    let dir = MountScratchDir::new();
    let real_target = dir.0.join("real-target");
    std::fs::create_dir_all(&real_target).unwrap_or_else(|e| panic!("{e}"));
    let link = dir.0.join("mnt-link");
    std::os::unix::fs::symlink(&real_target, &link).unwrap_or_else(|e| panic!("{e}"));
    let mountpoint = link.join("x");

    let target = detach_target_for(&mountpoint);

    let canonical_real_target =
        std::fs::canonicalize(&real_target).unwrap_or_else(|e| panic!("{e}"));
    match target {
        DetachTarget::Resolved(resolved) => assert_eq!(
            resolved,
            canonical_real_target.join("x"),
            "the detach closure must receive the CANONICAL-PARENT form, exactly what \
             resolve_target (granary-fuse) accepts — the raw, symlink-through path is what \
             ParentNotCanonical refuses"
        ),
        DetachTarget::Unavailable(msg) => {
            panic!("a symlinked ancestor must resolve, not report unavailable: {msg}")
        }
    }
}

/// The failure case: what `detach_target_for`
/// hands back when `resolve_for_verification` refuses — the same
/// message that `run_fuse_daemon` must both
/// `tracing::warn!` at startup and return from the detach closure at
/// shutdown (see `detach_target_for`'s own doc). Pinned directly, on
/// the same missing-parent case
/// `resolve_for_verification_refuses_rather_than_falling_back` above
/// already proves `resolve_for_verification` itself refuses on.
#[test]
fn detach_target_for_is_unavailable_when_resolve_for_verification_refuses() {
    let dir = MountScratchDir::new();
    let missing_parent = dir.0.join("does-not-exist").join("mountpoint");
    match detach_target_for(&missing_parent) {
        DetachTarget::Unavailable(why) => {
            assert!(
                why.message.contains("lazy-detach fallback is unavailable"),
                "the message an operator sees (and the shutdown path reports) must name WHAT is \
                 unavailable, not fail silently: {}",
                why.message
            );
            assert_eq!(
                why.class,
                granary_client::FailureClass::Io,
                "the class comes from the resolution failure, not a fixed value"
            );
        }
        DetachTarget::Resolved(p) => panic!(
            "a path whose parent cannot be canonicalized must be Unavailable, never \
             Resolved: {p:?}"
        ),
    }
}

#[test]
fn umount_preflight_verdict_authorizes_all_gran() {
    assert!(umount_preflight_verdict(Ok(TargetRows::AllGran)).is_ok());
}

/// The pre-check refuses an absent mount before `detach_unmount` can run.
#[test]
fn umount_preflight_verdict_refuses_absent() {
    let err = umount_preflight_verdict(Ok(TargetRows::Absent))
        .expect_err("a target that is not a GranaryFS mount must be refused");
    assert!(err.contains("not a GranaryFS mount"));
}

/// BOTH `Mixed` shapes must be refused —
/// `umount2` detaches the TOPMOST mount regardless of whether a
/// `GranaryFS` mount is anywhere else in the stack — with the refusal's
/// OWN message asserted, not just `is_err()`: it must name that the
/// target carries a mount that is not `GranaryFS`'s and that `umount2`
/// detaches the topmost one.
#[test]
fn umount_preflight_verdict_refuses_mixed_naming_the_condition() {
    for mixed in [
        TargetRows::Mixed { any_gran: true },
        TargetRows::Mixed { any_gran: false },
    ] {
        let err = umount_preflight_verdict(Ok(mixed))
            .expect_err("an over-mounted target must be refused, regardless of any_gran");
        assert_eq!(
            err,
            "refusing: the target carries a mount that is not GranaryFS's, and umount2 detaches \
             only the TOPMOST mount at a path — this command will not detach a mount it cannot \
             attest is GranaryFS's own"
        );
    }
}

/// The "could not verify" shape must ALSO refuse — treating an
/// inconclusive pre-check as permission to proceed would reopen
/// the path that lets `detach_unmount` run without verification.
#[test]
fn umount_preflight_verdict_refuses_err() {
    let err = umount_preflight_verdict(Err(std::io::Error::other("boom")))
        .expect_err("an inconclusive pre-check must be refused, never treated as permission");
    assert_eq!(
        err,
        "could not verify it is a GranaryFS mount before detaching (boom) — refusing rather than guessing"
    );
}

#[test]
fn umount_postcheck_verdict_maps_every_target_rows_variant() {
    for (rows, still_mounted) in [
        (TargetRows::AllGran, true),
        (TargetRows::Mixed { any_gran: true }, true),
        (TargetRows::Mixed { any_gran: false }, false),
        (TargetRows::Absent, false),
    ] {
        let verdict = umount_postcheck_verdict(rows);
        assert_eq!(
            verdict.is_err(),
            still_mounted,
            "{rows:?} must {} a GranaryFS mount still present",
            if still_mounted {
                "report"
            } else {
                "not report"
            }
        );
        if let Err(why) = verdict {
            assert!(
                why.contains("still mounted"),
                "the message must name the condition, not leave it to the exit code: {why}"
            );
        }
    }
}

/// The pre-flight and the post-check must DISAGREE on `AllGran`: the
/// pre-flight authorizes it (this is unambiguously `GranaryFS`'s mount, so
/// detach it) and the post-check refuses it (`GranaryFS`'s mount is still
/// here after the detach, so the detach failed). A refactor that
/// unified the two into one predicate would be silent without this.
#[test]
fn the_preflight_authorizes_all_gran_and_the_postcheck_refuses_it() {
    assert!(umount_preflight_verdict(Ok(TargetRows::AllGran)).is_ok());
    assert!(umount_postcheck_verdict(TargetRows::AllGran).is_err());
}

/// On every non-Linux platform, `gran umount` is a NAMED refusal —
/// never a silent no-op, and never an attempt that quietly does
/// nothing. Runs for real on THIS box (macOS), unlike the Linux
/// half of this verb, which only CI can exercise.
///
/// The exit-code assertion alone
/// was EXECUTED to stay green after deleting the `eprintln!` that
/// makes this refusal NAMED rather than silent — the "NAMED, never
/// silent" half of this very test's own name and doc was unasserted.
/// `cmd_umount`'s `err` sink (see its own doc) is what makes the
/// message itself assertable here, without capturing real process
/// stderr.
#[test]
fn cmd_umount_is_a_named_refusal_off_linux() {
    if cfg!(target_os = "linux") {
        return;
    }
    let dir = MountScratchDir::new();
    let mut err = Vec::new();
    let code = cmd_umount(&dir.0, &mut err);
    assert_eq!(
        code,
        mount_exit_code(MountOutcome::RuntimeFailure),
        "gran umount off Linux must exit 1 (RuntimeFailure), never 0"
    );
    let message = String::from_utf8_lossy(&err);
    assert!(
        !message.is_empty(),
        "the refusal must be NAMED, never a silent no-op"
    );
    assert!(message.contains("not supported on"), "got: {message:?}");
}

/// `cmd_umount_with_credentials` must refuse a
/// set-ID invocation on EVERY platform — this check runs before the
/// `#[cfg(target_os = "linux")]` split, so it is asserted directly
/// here rather than only on the non-Linux arm like the test above.
/// The failure exit code alone is not decisive (it happens to match
/// the non-Linux "unsupported" refusal too), so the sink's own
/// MESSAGE is asserted to name the actual set-ID condition, proving
/// this is the NEW refusal firing and not some other one.
#[test]
fn cmd_umount_with_credentials_refuses_set_id_execution() {
    let dir = MountScratchDir::new();
    let mut err = Vec::new();
    let tainted = ProcessCredentials {
        ruid: 1_000,
        euid: 1_001,
        rgid: 2_000,
        egid: 2_000,
        set_id_tainted: false,
    };
    let code = cmd_umount_with_credentials(&dir.0, &tainted, &mut err);
    assert_eq!(
        code,
        mount_exit_code(MountOutcome::RuntimeFailure),
        "a set-ID gran umount invocation must fail, never proceed to detach_unmount"
    );
    let message = String::from_utf8_lossy(&err);
    assert!(
        message.contains("real uid 1000 differs from effective uid 1001"),
        "the sink must name the specific set-ID condition that fired: {message}"
    );
}

// ------------------------------------------ Step 4: the option set

/// granary-fuse's tests already pin every property this step's three
/// comments describe (`session_config`'s
/// `shipped_option_set_is_ro_nosuid_nodev_and_not_noexec` and
/// `acl_is_all_when_allow_other_and_owner_otherwise`, in
/// `granary-fuse/src/options/tests.rs`);
/// the parsing side's own change there is the explanatory comments
/// themselves, not new behaviour, so no new test is added in THIS
/// crate for it. Recorded here so a reader of this file's test list
/// is not left wondering where that coverage went.

// ------------------------------------------ Step 8: the exit-code mapping

#[test]
fn mount_exit_code_clean_is_zero() {
    assert_eq!(mount_exit_code(MountOutcome::Clean), ExitCode::from(0));
}

#[test]
fn mount_exit_code_runtime_failure_is_one() {
    assert_eq!(
        mount_exit_code(MountOutcome::RuntimeFailure),
        ExitCode::from(1)
    );
}

#[test]
fn mount_exit_code_usage_matches_usage_fn() {
    assert_eq!(
        mount_exit_code(MountOutcome::Usage),
        usage(
            format_args!("gran mount: invalid arguments"),
            "gran mount --help"
        )
    );
    assert_eq!(mount_exit_code(MountOutcome::Usage), ExitCode::from(2));
}

#[test]
fn mount_exit_code_cache_close_failed_is_distinct_from_the_other_three() {
    let cache_close = mount_exit_code(MountOutcome::CacheCloseFailed);
    assert_eq!(cache_close, ExitCode::from(3));
    assert_ne!(cache_close, mount_exit_code(MountOutcome::Clean));
    assert_ne!(cache_close, mount_exit_code(MountOutcome::RuntimeFailure));
    assert_ne!(cache_close, mount_exit_code(MountOutcome::Usage));
}

// --------------------------------- the shutdown coordinator (Step 7)

/// A report with `outcome`, as the shutdown thread or the handle answers it.
fn report_of(outcome: granary_client::ShutdownOutcome) -> granary_client::ShutdownReport {
    granary_client::ShutdownReport {
        outcome,
        cut: matches!(
            outcome,
            granary_client::ShutdownOutcome::Incomplete(granary_client::ShutdownCause::Deadline)
        )
        .then_some(granary_client::ShutdownCut::Bound),
        residue: None,
        elapsed_ms: 12,
    }
}

fn committed() -> granary_client::ShutdownReport {
    report_of(granary_client::ShutdownOutcome::Committed(7))
}

/// The exit table, read as its rows say, first match wins: 5 fenced, 4
/// stopped, then 1 for a failed or lost shutdown, an engine with no report,
/// a session that did not end clean or a daemon that gave up with the mount
/// listed or unverifiable, or an engine-less store left unflushed; then 3
/// for a cache that did not close or a daemon that gave up with the mount
/// gone; else 0.
fn exit_by_the_table(
    report: Option<granary_client::ShutdownReport>,
    engine: bool,
    session: &SessionVerdict,
    cache: Option<&Result<(), String>>,
) -> u8 {
    use granary_client::{ShutdownCause as C, ShutdownOutcome as O};
    match report.map(|report| report.outcome) {
        Some(O::Fenced) => return 5,
        Some(O::Incomplete(C::Deadline)) => return 4,
        Some(O::Incomplete(_)) => return 1,
        None if engine => return 1,
        _ => (),
    }
    let unflushed = matches!(cache, Some(Err(error)) if error.starts_with("WritableShutdownCoordinationFailed:"));
    let gone = matches!(session, SessionVerdict::NotJoined { listed: Ok(false) });
    let clean = matches!(
        session,
        SessionVerdict::Joined(granary_fuse::SessionEnd::Clean)
    );
    if unflushed || !(clean || gone) {
        1
    } else if gone || matches!(cache, Some(Err(_))) {
        3
    } else {
        0
    }
}

/// Every report a daemon can hold, with whether an engine was attached: a
/// read-only mount has neither.
fn table_reports() -> Vec<(Option<granary_client::ShutdownReport>, bool)> {
    use granary_client::{FailureClass, ShutdownCause as C, ShutdownCut, ShutdownOutcome as O};
    let mut signal = report_of(O::Incomplete(C::Deadline));
    signal.cut = Some(ShutdownCut::Signal);
    vec![
        (None, false),
        (None, true),
        (Some(committed()), true),
        (Some(report_of(O::Clean)), true),
        (Some(report_of(O::Incomplete(C::Deadline))), true),
        (Some(signal), true),
        (
            Some(report_of(O::Incomplete(C::Failed(
                FailureClass::Unavailable,
            )))),
            true,
        ),
        (Some(report_of(O::Incomplete(C::Internal))), true),
        (Some(report_of(O::Fenced)), true),
    ]
}

/// Every session verdict, built fresh: an `io::Error` is not `Clone`.
fn table_sessions() -> Vec<fn() -> SessionVerdict> {
    use granary_fuse::SessionEnd as E;
    vec![
        || SessionVerdict::Joined(E::Clean),
        || SessionVerdict::Joined(E::Forced),
        || SessionVerdict::Joined(E::Survived),
        || {
            SessionVerdict::Joined(E::UnmountFailed(std::io::Error::from_raw_os_error(
                libc::EBUSY,
            )))
        },
        || {
            SessionVerdict::Joined(E::Failed(std::io::Error::from_raw_os_error(
                libc::ECONNABORTED,
            )))
        },
        || SessionVerdict::Joined(E::Unverified(std::io::Error::other("mountinfo"))),
        || SessionVerdict::Panicked,
        || SessionVerdict::Refused,
        || SessionVerdict::NotJoined { listed: Ok(false) },
        || SessionVerdict::NotJoined { listed: Ok(true) },
        || SessionVerdict::NotJoined {
            listed: Err(std::io::Error::other("mountinfo")),
        },
    ]
}

/// The lock of a mount is free only once nothing can serve that mount.
#[test]
fn only_a_clean_end_of_the_session_frees_what_the_daemon_holds() {
    let freed_after = |session: &SessionVerdict| {
        let held = std::sync::Arc::new(());
        let seen = std::sync::Arc::downgrade(&held);
        release_after(ManuallyDrop::new(held), session);
        seen.upgrade().is_none()
    };
    let freed: Vec<bool> = table_sessions()
        .iter()
        .map(|session| freed_after(&session()))
        .collect();
    let (clean, rest) = freed.split_first().unwrap();
    assert!(*clean && rest.len() == 10 && !rest.contains(&true));

    // An unmount that was faster is a clean end, though `run` returns an error.
    // A panic in `run` itself is not, though the mount is gone too.
    let raced = || Ok(Err(std::io::Error::from_raw_os_error(libc::ECONNABORTED)));
    let panicked = || std::thread::spawn(|| panic!("run panicked")).join();
    let mut cases = 0;
    for (joined, expected) in [
        (
            raced as fn() -> std::thread::Result<std::io::Result<()>>,
            true,
        ),
        (panicked, false),
    ] {
        let session = session_verdict(false, false, Ok(()), Some(joined()), || Ok(false), || None);
        assert_eq!(
            freed_after(&session),
            expected,
            "{}",
            verdict_name(&session)
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

fn table_caches() -> Vec<Option<Result<(), String>>> {
    vec![
        None,
        Some(Ok(())),
        Some(Err("ENOSPC".to_owned())),
        Some(Err(
            "WritableShutdownCoordinationFailed: WritableRecoveryRequired; cache=closed".to_owned(),
        )),
        Some(Err(
            "WritableShutdownCoordinationFailed: WritableRecoveryRequired; cache=failed".to_owned(),
        )),
    ]
}

/// The daemon's exit over every report, session verdict and cache result
/// it can see, against the table read row by row, with the rows a script
/// depends on spelled out: 5 and 4 are distinct and outrank a failed
/// session, a released shutdown whose daemon gave up with the mount gone is
/// 3, a no-engine store left unflushed is 1, and an engine-less read-only
/// mount exits by its session and cache alone. A table that reported a
/// stopped shutdown as a failure, a fence as a stop, a failed session
/// above a kept store, or a daemon that gave up with the mount gone as a
/// failure, fails a spelled-out row.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one row holds the whole table's sweep and the rows a script depends on, \
              spelled out beside it"
)]
fn mount_shutdown_outcome_table() {
    use granary_client::{FailureClass, ShutdownCause as C, ShutdownCut, ShutdownOutcome as O};
    let code = |outcome: MountOutcome| match outcome {
        MountOutcome::Clean => 0,
        MountOutcome::RuntimeFailure => 1,
        MountOutcome::Usage => 2,
        MountOutcome::CacheCloseFailed => 3,
        MountOutcome::Stopped => 4,
        MountOutcome::Fenced => 5,
    };
    let mut cases = 0;
    for (report, engine) in table_reports() {
        for session in table_sessions() {
            for cache in table_caches() {
                let expected = exit_by_the_table(report, engine, &session(), cache.as_ref());
                assert_eq!(
                    code(mount_shutdown_outcome(
                        report,
                        engine,
                        &session(),
                        cache.clone()
                    )),
                    expected,
                    "report={report:?}, engine={engine}, session={:?}, cache={cache:?}",
                    session()
                );
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 9 * 11 * 5);
    let spelled: Vec<(&str, MountOutcome)> = vec![
        (
            "committed, joined clean, cache closed",
            mount_shutdown_outcome(
                Some(committed()),
                true,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
                Some(Ok(())),
            ),
        ),
        (
            "stopped, session panicked",
            mount_shutdown_outcome(
                Some(report_of(O::Incomplete(C::Deadline))),
                true,
                &SessionVerdict::Panicked,
                None,
            ),
        ),
        (
            "fenced, session survived",
            mount_shutdown_outcome(
                Some(report_of(O::Fenced)),
                true,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Survived),
                None,
            ),
        ),
        (
            "committed, not joined, mount gone",
            mount_shutdown_outcome(
                Some(committed()),
                true,
                &SessionVerdict::NotJoined { listed: Ok(false) },
                None,
            ),
        ),
        (
            "committed, not joined, mount listed",
            mount_shutdown_outcome(
                Some(committed()),
                true,
                &SessionVerdict::NotJoined { listed: Ok(true) },
                None,
            ),
        ),
        (
            "no engine, joined clean, store left unflushed",
            mount_shutdown_outcome(
                None,
                false,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
                Some(Err(
                    "WritableShutdownCoordinationFailed: WritableRecoveryRequired; cache=closed"
                        .to_owned(),
                )),
            ),
        ),
        (
            "read-only, joined clean, cache failed",
            mount_shutdown_outcome(
                None,
                false,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
                Some(Err("ENOSPC".to_owned())),
            ),
        ),
        (
            "an engine with no report",
            mount_shutdown_outcome(
                None,
                true,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
                Some(Ok(())),
            ),
        ),
    ];
    assert_eq!(
        spelled
            .into_iter()
            .map(|(row, outcome)| (row, code(outcome)))
            .collect::<Vec<_>>(),
        vec![
            ("committed, joined clean, cache closed", 0),
            ("stopped, session panicked", 4),
            ("fenced, session survived", 5),
            ("committed, not joined, mount gone", 3),
            ("committed, not joined, mount listed", 1),
            ("no engine, joined clean, store left unflushed", 1),
            ("read-only, joined clean, cache failed", 3),
            ("an engine with no report", 1),
        ]
    );
    let unread = || SessionVerdict::NotJoined {
        listed: Err(std::io::Error::other("mountinfo")),
    };
    let mut signal = report_of(O::Incomplete(C::Deadline));
    signal.cut = Some(ShutdownCut::Signal);
    let more: Vec<(&str, MountOutcome)> = vec![
        (
            "fenced, not joined, mountinfo unread",
            mount_shutdown_outcome(Some(report_of(O::Fenced)), true, &unread(), None),
        ),
        (
            "stopped, not joined, mountinfo unread",
            mount_shutdown_outcome(
                Some(report_of(O::Incomplete(C::Deadline))),
                true,
                &unread(),
                None,
            ),
        ),
        (
            "stopped by a signal, joined clean, cache failed",
            mount_shutdown_outcome(
                Some(signal),
                true,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
                Some(Err("ENOSPC".to_owned())),
            ),
        ),
        (
            "clean, not joined, mountinfo unread",
            mount_shutdown_outcome(Some(report_of(O::Clean)), true, &unread(), None),
        ),
        (
            "committed, joined unverified",
            mount_shutdown_outcome(
                Some(committed()),
                true,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Unverified(
                    std::io::Error::other("mountinfo"),
                )),
                Some(Ok(())),
            ),
        ),
        (
            "committed, joined clean, cache failed",
            mount_shutdown_outcome(
                Some(committed()),
                true,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
                Some(Err("ENOSPC".to_owned())),
            ),
        ),
        (
            "failed step, joined clean, cache closed",
            mount_shutdown_outcome(
                Some(report_of(O::Incomplete(C::Failed(
                    FailureClass::Unavailable,
                )))),
                true,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
                Some(Ok(())),
            ),
        ),
        (
            "lost sequence, not joined, mount gone",
            mount_shutdown_outcome(
                Some(report_of(O::Incomplete(C::Internal))),
                true,
                &SessionVerdict::NotJoined { listed: Ok(false) },
                None,
            ),
        ),
        (
            "read-only, not joined, mount listed",
            mount_shutdown_outcome(
                None,
                false,
                &SessionVerdict::NotJoined { listed: Ok(true) },
                None,
            ),
        ),
        (
            "read-only, not joined, mount gone",
            mount_shutdown_outcome(
                None,
                false,
                &SessionVerdict::NotJoined { listed: Ok(false) },
                None,
            ),
        ),
        (
            "read-only, joined clean, cache closed",
            mount_shutdown_outcome(
                None,
                false,
                &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
                Some(Ok(())),
            ),
        ),
    ];
    assert_eq!(
        more.into_iter()
            .map(|(row, outcome)| (row, code(outcome)))
            .collect::<Vec<_>>(),
        vec![
            ("fenced, not joined, mountinfo unread", 5),
            ("stopped, not joined, mountinfo unread", 4),
            ("stopped by a signal, joined clean, cache failed", 4),
            ("clean, not joined, mountinfo unread", 1),
            ("committed, joined unverified", 1),
            ("committed, joined clean, cache failed", 3),
            ("failed step, joined clean, cache closed", 1),
            ("lost sequence, not joined, mount gone", 1),
            ("read-only, not joined, mount listed", 1),
            ("read-only, not joined, mount gone", 3),
            ("read-only, joined clean, cache closed", 0),
        ],
        "the design's exit table, row by row"
    );
}

/// Collects the JSON records a closure emits, at debug and above.
#[derive(Clone, Default)]
struct EmittedEvents(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Write for EmittedEvents {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for EmittedEvents {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn emitted_records<R>(run: impl FnOnce() -> R) -> (R, Vec<String>) {
    let output = EmittedEvents::default();
    let subscriber = granary_client::closed_subscriber(
        granary_client::LogFormat::Json,
        tracing_subscriber::EnvFilter::new("debug"),
        output.clone(),
    );
    let result = tracing::subscriber::with_default(subscriber, run);
    let bytes = output
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let records = String::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    (result, records)
}

fn emitted_events<R>(run: impl FnOnce() -> R) -> (R, Vec<String>) {
    let (result, records) = emitted_records(run);
    let names = records
        .into_iter()
        .map(|line| {
            line.split_once("\"event\":\"")
                .and_then(|(_, rest)| rest.split('"').next())
                .unwrap_or(&line)
                .to_owned()
        })
        .collect();
    (result, names)
}

const RACE_EVENT: &str = "client.mount.session_aborted";
const ERROR_EVENT: &str = "client.mount.session_error";
const PANIC_EVENT: &str = "client.mount.session_panic";
const WORKER_PANIC_EVENT: &str = "client.mount.worker_panic";
const NOT_JOINED_EVENT: &str = "client.mount.session_outlived_unmount";

fn not_joined_record(listed: &str, connection: &str) -> String {
    format!(
        r#"{{"level":"WARN","target":"granary_client::event","event":"{NOT_JOINED_EVENT}","message":"gran mount: stopped waiting for the FUSE session to end after its unmount","listed":"{listed}","connection":"{connection}"}}"#
    )
}

/// The verdict's name, for a row's tuple: an `io::Error` has no `PartialEq`.
fn verdict_name(verdict: &SessionVerdict) -> &'static str {
    use granary_fuse::SessionEnd as E;
    match verdict {
        SessionVerdict::Joined(E::Clean) => "clean",
        SessionVerdict::Joined(E::Forced) => "forced",
        SessionVerdict::Joined(E::UnmountFailed(_)) => "unmount failed",
        SessionVerdict::Joined(E::Failed(_)) => "failed",
        SessionVerdict::Joined(E::Survived) => "survived",
        SessionVerdict::Joined(E::Unverified(_)) => "unverified",
        SessionVerdict::Panicked => "panicked",
        SessionVerdict::Refused => "refused",
        SessionVerdict::NotJoined { listed: Ok(false) } => "not joined, gone",
        SessionVerdict::NotJoined { listed: Ok(true) } => "not joined, listed",
        SessionVerdict::NotJoined { listed: Err(_) } => "not joined, unread",
    }
}

/// Without a refusal each join goes through the classifier, with the mount table read after
/// it, and its diagnostic follows the verdict: a teardown race with the
/// mount gone is a clean end recorded at debug level, a clean end with the
/// mount gone emits nothing, and everything else is a warned failure — a
/// clean end with the mount still listed (survived) or the table unreadable
/// (unverified) included. A join never emits the grace-expiry warning.
/// The plausible wrong wirings each fail a row: every error a failure (the
/// race row), every `ECONNABORTED` clean (the listed and unreadable rows),
/// the errno ignored (the `EIO` row), a clean loop end never classified (the
/// survived and unverified rows), the table read only for an error end (the
/// clean rows' read counts), and the race left unrecorded or warned about
/// (the race row's events).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of joins, each with its verdict, reads and events"
)]
fn session_verdict_classifies_every_join_with_its_diagnostic() {
    type Row = (
        &'static str,
        std::io::Result<()>,
        Option<std::thread::Result<std::io::Result<()>>>,
        std::io::Result<bool>,
        (&'static str, usize, Vec<&'static str>),
    );
    let race = || Err(std::io::Error::from_raw_os_error(libc::ECONNABORTED));
    let panicked: std::thread::Result<std::io::Result<()>> = std::thread::spawn(|| {
        panic!("simulated session thread panic, for the join verdict's own test")
    })
    .join();
    let rows: Vec<Row> = vec![
        (
            "clean end, mount gone",
            Ok(()),
            Some(Ok(Ok(()))),
            Ok(false),
            ("clean", 1, vec![]),
        ),
        (
            "clean end, mount listed",
            Ok(()),
            Some(Ok(Ok(()))),
            Ok(true),
            ("survived", 1, vec![ERROR_EVENT]),
        ),
        (
            "clean end, mountinfo unreadable",
            Ok(()),
            Some(Ok(Ok(()))),
            Err(std::io::Error::other("mountinfo unreadable")),
            ("unverified", 1, vec![ERROR_EVENT]),
        ),
        (
            "race, mount gone",
            Ok(()),
            Some(Ok(race())),
            Ok(false),
            ("clean", 1, vec![RACE_EVENT]),
        ),
        (
            "race, mount listed",
            Ok(()),
            Some(Ok(race())),
            Ok(true),
            ("failed", 1, vec![ERROR_EVENT]),
        ),
        (
            "race, mountinfo unreadable",
            Ok(()),
            Some(Ok(race())),
            Err(std::io::Error::other("mountinfo unreadable")),
            ("failed", 1, vec![ERROR_EVENT]),
        ),
        (
            "other errno, mount gone",
            Ok(()),
            Some(Ok(Err(std::io::Error::from_raw_os_error(libc::EIO)))),
            Ok(false),
            ("failed", 1, vec![ERROR_EVENT]),
        ),
        (
            "failed unmount, race, mount listed",
            Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
            Some(Ok(race())),
            Ok(true),
            ("unmount failed", 1, vec![ERROR_EVENT]),
        ),
        (
            "panic",
            Ok(()),
            Some(panicked),
            Ok(false),
            ("panicked", 0, vec![PANIC_EVENT]),
        ),
    ];
    let mut cases = 0;
    for (row, unmount, joined, listed, expected) in rows {
        let mut reads = 0;
        let (verdict, events) = emitted_events(|| {
            session_verdict(
                false,
                false,
                unmount,
                joined,
                || {
                    reads += 1;
                    listed
                },
                || unreachable!("a joined session needs no connection check"),
            )
        });
        assert_eq!(
            (verdict_name(&verdict), reads, events),
            (
                expected.0,
                expected.1,
                expected
                    .2
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect::<Vec<_>>()
            ),
            "{row}: (verdict, mount-table reads, events)"
        );
        cases += 1;
    }
    assert_eq!(cases, 9);
}

/// Every refusal includes its cause once. Only a listed or uncertain mount needs recovery.
#[test]
fn unmount_guidance_tracks_the_final_listing() {
    let error = std::io::Error::other("covered\nmount");
    for refusal in [None, Some(&error)] {
        for (listed, expected) in [
            (Ok(false), None),
            (Ok(true), Some("still listed")),
            (
                Err(std::io::Error::other("unreadable")),
                Some("may still be attached"),
            ),
        ] {
            let line = unmount_guidance(Path::new("/mnt/gran"), &listed, refusal);
            assert_eq!(
                line.is_some(),
                refusal.is_some() || expected.is_some(),
                "refusal={refusal:?}, listed={listed:?}"
            );
            if let Some(line) = line {
                let count = usize::from(refusal.is_some());
                assert_eq!(line.matches("target check refused unmount").count(), count);
                assert_eq!(line.matches(r"covered\nmount").count(), count);
                assert_eq!(line.lines().count(), 1);
                assert_eq!(line.contains("/proc/self/mountinfo"), expected.is_some());
                assert_eq!(line.contains("unmount only"), expected.is_some());
                assert_eq!(
                    line.matches(
                        "Do not unmount by that path while another mount covers the original."
                    )
                    .count(),
                    usize::from(expected.is_some())
                );
                if let Some(state) = expected {
                    assert!(line.contains(state));
                    assert!(line.contains("/mnt/gran"));
                    assert!(line.contains("daemon's mount namespace"));
                    assert!(line.contains("no longer at the startup path"));
                } else {
                    assert!(line.contains("now gone"));
                }
            }
        }
    }
}

/// A refused target check preserves diagnostics for the session itself.
#[test]
fn session_verdict_reports_session_errors_even_on_refusal() {
    for (joined, expected) in [
        (None, vec![NOT_JOINED_EVENT]),
        (Some(Ok(Ok(()))), vec![]),
        (
            Some(Ok(Err(std::io::Error::other("session read failed")))),
            vec![ERROR_EVENT],
        ),
    ] {
        let (actual, events) =
            emitted_events(|| session_verdict(true, false, Ok(()), joined, || Ok(false), || None));
        assert_eq!(verdict_name(&actual), "refused");
        assert_eq!(events, expected);
    }
}

/// A daemon that stops waiting reads both observations and warns once. The
/// differing rows catch a fixed label or a skipped read of either observation.
#[test]
fn session_verdict_warns_once_when_the_session_did_not_join() {
    let rows = [
        (
            Ok(()),
            Ok(false),
            Some(true),
            "not joined, gone",
            "gone",
            "alive",
        ),
        (
            Err(std::io::Error::from_raw_os_error(libc::EBUSY)),
            Ok(true),
            Some(false),
            "not joined, listed",
            "listed",
            "gone",
        ),
        (
            Ok(()),
            Err(std::io::Error::other("mountinfo unreadable")),
            None,
            "not joined, unread",
            "unknown",
            "unknown",
        ),
    ];
    let mut cases = 0;
    for (unmount, listed, connection, verdict, listed_label, connection_label) in rows {
        let mut table_reads = 0;
        let mut connection_reads = 0;
        let (actual_verdict, records) = emitted_records(|| {
            session_verdict(
                false,
                false,
                unmount,
                None,
                || {
                    table_reads += 1;
                    listed
                },
                || {
                    connection_reads += 1;
                    connection
                },
            )
        });
        assert_eq!(
            (
                verdict_name(&actual_verdict),
                table_reads,
                connection_reads,
                records
            ),
            (
                verdict,
                1,
                1,
                vec![not_joined_record(listed_label, connection_label)]
            ),
            "{verdict}: (verdict, mount-table reads, connection reads, records)"
        );
        cases += 1;
    }
    assert_eq!(cases, 3);
}

/// The unmount the classifier weighs: the kernel's own on the session-end
/// path, else the daemon's, or its detach when the unmount failed.
#[test]
fn unmount_evidence_by_path() {
    let failed = || Err(std::io::Error::from_raw_os_error(libc::EBUSY));
    let rows = [
        (
            "session end, unmount failed",
            unmount_evidence(
                Exit::SessionEnded,
                failed(),
                Some(Err(granary_client::FailureClass::Io)),
            )
            .is_ok(),
            true,
        ),
        (
            "signal, unmount ok",
            unmount_evidence(Exit::Signal("SIGTERM"), Ok(()), None).is_ok(),
            true,
        ),
        (
            "signal, unmount failed, detached",
            unmount_evidence(Exit::Signal("SIGTERM"), failed(), Some(Ok(()))).is_ok(),
            true,
        ),
        (
            "signal, unmount and detach failed",
            unmount_evidence(
                Exit::Signal("SIGTERM"),
                failed(),
                Some(Err(granary_client::FailureClass::Io)),
            )
            .is_ok(),
            false,
        ),
    ];
    for (row, got, want) in rows {
        assert_eq!(got, want, "{row}");
    }
}

/// A capture that fails warns once with its class and is returned as the
/// error the session's end reads; an unavailable detach target, already
/// warned about at startup, is returned as an error without a second warning.
#[test]
fn capture_mount_identity_warns_once_and_keeps_the_error() {
    const CAPTURE_EVENT: &str = "client.mount.identity_unavailable";
    let scratch = crate::tests::ScratchDir::new();
    let not_a_mount = DetachTarget::Resolved(scratch.0.clone());
    let unavailable = DetachTarget::Unavailable(VerifyRefusal::io("target refused".to_owned()));
    let mut cases = 0;
    for (row, target, events) in [
        ("not a mount", not_a_mount, vec![CAPTURE_EVENT.to_owned()]),
        ("unavailable target", unavailable, vec![]),
    ] {
        let (captured, emitted) = emitted_events(|| capture_mount_identity(&target));
        assert_eq!(
            (captured.is_err(), emitted),
            (true, events),
            "{row}: (capture failed, events)"
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// The session-ended notification must survive a panic. RED (without
/// the guard): with the send as a bare statement after
/// `fuser_session.run()`, the panic below skips the send entirely. In
/// the daemon that `recv()` then blocks forever, because the two signal
/// threads still hold live senders; in this fixture the moved `tx` is
/// the only sender and drops during the unwind, so `rx.recv()` returns
/// `Err` at once and the assertion below fails with "the guard did not
/// send on unwind".
/// GREEN (with `SessionEndedGuard`): the guard's
/// `Drop` runs during the unwind, `rx.recv()` returns immediately,
/// and this test finishes in milliseconds.
#[test]
fn session_ended_guard_sends_even_when_the_thread_panics() {
    let (tx, rx) = std::sync::mpsc::channel::<Exit>();
    let handle = std::thread::spawn(move || {
        let _guard = SessionEndedGuard(tx);
        panic!("simulated Session::run panic, for SessionEndedGuard's own test");
    });
    let joined = handle.join();
    assert!(
        joined.is_err(),
        "fixture precondition: the spawned thread must actually have panicked"
    );
    assert_eq!(
        rx.recv()
            .unwrap_or_else(|e| panic!("the guard did not send on unwind: {e}")),
        Exit::SessionEnded
    );
}

/// Recover the recorded close failure even when the mutex is
/// poisoned. The closure writes a value and panics while holding
/// the lock, so the test reaches the recovery path with a poisoned
/// mutex. Reading poison as `None` hides the close failure as
/// "destroy never ran". With no run failure, `mount_shutdown_outcome`
/// then reports a clean shutdown: exit 0 instead of 3.
#[test]
fn read_cache_close_slot_recovers_the_value_from_a_poisoned_mutex() {
    let slot: std::sync::Mutex<Option<Result<(), String>>> = std::sync::Mutex::new(None);
    let poison_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut guard = slot.lock().unwrap_or_else(|e| panic!("{e}"));
        *guard = Some(Err("cache close failed".to_owned()));
        panic!("simulated panic while holding the lock, to poison it for real");
    }));
    assert!(
        poison_result.is_err(),
        "fixture precondition: the closure must actually have panicked while holding the lock"
    );
    assert!(
        slot.is_poisoned(),
        "fixture precondition: the mutex must actually be poisoned"
    );
    let recovered = read_cache_close_slot(&slot);
    assert_eq!(
        recovered,
        Some(Err("cache close failed".to_owned())),
        "the value written just before the poisoning panic must still be readable"
    );
}

/// The WRITE-side mirror of the poisoning test above: a second thread
/// panics while holding the lock, then the test checks that writing
/// the close failure survives that poisoning. Skipping the write
/// leaves `None`, indistinguishable from "destroy never ran". With
/// no run failure, `mount_shutdown_outcome` then reports a clean
/// shutdown: exit 0 instead of 3.
#[test]
fn write_cache_close_slot_recovers_a_poisoned_mutex() {
    let slot: std::sync::Arc<std::sync::Mutex<Option<Result<(), String>>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let slot_poisoner = std::sync::Arc::clone(&slot);
    let handle = std::thread::spawn(move || {
        let _guard = slot_poisoner.lock().unwrap_or_else(|e| panic!("{e}"));
        panic!("simulated panic while holding the lock, to poison it for real");
    });
    let joined = handle.join();
    assert!(
        joined.is_err(),
        "fixture precondition: the spawned thread must actually have panicked while holding \
         the lock"
    );
    assert!(
        slot.is_poisoned(),
        "fixture precondition: the mutex must actually be poisoned"
    );
    write_cache_close_slot(&slot, Err("boom".to_owned()));
    let recorded = read_cache_close_slot(&slot);
    assert_eq!(
        recorded,
        Some(Err("boom".to_owned())),
        "the write must land even though the slot's mutex was poisoned by an unrelated panic"
    );
}

/// Native mounts reach preflight with or without an explicit foreground switch.
#[test]
fn native_mount_reaches_preflight_with_or_without_foreground() {
    let scratch = MountScratchDir::new();
    let mountpoint = scratch.0.join("missing-mountpoint");
    let key = root_key_str();
    for switches in [&[][..], &["--foreground"]] {
        let mut extra = vec![
            "--root-key",
            &key,
            #[cfg(feature = "conformance-breakage")]
            "--breakage",
            #[cfg(feature = "conformance-breakage")]
            granary_fuse::Breakage::TruncateRead.name(),
        ];
        extra.extend_from_slice(switches);
        let (outcome, diagnostic) = native_mount_attempt(&mount_argv_at(&mountpoint, &extra));
        assert!(
            matches!(outcome, Err(MountRefusal::Preflight(MountPreflightError::NotFound(ref path))) if *path == mountpoint),
            "{switches:?}: {outcome:?}: {diagnostic}"
        );
    }
}

/// `gran mount <existing-nonempty-dir>` on real args, one field at a
/// time — matches `mount_argv`'s own shape but with the SECOND
/// positional (mountpoint) overridden to a real scratch directory,
/// since `mount_argv` always uses `/mnt`.
fn mount_argv_at(mountpoint: &Path, extra: &[&str]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![
        osstr("vol"),
        OsString::from(mountpoint.as_os_str()),
        osstr("--endpoint"),
        osstr("https://h"),
        osstr("--pin"),
    ];
    argv.push(osstr(&a_pin()));
    argv.extend(extra.iter().map(|s| osstr(s)));
    argv
}

// -------------------------- Missing breakage is refused before set-ID

/// A feature build reaching
/// `mount_attempt_with_credentials` with `breakage: None` must be
/// refused BEFORE any side effect — before EVEN the set-ID check
/// (whose own tests follow, under the set-ID refusal
/// banner below). Tainted credentials would normally win as
/// `SetIdExecution`; if `BreakageRequired` is not checked first,
/// this test would observe `SetIdExecution` instead, the wrong
/// variant. Proven identically for BOTH entry points — `gran mount`
/// (`parse_mount`) and `mount.gran` (`parse_mount_gran`) — since
/// both converge on this one function and neither parser can arm
/// `breakage` for these invocations (the arming vocabulary is `gran
/// mount --breakage <name>` alone).
#[cfg(feature = "conformance-breakage")]
#[test]
fn mount_attempt_with_credentials_refuses_missing_breakage_before_set_id_and_regardless_of_entry_point()
 {
    let key = root_key_str();
    let tainted = ProcessCredentials {
        ruid: 1_000,
        euid: 1_001,
        rgid: 2_000,
        egid: 2_000,
        set_id_tainted: false,
    };

    let native_args = mount_argv(&["--root-key", &key]);
    let margs_native = parse_mount(&native_args).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(margs_native.breakage, None, "fixture precondition: unarmed");
    assert!(
        matches!(
            mount_attempt_with_credentials(
                &margs_native,
                &tainted,
                &mut Vec::new(),
                &crate::terminal::write_line
            ),
            Err(MountRefusal::BreakageRequired)
        ),
        "missing --breakage must be refused before set-ID execution, from parse_mount"
    );

    let gran_args: Vec<OsString> = [
        "vol",
        "/mnt",
        "-o",
        &format!(
            "endpoint=https://h,pin={},root_key={key},foreground",
            a_pin()
        ),
    ]
    .iter()
    .map(|s| osstr(s))
    .collect();
    let margs_gran = parse_mount_gran(&gran_args).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(margs_gran.breakage, None, "fixture precondition: unarmed");
    assert!(
        matches!(
            mount_attempt_with_credentials(
                &margs_gran,
                &tainted,
                &mut Vec::new(),
                &crate::terminal::write_line
            ),
            Err(MountRefusal::BreakageRequired)
        ),
        "missing --breakage must be refused identically from parse_mount_gran"
    );
}

// ------------------------------------------------ Set-ID refusal

/// Set-ID admission precedes the helper's missing-foreground refusal.
#[test]
fn mount_attempt_with_credentials_refuses_set_id_execution_first() {
    let key = root_key_str();
    let args = [
        osstr("vol"),
        osstr("/mnt"),
        osstr("-o"),
        osstr(&format!(
            "endpoint=https://h,pin={},root_key={key}",
            a_pin()
        )),
    ];
    let margs = parse_mount_gran(&args).unwrap();
    #[cfg(feature = "conformance-breakage")]
    let margs = MountArgs {
        // Exercise admission after the feature build's arming check.
        breakage: Some(granary_fuse::Breakage::TruncateRead),
        ..margs
    };

    let tainted = ProcessCredentials {
        ruid: 1_000,
        euid: 1_001,
        rgid: 2_000,
        egid: 2_000,
        set_id_tainted: false,
    };
    assert!(
        matches!(
            mount_attempt_with_credentials(
                &margs,
                &tainted,
                &mut Vec::new(),
                &crate::terminal::write_line
            ),
            Err(MountRefusal::SetIdExecution)
        ),
        "a set-ID (ruid != euid) invocation must be refused before the helper's foreground check"
    );

    let matching = ProcessCredentials {
        ruid: 1_000,
        euid: 1_000,
        rgid: 2_000,
        egid: 2_000,
        set_id_tainted: false,
    };
    let diagnostic = RefCell::new(String::new());
    let result = mount_attempt_with_credentials(&margs, &matching, &mut Vec::new(), &|message| {
        *diagnostic.borrow_mut() = message.to_string();
    });
    assert!(matches!(
        result,
        Err(MountRefusal::MountGranForegroundRequired)
    ));
    assert_eq!(
        diagnostic.into_inner(),
        "mount.gran: the foreground option is missing. Add foreground to the -o options because mount waits until unmount."
    );
}

/// The platform taint probe alone — matching visible
/// ids, `set_id_tainted: true` — must ALSO be refused as
/// [`MountRefusal::SetIdExecution`], so the taint arm of
/// `set_id_refusal` is exercised through this call site too, not
/// just the id-mismatch arm the test above covers.
#[test]
fn mount_attempt_with_credentials_refuses_set_id_taint_alone() {
    let key = root_key_str();
    #[cfg(not(feature = "conformance-breakage"))]
    let args = mount_argv(&["--root-key", &key]);
    // See the identical note in the sibling test just above.
    #[cfg(feature = "conformance-breakage")]
    let args = mount_argv(&[
        "--root-key",
        &key,
        "--breakage",
        granary_fuse::Breakage::TruncateRead.name(),
    ]);
    let margs = parse_mount(&args).unwrap_or_else(|e| panic!("{e}"));

    let tainted = ProcessCredentials {
        ruid: 1_000,
        euid: 1_000,
        rgid: 2_000,
        egid: 2_000,
        set_id_tainted: true,
    };
    assert!(
        matches!(
            mount_attempt_with_credentials(
                &margs,
                &tainted,
                &mut Vec::new(),
                &crate::terminal::write_line
            ),
            Err(MountRefusal::SetIdExecution)
        ),
        "the platform set-ID taint probe alone (matching visible ids) must also be refused"
    );
}

/// Checks that mount startup calls preflight and propagates its typed refusal.
///
/// **No `--cache-dir` is given.** Preflight fires strictly before
/// the cache-dir gate (`mount_attempt_with_credentials`'s own
/// order); if startup skipped preflight, this would
/// observe `Err(MountRefusal::CacheDirRequired)` instead — a
/// DIFFERENT variant — never `Preflight`, which is exactly the
/// discriminating power this test exists for.
#[test]
fn mount_attempt_calls_preflight_and_reports_which_refusal_fired() {
    let dir = MountScratchDir::new();
    // Non-empty on every platform this repo targets: on Linux,
    // `refuse_if_already_mounted`'s real /proc check passes for a
    // fresh scratch dir, so `refuse_if_nonempty` is what actually
    // refuses — a NotEmpty entry proves this test still reaches
    // pre-flight's SECOND check there, not just its first.
    std::fs::write(dir.0.join("occupant"), b"x").unwrap_or_else(|e| panic!("{e}"));
    let key = root_key_str();
    // This test's own subject is the pre-flight gate, which sits
    // AFTER the breakage-required gate — arm
    // it explicitly on every `mount_argv_at` call in this test so
    // pre-flight is what actually fires.
    #[cfg(not(feature = "conformance-breakage"))]
    let argv = mount_argv_at(&dir.0, &["--root-key", &key]);
    #[cfg(feature = "conformance-breakage")]
    let argv = mount_argv_at(
        &dir.0,
        &[
            "--root-key",
            &key,
            "--foreground",
            "--breakage",
            granary_fuse::Breakage::TruncateRead.name(),
        ],
    );
    let margs = parse_mount(&argv).unwrap_or_else(|e| panic!("{e}"));
    let credentials = process_credentials();
    match mount_attempt_with_credentials(
        &margs,
        &credentials,
        &mut Vec::new(),
        &crate::terminal::write_line,
    ) {
        Err(MountRefusal::Preflight(_)) => {}
        other => panic!(
            "expected mount_attempt_with_credentials to call mount_preflight and report its \
             refusal, got {other:?} — Err(MountRefusal::CacheDirRequired) here would mean \
             pre-flight was skipped entirely"
        ),
    }

    // `--force`: force skips ONLY the
    // non-empty check, never the already-mounted one.
    #[cfg(not(feature = "conformance-breakage"))]
    let argv_forced = mount_argv_at(&dir.0, &["--root-key", &key, "--foreground", "--force"]);
    #[cfg(feature = "conformance-breakage")]
    let argv_forced = mount_argv_at(
        &dir.0,
        &[
            "--root-key",
            &key,
            "--foreground",
            "--force",
            "--breakage",
            granary_fuse::Breakage::TruncateRead.name(),
        ],
    );
    let margs_forced = parse_mount(&argv_forced).unwrap_or_else(|e| panic!("{e}"));
    if cfg!(target_os = "linux") {
        // The already-mounted check passes for real (this scratch
        // dir is not a mount point), so force gets mount_preflight
        // all the way to Ok — proving force genuinely reaches a
        // DIFFERENT refusal one gate later:
        // `MountRefusal::CacheDirRequired`.
        assert!(
            matches!(
                mount_attempt_with_credentials(
                    &margs_forced,
                    &credentials,
                    &mut Vec::new(),
                    &crate::terminal::write_line
                ),
                Err(MountRefusal::CacheDirRequired)
            ),
            "on Linux, --force must get past pre-flight to the NEXT gate (no --cache-dir \
             was given)"
        );
    } else {
        // `refuse_if_already_mounted`'s non-Linux arm
        // (`MountPreflightError::MountCheckUnsupported`) runs
        // UNCONDITIONALLY, before the force-gated non-empty check —
        // mount_preflight's own doc and
        // `mount_preflight_names_the_platform_when_the_mount_check_
        // is_unsupported` already establish this. So on THIS box
        // `--force` cannot be observed changing the outcome: both
        // calls refuse at the identical gate. This checks the
        // platform's unconditional refusal; it cannot establish
        // how `--force` affects the later non-empty check.
        match mount_attempt_with_credentials(
            &margs_forced,
            &credentials,
            &mut Vec::new(),
            &crate::terminal::write_line,
        ) {
            Err(MountRefusal::Preflight(MountPreflightError::MountCheckUnsupported { os })) => {
                assert_eq!(os, std::env::consts::OS);
            }
            other => {
                panic!("expected the identical MountCheckUnsupported refusal, got {other:?}")
            }
        }
    }
}

/// Spell an absolute fixture path relative to the test process without changing its cwd.
pub(super) fn relative_from_current(path: &Path) -> PathBuf {
    let depth = std::env::current_dir()
        .unwrap()
        .components()
        .filter(|component| matches!(component, std::path::Component::Normal(_)))
        .count();
    let mut relative = PathBuf::new();
    for _ in 0..depth {
        relative.push("..");
    }
    relative.push(path.strip_prefix("/").unwrap());
    relative
}

/// Attempt a mount with an invalid endpoint so accepted layouts stop before network I/O.
#[track_caller]
fn mount_root_attempt(
    mountpoint: &Path,
    cache: &Path,
    extra: &[&str],
) -> (Result<MountOutcome, MountRefusal>, String) {
    native_mount_attempt(&native_mount_argv(
        mountpoint,
        "invalid",
        &a_pin(),
        &root_key_str(),
        cache,
        extra.iter().copied(),
        cfg!(feature = "conformance-breakage"),
    ))
}

/// Preflight refuses a cache nested with the mountpoint or a cache it cannot resolve.
#[test]
fn mount_attempt_refuses_cache_nesting_and_resolution_failures() {
    use MountPreflightError::{RootNestsWithMountpoint, RootResolutionFailed};
    use std::io::ErrorKind;

    let dir = MountScratchDir::new();
    let target = dir.0.join("cache/objects");
    let alias = dir.0.join("alias");
    std::fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&dir.0, &alias).unwrap();
    let containing_cache = alias.join("cache");
    let mountpoint = containing_cache.join("objects");
    #[cfg(not(target_os = "linux"))]
    let _unmounted = UnmountedFixture::new(&mountpoint);
    let sibling = containing_cache.join("objects-cache");
    let nested = target.join("cache");
    let dangling = dir.0.join("dangling");
    std::os::unix::fs::symlink(&nested, &dangling).unwrap();
    let (result, message) = mount_root_attempt(&mountpoint, &sibling, &[]);
    assert!(
        matches!(result, Err(MountRefusal::Store)),
        "{result:?}: {message}"
    );

    let resolved = std::fs::canonicalize(&target).unwrap();
    let assert_nesting_refused = |cache: &Path, extra: &[&str]| {
        let (result, message) = mount_root_attempt(&mountpoint, cache, extra);
        assert!(
            matches!(&result,
                Err(MountRefusal::Preflight(RootNestsWithMountpoint {
                    flag: "--cache-dir", root, mountpoint
                })) if root == cache && mountpoint == &resolved
            ),
            "{result:?}: {message}"
        );
    };
    let detour = relative_from_current(&dir.0.join("missing/../alias/cache/objects/cache"));
    for (cache, extra) in [
        (&nested, &["--reset-floor"][..]),
        (&nested, &[]),
        (&target, &[]),
        (&containing_cache, &[]),
        (&containing_cache, &["--force"]),
        (&nested, &["--writable"]),
        (&target, &["--writable", "--force"]),
        (&detour, &["--force"]),
        (
            &nested,
            &[
                "--metrics-listen",
                "127.0.0.1:12345",
                "--metrics-token-file",
                "missing",
                "--metrics-tls-cert",
                "missing",
                "--metrics-tls-key",
                "missing",
            ],
        ),
    ] {
        assert_nesting_refused(cache, extra);
    }
    assert!(!nested.try_exists().unwrap());
    assert!(!sibling.try_exists().unwrap());
    let plain = dir.0.join("plain");
    std::fs::write(&plain, b"x").unwrap();
    let below_file = plain.join("cache");
    for (cache, kind) in [
        (dangling.as_path(), ErrorKind::InvalidInput),
        (Path::new(""), ErrorKind::InvalidInput),
        (below_file.as_path(), ErrorKind::NotADirectory),
    ] {
        let (result, message) = mount_root_attempt(&mountpoint, cache, &[]);
        assert!(
            matches!(&result,
                Err(MountRefusal::Preflight(RootResolutionFailed {
                    flag: "--cache-dir", root, mountpoint, source
                })) if root == cache && mountpoint == &resolved
                    && source.kind() == kind
            ),
            "{result:?}: {message}"
        );
    }
    std::fs::create_dir(&nested).unwrap();
    for extra in [&[][..], &["--force"]] {
        assert_nesting_refused(&nested, extra);
        // The link leads to an existing directory now.
        assert_nesting_refused(&dangling, extra);
    }
}

/// Preflight refuses a writable store nested with the mountpoint, even with `--force`.
#[test]
fn mount_attempt_refuses_store_nesting() {
    let dir = MountScratchDir::new();
    let target = dir.0.join("mnt");
    std::fs::create_dir(&target).unwrap();
    #[cfg(not(target_os = "linux"))]
    let _unmounted = UnmountedFixture::new(&target);
    let sibling = dir.0.join("mnt-cache");
    let nested = target.join("store");
    let resolved = std::fs::canonicalize(&target).unwrap();
    for store in [&nested, &target, &dir.0] {
        let path = store.to_str().unwrap();
        for extra in [
            &["--writable", "--store-dir", path][..],
            &["--writable", "--force", "--store-dir", path],
        ] {
            let (result, message) = mount_root_attempt(&target, &sibling, extra);
            assert!(
                matches!(&result,
                    Err(MountRefusal::Preflight(MountPreflightError::RootNestsWithMountpoint {
                        flag: "--store-dir", root, mountpoint
                    })) if root == store && mountpoint == &resolved
                ),
                "{result:?}: {message}"
            );
        }
    }
    assert!(!nested.try_exists().unwrap());
    assert!(!sibling.try_exists().unwrap());
}

/// Checks `cmd_mount`'s exit code for a preflight refusal.
#[test]
fn cmd_mount_refuses_a_nonempty_existing_mountpoint_via_preflight() {
    let dir = MountScratchDir::new();
    std::fs::write(dir.0.join("occupant"), b"x").unwrap_or_else(|e| panic!("{e}"));
    let key = root_key_str();
    // This test's subject is the pre-flight
    // gate, which sits AFTER the breakage-required gate — arm it
    // explicitly, same reasoning as its sibling above.
    #[cfg(not(feature = "conformance-breakage"))]
    let argv = mount_argv_at(&dir.0, &["--root-key", &key]);
    #[cfg(feature = "conformance-breakage")]
    let argv = mount_argv_at(
        &dir.0,
        &[
            "--root-key",
            &key,
            "--foreground",
            "--breakage",
            granary_fuse::Breakage::TruncateRead.name(),
        ],
    );
    let margs = parse_mount(&argv).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        cmd_mount(&margs, &mut Vec::new()),
        mount_exit_code(MountOutcome::RuntimeFailure)
    );
}

/// A coordinator's calls in order, shared with the closures that make them.
#[derive(Clone, Default)]
struct Calls(std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>);

impl Calls {
    fn push(&self, call: &'static str) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(call);
    }
    fn taken(&self) -> Vec<&'static str> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn count(&self, call: &str) -> usize {
        self.taken().iter().filter(|made| **made == call).count()
    }
}

/// No engine to stop: a read-only mount.
type NoEngine = EngineStop<fn(granary_client::ShutdownTrigger) -> std::io::Result<()>, fn()>;

/// A grace long enough that a row ending inside it did not wait it out.
const LONG_GRACE: std::time::Duration = std::time::Duration::from_mins(1);
/// A grace a row waits out.
const SHORT_GRACE: std::time::Duration = std::time::Duration::from_millis(50);

/// An engine whose `start` records itself and, given an answer, sends it as
/// the shutdown thread's `Outcome`; `expire` records itself.
fn answering(
    calls: &Calls,
    tx: &std::sync::mpsc::Sender<Exit>,
    answer: Option<granary_client::ShutdownReport>,
) -> EngineStop<impl FnOnce(granary_client::ShutdownTrigger) -> std::io::Result<()>, impl Fn()> {
    let (started, expired, tx) = (calls.clone(), calls.clone(), tx.clone());
    EngineStop {
        start: move |_| {
            started.push("start");
            if let Some(answer) = answer {
                let _ = tx.send(Exit::Outcome(answer));
            }
            Ok(())
        },
        expire: move || expired.push("expire"),
    }
}

/// An unmount that records itself and then sends `then` on `tx`, as the
/// kernel does once the session it ends has run `destroy`.
fn unmounting(
    calls: &Calls,
    tx: &std::sync::mpsc::Sender<Exit>,
    then: Vec<Exit>,
) -> impl FnOnce() -> std::io::Result<()> {
    let (calls, tx) = (calls.clone(), tx.clone());
    move || {
        calls.push("unmount");
        for message in then {
            let _ = tx.send(message);
        }
        Ok(())
    }
}

/// A signal runs the engine's shutdown BEFORE the unmount, and its outcome
/// is held from the message, not from the join; the join follows the
/// session end the unmount brings. Unmounting first, as a read-only mount
/// does, puts the unmount ahead of the start.
#[test]
fn coordinator_runs_the_shutdown_before_the_unmount() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGTERM")).unwrap();
    let calls = Calls::default();
    let joins = calls.clone();
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        Some(answering(&calls, &tx, Some(committed()))),
        unmounting(&calls, &tx, vec![Exit::SessionEnded]),
        || unreachable!("the plain unmount succeeded"),
        move || joins.push("join"),
        LONG_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(
        (
            calls.taken(),
            coordinated.report,
            coordinated.joined.is_some()
        ),
        (vec!["start", "unmount", "join"], Some(committed()), true),
        "(calls, report, joined)"
    );
}

/// Every signal after the first expires the running shutdown, before any
/// unmount: the fake answers only once it has been expired twice (or, so a
/// mutant cannot hang the row, after ten seconds). Ignoring a later signal
/// leaves the outcome to the fallback and the expiries uncounted.
#[test]
fn coordinator_expires_on_each_later_signal() {
    let (tx, rx) = std::sync::mpsc::channel();
    for _ in 0..3 {
        tx.send(Exit::Signal("SIGTERM")).unwrap();
    }
    let calls = Calls::default();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (started, expired, answer_tx) = (calls.clone(), calls.clone(), tx.clone());
    let release = std::sync::Mutex::new(Some(release));
    let stop = EngineStop {
        start: move |_| {
            started.push("start");
            std::thread::spawn(move || {
                let _ = released.recv_timeout(std::time::Duration::from_secs(10));
                let _ = answer_tx.send(Exit::Outcome(committed()));
            });
            Ok(())
        },
        expire: move || {
            expired.push("expire");
            if expired.count("expire") == 2 {
                drop(release.lock().unwrap().take());
            }
        },
    };
    let joins = calls.clone();
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        Some(stop),
        unmounting(&calls, &tx, vec![Exit::SessionEnded]),
        || unreachable!("the plain unmount succeeded"),
        move || joins.push("join"),
        LONG_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(
        (calls.taken(), coordinated.signals, coordinated.report),
        (
            vec!["start", "expire", "expire", "unmount", "join"],
            3,
            Some(committed())
        ),
        "(calls, signals, report)"
    );
}

/// A signal's shutdown meets a session end that the kernel delivers while
/// it runs: after the first signal and a second one, the teardown notice,
/// the outcome and the session end arrive in each of their six orders. In
/// every order the shutdown starts once and is expired once, the unmount
/// runs once, and the session is joined. Starting again on a later signal
/// starts twice.
#[test]
fn coordinator_signal_during_a_session_end_sequence() {
    let orders: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut cases = 0;
    for order in orders {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Exit::Signal("SIGTERM")).unwrap();
        tx.send(Exit::Signal("SIGINT")).unwrap();
        let messages = [
            Exit::Teardown,
            Exit::Outcome(committed()),
            Exit::SessionEnded,
        ];
        for index in order {
            tx.send(messages[index]).unwrap();
        }
        let calls = Calls::default();
        let joins = calls.clone();
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            Some(answering(&calls, &tx, None)),
            unmounting(&calls, &tx, vec![]),
            || unreachable!("the plain unmount succeeded"),
            move || joins.push("join"),
            LONG_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        assert_eq!(
            (
                calls.count("start"),
                calls.count("expire"),
                calls.count("unmount"),
                coordinated.joined.is_some(),
                coordinated.report,
            ),
            (1, 1, 1, true, Some(committed())),
            "order {order:?}: (starts, expiries, unmounts, joined, report)"
        );
        cases += 1;
    }
    assert_eq!(cases, 6);
}

/// After a successful unmount the join waits for the session end on the
/// channel, never blindly: with none, the coordinator returns once its grace
/// has run out, without joining; with one, it joins. A join after every
/// successful unmount hangs a daemon whose descriptor is held.
#[test]
fn coordinator_waits_for_session_end_on_the_channel() {
    let mut rows = Vec::new();
    for ended in [false, true] {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Exit::Signal("SIGTERM")).unwrap();
        let calls = Calls::default();
        let joins = calls.clone();
        let then = if ended {
            vec![Exit::SessionEnded]
        } else {
            vec![]
        };
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            None::<NoEngine>,
            unmounting(&calls, &tx, then),
            || unreachable!("the plain unmount succeeded"),
            move || joins.push("join"),
            SHORT_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        rows.push((ended, calls.count("join"), coordinated.joined.is_some()));
    }
    assert_eq!(
        rows,
        vec![(false, 0, false), (true, 1, true)],
        "(session ended, joins, joined)"
    );
}

/// The teardown notice lifts the grace: a session end that comes three
/// graces after it is still joined, because the wait is now for `destroy`.
#[test]
fn coordinator_teardown_lifts_the_grace() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGTERM")).unwrap();
    let calls = Calls::default();
    let joins = calls.clone();
    let late = tx.clone();
    let unmount = move || {
        let _ = late.send(Exit::Teardown);
        std::thread::spawn(move || {
            pause(SHORT_GRACE * 3);
            let _ = late.send(Exit::SessionEnded);
        });
        Ok(())
    };
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        None::<NoEngine>,
        unmount,
        || unreachable!("the plain unmount succeeded"),
        move || joins.push("join"),
        SHORT_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(
        (coordinated.teardown_seen, coordinated.joined.is_some()),
        (true, true),
        "(teardown seen, joined)"
    );
}

/// A signal while draining, with the shutdown's report already in hand,
/// ends the wait at once, teardown or not, and expires nothing: there is no
/// sequence left to cut. The signal is sent only once the unmount has run
/// and the teardown notice is in, so the coordinator is in its untimed
/// drain wait, and it returns well inside the grace.
#[test]
fn coordinator_signal_during_drain_stops_waiting() {
    let calls = Calls::default();
    let coordinator_calls = calls.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGTERM")).unwrap();
    let (unmounted, drained) = std::sync::mpsc::channel();
    let (answered, answer) = std::sync::mpsc::channel();
    let coordinator_tx = tx.clone();
    // On its own thread, so a coordinator that kept waiting fails the row
    // at its bound instead of hanging it.
    std::thread::spawn(move || {
        let joins = coordinator_calls.clone();
        let unmount = unmounting(&coordinator_calls, &coordinator_tx, vec![Exit::Teardown]);
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            Some(answering(
                &coordinator_calls,
                &coordinator_tx,
                Some(committed()),
            )),
            move || {
                let result = unmount();
                let _ = unmounted.send(());
                result
            },
            || unreachable!("the plain unmount succeeded"),
            move || joins.push("join"),
            LONG_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        let _ = answered.send((coordinated.joined.is_some(), coordinated.signals));
    });
    drained
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap();
    // The coordinator reads the teardown notice and parks in its wait.
    pause(SHORT_GRACE * 4);
    let parked = answer.try_recv().is_err();
    tx.send(Exit::Signal("SIGINT")).unwrap();
    assert_eq!(
        (
            parked,
            answer.recv_timeout(std::time::Duration::from_secs(2)).ok(),
            calls.count("expire"),
        ),
        (true, Some((false, 2)), 0),
        "(still waiting before the signal, (joined, signals) within 2 s of a 60 s grace, \
         expiries)"
    );
}

/// With no shutdown thread, a signal while draining after the teardown
/// notice expires `destroy`'s sequence and the wait goes on; a further
/// signal ends the wait for `destroy`'s cache close, without a join.
#[test]
fn coordinator_a_further_signal_ends_the_wait_for_destroy() {
    let calls = Calls::default();
    let coordinator_calls = calls.clone();
    let (answered, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Exit::Signal("SIGTERM")).unwrap();
        let (started, expired) = (coordinator_calls.clone(), coordinator_calls.clone());
        let joins = coordinator_calls.clone();
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            Some(EngineStop {
                start: move |_| {
                    started.push("start");
                    Err(std::io::Error::other("no thread"))
                },
                expire: move || expired.push("expire"),
            }),
            unmounting(
                &coordinator_calls,
                &tx,
                vec![
                    Exit::Teardown,
                    Exit::Signal("SIGINT"),
                    Exit::Signal("SIGTERM"),
                ],
            ),
            || unreachable!("the plain unmount succeeded"),
            move || joins.push("join"),
            LONG_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        let _ = answered.send((coordinated.joined.is_some(), coordinated.signals));
    });
    assert_eq!(
        (
            answer.recv_timeout(std::time::Duration::from_secs(10)).ok(),
            calls.taken(),
        ),
        (Some((false, 3)), vec!["start", "unmount", "expire"]),
        "((joined, signals), calls)"
    );
}

/// With no shutdown thread (its spawn failed), the sequence is `destroy`'s:
/// a signal while draining expires it, and once the teardown notice says it
/// is running the wait goes on to the session end, which is joined. Without
/// the notice no sequence runs, so the signal expires the one that has not
/// begun and ends the wait.
#[test]
fn coordinator_expires_a_destroy_path_sequence() {
    let mut rows = Vec::new();
    for teardown in [true, false] {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Exit::Signal("SIGTERM")).unwrap();
        let calls = Calls::default();
        let (started, expired, ended) = (calls.clone(), calls.clone(), tx.clone());
        let stop = EngineStop {
            start: move |_| {
                started.push("start");
                Err(std::io::Error::other("no thread"))
            },
            expire: move || {
                expired.push("expire");
                if teardown {
                    // The cut sequence answers and the session ends.
                    let _ = ended.send(Exit::SessionEnded);
                }
            },
        };
        let mut then = vec![Exit::Signal("SIGINT")];
        if teardown {
            then.insert(0, Exit::Teardown);
        }
        let joins = calls.clone();
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            Some(stop),
            unmounting(&calls, &tx, then),
            || unreachable!("the plain unmount succeeded"),
            move || joins.push("join"),
            LONG_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        rows.push((
            teardown,
            calls.taken(),
            coordinated.joined.is_some(),
            coordinated.report,
        ));
    }
    assert_eq!(
        rows,
        vec![
            (true, vec!["start", "unmount", "expire", "join"], true, None),
            (false, vec!["start", "unmount", "expire"], false, None),
        ],
        "(teardown, calls, joined, report)"
    );
}

/// A worker's panic unmounts at once, with no engine started, and stays a
/// runtime failure whether or not the session is joined. Without the notice
/// an unjoined session whose mount is gone would exit 3.
#[test]
fn coordinator_unmounts_on_a_worker_panic_and_exits_one() {
    let mut rows = Vec::new();
    for (sent, then, recorded) in [
        (vec![Exit::WorkerPanicked], vec![Exit::SessionEnded], false),
        (vec![Exit::WorkerPanicked], vec![], false),
        (
            vec![Exit::Signal("SIGTERM")],
            vec![Exit::WorkerPanicked],
            false,
        ),
        (vec![Exit::SessionEnded], vec![Exit::WorkerPanicked], true),
    ] {
        let (tx, rx) = std::sync::mpsc::channel();
        for exit in sent {
            tx.send(exit).unwrap();
        }
        let calls = Calls::default();
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            None::<NoEngine>,
            unmounting(&calls, &tx, then),
            || unreachable!("the plain unmount succeeded"),
            || {
                calls.push("join");
                Ok(Err(std::io::Error::other("event loop thread panicked")))
            },
            std::time::Duration::from_millis(50),
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        let joined = coordinated.joined.is_some();
        let received = coordinated.worker_panicked;
        let worker_panicked =
            coordinated.worker_panicked(&std::sync::atomic::AtomicBool::new(recorded));
        let (session, events) = emitted_events(|| {
            session_verdict(
                coordinated.refused,
                worker_panicked,
                unmount_evidence(coordinated.arm, coordinated.unmount, coordinated.detach),
                coordinated.joined,
                || Ok(false),
                || None,
            )
        });
        rows.push((
            calls.count("unmount"),
            joined,
            received,
            verdict_name(&session),
            mount_shutdown_outcome(None, false, &session, None),
            events,
        ));
    }
    assert_eq!(
        rows,
        vec![
            (
                1,
                true,
                true,
                "panicked",
                MountOutcome::RuntimeFailure,
                vec![WORKER_PANIC_EVENT.to_owned()]
            ),
            (
                1,
                false,
                true,
                "panicked",
                MountOutcome::RuntimeFailure,
                vec![WORKER_PANIC_EVENT.to_owned(), NOT_JOINED_EVENT.to_owned()]
            ),
            (
                1,
                false,
                true,
                "panicked",
                MountOutcome::RuntimeFailure,
                vec![WORKER_PANIC_EVENT.to_owned(), NOT_JOINED_EVENT.to_owned()]
            ),
            (
                1,
                true,
                false,
                "panicked",
                MountOutcome::RuntimeFailure,
                vec![WORKER_PANIC_EVENT.to_owned()]
            ),
        ],
        "(unmounts, joined, received panic message, verdict, exit, events)"
    );
}

/// A gone mount needs no further operation. A refusal still fails when a
/// later listing would let an ordinary unmount error pass.
#[test]
fn coordinator_checks_the_top_mount_before_each_unmount() {
    use std::io::{Error, ErrorKind};
    for arm in [
        Exit::Signal("SIGTERM"),
        Exit::ControlUmount,
        Exit::SessionEnded,
    ] {
        for busy in [false, true] {
            for (startup, current, skip, refuse) in [
                (Some(47), Ok(UnmountAction::Proceed), false, false),
                (None, Ok(UnmountAction::LeaveReplacement), false, false),
                (Some(47), Ok(UnmountAction::AlreadyGone), true, false),
                (Some(47), Ok(UnmountAction::LeaveReplacement), true, false),
                (Some(47), Err(ErrorKind::PermissionDenied), true, true),
                (Some(47), Err(ErrorKind::InvalidData), true, true),
                (Some(47), Err(ErrorKind::NotFound), true, true),
            ] {
                let (tx, rx) = std::sync::mpsc::channel();
                tx.send(arm).unwrap();
                tx.send(Exit::SessionEnded).unwrap();
                let calls = Calls::default();
                let plain = unmounting(&calls, &tx, vec![]);
                let top = |_: &i32| {
                    calls.push("capture");
                    if busy && calls.count("unmount") == 0 {
                        Ok(UnmountAction::Proceed)
                    } else {
                        current.map_err(Error::from)
                    }
                };
                let coordinated = run_coordinator(
                    &rx,
                    || (),
                    || daemon_unmount_action(startup.as_ref(), top, || calls.push("replacement")),
                    None,
                    None::<NoEngine>,
                    || {
                        plain()?;
                        if busy {
                            Err(Error::from_raw_os_error(libc::EBUSY))
                        } else {
                            Ok(())
                        }
                    },
                    || {
                        calls.push("detach");
                        Ok(())
                    },
                    || Ok(Ok(())),
                    LONG_GRACE,
                    || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
                );
                assert_eq!(coordinated.refused, refuse);
                assert_eq!(
                    calls.count("replacement"),
                    usize::from(
                        startup.is_some() && current == Ok(UnmountAction::LeaveReplacement)
                    )
                );
                if skip && !refuse {
                    assert!(coordinated.unmount.is_ok());
                    assert!(coordinated.detach.is_none());
                }
                let session = session_verdict(
                    coordinated.refused,
                    coordinated.worker_panicked,
                    unmount_evidence(coordinated.arm, coordinated.unmount, coordinated.detach),
                    coordinated.joined,
                    || {
                        startup
                            .map(|_| false)
                            .ok_or_else(|| Error::other("no startup identity"))
                    },
                    || None,
                );
                assert_eq!(
                    calls.count("capture"),
                    usize::from(startup.is_some()) * (1 + usize::from(busy))
                );
                assert_eq!(
                    (
                        calls.count("unmount"),
                        calls.count("detach"),
                        mount_shutdown_outcome(None, false, &session, None)
                    ),
                    (
                        usize::from(busy || !skip),
                        usize::from(busy && !skip),
                        if refuse || startup.is_none() {
                            MountOutcome::RuntimeFailure
                        } else {
                            MountOutcome::Clean
                        }
                    ),
                    "{arm:?} busy={busy} startup={startup:?} current={current:?}",
                );
            }
        }
    }
}

/// A busy root mount: the unmount answers `EBUSY`, the detach takes the
/// mount out of the table, and no session end comes within the grace. The
/// outcome the shutdown answered before the unmount is kept, and with the
/// mount gone the daemon exits 3: the cache close never ran. With the
/// detach failed and the mount still listed it exits 1.
#[test]
fn coordinator_ebusy_keeps_the_outcome() {
    let mut rows = Vec::new();
    for detached in [true, false] {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Exit::Signal("SIGTERM")).unwrap();
        let calls = Calls::default();
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            Some(answering(&calls, &tx, Some(committed()))),
            || Err(std::io::Error::from_raw_os_error(libc::EBUSY)),
            || {
                if detached {
                    Ok(())
                } else {
                    Err(DetachFailure::Operation(granary_client::FailureClass::Io))
                }
            },
            || unreachable!("no session end came"),
            SHORT_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        let joined: Option<std::thread::Result<std::io::Result<()>>> =
            coordinated.joined.map(|()| Ok(Ok(())));
        let session = session_verdict(
            coordinated.refused,
            coordinated.worker_panicked,
            unmount_evidence(coordinated.arm, coordinated.unmount, coordinated.detach),
            joined,
            || Ok(!detached),
            || None,
        );
        rows.push((
            detached,
            coordinated.report,
            mount_shutdown_outcome(coordinated.report, true, &session, None),
        ));
    }
    assert_eq!(
        rows,
        vec![
            (true, Some(committed()), MountOutcome::CacheCloseFailed),
            (false, Some(committed()), MountOutcome::RuntimeFailure),
        ],
        "(detached, report, exit)"
    );
}

/// A writable engine's shutdown, as the daemon drives it, for the rows
/// that need one: it answers `answer`, or panics, and holds its report as
/// the handle does once a sequence has ended.
struct FakeStop {
    answer: granary_client::ShutdownReport,
    panics: bool,
    /// The shutdown waits until this ends.
    held: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    began: std::sync::atomic::AtomicUsize,
    done: std::sync::Mutex<Option<granary_client::ShutdownReport>>,
}

impl FakeStop {
    fn answering(answer: granary_client::ShutdownReport) -> Self {
        Self {
            answer,
            panics: false,
            held: std::sync::Mutex::new(None),
            began: std::sync::atomic::AtomicUsize::new(0),
            done: std::sync::Mutex::new(None),
        }
    }
}

impl DaemonStop for FakeStop {
    fn begin(&self, _trigger: granary_client::ShutdownTrigger) -> granary_client::ShutdownReport {
        self.began.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert!(
            !self.panics,
            "simulated shutdown panic, for the outcome guard's own test"
        );
        if let Some(held) = self.held.lock().unwrap().take() {
            let _ = held.recv();
        }
        *self.done.lock().unwrap() = Some(self.answer);
        self.answer
    }
    fn expire(&self) {}
    fn report(&self) -> Option<granary_client::ShutdownReport> {
        *self.done.lock().unwrap()
    }
}

/// A shutdown thread that cannot be spawned sends the coordinator straight
/// to the unmount with no report; the session end follows, and the report
/// is then read from the handle, which `destroy` has run on the session-end
/// path.
#[test]
fn coordinator_spawn_failure_falls_back() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGTERM")).unwrap();
    let calls = Calls::default();
    let started = calls.clone();
    let joins = calls.clone();
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        Some(EngineStop {
            start: move |_| {
                started.push("start");
                Err(std::io::Error::other("no thread"))
            },
            expire: || unreachable!("no further signal"),
        }),
        unmounting(&calls, &tx, vec![Exit::Teardown, Exit::SessionEnded]),
        || unreachable!("the plain unmount succeeded"),
        move || joins.push("join"),
        LONG_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    let handle = FakeStop::answering(committed());
    *handle.done.lock().unwrap() = Some(committed());
    assert_eq!(
        (
            calls.taken(),
            coordinated.report,
            shutdown_report(coordinated.report, Some(&handle)),
            shutdown_report(
                Some(report_of(granary_client::ShutdownOutcome::Clean)),
                Some(&handle)
            ),
        ),
        (
            vec!["start", "unmount", "join"],
            None,
            Some(committed()),
            Some(report_of(granary_client::ShutdownOutcome::Clean)),
        ),
        "(calls, the coordinator's report, the report read after, a message outranking the handle)"
    );
}

/// Each shutdown thread sends exactly one `Outcome`, on real threads: a
/// `begin` that returns sends its report and nothing more, and one that
/// panics sends one lost report; either way the channel then disconnects,
/// so nothing else follows. A guard that also sent on every drop sends a
/// second outcome after the real one; no guard sends nothing on a panic.
#[test]
fn outcome_guard_sends_exactly_one_outcome() {
    let mut rows = Vec::new();
    for panics in [false, true] {
        let (tx, rx) = std::sync::mpsc::channel();
        let stop = std::sync::Arc::new(FakeStop {
            panics,
            ..FakeStop::answering(committed())
        });
        start_shutdown(stop.clone(), tx, granary_client::ShutdownTrigger::Signal).unwrap();
        let first = rx.recv_timeout(std::time::Duration::from_secs(20));
        let then = rx.recv_timeout(std::time::Duration::from_secs(20));
        rows.push((panics, first, then));
    }
    assert_eq!(
        rows,
        vec![
            (
                false,
                Ok(Exit::Outcome(committed())),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
            ),
            (
                true,
                Ok(Exit::Outcome(granary_client::ShutdownReport::lost())),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
            ),
        ],
        "(begin panics, first message, what follows)"
    );
}

/// With no engine and only a signal, the unmount runs before the join, and
/// the join follows the session end the unmount brings, never the unmount
/// itself. `detach` does not run: the plain unmount succeeded.
#[test]
fn coordinator_unmounts_before_it_joins() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGTERM")).unwrap();
    let calls = Calls::default();
    let joins = calls.clone();
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        None::<NoEngine>,
        unmounting(&calls, &tx, vec![Exit::SessionEnded]),
        || unreachable!("detach must not run when the plain unmount already succeeded"),
        move || joins.push("join"),
        LONG_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(
        (
            coordinated.arm,
            coordinated.unmount.is_ok(),
            coordinated.detach.is_none(),
            calls.taken(),
        ),
        (Exit::Signal("SIGTERM"), true, true, vec!["unmount", "join"]),
        "(arm, unmounted, detach not run, calls)"
    );
}

/// A session end alone reaches the unmount when the check permits it,
/// then joins at once without a signal or a grace wait.
#[test]
fn coordinator_terminates_on_session_ended_alone_no_signal_ever_sent() {
    let (tx, rx) = std::sync::mpsc::channel();
    let sender = std::thread::spawn(move || {
        tx.send(Exit::SessionEnded)
            .unwrap_or_else(|e| panic!("{e}"));
    });
    sender
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        None::<NoEngine>,
        || Ok(()),
        || unreachable!("detach must not run when the plain unmount already succeeded"),
        || 42,
        LONG_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(coordinated.arm, Exit::SessionEnded);
    assert!(coordinated.unmount.is_ok());
    assert!(coordinated.detach.is_none(), "detach must not have run");
    assert_eq!(coordinated.joined, Some(42));
}

/// A failed unmount with no session end never joins: the session thread may
/// be serving a held descriptor, and joining it is what would hang the
/// coordinator. The unmount's error survives in the returned value.
#[test]
fn coordinator_does_not_join_when_unmount_fails() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGINT"))
        .unwrap_or_else(|e| panic!("{e}"));
    let join_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let join_called_inner = std::sync::Arc::clone(&join_called);
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        None::<NoEngine>,
        || Err(std::io::Error::other("EBUSY")),
        || Ok(()),
        || {
            join_called_inner.store(true, std::sync::atomic::Ordering::SeqCst);
            7
        },
        SHORT_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(coordinated.arm, Exit::Signal("SIGINT"));
    assert!(
        coordinated.unmount.is_err(),
        "the unmount error must reach the caller, not be silently discarded"
    );
    assert!(
        !join_called.load(std::sync::atomic::Ordering::SeqCst),
        "join must not run with no session end"
    );
    assert_eq!(coordinated.joined, None);
}

/// `unmount` succeeding must skip `detach` ENTIRELY — no call at all, not
/// merely a call whose result is discarded — and still join. The
/// `unreachable!` in the closure makes "call `detach` unconditionally" a
/// real panic, not a silent pass.
#[test]
fn coordinator_never_calls_detach_when_unmount_succeeds() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::SessionEnded)
        .unwrap_or_else(|e| panic!("{e}"));
    let join_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let join_called_inner = std::sync::Arc::clone(&join_called);
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        None::<NoEngine>,
        || Ok(()),
        || unreachable!("detach must never be called when the plain unmount succeeded"),
        || {
            join_called_inner.store(true, std::sync::atomic::Ordering::SeqCst);
        },
        LONG_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert!(coordinated.unmount.is_ok());
    assert!(coordinated.detach.is_none());
    assert!(join_called.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(coordinated.joined, Some(()));
}

/// A failed plain `unmount` falls back to `detach` — called for real — and a
/// successful detach does not bring the join back: the connection can
/// outlive a successful `MNT_DETACH` while a file on it stays open, so only
/// a session end permits the join.
#[test]
fn coordinator_calls_detach_and_still_skips_join_when_unmount_fails() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGTERM"))
        .unwrap_or_else(|e| panic!("{e}"));
    let detach_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let detach_called_inner = std::sync::Arc::clone(&detach_called);
    let join_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let join_called_inner = std::sync::Arc::clone(&join_called);
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        None::<NoEngine>,
        || Err(std::io::Error::other("EBUSY")),
        move || {
            detach_called_inner.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        },
        || {
            join_called_inner.store(true, std::sync::atomic::Ordering::SeqCst);
        },
        SHORT_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert!(coordinated.unmount.is_err());
    assert!(detach_called.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(coordinated.detach, Some(Ok(())));
    assert!(!join_called.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(coordinated.joined, None);
}

/// When BOTH the plain unmount and the `MNT_DETACH` fallback fail, both
/// failures survive in the returned value, and with no session end there is
/// no join.
#[test]
fn coordinator_reports_both_unmount_and_detach_failures() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGTERM"))
        .unwrap_or_else(|e| panic!("{e}"));
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        None::<NoEngine>,
        || Err(std::io::Error::other("EBUSY")),
        || {
            Err(DetachFailure::Operation(
                granary_client::FailureClass::Refused,
            ))
        },
        || unreachable!("no session end came"),
        SHORT_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert!(coordinated.unmount.is_err());
    assert_eq!(
        coordinated.detach,
        Some(Err(granary_client::FailureClass::Refused))
    );
    assert_eq!(coordinated.joined, None);
}

/// Only a failed identity check overrides a clean join with confirmed absence.
#[test]
fn coordinator_distinguishes_target_checks_from_detach_failures() {
    use granary_client::FailureClass;
    #[cfg(target_os = "linux")]
    use granary_fuse::UnmountError;
    let DetachTarget::Unavailable(why) = detach_target_for(Path::new("/")) else {
        panic!("a root cannot be a detach target");
    };
    for (failure, refused) in [
        (DetachFailure::Operation(FailureClass::Io), false),
        (DetachFailure::Operation(why.class), false),
        (
            DetachFailure::TargetCheck(std::io::Error::other("covered")),
            true,
        ),
        #[cfg(target_os = "linux")]
        (
            UnmountError::TargetCheck(std::io::Error::other("covered")).into(),
            true,
        ),
        #[cfg(target_os = "linux")]
        (
            UnmountError::NoFinalComponent {
                requested: "/".into(),
            }
            .into(),
            false,
        ),
        #[cfg(target_os = "linux")]
        (
            UnmountError::ParentNotCanonical {
                requested: "/link/gran".into(),
                lexical_parent: "/link".into(),
                canonical_parent: "/real".into(),
            }
            .into(),
            false,
        ),
    ] {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Exit::Signal("SIGTERM")).unwrap();
        tx.send(Exit::SessionEnded).unwrap();
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            None::<NoEngine>,
            || Err(std::io::Error::from_raw_os_error(libc::EBUSY)),
            || Err(failure),
            || Ok(Ok(())),
            LONG_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        if refused {
            assert_eq!(
                coordinated.unmount.as_ref().unwrap_err().to_string(),
                "covered"
            );
        }
        let session = session_verdict(
            coordinated.refused,
            coordinated.worker_panicked,
            unmount_evidence(coordinated.arm, coordinated.unmount, coordinated.detach),
            coordinated.joined,
            || Ok(false),
            || None,
        );
        let expected = if refused {
            MountOutcome::RuntimeFailure
        } else {
            MountOutcome::Clean
        };
        assert_eq!(
            (
                coordinated.refused,
                mount_shutdown_outcome(None, false, &session, None)
            ),
            (refused, expected)
        );
    }
}

/// A detach helper that timed out may have detached the mount before it was
/// killed. It is an ordinary failed detach, not a refused check, so the
/// daemon's final reading of the mount table decides the guidance and the exit.
#[cfg(target_os = "linux")]
#[test]
fn a_timed_out_detach_helper_leaves_the_exit_to_the_final_listing() {
    for (ended, listed, guided, expected) in [
        (true, Some(false), false, MountOutcome::Clean),
        (false, Some(false), false, MountOutcome::CacheCloseFailed),
        (true, Some(true), true, MountOutcome::RuntimeFailure),
        (false, Some(true), true, MountOutcome::RuntimeFailure),
        (true, None, true, MountOutcome::RuntimeFailure),
    ] {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Exit::Signal("SIGTERM")).unwrap();
        if ended {
            tx.send(Exit::SessionEnded).unwrap();
        }
        let coordinated = run_coordinator(
            &rx,
            || (),
            || Ok(UnmountAction::Proceed),
            None,
            None::<NoEngine>,
            || Err(std::io::Error::from_raw_os_error(libc::EBUSY)),
            || {
                Err(granary_fuse::UnmountError::FusermountTimedOut {
                    binary: "/usr/bin/fusermount3".into(),
                    timeout: std::time::Duration::from_secs(10),
                    attempts: Vec::new(),
                    reap: Ok(()),
                }
                .into())
            },
            || Ok(Ok(())),
            SHORT_GRACE,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        assert!(!coordinated.refused);
        let listing = || listed.ok_or_else(|| std::io::Error::other("unreadable"));
        let guidance = unmount_guidance(Path::new("/mnt/gran"), &listing(), None);
        let session = session_verdict(
            coordinated.refused,
            coordinated.worker_panicked,
            unmount_evidence(coordinated.arm, coordinated.unmount, coordinated.detach),
            coordinated.joined,
            listing,
            || None,
        );
        assert_eq!(
            (
                guidance.is_some(),
                mount_shutdown_outcome(None, false, &session, None)
            ),
            (guided, expected),
            "ended={ended} listed={listed:?}"
        );
    }
}

/// Two signals queued before the coordinator reads either: the first is
/// the arm and starts the shutdown, the second expires it, and the start's
/// outcome, queued behind both, is the report. A coordinator that drained
/// to the last message, or started on each, fails the calls.
#[test]
fn coordinator_starts_on_the_first_of_two_queued_signals_and_the_second_expires() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(Exit::Signal("SIGTERM")).unwrap();
    tx.send(Exit::Signal("SIGINT")).unwrap();
    let calls = Calls::default();
    let joins = calls.clone();
    let coordinated = run_coordinator(
        &rx,
        || (),
        || Ok(UnmountAction::Proceed),
        None,
        Some(answering(&calls, &tx, Some(committed()))),
        unmounting(&calls, &tx, vec![Exit::SessionEnded]),
        || unreachable!("the plain unmount succeeded"),
        move || joins.push("join"),
        LONG_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    assert_eq!(
        (coordinated.arm, calls.taken(), coordinated.report),
        (
            Exit::Signal("SIGTERM"),
            vec!["start", "expire", "unmount", "join"],
            Some(committed())
        ),
        "(arm, calls, report)"
    );
}

// ------------------------------------------------- MOUNT_HELP content

#[test]
fn mount_help_states_trust_mode_is_required_and_why() {
    assert!(MOUNT_HELP.contains("REQUIRED"));
    assert!(MOUNT_HELP.contains("long-lived and ambient"));
    assert!(MOUNT_HELP.contains("silently"));
}

#[test]
fn mount_help_states_reset_floor_is_discouraged_and_why() {
    assert!(MOUNT_HELP.contains("--reset-floor is DISCOURAGED"));
    assert!(MOUNT_HELP.contains("anchors/<volume>.mount"));
    assert!(MOUNT_HELP.contains("re-poison"));
}

/// The help requires `--cache-dir` for an explicit connection and makes it
/// optional for a configured volume.
#[test]
fn mount_help_states_cache_dir_is_required_and_why() {
    assert!(MOUNT_HELP.contains("--cache-dir <path> is REQUIRED"));
    // Only the form that names a configured volume makes it optional.
    let (by_name, plain) = MOUNT_HELP
        .split_once("gran mount <volume> <mountpoint>")
        .unwrap();
    assert!(by_name.contains("[--cache-dir <path>]"));
    assert!(!plain.contains("[--cache-dir"));
    assert!(plain.contains("read path serves through it"));
}

/// The help advertises the foreground default and the compatibility switch.
#[test]
fn mount_help_states_foreground_is_the_default() {
    assert!(MOUNT_HELP.contains("gran mount runs in the foreground by default."));
    assert!(MOUNT_HELP.contains("[--foreground]"));
}

#[test]
fn mount_help_states_the_allow_other_security_consequence() {
    assert!(MOUNT_HELP.contains("every local user"));
    assert!(MOUNT_HELP.contains("read"));
    assert!(MOUNT_HELP.contains("signed exec"));
    assert!(MOUNT_HELP.contains("own credentials"));
}

/// Installs a card for `volume` and resolves its default mount by root.
fn root_mount_from_card(
    scratch: &MountScratchDir,
    volume: &str,
) -> (granary_client::ConfiguredVolume, MountConnection) {
    let (cards, _) = install_mount_card(&scratch.0, volume, |_| {});
    configured_mount(OsStr::new(volume), None, 0, &cards, &|message| {
        panic!("{message}")
    })
    .unwrap()
}

/// Each condition independently suppresses advice for the successful startup callback.
#[test]
fn mount_sharing_notice_requires_a_private_manual_root_snapshot_by_name() {
    let scratch = MountScratchDir::new();
    let volume = "example.com/tools";
    let (name, mut connection) = root_mount_from_card(&scratch, volume);
    let args = parse_mount(&[osstr(volume)]).unwrap();
    assert_eq!(
        mount_sharing_notice(&args, &connection, Some(&name), 0).as_deref(),
        Some(
            "Only root can read this mount. To let every local user read the entire volume and run its programs, unmount it and run `gran mount example.com/tools --allow-other`."
        ),
    );
    assert!(
        mount_sharing_notice(&args, &connection, Some(&name), 1000).is_none(),
        "ordinary user"
    );
    assert!(
        mount_sharing_notice(&args, &connection, None, 0).is_none(),
        "no resolved card name"
    );
    let explicit = parse_mount(&mount_argv(&["--root-key", &root_key_str()])).unwrap();
    assert!(
        mount_sharing_notice(&explicit, explicit.explicit(), None, 0).is_none(),
        "bare volume"
    );
    let mut unexpected = Vec::new();
    for (words, context) in [
        (&[volume, "--allow-other"][..], "already shared"),
        (&[volume, "/mnt/tools"], "explicit mountpoint"),
        (
            &[volume, "/gran/example.com/tools"],
            "explicit default path",
        ),
        (&["--systemd-instance", "example.com-tools"], "boot service"),
    ] {
        let args = parse_mount(&words.iter().copied().map(osstr).collect::<Vec<_>>()).unwrap();
        if mount_sharing_notice(&args, &connection, Some(&name), 0).is_some() {
            unexpected.push(context);
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected notice for {unexpected:?}"
    );
    connection.writable = true;
    assert!(
        mount_sharing_notice(&args, &connection, Some(&name), 0).is_none(),
        "writable"
    );
    connection.writable = false;
    connection.root_key = None;
    connection.trust_server = true;
    let trust_server_notice = mount_sharing_notice(&args, &connection, Some(&name), 0);
    connection.trust_server = false;
    connection.manifest_root = Some(GrainId::of(b"manifest"));
    assert_eq!(
        (
            trust_server_notice,
            mount_sharing_notice(&args, &connection, Some(&name), 0)
        ),
        (None, None),
        "trust server and manifest root respectively",
    );
}

/// Replay carries explicit repeatable options and uses shell-safe values.
#[test]
fn mount_sharing_notice_keeps_repeatable_options() {
    let scratch = MountScratchDir::new();
    let volume = "example.com/latest-tools";
    let (name, connection) = root_mount_from_card(&scratch, volume);
    let (logging, words) = crate::logging::Flags::split(
        [
            "--quiet",
            "--log-format",
            "json",
            "--cache-size",
            "2GiB",
            "--seq",
            "42",
            "--foreground",
            "--force",
            "--wait-for-server",
            "--uid",
            "27",
            "--",
            volume,
        ]
        .map(osstr),
    )
    .unwrap();
    let mut args = parse_mount(&words).unwrap();
    args.logging = logging;
    let notice = mount_sharing_notice(&args, &connection, Some(&name), 0).unwrap();
    assert!(notice.ends_with("unmount it and run `gran --quiet --log-format 'json' mount example.com/latest-tools --cache-size '2GiB' --foreground --uid '27' --wait-for-server --seq '42' --force --allow-other`."), "{notice}");
}

/// Options unsafe to replay or print leave only the switch in the notice.
#[test]
fn mount_sharing_notice_falls_back_to_the_switch() {
    let scratch = MountScratchDir::new();
    let volume = "example.com/tools";
    let (name, connection) = root_mount_from_card(&scratch, volume);
    let mut unexpected = Vec::new();
    for options in [
        &["--reset-floor"][..],
        &["--cache-dir", "/var/cache/tools-link"],
        &["--cache-dir", "./tools-cache"],
        &[
            "--wire-snapshot",
            "/tmp/snap.json",
            "--wire-run-id",
            "run-1",
            "--wire-role",
            "client-1",
        ],
        &[
            "--metrics-listen",
            "127.0.0.1:3000",
            "--metrics-token-file",
            "private token path",
            "--metrics-tls-cert",
            "cert",
            "--metrics-tls-key",
            "key",
        ],
    ] {
        let words = std::iter::once(volume).chain(options.iter().copied());
        let args = parse_mount(&words.map(osstr).collect::<Vec<_>>()).unwrap();
        let notice = mount_sharing_notice(&args, &connection, Some(&name), 0);
        if notice.as_deref()
            != Some(
                "Only root can read this mount. To let every local user read the entire volume and run its programs, unmount it and use `--allow-other` on your next mount.",
            )
        {
            unexpected.push((options, notice));
        }
    }
    assert!(unexpected.is_empty(), "unexpected notices: {unexpected:?}");
}

/// A notice never echoes private log destinations or configuration paths.
#[test]
fn mount_sharing_notice_omits_private_logging_paths() {
    let scratch = MountScratchDir::new();
    let volume = "example.com/tools";
    let (name, connection) = root_mount_from_card(&scratch, volume);
    for flag in ["--log-file", "--log-config"] {
        let (logging, words) =
            crate::logging::Flags::split([flag, "private path", "mount", volume].map(osstr))
                .unwrap();
        let mut args = parse_mount(words.get(1..).unwrap()).unwrap();
        args.logging = logging;
        let notice = mount_sharing_notice(&args, &connection, Some(&name), 0).unwrap();
        assert!(
            notice.ends_with("use `--allow-other` on your next mount."),
            "{notice}"
        );
        assert!(!notice.contains("private path"), "{notice}");
    }
}

#[test]
fn mount_help_states_the_exit_codes() {
    assert!(MOUNT_HELP.contains("0 clean"));
    assert!(MOUNT_HELP.contains("1 runtime failure"));
    assert!(MOUNT_HELP.contains("2 usage error"));
    assert!(MOUNT_HELP.contains("3 unmounted"));
    assert!(MOUNT_HELP.contains("cache could not be closed cleanly"));
    assert!(MOUNT_HELP.contains("4 shutdown stopped, everything kept"));
    assert!(MOUNT_HELP.contains("5 fenced"));
    assert!(MOUNT_HELP.contains("--shutdown-bound <seconds>"));
}

/// Each status line, from the report alone and the store as the operator
/// gave it: a stopped shutdown names what cut it from the recorded cut, a
/// report without counts says so, a read-only mount prints nothing, a
/// writable one with no report says the shutdown did not run, and no line
/// promises automatic recovery of fenced or damaged state. A line that ignored the
/// recorded cut prints the bound for the signal's cut.
/// A daemon's ending as the status line reads it, and the line it prints.
type StatusRow<'a> = (
    Option<(Option<granary_client::ShutdownReport>, &'a Path)>,
    Option<String>,
);

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of every status line, each spelled out in full"
)]
fn shutdown_status_lines() {
    use granary_client::{
        FailureClass, Residue, ShutdownCause as C, ShutdownCut, ShutdownOutcome as O,
        ShutdownReport,
    };
    let store = Path::new("rel/store dir");
    let left = Some(Residue {
        files: 3,
        bytes: 912,
        operations: 5,
    });
    let report = |outcome, cut, residue| ShutdownReport {
        outcome,
        cut,
        residue,
        elapsed_ms: 1234,
    };
    let kept = "the overlay, staging and intent are kept in rel/store dir: preserve it; the next \
                mount with this store can finish interrupted non-fenced shutdown before serving; fenced or damaged state needs explicit recovery";
    let rows: Vec<StatusRow<'_>> =
        vec![
        (None, None),
        (
            Some((None, store)),
            Some(
                "gran mount: the shutdown did not run; the overlay is kept in rel/store dir: \
                 preserve it; the next mount with this store can finish interrupted non-fenced shutdown before serving; fenced or damaged state needs explicit recovery"
                    .to_owned(),
            ),
        ),
        (
            Some((Some(report(O::Committed(9), None, None)), store)),
            Some("gran mount: shutdown committed seq=9 in 1234 ms".to_owned()),
        ),
        (
            Some((Some(report(O::Clean, None, None)), store)),
            Some("gran mount: shutdown had nothing to commit".to_owned()),
        ),
        (
            Some((
                Some(report(O::Incomplete(C::Deadline), Some(ShutdownCut::Bound), left)),
                store,
            )),
            Some(format!(
                "gran mount: shutdown stopped at its bound after 1234 ms: 3 files (912 bytes) \
                 unsynced, 5 operations uncommitted; {kept}"
            )),
        ),
        (
            Some((
                Some(report(O::Incomplete(C::Deadline), Some(ShutdownCut::Signal), left)),
                store,
            )),
            Some(format!(
                "gran mount: shutdown stopped by a signal after 1234 ms: 3 files (912 \
                 bytes) unsynced, 5 operations uncommitted; {kept}"
            )),
        ),
        (
            Some((
                Some(report(
                    O::Incomplete(C::Failed(FailureClass::Unavailable)),
                    None,
                    None,
                )),
                store,
            )),
            Some(format!(
                "gran mount: shutdown failed (unavailable) after 1234 ms: what was left could \
                 not be read; {kept}"
            )),
        ),
        (
            Some((Some(report(O::Incomplete(C::Internal), None, left)), store)),
            Some(format!(
                "gran mount: shutdown lost its sequence after 1234 ms: 3 files (912 bytes) \
                 unsynced, 5 operations uncommitted; {kept}"
            )),
        ),
        (
            Some((Some(report(O::Fenced, None, left)), store)),
            Some(
                "gran mount: shutdown fenced after 1234 ms: 3 files (912 bytes) unsynced, \
                 5 operations uncommitted; the authority refused this mount's \
                 ownership or its commit; the overlay is kept in rel/store dir: preserve it; \
                 recovery is explicit"
                    .to_owned(),
            ),
        ),
    ];
    let mut cases = 0;
    for (ending, expected) in rows {
        let line = shutdown_status_line("gran mount", ending);
        assert!(
            !line
                .as_deref()
                .is_some_and(|line| line.contains("again to finish")),
            "{line:?}"
        );
        assert_eq!(line, expected, "{ending:?}");
        cases += 1;
    }
    assert_eq!(cases, 9);
}

#[test]
fn native_writable_opt_in_and_read_only_argument_matrix() {
    let key = root_key_str();
    let manifest = GrainId::of(b"synthetic manifest").to_string();
    let mut cases = 0;
    for mode in [
        vec!["--root-key", key.as_str()],
        vec!["--trust-server"],
        vec!["--manifest-root", manifest.as_str()],
    ] {
        let mut native = mode.clone();
        native.extend([
            "--foreground",
            "--cache-dir",
            "cache",
            "--seq",
            "9",
            "--reset-floor",
            "--uid",
            "17",
            "--gid",
            "18",
        ]);
        let accepted = parse_mount(&mount_argv(&native)).unwrap();
        assert_eq!(
            (
                accepted.explicit().writable,
                accepted.key_seed.is_none(),
                accepted.seq,
                accepted.reset_floor,
                accepted.uid,
                accepted.gid
            ),
            (false, true, Some(9), true, Some(17), Some(18))
        );
        for operand in [
            vec!["--key-seed", "seed"],
            vec!["--store-dir", "store"],
            vec!["--contention-rate", "0.25"],
            vec!["--client-cert", "certificate"],
            vec!["--client-key", "tls-key"],
            vec!["--credential-context", "service"],
        ] {
            let mut refused = native.clone();
            refused.extend(operand);
            assert_eq!(
                parse_mount(&mount_argv(&refused)).unwrap_err(),
                "writable operands require --writable"
            );
            cases += 1;
        }
        let helper_mode = if mode[0] == "--root-key" {
            format!("root_key={key}")
        } else if mode[0] == "--trust-server" {
            "trust_server".to_owned()
        } else {
            format!("manifest_root={manifest}")
        };
        let helper = format!(
            "endpoint=https://h,pin={},{helper_mode},foreground,cache_dir=cache",
            a_pin()
        );
        let result =
            parse_mount_gran(&[osstr("v"), osstr("mountpoint"), osstr("-o"), osstr(&helper)]);
        assert_eq!(result.is_ok(), mode[0] == "--root-key");
        cases += 1;
    }
    let writable = parse_mount(&mount_argv(&[
        "--writable",
        "--root-key",
        &key,
        "--key-seed",
        "seed",
        "--store-dir",
        "store",
        "--client-cert",
        "certificate",
        "--client-key",
        "tls-key",
        "--credential-context",
        "service",
        "--cache-dir",
        "cache",
        "--foreground",
        "--reset-floor",
    ]))
    .unwrap();
    assert!(
        writable.explicit().writable
            && writable.reset_floor
            && writable.key_seed.is_some()
            && writable.credential.context.is_some()
    );
    assert_eq!(cases, 21);
}

#[test]
fn writable_opt_in_is_a_flag_and_reserved_selectors_reach_common_refusal() {
    let key = root_key_str();
    let read_only = parse_mount(&mount_argv(&[
        "--root-key",
        &key,
        "--cache-dir",
        "--writable",
        "--foreground",
    ]))
    .unwrap();
    assert!(
        !read_only.explicit().writable,
        "a path operand cannot opt into writable admission"
    );
    let mut cases = 0;
    for seq in ["0", "18446744073709551615"] {
        let writable = parse_mount(&mount_argv(&[
            "--root-key",
            &key,
            "--seq",
            seq,
            "--writable",
        ]))
        .unwrap();
        assert!(writable.explicit().writable && writable.seq.is_some());
        assert!(parse_mount(&mount_argv(&["--root-key", &key, "--seq", seq])).is_err());
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// `--commit-on-sync` is a valueless writable operand: absent, a writable
/// mount keeps the durable-prepared profile; given, once or twice and in
/// any position, it selects the published one. It swallows no following
/// operand, the writable classifier reads past it, a mount without
/// `--writable` refuses it, and the mount helper's vocabulary has no key
/// for it.
#[test]
fn projected_profile_and_sync_flags() {
    use granary_client::SyncProfile::{DurablePrepared, Published};
    let key = root_key_str();
    let writable = ["--writable", "--root-key", key.as_str()];
    let profile = |extra: &[&str]| {
        parse_mount(&mount_argv(extra)).map(|args| (sync_profile(&args), args.seq, args.cache_dir))
    };
    let mut cases = 0;
    for (extra, expected) in [
        (writable.to_vec(), Ok((DurablePrepared, None, None))),
        (
            [writable.as_slice(), &["--commit-on-sync"]].concat(),
            Ok((Published, None, None)),
        ),
        (
            [
                &["--commit-on-sync"],
                writable.as_slice(),
                &["--commit-on-sync"],
            ]
            .concat(),
            Ok((Published, None, None)),
        ),
        // The value-taking flag after it keeps its own value.
        (
            [
                writable.as_slice(),
                &["--commit-on-sync", "--cache-dir", "cache"],
            ]
            .concat(),
            Ok((Published, None, Some(PathBuf::from("cache")))),
        ),
        // Seq 0 parses only as a writable seq, so the classifier must read
        // `--writable` past the flag before it.
        (
            vec![
                "--seq",
                "0",
                "--commit-on-sync",
                "--writable",
                "--root-key",
                &key,
            ],
            Ok((Published, Some(0), None)),
        ),
        (
            vec!["--root-key", &key, "--commit-on-sync"],
            Err("writable operands require --writable".to_owned()),
        ),
    ] {
        assert_eq!(profile(&extra), expected, "{extra:?}");
        cases += 1;
    }
    let helper = format!(
        "endpoint=https://h,pin={},root_key={key},commit_on_sync",
        a_pin()
    );
    assert_eq!(
        parse_mount_gran(&[osstr("v"), osstr("/mnt"), osstr("-o"), osstr(&helper)]).unwrap_err(),
        "mount.gran: unknown -o option commit_on_sync"
    );
    let opt_in = MOUNT_HELP
        .lines()
        .find(|line| line.trim_start().starts_with("Writable opt-in:"))
        .unwrap();
    assert!(opt_in.contains("--writable [--commit-on-sync]"), "{opt_in}");
    assert_eq!(cases, 6);
}

#[test]
fn writable_retry_rng_uses_process_entropy() {
    let source = include_str!("../attach.rs");
    let body = source
        .split("fn writable_mount_attempt(")
        .nth(1)
        .unwrap()
        .split("pub(crate) fn cmd_mount")
        .next()
        .unwrap();
    assert!(
        body.contains("granary_core::rng::ProcessRng::new()"),
        "production writable retry jitter must use process entropy"
    );
    assert!(!body.contains("SeededRng"));
}

#[test]
fn writable_scope_rejects_invalid_endpoint_and_pin_capacity() {
    use std::cell::RefCell;
    for (endpoint, rule) in [
        (
            "https://user@fixture.invalid",
            "endpoint userinfo is not permitted",
        ),
        (
            "https://fixture.invalid/?token=private-sentinel",
            "invalid endpoint URL",
        ),
        ("https://fixture.invalid", "tls pin set is invalid"),
    ] {
        let mut args = parse_mount(&mount_argv(&[
            "--writable",
            "--foreground",
            "--endpoint",
            "https://fixture.invalid",
            "--credential-context",
            "fixture",
            "--pin",
            &a_pin(),
        ]))
        .unwrap();
        args.explicit_mut().endpoint = endpoint.to_owned();
        if endpoint == "https://fixture.invalid" {
            args.explicit_mut().tls_pins = vec![[1; 32]; 1025];
        }
        let output = RefCell::new(String::new());
        let report =
            |message: std::fmt::Arguments<'_>| output.borrow_mut().push_str(&message.to_string());
        let result = writable_mount_attempt(
            &args,
            args.explicit(),
            &process_credentials(),
            None,
            &mut Vec::new(),
            &report,
        );
        assert!(result.is_err());
        assert_eq!(
            output.into_inner(),
            format!(
                "gran mount: WritableScopeRefused: --endpoint, --pin and --credential-context do not form a valid scope: {rule}"
            ),
            "mount must validate the shared publication scope"
        );
    }
}

/// The attachment refusal gives the cause on one terminal line.
#[test]
fn writable_attach_diagnostic_gives_the_cause() {
    assert_eq!(
        super::writable_attach_diagnostic(
            Path::new("/mnt/a\nb"),
            &std::io::Error::other("no fuse device")
        ),
        r"GranaryFS could not attach the writable mount at /mnt/a\nb (no fuse device), so check the FUSE device and mountpoint before retrying (WritableMountAttachFailed)."
    );
}

/// The mount prints a retry only when the blocked journal is waiting for an answer.
#[test]
fn writable_mount_diagnoses_blocked_journal_and_damaged_content() {
    use granary_client::{
        CoordinationError, FailureClass, OverlayError, SelectedProofError, WritableStartError,
    };

    let words = mount_argv(&["--writable", "--store-dir", "/srv/work's store"]);
    let args = parse_mount(&words).unwrap();
    let reason = |reason: &str| WritableStartError::RefusedBecause {
        name: "WritableRecoveryRequired",
        class: FailureClass::Refused,
        reason: reason.to_owned(),
    };
    let awaiting = writable_start_diagnostic(&reason("publication-answer"), &args, args.explicit());
    assert_eq!(
        awaiting.lines().next(),
        Some(
            "Recovery has no answer for a saved publication attempt, so retry when the server is reachable (WritableRecoveryRequired: publication-answer)."
        )
    );
    assert_eq!(
        crate::terminal::shell_command_args(&awaiting, "mount"),
        words
    );

    for (error, label) in [
        (
            reason("selected-root-damaged"),
            "WritableRecoveryRequired: selected-root-damaged",
        ),
        (
            CoordinationError::Overlay(OverlayError::ContentCorrupt).into(),
            "WritableRecoveryRequired",
        ),
        (
            CoordinationError::Overlay(OverlayError::SelectedProof(SelectedProofError::Damaged))
                .into(),
            "WritableRecoveryRequired: selected-root-damaged",
        ),
    ] {
        assert_eq!(
            writable_start_diagnostic(&error, &args, args.explicit()),
            format!(
                "Recovery could not verify the saved evidence, so keep the store and have the volume administrator inspect it ({label})."
            )
        );
    }
}

/// The refused view gives the cause and the full mount invocation.
#[test]
fn refused_read_view_tells_the_operator_how_to_retry() {
    use granary_client::{MountError, WritableStartError};

    let words = mount_argv(&["--writable", "--store-dir", "/srv/store"]);
    let args = parse_mount(&words).unwrap();
    let error = WritableStartError::ReadView(MountError::Runtime("no worker".into()));
    let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
    assert!(diagnostic.starts_with(
        "GranaryFS could not open the published view (could not build a runtime for this mount: no worker), so correct the cause before retrying (WritableReadViewRefused).\n"
    ));
    assert_eq!(
        crate::terminal::shell_command_args(&diagnostic, "mount"),
        words
    );
}

#[derive(Debug, Default)]
struct LiveBackend {
    nodes: Vec<granary_fuse::OverlayNode>,
    identities: BTreeMap<u64, Vec<granary_core::manifest::Name>>,
    query_calls: Vec<&'static str>,
    whole_views: usize,
    bound_writes: Vec<(u64, u64, Vec<u8>, bool)>,
    bound_setters: Vec<(u64, Option<u64>, Option<bool>)>,
    boundary: Option<std::sync::Arc<dyn granary_fuse::ViewBoundary>>,
    /// How long its shutdown takes, as a cache close that compacts would.
    close_delay: std::time::Duration,
    /// Hold the cache close until the fixture writes `close.go` here.
    #[cfg(target_os = "linux")]
    close_gate: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    read_probe: Option<Arc<daemon_linux::ReadProbe>>,
    /// Optional real cache for lifecycle tests that check its crash marker.
    cache: Option<Cache>,
    /// Each `shutdown` and `abandon`, in order.
    endings: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
}

impl SupportBackend for LiveBackend {
    fn bundle_cache(&self) -> Result<BundleCache, BundleRefusal> {
        Ok(BundleCache::ReadOnlyDegraded)
    }
}

fn live_metadata(
    nodes: &[granary_fuse::OverlayNode],
    path: &[granary_core::manifest::Name],
) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
    let node = nodes
        .iter()
        .find(|n| n.path == path)
        .ok_or(granary_fuse::WriteError::Missing)?
        .clone();
    let nlink = if node.kind == granary_vfs::NodeKind::Dir {
        2 + u32::try_from(
            nodes
                .iter()
                .filter(|n| {
                    n.kind == granary_vfs::NodeKind::Dir
                        && n.path.len() == path.len() + 1
                        && n.path.starts_with(path)
                })
                .count(),
        )
        .unwrap()
    } else {
        1
    };
    Ok(granary_fuse::OverlayMetadata {
        inode: node.stage.unwrap_or(0),
        node,
        nlink,
    })
}
impl granary_vfs::GrainFetch for LiveBackend {
    /// Runs the configured read probe when the Linux fixture supplies one.
    fn grain(&mut self, _: &GrainId, _: u32) -> Result<Vec<u8>, granary_vfs::GrainUnavailable> {
        #[cfg(target_os = "linux")]
        if let Some(probe) = &self.read_probe {
            return probe.fetch();
        }
        Err(granary_vfs::GrainUnavailable::new(
            "fixture has no read probe",
        ))
    }

    fn grain_pair(
        &mut self,
        first: granary_vfs::GrainSlice,
        second: granary_vfs::GrainSlice,
    ) -> Option<Result<[Vec<u8>; 2], granary_vfs::GrainUnavailable>> {
        self.query_calls.push("pair");
        assert_eq!(
            (first.id, second.id),
            (GrainId::of(b"abc"), GrainId::of(b"def"))
        );
        Some(Ok([b"abc".to_vec(), b"def".to_vec()]))
    }
}
impl granary_fuse::MountBackend for LiveBackend {
    type DirectoryCursor = (
        Vec<granary_core::manifest::Name>,
        Option<granary_core::manifest::Name>,
    );
    fn overlay_path(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        self.query_calls.push("path");
        live_metadata(&self.nodes, path)
    }
    fn overlay_lookup(
        &mut self,
        parent: &[granary_core::manifest::Name],
        name: &granary_core::manifest::Name,
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        self.query_calls.push("lookup");
        if live_metadata(&self.nodes, parent)?.node.kind != granary_vfs::NodeKind::Dir {
            return Err(granary_fuse::WriteError::NotDirectory);
        }
        let mut path = parent.to_vec();
        path.push(name.clone());
        live_metadata(&self.nodes, &path)
    }
    fn overlay_directory(
        &mut self,
        path: &[granary_core::manifest::Name],
        after: Option<&granary_core::manifest::Name>,
    ) -> Result<granary_fuse::OverlayDirectory<Self::DirectoryCursor>, granary_fuse::WriteError>
    {
        self.query_calls.push("directory");
        let directory = live_metadata(&self.nodes, path)?;
        if directory.node.kind != granary_vfs::NodeKind::Dir {
            return Err(granary_fuse::WriteError::NotDirectory);
        }
        let mut parent = path.to_vec();
        parent.pop();
        Ok(granary_fuse::OverlayDirectory {
            directory,
            parent: live_metadata(&self.nodes, &parent)?,
            cursor: (path.to_vec(), after.cloned()),
        })
    }
    fn overlay_children(
        &mut self,
        cursor: &Self::DirectoryCursor,
    ) -> Result<granary_fuse::OverlayChildren<Self::DirectoryCursor>, granary_fuse::WriteError>
    {
        self.query_calls.push("children");
        let (parent, after) = cursor;
        let mut paths: Vec<_> = self
            .nodes
            .iter()
            .filter(|n| {
                n.path.len() == parent.len() + 1
                    && n.path.starts_with(parent)
                    && n.path.last() > after.as_ref()
            })
            .map(|n| &n.path)
            .collect();
        paths.sort();
        let entries: Vec<_> = paths
            .iter()
            .take(256)
            .map(|p| live_metadata(&self.nodes, p))
            .collect::<Result<_, _>>()?;
        let next = if paths.len() > 256 {
            Some((
                parent.clone(),
                entries.last().and_then(|e| e.node.path.last()).cloned(),
            ))
        } else {
            None
        };
        Ok(granary_fuse::OverlayChildren { entries, next })
    }
    fn overlay_capacity(
        &mut self,
    ) -> Result<granary_fuse::OverlayCapacity, granary_fuse::WriteError> {
        Err(granary_fuse::WriteError::Unimplemented)
    }
    fn overlay_readlink(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<Vec<u8>, granary_fuse::WriteError> {
        self.query_calls.push("readlink");
        if live_metadata(&self.nodes, path)?.node.kind != granary_vfs::NodeKind::Symlink {
            return Err(granary_fuse::WriteError::Invalid);
        }
        Ok(b"target".to_vec())
    }
    fn prepare_shrink_retry(
        &mut self,
        _request: granary_fuse::MountShrinkRequest,
    ) -> Result<Box<dyn granary_fuse::MountSyncJob>, granary_fuse::MountSyncError> {
        Err(granary_fuse::MountSyncError::InvalidRequest)
    }

    fn prepare_sync(
        &mut self,
        _request: granary_fuse::MountSyncRequest,
    ) -> Result<Box<dyn granary_fuse::MountSyncJob>, granary_fuse::MountSyncError> {
        Err(granary_fuse::MountSyncError::InvalidRequest)
    }

    fn overlay_open(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<Option<u64>, granary_fuse::WriteError> {
        self.query_calls.push("open");
        if live_metadata(&self.nodes, path)?.node.kind != granary_vfs::NodeKind::File {
            return Err(granary_fuse::WriteError::IsDirectory);
        }
        Ok(self
            .identities
            .iter()
            .find_map(|(id, at)| (at == path).then_some(*id)))
    }
    fn overlay_object(
        &mut self,
        object: u64,
    ) -> Result<granary_fuse::OverlayNode, granary_fuse::WriteError> {
        self.query_calls.push("object");
        let path = self
            .identities
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        Ok(live_metadata(&self.nodes, path)?.node)
    }
    fn overlay_close(&mut self, object: u64) -> Result<(), granary_fuse::WriteError> {
        self.query_calls.push("close");
        self.identities
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        Ok(())
    }
    fn prepare_object(&mut self, object: u64) -> Result<(), granary_fuse::WriteError> {
        self.query_calls.push("prepare_object");
        self.identities
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        Ok(())
    }
    fn prepare_detach(
        &mut self,
        _path: &[granary_core::manifest::Name],
    ) -> Result<(), granary_fuse::WriteError> {
        self.query_calls.push("prepare_detach");
        Ok(())
    }
    fn read_object(
        &mut self,
        object: u64,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, granary_fuse::WriteError> {
        self.query_calls.push("read");
        let path = self
            .identities
            .get(&object)
            .ok_or(granary_fuse::WriteError::Missing)?;
        let size = live_metadata(&self.nodes, path)?.node.size;
        Ok(vec![
            b'r';
            usize::try_from(
                size.saturating_sub(offset).min(length as u64)
            )
            .unwrap()
        ])
    }
    fn prepare_overlay(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<(), granary_fuse::WriteError> {
        self.query_calls.push("prepare_path");
        live_metadata(&self.nodes, path)?;
        Ok(())
    }

    fn mutation_readiness(&mut self) -> Result<(), granary_fuse::MountError> {
        Ok(())
    }
    fn overlay_nodes(
        &mut self,
    ) -> Result<Vec<granary_fuse::OverlayNode>, granary_fuse::WriteError> {
        self.whole_views += 1;
        Ok(self.nodes.clone())
    }
    fn overlay_setattr(
        &mut self,
        path: &[granary_core::manifest::Name],
        size: Option<u64>,
        exec: Option<bool>,
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        self.query_calls.push("setattr");
        if size.is_some() {
            self.prepare_overlay(path)?;
        }
        self.overlay_mutate(granary_fuse::OverlayMutation::Setattr { path, size, exec })?;
        self.overlay_path(path)
    }
    fn overlay_mutate(
        &mut self,
        operation: granary_fuse::OverlayMutation<'_>,
    ) -> Result<(), granary_fuse::WriteError> {
        use granary_fuse::OverlayMutation as M;
        match operation {
            M::BoundWrite {
                object,
                offset,
                bytes,
                append,
            } => {
                self.query_calls.push("bound_write");
                self.bound_writes
                    .push((object, offset, bytes.to_vec(), append));
                let path = self
                    .identities
                    .get(&object)
                    .ok_or(granary_fuse::WriteError::Missing)?
                    .clone();
                self.overlay_mutate(M::Write {
                    path: &path,
                    offset,
                    bytes,
                    append,
                })?;
            }
            M::BoundSetattr { object, size, exec } => {
                self.query_calls.push("bound_setattr");
                self.bound_setters.push((object, size, exec));
                let path = self
                    .identities
                    .get(&object)
                    .ok_or(granary_fuse::WriteError::Missing)?
                    .clone();
                self.overlay_mutate(M::Setattr {
                    path: &path,
                    size,
                    exec,
                })?;
            }
            M::Create { path, kind, exec } => self.nodes.push(granary_fuse::OverlayNode {
                path: path.to_vec(),
                kind,
                exec,
                size: 0,
                stage: None,
                modified: None,
            }),
            M::Write {
                path,
                offset,
                bytes,
                append,
            } => {
                let node = self
                    .nodes
                    .iter_mut()
                    .find(|n| n.path == path)
                    .ok_or(granary_fuse::WriteError::Missing)?;
                let offset = if append { node.size } else { offset };
                node.size = node.size.max(offset + bytes.len() as u64);
            }
            M::Setattr { path, size, exec } => {
                let node = self
                    .nodes
                    .iter_mut()
                    .find(|n| n.path == path)
                    .ok_or(granary_fuse::WriteError::Missing)?;
                if let Some(size) = size {
                    node.size = size;
                }
                if let Some(exec) = exec {
                    node.exec = exec;
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    fn callback_observer(&self) -> Option<Arc<dyn granary_fuse::CallbackObserver>> {
        self.read_probe
            .clone()
            .map(|probe| probe as Arc<dyn granary_fuse::CallbackObserver>)
    }

    fn view_boundary(&self) -> Option<std::sync::Arc<dyn granary_fuse::ViewBoundary>> {
        self.boundary.clone()
    }
    /// Simulates a cache close that takes time or waits for the fixture.
    fn shutdown(&mut self) -> Result<(), String> {
        self.endings.lock().unwrap().push("shutdown");
        if let Some(cache) = self.cache.take() {
            Cache::close(cache).map_err(|error| error.to_string())?;
        }
        #[cfg(target_os = "linux")]
        if let Some(directory) = &self.close_gate {
            std::fs::write(directory.join("closing"), b"").unwrap();
            let go = directory.join("close.go");
            for _ in 0..3000 {
                if go.try_exists().unwrap() {
                    return Ok(());
                }
                pause(std::time::Duration::from_millis(10));
            }
            panic!("the fixture did not release the cache close");
        }
        pause(self.close_delay);
        Ok(())
    }
    fn abandon(&mut self) {
        self.endings.lock().unwrap().push("abandon");
        if let Some(cache) = self.cache.take() {
            cache.abandon();
        }
    }
}
#[test]
fn daemon_backend_forwards_create_write_and_live_lookup() {
    use granary_fuse::{MountBackend, OverlayMutation as M};
    let mut backend = DaemonBackend {
        session: LiveBackend::default(),
        cache_close: std::sync::Arc::default(),
        exit: std::sync::mpsc::channel().0,
    };
    let path = vec![granary_core::manifest::Name::new(b"created".to_vec()).unwrap()];
    backend.mutation_readiness().unwrap();
    backend
        .overlay_mutate(M::Create {
            path: &path,
            kind: granary_vfs::NodeKind::File,
            exec: false,
        })
        .unwrap();
    backend
        .overlay_mutate(M::Write {
            path: &path,
            offset: 0,
            bytes: b"bytes",
            append: false,
        })
        .unwrap();
    let metadata = backend.overlay_path(&path).unwrap();
    assert_eq!(
        (
            metadata.node.size,
            metadata.node.kind,
            backend.session.whole_views
        ),
        (5, granary_vfs::NodeKind::File, 0)
    );
}

fn empty_mount_snapshot(include_root: bool, uid: u32) -> Result<Snapshot, SnapshotError> {
    mount_snapshot(&[], include_root, uid)
}

/// Builds a daemon fixture and optionally omits its root to exercise refusal.
fn mount_snapshot(
    entries: &[granary_core::manifest::DirEntry],
    include_root: bool,
    uid: u32,
) -> Result<Snapshot, SnapshotError> {
    let built = granary_core::manifest::build_dir(entries).unwrap();
    let nodes = if include_root {
        built.nodes.into_iter().collect()
    } else {
        BTreeMap::new()
    };
    Snapshot::new(
        nodes,
        built.root,
        granary_core::sheaf::Timestamp { secs: 1, nanos: 0 },
        granary_core::manifest::TreeStats::default(),
        granary_vfs::AttrPolicy { uid, gid: 0 },
        granary_fuse::FUSE_SERVE_LIMITS,
    )
}

/// A view install reaches the session the daemon's wrapper owns, through
/// the same adapter the kernel is served from, and the wrapper still
/// records the session's shutdown for `main`.
#[test]
fn daemon_view_binding_reaches_the_session_and_keeps_shutdown_reporting() {
    use granary_fuse::MountBackend as _;
    let snapshot = empty_mount_snapshot(true, 0).unwrap();
    let cache_close = std::sync::Arc::default();
    let mut backend = DaemonBackend {
        session: LiveBackend::default(),
        cache_close: std::sync::Arc::clone(&cache_close),
        exit: std::sync::mpsc::channel().0,
    };
    let grains = granary_core::manifest::FileGrains::Inline(
        [b"abc", b"def"]
            .map(|bytes| granary_core::manifest::GrainRef {
                id: GrainId::of(bytes),
                unpacked_len: 3,
            })
            .to_vec(),
    );
    assert_eq!(
        snapshot.read_at(&mut backend, &grains, 6, 1, 4).unwrap(),
        b"bcde"
    );
    assert_eq!(backend.session.query_calls, ["pair"]);
    let mut fs = granary_fuse::GranaryFs::new(
        snapshot,
        backend,
        1,
        granary_fuse::MountWritability::Writable,
    )
    .unwrap();
    let view = fs.view_handle();
    let path = vec![granary_core::manifest::Name::new(b"installed".to_vec()).unwrap()];
    let node = granary_fuse::OverlayNode {
        path: path.clone(),
        kind: granary_vfs::NodeKind::File,
        size: 9,
        exec: false,
        stage: None,
        modified: None,
    };
    let installed = view
        .try_install(|daemon, _| daemon_session(daemon).nodes.push(node))
        .is_ok();
    let seen = view
        .try_install(|daemon, _| daemon.overlay_path(&path).map(|seen| seen.node.size))
        .ok();
    fuser::Filesystem::destroy(&mut fs);
    assert_eq!(
        (installed, seen, cache_close.lock().unwrap().clone()),
        (true, Some(Ok(9)), Some(Ok(())))
    );
}

/// A drain failure leaves the cache guard and an observed panic takes exit precedence.
#[test]
fn read_pool_drain_timeout_is_a_failed_mount_end() {
    use granary_fuse::MountBackend as _;

    let scratch = MountScratchDir::new();
    let origin = cache_origin("https://example.com", &[], None);
    let cache = Cache::open(&scratch.0, CacheSize::default().bytes(), &origin).unwrap();
    let (exit, notices) = std::sync::mpsc::channel();
    let mut backend = DaemonBackend {
        session: LiveBackend {
            cache: Some(cache),
            ..LiveBackend::default()
        },
        cache_close: Arc::default(),
        exit,
    };
    backend.begin_teardown();
    assert!(matches!(notices.try_recv(), Ok(Exit::Teardown)));
    backend.read_pool_drain_timed_out();
    assert_eq!(*backend.session.endings.lock().unwrap(), ["abandon"]);
    assert!(scratch.0.join("guard").exists());
    assert_eq!(
        mount_shutdown_outcome(
            None,
            false,
            &SessionVerdict::Joined(granary_fuse::SessionEnd::Clean),
            read_cache_close_slot(&backend.cache_close),
        ),
        MountOutcome::CacheCloseFailed
    );
    let (session, records) = emitted_records(|| {
        session_verdict(false, true, Ok(()), Some(Ok(Ok(()))), || Ok(false), || None)
    });
    assert_eq!(
        mount_shutdown_outcome(
            None,
            false,
            &session,
            read_cache_close_slot(&backend.cache_close),
        ),
        MountOutcome::RuntimeFailure
    );
    assert!(
        records
            .iter()
            .any(|line| line.contains("gran mount: a mount worker panicked"))
    );
}

/// The daemon's wrapper hands the adapter its session's own view boundary,
/// so a production mount looks for other writers' heads where its session
/// does.
#[test]
fn daemon_backend_forwards_the_view_boundary() {
    use granary_fuse::MountBackend as _;
    #[derive(Debug)]
    struct Boundary;
    impl granary_fuse::ViewBoundary for Boundary {
        fn wait(
            &self,
            _: granary_fuse::BoundaryKind,
            _: &dyn Fn() -> bool,
        ) -> granary_fuse::BoundaryOutcome {
            granary_fuse::BoundaryOutcome::Served
        }
    }
    let boundary: std::sync::Arc<dyn granary_fuse::ViewBoundary> = std::sync::Arc::new(Boundary);
    let daemon = DaemonBackend {
        session: LiveBackend {
            boundary: Some(boundary.clone()),
            ..LiveBackend::default()
        },
        cache_close: std::sync::Arc::default(),
        exit: std::sync::mpsc::channel().0,
    };
    let forwarded = daemon.view_boundary();
    assert!(
        forwarded
            .as_ref()
            .is_some_and(|forwarded| std::sync::Arc::ptr_eq(forwarded, &boundary)),
        "the wrapper's boundary is the session's: {forwarded:?}"
    );
}

#[test]
fn daemon_backend_forwards_owned_queries_and_exclusive_continuations() {
    use granary_core::manifest::Name;
    use granary_fuse::{MountBackend as _, OverlayNode, WriteError};
    use granary_vfs::NodeKind;
    let mut fixture = LiveBackend::default();
    fixture.nodes.push(OverlayNode {
        path: vec![],
        kind: NodeKind::Dir,
        size: 4096,
        exec: false,
        stage: None,
        modified: None,
    });
    for index in 0..257 {
        let path = vec![Name::new(format!("child-{index:04}").into_bytes()).unwrap()];
        fixture.nodes.push(OverlayNode {
            path,
            kind: NodeKind::File,
            size: 7,
            exec: true,
            stage: None,
            modified: None,
        });
    }
    let last = vec![Name::new(b"child-0256".to_vec()).unwrap()];
    fixture.identities.insert(73, last.clone());
    assert_eq!(
        fixture.nodes.len(),
        258,
        "fixture cardinality: {}",
        fixture.nodes.len()
    );
    let mut backend = DaemonBackend {
        session: fixture,
        cache_close: std::sync::Arc::default(),
        exit: std::sync::mpsc::channel().0,
    };
    assert_eq!(backend.overlay_path(&last).unwrap().node.path, last);
    assert_eq!(
        backend
            .overlay_lookup(&[], last.last().unwrap())
            .unwrap()
            .node
            .path,
        last
    );
    let directory = backend.overlay_directory(&[], None).unwrap();
    assert_eq!((directory.directory.nlink, directory.parent.nlink), (2, 2));
    let first = backend.overlay_children(&directory.cursor).unwrap();
    assert_eq!((first.entries.len(), first.next.is_some()), (256, true));
    let last_page = backend.overlay_children(&first.next.unwrap()).unwrap();
    assert_eq!(
        (
            last_page.entries.len(),
            last_page.next.is_none(),
            &last_page.entries.first().unwrap().node.path
        ),
        (1, true, &last)
    );
    let absent = vec![Name::new(b"absent".to_vec()).unwrap()];
    assert_eq!(backend.overlay_path(&absent), Err(WriteError::Missing));
    assert_eq!(
        backend.overlay_lookup(&last, &absent[0]),
        Err(WriteError::NotDirectory)
    );
    assert_eq!(
        backend.overlay_directory(&last, None).err(),
        Some(WriteError::NotDirectory)
    );
    assert_eq!(
        (backend.session.query_calls, backend.session.whole_views),
        (
            vec![
                "path",
                "lookup",
                "directory",
                "children",
                "children",
                "path",
                "lookup",
                "directory"
            ],
            0
        )
    );
}

#[test]
fn daemon_backend_forwards_empty_and_missing_queries_without_whole_views() {
    use granary_core::manifest::Name;
    use granary_fuse::{MountBackend as _, OverlayNode, WriteError};
    use granary_vfs::NodeKind;
    let empty = vec![Name::new(b"empty".to_vec()).unwrap()];
    let file = vec![Name::new(b"file".to_vec()).unwrap()];
    let missing = Name::new(b"missing".to_vec()).unwrap();
    let mut fixture = LiveBackend::default();
    for (path, kind) in [
        (vec![], NodeKind::Dir),
        (empty.clone(), NodeKind::Dir),
        (file.clone(), NodeKind::File),
    ] {
        fixture.nodes.push(OverlayNode {
            path,
            kind,
            size: 7,
            exec: false,
            stage: None,
            modified: None,
        });
    }
    let cardinality = fixture.nodes.len();
    assert_eq!(
        cardinality, 3,
        "CLI nonempty fixture cardinality: {cardinality}"
    );
    let mut backend = DaemonBackend {
        session: fixture,
        cache_close: std::sync::Arc::default(),
        exit: std::sync::mpsc::channel().0,
    };
    let directory = backend.overlay_directory(&empty, None).unwrap();
    let page = backend.overlay_children(&directory.cursor).unwrap();
    assert_eq!(
        (page.entries.len(), page.next, directory.directory.nlink),
        (0, None, 2)
    );
    assert_eq!(
        backend.overlay_path(std::slice::from_ref(&missing)),
        Err(WriteError::Missing)
    );
    assert_eq!(
        backend.overlay_lookup(&[], &missing),
        Err(WriteError::Missing)
    );
    assert_eq!(
        backend.overlay_lookup(std::slice::from_ref(&missing), &missing),
        Err(WriteError::Missing)
    );
    assert_eq!(
        backend.overlay_lookup(&file, &missing),
        Err(WriteError::NotDirectory)
    );
    assert_eq!(
        backend
            .overlay_directory(std::slice::from_ref(&missing), None)
            .err(),
        Some(WriteError::Missing)
    );
    assert_eq!(
        (backend.session.query_calls, backend.session.whole_views),
        (
            vec![
                "directory",
                "children",
                "path",
                "lookup",
                "lookup",
                "lookup",
                "directory"
            ],
            0
        ),
        "every empty/missing/refused query must forward; none may request a whole-tree fallback"
    );
}

#[test]
fn daemon_backend_forwards_unbound_setter_attributes_and_refusals() {
    use granary_core::manifest::Name;
    use granary_fuse::{MountBackend as _, OverlayNode, WriteError};
    use granary_vfs::NodeKind;
    let path = vec![Name::new(b"file".to_vec()).unwrap()];
    let mut fixture = LiveBackend::default();
    fixture.nodes.push(OverlayNode {
        path: path.clone(),
        kind: NodeKind::File,
        size: 7,
        exec: false,
        stage: None,
        modified: None,
    });
    assert_eq!(
        fixture.nodes.len(),
        1,
        "nonempty setter fixture: {}",
        fixture.nodes.len()
    );
    let mut backend = DaemonBackend {
        session: fixture,
        cache_close: std::sync::Arc::default(),
        exit: std::sync::mpsc::channel().0,
    };
    let valid = backend.overlay_setattr(&path, Some(9), Some(true));
    let missing = vec![Name::new(b"absent".to_vec()).unwrap()];
    let refused = backend.overlay_setattr(&missing, Some(1), None);
    assert_eq!(
        (
            valid.map(|m| (m.node.path, m.node.size, m.node.exec, m.nlink)),
            refused,
            backend.session.query_calls,
            backend.session.whole_views
        ),
        (
            Ok((path, 9, true, 1)),
            Err(WriteError::Missing),
            vec!["setattr", "prepare_path", "path", "setattr", "prepare_path"],
            0
        ),
        "actual wrapper must forward both setter results without rebuilding a query"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one actual wrapper corpus joins exact forwarding arguments, typed refusals and nonzero call counts"
)]
fn daemon_backend_forwards_object_preparation_readlink_and_bound_effects() {
    use granary_core::manifest::Name;
    use granary_fuse::{MountBackend as _, OverlayMutation as M, OverlayNode, WriteError};
    use granary_vfs::NodeKind;
    let file = vec![Name::new(b"file".to_vec()).unwrap()];
    let link = vec![Name::new(b"link".to_vec()).unwrap()];
    let missing = vec![Name::new(b"absent".to_vec()).unwrap()];
    let mut fixture = LiveBackend::default();
    for (path, kind, size) in [
        (file.clone(), NodeKind::File, 7),
        (link.clone(), NodeKind::Symlink, 6),
    ] {
        fixture.nodes.push(OverlayNode {
            path,
            kind,
            size,
            exec: false,
            stage: None,
            modified: None,
        });
    }
    fixture.identities.insert(73, file.clone());
    assert_eq!(
        (fixture.nodes.len(), fixture.identities.len()),
        (2, 1),
        "actual CLI fixture: {fixture:?}"
    );
    let mut backend = DaemonBackend {
        session: fixture,
        cache_close: std::sync::Arc::default(),
        exit: std::sync::mpsc::channel().0,
    };
    assert_eq!(
        (
            backend.overlay_readlink(&link),
            backend.overlay_readlink(&file),
            backend.overlay_readlink(&missing)
        ),
        (
            Ok(b"target".to_vec()),
            Err(WriteError::Invalid),
            Err(WriteError::Missing)
        ),
        "readlink success and distinct refusals"
    );
    assert_eq!(
        (
            backend.overlay_open(&file),
            backend.overlay_open(&link),
            backend.overlay_open(&missing)
        ),
        (
            Ok(Some(73)),
            Err(WriteError::IsDirectory),
            Err(WriteError::Missing)
        ),
        "open must preserve the returned object and type/missing refusals"
    );
    assert_eq!(
        (
            backend.prepare_overlay(&file),
            backend.prepare_overlay(&missing),
            backend.prepare_detach(&file),
            backend.prepare_detach(&missing)
        ),
        (Ok(()), Err(WriteError::Missing), Ok(()), Ok(())),
        "preparation, including absent detach, must always forward"
    );
    assert_eq!(
        (
            backend.prepare_object(73),
            backend.prepare_object(74),
            backend.read_object(73, 2, 3),
            backend.read_object(73, 8, 3),
            backend.read_object(74, 0, 3)
        ),
        (
            Ok(()),
            Err(WriteError::Missing),
            Ok(b"rrr".to_vec()),
            Ok(vec![]),
            Err(WriteError::Missing)
        ),
        "bound preparation/ranges/refusals"
    );
    assert_eq!(
        (
            backend.overlay_object(73).map(|n| (n.path, n.size)),
            backend.overlay_object(74)
        ),
        (Ok((file.clone(), 7)), Err(WriteError::Missing)),
        "held metadata and absence"
    );
    assert_eq!(
        (
            backend.overlay_mutate(M::BoundWrite {
                object: 73,
                offset: 8,
                bytes: b"abc",
                append: false
            }),
            backend.overlay_mutate(M::BoundWrite {
                object: 74,
                offset: 8,
                bytes: b"abc",
                append: false
            }),
            backend.overlay_object(73).map(|n| n.size)
        ),
        (Ok(()), Err(WriteError::Missing), Ok(11)),
        "bound write forwards identity, offset and bytes"
    );
    assert_eq!(
        (
            backend.overlay_mutate(M::BoundWrite {
                object: 73,
                offset: 0,
                bytes: b"!",
                append: true
            }),
            backend.overlay_object(73).map(|n| n.size)
        ),
        (Ok(()), Ok(12)),
        "append must preserve its flag and payload"
    );
    assert_eq!(
        (
            backend.overlay_mutate(M::BoundSetattr {
                object: 73,
                size: Some(9),
                exec: Some(true)
            }),
            backend.overlay_mutate(M::BoundSetattr {
                object: 74,
                size: Some(1),
                exec: None
            }),
            backend.overlay_object(73).map(|n| (n.size, n.exec))
        ),
        (Ok(()), Err(WriteError::Missing), Ok((9, true))),
        "bound setter forwards identity and both fields"
    );
    assert_eq!(
        (backend.overlay_close(73), backend.overlay_close(74)),
        (Ok(()), Err(WriteError::Missing)),
        "exact close identity and refusal"
    );
    assert_eq!(
        (
            &backend.session.bound_writes,
            &backend.session.bound_setters
        ),
        (
            &vec![
                (73, 8, b"abc".to_vec(), false),
                (74, 8, b"abc".to_vec(), false),
                (73, 0, b"!".to_vec(), true)
            ],
            &vec![(73, Some(9), Some(true)), (74, Some(1), None)]
        ),
        "nonempty exact forwarded payloads and fields"
    );
    assert_eq!(
        (backend.session.query_calls, backend.session.whole_views),
        (
            vec![
                "readlink",
                "readlink",
                "readlink",
                "open",
                "open",
                "open",
                "prepare_path",
                "prepare_path",
                "prepare_detach",
                "prepare_detach",
                "prepare_object",
                "prepare_object",
                "read",
                "read",
                "read",
                "object",
                "object",
                "bound_write",
                "bound_write",
                "object",
                "bound_write",
                "object",
                "bound_setattr",
                "bound_setattr",
                "object",
                "close",
                "close"
            ],
            0
        ),
        "all 27 actual wrapper calls must reach the fixture, without whole views"
    );
}

#[test]
fn mount_contention_rate_uses_default_and_validated_operator_value() {
    let default = parse_mount(&mount_argv(&["--writable"])).unwrap();
    assert_eq!(
        default.contention_threshold,
        granary_client::ContentionThreshold::parse("0.25").unwrap()
    );
    let mut cases = 0;
    for value in ["0.249", "0.251", "1"] {
        let parsed = parse_mount(&mount_argv(&["--writable", "--contention-rate", value])).unwrap();
        assert_eq!(
            parsed.contention_threshold,
            granary_client::ContentionThreshold::parse(value).unwrap(),
            "{value}"
        );
        cases += 1;
    }
    for value in ["0", "NaN", "inf", "-0.1", "1.1", "bad"] {
        let refused =
            parse_mount(&mount_argv(&["--writable", "--contention-rate", value])).unwrap_err();
        assert_eq!(
            refused, "--contention-rate needs a finite rate greater than 0 and at most 1",
            "{value}"
        );
        cases += 1;
    }
    assert_eq!(cases, 9);
}

#[test]
fn contention_rate_help_belongs_to_writable_opt_in() {
    let writable = MOUNT_HELP
        .lines()
        .find(|line| line.trim_start().starts_with("Writable opt-in:"))
        .unwrap();
    assert!(writable.contains("--contention-rate <rate>"), "{writable}");
    assert_eq!(MOUNT_HELP.matches("--contention-rate").count(), 1);
}

#[cfg(target_os = "linux")]
mod daemon_linux;
#[cfg(target_os = "linux")]
pub(crate) use daemon_linux::mount_answer;
#[cfg(target_os = "linux")]
pub(super) use daemon_linux::{
    before_last_look, before_mount_record, note_startup_stop_queued, on_control_break,
    wait_at_startup_barrier,
};

/// Builds a command that runs this test binary with the signal state that the
/// four words of `signal_state.py` name.
#[cfg(target_os = "linux")]
pub(super) fn signal_state_command(state: [&str; 4]) -> std::process::Command {
    // Its program is the descriptor that it opens as its standard input, so
    // that a binary that is replaced meanwhile still runs. The script passes
    // the descriptor on.
    let binary = crate::tests::test_command();
    let mut command = std::process::Command::new("python3");
    command
        .args([
            "-I",
            "-c",
            include_str!("../../tests/fixtures/signal_state.py"),
        ])
        .args(state)
        .arg(binary.get_program())
        .stdin(std::fs::File::open("/proc/self/exe").unwrap());
    command
}

/// Send `signal` to the process `pid`.
#[cfg(target_os = "linux")]
pub(super) fn send_signal(signal: &str, pid: u32) {
    let status = std::process::Command::new("kill")
        .args(["-s", signal, &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "kill -s {signal}: {status}");
}

#[test]
fn bundle_configuration_projects_presence_counts_and_closed_settings() {
    use granary_core::support::BundleConfiguration;
    let key = root_key_str();
    let mut args = parse_mount(&mount_argv(&[
        "--root-key",
        &key,
        "--cache-dir",
        "synthetic-cache",
    ]))
    .unwrap();
    args.seq = Some(17);
    args.uid = Some(19);
    args.gid = Some(23);
    args.allow_other = true;
    args.reset_floor = true;
    args.force = true;
    args.key_seed = Some(PathBuf::from("synthetic-seed"));
    args.store_dir = Some(PathBuf::from("synthetic-store"));
    args.explicit_mut().writable = true;
    args.contention_threshold = granary_client::ContentionThreshold::parse("0.375").unwrap();
    args.credential.certificate = Some(PathBuf::from("synthetic-certificate"));
    args.credential.key = Some(PathBuf::from("synthetic-key"));
    args.credential.context = Some(
        granary_client::publication_config::CredentialContext::new("synthetic-context").unwrap(),
    );
    args.credential.publishers.push(&key).unwrap();
    let settings = crate::logging::resolve(
        &crate::logging::Flags::default(),
        &|name| match name {
            crate::logging::ENV_FORMAT => Some(osstr("json")),
            crate::logging::ENV_FILE => Some(osstr("synthetic-log")),
            crate::logging::ENV_PATHS => Some(osstr("full")),
            crate::logging::ENV_FILTER => Some(osstr("trace")),
            _ => None,
        },
        &|_| unreachable!(),
    )
    .unwrap();
    let expected = BundleConfiguration {
        mount_mode: 2,
        root_key_configured: true,
        manifest_root_pinned: false,
        trust_server: false,
        tls_pin_count: 1,
        cache_configured: true,
        seq_pinned: true,
        uid_override: true,
        gid_override: true,
        allow_other: true,
        foreground: true,
        reset_floor: true,
        force: true,
        key_seed_configured: true,
        store_dir_configured: true,
        contention_threshold_bits: 0x3fd8_0000_0000_0000,
        certificate_configured: true,
        key_configured: true,
        credential_context_configured: true,
        publisher_key_count: 1,
        wire_snapshot_configured: false,
        log_format: 2,
        log_destination: 2,
        log_paths: 2,
        log_filter_source: 4,
    };
    let result = args.bundle_configuration(&settings);
    assert!(
        result == Ok(expected),
        "support configuration lost a presence/count/class: got {result:?}"
    );
}

#[test]
fn support_cache_observation_maps_only_a_held_gate_to_timed_out() {
    assert_eq!(
        [
            granary_fuse::SlotBusy::Taken,
            granary_fuse::SlotBusy::Poisoned,
            granary_fuse::SlotBusy::Abandoned,
        ]
        .map(support_cache_refusal),
        [
            BundleRefusal::TimedOut,
            BundleRefusal::Unavailable,
            BundleRefusal::Unavailable,
        ]
    );
}

/// A daemon forwards its backend's content handle so the adapter can
/// release its own lock before reading. The shared fixture supplies a handle.
#[test]
fn daemon_backend_passes_a_shared_sessions_content_handle_through() {
    use granary_fuse::MountBackend as _;
    let mut shared = DaemonBackend {
        session: granary_fuse::SharedBackend::new(LiveBackend::default()),
        cache_close: std::sync::Arc::default(),
        exit: std::sync::mpsc::channel().0,
    };
    assert!(
        shared.content().is_some(),
        "shared session's handle dropped"
    );
    let mut plain = DaemonBackend {
        session: LiveBackend::default(),
        cache_close: std::sync::Arc::default(),
        exit: std::sync::mpsc::channel().0,
    };
    assert!(
        plain.content().is_none(),
        "plain session reads under the lock"
    );
}

/// The support bundle reads a shared session's cache without
/// waiting behind a read that holds it, the same refusal a held adapter
/// gate gives.
#[test]
fn support_reads_a_shared_session_only_when_no_read_holds_it() {
    let shared = granary_fuse::SharedBackend::new(LiveBackend::default());
    assert_eq!(shared.bundle_cache(), Ok(BundleCache::ReadOnlyDegraded));
    assert_eq!(
        shared.try_observe(|_| shared.bundle_cache()),
        Ok(Err(BundleRefusal::TimedOut)),
        "a held session refuses at once"
    );
}

/// Collects a cache entry with the adapter held, healthy, and backend poisoned.
#[test]
fn support_collection_observes_the_backend_without_waiting_for_its_gate() {
    let snapshot = empty_mount_snapshot(true, 0).unwrap();
    let fs = granary_fuse::GranaryFs::new(
        snapshot,
        DaemonBackend {
            session: granary_fuse::SharedBackend::new(LiveBackend::default()),
            cache_close: std::sync::Arc::default(),
            exit: std::sync::mpsc::channel().0,
        },
        1,
        granary_fuse::MountWritability::ReadOnly,
    )
    .unwrap();
    let holder = fs.view_handle();
    let observer = fs.view_handle();
    let owners = crate::support_bundle::LiveOwners {
        configuration: Err(BundleRefusal::Unavailable),
        history: granary_client::BundleHistory::default(),
        metrics: None,
        overlay: None,
    };
    let at = granary_core::sheaf::Timestamp { secs: 2, nanos: 0 };
    let (entered, held) = std::sync::mpsc::sync_channel(0);
    let (release, released) = std::sync::mpsc::sync_channel(0);
    std::thread::scope(|scope| {
        let holding = scope.spawn(move || {
            assert!(
                holder
                    .try_install(|_, _| {
                        entered.send(()).unwrap();
                        released
                            .recv_timeout(std::time::Duration::from_secs(1))
                            .unwrap();
                    })
                    .is_ok()
            );
        });
        held.recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        let contended = collect_support(&observer, &owners, at).unwrap();
        release.send(()).unwrap();
        holding.join().unwrap();
        let healthy = collect_support(&observer, &owners, at).unwrap();
        assert!(matches!(
            observer.try_observe(|daemon| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _: Result<(), _> = daemon.session.try_observe(|_| panic!("backend panic"));
                }))
                .is_err()
            }),
            Ok(true)
        ));
        let poisoned = collect_support(&observer, &owners, at).unwrap();
        let status = |archive: &granary_core::support::BundleArchive| {
            archive
                .manifest
                .entries
                .iter()
                .find(|entry| entry.kind == granary_core::support::BundleKind::Cache)
                .unwrap()
                .status
        };
        assert_eq!(
            (status(&contended), status(&healthy), status(&poisoned)),
            (
                granary_core::support::BundleEntryStatus::Refused(BundleRefusal::TimedOut),
                granary_core::support::BundleEntryStatus::Exported {
                    length: 1,
                    digest: *GrainId::of(&[2]).digest(),
                },
                granary_core::support::BundleEntryStatus::Refused(BundleRefusal::Unavailable),
            ),
            "production collection blocked, misclassified the gate, or lost its healthy path"
        );
    });
}

#[test]
fn bundle_configuration_tracks_manifest_wire_and_default_settings() {
    let settings = crate::logging::resolve(
        &crate::logging::Flags::default(),
        &|_| None,
        &|_| unreachable!(),
    )
    .unwrap();
    let mut manifest = parse_mount(&mount_argv(&[
        "--manifest-root",
        &GrainId::of(b"synthetic-manifest").to_string(),
        "--wire-snapshot",
        "synthetic-wire",
        "--wire-run-id",
        "synthetic-run",
        "--wire-role",
        "client-1",
    ]))
    .unwrap();
    let projected = manifest.bundle_configuration(&settings).unwrap();
    assert!(
        (
            projected.manifest_root_pinned,
            projected.root_key_configured,
            projected.trust_server,
            projected.wire_snapshot_configured
        ) == (true, false, false, true),
        "support identity/presence selection drifted"
    );
    manifest.explicit_mut().tls_pins.clear();
    assert_eq!(
        manifest
            .bundle_configuration(&settings)
            .unwrap()
            .tls_pin_count,
        0
    );
    let default = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
    let logging = crate::logging::resolve(
        &crate::logging::Flags::default(),
        &|_| None,
        &|_| unreachable!(),
    )
    .unwrap();
    let projected = default.bundle_configuration(&logging).unwrap();
    assert!(
        (
            projected.mount_mode,
            projected.root_key_configured,
            projected.trust_server,
            projected.log_format,
            projected.log_destination,
            projected.log_paths,
            projected.log_filter_source
        ) == (1, false, true, 1, 1, 1, 1),
        "support configuration defaults/classes drifted"
    );
}

#[test]
fn bundle_configuration_refuses_each_unencodable_count_without_saturation() {
    let key = root_key_str();
    let mut args = parse_mount(&mount_argv(&["--root-key", &key])).unwrap();
    let settings = crate::logging::resolve(
        &crate::logging::Flags::default(),
        &|_| None,
        &|_| unreachable!(),
    )
    .unwrap();
    let mut refused = 0;
    let pin = *args.explicit().tls_pins.first().unwrap();
    for count in [65535, 65536] {
        args.explicit_mut().tls_pins = vec![pin; count];
        let result = args.bundle_configuration(&settings);
        if count == 65535 {
            assert!(
                matches!(result, Ok(p) if p.tls_pin_count == 65535),
                "valid support pin count refused: {result:?}"
            );
        } else {
            refused += 1;
            assert_eq!(
                result.err().map(|e| e.to_string()).as_deref(),
                Some("unencodable"),
                "oversize pin count must refuse before narrowing"
            );
        }
    }
    args.explicit_mut().tls_pins.clear();
    for _ in 0..65535 {
        args.credential.publishers.push(&key).unwrap();
    }
    assert_eq!(
        args.bundle_configuration(&settings)
            .unwrap()
            .publisher_key_count,
        65535
    );
    args.credential.publishers.push(&key).unwrap();
    refused += 1;
    assert_eq!(
        args.bundle_configuration(&settings)
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("unencodable"),
        "oversize publisher key count must refuse before narrowing"
    );
    assert_eq!(refused, 2);
}

#[test]
fn mount_receipt_emits_exact_read_only_guidance_after_snapshot_preparation() {
    let manifest = GrainId::of(b"requested manifest");
    let key = root_key_str();
    let mountpoint = Path::new("/mnt/release's tree");
    let discovery = "gran mount: If startup succeeds, this mount will serve publication 37 until you unmount it. To see a later publication, close files and leave the mount directory, then run `gran umount '/mnt/release'\\''s tree'` from another terminal. After a clean stop, repeat your original mount command. To select publication 37 by number, repeat it with `--seq 37`.";
    for (flags, seq, expected) in [
        (vec!["--root-key", &key], 37, discovery),
        (vec!["--trust-server"], 37, discovery),
        (
            vec!["--trust-server", "--seq", "43"],
            43,
            "gran mount: Publication 43 was selected for this mount. To stop it, close files, leave the mount directory and run `gran umount '/mnt/release'\\''s tree'` from another terminal. After a clean stop, your original mount command selects 43 again.",
        ),
        (
            vec!["--manifest-root", &manifest.to_string()],
            59,
            "gran mount: The tree with your requested manifest digest was selected for this mount. To stop it, close files, leave the mount directory and run `gran umount '/mnt/release'\\''s tree'` from another terminal. After a clean stop, add `--seq 59` to your original command to select this numbered publication and check the same digest.",
        ),
        (
            vec!["--manifest-root", &manifest.to_string(), "--seq", "71"],
            71,
            "gran mount: Publication 71 was selected for this mount. To stop it, close files, leave the mount directory and run `gran umount '/mnt/release'\\''s tree'` from another terminal. After a clean stop, your original mount command selects 71 again.",
        ),
    ] {
        let args = parse_mount(&mount_argv_at(mountpoint, &flags)).unwrap();
        let root = GrainId::of(b"publication");
        let mut output = Vec::new();
        output.report(&LocalReport::pinned(
            args.explicit().volume.clone(),
            seq,
            root,
            manifest,
        ));
        output.report(&LocalReport::history());
        assert!(
            prepared_read_only_snapshot(
                empty_mount_snapshot(true, 0),
                &args,
                args.explicit(),
                seq,
                &mut output,
                &|message| panic!("snapshot unexpectedly refused: {message}"),
            )
            .is_ok()
        );
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "gran mount: pinned volume=vol seq={seq} root={root} manifest-root={manifest}\n\
                 gran mount: history: not checked\n{expected}\n"
            ),
        );
    }
}

#[test]
fn mount_receipt_snapshot_failure_emits_only_the_refusal() {
    let args = parse_mount(&mount_argv_at(
        Path::new("/mnt/release's tree"),
        &["--trust-server"],
    ))
    .unwrap();
    let failure = empty_mount_snapshot(false, 0).unwrap_err();
    let expected = format!("gran mount: {failure}");
    let messages = std::cell::RefCell::new(Vec::new());
    let mut output = Vec::new();
    assert!(matches!(
        prepared_read_only_snapshot(
            Err(failure),
            &args,
            args.explicit(),
            37,
            &mut output,
            &|message| {
                messages.borrow_mut().push(message.to_string());
            }
        ),
        Err(MountRefusal::Snapshot)
    ));
    assert_eq!(messages.into_inner(), [expected]);
    assert!(output.is_empty(), "snapshot refusal must queue no guidance");
}

#[test]
fn mount_receipt_gives_unmount_guidance_when_mountpoint_cannot_be_safely_rendered() {
    use std::os::unix::ffi::OsStrExt as _;
    let manifest = GrainId::of(b"requested manifest").to_string();
    for path in [b"/mnt/control\npath".as_slice(), b"/mnt/nonutf8-\xff0"] {
        let mountpoint = Path::new(OsStr::from_bytes(path));
        for (flags, expected) in [
            (
                vec!["--trust-server"],
                "gran mount: If startup succeeds, this mount will serve publication 37 until you unmount it. To see a later publication, close files and leave the mount directory, then run `gran umount` with your mountpoint from another terminal. After a clean stop, repeat your original mount command. To select publication 37 by number, repeat it with `--seq 37`.\n",
            ),
            (
                vec!["--trust-server", "--seq", "37"],
                "gran mount: Publication 37 was selected for this mount. To stop it, close files, leave the mount directory and run `gran umount` with your mountpoint from another terminal. After a clean stop, your original mount command selects 37 again.\n",
            ),
            (
                vec!["--manifest-root", &manifest],
                "gran mount: The tree with your requested manifest digest was selected for this mount. To stop it, close files, leave the mount directory and run `gran umount` with your mountpoint from another terminal. After a clean stop, add `--seq 37` to your original command to select this numbered publication and check the same digest.\n",
            ),
        ] {
            let args = parse_mount(&mount_argv_at(mountpoint, &flags)).unwrap();
            let mut output = Vec::new();
            assert!(
                prepared_read_only_snapshot(
                    empty_mount_snapshot(true, 0),
                    &args,
                    args.explicit(),
                    37,
                    &mut output,
                    &|message| panic!("snapshot unexpectedly refused: {message}"),
                )
                .is_ok()
            );
            assert_eq!(String::from_utf8(output).unwrap(), expected);
        }
    }
}

fn mount_open_diagnostic(
    error: &MountError,
    args: &MountArgs,
    lookup: impl FnOnce(&'static str) -> Option<OsString>,
) -> String {
    let messages = std::cell::RefCell::new(Vec::new());
    let options = read_only_mount_options(args, false, lookup);
    report_read_only_mount_open_error(
        error,
        args,
        args.explicit(),
        None,
        Path::new("/cache"),
        options.manifest_prefetch,
        &|message| {
            messages.borrow_mut().push(message.to_string());
        },
    );
    let [message] = messages.into_inner().try_into().unwrap();
    message
}

#[test]
fn mount_stale_head_reports_exact_floor_and_safe_retry_text() {
    let key = root_key_str();
    let pin = a_pin();
    let backup_pin = granary_net::config::render_tls_pin(&[0xCD; 32]);
    for (mode, trust_flags, trust_command, trust_sentence) in [
        (
            "--root-key",
            vec!["--root-key", &key, "--allow-other"],
            format!("--root-key '{key}' --allow-other"),
            "The root must pass publisher signature verification.",
        ),
        (
            "--trust-server",
            vec!["--trust-server"],
            "--trust-server".to_owned(),
            "The pinned server supplies the root at that sequence.",
        ),
    ] {
        let flags = [
            "--pin",
            &backup_pin,
            "--cache-dir",
            "/tmp/cache; literal $HOME",
            "--foreground",
            "--no-manifest-prefetch",
            "--uid",
            "42",
            "--gid",
            "43",
            "--support-bundle",
            "--metrics-listen",
            "[::1]:8443",
            "--metrics-token-file",
            "/tmp/metrics token",
            "--metrics-tls-cert",
            "/tmp/metrics cert",
            "--metrics-tls-key",
            "/tmp/metrics key",
            "--reset-floor",
            "--force",
        ];
        let flags = [trust_flags.as_slice(), &flags].concat();
        let args = parse_mount(&mount_argv_at(Path::new("/mnt/release's tree"), &flags)).unwrap();
        let command = format!(
            "gran mount 'vol' '/mnt/release'\\''s tree' --endpoint 'https://h' \
             --pin '{pin}' {trust_command} --pin '{backup_pin}' --cache-dir '/tmp/cache; literal $HOME' \
             --no-manifest-prefetch --uid '42' --gid '43' --support-bundle --metrics-listen '[::1]:8443' \
             --metrics-token-file '/tmp/metrics token' --metrics-tls-cert '/tmp/metrics cert' \
             --metrics-tls-key '/tmp/metrics key'"
        );
        for (kind, mount_floor, shared_floor, reason) in [
            (
                FloorKind::MountPrivate,
                100,
                0,
                "It is below the mount’s saved minimum of 100. There is no shared minimum.",
            ),
            (
                FloorKind::MountPrivate,
                100,
                12,
                "It is below the mount’s saved minimum of 100. The shared minimum is 12.",
            ),
            (
                FloorKind::Shared,
                0,
                200,
                "It is below the shared minimum of 200. There is no mount minimum.",
            ),
            (
                FloorKind::Shared,
                13,
                200,
                "It is below the shared minimum of 200. The mount’s saved minimum is 13.",
            ),
            (
                FloorKind::Both,
                100,
                200,
                "It is below both saved minimums, 100 for this mount and 200 for the shared cache.",
            ),
        ] {
            let error = MountError::StaleHead {
                candidate: 17,
                mount_floor,
                shared_floor: Some(shared_floor),
                kind,
                mode,
            };
            assert_eq!(
                mount_open_diagnostic(&error, &args, |_| None),
                format!(
                    "gran mount: Mount refused sequence 17 in {mode} mode. {reason} \
                     To mount a sequence you selected, add {TRUSTED_SEQ}. \
                     For a confirmed poisoned floor, have the store operator remove the offending root before clearing any saved minimum. \
                     `--reset-floor` affects only the mount-private minimum. See ‘If a mount refuses to start with StaleHead’ in Operating a mount. \
                     To retry discovery after the store and any affected floor are repaired, run `{command}`. {trust_sentence}"
                )
            );
        }
    }
}

/// Retry carries the prefetch opt-out and needs no foreground switch.
#[test]
fn mount_stale_head_retry_preserves_the_environment_prefetch_opt_out() {
    if !granary_client::test_child::in_test_child(
        "attach::tests::mount_stale_head_retry_preserves_the_environment_prefetch_opt_out",
        |child| {
            child.env("GRANARY_NO_MANIFEST_PREFETCH", "1");
        },
    ) {
        return;
    }

    let args = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
    let error = MountError::StaleHead {
        candidate: 1,
        mount_floor: 2,
        shared_floor: Some(0),
        kind: FloorKind::MountPrivate,
        mode: "--trust-server",
    };
    let diagnostic = mount_open_diagnostic(&error, &args, std::env::var_os);
    assert!(!diagnostic.contains("--foreground"), "{diagnostic}");
    assert!(
        diagnostic.contains(TRUSTED_SEQ) && diagnostic.contains(" --no-manifest-prefetch`."),
        "{diagnostic}"
    );
}

#[test]
fn mount_stale_head_falls_back_when_retry_arguments_cannot_be_safely_rendered() {
    use std::os::unix::ffi::OsStrExt as _;
    for path in [b"/mnt/control\npath".as_slice(), b"/mnt/nonutf8-\xff"] {
        let args = parse_mount(&mount_argv_at(
            Path::new(OsStr::from_bytes(path)),
            &["--trust-server", "--cache-dir", "/cache", "--foreground"],
        ))
        .unwrap();
        let error = MountError::StaleHead {
            candidate: 17,
            mount_floor: 0,
            shared_floor: Some(200),
            kind: FloorKind::Shared,
            mode: "--trust-server",
        };
        assert_eq!(
            mount_open_diagnostic(&error, &args, |_| None),
            "gran mount: Mount refused sequence 17 in --trust-server mode. It is below the shared minimum of 200. There is no mount minimum. \
             Run `gran help mount`. Repeat your original mount command with `--seq` and the sequence you selected. Omit `--reset-floor` and `--force`. \
             The pinned server supplies the root at that sequence."
        );
    }
}

/// Quotes the chmod argument and omits commands for root and multiline paths.
#[test]
fn writable_start_diagnostic_quotes_store_path() {
    use granary_client::WritableStartError;

    let args = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
    let diagnostic = |path: &str, mode| {
        super::writable_start_diagnostic(
            &WritableStartError::StoreRootMode {
                path: path.into(),
                mode,
            },
            &args,
            args.explicit(),
        )
    };
    for (mode, name) in [
        (0o755, "unmerged custody"),
        (0o775, "WritableStoreInputRefused"),
    ] {
        assert_eq!(
            diagnostic("/store with 'space'", mode),
            format!(
                "{name}: store root \"/store with \\'space\\'\" has mode {mode:04o}. A writable mount requires mode 0700 to protect unpublished file contents. Run `chmod 700 '/store with '\\''space'\\'''`"
            )
        );
    }
    assert!(!diagnostic("/store", 0o500).contains("unpublished file contents"));
    let multiline = diagnostic("/store\nname", 0o755);
    assert!(multiline.contains(r"/store\nname") && !multiline.contains("chmod"));
    assert!(!diagnostic("/", 0o755).contains("chmod"));
}

/// Cut operations explain the refusal and offer a mount retry for a file in use.
#[test]
fn cut_operation_start_refusals_explain_the_checkpoint_and_the_owed_commit() {
    use granary_client::{CoordinationError, OverlayError, OwedCommitBlock, WritableStartError};

    let operands = mount_argv(&[
        "--writable",
        "--root-key",
        &root_key_str(),
        "--store-dir",
        "/srv/writer's store",
        "--cache-dir",
        "/srv/cache",
        "--key-seed",
        "/keys/signing seed",
        "--client-cert",
        "/keys/client cert",
        "--client-key",
        "/keys/client key",
        "--credential-context",
        "writer",
    ]);
    let args = parse_mount(&operands).unwrap();
    let diagnostic = |error| {
        let error = WritableStartError::Coordination(CoordinationError::Overlay(error));
        writable_start_diagnostic(&error, &args, args.explicit())
    };
    let unmatched = diagnostic(OverlayError::Refused("cut operation beside unmatched mark"));
    assert!(unmatched.contains("disagrees with the checkpoint reconstructed from the journal"));
    let next = "Keep the store and see the refusal table in Operating disk-loss recovery.";
    assert!(unmatched.ends_with(next), "{unmatched}");
    assert!(!unmatched.contains("gran mount"));
    for (block, detail) in [
        (
            OwedCommitBlock::MultipleCommits,
            "more than one commit is unfinished",
        ),
        (
            OwedCommitBlock::MissingStaging,
            "its staging file is missing",
        ),
    ] {
        let owed = diagnostic(OverlayError::CutOperationAcrossOwedCommit(block));
        assert!(owed.contains(detail), "{owed}");
        assert!(owed.ends_with(next), "{owed}");
        assert!(!owed.contains("gran mount"));
    }
    let owed = diagnostic(OverlayError::CutOperationAcrossOwedCommit(
        OwedCommitBlock::FileInUse,
    ));
    assert!(owed.contains("this process still has a file open or captured"));
    assert!(owed.contains("Stop the old mount before retrying."));
    assert_eq!(
        crate::terminal::shell_command_args(&owed, "mount"),
        operands
    );
}

/// A missing mountpoint ends with the quoted command that creates it, unless
/// its path does not fit on one line.
#[test]
fn writable_start_diagnostic_ends_with_the_mkdir_command() {
    let args = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
    let diagnostic = |path: &str| {
        super::writable_start_diagnostic(
            &granary_client::WritableStartError::MountpointMissing { path: path.into() },
            &args,
            args.explicit(),
        )
    };
    assert_eq!(
        diagnostic("/mnt/my v"),
        "MountpointNotFound: the mountpoint /mnt/my v does not exist; create it as an empty directory. Run `mkdir -p -- '/mnt/my v'`"
    );
    assert_eq!(
        diagnostic("/mnt/a\nb"),
        r"MountpointNotFound: the mountpoint /mnt/a\nb does not exist; create it as an empty directory"
    );
}

/// A notice thread startup refusal offers the same mount without `--force`.
#[test]
fn writable_notice_thread_refusal_ends_with_the_mount_retry() {
    let words = mount_argv_at(
        Path::new("/mnt/release tree"),
        &[
            "--writable",
            "--root-key",
            &root_key_str(),
            "--store-dir",
            "/srv/work's store",
            "--cache-dir",
            "/srv/cache",
            "--key-seed",
            "/keys/signing seed",
            "--client-cert",
            "/keys/client cert",
            "--client-key",
            "/keys/client key",
            "--credential-context",
            "writer",
        ],
    );
    let mut forced = words.clone();
    forced.push("--force".into());
    let error = granary_client::WritableStartError::Refused(
        "ViewNoticeThreadUnavailable",
        granary_client::FailureClass::Io,
    );
    for (given, force) in [(&words, false), (&forced, true)] {
        let args = parse_mount(given).unwrap();
        let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
        assert!(
            diagnostic.starts_with(
                "The kernel notice thread could not start (ViewNoticeThreadUnavailable)."
            ),
            "{diagnostic}"
        );
        assert_eq!(
            diagnostic.contains("The retry needs an empty mountpoint."),
            force
        );
        assert_eq!(
            crate::terminal::shell_command_args(&diagnostic, "mount"),
            words
        );
    }
}

/// A journal path refusal ends with the same writable mount invocation.
#[test]
fn writable_start_path_limit_ends_with_the_mount_retry() {
    use granary_client::{CoordinationError, JournalPathLimit, OverlayError, WritableStartError};

    let words = mount_argv_at(
        Path::new("/mnt/release's tree"),
        &[
            "--writable",
            "--root-key",
            &root_key_str(),
            "--store-dir",
            "/srv/work's store",
            "--key-seed",
            "/keys/signing seed",
        ],
    );
    let args = parse_mount(&words).unwrap();
    let error = WritableStartError::Coordination(CoordinationError::Overlay(
        OverlayError::PathLimit(JournalPathLimit::ParentFolders(129)),
    ));
    let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
    assert!(diagnostic.starts_with(&format!(
        "{error}. The store keeps any saved local changes, so use another store to publish a version that fits the journal limits, then run:\n"
    )));
    assert_eq!(
        crate::terminal::shell_command_args(&diagnostic, "mount"),
        words
    );
}

/// A writable mount with a version pin can be retried using its other arguments.
#[test]
fn writable_seq_refusal_ends_with_the_corrected_mount_retry() {
    let flags = [
        "--writable",
        "--root-key",
        &root_key_str(),
        "--store-dir",
        "/srv/work's store",
        "--cache-dir",
        "/srv/cache",
        "--key-seed",
        "/keys/signing seed",
        "--credential-context",
        "operator",
        "--client-cert",
        "/keys/client cert",
        "--client-key",
        "/keys/client key",
    ];
    let mountpoint = Path::new("/mnt/release's tree");
    let error = granary_client::WritableStartError::Refused(
        "WritableSeqRefused",
        granary_client::FailureClass::Refused,
    );
    let seq = ["--seq", "7"];
    for pinned in [
        [flags.as_slice(), &seq].concat(),
        [&seq, flags.as_slice()].concat(),
    ] {
        let args = parse_mount(&mount_argv_at(mountpoint, &pinned)).unwrap();
        let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
        assert_eq!(
            crate::terminal::shell_command_args(&diagnostic, "mount"),
            mount_argv_at(mountpoint, &flags),
            "{diagnostic}"
        );
    }
}

/// The writable startup diagnostic carries mount values and names unsafe inputs.
#[test]
fn writable_refusal_reports_pending_offers_recovery() {
    use granary_client::{CoordinationError, WritableStartError};

    let flags = [
        "--writable",
        "--root-key",
        &root_key_str(),
        "--store-dir",
        "/srv/writer's store",
        "--key-seed",
        "/srv/publisher seed",
        "--credential-context",
        "operator",
        "--client-cert",
        "/srv/client cert",
        "--client-key",
        "/srv/client key",
    ];
    let mut args = parse_mount(&mount_argv(&flags)).unwrap();
    let error = WritableStartError::Coordination(CoordinationError::RefusalReportsPending {
        writer: [1; 16],
    });
    let fenced = WritableStartError::CommitRecoveryRequired { writer: [1; 16] };
    let fenced_diagnostic = writable_start_diagnostic(&fenced, &args, args.explicit());
    let reports_diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
    let (sentence, command) = fenced_diagnostic.split_once('\n').unwrap();
    assert_eq!(
        sentence,
        "A fenced commit needs to be settled before the saved file sync can finish (WritableRecoveryRequired)."
    );
    assert_eq!(reports_diagnostic.split_once('\n').unwrap().1, command);
    assert_eq!(
        writable_start_diagnostic(&error, &args, args.explicit()),
        format!(
            "Some earlier publication refusals still need to be reported and the store keeps your saved files, so run recovery where it can write to standard error (WritableRefusalReportsPending).\n\
             gran recover '/srv/writer'\\''s store' 'vol' --writer '01010101010101010101010101010101' \
             --endpoint 'https://h' --pin '{}' --key-seed '/srv/publisher seed' \
             --credential-context 'operator' --client-cert '/srv/client cert' \
             --client-key '/srv/client key' --publisher-key '{}'",
            a_pin(),
            root_key_str(),
        )
    );

    let workspace = args.construction_workspace_bytes;
    args.construction_workspace_bytes = 2_147_483_649;
    assert_eq!(
        writable_start_diagnostic(&error, &args, args.explicit()),
        "Some earlier publication refusals still need to be reported and the store keeps your saved files, so run recovery where it can write to standard error (WritableRefusalReportsPending).\n\
         Supply --construction-workspace-mib when running gran recover; its value cannot be included in a terminal command."
    );
    args.construction_workspace_bytes = workspace;

    args.key_seed = Some("/srv/private\nseed".into());
    assert_eq!(
        writable_start_diagnostic(&error, &args, args.explicit()),
        "Some earlier publication refusals still need to be reported and the store keeps your saved files, so run recovery where it can write to standard error (WritableRefusalReportsPending).\n\
         Supply --key-seed when running gran recover; its value cannot be included in a terminal command."
    );

    args.key_seed = Some("/srv/publisher seed".into());
    args.explicit_mut().endpoint = "https://operator:secret@h".into();
    assert_eq!(
        writable_start_diagnostic(&error, &args, args.explicit()),
        "Some earlier publication refusals still need to be reported and the store keeps your saved files, so run recovery where it can write to standard error (WritableRefusalReportsPending).\n\
         Supply --endpoint when running gran recover; its value cannot be included in a terminal command."
    );
}

/// Captures the complete writable-start reference refusals as written to stderr.
#[test]
fn writable_mount_reference_refusals_end_with_the_retry() {
    let (success, stderr) = crate::tests::test_probe_stderr(
        "attach::tests::writable_mount_reference_refusal_output_probe",
    );
    assert!(success, "{stderr}");
    let key = root_key_str();
    let command = format!(
        "gran mount 'vol' '/mnt/tree' --endpoint 'https://h' \
         --pin 'sha256/q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=' \
         --writable --store-dir '/srv/work'\\''s store' --cache-dir '/srv/cache' \
         --root-key '{key}' --key-seed 'seed' --client-cert 'client.crt' \
         --client-key 'client.key' --credential-context 'operator'"
    );
    assert_eq!(
        stderr,
        format!(
            "gran mount: The server could not find a publication reference and the store keeps your saved files, so fix the missing reference before retrying (missing-reference for publication 02020202020202020202020202020202).\nThe retry needs an empty mountpoint.\n{command}\n\
             gran mount: The server could not validate a publication reference and the store keeps your saved files, so fix the invalid reference before retrying (invalid-reference (earlier attempts unresolved)).\nThe retry needs an empty mountpoint.\n{command}\n\
             gran mount: publish-work-limit against this head\n\
             gran mount: The server refused the publication because the work exceeded its limit and the store keeps your saved files, so inspect the publication work before retrying (publish-work-limit against this head (earlier attempts unresolved)).\nThe retry needs an empty mountpoint.\n{command}\n\
             gran mount: The server could not validate a publication reference and the store keeps your saved files, so fix the invalid reference before retrying (invalid-reference).\n\
             The retry needs an empty mountpoint.\n\
             Supply --client-key when running gran mount; its value cannot be included in a terminal command.\n"
        )
    );
}

/// Emits the writable mount startup diagnostic for each typed refusal.
#[test]
fn writable_mount_reference_refusal_output_probe() {
    use granary_client::{CoordinationError, SyncRefusalKind, WritableStartError};

    let key = root_key_str();
    let mut words = mount_argv_at(
        Path::new("/mnt/tree"),
        &[
            "--writable",
            "--force",
            "--store-dir",
            "/srv/work's store",
            "--cache-dir",
            "/srv/cache",
            "--root-key",
            &key,
            "--key-seed",
            "seed",
            "--client-cert",
            "client.crt",
            "--client-key",
            "client.key",
            "--credential-context",
            "operator",
        ],
    );
    for kind in [
        SyncRefusalKind::MissingReference {
            publication: [2; 16],
            uncertain: false,
        },
        SyncRefusalKind::InvalidReference { uncertain: true },
        SyncRefusalKind::PublishWorkLimit { uncertain: false },
        SyncRefusalKind::PublishWorkLimit { uncertain: true },
        SyncRefusalKind::InvalidReference { uncertain: false },
    ] {
        if matches!(kind, SyncRefusalKind::InvalidReference { uncertain: false }) {
            words.extend(["--client-key", "private\nkey"].map(osstr));
        }
        let args = parse_mount(&words).unwrap();
        let error = WritableStartError::Coordination(CoordinationError::SyncRefusal(kind));
        report_writable_start_error(&error, &args, args.explicit(), &crate::terminal::write_line);
    }
}

/// Writable store retries warn before the command when the original mount used --force.
#[test]
fn writable_store_retries_report_empty_mountpoint_after_force() {
    use granary_client::{CoordinationError, SyncRefusalKind, WritableStartError};

    let dir = MountScratchDir::new();
    let words = mount_argv_at(&dir.0, &["--writable", "--force"]);
    let mut args = parse_mount(&words).unwrap();
    let errors = [
        WritableStartError::Coordination(CoordinationError::SyncRefusal(
            SyncRefusalKind::InvalidReference { uncertain: true },
        )),
        WritableStartError::Coordination(CoordinationError::Refused("SyncDeadline")),
        WritableStartError::Coordination(CoordinationError::Refused("path bounds")),
        WritableStartError::UnpublishedCommit {
            publication_id: [2; 16],
            other_changes: false,
        },
    ];
    let notice = "The retry needs an empty mountpoint.";
    for force in [true, false] {
        args.force = force;
        let stderr: Vec<_> = errors
            .iter()
            .map(|error| {
                let output = RefCell::new(String::new());
                report_writable_start_error(error, &args, args.explicit(), &|line| {
                    *output.borrow_mut() = line.to_string();
                });
                output.into_inner()
            })
            .collect();
        for diagnostic in &stderr {
            let words = crate::terminal::shell_command_args(diagnostic, "mount");
            let retry = parse_mount(&words).unwrap();
            assert!(!retry.force, "{diagnostic}");
            assert_eq!(retry.explicit().mountpoint, dir.0);
        }
        assert!(
            stderr.iter().all(|diagnostic| if force {
                diagnostic.lines().rev().nth(1) == Some(notice)
            } else {
                !diagnostic.contains(notice)
            }),
            "wrong empty mountpoint guidance for force={force}\n{}",
            stderr.join("\n")
        );
    }
}

/// A workspace refusal prints a retry with a larger workspace when available.
#[test]
fn workspace_refusal_names_the_mount_with_a_larger_workspace() {
    let error = granary_client::WritableStartError::Coordination(
        granary_client::CoordinationError::Refused("SyncWorkspaceExhausted"),
    );
    let flags = ["--writable", "--store-dir", "/srv/work's store"];
    for (given, next) in [(None, "2048"), (Some("3000"), "6000")] {
        let mut words = mount_argv_at(Path::new("/mnt/tree"), &flags);
        let mut expected = words.clone();
        words.extend(
            given
                .into_iter()
                .flat_map(|mib| ["--construction-workspace-mib", mib].map(osstr)),
        );
        expected.extend(["--construction-workspace-mib", next].map(osstr));
        let args = parse_mount(&words).unwrap();
        let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
        assert_eq!(
            diagnostic.lines().next().unwrap(),
            format!(
                "SyncWorkspaceExhausted. The work on this volume needs more than the {} MiB of \
                 --construction-workspace-mib. Unpublished work stays in the store.",
                given.unwrap_or("1024")
            )
        );
        assert_eq!(
            crate::terminal::shell_command_args(&diagnostic, "mount"),
            expected
        );
    }
    let mut words = mount_argv_at(Path::new("/mnt/tree"), &flags);
    words.extend(["--construction-workspace-mib", "16384"].map(osstr));
    let args = parse_mount(&words).unwrap();
    assert_eq!(
        writable_start_diagnostic(&error, &args, args.explicit()),
        "SyncWorkspaceExhausted. The work on this volume needs more than the 16384 MiB of \
         --construction-workspace-mib. Unpublished work stays in the store. This is the largest \
         value. A read-only mount does not have this limit."
    );

    let words = mount_argv_at(
        Path::new("/mnt/tree"),
        &["--writable", "--store-dir", "/srv/work\nstore"],
    );
    let args = parse_mount(&words).unwrap();
    let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
    assert_eq!(
        diagnostic.lines().nth(1),
        Some(
            "Try 2048 MiB with --construction-workspace-mib. Supply --store-dir when running gran mount; its value cannot be included in a terminal command."
        )
    );
    assert_eq!(diagnostic.lines().count(), 2);
}

/// A retry omits force and mentions the empty mountpoint requirement only
/// when the forced mountpoint has contents.
#[test]
fn workspace_retry_reports_a_nonempty_forced_mountpoint() {
    let error = granary_client::WritableStartError::Coordination(
        granary_client::CoordinationError::Refused("SyncWorkspaceExhausted"),
    );
    let dir = MountScratchDir::new();
    let mut words = mount_argv_at(&dir.0, &["--writable", "--store-dir", "/srv/work's store"]);
    let mut expected = words.clone();
    expected.extend(["--construction-workspace-mib", "2048"].map(osstr));
    words.push(osstr("--force"));
    let args = parse_mount(&words).unwrap();
    let notice = " The retry needs an empty mountpoint.";
    assert!(!writable_start_diagnostic(&error, &args, args.explicit()).contains(notice));

    std::fs::write(dir.0.join("leftover"), b"x").unwrap();
    let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
    assert!(diagnostic.lines().next().unwrap().ends_with(notice));
    assert_eq!(
        crate::terminal::shell_command_args(&diagnostic, "mount"),
        expected
    );
}

/// A writable retry uses the applicable scope and leaves safety overrides out.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the shared argument fixture checks both store refusals and unsafe records"
)]
fn writable_store_diagnostics_round_trip_mount() {
    use granary_client::{FailureClass, WritableStartError, publication_config::publication_scope};
    use granary_core::retained_submission::Scope;
    use granary_net::config::render_tls_pin;

    let key = root_key_str();
    let backup_pin = render_tls_pin(&[0xcd; 32]);
    let flags = [
        "--pin",
        &backup_pin,
        "--force",
        "--reset-floor",
        "--writable",
        "--foreground",
        "--commit-on-sync",
        "--root-key",
        &key,
        "--uid",
        "42",
        "--gid",
        "43",
        "--support-bundle",
        "--store-dir",
        "/srv/work's store",
        "--cache-dir",
        "/srv/cache; literal $HOME",
        "--key-seed",
        "/keys/signing seed",
        "--client-cert",
        "/keys/client cert",
        "--client-key",
        "/keys/client key",
        "--credential-context",
        "requested",
        "--shutdown-bound",
        "60",
        "--contention-rate",
        "0.01",
        "--construction-workspace-mib",
        "2048",
        "--overlay-cap-bytes",
        "268435456",
        "--view",
        "strict",
        "--metrics-listen",
        "[::1]:8443",
        "--metrics-token-file",
        "/keys/metrics token",
        "--metrics-tls-cert",
        "/keys/metrics cert",
        "--metrics-tls-key",
        "/keys/metrics key",
    ];
    let mut original = mount_argv_at(Path::new("/mnt/release's tree"), &flags);
    let mut words = original.clone();
    let store_flag = words.iter().position(|word| word == "--store-dir").unwrap();
    words.splice(
        store_flag..store_flag,
        ["--store-dir", "/srv/old\nstore"].map(osstr),
    );
    let pin = words.iter().position(|word| *word == *backup_pin).unwrap();
    words[pin].push("\t");
    let mut args = parse_mount(&words).unwrap();
    (args.logging, _) =
        crate::logging::Flags::split(["--log-paths", "redacted", "--quiet"].map(OsString::from))
            .unwrap();
    let requested = publication_scope(
        &args.explicit().endpoint,
        &args.explicit().tls_pins,
        args.credential.context.as_ref().unwrap(),
    )
    .unwrap();
    let reported = |recorded: Option<Scope>| WritableStartError::WritableStoreScopeDiffers {
        path: args.store_dir.clone().unwrap(),
        volume: args.explicit().volume.clone(),
        requested: Box::new(requested.clone()),
        recorded: recorded.map(Box::new),
    };
    let recorded = Scope {
        authority_base: b"https://[::1]:8443".to_vec(),
        pins: vec![[0x31; 32], [0xab; 32]],
        credential_context: b"recorded".to_vec(),
    };
    let diagnostic =
        writable_start_diagnostic(&reported(Some(recorded.clone())), &args, args.explicit());
    assert_eq!(
        diagnostic.lines().next(),
        Some(
            "The store /srv/work's store has a local state directory for volume vol under another endpoint or credential context (WritableStoreScopeDiffers)."
        )
    );
    assert!(
        diagnostic
            .contains("\nFor a deliberate change, use a new store directory and keep this one.\n")
    );
    assert!(diagnostic.contains(
        "\nThese values were recorded in this store by an earlier use.\n  Endpoint https://[::1]:8443\n"
    ));
    for pin in &recorded.pins {
        assert!(diagnostic.contains(&format!("\n  TLS pin {}\n", render_tls_pin(pin))));
    }
    assert!(diagnostic.contains("\n  Credential context recorded\n"));
    assert_eq!(
        diagnostic.lines().rev().nth(1),
        Some("If you recognise these values, run:")
    );
    let (flags, pasted) = crate::terminal::shell_command(&diagnostic, "mount");
    let settings = crate::logging::resolve(
        &flags,
        &|name| (name == crate::logging::ENV_PATHS).then(|| OsString::from("full")),
        &|_| unreachable!("no logging config was supplied"),
    )
    .unwrap();
    assert_eq!(settings.paths, granary_client::LogPaths::Redacted);
    assert_eq!(
        flags.command("mount").unwrap(),
        "gran --quiet --log-paths 'redacted' mount"
    );
    original.retain(|word| word != "--force" && word != "--reset-floor" && word != "--foreground");
    let mut expected = original.clone();
    for (flag, value) in [
        ("--endpoint", "https://[::1]:8443".to_owned()),
        ("--pin", render_tls_pin(&[0x31; 32])),
        ("--credential-context", "recorded".to_owned()),
    ] {
        let index = expected.iter().position(|word| word == flag).unwrap();
        expected[index + 1] = value.into();
    }
    let second_pin = expected
        .iter()
        .position(|word| word == backup_pin.as_str())
        .unwrap();
    expected[second_pin] = render_tls_pin(&[0xab; 32]).into();
    assert_eq!(pasted, expected);
    let retry = parse_mount(&pasted).unwrap();
    assert_eq!(
        publication_scope(
            &retry.explicit().endpoint,
            &retry.explicit().tls_pins,
            retry.credential.context.as_ref().unwrap()
        )
        .unwrap(),
        recorded
    );

    for record in [
        None,
        Some(Scope {
            authority_base: b"https://user:secret@fixture.invalid".to_vec(),
            ..recorded.clone()
        }),
        Some(Scope {
            authority_base: b"https://fixture.invalid/?token=secret".to_vec(),
            ..recorded.clone()
        }),
        Some(Scope {
            credential_context: b"secret\n".to_vec(),
            ..recorded.clone()
        }),
        Some(Scope {
            credential_context: b"secret\x1b[2J".to_vec(),
            ..recorded.clone()
        }),
        Some(Scope {
            authority_base: b"https://fixture.invalid/\rsecret".to_vec(),
            ..recorded.clone()
        }),
    ] {
        let diagnostic = writable_start_diagnostic(&reported(record), &args, args.explicit());
        assert!(diagnostic.contains("\nRecorded values are unavailable.\n"));
        assert!(diagnostic.ends_with("Check --endpoint and --credential-context before retrying."));
        assert!(!diagnostic.contains("\ngran "));
        assert!(!diagnostic.contains("secret"));
        assert!(!diagnostic.contains("fixture.invalid"));
        assert!(!diagnostic.contains("https://[::1]:8443"));
        for pin in &recorded.pins {
            assert!(!diagnostic.contains(&render_tls_pin(pin)));
        }
    }

    let replaced = WritableStartError::RefusedBecause {
        name: "WritableStoreReplaced",
        class: FailureClass::Refused,
        reason: "the store directory is no longer the one that this command opened".to_owned(),
    };
    let diagnostic = writable_start_diagnostic(&replaced, &args, args.explicit());
    assert_eq!(
        diagnostic.lines().rev().nth(2),
        Some(
            "GranaryFS stopped because the store directory changed while it was in use, so mount the disk with the original store before retrying (WritableStoreReplaced)."
        )
    );
    assert_eq!(
        diagnostic.lines().rev().nth(1),
        Some("The retry needs an empty mountpoint.")
    );
    let (flags, pasted) = crate::terminal::shell_command(&diagnostic, "mount");
    assert_eq!(
        flags.command("mount").unwrap(),
        "gran --quiet --log-paths 'redacted' mount"
    );
    assert_eq!(pasted, original);
    assert!(parse_mount(&pasted).is_ok());

    // Parser-only replay, including options that writable admission refuses.
    let mut reordered = words;
    reordered.extend(["--seq", "3", "--allow-other"].map(osstr));
    let index = reordered
        .iter()
        .position(|word| word == "--writable")
        .unwrap();
    let writable = reordered.remove(index);
    reordered.insert(2, writable);
    let reordered = parse_mount(&reordered).unwrap();
    for error in [&reported(Some(recorded.clone())), &replaced] {
        let diagnostic = writable_start_diagnostic(error, &reordered, reordered.explicit());
        let pasted = crate::terminal::shell_command_args(&diagnostic, "mount");
        let retry = parse_mount(&pasted).unwrap();
        // A writable mount always refuses --seq, so its retry leaves it out.
        assert_eq!(retry.seq, None);
        assert!(retry.allow_other);
        assert!(!retry.force && !retry.reset_floor);
    }
}

/// A retry can supply the full recorded scope even when replay has no scope flags.
#[test]
fn writable_store_retry_supplies_missing_scope_flags() {
    use granary_client::WritableStartError;
    use granary_core::retained_submission::Scope;

    let words = mount_argv_at(
        Path::new("/mnt"),
        &["--writable", "--store-dir", "/srv/store"],
    );
    let mut args = parse_mount(&words).unwrap();
    assert!(args.credential.context.is_none());
    // Mount requires explicit pins. Exercise the renderer without a replayed pin flag.
    args.retry_flags.retain(|(flag, _)| flag != "--pin");
    let recorded = Scope {
        authority_base: b"https://recorded.invalid".to_vec(),
        pins: vec![[0x31; 32], [0xab; 32]],
        credential_context: b"recorded".to_vec(),
    };
    let error = WritableStartError::WritableStoreScopeDiffers {
        path: args.store_dir.clone().unwrap(),
        volume: args.explicit().volume.clone(),
        requested: Box::new(recorded.clone()),
        recorded: Some(Box::new(recorded.clone())),
    };
    let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
    let pasted = crate::terminal::shell_command_args(&diagnostic, "mount");
    let retry = parse_mount(&pasted).unwrap();
    assert_eq!(
        retry.explicit().endpoint.as_bytes(),
        recorded.authority_base
    );
    assert_eq!(retry.explicit().tls_pins, recorded.pins);
    assert_eq!(retry.credential.context.unwrap().as_str(), "recorded");
}

/// An unsafe operand suppresses the command while safe recorded settings remain visible.
#[test]
fn writable_store_refusals_omit_commands_with_control_characters() {
    use granary_client::{FailureClass, WritableStartError};
    use granary_core::retained_submission::Scope;
    use granary_net::config::render_tls_pin;

    let words = mount_argv_at(
        Path::new("/mnt"),
        &["--writable", "--store-dir", "/srv/st\nore\r"],
    );
    let args = parse_mount(&words).unwrap();
    let recorded = Scope {
        authority_base: b"https://recorded.invalid".to_vec(),
        pins: vec![[0x31; 32]],
        credential_context: b"recorded".to_vec(),
    };
    let scope = WritableStartError::WritableStoreScopeDiffers {
        path: args.store_dir.clone().unwrap(),
        volume: args.explicit().volume.clone(),
        requested: Box::new(recorded.clone()),
        recorded: Some(Box::new(recorded)),
    };
    let replaced = WritableStartError::RefusedBecause {
        name: "WritableStoreReplaced",
        class: FailureClass::Refused,
        reason:
            "the store directory /srv/st\x1b[2Jore is no longer the one that this command opened"
                .to_owned(),
    };
    for (error, expected) in [
        (&scope, r"/srv/st\x0aore\x0d"),
        (
            &replaced,
            "GranaryFS stopped because the store directory changed",
        ),
    ] {
        let diagnostic = writable_start_diagnostic(error, &args, args.explicit());
        assert!(
            diagnostic.lines().next().unwrap().contains(expected),
            "{diagnostic}"
        );
        assert!(!diagnostic.contains(['\r', '\x1b']));
        assert!(!diagnostic.contains("\ngran mount "));
        assert!(diagnostic.ends_with(
            "Supply --store-dir when running gran mount; its value cannot be included in a terminal command."
        ));
    }
    let diagnostic = writable_start_diagnostic(&scope, &args, args.explicit());
    assert!(diagnostic.contains("\n  Endpoint https://recorded.invalid\n"));
    assert!(diagnostic.contains(&format!("\n  TLS pin {}\n", render_tls_pin(&[0x31; 32]))));
    assert!(diagnostic.contains("\n  Credential context recorded\n"));
    assert!(!diagnostic.contains("Recorded values are unavailable."));
}

#[test]
fn mount_by_name_refuses_explicit_connection_and_writable_options() {
    let pin = a_pin();
    let key = root_key_str();
    let digest = GrainId::of(b"tree").to_string();
    let name_refusal = |flag: &str| {
        format!(
            "a mount by name takes its connection from the card and is read-only: leave out \
             {flag}, or use the plain volume name with --endpoint, --pin and --root-key"
        )
    };
    for (flag, value) in [
        ("--endpoint", Some("https://h")),
        ("--pin", Some(pin.as_str())),
        ("--root-key", Some(key.as_str())),
        ("--manifest-root", Some(digest.as_str())),
        ("--trust-server", None),
        ("--writable", None),
        ("--key-seed", Some("seed")),
        ("--store-dir", Some("store")),
        ("--client-cert", Some("cert")),
        ("--client-key", Some("key")),
        ("--credential-context", Some("test")),
        ("--shutdown-bound", Some("10")),
        ("--commit-on-sync", None),
        ("--view", Some("strict")),
        ("--construction-workspace-mib", Some("1024")),
        ("--overlay-cap-bytes", Some("1073741824")),
        ("--contention-rate", Some("0.5")),
    ] {
        let mut argv = vec![osstr("example.com/tools"), osstr(flag)];
        argv.extend(value.map(OsString::from));
        let refusal = name_refusal(flag);
        assert_eq!(parse_mount(&argv).unwrap_err(), refusal);
        // The flag is refused wherever it stands.
        let mut after = argv.clone();
        after.insert(1, osstr("/mnt"));
        assert_eq!(parse_mount(&after).unwrap_err(), refusal);
        let mut before = argv[1..].to_vec();
        before.extend(["example.com/tools", "/mnt"].map(osstr));
        assert_eq!(parse_mount(&before).unwrap_err(), refusal);
        if let Some(value) = value {
            let attached = osstr(&format!("{flag}={value}"));
            assert_eq!(
                parse_mount(&[osstr("example.com/tools"), attached]).unwrap_err(),
                MOUNT_ATTACHED_VALUE_REFUSED
            );
        }
        let key = flag.trim_start_matches("--").replace('-', "_");
        let option = value.map_or_else(|| key.clone(), |value| format!("{key}={value}"));
        assert!(
            parse_mount_gran(&[
                osstr("example.com/tools"),
                osstr("/mnt"),
                osstr("-o"),
                osstr(&format!("foreground,{option}")),
            ])
            .is_err(),
            "{option}"
        );
    }
    // A complete connection that a plain volume name accepts.
    let options =
        format!("foreground,cache_dir=/cache,endpoint=https://h,pin={pin},root_key={key}");
    for (source, refusal) in [
        ("tools", None),
        ("example.com/tools", Some(name_refusal("--endpoint"))),
    ] {
        let argv = [source, "/mnt", "-o", &options].map(osstr);
        assert_eq!(parse_mount_gran(&argv).err(), refusal);
    }
}

/// A plain volume name reports a missing mountpoint or endpoint separately.
#[test]
fn a_plain_volume_name_still_needs_its_mountpoint_and_endpoint() {
    let argv = mount_argv(&["--cache-dir", "/cache", "--root-key", &root_key_str()]);
    assert!(parse_mount(&argv).is_ok());

    let mut without_mountpoint = argv.clone();
    without_mountpoint.remove(1);
    assert_eq!(
        parse_mount(&without_mountpoint).unwrap_err(),
        "expected 2 positional arguments (volume, mountpoint), got 1"
    );

    let mut without_endpoint = argv;
    let endpoint = without_endpoint
        .iter()
        .position(|arg| arg == "--endpoint")
        .unwrap();
    without_endpoint.drain(endpoint..endpoint + 2);
    assert_eq!(
        parse_mount(&without_endpoint).unwrap_err(),
        "--endpoint is required"
    );
}

/// Accepts a configured source and explains why `mount` may pass an absolute path.
#[test]
fn mount_gran_accepts_configured_source_and_explains_an_absolute_source() {
    let mut words = [
        osstr("example.com/tools"),
        osstr("/mnt"),
        osstr("-o"),
        osstr("foreground,cache_dir=/cache"),
    ];
    let args = parse_mount_gran(&words).unwrap();
    assert!(!args.mount_gran_missing_foreground);
    assert!(
        matches!(args.target, MountTarget::Configured { name, mountpoint, at_boot: false }
        if name == "example.com/tools" && mountpoint.as_deref() == Some(Path::new("/mnt")))
    );
    assert_eq!(args.cache_dir.as_deref(), Some(Path::new("/cache")));
    let no_foreground = ["example.com/tools", "/mnt", "-o", "cache_dir=/cache"].map(osstr);
    assert!(
        parse_mount_gran(&no_foreground)
            .unwrap()
            .mount_gran_missing_foreground
    );
    words[0] = osstr("/work/example.com/tools");
    let error = parse_mount_gran(&words).unwrap_err();
    assert_eq!(
        error,
        "mount.gran: mount may have changed the source to an absolute path because a \
         file or directory with that name exists in the current directory. Run mount from \
         another directory or use gran mount"
    );
}

#[test]
fn mount_by_name_checks_credentials_name_and_cards_before_local_files_or_server() {
    let scratch = MountScratchDir::new();
    let mountpoint = scratch.0.join("missing-mount");
    let runtime = http_fixture::loopback_runtime();
    let (server, key, _) = serve_mount_publication(&runtime, |_| {});
    let (cards, encoded) = install_mount_card(&scratch.0, "example.com/tools", |card| {
        card.endpoint.clone_from(&server.endpoint);
        card.pins = vec![server.pin];
        card.publisher_key = parse_signing_key(&key).unwrap();
    });
    let other = scratch.0.join("granary/volumes/eng.example.com");
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("bad.card"), b"unprintable card content").unwrap();
    let attempt = |name: &str, euid, ruid| {
        let mut words = vec![osstr(name), mountpoint.clone().into()];
        if cfg!(feature = "conformance-breakage") {
            words.extend(["--breakage", "truncate-read"].map(osstr));
        }
        let args = parse_mount(&words).unwrap();
        let messages = RefCell::new(Vec::new());
        let outcome = mount_attempt(
            &args,
            &ProcessCredentials {
                euid,
                ruid,
                set_id_tainted: false,
                ..process_credentials()
            },
            &cards,
            &boot::Places::system(),
            |_| panic!("looked up environment before card or mountpoint refusal"),
            &mut std::io::sink(),
            &|message| messages.borrow_mut().push(message.to_string()),
        );
        (outcome, messages.into_inner().join("\n"))
    };

    let (result, _) = attempt("EXAMPLE.com/tools", 0, 1);
    assert!(matches!(result, Err(MountRefusal::SetIdExecution)));
    let (result, _) = attempt("EXAMPLE.com/tools", 0, 0);
    assert!(matches!(result, Err(MountRefusal::ConfiguredName)));
    let (result, message) = attempt("example.com/missing", 0, 0);
    assert!(matches!(result, Err(MountRefusal::ConfiguredVolume)));
    assert!(message.contains("missing.card"));
    // Only a user other than root has a default cache that depends on the environment.
    for uid in [0, 1234] {
        let (result, message) = attempt("example.com/tools", uid, uid);
        assert!(matches!(
            result,
            Err(MountRefusal::Preflight(MountPreflightError::NotFound(_)))
        ));
        assert!(message.contains("warning:"));
        assert!(message.contains("eng.example.com/bad.card"));
        for hidden in [
            "unprintable card content",
            &encoded,
            &key,
            &render_tls_pin(&server.pin),
        ] {
            assert!(!message.contains(hidden), "{message}");
        }
    }

    install_mount_card(&scratch.0, "eng.example.com/other", |card| {
        card.publisher_key = parse_signing_key(&key).unwrap();
    });
    let (result, message) = attempt("example.com/tools", 0, 0);
    assert!(matches!(result, Err(MountRefusal::ConfiguredVolume)));
    assert!(message.contains("other.card") && message.contains("tools.card"));
    assert!(message.contains("warning:") && message.contains("bad.card"));
    assert_eq!(server.accepts(), 0);
    assert!(!mountpoint.exists());
}

/// Checks mount admission and check status against the expected exit code.
/// Returns the two sets of messages without their command prefixes.
#[track_caller]
fn mount_and_check(
    cards: &granary_client::VolumeCards,
    name: &str,
    mountpoint: &Path,
    expected: ExitCode,
) -> (Vec<String>, Vec<String>) {
    let credentials = process_credentials();
    let messages = RefCell::new(Vec::new());
    let mounted = configured_mount(
        OsStr::new(name),
        Some(mountpoint),
        credentials.euid,
        cards,
        &|message| messages.borrow_mut().push(message.to_string()),
    );
    let mount_messages = messages.take();
    let checked =
        crate::command::card::check_cards(&[osstr(name)], cards, &credentials, &|message| {
            messages.borrow_mut().push(message.to_string());
        });
    let mount_exit = match mounted {
        Ok(_) => mount_exit_code(MountOutcome::Clean),
        Err(MountRefusal::ConfiguredVolume) => mount_exit_code(MountOutcome::RuntimeFailure),
        Err(other) => panic!("unexpected refusal: {other:?}"),
    };
    assert_eq!(
        (mount_exit, checked),
        (expected, expected),
        "mount admission and check status for {name}"
    );
    let without = |messages: Vec<String>, prefix: &str| {
        messages
            .iter()
            .map(|message| message.strip_prefix(prefix).unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    (
        without(mount_messages, "gran mount: "),
        without(messages.into_inner(), "gran check cards: "),
    )
}

/// Writes `text` to `path` and leaves it to the owner alone, whatever the umask.
fn write_private_file(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A user base in the system tree gives the same three refusals as no user base.
#[test]
fn named_commands_keep_system_refusals_for_user_bases_in_the_system_tree() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    let name = "example.com/tools";
    let system = MountScratchDir::new();
    let mountpoint = system.0.join("unused-mountpoint");
    let granary = system.0.join("granary");
    let volumes = granary.join("volumes");
    let writers = granary.join("writers");
    create_private_dir(&volumes);
    create_private_dir(&writers);
    install_mount_card(&system.0, name, |_| {});
    let owner = process_credentials().euid;
    let cards = || granary_client::VolumeCards::new(system.0.clone(), owner);
    let refusals = |cards: &granary_client::VolumeCards| {
        let (mount, check) = mount_and_check(cards, name, &mountpoint, ExitCode::FAILURE);
        let new = crate::command::card::new_from_configured_refusal(cards, name);
        (mount, check, new)
    };
    for refused in [&granary, &volumes, &writers] {
        fs::set_permissions(refused, fs::Permissions::from_mode(0o770)).unwrap();
        let expected = refusals(&cards());
        let message = expected.0.join("\n");
        assert!(message.contains(refused.to_str().unwrap()), "{message}");
        assert!(message.contains("permissions 770"), "{message}");
        for base in [&system.0, &granary, &volumes, &writers] {
            assert_eq!(
                refusals(&cards().with_user(base.clone(), owner)),
                expected,
                "XDG_CONFIG_HOME={}, refused {}",
                base.display(),
                refused.display()
            );
        }
        fs::set_permissions(refused, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// Restores access to a private scratch directory made unreadable by a test.
struct RestorePrivateDirectoryMode<'a>(&'a Path);

impl<'a> RestorePrivateDirectoryMode<'a> {
    /// Clear the permission bits of `directory` until the guard is dropped. Root can still read it.
    fn after_unreadable(directory: &'a Path) -> Self {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        fs::set_permissions(directory, fs::Permissions::from_mode(0o000)).unwrap();
        Self(directory)
    }
}

impl Drop for RestorePrivateDirectoryMode<'_> {
    /// Restore search and read access so scratch cleanup can run on unwind.
    fn drop(&mut self) {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let result = fs::set_permissions(self.0, fs::Permissions::from_mode(0o700));
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}

/// The four named entry points report the refused entry and any personal install path.
#[test]
fn named_user_commands_report_card_refusals() {
    let name = "example.com/tools";
    let owner = process_credentials().euid;
    let system = MountScratchDir::new();
    let user = MountScratchDir::new();
    let mountpoint = user.0.join("unused-mountpoint");
    let base_file = user.0.join("base-file");
    write_private_file(&base_file, "");
    let foreign = user.0.join("foreign");
    create_private_dir(&foreign.join("granary"));
    let unreadable = user.0.join("unreadable");
    let unreadable_volumes = unreadable.join("granary/volumes");
    create_private_dir(&unreadable_volumes);
    let _restore_mode = RestorePrivateDirectoryMode::after_unreadable(&unreadable_volumes);
    let no_org = user.0.join("no-org");
    create_private_dir(&no_org.join("granary/volumes"));
    let missing = user.0.join("missing");
    create_private_dir(&missing.join("granary/volumes/example.com"));
    let damaged = user.0.join("damaged");
    create_private_dir(&damaged.join("granary/volumes/example.com"));
    let leaf = "granary/volumes/example.com/tools.card";
    write_private_file(&damaged.join(leaf), "");

    let mut mismatches = Vec::new();
    for (base, uid, entry, reason, install) in [
        (&base_file, owner, "", "not a directory", false),
        (
            &foreign,
            owner ^ 1,
            "granary",
            "entry is owned by uid",
            false,
        ),
        (
            &unreadable,
            owner,
            "granary/volumes",
            "Permission denied",
            false,
        ),
        (
            &no_org,
            owner,
            "granary/volumes/example.com",
            "not found",
            true,
        ),
        (&missing, owner, leaf, "not found", true),
        (
            &damaged,
            owner,
            leaf,
            "card is missing the bech32m separator",
            false,
        ),
    ] {
        if base == &unreadable && owner == 0 {
            continue;
        }
        let cards =
            granary_client::VolumeCards::new(system.0.clone(), owner).with_user(base.clone(), uid);
        let (mount, check) = mount_and_check(&cards, name, &mountpoint, ExitCode::FAILURE);
        let new = crate::command::card::new_from_configured_refusal(&cards, name);
        let newest = crate::command::newest::configured_refusal(cards, name);
        let entry = if entry.is_empty() {
            base.clone()
        } else {
            base.join(entry)
        };
        let card = base.join(leaf);
        for (command, text) in [
            ("mount", mount.join("\n")),
            ("check cards", check.join("\n")),
            ("newest", newest),
            ("card new --from", new),
        ] {
            let next = if command == "newest" {
                format!("gran newest {name} --saved-minimum")
            } else {
                format!("gran check cards {name}")
            };
            let install_text = if command == "newest" {
                format!("install it as {}.", card.display())
            } else {
                format!("Install the card at {} and run", card.display())
            };
            if !text.contains(&format!("{}: {reason}", entry.display()))
                || !text.trim_end().ends_with(&next)
                || text.contains(&install_text) != install
                || text.contains("The card is ")
            {
                mismatches.push(format!("{command} ({base:?}): {text}"));
            }
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Each named entry point reports the same refused file or conflict in a user lookup.
#[test]
fn named_user_mount_check_and_newest_agree() {
    use std::fs;

    let name = "example.com/tools";
    let owner = process_credentials().euid;
    let system = MountScratchDir::new();
    let user = MountScratchDir::new();
    let (system_cards, card) = install_mount_card(&system.0, name, |_| {});
    let base = || granary_client::VolumeCards::new(system.0.clone(), owner);
    let compare = |uid, reasons: &[&str]| {
        let cards = base().with_user(user.0.clone(), uid);
        let mountpoint = user.0.join("unused-mountpoint");
        let (mount, check) = mount_and_check(&cards, name, &mountpoint, ExitCode::FAILURE);
        let newest = crate::command::newest::configured_refusal(cards, name);
        for message in [mount.join("\n"), check.join("\n"), newest] {
            assert!(!message.contains("The card is "), "{message}");
            for reason in reasons {
                assert!(message.contains(reason), "missing {reason:?}: {message}");
            }
            assert!(
                message.contains(&format!("gran check cards {name}")),
                "{message}"
            );
        }
    };
    let user_granary = user.0.join("granary");
    let user_volumes = user_granary.join("volumes");
    create_private_dir(&user_volumes);
    compare(
        owner ^ 1,
        &[user_granary.to_str().unwrap(), "is owned by uid"],
    );
    if owner != 0 {
        let _restore_mode = RestorePrivateDirectoryMode::after_unreadable(&user_volumes);
        compare(
            owner,
            &[user_volumes.to_str().unwrap(), "Permission denied"],
        );
    }
    let (duplicate, _) = install_mount_card(&user.0, name, |_| {});
    let configured = granary_client::ConfiguredVolume::parse(name.as_bytes()).unwrap();
    let user_card = duplicate.path_of(&configured);
    let system_card = system_cards.path_of(&configured);
    compare(
        owner,
        &[
            system_card.to_str().unwrap(),
            user_card.to_str().unwrap(),
            "same name is configured in both places",
        ],
    );
    fs::remove_file(user_card).unwrap();

    let system_writer = system.0.join("granary/writers/example.com/tools.toml");
    let user_writer = user.0.join("granary/writers/example.com/tools.toml");
    for path in [&system_writer, &user_writer] {
        create_private_dir(path.parent().unwrap());
        write_private_file(path, WRITER_SETTINGS);
    }
    compare(
        owner,
        &[
            system_writer.to_str().unwrap(),
            user_writer.to_str().unwrap(),
            "same name is configured in both places",
        ],
    );
    fs::remove_file(&system_writer).unwrap();
    write_private_file(&user_writer, "unknown = 'hidden'\n");
    compare(owner, &[user_writer.to_str().unwrap(), "unknown setting"]);
    fs::remove_file(user_writer).unwrap();

    let key = granary_net::connection_card::decode(card.as_bytes())
        .unwrap()
        .card()
        .publisher_key;
    install_mount_card(&user.0, "example.org/tools", |card| {
        card.publisher_key = key;
    });
    let other_card = user_volumes.join("example.org/tools.card");
    compare(
        owner,
        &[
            other_card.to_str().unwrap(),
            "another organization uses the same publisher key",
        ],
    );
    fs::remove_file(other_card).unwrap();
    let other_writer = user.0.join("granary/writers/example.org/tools.toml");
    create_private_dir(other_writer.parent().unwrap());
    write_private_file(
        &other_writer,
        &format!(
            "{WRITER_SETTINGS}publisher-keys = ['ed25519:{}']\n",
            granary_core::encoding::hex(&key)
        ),
    );
    compare(
        owner,
        &[
            other_writer.to_str().unwrap(),
            "another organization uses the same publisher key",
        ],
    );
}

/// Both commands refuse a card for the same reason, and neither prints it.
#[test]
fn check_cards_and_mount_agree_on_card_refusals() {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let scratch = MountScratchDir::new();
    let name = "example.com/tools";
    let (cards, encoded) = install_mount_card(&scratch.0, name, |_| {});
    let path = scratch.0.join("granary/volumes/example.com/tools.card");
    let mountpoint = scratch.0.join("unused-mountpoint");
    let compare = |reason: &str| {
        let (mounted, checked) = mount_and_check(&cards, name, &mountpoint, ExitCode::FAILURE);
        let [mounted] = mounted.as_slice() else {
            panic!("{mounted:?}");
        };
        let [checked] = checked.as_slice() else {
            panic!("{checked:?}");
        };
        let common = mounted
            .strip_suffix(". Run gran check cards example.com/tools")
            .unwrap();
        assert!(common.contains(reason), "{mounted}");
        assert!(checked.starts_with(&format!("{common}. ")), "{checked}");
        assert!(!mounted.contains(&encoded) && !checked.contains(&encoded));
    };

    fs::remove_file(&path).unwrap();
    compare("not found");
    symlink("missing.card", &path).unwrap();
    compare("symbolic link");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    compare("not a regular file");
    fs::remove_dir(&path).unwrap();

    fs::write(&path, b"").unwrap();
    compare("bech32m separator");
    fs::write(&path, &encoded).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
    compare("unsafe access");
    if process_credentials().euid != 0 {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        compare("Permission denied");
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    install_mount_card(&scratch.0, name, |card| card.volume = vol("other"));
    compare("another volume");
    install_mount_card(&scratch.0, name, |card| card.organization = None);
    compare("names no organization");
    install_mount_card(&scratch.0, name, |card| {
        card.organization = Some(granary_net::connection_card::fixtures::organization(
            "other.org",
        ));
    });
    compare("another organization than its directory");

    install_mount_card(&scratch.0, name, |_| {});
    install_mount_card(&scratch.0, "other.org/tools", |_| {});
    compare("same publisher key");
    assert!(!mountpoint.exists());
}

/// Both commands accept a card with the same warnings about damaged cards of
/// other organizations. The check of all cards refuses those.
#[test]
fn check_cards_and_mount_agree_on_warnings() {
    use std::fs;

    let scratch = MountScratchDir::new();
    let name = "example.com/tools";
    let (cards, _) = install_mount_card(&scratch.0, name, |_| {});
    let broken = scratch.0.join("granary/volumes/broken.org");
    fs::create_dir(&broken).unwrap();
    fs::write(broken.join("bad.card"), b"private card content").unwrap();
    fs::write(broken.join("wrong\x1b\n.card"), b"").unwrap();

    let (mounted, checked) = mount_and_check(
        &cards,
        name,
        &scratch.0.join("unused-mountpoint"),
        ExitCode::SUCCESS,
    );
    assert_eq!(checked.get(..2), mounted.get(..2));
    let [damaged, misnamed, ..] = checked.as_slice() else {
        panic!("{checked:?}");
    };
    assert!(damaged.starts_with("warning: ") && damaged.contains("broken.org/bad.card"));
    assert!(!damaged.contains("private card content"));
    assert!(misnamed.contains(r"wrong\x1b\x0a.card"));

    let messages = RefCell::new(Vec::new());
    assert_eq!(
        crate::command::card::check_cards(&[], &cards, &process_credentials(), &|message| {
            messages.borrow_mut().push(message.to_string());
        }),
        ExitCode::FAILURE
    );
    let messages = messages.into_inner().join("\n");
    assert!(messages.contains("broken.org/bad.card") && messages.contains("Replace"));
    assert!(!messages.contains("private card content"));
}

/// Configured mountpoint guidance and retries use the paths known to the command.
#[test]
fn mount_by_name_selects_mountpoint_and_keeps_connection_details_out_of_retry() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let args = parse_mount(&["example.com/tools", "--allow-other"].map(osstr)).unwrap();
    let report = RefCell::new(Vec::new());
    let report = &report;
    let emit = |message: std::fmt::Arguments<'_>| report.borrow_mut().push(message.to_string());
    let (_, root) =
        configured_mount(OsStr::new("example.com/tools"), None, 0, &cards, &emit).unwrap();
    assert_eq!(root.mountpoint, Path::new("/gran/example.com/tools"));
    assert!(
        mount_preflight_diagnostic(
            &MountPreflightError::NotFound(root.mountpoint.clone()),
            &args
        )
        .ends_with("Run `mkdir -p -- '/gran/example.com/tools'`")
    );
    // The directories of a mount at boot have a command of their own.
    let at_boot = parse_mount(&["--systemd-instance", "example.com-tools"].map(osstr)).unwrap();
    assert_eq!(
        mount_preflight_diagnostic(
            &MountPreflightError::NotFound(root.mountpoint.clone()),
            &at_boot
        ),
        "/gran/example.com/tools: no such directory. Run `gran prepare-mount example.com/tools`"
    );
    assert!(matches!(
        configured_mount(OsStr::new("example.com/tools"), None, 1234, &cards, &emit),
        Err(MountRefusal::ConfiguredName)
    ));
    assert!(
        report
            .borrow()
            .join("\n")
            .contains("with an empty directory of your own after example.com/tools")
    );

    let user_path = scratch.0.join("user's mount");
    let (_, user) = configured_mount(
        OsStr::new("example.com/tools"),
        Some(&user_path),
        1234,
        &cards,
        &emit,
    )
    .unwrap();
    assert_eq!(user.mountpoint, user_path);
    let user_args = parse_mount(&[osstr("example.com/tools"), user_path.clone().into()]).unwrap();
    assert_eq!(
        mount_preflight_diagnostic(
            &MountPreflightError::NotFound(user_path.clone()),
            &user_args
        ),
        format!(
            "{}: no such directory. Run `mkdir -p -- {}`",
            user_path.display(),
            shell_word(user_path.as_os_str()).unwrap()
        )
    );

    let cache = scratch.0.join("missing/used");
    for (error, expected) in [
        (
            MountError::DegradedCacheRefused,
            "with another --cache-dir and --seq, followed by",
        ),
        (
            MountError::StaleHead {
                candidate: 17,
                mount_floor: 22,
                shared_floor: Some(0),
                kind: FloorKind::MountPrivate,
                mode: "publisher-key",
            },
            "with --seq, followed by",
        ),
    ] {
        report.borrow_mut().clear();
        report_read_only_mount_open_error(&error, &args, &root, None, &cache, true, &emit);
        let messages = report.borrow().join("\n");
        assert!(messages.contains(&format!("repeat your command {expected}")));
        assert!(messages.contains("trusted release record"));
        for hidden in [
            "--endpoint",
            "--pin",
            "--root-key",
            "--seq 17",
            root.endpoint.as_str(),
            &render_tls_pin(&root.tls_pins[0]),
            &granary_core::encoding::hex(&root.root_key.unwrap()),
        ] {
            assert!(!messages.contains(hidden), "{messages}");
        }
        if matches!(error, MountError::DegradedCacheRefused) {
            assert!(messages.starts_with(&format!(
                "gran mount: {}: another process is using",
                cache.display()
            )));
            assert!(messages.contains("no saved minimum"));
        }
    }
}

/// Manual waiting preflight names the selected target in its missing-directory advice.
#[test]
fn mount_by_name_wait_preflights_the_resolved_mountpoint() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let parent = std::fs::canonicalize(&scratch.0).unwrap();
    let link = scratch.0.join("link");
    std::os::unix::fs::symlink(&parent, &link).unwrap();
    let mut words = vec![
        osstr("example.com/tools"),
        link.join("missing").into(),
        osstr("--wait-for-server"),
    ];
    if cfg!(feature = "conformance-breakage") {
        words.extend(["--breakage", "truncate-read"].map(osstr));
    }
    let args = parse_mount(&words).unwrap();
    let messages = RefCell::new(Vec::new());
    let result = mount_attempt(
        &args,
        &process_credentials(),
        &cards,
        &boot::Places::system(),
        |_| None,
        &mut std::io::sink(),
        &|message| messages.borrow_mut().push(message.to_string()),
    );
    let target = parent.join("missing");
    assert!(
        matches!(&result, Err(MountRefusal::Preflight(MountPreflightError::NotFound(path))) if path == &target),
        "{result:?}"
    );
    assert!(messages.into_inner().join("\n").contains(&format!(
        "Run `mkdir -p -- {}`",
        shell_word(target.as_os_str()).unwrap()
    )));
}

/// The overlap check yields the resolved spelling, including a missing cache suffix.
#[test]
fn mount_by_name_wait_selects_the_resolved_cache() {
    let scratch = MountScratchDir::new();
    let base = std::fs::canonicalize(&scratch.0).unwrap();
    let target = base.join("docs");
    std::fs::create_dir(&target).unwrap();
    #[cfg(not(target_os = "linux"))]
    let _unmounted = UnmountedFixture::new(&target);
    let alias = base.join("cache-parent");
    std::os::unix::fs::symlink(&base, &alias).unwrap();
    let selected = mount_preflight(
        &target,
        false,
        || Some(Cow::Owned(alias.join("missing/cache"))),
        None,
        MountpointPreflight::Resolved,
    )
    .unwrap();
    assert_eq!(selected, Some(base.join("missing/cache")));
}

/// A second look refuses files that arrived after admission.
#[test]
fn mount_by_name_wait_refuses_new_mountpoint_contents() {
    let scratch = MountScratchDir::new();
    let target = std::fs::canonicalize(&scratch.0).unwrap();
    check_startup_mountpoint(&target, false).unwrap();
    std::fs::write(target.join("notes"), b"keep visible").unwrap();
    assert!(matches!(
        check_startup_mountpoint(&target, false),
        Err(MountPreflightError::NotEmpty(path)) if path == target
    ));
    check_startup_mountpoint(&target, true).unwrap();
}

/// Advice skips the selected mountpoint even if its directory has disappeared.
#[test]
fn mount_by_name_wait_cache_advice_skips_the_mountpoint() {
    let scratch = MountScratchDir::new();
    let base = std::fs::canonicalize(&scratch.0).unwrap();
    let (cards, _) = install_mount_card(&base, "example.com/tools", |_| {});
    let target = base.join("cache.2");
    let args = parse_mount(&[
        osstr("example.com/tools"),
        target.clone().into(),
        osstr("--wait-for-server"),
        osstr("--seq"),
        osstr("1"),
    ])
    .unwrap();
    let (_, connection) = configured_mount(
        OsStr::new("example.com/tools"),
        Some(&target),
        0,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    let lines = RefCell::new(Vec::new());
    report_read_only_mount_open_error(
        &MountError::DegradedCacheRefused,
        &args,
        &connection,
        None,
        &base.join("cache"),
        true,
        &|line| lines.borrow_mut().push(line.to_string()),
    );
    let lines = lines.into_inner().join("\n");
    let next = shell_word(base.join("cache.3").as_os_str()).unwrap();
    assert!(lines.contains(&format!("--cache-dir {next}")), "{lines}");
}

/// A second look refuses when the selected path itself has changed meaning.
#[test]
fn mount_by_name_wait_refuses_a_redirected_selected_path() {
    let scratch = MountScratchDir::new();
    let base = std::fs::canonicalize(&scratch.0).unwrap();
    let parent = base.join("selected");
    let mountpoint = parent.join("docs");
    let other = base.join("other");
    std::fs::create_dir_all(&mountpoint).unwrap();
    std::fs::create_dir_all(other.join("docs")).unwrap();
    check_startup_mountpoint(&mountpoint, false).unwrap();

    std::fs::remove_dir(&mountpoint).unwrap();
    std::fs::remove_dir(&parent).unwrap();
    std::os::unix::fs::symlink(&other, &parent).unwrap();
    let error = check_startup_mountpoint(&mountpoint, false).expect_err("the mountpoint moved");
    assert_eq!(
        error.to_string(),
        format!(
            "{}: the mountpoint now leads elsewhere",
            mountpoint.display()
        )
    );
}

/// Initial path resolution reports mount refusals and gives the missing-directory remedy.
#[test]
fn mount_by_name_wait_reports_mountpoint_resolution_errors() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let missing = scratch.0.join("missing parent/docs");
    let dangling = scratch.0.join("dangling parent");
    std::os::unix::fs::symlink(scratch.0.join("missing parent"), &dangling).unwrap();
    let through_link = dangling.join("docs");
    let paths = [
        missing.clone(),
        PathBuf::from("/"),
        scratch.0.join(".."),
        through_link.clone(),
    ];
    let reports: Vec<_> = paths
        .into_iter()
        .map(|path| {
            let mut words = vec![
                osstr("example.com/tools"),
                path.into(),
                osstr("--wait-for-server"),
            ];
            if cfg!(feature = "conformance-breakage") {
                words.extend(["--breakage", "truncate-read"].map(osstr));
            }
            let args = parse_mount(&words).unwrap();
            let messages = RefCell::new(Vec::new());
            let result = mount_attempt(
                &args,
                &process_credentials(),
                &cards,
                &boot::Places::system(),
                |_| None,
                &mut std::io::sink(),
                &|message| messages.borrow_mut().push(message.to_string()),
            );
            assert!(
                matches!(result, Err(MountRefusal::Preflight(_))),
                "{result:?}"
            );
            messages.into_inner().join("\n")
        })
        .collect();
    let invalid = "cannot mount at a filesystem root or a path ending in `..`";
    assert_eq!(
        reports,
        [
            format!(
                "gran mount: {}: no such directory. Run `mkdir -p -- {}`",
                missing.display(),
                shell_word(missing.as_os_str()).unwrap()
            ),
            format!("gran mount: /: {invalid}"),
            format!("gran mount: {}: {invalid}", scratch.0.join("..").display()),
            format!(
                "gran mount: {}: could not resolve the mountpoint's parent {} ({})",
                through_link.display(),
                dangling.display(),
                std::fs::canonicalize(&dangling).unwrap_err(),
            ),
        ]
    );
}

/// Preflight refuses overlapping and unresolvable default caches before creation.
#[test]
fn mount_by_name_refuses_default_cache_overlap_before_creation() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let mountpoint = scratch.0.join("mounted");
    std::fs::create_dir(&mountpoint).unwrap();
    #[cfg(not(target_os = "linux"))]
    let _unmounted = UnmountedFixture::new(&mountpoint);
    let resolved = std::fs::canonicalize(&mountpoint).unwrap();
    let cache = mountpoint.join(".cache/granary/example.com/tools");
    let mut words = vec![
        osstr("example.com/tools"),
        mountpoint.clone().into(),
        osstr("--force"),
    ];
    if cfg!(feature = "conformance-breakage") {
        words.extend(["--breakage", "truncate-read"].map(osstr));
    }
    let args = parse_mount(&words).unwrap();
    let attempt = || {
        let messages = RefCell::new(Vec::new());
        let result = mount_attempt(
            &args,
            &ProcessCredentials {
                ruid: 1234,
                euid: 1234,
                set_id_tainted: false,
                ..process_credentials()
            },
            &cards,
            &boot::Places::system(),
            |key| (key == "HOME").then(|| mountpoint.clone().into()),
            &mut std::io::sink(),
            &|message| messages.borrow_mut().push(message.to_string()),
        );
        (result, messages.into_inner().join("\n"))
    };
    let (result, messages) = attempt();
    assert!(
        matches!(
            &result,
            Err(MountRefusal::Preflight(MountPreflightError::RootNestsWithMountpoint {
                flag: "--cache-dir", root, mountpoint
            })) if root == &cache && mountpoint == &resolved
        ),
        "{result:?}"
    );
    assert_eq!(
        messages,
        format!(
            "gran mount: the default cache '{}' resolves to a path that overlaps mountpoint '{}'. \
             Use another mountpoint or choose another folder with --cache-dir \
             (a new cache starts without saved minimum versions)",
            cache.display(),
            resolved.display()
        )
    );
    let cache_parent = mountpoint.join(".cache");
    assert!(!cache_parent.exists());

    let missing = scratch.0.join("missing");
    std::os::unix::fs::symlink(&missing, &cache_parent).unwrap();
    let (result, messages) = attempt();
    let Err(MountRefusal::Preflight(MountPreflightError::RootResolutionFailed {
        flag: "--cache-dir",
        root,
        source,
        ..
    })) = result
    else {
        panic!("{result:?}: {messages}");
    };
    assert_eq!(root, cache);
    assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        messages,
        format!(
            "gran mount: cannot resolve the default cache '{}' ({source}). Choose another folder \
             with --cache-dir (a new cache starts without saved minimum versions)",
            cache.display()
        )
    );
    assert!(!missing.exists());
}

#[test]
fn mount_by_name_describes_its_card_in_the_support_bundle() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let mut args = parse_mount(&["example.com/tools"].map(osstr)).unwrap();
    let (_, connection) = configured_mount(
        OsStr::new("example.com/tools"),
        None,
        0,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    let settings = crate::logging::resolve(
        &crate::logging::Flags::default(),
        &|_| None,
        &|_| unreachable!(),
    )
    .unwrap();
    args.arm_support(&settings, granary_client::BundleHistory::default());
    let context = args.read_only_support(&connection).unwrap();
    let configuration = context.configuration.unwrap();
    assert!(configuration.root_key_configured && configuration.cache_configured);
    assert_eq!(
        usize::from(configuration.tls_pin_count),
        connection.tls_pins.len()
    );
}

/// An exact version miss reports the request and gives a command for checking the newest version.
#[test]
fn mount_by_name_reports_an_unavailable_version() {
    let scratch = MountScratchDir::new();
    let (name, connection) = root_mount_from_card(&scratch, "example.com/tools");
    for invocation in [
        &["example.com/tools", "--seq", "42"][..],
        &["--systemd-instance", "example.com-tools", "--seq", "42"],
    ] {
        let args = parse_mount(&invocation.iter().copied().map(osstr).collect::<Vec<_>>()).unwrap();
        let messages = RefCell::new(Vec::new());
        report_read_only_mount_open_error(
            &MountError::Resolve(granary_client::ResolveError::NoHead),
            &args,
            &connection,
            Some(&name),
            &scratch.0,
            true,
            &|message| messages.borrow_mut().push(message.to_string()),
        );
        assert_eq!(
            messages.into_inner(),
            [
                "gran mount: example.com/tools version 42 was not returned by the server. To check the newest version, run `gran newest example.com/tools`"
            ],
            "{invocation:?}"
        );
    }
}

/// A missing exact version does not make a mount discover a replacement version.
#[test]
fn mount_reports_an_unavailable_version_from_the_peer() {
    let scratch = MountScratchDir::new();
    let mountpoint = std::fs::canonicalize(&scratch.0).unwrap().join("mount");
    std::fs::create_dir(&mountpoint).unwrap();
    #[cfg(not(target_os = "linux"))]
    let _unmounted = UnmountedFixture::new(&mountpoint);
    let runtime = http_fixture::loopback_runtime();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (server, key, _) = serve_mount_publication(&runtime, {
        let requests = Arc::clone(&requests);
        move |path| requests.lock().unwrap().push(path.to_owned())
    });
    let (result, message) = native_mount_attempt(&native_mount_argv(
        &mountpoint,
        &server.endpoint,
        &granary_net::config::render_tls_pin(&server.pin),
        &key,
        &scratch.0.join("cache"),
        ["--seq", "7"],
        cfg!(feature = "conformance-breakage"),
    ));
    assert!(
        matches!(result, Err(MountRefusal::SessionOpen)),
        "{result:?}"
    );
    assert_eq!(
        message,
        "gran mount: vol version 7 was not returned by the server. Omit --seq to request the newest version"
    );
    assert_eq!(
        requests.lock().unwrap().as_slice(),
        ["/volume/vol/root/00000000000000000007"]
    );
}

/// Busy-cache retries keep the chosen sequence and account for local directories.
#[test]
fn mount_by_name_keeps_the_chosen_sequence_when_its_cache_is_busy() {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let mountpoint = scratch.0.join("second");
    let parent = scratch.0.join("caches");
    let cache = parent.join("used");
    std::fs::create_dir(&mountpoint).unwrap();
    std::fs::create_dir_all(&cache).unwrap();
    let mut words = vec![osstr("example.com/tools"), mountpoint.clone().into()];
    words.extend([osstr("--cache-dir"), cache.clone().into()]);
    words.extend(["--seq", "42", "--reset-floor", "--force"].map(osstr));
    let args = parse_mount(&words).unwrap();
    let (_, connection) = configured_mount(
        OsStr::new("example.com/tools"),
        Some(&mountpoint),
        1234,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    let advice = |cache: &Path| {
        let report = RefCell::new(Vec::new());
        report_read_only_mount_open_error(
            &MountError::DegradedCacheRefused,
            &args,
            &connection,
            None,
            cache,
            true,
            &|message| report.borrow_mut().push(message.to_string()),
        );
        let messages = report.into_inner();
        let [_, next] = messages.as_slice() else {
            panic!("{messages:?}");
        };
        next.clone()
    };
    let command = format!(
        "run `gran mount 'example.com/tools' {} --cache-dir {} --seq 42`. \
         It leaves out --force and --reset-floor. Add them again if you still want them.",
        shell_word(mountpoint.as_os_str()).unwrap(),
        shell_word(parent.join("used.2").as_os_str()).unwrap()
    );
    assert_eq!(
        advice(&cache),
        format!("gran mount: to start now, {command}")
    );
    std::fs::write(mountpoint.join("leftover"), b"x").unwrap();
    assert_eq!(
        advice(&cache),
        format!("gran mount: the retry needs an empty mountpoint. Once it is empty, {command}")
    );

    let fallback = "gran mount: to start now, repeat your command with another --cache-dir and the same --seq.";
    assert_eq!(advice(&scratch.0.join("missing/used")), fallback);
    // Root can create a sibling despite the mode bits.
    if process_credentials().euid != 0 {
        let permissions = std::fs::metadata(&parent).unwrap().permissions();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        let denied = advice(&cache);
        std::fs::set_permissions(&parent, permissions).unwrap();
        assert_eq!(denied, fallback);
    }
}

/// The pasted busy-cache retry preserves a dash mountpoint and replaces the cache.
#[test]
fn mount_by_name_busy_cache_retry_round_trips_dash_mountpoint() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let mountpoint = Path::new("--target with 'quote'");
    let cache = scratch.0.join("used cache");
    std::fs::create_dir(&cache).unwrap();
    let mut words = vec![osstr("--cache-dir"), cache.clone().into()];
    words.extend(["--seq", "42", "--", "example.com/tools"].map(osstr));
    words.push(mountpoint.as_os_str().to_owned());
    let args = parse_mount(&words).unwrap();
    let (_, connection) = configured_mount(
        OsStr::new("example.com/tools"),
        Some(mountpoint),
        1234,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    let report = RefCell::new(Vec::new());
    report_read_only_mount_open_error(
        &MountError::DegradedCacheRefused,
        &args,
        &connection,
        None,
        &cache,
        true,
        &|message| report.borrow_mut().push(message.to_string()),
    );
    let report = report.into_inner().join("\n");
    let command = report
        .split('`')
        .nth(1)
        .unwrap_or_else(|| panic!("{report}"));
    let retry = crate::terminal::shell_command_args(command, "mount");
    let parsed = parse_mount(&retry).unwrap_or_else(|error| panic!("{command}: {error}"));
    let MountTarget::Configured {
        name,
        mountpoint: target,
        at_boot: false,
    } = parsed.target
    else {
        panic!("expected a manual card mount");
    };
    assert_eq!(name, "example.com/tools");
    assert_eq!(target.as_deref(), Some(mountpoint));
    assert_eq!(parsed.cache_dir, Some(cache.with_file_name("used cache.2")));
    assert_eq!(parsed.seq, Some(42));
}

/// Forced waiting mounts give a usable retry even when the mountpoint cannot be inspected.
#[test]
fn mount_by_name_wait_busy_cache_advice_names_the_retry() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let mountpoint = std::fs::canonicalize(&scratch.0).unwrap().join("missing");
    let cache = scratch.0.join("replacement cache");
    let args = parse_mount(&[
        osstr("example.com/tools"),
        mountpoint.clone().into(),
        osstr("--wait-for-server"),
        osstr("--force"),
        osstr("--seq"),
        osstr("42"),
    ])
    .unwrap();
    let (_, connection) = configured_mount(
        OsStr::new("example.com/tools"),
        Some(&mountpoint),
        1234,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    let advice = busy_cache_retry(&args, &connection, true, &cache).unwrap();
    assert_eq!(
        advice,
        format!(
            "when the mountpoint is ready, run `gran mount 'example.com/tools' {} --wait-for-server --cache-dir {} --seq 42`. It leaves out --force. Add it again if you still want it.",
            shell_word(mountpoint.as_os_str()).unwrap(),
            shell_word(cache.as_os_str()).unwrap(),
        )
    );
}

/// Busy-cache advice without a sequence tells the operator to have the mountpoint ready first.
#[test]
fn mount_by_name_wait_busy_cache_advice_without_seq() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let mountpoint = scratch.0.join("missing");
    let cache = scratch.0.join("missing/used");
    let args = parse_mount(&[
        osstr("example.com/tools"),
        mountpoint.clone().into(),
        osstr("--wait-for-server"),
        osstr("--force"),
    ])
    .unwrap();
    let (_, connection) = configured_mount(
        OsStr::new("example.com/tools"),
        Some(&mountpoint),
        1234,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    let messages = RefCell::new(Vec::new());
    report_read_only_mount_open_error(
        &MountError::DegradedCacheRefused,
        &args,
        &connection,
        None,
        &cache,
        true,
        &|message| messages.borrow_mut().push(message.to_string()),
    );
    let messages = messages.into_inner();
    let [_, next] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(
        next,
        "gran mount: when the mountpoint is ready, repeat your command with another --cache-dir and --seq, followed by the sequence from a trusted release record."
    );
}

#[test]
fn mount_by_name_selects_the_default_cache_of_root_or_the_user() {
    assert_eq!(
        configured_cache_location(0, |_| panic!("root default consulted the environment")),
        Some((PathBuf::from("/var"), PathBuf::from("cache/granary")))
    );
    for (home, xdg, expected) in [
        (Some("/home/a"), None, Some(("/home/a", ".cache/granary"))),
        (
            Some("/home/a"),
            Some("relative"),
            Some(("/home/a", ".cache/granary")),
        ),
        (
            Some("/home/a"),
            Some("/home/a/xdg/cache"),
            Some(("/home/a", "xdg/cache/granary")),
        ),
        (
            Some("/home/a"),
            Some("/home/a/./.cache"),
            Some(("/home/a", ".cache/granary")),
        ),
        (
            Some("/home/a"),
            Some("/./tmp/cache"),
            Some(("/", "tmp/cache/granary")),
        ),
        (
            Some("/home/a"),
            Some("/home/ab"),
            Some(("/", "home/ab/granary")),
        ),
        (None, Some("/tmp/cache"), Some(("/", "tmp/cache/granary"))),
        (None, None, None),
        (Some("home"), None, None),
        (Some("home"), Some("relative"), None),
    ] {
        let lookup = |key| match key {
            "HOME" => home.map(osstr),
            "XDG_CACHE_HOME" => xdg.map(osstr),
            _ => None,
        };
        assert_eq!(
            configured_cache_location(1234, lookup),
            expected.map(|(base, suffix)| (PathBuf::from(base), PathBuf::from(suffix))),
            "HOME={home:?} XDG_CACHE_HOME={xdg:?}"
        );
    }
}

/// Prepares a private default cache and names any unsafe parent in the refusal.
#[test]
fn mount_by_name_prepares_its_default_cache_or_names_the_next_command() {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = MountScratchDir::new();
    let name = granary_client::ConfiguredVolume::parse(b"example.com/tools").unwrap();
    let report = RefCell::new(String::new());
    let refused = configured_cache(None, None, 1234, true, &|message| {
        *report.borrow_mut() = message.to_string();
    });
    assert!(matches!(refused, Err(MountRefusal::ConfiguredCache)));
    let report = report.into_inner();
    assert_eq!(
        report,
        "gran mount: HOME does not name an absolute directory. Repeat your command with --cache-dir and a missing or empty directory of your own"
    );

    let euid = process_credentials().euid;
    let location = (
        scratch.0.clone(),
        PathBuf::from(".cache/granary").join(name.to_string()),
    );
    let parent = scratch.0.join(".cache");
    let cache = scratch.0.join(".cache/granary/example.com/tools");
    let selected = resolve_startup_cache(&cache).unwrap();
    for (selection, expected) in [(Some(selected.as_path()), &selected), (None, &cache)] {
        let prepared = configured_cache(Some(&location), selection, euid, true, &|message| {
            panic!("{message}")
        })
        .unwrap();
        assert_eq!(&prepared, expected);
        assert!(prepared.is_dir());
        if selection.is_some() {
            // Exercise fresh directory creation in both modes.
            std::fs::remove_dir_all(&parent).unwrap();
        }
    }

    // The refusal names the directory above the cache that is wrong.
    let refusal = |selection| {
        let report = RefCell::new(String::new());
        let refused = configured_cache(Some(&location), selection, euid, true, &|message| {
            *report.borrow_mut() = message.to_string();
        });
        assert!(matches!(refused, Err(MountRefusal::ConfiguredCache)));
        report.into_inner()
    };
    let expected = |cause: &str| {
        format!(
            "gran mount: the default cache {} cannot be used: {}: {cause}. Repeat your \
             command with --cache-dir and a missing or empty directory of your own",
            cache.display(),
            parent.display()
        )
    };
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        refusal(None),
        expected("permissions 775 grant unsafe access to group or other")
    );
    std::fs::rename(&parent, scratch.0.join("larger-disk")).unwrap();
    std::os::unix::fs::symlink("larger-disk", &parent).unwrap();
    let selected = resolve_startup_cache(&cache).unwrap();
    let ordinary = refusal(None);
    assert_eq!(ordinary, expected("a symbolic link is not accepted"));
    assert_eq!(refusal(Some(&selected)), ordinary);
    std::fs::remove_dir_all(scratch.0.join("larger-disk")).unwrap();
    assert_eq!(refusal(Some(&selected)), ordinary);
}

/// A missing base component cannot be skipped even if followed by `..`.
#[test]
fn mount_by_name_wait_refuses_a_missing_default_cache_base_component() {
    let scratch = MountScratchDir::new();
    let home = scratch.0.join("home");
    let detour = scratch.0.join("detour");
    for path in [&home, &detour] {
        std::fs::create_dir(path).unwrap();
    }
    let location = (detour.join("../home"), PathBuf::from(".cache/granary"));
    let selected = resolve_startup_cache(&location.0.join(&location.1)).unwrap();
    std::fs::remove_dir(detour).unwrap();
    let euid = process_credentials().euid;
    let refusal = |selected| {
        let message = RefCell::new(String::new());
        let result = configured_cache(Some(&location), selected, euid, true, &|line| {
            *message.borrow_mut() = line.to_string();
        });
        assert!(
            matches!(result, Err(MountRefusal::ConfiguredCache)),
            "{result:?}"
        );
        message.into_inner()
    };
    let ordinary = refusal(None);
    assert!(ordinary.contains("No such file or directory"), "{ordinary}");
    assert_eq!(refusal(Some(&selected)), ordinary);
    assert!(std::fs::read_dir(home).unwrap().next().is_none());
}

/// A retry rejects a now-public default cache with the same refusal as preparation.
#[test]
fn mount_by_name_wait_rechecks_default_cache_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = MountScratchDir::new();
    let location = (
        std::fs::canonicalize(&scratch.0).unwrap(),
        PathBuf::from("cache"),
    );
    let euid = process_credentials().euid;
    let cache =
        configured_cache(Some(&location), None, euid, true, &|line| panic!("{line}")).unwrap();
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o755)).unwrap();
    let message = RefCell::new(String::new());
    let report = |line: std::fmt::Arguments<'_>| *message.borrow_mut() = line.to_string();
    // A user-selected cache follows the explicit cache rules.
    check_startup_cache(&cache, None, euid, &report).unwrap();
    assert!(matches!(
        configured_cache(Some(&location), None, euid, true, &report),
        Err(MountRefusal::ConfiguredCache)
    ));
    let ordinary = message.take();
    let result = check_startup_cache(&cache, Some(&location), euid, &report);
    assert!(
        matches!(result, Err(MountRefusal::ConfiguredCache)),
        "{result:?}"
    );
    assert_eq!(message.into_inner(), ordinary);
}

/// Refuses a default base redirected after selection before creating directories.
#[test]
fn mount_by_name_wait_refuses_redirected_default_cache_base() {
    let scratch = MountScratchDir::new();
    let base = scratch.0.join("home");
    let other = scratch.0.join("other-home");
    std::fs::create_dir(&base).unwrap();
    std::fs::create_dir(&other).unwrap();
    let location = (base, PathBuf::from(".cache/granary/example.com/tools"));
    let selected = resolve_startup_cache(&location.0.join(&location.1)).unwrap();
    std::fs::remove_dir(&location.0).unwrap();
    std::os::unix::fs::symlink(&other, &location.0).unwrap();

    let report = RefCell::new(String::new());
    let result = configured_cache(
        Some(&location),
        Some(&selected),
        process_credentials().euid,
        true,
        &|message| *report.borrow_mut() = message.to_string(),
    );
    assert!(matches!(result, Err(MountRefusal::ConfiguredCache)));
    let expected = format!(
        "{}: the default cache directory now leads elsewhere",
        selected.display()
    );
    let report = report.into_inner();
    assert!(report.contains(&expected), "{report}");
    assert!(std::fs::read_dir(other).unwrap().next().is_none());
}

/// A cache that is in use or belongs to another card is named with the next
/// command, also when `--reset-floor` opens it first.
#[test]
fn mount_by_name_names_the_cache_it_cannot_open() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let name = granary_client::ConfiguredVolume::parse(b"example.com/tools").unwrap();
    let loaded = cards.load(&name).unwrap();
    let card = loaded.card.card();
    let mountpoint = scratch.0.join("mounted");
    std::fs::create_dir(&mountpoint).unwrap();
    #[cfg(not(target_os = "linux"))]
    let _unmounted = UnmountedFixture::new(&mountpoint);
    let open = |leaf: &str, endpoint: &str| {
        let origin = cache_origin(endpoint, &card.pins, Some(&card.publisher_key));
        Cache::open(&scratch.0.join(leaf), CacheSize::default().bytes(), &origin).unwrap()
    };
    let held = open("busy", &card.endpoint);
    Cache::close(open("foreign", "https://old.example.com")).unwrap();
    for (leaf, cause, next) in [
        (
            "busy",
            "another process is using this cache. You can use it again after that process has ended. A new cache has no saved minimum.".to_owned(),
            "to start now, repeat your command".to_owned(),
        ),
        (
            "foreign",
            "incompatible cache: its marker is for another endpoint, pin set, root key or build. Use a matching cache or an empty folder, and keep the old cache for its saved minimum versions".to_owned(),
            format!(
                "run `cat -- {}` and compare the result with the card its publisher gives out. If it is right, repeat your command",
                shell_word(loaded.path.as_os_str()).unwrap()
            ),
        ),
    ] {
        for reset_floor in [false, true] {
            let cache = scratch.0.join(leaf);
            let mut words = vec![osstr("example.com/tools"), mountpoint.clone().into()];
            words.extend([osstr("--cache-dir"), cache.clone().into()]);
            if cfg!(feature = "conformance-breakage") {
                words.extend(["--breakage", "truncate-read"].map(osstr));
            }
            words.extend(reset_floor.then(|| osstr("--reset-floor")));
            let args = parse_mount(&words).unwrap();
            let messages = RefCell::new(Vec::new());
            let outcome = mount_attempt(
                &args,
                &process_credentials(),
                &cards,
                &boot::Places::system(),
                |_| None,
                &mut std::io::sink(),
                &|message| messages.borrow_mut().push(message.to_string()),
            );
            assert!(
                matches!(
                    (&outcome, reset_floor),
                    (Err(MountRefusal::SessionOpen), false)
                        | (Err(MountRefusal::ResetFloorOpen), true)
                ),
                "{leaf} {reset_floor}: {outcome:?}"
            );
            // A build with test faults reports the chosen one first.
            let messages = messages.into_inner();
            let [.., first, second] = messages.as_slice() else {
                panic!("{leaf} {reset_floor}: {messages:?}");
            };
            assert_eq!(*first, format!("gran mount: {}: {cause}", cache.display()));
            assert_eq!(
                *second,
                format!(
                    "gran mount: {next} with --cache-dir {} and --seq, followed by the sequence from a trusted release record.",
                    shell_word(scratch.0.join(format!("{leaf}.2")).as_os_str()).unwrap()
                )
            );
        }
    }
    Cache::close(held).unwrap();
}

/// A mount at boot takes no other cache, so its advice names none.
#[test]
fn mount_at_boot_names_the_next_step_for_its_cache() {
    let scratch = MountScratchDir::new();
    let args = parse_mount(&["--systemd-instance", "example.com-tools"].map(osstr)).unwrap();
    let name = args.target.at_boot().unwrap();
    let card = scratch.0.join("tools.card");
    let cache = scratch.0.join("tools");
    std::fs::create_dir(&cache).unwrap();
    let origin = |endpoint| cache_origin(endpoint, &[], None);
    Cache::close(Cache::open(&cache, 1 << 20, &origin("https://old.example.com")).unwrap())
        .unwrap();
    let error = Cache::open(&cache, 1 << 20, &origin("https://new.example.com"))
        .err()
        .unwrap();
    let cause = error.unquoted();
    let mismatch = MountError::Cache(error);
    let word = |path: &Path| shell_word(path.as_os_str()).unwrap();
    let compare = format!(
        "run `cat -- {}` and compare the result with the card its publisher gives out",
        word(&card)
    );
    for (seq, repeat) in [
        (
            None,
            "repeat your command with --seq, followed by the sequence from a trusted release \
             record.",
        ),
        (Some(7), "repeat your command."),
    ] {
        assert_eq!(
            boot_cache_refusal(&mismatch, name, seq, &card, &cache, &scratch.0),
            Some((
                format!("{}: {cause}", cache.display()),
                format!(
                    "{compare}. If it is right, run `mv -nT -- {} {}` as root. It can end without \
                     an error and without a move, so go on only if the old directory is gone from \
                     its place. Then run `gran prepare-mount example.com/tools` as root and \
                     {repeat} Keep the old cache, because it holds the saved minimum.",
                    word(&cache),
                    word(&scratch.0.join("tools.2"))
                )
            ))
        );
    }
    assert_eq!(
        boot_cache_refusal(
            &MountError::DegradedCacheRefused,
            name,
            None,
            &card,
            &cache,
            &scratch.0
        ),
        Some((
            format!(
                "{}: another process is using this cache. You can use it again after that \
                 process has ended",
                cache.display()
            ),
            "the process can be a mount of this volume or another `gran` command. To see the \
             mounts, run `findmnt --source example.com/tools`. If one of them uses this cache, \
             stop it with gran umount. Then repeat your command."
                .to_owned()
        ))
    );
    assert_eq!(
        boot_cache_refusal(
            &MountError::NoTrustMode,
            name,
            None,
            &card,
            &cache,
            &scratch.0
        ),
        None
    );

    let overlap = MountPreflightError::RootNestsWithMountpoint {
        flag: "--cache-dir",
        root: cache.clone(),
        mountpoint: PathBuf::from("/gran/example.com/tools"),
    };
    let unresolved = MountPreflightError::RootResolutionFailed {
        flag: "--cache-dir",
        root: cache,
        mountpoint: PathBuf::from("/gran/example.com/tools"),
        source: std::io::Error::from_raw_os_error(libc::EACCES),
    };
    for error in [overlap, unresolved] {
        let message = mount_preflight_diagnostic(&error, &args);
        assert!(message.contains("default cache"), "{message}");
        assert!(!message.contains("--cache-dir"), "{message}");
    }
}

/// A look that finds the mountpoint taken is a refusal, not a failed attachment.
#[cfg(target_os = "linux")]
#[test]
fn a_late_refusal_is_recorded_as_one() {
    let scratch = MountScratchDir::new();
    let log = scratch.0.join("log");
    let error = MountPreflightError::AlreadyMounted(PathBuf::from("/mnt"));
    for (config, recorded) in [
        (granary_fuse::writable_session_config(), true),
        (granary_fuse::session_config(false), false),
    ] {
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(Mutex::new(std::fs::File::create(&log).unwrap()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(refuse_late(&config, &error), MountOutcome::RuntimeFailure);
        });
        let text = std::fs::read_to_string(&log).unwrap();
        for part in ["op.failed", "refused"] {
            assert_eq!(text.contains(part), recorded, "{part}: {text}");
        }
    }
}

/// Only a cache of another card asks for a comparison and a new cache.
#[test]
fn mount_by_name_asks_to_try_again_while_another_start_creates_the_cache() {
    let scratch = MountScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let args = parse_mount(&["example.com/tools", "/mnt", "--cache-dir", "/used"].map(osstr));
    let args = args.unwrap();
    let (_, connection) = configured_mount(
        OsStr::new("example.com/tools"),
        Some(Path::new("/mnt")),
        1234,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    // A second opener finds the lock taken and no marker yet.
    let cache = scratch.0.join("cache");
    let origin = cache_origin(
        &connection.endpoint,
        &connection.tls_pins,
        connection.root_key.as_ref(),
    );
    let held = Cache::open(&cache, CacheSize::default().bytes(), &origin).unwrap();
    std::fs::remove_file(cache.join("granary-cache")).unwrap();
    let error = Cache::open(&cache, CacheSize::default().bytes(), &origin)
        .err()
        .unwrap();
    let report = RefCell::new(Vec::new());
    report_read_only_mount_open_error(
        &MountError::Cache(error),
        &args,
        &connection,
        None,
        &cache,
        true,
        &|message| report.borrow_mut().push(message.to_string()),
    );
    let messages = report.into_inner();
    let [message] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert!(
        message.contains("is starting here, try again."),
        "{message}"
    );
    drop(held);
}

#[test]
fn unmount_guidance_quotes_the_mountpoint_in_both_commands() {
    let guidance = configured_unmount_guidance(Path::new("/mnt/a b"));
    for command in [
        "`findmnt -rn -o SOURCE,FSTYPE,OPTIONS --mountpoint '/mnt/a b'`",
        "`umount -- '/mnt/a b'`",
    ] {
        assert!(guidance.contains(command), "{guidance}");
    }
    assert!(guidance.contains("After confirming the serving process has ended"));
}
/// A writable mount accepts exact consent without carrying it into ordinary retries.
#[test]
fn mount_parses_consent_to_omit_a_missing_commit() {
    use granary_client::WritableStartError;

    let words = mount_argv_at(
        Path::new("/mnt/work"),
        &[
            "--writable",
            "--acknowledge-missing-commit",
            "01010101010101010101010101010101",
        ],
    );
    let args = parse_mount(&words).unwrap();
    assert_eq!(args.acknowledge_missing_commit, Some([1; 16]));
    let error = WritableStartError::UnpublishedCommit {
        publication_id: [2; 16],
        other_changes: true,
    };
    let diagnostic = writable_start_diagnostic(&error, &args, args.explicit());
    let words = crate::terminal::shell_command_args(&diagnostic, "mount");
    let retry = parse_mount(&words).unwrap();
    assert_eq!(retry.acknowledge_missing_commit, Some([2; 16]));
    assert_eq!(retry.explicit().mountpoint, Path::new("/mnt/work"));
    let clean = WritableStartError::UnpublishedCommit {
        publication_id: [2; 16],
        other_changes: false,
    };
    let diagnostic = writable_start_diagnostic(&clean, &args, args.explicit());
    assert!(
        !diagnostic.contains("--acknowledge-missing-commit"),
        "{diagnostic}"
    );
    let readonly = mount_argv_at(
        Path::new("/mnt/work"),
        &[
            "--acknowledge-missing-commit",
            "01010101010101010101010101010101",
        ],
    );
    assert!(parse_mount(&readonly).is_err());
    let invalid = mount_argv_at(
        Path::new("/mnt/work"),
        &["--writable", "--acknowledge-missing-commit", "BAD"],
    );
    assert_eq!(
        parse_mount(&invalid).err().as_deref(),
        Some(
            "--acknowledge-missing-commit: publication ID must contain exactly 32 lowercase hexadecimal digits"
        )
    );
}

#[test]
fn a_failed_start_names_both_commands_for_a_mount_that_may_be_left() {
    assert_eq!(
        left_mount_diagnostic(Path::new("/mnt/a b")),
        "gran mount: the mount of this failed start may still be there. Check the mount with \
         `findmnt -rn -o SOURCE,FSTYPE,OPTIONS --mountpoint '/mnt/a b'`. After confirming the \
         serving process has ended and the only mount there is the one you intend to remove, an \
         administrator can run `umount -- '/mnt/a b'`"
    );
    // A path that no terminal line can hold gets no command to copy.
    assert_eq!(
        left_mount_diagnostic(Path::new("/mnt/a\nb")),
        "gran mount: the mount of this failed start may still be there. Check this mountpoint \
         with findmnt. After confirming the serving process has ended and the only mount there \
         is the one you intend to remove, an administrator can remove it with umount"
    );
}

const WRITER_SETTINGS: &str = "credential-context = 'build'\nkey-seed = '/secret/seed'\n\
    client-cert = '/secret/cert'\nclient-key = '/secret/key'\n";

/// Malformed TOML settings, their diagnostic details, and values to check for redaction.
const INVALID_WRITER_SETTINGS: &[(&str, &str, &str)] = &[
    (
        "private-value",
        "5:14: invalid TOML syntax",
        "private-value",
    ),
    (
        "private-key = 'private-value'",
        "5:1: private-key: unknown setting",
        "private-value",
    ),
    (
        "[store-dir]\nchild = 'private-value'",
        "5:2: store-dir: expected a string",
        "private-value",
    ),
    (
        "[a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q]\nchild = 'private-value'",
        "5:34: settings exceed the structural limit",
        "private-value",
    ),
    (
        "key-seed = '/private-value'",
        "5:1: invalid TOML syntax",
        "/private-value",
    ),
    (
        "store-dir = 'private-value'",
        "5:1: store-dir: expected an absolute path",
        "private-value",
    ),
    (
        "cache-dir = ''",
        "5:1: cache-dir: expected an absolute path",
        "",
    ),
    (
        "overlay-cap = 'private-value'",
        "5:1: overlay-cap: expected a whole number",
        "private-value",
    ),
    (
        "overlay-cap = '43885KiB'",
        "5:1: overlay-cap: size must be at least",
        "43885KiB",
    ),
    (
        "construction-workspace = 'private-value'",
        "5:1: construction-workspace: expected a whole number",
        "private-value",
    ),
    (
        "construction-workspace = '1023MiB'",
        "5:1: construction-workspace: size must be",
        "1023MiB",
    ),
    (
        "construction-workspace = '16385MiB'",
        "5:1: construction-workspace: size must be",
        "16385MiB",
    ),
    (
        "publisher-keys = ['private-value']",
        "5:19: publisher-keys: expected ed25519:",
        "private-value",
    ),
    (
        "publisher-keys = ['ed25519:0000000000000000000000000000000000000000000000000000000000000000']",
        "5:19: publisher-keys: invalid publisher key",
        "0000000000000000",
    ),
    (
        "publisher-keys = ['ed25519:D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A']",
        "5:19: publisher-keys: expected ed25519:",
        "D75A980182B10AB7",
    ),
    (
        "publisher-keys = ['ED25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a']",
        "5:19: publisher-keys: expected ed25519:",
        "ED25519:",
    ),
    (
        r#"store-dir = "/nul-prefix-marker\u0000nul-suffix-marker""#,
        "5:1: store-dir: expected an absolute path",
        "nul-",
    ),
];

/// Both entry points validate the whole selected file and redact every value.
#[test]
fn check_cards_and_mount_agree_on_invalid_writer_settings() {
    use std::fs;

    let scratch = MountScratchDir::new();
    let name = "example.com/tools";
    let (cards, _) = install_mount_card(&scratch.0, name, |_| {});
    let path = scratch.0.join("granary/writers/example.com/tools.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mountpoint = scratch.0.join("unused-mountpoint");
    for &(line, expected, redacted) in INVALID_WRITER_SETTINGS {
        fs::write(&path, format!("{WRITER_SETTINGS}{line}\n")).unwrap();
        let (mounted, checked) =
            assert_writer_settings_refusal(&cards, name, &mountpoint, expected, &[redacted]);
        assert_eq!(mounted, checked);
    }
    for (contents, expected) in [
        (b"# no settings\n".as_slice(), "credential-context: missing required setting"),
        (
            b"credential-context = 'private-value!'\n",
            "1:1: credential-context",
        ),
        (b"credential-context = 'build'\n", "key-seed: missing required setting"),
        (
            b"credential-context = 'build'\nkey-seed = '/secret/seed'\n",
            "client-cert: missing required setting",
        ),
        (
            b"credential-context = 'build'\nkey-seed = '/secret/seed'\nclient-cert = '/secret/cert'\n",
            "client-key: missing required setting",
        ),
        (b"# comment\n\xffprivate-value\n", "2:1: expected UTF-8"),
        (
            &vec![b'#'; 65_537],
            "1:65537: settings exceed the byte limit",
        ),
    ] {
        fs::write(&path, contents).unwrap();
        let (mounted, checked) = assert_writer_settings_refusal(
            &cards,
            name,
            &mountpoint,
            expected,
            &["private-value"],
        );
        assert_eq!(mounted, checked);
    }

    // Neither entry point opens the files or directories named in the settings.
    fs::write(
        &path,
        format!("{WRITER_SETTINGS}cache-dir = '/secret/cache'\n"),
    )
    .unwrap();
    let (mounted, checked) = mount_and_check(&cards, name, &mountpoint, ExitCode::SUCCESS);
    assert!(mounted.is_empty(), "{mounted:?}");
    assert!(
        checked[0].ends_with("card and writer settings checked"),
        "{checked:?}"
    );
    assert!(!mountpoint.exists());
}

/// Check both commands' writer settings refusals and return their diagnostics.
#[must_use]
#[track_caller]
fn assert_writer_settings_refusal(
    cards: &granary_client::VolumeCards,
    name: &str,
    mountpoint: &Path,
    expected: &str,
    redacted: &[&str],
) -> (String, String) {
    let (mounted, checked) = mount_and_check(cards, name, mountpoint, ExitCode::FAILURE);
    let [mounted]: [String; 1] = mounted
        .try_into()
        .unwrap_or_else(|lines| panic!("{expected}: {lines:?}"));
    let [checked]: [String; 1] = checked
        .try_into()
        .unwrap_or_else(|lines| panic!("{expected}: {lines:?}"));
    let writers = cards.writers_path();
    let scratch = writers.ancestors().nth(2).unwrap();
    let mut prefix = String::new();
    granary_client::escaped_path(&mut prefix, scratch);
    prefix.push('/');
    for message in [&mounted, &checked] {
        assert!(message.contains(expected), "{message}");
        assert!(message.contains("granary/writers"), "{message}");
        let diagnostic = message.replace(&prefix, "");
        for value in ["build", "/secret/"]
            .into_iter()
            .chain(redacted.iter().copied().filter(|value| !value.is_empty()))
        {
            assert!(!diagnostic.contains(value), "{message}");
        }
    }
    assert!(
        mounted.ends_with(&format!("gran check cards {name}")),
        "{mounted}"
    );
    (mounted, checked)
}

/// A failed comparison directory or selected entry is a refusal in both commands.
#[test]
fn check_cards_and_mount_agree_on_writer_custody() {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let scratch = MountScratchDir::new();
    let name = "example.com/tools";
    let (cards, _) = install_mount_card(&scratch.0, name, |_| {});
    let writers = scratch.0.join("granary/writers");
    let org = writers.join("example.com");
    let file = org.join("tools.toml");
    let mountpoint = scratch.0.join("unused-mountpoint");
    fs::create_dir_all(&org).unwrap();
    fs::write(&file, WRITER_SETTINGS).unwrap();

    let assert_custody_refusal = |expected| {
        let (mounted, _) = assert_writer_settings_refusal(&cards, name, &mountpoint, expected, &[]);
        assert!(mounted.contains("checks added publisher keys"), "{mounted}");
    };
    for (path, mode) in [(&writers, 0o755), (&org, 0o755), (&file, 0o644)] {
        let permissions =
            |mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        for write_bit in [0o020, 0o002] {
            permissions(mode | write_bit);
            assert_custody_refusal("unsafe access");
        }
        if process_credentials().euid != 0 {
            permissions(0o000);
            assert_custody_refusal("Permission denied");
        }
        permissions(mode);
        let moved = scratch.0.join("moved");
        fs::rename(path, &moved).unwrap();
        symlink(&moved, path).unwrap();
        assert_custody_refusal("symbolic link");
        fs::remove_file(path).unwrap();
        fs::rename(&moved, path).unwrap();
    }
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    assert_custody_refusal("not a regular file");
    fs::remove_dir(&file).unwrap();
    symlink("missing.toml", &file).unwrap();
    assert_custody_refusal("symbolic link");
}

/// A stalled warning drops the remaining warnings and still attempts the mount refusal.
#[test]
fn stalled_stderr_skips_later_warnings() {
    use crate::terminal::{stderr_stalled, write_line};
    use std::fs;
    use std::sync::mpsc;
    const WATCHDOG: std::time::Duration = std::time::Duration::from_secs(10);

    if !granary_client::test_child::in_test_child(
        "attach::tests::stalled_stderr_skips_later_warnings",
        |_| {},
    ) {
        return;
    }

    let scratch = MountScratchDir::new();
    let name = "example.com/tools";
    let (cards, _) = install_mount_card(&scratch.0, name, |_| {});
    install_mount_card(&scratch.0, "other.example/tools", |_| {});
    let writers = scratch.0.join("granary/writers/broken.example");
    fs::create_dir_all(&writers).unwrap();
    for file in ["a.toml", "b.toml", "c.toml"] {
        fs::write(writers.join(file), "invalid TOML").unwrap();
    }

    let (locked, ready) = mpsc::channel();
    let (release, stop) = mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let _stderr = std::io::stderr().lock();
        locked.send(()).unwrap();
        // Unlock on its own, so that an unbounded write fails here instead of hanging.
        stop.recv_timeout(WATCHDOG) == Err(mpsc::RecvTimeoutError::Timeout)
    });
    ready.recv_timeout(WATCHDOG).unwrap();

    // Observe the lines that write_line starts formatting while stderr is locked.
    let attempts = RefCell::new(Vec::new());
    let result = configured_mount(OsStr::new(name), None, 0, &cards, &|message| {
        let recorded = std::fmt::from_fn(|f| {
            let line = message.to_string();
            let result = f.write_str(&line);
            attempts.borrow_mut().push(line);
            result
        });
        write_line(format_args!("{recorded}"));
    });
    drop(release);
    assert!(
        !worker.join().unwrap(),
        "a write waited until the watchdog unlocked stderr"
    );

    assert!(stderr_stalled(), "the first warning must miss its bound");
    assert!(matches!(result, Err(MountRefusal::ConfiguredVolume)));
    let attempts = attempts.into_inner();
    let [warning, refusal] = attempts.as_slice() else {
        panic!("expected one warning and the mount refusal, saw {attempts:?}");
    };
    assert!(warning.contains("warning:") && warning.contains("broken.example/a.toml"));
    assert!(refusal.contains("same publisher key"));
    assert!(refusal.ends_with("Run gran check cards example.com/tools"));
}

/// Warning scope and comparisons include organizations with only writer settings.
#[test]
fn check_cards_and_mount_compare_added_publisher_keys() {
    use granary_core::encoding::hex;
    use std::fs;

    use granary_net::connection_card::fixtures::other_key;

    let scratch = MountScratchDir::new();
    // The diagnostic can name several files under a base containing a fixture value.
    let base = scratch.0.join("build");
    let name = "example.com/tools";
    let other = "example.org/tools";
    let (cards, encoded) = install_mount_card(&base, name, |_| {});
    let card = granary_net::connection_card::decode(encoded.as_bytes()).unwrap();
    let key = hex(&card.card().publisher_key);
    let added = hex(&other_key(card.card().clone()).publisher_key);
    let writers = base.join("granary/writers");
    let selected = writers.join("example.com/tools.toml");
    let overseas = writers.join("example.org/tools.toml");
    for path in [&selected, &overseas] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
    }
    let mountpoint = scratch.0.join("unused-mountpoint");
    fs::write(
        &selected,
        format!("{WRITER_SETTINGS}publisher-keys = ['ed25519:{added}']\n"),
    )
    .unwrap();
    let (_, connection) = configured_mount(
        OsStr::new(name),
        Some(&mountpoint),
        process_credentials().euid,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    assert_eq!(connection.root_key, Some(card.card().publisher_key));

    fs::write(&overseas, "invalid private-value").unwrap();
    let (mounted, checked) = mount_and_check(&cards, name, &mountpoint, ExitCode::SUCCESS);
    assert_eq!(&checked[..1], mounted.as_slice());
    assert!(mounted[0].contains("warning:") && mounted[0].contains("example.org/tools.toml"));
    assert!(!mounted[0].contains("private-value"));

    fs::write(
        &overseas,
        format!("{WRITER_SETTINGS}publisher-keys = ['ed25519:{added}']\n"),
    )
    .unwrap();
    let (mounted, checked) =
        assert_writer_settings_refusal(&cards, name, &mountpoint, "same publisher key", &[]);
    assert_eq!(mounted, checked);

    // Only the second added key is shared across organizations.
    install_mount_card(&base, other, |card| *card = other_key(card.clone()));
    fs::remove_file(&selected).unwrap();
    fs::write(
        &overseas,
        format!("{WRITER_SETTINGS}publisher-keys = ['ed25519:{added}', 'ed25519:{key}']\n"),
    )
    .unwrap();
    for volume in [name, other] {
        let (mounted, checked) =
            assert_writer_settings_refusal(&cards, volume, &mountpoint, "same publisher key", &[]);
        assert_eq!(mounted, checked);
    }
}

/// Both named commands refuse a shared key from a differently named, misspelt file.
#[test]
fn check_cards_and_mount_compare_misspelt_files_across_volume_names() {
    use std::fs;

    let mut missed = Vec::new();
    for suffix in ["card", "toml", "CARD", "TOML"] {
        let scratch = MountScratchDir::new();
        let name = "example.com/films";
        let (cards, encoded) = install_mount_card(&scratch.0, name, |_| {});
        let relative = if suffix.eq_ignore_ascii_case("card") {
            install_mount_card(&scratch.0, "example.org/tools", |_| {});
            let directory = scratch.0.join("granary/volumes/example.org");
            fs::rename(directory.join("tools.card"), directory.join("staged")).unwrap();
            fs::rename(
                directory.join("staged"),
                directory.join(format!("Tools.{suffix}")),
            )
            .unwrap();
            format!("granary/volumes/example.org/Tools.{suffix}")
        } else {
            let card = granary_net::connection_card::decode(encoded.as_bytes()).unwrap();
            let key = granary_core::encoding::hex(&card.card().publisher_key);
            let relative = format!("granary/writers/example.org/Tools.{suffix}");
            let path = scratch.0.join(&relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(
                path,
                format!("{WRITER_SETTINGS}publisher-keys = ['ed25519:{key}']\n"),
            )
            .unwrap();
            relative
        };

        let mountpoint = scratch.0.join("unused-mountpoint");
        let (mounted, checked) = mount_and_check(&cards, name, &mountpoint, ExitCode::FAILURE);
        for messages in [&mounted, &checked] {
            if !messages.last().is_some_and(|message| {
                !message.starts_with("warning: ")
                    && message.contains("another organization uses the same publisher key: ")
                    && message.ends_with(&format!("{relative}. Run gran check cards {name}"))
            }) {
                missed.push((relative.clone(), messages.clone()));
            }
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
}
