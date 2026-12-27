// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use super::{
    publication_report::{PUBLICATION_ID, authority_report, publication_report, unlanded_report},
    scratch::create_private_dir,
    signing_seed::matching_seed,
    *,
};
use crate::interrupts::tests::with_marker_observer;
use granary_artifact_distribution::nix_release::release::DESCRIPTOR_FILE;

#[path = "../../../nix_release/tests/cache_fixture.rs"]
mod cache_fixture;

#[path = "../../../nix_release/cache_url.rs"]
mod cache_url;

#[path = "../../../nix_release/tests/scripted_nix.rs"]
mod scripted_nix;

#[cfg(target_os = "linux")]
mod authority;

use cache_fixture::{NAME, NAR_BYTES, fake_nix_copy, trusted_public_key};
use cache_url::file_cache_url;
use scripted_nix::{NixCase, ScriptedNix, path_info_answer};

const ROOT_CLEANUP_ERROR: &str = "scripted root removal failure";
const PATH_INFO_ERROR: &str = "scripted path-info failure";
const OUTPUT_NAME: &str = "out";
const VERIFICATION_MARKER: &str = "verified";
pub(crate) const PUBLISH_EXIT_NONZERO: &str = "exit 7";
// SIGKILL cannot be blocked or ignored by inherited signal state.
pub(crate) const PUBLISH_EXIT_BY_SIGNAL: &str = "kill -KILL \"$$\"";

#[test]
fn run_refuses_existing_output_before_preflight() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, "exit 0");
    fs::create_dir(&fixture.out).unwrap();
    let cause = io::Error::from_raw_os_error(nix::libc::EEXIST);

    let result = fixture.run(&Interrupts::default(), || Ok(None));

    assert_eq!(
        result,
        Err(format!("create fresh output directory: {cause}"))
    );
    assert_absent(&fixture.out.join("roots"));
    assert_eq!(fixture.nix_version_runs.get(), 0);
}

#[test]
fn run_propagates_preflight_directory_creation_failure() {
    let dir = Scratch::new();
    let mut fixture = ReleaseFixture::new(&dir.0, "exit 0");
    let mut parent = fixture.out.parent().unwrap().to_path_buf();
    // Leave room for the output directory itself, but not its children.
    let max_path = usize::try_from(nix::libc::PATH_MAX).unwrap() - 1;
    while parent.as_os_str().len() + 201 <= max_path - 2 {
        parent.push("x".repeat(200));
        create_private_dir(&parent).unwrap();
    }
    fixture.out = parent.join("x".repeat(max_path - parent.as_os_str().len() - 1));
    let cause = io::Error::from_raw_os_error(nix::libc::ENAMETOOLONG);

    let result = fixture.run(&Interrupts::default(), || Ok(None));

    assert!(fixture.out.is_dir(), "{result:?}");
    assert_eq!(
        result,
        Err(format!("create preflight directories: {cause}"))
    );
}

#[test]
fn run_reaches_preflight_under_umask_0002() {
    // Keep the process-wide umask change in the child test harness.
    let output = Command::new("/bin/sh")
        .args(["-c", "umask 0002 && exec \"$@\"", "sh"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::run::run_verifies_and_returns_the_published_receipt",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("1 passed"), "{stdout}");
}

#[test]
fn run_honors_stop_before_each_preflight_phase() {
    for (stop_after_dry_run, expected) in [
        (false, "dry run: nix --version: stop requested"),
        (true, "nix --version: stop requested"),
    ] {
        let dir = Scratch::new();
        let mut fixture = ReleaseFixture::new(&dir.0, "exit 0");
        let interrupts = Interrupts::default();
        fixture.stop_after_dry_run = stop_after_dry_run;
        if !stop_after_dry_run {
            interrupts.record_stop(nix::libc::SIGTERM);
        }

        let result = fixture.run(&interrupts, || Ok(None));

        assert_eq!(
            fixture.nix_version_runs.get(),
            usize::from(stop_after_dry_run),
            "nix --version started in the stopped phase"
        );
        assert_eq!(result, Err(expected.into()));
        assert!(
            fs::read_dir(fixture.out.join("stage"))
                .unwrap()
                .next()
                .is_none()
        );
        assert_absent(&fixture.out.join("release"));
        assert_no_receipt(&fixture.out);
    }
}

#[test]
fn run_refuses_dry_run_root_leaks_with_or_without_a_preflight_error() {
    for (fail_dry_run, expected) in [
        (false, "dry-run cleanup failed".into()),
        (
            true,
            format!("dry run: path-info: could not run: {PATH_INFO_ERROR}"),
        ),
    ] {
        let dir = Scratch::new();
        let mut fixture = ReleaseFixture::new(&dir.0, "exit 0");
        fixture.leak = Some(PreflightPhase::DryRun);
        fixture.fail_dry_run = fail_dry_run;

        let result = fixture.run(&Interrupts::default(), || Ok(None));

        let link = only_gc_root(&fixture.out);
        assert_eq!(result, Err(format!("{expected}{}", leak_suffix(&link))));
        assert_absent(&fixture.out.join("release"));
        assert_no_receipt(&fixture.out);
    }
}

#[test]
fn run_retains_publish_stdout_after_nonzero_exit() {
    assert_unsuccessful_publish(PUBLISH_EXIT_NONZERO, "exit 7", Some(PreflightPhase::Stage));
}

#[test]
fn run_retains_publish_stdout_after_signal_exit() {
    assert_unsuccessful_publish(PUBLISH_EXIT_BY_SIGNAL, "ended by a signal", None);
}

pub(crate) fn interrupted_publish(dir: &Path, stop: &str, exit: &str, leak: bool) -> ExitCode {
    let mut fixture = ReleaseFixture::new(
        dir,
        &format!(
            r#"require_root() {{
                   test -L "${{0%/*}}/{OUTPUT_NAME}/roots/"*/{NAME} || {{
                       printf 'GC root missing %s\n' "$1" >&2
                       exit 1
                   }}
               }}
               require_root 'before SIGTERM'
               {stop}
               require_root 'after the SIGTERM handler returned'
               exec 1>&- 2>&-
               : > "$0.pipes-closed" || exit 1
               wait_for_marker "$0.may-exit"
               require_root 'after both output pipes closed'
               : > "$0.finished" || exit 1
               require_root 'at the completion marker'
               {exit}"#
        ),
    );
    fixture.leak = leak.then_some(PreflightPhase::Stage);
    let verify: HostVerifier = |_, out, _, _, _, _| {
        fs::write(out.join(VERIFICATION_MARKER), []).unwrap();
        Ok(None)
    };
    let status = with_marker_observer(
        &fixture.gran.with_extension("pipes-closed"),
        |publisher_done| {
            // Give the publisher time to consume EOF while gran waits to exit.
            assert_eq!(
                publisher_done.recv_timeout(Duration::from_millis(200)),
                Err(RecvTimeoutError::Timeout),
                "publisher returned on pipe EOF before gran exited"
            );
            only_gc_root(&fixture.out);
            fs::write(fixture.gran.with_extension("may-exit"), []).unwrap();
        },
        || main_with(flags(), |args| Ok(fixture.hosts(args, None, verify))),
    );

    assert!(
        fixture.gran.with_extension("finished").is_file(),
        "gran must finish publication after closing both output pipes"
    );
    assert_eq!(
        fs::read(fixture.out.join("publish.stdout")).unwrap(),
        fixture.stdout.as_bytes()
    );
    if !leak {
        assert_eq!(fs::read_dir(fixture.out.join("roots")).unwrap().count(), 0);
    }
    status
}

pub(crate) fn interrupted_publish_leak_suffix(dir: &Path) -> String {
    let link = only_gc_root(&dir.canonicalize().unwrap().join(OUTPUT_NAME));
    assert_eq!(
        fs::read_link(&link).unwrap(),
        Path::new(&StoreBasename::parse(NAME).unwrap().store_path())
    );
    leak_suffix(&link)
}

#[track_caller]
pub(crate) fn assert_stopped_publish(dir: &Path) {
    let out = dir.join(OUTPUT_NAME);
    assert_no_receipt(&out);
    assert_absent(&out.join(VERIFICATION_MARKER));
}

#[track_caller]
fn assert_unsuccessful_publish(exit: &str, status: &str, leak: Option<PreflightPhase>) {
    let dir = Scratch::new();
    let mut fixture = ReleaseFixture::new(&dir.0, exit);
    fixture.leak = leak;
    let error = fixture
        .run(&Interrupts::default(), || {
            panic!("mount started after unsuccessful publish")
        })
        .unwrap_err();
    let suffix = if leak.is_some() {
        leak_suffix(&only_gc_root(&fixture.out))
    } else {
        String::new()
    };
    assert_eq!(
        error,
        format!("{}{suffix}", unsuccessful_publish_error(status))
    );
    assert_eq!(
        fs::read(fixture.out.join("publish.stdout")).unwrap(),
        fixture.stdout.as_bytes()
    );
    assert_no_receipt(&fixture.out);
}

pub(crate) fn unsuccessful_publish_error(status: &str) -> String {
    format!("publish: gran publish: landed report with unsuccessful exit ({status}: )")
}

#[test]
fn run_propagates_stdout_write_failure_with_landing_and_leaks() {
    let dir = Scratch::new();
    let mut fixture = ReleaseFixture::new(&dir.0, "mkdir \"${0%/*}/out/publish.stdout\"");
    fixture.leak = Some(PreflightPhase::Stage);
    let verified = std::cell::Cell::new(false);

    let result = fixture.run(&Interrupts::default(), || {
        verified.set(true);
        Ok(None)
    });

    let link = only_gc_root(&fixture.out);
    let cause = io::Error::from_raw_os_error(nix::libc::EISDIR);
    assert_eq!(
        result,
        Err(format!(
            "{}. Writing publish.stdout failed: {cause}{}",
            expected_landing(),
            leak_suffix(&link)
        ))
    );
    assert!(!verified.get());
    assert_no_receipt(&fixture.out);
}

#[test]
fn run_verifies_and_returns_the_published_receipt() {
    let dir = Scratch::new();
    let mut fixture = ReleaseFixture::new(&dir.0, "exit 0");
    fixture.out = fixture.out.with_file_name("out #?%+");
    let release_dir = fixture.out.join("release");
    let store_dir = fixture.out.join("store");
    let verified = std::cell::Cell::new(false);
    let mut replacing = flags();
    replacing.push("--replace".into());

    let receipt = fixture
        .run_with_verifier(
            Args::parse(replacing).unwrap(),
            &Interrupts::default(),
            |_, out, receipt, plan, release, config| {
                verified.set(true);
                assert_eq!(out, fixture.out);
                assert_eq!(*receipt, fixture.expected_receipt());
                assert_eq!(plan.roots(), [StoreBasename::parse(NAME).unwrap()]);
                assert_eq!(
                    release.publication(),
                    Publication {
                        manifest_root: GrainId::of(b"manifest root"),
                        id: None,
                    }
                );
                assert_eq!(config.store_dir, fixture.out.join("store"));
                assert_eq!(config.release_dir, release_dir);
                assert_eq!(config.volume.as_str(), "release");
                assert_eq!(config.key_seed, fixture.seed);
                assert_eq!(config.publisher_keys.signing(), PUBLISHER);
                assert_eq!(config.trusted_public_keys, [trusted_public_key()]);
                Ok(None)
            },
        )
        .unwrap();

    assert!(verified.get());
    assert_eq!(fixture.nix_version_runs.get(), 2, "both preflights ran");
    assert_eq!(receipt, fixture.expected_receipt());
    let actual_args = fs::read(fixture.gran.with_extension("args")).unwrap();
    let expected_args: [&OsStr; 16] = [
        "publish".as_ref(),
        store_dir.as_os_str(),
        release_dir.as_os_str(),
        "release".as_ref(),
        "--publish-mode".as_ref(),
        "legacy-server".as_ref(),
        "--key-seed".as_ref(),
        fixture.seed.as_os_str(),
        "--endpoint".as_ref(),
        ENDPOINT.as_ref(),
        "--pin".as_ref(),
        PINS[0].as_ref(),
        "--pin".as_ref(),
        PINS[1].as_ref(),
        "--json".as_ref(),
        "--replace".as_ref(),
    ];
    assert_eq!(
        actual_args
            .strip_suffix(b"\0")
            .unwrap()
            .split(|&byte| byte == 0)
            .map(OsStr::from_bytes)
            .collect::<Vec<_>>(),
        expected_args
    );
    fixture.assert_receipt();
}

/// Fills the store as gran does, and refuses a store another user could read.
const FILL_STORE: &str = "test \"$(ls -ld \"$2\" | cut -c1-10)\" = drwx------ || exit 9
mkdir \"$2/objects\" && : > \"$2/objects/grain\" || exit 9";

/// The arguments of an authority release that trusts another key first.
fn authority_args() -> Args {
    let mut args = Args::parse(flags_with(&WRITER)).unwrap();
    args.publisher_keys.insert(0, NEXT_PUBLISHER.into());
    args
}

#[test]
fn authority_release_writes_a_receipt_for_the_signing_key_and_removes_its_store() {
    let dir = Scratch::new();
    let root = GrainId::of(b"signed root").to_string();
    let manifest = GrainId::of(b"manifest root").to_string();
    let report = authority_report("release", 3, &root, &manifest, "none");
    let fixture = ReleaseFixture::with_report(&dir.0, &report, FILL_STORE);
    let store = fixture.out.join("store");

    let receipt = fixture
        .run_with_verifier(
            authority_args(),
            &Interrupts::default(),
            |_, _, _, _, _, config| {
                assert_eq!(config.publisher_keys.signing(), PUBLISHER);
                assert!(store.join("objects/grain").is_file());
                Ok(None)
            },
        )
        .unwrap();

    assert_eq!(receipt, fixture.expected_receipt());
    let report = fixture.read_report();
    fixture.assert_receipt();
    assert_eq!(report["publication_id"], PUBLICATION_ID);
    assert_eq!(report["publisher"], PUBLISHER);
    assert_absent(&store);
}

#[test]
fn authority_refusals_write_no_receipt_and_keep_the_store() {
    let refused = |status, token| {
        let answer = Some((status, token));
        unlanded_report("release", "refused", answer, None, false)
    };
    let doubt = "The release may have landed";
    for (report, finish, status, expected) in [
        (
            refused(413, "publish-work-limit"),
            "exit 4",
            "(exit 4: )",
            "server_answer=\"publish-work-limit\"",
        ),
        (
            refused(400, "invalid-candidate"),
            "exit 4",
            "(exit 4: )",
            "server_answer=\"invalid-candidate\"",
        ),
        (
            unlanded_report("release", "unresolved", None, None, true),
            "exit 5",
            "(exit 5: )",
            doubt,
        ),
        (
            refused(400, "invalid-candidate"),
            PUBLISH_EXIT_BY_SIGNAL,
            "(ended by a signal: )",
            doubt,
        ),
        (
            String::new(),
            PUBLISH_EXIT_BY_SIGNAL,
            "(ended by a signal: )",
            doubt,
        ),
    ] {
        let dir = Scratch::new();
        let finish = format!("{FILL_STORE}\n{finish}");
        let fixture = ReleaseFixture::with_report(&dir.0, &report, &finish);

        let error = fixture
            .run_with_verifier(
                authority_args(),
                &Interrupts::default(),
                |_, _, _, _, _, _| panic!("mount started after a refusal"),
            )
            .unwrap_err();

        assert!(error.contains(expected), "{error}");
        assert!(error.contains(status), "{error}");
        assert_eq!(
            error.contains("nothing was published"),
            expected != doubt,
            "{error}"
        );
        assert_no_receipt(&fixture.out);
        assert!(fixture.out.join("store/objects/grain").is_file());
        assert!(fixture.out.join("publish.stdout").is_file());
    }
}

#[test]
fn a_receipt_that_could_not_be_synced_keeps_the_store() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, FILL_STORE);

    let result = fixture.run(&Interrupts::default(), || {
        FAIL_SYNC_AT.set(Some(fixture.out.clone()));
        Ok(None)
    });

    assert!(
        result
            .unwrap_err()
            .contains("report write failed: injected sync failure")
    );
    assert!(fixture.out.join("store/objects/grain").is_file());
}

#[test]
fn a_store_that_cannot_be_removed_is_named_after_the_receipt() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, FILL_STORE);
    let store = fixture.out.join("store");

    let result = fixture.run(&Interrupts::default(), || {
        fs::remove_dir_all(&store).unwrap();
        Ok(None)
    });

    let error = result.unwrap_err();
    assert!(error.starts_with(&expected_landing()), "{error}");
    assert!(
        error.contains(&format!("removing {} failed", store.display())),
        "{error}"
    );
    fixture.assert_receipt();
}

#[test]
fn a_seed_with_another_key_is_refused_before_creating_output() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, "exit 0");
    fs::write(fixture.seed.with_extension("pub"), [0xbb; 32]).unwrap();

    let error = fixture
        .run(&Interrupts::default(), || panic!("mount started"))
        .unwrap_err();

    assert!(
        error.contains("is not an expected --publisher-key"),
        "{error}"
    );
    assert_absent(&fixture.out);
}

#[test]
fn run_stop_at_release_validation_prevents_publication() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, "exit 0");
    let interrupts = Interrupts::default();
    STOP_AT_VALIDATION.set(Some(fixture.out.join("release").join(DESCRIPTOR_FILE)));

    let result = fixture.run(&interrupts, || panic!("mount started after stop"));

    assert_eq!(interrupts.signal(), nix::libc::SIGTERM);
    assert_absent(&fixture.out.join("publish.stdout"));
    assert_eq!(
        result.unwrap_err(),
        "publish: run gran publish: stop requested"
    );
    assert_no_receipt(&fixture.out);
}

#[test]
fn run_reports_leaked_roots_in_error_and_receipt() {
    let dir = Scratch::new();
    let mut fixture = ReleaseFixture::new(&dir.0, "exit 0");
    fixture.leak = Some(PreflightPhase::Stage);
    let error = fixture
        .run(&Interrupts::default(), || Ok(None))
        .unwrap_err();

    let link = only_gc_root(&fixture.out);

    assert_eq!(
        error,
        format!(
            "{} and was verified on a pinned mount, but cleanup failed{}",
            expected_landing(),
            leak_suffix(&link)
        )
    );
    let report = fixture.read_report();
    assert_eq!(
        report["leaked_roots"],
        serde_json::json!([{ "link": link, "why": ROOT_CLEANUP_ERROR }])
    );
}

#[test]
fn missing_release_check_reports_leaked_roots() {
    let link = PathBuf::from("roots").join(NAME);
    let leaked = LeakedRoot {
        link: link.clone(),
        why: ROOT_CLEANUP_ERROR.into(),
    };

    let result = require_landed_release(None, &landing().receipt, &[leaked]);

    assert_eq!(
        result.err().unwrap(),
        format!(
            "{} but release check is missing{}",
            expected_landing(),
            leak_suffix(&link)
        )
    );
}

#[test]
fn run_stop_during_verification_withholds_receipt() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, "exit 0");
    let interrupts = Interrupts::default();

    let result = fixture.run(&interrupts, || {
        interrupts.record_stop(nix::libc::SIGTERM);
        Ok(None)
    });

    assert_no_receipt(&fixture.out);
    assert_eq!(
        result.unwrap_err(),
        format!("{}: stop requested", expected_landing())
    );
}

#[test]
fn run_propagates_verification_failure_with_landing_diagnostic() {
    let dir = Scratch::new();
    let fixture = ReleaseFixture::new(&dir.0, "exit 0");

    let result = fixture.run(
        &Interrupts::default(),
        || Err("mounted bytes differ".into()),
    );

    assert_eq!(
        result.unwrap_err(),
        format!(
            "{} but mounted verification failed: mounted bytes differ",
            expected_landing()
        )
    );
    assert_no_receipt(&fixture.out);
}

fn leak_suffix(link: &Path) -> String {
    format!(
        ". 1 leaked GC root link(s) or directories: [LeakedRoot {{ link: {link:?}, why: \"{ROOT_CLEANUP_ERROR}\" }}]"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreflightPhase {
    DryRun,
    Stage,
}

pub(crate) struct ReleaseFixture {
    out: PathBuf,
    seed: PathBuf,
    gran: PathBuf,
    stdout: String,
    leak: Option<PreflightPhase>,
    fail_dry_run: bool,
    stop_after_dry_run: bool,
    nix_version_runs: Cell<usize>,
}

impl ReleaseFixture {
    pub(crate) fn new(base: &Path, finish: &str) -> Self {
        let root = GrainId::of(b"signed root").to_string();
        let manifest = GrainId::of(b"manifest root").to_string();
        let report = publication_report("release", "landed", 3, &root, &manifest);
        Self::with_report(base, &report, finish)
    }

    /// A gran that prints `report`, then runs the shell commands in `finish`.
    fn with_report(base: &Path, report: &str, finish: &str) -> Self {
        let base = base.canonicalize().unwrap();
        let seed = matching_seed(&base);
        let stdout = format!("preparing\n{report}");
        let gran = base.join("gran");
        fs::write(
            &gran,
            format!(
                "#!/bin/sh\nprintf '%s\\0' \"$@\" > \"$0.args\"\nprintf '%s' '{stdout}'\n{finish}\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&gran, fs::Permissions::from_mode(0o700)).unwrap();

        Self {
            out: base.join(OUTPUT_NAME),
            seed,
            gran,
            stdout,
            leak: None,
            fail_dry_run: false,
            stop_after_dry_run: false,
            nix_version_runs: Cell::new(0),
        }
    }

    fn run(
        &self,
        interrupts: &Interrupts,
        verify: impl FnOnce() -> Result<Option<String>, String>,
    ) -> Result<PublicationReceipt, String> {
        self.run_with_verifier(
            Args::parse(flags()).unwrap(),
            interrupts,
            |_, _, _, _, _, _| verify(),
        )
    }

    pub(crate) fn run_with_verifier(
        &self,
        mut args: Args,
        interrupts: &Interrupts,
        verify: impl FnOnce(
            &mut GranProcess,
            &Path,
            &PublicationReceipt,
            &ClosurePlan,
            &LandedRelease,
            &PublishConfig,
        ) -> Result<Option<String>, String>,
    ) -> Result<PublicationReceipt, String> {
        let hosts = self.hosts(
            &mut args,
            self.stop_after_dry_run.then_some(interrupts),
            verify,
        );
        run_with(args, hosts, interrupts)
    }

    fn hosts<'a, V>(
        &'a self,
        args: &mut Args,
        stop_after_dry_run: Option<&'a Interrupts>,
        verify: V,
    ) -> Hosts<ScriptedNix<PublisherCase<'a>>, V> {
        args.key_seed.clone_from(&self.seed);
        args.output_dir.clone_from(&self.out);
        args.roots = vec![StoreBasename::parse(NAME).unwrap()];
        args.trusted_public_keys = vec![trusted_public_key()];
        Hosts {
            nix: ScriptedNix::new(
                &args.roots,
                path_info_answer(&[(NAME, &[NAME])]),
                PublisherCase {
                    release: self.out.join("release"),
                    leak: self.leak,
                    fail_dry_run: self.fail_dry_run,
                    stop_after_dry_run,
                    nix_version_runs: &self.nix_version_runs,
                },
            ),
            gran: GranProcess::new(self.gran.clone()),
            verify,
        }
    }

    fn read_report(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.out.join("report.json")).unwrap()).unwrap()
    }

    #[track_caller]
    fn assert_receipt(&self) {
        let expected = self.expected_receipt();
        assert_receipt_fields(
            &self.read_report(),
            &expected,
            PUBLISHER,
            &scripted_manifest(),
        );
    }

    fn expected_receipt(&self) -> PublicationReceipt {
        let descriptor = fs::read(self.out.join("release").join(DESCRIPTOR_FILE)).unwrap();
        PublicationReceipt {
            descriptor: GrainId::of(&descriptor),
            volume: "release".into(),
            seq: 3,
            root: GrainId::of(b"signed root"),
        }
    }
}

#[track_caller]
fn only_gc_root(out: &Path) -> PathBuf {
    let mut scopes = fs::read_dir(out.join("roots")).unwrap();
    let link = scopes.next().unwrap().unwrap().path().join(NAME);
    assert!(scopes.next().is_none());
    assert!(link.is_symlink());
    link
}

#[derive(Clone)]
struct PublisherCase<'a> {
    release: PathBuf,
    leak: Option<PreflightPhase>,
    fail_dry_run: bool,
    stop_after_dry_run: Option<&'a Interrupts>,
    nix_version_runs: &'a Cell<usize>,
}

impl NixCase for PublisherCase<'_> {
    fn during(&mut self, program: Program, step: &str) -> io::Result<()> {
        if program == Program::Nix && step == "--version" {
            self.nix_version_runs.set(self.nix_version_runs.get() + 1);
        }
        if self.fail_dry_run && step == "path-info" {
            return Err(io::Error::other(PATH_INFO_ERROR));
        }
        Ok(())
    }

    fn other(&mut self, program: Program, args: &[OsString]) {
        fake_nix_copy(&self.release, program, args);
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<()> {
        assert_eq!(object.as_str(), NAME);
        assert_eq!(dest, self.release.with_file_name("stage").join(NAME));
        fs::write(dest, NAR_BYTES)
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        let phase = if self.release.is_dir() {
            PreflightPhase::Stage
        } else {
            PreflightPhase::DryRun
        };
        if self.leak == Some(phase) {
            return Err(io::Error::other(ROOT_CLEANUP_ERROR));
        }
        preflight::remove_root_link(link)?;
        if let Some(interrupts) = self.stop_after_dry_run.take() {
            interrupts.record_stop(nix::libc::SIGTERM);
        }
        Ok(())
    }
}
