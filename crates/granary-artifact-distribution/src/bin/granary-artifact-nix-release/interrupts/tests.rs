// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use granary_artifact_distribution::nix_release::gran_publish::{
    MountHost, MountSession, MountedEntry, MountedTree, verify_mounted_release,
};
use granary_bench::nix_closure::preflight::Program;
use nix::sys::pthread::{pthread_kill, pthread_self};
use nix::sys::signal::{SigSet, Signal, kill, raise};
use nix::sys::wait::{WaitPidFlag, waitpid};
use nix::unistd::Pid;

use super::*;
use crate::{
    Args, GranHost as _, GranProcess, ProcessHost, PublicationReceipt, Stoppable, StoreBasename,
    TEMP_RECEIPT_FILE, finish, preflight, stoppable_nix,
    tests::{
        PUBLISH_EXIT_BY_SIGNAL, PUBLISH_EXIT_NONZERO, ROOT, ReleaseFixture,
        STOP_AFTER_RECEIPT_CLAIM, Scratch, assert_absent, assert_no_receipt, assert_receipt,
        assert_stopped_publish, expected_landing, flags, interrupted_publish,
        interrupted_publish_leak_suffix, interrupted_receipt_error, landing, read_all,
        unsuccessful_publish_error, write_test_receipt,
    },
};

const SCENARIO: &str = "GRANARY_TEST_NIX_RELEASE_SIGNAL";
const ROOT_DIR: &str = "GRANARY_TEST_NIX_RELEASE_ROOT_DIR";
const PROBE: &str = "interrupts::tests::publisher_signal_subprocess";
const PROBE_COMPLETED: &str = "signal probe completed";

const WAIT_FOR_MARKER: &str = r#"wait_for_marker() {
    remaining=500
    until [ -f "$1" ]; do
        if [ "$remaining" -eq 0 ]; then
            printf 'timed out waiting for %s\n' "$1" >&2
            exit 1
        fi
        remaining=$((remaining - 1))
        sleep 0.01
    done
}"#;

thread_local! {
    pub(crate) static MAIN_PROBE: Cell<Option<MainProbe>> = const { Cell::new(None) };
    static BEFORE_STATE_UPDATE: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}

pub(super) fn before_state_update() {
    if let Some(pause) = BEFORE_STATE_UPDATE.take() {
        pause();
    }
}

fn stop_before_state_update<T: Send>(
    interrupts: &Interrupts,
    update: impl FnOnce() -> T + Send,
) -> (Stop, T) {
    std::thread::scope(|scope| {
        let (observed, ready) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let updating = scope.spawn(move || {
            BEFORE_STATE_UPDATE.set(Some(Box::new(move || {
                observed.send(()).unwrap();
                paused.recv_timeout(Duration::from_secs(5)).unwrap();
            })));
            update()
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let stop = interrupts.record_stop(libc::SIGTERM);
        resume.send(()).unwrap();
        (stop, updating.join().unwrap())
    })
}

#[test]
fn concurrent_stops_record_only_one_first_signal() {
    let interrupts = Interrupts::default();

    let (committed, competing) = stop_before_state_update(&interrupts, || {
        interrupts.record_stop_with(libc::SIGINT, before_state_update)
    });

    assert!(matches!(committed, Stop::First));
    assert!(
        matches!(competing, Stop::Repeat),
        "both stops claimed to be first"
    );
    assert_eq!(interrupts.signal(), libc::SIGTERM);
}

#[test]
fn stop_committed_during_completion_claim_withholds_receipt() {
    let dir = Scratch::new();
    let interrupts = Interrupts::default();

    let (stop, result) = stop_before_state_update(&interrupts, || {
        write_test_receipt(&dir.0, &landing(), &[], &interrupts, || Ok(None))
    });

    assert!(matches!(stop, Stop::First));
    assert_eq!(
        result,
        Err(format!("{}: stop requested", expected_landing()))
    );
    assert_eq!(interrupts.signal(), libc::SIGTERM);
    assert_no_receipt(&dir.0);
}

fn probe(scenario: &str) -> Output {
    probe_command(scenario).output().unwrap()
}

#[track_caller]
fn assert_probe_success(scenario: &str) {
    let output = probe(scenario);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_probe_completed(scenario, &output);
}

#[track_caller]
fn assert_probe_completed(scenario: &str, output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(PROBE_COMPLETED),
        "signal probe {scenario} did not complete:\n{stdout}"
    );
}

fn probe_command(scenario: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", PROBE, "--ignored", "--nocapture"])
        .env(SCENARIO, scenario);
    command
}

#[test]
fn first_stop_waits_for_gran_and_uses_the_signal_exit_code() {
    for (name, code, signal) in [("int", 130, "SIGINT"), ("term", 143, "SIGTERM")] {
        assert_interrupted_landing(&probe(name), code, signal, "");
    }
    assert_interrupted_landing(&probe("int-error"), 130, "SIGINT", ": stop requested");
}

#[test]
fn first_stop_probes_remove_scratch() {
    let parent = Scratch::new();
    for (scenario, code) in [("int", 130), ("term", 143), ("int-error", 130)] {
        let output = probe_command(scenario)
            .env("TMPDIR", &parent.0)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{scenario}: {output:?}");
        let remaining = fs::read_dir(&parent.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert!(remaining.is_empty(), "{scenario} left {remaining:?}");
    }
}

#[test]
fn stop_during_publish_finishes_child_and_withholds_receipt() {
    let (dir, output) = probe_in_scratch(probe_command("term-error"));
    assert_stopped_publish(&dir.0);
    assert_interrupted_landing(&output, 143, "SIGTERM", ": stop requested");
}

#[test]
fn stop_during_publish_reports_stage_cleanup_failure() {
    let (dir, output) = probe_in_scratch(probe_command("term-publish-leak"));
    assert_stopped_publish(&dir.0);
    let leak = interrupted_publish_leak_suffix(&dir.0);
    assert_interrupted_landing(&output, 143, "SIGTERM", &format!(": stop requested{leak}"));
}

#[test]
fn stop_during_publish_preserves_nonzero_child_failure() {
    assert_interrupted_publish_failure("term-publish-nonzero", "exit 7");
}

#[test]
fn stop_during_publish_preserves_child_signal_failure() {
    assert_interrupted_publish_failure("term-publish-signalled", "ended by a signal");
}

#[track_caller]
fn assert_interrupted_publish_failure(scenario: &str, child_status: &str) {
    let (dir, output) = probe_in_scratch(probe_command(scenario));
    assert_interrupted_diagnostic(
        &output,
        143,
        "SIGTERM",
        &unsuccessful_publish_error(child_status),
    );
    assert_stopped_publish(&dir.0);
}

#[track_caller]
fn assert_interrupted_landing(output: &Output, code: i32, signal: &str, suffix: &str) {
    assert_interrupted_diagnostic(
        output,
        code,
        signal,
        &format!("{}{suffix}", expected_landing()),
    );
}

#[track_caller]
fn assert_interrupted_diagnostic(output: &Output, code: i32, signal: &str, diagnostic: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert_eq!(
        stderr,
        format!(
            "granary-artifact-nix-release: {diagnostic}\n\
             granary-artifact-nix-release: interrupted by {signal}\n"
        )
    );
}

#[test]
fn uninterrupted_success_exits_zero_without_diagnostics() {
    let scenario = "uninterrupted-success";
    let output = probe(scenario);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    assert_probe_completed(scenario, &output);
}

#[test]
fn uninterrupted_failure_prints_the_error_and_exits_one() {
    let output = probe("uninterrupted-error");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr,
        "granary-artifact-nix-release: invalid release arguments\n"
    );
}

#[test]
fn sigint_with_broken_stderr_keeps_exit_130() {
    assert_broken_stderr_exit(["int", "int-error"], 130);
}

#[test]
fn sigterm_with_broken_stderr_keeps_exit_143() {
    assert_broken_stderr_exit(["term", "term-error", "claimed"], 143);
}

#[track_caller]
fn assert_broken_stderr_exit<const N: usize>(scenarios: [&str; N], code: i32) {
    let codes = scenarios.map(|scenario| {
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let mut command = probe_command(scenario);
        command.stderr(writer);
        let (_dir, output) = probe_in_scratch(command);
        output.status.code()
    });
    assert_eq!(codes, [Some(code); N], "{scenarios:?}");
}

#[test]
fn sigint_during_root_acquisition_finishes_child_then_releases_link() {
    assert_root_acquisition_cleanup("root-add-int", 130, "SIGINT", "stop requested");
}

#[test]
fn sigterm_during_root_acquisition_finishes_child_then_releases_link() {
    assert_root_acquisition_cleanup("root-add-term", 143, "SIGTERM", "stop requested");
}

#[test]
fn failed_root_acquisition_during_stop_leaves_no_root_diagnostic() {
    assert_root_acquisition_cleanup("root-add-missing", 143, "SIGTERM", "exit 1: ");
}

#[track_caller]
fn assert_root_acquisition_cleanup(scenario: &str, code: i32, signal: &str, error: &str) {
    let (dir, output) = probe_in_scratch(probe_command(scenario));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{scenario}: {output:?}");
    assert_eq!(
        stderr,
        format!(
            "granary-artifact-nix-release: add gc root: {error}\n\
             granary-artifact-nix-release: interrupted by {signal}\n"
        )
    );
    assert!(dir.0.join("add-finished").is_file());
    assert_eq!(fs::read_dir(dir.0.join("roots")).unwrap().count(), 0);
}

fn probe_in_scratch(mut command: Command) -> (Scratch, Output) {
    let dir = Scratch::new();
    let output = command.env(ROOT_DIR, &dir.0).output().unwrap();
    (dir, output)
}

fn probe_dir() -> PathBuf {
    PathBuf::from(std::env::var_os(ROOT_DIR).unwrap())
}

#[test]
fn second_stop_reraises_the_second_signal() {
    for (name, signal) in [
        ("term-int", Signal::SIGINT),
        ("int-int", Signal::SIGINT),
        ("int-term", Signal::SIGTERM),
    ] {
        let output = probe(name);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.signal(), Some(signal as i32), "{stderr}");
    }
}

#[test]
fn escape_exits_with_signal_status_for_pid_one() {
    for (scenario, code) in [("pid-one-int", 130), ("pid-one-term", 143)] {
        let status = probe(scenario).status;
        assert_eq!(
            (status.code(), status.signal()),
            (Some(code), None),
            "{scenario}"
        );
    }
}

#[test]
fn escape_reraises_for_other_pids() {
    let status = probe("pid-two-term").status;
    assert_eq!(
        (status.code(), status.signal()),
        (None, Some(libc::SIGTERM))
    );
}

#[test]
fn escape_exits_if_reset_fails() {
    let output = probe("failed-reset");
    assert_eq!(
        output.status.code(),
        Some(137),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn escape_restores_errno_before_returning() {
    assert_probe_success("preserve-errno");
}

#[test]
fn stop_handlers_mask_both_stop_signals() {
    assert_probe_success("stop-handler-mask");
}

#[test]
fn stop_handler_leaves_state_update_hook_untouched() {
    assert_probe_success("stop-handler-skips-update-hook");
}

#[test]
fn startup_unblocks_inherited_signals_and_children_get_default_stop_actions() {
    assert_probe_success("inherited-mask");
}

#[test]
fn startup_makes_children_waitable_when_launcher_ignores_sigchld() {
    assert_probe_success("ignored-child");
}

#[test]
fn sigterm_between_completion_claim_and_rename_keeps_receipt() {
    assert_interrupted_receipt("claimed");
}

#[test]
fn late_first_stop_keeps_written_receipt_and_exits_143() {
    assert_interrupted_receipt("receipt");
}

#[track_caller]
fn assert_interrupted_receipt(scenario: &str) {
    let (dir, output) = probe_in_scratch(probe_command(scenario));
    assert_interrupted_landing(&output, 143, "SIGTERM", "");
    assert_receipt(&dir.0.join("report.json"), &landing(), &[]);
    assert_absent(&dir.0.join(TEMP_RECEIPT_FILE));
}

#[test]
fn first_stop_after_exit_status_selection_uses_the_signal_exit_code() {
    for (scenario, code, expected_stderr) in [
        ("late-int-success", 130, ""),
        (
            "late-term-error",
            143,
            "granary-artifact-nix-release: invalid release arguments\n",
        ),
    ] {
        let output = probe(scenario);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{scenario}: {stderr}");
        assert_eq!(stderr, expected_stderr);
    }
}

#[test]
fn process_stop_after_exit_selection_with_live_verifier_exits_143() {
    let (_dir, output) = probe_in_scratch(probe_command("late-term-live-verifier"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(143), "{stderr}");
    assert!(stderr.contains("mounted verification failed: scripted report pipe closed"));
}

fn check_late_stop_with_live_verifier(interrupts: &Interrupts) -> ! {
    let dir = probe_dir();
    let fixture = ReleaseFixture::new(&dir, "exit 0");
    let (observed, opened) = mpsc::channel();
    let (resume, blocked) = mpsc::channel();
    let mut mount = StalledMount {
        report: None,
        tree: Some(StalledTree { observed, blocked }),
        opened,
        mask: None,
    };
    let result = fixture.run_with_verifier(
        Args::parse(flags()).unwrap(),
        interrupts,
        |_, out, receipt, plan, release, config| {
            mount.report = Some(format!(
                "gran mount: pinned volume={} seq={} root={} manifest-root={}",
                receipt.volume,
                receipt.seq,
                receipt.root,
                release.publication().manifest_root
            ));
            verify_mounted_release(&mut mount, out, receipt, plan, release, config)
        },
    );
    let status = finish(interrupts, &result);
    assert_eq!(status, 1, "{result:?}");
    let mask = mount.mask.expect("verifier did not reach open_root");
    let caller_mask = SigSet::thread_get_mask().unwrap();
    for signal in STOP_SIGNALS {
        assert!(mask.contains(signal), "live verifier did not mask {signal}");
        assert!(!caller_mask.contains(signal), "caller still masks {signal}");
    }
    kill(getpid(), Signal::SIGTERM).unwrap();
    std::thread::park_timeout(Duration::from_secs(5));
    // The worker stays in open_root through exit status selection and delivery.
    drop(resume);
    std::process::exit(i32::from(status));
}

struct StalledMount {
    report: Option<String>,
    tree: Option<StalledTree>,
    opened: mpsc::Receiver<SigSet>,
    mask: Option<SigSet>,
}

impl MountHost for StalledMount {
    type Session<'a> = &'a mut Self;

    fn start(&mut self, _: &[OsString], _: &Path) -> io::Result<Self::Session<'_>> {
        Ok(self)
    }
}

impl MountSession for &mut StalledMount {
    type Tree = StalledTree;

    fn next_report(&mut self) -> io::Result<Option<String>> {
        Ok(self.report.take())
    }

    fn wait_visible(&mut self, _: &Path) -> io::Result<StalledTree> {
        Ok(self.tree.take().unwrap())
    }

    fn poll_reports(&mut self, wait: Duration) -> io::Result<()> {
        if let Ok(mask) = self.opened.recv_timeout(wait) {
            self.mask = Some(mask);
            return Err(io::Error::other("scripted report pipe closed"));
        }
        Ok(())
    }

    fn stop(&mut self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn detach(&mut self, _: &Path) -> io::Result<()> {
        unreachable!("scripted mount stopped")
    }
}

struct StalledTree {
    observed: mpsc::Sender<SigSet>,
    blocked: mpsc::Receiver<()>,
}

impl MountedTree for StalledTree {
    type Directory = ();
    type Reader = io::Empty;

    fn open_root(&self) -> io::Result<()> {
        self.observed.send(SigSet::thread_get_mask()?).unwrap();
        self.blocked.recv().map_err(io::Error::other)
    }

    fn children(&self, (): &(), _: impl FnMut(&OsStr) -> io::Result<()>) -> io::Result<()> {
        unreachable!("the root open was stalled")
    }

    fn open_child(&self, (): &(), _: &OsStr) -> io::Result<MountedEntry<(), io::Empty>> {
        unreachable!("the root open was stalled")
    }
}

#[test]
#[ignore = "invoked in a subprocess by the signal tests"]
fn publisher_signal_subprocess() {
    let scenario = std::env::var(SCENARIO).unwrap();
    if let Some((exit, signal)) = run_main_probe(&scenario) {
        let code = exit_status(signal);
        assert_eq!(exit, ExitCode::from(code));
        std::process::exit(i32::from(code));
    }
    let mut mask = SigSet::empty();
    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGCHLD] {
        mask.add(signal);
    }
    if scenario == "inherited-mask" {
        mask.thread_block().unwrap();
    }
    if scenario == "ignored-child" {
        disposition(Signal::SIGCHLD, Some((libc::SIG_IGN, 0, &[]))).unwrap();
        assert_eq!(disposition(Signal::SIGCHLD, None).unwrap().0, libc::SIG_IGN);
    }
    let interrupts = install().unwrap();
    let mut gran = Stoppable {
        host: GranProcess::new("/bin/sh".into()),
        interrupts,
    };

    match scenario.as_str() {
        "uninterrupted-success" => {
            let status = finish(interrupts, &Ok(landing().receipt));
            println!("{PROBE_COMPLETED}");
            std::process::exit(i32::from(status));
        }
        "uninterrupted-error" => std::process::exit(i32::from(finish(
            interrupts,
            &Err("invalid release arguments".into()),
        ))),
        "late-int-success" | "late-term-error" => {
            let (result, signal) = if scenario == "late-int-success" {
                (Ok(landing().receipt), Signal::SIGINT)
            } else {
                (Err("invalid release arguments".into()), Signal::SIGTERM)
            };
            let status = finish(interrupts, &result);
            raise(signal).unwrap();
            std::process::exit(i32::from(status));
        }
        "late-term-live-verifier" => check_late_stop_with_live_verifier(interrupts),
        "int" | "term" | "int-error" => check_gran_finishes(&scenario, &mut gran),
        "term-int" | "int-int" | "int-term" => {
            let (first, second) = match scenario.as_str() {
                "term-int" => (Signal::SIGTERM, Signal::SIGINT),
                "int-int" => (Signal::SIGINT, Signal::SIGINT),
                _ => (Signal::SIGINT, Signal::SIGTERM),
            };
            raise(first).unwrap();
            assert_eq!(
                interrupts.signal(),
                first as i32,
                "first signal must return"
            );
            raise(second).unwrap();
            panic!("second signal must terminate the publisher");
        }
        "pid-one-int" | "pid-one-term" | "pid-two-term" | "failed-reset" => check_escape(&scenario),
        "preserve-errno" => check_escape_errno(),
        "stop-handler-mask" => check_stop_handler_masks(),
        "stop-handler-skips-update-hook" => check_stop_handler_skips_update_hook(interrupts),
        "inherited-mask" => {
            let current = SigSet::thread_get_mask().unwrap();
            for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGCHLD] {
                assert!(!current.contains(signal), "launcher left {signal} blocked");
            }
            for signal in ["INT", "TERM"] {
                let args = [
                    "-c".into(),
                    "kill -s \"$1\" \"$$\"; exit 42".into(),
                    "sh".into(),
                    signal.into(),
                ];
                let output = gran.read_stdout(&args, read_all).unwrap();
                assert_eq!(output.status, None, "exec child must die by SIG{signal}");
            }
        }
        "ignored-child" => {
            assert_eq!(
                disposition(Signal::SIGCHLD, None).unwrap().0,
                libc::SIG_DFL,
                "install must reset ignored SIGCHLD"
            );
            let args = ["-c".into(), "exit 27".into()];
            let output = gran
                .read_stdout(&args, read_all)
                .expect("gran must remain waitable");
            assert_eq!(output.status, Some(27));
        }
        _ => panic!("unknown signal scenario {scenario}"),
    }
    println!("{PROBE_COMPLETED}");
}

fn run_main_probe(scenario: &str) -> Option<(ExitCode, Signal)> {
    let publish_exit = match scenario {
        "term-error" | "term-publish-leak" => Some("exit 0"),
        "term-publish-nonzero" => Some(PUBLISH_EXIT_NONZERO),
        "term-publish-signalled" => Some(PUBLISH_EXIT_BY_SIGNAL),
        _ => None,
    };
    if let Some(publish_exit) = publish_exit {
        let dir = probe_dir();
        let signal = Signal::SIGTERM;
        // The sender inherits this mask before main_with installs the handlers.
        SigSet::from(signal).thread_block().unwrap();
        let exit = with_publish_stop(&dir, signal, |stop| {
            interrupted_publish(&dir, stop, publish_exit, scenario == "term-publish-leak")
        });
        return Some((exit, signal));
    }
    let probe = MainProbe::parse(scenario)?;
    MAIN_PROBE.set(Some(probe));
    Some((crate::main(), probe.signal()))
}

fn check_gran_finishes(scenario: &str, gran: &mut Stoppable<'_, GranProcess>) -> ! {
    let signal = if scenario.starts_with("int") {
        Signal::SIGINT
    } else {
        Signal::SIGTERM
    };
    let dir = Scratch::new();
    let output = with_publish_stop(&dir.0, signal, |stop| {
        let args = [
            "-c".into(),
            format!("{stop}\nprintf 'finished'").into(),
            dir.0.join("gran").into(),
        ];
        gran.read_stdout(&args, read_all).unwrap()
    });
    assert_eq!(
        output.status,
        Some(0),
        "gran must exit on its own: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.value, b"finished", "gran must finish writing stdout");
    let result = if scenario.ends_with("-error") {
        let message = "a stop during publication must withhold the receipt";
        Err(interrupted_receipt_error(gran.interrupts, &[], message))
    } else {
        Ok(landing().receipt)
    };
    drop(dir);
    std::process::exit(i32::from(finish(gran.interrupts, &result)));
}

fn with_publish_stop<T>(dir: &Path, signal: Signal, run: impl FnOnce(&str) -> T) -> T {
    let requested = dir.join("stop-requested");
    let marker = dir.join("stop-recorded");
    let stop = format!(
        r#"{WAIT_FOR_MARKER}
           : > "${{0%/*}}/stop-requested" || exit 1
           wait_for_marker "${{0%/*}}/stop-recorded""#
    );
    with_marker_observer(
        &requested,
        |_| {
            SigSet::from(signal).thread_unblock().unwrap();
            raise(signal).unwrap();
            assert_eq!(INTERRUPTS.signal(), signal as i32, "stop was not recorded");
            fs::write(marker, []).unwrap();
        },
        || run(&stop),
    )
}

pub(crate) fn with_marker_observer<T>(
    marker: &Path,
    observe: impl FnOnce(&mpsc::Receiver<()>) + Send,
    run: impl FnOnce() -> T,
) -> T {
    std::thread::scope(|scope| {
        let (finished, running) = mpsc::channel::<()>();
        scope.spawn(move || {
            while !marker.is_file() {
                if running.recv_timeout(Duration::from_millis(1)) != Err(RecvTimeoutError::Timeout)
                {
                    return;
                }
            }
            observe(&running);
        });
        let result = run();
        drop(finished);
        result
    })
}

fn check_stop_handler_masks() {
    let signals = [Signal::SIGINT, Signal::SIGTERM];
    for signal in signals {
        let (handler, masked) = disposition(signal, None).unwrap();
        assert_eq!(handler, stop as *const () as libc::sighandler_t);
        for (blocked, is_masked) in signals.into_iter().zip(masked) {
            assert!(is_masked, "{signal} handler must mask {blocked}");
        }
    }
}

fn check_stop_handler_skips_update_hook(interrupts: &Interrupts) {
    static HOOK_RAN: AtomicBool = AtomicBool::new(false);
    BEFORE_STATE_UPDATE.set(Some(Box::new(|| HOOK_RAN.store(true, Ordering::Relaxed))));
    raise(Signal::SIGTERM).unwrap();
    assert_eq!(interrupts.signal(), libc::SIGTERM);
    assert!(
        !HOOK_RAN.load(Ordering::Relaxed),
        "the installed signal handler ran the state-update pause hook"
    );
}

#[derive(Clone, Copy)]
pub(crate) enum MainProbe {
    Root { signal: Signal, create_link: bool },
    Claimed,
    Receipt,
}

impl MainProbe {
    fn parse(scenario: &str) -> Option<Self> {
        match scenario {
            "root-add-int" => Some(Self::Root {
                signal: Signal::SIGINT,
                create_link: true,
            }),
            "root-add-term" | "root-add-missing" => Some(Self::Root {
                signal: Signal::SIGTERM,
                create_link: scenario == "root-add-term",
            }),
            "claimed" => Some(Self::Claimed),
            "receipt" => Some(Self::Receipt),
            _ => None,
        }
    }

    fn signal(self) -> Signal {
        match self {
            Self::Root { signal, .. } => signal,
            Self::Claimed | Self::Receipt => Signal::SIGTERM,
        }
    }

    pub(crate) fn run(self, interrupts: &Interrupts) -> Result<PublicationReceipt, String> {
        let dir = probe_dir();
        let signal = self.signal();
        let receipt = match self {
            Self::Root { create_link, .. } => {
                return root_acquisition(&dir, interrupts, signal, create_link);
            }
            Self::Claimed => {
                STOP_AFTER_RECEIPT_CLAIM.set(Some(signal));
                completed_receipt(&dir, interrupts)
            }
            Self::Receipt => {
                let receipt = completed_receipt(&dir, interrupts);
                raise(signal).unwrap();
                receipt
            }
        };
        Ok(receipt)
    }
}

fn completed_receipt(dir: &Path, interrupts: &Interrupts) -> PublicationReceipt {
    let landed = landing();
    write_test_receipt(dir, &landed, &[], interrupts, || Ok(None))
        .expect("a verified landing with clean roots must succeed");
    assert!(dir.join("report.json").is_file());
    assert!(
        !interrupts.claim_completion(),
        "writing the receipt must consume the completion claim"
    );
    landed.receipt
}

fn check_escape_errno() {
    raise(Signal::SIGINT).unwrap();
    // Keep the re-raised signal pending so the handler can return.
    let mut mask = SigSet::empty();
    mask.add(Signal::SIGTERM);
    mask.thread_block().unwrap();
    Errno::ENOENT.set();
    stop(libc::SIGTERM);
    let errno = Errno::last_raw();
    assert_eq!(errno, libc::ENOENT, "escape handler changed errno");
}

fn check_escape(scenario: &str) {
    let (signal, pid) = match scenario {
        "pid-one-int" => (Signal::SIGINT, 1),
        "pid-one-term" => (Signal::SIGTERM, 1),
        "pid-two-term" => (Signal::SIGTERM, 2),
        // POSIX forbids resetting SIGKILL.
        "failed-reset" => (Signal::SIGKILL, 2),
        _ => unreachable!("unknown escape scenario {scenario}"),
    };
    posix::reraise_or_exit(signal, Pid::from_raw(pid));
}

fn root_acquisition(
    dir: &Path,
    interrupts: &Interrupts,
    signal: Signal,
    create_link: bool,
) -> Result<PublicationReceipt, String> {
    let roots = dir.join("roots");
    fs::create_dir(&roots).unwrap();
    let mut nix = stoppable_nix(root_acquisition_host(dir, create_link), interrupts);
    let root = StoreBasename::from_store_path(ROOT).unwrap();
    // The observer sends to this thread, which stays alive until it joins.
    #[cfg_attr(
        target_os = "linux",
        expect(
            clippy::cast_possible_truncation,
            reason = "pthread_t is a 64-bit unsigned long on the 64-bit Linux CI targets; \
                      the usize round-trip only lets the handle cross into the observer thread"
        )
    )]
    let waiter = pthread_self() as usize;
    let report = with_marker_observer(
        &dir.join("add-ready"),
        |running| {
            pthread_kill(waiter as _, signal).unwrap();
            for _ in 0..200 {
                if interrupts.signal() == signal as i32 {
                    break;
                }
                assert_eq!(
                    running.recv_timeout(Duration::from_millis(1)),
                    Err(RecvTimeoutError::Timeout),
                    "root acquisition returned before {signal} was recorded"
                );
            }
            assert_eq!(interrupts.signal(), signal as i32);
            assert_eq!(
                running.recv_timeout(Duration::from_millis(200)),
                Err(RecvTimeoutError::Timeout),
                "root acquisition returned after {signal} while the child was held"
            );
            if create_link {
                let link = fs::read(dir.join("add-link")).unwrap();
                assert_eq!(
                    fs::read_link(OsStr::from_bytes(&link)).unwrap(),
                    Path::new(ROOT)
                );
            }
            fs::write(dir.join("add-resume"), []).unwrap();
        },
        || preflight::dry_run(&mut nix, &roots, &[root]),
    );
    let child = fs::read_to_string(dir.join("add-pid")).unwrap();
    let child = Pid::from_raw(child.trim().parse().unwrap());
    assert_eq!(
        waitpid(child, Some(WaitPidFlag::WNOHANG)),
        Err(Errno::ECHILD),
        "ProcessHost must reap the add-root child"
    );
    assert!(report.leaked_roots.is_empty(), "{:?}", report.leaked_roots);
    Err(report.outcome.unwrap_err().to_string())
}

fn root_acquisition_host(dir: &Path, create_link: bool) -> ProcessHost {
    let mode = if create_link { "link" } else { "missing" };
    // More than a pipe can buffer, so add-ready proves wait_with_output has
    // started draining stdout. Preflight checks for stop before parsing it.
    let add_root = format!(
        r#"{WAIT_FOR_MARKER}
           [ "$1" = --add-root ] || exit 2
           dir=${{0%/*}}
           if [ {mode} = link ]; then ln -s "$4" "$2" || exit 2; fi
           printf '%s' "$2" > "$dir/add-link" || exit 2
           printf '%s\n' "$$" > "$dir/add-pid" || exit 2
           head -c 4194304 /dev/zero || exit 2
           : > "$dir/add-ready" || exit 2
           wait_for_marker "$dir/add-resume"
           if [ {mode} = link ]; then test -L "$2" || exit 2; fi
           : > "$dir/add-finished" || exit 2
           [ {mode} = link ]"#
    );
    let nix = dir.join("nix");
    let nix_store = dir.join("nix-store");
    for (path, program, command) in [
        (&nix, Program::Nix, "exit 2"),
        (&nix_store, Program::NixStore, add_root.as_str()),
    ] {
        let version = program.qualified_version();
        fs::write(
            path,
            format!("#!/bin/sh\nif [ \"$1\" = --version ]; then echo '{version}'; exit 0; fi\n{command}\n"),
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    ProcessHost::for_test(nix, nix_store)
}
