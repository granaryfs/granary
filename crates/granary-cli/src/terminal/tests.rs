// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Watchdogs run outside the thread issuing each terminal diagnostic.
#![cfg(test)]

use super::*;

const WATCHDOG: Duration = WRITE_BOUND.saturating_mul(4);

#[derive(Clone, Copy)]
enum ReportWriteFailure {
    Short,
    Error,
}

struct ReportWrites {
    observed: mpsc::Sender<Vec<u8>>,
    first_interrupted: bool,
    failure: ReportWriteFailure,
}

impl Write for ReportWrites {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.observed.send(bytes.to_vec()).unwrap();
        if std::mem::take(&mut self.first_interrupted) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        if bytes == b"first\n" {
            return Ok(bytes.len());
        }
        match self.failure {
            ReportWriteFailure::Short => Ok(bytes.len() - 1),
            ReportWriteFailure::Error => Err(std::io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        panic!("report delivery needs only one complete write");
    }
}

fn report_lines() -> Vec<String> {
    ["first\n", "second\n", "third\n"].map(String::from).into()
}

#[test]
fn recovery_reports_retry_interruption_and_stop_after_short_write_or_error() {
    for failure in [ReportWriteFailure::Short, ReportWriteFailure::Error] {
        let (observed, attempts) = mpsc::channel();
        let destination = ReportWrites {
            observed,
            first_interrupted: true,
            failure,
        };
        let result = write_recovery_reports_to(|| Ok(destination), report_lines(), (), WRITE_BOUND);
        assert_eq!(result, (1, Some("stderr write failed")));
        assert_eq!(
            attempts.iter().collect::<Vec<_>>(),
            [
                b"first\n".to_vec(),
                b"first\n".to_vec(),
                b"second\n".to_vec()
            ]
        );
    }
}

struct LateReport {
    observed: mpsc::Sender<Vec<u8>>,
    release: mpsc::Receiver<()>,
}

impl Write for LateReport {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.observed.send(bytes.to_vec()).unwrap();
        if bytes == b"second\n" {
            self.release.recv_timeout(WATCHDOG).unwrap();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        panic!("report delivery needs only one complete write");
    }
}

struct DeliveryLease(mpsc::Sender<()>);

impl Drop for DeliveryLease {
    fn drop(&mut self) {
        self.0.send(()).unwrap();
    }
}

#[test]
fn recovery_reports_freeze_confirmed_prefix_and_hold_lease_during_late_write() {
    let (observed, attempts) = mpsc::channel();
    let (unblock, release) = mpsc::channel();
    let (dropped, lease_drops) = mpsc::channel();
    let destination = LateReport { observed, release };
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        done.send(write_recovery_reports_to(
            || Ok(destination),
            report_lines(),
            DeliveryLease(dropped),
            WRITE_BOUND,
        ))
        .unwrap();
    });
    assert_eq!(attempts.recv_timeout(WATCHDOG).unwrap(), b"first\n");
    assert_eq!(attempts.recv_timeout(WATCHDOG).unwrap(), b"second\n");
    assert_eq!(
        result.recv_timeout(WATCHDOG).unwrap(),
        (1, Some("stderr deadline expired"))
    );
    assert_eq!(lease_drops.try_recv(), Err(mpsc::TryRecvError::Empty));
    unblock.send(()).unwrap();
    assert_eq!(lease_drops.recv_timeout(WATCHDOG), Ok(()));
    assert_eq!(
        attempts.recv_timeout(WATCHDOG),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
}

#[test]
fn recovery_report_child() {
    let Some(destination) = std::env::var_os("GRANARY_TEST_RECOVERY_REPORT_CHILD") else {
        return;
    };
    let expected = match destination.to_str() {
        Some("accepted") => (3, None),
        Some("unsupported") => (0, Some("stderr destination unsupported")),
        Some("failed") => (0, Some("stderr write failed")),
        other => panic!("unknown report test case: {other:?}"),
    };
    // The worker must bypass the std stderr adapter and its process-local lock.
    let _locked = std::io::stderr().lock();
    assert_eq!(write_recovery_reports(report_lines(), ()), expected);
}

#[test]
fn recovery_reports_check_the_actual_stderr_descriptor() {
    let scratch = crate::tests::ScratchDir::new();
    let output = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            r#"
import os
import pathlib
import pty
import socket
import subprocess
import sys
import tty

scratch = pathlib.Path(sys.argv[1])
child = [sys.argv[2], '--exact', 'terminal::tests::recovery_report_child']
reports = b'first\nsecond\nthird\n'

def run(stderr, expected, command=child):
    env = dict(os.environ, GRANARY_TEST_RECOVERY_REPORT_CHILD=expected)
    result = subprocess.run(command, env=env, stderr=stderr, stdout=subprocess.PIPE, timeout=4)
    assert result.returncode == 0, (expected, stderr, result)
    return result.stderr

def read_reports(fd):
    os.set_blocking(fd, False)
    captured = b''
    while len(captured) < len(reports):
        data = os.read(fd, len(reports) - len(captured))
        assert data
        captured += data
    assert captured == reports

assert run(subprocess.PIPE, 'accepted') == reports
with (scratch / 'reports').open('wb') as file:
    run(file, 'accepted')
with (scratch / 'reports').open('rb') as file:
    run(file, 'failed')
    assert file.read() == reports

master, slave = pty.openpty()
tty.setraw(slave)
run(slave, 'accepted')
read_reports(master)
os.close(master)
os.close(slave)

fifo = scratch / 'fifo'
os.mkfifo(fifo)
fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
run(fd, 'accepted')
read_reports(fd)
os.close(fd)

left, right = socket.socketpair()
run(left, 'unsupported')
left.close()
right.close()
fd = os.open(scratch, os.O_RDONLY)
run(fd, 'unsupported')
os.close(fd)
run(subprocess.DEVNULL, 'unsupported')
assert run(subprocess.PIPE, 'unsupported',
           ['sh', '-c', 'exec 2>&-; exec "$@"', 'sh', *child]) == b''
"#,
        )
        .arg(scratch.0.as_path())
        .arg(std::env::current_exe().unwrap())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

struct BlockForever(mpsc::Sender<Vec<u8>>);

impl Write for BlockForever {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.send(bytes.to_vec()).expect("write entered");
        loop {
            std::thread::park();
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Each complete line is reported once, without its newline, however the
/// writes split it; a final partial line is reported on flush.
#[test]
fn bounded_lines_reports_each_complete_line() {
    let mut lines = Vec::new();
    {
        let mut writer = BoundedLines::new(|line: fmt::Arguments<'_>| {
            lines.push(line.to_string());
            true
        });
        write!(writer, "gran verify: a").unwrap();
        writeln!(writer, "b").unwrap();
        writer.write_all(b"second\nthird\npart").unwrap();
        writer.write_all(b"ial \xff").unwrap();
        writer.flush().unwrap();
        writer.flush().unwrap();
    }
    assert_eq!(
        lines,
        ["gran verify: ab", "second", "third", "partial \u{fffd}"]
    );
}

/// After one line does not finish in time, later lines are dropped without
/// another attempt, including a partial line at flush.
#[test]
fn bounded_lines_stops_at_the_first_stalled_line() {
    let mut attempts = Vec::new();
    {
        let mut writer = BoundedLines::new(|line: fmt::Arguments<'_>| {
            attempts.push(line.to_string());
            attempts.len() < 2
        });
        writer.write_all(b"one\ntwo\nthree\nfour\n").unwrap();
        writer.write_all(b"five").unwrap();
        writer.flush().unwrap();
    }
    assert_eq!(attempts, ["one", "two"]);
}

#[test]
fn blocked_direct_write_returns_within_bound() {
    let (entered, writes) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        write_line_to(BlockForever(entered), format_args!("refused"), WRITE_BOUND);
        done.send(()).expect("watchdog alive");
    });
    assert_eq!(
        finished.recv_timeout(WATCHDOG),
        Ok(()),
        "direct write exceeded watchdog"
    );
    assert_eq!(
        writes.try_recv().expect("destination was attempted"),
        b"refused\n"
    );
}

/// Accept only a few bytes per write, and publish the whole buffer on flush.
/// This distinguishes complete delivery from one successful partial write.
struct Draining {
    bytes: Vec<u8>,
    flushed: mpsc::Sender<Vec<u8>>,
}

impl Write for Draining {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let accepted = bytes.len().min(3);
        self.bytes.extend_from_slice(&bytes[..accepted]);
        Ok(accepted)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flushed.send(self.bytes.clone()).expect("reader alive");
        Ok(())
    }
}

#[test]
fn draining_direct_write_delivers_exact_whole_record() {
    let (flushed, records) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let destination = Draining {
            bytes: Vec::new(),
            flushed,
        };
        write_line_to(
            destination,
            format_args!("gran mount: {} — {}", "refused", 17),
            WRITE_BOUND,
        );
        done.send(()).expect("watchdog alive");
    });
    assert_eq!(
        finished.recv_timeout(WATCHDOG),
        Ok(()),
        "draining write exceeded watchdog"
    );
    assert_eq!(
        records.try_recv().expect("flushed before return"),
        "gran mount: refused — 17\n".as_bytes()
    );
}

#[test]
fn blocked_panic_hook_returns_while_sender_is_held() {
    let (entered, writes) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        report_panic(|message| {
            write_line_to(BlockForever(entered), message, WRITE_BOUND);
        });
        // This sender stays live throughout the hook, just as before unwinding.
        sender.send(()).expect("receiver alive");
        done.send(()).expect("watchdog alive");
    });
    assert_eq!(
        finished.recv_timeout(WATCHDOG),
        Ok(()),
        "panic hook exceeded watchdog"
    );
    assert_eq!(receiver.try_recv(), Ok(()), "sender survived the hook");
    assert_eq!(
        writes.try_recv().expect("panic write was attempted"),
        b"gran: panic: internal failure\n"
    );
}

#[test]
fn blocked_typed_refusal_returns_unchanged() {
    use crate::admission::ProcessCredentials;
    use crate::attach::{
        MountOutcome, MountRefusal, mount_attempt_with_credentials, mount_exit_code, parse_mount,
    };

    let (entered, writes) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let args = [
            "vol",
            "/unused",
            "--endpoint",
            "https://h",
            "--pin",
            &crate::tests::a_pin(),
            "--trust-server",
        ];
        let args = args
            .iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        #[cfg(feature = "conformance-breakage")]
        let args = {
            let mut args = args;
            args.extend(
                ["--breakage", granary_fuse::Breakage::TruncateRead.name()]
                    .map(std::ffi::OsString::from),
            );
            args
        };
        let margs = parse_mount(&args).expect("valid mount arguments");
        let credentials = ProcessCredentials {
            ruid: 1000,
            euid: 1001,
            rgid: 2000,
            egid: 2000,
            set_id_tainted: false,
        };
        let outcome =
            mount_attempt_with_credentials(&margs, &credentials, &mut Vec::new(), &|message| {
                write_line_to(BlockForever(entered.clone()), message, WRITE_BOUND);
            });
        done.send(outcome).expect("watchdog alive");
    });
    assert!(
        matches!(
            finished.recv_timeout(WATCHDOG),
            Ok(Err(MountRefusal::SetIdExecution))
        ),
        "typed refusal exceeded watchdog or changed variant"
    );
    let diagnostic = writes.try_recv().expect("refusal write was attempted");
    let credentials = ProcessCredentials {
        ruid: 1000,
        euid: 1001,
        rgid: 2000,
        egid: 2000,
        set_id_tainted: false,
    };
    let reason = crate::admission::set_id_refusal(&credentials).expect("set-ID refusal");
    assert_eq!(diagnostic, format!("gran mount: {reason}\n").as_bytes());
    assert_eq!(
        mount_exit_code(MountOutcome::RuntimeFailure),
        std::process::ExitCode::from(1)
    );
}

static HOOKED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

fn capture_hooked(message: std::fmt::Arguments<'_>) {
    HOOKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .extend_from_slice(format!("{message}\n").as_bytes());
}

#[test]
fn the_installed_hook_reports_only_the_fixed_class() {
    // Each test runs in its own process under nextest, so replacing the
    // process-wide hook here cannot reach another test.
    std::panic::set_hook(super::panic_hook(capture_hooked));
    let unwound = std::panic::catch_unwind(|| panic!("sentinel-panic-payload"));
    drop(std::panic::take_hook());
    assert!(unwound.is_err(), "the closure must have panicked");
    let reported = String::from_utf8(
        HOOKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
    )
    .expect("the report is UTF-8");
    assert!(
        reported == "gran: panic: internal failure\n",
        "panic diagnostic must be fixed"
    );
}

#[test]
fn direct_panic_report_discards_payload_location_and_backtrace() {
    report_panic(|message| {
        assert!(
            message.to_string() == "gran: panic: internal failure",
            "direct panic diagnostic must be fixed"
        );
    });
}

/// Only the parent runs this arm: nextest's ordinary invocation is inert.
#[test]
fn panic_child() {
    if std::env::var_os("GRANARY_TEST_PANIC_CHILD").is_none() {
        return;
    }
    install_panic_hook();
    let _file_logging = std::env::var_os("GRANARY_TEST_PANIC_FILE").map(|path| {
        let path = std::path::PathBuf::from(path);
        let file =
            crate::logging::RotatingFile::open(&path, crate::admission::process_credentials().euid)
                .expect("synthetic log file");
        let settings = crate::logging::Settings {
            filter_source: 1,
            paths: granary_client::LogPaths::Redacted,
            format: granary_client::LogFormat::Json,
            file: Some(path),
            filter: None,
        };
        let (sink, worker) = crate::sink::sink_to(crate::logging::Destination::new(
            std::io::stderr(),
            Some(file),
            settings.format,
        ));
        crate::logging::install(
            &settings,
            tracing_subscriber::EnvFilter::new("off"),
            sink.clone(),
        )
        .expect("subscriber installation");
        (sink, worker)
    });
    if std::env::var_os("GRANARY_TEST_BLOCK_STDERR").is_some() {
        let (acquired, locked) = mpsc::channel();
        std::thread::spawn(move || {
            let filler = vec![b's'; 65536];
            let mut stderr = std::io::stderr().lock();
            acquired.send(()).expect("blocked destination premise");
            // The original handle stays locked, and its unread pipe fills.
            // The panic must exit while this thread is still inside write.
            loop {
                stderr.write_all(&filler).expect("synthetic filler");
            }
        });
        locked
            .recv_timeout(Duration::from_secs(1))
            .expect("original stderr locked");
    }
    let child = std::thread::Builder::new()
        .name("sentinel-thread-name".to_owned())
        .spawn(|| {
            println!("panic-ready");
            panic!("sentinel-panic-payload");
        })
        .expect("synthetic panic thread");
    match child.join() {
        Err(payload) => std::panic::resume_unwind(payload),
        Ok(()) => panic!("panic premise did not fire"),
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "test-only filesystem premise: verify that the child configured its synthetic log file before the panic; never an operator file"
)]
fn blocked_original_stderr_panic_exits_with_and_without_file_logging() {
    let scratch = crate::tests::ScratchDir::new();
    for file_logging in [false, true] {
        let path = scratch.0.join("synthetic.log");
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        command
            .args(["--exact", "terminal::tests::panic_child", "--nocapture"])
            .env("GRANARY_TEST_PANIC_CHILD", "1")
            .env("GRANARY_TEST_BLOCK_STDERR", "1")
            .env("RUST_LOG", "off")
            .env("RUST_BACKTRACE", "full")
            .env_remove("GRANARY_TEST_PANIC_FILE")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if file_logging {
            command.env("GRANARY_TEST_PANIC_FILE", &path);
        }
        let mut child = command.spawn().expect("blocked panic child");
        let tick = std::sync::Condvar::new();
        let lock = std::sync::Mutex::new(());
        let mut guard = lock.lock().expect("watchdog");
        let mut exited = false;
        for _ in 0..200 {
            if child.try_wait().expect("child status").is_some() {
                exited = true;
                break;
            }
            guard = tick
                .wait_timeout(guard, Duration::from_millis(20))
                .expect("watchdog")
                .0;
        }
        if !exited {
            child.kill().expect("kill only the child this test started");
        }
        let output = child.wait_with_output().expect("child reaped");
        let ready = output
            .stdout
            .windows(b"panic-ready\n".len())
            .any(|w| w == b"panic-ready\n");
        assert_eq!(
            (exited, output.status.code(), ready, path.is_file()),
            (true, Some(101), true, file_logging),
            "blocked panic child must exit within bound after the panic premise"
        );
    }
}

#[test]
fn direct_panic_hook_ignores_backtrace_setting_with_logging_off() {
    for backtrace in ["0", "1", "full"] {
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", "terminal::tests::panic_child", "--nocapture"])
            .env("GRANARY_TEST_PANIC_CHILD", "1")
            .env("RUST_LOG", "off")
            .env("RUST_BACKTRACE", backtrace)
            .output()
            .expect("panic child ran");
        assert!(
            (output.status.code(), output.stderr.as_slice())
                == (Some(101), b"gran: panic: internal failure\n"),
            "panic child must preserve failure and emit only its fixed diagnostic"
        );
    }
}

#[test]
fn color_modes_follow_terminal_no_color_and_dumb_term() {
    let env = |no_color: Option<&'static str>, term: Option<&'static str>| {
        move |name: &str| match name {
            "NO_COLOR" => no_color.map(std::ffi::OsString::from),
            "TERM" => term.map(std::ffi::OsString::from),
            _ => None,
        }
    };
    for (no_color, term, auto_on_terminal) in [
        (None, None, true),
        (None, Some("xterm-256color"), true),
        (Some(""), None, true),
        (Some("1"), None, false),
        (None, Some("dumb"), false),
        (Some("1"), Some("dumb"), false),
    ] {
        let case = format!("NO_COLOR={no_color:?} TERM={term:?}");
        assert_eq!(
            Color::Auto.enabled_with(true, env(no_color, term)),
            auto_on_terminal,
            "{case}"
        );
        assert!(
            !Color::Auto.enabled_with(false, env(no_color, term)),
            "{case}"
        );
        for terminal in [true, false] {
            assert!(
                Color::Always.enabled_with(terminal, env(no_color, term)),
                "{case}"
            );
            assert!(
                !Color::Never.enabled_with(terminal, env(no_color, term)),
                "{case}"
            );
        }
    }
}

/// Passes the final retry line through /bin/sh and returns the verb's operands.
#[track_caller]
pub(crate) fn shell_command_args(diagnostic: &str, verb: &str) -> Vec<std::ffi::OsString> {
    shell_command(diagnostic, verb).1
}

/// Parses a pasted command's global options and returns them with its operands.
#[track_caller]
pub(crate) fn shell_command(
    diagnostic: &str,
    verb: &str,
) -> (crate::logging::Flags, Vec<std::ffi::OsString>) {
    let pasted = diagnostic.lines().last().unwrap();
    assert!(pasted.starts_with("gran "), "{diagnostic}");
    // Intercept gran in this shell so the retry only captures its argv.
    let script = format!("gran() {{ printf '%s\\000' \"$@\"; }}\n{pasted}");
    let output = std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let words = std::str::from_utf8(&output.stdout)
        .unwrap()
        .strip_suffix('\0')
        .unwrap();
    let (flags, args) =
        crate::logging::Flags::split(words.split('\0').map(std::ffi::OsString::from)).unwrap();
    let mut args = args.into_iter();
    assert_eq!(args.next().as_deref(), Some(std::ffi::OsStr::new(verb)));
    (flags, args.collect())
}

/// Named remedies outside the writable mount guide's refusal table.
const OTHER_NAMED_REFUSALS: &[&str] = &[
    "IntentCarrierBinding",
    "IntentPendingSignature",
    "IntentSelectionBinding",
    "IntentReplayPending",
    "RefusalReportBoundaryBinding",
    "IntentSelectedWriterMissing",
    "RecoveryArchivedLanded",
    "RecoveryArchivedUnresolved",
    "RecoveryUnresolved",
    "RecoveryRemoteIntegrity",
    "RecoveryResendUnanswered",
    "RecoveryResendNoWrite",
    "RecoveryResendPending",
    "RecoveryResendInvalidAnswer",
    "SyncCommitIdentity",
    "SyncCommitRecoveryRequired",
    "SyncCommitUnresolved",
    "SyncCommitNotRetained",
    "RecoveryPublicationUnresolved",
    "RecoveryPublicationMissing",
    "RecoveryStale",
    "WritableRefusalReportsPending",
    "journal fenced",
];

/// Reads the mount guide from a guarded regular file.
fn mount_guide() -> String {
    use std::{io::Read as _, path::Path};

    let mut guide = String::new();
    granary_client::open_regular_read(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/operating-a-mount.md"),
    )
    .unwrap()
    .read_to_string(&mut guide)
    .unwrap();
    guide
}

/// The mount help and guide agree on the permissions needed to mount by name.
#[test]
fn mount_help_and_guide_describe_named_mount_permissions() {
    let guide = mount_guide().replace('`', "");
    for (label, text) in [("help", crate::attach::MOUNT_HELP), ("guide", &guide)] {
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for required in [
            "list /etc/granary/volumes and read the card",
            "list its root and read the volume's settings file if present",
            "You must also be able to search (enter) the selected organization's directory under writers if it exists.",
            "Unreadable files and directories of other organizations give a warning and do not stop a mount by name.",
        ] {
            assert!(
                text.contains(required),
                "mount {label} must say: {required}"
            );
        }
    }
}

/// Checks the guide for the warning threshold, reader budget and remedies.
#[test]
fn writable_mount_guide_explains_metadata_warning() {
    let guide = mount_guide();
    let (_, tail) = guide.split_once("### Metadata size warning\n").unwrap();
    let section = tail.split("\n### ").next().unwrap();
    for required in [
        "192 MiB",
        "256 MiB",
        "Deleting files",
        "shared folder",
        "rounds up the sizes",
        "leaves out the commit record",
        "keeps the old chunk mappings",
        "a new volume or several smaller ones",
    ] {
        assert!(section.contains(required), "missing {required:?}");
    }
}

/// Checks that the named remedies print their guide identifiers before any retry.
#[test]
fn writable_mount_guide_refusals_have_a_sentence_and_safe_retry() {
    let guide = mount_guide();
    let (_, table) = guide.split_once("| Refusal | Remedy |\n").unwrap();
    let names: Vec<_> = table
        .lines()
        .take_while(|line| line.starts_with('|'))
        .filter_map(|line| line.split('|').nth(1))
        .flat_map(|cell| cell.split('`').skip(1).step_by(2))
        .filter(|name| {
            !matches!(
                *name,
                "JournalFinished"
                    | "WritableStoreScopeDiffers"
                    | "WritableReadViewRefused"
                    | "WritableMountAttachFailed"
                    | "WritableAllowRootRefused"
            )
        })
        .collect();
    for required in ["NoTrustMode", "WritableStoreOlder", "WritableFinishLeaked"] {
        assert!(names.contains(&required), "{names:?}");
    }

    let pin = granary_net::config::render_tls_pin(&[0xab; 32]);
    let root_key = crate::tests::root_key_str();
    let mount = format!(
        "gran mount 'vol' '/mnt/tree' --endpoint 'https://authority' --pin '{pin}' --writable \
         --store-dir '/srv/store' --cache-dir '/srv/cache' --root-key '{root_key}' --key-seed '/srv/seed' \
         --credential-context 'operator' --client-cert '/srv/client.cert' --client-key '/srv/client.key'"
    );
    let recover = format!(
        "gran recover '/srv/store' 'vol' --writer '01010101010101010101010101010101' \
         --endpoint 'https://authority' --pin '{pin}' --key-seed '/srv/seed' \
         --credential-context 'operator' --client-cert '/srv/client.cert' --client-key '/srv/client.key'"
    );
    assert!(crate::attach::parse_mount(&shell_command_args(&mount, "mount")).is_ok());
    assert!(crate::recover::parse(&shell_command_args(&recover, "recover"), &|_| None).is_ok());
    for name in names
        .into_iter()
        .chain(OTHER_NAMED_REFUSALS.iter().copied())
    {
        let repeats = matches!(
            name,
            "WritableAuthorityUnavailable"
                | "WritableIntentUnavailable"
                | "WritableSeqRefused"
                | "IntentRetryDeadline"
                | "WritableStoreReplaced"
                | "IntentFreshInstanceRequired"
                | "WritableCacheCloseFailed"
                | "WritableFinishLeaked"
                | "IntentReplayPending"
                | "SyncCommitUnresolved"
                | "RecoveryPublicationUnresolved"
                | "WritableRefusalReportsPending"
                | "RecoveryUnpublishedCommit"
        );
        let detail =
            (name == "RecoveryUnpublishedCommit").then_some("01010101010101010101010101010101");
        for prefix in ["", "intent refused: ", "overlay refused: "] {
            let (sentence, can_retry) = recovery_remedy(&format!("{prefix}{name}"), detail)
                .unwrap_or_else(|| panic!("missing remedy for {prefix}{name}"));
            assert_eq!(can_retry, repeats, "{name}");
            assert!(sentence.ends_with('.'), "{name}: {sentence}");
            for (command, retry) in [("gran mount", &mount), ("gran recover", &recover)] {
                let diagnostic =
                    refusal_diagnostic(&sentence, can_retry, command, None, || Ok(retry.clone()));
                assert!(
                    diagnostic
                        .lines()
                        .next()
                        .unwrap()
                        .ends_with(&format!(" ({name}).")),
                    "{diagnostic}"
                );
                assert_eq!(diagnostic.lines().nth(1), repeats.then_some(retry.as_str()));
                assert_eq!(
                    diagnostic.lines().last(),
                    Some(if repeats {
                        retry.as_str()
                    } else {
                        sentence.as_str()
                    })
                );
            }
        }
    }
    let (sentence, can_retry) =
        recovery_remedy("RecoveryRemoteIntegrity: bad\n\x1b[31m", None).unwrap();
    assert!(!can_retry);
    assert!(sentence.ends_with(r" (RecoveryRemoteIntegrity: bad\n\u{1b}[31m)."));
    assert!(!sentence.chars().any(char::is_control));
}

/// A blocked journal can be repeated for an uncertain answer or release only.
#[test]
fn blocked_journal_remedy_depends_on_the_recorded_reason() {
    for (reason, words, repeats) in [
        (Some("publication-answer"), "no answer", true),
        (Some("release"), "writer was released", true),
        (
            Some("selected-root-content-missing"),
            "set a file to the same size",
            false,
        ),
        (
            Some("selected-root-content-damaged"),
            "disagree with the saved check",
            false,
        ),
        (Some("selected-root-damaged"), "could not verify", false),
        (
            Some("selected-root-other-history"),
            "different history",
            false,
        ),
        (
            Some("selected-root-no-matching-request"),
            "no saved request",
            false,
        ),
        (
            Some("selected-root-no-journal-prefix"),
            "no record binding",
            false,
        ),
        (
            Some("selected-root-not-proved-published"),
            "could not prove",
            false,
        ),
        (Some("publication"), "check the recovery log", false),
        (Some("unexpected\n\x1b"), "check the recovery log", false),
        (None, "check the recovery log", false),
    ] {
        let (sentence, can_retry) =
            recovery_remedy("intent refused: RecoveryJournalBlocked", reason).unwrap();
        assert!(sentence.contains(words), "{reason:?}: {sentence}");
        let label = reason.map_or_else(
            || "RecoveryJournalBlocked".to_owned(),
            |reason| format!("RecoveryJournalBlocked: {}", one_line(reason)),
        );
        assert!(sentence.ends_with(&format!(" ({label}).")), "{sentence}");
        assert_eq!(sentence.lines().count(), 1, "{sentence}");
        assert_eq!(can_retry, repeats, "{reason:?}");
    }
}

/// Invalid saved bytes direct the operator to inspect the store instead of retrying.
#[test]
fn damaged_saved_work_has_no_disk_io_retry() {
    use granary_client::{
        CoordinationError, OverlayError, PublicationStoreError, PublicationStoreErrorKind,
        RecoveryError, SelectedProofError, WritableStartError,
    };

    for (error, recover_label, mount_label) in [
        (
            CoordinationError::Overlay(OverlayError::Io(io::ErrorKind::InvalidData.into())),
            "WritableRecoveryRequired",
            "WritableRecoveryRequired",
        ),
        (
            CoordinationError::Overlay(OverlayError::ContentCorrupt),
            "WritableRecoveryRequired",
            "WritableRecoveryRequired",
        ),
        (
            CoordinationError::Overlay(OverlayError::SelectedProof(SelectedProofError::Damaged)),
            "selected-root-damaged",
            "WritableRecoveryRequired: selected-root-damaged",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Journal(PublicationStoreError {
                path: "publication".into(),
                reason: "invalid publication evidence".into(),
                kind: PublicationStoreErrorKind::RemoteIntegrity,
            })),
            "WritableRecoveryRequired",
            "WritableRecoveryRequired",
        ),
    ] {
        let (recover, retry) = coordination_remedy(&error, None).unwrap();
        assert!(!retry);
        assert!(recover.contains("could not verify the saved evidence"));
        assert!(
            recover.ends_with(&format!(" ({recover_label}).")),
            "{recover}"
        );
        let error = WritableStartError::Coordination(error);
        let mount = writable_store_diagnostic(&error, "gran mount", None, |_| {
            panic!("damage must not offer a retry")
        })
        .unwrap();
        assert!(mount.contains("could not verify the saved evidence"));
        assert!(mount.ends_with(&format!(" ({mount_label}).")), "{mount}");
    }
}

/// Checks the operating guide for the two live view reports and their remedies.
#[test]
fn writable_mount_guide_explains_view_reports() {
    let guide = mount_guide();
    let (_, tail) = guide
        .split_once("### Refused versions and failed loads\n")
        .unwrap();
    let section = tail.split("\n### ").next().unwrap();
    for required in [
        "corrected newer version",
        "backup",
        "--construction-workspace-mib",
        "16384",
        "256 MiB",
        "later view check",
        "ETIMEDOUT",
        "once while it serves the same version",
        "After the 30-second deadline warning, the journal's own path warning can",
        "still follow because installation was already running.",
    ] {
        assert!(section.contains(required), "missing {required:?}");
    }
}
