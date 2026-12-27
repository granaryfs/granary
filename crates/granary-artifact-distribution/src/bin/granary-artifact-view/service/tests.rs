// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ops::{Deref, DerefMut};

use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;

use super::*;

/// Writes 2,000,000 bytes in lines of 10,000 bytes. A default pipe holds
/// 16 pages, at most 1 MiB with pages of 64 KiB.
const FLOOD: &str = "head -c 2000000 /dev/zero | tr '\\0' x | fold -w 10000 >&2";
const REPORT_ONLY: &str = "GRANARY_TEST_REPORT_ONLY";

/// A child in a process group of its own, which is killed on drop so that no
/// process started by its script outlives the test.
struct MountChild {
    child: Child,
    group: Pid,
}

impl Deref for MountChild {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl DerefMut for MountChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for MountChild {
    fn drop(&mut self) {
        // The group is already gone when every process in it has exited.
        let _ = killpg(self.group, Signal::SIGKILL);
    }
}

/// Spawns a shell in place of the mount child. The script can print `$REPORT`,
/// the pinned line that [`receipt`] accepts.
fn mount_child(script: &str) -> MountChild {
    let child = Command::new("/bin/sh")
        .args(["-c", script])
        .env(
            "REPORT",
            format!(
                "gran mount: pinned volume=cache seq=7 root={0} manifest-root={0}",
                root()
            ),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let group = Pid::from_raw(child.id().unwrap().try_into().unwrap());
    MountChild { child, group }
}

fn root() -> String {
    format!("blake3:{}", "a".repeat(64))
}

fn receipt() -> Receipt {
    let json = serde_json::json!({
        "version": 1, "required": [], "id": "cache", "scope": "scope",
        "adapter": "adapter", "adapter_version": "1", "origin": "origin",
        "volume": "cache", "sequence": 7, "publisher": "publisher",
        "root": root(), "evidence": root(), "expires_at": u64::MAX,
    });
    Receipt::parse(json.to_string().as_bytes(), 0).unwrap()
}

/// Watches a child whose mount never appears and returns the reported error.
async fn watch_failure(child: &mut Child) -> String {
    let config = Config {
        origin: "origin".into(),
        publisher_key: "publisher".into(),
        endpoint: "https://localhost".into(),
        tls_pin: "pin".into(),
        probe: "probe".into(),
        probe_digest: root(),
    };
    let runtime = Runtime::unchecked(Path::new("/nonexistent/granary-artifact-view"));
    let receipt = receipt();
    watch_startup(child, async |child| {
        verify_and_publish(child, &runtime, &receipt, &config).await
    })
    .await
}

/// Watches a child with the given startup and returns the reported error.
async fn watch_startup(
    child: &mut Child,
    startup: impl AsyncFnOnce(&RefCell<&mut Child>) -> io::Result<()>,
) -> String {
    watch_until(pending(), child, startup, || Ok(())).await
}

/// Watches a child until `stop` and returns the reported error.
async fn watch_until(
    stop: impl Future<Output = ()>,
    child: &mut Child,
    startup: impl AsyncFnOnce(&RefCell<&mut Child>) -> io::Result<()>,
    unpublish: impl FnOnce() -> io::Result<()>,
) -> String {
    timeout(
        Duration::from_secs(20),
        serve_until(stop, child, &receipt(), startup, unpublish),
    )
    .await
    .expect("the failed mount child was not noticed")
    .expect_err("the failure was lost")
    .to_string()
}

/// The closed pipe can be noticed before the exit, so it may follow the status.
#[track_caller]
fn assert_stopped(error: &str, status: &str) {
    let stopped = format!("mount process ended: {status}");
    assert!(
        error == stopped || error == format!("{stopped} (mount closed its report pipe)"),
        "{error}"
    );
}

#[tokio::test]
async fn child_exit_after_its_report_ends_the_wait_for_the_mount() {
    // More output than a pipe holds: the child exits only if it is read.
    let mut child = mount_child(&format!("echo \"$REPORT\" >&2; {FLOOD}; exit 3"));
    assert_stopped(&watch_failure(&mut child).await, "exit status: 3");
}

#[tokio::test]
async fn child_exit_before_its_report_names_the_status() {
    let mut child = mount_child("echo 'cannot mount' >&2; exit 2");
    assert_stopped(&watch_failure(&mut child).await, "exit status: 2");
}

#[tokio::test]
async fn mismatched_report_is_kept_beside_the_exit_status() {
    let mut child = mount_child("echo \"$REPORT\" | sed s/seq=7/seq=8/ >&2; echo more >&2; exit 6");
    // The exit is known first, so only the final read can check the report.
    child.wait().await.unwrap();
    assert_eq!(
        watch_failure(&mut child).await,
        "mount process ended: exit status: 6 (mount reported a different volume, sequence, or signed root)"
    );
}

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "stop while the supervisor waits for a real child"
)]
async fn failure_is_kept_when_stopped_during_the_wait_for_the_exit() {
    let mut child = mount_child("echo \"$REPORT\" >&2; exec sleep 40");
    let failing = tokio::sync::Notify::new();
    let error = watch_until(
        async {
            failing.notified().await;
            sleep(REPORT_GRACE / 4).await;
        },
        &mut child,
        async |_| {
            failing.notify_one();
            Err(io::Error::other("tree rejected"))
        },
        || Ok(()),
    )
    .await;
    assert_eq!(error, "tree rejected");
}

#[tokio::test]
async fn view_is_withdrawn_before_the_wait_for_the_exit() {
    let mut child = mount_child("echo \"$REPORT\" >&2; exec sleep 40");
    let group = child.group;
    let error = watch_until(
        pending(),
        &mut child,
        async |_| Err(io::Error::other("tree rejected")),
        || killpg(group, Signal::SIGKILL).map_err(io::Error::other),
    )
    .await;
    assert_eq!(
        error,
        "mount process ended: signal: 9 (SIGKILL) (tree rejected)"
    );
}

#[tokio::test]
async fn child_exit_is_noticed_while_another_process_holds_its_pipe() {
    for before in ["", "echo \"$REPORT\" >&2; "] {
        let mut child = mount_child(&format!("{before}sleep 40 & exit 4"));
        assert_stopped(&watch_failure(&mut child).await, "exit status: 4");
    }
}

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "give a real child's closed pipe time to be noticed"
)]
async fn closed_report_pipe_stops_startup_at_once() {
    let mut child = mount_child("echo \"$REPORT\" >&2; exec 2>&-; exec sleep 40");
    let pipe = format!("/proc/{}/fd/2", child.id().unwrap());
    let mut finished = false;
    let error = watch_startup(&mut child, async |_| {
        while fs::symlink_metadata(&pipe).is_ok() {
            sleep(Duration::from_millis(5)).await;
        }
        // Shorter than the grace period in which the exit is still awaited.
        sleep(REPORT_GRACE / 4).await;
        finished = true;
        Ok(())
    })
    .await;
    assert!(!finished, "startup went on after the pipe closed");
    assert_eq!(error, "mount closed its report pipe");
}

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "poll the state of a real child without an await"
)]
async fn startup_failure_of_an_exited_child_keeps_the_status() {
    let mut child = mount_child("echo \"$REPORT\" >&2; exec sleep 40");
    let error = watch_startup(&mut child, async |child| {
        check_running(child)?;
        child.borrow_mut().start_kill()?;
        let stat = format!("/proc/{}/stat", child.borrow().id().unwrap());
        // Without an await, the supervisor cannot notice the exit first. The
        // timeout around it cannot fire either, so the loop has its own end.
        for _ in 0..2000 {
            if fs::read_to_string(&stat)?.contains(") Z ") {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(check_running(child).is_err());
        Err(io::Error::other("tree rejected"))
    })
    .await;
    assert_eq!(
        error,
        "mount process ended: signal: 9 (SIGKILL) (tree rejected)"
    );
}

/// Runs itself again to read what the supervisor writes to its error output.
#[tokio::test]
async fn last_lines_of_an_exited_child_are_forwarded() {
    if std::env::var_os(REPORT_ONLY).is_some() {
        // The last line has no end, and `sleep` keeps the pipe open.
        let mut child = mount_child(
            "echo \"$REPORT\" >&2; printf 'not \\377 text\\ncannot mount: reason' >&2; sleep 40 & exit 5",
        );
        // Once the exit is known, only the final read can forward the lines.
        child.wait().await.unwrap();
        watch_failure(&mut child).await;
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "service::tests::last_lines_of_an_exited_child_are_forwarded",
            "--nocapture",
        ])
        .env(REPORT_ONLY, "1")
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    for line in [&b"not \xff text\n"[..], b"cannot mount: reason\n"] {
        assert!(
            output.stderr.windows(line.len()).any(|part| part == line),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn an_argument_that_is_not_text_is_not_called_a_release_id() {
    use std::os::unix::ffi::OsStrExt as _;

    let error = text(std::ffi::OsStr::from_bytes(b"dists/\xff")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), "expected a text argument");
}
