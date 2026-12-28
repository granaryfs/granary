// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! `gran status` over real mounts, real records and real control sockets.

use super::*;
use crate::attach::status::{Mount, Reason, Selection, State, mounts};
use std::time::{Duration, Instant};

/// How long the command may take, whatever the mounts do.
const COMMAND: Duration = Duration::from_secs(5);

/// Runs the look of the command and checks the time it takes.
#[track_caller]
fn look(selection: &Selection) -> Vec<Mount> {
    let started = Instant::now();
    let found = mounts(selection, process_credentials().euid).unwrap();
    assert!(started.elapsed() < COMMAND, "{:?}", started.elapsed());
    found
}

/// The states at one path, the lowest mount first.
#[track_caller]
fn states_at(path: &Path) -> Vec<State> {
    look(&Selection::Path(path.to_owned()))
        .into_iter()
        .map(|mount| mount.state)
        .collect()
}

#[track_caller]
pub(super) fn state_at(path: &Path) -> State {
    let mut states = states_at(path);
    assert_eq!(states.len(), 1, "{states:?}");
    states.remove(0)
}

/// Waits until `done` holds, for something that another thread or process does.
#[track_caller]
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < HANG, "waited too long: {what}");
        pause(Duration::from_millis(5));
    }
}

/// A FUSE mount whose server never answers, not even the first request of the
/// kernel. Whatever touches it hangs.
struct SilentMount {
    /// Removed before the connection of `_server` ends.
    _mounted: MountedChild,
    _server: std::fs::File,
}

impl SilentMount {
    #[track_caller]
    fn new(target: &Path, source: &str, mark: Option<u32>) -> Self {
        let server = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .unwrap();
        let mark = mark.map_or_else(String::new, |mark| format!(",max_read={mark}"));
        let options = format!("ro,nosuid,nodev,fd=0,rootmode=40000,user_id=0,group_id=0{mark}");
        let status = std::process::Command::new("mount")
            .args(["-i", "-t", "fuse", "-o", &options, source])
            .arg(target)
            .stdin(server.try_clone().unwrap())
            .status()
            .unwrap();
        assert!(status.success());
        Self {
            _mounted: MountedChild {
                child: None,
                target: target.to_owned(),
            },
            _server: server,
        }
    }
}

/// In a daemon under test: starts a program as soon as the file that the
/// environment names appears, and writes down its process ID.
#[cfg(not(feature = "conformance-breakage"))]
pub(super) fn start_helper_later() {
    let Some(asked) = std::env::var_os(HELPER_ASKED).map(PathBuf::from) else {
        return;
    };
    std::thread::spawn(move || {
        wait_until("the test asks for a helper", || asked.exists());
        let mut helper = std::process::Command::new("sleep")
            .arg("300")
            .spawn()
            .unwrap();
        let written = asked.with_extension("new");
        std::fs::write(&written, helper.id().to_string()).unwrap();
        std::fs::rename(written, asked.with_extension("pid")).unwrap();
        let _ = helper.wait();
    });
}
#[cfg(not(feature = "conformance-breakage"))]
const HELPER_ASKED: &str = "GRANARY_TEST_STATUS_HELPER";

/// The soft and the hard limit of open files of this process.
#[cfg(not(feature = "conformance-breakage"))]
fn open_file_limits() -> (u64, u64) {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))
        .unwrap();
    let mut numbers = line
        .split_whitespace()
        .map(|word| word.parse().unwrap_or(u64::MAX));
    (numbers.next().unwrap(), numbers.next().unwrap())
}

/// Clients of a socket, and the soft limit of open files that this process had
/// before them. The limit goes back when they are closed.
#[cfg(not(feature = "conformance-breakage"))]
struct Waiting {
    clients: Vec<tokio::net::UnixStream>,
    limit: u64,
}

#[cfg(not(feature = "conformance-breakage"))]
impl Waiting {
    /// Sets the soft limit of open files of this process.
    fn limit_files(limit: u64) {
        let process = std::fs::read_link("/proc/self").unwrap();
        let files = format!("--nofile={limit}:");
        let args = [OsStr::new("--pid"), process.as_os_str(), files.as_ref()];
        run_mount_tool("prlimit", &args);
    }
}

#[cfg(not(feature = "conformance-breakage"))]
impl Drop for Waiting {
    fn drop(&mut self) {
        self.clients.clear();
        Self::limit_files(self.limit);
    }
}

/// Connects until the socket takes no more clients.
#[cfg(not(feature = "conformance-breakage"))]
fn fill_queue(runtime: &tokio::runtime::Runtime, socket: &Path) -> Waiting {
    // Each client is an open file, and the usual limit for them is lower than
    // the longest queue.
    let longest: u64 = std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let needed = longest + 1_024;
    let (soft, hard) = open_file_limits();
    assert!(
        hard >= needed,
        "this test needs {needed} open files, and the hard limit is {hard}: raise it with ulimit \
         -Hn, or lower net.core.somaxconn"
    );
    Waiting::limit_files(needed.max(soft));
    let mut waiting = Waiting {
        clients: Vec::new(),
        limit: soft,
    };
    loop {
        match runtime.block_on(tokio::net::UnixStream::connect(socket)) {
            Ok(client) => waiting.clients.push(client),
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
                return waiting;
            }
        }
    }
}

/// Only an answer makes a mount "working", and only the end of its process makes
/// it "process gone".
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_status_follows_one_mount() {
    use std::os::unix::ffi::OsStrExt as _;
    if !require_root("daemon_linux_status_follows_one_mount") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    std::fs::create_dir(&target).unwrap();
    let files = ControlFiles::new(&target, 0);
    let asked = scratch.0.join("helper");
    let mut command = configured_mount_command(&scratch.0, "docs", 1);
    command.env(HELPER_ASKED, &asked);
    let begun = WallClock.now().secs;
    let mut mounted = spawn_configured_mount(command, target.clone(), 0);

    let State::Working(mode, status) = state_at(&target) else {
        panic!("it does not answer");
    };
    assert_eq!(mode, granary_core::mount_control::Mode::ReadOnly);
    assert!((begun..=WallClock.now().secs).contains(&status.started));
    assert_eq!(status.volume, "example.com/docs");
    assert_eq!(status.server.as_ref(), Some(&server.endpoint));
    assert_eq!(status.pins, [server.pin]);
    assert!(status.publisher_key.is_some());
    assert_eq!(status.version, Some(1));
    assert_eq!(
        (status.read_failure, status.unreachable_since),
        (None, None)
    );
    let cache = status.cache.unwrap();
    assert!(cache.used_bytes.is_some());
    assert_eq!(
        OsStr::from_bytes(&cache.path),
        scratch.0.join("cache/example.com/docs")
    );
    let named = look(&Selection::Name("example.com/docs".to_owned()));
    let here = named.iter().find(|mount| mount.path == target).unwrap();
    assert_eq!(
        (here.name.as_deref(), here.owner),
        (Some("example.com/docs"), Some(0))
    );

    assert_eq!(std::fs::read(target.join("release")).unwrap(), b"manual");
    let State::Working(_, read) = state_at(&target) else {
        panic!("it does not answer");
    };
    // A disk with little free space keeps nothing in the cache.
    assert!(read.cache.unwrap().used_bytes >= cache.used_bytes);

    let pid = mounted.child.as_ref().unwrap().0.id();
    send_signal("STOP", pid);
    assert_eq!(state_at(&target), State::NotAnswering);
    // The clients that wait already fill the queue of the socket.
    let waiting = fill_queue(&runtime, &files.0[1]);
    assert!(!waiting.clients.is_empty());
    let started = Instant::now();
    assert_eq!(state_at(&target), State::NotAnswering);
    assert!(started.elapsed() < control::HANDSHAKE_BOUND, "it waited");
    send_signal("CONT", pid);
    let limit = waiting.limit;
    drop(waiting);
    assert_eq!(open_file_limits().0, limit);
    wait_until("it answers again", || {
        matches!(state_at(&target), State::Working(..))
    });

    // A program that the process started outlives it and holds no lock.
    std::fs::write(&asked, b"").unwrap();
    let known = asked.with_extension("pid");
    wait_until("the helper runs", || known.exists());
    let helper = std::fs::read_to_string(known).unwrap();
    kill_server(&mut mounted);
    let state = state_at(&target);
    let alive = std::fs::read_to_string(format!("/proc/{helper}/comm")).unwrap();
    send_signal("KILL", helper.parse().unwrap());
    assert_eq!(alive.trim(), "sleep");
    assert_eq!(state, State::ProcessGone { removable: true });

    // Another mount on top, with the same name and without our record.
    let covering = SilentMount::new(&target, "example.com/docs", Some(0x4000_0001));
    assert_eq!(
        states_at(&target),
        [
            State::Unknown(Reason::Covered),
            State::Unknown(Reason::NotRecorded)
        ]
    );
    drop(covering);
    assert_eq!(state_at(&target), State::ProcessGone { removable: true });
    let stderr = umount_ending_with_1(umount_as(0, &target));
    assert!(stderr.contains(DETACHED_WITHOUT_OUTCOME), "{stderr}");
    assert_eq!(states_at(&target), []);
}

/// A read that needs the server shows whether it can be reached.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_status_shows_a_failed_read() {
    use granary_core::mount_control::ReadFailureCode;
    if !require_root("daemon_linux_status_shows_a_failed_read") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let _files = ControlFiles::new(&scratch.0.join("docs"), 0);
    let mounted = start_configured_mount(&scratch.0, "docs", 1);
    drop(server);
    drop(runtime);
    let begun = WallClock.now().secs;
    std::fs::read(mounted.target.join("release")).unwrap_err();
    let State::Working(_, status) = state_at(&mounted.target) else {
        panic!("it does not answer");
    };
    let failure = status.read_failure.unwrap();
    assert_eq!(failure.code, ReadFailureCode::Unreachable);
    assert!((begun..=WallClock.now().secs).contains(&failure.at));
}

/// Before the mount process is ready, and after it has lost its control service,
/// it still runs. Neither may look dead or silent.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_status_knows_starting_and_closing() {
    if !require_root("daemon_linux_status_knows_starting_and_closing") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    std::fs::create_dir(&target).unwrap();
    let files = ControlFiles::new(&target, 0);
    let [reached, breaks] = ["reached", "breaks"].map(|name| scratch.0.join(name));
    let mut command = configured_mount_command(&scratch.0, "docs", 1);
    command
        .env(RECORD_BARRIER, &reached)
        .env(CONTROL_BREAKS, &breaks);
    let mut mounted = MountedChild {
        child: Some(OwnedChild(command.spawn().unwrap())),
        target: target.clone(),
    };
    wait_owner_ready(mounted.child.as_mut().unwrap(), &reached);
    assert_eq!(state_at(&target), State::Unknown(Reason::Starting));
    std::fs::write(reached.with_extension("go"), b"").unwrap();
    wait_configured_mount_ready(&mut mounted, 0);
    assert!(matches!(state_at(&target), State::Working(..)));

    std::fs::write(&breaks, b"").unwrap();
    wait_until("the control service ends", || !files.0[1].exists());
    assert_eq!(state_at(&target), State::Unknown(Reason::Closing));

    // It runs. A socket that nobody reads could still be its own, and another
    // file with that name is none.
    std::fs::write(&files.0[1], b"").unwrap();
    assert_eq!(state_at(&target), State::Unknown(Reason::Closing));
    std::fs::remove_file(&files.0[1]).unwrap();
    let folder = std::fs::File::open(files.0[1].parent().unwrap()).unwrap();
    let short = control::alias(&folder, files.0[1].file_name().unwrap());
    drop(std::os::unix::net::UnixListener::bind(short).unwrap());
    assert_eq!(state_at(&target), State::NotAnswering);
    std::fs::remove_file(&files.0[1]).unwrap();

    // Records that say nothing about this mount.
    let record = &files.0[2];
    let saved = std::fs::read(record).unwrap();
    let text = String::from_utf8(saved.clone()).unwrap();
    for (changed, reason) in [
        (
            text.replace("granary-mount-v2", "granary-mount-v1"),
            Reason::OtherRecordForm,
        ),
        (text.replace("\nboot=", "\nboot=0"), Reason::NotRecorded),
    ] {
        std::fs::write(record, changed).unwrap();
        assert_eq!(state_at(&target), State::Unknown(reason));
    }
    std::fs::remove_file(record).unwrap();
    assert_eq!(state_at(&target), State::Unknown(Reason::NoRecord));
}

/// A shutdown can take long, because the last publication can. The mount is still
/// there then and does not count as working any more.
#[test]
fn daemon_linux_status_sees_a_shutdown_that_is_held() {
    if !require_root("daemon_linux_status_sees_a_shutdown_that_is_held") {
        return;
    }
    let mut cases = 0;
    for by_signal in [false, true] {
        let files;
        let daemon = Daemon::start(committed(), false, Duration::ZERO, None);
        files = ControlFiles::new(&daemon.mountpoint, 0);
        wait_until("it serves", || {
            matches!(
                states_at(&daemon.mountpoint).first(),
                Some(State::Working(..))
            )
        });
        let stop = daemon.stop.as_ref().unwrap();
        let (release, held) = std::sync::mpsc::channel();
        *stop.held.lock().unwrap() = Some(held);
        let umount = || cmd_umount_linux(&daemon.mountpoint, 0);
        std::thread::scope(|threads| {
            // A failed check drops it here, and that lets the shutdown go on.
            let release = release;
            let first = (!by_signal).then(|| threads.spawn(umount));
            if by_signal {
                daemon.signals.send(Exit::Signal("SIGTERM")).unwrap();
            }
            wait_until("the shutdown starts", || {
                stop.began.load(Ordering::SeqCst) == 1
            });
            assert!(files.0[1].exists());
            assert_eq!(
                state_at(&daemon.mountpoint),
                State::Unknown(Reason::Closing)
            );
            // It still accepts another request to stop, and answers both.
            let second = threads.spawn(umount);
            pause(Duration::from_millis(50));
            assert_eq!(
                state_at(&daemon.mountpoint),
                State::Unknown(Reason::Closing)
            );
            release.send(()).unwrap();
            for umount in first.into_iter().chain([second]) {
                assert_eq!(umount.join().unwrap(), MountOutcome::Clean);
            }
        });
        assert_eq!(daemon.exited(), MountOutcome::Clean);
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// The kernel can end a mount by itself. The backend then shuts down without the
/// coordinator, and a folder that somebody holds keeps the mount listed.
#[test]
fn daemon_linux_status_sees_a_mount_that_the_kernel_ended() {
    if !require_root("daemon_linux_status_sees_a_mount_that_the_kernel_ended") {
        return;
    }
    let files;
    let scratch = crate::tests::ScratchDir::new();
    let gate = scratch.0.clone();
    let daemon = Daemon::start_fake(
        committed(),
        true,
        Duration::ZERO,
        scratch,
        None,
        None,
        Some(gate.clone()),
    );
    files = ControlFiles::new(&daemon.mountpoint, 0);
    wait_until("it serves", || {
        matches!(
            states_at(&daemon.mountpoint).first(),
            Some(State::Working(..))
        )
    });
    let holder = daemon.open_root();
    std::fs::write(daemon.connection().join("abort"), b"1").unwrap();
    wait_until("the shutdown starts", || gate.join("closing").exists());
    // The backend sent its message before the shutdown started. The coordinator
    // can receive it later.
    wait_until("the mount says so", || {
        state_at(&daemon.mountpoint) == State::Unknown(Reason::Closing)
    });
    assert!(files.0[1].exists() && daemon.listed());
    std::fs::write(gate.join("close.go"), b"").unwrap();
    assert_eq!(daemon.exited(), MountOutcome::RuntimeFailure);
    drop(holder);
    let _ = granary_fuse::detach_unmount(&daemon.mountpoint);
}

/// A read-only mount has nothing to publish, but its unmount can hang.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_status_sees_an_unmount_that_hangs() {
    if !require_root("daemon_linux_status_sees_an_unmount_that_hangs") {
        return;
    }
    let mut row = HelperRow::start("signals-read-only", "unmount", "hang", Some(3600));
    let child = row.child.child.as_mut().unwrap();
    wait_owner_ready(child, &row.scratch.0.join("daemon/ready"));
    let target = row.child.target.clone();
    let answer = json_as(HelperRow::UID, &target, 0);
    assert!(answer.contains("\"state\":\"working\""), "{answer}");
    row.signal_at("daemon/ready", "TERM");
    let child = row.child.child.as_mut().unwrap();
    wait_owner_ready(child, &row.scratch.0.join("helper.hangs"));
    let answer = json_as(HelperRow::UID, &target, 0);
    assert!(answer.contains("\"reason\":\"closing\""), "{answer}");
    std::fs::write(row.scratch.0.join("helper.go"), b"").unwrap();
    let status = row.end();
    assert!(status.success(), "{status}");
}

/// Neither the text nor the JSON holds a secret or the place of one.
#[test]
fn daemon_linux_status_tells_no_secret() {
    if !require_root("daemon_linux_status_tells_no_secret") {
        return;
    }
    let files;
    let daemon = Daemon::start(committed(), false, Duration::ZERO, None);
    files = ControlFiles::new(&daemon.mountpoint, 0);
    wait_until("it serves", || files.0[2].exists());
    wait_until("it answers", || {
        matches!(state_at(&daemon.mountpoint), State::Working(..))
    });
    let mut cases = 0;
    for (form, server) in [
        ("text", "server: https://granary.example/base\n"),
        ("--json", "\"server\":\"https://granary.example/base\""),
    ] {
        let output = test_command()
            .args([
                "--ignored",
                "--exact",
                "attach::tests::daemon_linux::gran_status::daemon_linux_status_child",
                "--nocapture",
            ])
            .env("GRANARY_TEST_STATUS_ARGS", &daemon.mountpoint)
            .env("GRANARY_TEST_STATUS_FORM", form)
            .env("GRANARY_TEST_STATUS_EXIT", "0")
            .output()
            .unwrap();
        assert!(output.status.success());
        let shown = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert!(shown.contains(server), "{shown}");
        assert!(shown.contains("/var/cache/tools"), "{shown}");
        assert!(!shown.contains("SECRET"), "{shown}");
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// The folder with the control files can itself be on a mount that hangs.
#[test]
fn daemon_linux_status_does_not_open_a_runtime_folder_that_can_hang() {
    // No other test uses this user, and no system has it.
    const USER: u32 = 3_999_999_999;
    if !require_root("daemon_linux_status_does_not_open_a_runtime_folder_that_can_hang") {
        return;
    }
    let scratch = MountScratchDir::new();
    let target = scratch.0.join("mnt");
    std::fs::create_dir(&target).unwrap();
    let runtime = UserRuntime::new(USER);
    let _mount = SilentMount::new(&target, "gran", Some(0x4000_0001));
    let _covers = SilentMount::new(&runtime.path, "other", None);
    let found = crate::tests::within_deadline("the look at the mounts", move || {
        crate::attach::status::mounts_with(&Selection::Path(target), USER, || {
            // As if this user had mounted it.
            let table = String::from_utf8(mount_table::read_mountinfo()?).unwrap();
            Ok(table
                .replace("user_id=0", &format!("user_id={USER}"))
                .into_bytes())
        })
        .unwrap()
    });
    let states: Vec<_> = found.into_iter().map(|mount| mount.state).collect();
    assert_eq!(states, [State::Unknown(Reason::RuntimeFolder)]);
}

/// The version of `gran` before this one wrote another first line. Its dead
/// mounts can still be removed, and only with exactly its text.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_umount_removes_a_dead_mount_of_the_version_before() {
    if !require_root("daemon_linux_umount_removes_a_dead_mount_of_the_version_before") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    let files = ControlFiles::new(&target, 0);
    let [lock, _, record] = &files.0;
    let mut mounted = start_configured_mount(&scratch.0, "docs", 1);
    let text = std::fs::read_to_string(record).unwrap();
    // That version compares the whole text, so it refuses this one.
    let earlier = text.replacen("granary-mount-v2\n", "granary-mount-v1\n", 1);
    assert_ne!(earlier, text);
    std::fs::write(record, &earlier).unwrap();
    assert_umount_refuses_while_locked(lock, &target, &mut mounted);
    assert_eq!(state_at(&target), State::Unknown(Reason::OtherRecordForm));

    for wrong in [
        earlier.replace("\nmark=", "\nmark=1"),
        earlier.replace("mount-v1", "mount-v0"),
        earlier.clone() + "\n",
    ] {
        std::fs::write(record, wrong).unwrap();
        assert_umount_refuses(
            0,
            &target,
            "this mount is not the one that gran mount recorded",
        );
    }
    std::fs::write(record, &earlier).unwrap();
    let stderr = umount_ending_with_1(umount_as(0, &target));
    assert!(stderr.contains(DETACHED_WITHOUT_OUTCOME), "{stderr}");
    assert!(rows_at(&target).is_empty() && !record.exists());
}

/// Kills the process of the mount. Until its lock is free, nothing removes the
/// mount.
#[cfg(not(feature = "conformance-breakage"))]
#[track_caller]
fn assert_umount_refuses_while_locked(lock: &Path, target: &Path, mounted: &mut MountedChild) {
    kill_server(mounted);
    let held = std::fs::File::open(lock).unwrap();
    held.lock().unwrap();
    assert_umount_refuses(
        0,
        target,
        "the serving process still runs but does not answer",
    );
}

/// Another mount at the same path takes the place while the command is asking.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_status_sees_a_replaced_mount() {
    if !require_root("daemon_linux_status_sees_a_replaced_mount") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    std::fs::create_dir(&target).unwrap();
    let _files = ControlFiles::new(&target, 0);
    let start = || {
        spawn_configured_mount(
            configured_mount_command(&scratch.0, "docs", 1),
            target.clone(),
            0,
        )
    };
    let mut current = Some(start());
    let mut looks = 0;
    let found = crate::attach::status::mounts_with(&Selection::Path(target.clone()), 0, || {
        looks += 1;
        if looks == 2 {
            drop(current.take());
            current = Some(start());
        }
        mount_table::read_mountinfo()
    })
    .unwrap();
    let states: Vec<_> = found.into_iter().map(|mount| mount.state).collect();
    assert_eq!(states, [State::Unknown(Reason::Changed)]);
    assert!(matches!(state_at(&target), State::Working(..)));
}

/// In a process of the user who asks: prints what the command prints.
#[test]
#[ignore = "child of the tests that ask as another user"]
fn daemon_linux_status_child() {
    let args: Vec<OsString> = std::env::var_os("GRANARY_TEST_STATUS_ARGS")
        .into_iter()
        .chain(
            (std::env::var_os("GRANARY_TEST_STATUS_FORM") != Some(osstr("text")))
                .then(|| osstr("--json")),
        )
        .collect();
    let expected: u8 = std::env::var("GRANARY_TEST_STATUS_EXIT")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        crate::command::status::invoke(&args, None),
        ExitCode::from(expected)
    );
}

/// The answer of `gran status <path> --json` for this user.
#[cfg(not(feature = "conformance-breakage"))]
#[track_caller]
pub(super) fn json_as(user: u32, path: &Path, exit: u8) -> String {
    let output = test_command()
        .args([
            "--ignored",
            "--exact",
            "attach::tests::daemon_linux::gran_status::daemon_linux_status_child",
            "--nocapture",
        ])
        .uid(user)
        .gid(user)
        .env("GRANARY_TEST_STATUS_ARGS", path)
        .env("GRANARY_TEST_STATUS_EXIT", exit.to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}");
    let answer = stdout
        .lines()
        .find(|line| line.starts_with("{\"schema_version\":1,"));
    answer.unwrap().to_owned()
}

/// Nobody asks for the mount of another user or reads its record, and root is no
/// exception.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_status_leaves_mounts_of_others_alone() {
    // fusermount wants a user name. Every system has one for this ID, and no
    // other test uses it at the same time.
    const OWNER: u32 = 2;
    if !require_root("daemon_linux_status_leaves_mounts_of_others_alone") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    let target = scratch.0.join("docs");
    for owned in [&target, &scratch.0.join("cache")] {
        std::fs::create_dir(owned).unwrap();
        std::os::unix::fs::chown(owned, Some(OWNER), Some(OWNER)).unwrap();
    }
    let _runtime = UserRuntime::new(OWNER);
    let files = ControlFiles::new(&target, OWNER);
    let mut command = configured_mount_command(&scratch.0, "docs", 1);
    command
        .uid(OWNER)
        .gid(OWNER)
        .env("HOME", scratch.0.join("cache"));
    let mut theirs = spawn_configured_mount(command, target.clone(), OWNER);
    let unknown = "\"owner\":2,\"state\":\"unknown\",\"reason\":\"other-user\",\
                   \"problem\":false,\"next_command\":null";
    let working = "\"owner\":2,\"state\":\"working\",\"reason\":null,\"problem\":false";
    let gone = "\"owner\":2,\"state\":\"process-gone\",\"reason\":\"process-ended\",\
                \"problem\":true,\"next_command\":\"gran umount ";
    let shows = |user, exit, expected: &str| {
        let answer = json_as(user, &target, exit);
        assert!(answer.contains(expected), "{user}: {answer}");
    };
    shows(OWNER, 0, working);
    shows(0, 0, unknown);
    kill_server(&mut theirs);
    shows(OWNER, 1, gone);
    shows(0, 0, unknown);
    // Root does not even connect.
    let socket = &files.0[1];
    std::fs::remove_file(socket).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::chown(socket, Some(OWNER), Some(OWNER)).unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(state_at(&target), State::Unknown(Reason::OtherUser));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    // The mount of root, seen by the other user.
    std::fs::set_permissions(
        scratch.0.join("cache"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let ours = scratch.0.join("ours");
    std::fs::create_dir(&ours).unwrap();
    let _files = ControlFiles::new(&ours, 0);
    let _silent = SilentMount::new(&ours, "gran", Some(0x4000_0001));
    let answer = json_as(OWNER, &ours, 0);
    assert!(
        answer.contains("\"owner\":0,\"state\":\"unknown\",\"reason\":\"other-user\""),
        "{answer}"
    );
    let answer = json_as(0, &ours, 0);
    assert!(answer.contains("\"reason\":\"no-record\""), "{answer}");
}

/// Fifty mounts at once, ten of them without an answer. Those have a record and
/// a held lock, so all of them must be found within one limit.
#[test]
fn daemon_linux_status_of_fifty_mounts() {
    if !require_root("daemon_linux_status_of_fifty_mounts") {
        return;
    }
    // Dropped after the mounts, which can still write their files.
    let mut files = Vec::new();
    let daemons: Vec<_> = (0..40)
        .map(|_| Daemon::start(committed(), false, Duration::ZERO, None))
        .collect();
    files.extend(
        daemons
            .iter()
            .map(|daemon| ControlFiles::new(&daemon.mountpoint, 0)),
    );
    let scratch = MountScratchDir::new();
    let silent: Vec<_> = (0..10)
        .map(|index| {
            let target = scratch.0.join(index.to_string());
            std::fs::create_dir(&target).unwrap();
            let mount = SilentMount::new(&target, "gran", Some(0x4000_0001 + index));
            let paths = ControlFiles::new(&target, 0);
            let record = save_record(&target);
            // Nobody accepts a client here.
            let listener = std::os::unix::net::UnixListener::bind(&paths.0[1]).unwrap();
            std::fs::set_permissions(&paths.0[1], std::fs::Permissions::from_mode(0o600)).unwrap();
            files.push(paths);
            (target, mount, record, listener)
        })
        .collect();
    let ours = |path: &Path| {
        path.starts_with(&scratch.0) || daemons.iter().any(|daemon| daemon.mountpoint == path)
    };
    let mut found = Vec::new();
    wait_until("all daemons serve", || {
        found = look(&Selection::All);
        found.retain(|mount| ours(&mount.path));
        !found
            .iter()
            .any(|mount| matches!(mount.state, State::Unknown(_)))
    });
    assert_eq!(found.len(), 50);
    for mount in &found {
        let expected = !silent.iter().any(|(target, ..)| *target == mount.path);
        assert_eq!(matches!(mount.state, State::Working(..)), expected);
        assert_eq!(mount.state == State::NotAnswering, !expected);
    }
}

/// A mount that never answers hangs every program that touches it, so a look at
/// the path would never end.
#[test]
fn daemon_linux_status_never_touches_a_mountpoint() {
    if !require_root("daemon_linux_status_never_touches_a_mountpoint") {
        return;
    }
    let scratch = MountScratchDir::new();
    let target = scratch.0.join("mnt");
    std::fs::create_dir(&target).unwrap();
    let mut cases = 0;
    for (source, mark, reason) in [
        ("gran", None, Reason::NotRecorded),
        ("gran", Some(0x4000_0001), Reason::NoRecord),
        ("example.com/tools", None, Reason::NotRecorded),
        ("example.com/tools", Some(0x4000_0001), Reason::NoRecord),
    ] {
        let _silent = SilentMount::new(&target, source, mark);
        for selection in [
            Selection::All,
            Selection::Path(target.clone()),
            Selection::Name(source.to_owned()),
        ] {
            let shown = format!("{selection:?}");
            let found = crate::tests::within_deadline(&shown, move || look(&selection));
            let here = found.into_iter().find(|mount| mount.path == target);
            assert_eq!(here.unwrap().state, State::Unknown(reason), "{shown}");
        }
        cases += 1;
    }
    assert_eq!(cases, 4);
    // Ones that only look alike.
    let _silent = SilentMount::new(&target, "host:/tools", Some(0x4000_0001));
    let found = crate::tests::within_deadline("the look", move || states_at(&target));
    assert_eq!(found, []);
}

/// `gran umount` takes a dead mount that was not mounted by name too, and the
/// command to do so is shown only for one that it takes.
#[test]
fn daemon_linux_status_of_a_dead_mount_without_a_name() {
    if !require_root("daemon_linux_status_of_a_dead_mount_without_a_name") {
        return;
    }
    let scratch = MountScratchDir::new();
    let _silent = SilentMount::new(&scratch.0, "gran", Some(0x4000_0001));
    // It covers the directory, so the files are named by the resolved path.
    let _files = ControlFiles::new(&scratch.0, 0);
    let record = save_record(&scratch.0);
    assert_eq!(state_at(&scratch.0), State::Unknown(Reason::Closing));
    drop(record);
    assert_eq!(state_at(&scratch.0), State::ProcessGone { removable: true });
    assert_eq!(
        cmd_umount_linux(&scratch.0, 0),
        MountOutcome::RuntimeFailure,
        "nobody can report the result"
    );
    assert_eq!(states_at(&scratch.0), []);
}

/// Saves the record of the mount at `target`, as its process does. The process
/// lives as long as the returned file is open.
#[track_caller]
fn save_record(target: &Path) -> std::fs::File {
    let text = mount_table::mount_record(target, &mount_table::boot_id().unwrap())
        .unwrap()
        .unwrap()
        .text;
    control::MountRecordFile::open_for(0, mount_table::mount_namespace().unwrap(), target)
        .unwrap()
        .write(&text)
        .unwrap()
}

/// Sets a flag at the end of its scope, also after a panic.
struct SetOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Two commands look all the time while mounts start and end. Neither disturbs a
/// mount or the other, and a mount with a live process never looks dead.
#[test]
fn daemon_linux_status_disturbs_nobody() {
    use std::sync::atomic::AtomicBool;
    if !require_root("daemon_linux_status_disturbs_nobody") {
        return;
    }
    let scratch = MountScratchDir::new();
    let mountpoint = scratch.0.join("mnt");
    let _files = ControlFiles::new(&mountpoint, 0);
    let ended = AtomicBool::new(false);
    let seen = std::thread::scope(|threads| {
        // The watchers end after a failed check too, so that it is shown.
        let end = SetOnDrop(&ended);
        let watchers = [(); 2].map(|()| {
            threads.spawn(|| {
                let (mut working, mut wrong) = (0, Vec::new());
                while !ended.load(Ordering::SeqCst) {
                    for state in states_at(&mountpoint) {
                        match state {
                            State::Working(..) => working += 1,
                            State::Unknown(_) => (),
                            state => wrong.push(state),
                        }
                    }
                }
                (working, wrong)
            })
        });
        for _ in 0..10 {
            let daemon = Daemon::start(
                committed(),
                false,
                Duration::ZERO,
                Some(crate::tests::ScratchDir(scratch.0.clone())),
            );
            wait_until("it serves", || {
                matches!(states_at(&mountpoint).first(), Some(State::Working(..)))
            });
            assert_eq!(cmd_umount_linux(&mountpoint, 0), MountOutcome::Clean);
            assert_eq!(daemon.exited(), MountOutcome::Clean);
            assert!(!scratch.0.join("mnt/none").exists());
        }
        drop(end);
        watchers.map(|watcher| watcher.join().unwrap())
    });
    for (working, wrong) in seen {
        assert!(working > 0);
        assert_eq!(wrong, []);
    }
}

/// Clients that say nothing, or only half a question, do not hold up
/// `gran umount`.
#[test]
fn daemon_linux_umount_does_not_wait_for_questions() {
    use std::io::Write as _;
    if !require_root("daemon_linux_umount_does_not_wait_for_questions") {
        return;
    }
    let files;
    let daemon = Daemon::start(committed(), false, Duration::ZERO, None);
    files = ControlFiles::new(&daemon.mountpoint, 0);
    wait_until("it serves", || {
        matches!(state_at(&daemon.mountpoint), State::Working(..))
    });
    let connect = || std::os::unix::net::UnixStream::connect(&files.0[1]).unwrap();
    let _silent = connect();
    let mut slow = connect();
    slow.write_all(&[0, 0]).unwrap();
    let started = Instant::now();
    assert_eq!(cmd_umount_linux(&daemon.mountpoint, 0), MountOutcome::Clean);
    assert!(started.elapsed() < control::HANDSHAKE_BOUND);
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

/// The limit of `gran umount` is for the answers of the mount. The look at the
/// runtime folder before that has none, and does not use it up.
#[test]
fn daemon_linux_umount_waits_for_answers_only() {
    if !require_root("daemon_linux_umount_waits_for_answers_only") {
        return;
    }
    let files;
    let daemon = Daemon::start(committed(), false, Duration::ZERO, None);
    files = ControlFiles::new(&daemon.mountpoint, 0);
    wait_until("it serves", || files.0[2].exists());
    wait_until("it answers", || {
        matches!(state_at(&daemon.mountpoint), State::Working(..))
    });
    control::slow_down_socket_search(control::HANDSHAKE_BOUND + Duration::from_millis(100));
    assert_eq!(cmd_umount_linux(&daemon.mountpoint, 0), MountOutcome::Clean);
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

/// A writable mount shows the version that it serves, also after its own commit.
#[cfg(feature = "overlay-fault-tests")]
#[test]
fn daemon_linux_status_shows_the_version_of_a_writable_mount() {
    use granary_core::mount_control::Mode;
    use std::io::Write as _;
    if !require_root("daemon_linux_status_shows_the_version_of_a_writable_mount") {
        return;
    }
    let files;
    let daemon = Daemon::start_engine(
        granary_client::SyncProfile::Published,
        Duration::from_secs(5),
    );
    files = ControlFiles::new(&daemon.mountpoint, 0);
    wait_until("it serves", || files.0[2].exists());
    let shown = || match state_at(&daemon.mountpoint) {
        State::Working(Mode::Writable { store, .. }, status) => {
            assert_eq!(
                store,
                daemon.control().store_path().as_os_str().as_encoded_bytes()
            );
            assert_eq!(status.unreachable_since, None);
            status.version
        }
        state => panic!("{state:?}"),
    };
    let first = daemon.control().head_seq();
    wait_until("it answers", || {
        matches!(state_at(&daemon.mountpoint), State::Working(..))
    });
    assert_eq!(shown(), Some(first));
    let mut file = std::fs::File::create(daemon.mountpoint.join("new")).unwrap();
    file.write_all(b"new").unwrap();
    file.sync_all().unwrap();
    assert!(daemon.control().head_seq() > first);
    wait_until("the mount serves its commit", || {
        shown() == Some(daemon.control().head_seq())
    });
}
