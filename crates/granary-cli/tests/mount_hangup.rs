// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! SIGHUP while the real `gran mount` still starts: it waits for a server that
//! accepts the connection and never answers, so nothing is mounted yet.

#![cfg(target_os = "linux")]
#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "test module: fixtures use bare fs calls on their own scratch directories; disallowed_methods has no allow-in-tests knob"
)]

#[expect(
    dead_code,
    reason = "these rows use only the private home from shared test support"
)]
mod support;

use granary_client::mount_test_fixture::{MOUNT_VOLUME, mount_gran_argv, native_mount_argv};
use std::ffi::OsString;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use support::Home;

const STATE: &str = include_str!("fixtures/signal_state.py");
const REFUSE: &str = include_str!("fixtures/refuse_signal_wait.py");

/// A private directory with an empty `mnt`.
fn home() -> Home {
    let home = Home::new();
    std::fs::create_dir(home.0.join("mnt")).unwrap();
    home
}

/// Kills the child if a row fails.
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Wait 10 ms before the next poll.
fn pause() {
    let (_never, wait) = std::sync::mpsc::channel::<()>();
    let _ = wait.recv_timeout(Duration::from_millis(10));
}

/// Poll `ready` for up to 30 s.
fn until<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    for _ in 0..3000 {
        if let Some(value) = ready() {
            return value;
        }
        pause();
    }
    panic!("{what} did not happen within 30 s");
}

/// Start `args` of `program` in the given SIGHUP state.
fn start(state: [&str; 3], program: &std::path::Path, args: &[OsString]) -> Running {
    Running(
        Command::new("python3")
            .args(["-I", "-c", STATE])
            .args(state)
            .arg(program)
            .args(args)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

/// Each thread of `pid`: its name, and whether SIGHUP is (blocked, ignored,
/// caught) in it. `None` if a thread ended meanwhile.
fn states(pid: u32) -> Option<Vec<(String, [bool; 3])>> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()?
        .map(|task| {
            let status = std::fs::read_to_string(task.ok()?.path().join("status")).ok()?;
            let field = |name| {
                let value = status.lines().find_map(|line| line.strip_prefix(name));
                value.unwrap().trim()
            };
            let masks = ["SigBlk:", "SigIgn:", "SigCgt:"]
                .map(|mask| u128::from_str_radix(field(mask), 16).unwrap() & 1 == 1);
            Some((field("Name:").to_owned(), masks))
        })
        .collect()
}

/// Send `signal` to the process `pid` alone, not to its group.
fn send(signal: &str, pid: u32) {
    let status = Command::new("kill")
        .args(["-s", signal, &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

/// The verb's arguments, for a server at `port`.
fn arguments(verb: &str, home: &std::path::Path, port: u16) -> Vec<OsString> {
    let endpoint = format!("https://127.0.0.1:{port}");
    let pin = format!("sha256/{}", granary_net::b64::encode_pin(&[0xAB; 32]));
    let key = format!("ed25519:{}", "ab".repeat(32));
    let (mnt, cache) = (home.join("mnt"), home.join("cache"));
    match verb {
        "mount.gran" => {
            let cache = format!("cache_dir={}", cache.to_str().unwrap());
            mount_gran_argv(&mnt, &endpoint, &pin, &key, &[&cache]).to_vec()
        }
        "mount" => {
            let mut args = native_mount_argv(
                &mnt,
                &endpoint,
                &pin,
                &key,
                &cache,
                ["--foreground"],
                cfg!(feature = "conformance-breakage"),
            );
            args.insert(0, verb.into());
            args
        }
        _ => [
            verb,
            MOUNT_VOLUME,
            "file",
            "--endpoint",
            &endpoint,
            "--pin",
            &pin,
        ]
        .map(OsString::from)
        .to_vec(),
    }
}

/// Run `verb` until it waits for the server, check SIGHUP in all its threads,
/// send one, and return the signal that ended the process.
fn hangup_while_starting(verb: &str, state: [&str; 3], expected: [bool; 3]) -> Option<i32> {
    let home = home();
    let program = home.0.join("mount.gran");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_gran"), &program).unwrap();
    let program = match verb {
        "mount.gran" => program,
        _ => env!("CARGO_BIN_EXE_gran").into(),
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let port = server.local_addr().unwrap().port();
    let mut child = start(state, &program, &arguments(verb, &home.0, port));
    let _connection = until("the connection", || {
        assert!(matches!(child.0.try_wait(), Ok(None)), "{verb} ended early");
        server.accept().ok()
    });
    let pid = child.0.id();
    // A thread names itself, and one that waits for a signal shows it as open:
    // the named thread is on its way until it does.
    let mut threads = until("the state of the threads", || {
        states(pid).filter(|threads| {
            let named =
                |(name, state): &(String, [bool; 3])| name == "hangup" && *state == [false; 3];
            !expected[0] || threads.iter().any(named)
        })
    });
    let all = threads.len();
    threads.retain(|(name, _)| name != "hangup");
    assert_eq!(all - threads.len(), usize::from(expected[0]), "{threads:?}");
    assert!(
        threads.iter().all(|(_, thread)| *thread == expected),
        "{verb} {state:?}: (blocked, ignored, caught) per thread: {threads:?}"
    );
    if verb != "cat" {
        assert!(threads.len() > 1, "a mount has more than one thread");
    }
    send("HUP", pid);
    if expected[1] {
        // The kernel drops an ignored signal while it is sent, so only this
        // one can end the process.
        send("TERM", pid);
    }
    until("the end", || child.0.try_wait().unwrap()).signal()
}

/// A SIGHUP ends a start that waits for its server, as it would without the
/// mount's own handling, and an ignored one does not.
#[test]
fn a_hangup_ends_a_mount_that_still_starts() {
    let mut verbs = vec!["mount"];
    // `mount.gran` cannot name the fault that a breakage build must mount with.
    if cfg!(not(feature = "conformance-breakage")) {
        verbs.push("mount.gran");
    }
    for verb in verbs {
        for mask in ["open", "blocked"] {
            assert_eq!(
                hangup_while_starting(verb, ["default", mask, "none"], [true, false, false]),
                Some(1),
                "{verb} {mask}"
            );
        }
        assert_eq!(
            hangup_while_starting(verb, ["ignored", "open", "none"], [false, true, false]),
            Some(15),
            "{verb} ignored"
        );
    }
}

/// One that waited since before the program was loaded ends it too.
#[test]
fn a_hangup_held_back_before_the_mount_ends_it() {
    let home = home();
    for pending in ["process", "thread"] {
        let mut child = start(
            ["default", "blocked", pending],
            env!("CARGO_BIN_EXE_gran").as_ref(),
            &arguments("mount", &home.0, 9),
        );
        let status = until("the end", || child.0.try_wait().unwrap());
        assert_eq!(status.signal(), Some(1), "{pending}");
    }
}

/// If the system refuses the wait for SIGHUP, the command says so and stops
/// before it asks the server for anything or runs a mount helper.
#[test]
fn a_refused_wait_mounts_nothing() {
    let home = home();
    let helper = home.0.join("helper");
    std::fs::write(&helper, "#!/bin/sh\n: > \"$0.ran\"\nexit 1\n").unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let port = server.local_addr().unwrap().port();
    let mut child = Running(
        Command::new("python3")
            .args(["-I", "-c", REFUSE, env!("CARGO_BIN_EXE_gran")])
            .args(arguments("mount", &home.0, port))
            .env("FUSERMOUNT_PATH", &helper)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let status = until("the end", || child.0.try_wait().unwrap());
    let said = std::io::read_to_string(child.0.stderr.take().unwrap()).unwrap();
    assert_eq!(status.code(), Some(1), "{status}: {said}");
    assert!(
        said.contains("nothing was mounted, because SIGHUP cannot be handled"),
        "{said}"
    );
    assert!(server.accept().is_err(), "it asked the server");
    assert!(!home.0.join("helper.ran").exists(), "it ran a mount helper");
}

/// Another command is not touched.
#[test]
fn a_command_that_does_not_mount_keeps_the_default_hangup() {
    assert_eq!(
        hangup_while_starting("cat", ["default", "open", "none"], [false; 3]),
        Some(1)
    );
}
