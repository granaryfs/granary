// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! Real signals to a process of its own. SIGHUP is blocked before that
//! process is loaded, because the test harness has threads before a test
//! starts; `tests/mount_hangup.rs` checks the order in the real program.

use super::super::super::{
    Coordinated, EngineStop, UnmountAction, arm_signals, await_signal_readiness, run_coordinator,
};
use super::*;
use std::os::unix::process::ExitStatusExt as _;
use std::time::Duration;

/// How long a row waits for a signal to arrive before it fails.
const HANG: Duration = Duration::from_secs(30);
/// How often the race between a SIGHUP and [`arm`] is run.
const RACES: usize = 20;

/// Send `signal` to this whole process.
#[expect(
    clippy::disallowed_methods,
    reason = "name this row's own process as the target of a signal"
)]
fn send(signal: &str) {
    crate::attach::tests::send_signal(signal, std::process::id());
}

/// Whether SIGHUP is in the mask `field` of this process's first thread.
fn first_thread_holds(field: &str) -> bool {
    holds_hangup(&read_status("/proc/self/status").unwrap(), field).unwrap()
}

/// Every production producer, armed on a new channel.
fn producers() -> mpsc::Receiver<Exit> {
    watch().unwrap();
    let (tx, rx) = mpsc::channel();
    let (ready, reports) = mpsc::channel();
    arm_signals(tx, ready).unwrap_or_else(|error| panic!("arm the signals: {error}"));
    await_signal_readiness(&reports);
    rx
}

/// Exactly one SIGHUP reached `exits`.
fn assert_one(exits: &mpsc::Receiver<Exit>) {
    assert_eq!(exits.recv_timeout(HANG), Ok(Exit::Hangup));
    assert_eq!(
        exits.recv_timeout(Duration::from_millis(200)).ok(),
        None,
        "one SIGHUP was forwarded twice"
    );
}

/// Drive a coordinator with real signals: `first` starts a shutdown that
/// stays held, the `others` follow one by one, and the last must cut it.
/// The number of cuts.
fn cuts(first: &str, others: &[&str]) -> usize {
    let signals = producers();
    let (tx, rx) = mpsc::channel();
    let (seen, arrivals) = mpsc::channel();
    let relay = tx.clone();
    std::thread::spawn(move || {
        for exit in signals {
            let _ = relay.send(exit);
            let _ = seen.send(());
        }
    });
    let (cut, cutting) = mpsc::channel();
    let (answer, ended) = (tx.clone(), tx);
    let coordinator = std::thread::spawn(move || {
        let coordinated: Coordinated<()> = run_coordinator(
            &rx,
            || Ok(UnmountAction::Proceed),
            None,
            Some(EngineStop {
                start: |_| Ok(()),
                expire: move || {
                    let _ = cut.send(());
                },
            }),
            || Ok(()),
            || Ok(()),
            || (),
            HANG,
            || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
        );
        coordinated.report.is_some()
    });
    for signal in std::iter::once(&first).chain(others) {
        send(signal);
        arrivals
            .recv_timeout(HANG)
            .unwrap_or_else(|error| panic!("{signal} did not arrive: {error}"));
    }
    cutting
        .recv_timeout(HANG)
        .unwrap_or_else(|error| panic!("no signal cut the shutdown: {error}"));
    let _ = answer.send(Exit::Outcome(granary_client::ShutdownReport::lost()));
    let _ = ended.send(Exit::SessionEnded);
    assert!(coordinator.join().unwrap_or(false), "the shutdown answered");
    1 + cutting.try_iter().count()
}

/// A SIGHUP that was taken before the switch, but not yet acted on, reaches
/// the coordinator that the switch names.
fn taken_before_the_switch() {
    watch().unwrap();
    let (tx, rx) = mpsc::channel();
    let mut route = ROUTE.lock().unwrap();
    send("HUP");
    while first_thread_holds("ShdPnd:") {
        crate::tests::pause(Duration::from_millis(1));
    }
    *route = Route::Serving(tx);
    drop(route);
    assert_one(&rx);
}

/// A SIGHUP and [`arm`] at the same time: this process ends by the signal, or
/// the coordinator gets it once.
fn race(run: u64) {
    watch().unwrap();
    let (tx, rx) = mpsc::channel();
    let sender = std::thread::spawn(|| send("HUP"));
    // Vary which side comes first.
    crate::tests::pause(Duration::from_micros(run % 8 * 250));
    arm(tx).unwrap();
    sender.join().unwrap();
    assert_one(&rx);
}

/// What the watching thread leaves behind when it cannot go on.
fn broken_watcher(wait: impl FnMut() -> io::Result<()> + Send + 'static) {
    let (tx, rx) = mpsc::channel();
    *lock_route() = Route::Serving(tx);
    std::thread::spawn(move || follow(wait, |_| ()))
        .join()
        .unwrap();
    assert_one(&rx);
    assert!(
        arm(mpsc::channel().0).is_err(),
        "armed without a watching thread"
    );
}

/// A thread that fails at once, while the terminal does not read its message
/// yet: the mount cannot be armed.
fn failure_told_late() {
    *lock_route() = Route::Starting;
    let (telling, told) = mpsc::channel();
    std::thread::spawn(move || {
        follow(
            || Err(io::ErrorKind::InvalidInput.into()),
            |_| {
                telling.send(()).unwrap();
                crate::tests::pause(HANG);
            },
        );
    });
    told.recv_timeout(HANG).unwrap();
    assert!(
        arm(mpsc::channel().0).is_err(),
        "armed without a watching thread"
    );
}

/// The child half of the rows below; returns at once in an ordinary run.
#[test]
fn hangup_child() {
    let Some(state) = std::env::var_os("GRANARY_HANGUP_STATE") else {
        return;
    };
    assert_eq!(
        ["SigBlk:", "SigIgn:"].map(first_thread_holds),
        [true, false]
    );
    let state = state.to_str().unwrap();
    if let Some(run) = state.strip_prefix("race-") {
        return race(run.parse().unwrap());
    }
    match state {
        "forwarded" => {
            let exits = producers();
            for _ in 0..2 {
                send("HUP");
                assert_one(&exits);
            }
        }
        "helper" => {
            let _exits = producers();
            let status = std::process::Command::new("cat")
                .arg("/proc/self/status")
                .output()
                .unwrap();
            let status = String::from_utf8(status.stdout).unwrap();
            assert_eq!(
                ["SigBlk:", "SigIgn:"].map(|field| holds_hangup(&status, field).unwrap()),
                [true, false],
                "{status}"
            );
        }
        "taken-before-the-switch" => taken_before_the_switch(),
        "before-the-switch" => {
            watch().unwrap();
            send("HUP");
            crate::tests::pause(HANG);
        }
        "error" => broken_watcher(|| Err(io::ErrorKind::InvalidInput.into())),
        "panic" => broken_watcher(|| panic!("the watching thread fails")),
        "error-before-the-switch" => {
            *lock_route() = Route::Starting;
            follow(|| Err(io::ErrorKind::InvalidInput.into()), |_| ());
        }
        "error-told-late" => failure_told_late(),
        "hangup-first" => assert_eq!(cuts("HUP", &["HUP", "TERM"]), 1),
        "terminate-first" => assert_eq!(cuts("TERM", &["HUP", "INT"]), 1),
        other => panic!("unknown state {other}"),
    }
}

/// Run the child in `state`.
fn child(state: &str) -> std::process::ExitStatus {
    crate::attach::tests::signal_state_command(["default", "blocked", "none"])
        .args([
            "--exact",
            "attach::hangup::tests::process::hangup_child",
            "--nocapture",
        ])
        .env("GRANARY_HANGUP_STATE", state)
        .status()
        .unwrap()
}

#[test]
fn a_hangup_reaches_the_coordinator_and_spares_helpers() {
    for state in [
        "forwarded",
        "helper",
        // The watching thread took it before the switch.
        "taken-before-the-switch",
        // The watching thread itself fails.
        "error",
        "panic",
        "error-told-late",
    ] {
        let status = child(state);
        assert!(status.success(), "{state}: {status}");
    }
}

#[test]
fn a_hangup_before_the_switch_ends_the_process_by_the_signal() {
    assert_eq!(child("before-the-switch").signal(), Some(1));
}

/// No signal came, so the process fails and is not ended by one.
#[test]
fn a_broken_watch_before_the_switch_fails_the_process() {
    assert_eq!(child("error-before-the-switch").code(), Some(1));
}

/// Neither both nor none, whichever side of the switch is first.
#[test]
fn a_hangup_at_the_switch_is_acted_on_once() {
    for run in 0..RACES {
        let status = child(&format!("race-{run}"));
        assert!(
            status.success() || status.signal() == Some(1),
            "run {run}: {status}"
        );
    }
}

/// A second SIGHUP leaves a held shutdown alone and SIGTERM still cuts it; a
/// SIGHUP after SIGTERM leaves it alone too, and SIGINT cuts it.
#[test]
fn a_hangup_never_cuts_a_running_shutdown() {
    for state in ["hangup-first", "terminate-first"] {
        let status = child(state);
        assert!(status.success(), "{state}: {status}");
    }
}
