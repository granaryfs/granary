// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! Real signals to a process of its own. The stop signals are blocked before
//! that process is loaded, because the test harness has threads before a test
//! starts; `tests/mount_stop_signals.rs` checks the order in the real program.

use super::super::super::{Coordinated, EngineStop, UnmountAction, run_coordinator};
use super::*;
use std::os::unix::process::ExitStatusExt as _;

/// How long a row waits for a signal to arrive before it fails.
const HANG: Duration = Duration::from_secs(30);
/// How often the race between a signal and [`arm`] is run for each signal.
const RACES: usize = 20;
/// Each stop signal's name and number, and what the coordinator gets for it.
const STOPS: [(&str, i32, Exit); 3] = [
    ("HUP", libc::SIGHUP, Exit::Hangup),
    ("INT", libc::SIGINT, Exit::Signal("SIGINT")),
    ("TERM", libc::SIGTERM, Exit::Signal("SIGTERM")),
];

/// Send `signal` to this whole process.
#[expect(
    clippy::disallowed_methods,
    reason = "name this row's own process as the target of a signal"
)]
fn send(signal: &str) {
    crate::attach::tests::send_signal(signal, std::process::id());
}

/// Which stop signals the mask `field` of this process's first thread holds.
fn first_thread_holds(field: &str) -> [bool; 3] {
    held(&read_status("/proc/self/status").unwrap(), field)
}

/// Which stop signals the mask `field` of `status` holds.
fn held(status: &str, field: &str) -> [bool; 3] {
    let mask = mask_of(status, field).unwrap();
    STOPS.map(|(_, signal, _)| holds(mask, signal))
}

/// The production producer, armed on a new channel.
fn producer() -> mpsc::Receiver<Exit> {
    watch().unwrap();
    let (tx, rx) = mpsc::channel();
    arm(tx).unwrap();
    rx
}

/// `exits` got `expected` once and nothing else.
fn assert_one(exits: &mpsc::Receiver<Exit>, expected: Exit) {
    assert_eq!(exits.recv_timeout(HANG), Ok(expected));
    assert_eq!(
        exits.recv_timeout(Duration::from_millis(200)).ok(),
        None,
        "one signal was forwarded twice"
    );
}

/// Drive a coordinator with real signals: `first` starts a shutdown that
/// stays held, the `others` follow one by one, and the last must cut it.
/// The number of cuts.
fn cuts(first: &str, others: &[&str]) -> usize {
    let signals = producer();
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
            || (),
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
            now,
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

/// A signal that was taken before the switch, but not yet acted on, reaches
/// the coordinator that the switch names.
fn taken_before_the_switch(name: &str, expected: Exit) {
    watch().unwrap();
    let (coordinator, rx) = mpsc::channel();
    let mut route = lock_route();
    send(name);
    while first_thread_holds("ShdPnd:") != [false; 3] {
        crate::tests::pause(Duration::from_millis(1));
    }
    *route = serving(coordinator);
    drop(route);
    assert_one(&rx, expected);
}

/// The route of a mount that serves and waits for no helper.
fn serving(coordinator: mpsc::Sender<Exit>) -> Route {
    Route::Serving(Serving {
        coordinator,
        helper_wait_since: None,
        helper_timeout: HANG,
    })
}

/// A signal and [`arm`] at the same time: this process ends by the signal, or
/// the coordinator gets it once.
fn race(name: &'static str, expected: Exit, run: u64) {
    watch().unwrap();
    let (tx, rx) = mpsc::channel();
    let sender = std::thread::spawn(move || send(name));
    // Vary which side comes first.
    crate::tests::pause(Duration::from_micros(run % 8 * 250));
    arm(tx).unwrap();
    sender.join().unwrap();
    assert_one(&rx, expected);
}

/// While the main thread waits for a helper, a signal within the timeout
/// reaches the coordinator. After it a SIGHUP still does; this process ends
/// by another one.
fn helper_waits(name: &str, expected: Exit) {
    watch().unwrap();
    let (tx, rx) = mpsc::channel();
    // No row waits for this timeout.
    arm_with_helper_timeout(Duration::from_hours(1), tx).unwrap();
    let wait = HelperWait::start();
    send(name);
    assert_one(&rx, expected);
    drop(wait);
    let (tx, rx) = mpsc::channel();
    arm_with_helper_timeout(Duration::ZERO, tx).unwrap();
    // The timeout counts only while the main thread waits, however that ends.
    drop(HelperWait::start());
    send(name);
    assert_one(&rx, expected);
    let unwound = std::panic::catch_unwind(|| {
        let _wait = HelperWait::start();
        panic!("a step fails while a helper runs");
    });
    assert!(unwound.is_err());
    send(name);
    assert_one(&rx, expected);
    let _wait = HelperWait::start();
    send("HUP");
    assert_one(&rx, Exit::Hangup);
    if expected != Exit::Hangup {
        send(name);
        crate::tests::pause(HANG);
    }
}

/// Cleanup after a mount step has an independent wait for the unmount.
fn step_then_drop(name: &str, expected: Exit) {
    watch().unwrap();
    let (tx, rx) = mpsc::channel();
    // No row waits for this timeout.
    arm_with_helper_timeout(Duration::from_hours(1), tx).unwrap();
    drop(HelperWait::start());
    assert!(!waits_for_helper(), "the wait outlived the step");
    let step_ended = now();
    let unmount = HelperWait::start();
    assert!(
        matches!(&*lock_route(), Route::Serving(serving)
            if serving.helper_wait_since.is_some_and(|since| since >= step_ended)),
        "the unmount has no wait of its own"
    );
    send(name);
    assert_one(&rx, expected);
    drop(unmount);
    assert!(!waits_for_helper(), "the wait outlived the unmount");
}

/// What the watching thread leaves behind when it cannot go on.
fn broken_watcher(wait: impl FnMut() -> io::Result<libc::c_int> + Send + 'static) {
    let (tx, rx) = mpsc::channel();
    *lock_route() = serving(tx);
    std::thread::spawn(move || follow(wait, |_| ()))
        .join()
        .unwrap();
    assert_one(&rx, Exit::Hangup);
    assert!(
        arm(mpsc::channel().0).is_err(),
        "armed without a watching thread"
    );
}

/// A thread that fails at once, while the terminal does not read its message
/// yet: the mount cannot be armed.
fn failure_told_late() {
    *lock_route() = Route::Starting(0);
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
fn stop_signal_child() {
    let Some(state) = std::env::var_os("GRANARY_STOP_STATE") else {
        return;
    };
    let chosen = std::env::var("GRANARY_STOP_SIGNAL").unwrap();
    let (name, _, exit) = STOPS
        .into_iter()
        .find(|(name, ..)| *name == chosen)
        .unwrap();
    assert_eq!(first_thread_holds("SigBlk:"), [true; 3]);
    let state = state.to_str().unwrap();
    if let Some(run) = state.strip_prefix("race-") {
        return race(name, exit, run.parse().unwrap());
    }
    match state {
        "forwarded" => {
            let exits = producer();
            for _ in 0..2 {
                send(name);
                assert_one(&exits, exit);
            }
        }
        "helper" => {
            let _exits = producer();
            let status = std::process::Command::new("cat")
                .arg("/proc/self/status")
                .output()
                .unwrap();
            let status = String::from_utf8(status.stdout).unwrap();
            assert_eq!(
                ["SigBlk:", "SigIgn:"].map(|field| held(&status, field)),
                [[true; 3], [false; 3]],
                "{status}"
            );
        }
        "taken-before-the-switch" => taken_before_the_switch(name, exit),
        "before-the-switch" => {
            watch().unwrap();
            send(name);
            crate::tests::pause(HANG);
        }
        "helper-waits" => helper_waits(name, exit),
        "step-then-drop" => step_then_drop(name, exit),
        "error" => broken_watcher(|| Err(io::ErrorKind::InvalidInput.into())),
        "panic" => broken_watcher(|| panic!("the watching thread fails")),
        "error-before-the-switch" => {
            *lock_route() = Route::Starting(0);
            follow(|| Err(io::ErrorKind::InvalidInput.into()), |_| ());
        }
        "error-told-late" => failure_told_late(),
        "hangup-first" => assert_eq!(cuts("HUP", &["HUP", "TERM"]), 1),
        "terminate-first" => assert_eq!(cuts("TERM", &["HUP", "INT"]), 1),
        "twice" => assert_eq!(cuts(name, &[name]), 1),
        other => panic!("unknown state {other}"),
    }
}

/// Run the child in `state` for the signal `name`, whose action before the
/// child is loaded is `action`.
fn child(state: &str, name: &str, action: &str) -> std::process::ExitStatus {
    crate::attach::tests::signal_state_command([&format!("SIG{name}"), action, "blocked", "none"])
        .args([
            "--exact",
            "attach::stop_signals::tests::process::stop_signal_child",
            "--nocapture",
        ])
        .env("GRANARY_STOP_STATE", state)
        .env("GRANARY_STOP_SIGNAL", name)
        .status()
        .unwrap()
}

#[test]
fn a_stop_signal_reaches_the_coordinator_and_spares_helpers() {
    let mut rows = 0;
    for (name, ..) in STOPS {
        // The watching thread took the last one before the switch.
        for state in ["forwarded", "taken-before-the-switch"] {
            let status = child(state, name, "default");
            assert!(status.success(), "{state} {name}: {status}");
            rows += 1;
        }
    }
    // An ignored one stops a mount too, except SIGHUP.
    for name in ["INT", "TERM"] {
        let status = child("forwarded", name, "ignored");
        assert!(status.success(), "ignored {name}: {status}");
        rows += 1;
    }
    // A helper inherits all three signals blocked, and the watching thread
    // itself fails.
    for state in ["helper", "error", "panic", "error-told-late"] {
        let status = child(state, "HUP", "default");
        assert!(status.success(), "{state}: {status}");
        rows += 1;
    }
    assert_eq!(rows, 12);
}

#[test]
fn a_stop_signal_before_the_switch_ends_the_process_by_the_signal() {
    for (name, signal, _) in STOPS {
        let status = child("before-the-switch", name, "default");
        assert_eq!(status.signal(), Some(signal), "{name}");
    }
}

/// No signal came, so the process fails and is not ended by one.
#[test]
fn a_broken_watch_before_the_switch_fails_the_process() {
    let status = child("error-before-the-switch", "HUP", "default");
    assert_eq!(status.code(), Some(1));
}

/// Neither both nor none, whichever side of the switch is first.
#[test]
fn a_stop_signal_at_the_switch_is_acted_on_once() {
    for (name, signal, _) in STOPS {
        for run in 0..RACES {
            let status = child(&format!("race-{run}"), name, "default");
            assert!(
                status.success() || status.signal() == Some(signal),
                "{name}, run {run}: {status}"
            );
        }
    }
}

/// While the main thread waits for a mount helper beyond the timeout, SIGINT and
/// SIGTERM end the process and SIGHUP does not. The kernel drops a signal that
/// is ignored, so the process then exits with the matching code.
#[test]
fn only_a_late_interrupt_or_termination_ends_a_wait_for_a_helper() {
    let ended = [
        ("HUP", "default"),
        ("INT", "default"),
        ("TERM", "default"),
        ("INT", "ignored"),
        ("TERM", "ignored"),
    ]
    .map(|(name, action)| {
        let status = child("helper-waits", name, action);
        (status.code(), status.signal())
    });
    assert_eq!(
        ended,
        [
            (Some(0), None),
            (None, Some(libc::SIGINT)),
            (None, Some(libc::SIGTERM)),
            (Some(130), None),
            (Some(143), None),
        ]
    );
}

/// The time of one wait for a mount helper does not count for the next.
#[test]
fn each_wait_for_a_helper_has_the_full_timeout() {
    for name in ["INT", "TERM"] {
        let status = child("step-then-drop", name, "default");
        assert!(status.success(), "{name}: {status}");
    }
}

/// A second SIGHUP leaves a held shutdown alone and SIGTERM still cuts it; a
/// SIGHUP after SIGTERM leaves it alone too, and SIGINT cuts it. So does a
/// second SIGINT or SIGTERM.
#[test]
fn only_an_interrupt_or_termination_cuts_a_running_shutdown() {
    for (state, name) in [
        ("hangup-first", "HUP"),
        ("terminate-first", "TERM"),
        ("twice", "INT"),
        ("twice", "TERM"),
    ] {
        let status = child(state, name, "default");
        assert!(status.success(), "{state} {name}: {status}");
    }
}
