// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded readiness waits and stderr diagnostics for child processes.
use std::fmt;
use std::io::{BufRead as _, BufReader};
use std::process::{ChildStderr, ExitStatus};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use super::process::ChildGuard;

/// Take the first address recognized by `extract` and keep draining stderr
/// into `log` for exit diagnostics.
#[track_caller]
pub(super) fn read_readiness(
    stderr: ChildStderr,
    log: &Arc<Mutex<String>>,
    bound: Duration,
    extract: impl Fn(&str) -> Option<&str> + Send + 'static,
) -> String {
    let (sender, receiver) = mpsc::channel();
    let drained = Arc::clone(log);
    let _reader = std::thread::spawn(move || {
        let mut announced = false;
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { return };
            {
                let mut held = drained.lock().unwrap_or_else(PoisonError::into_inner);
                held.push_str(&line);
                held.push('\n');
            }
            if !announced && let Some(addr) = extract(&line) {
                let _ = sender.send(addr.to_owned());
                announced = true;
            }
        }
    });

    receiver.recv_timeout(bound).unwrap_or_else(|error| {
        panic!(
            "no readiness line within {bound:?}: {error}\n--- child stderr ---\n{}",
            captured(log)
        )
    })
}

pub(super) fn captured(log: &Mutex<String>) -> String {
    log.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Keep the guard through the wait so even a timed-out child is killed and reaped.
#[track_caller]
pub(super) fn wait_for_exit(
    mut child: ChildGuard,
    bound: Duration,
    log: &Mutex<String>,
    timeout: Option<fmt::Arguments<'_>>,
) -> ExitStatus {
    match child.wait_within(bound) {
        Ok(Some(status)) => status,
        Err(error) => panic!("waiting for the child: {error}"),
        Ok(None) => {
            let reason = timeout.map_or_else(
                || format!("the binary ignored the signal for {bound:?}"),
                |message| message.to_string(),
            );
            panic!("{reason}\n--- child stderr ---\n{}", captured(log));
        }
    }
}
