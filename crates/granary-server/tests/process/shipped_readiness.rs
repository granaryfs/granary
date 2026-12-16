// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parse the shipped binary's JSON readiness line and report startup failures.

use std::io::Read;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use super::readiness_event::listening_address;
use super::stderr::{StderrDrain, captured, read_stderr};

#[track_caller]
pub(super) fn read(
    stderr: impl Read + Send + 'static,
    log: &Arc<Mutex<String>>,
    bound: Duration,
    pause_after_readiness: Option<mpsc::Receiver<()>>,
) -> (SocketAddr, StderrDrain) {
    let (addr, finished) =
        read_stderr(stderr, log, listening_address, bound, pause_after_readiness);
    match addr {
        Ok(addr) => (addr, finished),
        Err(error) => panic!(
            "reading readiness: {error}\n--- binary stderr ---\n{}",
            captured(log)
        ),
    }
}
