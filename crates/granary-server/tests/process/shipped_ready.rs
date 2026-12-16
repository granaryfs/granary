// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Guarded startup, readiness capture and pre-signal liveness for the shipped binary.
use std::net::{AddrParseError, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::process::ChildGuard;
use super::readiness_event::listening_address;
use super::ready::read_readiness;

pub(super) const SIGNAL_SETTLE: Duration = Duration::from_millis(400);

#[derive(Debug)]
pub(super) enum StartError {
    Spawn(std::io::Error),
    MissingStderr,
    Address { addr: String, error: AddrParseError },
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(error) => write!(f, "spawning the binary: {error}"),
            Self::MissingStderr => f.write_str("the binary was spawned without a stderr pipe"),
            Self::Address { addr, error } => write!(f, "the readiness address {addr:?}: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

pub(super) struct ReadyServer {
    pub(super) child: ChildGuard,
    pub(super) addr: SocketAddr,
    pub(super) log: Arc<Mutex<String>>,
}

/// Require the child to stay alive through a short settling period.
pub(super) fn require_running_before_signal(child: &mut ChildGuard) -> std::io::Result<()> {
    require_running_for(child, SIGNAL_SETTLE)
}

/// Sending a signal can succeed for an exited, unreaped child.
pub(super) fn require_running_for(child: &mut ChildGuard, settle: Duration) -> std::io::Result<()> {
    if let Some(status) = child.wait_within(settle)? {
        return Err(std::io::Error::other(format!(
            "the binary exited {status} before the signal"
        )));
    }
    Ok(())
}

pub(super) fn spawn_ready_server(
    command: &mut Command,
    bound: Duration,
) -> Result<ReadyServer, StartError> {
    let mut child = ChildGuard(
        command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(StartError::Spawn)?,
    );
    let stderr = child.0.stderr.take().ok_or(StartError::MissingStderr)?;
    let log = Arc::new(Mutex::new(String::new()));
    let address = read_readiness(stderr, &log, bound, listening_address);
    let addr = address.parse().map_err(|error| StartError::Address {
        addr: address,
        error,
    })?;
    Ok(ReadyServer { child, addr, log })
}
