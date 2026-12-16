// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded readiness and diagnostic capture from a child's stderr.

use std::io::{self, BufRead as _, BufReader, Read};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

#[derive(Debug)]
pub(super) struct StderrDrain(mpsc::Receiver<io::Result<()>>);

impl StderrDrain {
    pub(super) fn finish(self, bound: Duration) -> io::Result<()> {
        self.0.recv_timeout(bound).map_err(io::Error::other)?
    }

    #[track_caller]
    pub(super) fn require_eof(self, bound: Duration, log: &Arc<Mutex<String>>, heading: &str) {
        if let Err(error) = self.finish(bound) {
            panic!("reading stderr to EOF: {error}\n{heading}{}", captured(log));
        }
    }
}

/// Wait for a bound address while the reader collects stderr for diagnostics.
/// The optional gate holds the pipe open without reading after readiness.
pub(super) fn read_stderr(
    stderr: impl Read + Send + 'static,
    log: &Arc<Mutex<String>>,
    address_field: fn(&str) -> Option<&str>,
    bound: Duration,
    pause_after_readiness: Option<mpsc::Receiver<()>>,
) -> (io::Result<SocketAddr>, StderrDrain) {
    let (sender, receiver) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let drained = Arc::clone(log);
    let _reader = std::thread::spawn(move || {
        let mut readiness = Some(sender);
        for line in BufReader::new(stderr).lines() {
            let line = match line {
                Ok(line) => line,
                Err(error) => {
                    if let Some(sender) = readiness {
                        let _ = sender.send(Err(error));
                    } else {
                        let _ = done.send(Err(error));
                    }
                    return;
                }
            };
            // Keep diagnostic lines even if another owner poisoned the log.
            let mut held = drained
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            held.push_str(&line);
            held.push('\n');
            drop(held);
            if readiness.is_some()
                && let Some(addr) = address_field(&line)
                && let Some(sender) = readiness.take()
            {
                if sender.send(bound_address(addr)).is_err() {
                    return;
                }
                if let Some(pause) = &pause_after_readiness
                    && pause.recv().is_err()
                {
                    return;
                }
            }
        }
        let _ = done.send(Ok(()));
    });

    let addr = receiver.recv_timeout(bound).unwrap_or_else(|error| {
        Err(io::Error::other(format!(
            "no readiness line within {bound:?}: {error}"
        )))
    });
    (addr, StderrDrain(finished))
}

fn bound_address(addr: &str) -> io::Result<SocketAddr> {
    match addr.parse::<SocketAddr>() {
        Ok(addr) if addr.port() != 0 => Ok(addr),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected a bound readiness address, got {addr:?}"),
        )),
    }
}

pub(super) fn captured(log: &Mutex<String>) -> String {
    log.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}
