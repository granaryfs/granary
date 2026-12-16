// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Socket-free controls for readiness parsing and stderr read failures.

#![cfg(unix)]

#[path = "process/readiness_event.rs"]
mod readiness_event;
#[path = "process/shipped_readiness.rs"]
mod shipped_readiness;
#[path = "process/stderr.rs"]
mod stderr;

use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use readiness_event::listening_address;
use stderr::{captured, read_stderr};

const WALL_BOUND: Duration = Duration::from_secs(10);
const READINESS: &str = "{\"message\":\"listening\",\"addr\":\"127.0.0.1:1234\"}\n";

struct BrokenStderr;

impl Read for BrokenStderr {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}

struct NotifyEof(mpsc::Sender<()>);

impl Read for NotifyEof {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        self.0.send(()).map_err(io::Error::other)?;
        Ok(0)
    }
}

#[test]
fn stderr_reader_reports_the_original_read_error_before_readiness() {
    let log = Arc::new(Mutex::new(String::new()));
    let (addr, _) = read_stderr(BrokenStderr, &log, listening_address, WALL_BOUND, None);

    let error = addr.expect_err("stderr read failed before readiness");
    assert_eq!(error.raw_os_error(), Some(libc::EIO), "{error}");
}

#[test]
fn stderr_reader_reports_the_original_read_error() {
    let log = Arc::new(Mutex::new(String::new()));
    let (addr, finished) = read_stderr(
        Read::chain(READINESS.as_bytes(), BrokenStderr),
        &log,
        listening_address,
        WALL_BOUND,
        None,
    );

    assert_eq!(
        addr.expect("bound readiness address"),
        SocketAddr::from(([127, 0, 0, 1], 1234))
    );
    assert_eq!(captured(&log), READINESS);
    let error = finished
        .finish(WALL_BOUND)
        .expect_err("stderr read failed after readiness");
    assert_eq!(error.raw_os_error(), Some(libc::EIO), "{error}");
}

#[test]
fn stderr_reader_rejects_the_requested_ephemeral_port_as_readiness() {
    let readiness = &b"{\"message\":\"listening\",\"addr\":\"127.0.0.1:0\"}\n"[..];
    let log = Arc::new(Mutex::new(String::new()));
    let (addr, _) = read_stderr(readiness, &log, listening_address, WALL_BOUND, None);

    let error = addr.expect_err("readiness must report the resolved port");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
}

#[test]
fn paused_stderr_reports_the_captured_log_on_eof_timeout() {
    let log = Arc::new(Mutex::new(String::new()));
    let (resume, paused) = mpsc::sync_channel(0);
    let (eof, read_eof) = mpsc::channel();
    let reader = Read::chain(READINESS.as_bytes(), NotifyEof(eof));
    let (_, finished) = shipped_readiness::read(reader, &log, WALL_BOUND, Some(paused));

    let failure = std::panic::catch_unwind(|| {
        finished.require_eof(Duration::ZERO, &log, "--- fixture stderr ---\n");
    });

    // A zero-capacity channel requires the reader to receive the resume signal.
    resume.send(()).expect("stderr reader must wait for resume");
    read_eof
        .recv_timeout(WALL_BOUND)
        .expect("resumed stderr reader must read to EOF");

    let failure = failure.expect_err("paused stderr cannot finish before the timeout");
    let message = failure.downcast_ref::<String>().expect("stderr diagnostic");
    assert!(message.contains("reading stderr to EOF:"), "{message}");
    assert!(
        message.ends_with(&format!("--- fixture stderr ---\n{READINESS}")),
        "{message}"
    );
}
