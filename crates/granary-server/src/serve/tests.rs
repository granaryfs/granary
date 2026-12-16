// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg(test)]

use std::io::{self, Read as _};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use nix::fcntl::{FcntlArg, OFlag, fcntl};

use super::{WireSnapshotRequest, write_wire_snapshot};
use crate::adapter::GrainService;
use crate::fake::FakeSeam;

#[path = "../../tests/process/pipe.rs"]
mod pipe;
#[path = "../../tests/process/mod.rs"]
mod process;

#[test]
fn refused_snapshot_reporting_returns_with_a_full_stderr_pipe() -> io::Result<()> {
    const CHILD: &str = "serve::tests::refused_snapshot_reporting_child";

    let (reader, mut writer) = io::pipe()?;
    fcntl(&writer, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    pipe::fill_nonblocking_pipe(&mut writer);
    fcntl(&writer, FcntlArg::F_SETFL(OFlag::empty()))?;

    // Keep the full pipe open and unread until the child has exited.
    let mut child = process::ChildGuard(
        Command::new(std::env::current_exe()?)
            .env_clear()
            .args(["--ignored", "--exact", CHILD])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(writer))
            .spawn()?,
    );
    let status = child
        .wait_within(Duration::from_secs(10))?
        .expect("the snapshot refusal blocked process exit on a full stderr pipe");
    drop(reader);

    let mut log = String::new();
    child
        .0
        .stdout
        .take()
        .expect("child stdout")
        .read_to_string(&mut log)?;
    assert!(status.success(), "{status}: {log}");
    assert!(log.contains(&format!("test {CHILD} ... ok")), "{log}");
    Ok(())
}

#[test]
#[ignore = "child of refused_snapshot_reporting_returns_with_a_full_stderr_pipe"]
fn refused_snapshot_reporting_child() {
    let service = GrainService::new(Arc::new(FakeSeam::default()), "", 1);
    write_wire_snapshot(&WireSnapshotRequest {
        // The working directory already exists, so the snapshot write is refused.
        path: ".".into(),
        run_id: "snapshot-refusal".into(),
        role: "server".into(),
        listen_addr: "127.0.0.1:1".into(),
        handle: service.wire_bytes(),
    });
}
