// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signal delivery to a child owned by the test.
use std::io;
use std::process::{Command, ExitStatus};

pub(super) fn send_signal(pid: u32, signal: &str) -> io::Result<ExitStatus> {
    Command::new("/bin/kill")
        .args([format!("-{signal}"), pid.to_string()])
        .status()
}
