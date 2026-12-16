// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signal delivery by PID for process fixtures.

use std::io;
use std::process::{Command, ExitStatus};

pub(crate) fn send_signal(pid: u32, signal: &str) -> io::Result<ExitStatus> {
    Command::new("/bin/kill")
        .args([format!("-{signal}"), pid.to_string()])
        .status()
}
