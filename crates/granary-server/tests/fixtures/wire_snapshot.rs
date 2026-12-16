// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;

pub(super) fn request_server_snapshot<'a>(
    command: &'a mut Command,
    path: &Path,
    run_id: &str,
) -> &'a mut Command {
    command
        .env("GRANARY_WIRE_SNAPSHOT", path)
        .env("GRANARY_WIRE_RUN_ID", run_id)
        .env("GRANARY_WIRE_ROLE", "server")
}

#[track_caller]
pub(super) fn assert_drained_server_snapshot(
    wire: &str,
    run_id: &str,
    addr: SocketAddr,
    response_bytes: u64,
) {
    assert!(
        wire.contains(&format!("\"run_id\": \"{run_id}\"")),
        "{wire}"
    );
    assert!(wire.contains("\"role\": \"server\""), "{wire}");
    assert!(wire.contains("\"drain_outcome\": \"drained\""), "{wire}");
    assert!(
        wire.contains(&format!("\"listen_addr\": \"{addr}\"")),
        "{wire}"
    );
    let field = format!("\"response_bytes_produced\": {response_bytes},");
    assert!(
        wire.lines().any(|line| line.trim() == field),
        "expected {field}\n{wire}"
    );
}
