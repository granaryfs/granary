// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Launch configuration for the shipped binary with a loopback memory store.

use std::{path::Path, process::Command};

use granary_server::config::{ENV_STORE, STORE_MEMORY};

pub(super) fn memory_server_command(chain: &Path, key: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_granary-server"));
    command
        .env_clear()
        .env(ENV_STORE, STORE_MEMORY)
        .env("GRANARY_LISTEN", "127.0.0.1:0")
        .env("GRANARY_TLS_CERT", chain)
        .env("GRANARY_TLS_KEY", key)
        .env("RUST_LOG", "info");
    command
}
