// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Extract the bound address from the server's JSON readiness event.

pub(super) const READY_KEY: &str = "\"addr\":\"";

pub(super) fn listening_address(line: &str) -> Option<&str> {
    if !line.contains("\"message\":\"listening\"") {
        return None;
    }
    let (_, after) = line.split_once(READY_KEY)?;
    let (addr, _) = after.split_once('"')?;
    Some(addr)
}
