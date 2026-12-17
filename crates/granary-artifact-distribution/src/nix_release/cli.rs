// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Argument handling shared by the Nix publisher and checker executables.

use std::ffi::OsString;

/// The value of `flag` as UTF-8 text.
///
/// # Errors
/// The value is not valid UTF-8.
pub fn text(flag: &str, value: OsString) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{flag} needs a UTF-8 value"))
}
