// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{OsStr, OsString};
use std::process::ExitCode;

use crate::{admission::process_credentials, terminal, usage};

use super::sibling::{ExecError, ExecPolicy, exec_sibling};

#[cfg(test)]
mod tests;

/// Maps an add-on name to the one sibling executable it may start. Only exact
/// names map, so an operand can never name a path or another program.
fn executable(name: &OsStr) -> Option<&'static str> {
    match name.to_str() {
        Some("artifact") => Some("granary-artifact-admin"),
        _ => None,
    }
}

/// Dispatches the named add-on to its installed executable.
pub(super) fn invoke(args: &[OsString]) -> ExitCode {
    let [name, operands @ ..] = args else {
        return usage(
            format_args!("gran addon: expected an add-on"),
            "gran addon --help",
        );
    };
    let Some(executable) = executable(name) else {
        return usage(
            format_args!("gran addon: unknown add-on"),
            "gran addon --help",
        );
    };
    match exec_sibling(
        executable,
        operands,
        &process_credentials(),
        ExecPolicy::ExecOnly,
    ) {
        ExecError::SetId(error) => {
            terminal::write_line(format_args!("gran addon: {error}"));
            ExitCode::FAILURE
        }
        ExecError::Locate(error) => {
            terminal::write_line(format_args!(
                "gran addon: cannot locate the gran executable: {error}"
            ));
            ExitCode::from(126)
        }
        ExecError::Missing => {
            terminal::write_line(format_args!(
                "gran addon artifact: cannot start {executable}; install the artifact add-on beside gran"
            ));
            ExitCode::from(127)
        }
        ExecError::Execute(error) => {
            terminal::write_line(format_args!(
                "gran addon artifact: cannot execute {executable}: {error}"
            ));
            ExitCode::from(126)
        }
    }
}
