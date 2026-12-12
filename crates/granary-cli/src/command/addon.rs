// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, ExitCode};

use crate::{
    admission::{process_credentials, set_id_refusal},
    terminal, usage,
};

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
    if let Some(error) = set_id_refusal(&process_credentials()) {
        terminal::write_line(format_args!("gran addon: {error}"));
        return ExitCode::FAILURE;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "resolve only gran's own executable to find its trusted installation directory"
    )]
    let gran = match std::env::current_exe().and_then(|path| path.canonicalize()) {
        Ok(path) => path,
        Err(error) => {
            terminal::write_line(format_args!(
                "gran addon: cannot locate the gran executable: {error}"
            ));
            return ExitCode::from(126);
        }
    };
    let error = Command::new(gran.with_file_name(executable))
        .args(operands)
        .exec();
    if error.kind() == ErrorKind::NotFound {
        terminal::write_line(format_args!(
            "gran addon artifact: cannot start {executable}; install the artifact add-on beside gran"
        ));
        ExitCode::from(127)
    } else {
        terminal::write_line(format_args!(
            "gran addon artifact: cannot execute {executable}: {error}"
        ));
        ExitCode::from(126)
    }
}
