// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::os::unix::{fs::MetadataExt as _, process::CommandExt as _};
use std::process::Command;

use crate::admission::{ProcessCredentials, set_id_refusal};
use crate::signals::{change_mask, set_of};

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub(super) enum ExecError {
    SetId(String),
    Locate(io::Error),
    Missing,
    Execute(io::Error),
}

/// Selects how to check the sibling and classify a failed exec.
#[derive(Clone, Copy, Debug)]
pub(super) enum ExecPolicy {
    /// Rejects links to gran and reports an exec failure as an execution error.
    CheckSelfLink,
    /// Skips the identity check and reports ENOENT from exec as missing.
    ExecOnly,
}

/// Replaces gran with a fixed sibling after checking process admission.
/// The policy selects the self-link check and whether a missing interpreter
/// counts as a missing sibling. On exec failure, blocks SIGPIPE in the calling
/// thread before returning the error for the caller to report.
pub(super) fn exec_sibling(
    executable: &str,
    operands: &[OsString],
    credentials: &ProcessCredentials,
    policy: ExecPolicy,
) -> ExecError {
    if let Some(error) = set_id_refusal(credentials) {
        return ExecError::SetId(error);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "resolve only gran's own executable to find its trusted installation directory"
    )]
    let gran = match std::env::current_exe().and_then(|path| path.canonicalize()) {
        Ok(path) => path,
        Err(error) => return ExecError::Locate(error),
    };
    let sibling = gran.with_file_name(executable);
    if matches!(policy, ExecPolicy::CheckSelfLink) {
        // Follow symlinks and compare file identities to detect aliases of gran.
        #[expect(
            clippy::disallowed_methods,
            reason = "check file identities only in gran's resolved installation directory"
        )]
        let (own, target) = match gran.metadata() {
            Ok(own) => match sibling.metadata() {
                Ok(target) => (own, target),
                Err(error) if error.kind() == ErrorKind::NotFound => return ExecError::Missing,
                Err(error) => return ExecError::Execute(error),
            },
            Err(error) => return ExecError::Locate(error),
        };
        if (own.dev(), own.ino()) == (target.dev(), target.ino()) {
            return ExecError::Execute(io::Error::other("it resolves to the gran executable"));
        }
    }
    let error = Command::new(sibling).args(operands).exec();
    // Rust resets SIGPIPE before exec. The diagnostic worker inherits this mask.
    let _ = change_mask(libc::SIG_BLOCK, &set_of(&[libc::SIGPIPE]));
    if matches!(policy, ExecPolicy::ExecOnly) && error.kind() == ErrorKind::NotFound {
        ExecError::Missing
    } else {
        ExecError::Execute(error)
    }
}
