// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::io::{self, ErrorKind, Read as _};
use std::os::{
    fd::OwnedFd,
    unix::{fs::MetadataExt as _, net::UnixStream, process::CommandExt as _},
};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use granary_client::{SyncRuntime as _, TokioSyncRuntime};

use crate::admission::{ProcessCredentials, set_id_refusal};
use crate::signals::{Action, change_mask, replace_action, set_of};

use super::SERVER_EXECUTABLE;

#[cfg(test)]
mod tests;

const VERSION_TIMEOUT: Duration = Duration::from_secs(1);
const VERSION_STDOUT_LIMIT: usize = 256;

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
    let sibling = match resolve_sibling(executable, credentials, policy) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let error = Command::new(sibling).args(operands).exec();
    // Rust resets SIGPIPE before exec. The diagnostic worker inherits this mask.
    let _ = change_mask(libc::SIG_BLOCK, &set_of(&[libc::SIGPIPE]));
    if matches!(policy, ExecPolicy::ExecOnly) && error.kind() == ErrorKind::NotFound {
        ExecError::Missing
    } else {
        ExecError::Execute(error)
    }
}

/// Checks process admission and resolves the executable beside gran's real path.
fn resolve_sibling(
    executable: &str,
    credentials: &ProcessCredentials,
    policy: ExecPolicy,
) -> Result<PathBuf, ExecError> {
    if let Some(error) = set_id_refusal(credentials) {
        return Err(ExecError::SetId(error));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "resolve only gran's own executable to find its trusted installation directory"
    )]
    let gran = match std::env::current_exe().and_then(|path| path.canonicalize()) {
        Ok(path) => path,
        Err(error) => return Err(ExecError::Locate(error)),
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
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Err(ExecError::Missing);
                }
                Err(error) => return Err(ExecError::Execute(error)),
            },
            Err(error) => return Err(ExecError::Locate(error)),
        };
        if (own.dev(), own.ino()) == (target.dev(), target.ino()) {
            return Err(ExecError::Execute(io::Error::other(
                "it resolves to the gran executable",
            )));
        }
    }
    Ok(sibling)
}

/// Reads the installed server's version line from the early, single-threaded command.
/// A lookup refusal is an error, and a failed probe returns `Ok(None)`.
pub(super) fn read_server_version(
    credentials: &ProcessCredentials,
) -> Result<Option<String>, ExecError> {
    let server = resolve_sibling(SERVER_EXECUTABLE, credentials, ExecPolicy::CheckSelfLink)?;
    let mut command = Command::new(server);
    command.arg("--version");
    Ok(probe_version(command, VERSION_TIMEOUT))
}

/// Runs the version probe with stop signals blocked through child cleanup.
/// Leaves SIGCHLD at its default action, because gran exits after this answer.
fn probe_version(command: Command, timeout: Duration) -> Option<String> {
    // An inherited SIGCHLD ignore makes the kernel collect the child: its status
    // would be lost, and its PID could name another process when gran ends it.
    replace_action(libc::SIGCHLD, Action::Default).ok()?;
    let stops = set_of(&[libc::SIGHUP, libc::SIGINT, libc::SIGTERM]);
    let previous = change_mask(libc::SIG_BLOCK, &stops).ok()?;
    // The child inherits this mask, so cleanup uses SIGKILL.
    let version = spawn_version_probe(command)
        .ok()
        .and_then(|(reader, child)| finish_version_probe(reader, child, timeout));
    let _ = change_mask(libc::SIG_SETMASK, &previous);
    version
}

/// Starts the version command with a nonblocking reader for its stdout.
fn spawn_version_probe(mut command: Command) -> io::Result<(UnixStream, Child)> {
    // A socket pair lets the reader stay nonblocking even if a descendant holds stdout open.
    let (reader, writer) = UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    let child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .spawn()?;
    Ok((reader, child))
}

/// Collects the probe's answer or attempts to end and reap its child.
fn finish_version_probe(reader: UnixStream, mut child: Child, timeout: Duration) -> Option<String> {
    let version = read_version_line(reader, &mut child, timeout);
    if version.is_none() {
        // Dropping a Child does not stop or reap it.
        let _ = kill_and_reap(&mut child, Child::kill);
    }
    version
}

/// Ends and reaps `child`. A failed kill is not waited for, because that wait
/// has no bound.
fn kill_and_reap(
    child: &mut Child,
    kill: impl FnOnce(&mut Child) -> io::Result<()>,
) -> io::Result<()> {
    kill(child)?;
    child.wait().map(drop)
}

/// Reads one complete line and checks the exit status when it is available.
fn read_version_line(
    mut reader: UnixStream,
    child: &mut Child,
    timeout: Duration,
) -> Option<String> {
    let started = TokioSyncRuntime.now().into_std();
    // The extra byte distinguishes an answer at the limit from a longer one.
    let mut bytes = [0; VERSION_STDOUT_LIMIT + 1];
    let mut count = 0;
    let mut eof = false;
    loop {
        // Taken before the checks below, so that they run once more after the limit.
        let remaining = timeout.saturating_sub(started.elapsed());
        if !eof {
            match reader.read(bytes.get_mut(count..)?) {
                Ok(0) => eof = true,
                Ok(read) => {
                    count = count.checked_add(read)?;
                    if count > VERSION_STDOUT_LIMIT {
                        return None;
                    }
                    continue;
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                Err(_) => return None,
            }
        }
        if eof {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break,
                Ok(None) => {}
                _ => return None,
            }
        }
        if remaining.is_zero() {
            return None;
        }
        std::thread::park_timeout(remaining.min(Duration::from_millis(10)));
    }
    let line = bytes.get(..count)?.strip_suffix(b"\n")?;
    let version = line.strip_prefix(b"granary-server ")?;
    if version.is_empty() || !version.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    std::str::from_utf8(line).ok().map(str::to_owned)
}
