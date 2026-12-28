// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Ask `gran newest` which version a release with `--replace` starts from.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use granary_core::hash::GrainId;
use granary_core::root::VolumeName;
use granary_core::rootstore::is_reserved_seq;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::Command;
use tokio::runtime::Builder;
use tokio::time::timeout;

use super::{Connection, GranProcess, PUBLISH_REPORT_LIMIT, PublisherKeys, command_failure, field};
use crate::nix_release::preflight::{CommandOutput, STDERR_KEEP};
use granary_bench::json::Json;

/// `gran newest` stops looking for the answer after 45 seconds. The rest is for its work
/// before and after that.
const LIMIT: Duration = Duration::from_mins(1);

/// What a `gran` without `gran newest` says about the command.
const UNKNOWN_COMMAND: &[u8] = b"gran: unknown command;";

const WRONG: &str = "it gave a wrong answer";

/// Why the newest version is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewestError {
    /// This `gran` has no `gran newest`.
    TooOld(PathBuf),
    /// The newest version was signed by a key that this call does not trust.
    UnknownSigner(String),
    /// `gran newest` did not run, did not end, or refused, for this reason.
    Failed(String),
}

impl std::fmt::Display for NewestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooOld(gran) => write!(
                f,
                "{} is too old for --replace with an authority: it has no `gran newest`",
                gran.display()
            ),
            Self::UnknownSigner(reason) | Self::Failed(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for NewestError {}

impl GranProcess {
    /// Ask for the root of the newest version, or `None` for an empty volume
    /// whose name the server confirms.
    ///
    /// This blocks until gran ends, for about a minute at most.
    ///
    /// # Errors
    /// The newest version is not known.
    ///
    /// # Panics
    /// It is called from an async task: it waits on a runtime of its own.
    pub fn newest_root(
        &self,
        volume: &VolumeName,
        connection: &Connection,
        publisher_keys: &PublisherKeys,
    ) -> Result<Option<GrainId>, NewestError> {
        let mut args: Vec<OsString> = vec!["newest".into(), volume.as_str().into()];
        publisher_keys.append_to(&mut args);
        connection.append_to(&mut args);
        args.push("--json".into());
        let output = self
            .run_within(&args, LIMIT)
            .map_err(|e| NewestError::Failed(format!("run gran newest: {e}")))?;
        if output.status == Some(2)
            && output.stdout.is_empty()
            && output.stderr.starts_with(UNKNOWN_COMMAND)
        {
            return Err(NewestError::TooOld(self.executable.clone()));
        }
        read_answer(&output, volume)
    }

    /// Run gran and keep a limited part of its output. If it does not end within
    /// `limit`, or prints too much, stop it and wait for it.
    ///
    /// The call of `gran publish` has no limit, and a wait of the standard library
    /// cannot have one. A process that gran started and that keeps a pipe open
    /// does not delay the return after the limit.
    fn run_within(&self, args: &[OsString], limit: Duration) -> io::Result<CommandOutput> {
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let mut child = {
            let _entered = runtime.enter();
            Command::new(&self.executable)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?
        };
        let pipes = child.stdout.take().zip(child.stderr.take());
        let (stdout, stderr) = pipes.ok_or_else(|| io::Error::other("missing gran output pipe"))?;
        let stderr = runtime.spawn(read_stderr(stderr));
        let end = async {
            let stdout = read_stdout(stdout).await?;
            let stderr = stderr.await??;
            Ok(CommandOutput {
                status: child.wait().await?.code(),
                stdout,
                stderr,
            })
        };
        let output = runtime.block_on(async { timeout(limit, end).await });
        let output = output.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("it did not end within {} seconds", limit.as_secs()),
            ))
        });
        if output.is_err() {
            runtime.block_on(child.kill())?;
        }
        output
    }
}

/// Read stdout to its end, or refuse more than a report can have.
async fn read_stdout(stdout: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stdout
        .take((PUBLISH_REPORT_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > PUBLISH_REPORT_LIMIT {
        return Err(io::Error::other("it printed too much"));
    }
    Ok(bytes)
}

/// Keep the first bytes of stderr, and read the rest so that gran can end.
async fn read_stderr(mut stderr: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    (&mut stderr)
        .take(STDERR_KEEP as u64)
        .read_to_end(&mut kept)
        .await?;
    tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await?;
    Ok(kept)
}

/// Read the version from the one line that `gran newest --json` prints. `gran`
/// ends an error with status 1, or 2 for wrong usage.
fn read_answer(
    output: &CommandOutput,
    volume: &VolumeName,
) -> Result<Option<GrainId>, NewestError> {
    let detail = |reason: &str| {
        format!(
            "gran newest: {reason} ({})",
            command_failure(output.status, &output.stderr)
        )
    };
    let failed = |reason: &str| NewestError::Failed(detail(reason));
    let wrong = || failed(WRONG);
    let line = std::str::from_utf8(&output.stdout).map_err(|_| wrong())?;
    let line = line.strip_suffix('\n').unwrap_or(line);
    // The parser would skip white space around the object.
    if line.contains('\n') || !line.starts_with('{') || !line.ends_with('}') {
        return Err(wrong());
    }
    let answer = Json::parse(line).map_err(|_| wrong())?;
    let (Json::Obj(fields), Some(Json::UInt(1))) = (&answer, field(&answer, "schema_version"))
    else {
        return Err(wrong());
    };
    let has = |name| fields.iter().any(|(field, _)| field == name);
    let asked = |found: Option<&Json>| found == Some(&Json::s(volume.as_str()));
    let named = field(&answer, "volume");
    match (has("newest"), has("error"), output.status) {
        (true, false, Some(0)) if asked(named) => {
            read_newest(&answer, volume).map_err(|reason| failed(&reason))
        }
        (false, true, Some(status @ (1 | 2))) => {
            let error = field(&answer, "error");
            let text = |name| match error.and_then(|error| field(error, name)) {
                Some(Json::Str(text)) => Some(text),
                _ => None,
            };
            match (text("kind"), text("message")) {
                // Only wrong usage can come before gran knows the volume.
                (Some(kind), Some(message))
                    if (kind == "usage") == (status == 2)
                        && (asked(named) || named == Some(&Json::Null) && status == 2) =>
                {
                    // Gran also uses "untrusted" for a bad signature.
                    let unknown_signer = kind == "untrusted"
                        && message
                            .strip_prefix("version ")
                            .and_then(|text| {
                                text.strip_suffix(" is not signed with a trusted publisher key")
                            })
                            .is_some_and(|seq| seq.parse::<u64>().is_ok());
                    if unknown_signer {
                        Err(NewestError::UnknownSigner(detail(message)))
                    } else {
                        Err(failed(message))
                    }
                }
                _ => Err(wrong()),
            }
        }
        _ => Err(wrong()),
    }
}

fn read_newest(answer: &Json, volume: &VolumeName) -> Result<Option<GrainId>, String> {
    let version = match (field(answer, "newest"), field(answer, "name_confirmed")) {
        (Some(Json::Null), Some(Json::Bool(true))) => return Ok(None),
        (Some(Json::Null), Some(Json::Bool(false))) => {
            return Err(format!(
                "the server did not confirm that it has a volume named {}. Check --volume and \
                 --endpoint",
                volume.as_str()
            ));
        }
        (Some(version), Some(Json::Bool(true))) => version,
        _ => return Err(WRONG.into()),
    };
    match (field(version, "seq"), field(version, "id")) {
        (Some(Json::UInt(seq)), Some(Json::Str(id))) if !is_reserved_seq(*seq) => {
            id.parse().map(Some).ok()
        }
        _ => None,
    }
    .ok_or_else(|| WRONG.into())
}

#[cfg(test)]
mod tests;
