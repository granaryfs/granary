// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran status`: shows what the mounts of this machine are doing, and changes
//! nothing.
//!
//! `attach::status` finds the facts. This module decides which of them are a
//! problem, and names one command for the most serious one.

use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use granary_client::ConfiguredVolume;
use granary_core::clock::Clock as _;
use granary_core::mount_control::{
    CommitStopReason, Mode, PublicationStatus, ReadFailure, ReadFailureCode, Status,
};
use granary_core::root::VolumeName;
use granary_core::sheaf::Timestamp;

use super::explore::status::utc;
use super::newest::{Connection, write_answer};
use crate::attach::status::{Mount, Selection, State, mounts};
use crate::publication_report::{array, hex, number, object, optional, quote};
use crate::terminal::{one_line, shell_word};
use crate::{WallClock, process_credentials, set_id_refusal, usage};

#[cfg(test)]
mod tests;

pub(super) const HELP: &str = "\
gran status [<mountpoint> | <organization>/<volume>] [--json]\n\
\x20        Show the GranaryFS mounts of this machine and what they are doing, also when\n\
\x20        a mount hangs or its process has ended. Nothing is changed. The command uses\n\
\x20        no network and never opens a mountpoint.\n\
\x20        With a mountpoint or a name, it shows all details. A mountpoint starts with\n\
\x20        / or . and links in it are not followed.\n\
\x20        Only the user who runs a mount can ask it. For other users, root included,\n\
\x20        it is unknown.\n\
\x20        Exit status is 1 if a mount has a problem, if the given one is not there, or\n\
\x20        if the mount table cannot be read. It is 2 for wrong use, and otherwise 0,\n\
\x20        also for unknown mounts. Linux only.";
const HELP_COMMAND: &str = "gran status --help";

/// How long a read that failed because the server gave no answer counts as a
/// problem. An idle mount must not raise an alarm for ever.
const LOST_READ_COUNTS: i64 = 5 * 60;

/// The closed set of reasons in `error.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Usage,
    Credentials,
    MountTable,
    NoSuchMount,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::Credentials => "credentials",
            Self::MountTable => "mount-table",
            Self::NoSuchMount => "no-such-mount",
        }
    }
}

/// The selected mounts, or why there is no answer.
type Found = Result<Vec<Mount>, (Kind, String)>;

/// Runs before logging is set up. `refusal` says why the options before the
/// command are refused, because this command takes none for logging.
pub(crate) fn invoke(args: &[OsString], refusal: Option<&str>) -> ExitCode {
    let credentials = process_credentials();
    run(
        args,
        refusal,
        &|selection| match set_id_refusal(&credentials) {
            Some(refusal) => Err((Kind::Credentials, refusal)),
            None => mounts(selection, credentials.euid)
                .map_err(|error| (Kind::MountTable, error.to_string())),
        },
        WallClock.now().secs,
        &mut io::stdout().lock(),
        &|message| crate::terminal::write_line(message),
    )
}

/// Prints the answer to `out` and everything else through `report`. With
/// `--json`, a refusal is an answer too.
fn run(
    args: &[OsString],
    refusal: Option<&str>,
    find: &dyn Fn(&Selection) -> Found,
    now: i64,
    out: &mut dyn Write,
    report: &dyn Fn(fmt::Arguments<'_>),
) -> ExitCode {
    // It is never a value, so it counts wherever it stands.
    let json = args.iter().any(|arg| arg == "--json");
    let parsed = refusal.map_or_else(|| parse(args), |refusal| Err(refusal.to_owned()));
    let selection = match parsed {
        Ok(selection) => selection,
        Err(error) if json => {
            let answer = answer_json(&[], Some((Kind::Usage, &error)), now);
            return write_answer("gran status", &answer, 2, out, report);
        }
        Err(error) => return usage(format_args!("gran status: {error}"), HELP_COMMAND),
    };
    let found = find(&selection).and_then(|mounts| {
        if mounts.is_empty() && selection != Selection::All {
            return Err((Kind::NoSuchMount, no_such_mount(&selection)));
        }
        Ok(mounts)
    });
    match found {
        Ok(mounts) => {
            let code = u8::from(mounts.iter().any(|mount| has_problem(mount, now)));
            let answer = if json {
                answer_json(&mounts, None, now)
            } else if selection == Selection::All {
                list(&mounts, now)
            } else {
                details(&mounts, now)
            };
            write_answer("gran status", &answer, code, out, report)
        }
        Err((kind, message)) if json => {
            let answer = answer_json(&[], Some((kind, &message)), now);
            write_answer("gran status", &answer, 1, out, report)
        }
        Err((_, message)) => {
            report(format_args!("gran status: {}", one_line(&message)));
            ExitCode::FAILURE
        }
    }
}

fn parse(args: &[OsString]) -> Result<Selection, String> {
    let mut wanted = None;
    for arg in args {
        if arg == "--json" {
            continue;
        }
        if arg.as_bytes().starts_with(b"-") {
            return Err("unknown option".to_owned());
        }
        if wanted.replace(arg).is_some() {
            return Err("expected only one mountpoint or name".to_owned());
        }
    }
    let Some(wanted) = wanted else {
        return Ok(Selection::All);
    };
    if wanted.as_bytes().starts_with(b"/") || wanted.as_bytes().starts_with(b".") {
        return absolute(Path::new(wanted)).map(Selection::Path);
    }
    ConfiguredVolume::parse(wanted.as_bytes())
        .map(|name| Selection::Name(name.to_string()))
        .map_err(|error| {
            format!(
                "expected a mountpoint that starts with / or ., or \
                 <organization>/<volume>: {error}"
            )
        })
}

/// The path as the mount table writes it. Only the text changes: a look at the
/// path could wait for a mount that hangs.
fn absolute(path: &Path) -> Result<PathBuf, String> {
    if path.components().any(|part| part == Component::ParentDir) {
        return Err(
            "'..' cannot be followed without opening the path: give the path that gran status \
             lists"
                .to_owned(),
        );
    }
    std::path::absolute(path)
        .map(|path| path.components().collect())
        .map_err(|error| format!("the current folder is not known: {error}"))
}

fn no_such_mount(selection: &Selection) -> String {
    match selection {
        Selection::All => "no GranaryFS mount".to_owned(),
        Selection::Path(path) => format!(
            "no GranaryFS mount at {}. Links are not followed. Run `gran status` to list the paths",
            text(path.as_os_str().as_bytes())
        ),
        Selection::Name(name) => {
            format!("no mount of {name}. Run `gran status` to list the mounts")
        }
    }
}

/// Whether the failure still counts as a problem.
fn counts(failure: ReadFailure, now: i64) -> bool {
    !failure.code.is_transient() || now.saturating_sub(failure.at) < LOST_READ_COUNTS
}

/// Whether this mount makes the command exit with status 1.
fn has_problem(mount: &Mount, now: i64) -> bool {
    match &mount.state {
        State::Working(_, status) => {
            status.unreachable_since.is_some()
                || status
                    .read_failure
                    .is_some_and(|failure| counts(failure, now))
                || status.publication.is_some_and(|publication| {
                    publication.stalled_since.is_some()
                        || publication.stopped.is_some()
                        || publication.unsettled
                        || publication.last_failure.is_some()
                })
        }
        State::NotAnswering | State::ProcessGone { .. } => true,
        State::Unknown(_) => false,
    }
}

/// The one command for the most serious problem. It only inspects, except for a
/// mount whose process has ended.
fn next_command(mount: &Mount, now: i64) -> Option<String> {
    match &mount.state {
        State::ProcessGone { removable: true } => {
            shell_word(mount.path.as_os_str()).map(|path| format!("gran umount {path}"))
        }
        State::Working(_, status) if has_problem(mount, now) => newest_command(status),
        _ => None,
    }
}

/// `gran newest` for the volume of this mount. `None` if the process does not
/// hold everything that the command needs.
fn newest_command(status: &Status) -> Option<String> {
    if let Ok(name) = ConfiguredVolume::parse(status.volume.as_bytes()) {
        return Some(format!("gran newest {name}"));
    }
    if status.pins.is_empty() {
        return None;
    }
    let connection = Connection {
        volume: VolumeName::new(status.volume.clone()).ok()?,
        endpoint: status.server.clone()?,
        pins: status.pins.clone(),
        publisher_keys: vec![status.publisher_key?],
    };
    let arguments = connection.arguments().ok()?;
    Some(format!("gran newest {arguments}"))
}

fn failure_text(code: ReadFailureCode) -> &'static str {
    match code {
        ReadFailureCode::Unreachable => "the server gave no usable answer",
        ReadFailureCode::WrongPin => "the certificate of the server matches no TLS pin",
        ReadFailureCode::Denied => "the server refused access",
        ReadFailureCode::Missing => "the server does not have the content",
        ReadFailureCode::Damaged => "the content does not match the signed version",
        ReadFailureCode::Server => "the server answered with something else",
        ReadFailureCode::Busy => "the server was too busy",
    }
}

fn failure_name(code: ReadFailureCode) -> &'static str {
    match code {
        ReadFailureCode::Unreachable => "unreachable",
        ReadFailureCode::WrongPin => "wrong-pin",
        ReadFailureCode::Denied => "denied",
        ReadFailureCode::Missing => "missing",
        ReadFailureCode::Damaged => "damaged",
        ReadFailureCode::Server => "server",
        ReadFailureCode::Busy => "busy",
    }
}

/// The stable JSON label and the explanation for a stopped commit loop.
fn commit_stop(reason: CommitStopReason) -> (&'static str, &'static str) {
    match reason {
        CommitStopReason::OwnershipRefused => {
            ("ownership-refused", "the server refused writer ownership")
        }
        CommitStopReason::StoreFailed => {
            ("store-failed", "the local store cannot continue committing")
        }
        CommitStopReason::ViewClosed => ("view-closed", "the served view is closed"),
    }
}

/// Describes the Linux error number carried by the status reply.
pub(crate) fn commit_failure_text(code: u16) -> String {
    match code {
        4 => "publishing was interrupted",
        5 => "a commit step failed",
        9 => "the sync handle was invalid",
        11 => "publishing is temporarily unavailable",
        13 => "access was refused",
        22 => "the sync request was invalid",
        28 => "the local store ran out of space",
        30 => "the mount stopped accepting writes",
        110 => "the authority did not answer in time",
        116 => "the mount lost writer ownership",
        122 => "the quota was exhausted",
        _ => return format!("error {code}"),
    }
    .to_owned()
}

/// Adds commit problems and the amount of unpublished work to the status line.
fn publication_text(parts: &mut Vec<String>, publication: PublicationStatus) {
    let failure = publication.last_failure;
    if let Some(stopped) = publication.stopped {
        parts.push(format!("commits stopped: {}", commit_stop(stopped).1));
    } else if let Some(since) = publication.stalled_since {
        let mut text = format!("commits stalled since {}", time(since));
        if let Some(failure) = failure {
            let _ = write!(text, ": {}", commit_failure_text(failure.code));
        }
        parts.push(text);
    } else if let Some(failure) = failure {
        parts.push(format!(
            "a commit failed at {}: {}",
            time(failure.at),
            commit_failure_text(failure.code)
        ));
    }
    if publication.unsettled {
        parts.push("publication unsettled".to_owned());
    }
    if publication.unpublished_unknown {
        parts.push("amount of unpublished work unknown".to_owned());
    } else if publication.unpublished_files > 0 {
        let files = publication.unpublished_files;
        let noun = if files == 1 { "file" } else { "files" };
        parts.push(format!(
            "{files} {noun} ({} bytes) not published",
            publication.unpublished_bytes
        ));
    } else if publication.unpublished_changes {
        parts.push("changes to names or permissions not published".to_owned());
    }
}

fn time(secs: i64) -> String {
    utc(Timestamp { secs, nanos: 0 })
}

/// Bytes that are not UTF-8 as `\xNN`.
fn text(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        for byte in chunk.invalid() {
            let _ = write!(text, "\\x{byte:02x}");
        }
    }
    text
}

/// What the serving process said, if it answered.
fn answered(mount: &Mount) -> Option<(&Mode, &Status)> {
    match &mount.state {
        State::Working(mode, status) => Some((mode, status)),
        _ => None,
    }
}

fn volume(mount: &Mount) -> Option<&str> {
    answered(mount)
        .map(|(_, status)| status.volume.as_str())
        .or(mount.name.as_deref())
}

/// Whether the serving process gave the name and the mount table does not give
/// another one. Anyone who can mount can write a name into the mount table.
fn name_confirmed(mount: &Mount) -> bool {
    answered(mount).is_some_and(|(_, status)| {
        mount
            .name
            .as_ref()
            .is_none_or(|name| *name == status.volume)
    })
}

fn mode_name(mode: &Mode) -> &'static str {
    match mode {
        Mode::ReadOnly => "read-only",
        Mode::Writable { .. } => "writable",
    }
}

/// The state and its reason, in the words for scripts.
fn state_name(state: &State) -> (&'static str, Option<&'static str>) {
    match state {
        State::Working(..) => ("working", None),
        State::NotAnswering => ("not-answering", Some("no-answer")),
        State::ProcessGone { .. } => ("process-gone", Some("process-ended")),
        State::Unknown(reason) => ("unknown", Some(reason.code())),
    }
}

/// The state in one line, with everything that is wrong.
fn state_text(mount: &Mount) -> String {
    match &mount.state {
        State::Working(_, status) => {
            let mut parts = Vec::new();
            if let Some(since) = status.unreachable_since {
                parts.push(format!("server not reachable since {}", time(since)));
            }
            if let Some(failure) = status.read_failure {
                parts.push(format!(
                    "a read failed at {}: {}",
                    time(failure.at),
                    failure_text(failure.code)
                ));
            }
            if let Some(publication) = status.publication {
                publication_text(&mut parts, publication);
            }
            if parts.is_empty() {
                parts.push("working".to_owned());
            }
            parts.join(", ")
        }
        State::NotAnswering => "its process runs and does not answer".to_owned(),
        State::ProcessGone { .. } => "its process has ended".to_owned(),
        State::Unknown(reason) => format!("unknown: {}", reason.text()),
    }
}

/// One line for each mount, in columns.
fn list(mounts: &[Mount], now: i64) -> String {
    if mounts.is_empty() {
        return "No GranaryFS mounts.".to_owned();
    }
    let unknown = || "?".to_owned();
    let rows: Vec<[String; 5]> = mounts
        .iter()
        .map(|mount| {
            let answer = answered(mount);
            [
                text(mount.path.as_os_str().as_bytes()),
                volume(mount).map_or_else(unknown, str::to_owned),
                mount
                    .owner
                    .map_or_else(unknown, |owner| format!("user {owner}")),
                answer.map_or_else(unknown, |(mode, _)| mode_name(mode).to_owned()),
                answer
                    .and_then(|(_, status)| status.version)
                    .map_or_else(unknown, |version| format!("version {version}")),
            ]
            .map(|cell| one_line(&cell))
        })
        .collect();
    let widths: [usize; 5] = std::array::from_fn(|column| {
        rows.iter()
            .filter_map(|row| row.get(column))
            .map(|cell| cell.chars().count())
            .max()
            .unwrap_or(0)
    });
    let mut lines = Vec::new();
    for (mount, row) in mounts.iter().zip(&rows) {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(widths) {
            let _ = write!(line, "{cell:width$}   ");
        }
        line.push_str(&one_line(&state_text(mount)));
        lines.push(line);
        lines.extend(next_command(mount, now).map(|next| format!("  next: {next}")));
    }
    lines.join("\n")
}

/// Everything that is known about each mount.
fn details(mounts: &[Mount], now: i64) -> String {
    let mut blocks = Vec::new();
    for mount in mounts {
        let mut lines = Vec::new();
        let mut fact = |name: &str, value: String| {
            lines.push(format!("  {name}: {}", one_line(&value)));
        };
        match (answered(mount), &mount.name) {
            (None, Some(name)) => {
                fact("volume", format!("{name} (only the mount table says so)"));
            }
            (Some((_, status)), Some(name)) if *name != status.volume => fact(
                "volume",
                format!(
                    "{} (its process says so, and the mount table says {name})",
                    status.volume
                ),
            ),
            (Some((_, status)), _) => fact("volume", status.volume.clone()),
            (None, None) => (),
        }
        if let Some(owner) = mount.owner {
            fact("user", owner.to_string());
        }
        if let Some((mode, status)) = answered(mount) {
            fact("mode", mode_name(mode).to_owned());
            if let Some(version) = status.version {
                fact("version", version.to_string());
            }
            fact("started", time(status.started));
            if let Some(server) = &status.server {
                fact("server", server.clone());
            }
            if let Some(cache) = &status.cache {
                let used = cache
                    .used_bytes
                    .map_or_else(|| "unknown".to_owned(), |used| used.to_string());
                fact(
                    "cache",
                    format!(
                        "{}, uses {used} of {} bytes",
                        text(&cache.path),
                        cache.limit_bytes
                    ),
                );
            }
            if let Mode::Writable { store, .. } = mode {
                fact("store", text(store));
            }
        }
        if let Some(next) = next_command(mount, now) {
            fact("next", next);
        }
        let head = format!(
            "{}: {}",
            text(mount.path.as_os_str().as_bytes()),
            state_text(mount)
        );
        blocks.push(one_line(&head));
        blocks.append(&mut lines);
    }
    blocks.join("\n")
}

fn time_json(secs: Option<i64>) -> String {
    // The same time as RFC 3339 writes it.
    optional(
        secs.map(|secs| time(secs).replacen(' ', "T", 1).replace(" UTC", "Z"))
            .as_deref(),
    )
}

fn answer_json(mounts: &[Mount], error: Option<(Kind, &str)>, now: i64) -> String {
    let error = error.map_or_else(
        || "null".to_owned(),
        |(kind, message)| {
            object(&[
                ("kind", quote(kind.name())),
                ("message", quote(&one_line(message))),
            ])
        },
    );
    object(&[
        ("schema_version", "1".to_owned()),
        (
            "mounts",
            array(mounts.iter().map(|mount| mount_json(mount, now))),
        ),
        ("error", error),
    ])
}

/// Renders the mount's status, with null work fields when the amount is unknown.
/// Every mount has every field. Facts missing from the answer are null.
#[expect(
    clippy::too_many_lines,
    reason = "the ordered fields define one JSON schema"
)]
fn mount_json(mount: &Mount, now: i64) -> String {
    let path = mount.path.as_os_str().as_bytes();
    let (state, reason) = state_name(&mount.state);
    let (mode, status) = answered(mount).unzip();
    let cache = status.and_then(|status| status.cache.as_ref());
    let publication = status.and_then(|status| status.publication);
    let work = publication.filter(|publication| !publication.unpublished_unknown);
    let store = mode.and_then(|mode| match mode {
        Mode::Writable { store, .. } => Some(text(store)),
        Mode::ReadOnly => None,
    });
    let null = || "null".to_owned();
    let failure = status
        .and_then(|status| status.read_failure)
        .map_or_else(null, |failure| {
            object(&[
                ("reason", quote(failure_name(failure.code))),
                ("at", time_json(Some(failure.at))),
            ])
        });
    object(&[
        ("path", quote(&text(path))),
        (
            "path_hex",
            optional(
                std::str::from_utf8(path)
                    .is_err()
                    .then(|| hex(path))
                    .as_deref(),
            ),
        ),
        ("volume", optional(volume(mount))),
        ("name_confirmed", name_confirmed(mount).to_string()),
        ("owner", number(mount.owner.map(u64::from))),
        ("state", quote(state)),
        ("reason", optional(reason)),
        ("problem", has_problem(mount, now).to_string()),
        (
            "next_command",
            optional(next_command(mount, now).as_deref()),
        ),
        ("mode", optional(mode.map(mode_name))),
        ("version", number(status.and_then(|status| status.version))),
        ("started", time_json(status.map(|status| status.started))),
        (
            "server",
            optional(status.and_then(|status| status.server.as_deref())),
        ),
        (
            "cache_path",
            optional(cache.map(|cache| text(&cache.path)).as_deref()),
        ),
        (
            "cache_limit_bytes",
            number(cache.map(|cache| cache.limit_bytes)),
        ),
        (
            "cache_used_bytes",
            number(cache.and_then(|cache| cache.used_bytes)),
        ),
        ("store_path", optional(store.as_deref())),
        (
            "server_unreachable_since",
            time_json(status.and_then(|status| status.unreachable_since)),
        ),
        ("last_failed_read", failure),
        (
            "commits_stalled_since",
            time_json(publication.and_then(|p| p.stalled_since)),
        ),
        (
            "commits_stopped",
            optional(
                publication
                    .and_then(|p| p.stopped)
                    .map(|reason| commit_stop(reason).0),
            ),
        ),
        (
            "unpublished_files",
            number(work.map(|p| p.unpublished_files)),
        ),
        (
            "unpublished_bytes",
            number(work.map(|p| p.unpublished_bytes)),
        ),
        (
            "unpublished_changes",
            work.map_or_else(null, |p| p.unpublished_changes.to_string()),
        ),
        (
            "publication_unsettled",
            publication.map_or_else(null, |p| p.unsettled.to_string()),
        ),
        (
            "last_failed_commit",
            publication
                .and_then(|p| p.last_failure)
                .map_or_else(null, |failure| {
                    object(&[
                        ("code", number(Some(u64::from(failure.code)))),
                        ("at", time_json(Some(failure.at))),
                    ])
                }),
        ),
    ])
}
