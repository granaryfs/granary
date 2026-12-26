// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Direct terminal diagnostics, independent of the telemetry and protected queues.

use std::fmt;
use std::fs::File;
use std::io::{self, IsTerminal as _, Write};
use std::os::fd::AsFd as _;
use std::os::unix::fs::FileTypeExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use granary_client::publication_config::CredentialContext;
use granary_client::{InstantClock, MonotonicClock as _};
use granary_net::pin::SpkiPin;

/// Match the sink's shutdown allowance: enough for an ordinary stderr drain,
/// without letting a stalled destination hold process termination indefinitely.
const WRITE_BOUND: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Color {
    #[default]
    Auto,
    Always,
    Never,
}

impl Color {
    pub(crate) const VALUES: &[&str] = &["auto", "always", "never"];

    pub(crate) fn parse(value: &std::ffi::OsStr) -> Result<Self, String> {
        match value.to_str() {
            Some("auto") => Ok(Self::Auto),
            Some("always") => Ok(Self::Always),
            Some("never") => Ok(Self::Never),
            _ => Err("--color: expected auto, always, or never".into()),
        }
    }

    pub(crate) fn enabled(self, terminal: bool) -> bool {
        self.enabled_with(terminal, |name| std::env::var_os(name))
    }

    /// `auto` colors a terminal unless a nonempty `NO_COLOR` or `TERM=dumb`
    /// is set; `always` and `never` ignore both.
    fn enabled_with(
        self,
        terminal: bool,
        env: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => {
                terminal
                    && env("NO_COLOR").is_none_or(|value| value.is_empty())
                    && env("TERM").as_deref() != Some(std::ffi::OsStr::new("dumb"))
            }
        }
    }
}

/// Quote one POSIX shell word if it can be rendered literally on a
/// single terminal line.
pub(crate) fn shell_word(value: &std::ffi::OsStr) -> Option<String> {
    let value = value.to_str()?;
    (one_line(value) == value).then(|| shell_quote(value))
}

/// Quote text already known to fit on a single terminal line, such as
/// the fields of a validated connection card.
pub(crate) fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Explains which input the operator needs to supply to run the command.
pub(crate) fn command_input_remedy(command: &str, input: &str) -> String {
    format!(
        "Supply {input} when running {command}; its value cannot be included in a terminal command."
    )
}

/// Gives the next step after a journal path-limit refusal, ending with a safe retry.
pub(crate) fn path_limit_diagnostic(
    error: &impl fmt::Display,
    command: &str,
    retry: Result<String, &str>,
) -> String {
    let refusal = one_line(&error.to_string());
    match retry {
        Ok(next) => format!(
            "{refusal}. The store keeps any saved local changes, so use another store to publish a version that fits the journal limits, then run:\n{next}"
        ),
        Err(input) => format!(
            "{refusal}. The store keeps any saved local changes, so use another store to publish a version that fits the journal limits, then run {command} again.\n{}",
            command_input_remedy(command, input)
        ),
    }
}

/// Appends the recorded TLS pins using the spelling accepted by `--pin`.
pub(crate) fn write_recorded_tls_pins(diagnostic: &mut String, pins: &[SpkiPin]) {
    use std::fmt::Write as _;

    for pin in pins {
        let _ = write!(
            diagnostic,
            "\n  TLS pin {}",
            granary_net::config::render_tls_pin(pin)
        );
    }
}

/// Returns the exact recorded scope as settings that can be used in a command.
pub(crate) fn recorded_scope_settings(
    scope: &granary_core::retained_submission::Scope,
) -> Option<(&str, &[SpkiPin], CredentialContext)> {
    use granary_client::publication_config::publication_scope;

    let endpoint = std::str::from_utf8(&scope.authority_base).ok()?;
    let context =
        CredentialContext::new(std::str::from_utf8(&scope.credential_context).ok()?).ok()?;
    if context.as_str().starts_with('-')
        || one_line(endpoint) != endpoint
        || &publication_scope(endpoint, &scope.pins, &context).ok()? != scope
    {
        return None;
    }
    Some((endpoint, &scope.pins, context))
}

/// Renders a writable store refusal with safe recorded values and a retry or remedy.
pub(crate) fn writable_store_diagnostic<'a>(
    error: &granary_client::WritableStartError,
    command: &str,
    retry_notice: Option<&str>,
    retry: impl FnOnce(Option<(&str, &[SpkiPin], &CredentialContext)>) -> Result<String, &'a str>,
) -> Option<String> {
    use granary_client::WritableStartError;
    use std::fmt::Write as _;

    if error.name() == "path bounds" {
        return Some(path_limit_diagnostic(error, command, retry(None)));
    }
    if error.name() == "WritableStoreReplaced" {
        let mut diagnostic = one_line(&error.to_string());
        diagnostic.push('.');
        if let Some(notice) = retry_notice {
            let _ = write!(diagnostic, "\n{notice}");
        }
        diagnostic.push_str("\nMount the disk with the store first.");
        let next = retry(None).unwrap_or_else(|input| command_input_remedy(command, input));
        let _ = write!(diagnostic, "\n{next}");
        return Some(diagnostic);
    }
    let WritableStartError::WritableStoreScopeDiffers { recorded, .. } = error else {
        return None;
    };

    let mut diagnostic = one_line(&error.to_string());
    diagnostic.push('.');
    let settings = recorded.as_deref().and_then(recorded_scope_settings);
    if let Some((endpoint, pins, context)) = &settings {
        let _ = write!(
            diagnostic,
            "\nThese values were recorded in this store by an earlier use.\n  Endpoint {endpoint}"
        );
        write_recorded_tls_pins(&mut diagnostic, pins);
        let _ = write!(diagnostic, "\n  Credential context {}", context.as_str());
    }
    diagnostic.push_str("\nFor a deliberate change, use a new store directory and keep this one.");
    if let Some(notice) = retry_notice {
        let _ = write!(diagnostic, "\n{notice}");
    }
    if let Some((endpoint, pins, context)) = settings {
        match retry(Some((endpoint, pins, &context))) {
            Ok(command) => {
                let _ = write!(
                    diagnostic,
                    "\nIf you recognise these values, run:\n{command}"
                );
            }
            Err(input) => {
                let _ = write!(diagnostic, "\n{}", command_input_remedy(command, input));
            }
        }
    } else {
        diagnostic.push_str("\nRecorded values are unavailable.\nCheck --endpoint and --credential-context before retrying.");
    }
    Some(diagnostic)
}

/// `text` with every control character (newline, carriage return, escape,
/// next line U+0085, and the rest) and the Unicode line and paragraph
/// separators (U+2028, U+2029) written as their Rust escapes, so it prints
/// as one line for terminals and for Unicode-aware line splitting alike, and
/// cannot drive the terminal. Printable text, non-ASCII included, is kept.
pub(crate) fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Set once a [`write_line`] does not finish within its bound: stderr is
/// stalled for the rest of the process, as far as a caller that checks
/// [`stderr_stalled`] is concerned.
static STDERR_STALLED: AtomicBool = AtomicBool::new(false);

/// Write a terminal diagnostic to stderr, including its trailing newline.
pub(crate) fn write_line(message: fmt::Arguments<'_>) {
    let finished = write_line_to(std::io::stderr(), message, WRITE_BOUND);
    if !finished {
        STDERR_STALLED.store(true, Ordering::Relaxed);
    }
}

/// Whether a [`write_line`] in this process has missed its bound.
pub(crate) fn stderr_stalled() -> bool {
    STDERR_STALLED.load(Ordering::Relaxed)
}

/// Write complete, pre-rendered recovery report lines directly to the OS.
/// Return the confirmed prefix and the reason delivery stopped, if any. The
/// output worker keeps its share of the delivery lease even after a timeout.
pub(crate) fn write_recovery_reports(
    lines: Vec<String>,
    lease: impl Send + 'static,
) -> (usize, Option<&'static str>) {
    write_recovery_reports_to(checked_recovery_stderr, lines, lease, WRITE_BOUND)
}

fn checked_recovery_stderr() -> io::Result<File> {
    let fd = std::io::stderr().as_fd().try_clone_to_owned()?;
    let file = File::from(fd);
    let kind = file.metadata()?.file_type();
    if kind.is_file() || kind.is_fifo() || (kind.is_char_device() && file.is_terminal()) {
        Ok(file)
    } else {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn write_recovery_reports_to<W: Write>(
    destination: impl FnOnce() -> io::Result<W> + Send + 'static,
    lines: Vec<String>,
    lease: impl Send + 'static,
    bound: Duration,
) -> (usize, Option<&'static str>) {
    const UNSUPPORTED: &str = "stderr destination unsupported";
    const FAILED: &str = "stderr write failed";
    const EXPIRED: &str = "stderr deadline expired";

    let total = lines.len();
    if total == 0 {
        return (0, None);
    }
    let clock = InstantClock::default();
    let Some(started) = clock.start() else {
        return (0, Some(EXPIRED));
    };
    let remaining = Arc::new(move || {
        clock
            .elapsed(&started)
            .map_or(Duration::ZERO, |elapsed| bound.saturating_sub(elapsed))
    });
    let worker_remaining = Arc::clone(&remaining);
    let (confirmed, confirmations) = mpsc::channel();
    let worker = std::thread::Builder::new().spawn(move || {
        let _lease = lease;
        let Ok(mut destination) = destination() else {
            let _ = confirmed.send(Err(UNSUPPORTED));
            return;
        };
        for line in lines {
            let result = loop {
                if worker_remaining().is_zero() {
                    break Err(EXPIRED);
                }
                match destination.write(line.as_bytes()) {
                    Ok(count) if count == line.len() => break Ok(()),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    _ => break Err(FAILED),
                }
            };
            if confirmed.send(result).is_err() || result.is_err() {
                return;
            }
        }
    });
    if worker.is_err() {
        return (0, Some(FAILED));
    }

    for prefix in 0..total {
        let confirmation = confirmations.recv_timeout(remaining());
        // A queued confirmation can be received after the deadline. Freeze
        // the prefix before counting any such confirmation.
        if remaining().is_zero() {
            return (prefix, Some(EXPIRED));
        }
        match confirmation {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => return (prefix, Some(reason)),
            Err(mpsc::RecvTimeoutError::Disconnected) => return (prefix, Some(FAILED)),
            Err(mpsc::RecvTimeoutError::Timeout) => return (prefix, Some(EXPIRED)),
        }
    }
    (total, None)
}

/// Attempt a complete diagnostic directly, waiting at most `bound` for its I/O.
///
/// A dedicated thread owns the destination and performs both the write and flush;
/// the caller waits on completion, never queue admission. On timeout the worker
/// is detached, so exit can proceed even if stderr's lock or write blocks forever.
/// Missing or partial output is an accepted outcome when the destination cannot
/// drain within the bound. Write errors and failure to start a worker also lose
/// the diagnostic; none may change the caller's exit code or trigger a panic.
/// No join follows the timeout. Returns whether the worker finished within the
/// bound (a failed write that returned in time counts as finished).
pub(crate) fn write_line_to<W: Write + Send + 'static>(
    mut destination: W,
    message: fmt::Arguments<'_>,
    bound: Duration,
) -> bool {
    let bytes = format!("{message}\n").into_bytes();
    let (done, finished) = mpsc::channel();
    // Builder returns an error instead of panicking if a thread cannot start,
    // which also makes this usable from inside the process's panic hook.
    if std::thread::Builder::new()
        .spawn(move || {
            let _ = destination
                .write_all(&bytes)
                .and_then(|()| destination.flush());
            let _ = done.send(());
        })
        .is_ok()
    {
        return finished.recv_timeout(bound).is_ok();
    }
    false
}

/// Hand each complete line to `report` without its newline, decoding
/// diagnostics lossily. `flush` reports a final partial line. With
/// [`write_line`], each attempt has its own timeout. Once `report` returns
/// false, the writer drops all later lines without waiting again.
pub(crate) struct BoundedLines<R: FnMut(fmt::Arguments<'_>) -> bool> {
    pending: Vec<u8>,
    stalled: bool,
    report: R,
}

impl<R: FnMut(fmt::Arguments<'_>) -> bool> BoundedLines<R> {
    pub(crate) fn new(report: R) -> Self {
        Self {
            pending: Vec::new(),
            stalled: false,
            report,
        }
    }

    fn send(&mut self, line: &[u8]) {
        if !self.stalled {
            let text = String::from_utf8_lossy(line);
            self.stalled = !(self.report)(format_args!("{text}"));
        }
    }
}

impl<R: FnMut(fmt::Arguments<'_>) -> bool> Write for BoundedLines<R> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.pending.extend_from_slice(bytes);
        while let Some(end) = self.pending.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            self.send(line.strip_suffix(b"\n").unwrap_or(&line));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.send(&line);
        }
        Ok(())
    }
}

/// Replace the synchronous default hook before startup can hold any senders.
/// Returning leaves Rust's configured unwind/abort behavior and exit status intact.
pub(crate) fn install_panic_hook() {
    std::panic::set_hook(panic_hook(write_line));
}

/// The hook `install_panic_hook` installs, with its reporter as a parameter so a
/// test can install the real closure and observe what a panic reports.
pub(crate) fn panic_hook(
    report: fn(fmt::Arguments<'_>),
) -> Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Sync + Send + 'static> {
    Box::new(move |_| report_panic(report))
}

/// Report only the failure class. The hook takes no panic input: payloads,
/// thread names, locations and backtraces can carry operator data.
/// The reporter remains injectable to verify bounded delivery before unwinding.
pub(crate) fn report_panic(report: impl FnOnce(fmt::Arguments<'_>)) {
    report(format_args!("gran: panic: internal failure"));
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::{shell_command, shell_command_args};
