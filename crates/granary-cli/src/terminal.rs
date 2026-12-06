// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Direct terminal diagnostics, independent of the telemetry and protected queues.

use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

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

/// A writer that hands each complete line to `report` (without its newline),
/// so a library's diagnostics reach stderr through [`write_line`]'s
/// bound instead of a direct, possibly blocking write. `flush` reports a
/// final partial line. Once `report` says a line did not finish in time (for
/// stderr: [`stderr_stalled`]), the destination is stalled and every later line is dropped, so the whole
/// writer waits at most one bound, however many lines follow. Lines are
/// decoded lossily: they are diagnostics, and a path in one is already shown
/// lossily.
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
