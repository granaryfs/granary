// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The signals that stop a mount: SIGHUP, which a closed terminal or SSH
//! session can send, SIGINT and SIGTERM. Once the mount is about to
//! exist each of them asks for the same shutdown; a SIGINT or SIGTERM can also
//! cut one short, a SIGHUP never does. Before that they end the process, as
//! they do without a handler, subject to inherited ignores until the first wait.
//!
//! They stay BLOCKED in every thread, and one thread takes them. So none is
//! lost while a handler changes, and the helpers that mount and unmount
//! inherit the blocked signals: a terminal signals the whole process group, on
//! Ctrl-C too, and a helper it killed could leave a dead mount behind.
//!
//! A mount started with SIGHUP ignored, as `nohup` does, keeps ignoring it. An
//! ignored SIGINT or SIGTERM still stops a mount: a script's background
//! command starts with SIGINT ignored, and `kill -INT` must reach it.

use super::Exit;
use crate::signals::{self, Target, change_mask, set_of};
use granary_client::SyncRuntime as _;
use std::io::{self, Read as _};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Duration;
use tokio::time::Instant;

/// What a stop signal does now.
enum Route {
    /// No thread takes the signals: the mount must not start.
    Unwatched,
    /// Nothing is mounted yet: end the process, unless the signal is in this
    /// mask of those ignored since before the program was loaded.
    Starting(u128),
    /// Ask the coordinator to stop.
    Serving(Serving),
}

/// A mount that exists or is about to.
struct Serving {
    coordinator: mpsc::Sender<Exit>,
    /// Since when the main thread is in a [`HelperWait`].
    helper_wait_since: Option<Instant>,
    /// How long that may last before a SIGINT or SIGTERM ends the process.
    helper_timeout: Duration,
}

/// One per process. The watching thread holds the lock while acting on a
/// signal, so [`arm`] cannot change the route mid-action.
static ROUTE: Mutex<Route> = Mutex::new(Route::Unwatched);

/// Lock the route, also after a panic: each change of it is one assignment, so it
/// is whole.
fn lock_route() -> MutexGuard<'static, Route> {
    ROUTE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Take the stop signals over for this process, except an ignored SIGHUP. Call
/// it before the process starts its first thread: a thread that does not block
/// a signal lets it end the process at any time.
/// # Errors
/// The dispositions cannot be read, the system refuses to block the signals or
/// to take them, or the thread cannot start. The caller must not mount.
pub(crate) fn watch() -> io::Result<()> {
    // All threads ignore the same signals, and Linux before 3.17 has no
    // `/proc/thread-self`.
    let ignored = mask_of(&read_status("/proc/self/status")?, "SigIgn:")?;
    // Taking an ignored SIGHUP over would end a mount that `nohup` protects.
    let stops = if holds(ignored, libc::SIGHUP) {
        set_of(&[libc::SIGINT, libc::SIGTERM])
    } else {
        set_of(&[libc::SIGHUP, libc::SIGINT, libc::SIGTERM])
    };
    change_mask(libc::SIG_BLOCK, &stops)?;
    // One that was held back since before the program was loaded, for this
    // thread alone perhaps, ends the process here. A refusal shows here too,
    // before anything is mounted.
    while let Some(signal) = signals::take_pending(&stops)? {
        act(signal, &Route::Starting(ignored));
    }
    // Held until the route is set, so that a thread that fails at once still
    // has the last word on it.
    let mut route = lock_route();
    std::thread::Builder::new()
        .name("stop-signals".to_owned())
        .spawn(move || {
            follow(
                || signals::take(&stops),
                |failure| {
                    crate::terminal::write_line(format_args!(
                        "gran mount: stopping, because SIGHUP, SIGINT and SIGTERM can no longer be handled: {failure}"
                    ));
                },
            );
        })?;
    *route = Route::Starting(ignored);
    Ok(())
}

/// Honors INT and TERM during startup from the first retry pause onward.
pub(super) fn accept_startup_stops() {
    if let Route::Starting(ignored) = &mut *lock_route() {
        // An inherited ignored SIGHUP was left out of the watched set.
        *ignored = 0;
    }
}

/// From now on a stop signal asks the coordinator behind `tx` to stop. Call it
/// before the kernel mount exists.
/// # Errors
/// Nothing watches the signals, so one could end the process without a
/// shutdown.
pub(super) fn arm(tx: mpsc::Sender<Exit>) -> io::Result<()> {
    arm_with_helper_timeout(granary_fuse::FUSERMOUNT_TIMEOUT, tx)
}

/// Sends stop signals to `coordinator` from now on, and lets a SIGINT or
/// SIGTERM end the process once a [`HelperWait`] has lasted `helper_timeout`.
/// Tests choose that time; [`arm`] passes the production one.
/// # Errors
/// Nothing watches the signals.
pub(super) fn arm_with_helper_timeout(
    helper_timeout: Duration,
    coordinator: mpsc::Sender<Exit>,
) -> io::Result<()> {
    let mut route = lock_route();
    if matches!(*route, Route::Unwatched) {
        return Err(io::Error::other("the stop signals are not watched"));
    }
    *route = Route::Serving(Serving {
        coordinator,
        helper_wait_since: None,
        helper_timeout,
    });
    Ok(())
}

/// Marks that the main thread is in one call that can wait for a mount helper,
/// until this is dropped, by a panic too.
///
/// The `fuser` library runs the helper without a time limit, one that blocks
/// the stop signals does not end on Ctrl-C, and the main thread does not read
/// the coordinator's channel meanwhile. So a SIGINT or SIGTERM that comes after
/// the timeout ends the process; an earlier one waits for the coordinator as
/// always. Each wait has the full timeout.
///
/// The thread that serves the session needs none: while its helper runs the
/// main thread reads the channel, or waits for the same mount in its own call.
pub(super) struct HelperWait(());

impl HelperWait {
    /// Starts the time of this wait.
    pub(super) fn start() -> Self {
        set_helper_wait(Some(now()));
        Self(())
    }
}

impl Drop for HelperWait {
    fn drop(&mut self) {
        set_helper_wait(None);
    }
}

/// Notes since when the main thread waits for a helper, or that it does not.
/// Without an armed coordinator nothing is noted.
fn set_helper_wait(since: Option<Instant>) {
    if let Route::Serving(serving) = &mut *lock_route() {
        serving.helper_wait_since = since;
    }
}

/// Whether the main thread is in a [`HelperWait`].
#[cfg(test)]
pub(super) fn waits_for_helper() -> bool {
    matches!(&*lock_route(), Route::Serving(serving) if serving.helper_wait_since.is_some())
}

/// The time on the monotonic clock of the project's runtime seam.
fn now() -> Instant {
    granary_client::TokioSyncRuntime.now()
}

/// Act on every signal that `take` takes. If this thread cannot go on, for an
/// error or a panic, nothing can be armed from then on, and the process stops:
/// it must not live on with signals that nothing takes. Before the mount it
/// fails with exit code 1. A mount shuts down as it does for a SIGHUP, and its
/// log names that signal. `tell` can take long if the terminal does not read,
/// so it comes after the route has changed; a mount that has ended by then ends
/// the process without the message.
fn follow(mut take: impl FnMut() -> io::Result<libc::c_int>, tell: impl FnOnce(&str)) {
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        loop {
            match take() {
                Ok(signal) => act(signal, &lock_route()),
                Err(error) => return error.to_string(),
            }
        }
    }))
    .unwrap_or_else(|_| "internal failure".to_owned());
    let route = std::mem::replace(&mut *lock_route(), Route::Unwatched);
    let serving = matches!(route, Route::Serving(_));
    if serving {
        act(libc::SIGHUP, &route);
    }
    tell(&failure);
    if !serving {
        // No signal came, so the process does not end by one.
        std::process::exit(1);
    }
}

/// What one `signal` does.
fn act(signal: libc::c_int, route: &Route) {
    match route {
        Route::Serving(serving) => {
            let exit = match signal {
                libc::SIGINT => Exit::Signal("SIGINT"),
                libc::SIGTERM => Exit::Signal("SIGTERM"),
                _ => Exit::Hangup,
            };
            // Nothing is said: a terminal that does not read could hold the
            // process.
            if exit != Exit::Hangup
                && serving.helper_wait_since.is_some_and(|since| {
                    now().saturating_duration_since(since) >= serving.helper_timeout
                })
            {
                super::abort_before_exit();
                end(signal);
            }
            // Without a coordinator the process is already on its way out.
            let queued = serving.coordinator.send(exit);
            #[cfg(test)]
            if signal == libc::SIGTERM && queued.is_ok() {
                super::tests::note_startup_stop_queued();
            }
            let _ = queued;
        }
        Route::Starting(ignored) if holds(*ignored, signal) => {}
        _ => end(signal),
    }
}

/// End the process by `signal`. Nothing in a mount installs a handler for a
/// stop signal, so its action is the default one, or it is ignored. The kernel
/// drops an ignored one, and one with the default action if this is the first
/// process of a container: then the exit code says what a shell reports for a
/// process that the signal ended.
fn end(signal: libc::c_int) -> ! {
    let _ = signals::send(Target::ThisThread, signal);
    let _ = change_mask(libc::SIG_UNBLOCK, &set_of(&[signal]));
    std::process::exit(128 + signal)
}

/// The `/proc` status file at `path`.
/// # Errors
/// The file cannot be read.
pub(super) fn read_status(path: &str) -> io::Result<String> {
    let mut status = Vec::new();
    granary_client::open_regular_read(Path::new(path))?.read_to_end(&mut status)?;
    // The program's name in this file need not be UTF-8.
    Ok(String::from_utf8_lossy(&status).into_owned())
}

/// The signal mask `field` of `status`.
/// # Errors
/// The mask is missing or is not a hexadecimal number.
pub(super) fn mask_of(status: &str, field: &str) -> io::Result<u128> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        // Some architectures have 128 signals.
        .and_then(|mask| u128::from_str_radix(mask.trim(), 16).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the thread's status has no readable {field} mask"),
            )
        })
}

/// Whether `signal` is in `mask`, whose bit 0 is signal 1.
pub(super) fn holds(mask: u128, signal: libc::c_int) -> bool {
    mask & (1 << (signal - 1)) != 0
}

#[cfg(test)]
mod tests;
