// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! SIGHUP, which a closed terminal or SSH session can send to a foreground
//! mount: once the mount is about to exist it asks for the same shutdown as
//! SIGTERM, but never cuts one short. Before that it ends the process, as it
//! does without a handler. A mount started with SIGHUP ignored, as `nohup`
//! does, keeps ignoring it.
//!
//! SIGHUP stays BLOCKED in every thread, and one thread takes it. So none is
//! lost while a handler changes, and the helpers that mount and unmount
//! inherit the blocked signal: a terminal signals the whole process group, and
//! a helper it killed could leave a dead mount behind.

use super::Exit;
use crate::signals::{self, Target, change_mask, set_of};
use std::io::{self, Read as _};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};

/// What a SIGHUP does now.
enum Route {
    /// No thread takes SIGHUP: the mount must not start.
    Unwatched,
    /// Ignored since before the program was loaded.
    Ignored,
    /// Nothing is mounted yet: end the process.
    Starting,
    /// Ask this coordinator to stop.
    Serving(mpsc::Sender<Exit>),
}

/// One per process, like the signal. The watching thread holds the lock while
/// it acts, so a SIGHUP either ends the process before [`arm`] returns or
/// reaches the coordinator.
static ROUTE: Mutex<Route> = Mutex::new(Route::Unwatched);

/// Lock the route, also after a panic: each change of it is one assignment, so it
/// is whole.
fn lock_route() -> MutexGuard<'static, Route> {
    ROUTE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Take SIGHUP over for this process, unless it is ignored. Call it before the
/// process starts its first thread: a thread that does not block SIGHUP lets
/// it end the process at any time.
/// # Errors
/// The disposition cannot be read, the system refuses to block the signal or
/// to take it, or the thread cannot start. The caller must not mount.
pub(crate) fn watch() -> io::Result<()> {
    // Taking an ignored signal over would end a mount that `nohup` protects.
    // All threads ignore the same signals, and Linux before 3.17 has no
    // `/proc/thread-self`.
    if holds_hangup(&read_status("/proc/self/status")?, "SigIgn:")? {
        *lock_route() = Route::Ignored;
        return Ok(());
    }
    let hangup = set_of(&[libc::SIGHUP]);
    change_mask(libc::SIG_BLOCK, &hangup)?;
    // One that was held back since before the program was loaded, for this
    // thread alone perhaps, ends the process here. A refusal shows here too,
    // before anything is mounted.
    if signals::take_pending(&hangup)? {
        end();
    }
    // Held until the route is set, so that a thread that fails at once still
    // has the last word on it.
    let mut route = lock_route();
    std::thread::Builder::new()
        .name("hangup".to_owned())
        .spawn(move || {
            follow(
                || signals::take(&hangup),
                |failure| {
                    crate::terminal::write_line(format_args!(
                        "gran mount: stopping, because SIGHUP can no longer be handled: {failure}"
                    ));
                },
            );
        })?;
    *route = Route::Starting;
    Ok(())
}

/// From now on a SIGHUP asks the coordinator behind `tx` to stop. Call it
/// before the kernel mount exists.
/// # Errors
/// Nothing watches SIGHUP, so it could end the process without a shutdown.
pub(super) fn arm(tx: mpsc::Sender<Exit>) -> io::Result<()> {
    let mut route = lock_route();
    match *route {
        Route::Unwatched => return Err(io::Error::other("SIGHUP is not watched")),
        Route::Ignored => {}
        Route::Starting | Route::Serving(_) => *route = Route::Serving(tx),
    }
    Ok(())
}

/// Act on every SIGHUP that `take` takes. If this thread cannot go on, for an
/// error or a panic, nothing can be armed from then on, and the process stops:
/// it must not live on with a SIGHUP that nothing takes. Before the mount it
/// fails with exit code 1. A mount shuts down as it does for a SIGHUP, and its
/// log names that signal. `tell` can take long if the terminal does not read,
/// so it comes after the route has changed; a mount that has ended by then ends
/// the process without the message.
fn follow(mut take: impl FnMut() -> io::Result<()>, tell: impl FnOnce(&str)) {
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        loop {
            match take() {
                Ok(()) => act(&lock_route()),
                Err(error) => return error.to_string(),
            }
        }
    }))
    .unwrap_or_else(|_| "internal failure".to_owned());
    let route = std::mem::replace(&mut *lock_route(), Route::Unwatched);
    let serving = matches!(route, Route::Serving(_));
    if serving {
        act(&route);
    }
    tell(&failure);
    if !serving {
        // No signal came, so the process does not end by one.
        std::process::exit(1);
    }
}

/// What one SIGHUP does.
fn act(route: &Route) {
    match route {
        // Without a coordinator the process is already on its way out.
        Route::Serving(tx) => drop(tx.send(Exit::Hangup)),
        _ => end(),
    }
}

/// End the process by SIGHUP. Nothing in a mount installs a handler for it,
/// and an ignored one is never taken over: the action is the default one.
fn end() -> ! {
    let _ = signals::send(Target::ThisThread, libc::SIGHUP);
    let _ = change_mask(libc::SIG_UNBLOCK, &set_of(&[libc::SIGHUP]));
    // The kernel drops an unhandled signal of a container's first process.
    std::process::exit(128 + libc::SIGHUP)
}

/// The `/proc` status file at `path`.
/// # Errors
/// The file cannot be read.
fn read_status(path: &str) -> io::Result<String> {
    let mut status = Vec::new();
    granary_client::open_regular_read(Path::new(path))?.read_to_end(&mut status)?;
    // The program's name in this file need not be UTF-8.
    Ok(String::from_utf8_lossy(&status).into_owned())
}

/// Whether SIGHUP, bit 0, is in the signal mask `field` of `status`.
/// # Errors
/// The mask is missing or is not a hexadecimal number.
fn holds_hangup(status: &str, field: &str) -> io::Result<bool> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        // Some architectures have 128 signals.
        .and_then(|mask| u128::from_str_radix(mask.trim(), 16).ok())
        .map(|mask| mask & 1 == 1)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the thread's status has no readable {field} mask"),
            )
        })
}

#[cfg(test)]
mod tests;
