// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The signal calls that the shell of `gran explore`, a mount and the start of
//! an installed sibling program share: the calling thread's signal mask, the
//! action for a signal, waiting for a blocked signal, and sending one.

use std::io;

/// Who gets a signal from [`send`].
#[derive(Clone, Copy)]
pub(crate) enum Target {
    /// Every process in this process's group.
    Group,
    /// The calling thread alone.
    ThisThread,
}

/// What [`replace_action`] makes a signal do.
#[derive(Clone, Copy)]
pub(crate) enum Action {
    Default,
    Ignore,
    /// Runs a function that may only do what is safe in a signal handler.
    Handler(extern "C" fn(libc::c_int)),
}

/// The set that holds `signals`. A number that names no signal is left out.
#[expect(
    unsafe_code,
    reason = "build a signal set, which only the C library can fill"
)]
pub(crate) fn set_of(signals: &[libc::c_int]) -> libc::sigset_t {
    // SAFETY: sigset_t is plain C data, valid when zeroed. It starts zeroed
    // rather than uninitialized because a C library may write only the part
    // that the kernel uses. Both calls borrow the set for their duration.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        for &signal in signals {
            libc::sigaddset(&raw mut set, signal);
        }
        set
    }
}

/// Change the calling thread's signal mask as `how` says: `SIG_BLOCK`,
/// `SIG_UNBLOCK` or `SIG_SETMASK`. The mask before.
/// # Errors
/// The system refuses the call; the mask is as before.
#[expect(
    unsafe_code,
    reason = "change the calling thread's signal mask and keep the previous one"
)]
pub(crate) fn change_mask(how: libc::c_int, set: &libc::sigset_t) -> io::Result<libc::sigset_t> {
    // SAFETY: sigset_t is plain C data, valid when zeroed; the call may fill
    // only part of `previous`. It reads one set and fills the other for its
    // duration only, and refuses a `how` that it does not know.
    unsafe {
        let mut previous: libc::sigset_t = std::mem::zeroed();
        outcome(libc::pthread_sigmask(
            how,
            &raw const *set,
            &raw mut previous,
        ))?;
        Ok(previous)
    }
}

/// Set what `signal` does in this process. The action before.
/// # Errors
/// The system refuses the call; the action is as before.
#[expect(
    unsafe_code,
    reason = "set the action for a signal and keep the previous one"
)]
pub(crate) fn replace_action(signal: libc::c_int, action: Action) -> io::Result<libc::sigaction> {
    let handler = match action {
        Action::Default => libc::SIG_DFL,
        Action::Ignore => libc::SIG_IGN,
        Action::Handler(handler) => handler as *const () as libc::sighandler_t,
    };
    // SAFETY: sigaction is a C data record; zeroed fields are replaced or
    // initialized before use. The handler is SIG_DFL, SIG_IGN or a static
    // extern C function of the expected type; the only one passed today,
    // capture_signal of the explore console, does nothing but an atomic update.
    // No SA_RESTART: a blocked terminal write returns early when a watched
    // signal arrives.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler;
        libc::sigemptyset(&raw mut action.sa_mask);
        // Zeroed, not uninitialized: musl on x86-64 writes only part of
        // the previous disposition (8 bytes of the mask, no sa_restorer).
        let mut previous: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(signal, &raw const action, &raw mut previous) == 0 {
            Ok(previous)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// Wait for one signal of `set`, which the caller blocks in every thread first,
/// take it and answer its number.
/// # Errors
/// The system refuses the wait.
#[cfg(target_os = "linux")]
pub(crate) fn take(set: &libc::sigset_t) -> io::Result<libc::c_int> {
    take_within(set, None)
}

/// Take one signal of `set`, which the caller blocks first, if one is already
/// waiting, and answer its number.
/// # Errors
/// The system refuses the call.
#[cfg(target_os = "linux")]
pub(crate) fn take_pending(set: &libc::sigset_t) -> io::Result<Option<libc::c_int>> {
    let at_once = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    match take_within(set, Some(&at_once)) {
        Ok(signal) => Ok(Some(signal)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

/// Takes one signal of `set`. The timeout is zero or none, because an
/// interrupted wait starts again with the whole of it.
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "take a blocked signal, which has no safe call that reports a refusal"
)]
fn take_within(set: &libc::sigset_t, timeout: Option<&libc::timespec>) -> io::Result<libc::c_int> {
    let timeout = timeout.map_or(std::ptr::null(), std::ptr::from_ref);
    loop {
        // SAFETY: sigtimedwait reads the initialized set and the timeout for
        // the call only. A null timeout means none, and with a null information
        // pointer it writes nothing.
        let signal = unsafe { libc::sigtimedwait(&raw const *set, std::ptr::null_mut(), timeout) };
        if signal != -1 {
            return Ok(signal);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Send `signal` to `target`.
/// # Errors
/// The system refuses the signal.
#[expect(
    unsafe_code,
    reason = "signal this process's own group or its calling thread"
)]
pub(crate) fn send(target: Target, signal: libc::c_int) -> io::Result<()> {
    match target {
        // SAFETY: kill takes no pointers; pid 0 names this process group.
        Target::Group => match unsafe { libc::kill(0, signal) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        },
        // SAFETY: pthread_self identifies the calling thread, which exists for
        // the call.
        Target::ThisThread => outcome(unsafe { libc::pthread_kill(libc::pthread_self(), signal) }),
    }
}

/// The result of a call that returns its error number instead of setting
/// `errno`.
fn outcome(error: libc::c_int) -> io::Result<()> {
    match error {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

#[cfg(test)]
mod tests;
