// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The publisher's stop request, receipt completion claim and exit status.

use std::io;
use std::sync::atomic::{AtomicI32, Ordering};

use nix::errno::Errno;
use nix::libc;
use nix::sys::signal::{SigSet, Signal};
use nix::unistd::getpid;

use posix::disposition;

const STOP_SIGNALS: [Signal; 2] = [Signal::SIGINT, Signal::SIGTERM];
const COMPLETE: i32 = 1 << 8;
const EXITING: i32 = 1 << 9;
const SIGNAL_MASK: i32 = !(COMPLETE | EXITING);

pub(super) enum Stop {
    First,
    Repeat,
    Exiting,
}

#[derive(Default)]
pub(super) struct Interrupts(AtomicI32);

impl Interrupts {
    pub(super) fn record_stop(&self, signal: i32) -> Stop {
        // The installed handler can interrupt any thread, including before
        // that thread has initialized its test pause hook.
        self.record_stop_with(signal, || {})
    }

    fn record_stop_with(&self, signal: i32, mut before_update: impl FnMut()) -> Stop {
        match self
            .0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |state| {
                before_update();
                (state & SIGNAL_MASK == 0).then_some(state | signal)
            }) {
            Ok(state) if state & EXITING != 0 => Stop::Exiting,
            Ok(_) => Stop::First,
            Err(_) => Stop::Repeat,
        }
    }

    pub(super) fn signal(&self) -> i32 {
        self.0.load(Ordering::Relaxed) & SIGNAL_MASK
    }

    pub(super) fn begin_exit(&self) -> Option<Signal> {
        // A first signal before this transition is reported by the caller.
        // A first signal after it exits directly from the handler.
        let state = self.0.fetch_or(EXITING, Ordering::Relaxed);
        Signal::try_from(state & SIGNAL_MASK).ok()
    }

    pub(super) fn check_stop(&self) -> io::Result<()> {
        if self.signal() == 0 {
            Ok(())
        } else {
            Err(Self::stop_error())
        }
    }

    pub(super) fn stop_error() -> io::Error {
        io::Error::new(io::ErrorKind::Interrupted, "stop requested")
    }

    pub(super) fn claim_completion(&self) -> bool {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |state| {
                #[cfg(test)]
                tests::before_state_update();
                (state == 0).then_some(COMPLETE)
            })
            .is_ok()
    }
}

pub(super) fn exit_status(signal: Signal) -> u8 {
    u8::try_from(128 + signal as i32).unwrap_or(1)
}

static INTERRUPTS: Interrupts = Interrupts(AtomicI32::new(0));

pub(super) fn install() -> io::Result<&'static Interrupts> {
    // This runs before starting threads or acquiring GC roots.
    let mut mask = SigSet::empty();
    for signal in STOP_SIGNALS {
        mask.add(signal);
    }
    mask.add(Signal::SIGCHLD);
    mask.thread_block()?;
    // An explicitly ignored SIGCHLD can cause the kernel to reap a child
    // before the publisher collects its exit status.
    disposition(Signal::SIGCHLD, Some((libc::SIG_DFL, 0, &[])))?;
    // Mask both stop signals so another cannot nest before record_stop.
    for signal in STOP_SIGNALS {
        disposition(
            signal,
            Some((
                stop as *const () as libc::sighandler_t,
                libc::SA_RESTART,
                &STOP_SIGNALS,
            )),
        )?;
    }
    mask.thread_unblock()?;
    Ok(&INTERRUPTS)
}

extern "C" fn stop(number: libc::c_int) {
    let saved_errno = Errno::last_raw();
    if let Ok(signal) = Signal::try_from(number) {
        match INTERRUPTS.record_stop(number) {
            Stop::First => {}
            Stop::Repeat => posix::reraise_or_exit(signal, getpid()),
            Stop::Exiting => posix::exit(signal),
        }
    }
    Errno::set_raw(saved_errno);
}

#[expect(
    unsafe_code,
    reason = "set POSIX signal dispositions, re-raise a stop signal or exit directly"
)]
mod posix {
    use nix::unistd::Pid;

    use super::{Errno, STOP_SIGNALS, Signal, exit_status, libc};

    pub(super) fn disposition(
        signal: Signal,
        action: Option<(libc::sighandler_t, libc::c_int, &[Signal])>,
    ) -> nix::Result<(libc::sighandler_t, [bool; STOP_SIGNALS.len()])> {
        // SAFETY: both C records are fully initialized, including fields libc
        // may leave untouched. Callers installing an action supply SIG_DFL,
        // SIG_IGN or the static one-argument stop handler, with SA_SIGINFO
        // clear. sigemptyset initializes the new mask before sigaddset adds
        // valid signal numbers supplied by Signal. The handler uses lock-free
        // atomics and async-signal-safe POSIX calls, including getpid and
        // _exit, and preserves errno whenever it returns. A null action
        // queries the disposition.
        // On success, sigaction writes the old mask that sigismember reads
        // with valid signal numbers from STOP_SIGNALS.
        unsafe {
            let mut new: libc::sigaction = std::mem::zeroed();
            let mut old: libc::sigaction = std::mem::zeroed();
            let action = action.map_or(std::ptr::null(), |(handler, flags, mask)| {
                new.sa_sigaction = handler;
                new.sa_flags = flags;
                libc::sigemptyset(&raw mut new.sa_mask);
                for signal in mask {
                    libc::sigaddset(&raw mut new.sa_mask, *signal as libc::c_int);
                }
                &raw const new
            });
            Errno::result(libc::sigaction(signal as libc::c_int, action, &raw mut old))?;
            Ok((
                old.sa_sigaction,
                STOP_SIGNALS.map(|signal| {
                    libc::sigismember(&raw const old.sa_mask, signal as libc::c_int) == 1
                }),
            ))
        }
    }

    pub(super) fn reraise_or_exit(signal: Signal, pid: Pid) {
        // Linux namespace init can survive a signal with default disposition.
        if pid.as_raw() == 1
            || disposition(signal, Some((libc::SIG_DFL, 0, &[]))).is_err()
            || raise_raw(signal) != 0
        {
            exit(signal);
        }
    }

    pub(super) fn exit(signal: Signal) -> ! {
        // SAFETY: _exit is async-signal-safe and never returns.
        unsafe { libc::_exit(i32::from(exit_status(signal))) }
    }

    fn raise_raw(signal: Signal) -> libc::c_int {
        // SAFETY: Signal supplies a valid signal number and raise is
        // async-signal-safe. The installed handler blocks the signal until it returns.
        unsafe { libc::raise(signal as libc::c_int) }
    }
}

#[cfg(test)]
pub(super) mod tests;
