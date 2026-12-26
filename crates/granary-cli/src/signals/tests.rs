// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// The call returns its error number; it does not set `errno` or return -1.
#[test]
fn a_refused_mask_change_is_an_error() {
    let refused = change_mask(-1, &set_of(&[libc::SIGUSR1])).map(drop);
    assert_eq!(
        refused.map_err(|error| error.raw_os_error()),
        Err(Some(libc::EINVAL))
    );
}

/// The signal's default action would end this process.
#[cfg(target_os = "linux")]
#[test]
fn a_blocked_signal_stays_until_it_is_taken() {
    let set = set_of(&[libc::SIGUSR1]);
    let before = change_mask(libc::SIG_BLOCK, &set).unwrap();
    send(Target::ThisThread, libc::SIGUSR1).unwrap();
    assert_eq!(take(&set).unwrap(), libc::SIGUSR1);
    assert_eq!(take_pending(&set).unwrap(), None, "taken twice");
    send(Target::ThisThread, libc::SIGUSR1).unwrap();
    assert_eq!(take_pending(&set).unwrap(), Some(libc::SIGUSR1));
    change_mask(libc::SIG_SETMASK, &before).unwrap();
}
