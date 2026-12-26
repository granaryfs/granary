// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn a_mask_says_which_signals_it_holds() {
    let status = |mask: &str| format!("Name:\tgran\nSigBlk:\t0000000000000001\nSigIgn:\t{mask}\n");
    let held = |text: &str| {
        mask_of(text, "SigIgn:")
            .map(|mask| {
                [libc::SIGHUP, libc::SIGINT, libc::SIGTERM].map(|signal| holds(mask, signal))
            })
            .map_err(|error| error.kind())
    };
    assert_eq!(
        [
            held(&status("0000000000000000")),
            // With SIGPIPE.
            held(&status("0000000000001001")),
            held(&status("0000000000001002")),
            held(&status("0000000000004000")),
            // 128 signals.
            held(&status("80000000000000000000000000000001")),
            held(&status("not a mask")),
            held("Name:\tgran\n"),
            held(""),
        ],
        [
            Ok([false, false, false]),
            Ok([true, false, false]),
            Ok([false, true, false]),
            Ok([false, false, true]),
            Ok([true, false, false]),
            Err(io::ErrorKind::InvalidData),
            Err(io::ErrorKind::InvalidData),
            Err(io::ErrorKind::InvalidData),
        ]
    );
}

/// Without [`watch`] there is no mount: no thread takes the signals.
#[test]
fn unwatched_signals_cannot_be_armed() {
    let (tx, rx) = mpsc::channel();
    assert_eq!(
        arm(tx).map_err(|error| error.to_string()),
        Err("the stop signals are not watched".to_owned())
    );
    assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
}

mod process;
