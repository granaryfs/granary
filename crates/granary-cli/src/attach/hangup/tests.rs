// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn a_mask_says_whether_it_holds_sighup() {
    let status = |mask: &str| format!("Name:\tgran\nSigBlk:\t0000000000000001\nSigIgn:\t{mask}\n");
    let kind = |text: &str| holds_hangup(text, "SigIgn:").map_err(|error| error.kind());
    assert_eq!(
        [
            kind(&status("0000000000000000")),
            kind(&status("0000000000001001")),
            // SIGINT and SIGPIPE only.
            kind(&status("0000000000001002")),
            // 128 signals.
            kind(&status("80000000000000000000000000000001")),
            kind(&status("not a mask")),
            kind("Name:\tgran\n"),
            kind(""),
        ],
        [
            Ok(false),
            Ok(true),
            Ok(false),
            Ok(true),
            Err(io::ErrorKind::InvalidData),
            Err(io::ErrorKind::InvalidData),
            Err(io::ErrorKind::InvalidData),
        ]
    );
}

/// Without [`watch`] there is no mount: nothing is known about SIGHUP.
#[test]
fn an_unwatched_hangup_cannot_be_armed() {
    let (tx, rx) = mpsc::channel();
    assert_eq!(
        arm(tx).map_err(|error| error.to_string()),
        Err("SIGHUP is not watched".to_owned())
    );
    assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
}

mod process;
