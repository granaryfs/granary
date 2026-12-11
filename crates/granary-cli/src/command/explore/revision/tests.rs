// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::ffi::OsString;

use super::{Key, MAX_SEQUENCE_INPUT, Opener, Sequence, mpsc, thread};
use crate::command::explore::status;

#[test]
fn editing_after_confirmation_requires_confirming_the_new_value() {
    let mut sequence = Sequence::new(Some(7));
    assert_eq!(sequence.edit(Key::Enter), None);
    assert_eq!(sequence.confirmed_value, Some(7));
    assert_eq!(sequence.edit(Key::Character('2')), None);
    assert_eq!(sequence.edit(Key::Enter), None);
    assert_eq!(sequence.edit(Key::Enter), Some(72));
}

#[test]
fn sequence_input_refuses_pasted_overflow_and_both_reserved_values() {
    let mut sequence = Sequence::new(None);
    for text in [
        format!("{}1", "0".repeat(MAX_SEQUENCE_INPUT + 1)),
        "0".to_owned(),
        u64::MAX.to_string(),
        "9".repeat(20),
    ] {
        sequence.edit(Key::Paste {
            search: String::new(),
            path: Some(text),
        });
        assert_eq!(sequence.edit(Key::Enter), None);
        assert_eq!(sequence.confirmed_value, None);
        assert!(sequence.notice.is_some());
    }
}

#[test]
fn an_abandoned_running_worker_blocks_a_second_open() {
    let (release, wait) = mpsc::channel::<()>();
    let worker = thread::spawn(move || {
        let _ = wait.recv();
    });
    let mut opener = Opener {
        worker: Some(worker),
        result: None,
    };
    let args = [
        "--status",
        "photos",
        "--endpoint",
        "https://127.0.0.1:9",
        "--pin",
        "sha256/BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
    ]
    .map(OsString::from);
    let target = status::parse(&args).unwrap();
    assert!(!opener.start(&target, 2).unwrap());
    release.send(()).unwrap();
    opener.worker.take().unwrap().join().unwrap();
}
