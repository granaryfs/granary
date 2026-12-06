// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::{Decoder, Event, Key};
use std::time::Duration;

#[test]
fn fragmented_arrows_and_escape_use_the_deadline() {
    let start = Duration::ZERO;
    let mut decoder = Decoder::default();
    for (byte, delay) in [(27, 0), (b'[', 40), (b'B', 100)] {
        decoder.feed(byte, start + Duration::from_millis(delay));
    }
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Down))
    ));
    decoder.feed(27, start);
    decoder.expire(start + Duration::from_millis(74));
    assert!(decoder.events.is_empty());
    decoder.expire(start + Duration::from_millis(75));
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Escape))
    ));

    decoder.feed(27, start);
    decoder.feed(b'[', start);
    decoder.expire(start + Duration::from_millis(75));
    assert!(decoder.events.is_empty());
}

#[test]
fn navigation_accepts_common_arrow_encodings_and_control_keys() {
    for (bytes, expected) in [
        (&b"\x1b[B"[..], Key::Down),
        (&b"\x1bOA"[..], Key::Up),
        (&b"\x1b[1;2B"[..], Key::Down),
        (&b"\x1b[1A"[..], Key::Up),
        (&b"\x0e"[..], Key::Down),
        (&b"\x10"[..], Key::Up),
    ] {
        let mut decoder = Decoder::default();
        for &byte in bytes {
            decoder.feed(byte, Duration::ZERO);
        }
        assert!(
            matches!(decoder.events.pop_front(), Some(Event::Key(key)) if key == expected),
            "failed to decode {bytes:?}"
        );
        assert!(decoder.events.is_empty());
    }
}

#[test]
fn bracketed_paste_produces_edit_text_instead_of_actions() {
    let start = Duration::ZERO;
    let mut decoder = Decoder::default();
    for &byte in b"\x1b[200~/quit\n?\x1b[31m\x1b[201~" {
        decoder.feed(byte, start);
    }
    assert!(
        matches!(decoder.events.pop_front(), Some(Event::Key(Key::Paste { search, .. })) if search == "/quit ?")
    );
    assert!(decoder.events.is_empty());
}

#[test]
fn interrupt_can_break_an_incomplete_escape_sequence() {
    let now = Duration::ZERO;
    let mut decoder = Decoder::default();
    for &byte in b"\x1b[\x03" {
        decoder.feed(byte, now);
    }
    assert!(matches!(decoder.events.pop_front(), Some(Event::Exit(130))));
}

#[test]
fn ctrl_c_quits_inside_a_paste_and_a_stalled_paste_is_dropped() {
    let now = Duration::ZERO;
    let mut decoder = Decoder::default();
    for &byte in b"\x1b[200~unfinished\x03" {
        decoder.feed(byte, now);
    }
    assert!(matches!(decoder.events.pop_front(), Some(Event::Exit(130))));
    assert!(decoder.events.is_empty());

    for &byte in b"\x1b[200~unfinished" {
        decoder.feed(byte, now);
    }
    decoder.expire(Duration::from_millis(999));
    assert!(decoder.events.is_empty());
    decoder.expire(Duration::from_secs(1));
    assert!(decoder.events.is_empty());

    for &byte in b"\x1b[200~abc\x1b[201~" {
        decoder.feed(byte, Duration::from_secs(2));
    }
    assert!(
        matches!(decoder.events.pop_front(), Some(Event::Key(Key::Paste { search, .. })) if search == "abc")
    );
    assert!(decoder.events.is_empty());
}

#[test]
fn typed_unicode_is_a_character_and_a_paste_keeps_its_ascii_text() {
    let mut decoder = Decoder::default();
    for byte in "é\x15\x1b[200~cache é/dir\x1b[201~".bytes() {
        decoder.feed(byte, Duration::ZERO);
    }
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Character('é')))
    ));
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Clear))
    ));
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Paste { search, .. })) if search == "cache /dir"
    ));
    assert!(decoder.events.is_empty());
}

#[test]
fn a_second_escape_ends_the_first_as_a_key_of_its_own() {
    let now = Duration::ZERO;
    let mut decoder = Decoder::default();
    decoder.feed(27, now);
    decoder.feed(27, now);
    decoder.expire(Duration::from_secs(1));
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Escape))
    ));
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Escape))
    ));
    assert!(decoder.events.is_empty());

    // An Esc inside an unfinished sequence drops that sequence and starts
    // its own.
    for &byte in b"\x1b[\x1b[A" {
        decoder.feed(byte, now);
    }
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Up))
    ));
    assert!(decoder.events.is_empty());
}

#[test]
fn a_control_key_after_esc_is_not_swallowed() {
    let now = Duration::ZERO;
    let mut decoder = Decoder::default();
    for &byte in b"\x1b\x04\x1b[\x1a" {
        decoder.feed(byte, now);
    }
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Escape))
    ));
    assert!(matches!(decoder.events.pop_front(), Some(Event::Eof)));
    assert!(matches!(decoder.events.pop_front(), Some(Event::Suspend)));
    assert!(decoder.events.is_empty());
}

#[test]
fn a_linux_console_function_key_is_not_typed_text() {
    let mut decoder = Decoder::default();
    for &byte in b"\x1b[[A\x1b[B" {
        decoder.feed(byte, Duration::ZERO);
    }
    assert!(matches!(
        decoder.events.pop_front(),
        Some(Event::Key(Key::Down))
    ));
    assert!(decoder.events.is_empty());
}
