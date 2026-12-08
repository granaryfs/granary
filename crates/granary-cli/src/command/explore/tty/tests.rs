// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::{
    Appearance, Decoder, Event, Frame, GiveWay, Key, Redraw, Size, WritePoll, Written,
    poll_terminal, write_polled,
};
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::time::Duration;

const SIZE: Size = Size { cols: 20, rows: 8 };

fn two_rows(first: &str, second: &str) -> Frame {
    let mut frame = Frame::default();
    frame.span(1, 1, first.len(), first.into());
    frame.span(2, 1, second.len(), second.into());
    frame
}

#[track_caller]
fn capture(redraw: &mut Redraw, frame: Frame) -> Vec<u8> {
    let mut output = Vec::new();
    redraw
        .draw(frame, SIZE, Appearance::Plain, |bytes, _| {
            output.extend_from_slice(bytes);
            Ok(Written::Complete)
        })
        .unwrap();
    output
}

#[test]
fn unchanged_frame_writes_nothing() {
    let mut redraw = Redraw::default();
    assert!(!capture(&mut redraw, two_rows("first", "second")).is_empty());
    assert!(capture(&mut redraw, two_rows("first", "second")).is_empty());
}

#[test]
fn changed_row_is_positioned_and_erased_to_the_end() {
    let mut redraw = Redraw::default();
    capture(&mut redraw, two_rows("first", "second"));
    assert_eq!(
        capture(&mut redraw, two_rows("first", "new")),
        b"\x1b[?2026h\x1b[?25l\x1b[2;1Hnew\x1b[K\x1b[?2026l"
    );
}

#[test]
fn shorter_frame_erases_disappeared_rows() {
    let mut redraw = Redraw::default();
    let mut longer = two_rows("first", "second");
    longer.span(5, 1, 4, "last".into());
    capture(&mut redraw, longer);
    let mut shorter = Frame::default();
    shorter.span(1, 1, 5, "first".into());
    assert_eq!(
        capture(&mut redraw, shorter),
        b"\x1b[?2026h\x1b[?25l\x1b[2;1H\x1b[K\x1b[5;1H\x1b[K\x1b[?2026l"
    );
}

#[test]
fn moving_the_cursor_without_changing_rows_only_positions_it() {
    let mut redraw = Redraw::default();
    let mut frame = two_rows("first", "second");
    frame.show_cursor(1, 1);
    capture(&mut redraw, frame);
    let mut frame = two_rows("first", "second");
    frame.show_cursor(1, 2);
    assert_eq!(capture(&mut redraw, frame), b"\x1b[1;2H");
}

#[test]
fn possibly_wrapping_row_forces_full_repaints_until_replaced() {
    fn wide_frame() -> Frame {
        let mut frame = Frame::default();
        frame.span(1, 1, 11, "▄".repeat(11));
        frame
    }
    let mut redraw = Redraw::default();
    capture(&mut redraw, two_rows("first", "second"));
    assert!(capture(&mut redraw, wide_frame()).starts_with(b"\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J"));
    assert!(capture(&mut redraw, wide_frame()).is_empty());
    assert!(
        capture(&mut redraw, two_rows("first", "second"))
            .starts_with(b"\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J")
    );
}

impl Frame {
    pub(in crate::command::explore) fn rendered(&self) -> String {
        self.paint()
    }

    pub(in crate::command::explore) fn contains(&self, pattern: &str) -> bool {
        self.rendered().contains(pattern)
    }

    pub(in crate::command::explore) fn is_ascii(&self) -> bool {
        self.rendered().is_ascii()
    }
}

#[test]
fn frame_overwrites_gaps_and_erases_below_before_showing_the_cursor() {
    let mut frame = Frame::default();
    frame.span(1, 7, 4, "side".into());
    frame.span(1, 1, 4, "left".into());
    frame.span(3, 1, 3, "end".into());
    frame.show_cursor(1, 5);
    assert_eq!(
        frame.paint(),
        concat!(
            "\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J",
            "\x1b[1;1Hleft  \x1b[1;7Hside\x1b[K",
            "\x1b[2;1H\x1b[K\x1b[3;1Hend\x1b[K\x1b[J",
            "\x1b[1;5H\x1b[?25h\x1b[?2026l"
        )
    );
}

#[test]
fn first_frame_and_size_or_appearance_changes_clear_the_screen() {
    let mut redraw = Redraw::default();
    let resized = Size { cols: 40, ..SIZE };
    for (size, appearance, text, full) in [
        (SIZE, Appearance::Plain, "second", true),
        (SIZE, Appearance::Plain, "changed", false),
        (resized, Appearance::Plain, "changed", true),
        (resized, Appearance::Color(None), "changed", true),
    ] {
        let mut output = Vec::new();
        redraw
            .draw(two_rows("first", text), size, appearance, |bytes, _| {
                output.extend_from_slice(bytes);
                Ok(Written::Complete)
            })
            .unwrap();
        assert_eq!(output.windows(4).any(|bytes| bytes == b"\x1b[2J"), full);
        assert_eq!(output.windows(5).any(|bytes| bytes == b"first"), full);
        assert!(output.ends_with(b"\x1b[?2026l"));
    }
}

#[test]
fn interrupted_frame_ends_synchronization_and_forces_a_repaint() {
    let mut redraw = Redraw::default();
    redraw
        .draw(
            two_rows("first", "second"),
            SIZE,
            Appearance::Plain,
            |_, _| Ok(Written::Complete),
        )
        .unwrap();

    let mut output = Vec::new();
    redraw
        .draw(
            two_rows("first", "changed"),
            SIZE,
            Appearance::Plain,
            |bytes, give_way| match give_way {
                GiveWay::Frame => {
                    assert!(bytes.starts_with(b"\x1b[?2026h"));
                    assert!(!bytes.windows(4).any(|bytes| bytes == b"\x1b[2J"));
                    output.extend_from_slice(b"\x1b[?2026h");
                    Ok(Written::Partial)
                }
                GiveWay::EndFrame => {
                    output.extend_from_slice(bytes);
                    Ok(Written::Complete)
                }
                GiveWay::Screen => panic!("screen write during frame"),
            },
        )
        .unwrap();
    assert_eq!(output, b"\x1b[?2026h\x1b[0m\x1b[?2026l");

    redraw
        .draw(
            two_rows("first", "second"),
            SIZE,
            Appearance::Plain,
            |bytes, _| {
                assert!(bytes.windows(4).any(|bytes| bytes == b"\x1b[2J"));
                assert!(bytes.windows(5).any(|bytes| bytes == b"first"));
                assert!(bytes.ends_with(b"\x1b[?2026l"));
                Ok(Written::Complete)
            },
        )
        .unwrap();
}

#[test]
fn failed_frame_retries_its_end_marker_before_starting_another_frame() {
    let mut redraw = Redraw::default();
    let result = redraw.draw(
        Frame::default(),
        SIZE,
        Appearance::Plain,
        |_, give_way| match give_way {
            GiveWay::Frame => Err(io::ErrorKind::BrokenPipe.into()),
            GiveWay::EndFrame => Ok(Written::Unstarted),
            GiveWay::Screen => panic!("screen write during frame"),
        },
    );
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::BrokenPipe));

    let mut writes = Vec::new();
    redraw
        .draw(Frame::default(), SIZE, Appearance::Plain, |bytes, _| {
            writes.push(bytes.to_vec());
            Ok(Written::Complete)
        })
        .unwrap();
    let [end, repaint] = writes.as_slice() else {
        panic!("expected an end marker and a repaint, got {writes:?}");
    };
    assert_eq!(end, b"\x1b[0m\x1b[?2026l");
    assert!(repaint.windows(4).any(|bytes| bytes == b"\x1b[2J"));
    assert!(repaint.ends_with(b"\x1b[?2026l"));
}

#[test]
fn pending_end_marker_waits_for_writable_output() {
    let (output, mut reader) = UnixStream::pair().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let reader_fd = reader.as_raw_fd();
    let output_fd = output.as_raw_fd();
    let mut redraw = Redraw {
        end_pending: true,
        ..Redraw::default()
    };

    // Losing the foreground before a write leaves the marker pending.
    assert!(
        !redraw
            .finish(|bytes, _| write_polled(output_fd, bytes, || Ok(WritePoll::Stop)))
            .unwrap()
    );
    assert!(!poll_terminal(Some(reader_fd), None).unwrap().0);

    let mut polls = 0;
    assert!(
        redraw
            .finish(|bytes, give_way| {
                assert!(matches!(give_way, GiveWay::EndFrame));
                write_polled(output_fd, bytes, || {
                    assert!(!poll_terminal(Some(reader_fd), None)?.0);
                    polls += 1;
                    if polls == 1 {
                        return Ok(WritePoll::Wait);
                    }
                    assert!(poll_terminal(None, Some(output_fd))?.1);
                    Ok(WritePoll::Ready)
                })
            })
            .unwrap()
    );
    assert_eq!(polls, 2);
    let mut marker = [0; 12];
    reader.read_exact(&mut marker).unwrap();
    assert_eq!(&marker, b"\x1b[0m\x1b[?2026l");
    assert!(redraw.finish(|_, _| panic!("already finished")).unwrap());
}

#[test]
fn frame_that_gives_way_before_writing_leaves_the_terminal_alone() {
    let mut redraw = Redraw::default();
    redraw
        .draw(Frame::default(), SIZE, Appearance::Plain, |_, _| {
            Ok(Written::Complete)
        })
        .unwrap();
    redraw
        .draw(
            two_rows("first", "second"),
            SIZE,
            Appearance::Plain,
            |_, give_way| {
                assert!(matches!(give_way, GiveWay::Frame));
                Ok(Written::Unstarted)
            },
        )
        .unwrap();
    redraw
        .draw(
            Frame::default(),
            SIZE,
            Appearance::Plain,
            |bytes, give_way| {
                assert!(matches!(give_way, GiveWay::Frame));
                assert!(bytes.windows(4).any(|bytes| bytes == b"\x1b[2J"));
                Ok(Written::Complete)
            },
        )
        .unwrap();
}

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
