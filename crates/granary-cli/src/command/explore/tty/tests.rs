// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::{
    Appearance, Decoder, END_FRAME, Escape, EscapeAction, Event, Frame, GiveWay, Key, POLL_MS,
    PendingFrame, Redraw, Session, Signals, Size, WRITE_CHUNK, WritePoll, Written, poll_terminal,
    write_polled,
};
use std::cell::Cell;
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const SIZE: Size = Size { cols: 20, rows: 8 };

pub(in crate::command::explore) enum WriteInterrupt {
    ResizeAtEnd,
    KeyAtEnd,
    KeyAtFullChunk,
}

struct InterruptedWrite {
    input: RawFd,
    interrupt: WriteInterrupt,
    check_chunk: fn(&[u8]),
}

thread_local! {
    static INTERRUPTED_WRITE: Cell<Option<InterruptedWrite>> = const { Cell::new(None) };
    static FRAME_CUT: Cell<Option<(&'static str, bool)>> = const { Cell::new(None) };
    static DELAY_END: Cell<bool> = const { Cell::new(false) };
    static BEFORE_FRAME_END_POLL: Cell<Option<fn()>> = const { Cell::new(None) };
    static TERMINAL_TIME: Cell<Option<Duration>> = const { Cell::new(None) };
}

pub(super) fn terminal_time() -> Option<Duration> {
    TERMINAL_TIME.get()
}

pub(in crate::command::explore) fn at_terminal_time<T>(
    now: Duration,
    run: impl FnOnce() -> T,
) -> T {
    assert!(TERMINAL_TIME.replace(Some(now)).is_none());
    let result = run();
    TERMINAL_TIME.set(None);
    result
}

pub(super) fn write_limit(bytes: &[u8], give_way: GiveWay, input: RawFd) -> Option<usize> {
    match give_way {
        GiveWay::Frame => FRAME_CUT.take().map(|(marker, after)| {
            let start = std::str::from_utf8(bytes).unwrap().find(marker).unwrap();
            if after { start + marker.len() } else { start }
        }),
        GiveWay::EndFrame | GiveWay::InputFirstEndFrame if DELAY_END.replace(false) => Some(0),
        GiveWay::EndFrame | GiveWay::InputFirstEndFrame => {
            if let Some(ready) = BEFORE_FRAME_END_POLL.take() {
                ready();
                wait_for_input(input);
            }
            None
        }
        GiveWay::Screen => None,
    }
}

pub(in crate::command::explore) fn cut_frame_at(
    marker: &'static str,
    after: bool,
    delay_end: bool,
) {
    assert!(FRAME_CUT.replace(Some((marker, after))).is_none());
    set_frame_end_delay(delay_end);
}

pub(in crate::command::explore) fn set_frame_end_delay(delay: bool) {
    assert!(!DELAY_END.replace(delay));
}

pub(in crate::command::explore) fn interrupt_next_frame_end_poll(ready: fn()) {
    assert!(BEFORE_FRAME_END_POLL.replace(Some(ready)).is_none());
}

pub(super) fn before_write(chunk: &[u8]) {
    INTERRUPTED_WRITE.with(|pending| {
        let Some(write) = pending.take() else { return };
        let matches = match write.interrupt {
            WriteInterrupt::ResizeAtEnd | WriteInterrupt::KeyAtEnd => {
                chunk.ends_with(END_FRAME.as_bytes())
            }
            WriteInterrupt::KeyAtFullChunk => chunk.len() == WRITE_CHUNK,
        };
        if matches {
            (write.check_chunk)(chunk);
            match write.interrupt {
                WriteInterrupt::ResizeAtEnd => wait_for_resize(),
                WriteInterrupt::KeyAtEnd | WriteInterrupt::KeyAtFullChunk => {
                    wait_for_input(write.input);
                }
            }
        } else {
            pending.set(Some(write));
        }
    });
}

#[track_caller]
pub(in crate::command::explore) fn wait_for_resize() {
    assert!(
        (0..200).any(|_| {
            if !Signals::pending() {
                poll_terminal(None, None, POLL_MS).unwrap();
            }
            Signals::pending()
        }),
        "no resize signal arrived before the write"
    );
}

#[track_caller]
fn wait_for_input(input: RawFd) {
    assert!(
        (0..200).any(|_| poll_terminal(Some(input), None, POLL_MS).unwrap().0),
        "no key arrived to interrupt the write"
    );
}

impl Session<'_> {
    pub(in crate::command::explore) fn assert_frame_end_pending(&self) {
        assert!(self.redraw.pending.is_some());
    }

    pub(in crate::command::explore) fn assert_lone_escape(&self) {
        assert!(self.decoder.lone_escape());
    }

    pub(in crate::command::explore) fn interrupt_write(
        &self,
        interrupt: WriteInterrupt,
        check_chunk: fn(&[u8]),
    ) {
        let write = InterruptedWrite {
            input: self.input,
            interrupt,
            check_chunk,
        };
        assert!(INTERRUPTED_WRITE.replace(Some(write)).is_none());
    }

    #[track_caller]
    pub(in crate::command::explore) fn draw_without_rows(
        &mut self,
        mut prefix: Frame,
        complete: &Frame,
        appearance: Appearance,
        rows: &[usize],
    ) {
        for row in rows {
            assert!(prefix.rows.remove(row).is_some());
        }
        let last_chunk = complete.update(&prefix, None).bytes;
        assert!(!last_chunk.is_empty() && last_chunk.len() <= WRITE_CHUNK);
        self.draw(prefix, appearance).unwrap();
        // The parent can already send a key when the prefix's last bytes arrive.
        assert!(self.redraw.is_painted());
    }

    #[track_caller]
    pub(in crate::command::explore) fn wait_for_read_and_write(&self) {
        assert!(self.decoder.events.is_empty());
        wait_for_input(self.input);
        assert_eq!(
            poll_terminal(Some(self.input), Some(self.output.as_raw_fd()), POLL_MS).unwrap(),
            (true, true)
        );
    }
}

/// A terminal sink that can interrupt a frame after accepting specified text.
#[derive(Default)]
pub(in crate::command::explore) struct TestOutput {
    redraw: Redraw,
    stall_end: bool,
    pub(in crate::command::explore) bytes: Vec<u8>,
}

impl TestOutput {
    pub(in crate::command::explore) fn stall_frame_end(&mut self) {
        self.stall_end = true;
    }

    pub(in crate::command::explore) fn escape_action(&self) -> Escape {
        self.redraw.escape_action()
    }

    pub(in crate::command::explore) fn draw(
        &mut self,
        frame: Frame,
        size: Size,
        appearance: Appearance,
        interrupt_after: Option<&str>,
    ) -> io::Result<bool> {
        self.redraw
            .draw(frame, size, appearance, |bytes, give_way| {
                if give_way == GiveWay::EndFrame && std::mem::take(&mut self.stall_end) {
                    return Ok(Written::Unstarted);
                }
                if let Some(text) = interrupt_after
                    && give_way == GiveWay::Frame
                {
                    let offset = std::str::from_utf8(bytes).unwrap().find(text).unwrap();
                    self.bytes.extend_from_slice(&bytes[..offset + text.len()]);
                    return Ok(Written::Partial(offset + text.len()));
                }
                self.bytes.extend_from_slice(bytes);
                Ok(Written::Complete)
            })?;
        Ok(self.redraw.is_painted())
    }
}

fn two_rows(first: &str, second: &str) -> Frame {
    let mut frame = Frame::default();
    frame.span(1, 1, first.len(), first.into());
    frame.span(2, 1, second.len(), second.into());
    frame
}

#[track_caller]
fn capture(redraw: &mut Redraw, frame: Frame) -> Vec<(GiveWay, Vec<u8>)> {
    let mut output = Vec::new();
    redraw
        .draw(frame, SIZE, Appearance::Plain, |bytes, give_way| {
            output.push((give_way, bytes.to_vec()));
            Ok(Written::Complete)
        })
        .unwrap();
    output
}

#[track_caller]
fn capture_frame(redraw: &mut Redraw, frame: Frame) -> Vec<u8> {
    let mut writes = capture(redraw, frame);
    assert_eq!(writes.len(), 1, "expected exactly one frame write");
    let (give_way, bytes) = writes.pop().unwrap();
    assert!(matches!(give_way, GiveWay::Frame));
    bytes
}

#[test]
fn unchanged_frame_writes_nothing() {
    let mut redraw = Redraw::default();
    assert!(!capture_frame(&mut redraw, two_rows("first", "second")).is_empty());
    assert!(capture(&mut redraw, two_rows("first", "second")).is_empty());
}

#[test]
fn changed_row_is_positioned_and_erased_to_the_end() {
    let mut redraw = Redraw::default();
    capture_frame(&mut redraw, two_rows("first", "second"));
    assert_eq!(
        capture_frame(&mut redraw, two_rows("first", "new")),
        b"\x1b[?2026h\x1b[?25l\x1b[2;1Hnew\x1b[K\x1b[?2026l"
    );
}

#[test]
fn shorter_frame_erases_disappeared_rows() {
    let mut redraw = Redraw::default();
    let mut longer = two_rows("first", "second");
    longer.span(5, 1, 4, "last".into());
    capture_frame(&mut redraw, longer);
    let mut shorter = Frame::default();
    shorter.span(1, 1, 5, "first".into());
    assert_eq!(
        capture_frame(&mut redraw, shorter),
        b"\x1b[?2026h\x1b[?25l\x1b[2;1H\x1b[K\x1b[5;1H\x1b[K\x1b[?2026l"
    );
}

#[test]
fn moving_the_cursor_without_changing_rows_only_positions_it() {
    let mut redraw = Redraw::default();
    let mut frame = two_rows("first", "second");
    frame.show_cursor(1, 1);
    capture_frame(&mut redraw, frame);
    let mut frame = two_rows("first", "second");
    frame.show_cursor(1, 2);
    assert_eq!(capture_frame(&mut redraw, frame), b"\x1b[1;2H");
}

#[test]
fn possibly_wrapping_row_forces_full_repaints_until_replaced() {
    fn wide_frame() -> Frame {
        let mut frame = Frame::default();
        frame.span(1, 1, 11, "▄".repeat(11));
        frame
    }
    let mut redraw = Redraw::default();
    capture_frame(&mut redraw, two_rows("first", "second"));
    assert!(
        capture_frame(&mut redraw, wide_frame()).starts_with(b"\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J")
    );
    assert!(capture(&mut redraw, wide_frame()).is_empty());
    assert!(
        capture_frame(&mut redraw, two_rows("first", "second"))
            .starts_with(b"\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J")
    );
}

impl Frame {
    pub(in crate::command::explore) fn rendered(&self) -> String {
        self.paint(None).bytes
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
        frame.paint(None).bytes,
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
    capture_frame(&mut redraw, two_rows("first", "second"));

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
                    Ok(Written::Partial(b"\x1b[?2026h".len()))
                }
                GiveWay::EndFrame => {
                    output.extend_from_slice(bytes);
                    Ok(Written::Complete)
                }
                GiveWay::Screen | GiveWay::InputFirstEndFrame => {
                    panic!("unexpected write during frame")
                }
            },
        )
        .unwrap();
    assert_eq!(output, b"\x1b[?2026h\x1b[0m\x1b[?2026l");

    assert_eq!(
        capture_frame(&mut redraw, two_rows("first", "second")),
        b"\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J\x1b[1;1Hfirst\x1b[K\x1b[2;1Hsecond\x1b[K\x1b[J\x1b[?2026l"
    );
}

#[test]
fn interrupted_footer_replacement_waits_only_for_necessary_erasure() {
    use EscapeAction::{Back, Cancel};

    let wider = Size {
        cols: SIZE.cols + 1,
        ..SIZE
    };
    for (old, new, size, cut, expected) in [
        (Cancel, Back, SIZE, "Esc Back", None),
        (Cancel, Back, SIZE, "Esc Back\x1b[", None),
        (Cancel, Back, SIZE, "Esc Back\x1b[K", Some(Back)),
        (Back, Cancel, SIZE, "Esc Cancel", Some(Cancel)),
        (Cancel, Back, wider, "Esc Back", Some(Back)),
    ] {
        let mut output = TestOutput::default();
        assert!(
            output
                .draw(footer_frame(old), SIZE, Appearance::Plain, None)
                .unwrap()
        );
        assert_eq!(output.escape_action(), Escape::Labelled(old));
        assert!(
            !output
                .draw(footer_frame(new), size, Appearance::Plain, Some(cut))
                .unwrap()
        );
        assert_eq!(
            output.escape_action(),
            expected.map_or(Escape::Unlabelled, Escape::Labelled),
            "{old:?} to {new:?} at {cut:?}"
        );
    }
}

fn footer_frame(action: EscapeAction) -> Frame {
    let mut frame = Frame::default();
    frame.span(2, 1, action.label().len(), action.label().to_owned());
    frame.track_footer(2, 1, action);
    frame
}

#[test]
fn escape_waits_for_a_cleared_status_footer_to_settle() {
    let mut redraw = Redraw::default();
    capture_frame(&mut redraw, footer_frame(EscapeAction::Status));
    assert_eq!(
        redraw.escape_action(),
        Escape::Labelled(EscapeAction::Status)
    );

    let wider = Size {
        cols: SIZE.cols + 1,
        ..SIZE
    };
    redraw
        .draw(
            footer_frame(EscapeAction::Parent),
            wider,
            Appearance::Plain,
            |bytes, give_way| match give_way {
                GiveWay::Frame => {
                    let through_clear = b"\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J";
                    assert!(bytes.starts_with(through_clear));
                    Ok(Written::Partial(through_clear.len()))
                }
                GiveWay::EndFrame => Ok(Written::Unstarted),
                GiveWay::Screen | GiveWay::InputFirstEndFrame => {
                    panic!("unexpected write during frame")
                }
            },
        )
        .unwrap();
    assert_eq!(
        redraw.escape_action(),
        Escape::Conflicting {
            committed: Some(EscapeAction::Status),
            delivered: None,
        }
    );

    assert!(redraw.finish(|_| Ok(Written::Complete)).unwrap());
    assert_eq!(redraw.escape_action(), Escape::Unlabelled);
}

#[test]
fn escape_waits_for_a_new_status_footer_to_settle() {
    let mut redraw = Redraw::default();
    capture_frame(&mut redraw, Frame::default());
    assert_eq!(redraw.escape_action(), Escape::Unlabelled);

    redraw
        .draw(
            footer_frame(EscapeAction::Status),
            SIZE,
            Appearance::Plain,
            |bytes, give_way| match give_way {
                GiveWay::Frame => {
                    let label = EscapeAction::Status.label();
                    let start = std::str::from_utf8(bytes).unwrap().find(label).unwrap();
                    Ok(Written::Partial(start + label.len()))
                }
                GiveWay::InputFirstEndFrame => Ok(Written::Unstarted),
                GiveWay::Screen | GiveWay::EndFrame => panic!("unexpected write during frame"),
            },
        )
        .unwrap();
    assert_eq!(
        redraw.escape_action(),
        Escape::Conflicting {
            committed: None,
            delivered: Some(EscapeAction::Status),
        }
    );

    assert!(redraw.finish(|_| Ok(Written::Complete)).unwrap());
    assert_eq!(
        redraw.escape_action(),
        Escape::Labelled(EscapeAction::Status)
    );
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
            GiveWay::Screen | GiveWay::InputFirstEndFrame => {
                panic!("unexpected write during frame")
            }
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
        pending: Some(PendingFrame { footer: None }),
        ..Redraw::default()
    };

    // Losing the foreground before a write leaves the marker pending.
    assert!(
        !redraw
            .finish(|bytes| write_polled(output_fd, bytes, || Ok(WritePoll::Stop)))
            .unwrap()
    );
    assert!(!poll_terminal(Some(reader_fd), None, POLL_MS).unwrap().0);

    let mut polls = 0;
    assert!(
        redraw
            .finish(|bytes| {
                write_polled(output_fd, bytes, || {
                    assert!(!poll_terminal(Some(reader_fd), None, POLL_MS)?.0);
                    polls += 1;
                    if polls == 1 {
                        return Ok(WritePoll::Wait);
                    }
                    assert!(poll_terminal(None, Some(output_fd), POLL_MS)?.1);
                    Ok(WritePoll::Ready)
                })
            })
            .unwrap()
    );
    assert_eq!(polls, 2);
    let mut marker = [0; 12];
    reader.read_exact(&mut marker).unwrap();
    assert_eq!(&marker, b"\x1b[0m\x1b[?2026l");
    assert!(redraw.finish(|_| panic!("already finished")).unwrap());
}

#[test]
fn frame_that_gives_way_before_writing_leaves_the_terminal_alone() {
    let mut redraw = Redraw::default();
    capture_frame(&mut redraw, Frame::default());
    let mut calls = Vec::new();
    redraw
        .draw(
            two_rows("first", "second"),
            SIZE,
            Appearance::Plain,
            |_, give_way| {
                calls.push(give_way);
                Ok(Written::Unstarted)
            },
        )
        .unwrap();
    assert!(matches!(calls.as_slice(), [GiveWay::Frame]));
    assert_eq!(
        capture_frame(&mut redraw, Frame::default()),
        b"\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J\x1b[J\x1b[?2026l"
    );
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
fn ignoring_escapes_keeps_other_keys_and_later_escapes() {
    let now = Duration::ZERO;
    let mut decoder = Decoder::default();
    for &byte in b"\x1b\t\x1b" {
        decoder.feed(byte, now);
    }
    decoder.ignore_escapes();
    // The buffered Esc can still become an arrow key.
    for &byte in b"[A\x1b" {
        decoder.feed(byte, now);
    }
    decoder.ignore_escapes();
    decoder.feed(27, now);
    decoder.expire(Duration::from_secs(1));
    for expected in [Key::Tab, Key::Up, Key::Escape] {
        assert!(matches!(decoder.events.pop_front(), Some(Event::Key(key)) if key == expected));
    }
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
