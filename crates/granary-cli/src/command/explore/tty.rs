// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::os::fd::{AsRawFd as _, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use granary_client::{InstantClock, MonotonicClock as _, MonotonicToken};

use super::Appearance;

const ENTER_SCREEN: &[u8] = b"\x1b[?1049h\x1b[?2004h";
const LEAVE_SCREEN: &[u8] = b"\x1b[?2004l\x1b[?25h\x1b[?1049l";
const BEGIN_FRAME: &str = "\x1b[?2026h\x1b[?25l";
const END_FRAME: &str = "\x1b[?2026l";
const END_INTERRUPTED_FRAME: &[u8] = b"\x1b[0m\x1b[?2026l";
const ESCAPE_WINDOW: Duration = Duration::from_millis(75);
const PASTE_IDLE_LIMIT: Duration = Duration::from_secs(1);
const PASTE_END: &[u8] = b"\x1b[201~";
// A paste longer than this is cut: the search keeps the first bytes only.
const PASTE_LIMIT: usize = 4096;
// The bound on each poll: for a signal delivered to another thread, a lone
// Esc's timeout, and a terminal that is not draining output.
const POLL_MS: libc::c_int = 25;
// Terminal output is written in pieces no larger than this once poll
// reports room. Linux reports POLLOUT for a terminal only while fewer than
// 256 bytes wait, and macOS only below its low-water mark, both far below
// the queue's capacity, so a piece this size does not block in practice;
// a signal still interrupts one that does (no SA_RESTART).
const WRITE_CHUNK: usize = 128;
// How long terminal cleanup or alternate-screen entry waits if the
// terminal is not reading.
const SCREEN_WAIT: Duration = Duration::from_secs(1);

/// What makes a terminal write give up before all its bytes are out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GiveWay {
    /// Any watched signal or any event read meanwhile: the event is handled
    /// and the screen is redrawn whole.
    Frame,
    /// Only `SCREEN_WAIT` without room: entering or leaving the alternate
    /// screen despite a pending event.
    Screen,
    /// Like `Screen`, but keep the synchronization end pending if another
    /// job takes the terminal.
    EndFrame,
    /// Like `EndFrame`, but give queued input priority over settling the footer.
    InputFirstEndFrame,
}

enum WritePoll {
    Ready,
    Wait,
    Stop,
}

#[derive(PartialEq, Eq)]
enum Written {
    Complete,
    Unstarted,
    Partial(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Size {
    pub(super) cols: usize,
    pub(super) rows: usize,
}

impl Size {
    pub(super) fn is_zero(self) -> bool {
        self.cols == 0 || self.rows == 0
    }

    pub(super) fn is_small(self) -> bool {
        self.cols < 20 || self.rows < 6
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EscapeAction {
    Back,
    Parent,
    Cancel,
    Status,
}

impl EscapeAction {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Back => "Esc Back",
            Self::Parent => "Esc Parent",
            Self::Cancel => "Esc Cancel",
            Self::Status => "Esc Status",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Escape {
    Labelled(EscapeAction),
    Unlabelled,
    Conflicting {
        committed: Option<EscapeAction>,
        delivered: Option<EscapeAction>,
    },
}

#[derive(Clone, Copy, Debug)]
struct Footer {
    row: usize,
    column: usize,
    action: EscapeAction,
}

impl Footer {
    fn columns(self) -> std::ops::Range<usize> {
        self.column..self.column.saturating_add(self.action.label().len())
    }

    fn fits(self, size: Size) -> bool {
        self.row <= size.rows && self.columns().end.saturating_sub(1) <= size.cols
    }
}

/// The non-overlapping spans on each row, with an optional cursor and Escape label.
#[derive(Debug, Default)]
pub(super) struct Frame {
    rows: BTreeMap<usize, Vec<Span>>,
    cursor: Option<(usize, usize)>,
    footer: Option<Footer>,
}

#[derive(Debug, PartialEq, Eq)]
struct Span {
    column: usize,
    cells: usize,
    text: String,
}

impl Frame {
    pub(super) fn span(&mut self, row: usize, column: usize, cells: usize, text: String) {
        let spans = self.rows.entry(row).or_default();
        let index = spans.partition_point(|span| span.column <= column);
        spans.insert(
            index,
            Span {
                column,
                cells,
                text,
            },
        );
    }

    pub(super) fn show_cursor(&mut self, row: usize, column: usize) {
        self.cursor = Some((row, column));
    }

    /// Record an Escape label at the end of a plain, single-span row.
    pub(super) fn track_footer(&mut self, row: usize, column: usize, action: EscapeAction) {
        self.footer = Some(Footer {
            row,
            column,
            action,
        });
    }

    fn paint(&self, displayed: Option<Footer>) -> FrameBytes {
        let mut output = FrameBytes::begin(displayed);
        output.bytes.push_str("\x1b[H\x1b[2J");
        output.erased_at = Some(output.bytes.len());
        let mut next_row = 1;
        for (&row, spans) in &self.rows {
            for blank in next_row..row {
                self.paint_row(&mut output, blank, &[]);
            }
            self.paint_row(&mut output, row, spans);
            next_row = row.saturating_add(1);
        }
        output.bytes.push_str("\x1b[J");
        self.place_cursor(&mut output.bytes, false);
        output.bytes.push_str(END_FRAME);
        output
    }

    fn update(&self, previous: &Self, displayed: Option<Footer>) -> FrameBytes {
        let mut output = FrameBytes::begin(displayed);
        // A partial update can become visible. Retire Cancel before a result
        // can paint preview bytes.
        let retiring_cancel = displayed
            .filter(|footer| {
                footer.action == EscapeAction::Cancel
                    && self
                        .footer
                        .is_none_or(|next| next.action != EscapeAction::Cancel)
            })
            .map(|footer| footer.row);
        if let Some(row) = retiring_cancel {
            self.paint_row(
                &mut output,
                row,
                self.rows.get(&row).map_or(&[], Vec::as_slice),
            );
        }
        for (&row, spans) in &self.rows {
            if Some(row) != retiring_cancel && previous.rows.get(&row) != Some(spans) {
                self.paint_row(&mut output, row, spans);
            }
        }
        for &row in previous.rows.keys() {
            if Some(row) != retiring_cancel && !self.rows.contains_key(&row) {
                self.paint_row(&mut output, row, &[]);
            }
        }
        if output.bytes.len() == BEGIN_FRAME.len() {
            output.bytes.clear();
            if self.cursor != previous.cursor {
                self.place_cursor(&mut output.bytes, previous.cursor.is_some());
                if self.cursor.is_none() {
                    output.bytes.push_str("\x1b[?25l");
                }
            }
        } else {
            self.place_cursor(&mut output.bytes, false);
            output.bytes.push_str(END_FRAME);
        }
        output
    }

    fn paint_row(&self, output: &mut FrameBytes, row: usize, spans: &[Span]) {
        let displayed = output
            .displayed
            .filter(|footer| footer.row == row && output.erased_at.is_none());
        if spans.is_empty() {
            let _ = write!(output.bytes, "\x1b[{row};1H");
        }
        let mut next_column = 1;
        for Span {
            column,
            cells,
            text,
        } in spans
        {
            // Overwrite gaps before the first span and between panes.
            if *column > next_column {
                if next_column == 1 {
                    let _ = write!(output.bytes, "\x1b[{row};1H");
                }
                let gap = column - next_column;
                output.overwrite(row, next_column, gap, None);
                let _ = write!(output.bytes, "{:gap$}", "");
            }
            let _ = write!(output.bytes, "\x1b[{row};{column}H");
            output.overwrite(row, *column, *cells, Some(text));
            output.bytes.push_str(text);
            next_column = column.saturating_add(*cells);
        }
        let text_end = output.bytes.len();
        output.bytes.push_str("\x1b[K");
        let erase_end = output.bytes.len();
        let has_footer_tail = displayed.is_some_and(|footer| next_column < footer.columns().end);
        if has_footer_tail {
            output.erased_at.get_or_insert(erase_end);
        }
        if let Some(footer) = self.footer.filter(|footer| footer.row == row) {
            // Residual cells can extend a shorter label until the line is erased.
            output.replacement = Some((footer, if has_footer_tail { erase_end } else { text_end }));
        }
    }

    fn place_cursor(&self, output: &mut String, visible: bool) {
        if let Some((row, column)) = self.cursor {
            let _ = write!(output, "\x1b[{row};{column}H");
            if !visible {
                output.push_str("\x1b[?25h");
            }
        }
    }

    fn fits_rows(&self, size: Size) -> bool {
        self.rows
            .iter()
            .all(|(&row, spans)| row_fits(row, spans, size))
    }
}

fn row_fits(row: usize, spans: &[Span], size: Size) -> bool {
    row <= size.rows
        && spans.iter().all(|span| {
            // The badge's block glyphs can take two cells on terminals
            // that render ambiguous-width characters as wide.
            let extra = if span.text.is_ascii() {
                0
            } else {
                span.text.chars().filter(|ch| !ch.is_ascii()).count()
            };
            span.column.saturating_add(span.cells).saturating_add(extra) <= size.cols
        })
}

struct FrameBytes {
    bytes: String,
    displayed: Option<Footer>,
    // Byte counts at which the old label changes and the new label is whole.
    erased_at: Option<usize>,
    replacement: Option<(Footer, usize)>,
}

impl FrameBytes {
    fn begin(displayed: Option<Footer>) -> Self {
        Self {
            bytes: String::from(BEGIN_FRAME),
            displayed,
            erased_at: None,
            replacement: None,
        }
    }

    fn overwrite(&mut self, row: usize, column: usize, cells: usize, text: Option<&str>) {
        let Some(footer) = self.displayed.filter(|footer| footer.row == row) else {
            return;
        };
        if self.erased_at.is_some() {
            return;
        }
        let cols = footer.columns();
        let overlap = cols.start.max(column)..cols.end.min(column.saturating_add(cells));
        for cell in overlap {
            let offset = cell - column;
            // Revision rows use plain ASCII, so a cell offset is also a byte offset.
            let byte = text.map_or(Some(&b' '), |text| text.as_bytes().get(offset));
            if byte != footer.action.label().as_bytes().get(cell - cols.start) {
                self.erased_at = Some(self.bytes.len().saturating_add(offset).saturating_add(1));
                break;
            }
        }
    }

    fn delivered_footer(&self, count: usize, size: Size) -> Option<Footer> {
        if let Some((footer, end)) = self.replacement
            && end <= count
            && footer.fits(size)
        {
            return Some(footer);
        }
        self.displayed
            .filter(|_| self.erased_at.is_none_or(|end| count < end))
    }
}

struct Painted {
    size: Size,
    appearance: Appearance,
    fits_rows: bool,
    frame: Frame,
}

#[derive(Default)]
struct Redraw {
    painted: Option<Painted>,
    footer: Option<Footer>,
    pending: Option<PendingFrame>,
}

/// The footer delivered by a partial update whose synchronization end is pending.
struct PendingFrame {
    footer: Option<Footer>,
}

impl Redraw {
    fn is_painted(&self) -> bool {
        self.painted
            .as_ref()
            .is_some_and(|painted| painted.fits_rows)
    }

    /// The action of the last footer delivered by a finished frame.
    fn committed_action(&self) -> Option<EscapeAction> {
        self.footer.map(|footer| footer.action)
    }

    fn escape_action(&self) -> Escape {
        let committed = self.committed_action();
        // A synchronized terminal can keep showing the committed footer (or
        // its absence) until the frame ends.
        if let Some(delivered) = self
            .pending
            .as_ref()
            .map(|pending| pending.footer.map(|footer| footer.action))
            .filter(|delivered| *delivered != committed)
        {
            return Escape::Conflicting {
                committed,
                delivered,
            };
        }
        committed.map_or(Escape::Unlabelled, Escape::Labelled)
    }

    fn clip_footer(&mut self, size: Size) {
        self.footer = self.footer.filter(|footer| footer.fits(size));
        if let Some(pending) = &mut self.pending {
            pending.footer = pending.footer.filter(|footer| footer.fits(size));
        }
    }

    fn draw(
        &mut self,
        frame: Frame,
        size: Size,
        appearance: Appearance,
        mut write: impl FnMut(&[u8], GiveWay) -> io::Result<Written>,
    ) -> io::Result<Written> {
        self.clip_footer(size);
        if !self.finish(|bytes| write(bytes, GiveWay::InputFirstEndFrame))? {
            return Ok(Written::Unstarted);
        }
        let previous = self.painted.take();
        let fits_rows = frame.fits_rows(size);
        let output = match &previous {
            Some(previous)
                if previous.size == size
                    && previous.appearance == appearance
                    && (fits_rows && previous.fits_rows || frame.rows == previous.frame.rows) =>
            {
                frame.update(&previous.frame, self.footer)
            }
            _ => frame.paint(self.footer),
        };
        if output.bytes.is_empty() {
            self.painted = previous;
            return Ok(Written::Complete);
        }
        let written = write(output.bytes.as_bytes(), GiveWay::Frame);
        match written {
            Ok(Written::Complete) => {
                self.footer = output.delivered_footer(output.bytes.len(), size);
                self.painted = Some(Painted {
                    size,
                    appearance,
                    fits_rows,
                    frame,
                });
            }
            Ok(Written::Unstarted) => {}
            incomplete => {
                self.pending = Some(PendingFrame {
                    footer: match incomplete {
                        Ok(Written::Partial(count)) => output.delivered_footer(count, size),
                        _ => None,
                    },
                });
                // A newly delivered Status action can leave the revision once
                // committed. Dispatch queued input while the footer is pending.
                let give_way = if matches!(
                    self.escape_action(),
                    Escape::Conflicting {
                        delivered: Some(EscapeAction::Status),
                        ..
                    }
                ) {
                    GiveWay::InputFirstEndFrame
                } else {
                    GiveWay::EndFrame
                };
                let end = self.finish(|bytes| write(bytes, give_way));
                let written = incomplete?;
                end?;
                return Ok(written);
            }
        }
        written
    }

    fn finish(&mut self, write: impl FnOnce(&[u8]) -> io::Result<Written>) -> io::Result<bool> {
        if let Some(pending) = &self.pending
            && write(END_INTERRUPTED_FRAME)? == Written::Complete
        {
            self.footer = pending.footer;
            self.pending = None;
        }
        Ok(self.pending.is_none())
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum Key {
    Character(char),
    // A bracketed paste: `search` keeps its printable ASCII for the search
    // field; `path` is the pasted text as typed, if it was whole, UTF-8
    // and free of control characters, for a path editor.
    Paste {
        search: String,
        path: Option<String>,
    },
    Clear,
    Tab,
    Enter,
    Escape,
    Backspace,
    Up,
    Down,
    Left,
    Right,
}

pub(super) enum Event {
    Key(Key),
    Resize,
    Suspend,
    Eof,
    Exit(u8),
    /// A poll round produced no decoded event. Input may be incomplete,
    /// as during a paste.
    Idle,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Drawn {
    /// No bytes of this frame went out.
    Unstarted,
    /// The write was interrupted or the completed frame was invalidated.
    Incomplete,
    /// The complete frame fits. Handle queued input before enabling actions.
    InputPending,
    /// The complete frame fits and no input was observed at the end.
    Ready,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventWait {
    Event,
    Worker,
    Pending,
}

pub(super) struct Session<'a> {
    input: RawFd,
    output: &'a mut io::StdoutLock<'static>,
    original: Option<libc::termios>,
    // The alternate screen's entry sequence went out whole: frames may draw.
    entered: bool,
    // An entry was attempted and no leave has gone out whole since: the
    // screen must be left on restore.
    on_screen: bool,
    redraw: Redraw,
    decoder: Decoder,
    clock: InstantClock,
    origin: MonotonicToken,
    _signals: Signals,
}

impl<'a> Session<'a> {
    pub(super) fn open(
        input: &io::Stdin,
        output: &'a mut io::StdoutLock<'static>,
    ) -> io::Result<Self> {
        let input = input.as_raw_fd();
        if !in_foreground(input) || !in_foreground(output.as_raw_fd()) {
            return Err(io::Error::other("terminal is not in the foreground"));
        }
        if window_size(output.as_raw_fd())?.is_zero() {
            return Err(io::Error::other("terminal size unavailable"));
        }
        let signals = Signals::install()?;
        let clock = InstantClock::default();
        let origin = clock
            .start()
            .ok_or_else(|| io::Error::other("terminal clock unavailable"))?;
        let mut session = Self {
            input,
            output,
            original: None,
            entered: false,
            on_screen: false,
            redraw: Redraw::default(),
            decoder: Decoder::default(),
            clock,
            origin,
            _signals: signals,
        };
        session.activate()?;
        Ok(session)
    }

    fn activate(&mut self) -> io::Result<()> {
        self.check_foreground()?;
        let finished = self.finish_frame(GiveWay::EndFrame)?;
        self.check_foreground()?;
        let original = match self.original {
            Some(original) => original,
            None => terminal_mode(self.input)?,
        };
        set_raw(self.input, original)?;
        self.original = Some(original);
        if finished {
            self.enter_screen()?;
        }
        Ok(())
    }

    /// Enter the alternate screen unless already there. A terminal that is
    /// not reading may refuse it for now; frames wait until it is entered,
    /// so the shell's own screen is never drawn over.
    fn enter_screen(&mut self) -> io::Result<()> {
        if !self.entered {
            self.redraw.painted = None;
            if !self.finish_frame(GiveWay::EndFrame)? {
                return Ok(());
            }
            self.redraw.footer = None;
            self.on_screen = true;
            self.entered = self.write(ENTER_SCREEN, GiveWay::Screen)? == Written::Complete;
        }
        Ok(())
    }

    pub(super) fn size(&self) -> io::Result<Size> {
        window_size(self.output.as_raw_fd())
    }

    pub(super) fn escape_action(&self) -> Escape {
        self.redraw.escape_action()
    }

    fn clip_footer(&mut self) -> io::Result<Size> {
        let size = self.size()?;
        self.redraw.clip_footer(size);
        Ok(size)
    }

    /// Write one frame. Its contents give way to any signal or key while a
    /// terminal stalls. The first attempt to end an interrupted update uses
    /// the screen cleanup timeout and gives queued input priority for a new
    /// Status footer.
    /// A size change or pending signal invalidates a completed write's frame.
    pub(super) fn draw(&mut self, frame: Frame, appearance: Appearance) -> io::Result<Drawn> {
        // A pending exit is handled first: nothing more is drawn.
        if Signals::exit_pending() || self.decoder.quits() {
            return Ok(Drawn::Unstarted);
        }
        // The foreground can pass to another job without a signal to us.
        self.check_foreground()?;
        self.enter_screen()?;
        if self.entered {
            let size = self.clip_footer()?;
            // Settle an earlier frame's footer before this frame can replace it.
            if !self.finish_frame(GiveWay::InputFirstEndFrame)? {
                return Ok(Drawn::Unstarted);
            }
            let result = self.update_redraw(|redraw, session| {
                redraw.draw(frame, size, appearance, |bytes, give_way| {
                    session.write(bytes, give_way)
                })
            });
            if result? == Written::Unstarted {
                return Ok(Drawn::Unstarted);
            }
            // Input and resize can arrive after the last write's poll.
            let (readable, _) = poll_terminal(Some(self.input), None, 0)?;
            if self.clip_footer()? == size && !Signals::pending() && self.redraw.is_painted() {
                return Ok(if readable || self.decoder.input_pending() {
                    Drawn::InputPending
                } else {
                    Drawn::Ready
                });
            }
            return Ok(Drawn::Incomplete);
        }
        Ok(Drawn::Unstarted)
    }

    fn finish_frame(&mut self, give_way: GiveWay) -> io::Result<bool> {
        self.update_redraw(|redraw, session| redraw.finish(|bytes| session.write(bytes, give_way)))
    }

    /// Run one redraw step. If it commits a Status footer that was not
    /// committed before, read the waiting input and ignore any Escape in it:
    /// the key can have been pressed while the earlier footer was visible.
    fn update_redraw<T>(
        &mut self,
        step: impl FnOnce(&mut Redraw, &mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        let before = self.redraw.committed_action();
        let mut redraw = std::mem::take(&mut self.redraw);
        let result = step(&mut redraw, self);
        self.redraw = redraw;
        let result = result?;
        // Outside raw mode the input is not the console's to read.
        if self.original.is_some()
            && before != Some(EscapeAction::Status)
            && self.redraw.committed_action() == Some(EscapeAction::Status)
        {
            if poll_terminal(Some(self.input), None, 0)?.0 {
                self.read_keys()?;
            }
            self.decoder.ignore_escapes();
        }
        Ok(result)
    }

    /// Give the terminal back: the saved modes first, then leave the
    /// alternate screen after ending any synchronized update. Each write
    /// has a `SCREEN_WAIT` bound. A terminal in another job's foreground
    /// is left alone.
    pub(super) fn restore(&mut self) -> io::Result<()> {
        self.redraw.painted = None;
        if !self.in_foreground() {
            // If the session exits before regaining the foreground, the
            // terminal must time out any still-pending synchronized update.
            self.original = None;
            self.entered = false;
            self.on_screen = false;
            return Ok(());
        }
        let saved = self.original;
        if let Some(original) = saved {
            // Kept until the modes are back, so a failed attempt is retried
            // on drop.
            restore_mode(self.input, &original)?;
            self.original = None;
        }
        let cleaning_screen = self.on_screen || self.redraw.pending.is_some();
        self.entered = false;
        if self.finish_frame(GiveWay::EndFrame)? && self.on_screen {
            // Still on the alternate screen if the terminal did not take the
            // whole sequence in time: drop tries once more.
            self.on_screen = self.write(LEAVE_SCREEN, GiveWay::Screen)? != Written::Complete;
        }
        if cleaning_screen {
            // Keys typed during that wait were meant for the console, not
            // for whatever reads the terminal next: discard them too, unless
            // another job took the terminal meanwhile (its modes stay).
            if let Some(original) = saved
                && self.in_foreground()
            {
                restore_mode(self.input, &original)?;
            }
        }
        Ok(())
    }

    /// Write `bytes`, reporting how much progress was made if an event or
    /// timeout cut the write short.
    /// While the terminal is in raw mode, keys are read meanwhile, since
    /// Ctrl-C is then a byte rather than a signal.
    fn write(&mut self, bytes: &[u8], give_way: GiveWay) -> io::Result<Written> {
        #[cfg(test)]
        if let Some(limit) = tests::write_limit(bytes, give_way, self.input) {
            if limit == 0 {
                return Ok(Written::Unstarted);
            }
            let prefix = bytes.get(..limit).unwrap_or(bytes);
            return Ok(match self.write(prefix, give_way)? {
                Written::Complete if limit < bytes.len() => Written::Partial(limit),
                written => written,
            });
        }
        let output = self.output.as_raw_fd();
        let started = self.now();
        let frame = give_way == GiveWay::Frame;
        let end_frame = matches!(give_way, GiveWay::EndFrame | GiveWay::InputFirstEndFrame);
        write_polled(output, bytes, || {
            self.decoder.expire(self.now());
            let stop = match give_way {
                GiveWay::Frame => Signals::pending() || !self.decoder.events.is_empty(),
                GiveWay::Screen | GiveWay::EndFrame | GiveWay::InputFirstEndFrame => {
                    self.now().saturating_sub(started) >= SCREEN_WAIT
                }
            };
            if stop {
                return Ok(WritePoll::Stop);
            }
            let keys = self.original.is_some().then_some(self.input);
            // A lone Esc may resolve to an ignored key. Wait for input or
            // expiry without polling writable output while it is ambiguous.
            let output = (!frame || !self.decoder.lone_escape()).then_some(output);
            let (readable, writable) = poll_terminal(keys, output, POLL_MS)?;
            if end_frame && !self.in_foreground() {
                return Ok(WritePoll::Stop);
            }
            if readable {
                self.read_keys()?;
            }
            if give_way == GiveWay::InputFirstEndFrame && self.decoder.input_pending() {
                return Ok(WritePoll::Stop);
            }
            if writable && (!frame || !self.decoder.input_pending()) {
                // Checked right before each write: the foreground can pass
                // to another job while the terminal is not reading.
                match self.check_foreground() {
                    Ok(()) => Ok(WritePoll::Ready),
                    Err(_) if end_frame => Ok(WritePoll::Stop),
                    Err(error) => Err(error),
                }
            } else {
                Ok(WritePoll::Wait)
            }
        })
    }

    fn now(&self) -> Duration {
        #[cfg(test)]
        if let Some(now) = tests::terminal_time() {
            return now;
        }
        self.clock.elapsed(&self.origin).unwrap_or_default()
    }

    fn in_foreground(&self) -> bool {
        in_foreground(self.input) && in_foreground(self.output.as_raw_fd())
    }

    /// Feed what the terminal has for us to the decoder; end of input
    /// becomes an event of its own.
    fn read_keys(&mut self) -> io::Result<()> {
        let mut bytes = [0; 512];
        let Some(read) = read_input(self.input, &mut bytes)? else {
            return Ok(());
        };
        let now = self.now();
        if read.is_empty() {
            self.decoder.events.push_back(Event::Eof);
        }
        for &byte in read {
            self.decoder.feed(byte, now);
        }
        Ok(())
    }

    /// Restore the terminal and stop the whole foreground job, as a shell's
    /// own Ctrl-Z would, then take the terminal back when resumed. A job no
    /// shell controls (an orphaned process group) is not stopped: the kernel
    /// discards the stop, and the console simply redraws.
    pub(super) fn suspend(&mut self) -> io::Result<()> {
        self.restore()?;
        // A terminating signal or quit key that arrived meanwhile wins over
        // the stop: the event loop ends the console, the terminal already
        // back.
        if Signals::exit_pending() || self.decoder.quits() {
            return Ok(());
        }
        // Another job may hold the terminal now (restore then left it
        // alone): stopping would strand the console in the background.
        self.check_foreground()?;
        if self.on_screen {
            // The terminal took no leave sequence within the bound: stopping
            // now would hand the shell the console's screen. Stay instead.
            return self.activate();
        }
        stop_job()?;
        // Resumed. A terminating signal sent while stopped wins; the
        // resume's own SIGCONT and a stop requested again meanwhile are
        // already handled.
        Signals::clear(libc::SIGTSTP);
        Signals::clear(libc::SIGCONT);
        if Signals::exit_pending() {
            return Ok(());
        }
        self.check_foreground()?;
        self.decoder = Decoder::default();
        self.activate()
    }

    fn check_foreground(&mut self) -> io::Result<()> {
        if self.in_foreground() {
            Ok(())
        } else {
            self.redraw.painted = None;
            Err(io::Error::other("terminal is not in the foreground"))
        }
    }

    /// The next event. With `yield_when_idle`, a poll round with no pending
    /// input event returns [`Event::Idle`], so the view can reconsider a frame
    /// after ignored input or check for a background result. A lone Esc
    /// holds off [`Event::Idle`] until it resolves.
    pub(super) fn event(&mut self, yield_when_idle: bool) -> io::Result<Event> {
        self.read_event(if yield_when_idle {
            EventWait::Worker
        } else {
            EventWait::Event
        })
    }

    /// Drain queued events and readable input before a frame can change.
    /// A lone Esc waits for decoding before the drain can report idle.
    pub(super) fn pending_event(&mut self) -> io::Result<Event> {
        self.read_event(EventWait::Pending)
    }

    fn read_event(&mut self, wait: EventWait) -> io::Result<Event> {
        loop {
            match Signals::take() {
                Some(libc::SIGINT) => return Ok(Event::Exit(130)),
                Some(libc::SIGTERM) => return Ok(Event::Exit(143)),
                Some(libc::SIGHUP) => return Ok(Event::Exit(1)),
                Some(libc::SIGQUIT) => return Ok(Event::Exit(131)),
                Some(libc::SIGWINCH) => {
                    self.redraw.painted = None;
                    self.clip_footer()?;
                    return Ok(Event::Resize);
                }
                Some(libc::SIGTSTP) => return Ok(Event::Suspend),
                Some(_) => {
                    // SIGCONT after a stop the console did not ask for
                    // (SIGSTOP): it may have been resumed in the background,
                    // and the job's owner may have changed the modes.
                    // Whoever held the terminal meanwhile may have left the
                    // alternate screen: enter it again before drawing.
                    self.entered = false;
                    self.redraw.painted = None;
                    self.activate()?;
                    return Ok(Event::Resize);
                }
                None => {}
            }
            self.decoder.expire(self.now());
            if let Some(event) = self.decoder.events.pop_front() {
                return Ok(event);
            }
            // Retry screen entry or a synchronized update's end once a
            // stalled terminal has room again. A lone Esc already being
            // decoded keeps its footer until the sequence resolves.
            let waiting = ((!self.entered || self.redraw.pending.is_some())
                && self.original.is_some()
                && !self.decoder.lone_escape())
            .then(|| self.output.as_raw_fd());
            let draining = wait == EventWait::Pending;
            let timeout = if draining && !self.decoder.lone_escape() {
                0
            } else {
                POLL_MS
            };
            let (readable, writable) = poll_terminal(Some(self.input), waiting, timeout)?;
            if readable {
                self.read_keys()?;
            }
            // Dispatch input from this poll before committing a new footer.
            if writable && !self.decoder.input_pending() {
                self.check_foreground()?;
                if self.finish_frame(GiveWay::InputFirstEndFrame)? {
                    // Entered here, not by the next frame, which a zero-sized
                    // terminal never draws: no busy loop of redraw requests.
                    self.enter_screen()?;
                    if self.entered {
                        self.clip_footer()?;
                        return Ok(Event::Resize);
                    }
                }
            }
            // Worker polling yields during an unfinished paste. Pending
            // input draining keeps polling while the terminal is readable.
            if wait != EventWait::Event && !self.decoder.input_pending() && !(draining && readable)
            {
                return Ok(Event::Idle);
            }
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

#[derive(Default)]
struct Decoder {
    events: VecDeque<Event>,
    escape: Vec<u8>,
    // The Esc that started `escape` produces no key if it stays alone.
    escape_ignored: bool,
    deadline: Option<Duration>,
    paste: Option<Paste>,
    utf8: Vec<u8>,
}

#[derive(Default)]
struct Paste {
    bytes: Vec<u8>,
    ending: Vec<u8>,
    truncated: bool,
}

impl Paste {
    fn feed(&mut self, byte: u8) -> Option<Key> {
        self.ending.push(byte);
        while !PASTE_END.starts_with(&self.ending) {
            let head = self.ending.remove(0);
            if self.bytes.len() < PASTE_LIMIT {
                self.bytes.push(head);
            } else {
                self.truncated = true;
            }
        }
        if self.ending == PASTE_END {
            let mut text = String::new();
            let mut escape = false;
            let mut prefix = false;
            for &byte in &self.bytes {
                if byte == 27 {
                    escape = true;
                    prefix = true;
                } else if escape {
                    if prefix {
                        escape = matches!(byte, b'[' | b'O');
                        prefix = false;
                    } else if (0x40..=0x7e).contains(&byte) {
                        escape = false;
                    }
                } else if matches!(byte, b'\r' | b'\n' | b'\t') {
                    if !text.ends_with(' ') {
                        text.push(' ');
                    }
                } else if (0x20..=0x7e).contains(&byte) {
                    text.push(char::from(byte));
                }
            }
            let path = (!self.truncated)
                .then(|| std::str::from_utf8(&self.bytes).ok())
                .flatten()
                .filter(|value| !value.chars().any(char::is_control))
                .map(str::to_owned);
            Some(Key::Paste { search: text, path })
        } else {
            None
        }
    }
}

impl Decoder {
    fn input_pending(&self) -> bool {
        // A lone Esc can still turn into a cancellation key when it expires,
        // unless it is ignored.
        !self.events.is_empty() || (self.lone_escape() && !self.escape_ignored)
    }

    fn lone_escape(&self) -> bool {
        self.escape == [27]
    }

    /// Drop the queued Escape keys, and the buffered Esc if it stays alone.
    /// An Esc that starts a longer sequence still produces that key.
    fn ignore_escapes(&mut self) {
        self.events
            .retain(|event| !matches!(event, Event::Key(Key::Escape)));
        self.escape_ignored = self.lone_escape();
    }

    /// Queue the Escape key for a buffered Esc that stayed alone, unless it is ignored.
    fn queue_lone_escape(&mut self) {
        if self.lone_escape() && !self.escape_ignored {
            self.events.push_back(Event::Key(Key::Escape));
        }
    }

    /// An exit or end of input is waiting to be handled.
    fn quits(&self) -> bool {
        self.events
            .iter()
            .any(|event| matches!(event, Event::Exit(_) | Event::Eof))
    }

    fn expire(&mut self, now: Duration) {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            if self.paste.take().is_some() {
                // A paste that never ended is dropped.
            } else {
                self.queue_lone_escape();
            }
            self.escape.clear();
            self.deadline = None;
        }
    }

    fn feed(&mut self, byte: u8, now: Duration) {
        self.expire(now);
        if byte == 3 && self.paste.is_some() {
            // Ctrl-C quits at once, even inside a paste: a paste that keeps
            // arriving must not hold it back.
            self.paste = None;
            self.deadline = None;
            self.events.push_front(Event::Exit(130));
            return;
        }
        if let Some(paste) = &mut self.paste {
            if let Some(key) = paste.feed(byte) {
                self.paste = None;
                self.deadline = None;
                self.events.push_back(Event::Key(key));
            } else {
                self.deadline = Some(now + PASTE_IDLE_LIMIT);
            }
            return;
        }
        if byte == 3 {
            self.escape.clear();
            self.deadline = None;
            self.events.push_front(Event::Exit(130));
            return;
        }
        if byte < 0x20 && !self.escape.is_empty() {
            // A new Esc or another control key ends an unfinished sequence;
            // a lone Esc before it was a key of its own.
            self.queue_lone_escape();
            self.escape.clear();
        }
        if !self.escape.is_empty() {
            self.escape.push(byte);
            // ESC [ [ x is a Linux console function key.
            if (self.escape.len() == 2 && matches!(byte, b'[' | b'O')) || self.escape == b"\x1b[[" {
                self.deadline = Some(now + ESCAPE_WINDOW);
                return;
            }
            if self.escape.len() >= 3 && !(0x40..=0x7e).contains(&byte) && self.escape.len() < 32 {
                self.deadline = Some(now + ESCAPE_WINDOW);
                return;
            }
            let key = match self.escape.as_slice() {
                b"\x1b[200~" => {
                    self.paste = Some(Paste::default());
                    None
                }
                sequence => cursor_key(sequence),
            };
            self.escape.clear();
            self.deadline = self.paste.as_ref().map(|_| now + PASTE_IDLE_LIMIT);
            if let Some(key) = key {
                self.events.push_back(Event::Key(key));
            }
            return;
        }
        if !byte.is_ascii() {
            self.feed_utf8(byte);
            return;
        }
        self.utf8.clear();
        let event = match byte {
            4 => Event::Eof,
            21 => Event::Key(Key::Clear),
            14 => Event::Key(Key::Down),
            16 => Event::Key(Key::Up),
            26 => Event::Suspend,
            27 => {
                self.escape.push(byte);
                self.escape_ignored = false;
                self.deadline = Some(now + ESCAPE_WINDOW);
                return;
            }
            b'\t' => Event::Key(Key::Tab),
            b'\r' | b'\n' => Event::Key(Key::Enter),
            8 | 127 => Event::Key(Key::Backspace),
            0x20..=0x7e => Event::Key(Key::Character(char::from(byte))),
            _ => return,
        };
        self.events.push_back(event);
    }

    fn feed_utf8(&mut self, byte: u8) {
        if byte & 0xc0 != 0x80 {
            self.utf8.clear();
        }
        self.utf8.push(byte);
        match std::str::from_utf8(&self.utf8) {
            Ok(text) => {
                if let Some(ch) = text.chars().next().filter(|ch| !ch.is_control()) {
                    self.events.push_back(Event::Key(Key::Character(ch)));
                }
                self.utf8.clear();
            }
            Err(error) if error.error_len().is_some() => self.utf8.clear(),
            Err(_) => {}
        }
    }
}

fn cursor_key(sequence: &[u8]) -> Option<Key> {
    let body = sequence
        .strip_prefix(b"\x1b[")
        .or_else(|| sequence.strip_prefix(b"\x1bO"))?;
    let (&direction, parameters) = body.split_last()?;
    if !parameters
        .iter()
        .all(|byte| byte.is_ascii_digit() || *byte == b';')
    {
        return None;
    }
    match direction {
        b'A' => Some(Key::Up),
        b'B' => Some(Key::Down),
        b'C' => Some(Key::Right),
        b'D' => Some(Key::Left),
        _ => None,
    }
}

// The first four end the console (see `Signals::exit_pending`).
const WATCHED: [libc::c_int; 7] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGWINCH,
    libc::SIGTSTP,
    libc::SIGCONT,
];
static PENDING: AtomicUsize = AtomicUsize::new(0);

struct Signals {
    previous: Vec<(libc::c_int, libc::sigaction)>,
    mask: libc::sigset_t,
}

extern "C" fn capture_signal(signal: libc::c_int) {
    if let Some(index) = WATCHED.iter().position(|&candidate| candidate == signal) {
        PENDING.fetch_or(1 << index, Ordering::Relaxed);
    }
}

// Ignored while the console holds the terminal: a read or a mode change
// after another process group took the foreground then fails (EIO) or
// proceeds, instead of stopping the console with the terminal in raw mode.
const IGNORED: [libc::c_int; 2] = [libc::SIGTTIN, libc::SIGTTOU];

impl Signals {
    fn install() -> io::Result<Self> {
        PENDING.store(0, Ordering::Relaxed);
        // A launcher may start the console with some of them blocked; then
        // SIGTERM would never end it and SIGTSTP never stop it.
        // The handlers come first, so a signal already pending under the
        // inherited mask is caught when it is unblocked.
        let mut previous = Vec::new();
        for signal in WATCHED {
            previous.push((signal, replace_signal(signal, capture_handler())?));
        }
        for signal in IGNORED {
            previous.push((signal, replace_signal(signal, libc::SIG_IGN)?));
        }
        match unblock(&WATCHED) {
            Ok(mask) => Ok(Self { previous, mask }),
            Err(error) => {
                for (signal, disposition) in previous.iter().rev() {
                    restore_signal(*signal, disposition);
                }
                Err(error)
            }
        }
    }

    fn pending() -> bool {
        PENDING.load(Ordering::Relaxed) != 0
    }

    /// SIGINT, SIGTERM, SIGHUP or SIGQUIT (the first four watched) is
    /// pending.
    fn exit_pending() -> bool {
        PENDING.load(Ordering::Relaxed) & 0b1111 != 0
    }

    fn clear(signal: libc::c_int) {
        if let Some(index) = WATCHED.iter().position(|&watched| watched == signal) {
            PENDING.fetch_and(!(1 << index), Ordering::Relaxed);
        }
    }

    /// The first pending watched signal, cleared.
    fn take() -> Option<libc::c_int> {
        let index = PENDING.load(Ordering::Relaxed).trailing_zeros() as usize;
        let &signal = WATCHED.get(index)?;
        PENDING.fetch_and(!(1 << index), Ordering::Relaxed);
        Some(signal)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for (signal, previous) in self.previous.iter().rev() {
            restore_signal(*signal, previous);
        }
        restore_mask(&self.mask);
    }
}

/// Unblock `signals` for this thread; the mask before.
#[expect(
    unsafe_code,
    reason = "build a sigset and unblock it, keeping the previous thread signal mask"
)]
fn unblock(signals: &[libc::c_int]) -> io::Result<libc::sigset_t> {
    // SAFETY: sigset_t is plain C data, valid when zeroed; sigemptyset and
    // sigaddset initialize it, and pthread_sigmask reads one set and fills
    // the other for the call only.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        for &signal in signals {
            libc::sigaddset(&raw mut set, signal);
        }
        let mut previous: libc::sigset_t = std::mem::zeroed();
        match libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, &raw mut previous) {
            0 => Ok(previous),
            error => Err(io::Error::from_raw_os_error(error)),
        }
    }
}

/// Put back the thread signal mask `unblock` returned.
#[expect(
    unsafe_code,
    reason = "restore the thread signal mask saved before the console unblocked its signals"
)]
fn restore_mask(mask: &libc::sigset_t) {
    // SAFETY: mask was filled by pthread_sigmask and is read for the call
    // only.
    unsafe {
        libc::pthread_sigmask(libc::SIG_SETMASK, &raw const *mask, std::ptr::null_mut());
    }
}

#[expect(
    unsafe_code,
    reason = "query terminal ownership for this process without modifying either"
)]
fn in_foreground(fd: RawFd) -> bool {
    // SAFETY: Neither call takes pointers. A descriptor with no controlling
    // terminal returns -1, which cannot match our valid process group.
    unsafe { libc::tcgetpgrp(fd) == libc::getpgrp() }
}

#[expect(
    unsafe_code,
    reason = "ioctl writes a winsize for this terminal descriptor"
)]
fn window_size(fd: RawFd) -> io::Result<Size> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ reads the descriptor and fills the provided winsize.
    retrying(|| cvt(unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut size) }))?;
    Ok(Size {
        cols: usize::from(size.ws_col),
        rows: usize::from(size.ws_row),
    })
}

#[expect(
    unsafe_code,
    reason = "read initialized termios returned by the terminal kernel interface"
)]
fn terminal_mode(fd: RawFd) -> io::Result<libc::termios> {
    // SAFETY: termios is plain C data, valid when zeroed. tcgetattr may
    // fill only part of it (musl on x86-64 leaves the speed fields and the
    // tail of c_cc), so it starts zeroed rather than uninitialized.
    unsafe {
        let mut mode: libc::termios = std::mem::zeroed();
        cvt(libc::tcgetattr(fd, &raw mut mode))?;
        Ok(mode)
    }
}

#[expect(
    unsafe_code,
    reason = "set raw mode on the checked foreground terminal"
)]
fn set_raw(fd: RawFd, mut mode: libc::termios) -> io::Result<()> {
    // SAFETY: mode is a valid copied termios; both calls borrow it for their
    // duration only. The caller retains the original for restoration.
    unsafe { libc::cfmakeraw(&raw mut mode) };
    // SAFETY: as above; mode lives across every retry.
    retrying(|| cvt(unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const mode) }))
}

#[expect(
    unsafe_code,
    reason = "restore the termios captured from the same terminal"
)]
fn restore_mode(fd: RawFd, original: &libc::termios) -> io::Result<()> {
    // TCSANOW, not TCSAFLUSH: a terminal that stopped reading must not hold
    // the modes back until its output drains. Unread input is then discarded
    // as TCSAFLUSH would, which also clears the PENDIN flag macOS sets when
    // canonical mode returns.
    // SAFETY: The saved termios is valid and remains live during the call.
    retrying(|| cvt(unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const *original) }))?;
    // SAFETY: tcflush takes no pointers.
    retrying(|| cvt(unsafe { libc::tcflush(fd, libc::TCIFLUSH) }))
}

/// Check for input or room on the optional descriptors, waiting up to
/// `timeout_ms`. A zero timeout retries on interruption so the readiness
/// check actually runs. A hangup or error is reported once input is drained.
#[expect(
    unsafe_code,
    reason = "poll the terminal descriptors through a stack array of pollfd"
)]
fn poll_terminal(
    input: Option<RawFd>,
    output: Option<RawFd>,
    timeout_ms: libc::c_int,
) -> io::Result<(bool, bool)> {
    let entry = |fd: Option<RawFd>, events| libc::pollfd {
        fd: fd.unwrap_or(-1),
        events,
        revents: 0,
    };
    let mut fds = [entry(input, libc::POLLIN), entry(output, libc::POLLOUT)];
    let mut poll = || {
        // SAFETY: poll receives the array and its exact length. A negative fd
        // is ignored by poll.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) } == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    if timeout_ms == 0 {
        retrying(poll)?;
    } else if let Err(error) = poll() {
        return if error.kind() == io::ErrorKind::Interrupted {
            Ok((false, false))
        } else {
            Err(error)
        };
    }
    let failed = |entry: &libc::pollfd| {
        entry.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
    };
    let [read, write] = fds;
    // Input still queued is read before a hangup is reported.
    let readable = read.revents & libc::POLLIN != 0;
    if !readable && (failed(&read) || failed(&write)) {
        return Err(io::Error::other("terminal disconnected"));
    }
    Ok((readable, write.revents & libc::POLLOUT != 0))
}

/// Read what stdin has (poll said it is readable): empty at end of input,
/// None when a signal interrupted the call.
#[expect(
    unsafe_code,
    reason = "read a bounded slice from terminal stdin into the caller's buffer once poll reports input"
)]
fn read_input(fd: RawFd, bytes: &mut [u8]) -> io::Result<Option<&[u8]>> {
    // SAFETY: read has exclusive access to the byte slice and receives its
    // exact bound.
    let result = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) };
    let Ok(count) = usize::try_from(result) else {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::Interrupted {
            Ok(None)
        } else {
            Err(error)
        };
    };
    bytes
        .get(..count)
        .map(Some)
        .ok_or_else(|| io::Error::other("invalid terminal read length"))
}

#[expect(
    unsafe_code,
    reason = "install an atomic-only POSIX signal handler with a saved disposition"
)]
fn replace_signal(signal: libc::c_int, handler: libc::sighandler_t) -> io::Result<libc::sigaction> {
    // SAFETY: sigaction is a C data record; zeroed fields are replaced or
    // initialized before use. The handler is SIG_DFL, SIG_IGN or the static
    // extern C function capture_signal. No SA_RESTART: a blocked terminal
    // write returns early when a watched signal arrives.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler;
        libc::sigemptyset(&raw mut action.sa_mask);
        // Zeroed, not uninitialized: musl on x86-64 writes only part of
        // the previous disposition (8 bytes of the mask, no sa_restorer).
        let mut previous: libc::sigaction = std::mem::zeroed();
        cvt(libc::sigaction(
            signal,
            &raw const action,
            &raw mut previous,
        ))?;
        Ok(previous)
    }
}

#[expect(
    unsafe_code,
    reason = "restore a signal disposition recorded by sigaction"
)]
fn restore_signal(signal: libc::c_int, previous: &libc::sigaction) {
    // SAFETY: previous is initialized by sigaction for this signal.
    unsafe {
        libc::sigaction(signal, &raw const *previous, std::ptr::null_mut());
    }
}

fn capture_handler() -> libc::sighandler_t {
    capture_signal as *const () as libc::sighandler_t
}

/// Stop the foreground group, then catch SIGTSTP again once resumed.
#[expect(
    unsafe_code,
    reason = "stop this process group only after restoring the terminal"
)]
fn stop_job() -> io::Result<()> {
    replace_signal(libc::SIGTSTP, libc::SIG_IGN)?;
    let stopped = (|| {
        // Ignore the group send in this process. A process-directed signal
        // could reach another thread after the capture handler is rearmed.
        // SAFETY: kill takes no pointers; pid 0 names this process group.
        cvt(unsafe { libc::kill(0, libc::SIGTSTP) })?;
        // Linux can queue the group signal if its target thread blocks it.
        // Setting SIG_IGN discards any such pending stop before the raise.
        replace_signal(libc::SIGTSTP, libc::SIG_IGN)?;
        replace_signal(libc::SIGTSTP, libc::SIG_DFL)?;
        // SIGTSTP is unblocked on this thread. Target it so the default
        // action is taken before we rearm the handler.
        // SAFETY: pthread_self identifies the calling thread.
        match unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGTSTP) } {
            0 => Ok(()),
            error => Err(io::Error::from_raw_os_error(error)),
        }
    })();
    replace_signal(libc::SIGTSTP, capture_handler())?;
    stopped
}

/// Write each chunk only after its poll reports room. Even the short
/// synchronization end uses this path so the file status flags stay intact.
fn write_polled(
    fd: RawFd,
    mut bytes: &[u8],
    mut poll: impl FnMut() -> io::Result<WritePoll>,
) -> io::Result<Written> {
    let length = bytes.len();
    while !bytes.is_empty() {
        match poll()? {
            WritePoll::Ready => {
                let chunk = bytes.get(..WRITE_CHUNK).unwrap_or(bytes);
                #[cfg(test)]
                tests::before_write(chunk);
                let written = write_some(fd, chunk)?;
                bytes = bytes.get(written..).unwrap_or_default();
            }
            WritePoll::Wait => {}
            WritePoll::Stop if bytes.len() == length => return Ok(Written::Unstarted),
            WritePoll::Stop => return Ok(Written::Partial(length.saturating_sub(bytes.len()))),
        }
    }
    Ok(Written::Complete)
}

/// Return the number of bytes accepted after poll. A signal or a descriptor
/// already in nonblocking mode can cause the write to make no progress.
#[expect(
    unsafe_code,
    reason = "write a bounded slice to the terminal descriptor"
)]
fn write_some(fd: RawFd, bytes: &[u8]) -> io::Result<usize> {
    // SAFETY: write reads at most bytes.len() bytes from the live slice and
    // uses the descriptor as supplied, without modifying its status flags.
    let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    match usize::try_from(written) {
        Ok(0) if !bytes.is_empty() => Err(io::ErrorKind::WriteZero.into()),
        Ok(count) => Ok(count),
        Err(_) => {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                Ok(0)
            } else {
                Err(error)
            }
        }
    }
}

/// `call` again while a caught signal interrupts it: the handlers are
/// installed without `SA_RESTART`.
fn retrying(mut call: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match call() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn cvt(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(super) use tests::{
    TestOutput, WriteInterrupt, at_terminal_time, cut_frame_at, interrupt_next_frame_end_poll,
    set_frame_end_delay, wait_for_resize,
};
