// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd as _, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use granary_client::{InstantClock, MonotonicClock as _, MonotonicToken};

const ENTER_SCREEN: &[u8] = b"\x1b[?1049h\x1b[?2004h";
const LEAVE_SCREEN: &[u8] = b"\x1b[?2004l\x1b[?25h\x1b[?1049l";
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
// How long entering or leaving the alternate screen waits for a terminal
// that is not reading.
const SCREEN_WAIT: Duration = Duration::from_secs(1);

/// What makes a terminal write give up before all its bytes are out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GiveWay {
    /// Any watched signal or any event read meanwhile: the event is handled
    /// and the screen is redrawn whole.
    Frame,
    /// Only `SCREEN_WAIT` without room: entering or leaving the alternate
    /// screen, which a signal pending meanwhile must not skip.
    Screen,
}

#[derive(Clone, Copy)]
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
    /// No input, signal or redraw within one poll bound, reported only to a
    /// caller that asked to be woken while it waits on other work.
    Idle,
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
            decoder: Decoder::default(),
            clock,
            origin,
            _signals: signals,
        };
        session.activate()?;
        Ok(session)
    }

    fn activate(&mut self) -> io::Result<()> {
        let original = terminal_mode(self.input)?;
        set_raw(self.input, original)?;
        self.original = Some(original);
        self.enter_screen()
    }

    /// Enter the alternate screen unless already there. A terminal that is
    /// not reading may refuse it for now; frames wait until it is entered,
    /// so the shell's own screen is never drawn over.
    fn enter_screen(&mut self) -> io::Result<()> {
        if !self.entered {
            self.on_screen = true;
            self.entered = self.write(ENTER_SCREEN, GiveWay::Screen)?;
        }
        Ok(())
    }

    pub(super) fn size(&self) -> io::Result<Size> {
        window_size(self.output.as_raw_fd())
    }

    /// Write one frame. A frame the terminal does not drain gives way to any
    /// signal or key, so nothing waits behind a full terminal; the next
    /// frame redraws the whole screen.
    pub(super) fn draw(&mut self, frame: &str) -> io::Result<()> {
        // A pending exit is handled first: nothing more is drawn.
        if Signals::exit_pending() || self.decoder.quits() {
            return Ok(());
        }
        // The foreground can pass to another job without a signal to us.
        self.check_foreground()?;
        self.enter_screen()?;
        if self.entered {
            self.write(frame.as_bytes(), GiveWay::Frame)?;
        }
        Ok(())
    }

    /// Give the terminal back: the saved modes first, then leave the
    /// alternate screen, waiting at most `SCREEN_WAIT` for a terminal that
    /// is not reading. A terminal now in another job's foreground is that
    /// job's: nothing is changed or written.
    pub(super) fn restore(&mut self) -> io::Result<()> {
        if !self.in_foreground() {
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
        if self.on_screen {
            // Still on the alternate screen if the terminal did not take the
            // whole sequence in time: drop tries once more.
            self.entered = false;
            self.on_screen = !self.write(LEAVE_SCREEN, GiveWay::Screen)?;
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

    /// Write `bytes`, returning false when `give_way` stopped it first.
    /// While the terminal is in raw mode, keys are read meanwhile, since
    /// Ctrl-C is then a byte rather than a signal.
    fn write(&mut self, mut bytes: &[u8], give_way: GiveWay) -> io::Result<bool> {
        let output = self.output.as_raw_fd();
        let started = self.now();
        while !bytes.is_empty() {
            self.decoder.expire(self.now());
            let stop = match give_way {
                GiveWay::Frame => Signals::pending() || !self.decoder.events.is_empty(),
                GiveWay::Screen => self.now().saturating_sub(started) >= SCREEN_WAIT,
            };
            if stop {
                return Ok(false);
            }
            let keys = self.original.is_some().then_some(self.input);
            let (readable, writable) = poll_terminal(keys, Some(output))?;
            if readable {
                self.read_keys()?;
            }
            if writable {
                // Checked right before each write: the foreground can pass
                // to another job while the terminal is not reading.
                self.check_foreground()?;
                let chunk = bytes.get(..WRITE_CHUNK).unwrap_or(bytes);
                let written = write_some(output, chunk)?;
                bytes = bytes.get(written..).unwrap_or_default();
            }
        }
        Ok(true)
    }

    fn now(&self) -> Duration {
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

    fn check_foreground(&self) -> io::Result<()> {
        if self.in_foreground() {
            Ok(())
        } else {
            Err(io::Error::other("terminal is not in the foreground"))
        }
    }

    /// The next event. With `yield_when_idle`, a poll round that decodes no
    /// event returns [`Event::Idle`], so a view waiting on a background
    /// result can check it at least once per poll bound.
    pub(super) fn event(&mut self, yield_when_idle: bool) -> io::Result<Event> {
        loop {
            match Signals::take() {
                Some(libc::SIGINT) => return Ok(Event::Exit(130)),
                Some(libc::SIGTERM) => return Ok(Event::Exit(143)),
                Some(libc::SIGHUP) => return Ok(Event::Exit(1)),
                Some(libc::SIGQUIT) => return Ok(Event::Exit(131)),
                Some(libc::SIGWINCH) => return Ok(Event::Resize),
                Some(libc::SIGTSTP) => return Ok(Event::Suspend),
                Some(_) => {
                    // SIGCONT after a stop the console did not ask for
                    // (SIGSTOP): it may have been resumed in the background,
                    // and the job's owner may have changed the modes.
                    self.check_foreground()?;
                    if let Some(original) = self.original {
                        set_raw(self.input, original)?;
                    }
                    // Whoever held the terminal meanwhile may have left the
                    // alternate screen: enter it again before drawing.
                    self.entered = false;
                    self.enter_screen()?;
                    return Ok(Event::Resize);
                }
                None => {}
            }
            self.decoder.expire(self.now());
            if let Some(event) = self.decoder.events.pop_front() {
                return Ok(event);
            }
            // Not yet on the alternate screen (the terminal was not reading):
            // a redraw is due as soon as it has room again.
            let waiting =
                (!self.entered && self.original.is_some()).then(|| self.output.as_raw_fd());
            let (readable, writable) = poll_terminal(Some(self.input), waiting)?;
            if readable {
                self.read_keys()?;
            }
            if writable {
                // Entered here, not by the next frame, which a zero-sized
                // terminal never draws: no busy loop of redraw requests.
                self.check_foreground()?;
                self.enter_screen()?;
                if self.entered {
                    return Ok(Event::Resize);
                }
            }
            // Input that decoded to nothing yet (a paste still arriving)
            // yields too, so a waiting caller is never starved by it.
            if yield_when_idle && self.decoder.events.is_empty() {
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
            } else if self.escape == [27] {
                self.events.push_back(Event::Key(Key::Escape));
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
            if self.escape == [27] {
                self.events.push_back(Event::Key(Key::Escape));
            }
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

/// Wait at most `POLL_MS` for input on `input` or room on `output`; each is
/// optional. A hangup or error is reported as an error once no input is
/// left to read.
#[expect(
    unsafe_code,
    reason = "poll the terminal descriptors through a stack array of pollfd"
)]
fn poll_terminal(input: Option<RawFd>, output: Option<RawFd>) -> io::Result<(bool, bool)> {
    let entry = |fd: Option<RawFd>, events| libc::pollfd {
        fd: fd.unwrap_or(-1),
        events,
        revents: 0,
    };
    let mut fds = [entry(input, libc::POLLIN), entry(output, libc::POLLOUT)];
    // SAFETY: poll receives the array and its exact length. A negative fd
    // is ignored by poll.
    if unsafe { libc::poll(fds.as_mut_ptr(), 2, POLL_MS) } == -1 {
        let error = io::Error::last_os_error();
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

/// Send the default SIGTSTP to this process group, which a job-control
/// shell sees as its job stopping, then catch SIGTSTP again once resumed.
/// The console runs one thread, so the stop reaches it before `kill`
/// returns.
#[expect(
    unsafe_code,
    reason = "stop this process group only after restoring the terminal"
)]
fn stop_job() -> io::Result<()> {
    replace_signal(libc::SIGTSTP, libc::SIG_DFL)?;
    // SAFETY: kill takes no pointers; pid 0 names this process group.
    let stopped = cvt(unsafe { libc::kill(0, libc::SIGTSTP) });
    replace_signal(libc::SIGTSTP, capture_handler())?;
    stopped
}

/// Write all of `bytes` to the terminal. With `cut_short`, a watched
/// signal that arrives first (one that interrupts a blocked write included)
/// stops the write where it is, and the caller handles the signal.
/// Write some of `bytes` (poll said there is room); the count written,
/// zero when a signal interrupted the call.
#[expect(
    unsafe_code,
    reason = "write a bounded slice to the terminal descriptor"
)]
fn write_some(fd: RawFd, bytes: &[u8]) -> io::Result<usize> {
    // SAFETY: write reads at most bytes.len() bytes from the live slice.
    let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    match usize::try_from(written) {
        Ok(0) if !bytes.is_empty() => Err(io::ErrorKind::WriteZero.into()),
        Ok(count) => Ok(count),
        Err(_) => {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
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
