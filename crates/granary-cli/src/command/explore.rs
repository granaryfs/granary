// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fmt::Write as _;
use std::io::{self, IsTerminal as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;

use super::{COMMANDS, visit_catalog};
use crate::admission::{process_credentials, set_id_refusal};
use crate::terminal::{self, Color};

mod details;
mod picker;
mod revision;
pub(super) mod status;
mod tty;
mod verify;

pub(super) use status::{
    OPTIONS as STATUS_OPTIONS, parse as parse_status, requested as status_requested,
};

use details::{Details, Panel};
use tty::{Event, Frame, Key, Size};

const QUERY_LIMIT: usize = 256;
// Byte limit for editor input and for each sampled finding before escaping.
// Displaying an existing root does not apply this limit.
const PATH_LIMIT: usize = 4096;
// The refusal for a run without an interactive terminal.
const UNAVAILABLE: &str = "gran explore: needs an interactive terminal on stdin and stdout; use --list to list commands or --help for usage";

// Each row has the solid grain bin and a folder with "fs" and one grain
// cut out. Half blocks carry the silhouette using foreground color alone.
const BADGE_COLUMNS: usize = 34;
const BADGE: [(&str, &str); 5] = [
    ("      ▄█▄      ", "  ▄██████▄       "),
    ("   ▄▄█████▄▄   ", "  ███▀▀▀█████████"),
    (" ▀▀█████████▀▀ ", "  ██▀ ▀██▀▄▄▄████"),
    ("   █████████   ", "  ███ ████▄▄▀█▄██"),
    ("   ▀███████▀   ", "  ▀██▄███▄▄▄████▀"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Appearance {
    Plain,
    Color(Option<BadgeColors>),
}

impl Appearance {
    fn detect(color: Color) -> Self {
        if !color.enabled(true) {
            return Self::Plain;
        }
        let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
            .into_iter()
            .filter_map(std::env::var_os)
            .find(|value| !value.is_empty());
        let utf8 = locale.is_none_or(|value| {
            let value = value.to_string_lossy().to_ascii_lowercase();
            value.contains("utf-8") || value.contains("utf8")
        });
        Self::Color(utf8.then(BadgeColors::detect))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct BadgeColors {
    roof: &'static str,
    gold: &'static str,
    base: &'static str,
}

impl BadgeColors {
    const ANSI: Self = Self {
        roof: "\x1b[33m",
        gold: "\x1b[33m",
        base: "\x1b[33m",
    };
    const INDEXED: Self = Self {
        roof: "\x1b[38;5;222m",
        gold: "\x1b[38;5;179m",
        base: "\x1b[38;5;137m",
    };
    const RGB: Self = Self {
        roof: "\x1b[38;2;237;191;117m",
        gold: "\x1b[38;2;216;165;82m",
        base: "\x1b[38;2;187;134;65m",
    };

    fn detect() -> Self {
        match std::env::var("COLORTERM").as_deref() {
            Ok("truecolor" | "24bit") => Self::RGB,
            _ if std::env::var("TERM").is_ok_and(|term| term.ends_with("-256color")) => {
                Self::INDEXED
            }
            _ => Self::ANSI,
        }
    }
}

struct Choice {
    name: String,
    summary: &'static str,
    usage: Rc<str>,
}

#[derive(Default)]
struct Search {
    query: String,
    cursor: usize,
    selected: usize,
    first: usize,
    slash: bool,
}

struct Help {
    heading: String,
    body: Rc<str>,
    first: usize,
}

struct Palette {
    commands: Vec<Choice>,
    controls: [Choice; 2],
    search: Search,
    previous_search: Option<Search>,
    help: Option<Help>,
    details: Details,
}

/// What the console opens on.
pub(super) enum Start {
    Palette,
    Status(status::Target),
    Verify(PathBuf),
}

/// A start whose local inputs are ready.
enum Opened {
    Palette,
    Status(status::Target, std::sync::Arc<granary_client::HttpStore>),
    Verify(PathBuf),
}

/// Open the console on an interactive terminal: the palette, a server
/// volume's status, or the verify view of a local root. It runs no command
/// other than the read-only verification the user starts, and opens no log
/// file. Without a terminal on both standard input and standard output,
/// under a set-ID run, with a status endpoint or pin the transport refuses,
/// or with a verify root that is not a directory, it writes one line on
/// stderr and exits 2.
pub(super) fn invoke(color: Color, start: Start) -> ExitCode {
    let input = std::io::stdin();
    let mut output = std::io::stdout().lock();
    // A set-ID run is refused, with the reason, as the local commands refuse
    // it: before any folder is listed or any marker read.
    if let Some(error) = set_id_refusal(&process_credentials()) {
        terminal::write_line(format_args!("gran explore: {error}"));
        return ExitCode::from(2);
    }
    // Build the transport first: it makes no connection, and a refused
    // endpoint or pin set is a usage error whether or not a terminal exists,
    // reported with the pointer to --help that explore's argument
    // parsing errors carry.
    let start = match start {
        Start::Status(target) => match status::connect(&target) {
            Ok(store) => Opened::Status(target, store),
            Err(error) => {
                return crate::usage(format_args!("gran explore: {error}"), "gran explore --help");
            }
        },
        Start::Palette => Opened::Palette,
        Start::Verify(path) => Opened::Verify(path),
    };
    if !input.is_terminal() || !output.is_terminal() {
        match &start {
            Opened::Palette => terminal::write_line(format_args!("{UNAVAILABLE}")),
            Opened::Status(..) => terminal::write_line(format_args!(
                "gran explore: --status requires an interactive terminal on stdin and stdout"
            )),
            Opened::Verify(_) => terminal::write_line(format_args!(
                "gran explore: --verify needs an interactive terminal on stdin and stdout; use 'gran verify -- PATH' for scripts"
            )),
        }
        return ExitCode::from(2);
    }
    // The root is anchored here, before the console opens, so a path that
    // names no directory is a usage error, reported with the pointer to
    // --help that explore's argument parsing errors carry, and the view
    // keeps this anchor until the user accepts a different path.
    let verify_root = match &start {
        Opened::Verify(path) => match verify::anchor(path) {
            Ok(root) => Some(root),
            Err(error) => {
                return crate::usage(
                    format_args!(
                        "gran explore: --verify {}: {error}",
                        verify::escaped_path(path)
                    ),
                    "gran explore --help",
                );
            }
        },
        Opened::Palette | Opened::Status(..) => None,
    };
    // The console draws by moving the cursor, which a dumb terminal cannot.
    if std::env::var_os("TERM").is_none_or(|term| term.is_empty() || term == "dumb") {
        terminal::write_line(format_args!(
            "gran explore: needs a terminal type that can move the cursor; TERM is unset, empty or dumb"
        ));
        return ExitCode::from(2);
    }
    let mut session = match tty::Session::open(&input, &mut output) {
        Ok(session) => session,
        Err(error) => {
            terminal::write_line(format_args!("gran explore: cannot open terminal: {error}"));
            return ExitCode::from(2);
        }
    };
    let appearance = Appearance::detect(color);
    let result = match (start, verify_root) {
        (Opened::Status(target, store), _) => {
            status::drive(&mut session, appearance, &target, &store)
        }
        (Opened::Verify(_), Some(root)) => verify::drive(&mut session, appearance, root),
        (Opened::Palette | Opened::Verify(_), _) => drive(&mut session, appearance),
    };
    let restore = session.restore();
    match result.and_then(|code| restore.map(|()| code)) {
        Ok(code) => code,
        Err(error) => {
            terminal::write_line(format_args!("gran explore: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn drive(session: &mut tty::Session<'_>, appearance: Appearance) -> io::Result<ExitCode> {
    let mut palette = Palette::new();
    let mut picker = picker::Picker::default();
    let mut size = session.size()?;
    loop {
        if !size.is_zero() {
            session.draw(palette.frame(size, appearance), appearance)?;
        }
        match session.event(false)? {
            Event::Resize => size = session.size()?,
            Event::Suspend => {
                session.suspend()?;
                size = session.size()?;
            }
            Event::Eof => return Ok(ExitCode::SUCCESS),
            Event::Exit(code) => return Ok(ExitCode::from(code)),
            Event::Key(Key::Escape) if size.is_small() => return Ok(ExitCode::SUCCESS),
            Event::Key(key) if !size.is_small() => {
                if palette.opens_picker(&key, size) {
                    if let Some(code) = picker.drive(session, appearance)? {
                        return Ok(code);
                    }
                    size = session.size()?;
                } else if palette.handle_at(key, size, appearance) {
                    return Ok(ExitCode::SUCCESS);
                }
            }
            Event::Key(_) | Event::Idle => {}
        }
    }
}

impl Search {
    fn insert(&mut self, text: &str) {
        let before = self.query.len();
        for ch in text
            .chars()
            .filter(char::is_ascii)
            .take(QUERY_LIMIT.saturating_sub(self.query.len()))
        {
            self.query.insert(self.cursor, ch);
            self.cursor += 1;
        }
        // Only a changed search moves the selection back to the top.
        if self.query.len() != before {
            self.reset_view();
        }
    }

    fn reset_view(&mut self) {
        self.selected = 0;
        self.first = 0;
    }
}

impl Palette {
    fn new() -> Self {
        let mut commands = Vec::new();
        visit_catalog(COMMANDS, "", &mut |name, command| {
            commands.push(Choice {
                name: name.to_owned(),
                summary: command.summary,
                usage: command.render_help().into(),
            });
        });
        Self {
            commands,
            controls: [
                Choice {
                    name: "/help".into(),
                    summary: "Show keyboard shortcuts",
                    usage: Rc::default(),
                },
                Choice {
                    name: "/quit".into(),
                    summary: "Exit the console",
                    usage: Rc::default(),
                },
            ],
            search: Search::default(),
            previous_search: None,
            help: None,
            details: Details::default(),
        }
    }

    fn matches(&self) -> Vec<&Choice> {
        let choices = if self.search.slash {
            &self.controls[..]
        } else {
            &self.commands
        };
        choices
            .iter()
            .filter(|choice| choice.name.starts_with(&self.search.query))
            .collect()
    }

    /// Enter on `verify` opens the folder picker instead of its help.
    fn opens_picker(&self, key: &Key, size: Size) -> bool {
        *key == Key::Enter
            && self.help.is_none()
            && !self.search.slash
            && self.details.panel(size) != Panel::Full
            && self
                .matches()
                .get(self.search.selected)
                .is_some_and(|choice| choice.name == "verify")
    }

    fn selected_usage(&self) -> Option<Rc<str>> {
        self.matches()
            .get(self.search.selected)
            .map(|choice| Rc::clone(&choice.usage))
    }

    fn shortcuts(&mut self) {
        self.help = Some(Help {
            heading: "Keyboard shortcuts".into(),
            body: concat!(
                "Type to filter commands\n",
                "Up/Down or Ctrl-P/Ctrl-N  Select or scroll\n",
                "Left/Right  Move in the search\n",
                "Ctrl-U  Clear the search\n",
                "Tab  Complete the selection\n",
                "Enter  Open selection\n",
                "Shift-H  Open command help\n",
                "Shift-I  Show or hide command details\n",
                "? or /help  Show shortcuts\n",
                "/quit  Exit the console\n",
                "Esc  Back or quit\n",
                "Ctrl-D  Quit\n",
                "Ctrl-C  Quit with status 130",
            )
            .into(),
            first: 0,
        });
    }

    fn handle_at(&mut self, key: Key, size: Size, appearance: Appearance) -> bool {
        if self.help.is_some() || self.search.slash {
            return self.handle(key);
        }
        let panel = self.details.panel(size);
        let selected = self.search.selected;
        let choice = self.selected_usage();
        if key == Key::Character('I') {
            if choice.is_some() {
                self.details.toggle(size);
            }
            return false;
        }
        if let Some(usage) = &choice
            && panel == Panel::Full
        {
            match key {
                Key::Escape => self.details.back(),
                Key::Character('?') => self.shortcuts(),
                Key::Up | Key::Down => {
                    self.details
                        .scroll(&key, self.details.viewport(size, 1), usage);
                }
                _ => {}
            }
            return false;
        }
        let moving = matches!(key, Key::Up | Key::Down);
        let key = if key == Key::Character('H') {
            Key::Enter
        } else {
            key
        };
        let exit = self.handle(key);
        if moving && self.search.selected != selected {
            let available = size.rows.saturating_sub(brand_height(size, appearance) + 2);
            let previous = visible_first(self.search.first, selected, available);
            self.search.first = visible_first(previous, self.search.selected, available);
        }
        if self.selected_usage() != choice {
            self.details.reset_scroll();
        }
        exit
    }

    // Returns true on a normal exit.
    fn handle(&mut self, key: Key) -> bool {
        if let Some(help) = &mut self.help {
            match key {
                Key::Escape => self.help = None,
                Key::Up => help.first = help.first.saturating_sub(1),
                Key::Down => help.first = help.first.saturating_add(1),
                _ => {}
            }
            return false;
        }
        match key {
            Key::Escape if self.search.slash => {
                self.search = self.previous_search.take().unwrap_or_default();
            }
            Key::Escape => return true,
            Key::Character('?') => self.shortcuts(),
            Key::Character('/') if self.search.query.is_empty() => {
                self.previous_search = Some(std::mem::take(&mut self.search));
                self.search.slash = true;
                self.search.insert("/");
            }
            Key::Character(ch) => self.search.insert(&ch.to_string()),
            Key::Paste { search, .. } => self.search.insert(&search),
            Key::Backspace if self.search.cursor > 0 => {
                self.search.cursor -= 1;
                self.search.query.remove(self.search.cursor);
                self.search.reset_view();
            }
            Key::Left => self.search.cursor = self.search.cursor.saturating_sub(1),
            Key::Right => {
                self.search.cursor = (self.search.cursor + 1).min(self.search.query.len());
            }
            Key::Up => self.search.selected = self.search.selected.saturating_sub(1),
            Key::Down => {
                self.search.selected =
                    (self.search.selected + 1).min(self.matches().len().saturating_sub(1));
            }
            Key::Tab | Key::Enter => {
                let Some((name, usage)) = self
                    .matches()
                    .get(self.search.selected)
                    .map(|choice| (choice.name.clone(), Rc::clone(&choice.usage)))
                else {
                    return false;
                };
                if key == Key::Tab {
                    self.search.query = name;
                    self.search.cursor = self.search.query.len();
                    self.search.reset_view();
                } else if self.search.slash {
                    if name == "/quit" {
                        return true;
                    }
                    self.shortcuts();
                } else {
                    self.help = Some(Help {
                        heading: format!("gran help {name}"),
                        body: usage,
                        first: 0,
                    });
                }
            }
            Key::Clear => {
                self.search.query.clear();
                self.search.cursor = 0;
                self.search.reset_view();
            }
            Key::Backspace => {}
        }
        if self.search.slash && !self.search.query.starts_with('/') {
            self.search.slash = false;
            self.previous_search = None;
        }
        false
    }

    fn frame(&mut self, size: Size, appearance: Appearance) -> Frame {
        let cols = size.cols.saturating_sub(1);
        let mut frame = Frame::default();
        if size.is_small() {
            if cols >= 27 {
                line(&mut frame, 1, cols, "Resize terminal (Esc quits)", false);
            } else {
                let resize = if cols >= 15 {
                    "Resize terminal"
                } else {
                    "Resize"
                };
                line(&mut frame, 1, cols, resize, false);
                if size.rows >= 2 {
                    let exit = if cols >= 8 { "Esc quit" } else { "Esc" };
                    line(&mut frame, 2, cols, exit, false);
                }
            }
            return frame;
        }

        let color = matches!(appearance, Appearance::Color(_));
        let panel = self.details.panel(size);
        if panel == Panel::Full
            && self.help.is_none()
            && !self.search.slash
            && let Some(choice) = self.matches().get(self.search.selected)
        {
            let scrollable = self
                .details
                .draw(
                    &mut frame,
                    self.details.viewport(size, 1),
                    &format!("Details  {}", choice.name),
                    &choice.usage,
                    color,
                )
                .scrollable;
            line(
                &mut frame,
                size.rows,
                cols,
                details::back_hint(scrollable, cols),
                false,
            );
            return frame;
        }
        let search_row = draw_brand(&mut frame, size, appearance) + 1;

        // Query edits and catalog names are ASCII, so byte offsets equal columns.
        let offset = self.search.cursor.saturating_sub(cols.saturating_sub(3));
        let visible = self.search.query.get(offset..).unwrap_or_default();
        line(&mut frame, search_row, cols, &format!("> {visible}"), false);
        let available = size.rows.saturating_sub(search_row + 1);
        if let Some(help) = &mut self.help {
            line(&mut frame, search_row + 1, cols, &help.heading, color);
            let wrapped = wrap_help(&help.body, cols);
            let height = available.saturating_sub(1);
            let footer = if wrapped.len() > height {
                "Up/Down scroll  Esc back"
            } else {
                "Esc back"
            };
            line(
                &mut frame,
                search_row + 2 + wrapped.len().min(height),
                cols,
                footer,
                false,
            );
            help.first = help.first.min(wrapped.len().saturating_sub(height));
            for (index, (_, text)) in wrapped.iter().skip(help.first).take(height).enumerate() {
                line(&mut frame, search_row + 2 + index, cols, text, false);
            }
        } else {
            self.draw_list(&mut frame, size, search_row, color);
            let cursor = 3 + self.search.cursor - offset;
            frame.show_cursor(search_row, cursor);
        }
        frame
    }

    fn draw_list(&self, frame: &mut Frame, size: Size, search_row: usize, color: bool) {
        let cols = size.cols - 1;
        let available = size.rows.saturating_sub(search_row + 1);
        let matches = self.matches();
        let details_available = !self.search.slash && !matches.is_empty();
        let selected = self.search.selected;
        // Enter on verify browses folders; Shift-H still shows its help.
        let opens_verify = !self.search.slash
            && matches
                .get(selected)
                .is_some_and(|entry| entry.name == "verify");
        let first = visible_first(self.search.first, selected, available);
        if matches.is_empty() {
            line(frame, search_row + 1, cols, "No matching commands", false);
        }
        let (list_width, enter) = if details_available
            && self.details.panel(size) == Panel::Side
            && let Some(choice) = matches.get(selected)
        {
            let clipped = self
                .details
                .draw(
                    frame,
                    self.details.viewport(size, search_row + 1),
                    &format!("Details  {}", choice.name),
                    &choice.usage,
                    color,
                )
                .scrollable;
            let enter = if clipped {
                "Enter full help"
            } else {
                "Enter help"
            };
            (Details::side_column(size) - 3, enter)
        } else {
            (cols, "Enter help")
        };
        let enter = if opens_verify {
            "Enter Browse  H Help"
        } else {
            enter
        };
        let hint = self.details.hint(size);
        let footer = match (self.search.slash, details_available, cols) {
            (true, _, 63..) => "Up/Down select  Tab complete  Enter choose  Esc back".into(),
            (true, _, _) => "? Help  Esc Back".into(),
            (false, true, 79..) => {
                format!("{hint}  Up/Down select  Tab complete  {enter}  ? Help  Esc Quit")
            }
            (false, true, 32..) if opens_verify => format!("{hint}  {enter}"),
            (false, true, 38..) => format!("{hint}  Enter help  ? Help  Esc Quit"),
            (false, true, _) if opens_verify => format!("{hint}  Enter"),
            (false, true, _) => format!("{hint}  ? Help"),
            (false, false, _) => "? Help  Esc Quit".into(),
        };
        line(frame, size.rows, cols, &footer, false);
        for (index, choice) in matches.into_iter().enumerate().skip(first).take(available) {
            let marker = if index == selected { '>' } else { ' ' };
            let text = if search_row > 1 {
                format!("{marker} {:<18} {}", choice.name, choice.summary)
            } else {
                format!("{marker} {}", choice.name)
            };
            line(
                frame,
                search_row + 1 + index - first,
                list_width,
                &text,
                index == selected && color,
            );
        }
    }
}

fn visible_first(first: usize, selected: usize, height: usize) -> usize {
    first
        .min(selected)
        .max((selected + 1).saturating_sub(height))
}

fn brand_height(size: Size, appearance: Appearance) -> usize {
    match appearance {
        Appearance::Color(Some(_)) if size.cols >= 56 && size.rows >= 15 => BADGE.len(),
        _ if size.cols >= 32 && size.rows >= 10 => 1,
        _ => 0,
    }
}

fn draw_brand(frame: &mut Frame, size: Size, appearance: Appearance) -> usize {
    let height = brand_height(size, appearance);
    let cols = size.cols.saturating_sub(1);
    if let Appearance::Color(Some(colors)) = appearance
        && height == BADGE.len()
    {
        draw_badge(frame, cols, colors);
    } else if height == 1 {
        line(
            frame,
            1,
            cols,
            concat!("granaryfs  ", env!("CARGO_PKG_VERSION")),
            matches!(appearance, Appearance::Color(_)),
        );
    }
    height
}

fn draw_badge(frame: &mut Frame, width: usize, colors: BadgeColors) {
    const NAME: &str = "granaryfs";
    const VERSION: &str = env!("CARGO_PKG_VERSION");
    let bin_colors = [
        colors.roof,
        colors.roof,
        colors.roof,
        colors.gold,
        colors.base,
    ];
    let gold = colors.gold;
    for (index, ((bin, folder), bin_color)) in BADGE.into_iter().zip(bin_colors).enumerate() {
        let mut span = format!("{bin_color}{bin}\x1b[0m  {gold}{folder}\x1b[0m");
        let mut cells = BADGE_COLUMNS;
        if index == 2 {
            let _ = write!(span, "  \x1b[1m{NAME}\x1b[0m");
            cells += 2 + NAME.len();
            if width >= BADGE_COLUMNS + 4 + NAME.len() + VERSION.len() {
                let _ = write!(span, "  {VERSION}");
                cells += 2 + VERSION.len();
            }
        }
        frame.span(index + 1, 1, cells, span);
    }
}

// The catalog uses ASCII command names. Transliterate punctuation so the
// preview has deterministic cell widths across terminal fonts and locales.
fn terminal_char(ch: char) -> char {
    match ch {
        '–' | '—' => '-',
        '‘' | '’' => '\'',
        '“' | '”' => '"',
        ch if ch.is_ascii_graphic() || ch == ' ' => ch,
        _ => ' ',
    }
}

fn escape_bytes(bytes: impl IntoIterator<Item = u8>) -> String {
    let mut escaped = String::new();
    for byte in bytes {
        push_escaped_byte(&mut escaped, byte);
    }
    escaped
}

fn push_escaped_byte(escaped: &mut String, byte: u8) {
    match byte {
        b'\\' => escaped.push_str("\\\\"),
        b' '..=b'~' => escaped.push(char::from(byte)),
        _ => {
            let _ = write!(escaped, "\\x{byte:02X}");
        }
    }
}

fn line(frame: &mut Frame, row: usize, width: usize, text: &str, color: bool) {
    line_at(frame, row, 1, width, text, color);
}

fn line_at(frame: &mut Frame, row: usize, column: usize, width: usize, text: &str, color: bool) {
    let style = if color { "\x1b[1;33m" } else { "" };
    styled_line_at(frame, row, column, width, text, style);
}

/// [`line_at`], drawn in `style` (an SGR sequence, or none).
fn styled_line_at(
    frame: &mut Frame,
    row: usize,
    column: usize,
    width: usize,
    text: &str,
    style: &str,
) {
    let mut span = String::from(style);
    span.extend(text.chars().map(terminal_char).take(width));
    let cells = span.len() - style.len();
    if !style.is_empty() {
        span.push_str("\x1b[0m");
    }
    frame.span(row, column, cells, span);
}

// Keep a position in the source text so changing the wrap width does not
// jump to a different part of a long report.
fn wrap_help(body: &str, width: usize) -> Vec<(usize, String)> {
    let mut rows = Vec::new();
    let mut offset = 0;
    for line in body.lines() {
        let cells: Vec<_> = line.chars().map(terminal_char).collect();
        if cells.is_empty() {
            rows.push((offset, String::new()));
        }
        for (index, chunk) in cells.chunks(width).enumerate() {
            rows.push((offset + index * width, chunk.iter().collect()));
        }
        offset += cells.len() + 1;
    }
    rows
}

fn anchored_row<T>(rows: &[(usize, T)], anchor: usize, last: usize) -> usize {
    rows.partition_point(|(offset, _)| *offset <= anchor)
        .saturating_sub(1)
        .min(last)
}

/// Returns the first visible row after Up or Down, or `None` if the key
/// moves nothing. A resize can clamp that row, so the caller keeps its saved
/// position until a key actually moves it.
fn scroll_step(key: &Key, first: usize, last: usize) -> Option<usize> {
    let next = match key {
        Key::Up => first.saturating_sub(1),
        Key::Down => (first + 1).min(last),
        _ => return None,
    };
    (next != first).then_some(next)
}

#[cfg(test)]
mod tests;
