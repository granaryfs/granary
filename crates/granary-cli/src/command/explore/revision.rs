// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Browse the folders of one explicitly selected published revision.

use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread::{self, JoinHandle};

use granary_client::{AmbientNetwork, BrowseError, HttpStore, Listing, ListingKind, ListingPage};
use granary_core::manifest::Name;
use granary_core::rootstore::is_reserved_seq;

use super::{Appearance, Event, Frame, Key, Size, line, status::Target, tty, verify::escape_bytes};

const FIRST_ENTRY_ROW: usize = 8;
const PAGE_MAX_ROWS: usize = 64;
const MAX_SEQUENCE_DIGITS: usize = 20;
const MAX_SEQUENCE_INPUT: usize = MAX_SEQUENCE_DIGITS + 1;

type OpenResult = Result<Opened, String>;

struct Opened {
    revision: Arc<granary_client::PublishedRevision<HttpStore>>,
    // Dropped after revision so the worker can drop the last reference.
    _closed: Sender<()>,
}

/// One worker per Status session, including a read abandoned by the operator.
#[derive(Default)]
pub(super) struct Opener {
    worker: Option<JoinHandle<()>>,
    result: Option<Receiver<OpenResult>>,
}

impl Opener {
    fn start(&mut self, target: &Target, seq: u64) -> io::Result<bool> {
        if self.worker.as_ref().is_some_and(|task| !task.is_finished()) {
            return Ok(false);
        }
        let volume = target.volume.clone();
        let endpoint = target.endpoint.clone();
        let pins = target.pins.clone();
        let verifier = target.verifier.clone();
        let (sender, receiver) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("gran-revision".to_owned())
            .spawn(move || {
                let result = HttpStore::new(&endpoint, pins, &AmbientNetwork)
                    .map_err(|error| error.to_string())
                    .and_then(|store| {
                        granary_client::PublishedRevision::open(store, volume, seq, &verifier)
                            .map_err(|error| error.to_string())
                    });
                match result {
                    Ok(revision) => {
                        let (closed, finished) = mpsc::channel();
                        let revision = Arc::new(revision);
                        let opened = Opened {
                            revision: Arc::clone(&revision),
                            _closed: closed,
                        };
                        if sender.send(Ok(opened)).is_ok() {
                            // Closing the view releases the runtime on this
                            // thread, even if it still has blocking work.
                            let _ = finished.recv();
                        }
                        drop(revision);
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error));
                    }
                }
            })?;
        self.worker = Some(worker);
        self.result = Some(receiver);
        Ok(true)
    }

    fn poll(&mut self) -> Option<OpenResult> {
        let result = match self.result.as_ref()?.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Err("The read ended without a result.".to_owned()),
        };
        self.result = None;
        Some(result)
    }
}

struct Sequence {
    input: String,
    confirmed_value: Option<u64>,
    notice: Option<String>,
}

impl Sequence {
    fn new(suggestion: Option<u64>) -> Self {
        Self {
            input: suggestion.map_or_else(String::new, |seq| seq.to_string()),
            confirmed_value: None,
            notice: None,
        }
    }

    fn edit(&mut self, key: Key) -> Option<u64> {
        match key {
            Key::Enter => return self.confirm(),
            Key::Character(digit) if digit.is_ascii_digit() => {
                if self.input.len() < MAX_SEQUENCE_INPUT {
                    self.input.push(digit);
                }
            }
            Key::Backspace => {
                self.input.pop();
            }
            Key::Clear => self.input.clear(),
            Key::Paste {
                path: Some(text), ..
            } if text.bytes().all(|byte| byte.is_ascii_digit()) => {
                self.input = text.chars().take(MAX_SEQUENCE_INPUT).collect();
            }
            Key::Paste { .. } => {
                self.confirmed_value = None;
                self.notice = Some("Paste decimal digits for the sequence.".to_owned());
                return None;
            }
            _ => return None,
        }
        self.confirmed_value = None;
        self.notice = None;
        None
    }

    fn confirm(&mut self) -> Option<u64> {
        if let Some(seq) = self.confirmed_value {
            return Some(seq);
        }
        if self.input.len() > MAX_SEQUENCE_DIGITS {
            self.notice = Some("Enter at most 20 decimal digits.".to_owned());
            return None;
        }
        match self.input.parse::<u64>() {
            Ok(seq) if is_reserved_seq(seq) => {
                self.notice = Some(format!("Sequence {seq} is reserved."));
            }
            Ok(seq) => {
                self.confirmed_value = Some(seq);
                self.notice = None;
            }
            Err(_) => self.notice = Some("Enter a valid decimal sequence.".to_owned()),
        }
        None
    }
}

struct Folder {
    opened: Opened,
    path: Vec<Name>,
    selected: usize,
    parent_selections: Vec<usize>,
}

impl Folder {
    fn new(opened: Opened) -> Self {
        Self {
            opened,
            path: Vec::new(),
            selected: 0,
            parent_selections: Vec::new(),
        }
    }

    fn page(&self, size: Size) -> Result<(usize, ListingPage), BrowseError> {
        let count = page_rows(size);
        let row = self.selected % count;
        let from = (self.selected - row) as u64 + 2;
        let page = self.opened.revision.list(&self.path, from, count)?;
        Ok((row, page))
    }

    fn key(&mut self, key: &Key, size: Size) {
        match key {
            Key::Up => self.selected = self.selected.saturating_sub(1),
            Key::Down => {
                if let Ok((row, page)) = self.page(size)
                    && (row + 1 < page.entries.len() || page.next.is_some())
                {
                    self.selected += 1;
                }
            }
            Key::Left => {
                let count = page_rows(size);
                let start = self.selected - self.selected % count;
                if let Some(previous) = start.checked_sub(count) {
                    self.selected = previous;
                }
            }
            Key::Right => {
                if let Ok((row, page)) = self.page(size)
                    && page.next.is_some()
                {
                    self.selected += page.entries.len() - row;
                }
            }
            Key::Enter => {
                if let Ok((row, page)) = self.page(size)
                    && let Some(entry) = page.entries.into_iter().nth(row)
                    && matches!(entry.kind, ListingKind::Dir)
                    && let Ok(name) = Name::new(entry.name)
                {
                    self.path.push(name);
                    self.parent_selections.push(self.selected);
                    self.selected = 0;
                }
            }
            _ => {}
        }
    }

    fn parent(&mut self) -> bool {
        let Some(selected) = self.parent_selections.pop() else {
            return false;
        };
        self.path.pop();
        self.selected = selected;
        true
    }
}

fn page_rows(size: Size) -> usize {
    size.rows
        .saturating_sub(FIRST_ENTRY_ROW)
        .clamp(1, PAGE_MAX_ROWS)
}

enum View {
    Choose(Sequence),
    Opening(u64),
    Folder(Folder),
    Failed { seq: u64, error: String },
}

impl View {
    fn key(&mut self, key: Key, size: Size, target: &Target, opener: &mut Opener) {
        match self {
            Self::Choose(sequence) => {
                if let Some(seq) = sequence.edit(key) {
                    match opener.start(target, seq) {
                        Ok(true) => *self = Self::Opening(seq),
                        Ok(false) => {
                            sequence.notice =
                                Some("The previous revision read is still running.".to_owned());
                        }
                        Err(error) => {
                            *self = Self::Failed {
                                seq,
                                error: error.to_string(),
                            }
                        }
                    }
                }
            }
            Self::Folder(folder) => folder.key(&key, size),
            Self::Opening(_) | Self::Failed { .. } => {}
        }
    }

    fn parent(&mut self) -> bool {
        if let Self::Folder(folder) = self {
            return folder.parent();
        }
        false
    }

    fn poll(&mut self, opener: &mut Opener) -> bool {
        let Self::Opening(seq) = self else {
            return false;
        };
        let Some(result) = opener.poll() else {
            return false;
        };
        *self = match result {
            Ok(revision) => Self::Folder(Folder::new(revision)),
            Err(error) => Self::Failed { seq: *seq, error },
        };
        true
    }

    fn frame(&self, size: Size, target: &Target) -> Frame {
        let mut frame = Frame::default();
        let width = size.cols.saturating_sub(1);
        let in_subfolder = matches!(self, Self::Folder(folder) if !folder.path.is_empty());
        let back = if in_subfolder {
            "Esc Parent"
        } else {
            "Esc Back"
        };
        if !fits(size) {
            line(&mut frame, 1, width, "Resize terminal", false);
            if size.rows >= 2 {
                line(&mut frame, 2, width, back, false);
            }
            return frame;
        }
        let footer = match self {
            Self::Choose(sequence) => {
                if let Some(seq) = sequence.confirmed_value {
                    line(
                        &mut frame,
                        1,
                        width,
                        &format!("Open revision {seq}?"),
                        false,
                    );
                } else {
                    line(&mut frame, 1, width, "Open a published revision", false);
                }
                let mode = if target.verifier.is_verifying() {
                    "Checks the root signature and structure."
                } else {
                    "Integrity only. Signature not checked."
                };
                line(&mut frame, 2, width, mode, false);
                line(
                    &mut frame,
                    4,
                    width,
                    &format!("Sequence  {}", sequence.input),
                    false,
                );
                if let Some(notice) = &sequence.notice {
                    for (index, (_, row)) in super::status::wrap_rows(notice, width)
                        .iter()
                        .take(2)
                        .enumerate()
                    {
                        line(&mut frame, 6 + index, width, row, false);
                    }
                }
                if sequence.confirmed_value.is_some() {
                    "Enter Open  Esc Back"
                } else {
                    "Enter Confirm  Ctrl-U Clear  Esc Back"
                }
            }
            Self::Opening(seq) => {
                line(
                    &mut frame,
                    1,
                    width,
                    &format!("Opening revision {seq}..."),
                    false,
                );
                "Esc Back"
            }
            Self::Folder(folder) => {
                render_folder(folder, &mut frame, size, width, back);
                return frame;
            }
            Self::Failed { seq, error } => {
                line(
                    &mut frame,
                    1,
                    width,
                    &format!("Could not open revision {seq}"),
                    false,
                );
                render_error(&mut frame, size, width, 3, error);
                "Esc Back"
            }
        };
        line(&mut frame, size.rows, width, footer, false);
        frame
    }
}

fn render_folder(folder: &Folder, frame: &mut Frame, size: Size, width: usize, back: &str) {
    let info = folder.opened.revision.info();
    let title = format!("Revision {}, opened", info.seq);
    let mode = if info.signature_checked {
        "Root signature checked"
    } else {
        "Integrity only. Signature not checked."
    };
    let location = folder.path.last().map_or_else(
        || "Root folder".to_owned(),
        |name| format!("Folder  {}/", escape_bytes(name.as_bytes().iter().copied())),
    );
    for (index, text) in [
        &title,
        mode,
        "Structure checked. File contents unread.",
        "History: not checked",
        "Latest revision: not checked",
        "Earlier root agreement: not checked",
        &location,
    ]
    .into_iter()
    .enumerate()
    {
        line(frame, index + 1, width, text, false);
    }
    let mut footer = String::new();
    match folder.page(size) {
        Ok((selected_row, page)) => {
            if page.entries.is_empty() {
                line(frame, FIRST_ENTRY_ROW, width, "Empty folder", false);
            }
            for (index, entry) in page.entries.iter().enumerate() {
                let marker = if index == selected_row { "> " } else { "  " };
                line(
                    frame,
                    FIRST_ENTRY_ROW + index,
                    width,
                    &format!("{marker}{}", entry_text(entry)),
                    false,
                );
            }
            if page.entries.len() > 1 || folder.selected > 0 || page.next.is_some() {
                footer.push_str("Arrows Move/Page  ");
            }
            if page
                .entries
                .get(selected_row)
                .is_some_and(|entry| matches!(entry.kind, ListingKind::Dir))
            {
                footer.push_str("Enter Open  ");
            }
        }
        Err(error) => {
            render_error(frame, size, width, FIRST_ENTRY_ROW, &error.to_string());
        }
    }
    footer.push_str(back);
    line(frame, size.rows, width, &footer, false);
}

fn render_error(frame: &mut Frame, size: Size, width: usize, first: usize, error: &str) {
    let text = escape_bytes(error.bytes());
    for (index, (_, row)) in super::status::wrap_rows(&text, width)
        .iter()
        .take(size.rows.saturating_sub(first))
        .enumerate()
    {
        line(frame, first + index, width, row, false);
    }
}

fn entry_text(entry: &Listing) -> String {
    let name = escape_bytes(entry.name.iter().copied());
    match &entry.kind {
        ListingKind::Dir => format!("{name}/"),
        ListingKind::File { size, exec } => {
            let executable = if *exec { "  executable" } else { "" };
            format!("{name}  {size} B{executable}")
        }
        ListingKind::Symlink { target } => {
            format!("{name} -> {}", escape_bytes(target.iter().copied()))
        }
    }
}

fn fits(size: Size) -> bool {
    size.cols >= 42 && size.rows > FIRST_ENTRY_ROW
}

pub(super) fn drive(
    session: &mut tty::Session<'_>,
    appearance: Appearance,
    target: &Target,
    opener: &mut Opener,
    suggestion: Option<u64>,
) -> io::Result<Option<ExitCode>> {
    let mut size = session.size()?;
    let mut view = View::Choose(Sequence::new(suggestion));
    let mut redraw = true;
    loop {
        redraw |= view.poll(opener);
        if redraw && !size.is_zero() {
            session.draw(view.frame(size, target), appearance)?;
        }
        redraw = true;
        match session.event(matches!(view, View::Opening(_)))? {
            Event::Resize => size = session.size()?,
            Event::Suspend => {
                session.suspend()?;
                size = session.size()?;
            }
            Event::Key(Key::Escape) => {
                if !view.parent() {
                    opener.result = None;
                    return Ok(None);
                }
            }
            Event::Eof => return Ok(Some(ExitCode::SUCCESS)),
            Event::Exit(code) => return Ok(Some(ExitCode::from(code))),
            Event::Key(key) if fits(size) => view.key(key, size, target, opener),
            Event::Key(_) => {}
            Event::Idle => redraw = false,
        }
    }
}

#[cfg(test)]
mod tests;
