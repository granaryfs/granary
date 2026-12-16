// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Browse the folders and preview files of one explicitly selected revision.

use std::io;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};

use granary_client::{
    AmbientNetwork, BrowseError, HttpStore, Listing, ListingKind, ListingPage, Preview,
    PublishedRevision, RevisionInfo,
};
use granary_core::manifest::Name;
use granary_core::rootstore::is_reserved_seq;

use super::{Appearance, Event, Frame, Key, Size, escape_bytes, line, status::Target, tty};

mod preview;
mod reader;
use reader::{Opened, Work};
use tty::{Escape, EscapeAction};

const FIRST_ENTRY_ROW: usize = 8;
const PAGE_MAX_ROWS: usize = 64;
const MAX_SEQUENCE_DIGITS: usize = 20;
const MAX_SEQUENCE_INPUT: usize = MAX_SEQUENCE_DIGITS + 1;

type OpenResult = Result<Opened, String>;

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
                        PublishedRevision::open(store, volume, seq, &verifier)
                            .map_err(|error| error.to_string())
                    });
                match result {
                    Ok(revision) => {
                        let (opened, requests) = Opened::new(Box::new(revision));
                        if sender.send(Ok(opened)).is_ok() {
                            Work::serve(requests);
                        }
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
    preview: Option<preview::View>,
    preview_read_started: bool,
    cancelled: bool,
}

impl Folder {
    fn new(opened: Opened) -> Self {
        Self {
            opened,
            path: Vec::new(),
            selected: 0,
            parent_selections: Vec::new(),
            preview: None,
            preview_read_started: false,
            cancelled: false,
        }
    }

    fn page(&self, size: Size) -> Result<(usize, ListingPage), String> {
        let count = page_rows(size);
        let row = self.selected % count;
        let from = (self.selected - row) as u64 + 2;
        let reader = self.opened.reader()?;
        let page = reader
            .list(&self.path, from, count)
            .map_err(|error| error.to_string())?;
        Ok((row, page))
    }

    fn key(&mut self, key: &Key, size: Size) {
        if let Some(preview) = &mut self.preview {
            preview.key(key, size);
            return;
        }
        self.cancelled = false;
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
            Key::Enter | Key::Character('p' | 'P') => {
                if let Ok((row, page)) = self.page(size)
                    && let Some(entry) = page.entries.into_iter().nth(row)
                    && let Ok(name) = Name::new(entry.name)
                {
                    match (key, entry.kind) {
                        (Key::Enter, ListingKind::Dir) => {
                            self.path.push(name);
                            self.parent_selections.push(self.selected);
                            self.selected = 0;
                        }
                        (Key::Character(_), ListingKind::File { .. }) => {
                            let mut path = self.path.clone();
                            path.push(name);
                            self.preview = Some(preview::View::new(path, &self.opened));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn parent(&mut self) -> bool {
        if let Some(preview) = &self.preview {
            if preview.waiting() {
                return preview.cancel();
            }
            self.preview = None;
            return true;
        }
        let Some(selected) = self.parent_selections.pop() else {
            return false;
        };
        self.path.pop();
        self.selected = selected;
        self.cancelled = false;
        true
    }

    fn cancel_preview(&mut self) {
        self.preview = None;
        self.cancelled = true;
    }

    fn apply_preview_reply(&mut self, result: Result<Preview, BrowseError>) {
        if let Some(preview) = &mut self.preview
            && !preview.apply_reply(result)
        {
            self.cancel_preview();
        }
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
    Folder(Box<Folder>),
    Failed { seq: u64, error: String },
}

enum Reply {
    Open(OpenResult),
    Preview(Result<Preview, BrowseError>),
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

    fn take_reply(&mut self, opener: &mut Opener) -> Option<Reply> {
        match self {
            Self::Folder(folder) => folder
                .preview
                .as_ref()?
                .take_reply(&mut folder.opened)
                .map(Reply::Preview),
            Self::Opening(_) => opener.poll().map(Reply::Open),
            _ => None,
        }
    }

    fn apply_reply(&mut self, reply: Reply) {
        match reply {
            Reply::Preview(result) => {
                if let Self::Folder(folder) = self {
                    folder.apply_preview_reply(result);
                }
            }
            Reply::Open(result) => {
                if let Self::Opening(seq) = self {
                    *self = match result {
                        Ok(revision) => Self::Folder(Box::new(Folder::new(revision))),
                        Err(error) => Self::Failed { seq: *seq, error },
                    };
                }
            }
        }
    }

    fn escape(&mut self, displayed: Escape) -> bool {
        match displayed {
            // A repaint can erase Cancel. Either interpretation cancels the active read.
            Escape::Conflicting {
                committed: Some(EscapeAction::Cancel),
                delivered: None,
            } if self.preview().is_some_and(preview::View::waiting) => {
                self.parent();
                return true;
            }
            // Before dispatch, Back, Parent, Cancel and an unlabelled Escape
            // all dismiss the preview. Status can leave the revision.
            Escape::Conflicting {
                committed,
                delivered,
            } if [committed, delivered].contains(&Some(EscapeAction::Status))
                || !self.preview().is_some_and(preview::View::before_dispatch) =>
            {
                return true;
            }
            Escape::Labelled(EscapeAction::Status) => return false,
            // A cancelling read keeps the revision open until Esc Status commits.
            _ if self
                .preview()
                .is_some_and(|preview| preview.escape_action() == EscapeAction::Status) =>
            {
                return true;
            }
            Escape::Labelled(EscapeAction::Cancel) => {
                if let Self::Folder(folder) = self
                    && let Some(preview) = &folder.preview
                {
                    if preview.waiting() {
                        preview.cancel();
                    } else {
                        folder.cancel_preview();
                    }
                }
                // A queued Escape can arrive before the footer changes.
                return true;
            }
            _ => {}
        }
        // Back, Parent and an unlabelled Escape back out of the current view.
        self.parent()
    }

    fn preview(&self) -> Option<&preview::View> {
        if let Self::Folder(folder) = self {
            return folder.preview.as_ref();
        }
        None
    }

    fn fits(&self, size: Size) -> bool {
        size.cols >= 42
            && size.rows > FIRST_ENTRY_ROW
            && (self.preview().is_none() || preview::View::fits(size))
    }

    fn waiting(&self) -> bool {
        matches!(self, Self::Opening(_)) || self.preview().is_some_and(preview::View::waiting)
    }

    fn clear_preview_plan_visibility(&mut self) {
        if let Self::Folder(folder) = self
            && let Some(preview) = &mut folder.preview
        {
            preview.hide_plan();
        }
    }

    fn preview_frame_drawn(&mut self, drawn: &tty::Drawn) -> bool {
        if let Self::Folder(folder) = self
            && let Some(preview) = &mut folder.preview
        {
            let redraw = preview.frame_drawn(drawn, &mut folder.opened);
            folder.preview_read_started |= preview.waiting();
            return redraw;
        }
        false
    }

    fn frame(&self, size: Size, target: &Target) -> Frame {
        let mut frame = Frame::default();
        let width = size.cols.saturating_sub(1);
        let in_subfolder = matches!(self, Self::Folder(folder) if !folder.path.is_empty());
        let back = if let Some(preview) = self.preview() {
            preview.escape_action()
        } else if in_subfolder {
            EscapeAction::Parent
        } else {
            EscapeAction::Back
        };
        if !self.fits(size) {
            line(&mut frame, 1, width, "Resize terminal", false);
            if size.rows >= 2 {
                escape_footer(&mut frame, 2, width, "", back);
            }
            return frame;
        }
        let hints = match self {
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
                    "Enter Open  "
                } else {
                    "Enter Confirm  Ctrl-U Clear  "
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
                ""
            }
            Self::Folder(folder) => {
                if let Some(preview) = &folder.preview {
                    preview.render(&mut frame, size, width, &folder.opened);
                } else {
                    render_folder(folder, &mut frame, size, width, back);
                }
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
                ""
            }
        };
        escape_footer(&mut frame, size.rows, width, hints, back);
        frame
    }
}

fn escape_footer(frame: &mut Frame, row: usize, width: usize, hints: &str, action: EscapeAction) {
    let footer = format!("{hints}{}", action.label());
    line(frame, row, width, &footer, false);
    if footer.len() <= width {
        frame.track_footer(row, hints.len() + 1, action);
    }
}

fn render_revision(frame: &mut Frame, width: usize, info: &RevisionInfo, structure: &str) {
    let title = format!("Revision {}, opened", info.seq);
    let mode = if info.signature_checked {
        "Root signature checked"
    } else {
        "Integrity only. Signature not checked."
    };
    for (index, text) in [
        &title,
        mode,
        structure,
        "History: not checked",
        "Latest revision: not checked",
        "Earlier root agreement: not checked",
    ]
    .into_iter()
    .enumerate()
    {
        line(frame, index + 1, width, text, false);
    }
}

fn render_folder(folder: &Folder, frame: &mut Frame, size: Size, width: usize, back: EscapeAction) {
    let structure = if folder.preview_read_started {
        "Structure checked."
    } else {
        "Structure checked. File contents unread."
    };
    render_revision(frame, width, &folder.opened.info, structure);
    let location = folder.path.last().map_or_else(
        || "Root folder".to_owned(),
        |name| format!("Folder  {}/", escape_bytes(name.as_bytes().iter().copied())),
    );
    line(frame, 7, width, &location, false);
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
            if let Some(entry) = page.entries.get(selected_row) {
                match entry.kind {
                    ListingKind::Dir => footer.push_str("Enter Open  "),
                    ListingKind::File { .. } => footer.push_str("P Preview  "),
                    ListingKind::Symlink { .. } => {}
                }
            }
        }
        Err(error) => {
            render_error(frame, size, width, FIRST_ENTRY_ROW, &error);
        }
    }
    if folder.cancelled {
        "Preview cancelled  ".clone_into(&mut footer);
    }
    escape_footer(frame, size.rows, width, &footer, back);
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

pub(super) fn drive(
    session: &mut tty::Session<'_>,
    appearance: Appearance,
    target: &Target,
    opener: &mut Opener,
    suggestion: Option<u64>,
) -> io::Result<Option<ExitCode>> {
    drive_view(
        session,
        appearance,
        target,
        opener,
        &mut View::Choose(Sequence::new(suggestion)),
    )
}

trait Terminal {
    fn size(&self) -> io::Result<Size>;
    fn escape_action(&self) -> Escape;
    fn draw(&mut self, frame: Frame, appearance: Appearance) -> io::Result<tty::Drawn>;
    fn event(&mut self, waiting: bool) -> io::Result<Event>;
    fn pending_event(&mut self) -> io::Result<Event>;
    fn suspend(&mut self) -> io::Result<()>;
}

impl Terminal for tty::Session<'_> {
    fn size(&self) -> io::Result<Size> {
        self.size()
    }

    fn escape_action(&self) -> Escape {
        self.escape_action()
    }

    fn draw(&mut self, frame: Frame, appearance: Appearance) -> io::Result<tty::Drawn> {
        self.draw(frame, appearance)
    }

    fn event(&mut self, waiting: bool) -> io::Result<Event> {
        self.event(waiting)
    }

    fn pending_event(&mut self) -> io::Result<Event> {
        self.pending_event()
    }

    fn suspend(&mut self) -> io::Result<()> {
        self.suspend()
    }
}

fn drive_view(
    session: &mut impl Terminal,
    appearance: Appearance,
    target: &Target,
    opener: &mut Opener,
    view: &mut View,
) -> io::Result<Option<ExitCode>> {
    let mut size = session.size()?;
    let mut redraw = true;
    let mut reply = None;
    let mut input_pending = false;
    loop {
        if reply.is_none() {
            reply = view.take_reply(opener);
        }
        if redraw && reply.is_none() && !input_pending {
            let drawn = if size.is_zero() {
                tty::Drawn::Unstarted
            } else {
                session.draw(view.frame(size, target), appearance)?
            };
            input_pending = drawn == tty::Drawn::InputPending;
            if view.fits(size) && view.preview_frame_drawn(&drawn) && !input_pending {
                continue;
            }
        }
        redraw = true;
        // A staged reply leaves the preview actionable while queued input
        // still belongs to the frame the operator was looking at.
        let event = if input_pending || reply.is_some() {
            session.pending_event()?
        } else {
            session.event(view.waiting())?
        };
        match event {
            event @ (Event::Resize | Event::Suspend) => {
                // Confirmation requires a fresh fitting frame after a resize or resume.
                view.clear_preview_plan_visibility();
                if matches!(event, Event::Suspend) {
                    session.suspend()?;
                }
                size = session.size()?;
            }
            Event::Key(Key::Escape) => {
                if view.escape(session.escape_action()) {
                    continue;
                }
                opener.result = None;
                return Ok(None);
            }
            Event::Eof => return Ok(Some(ExitCode::SUCCESS)),
            Event::Exit(code) => return Ok(Some(ExitCode::from(code))),
            Event::Key(key) if view.fits(size) => view.key(key, size, target, opener),
            Event::Key(_) => {}
            Event::Idle => {
                redraw = input_pending;
                input_pending = false;
                if let Some(reply) = reply.take() {
                    view.apply_reply(reply);
                    redraw = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
