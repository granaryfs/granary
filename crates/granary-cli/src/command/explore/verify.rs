// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use granary_client::{VerifyRoot, VerifyRootKind};

use super::details::{self, Details, Panel};
use super::picker::{Candidate, Picker};
use super::{Appearance, Event, Key, PATH_LIMIT, Size, line, tty, wrap_help};

const DIAGNOSTIC_LIMIT: usize = 1024;
// The finding lines a result keeps to show; the rest are only counted.
const SAMPLE_LIMIT: usize = 8;

/// Anchor `path` for `gran explore --verify`: the directory itself, never
/// a symlink at its final component, held open so the check reads exactly
/// this directory however the path changes afterwards.
pub(super) fn anchor(path: &Path) -> io::Result<VerifyRoot> {
    VerifyRoot::open(&final_component(path))
}

/// `path` without a trailing slash or `/.`, which would turn a symlink
/// named by it into an intermediate component outside the no-follow open.
pub(super) fn final_component(path: &Path) -> PathBuf {
    path.components().collect()
}

/// `path`, with control characters and other non-printable bytes escaped.
pub(super) fn escaped_path(path: &Path) -> String {
    escape_bytes(path.as_os_str().as_encoded_bytes().iter().copied())
}

/// What a check runs on.
pub(super) enum Target {
    /// The root `--verify` anchored before the console opened.
    Anchored(Arc<VerifyRoot>),
    /// A path the user typed in the view, anchored when the check starts.
    Typed(PathBuf),
    /// A root pinned by the picker, with its display path checked at V.
    Selected(Candidate),
}

pub(super) fn drive(
    session: &mut tty::Session<'_>,
    appearance: Appearance,
    root: VerifyRoot,
) -> io::Result<ExitCode> {
    let path = root.path().to_owned();
    let mut view = VerifyView::new(path);
    view.anchored = Some(Arc::new(root));
    Ok(run(session, appearance, view, None)?.unwrap_or(ExitCode::SUCCESS))
}

pub(super) fn drive_candidate(
    session: &mut tty::Session<'_>,
    appearance: Appearance,
    picker: &mut Picker,
    candidate: &Candidate,
) -> io::Result<Option<ExitCode>> {
    let mut view = VerifyView::new(candidate.path.clone());
    view.kind = Some(candidate.kind);
    run(
        session,
        appearance,
        view,
        Some(Guided { picker, candidate }),
    )
}

struct Guided<'a> {
    picker: &'a mut Picker,
    candidate: &'a Candidate,
}

pub(super) struct CheckPanel<'a> {
    pub(super) root: &'a Path,
    pub(super) heading: &'static str,
    pub(super) body: String,
    pub(super) action: CheckAction,
    pub(super) scroll: &'a Details,
    pub(super) expanded: bool,
}

#[derive(Clone, Copy)]
pub(super) enum CheckAction {
    Confirm,
    Running,
    Back,
}

fn run(
    session: &mut tty::Session<'_>,
    appearance: Appearance,
    mut view: VerifyView,
    mut guided: Option<Guided<'_>>,
) -> io::Result<Option<ExitCode>> {
    let mut size = session.size()?;
    let mut redraw = true;
    loop {
        if redraw && !size.is_zero() {
            let frame = match &guided {
                Some(guided) => {
                    guided
                        .picker
                        .verification_frame(size, appearance, &view.check_panel())
                }
                None => view.frame(size, appearance),
            };
            session.draw(&frame)?;
        }
        if view.poll_completion() {
            redraw = true;
            continue;
        }
        let event = session.event(matches!(view.state, State::Running(_)))?;
        redraw = match event {
            Event::Resize => {
                size = session.size()?;
                true
            }
            Event::Suspend => {
                session.suspend()?;
                size = session.size()?;
                true
            }
            Event::Eof => return Ok(Some(ExitCode::SUCCESS)),
            Event::Exit(code) => return Ok(Some(ExitCode::from(code))),
            // Every key redraws, as the other views' loops do: a frame
            // that gave way to this key was left partly drawn.
            Event::Key(key) if !fits(size) && key != Key::Escape => true,
            Event::Key(key) => {
                let outcome = match &mut guided {
                    Some(guided) => view.handle_guided(&key, size, appearance, guided),
                    None => view.handle_at(&key, size, start_worker),
                };
                match outcome {
                    KeyOutcome::Exit => return Ok(None),
                    KeyOutcome::Redraw | KeyOutcome::Keep => true,
                }
            }
            Event::Idle => false,
        };
    }
}

pub(super) fn fits(size: Size) -> bool {
    size.cols >= 20 && size.rows >= 5
}

fn summary_height(size: Size, lines: usize) -> usize {
    let height = size.rows - 3;
    height - usize::from(lines > height)
}

struct VerifyView {
    root: PathBuf,
    // The directory `--verify` anchored, checked by every run until the
    // user types another path.
    anchored: Option<Arc<VerifyRoot>>,
    state: State,
    editor: Option<PathEditor>,
    first: usize,
    details: Details,
    kind: Option<VerifyRootKind>,
    expanded: bool,
}

enum State {
    Ready,
    Running(Receiver<Completion>),
    Finished(Completion),
}

#[derive(Debug, PartialEq, Eq)]
enum KeyOutcome {
    Exit,
    Redraw,
    Keep,
}

impl VerifyView {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            anchored: None,
            state: State::Ready,
            editor: None,
            first: 0,
            details: Details::default(),
            kind: None,
            expanded: false,
        }
    }

    fn handle_guided(
        &mut self,
        key: &Key,
        size: Size,
        appearance: Appearance,
        guided: &mut Guided<'_>,
    ) -> KeyOutcome {
        let inline = guided.picker.inline_verify(size);
        let running = matches!(self.state, State::Running(_));
        match key {
            Key::Up | Key::Down if inline && !self.expanded && !running => {
                if guided.picker.move_selection(key, size, appearance) {
                    KeyOutcome::Exit
                } else {
                    KeyOutcome::Keep
                }
            }
            Key::Up | Key::Down => {
                let body = self.check_panel().body;
                let viewport = guided
                    .picker
                    .verification_viewport(size, appearance, self.expanded);
                self.details.scroll(key, viewport, &body);
                KeyOutcome::Redraw
            }
            Key::Character('d' | 'D') if inline && !self.expanded && !running => {
                let viewport = guided.picker.verification_viewport(size, appearance, false);
                if !Details::needs_scroll(viewport, &self.check_panel().body) {
                    return KeyOutcome::Keep;
                }
                self.expanded = true;
                KeyOutcome::Redraw
            }
            Key::Escape if self.expanded && inline && !running => {
                self.expanded = false;
                KeyOutcome::Redraw
            }
            _ => self.handle_key(key, |_| {
                start_worker(Target::Selected(guided.candidate.clone()))
            }),
        }
    }

    fn handle_at(
        &mut self,
        key: &Key,
        size: Size,
        start: impl FnOnce(Target) -> io::Result<Receiver<Completion>>,
    ) -> KeyOutcome {
        if fits(size)
            && self.editor.is_none()
            && let State::Finished(result) = &self.state
        {
            let panel = self.details.panel(size);
            match key {
                Key::Character('I' | 'i') if panel != Panel::Full => {
                    self.details.toggle(size);
                    return KeyOutcome::Redraw;
                }
                Key::Escape if panel == Panel::Full => {
                    self.details.back();
                    return KeyOutcome::Redraw;
                }
                Key::Up | Key::Down if panel == Panel::Hidden => {
                    let lines = wrap_help(&result.summary(&self.root), size.cols - 1).len();
                    let last = lines.saturating_sub(summary_height(size, lines));
                    let first = self.first.min(last);
                    self.first = if *key == Key::Up {
                        first.saturating_sub(1)
                    } else {
                        (first + 1).min(last)
                    };
                    return KeyOutcome::Redraw;
                }
                Key::Up | Key::Down => {
                    self.details.scroll(
                        key,
                        self.details.viewport(size, 2),
                        &result.details(&self.root),
                    );
                    return KeyOutcome::Redraw;
                }
                _ if panel == Panel::Full => return KeyOutcome::Keep,
                _ => {}
            }
        }
        self.handle_key(key, start)
    }

    fn handle_key(
        &mut self,
        key: &Key,
        start: impl FnOnce(Target) -> io::Result<Receiver<Completion>>,
    ) -> KeyOutcome {
        if let Some(editor) = &mut self.editor {
            match key {
                Key::Escape => self.editor = None,
                Key::Enter if editor.text.is_empty() => editor.error = Some("Enter a path"),
                Key::Enter => {
                    let path = PathBuf::from(&editor.text);
                    if path != self.root {
                        self.anchored = None;
                    }
                    self.root = path;
                    self.editor = None;
                    self.state = State::Ready;
                    self.first = 0;
                    self.details.reset_scroll();
                }
                _ => editor.handle_key(key),
            }
            return KeyOutcome::Redraw;
        }
        match key {
            Key::Character('e' | 'E')
                if self.kind.is_none() && !matches!(self.state, State::Running(_)) =>
            {
                self.editor = Some(PathEditor::new(&self.root));
                KeyOutcome::Redraw
            }
            Key::Escape if !matches!(self.state, State::Running(_)) => KeyOutcome::Exit,
            key if matches!(self.state, State::Ready)
                && match self.kind {
                    Some(_) => matches!(key, Key::Character('v' | 'V')),
                    None => *key == Key::Enter,
                } =>
            {
                let target = match &self.anchored {
                    Some(root) => Target::Anchored(Arc::clone(root)),
                    None => Target::Typed(self.root.clone()),
                };
                self.state = match start(target) {
                    Ok(receiver) => State::Running(receiver),
                    Err(error) => State::Finished(Completion::unavailable(&format!(
                        "Could not start the check: {error}"
                    ))),
                };
                self.first = 0;
                self.details.reset_scroll();
                KeyOutcome::Redraw
            }
            Key::Up => {
                self.first = self.first.saturating_sub(1);
                KeyOutcome::Redraw
            }
            Key::Down => {
                self.first = self.first.saturating_add(1);
                KeyOutcome::Redraw
            }
            _ => KeyOutcome::Keep,
        }
    }

    fn poll_completion(&mut self) -> bool {
        let State::Running(receiver) = &self.state else {
            return false;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => {
                Completion::unavailable("The check ended without a result.")
            }
        };
        self.state = State::Finished(result);
        self.first = 0;
        self.details.reset_scroll();
        true
    }

    fn check_panel(&self) -> CheckPanel<'_> {
        let (heading, body, action) = match &self.state {
            State::Ready => {
                let (heading, scope) = match self.kind {
                    Some(VerifyRootKind::Store) => ("Store root", "Check stored objects."),
                    Some(VerifyRootKind::Cache) => (
                        "Cache root",
                        "Check cached objects and the index when available.",
                    ),
                    None => ("Verify root", "Check this local root."),
                };
                (
                    heading,
                    format!(
                        "{}\nRead-only integrity check. {scope}",
                        display_root(&self.root)
                    ),
                    CheckAction::Confirm,
                )
            }
            State::Running(_) => (
                "Checking...",
                display_root(&self.root),
                CheckAction::Running,
            ),
            State::Finished(result) => (
                result.status(),
                result.guided_details(&self.root, self.kind),
                CheckAction::Back,
            ),
        };
        CheckPanel {
            root: &self.root,
            heading,
            body,
            action,
            scroll: &self.details,
            expanded: self.expanded,
        }
    }

    fn frame(&mut self, size: Size, appearance: Appearance) -> String {
        let mut frame = String::from("\x1b[?25l\x1b[H\x1b[2J");
        let width = size.cols.saturating_sub(1);
        let color = matches!(appearance, Appearance::Color(_));
        let (status, keys) = match &self.state {
            State::Ready if width >= 35 => ("Ready", "Enter run  Esc exit  E change path"),
            State::Ready if width >= 27 => ("Ready", "Enter run  Esc exit  E path"),
            State::Ready => ("Ready", "Enter run  E path"),
            State::Running(_) => ("Checking...", "Ctrl-C interrupt"),
            State::Finished(result) => (result.status(), ""),
        };
        let status = if self.editor.is_some() {
            "Change path"
        } else {
            status
        };
        if !fits(size) {
            line(&mut frame, 1, width, status, color);
            if size.rows >= 2 {
                let prompt = if self.editor.is_some() {
                    "Resize to edit"
                } else {
                    "Resize terminal"
                };
                line(&mut frame, 2, width, prompt, false);
                if size.rows >= 3 {
                    let exit = if matches!(self.state, State::Running(_)) {
                        "Ctrl-C interrupt"
                    } else if self.editor.is_some() {
                        "Esc cancel"
                    } else {
                        "Esc exit"
                    };
                    line(&mut frame, 3, width, exit, false);
                }
            }
            return frame;
        }

        if self.editor.is_none()
            && let State::Finished(result) = &self.state
        {
            return self.finished_frame(frame, size, color, result);
        }
        line(&mut frame, 1, width, "Verify", false);
        line(&mut frame, 2, width, status, color);
        if let Some(editor) = &self.editor {
            editor.draw(&mut frame, size, width);
            return frame;
        }
        let body = display_root(&self.root);
        let rows = wrap_help(&body, width);
        let mut height = size.rows - 3;
        if rows.len() > height {
            height -= 1;
            line(&mut frame, size.rows - 1, width, "Up/Down scroll", false);
        }
        self.first = self.first.min(rows.len().saturating_sub(height));
        for (index, (_, text)) in rows.iter().skip(self.first).take(height).enumerate() {
            line(&mut frame, index + 3, width, text, false);
        }
        line(&mut frame, size.rows, width, keys, false);
        frame
    }

    fn finished_frame(
        &self,
        mut frame: String,
        size: Size,
        color: bool,
        result: &Completion,
    ) -> String {
        let width = size.cols - 1;
        let panel = self.details.panel(size);
        let mut scrollable = false;
        if panel != Panel::Hidden {
            scrollable = self
                .details
                .draw(
                    &mut frame,
                    self.details.viewport(size, 2),
                    if panel == Panel::Full {
                        "Verify details"
                    } else {
                        "Details"
                    },
                    &result.details(&self.root),
                    color,
                )
                .scrollable;
        }
        if panel == Panel::Full {
            line(
                &mut frame,
                size.rows,
                width,
                details::back_hint(scrollable, width),
                false,
            );
            return frame;
        }
        let summary_width = if panel == Panel::Side {
            Details::side_column(size) - 3
        } else {
            width
        };
        line(&mut frame, 1, summary_width, "Verify", false);
        line(&mut frame, 2, summary_width, result.status(), color);
        let summary = result.summary(&self.root);
        let rows = wrap_help(&summary, summary_width);
        let height = if panel == Panel::Hidden {
            summary_height(size, rows.len())
        } else {
            size.rows - 3
        };
        if panel == Panel::Hidden && rows.len() > height {
            line(
                &mut frame,
                size.rows - 1,
                summary_width,
                "Up/Down scroll",
                false,
            );
        }
        let first = if panel == Panel::Side {
            0
        } else {
            self.first.min(rows.len().saturating_sub(height))
        };
        for (index, (_, text)) in rows.iter().skip(first).take(height).enumerate() {
            line(&mut frame, index + 3, summary_width, text, false);
        }
        let hint = self.details.hint(size);
        let footer = if scrollable {
            format!("{hint}  Up/Down scroll  E change path  Esc exit")
        } else if width >= 40 {
            format!("{hint}  E change path  Esc exit")
        } else if width >= 28 {
            format!("{hint}  E path  Esc exit")
        } else {
            format!("{hint}  E path")
        };
        line(&mut frame, size.rows, width, &footer, false);
        frame
    }
}

pub(super) struct PathEditor {
    pub(super) text: String,
    cursor: usize,
    pub(super) error: Option<&'static str>,
}

impl PathEditor {
    pub(super) fn new(root: &std::path::Path) -> Self {
        let source = root
            .to_str()
            .filter(|path| path.len() <= PATH_LIMIT && !path.chars().any(char::is_control));
        let text = source.unwrap_or_default().to_owned();
        let cursor = text.len();
        let error = source.is_none().then_some("Enter a replacement path");
        Self {
            text,
            cursor,
            error,
        }
    }

    pub(super) fn handle_key(&mut self, key: &Key) {
        self.error = None;
        match key {
            Key::Character(ch) => self.insert(ch.encode_utf8(&mut [0; 4])),
            Key::Paste {
                path: Some(path), ..
            } => self.insert(path),
            Key::Paste { path: None, .. } => self.error = Some("Cannot paste this path"),
            Key::Clear => {
                self.text.clear();
                self.cursor = 0;
            }
            Key::Left => self.cursor = self.before_cursor(),
            Key::Right => {
                let next = self
                    .text
                    .get(self.cursor..)
                    .and_then(|tail| tail.chars().next());
                self.cursor += next.map_or(0, char::len_utf8);
            }
            Key::Backspace => {
                let before = self.before_cursor();
                self.text.replace_range(before..self.cursor, "");
                self.cursor = before;
            }
            _ => {}
        }
    }

    fn before_cursor(&self) -> usize {
        self.text
            .get(..self.cursor)
            .and_then(|head| head.char_indices().next_back())
            .map_or(0, |(index, _)| index)
    }

    fn insert(&mut self, value: &str) {
        if self.text.len() + value.len() > PATH_LIMIT {
            self.error = Some("Path is too long");
        } else {
            self.text.insert_str(self.cursor, value);
            self.cursor += value.len();
        }
    }

    pub(super) fn draw(&self, frame: &mut String, size: Size, width: usize) {
        const LABEL: &str = "Path: ";
        // The renderer displays every non-ASCII byte as ASCII escapes.
        // Scroll by whole source characters so an escape is never cut at the left edge.
        let room = width.saturating_sub(LABEL.len() + 1);
        let mut first = self.cursor;
        let mut cursor = 0;
        for (index, ch) in self
            .text
            .get(..self.cursor)
            .unwrap_or_default()
            .char_indices()
            .rev()
        {
            let columns = escape_bytes(ch.encode_utf8(&mut [0; 4]).bytes()).len();
            if cursor + columns > room {
                break;
            }
            cursor += columns;
            first = index;
        }
        let visible = escape_bytes(self.text.get(first..).unwrap_or_default().bytes());
        line(frame, 3, width, &format!("{LABEL}{visible}"), false);
        let hint = self.error.unwrap_or(if width >= 30 {
            "Type or paste a store or cache path"
        } else {
            "Ctrl-U clear"
        });
        line(frame, 4, width, hint, false);
        let keys = if width >= 39 {
            "Enter select  Ctrl-U clear  Esc cancel"
        } else {
            "Enter set  Esc back"
        };
        line(frame, size.rows, width, keys, false);
        let _ = write!(frame, "\x1b[3;{}H\x1b[?25h", LABEL.len() + cursor + 1);
    }
}

struct Completion {
    // `gran verify`'s exit status: 0 no findings, 1 findings, 2 cannot
    // inspect.
    status: u8,
    kind: Option<VerifyRootKind>,
    finding_count: usize,
    // The first finding lines, escaped, as `gran verify` prints them.
    sample: Vec<String>,
    diagnostic: String,
}

impl Completion {
    fn unavailable(diagnostic: &str) -> Self {
        Self::unavailable_escaped(escape_bytes(diagnostic.bytes()))
    }

    fn unavailable_escaped(diagnostic: String) -> Self {
        Self {
            status: 2,
            kind: None,
            finding_count: 0,
            sample: Vec::new(),
            diagnostic,
        }
    }

    fn status(&self) -> &'static str {
        match self.status {
            0 => "No findings",
            1 => "Findings",
            _ => "Cannot inspect",
        }
    }

    fn summary(&self, root: &std::path::Path) -> String {
        let mut body = display_root(root);
        if self.status == 2 {
            if !self.diagnostic.is_empty() {
                let _ = write!(body, "\n{}", self.diagnostic);
            }
        } else {
            let _ = write!(body, "\nFindings: {}", self.finding_count);
        }
        body
    }

    fn details(&self, root: &std::path::Path) -> String {
        let mut body = display_root(root);
        self.append_details(&mut body);
        body
    }

    fn guided_details(&self, root: &Path, selected: Option<VerifyRootKind>) -> String {
        let mut body = display_root(root);
        if let Some(kind) = self.kind.filter(|kind| Some(*kind) != selected) {
            let label = match kind {
                VerifyRootKind::Store => "Store",
                VerifyRootKind::Cache => "Cache",
            };
            let _ = write!(body, "\nKind: {label}");
        }
        self.append_details(&mut body);
        body
    }

    fn append_details(&self, body: &mut String) {
        if self.status == 2 {
            if !self.diagnostic.is_empty() {
                let _ = write!(body, "\n{}", self.diagnostic);
            }
            return;
        }
        let _ = write!(body, "\nFindings: {}", self.finding_count);
        for finding in &self.sample {
            let _ = write!(body, "\n{finding}");
        }
        if self.finding_count > 0 {
            body.push_str("\nDetails: gran verify [--] PATH");
        }
        if !self.diagnostic.is_empty() {
            let _ = write!(body, "\n\nDiagnostics\n{}", self.diagnostic);
        }
    }
}

fn display_root(root: &std::path::Path) -> String {
    format!(
        "Root: {}",
        escape_bytes(root.as_os_str().as_encoded_bytes().iter().copied())
    )
}

fn start_worker(target: Target) -> io::Result<Receiver<Completion>> {
    let (sender, receiver) = mpsc::channel();
    // Leaving the console must not wait for filesystem I/O to finish.
    drop(
        std::thread::Builder::new()
            .name("gran-verify".into())
            .spawn(move || {
                let root = match target {
                    Target::Anchored(root) => root,
                    Target::Typed(path) => match anchor(&path) {
                        Ok(root) => Arc::new(root),
                        Err(error) => {
                            let _ = sender.send(Completion::unavailable_escaped(format!(
                                "Cannot open {}: {}",
                                escaped_path(&path),
                                escape_bytes(error.to_string().bytes()),
                            )));
                            return;
                        }
                    },
                    Target::Selected(candidate) => match candidate.checked_root() {
                        Ok(root) => root,
                        Err(error) => {
                            let _ = sender.send(Completion::unavailable(&error));
                            return;
                        }
                    },
                };
                let _ = sender.send(check(&root));
            })?,
    );
    Ok(receiver)
}

/// `gran verify`'s check of the anchored `root`, its output kept for the
/// view: the finding lines counted and the first few kept, the diagnostics'
/// tail kept.
fn check(root: &VerifyRoot) -> Completion {
    let mut findings = Findings::default();
    let mut diagnostic = Diagnostic::default();
    let (status, kind) = root.verify(&mut findings, &mut diagnostic);
    findings.finish();
    Completion {
        status,
        kind,
        finding_count: findings.count,
        sample: findings.sample,
        diagnostic: diagnostic.escaped(),
    }
}

/// The finding lines `gran verify` would print on stdout: each is counted,
/// and the first [`SAMPLE_LIMIT`] are kept, escaped and cut to
/// [`super::PATH_LIMIT`] bytes.
#[derive(Default)]
struct Findings {
    count: usize,
    sample: Vec<String>,
    line: Vec<u8>,
}

impl Findings {
    fn end_line(&mut self) {
        self.count += 1;
        if self.sample.len() < SAMPLE_LIMIT {
            self.sample.push(escape_bytes(self.line.drain(..)));
        }
        self.line.clear();
    }

    /// Count a last line that had no newline.
    fn finish(&mut self) {
        if !self.line.is_empty() {
            self.end_line();
        }
    }
}

impl io::Write for Findings {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for &byte in buf {
            if byte == b'\n' {
                self.end_line();
            } else if self.sample.len() < SAMPLE_LIMIT && self.line.len() < super::PATH_LIMIT {
                self.line.push(byte);
            } else if self.line.is_empty() {
                // Past the sample a line is only counted: keep one byte so
                // `finish` still counts an unterminated last line.
                self.line.push(byte);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Keep the end of the diagnostic stream so a walk refusal remains visible
// even if earlier warnings filled the buffer.
#[derive(Default)]
struct Diagnostic {
    bytes: VecDeque<u8>,
    truncated: bool,
}

impl Diagnostic {
    fn escaped(mut self) -> String {
        if self.bytes.back() == Some(&b'\n') {
            self.bytes.pop_back();
        }
        let mut text = escape_bytes(self.bytes);
        if self.truncated {
            text.insert_str(0, "... ");
        }
        text
    }
}

impl io::Write for Diagnostic {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let skip = buf.len().saturating_sub(DIAGNOSTIC_LIMIT);
        let excess =
            (self.bytes.len() + buf.len().min(DIAGNOSTIC_LIMIT)).saturating_sub(DIAGNOSTIC_LIMIT);
        self.truncated |= skip > 0 || excess > 0;
        self.bytes.drain(..excess);
        self.bytes.extend(buf.iter().skip(skip));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn escape_bytes(bytes: impl IntoIterator<Item = u8>) -> String {
    let mut escaped = String::new();
    for byte in bytes {
        match byte {
            b'\\' => escaped.push_str("\\\\"),
            b' '..=b'~' => escaped.push(char::from(byte)),
            _ => {
                let _ = write!(escaped, "\\x{byte:02X}");
            }
        }
    }
    escaped
}

#[cfg(test)]
mod tests;
