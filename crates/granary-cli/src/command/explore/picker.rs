// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use granary_client::{VerifyChild, VerifyChildMetadata, VerifyRoot, VerifyRootKind};

use super::details::{Details, Panel};
use super::verify::{self, PathEditor};
use super::{Appearance, Event, Key, Size, tty, visible_first};

mod presentation;
use presentation::Layout;

const ENTRY_LIMIT: usize = 256;

/// Open a path without following a symlink at its final component.
#[expect(
    clippy::disallowed_methods,
    reason = "resolves a path ending in `..` once before the no-follow open; a check compares the reopened directory's identity with the pin"
)]
fn open_root(path: &Path) -> io::Result<VerifyRoot> {
    let path = verify::final_component(path);
    if matches!(path.components().next_back(), Some(Component::ParentDir)) {
        VerifyRoot::open(&fs::canonicalize(&path)?)
    } else {
        VerifyRoot::open(&path)
    }
}

#[derive(Clone)]
pub(super) struct Candidate {
    pub(super) path: PathBuf,
    pub(super) kind: VerifyRootKind,
    root: Arc<VerifyRoot>,
}

impl Candidate {
    pub(super) fn new(path: PathBuf, kind: VerifyRootKind, root: Arc<VerifyRoot>) -> Self {
        Self { path, kind, root }
    }

    /// Check that the display path still opens to the selected directory,
    /// then return the selection's original descriptor for verification.
    pub(super) fn checked_root(&self) -> Result<Arc<VerifyRoot>, String> {
        let reopened = open_root(&self.path).and_then(|root| root.identity());
        let selected = self.root.identity().map_err(|error| error.to_string())?;
        if reopened.map_err(|error| error.to_string())? != selected {
            return Err(
                "The selected folder was replaced. Go back and select it again; the replacement was not checked."
                    .into(),
            );
        }
        Ok(Arc::clone(&self.root))
    }
}

struct Listing {
    root: Arc<VerifyRoot>,
    entries: Vec<VerifyChild>,
    capped: bool,
}

enum Row<'a> {
    Parent,
    Current,
    Entry(&'a VerifyChild),
}

enum Highlight {
    Parent,
    Entry(OsString),
}

impl Listing {
    fn current_index(&self) -> usize {
        usize::from(self.root.path().parent().is_some())
    }

    fn rows(&self) -> impl Iterator<Item = Row<'_>> {
        (self.current_index() != 0)
            .then_some(Row::Parent)
            .into_iter()
            .chain(std::iter::once(Row::Current))
            .chain(self.entries.iter().map(Row::Entry))
    }

    fn selection_for(&self, highlight: Option<Highlight>) -> usize {
        let current = self.current_index();
        match highlight {
            Some(Highlight::Parent) if current != 0 => 0,
            Some(Highlight::Entry(name)) => self
                .entries
                .iter()
                .position(|entry| entry.name == name)
                .map_or(current, |index| current + 1 + index),
            _ => current,
        }
    }
}

fn list(root: Arc<VerifyRoot>) -> io::Result<Listing> {
    let children = root.children(ENTRY_LIMIT)?;
    let mut entries = children.entries;
    entries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(Listing {
        root,
        entries,
        capped: children.capped,
    })
}

enum Request {
    Initial,
    List {
        root: Arc<VerifyRoot>,
        highlight: Option<Highlight>,
    },
    Ascend(Arc<VerifyRoot>),
    Open {
        target: Target,
        action: Action,
    },
}

enum Action {
    Browse,
    Choose { browse: bool },
}

enum Target {
    Path {
        path: PathBuf,
        relative_to: Option<Arc<VerifyRoot>>,
    },
    Held(Arc<VerifyRoot>),
    Child {
        folder: Arc<VerifyRoot>,
        name: OsString,
        expected: Option<(u64, u64)>,
    },
}

impl Target {
    fn child(listing: &Listing, entry: &VerifyChild) -> Self {
        let expected = match entry.metadata {
            Ok(VerifyChildMetadata::Directory { identity }) => Some(identity),
            _ => None,
        };
        Self::Child {
            folder: Arc::clone(&listing.root),
            name: entry.name.clone(),
            expected,
        }
    }

    fn open(self) -> Result<(Arc<VerifyRoot>, PathBuf), String> {
        let root = match self {
            Self::Path { path, relative_to } => {
                if let Some(folder) = relative_to {
                    let same_folder = open_root(folder.path())
                        .and_then(|label| Ok(label.identity()? == folder.identity()?));
                    if !matches!(same_folder, Ok(true)) {
                        return Err("This folder's path changed. Type a full path.".into());
                    }
                }
                let root = open_root(&path).map_err(|error| error.to_string())?;
                return Ok((Arc::new(root), path));
            }
            Self::Held(root) => root,
            Self::Child {
                folder,
                name,
                expected,
            } => {
                let child = folder.open_child(&name).map_err(|error| {
                    if expected.is_none()
                        && matches!(error.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP))
                    {
                        "Choose a directory. Links are shown for reference.".into()
                    } else {
                        error.to_string()
                    }
                })?;
                // The open selects the name's current directory. The row's
                // identity can flag a mismatch but cannot detect inode reuse.
                let id = child.identity().map_err(|error| error.to_string())?;
                if Some(id) != expected {
                    return Err("This entry changed. Refresh and select it again.".into());
                }
                Arc::new(child)
            }
        };
        let path = root.path().to_owned();
        Ok((root, path))
    }
}

enum Reply {
    Listed(Listing, Option<Highlight>),
    Selected(Candidate),
}

fn perform(request: Request) -> Result<Reply, String> {
    let listing = |root, highlight| {
        list(root)
            .map(|listing| Reply::Listed(listing, highlight))
            .map_err(|error| error.to_string())
    };
    match request {
        Request::Initial => {
            let root = std::env::current_dir()
                .and_then(|path| VerifyRoot::open(&path))
                .map_err(|error| error.to_string())?;
            listing(Arc::new(root), None)
        }
        Request::List { root, highlight } => listing(root, highlight),
        Request::Ascend(root) => {
            let parent = root.open_parent().map_err(|error| error.to_string())?;
            let id = |root: &VerifyRoot| root.identity().map_err(|error| error.to_string());
            if id(&root)? == id(&parent)? {
                return Err("At filesystem root.".into());
            }
            let highlight = root
                .path()
                .file_name()
                .map(|name| Highlight::Entry(name.into()));
            listing(Arc::new(parent), highlight)
        }
        Request::Open { target, action } => {
            let (root, path) = target.open()?;
            match action {
                Action::Browse => listing(root, None),
                Action::Choose { browse } => match root.kind()? {
                    Some(kind) => Ok(Reply::Selected(Candidate::new(path, kind, root))),
                    None if browse => listing(root, None),
                    None => Err("Choose a Granary store or cache folder.".into()),
                },
            }
        }
    }
}

enum Update {
    Pending,
    Changed,
    Selected(Candidate),
}

#[derive(Default)]
pub(super) struct Picker {
    listing: Option<Listing>,
    selection: usize,
    first: usize,
    pending: Option<Receiver<Result<Reply, String>>>,
    discard: bool,
    notice: Option<String>,
    editor: Option<PathEditor>,
    help: bool,
    details: Details,
    expanded: bool,
}

impl Picker {
    fn request(&mut self, request: Request) {
        if self.pending.is_some() {
            return;
        }
        self.notice = None;
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("gran-verify-picker".into())
            .spawn(move || {
                let _ = sender.send(perform(request));
            }) {
            Ok(_) => self.pending = Some(receiver),
            Err(error) => self.notice = Some(error.to_string()),
        }
    }

    fn poll(&mut self) -> Update {
        let Some(pending) = &self.pending else {
            return Update::Pending;
        };
        let reply = match pending.try_recv() {
            Ok(reply) => reply,
            Err(TryRecvError::Empty) => return Update::Pending,
            Err(TryRecvError::Disconnected) => Err("The folder read ended early.".into()),
        };
        self.pending = None;
        if std::mem::take(&mut self.discard) {
            return Update::Changed;
        }
        match reply {
            Ok(Reply::Listed(listing, highlight)) => {
                self.selection = listing.selection_for(highlight);
                self.first = 0;
                self.details.reset_scroll();
                self.listing = Some(listing);
            }
            Ok(Reply::Selected(candidate)) => return Update::Selected(candidate),
            Err(message) => self.notice = Some(message),
        }
        Update::Changed
    }

    fn selected_row(&self) -> Option<(&Listing, Row<'_>)> {
        let listing = self.listing.as_ref()?;
        Some((listing, listing.rows().nth(self.selection)?))
    }

    fn choose(&mut self, browse: bool) {
        let Some((listing, row)) = self.selected_row() else {
            return;
        };
        let (target, action) = match row {
            Row::Parent => return self.ascend(),
            Row::Current if browse => return,
            Row::Current => (
                Target::Held(Arc::clone(&listing.root)),
                Action::Choose { browse: false },
            ),
            Row::Entry(entry) => (
                Target::child(listing, entry),
                if browse {
                    Action::Browse
                } else {
                    Action::Choose { browse: true }
                },
            ),
        };
        self.request(Request::Open { target, action });
    }

    fn ascend(&mut self) {
        let Some(listing) = &self.listing else {
            return;
        };
        if listing.current_index() == 0 {
            self.notice = Some("At filesystem root.".into());
        } else {
            self.request(Request::Ascend(Arc::clone(&listing.root)));
        }
    }

    fn entered_path(&mut self, entered: PathBuf) {
        let (target, browse) = match &self.listing {
            None => (
                Target::Path {
                    path: entered,
                    relative_to: None,
                },
                true,
            ),
            Some(listing) => {
                let folder = listing.root.path();
                let path = folder.join(&entered);
                if entered == Path::new(".") || path == folder {
                    (Target::Held(Arc::clone(&listing.root)), false)
                } else if entered
                    .components()
                    .filter(|part| *part != Component::CurDir)
                    .eq([Component::ParentDir])
                {
                    return self.ascend();
                } else if let Some(entry) = listing.entries.iter().find(|entry| {
                    path.parent() == Some(folder) && path.file_name() == Some(&entry.name)
                }) {
                    (Target::child(listing, entry), true)
                } else {
                    (
                        Target::Path {
                            path,
                            relative_to: entered.is_relative().then(|| Arc::clone(&listing.root)),
                        },
                        true,
                    )
                }
            }
        };
        self.request(Request::Open {
            target,
            action: Action::Choose { browse },
        });
    }

    fn key(&mut self, key: &Key, size: Size, appearance: Appearance) -> bool {
        let size = Layout::canvas(size);
        if size.is_small() && *key != Key::Escape {
            return false;
        }
        if let Some(editor) = &mut self.editor {
            match key {
                Key::Escape => self.editor = None,
                Key::Enter if editor.text.is_empty() => editor.error = Some("Enter a path"),
                Key::Enter => {
                    let entered = PathBuf::from(std::mem::take(&mut editor.text));
                    self.editor = None;
                    self.entered_path(entered);
                }
                _ => editor.handle_key(key),
            }
            return false;
        }
        if self.help {
            self.help = *key != Key::Escape;
            return false;
        }
        if self.pending.is_none() && self.full_details(size) {
            match key {
                Key::Escape => {
                    self.expanded = false;
                    if self.details.panel(size) == Panel::Full {
                        self.details.back();
                    }
                }
                Key::Character('?') => self.help = true,
                Key::Up | Key::Down => {
                    if let Some(body) = self.selection_details() {
                        self.details
                            .scroll(key, Details::full_viewport(size), &body);
                    }
                }
                _ => {}
            }
            return false;
        }
        if *key == Key::Escape {
            self.discard = self.pending.is_some();
            return true;
        }
        if self.pending.is_some() {
            return false;
        }
        match key {
            Key::Character('?') => self.help = true,
            Key::Up | Key::Down => {
                self.move_selection(key, size, appearance);
            }
            Key::Character('D' | 'd') if self.details.panel(size) == Panel::Side => {
                let row = Layout::new(size, appearance, self.notice_rows(size).len()).pane_row();
                let viewport = self.details.viewport(size, row);
                self.expanded = self
                    .selection_details()
                    .is_some_and(|body| Details::needs_scroll(viewport, &body));
            }
            Key::Character('I' | 'i') if self.listing.is_some() => self.details.toggle(size),
            Key::Enter => self.choose(false),
            Key::Right => self.choose(true),
            Key::Left | Key::Backspace => self.ascend(),
            Key::Character('e' | 'E') if self.pending.is_none() => {
                let root = self
                    .listing
                    .as_ref()
                    .map_or(Path::new(""), |listing| listing.root.path());
                self.editor = Some(PathEditor::new(root));
            }
            Key::Character('r' | 'R') => {
                if let Some(listing) = &self.listing {
                    self.request(Request::List {
                        root: Arc::clone(&listing.root),
                        highlight: self.selected_row().and_then(|(_, row)| match row {
                            Row::Parent => Some(Highlight::Parent),
                            Row::Current => None,
                            Row::Entry(entry) => Some(Highlight::Entry(entry.name.clone())),
                        }),
                    });
                } else {
                    self.request(Request::Initial);
                }
            }
            _ => {}
        }
        false
    }

    fn full_details(&self, size: Size) -> bool {
        self.expanded || self.details.panel(size) == Panel::Full
    }

    pub(super) fn move_selection(&mut self, key: &Key, size: Size, appearance: Appearance) -> bool {
        let Some(listing) = &self.listing else {
            return false;
        };
        let height = Layout::new(Layout::canvas(size), appearance, 1).list_height();
        let first = visible_first(self.first, self.selection, height);
        let previous = self.selection;
        self.selection = if *key == Key::Up {
            self.selection.saturating_sub(1)
        } else {
            (self.selection + 1).min(listing.current_index() + listing.entries.len())
        };
        self.first = visible_first(first, self.selection, height);
        let moved = self.selection != previous;
        if moved {
            self.details.reset_scroll();
        }
        self.notice = None;
        moved
    }

    fn needs_initial_listing(&self) -> bool {
        self.listing.is_none() && self.pending.is_none() && self.notice.is_none()
    }

    pub(super) fn drive(
        &mut self,
        session: &mut tty::Session<'_>,
        appearance: Appearance,
    ) -> io::Result<Option<ExitCode>> {
        let mut size = session.size()?;
        let mut redraw = true;
        loop {
            match self.poll() {
                Update::Pending => {}
                Update::Changed => redraw = true,
                Update::Selected(candidate) => {
                    if let Some(code) =
                        verify::drive_candidate(session, appearance, self, &candidate)?
                    {
                        return Ok(Some(code));
                    }
                    size = session.size()?;
                    redraw = true;
                }
            }
            if self.needs_initial_listing() {
                self.request(Request::Initial);
                redraw = true;
            }
            if redraw && !size.is_zero() {
                session.draw(self.frame(size, appearance), appearance)?;
            }
            let event = session.event(self.pending.is_some())?;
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
                Event::Key(key) => {
                    if self.key(&key, size, appearance) {
                        return Ok(None);
                    }
                    true
                }
                Event::Idle => false,
            }
        }
    }
}

#[cfg(test)]
mod tests;
