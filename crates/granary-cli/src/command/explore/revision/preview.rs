// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Plan and render one preview of a regular file in the opened revision.

use std::fmt::Write as _;

use granary_client::{BrowseError, Preview, PreviewPlan};
use granary_core::manifest::Name;

use super::super::{anchored_row, escape_bytes, push_escaped_byte, scroll_step, tty::Drawn};
use super::{
    EscapeAction, Frame, Key, Size, escape_footer, line,
    reader::{Opened, Reading},
    render_error, render_revision,
};

const IMMEDIATE_TRANSFER_BYTES: u64 = 4 * 1024 * 1024;
const FIRST_CONTENT_ROW: usize = 10;

pub(super) struct View {
    name: String,
    plan: Option<PreviewPlan>,
    state: State,
    anchor: usize,
}

enum State {
    Planned { path: Vec<Name>, shown: bool },
    Starting(Vec<Name>),
    Reading(Reading),
    Content(Content),
    Failed(String),
}

impl View {
    pub(super) fn new(path: Vec<Name>, opened: &Opened) -> Self {
        let name = path.last().map_or_else(String::new, |name| {
            escape_bytes(name.as_bytes().iter().copied())
        });
        let plan = opened.reader().map_err(str::to_owned).and_then(|reader| {
            reader
                .plan_preview(&path)
                .map_err(|error| error.to_string())
        });
        let (plan, state) = match plan {
            Ok(plan) => (Some(plan), State::Planned { path, shown: false }),
            Err(error) => (None, State::Failed(error)),
        };
        Self {
            name,
            plan,
            state,
            anchor: 0,
        }
    }

    pub(super) fn fits(size: Size) -> bool {
        size.rows > FIRST_CONTENT_ROW
    }

    fn requires_confirmation(&self) -> bool {
        self.plan
            .is_some_and(|plan| plan.transfer_bytes > IMMEDIATE_TRANSFER_BYTES)
    }

    pub(super) fn hide_plan(&mut self) {
        if let State::Planned { shown, .. } = &mut self.state {
            *shown = false;
        }
    }

    fn authorize(&mut self) {
        if let State::Planned { path, .. } = &mut self.state {
            self.state = State::Starting(std::mem::take(path));
        }
    }

    /// Enable actions for a committed frame. Return whether to redraw immediately.
    pub(super) fn frame_drawn(&mut self, drawn: &Drawn, opened: &mut Opened) -> bool {
        match (&mut self.state, drawn) {
            (State::Starting(path), Drawn::Ready) => {
                // Commit the Cancel footer and drain queued input before dispatch.
                self.state = match opened.start(std::mem::take(path)) {
                    Ok(reading) => State::Reading(reading),
                    Err(error) => State::Failed(error.to_owned()),
                };
                matches!(self.state, State::Failed(_))
            }
            (State::Planned { shown, .. }, Drawn::Ready) => {
                *shown = true;
                if self.requires_confirmation() {
                    return false;
                }
                self.authorize();
                true
            }
            _ => false,
        }
    }

    pub(super) fn key(&mut self, key: &Key, size: Size) {
        match (&self.state, key) {
            (State::Planned { shown: true, .. }, Key::Enter) => self.authorize(),
            (State::Content(content), _) => {
                let width = size.cols.saturating_sub(1);
                let Viewport {
                    rows,
                    height,
                    first,
                    last,
                } = content.viewport(size, width, self.anchor);
                let next = match key {
                    Key::Left if first > 0 => Some(first.saturating_sub(height)),
                    Key::Right if first < last => Some(first.saturating_add(height).min(last)),
                    _ => scroll_step(key, first, last),
                };
                if let Some((offset, _)) = next.and_then(|next| rows.get(next)) {
                    self.anchor = *offset;
                }
            }
            _ => {}
        }
    }

    /// Request cancellation of an in-flight preview and report whether it was new.
    pub(super) fn cancel(&self) -> bool {
        if let State::Reading(reading) = &self.state
            && !reading.cancelled()
        {
            reading.cancel();
            return true;
        }
        false
    }

    pub(super) fn waiting(&self) -> bool {
        matches!(self.state, State::Reading(_))
    }

    pub(super) fn before_dispatch(&self) -> bool {
        matches!(self.state, State::Planned { .. } | State::Starting(_))
    }

    pub(super) fn take_reply(&self, opened: &mut Opened) -> Option<Result<Preview, BrowseError>> {
        match &self.state {
            State::Reading(reading) => reading.take_reply(opened),
            _ => None,
        }
    }

    /// Return whether to keep the preview after applying the reply.
    pub(super) fn apply_reply(&mut self, result: Result<Preview, BrowseError>) -> bool {
        if matches!(&self.state, State::Reading(reading) if reading.cancelled()) {
            return false;
        }
        self.state = match result {
            Err(BrowseError::Cancelled) => return false,
            Err(error) => State::Failed(error.to_string()),
            Ok(preview) => State::Content(Content::new(preview)),
        };
        true
    }

    pub(super) fn escape_action(&self) -> EscapeAction {
        match &self.state {
            State::Reading(reading) if reading.cancelled() => EscapeAction::Status,
            State::Starting(_) | State::Reading(_) => EscapeAction::Cancel,
            _ => EscapeAction::Back,
        }
    }

    fn footer_hints(&self) -> &'static str {
        match &self.state {
            State::Planned { .. } if self.requires_confirmation() => "Enter Download  ",
            State::Content(_) => "Arrows Scroll/Page  ",
            _ => "",
        }
    }

    pub(super) fn render(&self, frame: &mut Frame, size: Size, width: usize, opened: &Opened) {
        let structure = if matches!(self.state, State::Content(_)) {
            "Structure checked. Preview bytes checked."
        } else {
            "Structure checked."
        };
        render_revision(frame, width, &opened.info, structure);
        line(frame, 7, width, &format!("File  {}", self.name), false);
        if let Some(plan) = self.plan {
            let unit = if plan.grains == 1 { "grain" } else { "grains" };
            line(
                frame,
                8,
                width,
                &format!(
                    "Download: {} B in {} {unit}",
                    plan.transfer_bytes, plan.grains
                ),
                false,
            );
        }
        match &self.state {
            State::Planned { .. } => {
                if let Some(plan) = self.plan {
                    line(
                        frame,
                        9,
                        width,
                        &format!("Preview: {} of {} B", plan.shown_bytes, plan.file_size),
                        false,
                    );
                }
            }
            State::Starting(_) | State::Reading(_) => {
                let status = if self.escape_action() == EscapeAction::Status {
                    "Cancelling preview..."
                } else {
                    "Downloading preview..."
                };
                line(frame, 9, width, status, false);
            }
            State::Failed(error) => {
                line(frame, 9, width, "Preview failed", false);
                render_error(frame, size, width, FIRST_CONTENT_ROW, error);
            }
            State::Content(content) => content.render(frame, size, width, self.anchor),
        }
        escape_footer(
            frame,
            size.rows,
            width,
            self.footer_hints(),
            self.escape_action(),
        );
    }
}

struct Content {
    display: String,
    // Each text byte's start in the escaped display. Hex uses three cells per byte.
    text_offsets: Option<Vec<usize>>,
    shown: usize,
    file_size: u64,
}

struct Viewport<'a> {
    rows: Vec<(usize, &'a str)>,
    height: usize,
    first: usize,
    last: usize,
}

impl Content {
    fn new(preview: Preview) -> Self {
        let bytes = preview.bytes;
        // The prefix limit can split a UTF-8 character. All text bytes,
        // including any incomplete character, pass through the byte escaper.
        let truncated = (bytes.len() as u64) < preview.file_size;
        let binary = bytes.contains(&0)
            || std::str::from_utf8(&bytes)
                .is_err_and(|error| !truncated || error.error_len().is_some());
        let mut display = String::new();
        let text_offsets = if binary {
            for byte in &bytes {
                let _ = write!(display, "{byte:02x} ");
            }
            None
        } else {
            let mut offsets = Vec::with_capacity(bytes.len());
            for &byte in &bytes {
                offsets.push(display.len());
                push_escaped_byte(&mut display, byte);
                if byte == b'\n' {
                    display.push('\n');
                }
            }
            Some(offsets)
        };
        Self {
            display,
            text_offsets,
            shown: bytes.len(),
            file_size: preview.file_size,
        }
    }

    fn rows(&self, width: usize) -> impl Iterator<Item = (usize, &str)> {
        let width = if self.text_offsets.is_none() {
            width - width % 3
        } else {
            width
        }
        .max(1);
        self.display
            .split_inclusive('\n')
            .scan(0usize, |start, line| {
                let row_start = *start;
                *start = start.saturating_add(line.len());
                Some((row_start, line.strip_suffix('\n').unwrap_or(line)))
            })
            .flat_map(move |(start, line)| {
                line.as_bytes()
                    .chunks(width)
                    .enumerate()
                    .filter_map(move |(index, cells)| {
                        let display_offset = start.saturating_add(index.saturating_mul(width));
                        let source_offset =
                            self.text_offsets
                                .as_ref()
                                .map_or(display_offset / 3, |offsets| {
                                    offsets
                                        .partition_point(|offset| *offset <= display_offset)
                                        .saturating_sub(1)
                                });
                        Some((source_offset, std::str::from_utf8(cells).ok()?))
                    })
            })
    }

    fn viewport(&self, size: Size, width: usize, anchor: usize) -> Viewport<'_> {
        let height = size.rows.saturating_sub(FIRST_CONTENT_ROW);
        let rows: Vec<_> = self.rows(width).collect();
        let last = rows.len().saturating_sub(height);
        let first = anchored_row(&rows, anchor, last);
        Viewport {
            rows,
            height,
            first,
            last,
        }
    }

    fn render(&self, frame: &mut Frame, size: Size, width: usize, anchor: usize) {
        let label = if self.text_offsets.is_some() {
            "Text"
        } else {
            "Binary"
        };
        let status = format!("{label} preview: {} of {} B", self.shown, self.file_size);
        line(frame, 9, width, &status, false);
        let Viewport {
            rows,
            height,
            first,
            ..
        } = self.viewport(size, width, anchor);
        for (index, (_, row)) in rows.into_iter().skip(first).take(height).enumerate() {
            line(frame, FIRST_CONTENT_ROW + index, width, row, false);
        }
    }
}

#[cfg(test)]
mod tests;
