// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fmt::Write as _;

use granary_client::{VerifyChild, VerifyChildMetadata};

use super::{Listing, Picker, Row};
use crate::command::explore::details::{self, Details, Panel, Viewport};
use crate::command::explore::verify::{self, CheckAction, CheckPanel, escape_bytes};
use crate::command::explore::{
    Appearance, Size, brand_height, draw_brand, line, styled_line_at, visible_first, wrap_help,
};

const MAX_COLUMNS: usize = 120;

pub(super) struct Layout {
    size: Size,
    title: usize,
    status_end: usize,
    headings: Option<usize>,
    first: usize,
}

impl Layout {
    pub(super) fn canvas(size: Size) -> Size {
        Size {
            cols: size.cols.min(MAX_COLUMNS),
            rows: size.rows,
        }
    }

    pub(super) fn new(size: Size, appearance: Appearance, status_rows: usize) -> Self {
        let title = brand_height(size, appearance) + 1;
        // Keep a row for the selection and one for the keys.
        let extra = status_rows
            .saturating_sub(1)
            .min(size.rows.saturating_sub(title + 4));
        let status_end = title + 2 + extra;
        let headings = (size.rows >= status_end + 6).then_some(status_end + 2);
        let first = headings.map_or(status_end + 1, |row| row + 1);
        Self {
            size,
            title,
            status_end,
            headings,
            first,
        }
    }

    pub(super) fn list_height(&self) -> usize {
        self.size.rows - self.first
    }

    pub(super) fn pane_row(&self) -> usize {
        self.headings.unwrap_or(self.first)
    }
}

#[derive(Clone, Copy)]
enum ListPane<'a> {
    Entry(&'a str),
    Verify(&'a CheckPanel<'a>),
}

impl Picker {
    pub(super) fn notice_rows(&self, size: Size) -> Vec<(usize, String)> {
        self.notice.as_ref().map_or_else(Vec::new, |notice| {
            wrap_help(&escape_bytes(notice.bytes()), size.cols - 1)
        })
    }

    pub(super) fn frame(&self, size: Size, appearance: Appearance) -> String {
        let size = Layout::canvas(size);
        let cols = size.cols.saturating_sub(1);
        let mut frame = String::from("\x1b[?25l\x1b[H\x1b[2J");
        if size.is_small() {
            line(&mut frame, 1, cols, "Resize terminal", false);
            if size.rows >= 2 {
                line(&mut frame, 2, cols, "Esc Back", false);
            }
            return frame;
        }
        let color = matches!(appearance, Appearance::Color(_));
        if let Some(editor) = &self.editor {
            line(&mut frame, 1, cols, "Verify  Enter a path", color);
            editor.draw(&mut frame, size, cols);
            return frame;
        }
        if self.help {
            for (index, text) in [
                "Verify shortcuts",
                "Up/Down  Select",
                "Left/Backspace  Parent",
                "Right Open  Enter Choose",
                "I details  D expand  E path",
                "R refresh  Esc Back",
            ]
            .iter()
            .enumerate()
            {
                line(&mut frame, index + 1, cols, text, color && index == 0);
            }
            return frame;
        }

        let body = if self.pending.is_none()
            && (self.full_details(size) || self.details.panel(size) != Panel::Hidden)
        {
            self.selection_details()
        } else {
            None
        };
        if self.full_details(size)
            && let Some(body) = &body
        {
            let drawn = self.details.draw(
                &mut frame,
                Details::full_viewport(size),
                "Details",
                body,
                color,
            );
            line(
                &mut frame,
                (drawn.last_row + 2).min(size.rows),
                cols,
                details::back_hint(drawn.scrollable, cols),
                false,
            );
            return frame;
        }
        let notice = self.notice_rows(size);
        self.draw_listing(
            &mut frame,
            &Layout::new(size, appearance, notice.len()),
            appearance,
            body.as_deref().map(ListPane::Entry),
            &notice,
        );
        frame
    }

    pub(in crate::command::explore) fn verification_viewport(
        &self,
        size: Size,
        appearance: Appearance,
        expanded: bool,
    ) -> Viewport {
        let size = Layout::canvas(size);
        let layout = Layout::new(size, appearance, 1);
        if self.inline_verify(size) && !expanded {
            Details::side_viewport(size, layout.pane_row())
        } else {
            Details::stacked_viewport(size, layout.title + 1)
        }
    }

    pub(in crate::command::explore) fn verification_frame(
        &self,
        size: Size,
        appearance: Appearance,
        check: &CheckPanel<'_>,
    ) -> String {
        let size = Layout::canvas(size);
        let cols = size.cols.saturating_sub(1);
        let mut frame = String::from("\x1b[?25l\x1b[H\x1b[2J");
        let color = matches!(appearance, Appearance::Color(_));
        if !verify::fits(size) {
            line(&mut frame, 1, cols, "Resize terminal", false);
            if size.rows >= 2 {
                let exit = if matches!(check.action, CheckAction::Running) {
                    "Ctrl-C interrupt"
                } else {
                    "Esc Back"
                };
                line(&mut frame, 2, cols, exit, false);
            }
            return frame;
        }
        if self.inline_verify(size) && !check.expanded {
            self.draw_listing(
                &mut frame,
                &Layout::new(size, appearance, 1),
                appearance,
                Some(ListPane::Verify(check)),
                &[],
            );
            return frame;
        }

        let title = draw_brand(&mut frame, size, appearance) + 1;
        let heading = if cols >= 29 {
            "Verify  Local integrity check"
        } else {
            "Verify  Local"
        };
        line(&mut frame, title, cols, heading, color);
        let viewport = self.verification_viewport(size, appearance, check.expanded);
        let drawn = check
            .scroll
            .draw(&mut frame, viewport, check.heading, &check.body, color);
        let footer = check_footer(check.action, drawn.scrollable, cols, false);
        line(
            &mut frame,
            (drawn.last_row + 2).min(size.rows),
            cols,
            &footer,
            false,
        );
        frame
    }

    pub(in crate::command::explore) fn inline_verify(&self, size: Size) -> bool {
        self.listing.is_some() && Details::wide(size)
    }

    fn draw_listing(
        &self,
        frame: &mut String,
        layout: &Layout,
        appearance: Appearance,
        pane: Option<ListPane<'_>>,
        notice: &[(usize, String)],
    ) {
        let check = match pane {
            Some(ListPane::Verify(check)) => Some(check),
            _ => None,
        };
        let size = layout.size;
        let cols = size.cols - 1;
        let color = matches!(appearance, Appearance::Color(_));
        let secondary = if color { "\x1b[2m" } else { "" };
        draw_brand(frame, size, appearance);
        let title = if check.is_some() {
            "Verify  Check a root"
        } else if cols >= 22 {
            "Verify  Choose a folder"
        } else {
            "Verify  Choose root"
        };
        line(frame, layout.title, cols, title, color);
        if notice.is_empty() {
            let status = if check.is_some() {
                "Local integrity check"
            } else {
                self.status_text()
            };
            line(frame, layout.title + 2, cols, status, false);
        } else {
            for (row, (_, text)) in (layout.title + 2..=layout.status_end).zip(notice) {
                line(frame, row, cols, text, color);
            }
        }

        let mut bottom = layout.status_end;
        let mut clipped = false;
        if let Some(listing) = &self.listing {
            let path = verify::escaped_path(listing.root.path());
            let label = if path.len() > cols {
                format!(
                    "...{}",
                    path.get(path.len() - (cols - 3)..).unwrap_or_default()
                )
            } else {
                path
            };
            styled_line_at(frame, layout.title + 1, 1, cols, &label, secondary);
            let list_width = if pane.is_some() {
                Details::side_column(size) - 3
            } else {
                cols
            };
            let columns = Columns::new(list_width, size.cols);
            if let Some(headings) = layout.headings {
                rule(frame, headings - 1, cols, secondary);
                let labels = columns.row(' ', "Name", "Kind", "Size");
                styled_line_at(frame, headings, 1, list_width, &labels, secondary);
            }
            let highlight = check.is_none_or(|check| {
                self.selected_row().is_some_and(|(_, row)| match row {
                    Row::Parent => false,
                    Row::Current => listing.root.path() == check.root,
                    Row::Entry(entry) => listing.root.path().join(&entry.name) == check.root,
                })
            });
            bottom = self.draw_entries(frame, listing, layout, columns, color, highlight);
            if let Some(pane) = pane {
                let pane_top = layout.pane_row();
                let (scroll, heading, body) = match pane {
                    ListPane::Entry(body) => (&self.details, "Details", body),
                    ListPane::Verify(check) => (check.scroll, check.heading, check.body.as_str()),
                };
                let drawn = scroll.draw(
                    frame,
                    Details::side_viewport(size, pane_top),
                    heading,
                    body,
                    color,
                );
                clipped = drawn.scrollable;
                let separator = Details::side_column(size) - 2;
                bottom = bottom.max(drawn.last_row);
                for row in pane_top..=bottom {
                    styled_line_at(frame, row, separator, 1, "|", secondary);
                }
            }
        }
        let footer_row = (bottom + 2).min(size.rows);
        if layout.headings.is_some() && footer_row > bottom + 1 {
            rule(frame, bottom + 1, cols, secondary);
        }
        let footer = match check {
            Some(check) => check_footer(check.action, clipped, cols, true),
            None => self.footer(size, clipped),
        };
        line(frame, footer_row, cols, &footer, false);
    }

    fn status_text(&self) -> &str {
        if self.pending.is_some() {
            "Reading folder..."
        } else if self.listing.as_ref().is_some_and(|listing| listing.capped) {
            "Listing capped at 256 entries. E path"
        } else {
            "Select a store or cache"
        }
    }

    fn footer(&self, size: Size, clipped: bool) -> String {
        let hint = self.details.hint(size);
        let parent = self
            .listing
            .as_ref()
            .is_some_and(|listing| listing.current_index() != 0);
        let arrows = if parent {
            "Left Parent  Right Open"
        } else {
            "Right Open"
        };
        if self.pending.is_some() {
            "Esc Back".into()
        } else if self.listing.is_none() {
            "E Path  R Retry  Esc Back".into()
        } else if clipped {
            format!("{arrows}  Enter Choose  E Path  {hint}  D Full details  ? Help  Esc Back")
        } else if size.cols >= 98 {
            format!("Up/Down Select  {arrows}  Enter Choose  E Path  {hint}  ? Help  Esc Back")
        } else if size.cols >= 76 {
            format!("{arrows}  Enter  E Path  {hint}  ? Help  Esc Back")
        } else if size.cols >= 38 && parent {
            format!("Left Parent  Enter  {hint}  ? Help")
        } else if size.cols >= 38 {
            format!("Enter  E Path  {hint}  ? Help  Esc")
        } else if size.cols >= 29 && parent {
            format!("Left Parent  {hint}  ?")
        } else if parent {
            "Left Parent  ?".into()
        } else {
            format!("Enter  {hint}  ?")
        }
    }

    fn draw_entries(
        &self,
        frame: &mut String,
        listing: &Listing,
        layout: &Layout,
        columns: Columns,
        color: bool,
        highlight: bool,
    ) -> usize {
        let height = layout.list_height();
        let first = visible_first(self.first, self.selection, height);
        let entries = listing.rows().map(|row| match row {
            Row::Parent => ("..  Parent folder".into(), "Folder", None),
            Row::Current => (".  Use this folder".into(), "Folder", None),
            Row::Entry(entry) => {
                let (kind, size) = entry_columns(entry);
                (
                    escape_bytes(entry.name.as_encoded_bytes().iter().copied()),
                    kind,
                    size,
                )
            }
        });
        let mut last = layout.first;
        for (index, (name, kind, bytes)) in entries.enumerate().skip(first).take(height) {
            let selected = index == self.selection && highlight;
            let marker = if selected { '>' } else { ' ' };
            let size = bytes.map_or_else(|| "-".into(), size_label);
            let text = columns.row(marker, &name, kind, &size);
            last = index - first + layout.first;
            line(frame, last, columns.width, &text, selected && color);
        }
        last
    }

    pub(super) fn selection_details(&self) -> Option<String> {
        let (listing, row) = self.selected_row()?;
        let (path, kind, bytes, action) = match row {
            Row::Parent => (
                listing.root.path().join(".."),
                "Folder",
                None,
                "Enter or Left opens the parent folder.",
            ),
            Row::Current => (
                listing.root.path().to_owned(),
                "Folder",
                None,
                "Enter chooses this folder.",
            ),
            Row::Entry(entry) => {
                let (kind, bytes) = entry_columns(entry);
                let action = match entry.metadata {
                    Ok(VerifyChildMetadata::Directory { .. }) => {
                        "Enter opens or selects this folder."
                    }
                    _ => "Choose a folder to verify.",
                };
                (listing.root.path().join(&entry.name), kind, bytes, action)
            }
        };
        let path = verify::escaped_path(&path);
        let mut body = format!("{path}\nKind  {kind}");
        if let Some(bytes) = bytes {
            let _ = write!(body, "\nSize  {bytes} B");
        }
        let _ = write!(body, "\n\n{action}");
        Some(body)
    }
}

fn entry_columns(entry: &VerifyChild) -> (&'static str, Option<u64>) {
    match entry.metadata {
        Ok(VerifyChildMetadata::Directory { .. }) => ("Folder", None),
        Ok(VerifyChildMetadata::Regular { size }) => ("File", Some(size)),
        Ok(VerifyChildMetadata::Symlink) => ("Symlink", None),
        Ok(VerifyChildMetadata::Other) => ("Other", None),
        Err(_) => ("Unknown", None),
    }
}

#[derive(Clone, Copy)]
struct Columns {
    width: usize,
    kind: bool,
    size: bool,
}

impl Columns {
    fn new(width: usize, terminal_cols: usize) -> Self {
        Self {
            width,
            kind: width >= 25,
            size: width >= 40 && terminal_cols >= 72,
        }
    }

    fn row(self, marker: char, name: &str, kind: &str, size: &str) -> String {
        let name_width = self.width - 2 - usize::from(self.kind) * 9 - usize::from(self.size) * 11;
        let name = if name.len() > name_width {
            format!("{}...", name.get(..name_width - 3).unwrap_or_default())
        } else {
            name.to_owned()
        };
        if self.size {
            format!("{marker} {name:<name_width$}  {kind:<7}  {size:>9}")
        } else if self.kind {
            format!("{marker} {name:<name_width$}  {kind}")
        } else {
            format!("{marker} {name}")
        }
    }
}

fn check_footer(action: CheckAction, clipped: bool, width: usize, inline: bool) -> String {
    let suffix = "  Up/Down scroll";
    let (keys, compact) = match action {
        CheckAction::Confirm => ("V Verify  Esc Back", "V Verify  Esc Up/Dn"),
        CheckAction::Running => ("Ctrl-C interrupt", "Ctrl-C  Up/Dn"),
        CheckAction::Back => ("Esc Back", "Esc Back  Up/Dn"),
    };
    if inline && !matches!(action, CheckAction::Running) {
        let details = if clipped { "  D Full details" } else { "" };
        return format!("{keys}  Up/Down Select{details}");
    }
    if !clipped {
        keys.into()
    } else if keys.len() + suffix.len() <= width {
        format!("{keys}{suffix}")
    } else {
        compact.into()
    }
}

fn rule(frame: &mut String, row: usize, cols: usize, secondary: &str) {
    styled_line_at(frame, row, 1, cols, &"-".repeat(cols), secondary);
}

fn size_label(bytes: u64) -> String {
    const UNITS: [(u64, &str); 6] = [
        (1 << 60, "EiB"),
        (1 << 50, "PiB"),
        (1 << 40, "TiB"),
        (1 << 30, "GiB"),
        (1 << 20, "MiB"),
        (1 << 10, "KiB"),
    ];
    if let Some(&(scale, unit)) = UNITS.iter().find(|(scale, _)| bytes >= *scale) {
        let tenths = bytes % scale * 10 / scale;
        format!("{}.{tenths} {unit}", bytes / scale)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests;
