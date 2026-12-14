// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{Frame, Key, Size, line_at, wrap_help};

#[derive(Default)]
enum Preference {
    #[default]
    Automatic,
    Shown,
    Hidden,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Panel {
    Hidden,
    Side,
    Full,
}

#[derive(Default)]
pub(super) struct Details {
    preference: Preference,
    anchor: usize,
}

/// A resize can clamp the visible first row. Keep the saved position
/// until a key actually moves that row.
pub(super) fn scroll_step(key: &Key, first: usize, last: usize) -> Option<usize> {
    let next = match key {
        Key::Up => first.saturating_sub(1),
        Key::Down => (first + 1).min(last),
        _ => return None,
    };
    (next != first).then_some(next)
}

impl Details {
    pub(super) fn wide(size: Size) -> bool {
        // Leave room for both text columns and a usable panel below the badge.
        size.cols >= 104 && size.rows >= 13
    }

    pub(super) fn panel(&self, size: Size) -> Panel {
        match (&self.preference, Self::wide(size)) {
            (Preference::Hidden, _) | (Preference::Automatic, false) => Panel::Hidden,
            (_, true) => Panel::Side,
            (Preference::Shown, false) => Panel::Full,
        }
    }

    pub(super) fn hint(&self, size: Size) -> &'static str {
        match self.panel(size) {
            Panel::Side => "I Hide details",
            Panel::Full => "Esc Back",
            Panel::Hidden if Self::wide(size) => "I Show details",
            Panel::Hidden => "I Details",
        }
    }

    pub(super) fn toggle(&mut self, size: Size) {
        self.preference = match self.panel(size) {
            Panel::Hidden => Preference::Shown,
            Panel::Side | Panel::Full => Preference::Hidden,
        };
    }

    pub(super) fn back(&mut self) {
        self.preference = Preference::Automatic;
    }

    pub(super) fn reset_scroll(&mut self) {
        self.anchor = 0;
    }

    pub(super) fn side_column(size: Size) -> usize {
        size.cols / 2 + 1
    }

    pub(super) fn viewport(&self, size: Size, side_row: usize) -> Viewport {
        if self.panel(size) == Panel::Side {
            Self::side_viewport(size, side_row)
        } else {
            Self::full_viewport(size)
        }
    }

    pub(super) fn side_viewport(size: Size, row: usize) -> Viewport {
        let column = Self::side_column(size);
        Viewport {
            row,
            column,
            width: size.cols - column,
            height: size.rows - row - 1,
        }
    }

    pub(super) fn full_viewport(size: Size) -> Viewport {
        Self::stacked_viewport(size, 1)
    }

    /// The full width below `row`, keeping the last row free.
    pub(super) fn stacked_viewport(size: Size, row: usize) -> Viewport {
        Viewport {
            row,
            column: 1,
            width: size.cols - 1,
            height: size.rows - row - 1,
        }
    }

    /// Whether `body` is longer than `viewport` and would scroll.
    pub(super) fn needs_scroll(viewport: Viewport, body: &str) -> bool {
        wrap_help(body, viewport.width).len() > viewport.height
    }

    pub(super) fn scroll(&mut self, key: &Key, viewport: Viewport, body: &str) {
        let rows = wrap_help(body, viewport.width);
        let last = rows.len().saturating_sub(viewport.height);
        let first = self.first(&rows, last);
        if let Some(next) = scroll_step(key, first, last)
            && let Some((offset, _)) = rows.get(next)
        {
            self.anchor = *offset;
        }
    }

    fn first(&self, rows: &[(usize, String)], last: usize) -> usize {
        rows.partition_point(|(offset, _)| *offset <= self.anchor)
            .saturating_sub(1)
            .min(last)
    }

    /// Draw the heading and the visible rows of `body`.
    pub(super) fn draw(
        &self,
        frame: &mut Frame,
        viewport: Viewport,
        heading: &str,
        body: &str,
        color: bool,
    ) -> DrawnDetails {
        let Viewport {
            row,
            column,
            width,
            height,
        } = viewport;
        let rows = wrap_help(body, width);
        line_at(frame, row, column, width, heading, color);
        let last = rows.len().saturating_sub(height);
        for (index, (_, text)) in rows
            .iter()
            .skip(self.first(&rows, last))
            .take(height)
            .enumerate()
        {
            line_at(frame, row + 1 + index, column, width, text, false);
        }
        DrawnDetails {
            last_row: row + rows.len().min(height),
            scrollable: last != 0,
        }
    }
}

/// What [`Details::draw`] drew: its last row, and whether the body is
/// longer than the viewport and can scroll.
pub(super) struct DrawnDetails {
    pub(super) last_row: usize,
    pub(super) scrollable: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Viewport {
    row: usize,
    column: usize,
    width: usize,
    height: usize,
}

pub(super) fn back_hint(scrollable: bool, width: usize) -> &'static str {
    if scrollable && width >= 24 {
        "Up/Down scroll  Esc Back"
    } else if scrollable {
        "Scroll  Esc Back"
    } else {
        "Esc Back"
    }
}

#[cfg(test)]
mod tests;
