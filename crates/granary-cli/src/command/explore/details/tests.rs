// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn details_scroll_tracks_source_text_across_rewrap() {
    let body = "0123456789".repeat(60);
    let compact = Size { cols: 20, rows: 6 };
    let wide = Size {
        cols: 104,
        rows: 13,
    };
    let mut details = Details::default();
    details.toggle(compact);
    let narrow_view = details.viewport(compact, 2);
    for _ in 0..12 {
        details.scroll(&Key::Down, narrow_view, &body);
    }
    let wide_view = details.viewport(wide, 2);
    let narrow_rows = wrap_help(&body, narrow_view.width);
    let wide_rows = wrap_help(&body, wide_view.width);
    assert_eq!(anchored_row(&narrow_rows, details.anchor, 30), 12);
    assert_eq!(anchored_row(&wide_rows, details.anchor, 11), 4);
    assert_eq!(anchored_row(&narrow_rows, details.anchor, 30), 12);
}
