// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::{Appearance, BADGE, BADGE_COLUMNS, BadgeColors, Frame, Key, Palette, Size, line_at};

fn type_text(palette: &mut Palette, text: &str) {
    for ch in text.chars() {
        assert!(!palette.handle(Key::Character(ch)));
    }
}

#[test]
fn line_at_keeps_the_cursor_style_and_sanitized_cells() {
    let mut frame = Frame::default();
    line_at(&mut frame, 2, 3, 4, "a—\x1b'b", false);
    let prefix = "\x1b[?2026h\x1b[?25l\x1b[H\x1b[2J\x1b[1;1H\x1b[K\x1b[2;1H  ";
    let suffix = "\x1b[K\x1b[J\x1b[?2026l";
    assert_eq!(frame.rendered(), format!("{prefix}\x1b[2;3Ha- '{suffix}"));

    let mut frame = Frame::default();
    line_at(&mut frame, 2, 3, 4, "a—\x1b'b", true);
    assert_eq!(
        frame.rendered(),
        format!("{prefix}\x1b[2;3H\x1b[1;33ma- '\x1b[0m{suffix}")
    );
}

#[test]
fn command_completion_and_help_reuse_the_catalog() {
    let mut palette = Palette::new();
    type_text(&mut palette, "overlay re");
    assert!(!palette.handle(Key::Tab));
    assert_eq!(palette.search.query, "overlay reconcile");
    assert!(!palette.handle(Key::Enter));
    assert_eq!(
        palette.help.as_ref().map(|help| help.heading.as_str()),
        Some("gran help overlay reconcile")
    );
    assert!(!palette.handle(Key::Escape));
    assert_eq!(palette.search.query, "overlay reconcile");
    assert!(palette.help.is_none());
}

#[test]
fn explore_profile_help_matches_command_help_with_the_store_footer() {
    let wide = Size {
        cols: 180,
        rows: 60,
    };
    for name in ["cat", "profile import"] {
        let path: Vec<_> = name
            .split_whitespace()
            .map(std::ffi::OsString::from)
            .collect();
        let expected = crate::command::help_for(&path).unwrap();
        let mut palette = Palette::new();
        type_text(&mut palette, name);
        assert!(
            palette
                .frame(wide, Appearance::Plain)
                .contains("Set GRANARY_PROFILE_DIR to an absolute directory"),
            "missing store footer in details for {name}"
        );
        assert!(!palette.handle(Key::Enter));
        let body = &palette.help.as_ref().unwrap().body;
        assert_eq!(body.as_ref(), expected);
        assert!(body.ends_with(crate::command::STORE_HELP));
    }
}

#[test]
fn explore_help_usage_forms_start_at_column_zero_in_the_palette() {
    let mut palette = Palette::new();
    type_text(&mut palette, "explore");
    assert!(!palette.handle(Key::Enter));
    let body = &palette.help.as_ref().unwrap().body;
    assert_eq!(
        body.lines().take(3).collect::<Vec<_>>(),
        [
            "gran explore [--verify <store-or-cache-root>]",
            "gran explore --status <volume> --endpoint <url> --pin sha256/... [--root-key <key>]",
            "gran explore --list [<prefix>]",
        ]
    );
}

#[test]
fn shortcuts_are_scoped_to_the_palette() {
    let mut palette = Palette::new();
    assert!(!palette.handle(Key::Down));
    let selection = palette.search.selected;
    type_text(&mut palette, "/h");
    assert!(!palette.handle(Key::Tab));
    assert_eq!(palette.search.query, "/help");
    assert!(!palette.handle(Key::Enter));
    let from_menu = palette.help.as_ref().map(|help| help.body.clone());
    assert!(!palette.handle(Key::Escape));
    assert_eq!(palette.search.query, "/help");
    assert!(!palette.handle(Key::Escape));
    assert!(palette.search.query.is_empty());
    assert_eq!(palette.search.selected, selection);
    assert!(!palette.handle(Key::Character('?')));
    assert_eq!(
        from_menu.as_ref(),
        palette.help.as_ref().map(|help| &help.body)
    );

    let mut palette = Palette::new();
    assert!(!palette.handle(Key::Paste {
        search: "/quit".into(),
        path: None,
    }));
    assert!(!palette.search.slash);
    assert!(!palette.handle(Key::Enter));
    assert!(palette.matches().is_empty());

    let mut palette = Palette::new();
    type_text(&mut palette, "/verify");
    for _ in 0..6 {
        assert!(!palette.handle(Key::Left));
    }
    assert!(!palette.handle(Key::Backspace));
    assert_eq!(palette.search.query, "verify");
    assert!(!palette.search.slash);
    assert_eq!(palette.matches().len(), 1);
}

#[test]
fn resize_preserves_the_query_and_the_selected_help() {
    let mut palette = Palette::new();
    type_text(&mut palette, "overlay re");
    palette.handle(Key::Enter);
    let tiny = palette.frame(Size { cols: 19, rows: 5 }, Appearance::Plain);
    assert!(tiny.contains("Resize terminal"));
    assert!(tiny.contains("Esc quit"));
    assert!(!tiny.contains("gran help"));
    let compact = palette.frame(Size { cols: 40, rows: 12 }, Appearance::Plain);
    assert!(compact.contains("granaryfs"));
    assert!(compact.contains("gran help overlay reconcile"));
    assert!(compact.contains("> overlay re"));
    assert!(!compact.contains("\x1b[1;33m"));
    let minimal = palette.frame(Size { cols: 20, rows: 6 }, Appearance::Plain);
    assert!(!minimal.contains("granaryfs"));
    assert!(minimal.contains("> overlay re"));
    assert_eq!(palette.search.query, "overlay re");
}

#[test]
fn roomy_badge_keeps_the_search_row_stationary() {
    for (bin, folder) in BADGE {
        assert_eq!(
            bin.chars().count() + 2 + folder.chars().count(),
            BADGE_COLUMNS
        );
    }
    let mut palette = Palette::new();
    let roomy = Size { cols: 80, rows: 24 };
    let art = Appearance::Color(Some(BadgeColors::ANSI));
    let before = palette.frame(roomy, art);
    assert!(before.contains("▀▀█████████▀▀"));
    assert!(before.contains("▀███████▀"));
    assert!(before.contains("██▀ ▀██▀▄▄▄████"));
    assert!(!before.contains("\x1b[48;"));
    assert!(!before.contains(";48;"));
    assert!(before.contains(concat!("granaryfs\x1b[0m  ", env!("CARGO_PKG_VERSION"))));
    assert!(before.contains("\x1b[6;1H> "));
    type_text(&mut palette, "verify");
    let filtered = palette.frame(roomy, art);
    assert!(filtered.contains("▀▀█████████▀▀"));
    assert!(filtered.contains("\x1b[6;1H> verify"));

    for size in [
        Size { cols: 40, rows: 12 },
        Size { cols: 55, rows: 24 },
        Size { cols: 80, rows: 14 },
    ] {
        let compact = palette.frame(size, art);
        assert!(compact.contains("granaryfs"));
        assert!(compact.is_ascii());
        assert!(compact.contains("\x1b[2;1H> verify"));
    }

    let plain = palette.frame(roomy, Appearance::Plain);
    assert!(plain.contains("granaryfs"));
    assert!(plain.is_ascii());
    assert!(!plain.contains("\x1b[1;33m"));

    let narrow_banner = palette.frame(Size { cols: 56, rows: 15 }, art);
    assert!(narrow_banner.contains("██▀ ▀██▀▄▄▄████"));
    assert!(narrow_banner.contains("\x1b[6;1H> verify"));
}

#[test]
fn help_arrows_scroll_only_when_help_exceeds_the_viewport() {
    let mut palette = Palette::new();
    let size = Size { cols: 40, rows: 10 };
    type_text(&mut palette, "mount");
    assert!(!palette.handle(Key::Enter));
    assert!(
        palette
            .frame(size, Appearance::Plain)
            .contains("Up/Down scroll")
    );
    assert!(!palette.handle(Key::Down));
    let _ = palette.frame(size, Appearance::Plain);
    assert_eq!(palette.help.as_ref().map(|help| help.first), Some(1));
    assert!(!palette.handle(Key::Up));
    assert_eq!(palette.help.as_ref().map(|help| help.first), Some(0));

    let mut palette = Palette::new();
    type_text(&mut palette, "completion");
    assert!(!palette.handle(Key::Enter));
    let frame = palette.frame(Size { cols: 80, rows: 24 }, Appearance::Plain);
    // One help line under the heading on row 3, so the footer is on row 5.
    assert!(frame.contains("\x1b[5;1HEsc back"));
    assert!(!frame.contains("Up/Down scroll"));
    assert!(!palette.handle(Key::Escape));
    assert_eq!(palette.search.query, "completion");
}

#[test]
fn catalog_details_follow_the_selected_command_across_resizes() {
    let (wide, compact, shallow, tiny) = (
        Size {
            cols: 120,
            rows: 24,
        },
        Size { cols: 40, rows: 12 },
        Size { cols: 120, rows: 8 },
        Size { cols: 120, rows: 3 },
    );
    let mut palette = Palette::new();
    type_text(&mut palette, "overlay");
    palette.handle(Key::Down);

    let frame = palette.frame(wide, Appearance::Plain);
    assert!(frame.contains("I Hide details"));
    assert!(frame.contains("Details  overlay discard"));
    assert!(
        palette
            .frame(compact, Appearance::Plain)
            .contains("I Details")
    );
    assert!(
        !palette
            .frame(shallow, Appearance::Plain)
            .contains("I Hide details")
    );

    palette.handle_at(Key::Character('I'), wide, Appearance::Plain);
    assert!(
        palette
            .frame(wide, Appearance::Plain)
            .contains("I Show details")
    );
    assert!(
        palette
            .frame(tiny, Appearance::Plain)
            .contains("Resize terminal")
    );
    assert!(
        palette
            .frame(wide, Appearance::Plain)
            .contains("I Show details")
    );

    palette.handle_at(Key::Character('I'), wide, Appearance::Plain);
    let full = palette.frame(compact, Appearance::Plain);
    assert!(full.contains("Details  overlay discard"));
    assert!(full.contains("Esc Back"));
    assert!(!full.contains("Tab complete"));
    palette.handle_at(Key::Character('?'), compact, Appearance::Plain);
    assert!(
        palette
            .frame(compact, Appearance::Plain)
            .contains("Keyboard shortcuts")
    );
    palette.handle_at(Key::Escape, compact, Appearance::Plain);
    assert!(
        palette
            .frame(compact, Appearance::Plain)
            .contains("Details  overlay discard")
    );

    assert!(
        palette
            .frame(wide, Appearance::Plain)
            .contains("I Hide details")
    );
    palette.handle_at(Key::Escape, compact, Appearance::Plain);
    assert!(
        palette
            .frame(compact, Appearance::Plain)
            .contains("I Details")
    );
    assert_eq!(palette.search.selected, 1);
}

#[test]
fn wide_details_cue_points_to_full_help_when_text_is_clipped() {
    let wide = Size {
        cols: 104,
        rows: 13,
    };
    let mut palette = Palette::new();
    type_text(&mut palette, "mount");
    assert!(
        palette
            .frame(wide, Appearance::Plain)
            .contains("Enter full help")
    );
    palette.handle_at(Key::Enter, wide, Appearance::Plain);
    assert!(
        palette
            .frame(wide, Appearance::Plain)
            .contains("gran help mount")
    );
}

#[test]
fn shift_i_closes_full_details_and_ctrl_u_clears_the_search() {
    let compact = Size { cols: 40, rows: 12 };
    let mut palette = Palette::new();
    type_text(&mut palette, "mount");
    assert!(!palette.handle_at(Key::Character('I'), compact, Appearance::Plain));
    assert!(
        palette
            .frame(compact, Appearance::Plain)
            .contains("Details  mount")
    );
    assert!(!palette.handle_at(Key::Character('I'), compact, Appearance::Plain));
    let frame = palette.frame(compact, Appearance::Plain);
    assert!(!frame.contains("Details  mount"), "{frame:?}");
    assert!(frame.contains("> mount"), "{frame:?}");

    assert!(!palette.handle_at(Key::Clear, compact, Appearance::Plain));
    assert_eq!(
        (palette.search.query.as_str(), palette.search.cursor),
        ("", 0)
    );
}
