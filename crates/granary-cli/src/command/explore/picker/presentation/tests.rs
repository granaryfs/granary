// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::super::tests::list_path;
use super::*;
use crate::tests::ScratchDir;

#[test]
fn sizes_use_the_largest_binary_unit_with_one_truncated_decimal() {
    assert_eq!(size_label(0), "0 B");
    assert_eq!(size_label(1023), "1023 B");
    assert_eq!(size_label(1024), "1.0 KiB");
    assert_eq!(size_label(1536), "1.5 KiB");
    assert_eq!(size_label((1 << 20) - 1), "1023.9 KiB");
    assert_eq!(size_label(u64::MAX), "15.9 EiB");
}

#[test]
fn the_check_footer_never_offers_to_leave_a_running_check() {
    for (clipped, width, inline) in [(false, 80, false), (true, 80, false), (true, 20, true)] {
        let footer = check_footer(CheckAction::Running, clipped, width, inline);
        assert!(footer.starts_with("Ctrl-C"), "{footer}");
        assert!(!footer.contains("Esc"), "{footer}");
    }
    assert_eq!(
        check_footer(CheckAction::Confirm, true, 80, true),
        "V Verify  Esc Back  Up/Down Select  D Full details"
    );
    assert_eq!(
        check_footer(CheckAction::Back, true, 12, false),
        "Esc Back  Up/Dn"
    );
}

#[test]
fn refusal_bytes_are_escaped_and_the_notice_wraps() {
    let root = ScratchDir::new();
    let picker = Picker {
        listing: Some(list_path(&root.0).unwrap()),
        notice: Some("cannot read \x1b\n0123456789ABCDEFGHIJKLMNO".into()),
        ..Picker::default()
    };
    let frame = picker.frame(Size { cols: 24, rows: 12 }, Appearance::Plain);
    assert!(frame.contains(r"cannot read \x1B\x0A"));
    assert!(frame.contains("ABCDEFGHIJKLMNO"));
    assert!(frame.contains("Use this folder"));
}
