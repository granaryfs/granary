// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use std::ffi::OsString;
use std::fs;
use std::io::Write as _;
use std::os::unix::ffi::OsStringExt as _;

#[test]
fn enter_starts_one_scan_with_the_native_path() {
    let root = PathBuf::from(OsString::from_vec(b"-a b\x1b\xff".to_vec()));
    let mut view = VerifyView::new(root.clone());
    let size = Size { cols: 80, rows: 20 };
    let before = view.frame(size, Appearance::Plain);
    assert!(before.contains("Ready"));
    assert!(before.contains(r"Root: -a b\x1B\xFF"));
    assert!(!view.poll_completion());
    assert_eq!(
        view.handle_key(&Key::Escape, |_| panic!("Esc must not start a scan")),
        KeyOutcome::Exit
    );

    let (sent, received) = mpsc::channel();
    assert_eq!(
        view.handle_key(&Key::Enter, |received_root| {
            assert!(matches!(&received_root, Target::Typed(path) if *path == root));
            Ok(received)
        }),
        KeyOutcome::Redraw
    );
    assert!(!view.poll_completion());
    assert_eq!(
        view.handle_key(&Key::Enter, |_| panic!("scan already running")),
        KeyOutcome::Keep
    );
    assert_eq!(
        view.handle_key(&Key::Escape, |_| panic!("scan already running")),
        KeyOutcome::Keep
    );
    let resized = view.frame(Size { cols: 25, rows: 8 }, Appearance::Plain);
    assert!(resized.contains("Checking..."));
    assert!(resized.contains(r"Root: -a b\x1B\xFF"));
    sent.send(Completion {
        status: 1,
        kind: None,
        finding_count: 1,
        sample: vec!["foreign index/snapshot".into()],
        diagnostic: "gran verify: the cache's writer lock is held by another process".into(),
    })
    .unwrap();
    assert!(view.poll_completion());
    let result = view.frame(size, Appearance::Plain);
    assert!(result.contains("Findings"));
    view.handle_at(&Key::Character('I'), size, |_| {
        panic!("details must not scan")
    });
    let result = view.frame(size, Appearance::Plain);
    assert!(result.contains("writer lock is held by another process"));
    assert!(result.contains("Findings: 1"));
    assert!(result.contains("foreign index/snapshot"));
    assert_eq!(
        view.handle_key(&Key::Enter, |_| panic!("scan already finished")),
        KeyOutcome::Keep
    );
    view.handle_at(&Key::Escape, size, |_| panic!("details must not scan"));
    assert_eq!(
        view.handle_key(&Key::Escape, |_| panic!("scan already finished")),
        KeyOutcome::Exit
    );
}

#[test]
fn narrow_view_can_scroll_the_escaped_root() {
    let mut view = long_root_view();
    assert_root_scroll_survives_resize(&mut view, "Ready", "Enter run  E path");
}

#[test]
fn running_view_keeps_the_escaped_root_position_across_resize() {
    let mut view = long_root_view();
    let (_sent, received) = mpsc::channel();
    view.handle_key(&Key::Enter, |_| Ok(received));
    assert_root_scroll_survives_resize(&mut view, "Checking...", "Ctrl-C interrupt");
}

fn long_root_view() -> VerifyView {
    VerifyView::new("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\x1b".into())
}

fn assert_root_scroll_survives_resize(view: &mut VerifyView, status: &str, keys: &str) {
    let no_scan = |_| panic!("scroll must not start a scan");
    let size = Size { cols: 20, rows: 5 };
    let first = view.frame(size, Appearance::Plain);
    assert!(first.contains("Root: abc"));
    assert!(first.contains("Up/Down scroll"));
    assert!(!first.contains(r"\x1B"));
    let mut last = Frame::default();
    for _ in 0..4 {
        view.handle_at(&Key::Down, size, no_scan);
        last = view.frame(size, Appearance::Plain);
    }
    assert!(last.contains(r"\x1B"));
    assert!(last.contains(status));
    assert!(last.contains(keys));

    let tall = Size { cols: 20, rows: 12 };
    let full = view.frame(tall, Appearance::Plain);
    assert!(full.contains("Root: abc") && full.contains(r"\x1B"));
    assert!(!full.contains("Up/Down scroll"));
    assert!(view.frame(size, Appearance::Plain).contains(r"\x1B"));

    view.frame(tall, Appearance::Plain);
    view.handle_at(&Key::Down, tall, no_scan);
    assert!(view.frame(size, Appearance::Plain).contains(r"\x1B"));
    view.handle_at(&Key::Up, size, no_scan);
    assert!(!view.frame(size, Appearance::Plain).contains(r"\x1B"));
}

#[test]
fn diagnostic_keeps_a_bounded_escaped_tail() {
    let mut diagnostic = Diagnostic::default();
    diagnostic.write_all(&[b'x'; DIAGNOSTIC_LIMIT * 2]).unwrap();
    diagnostic.write_all(b"\x1b[2J\r\n").unwrap();
    let text = diagnostic.escaped();
    assert!(text.starts_with("... "));
    assert!(text.ends_with(r"\x1B[2J\x0D"));
    assert!(text.len() <= DIAGNOSTIC_LIMIT + 16);
    assert!(!text.as_bytes().iter().any(u8::is_ascii_control));
}

#[test]
fn checked_result_shows_diagnostic_when_an_object_was_skipped() {
    let mut view = VerifyView::new(PathBuf::from("local  store "));
    view.state = State::Finished(Completion {
        status: 0,
        kind: None,
        finding_count: 0,
        sample: Vec::new(),
        diagnostic: "an object vanished during the walk; skipping".into(),
    });
    let frame = view.frame(Size { cols: 80, rows: 10 }, Appearance::Plain);
    assert!(frame.contains("No findings"));
    assert!(frame.contains("Root: local  store \x1b"));
    view.handle_at(&Key::Character('I'), Size { cols: 80, rows: 10 }, |_| {
        panic!("details must not scan")
    });
    let frame = view.frame(Size { cols: 80, rows: 10 }, Appearance::Plain);
    assert!(frame.contains("an object vanished during the walk; skipping"));
}

#[test]
fn can_change_roots_without_leaving_verify() {
    let mut view = VerifyView::new(PathBuf::from("old-store"));
    view.state = State::Finished(Completion::unavailable("previous result"));
    let no_scan = |_| panic!("the target must be confirmed before scanning");
    let size = Size { cols: 80, rows: 14 };

    assert_eq!(
        view.handle_key(&Key::Character('e'), no_scan),
        KeyOutcome::Redraw
    );
    assert!(view.frame(size, Appearance::Plain).contains("Change path"));
    view.handle_key(&Key::Escape, no_scan);
    assert!(
        view.frame(size, Appearance::Plain)
            .contains("previous result")
    );
    assert_eq!(view.root, PathBuf::from("old-store"));

    view.handle_key(&Key::Character('e'), no_scan);
    for _ in 0.."old-store".len() {
        view.handle_key(&Key::Backspace, no_scan);
    }
    view.handle_key(&Key::Enter, no_scan);
    assert!(view.frame(size, Appearance::Plain).contains("Enter a path"));
    for ch in "another cache-é".chars() {
        view.handle_key(&Key::Character(ch), no_scan);
    }
    view.handle_key(&Key::Enter, no_scan);
    assert!(view.frame(size, Appearance::Plain).contains("Ready"));
    assert_eq!(view.root, PathBuf::from("another cache-é"));

    assert_eq!(
        view.handle_key(&Key::Enter, |path| {
            assert!(
                matches!(&path, Target::Typed(path) if path.as_path() == Path::new("another cache-é"))
            );
            let (_sender, receiver) = mpsc::channel();
            Ok(receiver)
        }),
        KeyOutcome::Redraw
    );
    assert_eq!(
        view.handle_key(&Key::Character('e'), no_scan),
        KeyOutcome::Keep
    );
}

#[test]
fn path_editor_moves_and_removes_entire_unicode_characters() {
    let mut editor = PathEditor::new(std::path::Path::new("aé/end"));
    for _ in 0..4 {
        editor.handle_key(&Key::Left);
    }
    editor.handle_key(&Key::Backspace);
    editor.handle_key(&Key::Right);
    editor.handle_key(&Key::Character('ü'));
    assert_eq!(editor.text, "a/üend");

    editor.handle_key(&Key::Paste {
        search: "changed".into(),
        path: None,
    });
    assert_eq!(editor.text, "a/üend");
    assert_eq!(editor.error, Some("Cannot paste this path"));
    editor.handle_key(&Key::Clear);
    assert!(editor.text.is_empty());
    assert_eq!(editor.cursor, 0);
}

#[test]
fn scrolling_path_field_starts_on_a_whole_character() {
    let mut view = VerifyView::new(PathBuf::from("prefix-é1234567"));
    view.handle_key(&Key::Character('e'), |_| panic!("must not scan"));
    let frame = view.frame(Size { cols: 20, rows: 8 }, Appearance::Plain);
    assert!(frame.contains("Path: 1234567"), "{frame:?}");

    let tiny = view.frame(Size { cols: 18, rows: 4 }, Appearance::Plain);
    assert!(tiny.contains("Resize to edit"), "{tiny:?}");
    assert!(!tiny.contains("Enter"), "{tiny:?}");
}

#[test]
fn verify_result_uses_the_same_responsive_details_controls() {
    let wide = Size {
        cols: 120,
        rows: 20,
    };
    let compact = Size { cols: 40, rows: 12 };
    let mut view = VerifyView::new("cache".into());
    view.state = State::Finished(Completion::unavailable("Permission denied"));
    let no_scan = |_| panic!("toggling details must not start the check");
    let summary = view.frame(compact, Appearance::Plain);
    assert!(summary.contains("Cannot inspect"));
    assert!(summary.contains("I Details"));
    assert!(
        view.frame(wide, Appearance::Plain)
            .contains("I Hide details")
    );
    view.handle_at(&Key::Character('I'), compact, no_scan);
    let full = view.frame(compact, Appearance::Plain);
    assert!(full.contains("Permission denied"));
    assert!(full.contains("Esc Back"));
    assert!(
        view.frame(wide, Appearance::Plain)
            .contains("I Hide details")
    );
    assert_eq!(
        view.handle_at(&Key::Escape, compact, no_scan),
        KeyOutcome::Redraw
    );
    assert!(view.frame(compact, Appearance::Plain).contains("I Details"));
    assert_eq!(view.root, PathBuf::from("cache"));
}

#[test]
fn compact_verify_summary_scrolls_up_immediately_after_repeated_down() {
    let mut view = VerifyView::new("cache".into());
    view.state = State::Finished(Completion::unavailable(
        "1..................2..................3..................4..................",
    ));
    let size = Size { cols: 20, rows: 6 };
    let no_scan = |_| panic!("summary scroll must not start the check");
    for _ in 0..12 {
        view.handle_at(&Key::Down, size, no_scan);
        view.frame(size, Appearance::Plain);
    }
    let bottom = view.frame(size, Appearance::Plain);
    assert!(bottom.contains("3.................."));
    assert!(bottom.contains("4.................."));
    assert_eq!(view.first, 3);

    let tall = Size { cols: 20, rows: 12 };
    assert!(
        !view
            .frame(tall, Appearance::Plain)
            .contains("Up/Down scroll")
    );
    view.handle_at(&Key::Down, tall, no_scan);
    assert!(
        view.frame(size, Appearance::Plain)
            .contains("4..................")
    );

    view.handle_at(&Key::Up, size, no_scan);
    let previous = view.frame(size, Appearance::Plain);
    assert!(previous.contains("2.................."));
    assert!(previous.contains("3.................."));
    assert!(!previous.contains("4.................."));
}

#[test]
fn picker_confirmation_requires_a_distinct_verify_key() {
    let mut view = VerifyView::new("store".into());
    view.kind = Some(VerifyRootKind::Store);
    let size = Size { cols: 40, rows: 12 };
    for _ in 0..3 {
        assert_eq!(
            view.handle_at(&Key::Enter, size, |_| panic!("Enter must not scan")),
            KeyOutcome::Keep
        );
    }
    let (sender, receiver) = mpsc::channel();
    assert_eq!(
        view.handle_at(&Key::Character('v'), size, |path| {
            assert!(matches!(&path, Target::Typed(path) if path.as_path() == Path::new("store")));
            Ok(receiver)
        }),
        KeyOutcome::Redraw
    );
    assert_eq!(
        view.handle_at(&Key::Character('v'), size, |_| panic!("Already running")),
        KeyOutcome::Keep
    );
    drop(sender);
}

#[test]
fn findings_count_every_line_and_keep_an_escaped_sample() {
    let mut findings = Findings::default();
    for index in 0..SAMPLE_LIMIT + 3 {
        writeln!(findings, "corrupt objects/a{index}\x1b").unwrap();
    }
    findings.write_all(b"missing last-without-newline").unwrap();
    findings.finish();
    assert_eq!(findings.count, SAMPLE_LIMIT + 4);
    assert_eq!(findings.sample.len(), SAMPLE_LIMIT);
    assert_eq!(findings.sample[0], r"corrupt objects/a0\x1B");
}

#[test]
fn a_long_finding_line_is_cut_in_the_sample_and_counted_once() {
    let mut findings = Findings::default();
    findings
        .write_all(&vec![b'x'; super::super::PATH_LIMIT + 100])
        .unwrap();
    findings.write_all(b"\n").unwrap();
    findings.finish();
    assert_eq!(findings.count, 1);
    assert_eq!(findings.sample[0].len(), super::super::PATH_LIMIT);
}

#[test]
fn an_edited_direct_path_is_opened_by_the_check_worker() {
    let scratch = crate::tests::ScratchDir::new();
    let mut view = VerifyView::new(scratch.0.clone());
    view.anchored = Some(Arc::new(anchor(&scratch.0).unwrap()));
    let no_scan = |_: Target| -> io::Result<Receiver<Completion>> { panic!("no scan") };

    view.handle_key(&Key::Character('e'), no_scan);
    view.handle_key(&Key::Enter, no_scan);
    assert!(view.anchored.is_some(), "the same path keeps its pin");

    let absent = scratch.0.join("absent\x1b");
    view.handle_key(&Key::Character('e'), no_scan);
    view.handle_key(&Key::Clear, no_scan);
    for ch in absent.to_str().unwrap().chars() {
        view.handle_key(&Key::Character(ch), no_scan);
    }
    view.handle_key(&Key::Enter, no_scan);
    assert!(view.editor.is_none());
    assert_eq!(view.root, absent);
    assert!(view.anchored.is_none());
    assert!(matches!(view.state, State::Ready));

    view.handle_key(&Key::Enter, start_worker);
    let State::Running(receiver) = &view.state else {
        panic!("the check must open the path");
    };
    let result = receiver
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert_eq!(result.status, 2);
    assert!(result.diagnostic.contains("Cannot open"));
    assert!(result.diagnostic.contains(r"/absent\x1B:"));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "moves the selected store and creates its replacement inside the verify fixture"
)]
fn worker_checks_the_original_pin_after_the_display_path_was_checked() {
    let scratch = crate::tests::ScratchDir::new();
    let selected = scratch.0.join("store");
    let moved = scratch.0.join("moved");
    fs::create_dir(&selected).unwrap();
    granary_client::Store::open(&selected).unwrap();
    let original = Arc::new(anchor(&selected).unwrap());
    let candidate = Candidate::new(
        selected.clone(),
        VerifyRootKind::Store,
        Arc::clone(&original),
    );
    let run = |target| {
        start_worker(target)
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
    };
    let result = run(Target::Selected(candidate.clone()));
    assert_eq!(result.status, 0, "{}", result.diagnostic);
    assert_eq!(result.kind, Some(VerifyRootKind::Store));

    let checked = candidate.checked_root().unwrap();
    assert!(Arc::ptr_eq(&original, &checked));
    fs::rename(&selected, &moved).unwrap();
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("granary-store"), "broken marker").unwrap();

    let result = run(Target::Selected(candidate));
    assert_eq!(result.status, 2);
    assert!(
        result
            .diagnostic
            .contains("The selected folder was replaced")
    );
    let result = run(Target::Anchored(checked));
    assert_eq!(result.status, 0, "{}", result.diagnostic);
    assert_eq!(result.kind, Some(VerifyRootKind::Store));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "replaces the selected store marker with a cache marker inside the verify fixture"
)]
fn guided_result_reports_the_kind_detected_by_the_check() {
    let scratch = crate::tests::ScratchDir::new();
    let root = Arc::new(anchor(&scratch.0).unwrap());
    let candidate = Candidate::new(scratch.0.clone(), VerifyRootKind::Store, root);
    fs::write(scratch.0.join("granary-store"), "granary-store-version 1\n").unwrap();
    assert_eq!(
        candidate.checked_root().unwrap().kind().unwrap(),
        Some(VerifyRootKind::Store)
    );
    fs::remove_file(scratch.0.join("granary-store")).unwrap();
    fs::write(scratch.0.join("granary-cache"), "granary-cache-version 1\n").unwrap();

    let mut view = VerifyView::new(scratch.0.clone());
    view.kind = Some(candidate.kind);
    view.state = State::Finished(
        start_worker(Target::Selected(candidate))
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap(),
    );
    assert!(view.check_panel().body.contains("Kind: Cache"));
}
