// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::cell::Cell;
use std::ffi::OsString;
use std::sync::mpsc;

use granary_core::authlog::Epoch;
use granary_core::authority_answer::{Head, OpenPosition, VolumeStatus};
use granary_core::hash::GrainId;
use granary_core::sheaf::Timestamp;

use crate::tests::a_pin;

use super::{
    Appearance, Failure, Frame, Key, Outcome, Reading, Size, StatusRefusal, StatusServiceReason,
    StatusView, Target, parse, requested, utc,
};

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn target() -> Target {
    parse(&args(&[
        "--status",
        "photos",
        "--endpoint",
        "https://127.0.0.1:7469",
        "--pin",
        &a_pin(),
    ]))
    .unwrap_or_else(|error| panic!("{error}"))
}

fn at(secs: i64) -> Timestamp {
    Timestamp { secs, nanos: 0 }
}

fn observed(seq: Option<u64>, open: bool) -> VolumeStatus {
    VolumeStatus {
        epoch: Epoch::from_bytes([0xab; granary_core::authlog::EPOCH_LEN]),
        head: Some(Head::new(seq.map(|seq| (seq, GrainId::of(b"root"))))),
        open: open.then(|| OpenPosition {
            entry_seq: 12,
            candidate_id: GrainId::of(b"candidate"),
        }),
    }
}

fn reading(outcome: Outcome, secs: i64) -> Reading {
    Reading {
        outcome,
        at: at(secs),
    }
}

fn wrap_words(body: &str, width: usize) -> Vec<String> {
    super::wrap_rows(body, width)
        .into_iter()
        .map(|(_, row)| row)
        .collect()
}

/// The first body row of a frame: the line after the title and the state.
fn top_body_row(frame: &Frame) -> String {
    plain(frame)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .nth(2)
        .unwrap_or_default()
        .to_owned()
}

fn plain(frame: &Frame) -> String {
    let mut text = String::new();
    let frame = frame.rendered();
    let mut rest = frame.as_str();
    while let Some(start) = rest.find('\x1b') {
        text.push_str(rest.get(..start).unwrap_or_default());
        let tail = rest.get(start + 1..).unwrap_or_default();
        let end = tail
            .find(|ch: char| ch.is_ascii_alphabetic())
            .map_or(tail.len(), |end| end + 1);
        if tail.get(..end).is_some_and(|code| code.ends_with('H')) {
            text.push('\n');
        }
        rest = tail.get(end..).unwrap_or_default();
    }
    text.push_str(rest);
    text
}

#[test]
fn utc_formats_known_instants() {
    assert_eq!(utc(at(0)), "1970-01-01 00:00:00 UTC");
    assert_eq!(utc(at(951_782_400)), "2000-02-29 00:00:00 UTC");
    assert_eq!(utc(at(1_796_428_267)), "2026-12-04 23:51:07 UTC");
    assert_eq!(utc(at(-1)), "1969-12-31 23:59:59 UTC");
}

#[test]
fn parse_accepts_the_public_root_signing_key_for_a_revision() {
    let pin = a_pin();
    let key = format!("ed25519:{}", "12".repeat(32));
    let parsed = parse(&args(&[
        "--status",
        "photos",
        "--endpoint",
        "https://127.0.0.1:7469",
        "--pin",
        &pin,
        "--root-key",
        &key,
    ]));
    assert!(parsed.unwrap().verifier.is_verifying());
}

/// `--root-key` is one slot: the last occurrence selects the trusted key,
/// and an earlier malformed occurrence still refuses, as `docs/cli.md`
/// states under "Publisher public keys". The all-zero key parses but is
/// refused as an anchor, so only the key that reaches the verifier
/// decides whether parsing succeeds.
#[test]
fn parse_root_key_last_wins_and_every_occurrence_validates() {
    let pin = a_pin();
    let zero = format!("ed25519:{}", "00".repeat(32));
    let key = format!("ed25519:{}", "12".repeat(32));
    let with_keys = |keys: [&str; 2]| {
        parse(&args(&[
            "--status",
            "photos",
            "--endpoint",
            "https://127.0.0.1:7469",
            "--pin",
            &pin,
            "--root-key",
            keys[0],
            "--root-key",
            keys[1],
        ]))
    };
    assert!(with_keys([&zero, &key]).unwrap().verifier.is_verifying());
    let refused = with_keys([&key, &zero]).map_or_else(|error| error, |_| panic!("zero key last"));
    assert!(refused.starts_with("--root-key: "), "{refused}");
    let malformed =
        with_keys(["ed25519:zz", &key]).map_or_else(|error| error, |_| panic!("malformed first"));
    assert!(malformed.starts_with("--root-key: "), "{malformed}");
}

#[test]
fn parse_requires_an_explicit_volume_endpoint_and_pin() {
    let target = target();
    assert_eq!(target.volume.as_str(), "photos");
    assert_eq!(target.endpoint, "https://127.0.0.1:7469");
    assert_eq!(target.pins.len(), 1);

    let pin = a_pin();
    let attached = parse(&args(&[
        "--endpoint=https://h:1",
        &format!("--pin={pin}"),
        "--status=v",
    ]))
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(attached.volume.as_str(), "v");

    // As for `gran cat`: the last --endpoint wins, and every --pin adds to
    // the set.
    let other = format!("sha256/{}", granary_net::b64::encode_pin(&[0xCD; 32]));
    let repeated = parse(&args(&[
        "--status",
        "v",
        "--endpoint",
        "https://first:1",
        "--endpoint",
        "https://last:2",
        "--pin",
        &pin,
        "--pin",
        &other,
    ]))
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(repeated.endpoint, "https://last:2");
    assert_eq!(repeated.pins.len(), 2);

    for (list, needle) in [
        (vec!["--status", "v", "--pin", &pin], "--endpoint"),
        (
            vec!["--status", "v", "--endpoint", "https://h:1"],
            "is not read here",
        ),
        (vec!["--endpoint", "https://h:1", "--pin", &pin], "volume"),
        (vec!["--status"], "needs a value"),
        (
            vec![
                "--status",
                "v",
                "--status",
                "w",
                "--endpoint",
                "x",
                "--pin",
                &pin,
            ],
            "one volume",
        ),
        (vec!["--status", "v", "--seq", "1"], "unknown option --seq"),
        (vec!["--status", "v", "stray"], "unexpected operand"),
        (
            vec!["--status", "v", "--pin", ""],
            "`gran explore --status` reads only through a pinned GranaryFS server:",
        ),
        (vec!["--status", "v", "--endpoint", ""], "non-empty"),
        (
            vec!["--status", "v", "--root-key", "ed25519:zz"],
            "--root-key: a root signing key body is 64 hex digits",
        ),
    ] {
        let error = parse(&args(&list)).map_or_else(|error| error, |_| panic!("{list:?}"));
        assert!(error.contains(needle), "{list:?}: {error}");
    }
    assert!(requested(&args(&["--status", "v"])));
    assert!(requested(&args(&["--endpoint", "https://h:1"])));
    assert!(requested(&args(&["--root-key=x"])));
    assert!(!requested(&args(&["--statusx", "v"])));
    assert!(requested(&args(&["--pin", "x", "--status=v"])));
    assert!(requested(&args(&["--endpoint="])));
    assert!(!requested(&args(&["--=x"])));
    assert!(!requested(&args(&["--list", "status"])));
}

/// Attached values, split by the helper gran's global options use: an
/// empty one, an unknown option and non-UTF-8 bytes; and `--=value`, which
/// names no option and so is not split.
#[test]
fn attached_values_are_split_like_global_options() {
    // An empty attached value is the same refusal as a separate one.
    let error = parse(&args(&["--status", "v", "--endpoint="]))
        .map_or_else(|error| error, |_| panic!("--endpoint="));
    let separate = parse(&args(&["--status", "v", "--endpoint", ""]))
        .map_or_else(|error| error, |_| panic!("--endpoint ''"));
    assert_eq!(error, separate);
    assert_eq!(error, "--endpoint needs a non-empty URL");

    // `--=x` and `--=` name no option: refused as `--`, without the value.
    for operand in ["--=x", "--="] {
        let error = parse(&args(&["--status", "v", operand]))
            .map_or_else(|error| error, |_| panic!("{operand}"));
        assert_eq!(error, "unknown option -- with --status");
    }

    // An option written without a value and with nothing after it.
    let error = parse(&args(&["--status", "v", "--endpoint"]))
        .map_or_else(|error| error, |_| panic!("--endpoint"));
    assert_eq!(error, "--endpoint needs a value");

    // An attached unknown option is refused under its name alone.
    let error = parse(&args(&["--status", "v", "--statusx=v"]))
        .map_or_else(|error| error, |_| panic!("--statusx=v"));
    assert_eq!(error, "unknown option --statusx with --status");

    // A non-UTF-8 operand is refused whole; a non-UTF-8 attached value of a
    // known option is refused under that option's name.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;

        let non_utf8 = OsString::from_vec(vec![0xff]);
        let error = parse(&[OsString::from("--status"), OsString::from("v"), non_utf8])
            .map_or_else(|error| error, |_| panic!("non-UTF-8 operand"));
        assert_eq!(error, "arguments must be valid UTF-8");

        let attached = OsString::from_vec(b"--endpoint=\xff".to_vec());
        let error = parse(&[OsString::from("--status"), OsString::from("v"), attached])
            .map_or_else(|error| error, |_| panic!("non-UTF-8 attached value"));
        assert_eq!(error, "--endpoint: value is not valid UTF-8");

        // An unknown option is refused by name before its value is read.
        let unknown = OsString::from_vec(b"--unknown=\xff".to_vec());
        let error = parse(&[OsString::from("--status"), OsString::from("v"), unknown])
            .map_or_else(|error| error, |_| panic!("non-UTF-8 unknown option value"));
        assert_eq!(error, "unknown option --unknown with --status");
    }
}

#[test]
fn an_observation_is_never_presented_as_a_verified_revision() {
    let mut view = StatusView::new(&target());
    view.accept(reading(
        Outcome::Observed(observed(Some(7), true)),
        1_796_428_267,
    ));
    let body = view.body(100);
    for needle in [
        "Endpoint    https://127.0.0.1:7469",
        "Volume      photos",
        "Observed    2026-12-04 23:51:07 UTC (client clock)",
        &format!("Epoch       {}", "ab".repeat(16)),
        "Head        Sequence 7, as last checked by the authority",
        &format!("Root id     {}", GrainId::of(b"root")),
        "Next        Sequence 8",
        &format!("Decision 12 for candidate {}", GrainId::of(b"candidate")),
        "Revision    None selected. Nothing on this screen is a verified revision.",
        "checked no root signature or tree",
    ] {
        assert!(body.contains(needle), "{needle}\n{body}");
    }
    assert_eq!(view.state(), "Observed");
    assert!(!body.contains("root-key"), "{body}");
}

#[test]
fn unknown_and_empty_heads_are_distinct() {
    let mut view = StatusView::new(&target());
    let mut unknown = observed(None, false);
    unknown.head = None;
    view.accept(reading(Outcome::Observed(unknown), 0));
    let body = view.body(100);
    assert!(
        body.contains("Unknown: no completed head check (the last one failed or none has run)")
    );
    assert!(!body.contains("Next"));
    assert!(body.contains("No open decision"));

    let mut last = observed(
        Some(granary_core::authority_answer::LAST_CANDIDATE_SEQ + 1),
        false,
    );
    last.open = None;
    view.accept(reading(Outcome::Observed(last), 0));
    assert!(view.body(100).contains("Next        No sequence remains"));

    view.accept(reading(Outcome::Observed(observed(None, false)), 0));
    let body = view.body(100);
    assert!(body.contains("Empty chain"));
    assert!(body.contains("Next        Sequence 1"));
    assert!(!body.contains("Root id"));
}

#[test]
fn every_refusal_and_failure_keeps_its_own_state() {
    let cases = [
        (
            Outcome::Refused(StatusRefusal::UnknownVolume),
            "Refused",
            "(404 unknown-volume)",
        ),
        (
            Outcome::Refused(StatusRefusal::NoLog),
            "Refused",
            "(404 no-log)",
        ),
        (
            Outcome::Refused(StatusRefusal::UnknownTarget),
            "Refused",
            "does not offer authority status",
        ),
        (
            Outcome::Refused(StatusRefusal::BadRequest),
            "Refused",
            "(400 bad-request)",
        ),
        (
            Outcome::Refused(StatusRefusal::MethodNotAllowed),
            "Refused",
            "(405 method-not-allowed)",
        ),
        (
            Outcome::Refused(StatusRefusal::TooLarge),
            "Refused",
            "(413 too-large)",
        ),
        (
            Outcome::Unavailable(StatusServiceReason::Unavailable),
            "Unavailable",
            "(503 unavailable)",
        ),
        (
            Outcome::Unavailable(StatusServiceReason::Fenced),
            "Unavailable",
            "(503 fenced)",
        ),
        (
            Outcome::Unavailable(StatusServiceReason::Stopped),
            "Unavailable",
            "(503 stopped)",
        ),
        (Outcome::Internal, "Server error", "(500 internal)"),
        (
            Outcome::Failed(Failure::Transport("connection refused".into())),
            "Read failed: exchange",
            "The exchange with the server failed: connection refused",
        ),
        (
            Outcome::Failed(Failure::Elapsed),
            "Read failed: deadline",
            "did not answer before the read deadline",
        ),
        (
            Outcome::Failed(Failure::Protocol("media type".into())),
            "Read failed: protocol",
            "failed a protocol check: media type",
        ),
        (
            Outcome::Failed(Failure::Local("bad volume".into())),
            "Read failed: not sent",
            "Could not send the read: bad volume",
        ),
    ];
    for (outcome, label, needle) in cases {
        let mut view = StatusView::new(&target());
        view.accept(reading(outcome, 0));
        assert_eq!(view.state(), label);
        let body = view.body(100);
        assert!(body.contains(needle), "{needle}\n{body}");
        assert!(body.contains("Result      "), "{body}");
        assert!(body.contains("Read at     1970-01-01"), "{body}");
        assert!(!body.contains("Observed    "), "{body}");
        assert!(!body.contains("Head "), "{body}");
    }
}

#[test]
fn a_failed_refresh_keeps_the_earlier_observation_separately() {
    let mut view = StatusView::new(&target());
    view.accept(reading(Outcome::Observed(observed(Some(7), false)), 60));
    view.accept(reading(
        Outcome::Unavailable(StatusServiceReason::Unavailable),
        120,
    ));
    let body = view.body(100);
    assert_eq!(view.state(), "Unavailable");
    assert!(
        body.contains("Read at     1970-01-01 00:02:00 UTC"),
        "{body}"
    );
    // The earlier observation is shown in full: its time, head, next
    // sequence and open decision, so a failed refresh hides none of it.
    let earlier = body
        .split("Earlier     ")
        .nth(1)
        .unwrap_or_else(|| panic!("{body}"));
    assert!(
        earlier.starts_with("Observed 1970-01-01 00:01:00 UTC (client clock)"),
        "{body}"
    );
    for field in ["Epoch ", "Head        Sequence 7", "Next ", "Open "] {
        assert!(earlier.contains(field), "{field}\n{body}");
    }

    // A second failure keeps the same earlier observation.
    view.accept(reading(Outcome::Internal, 180));
    assert!(
        view.body(100)
            .contains("Observed 1970-01-01 00:01:00 UTC (client clock)")
    );

    view.accept(reading(Outcome::Observed(observed(Some(8), false)), 240));
    let body = view.body(100);
    assert!(!body.contains("Earlier"), "{body}");
    assert!(body.contains("Sequence 8"));

    view.fail("read could not start".into());
    let body = view.body(100);
    assert!(body.contains("Earlier     Observed"), "{body}");
    assert!(body.contains("Head        Sequence 8"), "{body}");
}

#[test]
fn refresh_is_explicit_and_never_overlaps() {
    let mut view = StatusView::new(&target());
    assert_eq!(view.state(), "Not read");
    let size = Size {
        cols: 100,
        rows: 24,
    };
    let (sender, receiver) = mpsc::channel();
    let started = Cell::new(0);
    let mut start = Some(receiver);
    view.handle(&Key::Character('r'), size, || {
        started.set(started.get() + 1);
        start.take().ok_or_else(|| std::io::Error::other("twice"))
    });
    assert_eq!(view.state(), "Reading...");
    assert!(!view.queued);
    // R while a read is pending starts nothing now; it queues one more read.
    view.handle(&Key::Character('R'), size, || {
        started.set(started.get() + 1);
        Err(std::io::Error::other("must not start"))
    });
    assert_eq!(started.get(), 1);
    assert!(view.queued);
    assert!(!view.poll());
    for key in [Key::Enter, Key::Character('x'), Key::Tab] {
        view.handle(&key, size, || panic!("only R reads"));
    }
    sender
        .send(reading(Outcome::Observed(observed(Some(3), false)), 0))
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(view.poll());
    assert_eq!(view.state(), "Observed");

    let (sender, receiver) = mpsc::channel::<Reading>();
    view.refresh(|| Ok(receiver));
    assert_eq!(view.state(), "Observed (refreshing...)");
    drop(sender);
    assert!(view.poll());
    assert_eq!(view.state(), "Read failed: no result");
    let body = view.body(100);
    assert!(body.contains("The read ended without a result."), "{body}");
    assert!(body.contains("Earlier     Observed"), "{body}");
    // The earlier observation is shown in full, its head included.
    assert!(body.contains("Head "), "{body}");

    view.accept(reading(Outcome::Observed(observed(Some(4), false)), 0));
    assert_eq!(view.state(), "Observed");
    assert!(view.body(100).contains("Sequence 4"));
    view.refresh(|| Err(std::io::Error::other("no threads")));
    assert_eq!(view.state(), "Read failed: no result");
    let body = view.body(100);
    assert!(body.contains("Earlier     Observed"), "{body}");
    assert!(body.contains("Head        Sequence 4"), "{body}");
    assert!(
        view.body(100)
            .contains("Could not start the read: no threads")
    );
}

#[test]
fn wrapping_keeps_words_and_value_columns() {
    let id = format!("blake3:{}", "c".repeat(64));
    let rows = wrap_words(
        &format!(
            "Source      Authority status read over pinned TLS\nRoot id     {id}\n\nNote: a b"
        ),
        48,
    );
    assert_eq!(
        rows.first().map(String::as_str),
        Some("Source      Authority status read over pinned")
    );
    assert_eq!(rows.get(1).map(String::as_str), Some("            TLS"));
    assert!(
        rows.get(2)
            .is_some_and(|row| row.starts_with("Root id     blake3:"))
    );
    assert!(
        rows.get(3)
            .is_some_and(|row| row.starts_with("            cccc"))
    );
    assert!(rows.iter().all(|row| row.len() <= 48), "{rows:?}");
    let joined: String = rows
        .iter()
        .filter_map(|row| row.trim().strip_prefix("Root id").or(Some(row.trim())))
        .collect();
    assert!(joined.contains(&id), "{rows:?}");
    assert_eq!(rows.get(rows.len() - 2).map(String::as_str), Some(""));

    // A full row is never extended by the space before a split token.
    let full = "a".repeat(30);
    for width in [31, 32] {
        let rows = wrap_words(&format!("Open: {full} {id}"), width);
        assert!(rows.iter().all(|row| row.len() <= width), "{rows:?}");
        let joined: String = rows.concat().split_whitespace().collect();
        assert!(joined.contains(&id), "{rows:?}");
    }
    assert_eq!(rows.last().map(String::as_str), Some("Note: a b"));
}

#[test]
fn a_resize_keeps_the_field_at_the_top_of_the_body() {
    let mut view = StatusView::new(&target());
    view.accept(reading(Outcome::Observed(observed(Some(7), true)), 0));
    let narrow = Size { cols: 40, rows: 6 };
    let mut steps = 0;
    while !top_body_row(&view.frame(narrow, Appearance::Plain)).starts_with("Head") {
        assert!(steps < 40, "Head never reached the top");
        view.handle(&Key::Down, narrow, || panic!("scrolling must not read"));
        steps += 1;
    }
    let tall = Size {
        cols: 80,
        rows: 100,
    };
    view.handle(&Key::Down, tall, || panic!("scrolling must not read"));
    let wide = Size { cols: 80, rows: 6 };
    let top = top_body_row(&view.frame(wide, Appearance::Plain));
    assert!(top.starts_with("Head"), "{top}");
    view.handle(&Key::Up, wide, || panic!("scrolling must not read"));
    let above = top_body_row(&view.frame(wide, Appearance::Plain));
    assert!(!above.starts_with("Head"), "{above}");
}

#[test]
fn frames_fit_wide_narrow_and_tiny_terminals() {
    let mut view = StatusView::new(&target());
    view.accept(reading(Outcome::Observed(observed(Some(7), true)), 0));

    let wide = plain(&view.frame(
        Size {
            cols: 120,
            rows: 24,
        },
        Appearance::Plain,
    ));
    for needle in [
        "Status  photos",
        "\nObserved\n",
        "Head        Sequence 7",
        "Revision    None selected",
        "R Refresh  Esc Exit",
    ] {
        assert!(wide.contains(needle), "{needle}\n{wide}");
    }
    assert!(!wide.contains("Up/Down"));

    let size = Size { cols: 40, rows: 11 };
    let narrow = plain(&view.frame(size, Appearance::Plain));
    assert!(
        narrow.contains("Endpoint: https://127.0.0.1:7469"),
        "{narrow}"
    );
    assert!(
        narrow.contains("R Refresh  Up/Down Scroll  Esc Exit"),
        "{narrow}"
    );
    assert!(!narrow.contains("tree for it."), "{narrow}");
    for _ in 0..100 {
        view.handle(&Key::Down, size, || panic!("scrolling must not read"));
    }
    let bottom = plain(&view.frame(size, Appearance::Plain));
    assert!(bottom.contains("tree for it."), "{bottom}");
    assert!(!bottom.contains("Endpoint:"), "{bottom}");
    view.handle(&Key::Up, size, || panic!("scrolling must not read"));
    let up = plain(&view.frame(size, Appearance::Plain));
    assert_ne!(up, bottom);
    assert!(up.contains("Note: The authority reports its head."), "{up}");

    for line in narrow.lines() {
        assert!(line.chars().count() <= 39, "{line:?}");
    }

    let tiny = plain(&view.frame(Size { cols: 19, rows: 5 }, Appearance::Plain));
    assert!(tiny.contains("Resize terminal"), "{tiny}");
    assert!(tiny.contains("Esc exit"), "{tiny}");
    assert!(!tiny.contains("Head"), "{tiny}");
}
