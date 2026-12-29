// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::cell::{Cell, RefCell};
use std::ffi::OsStr;

use granary_core::mount_control::{
    CacheStatus, CommitFailure, CommitStopReason, PublicationStatus,
};

use super::*;
use crate::attach::status::Reason;

const NAME: &str = "example.com/tools";
/// Monday, 28 December 2026, 12:00 UTC.
const NOW: i64 = 1_798_459_200;

fn status() -> Status {
    Status {
        instance: [7; 16],
        started: NOW - 3_600,
        volume: NAME.to_owned(),
        server: Some("https://granary.example:8443".to_owned()),
        pins: vec![[1; 32]],
        publisher_key: Some([2; 32]),
        version: Some(41),
        cache: Some(CacheStatus {
            path: b"/var/cache/granary/example.com/tools".to_vec(),
            limit_bytes: 1_000,
            used_bytes: Some(10),
        }),
        unreachable_since: None,
        read_failure: None,
        publication: None,
    }
}

fn mount(path: &str, state: State) -> Mount {
    Mount {
        path: path.into(),
        name: Some(NAME.to_owned()),
        owner: Some(0),
        state,
    }
}

fn working(status: Status) -> State {
    State::Working(Mode::ReadOnly, Box::new(status))
}

fn writable(status: Status) -> State {
    let mode = Mode::Writable {
        bound_seconds: 30,
        store: b"/srv/store".to_vec(),
    };
    State::Working(mode, Box::new(status))
}

fn failed(code: ReadFailureCode, at: i64) -> Status {
    Status {
        read_failure: Some(ReadFailure { code, at }),
        ..status()
    }
}

struct Outcome {
    exit: ExitCode,
    stdout: String,
    reports: String,
}

fn call(args: &[&str], found: Found) -> Outcome {
    call_with(args, None, found)
}

fn call_with(args: &[&str], refusal: Option<&str>, found: Found) -> Outcome {
    let args: Vec<_> = args.iter().map(OsString::from).collect();
    let found = Cell::new(Some(found));
    let mut stdout = Vec::new();
    let reports = RefCell::new(String::new());
    let exit = run(
        &args,
        refusal,
        &|_| found.take().expect("asked once"),
        NOW,
        &mut stdout,
        &|message| {
            let _ = writeln!(reports.borrow_mut(), "{message}");
        },
    );
    Outcome {
        exit,
        stdout: String::from_utf8(stdout).unwrap(),
        reports: reports.into_inner(),
    }
}

/// Every state that a mount can have, and whether it is a problem.
fn states() -> Vec<(State, bool)> {
    let unreachable = Status {
        unreachable_since: Some(NOW - 7_200),
        ..status()
    };
    let mut states = vec![
        (working(status()), false),
        (writable(status()), false),
        (writable(unreachable), true),
        (State::NotAnswering, true),
        (State::ProcessGone { removable: true }, true),
        (State::ProcessGone { removable: false }, true),
    ];
    for code in [
        ReadFailureCode::Unreachable,
        ReadFailureCode::WrongPin,
        ReadFailureCode::Denied,
        ReadFailureCode::Missing,
        ReadFailureCode::Damaged,
        ReadFailureCode::Server,
        ReadFailureCode::Busy,
    ] {
        states.push((working(failed(code, NOW)), true));
    }
    states.extend(Reason::ALL.map(|reason| (State::Unknown(reason), false)));
    assert_eq!(states.len(), 22);
    states
}

/// Each row of the table alone, beside a working mount, and in each form.
#[test]
fn only_a_problem_changes_the_exit_code() {
    for (index, (_, problem)) in states().iter().enumerate() {
        let state = || states().swap_remove(index).0;
        let expected = ExitCode::from(u8::from(*problem));
        for args in [&[][..], &["--json"], &[NAME], &["/a", "--json"]] {
            let alone = call(args, Ok(vec![mount("/a", state())]));
            assert_eq!(alone.exit, expected, "{args:?}: {:?}", state());
            let beside = vec![mount("/a", working(status())), mount("/b", state())];
            assert_eq!(call(args, Ok(beside)).exit, expected);
            assert_eq!(alone.reports, "");
        }
    }
}

#[test]
fn an_empty_list_is_no_problem_but_a_missing_mount_is() {
    let none = call(&[], Ok(Vec::new()));
    assert_eq!(none.exit, ExitCode::SUCCESS);
    assert_eq!(none.stdout, "No GranaryFS mounts.\n");
    let json = call(&["--json"], Ok(Vec::new()));
    assert_eq!(json.exit, ExitCode::SUCCESS);
    assert_eq!(
        json.stdout,
        "{\"schema_version\":1,\"mounts\":[],\"error\":null}\n"
    );

    for (wanted, message) in [
        (
            "/a",
            "no GranaryFS mount at /a. Links are not followed. Run `gran status` to list the paths",
        ),
        (
            NAME,
            "no mount of example.com/tools. Run `gran status` to list the mounts",
        ),
    ] {
        let missing = call(&[wanted], Ok(Vec::new()));
        assert_eq!(missing.exit, ExitCode::FAILURE);
        assert_eq!(
            (missing.stdout.as_str(), missing.reports),
            ("", format!("gran status: {message}\n"))
        );
        let json = call(&[wanted, "--json"], Ok(Vec::new()));
        assert_eq!(json.exit, ExitCode::FAILURE);
        assert_eq!(json.reports, "");
        assert_eq!(json.stdout, refusal("no-such-mount", message));
    }
}

fn refusal(kind: &str, message: &str) -> String {
    format!(
        "{{\"schema_version\":1,\"mounts\":[],\"error\":{{\"kind\":{},\"message\":{}}}}}\n",
        quote(kind),
        quote(message)
    )
}

#[test]
fn a_refusal_is_an_answer_for_scripts() {
    for (kind, name) in [
        (Kind::MountTable, "mount-table"),
        (Kind::Credentials, "credentials"),
    ] {
        let failure = || Err((kind, "it\nfailed".to_owned()));
        let text = call(&[], failure());
        assert_eq!(text.exit, ExitCode::FAILURE);
        assert_eq!(text.stdout, "");
        assert_eq!(text.reports.lines().count(), 1, "{}", text.reports);
        let json = call(&["--json"], failure());
        assert_eq!(json.exit, ExitCode::FAILURE);
        assert_eq!(json.stdout, refusal(name, &one_line("it\nfailed")));
    }
    let usage = call(&["--json", "tools"], Ok(Vec::new()));
    assert_eq!(usage.exit, ExitCode::from(2));
    assert!(
        usage.stdout.contains("\"kind\":\"usage\""),
        "{}",
        usage.stdout
    );
    let refused = "logging options are not accepted";
    let logging = call_with(&["--json"], Some(refused), Ok(Vec::new()));
    assert_eq!(logging.exit, ExitCode::from(2));
    assert_eq!(
        logging.stdout,
        refusal("usage", "logging options are not accepted")
    );
}

fn parse_words(words: &[&str]) -> Result<Selection, String> {
    parse(&words.iter().map(OsString::from).collect::<Vec<_>>())
}

#[test]
fn a_path_is_compared_as_text() {
    let path = |path: &str| Ok(Selection::Path(path.into()));
    let here = std::env::current_dir().unwrap();
    assert_eq!(parse_words(&[]), Ok(Selection::All));
    assert_eq!(parse_words(&["--json"]), Ok(Selection::All));
    assert_eq!(parse_words(&["/a/b"]), path("/a/b"));
    assert_eq!(parse_words(&["/a//b/./c/", "--json"]), path("/a/b/c"));
    assert_eq!(parse_words(&["//a"]), path("/a"));
    assert_eq!(parse_words(&["/"]), path("/"));
    assert_eq!(parse_words(&["."]), Ok(Selection::Path(here.clone())));
    assert_eq!(
        parse_words(&["./mnt/"]),
        Ok(Selection::Path(here.join("mnt")))
    );
    assert_eq!(parse_words(&[NAME]), Ok(Selection::Name(NAME.to_owned())));
    let bytes = OsStr::from_bytes(b"/a\xff");
    assert_eq!(
        parse(&[bytes.to_owned()]),
        Ok(Selection::Path(bytes.into()))
    );

    for (words, expected) in [
        (
            &["tools"][..],
            "expected a mountpoint that starts with / or .",
        ),
        (
            &["mnt/tools"],
            "expected a mountpoint that starts with / or .",
        ),
        (&[""], "expected a mountpoint that starts with / or ."),
        (&["/a", "/b"], "expected only one mountpoint or name"),
        (&["--follow"], "unknown option"),
        (&["-j"], "unknown option"),
    ] {
        let error = parse_words(words).unwrap_err();
        assert!(error.starts_with(expected), "{words:?}: {error}");
    }
    let mut cases = 0;
    for path in ["..", "../b", "/a/..", "/a/../b", "./.."] {
        assert_eq!(
            parse_words(&[path]).unwrap_err(),
            "'..' cannot be followed without opening the path: give the path that gran status lists",
            "{path}"
        );
        cases += 1;
    }
    assert_eq!(cases, 5);
}

/// The names of all fields of the JSON object that starts here, in order, with
/// objects inside left out.
fn keys(json: &str) -> Vec<&str> {
    let mut keys = Vec::new();
    let (mut depth, mut quoted, mut escaped, mut start) = (0, false, false, 0);
    for (index, byte) in json.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' if quoted => {
                quoted = false;
                if depth == 1 && json.as_bytes().get(index + 1) == Some(&b':') {
                    keys.push(&json[start..index]);
                }
            }
            b'"' => (quoted, start) = (true, index + 1),
            _ if quoted => (),
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => (),
        }
    }
    assert_eq!((depth, quoted), (0, false), "{json}");
    keys
}

#[test]
fn every_mount_has_every_field() {
    let expected = [
        "path",
        "path_hex",
        "volume",
        "name_confirmed",
        "owner",
        "state",
        "reason",
        "problem",
        "next_command",
        "mode",
        "version",
        "started",
        "server",
        "cache_path",
        "cache_limit_bytes",
        "cache_used_bytes",
        "store_path",
        "server_unreachable_since",
        "last_failed_read",
        "commits_stalled_since",
        "commits_stopped",
        "unpublished_files",
        "unpublished_bytes",
        "unpublished_changes",
        "publication_unsettled",
        "last_failed_commit",
    ];
    for (state, problem) in states() {
        let mount = mount("/a", state);
        let json = mount_json(&mount, NOW);
        assert_eq!(keys(&json), expected, "{json}");
        assert!(json.contains(&format!("\"problem\":{problem}")), "{json}");
        let reason = !json.contains("\"reason\":null,\"problem\"");
        assert_eq!(reason, !json.contains("\"state\":\"working\""), "{json}");
    }
}

#[test]
fn the_json_of_a_mount_is_complete() {
    let mut said = failed(ReadFailureCode::Unreachable, NOW - 60);
    said.unreachable_since = Some(NOW - 120);
    let json = call(&["--json"], Ok(vec![mount("/a", writable(said))]));
    let expected = concat!(
        r#"{"schema_version":1,"mounts":[{"path":"/a","path_hex":null,"#,
        r#""volume":"example.com/tools","name_confirmed":true,"owner":0,"#,
        r#""state":"working","reason":null,"problem":true,"#,
        r#""next_command":"gran newest example.com/tools","mode":"writable","version":41,"#,
        r#""started":"2026-12-28T11:00:00Z","server":"https://granary.example:8443","#,
        r#""cache_path":"/var/cache/granary/example.com/tools","cache_limit_bytes":1000,"#,
        r#""cache_used_bytes":10,"store_path":"/srv/store","#,
        r#""server_unreachable_since":"2026-12-28T11:58:00Z","#,
        r#""last_failed_read":{"reason":"unreachable","at":"2026-12-28T11:59:00Z"},"#,
        r#""commits_stalled_since":null,"commits_stopped":null,"unpublished_files":null,"#,
        r#""unpublished_bytes":null,"unpublished_changes":null,"publication_unsettled":null,"last_failed_commit":null}],"#,
        r#""error":null}"#,
        "\n"
    );
    assert_eq!(json.stdout, expected);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the text, JSON and exit cases share the same publication rows"
)]
fn writable_publication_status_distinguishes_pending_work_from_problems() {
    for (publication, problem, text) in [
        (
            PublicationStatus {
                unpublished_files: 3,
                unpublished_bytes: 12_000_000,
                unpublished_changes: true,
                ..PublicationStatus::default()
            },
            false,
            "3 files (12000000 bytes) not published",
        ),
        (
            PublicationStatus {
                unpublished_files: 1,
                unpublished_changes: true,
                ..PublicationStatus::default()
            },
            false,
            "1 file (0 bytes) not published",
        ),
        (
            PublicationStatus {
                last_failure: Some(CommitFailure { code: 116, at: NOW }),
                ..PublicationStatus::default()
            },
            true,
            "a commit failed at 2026-12-28 12:00:00 UTC: the mount lost writer ownership",
        ),
        (
            PublicationStatus {
                unpublished_changes: true,
                ..PublicationStatus::default()
            },
            false,
            "changes to names or permissions not published",
        ),
        (
            PublicationStatus {
                unsettled: true,
                ..PublicationStatus::default()
            },
            true,
            "publication unsettled",
        ),
        (
            PublicationStatus {
                stopped: Some(CommitStopReason::StoreFailed),
                ..PublicationStatus::default()
            },
            true,
            "commits stopped",
        ),
        (
            PublicationStatus {
                stopped: Some(CommitStopReason::OwnershipRefused),
                ..PublicationStatus::default()
            },
            true,
            "commits stopped: the server refused writer ownership",
        ),
        (
            PublicationStatus {
                stopped: Some(CommitStopReason::ViewClosed),
                stalled_since: Some(NOW),
                last_failure: Some(CommitFailure { code: 13, at: NOW }),
                ..PublicationStatus::default()
            },
            true,
            "commits stopped: the served view is closed",
        ),
        (
            PublicationStatus {
                stalled_since: Some(NOW),
                last_failure: Some(CommitFailure { code: 13, at: NOW }),
                ..PublicationStatus::default()
            },
            true,
            "commits stalled since 2026-12-28 12:00:00 UTC: access was refused",
        ),
    ] {
        let said = Status {
            publication: Some(publication),
            ..status()
        };
        let listed = call(&[], Ok(vec![mount("/mnt/tools", writable(said.clone()))]));
        assert!(listed.stdout.contains(text), "{}", listed.stdout);
        let json = call(&["--json"], Ok(vec![mount("/mnt/tools", writable(said))]));
        assert_eq!(
            json.exit,
            if problem {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        );
        assert_eq!(listed.exit, json.exit);
        if publication.stopped.is_some() {
            assert!(!listed.stdout.contains("commits stalled since"));
            assert!(!listed.stdout.contains("access was refused"));
        }
        if let Some(failure) = publication.last_failure {
            assert!(
                json.stdout.contains(&format!(
                    r#""last_failed_commit":{{"code":{},"at":"2026-12-28T12:00:00Z"}}"#,
                    failure.code
                )),
                "{}",
                json.stdout
            );
        }
        if publication.stalled_since.is_some() {
            assert!(
                json.stdout
                    .contains(r#""commits_stalled_since":"2026-12-28T12:00:00Z""#)
            );
        }
        if let Some(reason) = publication.stopped {
            let name = match reason {
                CommitStopReason::OwnershipRefused => "ownership-refused",
                CommitStopReason::StoreFailed => "store-failed",
                CommitStopReason::ViewClosed => "view-closed",
            };
            assert!(
                json.stdout
                    .contains(&format!(r#""commits_stopped":"{name}""#))
            );
        }
        let command = if problem {
            "\"gran newest example.com/tools\""
        } else {
            "null"
        };
        assert!(json.stdout.contains(&format!("\"next_command\":{command}")));
        assert!(json.stdout.contains(&format!(
            "\"unpublished_files\":{}",
            publication.unpublished_files
        )));
        assert!(json.stdout.contains(&format!(
            "\"unpublished_bytes\":{}",
            publication.unpublished_bytes
        )));
        assert!(json.stdout.contains(&format!(
            "\"unpublished_changes\":{}",
            publication.unpublished_changes
        )));
        assert!(json.stdout.contains(&format!(
            "\"publication_unsettled\":{}",
            publication.unsettled
        )));
    }
}

#[test]
fn commit_failure_text_includes_an_unknown_number() {
    assert_eq!(super::commit_failure_text(65535), "error 65535");
}

/// Reports a commit problem with an unknown amount in text, JSON and the exit code.
#[test]
fn an_unsettled_publication_with_unknown_work_is_a_problem() {
    let said = Status {
        publication: Some(PublicationStatus {
            unsettled: true,
            unpublished_unknown: true,
            ..PublicationStatus::default()
        }),
        ..status()
    };
    let listed = call(&[], Ok(vec![mount("/mnt/tools", writable(said.clone()))]));
    assert_eq!(listed.exit, ExitCode::FAILURE);
    assert!(
        listed
            .stdout
            .contains("publication unsettled, amount of unpublished work unknown")
    );
    let json = call(&["--json"], Ok(vec![mount("/mnt/tools", writable(said))]));
    assert_eq!(json.exit, ExitCode::FAILURE);
    assert!(json.stdout.contains(concat!(
        r#""unpublished_files":null,"unpublished_bytes":null,"#,
        r#""unpublished_changes":null,"publication_unsettled":true"#
    )));
}

/// Paths can hold every byte except NUL. The text shows them on one line, and
/// JSON gives the exact bytes.
#[test]
fn a_path_that_is_not_utf_8_stays_exact() {
    let mut odd = mount("/a", State::NotAnswering);
    odd.path = OsStr::from_bytes(b"/a\xff\nb").into();
    let json = mount_json(&odd, NOW);
    assert!(
        json.starts_with(r#"{"path":"/a\\xff\nb","path_hex":"2f61ff0a62","#),
        "{json}"
    );
    let text = list(&[odd], NOW);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("/a\\xff"), "{text}");
}

#[test]
fn a_lost_server_counts_for_five_minutes() {
    for code in [ReadFailureCode::Unreachable, ReadFailureCode::Busy] {
        let after = |age| mount("/a", working(failed(code, NOW - age)));
        for (age, problem) in [(0, true), (299, true), (300, false), (3_600, false)] {
            let mount = after(age);
            assert_eq!(has_problem(&mount, NOW), problem, "{code:?} {age}");
            assert_eq!(next_command(&mount, NOW).is_some(), problem);
            let text = state_text(&mount);
            assert!(text.starts_with("a read failed at 2026-12-28 1"), "{text}");
        }
        // A clock that was set back does not hide it.
        assert!(has_problem(&after(-60), NOW));
    }
    // These need someone to act, however old they are.
    for code in [
        ReadFailureCode::WrongPin,
        ReadFailureCode::Denied,
        ReadFailureCode::Missing,
        ReadFailureCode::Damaged,
        ReadFailureCode::Server,
    ] {
        assert!(has_problem(&mount("/a", working(failed(code, 0))), NOW));
    }
}

/// A writable mount that lost the server gets the same command as after a failed
/// read, and under the same conditions.
#[test]
fn a_lost_server_has_a_next_command() {
    let lost = |change: &dyn Fn(&mut Status)| {
        let mut status = status();
        status.unreachable_since = Some(NOW - 7_200);
        change(&mut status);
        next_command(&mount("/a", writable(status)), NOW)
    };
    let command = Some(format!("gran newest {NAME}"));
    assert_eq!(lost(&|_| ()), command);
    // An old failed read does not take it away.
    let old = |status: &mut Status| {
        *status = failed(ReadFailureCode::Unreachable, NOW - 3_600);
        status.unreachable_since = Some(NOW - 7_200);
    };
    assert_eq!(lost(&old), command);
    let plain = |status: &mut Status| status.volume = "tools".to_owned();
    assert_eq!(
        lost(&plain),
        Some(format!(
            "gran newest tools --endpoint 'https://granary.example:8443' \
             --pin sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= --publisher-key ed25519:{}",
            "02".repeat(32)
        ))
    );
    assert_eq!(
        lost(&|status| {
            plain(status);
            status.publisher_key = None;
        }),
        None
    );
}

/// The next command after a failed read names the server too, where the options
/// of the mount are needed.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_read_shows_no_secret() {
    for (endpoint, shown) in [
        (
            "https://SECRET:SECRET@example.com/base?token=SECRET",
            Some("https://example.com/base"),
        ),
        // This names the host `alice`, and everything behind it is a path.
        ("https://alice:443/SECRET@example.com/base", None),
    ] {
        let found = || {
            let status = Status {
                read_failure: Some(ReadFailure {
                    code: ReadFailureCode::Denied,
                    at: NOW,
                }),
                ..crate::attach::mount_answer(endpoint)
            };
            assert_eq!(status.server.as_deref(), shown);
            let mut found = mount("/a", working(status));
            found.name = None;
            found
        };
        let command = shown.map(|shown| {
            format!(
                "gran newest vol --endpoint '{shown}' --pin {} --publisher-key ed25519:{}",
                crate::tests::a_pin(),
                "21".repeat(32)
            )
        });
        assert_eq!(next_command(&found(), NOW), command);
        for args in [&["/a"][..], &["/a", "--json"]] {
            let answer = call(args, Ok(vec![found()]));
            let text = [answer.stdout, answer.reports].concat();
            assert!(
                !text.contains("SECRET") && !text.contains("alice"),
                "{text}"
            );
            assert_eq!(text.contains("gran newest"), command.is_some(), "{text}");
            assert!(
                command
                    .as_ref()
                    .is_none_or(|command| text.contains(command)),
                "{text}"
            );
        }
    }
}

#[test]
fn the_next_command_fits_the_mount() {
    let gone = |path: &str, removable| mount(path, State::ProcessGone { removable });
    let next = |mount: &Mount| next_command(mount, NOW);
    assert_eq!(
        next(&gone("/mnt/it's", true)).as_deref(),
        Some(r"gran umount '/mnt/it'\''s'")
    );
    assert_eq!(next(&gone("/a", false)), None);
    let mut odd = gone("/a", true);
    odd.path = OsStr::from_bytes(b"/a\xff").into();
    assert_eq!(next(&odd), None, "no shell word for these bytes");

    let bad = |change: &dyn Fn(&mut Status)| {
        let mut status = failed(ReadFailureCode::Denied, NOW);
        status.volume = "tools".to_owned();
        change(&mut status);
        next(&mount("/a", working(status)))
    };
    let complete = bad(&|_| ()).unwrap();
    let words: Vec<_> = complete.split(' ').collect();
    assert_eq!(words[..3], ["gran", "newest", "tools"], "{complete}");
    for option in ["--endpoint", "--pin", "--publisher-key"] {
        assert_eq!(
            words.iter().filter(|word| **word == option).count(),
            1,
            "{complete}"
        );
    }
    assert_eq!(bad(&|status| status.server = None), None);
    assert_eq!(bad(&|status| status.pins.clear()), None);
    assert_eq!(bad(&|status| status.publisher_key = None), None);
    assert_eq!(
        next(&mount("/a", working(status()))),
        None,
        "nothing is wrong"
    );
    // Nothing that a wrong process or table says becomes a command.
    let odd = bad(&|status| status.volume = "$(reboot)".to_owned());
    assert_eq!(odd, None);
}

#[test]
fn a_list_has_one_line_for_each_mount() {
    let mut unnamed = mount("/mnt/old", State::ProcessGone { removable: true });
    unnamed.name = None;
    let mut foreign = mount("/x", State::Unknown(Reason::OtherUser));
    foreign.owner = Some(1_000);
    let table = list(
        &[mount("/mnt/tools", working(status())), unnamed, foreign],
        NOW,
    );
    assert_eq!(
        table,
        "/mnt/tools   example.com/tools   user 0      read-only   version 41   working\n\
         /mnt/old     ?                   user 0      ?           ?            its process has ended\n  \
           next: gran umount '/mnt/old'\n\
         /x           example.com/tools   user 1000   ?           ?            unknown: it belongs to another user"
    );
}

#[test]
fn details_say_who_gave_the_name() {
    let known = details(&[mount("/a", writable(status()))], NOW);
    assert_eq!(
        known,
        "/a: working\n  \
           volume: example.com/tools\n  \
           user: 0\n  \
           mode: writable\n  \
           version: 41\n  \
           started: 2026-12-28 11:00:00 UTC\n  \
           server: https://granary.example:8443\n  \
           cache: /var/cache/granary/example.com/tools, uses 10 of 1000 bytes\n  \
           store: /srv/store"
    );
    let silent = details(&[mount("/a", State::NotAnswering)], NOW);
    assert_eq!(
        silent,
        "/a: its process runs and does not answer\n  \
           volume: example.com/tools (only the mount table says so)\n  \
           user: 0"
    );
    // The process names another volume than the mount table.
    let mut other = status();
    other.volume = "example.com/other".to_owned();
    let other = mount("/a", working(other));
    assert!(!name_confirmed(&other));
    let text = details(std::slice::from_ref(&other), NOW);
    let line = "\n  volume: example.com/other (its process says so, and the mount table says \
                example.com/tools)\n";
    assert!(text.contains(line), "{text}");
    assert!(
        mount_json(&other, NOW).contains(r#""volume":"example.com/other","name_confirmed":false"#)
    );
    // A mount without an organization has no name in the table.
    let mut plain = mount("/a", working(status()));
    plain.name = None;
    assert!(name_confirmed(&plain));
}

/// A control character from another process cannot reach the terminal.
#[test]
fn nothing_breaks_a_line() {
    let mut said = status();
    said.server = Some("https://a\u{1b}[31m\nnext: rm".to_owned());
    said.volume = "a\nb".to_owned();
    let mount = mount("/a\r\n/b", working(said));
    for text in [
        list(std::slice::from_ref(&mount), NOW),
        details(&[mount], NOW),
    ] {
        assert!(!text.contains(['\u{1b}', '\r']), "{text:?}");
        assert!(!text.lines().any(|line| line.starts_with("next")), "{text}");
    }
}
