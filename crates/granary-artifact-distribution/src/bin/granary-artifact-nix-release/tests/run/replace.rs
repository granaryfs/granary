// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Releases with `--replace` through an authority.

use super::repeat::{call_with, file_names, idle_call, killed_at, lines};
use super::*;

/// Models what gran and the authority keep. `gran newest` prints the file
/// `gran.answer`. A saved publication only goes on with the version it started
/// from, and the landed report names that version.
const GRAN: &str = r#"#!/bin/sh
if test "$1" = newest; then
    echo >> "$0.asked"
    printf '%s\n' "$@" > "$0.newest"
    cat "$0.answer"
    exit
fi
echo >> "$0.calls"
for arg; do
    test "$arg" != --replace || exit 9
    test "$previous" != --expect-root || start=$arg
    previous=$arg
done
echo 'granary-store-version 1' > "$2/granary-store" || exit 9
test -e "$2/record" || echo "$start" > "$2/record"
test "$(cat "$2/record")" = "$start" || exit 9
sed "s/START/$start/" "$0.report"
"#;

pub(super) fn replacing_args() -> Args {
    let mut flags = flags_with(&WRITER);
    flags.push("--replace".into());
    Args::parse(flags).unwrap()
}

fn args_from(start: &str) -> Args {
    Args::parse(flags_with(
        &[&WRITER[..], &["--expect-root", start]].concat(),
    ))
    .unwrap()
}

/// The version that `gran newest` names, as `--expect-root` takes it.
fn version(name: &str) -> String {
    GrainId::of(name.as_bytes()).to_string()
}

fn name_newest(fixture: &ReleaseFixture, id: &str) {
    let newest = if id == "none" {
        "null".into()
    } else {
        format!(r#"{{"seq":2,"id":"{id}"}}"#)
    };
    let answer = format!(
        r#"{{"schema_version":1,"volume":"release","name_confirmed":true,"newest":{newest}}}"#
    );
    fs::write(fixture.gran.with_extension("answer"), answer).unwrap();
}

/// A release on a volume whose newest version is `id`.
fn fixture_on(dir: &Path, id: &str) -> ReleaseFixture {
    let fixture = ReleaseFixture::with_report(dir, &landed_report(), "");
    fs::write(&fixture.gran, GRAN).unwrap();
    let report = authority_report(
        "release",
        3,
        &version("signed root"),
        &scripted_manifest(),
        "START",
    );
    fs::write(fixture.gran.with_extension("report"), report).unwrap();
    name_newest(&fixture, id);
    fixture
}

fn start_of(fixture: &ReleaseFixture) -> serde_json::Value {
    fixture.read_state()["run"]["start"].clone()
}

#[test]
fn a_release_names_the_version_that_was_the_newest_before_nix_ran() {
    for id in [version("newest"), "none".into()] {
        let dir = Scratch::new();
        let fixture = fixture_on(&dir.0, &id);
        let mut args = replacing_args();
        args.publisher_keys.insert(0, NEXT_PUBLISHER.into());

        let receipt = call_with(&fixture, args).unwrap();

        assert_eq!(receipt, fixture.expected_receipt());
        fixture.assert_receipt();
        assert_eq!(lines(&fixture, "asked"), 1);
        assert_eq!(
            fs::read_to_string(fixture.gran.with_extension("newest")).unwrap(),
            format!(
                "newest\nrelease\n--publisher-key\n{NEXT_PUBLISHER}\n--publisher-key\n{PUBLISHER}\n\
                 --endpoint\n{ENDPOINT}\n--pin\n{}\n--pin\n{}\n--json\n",
                PINS[0], PINS[1]
            )
        );
        assert_eq!(
            start_of(&fixture),
            serde_json::json!({"given": "--replace", "root": id})
        );
    }
}

#[test]
fn nothing_starts_without_a_version_and_the_same_command_can_go_on() {
    const OLD: &str = "gran: unknown command; run 'gran --help' for usage.";
    const UNREACHABLE: &str = r#"{"schema_version":1,"volume":"release","error":{"kind":"unreachable","message":"no answer"}}"#;
    const UNCONFIRMED: &str =
        r#"{"schema_version":1,"volume":"release","name_confirmed":false,"newest":null}"#;
    let dir = Scratch::new();
    let fixture = fixture_on(&dir.0, "none");
    let gran = fixture.gran.display();
    let too_old = format!(
        "{gran} is too old for --replace with an authority: it has no `gran newest`. Nothing was \
         published. Give --gran a newer one"
    );
    for (answer, exit, stderr, expected) in [
        ("", 2, OLD, too_old),
        (
            "",
            2,
            "gran: a wrong logging option",
            format!(
                "gran newest: it gave a wrong answer (exit 2: gran: a wrong logging option)\
                 {NOT_PUBLISHED}"
            ),
        ),
        (
            UNREACHABLE,
            1,
            "",
            format!("gran newest: no answer (exit 1: ){NOT_PUBLISHED}"),
        ),
        (
            UNCONFIRMED,
            0,
            "",
            format!(
                "gran newest: the server did not confirm that it has a volume named release. \
                 Check --volume and --endpoint (exit 0: ){NOT_PUBLISHED}"
            ),
        ),
    ] {
        fs::write(fixture.gran.with_extension("answer"), answer).unwrap();
        fs::write(fixture.gran.with_extension("stderr"), stderr).unwrap();
        let end = format!("cat \"$0.stderr\" >&2\n    exit {exit}\n");
        fs::write(&fixture.gran, GRAN.replacen("exit\n", &end, 1)).unwrap();

        let error = call_with(&fixture, replacing_args()).unwrap_err();

        assert_eq!(error, expected);
        assert_eq!(fixture.nix_version_runs.get(), 0);
        assert_eq!(file_names(&fixture.out), ["lock"]);
        assert_eq!(lines(&fixture, "calls"), 0);
    }

    fs::write(&fixture.gran, GRAN).unwrap();
    name_newest(&fixture, &version("newest"));
    call_with(&fixture, replacing_args()).unwrap();
}

/// Checks the advice when the first read of the newest version needs another key.
#[test]
fn a_fresh_replace_with_an_unknown_signer_gives_signer_advice() {
    // The kind also covers bad signatures. Keep the more specific words tied
    // to the UnknownSigner arm in gran's newest report.
    let newest = include_str!("../../../../../../granary-cli/src/command/newest.rs");
    assert!(newest.contains(
        "PublishError::UnknownSigner { seq } => Refusal::new(\n            Kind::Untrusted,\n            \
         format_args!(\"version {seq} is not signed with a trusted publisher key\")"
    ));
    let dir = Scratch::new();
    let fixture = fixture_on(&dir.0, "none");
    for (message, advice) in [
        (
            "version 5 is not signed with a trusted publisher key",
            ". Nothing was published. Get the newest version's key from its owner over a channel \
             you trust. Verify the version with it. Start again with --replace, a new --output-dir \
             and that key as one more --publisher-key",
        ),
        ("root 5: signature verification failed", NOT_PUBLISHED),
    ] {
        fs::write(
            &fixture.gran,
            format!(
                "#!/bin/sh\nPATH=\"${{0%/*}}\"\nexport PATH\n\
                 if test \"$1\" != newest; then echo call >> \"$0.calls\"; exit 9; fi\n\
                 printf '%s\\n' '{{\"schema_version\":1,\"volume\":\"release\",\"error\":\
                 {{\"kind\":\"untrusted\",\"message\":\"{message}\"}}}}'\nexit 1\n"
            ),
        )
        .unwrap();

        let error = call_with(&fixture, replacing_args()).unwrap_err();

        assert_eq!(fixture.nix_version_runs.get(), 0);
        assert_eq!(file_names(&fixture.out), ["lock"]);
        assert_eq!(lines(&fixture, "calls"), 0);
        assert_eq!(error, format!("gran newest: {message} (exit 1: ){advice}"));
    }
}

#[test]
fn a_recorded_stop_asks_for_no_version() {
    let dir = Scratch::new();
    let fixture = fixture_on(&dir.0, "none");
    let interrupts = Interrupts::default();
    interrupts.record_stop(nix::libc::SIGTERM);

    let result =
        fixture.run_with_verifier(replacing_args(), &interrupts, |_, _, _, _, _, _| Ok(None));

    assert_eq!(result, Err(format!("stop requested{NOT_PUBLISHED}")));
    assert_eq!(lines(&fixture, "asked"), 0);
}

#[test]
fn a_repeat_after_any_kill_keeps_the_saved_version() {
    let (first, later) = (version("first"), version("later"));
    // Before the version was saved, and after it.
    let (mut before, mut after) = (0, 0);
    for at in 0.. {
        let dir = Scratch::new();
        let fixture = fixture_on(&dir.0, &first);
        let killed = killed_at(&dir.0, at);
        let saved = fixture.out.join("run.json").exists();
        let asked = lines(&fixture, "asked");
        assert!(saved || lines(&fixture, "calls") == 0, "point {at}");
        // A question before the repeat would find another version.
        name_newest(&fixture, &later);

        let receipt = call_with(&fixture, replacing_args())
            .unwrap_or_else(|error| panic!("point {at}: {error}"));

        assert_eq!(receipt, fixture.expected_receipt());
        let expected = if saved { &first } else { &later };
        assert_eq!(start_of(&fixture)["root"], **expected, "point {at}");
        assert_eq!(lines(&fixture, "asked"), asked + usize::from(!saved));
        if !killed {
            break;
        }
        *(if saved { &mut after } else { &mut before }) += 1;
    }
    assert!(before > 0, "no kill before the version was saved");
    assert!(after > 0, "no kill after the version was saved");
}

/// Only a run without an authority has no version. Asking again could give
/// another one than the run started from.
#[test]
fn a_saved_run_without_a_version_is_refused() {
    let dir = Scratch::new();
    let fixture = landed_on(&dir.0, replacing_args());
    let attempt = fixture.out.join("attempt-000000");
    fs::create_dir(&attempt).unwrap();
    let path = fixture.out.join("run.json");
    for step in ["preparing", "publishing"] {
        let mut state = fixture.read_state();
        state["step"] = step.into();
        state["run"]["start"]["root"] = serde_json::Value::Null;
        fs::write(&path, state.to_string()).unwrap();

        let error = call_with(&fixture, replacing_args()).unwrap_err();

        assert!(error.contains("a damaged starting version"), "{error}");
        assert!(error.contains("Nothing was changed"), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), state.to_string());
        assert!(attempt.is_dir());
        assert_eq!(lines(&fixture, "asked"), 1);
        assert_eq!(lines(&fixture, "calls"), 1);
    }
}

/// Leaves a run that landed on the version `newest`, but was not verified.
fn landed_on(dir: &Path, args: Args) -> ReleaseFixture {
    let fixture = fixture_on(dir, &version("newest"));
    let verify = |_: &mut _, _: &_, _: &_, _: &_, _: &_, _: &_| Err("no FUSE".into());
    fixture
        .run_with_verifier(args, &Interrupts::default(), verify)
        .unwrap_err();
    fixture
}

#[test]
fn a_repeat_with_the_other_option_is_refused() {
    let id = version("newest");
    for (first, repeat, saved, asked) in [
        (
            replacing_args(),
            args_from(&id),
            format!("--replace of {id}"),
            id.clone(),
        ),
        (
            args_from(&id),
            replacing_args(),
            id.clone(),
            "--replace".into(),
        ),
    ] {
        let dir = Scratch::new();
        let fixture = landed_on(&dir.0, first);

        let error = idle_call(&fixture, repeat).unwrap_err();

        assert!(
            error.contains(&format!(
                "belongs to a run with another starting version (--expect-root or --replace): it \
                 has {saved:?}, and this call has {asked:?}. Nothing was changed"
            )),
            "{error}"
        );
    }
}

#[test]
fn a_repeat_without_an_option_goes_on_with_the_saved_version() {
    for first in [replacing_args(), args_from(&version("newest"))] {
        let dir = Scratch::new();
        let fixture = landed_on(&dir.0, first);
        let start = start_of(&fixture);

        let args = Args::parse(flags_with(&WRITER)).unwrap();
        let receipt = call_with(&fixture, args).unwrap();

        assert_eq!(receipt, fixture.expected_receipt());
        assert_eq!(start_of(&fixture), start);
        assert_eq!(start["root"], version("newest"));
    }
}

/// The arguments of a call that names the files and the closure of `fixture`.
fn real_flags(fixture: &ReleaseFixture, out: &Path, extra: &[&str]) -> Vec<OsString> {
    let mut flags = flags_with(&[&WRITER[..], extra].concat());
    for (name, value) in [
        ("--gran", fixture.gran.clone().into()),
        ("--key-seed", fixture.seed.clone().into()),
        ("--root", format!("/nix/store/{NAME}").into()),
        (
            "--trusted-public-key",
            trusted_public_key().to_string().into(),
        ),
        ("--output-dir", out.into()),
    ] {
        let option = flags.iter().position(|flag| flag == name).unwrap();
        flags[option + 1] = value;
    }
    flags
}

/// The words of a command that a message shows, as a shell reads them.
fn shell_words(command: &str) -> Vec<OsString> {
    let (change_dir, command) = command.trim_start().split_once(" && ").unwrap();
    assert!(change_dir.starts_with("cd "), "{change_dir}");
    let output = Command::new("/bin/sh")
        .env("PATH", "")
        .args([
            "-c",
            &format!("{change_dir} && set -- {command} && printf '%s\\0' \"$@\""),
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .split_terminator('\0')
        .map(OsString::from)
        .collect()
}

#[test]
fn a_refusal_after_another_release_gives_the_next_command() {
    const REASON: &str = "This release does not start from the newest version. Start again with \
                          this command, which replaces the version that is the newest one then:";
    let dir = Scratch::new();
    let mut fixture = fixture_on(&dir.0, &version("newest"));
    // An option cannot begin like this, but the name of a directory can.
    let odd = fixture.out.with_file_name("-");
    for (out, answer, diagnostic) in [
        (odd, None, Some("release has moved on to seq=3 id=blake3:")),
        (
            fixture.out.with_file_name("out"),
            Some((409, "stale-base")),
            None,
        ),
        (
            fixture.out.with_file_name("empty"),
            None,
            Some("release is not empty. Its newest version is seq=1 id=blake3:"),
        ),
    ] {
        fixture.out = out;
        let report = unlanded_report("release", "refused", answer, diagnostic, false);
        fs::write(fixture.gran.with_extension("report"), report).unwrap();
        fs::write(&fixture.gran, format!("{GRAN}exit 4\n")).unwrap();
        let beside = |number: u32| {
            let mut name = fixture.out.file_name().unwrap().to_owned();
            name.push(format!("-{number}"));
            fixture.out.with_file_name(name)
        };

        // A repeat can leave out the option.
        for (next, extra) in [(2, &["--replace"][..]), (3, &[])] {
            let args = Args::parse(real_flags(&fixture, &fixture.out, extra)).unwrap();
            let error = call_with(&fixture, args).unwrap_err();

            let (reason, command) = error.split_once("\n  ").unwrap();
            assert!(reason.contains("nothing was published: "), "{error}");
            assert!(reason.ends_with(REASON), "{error}");
            let cause = diagnostic.unwrap_or("server_answer=\"stale-base\"");
            assert!(reason.contains(cause), "{error}");
            let words = shell_words(command);
            let program = std::env::current_exe().unwrap().canonicalize().unwrap();
            assert_eq!(words[0], program.as_os_str());
            // The same options in the same order, with these two at the end.
            let mut expected = real_flags(&fixture, &fixture.out, &["--replace", "--output-dir"]);
            let out = expected.iter().position(|arg| arg == "--output-dir");
            expected.drain(out.unwrap()..out.unwrap() + 2);
            expected.push(beside(next).into());
            assert_eq!(words[1..], expected);
            let again = Args::parse(words[1..].to_vec()).unwrap();
            assert_eq!(
                (again.output_dir, again.replace),
                (beside(next), Replace::Newest)
            );

            // The next message must not name a directory that was used, or
            // that is only a broken link.
            std::os::unix::fs::symlink("nowhere", beside(next)).unwrap();
        }
    }
}

#[test]
fn an_error_while_saving_does_not_change_the_next_command() {
    let dir = Scratch::new();
    let fixture = fixture_on(&dir.0, &version("newest"));
    let answer = Some((409, "stale-base"));
    let report = unlanded_report("release", "refused", answer, None, false);
    fs::write(fixture.gran.with_extension("report"), report).unwrap();
    let blocking = format!("{GRAN}mkdir \"${{2%/*}}/publish.stdout\"\nexit 4\n");
    fs::write(&fixture.gran, blocking).unwrap();

    let args = Args::parse(real_flags(&fixture, &fixture.out, &["--replace"])).unwrap();
    let error = call_with(&fixture, args).unwrap_err();

    let [_, command, saving] = error.lines().collect::<Vec<_>>()[..] else {
        panic!("not three lines: {error}");
    };
    let words = shell_words(command);
    let again = Args::parse(words[1..].to_vec()).unwrap();
    assert_eq!(again.output_dir, fixture.out.with_file_name("out-2"));
    assert!(saving.starts_with("save publish.stdout: "), "{error}");
}

#[test]
fn another_refusal_does_not_give_the_next_command() {
    for (answer, diagnostic, step) in [
        (
            Some((413, "publish-work-limit")),
            None,
            "Publish a smaller closure, then start again with a new --output-dir",
        ),
        (
            Some((400, "invalid-candidate")),
            None,
            "for this volume, then start again with a new --output-dir",
        ),
        (
            Some((403, "not-enrolled")),
            Some("release has moved on to seq=3"),
            "at the authority, then start again with a new --output-dir",
        ),
        (
            None,
            // The name of this volume ends in the one of the release.
            Some("other-release has moved on to seq=3"),
            "Correct the cause, then start again with a new --output-dir",
        ),
    ] {
        let dir = Scratch::new();
        let fixture = fixture_on(&dir.0, "none");
        let report = unlanded_report("release", "refused", answer, diagnostic, false);
        fs::write(fixture.gran.with_extension("report"), report).unwrap();
        fs::write(&fixture.gran, format!("{GRAN}exit 4\n")).unwrap();

        let error = call_with(&fixture, replacing_args()).unwrap_err();

        assert!(error.ends_with(step), "{error}");
    }
}

#[test]
fn without_an_authority_a_repeat_must_have_the_same_option() {
    const MOVED: &str = "release has moved on to seq=3";
    let mut replacing = flags();
    replacing.push("--replace".into());
    let args = |flags: &[OsString]| Args::parse(flags.to_vec()).unwrap();
    let dir = Scratch::new();
    let report = unlanded_report("release", "refused", None, Some(MOVED), false);
    let fixture = ReleaseFixture::with_report(&dir.0, &report, "exit 4");

    let first = call_with(&fixture, args(&replacing)).unwrap_err();
    let without = idle_call(&fixture, args(&flags())).unwrap_err();
    let same = idle_call(&fixture, args(&replacing)).unwrap_err();

    assert!(!first.contains("--output-dir'"), "{first}");
    assert!(
        without.contains(
            "another starting version (--expect-root or --replace): it has \"--replace\", and \
             this call has \"none\""
        ),
        "{without}"
    );
    assert!(same.contains("it has no authority"), "{same}");
}
