// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs;

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use super::*;
use crate::nix_release::tests::{Scratch, run_bounded};

const ROOT: &str = "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Reads a report about the test volume with empty stderr.
fn answer(stdout: &str, status: Option<i32>) -> Result<Option<GrainId>, NewestError> {
    let output = CommandOutput {
        status,
        stdout: stdout.into(),
        stderr: Vec::new(),
    };
    read_answer(&output, &VolumeName::new("release".into()).unwrap())
}

#[test]
fn only_a_complete_answer_about_this_volume_names_a_version() {
    let head = r#"{"schema_version":1,"volume":"release""#;
    let newest = format!(r#"{head},"name_confirmed":true,"newest":{{"seq":7,"id":"{ROOT}"}}}}"#);
    let empty = format!(r#"{head},"name_confirmed":true,"newest":null}}"#);
    let error = format!(r#"{head},"error":{{"kind":"untrusted","message":"another key"}}}}"#);
    let usage = r#"{"schema_version":1,"volume":null,"error":{"kind":"usage","message":"no pin"}}"#;

    for line_end in ["", "\n"] {
        let version = Ok(Some(ROOT.parse().unwrap()));
        assert_eq!(answer(&format!("{newest}{line_end}"), Some(0)), version);
        assert_eq!(answer(&format!("{empty}{line_end}"), Some(0)), Ok(None));
    }
    let named_usage = usage.replace("null", "\"release\"");
    for (stdout, status, reason) in [
        (&*error, 1, "another key"),
        (usage, 2, "no pin"),
        (&named_usage, 2, "no pin"),
        (
            &empty.replace("true", "false"),
            0,
            "the server did not confirm that it has a volume named release. Check --volume and \
             --endpoint",
        ),
    ] {
        assert_eq!(
            answer(stdout, Some(status)),
            Err(NewestError::Failed(format!(
                "gran newest: {reason} (exit {status}: )"
            ))),
            "{stdout}"
        );
    }

    let sequence = |seq: &str| newest.replace("\"seq\":7", seq);
    for (stdout, status) in [
        (String::new(), Some(0)),
        ("\n".into(), Some(0)),
        // Only one line, and nothing around it.
        (format!("{newest}\n\n"), Some(0)),
        (format!("a warning\n{newest}\n"), Some(0)),
        (format!("\n{newest}"), Some(0)),
        (format!(" {newest}\n"), Some(0)),
        (format!("{newest}\t\n"), Some(0)),
        (format!("{newest}\r\n"), Some(0)),
        (format!("{newest}\n{newest}\n"), Some(0)),
        (newest[..newest.len() - 1].into(), Some(0)),
        // A version and an error exclude each other, and the exit code agrees.
        (format!("{head}}}"), Some(0)),
        (newest.replace(head, &error[..error.len() - 1]), Some(0)),
        (newest.replace(head, &error[..error.len() - 1]), Some(1)),
        (newest.clone(), Some(1)),
        (newest.clone(), None),
        (error.clone(), Some(0)),
        // Status 2 and wrong usage belong together, and there is no other one.
        (error.clone(), Some(2)),
        (error.clone(), Some(3)),
        (usage.to_owned(), Some(1)),
        (named_usage.clone(), Some(1)),
        (error.clone(), None),
        // The fields have the right type and stand there once.
        (
            newest.replace("\"newest\"", "\"newest\":null,\"newest\""),
            Some(0),
        ),
        (format!("{head},\"error\":\"text\"}}"), Some(1)),
        (error.replace("\"kind\":\"untrusted\",", ""), Some(1)),
        (error.replace(",\"message\":\"another key\"", ""), Some(1)),
        (newest.replace("_version\":1", "_version\":2"), Some(0)),
        (error.replace("_version\":1", "_version\":2"), Some(1)),
        // Another volume, or none.
        (newest.replace("\"release\"", "\"other\""), Some(0)),
        (newest.replace("\"release\"", "null"), Some(0)),
        (error.replace("\"release\"", "\"other\""), Some(1)),
        (error.replace("\"release\"", "null"), Some(1)),
        (usage.replace("\"volume\":null,", ""), Some(2)),
        // Whether the server has the volume is always said.
        (newest.replace("\"name_confirmed\":true,", ""), Some(0)),
        (newest.replace("true", "false"), Some(0)),
        (empty.replace("\"name_confirmed\":true,", ""), Some(0)),
        (empty.replace("true", "null"), Some(0)),
        // A whole version.
        (sequence("\"seq\":0"), Some(0)),
        (sequence("\"seq\":18446744073709551615"), Some(0)),
        (newest.replace("\"seq\":7,", ""), Some(0)),
        (newest.replace("blake3:b", "blake3:B"), Some(0)),
        (
            format!("{head},\"name_confirmed\":true,\"newest\":\"{ROOT}\"}}"),
            Some(0),
        ),
    ] {
        let exit = status.map_or_else(|| "ended by a signal".into(), |code| format!("exit {code}"));
        assert_eq!(
            answer(&stdout, status),
            Err(NewestError::Failed(format!(
                "gran newest: it gave a wrong answer ({exit}: )"
            ))),
            "{status:?}: {stdout}"
        );
    }
}

/// Run a shell script as gran, with a limit of one second. The script writes
/// the ID of its process, and of one that it leaves behind, to `$0`.
fn run_script(script: &str) -> (io::Result<CommandOutput>, Vec<Pid>) {
    let dir = Scratch::new();
    let ids = dir.0.join("ids");
    let args = [
        "-c".into(),
        format!("echo $$ > \"$0\"; {script}").into(),
        ids.clone().into(),
    ];
    let result = run_bounded(Duration::from_secs(30), "gran was not stopped", move || {
        GranProcess::new("/bin/sh".into()).run_within(&args, Duration::from_secs(1))
    });
    let ids = fs::read_to_string(ids).unwrap();
    let ids = ids.lines().map(|id| Pid::from_raw(id.parse().unwrap()));
    (result, ids.collect())
}

#[test]
fn a_gran_that_does_not_end_is_stopped_and_waited_for() {
    for (script, reason) in [
        ("exec sleep 600", "it did not end within 1 seconds"),
        (
            "while :; do printf '%1000s' x || exit; done",
            "it printed too much",
        ),
    ] {
        let (result, ids) = run_script(script);

        assert_eq!(result.unwrap_err().to_string(), reason);
        // A zombie would still take the signal.
        assert_eq!(kill(ids[0], None), Err(Errno::ESRCH), "{script}");
    }
}

#[test]
fn a_process_that_gran_leaves_behind_does_not_delay_the_limit() {
    let (result, ids) = run_script("sleep 600 & echo $! >> \"$0\"");

    kill(ids[1], Signal::SIGKILL).expect("the process still holds the pipes");
    assert_eq!(
        result.unwrap_err().to_string(),
        "it did not end within 1 seconds"
    );
    assert_eq!(kill(ids[0], None), Err(Errno::ESRCH));
}

#[test]
fn a_long_stderr_is_read_to_its_end_and_cut() {
    let (result, _) = run_script(
        "i=0; while test $i -lt 300; do printf '%1000s' x >&2; i=$((i+1)); done; echo x",
    );

    let output = result.unwrap();
    assert_eq!((output.status, &*output.stdout), (Some(0), &b"x\n"[..]));
    assert_eq!(output.stderr.len(), STDERR_KEEP);
}
