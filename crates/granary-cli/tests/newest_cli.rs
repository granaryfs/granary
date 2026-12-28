// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The output streams and exit codes of `gran newest` in the compiled binary.
//! Its answers are tested in `command::newest`.

#![cfg(unix)]

use granary_client::mount_test_fixture::{ReadRoutes, serve_read};
use granary_net::config::render_tls_pin;
use granary_net::http_fixture::{LoopbackTls, loopback_runtime};
use object_store::memory::InMemory;

#[expect(
    dead_code,
    reason = "these rows use the command, refusal and home helpers in shared test support"
)]
mod support;
use support::publication::Publication;
use support::{Home, assert_refusal, stdout};

const KEY: &str = "ed25519:0202020202020202020202020202020202020202020202020202020202020202";

#[test]
fn json_is_the_only_output_on_stdout() {
    let runtime = loopback_runtime();
    let server = LoopbackTls::start(&runtime, || {
        let store = std::sync::Arc::new(Publication::new(InMemory::new()));
        move |request: hyper::Request<hyper::body::Incoming>| {
            let store = std::sync::Arc::clone(&store);
            async move { serve_read(&store, "tools", ReadRoutes::All, &request).await }
        }
    });
    let home = Home::new();
    let pin = render_tls_pin(&server.pin);
    let endpoint = server.endpoint.clone();
    let call = |options: &[&str]| {
        let mut command = home.command();
        command.args([
            "newest",
            "tools",
            "--endpoint",
            &endpoint,
            "--publisher-key",
            KEY,
        ]);
        command.args(options);
        command
    };
    let run = |options: &[&str]| call(options).output().unwrap();
    let empty =
        "{\"schema_version\":1,\"volume\":\"tools\",\"newest\":null,\"name_confirmed\":false}\n";
    assert_eq!(stdout(run(&["--pin", &pin, "--json"])), empty);
    let ambient = call(&["--json"]).env("GRANARY_TLS_PINS", &pin).output();
    assert_eq!(stdout(ambient.unwrap()), empty);
    assert!(stdout(run(&["--pin", &pin])).starts_with("tools: no version yet. This server"));

    let refused = run(&["--json"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stderr.is_empty(), "{refused:?}");
    assert_eq!(
        String::from_utf8_lossy(&refused.stdout),
        "{\"schema_version\":1,\"volume\":null,\"error\":{\"kind\":\"usage\",\"message\":\"a volume \
         without an organization needs --pin. A configured volume is named like \
         example.com/tools\"}}\n"
    );
    assert_refusal(
        &run(&["--unknown"]),
        2,
        "gran newest: unknown option; run 'gran newest --help' for usage.",
    );

    let (reader, closed) = std::io::pipe().unwrap();
    drop(reader);
    let unread = call(&["--pin", &pin, "--json"])
        .stdout(closed)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(std::process::Child::wait_with_output)
        .unwrap();
    assert_eq!(unread.status.code(), Some(1));
    let report = String::from_utf8_lossy(&unread.stderr);
    assert!(report.starts_with("gran newest: stdout: "), "{report}");

    drop(runtime);
    let gone = run(&["--pin", &pin, "--json"]);
    assert_eq!(gone.status.code(), Some(1));
    assert!(gone.stderr.is_empty(), "{gone:?}");
    // The operating system gives the reason.
    let line = String::from_utf8_lossy(&gone.stdout);
    let start = "{\"schema_version\":1,\"volume\":\"tools\",\"error\":{\"kind\":\"unreachable\",\
                 \"message\":\"remote: ";
    assert!(line.starts_with(start), "{line}");
    assert!(line.ends_with("\"}}\n"), "{line}");
    assert_eq!(line.lines().count(), 1, "{line}");
}

#[test]
fn a_next_command_keeps_the_global_options() {
    let home = Home::new();
    let mut command = home.command();
    let output = command
        .args(["--quiet", "newest", "example.invalid/tools"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(
        text.ends_with("Then run:\n  gran --quiet newest example.invalid/tools\n"),
        "{text}"
    );
}
