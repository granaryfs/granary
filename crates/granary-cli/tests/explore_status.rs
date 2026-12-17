// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran explore --status` against a local pinned-TLS authority fixture.
//!
//! The fixture answers `GET /volume/<name>/status` from a script, encoding
//! observations with `granary_core`'s own status codec. The compiled binary
//! runs in a real pseudo-terminal driven by `fixtures/explore_status_pty.py`.
//! The fixture records requests so the tests can distinguish explicit
//! refreshes and revision opens from navigation within an opened revision.

#![cfg(unix)]

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use granary_client::mount_test_fixture::{ReadRoutes, serve_read};
use granary_core::authlog::{EPOCH_LEN, Epoch};
use granary_core::authority_answer::{self, Head, LAST_CANDIDATE_SEQ, OpenPosition, VolumeStatus};
use granary_core::hash::GrainId;
use granary_core::identity::WriterIdentity;
use granary_core::overlay_discard::hex;
use granary_core::root::{Timestamp, VolumeName};
use granary_core::rootstore::RootStore as _;
use granary_net::http_fixture::{LoopbackTls, loopback_runtime};
use granary_store::crypto::SigningKey;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use object_store::memory::InMemory;

#[expect(
    dead_code,
    reason = "explore status uses the command and home helpers in shared test support"
)]
mod support;
use support::publication::{Publication, assert_partial_bin_response, populated_bin};
use support::{Home, gran_command};

const STATUS_MEDIA: &str = "application/vnd.granary.volume-status.v1";

type PublishedStore = Arc<Publication>;

#[derive(Clone, Copy)]
enum Answer {
    Observed(VolumeStatus),
    /// An observation sent only after a delay, so a read stays pending.
    Slow(VolumeStatus),
    /// An observation held far longer than any test step: the view must
    /// exit on Esc without waiting for it.
    Stall(VolumeStatus),
    Identified(u16, &'static str),
    WrongMedia,
    Drop,
}

struct Fixture {
    server: LoopbackTls,
    pin: String,
    reads: Arc<AtomicUsize>,
    paths: Arc<Mutex<Vec<String>>>,
    _runtime: tokio::runtime::Runtime,
}

fn status(seq: u64, open: bool) -> VolumeStatus {
    with_head(
        Some(Head::new(Some((seq, GrainId::of(b"published root"))))),
        open,
    )
}

fn with_head(head: Option<Head>, open: bool) -> VolumeStatus {
    VolumeStatus {
        epoch: Epoch::from_bytes([0x5a; EPOCH_LEN]),
        head,
        open: open.then(|| OpenPosition {
            entry_seq: 12,
            candidate_id: GrainId::of(b"candidate"),
        }),
    }
}

fn respond(answer: Answer) -> Result<Response<Full<Bytes>>, std::io::Error> {
    let response = |code: u16, media: Option<&str>, token: Option<&str>, body: Vec<u8>| {
        let mut builder = Response::builder()
            .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
        if let Some(media) = media {
            builder = builder.header("content-type", media);
        }
        if let Some(token) = token {
            builder = builder.header("granary-error", token);
        }
        builder
            .body(Full::new(Bytes::from(body)))
            .map_err(std::io::Error::other)
    };
    match answer {
        Answer::Observed(value) | Answer::Slow(value) | Answer::Stall(value) => response(
            200,
            Some(STATUS_MEDIA),
            None,
            authority_answer::encode_status(value).map_err(std::io::Error::other)?,
        ),
        Answer::Identified(code, token) => response(code, None, Some(token), Vec::new()),
        Answer::WrongMedia => response(200, Some("text/plain"), None, b"head 99".to_vec()),
        Answer::Drop => Err(std::io::Error::other("fixture drops this connection")),
    }
}

fn serve(script: Vec<Answer>) -> Fixture {
    serve_with_revision(script, None)
}

#[expect(
    clippy::disallowed_methods,
    reason = "delays are part of the scripted loopback peer and exercise the terminal's pending-read behavior"
)]
fn serve_with_revision(script: Vec<Answer>, revision: Option<PublishedStore>) -> Fixture {
    let runtime = loopback_runtime();
    let script = Arc::new(Mutex::new(VecDeque::from(script)));
    let reads = Arc::new(AtomicUsize::new(0));
    let paths = Arc::new(Mutex::new(Vec::new()));
    let (request_count, request_paths) = (Arc::clone(&reads), Arc::clone(&paths));
    let server = LoopbackTls::start(&runtime, move || {
        let (script, request_count, request_paths) = (
            Arc::clone(&script),
            Arc::clone(&request_count),
            Arc::clone(&request_paths),
        );
        let revision = revision.clone();
        move |request: Request<Incoming>| {
            let path = request.uri().path().to_owned();
            request_count.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut paths) = request_paths.lock() {
                let mut request_line = format!("{} {path}", request.method());
                if let Some(range) = request_range(&request) {
                    request_line.push(' ');
                    request_line.push_str(range);
                }
                paths.push(request_line);
            }
            let revision = revision.clone();
            let script = Arc::clone(&script);
            async move {
                if let Some(revision) = revision
                    && path != "/volume/photos/status"
                {
                    return revision_reply(&revision, &request).await;
                }
                let answer = script
                    .lock()
                    .ok()
                    .and_then(|mut script| script.pop_front())
                    .unwrap_or(Answer::Identified(500, "internal"));
                match answer {
                    Answer::Slow(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    }
                    Answer::Stall(_) => {
                        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    }
                    _ => {}
                }
                respond(answer)
            }
        }
    });
    Fixture {
        pin: format!("sha256/{}", granary_net::b64::encode_pin(&server.pin)),
        server,
        reads,
        paths,
        _runtime: runtime,
    }
}

fn request_range<B>(request: &Request<B>) -> Option<&str> {
    request
        .headers()
        .get(hyper::header::RANGE)
        .and_then(|header| header.to_str().ok())
}

async fn revision_reply<B>(
    remote: &Publication,
    request: &Request<B>,
) -> Result<Response<Full<Bytes>>, std::io::Error> {
    let path = request.uri().path();
    let range = request_range(request);
    let unexpected =
        || std::io::Error::other(format!("unexpected fixture request {path} {range:?}"));
    if request.method() != Method::GET {
        return Err(unexpected());
    }
    let response = serve_read(remote, "photos", ReadRoutes::Content, request).await?;
    if !response.status().is_success() {
        return Err(unexpected());
    }
    Ok(response)
}

#[test]
fn revision_fixture_refuses_a_non_get_read() {
    let store = Publication::new(InMemory::new());
    let path = "/volume/photos/root/00000000000000000001";
    loopback_runtime().block_on(async {
        store.put_root("photos", 1, b"root".to_vec()).await.unwrap();
        for (range, displayed) in [(None, "None"), (Some("bytes=2-9"), "Some(\"bytes=2-9\")")] {
            let mut request = Request::post(path);
            if let Some(range) = range {
                request = request.header(hyper::header::RANGE, range);
            }
            let request = request.body(()).unwrap();
            let error = revision_reply(&store, &request).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("unexpected fixture request {path} {displayed}")
            );
        }
    });
}

#[test]
fn revision_fixture_reports_the_last_returned_bin_byte() {
    loopback_runtime().block_on(async {
        let (store, path) = populated_bin().await;
        let request = Request::get(path)
            .header(hyper::header::RANGE, "bytes=2-9")
            .body(())
            .unwrap();
        let response = revision_reply(&store, &request).await.unwrap();
        assert_partial_bin_response(response, "bytes 2-4/*", "llo").await;
    });
}

fn drive(fixture: &Fixture, journey: &str) {
    drive_with_key(fixture, journey, "");
}

fn drive_with_key(fixture: &Fixture, journey: &str, root_key: &str) {
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            concat!(
                include_str!("fixtures/explore_screen.py"),
                include_str!("fixtures/explore_status_pty.py"),
            ),
            env!("CARGO_BIN_EXE_gran"),
            &fixture.server.endpoint,
            &fixture.pin,
            journey,
            root_key,
        ])
        .output()
        .unwrap_or_else(|error| panic!("launch Status terminal test: {error}"));
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Build the `gran explore <args>` command the usage-error rows share:
/// stdin closed, TERM a usable terminal type, and the fixture pin exported
/// as `GRANARY_TLS_PINS`, so the missing-pin refusal names the environment
/// it proves is not read. The caller's logging and color preferences are
/// not inherited (`support::gran_command`), so the rows always run with
/// the same environment they assert against.
fn explore_command(pin: &str) -> Command {
    let mut command = gran_command();
    command
        .arg("explore")
        .stdin(Stdio::null())
        .env("TERM", "xterm")
        .env("GRANARY_TLS_PINS", pin);
    command
}

#[test]
fn status_reads_on_open_and_on_r_only_and_keeps_each_state_visible() {
    let fixture = serve(vec![
        Answer::Observed(status(7, false)),
        Answer::Identified(503, "unavailable"),
        Answer::Identified(404, "unknown-volume"),
        Answer::Identified(500, "internal"),
        Answer::WrongMedia,
        // A token that fails the transport's shape check: shown as a
        // malformed answer, and the token never reaches the terminal.
        Answer::Identified(503, "UNAVAILABLE-SECRET"),
        Answer::Drop,
        // Read by an R pressed on a terminal too small to draw the body.
        Answer::Observed(with_head(None, false)),
        Answer::Observed(with_head(Some(Head::new(None)), false)),
        Answer::Observed(status(LAST_CANDIDATE_SEQ, false)),
        // R twice while this read is pending queues exactly one more read.
        Answer::Slow(status(8, false)),
        Answer::Observed(status(10, true)),
        // Esc while this read is in flight exits at once.
        Answer::Stall(status(11, false)),
    ]);
    drive(&fixture, "journey");
    assert_eq!(
        fixture.reads.load(Ordering::SeqCst),
        13,
        "one read on open, one per R, and one for R pressed during a read: {:?}",
        fixture.paths.lock().map(|paths| paths.clone())
    );
    let paths = fixture
        .paths
        .lock()
        .map(|paths| paths.clone())
        .unwrap_or_default();
    assert!(
        paths.iter().all(|path| path == "GET /volume/photos/status"),
        "{paths:?}"
    );
}

#[test]
fn a_revision_requires_confirmation_and_missing_never_opens_another_sequence() {
    let fixture = serve(vec![
        Answer::Observed(status(7, false)),
        Answer::Identified(404, "not-found"),
    ]);
    drive(&fixture, "revision-missing");
    assert_eq!(fixture.reads.load(Ordering::SeqCst), 2);
    assert_eq!(
        *fixture.paths.lock().unwrap(),
        [
            "GET /volume/photos/status".to_owned(),
            format!(
                "GET /volume/photos/root/{}",
                granary_core::rootstore::format_hint_body(12)
            ),
        ]
    );
}

#[test]
fn revision_lists_the_selected_root_and_discloses_signature_mode() {
    let (remote, public) = published_revision_fixture().expect("published revision fixture");
    let fixture = serve_with_revision(vec![Answer::Observed(status(7, false)); 3], Some(remote));
    drive_with_key(&fixture, "revision-signed", &public);
    drive(&fixture, "revision-integrity");
    drive_with_key(
        &fixture,
        "revision-wrong-key",
        &format!("ed25519:{}", "12".repeat(32)),
    );
    let paths = fixture.paths.lock().unwrap();
    let root = format!(
        "GET /volume/photos/root/{}",
        granary_core::rootstore::format_hint_body(1)
    );
    assert_eq!(
        paths.iter().filter(|path| path.contains("/root/")).count(),
        3
    );
    assert_eq!(paths.iter().filter(|path| **path == root).count(), 3);
    assert_eq!(
        paths.iter().rev().take(2).collect::<Vec<_>>(),
        [&root, &"GET /volume/photos/status".to_owned()]
    );
}

#[test]
fn revision_walks_nested_folders_without_additional_requests() {
    let (remote, public) = published_revision_fixture().expect("published revision fixture");
    let control = serve_with_revision(
        vec![Answer::Observed(status(7, false))],
        Some(Arc::clone(&remote)),
    );
    drive_with_key(&control, "revision-root-only", &public);

    let fixture = serve_with_revision(vec![Answer::Observed(status(7, false))], Some(remote));
    drive_with_key(&fixture, "revision-folders", &public);
    // Manifest metadata also uses bin ranges and may arrive concurrently.
    // Compare every request and range with an open that only displays the root.
    let mut root_requests = control.paths.lock().unwrap().clone();
    let mut navigation_requests = fixture.paths.lock().unwrap().clone();
    root_requests.sort_unstable();
    navigation_requests.sort_unstable();
    assert_eq!(navigation_requests, root_requests);
}

#[test]
fn revision_previews_file_contents_through_the_executable() {
    let (remote, public) = published_revision_fixture().expect("published revision fixture");
    let fixture = serve_with_revision(vec![Answer::Observed(status(7, false))], Some(remote));
    drive_with_key(&fixture, "revision-preview", &public);
}

#[expect(
    clippy::disallowed_methods,
    reason = "constructs a source tree inside the test-owned scratch directory"
)]
fn published_revision_fixture() -> Result<(PublishedStore, String), Box<dyn std::error::Error>> {
    let home = Home::new();
    // The store requires a physical path and creates its own private root.
    let fixture_root = home.0.canonicalize()?;
    let source = fixture_root.join("source");
    let store_path = fixture_root.join("store");
    std::fs::create_dir(&source)?;
    std::fs::create_dir(source.join("folder"))?;
    std::fs::write(source.join("empty.txt"), [])?;
    std::fs::write(source.join("escape\x1bname"), [])?;
    std::fs::set_permissions(
        source.join("empty.txt"),
        std::fs::Permissions::from_mode(0o700),
    )?;
    std::os::unix::fs::symlink("bad\x1b[31m", source.join("jump"))?;
    for index in 0..18 {
        std::fs::write(source.join(format!("z{index:02}")), [])?;
    }
    let outer = source.join("zz\x1bfolder");
    let inner = outer.join("inner");
    std::fs::create_dir_all(inner.join("empty"))?;
    std::fs::write(inner.join("payload.txt"), b"hello")?;
    std::os::unix::fs::symlink("inner", outer.join("alias"))?;
    let runtime = loopback_runtime();
    let remote = Arc::new(Publication::new(InMemory::new()));
    let store = granary_client::Store::open(&store_path)?;
    let (key, _) = SigningKey::generate()?;
    let volume = VolumeName::new("photos".to_owned())?;
    let summary = runtime.block_on(granary_client::publish(
        remote.as_ref(),
        &store,
        &source,
        &volume,
        &key,
        &WriterIdentity::from_bytes(*b"explore-fixture!"),
        Timestamp { secs: 1, nanos: 0 },
        granary_client::Policy::default(),
    ))?;
    assert_eq!(summary.seq, 1);
    Ok((remote, format!("ed25519:{}", hex(key.public_key()))))
}

#[test]
fn status_trusts_only_the_named_pin_never_granary_tls_pins() {
    let fixture = serve(vec![Answer::Observed(status(7, false))]);
    // The driver names a wrong --pin and puts this server's real pin in
    // GRANARY_TLS_PINS: the handshake must fail, so no request arrives.
    drive(&fixture, "environment");
    assert_eq!(fixture.reads.load(Ordering::SeqCst), 0);
}

#[test]
fn status_reports_a_server_that_stops_answering_as_a_failed_read() {
    let fixture = serve(vec![Answer::Observed(status(2, false))]);
    let endpoint = fixture.server.endpoint.clone();
    let pin = fixture.pin.clone();
    let reads = Arc::clone(&fixture.reads);
    // Stop the server after the first read by dropping its runtime when the
    // driver signals, through a marker line on its stdout pipe.
    let mut child = Command::new("python3")
        .args([
            "-I",
            "-c",
            concat!(
                include_str!("fixtures/explore_screen.py"),
                include_str!("fixtures/explore_status_pty.py"),
            ),
            env!("CARGO_BIN_EXE_gran"),
            &endpoint,
            &pin,
            "stopped",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("launch Status terminal test: {error}"));
    let mut line = String::new();
    let stdout = child
        .stdout
        .take()
        .unwrap_or_else(|| panic!("driver stdout"));
    let mut stdout = std::io::BufReader::new(stdout);
    std::io::BufRead::read_line(&mut stdout, &mut line)
        .unwrap_or_else(|error| panic!("driver marker: {error}"));
    assert_eq!(line.trim(), "observed", "driver must see the first read");
    drop(fixture);
    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("driver stdin"));
    std::io::Write::write_all(&mut stdin, b"stopped\n")
        .unwrap_or_else(|error| panic!("signal driver: {error}"));
    drop(stdin);
    let output = child
        .wait_with_output()
        .unwrap_or_else(|error| panic!("driver: {error}"));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[test]
fn status_outside_a_terminal_and_bad_arguments_are_usage_errors() {
    let pin = format!("sha256/{}", granary_net::b64::encode_pin(&[7; 32]));
    for (args, needle) in [
        (
            vec![
                "--status",
                "photos",
                "--endpoint",
                "https://127.0.0.1:9",
                "--pin",
                &pin,
            ],
            "gran explore: --status requires an interactive terminal",
        ),
        // The transport is built before the terminal check and makes no
        // connection, so a refused endpoint is a usage error here too. Its
        // whole line, with the usage pointer, is asserted by
        // `status_refuses_a_refused_endpoint_or_pin_set_as_a_usage_error`.
        (
            vec![
                "--status",
                "photos",
                "--endpoint",
                "http://127.0.0.1:9",
                "--pin",
                &pin,
            ],
            "gran explore: base url: must be an absolute https:// URL",
        ),
    ] {
        let output = explore_command(&pin)
            .args(&args)
            .output()
            .unwrap_or_else(|error| panic!("gran explore: {error}"));
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            needle.contains("interactive terminal") || !stderr.contains("interactive terminal"),
            "{args:?}: {stderr}"
        );
        assert!(stderr.starts_with(needle), "{args:?}: {stderr}");
    }
    let help = Command::new(env!("CARGO_BIN_EXE_gran"))
        .args(["explore", "--help"])
        .output()
        .unwrap_or_else(|error| panic!("gran explore --help: {error}"));
    assert!(help.status.success());
    assert!(
        String::from_utf8_lossy(&help.stdout)
            .contains("gran explore --status <volume> --endpoint <url> --pin sha256/...")
    );
}

/// Each `--status` parser refusal is one exact line ending in the pointer
/// to --help, asserted whole rather than by prefix.
#[test]
fn status_parser_refusals_are_one_exact_line_with_the_usage_pointer() {
    let pin = format!("sha256/{}", granary_net::b64::encode_pin(&[7; 32]));
    for (args, expected) in [
        (
            vec!["--status", "photos", "--endpoint", "https://127.0.0.1:9"],
            concat!(
                "gran explore: --status needs --pin sha256/...: Status reads over pinned ",
                "TLS only. GRANARY_TLS_PINS is not read here; run 'gran explore --help' ",
                "for usage.\n",
            ),
        ),
        (
            vec!["--status", "photos", "--pin", &pin],
            "gran explore: --status needs --endpoint <url>; run 'gran explore --help' for usage.\n",
        ),
        (
            vec![
                "--status",
                "bad/name",
                "--endpoint",
                "https://h:1",
                "--pin",
                &pin,
            ],
            "gran explore: --status: volume name byte 0x2f (DNS-1123: [a-z0-9-]); run 'gran explore --help' for usage.\n",
        ),
        (
            vec!["--endpoint", "https://h:1", "--pin", &pin],
            "gran explore: --status needs a volume name; run 'gran explore --help' for usage.\n",
        ),
        (
            vec![
                "--status",
                "v",
                "--endpoint",
                "https://h:1",
                "--pin",
                &pin,
                "--root-key",
                "ed25519:00",
            ],
            "gran explore: --root-key: a root signing key body is 64 hex digits, got 2; run 'gran explore --help' for usage.\n",
        ),
    ] {
        let output = explore_command(&pin)
            .args(&args)
            .output()
            .unwrap_or_else(|error| panic!("gran explore: {error}"));
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            expected,
            "{args:?}"
        );
    }
}

#[test]
fn status_refuses_a_refused_endpoint_or_pin_set_as_a_usage_error() {
    // The transport is built before the terminal check and makes no
    // connection, so neither refusal needs a terminal, and both end in the
    // pointer to --help that explore's argument parsing errors carry.
    let pin = format!("sha256/{}", granary_net::b64::encode_pin(&[7; 32]));
    let all_zero = format!("sha256/{}", granary_net::b64::encode_pin(&[0; 32]));
    for (endpoint, pin, expected) in [
        (
            "http://127.0.0.1:9",
            pin.as_str(),
            "gran explore: base url: must be an absolute https:// URL; run 'gran explore --help' for usage.\n",
        ),
        (
            "https://127.0.0.1:9",
            all_zero.as_str(),
            "gran explore: tls pin set: pin set contains the all-zero digest; run 'gran explore --help' for usage.\n",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_gran"))
            .args([
                "explore",
                "--status",
                "photos",
                "--endpoint",
                endpoint,
                "--pin",
                pin,
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("gran explore --status: {error}"));
        assert_eq!(output.status.code(), Some(2), "{endpoint}: {output:?}");
        assert!(output.stdout.is_empty(), "{endpoint}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            expected,
            "{endpoint}"
        );
    }
}
