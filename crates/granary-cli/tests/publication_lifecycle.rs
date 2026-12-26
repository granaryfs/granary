// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Successive compiled-binary invocations against persisted retained fixtures.

#![expect(
    clippy::unwrap_used,
    reason = "generated integration fixtures and compiled-binary assertions"
)]

use granary_client::Store;
use granary_core::{
    authlog::Epoch,
    authority_answer::{self, VolumeStatus},
    retained_submission::{self, Submission},
    root::VolumeName,
};
use granary_net::http_fixture::{LoopbackTls, client_identity_pem, loopback_runtime};
use http_body_util::Full;
use hyper::{Response, StatusCode, body::Bytes, header::CONTENT_TYPE};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;
struct Fixture {
    path: PathBuf,
    store: PathBuf,
    record: Submission,
    uid: u32,
    home: PathBuf,
}
impl Fixture {
    /// Create a retained publication and a non-directory source for fresh local failures.
    #[expect(
        clippy::disallowed_methods,
        reason = "create private fixture directories and a regular file as an invalid source, all under the fixture roots"
    )]
    fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // The store lives under Cargo's scratch directory for this build.
        // Generated seeds live in `home` instead: the seed custody walk
        // refuses every group- or other-writable ancestor, sticky or not, and
        // the target directory may sit under `/tmp`. The walk stops at HOME,
        // and each child runs with HOME set to `home`.
        let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .canonicalize()
            .unwrap();
        let home_parent = PathBuf::from(std::env::var_os("HOME").unwrap())
            .canonicalize()
            .unwrap();
        let claim = |parent: &Path, prefix: &str| loop {
            let p = parent.join(format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
            match std::fs::DirBuilder::new().mode(0o700).create(&p) {
                Ok(()) => break p,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("{e}"),
            }
        };
        let path = claim(&base, "publication-cli-fixture");
        let home = claim(&home_parent, "publication-cli-home");
        std::fs::write(path.join("source"), b"not a directory").unwrap();
        let uid = std::fs::symlink_metadata(&path).unwrap().uid();
        #[expect(
            clippy::disallowed_methods,
            reason = "read a committed generated retained-submission test vector, never a real key"
        )]
        let bytes = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../granary-core/tests/vectors/retained-submission/{name}.bin"
        )))
        .unwrap();
        let mut record = retained_submission::decode(&bytes).unwrap();
        record.scope.authority_base = b"https://test.invalid".to_vec();
        record.scope.pins = vec![[1; 32]];
        record.scope.credential_context = b"writer".to_vec();
        record.generation = 1;
        let store = path.join("store");
        let mut local = Store::open(&store).unwrap();
        local.publications(uid).unwrap().begin(&record).unwrap();
        drop(local);
        Self {
            path,
            store,
            record,
            uid,
            home,
        }
    }
    /// Create a source folder with one file.
    #[expect(
        clippy::disallowed_methods,
        reason = "write a source file under the fixture root"
    )]
    fn tree(&self) -> PathBuf {
        let source = self.path.join("tree");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("file"), b"content").unwrap();
        source
    }
    /// Write a file that only its owner can read, below the private HOME.
    #[expect(
        clippy::disallowed_methods,
        reason = "write a generated key under the private fixture HOME"
    )]
    fn private(&self, name: &str, bytes: &[u8]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = self.home.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
    fn run(&self, extra: &[&str]) -> Output {
        let pin = granary_net::config::render_tls_pin(&[1; 32]);
        Command::new(env!("CARGO_BIN_EXE_gran"))
            .env_clear()
            .env("HOME", &self.home)
            .arg("publish")
            .arg(&self.store)
            .args([
                "-",
                self.record.volume.as_str(),
                "--endpoint",
                "https://test.invalid",
                "--pin",
                &pin,
                "--credential-context",
                "writer",
                "--key-seed",
                "/missing-test-seed",
                "--json",
            ])
            .args(extra)
            .output()
            .unwrap()
    }
}
impl Drop for Fixture {
    #[expect(
        clippy::disallowed_methods,
        reason = "remove only this test-owned fixture directory and its private HOME"
    )]
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.path).unwrap();
        std::fs::remove_dir_all(&self.home).unwrap();
    }
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    for byte in bytes {
        write!(&mut text, "{byte:02x}").unwrap();
    }
    text
}

fn json(output: Output, code: i32) -> String {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.starts_with('{'));
    assert!(text.ends_with("}\n"));
    assert!(text.contains(&format!("\"exit_code\":{code}")));
    text
}

/// A fresh direct publication creates its seed before it refuses the source,
/// and it refuses this source without a request to the endpoint.
#[test]
fn binary_first_run_key_generation_keeps_json_stdout_clean() {
    let fixture = Fixture::new("ready");
    let seed = fixture.home.join("generated-seed");
    let output = Command::new(env!("CARGO_BIN_EXE_gran"))
        .env_clear()
        .env("HOME", &fixture.home)
        .arg("publish")
        .arg(&fixture.store)
        .arg(fixture.path.join("source"))
        .args([
            "fresh",
            "--endpoint",
            "https://test.invalid",
            "--direct-s3",
            "--bucket",
            "fixture",
            "--json",
            "--key-seed",
        ])
        .arg(&seed)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("generated publishing key:"), "{stderr}");
    let stdout = json(output, 1);
    assert!(stdout.contains("source is not a directory"), "{stdout}");
    assert!(stdout.contains("\"route\":\"direct-s3\""), "{stdout}");
    assert!(std::fs::symlink_metadata(&seed).is_ok());
    assert!(
        std::fs::symlink_metadata(fixture.home.join("generated-seed.pub"))
            .unwrap()
            .is_file()
    );
}

#[test]
fn binary_first_run_key_generation_with_closed_stdout_does_not_panic() {
    use std::io::Write as _;
    use std::process::Stdio;
    let fixture = Fixture::new("ready");
    let seed = fixture.home.join("generated-seed");
    // Close the pipe's reader before releasing the shell's stdin gate. This
    // deterministically gives stdout EPIPE without a vacant fd being reused
    // by a Store or seed open. Only generated fixture keys are involved.
    let mut shell = Command::new("sh")
        .env_clear()
        .env("HOME", &fixture.home)
        .args(["-s", "--", env!("CARGO_BIN_EXE_gran")])
        .arg(&fixture.store)
        .arg(fixture.path.join("source"))
        .arg(&seed)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(shell.stdout.take());
    shell.stdin.take().unwrap().write_all(
        b"exec \"$1\" publish \"$2\" \"$3\" fresh --endpoint https://test.invalid --direct-s3 --bucket fixture --key-seed \"$4\"\n"
    ).unwrap();
    let output = shell.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(
        stderr.contains("key announcement could not be written"),
        "{stderr}"
    );
    assert!(std::fs::symlink_metadata(&seed).is_ok());
}
#[test]
fn binary_abandon_is_local_pin_change_preserves_candidates_and_archive_refuses_rerun() {
    for phase in ["ready", "capacity", "unresolved", "catalogue"] {
        let fixture = Fixture::new(phase);
        let id = hex(&fixture.record.publication_id);
        let pin = granary_net::config::render_tls_pin(&[2; 32]);
        let text = json(
            fixture.run(&[
                "--abandon",
                &id,
                "--acknowledge-may-land",
                "--pin",
                &pin,
                "--client-cert",
                "/missing-test-cert",
                "--client-key",
                "/missing-test-key",
            ]),
            0,
        );
        assert!(text.contains("\"outcome\":\"abandoned\""));
        assert!(text.contains("\"pin_difference\":{\"retained\":["));
        let mut store = Store::open(&fixture.store).unwrap();
        let archives = store
            .publications(fixture.uid)
            .unwrap()
            .list_archives(&fixture.record.volume)
            .unwrap();
        assert_eq!(
            archives.first().unwrap().submission.candidates,
            fixture.record.candidates
        );
        drop(store);
        let text = json(fixture.run(&[]), 4);
        assert!(text.contains("\"retention\":\"archive\""));
        assert!(text.contains("--new"));
        assert!(json(fixture.run(&["--recover", &id]), 4).contains("\"outcome\":\"refused\""));
        assert!(
            json(
                fixture.run(&["--abandon", &id, "--acknowledge-may-land", "--pin", &pin]),
                0
            )
            .contains("\"outcome\":\"abandoned\"")
        );
    }
}
#[test]
fn binary_new_and_direct_selections_cannot_bypass_incomplete_state_or_read_source() {
    let fixture = Fixture::new("unresolved");
    assert!(json(fixture.run(&["--new"]), 4).contains("incomplete live"));
    assert!(
        json(fixture.run(&["--publish-mode", "legacy-server"]), 4).contains("authority recovery")
    );
    let volume = VolumeName::new(fixture.record.volume.as_str().into()).unwrap();
    let mut store = Store::open(&fixture.store).unwrap();
    assert_eq!(
        store
            .publications(fixture.uid)
            .unwrap()
            .load(&fixture.record.scope, &volume)
            .unwrap()
            .unwrap()
            .candidates,
        fixture.record.candidates
    );
}

/// The answer to a status request for a volume without a version.
fn empty_volume_status() -> Response<Full<Bytes>> {
    let status = authority_answer::encode_status(VolumeStatus {
        epoch: Epoch::from_bytes([1; 16]),
        head: None,
        open: None,
    });
    Response::builder()
        .header(CONTENT_TYPE, "application/vnd.granary.volume-status.v1")
        .body(Full::new(Bytes::from(status.unwrap())))
        .unwrap()
}

/// A server that answers only status requests: with an empty volume if
/// `observed`, otherwise as an endpoint without an authority. Returns the paths
/// it was asked for.
fn status_peer(
    runtime: &tokio::runtime::Runtime,
    observed: bool,
) -> (LoopbackTls, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let received = Arc::clone(&requests);
    let peer = LoopbackTls::start(runtime, move || {
        let received = Arc::clone(&received);
        move |request| {
            let path = request.uri().path().to_owned();
            let response = if !path.ends_with("/status") {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::new()))
            } else if observed {
                Ok(empty_volume_status())
            } else {
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header("granary-error", "unknown-target")
                    .body(Full::new(Bytes::new()))
            };
            received.lock().unwrap().push(path);
            async move { response }
        }
    });
    (peer, requests)
}

/// An incomplete saved publication, and a source path that is missing, is a store
/// or nests with the store, are refused before any request. The saved publication
/// comes first, and nesting is checked with and without a credential context.
#[test]
fn local_refusals_send_no_request() {
    let fixture = Fixture::new("unresolved");
    let tree = fixture.tree();
    let seed = fixture.private("seed", &[9; 32]);
    let runtime = loopback_runtime();
    let (peer, requests) = status_peer(&runtime, true);
    let saved = fixture.record.volume.as_str();
    let missing = fixture.path.join("missing");
    let unused_source = PathBuf::from("-");
    let context = ["--credential-context", "writer"];
    let incomplete = "retained publication prevents";
    for (source, volume, flags, code, refusal) in [
        (&unused_source, saved, &[][..], 4, incomplete),
        (&missing, saved, &[][..], 4, incomplete),
        (&tree, saved, &[][..], 4, incomplete),
        (&fixture.store, saved, &[][..], 4, incomplete),
        (&missing, "other", &[][..], 1, "No such file"),
        (&fixture.store, "other", &[][..], 1, "is a GranaryFS STORE"),
        (&fixture.path, "other", &[][..], 1, "must not nest"),
        (&fixture.path, "other", &context[..], 1, "must not nest"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_gran"))
            .env_clear()
            .env("HOME", &fixture.home)
            .arg("publish")
            .arg(&fixture.store)
            .arg(source)
            .args([volume, "--json", "--endpoint", &peer.endpoint])
            .args(["--pin", &granary_net::config::render_tls_pin(&peer.pin)])
            .arg("--key-seed")
            .arg(&seed)
            .args(flags)
            .output()
            .unwrap();
        let text = json(output, code);
        assert!(text.contains(refusal), "{text}");
        assert!(requests.lock().unwrap().is_empty(), "{refusal}");
    }
}

/// A refusal that follows from the first answer and the flags comes before the
/// read of the newest version, whose failure would hide it.
#[test]
fn refusals_known_from_the_first_answer_ask_for_no_version() {
    let fixture = Fixture::new("ready");
    let source = fixture.tree();
    let seed = fixture.private("seed", &[9; 32]);
    let (certificate, key) = client_identity_pem();
    let certificate = fixture.private("client.pem", certificate.as_bytes());
    let key = fixture.private("client.key", key.as_bytes());
    let (certificate, key) = (certificate.to_str().unwrap(), key.to_str().unwrap());
    let publisher = format!("ed25519:{}", hex(&[7; 32]));
    for (number, (observed, flags, refusal)) in [
        (
            true,
            vec!["--credential-context", "writer"],
            "authority-configured writes require --client-cert and --client-key",
        ),
        (
            true,
            vec![
                "--publish-mode",
                "authority",
                "--client-cert",
                certificate,
                "--client-key",
                key,
            ],
            "authority publication requires --credential-context",
        ),
        (
            false,
            vec![
                "--publish-mode",
                "legacy-server",
                "--publisher-key",
                &publisher,
            ],
            "--publisher-key requires authority publication",
        ),
        (
            true,
            vec![
                "--credential-context",
                "writer",
                "--client-cert",
                certificate,
                "--client-key",
                key,
                "--publisher-key",
                &publisher,
            ],
            "publisher trust must include the current signing key",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let runtime = loopback_runtime();
        let (peer, requests) = status_peer(&runtime, observed);
        let output = Command::new(env!("CARGO_BIN_EXE_gran"))
            .env_clear()
            .env("HOME", &fixture.home)
            .arg("publish")
            .arg(fixture.path.join(format!("fresh-store-{number}")))
            .arg(&source)
            .args(["vol", "--json", "--endpoint"])
            .arg(&peer.endpoint)
            .args(["--pin", &granary_net::config::render_tls_pin(&peer.pin)])
            .arg("--key-seed")
            .arg(&seed)
            .args(flags)
            .output()
            .unwrap();
        let stdout = json(output, 1);
        assert!(stdout.contains(refusal), "{stdout}");
        assert_eq!(*requests.lock().unwrap(), ["/volume/vol/status"]);
    }
}

/// The status request after the harvest is sent once and must not reuse the
/// connection that reading the source left undriven. That connection must end
/// without waiting for an answer, because a server at its connection limit
/// admits the new one only then.
#[test]
fn publish_asks_for_status_on_a_new_connection_after_the_harvest() {
    let fixture = Fixture::new("ready");
    let source = fixture.tree();
    let (certificate, key) = client_identity_pem();
    let (certificate, key, seed) = (
        fixture.private("client.pem", certificate.as_bytes()),
        fixture.private("client.key", key.as_bytes()),
        fixture.private("seed", &[9; 32]),
    );

    // Every request the peer receives, as its connection number and path.
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (received, connections) = (Arc::clone(&requests), AtomicUsize::new(0));
    // The first connection's handler holds this slot until the connection ends.
    let slot = Arc::new(Semaphore::new(1));
    let first_ended = Arc::new(AtomicBool::new(false));
    let ended = Arc::clone(&first_ended);
    let runtime = loopback_runtime();
    let peer = LoopbackTls::start(&runtime, move || {
        let connection = connections.fetch_add(1, Ordering::SeqCst);
        let received = Arc::clone(&received);
        let (slot, ended) = (Arc::clone(&slot), Arc::clone(&ended));
        let held = Arc::clone(&slot).try_acquire_owned().ok();
        move |request| {
            let mut log = received.lock().unwrap();
            log.push((connection, request.uri().path().to_owned()));
            let before_harvest = log.len() <= 2;
            let response = if log.len() == 2 {
                // The volume has no version yet.
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header("granary-error", "not-found")
                    .body(Full::new(Bytes::new()))
            } else if before_harvest {
                Ok(empty_volume_status())
            } else {
                // Stops the publication before its upload.
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header("granary-error", "unavailable")
                    .body(Full::new(Bytes::new()))
            };
            let (slot, ended, free) = (Arc::clone(&slot), Arc::clone(&ended), held.is_some());
            async move {
                if !before_harvest {
                    let released = free
                        || tokio::time::timeout(Duration::from_secs(10), slot.acquire())
                            .await
                            .is_ok();
                    ended.store(released, Ordering::SeqCst);
                }
                response
            }
        }
    });
    let output = Command::new(env!("CARGO_BIN_EXE_gran"))
        .env_clear()
        .env("HOME", &fixture.home)
        .arg("publish")
        .arg(fixture.path.join("fresh-store"))
        .arg(&source)
        .args(["vol", "--publish-mode", "authority", "--endpoint"])
        .arg(&peer.endpoint)
        .args(["--pin", &granary_net::config::render_tls_pin(&peer.pin)])
        .args(["--credential-context", "writer", "--key-seed"])
        .arg(&seed)
        .arg("--client-cert")
        .arg(&certificate)
        .arg("--client-key")
        .arg(&key)
        .output()
        .unwrap();
    let status = "/volume/vol/status".to_owned();
    assert_eq!(
        *requests.lock().unwrap(),
        [
            (0, status.clone()),
            (0, "/volume/vol/max-seq".to_owned()),
            (1, status)
        ],
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        first_ended.load(Ordering::SeqCst),
        "the first connection stayed open"
    );
    assert_ne!(output.status.code(), Some(0));
}

/// A resumed publication asks for no status and reads no newest version first.
/// It opens one connection, so a server with one free slot can answer it.
#[test]
fn a_resumed_publication_opens_one_connection() {
    let fixture = Fixture::new("ready");
    let (certificate, key) = client_identity_pem();
    let (certificate, key, seed) = (
        fixture.private("client.pem", certificate.as_bytes()),
        fixture.private("client.key", key.as_bytes()),
        fixture.private("seed", &[9; 32]),
    );
    let (requests, connections) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let (received, opened) = (Arc::clone(&requests), Arc::clone(&connections));
    let runtime = loopback_runtime();
    let peer = LoopbackTls::start(&runtime, move || {
        opened.fetch_add(1, Ordering::SeqCst);
        let received = Arc::clone(&received);
        move |request| {
            received
                .lock()
                .unwrap()
                .push(request.uri().path().to_owned());
            // The probe of the saved candidate's slot stops here.
            async {
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header("granary-error", "unavailable")
                    .body(Full::new(Bytes::new()))
            }
        }
    });
    let mut record = fixture.record.clone();
    record.scope.authority_base = peer.endpoint.clone().into_bytes();
    record.scope.pins = vec![peer.pin];
    let store = fixture.path.join("resumed-store");
    let mut local = Store::open(&store).unwrap();
    local
        .publications(fixture.uid)
        .unwrap()
        .begin(&record)
        .unwrap();
    drop(local);
    let output = Command::new(env!("CARGO_BIN_EXE_gran"))
        .env_clear()
        .env("HOME", &fixture.home)
        .arg("publish")
        .arg(&store)
        .args(["-", record.volume.as_str(), "--json", "--endpoint"])
        .arg(&peer.endpoint)
        .args(["--pin", &granary_net::config::render_tls_pin(&peer.pin)])
        .args(["--credential-context", "writer", "--key-seed"])
        .arg(&seed)
        .arg("--client-cert")
        .arg(&certificate)
        .arg("--client-key")
        .arg(&key)
        .output()
        .unwrap();
    let stdout = json(output, 5);
    let requests = requests.lock().unwrap();
    assert!(
        !requests.is_empty()
            && !requests
                .iter()
                .any(|path| path.ends_with("/status") || path.ends_with("/max-seq")),
        "{requests:?} {stdout}"
    );
    assert_eq!(connections.load(Ordering::SeqCst), 1, "{requests:?}");
}
