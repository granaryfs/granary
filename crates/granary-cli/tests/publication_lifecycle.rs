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
    hash::GrainId,
    retained_submission::{self, Phase, Submission},
    root::{RootDoc, Timestamp, VolumeName, decode_root},
};
use granary_net::http_fixture::{LoopbackTls, client_identity_pem, loopback_runtime};
use granary_store::{crypto::SigningKey, testkit::sign_root};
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

#[expect(
    dead_code,
    reason = "these rows use only the refusal helper of the shared test support"
)]
mod support;

struct Fixture {
    path: PathBuf,
    store: PathBuf,
    record: Submission,
    uid: u32,
    home: PathBuf,
}
impl Fixture {
    /// Create a retained publication and a non-directory source for fresh local failures.
    fn new(name: &str) -> Self {
        Self::with_record(name, |_| {})
    }

    /// Customize the retained vector before saving it in a fresh store.
    #[expect(
        clippy::disallowed_methods,
        reason = "create private fixture directories and a regular file as an invalid source, all under the fixture roots"
    )]
    fn with_record(name: &str, prepare: impl FnOnce(&mut Submission)) -> Self {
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
        prepare(&mut record);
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
    /// Rerun with a missing signing seed and request a JSON report.
    fn run(&self, extra: &[&str]) -> Output {
        self.command(Path::new("-"), Path::new("/missing-test-seed"))
            .arg("--json")
            .args(extra)
            .output()
            .unwrap()
    }

    /// Build a rerun against the retained scope with the supplied source and seed.
    fn command(&self, source: &Path, seed: &Path) -> Command {
        let endpoint = std::str::from_utf8(&self.record.scope.authority_base).unwrap();
        let pin = granary_net::config::render_tls_pin(self.record.scope.pins.first().unwrap());
        let mut command = Command::new(env!("CARGO_BIN_EXE_gran"));
        command
            .env_clear()
            .env("HOME", &self.home)
            .arg("publish")
            .arg(&self.store)
            .arg(source)
            .args([
                self.record.volume.as_str(),
                "--endpoint",
                endpoint,
                "--pin",
                &pin,
                "--credential-context",
                "writer",
                "--key-seed",
            ])
            .arg(seed);
        command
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
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.starts_with('{'));
    assert!(text.ends_with("}\n"));
    assert!(text.contains(&format!("\"exit_code\":{code}")));
    text
}

/// Publish with a new seed, which a fresh direct publication creates before it
/// refuses the source. It refuses this source without a request to the endpoint.
#[track_caller]
fn publish_with_a_new_seed(fixture: &Fixture, seed: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gran"))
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
        ])
        .args(extra)
        .arg("--key-seed")
        .arg(seed)
        .output()
        .unwrap()
}

/// The announcement shows the public key once. `gran card new` and `gran cat`
/// take that value as `--root-key`, and refuse it without its prefix.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "read the generated public key under the private fixture HOME"
)]
fn binary_first_run_shows_the_public_key_ready_for_root_key() {
    // `/` is refused after the options are read and before any connection.
    const CARD: &[&str] = &["card", "new", "example.com/fresh"];
    const CAT: &[&str] = &["cat", "fresh", "/"];
    let fixture = Fixture::new("ready");
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let run = |command: &[&str], key: &str| {
        Command::new(env!("CARGO_BIN_EXE_gran"))
            .env_clear()
            .env("HOME", &fixture.home)
            .args(command)
            .args(["--endpoint", "https://test.invalid", "--pin", &pin])
            .args(["--root-key", key])
            .output()
            .unwrap()
    };
    for (name, extra) in [("text", &[][..]), ("json", &["--json"][..])] {
        let seed = fixture.home.join(name);
        let output = publish_with_a_new_seed(&fixture, &seed, extra);
        let public = std::fs::read(fixture.home.join(format!("{name}.pub"))).unwrap();
        let digits = hex(&public);
        let (stdout, stderr) = (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        );
        assert_eq!(
            format!("{stdout}{stderr}").matches(&digits).count(),
            1,
            "{name}: {stdout}{stderr}"
        );
        let announcement = if extra.is_empty() { &stdout } else { &stderr };
        let key = announcement
            // Unlike `lines`, this keeps a carriage return.
            .split('\n')
            .find_map(|line| line.strip_prefix("generated publishing key: "))
            .unwrap();
        assert_eq!(key, format!("ed25519:{digits}"), "{name}");

        let output = run(CARD, key);
        assert_eq!(output.status.code(), Some(0), "{name}: {output:?}");
        let card = granary_net::connection_card::decode(&output.stdout).unwrap();
        assert_eq!(card.card().publisher_key.as_slice(), public, "{name}");
        support::assert_refusal(
            &run(CAT, key),
            1,
            "gran cat: the path names the volume root, which is a directory — name a file inside it",
        );

        for command in [CARD, CAT] {
            let output = run(command, &digits);
            let case = format!("{name}: {command:?}: {output:?}");
            assert_eq!(output.status.code(), Some(2), "{case}");
            assert!(output.stdout.is_empty(), "{case}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("--root-key"), "{case}");
        }
    }
}

#[test]
fn binary_first_run_key_generation_keeps_json_stdout_clean() {
    let fixture = Fixture::new("ready");
    let seed = fixture.home.join("generated-seed");
    let output = publish_with_a_new_seed(&fixture, &seed, &["--json"]);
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
/// Refuses new and direct publication over unfinished saved work.
#[test]
fn binary_new_and_direct_selections_cannot_bypass_incomplete_state_or_read_source() {
    let fixture = Fixture::new("unresolved");
    assert!(json(fixture.run(&["--new"]), 2).contains("--new requires a source folder"));
    assert!(
        json(fixture.run(&["--publish-mode", "legacy-server"]), 4).contains("authority recovery")
    );
    let output = fixture
        .command(&fixture.tree(), Path::new("/missing-test-seed"))
        .args(["--json", "--new"])
        .output()
        .unwrap();
    let text = json(output, 4);
    assert!(
        text.contains("\"diagnostic\":\"--new refuses an incomplete live publication\""),
        "{text}"
    );
    let volume = VolumeName::new(fixture.record.volume.as_str().into()).unwrap();
    let mut store = Store::open(&fixture.store).unwrap();
    assert_eq!(
        store
            .publications(fixture.uid)
            .unwrap()
            .observe(&fixture.record.scope, &volume)
            .unwrap()
            .unwrap(),
        fixture.record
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

/// A source tree and generated keys for a new publication over TLS.
struct Publisher<'a> {
    fixture: &'a Fixture,
    source: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
    seed: PathBuf,
}
/// The seed of [`Publisher`]'s signing key.
const SEED: [u8; 32] = [9; 32];
impl<'a> Publisher<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        let (certificate, key) = client_identity_pem();
        Self {
            fixture,
            source: fixture.tree(),
            certificate: fixture.private("client.pem", certificate.as_bytes()),
            key: fixture.private("client.key", key.as_bytes()),
            seed: fixture.private("seed", &SEED),
        }
    }
    /// Publish the source to `vol` from a fresh store and request a JSON report.
    fn run(&self, endpoint: &str, pin: &[u8; 32], extra: &[&str]) -> Output {
        self.command(endpoint, pin, extra)
            .arg("--json")
            .output()
            .unwrap()
    }

    /// Builds the command for this source and authority connection.
    fn command(&self, endpoint: &str, pin: &[u8; 32], extra: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gran"));
        command
            .env_clear()
            .env("HOME", &self.fixture.home)
            .arg("publish")
            .arg(self.fixture.path.join("fresh-store"))
            .arg(&self.source)
            .args(["vol", "--publish-mode", "authority"])
            .args(["--endpoint", endpoint])
            .args(["--pin", &granary_net::config::render_tls_pin(pin)])
            .args(["--credential-context", "writer", "--key-seed"])
            .arg(&self.seed)
            .arg("--client-cert")
            .arg(&self.certificate)
            .arg("--client-key")
            .arg(&self.key)
            .args(extra);
        command
    }
}
/// A root of `vol` at sequence 1, signed by [`Publisher`]'s key.
fn first_root() -> Vec<u8> {
    let doc = RootDoc {
        volume: VolumeName::new("vol".into()).unwrap(),
        seq: 1,
        parent: None,
        writer_uuid: [3; 16],
        epoch: 1,
        timestamp: Timestamp { secs: 1, nanos: 0 },
        chunker_spec: granary_core::thresh::CHUNKER_SPEC.to_string(),
        manifest_root: GrainId::of(b"manifest"),
        binmap_index: GrainId::of(b"index"),
        sheaf_head: GrainId::of(b"sheaf"),
        sigs: Vec::new(),
    };
    sign_root(doc, &SigningKey::from_seed(&SEED).unwrap())
}

/// A volume that has a version is refused before the source is read, unless the
/// command names that version or asks to replace it.
#[test]
fn publish_to_a_volume_with_a_version_needs_its_root_or_replace() {
    let fixture = Fixture::new("ready");
    let publisher = Publisher::new(&fixture);
    let head = first_root();
    let id = GrainId::of(&head).to_string();
    let other = GrainId::of(b"other").to_string();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let received = Arc::clone(&requests);
    let runtime = loopback_runtime();
    let peer = LoopbackTls::start(&runtime, move || {
        let (received, head) = (Arc::clone(&received), head.clone());
        move |request| {
            let path = request.uri().path().to_owned();
            let mut log = received.lock().unwrap();
            log.push(path.clone());
            let response = Response::builder();
            let response = if log.len() > 3 {
                // Stops an admitted publication before its upload.
                response
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header("granary-error", "unavailable")
                    .body(Full::new(Bytes::new()))
            } else if path.ends_with("/status") {
                Ok(empty_volume_status())
            } else if path.ends_with("/max-seq") {
                response
                    .header(CONTENT_TYPE, "text/plain")
                    .body(Full::new(Bytes::from("00000000000000000001")))
            } else {
                response
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .body(Full::new(Bytes::from(head.clone())))
            };
            async move { response }
        }
    });
    let status = "/volume/vol/status";
    let start = [
        status,
        "/volume/vol/max-seq",
        "/volume/vol/root/00000000000000000001",
    ];
    for (extra, refusal) in [
        (vec![], Some("vol is not empty")),
        (vec!["--expect-root", "none"], Some("vol is not empty")),
        (
            vec!["--expect-root", other.as_str()],
            Some("vol has moved on to"),
        ),
        (vec!["--expect-root", id.as_str()], None),
        (vec!["--replace"], None),
    ] {
        requests.lock().unwrap().clear();
        let output = publisher.run(&peer.endpoint, &peer.pin, &extra);
        if let Some(refusal) = refusal {
            let text = json(output, 4);
            assert!(text.contains(refusal), "{text}");
            assert!(text.contains(&id), "{text}");
            assert!(!text.contains("gran publish "), "{text}");

            assert_eq!(*requests.lock().unwrap(), start, "{extra:?}");
            requests.lock().unwrap().clear();
            let human = publisher
                .command(&peer.endpoint, &peer.pin, &extra)
                .output()
                .unwrap();
            assert_eq!(human.status.code(), Some(4));
            let stderr = String::from_utf8_lossy(&human.stderr);
            assert!(stderr.trim_end().ends_with(" --expect-root"), "{stderr}");
            assert_eq!(*requests.lock().unwrap(), start, "{extra:?}");
        } else {
            // The next request follows the harvest.
            let text = json(output, 3);
            assert_eq!(
                *requests.lock().unwrap(),
                [start.as_slice(), &[status]].concat(),
                "{text}"
            );
        }
    }
}

/// The status request after the harvest is sent once and must not reuse the
/// connection that reading the source left undriven. That connection must end
/// without waiting for an answer, because a server at its connection limit
/// admits the new one only then.
#[test]
fn publish_asks_for_status_on_a_new_connection_after_the_harvest() {
    let fixture = Fixture::new("ready");
    let publisher = Publisher::new(&fixture);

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
    let output = publisher.run(&peer.endpoint, &peer.pin, &[]);
    let status = "/volume/vol/status".to_owned();
    assert_eq!(
        *requests.lock().unwrap(),
        [
            (0, status.clone()),
            (0, "/volume/vol/max-seq".to_owned()),
            (1, status)
        ],
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        first_ended.load(Ordering::SeqCst),
        "the first connection stayed open"
    );
    assert_ne!(output.status.code(), Some(0));
}

/// A store with a finished publication to `peer` on `parent`, whose root is
/// signed by `key`.
fn finished_publication(peer: &LoopbackTls, parent: GrainId, key: &SigningKey) -> Fixture {
    Fixture::with_record("complete-receipt", |record| {
        record.scope.authority_base = peer.endpoint.as_bytes().to_vec();
        record.scope.pins = vec![peer.pin];
        let mut doc = decode_root(&record.frozen.initial_root).unwrap();
        doc.seq = 2;
        doc.parent = Some(parent);
        let seq = doc.seq;
        let root = sign_root(doc, key);
        let id = GrainId::of(&root);
        record.frozen.initial_root.clone_from(&root);
        let candidate = record.candidates.first_mut().unwrap();
        candidate.seq = seq;
        candidate.id = id;
        candidate.root.clone_from(&root);
        let Phase::Complete(done) = &mut record.phase else {
            panic!("the fixture is not complete");
        };
        done.seq = seq;
        done.id = id;
        done.root = root;
        let receipt = done.receipt.as_mut().unwrap();
        receipt.root_seq = seq;
        receipt.stored_id = id;
    })
}

/// A rerun with a source of '-' reports the saved completion without a harvest.
#[test]
fn dash_reports_a_finished_publication_without_harvesting() {
    let runtime = loopback_runtime();
    let peer = LoopbackTls::start(&runtime, || {
        |_| async {
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
        }
    });
    let parent = GrainId::of(b"retained publication parent");
    let key = SigningKey::from_seed(&SEED).unwrap();
    let fixture = finished_publication(&peer, parent, &key);
    let (certificate, key) = client_identity_pem();
    let certificate = fixture.private("client.pem", certificate.as_bytes());
    let key = fixture.private("client.key", key.as_bytes());
    let seed = fixture.private("seed", &SEED);
    let Phase::Complete(done) = &fixture.record.phase else {
        panic!("the fixture is not complete");
    };
    let root = done.id.to_string();
    let parent = parent.to_string();
    let note = "this is an earlier publication; the source was not read.";
    let command = || {
        let mut command = fixture.command(Path::new("-"), &seed);
        command
            .arg("--client-cert")
            .arg(&certificate)
            .arg("--client-key")
            .arg(&key);
        command
    };
    let base = command();
    let mut expected: Vec<_> = base.get_args().map(|word| word.to_str().unwrap()).collect();
    expected[2] = "SOURCE_FOLDER";
    for extra in [&[][..], &["--replace"], &["--expect-root", parent.as_str()]] {
        let output = command().args(extra).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!("seq={} id={root}", done.seq)),
            "{stdout}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.matches(note).count(), 1, "{stderr}");
        assert!(
            stderr.contains("with the folder in place of SOURCE_FOLDER:\n  gran publish "),
            "{stderr}"
        );
        let pasted = stderr.lines().last().unwrap().trim();
        assert!(pasted.starts_with("gran publish "), "{stderr}");
        // Capture the shell's argv without running the suggested publication.
        let script = format!("gran() {{ printf '%s\\000' \"$@\"; }}\n{pasted}");
        let parsed = Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
            .unwrap();
        assert!(
            parsed.status.success() && parsed.stderr.is_empty(),
            "{parsed:?}"
        );
        let words = std::str::from_utf8(&parsed.stdout)
            .unwrap()
            .strip_suffix('\0')
            .unwrap();
        assert_eq!(words.split('\0').collect::<Vec<_>>(), expected, "{pasted}");

        let output = command().args(extra).arg("--json").output().unwrap();
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains(note),
            "{output:?}"
        );
        let stdout = json(output, 0);
        assert!(stdout.contains("\"outcome\":\"landed\""), "{stdout}");
        assert!(
            stdout.contains("\"source_result\":\"not-read\""),
            "{stdout}"
        );
        assert!(stdout.contains(&format!("\"id\":\"{root}\"")), "{stdout}");
        assert!(
            stdout.contains(&format!("\"diagnostic\":\"{note}\"")),
            "{stdout}"
        );
        assert!(!stdout.contains("--new"), "{stdout}");
    }
}

/// A saved-only call refuses a completion signed solely by an untrusted key.
#[test]
fn a_finished_publication_that_does_not_verify_gives_no_retry_command() {
    let runtime = loopback_runtime();
    let peer = LoopbackTls::start(&runtime, || {
        |_| async {
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
        }
    });
    let parent = GrainId::of(b"retained publication parent");
    let fixture = finished_publication(&peer, parent, &SigningKey::from_seed(&[8; 32]).unwrap());
    let (certificate, key) = client_identity_pem();
    let seed = fixture.private("seed", &SEED);
    let certificate = fixture.private("client.pem", certificate.as_bytes());
    let key = fixture.private("client.key", key.as_bytes());
    let run = |extra: &[&str]| {
        let mut command = fixture.command(Path::new("-"), &seed);
        command.arg("--client-cert").arg(&certificate);
        command.arg("--client-key").arg(&key).args(extra);
        command.output().unwrap()
    };
    let text = run(&[]);
    assert_eq!(text.status.code(), Some(4), "{text:?}");
    assert!(text.stdout.is_empty(), "{text:?}");
    let stderr = String::from_utf8_lossy(&text.stderr);
    let reason = "the saved publication was signed by a key that is not trusted now";
    assert!(
        stderr.contains(&format!("gran publish: refused: {reason}")),
        "{stderr}"
    );
    assert!(!stderr.contains("\n  gran publish"), "{stderr}");
    let report = run(&["--json"]);
    for shown in [&text.stdout, &text.stderr, &report.stdout, &report.stderr] {
        let shown = String::from_utf8_lossy(shown);
        assert!(!shown.contains("earlier publication"), "{shown}");
        for option in ["--new", "--expect-root", "--replace"] {
            assert!(!shown.contains(option), "{shown}");
        }
    }
    let stdout = json(report, 4);
    for field in [
        "\"outcome\":\"refused\"",
        "\"completion\":null",
        "\"next_action\":null",
        "\"uncertain\":false",
        &format!("\"diagnostic\":\"{reason}\""),
    ] {
        assert!(stdout.contains(field), "{stdout}");
    }
}

/// A local failure while rerunning a finished publication offers no pinned retry.
#[test]
fn a_failed_rerun_of_a_finished_publication_gives_no_retry_command() {
    let fixture = Fixture::new("complete-receipt");
    let output = fixture.run(&["--replace"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("earlier publication"), "{stderr}");
    assert!(!stderr.contains("--expect-root"), "{stderr}");
    let stdout = json(output, 1);
    assert!(
        stdout.contains("cannot load an existing signing seed"),
        "{stdout}"
    );
    assert!(!stdout.contains("earlier publication"), "{stdout}");

    let stdout = json(fixture.run(&["--new"]), 2);
    assert!(stdout.contains("\"outcome\":\"usage-error\""), "{stdout}");
    assert!(
        stdout.contains("--new requires a source folder"),
        "{stdout}"
    );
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
