// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Saved-profile reads through the binary, with a signed publication over pinned TLS.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use granary_client::{Policy, Store, publish};
use granary_core::{
    hash::GrainId,
    identity::WriterIdentity,
    overlay_discard::hex,
    root::{Timestamp, VolumeName, decode_root},
    rootstore::{RootStore as _, format_hint_body, parse_hint_body},
};
use granary_net::{
    config::{ENV_ROOT_KEYS, ENV_TLS_PINS, render_tls_pin},
    connection_card::{ConnectionCard, ProfileName, encode},
    pin::SpkiPin,
};
use granary_store::{backend::GranaryStore, crypto::SigningKey};
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode,
    body::Bytes,
    header::{CONTENT_RANGE, RANGE},
};
use object_store::memory::InMemory;

#[expect(
    dead_code,
    reason = "profile cat configures its own commands instead of using run and stdout"
)]
mod support;
use support::{Home, LoopbackTls, assert_refusal, card_fixture, loopback_runtime, serving_key};

const SAMPLE: &[u8] = b"Hello from Granary\n";
const SAMPLE_VOLUME: &str = "example";

fn install(home: &Home, command: &mut Command, card: &str, alias: Option<&str>) {
    home.file("card.txt", card.as_bytes());
    command.args(["profile", "import", "card.txt"]);
    if let Some(alias) = alias {
        command.args(["--name", alias]);
    }
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("run subprocess: {error}"));
    assert!(output.status.success(), "{output:?}");
}

#[expect(
    clippy::disallowed_methods,
    reason = "installs a deliberately malformed record in the test-owned profile store"
)]
fn plant(path: &Path, card: &str) {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
    writeln!(file, "granary-profile-v1\n{card}")
        .unwrap_or_else(|error| panic!("plant record: {error}"));
}

type Publication = GranaryStore<InMemory>;

fn bad_target() -> Result<Response<Full<Bytes>>, hyper::http::Error> {
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .body(Full::new(Bytes::new()))
}

async fn serve_read<B>(
    store: &Publication,
    request: Request<B>,
) -> Result<Response<Full<Bytes>>, hyper::http::Error> {
    assert_eq!(request.method(), Method::GET);
    let path: Vec<_> = request.uri().path().split('/').skip(1).collect();
    let (builder, bytes) = match path.as_slice() {
        ["volume", SAMPLE_VOLUME, "hint"] => (
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("granary-error", "not-found"),
            Bytes::new(),
        ),
        ["volume", volume, "max-seq"] => {
            let seq = store
                .max_seq(volume)
                .await
                .unwrap_or_else(|error| panic!("read fixture max-seq: {error}"))
                .unwrap_or(0);
            (Response::builder(), Bytes::from(format_hint_body(seq)))
        }
        ["volume", volume, "root", seq] => {
            let Ok(seq) = parse_hint_body(seq) else {
                return bad_target();
            };
            if let Some(root) = store
                .get_root(volume, seq)
                .await
                .unwrap_or_else(|error| panic!("read fixture root: {error}"))
            {
                (Response::builder(), Bytes::from(root))
            } else {
                (
                    Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .header("granary-error", "not-found"),
                    Bytes::new(),
                )
            }
        }
        ["volume", volume, "meta", id] => (
            Response::builder(),
            Bytes::from(
                store
                    .get_meta(
                        volume,
                        &id.parse::<GrainId>()
                            .unwrap_or_else(|error| panic!("invalid requested grain ID: {error}")),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("read fixture meta: {error}")),
            ),
        ),
        ["bin", digest] => {
            let Ok(id) = format!("blake3:{digest}").parse::<GrainId>() else {
                return bad_target();
            };
            let range = request
                .headers()
                .get(RANGE)
                .unwrap_or_else(|| panic!("missing Range header"))
                .to_str()
                .unwrap_or_else(|error| panic!("invalid Range header: {error}"));
            let (start, end) = range
                .strip_prefix("bytes=")
                .unwrap_or_else(|| panic!("invalid range unit"))
                .split_once('-')
                .unwrap_or_else(|| panic!("missing range bounds"));
            let (start, end): (u64, u64) = (
                start
                    .parse()
                    .unwrap_or_else(|error| panic!("invalid range start: {error}")),
                end.parse()
                    .unwrap_or_else(|error| panic!("invalid range end: {error}")),
            );
            let len = u32::try_from(end - start + 1)
                .unwrap_or_else(|error| panic!("invalid range length: {error}"));
            (
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(CONTENT_RANGE, format!("bytes {start}-{end}/*")),
                Bytes::from(
                    store
                        .get_bin_range(id.digest(), start, len)
                        .await
                        .unwrap_or_else(|error| panic!("read fixture bin: {error}")),
                ),
            )
        }
        _ => panic!("unexpected read request {path:?}"),
    };
    builder.body(Full::new(bytes))
}

#[test]
fn fixture_refuses_unpadded_root_sequence() {
    assert_bad_target("/volume/example/root/1");
}

#[test]
fn fixture_refuses_uppercase_bin_digest() {
    assert_bad_target(&format!("/bin/{}", "AB".repeat(32)));
}

fn assert_bad_target(path: &str) {
    let request = Request::get(path)
        .header(RANGE, "bytes=0-0")
        .body(())
        .unwrap_or_else(|error| panic!("build fixture request: {error}"));
    let store = Publication::new(InMemory::new());
    let response = loopback_runtime()
        .block_on(serve_read(&store, request))
        .unwrap_or_else(|error| panic!("serve fixture request: {error}"));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

fn publisher(seed_byte: u8) -> SigningKey {
    SigningKey::from_seed(&[seed_byte; 32])
        .unwrap_or_else(|error| panic!("make test signer: {error}"))
}

#[expect(
    clippy::disallowed_methods,
    reason = "creates the sample source file in a test-owned scratch directory"
)]
fn signed_sample(
    runtime: &tokio::runtime::Runtime,
    signer: &SigningKey,
    nanos: u32,
) -> Arc<Publication> {
    let remote = Arc::new(Publication::new(InMemory::new()));
    let scratch = Home::new();
    let source = scratch.0.join("source");
    fs::create_dir(&source).unwrap_or_else(|error| panic!("create fixture source: {error}"));
    fs::write(source.join("hello"), SAMPLE)
        .unwrap_or_else(|error| panic!("write sample file: {error}"));
    let store = Store::open(&scratch.0.join("store"))
        .unwrap_or_else(|error| panic!("open fixture store: {error}"));
    let summary = runtime
        .block_on(publish(
            remote.as_ref(),
            &store,
            &source,
            &VolumeName::from_bytes(SAMPLE_VOLUME.as_bytes())
                .unwrap_or_else(|error| panic!("invalid fixture volume: {error}")),
            signer,
            &WriterIdentity::from_bytes(*b"profile-cat-test"),
            Timestamp {
                secs: 1_760_000_000,
                nanos,
            },
            Policy::default(),
        ))
        .unwrap_or_else(|error| panic!("publish signed sample: {error}"));
    assert_eq!(summary.seq, 1);
    remote
}

struct Fixture {
    server: LoopbackTls,
    publisher_key: [u8; 32],
    publication: Arc<Mutex<Arc<Publication>>>,
    requests: Arc<AtomicUsize>,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn new() -> Self {
        let runtime = loopback_runtime();
        let signer = publisher(1);
        let publication = Arc::new(Mutex::new(signed_sample(&runtime, &signer, 0)));
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&requests);
        let serving_publication = Arc::clone(&publication);
        let server = LoopbackTls::start(&runtime, move || {
            let remote = Arc::clone(
                &serving_publication
                    .lock()
                    .unwrap_or_else(|error| panic!("lock fixture publication: {error}")),
            );
            let observed = Arc::clone(&observed);
            move |request| {
                observed.fetch_add(1, Ordering::SeqCst);
                let remote = Arc::clone(&remote);
                async move { serve_read(&remote, request).await }
            }
        });
        Self {
            server,
            publisher_key: *signer.public_key(),
            publication,
            requests,
            runtime,
        }
    }

    fn card(&self) -> ConnectionCard {
        ConnectionCard {
            suggested_profile: ProfileName::parse(b"demo")
                .unwrap_or_else(|error| panic!("invalid fixture profile name: {error}")),
            instance_id: [0x42; 16],
            endpoint: self.server.endpoint.clone(),
            pins: vec![self.server.pin],
            volume: VolumeName::from_bytes(SAMPLE_VOLUME.as_bytes())
                .unwrap_or_else(|error| panic!("invalid fixture volume: {error}")),
            publisher_key: self.publisher_key,
        }
    }

    fn ambient_trust(&self, command: &mut Command, serving_pin: &SpkiPin) {
        let key = format!("ed25519:{}", hex(&self.publisher_key));
        command
            .env("GRANARY_ENDPOINT", &self.server.endpoint)
            .env(ENV_TLS_PINS, render_tls_pin(serving_pin))
            .env(ENV_ROOT_KEYS, &key)
            .env("GRANARY_ROOT_KEY", key);
    }

    fn traffic(&self) -> (usize, usize) {
        (self.server.accepts(), self.requests.load(Ordering::SeqCst))
    }

    fn explicit(&self, home: &Home, keyed: bool) -> Command {
        let mut command = home.command();
        command.args([
            "cat",
            SAMPLE_VOLUME,
            "hello",
            "--endpoint",
            &self.server.endpoint,
            "--pin",
            &render_tls_pin(&self.server.pin),
        ]);
        if keyed {
            command.args([
                "--root-key",
                &format!("ed25519:{}", hex(&self.publisher_key)),
            ]);
        }
        command
    }

    fn receipt(&self) -> (GrainId, String) {
        let publication = self
            .publication
            .lock()
            .unwrap_or_else(|e| panic!("{e}"))
            .clone();
        let bytes = self
            .runtime
            .block_on(publication.get_root(SAMPLE_VOLUME, 1))
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("missing signed root"));
        let root = GrainId::of(&bytes);
        let manifest = decode_root(&bytes)
            .unwrap_or_else(|e| panic!("{e}"))
            .manifest_root;
        (
            root,
            format!("gran cat: pinned volume=example seq=1 root={root} manifest-root={manifest}"),
        )
    }
}

fn assert_sample(output: &Output) {
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, SAMPLE, "{output:?}");
}

#[track_caller]
fn assert_receipt(output: &Output, expected: &str) {
    assert_sample(output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let receipts: Vec<_> = stderr
        .lines()
        .filter(|line| line.starts_with("gran cat: pinned"))
        .collect();
    assert_eq!(receipts, [expected], "{stderr}");
}

#[track_caller]
fn assert_root_mismatch(output: &Output, expected: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let diagnostics: Vec<_> = stderr
        .lines()
        .filter(|line| line.starts_with("gran cat:") && !line.starts_with("gran cat: warning:"))
        .collect();
    assert_eq!(diagnostics, [expected], "{stderr}");
}

#[test]
fn cat_refuses_another_signed_root_at_the_same_sequence_before_stdout() {
    let fixture = Fixture::new();
    let home = Home::new();
    install(
        &home,
        &mut home.command(),
        &encode(&fixture.card()).unwrap(),
        None,
    );
    let (expected, original_receipt) = fixture.receipt();
    let mut command = fixture.explicit(&home, true);
    command.args([
        "--cache-dir",
        "cache",
        "--expect-root",
        &expected.to_string(),
    ]);
    assert_receipt(&command.output().unwrap(), &original_receipt);

    let replacement = signed_sample(&fixture.runtime, &publisher(1), 1);
    *fixture.publication.lock().unwrap() = replacement;
    let (actual, receipt) = fixture.receipt();
    assert_ne!(actual, expected);
    let accepted = fixture
        .explicit(&home, true)
        .args(["--seq", "1"])
        .output()
        .unwrap();
    assert_receipt(&accepted, &receipt);

    let error = format!("gran cat: --expect-root mismatch: expected {expected}, actual {actual}");
    assert_root_mismatch(&command.output().unwrap(), &error);
    let profile = home
        .command()
        .args([
            "cat",
            "example@demo",
            "hello",
            "--seq",
            "1",
            "--expect-root",
            &expected.to_string(),
        ])
        .output()
        .unwrap();
    assert_root_mismatch(
        &profile,
        &format!("{error}; run 'gran cat --help' for usage."),
    );
    let keyless_read = fixture.explicit(&home, false).output().unwrap();
    assert_receipt(&keyless_read, &receipt);
    let warning = String::from_utf8(keyless_read.stderr).unwrap();
    assert!(warning.contains("SIGNATURE is NOT checked"));
    let keyless = fixture
        .explicit(&home, false)
        .args(["--expect-root", &expected.to_string()])
        .output()
        .unwrap();
    assert_root_mismatch(&keyless, &error);
}

#[test]
fn cat_with_closed_stderr_still_serves_only_the_expected_root() {
    use std::{net::Shutdown, os::fd::OwnedFd, os::unix::net::UnixStream};

    let fixture = Fixture::new();
    let home = Home::new();
    let (root, _) = fixture.receipt();
    // Rust can reopen a closed fd 2 on /dev/null. A shut-down peer makes
    // the receipt write itself fail, even if another process holds a copy.
    let (stderr, peer) = UnixStream::pair().unwrap();
    peer.shutdown(Shutdown::Both).unwrap();
    let mut command = fixture.explicit(&home, true);
    command
        .env("GRANARY_LOG_FILTER", "off")
        .stderr(OwnedFd::from(stderr));
    assert_sample(&command.output().unwrap());
    command.arg(format!("--expect-root={root}"));
    assert_sample(&command.output().unwrap());
    let wrong = GrainId::of(b"different publication");
    let refused = command
        .arg(format!("--expect-root={wrong}"))
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stdout.is_empty(), "{refused:?}");
}

#[test]
fn cat_malformed_expected_root_is_a_usage_error_without_echoing_it() {
    let home = Home::new();
    for value in [
        "private-value".to_owned(),
        format!("blake3:{}", "AB".repeat(32)),
    ] {
        let output = home
            .command()
            .args([
                "cat",
                "example@demo",
                "hello",
                &format!("--expect-root={value}"),
            ])
            .output()
            .unwrap();
        assert_refusal(
            &output,
            2,
            "gran cat: --expect-root: expected blake3:<64 lowercase hex digits>; run 'gran cat --help' for usage.",
        );
    }
}

fn assert_pin_refusal(output: &Output, name: &str, alias_args: &str) {
    assert_refusal(
        output,
        1,
        &format!(
            "gran cat: profile {name} TLS pin mismatch; obtain a fresh card through a trusted channel and run 'gran profile import --replace{alias_args}'."
        ),
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "checks that import saved the alias in the private override"
)]
fn profile_cat_reads_signed_sample() {
    let fixture = Fixture::new();
    let card = encode(&fixture.card()).unwrap();
    let home = Home::new();
    let imported = home.paste(card.as_bytes(), &[]);
    assert!(imported.status.success(), "{imported:?}");
    let before = fixture.traffic();
    let (root, receipt) = fixture.receipt();
    let output = home
        .command()
        .args(["cat", "example@demo", "hello"])
        .arg(format!("--expect-root={root}"))
        .output()
        .unwrap();
    assert_receipt(&output, &receipt);
    let after = fixture.traffic();
    assert!(after.0 > before.0 && after.1 > before.1);

    let alias = Home::new();
    let override_dir = alias.0.join("override");
    install(
        &alias,
        alias.command().env("GRANARY_PROFILE_DIR", &override_dir),
        &card,
        Some("local"),
    );
    assert_sample(
        &alias
            .command()
            .env("GRANARY_PROFILE_DIR", &override_dir)
            .args(["cat", "example@local", "hello"])
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
    );
    assert!(override_dir.join("local.card").is_file());

    let before = fixture.traffic();
    let output = home
        .command()
        .args(["cat", "example", "hello"])
        .output()
        .unwrap_or_else(|error| panic!("run subprocess: {error}"));
    assert_refusal(
        &output,
        2,
        "gran cat: --pin sha256/... is required: cat reads through a GranaryFS server over pinned TLS, and there is no unpinned route. GRANARY_TLS_PINS is NOT read on this path — an exported value does not supply this, deliberately (see `parse_cat`); select a saved profile as <volume>@<profile> or supply --endpoint and --pin; run 'gran cat --help' for usage.",
    );
    assert_eq!(fixture.traffic(), before);
}

#[test]
fn profile_cat_refuses_before_network() {
    let fixture = Fixture::new();
    let before = fixture.traffic();
    assert_preconnect_refusals(&fixture.card(), |command| {
        fixture.ambient_trust(command, &fixture.server.pin);
    });
    assert_eq!(fixture.traffic(), before);
}

#[expect(
    clippy::disallowed_methods,
    reason = "plants unsafe permissions on a record owned by the test"
)]
fn assert_preconnect_refusals(card: &ConnectionCard, ambient: impl Fn(&mut Command)) {
    let home = Home::new();
    let command = || {
        let mut command = home.command();
        ambient(&mut command);
        command
    };
    let encoded = encode(card).unwrap_or_else(|error| panic!("encode fixture card: {error}"));
    install(&home, &mut command(), &encoded, None);
    for (selector, line) in [
        (
            "example@missing",
            "gran cat: unknown profile missing; check the name in example@missing or run 'gran profile import --name missing' with a trusted card.",
        ),
        (
            "other@demo",
            "gran cat: profile demo has no publisher key for volume other; run 'gran cat --help' for profile selection.",
        ),
    ] {
        let output = command()
            .args(["cat", selector, "hello"])
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}"));
        assert_refusal(&output, 1, line);
    }
    for (flag, value) in [
        ("--endpoint", card.endpoint.clone()),
        (
            "--pin",
            render_tls_pin(
                card.pins
                    .first()
                    .unwrap_or_else(|| panic!("fixture card has no pin")),
            ),
        ),
        (
            "--root-key",
            format!("ed25519:{}", hex(&card.publisher_key)),
        ),
    ] {
        let output = command()
            .args(["cat", "example@demo", "hello", flag, &value])
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}"));
        assert_refusal(
            &output,
            2,
            &format!(
                "gran cat: example@demo supplies the endpoint, TLS pins and publisher key and conflicts with {flag}; remove the trust flags to use the profile, or use example with --endpoint, --pin and --root-key; run 'gran cat --help' for usage."
            ),
        );
    }
    let path = home.profile("demo");
    let check_target = |reason: &str| {
        let output = command()
            .args(["cat", "example@demo", "hello"])
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}"));
        let path = path.display();
        assert_refusal(
            &output,
            1,
            &format!(
                "gran cat: profile demo {reason}; move it aside with mv -i '{path}' '{path}.unsafe', then run 'gran profile import --name demo' with a trusted card."
            ),
        );
    };
    let missing_key = card_fixture("missing-publisher-key");
    let missing_key = std::str::from_utf8(&missing_key)
        .unwrap_or_else(|error| panic!("card fixture is not UTF-8: {error}"));
    plant(&path, missing_key);
    check_target("is missing the publisher key");
    plant(&path, &encoded);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o620))
        .unwrap_or_else(|error| panic!("set unsafe card permissions: {error}"));
    check_target("is unsafe (permissions 620 grant unsafe access to group or other)");
}

#[test]
fn profile_cat_wrong_publisher_is_fatal() {
    let fixture = Fixture::new();
    let home = Home::new();
    let mut card = fixture.card();
    let wrong_signer = publisher(2);
    card.publisher_key = *wrong_signer.public_key();
    let command = || {
        let mut command = home.command();
        fixture.ambient_trust(&mut command, &fixture.server.pin);
        command
    };
    install(
        &home,
        &mut command(),
        &encode(&card).unwrap(),
        Some("local"),
    );
    let expected = "gran cat: profile local publisher signature refused (the root at seq 1 carries no signature from a configured signing key); obtain a fresh card through a trusted channel and run 'gran profile import --replace --name local'.";
    for options in [&[][..], &["--seq", "1"][..]] {
        let before = fixture.traffic();
        let output = command()
            .args(["cat", "example@local", "hello"])
            .args(options)
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}"));
        assert_refusal(&output, 1, expected);
        let after = fixture.traffic();
        assert!(after.0 > before.0 && after.1 > before.1);
    }

    let warm = Home::new();
    install(
        &warm,
        &mut warm.command(),
        &encode(&fixture.card()).unwrap(),
        Some("local"),
    );
    let args = ["cat", "example@local", "hello", "--cache-dir", "cache"];
    assert_sample(
        &warm
            .command()
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
    );

    let replacement = signed_sample(&fixture.runtime, &wrong_signer, 0);
    *fixture.publication.lock().unwrap() = replacement;
    assert_refusal(
        &warm
            .command()
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
        1,
        expected,
    );
}

#[test]
fn profile_cat_pin_mismatch_is_fatal_with_warm_cache() {
    let fixture = Fixture::new();
    let home = Home::new();
    let card = encode(&fixture.card()).unwrap();
    for alias in [None, Some("local")] {
        install(&home, &mut home.command(), &card, alias);
    }
    let (replacement, replacement_pin) = serving_key();
    let cold = Home::new();
    let mut wrong_card = fixture.card();
    wrong_card.pins = vec![replacement_pin];
    let mut import = cold.command();
    fixture.ambient_trust(&mut import, &fixture.server.pin);
    install(&cold, &mut import, &encode(&wrong_card).unwrap(), None);
    let mut read = cold.command();
    fixture.ambient_trust(&mut read, &fixture.server.pin);
    assert_pin_refusal(
        &read
            .args(["cat", "example@demo", "hello"])
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
        "demo",
        "",
    );
    assert!(fixture.traffic().0 > 0);
    assert_eq!(fixture.traffic().1, 0);

    assert_sample(
        &home
            .command()
            .args(["cat", "example@demo", "hello", "--cache-dir", "cache"])
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
    );
    // Keep the endpoint/publication/cache fixed and change only the TLS key.
    fixture.server.replace_acceptor(replacement);
    for (name, alias_args) in [("demo", ""), ("local", " --name local")] {
        for options in [&[][..], &["--seq", "1"][..]] {
            let before = fixture.traffic();
            let mut read = home.command();
            fixture.ambient_trust(&mut read, &replacement_pin);
            let output = read
                .args([
                    "cat",
                    &format!("example@{name}"),
                    "hello",
                    "--cache-dir",
                    "cache",
                ])
                .args(options)
                .output()
                .unwrap_or_else(|error| panic!("run subprocess: {error}"));
            assert_pin_refusal(&output, name, alias_args);
            let after = fixture.traffic();
            assert!(
                after.0 > before.0,
                "the warm read must attempt a connection"
            );
            assert_eq!(after.1, before.1, "a rejected pin must precede HTTP");
        }
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "checks the exact canonical bytes written to the private XDG store"
)]
fn profile_cat_store_paths() {
    let fixture = Fixture::new();
    let home = Home::new();
    let card = encode(&fixture.card()).unwrap();

    // Import and cat both use absolute XDG on macOS and Linux, even without HOME.
    let xdg = home.0.join("xdg");
    let xdg_command = || {
        let mut command = home.command();
        command.env_remove("HOME").env("XDG_CONFIG_HOME", &xdg);
        command
    };
    let opaque = with_card_field(&card, 0x07);
    let decoded = granary_net::connection_card::decode(opaque.as_bytes()).unwrap();
    assert_eq!(decoded.card(), &fixture.card());
    assert_eq!(decoded.canonical_text(), opaque);
    install(&home, &mut xdg_command(), &opaque, None);
    let xdg_card = xdg.join("granary/profiles/demo.card");
    assert_eq!(
        fs::read_to_string(&xdg_card).unwrap(),
        format!("granary-profile-v1\n{opaque}\n")
    );
    assert_sample(
        &xdg_command()
            .args(["cat", "example@demo", "hello"])
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
    );

    install(&home, &mut home.command(), &card, None);
    for ignored in ["", "relative"] {
        assert_sample(
            &home
                .command()
                .env("XDG_CONFIG_HOME", ignored)
                .args(["cat", "example@demo", "hello"])
                .output()
                .unwrap_or_else(|error| panic!("run subprocess: {error}")),
        );
    }
    let before = fixture.traffic();
    assert_selected_store_refusals(&home, &card, &xdg, |command| {
        fixture.ambient_trust(command, &fixture.server.pin);
    });
    assert_eq!(fixture.traffic(), before);

    assert_sample(
        &home
            .command()
            .env("GRANARY_PROFILE_DIR", "relative")
            .args([
                "cat",
                "example",
                "hello",
                "--endpoint",
                &fixture.server.endpoint,
                "--pin",
                &render_tls_pin(&fixture.server.pin),
                "--root-key",
                &format!("ed25519:{}", hex(&fixture.publisher_key)),
            ])
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
    );
}

#[test]
fn profile_cat_local_refusals_without_listener() {
    let card = granary_net::connection_card::decode(&card_fixture("expiry-v1"))
        .unwrap()
        .card()
        .clone();
    assert_preconnect_refusals(&card, |_| {});

    let home = Home::new();
    let encoded = encode(&card).unwrap();
    let opaque = with_card_field(&encoded, 0x07);
    let decoded = granary_net::connection_card::decode(opaque.as_bytes()).unwrap();
    assert_eq!(decoded.card(), &card);
    assert_eq!(decoded.canonical_text(), opaque);
    install(&home, &mut home.command(), &opaque, None);
    assert_selected_store_refusals(&home, &encoded, &home.0.join("xdg"), |_| {});
}

#[expect(
    clippy::disallowed_methods,
    reason = "plants and checks modes and records in test-owned directories"
)]
fn assert_selected_store_refusals(
    home: &Home,
    card: &str,
    xdg: &Path,
    ambient: impl Fn(&mut Command),
) {
    let command = || {
        let mut command = home.command();
        command
            .env("XDG_CONFIG_HOME", xdg)
            .args(["cat", "example@demo", "hello"]);
        ambient(&mut command);
        command
    };
    let empty_xdg = home.0.join("empty-xdg");
    assert_refusal(
        &command()
            .env("XDG_CONFIG_HOME", &empty_xdg)
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
        1,
        "gran cat: unknown profile demo; check the name in example@demo or run 'gran profile import --name demo' with a trusted card.",
    );
    assert!(!empty_xdg.exists());

    let selected = home.0.join("selected");
    let selected_command = || {
        let mut command = command();
        command.env("GRANARY_PROFILE_DIR", &selected);
        command
    };
    let unknown = "gran cat: unknown profile demo; check the name in example@demo or run 'gran profile import --name demo' with a trusted card.";
    assert_refusal(
        &selected_command()
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
        1,
        unknown,
    );
    assert!(
        !selected.exists(),
        "a profile read must not create the store"
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&selected)
        .unwrap_or_else(|error| panic!("create fixture override: {error}"));
    assert_refusal(
        &selected_command()
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
        1,
        unknown,
    );

    fs::set_permissions(&selected, fs::Permissions::from_mode(0o720))
        .unwrap_or_else(|error| panic!("set unsafe override permissions: {error}"));
    assert_refusal(
        &selected_command()
            .output()
            .unwrap_or_else(|error| panic!("run subprocess: {error}")),
        1,
        "gran cat: permissions 720 grant unsafe access to group or other; check the selected profile directory or set GRANARY_PROFILE_DIR to an absolute private directory, then run 'gran cat --help'.",
    );
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|error| panic!("restore override permissions: {error}"));
    let selected_card = selected.join("demo.card");
    for (raw, reason) in [
        (
            with_card_field(card, 0x88),
            "card contains an unsupported critical field",
        ),
        (
            card.to_ascii_uppercase(),
            "profile record must contain the canonical card line",
        ),
    ] {
        plant(&selected_card, &raw);
        let path = selected_card.display();
        assert_refusal(
            &selected_command()
                .output()
                .unwrap_or_else(|error| panic!("run subprocess: {error}")),
            1,
            &format!(
                "gran cat: profile demo is invalid ({reason}); move it aside with mv -i '{path}' '{path}.unsafe', then run 'gran profile import --name demo' with a trusted card."
            ),
        );
    }
    assert_bad_locations(command);
}

fn assert_bad_locations(command: impl Fn() -> Command) {
    for invalid in ["", "relative"] {
        assert_refusal(
            &command()
                .env("GRANARY_PROFILE_DIR", invalid)
                .output()
                .unwrap_or_else(|error| panic!("run subprocess: {error}")),
            1,
            "gran cat: GRANARY_PROFILE_DIR must be an absolute path; unset it to use the default store or set it to an absolute private directory, then run 'gran cat --help'.",
        );
    }
    for bad_home in [None, Some(""), Some("relative")] {
        let mut fallback = command();
        fallback.env("XDG_CONFIG_HOME", "relative");
        if let Some(value) = bad_home {
            fallback.env("HOME", value);
        } else {
            fallback.env_remove("HOME");
        }
        assert_refusal(
            &fallback
                .output()
                .unwrap_or_else(|error| panic!("run subprocess: {error}")),
            1,
            "gran cat: the default profile store needs an absolute HOME; set XDG_CONFIG_HOME or GRANARY_PROFILE_DIR to an absolute private directory and run 'gran cat --help'.",
        );
    }
}

const ALPHABET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// The encoder only emits the six required fields. Keep the fixture's dynamic
// endpoint and pin while adding an extension and rebuilding both checksums.
fn with_card_field(card: &str, tag: u8) -> String {
    let (hrp, data) = card
        .rsplit_once('1')
        .unwrap_or_else(|| panic!("missing Bech32m separator"));
    let symbols = data.bytes().take(data.len() - 6).map(|ch| {
        u8::try_from(
            ALPHABET
                .iter()
                .position(|&candidate| candidate == ch)
                .unwrap_or_else(|| panic!("invalid Bech32m character")),
        )
        .unwrap_or_else(|_| panic!("invalid Bech32m symbol"))
    });
    let bits: Vec<_> = symbols
        .flat_map(|symbol| (0..5).rev().map(move |shift| (symbol >> shift) & 1))
        .collect();
    let mut body: Vec<_> = bits
        .chunks_exact(8)
        .map(|bits| bits.iter().fold(0u8, |byte, bit| (byte << 1) | bit))
        .collect();
    body.truncate(body.len() - 32);
    *body
        .first_mut()
        .unwrap_or_else(|| panic!("missing TLV count")) += 1;
    body.extend_from_slice(&[tag, 0, 1, 0x42]);
    let mut domain = b"granary.connection-card\0".to_vec();
    domain.extend_from_slice(hrp.as_bytes());
    domain.push(0);
    domain.extend_from_slice(&body);
    let sha256 = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap_or_else(|| panic!("expected a TLS 1.3 suite"))
        .common
        .hash_provider;
    body.extend_from_slice(sha256.hash(&domain).as_ref());
    bech32m(hrp, &body)
}

fn bech32m(hrp: &str, payload: &[u8]) -> String {
    let bits: Vec<_> = payload
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| (byte >> shift) & 1))
        .collect();
    let symbols = bits
        .chunks(5)
        .map(|group| group.iter().fold(0u8, |sum, bit| (sum << 1) | bit) << (5 - group.len()));
    let expanded = hrp
        .bytes()
        .map(|byte| byte >> 5)
        .chain([0])
        .chain(hrp.bytes().map(|byte| byte & 31));
    let generators = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut sum = 1u32;
    for symbol in expanded.chain(symbols.clone()).chain([0; 6]) {
        let high = sum >> 25;
        sum = ((sum & 0x1ff_ffff) << 5) ^ u32::from(symbol);
        for (bit, generator) in generators.iter().enumerate() {
            if high & (1 << bit) != 0 {
                sum ^= generator;
            }
        }
    }
    sum ^= 0x2bc8_30a3;
    let check = (0..6).rev().map(|i| ((sum >> (5 * i)) & 31) as u8);
    let mut text = format!("{hrp}1");
    for symbol in symbols.chain(check) {
        let ch = ALPHABET
            .get(usize::from(symbol))
            .unwrap_or_else(|| panic!("invalid Bech32m symbol"));
        text.push(char::from(*ch));
    }
    text
}
