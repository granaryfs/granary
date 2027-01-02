// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Releases through a real publication authority, with a real `gran` and a
//! real mount. Nix is scripted. In some releases a wrapper runs the real `gran`:
//! it is killed before it reports, leaves its `gran` running, or writes down
//! the calls. One test changes the saved record of a real `gran`, and one
//! removes it. The tests need Linux with FUSE, `openssl` and a temporary
//! directory that only its owner can write, on every level: `gran` refuses a
//! signing seed below a shared directory such as `/tmp`.
//! Set `GRANARY_GRAN` and `GRANARY_SERVER` to the two built programs.
//!
//! ```sh
//! cargo build --locked -p granary-cli -p granary-server
//! TMPDIR="$HOME/granary-test" cargo test --locked \
//!     -p granary-artifact-distribution --features nix-release \
//!     --bin granary-artifact-nix-release -- \
//!     --ignored --nocapture --test-threads 1 real_authority
//! ```
//!
//! One thread, because all tests of one process call the tool in that process.
//! A program that one test starts holds the open files of the others until it
//! runs, so for a moment it can keep the lock of a call that has ended.
//!
//! The test `real_bucket…` restarts the server, so it needs a bucket, which must
//! be empty. Set `GRANARY_STORE_BUCKET`, `GRANARY_STORE_REGION`,
//! `GRANARY_STORE_ENDPOINT`, `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, for
//! example for the server of `scripts/minio-harness.sh`, and run the same command
//! with the filter `real_bucket`. The other tests never use this bucket.

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Stdio};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::{Engine as _, engine::general_purpose::STANDARD};

use granary_artifact_distribution::nix_release::gran_publish::{MountHost, verify_mounted_release};
use granary_core::retained_submission::{self, Phase, Probe, ProbeReason, Role, Submission};
use nix::sys::signal::kill;
use nix::unistd::Pid;

use super::*;

const VOLUME: &str = "release";
const OTHER_VOLUME: &str = "tools";
const KEY: &str = "-sha384 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes";

fn required_variable(name: &str) -> PathBuf {
    std::env::var_os(name)
        .unwrap_or_else(|| panic!("{name} must be set for this ignored test"))
        .into()
}

#[track_caller]
fn run_tool(command: &mut Command) -> Vec<u8> {
    let output = command.stdin(Stdio::null()).output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// A directory with the files of one authority, and the server that uses them.
struct Setup {
    dir: PathBuf,
    server: PathBuf,
    /// Only a bucket survives a restart of the server.
    store: &'static str,
}

impl Setup {
    fn openssl(&self, args: &str) -> Vec<u8> {
        run_tool(
            Command::new("openssl")
                .args(args.split_ascii_whitespace())
                .current_dir(&self.dir),
        )
    }

    fn admin(&self, args: &[&str], directory: &str) -> String {
        let output = run_tool(
            Command::new(&self.server)
                .args(args)
                .arg(self.dir.join(directory))
                .arg("--accept-unsupported-filesystem"),
        );
        String::from_utf8(output).unwrap()
    }

    /// Changes the enrollment and returns the principal of `client`.
    fn enrollment(&self, verb: &str, args: &[&str], client: &str) -> String {
        let certificate = self.dir.join(client).with_extension("crt");
        let mut all = vec!["enrollment", verb];
        all.extend(args);
        all.extend(["--credential", certificate.to_str().unwrap(), "--dir"]);
        let answer = self.admin(&all, "enrollment");
        answer.split_ascii_whitespace().next().unwrap().to_owned()
    }

    /// Makes the server certificate `name` and returns its TLS pin.
    fn server_certificate(&self, name: &str) -> String {
        self.openssl(&format!(
            "req -x509 {KEY} -keyout {name}.key -out {name}.crt -days 2 -subj /CN=localhost \
             -addext subjectAltName=DNS:localhost"
        ));
        let pem = self.openssl(&format!("x509 -in {name}.crt -pubkey -noout"));
        let pem = String::from_utf8(pem).unwrap();
        let spki: String = pem.lines().filter(|line| !line.contains("--")).collect();
        let spki = STANDARD.decode(spki).unwrap();
        format!("sha256/{}", STANDARD.encode(digest(&SHA256, &spki)))
    }

    /// Makes a certificate for each of `clients` and enrolls it.
    fn enroll(&self, clients: &[&str]) {
        self.openssl(&format!(
            "req -x509 {KEY} -keyout ca.key -out ca.crt -days 2 -subj /CN=ca"
        ));
        let usage = "extendedKeyUsage=clientAuth\n";
        fs::write(self.dir.join("client.ext"), usage).unwrap();
        for client in clients {
            self.client_certificate(client);
            self.enrollment("mint", &["--tenant", "tests"], client);
        }
    }

    fn client_certificate(&self, client: &str) {
        self.openssl(&format!(
            "req {KEY} -keyout {client}.key -out {client}.csr -subj /CN={client}"
        ));
        self.openssl(&format!(
            "x509 -req -sha384 -in {client}.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
             -extfile client.ext -out {client}.crt"
        ));
    }
}

/// A running authority.
struct Server {
    setup: Setup,
    child: Child,
    publisher_keys: String,
    venue: Venue,
}

/// Where a release goes.
#[derive(Clone)]
struct Venue {
    dir: PathBuf,
    endpoint: String,
    pins: Vec<String>,
    gran: PathBuf,
    volume: &'static str,
}

impl Server {
    /// Starts an authority that serves [`VOLUME`] and [`OTHER_VOLUME`], trusts
    /// `publisher_keys` and has enrolled a certificate for each of `clients`.
    fn start(dir: &Path, publisher_keys: &[u8], clients: &[&str]) -> Self {
        Self::start_on("memory:", dir, publisher_keys, clients)
    }

    /// Starts an authority with this `GRANARY_STORE`.
    fn start_on(store: &'static str, dir: &Path, publisher_keys: &[u8], clients: &[&str]) -> Self {
        let gran = required_variable("GRANARY_GRAN");
        for name in ["state", "enrollment"] {
            create_private_dir(&dir.join(name)).unwrap();
        }
        let setup = Setup {
            dir: dir.to_path_buf(),
            server: required_variable("GRANARY_SERVER"),
            store,
        };
        for volume in [VOLUME, OTHER_VOLUME] {
            setup.admin(&["initialise", "--volume", volume, "--state-dir"], "state");
        }
        setup.enroll(clients);
        let venue = Venue {
            dir: dir.to_path_buf(),
            endpoint: String::new(),
            pins: vec![setup.server_certificate("server")],
            gran,
            volume: VOLUME,
        };
        let publisher_keys: Vec<_> = publisher_keys.iter().copied().map(publisher).collect();
        let publisher_keys = publisher_keys.join(",");
        let mut server = Self {
            child: Self::spawn(&setup, "127.0.0.1:0", &publisher_keys),
            setup,
            publisher_keys,
            venue,
        };
        server.venue.endpoint = format!("https://localhost:{}", server.port());
        server
    }

    fn spawn(setup: &Setup, listen: &str, publisher_keys: &str) -> Child {
        let dir = &setup.dir;
        let mut command = Command::new(&setup.server);
        command
            // `port` waits for a line of this level.
            .env("RUST_LOG", "info")
            .env("GRANARY_LISTEN", listen)
            .env("GRANARY_STORE", setup.store)
            .env("GRANARY_TLS_CERT", dir.join("server.crt"))
            .env("GRANARY_TLS_KEY", dir.join("server.key"))
            .env("GRANARY_AUTHORITY", "single-process")
            .env("GRANARY_AUTHORITY_STATE_DIR", dir.join("state"))
            .env("GRANARY_AUTHORITY_ENROLLMENT_DIR", dir.join("enrollment"))
            .env("GRANARY_AUTHORITY_CLIENT_CA", dir.join("ca.crt"))
            .env(
                "GRANARY_AUTHORITY_VOLUMES",
                [VOLUME, OTHER_VOLUME].join(","),
            )
            .env("GRANARY_AUTHORITY_ACCEPT_UNSUPPORTED_FILESYSTEM", "true");
        for volume in [VOLUME, OTHER_VOLUME] {
            let volume = volume.to_uppercase();
            command.env(
                format!("GRANARY_AUTHORITY_VOLUME_{volume}_PUBLISHER_KEYS"),
                publisher_keys,
            );
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn pid(&self) -> Pid {
        Pid::from_raw(self.child.id().try_into().unwrap())
    }

    /// Starts the server again on the same address, state and bucket.
    fn restart(&mut self) {
        // A killed server starts again only after a reboot.
        kill(self.pid(), Signal::SIGTERM).unwrap();
        assert!(self.child.wait().unwrap().success());
        let listen = self
            .venue
            .endpoint
            .replace("https://localhost", "127.0.0.1");
        self.child = Self::spawn(&self.setup, &listen, &self.publisher_keys);
        self.port();
    }

    /// Waits for the server's `listening` line and returns the port in it.
    fn port(&mut self) -> String {
        let mut log = BufReader::new(self.child.stderr.take().unwrap());
        let mut text = String::new();
        loop {
            let line = text.len();
            assert_ne!(
                log.read_line(&mut text).unwrap(),
                0,
                "the server ended before it listened: {text}"
            );
            if let Some((_, port)) = text[line..].split_once("\"addr\":\"127.0.0.1:")
                && let Some((port, _)) = port.split_once('"')
            {
                let port = port.to_owned();
                // Keep reading, so that a full pipe never stops the server.
                std::thread::spawn(move || io::copy(&mut log, &mut io::sink()));
                return port;
            }
        }
    }
}

impl Venue {
    /// Runs one release in the new directory `name`, signed with `seed`.
    fn release(
        &self,
        name: &str,
        seed: u8,
        route: &[&str],
        start: &str,
    ) -> (ReleaseFixture, Result<PublicationReceipt, String>) {
        let fixture = self.fixture(name, seed);
        let result = self.call(&fixture, seed, route, start, verify_on_host);
        (fixture, result)
    }

    /// Prepares a release in the new directory `name`, signed with `seed`.
    fn fixture(&self, name: &str, seed: u8) -> ReleaseFixture {
        let dir = self.dir.join(name);
        create_private_dir(&dir).unwrap();
        let mut fixture = ReleaseFixture::new(&dir, "");
        fixture.gran.clone_from(&self.gran);
        fs::write(&fixture.seed, [seed; 32]).unwrap();
        fs::set_permissions(&fixture.seed, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(fixture.seed.with_extension("pub"), public_key(seed)).unwrap();
        fixture
    }

    /// Makes one call of a release that starts from `start`, a version or
    /// `--replace`. The same call again is a repeat.
    fn call(
        &self,
        fixture: &ReleaseFixture,
        seed: u8,
        route: &[&str],
        start: &str,
        verify: HostVerifier,
    ) -> Result<PublicationReceipt, String> {
        let start = if start == "--replace" {
            vec![start]
        } else {
            vec!["--expect-root", start]
        };
        let flags = flags_with(&[route, &start].concat());
        Args::parse(flags).and_then(|mut args| {
            args.gran.clone_from(&fixture.gran);
            args.volume = VolumeName::new(self.volume.to_owned()).unwrap();
            args.connection = Connection::new(self.endpoint.clone(), self.pins.clone()).unwrap();
            // The signing key comes last, so taking the first key fails.
            args.publisher_keys = [OLD, NEW]
                .into_iter()
                .filter(|&key| key != seed)
                .chain([seed])
                .map(publisher)
                .collect();
            if let PublishMode::Authority(writer) = &mut args.mode {
                let client = self.dir.join(&writer.credential_context);
                writer.client_cert = client.with_extension("crt");
                writer.client_key = client.with_extension("key");
            }
            fixture.run_with_verifier(args, &Interrupts::default(), verify)
        })
    }

    /// Writes a script in place of gran. `$gran` is the real one.
    fn wrapper(&self, name: &str, script: &str) -> PathBuf {
        let path = self.dir.join(name);
        // The script finds gran beside itself, so no path needs quotes.
        std::os::unix::fs::symlink(&self.gran, path.with_extension("real")).unwrap();
        fs::write(&path, format!("#!/bin/sh\ngran=\"$0.real\"\n{script}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const OLD: u8 = 1;
const NEW: u8 = 2;
const UNTRUSTED: u8 = 3;

/// Keeps the report of gran beside the wrapper, and is killed before the tool
/// gets it.
const LOST_REPORT: &str = "\"$gran\" \"$@\" > \"$0.report\"\nkill -KILL $$";

fn public_key(seed: u8) -> Vec<u8> {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    pair.public_key().as_ref().to_vec()
}

fn publisher(seed: u8) -> String {
    format!("ed25519:{}", hex(&public_key(seed)))
}

/// Checks the receipt of a release and the key that it names.
#[track_caller]
fn assert_release(release: &ReleaseFixture, receipt: &PublicationReceipt, seed: u8) {
    let report = release.read_report();
    assert_eq!(report["publisher"], publisher(seed));
    let stdout = fs::read_to_string(release.out.join("publish.stdout")).unwrap();
    let landed = stdout.lines().find(|line| line.starts_with('{')).unwrap();
    let landed: serde_json::Value = serde_json::from_str(landed).unwrap();
    let manifest = landed["completion"]["manifest_root"].as_str().unwrap();
    assert_receipt_fields(&report, receipt, &publisher(seed), manifest);
    assert_absent(&release.out.join("store"));
}

#[test]
#[ignore = "needs gran, granary-server, openssl and Linux with FUSE"]
fn real_authority_publishes_with_an_enrolled_writer_and_refuses_every_other() {
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    let server = Server::start(&dir, &[OLD, NEW], &["team", "former", "shared"]);
    let venue = &server.venue;
    let (team, former, shared) = (writer("team"), writer("former"), writer("shared"));

    let (release, first) = venue.release("first", OLD, &team, "none");
    let first = first.unwrap();
    assert_eq!(first.seq, 1);
    assert_release(&release, &first, OLD);
    let start = first.root.to_string();

    server.setup.enrollment("revoke", &[], "former");
    for (name, seed, route, start, reason) in [
        (
            "no-certificate",
            OLD,
            &WRITER[..2],
            &*start,
            "--client-cert is required with --publish-mode authority, the default. Nothing was",
        ),
        ("revoked", OLD, &former, &start, "status 403"),
        (
            "untrusted-key",
            UNTRUSTED,
            &team,
            &start,
            "server_answer=\"invalid-candidate\"",
        ),
        (
            "second-start",
            OLD,
            &team,
            "none",
            "is not empty. Its newest version is seq=1",
        ),
    ] {
        let (release, result) = venue.release(name, seed, route, start);
        let error = result.unwrap_err();
        eprintln!("{name}: {error}");
        assert!(error.contains(reason), "{name}: {error}");
        assert!(error.to_lowercase().contains("nothing was published"));
        assert!(!error.contains("may have landed"), "{name}: {error}");
        assert_no_receipt(&release.out);
        // Without a certificate the tool stops before it creates anything.
        assert_eq!(release.out.join("store").is_dir(), name != "no-certificate");
    }

    // Sequence 2 is still free, and `start` is still the newest version: none
    // of the refused releases moved the head.
    // Gran refuses a key that anyone can read. The same run lands after that.
    let set_mode = |mode| {
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(dir.join("shared.key"), mode).unwrap();
    };
    set_mode(0o644);
    let (release, refused) = venue.release("second", NEW, &shared, &start);
    let error = refused.unwrap_err();
    for part in [
        "nothing was published",
        "client credential key file could not be loaded",
        "Correct the cause, then repeat the same command",
    ] {
        assert!(error.contains(part), "{error}");
    }
    assert_no_receipt(&release.out);
    assert!(release.out.join("store").is_dir());
    set_mode(0o600);
    let second = venue
        .call(&release, NEW, &shared, &start, verify_on_host)
        .unwrap();
    assert_eq!(second.seq, 2);
    assert_ne!(second.root, first.root);
    assert_release(&release, &second, NEW);

    let fourth = repeat_a_landing_without_an_answer(venue, &team, &second.root.to_string());
    let fifth = repeat_while_gran_still_runs(&server, &team, &fourth);
    only_one_of_two_publishers_lands(venue, &[&team, &shared], &fifth);
}

/// Lands version 3 with a wrapper of gran that is killed after gran ended and
/// before the tool gets the report, and leaves the mount of the verification
/// behind. Returns the ID of version 4, which another release publishes in
/// between.
fn repeat_a_landing_without_an_answer(venue: &Venue, route: &[&str], start: &str) -> String {
    let mut release = venue.fixture("no-answer", NEW);
    let report = lose_the_answer(venue, "killed-gran", &mut release, |release| {
        venue.call(release, NEW, route, start, verify_on_host)
    });
    assert_eq!(report["completion"]["seq"], 3);
    // Another release replaces this one before the call is repeated.
    let landed = report["completion"]["id"].as_str().unwrap();
    let newer = venue.release("newer", NEW, route, landed).1.unwrap();
    assert_eq!(newer.seq, 4);

    let error = venue
        .call(&release, NEW, route, start, leave_the_mount)
        .unwrap_err();
    assert!(error.contains("left the mount"), "{error}");
    let error = venue
        .call(&release, NEW, route, start, verify_on_host)
        .unwrap_err();
    eprintln!("mounted: {error}");
    let command = error.lines().find(|line| line.starts_with("  '")).unwrap();
    run_tool(Command::new("sh").args(["-c", command]));

    let third = venue
        .call(&release, NEW, route, start, verify_on_host)
        .unwrap();
    assert_eq!(third.seq, 3);
    assert_landing(&report, &release, &third);
    assert_release(&release, &third, NEW);
    // The finished run answers without a server.
    release.gran = "/missing/gran".into();
    let again = venue.call(&release, NEW, route, start, verify_on_host);
    assert_eq!(again.as_ref(), Ok(&third));
    newer.root.to_string()
}

#[test]
#[ignore = "needs gran, granary-server, openssl and Linux with FUSE"]
fn real_authority_recovers_a_publication_that_was_stopped_while_it_looked() {
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    let server = Server::start(&dir, &[OLD], &[TEAM]);
    let venue = &server.venue;
    let route = writer(TEAM);
    let probe = |seq, reason| Probe {
        cycle: 1,
        seq,
        reason,
    };
    // The records that `gran` leaves when it is stopped at these points.
    let phases: [(&str, &dyn Fn(u64) -> Phase); 3] = [
        ("probe-interrupted", &|seq| {
            Phase::ProbeStarted(probe(seq, ProbeReason::Started))
        }),
        ("probe-unresolved", &|seq| {
            Phase::Unresolved(probe(seq, ProbeReason::Interrupted))
        }),
        ("rebase", &|_| Phase::Rebase),
    ];
    let mut start = String::from("none");
    for (seq, (name, phase)) in (1..).zip(phases) {
        let mut release = venue.fixture(name, OLD);
        release.gran = venue.wrapper(
            &format!("{name}-gran"),
            "case $1 in publish) echo \"$*\" >> \"$0.calls\";; esac
if [ -e \"$0.again\" ]; then exec \"$gran\" \"$@\"; fi
\"$gran\" \"$@\" > /dev/null 2>&1
kill -KILL $$",
        );
        venue
            .call(&release, OLD, &route, &start, verify_on_host)
            .unwrap_err();
        let id = change_record(&release.out.join("store"), |record| {
            let candidate = record.candidates.last_mut().unwrap();
            candidate.role = Role::Active;
            record.current = Some(candidate.request);
            record.phase = phase(candidate.seq);
        });
        fs::write(release.gran.with_extension("again"), []).unwrap();

        let receipt = venue
            .call(&release, OLD, &route, &start, verify_on_host)
            .unwrap_or_else(|error| panic!("{name}: {error}"));

        assert_eq!(receipt.seq, seq);
        assert_release(&release, &receipt, OLD);
        assert_eq!(release.read_report()["publication_id"], hex(&id));
        let ordinary = format!("--expect-root {start}");
        let recovery = format!("{ordinary} --recover {}", hex(&id));
        assert_eq!(
            call_options(&release),
            [&*ordinary, &*ordinary, &*recovery],
            "{name}"
        );
        start = receipt.root.to_string();
    }
}

#[test]
#[ignore = "needs gran, granary-server, openssl and Linux with FUSE"]
fn real_authority_never_publishes_again_for_a_known_publication() {
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    let server = Server::start(&dir, &[OLD], &[TEAM]);
    let venue = &server.venue;
    let route = writer(TEAM);
    let mut release = venue.fixture("known", OLD);
    release.gran = venue.wrapper(
        "known-gran",
        "echo \"$*\" >> \"$0.calls\"; exec \"$gran\" \"$@\"",
    );
    let stopped: HostVerifier = |_, _, _, _, _, _| Err("stopped".into());
    let landed = |error: String| {
        let (landed, rest) = error
            .split_once(" but mounted verification failed")
            .unwrap();
        assert!(rest.starts_with(": stopped"), "{error}");
        landed.to_owned()
    };
    let first = venue.call(&release, OLD, &route, "none", stopped);
    let first = landed(first.unwrap_err());
    assert!(first.starts_with("landed release seq=1 "), "{first}");
    let id = release.read_state()["publication_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // The publication is complete, and gran reports it again by its ID.
    let again = venue.call(&release, OLD, &route, "none", stopped);
    assert_eq!(landed(again.unwrap_err()), first);

    // The store has its marker, but not the record.
    fs::remove_dir_all(release.out.join("store/publications")).unwrap();
    let error = venue
        .call(&release, OLD, &route, "none", verify_on_host)
        .unwrap_err();
    assert!(error.contains(UNKNOWN_LANDING), "{error}");
    assert_no_receipt(&release.out);
    let recovery = format!("--expect-root none --recover {id}");
    assert_eq!(
        call_options(&release),
        ["--expect-root none", &recovery, &recovery]
    );

    // Version 1 is still the newest one.
    let root = first.rsplit_once("root=").unwrap().1;
    let next = venue.release("next", OLD, &route, root).1.unwrap();
    assert_eq!(next.seq, 2);
}

#[test]
#[ignore = "needs gran, granary-server, openssl and Linux with FUSE"]
fn real_authority_replaces_the_newest_version_and_never_an_older_one() {
    const GRAN: &str = "case $1 in
newest) echo asked >> \"$0.asked\"
    if [ -e \"$0.old\" ]; then exec cat \"$0.old\"; fi
    \"$gran\" \"$@\" > \"$0.answer\"; status=$?
    cat \"$0.answer\"; exit $status;;
publish) echo \"$*\" >> \"$0.calls\"
    if [ -e \"$0.kill\" ]; then
        rm \"$0.kill\"; \"$gran\" \"$@\" > /dev/null; kill -KILL $$
    fi;;
esac
exec \"$gran\" \"$@\"";
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    let server = Server::start(&dir, &[OLD, NEW], &[TEAM]);
    let venue = &server.venue;
    let route = writer(TEAM);
    let prepare = |name: &str, seed| {
        let mut release = venue.fixture(name, seed);
        release.gran = venue.wrapper(&format!("{name}-gran"), GRAN);
        release
    };
    let publish = |name: &str, seed, seq, replaced: &str| {
        let release = prepare(name, seed);
        let receipt = venue
            .call(&release, seed, &route, "--replace", verify_on_host)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(receipt.seq, seq);
        assert_release(&release, &receipt, seed);
        assert_eq!(
            call_options(&release),
            [format!("--expect-root {replaced}")],
            "{name}"
        );
        (release, receipt.root.to_string())
    };

    // An empty volume, a version, and a version of the key before.
    let (_, first) = publish("empty", OLD, 1, "none");
    let (on_first, second) = publish("second", OLD, 2, &first);
    let (_, third) = publish("third", NEW, 3, &second);

    // The answer names version 1, because another release landed after it or
    // because the server is behind. The authority has version 3.
    let late = prepare("late", NEW);
    fs::copy(
        on_first.gran.with_extension("answer"),
        late.gran.with_extension("old"),
    )
    .unwrap();
    let error = venue
        .call(&late, NEW, &route, "--replace", verify_on_host)
        .unwrap_err();
    eprintln!("late: {error}");
    for part in [
        "nothing was published",
        "seq=3",
        "This release does not start from the newest version. Start again with this command",
        "late/out-2",
    ] {
        assert!(error.contains(part), "{part}: {error}");
    }
    assert_eq!(call_options(&late), [format!("--expect-root {first}")]);
    assert_no_receipt(&late.out);

    // A release lands, its answer is lost, and another one replaces it.
    let lost = prepare("lost", NEW);
    fs::write(lost.gran.with_extension("kill"), []).unwrap();
    let error = venue
        .call(&lost, NEW, &route, "--replace", verify_on_host)
        .unwrap_err();
    assert!(error.contains("The release may have landed"), "{error}");
    let newer = venue.release("newer", NEW, &route, "--replace").1.unwrap();
    assert_eq!(newer.seq, 5);

    let receipt = venue
        .call(&lost, NEW, &route, "--replace", verify_on_host)
        .unwrap();

    assert_eq!(receipt.seq, 4);
    assert_release(&lost, &receipt, NEW);
    let start = format!("--expect-root {third}");
    assert_eq!(call_options(&lost), [&*start, &*start]);
    let asked = fs::read_to_string(lost.gran.with_extension("asked")).unwrap();
    assert_eq!(asked.lines().count(), 1);
    // The repeat published nothing on top of the newer version.
    let (_, sixth) = publish("sixth", NEW, 6, &newer.root.to_string());
    assert_ne!(sixth, third);
}

#[test]
#[ignore = "needs gran, granary-server, openssl and Linux with FUSE"]
fn real_authority_and_gran_stop_a_release_that_another_one_overtook() {
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    let server = Server::start(&dir, &[OLD, NEW], &[TEAM]);
    let venue = &server.venue;
    let route = writer(TEAM);
    let first = venue.release("first", OLD, &route, "none").1.unwrap();
    let mut release = venue.fixture("overtaken", OLD);
    // Gran saves its record after it read the newest version and before it
    // submits. The marker is there when every thread of gran is stopped. Then the
    // record shows whether gran has submitted.
    release.gran = venue.wrapper(
        "paused-gran",
        "if [ $1 != publish ]; then exec \"$gran\" \"$@\"; fi
store=$2
\"$gran\" \"$@\" & child=$!
await() {
    tries=$1 pause=$2 what=$3
    until $what; do
        tries=$((tries - 1))
        if [ $tries -lt 1 ]; then
            echo \"timed out: $what\" >&2; kill -KILL $child; wait $child; exit 9
        fi
        $pause
    done
}
saved() { [ -e \"$store\"/publications/*/release.sub ]; }
stopped() {
    for stat in /proc/$child/task/*/stat; do
        read -r line < \"$stat\" || return 1
        case $line in *\") T \"*) ;; *) return 1;; esac
    done
}
continued() { [ -e \"$0.continue\" ]; }
await 2000000 : saved
kill -STOP $child
await 500 'sleep 0.02' stopped
: > \"$0.paused\"
await 1200 'sleep 0.05' continued
kill -CONT $child
wait $child",
    );

    let error = std::thread::scope(|scope| {
        scope.spawn(|| {
            let paused = release.gran.with_extension("paused");
            wait_until("gran is paused", || paused.exists());
            let (_, record) = saved_record(&release.out.join("store"));
            let submitted = record.candidates.iter().any(|c| c.evidence.started != 0);
            assert!(
                !submitted,
                "gran submitted before it was stopped: {record:?}"
            );
            let newer = venue.release("newer", NEW, &route, "--replace").1;
            fs::write(release.gran.with_extension("continue"), []).unwrap();
            assert_eq!(newer.unwrap().seq, 2);
        });
        venue
            .call(&release, OLD, &route, "--replace", verify_on_host)
            .unwrap_err()
    });

    eprintln!("overtaken: {error}");
    let start = release.read_state()["run"]["start"].clone();
    assert_eq!(start["root"], first.root.to_string());
    for part in [
        "nothing was published",
        "has moved on to seq=2",
        "This release does not start from the newest version. Start again with this command",
    ] {
        assert!(error.contains(part), "{part}: {error}");
    }
    assert_no_receipt(&release.out);
}

/// The release lands and its report is lost. Then a release with a key that this
/// run does not trust replaces it.
#[test]
#[ignore = "needs gran, granary-server, openssl and Linux with FUSE"]
fn real_authority_landing_is_not_denied_after_a_version_by_an_unknown_key() {
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    let server = Server::start(&dir, &[OLD, UNTRUSTED], &[TEAM]);
    let venue = &server.venue;
    let route = writer(TEAM);
    let mut release = venue.fixture("replaced", OLD);
    let report = lose_the_answer(venue, "lost-gran", &mut release, |release| {
        venue.call(release, OLD, &route, "none", verify_on_host)
    });
    let landed = report["completion"]["id"].as_str().unwrap();
    let newer = venue.release("newer", UNTRUSTED, &route, landed).1.unwrap();
    assert_eq!(newer.seq, 2);

    let error = venue
        .call(&release, OLD, &route, "none", verify_on_host)
        .unwrap_err();

    eprintln!("unknown key: {error}");
    assert!(
        error.contains("does not have a trusted publisher signature"),
        "{error}"
    );
    assert!(error.ends_with(UNKNOWN_LANDING), "{error}");
    assert!(
        !error.to_lowercase().contains("nothing was published"),
        "{error}"
    );
    assert_no_receipt(&release.out);
}

/// The options after `--json` in each call that the wrapper recorded.
fn call_options(release: &ReleaseFixture) -> Vec<String> {
    let calls = fs::read_to_string(release.gran.with_extension("calls")).unwrap();
    calls
        .lines()
        .map(|line| line.rsplit_once(" --json ").unwrap().1.to_owned())
        .collect()
}

/// The one record in a store of `gran`, and its file.
#[track_caller]
fn saved_record(store: &Path) -> (PathBuf, Submission) {
    let mut scopes = fs::read_dir(store.join("publications")).unwrap();
    let scope = scopes.next().unwrap().unwrap().path();
    assert!(scopes.next().is_none());
    let path = scope.join(format!("{VOLUME}.sub"));
    let record = retained_submission::decode(&fs::read(&path).unwrap()).unwrap();
    (path, record)
}

/// Changes the one record in a store of `gran`. Returns the publication ID.
#[track_caller]
fn change_record(store: &Path, change: impl FnOnce(&mut Submission)) -> [u8; 16] {
    let (path, mut record) = saved_record(store);
    change(&mut record);
    fs::write(&path, retained_submission::encode(&record).unwrap()).unwrap();
    record.publication_id
}

/// Starts the mount of the verification and returns while it still serves.
#[expect(
    clippy::zombie_processes,
    reason = "the mount must outlive this call; `gran umount` ends it"
)]
fn leave_the_mount(
    _: &mut GranProcess,
    scratch: &Path,
    receipt: &PublicationReceipt,
    plan: &ClosurePlan,
    release: &LandedRelease,
    config: &PublishConfig,
) -> Result<Option<String>, String> {
    /// Takes the arguments of the mount and does not start it.
    struct Arguments(Vec<OsString>);

    impl MountHost for Arguments {
        type Session<'a> = <GranProcess as MountHost>::Session<'a>;

        fn start(&mut self, args: &[OsString], _: &Path) -> io::Result<Self::Session<'_>> {
            self.0 = args.to_vec();
            Err(io::Error::other("only the arguments"))
        }
    }

    let mut arguments = Arguments(Vec::new());
    verify_mounted_release(&mut arguments, scratch, receipt, plan, release, config).unwrap_err();
    let private = scratch.join("verification");
    for dir in [&private, &private.join("mount"), &private.join("cache")] {
        create_private_dir(dir).unwrap();
    }
    Command::new(required_variable("GRANARY_GRAN"))
        .args(arguments.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let visible = private.join("mount").join(DESCRIPTOR_FILE);
    wait_until("the mount is visible", || visible.is_file());
    Err("left the mount".into())
}

/// Lands version 5 with a gran that outlives its caller: the server is paused,
/// so gran still holds the store when the call is repeated.
fn repeat_while_gran_still_runs(server: &Server, route: &[&str], start: &str) -> String {
    let venue = &server.venue;
    let server = server.pid();
    let mut release = venue.fixture("outlived", NEW);
    release.gran = venue.wrapper(
        "outliving-gran",
        "\"$gran\" \"$@\" > /dev/null 2>&1 &\n\
         until inode=$(stat -c %i \"$2/lock\" 2>/dev/null) \\\n\
             && grep -q \":$inode \" /proc/locks; do sleep 0.01; done\n\
         kill -KILL $$",
    );
    kill(server, Signal::SIGSTOP).unwrap();
    let error = venue
        .call(&release, NEW, route, start, verify_on_host)
        .unwrap_err();
    assert!(error.contains("The release may have landed"), "{error}");

    release.gran.clone_from(&venue.gran);
    let error = venue
        .call(&release, NEW, route, start, verify_on_host)
        .unwrap_err();
    eprintln!("still running: {error}");
    assert!(
        error.contains("store is in use by another gran process"),
        "{error}"
    );
    assert!(error.contains("repeat the same command"), "{error}");
    assert!(!error.contains("nothing was published"), "{error}");

    kill(server, Signal::SIGCONT).unwrap();
    let mut result = Err(String::new());
    wait_until("the first gran ended", || {
        result = venue.call(&release, NEW, route, start, verify_on_host);
        !matches!(&result, Err(error) if error.contains("store is in use"))
    });
    let fifth = result.unwrap();
    assert_eq!(fifth.seq, 5);
    assert_release(&release, &fifth, NEW);
    fifth.root.to_string()
}

/// Lands version 6 once, although two writers start from version 5 at once.
fn only_one_of_two_publishers_lands(venue: &Venue, routes: &[&Vec<&str>; 2], start: &str) {
    let results = std::thread::scope(|scope| {
        let race = |index: usize| {
            scope.spawn(move || {
                let (release, result) =
                    venue.release(&format!("race-{index}"), NEW, routes[index], start);
                if result.is_err() {
                    assert_no_receipt(&release.out);
                }
                result
            })
        };
        [race(0), race(1)].map(|publisher| publisher.join().unwrap())
    });
    let (landed, refused): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
    let [Ok(receipt)] = &landed[..] else {
        panic!("{landed:?} {refused:?}")
    };
    assert_eq!(receipt.seq, 6);
    let Err(error) = &refused[0] else {
        unreachable!("the other result is an error")
    };
    eprintln!("race: {error}");
    assert!(error.contains("nothing was published"), "{error}");
    assert!(
        error.contains("build the release on that version and name it with --expect-root"),
        "{error}"
    );
}

#[track_caller]
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..600 {
        if done() {
            return;
        }
        // Waits without a clock, like the observers of the signal tests.
        std::thread::park_timeout(Duration::from_millis(50));
    }
    panic!("timed out: {what}");
}

const TEAM: &str = "team";

/// The options of the enrolled writer `name`.
fn writer(name: &str) -> Vec<&str> {
    [&WRITER[..7], &[name]].concat()
}

/// Puts the certificate and key of `new` in place of those of `old`.
fn replace_certificate(dir: &Path, new: &str, old: &str) {
    for extension in ["crt", "key"] {
        let file = |name: &str| dir.join(name).with_extension(extension);
        fs::rename(file(new), file(old)).unwrap();
    }
}

/// Makes a call that lands, but whose answer is lost, with a gran in the file
/// `wrapper`. Returns the report that the tool did not get.
#[track_caller]
fn lose_the_answer(
    venue: &Venue,
    wrapper: &str,
    release: &mut ReleaseFixture,
    call: impl FnOnce(&ReleaseFixture) -> Result<PublicationReceipt, String>,
) -> serde_json::Value {
    release.gran = venue.wrapper(wrapper, LOST_REPORT);
    let error = call(release).unwrap_err();
    eprintln!("no answer: {error}");
    assert!(error.contains("The release may have landed"), "{error}");
    assert_no_receipt(&release.out);
    let report = fs::read(release.gran.with_extension("report")).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(report["outcome"], "landed");
    // A missing key reads as null, which could be equal to another one.
    assert!(report["publication_id"].is_string(), "{report}");
    release.gran.clone_from(&venue.gran);
    report
}

/// Checks that the receipt is about the landing in `report`.
#[track_caller]
fn assert_landing(
    report: &serde_json::Value,
    release: &ReleaseFixture,
    receipt: &PublicationReceipt,
) {
    assert_eq!(report["completion"]["seq"], receipt.seq);
    assert_eq!(report["completion"]["id"], receipt.root.to_string());
    let written = release.read_report();
    assert_eq!(written["publication_id"], report["publication_id"]);
}

/// Reads the descriptor of version `receipt` with the key of `seed`. The
/// command is written out here on purpose: a reader who has only the guide of
/// `gran cat` must get the release, without the code of this tool.
fn read_version(venue: &Venue, receipt: &PublicationReceipt, seed: u8) -> std::process::Output {
    let root = receipt.root.to_string();
    let mut command = Command::new(&venue.gran);
    command
        .args(["cat", venue.volume, DESCRIPTOR_FILE])
        .args(["--endpoint", &venue.endpoint])
        .args(["--seq", &receipt.seq.to_string()])
        .args(["--expect-root", &root, "--root-key", &publisher(seed)]);
    for pin in &venue.pins {
        command.args(["--pin", pin]);
    }
    command.output().unwrap()
}

/// Checks that the root of `receipt` verifies with the key of `seed` alone.
#[track_caller]
fn assert_signed(
    venue: &Venue,
    release: &ReleaseFixture,
    receipt: &PublicationReceipt,
    seed: u8,
    other: u8,
) {
    let read = read_version(venue, receipt, seed);
    assert!(read.status.success(), "{read:?}");
    let descriptor = fs::read(release.out.join("release").join(DESCRIPTOR_FILE)).unwrap();
    assert_eq!(read.stdout, descriptor);
    let read = read_version(venue, receipt, other);
    assert!(!read.status.success(), "{read:?}");
    assert!(read.stdout.is_empty());
    let error = String::from_utf8(read.stderr).unwrap();
    assert!(
        error.contains("carries no signature from a configured signing key"),
        "{error}"
    );
}

#[test]
#[ignore = "needs gran, granary-server, openssl and Linux with FUSE"]
fn real_authority_keeps_both_releases_valid_after_a_new_key_and_a_new_client_certificate() {
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    let server = Server::start(&dir, &[OLD, NEW], &[TEAM]);
    let venue = &server.venue;
    let (first_release, first) = venue.release("first", OLD, &writer(TEAM), "none");
    let first = first.unwrap();
    let start = first.root.to_string();

    // The release with the new key starts, but its certificate is revoked.
    let mut release = venue.fixture("second", NEW);
    let call =
        |release: &ReleaseFixture| venue.call(release, NEW, &writer(TEAM), &start, verify_on_host);
    let principal = server.setup.enrollment("revoke", &[], TEAM);
    let error = call(&release).unwrap_err();
    assert!(error.contains("nothing was published"), "{error}");
    assert!(error.contains("status 403"), "{error}");
    assert!(error.contains("repeat the same command"), "{error}");
    assert_no_receipt(&release.out);

    // It continues with a new certificate of the same principal, and its
    // first answer is lost.
    let renew = |name| {
        server.setup.client_certificate(name);
        let options = ["--principal", &*principal];
        server.setup.enrollment("attach", &options, name);
        replace_certificate(&dir, name, TEAM);
    };
    renew("renewed");
    let landed = lose_the_answer(venue, "killed-gran", &mut release, call);
    // The certificate is replaced once more before the repeat.
    assert_eq!(server.setup.enrollment("revoke", &[], TEAM), principal);
    renew("later");
    let second = call(&release).unwrap();
    assert_landing(&landed, &release, &second);

    assert_eq!((first.seq, second.seq), (1, 2));
    assert_release(&first_release, &first, OLD);
    assert_release(&release, &second, NEW);
    assert_signed(venue, &first_release, &first, OLD, NEW);
    assert_signed(venue, &release, &second, NEW, OLD);
}

#[test]
#[ignore = "needs gran, granary-server, openssl, Linux with FUSE and the empty bucket GRANARY_STORE_BUCKET"]
fn real_bucket_repeats_a_release_after_a_new_server_certificate() {
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    required_variable("GRANARY_STORE_ENDPOINT");
    let mut server = Server::start_on("s3:", &dir, &[OLD, NEW], &[TEAM]);
    // The run knows both certificates from its start.
    let next = server.setup.server_certificate("next");
    server.venue.pins.push(next);
    let mut release = server.venue.fixture("first", OLD);
    let call = |venue: &Venue, release: &ReleaseFixture| {
        venue.call(release, OLD, &writer(TEAM), "none", verify_on_host)
    };
    let landed = lose_the_answer(&server.venue, "killed-gran", &mut release, |release| {
        call(&server.venue, release)
    });

    replace_certificate(&dir, "next", "server");
    server.restart();
    let one_pin = Venue {
        pins: vec![server.venue.pins[1].clone()],
        ..server.venue.clone()
    };
    let error = call(&one_pin, &release).unwrap_err();
    assert!(error.contains("a run with another --pin"), "{error}");
    let first = call(&server.venue, &release).unwrap();

    assert_eq!(first.seq, 1);
    assert_landing(&landed, &release, &first);
    assert_release(&release, &first, OLD);
    // The new certificate alone is enough for a reader.
    assert_signed(&one_pin, &release, &first, OLD, NEW);
}

#[test]
#[ignore = "needs gran, granary-server, openssl and Linux with FUSE"]
fn real_authority_publishes_to_two_volumes_at_once() {
    let scratch = Scratch::new();
    let dir = scratch.0.canonicalize().unwrap();
    let clients = ["one", "two"];
    let server = Server::start(&dir, &[OLD, NEW], &clients);
    let runs = [0, 1].map(|index| {
        let venue = Venue {
            volume: [VOLUME, OTHER_VOLUME][index],
            ..server.venue.clone()
        };
        let release = venue.fixture(clients[index], [OLD, NEW][index]);
        (index, venue, release)
    });
    let both = std::sync::Barrier::new(2);
    let publish = |(index, venue, release): (usize, Venue, ReleaseFixture)| {
        let route = writer(clients[index]);
        let seed = [OLD, NEW][index];
        both.wait();
        let receipt = venue
            .call(&release, seed, &route, "none", verify_on_host)
            .unwrap();
        assert_eq!((&*receipt.volume, receipt.seq), (venue.volume, 1));
        assert_release(&release, &receipt, seed);
        assert_signed(&venue, &release, &receipt, seed, [NEW, OLD][index]);
        receipt.root
    };
    let roots = std::thread::scope(|scope| {
        let publish = &publish;
        runs.map(|run| scope.spawn(move || publish(run)))
            .map(|publisher| publisher.join().unwrap())
    });
    assert_ne!(roots[0], roots[1]);
}
