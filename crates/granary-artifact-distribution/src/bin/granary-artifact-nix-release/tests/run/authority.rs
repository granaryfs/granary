// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Releases through a real publication authority, with a real `gran` and a
//! real mount. Two things are scripted: Nix, and in the last release a wrapper
//! that runs the real `gran` and changes its report. The test needs Linux with FUSE, `openssl`
//! and a temporary directory that only its owner can write, on every level:
//! `gran` refuses a signing seed below a shared directory such as `/tmp`.
//! Set `GRANARY_GRAN` and `GRANARY_SERVER` to the two built programs.
//!
//! ```sh
//! cargo build --locked -p granary-cli -p granary-server
//! TMPDIR="$HOME/granary-test" cargo test --locked \
//!     -p granary-artifact-distribution --features nix-release \
//!     --bin granary-artifact-nix-release -- --ignored --nocapture real_authority
//! ```

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Stdio};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::{Engine as _, engine::general_purpose::STANDARD};

use super::*;

const VOLUME: &str = "release";
const KEY: &str = "-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes";

fn tool(name: &str) -> PathBuf {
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
}

impl Setup {
    fn openssl(&self, args: &str) -> Vec<u8> {
        run_tool(
            Command::new("openssl")
                .args(args.split_ascii_whitespace())
                .current_dir(&self.dir),
        )
    }

    fn admin(&self, args: &[&str], directory: &str) {
        run_tool(
            Command::new(&self.server)
                .args(args)
                .arg(self.dir.join(directory))
                .arg("--accept-unsupported-filesystem"),
        );
    }

    fn enrollment(&self, verb: &str, args: &[&str], client: &str) {
        let certificate = self.dir.join(client).with_extension("crt");
        let mut all = vec!["enrollment", verb];
        all.extend(args);
        all.extend(["--credential", certificate.to_str().unwrap(), "--dir"]);
        self.admin(&all, "enrollment");
    }

    /// Makes the server certificate and returns its TLS pin.
    fn server_certificate(&self) -> String {
        self.openssl(&format!(
            "req -x509 {KEY} -keyout server.key -out server.crt -days 2 -subj /CN=localhost \
             -addext subjectAltName=DNS:localhost"
        ));
        let pem = self.openssl("x509 -in server.crt -pubkey -noout");
        let pem = String::from_utf8(pem).unwrap();
        let spki: String = pem.lines().filter(|line| !line.contains("--")).collect();
        let spki = STANDARD.decode(spki).unwrap();
        format!("sha256/{}", STANDARD.encode(digest(&SHA256, &spki)))
    }

    /// Makes and enrolls a certificate for each of `clients`.
    fn enroll(&self, clients: &[&str]) {
        self.openssl(&format!(
            "req -x509 {KEY} -keyout ca.key -out ca.crt -days 2 -subj /CN=ca"
        ));
        let usage = "extendedKeyUsage=clientAuth\n";
        fs::write(self.dir.join("client.ext"), usage).unwrap();
        for client in clients {
            self.openssl(&format!(
                "req {KEY} -keyout {client}.key -out {client}.csr -subj /CN={client}"
            ));
            self.openssl(&format!(
                "x509 -req -in {client}.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
                 -extfile client.ext -out {client}.crt"
            ));
            self.enrollment("mint", &["--tenant", "tests"], client);
        }
    }
}

struct Venue {
    setup: Setup,
    child: Child,
    endpoint: String,
    pin: String,
    gran: PathBuf,
}

impl Venue {
    /// Starts an authority that serves [`VOLUME`], trusts `publisher_keys` and
    /// has enrolled a certificate for each of `clients`.
    fn start(dir: &Path, publisher_keys: &str, clients: &[&str]) -> Self {
        let gran = tool("GRANARY_GRAN");
        for name in ["state", "enrollment"] {
            create_private_dir(&dir.join(name)).unwrap();
        }
        let setup = Setup {
            dir: dir.to_path_buf(),
            server: tool("GRANARY_SERVER"),
        };
        setup.admin(&["initialise", "--volume", VOLUME, "--state-dir"], "state");
        setup.enroll(clients);
        let pin = setup.server_certificate();
        let child = Command::new(&setup.server)
            // `port` waits for a line of this level.
            .env("RUST_LOG", "info")
            .env("GRANARY_LISTEN", "127.0.0.1:0")
            .env("GRANARY_TLS_CERT", dir.join("server.crt"))
            .env("GRANARY_TLS_KEY", dir.join("server.key"))
            .env("GRANARY_STORE", "memory:")
            .env("GRANARY_AUTHORITY", "single-process")
            .env("GRANARY_AUTHORITY_STATE_DIR", dir.join("state"))
            .env("GRANARY_AUTHORITY_ENROLLMENT_DIR", dir.join("enrollment"))
            .env("GRANARY_AUTHORITY_CLIENT_CA", dir.join("ca.crt"))
            .env("GRANARY_AUTHORITY_VOLUMES", VOLUME)
            .env(
                "GRANARY_AUTHORITY_VOLUME_RELEASE_PUBLISHER_KEYS",
                publisher_keys,
            )
            .env("GRANARY_AUTHORITY_ACCEPT_UNSUPPORTED_FILESYSTEM", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut venue = Self {
            setup,
            child,
            endpoint: String::new(),
            pin,
            gran,
        };
        venue.endpoint = format!("https://localhost:{}", venue.port());
        venue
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

    /// Runs one release in the new directory `name`, signed with `seed`.
    fn release(
        &self,
        name: &str,
        seed: u8,
        route: &[&str],
        start: &str,
    ) -> (ReleaseFixture, Result<PublicationReceipt, String>) {
        let dir = self.setup.dir.join(name);
        create_private_dir(&dir).unwrap();
        let mut fixture = ReleaseFixture::new(&dir, "");
        fixture.gran.clone_from(&self.gran);
        fs::write(&fixture.seed, [seed; 32]).unwrap();
        fs::set_permissions(&fixture.seed, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(fixture.seed.with_extension("pub"), public_key(seed)).unwrap();
        let flags = flags_with(&[route, &["--expect-root", start]].concat());
        let result = Args::parse(flags).and_then(|mut args| {
            args.connection =
                Connection::new(self.endpoint.clone(), vec![self.pin.clone()]).unwrap();
            // The signing key comes last, so taking the first key fails.
            args.publisher_keys = [OLD, NEW]
                .into_iter()
                .filter(|&key| key != seed)
                .chain([seed])
                .map(publisher)
                .collect();
            if let PublishMode::Authority(writer) = &mut args.mode {
                let client = self.setup.dir.join(&writer.credential_context);
                writer.client_cert = client.with_extension("crt");
                writer.client_key = client.with_extension("key");
            }
            fixture.run_with_verifier(args, &Interrupts::default(), verify_on_host)
        });
        (fixture, result)
    }
}

impl Drop for Venue {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const OLD: u8 = 1;
const NEW: u8 = 2;
const UNTRUSTED: u8 = 3;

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
    let mut venue = Venue::start(
        &dir,
        &[OLD, NEW].map(publisher).join(","),
        &["team", "former", "shared"],
    );
    let writer = |context| [&WRITER[..7], &[context]].concat();
    let (team, former, shared) = (writer("team"), writer("former"), writer("shared"));

    let (release, first) = venue.release("first", OLD, &team, "none");
    let first = first.unwrap();
    assert_eq!(first.seq, 1);
    assert_release(&release, &first, OLD);
    let start = first.root.to_string();

    venue.setup.enrollment("revoke", &[], "former");
    // Anyone can read this key, so gran refuses it.
    let readable = fs::Permissions::from_mode(0o644);
    fs::set_permissions(dir.join("shared.key"), readable).unwrap();
    for (name, seed, route, start, reason) in [
        (
            "no-certificate",
            OLD,
            &WRITER[..2],
            &*start,
            "--client-cert is required with --publish-mode authority. Nothing was published",
        ),
        ("revoked", OLD, &former, &start, "status 403"),
        (
            "readable-key",
            OLD,
            &shared,
            &start,
            "client credential key file could not be loaded",
        ),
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
    let (release, second) = venue.release("second", NEW, &team, &start);
    let second = second.unwrap();
    assert_eq!(second.seq, 2);
    assert_ne!(second.root, first.root);
    assert_release(&release, &second, NEW);

    recover_a_doubtful_landing(&mut venue, &team, &second.root.to_string());
}

/// Lands version 3 with a gran whose report leaves a doubt. The printed
/// command must report that landing, and publish nothing again.
fn recover_a_doubtful_landing(venue: &mut Venue, route: &[&str], start: &str) {
    let doubtful = venue.setup.dir.join("doubtful-gran");
    // The script finds gran beside itself, so no path needs quotes.
    std::os::unix::fs::symlink(&venue.gran, venue.setup.dir.join("real-gran")).unwrap();
    let script = "#!/bin/sh\n\
         gran=\"${0%/*}/real-gran\"\n\
         case \" $* \" in *' --recover '*) exec \"$gran\" \"$@\" ;; esac\n\
         \"$gran\" \"$@\" > \"$0.report\"\n\
         status=$?\n\
         sed 's/\"uncertain\":false/\"uncertain\":true/' \"$0.report\"\n\
         exit $status\n";
    fs::write(&doubtful, script).unwrap();
    fs::set_permissions(&doubtful, fs::Permissions::from_mode(0o700)).unwrap();
    venue.gran.clone_from(&doubtful);

    let (release, third) = venue.release("third", NEW, route, start);
    let error = third.unwrap_err();
    eprintln!("doubt: {error}");
    assert_no_receipt(&release.out);
    let report = fs::read(doubtful.with_extension("report")).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(report["completion"]["seq"], 3);
    let expected = format!(
        "published {VOLUME} seq=3 id={} publication={} ",
        report["completion"]["id"].as_str().unwrap(),
        report["publication_id"].as_str().unwrap()
    );
    let command = error.lines().find(|line| line.starts_with("  '")).unwrap();
    for _ in 0..2 {
        let output = Command::new("sh").args(["-c", command]).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let answer = String::from_utf8(output.stdout).unwrap();
        eprintln!("{answer}");
        assert!(answer.starts_with(&expected), "{answer}");
    }
}
