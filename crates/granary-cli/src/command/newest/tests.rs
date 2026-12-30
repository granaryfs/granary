// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "changes and lists entries of the test's own scratch directory"
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::Mutex;

use granary_client::mount_test_fixture::{ReadRoutes, serve_read};
use granary_client::{HintUpdate, prepare_private_cache};
use granary_core::authlog::{EPOCH_LEN, Epoch};
use granary_core::authority_answer::{Head, VolumeStatus, encode_status};
use granary_core::{hash::GrainId, rootstore::RootStore as _};
use granary_net::http_fixture::{LoopbackTls, loopback_runtime};
use granary_store::{backend::GranaryStore, crypto::SigningKey};
use http_body_util::Full;
use hyper::{Response, body::Bytes};
use object_store::memory::InMemory;

use super::*;
use crate::tests::{ScratchDir, create_private_dir, install_mount_card, signed_root, tainted_only};

const NAME: &str = "example.com/tools";

/// How the peer answers the question about the volume's status.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The newest version that the authority knows, and the ID of its root.
    Head(Option<(u64, GrainId)>),
    Refused(u16, &'static str),
}

const NO_AUTHORITY: Answer = Answer::Refused(404, "unknown-target");

/// What the peer serves. A test changes it between calls.
struct Peer {
    status: Answer,
    /// How many reads of a root still find nothing.
    missing: usize,
    /// The next answers to the question for the newest number, before the store
    /// answers it.
    listed: VecDeque<&'static str>,
    /// How long each answer takes.
    delay: Duration,
    requests: Vec<String>,
}

/// A server, a user's folder with a card for it, and the key that signs.
struct Setup {
    scratch: ScratchDir,
    runtime: tokio::runtime::Runtime,
    server: LoopbackTls,
    store: Arc<GranaryStore<InMemory>>,
    peer: Arc<Mutex<Peer>>,
    key: SigningKey,
    credentials: ProcessCredentials,
    limit: Duration,
    /// The directories for mounts at boot, for a test of root's cache.
    #[cfg(target_os = "linux")]
    boot: Option<granary_client::BootFolders>,
    /// How long the read of the local files takes.
    slow: Duration,
    /// How long stderr takes no text.
    blocked: Duration,
}

struct Outcome {
    exit: ExitCode,
    stdout: String,
    reports: String,
}

/// Run a named settings refusal without opening a cache or server connection.
#[track_caller]
pub(crate) fn configured_refusal(cards: VolumeCards, name: &str) -> String {
    let credentials = process_credentials();
    let machine = Machine {
        files: Arc::new(Files {
            cards,
            cache: None,
            euid: credentials.euid,
            #[cfg(target_os = "linux")]
            boot: None,
            slow: Duration::ZERO,
        }),
        credentials: &credentials,
        limit: LIMIT,
    };
    let mut stdout = Vec::new();
    let reports = RefCell::new(Vec::new());
    assert_eq!(
        run(
            &[name.into(), SAVED_MINIMUM.into()],
            logging::Flags::default(),
            &|_| None,
            &machine,
            &mut stdout,
            &|message| reports.borrow_mut().push(message.to_string()),
        ),
        ExitCode::FAILURE
    );
    assert!(stdout.is_empty());
    reports.into_inner().join("\n")
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32]).unwrap()
}

fn volume() -> VolumeName {
    VolumeName::new("tools".to_owned()).unwrap()
}

fn response(code: u16, header: (&str, &str), body: Vec<u8>) -> io::Result<Response<Full<Bytes>>> {
    Response::builder()
        .status(code)
        .header(header.0, header.1)
        .body(Full::new(Bytes::from(body)))
        .map_err(io::Error::other)
}

impl Setup {
    /// A served volume with these versions, and its installed card.
    fn new(versions: &[u64]) -> Self {
        let runtime = loopback_runtime();
        let store = Arc::new(GranaryStore::new(InMemory::new()));
        let peer = Arc::new(Mutex::new(Peer {
            status: Answer::Head(None),
            missing: 0,
            listed: VecDeque::new(),
            delay: Duration::ZERO,
            requests: Vec::new(),
        }));
        let shared = (Arc::clone(&store), Arc::clone(&peer));
        let server = LoopbackTls::start(&runtime, move || {
            let (store, peer) = shared.clone();
            move |request: hyper::Request<hyper::body::Incoming>| {
                let (store, peer) = (Arc::clone(&store), Arc::clone(&peer));
                async move { answer(&store, &peer, &request).await }
            }
        });
        let setup = Self {
            scratch: ScratchDir::new(),
            runtime,
            server,
            store,
            peer,
            key: key(1),
            credentials: process_credentials(),
            limit: LIMIT,
            #[cfg(target_os = "linux")]
            boot: None,
            slow: Duration::ZERO,
            blocked: Duration::ZERO,
        };
        for &seq in versions {
            setup.publish(seq, &setup.key);
        }
        setup.install_card(|_| {});
        setup
    }

    fn publish(&self, seq: u64, key: &SigningKey) -> GrainId {
        self.put_root(seq, signed_root(volume(), key, seq, 1))
    }

    fn put_root(&self, seq: u64, root: Vec<u8>) -> GrainId {
        let id = GrainId::of(&root);
        self.runtime
            .block_on(self.store.put_root("tools", seq, root))
            .unwrap();
        id
    }

    fn install_card(
        &self,
        change: impl FnOnce(&mut granary_net::connection_card::ConnectionCard),
    ) -> VolumeCards {
        install_mount_card(&self.scratch.0, NAME, |card| {
            card.endpoint.clone_from(&self.server.endpoint);
            card.pins = vec![self.server.pin];
            card.publisher_key = *self.key.public_key();
            change(card);
        })
        .0
    }

    fn cache_location(&self) -> (PathBuf, PathBuf) {
        (self.scratch.0.clone(), PathBuf::from(".cache/granary"))
    }

    fn cache_path(&self) -> PathBuf {
        let (root, caches) = self.cache_location();
        root.join(caches).join(NAME)
    }

    /// The directories for mounts at boot, with the default cache folder.
    #[cfg(target_os = "linux")]
    fn boot_folders(&self) -> granary_client::BootFolders {
        let (root, caches) = self.cache_location();
        let (mounts, caches) = (root.join("gran"), root.join(caches));
        granary_client::BootFolders::new(root, mounts, caches, self.credentials.euid)
    }

    /// Opens the default cache of a mount, as `gran mount` does.
    fn open_cache(&self) -> Cache {
        let (base, suffix) = self.cache_location();
        prepare_private_cache(&base, &suffix.join(NAME), self.credentials.euid).unwrap();
        let origin = cache_origin(
            &self.server.endpoint,
            &[self.server.pin],
            Some(self.key.public_key()),
        );
        Cache::open(&self.cache_path(), 1 << 20, &origin).unwrap()
    }

    fn peer(&self, change: impl FnOnce(&mut Peer)) {
        change(&mut self.peer.lock().unwrap());
    }

    fn requests(&self) -> Vec<String> {
        std::mem::take(&mut self.peer.lock().unwrap().requests)
    }

    fn options(&self, keys: &[&SigningKey]) -> Vec<String> {
        let mut options = vec![
            "tools".into(),
            "--endpoint".into(),
            self.server.endpoint.clone(),
            "--pin".into(),
            render_tls_pin(&self.server.pin),
        ];
        for key in keys {
            options.push("--publisher-key".into());
            options.push(format!("ed25519:{}", hex(key.public_key())));
        }
        options
    }

    /// `options` as a printed command shows them.
    fn shown_options(&self, keys: &[&SigningKey]) -> String {
        let endpoint = &self.server.endpoint;
        self.options(keys)
            .join(" ")
            .replace(endpoint, &format!("'{endpoint}'"))
    }

    fn call(&self, args: &[&str]) -> Outcome {
        self.call_on(args, &self.credentials, Some(self.cache_location()))
    }

    fn call_on(
        &self,
        args: &[&str],
        credentials: &ProcessCredentials,
        cache: Option<(PathBuf, PathBuf)>,
    ) -> Outcome {
        let args: Vec<_> = args.iter().map(OsString::from).collect();
        let machine = Machine {
            files: Arc::new(Files {
                cards: VolumeCards::new(self.scratch.0.clone(), self.credentials.euid),
                cache,
                euid: self.credentials.euid,
                #[cfg(target_os = "linux")]
                boot: self.boot.clone(),
                slow: self.slow,
            }),
            credentials,
            limit: self.limit,
        };
        let mut stdout = Vec::new();
        let reports = RefCell::new(String::new());
        let exit = run(
            &args,
            logging::Flags::default(),
            &|_| None,
            &machine,
            &mut stdout,
            &|message| {
                use std::fmt::Write as _;
                wait(self.blocked);
                writeln!(reports.borrow_mut(), "{message}").unwrap();
            },
        );
        Outcome {
            exit,
            stdout: String::from_utf8(stdout).unwrap(),
            reports: reports.into_inner(),
        }
    }

    /// Checks a refusal for a person and in JSON, and returns its text. No file
    /// changes.
    #[track_caller]
    fn assert_refused(&self, args: &[&str], kind: &str, cause: &str, next: &str) -> String {
        self.assert_refused_with(args, kind, "", cause, next)
    }

    /// `fields` are the ones after the message in JSON.
    #[track_caller]
    fn assert_refused_with(
        &self,
        args: &[&str],
        kind: &str,
        fields: &str,
        cause: &str,
        next: &str,
    ) -> String {
        let before = tree(&self.scratch.0);
        let text = self.call(args);
        assert_eq!(text.exit, ExitCode::FAILURE, "{}", text.reports);
        assert_eq!(text.stdout, "");
        for expected in [cause, next] {
            assert!(
                text.reports.contains(expected),
                "{expected}: {}",
                text.reports
            );
        }
        // A message can have the path of the scratch directory, which can need an escape.
        let message = text.reports.lines().next().unwrap();
        let message = quote(message.strip_prefix("gran newest: ").unwrap());
        let message = &message[1..message.len() - 1];
        let json = self.call(&[args, &["--json"]].concat());
        assert_eq!(json.exit, ExitCode::FAILURE);
        assert_eq!(json.stdout, refusal_line(args[0], kind, message, fields));
        assert_eq!(json.reports, "");
        assert_eq!(tree(&self.scratch.0), before);
        text.reports
    }
}

/// The whole output of a refusal in JSON. `message` is already escaped.
fn refusal_line(name: &str, kind: &str, message: &str, fields: &str) -> String {
    format!(
        "{{\"schema_version\":1,\"volume\":\"{name}\",\"error\":{{\"kind\":\"{kind}\",\"message\":\"{message}\"{fields}}}}}\n"
    )
}

/// The whole output for a version in JSON.
fn version_line(name: &str, seq: u64, id: GrainId) -> String {
    format!(
        "{{\"schema_version\":1,\"volume\":\"{name}\",\"newest\":{{\"seq\":{seq},\"id\":\"{id}\"}},\"name_confirmed\":true}}\n"
    )
}

#[expect(
    clippy::disallowed_methods,
    reason = "delays an answer of the test's peer"
)]
async fn answer(
    store: &GranaryStore<InMemory>,
    peer: &Mutex<Peer>,
    request: &hyper::Request<hyper::body::Incoming>,
) -> io::Result<Response<Full<Bytes>>> {
    let path = request.uri().path().to_owned();
    let (status, delay, missing, listed) = {
        let mut peer = peer.lock().unwrap();
        peer.requests.push(path.clone());
        let missing = path.contains("/root/") && peer.missing > 0;
        peer.missing -= usize::from(missing);
        let listed = path.ends_with("/max-seq").then(|| peer.listed.pop_front());
        (peer.status, peer.delay, missing, listed.flatten())
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    if let Some(listed) = listed {
        return response(200, ("content-type", "text/plain"), listed.into());
    }
    if missing {
        return response(404, ("granary-error", "not-found"), Vec::new());
    }
    if !path.ends_with("/status") {
        return serve_read(store, "tools", ReadRoutes::All, request).await;
    }
    match status {
        Answer::Head(head) => {
            let status = VolumeStatus {
                epoch: Epoch::from_bytes([7; EPOCH_LEN]),
                head: head.map(|head| Head::new(Some(head))),
                open: None,
            };
            response(
                200,
                ("content-type", "application/vnd.granary.volume-status.v1"),
                encode_status(status).unwrap(),
            )
        }
        Answer::Refused(code, token) => response(code, ("granary-error", token), Vec::new()),
    }
}

/// Waits at least this long, unlike a parked thread.
#[expect(
    clippy::disallowed_methods,
    reason = "a real wait, as a slow disk or a blocked stderr makes the command wait"
)]
pub(super) fn wait(time: Duration) {
    std::thread::sleep(time);
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Every entry below `root` with what a write or a rename would change.
fn tree(root: &Path) -> BTreeMap<PathBuf, (u64, u32, u64, i64, i64)> {
    let mut found = BTreeMap::new();
    let mut open = vec![root.to_owned()];
    while let Some(path) = open.pop() {
        let meta = path.symlink_metadata().unwrap();
        if meta.is_dir() {
            open.extend(path.read_dir().unwrap().map(|entry| entry.unwrap().path()));
        }
        let facts = (
            meta.ino(),
            meta.mode(),
            meta.len(),
            meta.ctime(),
            meta.ctime_nsec(),
        );
        found.insert(path, facts);
    }
    found
}

#[test]
fn a_configured_volume_shows_a_version_that_the_next_command_takes() {
    let setup = Setup::new(&[1, 41]);
    let id = GrainId::of(&signed_root(volume(), &setup.key, 41, 1));

    let text = setup.call(&[NAME]);
    assert_eq!(text.exit, ExitCode::SUCCESS, "{}", text.reports);
    assert_eq!(text.reports, "");
    assert_eq!(
        text.stdout,
        format!("example.com/tools: newest version 41\n  root: {id}\n")
    );
    // A version needs no question about the volume's name.
    assert_eq!(
        setup.requests(),
        [
            "/volume/tools/max-seq".to_owned(),
            format!("/volume/tools/root/{:020}", 41),
        ]
    );
    let json = setup.call(&["--json", NAME]);
    assert_eq!(json.exit, ExitCode::SUCCESS);
    assert_eq!(json.reports, "");
    assert_eq!(json.stdout, version_line(NAME, 41, id));

    let printed = text.stdout.trim_end().rsplit(' ').next().unwrap();
    assert_eq!(
        crate::publication::Replace::parse_expected(printed).unwrap(),
        crate::publication::Replace::Expected(Some(id))
    );
    let cat = ["tools", "file", "--expect-root", printed, "--seq", "41"];
    let mut cat: Vec<_> = cat.iter().map(OsString::from).collect();
    cat.extend(setup.options(&[]).iter().skip(1).map(OsString::from));
    assert_eq!(crate::parse_cat(&cat).unwrap().expected_root, Some(id));
}

#[test]
fn options_replace_the_card_and_trust_each_given_key() {
    let mut setup = Setup::new(&[]);
    let new = key(2);
    setup.publish(5, &new);
    let old = std::mem::replace(&mut setup.key, key(3));
    let both = setup.options(&[&old, &new]);
    let both: Vec<_> = both.iter().map(String::as_str).collect();
    let found = setup.call(&both);
    assert_eq!(found.exit, ExitCode::SUCCESS, "{}", found.reports);
    assert!(found.stdout.starts_with("tools: newest version 5\n"));

    let one = setup.options(&[&old]);
    let one: Vec<_> = one.iter().map(String::as_str).collect();
    let command = format!("  gran newest {}\n", setup.shown_options(&[&old]));
    setup.assert_refused(
        &one,
        "untrusted",
        "version 5 is not signed with a trusted publisher key",
        &format!(
            "Get its public key from the publisher in a way that you already trust, not from this \
             server, and add it with another --publisher-key to:\n{command}"
        ),
    );
    setup.install_card(|card| card.publisher_key = *old.public_key());
    setup.assert_refused(
        &[NAME],
        "untrusted",
        "version 5 is not signed with a trusted publisher key",
        &format!(
            "Get the current card from the publisher in a way that you already trust, not from \
             this server, and install it. Then run:\n  gran newest {NAME}\n"
        ),
    );
}

#[test]
fn a_version_with_a_wrong_signature_is_refused() {
    let setup = Setup::new(&[]);
    let mut root = signed_root(volume(), &setup.key, 5, 1);
    *root.last_mut().unwrap() ^= 1;
    setup.put_root(5, root);
    setup.assert_refused(
        &[NAME],
        "untrusted",
        "root 5: ",
        &format!(
            "Do not use this version. Tell the publisher and the operator of the server. After \
             the repair, run:\n  gran newest {NAME}\n"
        ),
    );
}

#[test]
fn an_empty_volume_is_confirmed_by_an_authority() {
    let setup = Setup::new(&[]);
    let unsure = "example.com/tools: no version yet. This server cannot tell a wrong name from an \
                  empty volume, so check the name.\n";
    for (status, text) in [
        (Answer::Head(None), "example.com/tools: no version yet\n"),
        (
            Answer::Refused(404, "no-log"),
            "example.com/tools: no version yet\n",
        ),
        (NO_AUTHORITY, unsure),
    ] {
        setup.peer(|peer| peer.status = status);
        let found = setup.call(&[NAME]);
        assert_eq!(found.exit, ExitCode::SUCCESS, "{}", found.reports);
        assert_eq!(found.stdout, text);
        let json = setup.call(&[NAME, "--json"]);
        assert_eq!(json.exit, ExitCode::SUCCESS);
        let confirmed = status != NO_AUTHORITY;
        assert_eq!(
            json.stdout,
            format!(
                "{{\"schema_version\":1,\"volume\":\"example.com/tools\",\"newest\":null,\"name_confirmed\":{confirmed}}}\n"
            )
        );
    }
    for (status, kind, cause, next) in [
        (
            Answer::Refused(404, "unknown-volume"),
            "unknown-volume",
            "the server does not serve a volume named tools",
            "Correct the name of the volume or the server in:",
        ),
        (
            Answer::Refused(503, "unavailable"),
            "unreachable",
            "the authority is not ready",
            "Check the connection to the server, then run:",
        ),
        (
            Answer::Refused(500, "internal"),
            "server",
            "the authority refused the question about the volume",
            "Tell its operator. After the repair, run:",
        ),
        (
            Answer::Head(Some((4, GrainId::of(b"root 4")))),
            "server",
            "the server has version 4, but then offers no version",
            "Tell its operator. After the repair, run:",
        ),
    ] {
        setup.peer(|peer| peer.status = status);
        let next = format!("{next}\n  gran newest {NAME}\n");
        setup.assert_refused(&[NAME], kind, cause, &next);
    }
}

#[test]
fn a_version_that_lands_during_the_read_is_read_again() {
    let setup = Setup::new(&[3]);
    setup.peer(|peer| peer.missing = 1);
    let found = setup.call(&[NAME]);
    assert_eq!(found.exit, ExitCode::SUCCESS, "{}", found.reports);
    assert!(found.stdout.contains("newest version 3\n"));
    assert_eq!(setup.requests().len(), 4);

    setup.peer(|peer| peer.missing = usize::MAX);
    setup.assert_refused(
        &[NAME],
        "server",
        "root 3 is listed but missing",
        &format!("After the repair, run:\n  gran newest {NAME}\n"),
    );
    // Two calls with two reads each.
    assert_eq!(setup.requests().len(), 8);
}

#[test]
fn a_newer_or_first_version_that_lands_meanwhile_is_the_answer() {
    let setup = Setup::new(&[3]);
    // Version 2 is listed and missing, and then version 3 is there.
    setup.peer(|peer| {
        peer.missing = 1;
        peer.listed = ["00000000000000000002"].into();
    });
    let found = setup.call(&[NAME]);
    assert!(
        found.stdout.contains("newest version 3\n"),
        "{}",
        found.reports
    );
    // The list is empty, and then the authority has version 3 with the same root.
    let id = GrainId::of(&signed_root(volume(), &setup.key, 3, 1));
    setup.peer(|peer| {
        peer.status = Answer::Head(Some((3, id)));
        peer.listed = [EMPTY].into();
    });
    let found = setup.call(&[NAME]);
    assert!(
        found.stdout.contains("newest version 3\n"),
        "{}",
        found.reports
    );
}

/// Seq 0 means that there is no version.
const EMPTY: &str = "00000000000000000000";

#[test]
fn a_server_that_contradicts_itself_or_breaks_the_format_is_wrong() {
    let setup = Setup::new(&[3]);
    let id = GrainId::of(&signed_root(volume(), &setup.key, 3, 1));
    let other = GrainId::of(b"another root");
    let other_root =
        format!("the server has version 3 with root {other}, but then offers it with root {id}");
    let next = format!(
        "The answer of the server is wrong. Tell its operator. After the repair, run:\n  gran \
         newest {NAME}\n"
    );
    for (missing, status, listed, cause) in [
        (
            1,
            None,
            vec!["00000000000000000008"],
            "the server listed version 8, but then offers version 3",
        ),
        // The root of version 3 is missing too.
        (
            2,
            None,
            vec!["00000000000000000008"],
            "the server listed version 8, but then offers version 3",
        ),
        (
            1,
            None,
            vec!["00000000000000000008", EMPTY],
            "the server listed version 8, but then offers no version",
        ),
        (
            0,
            Some((9, id)),
            vec![EMPTY],
            "the server has version 9, but then offers version 3",
        ),
        (0, Some((3, other)), vec![EMPTY], &*other_root),
        (
            0,
            None,
            vec!["not a number"],
            "remote: refused the store's response: max-seq body: hint body is 12 bytes (want exactly 20)",
        ),
        (
            0,
            None,
            vec!["18446744073709551615"],
            "remote: refused the store's response: max-seq body: u64::MAX is reserved and can never be a head",
        ),
        (
            0,
            None,
            vec!["000000000000000000003"],
            "remote: refused the store's response: max-seq body: longer than 20 bytes",
        ),
    ] {
        // One script for the text and one for JSON.
        let script = || {
            setup.peer(|peer| {
                peer.status = Answer::Head(status);
                peer.missing = missing;
                peer.listed = listed.iter().copied().collect();
            });
        };
        script();
        let text = setup.call(&[NAME]);
        assert_eq!(text.reports, format!("gran newest: {cause}\n{next}"));
        script();
        let json = setup.call(&[NAME, "--json"]);
        assert_eq!(json.stdout, refusal_line(NAME, "server", cause, ""));
    }
}

#[test]
fn a_version_below_either_saved_minimum_is_refused() {
    for (mount, shared) in [(Some(9), None), (None, Some(9)), (Some(4), Some(9))] {
        let setup = Setup::new(&[7]);
        let mut cache = setup.open_cache();
        if let Some(seq) = mount {
            cache.raise_mount_anchor(&volume(), seq).unwrap();
        }
        cache.raise_anchor(&volume(), shared, HintUpdate::Unchanged);
        // The cache stays open, as it does under a mount.
        setup.assert_refused_with(
            &[NAME],
            "older-version",
            ",\"offered_seq\":7,\"saved_minimum\":9",
            "the server offers version 7, but this machine has already accepted version 9",
            &format!("After the repair, run:\n  gran newest {NAME}\n"),
        );
        setup.publish(9, &setup.key);
        assert_eq!(setup.call(&[NAME]).exit, ExitCode::SUCCESS);
        // Options name no default cache, so nothing is compared.
        cache.raise_mount_anchor(&volume(), 10).unwrap();
        let options = setup.options(&[&setup.key]);
        let options: Vec<_> = options.iter().map(String::as_str).collect();
        assert_eq!(setup.call(&options).exit, ExitCode::SUCCESS);
    }
    let setup = Setup::new(&[]);
    setup.open_cache().raise_mount_anchor(&volume(), 2).unwrap();
    // The saved minimum decides before the question about the name.
    setup.peer(|peer| peer.status = Answer::Refused(404, "unknown-volume"));
    setup.assert_refused_with(
        &[NAME],
        "older-version",
        ",\"offered_seq\":null,\"saved_minimum\":2",
        "the server offers no version, but this machine has already accepted version 2",
        "gran newest",
    );
}

#[test]
fn a_damaged_record_gives_no_minimum_and_an_unreadable_one_stops_the_command() {
    for (record, damaged) in [("anchors/tools.mount", 9), ("anchors/tools", 8)] {
        let setup = Setup::new(&[7]);
        let mut cache = setup.open_cache();
        if damaged == 9 {
            cache.raise_mount_anchor(&volume(), 9).unwrap();
        } else {
            cache.raise_anchor(&volume(), Some(8), HintUpdate::Unchanged);
        }
        drop(cache);
        assert_eq!(setup.call(&[NAME]).exit, ExitCode::FAILURE);
        let record = setup.cache_path().join(record);
        for folder in [false, true] {
            if folder {
                std::fs::remove_file(&record).unwrap();
                std::fs::create_dir(&record).unwrap();
            } else {
                std::fs::write(&record, b"damaged").unwrap();
            }
            let found = setup.call(&[NAME]);
            assert!(
                found.stdout.contains("newest version 7\n"),
                "{}",
                found.reports
            );
        }
    }

    let setup = Setup::new(&[7]);
    drop(setup.open_cache());
    let anchors = setup.cache_path().join("anchors");
    std::fs::remove_dir_all(&anchors).unwrap();
    std::fs::write(&anchors, b"").unwrap();
    let keep = format!(
        "Keep the folder, because it holds the saved minimum. Then run:\n  gran newest {NAME}\n"
    );
    let unreadable = "the saved minimum in ";
    setup.assert_refused(&[NAME], "settings", unreadable, &keep);
    std::fs::remove_file(&anchors).unwrap();
    std::os::unix::fs::symlink(&setup.scratch.0, &anchors).unwrap();
    setup.assert_refused(&[NAME], "settings", unreadable, &keep);
}

/// The higher record is the answer, and the server is not asked.
#[test]
fn the_saved_minimum_is_read_without_the_server() {
    let setup = Setup::new(&[7]);
    let minimum = [NAME, "--saved-minimum"];
    let assert_answer = |text: &str, number: &str| {
        let before = tree(&setup.scratch.0);
        let found = setup.call(&minimum);
        assert_eq!(found.exit, ExitCode::SUCCESS, "{}", found.reports);
        assert_eq!(found.stdout, format!("{NAME}: {text}\n"));
        let found = setup.call(&["--saved-minimum", NAME, "--json"]);
        assert_eq!(found.exit, ExitCode::SUCCESS, "{}", found.reports);
        assert_eq!(
            found.stdout,
            format!("{{\"schema_version\":1,\"volume\":\"{NAME}\",\"saved_minimum\":{number}}}\n")
        );
        assert_eq!(tree(&setup.scratch.0), before);
        assert_eq!(setup.requests(), Vec::<String>::new());
    };
    assert_answer("no saved minimum", "null");
    // The cache stays open, as it does under a mount.
    let mut cache = setup.open_cache();
    assert_answer("no saved minimum", "null");
    cache.raise_mount_anchor(&volume(), 8).unwrap();
    assert_answer("saved minimum 8", "8");
    cache.raise_anchor(&volume(), Some(41), HintUpdate::Unchanged);
    assert_answer("saved minimum 41", "41");
    cache.raise_mount_anchor(&volume(), 42).unwrap();
    assert_answer("saved minimum 42", "42");

    // Another card asks for another cache.
    setup.install_card(|card| card.publisher_key = [9; 32]);
    setup.assert_refused(
        &minimum,
        "settings",
        "belongs to another server address",
        "The saved minimum for this card is unknown. Check the card first, or run `gran newest \
         example.com/tools --saved-minimum` on another machine that mounts this volume. Keep the \
         old folder, because it holds the saved minimum. To check the card, run `cat -- ",
    );

    // Without the directory of its records, a cache with a marker is damaged.
    let setup = Setup::new(&[7]);
    drop(setup.open_cache());
    let records = setup.cache_path().join("anchors");
    std::fs::remove_dir(&records).unwrap();
    setup.assert_refused(
        &minimum,
        "settings",
        &format!("stat {}: ", records.display()),
        &format!("Then run:\n  gran newest {NAME} --saved-minimum\n"),
    );
    assert_eq!(setup.call(&[NAME]).exit, ExitCode::SUCCESS);
}

/// A number from one record would hide that the other one may hold a higher one.
#[test]
fn a_damaged_or_unreadable_record_has_no_saved_minimum_to_print() {
    for (record, other, floor) in [
        (
            "anchors/tools.mount",
            "anchors/tools",
            "mount-private floor",
        ),
        ("anchors/tools", "anchors/tools.mount", "shared floor"),
    ] {
        let setup = Setup::new(&[7]);
        let mut cache = setup.open_cache();
        cache.raise_mount_anchor(&volume(), 8).unwrap();
        cache.raise_anchor(&volume(), Some(8), HintUpdate::Unchanged);
        drop(cache);
        let next = format!("Then run:\n  gran newest {NAME} --saved-minimum\n");
        let path = setup.cache_path().join(record);
        assert!(setup.cache_path().join(other).is_file());
        let refused = |cause: &str| {
            let cause = format!("read {floor} {}: {cause}", path.display());
            setup.assert_refused(&[NAME, "--saved-minimum"], "settings", &cause, &next);
        };
        std::fs::write(&path, b"damaged").unwrap();
        refused("the record is damaged");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("nowhere", &path).unwrap();
        refused("");
    }
}

#[test]
fn a_slow_disk_ends_the_read_of_the_saved_minimum_in_time() {
    let mut setup = Setup::new(&[7]);
    setup.limit = Duration::from_millis(50);
    setup.slow = Duration::from_secs(5);
    setup.assert_refused(
        &[NAME, "--saved-minimum"],
        "settings",
        "the card and the saved minimum were not read within 0 seconds",
        "Check the disks of both, then run:",
    );
}

/// The cache of a mount at boot can have an entry for its owner in the access
/// list. In the mode, this looks like access for the group.
#[cfg(target_os = "linux")]
#[test]
fn the_cache_of_a_mount_at_boot_is_judged_by_its_own_rule() {
    let mut setup = Setup::new(&[7]);
    let euid = setup.credentials.euid;
    setup.open_cache().raise_mount_anchor(&volume(), 8).unwrap();
    let cache = setup.cache_path();
    let organization = cache.parent().unwrap();
    let minimum = [NAME, "--saved-minimum"];
    let folders = setup.boot_folders();
    let assert_found = |setup: &Setup, found: bool, cause: &str| {
        if found {
            let answer = setup.call(&minimum);
            assert_eq!(answer.stdout, format!("{NAME}: saved minimum 8\n"));
        } else {
            let next = "Correct what the message names.";
            setup.assert_refused(&minimum, "settings", cause, next);
        }
    };
    crate::tests::set_access_list(&cache, euid, 5, 0);
    for (boot, found) in [(None, false), (Some(folders), true)] {
        setup.boot = boot;
        assert_found(&setup, found, "tools: permissions 750");
    }
    // What the mount at boot refuses is refused here too.
    crate::tests::set_access_list(&cache, euid, 7, 0);
    assert_found(&setup, false, "tools: permissions 770");
    crate::tests::set_access_list(&cache, euid ^ 1, 5, 0);
    assert_found(&setup, false, "tools: other users have access to it");
    crate::tests::set_access_list(&cache, euid, 5, 0);
    // The rule for the directory above it.
    crate::tests::set_access_list(organization, euid, 7, 5);
    assert_found(&setup, true, "");
    crate::tests::set_access_list(organization, euid ^ 1, 7, 5);
    assert_found(&setup, false, "example.com: other users can write to it");
}

/// The directory of the organization is there with an entry for its owner, and
/// the volume was never mounted.
#[cfg(target_os = "linux")]
#[test]
fn the_check_for_a_mount_at_boot_gives_its_own_answer() {
    let mut setup = Setup::new(&[7]);
    let euid = setup.credentials.euid;
    let cache = setup.cache_path();
    let organization = cache.parent().unwrap();
    std::fs::create_dir_all(organization).unwrap();
    crate::tests::set_access_list(organization, euid, 7, 5);
    let calls: [&[&str]; 2] = [&[NAME, "--saved-minimum"], &[NAME]];
    for call in calls {
        setup.assert_refused(call, "settings", "example.com: permissions 775", "Correct ");
    }
    setup.boot = Some(setup.boot_folders());

    // Missing means that there is no cache yet.
    // Only the second form asks the server.
    for (call, answer, asks) in [
        (calls[0], "no saved minimum\n", false),
        (calls[1], "newest version 7\n", true),
    ] {
        let found = setup.call(call);
        assert_eq!(found.exit, ExitCode::SUCCESS, "{}", found.reports);
        assert!(found.stdout.contains(answer), "{}", found.stdout);
        assert!(asks || found.stdout == format!("{NAME}: {answer}"));
        assert_eq!(!setup.requests().is_empty(), asks, "{call:?}");
    }

    // The directory of the organization is fine, so the message names the other.
    std::fs::create_dir(&cache).unwrap();
    set_mode(&cache, 0o755);
    for call in calls {
        setup.assert_refused(
            call,
            "settings",
            "tools: other users have access",
            "Correct ",
        );
    }
}

#[test]
fn every_folder_on_the_way_to_the_cache_is_checked() {
    let setup = Setup::new(&[7]);
    drop(setup.open_cache());
    let middle = setup.scratch.0.join(".cache/granary/example.com");
    let aside = setup.scratch.0.join("aside");
    let keep = "Keep the folder, because it holds the saved minimum. Then run:";
    set_mode(&middle, 0o777);
    setup.assert_refused(&[NAME], "settings", "example.com: permissions 777", keep);
    set_mode(&middle, 0o700);
    std::fs::rename(&middle, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &middle).unwrap();
    setup.assert_refused(&[NAME], "settings", ".cache/granary/example.com", keep);
    std::fs::remove_file(&middle).unwrap();
    std::fs::write(&middle, b"").unwrap();
    setup.assert_refused(&[NAME], "settings", ".cache/granary/example.com", keep);
    std::fs::remove_file(&middle).unwrap();
    std::fs::rename(&aside, &middle).unwrap();
    assert_eq!(setup.call(&[NAME]).exit, ExitCode::SUCCESS);
}

#[test]
fn nothing_is_created_or_changed() {
    let setup = Setup::new(&[7]);
    // Without a cache folder.
    let before = tree(&setup.scratch.0);
    assert_eq!(setup.call(&[NAME]).exit, ExitCode::SUCCESS);
    assert_eq!(tree(&setup.scratch.0), before);

    // With the cache of an ended mount, whose lock is free.
    setup.open_cache().raise_mount_anchor(&volume(), 3).unwrap();
    let before = tree(&setup.scratch.0);
    assert!(before.contains_key(&setup.cache_path().join("anchors/tools.mount")));
    assert_eq!(setup.call(&[NAME]).exit, ExitCode::SUCCESS);
    assert_eq!(tree(&setup.scratch.0), before);

    // While the cache is open, as under a mount. This process holds its lock.
    let held = setup.open_cache();
    let before = tree(&setup.scratch.0);
    assert_eq!(setup.call(&[NAME]).exit, ExitCode::SUCCESS);
    assert_eq!(tree(&setup.scratch.0), before);
    assert!(!held.is_read_only_degraded());
}

/// A checked personal volumes tree is the install target even without the organization.
#[test]
fn named_user_missing_card_names_the_users_place() {
    let scratch = ScratchDir::new();
    let user = scratch.0.join("own");
    let euid = process_credentials().euid;
    let install = format!(
        "Get the connection card of example.org/tools from its publisher and install it as \
         {}/granary/volumes/example.org/tools.card. Then run:\n",
        user.display()
    );
    for directory in ["granary/volumes", "granary/volumes/example.org"] {
        create_private_dir(&user.join(directory));
        let cards = VolumeCards::new(scratch.0.clone(), euid).with_user(user.clone(), euid);
        let text = configured_refusal(cards, "example.org/tools");
        assert!(text.contains(&install), "{text}");
    }
}

/// Preparing the named lookup must never read personal locations for a set-ID process.
#[test]
fn named_user_newest_skips_environment_under_set_id() {
    let files = Files::for_process(&tainted_only(), |name| panic!("unexpected read of {name}"));
    assert!(files.cache.is_none());
}

#[test]
fn settings_are_refused_before_the_server_is_asked() {
    let setup = Setup::new(&[7]);
    let repeat = format!("\n  gran newest {NAME}\n");
    let card = setup.scratch.0.join(format!("granary/volumes/{NAME}.card"));
    setup.assert_refused(
        &["example.org/tools"],
        "settings",
        "granary/volumes/example.org: not found",
        "Get the connection card of example.org/tools from its publisher and install it as \
         /etc/granary/volumes/example.org/tools.card. Then run:\n  gran newest example.org/tools\n",
    );
    set_mode(&card, 0o666);
    setup.assert_refused(
        &[NAME],
        "settings",
        "tools.card: ",
        &format!("Run `gran check cards {NAME}` and correct what it names. Then run:{repeat}"),
    );
    setup.install_card(|_| {});
    set_mode(&card, 0o600);

    drop(setup.open_cache());
    let cache = setup.cache_path();
    set_mode(&cache, 0o750);
    let keep = format!("Keep the folder, because it holds the saved minimum. Then run:{repeat}");
    setup.assert_refused(&[NAME], "settings", "permissions 750", &keep);
    set_mode(&cache, 0o700);

    let other = key(9);
    setup.install_card(|card| card.publisher_key = *other.public_key());
    let text = setup.assert_refused(
        &[NAME],
        "settings",
        "example.com/tools belongs to another server address, pin set, publisher key or version of gran",
        &format!(
            "To go on, run `cat -- '{}'` and compare the result with the card its publisher gives \
             out. If it is right, mount the volume with a new cache: run `gran mount {NAME}` with \
             --cache-dir '{}.2' and --seq, followed by the sequence from a trusted release record. \
             If you are not root, also give it an empty directory. Keep the old folder, because it holds the saved minimum.\n",
            card.display(),
            cache.display()
        ),
    );
    // No command goes around the saved minimum.
    assert!(!text.contains("--endpoint"), "{text}");
    setup.install_card(|_| {});

    let no_home = setup.call_on(&[NAME], &setup.credentials, None);
    assert_eq!(no_home.exit, ExitCode::FAILURE);
    assert!(
        no_home
            .reports
            .ends_with(&format!("Set HOME to your home folder, then run:{repeat}")),
        "{}",
        no_home.reports
    );
    let tainted = setup.call_on(&[NAME], &tainted_only(), Some(setup.cache_location()));
    assert_eq!(tainted.exit, ExitCode::FAILURE);
    assert!(
        tainted.reports.ends_with(&format!(
            "Use an ordinary installation of gran, then run:{repeat}"
        )),
        "{}",
        tainted.reports
    );
    assert_eq!(setup.requests(), Vec::<String>::new());
    assert_eq!(setup.call(&[NAME]).exit, ExitCode::SUCCESS);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "measures the time limit of a call"
)]
fn a_silent_or_missing_server_ends_the_command_in_time() {
    let mut setup = Setup::new(&[7]);
    let next = format!("Check the connection to the server, then run:\n  gran newest {NAME}\n");
    setup.limit = Duration::from_secs(1);
    for (slow, delay) in [
        // Each of the two requests stays below the limit, but not both together.
        (Duration::ZERO, Duration::from_millis(700)),
        // So do the files alone and both requests alone, but not all three.
        (Duration::from_millis(600), Duration::from_millis(300)),
        (Duration::from_mins(5), Duration::ZERO),
        (Duration::ZERO, Duration::from_mins(5)),
    ] {
        setup.slow = slow;
        setup.peer(|peer| peer.delay = delay);
        let started = std::time::Instant::now();
        setup.assert_refused(&[NAME], "unreachable", "no answer within 1 seconds", &next);
        // Two calls, each with the limit once.
        assert!(started.elapsed() < Duration::from_secs(3));
    }
    setup.slow = Duration::ZERO;

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    setup.limit = LIMIT;
    setup.install_card(|card| card.endpoint = format!("https://localhost:{port}"));
    setup.assert_refused(&[NAME], "unreachable", "remote: ", &next);
}

#[test]
fn a_warning_about_another_card_does_not_reach_stdout() {
    let mut setup = Setup::new(&[7]);
    let id = GrainId::of(&signed_root(volume(), &setup.key, 7, 1));
    install_mount_card(&setup.scratch.0, "example.org/other", |_| {});
    let other = setup
        .scratch
        .0
        .join("granary/volumes/example.org/other.card");
    set_mode(&other, 0o666);
    let warned = |reports: &str| {
        let warning = reports.lines().next().unwrap();
        assert!(warning.starts_with("gran newest: warning: "), "{reports}");
        assert!(warning.contains("other.card"), "{reports}");
    };
    // A stderr that blocks for longer than the limit takes no time from the
    // answer.
    setup.limit = Duration::from_secs(2);
    setup.blocked = Duration::from_millis(2500);
    let found = setup.call(&[NAME, "--json"]);
    assert_eq!(found.exit, ExitCode::SUCCESS, "{}", found.reports);
    assert_eq!(found.stdout, version_line(NAME, 7, id));
    warned(&found.reports);
    assert_eq!(found.reports.lines().count(), 1);

    // A server that does not answer does not hide the warning.
    setup.blocked = Duration::ZERO;
    setup.peer(|peer| peer.delay = Duration::from_mins(5));
    let late = setup.call(&[NAME, "--json"]);
    assert_eq!(
        late.stdout,
        refusal_line(NAME, "unreachable", "no answer within 2 seconds", "")
    );
    warned(&late.reports);
}

#[test]
fn an_answer_that_stdout_does_not_take_is_a_failure() {
    let reports = RefCell::new(Vec::new());
    let exit = write_answer(
        "gran newest",
        "answer",
        0,
        &mut &mut [0_u8; 3][..],
        &|message| {
            reports.borrow_mut().push(message.to_string());
        },
    );
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(reports.into_inner()[0].starts_with("gran newest: stdout: "));
}

fn parse_words(args: &[&str], pins: Option<&str>) -> Result<Target, String> {
    let args: Vec<_> = args.iter().map(OsString::from).collect();
    let env = |name: &str| (name == ENV_TLS_PINS).then(|| pins.map(str::to_owned))?;
    parse(&args, &env).map(|(target, _)| target)
}

#[test]
fn only_complete_and_unmixed_settings_are_taken() {
    let pin = render_tls_pin(&[0xAB; 32]);
    let publisher = format!("ed25519:{}", hex(&[2; 32]));
    let endpoint = ["--endpoint", "https://localhost:8443"];
    let pins = ["--pin", pin.as_str()];
    let keys = ["--publisher-key", publisher.as_str()];
    for (args, error) in [
        (vec![], "expected a volume"),
        (vec!["--json", "--bogus"], "unknown option"),
        (vec![NAME, NAME], "expected only one volume"),
        (vec!["EXAMPLE.com/tools"], "organization"),
        (vec!["Tools"], "invalid volume name"),
        (vec!["tools", "--pin"], "--pin needs a value"),
        (vec!["tools", "--pin", "--json"], "--pin needs a value"),
        (
            vec!["tools", "--pin", "--saved-minimum"],
            "--pin needs a value",
        ),
        (
            vec!["tools", "--saved-minimum"],
            "--saved-minimum needs a volume with a card",
        ),
        (
            vec![NAME, "--saved-minimum", "--endpoint", "x"],
            "leave out --endpoint",
        ),
        // The option does not belong there, so its value does not matter.
        (vec![NAME, "--pin", "x"], "leave out --pin"),
        (
            vec![NAME, "--endpoint", "x", "--pin", "x"],
            "leave out --endpoint",
        ),
        (
            [&["tools", "--pin", " "][..], &endpoint, &keys].concat(),
            "--pin: names no pins",
        ),
        (
            [&["tools", "--publisher-key", "x"][..], &endpoint, &pins].concat(),
            "--publisher-key must be",
        ),
        ([&["tools"][..], &pins, &keys].concat(), "needs --endpoint"),
        ([&["tools"][..], &endpoint, &keys].concat(), "needs --pin"),
        (
            [&["tools"][..], &endpoint, &pins].concat(),
            "needs --publisher-key",
        ),
        (
            [
                &["tools", "--endpoint", "https://user:secret@host"][..],
                &pins,
                &keys,
            ]
            .concat(),
            "--endpoint: ",
        ),
        (
            [&[NAME][..], &keys].concat(),
            "takes its connection from its card: leave out --publisher-key",
        ),
    ] {
        let refusal = parse_words(&args, None).unwrap_err();
        assert!(refusal.contains(error), "{args:?}: {refusal}");
        assert!(!refusal.contains("secret"), "{refusal}");
    }
    // The variable stands in for a missing --pin only, and never joins a card.
    let without_pins = [&["tools"][..], &endpoint, &keys].concat();
    let explicit = |args: &[&str], ambient: Option<&str>| {
        let Target::Explicit(connection) = parse_words(args, ambient).unwrap() else {
            panic!("options name a connection");
        };
        connection
    };
    assert_eq!(explicit(&without_pins, Some(&pin)).pins, [[0xAB; 32]]);
    let target = parse_words(&[NAME], Some("not a pin")).unwrap();
    assert!(matches!(target, Target::Configured(_)));

    // Every --pin counts, and the last --endpoint.
    let other = render_tls_pin(&[0xCD; 32]);
    let all = [&without_pins[..], &pins, &["--pin", &other]].concat();
    assert_eq!(
        explicit(&all, Some("not a pin")).pins,
        [[0xAB; 32], [0xCD; 32]]
    );
    let last = [&all[..], &["--endpoint", "https://last.example"]].concat();
    assert_eq!(explicit(&last, None).endpoint, "https://last.example");
}

#[test]
fn json_counts_wherever_it_stands() {
    let setup = Setup::new(&[7]);
    for (args, message) in [
        (&["tools", "--bogus", "--json"][..], "unknown option"),
        (&["--json", "tools", "--bogus"], "unknown option"),
        (&["tools", "--pin", "--json"], "--pin needs a value"),
        (&["--json"], "expected a volume"),
    ] {
        let outcome = setup.call(args);
        assert_eq!(outcome.exit, ExitCode::from(2));
        let line = refusal_line("", "usage", message, "").replacen("\"\"", "null", 1);
        assert_eq!(outcome.stdout, line);
        assert_eq!(outcome.reports, "");
    }
}
