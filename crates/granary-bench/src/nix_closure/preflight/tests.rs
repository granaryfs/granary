// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The preflight's call order and failure handling, driven by a scripted
//! host. The path-info answers are the observed hello fixture or synthetic
//! edits of it; the scripted host never runs Nix, so these tests prove the
//! adapter's behaviour against those answers and nothing about the client.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::rc::Rc;

use super::super::fixtures::{LIBIDN2, LIBUNISTRING, n};
use super::super::path_info::{self, Entry};
use super::*;
use crate::json::Json;

const HELLO_V2: &str = include_str!("../../../tests/fixtures/nix/hello-2.12.3.path-info-v2.json");
const HELLO: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3";
const HELLO_DRV: &str = "cndmmlpr0267zpnciq9m084bw62ynpsx-hello-2.12.3.drv";
const HELLO_DESCRIPTOR: &str =
    "blake3:f1624063f4225cb1b15334edcfd723dca30e002865e16820d43872e01f178dba";
const TWO_ROOT_CLEANUP_STEPS: [&str; 7] = [
    "version",
    "store-version",
    "add-root",
    "query-roots",
    "add-root",
    "remove-root",
    "remove-root",
];

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "granary-bench-nix-preflight-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("roots")).expect("scratch");
    fs::create_dir_all(dir.join("stage")).expect("scratch");
    dir
}

/// NAR size and hash per object, from the observed fixture.
fn observed_records() -> BTreeMap<String, (u64, String)> {
    path_info::parse(HELLO_V2.as_bytes())
        .expect("fixture")
        .into_iter()
        .filter_map(|e| match e {
            Entry::Valid(i) => Some((
                i.name.as_str().to_owned(),
                (i.nar_size, i.nar_hash.as_str().to_owned()),
            )),
            Entry::Invalid(_) => None,
        })
        .collect()
}

#[derive(Default)]
struct Trace {
    held: BTreeSet<String>,
    log: Vec<String>,
}

impl Trace {
    /// The log reduced to step names.
    fn steps(&self) -> Vec<&str> {
        self.log
            .iter()
            .map(|l| l.split_whitespace().next().unwrap_or_default())
            .collect()
    }
}

/// A host that answers each pinned command from a script and logs every
/// call in order, including the publisher's.
struct Scripted<'a> {
    trace: Rc<RefCell<Trace>>,
    version: String,
    store_version: String,
    path_info: Vec<u8>,
    /// Exit status of `nix path-info`.
    path_info_status: i32,
    /// The roots `nix path-info` must be asked for, in order.
    path_info_roots: Option<Vec<String>>,
    records: BTreeMap<String, (u64, String)>,
    /// Fail the n-th (0-based) add-root.
    fail_add: Option<usize>,
    adds: usize,
    stop_after_add: Option<usize>,
    /// After this many successful stop checks following the named call,
    /// record a stop as control returns from the last check.
    stop_after_check: Cell<Option<(&'a str, u8)>>,
    /// Leave added roots out of `--query --roots`.
    hide_roots: bool,
    /// Per-object overrides of the restaged NAR length.
    restage_len: BTreeMap<String, u64>,
    /// Per-object overrides of `nix hash path`.
    hash: BTreeMap<String, String>,
    /// Put a `.gran`-prefixed name inside this object when restaging.
    poison: Option<String>,
    fail_remove: Option<StoreBasename>,
    stderr: Vec<u8>,
}

impl Scripted<'_> {
    fn new() -> Self {
        Self {
            trace: Rc::default(),
            version: "nix (Nix) 2.34.6\n".to_owned(),
            store_version: "nix-store (Nix) 2.34.6\n".to_owned(),
            path_info: HELLO_V2.as_bytes().to_vec(),
            path_info_status: 0,
            path_info_roots: None,
            records: observed_records(),
            fail_add: None,
            adds: 0,
            stop_after_add: None,
            stop_after_check: Cell::new(None),
            hide_roots: false,
            restage_len: BTreeMap::new(),
            hash: BTreeMap::new(),
            poison: None,
            fail_remove: None,
            stderr: Vec::new(),
        }
    }

    fn ok(stdout: impl Into<Vec<u8>>) -> CommandOutput {
        CommandOutput {
            status: Some(0),
            stdout: stdout.into(),
            stderr: Vec::new(),
        }
    }
}

impl NixHost for Scripted<'_> {
    fn check_stop(&self) -> io::Result<()> {
        if self.stop_after_add == Some(self.adds)
            || matches!(self.stop_after_check.get(), Some((_, 0)))
        {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        if let Some((call, checks)) = self.stop_after_check.get()
            && self
                .trace
                .borrow()
                .log
                .last()
                .is_some_and(|last| last == call)
        {
            self.stop_after_check.set(Some((call, checks - 1)));
        }
        Ok(())
    }

    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        let words: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let first = words.first().map(String::as_str).unwrap_or_default();
        match (program, first) {
            (Program::Nix, "--version") => {
                self.trace.borrow_mut().log.push("version".into());
                Ok(Self::ok(self.version.clone()))
            }
            (Program::NixStore, "--version") => {
                self.trace.borrow_mut().log.push("store-version".into());
                Ok(Self::ok(self.store_version.clone()))
            }
            (Program::NixStore, "--add-root") => {
                let link = words.get(1).cloned().unwrap_or_default();
                self.trace.borrow_mut().log.push(format!("add-root {link}"));
                let root = n(link.rsplit('/').next().unwrap_or_default());
                assert_eq!(args, argv::add_root(Path::new(&link), &root));
                let this = self.adds;
                self.adds += 1;
                if self.fail_add == Some(this) {
                    return Ok(CommandOutput {
                        status: Some(1),
                        stdout: Vec::new(),
                        stderr: if self.stderr.is_empty() {
                            b"error: path is required, but there is no substituter".to_vec()
                        } else {
                            self.stderr.clone()
                        },
                    });
                }
                self.trace.borrow_mut().held.insert(link.clone());
                Ok(Self::ok(format!("{link}\n")))
            }
            (Program::NixStore, "--query") => {
                self.trace.borrow_mut().log.push("query-roots".into());
                let path = words.get(2).cloned().unwrap_or_default();
                let lines: String = if self.hide_roots {
                    String::new()
                } else {
                    let mut lines = String::new();
                    for l in &self.trace.borrow().held {
                        if path.ends_with(l.rsplit('/').next().unwrap_or_default()) {
                            let _ = writeln!(lines, "{l} -> {path}");
                        }
                    }
                    lines
                };
                Ok(Self::ok(lines))
            }
            (Program::Nix, "path-info") => {
                self.trace.borrow_mut().log.push("path-info".into());
                // The pinned command, spelled out so a change to argv::path_info fails here.
                let (pinned, roots) = words.split_at(5.min(words.len()));
                assert_eq!(
                    pinned,
                    ["path-info", "--json", "--json-format", "2", "--recursive"]
                );
                assert!(!roots.is_empty(), "path-info without roots");
                if let Some(expected) = &self.path_info_roots {
                    let expected: Vec<String> = expected
                        .iter()
                        .map(|root| format!("/nix/store/{root}"))
                        .collect();
                    assert_eq!(roots, expected);
                }
                Ok(CommandOutput {
                    status: Some(self.path_info_status),
                    stdout: self.path_info.clone(),
                    stderr: self.stderr.clone(),
                })
            }
            (Program::Nix, "hash") => {
                let path = words.last().cloned().unwrap_or_default();
                let name = path.rsplit('/').next().unwrap_or_default().to_owned();
                self.trace.borrow_mut().log.push(format!("hash {name}"));
                let hash = self
                    .hash
                    .get(&name)
                    .cloned()
                    .or_else(|| self.records.get(&name).map(|r| r.1.clone()))
                    .unwrap_or_default();
                Ok(Self::ok(format!("{hash}\n")))
            }
            other => panic!("unscripted command {other:?} {words:?}"),
        }
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64> {
        self.trace
            .borrow_mut()
            .log
            .push(format!("restage {object}"));
        fs::create_dir_all(dest.join("lib"))?;
        fs::write(dest.join("lib/payload"), object.as_str())?;
        if self.poison.as_deref() == Some(object.as_str()) {
            fs::write(dest.join("lib/.gran-meta"), b"x")?;
        }
        let len = self
            .restage_len
            .get(object.as_str())
            .copied()
            .or_else(|| self.records.get(object.as_str()).map(|r| r.0))
            .unwrap_or_default();
        Ok(len)
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        self.trace
            .borrow_mut()
            .log
            .push(format!("remove-root {}", link.display()));
        if self
            .fail_remove
            .as_ref()
            .is_some_and(|root| link.ends_with(root.as_str()))
        {
            return Err(io::Error::other("read-only roots directory"));
        }
        self.trace
            .borrow_mut()
            .held
            .remove(&link.to_string_lossy().into_owned());
        Ok(())
    }
}

/// A publisher double that counts calls and answers as scripted.
struct Recorder {
    trace: Rc<RefCell<Trace>>,
    calls: usize,
    answer: Option<Result<PublicationReceipt, String>>,
}

impl Recorder {
    fn binding(host: &Scripted<'_>) -> Self {
        Self {
            trace: Rc::clone(&host.trace),
            calls: 0,
            answer: None,
        }
    }

    #[track_caller]
    fn assert_published_once_and_released_roots(&self) {
        assert_eq!(self.calls, 1, "publisher calls");
        let trace = self.trace.borrow();
        assert!(trace.held.is_empty(), "still held: {:?}", trace.held);
    }
}

impl ClosurePublisher for Recorder {
    fn publish(
        &mut self,
        _stage_root: &Path,
        plan: &ClosurePlan,
    ) -> Result<PublicationReceipt, String> {
        let mut trace = self.trace.borrow_mut();
        for root in plan.roots() {
            assert!(
                trace
                    .held
                    .iter()
                    .any(|link| Path::new(link).ends_with(root.as_str())),
                "missing root at publication: {root}"
            );
        }
        trace.log.push("publish".into());
        self.calls += 1;
        self.answer.clone().unwrap_or_else(|| {
            Ok(PublicationReceipt {
                descriptor: plan.descriptor_id(),
                volume: "nix-pilot".to_owned(),
                seq: 7,
                root: GrainId::of(b"signed root"),
            })
        })
    }
}

#[test]
fn dry_run_holds_roots_before_enumerating_and_releases_them() {
    let dir = scratch("dry");
    let mut host = Scripted::new();
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO)]);
    let plan = report.outcome.expect("plan");
    assert_eq!(plan.objects().len(), 5);
    assert!(report.leaked_roots.is_empty());
    assert_eq!(
        host.trace.borrow().steps(),
        [
            "version",
            "store-version",
            "add-root",
            "query-roots",
            "path-info",
            "remove-root"
        ]
    );
    assert!(host.trace.borrow().held.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

/// The Nix 2.34.6 content-address captures (format 2 and format 1 of one
/// store, and that store's narinfo files), described in the README beside
/// them.
const CA_V2: &str = include_str!(
    "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/path-info-v2.json"
);
const CA_V1: &str = include_str!(
    "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/path-info-v1.json"
);
const CA_NARINFO: [&str; 8] = [
    include_str!(
        "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/75fmqhzjxihay1iwn57i9fd0x6hca8kn.narinfo"
    ),
    include_str!(
        "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/7da7iz50m7pzd9qzv2zspi7yv7vy39bz.narinfo"
    ),
    include_str!(
        "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/8aihjbwjmzhb13h0j927ib65y26axbvy.narinfo"
    ),
    include_str!(
        "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/8nmfz2pirapl5nhg0yscsr399v4m861k.narinfo"
    ),
    include_str!(
        "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/gvjbm97rps59ycjgw23vqlbj1hvi9d32.narinfo"
    ),
    include_str!(
        "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/j1m07ihjx8gpv08cf0szbk9crdsh4rrx.narinfo"
    ),
    include_str!(
        "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/lvj39rpw7zvs3pvrhg9zc6rcyhriy7yh.narinfo"
    ),
    include_str!(
        "../../../../granary-artifact-distribution/tests/fixtures/nix/content-address/n3jb07cbmhrk5bvb96i1vn28cp9l25sz.narinfo"
    ),
];
/// The captures' one input-addressed record. Its glibc reference was not
/// captured, so it is left out to make the rest a complete closure.
const INPUT_ADDRESSED: &str = "0y221n4x5cwrig34sq4i40n3lls0m2ac-attr-2.5.2";

/// The content address of each captured object, as format 1 prints it,
/// after checking it equals the narinfo `CA:` line for that object.
fn captured_string_addresses() -> BTreeMap<String, String> {
    let v1 = Json::parse(CA_V1).expect("format 1 capture");
    let Json::Obj(records) = &v1 else {
        panic!("format 1 capture is not an object")
    };
    let from_v1: BTreeMap<String, String> = records
        .iter()
        .filter_map(|(path, record)| match record.get("ca") {
            Some(Json::Str(ca)) => Some((
                path.strip_prefix("/nix/store/").expect(path).to_owned(),
                ca.clone(),
            )),
            _ => None,
        })
        .collect();
    let field = |text: &str, key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .expect(key)
            .to_owned()
    };
    let from_narinfo: BTreeMap<String, String> = CA_NARINFO
        .iter()
        .map(|text| {
            let path = field(text, "StorePath: ");
            let name = path.strip_prefix("/nix/store/").expect("store path");
            (name.to_owned(), field(text, "CA: "))
        })
        .collect();
    assert_eq!(from_v1, from_narinfo, "format 1 and narinfo disagree");
    from_narinfo
}

#[test]
fn dry_run_keeps_format_2_content_address_objects_in_their_string_form() {
    let dir = scratch("dry-ca");
    let mut answer = Json::parse(CA_V2).expect("format 2 capture");
    let Json::Obj(top) = &mut answer else {
        panic!("format 2 capture is not an object")
    };
    for (key, value) in top.iter_mut() {
        if let ("info", Json::Obj(info)) = (key.as_str(), value) {
            info.retain(|(name, _)| name != INPUT_ADDRESSED);
        }
    }
    let expected = captured_string_addresses();
    assert_eq!(expected.len(), 8);
    for prefix in ["fixed:sha256:", "fixed:r:sha256:", "text:sha256:"] {
        assert!(
            expected.values().any(|ca| ca.starts_with(prefix)),
            "no {prefix} capture"
        );
    }
    let roots: Vec<StoreBasename> = expected.keys().map(|name| n(name)).collect();
    let mut host = Scripted::new();
    host.path_info = answer.to_pretty().into_bytes();

    let report = dry_run(&mut host, &dir.join("roots"), &roots);
    let plan = report.outcome.expect("plan");
    assert!(report.leaked_roots.is_empty());

    let kept: BTreeMap<String, String> = plan
        .objects()
        .iter()
        .map(|o| {
            let ca = o.content_address.as_ref().expect("content address");
            (o.name.as_str().to_owned(), ca.as_str().to_owned())
        })
        .collect();
    assert_eq!(kept, expected);
    let descriptor = plan.descriptor();
    let described: BTreeMap<String, String> = descriptor
        .get("objects")
        .and_then(Json::items)
        .expect("descriptor objects")
        .iter()
        .map(|o| match (o.get("name"), o.get("ca")) {
            (Some(Json::Str(name)), Some(Json::Str(ca))) => (name.clone(), ca.clone()),
            other => panic!("descriptor object without a string ca: {other:?}"),
        })
        .collect();
    assert_eq!(described, expected);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn separate_preflights_use_separate_root_links_under_the_same_parent() {
    let dir = scratch("distinct-roots");
    let roots = dir.join("roots");
    let mut first = Scripted::new();
    let mut second = Scripted::new();
    for host in [&mut first, &mut second] {
        let report = dry_run(host, &roots, &[n(HELLO)]);
        assert!(report.outcome.is_ok());
        assert!(report.leaked_roots.is_empty());
    }
    let added = |host: &Scripted<'_>| {
        host.trace
            .borrow()
            .log
            .iter()
            .find_map(|line| line.strip_prefix("add-root "))
            .map(PathBuf::from)
            .expect("an added root")
    };
    assert_ne!(added(&first), added(&second));
    let parent = roots.canonicalize().expect("canonical parent");
    for host in [&first, &second] {
        let link = added(host);
        assert_eq!(link.parent().and_then(Path::parent), Some(parent.as_path()));
    }
    assert_eq!(fs::read_dir(&roots).expect("read parent").count(), 0);
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn an_empty_root_request_is_refused_before_running_nix() {
    let dir = scratch("empty-roots");
    let mut host = Scripted::new();
    let report = dry_run(&mut host, &dir.join("roots"), &[]);
    assert_eq!(
        report.outcome.expect_err("refused"),
        PreflightError::Plan(PlanError {
            problems: vec![plan::Problem::NoRoots],
            total: 1,
        })
    );
    assert!(host.trace.borrow().steps().is_empty());
    assert!(report.leaked_roots.is_empty());
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn a_derivation_root_is_refused_before_running_nix() {
    let dir = scratch("derivation");
    let mut host = Scripted::new();
    let derivation = n(HELLO_DRV);
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO), derivation]);
    assert!(report.outcome.is_err());
    assert!(host.trace.borrow().steps().is_empty());
    assert!(report.leaked_roots.is_empty());
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn every_root_is_held_before_path_info_runs() {
    let dir = scratch("multi");
    let mut host = Scripted::new();
    let report = dry_run(
        &mut host,
        &dir.join("roots"),
        &[n(HELLO), n(LIBIDN2), n(HELLO)],
    );
    assert!(report.outcome.is_ok());
    assert_eq!(
        host.trace.borrow().steps(),
        [
            "version",
            "store-version",
            "add-root",
            "query-roots",
            "add-root",
            "query-roots",
            "path-info",
            "remove-root",
            "remove-root"
        ]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn another_client_version_is_refused_before_any_root() {
    let dir = scratch("version");
    let mut host = Scripted::new();
    host.version = "nix (Nix) 2.36.0\n".to_owned();
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO)]);
    assert_eq!(
        report.outcome.expect_err("refused"),
        PreflightError::UnsupportedClient {
            program: Program::Nix,
            found: "nix (Nix) 2.36.0\n".to_owned()
        }
    );
    assert_eq!(host.trace.borrow().steps(), ["version"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clients_expose_their_qualified_version_strings() {
    assert_eq!(Program::Nix.qualified_version(), "nix (Nix) 2.34.6");
    assert_eq!(
        Program::NixStore.qualified_version(),
        "nix-store (Nix) 2.34.6"
    );
}

#[test]
fn another_store_version_is_refused_before_any_root() {
    let dir = scratch("store-version");
    let mut host = Scripted::new();
    host.store_version = "nix-store (Nix) 2.36.0\n".to_owned();
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO)]);
    assert_eq!(host.adds, 0);
    assert_eq!(host.trace.borrow().steps(), ["version", "store-version"]);
    let err = report.outcome.expect_err("refused");
    let message = err.to_string();
    assert!(message.starts_with("nix-store --version"), "{message}");
    assert!(message.contains(QUALIFIED_NIX_STORE_VERSION), "{message}");
    assert_eq!(
        err,
        PreflightError::UnsupportedClient {
            program: Program::NixStore,
            found: host.store_version
        }
    );
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn a_failed_root_stops_before_enumeration_and_releases_every_attempt() {
    let dir = scratch("addfail");
    let mut host = Scripted::new();
    host.fail_add = Some(1);
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO), n(LIBIDN2)]);
    let err = report.outcome.expect_err("refused");
    assert!(
        matches!(&err, PreflightError::Command { step: "add gc root", detail } if detail.starts_with("exit 1: error: path is required")),
        "{err}"
    );
    assert_eq!(host.trace.borrow().steps(), TWO_ROOT_CLEANUP_STEPS);
    assert!(host.trace.borrow().held.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_unconfirmed_root_stops_before_enumeration() {
    let dir = scratch("hidden");
    let mut host = Scripted::new();
    host.hide_roots = true;
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO)]);
    assert!(matches!(
        report.outcome,
        Err(PreflightError::UnexpectedOutput {
            step: "query gc roots",
            ..
        })
    ));
    assert!(!host.trace.borrow().steps().contains(&"path-info"));
    assert_eq!(host.trace.borrow().steps().last(), Some(&"remove-root"));
    let _ = fs::remove_dir_all(&dir);
}

#[track_caller]
fn publish_refused(host: &mut Scripted<'_>, name: &str) -> PreflightError {
    let dir = scratch(name);
    let mut publisher = Recorder::binding(host);
    let report = stage_and_publish(
        host,
        &dir.join("roots"),
        &dir.join("stage"),
        &[n(HELLO)],
        &mut publisher,
    );
    let err = report.outcome.expect_err("refused");
    assert_eq!(publisher.calls, 0, "a refused preflight must not publish");
    assert!(report.leaked_roots.is_empty());
    assert!(
        host.trace.borrow().held.is_empty(),
        "roots must be released"
    );
    assert_eq!(host.trace.borrow().steps().last(), Some(&"remove-root"));
    let _ = fs::remove_dir_all(&dir);
    err
}

#[test]
fn a_stop_between_steps_prevents_the_next_step() {
    let last_hash = format!("hash {LIBUNISTRING}");
    for (call, checks, step, forbidden_call, poison) in [
        ("query-roots", 1, "path-info", "path-info", None),
        ("path-info", 1, "restage", "restage", None),
        (&last_hash, 1, "check staging", "publish", Some(LIBIDN2)),
        (&last_hash, 2, "publish", "publish", None),
    ] {
        let mut host = Scripted::new();
        host.stop_after_check.set(Some((call, checks)));
        // The poisoned tree makes validation observable through its refusal.
        host.poison = poison.map(str::to_owned);
        let error = publish_refused(&mut host, "stop-between-steps");
        let trace = host.trace.borrow();
        assert!(
            !trace.steps().contains(&forbidden_call),
            "{forbidden_call} started after the stop"
        );
        assert_eq!(
            error,
            PreflightError::Command {
                step,
                detail: io::Error::from(io::ErrorKind::Interrupted).to_string(),
            }
        );
    }
}

#[test]
fn invalid_path_info_output_publishes_nothing() {
    let mut host = Scripted::new();
    host.path_info = b"warning: '--json' without '--json-format' is deprecated\n{}".to_vec();
    assert!(matches!(
        publish_refused(&mut host, "garbage"),
        PreflightError::PathInfo(path_info::PathInfoError::Json(_))
    ));
}

#[test]
fn an_incomplete_closure_publishes_nothing() {
    // Observed behaviour: an invalid path is printed as null with exit 0.
    let mut doc = Json::parse(HELLO_V2).expect("fixture");
    if let Json::Obj(top) = &mut doc {
        for (key, value) in top.iter_mut() {
            if let (true, Json::Obj(records)) = (key == "info", value) {
                for (name, record) in records.iter_mut() {
                    if name == LIBUNISTRING {
                        *record = Json::Null;
                    }
                }
            }
        }
    }
    let mut host = Scripted::new();
    host.path_info = doc.to_pretty().into_bytes();
    let err = publish_refused(&mut host, "incomplete");
    let PreflightError::Plan(plan_err) = &err else {
        panic!("expected a plan refusal, got {err}");
    };
    assert_eq!(
        plan_err.problems,
        [plan::Problem::InvalidPath(n(LIBUNISTRING))]
    );
}

/// The observed hello answer with each record passed through `edit`, which
/// returns false to drop the record.
fn edited_hello(mut edit: impl FnMut(&str, &mut Json) -> bool) -> Vec<u8> {
    let mut doc = Json::parse(HELLO_V2).expect("fixture");
    if let Json::Obj(top) = &mut doc {
        for (key, value) in top.iter_mut() {
            if let (true, Json::Obj(records)) = (key == "info", value) {
                records.retain_mut(|(name, record)| edit(name, record));
            }
        }
    }
    doc.to_pretty().into_bytes()
}

/// A named path-info answer, the roots it is read for, and the descriptor id
/// the planner accepts or the refusal it reports.
type PlannerCase = (
    &'static str,
    Vec<u8>,
    &'static [&'static str],
    Result<&'static str, String>,
);

/// The hello answer with libidn2 recorded under another store directory.
fn hello_with_foreign_store_dir() -> Vec<u8> {
    edited_hello(|name, record| {
        if let (true, Json::Obj(fields)) = (name == LIBIDN2, record) {
            for (key, value) in fields.iter_mut() {
                if key == "storeDir" {
                    *value = Json::s("/gnu/store");
                }
            }
        }
        true
    })
}

/// Path-info answers for hello, each with the outcome the planner must give:
/// the descriptor id it accepts or the refusal it reports.
fn planner_cases() -> Vec<PlannerCase> {
    let invalid_dependency = edited_hello(|name, record| {
        if name == LIBUNISTRING {
            *record = Json::Null;
        }
        true
    });
    let v1 = include_bytes!("../../../tests/fixtures/nix/hello-2.12.3.path-info-v1.json");
    let libgcc = "5yk9i4x442q0gi3xhjwlkmzq30m8dxmr-xgcc-16.2.0-libgcc";
    let glibc = "754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57";
    let unreachable = |names: &[&str]| -> String {
        names
            .iter()
            .map(|name| format!("; {name}: not reachable from any root"))
            .collect::<Vec<_>>()
            .concat()
    };
    let refused = |text: String| Err(format!("closure refused: {text}"));
    let bad_answer = |text: &str| Err(format!("path-info: {text}"));
    vec![
        (
            "observed answer",
            HELLO_V2.into(),
            &[HELLO],
            Ok(HELLO_DESCRIPTOR),
        ),
        (
            "format 1 answer",
            v1.to_vec(),
            &[HELLO],
            bad_answer(&format!(
                "path-info schema: unknown key \"/nix/store/{libgcc}\""
            )),
        ),
        (
            "not JSON",
            b"warning: deprecated\n{}".to_vec(),
            &[HELLO],
            bad_answer("path-info answer: json parse error at byte 0: expected a JSON value"),
        ),
        (
            "not UTF-8",
            b"{\"info\": \xff}".to_vec(),
            &[HELLO],
            bad_answer("path-info answer is not utf-8"),
        ),
        (
            "too large",
            vec![b' '; path_info::MAX_ANSWER_BYTES + 1],
            &[HELLO],
            bad_answer(&format!(
                "path-info answer is {} bytes (max {})",
                path_info::MAX_ANSWER_BYTES + 1,
                path_info::MAX_ANSWER_BYTES
            )),
        ),
        (
            "another store directory",
            hello_with_foreign_store_dir(),
            &[HELLO],
            bad_answer(&format!("store directory is not /nix/store in {LIBIDN2}")),
        ),
        (
            "dependency not valid",
            invalid_dependency,
            &[HELLO],
            refused(format!(
                "1 problem(s); {LIBUNISTRING}: not valid in the store"
            )),
        ),
        (
            "missing dependency",
            edited_hello(|name, _| name != LIBUNISTRING),
            &[HELLO],
            refused(format!(
                "1 problem(s); {LIBIDN2}: references {LIBUNISTRING}, which has no record"
            )),
        ),
        (
            "missing root",
            edited_hello(|name, _| name != HELLO),
            &[HELLO],
            refused(format!(
                "5 problem(s); {HELLO}: requested root has no record{}",
                unreachable(&[libgcc, glibc, LIBIDN2, LIBUNISTRING])
            )),
        ),
        (
            "answer for another root",
            HELLO_V2.into(),
            &[LIBIDN2],
            refused(format!(
                "3 problem(s){}",
                unreachable(&[libgcc, glibc, HELLO])
            )),
        ),
    ]
}

/// Root requests the preflight refuses before running any command, with the
/// observed answer they are read against.
fn root_cases() -> Vec<PlannerCase> {
    vec![
        (
            "derivation root",
            HELLO_V2.into(),
            &[HELLO, HELLO_DRV],
            Err(format!("{HELLO_DRV}: expected a realized store object")),
        ),
        (
            "no roots",
            HELLO_V2.into(),
            &[],
            Err("closure refused: 1 problem(s); no roots requested".to_owned()),
        ),
    ]
}

#[test]
fn plan_path_info_accepts_and_refuses_exactly_what_the_preflight_does() {
    for (case, answer, roots, expected) in planner_cases().into_iter().chain(root_cases()) {
        let roots: Vec<_> = roots.iter().map(|root| n(root)).collect();
        let moved = plan_path_info(&roots, &answer);
        let outcome = moved
            .as_ref()
            .map(|plan| plan.descriptor_id().to_string())
            .map_err(ToString::to_string);
        assert_eq!(outcome, expected.map(str::to_owned), "{case}");
        let mut host = Scripted::new();
        host.path_info = answer;
        host.path_info_roots = Some(roots.iter().map(ToString::to_string).collect());
        let dir = scratch("plan-path-info");
        let report = dry_run(&mut host, &dir.join("roots"), &roots);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            moved, report.outcome,
            "{case}: the preflight decided otherwise"
        );
        assert!(host.trace.borrow().held.is_empty(), "{case}: roots held");
    }
}

#[test]
fn a_failed_path_info_is_refused_even_with_a_valid_answer() {
    let dir = scratch("path-info-status");
    let mut host = Scripted::new();
    host.path_info_status = 1;
    host.stderr = b"error: cannot connect to the daemon".to_vec();
    host.path_info_roots = Some(vec![HELLO.to_owned()]);
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO)]);
    assert_eq!(
        report.outcome.expect_err("refused"),
        PreflightError::Command {
            step: "path-info",
            detail: "exit 1: error: cannot connect to the daemon".into(),
        }
    );
    assert!(host.trace.borrow().steps().contains(&"path-info"));
    assert!(host.trace.borrow().held.is_empty());
    assert!(report.leaked_roots.is_empty());
    // The same bytes plan when read as an answer: the exit status is what refuses them.
    assert!(plan_path_info(&[n(HELLO)], &host.path_info).is_ok());
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn a_nar_size_mismatch_publishes_nothing() {
    let mut host = Scripted::new();
    host.restage_len.insert(HELLO.to_owned(), 1);
    assert_eq!(
        publish_refused(&mut host, "size"),
        PreflightError::NarSize {
            object: n(HELLO),
            expected: 279_592,
            got: 1
        }
    );
}

#[test]
fn a_nar_hash_mismatch_publishes_nothing() {
    let mut host = Scripted::new();
    let wrong = format!("sha256-{}=", "B".repeat(43));
    host.hash.insert(HELLO.to_owned(), wrong.clone());
    assert!(matches!(
        publish_refused(&mut host, "hash"),
        PreflightError::NarHash { object, got, .. } if object == n(HELLO) && got == format!("{wrong}\n")
    ));
}

#[test]
fn an_unrepresentable_staged_name_publishes_nothing() {
    let mut host = Scripted::new();
    host.poison = Some(LIBIDN2.to_owned());
    let err = publish_refused(&mut host, "poison");
    let PreflightError::Staging(s) = &err else {
        panic!("expected a staging refusal, got {err}");
    };
    assert_eq!(
        s.problems,
        [staging::StagingProblem::Unrepresentable {
            object: n(LIBIDN2),
            relative: PathBuf::from("lib/.gran-meta"),
            why: "bad name: name starts with reserved prefix '.gran'".to_owned(),
        }]
    );
}

/// `stage` runs the publisher's steps without the publisher: it refuses
/// what `stage_and_publish` refuses before publishing, with the same error,
/// and stages a clean closure exactly as the publisher staged it.
#[test]
fn staging_without_a_publisher_refuses_and_stages_as_the_publisher_does() {
    type Setup = fn(&mut Scripted<'_>, &str);
    let wrong_hash = format!("sha256-{}=", "B".repeat(43));
    let cases: [(&str, Setup); 4] = [
        ("clean", |_, _| {}),
        ("poison", |host, _| host.poison = Some(LIBIDN2.to_owned())),
        ("size", |host, _| {
            host.restage_len.insert(HELLO.to_owned(), 1);
        }),
        ("hash", |host, hash| {
            host.hash.insert(HELLO.to_owned(), hash.to_owned());
        }),
    ];
    for (name, setup) in cases {
        let dir = scratch(&format!("stage-parity-{name}"));
        let roots = [n(HELLO), n(LIBIDN2)];
        let mut publishing = Scripted::new();
        setup(&mut publishing, &wrong_hash);
        let mut recorder = Recorder::binding(&publishing);
        let published = stage_and_publish(
            &mut publishing,
            &dir.join("roots"),
            &dir.join("stage"),
            &roots,
            &mut recorder,
        );
        let mut staging = Scripted::new();
        setup(&mut staging, &wrong_hash);
        fs::create_dir(dir.join("stage-only")).expect("scratch");
        let staged = stage(
            &mut staging,
            &dir.join("roots"),
            &dir.join("stage-only"),
            &roots,
        );
        assert!(staged.leaked_roots.is_empty(), "{name}");
        assert!(staging.trace.borrow().held.is_empty(), "{name}");
        match (published.outcome, staged.outcome) {
            (Ok(published), Ok(staged)) => {
                assert_eq!(name, "clean");
                assert_eq!(staged.plan, published.plan);
                assert_eq!(staged.staged, published.staged);
            }
            (Err(published), Err(staged)) => {
                assert_eq!(staged, published, "{name}");
                assert_eq!(recorder.calls, 0, "{name}");
            }
            (published, staged) => panic!("{name}: {published:?} vs {staged:?}"),
        }
        let steps = |host: &Scripted<'_>| -> Vec<String> {
            host.trace
                .borrow()
                .steps()
                .into_iter()
                .filter(|step| *step != "publish")
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(steps(&staging), steps(&publishing), "{name}");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_clean_closure_is_published_once_then_released() {
    let dir = scratch("happy");
    let mut host = Scripted::new();
    let mut publisher = Recorder::binding(&host);
    let report = stage_and_publish(
        &mut host,
        &dir.join("roots"),
        &dir.join("stage"),
        &[n(HELLO), n(LIBIDN2)],
        &mut publisher,
    );
    let done = report.outcome.expect("published");
    publisher.assert_published_once_and_released_roots();
    assert_eq!(done.staged.len(), 5);
    assert_eq!(done.receipt.descriptor, done.plan.descriptor_id());
    assert_eq!(done.receipt.seq, 7);
    assert_eq!(done.plan.roots(), &[n(HELLO), n(LIBIDN2)]);
    let trace = host.trace.borrow();
    let steps = trace.steps();
    assert_eq!(
        steps.get(..7),
        Some(
            &[
                "version",
                "store-version",
                "add-root",
                "query-roots",
                "add-root",
                "query-roots",
                "path-info"
            ][..]
        )
    );
    assert_eq!(steps.iter().filter(|s| **s == "restage").count(), 5);
    assert_eq!(steps.iter().filter(|s| **s == "hash").count(), 5);
    assert!(
        steps.ends_with(&["publish", "remove-root", "remove-root"]),
        "{steps:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_panicking_publisher_releases_every_root() {
    struct PanickingPublisher;

    impl ClosurePublisher for PanickingPublisher {
        fn publish(&mut self, _: &Path, _: &ClosurePlan) -> Result<PublicationReceipt, String> {
            panic!("publisher stopped");
        }
    }

    let dir = scratch("pubpanic");
    let roots = dir.join("roots");
    let mut host = Scripted::new();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stage_and_publish(
            &mut host,
            &roots,
            &dir.join("stage"),
            &[n(HELLO), n(LIBIDN2)],
            &mut PanickingPublisher,
        )
    }))
    .expect_err("publisher panic must propagate");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"publisher stopped"));
    assert_eq!(host.adds, 2);
    assert!(
        host.trace.borrow().held.is_empty(),
        "still held: {:?}",
        host.trace.borrow().held
    );
    assert_eq!(fs::read_dir(&roots).expect("read parent").count(), 0);
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn a_failed_publication_still_releases_roots() {
    let dir = scratch("pubfail");
    let mut host = Scripted::new();
    let mut publisher = Recorder {
        trace: Rc::clone(&host.trace),
        calls: 0,
        answer: Some(Err("authority refused".to_owned())),
    };
    let report = stage_and_publish(
        &mut host,
        &dir.join("roots"),
        &dir.join("stage"),
        &[n(HELLO)],
        &mut publisher,
    );
    assert_eq!(
        report.outcome.expect_err("refused"),
        PreflightError::Publish("authority refused".to_owned())
    );
    publisher.assert_published_once_and_released_roots();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_receipt_for_another_descriptor_is_refused() {
    let dir = scratch("receipt");
    let mut host = Scripted::new();
    let other = GrainId::of(b"another descriptor");
    let mut publisher = Recorder {
        trace: Rc::clone(&host.trace),
        calls: 0,
        answer: Some(Ok(PublicationReceipt {
            descriptor: other,
            volume: "nix-pilot".to_owned(),
            seq: 7,
            root: GrainId::of(b"signed root"),
        })),
    };
    let report = stage_and_publish(
        &mut host,
        &dir.join("roots"),
        &dir.join("stage"),
        &[n(HELLO)],
        &mut publisher,
    );
    assert!(matches!(
        report.outcome,
        Err(PreflightError::ReceiptMismatch { got, .. }) if got == other
    ));
    publisher.assert_published_once_and_released_roots();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_root_that_cannot_be_removed_is_reported_not_dropped() {
    let dir = scratch("leak");
    let mut host = Scripted::new();
    host.fail_remove = Some(n(HELLO));
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO)]);
    assert!(report.outcome.is_ok());
    let [root] = report.leaked_roots.as_slice() else {
        panic!("expected one leaked root");
    };
    assert_eq!(
        root.link.file_name().and_then(|name| name.to_str()),
        Some(HELLO)
    );
    let parent = dir.join("roots").canonicalize().expect("canonical parent");
    assert_eq!(
        root.link.parent().and_then(Path::parent),
        Some(parent.as_path())
    );
    assert_eq!(root.why, "read-only roots directory");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stop_after_add_releases_every_attempted_root_even_if_one_unlink_fails() {
    let dir = scratch("stop-during-add");
    let mut host = Scripted::new();
    host.stop_after_add = Some(2);
    host.fail_remove = Some(n(HELLO));
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO), n(LIBIDN2)]);
    let trace = host.trace.borrow();
    assert_eq!(
        trace.steps(),
        TWO_ROOT_CLEANUP_STEPS,
        "the second add finished, and cleanup must be the next operation"
    );
    assert!(matches!(
        report.outcome,
        Err(PreflightError::Command {
            step: "add gc root",
            ..
        })
    ));
    let [leak] = report.leaked_roots.as_slice() else {
        panic!("expected one leaked root");
    };
    assert!(leak.link.ends_with(HELLO));
    assert_eq!(
        trace.held.iter().collect::<Vec<_>>(),
        [&leak.link.display().to_string()]
    );
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn command_diagnostics_are_bounded() {
    let dir = scratch("stderr");
    let mut host = Scripted::new();
    host.fail_add = Some(0);
    host.stderr = vec![b'e'; STDERR_KEEP * 4];
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO)]);
    let Err(PreflightError::Command { detail, .. }) = report.outcome else {
        panic!("expected a command failure");
    };
    assert_eq!(detail.len(), "exit 1: ".len() + STDERR_KEEP);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn process_host_distinguishes_an_absent_root_link_from_inspection_failure() {
    let dir = scratch("absent-link");
    let mut host = ProcessHost::for_test("/bin/sh".into(), "/bin/sh".into());
    assert!(host.remove_root(&dir.join("roots/never-made")).is_ok());
    fs::write(dir.join("roots/plain"), b"x").expect("write");
    assert!(
        host.remove_root(&dir.join("roots/plain")).is_err(),
        "only symlinks are removed"
    );
    assert!(dir.join("roots/plain").exists());
    assert_eq!(
        host.remove_root(&dir.join("roots/plain/child"))
            .expect_err("a regular file cannot be a root link's parent")
            .kind(),
        io::ErrorKind::NotADirectory
    );
    let _ = fs::remove_dir_all(&dir);
}

fn ps_reports_absence(status: Option<i32>, stdout: &[u8], stderr: &[u8]) -> bool {
    status == Some(1) && stdout.is_empty() && stderr.is_empty()
}

#[test]
fn a_failed_inspection_is_not_evidence_of_reaping() {
    assert!(!ps_reports_absence(Some(1), b"", b"permission denied"));
    assert!(!ps_reports_absence(Some(2), b"", b""));
    assert!(!ps_reports_absence(None, b"", b""));
    assert!(!ps_reports_absence(Some(0), b"", b""));
    assert!(!ps_reports_absence(Some(1), b"123\n", b""));
    assert!(ps_reports_absence(Some(1), b"", b""));
}

pub(super) fn start_client<T>(mut start: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    // A concurrent fork can inherit a freshly written test script's write
    // descriptor until exec. Linux refuses to run the script in that window.
    for _ in 1..100 {
        match start() {
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => return result,
        }
    }
    start()
}

#[test]
fn test_client_launch_retries_only_a_busy_executable() {
    let mut attempts = 0;
    let result = start_client(|| {
        attempts += 1;
        match attempts {
            1 => Err(io::ErrorKind::ExecutableFileBusy.into()),
            2 => Err(io::ErrorKind::PermissionDenied.into()),
            _ => Ok(()),
        }
    });
    assert_eq!(
        result.expect_err("permission denied").kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(attempts, 2);
}

#[test]
fn process_host_refuses_non_store_clients_before_running_them() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = scratch("non-store");
    let fake = dir.join("nix");
    fs::write(&fake, "#!/bin/sh\n: > \"$0.ran\"\n").expect("script");
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).expect("chmod");
    let result = ProcessHost::new(fake.clone(), fake);
    assert!(!dir.join("nix.ran").exists(), "ran a mutable client");
    assert!(matches!(
        result,
        Err(PreflightError::Command { step: "resolve nix", detail }) if detail.contains("/nix/store")
    ));
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn process_host_requires_a_valid_store_object_for_each_canonical_client() {
    let nix = PathBuf::from("/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-nix-2.34.6/bin/nix");
    let mut host = ProcessHost {
        nix: nix.clone(),
        nix_store: nix,
    };
    host.validate_store_paths()
        .expect("store-backed multicall client");
    for bad in [
        "/nix/store",
        "/nix/store/bad-nix/bin/nix-store",
        "/nix/store-other/dcg4mi1h810kl0q5skk995b8nb2idg1g-nix/bin/nix-store",
    ] {
        host.nix_store = bad.into();
        assert!(
            matches!(
                host.validate_store_paths(),
                Err(PreflightError::Command {
                    step: "resolve nix-store",
                    ..
                })
            ),
            "{bad}"
        );
    }
}

#[test]
fn process_host_keeps_checked_clients_across_a_profile_switch() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = scratch("profile-switch");
    for version in ["2.34.6", "2.35.0"] {
        let bin = dir.join(version);
        fs::create_dir(&bin).expect("bin");
        for name in ["nix", "nix-store"] {
            let exe = bin.join(name);
            let script = format!(
                r#"#!/bin/sh
case "$1" in
  --version) echo "{name} (Nix) {version}" ;;
  path-info|--query|--dump) printf '{version}' ;;
  --restore) {{ printf '{version}:'; cat; }} > "$2" ;;
  *) exit 2 ;;
esac
"#
            );
            fs::write(&exe, script).expect("script");
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).expect("chmod");
        }
    }
    let profile = dir.join("profile");
    symlink("2.34.6", &profile).expect("profile");
    let mut host = ProcessHost::for_test(profile.join("nix"), profile.join("nix-store"));
    check_client(&mut host).expect("qualified clients");
    symlink("2.35.0", dir.join("next")).expect("new profile");
    fs::rename(dir.join("next"), &profile).expect("upgrade");

    let dest = dir.join("stage/object");
    let object = n(HELLO);
    host.restage(&object, &dest).expect("restage");
    let info = host
        .run(Program::Nix, &argv::path_info(&[n(HELLO)]))
        .expect("path-info");
    let roots = host
        .run(Program::NixStore, &argv::query_roots(&object))
        .expect("query");
    assert_eq!(fs::read(dest).expect("restored"), b"2.34.6:2.34.6");
    assert_eq!(info.stdout, b"2.34.6");
    assert_eq!(roots.stdout, b"2.34.6");
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn process_host_preserves_multicall_dispatch() {
    use std::os::unix::fs::symlink;

    // A shebang would replace argv[0] with the script path. Run the shell
    // binary directly so the dispatch sees exactly what ProcessHost sent.
    let dir = scratch("multicall");
    symlink("/bin/sh", dir.join("nix")).expect("binary");
    symlink("nix", dir.join("nix-store")).expect("alias");
    let mut host = ProcessHost::for_test(dir.join("nix"), dir.join("nix-store"));
    let dispatch = r#"case "$0" in nix) echo client ;; nix-store) echo store ;; *) exit 2 ;; esac"#;
    for (program, expected) in [(Program::NixStore, "store\n"), (Program::Nix, "client\n")] {
        let out = host
            .run(program, &["-c".into(), dispatch.into()])
            .expect("dispatch");
        assert_eq!(out.status, Some(0));
        assert_eq!(out.stdout, expected.as_bytes());
    }
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn process_host_reaps_both_children_on_a_broken_restore_pipe() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = scratch("restore-pipe");
    let fake = dir.join("nix-store");
    fs::write(
        &fake,
        r#"#!/bin/sh
dir=${0%/*}
case "$1" in
  --dump)
    printf '%s\n' "$$" > "$dir/dump.pid"
    exec head -c 4194304 /dev/zero
    ;;
  --restore)
    printf '%s\n' "$$" > "$dir/restore.pid"
    exit 1
    ;;
  *) exit 2 ;;
esac
"#,
    )
    .expect("write");
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).expect("chmod");

    let mut host = ProcessHost::for_test(fake.clone(), fake);
    let error = host
        .restage(&n(HELLO), &dir.join("stage/object"))
        .expect_err("broken restore pipe");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    let detail = error.to_string();
    assert!(
        detail.starts_with("copy to nix-store --restore:"),
        "{detail}"
    );
    assert!(detail.contains("(dump Ok("), "{detail}");
    assert!(detail.contains(", restore Ok("), "{detail}");

    let inspect = |pid: u32| {
        Command::new("ps")
            .args(["-o", "pid=", "-p", &pid.to_string()])
            .output()
            .expect("inspect process")
    };
    let live = std::process::id();
    let control = inspect(live);
    assert!(
        control.status.success() && control.stderr.is_empty(),
        "{control:?}"
    );
    assert_eq!(control.stdout.trim_ascii(), live.to_string().as_bytes());

    for child in ["dump", "restore"] {
        let pid = fs::read_to_string(dir.join(format!("{child}.pid"))).expect("child started");
        let found = inspect(pid.trim().parse().expect("child PID"));
        assert!(
            ps_reports_absence(found.status.code(), &found.stdout, &found.stderr),
            "{child}: {found:?}"
        );
    }
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn process_host_restages_when_the_restore_exits_before_the_dump_closes() {
    use std::os::unix::fs::PermissionsExt as _;

    // `nix-store --restore` exits as soon as it has read the whole NAR,
    // while `--dump` may still hold its stdout open. On Linux, `io::copy`
    // between the two pipes used `splice`, which then failed with EPIPE.
    let dir = scratch("restore-first");
    let fake = dir.join("nix-store");
    fs::write(
        &fake,
        r#"#!/bin/sh
case "$1" in
  --dump)
    head -c 1048576 /dev/zero
    sleep 1
    ;;
  --restore)
    head -c 1048576 > "$2"
    ;;
  *) exit 2 ;;
esac
"#,
    )
    .expect("write");
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).expect("chmod");

    let mut host = ProcessHost::for_test(fake.clone(), fake);
    let copied = host
        .restage(&n(HELLO), &dir.join("stage/object"))
        .expect("every byte reached the restore");
    assert_eq!(copied, 1_048_576);
    assert_eq!(
        fs::metadata(dir.join("stage/object"))
            .expect("restored")
            .len(),
        1_048_576
    );
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn process_host_reports_a_missing_executable_as_a_command_failure() {
    let dir = scratch("noexe");
    let result = ProcessHost::new(dir.join("nix"), dir.join("nix-store"));
    assert!(matches!(
        result,
        Err(PreflightError::Command {
            step: "resolve nix",
            ..
        })
    ));
    let _ = fs::remove_dir_all(&dir);
}
