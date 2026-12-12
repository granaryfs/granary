// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The preflight's call order and failure handling, driven by a scripted
//! host. The path-info answers are the observed hello fixture or synthetic
//! edits of it; the scripted host never runs Nix, so these tests prove the
//! adapter's behaviour against those answers and nothing about the client.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;

use super::super::path_info::{self, Entry};
use super::*;
use crate::json::Json;

const HELLO_V2: &str = include_str!("../../../tests/fixtures/nix/hello-2.12.3.path-info-v2.json");
const HELLO: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3";
const LIBIDN2: &str = "b595iz5p53fs9lgf9204vrcmis10b2pp-libidn2-2.3.8";

fn n(s: &str) -> StoreBasename {
    StoreBasename::parse(s).expect(s)
}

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

/// A host that answers each pinned command from a script and logs every
/// call in order, including the publisher's.
struct Scripted {
    log: Vec<String>,
    version: String,
    path_info: Vec<u8>,
    records: BTreeMap<String, (u64, String)>,
    /// Fail the n-th (0-based) add-root.
    fail_add: Option<usize>,
    adds: usize,
    /// Leave added roots out of `--query --roots`.
    hide_roots: bool,
    held: BTreeSet<String>,
    /// Per-object overrides of the restaged NAR length.
    restage_len: BTreeMap<String, u64>,
    /// Per-object overrides of `nix hash path`.
    hash: BTreeMap<String, String>,
    /// Put a `.gran`-prefixed name inside this object when restaging.
    poison: Option<String>,
    fail_remove: bool,
    stderr: Vec<u8>,
}

impl Scripted {
    fn new() -> Self {
        Self {
            log: Vec::new(),
            version: "nix (Nix) 2.34.6\n".to_owned(),
            path_info: HELLO_V2.as_bytes().to_vec(),
            records: observed_records(),
            fail_add: None,
            adds: 0,
            hide_roots: false,
            held: BTreeSet::new(),
            restage_len: BTreeMap::new(),
            hash: BTreeMap::new(),
            poison: None,
            fail_remove: false,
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

    /// The log reduced to step names.
    fn steps(&self) -> Vec<&str> {
        self.log
            .iter()
            .map(|l| l.split_whitespace().next().unwrap_or_default())
            .collect()
    }
}

impl NixHost for Scripted {
    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        let words: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let first = words.first().map(String::as_str).unwrap_or_default();
        match (program, first) {
            (Program::Nix, "--version") => {
                self.log.push("version".into());
                Ok(Self::ok(self.version.clone()))
            }
            (Program::NixStore, "--add-root") => {
                let link = words.get(1).cloned().unwrap_or_default();
                self.log.push(format!("add-root {link}"));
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
                self.held.insert(link.clone());
                Ok(Self::ok(format!("{link}\n")))
            }
            (Program::NixStore, "--query") => {
                self.log.push("query-roots".into());
                let path = words.get(2).cloned().unwrap_or_default();
                let lines: String = if self.hide_roots {
                    String::new()
                } else {
                    let mut lines = String::new();
                    for l in &self.held {
                        if path.ends_with(l.rsplit('/').next().unwrap_or_default()) {
                            let _ = writeln!(lines, "{l} -> {path}");
                        }
                    }
                    lines
                };
                Ok(Self::ok(lines))
            }
            (Program::Nix, "path-info") => {
                self.log.push("path-info".into());
                Ok(CommandOutput {
                    status: Some(0),
                    stdout: self.path_info.clone(),
                    stderr: self.stderr.clone(),
                })
            }
            (Program::Nix, "hash") => {
                let path = words.last().cloned().unwrap_or_default();
                let name = path.rsplit('/').next().unwrap_or_default().to_owned();
                self.log.push(format!("hash {name}"));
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
        self.log.push(format!("restage {object}"));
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
        self.log.push(format!("remove-root {}", link.display()));
        if self.fail_remove {
            return Err(io::Error::other("read-only roots directory"));
        }
        self.held.remove(&link.to_string_lossy().into_owned());
        Ok(())
    }
}

/// A publisher double that counts calls and answers as scripted.
struct Recorder {
    calls: usize,
    answer: Option<Result<PublicationReceipt, String>>,
}

impl Recorder {
    fn binding() -> Self {
        Self {
            calls: 0,
            answer: None,
        }
    }
}

impl ClosurePublisher for Recorder {
    fn publish(
        &mut self,
        _stage_root: &Path,
        plan: &ClosurePlan,
    ) -> Result<PublicationReceipt, String> {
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
        host.steps(),
        [
            "version",
            "add-root",
            "query-roots",
            "path-info",
            "remove-root"
        ]
    );
    assert!(host.held.is_empty());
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
    let added = |host: &Scripted| {
        host.log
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
    assert!(host.steps().is_empty());
    assert!(report.leaked_roots.is_empty());
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn a_derivation_root_is_refused_before_running_nix() {
    let dir = scratch("derivation");
    let mut host = Scripted::new();
    let derivation = n("cndmmlpr0267zpnciq9m084bw62ynpsx-hello-2.12.3.drv");
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO), derivation]);
    assert!(report.outcome.is_err());
    assert!(host.steps().is_empty());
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
        host.steps(),
        [
            "version",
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
            found: "nix (Nix) 2.36.0\n".to_owned()
        }
    );
    assert_eq!(host.steps(), ["version"]);
    let _ = fs::remove_dir_all(&dir);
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
    assert_eq!(
        host.steps(),
        [
            "version",
            "add-root",
            "query-roots",
            "add-root",
            "remove-root",
            "remove-root"
        ]
    );
    assert!(host.held.is_empty());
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
    assert!(!host.steps().contains(&"path-info"));
    assert_eq!(host.steps().last(), Some(&"remove-root"));
    let _ = fs::remove_dir_all(&dir);
}

#[track_caller]
fn publish_refused(host: &mut Scripted, name: &str) -> PreflightError {
    let dir = scratch(name);
    let mut publisher = Recorder::binding();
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
    assert!(host.held.is_empty(), "roots must be released");
    assert_eq!(host.steps().last(), Some(&"remove-root"));
    let _ = fs::remove_dir_all(&dir);
    err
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
                    if name.ends_with("-libunistring-1.4.2") {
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
        [plan::Problem::InvalidPath(n(
            "f2i0dpmh1pbk1mbjn4kbp1ddixm946ma-libunistring-1.4.2"
        ))]
    );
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

#[test]
fn a_clean_closure_is_published_once_then_released() {
    let dir = scratch("happy");
    let mut host = Scripted::new();
    let mut publisher = Recorder::binding();
    let report = stage_and_publish(
        &mut host,
        &dir.join("roots"),
        &dir.join("stage"),
        &[n(HELLO)],
        &mut publisher,
    );
    let done = report.outcome.expect("published");
    assert_eq!(publisher.calls, 1);
    assert_eq!(done.staged.len(), 5);
    assert_eq!(done.receipt.descriptor, done.plan.descriptor_id());
    assert_eq!(done.receipt.seq, 7);
    let steps = host.steps();
    assert_eq!(
        steps.get(..4),
        Some(&["version", "add-root", "query-roots", "path-info"][..])
    );
    assert_eq!(steps.iter().filter(|s| **s == "restage").count(), 5);
    assert_eq!(steps.iter().filter(|s| **s == "hash").count(), 5);
    // The root is released only after every read of the store.
    assert_eq!(steps.last(), Some(&"remove-root"));
    assert!(host.held.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_publication_still_releases_roots() {
    let dir = scratch("pubfail");
    let mut host = Scripted::new();
    let mut publisher = Recorder {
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
    assert_eq!(publisher.calls, 1);
    assert!(host.held.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_receipt_for_another_descriptor_is_refused() {
    let dir = scratch("receipt");
    let mut host = Scripted::new();
    let other = GrainId::of(b"another descriptor");
    let mut publisher = Recorder {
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
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_root_that_cannot_be_removed_is_reported_not_dropped() {
    let dir = scratch("leak");
    let mut host = Scripted::new();
    host.fail_remove = true;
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
fn process_host_treats_an_absent_root_link_as_released() {
    let dir = scratch("absent-link");
    let mut host = ProcessHost::new(
        PathBuf::from("/nonexistent/nix"),
        PathBuf::from("/nonexistent/nix-store"),
    );
    assert!(host.remove_root(&dir.join("roots/never-made")).is_ok());
    fs::write(dir.join("roots/plain"), b"x").expect("write");
    assert!(
        host.remove_root(&dir.join("roots/plain")).is_err(),
        "only symlinks are removed"
    );
    assert!(dir.join("roots/plain").exists());
    let _ = fs::remove_dir_all(&dir);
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

    let mut host = ProcessHost::new(PathBuf::from("/nonexistent/nix"), fake);
    assert!(host.restage(&n(HELLO), &dir.join("stage/object")).is_err());
    for child in ["dump", "restore"] {
        let pid = fs::read_to_string(dir.join(format!("{child}.pid"))).expect("child started");
        let found = Command::new("ps")
            .args(["-o", "pid=", "-p", pid.trim()])
            .output()
            .expect("inspect child");
        assert!(found.stdout.is_empty(), "{child} still has a process entry");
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

    let mut host = ProcessHost::new(PathBuf::from("/nonexistent/nix"), fake);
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
    let mut host = ProcessHost::new(
        PathBuf::from("/nonexistent/nix"),
        PathBuf::from("/nonexistent/nix-store"),
    );
    let report = dry_run(&mut host, &dir.join("roots"), &[n(HELLO)]);
    assert!(matches!(
        report.outcome,
        Err(PreflightError::Command { step: "nix --version", ref detail }) if detail.starts_with("could not run")
    ));
    let _ = fs::remove_dir_all(&dir);
}
