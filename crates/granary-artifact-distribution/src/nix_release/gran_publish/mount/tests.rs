// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, mpsc};
use std::time::Instant;

use super::*;
use crate::nix_release::gran_publish::Publication;
use crate::nix_release::gran_publish::tests::{MANIFEST, PUBLISHER, ROOT, checked_release, config};
use crate::nix_release::release::DESCRIPTOR_FILE;
use crate::nix_release::tests::{NAR_PATH, Scratch, closure};

#[test]
fn still_mounted_refusal_names_granaryfs() {
    let mountpoint = Path::new("/verify/mount");
    let mountinfo = b"48 25 0:31 / /verify/mount ro - fuse.gran gran ro\n";
    let at_path = require_mount_absent(crate::mount::mount_at(mountinfo, mountpoint), || Ok(false));
    let by_id = require_mount_absent(Ok(None), || Ok(true));
    for result in [at_path, by_id] {
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(error.to_string(), "GranaryFS FUSE mount is still present");
    }
}

struct Script {
    tree: PathBuf,
    reports: VecDeque<String>,
    visible: bool,
    stop_fails: bool,
    block_cleanup: bool,
    stops: usize,
    detach_error: Option<&'static str>,
    detaches: usize,
    stall: Option<Stall>,
    fault: Option<Fault>,
}

struct Stall {
    started: mpsc::Sender<()>,
    resume: mpsc::Receiver<()>,
}

struct Fault {
    child: Child,
    reading: mpsc::Receiver<()>,
    resume: Option<mpsc::Sender<()>>,
    read_started: bool,
    report_failure: Option<&'static str>,
    reaped: bool,
}

struct ScriptTree {
    root: PathBuf,
    stall: Mutex<Option<Stall>>,
}

struct ScriptReader {
    file: fs::File,
    stall: Option<Stall>,
}

impl io::Read for ScriptReader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(stall) = self.stall.take() {
            stall.started.send(()).unwrap();
            stall.resume.recv().map_err(io::Error::other)?;
        }
        self.file.read(bytes)
    }
}

impl MountedTree for ScriptTree {
    type Directory = PathBuf;
    type Reader = ScriptReader;

    fn open_root(&self) -> io::Result<PathBuf> {
        Ok(self.root.clone())
    }

    fn children(
        &self,
        directory: &PathBuf,
        mut visit: impl FnMut(&OsStr) -> io::Result<()>,
    ) -> io::Result<()> {
        for child in fs::read_dir(directory)? {
            visit(&child?.file_name())?;
        }
        Ok(())
    }

    fn open_child(
        &self,
        directory: &PathBuf,
        name: &OsStr,
    ) -> io::Result<MountedEntry<PathBuf, ScriptReader>> {
        let path = directory.join(name);
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            Ok(MountedEntry::Directory(path))
        } else if metadata.is_file() && metadata.nlink() == 1 {
            let stall = if path.ends_with(NAR_PATH) {
                self.stall.lock().unwrap().take()
            } else {
                None
            };
            let file = fs::File::open(path)?;
            Ok(MountedEntry::File(
                ScriptReader { file, stall },
                metadata.len(),
            ))
        } else {
            Err(io::Error::other("linked or special entry"))
        }
    }
}

impl MountHost for Script {
    type Session<'a> = &'a mut Self;

    fn start(&mut self, args: &[OsString], private: &Path) -> io::Result<Self::Session<'_>> {
        let at = private.join("mount");
        let cache = private.join("cache");
        for path in [private, &at, &cache] {
            assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(
            args,
            [
                "mount".into(),
                "test-volume".into(),
                at.clone().into_os_string(),
                "--foreground".into(),
                "--seq".into(),
                "7".into(),
                "--root-key".into(),
                PUBLISHER.into(),
                "--endpoint".into(),
                "https://localhost:8443".into(),
                "--pin".into(),
                "sha256/pin".into(),
                "--cache-dir".into(),
                cache.into_os_string(),
            ]
        );
        for entry in fs::read_dir(&self.tree)? {
            let entry = entry?;
            fs::rename(entry.path(), at.join(entry.file_name()))?;
        }
        Ok(self)
    }
}

impl MountSession for &mut Script {
    type Tree = ScriptTree;

    fn next_report(&mut self) -> io::Result<Option<String>> {
        Ok(self.reports.pop_front())
    }

    fn wait_visible(&mut self, at: &Path) -> io::Result<ScriptTree> {
        assert!(self.reports.is_empty());
        if self.visible {
            Ok(ScriptTree {
                root: at.into(),
                stall: Mutex::new(self.stall.take()),
            })
        } else {
            Err(io::Error::other("mount never became visible"))
        }
    }

    fn poll_reports(&mut self, wait: Duration) -> io::Result<()> {
        if let Some(fault) = &mut self.fault {
            if !fault.read_started {
                fault.read_started = fault.reading.recv_timeout(wait).is_ok();
                if !fault.read_started {
                    return Ok(());
                }
            }
            if let Some(error) = fault.report_failure {
                return Err(io::Error::other(error));
            }
        }
        std::thread::park_timeout(wait);
        Ok(())
    }

    fn stop(&mut self, at: &Path) -> io::Result<()> {
        self.stops += 1;
        if let Some(fault) = &mut self.fault {
            fault.child.kill()?;
            fault.child.wait()?;
            fault.reaped = fault.child.try_wait()?.is_some();
            if let Some(resume) = fault.resume.take() {
                let _ = resume.send(());
            }
        }
        if self.stop_fails {
            return Err(io::Error::other("stop failed"));
        }
        if self.block_cleanup {
            let private = at.parent().unwrap();
            fs::rename(private, private.with_file_name("retired-verification"))?;
            fs::write(private, b"blocks remove_dir_all")?;
        }
        Ok(())
    }

    fn detach(&mut self, at: &Path) -> io::Result<()> {
        self.detaches += 1;
        assert!(at.ends_with("verification/mount"));
        if let Some(error) = self.detach_error {
            return Err(io::Error::other(error));
        }
        Ok(())
    }
}

#[track_caller]
fn verify_case(
    alter_tree: impl FnOnce(&Path),
    root: &str,
    manifest: &str,
    visible: bool,
    stop_fails: bool,
) -> Result<Option<String>, String> {
    with_script(
        alter_tree,
        root,
        manifest,
        visible,
        stop_fails,
        |dir, receipt, plan, landed, config, script| {
            let result = verify_mounted_release(script, dir, receipt, plan, landed, config);
            assert_eq!(script.stops, 1);
            result
        },
    )
}

#[track_caller]
fn with_script<T>(
    alter_tree: impl FnOnce(&Path),
    root: &str,
    manifest: &str,
    visible: bool,
    stop_fails: bool,
    run: impl FnOnce(
        &Path,
        &PublicationReceipt,
        &ClosurePlan,
        &LandedRelease,
        &PublishConfig,
        &mut Script,
    ) -> T,
) -> T {
    let dir = Scratch::new();
    let config = config(&dir.0);
    let plan = closure();
    let tree = dir.0.join("tree");
    fs::create_dir(&tree).unwrap();
    let landed = LandedRelease {
        publication: Publication {
            manifest_root: MANIFEST.parse().unwrap(),
            id: None,
        },
        checked: checked_release(&tree, &plan),
    };
    let receipt = PublicationReceipt {
        descriptor: plan.descriptor_id(),
        volume: "test-volume".into(),
        root: ROOT.parse().unwrap(),
        seq: 7,
    };
    // The files come from the independently served tree even if it differs
    // from the copy that was checked before publication.
    alter_tree(&tree);
    let mut script = Script {
        tree,
        reports: [
            "unrelated log message".into(),
            format!(
                "gran mount: pinned volume=test-volume seq=7 root={root} manifest-root={manifest}"
            ),
        ]
        .into(),
        visible,
        stop_fails,
        block_cleanup: false,
        stops: 0,
        detach_error: None,
        detaches: 0,
        stall: None,
        fault: None,
    };
    run(&dir.0, &receipt, &plan, &landed, &config, &mut script)
}

#[test]
fn verifies_exact_tree_and_stops_the_mount() {
    assert_eq!(
        verify_case(|_| {}, ROOT, MANIFEST, true, false).unwrap(),
        None
    );
}

#[test]
fn cleanup_failure_preserves_verification_success() {
    with_script(
        |_| {},
        ROOT,
        MANIFEST,
        true,
        false,
        |dir, receipt, plan, landed, config, script| {
            script.block_cleanup = true;
            let cleanup = verify_mounted_release(script, dir, receipt, plan, landed, config)
                .unwrap()
                .unwrap();
            assert!(
                cleanup.contains("remove verification directory"),
                "{cleanup}"
            );
            assert_eq!(script.detaches, 0);
        },
    );
}

#[test]
fn rejects_extra_files_and_directories() {
    for name in ["extra", "nar/extra"] {
        let err = verify_case(
            |tree| fs::write(tree.join(name), b"extra").unwrap(),
            ROOT,
            MANIFEST,
            true,
            false,
        )
        .unwrap_err();
        assert!(err.contains(name) && err.contains("unexpected"), "{err}");
    }
    let err = verify_case(
        |tree| fs::create_dir(tree.join("extra-dir")).unwrap(),
        ROOT,
        MANIFEST,
        true,
        false,
    )
    .unwrap_err();
    assert!(
        err.contains("extra-dir") && err.contains("unexpected"),
        "{err}"
    );
}

#[test]
fn rejects_missing_file() {
    let err = verify_case(
        |tree| fs::remove_file(tree.join(NAR_PATH)).unwrap(),
        ROOT,
        MANIFEST,
        true,
        false,
    )
    .unwrap_err();
    assert!(err.contains(NAR_PATH) && err.contains("missing"), "{err}");
}

#[test]
fn rejects_different_root_and_manifest_root_before_reading_the_tree() {
    for (root, manifest, detail) in [
        (MANIFEST, MANIFEST, "signed root"),
        (ROOT, ROOT, "manifest root"),
    ] {
        let err = verify_case(
            |tree| fs::remove_file(tree.join(NAR_PATH)).unwrap(),
            root,
            manifest,
            true,
            false,
        )
        .unwrap_err();
        assert!(err.contains(detail), "{err}");
    }
}

#[test]
fn rejects_a_symlink_at_a_checked_path() {
    let err = verify_case(
        |tree| {
            fs::remove_file(tree.join(NAR_PATH)).unwrap();
            std::os::unix::fs::symlink("../nix-cache-info", tree.join(NAR_PATH)).unwrap();
        },
        ROOT,
        MANIFEST,
        true,
        false,
    )
    .unwrap_err();
    assert!(err.contains(NAR_PATH) && err.contains("link"), "{err}");
}

#[test]
fn rejects_hard_linked_files() {
    let err = verify_case(
        |tree| fs::hard_link(tree.join(NAR_PATH), tree.with_file_name("linked-nar")).unwrap(),
        ROOT,
        MANIFEST,
        true,
        false,
    )
    .unwrap_err();
    assert!(
        err.contains(NAR_PATH) && err.contains("linked or special entry"),
        "{err}"
    );
}

#[test]
fn rejects_a_changed_descriptor_of_the_same_length() {
    let err = verify_case(
        |tree| {
            let path = tree.join(DESCRIPTOR_FILE);
            let mut descriptor = fs::read(&path).unwrap();
            *descriptor.first_mut().unwrap() ^= 1;
            fs::write(path, descriptor).unwrap();
        },
        ROOT,
        MANIFEST,
        true,
        false,
    )
    .unwrap_err();
    assert!(
        err.contains(DESCRIPTOR_FILE) && err.contains("bytes differ"),
        "{err}"
    );
}

#[test]
fn rejects_changed_nar_bytes_and_length() {
    for contents in [b"def".as_slice(), b"abcdef", b"ab"] {
        let err = verify_case(
            |tree| fs::write(tree.join(NAR_PATH), contents).unwrap(),
            ROOT,
            MANIFEST,
            true,
            false,
        )
        .unwrap_err();
        assert!(
            err.contains(NAR_PATH) && err.contains("SHA-256 or length"),
            "{err}"
        );
    }
}

#[test]
fn reports_stop_failure_alongside_verification_failure() {
    let err = verify_case(|_| {}, ROOT, MANIFEST, false, true).unwrap_err();
    assert!(
        err.contains("never became visible") && err.contains("could not stop"),
        "{err}"
    );
    let err = verify_case(|_| {}, ROOT, MANIFEST, true, true).unwrap_err();
    assert!(err.contains("could not stop"), "{err}");
}

#[test]
fn attempts_detach_after_a_failed_stop_and_reports_detach_failure() {
    for detach_fails in [false, true] {
        with_script(
            |_| {},
            ROOT,
            MANIFEST,
            true,
            true,
            |dir, receipt, plan, landed, config, script| {
                script.detach_error = detach_fails.then_some("detach failed");
                let error =
                    verify_mounted_release(script, dir, receipt, plan, landed, config).unwrap_err();
                assert_eq!(script.stops, 1);
                assert_eq!(script.detaches, 1);
                assert!(error.contains("stop failed"), "{error}");
                assert_eq!(error.contains("detach failed"), detach_fails, "{error}");
            },
        );
    }
}

#[test]
fn stalled_read_times_out_and_reaps_the_mount_without_a_receipt() {
    let error = verify_stalled_read(None);
    assert!(error.contains("no I/O progress"), "{error}");
}

#[test]
fn report_pipe_closure_stops_the_walk_without_a_receipt() {
    let error = verify_stalled_read(Some("mount closed its report pipe after readiness"));
    assert!(error.contains("closed its report pipe"), "{error}");
}

#[test]
fn report_pipe_read_error_stops_the_walk_without_a_receipt() {
    let error = verify_stalled_read(Some("read mount report: invalid UTF-8"));
    assert!(error.contains("invalid UTF-8"), "{error}");
}

#[expect(
    clippy::disallowed_methods,
    reason = "measure the scripted stalled I/O bound"
)]
fn verify_stalled_read(report_failure: Option<&'static str>) -> String {
    with_script(
        |_| {},
        ROOT,
        MANIFEST,
        true,
        false,
        |dir, receipt, plan, landed, config, script| {
            let child = Command::new("/bin/cat")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let (started, reading) = mpsc::channel();
            let (resume, wait) = mpsc::channel();
            script.stall = Some(Stall {
                started,
                resume: wait,
            });
            script.fault = Some(Fault {
                child,
                reading,
                resume: Some(resume),
                read_started: false,
                report_failure,
                reaped: false,
            });
            let begin = Instant::now();
            let receipt_file = dir.join("report.json");
            let result = verify_with_deadlines(
                script,
                dir,
                receipt,
                plan,
                landed,
                config,
                Deadlines {
                    idle: Duration::from_millis(250),
                    total: Duration::from_secs(5),
                },
            )
            .and_then(|_| fs::write(&receipt_file, b"receipt").map_err(|e| e.to_string()));
            assert!(begin.elapsed() < Duration::from_secs(2));
            let fault = script.fault.as_ref().unwrap();
            assert!(fault.read_started);
            assert!(fault.reaped);
            assert_eq!(script.stops, 1);
            assert!(!receipt_file.exists());
            result.unwrap_err()
        },
    )
}
