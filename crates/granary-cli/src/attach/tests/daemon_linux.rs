// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! The daemon's endings on a real kernel mount: `run_fuse_daemon` over a
//! test backend and a fake engine shutdown. In most rows the signal producer
//! is replaced by the row, which sends `Exit::Signal` into the daemon's own
//! channel instead of signalling the test process; the rows with real signals
//! run the production producer in a process of their own.
//!
//! Linux only, and root only: each row returns early, printing `NOT
//! EXECUTED`, when it cannot mount.

use super::*;
use crate::tests::{OwnedChild, test_command};
use granary_client::{ShutdownCause as C, ShutdownOutcome as O};
use granary_fuse::MountIdentity;
use std::os::unix::{
    ffi::OsStringExt as _,
    fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
    process::{CommandExt as _, ExitStatusExt as _},
};
use std::time::Duration;

#[cfg(not(feature = "conformance-breakage"))]
mod boot_mount;
mod gran_status;

/// How long a row waits for the daemon before it names the hang.
const HANG: std::time::Duration = std::time::Duration::from_secs(30);
/// How long drop keeps fixture paths alive for a daemon cleanup already asked to stop.
const DROP_EXIT_BOUND: std::time::Duration = std::time::Duration::from_secs(6);

fn require_root(name: &str) -> bool {
    let root = crate::admission::process_credentials().euid == 0;
    let fuse = std::path::Path::new("/dev/fuse").exists();
    if !(root && fuse) {
        eprintln!("SKIPPED {name}: needs root and /dev/fuse to mount — NOT EXECUTED on this run");
    }
    root && fuse
}

fn support_key() -> granary_core::mount_control::MountKey {
    granary_core::mount_control::MountKey {
        namespace_dev: 1,
        namespace_ino: 2,
        mount_id: 3,
        fuse_major: 0,
        fuse_minor: 4,
    }
}

#[test]
fn support_layout_binds_mount_and_each_session_root_identity() {
    let scratch = crate::tests::ScratchDir::new();
    let cache = scratch.0.join("cache");
    let store = scratch.0.join("store");
    std::fs::create_dir(&cache).unwrap();
    std::fs::create_dir(&store).unwrap();
    let key = support_key();
    let (mountpoint, _) = granary_client::prove_mountpoint(&scratch.0).unwrap();
    let roots = prove_support_roots(&[
        (RootRole::Cache, cache.clone()),
        (RootRole::Store, store.clone()),
    ])
    .unwrap();
    let layout = support_layout(mountpoint, key, roots);
    let expected = [cache, store].map(|path| {
        let (identity, _) = granary_client::prove_mountpoint(&path).unwrap();
        (path.into_os_string().into_vec(), identity)
    });
    assert_eq!(
        (
            layout.mount,
            layout
                .roots
                .iter()
                .map(|root| (root.role, root.path.clone(), (root.dev, root.ino)))
                .collect::<Vec<_>>(),
        ),
        (
            SupportMountState::Mounted { mountpoint, key },
            vec![
                (RootRole::Cache, expected[0].0.clone(), expected[0].1),
                (RootRole::Store, expected[1].0.clone(), expected[1].1),
            ],
        ),
        "support header lost the session mount or source identities"
    );
}

#[test]
fn support_root_proof_refuses_unresolved_relative_and_symlinked_roots() {
    let scratch = crate::tests::ScratchDir::new();
    let real = scratch.0.join("real");
    let linked = scratch.0.join("linked");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &linked).unwrap();
    let mut cases = 0;
    for root in [PathBuf::from("relative-cache"), linked] {
        let error = prove_support_roots(&[(RootRole::Cache, root)]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "support source identity unavailable",
            "unresolved source unexpectedly reached the header"
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

fn assert_support_cache_root(daemon: &Daemon, expected: &Path) {
    use std::os::unix::ffi::OsStrExt as _;

    let (header, bundle) = daemon.support_reply();
    let granary_core::support_trigger::Header::Layout(layout) = header else {
        panic!("support daemon did not return its source layout");
    };
    let [root] = layout.roots.as_slice() else {
        panic!("support layout did not contain exactly one source root");
    };
    let (identity, _) = granary_client::prove_mountpoint(expected).unwrap();
    assert_eq!(
        (
            matches!(layout.mount, SupportMountState::Mounted { .. }),
            root.role,
            root.path.as_slice(),
            (root.dev, root.ino),
            bundle.is_some(),
        ),
        (
            true,
            RootRole::Cache,
            expected.as_os_str().as_bytes(),
            identity,
            true,
        ),
        "support layout did not carry the resolved source identity"
    );
}

#[test]
fn daemon_linux_support_armed_daemon_resolves_a_relative_source_root() {
    if !require_root("daemon_linux_support_armed_daemon_resolves_a_relative_source_root") {
        return;
    }
    let scratch = crate::tests::ScratchDir::new();
    let cache = scratch.0.join("cache");
    std::fs::create_dir(&cache).unwrap();
    let configured = relative_from_current(&cache);
    assert!(!configured.is_absolute());
    let expected = granary_client::managed_path(&configured).unwrap();
    let daemon = Daemon::start_with_support_root(
        committed(),
        false,
        std::time::Duration::ZERO,
        scratch,
        Some(configured),
    );
    assert_support_cache_root(&daemon, &expected);
    daemon.signal();
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

#[test]
fn daemon_linux_support_armed_daemon_resolves_a_symlinked_source_ancestor() {
    if !require_root("daemon_linux_support_armed_daemon_resolves_a_symlinked_source_ancestor") {
        return;
    }
    let scratch = crate::tests::ScratchDir::new();
    let real = scratch.0.join("real");
    let cache = real.join("cache");
    let linked = scratch.0.join("linked");
    std::fs::create_dir_all(&cache).unwrap();
    std::os::unix::fs::symlink(&real, &linked).unwrap();
    let configured = linked.join("cache");
    let expected = granary_client::managed_path(&configured).unwrap();
    let daemon = Daemon::start_with_support_root(
        committed(),
        false,
        std::time::Duration::ZERO,
        scratch,
        Some(configured),
    );
    assert_support_cache_root(&daemon, &expected);
    daemon.signal();
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

#[test]
fn daemon_linux_support_armed_daemon_serves_a_bundle_without_entering_its_mount() {
    if !require_root("daemon_linux_support_armed_daemon_serves_a_bundle_without_entering_its_mount")
    {
        return;
    }
    let daemon =
        Daemon::start_with_support(committed(), false, std::time::Duration::ZERO, None, true);
    let started = std::time::Instant::now();
    let (header, bundle) = daemon.support_reply();
    assert!(
        matches!(
            header,
            granary_core::support_trigger::Header::Layout(
                granary_core::support_trigger::SourceLayout {
                    mount: SupportMountState::Mounted { .. },
                    ..
                }
            )
        ) && bundle.is_some()
            && started.elapsed() <= std::time::Duration::from_millis(2_500),
        "armed support did not answer from the live daemon within its deadline"
    );
    daemon.signal();
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one wedged mount carries the root, output and requester checks in a single bounded sequence"
)]
fn daemon_linux_support_bundle_requester_does_not_enter_an_unserved_mount() {
    if !require_root("daemon_linux_support_bundle_requester_does_not_enter_an_unserved_mount") {
        return;
    }
    let scratch = crate::tests::ScratchDir::new();
    let mountpoint = scratch.0.join("wedged");
    let cache = mountpoint.join("cache");
    let output_parent = scratch.0.join("output");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&output_parent)
        .unwrap();
    let output = output_parent.join("wedged.gsb");
    let owner = crate::admission::process_credentials().euid;
    let (covered, _) = granary_client::prove_mountpoint(&mountpoint).unwrap();
    let (cache_identity, _) = granary_client::prove_mountpoint(&cache).unwrap();
    let prepared = control::Support::prepare(owner, &mountpoint).unwrap();
    let snapshot = empty_mount_snapshot(true, 12345).unwrap();
    let (exit, _exits) = std::sync::mpsc::channel();
    let backend = DaemonBackend {
        session: LiveBackend::default(),
        cache_close: std::sync::Arc::new(std::sync::Mutex::new(None)),
        exit,
    };
    let filesystem = granary_fuse::GranaryFs::new(
        snapshot,
        backend,
        1,
        granary_fuse::MountWritability::ReadOnly,
    )
    .unwrap();
    let mut session = fuser::Session::new(
        filesystem,
        &mountpoint,
        &granary_fuse::session_config(false),
    )
    .unwrap();
    let rows = mount_table::control_mounts(&mountpoint).unwrap();
    let [mount] = rows.as_slice() else {
        panic!("unserved fixture mount rows={rows:?}");
    };
    let archive = crate::support_bundle::offline_archive(
        granary_core::sheaf::Timestamp { secs: 2, nanos: 0 },
        crate::support_bundle::writer_version().unwrap(),
        false,
        false,
    )
    .unwrap();
    let producer = control::SupportProducer::new(
        support_layout(
            covered,
            mount.key,
            vec![granary_core::support_trigger::SourceRoot {
                role: RootRole::Cache,
                path: cache.into_os_string().into_vec(),
                dev: cache_identity.0,
                ino: cache_identity.1,
            }],
        ),
        move || Ok(archive.clone()),
    );
    let service = control::Support::start(owner, prepared, producer).unwrap();
    let run = |destination: &Path| {
        let args = crate::support_bundle::parse(
            &[
                mountpoint.as_os_str(),
                std::ffi::OsStr::new("--output"),
                destination.as_os_str(),
            ]
            .map(std::ffi::OsString::from),
        )
        .unwrap();
        let target = mountpoint.clone();
        let (send, receive) = std::sync::mpsc::channel();
        let started = std::time::Instant::now();
        std::thread::spawn(move || {
            let reasons = std::cell::RefCell::new(Vec::new());
            let exit =
                crate::support_bundle::invoke_live_fixture(&args, &target, owner, |reason| {
                    reasons.borrow_mut().push(reason.to_owned());
                });
            let _ = send.send((exit, reasons.into_inner()));
        });
        (
            receive.recv_timeout(std::time::Duration::from_millis(2_500)),
            started.elapsed() <= std::time::Duration::from_millis(2_500),
        )
    };
    let published = run(&output);
    let refused = run(&mountpoint.join("nested.gsb"));
    drop(service);
    session.unmount().unwrap();
    let bytes = std::fs::read(&output).unwrap();
    assert_eq!(
        (
            published,
            refused,
            granary_core::support::BundleArchive::decode(&bytes).is_ok(),
        ),
        (
            (Ok((std::process::ExitCode::SUCCESS, Vec::new())), true),
            (
                Ok((
                    std::process::ExitCode::FAILURE,
                    vec!["output inside mounted namespace".to_owned()],
                )),
                true,
            ),
            true,
        ),
        "requester entered the non-empty unserved FUSE root or output path, or missed its bound"
    );
}

/// A forced mount must still report its cache identity and serve a live archive.
#[test]
fn daemon_linux_support_bundle_verb_publishes_live_archive() {
    if !require_root("daemon_linux_support_bundle_verb_publishes_live_archive") {
        return;
    }
    let scratch = crate::tests::ScratchDir::new();
    let mountpoint = scratch.0.join("mnt");
    std::fs::create_dir_all(mountpoint.join("occupant")).unwrap();
    let cache = scratch.0.join("cache");
    let forced = parse_mount(&mount_argv_at(&mountpoint, &["--trust-server", "--force"])).unwrap();
    assert!(forced.force);
    mount_preflight(
        &mountpoint,
        forced.force,
        || Some(Cow::Borrowed(cache.as_path())),
        None,
        MountpointPreflight::Resolve,
    )
    .unwrap();
    let output_parent = scratch.0.join("output");
    let linked_parent = scratch.0.join("linked-parent");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&output_parent)
        .unwrap();
    std::os::unix::fs::symlink(&scratch.0, &linked_parent).unwrap();
    let daemon = Daemon::start_with_support(
        committed(),
        false,
        std::time::Duration::ZERO,
        Some(scratch),
        true,
    );
    let expected = granary_client::managed_path(&cache).unwrap();
    let started = std::time::Instant::now();
    assert_support_cache_root(&daemon, &expected);
    assert!(started.elapsed() <= std::time::Duration::from_millis(2_500));
    let mut trailing = daemon.mountpoint.clone().into_os_string();
    trailing.push("/");
    let targets = [
        daemon.mountpoint.clone(),
        relative_from_current(&daemon.mountpoint),
        PathBuf::from(trailing),
        linked_parent.join("mnt"),
    ];
    let mut cases = 0;
    for (index, target) in targets.into_iter().enumerate() {
        let output = output_parent.join(format!("live-{index}.gsb"));
        let args = crate::support_bundle::parse(
            &[
                target.as_os_str(),
                std::ffi::OsStr::new("--output"),
                output.as_os_str(),
            ]
            .map(std::ffi::OsString::from),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let exit = crate::support_bundle::invoke(&args);
        let bytes = std::fs::read(&output).unwrap();
        assert_eq!(
            (
                exit,
                granary_core::support::BundleArchive::decode(&bytes).is_ok(),
                started.elapsed() <= std::time::Duration::from_millis(2_500),
            ),
            (std::process::ExitCode::SUCCESS, true, true),
            "live target spelling {target:?} did not reach the healthy producer"
        );
        cases += 1;
    }
    assert_eq!(cases, 4);
    daemon.signal();
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

#[test]
fn daemon_linux_support_bundle_verb_refuses_output_inside_live_mount() {
    if !require_root("daemon_linux_support_bundle_verb_refuses_output_inside_live_mount") {
        return;
    }
    let daemon =
        Daemon::start_with_support(committed(), false, std::time::Duration::ZERO, None, true);
    let output = daemon.mountpoint.join("refused.gsb");
    let args = crate::support_bundle::parse(
        &[
            daemon.mountpoint.as_os_str(),
            std::ffi::OsStr::new("--output"),
            output.as_os_str(),
        ]
        .map(std::ffi::OsString::from),
    )
    .unwrap();
    let reasons = std::cell::RefCell::new(Vec::new());
    let exit = crate::support_bundle::invoke_live_fixture(
        &args,
        &daemon.mountpoint,
        crate::admission::process_credentials().euid,
        |reason| reasons.borrow_mut().push(reason.to_owned()),
    );
    assert_eq!(
        (exit, reasons.into_inner()),
        (
            std::process::ExitCode::FAILURE,
            vec!["output inside mounted namespace".to_owned()],
        ),
        "live verb did not refuse its mounted namespace before publication"
    );
    daemon.signal();
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

#[test]
fn daemon_linux_support_daemon_reports_the_production_unmount_transition_as_absent() {
    if !require_root(
        "daemon_linux_support_daemon_reports_the_production_unmount_transition_as_absent",
    ) {
        return;
    }
    let daemon = Daemon::start_with_support(
        committed(),
        false,
        std::time::Duration::from_secs(2),
        None,
        true,
    );
    let (owner, socket) = daemon.support_endpoint();
    daemon.signal();
    let started = std::time::Instant::now();
    while daemon.listed() {
        assert!(
            started.elapsed() <= std::time::Duration::from_millis(500),
            "production unmount did not begin within its bound"
        );
        pause(std::time::Duration::from_millis(5));
    }
    // The kernel removes the mount before the daemon can verify and publish its absence.
    let bound = std::time::Duration::from_secs(2);
    let started = std::time::Instant::now();
    let deadline = started + bound;
    let absent_with_bundle = Some((Some(SupportMountState::Absent), true));
    let mut last_reply = None;
    let mut last_error = None;
    while std::time::Instant::now() < deadline {
        match Daemon::try_support_reply_at(owner, &socket, deadline) {
            Ok((header, bundle)) => {
                let mount = match header {
                    granary_core::support_trigger::Header::Layout(layout) => Some(layout.mount),
                    granary_core::support_trigger::Header::Unavailable => None,
                };
                last_reply = Some((mount, bundle.is_some()));
                last_error = None;
            }
            Err(error) => last_error = Some(error),
        }
        if last_reply == absent_with_bundle {
            break;
        }
        pause(
            std::time::Duration::from_millis(5)
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
        );
    }
    let elapsed = started.elapsed();
    assert!(
        last_reply == absent_with_bundle,
        "production unmount did not publish absent state with collectable members within {bound:?} \
         (elapsed {elapsed:?}), last reply (mount state, bundle present): {last_reply:?}, \
         last request error: {last_error:?}"
    );
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

struct UserRuntime {
    path: PathBuf,
    user_created: bool,
    control_created: bool,
}
impl UserRuntime {
    fn new(uid: u32) -> Self {
        let path = PathBuf::from(format!("/run/user/{uid}"));
        let user_created = match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(error) => panic!("runtime fixture {}: {error}", path.display()),
        };
        let mut runtime = Self {
            path,
            user_created,
            control_created: false,
        };
        if user_created {
            std::fs::set_permissions(&runtime.path, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::os::unix::fs::chown(&runtime.path, Some(uid), Some(uid)).unwrap();
        }
        let meta = std::fs::symlink_metadata(&runtime.path).unwrap();
        assert_eq!(
            (meta.is_dir(), meta.uid(), meta.mode() & 0o7777),
            (true, uid, 0o700)
        );
        runtime.control_created = !runtime.path.join("granary-umount").try_exists().unwrap();
        runtime
    }
}
impl Drop for UserRuntime {
    fn drop(&mut self) {
        if self.control_created {
            let _ = std::fs::remove_dir(self.path.join("granary-umount"));
        }
        if self.user_created {
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

struct MountedChild {
    child: Option<OwnedChild>,
    target: PathBuf,
}
impl Drop for MountedChild {
    fn drop(&mut self) {
        drop(self.child.take());
        let _ = granary_fuse::detach_unmount(&self.target);
    }
}

fn owner_child(mode: &str, directory: &Path, uid: u32) -> OwnedChild {
    OwnedChild(
        owner_command(test_command(), mode, directory, uid)
            .spawn()
            .unwrap(),
    )
}

/// [`owner_child`] from `command`, before it is started.
fn owner_command(
    mut command: std::process::Command,
    mode: &str,
    directory: &Path,
    uid: u32,
) -> std::process::Command {
    command
        .args([
            "--exact",
            "attach::tests::daemon_linux::control_owner_child",
            "--nocapture",
        ])
        .env("GRANARY_CONTROL_OWNER_MODE", mode)
        .env("GRANARY_CONTROL_OWNER_DIR", directory)
        .uid(uid)
        .gid(uid);
    command
}

fn wait_owner_ready(child: &mut OwnedChild, marker: &Path) {
    for _ in 0..3000 {
        if marker.try_exists().unwrap() {
            return;
        }
        let status = child.0.try_wait().unwrap();
        // A short-lived child can write its marker after the first look.
        assert!(
            status.is_none() || marker.try_exists().unwrap(),
            "owned daemon exited before readiness: {status:?}"
        );
        pause(std::time::Duration::from_millis(10));
    }
    panic!("owned daemon did not publish readiness within 30 s");
}

fn control_fixture_path(target: &Path, mount: mount_table::ControlMount, suffix: &str) -> PathBuf {
    let namespace = (mount.key.namespace_dev, mount.key.namespace_ino);
    control_file(target, mount.owner, namespace, suffix)
}

fn control_file(target: &Path, owner: u32, namespace: (u64, u64), suffix: &str) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    let directory = if owner == 0 {
        PathBuf::from("/run/granary-umount")
    } else {
        PathBuf::from(format!("/run/user/{owner}/granary-umount"))
    };
    let mut bytes = b"granary-umount-path-v1\0".to_vec();
    bytes.extend(namespace.0.to_be_bytes());
    bytes.extend(namespace.1.to_be_bytes());
    bytes.extend(target.as_os_str().as_bytes());
    directory.join(format!(
        "{}.{suffix}",
        granary_core::hash::GrainId::of(&bytes).digest_hex()
    ))
}

#[test]
fn control_owner_child() {
    let Some(mode) = std::env::var_os("GRANARY_CONTROL_OWNER_MODE") else {
        return;
    };
    let directory = PathBuf::from(std::env::var_os("GRANARY_CONTROL_OWNER_DIR").unwrap());
    if mode == "command" {
        assert_eq!(
            cmd_umount(&directory.join("mnt"), &mut Vec::new()),
            std::process::ExitCode::SUCCESS
        );
        return;
    }
    if let Some(mode) = mode.to_str().and_then(|mode| mode.strip_prefix("signals-")) {
        signals_child(mode, &directory);
        return;
    }
    assert!(
        mode == "root" || mode == "owner" || mode == "busy",
        "fixture mode={mode:?}"
    );
    let daemon = Daemon::start(
        committed(),
        false,
        std::time::Duration::ZERO,
        Some(crate::tests::ScratchDir(directory.clone())),
    );
    std::fs::write(directory.join("ready"), b"ready").unwrap();
    let expected = if mode == "busy" {
        (MountOutcome::CacheCloseFailed, 1)
    } else if mode == "owner" {
        (MountOutcome::Clean, 1)
    } else {
        (MountOutcome::RuntimeFailure, 0)
    };
    assert_eq!((daemon.exited(), daemon.stop_begins()), expected);
}

/// The child of the rows with real signals: the production producer is armed
/// by the serving body itself, before it mounts.
fn signals_child(mode: &str, directory: &Path) {
    if mode != "unwatched" {
        stop_signals::watch().unwrap();
    }
    let daemon = Daemon::start_with_signals(directory, mode);
    if matches!(mode, "unwatched" | "unbound" | "unbound-held-close") {
        assert_eq!(daemon.exited(), MountOutcome::RuntimeFailure);
        assert_eq!(daemon.stop_begins(), 0);
        assert_eq!(
            daemon.start_reports.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected),
            "a failed attachment ran the start callback"
        );
        return;
    }
    if mode != "early" {
        daemon.wait_mounted();
        // The mount is listed before the call that makes it has returned. An
        // answer comes from the session's own thread, so that call is over.
        assert!(daemon.mountpoint.try_exists().unwrap());
        if mode == "writable" {
            assert_eq!(
                daemon.start_reports.recv_timeout(HANG),
                Ok(true),
                "the start callback must run with the mount attached"
            );
        }
        std::fs::write(directory.join("ready"), b"ready").unwrap();
    }
    if mode == "broken" {
        let marker = directory.join("waits");
        std::thread::spawn(move || {
            while !stop_signals::waits_for_helper() {
                pause(std::time::Duration::from_millis(5));
            }
            std::fs::write(marker, b"waits").unwrap();
        });
    }
    // A SIGINT or SIGTERM that came during the unmount ends the wait for the
    // cache close. A SIGHUP does not.
    let outcome = if matches!(mode, "cut" | "broken") {
        MountOutcome::CacheCloseFailed
    } else {
        MountOutcome::Clean
    };
    assert_eq!(
        (daemon.exited(), daemon.stop_begins()),
        (
            outcome,
            usize::from(!matches!(mode, "read-only" | "broken"))
        )
    );
}

/// Kernel ownership and peer credentials are real; the engine report is a fake.
#[test]
fn daemon_linux_control_owner_credentials() {
    if !require_root("daemon_linux_control_owner_credentials") {
        return;
    }
    let mut nonce = [0; 16];
    granary_core::secure_random::SecureRandom::fill(
        &mut granary_net::secure_random::OsSecureRandom::new(),
        &mut nonce,
    )
    .unwrap();
    let path = PathBuf::from(format!(
        "/run/granary-owner-{:032x}",
        u128::from_be_bytes(nonce)
    ));
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&path)
        .unwrap();
    let scratch = crate::tests::ScratchDir(path);
    std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _runtime = UserRuntime::new(65534);
    let mut cases = 0;
    for mode in ["root", "owner"] {
        let directory = scratch.0.join(mode);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        std::os::unix::fs::chown(&directory, Some(65534), Some(65534)).unwrap();
        let mut daemon = MountedChild {
            child: Some(owner_child(mode, &directory, 65534)),
            target: directory.join("mnt"),
        };
        wait_owner_ready(daemon.child.as_mut().unwrap(), &directory.join("ready"));
        let rows = mount_table::control_mounts(&daemon.target).unwrap();
        let [mount] = rows.as_slice() else {
            panic!("fixture mount rows={rows:?}");
        };
        assert_eq!(mount.owner, 65534);
        let lock = control_fixture_path(&daemon.target, *mount, "lock");
        if mode == "root" {
            assert_eq!(cmd_umount_linux(&daemon.target, 0), MountOutcome::Clean);
        } else {
            let status = owner_child("command", &directory, 65534).wait();
            assert!(status.success(), "owner command exit={status:?}");
        }
        let status = daemon.child.as_mut().unwrap().wait();
        assert!(status.success(), "owned daemon exit={status:?}");
        assert!(
            mount_table::control_mounts(&daemon.target)
                .unwrap()
                .is_empty()
        );
        let meta = std::fs::symlink_metadata(&lock).unwrap();
        assert_eq!(
            (
                meta.is_file(),
                meta.uid(),
                meta.mode() & 0o7777,
                meta.nlink()
            ),
            (true, 65534, 0o600, 1)
        );
        std::fs::remove_file(lock).unwrap();
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// Each stop signal to the process, also with an error output whose reader is
/// gone, asks the engine to stop once and removes the kernel mount; a read-only
/// mount has no engine to ask. The signals and the kernel mount are real. The
/// kernel mount is read-only in every row, the engine is a fake and there is no
/// terminal. The child itself asserts the one
/// shutdown request and the clean outcome.
#[test]
fn daemon_linux_real_signals_stop_the_engine_and_unmount() {
    if !require_root("daemon_linux_real_signals_stop_the_engine_and_unmount") {
        return;
    }
    let mut cases = 0;
    for (mode, signal, closed) in [
        ("signals-writable", "TERM", false),
        ("signals-writable", "INT", false),
        ("signals-writable", "HUP", false),
        ("signals-writable", "HUP", true),
        ("signals-read-only", "HUP", false),
    ] {
        let scratch = crate::tests::ScratchDir::new();
        let directory = scratch.0.join("daemon");
        std::fs::create_dir(&directory).unwrap();
        let files = ControlFiles::new(&directory.join("mnt"), 0);
        let mut command = owner_command(
            signal_state_command(["SIGHUP", "default", "blocked", "none"]),
            mode,
            &directory,
            0,
        );
        if closed {
            command
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped());
        }
        let mut child = OwnedChild(command.spawn().unwrap());
        drop(child.0.stderr.take());
        let mut daemon = MountedChild {
            child: Some(child),
            target: directory.join("mnt"),
        };
        let child = daemon.child.as_mut().unwrap();
        wait_owner_ready(child, &directory.join("ready"));
        assert!(
            !mount_table::control_mounts(&directory.join("mnt"))
                .unwrap()
                .is_empty()
        );
        send_signal(signal, child.0.id());
        let status = child.wait();
        assert!(
            status.success(),
            "{mode} {signal}, closed={closed}: {status}"
        );
        assert!(files.0[0].exists(), "the daemon's lock has another name");
        assert!(
            mount_table::control_mounts(&daemon.target)
                .unwrap()
                .is_empty()
        );
        cases += 1;
    }
    assert_eq!(cases, 5);
}

/// The lock, the socket and the record that the daemon behind `target` keeps
/// for `gran umount`, and the lock of its support service. They are removed at
/// the end of a row, which must be after the daemon's: declare a variable before
/// the daemon's, a field after it.
struct ControlFiles([PathBuf; 3], PathBuf);

impl ControlFiles {
    /// `target` is the resolved path, from which the daemon derives the names.
    /// The directory can hold the files of other mounts.
    fn new(target: &Path, owner: u32) -> Self {
        Self::in_namespace(target, owner, mount_table::mount_namespace().unwrap())
    }

    fn in_namespace(target: &Path, owner: u32, namespace: (u64, u64)) -> Self {
        Self(
            ["lock", "sock", "mount"].map(|suffix| control_file(target, owner, namespace, suffix)),
            control::support_fixture_path(owner, namespace, target).with_extension("lock"),
        )
    }
}

impl Drop for ControlFiles {
    fn drop(&mut self) {
        for file in self.0.iter().chain([&self.1]) {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// Creates the file named in the environment and waits for one more beside it,
/// so that a test can act on a daemon that has made its mount and has not saved
/// the record yet.
pub(in crate::attach) fn before_mount_record() {
    wait_at_startup_barrier(RECORD_BARRIER);
}

/// Parks the test daemon at a startup boundary until the parent releases it.
pub(in crate::attach) fn wait_at_startup_barrier(variable: &str) -> bool {
    let Some(reached) = std::env::var_os(variable).map(PathBuf::from) else {
        return false;
    };
    std::fs::write(&reached, b"").unwrap();
    while !reached.with_extension("go").try_exists().unwrap() {
        pause(std::time::Duration::from_millis(5));
    }
    true
}

/// Marks the attachment barrier after the stop reaches the coordinator's queue.
pub(in crate::attach) fn note_startup_stop_queued() {
    if let Some(barrier) = std::env::var_os("GRANARY_TEST_STARTUP_ATTACHMENT") {
        std::fs::write(Path::new(&barrier).with_extension("stop"), b"").unwrap();
    }
}

/// Mounts something at the path that the environment names, so that a mount
/// can appear between the checks and the attachment.
pub(in crate::attach) fn before_last_look() {
    wait_at_startup_barrier("GRANARY_TEST_STARTUP_LAST_LOOK");
    if let Some(target) = std::env::var_os(LATE_MOUNT) {
        mount_tmpfs("other", Path::new(&target));
    }
}
const LATE_MOUNT: &str = "GRANARY_TEST_LATE_MOUNT";

const RECORD_BARRIER: &str = "GRANARY_TEST_RECORD_BARRIER";

/// Runs `then` when the file that the environment names appears. Never, if it
/// names none.
pub(in crate::attach) fn on_control_break(then: impl FnOnce() + Send + 'static) {
    if let Some(breaks) = std::env::var_os(CONTROL_BREAKS).map(PathBuf::from) {
        std::thread::spawn(move || {
            while !breaks.try_exists().unwrap() {
                pause(std::time::Duration::from_millis(5));
            }
            then();
        });
    }
}
const CONTROL_BREAKS: &str = "GRANARY_TEST_CONTROL_BREAKS";

/// In place of `fusermount3`: runs the real one and passes its descriptor on.
/// It writes down which stop signals are blocked in it. At `$HELPER_STEP` it
/// does what `$HELPER_DOES` says. `hang` waits for the file `$HELPER_LOG.go`
/// before the real helper runs. With a file `$HELPER_LOG.stop` it ends without
/// running it. It holds a lock on `$HELPER_LOG.runs` until it ends. A signal's
/// name sends that signal twice to the whole process group, as a terminal can:
/// for the mount when the kernel mount exists, but the daemon does not have its
/// descriptor yet, and for the unmount before the real helper runs. After each
/// one it waits until the daemon has acted on it, so the two never count as
/// one, and both come before the helper's work is done. Not a shell script: a
/// shell can clear the signal mask that it inherits.
const HELPER: &str = r#"#!/usr/bin/env -S python3 -I
import fcntl, os, signal, socket, subprocess, sys, time

# Python replaces the default action of this one.
signal.signal(signal.SIGINT, signal.SIG_DFL)
step = "unmount" if "-u" in sys.argv else "mount"
does = os.environ["HELPER_DOES"] if step == os.environ["HELPER_STEP"] else ""
prefix = os.environ["HELPER_LOG"]
runs = open(f"{prefix}.runs")
fcntl.flock(runs, fcntl.LOCK_SH)
blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
with open(f"{prefix}.{step}", "a") as log:
    print(*(int(stop in blocked) for stop in (1, 2, 15)), file=log)

# The thread that takes the signals shows them as open while it waits. If none
# is pending then, it has acted on every one that was sent before.
def acted(task):
    try:
        with open(f"/proc/{os.getppid()}/task/{task}/status") as status:
            fields = dict(line.split(":", 1) for line in status)
    except OSError:
        return False
    held = int(fields["ShdPnd"], 16) | int(fields["SigBlk"], 16)
    stops = sum(1 << (stop - 1) for stop in (1, 2, 15))
    return fields["Name"].strip() == "stop-signals" and not held & stops

def interrupt():
    for _ in range(2 if does.startswith("SIG") else 0):
        os.killpg(0, signal.Signals[does])
        while not any(map(acted, os.listdir(f"/proc/{os.getppid()}/task"))):
            if os.path.exists(f"{prefix}.stop"):
                sys.exit(1)
            time.sleep(0.01)

if does == "hang":
    open(f"{prefix}.hangs", "w").close()
    while not any(os.path.exists(f"{prefix}.{end}") for end in ("go", "stop")):
        time.sleep(0.01)
if os.path.exists(f"{prefix}.stop"):
    sys.exit(1)
real = ["fusermount3", *sys.argv[1:]]
if step == "unmount":
    interrupt()
    sys.exit(subprocess.run(real).returncode)
outer = socket.socket(fileno=int(os.environ["_FUSE_COMMFD"]))
ours, theirs = socket.socketpair()
child = subprocess.Popen(real, pass_fds=[theirs.fileno()],
                         env={**os.environ, "_FUSE_COMMFD": str(theirs.fileno())})
theirs.close()
data, descriptors, _, _ = socket.recv_fds(ours, 16, 1)
code = child.wait()
interrupt()
if descriptors:
    socket.send_fds(outer, [data], descriptors)
sys.exit(code)
"#;

/// An unprivileged daemon in a process group of its own, whose mount helpers
/// are [`HELPER`].
struct HelperRow {
    // First, so that the daemon and its mount end before their files go.
    child: MountedChild,
    files: ControlFiles,
    _runtime: UserRuntime,
    scratch: crate::tests::ScratchDir,
}

impl HelperRow {
    const UID: u32 = 65534;

    /// The helper `does` something at `step`; `timeout` is how many seconds the
    /// daemon waits for one before a signal ends it.
    fn start(mode: &str, step: &str, does: &str, timeout: Option<u64>) -> Self {
        let scratch = crate::tests::ScratchDir::new();
        let directory = scratch.0.join("daemon");
        std::fs::create_dir(&directory).unwrap();
        for path in [&scratch.0, &directory] {
            std::os::unix::fs::chown(path, Some(Self::UID), Some(Self::UID)).unwrap();
        }
        std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o755)).unwrap();
        let helper = scratch.0.join("helper");
        std::fs::write(&helper, HELPER).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let runs = scratch.0.join("helper.runs");
        std::fs::write(&runs, b"").unwrap();
        std::fs::set_permissions(&runs, std::fs::Permissions::from_mode(0o644)).unwrap();
        let runtime = UserRuntime::new(Self::UID);
        let mut command = owner_command(
            signal_state_command(["SIGHUP", "default", "blocked", "none"]),
            mode,
            &directory,
            Self::UID,
        );
        command
            .env("FUSERMOUNT_PATH", &helper)
            .env("HELPER_LOG", &helper)
            .env("HELPER_STEP", step)
            .env("HELPER_DOES", does)
            .process_group(0);
        if let Some(timeout) = timeout {
            command.env("HELPER_TIMEOUT", timeout.to_string());
        }
        let target = directory.join("mnt");
        Self {
            files: ControlFiles::new(&target, Self::UID),
            child: MountedChild {
                child: Some(OwnedChild(command.spawn().unwrap())),
                target,
            },
            scratch,
            _runtime: runtime,
        }
    }

    /// Which of SIGHUP, SIGINT and SIGTERM were blocked in each helper run at
    /// `step`.
    fn blocked(&self, step: &str) -> Vec<String> {
        std::fs::read_to_string(self.scratch.0.join(format!("helper.{step}")))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Wait for the file `name` of this row, then send `signal` to the daemon.
    fn signal_at(&mut self, name: &str, signal: &str) {
        let child = self.child.child.as_mut().unwrap();
        wait_owner_ready(child, &self.scratch.0.join(name));
        send_signal(signal, child.0.id());
    }

    /// Wait until the daemon has acted on every stop signal sent to it, and
    /// check that none has ended it.
    fn assert_waits_on(&mut self, row: &str) {
        let child = self.child.child.as_mut().unwrap();
        let tasks = format!("/proc/{}/task", child.0.id());
        let stops = [libc::SIGHUP, libc::SIGINT, libc::SIGTERM];
        // As in `HELPER`: open and not pending in the thread that takes them.
        let acted = |task: std::io::Result<std::fs::DirEntry>| {
            let path = task.ok()?.path().join("status");
            let status = stop_signals::read_status(path.to_str()?).ok()?;
            let held = stop_signals::mask_of(&status, "ShdPnd:").ok()?
                | stop_signals::mask_of(&status, "SigBlk:").ok()?;
            Some(
                status.starts_with("Name:\tstop-signals\n")
                    && !stops
                        .iter()
                        .any(|&signal| stop_signals::holds(held, signal)),
            )
        };
        for _ in 0..3000 {
            let ended = child.0.try_wait().unwrap();
            assert!(ended.is_none(), "{row}: a signal ended it: {ended:?}");
            if std::fs::read_dir(&tasks)
                .is_ok_and(|mut tasks| tasks.any(|task| acted(task) == Some(true)))
            {
                return;
            }
            pause(std::time::Duration::from_millis(10));
        }
        panic!("{row}: the daemon did not act on its signals within 30 s");
    }

    fn end(&mut self) -> std::process::ExitStatus {
        self.child.child.as_mut().unwrap().wait()
    }

    fn mounted(&self) -> bool {
        !mount_table::control_mounts(&self.child.target)
            .unwrap()
            .is_empty()
    }
}

impl Drop for HelperRow {
    fn drop(&mut self) {
        // A helper that hangs outlives its daemon. None may mount after the
        // unmount below, or look for its files after they are gone.
        let _ = std::fs::write(self.scratch.0.join("helper.stop"), b"");
        drop(self.child.child.take());
        let poll = std::time::Duration::from_millis(10);
        let ended = std::fs::File::open(self.scratch.0.join("helper.runs")).is_ok_and(|runs| {
            (0..HANG.as_millis() / poll.as_millis()).any(|_| {
                let ended = runs.try_lock().is_ok();
                if !ended {
                    pause(poll);
                }
                ended
            })
        });
        let _ = granary_fuse::detach_unmount(&self.child.target);
        let removed = std::fs::remove_dir_all(&self.scratch.0);
        // A second panic would hide the first.
        if !std::thread::panicking() {
            assert!(ended, "a mount helper of {:?} did not end", self.scratch.0);
            removed.unwrap();
        }
    }
}

/// A stop signal to the whole process group, twice, while an unprivileged
/// daemon's helper mounts or unmounts: the helper still does its work, and no
/// mount stays behind. The rows where the helper sends nothing are the control.
#[test]
fn daemon_linux_group_signals_spare_the_mount_helpers() {
    if !require_root("daemon_linux_group_signals_spare_the_mount_helpers") {
        return;
    }
    let mut rows = 0;
    for signal in ["SIGHUP", "SIGINT", "SIGTERM"] {
        let unmounting = if signal == "SIGHUP" {
            "signals-writable"
        } else {
            "signals-cut"
        };
        for (mode, step) in [
            ("signals-writable", "none"),
            ("signals-early", "mount"),
            (unmounting, "unmount"),
        ] {
            // No row waits for this timeout.
            let mut row = HelperRow::start(mode, step, signal, Some(3600));
            if step != "mount" {
                row.signal_at("daemon/ready", &signal[3..]);
            }
            let status = row.end();
            assert!(status.success(), "{signal} {step}: {status}");
            let all = || vec!["1 1 1".to_owned()];
            assert_eq!(
                (row.blocked("mount"), row.blocked("unmount"), row.mounted()),
                (all(), all(), false),
                "{signal} {step}: (blocked in each mount helper, in each unmount helper, mounted)"
            );
            assert!(
                row.files.0[0].exists(),
                "the daemon's lock has another name"
            );
            rows += 1;
        }
    }
    assert_eq!(rows, 9);
}

/// A helper that hangs keeps the daemon until the timeout: an earlier signal
/// waits, and when the helper goes on the daemon removes the mount and stops,
/// without the wait for the cache close if the signal was a second one. A later
/// SIGINT or SIGTERM ends the daemon, and a SIGHUP still waits. The helper of
/// `early-return` unmounts because a step after the mount failed. If the helper
/// hangs in an unmount, the kernel mount then stays listed.
#[test]
fn daemon_linux_a_late_signal_ends_a_wait_for_a_hanging_helper() {
    if !require_root("daemon_linux_a_late_signal_ends_a_wait_for_a_hanging_helper") {
        return;
    }
    let mut rows = 0;
    for step in ["mount", "unmount", "early-return"] {
        for (timeout, signal, ended) in [
            (3600, "INT", None),
            (0, "HUP", None),
            (0, "INT", Some(libc::SIGINT)),
            (0, "TERM", Some(libc::SIGTERM)),
        ] {
            let mode = match (step, signal) {
                ("mount", _) => "signals-early",
                ("early-return", _) => "signals-unbound",
                (_, "HUP") => "signals-writable",
                _ => "signals-cut",
            };
            let at = if step == "mount" { step } else { "unmount" };
            let mut row = HelperRow::start(mode, at, "hang", Some(timeout));
            if step == "unmount" {
                row.signal_at("daemon/ready", "TERM");
            }
            row.signal_at("helper.hangs", signal);
            if ended.is_none() {
                row.assert_waits_on(&format!("{step} {signal}"));
                std::fs::write(row.scratch.0.join("helper.go"), b"").unwrap();
            }
            let status = row.end();
            assert_eq!(
                (status.success(), status.signal(), row.mounted()),
                (ended.is_none(), ended, ended.is_some() && step != "mount"),
                "{step} {signal}, timeout {timeout}: (success, signal, mounted)"
            );
            rows += 1;
        }
    }
    assert_eq!(rows, 12);
}

/// A failed bind unmounts before a held cache close. With a zero helper
/// timeout, SIGTERM would end the daemon if the helper wait covered the close.
#[test]
fn daemon_linux_failed_start_unmounts_before_a_held_cache_close() {
    if !require_root("daemon_linux_failed_start_unmounts_before_a_held_cache_close") {
        return;
    }
    let mut row = HelperRow::start("signals-unbound-held-close", "none", "", Some(0));
    row.signal_at("daemon/closing", "TERM");
    row.assert_waits_on("cache close after failed start");
    assert_eq!(row.blocked("unmount"), ["1 1 1"]);
    assert!(!row.mounted(), "the cache close began before unmount");
    std::fs::write(row.scratch.0.join("daemon/close.go"), b"").unwrap();
    let status = row.end();
    assert!(status.success(), "{status}");
}

/// The session's own thread can wait for a helper that hangs too: after an
/// external unmount, and after its connection broke while the mount stays. One
/// signal does not end the daemon then, and a later one does: at once in the
/// first case, where the main thread still reads its signals, and after the
/// timeout in the second, where it waits for the same mount. The daemon is
/// read-only, so no shutdown of an engine takes the second signal.
#[test]
fn daemon_linux_signals_end_a_wait_for_the_sessions_own_helper() {
    if !require_root("daemon_linux_signals_end_a_wait_for_the_sessions_own_helper") {
        return;
    }
    let mut rows = 0;
    for (broken, timeout, ended) in [
        (false, 3600, true),
        (false, 0, true),
        (true, 3600, false),
        (true, 0, true),
    ] {
        let mut row = HelperRow::start("signals-broken", "unmount", "hang", Some(timeout));
        let child = row.child.child.as_mut().unwrap();
        wait_owner_ready(child, &row.scratch.0.join("daemon/ready"));
        if broken {
            let mounts = mount_table::control_mounts(&row.child.target).unwrap();
            let connection = mounts.first().unwrap().key.fuse_minor;
            std::fs::write(format!("/sys/fs/fuse/connections/{connection}/abort"), b"1").unwrap();
        } else {
            granary_fuse::detach_unmount(&row.child.target).unwrap();
        }
        row.signal_at("helper.hangs", "TERM");
        let name = format!("broken={broken}, timeout {timeout}");
        row.assert_waits_on(&name);
        if broken {
            let child = row.child.child.as_mut().unwrap();
            wait_owner_ready(child, &row.scratch.0.join("daemon/waits"));
        } else {
            // Nothing shows that the main thread goes on waiting. This gives a
            // daemon that ends on one signal the time to do so.
            pause(std::time::Duration::from_millis(200));
            row.assert_waits_on(&name);
        }
        send_signal("TERM", row.child.child.as_ref().unwrap().0.id());
        if !ended {
            row.assert_waits_on(&name);
            std::fs::write(row.scratch.0.join("helper.go"), b"").unwrap();
        }
        let status = row.end();
        let by_signal = (broken && ended).then_some(libc::SIGTERM);
        assert_eq!(
            (status.success(), status.signal(), row.mounted()),
            (by_signal.is_none(), by_signal, by_signal.is_some()),
            "broken={broken}, timeout {timeout}: (success, signal, mounted)"
        );
        rows += 1;
    }
    assert_eq!(rows, 4);
}

/// If the stop signals cannot be taken over, the serving body refuses before
/// it creates a kernel mount: no mount helper ever runs.
#[test]
fn daemon_linux_refused_signals_never_mount() {
    if !require_root("daemon_linux_refused_signals_never_mount") {
        return;
    }
    let mut row = HelperRow::start("signals-unwatched", "none", "", None);
    let status = row.end();
    assert!(status.success(), "{status}");
    assert_eq!(
        (row.blocked("mount"), row.blocked("unmount"), row.mounted()),
        (vec![], vec![], false)
    );
}

/// The process exit and held descriptor are real; the committed report is a fake.
#[test]
fn daemon_linux_control_busy_descriptor_delivery() {
    use std::os::fd::AsRawFd as _;
    if !require_root("daemon_linux_control_busy_descriptor_delivery") {
        return;
    }
    let scratch = crate::tests::ScratchDir::new();
    let directory = scratch.0.join("daemon");
    std::fs::create_dir(&directory).unwrap();
    let mut daemon = MountedChild {
        child: Some(owner_child("busy", &directory, 0)),
        target: directory.join("mnt"),
    };
    wait_owner_ready(daemon.child.as_mut().unwrap(), &directory.join("ready"));
    let holder = std::fs::File::open(&daemon.target).unwrap();
    assert_eq!(
        cmd_umount_linux(&daemon.target, 0),
        MountOutcome::CacheCloseFailed
    );
    let status = daemon.child.as_mut().unwrap().wait();
    assert!(status.success(), "owned daemon exit={status:?}");
    assert!(
        mount_table::control_mounts(&daemon.target)
            .unwrap()
            .is_empty()
    );
    let alias = PathBuf::from(format!("/proc/self/fd/{}", holder.as_raw_fd()));
    let read =
        std::fs::read_dir(alias).and_then(|mut entries| entries.next().transpose().map(|_| ()));
    assert_eq!(read.unwrap_err().raw_os_error(), Some(107));
}

/// Everything the shared serving body needs for one backend.
struct DaemonSetup<B, K> {
    backend: B,
    snapshot: granary_vfs::Snapshot,
    writability: granary_fuse::MountWritability,
    config: fuser::Config,
    wire: MountWireSnapshot,
    bind: Option<BindView<B>>,
    /// `None` for a read-only daemon, which has no engine.
    stop: Option<std::sync::Arc<dyn DaemonStop>>,
    reads: Option<DaemonReads>,
    store: PathBuf,
    mode: granary_core::mount_control::Mode,
    facts: Option<granary_client::MountFacts>,
    keepalive: K,
    /// Receives the settled outcome on the daemon thread, after its fixture cleanup.
    finish: fn(MountOutcome) -> MountOutcome,
}

/// A FUSE worker, by its place in the order `run` joins them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PanicsOn {
    First,
    Later,
}

impl PanicsOn {
    /// Classifies a worker by the name fuser assigns before running requests.
    fn from_worker_name(name: &str) -> Option<Self> {
        match name {
            "fuser-0" => Some(Self::First),
            "fuser-1" | "fuser-2" | "fuser-3" => Some(Self::Later),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReadNotice {
    Panicking(String),
    Waiting,
    Stopped,
    StopMissing,
}

/// Drives a deliberate worker panic or waits for the daemon's read stop.
#[derive(Debug)]
pub(super) struct ReadProbe {
    panics_on: Option<PanicsOn>,
    notices: std::sync::mpsc::Sender<ReadNotice>,
    stop: tokio::sync::watch::Receiver<bool>,
    runtime: tokio::runtime::Runtime,
    held_reply: Option<Arc<HeldPoolRead>>,
    held_read: Option<std::sync::mpsc::Sender<()>>,
}

impl ReadProbe {
    /// Reports whether a daemon stop arrived within the fixture deadline.
    fn wait_for_stop(&self) -> bool {
        let mut stop = self.stop.clone();
        let stopped = self.runtime.block_on(async {
            tokio::time::timeout(HANG, stop.wait_for(|stopped| *stopped))
                .await
                .is_ok_and(|result| result.is_ok())
        });
        if !stopped {
            let _ = self.notices.send(ReadNotice::StopMissing);
        }
        stopped
    }

    /// Records the chosen worker immediately before its intentional panic.
    pub(super) fn fetch(&self) -> Result<Vec<u8>, granary_vfs::GrainUnavailable> {
        if let Some(target) = self.panics_on {
            let worker = std::thread::current();
            if let Some(name) = worker.name()
                && PanicsOn::from_worker_name(name) == Some(target)
                && self
                    .notices
                    .send(ReadNotice::Panicking(name.to_owned()))
                    .is_ok()
            {
                panic!("simulated panic inside a fetch");
            }
        } else {
            let _ = self.notices.send(ReadNotice::Waiting);
            if self.wait_for_stop() {
                let _ = self.notices.send(ReadNotice::Stopped);
            }
        }
        Err(granary_vfs::GrainUnavailable::new("fixture read refused"))
    }
}

impl granary_fuse::CallbackObserver for ReadProbe {
    /// Parks a held READ or keeps non-target workers outside both locks until stop.
    fn begin(
        &self,
        callback: granary_fuse::Callback,
    ) -> Option<Box<dyn granary_fuse::CallbackScope>> {
        if callback == granary_fuse::Callback::Read
            && let Some(held) = &self.held_read
        {
            held.send(()).unwrap();
            // The only worker keeps this READ until the process exits.
            loop {
                std::thread::park();
            }
        }
        if callback == granary_fuse::Callback::Read
            && let Some(target) = self.panics_on
            && let Some(here) = std::thread::current()
                .name()
                .and_then(PanicsOn::from_worker_name)
            && here != target
        {
            self.wait_for_stop();
        }
        None
    }

    /// Holds the pool after its reply so kernel teardown can proceed independently.
    fn completed(&self, callback: granary_fuse::Callback, _: granary_fuse::CallbackOutcome) {
        if callback == granary_fuse::Callback::Read
            && let Some(held) = &self.held_reply
        {
            let _ = held.entered.send(());
            let _ = held.release.lock().unwrap().recv_timeout(HANG);
        }
    }
}

/// The running read fixture and its read and backend lifecycle observations.
struct ReadDaemon {
    daemon: Daemon,
    identity: granary_fuse::MountIdentity,
    notices: std::sync::mpsc::Receiver<ReadNotice>,
    endings: Arc<std::sync::Mutex<Vec<&'static str>>>,
}

/// A running daemon: its exit, its channel, and its mount point.
struct Daemon {
    exit: std::sync::mpsc::Receiver<MountOutcome>,
    /// Whether the mount was attached when the start callback ran.
    start_reports: std::sync::mpsc::Receiver<bool>,
    #[cfg(feature = "overlay-fault-tests")]
    connection_outlived_run: Option<std::sync::mpsc::Receiver<bool>>,
    signals: std::sync::mpsc::Sender<Exit>,
    stop: Option<std::sync::Arc<FakeStop>>,
    #[cfg(feature = "overlay-fault-tests")]
    control: Option<granary_client::overlay_test_support::AuthorityControl>,
    mountpoint: PathBuf,
    scratch: Option<crate::tests::ScratchDir>,
}

/// What a daemon of these tests says about itself, beside its facts. Everything
/// with this word is a secret, or says where one is.
fn test_status(facts: Option<granary_client::MountFacts>) -> control::MountStatus {
    status_of(
        "https://SECRET:SECRET@granary.example/base?token=SECRET",
        facts,
    )
}

/// The answer of a mount process whose server has this address.
pub(crate) fn mount_answer(endpoint: &str) -> granary_core::mount_control::Status {
    status_of(endpoint, None).now([7; 16])
}

fn status_of(endpoint: &str, facts: Option<granary_client::MountFacts>) -> control::MountStatus {
    let key = format!("ed25519:{}", "21".repeat(32));
    let mut args = parse_mount(&mount_argv(&[
        "--writable",
        "--root-key",
        &key,
        "--key-seed",
        "/SECRET/seed",
        "--store-dir",
        "/srv/store",
        "--client-cert",
        "/SECRET/certificate",
        "--client-key",
        "/SECRET/key",
        "--credential-context",
        "SECRET",
        "--cache-dir",
        "/var/cache/tools",
        "--foreground",
    ]))
    .unwrap();
    let MountTarget::Explicit(connection) = &mut args.target else {
        unreachable!();
    };
    // A real mount refuses this address before it starts.
    connection.endpoint = endpoint.to_owned();
    let cache = args
        .cache_dir
        .as_deref()
        .map(|cache| (cache, args.cache_size));
    mount_status(connection, None, cache, facts)
}

fn wait_mounted(mountpoint: &Path) {
    let poll = std::time::Duration::from_millis(5);
    let mut polls = 0;
    while granary_fuse::MountIdentity::capture(mountpoint).is_err() {
        assert!(
            polls < HANG.as_millis() / poll.as_millis(),
            "the daemon never mounted"
        );
        pause(poll);
        polls += 1;
    }
}

impl Daemon {
    /// Mount a fake read-only engine through the shared serving body.
    ///
    /// `answer` is its shutdown result, `held` pre-seeds that result as
    /// `destroy`'s own shutdown would, and `close_delay` is the cache close's
    /// duration.
    fn start(
        answer: granary_client::ShutdownReport,
        held: bool,
        close_delay: std::time::Duration,
        scratch: Option<crate::tests::ScratchDir>,
    ) -> Self {
        Self::start_with_support(answer, held, close_delay, scratch, false)
    }

    fn start_with_support(
        answer: granary_client::ShutdownReport,
        held: bool,
        close_delay: std::time::Duration,
        scratch: Option<crate::tests::ScratchDir>,
        support_armed: bool,
    ) -> Self {
        let scratch = scratch.unwrap_or_else(crate::tests::ScratchDir::new);
        let support_root = support_armed.then(|| {
            let cache = scratch.0.join("cache");
            std::fs::create_dir(&cache).unwrap();
            cache
        });
        Self::start_with_support_root(answer, held, close_delay, scratch, support_root)
    }

    /// The fake engine with the production signal producer; the caller waits
    /// for the mount itself. `read-only` and `broken`, it has no engine;
    /// `unbound` and `unbound-held-close` fail the bind after mounting. The
    /// latter also lets the parent hold the cache close.
    fn start_with_signals(directory: &Path, mode: &str) -> Self {
        Self::start_fake(
            committed(),
            false,
            std::time::Duration::ZERO,
            crate::tests::ScratchDir(directory.to_path_buf()),
            None,
            Some((
                matches!(mode, "read-only" | "broken"),
                matches!(mode, "unbound" | "unbound-held-close"),
            )),
            (mode == "unbound-held-close").then(|| directory.to_path_buf()),
        )
    }

    fn start_with_support_root(
        answer: granary_client::ShutdownReport,
        held: bool,
        close_delay: std::time::Duration,
        scratch: crate::tests::ScratchDir,
        support_root: Option<PathBuf>,
    ) -> Self {
        Self::start_fake(answer, held, close_delay, scratch, support_root, None, None)
    }

    /// Starts a daemon with the test backend and shutdown engine.
    /// `real_signals` arms the production producer and says whether the mount
    /// is read-only and whether its view cannot be bound.
    fn start_fake(
        answer: granary_client::ShutdownReport,
        held: bool,
        close_delay: std::time::Duration,
        scratch: crate::tests::ScratchDir,
        support_root: Option<PathBuf>,
        real_signals: Option<(bool, bool)>,
        close_gate: Option<PathBuf>,
    ) -> Self {
        let mountpoint = scratch.0.join("mnt");
        std::fs::create_dir_all(&mountpoint).unwrap();
        let support = support_root.map(|cache| {
            let roots = resolve_support_roots([(RootRole::Cache, cache)]).unwrap();
            SupportOwners {
                context: SupportContext {
                    configuration: Err(BundleRefusal::Unavailable),
                    history: granary_client::BundleHistory::default(),
                },
                metrics: None,
                overlay: None,
                roots,
            }
        });
        let stop = std::sync::Arc::new(FakeStop::answering(answer));
        if held {
            *stop.done.lock().unwrap() = Some(answer);
        }
        let engine = stop.clone();
        let target = mountpoint.clone();
        Self::start_body(
            target,
            Some(scratch),
            Some(stop),
            #[cfg(feature = "overlay-fault-tests")]
            None,
            support,
            real_signals.is_some(),
            move |serving| {
                let (read_only, unbound) = real_signals.unwrap_or_default();
                let snapshot = empty_mount_snapshot(true, 12345).unwrap();
                let args = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
                let store = HttpStore::new(
                    &args.explicit().endpoint,
                    args.explicit().tls_pins.clone(),
                    &AmbientNetwork,
                )
                .unwrap();
                DaemonSetup {
                    backend: LiveBackend {
                        close_delay,
                        close_gate,
                        ..LiveBackend::default()
                    },
                    snapshot,
                    writability: granary_fuse::MountWritability::ReadOnly,
                    config: read_only_session_config(false, "gran", false),
                    wire: MountWireSnapshot {
                        config: None,
                        handle: store.wire_bytes(),
                        endpoint: args.explicit().endpoint.clone(),
                        pinned_seq: None,
                    },
                    bind: Some(Box::new(move |_| {
                        let _ = serving.send(());
                        if unbound {
                            return Err(granary_client::CoordinationError::Refused("fixture"));
                        }
                        Ok(())
                    })),
                    stop: (!read_only).then_some(engine as std::sync::Arc<dyn DaemonStop>),
                    reads: None,
                    store: PathBuf::from("store"),
                    mode: if read_only {
                        granary_core::mount_control::Mode::ReadOnly
                    } else {
                        granary_core::mount_control::Mode::Writable {
                            bound_seconds: 1,
                            store: b"store".to_vec(),
                        }
                    },
                    facts: None,
                    keepalive: (),
                    finish: std::convert::identity,
                }
            },
        )
    }

    /// Starts a read-only daemon with independent files for concurrent reads.
    fn start_read_only(
        panics_on: Option<PanicsOn>,
        held_reply: Option<Arc<HeldPoolRead>>,
    ) -> ReadDaemon {
        let scratch = crate::tests::ScratchDir::new();
        let mountpoint = scratch.0.join("mnt");
        std::fs::create_dir_all(&mountpoint).unwrap();
        Self::start_read_only_at(scratch, mountpoint, panics_on, held_reply)
    }

    /// Starts the read-only fixture at an existing mountpoint.
    fn start_read_only_at(
        scratch: crate::tests::ScratchDir,
        mountpoint: PathBuf,
        panics_on: Option<PanicsOn>,
        held_reply: Option<Arc<HeldPoolRead>>,
    ) -> ReadDaemon {
        let endings = std::sync::Arc::default();
        let (read_stop, stopped) = tokio::sync::watch::channel(false);
        let (notice, notices) = std::sync::mpsc::channel();
        let cache = held_reply.as_ref().map(|_| {
            let origin = cache_origin("https://example.com", &[], None);
            Cache::open(
                &scratch.0.join("cache"),
                CacheSize::default().bytes(),
                &origin,
            )
            .unwrap()
        });
        let content = held_reply
            .as_ref()
            .map(|_| Box::new(PooledReadError) as Box<dyn granary_fuse::ReadContent>);
        let backend = LiveBackend {
            cache,
            read_probe: Some(Arc::new(ReadProbe {
                panics_on,
                notices: notice,
                stop: stopped,
                runtime: http_fixture::loopback_runtime(),
                held_reply,
                held_read: None,
            })),
            endings: std::sync::Arc::clone(&endings),
            ..LiveBackend::default()
        };
        let daemon = Self::start_body(
            mountpoint,
            Some(scratch),
            None,
            #[cfg(feature = "overlay-fault-tests")]
            None,
            None,
            false,
            move |serving| {
                let args = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
                let explicit = args.explicit();
                let store = HttpStore::new(
                    &explicit.endpoint,
                    explicit.tls_pins.clone(),
                    &AmbientNetwork,
                )
                .unwrap();
                DaemonSetup {
                    backend: granary_fuse::SharedBackend::new(backend),
                    snapshot: read_mount_snapshot(),
                    writability: granary_fuse::MountWritability::ReadOnly,
                    config: read_only_session_config(false, "gran", false),
                    wire: MountWireSnapshot {
                        config: None,
                        handle: store.wire_bytes(),
                        endpoint: explicit.endpoint.clone(),
                        pinned_seq: None,
                    },
                    bind: Some(Box::new(move |_| {
                        let _ = serving.send(());
                        Ok(())
                    })),
                    stop: None,
                    reads: Some(DaemonReads {
                        stop: Arc::new(read_stop),
                        content,
                    }),
                    store: PathBuf::new(),
                    mode: granary_core::mount_control::Mode::ReadOnly,
                    facts: None,
                    keepalive: (),
                    finish: std::convert::identity,
                }
            },
        );
        let identity = granary_fuse::MountIdentity::capture(&daemon.mountpoint).unwrap();
        ReadDaemon {
            daemon,
            identity,
            notices,
            endings,
        }
    }

    /// Mount the real writable engine through the shared serving body.
    ///
    /// `profile` selects its sync acknowledgement and `bound` limits the
    /// shutdown whose result the control unmount waits for.
    #[cfg(feature = "overlay-fault-tests")]
    fn start_engine(profile: granary_client::SyncProfile, bound: std::time::Duration) -> Self {
        use std::os::unix::ffi::OsStrExt as _;

        let parts =
            granary_client::overlay_test_support::writable_daemon_parts(profile, bound).unwrap();
        let control = parts.control.clone();
        let mountpoint = control.mountpoint().to_path_buf();
        let store = control.store_path().to_path_buf();
        let target = mountpoint.clone();
        Self::start_body(
            target,
            None,
            None,
            Some(control),
            None,
            false,
            move |serving| {
                let granary_client::overlay_test_support::WritableDaemonParts {
                    mut attachment,
                    sync_runtime,
                    control,
                    shutdown,
                    facts,
                } = parts;
                let args = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
                let wire_store = HttpStore::new(
                    &args.explicit().endpoint,
                    args.explicit().tls_pins.clone(),
                    &AmbientNetwork,
                )
                .unwrap();
                let bind = attachment.backend.take_view_binding().map(|binding| {
                    Box::new(move |view| {
                        let _ = serving.send(());
                        binding.bind(view, daemon_session)
                    }) as BindView<_>
                });
                DaemonSetup {
                    backend: attachment.backend,
                    snapshot: attachment.snapshot,
                    writability: granary_fuse::MountWritability::Writable,
                    config: attachment.config,
                    wire: MountWireSnapshot {
                        config: None,
                        handle: wire_store.wire_bytes(),
                        endpoint: args.explicit().endpoint.clone(),
                        pinned_seq: None,
                    },
                    bind,
                    stop: Some(std::sync::Arc::new(shutdown) as std::sync::Arc<dyn DaemonStop>),
                    reads: None,
                    store: store.clone(),
                    mode: granary_core::mount_control::Mode::Writable {
                        bound_seconds: u32::try_from(bound.as_secs()).unwrap(),
                        store: store.as_os_str().as_bytes().to_vec(),
                    },
                    facts,
                    keepalive: (sync_runtime, control),
                    finish: std::convert::identity,
                }
            },
        )
    }

    /// Arms the process's stop signals, with the helper limit from `HELPER_TIMEOUT` if set.
    fn arm_real_signals(tx: std::sync::mpsc::Sender<Exit>) -> std::io::Result<()> {
        match std::env::var("HELPER_TIMEOUT") {
            Ok(seconds) => stop_signals::arm_with_helper_timeout(
                std::time::Duration::from_secs(seconds.parse().unwrap()),
                tx,
            ),
            Err(_) => stop_signals::arm(tx),
        }
    }

    /// Runs the shared serving body and waits for the fixture's readiness.
    fn start_body<B, K>(
        mountpoint: PathBuf,
        scratch: Option<crate::tests::ScratchDir>,
        stop: Option<std::sync::Arc<FakeStop>>,
        #[cfg(feature = "overlay-fault-tests")] control: Option<
            granary_client::overlay_test_support::AuthorityControl,
        >,
        support: Option<SupportOwners>,
        real_signals: bool,
        setup: impl FnOnce(std::sync::mpsc::Sender<()>) -> DaemonSetup<B, K> + Send + 'static,
    ) -> Self
    where
        B: granary_fuse::MountBackend + SupportBackend + Send + 'static,
        K: Send + 'static,
    {
        let (give, take) = std::sync::mpsc::channel();
        let (serving, ready) = std::sync::mpsc::channel();
        let (exited, exit) = std::sync::mpsc::channel();
        let (report_started, start_reports) = std::sync::mpsc::channel();
        #[cfg(feature = "overlay-fault-tests")]
        let (connection_give, connection_take) = std::sync::mpsc::channel();
        #[cfg(feature = "overlay-fault-tests")]
        let (outlived_give, outlived_take) = std::sync::mpsc::channel();
        #[cfg(feature = "overlay-fault-tests")]
        let abort_after_run = control.is_some();
        let owner = crate::admission::process_credentials().euid;
        let target = mountpoint.clone();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        std::thread::spawn(move || {
            let _dispatch = tracing::dispatcher::set_default(&dispatch);
            let setup = setup(serving);
            let report_target = target.clone();
            let outcome = run_fuse_daemon(
                setup.backend,
                setup.snapshot,
                1,
                setup.writability,
                &target,
                None,
                &setup.config,
                #[cfg(feature = "conformance-breakage")]
                None,
                &setup.wire,
                setup.bind,
                move || {
                    let _ = report_started.send(MountIdentity::capture(&report_target).is_ok());
                },
                setup.stop.map(|stop| (stop, setup.store.as_path())),
                setup.reads,
                support,
                None,
                DaemonControl {
                    owner,
                    mode: setup.mode,
                    status: test_status(setup.facts),
                    arm_at_attachment: false,
                    resolved_mountpoint: false,
                    force: false,
                },
                move |tx| {
                    let _ = give.send(tx.clone());
                    if real_signals {
                        Self::arm_real_signals(tx)
                    } else {
                        Ok(())
                    }
                },
                #[cfg(feature = "conformance-breakage")]
                &mut Vec::new(),
            );
            #[cfg(feature = "overlay-fault-tests")]
            if abort_after_run {
                let outlived = connection_take
                    .recv_timeout(HANG)
                    .ok()
                    .flatten()
                    .is_some_and(
                        |mut abort: granary_client::overlay_test_support::ArmedFuseAbort| {
                            abort.abort()
                        },
                    );
                let _ = outlived_give.send(outlived);
            }
            drop(setup.keepalive);
            let _ = exited.send((setup.finish)(outcome));
        });
        let signals = take.recv_timeout(HANG).unwrap();
        if !real_signals {
            ready.recv_timeout(HANG).unwrap();
            wait_mounted(&mountpoint);
        }
        #[cfg(feature = "overlay-fault-tests")]
        let connection_outlived_run = abort_after_run.then_some(outlived_take);
        #[cfg(feature = "overlay-fault-tests")]
        if abort_after_run {
            connection_give
                .send(granary_client::overlay_test_support::ArmedFuseAbort::arm(
                    &mountpoint,
                ))
                .unwrap();
        }
        Self {
            exit,
            start_reports,
            #[cfg(feature = "overlay-fault-tests")]
            connection_outlived_run,
            signals,
            stop,
            #[cfg(feature = "overlay-fault-tests")]
            control,
            mountpoint,
            scratch,
        }
    }

    fn wait_mounted(&self) {
        wait_mounted(&self.mountpoint);
    }

    fn signal(&self) {
        self.signals.send(Exit::Signal("SIGTERM")).unwrap();
    }

    fn support_endpoint(&self) -> (u32, PathBuf) {
        let [mount] = mount_table::control_mounts(&self.mountpoint)
            .unwrap()
            .try_into()
            .unwrap();
        let socket = control::support_fixture_path(
            mount.owner,
            (mount.key.namespace_dev, mount.key.namespace_ino),
            &self.mountpoint,
        );
        (mount.owner, socket)
    }

    fn try_support_reply_at(
        owner: u32,
        socket: &Path,
        deadline: std::time::Instant,
    ) -> std::io::Result<(
        granary_core::support_trigger::Header,
        Option<granary_core::support::BundleArchive>,
    )> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let deadline = tokio::time::Instant::from_std(deadline);
            let stream = tokio::time::timeout_at(deadline, tokio::net::UnixStream::connect(socket))
                .await??;
            control::request_support_fixture(stream, owner, deadline)
                .await
                .map_err(std::io::Error::other)
        })
    }

    fn support_reply(
        &self,
    ) -> (
        granary_core::support_trigger::Header,
        Option<granary_core::support::BundleArchive>,
    ) {
        let (owner, socket) = self.support_endpoint();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        Self::try_support_reply_at(owner, &socket, deadline).unwrap()
    }

    fn exited(&self) -> MountOutcome {
        self.exit.recv_timeout(HANG).unwrap()
    }

    #[cfg(feature = "overlay-fault-tests")]
    fn try_exited(&self) -> Result<MountOutcome, std::sync::mpsc::TryRecvError> {
        self.exit.try_recv()
    }

    fn listed(&self) -> bool {
        granary_fuse::MountIdentity::capture(&self.mountpoint).is_ok()
    }

    fn connection_path(mountpoint: &Path) -> PathBuf {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let wanted = mountpoint.to_str().unwrap();
        let minor = mountinfo
            .lines()
            .find_map(|line| {
                let fields: Vec<&str> = line.split(' ').collect();
                (fields.get(4) == Some(&wanted))
                    .then(|| fields.get(2).and_then(|device| device.strip_prefix("0:")))
                    .flatten()
            })
            .unwrap();
        PathBuf::from("/sys/fs/fuse/connections").join(minor)
    }

    /// The mount's fusectl connection, from its anonymous device's minor.
    fn connection(&self) -> PathBuf {
        Self::connection_path(&self.mountpoint)
    }

    fn open_root(&self) -> std::fs::File {
        std::fs::File::open(&self.mountpoint).unwrap()
    }

    fn stop_begins(&self) -> usize {
        self.stop.as_ref().map_or(0, |stop| {
            stop.began.load(std::sync::atomic::Ordering::SeqCst)
        })
    }

    fn scratch(&self) -> &crate::tests::ScratchDir {
        self.scratch.as_ref().unwrap()
    }

    fn scratch_mut(&mut self) -> &mut crate::tests::ScratchDir {
        self.scratch.as_mut().unwrap()
    }

    #[cfg(feature = "overlay-fault-tests")]
    fn control(&self) -> &granary_client::overlay_test_support::AuthorityControl {
        self.control.as_ref().unwrap()
    }

    #[cfg(feature = "overlay-fault-tests")]
    fn dirty_writer(&self, name: &str, bytes: &[u8]) -> std::fs::File {
        use std::io::Write as _;

        // A newly created file has a stage, so the store counts this descriptor.
        let mut writer = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(self.mountpoint.join(name))
            .unwrap();
        writer.write_all(bytes).unwrap();
        writer
    }

    #[cfg(feature = "overlay-fault-tests")]
    fn start_umount(&self) -> std::sync::mpsc::Receiver<MountOutcome> {
        let target = self.mountpoint.clone();
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(cmd_umount_linux(&target, 0));
        });
        receive
    }

    #[cfg(feature = "overlay-fault-tests")]
    fn wait_stalled(&self) {
        let started = std::time::Instant::now();
        while !self.control().dispatch_is_stalled() {
            assert!(
                started.elapsed() < HANG,
                "shutdown never reached authority dispatch"
            );
            pause(std::time::Duration::from_millis(5));
        }
    }

    #[cfg(feature = "overlay-fault-tests")]
    fn wait_coordination_idle(&self) {
        let started = std::time::Instant::now();
        loop {
            match self.control().coordination_is_idle() {
                Ok(true) => return,
                Ok(false) => assert!(
                    started.elapsed() < HANG,
                    "writable coordination never became idle"
                ),
                Err(error) => panic!("writable coordination inspection failed: {error}"),
            }
            pause(std::time::Duration::from_millis(5));
        }
    }

    #[cfg(feature = "overlay-fault-tests")]
    fn wait_report(&self) -> granary_client::ShutdownReport {
        let started = std::time::Instant::now();
        loop {
            if let Some(report) = self.control().shutdown().report() {
                return report;
            }
            assert!(
                started.elapsed() < HANG,
                "shutdown never published its report"
            );
            pause(std::time::Duration::from_millis(5));
        }
    }

    #[cfg(feature = "overlay-fault-tests")]
    fn connection_outlived_run(&self) -> bool {
        self.connection_outlived_run
            .as_ref()
            .unwrap()
            .recv_timeout(HANG)
            .unwrap()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        #[cfg(feature = "overlay-fault-tests")]
        if let Some(control) = &self.control {
            control.release_stall();
        }
        let _ = self.signals.send(Exit::Signal("SIGTERM"));
        let _ = granary_fuse::detach_unmount(&self.mountpoint);
        if matches!(
            self.exit.recv_timeout(DROP_EXIT_BOUND),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) && let Some(scratch) = self.scratch.take()
        {
            std::mem::forget(scratch);
        }
    }
}

/// Keeps the original kernel handle open and probes that handle directly.
/// Reopening `/proc/self/fd/N` would test a new path open, not the busy handle.
#[cfg(feature = "overlay-fault-tests")]
struct BusyHolder {
    child: std::process::Child,
    replies: std::io::BufReader<std::process::ChildStdout>,
}

#[cfg(feature = "overlay-fault-tests")]
impl BusyHolder {
    fn open(path: &Path, directory: bool) -> Self {
        use std::io::BufRead as _;

        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(granary_client::overlay_test_support::HELD_HANDLE_SCRIPT)
            .arg(path)
            .arg(if directory { "directory" } else { "file" })
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut replies = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut opened = String::new();
        replies.read_line(&mut opened).unwrap();
        assert_eq!(
            opened.trim(),
            "OPEN ok",
            "the busy holder must exercise its descriptor while the mount is healthy"
        );
        Self { child, replies }
    }

    fn probe(&mut self) -> Result<(), String> {
        use std::io::{BufRead as _, Write as _};

        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"PROBE\n")
            .unwrap();
        let mut reply = String::new();
        self.replies.read_line(&mut reply).unwrap();
        match reply.trim() {
            "ok" => Ok(()),
            error => Err(error.to_owned()),
        }
    }
}

#[cfg(feature = "overlay-fault-tests")]
impl Drop for BusyHolder {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

#[cfg(feature = "overlay-fault-tests")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "both profiles run one premise, stall, latch and release sequence against the real engine"
)]
fn daemon_linux_umount_waits_while_mounted() {
    use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};

    if !require_root("daemon_linux_umount_waits_while_mounted") {
        return;
    }
    let mut cases = 0;
    for profile in [
        granary_client::SyncProfile::DurablePrepared,
        granary_client::SyncProfile::Published,
    ] {
        let daemon = Daemon::start_engine(profile, std::time::Duration::from_secs(10));
        let seq_before = daemon.control().head_seq();
        let publications_before = daemon.control().publications();
        let registrations_before = daemon.control().registrations();
        let held = daemon.dirty_writer("a", &[b'a'; 64]);
        for file in ["b", "c"] {
            std::fs::write(daemon.mountpoint.join(file), file.repeat(64)).unwrap();
        }
        let shutdown_premise = (
            daemon.control().head_seq() - seq_before,
            daemon.control().publications() - publications_before,
            daemon.control().registrations() - registrations_before,
            daemon.control().has_open_write_handles(),
        );
        assert_eq!(
            shutdown_premise,
            (0, 0, 0, Ok(true)),
            "profile={profile:?}: (head movement, publications, registrations, open writer) \
             before shutdown"
        );
        daemon.wait_coordination_idle();
        daemon.control().stall_before_dispatch();
        // A pre-existing/background registration that takes the newly armed
        // stall is pending in the store and cannot pass this idle boundary.
        daemon.wait_coordination_idle();
        let registration_window_start = daemon.control().registrations();
        assert_eq!(
            registration_window_start, registrations_before,
            "profile={profile:?}: accepted registration before start_umount"
        );
        let client = daemon.start_umount();
        daemon.wait_stalled();
        let stalled = daemon.control().stalled_dispatch();
        let file = daemon.mountpoint.join("f.txt");
        let latched = (
            held.write_at(b"x", 0).map_err(|error| error.raw_os_error()),
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_SYNC)
                .open(&file)
                .and_then(|synced| synced.write_at(b"y", 0))
                .map_err(|error| error.raw_os_error()),
            held.sync_all().map_err(|error| error.raw_os_error()),
            std::fs::read(&file)
                .map(|bytes| !bytes.is_empty())
                .map_err(|error| error.raw_os_error()),
        );
        let pending = (
            client.try_recv(),
            daemon.try_exited(),
            daemon.listed(),
            daemon.control().shutdown().report(),
        );
        drop(held);
        daemon.control().release_stall();
        let report = daemon.wait_report();
        let shutdown_registrations = daemon
            .control()
            .registration_requests_since(registration_window_start);
        let client_outcome = client.recv_timeout(HANG).ok();
        let daemon_outcome = daemon.exited();
        let head_advanced = daemon.control().head_seq() - seq_before;
        let publications = daemon.control().publications() - publications_before;
        let shutdown_request = stalled.map(|(occurrence, capture, request)| {
            (
                occurrence,
                capture > 0,
                request.is_some_and(|request| shutdown_registrations.contains(&request)),
                daemon.control().registrations()
                    == registration_window_start + shutdown_registrations.len(),
            )
        });
        assert_eq!(
            (
                latched,
                pending,
                shutdown_request,
                client_outcome,
                daemon_outcome,
                Some(report.outcome),
                publications,
                head_advanced,
            ),
            (
                (
                    Err(Some(libc::EROFS)),
                    Err(Some(libc::EROFS)),
                    Err(Some(libc::EROFS)),
                    Ok(true),
                ),
                (
                    Err(std::sync::mpsc::TryRecvError::Empty),
                    Err(std::sync::mpsc::TryRecvError::Empty),
                    true,
                    None,
                ),
                Some((1, true, true, true)),
                Some(MountOutcome::Clean),
                MountOutcome::Clean,
                Some(granary_client::ShutdownOutcome::Committed(seq_before + 1)),
                1,
                1,
            ),
            "profile={profile:?}: ((write, O_SYNC write, fsync, read), (client, daemon, listed, \
             report while stalled), (stall occurrence, capture, accepted during shutdown, no \
             registration after report), client outcome, daemon outcome, final report, \
             publications, head movement)"
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

#[cfg(feature = "overlay-fault-tests")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "both profiles run the stalled, superseded and released authority arms against the real engine"
)]
fn daemon_linux_umount_bound_and_fence() {
    if !require_root("daemon_linux_umount_bound_and_fence") {
        return;
    }
    let mut cases = 0;
    for profile in [
        granary_client::SyncProfile::DurablePrepared,
        granary_client::SyncProfile::Published,
    ] {
        let daemon = Daemon::start_engine(profile, std::time::Duration::from_secs(1));
        let seq_before = daemon.control().head_seq();
        let publications_before = daemon.control().publications();
        let registrations_before = daemon.control().registrations();
        let held = daemon.dirty_writer("a", &[b'a'; 64]);
        for file in ["b", "c"] {
            std::fs::write(daemon.mountpoint.join(file), file.repeat(64)).unwrap();
        }
        let shutdown_premise = (
            daemon.control().head_seq() - seq_before,
            daemon.control().publications() - publications_before,
            daemon.control().registrations() - registrations_before,
            daemon.control().has_open_write_handles(),
        );
        assert_eq!(
            shutdown_premise,
            (0, 0, 0, Ok(true)),
            "profile={profile:?}: (head movement, publications, registrations, open writer) \
             before bounded shutdown"
        );
        daemon.control().stall_before_dispatch();
        let client = daemon.start_umount();
        daemon.wait_stalled();
        let shutdown_stall = daemon
            .control()
            .stalled_dispatch()
            .map(|(occurrence, capture, request)| (occurrence, capture > 0, request.is_some()));
        drop(held);
        let client_outcome = client.recv_timeout(HANG).ok();
        let report = daemon.wait_report();
        let kept = daemon.control().kept_state();
        let kept_observed = kept
            .as_ref()
            .map(|state| {
                (
                    state.journal_records > 0,
                    state.staging_files,
                    state.authority_intent,
                    state.local_intent,
                )
            })
            .map_err(String::as_str);
        daemon.control().release_stall();
        let daemon_outcome = daemon.exited();
        assert_eq!(
            (
                client_outcome,
                daemon_outcome,
                report.outcome,
                report.cut,
                report
                    .residue
                    .map(|counts| { (counts.files, counts.bytes > 0, counts.operations > 0) }),
                shutdown_stall,
                kept_observed,
            ),
            (
                Some(MountOutcome::Stopped),
                MountOutcome::Stopped,
                granary_client::ShutdownOutcome::Incomplete(
                    granary_client::ShutdownCause::Deadline,
                ),
                Some(granary_client::ShutdownCut::Bound),
                Some((3, true, true)),
                Some((1, true, true)),
                Ok((true, 3, true, true)),
            ),
            "profile={profile:?}: (client, daemon, outcome, cut, counts, shutdown registration, \
             kept state)"
        );
        cases += 1;

        let daemon = Daemon::start_engine(profile, std::time::Duration::from_secs(10));
        std::fs::write(daemon.mountpoint.join("fenced"), b"dirty").unwrap();
        daemon.control().supersede();
        let client = daemon.start_umount();
        let client_outcome = client.recv_timeout(HANG).ok();
        let daemon_outcome = daemon.exited();
        let report = daemon
            .control()
            .shutdown()
            .report()
            .map(|report| report.outcome);
        assert_eq!(
            (client_outcome, daemon_outcome, report),
            (
                Some(MountOutcome::Fenced),
                MountOutcome::Fenced,
                Some(granary_client::ShutdownOutcome::Fenced),
            ),
            "profile={profile:?}: superseded authority result"
        );
        cases += 1;

        let daemon = Daemon::start_engine(profile, std::time::Duration::from_secs(10));
        std::fs::write(daemon.mountpoint.join("released"), b"dirty").unwrap();
        let client = daemon.start_umount();
        let client_outcome = client.recv_timeout(HANG).ok();
        let daemon_outcome = daemon.exited();
        let report = daemon
            .control()
            .shutdown()
            .report()
            .map(|report| report.outcome);
        assert!(
            matches!(report, Some(granary_client::ShutdownOutcome::Committed(_))),
            "profile={profile:?}: released authority report={report:?}"
        );
        assert_eq!(
            (client_outcome, daemon_outcome),
            (Some(MountOutcome::Clean), MountOutcome::Clean),
            "profile={profile:?}: released authority result"
        );
        cases += 1;
    }
    assert_eq!(cases, 6);
}

#[cfg(feature = "overlay-fault-tests")]
#[test]
fn daemon_linux_umount_busy_descriptor() {
    if !require_root("daemon_linux_umount_busy_descriptor") {
        return;
    }
    let mut cases = 0;
    for profile in [
        granary_client::SyncProfile::DurablePrepared,
        granary_client::SyncProfile::Published,
    ] {
        for root in [true, false] {
            let daemon = Daemon::start_engine(profile, std::time::Duration::from_secs(10));
            let seq_before = daemon.control().head_seq();
            let publications_before = daemon.control().publications();
            let registrations_before = daemon.control().registrations();
            let dirty = daemon.dirty_writer("dirty", b"dirty");
            let holder_path = if root {
                daemon.mountpoint.clone()
            } else {
                daemon.mountpoint.join("f.txt")
            };
            let mut holder = BusyHolder::open(&holder_path, root);
            let shutdown_premise = (
                daemon.control().head_seq() - seq_before,
                daemon.control().publications() - publications_before,
                daemon.control().registrations() - registrations_before,
                daemon.control().has_open_write_handles(),
            );
            let client = daemon.start_umount();
            let report = daemon.wait_report();
            let committed_before_return = client.try_recv();
            drop(dirty);
            let client_outcome = client.recv_timeout(HANG).ok();
            let daemon_outcome = daemon.exited();
            let listed = daemon.listed();
            let connection_outlived_run = daemon.connection_outlived_run();
            let disconnected = holder.probe();
            // The listing reaches the dead connection and answers ENOTCONN. The
            // file read's errno depends on the kernel: a direct request answers
            // ENOTCONN, while a read through readahead leaves the page not
            // uptodate and reports EIO (Fedora 7.1 does the second, the CI
            // runner's Ubuntu kernel the first). Either is the dead connection.
            let file_errors = [
                format!("pread:{}", libc::ENOTCONN),
                format!("pread:{}", libc::EIO),
            ];
            let disconnected_expected = if root {
                Err(format!("getdents64:{}", libc::ENOTCONN))
            } else {
                match &disconnected {
                    Err(error) if file_errors.contains(error) => disconnected.clone(),
                    _ => Err(file_errors.join(" or ")),
                }
            };
            assert_eq!(
                (
                    shutdown_premise,
                    report.outcome,
                    daemon.control().head_seq() - seq_before,
                    daemon.control().publications() - publications_before,
                    committed_before_return,
                    client_outcome,
                    daemon_outcome,
                    listed,
                    connection_outlived_run,
                    disconnected,
                ),
                (
                    (0, 0, 0, Ok(true)),
                    granary_client::ShutdownOutcome::Committed(seq_before + 1),
                    1,
                    1,
                    Err(std::sync::mpsc::TryRecvError::Empty),
                    Some(MountOutcome::CacheCloseFailed),
                    MountOutcome::CacheCloseFailed,
                    false,
                    true,
                    disconnected_expected,
                ),
                "profile={profile:?}, root={root}: ((head movement, publications, registrations, \
                 open writer) before shutdown, shutdown, head movement, publications, \
                 client before grace, client final, daemon final, listed, connection outlived \
                 run, holder after daemon exit)"
            );
            drop(holder);
            cases += 1;
        }
    }
    assert_eq!(cases, 4);
}

/// Exercise command routing on a real mount. The engine is a fake here;
/// this row makes no claim about authority dispatch or writable commits.
#[test]
fn daemon_linux_umount_identity_and_fallback() {
    if !require_root("daemon_linux_umount_identity_and_fallback") {
        return;
    }
    let mut cases = 0;
    let daemon = Daemon::start(committed(), false, std::time::Duration::ZERO, None);
    let rows = mount_table::control_mounts(&daemon.mountpoint).unwrap();
    assert_eq!(
        (
            rows.len(),
            rows.first().map(|row| row.owner),
            std::fs::metadata(&daemon.mountpoint).unwrap().uid()
        ),
        (1, Some(0), 12345)
    );
    let (send, _receive) = std::sync::mpsc::channel();
    let duplicate = control::Control::start(
        0,
        &daemon.mountpoint,
        granary_core::mount_control::Mode::ReadOnly,
        send,
    );
    assert_eq!(
        duplicate.err().unwrap().to_string(),
        "refusing: control endpoint is locked by another daemon"
    );
    assert_eq!(
        (
            cmd_umount_linux(&daemon.mountpoint, 0),
            daemon.exited(),
            daemon.stop_begins()
        ),
        (MountOutcome::Clean, MountOutcome::Clean, 1)
    );
    cases += 1;

    let daemon = Daemon::start(committed(), false, std::time::Duration::ZERO, None);
    let rows = mount_table::control_mounts(&daemon.mountpoint).unwrap();
    let [mount] = rows.as_slice() else {
        panic!("fixture mount rows={rows:?}");
    };
    std::fs::remove_file(control_fixture_path(&daemon.mountpoint, *mount, "sock")).unwrap();
    assert_eq!(
        (
            cmd_umount_linux(&daemon.mountpoint, 0),
            daemon.exited(),
            daemon.stop_begins(),
            daemon.listed()
        ),
        (
            MountOutcome::RuntimeFailure,
            MountOutcome::RuntimeFailure,
            0,
            false
        )
    );
    cases += 1;

    let mut daemon = Daemon::start(committed(), false, std::time::Duration::ZERO, None);
    let moved = daemon.scratch().0.with_extension("moved");
    std::fs::rename(&daemon.scratch().0, &moved).unwrap();
    daemon.scratch_mut().0 = moved;
    daemon.mountpoint = daemon.scratch().0.join("mnt");
    assert_eq!(
        (
            cmd_umount_linux(&daemon.mountpoint, 0),
            daemon.exited(),
            daemon.stop_begins(),
            daemon.listed()
        ),
        (
            MountOutcome::RuntimeFailure,
            MountOutcome::RuntimeFailure,
            0,
            false
        )
    );
    cases += 1;

    let daemon = Daemon::start(committed(), false, std::time::Duration::ZERO, None);
    mount_tmpfs("gran", &daemon.mountpoint);
    assert_eq!(
        (
            cmd_umount_linux(&daemon.mountpoint, 0),
            daemon.stop_begins(),
            granary_fuse::mountinfo_rows_at(
                &std::fs::read("/proc/self/mountinfo").unwrap(),
                &daemon.mountpoint
            )
            .unwrap()
            .len()
        ),
        (MountOutcome::RuntimeFailure, 0, 2)
    );
    run_mount_tool("umount", &[daemon.mountpoint.as_os_str()]);
    daemon.signal();
    assert_eq!(daemon.exited(), MountOutcome::Clean);
    cases += 1;
    assert_eq!(cases, 4);
}

/// A signal runs the engine's shutdown, then the unmount, and the daemon
/// exits by its outcome: committed is 0, stopped at the bound 4, fenced 5.
/// The committed case's cache close outlasts the grace, so only the
/// teardown notice that `destroy` sends keeps the daemon waiting for its
/// session end; without it the daemon gives up and exits 3.
#[test]
fn daemon_linux_signal_then_unmount_exits_by_the_outcome() {
    if !require_root("daemon_linux_signal_then_unmount_exits_by_the_outcome") {
        return;
    }
    let mut rows = Vec::new();
    for (answer, close_delay) in [
        (
            committed(),
            SESSION_END_GRACE + std::time::Duration::from_secs(1),
        ),
        (
            report_of(O::Incomplete(C::Deadline)),
            std::time::Duration::ZERO,
        ),
        (report_of(O::Fenced), std::time::Duration::ZERO),
    ] {
        let daemon = Daemon::start(answer, false, close_delay, None);
        daemon.signal();
        let outcome = daemon.exited();
        rows.push((
            answer.outcome,
            daemon.stop_begins(),
            outcome,
            daemon.listed(),
        ));
    }
    assert_eq!(
        rows,
        vec![
            (committed().outcome, 1, MountOutcome::Clean, false),
            (O::Incomplete(C::Deadline), 1, MountOutcome::Stopped, false),
            (O::Fenced, 1, MountOutcome::Fenced, false),
        ],
        "(answer, begins, exit, listed after)"
    );
}

/// An operator's fusectl abort with the root directory held open: the
/// kernel ends the session, `destroy` runs, but fuser's own drop-unmount
/// cannot remove the busy dead mount, so the row stays and the end is never
/// clean: exit 1. With nothing held the drop-unmount removes the row
/// before the join, the end is clean, and the daemon exits by the engine's
/// report.
#[test]
fn daemon_linux_fusectl_abort_with_a_held_descriptor_is_survived() {
    if !require_root("daemon_linux_fusectl_abort_with_a_held_descriptor_is_survived") {
        return;
    }
    let mut rows = Vec::new();
    for held in [true, false] {
        let daemon = Daemon::start(committed(), true, std::time::Duration::ZERO, None);
        let holder = held.then(|| daemon.open_root());
        std::fs::write(daemon.connection().join("abort"), b"1").unwrap();
        let outcome = daemon.exited();
        let listed = daemon.listed();
        drop(holder);
        if listed {
            let _ = granary_fuse::detach_unmount(&daemon.mountpoint);
        }
        rows.push((held, outcome, listed));
    }
    assert_eq!(
        rows,
        vec![
            (true, MountOutcome::RuntimeFailure, true),
            (false, MountOutcome::Clean, false),
        ],
        "(held, exit, the dead row listed after the join)"
    );
}

/// After a lazy detach with the root directory held, a signal starts shutdown.
/// The daemon sees the mount is gone and skips both path operations. Closing
/// the descriptor inside the grace lets the session join cleanly and exit 0.
#[test]
fn daemon_linux_lazy_detach_then_signal_is_clean() {
    if !require_root("daemon_linux_lazy_detach_then_signal_is_clean") {
        return;
    }
    let daemon = Daemon::start(committed(), false, std::time::Duration::ZERO, None);
    let holder = daemon.open_root();
    granary_fuse::detach_unmount(&daemon.mountpoint).unwrap();
    let detached = !daemon.listed();
    daemon.signal();
    pause(std::time::Duration::from_millis(500));
    drop(holder);
    assert_eq!(
        (detached, daemon.exited()),
        (true, MountOutcome::Clean),
        "(the row gone after the detach, exit)"
    );
}

/// The root directory held open as root: the signal's shutdown commits, the
/// unmount answers `EBUSY`, the detach takes the mount out of the table,
/// and no session end comes within the grace. The daemon exits with the
/// committed outcome it already holds and the cache close that never ran:
/// exit 3. The row's own cleanup aborts the connection.
#[test]
fn daemon_linux_busy_root_unmount_detaches_and_exits_three() {
    if !require_root("daemon_linux_busy_root_unmount_detaches_and_exits_three") {
        return;
    }
    let daemon = Daemon::start(committed(), false, std::time::Duration::ZERO, None);
    let holder = daemon.open_root();
    let connection = daemon.connection();
    daemon.signal();
    let outcome = daemon.exited();
    let listed = daemon.listed();
    let _ = std::fs::write(connection.join("abort"), b"1");
    drop(holder);
    assert_eq!(
        (outcome, listed),
        (MountOutcome::CacheCloseFailed, false),
        "(exit, listed after)"
    );
}

/// A private namespace copy holds the kernel session open after the daemon
/// unmounts it from its own namespace.
#[test]
fn daemon_linux_namespace_copy_outlives_the_unmount_and_exits_three() {
    if !require_root("daemon_linux_namespace_copy_outlives_the_unmount_and_exits_three") {
        return;
    }
    let mut rows = Vec::new();
    for copied in [false, true] {
        let ((outcome, listed, connection_alive), records) = emitted_records(|| {
            let daemon = Daemon::start(committed(), false, std::time::Duration::ZERO, None);
            let connection = daemon.connection();
            let before = connection.try_exists();
            assert!(
                matches!(before, Ok(true)),
                "the live mount's fusectl connection at {connection:?}: {before:?}"
            );
            let copy = copied.then(|| {
                let mut child = OwnedChild(
                    std::process::Command::new("unshare")
                        .args(["--mount", "--propagation", "private", "sleep", "30"])
                        .spawn()
                        .unwrap(),
                );
                // unshare execs sleep only after cloning and privatizing the mount namespace.
                let comm = format!("/proc/{}/comm", child.0.id());
                let started = std::time::Instant::now();
                while started.elapsed() < HANG {
                    if std::fs::read(&comm)
                        .as_deref()
                        .is_ok_and(|name| name == b"sleep\n")
                    {
                        return child;
                    }
                    assert_eq!(
                        child.0.try_wait().unwrap(),
                        None,
                        "unshare exited before sleep"
                    );
                    pause(std::time::Duration::from_millis(10));
                }
                panic!(
                    "unshare did not exec sleep: {:?}",
                    std::fs::read_to_string(comm)
                );
            });
            daemon.signal();
            let outcome = daemon.exited();
            let listed = daemon.listed();
            let connection_alive = connection.try_exists();
            if copy.is_some() {
                let _ = std::fs::write(connection.join("abort"), b"1");
            }
            drop(copy);
            (outcome, listed, connection_alive.unwrap())
        });
        let warnings: Vec<_> = records
            .into_iter()
            .filter(|line| line.contains(NOT_JOINED_EVENT))
            .collect();
        rows.push((copied, outcome, listed, connection_alive, warnings));
    }
    assert_eq!(
        rows,
        vec![
            (false, MountOutcome::Clean, false, false, vec![]),
            (
                true,
                MountOutcome::CacheCloseFailed,
                false,
                true,
                vec![not_joined_record("gone", "alive")],
            ),
        ],
        "(copied, exit, listed after, connection alive after, session warning)"
    );
}

/// A mark in every mount, also in a writable one and without a name, lets its
/// daemon tell it from a later one that got the same device number. Only a
/// mount by name saves a record.
#[test]
fn daemon_linux_every_mount_carries_its_own_mark() {
    if !require_root("daemon_linux_every_mount_carries_its_own_mark") {
        return;
    }
    let read_only = || Daemon::start(committed(), false, std::time::Duration::ZERO, None);
    let starts: &[&dyn Fn() -> Daemon] = &[
        &read_only,
        &read_only,
        #[cfg(feature = "overlay-fault-tests")]
        &|| {
            Daemon::start_engine(
                granary_client::SyncProfile::DurablePrepared,
                std::time::Duration::from_secs(5),
            )
        },
    ];
    let mut marks = Vec::new();
    for start in starts {
        // Dropped after the daemon, which can still write its files.
        let files;
        let daemon = start();
        files = ControlFiles::new(&daemon.mountpoint, 0);
        let [lock, _, record] = &files.0;
        let lock = std::fs::File::open(lock).unwrap();
        assert!(lock.try_lock().is_err());
        let identity = granary_fuse::MountIdentity::capture(&daemon.mountpoint).unwrap();
        let started = std::time::Instant::now();
        while !record.exists() {
            assert!(started.elapsed() < HANG, "the mount left no record");
            pause(std::time::Duration::from_millis(5));
        }
        daemon.signal();
        assert_eq!(daemon.exited(), MountOutcome::Clean);
        assert!(!record.exists());
        lock.try_lock()
            .expect("a new mount can follow a clean end at once");
        marks.push(identity.mark().unwrap().to_string());
    }
    marks.sort_unstable();
    marks.dedup();
    assert_eq!(marks.len(), starts.len());
}

/// A daemon can stop waiting for a session that is still in use. That session
/// serves on, so the lock stays held to the end of the process.
#[test]
fn daemon_linux_the_lock_outlasts_a_session_that_was_not_joined() {
    if !require_root("daemon_linux_the_lock_outlasts_a_session_that_was_not_joined") {
        return;
    }
    let files;
    let ReadDaemon {
        daemon, endings, ..
    } = Daemon::start_read_only(None, None);
    files = ControlFiles::new(&daemon.mountpoint, 0);
    let lock = std::fs::File::open(&files.0[0]).unwrap();
    let in_use = daemon.open_root();
    daemon.signal();
    assert_eq!(daemon.exited(), MountOutcome::CacheCloseFailed);
    assert!(lock.try_lock().is_err());
    assert!(endings.lock().unwrap().is_empty(), "the session serves on");
    drop(in_use);
    let started = std::time::Instant::now();
    while endings.lock().unwrap().is_empty() {
        assert!(started.elapsed() < HANG, "the session did not end");
        pause(std::time::Duration::from_millis(5));
    }
    // The session thread ends just after its filesystem is closed.
    let ended = std::time::Instant::now();
    while ended.elapsed() < std::time::Duration::from_millis(200) {
        assert!(lock.try_lock().is_err(), "the end of the session freed it");
        pause(std::time::Duration::from_millis(5));
    }
}

/// `gran umount` returns when it hears the result, and a `gran mount` can follow
/// at once, as far as the two locks go. It needs both, and binds its own socket.
/// With a writable mount, the old process still holds the local store until it ends.
#[test]
fn daemon_linux_the_locks_are_free_when_the_result_arrives() {
    use granary_core::mount_control::Message;
    use std::io::Write as _;
    if !require_root("daemon_linux_the_locks_are_free_when_the_result_arrives") {
        return;
    }
    // Several, because a hold that is given back too late can still win one race.
    for round in 0..10 {
        let files;
        let daemon =
            Daemon::start_with_support(committed(), false, std::time::Duration::ZERO, None, true);
        files = ControlFiles::new(&daemon.mountpoint, 0);
        let [lock, socket, _] = &files.0;
        let (_, support) = daemon.support_endpoint();
        let locks =
            [lock, &support.with_extension("lock")].map(|path| std::fs::File::open(path).unwrap());
        assert!(locks.iter().all(|lock| lock.try_lock().is_err()));
        let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
        stream.set_read_timeout(Some(HANG)).unwrap();
        let Message::Hello(hello) = receive_message(&mut stream) else {
            panic!("expected Hello");
        };
        let stop = Message::Stop {
            instance: hello.instance,
            key: hello.key,
        };
        stream.write_all(&control::test_frame(&stop)).unwrap();
        assert_eq!(
            receive_message(&mut stream),
            Message::Accepted(hello.instance)
        );
        let last = receive_message(&mut stream);
        let free = locks.map(|lock| lock.try_lock().is_ok());
        let unbound = !socket.exists();
        assert!(matches!(last, Message::Final { .. }), "{last:?}");
        assert_eq!((free, unbound), ([true, true], true), "round {round}");
        assert_eq!(daemon.exited(), MountOutcome::Clean);
    }
}

/// Reads one whole message of the control protocol.
#[track_caller]
fn receive_message(
    stream: &mut std::os::unix::net::UnixStream,
) -> granary_core::mount_control::Message {
    use granary_core::mount_control::{decode, frame_length};
    use std::io::Read as _;
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).unwrap();
    let mut body = vec![0; frame_length(prefix).unwrap()];
    stream.read_exact(&mut body).unwrap();
    decode(&body).unwrap()
}

/// Twenty mounts, each closing twenty handles and then taking a signal:
/// every one exits 0, a teardown race included.
#[test]
fn daemon_linux_closing_handles_before_a_signal_never_exits_one() {
    if !require_root("daemon_linux_closing_handles_before_a_signal_never_exits_one") {
        return;
    }
    let mut outcomes = Vec::new();
    for _ in 0..20 {
        let daemon = Daemon::start(committed(), false, std::time::Duration::ZERO, None);
        for _ in 0..20 {
            drop(daemon.open_root());
        }
        daemon.signal();
        outcomes.push(daemon.exited());
    }
    assert_eq!(outcomes, vec![MountOutcome::Clean; 20]);
}

/// Runs regular mount startup with a root-owned card tree and an optional home for the default cache.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
#[ignore = "child of the tests that mount by name"]
fn daemon_linux_mount_by_name_child() {
    stop_signals::watch().unwrap();
    gran_status::start_helper_later();
    let base = PathBuf::from(std::env::var_os("GRANARY_TEST_CONFIGURED_ROOT").unwrap());
    let default_home = std::env::var_os("GRANARY_TEST_CONFIGURED_HOME");
    let args = if let Some(path) = std::env::var_os("GRANARY_TEST_CONFIGURED_ARGV") {
        let raw = std::fs::read(path).unwrap();
        let operands = raw
            .strip_suffix(&[0])
            .unwrap()
            .split(|byte| *byte == 0)
            .map(|word| OsString::from_vec(word.to_vec()))
            .collect::<Vec<_>>();
        parse_mount_gran(&operands).unwrap_or_else(|error| panic!("{error}"))
    } else {
        let pair = std::env::var_os("GRANARY_TEST_CONFIGURED_NAME").unwrap();
        let mountpoint = std::env::var_os("GRANARY_TEST_CONFIGURED_TARGET").unwrap();
        let mut args = vec![
            pair.clone(),
            mountpoint,
            osstr("--seq"),
            std::env::var_os("GRANARY_TEST_CONFIGURED_SEQ").unwrap(),
        ];
        if default_home.is_none() {
            args.extend([osstr("--cache-dir"), base.join("cache").join(pair).into()]);
        }
        // fusermount refuses it to other users unless the machine allows it.
        if process_credentials().euid == 0 {
            args.push(osstr("--allow-other"));
        }
        if std::env::var_os("GRANARY_TEST_CONFIGURED_WAIT_FOR_SERVER").is_some() {
            args.push(osstr("--wait-for-server"));
        }
        parse_mount(&args).unwrap()
    };
    assert_eq!(
        mount_attempt(
            &args,
            &process_credentials(),
            &granary_client::VolumeCards::new(base, 0),
            &boot::Places::system(),
            |name| default_home.as_ref().filter(|_| name == "HOME").cloned(),
            &mut std::io::sink(),
            &crate::terminal::write_line,
        )
        .unwrap(),
        MountOutcome::Clean
    );
}

/// Starts a card mount in a new directory and waits until it is ready.
#[cfg(not(feature = "conformance-breakage"))]
fn start_configured_mount(base: &Path, volume: &str, seq: u64) -> MountedChild {
    let target = base.join(volume);
    std::fs::create_dir(&target).unwrap();
    spawn_configured_mount(configured_mount_command(base, volume, seq), target, 0)
}

/// The command that mounts the card of `volume` at the directory of that name.
#[cfg(not(feature = "conformance-breakage"))]
fn configured_mount_command(base: &Path, volume: &str, seq: u64) -> std::process::Command {
    let mut command = test_command();
    command
        .args([
            "--ignored",
            "--exact",
            "attach::tests::daemon_linux::daemon_linux_mount_by_name_child",
            "--nocapture",
        ])
        .env("GRANARY_TEST_CONFIGURED_ROOT", base)
        .env(
            "GRANARY_TEST_CONFIGURED_NAME",
            format!("example.com/{volume}"),
        )
        .env("GRANARY_TEST_CONFIGURED_TARGET", base.join(volume))
        .env("GRANARY_TEST_CONFIGURED_SEQ", seq.to_string());
    command
}

/// Runs a mount command and waits until its mount at `target` is ready.
#[cfg(not(feature = "conformance-breakage"))]
fn spawn_configured_mount(
    mut command: std::process::Command,
    target: PathBuf,
    owner: u32,
) -> MountedChild {
    let mut mounted = MountedChild {
        child: Some(OwnedChild(command.spawn().unwrap())),
        target,
    };
    wait_configured_mount_ready(&mut mounted, owner);
    mounted
}

/// Whether the control service at `socket` greets a client of `owner`, as it does
/// once it serves its mount. It admits no other user, not even root.
#[cfg(not(feature = "conformance-breakage"))]
fn greets(owner: u32, socket: &Path) -> bool {
    let mut command = test_command();
    command
        .args([
            "--ignored",
            "--exact",
            "attach::tests::daemon_linux::daemon_linux_control_hello_child",
        ])
        .uid(owner)
        .gid(owner)
        .env("GRANARY_TEST_CONTROL_SOCKET", socket)
        .output()
        .unwrap()
        .status
        .success()
}

/// Connects to a control service and expects its Hello.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
#[ignore = "child of the tests that mount by name"]
fn daemon_linux_control_hello_child() {
    let socket = std::env::var_os("GRANARY_TEST_CONTROL_SOCKET").unwrap();
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(HANG)).unwrap();
    let first = receive_message(&mut stream);
    assert!(
        matches!(first, granary_core::mount_control::Message::Hello(_)),
        "{first:?}"
    );
}

/// Waits until a real mount by name of `owner` has its control socket and its
/// record, and its control service serves it.
#[cfg(not(feature = "conformance-breakage"))]
fn wait_configured_mount_ready(mounted: &mut MountedChild, owner: u32) {
    let started = std::time::Instant::now();
    while started.elapsed() < HANG {
        let rows = mount_table::control_mounts(&mounted.target).unwrap();
        if let [row] = rows.as_slice() {
            assert!(row.configured);
            assert_eq!(row.owner, owner);
            let [socket, record] =
                ["sock", "mount"].map(|suffix| control_fixture_path(&mounted.target, *row, suffix));
            // Not one that an earlier mount at this path has left.
            let mark = format!("\nmark={}\n", row.identity.mark().unwrap());
            if socket.exists()
                && std::fs::read_to_string(record).is_ok_and(|record| record.contains(&mark))
                && greets(owner, &socket)
            {
                return;
            }
        }
        let status = mounted.child.as_mut().unwrap().0.try_wait().unwrap();
        assert!(
            status.is_none(),
            "mount child exited before readiness: {status:?}"
        );
        pause(std::time::Duration::from_millis(10));
    }
    panic!("mount by name did not publish its socket and record and serve it within {HANG:?}");
}

/// Publishes a small tree and serves both volumes on a single loopback peer.
#[cfg(not(feature = "conformance-breakage"))]
fn configured_mount_peer(
    runtime: &tokio::runtime::Runtime,
    base: &Path,
    replay: Arc<std::sync::atomic::AtomicBool>,
) -> http_fixture::LoopbackTls {
    configured_mount_peer_with_status(runtime, base, replay, |_| None)
}

/// Serves real publications, with a caller-selected status for a request.
#[cfg(not(feature = "conformance-breakage"))]
fn configured_mount_peer_with_status(
    runtime: &tokio::runtime::Runtime,
    base: &Path,
    replay: Arc<std::sync::atomic::AtomicBool>,
    status: impl Fn(&str) -> Option<u16> + Send + Sync + 'static,
) -> http_fixture::LoopbackTls {
    use granary_client::mount_test_fixture::{ReadRoutes, serve_read};
    use granary_store::{backend::GranaryStore, crypto::SigningKey};
    use object_store::memory::InMemory;

    let live = Arc::new(InMemory::new());
    let store = granary_client::Store::open(&base.join("store")).unwrap();
    let source = base.join("source");
    std::fs::create_dir(&source).unwrap();
    let key = SigningKey::from_seed(&[7; 32]).unwrap();
    let remote = GranaryStore::new(Arc::clone(&live));
    let publish = |volume: &str, content: &[u8], secs| {
        std::fs::write(source.join("release"), content).unwrap();
        runtime
            .block_on(granary_client::publish(
                &remote,
                &store,
                &source,
                &vol(volume),
                &key,
                &granary_core::identity::WriterIdentity::from_bytes(*b"configured-mount"),
                granary_core::root::Timestamp { secs, nanos: 0 },
                granary_client::Policy::default(),
            ))
            .unwrap()
            .seq
    };
    assert_eq!(publish("docs", b"manual", 1_765_000_000), 1);
    assert_eq!(publish("tools", b"old tools", 1_765_000_000), 1);
    let old = Arc::new(GranaryStore::new(live.fork()));
    assert_eq!(publish("tools", b"new tools", 1_765_000_060), 2);
    let current = Arc::new(GranaryStore::new(live.fork()));
    let status = Arc::new(status);
    let server = http_fixture::LoopbackTls::start(runtime, move || {
        let old = Arc::clone(&old);
        let current = Arc::clone(&current);
        let replay = Arc::clone(&replay);
        let status = Arc::clone(&status);
        move |request: hyper::Request<_>| {
            let docs = request.uri().path().starts_with("/volume/docs/");
            let server = if replay.load(Ordering::SeqCst) {
                Arc::clone(&old)
            } else {
                Arc::clone(&current)
            };
            let refusal = status(request.uri().path());
            async move {
                if let Some(status) = refusal {
                    return Ok(hyper::Response::builder()
                        .status(status)
                        .body(http_body_util::Full::default())
                        .unwrap());
                }
                serve_read(
                    &server,
                    if docs { "docs" } else { "tools" },
                    ReadRoutes::Mount,
                    &request,
                )
                .await
            }
        }
    });
    for volume in ["docs", "tools"] {
        install_mount_card(base, &format!("example.com/{volume}"), |card| {
            card.endpoint.clone_from(&server.endpoint);
            card.pins = vec![server.pin];
            card.publisher_key = *key.public_key();
        });
    }
    server
}

/// Runs `gran umount` in a process whose standard error the parent reads.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
#[ignore = "child of the tests that mount by name"]
fn daemon_linux_umount_by_name_child() {
    let target = PathBuf::from(std::env::var_os("GRANARY_TEST_CONFIGURED_TARGET").unwrap());
    assert_eq!(
        cmd_umount(&target, &mut std::io::sink()),
        mount_exit_code(MountOutcome::RuntimeFailure)
    );
}

/// Runs `gran umount`, checks that it ends with exit code 1, and returns what it
/// prints.
#[cfg(not(feature = "conformance-breakage"))]
#[track_caller]
fn umount_ending_with_1(change: impl FnOnce(&mut std::process::Command)) -> String {
    let mut command = test_command();
    command.args([
        "--ignored",
        "--exact",
        "attach::tests::daemon_linux::daemon_linux_umount_by_name_child",
        "--nocapture",
    ]);
    change(&mut command);
    let output = command.output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    stderr
}

/// The command that unmounts `target` as this user, for [`umount_ending_with_1`].
#[cfg(not(feature = "conformance-breakage"))]
fn umount_as(owner: u32, target: &Path) -> impl FnOnce(&mut std::process::Command) {
    move |command| {
        command
            .uid(owner)
            .gid(owner)
            .env("GRANARY_TEST_CONFIGURED_TARGET", target);
    }
}

/// Checks that `gran umount` by `owner` refuses for this reason, gives the
/// command to check the mount, and changes nothing at the path.
#[cfg(not(feature = "conformance-breakage"))]
#[track_caller]
fn assert_refused(owner: u32, target: &Path, reason: &str) -> String {
    let before = rows_at(target);
    let stderr = umount_ending_with_1(umount_as(owner, target));
    assert!(stderr.contains(reason), "expected {reason:?}: {stderr}");
    assert!(stderr.contains(&inspect_mounts(target)), "{stderr}");
    assert_eq!(rows_at(target), before);
    stderr
}

/// [`assert_refused`] for a mount by name, which also names the command to
/// remove it.
#[cfg(not(feature = "conformance-breakage"))]
#[track_caller]
fn assert_umount_refuses(owner: u32, target: &Path, reason: &str) -> String {
    let stderr = assert_refused(owner, target, reason);
    assert!(
        stderr.contains(&configured_unmount_guidance(target)),
        "{stderr}"
    );
    stderr
}

/// The mount ID, the kind and the source of every mount at `path`.
#[cfg(not(feature = "conformance-breakage"))]
fn rows_at(path: &Path) -> Vec<(u32, bool, Vec<u8>)> {
    let table = std::fs::read("/proc/self/mountinfo").unwrap();
    granary_fuse::mountinfo_rows_at(&table, path)
        .unwrap()
        .into_iter()
        .map(|row| (row.mount_id, row.fuse, row.source.to_vec()))
        .collect()
}

/// Runs `mount` or `umount` with these arguments.
#[track_caller]
fn run_mount_tool(tool: &str, args: &[&OsStr]) {
    assert!(
        std::process::Command::new(tool)
            .args(args)
            .status()
            .unwrap()
            .success(),
        "{tool} {args:?}"
    );
}

/// Mounts an empty tmpfs that shows `source` in the mount table.
#[track_caller]
fn mount_tmpfs(source: &str, target: &Path) {
    let [kind, source] = ["tmpfs", source].map(OsStr::new);
    run_mount_tool(
        "mount",
        &[OsStr::new("-t"), kind, source, target.as_os_str()],
    );
}

/// Exercises real FUSE mounts against two signed volumes on a private test machine.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one mount lifecycle exercises admission, serving, stacked mounts, cache reuse and a crash"
)]
fn daemon_linux_mount_by_name() {
    if !require_root("daemon_linux_mount_by_name") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let replay = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = configured_mount_peer(&runtime, &scratch.0, Arc::clone(&replay));
    let other = scratch.0.join("other-type");
    std::fs::create_dir(&other).unwrap();
    let _cleanup_other = MountedChild {
        child: None,
        target: other.clone(),
    };
    mount_tmpfs("example.com/tools", &other);
    assert_eq!(cmd_umount_linux(&other, 0), MountOutcome::RuntimeFailure);
    assert!(mount_table::control_mounts(&other).is_err());
    run_mount_tool("umount", &[other.as_os_str()]);
    let [tools_files, _docs_files] =
        ["tools", "docs"].map(|volume| ControlFiles::new(&scratch.0.join(volume), 0));
    let mut tools = start_configured_mount(&scratch.0, "tools", 2);
    let mut docs = start_configured_mount(&scratch.0, "docs", 1);
    let rows = rows_at;
    assert!(
        matches!(rows(&tools.target).as_slice(), [(_, true, source)] if source == b"example.com/tools")
    );
    assert!(
        matches!(rows(&docs.target).as_slice(), [(_, true, source)] if source == b"example.com/docs")
    );
    assert_eq!(
        std::fs::read(docs.target.join("release")).unwrap(),
        b"manual"
    );
    let reader = std::process::Command::new("timeout")
        .args(["10", "/bin/cat"])
        .arg(tools.target.join("release"))
        .uid(65534)
        .gid(65534)
        .output()
        .unwrap();
    assert!(reader.status.success(), "{reader:?}");
    assert_eq!(reader.stdout, b"new tools");

    let foreign_stays = |target: &Path| {
        let foreign = granary_fuse::spawn_session(
            empty_mount_snapshot(true, 0).unwrap(),
            LiveBackend::default(),
            1,
            granary_fuse::MountWritability::ReadOnly,
            target,
            &granary_fuse::session_config_with_source(false, "example.com/docs"),
        )
        .unwrap();
        let before = rows(target);
        assert!(matches!(before.as_slice(), [(_, true, source)] if source == b"example.com/docs"));
        assert_eq!(cmd_umount_linux(target, 0), MountOutcome::RuntimeFailure);
        assert_eq!(rows(target), before);
        drop(foreign);
    };
    let attempt_target = scratch.0.join("retry");
    std::fs::create_dir(&attempt_target).unwrap();
    let attempt = |target: &Path| {
        let args = parse_mount(&[
            osstr("example.com/tools"),
            target.into(),
            osstr("--cache-dir"),
            scratch.0.join("cache/example.com/tools").into(),
        ])
        .unwrap();
        let messages = RefCell::new(Vec::new());
        let result = mount_attempt(
            &args,
            &process_credentials(),
            &granary_client::VolumeCards::new(scratch.0.clone(), 0),
            &boot::Places::system(),
            |_| None,
            &mut std::io::sink(),
            &|line| messages.borrow_mut().push(line.to_string()),
        );
        assert!(
            matches!(result, Err(MountRefusal::SessionOpen)),
            "{result:?}"
        );
        messages.into_inner().join("\n")
    };
    foreign_stays(&attempt_target);
    assert!(rows(&attempt_target).is_empty());
    let busy = attempt(&attempt_target);
    assert!(busy.contains("after that process has ended") && busy.contains("--seq, followed by"));

    for expected_fuse in [false, true] {
        if expected_fuse {
            let tools = tools.target.as_os_str();
            run_mount_tool("mount", &[OsStr::new("--bind"), tools, tools]);
        } else {
            mount_tmpfs("example.com/tools", &tools.target);
        }
        assert_eq!(rows(&tools.target).len(), 2);
        if expected_fuse {
            assert_umount_refuses(0, &tools.target, "exactly one GranaryFS mount row");
        } else {
            assert_refused(0, &tools.target, "a mount that is not GranaryFS's");
        }
        run_mount_tool("umount", &[tools.target.as_os_str()]);
    }
    assert_eq!(
        cmd_umount(&tools.target, &mut std::io::sink()),
        ExitCode::SUCCESS
    );
    assert!(tools.child.as_mut().unwrap().wait().success());
    assert!(rows(&tools.target).is_empty());
    let [lock, _, record] = &tools_files.0;
    assert!(
        lock.exists() && !record.exists(),
        "an ordinary stop keeps the lock file and removes the record"
    );
    replay.store(true, Ordering::SeqCst);
    let stale = attempt(&tools.target);
    assert!(stale.contains("Mount refused sequence 1"));
    assert!(stale.contains("--seq, followed by") && stale.contains("trusted release record"));
    assert!(rows(&tools.target).is_empty());
    assert!(server.accepts() > 0);

    kill_server(&mut docs);
    assert_eq!(
        cmd_umount_linux(&docs.target, 0),
        MountOutcome::RuntimeFailure,
        "the shutdown outcome is unknown"
    );
    assert!(rows(&docs.target).is_empty());

    foreign_stays(&docs.target);
}

/// Kills the serving process of a mount by name, which stays in the mount table.
#[cfg(not(feature = "conformance-breakage"))]
#[track_caller]
fn kill_server(mounted: &mut MountedChild) {
    let mut child = mounted.child.take().unwrap();
    child.0.kill().unwrap();
    assert!(!child.wait().success());
    assert_eq!(rows_at(&mounted.target).len(), 1);
}

/// The error number of [`granary_fuse::expire_once`]. `None` says that it
/// unmounted the mount.
#[cfg(not(feature = "conformance-breakage"))]
fn expire_once(target: &Path) -> Option<i32> {
    let result = granary_fuse::expire_once(target).map_err(std::io::Error::from);
    result.err().and_then(|error| error.raw_os_error())
}

/// Root removes a mount whose server was killed, however its path is written.
/// Reading the mountpoint itself fails there.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_umount_removes_a_dead_mount_by_name() {
    if !require_root("daemon_linux_umount_removes_a_dead_mount_by_name") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&scratch.0, scratch.0.join("linked")).unwrap();
    let files = ControlFiles::new(&target, 0);
    let [lock, _, record] = &files.0;
    let mut cases = 0;
    for (spelled, marked) in [
        (target.clone(), false),
        // Marked by something else before: the first call already removes it.
        (target.clone(), true),
        (PathBuf::from("docs"), false),
        (scratch.0.join("docs/"), false),
        (scratch.0.join("linked/docs"), false),
    ] {
        let mut mounted = spawn_configured_mount(
            configured_mount_command(&scratch.0, "docs", 1),
            target.clone(),
            0,
        );
        kill_server(&mut mounted);
        assert!(std::fs::read_dir(&target).is_err(), "the mount is dead");
        if marked {
            assert_eq!(expire_once(&target), Some(libc::EAGAIN));
        }
        let stderr = umount_ending_with_1(|command| {
            command
                .env("GRANARY_TEST_CONFIGURED_TARGET", &spelled)
                .current_dir(&scratch.0);
        });
        assert!(
            stderr.contains(DETACHED_WITHOUT_OUTCOME),
            "{}: {stderr}",
            spelled.display()
        );
        assert!(rows_at(&target).is_empty(), "{}", spelled.display());
        assert!(lock.exists() && !record.exists());
        cases += 1;
    }
    assert_eq!(cases, 5);
    let stderr = umount_ending_with_1(|command| {
        command.env("GRANARY_TEST_CONFIGURED_TARGET", &target);
    });
    assert!(stderr.contains("refusing"), "{stderr}");
}

/// Nothing is unmounted while the server lives, without the exact record, or
/// with anything else in the way.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one dead mount goes through every refusal, so each shows that the one before changed nothing"
)]
fn daemon_linux_umount_leaves_a_mount_that_it_cannot_prove() {
    const NOT_THE_RECORDED: &str = "this mount is not the one that gran mount recorded here";
    const NO_RECORD: &str = "gran mount left no usable record for this mount";
    if !require_root("daemon_linux_umount_leaves_a_mount_that_it_cannot_prove") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let files = ControlFiles::new(&scratch.0.join("docs"), 0);
    let [lock, _, record] = &files.0;
    let mut mounted = start_configured_mount(&scratch.0, "docs", 1);
    let target = mounted.target.clone();

    // Stopped but alive: it answers nothing, and its lock says that it lives.
    let pid = mounted.child.as_ref().unwrap().0.id();
    send_signal("STOP", pid);
    let started = std::time::Instant::now();
    let stderr = assert_umount_refuses(
        0,
        &target,
        "the serving process still runs but does not answer",
    );
    let again = shell_word(target.as_os_str()).unwrap();
    assert!(
        stderr.contains(&format!("then run `gran umount {again}`\n")),
        "{stderr}"
    );
    assert!(started.elapsed() < HANG);

    send_signal("CONT", pid);
    let in_use = std::fs::File::open(target.join("release")).unwrap();
    kill_server(&mut mounted);
    let stderr = assert_umount_refuses(
        0,
        &target,
        "An open file or another mount can be in the way",
    );
    // The command went as far as the call that the open file refuses, and one
    // more such call is refused too.
    assert!(stderr.contains("umount2 failed: EBUSY"), "{stderr}");
    assert_eq!(expire_once(&target), Some(libc::EBUSY));
    drop(in_use);

    let saved = std::fs::read(record).unwrap();
    let text = String::from_utf8(saved.clone()).unwrap();
    let mark = text
        .lines()
        .find_map(|line| line.strip_prefix("mark="))
        .unwrap();
    let boot = text.lines().nth(1).unwrap();
    let mut cases = 0;
    for changed in [
        text.replace(mark, "1073741824"),
        text.replace(boot, "boot=00000000-0000-0000-0000-000000000000"),
        text.replace("example.com/docs", "example.com/tools"),
        text.replace("user=0", "user=1"),
        text.get(..text.len() - 1).unwrap().to_owned(),
        format!("{text}\n"),
        String::new(),
    ] {
        assert_ne!(changed, text);
        std::fs::write(record, changed).unwrap();
        assert_umount_refuses(0, &target, NOT_THE_RECORDED);
        cases += 1;
    }
    assert_eq!(cases, 7);
    std::fs::write(record, &saved).unwrap();

    std::fs::set_permissions(record, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_umount_refuses(0, &target, NO_RECORD);
    std::fs::set_permissions(record, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::chown(record, Some(1), None).unwrap();
    assert_umount_refuses(0, &target, NO_RECORD);
    std::os::unix::fs::chown(record, Some(0), None).unwrap();

    // Without the record as after a kill between the mount and the record.
    let aside = scratch.0.join("aside");
    for file in [record, lock] {
        std::fs::copy(file, &aside).unwrap();
        std::fs::remove_file(file).unwrap();
        assert_umount_refuses(0, &target, NO_RECORD);
        std::os::unix::fs::symlink(&aside, file).unwrap();
        assert_umount_refuses(0, &target, NO_RECORD);
        std::fs::remove_file(file).unwrap();
        std::fs::copy(&aside, file).unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let held = std::fs::File::open(lock).unwrap();
    held.lock().unwrap();
    assert_umount_refuses(0, &target, "or another gran umount is at work here");
    drop(held);

    // On top: a GranaryFS source, so that only the number of mounts refuses it.
    run_mount_tool(
        "mount",
        &[OsStr::new("--bind"), target.as_os_str(), target.as_os_str()],
    );
    assert_umount_refuses(0, &target, "exactly one GranaryFS mount row");
    run_mount_tool("umount", &[target.as_os_str()]);
    mount_tmpfs("tmpfs", &target);
    assert_refused(0, &target, "a mount that is not GranaryFS's");
    run_mount_tool("umount", &[target.as_os_str()]);

    // A foreign mount takes the place while the record is still there.
    run_mount_tool("umount", &[target.as_os_str()]);
    let mut cases = 0;
    for (marked, expired) in [(false, false), (true, false), (true, true)] {
        let mut config = granary_fuse::session_config_with_source(false, "example.com/docs");
        if marked {
            let mark = granary_fuse::MountMark::draw(
                &mut granary_net::secure_random::OsSecureRandom::new(),
            )
            .unwrap();
            config.mount_options.push(mark.mount_option());
        }
        let foreign = granary_fuse::spawn_session(
            empty_mount_snapshot(true, 0).unwrap(),
            LiveBackend::default(),
            1,
            granary_fuse::MountWritability::ReadOnly,
            &target,
            &config,
        )
        .unwrap();
        if expired {
            assert_eq!(expire_once(&target), Some(libc::EAGAIN));
        }
        assert_umount_refuses(
            0,
            &target,
            if marked {
                NOT_THE_RECORDED
            } else {
                "this mount does not carry the mark of gran mount"
            },
        );
        assert_eq!(std::fs::read(record).unwrap(), saved);
        drop(foreign);
        assert!(rows_at(&target).is_empty());
        cases += 1;
    }
    assert_eq!(cases, 3);
}

/// Without its record a mount by name does not start, and none stays behind.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_mount_by_name_needs_its_record() {
    if !require_root("daemon_linux_mount_by_name_needs_its_record") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    std::fs::create_dir(&target).unwrap();
    let files = ControlFiles::new(&target, 0);
    let [lock, _, record] = &files.0;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(lock.parent().unwrap())
        .unwrap();
    // A directory in place of the file that the record is staged in.
    let staged = record.with_extension("mount.new");
    std::fs::create_dir(&staged).unwrap();
    let output = configured_mount_command(&scratch.0, "docs", 1).output();
    std::fs::remove_dir(&staged).unwrap();
    let output = output.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("gran mount: the record for gran umount cannot be saved: ")
            && !stderr.contains(&left_mount_diagnostic(&target)),
        "{stderr}"
    );
    assert!(rows_at(&target).is_empty());

    // The lock comes before the mount.
    let held = std::fs::File::open(lock).unwrap();
    held.lock().unwrap();
    let output = configured_mount_command(&scratch.0, "docs", 1)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("control endpoint is locked by another daemon"),
        "{stderr}"
    );
    assert!(rows_at(&target).is_empty() && !record.exists());
}

/// A user other than root removes their own dead mount through `fusermount`,
/// and root does not remove it for them.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_umount_removes_a_dead_mount_of_another_user() {
    // fusermount wants a user name. Every system has one for this ID, and no other test uses it.
    const OWNER: u32 = 1;
    if !require_root("daemon_linux_umount_removes_a_dead_mount_of_another_user") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    let target = scratch.0.join("docs");
    for owned in [&target, &scratch.0.join("cache")] {
        std::fs::create_dir(owned).unwrap();
        std::os::unix::fs::chown(owned, Some(OWNER), Some(OWNER)).unwrap();
    }
    let user_runtime = UserRuntime::new(OWNER);
    let files = ControlFiles::new(&target, OWNER);
    let [_, _, record] = &files.0;
    let start = || {
        let mut command = configured_mount_command(&scratch.0, "docs", 1);
        command
            .uid(OWNER)
            .gid(OWNER)
            .env("HOME", scratch.0.join("cache"));
        spawn_configured_mount(command, target.clone(), OWNER)
    };
    let mut mounted = start();
    let in_use = OwnedChild(
        std::process::Command::new("sleep")
            .arg("300")
            .stdin(std::process::Stdio::null())
            .uid(OWNER)
            .gid(OWNER)
            .current_dir(&target)
            .spawn()
            .unwrap(),
    );
    kill_server(&mut mounted);
    assert_umount_refuses(0, &target, "mount belongs to another uid");

    let refused = |reason: &str| {
        assert_umount_refuses(OWNER, &target, reason);
    };
    refused("An open file or another mount can be in the way");
    drop(in_use);

    // An unused mount on top, which fusermount would remove instead.
    mount_tmpfs("tmpfs", &target);
    assert_refused(OWNER, &target, "a mount that is not GranaryFS's");
    run_mount_tool("umount", &[target.as_os_str()]);

    // The last logout removes the runtime directory of a user.
    let away = RenamedAway::new(&user_runtime.path);
    refused("gran mount left no usable record for this mount");
    away.restore();

    let saved = std::fs::read(record).unwrap();
    std::fs::write(record, b"").unwrap();
    refused("this mount is not the one that gran mount recorded here");
    std::fs::write(record, saved).unwrap();

    let stderr = umount_ending_with_1(umount_as(OWNER, &target));
    assert!(stderr.contains(DETACHED_WITHOUT_OUTCOME), "{stderr}");
    assert!(rows_at(&target).is_empty() && !record.exists());
}

/// Moves a directory aside until [`Self::restore`], or until a failed assertion.
#[cfg(not(feature = "conformance-breakage"))]
struct RenamedAway {
    path: PathBuf,
    aside: PathBuf,
}
#[cfg(not(feature = "conformance-breakage"))]
impl RenamedAway {
    fn new(path: &Path) -> Self {
        let aside = path.with_extension("gone");
        std::fs::rename(path, &aside).unwrap();
        Self {
            path: path.to_owned(),
            aside,
        }
    }

    fn restore(self) {
        std::fs::rename(&self.aside, &self.path).unwrap();
    }
}
#[cfg(not(feature = "conformance-breakage"))]
impl Drop for RenamedAway {
    fn drop(&mut self) {
        // Nothing is there any more after `restore`.
        let _ = std::fs::rename(&self.aside, &self.path);
    }
}

/// Mounts the new folder `name` of a test on itself with this propagation, so
/// that mounts inside do not reach the other mounts of the machine.
#[cfg(not(feature = "conformance-breakage"))]
fn folder_mount(base: &Path, name: &str, propagation: &str) -> MountedChild {
    let folder = base.join(name);
    std::fs::create_dir(&folder).unwrap();
    let mounted = MountedChild {
        child: None,
        target: folder.clone(),
    };
    let folder = folder.as_os_str();
    run_mount_tool("mount", &[OsStr::new("--bind"), folder, folder]);
    // A bind mount joins the peers of the mount that it comes from.
    for propagation in ["--make-private", propagation] {
        run_mount_tool("mount", &[OsStr::new(propagation), folder]);
    }
    mounted
}

/// The record names the namespace of the service, so the host refuses a mount
/// that only reached it from there.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_umount_leaves_a_dead_mount_of_another_namespace() {
    if !require_root("daemon_linux_umount_leaves_a_dead_mount_of_another_namespace") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    // A shared folder of its own passes mounts on between the two namespaces.
    let shared = folder_mount(&scratch.0, "shared", "--make-shared");
    let target = shared.target.join("docs");
    std::fs::create_dir(&target).unwrap();
    let configured = configured_mount_command(&scratch.0, "docs", 1);
    let mut command = std::process::Command::new("unshare");
    command
        .args(["--mount", "--propagation", "unchanged"])
        .arg(std::env::current_exe().unwrap())
        .args(configured.get_args())
        .envs(
            configured
                .get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        )
        .env("GRANARY_TEST_CONFIGURED_TARGET", &target);
    // Dropped after the service, which can still write its files.
    let files;
    let mut mounted = MountedChild {
        child: Some(OwnedChild(command.spawn().unwrap())),
        target: target.clone(),
    };
    // `unshare` becomes the serving process after it has entered the namespace.
    let host = mount_table::mount_namespace().unwrap();
    let namespace = format!("/proc/{}/ns/mnt", mounted.child.as_ref().unwrap().0.id());
    let started = std::time::Instant::now();
    let mut waits = |what: &str| {
        let status = mounted.child.as_mut().unwrap().0.try_wait().unwrap();
        assert!(status.is_none(), "the service ended: {status:?}");
        assert!(started.elapsed() < HANG, "{what}");
        pause(std::time::Duration::from_millis(10));
    };
    let service = loop {
        let service = std::fs::metadata(&namespace).unwrap();
        let service = (service.dev(), service.ino());
        if service != host {
            break service;
        }
        waits("the service entered no namespace");
    };
    files = ControlFiles::in_namespace(&target, 0, service);
    while !files.0[2].exists() {
        waits("the service saved no record");
    }
    kill_server(&mut mounted);
    assert_umount_refuses(
        0,
        &target,
        "gran mount left no usable record for this mount",
    );
    assert!(files.0[2].exists(), "the record of the service stays");
}

/// The control thread can fail while the mount serves on. Its lock then shows
/// that the mount is alive.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_umount_leaves_a_mount_that_lost_its_control_thread() {
    if !require_root("daemon_linux_umount_leaves_a_mount_that_lost_its_control_thread") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    std::fs::create_dir(&target).unwrap();
    let files = ControlFiles::new(&target, 0);
    let [lock, socket, record] = &files.0;
    let breaks = scratch.0.join("breaks");
    let mut command = configured_mount_command(&scratch.0, "docs", 1);
    command.env(CONTROL_BREAKS, &breaks);
    let mut mounted = spawn_configured_mount(command, target.clone(), 0);
    std::fs::write(&breaks, b"").unwrap();
    let started = std::time::Instant::now();
    while socket.exists() {
        assert!(started.elapsed() < HANG, "the control thread did not end");
        pause(std::time::Duration::from_millis(10));
    }
    assert_umount_refuses(
        0,
        &target,
        "the serving process still runs but does not answer",
    );
    assert!(record.exists());
    assert_eq!(std::fs::read(target.join("release")).unwrap(), b"manual");

    // It still ends with its mount, and removes its record under its own lock.
    run_mount_tool("umount", &[target.as_os_str()]);
    let status = mounted.child.take().unwrap().wait();
    assert!(status.success(), "{status}");
    assert!(rows_at(&target).is_empty() && !record.exists());
    assert!(std::fs::File::open(lock).unwrap().try_lock().is_ok());
}

/// A mount that a second one of the same user has replaced, and one that was
/// moved, are not the mount that the command found first.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_umount_keeps_to_the_mount_that_it_found_first() {
    use dead_mount::{Failure, Removal, remove};
    if !require_root("daemon_linux_umount_keeps_to_the_mount_that_it_found_first") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    // A mount can only be moved out of a private one.
    let private = folder_mount(&scratch.0, "private", "--make-private");
    let [target, moved, copy] = ["docs", "moved", "copy"].map(|name| {
        let path = private.target.join(name);
        std::fs::create_dir(&path).unwrap();
        path
    });
    let files = ControlFiles::new(&target, 0);
    let record = &files.0[2];
    let start = || {
        let mut command = configured_mount_command(&scratch.0, "docs", 1);
        command.env("GRANARY_TEST_CONFIGURED_TARGET", &target);
        spawn_configured_mount(command, target.clone(), 0)
    };
    let seen = || mount_table::control_mounts(&target).unwrap()[0];

    let mut first = start();
    let first_seen = seen();
    kill_server(&mut first);
    run_mount_tool("umount", &[target.as_os_str()]);
    assert_eq!(remove(&target, &first_seen), Ok(Removal::AlreadyGone));
    let mut second = start();
    let second_seen = seen();
    kill_server(&mut second);
    let rows = rows_at(&target);
    assert_eq!(
        remove(&target, &first_seen),
        Err(Failure::NothingUnmounted(
            "refusing: another mount took the place of the one that this command found first"
                .to_owned()
        ))
    );
    assert_eq!(rows_at(&target), rows);

    let move_mount = |from: &Path, to: &Path| {
        run_mount_tool(
            "mount",
            &[OsStr::new("--move"), from.as_os_str(), to.as_os_str()],
        );
    };
    move_mount(&target, &moved);
    assert_eq!(
        remove(&target, &second_seen),
        Err(Failure::NothingUnmounted(
            "refusing: the mount was moved and is now at another path".to_owned()
        ))
    );
    assert!(record.exists(), "a moved mount keeps its record");
    move_mount(&moved, &target);

    // The same mount at a second path keeps its record too.
    let third = {
        assert_eq!(remove(&target, &second_seen), Ok(Removal::Detached));
        assert!(!record.exists() && rows_at(&target).is_empty());
        let mut third = start();
        run_mount_tool(
            "mount",
            &[OsStr::new("--bind"), target.as_os_str(), copy.as_os_str()],
        );
        kill_server(&mut third);
        third
    };
    let stderr = umount_ending_with_1(umount_as(0, &third.target));
    assert!(
        stderr.contains(
            "an unmount at this path succeeded, and the recorded mount is listed at another path"
        ),
        "{stderr}"
    );
    assert!(rows_at(&target).is_empty() && record.exists());
    assert_eq!(rows_at(&copy).len(), 1);
}

/// A real kill between the mount and its record, and a mount that covers a new
/// one in the same moment.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_a_start_that_ends_before_its_record_leaves_other_mounts_alone() {
    if !require_root("daemon_linux_a_start_that_ends_before_its_record_leaves_other_mounts_alone") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    std::fs::create_dir(&target).unwrap();
    let files = ControlFiles::new(&target, 0);
    let record = &files.0[2];
    let log = scratch.0.join("log");
    let start = |name: &str| {
        let reached = scratch.0.join(name);
        let mut command = configured_mount_command(&scratch.0, "docs", 1);
        command
            .env(RECORD_BARRIER, &reached)
            .stderr(std::fs::File::create(&log).unwrap());
        let mut mounted = MountedChild {
            child: Some(OwnedChild(command.spawn().unwrap())),
            target: target.clone(),
        };
        wait_owner_ready(mounted.child.as_mut().unwrap(), &reached);
        assert!(rows_at(&target).len() == 1 && !record.exists());
        (mounted, reached.with_extension("go"))
    };

    let (mut mounted, _) = start("killed");
    // Not ready before its record, so it accepts no request to stop.
    let stderr = assert_umount_refuses(0, &target, "refusing: expected control Hello");
    assert!(
        stderr.contains("the serving process still runs but does not answer"),
        "{stderr}"
    );
    kill_server(&mut mounted);
    assert!(!record.exists());
    assert_umount_refuses(
        0,
        &target,
        "gran mount left no usable record for this mount",
    );
    drop(mounted);
    assert!(rows_at(&target).is_empty());

    let (mut mounted, go) = start("covered");
    mount_tmpfs("tmpfs", &target);
    let covered = rows_at(&target);
    std::fs::write(go, b"").unwrap();
    assert!(!mounted.child.take().unwrap().wait().success());
    let stderr = std::fs::read_to_string(&log).unwrap();
    assert!(
        stderr.contains(
            "gran mount: the record for gran umount cannot be saved: refusing: the target \
             carries a mount that is not GranaryFS's\n"
        ) && stderr.contains(&left_mount_diagnostic(&target)),
        "{stderr}"
    );
    assert_eq!(covered.len(), 2);
    assert_eq!(rows_at(&target), covered, "neither mount was removed");
    run_mount_tool("umount", &[target.as_os_str()]);
}

/// A mount inside a dead mount keeps it in place.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_umount_leaves_a_dead_mount_with_a_mount_inside() {
    if !require_root("daemon_linux_umount_leaves_a_dead_mount_with_a_mount_inside") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let _files = ControlFiles::new(&scratch.0.join("docs"), 0);
    let mut mounted = start_configured_mount(&scratch.0, "docs", 1);
    let inside = mounted.target.join("release");
    run_mount_tool(
        "mount",
        &[
            OsStr::new("--bind"),
            scratch.0.join("source/release").as_os_str(),
            inside.as_os_str(),
        ],
    );
    kill_server(&mut mounted);
    assert_umount_refuses(
        0,
        &mounted.target,
        "another mount is on top of this one or inside it",
    );
    assert_eq!(
        gran_status::state_at(&mounted.target),
        crate::attach::status::State::ProcessGone { removable: false }
    );
    assert_eq!(rows_at(&inside).len(), 1);
}

/// The connection to a daemon can end at any point of the exchange. Once its
/// lock is free, the mount is dead all the same.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
fn daemon_linux_umount_goes_on_after_a_lost_connection() {
    use granary_core::mount_control::{Hello, Message, Mode};
    use std::io::Write as _;
    if !require_root("daemon_linux_umount_goes_on_after_a_lost_connection") {
        return;
    }
    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("docs");
    std::fs::create_dir(&target).unwrap();
    let files = ControlFiles::new(&target, 0);
    let [_, socket, record] = &files.0;
    let mut cases = 0;
    for asked_to_stop in [false, true] {
        let mut mounted = spawn_configured_mount(
            configured_mount_command(&scratch.0, "docs", 1),
            target.clone(),
            0,
        );
        let key = mount_table::control_mounts(&target).unwrap()[0].key;
        kill_server(&mut mounted);
        // In place of the daemon, for the part of the exchange before its end.
        std::fs::remove_file(socket).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let daemon = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            if !asked_to_stop {
                return None;
            }
            let hello = Message::Hello(Hello {
                instance: [7; 16],
                key,
                mode: Mode::ReadOnly,
            });
            stream.write_all(&control::test_frame(&hello)).unwrap();
            Some(receive_message(&mut stream))
        });
        let stderr = umount_ending_with_1(umount_as(0, &target));
        assert_eq!(
            daemon.join().unwrap(),
            asked_to_stop.then_some(Message::Stop {
                instance: [7; 16],
                key
            })
        );
        assert!(stderr.contains(DETACHED_WITHOUT_OUTCOME), "{stderr}");
        assert!(rows_at(&target).is_empty() && !record.exists());
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// Exercises util-linux argument translation with a helper only this test sees in /sbin.
#[cfg(not(feature = "conformance-breakage"))]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the same private mount helper must serve both working-directory cases"
)]
fn daemon_linux_mount_gran_by_name() {
    if !require_root("daemon_linux_mount_gran_by_name") {
        return;
    }
    let test = "attach::tests::daemon_linux::daemon_linux_mount_gran_by_name";
    let helpers = std::env::var_os("GRANARY_TEST_MOUNT_GRAN_PRIVATE");
    let Some(helpers) = helpers else {
        let scratch = MountScratchDir::new();
        let helpers = scratch.0.join("sbin");
        std::fs::create_dir(&helpers).unwrap();
        let helper = helpers.join("mount.gran");
        std::fs::write(
            &helper,
            r#"#!/bin/sh
set -eu
printf '%s\0' "$@" > "$GRANARY_TEST_CONFIGURED_ARGV.tmp"
mv -- "$GRANARY_TEST_CONFIGURED_ARGV.tmp" "$GRANARY_TEST_CONFIGURED_ARGV"
exec "$GRANARY_TEST_BINARY" --ignored --exact attach::tests::daemon_linux::daemon_linux_mount_by_name_child --nocapture
"#,
        ).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let binary = std::env::current_exe().unwrap();
        let status = std::process::Command::new("timeout")
            .args([
                "-k",
                "5",
                "90",
                "unshare",
                "--mount",
                "--propagation",
                "private",
                "/bin/sh",
                "-ec",
                // The helper joins the utilities of /sbin, which can be /usr/bin itself.
                "mount -t overlay -o \"lowerdir=$1:/sbin\" overlay /sbin; shift; exec \"$@\"",
                "mount-gran-test",
            ])
            .arg(&helpers)
            .arg(&binary)
            .args(["--exact", test, "--nocapture"])
            .env("GRANARY_TEST_MOUNT_GRAN_PRIVATE", &helpers)
            .env("GRANARY_TEST_BINARY", &binary)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "private mount helper test failed: {status}"
        );
        return;
    };
    assert_eq!(
        std::fs::read("/sbin/mount.gran").unwrap(),
        std::fs::read(Path::new(&helpers).join("mount.gran")).unwrap()
    );

    let scratch = MountScratchDir::new();
    let runtime = http_fixture::loopback_runtime();
    let _server = configured_mount_peer(&runtime, &scratch.0, Arc::default());
    let target = scratch.0.join("mounted");
    std::fs::create_dir(&target).unwrap();
    let _files = ControlFiles::new(&target, 0);
    let launch = |dir: &Path, capture: &Path| {
        let mut command = std::process::Command::new("mount");
        command
            .args(["-t", "gran", "example.com/tools"])
            .arg(&target)
            .args([
                "-o",
                &format!(
                    "foreground,cache_dir={}",
                    scratch.0.join("helper-cache").display()
                ),
            ])
            .current_dir(dir)
            .env("GRANARY_TEST_CONFIGURED_ROOT", &scratch.0)
            .env("GRANARY_TEST_CONFIGURED_ARGV", capture);
        command
    };
    let capture = scratch.0.join("helper-argv");
    let mut normal = spawn_configured_mount(launch(&scratch.0, &capture), target.clone(), 0);
    assert!(
        std::fs::read(&capture)
            .unwrap()
            .starts_with(b"example.com/tools\0")
    );
    assert_eq!(std::fs::read(target.join("release")).unwrap(), b"new tools");
    assert!(
        normal
            .child
            .as_mut()
            .unwrap()
            .0
            .try_wait()
            .unwrap()
            .is_none()
    );
    assert_eq!(cmd_umount_linux(&target, 0), MountOutcome::Clean);
    assert!(normal.child.as_mut().unwrap().wait().success());

    // The same evidence after a kill of the helper, which `mount` waits for.
    let mut killed = spawn_configured_mount(launch(&scratch.0, &capture), target.clone(), 0);
    let child = killed.child.as_mut().unwrap();
    let mount = child.0.id();
    let helper = std::fs::read_to_string(format!("/proc/{mount}/task/{mount}/children")).unwrap();
    send_signal("KILL", helper.trim().parse().unwrap());
    assert!(!child.wait().success());
    assert_eq!(rows_at(&target).len(), 1);
    assert_eq!(cmd_umount_linux(&target, 0), MountOutcome::RuntimeFailure);
    assert!(rows_at(&target).is_empty());

    let containing = scratch.0.join("containing");
    std::fs::create_dir_all(containing.join("example.com/tools")).unwrap();
    let capture = scratch.0.join("containing-argv");
    let mut from_containing = MountedChild {
        child: Some(OwnedChild(
            launch(&containing, &capture)
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        )),
        target: target.clone(),
    };
    wait_owner_ready(from_containing.child.as_mut().unwrap(), &capture);
    // Capture argv independently: versions that preserve the source should
    // still mount, while versions that canonicalize it must get the refusal.
    let args = std::fs::read(&capture).unwrap();
    if args.starts_with(b"example.com/tools\0") {
        wait_configured_mount_ready(&mut from_containing, 0);
        assert_eq!(std::fs::read(target.join("release")).unwrap(), b"new tools");
        assert_eq!(cmd_umount_linux(&target, 0), MountOutcome::Clean);
        assert!(from_containing.child.as_mut().unwrap().wait().success());
    } else {
        use std::io::Read as _;
        let expected = std::fs::canonicalize(containing.join("example.com/tools")).unwrap();
        assert_eq!(
            args.split(|byte| *byte == 0).next(),
            Some(expected.as_os_str().as_encoded_bytes())
        );
        let child = from_containing.child.as_mut().unwrap();
        // Read to the end first: a full pipe would keep the child from exiting.
        let mut error = String::new();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut error)
            .unwrap();
        assert!(!child.wait().success());
        assert!(
            error.contains("changed the source to an absolute path"),
            "{error}"
        );
        assert!(mount_table::control_mounts(&target).unwrap().is_empty());
    }
}

/// Gives each reader a separate inode so the kernel cannot share its page read.
fn read_mount_snapshot() -> granary_vfs::Snapshot {
    use granary_core::manifest::{DirEntry, EntryKind, FileGrains, GrainRef, Name};
    let bytes = b"data";
    let unpacked_len = u32::try_from(bytes.len()).unwrap();
    let entries: Vec<_> = (0..READ_ONLY_WORKERS)
        .map(|reader| DirEntry {
            name: Name::new(format!("data-{reader}").into_bytes()).unwrap(),
            kind: EntryKind::File {
                exec: false,
                size: u64::from(unpacked_len),
                grains: FileGrains::Inline(vec![GrainRef {
                    id: GrainId::of(bytes),
                    unpacked_len,
                }]),
            },
        })
        .collect();
    mount_snapshot(&entries, true, 0).unwrap()
}

/// Starts independent kernel reads and returns their completion channel.
fn start_readers(
    mountpoint: &Path,
    count: usize,
) -> std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (done, reads) = std::sync::mpsc::channel();
    for reader in 0..count {
        let path = mountpoint.join(format!("data-{reader}"));
        let done = done.clone();
        std::thread::spawn(move || {
            let _ = done.send(std::fs::read(path));
        });
    }
    reads
}

const HELD_NOTICE_CHILD: &str = "GRANARY_TEST_HELD_NOTICE_CHILD";
/// Whether that child ends by a stop signal: `true` or `false`.
const HELD_NOTICE_FORCED: &str = "GRANARY_TEST_HELD_NOTICE_FORCED";
const HELD_NOTICE_EXIT: i32 = 73;

/// Mounts a filesystem at `target` that never answers.
fn silent_mount(target: &Path) -> fuser::Session<impl fuser::Filesystem> {
    let (exit, _) = std::sync::mpsc::channel();
    let backend = DaemonBackend {
        session: LiveBackend::default(),
        cache_close: Arc::new(std::sync::Mutex::new(None)),
        exit,
    };
    let filesystem = granary_fuse::GranaryFs::new(
        empty_mount_snapshot(true, 0).unwrap(),
        backend,
        1,
        granary_fuse::MountWritability::ReadOnly,
    )
    .unwrap();
    // Nothing runs the session.
    fuser::Session::new(
        filesystem,
        target,
        &granary_fuse::session_config_with_source(false, "example.com/tools"),
    )
    .unwrap()
}

const ABORT_LOOKUP_CASE: &str = "GRANARY_TEST_ABORT_LOOKUP_CASE";
/// The exit code of a child that has finished its abort lookup case.
const ABORT_LOOKUP_EXIT: i32 = 74;

/// Runs one abort lookup case in a child whose mount changes stay private.
fn assert_abort_lookup(case: &str) {
    if !require_root(case) {
        return;
    }
    let mut child = OwnedChild(
        std::process::Command::new("unshare")
            .args(["--mount", "--propagation", "private"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "attach::tests::daemon_linux::daemon_linux_abort_lookup_child",
                "--nocapture",
            ])
            .env(ABORT_LOOKUP_CASE, case)
            .spawn()
            .unwrap(),
    );
    // A test program that finds no such test exits with 0.
    assert_eq!(
        child.wait().code(),
        Some(ABORT_LOOKUP_EXIT),
        "abort lookup case {case}"
    );
}

#[test]
fn daemon_linux_abort_lookup_refuses_a_covered_target() {
    assert_abort_lookup("covered-target");
}

#[test]
fn daemon_linux_abort_lookup_refuses_a_covered_connection() {
    assert_abort_lookup("covered-connection");
}

#[test]
fn daemon_linux_abort_lookup_refuses_a_covered_file() {
    assert_abort_lookup("covered-file");
}

/// An abort would let fuser unmount the cover, which the daemon left alone.
#[test]
fn daemon_linux_abort_lookup_offers_no_abort_after_a_refused_unmount() {
    assert_abort_lookup("refused-unmount");
}

#[test]
fn daemon_linux_abort_lookup_starts_under_its_own_cover() {
    assert_abort_lookup("own-cover");
}

/// Opens the real abort path with a cover on one part of the lookup.
#[test]
#[ignore = "launched in a private mount namespace by assert_abort_lookup"]
fn daemon_linux_abort_lookup_child() {
    let Ok(case) = std::env::var(ABORT_LOOKUP_CASE) else {
        return;
    };
    check_abort_lookup(&case);
    std::process::exit(ABORT_LOOKUP_EXIT);
}

/// Changes mounts below `/sys`, so it needs a private mount namespace.
fn check_abort_lookup(case: &str) {
    let control = Path::new("/sys/fs/fuse/connections");
    let scratch = crate::tests::ScratchDir::new();
    if case == "own-cover" {
        // Reveal the underlying sysfs directory as the new daemon's mountpoint.
        granary_fuse::detach_unmount(control).unwrap();
        let mounted = Daemon::start_read_only_at(scratch, control.to_owned(), None, None);
        assert!(mounted.daemon.open_root().metadata().unwrap().is_dir());
        mounted.daemon.signal();
        assert_eq!(mounted.daemon.exited(), MountOutcome::Clean);
        assert!(!mounted.daemon.listed());
        return;
    }

    let daemon = Daemon::start(committed(), false, Duration::ZERO, None);
    let target = &daemon.mountpoint;
    let identity = MountIdentity::capture(target).unwrap();
    drop(identity.open_abort(target).unwrap());
    match case {
        "covered-target" => {
            mount_tmpfs("abort-lookup-cover", target);
            let refused = identity.open_abort(target);
            granary_fuse::detach_unmount(target).unwrap();
            refused.unwrap_err();
        }
        "covered-connection" => {
            assert!(identity.connection_alive().unwrap());
            // Its number is not found below a bind mount of one connection.
            run_mount_tool(
                "mount",
                &[
                    OsStr::new("--bind"),
                    daemon.connection().as_os_str(),
                    control.as_os_str(),
                ],
            );
            let unknown = identity.connection_alive();
            granary_fuse::detach_unmount(control).unwrap();
            assert_eq!(unknown.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
            // Any request to this directory's filesystem would wait for a worker.
            let cover = silent_mount(&daemon.connection());
            let refused = identity.open_abort(target);
            let unknown = identity.connection_alive();
            drop(cover);
            assert_eq!(refused.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
            assert_eq!(unknown.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
        }
        "covered-file" => {
            let fifo = scratch.0.join("fifo");
            run_mount_tool("mkfifo", &[fifo.as_os_str()]);
            let abort = daemon.connection().join("abort");
            run_mount_tool(
                "mount",
                &[OsStr::new("--bind"), fifo.as_os_str(), abort.as_os_str()],
            );
            // A writable O_NONBLOCK open would get ENXIO before checking the mount ID.
            let refused = identity.open_abort(target);
            granary_fuse::detach_unmount(&abort).unwrap();
            assert_eq!(refused.unwrap_err().kind(), std::io::ErrorKind::NotFound);
        }
        "refused-unmount" => {
            mount_tmpfs("abort-lookup-cover", target);
            daemon.signal();
            assert_ne!(daemon.exited(), MountOutcome::Clean);
            assert!(set_exit_abort(None).is_none());
            granary_fuse::detach_unmount(target).unwrap();
            assert!(identity.listed().unwrap());
            granary_fuse::detach_unmount(target).unwrap();
            return;
        }
        _ => panic!("unknown abort lookup case {case}"),
    }
    daemon.signal();
    assert_eq!(daemon.exited(), MountOutcome::Clean);
}

/// Releases a failed child's blocked syscall before `OwnedChild` kills and reaps it.
struct AbortOnDrop(std::fs::File);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        use std::io::Write as _;

        let _ = self.0.write_all(b"1");
    }
}

/// An exit after the shutdown releases a READ that a blocked notice waits for.
#[test]
fn daemon_linux_exit_aborts_a_blocked_notice() {
    assert_exit_aborts_a_blocked_notice("daemon_linux_exit_aborts_a_blocked_notice", false);
}

/// So does the exit by a stop signal that ends the wait for an unmount helper.
#[test]
fn daemon_linux_forced_exit_aborts_a_blocked_notice() {
    assert_exit_aborts_a_blocked_notice("daemon_linux_forced_exit_aborts_a_blocked_notice", true);
}

/// Exit must release a buffered READ even when a kernel notice keeps the daemon alive.
fn assert_exit_aborts_a_blocked_notice(row: &str, forced: bool) {
    if !require_root(row) {
        return;
    }
    let neighbour = Daemon::start(committed(), false, Duration::ZERO, None);
    let scratch = crate::tests::ScratchDir::new();
    let mountpoint = scratch.0.join("mnt");
    let _files = ControlFiles::new(&mountpoint, 0);
    let mut command = signal_state_command(["SIGHUP", "default", "blocked", "none"]);
    command
        .args([
            "--ignored",
            "--exact",
            "attach::tests::daemon_linux::daemon_linux_exit_aborts_a_blocked_notice_child",
            "--nocapture",
        ])
        .env(HELD_NOTICE_CHILD, &scratch.0)
        .env(HELD_NOTICE_FORCED, forced.to_string())
        // Zero seconds: the first signal during the wait ends the process.
        .env("HELPER_TIMEOUT", "0");
    let mut mounted = MountedChild {
        child: Some(OwnedChild(command.spawn().unwrap())),
        target: mountpoint.clone(),
    };
    let child = mounted.child.as_mut().unwrap();
    wait_owner_ready(child, &scratch.0.join("ready"));
    // The child cannot start its notification until the parent sends a READ.
    let _cleanup = AbortOnDrop(
        std::fs::OpenOptions::new()
            .write(true)
            .open(Daemon::connection_path(&mountpoint).join("abort"))
            .unwrap(),
    );
    let reads = start_readers(&mountpoint, 1);
    if forced {
        assert_eq!(child.wait().signal(), Some(libc::SIGTERM));
    } else {
        assert_eq!(child.wait().code(), Some(HELD_NOTICE_EXIT));
    }
    let error = reads.recv_timeout(HANG).unwrap().unwrap_err();
    assert!(
        matches!(
            error.raw_os_error(),
            Some(libc::ECONNABORTED | libc::EIO | libc::ENOTCONN)
        ),
        "{error}"
    );
    drop(neighbour.open_root());
    neighbour.signal();
    assert_eq!(neighbour.exited(), MountOutcome::Clean);
}

/// Holds the session's sole READ reply and verifies its notice is blocked in the kernel.
#[test]
#[ignore = "launched by daemon_linux_exit_aborts_a_blocked_notice"]
fn daemon_linux_exit_aborts_a_blocked_notice_child() {
    let Some(directory) = std::env::var_os(HELD_NOTICE_CHILD).map(PathBuf::from) else {
        return;
    };
    let forced = std::env::var(HELD_NOTICE_FORCED).unwrap() == "true";
    if forced {
        stop_signals::watch().unwrap();
    }
    let mountpoint = directory.join("mnt");
    std::fs::create_dir(&mountpoint).unwrap();
    let (entered, reading) = std::sync::mpsc::channel();
    let (notifier, bound) = std::sync::mpsc::channel();
    let engine = Arc::new(FakeStop::answering(committed()));
    let daemon = Daemon::start_body(
        mountpoint.clone(),
        None,
        Some(Arc::clone(&engine)),
        #[cfg(feature = "overlay-fault-tests")]
        None,
        None,
        forced,
        move |serving| {
            let args = parse_mount(&mount_argv(&["--trust-server"])).unwrap();
            let explicit = args.explicit();
            let store = HttpStore::new(
                &explicit.endpoint,
                explicit.tls_pins.clone(),
                &AmbientNetwork,
            )
            .unwrap();
            DaemonSetup {
                backend: LiveBackend {
                    read_probe: Some(Arc::new(ReadProbe {
                        panics_on: None,
                        notices: std::sync::mpsc::channel().0,
                        stop: tokio::sync::watch::channel(false).1,
                        runtime: http_fixture::loopback_runtime(),
                        held_reply: None,
                        held_read: Some(entered),
                    })),
                    ..LiveBackend::default()
                },
                snapshot: read_mount_snapshot(),
                writability: granary_fuse::MountWritability::ReadOnly,
                config: granary_fuse::writable_session_config(),
                wire: MountWireSnapshot {
                    config: None,
                    handle: store.wire_bytes(),
                    endpoint: explicit.endpoint.clone(),
                    pinned_seq: None,
                },
                bind: Some(Box::new(move |mut view| {
                    notifier.send(view.take_notifier().unwrap()).unwrap();
                    let _ = serving.send(());
                    Ok(())
                })),
                stop: Some(engine),
                reads: None,
                store: PathBuf::from("store"),
                mode: granary_core::mount_control::Mode::Writable {
                    bound_seconds: 1,
                    store: b"store".to_vec(),
                },
                facts: None,
                keepalive: (),
                finish: |outcome| {
                    assert_eq!(outcome, MountOutcome::CacheCloseFailed);
                    drop(AbortAtExit);
                    std::process::exit(HELD_NOTICE_EXIT);
                },
            }
        },
    );
    daemon.wait_mounted();
    let ino = std::fs::metadata(mountpoint.join("data-0")).unwrap().ino();
    if forced {
        // The daemon hands over the file just before it waits for an unmount helper.
        let identity = MountIdentity::capture(&mountpoint).unwrap();
        set_exit_abort(Some(identity.open_abort(&mountpoint).unwrap()));
    }
    std::fs::write(directory.join("ready"), b"").unwrap();
    reading
        .recv_timeout(HANG)
        .expect("no READ reached the worker");
    wait_for_blocked_notice(bound.recv_timeout(HANG).unwrap(), ino);
    if forced {
        let _wait = stop_signals::HelperWait::start();
        // Not from the parent: starting `kill` there closes its copy of the file
        // being read, and that FLUSH would wait for the held worker.
        send_signal("TERM", std::process::id());
        pause(HANG);
        panic!("the stop signal did not end the child");
    }
    daemon.signal();
    panic!(
        "daemon returned instead of exiting the child: {:?}",
        daemon.exited()
    );
}

/// Starts a real inode invalidation and waits for its uninterruptible kernel sleep.
fn wait_for_blocked_notice(notifier: Arc<dyn granary_fuse::ViewNotifier>, ino: u64) {
    let (task, notifying) = std::sync::mpsc::channel();
    let notice = std::thread::spawn(move || {
        task.send(std::fs::read_link("/proc/thread-self").unwrap())
            .unwrap();
        notifier.inval_inode(ino)
    });
    let status = Path::new("/proc")
        .join(notifying.recv_timeout(HANG).unwrap())
        .join("status");
    let started = std::time::Instant::now();
    loop {
        assert!(
            !notice.is_finished(),
            "notice returned before the READ ended"
        );
        assert!(
            started.elapsed() < HANG,
            "notice never blocked in the kernel"
        );
        if stop_signals::read_status(status.to_str().unwrap())
            .unwrap()
            .lines()
            .any(|line| line.starts_with("State:\tD"))
        {
            break;
        }
        pause(Duration::from_millis(5));
    }
}

/// Holds a pool worker beyond the drain deadline after it has sent its reply.
#[derive(Debug)]
struct HeldPoolRead {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

/// Sends the read to the pool and gives its reply a terminal error.
#[derive(Debug)]
struct PooledReadError;

impl granary_fuse::ReadContent for PooledReadError {
    fn fetch_grain(
        &self,
        _: &GrainId,
        _: u32,
        pass: granary_fuse::ReadPass,
    ) -> Result<granary_fuse::ReadGrain, granary_vfs::GrainUnavailable> {
        if pass == granary_fuse::ReadPass::Local {
            return Ok(granary_fuse::ReadGrain::Miss);
        }
        Err(granary_vfs::GrainUnavailable::new("fixture read refused"))
    }
}

/// A clean kernel-session join cannot turn a pool drain timeout into a clean mount exit.
#[test]
fn daemon_linux_pool_timeout_fails_the_mount() {
    if !require_root("daemon_linux_pool_timeout_fails_the_mount") {
        return;
    }
    let (entered, fetching) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let ReadDaemon {
        daemon,
        identity,
        endings,
        ..
    } = Daemon::start_read_only(
        None,
        Some(Arc::new(HeldPoolRead {
            entered,
            release: std::sync::Mutex::new(released),
        })),
    );
    let readers = start_readers(&daemon.mountpoint, 1);
    fetching.recv_timeout(HANG).unwrap();
    assert_eq!(
        readers
            .recv_timeout(HANG)
            .unwrap()
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EIO)
    );
    daemon.signal();
    let outcome = daemon.exited();
    drop(release);
    assert_eq!(outcome, MountOutcome::CacheCloseFailed);
    assert!(!identity.listed().unwrap());
    assert_eq!(*endings.lock().unwrap(), ["abandon"]);
    assert!(
        daemon
            .mountpoint
            .with_file_name("cache")
            .join("guard")
            .exists()
    );
}

/// A panic on any of a read-only mount's four workers ends the mount, and
/// the daemon exits with a runtime failure and never shuts its cache down
/// cleanly. `run` joins its workers in order, so a panic on the first makes it
/// return while the others still serve, and one on a later worker it does not
/// notice by itself. A descriptor held open keeps the connection, and so the
/// other workers, alive past the unmount; the exit is the same.
#[test]
fn daemon_linux_a_panic_on_any_worker_ends_the_mount() {
    if !require_root("daemon_linux_a_panic_on_any_worker_ends_the_mount") {
        return;
    }
    for (worker, held) in [
        (PanicsOn::Later, false),
        (PanicsOn::First, false),
        (PanicsOn::Later, true),
    ] {
        let files;
        let ReadDaemon {
            daemon,
            identity,
            notices,
            endings,
        } = Daemon::start_read_only(Some(worker), None);
        files = ControlFiles::new(&daemon.mountpoint, 0);
        let lock = std::fs::File::open(&files.0[0]).unwrap();
        let descriptor = held.then(|| {
            let (opened, root) = std::sync::mpsc::channel();
            let target = daemon.mountpoint.clone();
            std::thread::spawn(move || {
                let _ = opened.send(std::fs::File::open(target));
            });
            root.recv_timeout(HANG)
                .expect("root open timed out")
                .unwrap()
        });
        let reads = start_readers(&daemon.mountpoint, READ_ONLY_WORKERS);
        let ReadNotice::Panicking(name) = notices.recv_timeout(HANG).expect("no intentional panic")
        else {
            panic!("expected an intentional worker panic");
        };
        match worker {
            PanicsOn::First => assert_eq!(name, "fuser-0"),
            PanicsOn::Later => assert!(
                matches!(name.as_str(), "fuser-1" | "fuser-2" | "fuser-3"),
                "{name}"
            ),
        }
        let outcome = daemon.exited();
        let listed = identity.listed().unwrap();
        // `run` returned at the panic, and other workers could still serve.
        assert!(lock.try_lock().is_err());
        drop(descriptor);
        for _ in 0..READ_ONLY_WORKERS {
            let read = reads.recv_timeout(HANG).expect("reader did not exit");
            assert!(
                matches!(
                    read.as_ref().err().and_then(std::io::Error::raw_os_error),
                    Some(libc::EIO | libc::ENOENT | libc::ENOTCONN | libc::ECONNABORTED)
                ),
                "{read:?}"
            );
        }
        // `destroy` runs when the last worker leaves, which can be after
        // `run` has returned.
        let started = std::time::Instant::now();
        while endings.lock().unwrap().is_empty() && started.elapsed() < HANG {
            pause(std::time::Duration::from_millis(5));
        }
        let endings = endings.lock().unwrap().clone();
        assert_eq!(
            (outcome, listed, endings.as_slice()),
            (MountOutcome::RuntimeFailure, false, &["abandon"][..]),
            "{worker:?}, held={held}"
        );
        let extra_notice = notices.try_recv();
        assert!(extra_notice.is_err(), "{extra_notice:?}");
    }
}

/// The daemon's stop signal wakes a fetch waiting inside a real FUSE read.
#[test]
fn daemon_linux_stop_reaches_a_waiting_fetch() {
    if !require_root("daemon_linux_stop_reaches_a_waiting_fetch") {
        return;
    }
    let ReadDaemon {
        daemon,
        identity,
        notices,
        ..
    } = Daemon::start_read_only(None, None);
    let reads = start_readers(&daemon.mountpoint, 1);
    assert_eq!(notices.recv_timeout(HANG), Ok(ReadNotice::Waiting));
    daemon.signal();
    assert_eq!(notices.recv_timeout(HANG), Ok(ReadNotice::Stopped));
    let read = reads.recv_timeout(HANG).expect("reader did not exit");
    assert!(
        matches!(
            read.as_ref().err().and_then(std::io::Error::raw_os_error),
            Some(libc::EIO | libc::ENOTCONN | libc::ECONNABORTED)
        ),
        "{read:?}"
    );
    assert_eq!(daemon.exited(), MountOutcome::Clean);
    assert!(!identity.listed().unwrap());
}
