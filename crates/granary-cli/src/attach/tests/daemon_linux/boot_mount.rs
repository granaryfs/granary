// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! `gran prepare-mount` and `gran mount --systemd-instance` as root, with the
//! base directories below a scratch directory.

use super::*;

/// The scratch directory, which holds `gran`, `caches`, `run` and the cards.
struct Machine(MountScratchDir);

impl Machine {
    fn new() -> Self {
        let machine = Self(MountScratchDir::new());
        set_mode(&machine.0.0, 0o755);
        for name in ["gran", "caches", "run"] {
            std::fs::create_dir(machine.path(name)).unwrap();
            set_mode(&machine.path(name), 0o755);
        }
        machine
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.0.join(name)
    }

    fn command(&self, kind: &str, instance: &str) -> std::process::Command {
        self.command_from(test_command(), kind, instance)
    }

    /// The child below for one instance, from a command that runs this binary.
    fn command_from(
        &self,
        mut command: std::process::Command,
        kind: &str,
        instance: &str,
    ) -> std::process::Command {
        command
            .args([
                "--ignored",
                "--exact",
                "attach::tests::daemon_linux::boot_mount::daemon_linux_boot_child",
                "--nocapture",
            ])
            .env("GRANARY_TEST_BOOT", kind)
            .env("GRANARY_TEST_BOOT_ROOT", &self.0.0)
            .env("GRANARY_TEST_BOOT_INSTANCE", instance);
        command
    }

    #[track_caller]
    fn prepare(&self, instance: &str) {
        let output = self.command("prepare", instance).output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    /// Runs the child, which must end by itself, and returns its messages.
    #[track_caller]
    fn refusal(&self, kind: &str, instance: &str) -> String {
        self.refusal_of(self.command(kind, instance), || ())
    }

    #[track_caller]
    fn refusal_of(&self, mut command: std::process::Command, meanwhile: impl FnOnce()) -> String {
        let log = self.path("stderr");
        command.stderr(std::fs::File::create(&log).unwrap());
        let mut child = OwnedChild(command.spawn().unwrap());
        meanwhile();
        let status = child.wait();
        let stderr = std::fs::read_to_string(&log).unwrap();
        assert!(!status.success(), "{stderr}");
        stderr
    }

    fn start(&self, instance: &str, name: &str) -> MountedChild {
        spawn_configured_mount(
            self.command("mount", instance),
            self.path("gran").join(name),
            0,
        )
    }

    /// Reads the published file with the credentials of a second local user.
    fn read_docs_as_other_user(&self) -> std::process::Output {
        std::process::Command::new("timeout")
            .args(["10", "/bin/cat"])
            .arg(self.path("gran/example.com/docs/release"))
            .uid(65534)
            .gid(65534)
            .output()
            .unwrap()
    }

    /// Path, inode, owner, group, mode and times of everything in both trees.
    fn listing(&self) -> Vec<(PathBuf, [u64; 4], [i64; 4])> {
        let mut open = vec![self.path("gran"), self.path("caches")];
        let mut found = Vec::new();
        while let Some(path) = open.pop() {
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                open.extend(
                    std::fs::read_dir(&path)
                        .unwrap()
                        .map(|entry| entry.unwrap().path()),
                );
            }
            found.push((
                path,
                [
                    meta.ino(),
                    meta.uid().into(),
                    meta.gid().into(),
                    meta.mode().into(),
                ],
                [
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                ],
            ));
        }
        found.sort_unstable();
        found
    }

    /// Group and mode of the four directories that `gran prepare-mount` makes.
    fn directories(&self, name: &str) -> [(u32, u32); 4] {
        let organization = name.split('/').next().unwrap();
        [
            ("gran", organization),
            ("gran", name),
            ("caches", organization),
            ("caches", name),
        ]
        .map(|(base, name)| {
            let meta = std::fs::symlink_metadata(self.path(base).join(name)).unwrap();
            assert_eq!(meta.uid(), 0);
            (meta.gid(), meta.mode() & 0o7777)
        })
    }
}

const MODES: [(u32, u32); 4] = [(0, 0o755), (0, 0o500), (0, 0o755), (0, 0o700)];

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Runs preparation, a service mount or a manual mount below the fixture root.
#[test]
#[ignore = "child of the tests for a mount at boot"]
fn daemon_linux_boot_child() {
    let base = PathBuf::from(std::env::var_os("GRANARY_TEST_BOOT_ROOT").unwrap());
    let instance = std::env::var_os("GRANARY_TEST_BOOT_INSTANCE").unwrap();
    let cards = granary_client::VolumeCards::new(base.clone(), 0);
    let places = boot::Places::below(&base);
    let kind = std::env::var_os("GRANARY_TEST_BOOT").unwrap();
    if kind == "prepare" {
        let args = [osstr("--systemd-instance"), osstr("--"), instance];
        let code = boot::run(
            &args,
            &process_credentials(),
            &cards,
            &places,
            &crate::terminal::write_line,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        return;
    }
    let more = std::env::var("GRANARY_TEST_BOOT_OPTIONS").unwrap_or_default();
    let mut args = if kind == "manual" {
        let mut args = vec![osstr("--foreground")];
        if std::env::var_os("GRANARY_TEST_MANUAL_DEFAULT_CACHE").is_none() {
            let cache = std::env::var_os("GRANARY_TEST_MANUAL_CACHE")
                .unwrap_or_else(|| base.join("manual-cache").into());
            args.extend([osstr("--cache-dir"), cache]);
        }
        args
    } else {
        ["--systemd-instance", "--foreground", "--allow-other"]
            .map(osstr)
            .to_vec()
    };
    args.extend(more.split_whitespace().map(OsString::from));
    args.extend([osstr("--"), instance]);
    if let Some(target) = std::env::var_os("GRANARY_TEST_MANUAL_TARGET") {
        args.push(target);
    }
    stop_signals::watch().unwrap();
    let mut args = parse_mount(&args).unwrap_or_else(|error| panic!("{error}"));
    // `main` arms it for `--support-bundle`.
    args.support_context = Some(SupportContext {
        configuration: Err(BundleRefusal::Unavailable),
        history: granary_client::BundleHistory::default(),
    });
    let outcome = mount_attempt(
        &args,
        &process_credentials(),
        &cards,
        &places,
        |_| {
            // The first setting is read after the check of the directories and
            // before the cache is opened.
            if std::env::var_os("GRANARY_TEST_BOOT_LOSES_CACHE").is_some() {
                std::fs::remove_dir_all(base.join("caches/example.com")).unwrap();
            }
            None
        },
        &mut std::io::sink(),
        &crate::terminal::write_line,
    );
    assert_eq!(outcome.unwrap(), MountOutcome::Clean);
}

/// A manual mount creates the default directories before contacting the peer and can reuse them.
#[test]
fn daemon_linux_manual_mount_prepares_only_its_default_mountpoint() {
    if !require_root("daemon_linux_manual_mount_prepares_only_its_default_mountpoint") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let parent = machine.path("gran/example.com");
    let target = parent.join("docs");
    let requested = target.clone();
    // A request before the directories exist gets another status.
    let _peer =
        configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), move |_| {
            Some(if requested.is_dir() { 503 } else { 500 })
        });
    std::fs::remove_dir(machine.path("caches")).unwrap();
    let message = machine.refusal("manual", "example.com/docs");
    assert!(message.contains("503"), "{message}");
    for (path, mode) in [(&parent, 0o755), (&target, 0o500)] {
        let meta = std::fs::symlink_metadata(path).unwrap();
        assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, mode));
    }
    assert!(!machine.path("caches").exists());
    let before = std::fs::symlink_metadata(&target).unwrap();
    let message = machine.refusal("manual", "example.com/docs");
    assert!(message.contains("503"), "{message}");
    let after = std::fs::symlink_metadata(&target).unwrap();
    assert_eq!((after.ino(), after.mode()), (before.ino(), before.mode()));
}

/// Manual mount directories have fixed modes across creation and a normal restart.
#[test]
fn daemon_linux_manual_mount_attaches_with_restrictive_umask() {
    if !require_root("daemon_linux_manual_mount_attaches_with_restrictive_umask") {
        return;
    }
    let runtime = http_fixture::loopback_runtime();
    let name = "example.com/docs";
    for initial_mask in ["0077", "0000"] {
        let machine = Machine::new();
        let peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
        let cache = machine.path("manual-cache");
        let key = granary_store::crypto::SigningKey::from_seed(&[7; 32]).unwrap();
        let origin = cache_origin(&peer.endpoint, &[peer.pin], Some(key.public_key()));
        Cache::close(Cache::open(&cache, CacheSize::default().bytes(), &origin).unwrap()).unwrap();
        let organization = machine.path("gran/example.com");
        let target = organization.join("docs");
        for mask in [initial_mask, "0022"] {
            let mut shell = std::process::Command::new("sh");
            shell
                .args([
                    "-ec",
                    "umask \"$1\"; shift; exec \"$@\"",
                    "mount-mask",
                    mask,
                ])
                .arg(std::env::current_exe().unwrap());
            let command = machine.command_from(shell, "manual", name);
            let mut mounted = spawn_configured_mount(command, target.clone(), 0);
            assert_eq!(std::fs::read(target.join("release")).unwrap(), b"manual");
            assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::SUCCESS);
            assert!(mounted.child.as_mut().unwrap().wait().success());
            for (path, mode) in [(&organization, 0o755), (&target, 0o500)] {
                let meta = std::fs::symlink_metadata(path).unwrap();
                assert_eq!(
                    (meta.uid(), meta.mode() & 0o7777),
                    (0, mode),
                    "umask {mask}, {path:?}"
                );
            }
        }
    }
}

/// Missing bases, cache overlap and explicit paths are refused before any server request.
#[test]
fn daemon_linux_manual_mount_checks_before_preparing_its_mountpoint() {
    if !require_root("daemon_linux_manual_mount_checks_before_preparing_its_mountpoint") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    let name = "example.com/docs";
    let target = machine.path("gran/example.com/docs");
    std::fs::remove_dir(machine.path("gran")).unwrap();
    let message = machine.refusal("manual", name);
    assert!(
        message
            .contains("is missing. If its filesystem is mounted, create it with sudo mkdir -m 755"),
        "{message}"
    );
    assert!(!machine.path("gran").exists());
    std::fs::create_dir(machine.path("gran")).unwrap();
    set_mode(&machine.path("gran"), 0o755);

    for (variable, value, expected) in [
        (
            "GRANARY_TEST_MANUAL_CACHE",
            target.join("cache"),
            "overlaps mountpoint",
        ),
        (
            "GRANARY_TEST_MANUAL_TARGET",
            target.clone(),
            "no such directory",
        ),
    ] {
        let mut command = machine.command("manual", name);
        command.env(variable, value);
        let message = machine.refusal_of(command, || ());
        assert!(message.contains(expected), "{message}");
        assert!(!target.parent().unwrap().exists());
    }
    let mut bad_option = machine.command("manual", name);
    bad_option.env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server=yes");
    let message = machine.refusal_of(bad_option, || ());
    assert!(
        message.contains("--wait-for-server takes no value"),
        "{message}"
    );
    std::fs::write(
        machine.path("granary/volumes/example.com/docs.card"),
        b"bad card",
    )
    .unwrap();
    assert!(machine.refusal("manual", name).contains("docs.card"));
    assert!(!target.parent().unwrap().exists());
    assert_eq!(peer.accepts(), 0);
}

/// A refused default cache leaves both default mount directories absent.
#[test]
fn daemon_linux_manual_mount_checks_default_cache_before_mkdir() {
    if !require_root("daemon_linux_manual_mount_checks_default_cache_before_mkdir") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    let cache = machine.path("caches/granary");
    std::fs::create_dir(&cache).unwrap();
    set_mode(&cache, 0o777);
    let mut launcher = std::process::Command::new("unshare");
    launcher
        .args([
            "--mount",
            "--propagation",
            "private",
            "sh",
            "-ec",
            "mount --bind \"$1\" /var/cache; shift; exec \"$@\"",
            "default-cache",
        ])
        .arg(machine.path("caches"))
        .arg(std::env::current_exe().unwrap());
    let mut command = machine.command_from(launcher, "manual", "example.com/docs");
    command.env("GRANARY_TEST_MANUAL_DEFAULT_CACHE", "1");
    let message = machine.refusal_of(command, || ());
    assert!(
        message.contains("the default cache /var/cache/granary/example.com/docs cannot be used"),
        "{message}"
    );
    assert!(!machine.path("gran/example.com").exists());
    assert_eq!(peer.accepts(), 0);
}

/// A foreign owner anywhere in the default path, or another writer on the leaf,
/// prevents a manual mount even with force.
#[test]
fn daemon_linux_manual_mount_refuses_unsafe_default_directories() {
    if !require_root("daemon_linux_manual_mount_refuses_unsafe_default_directories") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    let target = machine.path("gran/example.com/docs");
    std::fs::create_dir_all(&target).unwrap();
    for path in ["gran", "gran/example.com", "gran/example.com/docs"] {
        let path = machine.path(path);
        set_mode(&path, 0o755);
        std::os::unix::fs::chown(&path, Some(65534), None).unwrap();
        for options in ["", "--force"] {
            let mut command = machine.command("manual", "example.com/docs");
            command.env("GRANARY_TEST_BOOT_OPTIONS", options);
            let message = machine.refusal_of(command, || ());
            assert!(
                message.contains(&format!("{}: entry is owned by uid 65534", path.display())),
                "{message}"
            );
            if path == target {
                assert!(message.contains("use an explicit mountpoint"), "{message}");
            }
        }
        std::os::unix::fs::chown(&path, Some(0), None).unwrap();
    }
    for mode in [0o775, 0o757] {
        set_mode(&target, mode);
        for options in ["", "--force"] {
            let mut command = machine.command("manual", "example.com/docs");
            command.env("GRANARY_TEST_BOOT_OPTIONS", options);
            let message = machine.refusal_of(command, || ());
            assert!(message.contains("other users can write to it"), "{message}");
            assert!(message.contains("use an explicit mountpoint"), "{message}");
        }
        assert_eq!(
            std::fs::symlink_metadata(&target).unwrap().mode() & 0o7777,
            mode
        );
    }
    assert_eq!(peer.accepts(), 0);
}

/// Existing manual directories keep their inode and mode, and only `--force` bypasses emptiness.
#[test]
fn daemon_linux_manual_mount_keeps_existing_default_directories() {
    if !require_root("daemon_linux_manual_mount_keeps_existing_default_directories") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let peer =
        configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), |_| Some(503));
    let name = "example.com/docs";
    let target = machine.path("gran/example.com/docs");
    std::fs::create_dir_all(&target).unwrap();
    set_mode(target.parent().unwrap(), 0o755);
    for mode in [0o755, 0o700] {
        set_mode(&target, mode);
        let before = std::fs::symlink_metadata(&target).unwrap();
        let message = machine.refusal("manual", name);
        assert!(message.contains("503"), "{message}");
        let after = std::fs::symlink_metadata(&target).unwrap();
        assert_eq!((after.ino(), after.mode()), (before.ino(), before.mode()));
    }
    assert!(!machine.path("run/granary-prepare").exists());

    let item = target.join("keep");
    std::fs::write(&item, b"contents").unwrap();
    let before = peer.accepts();
    let message = machine.refusal("manual", name);
    assert!(message.contains("not empty"), "{message}");
    assert_eq!(peer.accepts(), before);
    let mut command = machine.command("manual", name);
    command.env("GRANARY_TEST_BOOT_OPTIONS", "--force");
    let message = machine.refusal_of(command, || ());
    assert!(message.contains("503"), "{message}");
    assert_eq!(std::fs::read(&item).unwrap(), b"contents");
    std::fs::remove_file(item).unwrap();

    let parent = target.parent().unwrap();
    run_mount_tool(
        "mount",
        &[OsStr::new("--bind"), parent.as_os_str(), parent.as_os_str()],
    );
    let _read_only = MountedChild {
        child: None,
        target: parent.to_owned(),
    };
    run_mount_tool(
        "mount",
        &[
            OsStr::new("-o"),
            OsStr::new("remount,bind,ro"),
            parent.as_os_str(),
        ],
    );
    let message = machine.refusal("manual", name);
    assert!(message.contains("503"), "{message}");
    let before = peer.accepts();
    let message = machine.refusal("manual", "example.com/tools");
    assert!(message.contains("Read-only file system"), "{message}");
    assert!(!parent.join("tools").exists());
    assert_eq!(peer.accepts(), before);
}

/// A manual start refuses an unresponsive mount without opening its path.
#[test]
fn daemon_linux_manual_mount_refuses_an_unresponsive_default_mountpoint() {
    if !require_root("daemon_linux_manual_mount_refuses_an_unresponsive_default_mountpoint") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    machine.prepare("example.com-docs");
    let target = machine.path("gran/example.com/docs");
    let mut silent = silent_mount(&target);
    let log = machine.path("stderr");
    let mut command = machine.command("manual", "example.com/docs");
    command
        .env("GRANARY_TEST_BOOT_OPTIONS", "--force")
        .stderr(std::fs::File::create(&log).unwrap());
    let mut child = OwnedChild(command.spawn().unwrap());
    let status = child.wait_with_timeout(std::time::Duration::from_secs(5));
    assert!(!status.success());
    let message = std::fs::read_to_string(log).unwrap();
    assert!(message.contains("already a mount point"), "{message}");
    assert_eq!(peer.accepts(), 0);
    silent.unmount().unwrap();
}

/// Manual preparation waits on the boot lock and checks the mount table again after the wait.
#[test]
fn daemon_linux_manual_mount_rechecks_under_the_preparation_lock() {
    if !require_root("daemon_linux_manual_mount_rechecks_under_the_preparation_lock") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    let held = control::lock_preparation(&machine.path("run"), 0, Duration::from_secs(1))
        .unwrap()
        .unwrap();
    let target = machine.path("gran/example.com/docs");
    let log = machine.path("stderr");
    let mut command = machine.command("manual", "example.com/docs");
    command.stderr(std::fs::File::create(&log).unwrap());
    let mut child = OwnedChild(command.spawn().unwrap());
    wait_until_opened(child.0.id(), &machine.path("run/granary-prepare/lock"));
    assert!(!target.parent().unwrap().exists());
    std::fs::create_dir_all(&target).unwrap();
    let mut silent = silent_mount(&target);
    drop(held);
    assert!(!child.wait_with_timeout(Duration::from_secs(5)).success());
    let message = std::fs::read_to_string(log).unwrap();
    assert!(message.contains("already a mount point"), "{message}");
    assert_eq!(peer.accepts(), 0);
    silent.unmount().unwrap();
}

/// Simultaneous manual and boot preparations agree on the resulting directories.
#[test]
fn daemon_linux_manual_mount_prepares_concurrently_with_other_starts() {
    if !require_root("daemon_linux_manual_mount_prepares_concurrently_with_other_starts") {
        return;
    }
    for boot_also_prepares in [false, true] {
        let machine = Machine::new();
        let runtime = http_fixture::loopback_runtime();
        let _peer =
            configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), |_| {
                Some(503)
            });
        let name = "example.com/docs";
        let manual = |id| {
            let log = machine.path(&format!("stderr-{id}"));
            let mut command = machine.command("manual", name);
            command
                .env(
                    "GRANARY_TEST_MANUAL_CACHE",
                    machine.path(&format!("cache-{id}")),
                )
                .stderr(std::fs::File::create(&log).unwrap());
            (OwnedChild(command.spawn().unwrap()), log)
        };
        let children = [manual(1), manual(2)];
        if boot_also_prepares {
            machine.prepare("example.com-docs");
        }
        for (mut child, log) in children {
            assert!(!child.wait_with_timeout(HANG).success());
            let message = std::fs::read_to_string(log).unwrap();
            assert!(message.contains("503"), "{message}");
        }
        if boot_also_prepares {
            assert_eq!(machine.directories(name), MODES);
        } else {
            let meta = std::fs::symlink_metadata(machine.path("gran/example.com/docs")).unwrap();
            assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, 0o500));
            assert!(!machine.path("caches/example.com").exists());
        }
    }
}

/// A waiting manual mount never recreates a directory removed after admission.
#[test]
fn daemon_linux_manual_wait_does_not_recreate_its_default_mountpoint() {
    if !require_root("daemon_linux_manual_wait_does_not_recreate_its_default_mountpoint") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let peer =
        configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), |_| Some(503));
    let target = machine.path("gran/example.com/docs");
    let barrier = machine.path("paused");
    let mut command = machine.command("manual", "example.com/docs");
    command
        .env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server")
        .env("GRANARY_TEST_STARTUP_PAUSE", &barrier);
    let mut child = OwnedChild(command.spawn().unwrap());
    wait_owner_ready(&mut child, &barrier);
    let before = peer.accepts();
    assert!(before > 0);
    std::fs::remove_dir(&target).unwrap();
    std::fs::write(barrier.with_extension("go"), b"").unwrap();
    assert!(
        !child
            .wait_with_timeout(std::time::Duration::from_secs(5))
            .success()
    );
    assert!(!target.exists());
    assert_eq!(peer.accepts(), before);
}

/// Refused TLS and a refused kernel attachment both leave a prepared mountpoint.
#[test]
fn daemon_linux_manual_mount_keeps_prepared_directories_after_startup_failure() {
    if !require_root("daemon_linux_manual_mount_keeps_prepared_directories_after_startup_failure") {
        return;
    }
    for matching_pin in [false, true] {
        let machine = Machine::new();
        let runtime = http_fixture::loopback_runtime();
        let requests = Arc::new(AtomicUsize::new(0));
        let peer = configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), {
            let requests = Arc::clone(&requests);
            move |_| {
                requests.fetch_add(1, Ordering::SeqCst);
                None
            }
        });
        let name = "example.com/docs";
        let message = if matching_pin {
            let mut child = std::process::Command::new("setpriv");
            child
                .args([
                    "--ambient-caps",
                    "-all",
                    "--inh-caps",
                    "-all",
                    "--bounding-set",
                    "-sys_admin",
                    "--no-new-privs",
                    "--",
                ])
                .arg(std::env::current_exe().unwrap())
                .env("LC_ALL", "C");
            machine.refusal_of(machine.command_from(child, "manual", name), || ())
        } else {
            let mut wrong_pin = peer.pin;
            *wrong_pin.first_mut().unwrap() ^= 1;
            install_mount_card(&machine.0.0, name, |card| {
                card.endpoint.clone_from(&peer.endpoint);
                card.pins = vec![wrong_pin];
            });
            machine.refusal("manual", name)
        };
        if matching_pin {
            assert!(requests.load(Ordering::SeqCst) > 0, "{message}");
            assert!(
                message.contains("fusermount") && message.contains("Operation not permitted"),
                "{message}"
            );
        } else {
            assert_eq!(requests.load(Ordering::SeqCst), 0, "{message}");
            assert!(message.to_ascii_lowercase().contains("pin"), "{message}");
        }
        assert!(
            !message.contains("Only root can read this mount."),
            "{message}"
        );
        let target = machine.path("gran/example.com/docs");
        assert!(rows_at(&target).is_empty());
        let meta = std::fs::symlink_metadata(target).unwrap();
        assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, 0o500));
    }
}

/// Clean unmount and crash recovery leave the directory that the manual mount created.
#[test]
fn daemon_linux_manual_mount_keeps_its_default_mountpoint_after_unmount() {
    if !require_root("daemon_linux_manual_mount_keeps_its_default_mountpoint_after_unmount") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let _peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    let name = "example.com/docs";
    let target = machine.path("gran/example.com/docs");
    let mut before = None;
    for crash in [false, true] {
        let mut mounted =
            spawn_configured_mount(machine.command("manual", name), target.clone(), 0);
        assert_eq!(std::fs::read(target.join("release")).unwrap(), b"manual");
        let message = machine.refusal("manual", name);
        assert!(message.contains("already a mount point"), "{message}");
        if crash {
            kill_server(&mut mounted);
            assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::FAILURE);
        } else {
            assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::SUCCESS);
            assert!(mounted.child.as_mut().unwrap().wait().success());
        }
        assert!(rows_at(&target).is_empty());
        let meta = std::fs::symlink_metadata(&target).unwrap();
        assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, 0o500));
        if let Some(inode) = before.replace(meta.ino()) {
            assert_eq!(meta.ino(), inode);
        }
    }
}

/// A real manual mount serves root alone by default, and serves a second user on request.
#[test]
fn daemon_linux_manual_mount_sharing_notice_and_access() {
    if !require_root("daemon_linux_manual_mount_sharing_notice_and_access") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let _peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    let name = "example.com/docs";
    let target = machine.path("gran/example.com/docs");
    let log = machine.path("stderr");
    for (options, explicit, shared, expected_notices) in [
        ("", false, false, 1),
        ("--allow-other", false, true, 0),
        ("", true, false, 0),
    ] {
        let mut command = machine.command("manual", name);
        command
            .stderr(std::fs::File::create(&log).unwrap())
            .env("GRANARY_TEST_BOOT_OPTIONS", options);
        if explicit {
            command.env("GRANARY_TEST_MANUAL_TARGET", &target);
        }
        let mut mounted = spawn_configured_mount(command, target.clone(), 0);
        assert_eq!(std::fs::read(target.join("release")).unwrap(), b"manual");
        let read = machine.read_docs_as_other_user();
        if shared {
            assert!(read.status.success(), "{read:?}");
            assert_eq!(read.stdout, b"manual");
        } else {
            assert_eq!(read.status.code(), Some(1), "{read:?}");
            assert!(String::from_utf8_lossy(&read.stderr).contains("Permission denied"));
        }
        let startup = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            startup.matches("Only root can read this mount.").count(),
            expected_notices,
            "{startup}"
        );
        assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::SUCCESS);
        assert!(mounted.child.as_mut().unwrap().wait().success());
        let stderr = std::fs::read_to_string(&log).unwrap();
        let notices: Vec<_> = stderr
            .lines()
            .filter(|line| line.starts_with("Only root can read this mount."))
            .collect();
        assert_eq!(notices.len(), expected_notices, "{stderr}");
        if let [notice] = notices.as_slice() {
            assert!(
                notice.ends_with("use `--allow-other` on your next mount."),
                "{notice}"
            );
        }
    }
}

/// The whole life of a mount at boot: prepared, read by another user, refused
/// a second time while it is live and while it is dead, and started again.
#[test]
fn daemon_linux_boot_mount_from_its_card() {
    if !require_root("daemon_linux_boot_mount_from_its_card") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let replay = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _server = configured_mount_peer(&runtime, &machine.0.0, replay);
    let (docs, name) = ("example.com-docs", "example.com/docs");

    let message = machine.refusal("mount", docs);
    let organization = machine.path("gran/example.com");
    assert!(
        message.contains(&format!(
            "{} is missing. Run `gran prepare-mount {name}`\n",
            organization.display()
        )) && !message.contains("mkdir"),
        "{message}"
    );
    machine.prepare(docs);
    assert_eq!(machine.directories(name), MODES);
    let denied = machine.read_docs_as_other_user();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Permission denied"));

    let mut mounted = machine.start(docs, name);
    let release = machine.read_docs_as_other_user();
    assert_eq!(release.stdout, b"manual", "{release:?}");
    let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let target = mounted.target.clone();
    let row = table
        .lines()
        .find(|line| line.contains(target.to_str().unwrap()))
        .unwrap();
    assert!(row.contains(" ro,nosuid,nodev"), "{row}");

    let assert_mounted = || {
        let before = rows_at(&target);
        for kind in ["prepare", "mount"] {
            let message = machine.refusal(kind, docs);
            let expected = format!("{}: already a mount point", target.display());
            assert!(message.contains(&expected), "{kind}: {message}");
        }
        assert_eq!(rows_at(&target), before);
    };
    assert_mounted();
    mount_tmpfs("other", &target);
    assert_mounted();
    run_mount_tool("umount", &[target.as_os_str()]);
    kill_server(&mut mounted);
    assert_mounted();
    assert_eq!(
        cmd_umount(&target, &mut std::io::sink()),
        mount_exit_code(MountOutcome::RuntimeFailure)
    );

    machine.prepare(docs);
    assert_eq!(machine.directories(name), MODES);
    let mut mounted = machine.start(docs, name);
    assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::SUCCESS);
    assert!(mounted.child.as_mut().unwrap().wait().success());
}

/// A mount that never answers keeps every caller waiting that touches its path.
#[test]
fn daemon_linux_boot_does_not_touch_a_mount_that_never_answers() {
    if !require_root("daemon_linux_boot_does_not_touch_a_mount_that_never_answers") {
        return;
    }
    let machine = Machine::new();
    install_mount_card(&machine.0.0, "example.com/tools", |_| {});
    machine.prepare("example.com-tools");
    let target = machine.path("gran/example.com/tools");
    let mut session = silent_mount(&target);
    for kind in ["prepare", "mount"] {
        let message = machine.refusal(kind, "example.com-tools");
        assert!(message.contains("already a mount point"), "{message}");
    }
    assert_eq!(rows_at(&target).len(), 1);
    session.unmount().unwrap();
}

/// Passes connections on to `endpoint` only after it was released.
struct HeldPeer {
    endpoint: String,
    connected: std::sync::mpsc::Receiver<()>,
    release: Arc<std::sync::Barrier>,
}

impl HeldPeer {
    fn start(endpoint: &str) -> Self {
        let peer = endpoint.strip_prefix("https://").unwrap().to_owned();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let release = Arc::new(std::sync::Barrier::new(2));
        let (connect, connected) = std::sync::mpsc::channel();
        let held = Arc::clone(&release);
        std::thread::spawn(move || {
            for (index, client) in listener.incoming().enumerate() {
                let client = client.unwrap();
                if index == 0 {
                    connect.send(()).unwrap();
                    held.wait();
                }
                let server = std::net::TcpStream::connect(&peer).unwrap();
                for (mut from, mut to) in [
                    (client.try_clone().unwrap(), server.try_clone().unwrap()),
                    (server, client),
                ] {
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut to);
                        let _ = to.shutdown(std::net::Shutdown::Write);
                    });
                }
            }
        });
        Self {
            endpoint: format!("https://{address}"),
            connected,
            release,
        }
    }
}

/// While the server holds its answer, the mount table and the directories can
/// change. Every mount looks at the table again, and one at boot at both.
#[test]
fn daemon_linux_boot_looks_again_before_the_attachment() {
    if !require_root("daemon_linux_boot_looks_again_before_the_attachment") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let replay = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = configured_mount_peer(&runtime, &machine.0.0, replay);
    let key = granary_store::crypto::SigningKey::from_seed(&[7; 32]).unwrap();
    let at_boot = machine.path("gran/example.com/docs");
    let organization = machine.path("gran/example.com");
    let by_hand = machine.path("docs");
    std::fs::create_dir(&by_hand).unwrap();
    let refusal = |command, change: &dyn Fn()| {
        let peer = HeldPeer::start(&server.endpoint);
        install_mount_card(&machine.0.0, "example.com/docs", |card| {
            card.endpoint.clone_from(&peer.endpoint);
            card.pins = vec![server.pin];
            card.publisher_key = *key.public_key();
        });
        // A cache belongs to one address.
        for caches in ["caches/example.com", "cache"] {
            let _ = std::fs::remove_dir_all(machine.path(caches));
        }
        machine.prepare("example.com-docs");
        machine.refusal_of(command, || {
            peer.connected.recv_timeout(HANG).unwrap();
            change();
            peer.release.wait();
        })
    };

    for (target, command) in [
        (&at_boot, machine.command("mount", "example.com-docs")),
        (&by_hand, configured_mount_command(&machine.0.0, "docs", 1)),
    ] {
        let message = refusal(command, &|| mount_tmpfs("other", target));
        let expected = format!("{}: already a mount point", target.display());
        assert!(message.contains(&expected), "{message}");
        let rows = rows_at(target);
        assert!(
            matches!(rows.as_slice(), [(_, false, source)] if source == b"other"),
            "{rows:?}"
        );
        run_mount_tool("umount", &[target.as_os_str()]);
    }

    // The mount appears after the walk through the directories.
    let mut waiting = machine.command("mount", "example.com-docs");
    waiting.env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server");
    for (target, mut command) in [
        (&at_boot, machine.command("mount", "example.com-docs")),
        (&at_boot, waiting),
        (&by_hand, configured_mount_command(&machine.0.0, "docs", 1)),
    ] {
        command.env(LATE_MOUNT, target);
        let message = refusal(command, &|| ());
        let expected = format!("{}: already a mount point", target.display());
        assert!(message.contains(&expected), "{message}");
        run_mount_tool("umount", &[target.as_os_str()]);
    }

    let message = refusal(machine.command("mount", "example.com-docs"), &|| {
        set_mode(&organization, 0o777);
    });
    let expected = format!("{}: other users can write to it", organization.display());
    assert!(message.contains(&expected), "{message}");
    assert!(rows_at(&at_boot).is_empty());
}

/// A wrong name or card ends both commands before they change anything, and the
/// message names the card.
#[test]
fn daemon_linux_boot_needs_a_good_card() {
    if !require_root("daemon_linux_boot_needs_a_good_card") {
        return;
    }
    let machine = Machine::new();
    let (_, tools) = install_mount_card(&machine.0.0, "my-org.com/tools", |_| {});
    let cards = machine.path("granary/volumes");
    std::fs::write(cards.join("my-org.com/bad.card"), b"no card").unwrap();
    std::fs::write(cards.join("my-org.com/other.card"), tools).unwrap();
    let before = machine.listing();
    for kind in ["prepare", "mount"] {
        for (instance, card, reason) in [
            (r"my\x2dorg.com-none", "my-org.com/none.card", "not found"),
            ("example.com-tools", "example.com/tools.card", "not found"),
            (r"my\x2dorg.com-bad", "my-org.com/bad.card", ""),
            (
                r"my\x2dorg.com-other",
                "my-org.com/other.card",
                "another volume",
            ),
        ] {
            let message = machine.refusal(kind, instance);
            let card = cards.join(card);
            assert!(message.contains(card.to_str().unwrap()), "{message}");
            assert!(message.contains(reason), "{message}");
            assert!(message.contains("Run gran check cards "), "{message}");
        }
        for (instance, reason) in [
            ("--help", "organization name has an empty label"),
            (
                r"..\x2f..\x2fx",
                "not a systemd instance name of a volume. Use what `systemd-escape \
                 <organization>/<volume>` prints",
            ),
            (
                "my-org.com-tools",
                "organization name needs at least two labels",
            ),
            ("example.com-my-tools", "volume name byte 0x2f"),
            (
                "",
                "expected <organization>/<volume>, such as example.com/tools",
            ),
        ] {
            let message = machine.refusal(kind, instance);
            assert!(message.contains(reason), "{kind} {instance}: {message}");
        }
        assert_eq!(machine.listing(), before);
    }
    assert!(!machine.path("run/granary-prepare").exists());
}

/// Twenty starts at once: one organization, and then one volume.
#[test]
fn daemon_linux_boot_prepares_many_volumes_at_once() {
    if !require_root("daemon_linux_boot_prepares_many_volumes_at_once") {
        return;
    }
    let machine = Machine::new();
    let names: Vec<_> = (0..20)
        .map(|number| format!("example.com/v{number}"))
        .collect();
    for name in &names {
        install_mount_card(&machine.0.0, name, |_| {});
    }
    let prepare = |instances: &[String]| {
        let children: Vec<_> = instances
            .iter()
            .map(|instance| OwnedChild(machine.command("prepare", instance).spawn().unwrap()))
            .collect();
        for mut child in children {
            assert!(child.wait().success());
        }
    };
    let instances: Vec<_> = names.iter().map(|name| name.replace('/', "-")).collect();
    prepare(&instances);
    for name in &names {
        assert_eq!(machine.directories(name), MODES);
    }
    std::fs::remove_dir_all(machine.path("caches/example.com")).unwrap();
    std::fs::remove_dir_all(machine.path("gran/example.com")).unwrap();
    prepare(&vec![instances.first().unwrap().clone(); 20]);
    assert_eq!(machine.directories(names.first().unwrap()), MODES);
    assert_eq!(machine.listing().len(), 6);
}

/// The lock keeps a start waiting for a bounded time, and a killed one leaves
/// it free.
#[test]
fn daemon_linux_boot_waits_for_the_lock() {
    if !require_root("daemon_linux_boot_waits_for_the_lock") {
        return;
    }
    let machine = Machine::new();
    install_mount_card(&machine.0.0, "example.com/tools", |_| {});
    let places = boot::Places::below(&machine.0.0);
    let short = std::time::Duration::from_millis(200);
    let held = control::lock_preparation(&machine.path("run"), 0, short)
        .unwrap()
        .unwrap();
    let before = machine.listing();
    let name = granary_client::ConfiguredVolume::parse(b"example.com/tools").unwrap();
    let error = boot::BootVolume::new(&places, &name)
        .prepare(&machine.path("run"), short)
        .unwrap_err();
    assert!(error.to_string().starts_with("another gran prepare-mount"));

    let mut waiting = OwnedChild(
        machine
            .command("prepare", "example.com-tools")
            .spawn()
            .unwrap(),
    );
    let lock = machine.path("run/granary-prepare/lock");
    wait_until_opened(waiting.0.id(), &lock);
    waiting.0.kill().unwrap();
    assert!(!waiting.wait().success());
    assert_eq!(machine.listing(), before);

    let mut waiting = OwnedChild(
        machine
            .command("prepare", "example.com-tools")
            .spawn()
            .unwrap(),
    );
    wait_until_opened(waiting.0.id(), &lock);
    assert_eq!(machine.listing(), before);
    drop(held);
    assert!(waiting.wait().success());
    assert_eq!(machine.directories("example.com/tools"), MODES);
    assert!(lock.exists());

    // A volume that is mounted needs no wait.
    let _held = control::lock_preparation(&machine.path("run"), 0, short)
        .unwrap()
        .unwrap();
    let mounted = MountedChild {
        child: None,
        target: machine.path("gran/example.com/tools"),
    };
    mount_tmpfs("other", &mounted.target);
    let error = boot::BootVolume::new(&places, &name)
        .prepare(&machine.path("run"), short)
        .unwrap_err();
    assert!(
        error.to_string().ends_with("already a mount point"),
        "{error}"
    );
}

fn wait_until_opened(process: u32, path: &Path) {
    let started = std::time::Instant::now();
    while started.elapsed() < HANG {
        let open = std::fs::read_dir(format!("/proc/{process}/fd"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| std::fs::read_link(entry.path()).is_ok_and(|target| target == path));
        if open {
            return;
        }
        pause(std::time::Duration::from_millis(5));
    }
    panic!("process {process} did not open {}", path.display());
}

/// The service has `CAP_SYS_ADMIN` alone, for both commands. A setgid base gives
/// its group to the new directories, but no access that other users do not have.
#[test]
fn daemon_linux_boot_needs_one_capability() {
    if !require_root("daemon_linux_boot_needs_one_capability") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let replay = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _server = configured_mount_peer(&runtime, &machine.0.0, replay);
    let group = 12_345;
    for base in ["gran", "caches"] {
        std::os::unix::fs::chown(machine.path(base), None, Some(group)).unwrap();
        set_mode(&machine.path(base), 0o2755);
    }
    let limited = || {
        let mut command = std::process::Command::new("setpriv");
        // An inherited set would give the child more than the bounding set.
        command.args(["--ambient-caps", "-all", "--inh-caps", "-all"]);
        command.args(["--bounding-set", "-all,+sys_admin", "--"]);
        command
    };
    let output = limited()
        .args(["grep", "^Cap", "/proc/self/status"])
        .output()
        .unwrap();
    let sets = String::from_utf8(output.stdout).unwrap();
    let sets: Vec<_> = sets.split_whitespace().collect();
    let [none, admin] = [0, 1 << 21].map(|set| format!("{set:016x}"));
    assert_eq!(
        sets,
        [
            "CapInh:", &none, "CapPrm:", &admin, "CapEff:", &admin, "CapBnd:", &admin, "CapAmb:",
            &none
        ]
    );
    let command = |kind| {
        let inner = test_command();
        let mut command = limited();
        command
            .arg(inner.get_program())
            // `test_command` runs this binary through its standard input, and a
            // `Command` does not show that.
            .stdin(std::fs::File::open("/proc/self/exe").unwrap());
        machine.command_from(command, kind, "example.com-docs")
    };
    let output = command("prepare").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        machine.directories("example.com/docs"),
        [(group, 0o755), (0, 0o500), (group, 0o755), (0, 0o700)]
    );
    let target = machine.path("gran/example.com/docs");
    let mut mounted = spawn_configured_mount(command("mount"), target.clone(), 0);
    assert_eq!(std::fs::read(target.join("release")).unwrap(), b"manual");
    assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::SUCCESS);
    assert!(mounted.child.as_mut().unwrap().wait().success());
}

/// The mount judges its cache as `gran prepare-mount` does. On Linux, a mount
/// by hand looks at the mode alone, and refuses an access list that lets root
/// itself write.
#[test]
fn daemon_linux_boot_accepts_what_prepare_mount_accepts() {
    if !require_root("daemon_linux_boot_accepts_what_prepare_mount_accepts") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let replay = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _server = configured_mount_peer(&runtime, &machine.0.0, replay);
    machine.prepare("example.com-docs");
    let organization = machine.path("caches/example.com");
    crate::tests::set_access_list(&organization, 0, 7, 5);
    let location = (machine.path("caches"), PathBuf::from("example.com/docs"));
    assert!(configured_cache(Some(&location), None, 0, true, &|_| ()).is_err());
    machine.prepare("example.com-docs");
    let mut mounted = machine.start("example.com-docs", "example.com/docs");
    assert_eq!(
        cmd_umount(&mounted.target, &mut std::io::sink()),
        ExitCode::SUCCESS
    );
    assert!(mounted.child.as_mut().unwrap().wait().success());
}

/// A cache that is in use, and one of another card. The printed command for the
/// second one works.
#[test]
fn daemon_linux_boot_names_a_way_to_a_cache() {
    if !require_root("daemon_linux_boot_names_a_way_to_a_cache") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let replay = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = configured_mount_peer(&runtime, &machine.0.0, replay);
    let key = granary_store::crypto::SigningKey::from_seed(&[7; 32]).unwrap();
    let cache = machine.path("caches/example.com/docs");
    let aside = machine.path("caches/example.com/docs.2");
    let open = |endpoint: &str| {
        let origin = cache_origin(endpoint, &[server.pin], Some(key.public_key()));
        Cache::open_existing(&cache, CacheSize::default().bytes(), &origin).unwrap()
    };

    machine.prepare("example.com-docs");
    let held = open(&server.endpoint);
    for options in ["", "--reset-floor"] {
        let mut command = machine.command("mount", "example.com-docs");
        command.env("GRANARY_TEST_BOOT_OPTIONS", options);
        let message = machine.refusal_of(command, || ());
        for expected in [
            format!("{}: another process is using this cache", cache.display()),
            "can be a mount of this volume or another `gran` command".to_owned(),
            "run `findmnt --source example.com/docs`".to_owned(),
        ] {
            assert!(message.contains(&expected), "{message}");
        }
        assert!(!message.contains("--cache-dir"), "{message}");
    }
    drop(held);

    std::fs::remove_dir_all(&cache).unwrap();
    machine.prepare("example.com-docs");
    Cache::close(open("https://old.example.com")).unwrap();
    let message = machine.refusal("mount", "example.com-docs");
    assert!(!message.contains("--cache-dir"), "{message}");
    assert!(
        message.contains("Then run `gran prepare-mount example.com/docs` as root"),
        "{message}"
    );
    assert!(message.contains("with --seq, followed by"), "{message}");
    let (_, rest) = message.split_once("If it is right, run `").unwrap();
    let (line, _) = rest.split_once('`').unwrap();
    // The operator's own number stays, and nobody is asked for another one.
    let mut command = machine.command("mount", "example.com-docs");
    command.env("GRANARY_TEST_BOOT_OPTIONS", "--seq 1");
    let numbered = machine.refusal_of(command, || ());
    assert!(
        numbered.contains("as root and repeat your command."),
        "{numbered}"
    );
    assert!(!numbered.contains("--seq"), "{numbered}");
    // The name is taken after the look, so the command replaces nothing.
    std::fs::create_dir(&aside).unwrap();
    let inode = std::fs::metadata(&aside).unwrap().ino();
    let _ = std::process::Command::new("sh")
        .args(["-c", line])
        .status()
        .unwrap();
    assert_eq!(std::fs::metadata(&aside).unwrap().ino(), inode);
    assert!(cache.join("granary-cache").is_file());
    std::fs::remove_dir(&aside).unwrap();
    let status = std::process::Command::new("sh")
        .args(["-c", line])
        .status()
        .unwrap();
    assert!(status.success(), "{line}");
    assert!(aside.join("granary-cache").is_file());
    machine.prepare("example.com-docs");
    let mut command = machine.command("mount", "example.com-docs");
    command.env("GRANARY_TEST_BOOT_OPTIONS", "--seq 1");
    let target = machine.path("gran/example.com/docs");
    let mut mounted = spawn_configured_mount(command, target.clone(), 0);
    assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::SUCCESS);
    assert!(mounted.child.as_mut().unwrap().wait().success());
}

/// A cache that disappears after the check is not made again.
#[test]
fn daemon_linux_boot_makes_no_cache() {
    if !require_root("daemon_linux_boot_makes_no_cache") {
        return;
    }
    let machine = Machine::new();
    install_mount_card(&machine.0.0, "example.com/tools", |_| {});
    for options in ["", "--reset-floor"] {
        machine.prepare("example.com-tools");
        let mut command = machine.command("mount", "example.com-tools");
        command
            .env("GRANARY_TEST_BOOT_OPTIONS", options)
            .env("GRANARY_TEST_BOOT_LOSES_CACHE", "1");
        let message = machine.refusal_of(command, || ());
        let cache = machine.path("caches/example.com/tools");
        assert!(
            message.contains(&format!("gran mount: {}: stat ", cache.display())),
            "{message}"
        );
        assert!(!machine.path("caches/example.com").exists(), "{options}");
    }
}

/// With `--support-bundle`, a mount opens its mountpoint before the attachment.
/// A mount that never answers can appear there while the server does.
#[test]
fn daemon_linux_boot_looks_before_the_support_service_opens_the_path() {
    if !require_root("daemon_linux_boot_looks_before_the_support_service_opens_the_path") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let replay = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = configured_mount_peer(&runtime, &machine.0.0, replay);
    let key = granary_store::crypto::SigningKey::from_seed(&[7; 32]).unwrap();
    let peer = HeldPeer::start(&server.endpoint);
    install_mount_card(&machine.0.0, "example.com/docs", |card| {
        card.endpoint.clone_from(&peer.endpoint);
        card.pins = vec![server.pin];
        card.publisher_key = *key.public_key();
    });
    machine.prepare("example.com-docs");
    let target = machine.path("gran/example.com/docs");
    let mut command = machine.command("mount", "example.com-docs");
    command.env("GRANARY_TEST_BOOT_OPTIONS", "--support-bundle");
    let mut silent = None;
    let message = machine.refusal_of(command, || {
        peer.connected.recv_timeout(HANG).unwrap();
        silent = Some(silent_mount(&target));
        peer.release.wait();
    });
    let expected = format!("gran mount: {}: already a mount point", target.display());
    assert!(message.contains(&expected), "{message}");
    silent.unwrap().unmount().unwrap();
}

/// A waiting start keeps the loaded card and selects the head anew, or
/// requests the exact sequence again. An occupied target ends the retry.
#[test]
fn daemon_linux_boot_wait_reopens_with_the_startup_card() {
    use std::sync::atomic::{AtomicBool, Ordering};

    if !require_root("daemon_linux_boot_wait_reopens_with_the_startup_card") {
        return;
    }
    for (options, occupied, seq) in [
        ("--wait-for-server", false, None),
        ("--wait-for-server --seq 1", false, Some(1)),
        ("--wait-for-server", true, None),
        ("", false, None),
    ] {
        let first_route = seq.map_or_else(
            || "/volume/docs/max-seq".to_owned(),
            |seq| {
                format!(
                    "/volume/docs/root/{}",
                    granary_core::rootstore::format_hint_body(seq)
                )
            },
        );
        let machine = Machine::new();
        let runtime = http_fixture::loopback_runtime();
        let unavailable = Arc::new(AtomicBool::new(true));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let server = configured_mount_peer_with_status(
            &runtime,
            &machine.0.0,
            Arc::new(AtomicBool::new(false)),
            {
                let unavailable = Arc::clone(&unavailable);
                let paths = Arc::clone(&paths);
                move |path| {
                    paths.lock().unwrap().push(path.to_owned());
                    unavailable.load(Ordering::SeqCst).then_some(503)
                }
            },
        );
        machine.prepare("example.com-docs");
        let mut command = machine.command("mount", "example.com-docs");
        let barrier = machine.path("paused");
        command
            .env("GRANARY_TEST_BOOT_OPTIONS", options)
            .env("GRANARY_TEST_STARTUP_PAUSE", &barrier);
        if options.is_empty() {
            let message = machine.refusal_of(command, || ());
            assert!(message.contains("503"), "{message}");
            let paths = paths.lock().unwrap();
            assert_eq!(paths.len(), 1, "{paths:?}");
            assert!(paths[0] == first_route, "{paths:?}");
            continue;
        }
        let target = machine.path("gran/example.com/docs");
        let mut child = MountedChild {
            child: Some(OwnedChild(command.spawn().unwrap())),
            target: target.clone(),
        };
        wait_owner_ready(child.child.as_mut().unwrap(), &barrier);
        assert!(rows_at(&target).is_empty());
        assert_eq!(paths.lock().unwrap().len(), 1);
        assert!(server.accepts() > 0);
        // Any retry that reloads the card would refuse to parse it.
        std::fs::write(
            machine.path("granary/volumes/example.com/docs.card"),
            b"bad card",
        )
        .unwrap();
        if occupied {
            mount_tmpfs("other", &target);
        }
        unavailable.store(false, Ordering::SeqCst);
        std::fs::write(barrier.with_extension("go"), b"").unwrap();
        if occupied {
            assert!(!child.child.as_mut().unwrap().wait().success());
            assert_eq!(paths.lock().unwrap().len(), 1);
            assert_eq!(rows_at(&target).len(), 1);
            run_mount_tool("umount", &[target.as_os_str()]);
        } else {
            wait_configured_mount_ready(&mut child, 0);
            let requests = paths.lock().unwrap();
            assert!(requests.len() > 2);
            assert!(
                requests[..2].iter().all(|path| path == &first_route),
                "{requests:?}"
            );
            drop(requests);
            assert_eq!(std::fs::read(target.join("release")).unwrap(), b"manual");
            assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::SUCCESS);
            assert!(child.child.as_mut().unwrap().wait().success());
        }
    }
}

/// Both late checks refuse a replaced final component.
#[test]
fn daemon_linux_manual_wait_refuses_replaced_mountpoint() {
    assert_manual_wait_mountpoint(
        "daemon_linux_manual_wait_refuses_replaced_mountpoint",
        MountpointChange::FinalComponent,
    );
}

/// Both late checks keep the selected path when the supplied parent link moves.
#[test]
fn daemon_linux_manual_wait_keeps_the_selected_mountpoint() {
    assert_manual_wait_mountpoint(
        "daemon_linux_manual_wait_keeps_the_selected_mountpoint",
        MountpointChange::SuppliedParent,
    );
}

/// Both late checks refuse when the selected parent is replaced by a symlink.
#[test]
fn daemon_linux_manual_wait_refuses_replaced_selected_parent() {
    assert_manual_wait_mountpoint(
        "daemon_linux_manual_wait_refuses_replaced_selected_parent",
        MountpointChange::SelectedParent,
    );
}

/// A selected parent replaced during the request is refused before control starts.
#[test]
fn daemon_linux_manual_wait_checks_mountpoint_before_control() {
    if !require_root("daemon_linux_manual_wait_checks_mountpoint_before_control") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let server = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    let peer = HeldPeer::start(&server.endpoint);
    install_mount_card(&machine.0.0, "example.com/docs", |card| {
        card.endpoint.clone_from(&peer.endpoint);
        card.pins = vec![server.pin];
        let key = granary_store::crypto::SigningKey::from_seed(&[7; 32]).unwrap();
        card.publisher_key = *key.public_key();
    });
    let parent = machine.path("selected");
    let target = parent.join("docs");
    let other = machine.path("other");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(other.join("docs")).unwrap();
    let target = std::fs::canonicalize(target).unwrap();
    let lock = control_file(&target, 0, mount_table::mount_namespace().unwrap(), "lock");
    let mut command = configured_mount_command(&machine.0.0, "docs", 1);
    command
        .env("GRANARY_TEST_CONFIGURED_TARGET", &target)
        .env("GRANARY_TEST_CONFIGURED_WAIT_FOR_SERVER", "1");
    let message = machine.refusal_of(command, || {
        peer.connected.recv_timeout(HANG).unwrap();
        std::fs::remove_dir(&target).unwrap();
        std::fs::remove_dir(&parent).unwrap();
        std::os::unix::fs::symlink(&other, &parent).unwrap();
        peer.release.wait();
    });
    let expected = format!("{}: the mountpoint now leads elsewhere", target.display());
    assert!(message.contains(&expected), "{message}");
    assert_eq!(
        std::fs::symlink_metadata(lock).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

/// The saved minimum rejects an older publication after an outage: one that was there
/// before the start, and one that was saved after `--reset-floor` had cleared the first.
#[test]
fn daemon_linux_boot_wait_refuses_older_recovery() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    if !require_root("daemon_linux_boot_wait_refuses_older_recovery") {
        return;
    }
    for reset in [false, true] {
        let machine = Machine::new();
        let runtime = http_fixture::loopback_runtime();
        let unavailable = Arc::new(AtomicBool::new(true));
        let requests = Arc::new(AtomicUsize::new(0));
        let _peer = configured_mount_peer_with_status(
            &runtime,
            &machine.0.0,
            Arc::new(AtomicBool::new(true)),
            {
                let (unavailable, requests) = (Arc::clone(&unavailable), Arc::clone(&requests));
                move |path| {
                    assert_eq!(path, "/volume/tools/max-seq");
                    requests.fetch_add(1, Ordering::SeqCst);
                    unavailable.load(Ordering::SeqCst).then_some(503)
                }
            },
        );
        machine.prepare("example.com-tools");
        let name = granary_client::ConfiguredVolume::parse(b"example.com/tools").unwrap();
        let cards = granary_client::VolumeCards::new(machine.0.0.clone(), 0);
        let loaded = cards.load(&name).unwrap();
        let card = loaded.card.card();
        let origin = cache_origin(&card.endpoint, &card.pins, Some(&card.publisher_key));
        let save_minimum = |minimum| {
            let mut cache = Cache::open(
                &machine.path("caches/example.com/tools"),
                CacheSize::default().bytes(),
                &origin,
            )
            .unwrap();
            cache.raise_mount_anchor(name.volume(), minimum).unwrap();
            cache.close().unwrap();
        };
        save_minimum(if reset { 3 } else { 2 });

        let barrier = machine.path("paused");
        let mut command = machine.command("mount", "example.com-tools");
        command
            .env(
                "GRANARY_TEST_BOOT_OPTIONS",
                if reset {
                    "--wait-for-server --reset-floor"
                } else {
                    "--wait-for-server"
                },
            )
            .env("GRANARY_TEST_STARTUP_PAUSE", &barrier);
        let log = machine.path("stderr");
        command.stderr(std::fs::File::create(&log).unwrap());
        let target = machine.path("gran/example.com/tools");
        let mut child = MountedChild {
            child: Some(OwnedChild(command.spawn().unwrap())),
            target: target.clone(),
        };
        let process = child.child.as_mut().unwrap();
        wait_owner_ready(process, &barrier);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        if reset {
            // The first request came after the reset, so 2 replaces no higher minimum.
            save_minimum(2);
        }
        unavailable.store(false, Ordering::SeqCst);
        std::fs::write(barrier.with_extension("go"), b"").unwrap();
        assert!(!process.wait_with_timeout(HANG).success());
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        let message = std::fs::read_to_string(log).unwrap();
        assert!(message.contains("saved minimum of 2"), "{message}");
        assert!(rows_at(&target).is_empty());
    }
}

/// The retry and last attachment check keep newly arrived files visible.
#[test]
fn daemon_linux_manual_wait_refuses_new_mountpoint_contents() {
    assert_manual_wait_mountpoint(
        "daemon_linux_manual_wait_refuses_new_mountpoint_contents",
        MountpointChange::Contents,
    );
}

/// A manual retry refuses a default cache made public during the pause.
#[test]
fn daemon_linux_manual_wait_rechecks_default_cache_permissions() {
    if require_root("daemon_linux_manual_wait_rechecks_default_cache_permissions") {
        assert_wait_rechecks_cache_permissions(false);
    }
}

/// A boot retry refuses its prepared cache if it becomes public during the pause.
#[test]
fn daemon_linux_boot_wait_rechecks_cache_permissions() {
    if require_root("daemon_linux_boot_wait_rechecks_cache_permissions") {
        assert_wait_rechecks_cache_permissions(true);
    }
}

/// Widens the cache mode after a 503 and requires refusal before a second request.
#[track_caller]
fn assert_wait_rechecks_cache_permissions(at_boot: bool) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let requests = Arc::new(AtomicUsize::new(0));
    let _peer = configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), {
        let requests = Arc::clone(&requests);
        move |_| {
            let count = requests.fetch_add(1, Ordering::SeqCst);
            Some(if count == 0 { 503 } else { 403 })
        }
    });
    let (mut command, target, cache, barrier, refusal) = if at_boot {
        machine.prepare("example.com-docs");
        let mut command = machine.command("mount", "example.com-docs");
        command.env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server");
        (
            command,
            machine.path("gran/example.com/docs"),
            machine.path("caches/example.com/docs"),
            machine.path("paused"),
            "other users have access to it",
        )
    } else {
        const OWNER: u32 = 1;
        let target = machine.path("docs");
        let home = machine.path("home");
        for path in [&target, &home] {
            std::fs::create_dir(path).unwrap();
            std::os::unix::fs::chown(path, Some(OWNER), Some(OWNER)).unwrap();
        }
        let mut command = configured_mount_command(&machine.0.0, "docs", 1);
        command
            .uid(OWNER)
            .gid(OWNER)
            .env("GRANARY_TEST_CONFIGURED_HOME", &home)
            .env("GRANARY_TEST_CONFIGURED_WAIT_FOR_SERVER", "1");
        (
            command,
            target,
            home.join(".cache/granary/example.com/docs"),
            home.join("paused"),
            "permissions 755 grant unsafe access",
        )
    };
    let log = machine.path("stderr");
    command
        .env("GRANARY_TEST_STARTUP_PAUSE", &barrier)
        .stderr(std::fs::File::create(&log).unwrap());
    let mut child = OwnedChild(command.spawn().unwrap());
    wait_owner_ready(&mut child, &barrier);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::metadata(&cache).unwrap().mode() & 0o777, 0o700);
    set_mode(&cache, 0o755);
    std::fs::write(barrier.with_extension("go"), b"").unwrap();
    assert!(!child.wait_with_timeout(HANG).success());
    let message = std::fs::read_to_string(log).unwrap();
    assert!(message.contains(refusal), "{message}");
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert!(rows_at(&target).is_empty());
}

/// A retry uses the selected cache and refuses a redirect at that path.
#[test]
fn daemon_linux_manual_wait_refuses_redirected_cache() {
    assert_manual_wait_mountpoint(
        "daemon_linux_manual_wait_refuses_redirected_cache",
        MountpointChange::Cache,
    );
}

/// A retry still uses the selected cache after the supplied link is redirected.
#[test]
fn daemon_linux_manual_wait_keeps_the_selected_cache() {
    assert_manual_wait_mountpoint(
        "daemon_linux_manual_wait_keeps_the_selected_cache",
        MountpointChange::SuppliedCache,
    );
}

/// An on-disk change made while startup waits at a barrier.
#[derive(Clone, Copy)]
enum MountpointChange {
    FinalComponent,
    SuppliedParent,
    SelectedParent,
    Contents,
    Cache,
    SuppliedCache,
}

impl MountpointChange {
    /// Makes the change and returns the mount it needs, if any, and the expected refusal.
    fn apply(
        self,
        machine: &Machine,
        child: &mut MountedChild,
        replacement: &Path,
        cache: &Path,
    ) -> (
        Option<fuser::Session<impl fuser::Filesystem>>,
        Option<String>,
    ) {
        let (parent, other_parent) = (machine.path("original"), machine.path("other"));
        let (link, selected_cache) = (machine.path("link"), machine.path("selected-cache"));
        let target = child.target.clone();
        let mut silent = None;
        let refusal = match self {
            MountpointChange::Contents => {
                std::fs::write(target.join("notes"), b"keep visible").unwrap();
                Some(MountPreflightError::NotEmpty(target.clone()).to_string())
            }
            MountpointChange::Cache => {
                let selected = std::fs::canonicalize(&selected_cache).unwrap();
                std::fs::rename(&selected_cache, machine.path("saved-cache")).unwrap();
                std::os::unix::fs::symlink(replacement, &selected_cache).unwrap();
                Some(format!(
                    "{}: the cache directory now leads elsewhere",
                    selected.display()
                ))
            }
            MountpointChange::SuppliedCache => {
                std::fs::remove_file(cache).unwrap();
                std::os::unix::fs::symlink(replacement, cache).unwrap();
                None
            }
            MountpointChange::SuppliedParent => {
                silent = Some(silent_mount(replacement));
                std::fs::remove_file(&link).unwrap();
                std::os::unix::fs::symlink(&other_parent, &link).unwrap();
                None
            }
            MountpointChange::FinalComponent => {
                std::fs::remove_dir(&target).unwrap();
                std::os::unix::fs::symlink(replacement, &target).unwrap();
                Some(MountPreflightError::Symlink(target.clone()).to_string())
            }
            MountpointChange::SelectedParent => {
                std::fs::remove_dir(&target).unwrap();
                std::fs::remove_dir(&parent).unwrap();
                std::os::unix::fs::symlink(&other_parent, &parent).unwrap();
                // If the guard fails, cleanup must unmount the other directory.
                replacement.clone_into(&mut child.target);
                Some(format!(
                    "{}: the mountpoint now leads elsewhere",
                    target.display()
                ))
            }
        };
        (silent, refusal)
    }
}

/// Exercises a changed path at the retry and attachment barriers.
#[track_caller]
fn assert_manual_wait_mountpoint(test: &str, change: MountpointChange) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    if !require_root(test) {
        return;
    }
    let cache_change = matches!(
        change,
        MountpointChange::Cache | MountpointChange::SuppliedCache
    );
    for (barrier_env, paused) in [
        ("GRANARY_TEST_STARTUP_PAUSE", true),
        ("GRANARY_TEST_STARTUP_LAST_LOOK", false),
    ] {
        if !paused && cache_change {
            continue;
        }
        let machine = Machine::new();
        let runtime = http_fixture::loopback_runtime();
        let requests = Arc::new(AtomicUsize::new(0));
        let _peer = configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), {
            let requests = Arc::clone(&requests);
            move |_| {
                let count = requests.fetch_add(1, Ordering::SeqCst);
                (paused && count == 0).then_some(503)
            }
        });
        let parent = machine.path("original");
        let other_parent = machine.path("other");
        let link = machine.path("link");
        let requested = link.join("docs");
        let target = parent.join("docs");
        let replacement = other_parent.join("docs");
        for path in [&target, &replacement] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::os::unix::fs::symlink(&parent, &link).unwrap();
        let cache = machine.path("cache/example.com/docs");
        let selected_cache = machine.path("selected-cache");
        if cache_change {
            std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
            std::fs::create_dir(&selected_cache).unwrap();
            std::os::unix::fs::symlink(&selected_cache, &cache).unwrap();
        }
        let barrier = machine.path("ready");
        let log = machine.path("stderr");
        let mut command = configured_mount_command(&machine.0.0, "docs", 1);
        command
            .env("GRANARY_TEST_CONFIGURED_TARGET", &requested)
            .env("GRANARY_TEST_CONFIGURED_WAIT_FOR_SERVER", "1")
            .env(barrier_env, &barrier)
            .stderr(std::fs::File::create(&log).unwrap());
        let mut child = MountedChild {
            child: Some(OwnedChild(command.spawn().unwrap())),
            target: target.clone(),
        };
        wait_owner_ready(child.child.as_mut().unwrap(), &barrier);
        let before = requests.load(Ordering::SeqCst);
        if paused {
            assert_eq!(before, 1);
        }
        let (silent, refusal) = change.apply(&machine, &mut child, &replacement, &cache);
        let original_rows = rows_at(&replacement);
        assert_eq!(original_rows.len(), usize::from(silent.is_some()));
        std::fs::write(barrier.with_extension("go"), b"").unwrap();
        if let Some(expected) = refusal {
            let status = child
                .child
                .as_mut()
                .unwrap()
                .wait_with_timeout(std::time::Duration::from_secs(5));
            assert!(!status.success());
            let message = std::fs::read_to_string(log).unwrap();
            assert!(message.contains(&expected), "{message}");
            assert_eq!(requests.load(Ordering::SeqCst), before);
        } else {
            wait_configured_mount_ready(&mut child, 0);
            assert_eq!(std::fs::read(target.join("release")).unwrap(), b"manual");
            if matches!(change, MountpointChange::SuppliedCache) {
                assert!(
                    std::fs::symlink_metadata(selected_cache.join("guard"))
                        .unwrap()
                        .is_file()
                );
                assert!(std::fs::read_dir(&replacement).unwrap().next().is_none());
            }
            assert_eq!(cmd_umount(&target, &mut std::io::sink()), ExitCode::SUCCESS);
            assert!(child.child.as_mut().unwrap().wait().success());
        }
        assert!(rows_at(&target).is_empty());
        assert_eq!(rows_at(&replacement), original_rows);
        if let Some(mut silent) = silent {
            silent.unmount().unwrap();
        }
    }
}

/// Busy-cache advice leaves an unresponsive mountpoint untouched.
#[test]
fn daemon_linux_manual_wait_busy_cache_advice_skips_mountpoint() {
    if !require_root("daemon_linux_manual_wait_busy_cache_advice_skips_mountpoint") {
        return;
    }
    let machine = Machine::new();
    let (cards, _) = install_mount_card(&machine.0.0, "example.com/docs", |_| {});
    let target = machine.path("used.2");
    std::fs::create_dir(&target).unwrap();
    let target = std::fs::canonicalize(&target).unwrap();
    let args = parse_mount(&[
        osstr("example.com/docs"),
        target.clone().into(),
        osstr("--wait-for-server"),
        osstr("--force"),
        osstr("--seq"),
        osstr("1"),
    ])
    .unwrap();
    let (_, connection) = configured_mount(
        OsStr::new("example.com/docs"),
        Some(&target),
        0,
        &cards,
        &|message| panic!("{message}"),
    )
    .unwrap();
    let mut silent = silent_mount(&target);
    let rows = rows_at(&target);
    assert_eq!(rows.len(), 1);
    let replacement = target.with_file_name("used.3");
    let cache = target.with_file_name("used");
    let expected = format!(
        "when the mountpoint is ready, run `gran mount 'example.com/docs' {} --wait-for-server --cache-dir {} --seq 1`. It leaves out --force. Add it again if you still want it.",
        shell_word(target.as_os_str()).unwrap(),
        shell_word(replacement.as_os_str()).unwrap(),
    );
    let advice = crate::tests::within_deadline("busy-cache advice", move || {
        let messages = RefCell::new(Vec::new());
        report_read_only_mount_open_error(
            &MountError::DegradedCacheRefused,
            &args,
            &connection,
            None,
            &cache,
            true,
            &|message| messages.borrow_mut().push(message.to_string()),
        );
        messages.into_inner().join("\n")
    });
    assert!(advice.contains(&expected), "{advice}");
    assert_eq!(rows_at(&target), rows);
    silent.unmount().unwrap();
}

/// Local refusals in wait mode never dial even an available peer.
#[test]
fn daemon_linux_boot_wait_refuses_before_its_first_connection() {
    if !require_root("daemon_linux_boot_wait_refuses_before_its_first_connection") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let peer = configured_mount_peer(&runtime, &machine.0.0, Arc::default());
    let name = "example.com-docs";
    machine.prepare(name);
    let command = || {
        let mut command = machine.command("mount", name);
        command.env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server");
        command
    };
    let target = machine.path("gran/example.com/docs");
    let mut silent = silent_mount(&target);
    let message = machine.refusal_of(command(), || ());
    assert!(message.contains("already a mount point"), "{message}");
    assert_eq!(peer.accepts(), 0);
    silent.unmount().unwrap();

    let cache = machine.path("caches/example.com/docs");
    let key = granary_store::crypto::SigningKey::from_seed(&[7; 32]).unwrap();
    let origin = cache_origin(&peer.endpoint, &[peer.pin], Some(key.public_key()));
    let held = Cache::open_existing(&cache, CacheSize::default().bytes(), &origin).unwrap();
    assert!(
        machine
            .refusal_of(command(), || ())
            .contains("another process is using this cache")
    );
    Cache::close(held).unwrap();
    assert_eq!(peer.accepts(), 0);

    std::fs::write(
        machine.path("granary/volumes/example.com/docs.card"),
        b"bad card",
    )
    .unwrap();
    assert!(machine.refusal_of(command(), || ()).contains("docs.card"));
    assert_eq!(peer.accepts(), 0);
}

/// Sends the real stop signal and checks the mount table and the cache after exit.
#[track_caller]
fn stop_waiting_child(child: &mut OwnedChild, machine: &Machine) {
    use granary_client::SyncRuntime as _;
    let clock = granary_client::TokioSyncRuntime;
    let started = clock.now();
    send_signal("TERM", child.0.id());
    let status = child.wait();
    assert!(clock.now().saturating_duration_since(started) < std::time::Duration::from_secs(5));
    assert_eq!(status.signal(), Some(libc::SIGTERM));
    assert!(rows_at(&machine.path("gran/example.com/docs")).is_empty());
    let cards = granary_client::VolumeCards::new(machine.0.0.clone(), 0);
    let name = granary_client::ConfiguredVolume::parse(b"example.com/docs").unwrap();
    let loaded = cards.load(&name).unwrap();
    let card = loaded.card.card();
    let origin = cache_origin(&card.endpoint, &card.pins, Some(&card.publisher_key));
    let cache = Cache::open_existing(
        &machine.path("caches/example.com/docs"),
        CacheSize::default().bytes(),
        &origin,
    )
    .unwrap();
    assert!(!cache.is_read_only_degraded());
    cache.close().unwrap();
}

/// Tests the starting route during the pause and the serving route as attachment starts.
#[test]
fn daemon_linux_boot_wait_signals_at_pause_and_attachment() {
    if !require_root("daemon_linux_boot_wait_signals_at_pause_and_attachment") {
        return;
    }
    for (barrier_env, status, clean) in [
        ("GRANARY_TEST_STARTUP_PAUSE", Some(503), false),
        ("GRANARY_TEST_STARTUP_LAST_LOOK", None, false),
        ("GRANARY_TEST_STARTUP_ATTACHMENT", None, true),
    ] {
        let machine = Machine::new();
        let runtime = http_fixture::loopback_runtime();
        let _peer =
            configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), move |_| {
                status
            });
        machine.prepare("example.com-docs");
        let barrier = machine.path("ready");
        let mut command = machine.command_from(
            signal_state_command(["SIGHUP", "default", "blocked", "none"]),
            "mount",
            "example.com-docs",
        );
        command
            .env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server")
            .env(barrier_env, &barrier);
        let mut child = MountedChild {
            child: Some(OwnedChild(command.spawn().unwrap())),
            target: machine.path("gran/example.com/docs"),
        };
        let child = child.child.as_mut().unwrap();
        wait_owner_ready(child, &barrier);
        if clean {
            // Keep attachment parked until the signal thread queues the stop.
            send_signal("TERM", child.0.id());
            wait_owner_ready(child, &barrier.with_extension("stop"));
            std::fs::write(barrier.with_extension("go"), b"").unwrap();
            assert!(child.wait().success());
            assert!(rows_at(&machine.path("gran/example.com/docs")).is_empty());
        } else {
            stop_waiting_child(child, &machine);
        }
    }
}

/// Inherited INT and TERM ignores end a waiting start, while a HUP ignore persists.
#[test]
fn daemon_linux_boot_wait_honors_inherited_signal_dispositions() {
    if !require_root("daemon_linux_boot_wait_honors_inherited_signal_dispositions") {
        return;
    }
    for (signal, number) in [
        ("SIGINT", libc::SIGINT),
        ("SIGTERM", libc::SIGTERM),
        ("SIGHUP", libc::SIGHUP),
    ] {
        let machine = Machine::new();
        let runtime = http_fixture::loopback_runtime();
        let _peer =
            configured_mount_peer_with_status(&runtime, &machine.0.0, Arc::default(), |_| {
                Some(503)
            });
        machine.prepare("example.com-docs");
        let barrier = machine.path("ready");
        // The harness's main thread inherits the block that `watch` gives the real one:
        // the kernel drops an ignored signal that the first thread does not block.
        let mut command = machine.command_from(
            signal_state_command([signal, "ignored", "blocked", "none"]),
            "mount",
            "example.com-docs",
        );
        command
            .env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server")
            .env("GRANARY_TEST_STARTUP_PAUSE", &barrier);
        let mut child = OwnedChild(command.spawn().unwrap());
        wait_owner_ready(&mut child, &barrier);
        send_signal(signal.trim_start_matches("SIG"), child.0.id());
        if number == libc::SIGHUP {
            stop_waiting_child(&mut child, &machine);
        } else {
            assert_eq!(child.wait_with_timeout(HANG).code(), Some(128 + number));
            assert!(rows_at(&machine.path("gran/example.com/docs")).is_empty());
        }
    }
}

/// The child exits promptly with a TLS handshake or an HTTP answer outstanding.
#[test]
fn daemon_linux_boot_wait_signals_during_tls_and_response() {
    if !require_root("daemon_linux_boot_wait_signals_during_tls_and_response") {
        return;
    }
    for handshake in [true, false] {
        let machine = Machine::new();
        let runtime = http_fixture::loopback_runtime();
        let (started, request) = std::sync::mpsc::channel();
        let peer = http_fixture::LoopbackTls::start(&runtime, move || {
            let started = started.clone();
            move |_| {
                started.send(()).unwrap();
                std::future::pending::<
                    Result<
                        hyper::Response<http_body_util::Full<hyper::body::Bytes>>,
                        std::io::Error,
                    >,
                >()
            }
        });
        // Hold the first TCP connection before forwarding any TLS bytes.
        let held = handshake.then(|| HeldPeer::start(&peer.endpoint));
        let endpoint = held.as_ref().map_or(&peer.endpoint, |peer| &peer.endpoint);
        install_mount_card(&machine.0.0, "example.com/docs", |card| {
            card.endpoint.clone_from(endpoint);
            card.pins = vec![peer.pin];
        });
        machine.prepare("example.com-docs");
        let mut command = machine.command_from(
            signal_state_command(["SIGHUP", "default", "blocked", "none"]),
            "mount",
            "example.com-docs",
        );
        command.env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server");
        let mut child = OwnedChild(command.spawn().unwrap());
        if let Some(peer) = &held {
            peer.connected.recv_timeout(HANG).unwrap();
        } else {
            request.recv_timeout(HANG).unwrap();
        }
        stop_waiting_child(&mut child, &machine);
        if let Some(peer) = held {
            peer.release.wait();
        }
    }
}

/// Stops a child with an unanswered loopback DNS query. Only the child's
/// mount namespace sees the test resolver and hosts lookup policy.
#[test]
fn daemon_linux_boot_wait_signals_during_name_lookup() {
    if !require_root("daemon_linux_boot_wait_signals_during_name_lookup") {
        return;
    }
    let machine = Machine::new();
    let resolver = std::net::UdpSocket::bind("127.0.0.99:53").unwrap();
    resolver
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let resolv = machine.path("resolv.conf");
    let nsswitch = machine.path("nsswitch.conf");
    std::fs::write(
        &resolv,
        "nameserver 127.0.0.99\noptions timeout:15 attempts:2\n",
    )
    .unwrap();
    std::fs::write(&nsswitch, "hosts: dns\n").unwrap();
    let endpoint = "https://never-answered.test";
    install_mount_card(&machine.0.0, "example.com/docs", |card| {
        card.endpoint = endpoint.into();
    });
    machine.prepare("example.com-docs");
    let launcher = signal_state_command(["SIGHUP", "default", "blocked", "none"]);
    let mut command = std::process::Command::new("unshare");
    command.args(["--mount", "--propagation", "private", "sh", "-ec",
        "mount --bind \"$1\" /etc/resolv.conf; mount --bind \"$2\" /etc/nsswitch.conf; shift 2; exec \"$@\"",
        "boot-dns"])
        .arg(resolv).arg(nsswitch)
        .arg(launcher.get_program()).args(launcher.get_args())
        .stdin(std::fs::File::open("/proc/self/exe").unwrap());
    let mut command = machine.command_from(command, "mount", "example.com-docs");
    command.env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server");
    let mut child = OwnedChild(command.spawn().unwrap());
    let (received, source) = resolver.recv_from(&mut [0; 512]).unwrap();
    assert!(received > 12 && source.ip().is_loopback());
    stop_waiting_child(&mut child, &machine);
}

/// Fills a loopback listener's accept queue and observes the next connect
/// in `SYN_SENT` before stopping the child.
#[test]
fn daemon_linux_boot_wait_signals_during_connect() {
    if !require_root("daemon_linux_boot_wait_signals_during_connect") {
        return;
    }
    let machine = Machine::new();
    let runtime = http_fixture::loopback_runtime();
    let listener = runtime.block_on(async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        socket.listen(1).unwrap()
    });
    let addr = listener.local_addr().unwrap();
    let _full_queue = [(); 2].map(|()| {
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2)).unwrap()
    });
    let endpoint = format!("https://{addr}");
    install_mount_card(&machine.0.0, "example.com/docs", |card| {
        card.endpoint.clone_from(&endpoint);
    });
    machine.prepare("example.com-docs");
    let mut command = machine.command_from(
        signal_state_command(["SIGHUP", "default", "blocked", "none"]),
        "mount",
        "example.com-docs",
    );
    command.env("GRANARY_TEST_BOOT_OPTIONS", "--wait-for-server");
    let mut child = OwnedChild(command.spawn().unwrap());
    let remote = format!("0100007F:{:04X}", addr.port());
    for _ in 0..500 {
        let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
        if table.lines().any(|line| {
            let mut columns = line.split_whitespace().skip(2);
            columns.next() == Some(remote.as_str()) && columns.next() == Some("02")
        }) {
            stop_waiting_child(&mut child, &machine);
            return;
        }
        assert!(child.0.try_wait().unwrap().is_none());
        pause(std::time::Duration::from_millis(10));
    }
    panic!("the mount did not enter SYN_SENT on the full loopback listener");
}
