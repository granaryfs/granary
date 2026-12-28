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

/// Runs one of the two commands with the arguments of the service.
#[test]
#[ignore = "child of the tests for a mount at boot"]
fn daemon_linux_boot_child() {
    let base = PathBuf::from(std::env::var_os("GRANARY_TEST_BOOT_ROOT").unwrap());
    let instance = std::env::var_os("GRANARY_TEST_BOOT_INSTANCE").unwrap();
    let cards = granary_client::VolumeCards::new(base.clone(), 0);
    let places = boot::Places::below(&base);
    if std::env::var_os("GRANARY_TEST_BOOT").unwrap() == "prepare" {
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
    stop_signals::watch().unwrap();
    let more = std::env::var("GRANARY_TEST_BOOT_OPTIONS").unwrap_or_default();
    let args = ["--systemd-instance", "--foreground", "--allow-other"]
        .into_iter()
        .chain(more.split_whitespace())
        .map(OsString::from)
        .chain([osstr("--"), instance])
        .collect::<Vec<_>>();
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
    let read = || {
        std::process::Command::new("timeout")
            .args(["10", "/bin/cat"])
            .arg(machine.path("gran/example.com/docs/release"))
            .uid(65534)
            .gid(65534)
            .output()
            .unwrap()
    };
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
    let denied = read();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Permission denied"));

    let mut mounted = machine.start(docs, name);
    let release = read();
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
    for (target, mut command) in [
        (&at_boot, machine.command("mount", "example.com-docs")),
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
    assert!(configured_cache(Some(&location), 0, &|_| ()).is_err());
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
