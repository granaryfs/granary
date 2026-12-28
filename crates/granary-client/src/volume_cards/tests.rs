// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use granary_net::connection_card::{
    ConnectionCard, encode,
    fixtures::{fixture, organization, other_key},
};
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, renameat};
use nix::sys::stat::{Mode, fchmod, fstat};
use nix::unistd::{geteuid, linkat};

use super::*;
#[cfg(target_vendor = "apple")]
use crate::fsguard::testutil::add_acl;
use crate::fsguard::testutil::{
    create_dir, mkfifo, open_fixture, remove_file, set_mode, symlink, within_deadline, write,
};
use crate::overlay_test_support::{ScratchDir, vol};
use crate::profile_store::record;

/// A card directory of its own that holds a valid card for `example.com/tools`.
struct Machine(ScratchDir);

impl Machine {
    fn new() -> Self {
        let machine = Self(ScratchDir::new());
        public_dir(&machine.0.0.join("granary"));
        public_dir(&machine.path(""));
        machine.install("example.com", "tools", &card("example.com", "tools"));
        machine
    }

    /// The path `relative` below `granary/volumes`.
    fn path(&self, relative: &str) -> PathBuf {
        self.0.0.join("granary/volumes").join(relative)
    }

    /// Write `card` as the file `volume` of `organization`.
    fn install(&self, organization: &str, volume: &str, card: &ConnectionCard) -> PathBuf {
        self.install_bytes(organization, volume, encode(card).unwrap().as_bytes())
    }

    fn install_bytes(&self, organization: &str, volume: &str, bytes: &[u8]) -> PathBuf {
        let directory = self.path(organization);
        if directory.symlink_metadata().is_err() {
            public_dir(&directory);
        }
        let path = directory.join(format!("{volume}.card"));
        write(&path, bytes);
        set_mode(&path, 0o644);
        path
    }

    fn cards(&self) -> VolumeCards {
        VolumeCards::new(self.0.0.clone(), geteuid().as_raw())
    }

    fn load(&self, name: &str) -> Result<LoadedVolumeCard, VolumeCardError> {
        self.cards().load(&configured(name))
    }

    /// Load `example.com/tools`, which must succeed, and show what was skipped.
    #[track_caller]
    fn skipped(&self) -> Vec<String> {
        let loaded = self.load("example.com/tools").unwrap();
        self.relative(&loaded.skipped)
    }

    /// The messages of `errors` without the path of the card directory.
    ///
    /// Panics if a formatted error omits the full card-directory prefix on its
    /// path or on any conflicting card path in [`VolumeCardError::SharedKey`].
    #[track_caller]
    fn relative<'a>(&self, errors: impl IntoIterator<Item = &'a VolumeCardError>) -> Vec<String> {
        let mut prefix = String::new();
        escaped_path(&mut prefix, &self.path(""));
        let separator = format!(", {prefix}");
        let mut rendered = Vec::new();
        for error in errors {
            let text = error.to_string();
            let Some(rest) = text.strip_prefix(&prefix) else {
                panic!("expected prefix {prefix:?} in {text:?}");
            };
            let VolumeCardError::SharedKey { others, .. } = error else {
                rendered.push(rest.to_owned());
                continue;
            };
            let Some((path, after_path)) = rest.split_once(": ") else {
                panic!("expected message after path in {text:?}");
            };
            let Some((label, list)) = after_path.split_once(": ") else {
                panic!("expected conflicting paths in {text:?}");
            };
            let Some(list) = list.strip_prefix(&prefix) else {
                panic!("expected prefix {prefix:?} on conflicting paths in {text:?}");
            };
            let relative_others: Vec<_> = list.split(&separator).collect();
            assert_eq!(relative_others.len(), others.len(), "{text:?}");
            rendered.push(format!("{path}: {label}: {}", relative_others.join(", ")));
        }
        rendered
    }

    /// The message of the refusal of `example.com/tools`.
    #[track_caller]
    fn refusal(&self) -> String {
        self.refusal_of("example.com/tools")
    }

    #[track_caller]
    fn refusal_of(&self, name: &str) -> String {
        let error = self.load(name).unwrap_err();
        self.relative([&error]).remove(0)
    }
}

fn public_dir(path: &Path) {
    create_dir(path);
    set_mode(path, 0o755);
}

/// Run `check` while `path` has `mode`, then restore its earlier mode.
///
/// The descriptor is opened first, because an unreadable entry cannot be
/// opened again to restore its mode. A drop guard restores the mode even if
/// `check` panics so scratch cleanup can still remove it.
fn while_mode<T>(path: &Path, mode: libc::mode_t, check: impl FnOnce() -> T) -> T {
    struct RestoreMode(std::fs::File, Mode);

    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let result = fchmod(&self.0, self.1);
            if !std::thread::panicking() {
                result.unwrap();
            }
        }
    }

    let file = open_fixture(path, OFlag::O_RDONLY, 0);
    let previous = Mode::from_bits_truncate(fstat(&file).unwrap().st_mode);
    let guard = RestoreMode(file, previous);
    fchmod(&guard.0, Mode::from_bits_truncate(mode)).unwrap();
    check()
}

fn rename(from: &Path, to: &Path) {
    renameat(AT_FDCWD, from, AT_FDCWD, to).unwrap();
}

fn configured(name: &str) -> ConfiguredVolume {
    ConfiguredVolume::parse(name.as_bytes()).unwrap()
}

/// A card with the publisher key of the shared fixtures.
fn card(organization_name: &str, volume: &str) -> ConnectionCard {
    ConnectionCard {
        volume: vol(volume),
        organization: Some(organization(organization_name)),
        ..decode(&fixture("demo-v1")).unwrap().card().clone()
    }
}

#[test]
fn configured_names_are_parsed_unchanged() {
    for (name, organization, volume) in [
        ("example.com/tools", "example.com", "tools"),
        ("a.b/1", "a.b", "1"),
        ("eng.example.com/tools", "eng.example.com", "tools"),
        ("xn--bcher-kva.example/a-b", "xn--bcher-kva.example", "a-b"),
    ] {
        let parsed = configured(name);
        assert_eq!(parsed.organization().as_str(), organization);
        assert_eq!(parsed.volume().as_str(), volume);
        assert_eq!(parsed.to_string(), name);
    }
}

#[test]
fn configured_names_refuse_each_broken_rule() {
    use ConfiguredVolumeError::{MissingSeparator, Organization, Volume};
    use OrganizationNameError::{Label, NumericLastLabel, SingleLabel};
    use VolumeNameError::{BadByte, Empty};

    for (name, error) in [
        ("", MissingSeparator),
        ("tools", MissingSeparator),
        ("example.com", MissingSeparator),
        ("/", Organization(Label(Empty))),
        ("/tools", Organization(Label(Empty))),
        ("../../x", Organization(Label(Empty))),
        ("example.com./tools", Organization(Label(Empty))),
        ("example/tools", Organization(SingleLabel)),
        ("a/b/c", Organization(SingleLabel)),
        ("10.0.0.1/tools", Organization(NumericLastLabel)),
        (
            "Example.com/tools",
            Organization(Label(BadByte { byte: b'E' })),
        ),
        ("example.com/", Volume(Empty)),
        ("example.com//tools", Volume(BadByte { byte: b'/' })),
        ("example.com/a/b", Volume(BadByte { byte: b'/' })),
        ("example.com/tools/", Volume(BadByte { byte: b'/' })),
        ("example.com/..", Volume(BadByte { byte: b'.' })),
        ("example.com/Tools", Volume(BadByte { byte: b'T' })),
        ("example.com/tools\n", Volume(BadByte { byte: b'\n' })),
    ] {
        assert_eq!(
            ConfiguredVolume::parse(name.as_bytes()),
            Err(error),
            "{name:?}"
        );
    }
    assert_eq!(
        MissingSeparator.to_string(),
        "expected <organization>/<volume>, such as example.com/tools"
    );
    assert_eq!(
        Volume(Empty).to_string(),
        VolumeNameError::Empty.to_string()
    );
    assert_eq!(
        Organization(SingleLabel).to_string(),
        SingleLabel.to_string()
    );
}

/// The expected values are the output of `systemd-escape` 255. A machine that has
/// the command compares them with its own version too.
#[test]
fn systemd_instance_equals_systemd_escape() {
    let systemd_escape = |argument: &[&str]| match std::process::Command::new("systemd-escape")
        .args(argument)
        .output()
    {
        Ok(output) => {
            assert!(output.status.success(), "{argument:?}: {output:?}");
            Some(output.stdout)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            eprintln!("SKIP: systemd-escape is not installed");
            None
        }
        Err(error) => panic!("{error}"),
    };
    for (name, instance) in [
        ("example.com/tools", "example.com-tools"),
        ("my-org.com/my-tools", r"my\x2dorg.com-my\x2dtools"),
        (
            "xn--bcher-kva.example/a--b",
            r"xn\x2d\x2dbcher\x2dkva.example-a\x2d\x2db",
        ),
        ("1.example/0", "1.example-0"),
    ] {
        assert_eq!(configured(name).to_systemd_instance(), instance);
        for (argument, expected) in [
            (["--", name].as_slice(), instance),
            (["--unescape", "--", instance].as_slice(), name),
        ] {
            if let Some(printed) = systemd_escape(argument) {
                assert_eq!(printed, format!("{expected}\n").as_bytes());
            }
        }
        assert_eq!(
            ConfiguredVolume::from_systemd_instance(instance.as_bytes()),
            Ok(configured(name))
        );
    }
}

/// Anything that `systemd-escape` does not print for a volume is refused, also
/// if systemd itself would read the same name from it.
#[test]
fn only_the_canonical_systemd_instance_is_a_volume() {
    use ConfiguredVolumeError::{Instance, MissingSeparator, Organization, Volume};
    for (instance, expected) in [
        (r"example\x2ecom-tools", Instance),
        (r"example.com\x2ftools", Instance),
        (r"my\x2Dorg.com-tools", Instance),
        (r"my\x2dorg.com-a\x2", Instance),
        (r"example.com-tools\", Instance),
        (r"example.com-a\\x2db", Instance),
        (r"..\x2f..\x2fx", Instance),
        ("example.com/tools", Instance),
        ("", MissingSeparator),
        ("tools", MissingSeparator),
        (r"\x2d\x2dhelp", MissingSeparator),
    ] {
        assert_eq!(
            ConfiguredVolume::from_systemd_instance(instance.as_bytes()),
            Err(expected),
            "{instance}"
        );
    }
    for instance in [
        "--help",
        "../../x",
        "-",
        ".-.",
        "..-..-x",
        // A `-` of the volume that is not escaped.
        "example.com-my-tools",
    ] {
        assert!(
            matches!(
                ConfiguredVolume::from_systemd_instance(instance.as_bytes()),
                Err(Organization(_) | Volume(_))
            ),
            "{instance}"
        );
    }
    assert_eq!(
        ConfiguredVolume::from_systemd_instance(b"example.com-\xff"),
        Err(Instance)
    );
    assert_eq!(
        Instance.to_string(),
        "not a systemd instance name of a volume. Use what `systemd-escape \
         <organization>/<volume>` prints"
    );
}

#[test]
fn configured_names_fit_in_a_systemd_unit_name() {
    let label = "a".repeat(63);
    let organization_of = |last: usize| format!("{label}.{label}.{label}.{}", &label[..last]);
    let dashes = |tail: usize| format!("a{}{}", "-".repeat(50), "a".repeat(tail));
    for (name, len) in [
        // An organization of 224 bytes leaves room for a volume of one byte.
        (format!("{}/a", organization_of(32)), 226),
        (format!("{}/a", organization_of(33)), 227),
        (format!("{}/aa", organization_of(32)), 227),
        // Each `-` in a name counts as four bytes.
        (format!("my-org.com/{}", dashes(11)), 226),
        (format!("my-org.com/{}", dashes(12)), 227),
        (format!("my--org.com/{}", dashes(8)), 227),
    ] {
        let result = ConfiguredVolume::parse(name.as_bytes());
        if len == 226 {
            let name = result.unwrap();
            let instance = name.to_systemd_instance();
            assert_eq!(instance.len(), len, "{name}");
            assert_eq!(
                ConfiguredVolume::from_systemd_instance(instance.as_bytes()),
                Ok(name)
            );
        } else {
            let error = ConfiguredVolumeError::TooLong { len };
            assert_eq!(result, Err(error), "{name}");
            let instance = name.replace('-', r"\x2d").replace('/', "-");
            assert_eq!(
                ConfiguredVolume::from_systemd_instance(instance.as_bytes()),
                Err(error)
            );
            assert_eq!(
                error.to_string(),
                "organization and volume need 227 bytes in a systemd unit name \
                 (max 226, each '-' in a name counts as 4)"
            );
        }
    }
}

#[test]
fn system_cards_belong_to_root_in_etc() {
    let cards = VolumeCards::system();
    assert_eq!(cards.base, Path::new("/etc"));
    assert_eq!(cards.owner, 0);
}

#[test]
fn loads_the_card_of_a_configured_volume() {
    let machine = Machine::new();
    let expected = card("example.com", "tools");
    let loaded = machine.load("example.com/tools").unwrap();
    assert_eq!(loaded.card.card(), &expected);
    assert!(loaded.skipped.is_empty());

    // Surrounding white space, blank lines included, is not part of the card.
    let line = encode(&expected).unwrap();
    let spaced = format!("\n \t{line}\r\n\n");
    machine.install_bytes("example.com", "tools", spaced.as_bytes());
    assert_eq!(
        machine.load("example.com/tools").unwrap().card.card(),
        &expected
    );

    // A card padded with white space to the exact raw-length limit still loads.
    let at_limit = format!("{line}{}", " ".repeat(CARD_RAW_MAX - line.len()));
    assert_eq!(at_limit.len(), CARD_RAW_MAX);
    let path = machine.install_bytes("example.com", "tools", at_limit.as_bytes());
    assert_eq!(
        machine.load("example.com/tools").unwrap().card.card(),
        &expected
    );

    // A second link gives nobody a way to write the card.
    let second = machine.0.0.join("second");
    linkat(AT_FDCWD, &path, AT_FDCWD, &second, AtFlags::empty()).unwrap();
    machine.load("example.com/tools").unwrap();

    // Listing `granary` and the volume's organization is not needed.
    for unlisted in [machine.0.0.join("granary"), machine.path("example.com")] {
        let loaded = while_mode(&unlisted, 0o311, || machine.load("example.com/tools")).unwrap();
        assert_eq!(loaded.card.card(), &expected);
        assert!(loaded.skipped.is_empty(), "{:?}", loaded.skipped);
    }
}

#[test]
fn reports_the_first_missing_path() {
    let machine = Machine::new();
    for (name, path) in [
        ("example.com/other", "example.com/other.card"),
        ("example.org/tools", "example.org"),
    ] {
        let error = machine.load(name).unwrap_err();
        assert!(
            matches!(&error, VolumeCardError::Missing { path: missing } if *missing == machine.path(path)),
            "{error:?}"
        );
        assert_eq!(machine.refusal_of(name), format!("{path}: not found"));
    }

    let granary = machine.0.0.join("granary");
    for missing in [granary.join("volumes"), granary] {
        rename(&missing, &machine.0.0.join("moved"));
        let error = machine.load("example.com/tools").unwrap_err();
        assert!(
            matches!(&error, VolumeCardError::Missing { path } if *path == missing),
            "{error:?}"
        );
        rename(&machine.0.0.join("moved"), &missing);
    }
}

#[test]
fn refuses_a_file_that_is_not_one_card() {
    let machine = Machine::new();
    let line = encode(&card("example.com", "tools")).unwrap();
    let mut damaged = line.clone().into_bytes();
    let last = damaged.last_mut().unwrap();
    *last = if *last == b'q' { b'p' } else { b'q' };
    let too_long = format!("{line}{}", " ".repeat(CARD_RAW_MAX - line.len() + 1)).into_bytes();
    assert_eq!(too_long.len(), CARD_RAW_MAX + 1);
    for (bytes, reason) in [
        (
            Vec::new(),
            CardError::Malformed("card is missing the bech32m separator"),
        ),
        (damaged, CardError::Bech32mChecksum),
        (too_long, CardError::RawTooLong),
        (record(line.as_bytes()), CardError::InvalidAsciiLine),
        (
            format!("{line}\n{line}\n").into_bytes(),
            CardError::InvalidAsciiLine,
        ),
    ] {
        machine.install_bytes("example.com", "tools", &bytes);
        assert_eq!(
            machine.refusal(),
            format!("example.com/tools.card: {reason}")
        );
    }
}

#[test]
fn the_card_must_name_its_own_path() {
    let machine = Machine::new();
    let without = ConnectionCard {
        organization: None,
        ..card("example.com", "tools")
    };
    for (card, reason) in [
        (
            card("example.com", "other"),
            "the card is for another volume than its file name",
        ),
        (
            card("example.org", "tools"),
            "the card is for another organization than its directory",
        ),
        (
            card("eng.example.com", "tools"),
            "the card is for another organization than its directory",
        ),
        (
            without,
            "the card names no organization, get a card that names the organization of its \
             directory",
        ),
    ] {
        machine.install("example.com", "tools", &card);
        assert_eq!(
            machine.refusal(),
            format!("example.com/tools.card: {reason}")
        );
    }
}

#[test]
fn refuses_write_access_for_group_or_others_at_every_level() {
    let machine = Machine::new();
    let granary = machine.0.0.join("granary");
    for (path, mode) in [
        (granary.clone(), 0o755),
        (granary.join("volumes"), 0o755),
        (granary.join("volumes/example.com"), 0o755),
        (granary.join("volumes/example.com/tools.card"), 0o644),
    ] {
        for writable in [0o020, 0o002] {
            set_mode(&path, mode | writable);
            let error = machine.load("example.com/tools").unwrap_err();
            assert!(
                matches!(
                    &error,
                    VolumeCardError::Unsafe { path: refused, reason }
                        if *refused == path && reason.contains("grant unsafe access")
                ),
                "{error:?}"
            );
        }
        set_mode(&path, mode);
        machine.load("example.com/tools").unwrap();
    }
}

#[test]
fn refuses_a_symbolic_link_at_every_level() {
    let machine = Machine::new();
    let granary = machine.0.0.join("granary");
    let moved = machine.0.0.join("moved");
    let directory = "not a directory, or a symbolic link to one";
    for (path, expected) in [
        (granary.clone(), directory),
        (granary.join("volumes"), directory),
        (granary.join("volumes/example.com"), directory),
        (
            granary.join("volumes/example.com/tools.card"),
            "a symbolic link is not accepted",
        ),
    ] {
        rename(&path, &moved);
        symlink(&moved, &path);
        let error = machine.load("example.com/tools").unwrap_err();
        assert!(
            matches!(
                &error,
                VolumeCardError::Unsafe { path: refused, reason }
                    if *refused == path && reason == expected
            ),
            "{error:?}"
        );
        remove_file(&path);
        rename(&moved, &path);
        machine.load("example.com/tools").unwrap();
    }

    // The base is trusted and may be a link, as `/etc` is on macOS.
    let link = machine.0.0.join("etc");
    symlink(&machine.0.0, &link);
    let cards = VolumeCards {
        base: link,
        ..machine.cards()
    };
    cards.load(&configured("example.com/tools")).unwrap();
}

#[test]
fn refuses_a_dangling_card_symlink() {
    let machine = Machine::new();
    let path = machine.path("example.com/tools.card");
    remove_file(&path);
    symlink(&machine.path("example.com/missing.card"), &path);
    assert!(matches!(
        machine.load("example.com/tools"),
        Err(VolumeCardError::Unsafe { path: refused, reason })
            if refused == path && reason == "a symbolic link is not accepted"
    ));
}

#[test]
fn refuses_an_entry_of_the_wrong_type() {
    let machine = Machine::new();
    public_dir(&machine.path("example.com/directory.card"));
    assert_eq!(
        machine.refusal_of("example.com/directory"),
        "example.com/directory.card: not a regular file"
    );

    write(&machine.path("example.org"), b"");
    assert_eq!(
        machine.refusal_of("example.org/tools"),
        "example.org: not a directory, or a symbolic link to one"
    );

    mkfifo(&machine.path("example.com/pipe.card"));
    let cards = machine.cards();
    let error = within_deadline("load a FIFO", move || {
        cards.load(&configured("example.com/pipe"))
    })
    .unwrap_err();
    assert_eq!(
        machine.relative([&error]),
        ["example.com/pipe.card: not a regular file"]
    );
}

#[cfg(target_vendor = "apple")]
#[test]
fn refuses_a_granting_acl_at_every_level() {
    for relative in [
        "granary",
        "granary/volumes",
        "granary/volumes/example.com",
        "granary/volumes/example.com/tools.card",
    ] {
        let machine = Machine::new();
        let path = machine.0.0.join(relative);
        add_acl(&path, "everyone allow write");
        let error = machine.load("example.com/tools").unwrap_err();
        assert!(
            matches!(
                &error,
                VolumeCardError::Unsafe { path: refused, reason }
                    if *refused == path && reason.to_ascii_lowercase().contains("acl")
            ),
            "{error:?}"
        );
    }
}

#[test]
fn refuses_a_publisher_key_of_another_organization() {
    let machine = Machine::new();
    // One organization may use its key for several volumes.
    machine.install("example.com", "data", &card("example.com", "data"));
    machine.load("example.com/tools").unwrap();

    machine.install("example.org", "music", &card("example.org", "music"));
    machine.install("example.org", "films", &card("example.org", "films"));
    machine.install(
        "example.org",
        "own-key",
        &other_key(card("example.org", "own-key")),
    );
    assert_eq!(
        machine.refusal(),
        "example.com/tools.card: another organization uses the same publisher key: \
             example.org/films.card, example.org/music.card"
    );
    assert_eq!(
        machine.refusal_of("example.org/music"),
        "example.org/music.card: another organization uses the same publisher key: \
             example.com/data.card, example.com/tools.card"
    );
    machine.load("example.org/own-key").unwrap();
}

#[test]
fn refuses_a_shared_key_in_a_card_with_an_uppercase_suffix() {
    let machine = Machine::new();
    let installed = machine.install("example.org", "tools", &card("example.org", "tools"));
    rename(&installed, &installed.with_extension("CARD"));
    assert_eq!(
        machine.refusal(),
        "example.com/tools.card: another organization uses the same publisher key: \
             example.org/tools.CARD"
    );
}

#[test]
fn reports_refused_cards_of_other_organizations_and_goes_on() {
    let machine = Machine::new();
    let shared = |organization: &str| encode(&card(organization, "tools")).unwrap();

    // None of these cards may count, so none of their keys is compared.
    machine.install_bytes("a.example", "damaged", b"grancard-v1");
    machine.install("a.example", "moved", &card("a.example", "tools"));
    machine.install("a.example", "stray", &card("example.com", "stray"));
    let unnamed = ConnectionCard {
        organization: None,
        ..card("a.example", "unnamed")
    };
    machine.install("a.example", "unnamed", &unnamed);
    let writable = machine.install("a.example", "writable", &card("a.example", "writable"));
    set_mode(&writable, 0o664);
    symlink(&writable, &machine.path("a.example/link.card"));
    public_dir(&machine.path("a.example/directory.card"));
    mkfifo(&machine.path("a.example/pipe.card"));
    write(&machine.path("a.example/Tools.card"), b"");
    write(&machine.path("a.example/T\x1b\n.card"), b"");
    write(&machine.path("a.example/.card"), b"");

    machine.install_bytes("b.example", "tools", shared("b.example").as_bytes());
    set_mode(&machine.path("b.example"), 0o775);
    symlink(&machine.path("example.com"), &machine.path("c.example"));
    machine.install_bytes("Example.org", "tools", b"");

    let cards = machine.cards();
    let loaded = within_deadline("skip a FIFO card", move || {
        cards.load(&configured("example.com/tools"))
    })
    .unwrap();
    assert_eq!(
        machine.relative(&loaded.skipped),
        [
            "Example.org: organization name byte 0x45 (allowed: [a-z0-9.-])",
            "a.example/.card: empty volume name",
            r"a.example/T\x1b\x0a.card: volume name byte 0x54 (DNS-1123: [a-z0-9-])",
            "a.example/Tools.card: volume name byte 0x54 (DNS-1123: [a-z0-9-])",
            "a.example/damaged.card: card has incomplete bech32m framing",
            "a.example/directory.card: not a regular file",
            "a.example/link.card: a symbolic link is not accepted",
            "a.example/moved.card: the card is for another volume than its file name",
            "a.example/pipe.card: not a regular file",
            "a.example/stray.card: the card is for another organization than its directory",
            "a.example/unnamed.card: the card names no organization, get a card that names the \
             organization of its directory",
            "a.example/writable.card: permissions 664 grant unsafe access to group or other",
            "b.example: permissions 775 grant unsafe access to group or other",
            "c.example: not a directory, or a symbolic link to one",
        ]
    );

    let control_path = PathBuf::from("a.example/T\x1b\n.card");
    for (error, expected) in [
        (
            VolumeCardError::Missing {
                path: control_path.clone(),
            },
            r"a.example/T\x1b\x0a.card: not found",
        ),
        (
            VolumeCardError::Missing {
                path: PathBuf::from(OsStr::from_bytes(b"a.example/\xc2\x9b\xff.card")),
            },
            r"a.example/\xc2\x9b\xff.card: not found",
        ),
        (
            VolumeCardError::Unsafe {
                path: control_path.clone(),
                reason: "a.example/T\x1b\n.card has an extended ACL".to_owned(),
            },
            r"a.example/T\x1b\x0a.card: a.example/T\x1b\x0a.card has an extended ACL",
        ),
        (
            VolumeCardError::Unreadable {
                path: control_path.clone(),
                source: io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
            },
            r"a.example/T\x1b\x0a.card: denied",
        ),
        (
            VolumeCardError::SharedKey {
                path: control_path,
                others: vec![PathBuf::from("b.example/U\x1b\n.card")],
                skipped: Vec::new(),
            },
            "a.example/T\\x1b\\x0a.card: another organization uses the same publisher key: \
             b.example/U\\x1b\\x0a.card",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn a_pair_that_is_too_long_is_reported() {
    let machine = Machine::new();
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "b".repeat(30));
    let installed = machine.install(&long, "tools", &card(&long, "tools"));
    rename(&installed, &installed.with_extension("CARD"));
    assert_eq!(
        machine.skipped(),
        [format!(
            "{long}/tools.CARD: organization and volume need 228 bytes in a systemd unit name \
             (max 226, each '-' in a name counts as 4)"
        )]
    );
}

#[test]
fn ignores_entries_that_cannot_be_cards() {
    let machine = Machine::new();
    let shared = encode(&card("example.org", "tools")).unwrap();
    write(&machine.path("README"), b"text");
    write(&machine.path("notes.txt"), b"text");
    write(&machine.path("example.net.card"), shared.as_bytes());
    mkfifo(&machine.path("pipe"));
    machine.install("example.org", "own", &other_key(card("example.org", "own")));
    for name in ["tools.card.new", "tools.env", "card", "tools"] {
        write(&machine.path("example.org").join(name), shared.as_bytes());
    }
    // The search goes no deeper than `<organization>/<volume>.card`.
    public_dir(&machine.path("example.org/nested"));
    write(
        &machine.path("example.org/nested/tools.card"),
        shared.as_bytes(),
    );
    let cards = machine.cards();
    let loaded = within_deadline("ignore a FIFO", move || {
        cards.load(&configured("example.com/tools"))
    })
    .unwrap();
    assert!(loaded.skipped.is_empty(), "{:?}", loaded.skipped);
}

#[test]
fn an_unlisted_directory_is_reported_and_volumes_is_required() {
    if geteuid().is_root() {
        return; // Root can list every directory and read every file.
    }
    let machine = Machine::new();
    let other = "example.org";
    let other_card = machine.install(other, "tools", &other_key(card(other, "tools")));
    let loaded = while_mode(&other_card, 0o000, || machine.load("example.com/tools")).unwrap();
    assert!(
        matches!(
            loaded.skipped.as_slice(),
            [VolumeCardError::Unreadable { path, source }]
                if *path == other_card
                    && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "{:?}",
        loaded.skipped
    );

    let other_dir = machine.path(other);
    let loaded = while_mode(&other_dir, 0o311, || machine.load("example.com/tools")).unwrap();
    assert!(
        matches!(
            loaded.skipped.as_slice(),
            [VolumeCardError::Unreadable { path, source }]
                if *path == other_dir
                    && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "{:?}",
        loaded.skipped
    );

    let volumes = machine.0.0.join("granary/volumes");
    let error = while_mode(&volumes, 0o311, || machine.load("example.com/tools")).unwrap_err();
    assert!(
        matches!(
            &error,
            VolumeCardError::Unreadable { path, source }
                if *path == volumes && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "{error:?}"
    );

    let checked = while_mode(&other_card, 0o000, || machine.cards().check()).unwrap();
    assert_eq!(checked.card_count, 1);
    assert!(matches!(
        checked.refused.as_slice(),
        [VolumeCardError::Unreadable { path, source }]
            if *path == other_card && source.kind() == io::ErrorKind::PermissionDenied
    ));
    let checked = while_mode(&other_dir, 0o311, || machine.cards().check()).unwrap();
    assert_eq!(checked.card_count, 1);
    assert!(matches!(
        checked.refused.as_slice(),
        [VolumeCardError::Unreadable { path, source }]
            if *path == other_dir && source.kind() == io::ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        while_mode(&volumes, 0o311, || machine.cards().check()),
        Err(VolumeCardError::Unreadable { path, source })
            if path == volumes && source.kind() == io::ErrorKind::PermissionDenied
    ));
}

/// An all-card check reports each bad entry and leaves nested entries alone.
#[test]
fn checks_one_level_and_continues_after_refusals() {
    let machine = Machine::new();
    let bad = machine.install_bytes("a.example", "damaged", b"grancard-v1");
    let bad_name = machine.install_bytes("a.example", "T\x1b\n", b"");
    let bad_org = machine.install_bytes("Bad.example", "tools", b"");
    let org_link = machine.path("c.example");
    symlink(&machine.path("example.com"), &org_link);
    let card_link = machine.path("a.example/link.card");
    symlink(&bad, &card_link);
    let note = machine.path("README");
    write(&note, b"");
    let nested = machine.path("a.example/nested");
    public_dir(&nested);
    write(&nested.join("hidden.card"), b"");

    let checked = machine.cards().check().unwrap();
    assert_eq!(checked.card_count, 1);
    assert!(checked.shared_keys.is_empty());
    assert_eq!(checked.ignored, [note, nested]);
    assert!(
        matches!(
            checked.refused.as_slice(),
            [
                VolumeCardError::InvalidName { path: org, .. },
                VolumeCardError::InvalidName { path: name, .. },
                VolumeCardError::InvalidCard { path: card, .. },
                VolumeCardError::Unsafe { path: link, .. },
                VolumeCardError::Unsafe { path: directory, .. },
            ] if org == bad_org.parent().unwrap() && *name == bad_name && *card == bad
                && *link == card_link && *directory == org_link
        ),
        "{checked:?}"
    );
    assert!(checked.refused[1].to_string().contains(r"T\x1b\x0a.card"));
}

#[test]
fn compares_three_hundred_cards_in_several_organizations() {
    let machine = Machine::new();
    let organizations = ["eng.example.com", "example.org", "xn--bcher-kva.example"];
    let mut paths = Vec::new();
    for organization in organizations {
        for index in 0..100 {
            let volume = format!("volume-{index}");
            paths.push(machine.install(
                organization,
                &volume,
                &other_key(card(organization, &volume)),
            ));
        }
    }
    paths.sort_unstable();
    let checked = machine.cards().check().unwrap();
    assert_eq!(checked.card_count, 301);
    assert!(checked.refused.is_empty() && checked.ignored.is_empty());
    assert_eq!(checked.shared_keys.len(), 1);
    assert_eq!(checked.shared_keys[0].paths, paths);
    assert!(machine.skipped().is_empty());

    // The last card in the order of the search still counts.
    let last = "volume-99";
    machine.install(organizations[2], last, &card(organizations[2], last));
    assert_eq!(
        machine.refusal(),
        "example.com/tools.card: another organization uses the same publisher key: \
         xn--bcher-kva.example/volume-99.card"
    );
}

/// The same number of cards in one folder, as an organization with many volumes has.
#[test]
fn compares_three_hundred_cards_in_one_organization() {
    let machine = Machine::new();
    for index in 0..300 {
        let volume = format!("volume-{index}");
        machine.install(
            "example.org",
            &volume,
            &other_key(card("example.org", &volume)),
        );
    }
    let checked = machine.cards().check().unwrap();
    assert_eq!(checked.card_count, 301);
    assert!(checked.refused.is_empty() && checked.ignored.is_empty());
    assert!(machine.skipped().is_empty());

    machine.install(
        "example.org",
        "volume-299",
        &card("example.org", "volume-299"),
    );
    assert_eq!(
        machine.refusal(),
        "example.com/tools.card: another organization uses the same publisher key: \
         example.org/volume-299.card"
    );
}
