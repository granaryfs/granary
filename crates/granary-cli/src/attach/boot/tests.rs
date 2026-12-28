// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::attach::{MountTarget, parse_mount, writable_flag_given};

fn words(line: &str) -> Vec<OsString> {
    line.split_whitespace().map(OsString::from).collect()
}

#[test]
fn prepare_mount_takes_one_name_or_one_instance() {
    for line in [
        "my-org.com/tools",
        "-- my-org.com/tools",
        r"--systemd-instance my\x2dorg.com-tools",
        r"--systemd-instance -- my\x2dorg.com-tools",
        r"my\x2dorg.com-tools --systemd-instance",
    ] {
        assert_eq!(
            parse(&words(line)).unwrap().to_string(),
            "my-org.com/tools",
            "{line}"
        );
    }
    for (line, expected) in [
        ("", "expected a volume"),
        ("--systemd-instance --", "expected a volume"),
        ("example.com/a example.com/b", "expected only one volume"),
        ("example.com/a --help", "unknown option"),
        ("-x", "unknown option"),
        ("--systemd-instance=1 example.com-a", "unknown option"),
        ("example.com", "expected <organization>/<volume>"),
        (
            "--systemd-instance example.com/a",
            "not a systemd instance name of a volume",
        ),
    ] {
        let error = parse(&words(line)).unwrap_err();
        assert!(error.starts_with(expected), "{line}: {error}");
    }
    // After `--`, nothing is an option.
    for line in ["-- --help", "-- --systemd-instance", "-- -- example.com/a"] {
        let error = parse(&words(line)).unwrap_err();
        assert!(!error.contains("unknown option"), "{line}: {error}");
    }
}

#[test]
fn prepare_mount_is_for_root() {
    let credentials = |ruid, euid| ProcessCredentials {
        ruid,
        euid,
        set_id_tainted: false,
        ..process_credentials()
    };
    let name = ConfiguredVolume::parse(b"example.com/tools").unwrap();
    // Missing cards are not reported, so nothing was read.
    let cards = VolumeCards::new(PathBuf::from("/nonexistent"), 0);
    let refusal = |credentials| {
        prepare_volume(&name, &credentials, &cards, &Places::system(), &|line| {
            panic!("{line}")
        })
        .unwrap_err()
    };
    assert_eq!(refusal(credentials(1234, 1234)), "run this command as root");
    assert!(refusal(credentials(1234, 0)).contains("set-ID"));
    let missing = refusal(credentials(0, 0));
    assert!(
        missing.contains("/nonexistent/granary/volumes/example.com/tools.card"),
        "{missing}"
    );
}

#[test]
fn mount_takes_an_instance_with_the_options_of_the_service() {
    let line = r"--systemd-instance --foreground --allow-other --seq 41 --cache-size 20GiB -- \
                 my\x2dorg.com-tools";
    let args = parse_mount(&words(&line.replace("\\\n", " "))).unwrap();
    assert!(matches!(
        &args.target,
        MountTarget::Configured { name, mountpoint: None, at_boot: true }
            if name == "my-org.com/tools"
    ));
    assert_eq!(args.seq, Some(41));
    assert!(args.allow_other);
    // A command to repeat takes the ordinary name.
    assert!(
        args.retry_flags
            .iter()
            .all(|(flag, _)| flag != SYSTEMD_INSTANCE)
    );

    // The ordinary form takes `--` too.
    let args = parse_mount(&words("--allow-other -- example.com/tools /mnt")).unwrap();
    assert!(matches!(
        &args.target,
        MountTarget::Configured { mountpoint: Some(path), at_boot: false, .. }
            if path == std::path::Path::new("/mnt")
    ));
    assert!(!writable_flag_given(&words(
        "-- example.com/tools --writable"
    )));

    for (line, expected) in [
        (
            "--systemd-instance example.com-tools /mnt",
            "--systemd-instance takes the instance name and no mountpoint",
        ),
        (
            "--systemd-instance",
            "--systemd-instance takes the instance name and no mountpoint",
        ),
        (
            "--systemd-instance --cache-dir /cache example.com-tools",
            "--systemd-instance takes no --cache-dir",
        ),
        (
            "--systemd-instance --writable example.com-tools",
            "a mount by name takes its connection from the card and is read-only",
        ),
        (
            "--systemd-instance example.com/tools",
            "--systemd-instance: not a systemd instance name",
        ),
        ("-- --systemd-instance", "expected 2 positional arguments"),
        ("-- --help", "expected 2 positional arguments"),
    ] {
        let error = parse_mount(&words(line)).unwrap_err();
        assert!(error.starts_with(expected), "{line}: {error}");
    }
}
