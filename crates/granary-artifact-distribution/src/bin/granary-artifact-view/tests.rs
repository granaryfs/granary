// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use granary_artifact_distribution::{Mount, check_report, mount_at};

use super::verify::{mount_volume, probe_path};

#[test]
fn report_binds_volume_sequence_and_signed_root_independently() -> std::io::Result<()> {
    let root = format!("blake3:{}", "a".repeat(64));
    let line =
        format!("gran mount: pinned volume=cache seq=7 root={root} manifest-root=blake3:manifest");
    assert!(check_report(&line, "cache", 7, &root, None)?);
    assert!(!check_report(
        "unrelated log message",
        "cache",
        7,
        &root,
        None
    )?);
    assert!(check_report(&line, "other", 7, &root, None).is_err());
    assert!(check_report(&line, "cache", 6, &root, None).is_err());
    assert!(check_report(&line, "cache", 7, "blake3:manifest", None).is_err());
    assert!(
        check_report(
            &line.replace("root=", "manifest-root="),
            "cache",
            7,
            &root,
            None
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn mount_inspection_refuses_unowned_or_stacked_targets() -> std::io::Result<()> {
    let at = Path::new("/run/granary-artifact-views/cache/view");
    let row = "101 12 0:99 / /run/granary-artifact-views/cache/view ro - fuse gran rw";
    let unrelated = "102 12 8:0 / /run/another rw - ext4 /dev/sda rw";
    let expected = Mount {
        id: 101,
        device: "0:99".into(),
    };
    assert_eq!(mount_at(row.as_bytes(), at)?, Some(expected.clone()));
    let unprivileged = row.replace("fuse gran", "fuse.gran gran");
    assert_eq!(mount_at(unprivileged.as_bytes(), at)?, Some(expected));
    assert_eq!(mount_at(unrelated.as_bytes(), at)?, None);
    let error = mount_at(row.replace("fuse gran", "tmpfs gran").as_bytes(), at).unwrap_err();
    assert_eq!(
        error.to_string(),
        "expected one GranaryFS FUSE mount at the managed path"
    );
    assert!(mount_at(row.replace("fuse gran", "fuse.gran other").as_bytes(), at).is_err());
    assert!(mount_at(row.replace(" / /run", " /subdir /run").as_bytes(), at).is_err());
    assert!(mount_at(format!("{row}\n{row}").as_bytes(), at).is_err());
    Ok(())
}

#[test]
fn mount_inspection_matches_mountinfo_escapes_in_paths() -> std::io::Result<()> {
    let at = Path::new("/run/private workspace/mount");
    let row = br"101 12 0:99 / /run/private\040workspace/mount ro - fuse gran rw";
    assert!(mount_at(row, at)?.is_some());
    assert!(mount_at(row, Path::new("/run/privateworkspace/mount"))?.is_none());
    Ok(())
}

#[test]
fn probe_is_a_canonical_relative_file() -> std::io::Result<()> {
    let root = Path::new("/run/granary-artifact-views/cache/private/source");
    assert_eq!(
        probe_path(root, "dists/stable/InRelease")?,
        root.join("dists/stable/InRelease")
    );
    for wrong in [
        "",
        "../file",
        "/file",
        "dir/../file",
        "dir//file",
        "dir/",
        "dir/./file",
    ] {
        assert!(probe_path(root, wrong).is_err());
    }
    let error = probe_path(root, "../file").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), "invalid relative probe path");
    Ok(())
}

#[test]
fn mount_volume_refuses_option_shaped_values() {
    assert_eq!(mount_volume("cache").ok(), Some("cache"));
    assert_eq!(mount_volume("cache-2").ok(), Some("cache-2"));
    for value in ["", "-", "-cache", "--cache-dir=/tmp", "--allow-root"] {
        assert_eq!(
            mount_volume(value).map_err(|error| error.kind()).err(),
            Some(std::io::ErrorKind::InvalidData),
            "{value:?}"
        );
    }
}
