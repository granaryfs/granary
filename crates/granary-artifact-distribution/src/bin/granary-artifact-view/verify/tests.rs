// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
