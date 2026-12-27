// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
    let row = "101 12 0:99 / /run/granary-artifact-views/cache/view ro - fuse gran rw\n";
    let unrelated = "102 12 8:0 / /run/another rw - ext4 /dev/sda rw\n";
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
    assert!(mount_at(format!("{row}{row}").as_bytes(), at).is_err());
    Ok(())
}

#[test]
fn mount_inspection_matches_mountinfo_escapes_in_paths() -> std::io::Result<()> {
    let at = Path::new("/run/private workspace/mount");
    let row = b"101 12 0:99 / /run/private\\040workspace/mount ro - fuse gran rw\n";
    assert!(mount_at(row, at)?.is_some());
    assert!(mount_at(row, Path::new("/run/privateworkspace/mount"))?.is_none());
    Ok(())
}

#[test]
fn an_empty_or_cut_off_mount_table_is_an_error() {
    let at = Path::new("/run/view");
    let table = "102 12 8:0 / /run/another rw - ext4 /dev/sda rw\n\
                 101 12 0:99 / /run/view ro - fuse gran rw\n";
    assert!(mount_at(table.as_bytes(), at).unwrap().is_some());
    assert!(lists_mount_id(table.as_bytes(), 101).unwrap());
    assert!(!lists_mount_id(table.as_bytes(), 10).unwrap());
    let last = table.find("101").unwrap();
    let cut_off = (last + 1..table.len()).map(|end| &table[..end]);
    for table in cut_off.chain(["", "\n"]) {
        for error in [
            mount_at(table.as_bytes(), at).unwrap_err(),
            lists_mount_id(table.as_bytes(), 101).unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{table:?}");
            assert_eq!(error.to_string(), "empty or incomplete mount table");
        }
    }
}
