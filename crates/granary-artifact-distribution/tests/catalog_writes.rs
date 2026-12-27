// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The admin command keeps its lock and the catalog files private.
#![cfg(unix)]

mod support;

use std::{fs, io, os::unix::fs::PermissionsExt, path::Path, process::Command};

#[test]
fn catalog_writes_preserve_group_read_under_restrictive_umask() -> io::Result<()> {
    check_catalog_writes(None)?;
    check_catalog_writes(Some(0o400))
}

#[test]
fn write_lock_repairs_write_only_file() -> io::Result<()> {
    check_catalog_writes(Some(0o200))
}

#[test]
fn write_lock_rejects_directory_without_chmod() -> io::Result<()> {
    let catalog = test_catalog("directory")?;
    let lock = catalog.join(".write-lock");
    fs::create_dir(&lock)?;
    check_rejected_lock(&catalog, &lock)
}

#[test]
fn write_lock_rejects_symlink_without_chmod() -> io::Result<()> {
    let catalog = test_catalog("symlink")?;
    std::os::unix::fs::symlink("receipts", catalog.join(".write-lock"))?;
    check_rejected_lock(&catalog, &catalog.join("receipts"))
}

#[test]
fn write_lock_rejects_symlink_to_regular_file_without_chmod() -> io::Result<()> {
    let catalog = test_catalog("symlink-file")?;
    std::os::unix::fs::symlink("source.json", catalog.join(".write-lock"))?;
    check_rejected_lock(&catalog, &catalog.join("source.json"))
}

#[test]
fn write_lock_rejects_hard_link_without_chmod() -> io::Result<()> {
    let catalog = test_catalog("hard-link")?;
    let source = catalog.join("source.json");
    fs::hard_link(&source, catalog.join(".write-lock"))?;
    check_rejected_lock(&catalog, &source)
}

#[expect(clippy::disallowed_methods, reason = "PID isolates the test catalog")]
fn test_catalog(case: &str) -> io::Result<std::path::PathBuf> {
    let catalog =
        std::env::temp_dir().join(format!("artifact-catalog-{}-{case}", std::process::id()));
    fs::create_dir(&catalog)?;
    fs::create_dir(catalog.join("receipts"))?;
    fs::create_dir(catalog.join("selectors"))?;
    let receipt = support::receipt(u64::MAX);
    fs::write(catalog.join("source.json"), serde_json::to_vec(&receipt)?)?;
    Ok(catalog)
}

fn check_rejected_lock(catalog: &Path, target: &Path) -> io::Result<()> {
    fs::set_permissions(target, fs::Permissions::from_mode(0o750))?;
    let status = Command::new(env!("CARGO_BIN_EXE_granary-artifact-admin"))
        .current_dir(catalog)
        .args(["register", ".", "source.json"])
        .status()?;
    let mode = fs::metadata(target)?.permissions().mode() & 0o7777;
    // Restore directory traversal for cleanup even if the admin changed the mode.
    fs::set_permissions(target, fs::Permissions::from_mode(0o750))?;
    fs::remove_dir_all(catalog)?;

    assert_eq!(mode, 0o750);
    assert!(!status.success(), "admin accepted invalid lock");
    Ok(())
}

fn check_catalog_writes(lock_mode: Option<u32>) -> io::Result<()> {
    let catalog = test_catalog(&format!("mode-{}", lock_mode.unwrap_or_default()))?;
    if let Some(mode) = lock_mode {
        let lock = fs::File::create(catalog.join(".write-lock"))?;
        lock.set_permissions(fs::Permissions::from_mode(mode))?;
    }

    // Confine the process-wide umask to the child shell and its admin commands.
    let status = Command::new("/bin/sh")
        .current_dir(&catalog)
        .args([
            "-ec",
            r#"
            umask 277
            "$1" register . source.json
            "$1" select . build nix-cache stable 0 release-a
        "#,
            "sh",
        ])
        .arg(env!("CARGO_BIN_EXE_granary-artifact-admin"))
        .status()?;
    let lock = fs::metadata(catalog.join(".write-lock"));
    let receipt = fs::metadata(catalog.join("receipts/release-a.json"));
    let selector = fs::metadata(catalog.join("selectors/build.nix-cache.stable.json"));
    fs::remove_dir_all(catalog)?;

    assert!(status.success(), "admin failed with {status}");
    assert_eq!(lock?.permissions().mode() & 0o7777, 0o600);
    assert_eq!(receipt?.permissions().mode() & 0o7777, 0o640);
    assert_eq!(selector?.permissions().mode() & 0o7777, 0o640);
    Ok(())
}
