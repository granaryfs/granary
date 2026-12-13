// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
use std::{fs, io, os::unix::fs::PermissionsExt, path::Path, process::Command};

use granary_artifact_distribution::{DATA_LIMIT, Receipt};
use serde_json::json;

fn fixture() -> serde_json::Value {
    fixture_with_expiry(100)
}

fn fixture_with_expiry(expires_at: u64) -> serde_json::Value {
    json!({
        "version": 1, "required": [], "id": "release-a", "scope": "build",
        "adapter": "nix-cache", "adapter_version": "1", "origin": "test-origin",
        "volume": "packages", "sequence": 1, "publisher": "test-publisher",
        "root": format!("blake3:{}", "a".repeat(64)),
        "evidence": format!("blake3:{}", "b".repeat(64)),
        "expires_at": expires_at
    })
}

#[cfg(unix)]
#[test]
fn catalog_writes_preserve_group_read_under_restrictive_umask() -> io::Result<()> {
    check_catalog_writes(None)?;
    check_catalog_writes(Some(0o400))
}

#[cfg(unix)]
#[test]
fn write_lock_repairs_write_only_file() -> io::Result<()> {
    check_catalog_writes(Some(0o200))
}

#[cfg(unix)]
#[test]
fn write_lock_rejects_directory_without_chmod() -> io::Result<()> {
    let catalog = test_catalog("directory")?;
    let lock = catalog.join(".write-lock");
    fs::create_dir(&lock)?;
    check_rejected_lock(&catalog, &lock)
}

#[cfg(unix)]
#[test]
fn write_lock_rejects_symlink_without_chmod() -> io::Result<()> {
    let catalog = test_catalog("symlink")?;
    std::os::unix::fs::symlink("receipts", catalog.join(".write-lock"))?;
    check_rejected_lock(&catalog, &catalog.join("receipts"))
}

#[cfg(unix)]
#[test]
fn write_lock_rejects_symlink_to_regular_file_without_chmod() -> io::Result<()> {
    let catalog = test_catalog("symlink-file")?;
    std::os::unix::fs::symlink("source.json", catalog.join(".write-lock"))?;
    check_rejected_lock(&catalog, &catalog.join("source.json"))
}

#[cfg(unix)]
#[test]
fn write_lock_rejects_hard_link_without_chmod() -> io::Result<()> {
    let catalog = test_catalog("hard-link")?;
    let source = catalog.join("source.json");
    fs::hard_link(&source, catalog.join(".write-lock"))?;
    check_rejected_lock(&catalog, &source)
}

#[cfg(unix)]
#[expect(clippy::disallowed_methods, reason = "PID isolates the test catalog")]
fn test_catalog(case: &str) -> io::Result<std::path::PathBuf> {
    let catalog =
        std::env::temp_dir().join(format!("artifact-catalog-{}-{case}", std::process::id()));
    fs::create_dir(&catalog)?;
    fs::create_dir(catalog.join("receipts"))?;
    fs::create_dir(catalog.join("selectors"))?;
    let receipt = fixture_with_expiry(u64::MAX);
    fs::write(catalog.join("source.json"), serde_json::to_vec(&receipt)?)?;
    Ok(catalog)
}

#[cfg(unix)]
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

#[cfg(unix)]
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

#[test]
fn accepts_only_supported_unexpired_receipts() -> Result<(), Box<dyn std::error::Error>> {
    let mut value = fixture();
    value["optional_note"] = json!({"opaque": true});
    assert_eq!(
        Receipt::parse(&serde_json::to_vec(&value)?, 99)?.id,
        "release-a"
    );
    assert!(Receipt::parse(&serde_json::to_vec(&value)?, 100).is_err());

    let mut unsupported = value.clone();
    unsupported["required"] = json!(["future-rule"]);
    assert!(Receipt::parse(&serde_json::to_vec(&unsupported)?, 99).is_err());
    unsupported = value.clone();
    unsupported["version"] = json!(2);
    assert!(Receipt::parse(&serde_json::to_vec(&unsupported)?, 99).is_err());

    value["root"] = json!("not-a-digest");
    assert!(Receipt::parse(&serde_json::to_vec(&value)?, 99).is_err());
    Ok(())
}

#[test]
fn receipt_parse_enforces_data_limit() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = serde_json::to_vec(&fixture())?;
    bytes.resize(usize::try_from(DATA_LIMIT)?, b' ');
    assert_eq!(Receipt::parse(&bytes, 99)?.id, "release-a");

    bytes.push(b' ');
    let error = Receipt::parse(&bytes, 99)
        .err()
        .ok_or("accepted a receipt one byte over DATA_LIMIT")?;
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "catalog file exceeds size limit");
    Ok(())
}

#[test]
fn audience_is_a_required_rule_in_the_existing_envelope() -> Result<(), Box<dyn std::error::Error>>
{
    assert_eq!(
        Receipt::parse(&serde_json::to_vec(&fixture())?, 99)?.audience(),
        None
    );
    let mut value = fixture();
    value["required"] = json!(["audience"]);
    assert!(Receipt::parse(&serde_json::to_vec(&value)?, 99).is_err());
    value["audience"] = json!("fleet-workers");
    assert_eq!(
        Receipt::parse(&serde_json::to_vec(&value)?, 99)?.audience(),
        Some("fleet-workers")
    );
    value["required"] = json!(["audience", "unknown"]);
    assert!(Receipt::parse(&serde_json::to_vec(&value)?, 99).is_err());
    value["required"] = json!([]);
    assert!(Receipt::parse(&serde_json::to_vec(&value)?, 99).is_err());
    value["required"] = json!(["audience"]);
    value["audience"] = json!("../invalid");
    assert!(Receipt::parse(&serde_json::to_vec(&value)?, 99).is_err());
    Ok(())
}
