// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use granary_artifact_distribution::Receipt;
use serde_json::json;

fn fixture() -> serde_json::Value {
    json!({
        "version": 1, "required": [], "id": "release-a", "scope": "build",
        "adapter": "nix-cache", "adapter_version": "1", "origin": "test-origin",
        "volume": "packages", "sequence": 1, "publisher": "test-publisher",
        "root": format!("blake3:{}", "a".repeat(64)),
        "evidence": format!("blake3:{}", "b".repeat(64)),
        "expires_at": 100
    })
}

#[cfg(unix)]
#[test]
#[expect(clippy::disallowed_methods, reason = "PID isolates the test catalog")]
fn catalog_writes_preserve_group_read_under_restrictive_umask() -> std::io::Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let catalog = std::env::temp_dir().join(format!("artifact-catalog-{}", std::process::id()));
    fs::create_dir(&catalog)?;
    fs::create_dir(catalog.join("receipts"))?;
    fs::create_dir(catalog.join("selectors"))?;
    let mut receipt = fixture();
    receipt["expires_at"] = json!(u64::MAX);
    fs::write(catalog.join("source.json"), serde_json::to_vec(&receipt)?)?;

    // Confine the process-wide umask to the child shell and its admin commands.
    let status = Command::new("/bin/sh")
        .current_dir(&catalog)
        .args([
            "-ec",
            r#"
            umask 077
            "$1" register . source.json
            "$1" select . build nix-cache stable 0 release-a
        "#,
            "sh",
        ])
        .arg(env!("CARGO_BIN_EXE_granary-artifact-admin"))
        .status()?;
    let receipt = fs::metadata(catalog.join("receipts/release-a.json"));
    let selector = fs::metadata(catalog.join("selectors/build.nix-cache.stable.json"));
    fs::remove_dir_all(catalog)?;

    assert!(status.success(), "admin failed with {status}");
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
