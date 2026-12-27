// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

mod support;

use granary_artifact_distribution::{DATA_LIMIT, Receipt};
use serde_json::json;

fn fixture() -> serde_json::Value {
    support::receipt(100)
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
