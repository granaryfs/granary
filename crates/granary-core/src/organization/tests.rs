// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::organization`.
//!
//! Out-of-line: `granary-core`'s non-test artifact has workspace consumers.

use super::*;

/// Builds a name of `len` bytes from 63-byte labels and a shorter last one.
fn name_of(len: usize) -> String {
    let label = "a".repeat(VOLUME_NAME_MAX) + ".";
    label.chars().cycle().take(len).collect()
}

#[test]
fn accepts_lowercase_domain_names_unchanged() {
    let longest = name_of(ORGANIZATION_NAME_MAX);
    assert_eq!(longest.len(), 253);
    for name in [
        "example.com",
        "a.b",
        "eng.example.com",
        "xn--bcher-kva.example",
        "example.xn--p1ai",
        "example.a1",
        "1.example",
        &longest,
    ] {
        let parsed =
            OrganizationName::from_bytes(name.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parsed.as_str(), name);
        assert_eq!(parsed.to_string(), name);
    }
}

#[test]
fn refuses_each_broken_rule_with_its_reason() {
    use OrganizationNameError::{Label, NumericLastLabel, SingleLabel, TooLong};
    use VolumeNameError::{BadByte, Empty, LeadingDash, TrailingDash};

    let long_label = format!("{}.com", "a".repeat(VOLUME_NAME_MAX + 1));
    let too_long = name_of(ORGANIZATION_NAME_MAX + 1);
    let cases: &[(&[u8], OrganizationNameError)] = &[
        (b"", Label(Empty)),
        (b".", Label(Empty)),
        (b"..", Label(Empty)),
        (b".example.com", Label(Empty)),
        (b"example.com.", Label(Empty)),
        (b"a..b", Label(Empty)),
        (b"Example.com", Label(BadByte { byte: b'E' })),
        (b"a_b.com", Label(BadByte { byte: b'_' })),
        (b"a/b.com", Label(BadByte { byte: b'/' })),
        (b"example.com/", Label(BadByte { byte: b'/' })),
        (b"exa mple.com", Label(BadByte { byte: b' ' })),
        (b"example.com ", Label(BadByte { byte: b' ' })),
        (b"b\xc3\xbccher.example", Label(BadByte { byte: 0xc3 })),
        (b"-a.com", Label(LeadingDash)),
        (b"a-.com", Label(TrailingDash)),
        (
            long_label.as_bytes(),
            Label(VolumeNameError::TooLong { len: 64 }),
        ),
        (b"example", SingleLabel),
        (b"10.0.0.1", NumericLastLabel),
        (b"a.1b", NumericLastLabel),
        (too_long.as_bytes(), TooLong { len: 254 }),
    ];
    for &(raw, error) in cases {
        assert_eq!(
            OrganizationName::from_bytes(raw),
            Err(error),
            "{}",
            raw.escape_ascii()
        );
    }
}

#[test]
fn reports_the_first_broken_rule_in_order() {
    let long_and_bad = "A".repeat(ORGANIZATION_NAME_MAX + 1);
    for (raw, error) in [
        (
            long_and_bad.as_str(),
            OrganizationNameError::TooLong { len: 254 },
        ),
        // The labels are checked before their number and the last first byte.
        (
            "Example",
            OrganizationNameError::Label(VolumeNameError::BadByte { byte: b'E' }),
        ),
        (
            "a-.1",
            OrganizationNameError::Label(VolumeNameError::TrailingDash),
        ),
        (
            "a-.-b",
            OrganizationNameError::Label(VolumeNameError::TrailingDash),
        ),
        ("1", OrganizationNameError::SingleLabel),
    ] {
        assert_eq!(OrganizationName::from_bytes(raw.as_bytes()), Err(error));
    }
}

#[test]
fn error_messages_name_the_organization() {
    for (error, message) in [
        (
            OrganizationNameError::TooLong { len: 254 },
            "organization name is 254 bytes (max 253)",
        ),
        (
            OrganizationNameError::Label(VolumeNameError::Empty),
            "organization name has an empty label",
        ),
        (
            OrganizationNameError::Label(VolumeNameError::TooLong { len: 64 }),
            "organization name has a label of 64 bytes (max 63)",
        ),
        (
            OrganizationNameError::Label(VolumeNameError::BadByte { byte: b'E' }),
            "organization name byte 0x45 (allowed: [a-z0-9.-])",
        ),
        (
            OrganizationNameError::Label(VolumeNameError::LeadingDash),
            "organization name has a label that starts with '-'",
        ),
        (
            OrganizationNameError::Label(VolumeNameError::TrailingDash),
            "organization name has a label that ends with '-'",
        ),
        (
            OrganizationNameError::SingleLabel,
            "organization name needs at least two labels, such as example.com",
        ),
        (
            OrganizationNameError::NumericLastLabel,
            "last label of the organization name must start with a letter",
        ),
    ] {
        assert_eq!(error.to_string(), message);
    }
}
