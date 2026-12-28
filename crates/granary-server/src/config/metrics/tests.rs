// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;

#[path = "../../../tests/fixtures/inspection.rs"]
mod inspection;

use crate::output;
use inspection::assert_inspects;
const SENTINEL: &str = "synthetic-content-sentinel";
use crate::protected_dir::tests::scratch;
use std::os::unix::fs::OpenOptionsExt as _;

/// Disabled settings skip preflight and an invalid value stays out of the message.
#[test]
fn metrics_settings_skip_disabled_and_redact_invalid() {
    for setting in [None, Some(""), Some("off")] {
        let get = |name: &str| {
            assert_eq!(name, LISTEN);
            setting.map(OsString::from)
        };
        assert!(
            parse(&get, "not a socket address", Path::new(""))
                .unwrap()
                .is_none()
        );
    }
    let get = |name: &str| {
        assert_eq!(name, LISTEN);
        Some(OsString::from(SENTINEL))
    };
    let refusal = parse(&get, "not a socket address", Path::new("")).unwrap_err();
    assert!(!refusal.contains(SENTINEL));
    assert!(refusal.starts_with("GRANARY_METRICS_LISTEN is invalid"));
}

/// Confirms socket overlap across the exact, wildcard and mapped addresses.
#[test]
fn metrics_listener_overlap() {
    for (metrics, data, expected) in [
        ("[::1]:9843", "[::1]:9843", true),
        ("[::1]:9843", "[::]:9843", true),
        ("[::1]:9843", "0.0.0.0:9843", false),
        ("[::1]:9843", "[::ffff:0.0.0.0]:9843", false),
        ("127.0.0.1:9843", "[::]:9843", true),
        ("127.0.0.1:9843", "[::1]:9843", false),
        ("127.0.0.1:9843", "[::ffff:127.0.0.1]:9843", true),
        ("127.0.0.1:9843", "[::ffff:0.0.0.0]:9843", true),
        ("127.0.0.1:9843", "[::ffff:127.0.0.1]:9844", false),
    ] {
        assert_eq!(
            overlaps(metrics.parse().unwrap(), data.parse().unwrap()),
            expected,
            "{metrics} vs {data}"
        );
    }
}

/// Inspects the existing parent when the opened file loses its last link.
#[test]
fn metrics_reports_an_unlinked_credential() {
    let dir = scratch("metrics-unlinked");
    let path = dir.join("synthetic");
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    let refusal = read_open_credential(file, NixOps.euid(), &path, true, 65).unwrap_err();
    assert!(refusal.contains("was unlinked during startup"), "{refusal}");
    assert_inspects(&refusal, &dir, "-la", SENTINEL).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

/// Executes the text printed for each credential validation error.
#[test]
fn metrics_credential_commands_inspect_only_metadata() {
    let dir = scratch("metrics-dir-'quoted'");
    let ip = "::1".parse().unwrap();
    for (error, name, reason) in [
        (
            ConfigurationError::Token,
            "token",
            "must contain 64 lowercase hexadecimal digits",
        ),
        (
            ConfigurationError::Certificate,
            "tls.crt",
            "contains an invalid TLS certificate chain",
        ),
        (
            ConfigurationError::Key,
            "tls.key",
            "contains an invalid TLS private key",
        ),
        (
            ConfigurationError::KeyMismatch,
            "tls.key",
            "does not match the certificate in tls.crt",
        ),
        (
            ConfigurationError::IpSan,
            "tls.crt",
            "lacks an IP SAN for ::1",
        ),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, SENTINEL.as_bytes()).unwrap();
        let refusal = configuration_error(&dir, ip, error);
        assert!(refusal.starts_with(&format!("metrics credential path {path:?} {reason}")));
        assert_inspects(&refusal, &path, "-ld", SENTINEL).unwrap();
    }
    let refusal = configuration_error(&dir, ip, ConfigurationError::Tls);
    assert!(refusal.contains("contains an unusable TLS configuration in tls.crt and tls.key"));
    let listing = assert_inspects(&refusal, &dir, "-la", SENTINEL).unwrap();
    assert!(listing.lines().any(|line| line.ends_with(" tls.crt")));
    assert!(listing.lines().any(|line| line.ends_with(" tls.key")));
    let missing = dir.join("absent");
    let refusal = credential_error(&missing, "is missing", Some((&dir, "-la")));
    let listing = assert_inspects(&refusal, &dir, "-la", SENTINEL).unwrap();
    assert!(
        listing.lines().any(|line| line.ends_with(" tls.crt")),
        "{listing}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// Preserves OS I/O reasons and reports invalid directory components.
#[test]
fn metrics_reports_directory_error_reason() {
    let dir = Path::new("/metrics");
    for (error, reason) in [
        (
            ProtectionError::Io {
                component: dir.into(),
                source: io::Error::from(io::ErrorKind::PermissionDenied),
            },
            "cannot be opened or inspected (permission denied)",
        ),
        (ProtectionError::NoComponent, "cannot be the root directory"),
        (
            ProtectionError::DotComponent { path: dir.into() },
            "contains a `.` or `..` component",
        ),
        (
            ProtectionError::NotAbsolute { path: dir.into() },
            "is not absolute",
        ),
    ] {
        assert_eq!(
            directory_error(dir, error),
            format!(
                "metrics credential path \"/metrics\" {reason}; set GRANARY_METRICS_LISTEN=off in the service environment or run GRANARY_METRICS_LISTEN=off granary-server"
            ),
        );
    }
}
