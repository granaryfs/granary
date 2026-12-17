// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
#[test]
fn support_export_reports_fixed_io_reasons() {
    let poison = "SECRET arbitrary error\nsecond line";
    for (error, expected) in [
        (
            SupportExportError::Io(std::io::Error::other(poison)),
            "I/O failure",
        ),
        (
            SupportExportError::PublicationUncertain(std::io::Error::other(poison)),
            "publication uncertain",
        ),
    ] {
        assert_eq!(failure(&error), (74, expected.to_owned()));
    }
}

// A missing source directory is the operator's precondition, refused before
// publication like every other protection failure, not an I/O failure.
#[test]
fn support_export_missing_directory_is_a_refusal() {
    let missing = ProtectionError::Missing {
        component: std::path::PathBuf::from("/absent"),
    };
    assert_eq!(
        failure(&SupportExportError::Io(std::io::Error::other(missing))),
        (65, "directory missing".to_owned())
    );
}

fn words(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

#[test]
fn support_export_output_flag_spellings_fill_the_archive_path() {
    for flag in ["--out", "--output"] {
        let args = words(&[
            "support-export",
            "--support-dir",
            "/support",
            "--state-dir",
            "/state",
            flag,
            "/archive",
        ]);
        let parsed = parse(&args).unwrap_or_else(|reason| panic!("{flag}: {reason}"));
        assert_eq!(
            (parsed.support, parsed.state, parsed.out),
            (
                PathBuf::from("/support"),
                PathBuf::from("/state"),
                PathBuf::from("/archive")
            ),
            "{flag}"
        );
    }
}

#[test]
fn support_export_output_flag_spellings_count_as_one_flag() {
    for (first, second) in [
        ("--out", "--out"),
        ("--out", "--output"),
        ("--output", "--out"),
        ("--output", "--output"),
    ] {
        let args = words(&[
            "support-export",
            "--support-dir",
            "/support",
            "--state-dir",
            "/state",
            first,
            "/archive",
            second,
            "/other",
        ]);
        assert_eq!(
            parse(&args).err(),
            Some("repeated flag"),
            "{first} then {second}"
        );
    }
    let relative = words(&[
        "support-export",
        "--support-dir",
        "/support",
        "--state-dir",
        "/state",
        "--output",
        "archive",
    ]);
    assert_eq!(parse(&relative).err(), Some("paths must be absolute"));
}
