// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Seeded-material scanning for observability captures in client and CLI tests.
//!
//! Each suite keeps its own seed corpus and chooses its own captures. This
//! module owns the encoded spellings a seed is searched for, the scan over
//! captured strings and reads, and the controls that pin both.

use std::fmt::Write as _;

fn forms(secret: &str) -> Vec<String> {
    let mut escaped = String::new();
    let mut unicode = String::new();
    let mut hex = String::new();
    for byte in secret.bytes() {
        let _ = write!(unicode, "\\u{byte:04x}");
        let _ = write!(hex, "{byte:02x}");
        match byte {
            b'"' => escaped.push_str("\\\""),
            b'\\' => escaped.push_str("\\\\"),
            b'\n' => escaped.push_str("\\n"),
            0..=31 => {
                let _ = write!(escaped, "\\u{byte:04x}");
            }
            _ => escaped.push(char::from(byte)),
        }
    }
    let nested = escaped.replace('\\', "\\\\").replace('"', "\\\"");
    let array = secret
        .bytes()
        .map(|byte| byte.to_string())
        .collect::<Vec<_>>()
        .join(",");
    vec![
        secret.to_owned(),
        escaped,
        nested,
        unicode,
        hex.to_uppercase(),
        hex,
        format!("[{array}]"),
    ]
}

/// Scans captures for any encoded spelling of any seed.
///
/// Each capture is searched intact and again with all whitespace removed.
/// The seven spellings of a seed are the seed itself; the seed with `"`, `\`
/// and newline backslash-escaped and every other byte below 0x20 written as
/// `\u00xx`; that escaped form with `\` and `"` escaped once more; every byte
/// as `\u00xx`; every byte as two uppercase hex digits; the same in
/// lowercase; and the decimal bytes joined by commas inside `[` and `]`.
/// The spellings assume ASCII seeds: a byte from 0x80 up is kept as the
/// character with that code point.
///
/// # Errors
///
/// Returns `"missing or empty capture premise"` when `captures` is empty,
/// any capture is empty or `secrets` is empty. Returns
/// `"seeded material reached a protected surface"` when any capture holds
/// any spelling.
pub fn scan(captures: &[String], secrets: &[&str]) -> Result<(), &'static str> {
    if captures.is_empty() || captures.iter().any(String::is_empty) || secrets.is_empty() {
        return Err("missing or empty capture premise");
    }
    for capture in captures {
        let compact: String = capture.chars().filter(|c| !c.is_whitespace()).collect();
        for secret in secrets {
            for form in forms(secret) {
                if capture.contains(&form) || compact.contains(&form) {
                    return Err("seeded material reached a protected surface");
                }
            }
        }
    }
    Ok(())
}

/// Collects reads until the first error, then scans only if collection succeeds.
///
/// Returns the captures in the order they were read.
///
/// # Errors
///
/// Returns `"capture unavailable"` when any read failed, whatever the other
/// reads hold. Otherwise returns the errors of [`scan`].
pub fn scan_reads(
    captures: impl IntoIterator<Item = std::io::Result<String>>,
    secrets: &[&str],
) -> Result<Vec<String>, &'static str> {
    let captures = captures
        .into_iter()
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| "capture unavailable")?;
    scan(&captures, secrets)?;
    Ok(captures)
}

/// Asserts the scanner's encoded, clean, premise and read controls for one
/// suite's corpus.
///
/// The fixed controls run first. They use captures and seeds written out
/// here, so they do not depend on the corpus or on the encoder. Then every
/// spelling of every seed in `secrets` and `ordinary` must be caught alone.
/// Returns the number of corpus spellings checked, for the caller to pin.
///
/// # Panics
///
/// Panics when any control fails.
#[must_use]
pub fn assert_scan_controls(secrets: &[&str], ordinary: &[&str]) -> usize {
    let leak = Err("seeded material reached a protected surface");
    let premise = Err("missing or empty capture premise");
    // Spellings written out by hand, so a lost or duplicated encoding cannot
    // pass by agreeing with the encoder that produced its own inputs.
    assert_eq!(
        forms("j\n"),
        [
            "j\n",
            "j\\n",
            "j\\\\n",
            "\\u006a\\u000a",
            "6A0A",
            "6a0a",
            "[106,10]"
        ],
        "encoded spellings of a pinned seed"
    );
    let clean = || ["safe count=7".to_owned(), "safe count=8".to_owned()];
    let [first, second] = clean();
    // Compact matching drops the space, so only raw matching finds this seed.
    let raw_hit = "before j k after".to_owned();
    let captures = [first.clone(), second.clone(), raw_hit.clone()];
    assert_eq!(scan(&captures, &["j\n", "j k"]), leak, "raw-only hit");
    // Raw matching misses the spaced array, so only compact matching finds it.
    let captures = [
        first.clone(),
        second.clone(),
        "bytes [106, 10] end".to_owned(),
    ];
    assert_eq!(scan(&captures, &["j k", "j\n"]), leak, "compact-only hit");
    assert_eq!(scan(&[], &["j\n"]), premise, "no captures");
    let captures = [first.clone(), String::new(), second.clone()];
    assert_eq!(
        scan(&captures, &["j\n"]),
        premise,
        "empty capture among clean"
    );
    assert_eq!(scan(&clean(), &[]), premise, "no seeds");
    let seeds = ["j\n", "j k"];
    for kind in [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied,
    ] {
        let failed = || Err(std::io::Error::from(kind));
        assert_eq!(
            scan_reads([Ok(first.clone()), failed(), Ok(second.clone())], &seeds),
            Err("capture unavailable"),
            "failed read among clean reads"
        );
        assert_eq!(
            scan_reads([Ok(raw_hit.clone()), failed()], &seeds),
            Err("capture unavailable"),
            "failed read after a hit"
        );
    }
    assert_eq!(
        scan_reads([Ok(first.clone()), Ok(raw_hit)], &seeds),
        leak.map(|()| Vec::new()),
        "hit among collected reads"
    );
    assert_eq!(
        scan_reads(clean().map(Ok), &seeds),
        Ok(vec![first, second]),
        "clean reads in read order"
    );

    let mut cases = 0;
    for secret in secrets.iter().chain(ordinary) {
        for form in forms(secret) {
            assert_eq!(
                scan(&[form], &[*secret]),
                leak,
                "encoded scanner missed seeded representation"
            );
            cases += 1;
        }
    }
    assert_eq!(scan(&["safe count=7".to_owned()], secrets), Ok(()));
    for captures in [vec![], vec![String::new()]] {
        assert_eq!(scan(&captures, secrets), premise);
    }
    let read = |result: std::io::Result<String>| scan_reads([result], secrets);
    assert!(read(Ok("safe count=7".to_owned())).is_ok());
    for kind in [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied,
    ] {
        assert_eq!(
            read(Err(std::io::Error::from(kind))),
            Err("capture unavailable")
        );
    }
    cases
}
