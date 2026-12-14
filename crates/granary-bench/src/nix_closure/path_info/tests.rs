// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::super::fixtures::CA;
use super::*;

/// Observed: `nix path-info --json --json-format 2 --recursive` of hello,
/// nix 2.34.6 (provenance in tests/fixtures/nix/README.md).
pub(crate) const HELLO_V2: &str =
    include_str!("../../../tests/fixtures/nix/hello-2.12.3.path-info-v2.json");
/// Observed: the same closure with `--json-format 1`.
const HELLO_V1: &str = include_str!("../../../tests/fixtures/nix/hello-2.12.3.path-info-v1.json");

const H: &str = "sha256-gG8SbMRQKS9S2XR3XTd6HmbAfKUCBwawoGWXH0mR5XA=";

fn doc(records: &str) -> String {
    format!(r#"{{"info":{{{records}}},"storeDir":"/nix/store","version":2}}"#)
}

fn rec(name: &str, body: &str) -> String {
    format!(r#""{name}":{{{body}}}"#)
}

fn body(hash: &str, size: &str, refs: &str) -> String {
    format!(
        r#""ca":null,"narHash":"{hash}","narSize":{size},"references":[{refs}],"storeDir":"/nix/store","version":2"#
    )
}

const A: &str = "00000000000000000000000000000000-a";
const B: &str = "11111111111111111111111111111111-b";

#[test]
fn observed_hello_closure_parses() {
    let entries = parse(HELLO_V2.as_bytes()).expect("observed fixture");
    assert_eq!(entries.len(), 5);
    let hello = entries
        .iter()
        .find_map(|e| match e {
            Entry::Valid(i) if i.name.as_str().ends_with("-hello-2.12.3") => Some(i),
            _ => None,
        })
        .expect("hello record");
    assert_eq!(hello.nar_hash.as_str(), H);
    assert_eq!(hello.nar_size, 279_592);
    let refs: Vec<&str> = hello.references.iter().map(StoreBasename::as_str).collect();
    assert_eq!(
        refs,
        [
            "754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57",
            "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3"
        ]
    );
}

#[test]
fn sha256_sri_requires_canonical_base64_tail_bits() {
    let body = "A".repeat(42);
    assert!(NarHash::parse(&format!("sha256-{body}A=")).is_some());
    assert!(NarHash::parse(&format!("sha256-{body}B=")).is_none());
}

#[test]
fn format_1_output_is_refused() {
    let err = parse(HELLO_V1.as_bytes()).expect_err("format 1 is not the pinned schema");
    assert!(
        matches!(&err, PathInfoError::Schema { at: None, why } if why.starts_with("unknown key")),
        "{err}"
    );
}

#[test]
fn null_record_is_kept_as_invalid() {
    // Observed shape: the client prints null for an invalid path and exits 0.
    let text = doc(&format!(r#""{A}":null"#));
    let entries = parse(text.as_bytes()).expect("parse");
    assert_eq!(
        entries,
        vec![Entry::Invalid(StoreBasename::parse(A).expect("a"))]
    );
}

#[test]
fn content_address_is_kept_and_may_be_null_or_absent() {
    let null = body(H, "1", "");
    let absent = null.replace(r#""ca":null,"#, "");
    let present = null.replace(r#""ca":null"#, &format!(r#""ca":"{CA}""#));
    let parse_record = |fields| parse(doc(&rec(A, fields)).as_bytes()).expect("valid record");
    assert_eq!(parse_record(&null), parse_record(&absent));
    assert_ne!(parse_record(&present), parse_record(&null));
}

#[test]
fn malformed_or_non_string_content_addresses_are_refused() {
    for ca in [r#""fixed:r:sha256:wrong""#, "42"] {
        let fields = body(H, "1", "").replace(r#""ca":null"#, &format!(r#""ca":{ca}"#));
        let text = doc(&rec(A, &fields));
        assert_eq!(
            refused(&text),
            schema(Some(A), "ca is not a Nix content address"),
            "ca: {ca}"
        );
    }
}

#[test]
fn duplicate_content_address_key_is_refused() {
    let text = doc(&rec(A, &format!(r#"{},"ca":null"#, body(H, "1", ""))));
    assert_eq!(refused(&text), schema(Some(A), r#"key "ca" appears twice"#));
}

#[test]
fn duplicate_records_are_returned_in_order_for_the_planner() {
    let text = doc(&format!(
        "{},{}",
        rec(A, &body(H, "1", "")),
        rec(A, &body(H, "2", ""))
    ));
    let entries = parse(text.as_bytes()).expect("parse");
    let [Entry::Valid(first), Entry::Valid(second)] = entries.as_slice() else {
        panic!("expected two valid records, got {entries:?}");
    };
    assert_eq!([first.name.as_str(), second.name.as_str()], [A, A]);
    assert_eq!([first.nar_size, second.nar_size], [1, 2]);
}

#[test]
fn references_are_sorted() {
    let text = doc(&rec(A, &body(H, "1", &format!(r#""{B}","{A}""#))));
    let entries = parse(text.as_bytes()).expect("parse");
    let Some(Entry::Valid(info)) = entries.first() else {
        panic!("one valid entry");
    };
    let refs: Vec<&str> = info.references.iter().map(StoreBasename::as_str).collect();
    assert_eq!(refs, [A, B]);
}

#[track_caller]
fn refused(text: &str) -> PathInfoError {
    parse(text.as_bytes()).expect_err("must be refused")
}

#[track_caller]
fn schema_why(text: &str) -> String {
    match refused(text) {
        PathInfoError::Schema { why, .. } => why,
        other => panic!("expected a schema refusal, got {other}"),
    }
}

#[test]
fn a_signed_unicode_escape_in_the_info_key_is_refused() {
    let text = r#"{"\u+069nfo":{},"storeDir":"/nix/store","version":2}"#;
    assert!(matches!(refused(text), PathInfoError::Json(_)));
}

#[test]
fn versions_other_than_2_are_refused() {
    let top = r#"{"info":{},"storeDir":"/nix/store","version":3}"#;
    assert_eq!(refused(top), PathInfoError::UnsupportedVersion { at: None });
    let inner = doc(&rec(
        A,
        &body(H, "1", "").replace(r#""version":2"#, r#""version":1"#),
    ));
    assert_eq!(
        refused(&inner),
        PathInfoError::UnsupportedVersion {
            at: Some(A.to_owned())
        }
    );
}

#[test]
fn another_store_dir_is_refused() {
    let top = r#"{"info":{},"storeDir":"/gnu/store","version":2}"#;
    assert_eq!(refused(top), PathInfoError::StoreDir { at: None });
    let inner = doc(&rec(
        A,
        &body(H, "1", "").replace("/nix/store", "/tmp/store"),
    ));
    assert_eq!(
        refused(&inner),
        PathInfoError::StoreDir {
            at: Some(A.to_owned())
        }
    );
}

#[test]
fn unknown_key_diagnostic_bounds_and_escapes_a_mib_key() {
    // The newline and 62 ASCII bytes put the two-byte é across byte 64.
    let prefix = "a".repeat(62);
    let tail = "b".repeat((1 << 20) - 65);
    let why = schema_why(&format!(r#"{{"\n{prefix}é{tail}":null}}"#));
    assert!(why.len() < 128, "diagnostic length: {}", why.len());
    assert_eq!(why, format!(r#"unknown key "\n{prefix}" (truncated)"#));
}

#[test]
fn schema_drift_is_refused() {
    let unknown = doc(&rec(A, &format!(r#"{},"narHashV3":"x""#, body(H, "1", ""))));
    assert_eq!(schema_why(&unknown), r#"unknown key "narHashV3""#);

    let missing = doc(&rec(A, &body(H, "1", "").replace(r#""narSize":1,"#, "")));
    assert_eq!(schema_why(&missing), r#"missing key "narSize""#);

    let twice = doc(&rec(A, &format!(r#"{},"narSize":1"#, body(H, "1", ""))));
    assert_eq!(schema_why(&twice), r#"key "narSize" appears twice"#);

    let structured = doc(&rec(
        A,
        &body(H, "1", "").replace(
            &format!(r#""narHash":"{H}""#),
            r#""narHash":{"algorithm":"sha256","format":"base64","hash":"x"}"#,
        ),
    ));
    assert_eq!(
        schema_why(&structured),
        "narHash is not a sha256 SRI string"
    );

    for hash in [
        "sha512-gG8SbMRQKS9S2XR3XTd6HmbAfKUCBwawoGWXH0mR5XA=",
        "sha256:1v8a3hc5mx0x0wfx2kj7q1z0y0xmi2p0h4d0s2y8nnqzkxmw6y0a",
        "sha256-gG8SbMRQKS9S2XR3XTd6HmbAfKUCBwawoGWXH0mR5XA",
        "sha256-gG8SbMRQKS9S2XR3XTd6HmbAfKUCBwawoGWXH0mR5X!=",
    ] {
        let text = doc(&rec(A, &body(hash, "1", "")));
        assert_eq!(
            schema_why(&text),
            "narHash is not a sha256 SRI string",
            "{hash}"
        );
    }

    for size in ["-1", "1.5", r#""1""#, "null"] {
        let text = doc(&rec(A, &body(H, size, "")));
        assert_eq!(
            schema_why(&text),
            "narSize is not an unsigned integer",
            "{size}"
        );
    }

    let dup_ref = doc(&rec(A, &body(H, "1", &format!(r#""{B}","{B}""#))));
    assert_eq!(schema_why(&dup_ref), "a reference is listed twice");

    let not_str = doc(&rec(A, &body(H, "1", "7")));
    assert_eq!(schema_why(&not_str), "a reference is not a string");

    let bad_record = doc(&format!(r#""{A}":[]"#));
    assert_eq!(
        schema_why(&bad_record),
        "record is neither an object nor null"
    );
}

#[test]
fn names_that_are_not_basenames_are_refused() {
    let full_path_key = doc(&rec(&format!("/nix/store/{A}"), &body(H, "1", "")));
    assert!(matches!(
        refused(&full_path_key),
        PathInfoError::BadName { .. }
    ));
    let bad_ref = doc(&rec(A, &body(H, "1", r#""../etc""#)));
    assert!(matches!(refused(&bad_ref), PathInfoError::BadName { .. }));
}

#[test]
fn invalid_command_output_is_refused() {
    assert!(matches!(refused("\u{fffd}"), PathInfoError::Json(_)));
    assert!(matches!(refused(""), PathInfoError::Json(_)));
    assert!(matches!(refused("{} {}"), PathInfoError::Json(_)));
    assert!(matches!(
        parse(b"\xff\xfe").expect_err("binary"),
        PathInfoError::NotUtf8
    ));
    assert!(matches!(
        refused("[]"),
        PathInfoError::Schema { at: None, .. }
    ));
    let warning_on_stdout = format!("warning: deprecated\n{}", doc(""));
    assert!(matches!(
        refused(&warning_on_stdout),
        PathInfoError::Json(_)
    ));
}

#[test]
fn oversized_answers_are_refused_before_parsing() {
    let big = vec![b' '; MAX_ANSWER_BYTES + 1];
    assert_eq!(
        parse(&big).expect_err("too large"),
        PathInfoError::TooLarge {
            len: MAX_ANSWER_BYTES + 1
        }
    );
}
