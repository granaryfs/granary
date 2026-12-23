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

/// Observed `--json-format 2` content address objects and the `CA:` line
/// `nix copy --to file://` wrote for the same path, nix 2.34.6
/// (provenance in granary-artifact-distribution's
/// tests/fixtures/nix/content-address/README.md).
const OBSERVED_CA: [(&str, &str, &str); 6] = [
    (
        "flat",
        "sha256-LJ3jc651pScWN2NQNERaXNOmrjWsbDBtQMDgZ2R4WJc=",
        "fixed:sha256:15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c",
    ),
    (
        "nar",
        "sha256-ZC9jnmoT/hJWt2mz/0FE9wqQ0718VSOdPlkpQKJXNLg=",
        "fixed:r:sha256:1f1layi40aar7sfj6mbwpp9r02pp8i0zzcv9nxb15zhkdag66bv4",
    ),
    (
        "text",
        "sha256-HyiNa142T/4ikcKF01JmreHHgd4Sk6UUoOFqQ1D120U=",
        "text:sha256:0ifvym846sp1l0aab4qjvs0wgqddcr9d71f2j4igwkrnbrmqsa0z",
    ),
    (
        "flat",
        "md5-lJiEBdMZo2G9ZCS4KrZ0DQ==",
        "fixed:md5:0dfjv2mf14cjyn38qrsc2q964l",
    ),
    (
        "flat",
        "sha1-+7WL+tTKimICfDkGxZ4/hUbW9gk=",
        "fixed:sha1:17vdcil57ygca1irgh1652naskx8pdgv",
    ),
    (
        "flat",
        "sha512-WRmZzao0ms37CMHNHwkopqPuHSrQ7o9U8L5OEtK1O63FAsJUuBoWZVnKMM1d87ukDeob2tZYWaDJ1B9O5pMrLA==",
        "fixed:sha512:0n2p4z69qgx9jd0b5cddnhvx86s9fzkbp6k1jjrclb1mf2lq81cbb9vnp914kmyy1a8zvnh58fyx8x6504izkf113xwv6ilmb6rj6ar",
    ),
];

fn with_ca(ca: &str) -> String {
    doc(&rec(
        A,
        &body(H, "1", "").replace(r#""ca":null"#, &format!(r#""ca":{ca}"#)),
    ))
}

fn ca_object(method: &str, hash: &str) -> String {
    format!(r#"{{"hash":"{hash}","method":"{method}"}}"#)
}

fn parsed_ca(text: &str) -> Option<ContentAddress> {
    match parse(text.as_bytes()).expect("valid record").as_slice() {
        [Entry::Valid(info)] => info.content_address.clone(),
        other => panic!("expected one valid record, got {other:?}"),
    }
}

#[test]
fn format_2_content_address_object_equals_its_string_form() {
    for (method, hash, rendered) in OBSERVED_CA {
        let from_object = parsed_ca(&with_ca(&ca_object(method, hash)));
        let from_string = parsed_ca(&with_ca(&format!(r#""{rendered}""#)));
        assert_eq!(
            from_object.as_ref().map(ContentAddress::as_str),
            Some(rendered)
        );
        assert_eq!(from_object, from_string, "{method} {hash}");
    }
}

#[test]
fn input_addressed_record_without_ca_is_unchanged() {
    let absent = doc(&rec(A, &body(H, "1", "").replace(r#""ca":null,"#, "")));
    assert_eq!(parsed_ca(&absent), None);
    assert_eq!(parsed_ca(&with_ca("null")), None);
}

#[test]
fn unknown_content_address_methods_and_hash_types_are_refused() {
    // Observed with git-hashing enabled; the rendered form cannot carry it.
    let git = ca_object("git", "sha1-WHvmtMP5P5PEicARG7pVlhR6Jss=");
    assert_eq!(
        schema_why(&with_ca(&git)),
        r#"content address method "git" is not flat, nar or text"#
    );
    let (_, sha256, _) = OBSERVED_CA[0];
    let digest = sha256.trim_start_matches("sha256-");
    for (method, hash, why) in [
        (
            "recursive",
            sha256.to_owned(),
            r#"content address method "recursive" is not flat, nar or text"#,
        ),
        (
            "flat",
            format!("blake3-{digest}"),
            r#"content address hash type "blake3" is not md5, sha1, sha256 or sha512"#,
        ),
        (
            "flat",
            format!("SHA256-{digest}"),
            r#"content address hash type "SHA256" is not md5, sha1, sha256 or sha512"#,
        ),
        (
            "text",
            OBSERVED_CA[4].1.to_owned(),
            "text content address hash type is not sha256",
        ),
    ] {
        assert_eq!(
            refused(&with_ca(&ca_object(method, &hash))),
            schema(Some(A), why),
            "{method} {hash}"
        );
    }
}

#[test]
fn malformed_content_address_objects_are_refused() {
    let (_, sha256, _) = OBSERVED_CA[0];
    let digest = sha256.trim_start_matches("sha256-");
    let not_canonical = "content address hash is not a canonical SRI digest";
    for (hash, why) in [
        // SRI is `<type>-<base64>`; Nix's colon form is not accepted here.
        (format!("sha256:{digest}"), not_canonical),
        (digest.to_owned(), not_canonical),
        // One digest, one spelling: padding is required and spare bits are 0.
        (sha256.trim_end_matches('=').to_owned(), not_canonical),
        (format!("sha256-{}J=", &digest[..42]), not_canonical),
        (format!("sha256-{}!=", &digest[..42]), not_canonical),
        (format!("sha256-{}==", &digest[..42]), not_canonical),
        (format!("sha256-{digest}AAAA"), not_canonical),
        (format!("sha256-{}", "A".repeat(4096)), not_canonical),
        // The digest length must match its type.
        (OBSERVED_CA[4].1.replace("sha1-", "sha256-"), not_canonical),
        (format!("sha512-{digest}"), not_canonical),
        ("sha256-".to_owned(), not_canonical),
    ] {
        assert_eq!(
            refused(&with_ca(&ca_object("flat", &hash))),
            schema(Some(A), why),
            "{hash}"
        );
    }

    let at = format!("{A} ca");
    for (ca, why) in [
        ("{}".to_owned(), r#"missing key "hash""#.to_owned()),
        (
            format!(r#"{{"hash":"{sha256}"}}"#),
            r#"missing key "method""#.to_owned(),
        ),
        (
            format!(r#"{{"hash":"{sha256}","method":"flat","algo":"sha256"}}"#),
            r#"unknown key "algo""#.to_owned(),
        ),
        (
            format!(r#"{{"hash":"{sha256}","method":"flat","method":"nar"}}"#),
            r#"key "method" appears twice"#.to_owned(),
        ),
        (
            format!(r#"{{"hash":"{sha256}","hash":"{sha256}","method":"flat"}}"#),
            r#"key "hash" appears twice"#.to_owned(),
        ),
        (
            format!(r#"{{"hash":"{sha256}","method":1}}"#),
            "method is not a string".to_owned(),
        ),
        (
            r#"{"hash":null,"method":"flat"}"#.to_owned(),
            "hash is not a string".to_owned(),
        ),
    ] {
        assert_eq!(refused(&with_ca(&ca)), schema(Some(&at), &why), "{ca}");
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
