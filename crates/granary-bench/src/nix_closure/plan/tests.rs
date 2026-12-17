// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::super::fixtures::{CA, LIBIDN2, LIBUNISTRING, info, n};
use super::super::path_info;
use super::*;

const HELLO_V2: &str = include_str!("../../../tests/fixtures/nix/hello-2.12.3.path-info-v2.json");
const HELLO: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3";
const LIBGCC: &str = "5yk9i4x442q0gi3xhjwlkmzq30m8dxmr-xgcc-16.2.0-libgcc";

/// A synthetic basename: `i` in the hash part, `name` after it.
fn syn(i: usize, name: &str) -> StoreBasename {
    n(&format!("{i:032}-{name}"))
}

fn observed() -> Vec<Entry> {
    path_info::parse(HELLO_V2.as_bytes()).expect("observed fixture")
}

fn observed_with_ca(ca: &str) -> Vec<Entry> {
    observed_with_ca_json(&format!(r#""{ca}""#))
}

/// The observed closure with `value`, raw JSON, as libgcc's `ca`.
fn observed_with_ca_json(value: &str) -> Vec<Entry> {
    let field = format!(r#""{LIBGCC}":{{"ca":"#);
    let text = HELLO_V2.replacen(&format!("{field}null"), &format!("{field}{value}"), 1);
    path_info::parse(text.as_bytes()).expect("parse with ca")
}

#[track_caller]
fn problems(roots: &[StoreBasename], entries: Vec<Entry>) -> Vec<Problem> {
    plan(roots, entries).expect_err("must be refused").problems
}

#[test]
fn observed_hello_closure_plans() {
    let p = plan(&[n(HELLO)], observed()).expect("plan");
    assert_eq!(p.roots(), [n(HELLO)]);
    let names: Vec<&str> = p.objects().iter().map(|o| o.name.as_str()).collect();
    assert_eq!(
        names,
        [
            LIBGCC,
            "754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57",
            LIBIDN2,
            HELLO,
            LIBUNISTRING,
        ]
    );
    assert_eq!(
        p.total_nar_bytes(),
        202_272 + 35_578_240 + 372_320 + 279_592 + 2_083_096
    );
}

#[test]
fn input_order_does_not_change_the_plan_or_descriptor() {
    let forward = plan(&[n(HELLO)], observed()).expect("plan");
    let mut reversed_entries = observed();
    reversed_entries.reverse();
    let reversed = plan(&[n(HELLO)], reversed_entries).expect("plan");
    assert_eq!(forward, reversed);
    assert_eq!(forward.descriptor_bytes(), reversed.descriptor_bytes());
    assert_eq!(forward.descriptor_id(), reversed.descriptor_id());
}

#[test]
fn matching_duplicates_merge() {
    // As when one answer per root is concatenated: glibc appears twice.
    let mut entries = observed();
    entries.extend(observed());
    let merged = plan(&[n(HELLO)], entries).expect("plan");
    assert_eq!(merged, plan(&[n(HELLO)], observed()).expect("plan"));
}

#[test]
fn conflicting_duplicates_are_refused() {
    let a = syn(1, "a");
    let by_hash = vec![info(&a, 'A', 1, &[]), info(&a, 'B', 1, &[])];
    assert_eq!(
        problems(std::slice::from_ref(&a), by_hash),
        [Problem::Conflict(a.clone())]
    );

    let b = syn(2, "b");
    let by_refs = vec![
        info(&a, 'A', 1, &[]),
        info(&b, 'A', 1, &[]),
        info(&a, 'A', 1, &[&b]),
    ];
    assert_eq!(
        problems(&[a.clone(), b], by_refs),
        [Problem::Conflict(a.clone())]
    );

    let mut valid_and_null = vec![info(&a, 'A', 1, &[]), Entry::Invalid(a.clone())];
    let expected = [Problem::Conflict(a.clone())];
    assert_eq!(
        problems(std::slice::from_ref(&a), valid_and_null.clone()),
        expected
    );
    valid_and_null.reverse();
    assert_eq!(problems(&[a], valid_and_null), expected);
}

#[test]
fn incomplete_closures_are_refused() {
    let a = syn(1, "a");
    let b = syn(2, "b");
    let c = syn(3, "c");

    assert_eq!(
        problems(std::slice::from_ref(&a), vec![info(&a, 'A', 1, &[&b])]),
        [Problem::MissingReference {
            from: a.clone(),
            to: b.clone()
        }]
    );
    assert_eq!(
        problems(&[a.clone(), b.clone()], vec![info(&a, 'A', 1, &[])]),
        [Problem::MissingRoot(b.clone())]
    );
    assert_eq!(
        problems(
            std::slice::from_ref(&a),
            vec![info(&a, 'A', 1, &[&b]), Entry::Invalid(b.clone())]
        ),
        [Problem::InvalidPath(b.clone())]
    );
    assert_eq!(
        problems(
            std::slice::from_ref(&a),
            vec![info(&a, 'A', 1, &[]), info(&c, 'A', 1, &[])]
        ),
        [Problem::Unreachable(c)]
    );
    assert_eq!(problems(&[], vec![]), [Problem::NoRoots]);
}

#[test]
fn every_problem_is_reported_in_a_fixed_order() {
    let a = syn(1, "a");
    let b = syn(2, "b");
    let z = syn(9, "z");
    let entries = vec![
        info(&z, 'A', 1, &[]),
        info(&a, 'A', 1, &[&b]),
        info(&a, 'B', 1, &[&b]),
    ];
    let mut reversed = entries.clone();
    reversed.reverse();
    let forward = problems(std::slice::from_ref(&a), entries);
    assert_eq!(
        forward,
        [
            Problem::Conflict(a.clone()),
            Problem::MissingReference {
                from: a.clone(),
                to: b
            },
            Problem::Unreachable(z),
        ]
    );
    assert_eq!(forward, problems(&[a], reversed));
}

#[test]
fn diagnostics_are_bounded_and_counted() {
    let root = syn(0, "root");
    let mut entries = vec![info(&root, 'A', 1, &[])];
    entries.extend((1..=40).map(|i| info(&syn(i, "stray"), 'A', 1, &[])));
    let err = plan(&[root], entries).expect_err("strays");
    assert_eq!(err.total, 40);
    assert_eq!(err.problems.len(), MAX_DIAGNOSTICS);
    assert!(err.to_string().ends_with("; 24 more not shown"), "{err}");
}

#[test]
fn refusal_displays_the_total_problems_and_omitted_count() {
    let err = PlanError {
        problems: vec![Problem::NoRoots, Problem::InvalidPath(n(HELLO))],
        total: 5,
    };
    assert_eq!(
        err.to_string(),
        format!(
            "closure refused: 5 problem(s); no roots requested; \
             {HELLO}: not valid in the store; 3 more not shown"
        )
    );
}

#[test]
fn roots_keep_request_order_and_repeat_once() {
    let p = plan(&[n(LIBIDN2), n(HELLO), n(LIBIDN2)], observed()).expect("plan");
    assert_eq!(p.roots(), [n(LIBIDN2), n(HELLO)]);
}

/// The descriptor object with this basename.
fn object<'a>(objects: &'a [Json], name: &str) -> &'a Json {
    objects
        .iter()
        .find(|o| o.get("name") == Some(&Json::s(name)))
        .unwrap_or_else(|| panic!("descriptor object {name}"))
}

#[test]
fn descriptor_names_client_schema_roots_and_objects() {
    let p = plan(&[n(HELLO)], observed()).expect("plan");
    let d = p.descriptor();
    assert_eq!(d.get("format"), Some(&Json::s(DESCRIPTOR_FORMAT)));
    assert_eq!(d.get("nixClient"), Some(&Json::s("nix (Nix) 2.34.6")));
    assert_eq!(d.get("pathInfoFormat"), Some(&Json::UInt(2)));
    assert_eq!(d.get("storeDir"), Some(&Json::s("/nix/store")));
    assert_eq!(d.get("roots"), Some(&Json::Arr(vec![Json::s(HELLO)])));
    let objects = d.get("objects").and_then(Json::items).expect("objects");
    assert_eq!(objects.len(), 5);
    let hello = object(objects, HELLO);
    assert_eq!(hello.get("narSize"), Some(&Json::UInt(279_592)));
    // The descriptor round-trips through the workspace parser unchanged.
    let text = String::from_utf8(p.descriptor_bytes()).expect("utf-8");
    assert_eq!(Json::parse(&text).expect("parse"), d);
}

#[test]
fn descriptor_omits_absent_content_addresses() {
    let p = plan(&[n(HELLO)], observed()).expect("plan");
    let omitted = HELLO_V2.replace(r#""ca":null,"#, "");
    let entries = path_info::parse(omitted.as_bytes()).expect("parse without ca");
    let q = plan(&[n(HELLO)], entries).expect("plan without ca");
    assert_eq!(p.descriptor_bytes(), q.descriptor_bytes());
    assert_eq!(
        p.descriptor_id().to_string(),
        "blake3:f1624063f4225cb1b15334edcfd723dca30e002865e16820d43872e01f178dba"
    );
}

#[test]
fn descriptor_binds_present_content_address() {
    const OTHER_CA: &str = "fixed:r:sha256:0000000000000000000000000000000000000000000000000001";

    let p = plan(&[n(HELLO)], observed_with_ca(CA)).expect("plan with ca");
    let descriptor = p.descriptor();
    let objects = descriptor
        .get("objects")
        .and_then(Json::items)
        .expect("objects");
    let libgcc = object(objects, LIBGCC);
    assert_eq!(libgcc.get("ca"), Some(&Json::s(CA)));
    assert_eq!(objects.iter().filter(|o| o.get("ca").is_some()).count(), 1);

    let absent = plan(&[n(HELLO)], observed()).expect("plan without ca");
    let changed = plan(&[n(HELLO)], observed_with_ca(OTHER_CA)).expect("plan with changed ca");
    assert_ne!(p.descriptor_id(), absent.descriptor_id());
    assert_ne!(p.descriptor_id(), changed.descriptor_id());
}

#[test]
fn conflicting_content_addresses_are_refused() {
    let mut entries = observed_with_ca(CA);
    entries.extend(observed());
    assert_eq!(
        problems(&[n(HELLO)], entries),
        [Problem::Conflict(n(LIBGCC))]
    );
}

/// An observed `--json-format 2` object and the string form of the same
/// address, from the `CA:` line Nix 2.34.6 wrote for that path.
const OBJECT_CA: &str =
    r#"{"hash":"sha256-ZC9jnmoT/hJWt2mz/0FE9wqQ0718VSOdPlkpQKJXNLg=","method":"nar"}"#;
const STRING_CA: &str = "fixed:r:sha256:1f1layi40aar7sfj6mbwpp9r02pp8i0zzcv9nxb15zhkdag66bv4";

#[test]
fn string_and_object_forms_of_one_content_address_merge() {
    let mut entries = observed_with_ca_json(OBJECT_CA);
    entries.extend(observed_with_ca(STRING_CA));
    let merged = plan(&[n(HELLO)], entries).expect("one address in two forms");
    let from_string = plan(&[n(HELLO)], observed_with_ca(STRING_CA)).expect("string form");
    assert_eq!(merged.descriptor_bytes(), from_string.descriptor_bytes());
}

#[test]
fn string_and_object_forms_that_disagree_are_refused() {
    let mut entries = observed_with_ca_json(OBJECT_CA);
    entries.extend(observed_with_ca(CA));
    assert_eq!(
        problems(&[n(HELLO)], entries),
        [Problem::Conflict(n(LIBGCC))]
    );
}
