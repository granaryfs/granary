// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

const HELLO: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3";

#[test]
fn observed_basenames_parse_unchanged() {
    for b in [
        HELLO,
        "754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57",
        "5yk9i4x442q0gi3xhjwlkmzq30m8dxmr-xgcc-16.2.0-libgcc",
        "cndmmlpr0267zpnciq9m084bw62ynpsx-hello-2.12.3.drv",
    ] {
        let n = StoreBasename::parse(b).expect(b);
        assert_eq!(n.as_str(), b);
        assert_eq!(n.store_path(), format!("/nix/store/{b}"));
    }
}

#[test]
fn full_paths_must_sit_directly_under_the_store() {
    assert_eq!(
        StoreBasename::from_store_path(&format!("/nix/store/{HELLO}"))
            .expect("store path")
            .as_str(),
        HELLO
    );
    for bad in [
        format!("/nix/store/{HELLO}/bin/hello"),
        format!("/nix/storex/{HELLO}"),
        format!("/gnu/store/{HELLO}"),
        HELLO.to_owned(),
        "/nix/store/".to_owned(),
    ] {
        assert!(
            StoreBasename::from_store_path(&bad).is_err(),
            "{bad} must be refused"
        );
    }
}

#[test]
fn shape_rules_refuse_without_rewriting() {
    let cases = [
        ("", "shorter than the hash part"),
        (
            "dcg4mi1h810kl0q5skk995b8nb2idg1e-hello",
            "hash part is not nix32",
        ),
        (
            "dcg4mi1h810kl0q5skk995b8nb2idg1g_hello",
            "no '-' after the hash part",
        ),
        ("dcg4mi1h810kl0q5skk995b8nb2idg1g-", "empty name part"),
        (
            "dcg4mi1h810kl0q5skk995b8nb2idg1g-he llo",
            "name part has a character Nix refuses",
        ),
        (
            "dcg4mi1h810kl0q5skk995b8nb2idg1g-a/b",
            "name part has a character Nix refuses",
        ),
    ];
    for (input, why) in cases {
        assert_eq!(
            StoreBasename::parse(input),
            Err(StorePathError::Shape(why)),
            "{input:?}"
        );
    }
}

#[test]
fn dot_components_follow_nix_name_rules() {
    for name in [".", "..", ".-pkg", "..-pkg"] {
        let basename = format!("dcg4mi1h810kl0q5skk995b8nb2idg1g-{name}");
        assert!(StoreBasename::parse(&basename).is_err(), "{basename}");
    }
    assert!(StoreBasename::parse("dcg4mi1h810kl0q5skk995b8nb2idg1g-.hidden").is_ok());
}

#[test]
fn name_part_limit_is_inclusive() {
    let ok = format!(
        "dcg4mi1h810kl0q5skk995b8nb2idg1g-{}",
        "a".repeat(NAME_PART_MAX)
    );
    assert!(StoreBasename::parse(&ok).is_ok());
    let long = format!(
        "dcg4mi1h810kl0q5skk995b8nb2idg1g-{}",
        "a".repeat(NAME_PART_MAX + 1)
    );
    assert_eq!(
        StoreBasename::parse(&long),
        Err(StorePathError::Shape("name part longer than 211 bytes"))
    );
}

#[test]
fn order_is_memcmp() {
    let a = StoreBasename::parse("0000000000000000000000000000000z-a").expect("a");
    let b = StoreBasename::parse("00000000000000000000000000000000-B").expect("b");
    assert!(b < a);
}
