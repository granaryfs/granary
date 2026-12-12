// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::nix_release::{
    path_info,
    tests::{KEY, NAME, NAR_HASH, narinfo, narinfo_text, trusted_public_key},
};
use granary_bench::json::Json;

const FIXTURE: &str = include_str!("../../../tests/fixtures/nix/hello-2.12.3.path-info-v2.json");
const HELLO_HASH: &str = "0w75j54iz5v5l2q0c1q2lmyc0rhyg8vmsxvlv592yaahqin14vw0";
const CACHE_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

fn qualified_narinfo(name: &str, hash: &str) -> (String, path_info::ObjectInfo, String) {
    let entries = path_info::parse(FIXTURE.as_bytes()).unwrap();
    let object = entries
        .into_iter()
        .find_map(|entry| match entry {
            path_info::Entry::Valid(object) if object.name.as_str() == name => Some(object),
            _ => None,
        })
        .unwrap();
    let json = Json::parse(FIXTURE).unwrap();
    let signatures = json
        .get("info")
        .unwrap()
        .get(name)
        .unwrap()
        .get("signatures")
        .unwrap()
        .items()
        .unwrap();
    let [Json::Str(signature)] = signatures else {
        panic!("expected one cache signature for {name}");
    };
    // Reverse the input order to exercise the fingerprint's reference sort.
    let references = object
        .references
        .iter()
        .rev()
        .map(StoreBasename::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let text = narinfo_text(name, hash, object.nar_size, &references);
    (text, object, signature.clone())
}

#[test]
fn converts_nix32_to_the_sri_hash_in_the_qualified_fixture() {
    let (text, object, signature) = qualified_narinfo(NAME, HELLO_HASH);
    let info = parse(format!("{text}Sig: {signature}\n").as_bytes()).unwrap();
    assert_eq!(info.nar_hash, object.nar_hash);
    assert_eq!(info.store_path, object.name);
    assert_eq!(info.nar_size, object.nar_size);
}

#[test]
fn verifies_nix_cache_signatures_and_rejects_a_flipped_byte() {
    let keys = [CACHE_KEY.parse().unwrap()];
    for (name, hash) in [
        (NAME, HELLO_HASH),
        (
            "5yk9i4x442q0gi3xhjwlkmzq30m8dxmr-xgcc-16.2.0-libgcc",
            "02crsn39w9wxan1z3dz9g1zb76l09jb462qzb3q8r8zic4p2k6rg",
        ),
    ] {
        let (text, _, signature) = qualified_narinfo(name, hash);
        let valid = format!("Sig: {signature}\n");
        assert!(
            parse(format!("{text}{valid}").as_bytes())
                .unwrap()
                .has_trusted_signature(&keys)
        );

        let (key_name, encoded) = signature.split_once(':').unwrap();
        let mut bytes = STANDARD.decode(encoded).unwrap();
        *bytes.first_mut().unwrap() ^= 1;
        let invalid = format!("Sig: {key_name}:{}\n", STANDARD.encode(bytes));
        assert!(
            !parse(format!("{text}{invalid}").as_bytes())
                .unwrap()
                .has_trusted_signature(&keys)
        );
        assert!(
            parse(format!("{text}{invalid}{valid}").as_bytes())
                .unwrap()
                .has_trusted_signature(&keys)
        );
    }
}

#[test]
fn rejects_bad_narinfo_fields() {
    let good = narinfo();
    let refs = format!("References: {NAME}\n");
    let bad = [
        good.clone() + "NarSize: 1\n",
        good.clone() + "Unknown: 1\n",
        good.replace(&refs, ""),
        good.replace(&refs, &format!("References: {NAME} {NAME}\n")),
        good.replace("NarHash: sha256:1", "NarHash: sha256:4"),
        good.replace("FileHash: sha256:", "FileHash: sha1:"),
        good.replace("FileSize: 3", "FileSize: +3"),
        good.replace("Compression: none", "Compression: zstd"),
        good.replace("URL: nar/", "URL: ../"),
        good.replace(&format!("Sig: {KEY}:"), "Sig: bad key:"),
        good.clone() + "CA: fixed:r:sha256:wrong\n",
        good.replace("StorePath: /nix/store/", "StorePath: /another/store/"),
    ];
    for text in bad {
        assert!(parse(text.as_bytes()).is_err(), "{text}");
    }
}

#[test]
fn accepts_empty_references_and_no_signature() {
    let text = narinfo()
        .lines()
        .filter(|line| !line.starts_with("Sig: "))
        .collect::<Vec<_>>()
        .join("\n");
    let text = text.replace(&format!("References: {NAME}"), "References: ") + "\n";
    let info = parse(text.as_bytes()).unwrap();
    assert!(info.references.is_empty());
    assert!(!info.has_trusted_signature(&[trusted_public_key()]));
}

#[test]
fn verifies_nix_empty_references_with_the_cache_signature() {
    let (text, object, signature) = qualified_narinfo(
        "5yk9i4x442q0gi3xhjwlkmzq30m8dxmr-xgcc-16.2.0-libgcc",
        "02crsn39w9wxan1z3dz9g1zb76l09jb462qzb3q8r8zic4p2k6rg",
    );
    assert!(object.references.is_empty());
    assert!(text.ends_with("References: \n"));
    let text = format!("{text}Sig: {signature}\n");
    let info = parse(text.as_bytes()).unwrap();
    assert!(info.references.is_empty());
    assert!(info.has_trusted_signature(&[CACHE_KEY.parse().unwrap()]));
    assert_eq!(
        parse(text.replace("References: \n", "").as_bytes()),
        Err(NarInfoError::Missing("References"))
    );
}

#[test]
fn refuses_crlf_and_other_control_bytes_in_narinfo() {
    let text = narinfo();
    for bad in [
        text.replace('\n', "\r\n"),
        text.replace("Compression: none", "Compression: no\tne"),
    ] {
        assert!(matches!(parse(bad.as_bytes()), Err(NarInfoError::Field(_))));
    }
}

#[test]
fn refuses_xz_compression() {
    let text = narinfo().replace("Compression: none", "Compression: xz");
    assert_eq!(
        parse(text.as_bytes()),
        Err(NarInfoError::Field("Compression"))
    );
}

#[test]
fn refuses_file_hash_different_from_nar_hash() {
    let text = narinfo().replace(
        &format!("FileHash: sha256:{NAR_HASH}"),
        &format!("FileHash: sha256:{HELLO_HASH}"),
    );
    assert_eq!(parse(text.as_bytes()), Err(NarInfoError::Field("FileHash")));
}

#[test]
fn refuses_unterminated_narinfo() {
    let metadata = narinfo();
    assert_eq!(
        parse(metadata.trim_end_matches('\n').as_bytes()),
        Err(NarInfoError::Syntax)
    );
}

#[test]
fn refuses_a_tab_in_a_signature_value() {
    let metadata = format!("Sig: unrelated:!not-base64!\t\n{}", narinfo());
    assert_eq!(parse(metadata.as_bytes()), Err(NarInfoError::Field("Sig")));
}

#[test]
fn verifies_nix_signature_base64_spellings() {
    let (metadata, _, signature) = qualified_narinfo(NAME, HELLO_HASH);
    let unpadded = signature.trim_end_matches('=');
    assert!(unpadded.len() < signature.len());
    // Nix stops at the first '=' and discards any incomplete final byte.
    let (prefix, last) = unpadded.split_at(unpadded.len() - 1);
    let noncanonical_last = match last {
        "A" => "B",
        "Q" => "R",
        "g" => "h",
        "w" => "x",
        _ => panic!("fixture does not end with a padded sextet"),
    };
    for spelling in [
        signature.clone(),
        unpadded.to_owned(),
        format!("{unpadded}="),
        format!("{unpadded}=ignored"),
        format!("{prefix}{noncanonical_last}=="),
    ] {
        let metadata = format!("{metadata}Sig: {spelling}\n");
        assert!(
            parse(metadata.as_bytes())
                .unwrap()
                .has_trusted_signature(&[CACHE_KEY.parse().unwrap()]),
            "{spelling}"
        );
    }
}

#[test]
fn malformed_trusted_signature_does_not_authenticate() {
    let metadata = narinfo_text(NAME, NAR_HASH, 3, NAME) + &format!("Sig: {KEY}:!malformed\n");
    assert!(
        !parse(metadata.as_bytes())
            .unwrap()
            .has_trusted_signature(&[trusted_public_key()])
    );
}

#[test]
fn accepts_a_valid_trusted_signature_after_a_malformed_one() {
    let (metadata, _, signature) = qualified_narinfo(NAME, HELLO_HASH);
    let metadata = format!("{metadata}Sig: {KEY}:!malformed\nSig: {signature}\n");
    let keys = [trusted_public_key(), CACHE_KEY.parse().unwrap()];
    assert!(
        parse(metadata.as_bytes())
            .unwrap()
            .has_trusted_signature(&keys)
    );
}

#[test]
fn small_order_trusted_keys_are_refused() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let mut identity = [0_u8; 32];
    identity[0] = 1;
    for key in [identity, [0_u8; 32], {
        let mut signed = identity;
        signed[31] |= 0x80;
        signed
    }] {
        let text = format!("weak:{}", STANDARD.encode(key));
        assert!(text.parse::<TrustedPublicKey>().is_err(), "{text}");
    }
    "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="
        .parse::<TrustedPublicKey>()
        .expect("the real cache key is not small-order");
}
