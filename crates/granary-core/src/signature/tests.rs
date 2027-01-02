// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn registry_ids_names_modes_lengths_domains_and_roles_are_pinned() {
    use SignatureAlgorithm as Alg;
    use SignatureMode as Mode;
    use SigningRole as Role;

    let expected = [
        (
            Alg::Ed25519,
            1,
            "ed25519",
            Mode::Ed25519,
            Some(32),
            Some(64),
            None,
        ),
        (
            Alg::Mldsa65,
            2,
            "mldsa65",
            Mode::Reserved,
            Some(1952),
            Some(3309),
            None,
        ),
        (
            Alg::Mldsa87,
            3,
            "mldsa87",
            Mode::PureEmptyContext,
            Some(2592),
            Some(4627),
            Some(Role::Everyday),
        ),
        (
            Alg::SlhDsaSha2_256s,
            4,
            "slh-dsa-sha2-256s",
            Mode::Hedged,
            Some(64),
            Some(29_792),
            Some(Role::Recovery),
        ),
        (
            Alg::Mldsa87P384,
            5,
            "mldsa87-p384",
            Mode::Hybrid,
            Some(2689),
            Some(4723),
            Some(Role::Everyday),
        ),
        (
            Alg::Rfc10073Mldsa87P384,
            6,
            "id-MLDSA87-ECDSA-P384-SHA512",
            Mode::Reserved,
            None,
            None,
            None,
        ),
    ];
    assert_eq!(Alg::ALL, &expected.map(|(algorithm, ..)| algorithm));
    for (algorithm, id, name, mode, public_key_len, signature_len, role) in expected {
        assert_eq!(algorithm as u8, id);
        assert_eq!(Alg::try_from(id), Ok(algorithm));
        let entry = algorithm.parameters();
        assert_eq!(
            (
                entry.name,
                entry.mode,
                entry.public_key_len,
                entry.signature_len,
                entry.role
            ),
            (name, mode, public_key_len, signature_len, role)
        );
        assert_eq!(
            entry.fingerprint_domain,
            role.map(|_| b"granaryfs signing key v1\0".as_slice())
        );
    }
    assert_eq!(Alg::try_from(0), Err(UnknownSignatureAlgorithm(0)));
    assert_eq!(Alg::try_from(7), Err(UnknownSignatureAlgorithm(7)));
    assert_eq!(
        Alg::try_from(255).unwrap_err().to_string(),
        "unknown signature algorithm 0xff"
    );
}

#[test]
fn fingerprint_round_trips_with_its_algorithm() {
    let digest = "ab".repeat(32);
    for (name, algorithm) in [
        ("mldsa87", SignatureAlgorithm::Mldsa87),
        ("mldsa87-p384", SignatureAlgorithm::Mldsa87P384),
        ("slh-dsa-sha2-256s", SignatureAlgorithm::SlhDsaSha2_256s),
    ] {
        let text = format!("{name}:{digest}");
        let fingerprint: KeyFingerprint = text.parse().unwrap();
        assert_eq!(fingerprint.algorithm(), algorithm);
        assert_eq!(fingerprint.digest(), &[0xab; 32]);
        assert_eq!(fingerprint.to_string(), text);
    }
    assert_ne!(
        KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, [0xab; 32]).unwrap(),
        KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87P384, [0xab; 32]).unwrap()
    );
}

#[test]
fn fingerprint_refuses_unknown_reserved_and_ed25519_names() {
    let digest = "ab".repeat(32);
    let unknown = format!("standard:{digest}")
        .parse::<KeyFingerprint>()
        .unwrap_err();
    assert_eq!(
        unknown.to_string(),
        "unknown signature algorithm \"standard\""
    );
    assert!(
        format!("MLDSA87:{digest}")
            .parse::<KeyFingerprint>()
            .is_err()
    );
    assert!(matches!(
        format!("mldsa65:{digest}").parse::<KeyFingerprint>(),
        Err(ParseKeyFingerprintError::ReservedAlgorithm(
            SignatureAlgorithm::Mldsa65
        ))
    ));
    assert!(matches!(
        format!("id-MLDSA87-ECDSA-P384-SHA512:{digest}").parse::<KeyFingerprint>(),
        Err(ParseKeyFingerprintError::ReservedAlgorithm(
            SignatureAlgorithm::Rfc10073Mldsa87P384
        ))
    ));
    let ed25519 = format!("ed25519:{digest}")
        .parse::<KeyFingerprint>()
        .unwrap_err();
    assert_eq!(ed25519, ParseKeyFingerprintError::Ed25519);
    assert_eq!(
        ed25519.to_string(),
        "ed25519 is not accepted in signing key fingerprints"
    );
}

#[test]
fn fingerprint_refuses_noncanonical_text_and_zero_digest() {
    for hex in ["a".repeat(63), "a".repeat(65)] {
        assert!(matches!(
            format!("mldsa87:{hex}").parse::<KeyFingerprint>(),
            Err(ParseKeyFingerprintError::Hex(
                ParseHexError::WrongLength { .. }
            ))
        ));
    }
    for hex in ["Ab".repeat(32), "a?".repeat(32)] {
        assert!(matches!(
            format!("mldsa87:{hex}").parse::<KeyFingerprint>(),
            Err(ParseKeyFingerprintError::Hex(
                ParseHexError::InvalidDigit { .. }
            ))
        ));
    }
    assert_eq!(
        "mldsa87".parse::<KeyFingerprint>(),
        Err(ParseKeyFingerprintError::MissingSeparator)
    );
    assert_eq!(
        format!("mldsa87:{}", "0".repeat(64)).parse::<KeyFingerprint>(),
        Err(ParseKeyFingerprintError::ZeroDigest)
    );
    assert_eq!(
        KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, [0; 32]),
        Err(ParseKeyFingerprintError::ZeroDigest)
    );
}

#[test]
fn fingerprint_from_parts_refuses_ed25519_and_reserved_algorithms() {
    use SignatureAlgorithm as Alg;

    for (algorithm, error) in [
        (Alg::Ed25519, ParseKeyFingerprintError::Ed25519),
        (
            Alg::Mldsa65,
            ParseKeyFingerprintError::ReservedAlgorithm(Alg::Mldsa65),
        ),
        (
            Alg::Rfc10073Mldsa87P384,
            ParseKeyFingerprintError::ReservedAlgorithm(Alg::Rfc10073Mldsa87P384),
        ),
    ] {
        assert_eq!(
            KeyFingerprint::from_parts(algorithm, [0xab; 32]),
            Err(error)
        );
    }
}

#[test]
fn signing_suites_have_exact_names_ids_and_algorithms() {
    for (suite, tag, name, algorithm) in [
        (
            SignatureSuite::Mldsa87,
            1,
            "mldsa87",
            SignatureAlgorithm::Mldsa87,
        ),
        (
            SignatureSuite::Mldsa87P384,
            2,
            "mldsa87-p384",
            SignatureAlgorithm::Mldsa87P384,
        ),
    ] {
        assert_eq!(suite as u8, tag);
        assert_eq!(suite.algorithm(), algorithm);
        assert_eq!(suite.name(), name);
        assert_eq!(SignatureSuite::from_name(name), Some(suite));
    }
    for name in [
        "standard",
        "hybrid",
        "MLDSA87",
        "mldsa87 ",
        "ed25519",
        "slh-dsa-sha2-256s",
    ] {
        assert_eq!(SignatureSuite::from_name(name), None);
    }
}

#[test]
fn publisher_fingerprints_allow_one_through_eight_distinct_entries() {
    let standard = KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, [1; 32]).unwrap();
    let hybrid = KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87P384, [1; 32]).unwrap();
    let mut fingerprints = vec![hybrid, standard];
    for id in 2..=7 {
        fingerprints
            .push(KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, [id; 32]).unwrap());
    }

    for count in 1..=8 {
        let selected = &fingerprints[..count];
        assert_eq!(
            PublisherFingerprints::new(selected).unwrap().as_slice(),
            selected
        );
    }
}

#[test]
fn publisher_fingerprints_refuse_empty_input() {
    assert_eq!(
        PublisherFingerprints::new(&[]).unwrap_err(),
        PublisherFingerprintSetError::Empty
    );
}

#[test]
fn publisher_fingerprints_refuse_a_nonadjacent_duplicate() {
    let standard = KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, [1; 32]).unwrap();
    let hybrid = KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87P384, [1; 32]).unwrap();
    assert_eq!(
        PublisherFingerprints::new(&[standard, hybrid, standard]).unwrap_err(),
        PublisherFingerprintSetError::Duplicate
    );
}

#[test]
fn publisher_fingerprints_refuse_a_ninth_entry() {
    let fingerprints = std::array::from_fn::<_, 9, _>(|index| {
        KeyFingerprint::from_parts(
            SignatureAlgorithm::Mldsa87,
            [u8::try_from(index + 1).unwrap(); 32],
        )
        .unwrap()
    });
    assert_eq!(
        PublisherFingerprints::new(&fingerprints).unwrap_err(),
        PublisherFingerprintSetError::TooMany
    );
}

#[test]
fn publisher_fingerprint_set_error_describes_each_refusal() {
    for (error, reason) in [
        (
            PublisherFingerprintSetError::Empty,
            "publisher fingerprint set is empty",
        ),
        (
            PublisherFingerprintSetError::TooMany,
            "too many publisher fingerprints",
        ),
        (
            PublisherFingerprintSetError::Duplicate,
            "duplicate publisher fingerprint",
        ),
    ] {
        assert_eq!(error.to_string(), reason);
        let _: &dyn std::error::Error = &error;
    }
}

#[test]
fn publisher_fingerprints_membership_binds_algorithm_and_digest() {
    let standard = KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, [1; 32]).unwrap();
    let hybrid_same_digest =
        KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87P384, [1; 32]).unwrap();
    let other = KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, [2; 32]).unwrap();
    let set = PublisherFingerprints::new(&[standard]).unwrap();

    assert!(set.contains(standard));
    assert!(!set.contains(hybrid_same_digest));
    assert!(!set.contains(other));
}

#[test]
fn allowed_signature_suites_cover_nonempty_subsets_and_refuse_empty_or_duplicate() {
    assert_eq!(
        SignatureSuite::ALL,
        &[SignatureSuite::Mldsa87, SignatureSuite::Mldsa87P384]
    );
    let all = AllowedSignatureSuites::all();
    assert_eq!(AllowedSignatureSuites::new(SignatureSuite::ALL), Ok(all));
    for &suite in SignatureSuite::ALL {
        assert!(all.contains(suite));
        let single = AllowedSignatureSuites::new(&[suite]).unwrap();
        assert!(single.contains(suite));
    }
    assert!(
        !AllowedSignatureSuites::new(&[SignatureSuite::Mldsa87])
            .unwrap()
            .contains(SignatureSuite::Mldsa87P384)
    );
    assert!(
        !AllowedSignatureSuites::new(&[SignatureSuite::Mldsa87P384])
            .unwrap()
            .contains(SignatureSuite::Mldsa87)
    );
    assert_eq!(
        AllowedSignatureSuites::new(&[]),
        Err(AllowedSignatureSuitesError::Empty)
    );
    assert_eq!(
        AllowedSignatureSuites::new(&[SignatureSuite::Mldsa87, SignatureSuite::Mldsa87]),
        Err(AllowedSignatureSuitesError::Duplicate)
    );
    for (error, text) in [
        (
            AllowedSignatureSuitesError::Empty,
            "allowed signature suite set is empty",
        ),
        (
            AllowedSignatureSuitesError::Duplicate,
            "duplicate allowed signature suite",
        ),
    ] {
        assert_eq!(error.to_string(), text);
        let _: &dyn std::error::Error = &error;
    }
}
