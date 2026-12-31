// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use aws_lc_rs::encoding::AsRawBytes;
use granary_core::encoding::Cursor;

use super::*;
use crate::crypto::tests::{field, signed_bytes};

const MESSAGE: &[u8] = b"signed bytes";

#[test]
fn signing_refuses_a_wrong_or_missing_selector() {
    let (key, message, _) = signed_message();
    let pin = key.fingerprint().unwrap();
    let wrong_algorithm =
        KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87P384, *pin.digest()).unwrap();
    let wrong_key = SigningKey::from_seed(&[2; SEED_LEN]).unwrap();
    let wrong_key = wrong_key.fingerprint().unwrap();
    let wrong_algorithm = signed_bytes(MESSAGE, wrong_algorithm);
    let wrong_digest = signed_bytes(MESSAGE, wrong_key);
    let following_byte = [message.as_slice(), &[0]].concat();
    for input in [MESSAGE, &wrong_algorithm, &wrong_digest, &following_byte] {
        let error = key.sign(input).unwrap_err();
        assert_eq!(error, CryptoError::WrongSignerSelector);
        assert_eq!(error.to_string(), "signing input does not name this key");
        let signature = key.sign_raw(input).unwrap();
        assert_eq!(raw::verify(key.public_key(), input, &signature), Ok(()));
        assert_eq!(
            verify_pinned(pin, key.public_key(), input, &signature),
            Err(VerifyError)
        );
    }
}

/// Builds a signer and a signature over `MESSAGE` with its selector.
#[track_caller]
fn signed_message() -> (SigningKey, Vec<u8>, [u8; SIG_LEN]) {
    let key = SigningKey::from_seed(&[1; SEED_LEN]).unwrap();
    let message = signed_bytes(MESSAGE, key.fingerprint().unwrap());
    let signature = key.sign(&message).unwrap();
    (key, message, signature)
}

#[test]
fn nist_key_generation_vectors() {
    const OTHER_PARAMETER_SETS: usize = 50;

    let bytes = include_bytes!("../../../tests/vectors/mldsa87/nist-keygen.bin");
    let mut vectors = Cursor::new(bytes);
    for id in 51..=75 {
        assert_eq!(vectors.u8().unwrap(), id);
        let seed = vectors.take(32).unwrap().try_into().unwrap();
        let public = vectors.take(2592).unwrap();
        let private = vectors.take(4896).unwrap();
        let key = SigningKey::from_seed(seed).unwrap();
        assert_eq!(key.public_key(), public, "NIST keyGen {id} public key");
        let actual = key.pair.private_key().as_raw_bytes().unwrap();
        assert_eq!(
            actual.as_ref(),
            private,
            "NIST keyGen {id} expanded private key"
        );
    }
    vectors.finish().unwrap();
    println!("NIST keyGen: 25 run, {OTHER_PARAMETER_SETS} other parameter sets");
}

#[test]
fn wycheproof_seed_key_generation() {
    const INVALID_SEED_LENGTH: usize = 3;

    let bytes = include_bytes!("../../../tests/vectors/mldsa87/wycheproof-seeds.bin");
    let mut vectors = Cursor::new(bytes);
    let ids = [
        1, 49, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 80,
        85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100,
    ];
    for id in ids {
        assert_eq!(vectors.u8().unwrap(), id);
        let seed = vectors.take(32).unwrap().try_into().unwrap();
        let public = vectors.take(2592).unwrap();
        assert_eq!(
            SigningKey::from_seed(seed).unwrap().public_key(),
            public,
            "Wycheproof seed group starting at {id}"
        );
    }
    vectors.finish().unwrap();
    println!(
        "Wycheproof sign_seed: 39 seed/public-key groups run, {INVALID_SEED_LENGTH} invalid seed lengths outside the fixed-size seed interface"
    );
}

/// Checks raw verification of every vector, its refusal by the pinned path for
/// lack of a signer selector, and all case IDs and wrong-length key IDs.
#[track_caller]
fn verify_vectors(
    bytes: &[u8],
    expected_ids: impl IntoIterator<Item = u8>,
    expected_valid: usize,
    expected_wrong_key_lengths: &[u8],
) {
    let mut vectors = Cursor::new(bytes);
    let mut ids = Vec::new();
    let mut valid = 0;
    let mut wrong_key_lengths = Vec::new();
    let unrelated_pin = KeyFingerprint::from_parts(ALGORITHM, [0xab; 32]).unwrap();
    while vectors.remaining() != 0 {
        let public = field(&mut vectors);
        let count = vectors.u8().unwrap();
        assert_ne!(count, 0);
        for _ in 0..count {
            let id = vectors.u8().unwrap();
            ids.push(id);
            let expected = match vectors.u8().unwrap() {
                0 => false,
                1 => true,
                other => panic!("invalid fixture result {other} in case {id}"),
            };
            let message = field(&mut vectors);
            let signature = field(&mut vectors);
            assert_eq!(
                raw::verify(public, message, signature).is_ok(),
                expected,
                "verify vector {id}"
            );
            let pinned = if public.len() == PUBLIC_KEY_LEN {
                fingerprint(public).unwrap()
            } else {
                wrong_key_lengths.push(id);
                assert_eq!(
                    fingerprint(public),
                    Err(VerifyError),
                    "fingerprint vector {id}"
                );
                unrelated_pin
            };
            // The upstream vectors lack the GranaryFS signer selector.
            assert_eq!(
                verify_pinned(pinned, public, message, signature),
                Err(VerifyError),
                "pinned verification of an unselected vector {id}"
            );
            valid += usize::from(expected);
        }
    }
    ids.sort_unstable();
    assert!(ids.into_iter().eq(expected_ids));
    assert_eq!(valid, expected_valid);
    wrong_key_lengths.sort_unstable();
    assert_eq!(wrong_key_lengths, expected_wrong_key_lengths);
}

#[test]
fn nist_verification_vectors() {
    const OTHER_PARAMETER_SETS: usize = 120;
    const NONEMPTY_CONTEXT: usize = 14;
    const PREHASH: usize = 15;
    const EXTERNAL_MU: usize = 15;
    const INTERNAL_MESSAGE: usize = 15;

    verify_vectors(
        include_bytes!("../../../tests/vectors/mldsa87/nist-verify.bin"),
        [72],
        0,
        &[],
    );
    println!(
        "NIST sigVer: 1 invalid run, {NONEMPTY_CONTEXT} nonempty contexts, {PREHASH} prehash, {EXTERNAL_MU} external mu, {INTERNAL_MESSAGE} internal messages, {OTHER_PARAMETER_SETS} other parameter sets"
    );
}

#[test]
fn wycheproof_verification_vectors() {
    let nonempty_context_ids = [3, 4, 5, 166, 167, 168, 169];
    let included = (1..=241).filter(|id| !nonempty_context_ids.contains(id));
    verify_vectors(
        include_bytes!("../../../tests/vectors/mldsa87/wycheproof-verify.bin"),
        included,
        69,
        &[62, 63, 171, 172],
    );
    println!("Wycheproof verify: 234 run (69 valid, 165 invalid), 7 nonempty contexts");
}

#[test]
fn fingerprint_matches_independently_computed_sha256() {
    let key = SigningKey::from_seed(
        &granary_core::encoding::parse_hex(
            "8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8",
        )
        .unwrap(),
    )
    .unwrap();
    let expected = "mldsa87:b2ed48f352972d1477e3847d193b00b1041707433e38088b0433b97180064d5e";
    assert_eq!(key.fingerprint().unwrap().to_string(), expected);
    assert_eq!(
        fingerprint(key.public_key()).unwrap(),
        key.fingerprint().unwrap()
    );
}

#[test]
fn signing_the_same_bytes_twice_produces_distinct_valid_signatures() {
    let (key, message, first) = signed_message();
    let pinned = key.fingerprint().unwrap();
    let second = key.sign(&message).unwrap();
    assert!(first != second, "signing reused the first signature");
    for signature in [first, second] {
        assert_eq!(signature.len(), 4627);
        assert_eq!(
            verify_pinned(pinned, key.public_key(), &message, &signature),
            Ok(())
        );
    }
}

#[test]
fn signing_key_debug_redacts_key_material() {
    let (key, _, _) = signed_message();
    assert!(
        format!("{key:?}") == "SigningKey { .. }",
        "signing key Debug must render only its type and redaction marker"
    );
}

#[test]
fn pinned_verification_refuses_the_same_digest_under_another_algorithm() {
    let (key, message, signature) = signed_message();
    let digest = *key.fingerprint().unwrap().digest();
    let pinned = KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87P384, digest).unwrap();
    assert_eq!(
        verify_pinned(pinned, key.public_key(), &message, &signature),
        Err(VerifyError)
    );
}

#[test]
fn pinned_verification_refuses_a_substitute_key_even_with_its_valid_signature() {
    let (signer, message, signature) = signed_message();
    let substitute = SigningKey::from_seed(&[2; 32]).unwrap();
    let substitute_pin = substitute.fingerprint().unwrap();
    let substitute_message = signed_bytes(MESSAGE, substitute_pin);
    let substitute_signature = substitute.sign(&substitute_message).unwrap();
    let pinned = signer.fingerprint().unwrap();
    assert_eq!(
        verify_pinned(
            substitute_pin,
            substitute.public_key(),
            &substitute_message,
            &substitute_signature
        ),
        Ok(())
    );
    for (message, signature) in [
        (&message, signature),
        (&substitute_message, substitute_signature),
    ] {
        assert_eq!(
            verify_pinned(pinned, substitute.public_key(), message, &signature),
            Err(VerifyError)
        );
    }
}

#[test]
fn pinned_verification_refuses_changed_message_or_signature() {
    let (key, message, mut signature) = signed_message();
    let pinned = key.fingerprint().unwrap();
    let mut changed_message = message.clone();
    changed_message[0] ^= 1;
    assert_eq!(
        verify_pinned(pinned, key.public_key(), &changed_message, &signature),
        Err(VerifyError)
    );
    signature[0] ^= 1;
    assert_eq!(
        verify_pinned(pinned, key.public_key(), &message, &signature),
        Err(VerifyError)
    );
}

#[test]
fn pinned_verification_refuses_short_and_long_signatures() {
    let (key, message, signature) = signed_message();
    let pinned = key.fingerprint().unwrap();
    let mut signature = signature.to_vec();
    assert_eq!(
        verify_pinned(pinned, key.public_key(), &message, &signature[..4626]),
        Err(VerifyError)
    );
    signature.push(0);
    assert_eq!(
        verify_pinned(pinned, key.public_key(), &message, &signature),
        Err(VerifyError)
    );
}

#[test]
fn fingerprint_refuses_non_raw_key_lengths() {
    let key = SigningKey::from_seed(&[1; 32]).unwrap();
    let mut public = key.public_key().to_vec();
    assert_eq!(fingerprint(&public[..2591]), Err(VerifyError));
    public.push(0);
    assert_eq!(fingerprint(&public), Err(VerifyError));
}

#[test]
fn verification_refuses_a_der_public_key() {
    use aws_lc_rs::encoding::AsDer as _;

    let (key, message, signature) = signed_message();
    let public = key.pair.public_key().as_der().unwrap();
    assert_eq!(
        raw::verify(public.as_ref(), &message, &signature),
        Err(VerifyError)
    );
}
