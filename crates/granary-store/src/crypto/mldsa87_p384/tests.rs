// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;

use aws_lc_rs::encoding::{AsBigEndian, AsDer};
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED, KeyPair, ParsedPublicKey,
    UnparsedPublicKey,
};
use granary_core::encoding::{Cursor, parse_hex};

use super::*;
use crate::crypto::tests::{field, signed_bytes};

thread_local! {
    pub(super) static MLDSA_CHECK: Cell<Option<bool>> = const { Cell::new(None) };
    pub(super) static P384_CHECK: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Derives a fixture key whose two parts can be varied independently.
#[track_caller]
pub(in crate::crypto) fn imported_key(seed: u8, scalar: u8) -> SigningKey {
    let mut secret = [0; 48];
    secret[47] = scalar;
    SigningKey::from_parts(&[seed; 32], &secret).unwrap()
}

/// Creates an imported key and a signature with a valid selector.
fn signed_message() -> (SigningKey, Vec<u8>, [u8; SIG_LEN]) {
    let key = imported_key(1, 1);
    let message = signed_bytes(b"version record", key.fingerprint().unwrap());
    let signature = key.sign(&message).unwrap();
    (key, message, signature)
}

#[test]
fn generated_key_signs_bound_bytes() {
    let key = SigningKey::generate().unwrap();
    let second = SigningKey::generate().unwrap();
    let pin = key.fingerprint().unwrap();
    let message = signed_bytes(&[0; 1167], pin);
    let (ml, ec) = key.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    let (second_ml, second_ec) = second.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    assert_ne!(ml, second_ml);
    assert_ne!(ec, second_ec);
    assert_eq!(key.public_key().len(), 2689);
    let signature = key.sign(&message).unwrap();
    assert_eq!(signature.len(), 4723);
    assert_eq!(
        verify_pinned(pin, key.public_key(), &message, &signature),
        Ok(())
    );
    assert_eq!(format!("{key:?}"), "SigningKey { .. }");
}

#[test]
fn imports_both_secret_parts_and_refuses_invalid_scalars() {
    let first = imported_key(1, 1);
    let other_seed = imported_key(2, 1);
    let other_scalar = imported_key(1, 2);
    let (first_ml, first_ec) = first.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    let (seed_ml, seed_ec) = other_seed.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    let (scalar_ml, scalar_ec) = other_scalar.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    assert_ne!(first_ml, seed_ml);
    assert_eq!(first_ec, seed_ec);
    assert_eq!(first_ml, scalar_ml);
    assert_ne!(first_ec, scalar_ec);
    for invalid in [[0; 48], p384::ORDER, [0xff; 48]] {
        assert_eq!(
            SigningKey::from_parts(&[1; 32], &invalid).unwrap_err(),
            CryptoError::Backend
        );
    }
}

#[test]
fn pin_binds_domain_algorithm_and_both_public_keys() {
    let (key, message, signature) = signed_message();
    let mut reference = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    reference.update(b"granaryfs signing key v1\0\x05");
    reference.update(key.public_key());
    let pin = key.fingerprint().unwrap();
    assert_eq!(pin.digest(), reference.finish().as_ref());
    assert_eq!(pin.algorithm(), SignatureAlgorithm::Mldsa87P384);
    let wrong_suite =
        KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87, *pin.digest()).unwrap();
    let wrong_digest = imported_key(1, 2).fingerprint().unwrap();
    for wrong_pin in [wrong_suite, wrong_digest] {
        assert_preflight_refusal(wrong_pin, key.public_key(), &message, &signature);
    }
}

#[test]
fn refuses_wrong_or_missing_message_selector() {
    let (key, message, _) = signed_message();
    let pin = key.fingerprint().unwrap();
    let mut wrong_algorithm = message.clone();
    let selector = message.len() - 33;
    wrong_algorithm[selector] = 3;
    let mut wrong_digest = message.clone();
    wrong_digest[selector + 1] ^= 1;
    let following_byte = [message.as_slice(), &[0]].concat();
    for bytes in [
        b"".as_slice(),
        &wrong_algorithm,
        &wrong_digest,
        &following_byte,
    ] {
        let error = key.sign(bytes).unwrap_err();
        assert_eq!(error, CryptoError::WrongSignerSelector);
        assert_eq!(error.to_string(), "signing input does not name this key");
        // Give the verifier two otherwise valid signatures over those exact bytes.
        let ml = key.mldsa.sign_raw(bytes).unwrap();
        let ec = p384::sign(&key.p384, bytes).unwrap();
        assert_preflight_refusal(pin, key.public_key(), bytes, &[ml.as_slice(), &ec].concat());
    }
}

#[test]
fn plain_verification_refuses_the_mldsa_half_of_a_hybrid_signature() {
    let (key, message, signature) = signed_message();
    let (public, _) = key.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    let (signature, _) = signature.split_at(mldsa87::SIG_LEN);
    let plain_pin = mldsa87::fingerprint(public).unwrap();
    assert_eq!(plain_pin.algorithm(), SignatureAlgorithm::Mldsa87);
    assert_eq!(mldsa87::raw::verify(public, &message, signature), Ok(()));
    assert_eq!(
        mldsa87::verify_pinned(plain_pin, public, &message, signature),
        Err(VerifyError)
    );
}

#[test]
fn refuses_missing_surplus_and_reordered_wire_parts() {
    let (key, message, signature) = signed_message();
    let pin = key.fingerprint().unwrap();
    let (ml_sig, ec_sig) = signature.split_at(mldsa87::SIG_LEN);
    let (ml_public, ec_public) = key.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    for malformed in [ml_sig, ec_sig, &[ml_sig, ec_sig, &[0]].concat()] {
        assert_preflight_refusal(pin, key.public_key(), &message, malformed);
    }
    assert_half_checks(
        pin,
        key.public_key(),
        &message,
        &[ec_sig, ml_sig].concat(),
        false,
        false,
    );

    for malformed in [ml_public, ec_public, &[ml_public, ec_public, &[0]].concat()] {
        assert_eq!(fingerprint(malformed), Err(VerifyError));
        assert_preflight_refusal(pin, malformed, &message, &signature);
    }
    let swapped = [ec_public, ml_public].concat();
    let pin = fingerprint(&swapped).unwrap();
    let message = signed_bytes(b"version record", pin);
    let ml = key.mldsa.sign_raw(&message).unwrap();
    let ec = p384::sign(&key.p384, &message).unwrap();
    assert_half_checks(
        pin,
        &swapped,
        &message,
        &[ml.as_slice(), &ec].concat(),
        false,
        false,
    );
}

/// Checks evidence is refused before either component verifier runs.
#[track_caller]
fn assert_preflight_refusal(pin: KeyFingerprint, public: &[u8], message: &[u8], signature: &[u8]) {
    MLDSA_CHECK.set(None);
    P384_CHECK.set(None);
    assert_eq!(
        verify_pinned(pin, public, message, signature),
        Err(VerifyError)
    );
    assert_eq!(MLDSA_CHECK.get(), None);
    assert_eq!(P384_CHECK.get(), None);
}

/// Checks both outcomes after the actual half-verifier calls.
#[track_caller]
fn assert_half_checks(
    pin: KeyFingerprint,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    ml: bool,
    ec: bool,
) {
    MLDSA_CHECK.set(None);
    P384_CHECK.set(None);
    assert_eq!(
        verify_pinned(pin, public, message, signature).is_ok(),
        ml && ec
    );
    assert_eq!(MLDSA_CHECK.get(), Some(ml));
    assert_eq!(P384_CHECK.get(), Some(ec));
}

#[test]
fn both_halves_run_and_refuse_substitutions() {
    let (key, message, signature) = signed_message();
    let pin = key.fingerprint().unwrap();
    let (ml, ec) = signature.split_at(mldsa87::SIG_LEN);
    assert_half_checks(pin, key.public_key(), &message, &signature, true, true);

    let other = imported_key(2, 2);
    let other_message = signed_bytes(b"another version", pin);
    let plain_message = signed_bytes(b"version record", key.mldsa.fingerprint().unwrap());
    for substitute in [
        other.mldsa.sign_raw(&message).unwrap(),
        key.mldsa.sign_raw(&other_message).unwrap(),
        key.mldsa.sign(&plain_message).unwrap(),
    ] {
        assert_half_checks(
            pin,
            key.public_key(),
            &message,
            &[substitute.as_slice(), ec].concat(),
            false,
            true,
        );
    }
    for substitute in [
        p384::sign(&other.p384, &message).unwrap(),
        p384::sign(&key.p384, &other_message).unwrap(),
    ] {
        assert_half_checks(
            pin,
            key.public_key(),
            &message,
            &[ml, &substitute].concat(),
            true,
            false,
        );
    }

    let (public_ml, public_ec) = key.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    let (other_ml, other_ec) = other.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    for (received, ml_valid, ec_valid) in [
        ([other_ml, public_ec].concat(), false, true),
        ([public_ml, other_ec].concat(), true, false),
    ] {
        let pin = fingerprint(&received).unwrap();
        let message = signed_bytes(b"version record", pin);
        let ml = key.mldsa.sign_raw(&message).unwrap();
        let ec = p384::sign(&key.p384, &message).unwrap();
        assert_half_checks(
            pin,
            &received,
            &message,
            &[ml.as_slice(), &ec].concat(),
            ml_valid,
            ec_valid,
        );
    }
}

#[test]
fn refuses_p384_alternate_encodings_and_invalid_points() {
    let (key, message, signature) = signed_message();
    let (ml_sig, ec_sig) = signature.split_at(mldsa87::SIG_LEN);
    let (ml_public, ec_public) = key.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    let der_key: aws_lc_rs::encoding::PublicKeyX509Der<'_> =
        key.p384.public_key().as_der().unwrap();
    let mut compressed = ec_public[..49].to_vec();
    compressed[0] = 3; // The generator has odd Y.
    ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &compressed)
        .unwrap()
        .verify_sig(&message, ec_sig)
        .unwrap();
    for point in [der_key.as_ref(), compressed.as_slice(), &[0]] {
        assert_eq!(p384::verify(point, &message, ec_sig), Err(VerifyError));
        assert_preflight_refusal(
            key.fingerprint().unwrap(),
            &[ml_public, point].concat(),
            &message,
            &signature,
        );
    }
    // With x = 0, y² equals the P-384 curve coefficient b. Encoding x as p
    // preserves the point modulo p, so the altered encoding fails the range check.
    let mut point = [0; 97];
    point[0] = 4;
    point[49..].copy_from_slice(
        &parse_hex::<48>(concat!(
            "c306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42de",
            "a2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1",
        ))
        .unwrap(),
    );
    assert!(p384::parse_public_key(&point).is_ok());
    let mut outside_field = point;
    outside_field[1..49].copy_from_slice(
        &parse_hex::<48>(concat!(
            "ffffffffffffffffffffffffffffffffffffffffffffffff",
            "fffffffffffffffeffffffff0000000000000000ffffffff",
        ))
        .unwrap(),
    );
    let mut off_curve = [0; 97];
    off_curve[0] = 4;
    for point in [&[0][..], &off_curve, &outside_field] {
        assert!(matches!(p384::parse_public_key(point), Err(VerifyError)));
        assert!(ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point).is_err());
    }
    let mut hybrid_point: [u8; 97] = ec_public.try_into().unwrap();
    hybrid_point[0] = 7; // SEC 1 hybrid encoding with the generator's odd Y.
    ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, hybrid_point.as_slice())
        .unwrap()
        .verify_sig(&message, ec_sig)
        .unwrap();
    for point in [[0; 97], off_curve, outside_field, hybrid_point] {
        let received = [ml_public, &point].concat();
        let pin = fingerprint(&received).unwrap();
        let message = signed_bytes(b"version record", pin);
        let ml = key.mldsa.sign_raw(&message).unwrap();
        let ec = p384::sign(&key.p384, &message).unwrap();
        assert_half_checks(
            pin,
            &received,
            &message,
            &[ml.as_slice(), &ec].concat(),
            true,
            false,
        );
    }

    let scalar = key.p384.private_key().as_be_bytes().unwrap();
    let asn1_key = aws_lc_rs::signature::EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P384_SHA384_ASN1_SIGNING,
        scalar.as_ref(),
        ec_public,
    )
    .unwrap();
    let der = p384::sign_backend(&asn1_key, &message).unwrap();
    assert!(
        UnparsedPublicKey::new(&aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1, ec_public)
            .verify(&message, der.as_ref())
            .is_ok()
    );
    assert_preflight_refusal(
        key.fingerprint().unwrap(),
        key.public_key(),
        &message,
        &[ml_sig, der.as_ref()].concat(),
    );
}

#[test]
fn p384_and_aws_lc_refuse_wrong_component_lengths() {
    let (key, message, signature) = signed_message();
    let (_, public) = key.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    let (_, signature) = signature.split_at(mldsa87::SIG_LEN);
    let parsed = ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public).unwrap();
    assert_eq!(p384::verify(public, &message, signature), Ok(()));
    // Change the width of r only, leaving s within the low-s bound.
    let long = [&[0], signature].concat();
    for malformed in [&signature[1..], &long] {
        assert_eq!(p384::verify(public, &message, malformed), Err(VerifyError));
        assert!(parsed.verify_sig(&message, malformed).is_err());
    }
    let long = [public, &[0]].concat();
    assert_eq!(p384::verify(&long, &message, signature), Err(VerifyError));
    assert!(ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &long).is_err());
}

#[test]
fn accepts_p384_signature_at_the_half_order() {
    const MESSAGE: &[u8] = b"P-384 low-s boundary";
    // Fixture with k = 1, r = x(G), and d chosen so the signing equation gives
    // s = floor(n/2) for SHA-384(MESSAGE).
    let r = parse_hex::<48>(concat!(
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b985",
        "9f741e082542a385502f25dbf55296c3a545e3872760ab7",
    ))
    .unwrap();
    let scalar = parse_hex::<48>(concat!(
        "49359a76cfa5d195d01b248c0ee7f10470af41f1d154d908c",
        "58291974cef3f82e24c3558611a2cad8709592fb6b507fb",
    ))
    .unwrap();
    let key = p384::from_scalar(&scalar).unwrap();
    let signature = [r.as_slice(), &p384::HALF_ORDER].concat();
    assert_eq!(
        p384::verify(key.public_key().as_ref(), MESSAGE, &signature),
        Ok(())
    );
}

/// Returns the canonical hexadecimal form of the P-384 group order.
pub(in crate::crypto) fn p384_order_hex() -> String {
    granary_core::encoding::hex(&p384::ORDER)
}

/// Replaces a valid hybrid signature's low S with the corresponding high S.
pub(in crate::crypto) fn with_high_s(signature: &[u8; SIG_LEN]) -> Vec<u8> {
    let (prefix, s) = signature.split_at(signature.len() - p384::SCALAR_LEN);
    let high_s = p384::subtract_from_order(s.try_into().unwrap());
    [prefix, &high_s].concat()
}

#[test]
fn refuses_out_of_range_scalars_and_high_s() {
    let (key, message, signature) = signed_message();
    let pin = key.fingerprint().unwrap();
    let (ml, ec) = signature.split_at(mldsa87::SIG_LEN);
    let (r, s) = ec.split_at(48);
    let (_, ec_public) = key.public_key().split_at(mldsa87::PUBLIC_KEY_LEN);
    let parsed = ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, ec_public).unwrap();
    for bad in [[0; 48], p384::ORDER, [0xff; 48]] {
        for halves in [[bad.as_slice(), s], [r, bad.as_slice()]] {
            assert!(parsed.verify_sig(&message, &halves.concat()).is_err());
            let received = [ml, halves[0], halves[1]].concat();
            assert_half_checks(pin, key.public_key(), &message, &received, true, false);
        }
    }
    let zero = [0; p384::SIG_LEN];
    assert!(parsed.verify_sig(&message, &zero).is_err());
    assert_half_checks(
        pin,
        key.public_key(),
        &message,
        &[ml, &zero].concat(),
        true,
        false,
    );
    let high = with_high_s(&signature);
    parsed
        .verify_sig(&message, &high[mldsa87::SIG_LEN..])
        .unwrap();
    assert_half_checks(pin, key.public_key(), &message, &high, true, false);
}

#[test]
fn repeated_signing_randomizes_both_halves_and_returns_low_s() {
    let (key, message, first) = signed_message();
    let pin = key.fingerprint().unwrap();
    let (first_ml, first_ec) = first.split_at(mldsa87::SIG_LEN);
    for _ in 0..128 {
        let next = key.sign(&message).unwrap();
        let (ml, ec) = next.split_at(mldsa87::SIG_LEN);
        assert_ne!(ml, first_ml);
        assert_ne!(ec, first_ec);
        assert!(ec[48..] <= p384::HALF_ORDER[..]);
        assert_eq!(
            verify_pinned(pin, key.public_key(), &message, &next),
            Ok(())
        );
    }
}

#[test]
fn curve_order_matches_sec2_and_half_order_is_rounded_down() {
    let sec2 = parse_hex::<48>(concat!(
        "ffffffffffffffffffffffffffffffffffffffffffffffff",
        "c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    ))
    .unwrap();
    assert_eq!(p384::ORDER, sec2);
    let mut carry = 0;
    let half = sec2.map(|byte| {
        let shifted = byte >> 1 | carry;
        carry = (byte & 1) << 7;
        shifted
    });
    assert_eq!(p384::HALF_ORDER, half);
    let mut successor = half;
    successor[47] += 1;
    assert_eq!(p384::subtract_from_order(&half), successor);
    assert_eq!(p384::subtract_from_order(&successor), half);
    // The signer must keep the boundary value and reflect its successor.
    for s in [half, successor] {
        let mut signature = [0; 96];
        signature[48..].copy_from_slice(&s);
        p384::normalize_s(&mut signature);
        assert_eq!(signature[48..], half);
    }
}

/// Tests the upstream result and both encodings when a valid signature has high s.
#[track_caller]
fn check_vector(public: &[u8], message: &[u8], signature: &[u8], valid: bool, id: u16) -> bool {
    let high = valid && signature[48..] > p384::HALF_ORDER[..];
    assert_eq!(
        p384::verify(public, message, signature).is_ok(),
        valid && !high,
        "case {id}"
    );
    if high {
        ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public)
            .unwrap()
            .verify_sig(message, signature)
            .unwrap_or_else(|_| panic!("raw high-s signature refused for case {id}"));
        let mut normalized: [u8; 96] = signature.try_into().unwrap();
        p384::normalize_s(&mut normalized);
        assert_eq!(
            p384::verify(public, message, &normalized),
            Ok(()),
            "normalized case {id}"
        );
    }
    high
}

#[test]
fn wycheproof_verification_vectors() {
    let mut fixture = Cursor::new(include_bytes!(
        "../../../tests/vectors/mldsa87-p384/wycheproof-verify.bin"
    ));
    let mut ids = Vec::new();
    let mut valid_count = 0;
    let mut high_count = 0;
    while fixture.remaining() != 0 {
        let public = field(&mut fixture);
        let count = fixture.u16().unwrap();
        assert_ne!(count, 0);
        for _ in 0..count {
            let id = fixture.u16().unwrap();
            let valid = match fixture.u8().unwrap() {
                0 => false,
                1 => true,
                other => panic!("invalid result {other} for case {id}"),
            };
            let message = field(&mut fixture);
            let signature = field(&mut fixture);
            ids.push(id);
            valid_count += usize::from(valid);
            high_count += usize::from(check_vector(public, message, signature, valid, id));
        }
    }
    ids.sort_unstable();
    assert!(ids.into_iter().eq(1..=280));
    assert_eq!(valid_count, 193);
    assert_eq!(high_count, 88);
}

#[test]
fn nist_key_generation_and_validation_vectors() {
    let mut keygen = Cursor::new(include_bytes!(
        "../../../tests/vectors/mldsa87-p384/nist-keygen.bin"
    ));
    for id in 13..=18 {
        assert_eq!(keygen.u16().unwrap(), id);
        let scalar = keygen.take(48).unwrap().try_into().unwrap();
        let public = keygen.take(97).unwrap();
        let key = p384::from_scalar(scalar).unwrap();
        assert_eq!(key.public_key().as_ref(), public, "KeyGen case {id}");
    }
    keygen.finish().unwrap();

    let mut keyver = Cursor::new(include_bytes!(
        "../../../tests/vectors/mldsa87-p384/nist-keyver.bin"
    ));
    let mut valid_count = 0;
    for id in 7..=9 {
        assert_eq!(keyver.u16().unwrap(), id);
        let expected = keyver.u8().unwrap();
        let public = field(&mut keyver);
        assert_eq!(
            u8::from(p384::parse_public_key(public).is_ok()),
            expected,
            "KeyVer case {id}"
        );
        valid_count += expected;
    }
    keyver.finish().unwrap();
    assert_eq!(valid_count, 1);
}

#[test]
fn nist_signing_vectors() {
    let mut fixture = Cursor::new(include_bytes!(
        "../../../tests/vectors/mldsa87-p384/nist-siggen.bin"
    ));
    let mut high_count = 0;
    for id in 261..=270 {
        let scalar = fixture.take(48).unwrap().try_into().unwrap();
        let public = fixture.take(97).unwrap();
        assert_eq!(fixture.u16().unwrap(), id);
        assert_eq!(fixture.u8().unwrap(), 1);
        let message = field(&mut fixture);
        let signature = field(&mut fixture);
        let key = p384::from_scalar(scalar).unwrap();
        assert_eq!(key.public_key().as_ref(), public, "SigGen case {id}");
        let fresh = p384::sign(&key, message).unwrap();
        assert_eq!(
            p384::verify(public, message, &fresh),
            Ok(()),
            "SigGen case {id}"
        );
        high_count += usize::from(check_vector(public, message, signature, true, id));
    }
    fixture.finish().unwrap();
    assert_eq!(high_count, 2);
}
