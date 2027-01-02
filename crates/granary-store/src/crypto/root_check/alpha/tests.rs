// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for alpha root signing, head checks, and decision comparison.

use std::error::Error as _;
use std::sync::atomic::Ordering;

use granary_core::encoding::{self, DecodeError};
use granary_core::hash::GrainId;
use granary_core::root::alpha::{self, AlphaRootDoc, DecodeAlphaRootError};
use granary_core::root::{RootHeader, RootIdentityError, RootLocationError};
use granary_core::signature::{
    AllowedSignatureSuites, KeyFingerprint, PublisherFingerprints, SignatureAlgorithm,
    SignatureSuite,
};

use super::*;
use crate::crypto::root_check::{self, HeadError};
use crate::crypto::signer::tests::Backend;
use crate::crypto::signer::{Signer, SigningBackendError, SigningError};
use crate::crypto::signing_key_file::tests::test_signer;
use crate::crypto::{mldsa87, mldsa87_p384};

const VOL: &str = "check-vol";

/// Builds a valid alpha root header from the existing v1 `draft` fixture.
fn header(volume: &str, seq: u64, parent: Option<GrainId>) -> RootHeader {
    let doc = root_check::tests::draft(volume, seq, parent);
    RootHeader {
        volume: doc.volume,
        seq: doc.seq,
        parent: doc.parent,
        writer_uuid: doc.writer_uuid,
        epoch: doc.epoch,
        timestamp: doc.timestamp,
        chunker_spec: doc.chunker_spec,
        manifest_root: doc.manifest_root,
        binmap_index: doc.binmap_index,
        sheaf_head: doc.sheaf_head,
    }
}

/// Builds a trusted publisher fingerprint set from test signers.
fn trusted_of(signers: &[&Signer]) -> PublisherFingerprints {
    let fps: Vec<KeyFingerprint> = signers.iter().map(|s| s.fingerprint()).collect();
    PublisherFingerprints::new(&fps).unwrap()
}

/// Signs and checks a header for both suites, including a second randomized signature.
#[test]
fn both_suites_sign_check_and_recognize_second_signature_as_same_decision() {
    let h = header(VOL, 1, None);
    for &suite in SignatureSuite::ALL {
        let signer = test_signer(suite, 1);
        let trusted = trusted_of(&[&signer]);
        let allowed = AllowedSignatureSuites::all();

        let first = sign_root(&h, &signer, allowed).unwrap();
        let second = sign_root(&h, &signer, allowed).unwrap();
        assert_ne!(first, second);
        assert_ne!(GrainId::of(&first), GrainId::of(&second));

        for bytes in [&first, &second] {
            let decoded = check_head(bytes, VOL, 1, &trusted, allowed).unwrap();
            assert_eq!(decoded.doc.header, h);
            assert_eq!(decoded.doc.suite, suite);
            assert_eq!(decoded.doc.fingerprint, signer.fingerprint());
            assert_eq!(decoded.doc.public_key, signer.public_key());
            assert_eq!(decoded.id(), GrainId::of(bytes));
        }

        assert_eq!(
            compare_signed_roots(&first, &second, &trusted, allowed).unwrap(),
            AlphaRootComparison::SameDecision
        );
    }
}

/// Replacing key and signature with another valid key is refused as untrusted; keeping the
/// trusted fingerprint in the prefix while substituting another key is refused as bad signature.
#[test]
fn substituted_key_and_signature_refuse_as_untrusted_or_bad_signature() {
    let h = header(VOL, 1, None);
    let allowed = AllowedSignatureSuites::all();

    for &suite in SignatureSuite::ALL {
        let trusted_signer = test_signer(suite, 1);
        let attacker = test_signer(suite, 2);
        let trusted = trusted_of(&[&trusted_signer]);

        // Full substitution by another valid key: prefix carries attacker's fingerprint.
        let attacker_root = sign_root(&h, &attacker, allowed).unwrap();
        assert_eq!(
            check_head(&attacker_root, VOL, 1, &trusted, allowed).unwrap_err(),
            AlphaHeadError::UntrustedPublisher(attacker.fingerprint())
        );

        // Keep trusted fingerprint in prefix, substitute attacker's public key and a raw signature
        // produced by the attacker over that exact prefix.
        let forged_prefix =
            alpha::signing_prefix_of(&h, suite, trusted_signer.fingerprint()).unwrap();
        let attacker_raw_sig: Vec<u8> = match suite {
            SignatureSuite::Mldsa87 => mldsa87::SigningKey::from_seed(&[2; 32])
                .unwrap()
                .sign_raw(&forged_prefix)
                .unwrap()
                .to_vec(),
            SignatureSuite::Mldsa87P384 => mldsa87_p384::tests::imported_key(2, 2)
                .sign_raw(&forged_prefix)
                .unwrap()
                .to_vec(),
        };
        let forged = alpha::encode_root(&AlphaRootDoc {
            header: h.clone(),
            suite,
            fingerprint: trusted_signer.fingerprint(),
            public_key: attacker.public_key(),
            signature: &attacker_raw_sig,
        })
        .unwrap();
        assert_eq!(
            check_head(&forged, VOL, 1, &trusted, allowed).unwrap_err(),
            AlphaHeadError::BadSignature(trusted_signer.fingerprint())
        );
    }
}

/// Mutating any field of the signed prefix after signing causes the expected refusal.
#[test]
fn mutating_each_prefix_field_after_signing_is_refused() {
    let parent = Some(GrainId::of(b"parent-root"));
    let h = header(VOL, 2, parent);
    let allowed = AllowedSignatureSuites::all();

    for &suite in SignatureSuite::ALL {
        let signer = test_signer(suite, 1);
        let second_trusted = test_signer(suite, 2);
        let trusted = trusted_of(&[&signer, &second_trusted]);
        let bytes = sign_root(&h, &signer, allowed).unwrap();
        let decoded = alpha::decode_root(&bytes).unwrap();
        let prefix_len = decoded.signed_prefix.len();

        // Offsets for VOL ("check-vol", 9 bytes), seq 2 (with 33-byte parent):
        // 0..8   magic
        // 8      kind (0x09)
        // 9      version (0x04)
        // 10     volume len (9)
        // 11..20 volume bytes ("check-vol")
        // 20..28 seq (u64 = 2)
        // 28     parent presence (0x01)
        // 29..62 parent grain id (alg 1 + 32-byte digest)
        // 62..78 writer_uuid (16)
        // 78..86 epoch (8)
        // 86..94 timestamp secs (8)
        // 94..98 timestamp nanos (4, value 0)
        // 98     chunker_spec len (41)
        // 99..140 chunker_spec bytes
        // 140..173 manifest_root (33)
        // 173    reserved metadata_root (0x00)
        // 174..207 binmap_index (33)
        // 207..240 sheaf_head (33)
        // 240    suite
        // 241    algorithm
        // 242..274 key_id (32)
        assert_eq!(prefix_len, 274);

        // Structural envelope / reserved / selector mutations -> Decode or LegacyFormat.
        for (offset, replacement, is_legacy) in [
            (0, b'X', false),   // magic
            (8, 0x05, false),   // kind
            (9, 0x01, true),    // version -> v1 legacy
            (9, 0x02, false),   // version -> unknown
            (173, 0x01, false), // reserved metadata_root
            (240, 0x00, false), // suite byte
            (241, 0x01, false), // algorithm byte
        ] {
            let mut mutated = bytes.clone();
            mutated[offset] = replacement;
            let err = check_head(&mutated, VOL, 2, &trusted, allowed).unwrap_err();
            if is_legacy {
                assert_eq!(
                    err,
                    AlphaHeadError::Decode(DecodeAlphaRootError::LegacyFormat),
                    "offset {offset}"
                );
            } else {
                assert!(
                    matches!(err, AlphaHeadError::Decode(DecodeAlphaRootError::Decode(_))),
                    "offset {offset}: {err:?}"
                );
            }
        }

        // Volume byte mutation to another valid lowercase label -> VolumeMismatch.
        let mut wrong_vol = bytes.clone();
        wrong_vol[11] = b'd';
        assert!(matches!(
            check_head(&wrong_vol, VOL, 2, &trusted, allowed),
            Err(AlphaHeadError::Location(
                RootLocationError::VolumeMismatch { .. }
            ))
        ));

        // Seq mutation to seq 3 -> SeqMismatch.
        let mut wrong_seq = bytes.clone();
        wrong_seq[27] = 3;
        assert_eq!(
            check_head(&wrong_seq, VOL, 2, &trusted, allowed).unwrap_err(),
            AlphaHeadError::Location(RootLocationError::SeqMismatch {
                expected: 2,
                found: 3,
            })
        );

        // Every content field that stays structurally valid and keeps volume/seq/signer -> BadSignature.
        for (name, offset) in [
            ("parent digest", 30),
            ("writer_uuid", 62),
            ("epoch", 85),
            ("timestamp secs", 93),
            ("timestamp nanos", 97),
            ("chunker_spec", 99),
            ("manifest_root", 141),
            ("binmap_index", 175),
            ("sheaf_head", 208),
        ] {
            let mut mutated = bytes.clone();
            mutated[offset] ^= 1;
            assert_eq!(
                check_head(&mutated, VOL, 2, &trusted, allowed).unwrap_err(),
                AlphaHeadError::BadSignature(signer.fingerprint()),
                "field {name} at offset {offset}"
            );
        }

        // Key ID flipped to an unknown digest -> UntrustedPublisher naming the mutated fingerprint.
        let mut unknown_id = bytes.clone();
        unknown_id[242] ^= 1;
        let mut unknown_digest = *signer.fingerprint().digest();
        unknown_digest[0] ^= 1;
        let unknown_fp = KeyFingerprint::from_parts(suite.algorithm(), unknown_digest).unwrap();
        assert_eq!(
            check_head(&unknown_id, VOL, 2, &trusted, allowed).unwrap_err(),
            AlphaHeadError::UntrustedPublisher(unknown_fp)
        );

        // Key ID replaced by the second trusted publisher's digest -> BadSignature naming that publisher.
        let mut other_trusted_id = bytes.clone();
        other_trusted_id[242..274].copy_from_slice(second_trusted.fingerprint().digest());
        assert_eq!(
            check_head(&other_trusted_id, VOL, 2, &trusted, allowed).unwrap_err(),
            AlphaHeadError::BadSignature(second_trusted.fingerprint())
        );
    }
}

/// Mutating each byte region of key and signature, or either hybrid half alone, fails with `BadSignature`.
#[test]
fn mutating_key_signature_regions_and_hybrid_halves_fails() {
    let h = header(VOL, 1, None);
    let allowed = AllowedSignatureSuites::all();

    // Standard suite: key start/mid/end, signature start/mid/end.
    {
        let signer = test_signer(SignatureSuite::Mldsa87, 1);
        let trusted = trusted_of(&[&signer]);
        let bytes = sign_root(&h, &signer, allowed).unwrap();
        let prefix_len = alpha::decode_root(&bytes).unwrap().signed_prefix.len();
        let key_start = prefix_len;
        let sig_start = key_start + mldsa87::PUBLIC_KEY_LEN;
        for offset in [
            key_start,
            key_start + mldsa87::PUBLIC_KEY_LEN / 2,
            sig_start - 1,
            sig_start,
            sig_start + mldsa87::SIG_LEN / 2,
            bytes.len() - 1,
        ] {
            let mut mutated = bytes.clone();
            mutated[offset] ^= 1;
            assert_eq!(
                check_head(&mutated, VOL, 1, &trusted, allowed).unwrap_err(),
                AlphaHeadError::BadSignature(signer.fingerprint()),
                "standard offset {offset}"
            );
        }
    }

    // Hybrid suite: ML-DSA key, P-384 tag/x/y, ML-DSA sig, P-384 r/s, each half alone, and high-s.
    {
        let signer = test_signer(SignatureSuite::Mldsa87P384, 1);
        let trusted = trusted_of(&[&signer]);
        let bytes = sign_root(&h, &signer, allowed).unwrap();
        let decoded = alpha::decode_root(&bytes).unwrap();
        let prefix_len = decoded.signed_prefix.len();
        let key_start = prefix_len;
        let ec_key_start = key_start + mldsa87::PUBLIC_KEY_LEN;
        let sig_start = key_start + mldsa87_p384::PUBLIC_KEY_LEN;
        let ec_sig_start = sig_start + mldsa87::SIG_LEN;

        for (label, offset) in [
            ("mldsa key", key_start + 10),
            ("p384 point tag", ec_key_start),
            ("p384 point x", ec_key_start + 1),
            ("p384 point y", ec_key_start + 49),
            ("mldsa sig", sig_start + 10),
            ("p384 sig r", ec_sig_start),
            ("p384 sig s", ec_sig_start + 48),
        ] {
            let mut mutated = bytes.clone();
            mutated[offset] ^= 1;
            assert_eq!(
                check_head(&mutated, VOL, 1, &trusted, allowed).unwrap_err(),
                AlphaHeadError::BadSignature(signer.fingerprint()),
                "hybrid {label}"
            );
        }

        // Replace only ML-DSA half or only P-384 half with another valid signature over the same prefix.
        let other_raw = mldsa87_p384::tests::imported_key(2, 2)
            .sign_raw(decoded.signed_prefix)
            .unwrap();
        let (good_ml, good_ec) = decoded.doc.signature.split_at(mldsa87::SIG_LEN);
        let (bad_ml, bad_ec) = other_raw.split_at(mldsa87::SIG_LEN);
        let full_sig: [u8; mldsa87_p384::SIG_LEN] = decoded.doc.signature.try_into().unwrap();
        let high_s = mldsa87_p384::tests::with_high_s(&full_sig);

        for (label, bad_sig) in [
            ("only mldsa half invalid", [bad_ml, good_ec].concat()),
            ("only p384 half invalid", [good_ml, bad_ec].concat()),
            ("high-s p384 half", high_s),
        ] {
            let mut mutated = bytes.clone();
            mutated[sig_start..].copy_from_slice(&bad_sig);
            assert_eq!(
                check_head(&mutated, VOL, 1, &trusted, allowed).unwrap_err(),
                AlphaHeadError::BadSignature(signer.fingerprint()),
                "{label}"
            );
        }
    }
}

/// Trusting the same 32-byte digest under the other algorithm refuses the record.
#[test]
fn trusted_digest_with_other_algorithm_is_refused() {
    let h = header(VOL, 1, None);
    let allowed = AllowedSignatureSuites::all();

    for (suite, other_alg) in [
        (SignatureSuite::Mldsa87, SignatureAlgorithm::Mldsa87P384),
        (SignatureSuite::Mldsa87P384, SignatureAlgorithm::Mldsa87),
    ] {
        let signer = test_signer(suite, 1);
        let bytes = sign_root(&h, &signer, allowed).unwrap();
        let wrong_alg_pin =
            KeyFingerprint::from_parts(other_alg, *signer.fingerprint().digest()).unwrap();
        let trusted = PublisherFingerprints::new(&[wrong_alg_pin]).unwrap();
        assert_eq!(
            check_head(&bytes, VOL, 1, &trusted, allowed).unwrap_err(),
            AlphaHeadError::UntrustedPublisher(signer.fingerprint())
        );
    }
}

/// A disallowed suite is refused before the signature of a trusted publisher is checked and before
/// the signing backend is called.
#[test]
fn disallowed_suite_refuses_before_signature_check_and_before_backend_call() {
    let h = header(VOL, 1, None);

    for (suite, other_suite) in [
        (SignatureSuite::Mldsa87, SignatureSuite::Mldsa87P384),
        (SignatureSuite::Mldsa87P384, SignatureSuite::Mldsa87),
    ] {
        let allow_other = AllowedSignatureSuites::new(&[other_suite]).unwrap();

        // Signing: counting backend must never be called when suite is disallowed.
        let real = test_signer(suite, 1);
        let backend = Backend::new(real.public_key(), Err(SigningBackendError::Failed));
        let calls = backend.calls();
        let counting_signer = Signer::new(suite, backend).unwrap();
        assert_eq!(
            sign_root(&h, &counting_signer, allow_other).unwrap_err(),
            AlphaSignError::SuiteNotAllowed(suite)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        // Checking: corrupted signature with a TRUSTED publisher still reports SuiteNotAllowed
        // before running signature verification. An untrusted publisher is reported first.
        let mut bytes =
            sign_root(&h, &real, AllowedSignatureSuites::new(&[suite]).unwrap()).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        let trusted = trusted_of(&[&real]);
        let unrelated = trusted_of(&[&test_signer(other_suite, 9)]);

        let publisher = real.fingerprint();
        for (set, refusal) in [
            (&trusted, AlphaHeadError::SuiteNotAllowed(suite)),
            (&unrelated, AlphaHeadError::UntrustedPublisher(publisher)),
        ] {
            assert_eq!(
                check_head(&bytes, VOL, 1, set, allow_other).unwrap_err(),
                refusal
            );
        }
    }
}

/// A record of a removed publisher stays comparable after its suite was disallowed too.
#[test]
fn comparison_answers_for_an_untrusted_publisher_with_a_disallowed_suite() {
    let removed = test_signer(SignatureSuite::Mldsa87, 1);
    let current = test_signer(SignatureSuite::Mldsa87P384, 2);
    let trusted = trusted_of(&[&current]);
    let hybrid_only = AllowedSignatureSuites::new(&[SignatureSuite::Mldsa87P384]).unwrap();
    let sign = |seq, signer| {
        let parent = (seq > 1).then(|| GrainId::of(b"parent"));
        sign_root(
            &header(VOL, seq, parent),
            signer,
            AllowedSignatureSuites::all(),
        )
        .unwrap()
    };
    let old = sign(1, &removed);
    let retry = sign(1, &current);

    assert_eq!(
        compare_signed_roots(&old, &retry, &trusted, hybrid_only),
        Ok(AlphaRootComparison::DifferentSigner {
            left_trusted: false,
            right_trusted: true,
        })
    );
    assert_eq!(
        compare_signed_roots(&retry, &old, &trusted, hybrid_only),
        Ok(AlphaRootComparison::DifferentSigner {
            left_trusted: true,
            right_trusted: false,
        })
    );
    assert_eq!(
        compare_signed_roots(&old, &sign(1, &removed), &trusted, hybrid_only),
        Ok(AlphaRootComparison::UntrustedPublisher(
            removed.fingerprint()
        ))
    );
    // Different headers are told apart even when a trusted publisher's suite is disallowed.
    assert_eq!(
        compare_signed_roots(
            &old,
            &sign(2, &removed),
            &trusted_of(&[&removed]),
            hybrid_only
        ),
        Ok(AlphaRootComparison::DifferentContent)
    );
}

/// A backend returning a bad signature, wrong length, or provider error never produces root bytes.
#[test]
fn bad_backend_answers_never_return_root_bytes() {
    let h = header(VOL, 1, None);
    let allowed = AllowedSignatureSuites::all();

    let key = mldsa87::SigningKey::from_seed(&[1; 32]).unwrap();
    let other = mldsa87::SigningKey::from_seed(&[2; 32]).unwrap();
    let prefix =
        alpha::signing_prefix_of(&h, SignatureSuite::Mldsa87, key.fingerprint().unwrap()).unwrap();
    let wrong_sig = other.sign_raw(&prefix).unwrap().to_vec();

    for (answer, expected) in [
        (Ok(vec![0; 10]), SigningError::Length),
        (Ok(wrong_sig), SigningError::Verification),
        (Err(SigningBackendError::Failed), SigningError::Backend),
        (Err(SigningBackendError::Refused), SigningError::Refused),
        (
            Err(SigningBackendError::Unavailable),
            SigningError::Unavailable,
        ),
    ] {
        let signer = Signer::new(
            SignatureSuite::Mldsa87,
            Backend::new(key.public_key(), answer),
        )
        .unwrap();
        assert_eq!(
            sign_root(&h, &signer, allowed).unwrap_err(),
            AlphaSignError::Sign(expected)
        );
    }

    // Hybrid backend returning high-s must also be refused before bytes are returned.
    let hybrid_key = mldsa87_p384::tests::imported_key(1, 1);
    let hybrid_prefix = alpha::signing_prefix_of(
        &h,
        SignatureSuite::Mldsa87P384,
        hybrid_key.fingerprint().unwrap(),
    )
    .unwrap();
    let high_s = mldsa87_p384::tests::with_high_s(&hybrid_key.sign(&hybrid_prefix).unwrap());
    let hybrid_signer = Signer::new(
        SignatureSuite::Mldsa87P384,
        Backend::new(hybrid_key.public_key(), Ok(high_s)),
    )
    .unwrap();
    assert_eq!(
        sign_root(&h, &hybrid_signer, allowed).unwrap_err(),
        AlphaSignError::Sign(SigningError::Verification)
    );

    // Invalid header is refused before calling the backend.
    let mut bad_header = h;
    bad_header.seq = 0;
    let counting = Backend::new(key.public_key(), Err(SigningBackendError::Failed));
    let calls = counting.calls();
    let counting_signer = Signer::new(SignatureSuite::Mldsa87, counting).unwrap();
    assert_eq!(
        sign_root(&bad_header, &counting_signer, allowed).unwrap_err(),
        AlphaSignError::Encode(EncodeAlphaRootError::Header(
            granary_core::root::EncodeRootError::SeqZero
        ))
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

/// Refusal order: decode -> volume -> sequence -> trust -> suite -> signature.
#[test]
fn volume_and_sequence_are_reported_before_trust_suite_and_signature() {
    let h = header("other-vol", 1, None);
    let signer = test_signer(SignatureSuite::Mldsa87, 1);
    let other_trusted = trusted_of(&[&test_signer(SignatureSuite::Mldsa87P384, 2)]);
    let mut bytes = sign_root(&h, &signer, AllowedSignatureSuites::all()).unwrap();
    // Corrupt signature too so all downstream checks would fail.
    *bytes.last_mut().unwrap() ^= 1;

    let disallow_standard = AllowedSignatureSuites::new(&[SignatureSuite::Mldsa87P384]).unwrap();

    // Wrong volume wins over wrong seq, disallowed suite, untrusted key, and bad sig.
    assert_eq!(
        check_head(&bytes, VOL, 2, &other_trusted, disallow_standard).unwrap_err(),
        AlphaHeadError::Location(RootLocationError::VolumeMismatch {
            expected: VOL.to_owned(),
            found: "other-vol".to_owned(),
        })
    );
    // Right volume, wrong seq wins over disallowed suite, untrusted key, and bad sig.
    assert_eq!(
        check_head(&bytes, "other-vol", 2, &other_trusted, disallow_standard).unwrap_err(),
        AlphaHeadError::Location(RootLocationError::SeqMismatch {
            expected: 2,
            found: 1,
        })
    );
    // Right volume & seq, untrusted key wins over disallowed suite and bad sig.
    assert_eq!(
        check_head(&bytes, "other-vol", 1, &other_trusted, disallow_standard).unwrap_err(),
        AlphaHeadError::UntrustedPublisher(signer.fingerprint())
    );
    // Right volume, seq & trusted key, disallowed suite wins over bad sig.
    assert_eq!(
        check_head(
            &bytes,
            "other-vol",
            1,
            &trusted_of(&[&signer]),
            disallow_standard
        )
        .unwrap_err(),
        AlphaHeadError::SuiteNotAllowed(SignatureSuite::Mldsa87)
    );
    // Right volume, seq, allowed suite & trusted key -> bad sig.
    assert_eq!(
        check_head(
            &bytes,
            "other-vol",
            1,
            &trusted_of(&[&signer]),
            AllowedSignatureSuites::all()
        )
        .unwrap_err(),
        AlphaHeadError::BadSignature(signer.fingerprint())
    );
}

/// Legacy v1 bytes are refused as `LegacyFormat`; alpha bytes are still refused by v1 `check_head`.
#[test]
fn v1_and_alpha_head_checks_refuse_each_others_records() {
    let v1_key = root_check::tests::key(1);
    let v1_keys = root_check::tests::keys_of(&[&v1_key]);
    let v1_bytes = root_check::tests::first_root(&[&v1_key]);
    let alpha_signer = test_signer(SignatureSuite::Mldsa87, 1);
    let alpha_trusted = trusted_of(&[&alpha_signer]);
    let alpha_bytes = sign_root(
        &header(VOL, 1, None),
        &alpha_signer,
        AllowedSignatureSuites::all(),
    )
    .unwrap();

    // v1 bytes given to alpha check_head -> Decode(LegacyFormat).
    assert_eq!(
        check_head(
            &v1_bytes,
            VOL,
            1,
            &alpha_trusted,
            AllowedSignatureSuites::all()
        )
        .unwrap_err(),
        AlphaHeadError::Decode(DecodeAlphaRootError::LegacyFormat)
    );

    // Alpha bytes given to v1 check_head -> UnknownVersion(4).
    assert_eq!(
        root_check::check_head(&alpha_bytes, VOL, 1, &v1_keys).unwrap_err(),
        HeadError::Identity(RootIdentityError::Decode(DecodeError::UnknownVersion {
            version: 4,
        }))
    );
}

/// Comparing two alpha records classifies identical bytes (including non-records), same decision
/// with a new signature, different content (including bad signatures), and untrusted publishers.
#[test]
fn compare_signed_roots_classifies_same_signer_and_content() {
    let h = header(VOL, 1, None);
    let other_h = header("other-vol", 1, None);
    let allowed = AllowedSignatureSuites::all();

    let std_a = test_signer(SignatureSuite::Mldsa87, 1);
    let hyb_a = test_signer(SignatureSuite::Mldsa87P384, 1);
    let untrusted_a = test_signer(SignatureSuite::Mldsa87, 9);

    let trusted_a = trusted_of(&[&std_a]);
    let trusted_all = trusted_of(&[&std_a, &hyb_a]);

    let a1 = sign_root(&h, &std_a, allowed).unwrap();
    let a2 = sign_root(&h, &std_a, allowed).unwrap();
    let hyb1 = sign_root(&h, &hyb_a, allowed).unwrap();
    let hyb2 = sign_root(&h, &hyb_a, allowed).unwrap();
    let other_content = sign_root(&other_h, &std_a, allowed).unwrap();
    let u1 = sign_root(&h, &untrusted_a, allowed).unwrap();
    let u2 = sign_root(&h, &untrusted_a, allowed).unwrap();

    // Equal bytes -> Identical without decoding or checking trust/signatures, even for non-records.
    assert_eq!(
        compare_signed_roots(&a1, &a1, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::Identical
    );
    assert_eq!(
        compare_signed_roots(&u1, &u1, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::Identical
    );
    assert_eq!(
        compare_signed_roots(b"not a root", b"not a root", &trusted_a, allowed).unwrap(),
        AlphaRootComparison::Identical
    );
    assert_eq!(
        compare_signed_roots(b"", b"", &trusted_a, allowed).unwrap(),
        AlphaRootComparison::Identical
    );

    // Same prefix, different valid signature -> SameDecision (both suites).
    assert_eq!(
        compare_signed_roots(&a1, &a2, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::SameDecision
    );
    assert_eq!(
        compare_signed_roots(&hyb1, &hyb2, &trusted_all, allowed).unwrap(),
        AlphaRootComparison::SameDecision
    );

    // Different content -> DifferentContent, even when a trusted publisher's signature is bad.
    assert_eq!(
        compare_signed_roots(&a1, &other_content, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::DifferentContent
    );
    let mut bad_other_content = other_content;
    *bad_other_content.last_mut().unwrap() ^= 1;
    assert_eq!(
        compare_signed_roots(&a1, &bad_other_content, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::DifferentContent
    );
    assert_eq!(
        compare_signed_roots(&bad_other_content, &a1, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::DifferentContent
    );

    // Same prefix, publisher outside trusted set -> UntrustedPublisher(fp), never SameDecision.
    assert_eq!(
        compare_signed_roots(&u1, &u2, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::UntrustedPublisher(untrusted_a.fingerprint())
    );
}

/// Comparing equal headers signed by different signers or suites reports every combination of
/// `left_trusted` and `right_trusted`.
#[test]
fn compare_signed_roots_classifies_all_different_signer_trust_combinations() {
    let h = header(VOL, 1, None);
    let allowed = AllowedSignatureSuites::all();

    let std_a = test_signer(SignatureSuite::Mldsa87, 1);
    let std_b = test_signer(SignatureSuite::Mldsa87, 2);
    let hyb_a = test_signer(SignatureSuite::Mldsa87P384, 1);
    let untrusted_a = test_signer(SignatureSuite::Mldsa87, 9);
    let untrusted_b = test_signer(SignatureSuite::Mldsa87, 10);
    let untrusted_hyb = test_signer(SignatureSuite::Mldsa87P384, 9);

    let trusted_a = trusted_of(&[&std_a]);
    let trusted_all = trusted_of(&[&std_a, &std_b, &hyb_a]);

    let a1 = sign_root(&h, &std_a, allowed).unwrap();
    let b1 = sign_root(&h, &std_b, allowed).unwrap();
    let hyb1 = sign_root(&h, &hyb_a, allowed).unwrap();
    let u1 = sign_root(&h, &untrusted_a, allowed).unwrap();
    let u_other = sign_root(&h, &untrusted_b, allowed).unwrap();
    let u_hyb = sign_root(&h, &untrusted_hyb, allowed).unwrap();

    // (true, true): same suite and different suite.
    assert_eq!(
        compare_signed_roots(&a1, &b1, &trusted_all, allowed).unwrap(),
        AlphaRootComparison::DifferentSigner {
            left_trusted: true,
            right_trusted: true,
        }
    );
    assert_eq!(
        compare_signed_roots(&a1, &hyb1, &trusted_all, allowed).unwrap(),
        AlphaRootComparison::DifferentSigner {
            left_trusted: true,
            right_trusted: true,
        }
    );
    // (true, false) and (false, true).
    assert_eq!(
        compare_signed_roots(&a1, &b1, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::DifferentSigner {
            left_trusted: true,
            right_trusted: false,
        }
    );
    assert_eq!(
        compare_signed_roots(&b1, &a1, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::DifferentSigner {
            left_trusted: false,
            right_trusted: true,
        }
    );
    // (false, false): two different untrusted publishers with equal headers (same or different suite).
    assert_eq!(
        compare_signed_roots(&u1, &u_other, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::DifferentSigner {
            left_trusted: false,
            right_trusted: false,
        }
    );
    assert_eq!(
        compare_signed_roots(&u1, &u_hyb, &trusted_a, allowed).unwrap(),
        AlphaRootComparison::DifferentSigner {
            left_trusted: false,
            right_trusted: false,
        }
    );
}

/// Comparing two alpha records refuses bad signatures, tampered keys, disallowed suites,
/// legacy v1 records, and malformed bytes.
#[test]
fn compare_signed_roots_refuses_bad_signatures_disallowed_suites_and_malformed() {
    let h = header(VOL, 1, None);
    let allowed = AllowedSignatureSuites::all();

    let std_a = test_signer(SignatureSuite::Mldsa87, 1);
    let std_b = test_signer(SignatureSuite::Mldsa87, 2);
    let hyb_a = test_signer(SignatureSuite::Mldsa87P384, 1);
    let untrusted_signer = test_signer(SignatureSuite::Mldsa87, 9);

    let trusted_a = trusted_of(&[&std_a]);
    let trusted_all = trusted_of(&[&std_a, &std_b, &hyb_a]);

    let a1 = sign_root(&h, &std_a, allowed).unwrap();
    let a2 = sign_root(&h, &std_a, allowed).unwrap();
    let b1 = sign_root(&h, &std_b, allowed).unwrap();
    let hyb1 = sign_root(&h, &hyb_a, allowed).unwrap();
    let hyb2 = sign_root(&h, &hyb_a, allowed).unwrap();
    let u1 = sign_root(&h, &untrusted_signer, allowed).unwrap();

    // One side bad signature or tampered inline key (same prefix, left or right) -> Err(BadSignature).
    let mut bad_sig = a2.clone();
    *bad_sig.last_mut().unwrap() ^= 1;
    assert_eq!(
        compare_signed_roots(&a1, &bad_sig, &trusted_a, allowed).unwrap_err(),
        AlphaHeadError::BadSignature(std_a.fingerprint())
    );
    assert_eq!(
        compare_signed_roots(&bad_sig, &a1, &trusted_a, allowed).unwrap_err(),
        AlphaHeadError::BadSignature(std_a.fingerprint())
    );
    let mut bad_key = a2.clone();
    let prefix_len = alpha::decode_root(&a2).unwrap().signed_prefix.len();
    bad_key[prefix_len] ^= 1;
    assert_eq!(
        compare_signed_roots(&a1, &bad_key, &trusted_a, allowed).unwrap_err(),
        AlphaHeadError::BadSignature(std_a.fingerprint())
    );

    // Hybrid suite corrupted half -> BadSignature naming the hybrid publisher.
    let mut bad_hyb = hyb2;
    *bad_hyb.last_mut().unwrap() ^= 1;
    assert_eq!(
        compare_signed_roots(&hyb1, &bad_hyb, &trusted_all, allowed).unwrap_err(),
        AlphaHeadError::BadSignature(hyb_a.fingerprint())
    );

    // Same header, different signer, trusted side has bad signature -> Err(BadSignature),
    // never misreported as DifferentSigner.
    let mut bad_other = b1;
    *bad_other.last_mut().unwrap() ^= 1;
    assert_eq!(
        compare_signed_roots(&a1, &bad_other, &trusted_all, allowed).unwrap_err(),
        AlphaHeadError::BadSignature(std_b.fingerprint())
    );
    assert_eq!(
        compare_signed_roots(&bad_sig, &u1, &trusted_a, allowed).unwrap_err(),
        AlphaHeadError::BadSignature(std_a.fingerprint())
    );

    // Disallowed suite for matching headers wins over trusted bad signature.
    assert_eq!(
        compare_signed_roots(
            &bad_sig,
            &a1,
            &trusted_a,
            AllowedSignatureSuites::new(&[SignatureSuite::Mldsa87P384]).unwrap()
        )
        .unwrap_err(),
        AlphaHeadError::SuiteNotAllowed(SignatureSuite::Mldsa87)
    );

    // Legacy v1 or malformed bytes on either side when bytes differ -> Decode(LegacyFormat) / Decode.
    let v1_key = root_check::tests::key(1);
    let v1_bytes = root_check::tests::first_root(&[&v1_key]);
    assert_eq!(
        compare_signed_roots(&a1, &v1_bytes, &trusted_a, allowed).unwrap_err(),
        AlphaHeadError::Decode(DecodeAlphaRootError::LegacyFormat)
    );
    assert!(matches!(
        compare_signed_roots(&a1, b"not a root", &trusted_a, allowed),
        Err(AlphaHeadError::Decode(DecodeAlphaRootError::Decode(_)))
    ));
}

/// Same header with an untrusted left signer still verifies a trusted right signer.
#[test]
fn compare_signed_roots_checks_trusted_right_when_left_is_untrusted() {
    let h = header(VOL, 1, None);
    let allowed = AllowedSignatureSuites::all();

    for &suite in SignatureSuite::ALL {
        let trusted_signer = test_signer(suite, 1);
        let untrusted_signer = test_signer(suite, 9);
        let trusted = trusted_of(&[&trusted_signer]);

        let untrusted_left = sign_root(&h, &untrusted_signer, allowed).unwrap();
        let trusted_right = sign_root(&h, &trusted_signer, allowed).unwrap();
        assert_eq!(
            compare_signed_roots(&untrusted_left, &trusted_right, &trusted, allowed).unwrap(),
            AlphaRootComparison::DifferentSigner {
                left_trusted: false,
                right_trusted: true,
            }
        );

        let mut bad_right = trusted_right;
        *bad_right.last_mut().unwrap() ^= 1;
        assert_eq!(
            compare_signed_roots(&untrusted_left, &bad_right, &trusted, allowed).unwrap_err(),
            AlphaHeadError::BadSignature(trusted_signer.fingerprint())
        );
    }
}

/// Error messages are lowercase, have no trailing period, print fingerprints without raw key
/// bytes, and expose wrapped sources.
#[test]
fn error_messages_and_sources_follow_contract_without_printing_key_bytes() {
    let signer = test_signer(SignatureSuite::Mldsa87, 1);
    let fp = signer.fingerprint();
    let fp_text = fp.to_string();
    let pub_key_hex_prefix = encoding::hex(&signer.public_key()[..32]);

    let decode_err = AlphaHeadError::Decode(DecodeAlphaRootError::Decode(DecodeError::Truncated));
    assert_eq!(
        decode_err.to_string(),
        "alpha root does not decode: truncated object"
    );
    let decode_source = decode_err
        .source()
        .expect("Decode variant exposes DecodeAlphaRootError");
    assert_eq!(
        decode_source.downcast_ref::<DecodeAlphaRootError>(),
        Some(&DecodeAlphaRootError::Decode(DecodeError::Truncated))
    );
    assert_eq!(
        decode_source
            .source()
            .and_then(|source| source.downcast_ref::<DecodeError>()),
        Some(&DecodeError::Truncated)
    );

    let legacy_err = AlphaHeadError::Decode(DecodeAlphaRootError::LegacyFormat);
    assert_eq!(legacy_err.to_string(), "legacy v1 root format");
    assert_eq!(
        legacy_err
            .source()
            .and_then(|source| source.downcast_ref::<DecodeAlphaRootError>()),
        Some(&DecodeAlphaRootError::LegacyFormat)
    );

    let vol_err = AlphaHeadError::Location(RootLocationError::VolumeMismatch {
        expected: "vol-a".to_owned(),
        found: "vol-b".to_owned(),
    });
    assert_eq!(
        vol_err
            .source()
            .and_then(|s| s.downcast_ref::<RootLocationError>()),
        Some(&RootLocationError::VolumeMismatch {
            expected: "vol-a".to_owned(),
            found: "vol-b".to_owned(),
        })
    );

    let seq_err = AlphaHeadError::Location(RootLocationError::SeqMismatch {
        expected: 2,
        found: 1,
    });
    assert_eq!(
        seq_err
            .source()
            .and_then(|s| s.downcast_ref::<RootLocationError>()),
        Some(&RootLocationError::SeqMismatch {
            expected: 2,
            found: 1,
        })
    );

    let untrusted_err = AlphaHeadError::UntrustedPublisher(fp);
    assert!(untrusted_err.to_string().contains(&fp_text));
    assert!(!untrusted_err.to_string().contains(&pub_key_hex_prefix));
    assert!(untrusted_err.source().is_none());

    let bad_sig_err = AlphaHeadError::BadSignature(fp);
    assert!(bad_sig_err.to_string().contains(&fp_text));
    assert!(!bad_sig_err.to_string().contains(&pub_key_hex_prefix));
    assert!(bad_sig_err.source().is_none());

    let suite_err = AlphaHeadError::SuiteNotAllowed(SignatureSuite::Mldsa87);
    assert!(suite_err.source().is_none());

    for error in [
        decode_err,
        legacy_err,
        vol_err,
        seq_err,
        suite_err,
        untrusted_err,
        bad_sig_err,
    ] {
        let msg = error.to_string();
        assert!(!msg.is_empty());
        assert!(!msg.ends_with('.'), "{msg:?}");
        assert!(
            !msg.chars().next().unwrap().is_uppercase(),
            "leading uppercase in {msg:?}"
        );
        let _: &dyn std::error::Error = &error;
    }

    let sign_errors = [
        AlphaSignError::SuiteNotAllowed(SignatureSuite::Mldsa87P384),
        AlphaSignError::Encode(EncodeAlphaRootError::AlgorithmMismatch),
        AlphaSignError::Sign(SigningError::Verification),
    ];
    for error in sign_errors {
        let msg = error.to_string();
        assert!(!msg.is_empty());
        assert!(!msg.ends_with('.'), "{msg:?}");
        assert!(
            !msg.chars().next().unwrap().is_uppercase(),
            "leading uppercase in {msg:?}"
        );
        let _: &dyn std::error::Error = &error;
    }
}
