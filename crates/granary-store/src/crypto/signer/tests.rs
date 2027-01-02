// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::crypto::{mldsa87, tests::signed_bytes};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub(in crate::crypto) struct Backend {
    public: Vec<u8>,
    answer: Result<Vec<u8>, SigningBackendError>,
    calls: Arc<AtomicUsize>,
}

impl Backend {
    /// Returns a fixed provider answer and counts each signing call.
    pub(in crate::crypto) fn new(
        public: &[u8],
        answer: Result<Vec<u8>, SigningBackendError>,
    ) -> Self {
        Self {
            public: public.to_vec(),
            answer,
            calls: Arc::default(),
        }
    }

    /// Clones the shared call counter for this backend.
    pub(in crate::crypto) fn calls(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.calls)
    }
}

impl SigningBackend for Backend {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Records the call and returns the configured answer.
    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SigningBackendError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.answer.clone()
    }
}

#[test]
fn rejects_each_untrusted_backend_answer() {
    let key = mldsa87::SigningKey::from_seed(&[1; 32]).unwrap();
    let message = signed_bytes(b"complete input", key.fingerprint().unwrap());
    let other = mldsa87::SigningKey::from_seed(&[2; 32]).unwrap();
    for (answer, expected) in [
        (Ok(vec![0]), SigningError::Length),
        (
            Ok(other.sign_raw(&message).unwrap().to_vec()),
            SigningError::Verification,
        ),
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
        assert_eq!(signer.sign(&message), Err(expected));
    }
}

#[test]
fn provider_error_texts_are_reported_through_signing_error() {
    for (error, expected) in [
        (SigningError::Backend, "signing provider failed"),
        (
            SigningError::Refused,
            "signing provider refused the operation",
        ),
        (
            SigningError::Unavailable,
            "signing provider is temporarily unavailable",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn verifies_backend_signature_over_exact_input() {
    let key = mldsa87::SigningKey::from_seed(&[1; 32]).unwrap();
    let pin = key.fingerprint().unwrap();
    let message = signed_bytes(b"complete input", pin);
    let answer = key.sign(&message).unwrap().to_vec();
    let signer = Signer::new(
        SignatureSuite::Mldsa87,
        Backend::new(key.public_key(), Ok(answer.clone())),
    )
    .unwrap();
    assert_eq!(signer.sign(&message).unwrap(), answer);
    assert_eq!(
        signer.sign(&signed_bytes(b"other content", pin)),
        Err(SigningError::Verification)
    );
    assert_eq!(signer.sign(b"no selector"), Err(SigningError::Selector));
}

struct BadPoint;
impl SigningBackend for BadPoint {
    fn public_key(&self) -> &[u8] {
        &[0; mldsa87_p384::PUBLIC_KEY_LEN]
    }

    /// Fails the test if the signer calls a backend with a malformed key.
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SigningBackendError> {
        panic!("a malformed key cannot sign")
    }
}

#[test]
fn invalid_public_keys_refuse_at_construction() {
    let key = mldsa87::SigningKey::from_seed(&[1; 32]).unwrap();
    assert_eq!(
        Signer::new(
            SignatureSuite::Mldsa87P384,
            Backend::new(key.public_key(), Err(SigningBackendError::Failed))
        )
        .unwrap_err(),
        SigningError::PublicKey
    );

    assert_eq!(
        Signer::new(SignatureSuite::Mldsa87P384, BadPoint).unwrap_err(),
        SigningError::PublicKey
    );
}

#[test]
fn wrong_selectors_never_call_the_backend() {
    let key = mldsa87::SigningKey::from_seed(&[1; 32]).unwrap();
    let pin = key.fingerprint().unwrap();
    let wrong_algorithm =
        KeyFingerprint::from_parts(SignatureAlgorithm::Mldsa87P384, *pin.digest()).unwrap();
    let wrong_pin = KeyFingerprint::from_parts(pin.algorithm(), [2; 32]).unwrap();
    let backend = Backend::new(key.public_key(), Err(SigningBackendError::Failed));
    let calls = Arc::clone(&backend.calls);
    let signer = Signer::new(SignatureSuite::Mldsa87, backend).unwrap();
    assert_eq!(
        format!("{signer:?}"),
        format!("Signer {{ suite: Mldsa87, fingerprint: {pin:?}, .. }}")
    );
    for selector in [wrong_algorithm, wrong_pin] {
        assert_eq!(
            signer.sign(&signed_bytes(b"complete input", selector)),
            Err(SigningError::Selector)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
    assert_eq!(
        signer.sign(&signed_bytes(b"complete input", pin)),
        Err(SigningError::Backend)
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn rejects_hybrid_answers_with_one_wrong_half_or_high_s() {
    let key = mldsa87_p384::SigningKey::generate().unwrap();
    let other = mldsa87_p384::SigningKey::generate().unwrap();
    let message = signed_bytes(b"complete input", key.fingerprint().unwrap());
    let good = key.sign(&message).unwrap();
    let wrong = other.sign_raw(&message).unwrap();
    let (ml, ec) = good.split_at(mldsa87::SIG_LEN);
    let (other_ml, other_ec) = wrong.split_at(mldsa87::SIG_LEN);
    for answer in [
        [other_ml, ec].concat(),
        [ml, other_ec].concat(),
        mldsa87_p384::tests::with_high_s(&good),
    ] {
        let signer = Signer::new(
            SignatureSuite::Mldsa87P384,
            Backend::new(key.public_key(), Ok(answer)),
        )
        .unwrap();
        assert_eq!(signer.sign(&message), Err(SigningError::Verification));
    }
    let signer = Signer::new(
        SignatureSuite::Mldsa87P384,
        Backend::new(key.public_key(), Ok(good.to_vec())),
    )
    .unwrap();
    assert_eq!(signer.sign(&message).unwrap(), good);
}
