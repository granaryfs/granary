// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures for storage, grain frames and signed roots.

/// The numbered scratch probe boundary for cross-crate tests.
#[cfg(feature = "test-numbered-checks")]
pub mod numbered {
    pub use crate::backend::conditions::testkit::{NumberedClient, check_numbered};
}

#[cfg(feature = "crypto")]
use granary_core::root::{self, RootDoc, RootSig};
#[cfg(feature = "codec")]
use granary_core::{binfmt::PackedFrame, hash::GrainId};

#[cfg(feature = "codec")]
use crate::codec::GrainCodec;
#[cfg(feature = "crypto")]
use crate::crypto::SigningKey;

#[cfg(feature = "crypto")]
mod root_signatures;
#[cfg(feature = "crypto")]
pub use root_signatures::resign_cosigned_root;

/// Hash and compress a grain for a test bin.
///
/// # Panics
/// Panics if the codec cannot encode the fixture grain.
#[cfg(feature = "codec")]
#[must_use]
pub fn pack_grain(bytes: &[u8]) -> PackedFrame {
    PackedFrame {
        id: GrainId::of(bytes),
        frame: GrainCodec::new()
            .and_then(|mut codec| codec.compress_grain(bytes))
            .unwrap_or_else(|error| panic!("fixture grain: {error}")),
    }
}

/// Replace any existing root signatures with one from the fixture key and
/// encode the root.
///
/// # Panics
/// Panics if the root cannot be encoded.
#[cfg(feature = "crypto")]
#[must_use]
pub fn sign_root(mut doc: RootDoc, key: &SigningKey) -> Vec<u8> {
    let prefix = root::signing_prefix_of(&doc)
        .unwrap_or_else(|error| panic!("fixture root prefix: {error}"));
    doc.sigs = vec![RootSig {
        key_id: key.key_id(),
        sig: key.sign(&prefix),
    }];
    root::encode_root(&doc).unwrap_or_else(|error| panic!("fixture root: {error}"))
}

/// The second publisher in fixtures that compare co-signed envelopes.
///
/// # Panics
/// Panics if the backend cannot derive the fixture key.
#[cfg(feature = "crypto")]
#[must_use]
pub fn cosigner() -> SigningKey {
    SigningKey::from_seed(&[41; 32]).unwrap_or_else(|error| panic!("fixture cosigner: {error}"))
}

/// Appends a signer to an encoded fixture root while keeping its original slots.
///
/// # Panics
/// Panics if the fixture root cannot be decoded, signed, or encoded.
#[cfg(feature = "crypto")]
#[must_use]
pub fn cosign_root(bytes: &[u8], signer: &SigningKey) -> Vec<u8> {
    let mut doc = root::decode_root(bytes).unwrap_or_else(|error| panic!("fixture root: {error}"));
    let prefix =
        root::signed_prefix(bytes).unwrap_or_else(|error| panic!("fixture prefix: {error}"));
    doc.sigs.push(RootSig {
        key_id: signer.key_id(),
        sig: signer.sign(prefix),
    });
    root::encode_root(&doc).unwrap_or_else(|error| panic!("fixture root: {error}"))
}

#[cfg(all(test, feature = "crypto"))]
mod tests;
