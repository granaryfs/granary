// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A row's root together with the result of its signature check.

use granary_core::intent::{self as wire, Registration};
use granary_core::root::VolumeName;
use granary_store::crypto::{HeadError, TrustedKeys, check_signatures};
use std::sync::Arc;

/// The bytes of a row's root, empty in a released row, and whether a trusted
/// key signed them.
///
/// Only [`Self::decode_registration`] makes one with bytes, so every root carries
/// the result of its own check. A volume's trusted keys do not change while
/// the server runs, so the result holds for as long as the value lives. It is
/// not stored: each load checks again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredRoot {
    bytes: Arc<[u8]>,
    verified: bool,
}

impl StoredRoot {
    /// The empty root of a released row, which needs no signature.
    pub(crate) fn released() -> Self {
        Self {
            bytes: Arc::from([]),
            verified: true,
        }
    }

    /// Decode a registration for `volume` and check its root's signatures
    /// under `keys`. A root without a signature by a trusted key comes back
    /// unverified, and so does every root if `keys` is `None`.
    ///
    /// # Errors
    /// Any refusal of [`wire::decode_register`], and a signature by a trusted
    /// key that does not verify.
    pub(crate) fn decode_registration<'a>(
        bytes: &'a [u8],
        volume: &VolumeName,
        keys: Option<&TrustedKeys>,
    ) -> Result<(Registration<'a>, Self), wire::Error> {
        let mut verified = false;
        let registration = wire::decode_register(bytes, volume, |doc, signed| {
            match keys.map(|keys| check_signatures(doc, signed, keys)) {
                Some(Ok(())) => {
                    verified = true;
                    true
                }
                None | Some(Err(HeadError::NoTrustedSlot)) => true,
                Some(Err(_)) => false,
            }
        })?;
        let root = Self {
            bytes: Arc::from(registration.root),
            verified,
        };
        Ok((registration, root))
    }

    /// Whether these are bytes that no trusted key is known to have signed.
    pub(crate) fn is_unverified(&self) -> bool {
        !self.verified
    }

    /// The root's bytes, whether verified or not.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether this is the empty root of a released row.
    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Clone the shared handle of the root's bytes.
    pub(crate) fn clone_bytes(&self) -> Arc<[u8]> {
        Arc::clone(&self.bytes)
    }

    /// `bytes` marked as verified without a check, to build a state by hand.
    #[cfg(test)]
    pub(crate) fn assume_verified(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Arc::from(bytes),
            verified: true,
        }
    }
}
