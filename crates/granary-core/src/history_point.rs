// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The last recorded version whose history a client has checked down to version 1.
//! Pure bytes-to-value and value-to-bytes: no I/O.
//!
//! Big-endian, always [`POINT_LEN`] (112) bytes:
//!
//! ```text
//! format    8    "GRNHIST1"; the last byte is the version of this layout
//! binding   32   the volume, server, credential context and trusted keys
//! seq       u64  the version, never 0
//! root      32   BLAKE3 digest of the version's root
//! check     32   BLAKE3 derive-key "granary history point v1"
//!                over every byte before it
//! ```
//!
//! The check finds damage. It is no proof of origin: whoever can write the
//! file can also compute it.

use crate::hash::{GrainId, HashAlgorithm};
use crate::retained_submission::{self, Scope};
use crate::root::VolumeName;
use std::num::NonZeroU64;

/// The length of an encoded point.
pub const POINT_LEN: usize = 112;
/// Everything before the check.
pub(crate) const BODY_LEN: usize = 80;
const FORMAT: [u8; 8] = *b"GRNHIST1";
pub(crate) const CHECK_CONTEXT: &str = "granary history point v1";
const BINDING_CONTEXT: &str = "granary history point binding v1";

const _: () = assert!(FORMAT.len() + 32 + 8 + 32 == BODY_LEN && BODY_LEN + 32 == POINT_LEN);

/// A version and the root it was served with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryPoint {
    pub seq: NonZeroU64,
    pub root: GrainId,
}

/// Names the volume, server, credential context and trusted keys of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryBinding(pub(crate) [u8; 32]);

impl HistoryBinding {
    /// Derives the binding. The order of `publics` does not matter.
    ///
    /// # Errors
    /// [`Scope::digest`] refuses the scope.
    pub fn new(
        scope: &Scope,
        volume: &VolumeName,
        publics: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<Self, retained_submission::Error> {
        let digest = scope.digest()?;
        let mut publics: Vec<_> = publics.into_iter().collect();
        publics.sort_unstable();
        let mut hasher = blake3::Hasher::new_derive_key(BINDING_CONTEXT);
        for field in [digest.as_bytes(), volume.as_str().as_bytes()]
            .into_iter()
            .chain(publics.iter().map(<[u8; 32]>::as_slice))
        {
            hasher.update(&(field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        Ok(Self(*hasher.finalize().as_bytes()))
    }

    /// The binding as 64 lowercase hexadecimal digits.
    #[must_use]
    pub fn to_hex(self) -> String {
        crate::encoding::hex(&self.0)
    }
}

/// Encodes a point for `binding`.
#[must_use]
pub fn encode_point(binding: HistoryBinding, point: HistoryPoint) -> Vec<u8> {
    // The format version fixes the algorithm. A second one needs a new version.
    let HashAlgorithm::Blake3 = point.root.algorithm();
    let mut out = Vec::with_capacity(POINT_LEN);
    out.extend_from_slice(&FORMAT);
    out.extend_from_slice(&binding.0);
    out.extend_from_slice(&point.seq.get().to_be_bytes());
    out.extend_from_slice(point.root.digest());
    let check = blake3::derive_key(CHECK_CONTEXT, &out);
    out.extend_from_slice(&check);
    out
}

/// Decodes a point written for `binding`. Returns `None` for any other
/// length, format or binding, for version 0 and for a check that fails.
#[must_use]
pub fn decode_point(binding: HistoryBinding, bytes: &[u8]) -> Option<HistoryPoint> {
    let (body, check) = bytes.split_at_checked(BODY_LEN)?;
    if check != blake3::derive_key(CHECK_CONTEXT, body) {
        return None;
    }
    let rest = body.strip_prefix(&FORMAT)?.strip_prefix(&binding.0)?;
    let (seq, digest) = rest.split_first_chunk()?;
    Some(HistoryPoint {
        seq: NonZeroU64::new(u64::from_be_bytes(*seq))?,
        root: GrainId::from_parts(HashAlgorithm::Blake3, digest.try_into().ok()?),
    })
}

#[cfg(test)]
mod tests;
