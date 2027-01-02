// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Registration and readback bodies whose prepared roots are alpha roots.
//!
//! The bodies keep the layout, version and bounds of the parent module. Only
//! the prepared root differs: [`root::alpha::decode_root`] checks it and
//! returns the bytes the publisher signed. Clients and servers call the parent
//! module's functions, which read root v1.

use super::{
    Error, INSTANCE_LEN, PreparedRoot, Readback, ReadbackRow, Registration, WRITER_LEN,
    decode_readback_in, decode_register_in, encode_readback_in, encode_register_in,
};
use crate::root::alpha::{DecodeAlphaRootError, DecodedAlphaRoot};
use crate::root::{self, VolumeName};

impl<'a> PreparedRoot<'a> for DecodedAlphaRoot<'a> {
    fn decode(root: &'a [u8]) -> Result<Self, Error> {
        root::alpha::decode_root(root).map_err(|error| match error {
            DecodeAlphaRootError::LegacyFormat => Error::RootLegacyFormat,
            DecodeAlphaRootError::Decode(error) => Error::RootInvalid(error),
        })
    }

    fn volume(&self) -> &VolumeName {
        &self.doc.header.volume
    }
}

/// Decodes a registration. The prepared root must be a strictly valid alpha
/// root naming `volume`, and `verify` must accept it.
///
/// `verify` authenticates the evidence: it is handed the decoded root with the
/// signed prefix of the received bytes.
///
/// # Errors
/// Refuses what [`super::decode_register`] refuses, in the same order, with an
/// alpha root in place of a root v1. A root v1 is [`Error::RootLegacyFormat`].
pub fn decode_register<'a>(
    bytes: &'a [u8],
    volume: &VolumeName,
    verify: impl FnMut(&DecodedAlphaRoot<'a>) -> bool,
) -> Result<Registration<'a>, Error> {
    decode_register_in(bytes, volume, verify)
}

/// Encodes a registration. The root must be a strictly valid alpha root.
///
/// # Errors
/// Refuses what [`super::encode_register`] refuses, with an alpha root in place
/// of a root v1. A root v1 is [`Error::RootLegacyFormat`]. Does not check the
/// volume or signature.
pub fn encode_register(
    writer: &[u8; WRITER_LEN],
    epoch: u64,
    instance: &[u8; INSTANCE_LEN],
    generation: u64,
    root: &[u8],
) -> Result<Vec<u8>, Error> {
    encode_register_in::<DecodedAlphaRoot<'_>>(writer, epoch, instance, generation, root)
}

/// Decodes a readback for `volume`. Every row's root must be a strictly valid
/// alpha root naming `volume`, and `verify` must accept every one.
///
/// The body is accepted whole or not at all, and `verify` is called only after
/// all of it has been checked.
///
/// # Errors
/// Refuses what [`super::decode_readback`] refuses, in the same order, with an
/// alpha root in place of a root v1. A root v1 is [`Error::RootLegacyFormat`].
pub fn decode_readback<'a>(
    bytes: &'a [u8],
    volume: &VolumeName,
    verify: impl FnMut(&DecodedAlphaRoot<'a>) -> bool,
) -> Result<Readback<'a>, Error> {
    decode_readback_in(bytes, volume, verify)
}

/// Encodes a readback from rows already ascending by writer. Each root must be
/// a strictly valid alpha root.
///
/// # Errors
/// Refuses what [`super::encode_readback`] refuses, with an alpha root in place
/// of a root v1. A root v1 is [`Error::RootLegacyFormat`]. Does not check the
/// volume or signature.
pub fn encode_readback(cursor: u64, rows: &[ReadbackRow<'_>]) -> Result<Vec<u8>, Error> {
    encode_readback_in::<DecodedAlphaRoot<'_>>(cursor, rows)
}
