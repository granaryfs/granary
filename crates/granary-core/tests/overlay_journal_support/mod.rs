// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Raw frame assembly shared by the overlay journal vector targets.

use granary_core::overlay_journal::JournalHeader;

/// Builds one overlay journal frame from its raw fields, with a check that
/// is valid for `h` whatever `kind`, `seq` and `payload` say.
///
/// The frame is `len`, `kind`, `seq`, `payload` and the check, where `len`
/// counts the 41 fixed bytes plus the payload. The check is derived here
/// from the header check and the covered bytes, not through the library's
/// record encoder, so an otherwise well-framed refusal row can carry a kind,
/// seq or payload that the encoder would refuse and exercise the decoder's
/// kind, sequence or payload checks.
///
/// # Panics
/// When the frame length does not fit in a `u32`.
pub(crate) fn build_raw_journal_frame(
    h: &JournalHeader,
    kind: u8,
    seq: u64,
    payload: &[u8],
) -> Vec<u8> {
    let len = u32::try_from(41 + payload.len())
        .unwrap_or_else(|error| panic!("fixture frame length: {error}"));
    let mut covered = h.check().to_vec();
    covered.extend_from_slice(&len.to_be_bytes());
    covered.push(kind);
    covered.extend_from_slice(&seq.to_be_bytes());
    covered.extend_from_slice(payload);
    let check = blake3::derive_key("granary overlay journal record v1", &covered);
    let mut frame = covered
        .get(32..)
        .unwrap_or_else(|| panic!("fixture frame header"))
        .to_vec();
    frame.extend_from_slice(&check);
    frame
}
