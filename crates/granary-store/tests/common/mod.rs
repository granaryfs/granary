// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use granary_core::binfmt::{PackedFrame, encode_bin};
use granary_core::hash::GrainId;
use granary_store::codec::GrainCodec;

pub(crate) fn codec() -> GrainCodec {
    GrainCodec::new().unwrap_or_else(|e| panic!("{e}"))
}

/// A bin a conforming packer emits: every frame addressed by the id its
/// own bytes hash to.
pub(crate) fn honest_bin(grains: &[Vec<u8>]) -> Vec<u8> {
    let mut codec = codec();
    let frames: Vec<PackedFrame> = grains
        .iter()
        .map(|grain| PackedFrame {
            id: GrainId::of(grain),
            frame: codec
                .compress_grain(grain)
                .unwrap_or_else(|e| panic!("{e}")),
        })
        .collect();
    encode_bin(&frames).unwrap_or_else(|e| panic!("{e}"))
}
