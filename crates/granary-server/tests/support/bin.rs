// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use granary_core::binfmt::{PackedFrame, encode_bin};
use granary_core::hash::GrainId;
use granary_store::codec::GrainCodec;

/// The bin that a conforming packer makes of `grains`: each frame is
/// compressed by the shipped codec and addressed by the ID of its own grain.
#[track_caller]
pub(crate) fn honest_bin<G: AsRef<[u8]>>(grains: &[G]) -> Vec<u8> {
    let mut codec = match GrainCodec::new() {
        Ok(codec) => codec,
        Err(e) => panic!("grain codec: {e}"),
    };
    let mut frames = Vec::with_capacity(grains.len());
    for grain in grains.iter().map(AsRef::as_ref) {
        let frame = match codec.compress_grain(grain) {
            Ok(frame) => frame,
            Err(e) => panic!("compressing a grain of {} bytes: {e}", grain.len()),
        };
        let id = GrainId::of(grain);
        frames.push(PackedFrame { id, frame });
    }
    match encode_bin(&frames) {
        Ok(bin) => bin,
        Err(e) => panic!("encoding bin: {e}"),
    }
}
