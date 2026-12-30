// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Generate exact-size, valid bins for the memory measurement driver.

use std::{error::Error, fs, path::PathBuf};

use granary_core::{
    binfmt::{
        BIN_FIXED_HEADER_LEN, BIN_INDEX_ENTRY_LEN, BIN_TARGET_BYTES, PackedFrame, encode_bin,
    },
    hash::GrainId,
    rng::{Rng as _, SeededRng},
    thresh::MAX_GRAIN,
};
use granary_store::codec::GrainCodec;

/// Pack distinct, seeded grains using the publisher's frame and bin encoders.
fn fixture_bin(
    codec: &mut GrainCodec,
    seed: u64,
    target: usize,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut random = SeededRng::new(seed);
    let mut frames = Vec::new();
    let mut grain = Vec::with_capacity(MAX_GRAIN);
    let mut remaining = target - BIN_FIXED_HEADER_LEN;
    while remaining > BIN_INDEX_ENTRY_LEN {
        grain.clear();
        grain.extend(
            (0..MAX_GRAIN / size_of::<u64>()).flat_map(|_| random.next_u64().to_le_bytes()),
        );
        let frame_bytes = remaining - BIN_INDEX_ENTRY_LEN;
        let mut len = MAX_GRAIN;
        // As the last grain shrinks, zstd can use fewer blocks and less framing.
        // Use the actual encoded length for each correction and bound the retry.
        let mut attempts = 0;
        let frame = loop {
            let bytes = grain
                .get(..len)
                .ok_or("fixture grain length is out of range")?;
            let frame = codec.compress_grain(bytes)?;
            if frame.len() == frame_bytes || (len == MAX_GRAIN && frame.len() < frame_bytes) {
                break PackedFrame {
                    id: GrainId::of(bytes),
                    frame,
                };
            }
            attempts += 1;
            if attempts == 4 {
                return Err("could not encode an exact-size fixture bin".into());
            }
            len = (len + frame_bytes)
                .checked_sub(frame.len())
                .ok_or("fixture grain correction is out of range")?;
        };
        remaining -= frame.frame.len() + BIN_INDEX_ENTRY_LEN;
        frames.push(frame);
    }
    let bin = encode_bin(&frames)?;
    if bin.len() != target {
        return Err("encoded fixture bin does not have the requested length".into());
    }
    Ok(bin)
}

/// Write one file per distinct bin and list the file names for the driver.
fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let work = PathBuf::from(args.next().ok_or("missing private fixture directory")?);
    let count: u64 = args
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or("missing fixture bin count")?
        .parse()?;
    let target = match args.next() {
        None => BIN_TARGET_BYTES,
        Some(profile) if profile == "upload-growth" => BIN_TARGET_BYTES + 65_536,
        Some(profile) if profile == "large-answer" => 78_479_383,
        Some(_) => {
            return Err("expected upload-growth or large-answer as the fixture profile".into());
        }
    };
    if !(1..=10).contains(&count) || args.next().is_some() {
        return Err(
            "expected a private fixture directory and a bin count from 1 through 10".into(),
        );
    }
    let target = usize::try_from(target)?;
    let mut codec = GrainCodec::new()?;
    for seed in 0..count {
        let bin = fixture_bin(&mut codec, seed, target)?;
        let digest = GrainId::of(&bin).digest_hex();
        fs::write(work.join(&digest), bin)?;
        println!("{digest}");
    }
    Ok(())
}
