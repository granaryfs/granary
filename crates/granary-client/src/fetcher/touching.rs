// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Opt-in grouping for two already demanded grains in a serial mount read.

use granary_core::binfmt::decode_frame_header;

use super::{
    Cache, CacheObservation, DIGEST_LEN, Duration, FETCH_INFLIGHT_BYTES, FETCH_WINDOW,
    FRAME_COMP_MAX, Fetcher, GRAIN_UNPACKED_MAX, GrainCodec, GrainId, RootStoreError, WINDOW_FLOOR,
    Want, delay_step, verify_bin_range_frame,
};
use granary_core::binstore::BinStore;

const MAX_PAIR_BYTES: u32 = 512 * 1024;

#[derive(Clone, Copy)]
struct Frame {
    id: GrainId,
    offset: u64,
    compressed: u32,
    unpacked: u32,
}

pub(crate) struct TouchingPair {
    digest: [u8; DIGEST_LEN],
    start: u64,
    length: u32,
    frames: [Frame; 2],
}

impl TouchingPair {
    pub(crate) fn new(first: &Want, second: &Want) -> Option<Self> {
        let (first_bin, first) = Frame::from_want(first)?;
        let (second_bin, second) = Frame::from_want(second)?;
        let start = first.offset.min(second.offset);
        let length = first.compressed.checked_add(second.compressed)?;
        let (lower, upper) = if first.offset == start {
            (first, second)
        } else {
            (second, first)
        };
        let charge = u64::from(first.unpacked) + u64::from(second.unpacked) + u64::from(length);
        if first_bin != second_bin
            || first.id == second.id
            || length > MAX_PAIR_BYTES
            || charge > FETCH_INFLIGHT_BYTES
            || lower.offset.checked_add(u64::from(lower.compressed))? != upper.offset
        {
            return None;
        }
        start.checked_add(u64::from(length))?;
        Some(Self {
            digest: *first_bin,
            start,
            length,
            frames: [first, second],
        })
    }

    pub(crate) fn deadline_budget(&self) -> Duration {
        let [first, _] = self.frames;
        crate::http_store::seam_deadline(u64::from(first.compressed))
    }

    fn verify(&self, body: &[u8], codec: &mut GrainCodec) -> Option<[Vec<u8>; 2]> {
        if body.len() != self.length as usize {
            return None;
        }
        let [first, second] = self.frames;
        let verify = |frame: Frame, codec: &mut GrainCodec| {
            let start = usize::try_from(frame.offset - self.start).ok()?;
            let bytes = body.get(start..start.checked_add(frame.compressed as usize)?)?;
            // The header controls the decoder's initial allocation. Check it
            // against the reserved amount before the per-frame verifier runs.
            if decode_frame_header(bytes).ok()?.unpacked_len != frame.unpacked {
                return None;
            }
            verify_bin_range_frame(frame.id, frame.compressed, frame.unpacked, bytes, codec).ok()
        };
        Some([verify(first, codec)?, verify(second, codec)?])
    }
}

impl Frame {
    fn from_want(want: &Want) -> Option<(&[u8; DIGEST_LEN], Self)> {
        let Want::BinRange {
            id,
            digest,
            offset,
            comp_len,
            unpacked_len,
        } = want
        else {
            return None;
        };
        if *comp_len == 0 || *comp_len > FRAME_COMP_MAX || *unpacked_len > GRAIN_UNPACKED_MAX {
            return None;
        }
        Some((
            digest,
            Self {
                id: *id,
                offset: *offset,
                compressed: *comp_len,
                unpacked: *unpacked_len,
            },
        ))
    }
}

impl<R: BinStore> Fetcher<'_, R> {
    /// Attempt one physical request with both decoded buffers and the body
    /// admitted by the pair's bound. The exclusive fetch state and serial
    /// mount callback admit no other slot until this call returns.
    pub(crate) async fn fetch_touching(
        &mut self,
        cache: &mut Cache,
        pair: TouchingPair,
    ) -> Option<[Vec<u8>; 2]> {
        self.state.counters.origin_requests += 1;
        self.state.counters.observe_depth(1);
        let body = match self
            .remote
            .get_bin_range(&pair.digest, pair.start, pair.length)
            .await
        {
            Err(RootStoreError::Unavailable { .. }) => {
                self.state.window = (self.state.window / 2).max(WINDOW_FLOOR);
                let _ = delay_step().await;
                return None;
            }
            Err(RootStoreError::Elapsed { .. }) => return None,
            response => {
                self.state.window = (self.state.window + 1).min(FETCH_WINDOW);
                response.ok()?
            }
        };
        let decoded = pair.verify(&body, &mut self.state.codec)?;
        let observation = CacheObservation::new(self.state.metrics.as_ref(), self.state.phase);
        for (frame, bytes) in pair.frames.into_iter().zip(&decoded) {
            cache.insert(&frame.id, bytes);
            self.state.counters.wants_bin += 1;
            self.state.counters.cache_misses += 1;
            observation.record(crate::CacheResult::Miss);
        }
        Some(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(digest: u8, offset: u64, compressed: u32) -> Want {
        Want::BinRange {
            id: GrainId::of(&offset.to_le_bytes()),
            digest: [digest; DIGEST_LEN],
            offset,
            comp_len: compressed,
            unpacked_len: 1,
        }
    }

    #[test]
    fn admits_touching_ranges_only_within_one_bin_and_the_cap() {
        let first = range(1, 100, 50);
        assert!(TouchingPair::new(&first, &range(1, 150, 524_238)).is_some());
        assert!(TouchingPair::new(&first, &range(1, 150, 524_239)).is_none());
        assert!(TouchingPair::new(&first, &range(2, 150, 10)).is_none());
        assert!(TouchingPair::new(&first, &range(1, 149, 10)).is_none());
        assert!(TouchingPair::new(&first, &range(1, 151, 10)).is_none());
        assert!(TouchingPair::new(&range(1, u64::MAX - 50, 50), &range(1, u64::MAX, 1)).is_none());
    }
}
