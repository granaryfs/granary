// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Opt-in grouping for two already demanded grains in a serial mount read.

use granary_core::binfmt::decode_frame_header;

use super::{
    Cache, CacheObservation, DIGEST_LEN, Duration, FETCH_INFLIGHT_BYTES, FRAME_COMP_MAX, Fetcher,
    GRAIN_UNPACKED_MAX, GrainCodec, GrainId, InsertOutcome, Instant, TokioSyncRuntime, Want,
    observe_response, verify_bin_range_frame,
};
use crate::http_store::{pair_cutoff, pair_timeout};
use crate::sync::SyncRuntime as _;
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

pub(crate) enum Probe {
    Verified([Vec<u8>; 2], [InsertOutcome; 2]),
    Shed,
    Recover,
}

impl<R: BinStore> Fetcher<'_, R> {
    /// Both distinct wants have already passed the cache and byte gates.
    /// Count them even if the probe stalls or the first exact fetch fails.
    ///
    /// Admit and drive this fetcher inside `pair_timeout(deadline, ...)`.
    /// At expiry `Slot::poll_step` returns pending without registering a
    /// waker and relies on the enclosing timer to finish the pair.
    pub(crate) fn admit_pair(&mut self, deadline: Instant) {
        debug_assert_eq!(
            pair_cutoff(),
            Some(deadline),
            "admit_pair requires the enclosing pair_timeout"
        );
        self.pair_deadline = Some(deadline);
        let observation = CacheObservation::new(self.state.metrics.as_ref(), self.state.phase);
        self.state.counters.wants_bin += 2;
        self.state.counters.admit(observation);
        self.state.counters.admit(observation);
    }

    /// Only the merged GET spends the probe budget. Verification, cache
    /// insertion and the caller's congestion delay run in the pair scope.
    pub(crate) async fn fetch_touching(
        &mut self,
        cache: &mut Cache,
        pair: TouchingPair,
        cutoff: Instant,
    ) -> Probe {
        if TokioSyncRuntime.now() >= cutoff {
            return Probe::Recover;
        }
        self.state.counters.dispatch(false);
        self.state.counters.observe_depth(1);
        let get = self
            .remote
            .get_bin_range(&pair.digest, pair.start, pair.length);
        let Ok(response) = pair_timeout(cutoff, get).await else {
            return Probe::Recover;
        };
        if observe_response(
            &response,
            false,
            &mut self.state.window,
            &mut self.state.counters,
        ) {
            return Probe::Shed;
        }
        let Some(decoded) = response
            .ok()
            .and_then(|body| pair.verify(&body, &mut self.state.codec))
        else {
            return Probe::Recover;
        };
        let [first, second] = pair.frames;
        let [left, right] = &decoded;
        let inserts = [
            cache.insert_with_outcome(&first.id, left),
            cache.insert_with_outcome(&second.id, right),
        ];
        Probe::Verified(decoded, inserts)
    }
}

#[cfg(test)]
mod tests;
