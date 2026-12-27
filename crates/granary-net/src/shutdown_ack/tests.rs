// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Tests for shutdown ACK framing and the plaintext read wrapper.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use proptest::prelude::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, timeout};

use super::{
    FRAME_HEADER_LEN, FrameBoundary, H2_PREFACE_LEN, SHUTDOWN_ACK, SHUTDOWN_ACK_DELAY, ShutdownAck,
};
use crate::preface::PrefaceDeadline;

/// A preface and ACK test pipe fits its entire wire sequence.
const PIPE: usize = 4 * 1024;

/// Bounds the preface when testing the composed layers.
const BOUND: Duration = Duration::from_secs(1);

/// Exercises each possible split and every byte offset of a short frame sequence.
#[test]
fn ack_boundaries_survive_every_split() {
    let mut wire = vec![0; H2_PREFACE_LEN];
    let mut eligible = Vec::new();
    for (kind, flags, payload_len, boundary) in [
        (4, 0, 6, true),  // Initial SETTINGS
        (0, 0, 3, true),  // DATA
        (1, 1, 2, false), // HEADERS without END_HEADERS
        (9, 0, 1, false), // Intermediate CONTINUATION
        (9, 4, 0, true),  // Final CONTINUATION
        (5, 0, 4, false), // PUSH_PROMISE uses the same framing in h2
        (9, 4, 1, true),
        (0xee, 0, 0, true), // Unknown frame types still have a frame boundary
    ] {
        wire.extend_from_slice(&[0, 0, payload_len, kind, flags, 0, 0, 0, 1]);
        wire.resize(wire.len() + usize::from(payload_len), 0);
        if boundary {
            eligible.push(wire.len());
        }
    }
    for end in 0..=wire.len() {
        for split in 0..=end {
            let mut boundary = FrameBoundary::new();
            boundary.advance(&wire[..split]);
            assert_eq!(
                boundary.can_insert_ack(),
                eligible.contains(&split),
                "{split}"
            );
            boundary.advance(&wire[split..end]);
            assert_eq!(
                boundary.can_insert_ack(),
                eligible.contains(&end),
                "{split}..{end}"
            );
        }
    }
}

proptest! {
    /// Frame accounting is independent of read fragmentation on arbitrary input.
    #[test]
    fn frame_boundary_is_independent_of_read_size(
        wire in proptest::collection::vec(any::<u8>(), 0..512),
        chunk_size in 1..64_usize,
    ) {
        let mut whole = FrameBoundary::new();
        whole.advance(&wire);
        let mut chunked = FrameBoundary::new();
        for chunk in wire.chunks(chunk_size) {
            chunked.advance(chunk);
        }
        prop_assert_eq!(whole.read_limit(), chunked.read_limit());
        prop_assert_eq!(whole.can_insert_ack(), chunked.can_insert_ack());
    }
}

/// A short read buffer gets the whole ACK at the first eligible boundary.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::disallowed_methods,
    reason = "paused transport test sets the stop instant"
)]
async fn ack_remainder_precedes_client_bytes() {
    let (mut peer, io) = tokio::io::duplex(PIPE);
    let stop = Arc::new(OnceLock::new());
    let mut wrapped = ShutdownAck::new(PrefaceDeadline::new(io, BOUND), Arc::clone(&stop));
    let mut opening = [0; H2_PREFACE_LEN + FRAME_HEADER_LEN];
    opening[H2_PREFACE_LEN + 3] = 4;
    let (partial, tail) = opening.split_at(opening.len() - 2);
    peer.write_all(partial)
        .await
        .unwrap_or_else(|e| panic!("preface and partial SETTINGS: {e}"));
    let mut received = [0; H2_PREFACE_LEN + 7];
    wrapped
        .read_exact(&mut received)
        .await
        .unwrap_or_else(|e| panic!("opening: {e}"));
    assert_eq!(received.as_slice(), partial);

    stop.set(Instant::now())
        .unwrap_or_else(|e| panic!("stop instant already set: {e:?}"));
    assert!(
        timeout(SHUTDOWN_ACK_DELAY + BOUND, wrapped.read(&mut [0]))
            .await
            .is_err()
    );
    let client = [0, 0, 0, 4, 1, 0, 0, 0, 0];
    peer.write_all(&[tail, &client].concat())
        .await
        .unwrap_or_else(|e| panic!("SETTINGS tail and next frame: {e}"));
    let expected = [tail, SHUTDOWN_ACK, &client].concat();
    let mut received = Vec::new();
    while received.len() < expected.len() {
        let mut storage = [0; 4];
        let mut buf = ReadBuf::new(&mut storage);
        buf.put_slice(&[0xff]);
        poll_fn(|cx| Pin::new(&mut wrapped).poll_read(cx, &mut buf))
            .await
            .unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(buf.filled().first(), Some(&0xff));
        assert!(buf.filled().len() > 1);
        received.extend_from_slice(&buf.filled()[1..]);
    }
    assert_eq!(received, expected);
}

struct ShrinkingReader;

impl AsyncRead for ShrinkingReader {
    /// Clears the filled region without adding any bytes.
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        buf.clear();
        Poll::Ready(Ok(()))
    }
}

/// A shorter filled region contributes no bytes to the frame boundary.
#[tokio::test]
async fn a_shrinking_read_buf_counts_no_bytes() {
    let stop = Arc::new(OnceLock::new());
    let mut wrapped = ShutdownAck::new(PrefaceDeadline::new(ShrinkingReader, BOUND), stop);
    let mut storage = [0; 4];
    let mut buf = ReadBuf::new(&mut storage);
    buf.put_slice(&[0xff]);
    poll_fn(|cx| Pin::new(&mut wrapped).poll_read(cx, &mut buf))
        .await
        .unwrap_or_else(|e| panic!("shrinking read: {e}"));
    assert!(buf.filled().is_empty());
    assert_eq!(wrapped.boundary.preface_remaining, H2_PREFACE_LEN);
}
