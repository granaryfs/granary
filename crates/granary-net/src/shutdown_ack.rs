// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The HTTP/2 read layer outside the client preface deadline.
//!
//! Tracks the peer's framing so that, after a server stop, it can deliver an
//! ACK for h2's graceful-shutdown PING at an eligible frame boundary. The
//! peer's bytes otherwise pass through unchanged.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use crate::preface::H2_PREFACE_LEN;

const FRAME_HEADER_LEN: usize = 9;
const SHUTDOWN_ACK_DELAY: Duration = Duration::from_secs(1);

// The payload is h2 0.4.18's private frame::Ping::SHUTDOWN.
// `shutdown_drains_an_idle_http2_client_without_polling_it` checks that h2
// accepts this ACK and completes the shutdown while the peer is parked.
const SHUTDOWN_ACK: &[u8; FRAME_HEADER_LEN + 8] = &[
    0, 0, 8, 0x6, 0x1, 0, 0, 0, 0, 0x0b, 0x7b, 0xa2, 0xf0, 0x8b, 0x9b, 0xfe, 0x54,
];

/// Tracks where a connection's delivered client bytes end in the HTTP/2 framing.
struct FrameBoundary {
    preface_remaining: usize,
    header: [u8; FRAME_HEADER_LEN],
    header_len: usize,
    payload_remaining: usize,
    first_is_settings: Option<bool>,
    header_block_open: bool,
}

impl FrameBoundary {
    /// Starts counting at the first byte of the client preface.
    fn new() -> Self {
        Self {
            preface_remaining: H2_PREFACE_LEN,
            header: [0; FRAME_HEADER_LEN],
            header_len: 0,
            payload_remaining: 0,
            first_is_settings: None,
            header_block_open: false,
        }
    }

    /// Counts bytes delivered to h2, retaining only the current frame header.
    fn advance(&mut self, mut bytes: &[u8]) {
        let preface = self.preface_remaining.min(bytes.len());
        self.preface_remaining = self.preface_remaining.saturating_sub(preface);
        (_, bytes) = bytes.split_at(preface);

        while !bytes.is_empty() {
            if self.payload_remaining != 0 {
                let payload = self.payload_remaining.min(bytes.len());
                self.payload_remaining = self.payload_remaining.saturating_sub(payload);
                (_, bytes) = bytes.split_at(payload);
                continue;
            }

            let (_, header) = self.header.split_at_mut(self.header_len);
            let count = header.len().min(bytes.len());
            let (chunk, rest) = bytes.split_at(count);
            header.split_at_mut(count).0.copy_from_slice(chunk);
            self.header_len = self.header_len.saturating_add(count);
            bytes = rest;
            if self.header_len == FRAME_HEADER_LEN {
                let [high, mid, low, kind, flags, ..] = self.header;
                self.payload_remaining =
                    (usize::from(high) << 16) | (usize::from(mid) << 8) | usize::from(low);
                self.header_len = 0;
                let _ = self
                    .first_is_settings
                    .get_or_insert(kind == 0x4 && flags & 0x1 == 0);
                // RFC 9113 §4.3 allows only CONTINUATION until END_HEADERS.
                if matches!(kind, 0x1 | 0x5 | 0x9) {
                    self.header_block_open = flags & 0x4 == 0;
                }
            }
        }
    }

    /// An ACK can follow a complete initial SETTINGS and a closed header block.
    fn can_insert_ack(&self) -> bool {
        self.preface_remaining == 0
            && self.first_is_settings == Some(true)
            && self.header_len == 0
            && self.payload_remaining == 0
            && !self.header_block_open
    }

    /// Caps a read at the end of the preface, the frame header or its payload.
    fn read_limit(&self) -> usize {
        if self.preface_remaining != 0 {
            self.preface_remaining
        } else if self.payload_remaining != 0 {
            self.payload_remaining
        } else {
            FRAME_HEADER_LEN.saturating_sub(self.header_len)
        }
    }
}

enum AckState {
    Waiting(Arc<OnceLock<Instant>>),
    Armed(Pin<Box<Sleep>>),
    Ready(&'static [u8]),
    Done,
}

impl AckState {
    /// Arms on server stop and polls the absolute delay until it elapses.
    #[expect(
        clippy::disallowed_methods,
        reason = "the accept layer runs on the runtime clock outside granary-sim; the Clock seam has no timer"
    )]
    fn poll_delay(&mut self, cx: &mut Context<'_>) {
        if let Self::Waiting(stop) = self {
            let Some(started) = stop.get() else { return };
            *self = match started.checked_add(SHUTDOWN_ACK_DELAY) {
                Some(deadline) => Self::Armed(Box::pin(tokio::time::sleep_until(deadline))),
                None => Self::Done,
            };
        }
        if let Self::Armed(delay) = self
            && delay.as_mut().poll(cx).is_ready()
        {
            *self = Self::Ready(SHUTDOWN_ACK);
        }
    }
}

/// Delivers a shutdown ACK after the stop delay at a safe read boundary.
pub(super) struct ShutdownAck<IO> {
    io: IO,
    boundary: FrameBoundary,
    ack: AckState,
}

impl<IO> ShutdownAck<IO> {
    /// Wraps the plaintext stream and observes the stop instant from its driver.
    pub(super) fn new(io: IO, stop: Arc<OnceLock<Instant>>) -> Self {
        Self {
            io,
            boundary: FrameBoundary::new(),
            ack: AckState::Waiting(stop),
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ShutdownAck<IO> {
    /// Tracks peer bytes until it has delivered the ACK, then delegates directly.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let io = Pin::new(&mut this.io);
        if matches!(this.ack, AckState::Done) {
            return io.poll_read(cx, buf);
        }

        this.ack.poll_delay(cx);
        let mut limit = buf.remaining();
        if let AckState::Ready(remaining) = &mut this.ack {
            if this.boundary.can_insert_ack() && limit != 0 {
                let (chunk, rest) = remaining.split_at(remaining.len().min(limit));
                buf.put_slice(chunk);
                *remaining = rest;
                if rest.is_empty() {
                    this.ack = AckState::Done;
                }
                return Poll::Ready(Ok(()));
            }
            // Expose the first eligible boundary even if TLS already has bytes
            // from the next frame. The wrapper keeps no peer bytes of its own.
            limit = limit.min(this.boundary.read_limit());
        }

        let before = buf.filled().len();
        let polled = if limit < buf.remaining() {
            let mut limited = ReadBuf::new(buf.initialize_unfilled_to(limit));
            let polled = io.poll_read(cx, &mut limited);
            let count = limited.filled().len();
            buf.advance(count);
            polled
        } else {
            io.poll_read(cx, buf)
        };
        if matches!(polled, Poll::Ready(Ok(())))
            && let Some(bytes) = buf.filled().get(before..)
        {
            this.boundary.advance(bytes);
        }
        polled
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ShutdownAck<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    /// Preserves the inner stream's vectored write path.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    /// Reports the inner stream's vectored write capability to Hyper.
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
