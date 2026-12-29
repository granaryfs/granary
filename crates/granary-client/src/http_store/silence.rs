// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Retires a connection whose peer went silent while requests waited.
//!
//! A path can die without a FIN or RST. The pool then keeps handing out the
//! dead HTTP/2 connection, because each use renews its idle limit. Here each
//! connection adds up the time in which at least one request waited and no
//! byte arrived. When a request ends unfinished and the sum has reached
//! [`SILENCE_LIMIT`], the pool gets no further use of that connection.
//! Requests already on it are not cut, and nothing is sent again.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::http::{Extensions, Uri};
use hyper::{Request, Response};
use hyper_util::client::legacy::connect::{
    CaptureConnection, Connected, Connection, HttpConnector, capture_connection,
};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tower_service::Service;

use super::SEAM_DEADLINE_BASE;
use super::transport::{NameResolver, ResponseBodyError};
use crate::sync::{SyncRuntime as _, TokioSyncRuntime};

/// The silence after which a connection is retired. A policy, not proof of a
/// dead path: a conforming server admits a read within 5 s and answers within
/// 30 s of dispatch, plus 5 s of margin. A caller that reads its answer too
/// slowly also stops the bytes and counts as silence. A connection retired
/// by mistake costs one new connection and fails no request.
const SILENCE_LIMIT: Duration = Duration::from_secs(40);

const _: () = assert!(
    SILENCE_LIMIT.as_secs() < SEAM_DEADLINE_BASE.as_secs(),
    "a request that waits its whole deadline in silence must retire its connection"
);

/// The waiting time of one connection since its last received byte.
#[derive(Debug, Default)]
struct Silence {
    /// Requests that have the connection and are not finished.
    outstanding: usize,
    /// Since when the present wait counts. `None` while nothing waits.
    since: Option<Instant>,
    /// Earlier waits since the last received byte.
    waited: Duration,
}

impl Silence {
    /// Counts one more waiting request. Requests that overlap share one wait.
    fn begin(&mut self, now: Instant) {
        self.outstanding = self.outstanding.saturating_add(1);
        self.since.get_or_insert(now);
    }

    /// Ends one request's wait and returns the silence up to `now`.
    fn end(&mut self, now: Instant) -> Duration {
        self.outstanding = self.outstanding.saturating_sub(1);
        let present = self
            .since
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
        let silence = self.waited.saturating_add(present);
        if self.outstanding == 0 {
            self.since = None;
            self.waited = silence;
        }
        silence
    }

    /// Starts the count again, because bytes arrived.
    fn received(&mut self, now: Instant) {
        self.waited = Duration::ZERO;
        self.since = (self.outstanding > 0).then_some(now);
    }
}

/// One connection's [`Silence`], shared by its stream and its requests.
#[derive(Debug, Clone, Default)]
struct SharedSilence(Arc<Mutex<Silence>>);

impl SharedSilence {
    /// Runs one step of the count, which cannot be left half done by a panic.
    fn with<T>(&self, step: impl FnOnce(&mut Silence, Instant) -> T) -> T {
        let mut silence = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        step(&mut silence, TokioSyncRuntime.now())
    }
}

/// An [`HttpConnector`] whose connections count their silence.
#[derive(Debug, Clone)]
pub(super) struct SilenceConnector(pub(super) HttpConnector<NameResolver>);

impl Service<Uri> for SilenceConnector {
    type Response = TokioIo<SilenceStream>;
    type Error = <HttpConnector<NameResolver> as Service<Uri>>::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: Uri) -> Self::Future {
        let connecting = self.0.call(target);
        Box::pin(async move {
            Ok(TokioIo::new(SilenceStream {
                tcp: connecting.await?.into_inner(),
                silence: SharedSilence::default(),
            }))
        })
    }
}

/// A TCP stream that ends its connection's silence with each received byte.
#[derive(Debug)]
pub(super) struct SilenceStream {
    tcp: TcpStream,
    silence: SharedSilence,
}

impl Connection for SilenceStream {
    fn connected(&self) -> Connected {
        self.tcp.connected().extra(self.silence.clone())
    }
}

impl AsyncRead for SilenceStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.tcp).poll_read(cx, buf);
        // End of file fills nothing, and is no sign of life.
        if buf.filled().len() > before {
            self.silence.with(Silence::received);
        }
        read
    }
}

impl AsyncWrite for SilenceStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// One request's wait on its connection, from the first poll that finds the
/// connection until the answer is complete or the request is given up.
#[derive(Debug)]
pub(super) struct RequestSilence {
    captured: CaptureConnection,
    /// Set once the request has its connection.
    silence: Option<SharedSilence>,
}

impl RequestSilence {
    /// Prepares `request` so that [`Self::observe`] can find its connection.
    pub(super) fn new<B>(request: &mut Request<B>) -> Self {
        Self {
            captured: capture_connection(request),
            silence: None,
        }
    }

    /// Starts the wait if the request has its connection now. Call it after
    /// every poll of the response, a ready one included.
    pub(super) fn observe(&mut self) {
        if self.silence.is_some() {
            return;
        }
        if let Some(connected) = self.captured.connection_metadata().as_ref() {
            let mut extras = Extensions::new();
            connected.get_extras(&mut extras);
            self.silence = extras.remove::<SharedSilence>();
        }
        if let Some(silence) = &self.silence {
            silence.with(Silence::begin);
        }
    }

    /// Ends the wait of a request whose answer is complete.
    fn finish(mut self) {
        if let Some(silence) = self.silence.take() {
            silence.with(Silence::end);
        }
    }
}

impl Drop for RequestSilence {
    /// The request ends unfinished: too long a silence retires its connection.
    fn drop(&mut self) {
        if let Some(silence) = self.silence.take()
            && silence.with(Silence::end) >= SILENCE_LIMIT
            && let Some(connected) = self.captured.connection_metadata().as_ref()
        {
            connected.poison();
        }
    }
}

/// An answer's body, which carries the request's wait until it is complete.
#[derive(Debug)]
pub(crate) struct ResponseBody {
    body: Incoming,
    wait: Option<RequestSilence>,
    pub(super) prior_tls_error: bool,
}

impl ResponseBody {
    /// Moves `wait` into the body of `response`.
    pub(super) fn wrap(
        response: Response<Incoming>,
        wait: Option<RequestSilence>,
    ) -> Response<Self> {
        response.map(|body| {
            let mut body = Self {
                body,
                wait,
                prior_tls_error: false,
            };
            body.finish_if_complete();
            body
        })
    }

    fn finish_if_complete(&mut self) {
        if self.body.is_end_stream() {
            self.finish();
        }
    }

    fn finish(&mut self) {
        if let Some(wait) = self.wait.take() {
            wait.finish();
        }
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = ResponseBodyError;

    /// Polls the body and preserves prior trust evidence if its stream fails.
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => self.finish(),
            Poll::Ready(Some(Ok(_))) => self.finish_if_complete(),
            // A broken body is an unfinished request.
            Poll::Ready(Some(Err(_))) => self.wait = None,
            Poll::Pending => {}
        }
        polled.map(|frame| {
            frame.map(|frame| {
                frame.map_err(|source| ResponseBodyError {
                    source,
                    prior_tls_error: self.prior_tls_error,
                })
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests;
