// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! Scripted readiness for the same framing and service poll loop.

use super::transport::{Listener, Stream};
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex, mpsc},
    task::{Context, Poll, Waker},
};
#[cfg(target_os = "linux")]
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) struct BlockingDrop {
    entered: Option<mpsc::Sender<()>>,
    release: mpsc::Receiver<()>,
}
impl Drop for BlockingDrop {
    /// Signals entry and waits for the test to send or drop the release handle.
    fn drop(&mut self) {
        if let Some(entered) = self.entered.take() {
            let _ = entered.send(());
        }
        let _ = self.release.recv();
    }
}

/// Returns a guard and the handles to observe and release its blocked drop.
pub(super) fn blocking_drop() -> (BlockingDrop, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (entered, entering) = mpsc::channel();
    let (release, released) = mpsc::channel();
    (
        BlockingDrop {
            entered: Some(entered),
            release: released,
        },
        entering,
        release,
    )
}

#[derive(Default)]
pub(super) struct Script {
    pub input: VecDeque<u8>,
    pub output: Vec<u8>,
    pub eof: bool,
    pub blocked: bool,
    pub peer: Option<u32>,
    pub wake: Option<Waker>,
    pub closed: bool,
    pub on_read: Option<Box<dyn FnOnce() + Send>>,
}
pub(super) struct ScriptedStream(pub Arc<Mutex<Script>>);
impl ScriptedStream {
    pub(super) fn new(input: Vec<u8>) -> (Self, Arc<Mutex<Script>>) {
        let script = Arc::new(Mutex::new(Script {
            input: input.into(),
            peer: Some(0),
            ..Script::default()
        }));
        (Self(script.clone()), script)
    }
}
impl Stream for ScriptedStream {
    fn peer_uid(&self) -> io::Result<u32> {
        self.0
            .lock()
            .unwrap()
            .peer
            .ok_or_else(|| io::Error::other("credential query failed"))
    }
}
impl Drop for ScriptedStream {
    fn drop(&mut self) {
        self.0.lock().unwrap().closed = true;
    }
}
impl AsyncRead for ScriptedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        read: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut script = self.0.lock().unwrap();
        if script.input.is_empty() && !script.eof {
            script.wake = Some(cx.waker().clone());
            return Poll::Pending;
        }
        while read.remaining() > 0 {
            let Some(byte) = script.input.pop_front() else {
                break;
            };
            read.put_slice(&[byte]);
        }
        let on_read = if script.input.is_empty() {
            script.on_read.take()
        } else {
            None
        };
        drop(script);
        if let Some(on_read) = on_read {
            on_read();
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ScriptedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut script = self.0.lock().unwrap();
        if script.blocked {
            script.wake = Some(cx.waker().clone());
            return Poll::Pending;
        }
        script.output.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
pub(super) struct ScriptedListener {
    pub streams: Mutex<VecDeque<ScriptedStream>>,
}
impl Listener for ScriptedListener {
    type Stream = ScriptedStream;
    fn poll_accept(&self, _: &mut Context<'_>) -> Poll<io::Result<ScriptedStream>> {
        self.streams
            .lock()
            .unwrap()
            .pop_front()
            .map_or(Poll::Pending, |stream| Poll::Ready(Ok(stream)))
    }
}

pub(in crate::attach) fn frame(message: &granary_core::mount_control::Message) -> Vec<u8> {
    let body = granary_core::mount_control::encode(message).unwrap();
    [
        u32::try_from(body.len()).unwrap().to_be_bytes().as_slice(),
        body.as_slice(),
    ]
    .concat()
}

/// The listener of a real control service. At the break that a test asks for,
/// `accept` starts to fail for good. The control thread ends then, and nothing
/// else does.
#[cfg(target_os = "linux")]
pub(super) struct BreakableListener {
    listener: tokio::net::UnixListener,
    broken: Arc<AtomicBool>,
}
#[cfg(target_os = "linux")]
impl BreakableListener {
    pub(super) fn new(listener: tokio::net::UnixListener) -> io::Result<Self> {
        let broken = Arc::new(AtomicBool::new(false));
        let address: std::os::unix::net::SocketAddr = listener.local_addr()?.into();
        super::super::tests::on_control_break({
            let broken = Arc::clone(&broken);
            move || {
                broken.store(true, Ordering::SeqCst);
                // Wakes the control thread.
                std::os::unix::net::UnixStream::connect_addr(&address).unwrap();
            }
        });
        Ok(Self { listener, broken })
    }
}
#[cfg(target_os = "linux")]
impl Listener for BreakableListener {
    type Stream = tokio::net::UnixStream;
    fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<Self::Stream>> {
        if self.broken.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        Listener::poll_accept(&self.listener, cx)
    }
}

/// How long the search for a socket takes longer on this thread.
#[cfg(target_os = "linux")]
pub(in crate::attach) fn slow_down_socket_search(time: Duration) {
    SEARCH_DELAY.set(time);
}
#[cfg(target_os = "linux")]
pub(super) fn after_socket_search() {
    let delay = SEARCH_DELAY.get();
    if !delay.is_zero() {
        crate::tests::pause(delay);
    }
}
#[cfg(target_os = "linux")]
thread_local! {
    static SEARCH_DELAY: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
}
