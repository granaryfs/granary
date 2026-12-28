// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! One bounded socket loop, woken by sticky lifecycle publication.
//!
//! It stops the mount for `gran umount` and answers the question of
//! `gran status`. Each connection has its own state and deadline, so neither
//! waits for the other.

use super::super::Exit;
use super::{
    MountStatus, peer_admitted,
    transport::{Listener, Reader, Stream, Writer, malformed},
};
use granary_client::{SyncRuntime, TokioSyncRuntime};
use granary_core::mount_control::{Hello, Message, Reject};
use std::{
    collections::VecDeque,
    future::{Future as _, poll_fn},
    io,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::Poll,
    time::Duration,
};
#[cfg(target_os = "linux")]
use tokio::net::UnixListener;
use tokio::{io::ReadBuf, sync::watch};

const IO_BOUND: Duration = Duration::from_secs(2);
pub(super) const DONE_BOUND: Duration = Duration::from_millis(2500);
const CAPACITY: usize = 16;
const ACCEPT_BUDGET: usize = 16;
pub(super) const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

pub(super) fn fatal_listener_error(error: &io::Error) -> bool {
    if matches!(error.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported | io::ErrorKind::NotConnected
    )
}

/// What a mount that is served says about itself.
#[derive(Debug)]
pub(super) struct Serving {
    pub hello: Hello,
    /// The random `max_read` of the mount.
    pub mark: u32,
    pub status: MountStatus,
    /// The shutdown has started. A client can still ask to stop and wait for
    /// the result, which can take long on a writable mount.
    pub ending: AtomicBool,
}

#[derive(Debug, Clone)]
pub(super) enum State {
    Starting,
    Serving(Arc<Serving>),
    Final {
        message: Message,
        published_at: tokio::time::Instant,
    },
    Closing,
}

struct Connection<S> {
    stream: S,
    serving: Option<Arc<Serving>>,
    reader: Reader,
    output: VecDeque<Writer>,
    deadline: Option<tokio::time::Instant>,
    subscribed: bool,
    close_after_write: bool,
}
impl<S: Stream> Connection<S> {
    fn queue(&mut self, message: &Message) -> io::Result<()> {
        self.output.push_back(Writer::new(message)?);
        Ok(())
    }
    fn admit(
        &mut self,
        message: &Message,
        requested: &mut bool,
        coordinator: &mpsc::Sender<Exit>,
    ) -> io::Result<()> {
        let Some(serving) = &self.serving else {
            return Err(malformed("request before Hello"));
        };
        let hello = &serving.hello;
        match message {
            Message::Stop { instance, key } if *instance == hello.instance && *key == hello.key => {
                if !*requested {
                    if coordinator.send(Exit::ControlUmount).is_err() {
                        self.close_after_write = true;
                        return self.queue(&Message::Reject(Reject::CoordinatorLost));
                    }
                    *requested = true;
                }
                self.subscribed = true;
                self.queue(&Message::Accepted(*instance))
            }
            // It never stops anything, and one answer ends the connection.
            Message::AskStatus {
                instance,
                key,
                mark,
            } if *instance == hello.instance && *key == hello.key && *mark == serving.mark => {
                self.close_after_write = true;
                if serving.ending.load(Ordering::Relaxed) {
                    return self.queue(&Message::Reject(Reject::Closing));
                }
                let status = serving.status.now(*instance);
                self.queue(&Message::Status(Box::new(status)))
            }
            Message::Stop { .. } | Message::AskStatus { .. } => {
                self.close_after_write = true;
                self.queue(&Message::Reject(Reject::IdentityMismatch))
            }
            _ => {
                self.close_after_write = true;
                self.queue(&Message::Reject(Reject::MalformedRequest))
            }
        }
    }
    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
        requested: &mut bool,
        coordinator: &mpsc::Sender<Exit>,
        finalizing: bool,
    ) -> io::Result<bool> {
        if let Some(output) = self.output.front_mut()
            && let Poll::Ready(result) = output.poll(&mut self.stream, cx)
        {
            result?;
            self.output.pop_front();
            if !self.output.is_empty() {
                cx.waker().wake_by_ref();
            }
        }
        if self.output.is_empty() && (self.close_after_write || finalizing) {
            return Ok(false);
        }
        if self.subscribed && self.output.is_empty() {
            self.deadline = None;
        }
        if self.subscribed || self.close_after_write {
            // EOF removes only this subscription; extra bytes refuse duplicate frames.
            let mut byte = [0];
            let mut read = ReadBuf::new(&mut byte);
            if let Poll::Ready(result) =
                std::pin::Pin::new(&mut self.stream).poll_read(cx, &mut read)
            {
                result?;
                return Ok(false);
            }
        } else if self.output.is_empty()
            && let Poll::Ready(message) = self.reader.poll(&mut self.stream, cx)
        {
            self.admit(&message?, requested, coordinator)?;
            cx.waker().wake_by_ref();
        }
        Ok(true)
    }
}

/// Serves the connections until the final message has gone out or the state is
/// closing. `release` runs once, as soon as there is a final message and before
/// that goes out to any client, also if none is connected. So a client that has
/// received the message finds free what `release` gives back. It does not run if
/// the loop ends without a final message.
///
/// # Cancellation safety
/// Dropping the loop closes every subscription. An enqueued stop belongs to
/// the coordinator and cannot be undone by transport loss.
#[expect(
    clippy::too_many_lines,
    reason = "one biased poll loop keeps watch, deadline, stream and listener work in their required order"
)]
pub(super) async fn serve<R: SyncRuntime, L: Listener>(
    listener: &L,
    mut state: watch::Receiver<State>,
    coordinator: mpsc::Sender<Exit>,
    owner: u32,
    runtime: &R,
    release: impl FnOnce(),
) -> io::Result<()> {
    let mut release = Some(release);
    let mut connections: Vec<Connection<L::Stream>> = Vec::new();
    let mut requested = false;
    let mut final_message = None;
    let mut final_deadline = None;
    let mut accept_after = None;
    let mut reported_accept_errors = Vec::new();
    loop {
        let current = state.borrow_and_update().clone();
        if matches!(current, State::Closing) {
            return Ok(());
        }
        if let State::Final {
            message,
            published_at,
        } = &current
            && final_message.is_none()
        {
            if let Some(release) = release.take() {
                release();
            }
            final_deadline = published_at.checked_add(IO_BOUND);
            connections.retain_mut(|connection| {
                if !connection.subscribed {
                    return false;
                }
                connection.queue(message).is_ok()
            });
            final_message = Some(message.clone());
        }
        let now = runtime.now();
        if accept_after.is_some_and(|end| now >= end) {
            accept_after = None;
        }
        if final_message.is_some()
            && (connections.is_empty() || final_deadline.is_none_or(|end| now >= end))
        {
            return Ok(());
        }
        connections.retain(|connection| connection.deadline.is_none_or(|end| now < end));
        let next_deadline = connections
            .iter()
            .filter_map(|connection| connection.deadline)
            .chain(final_deadline)
            .chain(accept_after)
            .min();
        // Keep changed() alive across Pending. Its registration must outlive
        // the poll so publication between inspection and parking wakes us.
        let mut changed = pin!(state.changed());
        let mut timer = pin!(async {
            if let Some(end) = next_deadline {
                runtime.sleep(end.saturating_duration_since(now)).await;
            } else {
                std::future::pending::<()>().await;
            }
        });
        poll_fn(|cx| {
            match changed.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(io::Error::other("control publisher lost")));
                }
                Poll::Pending => (),
            }
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
            connections.retain_mut(|connection| {
                connection
                    .poll(cx, &mut requested, &coordinator, final_message.is_some())
                    .unwrap_or(false)
            });
            if final_message.is_some() {
                if connections.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Pending;
            }
            if accept_after.is_some() {
                return Poll::Pending;
            }
            let mut accepted = false;
            for _ in 0..ACCEPT_BUDGET {
                match listener.poll_accept(cx) {
                    Poll::Pending => {
                        return if accepted {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Pending
                        };
                    }
                    Poll::Ready(Err(error)) => {
                        if fatal_listener_error(&error) {
                            return Poll::Ready(Err(error));
                        }
                        let kind = error.kind();
                        if !reported_accept_errors.contains(&kind) {
                            reported_accept_errors.push(kind);
                            let _ = coordinator.send(Exit::ControlError { kind, fatal: false });
                        }
                        accept_after = runtime.now().checked_add(ACCEPT_BACKOFF);
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Ok(stream)) => {
                        if !peer_admitted(stream.peer_uid(), owner, owner)
                            || connections.len() >= CAPACITY
                        {
                            continue;
                        }
                        let serving = match &current {
                            State::Serving(serving) => Some(Arc::clone(serving)),
                            _ => None,
                        };
                        let first = serving
                            .as_ref()
                            .map_or(Message::Reject(Reject::Starting), |serving| {
                                Message::Hello(serving.hello.clone())
                            });
                        let mut connection = Connection {
                            stream,
                            close_after_write: serving.is_none(),
                            serving,
                            reader: Reader::default(),
                            output: VecDeque::new(),
                            deadline: runtime.now().checked_add(IO_BOUND),
                            subscribed: false,
                        };
                        connection.queue(&first)?;
                        connections.push(connection);
                        accepted = true;
                        cx.waker().wake_by_ref();
                    }
                }
            }
            cx.waker().wake_by_ref();
            Poll::Ready(Ok(()))
        })
        .await?;
    }
}

fn service_failed(
    error: io::Error,
    ready: &mpsc::Sender<io::Result<()>>,
    coordinator: &mpsc::Sender<Exit>,
) {
    let _ = coordinator.send(Exit::ControlError {
        kind: error.kind(),
        fatal: true,
    });
    let _ = ready.send(Err(error));
}

pub(super) struct DoneGuard(Option<mpsc::Sender<()>>);
impl DoneGuard {
    pub(super) fn new(done: mpsc::Sender<()>) -> Self {
        Self(Some(done))
    }
    pub(super) fn send(mut self) {
        if let Some(done) = self.0.take() {
            let _ = done.send(());
        }
    }
}
impl Drop for DoneGuard {
    fn drop(&mut self) {
        if let Some(done) = self.0.take() {
            let _ = done.send(());
        }
    }
}

/// Joins the worker if it signals completion within `DONE_BOUND`. The caller has already told it to stop.
/// Otherwise dropping the handle detaches the worker, which may still own the endpoint.
#[cfg(any(target_os = "linux", test))]
pub(super) fn join_after_failed_start(
    finished: &mpsc::Receiver<()>,
    thread: std::thread::JoinHandle<()>,
) {
    if finished.recv_timeout(DONE_BOUND).is_ok() {
        let _ = thread.join();
    }
}

pub(in crate::attach) struct Control {
    state: watch::Sender<State>,
    done: mpsc::Receiver<()>,
    thread: Option<std::thread::JoinHandle<()>>,
    instance: granary_core::mount_control::Instance,
    mode: granary_core::mount_control::Mode,
    serving: Option<Arc<Serving>>,
}
impl Control {
    /// Starts the control worker and gives the daemon its own hold on the lock,
    /// which must last as long as the mount can be served.
    #[cfg(target_os = "linux")]
    pub(in crate::attach) fn start(
        owner: u32,
        target: &std::path::Path,
        mode: granary_core::mount_control::Mode,
        coordinator: mpsc::Sender<Exit>,
    ) -> io::Result<(Self, super::MountCustody)> {
        use granary_core::secure_random::SecureRandom as _;
        mode.validate().map_err(malformed)?;
        let mut instance = [0; 16];
        granary_net::secure_random::OsSecureRandom::new()
            .fill(&mut instance)
            .map_err(malformed)?;
        let endpoint = super::endpoint::Endpoint::bind(
            owner,
            super::super::mount_table::mount_namespace()?,
            target,
        )?;
        let custody = endpoint.custody()?;
        let control =
            Self::start_with_listener(owner, instance, mode, coordinator, endpoint, |endpoint| {
                let listener = endpoint.take_listener()?;
                let listener = UnixListener::from_std(listener)?;
                #[cfg(test)]
                let listener = super::testkit::BreakableListener::new(listener)?;
                Ok(listener)
            })?;
        Ok((control, custody))
    }
    /// Starts the control worker. If readiness fails, requests shutdown and
    /// waits up to `DONE_BOUND` for the worker.
    #[cfg(any(target_os = "linux", test))]
    fn start_with_listener<E: Send + 'static, L: Listener>(
        owner: u32,
        instance: granary_core::mount_control::Instance,
        mode: granary_core::mount_control::Mode,
        coordinator: mpsc::Sender<Exit>,
        endpoint: E,
        open_listener: impl FnOnce(&mut E) -> io::Result<L> + Send + 'static,
    ) -> io::Result<Self> {
        let (state, receive) = watch::channel(State::Starting);
        let (done, finished) = mpsc::channel();
        let (ready, readiness) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("granary-control".into())
            .spawn(move || {
                let guard = DoneGuard::new(done);
                let mut endpoint = Some(endpoint);
                let result = (|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    let result = runtime.block_on(async {
                        let Some(opened) = &mut endpoint else {
                            return Ok(());
                        };
                        let listener = open_listener(opened)?;
                        if matches!(*receive.borrow(), State::Closing) {
                            return Ok(());
                        }
                        let _ = ready.send(Ok(()));
                        serve(
                            &listener,
                            receive,
                            coordinator.clone(),
                            owner,
                            &TokioSyncRuntime,
                            || drop(endpoint.take()),
                        )
                        .await
                    });
                    drop(runtime);
                    result
                })();
                if let Err(error) = result {
                    service_failed(error, &ready, &coordinator);
                }
                drop(endpoint);
                guard.send();
            })?;
        if let Ok(Ok(())) = readiness.recv_timeout(IO_BOUND) {
            Ok(Self {
                state,
                done: finished,
                thread: Some(thread),
                instance,
                mode,
                serving: None,
            })
        } else {
            state.send_replace(State::Closing);
            join_after_failed_start(&finished, thread);
            Err(io::Error::other(
                "control service startup failed or timed out",
            ))
        }
    }
    pub(in crate::attach) fn serving(
        &mut self,
        key: granary_core::mount_control::MountKey,
        mark: u32,
        status: MountStatus,
    ) -> io::Result<()> {
        let serving = Arc::new(Serving {
            hello: Hello {
                instance: self.instance,
                key,
                mode: self.mode.clone(),
            },
            mark,
            status,
            ending: AtomicBool::new(false),
        });
        for message in [
            Message::Hello(serving.hello.clone()),
            Message::Status(Box::new(serving.status.now(self.instance))),
        ] {
            granary_core::mount_control::encode(&message).map_err(malformed)?;
        }
        self.state
            .send(State::Serving(Arc::clone(&serving)))
            .map_err(malformed)?;
        self.serving = Some(serving);
        Ok(())
    }
    /// Tells `gran status` from now on that the mount is closing. Nothing
    /// changes for `gran umount`.
    #[cfg(target_os = "linux")]
    pub(in crate::attach) fn mark_ending(&self) {
        if let Some(serving) = &self.serving {
            serving.ending.store(true, Ordering::Relaxed);
        }
    }
    pub(in crate::attach) fn finish(
        mut self,
        outcome: super::MountOutcome,
        report: Option<granary_client::ShutdownReport>,
    ) {
        let published_at = TokioSyncRuntime.now();
        let message = Message::Final {
            instance: self.instance,
            result: super::wire_result(outcome),
            report: report.map(super::wire_report),
        };
        let valid = self
            .serving
            .as_ref()
            .is_some_and(|serving| serving.hello.validate_final(&message).is_ok());
        self.state.send_replace(if valid {
            State::Final {
                message,
                published_at,
            }
        } else {
            State::Closing
        });
        if self
            .done
            .recv_timeout(
                DONE_BOUND.saturating_sub(
                    TokioSyncRuntime
                        .now()
                        .saturating_duration_since(published_at),
                ),
            )
            .is_ok()
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        self.state.send_replace(State::Closing);
    }
}

#[cfg(test)]
mod tests;
