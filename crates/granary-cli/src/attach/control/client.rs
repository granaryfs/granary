// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A single authenticated exchange; failures after Stop never retarget.
//!
//! `gran umount` and `gran status` share the way to the serving process. Only
//! [`exchange`] can send Stop.

use super::super::{MountOutcome, mount_status_line};
use super::{
    mount_result, peer_admitted, report_from_wire,
    transport::{Reader, Stream, Writer, malformed},
};
use granary_client::{SyncRuntime, TokioSyncRuntime};
use granary_core::mount_control::{Hello, Message, Mode, MountKey};
#[cfg(any(test, target_os = "linux"))]
use granary_core::mount_control::{Reject, Status};
use std::{io, time::Duration};
#[cfg(target_os = "linux")]
use tokio::net::UnixStream;

/// How long the serving process may take for one answer.
pub(in crate::attach) const HANDSHAKE_BOUND: Duration = Duration::from_secs(2);
const REPORT_ALLOWANCE: Duration = Duration::from_millis(35_500);

fn final_wait(hello: &Hello) -> Duration {
    let seconds = match &hello.mode {
        Mode::ReadOnly => 0,
        Mode::Writable { bound_seconds, .. } => *bound_seconds,
    };
    Duration::from_secs(seconds.into()).saturating_add(REPORT_ALLOWANCE)
}

fn unknown(hello: Option<&Hello>) -> String {
    match hello.map(|hello| &hello.mode) {
        Some(Mode::Writable { store, .. }) => format!(
            "gran umount: shutdown outcome unknown; preserve store {}; inspect the daemon's status",
            super::escaped_path(store)
        ),
        _ => "gran umount: shutdown outcome unavailable; inspect the daemon's status".into(),
    }
}

fn status(hello: &Hello, message: &Message) -> io::Result<(MountOutcome, String)> {
    hello.validate_final(message).map_err(malformed)?;
    let Message::Final { result, report, .. } = message else {
        return Err(malformed("expected Final"));
    };
    let outcome = mount_result(*result);
    let line = match &hello.mode {
        Mode::ReadOnly => mount_status_line("gran umount", None, outcome),
        Mode::Writable { store, .. } => {
            use std::os::unix::ffi::OsStrExt as _;
            mount_status_line(
                "gran umount",
                Some((
                    report.map(report_from_wire),
                    std::path::Path::new(std::ffi::OsStr::from_bytes(store)),
                )),
                outcome,
            )
        }
    };
    Ok((outcome, line))
}

/// The first message of the serving process, which must be the mount's owner.
async fn greeting<R: SyncRuntime, S: Stream>(
    stream: &mut S,
    reader: &mut Reader,
    owner: u32,
    admitted: u32,
    deadline: tokio::time::Instant,
    runtime: &R,
) -> io::Result<Message> {
    if !peer_admitted(stream.peer_uid(), owner, admitted) {
        return Err(malformed(
            "refusing: control server peer uid mismatch or unavailable",
        ));
    }
    runtime
        .timeout_at(deadline, reader.read(stream))
        .await
        .map_err(|_| malformed("control Hello deadline"))?
}

/// What came back from a serving process.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug)]
pub(in crate::attach) enum Reply {
    /// It named the mount that was asked for.
    Status(Mode, Box<Status>),
    /// It says that its mount is not served yet.
    Starting,
    /// It says that its mount is shutting down.
    Closing,
    /// No usable answer. This proves nothing about the process.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only the real connection on Linux gives it")
    )]
    None,
}

/// Asks one question and stops nothing. The deadline is for all of it.
///
/// # Cancellation safety
/// Dropping the future closes the connection. The serving process then forgets
/// it.
#[cfg(any(test, target_os = "linux"))]
async fn question<R: SyncRuntime, S: Stream>(
    mut stream: S,
    key: MountKey,
    mark: u32,
    owner: u32,
    admitted: u32,
    deadline: tokio::time::Instant,
    runtime: &R,
) -> io::Result<Reply> {
    let mut reader = Reader::default();
    let hello = match greeting(&mut stream, &mut reader, owner, admitted, deadline, runtime).await?
    {
        Message::Hello(hello) if hello.key == key => hello,
        Message::Reject(Reject::Starting) => return Ok(Reply::Starting),
        _ => return Err(malformed("expected the Hello of this mount")),
    };
    let mut ask = Writer::new(&Message::AskStatus {
        instance: hello.instance,
        key,
        mark,
    })?;
    let answer = async {
        ask.write(&mut stream).await?;
        reader.read(&mut stream).await
    };
    match runtime
        .timeout_at(deadline, answer)
        .await
        .map_err(|_| malformed("status deadline"))??
    {
        Message::Status(status)
            if status.instance == hello.instance
                && (status.publication.is_none()
                    || matches!(hello.mode, Mode::Writable { .. })) =>
        {
            Ok(Reply::Status(hello.mode, status))
        }
        Message::Reject(Reject::Closing) => Ok(Reply::Closing),
        _ => Err(malformed("expected the status of this mount")),
    }
}

/// # Cancellation safety
/// The caller closes this stream on error or cancellation. After a partial
/// Stop or a lost Accepted, nothing connects again or sends another stop
/// request. A mount by name may still be removed then, but only once the
/// daemon has let go of its lock.
pub(super) async fn exchange<R: SyncRuntime, S: Stream>(
    mut stream: S,
    key: MountKey,
    owner: u32,
    admitted: u32,
    handshake: tokio::time::Instant,
    runtime: &R,
    report: &dyn Fn(String),
) -> io::Result<MountOutcome> {
    let mut reader = Reader::default();
    let first = greeting(
        &mut stream,
        &mut reader,
        owner,
        admitted,
        handshake,
        runtime,
    )
    .await;
    let initial = match first {
        Ok(Message::Hello(hello)) if hello.key == key => Ok(hello),
        Ok(Message::Hello(_)) => Err(malformed("refusing: control mount identity mismatch")),
        Ok(_) => Err(malformed("refusing: expected control Hello")),
        Err(error) => Err(error),
    };
    let hello = match initial {
        Ok(hello) => hello,
        Err(error) => {
            report(unknown(None));
            return Err(error);
        }
    };
    let stop_start = runtime.now();
    let result = async {
        let accepted_deadline = stop_start
            .checked_add(HANDSHAKE_BOUND)
            .ok_or_else(|| malformed("control deadline overflow"))?;
        let final_deadline = stop_start
            .checked_add(final_wait(&hello))
            .ok_or_else(|| malformed("control deadline overflow"))?;
        let mut stop = Writer::new(&Message::Stop {
            instance: hello.instance,
            key,
        })?;
        runtime
            .timeout_at(accepted_deadline, stop.write(&mut stream))
            .await
            .map_err(|_| malformed("control Stop deadline"))??;
        let accepted = runtime
            .timeout_at(accepted_deadline, reader.read(&mut stream))
            .await
            .map_err(|_| malformed("control Accepted deadline"))??;
        if accepted != Message::Accepted(hello.instance) {
            return Err(malformed("refusing: expected matching control Accepted"));
        }
        let final_message = runtime
            .timeout_at(final_deadline, reader.read(&mut stream))
            .await
            .map_err(|_| malformed("control Final deadline"))??;
        let (outcome, line) = status(&hello, &final_message)?;
        report(line);
        Ok(outcome)
    }
    .await;
    if result.is_err() {
        report(unknown(Some(&hello)));
    }
    result
}

/// The checked socket of the serving process of one mount.
///
/// An error of its functions says too whether the process is certainly not
/// there.
#[cfg(target_os = "linux")]
struct Socket {
    directory: super::endpoint::Directory,
    name: String,
    path: std::path::PathBuf,
    meta: std::fs::Metadata,
}

#[cfg(target_os = "linux")]
impl Socket {
    /// Finds the socket for `mount` at `target`. It only looks at files, which
    /// no deadline can end.
    fn find(
        target: &std::path::Path,
        mount: &super::super::mount_table::ControlMount,
    ) -> Result<Self, (bool, io::Error)> {
        let missing = |error: io::Error| (error.kind() == io::ErrorKind::NotFound, error);
        let directory = super::endpoint::Directory::open(mount.owner, false).map_err(missing)?;
        let namespace = (mount.key.namespace_dev, mount.key.namespace_ino);
        let name = super::endpoint::socket_name(namespace, target);
        let (path, meta) = directory
            .connect_path(&name, mount.owner)
            .map_err(missing)?;
        #[cfg(test)]
        super::testkit::after_socket_search();
        Ok(Self {
            directory,
            name,
            path,
            meta,
        })
    }

    /// # Cancellation safety
    /// Dropping the future closes the connection.
    async fn connect(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<UnixStream, (bool, io::Error)> {
        // With a full queue, the kernel refuses at once. But it looks for the
        // path inside this call, and no deadline can end a look at a disk that
        // hangs.
        let stream = TokioSyncRuntime
            .timeout_at(deadline, UnixStream::connect(&self.path))
            .await
            .map_err(|_| (false, malformed("control connect deadline")))?
            .map_err(|error| {
                let absent = self
                    .directory
                    .connection_absent(&self.name, &self.meta, &error);
                (absent, error)
            })?;
        self.directory
            .recheck_socket(&self.name, &self.meta)
            .map_err(|error| (false, error))?;
        Ok(stream)
    }
}

/// One mount to ask, with the random number that it carries.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub(in crate::attach) struct Asked<'a> {
    pub target: &'a std::path::Path,
    pub mount: super::super::mount_table::ControlMount,
    pub mark: u32,
}

/// How many mounts are asked at once. More than that could use up the open files
/// of this process.
#[cfg(target_os = "linux")]
const ASKED_AT_ONCE: usize = 256;

/// Asks the serving processes of all these mounts, in groups. Each group has one
/// limit for finding its sockets and for all its answers. The answers have the
/// same order.
#[cfg(target_os = "linux")]
pub(in crate::attach) fn ask(mounts: &[Asked<'_>], admitted: u32) -> io::Result<Vec<Reply>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut replies = Vec::with_capacity(mounts.len());
    for mounts in mounts.chunks(ASKED_AT_ONCE) {
        replies.extend(runtime.block_on(async {
            let deadline = TokioSyncRuntime
                .now()
                .checked_add(HANDSHAKE_BOUND)
                .ok_or_else(|| malformed("status deadline overflow"))?;
            let ask = async |asked: &Asked<'_>| {
                let Ok(socket) = Socket::find(asked.target, &asked.mount) else {
                    return Reply::None;
                };
                let Ok(stream) = socket.connect(deadline).await else {
                    return Reply::None;
                };
                question(
                    stream,
                    asked.mount.key,
                    asked.mark,
                    asked.mount.owner,
                    admitted,
                    deadline,
                    &TokioSyncRuntime,
                )
                .await
                .unwrap_or(Reply::None)
            };
            Ok::<_, io::Error>(all(mounts.iter().map(ask)).await)
        })?);
    }
    Ok(replies)
}

/// Drives all futures to their ends at the same time.
///
/// # Cancellation safety
/// Dropping this future drops all of them.
#[cfg(target_os = "linux")]
async fn all<F: Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    use std::task::Poll;
    let mut running: Vec<_> = futures.map(|future| Ok(Box::pin(future))).collect();
    std::future::poll_fn(|cx| {
        let mut waiting = false;
        for slot in &mut running {
            if let Ok(future) = slot {
                match future.as_mut().poll(cx) {
                    Poll::Ready(output) => *slot = Err(output),
                    Poll::Pending => waiting = true,
                }
            }
        }
        if waiting {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    running.into_iter().filter_map(Result::err).collect()
}

#[derive(Debug)]
pub(in crate::attach) struct Failure {
    pub absent_before_stop: bool,
}

#[cfg(target_os = "linux")]
pub(in crate::attach) fn umount(
    target: &std::path::Path,
    mount: super::super::mount_table::ControlMount,
    admitted: u32,
    report: &dyn Fn(String),
) -> Result<MountOutcome, Failure> {
    let exchange_started = std::cell::Cell::new(false);
    let result = (|| {
        let socket = Socket::find(target, &mount)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| (false, error))?;
        runtime.block_on(async {
            let deadline = TokioSyncRuntime
                .now()
                .checked_add(HANDSHAKE_BOUND)
                .ok_or_else(|| (false, malformed("control handshake deadline overflow")))?;
            let stream = socket.connect(deadline).await?;
            exchange_started.set(true);
            exchange(
                stream,
                mount.key,
                mount.owner,
                admitted,
                deadline,
                &TokioSyncRuntime,
                report,
            )
            .await
            .map_err(|error| (false, error))
        })
    })();
    result.map_err(|(absent_before_stop, error)| {
        report(format!("gran umount: {error}"));
        if !exchange_started.get() {
            report(unknown(None));
        }
        Failure { absent_before_stop }
    })
}

#[cfg(test)]
mod tests;
