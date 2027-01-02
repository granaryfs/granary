// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Ownership of read replies deferred by the read-only adapter.

use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use granary_core::hash::GrainId;
use granary_core::manifest::FileGrains;
use granary_vfs::{GrainFetch, GrainUnavailable, Version, read_at};

use super::{ReplyError, WorkerPanic, errno};
use crate::{READ_DOWNLOAD_WORKERS, ReadContent, ReadGrain, ReadPass};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

type Reply = Box<dyn FnOnce(Result<Vec<u8>, ReplyError>) + Send>;

#[derive(Debug)]
pub(super) struct ReadFile {
    version: Arc<dyn Version>,
    grains: FileGrains,
    size: u64,
}

struct Read {
    file: Arc<ReadFile>,
    offset: u64,
    size: u32,
    reply: Option<Reply>,
    accounted: u32,
    // None before parking, then the result of the joined download.
    resumed: Option<bool>,
}

const _: () = assert!(std::mem::size_of::<Read>() <= 256);

impl Read {
    /// Sends the terminal result once, leaving no work for drop.
    fn finish(&mut self, result: Result<Vec<u8>, ReplyError>) {
        if let Some(reply) = self.reply.take() {
            reply(result);
        }
    }
}

impl Drop for Read {
    fn drop(&mut self) {
        self.finish(Err(fuser::Errno::EIO.into()));
    }
}

/// Runs the ordinary byte reader against the local caches or download path.
struct ReadFetch<'a> {
    content: &'a dyn ReadContent,
    pass: ReadPass,
    index: u32,
    accounted: u32,
    incomplete: Option<ReadGrain>,
}

impl GrainFetch for ReadFetch<'_> {
    fn grain(&mut self, id: &GrainId, size: u32) -> Result<Vec<u8>, GrainUnavailable> {
        let pass = match self.pass {
            ReadPass::Local => ReadPass::Local,
            ReadPass::Download { may_park, .. } => ReadPass::Download {
                may_park,
                replay: self.index < self.accounted,
            },
        };
        match self.content.fetch_grain(id, size, pass)? {
            ReadGrain::Ready(bytes) => {
                self.index = self.index.saturating_add(1);
                Ok(bytes)
            }
            incomplete => {
                if matches!(incomplete, ReadGrain::Pending(_)) {
                    self.index = self.index.saturating_add(1);
                }
                self.incomplete = Some(incomplete);
                Err(GrainUnavailable::new("mount read awaiting grain"))
            }
        }
    }
}

#[derive(Default)]
struct Line {
    stopped: bool,
    ready: VecDeque<Read>,
    parked: BTreeMap<u64, Read>,
    next_park: u64,
}

struct ReadQueue {
    line: Mutex<Line>,
    changed: Condvar,
    stopping: Condvar,
    content: Box<dyn ReadContent>,
    panic: Arc<WorkerPanic>,
    stop_downloads: Box<dyn Fn() + Send + Sync>,
}

impl ReadQueue {
    /// Recovers ownership of pending replies even after a panic.
    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes the line and wakes the workers and the waiting-reply thread.
    fn stop(&self) {
        {
            let mut line = self.line();
            line.stopped = true;
            self.changed.notify_all();
            self.stopping.notify_one();
        }
        // Every caller signals stop before returning, even if another has closed the line.
        (self.stop_downloads)();
    }

    /// Waits for stop and attempts every waiting reply outside the queue lock.
    fn discard(&self) {
        let (ready, parked) = {
            let mut line = self
                .stopping
                .wait_while(self.line(), |line| !line.stopped)
                .unwrap_or_else(PoisonError::into_inner);
            (
                std::mem::take(&mut line.ready),
                std::mem::take(&mut line.parked),
            )
        };
        for read in ready.into_iter().chain(parked.into_values()) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _watch = self.panic.watch();
                drop(read);
            }));
        }
    }

    /// Queues a cold read or drops it for an error reply after stop or panic.
    fn push(&self, read: Read) {
        let mut line = self.line();
        if !line.stopped && !self.panic.seen() {
            line.ready.push_back(read);
            self.changed.notify_one();
        }
    }

    /// Takes the oldest ready read, sleeping without holding the queue lock.
    fn pop(&self) -> Option<Read> {
        let mut line = self
            .changed
            .wait_while(self.line(), |line| {
                !line.stopped && !self.panic.seen() && line.ready.is_empty()
            })
            .unwrap_or_else(PoisonError::into_inner);
        if line.stopped || self.panic.seen() {
            return None;
        }
        let read = line.ready.pop_front();
        if line.ready.is_empty() && line.ready.capacity() > READ_DOWNLOAD_WORKERS {
            line.ready = VecDeque::new();
        }
        read
    }

    /// Requeues a waiter with only the status of the joined download.
    fn resume(&self, id: u64, succeeded: bool) {
        let mut line = self.line();
        if line.stopped {
            return;
        }
        if let Some(mut read) = line.parked.remove(&id) {
            read.resumed = Some(succeeded);
            line.ready.push_back(read);
            self.changed.notify_one();
        }
    }

    /// Runs one pass and drops its partial output and plan before returning a miss.
    fn read(
        &self,
        read: &mut Read,
        pass: ReadPass,
    ) -> Result<Result<Vec<u8>, ReplyError>, ReadGrain> {
        // The caller still owns the reply when this watch records an unwind.
        let _watch = self.panic.watch();
        let mut fetch = ReadFetch {
            content: self.content.as_ref(),
            pass,
            index: 0,
            accounted: read.accounted,
            incomplete: None,
        };
        let result = read_at(
            &*read.file.version,
            &mut fetch,
            &read.file.grains,
            read.file.size,
            read.offset,
            read.size,
        );
        read.accounted = read.accounted.max(fetch.index);
        match fetch.incomplete {
            Some(incomplete) => Err(incomplete),
            None => Ok(result.map_err(|error| errno(error).into())),
        }
    }

    /// Processes ready reads, allowing only the first worker pass to park.
    fn run(self: &Arc<Self>) {
        while let Some(mut read) = self.pop() {
            if read.resumed == Some(false) {
                continue;
            }
            let pass = ReadPass::Download {
                may_park: read.resumed.is_none(),
                replay: false,
            };
            match self.read(&mut read, pass) {
                Ok(result) if !self.line().stopped => read.finish(result),
                Err(ReadGrain::Pending(subscribe)) if read.resumed.is_none() => {
                    let id = {
                        let mut line = self.line();
                        if line.stopped || self.panic.seen() {
                            continue;
                        }
                        let id = line.next_park;
                        let Some(next) = id.checked_add(1) else {
                            continue;
                        };
                        line.next_park = next;
                        line.parked.insert(id, read);
                        id
                    };
                    let queue = Arc::downgrade(self);
                    subscribe(Box::new(move |succeeded| {
                        if let Some(queue) = queue.upgrade() {
                            queue.resume(id, succeeded);
                        }
                    }));
                }
                _ => drop(read),
            }
        }
    }
}

/// The adapter owns the threads and closes admission before checking their exits.
pub(super) struct ReadPool {
    queue: Arc<ReadQueue>,
    workers: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for ReadPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadPool")
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

impl ReadPool {
    /// Starts the download and waiting-reply threads before FUSE accepts reads.
    pub(super) fn new(
        mut content: Box<dyn ReadContent>,
        panic: Arc<WorkerPanic>,
        stop_downloads: Box<dyn Fn() + Send + Sync>,
    ) -> std::io::Result<Self> {
        let worker_panic = Arc::clone(&panic);
        content.set_panic_notify(Box::new(move || worker_panic.record_panic()));
        let mut pool = Self {
            queue: Arc::new(ReadQueue {
                line: Mutex::new(Line::default()),
                changed: Condvar::new(),
                stopping: Condvar::new(),
                content,
                panic,
                stop_downloads,
            }),
            workers: Vec::with_capacity(READ_DOWNLOAD_WORKERS + 1),
        };
        let queue = Arc::clone(&pool.queue);
        pool.workers.push(
            thread::Builder::new()
                .name("mount-read-stop".into())
                .spawn(move || queue.discard())?,
        );
        for _ in 0..READ_DOWNLOAD_WORKERS {
            let queue = Arc::clone(&pool.queue);
            let thread = thread::Builder::new()
                .name("mount-download".into())
                .spawn(move || {
                    let ended = catch_unwind(AssertUnwindSafe(|| {
                        let _watch = queue.panic.watch();
                        queue.run();
                    }));
                    if ended.is_err() {
                        queue.stop();
                    }
                })?;
            pool.workers.push(thread);
        }
        Ok(pool)
    }

    /// Returns a stop hook with no ownership of the cache or download threads.
    pub(super) fn stop_hook(&self) -> impl Fn() + Send + Sync + use<> {
        let queue: Weak<ReadQueue> = Arc::downgrade(&self.queue);
        move || {
            if let Some(queue) = queue.upgrade() {
                queue.stop();
            }
        }
    }

    /// Stops the pool and reports whether every join completed within the budget.
    #[expect(
        clippy::disallowed_methods,
        reason = "real mount teardown uses elapsed monotonic time outside the simulated reader"
    )]
    pub(super) fn drain(&mut self) -> bool {
        let started = Instant::now();
        self.queue.stop();
        while self.workers.iter().any(|thread| !thread.is_finished()) {
            if started.elapsed() >= DRAIN_TIMEOUT {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        for thread in self.workers.drain(..) {
            let _ = thread.join();
        }
        started.elapsed() < DRAIN_TIMEOUT
    }
}

impl Drop for ReadPool {
    /// Stops admission on startup failure and on ordinary adapter drop.
    fn drop(&mut self) {
        self.queue.stop();
    }
}

impl<B: super::MountBackend> super::GranaryFs<B> {
    /// Pins the file description before releasing the adapter gate.
    fn resolve_open_file(
        &self,
        ino: fuser::INodeNo,
        fh: fuser::FileHandle,
    ) -> Result<Arc<ReadFile>, ReplyError> {
        self.write_inner(|inner| {
            let key = u64::from(ino);
            if !inner
                .handles
                .matches(u64::from(fh), key, granary_vfs::HandleKind::File)
            {
                return Err(fuser::Errno::EBADF.into());
            }
            if let Some(file) = inner.read_files.get(&key).and_then(Weak::upgrade) {
                return Ok(file);
            }
            let (version, entry) = self.resolve_own_entry(inner, key).map_err(errno)?;
            let granary_core::manifest::EntryKind::File { size, grains, .. } = entry.kind else {
                return Err(fuser::Errno::EIO.into());
            };
            let file = Arc::new(ReadFile {
                version: version.reader,
                grains,
                size,
            });
            inner.read_files.insert(key, Arc::downgrade(&file));
            Ok(file)
        })
    }

    /// Replies on the caller when local content suffices and queues a miss.
    pub(super) fn dispatch_read(
        &self,
        pool: &ReadPool,
        ino: fuser::INodeNo,
        fh: fuser::FileHandle,
        offset: u64,
        size: u32,
        reply: impl FnOnce(Result<Vec<u8>, fuser::Errno>) + Send + 'static,
    ) {
        let _scope = self.begin(crate::Callback::Read);
        let observer = self.observer.clone();
        let observation = observer
            .as_ref()
            .and_then(|observer| observer.captured(crate::Callback::Read));
        let panic = self.worker_panic.clone();
        let finish = move |result: Result<Vec<u8>, ReplyError>| {
            let result = if panic.seen() {
                Err(fuser::Errno::EIO.into())
            } else {
                result
            };
            let outcome = result
                .as_ref()
                .err()
                .copied()
                .map_or(crate::CallbackOutcome::Ok, ReplyError::outcome);
            reply(result.map_err(ReplyError::errno));
            if let Some(observation) = observation {
                observation.completed(outcome);
            }
            if let Some(observer) = observer {
                observer.deferred_completed(crate::Callback::Read, outcome);
            }
        };
        if pool.queue.line().stopped {
            finish(Err(fuser::Errno::EIO.into()));
            return;
        }
        let file = match self.resolve_open_file(ino, fh) {
            Ok(file) => file,
            Err(error) => {
                finish(Err(error));
                return;
            }
        };
        #[cfg(feature = "conformance-breakage")]
        let finish = {
            let truncate = self.breakage == Some(crate::Breakage::TruncateRead)
                && offset.saturating_add(u64::from(size)) >= file.size;
            move |result: Result<Vec<u8>, ReplyError>| {
                finish(result.map(|bytes| super::truncate_read(bytes, truncate)));
            }
        };
        // Keep the terminal reply through the probe so unwinding completes it too.
        let mut read = Read {
            file,
            offset,
            size,
            reply: Some(Box::new(finish)),
            accounted: 0,
            resumed: None,
        };
        match pool.queue.read(&mut read, ReadPass::Local) {
            Ok(result) if !pool.queue.line().stopped => read.finish(result),
            Ok(_) => read.finish(Err(fuser::Errno::EIO.into())),
            Err(_) => pool.queue.push(read),
        }
    }
}

#[cfg(test)]
mod tests;
