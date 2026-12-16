// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigSet, SigmaskHow, Signal};

use super::{MountSession, MountedEntry, MountedTree};
use crate::nix_release::plan::ClosurePlan;
use crate::nix_release::release::{
    CheckedFile, DESCRIPTOR_FILE, ReleaseReport, hash_bytes, hash_reader,
};

const REPORT_POLL: Duration = Duration::from_millis(50);

pub(super) struct Deadlines {
    pub(super) idle: Duration,
    pub(super) total: Duration,
}

struct Progress {
    deadlines: Deadlines,
    started: Instant,
    last_io: Mutex<Option<Instant>>,
}

impl Progress {
    #[expect(
        clippy::disallowed_methods,
        reason = "measure independent verifier I/O and elapsed wall-clock deadlines"
    )]
    fn remaining(&self, completed_io: bool) -> io::Result<Duration> {
        let mut state = self
            .last_io
            .lock()
            .map_err(|_| io::Error::other("verification progress state poisoned"))?;
        let last_io = state.ok_or_else(|| io::Error::other("verification walk canceled"))?;
        let now = Instant::now();
        let total = self.deadlines.total.saturating_sub(now - self.started);
        let idle = self.deadlines.idle.saturating_sub(now - last_io);
        if total.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "verification walk deadline expired",
            ));
        }
        if idle.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "verification walk made no I/O progress",
            ));
        }
        if completed_io {
            *state = Some(now);
            Ok(total.min(self.deadlines.idle))
        } else {
            Ok(total.min(idle))
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "supervise blocking verification from outside the FUSE worker"
)]
pub(super) fn supervise_walk<S: MountSession>(
    session: &mut S,
    tree: S::Tree,
    plan: &ClosurePlan,
    report: &ReleaseReport,
    deadlines: Deadlines,
) -> Result<(), String> {
    let started = Instant::now();
    let progress = Arc::new(Progress {
        deadlines,
        started,
        last_io: Mutex::new(Some(started)),
    });
    let worker_progress = Arc::clone(&progress);
    let report = report.clone();
    let descriptor = plan.descriptor_bytes();
    let (done, result) = mpsc::channel();
    // Joining a stalled filesystem worker would prevent the caller from
    // stopping the mount. Stopping the FUSE child releases pending requests.
    // The detached worker can outlive verification. Inherit a blocked mask
    // so the caller handles stop signals even during final exit.
    let mut stop_signals = SigSet::from(Signal::SIGINT);
    stop_signals.add(Signal::SIGTERM);
    let caller_mask = stop_signals
        .thread_swap_mask(SigmaskHow::SIG_BLOCK)
        .map_err(|error| format!("block stop signals for verification worker: {error}"))?;
    let worker = std::thread::Builder::new()
        .name("granary-verify-mount".into())
        .spawn(move || {
            let checked = verify_tree(&tree, &report, &descriptor, &worker_progress);
            let _ = done.send(checked);
        });
    caller_mask.thread_set_mask().map_err(|error| {
        format!("restore stop signal mask after starting verification worker: {error}")
    })?;
    worker.map_err(|error| format!("start verification walk: {error}"))?;

    let checked = (|| {
        loop {
            match result.try_recv() {
                Ok(verified) => {
                    session.poll_reports(Duration::ZERO)?;
                    return verified;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(io::Error::other("verification walk worker stopped"));
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
            let wait = progress.remaining(false)?.min(REPORT_POLL);
            session.poll_reports(wait)?;
        }
    })();
    if let Ok(mut state) = progress.last_io.lock() {
        *state = None;
    }
    checked.map_err(|error| error.to_string())
}

enum Expected<'a> {
    Directory,
    File(&'a CheckedFile),
}

struct Walk<'a, T> {
    tree: &'a T,
    expected: BTreeMap<&'a Path, Expected<'a>>,
    descriptor: &'a [u8],
    progress: &'a Progress,
}

fn verify_tree<T: MountedTree>(
    tree: &T,
    report: &ReleaseReport,
    descriptor: &[u8],
    progress: &Progress,
) -> io::Result<()> {
    progress.remaining(false)?;
    let root = tree.open_root()?;
    progress.remaining(true)?;
    let mut expected = BTreeMap::new();
    for file in report.files() {
        let path = Path::new(&file.path);
        expected.insert(path, Expected::File(file));
        for parent in path
            .ancestors()
            .skip(1)
            .filter(|path| !path.as_os_str().is_empty())
        {
            expected.entry(parent).or_insert(Expected::Directory);
        }
    }
    let mut walk = Walk {
        tree,
        expected,
        descriptor,
        progress,
    };
    walk.directory(&root, Path::new(""))?;
    if let Some((path, _)) = walk.expected.first_key_value() {
        return Err(io::Error::other(format!(
            "{}: missing checked entry",
            path.display()
        )));
    }
    Ok(())
}

impl<T: MountedTree> Walk<'_, T> {
    fn directory(&mut self, directory: &T::Directory, relative: &Path) -> io::Result<()> {
        self.progress.remaining(false)?;
        self.tree.children(directory, |name| {
            self.progress.remaining(true)?;
            if Path::new(name).file_name() != Some(name) {
                return Err(io::Error::other("invalid child name in verification tree"));
            }
            let child = relative.join(name);
            self.entry(directory, name, &child)
                .map_err(|error| io::Error::other(format!("{}: {error}", child.display())))
        })?;
        self.progress.remaining(true)?;
        Ok(())
    }

    fn entry(
        &mut self,
        directory: &T::Directory,
        name: &std::ffi::OsStr,
        relative: &Path,
    ) -> io::Result<()> {
        let entry = self.tree.open_child(directory, name)?;
        self.progress.remaining(true)?;
        match (self.expected.remove(relative), entry) {
            (Some(Expected::Directory), MountedEntry::Directory(dir)) => {
                self.directory(&dir, relative)
            }
            (Some(Expected::File(file)), MountedEntry::File(reader, len)) => verify_file(
                file,
                ProgressReader(reader, self.progress),
                len,
                self.descriptor,
            ),
            (Some(_), _) => Err(io::Error::other("entry type differs from checked release")),
            (None, _) => Err(io::Error::other("unexpected entry")),
        }
    }
}

struct ProgressReader<'a, R>(R, &'a Progress);

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.1.remaining(false)?;
        let read = self.0.read(bytes)?;
        self.1.remaining(true)?;
        Ok(read)
    }
}

fn verify_file(
    file: &CheckedFile,
    reader: impl Read,
    len: u64,
    descriptor: &[u8],
) -> io::Result<()> {
    let contents_error = || io::Error::other("SHA-256 or length differs from checked release");
    if len != file.len {
        return Err(contents_error());
    }
    let content = if file.path == DESCRIPTOR_FILE {
        let mut bytes = Vec::new();
        reader
            .take(file.len.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes != descriptor {
            return Err(io::Error::other("descriptor bytes differ from the plan"));
        }
        Some(hash_bytes(&bytes))
    } else {
        hash_reader(reader, file.len)?
    };
    if content != Some((file.sha256, file.len)) {
        return Err(contents_error());
    }
    Ok(())
}
