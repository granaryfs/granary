// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::{mounted, stop_mount};
use tokio::io::{AsyncBufReadExt as _, BufReader, Lines};
use tokio::process::{Child, ChildStderr, Command};
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;

use super::super::GranProcess;
use super::linux_tree::LinuxTree;
use super::own_mount::{self, OwnMount};
use super::{MountHost, MountSession, require_mount_absent};

const STARTUP: Duration = Duration::from_mins(1);
const SHUTDOWN: Duration = Duration::from_secs(30);

fn mount_command(executable: &Path, args: &[OsString], private: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .args(args)
        .env_clear()
        .env("HOME", private)
        .env("LC_ALL", "C")
        .env(
            "PATH",
            // Only the directories granary-fuse's detach fallback searches for
            // fusermount3, so a helper the child mounts with can also detach it.
            "/usr/bin:/bin",
        )
        .env("RUST_LOG", "warn")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

impl MountHost for GranProcess {
    type Session<'a> = ProcessMount;

    #[expect(
        clippy::disallowed_methods,
        reason = "measure elapsed startup time of the Linux verifier child"
    )]
    fn start(&mut self, args: &[OsString], private: &Path) -> io::Result<ProcessMount> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let mut child =
            runtime.block_on(async { mount_command(&self.executable, args, private).spawn() })?;
        let lines = child
            .stderr
            .take()
            .map(|stderr| BufReader::new(stderr).lines());
        Ok(ProcessMount {
            runtime,
            child,
            lines,
            started: Instant::now(),
            own_mount: None,
        })
    }
}

/// A verifier's foreground gran child and its report pipe.
#[derive(Debug)]
pub struct ProcessMount {
    runtime: Runtime,
    child: Child,
    lines: Option<Lines<BufReader<ChildStderr>>>,
    started: Instant,
    own_mount: Option<OwnMount>,
}

impl ProcessMount {
    fn drain_reports(&mut self) {
        if let Some(mut lines) = self.lines.take() {
            self.runtime.spawn(async move {
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = writeln!(io::stderr().lock(), "{line}");
                }
            });
        }
    }

    fn confirm_unmounted(mountpoint: &Path, own: Option<&OwnMount>) -> io::Result<()> {
        // It can be at another path, for example after a parent was renamed.
        require_mount_absent(mounted(mountpoint), || {
            own.map_or(Ok(false), OwnMount::is_present)
        })
    }
}

impl MountSession for ProcessMount {
    type Tree = LinuxTree;

    fn next_report(&mut self) -> io::Result<Option<String>> {
        let remaining = STARTUP.saturating_sub(self.started.elapsed());
        let timed_out =
            || io::Error::new(io::ErrorKind::TimedOut, "mount never reported readiness");
        if remaining.is_zero() {
            return Err(timed_out());
        }
        let lines = self
            .lines
            .as_mut()
            .ok_or_else(|| io::Error::other("missing gran report pipe"))?;
        let line = self.runtime.block_on(async {
            timeout(remaining, lines.next_line())
                .await
                .map_err(|_| timed_out())?
        })?;
        if let Some(line) = &line {
            writeln!(io::stderr().lock(), "{line}")?;
        }
        Ok(line)
    }

    fn wait_visible(&mut self, mountpoint: &Path) -> io::Result<LinuxTree> {
        loop {
            self.poll_reports(Duration::ZERO)?;
            if let Some(status) = self.child.try_wait()? {
                return Err(io::Error::other(format!(
                    "mount exited before becoming visible: {status}"
                )));
            }
            if let Some(mount) = mounted(mountpoint)? {
                self.own_mount = Some(OwnMount::new(mount.clone(), mountpoint));
                return Ok(LinuxTree {
                    mountpoint: mountpoint.to_path_buf(),
                    mount,
                });
            }
            let remaining = STARTUP.saturating_sub(self.started.elapsed());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "mount never became visible",
                ));
            }
            self.poll_reports(remaining.min(Duration::from_millis(50)))?;
        }
    }

    fn poll_reports(&mut self, wait: Duration) -> io::Result<()> {
        let lines = self
            .lines
            .as_mut()
            .ok_or_else(|| io::Error::other("missing gran report pipe"))?;
        self.runtime.block_on(async {
            match timeout(wait, async {
                loop {
                    let line = lines
                        .next_line()
                        .await
                        .map_err(|error| io::Error::other(format!("read mount report: {error}")))?
                        .ok_or_else(|| {
                            io::Error::other("mount closed its report pipe after readiness")
                        })?;
                    writeln!(io::stderr().lock(), "{line}")?;
                }
            })
            .await
            {
                Ok(result) => result,
                Err(_) => Ok(()),
            }
        })
    }

    fn stop(&mut self, mountpoint: &Path) -> io::Result<()> {
        self.drain_reports();
        self.runtime.block_on(async {
            let already_exited = self.child.try_wait();
            let stopped = timeout(SHUTDOWN, stop_mount(&mut self.child))
                .await
                .map_err(io::Error::other)
                .and_then(|status| status);
            let status = match stopped {
                Ok(status) => status,
                Err(error) => {
                    // Reap even when graceful teardown fails.
                    self.child.kill().await.map_err(|kill| {
                        io::Error::other(format!("{error}; could not kill and reap gran: {kill}"))
                    })?;
                    return Err(error);
                }
            };
            Self::confirm_unmounted(mountpoint, self.own_mount.as_ref())?;
            if self.own_mount.is_some() && (already_exited?.is_some() || !status.success()) {
                return Err(io::Error::other(format!(
                    "verification mount exited unexpectedly: {status}"
                )));
            }
            Ok(())
        })
    }

    fn detach(&mut self, mountpoint: &Path) -> io::Result<()> {
        own_mount::detach(self.own_mount.as_ref(), mountpoint)?;
        Self::confirm_unmounted(mountpoint, self.own_mount.as_ref())
    }
}

#[cfg(test)]
mod tests;
