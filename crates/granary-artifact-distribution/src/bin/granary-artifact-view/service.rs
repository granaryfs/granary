// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;
use std::convert::Infallible;
use std::fs;
use std::future::{Future, pending, poll_fn};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{ExitStatus, Stdio};
use std::task::Poll;
use std::time::Duration;

use granary_artifact_distribution::{
    Catalog, Receipt, check_report, digest_hex, mounted, notify_ready, read_bounded, stop_mount,
    unix_time,
};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStderr, Command};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{sleep, timeout};

use super::runtime::Runtime;
use super::verify::{mount_volume, probe_path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    origin: String,
    publisher_key: String,
    endpoint: String,
    tls_pin: String,
    probe: String,
    probe_digest: String,
}

pub(super) async fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--version" => writeln!(
            io::stdout().lock(),
            concat!("granary-artifact-view ", env!("CARGO_PKG_VERSION")),
        ),
        [flag, id] if flag == "--cleanup" => {
            let runtime = Runtime::open(instance(id)?)?;
            let view = runtime.unpublish();
            let source = runtime.detach_source();
            view.and(source)?;
            runtime.retire()
        }
        [flag, id, probe, digest] if flag == "--verify-tree" => {
            let runtime = Runtime::open(instance(id)?)?;
            scan_tree(&runtime.source)?;
            let path = probe_path(&runtime.source, instance(probe)?)?;
            if digest_file(&path)? != instance(digest)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "verified mount readiness probe differs",
                ));
            }
            Ok(())
        }
        [flag, path] if flag == "--digest-file" => {
            writeln!(io::stdout().lock(), "{}", digest_file(Path::new(path))?)
        }
        [id, config, gran, catalog] => {
            let id = instance(id)?;
            let runtime = Runtime::open(id)?;
            let receipt = Catalog::new(PathBuf::from(catalog)).receipt(id, unix_time()?)?;
            let config: Config = serde_json::from_slice(&read_bounded(Path::new(config))?)?;
            if !config
                .probe_digest
                .strip_prefix("blake3:")
                .is_some_and(digest_hex)
                || !config.endpoint.starts_with("https://")
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid endpoint or probe digest",
                ));
            }
            if config.origin != receipt.origin || config.publisher_key != receipt.publisher {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "receipt is outside configured origin or publisher trust",
                ));
            }
            probe_path(&runtime.source, &config.probe)?;
            let cache = Path::new("/var/cache/granary-artifact-views").join(id);
            if std::env::var_os("CACHE_DIRECTORY").as_deref() != Some(cache.as_os_str())
                || !Path::new(gran).is_absolute()
            {
                return Err(io::Error::other(
                    "expected a managed cache directory and absolute gran path",
                ));
            }
            if std::env::var_os("NOTIFY_SOCKET").is_none() {
                return Err(io::Error::other("expected a systemd readiness socket"));
            }
            runtime.prepare()?;
            supervise(&runtime, &receipt, &config, Path::new(gran), &cache).await
        }
        _ => Err(io::Error::other(
            "usage: granary-artifact-view ID CONFIG GRAN CATALOG | --digest-file PATH | --cleanup ID",
        )),
    }
}

fn instance(value: &std::ffi::OsStr) -> io::Result<&str> {
    value
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid release ID"))
}

async fn supervise(
    runtime: &Runtime,
    receipt: &Receipt,
    config: &Config,
    gran: &Path,
    cache: &Path,
) -> io::Result<()> {
    let volume = mount_volume(&receipt.volume)?;
    let mut stop = signal(SignalKind::terminate())?;
    let mut child = Command::new(gran)
        .args(["mount", volume])
        .arg(&runtime.source)
        .args([
            "--foreground",
            "--allow-other",
            "--seq",
            &receipt.sequence.to_string(),
            "--root-key",
            &config.publisher_key,
            "--endpoint",
            &config.endpoint,
            "--pin",
            &config.tls_pin,
            "--cache-dir",
        ])
        .arg(cache)
        .env_clear()
        .env("HOME", &runtime.private)
        .env("LC_ALL", "C")
        .env("RUST_LOG", "warn")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = serve_until(
        async {
            stop.recv().await;
        },
        &mut child,
        receipt,
        async |child| {
            verify_and_publish(child, runtime, receipt, config).await?;
            check_running(child)?;
            notify_ready()
        },
        || runtime.unpublish(),
    )
    .await;
    let stopped = stop_mount(&mut child).await.map(|_| ());
    let detached = runtime.detach_source();
    result.and(stopped).and(detached)
}

/// Supervises the child until `stop` finishes or something fails, and then
/// withdraws the view. The cause of a failure is collected only after that, so
/// it neither delays the withdrawal nor is lost when `stop` finishes meanwhile.
async fn serve_until(
    stop: impl Future<Output = ()>,
    child: &mut Child,
    receipt: &Receipt,
    startup: impl AsyncFnOnce(&RefCell<&mut Child>) -> io::Result<()>,
    unpublish: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let pipe = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing gran report pipe"))?;
    let mut report = Report {
        pipe: BufReader::new(pipe),
        line: Vec::new(),
        receipt,
        pinned: None,
    };
    let ended = first(
        async {
            stop.await;
            None
        },
        async { Some(watch(child, &mut report, startup).await) },
    )
    .await;
    let unpublished = unpublish();
    let result = match ended {
        None => Ok(()),
        Some(ended) => Err(failure(child, report, ended).await),
    };
    result.and(unpublished)
}

/// How long the supervisor waits, after another failure, for the child to exit
/// and, after an exit, for the end of the child's report pipe.
const REPORT_GRACE: Duration = Duration::from_secs(1);

/// The mount child's report pipe, read as bytes. A partly read line is kept
/// here, so dropping a pending read loses nothing.
struct Report<'a> {
    pipe: BufReader<ChildStderr>,
    line: Vec<u8>,
    receipt: &'a Receipt,
    /// The result of checking the pinned line, once a line reported one.
    pinned: Option<io::Result<()>>,
}

impl Report<'_> {
    /// Forwards the next line to the error output, or returns `false` once the
    /// pipe has closed.
    ///
    /// # Cancellation safety
    /// Dropping this future keeps a partly read line for the next call.
    async fn next_line(&mut self) -> io::Result<bool> {
        self.pipe.read_until(b'\n', &mut self.line).await?;
        self.forward_partial()
    }

    /// Forwards what has been read of the current line, terminated or not, and
    /// checks it if no line has reported the pinned root yet.
    fn forward_partial(&mut self) -> io::Result<bool> {
        if self.line.is_empty() {
            return Ok(false);
        }
        let mut line = std::mem::take(&mut self.line);
        line.pop_if(|byte| *byte == b'\n');
        let mut output = io::stderr().lock();
        output.write_all(&line)?;
        output.write_all(b"\n")?;
        if self.pinned.is_none() {
            self.pinned = check_report(
                &String::from_utf8_lossy(&line),
                &self.receipt.volume,
                self.receipt.sequence,
                &self.receipt.root,
                None,
            )
            .map(|reported| reported.then_some(()))
            .transpose();
        }
        Ok(true)
    }

    /// Forwards lines until the pipe closes.
    ///
    /// # Cancellation safety
    /// As [`Self::next_line`].
    async fn forward(&mut self) -> io::Result<()> {
        while self.next_line().await? {}
        Ok(())
    }
}

/// Runs `startup` once the child has reported the pinned root, and supervises
/// the child from then on. Returns the child's exit or the first other failure.
async fn watch(
    child: &mut Child,
    report: &mut Report<'_>,
    startup: impl AsyncFnOnce(&RefCell<&mut Child>) -> io::Result<()>,
) -> io::Result<ExitStatus> {
    let shared = RefCell::new(child);
    first(
        // Borrow the child only during a poll, so startup can check it too.
        poll_fn(|context| {
            let mut child = shared.borrow_mut();
            pin!(child.wait()).poll(context)
        }),
        async {
            let Err(error) = serve_view(report, startup(&shared)).await;
            Err(error)
        },
    )
    .await
}

/// Forwards the rest of the report and names the cause of the end that
/// [`watch`] returned. The error carries the child's status if the child exits
/// within [`REPORT_GRACE`].
async fn failure(
    child: &mut Child,
    mut report: Report<'_>,
    ended: io::Result<ExitStatus>,
) -> io::Error {
    let (status, error) = match ended {
        Ok(status) => (status, None),
        Err(error) => {
            // An exiting child can close its pipe or fail verification before
            // it can be reaped. Keep reading so that it is able to exit.
            let exit = first(child.wait(), async {
                let _ = report.forward().await;
                pending().await
            });
            let Ok(Ok(status)) = timeout(REPORT_GRACE, exit).await else {
                let _ = report.forward_partial();
                return error;
            };
            (status, Some(error))
        }
    };
    // The child's last lines name the cause. A process that inherited the pipe
    // can hold it open, so the wait for its end is bounded.
    let _ = timeout(REPORT_GRACE, report.forward()).await;
    let _ = report.forward_partial();
    // The exit can win against a mismatched report that was still in the pipe.
    let mismatch = report.pinned.and_then(Result::err);
    match error.or(mismatch) {
        None => io::Error::other(format!("mount process ended: {status}")),
        Some(error) => io::Error::new(
            error.kind(),
            format!("mount process ended: {status} ({error})"),
        ),
    }
}

/// Awaits the pinned report line, then `startup`, then the end of the report,
/// forwarding the report throughout. The pipe's end drops `startup` at once.
async fn serve_view(
    report: &mut Report<'_>,
    startup: impl Future<Output = io::Result<()>>,
) -> io::Result<Infallible> {
    let closed = || io::Error::other("mount closed its report pipe");
    while report.pinned.is_none() {
        if !report.next_line().await? {
            return Err(closed());
        }
    }
    if let Some(Err(error)) = report.pinned.replace(Ok(())) {
        return Err(error);
    }
    first(
        async {
            report.forward().await?;
            Err(closed())
        },
        startup,
    )
    .await?;
    report.forward().await?;
    Err(closed())
}

/// Refuses to go on with startup if the mount child has exited.
fn check_running(child: &RefCell<&mut Child>) -> io::Result<()> {
    match child.borrow_mut().try_wait()? {
        None => Ok(()),
        Some(_) => Err(io::Error::other("mount process ended during startup")),
    }
}

async fn first<T>(priority: impl Future<Output = T>, other: impl Future<Output = T>) -> T {
    let mut priority = pin!(priority);
    let mut other = pin!(other);
    poll_fn(|context| match priority.as_mut().poll(context) {
        Poll::Ready(output) => Poll::Ready(output),
        Poll::Pending => other.as_mut().poll(context),
    })
    .await
}

/// Waits for the mount to appear, checks its tree and probe, and publishes
/// the serving bind. The wait has no limit of its own: systemd bounds startup.
#[expect(
    clippy::disallowed_methods,
    reason = "poll Linux mount visibility within systemd startup timeout"
)]
async fn verify_and_publish(
    child: &RefCell<&mut Child>,
    runtime: &Runtime,
    receipt: &Receipt,
    config: &Config,
) -> io::Result<()> {
    let source = loop {
        if let Some(source) = mounted(&runtime.source)? {
            break source;
        }
        sleep(Duration::from_millis(50)).await;
    };
    runtime.record_source(&source)?;
    let validation = timeout(
        Duration::from_secs(30),
        Command::new("/proc/self/exe")
            .args([
                "--verify-tree",
                &runtime.id,
                &config.probe,
                &config.probe_digest,
            ])
            .env_remove("NOTIFY_SOCKET")
            .kill_on_drop(true)
            .status(),
    )
    .await
    .map_err(io::Error::other)??;
    if !validation.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "verified mount tree or probe rejected",
        ));
    }
    check_running(child)?;
    runtime.publish(&source)?;
    check_running(child)?;
    runtime.ready(&receipt.root)
}

fn digest_file(path: &Path) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(fs::File::open(path)?)?;
    Ok(format!("blake3:{}", hasher.finalize()))
}

fn scan_tree(root: &Path) -> io::Result<()> {
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(entry.path());
            } else if !kind.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "artifact view contains a symlink or special file",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
