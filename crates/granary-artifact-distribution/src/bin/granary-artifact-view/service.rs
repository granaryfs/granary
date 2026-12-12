// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::future::{Future, poll_fn};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::Stdio;
use std::task::Poll;
use std::time::Duration;

use granary_artifact_distribution::{
    Catalog, Receipt, digest_hex, notify_ready, read_bounded, unix_time,
};
use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStderr, Command};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{sleep, timeout};

use super::runtime::{Runtime, mounted};
use super::verify::{check_report, mount_volume, probe_path};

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
    let result = first(
        async {
            stop.recv().await;
            Ok(())
        },
        watch(&mut child, runtime, receipt, config),
    )
    .await;
    let unpublish = runtime.unpublish();
    let stopped = stop_mount(&mut child).await;
    let detached = runtime.detach_source();
    result.and(unpublish).and(stopped).and(detached)
}

async fn watch(
    child: &mut Child,
    runtime: &Runtime,
    receipt: &Receipt,
    config: &Config,
) -> io::Result<()> {
    let pipe = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing gran report pipe"))?;
    let mut lines = BufReader::new(pipe).lines();
    verify_and_publish(&mut lines, runtime, receipt, config).await?;
    notify_ready()?;

    first(
        async {
            Err(io::Error::other(format!(
                "verified mount stopped: {}",
                child.wait().await?
            )))
        },
        async {
            while let Some(line) = lines.next_line().await? {
                writeln!(io::stderr().lock(), "{line}")?;
            }
            Err(io::Error::other("verified mount closed its report pipe"))
        },
    )
    .await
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

#[expect(
    clippy::disallowed_methods,
    reason = "poll Linux mount visibility within systemd startup timeout"
)]
async fn verify_and_publish(
    lines: &mut Lines<BufReader<ChildStderr>>,
    runtime: &Runtime,
    receipt: &Receipt,
    config: &Config,
) -> io::Result<()> {
    loop {
        let line = lines
            .next_line()
            .await?
            .ok_or_else(|| io::Error::other("mount closed its report pipe before readiness"))?;
        writeln!(io::stderr().lock(), "{line}")?;
        if check_report(&line, &receipt.volume, receipt.sequence, &receipt.root)? {
            break;
        }
    }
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
    runtime.publish(&source)?;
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

async fn stop_mount(child: &mut Child) -> io::Result<()> {
    if let Some(pid) = child.id() {
        match kill(
            Pid::from_raw(i32::try_from(pid).map_err(io::Error::other)?),
            nix::sys::signal::Signal::SIGTERM,
        ) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(error) => return Err(io::Error::other(error)),
        }
    }
    child.wait().await?;
    Ok(())
}
