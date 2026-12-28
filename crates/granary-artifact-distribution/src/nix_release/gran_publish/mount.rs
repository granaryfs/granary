// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::time::Duration;

use granary_core::rootstore::is_reserved_seq;

use crate::check_report;

use super::{LandedRelease, PublishConfig};
use crate::nix_release::plan::ClosurePlan;
use crate::nix_release::preflight::PublicationReceipt;

#[cfg(target_os = "linux")]
mod linux_tree;
#[cfg(target_os = "linux")]
mod own_mount;
#[cfg(target_os = "linux")]
mod process;
mod walk;

use walk::{Deadlines, supervise_walk};

/// Maximum interval without completed filesystem I/O during the walk.
const WALK_IDLE: Duration = Duration::from_secs(30);
/// Maximum elapsed time for the walk, including root open and file hashing.
const WALK_TOTAL: Duration = Duration::from_mins(15);

#[cfg(any(target_os = "linux", test))]
fn require_mount_absent(
    at_path: io::Result<Option<crate::Mount>>,
    present_elsewhere: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    if at_path?.is_some() || present_elsewhere()? {
        return Err(io::Error::other("GranaryFS FUSE mount is still present"));
    }
    Ok(())
}

/// Starts a foreground verifier mount.
pub trait MountHost {
    /// The session returned after a mount process starts.
    type Session<'a>: MountSession
    where
        Self: 'a;

    /// Start gran with the given mount arguments and a private home directory.
    ///
    /// # Errors
    /// The mount process could not start. An error leaves no running child.
    fn start(&mut self, args: &[OsString], private: &Path) -> io::Result<Self::Session<'_>>;
}

/// The lifetime of one verifier mount.
pub trait MountSession {
    /// The tree source prepared after the mount becomes visible.
    type Tree: MountedTree;

    /// Read the next stderr report line.
    ///
    /// # Errors
    /// The report pipe could not be read.
    fn next_report(&mut self) -> io::Result<Option<String>>;

    /// Wait for mount visibility and prepare the tree source for the worker.
    ///
    /// # Errors
    /// The mount did not become visible or the wrong filesystem is there.
    fn wait_visible(&mut self, mountpoint: &Path) -> io::Result<Self::Tree>;

    /// Drain reports for up to `wait`. Zero polls without waiting.
    ///
    /// # Errors
    /// The child closed its report pipe or the pipe could not be read.
    fn poll_reports(&mut self, wait: Duration) -> io::Result<()>;

    /// Stop and reap the child, then confirm the mount has gone away.
    ///
    /// # Errors
    /// The child or the mount could not be stopped cleanly.
    fn stop(&mut self, mountpoint: &Path) -> io::Result<()>;

    /// Detach a remaining mount after a failed stop.
    ///
    /// # Errors
    /// The mount cannot be inspected, safely detached, or confirmed absent.
    fn detach(&mut self, mountpoint: &Path) -> io::Result<()>;
}

/// Filesystem operations performed by the verification worker.
pub trait MountedTree: Send + 'static {
    /// An opened directory.
    type Directory;
    /// The reader for an opened regular file.
    type Reader: io::Read;

    /// Open the root and check the opened directory's mount identity.
    ///
    /// # Errors
    /// The root cannot be opened or its identity differs.
    fn open_root(&self) -> io::Result<Self::Directory>;

    /// Visit each child by its bare name.
    ///
    /// # Errors
    /// Directory I/O or a visit fails.
    fn children(
        &self,
        directory: &Self::Directory,
        visit: impl FnMut(&OsStr) -> io::Result<()>,
    ) -> io::Result<()>;

    /// Open a single named entry. Refuse symlinks, special files and hard links.
    ///
    /// # Errors
    /// The entry is unsupported or cannot be opened.
    fn open_child(
        &self,
        directory: &Self::Directory,
        name: &OsStr,
    ) -> io::Result<MountedEntry<Self::Directory, Self::Reader>>;
}

/// An opened entry in the verification tree.
#[derive(Debug)]
pub enum MountedEntry<D, R> {
    /// An opened directory.
    Directory(D),
    /// An opened regular file and its length.
    File(R, u64),
}

/// Verify the entire served tree in one publisher-key verified mount. The
/// mount must report the landed volume, sequence, signed root and manifest
/// root. Every entry must match the checked cache, including directory paths,
/// file lengths and SHA-256 hashes, and the descriptor bytes.
///
/// Returns `Ok(Some(diagnostic))` if verification succeeded and the mount
/// stopped, but removing the private verification directory failed.
///
/// # Errors
/// The receipt is inconsistent, the mount cannot be verified or stopped,
/// or a mounted entry differs from the checked release.
pub fn verify_mounted_release(
    host: &mut impl MountHost,
    output: &Path,
    receipt: &PublicationReceipt,
    plan: &ClosurePlan,
    release: &LandedRelease,
    config: &PublishConfig,
) -> Result<Option<String>, String> {
    verify_with_deadlines(
        host,
        output,
        receipt,
        plan,
        release,
        config,
        Deadlines {
            idle: WALK_IDLE,
            total: WALK_TOTAL,
        },
    )
}

fn verify_with_deadlines(
    host: &mut impl MountHost,
    output: &Path,
    receipt: &PublicationReceipt,
    plan: &ClosurePlan,
    release: &LandedRelease,
    config: &PublishConfig,
    deadlines: Deadlines,
) -> Result<Option<String>, String> {
    if receipt.descriptor != plan.descriptor_id() {
        return Err("receipt names a different descriptor".into());
    }
    if is_reserved_seq(receipt.seq) || receipt.volume != config.volume.as_str() {
        return Err("invalid receipt coordinates".into());
    }

    let private = output
        .canonicalize()
        .map_err(|error| format!("resolve output directory: {error}"))?
        .join("verification");
    let at = private.join("mount");
    let cache = private.join("cache");
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&private)
        .map_err(|error| format!("create fresh verification directory: {error}"))?;
    let result = (|| {
        builder.create(&at)?;
        builder.create(&cache)?;
        let mut args = vec![
            "mount".into(),
            receipt.volume.as_str().into(),
            at.as_os_str().into(),
            "--foreground".into(),
            "--seq".into(),
            receipt.seq.to_string().into(),
            "--root-key".into(),
            config.publisher_keys.signing().into(),
        ];
        // --root-key and --manifest-root are exclusive trust modes.
        // Authenticate the signed root and require the reported manifest too.
        config.connection.append_to(&mut args);
        args.extend(["--cache-dir".into(), cache.into_os_string()]);
        host.start(&args, &private)
    })();
    let mut session = match result {
        Ok(session) => session,
        Err(error) => {
            let _ = fs::remove_dir_all(&private);
            return Err(format!("start verification mount: {error}"));
        }
    };

    let result = (|| {
        let root = receipt.root.to_string();
        let manifest = release.publication.manifest_root.to_string();
        loop {
            let line = session
                .next_report()
                .map_err(|error| format!("read mount report: {error}"))?
                .ok_or("mount closed its report pipe before readiness")?;
            if check_report(&line, &receipt.volume, receipt.seq, &root, Some(&manifest))
                .map_err(|error| error.to_string())?
            {
                break;
            }
        }
        let tree = session
            .wait_visible(&at)
            .map_err(|error| format!("wait for verification mount: {error}"))?;
        supervise_walk(&mut session, tree, plan, &release.checked, deadlines)
    })();

    if let Err(error) = session.stop(&at) {
        let mut stop = format!(
            "could not stop verification mount at {}: {error}",
            at.display()
        );
        if let Err(detach) = session.detach(&at) {
            let _ = write!(stop, "; could not detach verification mount: {detach}");
        }
        // A failed stop can leave a live child using these paths.
        return Err(match result {
            Ok(()) => stop,
            Err(verification) => format!("{verification}; {stop}"),
        });
    }
    let cleanup = fs::remove_dir_all(&private).err().map(|error| {
        format!(
            "remove verification directory {}: {error}",
            private.display()
        )
    });
    result.map(|()| cleanup)
}

#[cfg(test)]
mod tests;
