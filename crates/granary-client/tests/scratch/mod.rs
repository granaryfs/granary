// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// A private directory. Dropping it tries to remove it with its contents.
pub(super) struct ScratchDir(pub(super) PathBuf);

impl ScratchDir {
    /// Creates a directory under the system temporary directory, named from
    /// `prefix`, this process's id and a counter.
    pub(super) fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        // Store custody checks physical ancestors. The sticky bit lets
        // /tmp pass even though it is writable by group and other.
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|e| panic!("canonicalize temp directory: {e}"));
        Self::new_in(&base, prefix, &COUNTER)
    }

    /// Creates a directory like [`Self::new`] under `base`, numbered from
    /// `counter`.
    #[expect(
        clippy::disallowed_methods,
        reason = "std::process::id separates scratch directory names across test processes"
    )]
    pub(super) fn new_in(base: &Path, prefix: &str, counter: &AtomicU64) -> Self {
        let prefix = format!("{prefix}-{}", std::process::id());
        Self(
            create_private(base, &prefix, counter)
                .unwrap_or_else(|(dir, e)| panic!("create {}: {e}", dir.display())),
        )
    }

    /// The path of `rel` inside the directory.
    pub(super) fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Creates a directory under `base` with mode 0700 less the umask, named
/// `prefix` and the next number of `counter` that is not taken.
pub(super) fn create_private(
    base: &Path,
    prefix: &str,
    counter: &AtomicU64,
) -> Result<PathBuf, (PathBuf, io::Error)> {
    loop {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{prefix}-{n}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err((dir, e)),
        }
    }
}
