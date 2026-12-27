// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}

/// A private test directory. Drop tries to remove it and ignores a failure.
pub(crate) struct Scratch(pub(crate) PathBuf);

impl Scratch {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self::in_parent(&std::env::temp_dir(), &NEXT)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the PID keeps test processes apart"
    )]
    pub(crate) fn in_parent(parent: &Path, next: &AtomicU64) -> Self {
        loop {
            let ordinal = next.fetch_add(1, Ordering::Relaxed);
            let dir = parent.join(format!(
                "granary-artifact-test-{}-{ordinal}",
                std::process::id(),
            ));
            match create_private_dir(&dir) {
                Ok(()) => return Self(dir),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create fixture: {error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
