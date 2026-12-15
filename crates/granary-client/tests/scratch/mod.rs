// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
