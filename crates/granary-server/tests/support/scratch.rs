// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::path::{Path, PathBuf};

/// An exclusively created private directory under Cargo's test temporary
/// directory when available.
pub(super) struct ScratchDir(PathBuf);

impl ScratchDir {
    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) fn scratch(name: &str) -> ScratchDir {
    let base =
        std::env::var_os("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
    std::fs::create_dir_all(&base)
        .unwrap_or_else(|error| panic!("scratch parent {}: {error}", base.display()));
    let template = base.join(format!("{name}-XXXXXX"));
    ScratchDir(
        nix::unistd::mkdtemp(&template)
            .unwrap_or_else(|error| panic!("scratch {}: {error}", template.display())),
    )
}
