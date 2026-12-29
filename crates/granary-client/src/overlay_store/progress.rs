// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Monotonic writable-overlay progress held beside the overlay directory.

use super::{FaultControl, OverlayError, OverlayIo, OverlayStore, durable_file};
pub(crate) use granary_core::overlay_ownership::OverlayProgress;
use granary_core::overlay_ownership::PROGRESS_MAX_BYTES;
use granary_core::root::VolumeName;
use std::{io, path::Path};

/// Names the progress file for a validated scope digest and volume.
pub(crate) fn file_name(scope: &str, volume: &VolumeName) -> String {
    format!("overlay-progress-{scope}-{}", volume.as_str())
}

/// Reads progress without crossing a write or a durability barrier.
pub(crate) fn read(
    io: &mut impl OverlayIo,
    path: &Path,
) -> Result<Option<OverlayProgress>, OverlayError> {
    if io.length(path)?.is_none() {
        return Ok(None);
    }
    let bytes = io.read_at(path, 0, PROGRESS_MAX_BYTES + 1)?;
    OverlayProgress::decode(&bytes).map(Some).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("damaged overlay progress at {}", path.display()),
        )
        .into()
    })
}

/// Raises either maximum or records a new boundary under the store lock.
/// A caller can request a directory barrier even when the value is unchanged.
pub(crate) fn advance(
    progress: OverlayProgress,
    io: &mut impl OverlayIo,
    faults: &FaultControl,
    root: &Path,
    name: &str,
    sync_unchanged: bool,
) -> Result<OverlayProgress, OverlayError> {
    let old = read(io, &root.join(name))?;
    let previous = old.unwrap_or_default();
    let next = OverlayProgress {
        armed: progress.armed.max(previous.armed),
        installed_base_seq: progress.installed_base_seq.max(previous.installed_base_seq),
        boundary_publication: progress
            .boundary_publication
            .or(previous.boundary_publication),
    };
    if old == Some(next) {
        if sync_unchanged {
            io.sync_directory(root)?;
        }
        return Ok(next);
    }
    write_durable_sibling(
        io,
        faults,
        root,
        name,
        &next.encode(),
        "overlay.progress",
        next.installed_base_seq.max(next.armed.1),
    )?;
    Ok(next)
}

/// Replaces a control file and discards any temporary left by an earlier write.
pub(super) fn write_durable_sibling(
    io: &mut impl OverlayIo,
    faults: &FaultControl,
    root: &Path,
    name: &str,
    bytes: &[u8],
    fault_name: &'static str,
    seq: u64,
) -> Result<(), OverlayError> {
    let temporary = format!("{name}.tmp");
    let path = root.join(&temporary);
    if io.length(&path)?.is_some() {
        io.remove(&path)?;
    }
    durable_file(io, faults, root, &temporary, name, bytes, fault_name, seq)
}

impl<P: OverlayIo> OverlayStore<P> {
    /// Records the installed base after its journal switch is durable.
    pub(super) fn record_installed_base(&mut self, base_seq: u64) -> Result<(), OverlayError> {
        let name = file_name(&self.scope, &self.config.volume);
        advance(
            OverlayProgress {
                installed_base_seq: base_seq,
                ..OverlayProgress::default()
            },
            &mut self.io,
            &self.faults,
            &self.root,
            &name,
            false,
        )?;
        Ok(())
    }
}
