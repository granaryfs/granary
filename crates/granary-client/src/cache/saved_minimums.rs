// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The minimum versions that a cache holds for one volume, read from its two
//! records under `anchors/`.

use std::path::Path;

use granary_core::root::VolumeName;

use super::anchor::{Damaged, read_and_parse_anchor, read_and_parse_mount_anchor};
use super::paths::{anchor_path, io_err, mount_anchor_path};
use super::{CacheError, HeadAnchor};

/// The two saved minimum versions of one volume in one cache.
///
/// A mount refuses an offered version below either of them. A missing or
/// damaged record supplies no minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedMinimums {
    /// The minimum that only mounts raise.
    pub(crate) mount: Option<u64>,
    /// The minimum that every reader of the cache shares.
    pub(crate) shared: Option<u64>,
}

impl SavedMinimums {
    pub(super) fn read(
        root: &Path,
        volume: &VolumeName,
        damaged: Damaged,
    ) -> Result<Self, CacheError> {
        Ok(Self {
            mount: mount_floor(root, volume, damaged)?,
            shared: shared_floor(root, volume, damaged)?.map(|anchor| anchor.seq),
        })
    }

    /// The lowest version that both minimums allow.
    #[must_use]
    pub fn lowest_accepted(self) -> Option<u64> {
        self.mount.max(self.shared)
    }
}

/// Reads the mount-private floor of the cache at `root`.
pub(super) fn mount_floor(
    root: &Path,
    volume: &VolumeName,
    damaged: Damaged,
) -> Result<Option<u64>, CacheError> {
    let path = mount_anchor_path(root, volume);
    read_and_parse_mount_anchor(&path, damaged).map_err(io_err(format!(
        "read mount-private floor {}",
        path.display()
    )))
}

/// Reads the shared floor and hint of the cache at `root`.
pub(super) fn shared_floor(
    root: &Path,
    volume: &VolumeName,
    damaged: Damaged,
) -> Result<Option<HeadAnchor>, CacheError> {
    let path = anchor_path(root, volume);
    read_and_parse_anchor(&path, damaged)
        .map_err(io_err(format!("read shared floor {}", path.display())))
}
