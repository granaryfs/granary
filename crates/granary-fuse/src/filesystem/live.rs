// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Current namespace queries and directory credits under the adapter gate.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{Bent, GranaryFs, MountInner, ReplyError, to_file_type};
use crate::{
    DirPlusSink, DirSink, MountBackend, MountError, OverlayMetadata, SinkOutcome, WriteError, errno,
};
use fuser::INodeNo;
use granary_core::manifest::Name;

const FIRST_CHILD_COOKIE: u64 = 3;

/// Name positions of the cookies given to accepted rows, retained until release.
#[derive(Debug, Default)]
pub(super) struct DirectoryListing {
    listed: bool,
    names: Vec<Arc<Name>>,
    cookies: BTreeMap<Arc<Name>, u64>,
}

impl DirectoryListing {
    /// Whether no reply of the handle has listed anything yet.
    pub(super) fn is_empty(&self) -> bool {
        !self.listed
    }

    /// Resolves a child cookie to its exclusive name bound.
    fn name(&self, cookie: u64) -> Option<&Name> {
        let index = usize::try_from(cookie.checked_sub(FIRST_CHILD_COOKIE)?).ok()?;
        self.names.get(index).map(Arc::as_ref)
    }

    /// Offers pages only as needed, resuming after the last accepted name on context changes.
    fn list<B: MountBackend>(
        &mut self,
        inner: &mut MountInner<B>,
        path: &[Name],
        mut offset: u64,
        mut offer: impl FnMut(
            &mut MountInner<B>,
            u64,
            &[u8],
            &OverlayMetadata,
        ) -> Result<SinkOutcome, ReplyError>,
    ) -> Result<(), ReplyError> {
        // An unissued child cookie has no name position and reads as EOF.
        if offset >= FIRST_CHILD_COOKIE && self.name(offset).is_none() {
            return Ok(());
        }
        // A pass is ordered by name. Insertions behind its current position
        // are visible on rewind or a new open.
        'observation: for _ in 0..3 {
            let observation = inner.backend.overlay_directory(path, self.name(offset))?;
            let mut cursor = observation.cursor;
            loop {
                let page = match inner.backend.overlay_children(&cursor) {
                    Ok(page) => page,
                    Err(WriteError::Backend(MountError::PlanningExhausted)) => {
                        continue 'observation;
                    }
                    Err(error) => return Err(error.into()),
                };
                if page.entries.is_empty() && page.next.is_some() {
                    return Err(fuser::Errno::EIO.into());
                }
                let mut previous = self.name(offset);
                for row in &page.entries {
                    let (name, parent) = row.node.path.split_last().ok_or(fuser::Errno::EIO)?;
                    if parent != path || previous.is_some_and(|last| name <= last) {
                        return Err(fuser::Errno::EIO.into());
                    }
                    previous = Some(name);
                }

                for (cookie, name, metadata) in [
                    (1, b".".as_slice(), &observation.directory),
                    (2, b"..".as_slice(), &observation.parent),
                ] {
                    if offset < cookie {
                        if offer(inner, cookie, name, metadata)? == SinkOutcome::Full {
                            return Ok(());
                        }
                        offset = cookie;
                    }
                }
                for row in &page.entries {
                    let name = row.node.path.last().ok_or(fuser::Errno::EIO)?;
                    let known = self.cookies.get(name).copied();
                    let cookie = match known {
                        Some(cookie) => cookie,
                        None => u64::try_from(self.names.len())
                            .ok()
                            .and_then(|count| count.checked_add(FIRST_CHILD_COOKIE))
                            .ok_or(fuser::Errno::EOVERFLOW)?,
                    };
                    if offer(inner, cookie, name.as_bytes(), row)? == SinkOutcome::Full {
                        return Ok(());
                    }
                    if known.is_none() {
                        let name = Arc::new(name.clone());
                        self.names.push(Arc::clone(&name));
                        self.cookies.insert(name, cookie);
                    }
                    offset = cookie;
                }

                let Some(next) = page.next else {
                    return Ok(());
                };
                cursor = next;
            }
        }
        Err(MountError::PlanningExhausted.into())
    }
}

impl<B: MountBackend> GranaryFs<B> {
    /// Resolves an attached inode to its validated path components.
    pub(super) fn live_path(inner: &MountInner<B>, ino: u64) -> Result<Vec<Name>, ReplyError> {
        let (path, _, _) = inner.inodes.resolve(ino).map_err(errno)?;
        if !inner.inodes.attached(ino) {
            return Err(fuser::Errno::ENOENT.into());
        }
        super::write::names(path)
    }

    /// Resolves one live child and takes its kernel lookup credit.
    pub(super) fn lookup_overlay(
        &self,
        inner: &mut MountInner<B>,
        parent: INodeNo,
        name: &[u8],
    ) -> Result<Bent, ReplyError> {
        let parent_path = Self::live_path(inner, u64::from(parent))?;
        let Ok(name) = Name::new(name.to_vec()) else {
            let parent = inner
                .backend
                .overlay_path(&parent_path)
                .map_err(ReplyError::from)?;
            if parent.node.kind != granary_vfs::NodeKind::Dir {
                return Err(fuser::Errno::ENOTDIR.into());
            }
            return Err(fuser::Errno::EINVAL.into());
        };
        let metadata = inner
            .backend
            .overlay_lookup(&parent_path, &name)
            .map_err(ReplyError::from)?;
        let mut child_path = parent_path;
        child_path.push(name);
        let node = &metadata.node;
        if node.path != child_path {
            return Err(fuser::Errno::EIO.into());
        }
        let (ino, _) = inner
            .inodes
            .lookup(
                super::write::path_key(&child_path),
                self.snapshot.manifest_root(),
                node.kind,
            )
            .map_err(errno)?;
        Ok(self.node_attr(inner, node, ino, metadata.nlink))
    }

    /// Uses the handle's cookies to serve one reply under the adapter gate.
    fn list_overlay_rows(
        inner: &mut MountInner<B>,
        ino: u64,
        fh: u64,
        offset: u64,
        offer: impl FnMut(
            &mut MountInner<B>,
            u64,
            &[u8],
            &OverlayMetadata,
        ) -> Result<SinkOutcome, ReplyError>,
    ) -> Result<(), ReplyError> {
        let path = Self::live_path(inner, ino)?;
        if !inner
            .handles
            .matches(fh, ino, granary_vfs::HandleKind::Directory)
        {
            return Err(fuser::Errno::EBADF.into());
        }
        let mut listing = inner
            .directory_cursors
            .remove(&fh)
            .ok_or(fuser::Errno::EBADF)?;
        let result = listing.list(inner, &path, offset, offer);
        listing.listed |= result.is_ok();
        inner.directory_cursors.insert(fh, listing);
        result
    }

    /// Offers live names without taking kernel lookup credits.
    pub(super) fn list_overlay<S: DirSink>(
        inner: &mut MountInner<B>,
        ino: u64,
        fh: u64,
        offset: u64,
        sink: &mut S,
    ) -> Result<(), ReplyError> {
        Self::list_overlay_rows(inner, ino, fh, offset, |inner, next, name, metadata| {
            let node = &metadata.node;
            let child = inner
                .inodes
                .peek(&super::write::path_key(&node.path))
                .unwrap_or(0);
            Ok(sink.offer(child, to_file_type(node.kind), name, next))
        })
    }

    /// Offers live names and credits only the PLUS entries accepted by the sink.
    pub(super) fn list_overlay_plus<S: DirPlusSink>(
        &self,
        inner: &mut MountInner<B>,
        ino: u64,
        fh: u64,
        offset: u64,
        sink: &mut S,
    ) -> Result<(), ReplyError> {
        let mut added = false;
        let result =
            Self::list_overlay_rows(inner, ino, fh, offset, |inner, next, name, metadata| {
                let node = &metadata.node;
                let dot = next < FIRST_CHILD_COOKIE;
                let key = super::write::path_key(&node.path);
                let child = if dot {
                    inner.inodes.peek(&key).unwrap_or(0)
                } else {
                    inner
                        .inodes
                        .lookup(key, self.snapshot.manifest_root(), node.kind)
                        .map_err(errno)?
                        .0
                };
                // Raw attributes are bent exactly once by the terminal PLUS sink.
                // The time is read here: the sink cannot retake the held gate.
                let attr = self.node_raw_attr(inner, node, child, metadata.nlink);
                let time = Self::node_time(inner, node, child);
                let outcome = sink.offer_timed(attr, time, name, next);
                if outcome == SinkOutcome::Full && !dot {
                    inner.inodes.forget(child, 1);
                }
                added |= outcome == SinkOutcome::Added;
                Ok(outcome)
            });
        // A PLUS reply delivers its accepted entries even when a later page fails.
        if added && let Some(listing) = inner.directory_cursors.get_mut(&fh) {
            listing.listed = true;
        }
        result
    }
}
