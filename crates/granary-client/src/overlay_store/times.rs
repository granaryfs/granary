// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The times of the changes a writable mount shows, by overlay inode.
//!
//! They are held in memory only. Each time given is later than every time
//! given before it, so files compare in the order in which their changes
//! became visible.

use super::{Namespace, OverlayIo, OverlayStore, ROOT_INODE, Record, ViewChange, state};
use granary_core::clock::Clock;
use granary_core::overlay_journal::Location;
use granary_core::sheaf::{NANOS_PER_SEC, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// `time` if it is valid and the kernel's time type can hold it.
fn usable(time: Timestamp) -> Option<Timestamp> {
    (time.is_valid() && granary_fuse::kernel_time(time).is_some()).then_some(time)
}

/// The usable time one nanosecond after `time`, if there is one.
fn following(time: Timestamp) -> Option<Timestamp> {
    let nanos = time.nanos.checked_add(1)?;
    usable(if nanos < NANOS_PER_SEC {
        Timestamp { nanos, ..time }
    } else {
        Timestamp {
            secs: time.secs.checked_add(1)?,
            nanos: 0,
        }
    })
}

/// The time a writable mount starts with: the start version's `signed` time,
/// or the clock's if that is earlier. An unusable reading of the clock, or a
/// signed time the kernel cannot hold, leaves the signed time.
pub(crate) fn start_time(signed: Timestamp, clock: &impl Clock) -> Timestamp {
    match (usable(signed), usable(clock.now())) {
        (Some(signed), Some(now)) => signed.min(now),
        _ => signed,
    }
}

/// Gives the times, in rising order.
struct TimeSource {
    clock: Arc<dyn Clock>,
    /// The latest time given.
    last: Timestamp,
}

impl TimeSource {
    /// The clock's time, or the one that follows `last` if the clock is not
    /// later than it or its reading is unusable. `last` is given again only
    /// when no usable time follows it.
    fn local(&mut self) -> Timestamp {
        let now = usable(self.clock.now());
        self.next(now)
    }

    /// The time for what a version signed at `signed` changed: `signed` if it
    /// is later than `last` and not ahead of the clock, else as
    /// [`Self::local`].
    fn foreign(&mut self, signed: Timestamp) -> Timestamp {
        let now = usable(self.clock.now());
        self.next(
            usable(signed)
                .filter(|signed| *signed > self.last && now.is_some_and(|now| *signed <= now))
                .or(now),
        )
    }

    /// Gives `wanted` if it is later than `last`, else the time that follows
    /// `last`, or `last` itself when no usable time follows it.
    fn next(&mut self, wanted: Option<Timestamp>) -> Timestamp {
        self.last = wanted
            .filter(|time| *time > self.last)
            .or_else(|| following(self.last))
            .unwrap_or(self.last);
        self.last
    }
}

/// The time of the last change of each file and directory changed since the
/// mount started. Without a source nothing is recorded: a store opened only
/// for recovery shows no times.
#[derive(Default)]
pub(super) struct ChangeTimes {
    source: Option<TimeSource>,
    pub(super) modified: BTreeMap<u64, Timestamp>,
}

impl std::fmt::Debug for ChangeTimes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeTimes")
            .field("last", &self.source.as_ref().map(|source| source.last))
            .field("modified", &self.modified)
            .finish_non_exhaustive()
    }
}

impl ChangeTimes {
    /// Give all `inodes` one time for a change of this mount.
    pub(super) fn stamp(&mut self, inodes: impl IntoIterator<Item = u64>) {
        if let Some(source) = &mut self.source {
            let time = source.local();
            self.modified
                .extend(inodes.into_iter().map(|inode| (inode, time)));
        }
    }

    /// Forget the times of inodes that neither a name nor a stage of
    /// `namespace` has, except the root's.
    pub(super) fn forget_absent(&mut self, namespace: &Namespace) {
        if self.modified.is_empty() {
            return;
        }
        let staged: BTreeSet<u64> = namespace.stages.values().map(|stage| stage.inode).collect();
        self.modified.retain(|inode, _| {
            *inode == ROOT_INODE || staged.contains(inode) || namespace.is_named(*inode)
        });
    }
}

impl<P: OverlayIo> OverlayStore<P> {
    /// Record the time of each change from now on: the clock's, but later than
    /// `start`, the time every file shows now, and than every time given.
    pub(crate) fn start_times(&mut self, clock: Arc<dyn Clock>, start: Timestamp) {
        self.times.source = Some(TimeSource { clock, last: start });
    }

    /// When `inode` last changed through this mount, if it did.
    pub(crate) fn modified(&self, inode: u64) -> Option<Timestamp> {
        self.times.modified.get(&inode).copied()
    }

    /// Give `change` the one time of everything it lists, if it lists
    /// anything and this store records times. `signed` is the installed
    /// version's signed time.
    pub(crate) fn stamp_view_change(&mut self, change: &mut ViewChange, signed: Timestamp) {
        if !change.paths.is_empty() {
            change.time = self
                .times
                .source
                .as_mut()
                .map(|source| source.foreign(signed));
        }
    }

    /// Give a name's change its time once `record` is in the journal and the
    /// namespace: a new name and its directory, or the directories a name
    /// left or joined. An exec change moves no time.
    pub(super) fn stamp_names(&mut self, record: &Record) {
        let entry = |path: &[_]| self.namespace.entries.get(path).map(|entry| entry.inode);
        let parent = |at: &Location| match at.parent.names() {
            [] => Some(ROOT_INODE),
            path => entry(path),
        };
        let changed = match record {
            Record::Create { at, .. } => [entry(&state::path(at)), parent(at)],
            Record::Move { from, to } | Record::Replace { from, to } => [parent(from), parent(to)],
            Record::Delete { at, .. } => [parent(at), None],
            _ => return,
        };
        self.times.stamp(changed.into_iter().flatten());
    }
}
