// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Recutting and reuse at each height of a checked folder.

use std::cmp::Ordering;
use std::iter::Peekable;
use std::vec::IntoIter;

use crate::encoding::record::RecordOperation;
use crate::hash::GrainId;
use crate::manifest::Name;

use super::{FolderChange, ListChangeError, copy_name};
use crate::lists::build::folder::{emit_folder, entry_width, folder_limits};
use crate::lists::build::{Level, ListBuildError, PartLimits, UpperFormat};
use crate::lists::cut::{NaturalEnds, folder_raw_end};
use crate::lists::fetch::child_root;
use crate::lists::folder::{
    FolderChild, FolderContent, FolderEntry, FolderEntryKind, FolderPart, FolderProfile,
    FolderRoot, invalid,
};
use crate::lists::read::{FolderPartAt, ListReadError};
use crate::lists::validate::ValidatedFolderList;
use crate::lists::{ListEncodeError, MAX_HEIGHT};

#[cfg(test)]
mod tests;

type Result<T, E> = std::result::Result<T, ListChangeError<E>>;
type Fetch<'a, B, E> = dyn FnMut(GrainId, usize) -> std::result::Result<Option<B>, E> + 'a;
type Sink<'a, E> = dyn FnMut(GrainId, &[u8]) -> Result<(), E> + 'a;
type Pull<'a, 'p, B, E> = dyn FnMut(&mut Io<'a, '_, B, E>) -> Result<Output<'a>, E> + 'p;

// The inclusive first part and exclusive stop describe only whole old parts.
struct Span<'a> {
    first: Option<FolderPartAt<'a>>,
    stop: Option<Name>,
}

enum Output<'a> {
    Reuse(Span<'a>),
    Part(FolderChild),
    End,
}

struct Io<'a, 'f, B, E> {
    base: &'a ValidatedFolderList,
    limits: PartLimits,
    fetch: &'f mut Fetch<'f, B, E>,
    sink: &'f mut Sink<'f, E>,
}

impl<'a, B: AsRef<[u8]>, E> Io<'a, '_, B, E> {
    /// Finds the covering part and reopens its predecessor unless it is full.
    fn restart(&mut self, height: u8, key: &Name) -> Result<Option<FolderPartAt<'a>>, E> {
        let found = FolderPartAt::seek(self.base, height, Some(key), &mut self.fetch)?;
        let Some((at, part)) = found else {
            return Ok(
                FolderPartAt::seek(self.base, height, None, &mut self.fetch)?.map(|(at, _)| at),
            );
        };
        drop(part);
        let prior = at.previous_part(&mut self.fetch)?;
        Ok(match prior {
            Some((prior, part)) if part.row_count() < self.base.profile().row_limit() => {
                Some(prior)
            }
            _ => Some(at),
        })
    }

    /// Resolves a surviving old wrapper, checking every edge on the unary path.
    fn promote(&mut self, at: &FolderPartAt<'a>) -> Result<FolderRoot, E> {
        let mut root = at.root();
        let name = at.first_name();
        loop {
            let part = self.base.fetch_part(root, &mut self.fetch)?;
            if !part.matches_separator(name) {
                return Err(ListReadError::SeparatorMismatch { id: root.id }.into());
            }
            if let FolderPart::Upper { rows, .. } = part
                && let [child] = rows.as_slice()
            {
                root = child_root(root, child)?;
            } else {
                return Ok(root);
            }
        }
    }
}

/// A folder row at a particular stage, with the existing part codec.
trait Row: Sized {
    fn key(&self) -> &Name;
    fn width(&self, profile: FolderProfile) -> std::result::Result<usize, ListEncodeError>;
    fn rows(part: &FolderPart) -> &[Self];
    fn into_rows(part: FolderPart) -> Vec<Self>;
    fn into_part(height: u8, rows: Vec<Self>) -> FolderPart;
    #[cfg(test)]
    fn field_capacity(&self) -> usize;
}

impl Row for FolderEntry {
    fn key(&self) -> &Name {
        &self.name
    }
    fn width(&self, _: FolderProfile) -> std::result::Result<usize, ListEncodeError> {
        entry_width(self)
    }
    fn rows(part: &FolderPart) -> &[Self] {
        match part {
            FolderPart::Leaf(rows) => rows,
            FolderPart::Upper { .. } => &[],
        }
    }
    fn into_rows(part: FolderPart) -> Vec<Self> {
        match part {
            FolderPart::Leaf(rows) => rows,
            FolderPart::Upper { .. } => Vec::new(),
        }
    }
    fn into_part(_: u8, rows: Vec<Self>) -> FolderPart {
        FolderPart::Leaf(rows)
    }
    #[cfg(test)]
    fn field_capacity(&self) -> usize {
        self.name.capacity()
            + match &self.kind {
                FolderEntryKind::Symlink(target) => target.capacity(),
                FolderEntryKind::Unknown { payload, .. } => payload.capacity(),
                _ => 0,
            }
    }
}

impl Row for FolderChild {
    fn key(&self) -> &Name {
        &self.first_name
    }
    fn width(&self, profile: FolderProfile) -> std::result::Result<usize, ListEncodeError> {
        profile.row_width(self)
    }
    fn rows(part: &FolderPart) -> &[Self] {
        match part {
            FolderPart::Upper { rows, .. } => rows,
            FolderPart::Leaf(_) => &[],
        }
    }
    fn into_rows(part: FolderPart) -> Vec<Self> {
        match part {
            FolderPart::Upper { rows, .. } => rows,
            FolderPart::Leaf(_) => Vec::new(),
        }
    }
    fn into_part(height: u8, rows: Vec<Self>) -> FolderPart {
        FolderPart::Upper { height, rows }
    }
    #[cfg(test)]
    fn field_capacity(&self) -> usize {
        self.first_name.capacity()
    }
}

struct Stage<'a, R> {
    height: u8,
    old: Option<(FolderPartAt<'a>, IntoIter<R>)>,
    ends: NaturalEnds,
    new: Level<R>,
    same_id: Option<GrainId>,
    reuse: Option<Span<'a>>,
    #[cfg(test)]
    old_capacity: usize,
}

impl<'a, R: Row> Stage<'a, R> {
    /// Starts a new height with the virtual raw end.
    fn new(height: u8, window: u8) -> Self {
        Self {
            height,
            old: None,
            ends: NaturalEnds::new(window),
            new: Level::with_ends(NaturalEnds::new(window)),
            same_id: None,
            reuse: None,
            #[cfg(test)]
            old_capacity: 0,
        }
    }

    /// Restores both histories at an old part boundary.
    fn restore<B: AsRef<[u8]>, E>(
        &mut self,
        at: Option<FolderPartAt<'a>>,
        io: &mut Io<'a, '_, B, E>,
    ) -> Result<(), E> {
        let mut quiet = 0;
        let mut prior = at
            .as_ref()
            .map(|at| at.previous_part(&mut io.fetch))
            .transpose()?
            .flatten();
        'scan: while let Some((pos, part)) = prior {
            for row in R::rows(&part).iter().rev() {
                if quiet == io.limits.look_back
                    || folder_raw_end(io.base.profile(), self.height, row.key())
                {
                    break 'scan;
                }
                quiet = quiet.saturating_add(1);
            }
            if quiet == io.limits.look_back {
                break;
            }
            drop(part);
            prior = pos.previous_part(&mut io.fetch)?;
        }
        self.ends = NaturalEnds::from_quiet_run_len(io.limits.look_back, quiet);
        self.new = Level::with_ends(NaturalEnds::from_quiet_run_len(io.limits.look_back, quiet));
        self.old = at
            .map(|at| {
                let part = io.base.fetch_part(at.root(), &mut io.fetch)?;
                Ok::<_, ListReadError<E>>((at, R::into_rows(part).into_iter()))
            })
            .transpose()?;
        #[cfg(test)]
        self.measure(true);
        Ok(())
    }

    /// Reports the unchanged prefix and opens the first affected part.
    fn start<B: AsRef<[u8]>, E>(
        &mut self,
        key: &Name,
        io: &mut Io<'a, '_, B, E>,
    ) -> Result<Span<'a>, E> {
        let at = io.restart(self.height, key)?;
        let stop = copy_name(at.as_ref().map_or(key, |at| key.min(at.first_name())))?;
        let first = FolderPartAt::seek(io.base, self.height, None, &mut io.fetch)?
            .map(|(at, _)| at)
            .filter(|at| at.first_name() < &stop);
        self.restore(at, io)?;
        Ok(Span {
            first,
            stop: Some(stop),
        })
    }

    /// Advances across an old border only when it is strictly below the stop.
    fn read_next<B: AsRef<[u8]>, E>(
        &mut self,
        stop: Option<&Name>,
        io: &mut Io<'a, '_, B, E>,
    ) -> Result<(), E> {
        if let Some((at, rows)) = self.old.as_ref()
            && rows.as_slice().is_empty()
            && at
                .next_name()
                .is_some_and(|key| stop.is_none_or(|stop| key < stop))
        {
            self.old = at
                .next_part(&mut io.fetch)?
                .map(|(at, part)| (at, R::into_rows(part).into_iter()));
            #[cfg(test)]
            self.measure(true);
        }
        Ok(())
    }

    fn next_row(&self) -> Option<&R> {
        self.old.as_ref()?.1.as_slice().first()
    }

    /// Returns the checked ID of the active old part if it starts at `key`.
    fn old_id(&self, key: &Name) -> Option<GrainId> {
        self.old
            .as_ref()
            .filter(|(at, _)| at.first_name() == key)
            .map(|(at, _)| at.root().id)
    }

    /// Takes the next old row and updates history even when the row is retired.
    fn take_old(&mut self, profile: FolderProfile) -> Option<R> {
        let row = self.old.as_mut()?.1.next()?;
        self.ends
            .push(folder_raw_end(profile, self.height, row.key()));
        #[cfg(test)]
        self.measure(false);
        Some(row)
    }

    /// Seals a completed part, filtering out an unchanged in-place write.
    fn seal<B: AsRef<[u8]>, E>(&mut self, io: &mut Io<'a, '_, B, E>) -> Result<Output<'a>, E> {
        let old_id = self.same_id.take();
        let child = emit_folder(
            io.base.profile(),
            R::into_part(self.height, self.new.take()),
            &mut |id, bytes| {
                if Some(id) == old_id {
                    Ok(())
                } else {
                    (io.sink)(id, bytes)
                }
            },
        )
        .map_err(|error| match error {
            ListBuildError::Input(error) | ListBuildError::Sink(error) => error,
            ListBuildError::Value(error) => ListChangeError::Value(error),
        })?;
        #[cfg(test)]
        self.measure(false);
        Ok(Output::Part(child))
    }

    /// Offers the final successor and then adds it to its own part.
    fn push<B: AsRef<[u8]>, E>(
        &mut self,
        row: R,
        old_id: Option<GrainId>,
        io: &mut Io<'a, '_, B, E>,
    ) -> Result<Option<Output<'a>>, E> {
        let profile = io.base.profile();
        let width = row.width(profile)?;
        let out = if self.new.cut_before(width, &io.limits)? {
            Some(self.seal(io)?)
        } else {
            None
        };
        if self.new.row_count() == 0 {
            self.same_id = old_id;
        }
        let raw = folder_raw_end(profile, self.height, row.key());
        self.new.push(row, width, raw, &io.limits)?;
        #[cfg(test)]
        self.measure(false);
        Ok(out)
    }

    /// A surviving right row can witness a cut only with matching history.
    fn can_rejoin<B, E>(&self, io: &Io<'a, '_, B, E>) -> Result<bool, E> {
        let Some(row) = self
            .next_row()
            .filter(|row| self.old_id(row.key()).is_some())
        else {
            return Ok(false);
        };
        Ok(self.ends.quiet_run_len() == self.new.quiet_run_len()
            && (self.new.row_count() == 0
                || self
                    .new
                    .cut_before(row.width(io.base.profile())?, &io.limits)?))
    }

    /// Borrows a certified span and restores at its exclusive restart.
    fn rejoin<B: AsRef<[u8]>, E>(
        &mut self,
        key: Option<&Name>,
        io: &mut Io<'a, '_, B, E>,
    ) -> Result<Option<Output<'a>>, E> {
        let restart = key
            .map(|key| io.restart(self.height, key))
            .transpose()?
            .flatten();
        let stop = key
            .map(|key| copy_name(restart.as_ref().map_or(key, |at| key.min(at.first_name()))))
            .transpose()?;
        if let Some((at, _)) = &self.old
            && stop.as_ref().is_some_and(|stop| stop <= at.first_name())
        {
            return Ok(None);
        }
        let out = if self.new.row_count() != 0 {
            Some(self.seal(io)?)
        } else {
            None
        };
        let first = self.old.take().map(|(at, _)| at);
        self.restore(restart, io)?;
        let span = Span { first, stop };
        if out.is_some() {
            self.reuse = Some(span);
            Ok(out)
        } else {
            Ok(Some(Output::Reuse(span)))
        }
    }

    /// Settles the tail at real EOF.
    fn finish<B: AsRef<[u8]>, E>(&mut self, io: &mut Io<'a, '_, B, E>) -> Result<Output<'a>, E> {
        match self.new.row_count() {
            0 => Ok(Output::End),
            _ => self.seal(io),
        }
    }
}

fn to_root(height: u8, child: &FolderChild) -> FolderRoot {
    FolderRoot {
        id: child.id,
        height,
        totals: child.totals,
    }
}

impl<'a> Stage<'a, FolderEntry> {
    /// Merges old entries and a checked one-edit peek until an output settles.
    fn leaf<B: AsRef<[u8]>, E>(
        &mut self,
        edits: &mut Peekable<impl Iterator<Item = Result<FolderChange, E>>>,
        io: &mut Io<'a, '_, B, E>,
    ) -> Result<Output<'a>, E> {
        if let Some(span) = self.reuse.take() {
            return Ok(Output::Reuse(span));
        }
        loop {
            self.read_next(None, io)?;
            let edit = match edits.peek() {
                Some(Ok(edit)) => Some(edit),
                Some(Err(_)) => {
                    return Err(edits
                        .next()
                        .and_then(std::result::Result::err)
                        .ok_or_else(|| invalid("folder edit"))?);
                }
                None => None,
            };
            let order = match (self.next_row(), edit) {
                (Some(old), Some(edit)) => old.name.cmp(edit.key()),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => return self.finish(io),
            };
            if order == Ordering::Less
                && self.can_rejoin(io)?
                && let Some(out) = self.rejoin(edit.map(FolderChange::key), io)?
            {
                return Ok(out);
            }
            let old_id = self.next_row().and_then(|row| self.old_id(&row.name));
            if order == Ordering::Less {
                let old = self
                    .take_old(io.base.profile())
                    .ok_or_else(|| invalid("folder entry"))?;
                if let Some(out) = self.push(old, old_id, io)? {
                    return Ok(out);
                }
                continue;
            }
            let old = if order == Ordering::Equal {
                self.take_old(io.base.profile())
            } else {
                None
            };
            let old = match old {
                Some(row) if matches!(row.kind, FolderEntryKind::Unknown { flags, .. } if flags & RecordOperation::Delete as u8 != 0) =>
                {
                    return Err(ListChangeError::UnknownRemove(row.name));
                }
                other => other,
            };
            match edits
                .next()
                .transpose()?
                .ok_or_else(|| invalid("folder edit"))?
            {
                FolderChange::Put(row) => {
                    let old_id = old_id.filter(|_| order == Ordering::Equal);
                    if let Some(out) = self.push(row, old_id, io)? {
                        return Ok(out);
                    }
                }
                FolderChange::Remove(name) if old.is_none() => {
                    return Err(ListChangeError::MissingName(name));
                }
                FolderChange::Remove(_) => {}
            }
        }
    }
}

impl<'a> Stage<'a, FolderChild> {
    /// Merges finalized references, holding the buffer open at a lower stop.
    fn upper<B: AsRef<[u8]>, E>(
        &mut self,
        pull: &mut Pull<'a, '_, B, E>,
        pending: &mut Option<Output<'a>>,
        io: &mut Io<'a, '_, B, E>,
    ) -> Result<Output<'a>, E> {
        if let Some(span) = self.reuse.take() {
            return Ok(Output::Reuse(span));
        }
        loop {
            let input = match pending.take() {
                Some(input) => input,
                None => pull(io)?,
            };
            match input {
                Output::Part(row) => {
                    while {
                        self.read_next(None, io)?;
                        self.next_row()
                            .is_some_and(|old| old.first_name < row.first_name)
                    } {
                        self.take_old(io.base.profile());
                    }
                    let old_id = self.old_id(&row.first_name);
                    if self
                        .next_row()
                        .is_some_and(|old| old.first_name == row.first_name)
                    {
                        self.take_old(io.base.profile());
                    }
                    if let Some(out) = self.push(row, old_id, io)? {
                        return Ok(out);
                    }
                }
                Output::Reuse(span) => {
                    let first = span
                        .first
                        .as_ref()
                        .ok_or_else(|| invalid("folder reuse start"))?;
                    let reference = first.root();
                    if io.base.root() == Some(reference) {
                        // A new height has no old parent row for the reused root.
                        let child = FolderChild {
                            first_name: copy_name(first.first_name())?,
                            id: reference.id,
                            totals: reference.totals,
                        };
                        if let Some(out) = self.push(child, None, io)? {
                            return Ok(out);
                        }
                        continue;
                    }
                    let first = first.first_name();
                    self.read_next(span.stop.as_ref(), io)?;
                    while let Some(row) = self
                        .next_row()
                        .filter(|row| span.stop.as_ref().is_none_or(|stop| row.key() < stop))
                    {
                        if row.key() < first {
                            self.take_old(io.base.profile());
                        } else {
                            let old_id = self.old_id(row.key());
                            if self.can_rejoin(io)?
                                && let Some(out) = self.rejoin(span.stop.as_ref(), io)?
                            {
                                if span.stop.is_some() {
                                    *pending = Some(Output::Reuse(span));
                                }
                                return Ok(out);
                            }
                            let row = self
                                .take_old(io.base.profile())
                                .ok_or_else(|| invalid("folder child row"))?;
                            if let Some(out) = self.push(row, old_id, io)? {
                                *pending = Some(Output::Reuse(span));
                                return Ok(out);
                            }
                        }
                        self.read_next(span.stop.as_ref(), io)?;
                    }
                    if span.stop.is_none() {
                        return self.finish(io);
                    }
                }
                Output::End => return self.finish(io),
            }
        }
    }
}

/// Resolves a single remaining part or streams multiple parts into the parent.
fn root<'a, B: AsRef<[u8]>, E>(
    height: u8,
    prefix: Span<'a>,
    pull: &mut Pull<'a, '_, B, E>,
    io: &mut Io<'a, '_, B, E>,
) -> Result<FolderContent, E> {
    let mut first = if prefix.first.is_some() {
        None
    } else {
        Some(pull(io)?)
    };
    if let Some(Output::End) = first {
        return Ok(FolderContent::Empty);
    }
    let span = match &first {
        Some(Output::Reuse(span)) => Some(span),
        None => Some(&prefix),
        _ => None,
    };
    let multiple = span.is_some_and(|span| {
        span.first
            .as_ref()
            .and_then(FolderPartAt::next_name)
            .is_some_and(|next| span.stop.as_ref().is_none_or(|stop| next < stop))
    });
    let mut second = if multiple { None } else { Some(pull(io)?) };
    if let Some(Output::End) = second {
        let root = match first {
            Some(Output::Part(child)) => to_root(height, &child),
            Some(Output::Reuse(span)) => io.promote(
                span.first
                    .as_ref()
                    .ok_or_else(|| invalid("folder reuse start"))?,
            )?,
            None => io.promote(
                prefix
                    .first
                    .as_ref()
                    .ok_or_else(|| invalid("folder reuse start"))?,
            )?,
            _ => return Err(invalid("folder root").into()),
        };
        return Ok(FolderContent::List(root));
    }
    let next = height
        .checked_add(1)
        .filter(|height| *height <= MAX_HEIGHT)
        .ok_or_else(|| invalid("folder part height"))?;
    let mut parent = Stage::<FolderChild>::new(next, io.limits.look_back);
    let key = prefix
        .stop
        .as_ref()
        .ok_or_else(|| invalid("folder restart"))?;
    let parent_prefix = parent.start(key, io)?;
    let mut pending = Some(Output::Reuse(Span {
        first: prefix.first,
        stop: prefix.stop,
    }))
    .filter(|output| matches!(output, Output::Reuse(span) if span.first.is_some()));
    let mut source = |io: &mut Io<'a, '_, B, E>| match first.take().or_else(|| second.take()) {
        Some(out) => Ok(out),
        None => pull(io),
    };
    root(
        next,
        parent_prefix,
        &mut |io| parent.upper(&mut source, &mut pending, io),
        io,
    )
}

/// Edits the checked folder from its first affected leaf through the final root.
pub(super) fn recut<B: AsRef<[u8]>, E>(
    base: &ValidatedFolderList,
    edits: impl Iterator<Item = Result<FolderChange, E>>,
    mut fetch: impl FnMut(GrainId, usize) -> std::result::Result<Option<B>, E>,
    mut sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<FolderContent, E> {
    let mut edits = edits.peekable();
    let key = match edits.peek() {
        Some(Ok(edit)) => edit.key(),
        Some(Err(_)) => {
            return Err(edits
                .next()
                .and_then(std::result::Result::err)
                .ok_or_else(|| invalid("folder edit"))?);
        }
        None => {
            return Ok(base
                .root()
                .map_or(FolderContent::Empty, FolderContent::List));
        }
    };
    let limits = folder_limits(base.profile())?;
    let mut stage = Stage::<FolderEntry>::new(0, limits.look_back);
    let mut io = Io {
        base,
        limits,
        fetch: &mut fetch,
        sink: &mut sink,
    };
    let prefix = stage.start(key, &mut io)?;
    root(0, prefix, &mut |io| stage.leaf(&mut edits, io), &mut io)
}
