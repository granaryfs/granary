// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::BTreeSet;
#[cfg(unix)]
use std::fs::{File, OpenOptions, remove_file};
use std::io;
#[cfg(unix)]
use std::io::{Read as _, Seek, SeekFrom, Write as _};
use std::num::NonZeroU64;

use crate::encoding::record::RecordOperation::Read;
#[cfg(unix)]
use crate::lists::build::build_folder;
use crate::lists::build::folder::tests::{child, entry, name, raw};
#[cfg(unix)]
use crate::lists::read::entries_from;
use crate::lists::validate::{
    folder_tests::{build, fetch, natural_rows},
    validate_folder,
};

use super::*;
#[cfg(unix)]
use crate::lists::change::change_folder;

#[derive(Clone, Copy, Debug, Default)]
struct Buffered {
    rows: usize,
    bytes: usize,
}

#[derive(Default)]
struct Residency {
    levels: [Buffered; MAX_HEIGHT as usize + 1],
    peak: Buffered,
}

thread_local! {
    static RESIDENCY: RefCell<Option<Residency>> = const { RefCell::new(None) };
}

impl<R: Row> Stage<'_, R> {
    /// Samples live part rows and their reserved backing storage across all levels.
    pub(super) fn measure(&mut self, loaded: bool) {
        RESIDENCY.with_borrow_mut(|residency| {
            let Some(residency) = residency else { return };
            let old = self
                .old
                .as_ref()
                .map_or(&[][..], |(_, rows)| rows.as_slice());
            if loaded {
                // The decoder reserves one slot per declared row.
                self.old_capacity = old.len();
            }
            let (new, new_capacity) = self.new.row_buffer();
            residency.levels[usize::from(self.height)] = Buffered {
                rows: old.len() + new.len(),
                bytes: (self.old_capacity + new_capacity) * size_of::<R>()
                    + old
                        .iter()
                        .chain(new)
                        .map(Row::field_capacity)
                        .sum::<usize>(),
            };
            let rows = residency.levels.iter().map(|level| level.rows).sum();
            let bytes = residency.levels.iter().map(|level| level.bytes).sum();
            residency.peak.rows = residency.peak.rows.max(rows);
            residency.peak.bytes = residency.peak.bytes.max(bytes);
        });
    }
}

#[cfg(unix)]
struct StreamParts {
    file: File,
    index: BTreeMap<GrainId, (u64, usize)>,
    end: u64,
}

#[cfg(unix)]
impl StreamParts {
    /// Opens a disk-backed store whose handle owns its lifetime.
    fn new(count: usize) -> io::Result<Self> {
        for ordinal in 0.. {
            let path =
                std::env::temp_dir().join(format!("granary-folder-stream-{count}-{ordinal}"));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    remove_file(path)?;
                    return Ok(Self {
                        file,
                        index: BTreeMap::new(),
                        end: 0,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        unreachable!("the ordinal range is unbounded")
    }

    /// Appends one addressed frame and indexes its position.
    fn write(&mut self, id: GrainId, bytes: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(bytes)?;
        assert!(self.index.insert(id, (self.end, bytes.len())).is_none());
        self.end += u64::try_from(bytes.len()).unwrap();
        Ok(())
    }

    /// Fetches the requested frame under the supplied read cap.
    fn fetch(&mut self, id: GrainId, cap: usize) -> io::Result<Option<Vec<u8>>> {
        let Some(&(offset, len)) = self.index.get(&id) else {
            return Ok(None);
        };
        assert!(len <= cap);
        self.file.seek(SeekFrom::Start(offset))?;
        let mut bytes = vec![0; len];
        self.file.read_exact(&mut bytes)?;
        Ok(Some(bytes))
    }
}

/// Compares a streaming edit and its complete reachable store with a dense build.
#[cfg(unix)]
fn streaming_change(count: usize, remove_first: bool) {
    let profile = FolderProfile::WORKING;
    let parts = RefCell::new(StreamParts::new(count).unwrap());
    let source = |id, cap| parts.borrow_mut().fetch(id, cap);
    let append = |id, bytes: &[u8]| parts.borrow_mut().write(id, bytes);
    let row = |i| entry(name(i, 17, |n| !raw(0, n, profile.divisor())), 4096);
    let before = build_folder(profile, (0..count).map(|i| Ok(row(i))), append).unwrap();
    let base_parts = parts.borrow().index.len();
    let base_bytes = parts.borrow().end;
    let base = validate_folder(before, profile, Read, source).unwrap();
    let changed = [count / 5, count / 2, count * 4 / 5];
    let final_row = |i| {
        let mut row = row(i);
        if !remove_first && changed.contains(&i) {
            row.policy = NonZeroU64::new(43);
        }
        row
    };
    let edits: Vec<_> = if remove_first {
        vec![FolderChange::Remove(row(0).name)]
    } else {
        changed
            .into_iter()
            .map(|i| FolderChange::Put(final_row(i)))
            .collect()
    };
    let mut reads = 0;
    let mut read_bytes = 0;
    let mut unique_reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    RESIDENCY.set(Some(Residency::default()));
    let result = change_folder(
        &base,
        edits.into_iter().map(Ok),
        |id, cap| {
            reads += 1;
            unique_reads.insert(id);
            let part = source(id, cap)?;
            read_bytes += part.as_ref().map_or(0, Vec::len);
            Ok(part)
        },
        |id, bytes| {
            if let FolderPart::Upper { rows, .. } =
                FolderPart::decode(bytes, profile, Read).unwrap()
            {
                assert!(
                    rows.iter()
                        .all(|child| parts.borrow().index.contains_key(&child.id))
                );
            }
            assert!(writes.insert(id), "part delivered twice");
            append(id, bytes)
        },
    )
    .unwrap();
    let peak = RESIDENCY.take().unwrap().peak;
    let write_bytes = parts.borrow().end - base_bytes;
    check_streaming_result(
        result,
        profile,
        usize::from(remove_first)..count,
        final_row,
        source,
        &writes,
    );
    assert!(
        peak.rows > 0 && peak.rows < 3 * profile.row_limit(),
        "{peak:?}"
    );
    assert!(
        peak.bytes > 0 && peak.bytes < 4 * profile.byte_limit(),
        "{peak:?}"
    );
    if remove_first {
        assert!(
            writes.len() > base_parts - 10,
            "forced byte cuts should shift through EOF"
        );
        assert!(reads < base_parts * 6, "navigation should advance by part");
    } else {
        assert!(
            reads < base_parts / 20,
            "distant edits should skip most parts"
        );
        assert!(writes.len() <= 10, "stable cuts should keep distant parts");
    }
    eprintln!(
        "{count} rows: peak {} buffered rows, {} allocated row bytes; reads {} ({} distinct, {} bytes); writes {} ({} bytes); base {} parts, {} bytes",
        peak.rows,
        peak.bytes,
        reads,
        unique_reads.len(),
        read_bytes,
        writes.len(),
        write_bytes,
        base_parts,
        base_bytes,
    );
}

/// Checks the independently rebuilt frames, write reachability and full ordered walk.
#[cfg(unix)]
#[track_caller]
fn check_streaming_result(
    result: FolderContent,
    profile: FolderProfile,
    range: std::ops::Range<usize>,
    final_row: impl Fn(usize) -> FolderEntry,
    source: impl Fn(GrainId, usize) -> io::Result<Option<Vec<u8>>>,
    writes: &BTreeSet<GrainId>,
) {
    let mut expected_parts = BTreeSet::new();
    let expected = build_folder(
        profile,
        range.clone().map(|i| Ok(final_row(i))),
        |id, bytes| {
            assert!(expected_parts.insert(id));
            assert_eq!(source(id, profile.byte_limit())?.as_deref(), Some(bytes));
            Ok::<_, io::Error>(())
        },
    )
    .unwrap();
    assert_eq!(result, expected);
    assert!(
        writes.is_subset(&expected_parts),
        "all writes must be reachable"
    );
    let candidate = validate_folder(result, profile, Read, &source).unwrap();
    let mut actual = entries_from(&candidate, None, source);
    for i in range {
        assert_eq!(actual.next().unwrap().unwrap().entry, final_row(i));
    }
    assert!(actual.next().is_none());
}

#[test]
#[cfg(unix)]
fn folder_change_bounds_buffered_rows_during_a_shifted_stretch() {
    streaming_change(2_000, true);
}

#[test]
#[cfg(unix)]
#[ignore = "streams 100,000 maximal links and shifts the forced leaf cuts"]
fn folder_change_streams_100_thousand_long_links() {
    streaming_change(100_000, true);
}

#[test]
#[cfg(unix)]
#[ignore = "streams 1,000,000 maximal links and edits three distant windows"]
fn folder_change_streams_one_million_long_links() {
    streaming_change(1_000_000, false);
}

#[test]
fn folder_change_restores_upper_history_across_grandparents() {
    let profile = FolderProfile::WORKING;
    let forced = 24 * 25;
    let short = forced + 409;
    let rows: Vec<_> = (0..(short + 4) * 25)
        .map(|i| {
            let (leaf, index) = (i / 25, i % 25);
            let key = name(
                i,
                if index == 0 && (forced..=short).contains(&leaf) {
                    255
                } else {
                    17
                },
                |key| {
                    raw(0, key, profile.divisor()) == (index == 24)
                        && (index != 0
                            || raw(1, key, profile.divisor())
                                == ((leaf < forced && leaf % 25 == 24) || leaf == short))
                        && (index != 0 || raw(2, key, profile.divisor()) == (leaf == forced))
                },
            );
            entry(key, 0)
        })
        .collect();
    let (before, parts) = build(profile, rows.iter().cloned());
    let base = validate_folder(before, profile, Read, fetch(profile, &parts)).unwrap();
    let key = &rows[short * 25].name;
    let mut source = fetch(profile, &parts);
    let (at, part) = FolderPartAt::seek(&base, 1, Some(key), &mut source)
        .unwrap()
        .unwrap();
    assert_eq!(at.first_name(), key);
    assert_eq!(
        part.row_count(),
        1,
        "the natural cut must follow the byte cut"
    );
    let (right, _) = FolderPartAt::seek(&base, 2, Some(key), &mut source)
        .unwrap()
        .unwrap();
    let (left, _) = right.previous_part(&mut source).unwrap().unwrap();
    let prior_key = &rows[forced * 25].name;
    let (prior, part) = FolderPartAt::seek(&base, 1, Some(prior_key), &mut source)
        .unwrap()
        .unwrap();
    assert_eq!(part.row_count(), 409);
    assert_eq!(
        right.first_name(),
        key,
        "restart must cross a grandparent border"
    );

    let mut trace = Vec::new();
    let mut io = Io {
        base: &base,
        limits: folder_limits(profile).unwrap(),
        fetch: &mut |id, cap| {
            trace.push(id);
            source(id, cap)
        },
        sink: &mut |_, _| panic!("restoring history must not write"),
    };
    let mut stage = Stage::<FolderChild>::new(1, io.limits.look_back);
    stage.restore(Some(at), &mut io).unwrap();
    assert_eq!(
        stage.new.quiet_run_len(),
        24,
        "must restore all 24 quiet decisions"
    );
    assert!(
        trace
            .windows(2)
            .any(|pair| pair == [left.root().id, prior.root().id])
    );

    let mut edited = rows[(short + 2) * 25].clone();
    edited.policy = NonZeroU64::new(43);
    super::super::tests::compare_change(
        profile,
        rows,
        BTreeMap::from([(edited.name.clone(), Some(edited))]),
    );
}

#[test]
fn folder_change_promotion_checks_the_retained_unary_path() {
    let profile = FolderProfile::WORKING;
    let rows: Vec<_> = natural_rows(626, 2).collect();
    let (content, parts) = build(profile, rows.iter().cloned());
    let base = validate_folder(content, profile, Read, fetch(profile, &parts)).unwrap();
    let last_key = &rows.last().unwrap().name;
    let mut source = fetch(profile, &parts);
    let (wrapper, part) = FolderPartAt::seek(&base, 1, Some(last_key), &mut source)
        .unwrap()
        .unwrap();
    assert_eq!(part.row_count(), 1);
    let (leaf, _) = FolderPartAt::seek(&base, 0, Some(last_key), &mut source)
        .unwrap()
        .unwrap();
    let mut edge = leaf.root();
    edge.height = 1;
    assert!(matches!(
        base.fetch_part(edge, &mut source),
        Err(ListReadError::HeightMismatch { id }) if id == edge.id
    ));
    edge = leaf.root();
    edge.totals.name_count += 1;
    assert!(matches!(
        base.fetch_part(edge, &mut source),
        Err(ListReadError::TotalsMismatch { id }) if id == edge.id
    ));
    for missing in [wrapper.root().id, leaf.root().id] {
        let mut calls = Vec::new();
        let mut io = Io {
            base: &base,
            limits: folder_limits(profile).unwrap(),
            fetch: &mut |id, cap| {
                calls.push(id);
                if id == missing {
                    Ok(None)
                } else {
                    source(id, cap)
                }
            },
            sink: &mut |_, _| panic!("unary promotion must not write"),
        };
        assert!(
            matches!(io.promote(&wrapper), Err(ListChangeError::Read(ListReadError::MissingPart { id })) if id == missing)
        );
        assert_eq!(calls.last(), Some(&missing));
        assert_eq!(
            calls.len(),
            if missing == wrapper.root().id { 1 } else { 2 }
        );
    }
    let removed = rows[..625]
        .iter()
        .map(|row| (row.name.clone(), None))
        .collect();
    super::super::tests::compare_change(profile, rows, removed);
}

/// Checks that the highest root can be built but cannot grow another level.
#[test]
fn folder_change_refuses_growth_past_the_highest_root() {
    let profile = FolderProfile::WORKING;
    let no_fetch = |_, _| -> io::Result<Option<&[u8]>> { panic!("no old list") };
    let base = validate_folder(FolderContent::Empty, profile, Read, no_fetch).unwrap();
    for height in [MAX_HEIGHT - 1, MAX_HEIGHT] {
        let mut children = (0..2).map(|i| child(name(i, 17, |_| true)));
        let writes = Cell::new(0);
        let mut io = Io {
            base: &base,
            limits: folder_limits(profile).unwrap(),
            fetch: &mut { no_fetch },
            sink: &mut |_, _| {
                writes.set(writes.get() + 1);
                Ok(())
            },
        };
        let prefix = Span {
            first: None,
            stop: Some(name(0, 17, |_| true)),
        };
        let result = root(
            height,
            prefix,
            &mut |_| Ok(children.next().map_or(Output::End, Output::Part)),
            &mut io,
        );
        if height == MAX_HEIGHT {
            assert!(matches!(result, Err(ListChangeError::Value(_))));
            assert_eq!(writes.get(), 0);
        } else {
            assert!(matches!(result, Ok(FolderContent::List(root)) if root.height == MAX_HEIGHT));
            assert_eq!(writes.get(), 1);
        }
    }
}
