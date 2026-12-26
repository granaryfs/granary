// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::{
    OverlayDisk, OverlayIo as _, fsguard,
    overlay_discard::tests::{empty_store, put, set_mode, snapshot, unusable::staging_header},
    overlay_test_support::{ScratchDir, bind, file_create_record, location, write},
};
use granary_core::{
    hash::GrainId,
    manifest::{self, FileGrains, GrainRef, SymlinkTarget},
    overlay_discard::parse_hex,
    overlay_journal::{
        BindCause, CreateKind, DeleteKind, JournalHeader, MarkState, Record, RecreateAnchor,
        SyncedMark,
    },
};
use nix::sys::stat::{Mode, mode_t, umask};
use std::{
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _},
    path::PathBuf,
};

mod findings;
mod manifest_rows;
mod output;
mod versions;

const SCOPE: [u8; 32] = [1; 32];
const WRITER: [u8; 16] = [2; 16];
const CEILING: u64 = 100;

/// A stopped store built from its records and staging files.
struct Work {
    _scratch: ScratchDir,
    root: PathBuf,
    area: PathBuf,
    /// A private folder outside the store.
    outside: PathBuf,
    scope: [u8; 32],
    volume: VolumeName,
    header: JournalHeader,
    records: Vec<Record>,
    /// Bytes after the last complete record.
    tail: Vec<u8>,
}

/// The files of a finished export: the manifest by fields, the rest by name.
pub(crate) struct Copied {
    pub(crate) rows: Vec<Vec<String>>,
    pub(crate) files: BTreeMap<String, Vec<u8>>,
}

impl Copied {
    /// Returns the selected rows as space-separated fields without the row kind.
    fn rows(&self, kind: &str) -> Vec<String> {
        self.rows
            .iter()
            .filter(|row| row[0] == kind)
            .map(|row| row[1..].join(" "))
            .collect()
    }

    /// The findings of a stage.
    fn findings(&self, id: u64) -> &str {
        let id = id_field(Some(id));
        self.rows
            .iter()
            .find(|row| row[0] == "stage" && row[1] == id)
            .and_then(|row| row.last())
            .unwrap()
    }

    /// The exported files of a stage by what follows the id in their names.
    fn versions(&self, id: u64) -> BTreeMap<&str, &[u8]> {
        self.files
            .iter()
            .filter_map(|(name, bytes)| {
                let rest = name.strip_prefix(&id_field(Some(id)))?;
                Some((rest, bytes.as_slice()))
            })
            .collect()
    }
}

impl Work {
    fn new() -> Self {
        Self::in_scope(&hex(&SCOPE))
    }

    fn in_scope(scope: &str) -> Self {
        let volume = VolumeName::from_bytes(b"vol").unwrap();
        let (scratch, root, area) = empty_store(scope, &volume);
        let outside = root.with_file_name("outside");
        create_directory(&outside, 0o700);
        Self {
            _scratch: scratch,
            root,
            area,
            outside,
            scope: parse_hex(scope).unwrap(),
            volume,
            header: JournalHeader {
                version: granary_core::overlay_journal::JournalVersion::CURRENT,
                writer: WRITER,
                base_root: GrainId::of(b"base root"),
                base_seq: 7,
                next_stage_id: 1,
                receipt_generation: 0,
            },
            records: Vec::new(),
            tail: Vec::new(),
        }
    }

    /// Store `bytes` as file content that can be read back without a network.
    fn content(&self, bytes: &[u8]) -> GrainId {
        self.content_of_grains(&[(bytes, true)])
    }

    /// Store file content made of these grains, each only if it is present.
    fn content_of_grains(&self, parts: &[(&[u8], bool)]) -> GrainId {
        let store = Store::open(&self.root).unwrap();
        let mut size = 0;
        let mut grains = Vec::new();
        for &(bytes, present) in parts {
            let id = GrainId::of(bytes);
            if present {
                store.put(&id, bytes).unwrap();
            }
            size += bytes.len() as u64;
            grains.push(GrainRef {
                id,
                unpacked_len: u32::try_from(bytes.len()).unwrap(),
            });
        }
        let payload = manifest::node::file_payload(size, &FileGrains::Inline(grains)).unwrap();
        let id = GrainId::of(&payload);
        store.put(&id, &payload).unwrap();
        id
    }

    fn staging(&self, id: u64) -> PathBuf {
        self.area.join("staging").join(id_field(Some(id)))
    }

    /// Add a staging file with a sound header.
    fn staged(&self, id: u64, mark: MarkState, payload: &[u8]) {
        put(
            &self.staging(id),
            &[staging_header(WRITER, id, mark), payload.to_vec()].concat(),
        );
    }

    /// The writer record that binds this fixture's journal.
    fn writer(&self) -> WriterRecord {
        WriterRecord {
            writer: WRITER,
            ceiling: CEILING,
            volume: self.volume.clone(),
        }
    }

    /// Fold the fixture's journal before testing examination of its stages.
    fn journal(&self) -> LocalJournal {
        let bytes = j::encode_journal(&self.header, &self.records).unwrap();
        LocalJournal::load(&bytes, &self.writer()).unwrap()
    }

    /// Add the writer record and the journal.
    fn seal(&self) {
        put(&self.area.join("writer"), &self.writer().encode().unwrap());
        let mut journal = j::encode_journal(&self.header, &self.records).unwrap();
        journal.extend_from_slice(&self.tail);
        put(&self.area.join("journal"), &journal);
    }

    fn output(&self) -> PathBuf {
        self.outside.join("out")
    }

    /// Exports with the public entry point and checks the store.
    #[track_caller]
    fn export(&self) -> Result<OverlayExport, Error> {
        self.check_unchanged(|| {
            export_overlay(&self.root, self.scope, &self.volume, &self.output())
        })
    }

    /// Exports with a fault hook and checks the store.
    #[track_caller]
    fn export_with(&self, output: &Path, step: &mut Step<'_>) -> Result<OverlayExport, Error> {
        self.check_unchanged(|| export_with(&self.root, self.scope, &self.volume, output, step))
    }

    /// Checks the whole source tree around an export.
    #[track_caller]
    fn check_unchanged(
        &self,
        export: impl FnOnce() -> Result<OverlayExport, Error>,
    ) -> Result<OverlayExport, Error> {
        let before = snapshot(&self.root);
        let result = export();
        assert!(
            snapshot(&self.root) == before,
            "the store changed: {result:?}"
        );
        result
    }

    /// Seal and export the store and read the result back.
    #[track_caller]
    fn copied(&self, expected_findings: bool) -> Copied {
        self.seal();
        self.copied_as_is(expected_findings)
    }

    /// Export the store as it lies on disk and check the expected completion status.
    #[track_caller]
    fn copied_as_is(&self, expected_findings: bool) -> Copied {
        let export = self.export().unwrap();
        let copied = read_export(&self.output());
        let end: Vec<_> = copied.rows.iter().filter(|row| row[0] == "end").collect();
        assert_eq!(end, [copied.rows.last().unwrap()]);
        assert_eq!(
            end[0],
            &[
                "end".to_owned(),
                export.stage_count.to_string(),
                export.history_count.to_string(),
                if expected_findings { "findings" } else { "ok" }.to_owned(),
            ],
        );
        assert_eq!(export.stage_count, copied.rows("stage").len() as u64);
        assert_eq!(export.history_count, copied.rows("history").len() as u64);
        assert_eq!(export.findings, expected_findings);
        copied
    }
}

/// One new file with bytes, not sealed yet.
fn one_file() -> Work {
    let mut work = Work::new();
    work.records = vec![file_create_record(b"f", 1), write(1, 0, b"ab")];
    work.staged(1, MarkState::Absent, b"ab");
    work
}

/// Create a directory at `path` and set its exact mode without umask masking.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "make a folder in the test-owned scratch tree"
)]
fn create_directory(path: &Path, mode: u32) {
    std::fs::DirBuilder::new().mode(mode).create(path).unwrap();
    let directory = fsguard::open_directory(path).unwrap();
    set_mode(&directory, mode);
}

/// Read the export manifest and every file under `by-id`.
#[track_caller]
pub(crate) fn read_export(output: &Path) -> Copied {
    let read = |folder: &Path, skip: Option<&str>| -> BTreeMap<String, Vec<u8>> {
        let directory = fsguard::open_directory(folder).unwrap();
        disk::names(&directory)
            .unwrap()
            .into_iter()
            .filter(|name| skip.is_none_or(|skipped| name != skipped))
            .map(|name| {
                let mut bytes = Vec::new();
                at::regular_read(&directory, &name, folder)
                    .unwrap()
                    .read_to_end(&mut bytes)
                    .unwrap();
                (name.into_string().unwrap(), bytes)
            })
            .collect()
    };
    let mut files = read(output, Some("by-id"));
    let manifest = String::from_utf8(files.remove(MANIFEST).unwrap()).unwrap();
    let rows = manifest
        .lines()
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect();
    assert_eq!(files.len(), 0, "only the manifest lies beside by-id");
    let files = read(&output.join("by-id"), None);
    Copied { rows, files }
}

/// Runs `action` and checks that it reports no failed operation. One writer
/// refusal made on purpose shows that such a report would be recorded.
#[track_caller]
fn without_write_failure<T>(action: impl FnOnce() -> T) -> T {
    let mut output = None;
    let events = crate::observe::tests::capture(crate::observe::LogFormat::Json, "trace", || {
        output = Some(action());
        let _control = OverlayError::refused("stage missing");
    });
    let failures: Vec<_> = events
        .iter()
        .filter(|line| line.contains(r#""event":"op.failed""#))
        .collect();
    assert_eq!(failures.len(), 1, "{events:?}");
    assert!(
        failures[0].contains(r#""kind":"overlay_write""#)
            && failures[0].contains(r#""class":"refused""#),
        "{events:?}"
    );
    output.unwrap()
}

fn truncate(stage_id: u64, new_size: u64) -> Record {
    Record::Truncate { stage_id, new_size }
}

fn synced(stage_id: u64, content: GrainId, synced_size: u64, generation: u64) -> Record {
    Record::FileSynced {
        stage_id,
        synced_size,
        content,
        generation,
        prepared_root: GrainId::of(&generation.to_be_bytes()),
    }
}
