// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Files with sound custody whose content does not fit the selected store.

use super::{gates::record, *};
use granary_core::{
    overlay_journal::{MarkState, StagingHeader},
    overlay_ownership as o,
    retained_archive::ArchiveName,
    retained_submission as p,
    testkit::ownership_fixture,
};

const WRITER: [u8; 16] = [2; 16];
const CEILING: u64 = 4;

/// A store with unfinished local work and a publication folder, for the scope
/// of the retained publication fixture.
struct Selected {
    _scratch: ScratchDir,
    root: PathBuf,
    area: PathBuf,
    publications: PathBuf,
    scope: [u8; 32],
    volume: VolumeName,
}

/// A file to add to a [`Selected`] store.
struct Case {
    volume: VolumeName,
    /// The path below the overlay folder or, for a publication, its file name.
    file: String,
    publication: bool,
    bytes: Vec<u8>,
}

impl Selected {
    fn new(volume: &VolumeName) -> Self {
        let digest = record().scope.digest().unwrap();
        let (scratch, root, area) = empty_store(&digest, volume);
        let publications = root.join("publications").join(&digest);
        let mut io = OverlayDisk::new(&root, nix::unistd::geteuid().as_raw());
        for dir in [publications.parent().unwrap(), &publications] {
            io.create_directory(dir).unwrap();
        }
        let writer = WriterRecord {
            writer: WRITER,
            ceiling: CEILING,
            volume: volume.clone(),
        };
        put(&area.join("writer"), &writer.encode().unwrap());
        let header = JournalHeader {
            version: granary_core::overlay_journal::JournalVersion::CURRENT,
            writer: WRITER,
            base_root: GrainId::of(b"test"),
            base_seq: 1,
            next_stage_id: 2,
            receipt_generation: 0,
        };
        put(&area.join("journal"), &header.encode().unwrap());
        put(
            &area.join("staging/0000000000000001"),
            &staging_header(WRITER, 1, MarkState::Absent),
        );
        Self {
            _scratch: scratch,
            root,
            area,
            publications,
            scope: granary_core::overlay_discard::parse_hex(&digest).unwrap(),
            volume: volume.clone(),
        }
    }

    fn discard(&self, tuple: Option<Tuple>) -> Result<Row, Refusal> {
        discard_overlay(&self.root, self.scope, &self.volume, tuple).map_err(DiscardError::reason)
    }

    fn plan(&self) -> Tuple {
        let name = self.discard(None).unwrap().name;
        (name.writer, name.incarnation)
    }

    /// Add the case's file to the overlay folder `area` or beside the publications.
    fn plant(&self, area: &Path, case: &Case) {
        let folder = if case.publication {
            &self.publications
        } else {
            area
        };
        put(&folder.join(&case.file), &case.bytes);
    }
}

/// Encodes a staging header for the given writer, stage and mark.
pub(in crate::overlay_discard) fn staging_header(
    writer: [u8; 16],
    stage_id: u64,
    mark: MarkState,
) -> Vec<u8> {
    StagingHeader {
        writer,
        stage_id,
        mark,
    }
    .encode()
    .unwrap()
}

fn ownership(edit: impl FnOnce(&mut o::Carrier)) -> Vec<u8> {
    let mut carrier = o::Carrier {
        scope: record().scope,
        volume: record().volume,
        writer: WRITER,
        ..ownership_fixture()
    };
    edit(&mut carrier);
    o::encode(&carrier).unwrap()
}

/// One file for every way its content can fail to fit the selected store.
fn cases() -> Vec<Case> {
    let volume = record().volume;
    let other = VolumeName::from_bytes(b"another").unwrap();
    let overlay = |file: &str, bytes| Case {
        volume: volume.clone(),
        file: file.to_owned(),
        publication: false,
        bytes,
    };
    let publication = |volume: &VolumeName, file, bytes| Case {
        volume: volume.clone(),
        file,
        publication: true,
        bytes,
    };
    let mut other_scope = record();
    other_scope.scope.credential_context = b"another context".to_vec();
    let other_id = ArchiveName {
        volume: volume.clone(),
        publication_id: record().publication_id.map(|byte| !byte),
        settled: false,
    };
    let published = p::encode(&record()).unwrap();
    let live = |volume: &VolumeName| format!("{}.sub", volume.as_str());
    vec![
        overlay(
            "staging/0000000000000002",
            staging_header([9; 16], 2, MarkState::Absent),
        ),
        overlay(
            "staging/0000000000000002",
            staging_header(WRITER, 3, MarkState::Absent),
        ),
        overlay("ownership", b"not an ownership record".to_vec()),
        overlay("ownership", ownership(|c| c.volume = other.clone())),
        overlay(
            "ownership",
            ownership(|c| c.scope = other_scope.scope.clone()),
        ),
        overlay("ownership", ownership(|c| c.writer = [9; 16])),
        overlay("ownership", ownership(|c| c.allocated = CEILING + 1)),
        publication(&volume, live(&volume), b"not a publication".to_vec()),
        publication(&other, live(&other), published.clone()),
        publication(&volume, live(&volume), p::encode(&other_scope).unwrap()),
        publication(&volume, other_id.file_name(), published),
    ]
}

#[test]
fn discard_and_reconcile_refuse_every_unusable_file() {
    for (index, case) in cases().iter().enumerate() {
        let live = Selected::new(&case.volume);
        let tuple = live.plan();
        live.plant(&live.area, case);
        let before = snapshot(&live.root);
        for selection in [None, Some(tuple)] {
            assert_eq!(live.discard(selection), Err(FOREIGN), "case {index}");
        }
        assert_eq!(snapshot(&live.root), before, "case {index}");

        let archived = Selected::new(&case.volume);
        let tuple = archived.plan();
        let row = archived.discard(Some(tuple)).unwrap();
        let area = archived.area.with_file_name(row.name.leaf(false));
        archived.plant(&area, case);
        let before = snapshot(&archived.root);
        let refusal =
            ArchiveReconciliation::open(&archived.root, archived.scope, &archived.volume, tuple)
                .err()
                .map(DiscardError::reason);
        assert_eq!(refusal, Some(FOREIGN), "case {index}");
        assert_eq!(snapshot(&archived.root), before, "case {index}");
    }
}

#[test]
fn discard_accepts_ownership_of_the_selected_store() {
    let live = Selected::new(&record().volume);
    put(&live.area.join("ownership"), &ownership(|_| {}));
    live.plan();
}

#[test]
fn a_noting_walk_names_unusable_files_and_keeps_their_bytes() {
    for (index, case) in cases().iter().enumerate() {
        let live = Selected::new(&case.volume);
        live.plant(&live.area, case);
        let area = fsguard::open_directory(&live.area).unwrap();
        let publications = fsguard::open_directory(&live.publications).unwrap();
        let digest = hex(&live.scope);
        let mut walk = Walk {
            mount: disk::mount(&area).unwrap(),
            barriers: None,
            for_export: true,
        };
        let overlay = walk.overlay(&area, &digest, &live.volume).unwrap();
        let published = walk
            .publications(Some(&publications), &digest, &live.volume)
            .unwrap();
        // A misbound staging file is left for its stage to report.
        let expected: Vec<_> = if case.publication {
            vec![format!("publications/{}", case.file)]
        } else if case.file == "ownership" {
            vec![case.file.clone()]
        } else {
            Vec::new()
        };
        let noted = [overlay.tree.unusable, published.tree.unusable].concat();
        assert_eq!(noted, expected, "case {index}");
        let entries = [overlay.tree.entries, published.tree.entries].concat();
        let entry = (
            case.file.clone().into_bytes(),
            Some((case.bytes.len() as u64, *GrainId::of(&case.bytes).digest())),
        );
        assert!(entries.contains(&entry), "case {index}");
    }
}

#[test]
fn a_noting_walk_still_refuses_an_unusable_file_in_unmerged() {
    let live = Selected::new(&record().volume);
    let mut io = OverlayDisk::new(&live.root, nix::unistd::geteuid().as_raw());
    io.create_directory(&live.area.join("unmerged")).unwrap();
    put(
        &live.area.join("unmerged/0000000000000002"),
        &staging_header([9; 16], 2, MarkState::Absent),
    );
    let area = fsguard::open_directory(&live.area).unwrap();
    let mut walk = Walk {
        mount: disk::mount(&area).unwrap(),
        barriers: None,
        for_export: true,
    };
    let refused = walk.overlay(&area, &hex(&live.scope), &live.volume);
    assert!(matches!(refused, Err(disk::Error::Refused(FOREIGN))));
}
