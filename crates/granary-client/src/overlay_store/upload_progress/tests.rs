// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::OverlayDisk;
use crate::fsguard::{
    at::{PARENT_SYNCS, ParentSync},
    testutil::directory_identity,
};
use crate::overlay_test_support::ScratchDir;
use granary_core::binfmt::BIN_FIXED_HEADER_LEN;

const BINDING: Digest = [7; DIGEST_LEN];

/// Retrying removal must sync even when an earlier unlink left no names.
#[test]
fn upload_record_removal_syncs_absence() {
    let (scratch, file) = upload_progress_file();
    let _capture = ParentSync::SyncAll.capture();
    remove(
        &mut file.io.clone(),
        &file.faults,
        &scratch.0,
        "scope",
        &crate::overlay_test_support::vol("uploads"),
    )
    .unwrap();
    assert_eq!(PARENT_SYNCS.take(), [directory_identity(&scratch.0)]);
}

/// Makes a complete index with extents for small frames.
fn confirmed_index(first: u32, count: u32) -> ConfirmedBin {
    let start = (BIN_FIXED_HEADER_LEN + count as usize * BIN_INDEX_ENTRY_LEN) as u64;
    let frame_len = 12;
    ConfirmedBin {
        digest: *GrainId::of(&first.to_be_bytes()).digest(),
        len: u32::try_from(start + u64::from(count * frame_len)).unwrap(),
        index: (0..count)
            .map(|i| BinIndexEntry {
                id: GrainId::of(&(first + i).to_be_bytes()),
                offset: start + u64::from(i * frame_len),
                comp_len: frame_len,
            })
            .collect(),
    }
}

#[test]
fn saved_index_rejects_bad_extents_and_duplicates() {
    let mut progress = UploadProgress {
        binding: BINDING,
        small: true,
        in_flight: false,
        bins: vec![confirmed_index(0, 3), confirmed_index(3, 1)],
    };
    let valid = progress.encode().unwrap();
    let decoded = UploadProgress::decode(&valid, BINDING).unwrap();
    assert_eq!(decoded.encode().unwrap(), valid);
    assert!(UploadProgress::decode(&valid, [6; DIGEST_LEN]).is_none());
    let mut damaged = valid.clone();
    damaged[FIXED_BYTES] ^= 1;
    assert!(UploadProgress::decode(&damaged, BINDING).is_none());
    assert!(UploadProgress::decode(&valid[..valid.len() - 1], BINDING).is_none());

    // Encoding recalculates the checksum, so the extent checks have to
    // reject these changes independently of it.
    progress.bins[0].index[1].offset += 1;
    assert!(UploadProgress::decode(&progress.encode().unwrap(), BINDING).is_none());
    progress.bins[0].index[1].offset -= 1;
    progress.bins[0].index[2].comp_len += 1;
    assert!(UploadProgress::decode(&progress.encode().unwrap(), BINDING).is_none());
    progress.bins[0].index[2].comp_len -= 1;
    let second = progress.bins[0].index[1].id;
    progress.bins[0].index[1].id = progress.bins[0].index[0].id;
    assert!(UploadProgress::decode(&progress.encode().unwrap(), BINDING).is_none());
    progress.bins[0].index[1].id = second;
    progress.bins[1].index[0].id = progress.bins[0].index[0].id;
    assert!(UploadProgress::decode(&progress.encode().unwrap(), BINDING).is_some());
    progress.bins[1].digest = progress.bins[0].digest;
    assert!(UploadProgress::decode(&progress.encode().unwrap(), BINDING).is_none());
}

#[test]
fn largest_upload_record_round_trips_and_syncs() {
    use std::os::unix::fs::MetadataExt as _;

    let full = binfmt::MAX_GRAINS_PER_BIN;
    let mut remaining = MAX_BYTES - FIXED_BYTES;
    let mut first = 0;
    let mut progress = UploadProgress {
        binding: BINDING,
        in_flight: false,
        small: true,
        bins: Vec::new(),
    };
    while remaining >= BIN_HEADER_BYTES + BIN_INDEX_ENTRY_LEN {
        let count =
            full.min(u32::try_from((remaining - BIN_HEADER_BYTES) / BIN_INDEX_ENTRY_LEN).unwrap());
        progress.bins.push(confirmed_index(first, count));
        remaining -= BIN_HEADER_BYTES + count as usize * BIN_INDEX_ENTRY_LEN;
        first += count;
    }
    let encoded = progress.encode().unwrap();
    assert!(encoded.len() > MAX_BYTES - BIN_INDEX_ENTRY_LEN);
    let scratch = ScratchDir::new();
    let uid = crate::fsguard::open_directory(&scratch.0)
        .unwrap()
        .metadata()
        .unwrap()
        .uid();
    let mut io = OverlayDisk::new(&scratch.0, uid);
    progress::write_durable_sibling(
        &mut io,
        &FaultControl::default(),
        &scratch.0,
        "measured",
        &encoded,
        "overlay.upload_progress",
        0,
    )
    .unwrap();
    drop(progress);
    let stored = io
        .read_at(&scratch.0.join("measured"), 0, MAX_BYTES + 1)
        .unwrap();
    let mut decoded = UploadProgress::decode(&stored, BINDING).unwrap();
    assert_eq!(
        decoded
            .bins
            .iter()
            .map(|bin| bin.index.len())
            .sum::<usize>(),
        first as usize
    );
    decoded.bins.push(confirmed_index(first, 1));
    assert!(decoded.encode().is_none());
}

/// Creates a record adapter beside an identified test journal.
pub(crate) fn upload_progress_file() -> (ScratchDir, UploadProgressFile<OverlayDisk>) {
    use std::os::unix::fs::MetadataExt as _;

    let scratch = ScratchDir::new();
    let uid = crate::fsguard::open_directory(&scratch.0)
        .unwrap()
        .metadata()
        .unwrap()
        .uid();
    let mut io = OverlayDisk::new(&scratch.0, uid);
    let header = super::super::tests::header().encode().unwrap();
    let faults = FaultControl::default();
    progress::write_durable_sibling(
        &mut io,
        &faults,
        &scratch.0,
        "journal",
        &header,
        "overlay.upload_progress",
        0,
    )
    .unwrap();
    let file = UploadProgressFile {
        io,
        root: scratch.0.clone(),
        name: "uploads".into(),
        journal: scratch.0.join("journal"),
        scope_binding: vec![1],
        faults,
    };
    (scratch, file)
}

/// A partial record failure must unlink the temporary and sync its parent.
#[test]
fn failed_partial_upload_record_write_removes_temporary() {
    let (scratch, file) = upload_progress_file();
    let mut hint = file.load().unwrap();
    file.faults.arm(
        "overlay.upload_progress",
        "partial",
        1,
        crate::FaultAction::Fail,
    );
    let _capture = ParentSync::SyncAll.capture();
    assert!(!hint.large_upload_begins(&file));
    assert_eq!(file.faults.fired().len(), 1);
    assert_eq!(
        file.io
            .clone()
            .length(&scratch.0.join("uploads.tmp"))
            .unwrap(),
        None,
        "partial record still occupies disk space"
    );
    assert_eq!(
        PARENT_SYNCS.take(),
        [directory_identity(&scratch.0)],
        "partial record removal skipped the store directory sync"
    );
}

#[test]
fn replacing_a_journal_with_same_header_invalidates_its_record() {
    let (scratch, file) = upload_progress_file();
    let mut hint = file.load().unwrap();
    assert!(!hint.small());
    assert!(hint.large_upload_begins(&file));
    assert!(file.load().unwrap().small());

    progress::write_durable_sibling(
        &mut file.io.clone(),
        &file.faults,
        &scratch.0,
        "journal",
        &super::super::tests::header().encode().unwrap(),
        "overlay.upload_progress",
        0,
    )
    .unwrap();
    assert!(
        !file.load().unwrap().small(),
        "a new journal cannot inherit a stale marker"
    );
}
