// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_core::manifest::{self, EntryKind, FileGrains};

#[test]
fn exact_publication_repairs_a_missing_spill_list() {
    exact_publication_repairs_spill_list(false);
}

#[test]
fn exact_publication_repairs_a_hash_corrupt_spill_list() {
    exact_publication_repairs_spill_list(true);
}

/// Requires verified spill bytes at selection retirement, then reads the complete file.
fn exact_publication_repairs_spill_list(corrupt: bool) {
    use crate::mount::tests::writable::queries::{clean::clean_tree, damage_query_grain};

    for recover in [false, true] {
        let paths = Paths::new();
        let clean = clean_tree(&paths, true);
        let mut fixture = EngineMount::with_tree(paths, clean.tree);
        cut_saved_file_sync(&mut fixture, "after_response");
        let selected = fixture.state.lock().unwrap().root.clone();
        let doc = root::decode_root(&selected).unwrap();
        let manifest = fixture
            .mediator()
            .with(|store| Ok(store.stored_for_test(&doc.manifest_root)))
            .unwrap()
            .unwrap();
        let (_, cursor) = granary_core::encoding::open_envelope(&manifest).unwrap();
        let list = manifest::decode_dir_leaf(cursor)
            .unwrap()
            .into_iter()
            .find_map(|entry| match entry.kind {
                EntryKind::File {
                    grains: FileGrains::Spill { root, .. },
                    ..
                } if entry.name.as_bytes() == b"f.txt" => Some(root),
                _ => None,
            })
            .expect("the selected manifest names a spill list");
        let rt = runtime();
        sign_and_put(&fixture.tree, &rt, doc);
        let stopped = stop(fixture);
        assert_eq!(head(&stopped, &rt).0, GrainId::of(&selected));
        let path = super::super::residual::object_path(&stopped, list);
        let expected = std::fs::read(&path).unwrap();
        assert_eq!(GrainId::of(&expected), list);
        damage_query_grain(&stopped.paths, list, corrupt);
        let journal =
            overlay_area(&stopped.paths, &input(&stopped.tree, &stopped.paths)).join("journal");
        let mut torn = std::fs::read(&journal).unwrap();
        torn.extend_from_slice(&[0, 0]);
        std::fs::write(journal, torn).unwrap();

        let faults = crate::FaultControl::default();
        faults.arm("intent.selection", "retired", 1, crate::FaultAction::Fail);
        let result = restart_or_recover(&stopped, recover, &faults);
        assert!(
            result.is_err() && faults.fired().len() == 1,
            "{recover}: {result:?}"
        );
        assert_eq!(
            std::fs::read(path).as_deref().ok(),
            Some(expected.as_slice())
        );
        restart_or_recover(&stopped, !recover, &crate::FaultControl::default()).unwrap();
        let mut ready = restart(&stopped, &Events::default()).unwrap();
        let backend = ready.backend_for_test();
        let object = backend
            .overlay_open(&handler_path(b"f.txt"))
            .unwrap()
            .unwrap();
        backend.prepare_object(object).unwrap();
        assert_eq!(
            backend.read_object(object, 0, clean.bytes.len()).unwrap(),
            clean.bytes
        );
        backend.overlay_close(object).unwrap();
        assert_eq!(read_back(&mut ready, b"saved").unwrap(), DIRTY);
        assert_eq!(head(&stopped, &rt).0, GrainId::of(&selected));
        assert_eq!(publications(&stopped), 0);
    }
}
