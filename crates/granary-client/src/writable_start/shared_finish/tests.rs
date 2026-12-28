// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn landed_refresh_requires_a_whole_tree_covering_the_local_selection() {
    let prefix = granary_core::overlay_ownership::JournalPrefix {
        through_seq: 5,
        prefix_digest: [0; 32],
    };
    for (selection, through_seq, allowed) in [
        (crate::BoundarySelection::Tree, 4, false),
        (crate::BoundarySelection::Tree, 5, true),
        (crate::BoundarySelection::Projected(None), 6, false),
    ] {
        let boundary = [RecoveryCommit::Boundary {
            index: 7,
            candidate: GrainId::of(b"landing"),
            through_seq,
            publication_id: [1; 16],
            selection,
        }];
        assert_eq!(
            check_selected_before_send(false, Some(prefix), Some(&boundary)).is_ok(),
            allowed
        );
        assert!(check_selected_before_send(true, None, Some(&boundary)).is_ok());
    }
}
