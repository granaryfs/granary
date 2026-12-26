// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A start and a recovery count a tree's entries against the construction
//! workspace while they expand it, and keep the store when it is too small.

use super::*;

/// A workspace that holds the entries of the fixture's own tree and not
/// those of 510 more directories.
const SMALL: u64 = 65_536;

/// A mount stopped after another writer published `levels` levels of
/// directories, two in each.
fn stopped_below_nested_head(levels: u32) -> Stopped {
    let stopped = stop(fixture_with(crate::SyncProfile::DurablePrepared));
    publish_head(&stopped.tree, &runtime(), FILE_CONTENT, |source| {
        nest_directories(source, levels);
    });
    stopped
}

/// Restarts `stopped` with a construction workspace of `bytes`.
fn restart_within(stopped: &Stopped, bytes: u64) -> Result<Readiness, WritableStartError> {
    let input = WritableStart {
        construction_workspace_bytes: bytes,
        ..input(&stopped.tree, &stopped.paths)
    };
    restart_with(&input, &stopped.tree, &stopped.state, &Events::default())
}

/// A start is refused by name once the head's entries pass the workspace.
/// The same workspace serves a head with few entries, and the same store
/// starts on the refused head when the workspace is larger.
/// Case count 3.
#[test]
fn start_refuses_a_head_whose_entries_exceed_the_workspace() {
    let few = stopped_below_nested_head(1);
    let many = stopped_below_nested_head(8);
    let default = crate::SyncOptions::default().workspace_bytes;
    let observed = [(&few, SMALL), (&many, SMALL), (&many, default)]
        .map(|(stopped, bytes)| outcome(&restart_within(stopped, bytes)));
    assert_eq!(observed, ["Ok", "SyncWorkspaceExhausted", "Ok"]);
}

/// Unpublished work on a base whose entries pass the workspace stays in the
/// store. A start and a recovery both refuse by name, the recovery while it
/// opens the base, and send no publication. A start with a larger workspace
/// publishes the work.
#[test]
fn unpublished_work_on_a_base_over_the_workspace_is_kept() {
    let stopped = stopped_below_nested_head(8);
    let default = crate::SyncOptions::default().workspace_bytes;
    let mut ready = restart_within(&stopped, default).unwrap();
    create(ready.backend_for_test(), "late", DIRTY);
    drop(ready);
    let before = publications(&stopped);

    let start = restart_within(&stopped, SMALL);
    assert_eq!(outcome(&start), "SyncWorkspaceExhausted");
    drop(start);
    let (recovered, events) =
        recovery::recover_with_paused_finish_delays(&stopped, Default::default(), SMALL);
    assert_eq!(
        recovered.err().map(|error| error.to_string()).as_deref(),
        Some("intent refused: SyncWorkspaceExhausted")
    );
    let blocked = events
        .lines()
        .find(|line| line.contains("recover.journal_blocked"))
        .unwrap_or_else(|| panic!("no blocked journal in {events}"));
    assert!(blocked.contains("\"reason\":\"replay\""), "{blocked}");
    assert_eq!(publications(&stopped), before);

    let mut ready = restart_within(&stopped, default).unwrap();
    assert_eq!(read_back(&mut ready, b"late").unwrap(), DIRTY);
    assert_eq!(publications(&stopped), before + 1);
}
