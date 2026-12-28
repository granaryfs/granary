// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Commits, restarts and recoveries of deeply nested trees. `DEPTH_MAX` bounds
//! one directory's own tree and not a path. The overlay journal bounds the
//! parents of a path, in number and in bytes.

use super::residual::restart_or_recover;
use super::*;
use crate::local_report::reports_of;
use granary_core::manifest::DEPTH_MAX;
use granary_fuse::OverlayMutation as M;

const AT_LIMIT: usize = DEPTH_MAX as usize;
const PAST_LIMIT: usize = AT_LIMIT + 1;

/// Trees past the node height limit that the journal can hold: one level past
/// it, and each of the two journal limits used in full.
fn fitting() -> [Vec<Name>; 3] {
    [
        levels(PAST_LIMIT),
        levels(PATH_DEPTH_MAX),
        name_bytes(PATH_BYTES_MAX),
    ]
}

/// The path of the file `leaf` in the last of these nested directories, with
/// `/` between the names.
fn leaf(folders: &[Name]) -> Vec<u8> {
    leaf_names(folders)
        .iter()
        .map(Name::as_bytes)
        .collect::<Vec<_>>()
        .join(&b'/')
}

/// Make these nested directories in the mount and write the file `leaf` in the last.
fn create_nested(fixture: &mut EngineMount, folders: &[Name]) {
    let path = leaf_names(folders);
    let backend = fixture.ready.backend_for_test();
    for depth in 1..=folders.len() {
        backend
            .overlay_mutate(M::Create {
                path: &path[..depth],
                kind: granary_vfs::NodeKind::Dir,
                exec: false,
            })
            .unwrap();
    }
    backend
        .overlay_mutate(M::Create {
            path: &path,
            kind: granary_vfs::NodeKind::File,
            exec: false,
        })
        .unwrap();
    backend
        .overlay_mutate(M::Write {
            path: &path,
            offset: 0,
            bytes: DIRTY,
            append: false,
        })
        .unwrap();
}

/// The commit's refusal or unfinished result; `Ok` only when it landed.
fn landing(
    result: Result<crate::PublicationResult, crate::CoordinationError>,
) -> Result<(), String> {
    if landed(&result) {
        return Ok(());
    }
    Err(result.map_or_else(|error| error.to_string(), |result| format!("{result:?}")))
}

/// Construct and drive one commit.
fn commit(fixture: &EngineMount) -> Result<(), String> {
    let lane = fixture.construct(70).map_err(|error| error.to_string())?;
    landing(fixture.drive(&lane, 80))
}

/// Start again on `stopped` and read `path`, or give the start's refusal.
pub(super) fn restart_and_read(stopped: &Stopped, path: &[u8]) -> Result<Vec<u8>, String> {
    restart(stopped, &Events::default())
        .map_err(|error| error.to_string())
        .and_then(|mut ready| read_back(&mut ready, path).map_err(|error| format!("{error:?}")))
}

/// A dirty journal holding nested directories, left by a crash. `synced`
/// first registers the tree, as an `fsync` in the default profile does.
fn stopped_nested(folders: &[Name], synced: bool) -> Stopped {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create_nested(&mut fixture, folders);
    if synced {
        fixture.sync_tree().unwrap();
    }
    stop(fixture)
}

/// A mount with the new file `a` in a constructed commit that is not sent yet,
/// and a newer version with these nested directories.
fn commit_behind_nested(folders: &[Name]) -> (EngineMount, crate::RetainedCommit) {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let lane = fixture.construct(70).unwrap();
    assert_eq!(
        publish_nested_head(&fixture.tree, &fixture.runtime, folders),
        2
    );
    (fixture, lane)
}

/// `Ok` when `result` is a refusal that says `limit`; what happened otherwise.
fn refused_with<T, E: std::fmt::Display>(limit: &str, result: Result<T, E>) -> Result<(), String> {
    match result {
        Err(error) if error.to_string().contains(limit) => Ok(()),
        Err(error) => Err(error.to_string()),
        Ok(_) => Err("accepted".into()),
    }
}

/// A tree commits up to both journal limits, and the next start serves the
/// committed bytes.
#[test]
fn a_commit_lands_a_tree_nested_past_the_node_height_limit() {
    for folders in [levels(AT_LIMIT)].into_iter().chain(fitting()) {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create_nested(&mut fixture, &folders);
        assert_eq!((commit(&fixture), fixture.publications()), (Ok(()), 1));
        assert_eq!(
            restart_and_read(&stop(fixture), &leaf(&folders)),
            Ok(DIRTY.to_vec())
        );
    }
}

/// A base that already nests past the limit takes an unrelated change, and the
/// next start serves both.
#[test]
fn a_commit_lands_a_change_beside_a_deeply_nested_base() {
    for folders in fitting() {
        let tree = mounted_operation_tree();
        let seq = publish_nested_head(&tree, &runtime(), &folders);
        let mut fixture = EngineMount::with_tree(Paths::new(), PublishedTree { seq, ..tree });
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        assert_eq!((commit(&fixture), fixture.publications()), (Ok(()), 1));
        let stopped = stop(fixture);
        assert_eq!(restart_and_read(&stopped, b"a"), Ok(DIRTY.to_vec()));
        assert_eq!(
            restart_and_read(&stopped, &leaf(&folders)),
            Ok(FOREIGN_CONTENT.to_vec())
        );
    }
}

/// Leave each fitting tree in a dirty journal, finish it with the next writable
/// start or with an explicit recovery, and read the file back.
fn finish_dirty_journals(synced: bool, recover: bool) {
    for folders in fitting() {
        let stopped = stopped_nested(&folders, synced);
        if recover {
            let recovered = recover_stopped(&stopped, crate::FaultControl::default())
                .map_err(|error| error.to_string());
            assert_eq!((recovered, publications(&stopped)), (Ok(()), 1));
        }
        assert_eq!(
            (
                restart_and_read(&stopped, &leaf(&folders)),
                publications(&stopped)
            ),
            (Ok(DIRTY.to_vec()), 1)
        );
    }
}

#[test]
fn a_start_finishes_an_unsynced_journal_nested_past_the_node_height_limit() {
    finish_dirty_journals(false, false);
}

#[test]
fn a_start_finishes_a_synced_journal_nested_past_the_node_height_limit() {
    finish_dirty_journals(true, false);
}

#[test]
fn recovery_finishes_an_unsynced_journal_nested_past_the_node_height_limit() {
    finish_dirty_journals(false, true);
}

#[test]
fn recovery_finishes_a_synced_journal_nested_past_the_node_height_limit() {
    finish_dirty_journals(true, true);
}

/// Another writer publishes a nested tree while our commit is in flight: our
/// commit rebases, lands and installs, and the next start serves both.
#[test]
fn a_landing_merged_onto_a_deeply_nested_head_is_installed() {
    for folders in fitting() {
        let (fixture, lane) = commit_behind_nested(&folders);
        assert_eq!(landing(fixture.drive(&lane, 80)), Ok(()));
        assert_eq!(remote_seq(&fixture.tree, &fixture.runtime), 3);
        let stopped = stop(fixture);
        assert_eq!(restart_and_read(&stopped, b"a"), Ok(DIRTY.to_vec()));
        assert_eq!(
            restart_and_read(&stopped, &leaf(&folders)),
            Ok(FOREIGN_CONTENT.to_vec())
        );
    }
}

/// Explicit recovery installs a landing already merged onto a nested head.
#[test]
fn recovery_installs_a_landing_merged_onto_a_deeply_nested_head() {
    for folders in fitting() {
        let (fixture, lane) = commit_behind_nested(&folders);
        fixture
            .faults
            .arm("sync.commit", "before_replace", 1, crate::FaultAction::Fail);
        // The commit lands; the fault then stops its installation.
        assert!(!landed(&fixture.drive(&lane, 80)));
        assert_eq!(fixture.fired(), [("sync.commit", "before_replace", 1)]);
        assert_eq!(remote_seq(&fixture.tree, &fixture.runtime), 3);
        let stopped = stop(fixture);
        let recovered = recover_stopped(&stopped, crate::FaultControl::default())
            .map_err(|error| error.to_string());
        assert_eq!(recovered, Ok(()));
        assert_eq!(restart_and_read(&stopped, b"a"), Ok(DIRTY.to_vec()));
        assert_eq!(
            restart_and_read(&stopped, &leaf(&folders)),
            Ok(FOREIGN_CONTENT.to_vec())
        );
    }
}

/// A fresh store for the volume of `stopped`, beside the first one.
fn beside_fresh_store(stopped: Stopped) -> (Paths, Stopped) {
    let Stopped { tree, paths, state } = stopped;
    let fresh = Stopped {
        tree,
        paths: Paths::new(),
        state,
    };
    (paths, fresh)
}

/// Recovery into a fresh store, with takeover consent, publishes the tree
/// that the last sync registered, and leaves the first store's journal and
/// staging alone.
#[test]
fn a_fresh_store_recovers_a_synced_nested_tree() {
    for folders in fitting() {
        let (first, fresh) = beside_fresh_store(stopped_nested(&folders, true));
        let (header, records) = captured_records(&first, &input(&fresh.tree, &first));
        let staging = captured_staging(&first, &input(&fresh.tree, &first));
        recover_with_faults(
            &fresh,
            header.writer,
            Some(header.writer),
            130,
            crate::FaultControl::default(),
        )
        .unwrap();
        assert_eq!(
            restart_and_read(&fresh, &leaf(&folders)),
            Ok(DIRTY.to_vec())
        );
        assert_eq!(
            captured_records(&first, &input(&fresh.tree, &first)),
            (header, records)
        );
        assert_eq!(
            captured_staging(&first, &input(&fresh.tree, &first)),
            staging
        );
    }
}

/// The warning shows the full depth-limit path or the first 16 long names.
fn path_limit_warning(
    command: &str,
    tree: &PublishedTree,
    folders: &[Name],
    limit: &str,
) -> String {
    let volume = tree.volume.as_str();
    let path = leaf(folders);
    if path.len() <= 4096 {
        let path = std::str::from_utf8(&path).unwrap();
        format!("{command}: warning: {limit}: volume={volume} path=\"{path}\".")
    } else {
        let path = vec!["n".repeat(255); 16].join("/");
        format!(
            "{command}: warning: {limit}: volume={volume} path=\"{path}\" (the first folders of a longer path)."
        )
    }
}

/// A running mount sends nothing onto a version it could not hold, says which
/// limit and path, keeps its change, and commits it once the newest version
/// fits.
#[test]
fn a_commit_waits_while_the_newest_version_passes_a_journal_limit() {
    for (folders, limit) in past_a_journal_limit() {
        let (fixture, lane) = commit_behind_nested(&folders);
        let ((), warned) = reports_of(|| {
            let first = fixture
                .runtime
                .block_on(Box::pin(fixture.engine.drive_commit_for(
                    &lane,
                    &mut Entropy(80),
                    &mut NoDelay,
                    crate::sync::CommitDrive::Background(RecoveryIntent::Continue),
                    crate::SyncOptions::default(),
                )));
            assert_eq!(refused_with(&limit, first), Ok(()));
            assert_eq!(refused_with(&limit, fixture.resume(&lane, 90)), Ok(()));
        });
        assert_eq!(
            (
                remote_seq(&fixture.tree, &fixture.runtime),
                fixture.publications()
            ),
            (2, 0)
        );
        let expected = path_limit_warning("gran mount", &fixture.tree, &folders, &limit);
        assert_eq!(
            warned
                .iter()
                .filter(|report| report.contains(": warning: path bounds:"))
                .collect::<Vec<_>>(),
            [&format!(
                "{expected} The local change is kept, so use another store to publish a version that fits the journal limits and the mount will retry on its own.\n"
            )],
            "two refusals for one path: {warned:?}"
        );

        assert_eq!(publish_flat_head(&fixture.tree, &fixture.runtime), 3);
        assert_eq!(landing(fixture.resume(&lane, 100)), Ok(()));
        assert_eq!(remote_seq(&fixture.tree, &fixture.runtime), 4);
        assert_eq!(restart_and_read(&stop(fixture), b"a"), Ok(DIRTY.to_vec()));
    }
}

/// A start and an explicit recovery refuse the same merge, keep the change,
/// and finish once the newest version fits.
#[test]
fn a_stopped_change_waits_while_the_newest_version_passes_a_journal_limit() {
    for (folders, limit) in past_a_journal_limit() {
        for recover in [false, true] {
            let stopped = stop(commit_behind_nested(&folders).0);
            let runtime = runtime();
            let finish = || restart_or_recover(&stopped, recover, &crate::FaultControl::default());
            let (result, warned) = reports_of(finish);
            assert_eq!(refused_with(&limit, result), Ok(()), "recover={recover}");
            let command = if recover {
                "gran recover"
            } else {
                "gran mount"
            };
            let expected = path_limit_warning(command, &stopped.tree, &folders, &limit);
            assert_eq!(
                warned
                    .iter()
                    .filter(|report| report.contains(": warning: path bounds:"))
                    .collect::<Vec<_>>(),
                [&format!(
                    "{expected} Use another store to publish a version that fits the journal limits, then run {command} again.\n"
                )],
                "recover={recover}: {warned:?}"
            );
            assert_eq!(
                (remote_seq(&stopped.tree, &runtime), publications(&stopped)),
                (2, 0)
            );
            assert_eq!(publish_flat_head(&stopped.tree, &runtime), 3);
            assert_eq!(finish(), Ok(()), "recover={recover}");
            assert_eq!(remote_seq(&stopped.tree, &runtime), 4);
            assert_eq!(restart_and_read(&stopped, b"a"), Ok(DIRTY.to_vec()));
        }
    }
}

/// Recovery into a fresh store refuses the merge too, and publishes the synced
/// change once the newest version fits.
#[test]
fn a_fresh_store_waits_while_the_newest_version_passes_a_journal_limit() {
    for (folders, limit) in past_a_journal_limit() {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        create(fixture.ready.backend_for_test(), "a", DIRTY);
        fixture.sync_tree().unwrap();
        assert_eq!(
            publish_nested_head(&fixture.tree, &fixture.runtime, &folders),
            2
        );
        let (first, fresh) = beside_fresh_store(stop(fixture));
        let (header, _) = captured_records(&first, &input(&fresh.tree, &first));
        let recover = |entropy| {
            recover_with_faults(
                &fresh,
                header.writer,
                Some(header.writer),
                entropy,
                crate::FaultControl::default(),
            )
        };
        let runtime = runtime();
        assert_eq!(
            recover(130).unwrap_err().to_string(),
            format!("publication journal: journal: overlay refused: {limit}")
        );
        assert_eq!(
            (remote_seq(&fresh.tree, &runtime), publications(&fresh)),
            (2, 0)
        );
        assert_eq!(publish_flat_head(&fresh.tree, &runtime), 3);
        recover(140).unwrap();
        assert_eq!(restart_and_read(&fresh, b"a"), Ok(DIRTY.to_vec()));
    }
}

/// A writable mount that cannot hold the newest version says why at its start.
#[test]
fn a_start_on_a_version_past_a_journal_limit_gives_the_limit() {
    for (folders, limit) in past_a_journal_limit() {
        let paths = Paths::new();
        let tree = mounted_operation_tree();
        publish_nested_head(&tree, &runtime(), &folders);
        let (ready, _, _) = attempt(&input(&tree, &paths), &tree, "", &Events::default());
        let error = ready.err().unwrap();
        assert_eq!(error.name(), "path bounds");
        assert_eq!(refused_with(&limit, Err::<(), _>(error)), Ok(()));
    }
}
