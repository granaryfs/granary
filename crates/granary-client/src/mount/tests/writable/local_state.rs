// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Which local state a writable start uses, creates or refuses.

use super::*;
use crate::local_report::{escaped_path, reports_of};
use crate::overlay_discard::tests::{Entry, snapshot};
use std::{ffi::OsStr, path::PathBuf};

const CREATED_ADVICE: &str = "; if you expected unpublished work here, stop and check that the disk with the store is mounted";

/// Captures the local-state reports from a start with the fixture hooks.
fn start_between(
    input: &WritableStart<'_>,
    tree: &PublishedTree,
    state: &Arc<Mutex<AuthorityState>>,
    (rule, entropy): (&'static str, u8),
    before_load: impl FnOnce(),
    opened: impl FnOnce(),
) -> (Result<(), WritableStartError>, Vec<String>) {
    let (result, mut lines) = reports_of(|| {
        restart_between(input, tree, state, (rule, entropy), before_load, opened).map(drop)
    });
    lines.retain(|line| line.contains("local state"));
    (result, lines)
}

/// Runs one start as `start_between` does, with the `valid` authority rule,
/// `entropy` as the start's entropy and nothing run between its steps.
fn start(
    input: &WritableStart<'_>,
    tree: &PublishedTree,
    state: &Arc<Mutex<AuthorityState>>,
    entropy: u8,
) -> (Result<(), WritableStartError>, Vec<String>) {
    start_between(input, tree, state, ("valid", entropy), || (), || ())
}

/// Builds the scope for `endpoint` and `context`, with no TLS pins.
fn scope(endpoint: &str, context: &str) -> Scope {
    Scope {
        authority_base: endpoint.as_bytes().to_vec(),
        pins: vec![],
        credential_context: context.as_bytes().to_vec(),
    }
}

/// The line a start reports when it opens existing local state for volume `v`
/// in `store`.
fn opened_line(store: &Path) -> String {
    let mut line = String::from("opened existing local state for volume v in ");
    escaped_path(&mut line, store);
    line.push('\n');
    line
}

/// The line a start reports when it creates new local state for volume `v` in
/// `store`, followed by the advice to check that the store's disk is mounted.
fn created_line(store: &Path) -> String {
    let mut line = String::from("created new local state for volume v in ");
    escaped_path(&mut line, store);
    line.push_str(CREATED_ADVICE);
    line.push('\n');
    line
}

/// Snapshots the fixture except for the lock that a store open normalizes.
fn tree_of(root: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut tree = snapshot(root);
    tree.remove(Path::new("lock"));
    tree
}

/// Creates the first local state for `scope`, as a start with it does.
fn create_state(input: &WritableStart<'_>, scope: Scope) {
    let store = Store::open(input.store.unwrap()).unwrap();
    let io = OverlayDisk::new(store.publication_root(), input.euid);
    crate::WritableStore::new(
        store,
        crate::OverlayConfig {
            scope,
            volume: input.volume.clone(),
            euid: input.euid,
            cap: input.overlay_cap_bytes,
            ownership_completion_reserve: granary_core::overlay_ownership::REPLACEMENT_RESERVE,
            instance: [0; 16],
        },
        io,
        &mut Entropy(70),
        crate::FaultControl::default(),
        |_, _| true,
    )
    .unwrap();
}

/// Creates only the volume's directory for `scope`, as a start interrupted
/// before it wrote a file leaves it.
fn create_directory_only(input: &WritableStart<'_>, scope: &Scope) {
    use crate::OverlayIo as _;
    let store = Store::open(input.store.unwrap()).unwrap();
    let mut io = OverlayDisk::new(store.publication_root(), input.euid);
    let root = store.publication_root();
    let area = crate::overlay_store::area_path(root, scope, &input.volume).unwrap();
    io.establish(root).unwrap();
    for path in [&root.join("overlay"), area.parent().unwrap(), &area] {
        io.create_directory(path).unwrap();
    }
}

#[test]
fn a_start_for_another_endpoint_or_context_changes_nothing() {
    let tree = PublishedTree::publish("v");
    for (endpoint, context) in [
        ("https://fixture.invalid", "typo"),
        ("https://other.invalid", "fixture"),
    ] {
        let paths = Paths::new();
        let right = input(&tree, &paths);
        let state = Arc::new(Mutex::new(AuthorityState::default()));
        start(&right, &tree, &state, 20).0.unwrap();
        let floor = Path::new("anchors").join(format!("{}.mount", right.volume.as_str()));
        let before = (tree_of(&paths.store), tree_of(&paths.cache));
        assert!(
            before.1.contains_key(&floor),
            "the cache has a saved minimum"
        );

        let new_cache = paths.scratch.join("new-cache");
        for (case, cache, reset_floor) in [
            ("same cache", &paths.cache, false),
            ("reset floor", &paths.cache, true),
            ("missing cache", &new_cache, false),
        ] {
            let wrong = WritableStart {
                scope: Some(scope(endpoint, context)),
                cache: Some(cache),
                reset_floor,
                ..input(&tree, &paths)
            };
            let (result, lines) = start(&wrong, &tree, &state, 50);
            let error = result.unwrap_err();
            assert_eq!(error.name(), "WritableStoreScopeDiffers", "{case}");
            assert!(
                matches!(&error, WritableStartError::WritableStoreScopeDiffers {
                    path, volume, requested, recorded,
                } if path == &paths.store && volume == &right.volume
                    && Some(requested.as_ref()) == wrong.scope.as_ref()
                    && recorded.as_deref() == right.scope.as_ref()),
                "{case}: {error}"
            );
            assert_eq!(lines, Vec::<String>::new(), "{case}");
            assert_eq!(
                (tree_of(&paths.store), tree_of(&paths.cache)),
                before,
                "{case}"
            );
            assert!(
                new_cache
                    .symlink_metadata()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "{case}"
            );
        }

        let (result, lines) = start(&right, &tree, &state, 60);
        result.unwrap();
        assert_eq!(lines, [opened_line(&paths.store)]);
    }
}

#[test]
fn state_created_while_the_start_is_running_is_refused() {
    let tree = PublishedTree::publish("v");
    let paths = Paths::new();
    let input = input(&tree, &paths);
    let state = Arc::new(Mutex::new(AuthorityState::default()));
    let other = scope("https://fixture.invalid", "other");
    let (result, lines) = start_between(
        &input,
        &tree,
        &state,
        ("valid", 20),
        || create_state(&input, other.clone()),
        || (),
    );
    assert_eq!(result.unwrap_err().name(), "WritableStoreScopeDiffers");
    // The fixture's own store reports the line for the state it creates.
    assert_eq!(lines, [created_line(&paths.store)]);
    let names: Vec<_> = tree_of(&paths.store)
        .into_keys()
        .filter(|path| path.file_name() == Some(OsStr::new(input.volume.as_str())))
        .collect();
    assert_eq!(
        names,
        [Path::new("overlay")
            .join(other.digest().unwrap())
            .join(input.volume.as_str())]
    );
    assert!(
        paths
            .cache
            .symlink_metadata()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "move the fixture's own store away, as an unmounted disk does"
)]
fn a_start_reports_once_whether_the_local_state_is_new() {
    let tree = PublishedTree::publish("v");
    let paths = Paths::new();
    let input = input(&tree, &paths);
    let state = Arc::new(Mutex::new(AuthorityState::default()));
    let created = [created_line(&paths.store)];

    // Nothing opens local state before the published head is found.
    let (result, lines) = start_between(&input, &tree, &state, ("no_head", 20), || (), || ());
    assert_eq!(result.unwrap_err().name(), "NoHead");
    assert_eq!(lines, Vec::<String>::new());

    let (result, lines) = start(&input, &tree, &state, 20);
    result.unwrap();
    assert_eq!(lines, created);
    let (result, lines) = start(&input, &tree, &state, 40);
    result.unwrap();
    assert_eq!(lines, [opened_line(&paths.store)]);

    let away = paths.scratch.join("away");
    std::fs::rename(&paths.store, &away).unwrap();
    let before = tree_of(&away);
    // This start fails only after it created the state.
    let state = Arc::new(Mutex::new(AuthorityState::default()));
    let (result, lines) =
        start_between(&input, &tree, &state, ("acquire_missing", 60), || (), || ());
    assert_eq!(result.unwrap_err().name(), "IntentNotImplemented");
    assert_eq!(lines, created);
    assert_eq!(tree_of(&away), before);
}

#[test]
fn a_directory_without_files_counts_only_for_its_own_scope() {
    let tree = PublishedTree::publish("v");
    let paths = Paths::new();
    let right = input(&tree, &paths);
    let state = Arc::new(Mutex::new(AuthorityState::default()));
    create_directory_only(&right, right.scope.as_ref().unwrap());
    let before = tree_of(&paths.store);

    let wrong = WritableStart {
        scope: Some(scope("https://fixture.invalid", "typo")),
        ..input(&tree, &paths)
    };
    let (result, lines) = start(&wrong, &tree, &state, 20);
    let error = result.unwrap_err();
    assert!(matches!(
        error,
        WritableStartError::WritableStoreScopeDiffers { recorded: None, .. }
    ));
    assert_eq!(lines, Vec::<String>::new());
    assert_eq!(tree_of(&paths.store), before);

    let (result, lines) = start(&right, &tree, &state, 30);
    result.unwrap();
    assert_eq!(lines, [created_line(&paths.store)]);
}

/// Neither an unreadable overlay nor an unreadable foreign scope counts as missing.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "make the fixture's own overlay and scope directories unreadable in turn"
)]
fn unreadable_overlay_directories_stop_the_start() {
    let tree = PublishedTree::publish("v");
    let paths = Paths::new();
    let input = input(&tree, &paths);
    let state = Arc::new(Mutex::new(AuthorityState::default()));
    create_state(&input, input.scope.clone().unwrap());
    let overlay = paths.store.join("overlay");
    let other = scope("https://fixture.invalid", "unreadable");
    create_directory_only(&input, &other);
    let scope_dir = overlay.join(other.digest().unwrap());
    for (path, expected) in [
        (&overlay, "overlay I/O: "),
        (&scope_dir, "OverlayDiscardForeignCustody:"),
    ] {
        let set_mode = |mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o000);
        let (result, lines) = start(&input, &tree, &state, 20);
        set_mode(0o700);
        let error = result.unwrap_err().to_string();
        assert!(error.contains(expected), "{path:?}: {error}");
        assert_eq!(lines, Vec::<String>::new());
        assert!(
            paths
                .cache
                .symlink_metadata()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        );
    }
}

#[test]
fn a_start_with_two_scopes_in_the_store_changes_nothing() {
    let tree = PublishedTree::publish("v");
    let paths = Paths::new();
    let right = input(&tree, &paths);
    let state = Arc::new(Mutex::new(AuthorityState::default()));
    start(&right, &tree, &state, 20).0.unwrap();
    create_directory_only(&right, &scope("https://fixture.invalid", "typo"));
    let before = (tree_of(&paths.store), tree_of(&paths.cache));

    // The "own" scope already exists and "third" has no directory; neither can start.
    for (case, context) in [("own", None), ("third", Some("third"))] {
        for reset_floor in [false, true] {
            let mut again = WritableStart {
                reset_floor,
                ..input(&tree, &paths)
            };
            if let Some(context) = context {
                again.scope = Some(scope("https://fixture.invalid", context));
            }
            let (result, lines) = start(&again, &tree, &state, 50);
            assert_eq!(
                result.unwrap_err().name(),
                "second scope for volume",
                "{case}, reset floor: {reset_floor}"
            );
            assert_eq!(lines, Vec::<String>::new(), "{case}");
            assert_eq!(
                (tree_of(&paths.store), tree_of(&paths.cache)),
                before,
                "{case}, reset floor: {reset_floor}"
            );
        }
    }
}

/// An empty directory for the requested scope still counts when another scope
/// holds local state for the same volume.
#[test]
fn check_store_scope_refuses_another_scope_beside_an_empty_own_directory() {
    let tree = PublishedTree::publish("v");
    let paths = Paths::new();
    let right = input(&tree, &paths);
    let own = right.scope.as_ref().unwrap();
    let other = scope("https://fixture.invalid", "other");
    create_directory_only(&right, own);
    create_directory_only(&right, &other);

    let store = Store::open(right.store.unwrap()).unwrap();
    let mut io = OverlayDisk::new(store.publication_root(), right.euid);
    let error =
        crate::writable_start::check_store_scope(&store, &mut io, own, &right.volume).unwrap_err();
    assert_eq!(error.name(), "second scope for volume");
}

/// A scope refusal carries the recorded pins. With a compatible cache origin,
/// the ownership check refuses different pins in the same scope directory.
#[test]
fn the_refusal_names_the_recorded_pins() {
    let tree = PublishedTree::publish("v");
    let paths = Paths::new();
    let right = input(&tree, &paths);
    let state = Arc::new(Mutex::new(AuthorityState::default()));
    let pinned = Scope {
        pins: vec![[1; 32], [2; 32]],
        ..scope("https://other.invalid", "fixture")
    };
    create_state(&right, pinned.clone());
    let error = start(&right, &tree, &state, 20).0.unwrap_err();
    assert!(
        matches!(&error, WritableStartError::WritableStoreScopeDiffers { recorded, .. }
        if recorded.as_deref() == Some(&pinned))
    );

    let other_pins = WritableStart {
        scope: Some(Scope {
            pins: vec![[3; 32]],
            ..pinned
        }),
        ..input(&tree, &paths)
    };
    let error = start(&other_pins, &tree, &state, 30).0.unwrap_err();
    assert_eq!(error.name(), "IntentCarrierBinding");
}

/// A replaced store is refused before the cache opens, and its path is escaped.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "replace the fixture's own store directory while a start holds it"
)]
fn a_store_directory_replaced_during_the_start_is_refused() {
    let tree = PublishedTree::publish("v");
    for case in ["empty directory", "another store", "nothing"] {
        let mut paths = Paths::new();
        paths.store = paths.scratch.join("st\nore\x1b");
        let input = input(&tree, &paths);
        let state = Arc::new(Mutex::new(AuthorityState::default()));
        let away = paths.scratch.join("away");
        let disk = paths.scratch.join("disk");
        if case == "another store" {
            create_state(&input, scope("https://fixture.invalid", "other"));
            std::fs::rename(&paths.store, &disk).unwrap();
        }
        let (result, lines) = start_between(
            &input,
            &tree,
            &state,
            ("valid", 20),
            || (),
            || {
                std::fs::rename(&paths.store, &away).unwrap();
                match case {
                    "another store" => std::fs::rename(&disk, &paths.store).unwrap(),
                    "empty directory" => {
                        std::fs::create_dir(&paths.store).unwrap();
                        std::fs::set_permissions(
                            &paths.store,
                            std::fs::Permissions::from_mode(0o700),
                        )
                        .unwrap();
                    }
                    _ => {}
                }
            },
        );
        let mut expected = String::from("WritableStoreReplaced: the store directory ");
        escaped_path(&mut expected, &paths.scratch);
        expected.push_str("/st\\x0aore\\x1b is no longer the one that this command opened");
        assert_eq!(result.unwrap_err().to_string(), expected, "{case}");
        assert_eq!(lines, Vec::<String>::new(), "{case}");
        assert!(
            paths
                .cache
                .symlink_metadata()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "{case}: the cache is untouched"
        );
        if case == "empty directory" {
            assert_eq!(
                snapshot(&paths.store).into_keys().collect::<Vec<_>>(),
                [PathBuf::new()]
            );
        }
        assert!(
            away.join("overlay")
                .symlink_metadata()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "{case}"
        );
    }
}

/// The library's refusal text omits record data, and damaged data is unavailable to callers.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "damage the fixture's own ownership file"
)]
fn the_refusal_text_omits_recorded_values() {
    let tree = PublishedTree::publish("v");
    for (case, endpoint, context) in [
        ("userinfo", "https://user:secret@fixture.invalid", "a"),
        ("query", "https://fixture.invalid/?token=secret", "a"),
        ("context", "https://fixture.invalid", "secret\n"),
        ("damaged", "https://secret.invalid", "a"),
    ] {
        let paths = Paths::new();
        let input = input(&tree, &paths);
        let other = scope(endpoint, context);
        create_state(&input, other.clone());
        if case == "damaged" {
            let area = paths.store.join("overlay").join(other.digest().unwrap());
            let path = area.join("v/ownership");
            let mut bytes = std::fs::read(&path).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            std::fs::write(&path, bytes).unwrap();
        }
        let state = Arc::new(Mutex::new(AuthorityState::default()));
        let error = start(&input, &tree, &state, 20).0.unwrap_err();
        assert!(
            matches!(&error, WritableStartError::WritableStoreScopeDiffers { recorded, .. }
            if recorded.as_deref() == (case != "damaged").then_some(&other))
        );
        let error = error.to_string();
        assert!(
            error.contains("under another endpoint or credential context")
                && !error.contains("secret"),
            "{case}: {error}"
        );
    }
}
