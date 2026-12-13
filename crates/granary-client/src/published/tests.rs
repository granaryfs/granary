// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::{AtomicBool, Ordering};

use granary_core::hash::GrainId;
use granary_core::manifest::Name;
use granary_store::crypto::SigningKey;

use super::*;
use crate::mount::tests::{CountingRemote, plant_forged_root_at};
use crate::overlay_test_support::{
    FILE_CONTENT, PublishedTree, current_thread_runtime, remote_handle,
};
use crate::resolve::{ResolveTarget, resolve_at_verified};

fn name(value: &str) -> Name {
    Name::new(value.as_bytes().to_vec()).unwrap_or_else(|e| panic!("{e}"))
}

fn keyed(tree: &PublishedTree) -> RootVerifier {
    RootVerifier::trusting(*tree.key.public_key()).unwrap_or_else(|e| panic!("{e}"))
}

fn file_len() -> u64 {
    u64::try_from(FILE_CONTENT.len()).unwrap_or_else(|e| panic!("{e}"))
}

fn not_cancelled() -> AtomicBool {
    AtomicBool::new(false)
}

#[test]
fn a_keyed_open_lists_folders_without_fetching_content() {
    let tree = PublishedTree::publish_nested("published-keyed");
    let (remote, counts) = CountingRemote::new(&tree.remote);
    let revision = PublishedRevision::open(remote, tree.volume.clone(), 1, &keyed(&tree))
        .unwrap_or_else(|e| panic!("a healthy revision must open: {e}"));

    let info = revision.info();
    assert_eq!(info.seq, 1);
    assert_eq!(info.manifest_root, tree.manifest_root);
    assert!(info.signature_checked, "a keyed open must say so");

    let after_open = counts.total();
    assert_eq!(
        counts.discovery.load(Ordering::SeqCst),
        0,
        "open never discovers"
    );
    let top = revision.list(&[], 0, 100).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(top.next, None);
    assert_eq!(
        top.entries,
        vec![
            Listing {
                name: b"f.txt".to_vec(),
                kind: ListingKind::File {
                    size: file_len(),
                    exec: false,
                },
            },
            Listing {
                name: b"sub".to_vec(),
                kind: ListingKind::Dir,
            },
        ],
        "the listing must hide . and .. and carry size and exec intent"
    );
    let sub = revision
        .list(&[name("sub")], 0, 100)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(sub.entries.len(), 1);
    assert_eq!(
        sub.entries.first().map(|l| l.name.as_slice()),
        Some(&b"g.txt"[..])
    );
    assert_eq!(
        counts.total(),
        after_open,
        "listing must answer from the opened structure, making no request"
    );
    assert_eq!(
        counts.discovery.load(Ordering::SeqCst),
        0,
        "never discovers"
    );
}

#[test]
fn a_keyless_open_reports_integrity_only() {
    let tree = PublishedTree::publish("published-keyless");
    let revision = PublishedRevision::open(
        remote_handle(&tree.mem),
        tree.volume.clone(),
        1,
        &RootVerifier::unverified(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        !revision.info().signature_checked,
        "an integrity-only open must not claim a signature check"
    );
}

#[test]
fn a_wrong_key_is_refused_after_one_root_read() {
    let tree = PublishedTree::publish("published-wrong-key");
    let (other, _seed) = SigningKey::generate().unwrap_or_else(|e| panic!("{e}"));
    let verifier = RootVerifier::trusting(*other.public_key()).unwrap_or_else(|e| panic!("{e}"));
    let (remote, counts) = CountingRemote::new(&tree.remote);
    let error = PublishedRevision::open(remote, tree.volume.clone(), 1, &verifier)
        .expect_err("a root no configured key signed must be refused");
    assert!(
        matches!(
            error,
            OpenError::Resolve(ResolveError::UnknownSigner { seq: 1 })
        ),
        "{error}"
    );
    assert_eq!(counts.total(), 1, "nothing past the root may be fetched");
}

#[test]
fn a_missing_seq_is_no_head_and_never_another_seq() {
    let tree = PublishedTree::publish("published-missing");
    let (remote, counts) = CountingRemote::new(&tree.remote);
    let error = PublishedRevision::open(remote, tree.volume.clone(), 2, &keyed(&tree))
        .expect_err("an absent seq must not open");
    assert!(
        matches!(error, OpenError::Resolve(ResolveError::NoHead)),
        "{error}"
    );
    assert_eq!(
        counts.root.load(Ordering::SeqCst),
        1,
        "exactly the named seq is read"
    );
    assert_eq!(
        counts.last_root_seq.load(Ordering::SeqCst),
        2,
        "the named seq is the one read"
    );
    assert_eq!(counts.total(), 1, "nothing past the absent root");
    assert_eq!(
        counts.discovery.load(Ordering::SeqCst),
        0,
        "a failed open never looks for another seq"
    );
}

#[test]
fn reserved_seqs_are_refused_before_any_request() {
    let tree = PublishedTree::publish("published-reserved");
    for seq in [0, u64::MAX] {
        let (remote, counts) = CountingRemote::new(&tree.remote);
        let error = PublishedRevision::open(remote, tree.volume.clone(), seq, &keyed(&tree))
            .expect_err("a reserved seq must be refused");
        assert!(
            matches!(error, OpenError::ReservedSeq { seq: s } if s == seq),
            "{error}"
        );
        assert_eq!(counts.total(), 0, "seq {seq}: refused before any request");
        assert_eq!(
            counts.discovery.load(Ordering::SeqCst),
            0,
            "seq {seq}: no discovery"
        );
    }
}

#[test]
fn a_revision_whose_parent_link_is_broken_opens_where_cat_refuses_it() {
    // A root at seq 2 whose `parent` names nothing stored at seq 1. The
    // reader does not walk ancestry, so it opens; the
    // `gran cat` path walks it and refuses. Keyless, because the planted
    // root is unsigned.
    let tree = PublishedTree::publish("published-broken-link");
    plant_forged_root_at(&tree, 2);
    let verifier = RootVerifier::unverified();

    let revision =
        PublishedRevision::open(remote_handle(&tree.mem), tree.volume.clone(), 2, &verifier)
            .unwrap_or_else(|e| panic!("the reader must not walk ancestry: {e}"));
    assert_eq!(revision.info().seq, 2);

    let runtime = current_thread_runtime();
    let path = [name("f.txt")];
    let mut sink = |_id: GrainId, _bytes: &[u8]| -> Result<(), String> { Ok(()) };
    let cat = runtime.block_on(resolve_at_verified(
        &tree.remote,
        tree.volume.as_str(),
        2,
        &verifier,
        None,
        ResolveTarget::Path(&path),
        &mut sink,
    ));
    assert!(
        matches!(cat, Err(ResolveError::ParentMismatch { seq: 2, .. })),
        "the cat path must still refuse the broken link: {cat:?}"
    );
}

#[test]
fn listing_pages_resume_at_the_returned_cursor() {
    let tree = PublishedTree::publish_nested("published-pages");
    let revision = PublishedRevision::open(
        remote_handle(&tree.mem),
        tree.volume.clone(),
        1,
        &keyed(&tree),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let first = revision.list(&[], 0, 1).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(first.entries.len(), 1);
    let cursor = first
        .next
        .unwrap_or_else(|| panic!("a second entry remains"));
    let second = revision
        .list(&[], cursor, 1)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(second.entries.len(), 1);
    assert_eq!(second.next, None);
    assert_ne!(first.entries, second.entries);
    let zero = revision.list(&[], 0, 0).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(zero.entries, first.entries);
    assert_eq!(zero.next, first.next);
}

#[test]
fn bad_paths_are_named() {
    let tree = PublishedTree::publish_nested("published-paths");
    let mut revision = PublishedRevision::open(
        remote_handle(&tree.mem),
        tree.volume.clone(),
        1,
        &keyed(&tree),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        revision.list(&[name("nope")], 0, 10),
        Err(BrowseError::NotFound)
    ));
    assert!(matches!(
        revision.list(&[name("f.txt")], 0, 10),
        Err(BrowseError::NotADirectory)
    ));
    assert!(matches!(
        revision.plan_preview(&[name("sub")]),
        Err(BrowseError::NotAFile)
    ));
    assert!(matches!(
        revision.plan_preview(&[]),
        Err(BrowseError::NotAFile)
    ));
    assert!(matches!(
        revision.preview(&[name("f.txt"), name("x")], &not_cancelled()),
        Err(BrowseError::NotADirectory)
    ));
}

#[test]
fn a_preview_is_planned_without_a_request_then_read_and_checked() {
    let tree = PublishedTree::publish("published-preview");
    let (remote, counts) = CountingRemote::new(&tree.remote);
    let mut revision = PublishedRevision::open(remote, tree.volume.clone(), 1, &keyed(&tree))
        .unwrap_or_else(|e| panic!("{e}"));
    let path = [name("f.txt")];

    let before = counts.total();
    let plan = revision
        .plan_preview(&path)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(counts.total(), before, "planning must make no request");
    assert_eq!(plan.file_size, file_len());
    assert_eq!(plan.shown_bytes, file_len());
    assert_eq!(plan.grains, 1);
    let comp_len = revision.entries.get(&tree.file_id).map_or_else(
        || panic!("the file's grain must be mapped"),
        |entry| u64::from(entry.comp_len),
    );
    assert_eq!(
        plan.transfer_bytes, comp_len,
        "transfer is the mapped comp_len"
    );

    // Structure nodes are bin-packed, so `open` already made range reads;
    // the preview must add exactly one, for the file's one grain.
    let bins_before = counts.bin.load(Ordering::SeqCst);
    let preview = revision
        .preview(&path, &not_cancelled())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(preview.bytes, FILE_CONTENT);
    assert_eq!(preview.file_size, file_len());
    assert_eq!(
        counts.bin.load(Ordering::SeqCst) - bins_before,
        1,
        "one grain, one range read"
    );
    assert_eq!(
        counts.discovery.load(Ordering::SeqCst),
        0,
        "never discovers"
    );
}

#[test]
fn a_cancelled_preview_fetches_nothing() {
    let tree = PublishedTree::publish("published-cancel");
    let (remote, counts) = CountingRemote::new(&tree.remote);
    let mut revision = PublishedRevision::open(remote, tree.volume.clone(), 1, &keyed(&tree))
        .unwrap_or_else(|e| panic!("{e}"));
    let cancel = AtomicBool::new(true);
    let before = counts.total();
    assert!(matches!(
        revision.preview(&[name("f.txt")], &cancel),
        Err(BrowseError::Cancelled)
    ));
    assert_eq!(
        counts.total(),
        before,
        "a cancelled preview makes no request"
    );
    assert_eq!(counts.discovery.load(Ordering::SeqCst), 0);
}

#[test]
fn a_preview_cancelled_during_its_fetch_returns_cancelled_not_bytes() {
    let tree = PublishedTree::publish("published-cancel-mid");
    let (remote, counts) = CountingRemote::new(&tree.remote);
    let mut revision = PublishedRevision::open(remote, tree.volume.clone(), 1, &keyed(&tree))
        .unwrap_or_else(|e| panic!("{e}"));
    // `open` made range reads of its own; lower the flag so the preview's
    // only grain fetch is what raises it.
    counts.raised_by_bin.store(false, Ordering::SeqCst);
    let before = counts.bin.load(Ordering::SeqCst);
    assert!(matches!(
        revision.preview(&[name("f.txt")], &counts.raised_by_bin),
        Err(BrowseError::Cancelled)
    ));
    assert_eq!(
        counts.bin.load(Ordering::SeqCst) - before,
        1,
        "the flag rose during the fetch, not before it"
    );
}

#[test]
fn the_preview_source_refuses_a_grain_shorter_than_declared() {
    // The same contract the mount's seam keeps: bytes that hash to the id
    // but are shorter than the manifest declares are refused, not served.
    let tree = PublishedTree::publish("published-short");
    let mut revision = PublishedRevision::open(
        remote_handle(&tree.mem),
        tree.volume.clone(),
        1,
        &keyed(&tree),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let cancel = not_cancelled();
    let mut source = Grains {
        remote: &revision.remote,
        runtime: &revision.runtime,
        fetch_state: &mut revision.fetch_state,
        entries: &revision.entries,
        bins: &revision.bins,
        cancel: &cancel,
        failure: None,
    };
    let declared = u32::try_from(FILE_CONTENT.len() + 1).unwrap_or_else(|e| panic!("{e}"));
    let error = source
        .grain(&tree.file_id, declared)
        .expect_err("a short grain must be refused");
    assert!(
        error.to_string().contains("where the manifest declares"),
        "{error}"
    );
    assert!(matches!(source.failure, Some(BrowseError::Grain(_))));
}

#[test]
fn opening_a_first_revision_whose_sheaf_names_a_parent_is_refused() {
    // Rewrite seq 1 so its root names a sheaf that claims a parent. The
    // reader walks no ancestry, so only its local base check can refuse
    // this. Keyless, because the rewritten root carries the old signature.
    use granary_core::rootstore::RootStore as _;
    use object_store::{ObjectStore as _, ObjectStoreExt as _};
    let tree = PublishedTree::publish("published-first-sheaf");
    let volume = tree.volume.as_str();
    let runtime = current_thread_runtime();
    let parent = Some(GrainId::of(b"a parent the first commit cannot have"));
    runtime.block_on(async {
        let mut sheaf = granary_core::sheaf::decode_sheaf(
            &tree
                .remote
                .get_meta(volume, &tree.sheaf_head)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        sheaf.parent = parent;
        let sheaf_bytes =
            granary_core::sheaf::encode_sheaf(&sheaf).unwrap_or_else(|e| panic!("{e:?}"));
        let sheaf_id = GrainId::of(&sheaf_bytes);
        tree.remote
            .put_meta(volume, &sheaf_id, sheaf_bytes)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let stored = tree
            .remote
            .get_root(volume, 1)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("the fixture publishes seq 1"));
        let mut doc = granary_core::root::decode_root(&stored).unwrap_or_else(|e| panic!("{e:?}"));
        doc.sheaf_head = sheaf_id;
        let rewritten = granary_core::root::encode_root(&doc).unwrap_or_else(|e| panic!("{e:?}"));
        // Roots are create-if-absent, so the stored one is removed first.
        let prefix = object_store::path::Path::from(format!("root/{volume}"));
        let listed = tree
            .mem
            .list_with_delimiter(Some(&prefix))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        for object in listed.objects {
            if !object.location.as_ref().ends_with("CURRENT") {
                tree.mem
                    .delete(&object.location)
                    .await
                    .unwrap_or_else(|e| panic!("{e}"));
            }
        }
        tree.remote
            .put_root(volume, 1, rewritten)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    });

    let error = PublishedRevision::open(
        remote_handle(&tree.mem),
        tree.volume.clone(),
        1,
        &RootVerifier::unverified(),
    )
    .expect_err("a first commit that names a parent must not open");
    assert!(
        matches!(
            error,
            OpenError::Resolve(ResolveError::SheafChainMismatch { seq: 1, expected: None, found })
                if found == parent
        ),
        "{error}"
    );
}

#[test]
fn a_preview_of_a_large_file_shows_only_the_first_64_kib() {
    // 600 KiB of varied bytes: several native grains, the first at least
    // the chunker's 128 KiB minimum.
    let mut state = 0x9E37_79B9_u32;
    let big: Vec<u8> = (0..600 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    let tree = PublishedTree::publish_with_files("published-large", &[("big.bin", &big)]);
    let mut revision = PublishedRevision::open(
        remote_handle(&tree.mem),
        tree.volume.clone(),
        1,
        &keyed(&tree),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let path = [name("big.bin")];
    let plan = revision
        .plan_preview(&path)
        .unwrap_or_else(|e| panic!("{e}"));
    let big_len = u64::try_from(big.len()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(plan.file_size, big_len);
    assert_eq!(plan.shown_bytes, 65_536, "the cap is 64 KiB");
    assert_eq!(
        plan.grains, 1,
        "a 64 KiB prefix lies inside the first grain"
    );
    assert!(plan.transfer_bytes > 0);
    let preview = revision
        .preview(&path, &not_cancelled())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(preview.file_size, big_len);
    assert_eq!(
        preview.bytes.as_slice(),
        big.get(..65_536)
            .unwrap_or_else(|| panic!("the file is longer than the cap")),
        "the preview is exactly the first 64 KiB"
    );
}

#[test]
fn a_preview_cancelled_before_it_starts_returns_no_bytes_even_for_an_empty_read() {
    let tree = PublishedTree::publish("published-cancel-first");
    let mut revision = PublishedRevision::open(
        remote_handle(&tree.mem),
        tree.volume.clone(),
        1,
        &keyed(&tree),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let cancel = AtomicBool::new(true);
    assert!(matches!(
        revision.preview(&[name("nope")], &cancel),
        Err(BrowseError::Cancelled)
    ));
}

/// The published-revision reader serves no kernel reply, so it opens and
/// lists the head a mount refuses for its 4096-byte symlink target.
#[test]
fn the_published_reader_lists_a_symlink_target_no_mount_can_return() {
    let tree = crate::overlay_test_support::mounted_operation_tree();
    let head = tree.land_long_link();
    let revision = PublishedRevision::open(
        remote_handle(&tree.mem),
        tree.volume.clone(),
        head,
        &keyed(&tree),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let page = revision
        .list(&[], 0, 100)
        .unwrap_or_else(|error| panic!("{error}"));
    let link = page
        .entries
        .iter()
        .find(|entry| entry.name == b"long-link")
        .unwrap_or_else(|| panic!("the published tree contains long-link"));
    assert_eq!(
        link.kind,
        crate::ListingKind::Symlink {
            target: vec![b't'; 4096]
        }
    );
}
