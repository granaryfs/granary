// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::BTreeSet;
use std::ops::Range;

use granary_core::binfmt::{decode_frame_header, frame_bytes};
use granary_core::binmap::{decode_binmap_index, decode_shard};
use granary_core::manifest::{DirEntry, EntryKind, FileGrains, GrainRef, Name};
use granary_core::sheaf::decode_sheaf;
use tracing::instrument::WithSubscriber as _;
use tracing_subscriber::layer::SubscriberExt as _;

use crate::diagnostics::tests::Observer;

use super::file_lengths::{Head, file, min_steps, publish_at_width};
use super::*;

/// Validation checkpoints in the order their events must arrive.
const PHASES: [&str; 3] = ["map_compared", "grains_verified", "manifest_walked"];

/// Cumulative validation work through one checkpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Cost {
    reads: u64,
    bytes: u64,
    expansion: u64,
    steps: u64,
}

impl Cost {
    /// Accounts for one read and its response body.
    fn charge_read(&mut self, bytes: u64) {
        self.reads += 1;
        self.steps += 1;
        self.bytes += bytes;
    }
}

/// Appends distinct package folders and builds their file and directory frames.
/// The first `two_grain_files` files in each package have a second grain.
fn add_packages(
    entries: &mut Vec<DirEntry>,
    packages: Range<usize>,
    files: usize,
    two_grain_files: usize,
) -> Vec<PackedFrame> {
    let mut payloads = Vec::new();
    for package in packages {
        let name = format!("package-{package:05}");
        let mut contents = Vec::new();
        for index in 0..files {
            let file_name = format!("file-{index:03}");
            let data = format!("{name}/{file_name}");
            let (mut entry, payload) = file(&file_name, data.as_bytes());
            payloads.push(payload);
            if index < two_grain_files {
                let extra = format!("{data}:second");
                let packed = frame(extra.as_bytes());
                let len = u32::try_from(extra.len()).unwrap();
                let EntryKind::File {
                    size,
                    grains: FileGrains::Inline(refs),
                    ..
                } = &mut entry.kind
                else {
                    unreachable!("the file fixture builds an inline file");
                };
                *size += u64::from(len);
                refs.push(GrainRef {
                    id: packed.id,
                    unpacked_len: len,
                });
                payloads.push(packed);
            }
            contents.push(entry);
        }
        let leaf = frame(&encode_dir_leaf(&contents).unwrap());
        entries.push(DirEntry {
            name: Name::new(name.into_bytes()).unwrap(),
            kind: EntryKind::Dir { child: leaf.id },
        });
        payloads.push(leaf);
    }
    payloads
}

/// Returns cumulative budget use at the three validation events, in order.
async fn measure(
    store: &Objects,
    next: &Head,
    proof: &VerifiedContent,
    limits: ValidationLimits,
) -> [Cost; 3] {
    let observer = Observer::default();
    // Keep two dispatches registered so first-time callsite registration on
    // another test's thread also considers the observer's subscriber.
    let _quiet = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    validate(store, &next.candidate, Some(proof), limits)
        .with_subscriber(tracing_subscriber::registry().with(observer.clone()))
        .await
        .expect("successor validates");
    let events = observer.events.lock().unwrap();
    let events: Vec<_> = events
        .iter()
        .filter(|(name, _, _)| PHASES.contains(&name.as_str()))
        .collect();
    let names: Vec<_> = events.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(names, PHASES, "validation events");
    std::array::from_fn(|i| {
        let (_, level, fields) = events[i];
        assert_eq!(level, "TRACE");
        let remaining = |field: &str| fields[field].parse::<u64>().unwrap();
        Cost {
            reads: limits.reads - remaining("reads_left"),
            bytes: limits.bytes - remaining("bytes_left"),
            expansion: limits.expansion - remaining("expansion_left"),
            steps: limits.steps - remaining("steps_left"),
        }
    })
}

/// Counts work with the cache warmed by the prior proof. Both heads have the same map
/// width, single-leaf roots, distinct folder and shard IDs, and one single-grain file per package.
/// Exactly one package is added, at the end, with every new grain in a newly appended
/// bin and room to retain all new directory bytes. The walk's step count restates
/// the walker's charges. The step-limit search independently checks the cumulative
/// step total.
fn expected_costs(store: &Objects, old: &Head, next: &Head, packages: &[DirEntry]) -> [Cost; 3] {
    let meta = |id| &store.stored[&Key::Meta(id)];
    let mut cost = Cost::default();
    let sheaf = meta(next.candidate.sheaf);
    cost.charge_read(sheaf.len() as u64);
    cost.steps += decode_sheaf(sheaf).unwrap().ops.len() as u64;

    let old_index = decode_binmap_index(meta(old.candidate.binmap)).unwrap();
    let index_bytes = meta(next.candidate.binmap);
    let index = decode_binmap_index(index_bytes).unwrap();
    assert_eq!(old_index.prefix_bits, index.prefix_bits);
    cost.charge_read(index_bytes.len() as u64);
    cost.charge_read(meta(index.bin_table).len() as u64);
    // Decode the new index and table, check the table prefix, remember old
    // shard IDs and visit every candidate slot.
    cost.steps +=
        (2 * index.shards.len() + old_index.shards.len() + old.digests.len() + next.digests.len())
            as u64;

    let cached_slot = shard_for(&old.candidate.manifest, index.prefix_bits);
    let mut resident = BTreeSet::from([cached_slot]);
    for (slot, (&before, &after)) in old_index.shards.iter().zip(&index.shards).enumerate() {
        if before != after {
            let prior = meta(before);
            let candidate = meta(after);
            if slot != cached_slot {
                cost.charge_read(prior.len() as u64);
            }
            cost.charge_read(candidate.len() as u64);
            let prior_rows = decode_shard(prior).unwrap().len();
            let next_rows = decode_shard(candidate).unwrap().len();
            cost.steps += (prior_rows + 2 * next_rows) as u64;
            resident.insert(slot);
        }
    }
    let map = cost;

    for digest in &next.digests[old.digests.len()..] {
        let bin = &store.stored[&Key::Bin(*digest)];
        let rows = decode_bin(bin).unwrap();
        cost.charge_read(bin.len() as u64);
        // One bin index row, mapping check and frame expansion per grain.
        cost.steps += 3 * rows.len() as u64;
        for row in &rows {
            let frame = frame_bytes(bin, row).unwrap();
            cost.expansion += u64::from(decode_frame_header(frame).unwrap().unpacked_len);
        }
    }
    let grains = cost;

    let folder_count = packages.len() as u64 + 1;
    let file_count = packages.len() as u64;
    // Cursor entry and drain per folder, plus one drain per child edge.
    cost.steps += 2 * folder_count + packages.len() as u64;
    // Walk and shape charge per leaf, one per directory entry and one per file reference.
    cost.steps += 2 * folder_count + packages.len() as u64 + 2 * file_count;
    let old_folders = packages[..packages.len() - 1].iter().map(|entry| {
        let EntryKind::Dir { child } = entry.kind else {
            unreachable!("the namespace contains only package folders");
        };
        child
    });
    for id in old_folders {
        let slot = shard_for(&id, index.prefix_bits);
        if resident.insert(slot) {
            let shard = meta(index.shards[slot]);
            cost.charge_read(shard.len() as u64);
            cost.steps += decode_shard(shard).unwrap().len() as u64;
        }
        let row = old.rows.iter().find(|row| row.id == id).unwrap();
        let bin = &store.stored[&Key::Bin(old.digests[row.bin_ordinal as usize])];
        let start = usize::try_from(row.offset).unwrap();
        cost.charge_read(u64::from(row.comp_len));
        cost.steps += 1; // Frame expansion.
        cost.expansion += u64::from(decode_frame_header(&bin[start..]).unwrap().unpacked_len);
    }
    [map, grains, cost]
}

/// Measures the work of adding one package beside 40 existing folders.
#[tokio::test]
async fn adding_one_package_charges_each_validation_phase() {
    for width in [0, 4] {
        let mut store = Objects::default();
        let mut entries = Vec::new();
        let payloads = add_packages(&mut entries, 0..40, 1, 0);
        let head = publish_at_width(&mut store, None, &entries, payloads, width);
        let limits = ValidationLimits::default();
        let proof = validate(&store, &head.candidate, None, limits)
            .await
            .unwrap();
        let payloads = add_packages(&mut entries, 40..41, 1, 0);
        let next = publish_at_width(&mut store, Some(&head), &entries, payloads, width);

        if width == 4 {
            // The old root's cached shard stays unchanged at width 4.
            let slot = shard_for(&head.candidate.manifest, width);
            let [before, after] = [&head, &next].map(|head| {
                let bytes = &store.stored[&Key::Meta(head.candidate.binmap)];
                decode_binmap_index(bytes).unwrap().shards[slot]
            });
            assert_eq!(before, after, "width 4 keeps the old root shard unchanged");
        }

        store.take_calls();
        let actual = measure(&store, &next, &proof, limits).await;
        assert_eq!(
            actual,
            expected_costs(&store, &head, &next, &entries),
            "width {width}"
        );
        let [_, _, walked] = actual;
        assert_eq!(
            walked.reads,
            store.take_calls().len() as u64,
            "width {width}: reported reads equal dispatched reads"
        );
        assert_eq!(
            walked.steps,
            min_steps(&store, &next.candidate, Some(&proof)).await,
            "width {width}: reported steps equal the smallest passing limit"
        );
    }
}

/// Records today's read limit for a whole walk over distinct folders.
/// Update this test when validation skips unchanged folders.
#[tokio::test]
async fn adding_one_package_beside_8300_folders_reaches_the_read_limit() {
    let mut store = Objects::default();
    let mut entries = Vec::new();
    let payloads = add_packages(&mut entries, 0..8_300, 1, 0);
    let head = publish_at_width(&mut store, None, &entries, payloads, 4);
    let limits = ValidationLimits {
        wall_time: Duration::from_mins(2),
        ..ValidationLimits::default()
    };
    let proof = validate(&store, &head.candidate, None, limits)
        .await
        .unwrap();
    store.take_calls();

    let payloads = add_packages(&mut entries, 8_300..8_301, 1, 0);
    let next = publish_at_width(&mut store, Some(&head), &entries, payloads, 4);
    assert_eq!(
        validate(&store, &next.candidate, Some(&proof), limits)
            .await
            .unwrap_err(),
        WorkLimit
    );
    assert_eq!(store.take_calls().len() as u64, limits.reads);
    validate(
        &store,
        &next.candidate,
        Some(&proof),
        ValidationLimits {
            reads: 2 * limits.reads,
            ..limits
        },
    )
    .await
    .expect("same candidate fits with a larger read allowance");
}

/// Reports the cost of several independent additions to a 224,000-file namespace.
/// Each `through_phase` record gives totals from the start of validation through that phase.
#[tokio::test]
#[ignore = "large in-memory fixture; run in release mode with output enabled"]
async fn package_batch_validation_costs() {
    const PACKAGES: usize = 1_000;
    const FILES: usize = 224;
    let mut entries = Vec::new();
    // Five directory blocks hold the package names. Use one fewer file grain
    // in each of the first five packages to include those blocks in 250,000.
    let mut payloads = add_packages(&mut entries, 0..5, FILES, 24);
    payloads.extend(add_packages(&mut entries, 5..PACKAGES, FILES, 25));
    let limits = ValidationLimits {
        reads: 65_536,
        steps: 10_000_000,
        wall_time: Duration::from_mins(2),
        ..ValidationLimits::default()
    };
    let report = tracing::Dispatch::new(tracing_subscriber::fmt().with_test_writer().finish());
    for width in [8, 10] {
        let mut store = Objects::default();
        let head = publish_at_width(&mut store, None, &entries, payloads.clone(), width);
        assert_eq!(head.rows.len(), 250_000);
        let proof = validate(&store, &head.candidate, None, limits)
            .await
            .unwrap();
        for added in [1, 5, 20, 50] {
            let mut entries = entries.clone();
            let payloads = add_packages(&mut entries, PACKAGES..PACKAGES + added, FILES, 25);
            let next = publish_at_width(&mut store, Some(&head), &entries, payloads, width);
            let costs = measure(&store, &next, &proof, limits).await;
            let new_grains = next.rows.len() - head.rows.len();
            for (
                phase,
                Cost {
                    reads,
                    bytes,
                    expansion,
                    steps,
                },
            ) in PHASES.into_iter().zip(costs)
            {
                tracing::dispatcher::with_default(&report, || {
                    tracing::info!(
                        width,
                        packages_added = added,
                        new_grains,
                        through_phase = phase,
                        reads,
                        bytes,
                        expansion,
                        steps,
                        "validation cost"
                    );
                });
            }
        }
    }
}
