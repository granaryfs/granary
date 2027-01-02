// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Full CI replays the committed fuzz corpus on the stable toolchain.
//! The scheduled fuzz lane uses nightly for open-ended fuzzing.
//! Both use the same probe bodies.
//!
//! Fails CLOSED: the registry below must
//! stay in 4-way set equality with `fuzz_targets/*.rs`, the fuzz
//! `Cargo.toml` `[[bin]]` list, the corpus directories, and `fuzz.yml`'s
//! run lines **for this crate**. Adding a fuzz target without
//! registering it here is a red test, not silence.
//!
//! One workflow, several fuzz workspaces: granary-store and granary-client
//! each check their own run lines, and each reads only its own crate's
//! lines (here, `RUN_LINE_SCOPE` below).
//! Without that, each reads the other crate's targets as unregistered
//! ones — which is what this test did until the `bin_ingest` line was
//! added, turning it red.

#![expect(clippy::unwrap_used, reason = "test code (standards rule 3)")]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use granary_core::testkit::OrderedBlocksProbeOutcome;

/// One registered probe body (also keeps `REGISTRY` below
/// `clippy::type_complexity`-clean).
type Probe = fn(&[u8]);

thread_local! {
    /// Last outcome recorded by the `"ordered_blocks_decode"` entry in `REGISTRY` on this thread.
    static LAST_ORDERED_BLOCKS_PROBE_OUTCOME: Cell<Option<OrderedBlocksProbeOutcome>> =
        const { Cell::new(None) };
}

/// The ONE list. Probe bodies are the same `testkit` functions the
/// libFuzzer targets call — keep that invariant when adding entries.
const REGISTRY: &[(&str, Probe)] = &[
    (
        "mount_control_decode",
        granary_core::testkit::mount_control_decode_probe,
    ),
    (
        "support_trigger_decode",
        granary_core::testkit::support_trigger_decode_probe,
    ),
    (
        "overlay_discard_decode",
        granary_core::testkit::overlay_discard_decode_probe,
    ),
    (
        "overlay_ownership_decode",
        granary_core::testkit::overlay_ownership_decode_probe,
    ),
    (
        "support_manifest_decode",
        granary_core::testkit::support_manifest_decode_probe,
    ),
    (
        "support_archive_decode",
        granary_core::testkit::support_archive_decode_probe,
    ),
    (
        "debug_grant_decode",
        granary_core::testkit::debug_grant_decode_probe,
    ),
    (
        "support_snapshot_decode",
        granary_core::testkit::support_snapshot_decode_probe,
    ),
    (
        "support_configuration_decode",
        granary_core::testkit::support_configuration_decode_probe,
    ),
    (
        "support_bundle_decode",
        granary_core::testkit::support_bundle_decode_probe,
    ),
    ("archive_name", granary_core::testkit::archive_name_probe),
    (
        "retained_submission_decode",
        granary_core::testkit::retained_submission_decode_probe,
    ),
    (
        "authority_answer_decode",
        granary_core::testkit::authority_answer_decode_probe,
    ),
    ("intent_decode", granary_core::testkit::intent_decode_probe),
    ("thresh_chunk", granary_core::testkit::chunk_probe),
    (
        "grainid_decode",
        granary_core::testkit::grainid_decode_probe,
    ),
    (
        "key_fingerprint_decode",
        granary_core::testkit::key_fingerprint_decode_probe,
    ),
    (
        "manifest_decode",
        granary_core::testkit::manifest_decode_probe,
    ),
    ("bin_decode", granary_core::testkit::bin_decode_probe),
    ("binmap_decode", granary_core::testkit::binmap_decode_probe),
    ("root_decode", granary_core::testkit::root_decode_probe),
    ("sheaf_decode", granary_core::testkit::sheaf_decode_probe),
    ("record_decode", |bytes| {
        let _ = granary_core::testkit::record_decode_probe(bytes);
    }),
    (
        "cacheindex_decode",
        granary_core::testkit::cacheindex_decode_probe,
    ),
    (
        "list_parts_decode",
        granary_core::testkit::list_parts_decode_probe,
    ),
    (
        "list_rows_decode",
        granary_core::testkit::list_rows_decode_probe,
    ),
    ("list_walk", granary_core::testkit::list_walk_probe),
    ("ordered_blocks_decode", |data| {
        let outcome = granary_core::testkit::ordered_blocks_decode_probe(data);
        LAST_ORDERED_BLOCKS_PROBE_OUTCOME.set(Some(outcome));
    }),
    ("manifest_walk", granary_core::testkit::manifest_walk_probe),
    ("authlog_classify", |data| {
        let _ = granary_core::testkit::authlog_classify_probe(data);
    }),
    (
        "runmarker_decode",
        granary_core::testkit::runmarker_decode_probe,
    ),
    (
        "history_point_decode",
        granary_core::testkit::history_point_decode_probe,
    ),
    (
        "enrollment_decode",
        granary_core::testkit::enrollment_decode_probe,
    ),
    (
        "overlay_journal_decode",
        granary_core::testkit::overlay_journal_decode_probe,
    ),
];

/// How THIS crate's `cargo fuzz run` lines are told apart from the other
/// fuzz workspaces' in the ONE shared workflow (granary-store's and
/// granary-client's tests scope theirs the same way).
const RUN_LINE_SCOPE: &str = "cd crates/granary-core";

fn fuzz_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz")
}

fn registry_names() -> BTreeSet<String> {
    REGISTRY.iter().map(|(n, _)| (*n).to_owned()).collect()
}

fn dir_stems(dir: &Path, want_ext: Option<&str>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match want_ext {
            Some(ext) => {
                if path.extension().and_then(|e| e.to_str()) == Some(ext) {
                    out.insert(path.file_stem().unwrap().to_str().unwrap().to_owned());
                }
            }
            None => {
                if path.is_dir() {
                    out.insert(path.file_name().unwrap().to_str().unwrap().to_owned());
                }
            }
        }
    }
    out
}

#[test]
fn registry_matches_fuzz_targets_bins_and_corpus() {
    let registry = registry_names();
    let target_files = dir_stems(&fuzz_dir().join("fuzz_targets"), Some("rs"));
    let corpus_dirs = dir_stems(&fuzz_dir().join("corpus"), None);
    let manifest = std::fs::read_to_string(fuzz_dir().join("Cargo.toml")).unwrap();
    let bins: BTreeSet<String> = manifest
        .lines()
        .filter_map(|l| l.trim().strip_prefix("name = \""))
        .filter_map(|l| l.strip_suffix('"'))
        .map(str::to_owned)
        .filter(|n| n != "granary-core-fuzz")
        .collect();
    assert_eq!(registry, target_files, "registry vs fuzz_targets/*.rs");
    assert_eq!(registry, bins, "registry vs fuzz/Cargo.toml [[bin]] names");
    assert_eq!(registry, corpus_dirs, "registry vs fuzz/corpus/ dirs");
}

/// Checks target registration and pins schedules that need complete frames.
#[test]
fn fuzz_workflow_runs_every_registered_target() {
    use granary_core::testkit::RECORD_DECODE_MAX_BYTES;

    let workflow = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/fuzz.yml"),
    )
    .unwrap();
    let all: Vec<&str> = workflow
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter(|l| l.contains("cargo fuzz run "))
        .collect();
    // DIRECTORY-SCOPED, and it has to be: this one workflow carries other
    // crates' fuzz lines too, and an unscoped collector reads
    // that crate's targets as unregistered ones — which is exactly what
    // this test did, and how it went red the moment something added the
    // `bin_ingest` line. `cargo fuzz` takes its workspace from the
    // working directory, so the `cd` IS the scope; there is no per-line
    // manifest flag to key on instead.
    let (ours, theirs): (Vec<&str>, Vec<&str>) =
        all.iter().partition(|l| l.contains(RUN_LINE_SCOPE));
    // POSITIVE CONTROL for the scope. A filter that excluded nothing
    // would be doing no scoping at all, and this gate would go back to
    // claiming the other workspace's targets while still reporting
    // green.
    assert!(
        !theirs.is_empty(),
        "the `{RUN_LINE_SCOPE}` filter excluded none of the {} run lines in fuzz.yml, so \
         it is scoping nothing. Either every other workspace's lines were removed — \
         then this control has no subject left and should go — or the `cd` spelling moved and \
         both twins are now claiming each other's targets",
        all.len()
    );
    let ran: BTreeSet<String> = ours
        .iter()
        .filter_map(|l| {
            l.find("cargo fuzz run ").map(|i| {
                l[i + "cargo fuzz run ".len()..]
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .to_owned()
            })
        })
        .collect();
    assert_eq!(
        registry_names(),
        ran,
        "fuzz.yml `{RUN_LINE_SCOPE}` run lines vs registry"
    );
    let record_runs: Vec<_> = ours
        .iter()
        .filter_map(|line| line.split_once("cargo fuzz run record_decode "))
        .map(|(_, args)| args)
        .collect();
    assert_eq!(
        record_runs,
        [format!(
            "--target x86_64-unknown-linux-gnu -- -max_total_time=420 -max_len={RECORD_DECODE_MAX_BYTES}"
        )],
        "one scheduled record decoder with the full input and time bounds"
    );
    let root_runs: Vec<_> = ours
        .iter()
        .filter_map(|line| line.split_once("cargo fuzz run root_decode "))
        .map(|(_, args)| args)
        .collect();
    assert_eq!(
        root_runs,
        ["--target x86_64-unknown-linux-gnu -- -max_total_time=420 -max_len=8192"],
        "one scheduled root decoder with room for complete alpha frames"
    );
}

/// The shared probe accepts each independent golden through its selected reader.
#[test]
fn record_decode_seeds_reach_each_decoder() {
    use granary_core::encoding::DecodeError;
    use granary_core::encoding::record::{RecordDecodeError, RecordKind};
    use granary_core::testkit::record_decode_probe;

    let birth = include_bytes!("../../granary-store/src/crypto/tests/genesis/fixtures/birth.bin");
    let cases: [(&str, &[u8], RecordKind); 4] = [
        (
            "genesis-slot",
            include_bytes!("../../granary-store/src/crypto/tests/genesis/fixtures/slot.bin"),
            RecordKind::Slot,
        ),
        ("genesis-birth", birth, RecordKind::Birth),
        (
            "genesis-cover",
            include_bytes!("../../granary-store/src/crypto/tests/genesis/fixtures/cover.bin"),
            RecordKind::Cover,
        ),
        ("genesis-authority", &birth[474..571], RecordKind::Birth),
    ];
    let dir = fuzz_dir().join("corpus/record_decode");
    let accepted = cases.map(|(name, _, _)| {
        let seed = std::fs::read(dir.join(name)).unwrap();
        record_decode_probe(&seed)
    });
    assert_eq!(accepted, cases.map(|(_, _, kind)| Some(Ok(kind))));

    let mut refused = Vec::new();
    let mut expected = Vec::new();
    for (selector, (name, golden, kind)) in cases.into_iter().enumerate() {
        let mut seed = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(usize::from(seed[0]), selector, "{name}");
        assert!(
            seed[1..] == *golden,
            "{name} must preserve the exact golden bytes"
        );
        let error = if kind == RecordKind::Slot {
            seed[1 + 77] ^= 1; // Change the slot-zero nonce while keeping the envelope valid.
            DecodeError::Invalid {
                what: "slot zero nonce",
            }
            .into()
        } else if selector == 3 {
            seed.pop();
            DecodeError::Invalid {
                what: "authority key count",
            }
            .into()
        } else {
            seed.truncate(seed.len() - 64); // Remove the sole signature, leaving the envelope intact.
            RecordDecodeError::SignerCount
        };
        refused.push((name, record_decode_probe(&seed)));
        expected.push((name, Some(Err(error))));
    }
    assert_eq!(refused, expected);
}

#[test]
fn record_feature_seeds_reach_each_decoder() {
    use granary_core::encoding::DecodeError;
    use granary_core::encoding::record::{
        FeatureId, RecordDecodeError, RecordKind, RecordOperation,
    };
    use granary_core::testkit::record_decode_probe;

    let cases = [
        (
            "namespace-identity",
            RecordKind::NamespaceIdentity,
            30,
            1,
            RecordDecodeError::InvalidSigner,
        ),
        (
            "custody-marker",
            RecordKind::CustodyMarker,
            19,
            5,
            DecodeError::Truncated.into(),
        ),
        (
            "feature-ids",
            RecordKind::Birth,
            9,
            1,
            DecodeError::Invalid {
                what: "feature id count",
            }
            .into(),
        ),
        (
            "extensions",
            RecordKind::Birth,
            1,
            2,
            RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ExtensionKind(0x0d),
                operation: RecordOperation::Decide,
            },
        ),
        (
            "folder-entry",
            RecordKind::FolderPart,
            4,
            1,
            RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ReservedFolderEntry(0x80),
                operation: RecordOperation::Read,
            },
        ),
    ];
    let dir = fuzz_dir().join("corpus/record_decode");
    for (selector, (name, kind, offset, replacement, error)) in (4..).zip(cases) {
        let mut seed = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(seed[0], selector, "{name}");
        assert_eq!(record_decode_probe(&seed), Some(Ok(kind)), "{name}");
        seed[offset] = replacement;
        assert_eq!(record_decode_probe(&seed), Some(Err(error)), "{name}");
    }
}

#[test]
fn archive_name_replay_and_fuzz_use_shared_probe() {
    let (_, probe) = REGISTRY
        .iter()
        .find(|(name, _)| *name == "archive_name")
        .unwrap();
    assert!(std::ptr::fn_addr_eq(
        *probe,
        granary_core::testkit::archive_name_probe as Probe
    ));
    let target = std::fs::read_to_string(fuzz_dir().join("fuzz_targets/archive_name.rs")).unwrap();
    assert!(target.contains("granary_core::testkit::archive_name_probe(data)"));
}

#[test]
fn mount_control_replay_and_fuzz_use_shared_probe() {
    let (_, probe) = REGISTRY
        .iter()
        .find(|(name, _)| *name == "mount_control_decode")
        .unwrap();
    let source = std::fs::read_to_string(fuzz_dir().join("fuzz_targets/mount_control_decode.rs"))
        .unwrap_or_else(|error| panic!("could not read mount_control_decode target: {error}"));
    assert!(
        source.contains("granary_core::testkit::mount_control_decode_probe(data)"),
        "mount_control_decode target must call the shared probe"
    );
    let mut cases = (0, 0);
    for entry in std::fs::read_dir(fuzz_dir().join("corpus/mount_control_decode")).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        probe(&bytes);
        if granary_core::mount_control::decode(&bytes).is_ok() {
            cases.0 += 1;
        } else {
            cases.1 += 1;
        }
    }
    assert!(
        cases.0 > 0 && cases.1 > 0,
        "valid/rejected corpus counts={cases:?}"
    );
}

/// Pins the status option diagnostic and the encoding of its present value.
#[test]
fn mount_control_status_rejects_reserved_presence() {
    use granary_core::encoding::DecodeError;
    use granary_core::mount_control::{Error, decode, encode};

    let seed = "ae22b9d0f4ae95c48fcb918443c809787f1d235a";
    let mut bytes =
        std::fs::read(fuzz_dir().join("corpus/mount_control_decode").join(seed)).unwrap();
    assert_eq!(encode(&decode(&bytes).unwrap()), Ok(bytes.clone()));
    let server_presence = 54;
    assert_eq!(bytes[server_presence], 1);
    bytes[server_presence] = 2;
    assert_eq!(
        decode(&bytes),
        Err(Error::Fields(DecodeError::Invalid {
            what: "mount control presence",
        }))
    );
}

/// Decodes a single-leaf scoped block under the supplied scope, row kind and row count.
fn decode_scoped_leaf(
    bytes: &[u8],
    scope: granary_core::lists::RecordScope,
    kind: granary_core::lists::ScopedRowKind,
    row_count: u64,
) -> Result<Vec<Vec<u8>>, granary_core::lists::read::ListReadError<std::convert::Infallible>> {
    use granary_core::hash::GrainId;
    use granary_core::lists::ScopedList;
    use granary_core::lists::read::ListReadError;

    let leaf_id = GrainId::of(bytes);
    let descriptor = [
        row_count.to_be_bytes().as_slice(),
        &[1],
        &leaf_id.to_bytes(),
    ]
    .concat();
    let list = ScopedList::decode(&descriptor, scope, kind).map_err(ListReadError::Decode)?;
    let mut index = 0u64;
    list.rows(
        row_count,
        |id, cap| {
            assert!(bytes.len() <= cap);
            Ok((id == leaf_id).then_some(bytes))
        },
        |row, _| {
            let order = index;
            index += 1;
            Ok((row.to_vec(), order))
        },
        |a, b, _| Ok(a.cmp(b)),
    )?
    .collect()
}

/// Checks that `wrong-scope` is a 55-byte neutral name leaf with scope byte `0x03` rather than
/// a valid scoped leaf, and that `TreePath` refuses it for its scope byte.
#[track_caller]
fn check_wrong_scope_neutral_leaf(bytes: &[u8]) {
    use granary_core::encoding::DecodeError;
    use granary_core::hash::GrainId;
    use granary_core::lists::ListDecodeError;
    use granary_core::lists::path::TreePath;
    use granary_core::lists::read::ListReadError;

    assert_eq!(bytes.len(), 55);
    assert_eq!(bytes.get(19..21), Some([3, 0xfc].as_slice()));
    let id = GrainId::of(bytes);
    let path =
        TreePath::decode(&[1u64.to_be_bytes().as_slice(), &[1], &id.to_bytes()].concat()).unwrap();
    let result = path
        .names(|actual, cap| {
            assert!(bytes.len() <= cap);
            Ok::<_, std::convert::Infallible>((actual == id).then_some(bytes))
        })
        .next();
    assert!(matches!(
        result,
        Some(Err(ListReadError::Decode(ListDecodeError::Decode(
            DecodeError::Invalid {
                what: "ordered block scope"
            }
        ))))
    ));
}

/// Reads and independently decodes each scoped corpus seed under its own mode, identity and
/// selector so replacing one seed with another fails regardless of probe booleans.
#[track_caller]
fn verify_scoped_corpus_seeds(corpus: &Path) -> [Vec<u8>; 5] {
    use granary_core::encoding::DecodeError;
    use granary_core::hash::{GrainId, HashAlgorithm};
    use granary_core::lists::read::ListReadError;
    use granary_core::lists::{ListDecodeError, RecordScope, ScopedRowKind};

    let read_seed = |name: &str| {
        std::fs::read(corpus.join(name))
            .unwrap_or_else(|error| panic!("could not read {name} seed: {error}"))
    };
    let birth_leaf = read_seed("one-birth-scoped-leaf");
    let setting_leaf = read_seed("one-scoped-setting-leaf");
    let custody_leaf = read_seed("one-scoped-custody-leaf");
    let foreign_custody_leaf = read_seed("one-foreign-scoped-custody-leaf");
    let wrong_scope = read_seed("wrong-scope");

    for (name, bytes, scope, kind, row_count, first_row) in [
        (
            "one-birth-scoped-leaf",
            birth_leaf.as_slice(),
            RecordScope::Birth(GrainId::from_parts(HashAlgorithm::Blake3, [0x91; 32])),
            ScopedRowKind::Grant,
            1u64,
            Some([42u8].as_slice()),
        ),
        (
            "one-scoped-setting-leaf",
            setting_leaf.as_slice(),
            RecordScope::BirthNonce([0x21; 16]),
            ScopedRowKind::Setting,
            16,
            None,
        ),
        (
            "one-scoped-custody-leaf",
            custody_leaf.as_slice(),
            RecordScope::Inventory([0x73; 16]),
            ScopedRowKind::CustodyMember,
            1,
            Some([42u8].as_slice()),
        ),
        (
            "one-foreign-scoped-custody-leaf",
            foreign_custody_leaf.as_slice(),
            RecordScope::Inventory([0x74; 16]),
            ScopedRowKind::CustodyMember,
            1,
            Some([42u8].as_slice()),
        ),
    ] {
        let rows = decode_scoped_leaf(bytes, scope, kind, row_count)
            .unwrap_or_else(|error| panic!("{name} failed independent decode: {error}"));
        assert_eq!(rows.len() as u64, row_count, "{name} row count");
        if let Some(expected_row) = first_row {
            assert_eq!(
                rows.first().map(Vec::as_slice),
                Some(expected_row),
                "{name} row"
            );
        }
    }

    let foreign_mismatch = decode_scoped_leaf(
        &foreign_custody_leaf,
        RecordScope::Inventory([0x73; 16]),
        ScopedRowKind::CustodyMember,
        1,
    );
    assert!(
        matches!(
            foreign_mismatch,
            Err(ListReadError::Decode(ListDecodeError::Decode(
                DecodeError::Invalid {
                    what: "ordered block scope"
                }
            )))
        ),
        "one-foreign-scoped-custody-leaf must be refused for its scope identity: {foreign_mismatch:?}"
    );
    check_wrong_scope_neutral_leaf(&wrong_scope);
    [
        birth_leaf,
        setting_leaf,
        custody_leaf,
        foreign_custody_leaf,
        wrong_scope,
    ]
}

/// Checks actual acceptance of path-row seeds through the registered fuzz entry point.
#[test]
fn ordered_blocks_replay_reaches_path_rows() {
    let (_, probe) = REGISTRY
        .iter()
        .find(|(name, _)| *name == "ordered_blocks_decode")
        .unwrap();
    let corpus = fuzz_dir().join("corpus/ordered_blocks_decode");
    for name in ["one-birth-path-row", "one-nonce-path-row"] {
        let bytes = std::fs::read(corpus.join(name)).unwrap();
        LAST_ORDERED_BLOCKS_PROBE_OUTCOME.set(None);
        probe(&bytes);
        assert!(
            LAST_ORDERED_BLOCKS_PROBE_OUTCOME.get().unwrap().path_row,
            "{name}"
        );
        let mut truncated = bytes;
        truncated.pop();
        probe(&truncated);
        assert!(!LAST_ORDERED_BLOCKS_PROBE_OUTCOME.get().unwrap().path_row);
    }
    let bytes = std::fs::read(corpus.join("one-nonce-path-leaf")).unwrap();
    assert_eq!(bytes[36], 0x84, "row kind of the leaf");
    LAST_ORDERED_BLOCKS_PROBE_OUTCOME.set(None);
    probe(&bytes);
    assert!(
        LAST_ORDERED_BLOCKS_PROBE_OUTCOME
            .get()
            .unwrap()
            .scoped_block
    );
}

/// Checks that named corpus seeds reach the scoped block, record value block and nonempty
/// descriptor probes through the `"ordered_blocks_decode"` entry in `REGISTRY`.
#[test]
fn ordered_blocks_replay_reaches_scoped_block_and_value_probes() {
    use granary_core::hash::GrainId;
    use granary_core::lists::RecordValue;

    let (_, probe) = REGISTRY
        .iter()
        .find(|(name, _)| *name == "ordered_blocks_decode")
        .unwrap();
    let corpus = fuzz_dir().join("corpus/ordered_blocks_decode");
    let read_seed = |name: &str| {
        std::fs::read(corpus.join(name))
            .unwrap_or_else(|error| panic!("could not read {name} seed: {error}"))
    };
    let leaf = read_seed("one-value-leaf");
    let descriptor = read_seed("one-value-descriptor");
    let leaf_id = GrainId::of(&leaf);
    let resolved = RecordValue::decode(&descriptor)
        .unwrap()
        .resolve(3, |id, cap| {
            assert!(leaf.len() <= cap);
            Ok::<_, std::convert::Infallible>((id == leaf_id).then_some(leaf.as_slice()))
        })
        .unwrap();
    assert_eq!(resolved, b"abc", "one-value-descriptor must be nonempty");

    let [
        birth_leaf,
        setting_leaf,
        custody_leaf,
        foreign_custody_leaf,
        wrong_scope,
    ] = verify_scoped_corpus_seeds(&corpus);

    let rejected = OrderedBlocksProbeOutcome::default();
    let scoped_ok = OrderedBlocksProbeOutcome {
        scoped_block: true,
        ..rejected
    };
    for (bytes, expected, message) in [
        (
            leaf,
            OrderedBlocksProbeOutcome {
                value_block: true,
                ..rejected
            },
            "one-value-leaf seed must be accepted only as a value block",
        ),
        (
            descriptor,
            OrderedBlocksProbeOutcome {
                value_descriptor: true,
                ..rejected
            },
            "one-value-descriptor seed must be accepted only as a value descriptor",
        ),
        (
            birth_leaf,
            scoped_ok,
            "one-birth-scoped-leaf seed must be accepted as a scoped block",
        ),
        (
            setting_leaf,
            scoped_ok,
            "one-scoped-setting-leaf seed must be accepted as a scoped block",
        ),
        (
            custody_leaf,
            scoped_ok,
            "one-scoped-custody-leaf seed must be accepted as a scoped block",
        ),
        (
            read_seed("lab-custody-block"),
            scoped_ok,
            "lab-custody-block seed must be accepted as a scoped block",
        ),
        (
            foreign_custody_leaf,
            rejected,
            "one-foreign-scoped-custody-leaf seed must be refused because its inventory identity differs from the probe scope",
        ),
        (
            wrong_scope,
            rejected,
            "wrong-scope (55-byte neutral name leaf with scope byte 0x03) must not be accepted as a scoped block, value block or descriptor",
        ),
    ] {
        LAST_ORDERED_BLOCKS_PROBE_OUTCOME.set(None);
        probe(&bytes);
        assert_eq!(
            LAST_ORDERED_BLOCKS_PROBE_OUTCOME.get(),
            Some(expected),
            "{message}"
        );
    }
}

/// Checks that the registered ordered-blocks replay observes committed descriptor and name seeds.
#[test]
fn ordered_blocks_control_names_replay_and_fuzz_use_shared_probe() {
    let (_, probe) = REGISTRY
        .iter()
        .find(|(name, _)| *name == "ordered_blocks_decode")
        .unwrap();
    let source =
        std::fs::read_to_string(fuzz_dir().join("fuzz_targets/ordered_blocks_decode.rs")).unwrap();
    assert!(
        source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .any(|line| line.contains("granary_core::testkit::ordered_blocks_decode_probe(data)")),
        "ordered_blocks_decode target must call the shared probe"
    );
    let (scope, lane) = granary_core::testkit::control_names_fixture();
    let corpus = fuzz_dir().join("corpus/ordered_blocks_decode");
    let none = OrderedBlocksProbeOutcome::default();
    for (seed, prefix, expected) in [
        (
            "lab-root-locator",
            None,
            OrderedBlocksProbeOutcome {
                locator: true,
                ..none
            },
        ),
        (
            "lab-control-route",
            None,
            OrderedBlocksProbeOutcome {
                route: true,
                ..none
            },
        ),
        (
            "lab-numbered-name",
            Some(scope.prefix()),
            OrderedBlocksProbeOutcome {
                numbered: Some(1),
                ..none
            },
        ),
        ("lab-bad-numbered-name", Some(scope.prefix()), none),
        (
            "lab-copy-name",
            Some(lane.prefix()),
            OrderedBlocksProbeOutcome {
                copy: Some(1),
                ..none
            },
        ),
        ("lab-bad-copy-name", Some(lane.prefix()), none),
    ] {
        let bytes = std::fs::read(corpus.join(seed))
            .unwrap_or_else(|error| panic!("missing ordered-blocks seed {seed}: {error}"));
        if let Some(prefix) = prefix {
            assert!(
                bytes.starts_with(prefix),
                "seed {seed} does not start with expected fixture prefix"
            );
        }
        LAST_ORDERED_BLOCKS_PROBE_OUTCOME.set(None);
        probe(&bytes);
        assert_eq!(
            LAST_ORDERED_BLOCKS_PROBE_OUTCOME.take(),
            Some(expected),
            "registered replay outcome for {seed}"
        );
    }
}

#[test]
fn replay_committed_corpus() {
    for (target, probe) in REGISTRY {
        let dir = fuzz_dir().join("corpus").join(target);
        let mut n = 0usize;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            probe(&std::fs::read(&path).unwrap());
            n += 1;
        }
        assert!(
            n > 0,
            "empty corpus for {target} — replay would be vacuously green"
        );
    }
}

/// Check this target's registration and replay only its own corpus.
#[test]
fn fuzz_corpus_debug_grant_registration_and_replay() {
    let registered: Vec<_> = REGISTRY
        .iter()
        .filter(|(name, _)| *name == "debug_grant_decode")
        .collect();
    assert_eq!(registered.len(), 1, "one debug grant probe registration");
    let (_, probe) = registered.first().unwrap();
    assert!(std::ptr::fn_addr_eq(
        *probe,
        granary_core::testkit::debug_grant_decode_probe as Probe
    ));
    let source =
        std::fs::read_to_string(fuzz_dir().join("fuzz_targets/debug_grant_decode.rs")).unwrap();
    assert!(source.contains("granary_core::testkit::debug_grant_decode_probe(data)"));
    let manifest = std::fs::read_to_string(fuzz_dir().join("Cargo.toml")).unwrap();
    let bins: Vec<_> = manifest
        .split("[[bin]]")
        .filter(|bin| {
            bin.lines()
                .any(|line| line.trim() == "name = \"debug_grant_decode\"")
        })
        .collect();
    assert_eq!(bins.len(), 1, "one debug grant fuzz binary registration");
    assert!(
        bins.first()
            .unwrap()
            .contains("path = \"fuzz_targets/debug_grant_decode.rs\"")
    );
    let workflow = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/fuzz.yml"),
    )
    .unwrap();
    assert_eq!(
        workflow
            .lines()
            .filter(|line| {
                line.trim().starts_with(
                    "- run: cd crates/granary-core && cargo fuzz run debug_grant_decode ",
                )
            })
            .count(),
        1,
        "one debug grant fuzz run registration"
    );
    let mut count = 0;
    for entry in std::fs::read_dir(fuzz_dir().join("corpus/debug_grant_decode")).unwrap() {
        probe(&std::fs::read(entry.unwrap().path()).unwrap());
        count += 1;
    }
    assert!(count > 0, "debug grant corpus must be nonempty");
}

/// Semantic fixtures keep their names independently of corpus minimisation.
#[test]
fn replay_immutable_format_vectors() {
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    for (target, directory) in [
        ("debug_grant_decode", "debug-grant"),
        ("authlog_classify", "authlog"),
        ("retained_submission_decode", "retained-submission"),
        ("authority_answer_decode", "authority-answer-rejects"),
        ("intent_decode", "intent"),
        ("intent_decode", "intent-rejects"),
        ("archive_name", "archive-name"),
        ("support_manifest_decode", "support-inventory-manifests"),
        ("support_archive_decode", "support-inventory-archives"),
        ("support_snapshot_decode", "support-enrollment-states"),
    ] {
        let (_, probe) = REGISTRY.iter().find(|(name, _)| *name == target).unwrap();
        let mut count = 0;
        for entry in std::fs::read_dir(vectors.join(directory)).unwrap() {
            let path = entry.unwrap().path();
            if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("tsv" | "hash")
            ) {
                continue;
            }
            probe(&std::fs::read(path).unwrap());
            count += 1;
        }
        assert!(count > 0, "empty immutable vector set for {target}");
    }
    for (target, file) in [
        (
            "support_configuration_decode",
            "support-configuration-sentinels.bin",
        ),
        ("support_snapshot_decode", "support-snapshot-sentinels.bin"),
        (
            "support_archive_decode",
            "support-valid-projections-archive.bin",
        ),
    ] {
        let (_, probe) = REGISTRY.iter().find(|(name, _)| *name == target).unwrap();
        probe(&std::fs::read(vectors.join(file)).unwrap());
    }
}

/// Checks that the receipt setup from the independent birth fixture reaches its decoder.
#[test]
fn receipt_setup_corpus_reaches_the_registered_decoder() {
    let birth = include_bytes!("../../granary-store/src/crypto/tests/genesis/fixtures/birth.bin");
    let mut seed =
        std::fs::read(fuzz_dir().join("corpus/ordered_blocks_decode/lab-receipt-setup")).unwrap();
    assert_eq!(seed, birth[647..844]);
    let (_, probe) = REGISTRY
        .iter()
        .find(|(name, _)| *name == "ordered_blocks_decode")
        .unwrap();
    LAST_ORDERED_BLOCKS_PROBE_OUTCOME.set(None);
    probe(&seed);
    assert_eq!(
        LAST_ORDERED_BLOCKS_PROBE_OUTCOME.take(),
        Some(OrderedBlocksProbeOutcome {
            receipt_setup: true,
            ..OrderedBlocksProbeOutcome::default()
        }),
    );
    seed[0] = 0;
    probe(&seed);
    assert_eq!(
        LAST_ORDERED_BLOCKS_PROBE_OUTCOME.take(),
        Some(OrderedBlocksProbeOutcome::default()),
    );
}

/// Checks that the probe reads the named seeds in the format of their roots
/// and in no other.
#[test]
fn authlog_seeds_reach_the_format_of_their_roots() {
    use granary_core::root::RootFormat;
    use granary_core::testkit::authlog_classify_probe;

    let corpus = fuzz_dir().join("corpus/authlog_classify");
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/authlog");
    for (seed, format) in [
        (corpus.join("seed-body-alpha-standard"), RootFormat::Alpha),
        (corpus.join("seed-body-alpha-hybrid"), RootFormat::Alpha),
        (corpus.join("seed-log-alpha-standard"), RootFormat::Alpha),
        (vectors.join("seed-body-tag01"), RootFormat::V1),
        // A complete log with three committed records.
        (
            corpus.join("92a634bfbe0af27aa5415ebce67af31f091f60e6"),
            RootFormat::V1,
        ),
    ] {
        assert_eq!(
            authlog_classify_probe(&std::fs::read(&seed).unwrap()),
            [format],
            "{}",
            seed.display()
        );
    }
}

/// Checks named seeds and malformed variants through the scheduled dispatcher.
#[test]
fn record_position_seeds_reach_each_decoder() {
    use granary_core::encoding::DecodeError;
    use granary_core::encoding::record::RecordKind;
    use granary_core::testkit::record_decode_probe;

    let cases = [
        ("line", 9, 25, 24, "line id"),
        ("position", 10, 41, 40, "position entry and index"),
        ("position-end", 11, 75, 41, "position end kind"),
        ("position-enclosing", 12, 42, 1, "position evidence arm"),
        ("position-established", 12, 76, 42, "position end kind"),
    ];
    let dir = fuzz_dir().join("corpus/record_decode");
    for (name, selector, width, offset, what) in cases {
        let mut seed = std::fs::read(dir.join(name)).unwrap();
        assert_eq!((seed[0], seed.len()), (selector, width), "{name}");
        assert_eq!(
            record_decode_probe(&seed),
            Some(Ok(RecordKind::Setting)),
            "{name}"
        );
        let mut trailing = seed.clone();
        trailing.push(0);
        assert_eq!(
            record_decode_probe(&trailing),
            Some(Err(DecodeError::TrailingBytes { remaining: 1 }.into())),
            "{name}"
        );
        seed[offset] ^= if name == "position-enclosing" { 2 } else { 1 };
        assert_eq!(
            record_decode_probe(&seed),
            Some(Err(DecodeError::Invalid { what }.into())),
            "{name}"
        );
    }
}

/// Checks the selected grant decoders accept exactly the seeded bytes.
#[test]
fn grant_seeds_reach_each_decoder() {
    use granary_core::encoding::DecodeError;
    use granary_core::encoding::record::{RecordDecodeError, RecordKind};
    use granary_core::testkit::record_decode_probe;

    let trailing = DecodeError::TrailingBytes { remaining: 1 };
    for (seed, selector, kind, refusal) in [
        (
            "lab-publisher-grant",
            13,
            RecordKind::Grant,
            trailing.clone().into(),
        ),
        (
            "established-scoped-grant",
            13,
            RecordKind::Grant,
            RecordDecodeError::TooLarge,
        ),
        ("birth-grant-id", 14, RecordKind::Setting, trailing.into()),
    ] {
        let mut bytes = std::fs::read(fuzz_dir().join("corpus/record_decode").join(seed)).unwrap();
        assert_eq!(bytes.first(), Some(&selector), "{seed}");
        assert_eq!(record_decode_probe(&bytes), Some(Ok(kind)), "{seed}");
        bytes.push(0);
        assert_eq!(
            record_decode_probe(&bytes),
            Some(Err(refusal)),
            "{seed} with one trailing byte"
        );
    }
}

/// Checks that the setting seed reaches its own decoder and requires an exact frame.
#[test]
fn setting_seed_reaches_the_registered_decoder() {
    use granary_core::encoding::DecodeError;
    use granary_core::encoding::record::RecordKind;
    use granary_core::testkit::record_decode_probe;

    let mut seed = std::fs::read(fuzz_dir().join("corpus/record_decode/genesis-setting")).unwrap();
    assert_eq!((seed[0], seed.len()), (15, 54));
    assert_eq!(record_decode_probe(&seed), Some(Ok(RecordKind::Setting)));
    for selector in 0..15 {
        seed[0] = selector;
        assert!(
            !matches!(record_decode_probe(&seed), Some(Ok(_))),
            "{selector}"
        );
    }
    seed[0] = 15;
    seed.push(0);
    assert_eq!(
        record_decode_probe(&seed),
        Some(Err(DecodeError::TrailingBytes { remaining: 1 }.into()))
    );
}

#[test]
fn birth_body_seed_reaches_structural_decoder() {
    use granary_core::encoding::DecodeError;
    use granary_core::encoding::record::{RecordDecodeError, RecordKind};
    use granary_core::testkit::record_decode_probe;

    let working = include_bytes!("../fuzz/corpus/record_decode/working-birth");
    assert_eq!(working[0], 16);
    assert_eq!(record_decode_probe(working), Some(Ok(RecordKind::Birth)));

    let mut seed = include_bytes!("../fuzz/corpus/record_decode/genesis-birth").to_vec();
    seed[0] = 16;
    assert_eq!(record_decode_probe(&seed), Some(Ok(RecordKind::Birth)));

    // Generation starts after the header, label, nonce and instance.
    seed[70] = 1;
    assert_eq!(
        record_decode_probe(&seed),
        Some(Err(RecordDecodeError::Decode(DecodeError::Invalid {
            what: "birth line generation",
        })))
    );
    seed[0] = 1;
    assert_eq!(record_decode_probe(&seed), Some(Ok(RecordKind::Birth)));
}

#[test]
fn birth_body_refuses_noncanonical_fields() {
    use granary_core::encoding::DecodeError;
    use granary_core::encoding::record::RecordDecodeError;
    use granary_core::testkit::record_decode_probe;

    let ordinary = include_bytes!("../fuzz/corpus/record_decode/genesis-birth");
    for (offset, field) in [
        (103, "root locator protocol"),
        (440, "birth rules id"),
        (473, "birth empty folder"),
        (474, "birth initial policy"),
        (572, "birth recovery choice"),
        (581, "birth co-approver choice"),
    ] {
        for reserved in if offset == 103 { 4..=255 } else { 2..=255 } {
            let mut seed = ordinary.to_vec();
            seed[0] = 16;
            seed[offset] = reserved;
            assert_eq!(
                record_decode_probe(&seed),
                Some(Err(RecordDecodeError::Decode(DecodeError::Invalid {
                    what: field
                }))),
                "offset {offset}, tag {reserved}",
            );
        }
    }
}

/// Replays the custody, inventory and inline member through the payload decoders.
#[test]
fn custody_seeds_reach_their_own_codecs() {
    use granary_core::encoding::DecodeError;
    use granary_core::encoding::record::{RecordDecodeError, RecordKind};
    use granary_core::testkit::record_decode_probe;

    for (seed, selector, kind, trailing) in [
        (
            include_bytes!("../fuzz/corpus/record_decode/lab-directory-custody").as_slice(),
            17,
            RecordKind::CustodyMarker,
            DecodeError::TrailingBytes { remaining: 1 }.into(),
        ),
        (
            include_bytes!("../fuzz/corpus/record_decode/lab-authority-inventory").as_slice(),
            18,
            RecordKind::AuthorityInventory,
            RecordDecodeError::TooLarge,
        ),
        (
            include_bytes!("../fuzz/corpus/record_decode/lab-custody-member").as_slice(),
            19,
            RecordKind::AuthorityInventory,
            DecodeError::TrailingBytes { remaining: 1 }.into(),
        ),
    ] {
        assert_eq!(seed[0], selector);
        assert_eq!(
            record_decode_probe(seed),
            Some(Ok(kind)),
            "selector {selector}"
        );
        let mut bytes = seed.to_vec();
        bytes.push(0);
        assert_eq!(record_decode_probe(&bytes), Some(Err(trailing)));
        for cut in 1..seed.len() {
            assert_eq!(
                record_decode_probe(&seed[..cut]),
                Some(Err(DecodeError::Truncated.into())),
                "selector {selector}, cut {cut}"
            );
        }
    }
}

/// Replays the corrected provisioner fixture through the signed-frame selector.
#[test]
fn custody_namespace_seed_reaches_the_signed_frame() {
    use granary_core::encoding::record::{RecordDecodeError, RecordKind};
    use granary_core::testkit::record_decode_probe;

    let seed = include_bytes!("../fuzz/corpus/record_decode/lab-provisioned-namespace");
    assert_eq!(seed.len(), 306);
    assert_eq!(seed[0], 4);
    assert_eq!(
        record_decode_probe(seed),
        Some(Ok(RecordKind::NamespaceIdentity))
    );
    for algorithm in (0..=255).filter(|&tag| tag != 1) {
        let mut bad = *seed;
        bad[208] = algorithm;
        assert_eq!(
            record_decode_probe(&bad),
            Some(Err(RecordDecodeError::InvalidSigner))
        );
    }
}

/// Replays a complete namespace seed and checks that an invalid body reaches the decoder.
#[test]
fn namespace_body_seed_reaches_the_structural_decoder() {
    use granary_core::encoding::{DecodeError, record::RecordKind};
    use granary_core::testkit::record_decode_probe;

    let seed = include_bytes!("../fuzz/corpus/record_decode/lab-namespace-test-key-2");
    assert_eq!(seed[0], 20);
    assert_eq!(
        record_decode_probe(seed),
        Some(Ok(RecordKind::NamespaceIdentity))
    );
    let mut wire = *seed;
    wire[96] = 255;
    assert_eq!(
        record_decode_probe(&wire),
        Some(Err(DecodeError::Invalid {
            what: "namespace use"
        }
        .into()))
    );
}
