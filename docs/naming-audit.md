<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GranaryFS naming audit

[Rule 21](coding-standards.md#cross-crate-naming-glossary) gives the naming conventions for new Rust items. The examples below show how to choose between similar names. Existing spellings sometimes describe different contracts.

## Scope and lint coverage

The source inventory at `e3060c6b41ec349c9307f2789d2bb3dae7f31b45` covers 1,135 tracked Rust files under `crates/` and `xtask/`, including tests, examples, benches and 32 fuzz targets, plus 19 Cargo manifests and three Clippy configs. The earlier inventory at `adaba1666084d0a129b5b4d00bb41d7fa62d5fe5` covered 1,133 Rust files. Counts below use the newer revision.

The declaration scan masks comments and strings and includes all written feature and platform branches. It counts functions and methods spelled `pub` or `pub(crate)`, assigning trait methods their trait's visibility. A match is the whole name or its first underscore-delimited word. The scan counts test support alongside production code. It excludes re-exports, implicit visibility in trait implementations and names produced by macro expansion. These are source counts. They cannot establish external reachability or count callers.

- On [Rust 1.97.1 (`[toolchain] channel`)](../rust-toolchain.toml), rustc warns by default for `non_snake_case`, `non_camel_case_types`, and `non_upper_case_globals`. The `nonstandard_style` group contains all three. [Rustc lint reference](https://doc.rust-lang.org/rustc/lints/listing/warn-by-default.html)
- `pedantic` is `warn` at priority `-1` in the workspace table. Ten members inherit it, four repeat it in local tables, and four standalone fuzz manifests repeat the workspace lint tables. [The fuzz lint check](../scripts/check-fsguard-sites.sh) compares the parsed tables. [`[workspace.lints.clippy] pedantic`](../Cargo.toml), [granary-artifact-distribution `[lints.clippy] pedantic`](../crates/granary-artifact-distribution/Cargo.toml), [granary-cli `[lints.clippy] pedantic`](../crates/granary-cli/Cargo.toml), [granary-client `[lints.clippy] pedantic`](../crates/granary-client/Cargo.toml), [granary-dir-stream `[lints.clippy] pedantic`](../crates/granary-dir-stream/Cargo.toml)
- Clippy 0.1.97 puts `similar_names`, `struct_field_names`, and `used_underscore_binding` in `pedantic`. The default `style` warnings include `enum_variant_names`, `upper_case_acronyms`, `wrong_self_convention`, `new_ret_no_self`, and `self_named_constructors`. [Clippy lint reference](https://rust-lang.github.io/rust-clippy/rust-1.97.0/index.html)
- `module_name_repetitions`, `renamed_function_params`, `min_ident_chars`, `mod_module_files`, and `self_named_module_files` are opt-in `restriction` lints. `negative_feature_names` and `redundant_feature_names` are opt-in `cargo` lints. The checked lint tables leave them at their default levels.
- The three Clippy configs have no naming-specific settings. Their `warn-on-all-wildcard-imports` setting affects the pedantic import lint. [clippy.toml `warn-on-all-wildcard-imports`](../clippy.toml), [granary-cli/clippy.toml `warn-on-all-wildcard-imports`](../crates/granary-cli/clippy.toml), [granary-client/clippy.toml `warn-on-all-wildcard-imports`](../crates/granary-client/clippy.toml)

## Suppressions

The source contains thirteen naming-related expectations, six for name similarity or field naming and seven for the underscore unused-binding convention. Two sites are in production and eleven are in tests. All thirteen are outer, unconditional, multiline `#[expect]` attributes. The listed lint names have no `#[allow]` attributes or suppressing Cargo overrides.

| Lint | Item at the checked revision |
| --- | --- |
| `clippy::similar_names` | [`read_clocks`](../crates/granary-bench/src/wallclock.rs) |
| `clippy::similar_names` | [`validate_rejects_nested_index_over_indexes_of_canonical_leaves`](../crates/granary-core/src/manifest/tree/tests.rs) |
| `clippy::similar_names` | [`validate_dir_tree_rejects_non_canonical_fill_130_127_split`](../crates/granary-core/tests/manifest_rejects.rs) |
| `clippy::similar_names` | [`request_id_does_not_affect_principal_resolution_or_refusal_counters`](../crates/granary-server/src/adapter/tests/controls.rs) |
| `clippy::struct_field_names` | [`Clock`](../crates/granary-bench/src/wallclock.rs) |
| `clippy::struct_field_names` | [`Amplification`](../crates/granary-server/src/authority/tests/measurements/occupancy.rs) |
| `clippy::used_underscore_binding` | [`duplicate_writer_lock`](../crates/granary-client/src/cache/tests.rs) |
| `clippy::used_underscore_binding` | [`an_open_copy_of_the_lock_descriptor_does_not_keep_the_verify_lock_after_verify`](../crates/granary-client/src/cache/tests.rs) |
| `clippy::used_underscore_binding` | [`live_driver_starts_only_from_the_production_binding`](../crates/granary-client/src/mount/tests/writable/commit_lane/view_install/binding.rs) |
| `clippy::used_underscore_binding` | [`paths`](../crates/granary-client/src/overlay_store/tests/coordination/engine/commits/budget.rs) |
| `clippy::used_underscore_binding` | [`retained`](../crates/granary-client/src/overlay_store/tests/coordination/engine/commits/refresh.rs) |
| `clippy::used_underscore_binding` | [`stored_landing_replay_uses_the_journal_even_without_completion_material`](../crates/granary-client/src/overlay_store/tests/coordination/engine/commits/refresh.rs) |
| `clippy::used_underscore_binding` | [`damage_commit_grain`](../crates/granary-client/src/overlay_store/tests/coordination/engine/incremental.rs) |

A raw text scan for lowercase type declarations hits `type sha256` in a Nix command inside a doc comment, not a Rust type. [`hash_path`](../crates/granary-bench/src/nix_closure/preflight.rs)

This inventory describes source text. Lints cover syntax and some conventions. Reviewers check verb meanings, property names and external spellings.

## Cross-crate evidence

The scan found 422 declarations across the 17 verb families. `xtask`, `granary-dir-stream` and the four standalone fuzz packages contributed no matches. The examples also draw on private helpers and callers to show where the contracts differ.

| Verb | `pub` | `pub(crate)` | Example at the checked revision |
| --- | ---: | ---: | --- |
| `read` | 24 | 18 | [`DecisionLog::read`](../crates/granary-core/src/decisionlog.rs) returns bytes. [`Cache::read_anchor`](../crates/granary-client/src/cache.rs) also parses the record. |
| `get` | 16 | 6 | [`Cache::get_root_bytes`](../crates/granary-client/src/cache.rs) retrieves by volume and sequence even though it opens a file. |
| `load` | 10 | 10 | [`corpus::load`](../crates/granary-bench/src/corpus.rs) walks a directory to populate a corpus. |
| `fetch` | 1 | 7 | [`Fetcher::fetch`](../crates/granary-client/src/fetcher.rs) collects requested grains, including cache hits. |
| `resolve` | 15 | 4 | [`resolve_head`](../crates/granary-client/src/resolve.rs) follows a volume's head. [`logging::resolve`](../crates/granary-cli/src/logging.rs) selects the effective logging configuration. |
| `lookup` | 4 | 2 | [`Snapshot::lookup`](../crates/granary-vfs/src/snapshot.rs) descends a directory index for an exact name. |
| `find` | 1 | 0 | [`find_entry`](../crates/granary-core/src/binmap.rs) searches sorted entries for a grain ID. The [shard index](../crates/granary-client/src/publish/shards.rs) calls it inside `lookup`. |
| `write` | 15 | 13 | [`OverlayStore::write`](../crates/granary-client/src/overlay_store.rs) writes bytes at an offset. |
| `put` | 12 | 6 | [`GranaryStore::put_bin`](../crates/granary-store/src/backend.rs) stores by digest only if absent. An existing key returns `Ok(false)`. |
| `create` | 4 | 5 | [`create_excl_at`](../crates/granary-server/src/protected_dir.rs) opens a new file exclusively. |
| `build` | 9 | 3 | [`build_plan`](../crates/granary-conformance/src/gendir.rs) assembles a plan from a seed. |
| `new` | 83 | 40 | [`GranaryStore::new`](../crates/granary-store/src/backend.rs) wraps an object store. |
| `remove` | 4 | 3 | [`remove_staging_name`](../crates/granary-client/src/cache/write.rs) attempts to unlink a staging name. |
| `delete` | 1 | 0 | [`delete_root`](../crates/granary-sim/src/fakes.rs) erases a simulated root record by removing a map entry. |
| `validate` | 19 | 8 | [`validate_set`](../crates/granary-artifact-distribution/src/nix_release/narinfo.rs) rejects distinct keys for one signer name. |
| `check` | 28 | 37 | [`check_pin_count`](../crates/granary-net/src/pin.rs) guards a bound before copying or decoding pins. |
| `verify` | 8 | 6 | [`verify_configuration`](../crates/granary-server/src/support/writer.rs) compares decoded readback with the expected configuration. |

### What callers can observe

- **Reading and loading.** [`RecoveryJournal::load_verified_root_state`](../crates/granary-client/src/recovery/journal.rs) retrieves root bytes by volume and sequence, checks them against the expected root ID and loads remote state. [`PublisherTrust::read_keys`](../crates/granary-client/src/publication_config.rs) constructs trusted keys from values already in memory.
- **Index queries and registration.** The [FUSE implementation](../crates/granary-fuse/src/filesystem.rs) calls both `Snapshot::lookup` and [`InodeTable::lookup`](../crates/granary-vfs/src/inode.rs). The latter registers a kernel lookup on success and allocates an inode on a miss. The kernel callback uses the protocol spelling `lookup`.
- **Time and units.** [`seam_deadline`](../crates/granary-client/src/http_store.rs) returns a relative `Duration` that `under_deadline` passes to `tokio::time::timeout`. The [control client](../crates/granary-cli/src/attach/control/client.rs) passes an absolute `accepted_deadline` to `timeout_at`. [`landed_replay_delay_ms`](../crates/granary-client/src/writable_store.rs) returns an optional delay in milliseconds. Its [caller](../crates/granary-client/src/writable_start.rs) performs the wait.
- **Properties and counts.** [`Cache::root`](../crates/granary-client/src/cache.rs) names a property. The `get_` matches cover keyed retrieval, [HTTP GET handlers](../crates/granary-server/src/handlers.rs) and [test access](../crates/granary-client/src/writable_store/shared.rs). None identified a production property to rename. [`Snapshot::dir_entries` and `dir_subdirs`](../crates/granary-vfs/src/snapshot.rs) return counts. The client's [`dir_entries`](../crates/granary-client/src/sync/objects.rs) enumerates entries.
- **Ownership.** [`VolumeName::as_str`](../crates/granary-core/src/root.rs) borrows, [`BootId::to_bytes`](../crates/granary-core/src/runmarker.rs) converts a `Copy` value and [`into_response_body`](../crates/granary-server/src/wire.rs) consumes the response. [`SharedWritableStore::clone_arc`](../crates/granary-client/src/writable_store/shared.rs) returns an owned handle by calling `Arc::clone`. The compatibility alias `as_arc` calls `clone_arc`.
- **Iteration.** [`PrimaryEntries`](../crates/granary-client/src/overlay_store/work.rs) offers `iter`, `iter_mut`, `IntoIterator` and projections such as `keys`. [`DirStream`](../crates/granary-dir-stream/src/lib.rs) implements `Iterator` directly.
- **Case and meaning.** [`SpkiPin`](../crates/granary-net/src/pin.rs) treats an acronym as a word. Checking visible declarations for `old`, `new`, `temp`, `tmp`, `fix`, versions and task or issue numbers found no task-based name that violated rule 18 and met the [rename criteria](#reviewing-existing-names). For example, [`load_for_new`](../crates/granary-client/src/publication_store/archive.rs) refers to a new publication and [`exclusive_temp_flags`](../crates/granary-server/src/protected_dir.rs) describes a temporary file.

## Reviewing existing names

Consider a rename when a public or cross-crate name misstates observable behavior. Exceptions require explicit owner approval. Check definitions, callers, imports, re-exports, tests, comments and documentation on the target revision. Wait for overlapping changes to land and repeat the check. Keep established spellings such as `get_root_bytes` and [`Snapshot::read_plan`](../crates/granary-vfs/src/read.rs).

Before scheduling a public migration, record who consumes the spelling. Check shipped CLI behavior, wire contracts, diagnostic schemas, documented configuration, the published crate API and known downstream callers. Preserve shipped commands and flags, wire and configuration names, observed messages, schema fields and protocol callbacks. Exclude stable external names even if an alias is possible. Hold unresolved cases. For example, the [publication configuration guide](client-publication-configuration.md) names `PublisherTrust::read_keys`.
