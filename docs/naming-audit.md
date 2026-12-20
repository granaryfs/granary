<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GranaryFS naming audit

This baseline covers revision `e1553998`. Keep shipped identifiers, flags, lints, and wire and external spellings. The glossary is provisional.

## Scope and lint coverage

The static scan read 1,132 tracked Rust files, 19 Cargo manifests, and three Clippy configs. Rust files include tests, examples, benches, and fuzz targets. The scan excluded comments and string literals. It checked outer, inner, multiline, and `cfg_attr` lint attributes, along with named and group lint levels in Cargo tables. It left target and feature predicates unevaluated.

- On [Rust 1.97.1 (`[toolchain] channel`)](../rust-toolchain.toml), rustc warns by default for `non_snake_case`, `non_camel_case_types`, and `non_upper_case_globals`. The `nonstandard_style` group contains all three. [Rustc lint reference](https://doc.rust-lang.org/rustc/lints/listing/warn-by-default.html)
- `pedantic` is `warn` at priority `-1` in the workspace table. Ten members inherit it, four repeat it in local tables, and four standalone fuzz manifests have no lint tables (a coverage gap). [`[workspace.lints.clippy] pedantic`](../Cargo.toml), [granary-artifact-distribution `[lints.clippy] pedantic`](../crates/granary-artifact-distribution/Cargo.toml), [granary-cli `[lints.clippy] pedantic`](../crates/granary-cli/Cargo.toml), [granary-client `[lints.clippy] pedantic`](../crates/granary-client/Cargo.toml), [granary-dir-stream `[lints.clippy] pedantic`](../crates/granary-dir-stream/Cargo.toml)
- Clippy 0.1.97 puts `similar_names`, `struct_field_names`, and `used_underscore_binding` in `pedantic`. The default `style` warnings include `enum_variant_names`, `upper_case_acronyms`, `wrong_self_convention`, `new_ret_no_self`, and `self_named_constructors`. [Clippy lint reference](https://rust-lang.github.io/rust-clippy/rust-1.97.0/index.html)
- `module_name_repetitions`, `renamed_function_params`, `min_ident_chars`, `mod_module_files`, and `self_named_module_files` are opt-in `restriction` lints. `negative_feature_names` and `redundant_feature_names` are opt-in `cargo` lints. The checked lint tables leave them at their default levels.
- The three Clippy configs have no naming-specific settings. Their `warn-on-all-wildcard-imports` setting affects the pedantic import lint. [clippy.toml `warn-on-all-wildcard-imports`](../clippy.toml), [granary-cli/clippy.toml `warn-on-all-wildcard-imports`](../crates/granary-cli/clippy.toml), [granary-client/clippy.toml `warn-on-all-wildcard-imports`](../crates/granary-client/clippy.toml)

## Suppressions

The scan found thirteen naming-related expectations: six for name similarity or field naming and seven for the underscore unused-binding convention. Two sites are in production and eleven are in tests. All thirteen are outer, unconditional, multiline `#[expect]` attributes. It found zero naming `#[allow]` attributes, inner or conditional suppressions, rustc name-case suppressions, or suppressing Cargo lint-table overrides.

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

This scan did not compile any target or feature combination. Generated code, macro expansion, doctests, dependencies, and local lint flags are outside its coverage. The lints do not establish verb meanings, enforce C-GETTER, or cover external spellings.

## Provisional glossary

| Verb | Working meaning and sampled item |
| --- | --- |
| `read` | Pull bytes from a source or stream. [`read_bytes`](../crates/granary-fuse/src/filesystem.rs) reads a range from an inode. |
| `get` | Access a value by key. [`get_root_bytes`](../crates/granary-client/src/cache.rs) uses a volume and sequence. |
| `load` | Materialize domain state. [`load`](../crates/granary-bench/src/corpus.rs) walks a directory to populate a corpus. |
| `fetch` | Retrieve requested data. [`fetch`](../crates/granary-client/src/fetcher.rs) collects results for a batch of wants. |
| `resolve` | Follow an indirection. [`resolve_own_entry`](../crates/granary-fuse/src/filesystem.rs) maps an inode to its snapshot entry. |
| `lookup` | Query an index. [`lookup`](../crates/granary-client/src/publish/shards.rs) queries a loaded shard for an entry. |
| `find` | Search for a match. [`find_cell`](../crates/granary-bench/src/cost.rs) scans the cells in a grid. |
| `write` | Output bytes. [`write`](../crates/granary-client/src/overlay_store.rs) writes bytes at an overlay offset. |
| `put` | Insert a value by key. [`put_root_bytes`](../crates/granary-client/src/cache.rs) caches root bytes for a volume and sequence. |
| `create` | Create a resource. [`create_excl_at`](../crates/granary-server/src/protected_dir.rs) opens a new file exclusively. |
| `build` | Assemble a value from parts. [`build_dir`](../crates/granary-core/src/manifest/tree.rs) builds a tree from directory entries. |
| `new` | Construct a value. [`GranaryStore::new`](../crates/granary-store/src/backend.rs) wraps an object store. |
| `remove` | Unlink a name or take an item out of a collection. [`remove_staging_name`](../crates/granary-client/src/cache/write.rs) unlinks a staging file. |
| `delete` | Erase a stored record. [`delete_root`](../crates/granary-sim/src/fakes.rs) erases a root from the simulated store. |
| `validate` | Test an input invariant. [`validate_label_length`](../crates/granary-core/src/debug_grant.rs) enforces a label length bound. |
| `check` | Test a precondition. [`check_pin_count`](../crates/granary-net/src/pin.rs) enforces a cap before copying or decoding pins. |
| `verify` | Compare a result with evidence or an expectation. [`verify_configuration`](../crates/granary-server/src/support/writer.rs) compares decoded configuration with the expected value. |

C-GETTER uses a plain name for a simple accessor, as in [`Cache::root`](../crates/granary-client/src/cache.rs). C-CONV uses `as_` for free borrowed views, `to_` for expensive borrowed conversions, borrowed-to-owned conversions or owned conversions of `Copy` values, and `into_` for consuming conversions of non-`Copy` values. The samples are [`VolumeName::as_str`](../crates/granary-core/src/root.rs), [`BootId::to_bytes`](../crates/granary-core/src/runmarker.rs), and [`into_response_body`](../crates/granary-server/src/wire.rs). [Rust API Guidelines for naming](https://rust-lang.github.io/api-guidelines/naming.html)

[PR #270](https://github.com/granaryfs/granary/pull/270) proposes short stable diagnostic names such as `client.mount.lazy_detach`, `client.mount.startup_counters`, and `client.mount.read_counters`. These examples come from its [schema at `69b88d7c`](https://github.com/granaryfs/granary/blob/69b88d7c6429a0e013ff0476539bc35eb51d6816/crates/granary-client/src/observe/boundary/diagnostics/schemas.rs#L989). Audit its files after it lands.

Phase 3 checks these hypotheses across crates, visibility levels, and platform and feature combinations. The adopted threshold limits renames to public or cross-crate names that misstate behavior, including misleading task or time names, in files free of open PR overlap.
