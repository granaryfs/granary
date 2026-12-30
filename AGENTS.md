<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Working on GranaryFS

GranaryFS is a distributed filesystem that delivers software trees to many machines. Publishers create signed volume versions atomically, and clients fetch and cache file data on demand.

Use GranaryFS as the product name in prose. Keep crate, binary, repository and package names and code identifiers as written.

The repository rules apply to every agent and to the people directing them. Write rules in terms of roles such as implementer, reviewer, cross-checker, and maintainer.

## Start here

- [README.md](README.md) describes the project and maps the crates.
- [CONTRIBUTING.md](CONTRIBUTING.md) explains local checks, change classes, trailers, the DCO, review, and landing through the merge queue.
- [SECURITY.md](SECURITY.md) explains how to report vulnerabilities privately.
- [docs/coding-standards.md](docs/coding-standards.md) lists the coding rules. Read all of them before editing code.
- [docs/README.md](docs/README.md) points to development setup, operations, and other project guides.
- [scripts/README.md](scripts/README.md) maps CI gates and local test harnesses.
- [.github/pull_request_template.md](.github/pull_request_template.md) shows what to include in a pull request.
- [rust-toolchain.toml](rust-toolchain.toml) pins the Rust version and lists the required components.
- [xtask/src/main.rs](xtask/src/main.rs) defines the local and full checks.
- [scripts/check-local.sh](scripts/check-local.sh) runs the local check from the repository root: formatting, Clippy across the workspace, and the `granary-core` and `granary-vfs` tests.
- [docs/dependency-policy.md](docs/dependency-policy.md) explains how to evaluate dependency changes.
- [deny.toml](deny.toml) configures the dependency licence, advisory, build script, and source checks.
- [LICENSING.md](LICENSING.md) explains the licence split; each source file's SPDX identifier is authoritative. New source files start with the `SPDX-FileCopyrightText` and `SPDX-License-Identifier` lines used in existing files, and [REUSE.toml](REUSE.toml) lists data files and test fixtures that cannot carry a header.

## Commands

Run these from the repository root. See [development setup](docs/dev-environment.md) for prerequisites and Linux mount testing.

- Build the client and server with `cargo build --locked -p granary-cli -p granary-server`.
- Run the local check before pushing with `./scripts/check-local.sh`. It runs tests only for `granary-core` and `granary-vfs`, so also run focused tests for each crate you changed.
- Run the full check, which adds the workspace tests and doctests to the same formatting and Clippy checks, with `cargo run --quiet --locked --package xtask -- check-full`. See [scripts/README.md](scripts/README.md) for the CI gates and manual checks.
- For focused tests, select a crate and a test name, as in `cargo nextest run --profile ci --locked --no-tests fail -p granary-core empty_shard_id_is_pinned`.
- Format just the Rust files you touched with `rustfmt --edition 2024 --config skip_children=true path/to/file.rs`, substituting their paths.

## Before you write a helper

Implementers follow [rules 20–22](docs/coding-standards.md#rule-20): reuse existing code, name new items for their contract and choose the function whose contract fits. Search before adding a function, type, trait or test helper. Search even for inline code in a function or test that builds a struct, maps an enum to names, or parses or formats a value. Those few lines are a helper too.

- Search by the types the code takes or returns, not only by the name you would choose. Find
  candidate signatures with `rg -n -U '\bfn\s+\w+[^{;]*\bRequestHead\b' crates/ xtask/`. For a
  common type, add the result, as in
  `rg -n -U '\bfn\s+\w+[^{;]*\bRecord\b[^{;]*->[^{;]*\bstr\b' crates/ xtask/`. Methods may say only
  `self` or `Self`, so also read the type's `impl` blocks, found with
  `rg -n '\bimpl\b.*\bRecord\b' crates/ xtask/`. Check aliases, and check each match's `use` lines,
  because two types can share a name.
- Use `rg` to search `crates/` and `xtask/`, including tests. Start with an exact phrase
  that describes the operation, as in `rg -n -F 'regular file' crates/ xtask/`.
  Try verb and object terms and split identifiers. Search for a function or method definition
  by name with `rg -n '\bfn\s+open_regular_read\b' crates/ xtask/`. Read every result.
  Browse a crate's public API with `cargo doc --locked --no-deps -p granary-client`,
  substituting the package. Read the generated documentation, or add `--open` where a browser
  is available.
- For each relevant trait, list all its implementations. Search for forms such as
  `rg -n '\bimpl\b.*\bDisplay\b.*\bfor\b' crates/ xtask/` and
  `rg -n '\bimpl\b.*\bDefault\b.*\bfor\b' crates/ xtask/`. Search for the trait name to catch
  multiline forms and follow any aliases. Use rust-analyzer's Go to Implementations where available.
  Before consolidating helpers or changing a contract, list all callers. Search for the item
  with `rg -n -w 'open_regular_read' crates/ xtask/` and follow imports and re-exports.
  Use rust-analyzer's Find All References where available and check the results against text
  matches, including tests and other crates. Substitute the relevant names in the examples.
  Read every result and record the queries in the change report.
- Read the candidate's definition and doc comment in a bounded line range. Check its contract,
  visibility, licence and whether it is available to the destination.
- Record any failed or incomplete search in the change report. Say which tool or scope was
  missing and what the fallback covered. Recover missing coverage before claiming no match.
- Call an existing helper when its contract fits and its licence and availability permit reuse.
  Widen visibility only as far as the new caller needs. Reuse test-only helpers in tests that can
  access them. Keep test-only helpers out of production code.
- Follow the [licence split](LICENSING.md). Apache-2.0 crates may call Apache-2.0 shared code.
  AGPL-3.0-or-later code may call or incorporate Apache-2.0 code. When you copy Apache-2.0 code
  into `granary-server`, keep its copyright notices and put the Apache-2.0 attribution in a plain
  comment. The file keeps `SPDX-License-Identifier: AGPL-3.0-or-later` as its only licence
  identifier; add no `REUSE.toml` override. Apache-2.0 crates must never call
  `granary-server` or copy code from it. Quarantine cross-licence duplicates and
  report their git provenance to the owner. Keep them out of reuse and consolidation until
  provenance is established and every contributor to the affected implementation has consented.
  When provenance shows AGPL origin without that consent, remove or independently rewrite the
  Apache-2.0 copy in a dedicated change.
  The [DCO](CONTRIBUTING.md#which-licence-your-contribution-lands-under) grants no relicensing
  right.
- Name each intentional copy and its reason in the change report under rule 20.

### Known places to look first

| Need | Existing helper |
| --- | --- |
| Refuse userinfo in an endpoint authority | `granary_net::endpoint::check_endpoint_userinfo` |
| Open a guarded regular file in `granary-client` | `crate::fsguard::open_regular_read` or `crate::fsguard::open_sole_regular_read` when the contract requires a single link |
| Check a name relative to an open directory for a symlink in `granary-client` | `crate::fsguard::at::is_symlink` |
| Verify and publish staged bytes without replacing the destination in `granary-client` | `crate::fsguard::publish_regular` |
| Select Linux mountinfo rows for a decoded target path with strict parsing | `granary_fuse::mountinfo_rows_at` |

## Before you finish a change

Add a test for each behaviour change and show that it fails against the old behaviour and passes with the change. Run the local check and report any checks you could not run.

Check your diff against [rules 18–22](docs/coding-standards.md#rule-18). Put code with the invariant it maintains. Look for partial copies that skip a required step and follow the [helper reuse rules](#before-you-write-a-helper). For each new public or crate-visible name, show the closest existing names and explain any difference in the change report, as rule 21 asks. Check that each function you call or write meets rule 22. If the change adds or alters a command, option, setting or message for users, check it against [rule 23](docs/coding-standards.md#rule-23) and show what a user types and sees. Check comments against current behaviour and follow the surrounding code's conventions.

Use the advisory consistency report in the `gates` job summary or run `python3 -I scripts/check-consistency.py` from the repository root. Record the searches you ran, what they could not see and how you covered those gaps. Explain why the nearest existing helper and name did or did not fit. See [the report's scope](scripts/README.md#an-advisory-report).

## Commits and pull requests

Use [CONTRIBUTING.md](CONTRIBUTING.md) to choose the change class and fill in the `Class:`, `Assisted-by:`, and applicable `AI-Reviewed-by:` trailers. An agent never adds a `Signed-off-by:` line or signs on someone's behalf. The DCO sign-off is the human contributor's own certification.

Never push to `main` or bypass review. Follow the [pull request template](.github/pull_request_template.md) and leave queueing the pull request to the maintainer.

## Security

Report suspected vulnerabilities privately through [SECURITY.md](SECURITY.md). Do not open public issues for them. Keep secrets out of commits, logs, and prompts.
