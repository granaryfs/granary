<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Working on GranaryFS

GranaryFS is a distributed filesystem that delivers software trees to many machines. Publishers create signed volume versions atomically, and clients fetch and cache file data on demand.

Use GranaryFS as the product name in prose. Keep crate, binary, repository and package names and code identifiers as written.

The repository rules apply to every agent and to the people directing them. Write rules in terms of roles such as implementer, reviewer, cross-checker, and maintainer.

## Start here

- [README.md](README.md) describes the project and maps the crates.
- [CONTRIBUTING.md](CONTRIBUTING.md) explains local checks, change classes, trailers, the DCO, review, and checked squash.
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

## Before you finish a change

Add a test for each behaviour change and show that it fails against the old behaviour and passes with the change. Run the local check and report any checks you could not run.

Check your diff against [rules 18–20](docs/coding-standards.md#must). Put code with the invariant it maintains. Call existing helpers and look for partial copies that skip a required step. Check comments against current behaviour and follow the surrounding code's conventions.

The CI-enforced consistency pass is being built in [issue #204](https://github.com/granaryfs/granary/issues/204). This file will point to its steps when it lands.

## Commits and pull requests

Use [CONTRIBUTING.md](CONTRIBUTING.md) to choose the change class and fill in the `Class:`, `Assisted-by:`, and applicable `AI-Reviewed-by:` trailers. An agent never adds a `Signed-off-by:` line or signs on someone's behalf. The DCO sign-off is the human contributor's own certification.

Never push to `main` or bypass review. Follow the [pull request template](.github/pull_request_template.md) and leave the checked squash to the maintainer.

## Security

Report suspected vulnerabilities privately through [SECURITY.md](SECURITY.md). Do not open public issues for them. Keep secrets out of commits, logs, and prompts.
