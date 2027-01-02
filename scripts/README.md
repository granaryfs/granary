<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# `scripts/`

The gate scripts CI runs, and the local lanes a developer can run by hand.

**Determine callers from executable invocations, not filename mentions.**
A filename in a COMMENT is not an invocation; read the call sites.

## The gates

**[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) is the list that runs**, and every gate in it is
a script here, so any of them can be run by hand.

On a pull request, quick CI runs `candidate-identity`,
`lint`, `gates`, and `ci-green`. Merge groups, pushes to `main`, scheduled runs,
and manual runs enable all CI jobs. See [the contributor guide](../CONTRIBUTING.md#open-a-pull-request)
for local checks and manual full runs.

| gate | what it refuses |
|---|---|
| [`check-core-purity.sh`](check-core-purity.sh) | I/O, tokio, clocks or proc-macros reaching `granary-core` |
| [`check-file-dispositions.sh`](check-file-dispositions.sh) | a `crates/*/src` file over 3,000 lines with no `// @file-disposition:` directive; and, at EVERY size, an `// @file-disposition-lines: <N>` assertion that no longer matches the file |
| [`check-fsguard-sites.sh`](check-fsguard-sites.sh) | an unaudited filesystem-lint licence or a standalone fuzz lint table that differs from the workspace table |
| [`check-unsafe-sites.sh`](check-unsafe-sites.sh) | a source `#[expect(unsafe_code)]` count that differs from the licensed count or an unlicensed crate setting `unsafe_code` |
| [`check-licence-boundary.sh`](check-licence-boundary.sh) | AGPL server logic reaching an Apache crate |
| [`check-licence-resolved.py`](check-licence-resolved.py) | the same boundary, over what `cargo metadata` resolved and what rustc's own dep-info compiled — the spellings a text scan cannot reach |
| [`check-vfs-purity.sh`](check-vfs-purity.sh), [`check-vfs-deps.sh`](check-vfs-deps.sh), [`check-vfs-root-shape.sh`](check-vfs-root-shape.sh) | `granary-vfs`'s source and dependency axes, and the root shape of `granary-vfs`, `granary-fuse`, and `granary-dir-stream` |
| [`check-protocol-constants.py`](check-protocol-constants.py) | wire spellings, resource assignments and limits that differ from the reviewed compatibility rows |
| [`check-server-log-path.sh`](check-server-log-path.sh) | a runtime-worker log bypassing `tracing`, a standard-stream handle outside the allow list, or missing production request-span/`served` instrumentation |
| [`check-mount-write-path.sh`](check-mount-write-path.sh) | a bare mount standard-stream write (no terminal exceptions); only the bounded direct writer and main's sink construction may obtain stderr; missing sources, anchors, panic-hook installation or scan boundaries also refuse |
| [`check-inventory-fresh.sh`](check-inventory-fresh.sh) | a [`supply-chain/`](../supply-chain/) inventory stale against the locks |
| [`check-citations.py`](check-citations.py) | a `path:N` citation that points past the end of its target file. Run `python3 -I scripts/check-citations.py --output` from the repository root, as CI does. |
| [`check-fuse-sync-wire.py`](check-fuse-sync-wire.py) `--self-test`, [`test-authority-lifecycle-strace.py`](test-authority-lifecycle-strace.py) | a change to either syscall-trace checker (the FUSE sync wire witness, the authority venue's lifecycle check) that breaks its paired valid and malformed controls |
| [`check-fail-open.py`](check-fail-open.py) | a gate that silently stops checking — the fail-open shape lint |

[`check-fail-open.py`](check-fail-open.py) is the one row `ci.yml` does not run; run it by hand.

[`check-unsafe-sites.sh`](check-unsafe-sites.sh) is a text-based guard against
honest mistakes. It refuses `allow(unsafe_code)`, symlinked scan roots,
directories and `.rs` files, `#[path]` inside a Rust scope or without a plain
or raw string literal, and explicit source paths that resolve outside the
package or the scanned files. Known deliberate-evasion limits include
shadowing built-in macro names such as `stringify!` and symlink aliasing
through non-`.rs` Cargo target paths. Compiler-enforced `unsafe_code` site
licensing is a follow-up.

Scanners the gates call rather than run themselves: [`fsguard-scan.py`](fsguard-scan.py),
[`vfs-purity-scan.py`](vfs-purity-scan.py), [`vfs-root-shape-scan.py`](vfs-root-shape-scan.py), [`dep-inventory.sh`](dep-inventory.sh).

`check-local.sh` runs the fuzz lint-table check through
`check-fsguard-sites.sh --check-fuzz-lints` before running the Rust checks.

## The live local lanes

Run by hand; some also run in CI. **NOT all of them have a self-test**, and the split
matters: [`linux-container.sh`](linux-container.sh) and [`ci-mounts.sh`](ci-mounts.sh)
each carry one, [`blocked-stderr.sh`](blocked-stderr.sh)'s `--self-test-witnesses` checks its own witness list, and [`stack.sh`](stack.sh)'s is the separate
[`stack-self-check.sh`](stack-self-check.sh). [`conformance.sh`](conformance.sh) and
[`demo.sh`](demo.sh) do NOT — they are driven end to end by
[`linux-container.sh --self-test`](linux-container.sh) instead, a different instrument.
[`unit-check.sh`](unit-check.sh) has no self-test either, and that instrument deliberately
does not drive `cmd_unit`; the unit check runs only through `linux-container.sh unit`.
[`demo-self-check.sh`](demo-self-check.sh) is [`demo.sh`](demo.sh)'s checker and a separate file, not a flag.

- **[`linux-container.sh`](linux-container.sh)** — the Linux repro harness. `test` runs two lanes
  (container-root for `granary-fuse`, container-nonroot for `granary-client`'s
  clippy and doc). The only local venue that compiles the Linux-gated daemon body.
  It is also the DISPATCHER for the four lanes that follow: they are the bodies of
  its `conform`, `mount`, `demo` and `unit` subcommands, its usage line advertises
  them, and it asserts their stdout markers by name.
- **[`conformance.sh`](conformance.sh)** — the conformance body behind
  [`linux-container.sh conform`](linux-container.sh); prints `CONFORM: identical, <n> rows`.
- **[`blocked-stderr.sh`](blocked-stderr.sh)** — the real-kernel stderr battery behind
  [`linux-container.sh mount`](linux-container.sh) and CI's `fuse` job. Its `--check-log` mode requires
  every named witness; `--self-test-witnesses` rejects deletions and duplicates.
  [`blocked-stderr-controls.sh`](blocked-stderr-controls.sh) builds the optional single-site mutants in scratch
  source copies using `blocked-stderr-controls/*.patch`. Its `--self-test` checks the staged copy without
  building; [`test-blocked-stderr-controls.py`](test-blocked-stderr-controls.py) runs it in CI's Linux test job.
- **[`demo.sh`](demo.sh)** (+ **[`demo-self-check.sh`](demo-self-check.sh)**) — the demo body and its own
  self-check, behind [`linux-container.sh demo`](linux-container.sh).
- **[`unit-check.sh`](unit-check.sh)** — the systemd unit check, run under sudo on a real
  systemd host by [`linux-container.sh unit`](linux-container.sh). Each case prints
  `UNIT: <case> PASS`.
- **[`boot-check.sh`](boot-check.sh)** — the check of `gran-boot@.service`, run by CI's `fuse` job and by
  hand as root on a systemd machine that you can throw away. It installs a package, follows the steps of
  the guide with real mounts, and removes what it made. After a run that was killed, `boot-check.sh clean-up`
  does that. It has no self-test. It shares its list of forbidden
  settings, [`unit-lint.sh`](unit-lint.sh), with [`unit-check.sh`](unit-check.sh).
- **[`stack.sh`](stack.sh)** (+ [`stack-self-check.sh`](stack-self-check.sh)) — the local object store, pinned-TLS
  server and publication stack.
- **[`minio-harness.sh`](minio-harness.sh)** — MinIO for the conditional-write lane.
- **[`shield-benchmark.py`](shield-benchmark.py)** — the [benchmark of the origin shield](../docs/origin-shield-benchmark.md),
  with [`fleet-loadgen.py`](fleet-loadgen.py) as its clients. CI runs only its [tests](test-shield-benchmark.py),
  which also check the committed result again.
- **[`measure-version-pickup.py`](measure-version-pickup.py)** — measures what a mount asks for the newest
  version, and how long a new one takes to reach a reader. The [plan for moving mounts](../docs/moving-mounts-plan.md)
  has the results. Needs root on Linux. CI does not run it or its [tests](test-version-pickup.py).
  [`probes/fuse-version-switch.py`](probes/fuse-version-switch.py) shows what the kernel does when files change
  under a mount.
- **[`ci-mounts.sh`](ci-mounts.sh)** — lists, checks or reaps the CI FUSE lane's mounts.
- **[`client-archive-mount.py`](client-archive-mount.py)** — checks the native static
  client archive with a local server and real Linux FUSE as an ordinary user.
  The [client archive mount workflow](../.github/workflows/client-archive-mount.yml)
  builds the archive twice and checks cold reads, cached reads after the server
  stops, and idle and busy unmounts on an arm64 runner.
- **[`authority-venue.sh`](authority-venue.sh)** (+ **[`authority-venue-strace.py`](authority-venue-strace.py)**, its
  syscall-trace checker) — the authority log adapter's Linux venue: ext4 on a loop device
  behind a device-mapper table in the podman VM, the adapter's tests on it, a traced
  workload, a sync the device fails, the SIGKILL crash harness, and a power-loss attempt
  (a `flakey` table that drops writes, with a canary). Each lane prints `VENUE <lane>: OK`.
  The checker's lifecycle mode has paired controls, [`test-authority-lifecycle-strace.py`](test-authority-lifecycle-strace.py),
  which the gates job runs; the power-loss lane's controls are recorded with its runs.

[`conformance.sh`](conformance.sh), [`demo.sh`](demo.sh), [`demo-self-check.sh`](demo-self-check.sh) and [`unit-check.sh`](unit-check.sh) are live
local lanes: [`linux-container.sh`](linux-container.sh) invokes them even though no gate or CI job
does. Absence from gates and CI therefore does not make them closed harnesses.
[`linux-container.sh`](linux-container.sh) is itself not CI-invoked; its [`.github/`](../.github/) reference is
a comment, which does not count as an invocation.

## An advisory report

[`check-consistency.py`](check-consistency.py) (#204) compares a change with its base and lists evidence
for a review against rules 18–22 of the [coding standards](../docs/coding-standards.md).
Run `python3 -I scripts/check-consistency.py` from the root to see the full
report for staged, unstaged and new files. It snapshots the working copy in
Git objects using a temporary index. The default base is the merge base of
`origin/main` and the requested head (or `HEAD`). Run
`python3 -I scripts/check-consistency.py --base HEAD^ --head HEAD` to review the
last commit. `./scripts/check-local.sh` also prints the report after Cargo
returns and preserves Cargo’s exit status.

On a pull request, the `gates` job publishes advice after a successful checkout
and workspace permission check. It verifies the checked-out merge and its PR head
parent, then compares the first parent with that merge. The checker comes
from the first parent. Older checkers also read `ci-changes.py` from that parent.
The publishing step comes from the proposed
workflow, so a pull request can change how the advice is published. The log
and summary show the selected commits, the elapsed time, and whether the
report completed. If an older first-parent checker lacks summary support,
the publishing step reports that the option is unavailable. If the job
summary cannot be written, the report is still available in the log.

The summary puts findings and changed-path coverage gaps before the reviewer
checklist and folded item inventory. It counts parser gaps in unchanged files.
The full local report also lists those paths at the end. The `--summary` form
limits the checker output to 128 KiB and prioritises review evidence over the
inventory. If any rows are omitted, it points to the local report. From a clean
checkout of the pull request branch, the local command uses the checkout's
checker to compare the branch with its merge base with `origin/main`.
Copy, caller and reference matches are heuristic. A clean result can miss small
copies and indirect calls. Caller counts are name matches and can include
unrelated uses.
See `--help` for limits by rule.

Once the checker has started, its exit status is 0 for a complete report
without findings, 1 for findings or changed paths without parser coverage, and
2 if the report could not finish.
The checker self-tests run as a separate required CI step. Run the
[tests](test-check-consistency.py) with `python3 -I scripts/test-check-consistency.py`.

## Libraries, not scripts

[`vfs-scratch-fixture.sh`](vfs-scratch-fixture.sh) is **sourced**, not run: [`check-vfs-deps.sh`](check-vfs-deps.sh) and
[`check-vfs-purity.sh`](check-vfs-purity.sh) both pull it in for the scratch fixture. It would break
if invoked directly. [`gran-version.sh`](gran-version.sh) is sourced by [`stack.sh`](stack.sh) and
[`linux-container.sh`](linux-container.sh), which use it to check the output of `gran --version`.

## Data a script reads

[`linux-container.Containerfile`](linux-container.Containerfile).

## Environment variables: the prefix names who sets it

| prefix | who sets it |
|---|---|
| `GRAN_*` | an operator, in `/etc/granary/mounts/<volume>.env`. The shipped `gran-mount@.service` uses these for mount configuration |
| `GRANARY_<domain>_*` | a person, in a shell or in the service environment file where documented. Read with a default |
| `GRANARY_SELFTEST_*` | a self-test, to make something fail, lie, race or drop a grant so a refusal can be proven |
| `LANE_*` | nothing. The host half of `linux-container.sh` passes these to its own container half with `-e`; a host shell cannot reach them, which is why they are **not** in the `GRANARY_` namespace |

`GRANARY_NO_MANIFEST_PREFETCH=1` (#246) is a temporary supported setting in the
service environment file. It opts a read-only mount out of manifest prefetch on
restart. See [the mount guide](../docs/operating-a-mount.md#the-systemd-unit).

A name that is not read from the environment takes an ordinary descriptive
name and no prefix at all.
