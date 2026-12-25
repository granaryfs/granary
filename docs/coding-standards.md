# Coding standards

**Rule numbers are append-only and are never renumbered.** They are cited from
source — `#![expect(clippy::expect_used, reason = "test code (standards rule
3)")]` and similar — so a renumbering silently re-points every citation at a
different rule. New rules take the next free number wherever they belong by
strength, which is why the MUST list is not contiguous. Same reason CWE, RFC
and ADR identifiers are append-only.

## MUST

1. Workspace-root `[workspace.lints]`; every crate sets
   `lints.workspace = true` except the crates whose own full copy of the
   table must set `unsafe_code = "deny"` (MUST-2). Lint suppressions use
   `#[expect(lint, reason = "…")]`, never bare `#[allow]` — `expect` warns
   when the suppression goes stale. Enforced by the compiler where a crate
   denies `clippy::allow_attributes` (`granary-artifact-distribution`, `granary-client`, `granary-cli` and
   `granary-dir-stream` do);
   the other crates rely on review until the workspace table carries it.
   The four standalone fuzz workspaces declare their own `[lints]` tables.
   `scripts/check-fsguard-sites.sh` requires those parsed tables to match
   the root `[workspace.lints]` table.
2. `unsafe_code = "forbid"` in every crate except explicitly named
   FFI-bearing crates (`granary-fuse`), which will run at `deny` once FFI
   lands with:
   `unsafe_op_in_unsafe_fn` deny, `clippy::undocumented_unsafe_blocks`
   deny, and a `// SAFETY:` comment on every block naming the invariant
   it upholds. `granary-client`'s own in-crate copy of the workspace lint
   table denies `unsafe_op_in_unsafe_fn` and sets
   `unsafe_code = "deny"`, scoped to exactly fifteen named
   `#[expect(unsafe_code, reason = "…")]` sites (the client cache's
   `statfs`/`statvfs` free-space seam and its macOS plain-`fsync` call,
   the macOS extended-ACL probe, Linux/macOS native no-replace
   archive renames, the transfer of a rewound directory descriptor to
   `granary-dir-stream`, the unmerged scan's directory stream, the two
   unsafe listing functions, and their five call sites that uphold
   the shared-description safety contract).
   The raw directory reader is in
   `granary-dir-stream`, whose own in-crate copy of the workspace lint
   table sets `unsafe_code = "deny"` and denies
   `clippy::allow_attributes` the same way. Its seven sites cover the raw
   `dirent` reader, five test functions and helpers for descriptor
   transfer and ownership, and an independent libc listing that supplies
   raw `d_type` bytes for comparison.
   The optional Nix release publisher in `granary-artifact-distribution`
   licenses one site for its POSIX signal dispositions.
   The [text-based unsafe-site gate](../scripts/README.md#the-gates) checks
   this inventory for honest mistakes.
   A scheduled nightly-toolchain CI lane will run
   `cargo miri nextest run` scoped to every crate whose own lint table
   sets `unsafe_code = "deny"` instead of the workspace `forbid` — the
   `scripts/check-unsafe-sites.sh` table is the lane's crate set, and it
   holds granary-artifact-distribution, granary-client, granary-dir-stream
   and granary-cli today; a
   crate joins the table the day its first `unsafe` lands. Implementing a filesystem
   does not itself require `unsafe`: a full read-only
   `fuser::Filesystem` implementation was compiled successfully
   under `#![forbid(unsafe_code)]` — `fuser`'s API is safe and a dependency's
   `unsafe` is not governed by our lint — so granary-fuse keeps `forbid`,
   stays out of the lane, and needs no widening of
   `scripts/check-unsafe-sites.sh`. `gran umount` reaches `umount2(2)`
   through the safe
   `nix::mount::umount2` wrapper. Local control peer credentials use tokio's
   safe Unix-stream adapter, with no new unsafe exemption. The miri lane
   remains scheduled and scoped to crates with their own unsafe code; it
   covers Rust code and cannot inspect dependency-internal FFI.
3. **No `unwrap`/`expect`/`panic!`/slice-indexing in code reachable from
   untrusted input.** `clippy::unwrap_used`, `clippy::expect_used`,
   `clippy::indexing_slicing` denied in library code (allowed in tests).
   Every parser/decoder has a fuzz target; a reachable panic is a bug.
4. `overflow-checks = true` in the release profile (cargo's default is
   off), and checked or saturating arithmetic on every offset or length
   derived from untrusted input. A filesystem doing offset math on untrusted
   input does not get to wrap. `clippy::arithmetic_side_effects` is **not**
   enabled anywhere today, so this rule is enforced by review and tests, not
   by the compiler.
5. Errors: `granary-core` hand-rolls error enums with manual `Display`
   (no proc-macro deps in core — dependency policy); other library crates
   may use thiserror; `anyhow` only in binaries. All public error types
   are `Error + Send + Sync + 'static`; Display messages are lowercase,
   concise, no trailing period (API Guidelines C-GOOD-ERR).
6. CI denies warnings via `CARGO_BUILD_WARNINGS=deny` on the clippy/build
   lanes (`build.warnings`, stable since Rust 1.97 — verified to cover
   clippy warnings and, unlike `RUSTFLAGS="-D warnings"`, it does not
   invalidate the build cache). Not in checked-in `.cargo/config.toml`
   (hostile to local mid-refactor builds); source never contains
   `#![deny(warnings)]` (the documented anti-pattern — it breaks builds
   on future rustc).
7. Async: any `async fn` usable in `select!` documents
   `# Cancellation safety`. Never `read_exact`/`write_all`/`Mutex::lock`/
   `Semaphore::acquire` in a `select!` arm (tokio documents these as not
   cancel-safe). No blocking syscalls or sustained CPU work in async
   context — `spawn_blocking` for short work, a dedicated thread for
   long-lived work. Cleanup is an explicit `async fn shutdown()`; `Drop`
   never needs to await (AsyncDrop is still nightly-only).
8. Determinism seams: no `Instant::now`/`SystemTime::now` outside the
   `Clock` seam, no direct `rand`/hasher seeding outside the `Rng` seam —
   enforced by clippy `disallowed-methods`.
9. `package.rust-version` declared; MSRV bumps are minor releases (cargo
   semver reference). `cargo deny check` gates merge.
   The pinned toolchain (`rust-toolchain.toml`) moves only in a PR of its
   own, which reads the platform-support notes of every release it crosses.
   Check the minimum kernel and glibc requirements for supported targets.
   A static musl binary still depends on the kernel: for example, RHEL 7
   runs Linux 3.10. Tests on newer kernels cannot establish compatibility
   with that host. A bump that raises the support floor requires the owner's
   approval.
10. SPDX header in every source file (CONTRIBUTING.md); Apache-2.0
    everywhere except `granary-server` (AGPL-3.0-or-later). Server logic
    never migrates into Apache crates.

<!-- This comment ends the list above, so GitHub shows the next rule as 16. -->

16. **A check reports PASS only from observed evidence of the successful
    outcome — never from the absence of a detected failure, and never from a
    count or a status that stands in for the thing itself.** Corollaries, each
    earned by a shipped defect:
    - **A check that cannot fail is not a check.** Under `set -e`, errexit
      exempts every command of an `&&`/`||` list except the last, so
      `lint -q && echo ok` can never fail the script — it printed ALL GREEN
      over a failing lint for five tasks. (CWE-253, *Incorrect Check of
      Function Return Value*: the status **is** checked; it is the wrong
      status.)
    - **A pass over an empty or unparsed domain is vacuous, not verified.** A
      summariser counted findings only from results that parsed, then printed
      "no blocker or major — freeze" when *every* result failed to parse.
      Assert the domain is non-empty and complete *by identity*, not by
      cardinality: `len(results) == expected` let `part1 + part3` pass as
      "2 of 2". (*Vacuity* is a term of art from temporal-logic model
      checking — Beer et al. 1997; Kupferman & Vardi 1999 — where ~20% of
      passing specifications pass vacuously. Borrowed here by structural
      analogy, not native usage.)
    - **An absent input is not a matching input.** A stamp cross-check treated
      a field missing from the stamp as agreement.
    - **Verify the bytes you will use, not a proxy for them.** `git diff
      --quiet HEAD -- <path>` is defeated by `assume-unchanged`; read
      `git cat-file blob HEAD:<path>` instead. And verify then use *the same
      copy* — checking one file and reading another is CWE-367 (TOCTOU) even
      with no attacker and no race.
    - **A claimed guarantee must name the code that enforces it, or admit in
      the same breath that it is prose.**

    The governing principle is Saltzer & Schroeder's **fail-safe defaults**
    ("base access decisions on permission rather than exclusion", CACM 17(7),
    1975) — stated there for access control, extended here to verification
    logic; that extension is ours, not theirs. Where a real instance needs a
    precise citation, give it its own CWE (252/253/345/367 as it fits) rather
    than one label: these defects span several subtrees, and CWE-703 is marked
    DISCOURAGED for mapping. Deliberately **not** called "positive validation"
    — OWASP ASVS already uses that phrase for allow-list input validation.

    Reviewing for this is different from reviewing for correctness: review
    lanes check whether a guard **exists**, so ask instead **what input makes
    it pass without verifying
    anything**.

17. **granary-client's source-input closure** (the fsguard sibling-site
    gate, `scripts/check-fsguard-sites.sh`): no `macro_rules!`, no
    `#[path]`, no `include!`/`include_str!`/`include_bytes!` under any name
    that reaches source, no symlinked source root, and the crate's direct
    dependency and target-path sets are pinned — so the filesystem ban
    (`crates/granary-client/clippy.toml`) sees every token it must license,
    and every licensed call site carries one `#[expect(clippy::disallowed_methods,
    reason = "…")]` with a reason a reviewer can check. A new filesystem
    call is an audit change: the gate's site count moves on purpose.

18. <a id="rule-18"></a>**Structure follows ownership, not size.** A module holds one subject: the
    invariant its items implement. An item belongs to the subject whose
    invariant it enforces, not to whichever caller uses it most. A file is split
    where two subjects meet at a seam that runs one way, never at a line count;
    a crate is extracted only where a real boundary exists — a different
    dependency set, licence, purity rule or set of consumers. Name modules and
    items for what they do, never for when or in which task they were written.
    A module's unit tests live out of line at `<module>/tests.rs` when its
    crate's non-test artifact has consumers (another crate depends on it, or it
    has its own binary or `tests/` directory), and inline otherwise; integration
    tests live under `tests/`. A file under `crates/*/src` over 3,000 lines
    carries a written disposition that `scripts/check-file-dispositions.sh`
    checks. No speculative abstraction: a trait or generic earns its place with
    a second implementation or a test double that needs it.

    Shared logic belongs to the narrowest existing subject that owns its
    invariant. Put domain-independent pure logic in `granary-core` and
    domain-specific helpers in the crate that owns the domain. The planned
    `granary-os` crate will be the home for operating-system calls and OS-level
    primitives used by more than one crate when no narrower subject owns them.
    When created, it must expose safe interfaces under Apache-2.0, with one
    module per subject, and use only the standard library and, if needed, the
    workspace-pinned `libc`. Keep caller-specific policy and error translation
    local. Extract another crate only when the existing crates cannot
    accommodate the boundary described above. Document deliberate duplication
    under rule 20.

19. **Comments and docs describe the code as it is now.** A comment states
    what the code cannot say for itself: intent, an invariant, a non-obvious
    mechanism, a limitation, or the reason a plausible alternative was not
    taken. It does not narrate how the code came to be.
    - **Keep:** the reason for a choice; protocol, RFC, CVE or spec references
      that resolve in this repository or upstream (RFC 9113 §6.9); a
      reproducible example; a stated limitation ("does not see renames across
      mounts").
    - **Do not narrate the code's development in shipping source**: how it
      used to behave, which review, task, milestone or session produced it,
      who or what suggested it, or a decision number a reader of the published
      tree cannot resolve. Say the rule the decision settled instead. The test
      is the sentence's meaning, not its words: "the previous protocol
      version" describing a real compatibility path is fine.
    - **A stated guarantee is true, and a reader can see why.** Where it is not
      obvious from the code, say what carries it — a type that cannot hold the
      bad state, a mechanism, a gate or a test. Where nothing enforces it, say
      so. This is not a call for a citation beside every sentence.
    - **A reusable helper's doc comment starts with a plain summary.**
      Apply this rule when adding or changing a helper another module could
      reuse, including `pub`, crate-visible and test helpers. Its first
      sentence says what the item does and stands on its own.
      For example, "Checks whether a directory entry is a symlink." Keep
      detailed reasoning at the item that owns it. Use intra-doc links where
      the target is visible to the documentation's readers. Otherwise, refer
      to the item by name.
    - **Cite code by item name, not line number.** Line numbers go stale with
      the next edit above them.
    - **A change that falsifies a comment fixes the comment in the same
      change.** Search for the old claim, not only the lines you edited.
    - Public items follow the Rust API Guidelines' documentation chapter:
      `# Errors`, `# Panics` and `# Safety` sections where they apply, and
      intra-doc links (`cargo doc` with `-D warnings` is a CI gate).

    Provenance — who wrote a change, which reviews ran, what they found — goes
    in the commit message and the change's review record, where it is kept.
    Keeping it out of source is about where it belongs, not about hiding it.

20. <a id="rule-20"></a>**New code reuses what exists and reads like its neighbours.** Before
    writing a helper, find the item that already does the job and call it; a
    second copy of a step drifts from the first, and the copy is where a
    later fix is missed. Where the existing item is private, widen it only as
    far as the new caller needs. New code follows the module around it: its
    naming, error and refusal style, fault points, lock and transaction
    order, doc-comment style and test layout. A deliberate departure is named
    with its reason in the change's description. A reviewer other than the
    author checks helper reuse, consistency with the surrounding code and the
    reasons for deliberate departures.

### Cross-crate naming glossary

21. **Name new Rust items for the contract the caller sees.** Reuse the
    established name for the same operation across crates (rule 20). For
    each new public or crate-visible name, show the closest existing names
    and explain any difference in the change report. Reviewers check the
    comparison against this glossary and the
    [Rust API Guidelines for naming](https://rust-lang.github.io/api-guidelines/naming.html).

    - **Input.** `read` performs source or stream I/O and may decode the
      named record. `get` retrieves by key, even when that requires I/O.
      `load` materializes domain state. `fetch` retrieves data for a
      requester and may satisfy the request from a cache.
    - **Selection.** `resolve` follows an indirection. `lookup` queries an
      index. `find` searches for a match. Name any registration or other
      mutation the caller must account for.
    - **Output.** `write` emits bytes. `put` stores by key. Document what
      happens when the key already exists.
    - **Construction and removal.** `create` acquires or creates a resource.
      `build` assembles a value from parts. `new` constructs a value of the
      type. `remove` unlinks a name or removes a member from a collection.
      `delete` erases a stored record.
    - **Checks.** `validate` tests input invariants. `check` guards a
      precondition or asserts a property. `verify` compares against evidence.
    - **Time.** Use `timeout` or `budget` for a duration, `deadline` or
      `cutoff` for an absolute limit, and `delay_ms` for a returned interval
      in milliseconds. Reserve `wait` for an operation that waits.
    - **Case and accessors (C-CASE, C-GETTER).** Use `UpperCamelCase` for
      types, traits and variants, `snake_case` for modules, functions and
      methods, and `SCREAMING_SNAKE_CASE` for constants. Treat acronyms as
      words. Use the property name alone for a simple accessor. Make scalar
      counts explicit, for example with `_count`.
    - **Conversions (C-CONV).** Use `as_` for a cheap borrowed view, `to_`
      for a costly borrowed conversion, a borrowed-to-owned conversion or
      conversion of a `Copy` value, and `into_` when consuming a non-`Copy`
      value. Use `clone_` when the operation explicitly clones a handle.
    - **Iteration (C-ITER).** Use `iter`, `iter_mut` and `into_iter` for
      shared, mutable and consuming iteration over a collection. Name a
      projection for what it yields, such as `keys`.

    The [naming audit](naming-audit.md) gives examples and the criteria for
    reviewing existing names. This rule alone authorizes no renames.

### Function contracts

22. **Choose the function whose contract fits.** Before calling or writing
    a function, compare its documented contract with what the caller needs.
    Check whether it can panic, how it reports errors, how it handles
    overflow (rule 4), whether it blocks and what happens on cancellation
    (rule 7). Check what it borrows, takes ownership of or allocates, and
    what ordering and durability it guarantees.

    - **Choice.** Use the first option that meets those needs. Look for a
      project helper the crate may use (rule 20), then a standard library
      function, then a function in one of the crate's direct dependencies.
      Do not write your own version of an operation when one of them meets
      those needs. For a new dependency, follow the
      [dependency policy](dependency-policy.md).
    - **Versions.** Check the documentation for the pinned Rust toolchain
      and the dependency versions in `Cargo.lock`. Do not rely on memory
      or use deprecated items. Do not choose an API just because it is newer.
    - **Signatures.** Follow the Rust API Guidelines for new functions.
      Take small `Copy` values by value, and borrow other arguments the
      function does not keep or consume. Return a typed error when callers
      must distinguish failures (rule 5). Use types that make invalid
      states hard to express.

    The workspace denies `clippy::disallowed_methods`, which flags calls
    to the functions listed in `clippy.toml`. CI denies warnings (rule 6),
    including rustc warnings about deprecated items. When the choice is not obvious, name
    the closest alternative in the change report and explain the choice.
    Reviewers check that the contract fits the call site. This rule alone
    authorizes no rewrite of existing code.

### Commands and messages

23. <a id="rule-23"></a>**Do not make users remember or copy what the program can find.**
    This covers every new or changed command, option, setting and message
    for users. Where an existing command does not follow this rule, do not
    copy its design.

    - **Known values.** Do not ask for an ID, hash, path or address that
      the program can find itself. When there are several candidates, list
      them by a readable name and accept that name as the choice.
    - **Options.** The common case works without options where that is
      safe. For each new option, the change report says why a default or an
      existing option or setting is not enough. Setting up many machines
      needs no edits by hand on each one.
    - **Refusals.** A refusal says plainly what is wrong. In a terminal,
      name the next command where one helps, complete and quoted for the
      shell. Never include a secret. Logs and answers to other machines
      follow their own redaction rules. After a failed trust check, name a
      command that inspects, not one that accepts.
    - **Consent.** Before losing data or taking over a writer, show a
      readable summary and ask for explicit consent. Consent never asks for
      a copied ID. Without a terminal, never wait for input: refuse unless
      the call itself consents to that one action. Consent to an action is
      not a way around a failed safety, integrity or trust check, and a
      printed command never contains it.
    - **Consistency.** Use the words, argument order and exit codes of the
      existing commands.

    The change report shows what a user types and sees for each affected
    task, before and after. Reviewers check it against this rule. This rule
    alone authorizes no change to existing commands, options, settings or
    messages.

## SHOULD

11. `clippy::pedantic = { level = "warn", priority = -1 }` with
    cherry-picked `expect`s; never blanket-enable `restriction` or
    `nursery` (clippy's own guidance).
12. rustc lints raised: `missing_debug_implementations`,
    `unreachable_pub`, `elided_lifetimes_in_paths`; `missing_docs` on
    published crates.
13. Structured concurrency: `JoinSet` + `CancellationToken` over bare
    `tokio::spawn`; every external I/O call wrapped in
    `tokio::time::timeout`.
14. For keys and other secrets, use `zeroize` with pre-reserved
    capacity and `subtle::ConstantTimeEq` for comparisons — noting both
    crates' documented limits (no register clearing; debug builds
    branch).
15. Tests: proptest for every encoder/decoder (round-trip + no-panic
    properties), insta snapshots for on-disk-format bytes and error
    messages, doc-tests as the public API examples, `#[track_caller]` on
    assertion helpers, no `#[should_panic]` — assert `Err` variants.

## Corpus notes (why these and not more)

The Safety-Critical Rust Coding Guidelines (Rust Foundation consortium)
are v0.1 with 600+ open issues — mined, not adopted. ANSSI's guide is
still marked unstable and skips async entirely. MISRA-Rust does not
exist. When the consortium's guidelines mature, revisit; until then the
API Guidelines + clippy + the rules above are the enforceable set.
