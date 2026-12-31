# Contributing to GranaryFS

## Find or propose work

Open a bug report for a problem you can reproduce. Open a design proposal to
discuss changes to public behavior, on-disk formats, or the wire protocol.
Comment on an existing issue before starting so others can see who is working
on it.

## Run the local checks

Install Rust with rustup, with `rustfmt` and `clippy` for the toolchain pinned
in [rust-toolchain.toml](rust-toolchain.toml). Install `cargo-nextest` as well.
From the repository root, run:

```sh
./scripts/check-local.sh
```

The shortcut requires Python 3.11 or newer. It checks the standalone fuzz
lint tables, workspace formatting and Clippy lints, then runs the portable
`granary-core` and `granary-vfs` test suites. It prints the advisory
consistency report after Cargo returns.

From the root or a workspace member, `cargo run --quiet --locked --package
xtask -- check` runs the formatting, Clippy and portable test checks directly.

For the same formatting and lint checks followed by workspace tests and
documentation tests, run:

```sh
cargo run --quiet --locked --package xtask -- check-full
```

Use absolute directories in `PATH` for Cargo tools and wrappers. If `PATH`
contains a relative directory, the runner uses the absolute Cargo executable
provided by `cargo run` for its child checks, so a `PATH` wrapper may only
handle the initial command.

Use the [Linux mount test instructions](docs/dev-environment.md) for FUSE
coverage when a change affects mounting.

Cache and mount tests create fixtures under the system temporary directory. If
space is tight on Linux or macOS, set `TMPDIR` to a writable local directory
with room for the fixtures. For tests that use the real free-space check,
leave room for each cache write plus the reserve: 5% of filesystem capacity
(rounded down to bytes), with a 1 GiB minimum only on filesystems larger than
1 GiB.

## Open a pull request

Keep the PR focused on one change. Write the title on one line and aim for
about 50 characters. Use the description to explain what changed, why, and how
you verified it. Write each short prose paragraph on one source line, with a
blank line between paragraphs, so GitHub can wrap the text to fit the screen.
Keep the line breaks that lists, code blocks, and trailers need.

Put the final commit message, including a blank line after the subject, the
required trailers, and the human sign-offs, in the pull request's single signed
commit: the pull request title is the commit subject, and the pull request
description is the commit body. The `pr-metadata` checker validates the PR
title, description, and class label before queueing. Keep the subject within
72 characters and the body within 500 words of prose. Both lengths are
advisory: a longer subject draws a warning on the pull request, a longer body
only in the queue build. The queue refuses a body larger than 128 KiB.

Check the PR's **Checks** tab after opening it. GitHub may ask the maintainer
to approve the first workflow run from a fork. On a pull request, `ci-green`
covers `candidate-identity`, `lint`, and `gates`,
including the advisory consistency report. GitHub also runs `pr-metadata`.
The path-filtered `docs-gates` and `container-smoke` workflows
run on a pull request when their watched paths change, and must be green before
queueing when they ran.

Before asking to queue, run `./scripts/check-local.sh` and focused tests for
the crates you changed, or run `cargo run --quiet --locked --package xtask -- check-full`.
A failure found only by the full CI jobs removes the PR from the merge queue
and causes GitHub to rebuild the PRs behind it.

To request full CI before queueing a PR from a branch in this repository, open
**Actions → ci → Run workflow** and choose the branch by name. The manual run
tests that branch. The merge queue tests the exact commit that will land.

Read the advisory consistency report in the `gates` job summary. The local
command `python3 -I scripts/check-consistency.py` prints the full report for
your current change. Record which searches you ran, what they could not see
and how you covered the gaps. Explain why the nearest existing helper and
name did or did not fit. See [the report's scope and commands](scripts/README.md#an-advisory-report).

Address any blocking review findings before the PR lands. Changes to product
behavior, safety guarantees, or the checks that govern merging require
independent review and explicit maintainer approval. A change to workflow files
or trusted gate scripts must be reviewed by a person before queueing.

Once the required reviews cover the change and the pre-queue checks pass
(including `docs-gates` and `container-smoke` when they ran), a maintainer puts
the approved pull request into the merge queue at its exact head commit. GitHub
builds the queue commit from the pull request's single commit message, appending
the pull request number (` (#N)`) to the subject and inserting a blank line
before the `Signed-off-by:` trailers. In the queue, `ci-green` requires every
CI job to succeed against the queued commit. The workflow verifies its
single base parent and final commit message with the trailers and human
sign-offs in `gates`, before landing that commit. Use a successful full queue
or `main` push run for the same commit as CI evidence.

### Choose a change class

Use the class that describes the strongest guarantee your change affects.

| Class | Use for |
| --- | --- |
| E | Editorial changes that leave the stated claims the same. |
| I | Internal changes or ordinary tests that preserve the public contract. |
| P | Changes to public behavior, a documented contract, or contributor policy. |
| S | Changes to a safety guarantee or to the checks that authorize it. |
| R | Irreversible maintainer actions, such as publishing a release. |

End the completed PR description with a blank line and one contiguous block of
trailers. Put the change class in `Class:`, followed by `Assisted-by:`, any
applicable `AI-Reviewed-by:` credits, and the applicable human sign-offs. In a
ready PR and in the queue, the `Class:`, `Assisted-by:`, and `AI-Reviewed-by:`
values use printable ASCII with at least one letter or digit, a space after
every ampersand, and no angle brackets, square brackets, backticks, backslashes,
asterisks, or tildes. Drafts can omit the trailer block while the details are
being worked out. When the PR has a `Class:` trailer, its one `class:` label
must match. Only draft PRs may carry a class label without the matching `Class:` trailer.
Ask a maintainer to apply the label if you lack permission. The single commit
message and ready PR description require the summary, `Class:`, `Assisted-by:`,
and the verbatim human sign-offs. The maintainer reviews the class and credits
before queueing.

The `pr-metadata` workflow runs the checker from the observed PR target
commit. Seed the `class:` labels and deploy a checker that supports
`draft --require-class-label-check` to each supported PR target before
requiring class-label validation. The workflow passes the option when the
target checker advertises it. With an older checker, it runs the draft message
checks and warns that class-label validation is unavailable.

For local PR message checks, install the same pinned Markdown parser in a
virtual environment. Run the script with that environment's Python.

```sh
python3 -I -m venv .venv
.venv/bin/python -I -m pip install --disable-pip-version-check --require-hashes --only-binary=:all: -r scripts/ready-pr-metadata-requirements.txt
.venv/bin/python -I scripts/check-pr-message.py --help
```

This sample PR description records how a test for existing behavior was verified.

```text
Add an empty-input fixture to exercise the existing journal refusal. The granary-core suite passed.

Class: I
Assisted-by: none
Signed-off-by: Jamie Example <jamie@example.com>
```

### Rename a repository label

Before renaming a repository label, identify every open PR carrying it and
pause landing those PRs. The rename can leave their `pr-metadata` checks stale
because it changes the repository label without a PR label event.

If the class trailer needs to change, amend the signed commit and match its
message in the PR. After the rename, edit each affected PR's description to
trigger a fresh `pr-metadata` run for its current head and target branch.
Resume queueing each PR after that check passes.

## Sign your commits

Contributions are accepted under the **Developer Certificate of Origin**. There
is no CLA and no copyright assignment — you keep the copyright in your work.

Commits must carry both a cryptographic signature (`git commit -S`, see
[commit signing setup](docs/dev-environment.md#commit-signing)) and a DCO
sign-off (`git commit -s`). Create a signed commit with a sign-off in one
command:

```sh
git commit -S -s
```

The `-S` flag signs the Git commit object with your configured key, while `-s`
appends the DCO certification line:

```text
Signed-off-by: Your Name <your.email@example.com>
```

By signing off you certify the DCO below. Use your real name; pseudonyms and
anonymous contributions cannot be accepted.

The final commit preserves the required human sign-offs verbatim. Add your own
sign-off and keep any existing sign-offs that apply to work you carry forward.

Dependabot pull requests are update suggestions. The bot's sign-off is not a
person's DCO certification, and its description has no trailer block. To
accept one, the maintainer replays the same change as a signed-off commit in a
new pull request that says which bot pull request it replaces, then closes the
bot pull request.

## AI assistance and review

You are responsible for the change you submit. Read and understand it.
Disclose material AI assistance in the `Assisted-by:` trailer. Use
`Assisted-by: none` if there was no material assistance. Use
`AI-Reviewed-by:` only for a review that covers the change as it lands.

Maintainers may send relevant material from public PRs to external model
providers for review. Follow the [security policy](SECURITY.md) to report a
vulnerability privately.

## Which licence your contribution lands under

Inbound equals outbound. A contribution to `granary-server` is AGPL-3.0-or-later;
a contribution to `granary-core` or a client crate is Apache-2.0. See
[LICENSING.md](LICENSING.md).

**There is no relicensing reservation.** A DCO does not grant the maintainer the
right to relicense your contribution, and none is claimed. If the project's
licence ever needs to change, contributors will be asked.

## Developer Certificate of Origin 1.1

```
By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

Full text: <https://developercertificate.org/>

## Source file headers

Every source file starts with an SPDX identifier:

```rust
// SPDX-License-Identifier: Apache-2.0
```

or, in `granary-server`:

```rust
// SPDX-License-Identifier: AGPL-3.0-or-later
```

The identifier is authoritative for that file.

If you add or adapt third-party code, fixtures, or assets, identify the upstream
source and version or revision in the PR. State which material you used and the
terms that cover it. Preserve the required notices in the repository.
