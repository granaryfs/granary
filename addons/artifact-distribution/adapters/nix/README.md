<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Nix binary cache adapter

Stage a standard signed binary cache with the installer output paths and
their closures. For example, export signed outputs with
`nix copy --to file:///path/to/staged-cache STORE_PATH`, then validate
the staged cache in a fresh root with your trusted cache public key. Publish
the verified tree to GranaryFS and mount it at its pinned sequence. Register
a receipt with adapter `nix` and a scope reserved for its intended readers.

## Verify a native release before registering its receipt

Build `granary-artifact-nix-release` from the add-on crate on the Linux
publishing host. The server bundle does not include this tool.

```sh
cargo build --locked --release -p granary-artifact-distribution --features nix-release --bin granary-artifact-nix-release
```

Pass `--nix-bin` the `bin` directory of the qualified Nix inside the Nix
store, for example `/nix/store/HASH-nix-2.34.6/bin`. The tool resolves
`nix` and `nix-store` once and refuses executables outside the store, so a
profile switch or an in-place upgrade cannot change the client during a run.

Each release replaces the whole tree of the volume. For the first release of a
volume, no option is needed. For a later one, give
`--expect-root ID` with the `root` in `report.json` of the release it was built
on, or give `--replace` to replace the newest version whatever it holds. The tool
always tells `gran publish` what to expect, and gran stops if the volume is not as
stated. It needs a gran that has these options; an older one stops with a usage error.

`granary-artifact-nix-release` checks the cache against the closure plan.
When opening a release file, it uses `O_NOFOLLOW` on the final path component
and `O_NONBLOCK` to avoid blocking on a FIFO. It requires the opened descriptor
to name a regular file before reading it.
The seed path must name an existing regular file. Immediately before running
`gran publish`, the adapter opens the seed's `.pub` sidecar and compares its
32 raw public-key bytes with the expected `--publisher-key`. If the seed and
sidecar are replaced after that check, publication can bind a fresh volume
to another key. The pinned mount uses the expected `--root-key`, so the
adapter issues no receipt for that publication. Use one public key per Nix
signer name.

After publication lands, the verifier starts one foreground mount at the
landed sequence with the expected publisher key, endpoint and TLS pins, in
private mount and cache directories. It requires the mount's startup report
to match the landed volume, sequence, signed root and manifest root. The
verifier checks the opened root's mount identity and walks relative to its
directory descriptor, refusing symlinks, special files and mount crossings.
The mounted tree must have exactly the checked directories and regular files.
The verifier checks file lengths and SHA-256 hashes and compares the descriptor
byte for byte. A stalled walk or premature closure of the mount's report pipe
fails verification. The verifier stops and reaps the mount child before
writing `report.json`. The publisher retains at most 1 MiB plus one byte of
raw `gran publish` stdout in `publish.stdout` and drains any remaining stdout.
A landed report only qualifies for verification and a receipt when
`gran publish` exits successfully.

The first SIGINT or SIGTERM handler to record a stop requests a graceful exit.
The publisher waits for its current child to exit. A stop recorded before the
pre-start check prevents `gran publish` from starting. Once that check passes,
the child can start and run to completion even if a stop is recorded. Mounted
verification can likewise start and run to completion once its stop check passes.
The publisher attempts to remove every GC root it created and exits 130 for a
recorded SIGINT or 143 for a recorded SIGTERM. On interruption, the publisher
reports the landed volume, sequence, and root on stderr if `gran publish` exited
successfully and its report passed validation. A stop that wins the completion
claim withholds `report.json`. A stop first recorded during final process exit
still sets the interruption status and can skip diagnostics. A receipt already
written stays in place.
Terminal Ctrl-C also reaches children in the foreground process group directly.

A SIGINT or SIGTERM handler that observes a recorded stop terminates the
publisher. At PID 1 it exits with 128 plus that handler's signal number. At
other PIDs, it restores that signal's default action and re-raises it, using
the same exit status if either operation fails. Concurrent handlers can record
and observe a stop in a different order from delivery. Repeated sends of the
same signal can coalesce while it is pending.
Termination can skip GC root cleanup. The publisher can wait
indefinitely for a child that does not exit. Cleanup names each root link it
failed to remove and leaves the enclosing invocation directory in place if
any link removal fails. If all link removals succeed, cleanup attempts to
remove the invocation directory and reports that path if directory removal fails.

The threat model includes an untrusted or equivocating server, racing or
crashed writers, accidental concurrent changes to the release directory or
seed files, and hung or crashed child processes. A hostile process running
as the publisher's own UID is outside the threat model because it can ptrace
or replace the verifier.

## Check a staged cache without publishing

`granary-artifact-nix-check` runs the publisher's own closure checks on a
cache and stops before publication. Build it like the publisher.

```sh
cargo build --locked --release -p granary-artifact-distribution --features nix-release --bin granary-artifact-nix-check
```

Give it the answer of
`nix path-info --json --json-format 2 --recursive ROOT` as a regular file,
the uncompressed cache written by
`nix copy --to 'file:///path/to/cache?compression=none' ROOT`, each root and
each trusted public key. The answer is planned by the same function the
publisher's preflight uses, which also refuses a derivation root, and the
cache is checked against that plan by the publisher's release check. The
plan fixes the descriptor bytes, so a cache bound to another closure is
refused.

On Linux, with `--nix-bin`, `--roots-dir` and `--stage-dir` given
together, the checker also runs the publisher's own preflight on the
roots: it holds them as GC roots under the existing roots directory, runs
the publisher's dry run with the qualified `nix` and `nix-store` in the
`--nix-bin` directory, which must resolve into the Nix store as the
publisher's `--nix-bin` does, then runs the publisher's staging step,
which restages each object into the new `--stage-dir` directory, hashes
the copy and checks its names, and releases the roots. Only the
publication is left out. Both steps must plan the descriptor of the given
answer, or the check is refused. The stage directory must not exist and
keeps the staged copy afterwards. SIGINT or SIGTERM stops the preflight
after the current Nix command, releases the roots and exits with 128 plus
the signal number, as the publisher does. Unlike the publisher, the checker
blocks both signals until the roots are released, so a second signal does
not end it early.

With `--write-descriptor` the checker finishes the cache with the
publisher's own step: it removes the empty `log` and `realisations`
directories that `nix copy` leaves and writes `granary-closure.json` from
the plan. Both go through one handle on the cache directory opened without
following a symlink, so a symlinked cache is refused however its path is
spelled, for example with a trailing `/` or `/.`. Nothing else is written,
and an existing descriptor is refused. On success it prints the descriptor
ID, the preflight's descriptor ID and staged object count when it ran, and
the object, NAR file and byte counts as JSON. On refusal it prints the
problems and exits 1.

```sh
granary-artifact-nix-check --cache /staging/cache --path-info /staging/path-info.json \
    --root /nix/store/OUTPUT --trusted-public-key "$(cat /staging/nix-public-key)" \
    --nix-bin /nix/store/HASH-nix-2.34.6/bin --roots-dir /staging/roots \
    --stage-dir /staging/stage --write-descriptor
```

Unlike the publisher, the checker holds GC roots only during its preflight.
Keep the roots realized while the check runs.

## Consume a registered release

Use the immutable HTTPS base URL as a standard binary cache. Give the
process doing the fetch a private netrc file and configure Nix's
`netrc-file` setting with its absolute path.

```text
machine cache.example.org login granary password TOKEN
```

Use a high-entropy hexadecimal gateway token scoped to the release. Install
the server CA and configure the independently trusted package signing key
through normal Nix settings. Keep signature verification enabled.

```sh
nix copy --from https://cache.example.org/releases/RECEIPT_ID STORE_PATH
```

Nix netrc credentials are configured by host. Use distinct hostnames for
caches that need different credentials on the same Nix client.

[Nix HTTP binary cache](https://nix.dev/manual/nix/2.36/store/types/http-binary-cache-store)
· [Nix netrc configuration](https://nix.dev/manual/nix/2.36/command-ref/conf-file.html#conf-netrc-file)
