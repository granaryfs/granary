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

### Publish through a publication authority

This is the default. A publication authority checks who writes. You need a client
certificate that is [enrolled](../../../../docs/operating-enrollment.md) at the
authority, and a signing seed whose public key the authority trusts for the volume.

```sh
granary-artifact-nix-release \
    --nix-bin /nix/store/HASH-nix-2.34.6/bin --gran /usr/bin/gran \
    --volume tools --endpoint https://granary.example.org:8443 --pin sha256/PIN \
    --client-cert /keys/client.crt --client-key /keys/client.key --credential-context team \
    --key-seed /keys/publisher --publisher-key ed25519:PUBLIC_KEY_HEX \
    --root /nix/store/OUTPUT --trusted-public-key NAME:BASE64 \
    --output-dir /releases/tools-42 --expect-root blake3:ROOT_HEX
```

The credential context is your own name for this writer, such as the name of the
build job. Keep it the same when you renew the certificate.

With an authority, give `--publisher-key` twice during key rotation: the old key verifies
the version that the release replaces, and the new key belongs to `--key-seed`. The
receipt and the mount check use the key of `--key-seed`. Follow the order in
[Using publisher keys during rotation](../../../../docs/client-publication-configuration.md#using-publisher-keys-during-rotation).

### If a run stops

Repeat the same command with the same `--output-dir`. This is right after a stop, a lost
connection or a power cut, and after a message with `The release may have landed`, unless
that message says that nothing can show whether it did. The repeat asks the authority about
this one publication and finishes it. If it cannot find out what landed, for example
because `store/` is gone, the message says so. It never publishes a second version.

The output directory has the state of the run:

| File or directory | What it has |
|---|---|
| `run.json` | How far the run came, and the values that a repeat must have |
| `path-info.json`, `release/` | The closure and the checked binary cache |
| `store/` | The record of `gran` about the publication, removed at the end |
| `publish.stdout` | The last report of `gran publish` |
| `report.json` | The receipt. It ends the run |
| `lock`, `attempt-*` | The lock of a running call, and temporary files that a repeat removes |

- **Before `run.json` says `publishing`** a repeat copies and checks the closure again. If
  the closure changed, it refuses, and you start again with a new `--output-dir`. The tool
  writes `publishing` just before it starts `gran publish`.
- **After that** a repeat does not need Nix or the store paths any more. If an earlier call
  learned the ID of the publication, the repeat asks `gran` for exactly this one.
- **After the receipt** a repeat publishes nothing, prints the version and the path of the
  receipt, and exits 0.

A repeat must have the same closure, volume, server, pins, credential context, keys and
starting version. If a value differs, the message names it and nothing changes. With an
authority, a repeat can leave out `--expect-root` and `--replace` once `run.json` has the
starting version: it then takes that one. The order of keys and pins does not matter. You can move the
files of the certificate and the seed.

**To replace a client certificate**, follow
[Rotation](../../../../docs/operating-enrollment.md#rotation): attach the new one to the same
principal, use it, then revoke the old one. A run can change to the new one between two calls.
If the old one was already revoked, attach the new one and use it for the next step that the
message gives: repeat the same command, or start again with a new `--output-dir`.

Never delete `store/` or `run.json` while you do not know whether the release landed. If
`store/` is gone, the tool cannot find out, and it does not begin again. Then look at the
newest version of the volume. If it is this release, it landed. Another newest version does
not prove that this release did not land: a later release can have replaced it. A new run
with a new `--output-dir` can then publish it a second time.

The same is true if a repeat says that the store has a finished publication, but `gran`
refused. One cause is a later version by a key that this run does not trust. The release has
most likely landed, but the tool cannot check it and writes no receipt.

Do not move the directory or replace its `lock` during a run. Only one call can work in
an output directory. A second one stops at once. If a `gran` of an earlier call still
runs, the repeat says that the store is in use: repeat again when it has ended. If a
GranaryFS mount of an earlier check is still there, the message gives the `gran umount`
command for it. A mount that the tool cannot identify is only named.

These promises are tested with calls of this tool that are killed at marked points: at each
command of Nix except `nix-store --dump` and `--restore`, each write of the state and the
receipt, each sync of a directory, a scripted check of the mount, and the removal of an
attempt, of an older release and of the store. There is no such point at the sync of a single
release file, or at the removal of a GC root or of an empty cache directory of Nix. The
promises were not tested with a power cut. For that case the tool syncs each file and its
directory before the next step uses it.

**To replace a server certificate**, keep this order:

1. Give the pins of the old and the new certificate to the readers and to every new run.
2. Finish the runs that began with only the old pin. A repeat must have the same pins, so it
   cannot add one.
3. Replace the certificate and restart the server. Its store must survive that, which
   `memory:` does not.
4. Finish the runs that have both pins, and remove the old pin last.

Runs for several volumes can work at the same time, each in its own output directory.

### If nothing was published

When a message says `nothing was published`, it also gives the reason and what to do.
The reason can be an answer of the server, or an error on this machine that stopped
the publication before the server decided, such as a wrong option or a key file that
others can read. The end of the message says how to go on:

- **`repeat the same command`:** correct the cause and use the same `--output-dir`. This is
  so after most errors on this machine, and when an upload failed, such as with `status 403`.
- **`start again with a new --output-dir`** or **`give a new --output-dir`:** this run cannot
  continue, for example because the server or `gran` refused the publication, or because the
  closure changed after the run began.

These are the usual ones:

| The message has | What to do |
|---|---|
| `server_answer="publish-work-limit"` | The release needs more work than the authority accepts for one publication. Publish a smaller closure. |
| `server_answer="invalid-candidate"` | Check that the authority trusts the publisher key for this volume. |
| `status 403` for an upload | Attach a new client certificate, or use one that was not revoked. Repeat the same command. |
| `server_answer="not-enrolled"` | Enroll the client certificate. |
| `server_answer="stale-base"`, `Its newest version is` or `has moved on to` | Build on the newest version and name it with `--expect-root`. If you used `--replace` with an authority, follow the restart advice in the message. |
| `the head root carries no signature by this key` or `is not signed with a trusted publisher key` | Get the key from its owner over a channel you trust and verify the newest version with it. Follow the steps below for your publishing mode. |

Each of these can also come with `The release may have landed`. Then repeat the same
command first, unless the message says that nothing can show whether it did.

The authority reads at most 1 GiB from its store, and unpacks at most 4 GiB, to decide
about one publication. This is not a limit on the size of the closure: the store holds
compressed data, and the checks of folders count too. Issues
[#413](https://github.com/granaryfs/granary/issues/413) and
[#414](https://github.com/granaryfs/granary/issues/414) are about this limit.

### What a release costs

These are measurements on one Linux machine with 4 cores, with the server and the tool on
the same machine and the store of the server in memory. They were made with Nix 2.35.4. The
qualified version 2.34.6 was not measured. They show the order of magnitude, not a promise.

| Closure | Time | Peak memory of `gran` | Temporary disk | Uploaded |
|---|---|---|---|---|
| 96 MiB, 52 paths | 6 s | 89 MiB | 197 MiB | 35 MiB |
| 784 MiB, 64 paths | 25 s | 336 MiB | 1584 MiB | 251 MiB |

- **Disk:** the peak is before the submission, when the staged closure and the binary cache
  are both there. After the run the checked binary cache stays in `release/`.
- **Upload:** "Uploaded" is what was sent. `gran` compresses the data and leaves out what the
  version that the release starts from already has. It sends every other object, also one that
  the server has from somewhere else, because it learns that only from the answer. The check
  on the mount then downloads the release once.

Each run has a new `gran` store, so `gran` reads the history of the volume from version 1.
That takes about two round trips and less than 1 KiB for each version. A release of a closure
of 36 MiB took:

| Versions in the volume | On the same machine | With 20 ms for a round trip |
|---|---|---|
| 0 | 2 s | 5 s |
| 300 | 2 s | 17 s |
| 1000 | 2 s | 47 s |

### Publish without an authority

With `--publish-mode legacy-server`, nothing checks who
writes. The server must run without an authority and allow unauthenticated writes, so
every client that can reach it can write every volume. Use this only on a loopback or
otherwise trusted network, for a release above the limits of the authority. This route
takes one `--publisher-key` and no client certificate, and the tool prints a warning.

Without an authority, nothing keeps a record of the publication. If a run stops after the
submission, or the answer is lost, the tool says that the release may have landed. A
repeat then publishes nothing and refuses. Look at the newest version of the volume before
you publish again with a new `--output-dir`. If it is another version, this release can
still have landed before it.

If the newest version needs a different key, get it from its owner over a trusted channel.
Verify the version with it and build the release on that version. Use a new `--output-dir`,
that version in `--expect-root`, the sole `--publisher-key` and its seed in `--key-seed`.

### Say which version the release replaces

Each release replaces the whole tree of the volume. For the first release of a
volume, no option is needed. For a later one, give
`--expect-root ID` with the `root` in `report.json` of the release it was built
on. The tool always tells `gran publish` what to expect, and gran stops if the volume
is not as stated. It needs a gran that has this option; an older one stops with a
usage error.

Use `--replace` to replace the newest version or publish the first one on an empty volume.
With an authority, the tool runs `gran newest` before Nix. It needs a gran with that
command and a server that confirms the volume name. Once the closure is planned, the tool
saves the starting version in `run.json` before publishing. Repeat with the same
`--output-dir` if the run stops. The output directory and lock stay if `gran newest` fails.
A repeat asks again until the starting version is saved, then uses it like `--expect-root`.

If the starting version is stale, `gran publish` or the authority refuses the release.
The message can print a command if the launch name resolves to the running tool.
The command changes to the folder of this run, uses the resolved executable path and
picks a free output directory beside the old one (up to `-99`). The message gives only
words if any argument cannot fit on one terminal line, or if the tool cannot find or
show the program, working folder or a free output directory.

With an authority, if the newest version is signed with a key this run does not have,
get the key from its owner over a trusted channel and verify the version with it.
Use a new `--output-dir` and add the key with `--publisher-key`. Use `--replace` again
or build on the verified version and name it with `--expect-root`. If a stopped run
had saved the `publishing` step and a repeat hits this key refusal in `gran publish`
without a publication record, the message says the release may have landed and gives
this key advice. If a run with `--replace` stopped before saving its starting version,
the refusal comes from `gran newest` and the message says `Nothing was published`.

Without an authority, the tool passes `--replace` on to `gran publish` if you gave it.

### What the tool checks

`granary-artifact-nix-release` checks the cache against the closure plan.
When opening a release file, it uses `O_NOFOLLOW` on the final path component
and `O_NONBLOCK` to avoid blocking on a FIFO. It requires the opened descriptor
to name a regular file before reading it.
The seed path must name an existing regular file. The adapter opens the seed's
`.pub` sidecar and looks for its 32 raw public-key bytes among the
`--publisher-key` values, before it creates the output directory. It compares them
again immediately before running `gran publish`. Without an authority, if the seed
and sidecar are replaced after that check, publication can bind a fresh volume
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
`gran publish` exits successfully. With an authority, the report must also name
the authority route, one publication ID and the version that this release
replaced, and leave no doubt. `report.json` has the ID as `publication_id`. It is
`null` without an authority.

Each run has its own `gran` store, the `store` directory in the output directory. The
tool makes it before the submission, and `gran` keeps a copy of the release there and, with an
authority, the record of the publication. The tool removes the store after the
verification and the written receipt.

The first SIGINT or SIGTERM handler to record a stop requests a graceful exit.
The publisher waits for its current child to exit. A stop recorded before the
pre-start check prevents `gran publish` from starting. Once that check passes,
the child can start and run to completion even if a stop is recorded. Mounted
verification can likewise start and run to completion once its stop check passes.
The publisher exits 130 for a recorded SIGINT or 143 for a recorded SIGTERM.
It holds GC roots during the dry run, the staging and the copy of the closure, and releases
all of them before `gran publish` starts. If it cannot remove one, it stops there and publishes nothing. On interruption, the publisher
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
Termination can skip GC root cleanup. Then the links are in an `attempt-` directory of the
output directory, and a repeat removes them. The publisher can wait
indefinitely for a child that does not exit. Cleanup names each root link it
failed to remove.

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
