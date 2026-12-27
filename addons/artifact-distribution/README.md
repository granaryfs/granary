<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Artifact distribution add-on

The local pilot combines an immutable release catalog, a Rust authorization
gateway and Caddy file delivery over pinned, verified GranaryFS views. An adapter
stages and verifies its native output, publishes with `gran` and supplies a
[receipt](contract/receipt-v1.md). The release endpoint preserves the staged file
bytes. Each adapter retains responsibility for its package or artifact signatures.

## Core-only installations

Install the regular GranaryFS package for filesystem workloads. It includes
the generic `gran addon` help entry. `gran addon --help` identifies artifact
distribution as an optional install. The gateway and admin binaries, and on
Linux the view supervisor, ship in the separate add-on bundle.

## Build and operate the pilot

Build an independent bundle with
`packaging/artifact-distribution/package.sh /existing/directory/addon.tar.gz`.
Extract it on the same OS and architecture used for the build. The bundle
contains `granary-artifact-admin`, `granary-artifact-gateway` and the Caddy
release snippet. A Linux bundle also contains `granary-artifact-view`, the
Caddy snippet for managed views and the [systemd files](systemd.md). Install
Caddy separately. To use the integrated operator
command, install the admin binary in the same trusted directory as the
physical `gran` executable.

```sh
gran addon --help
gran addon artifact help
gran addon artifact status CATALOG SCOPE ADAPTER NAME
```

The launcher forwards arguments and streams to the separately installed
admin binary. Use `gran addon artifact --version` for the add-on version.
If you install the add-on in a different prefix, invoke
`granary-artifact-admin` from that prefix.

1. Publish the staged tree and retain its publication report. Mount its exact
   sequence in a private serving namespace with an independently trusted
   `--root-key`. Compare the startup `root=` to the signed publication root.
   Inspect that view for regular files and directories and verify native
   signatures before enabling its route. Use a distinct, empty backing
   directory inaccessible to the serving user when the mount is absent. Keep
   the verified mount alive through the advertised retention period. Repeat
   the checks after every remount.
   [Verified mounts](../../docs/operating-a-mount.md)
2. Run the admin executable under a separate operator identity. Give that
   identity write access to the catalog and its `receipts` and `selectors`
   directories. Set the group and directory permissions so the gateway can
   read the catalog through a read-only bind mount. Provision a separate
   authorization policy JSON file readable by the serving identity. Each
   record contains a `digest` string, a `scopes` array and, in 0.2, an optional
   `audiences` array. Generate a random token of 32 to 256 hex characters and
   pass its exact bytes by stdin to
   `granary-artifact-admin credential-digest`. Use that command's digest in
   the policy. Replace the policy atomically when changing grants.
3. Run the gateway and Caddy under the same unprivileged serving identity in
   the pilot. Start `granary-artifact-gateway CATALOG POLICY SOCKET` with a
   private runtime directory owned by that identity. Let the supervisor
   remove the old socket after confirming the gateway has stopped. Keep the
   gateway and the file roots private. Import `share/Caddyfile.release` in the
   site's configuration, then import the release snippet inside the TLS
   site block for each independently verified view.

   ```caddyfile
   import artifact_release RECEIPT_ID BLAKE3_ROOT READ_ONLY_MOUNT SOCKET
   ```

   Use the published receipt ID and the signed root prefixed by `blake3:`. The
   configured mount is trusted input. The gateway compares the route pin with
   the receipt on every admission and relies on the operator to establish the
   mount-to-root binding. Keep Caddy's origin file handler behind authorization.
   [Caddy forward authentication](https://caddyserver.com/docs/caddyfile/directives/forward_auth)
4. Register a validated receipt with
   `granary-artifact-admin register CATALOG RECEIPT.json`. Choose it with
   `granary-artifact-admin select CATALOG SCOPE ADAPTER NAME EXPECTED_REVISION RECEIPT_ID`.
   Start at revision zero. Use `status CATALOG SCOPE ADAPTER NAME` to read
   the current revision and ID. Roll back by selecting the retained previous
   receipt at the current revision. Keep serving the same immutable
   `/releases/RECEIPT_ID/FILE` paths during selector changes. The pilot
   selector is a local operator interface.

Since version 0.3, the gateway accepts the scoped token as an HTTP Bearer credential or as the
password for the fixed HTTP Basic username `granary` through the TLS edge.
Install the Caddy release snippet supplied with the gateway bundle to enable Basic authentication.
Set up the [Nix binary cache](adapters/nix/README.md) or the
[APT archive](adapters/apt/README.md) with its native credential file.
Use separate tokens and scopes. The pilot disables HTTP response caching.
Keep the receipt contract provisional while qualifying the supported
platforms and service lifecycle.
[RFC 7617](https://www.rfc-editor.org/rfc/rfc7617)

The gateway matches `/releases/RECEIPT_ID/` literally and decodes percent
escapes in the artifact path once. For example, APT can send `%2b` for `+`
and `%7e` for `~`. Slashes between path components must be literal. Each
decoded component must be nonempty, differ from `.` and `..`, and contain
only ASCII letters, digits, or `._-+=~`.

For an opt-in Linux service deployment, use the [systemd instructions](systemd.md)
to install and start the 0.4 units. The handoff and restart checks below
can also run inside a disposable Linux mount namespace.

## Reproduce the mixed-version check

Build version 0.1.0 and 0.2.0 in separate checkouts with the package script.
They come from the pilot's local commits `c91ee96` and `eb480a3`, which were
not published; ask the maintainer for those source snapshots. Run the following in a disposable Linux
mount namespace with `/dev/fuse`, mount privileges, `strace`, `setpriv`,
Python 3, OpenSSL and curl built with HTTP/2. Supply trusted, local binaries.
The fixture creates a disposable loopback MinIO store, publishes and verifies
two signed releases, starts Caddy and both installed gateway versions, and
writes JSON results and the file-operation trace. Keep external networking
disabled during the run.

```sh
python3 scripts/artifact-gateway-lab.py \
    --old-bundle /binaries/addon-0.1.0.tar.gz \
    --new-bundle /binaries/addon-0.2.0.tar.gz \
    --gran /binaries/gran --granary-server /binaries/granary-server \
    --minio /binaries/minio --caddy /binaries/caddy \
    --results /output/compatibility
```

Use the resulting `compatibility.json` to compare binary and output hashes,
HTTP statuses and file operations against the two pinned views. The check
covers upgrade and downgrade with a retained catalog, a hard gateway restart,
selector rollback, scope and audience policy, warm-path revocation and loss
of a mount. Fleet request savings use the separate fleet benchmark.

## Reproduce the native-client check

Use the same disposable Linux environment with Nix 2.34.6, APT, `dpkg-deb`
and GnuPG installed. Build the 0.2.0 and 0.3.0 pilot bundles from the unpublished local commits
`eb480a3` and `94b10d9`; ask the maintainer for those source snapshots. Build
[`granary-artifact-nix-check`](adapters/nix/README.md#check-a-staged-cache-without-publishing)
from this tree. Pass the qualified Nix as `--nix`, the `nix` executable in
its Nix store directory beside `nix-store`, as the publisher's `--nix-bin`
requires. Realize two different signed output paths in the local Nix
store. Each needs at least one dependency besides itself, because the
missing-dependency control removes one from its cache. Provide a file with
one trusted public key as `--nix-key`: the lab passes that one key to the
checker, so every object in both closures must verify against it. The lab
builds signed APT repositories in its own scratch space.

```sh
python3 scripts/artifact-native-clients-lab.py     --old-bundle /binaries/addon-0.2.0.tar.gz     --new-bundle /binaries/addon-0.3.0.tar.gz     --gran /binaries/gran --granary-server /binaries/granary-server     --minio /binaries/minio --caddy /binaries/caddy --nix /nix/store/HASH-nix-2.34.6/bin/nix     --nix-check /binaries/granary-artifact-nix-check     --store-path-a /nix/store/OUTPUT_A --store-path-b /nix/store/OUTPUT_B     --nix-key /staging/nix-public-key --results /output/native-clients
```

The lab requires `nix (Nix) 2.34.6`, the publisher's qualified client. It
reads each closure with the publisher's
`nix path-info --json --json-format 2 --recursive` command and stages an
uncompressed cache with the publisher's `nix copy` command. Before any
stock-client run, `granary-artifact-nix-check` must accept each cache, and
the publisher's own dry run and staging step on the same candidate must
plan the descriptor of the lab's answer and stage every object. The checker must then refuse copies with a missing
dependency, a tampered signature, an untrusted key and the other
candidate's descriptor, and refuse in its staging step a signed closure,
built in the lab, that holds the reserved name `lib/.gran-meta`. Stock Nix must then fetch each cache with
signatures required and register the closure the publisher planned. The
lab saves both path-info answers and records the checks, with both
descriptor IDs, under `nix_checks` in `native-clients.json`. It publishes
the checked caches through the existing pilot route.

The 0.2 binary establishes the Bearer-only control. Upgrading the gateway
enables stock clients on the retained catalog. Once native clients rely on
Basic authentication, keep a version supporting it available for gateway
rollback. A selector rollback to a retained release works with that gateway.

## Reproduce the verified mount handoff

Use the same disposable Linux environment as the compatibility lab. The
harness runs the serving process under an unprivileged identity and keeps
the original mount paths in a supervisor-owned directory. It checks the
signed root reported by a fresh pinned mount and reads a known file under a
timeout. It then binds the verified mount to a separate read-only serving
path and checks its identity. The empty directory underneath the serving
mount must be inaccessible to the serving identity. Bind source and
destination paths must be under directories controlled by the supervisor.
[Linux bind mount semantics](https://man7.org/linux/man-pages/man8/mount.8.html)

```sh
python3 scripts/artifact-deployment-lab.py     --bundle /binaries/addon-0.3.0.tar.gz     --gran /binaries/gran --granary-server /binaries/granary-server     --minio /binaries/minio --caddy /binaries/caddy     --results /output/deployment
```

The lab covers a wrong signed root, unbound routes, the GranaryFS mount
ownership lock, reuse of a source path after a crash, the privacy of the
serving underlay, remount verification and gateway restart. It starts the
0.3 gateway and Caddy in the test namespace. The [systemd lab](systemd.md#run-the-installation-lab) exercises the installed service on its target manager.

On Linux arm64, a static `aarch64-unknown-linux-musl` build of `gran`
passed core-only and co-installed CLI startup checks in Ubuntu 22.04,
Debian 12 and Ubuntu 24.04 containers. The GNU build made on Debian 13
required glibc 2.39 and started only in Ubuntu 24.04 among those images.
The same GNU add-on binaries started in all three userlands. This matrix
covers binary startup and integration with the optional CLI helper.
Older-kernel FUSE behavior and installed service lifecycle are separate
release gates.
