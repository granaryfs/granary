<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GranaryFS

GranaryFS is a distributed filesystem for software distribution. Its goal is one
namespace, mounted at the same path on every machine in an organisation, where
publishing a new version of a large tree is atomic and reuses the grains
(content-addressed chunks) the volume already has. It takes its inspiration
from AFS and shares no code or wire protocol with it.

It is built for teams that ship build outputs, toolchains and other immutable
software trees to many machines, often with each build output at its own
read-only path, and that today copy those trees to every machine as archives.
You publish a tree once as a signed version of a named **volume**. Clients
mount the volume and fetch file data on read into a local cache. Mounts are
read-only by default; writable mounts publish changes back through the
server's publication authority.

**Status: pre-release (0.0.1).** The CLI and any formats or protocols still in
development may change.

- Clients mount on Linux today, read-only or writable. The `gran` CLI also
  builds and runs on macOS, without mounting.
- Each server names its own volumes. An administrator can install connection
  cards on Linux machines, so that each of them can mount a volume read-only by
  the same name, by default at `/gran/<organization>/<volume>`. See
  [Mount by name](docs/operating-a-mount.md#mount-by-name). Server discovery is
  exploratory.
- A read-only mount serves the publication selected at startup until you
  remount it. Use `--seq` to select a specific publication.
- A read-only mount handles up to four filesystem requests at a time, but only
  one of them can read file data. A writable mount handles one request at a time.
- Files keep their type, size, executable bit and symlink target. Mode, owner
  and timestamps are synthesised by the client. On a writable mount a file's
  time moves when it changes; see
  [File times](docs/operating-a-mount.md#file-times-on-a-writable-mount).
- The Linux artifact pilot tracks qualification of manual failover between
  endpoints serving a pinned release. [#175](https://github.com/granaryfs/granary/issues/175)
  Automated regional replication is exploratory.
- Operators can configure an origin shield for standalone, read-only S3
  serving. It uses one signed release, chosen at server start. The open issue
  tracks publishing the benchmark and reproducing the results from a clean
  release checkout.
  [Origin shield setup](docs/operating-the-server.md#origin-shield)
  · [#199](https://github.com/granaryfs/granary/issues/199)
- Conservative collection of unreferenced data is tracked for qualification on
  a disposable store. [Milestone #13](https://github.com/granaryfs/granary/milestone/13)

## Roadmap

### Completed

- **Run a native Linux trial.** The trial is available on Ubuntu 24.04 amd64.
  Install the package, start the loopback demo, import its connection card,
  and read a signed sample on the same host.
  [v0.0.1-trial.1 prerelease](https://github.com/granaryfs/granary/releases/tag/v0.0.1-trial.1)
  · [Walkthrough](#native-linux-trial)
  · [Milestone #7](https://github.com/granaryfs/granary/milestone/7)

  Trial acceptance passed on the released package.
  [#129](https://github.com/granaryfs/granary/issues/129)

- **Interactive `gran explore`.** The read-only terminal console shows command
  help and server volume status and can verify a local store or cache.
  [Milestone #5](https://github.com/granaryfs/granary/milestone/5)
- **Correct `gran recover` outcomes.** Recovery preserves pending refusal
  reports across interruptions, retries failed delivery and suppresses repeats
  after durable acknowledgement. The delivery guarantee is documented.
  [Milestone #6](https://github.com/granaryfs/granary/milestone/6)
  · [#108](https://github.com/granaryfs/granary/issues/108)

- **Browse published revisions in `gran explore`.** Open a chosen published
  sequence in a terminal without mounting it, with trust and history
  indicators, folder navigation and on-demand file previews.
  [#93](https://github.com/granaryfs/granary/issues/93)
  · [Milestone #9](https://github.com/granaryfs/granary/milestone/9)

### Next

1. **Scale volumes to millions of files.** Measure where publishing and
   mounting fail as file counts, folder sizes, new data and history grow. Then
   reduce repeated checks of unchanged data and bound the memory that publishing
   needs.
   [#369](https://github.com/granaryfs/granary/issues/369)
2. **Serve concurrent verified reads.** Check bounded concurrency and
   independent cancellation while preserving coherent open views and keeping
   cached reads and metadata responsive during blocked cold reads.
   [Milestone #15](https://github.com/granaryfs/granary/milestone/15)
   · [#217](https://github.com/granaryfs/granary/issues/217)
3. **Common mount paths.** Linux machines can already mount a configured
   read-only volume at `/gran/<organization>/<volume>`, such as
   `/gran/example.com/tools`. Next, mount these volumes when the machine starts,
   and keep trying while a server cannot be reached.
   [Milestone #25](https://github.com/granaryfs/granary/milestone/25)

### Planned

- **Pilot versioned read-only mounts.** Establish the Linux baseline and
  qualify opt-in access to newer signed publications through `latest` and to
  retained sequences through `@seq`. Check coherent open traversals, refusal
  of unverified or conflicting heads and stale reporting when the mount
  serves last-verified data during an outage. Ordinary read-only mounts stay
  pinned.
  [Milestone #8](https://github.com/granaryfs/granary/milestone/8)
  · [#132](https://github.com/granaryfs/granary/issues/132)
- **Qualify read performance on Linux.** Reproduce cold, warm and sparse
  reads of signed, pinned artifacts. Check output correctness, compatibility and
  resource limits, and record rollout decisions for read and cache changes.
  [Milestone #10](https://github.com/granaryfs/granary/milestone/10)
- **Pilot opt-in Linux artifact distribution.** Qualify pinned HTTPS releases
  with stock Nix and APT clients using their native trust checks. Rehearse
  rollout, rollback, manually switched read endpoints and restoration of a
  single active publication authority.
  [Milestone #11](https://github.com/granaryfs/granary/milestone/11)
- **Baseline hardening and operator consistency.** Verify safe directory
  iteration, fix shared behavior and validation needed for release, record
  compatibility decisions, and verify the advisory consistency check and
  required CI on the candidate.
  [Milestone #12](https://github.com/granaryfs/granary/milestone/12)
- **Retain versions and qualify conservative collection.** Define retention,
  release and rollback guarantees. Audit which data remains reachable and
  verify that collection preserves retained publications and data still in use
  when operations overlap or fail on a disposable store.
  [Milestone #13](https://github.com/granaryfs/granary/milestone/13)
- **Qualify a sustainable release.** Record whether a pinned read-only Linux
  release meets the gates for packages, provenance, support, upgrade and
  rollback, restoration, endurance and required CI.
  [Milestone #14](https://github.com/granaryfs/granary/milestone/14)
- **Native mount feasibility.** Use filesystem mechanisms provided by the
  target operating system. Evaluate Windows SMB routing and containment, FSKit
  packaging, entitlements and helper communication, and the macOS inbox NFS
  client's per-user identity and cache behavior.
  [Milestone #16](https://github.com/granaryfs/granary/milestone/16)
  · [#227](https://github.com/granaryfs/granary/issues/227)
- **Enrolled authentication.** Map verified credentials to stable request
  identities. Check compatibility with existing mutual TLS enrollment, explicit
  method choice, rotation, recovery, revocation and per-identity resource limits.
  [Milestone #17](https://github.com/granaryfs/granary/milestone/17)
- **Enrollment and support versioning.** Define and verify format changes before
  persistent OIDC or Kerberos enrollment. Check coexistence with v1, restore and
  refusal of rollback that would lose revocations or retired identities.
  [Milestone #18](https://github.com/granaryfs/granary/milestone/18)
- **First OIDC login.** Qualify one provider for human sign-in through the API
  and CLI. Check token binding, stable identity, replay protection, recovery and
  revocation on disposable fixtures.
  [Milestone #19](https://github.com/granaryfs/granary/milestone/19)
- **Portable verified reader.** Build an internal reader for native clients
  that verifies pinned snapshots, looks up directory entries and reads exact
  byte ranges. Check cancellation and consistent views during concurrent reads.
  [Milestone #20](https://github.com/granaryfs/granary/milestone/20)
- **Owner-only macOS FSKit.** Qualify a signed, read-only FSKit mount on one
  Apple silicon macOS build. Check installation, authenticated helper
  communication, a verified snapshot pin and isolation from a second login.
  [Milestone #21](https://github.com/granaryfs/granary/milestone/21)
  · [#234](https://github.com/granaryfs/granary/issues/234)
- **Protected volume reads.** Qualify authority-managed ACLs and groups for a
  signed read-only volume with one publisher. Check access on each metadata and
  data fetch, cache isolation, audit, revocation and recovery with two callers.
  [Milestone #22](https://github.com/granaryfs/granary/milestone/22)
- **Managed Kerberos SMB and owner-only Windows.** Qualify the Windows inbox
  SMB client on one managed Windows 11 x64 build against an authority-hosted
  read-only endpoint. Check signed data, Kerberos session binding, reconnect and
  refusal behavior. Protected or shared use requires enforced SMB 3.1.1
  encryption.
  [Milestone #23](https://github.com/granaryfs/granary/milestone/23)
  · [#240](https://github.com/granaryfs/granary/issues/240)
  · [#241](https://github.com/granaryfs/granary/issues/241)
- **Shared read-only qualification.** Verify per-caller access and cache
  isolation on one Linux mount, then on a shared Windows SMB mount with
  encryption and downgrade refusal. Record what would justify revisiting shared
  macOS mounts.
  [Milestone #24](https://github.com/granaryfs/granary/milestone/24)

- **Operate a durable publishing service.** Linux authority setup and recovery
  are documented. A full walkthrough from publisher enrollment through signed
  publication, revocation and recovery has no milestone yet. Tracked work
  covers [enrollment and revocation](https://github.com/granaryfs/granary/milestone/17)
  and [manual authority restoration](https://github.com/granaryfs/granary/issues/175).
- **Server discovery and cells.** Exploratory, with no milestone yet. A cell
  could let clients find an organization's servers through DNS SVCB records and
  trust them through a pinned Ed25519 cell key.
  [Common mount paths](https://github.com/granaryfs/granary/milestone/25) do not
  depend on it.
- **Shared-write ACLs.** Exploratory, with no milestone yet. Directory ACLs
  would control what independently enrolled writers can change on a volume.
- **Broader Active Directory integration.** Exploratory, with no milestone yet.
- **Volume quotas.** Exploratory, with no milestone yet. Operators could set
  per-volume storage limits.
- **Automated regional replication.** Exploratory, with no milestone yet.
  Replicas could serve reads near clients, with writes handled in one home
  region for each volume.
- **AFS migration and AFS/NFS gateways.** Exploratory, with no milestone yet.
  Ideas include validating `gran harvest` on mounted AFS trees, a read-only AFS
  gateway and an NFS gateway for older Unix systems.
- **BSD mounts.** Exploratory, with no milestone yet. A possible route uses the
  operating system's stock NFS client.

Linked milestones describe tracked outcomes and their acceptance checks.
Items without a milestone of their own are exploratory or tracked only in part.
Links within those items point to the related work already tracked.

## How it works

```text
source tree --gran publish--> grains (FastCDC, BLAKE3 ids) packed into bins
                              + a signed root for the new version
                                        |
                            granary-server (in-memory or S3 store,
                                        |   publication authority)
                                        v
             gran mount (local cache) / gran cat --> files on read
```

`gran` splits each file at content-defined boundaries. Each piece is
a grain (a content-addressed chunk) of at most 2 MiB. The target average is
256 KiB. Only the last grain of a file can be smaller than 128 KiB.
Grains are named by their BLAKE3 hash and stored compressed in bins.
A publish reuses grains the volume has already published instead of
uploading them again. Each publish adds a numbered root for the whole tree,
signed with the volume's Ed25519 publisher signing key. Publishing is atomic:
a version becomes visible whole or not at all. A client reads a version's
manifest, fetches the grains it needs and checks each against its hash. A
mount keeps fetched data in its local cache; `gran cat` uses one when given
`--cache-dir`.

**Trust.** Every mount names how it trusts the data: the publisher's public
key (`--root-key`), a pinned manifest root, or the server itself. Writable
mounts and machine-wide mounts (a systemd unit or `--allow-other`) require the
publisher's public key. Reads need no client certificate; writes through the
publication authority need an enrolled TLS client certificate and the
publisher's private signing key. `gran cat` checks the publisher signature
only when it has the publisher's public key: from `--root-key`, or from a
saved profile.

<a id="try-granary"></a>

## Try GranaryFS

Run the public demo with Podman. With Docker, use `docker run`.

```sh
podman run --rm --network none ghcr.io/granaryfs/granary:demo-b2b46a78a2d7
```

The demo starts a temporary in-memory server inside the container, publishes
a signed sample, and reads it back over TLS. It does not mount a filesystem.
[GitHub package](https://github.com/granaryfs/granary/pkgs/container/granary)

The [container quickstart](docs/trying-a-container.md) shows how to use your
own files and [demo a GranaryFS filesystem mount](docs/trying-a-container.md#demo-a-granary-filesystem-mount).

With the current [client and server packages](docs/operating-the-server.md#install-the-server-package),
use `gran server demo` to start the demo.

### Native Linux trial

On Ubuntu 24.04 amd64, download `granary.deb` and `SHA256SUMS` from the
[v0.0.1-trial.1 prerelease](https://github.com/granaryfs/granary/releases/tag/v0.0.1-trial.1).
To verify the download, run `sha256sum -c --ignore-missing SHA256SUMS` in the
download directory.

In one terminal, install both binaries and start the demo.

```sh
sudo apt install ./granary.deb
granary-server demo
```

Leave the demo running and copy its complete connection card. Use the card
printed by your demo or obtain it in person or over an existing trusted
channel. The demo binds to loopback, so run the client on the same machine.

In a second terminal, start the import.

```sh
gran profile import
```

Paste the card, then press Enter and Ctrl-D. Check the displayed fingerprints
against the trusted source. Then read the sample.

```sh
gran cat example@demo hello
```

The client verifies the TLS pin and publisher signature and prints the sample.
Press Ctrl-C in the demo terminal to stop it.

Each restart prints a fresh card. Run `gran profile import --replace`, paste
the fresh trusted card, and press Enter and Ctrl-D. Review the new trust
settings, then type `yes` when prompted to replace the old profile.
If you control an earlier demo that occupies port 8443, stop it and rerun
`granary-server demo`.

To try the read-only mount on a host with FUSE available, keep the demo running.
Create `./mnt` in a directory you can write to and paste the mount command
printed during import. From another terminal in that directory, read
`./mnt/hello`, then run `gran umount ./mnt` before stopping the demo.

### Build from source

For a native build, install Rust with rustup and run this from the repository
root. The checkout selects the pinned toolchain. See
[development setup](docs/dev-environment.md) for native build tools.

```sh
cargo run --locked -p granary-cli -- thresh README.md
```

This prints the content identifier and length of each grain in the file. It
runs locally without a server. The following command builds the `gran` client
and the `granary-server` binary.

```sh
cargo build --locked -p granary-cli -p granary-server
```

Use `gran --help` to list commands and `gran help <command>` for a command's
options. Global options go before the command. Shell completion, output and
option-parsing details are in [Using the gran command line](docs/cli.md).

## Read a published volume

`gran cat` reads one file of a published version and writes it to stdout. With
`--root-key`, it also checks the publisher signature:

```sh
gran cat software bin/tool --endpoint https://granary.example:8443 \
  --pin "$PIN" --root-key "$PUBLISHER_KEY" > tool
```

Here `PIN` holds the server's `sha256/...` TLS key pin and `PUBLISHER_KEY` the
volume's `ed25519:...` publisher public key, never the private signing key.
Output is written as each grain is verified, so check the exit status: after a
failure, `tool` may hold only the start of the file.

`gran profile import --name example card.txt` saves a public connection card,
which carries the endpoint, TLS pins and publisher public key, as a named
profile. A card names one volume. If the card names `software`,
`gran cat software@example bin/tool` then reads with those settings and always
checks the publisher signature. A card is not signed, and it supplies both the
TLS pins and the public key that signatures are checked against, so import
cards only from a trusted source. The [native Linux trial](#native-linux-trial)
shows how to get a card from the loopback demo.
`gran mount` takes its connection and trust options explicitly, or for a
read-only mount from a card that an administrator installed. See
[Mount by name](docs/operating-a-mount.md#mount-by-name).

## Run a server or mount a volume

The server serves over TLS with an in-memory or S3-backed object store. Its
publication authority runs on Linux and coordinates publication and writable
mounts. [Operating the server](docs/operating-the-server.md) ·
[Authority setup and recovery](docs/operating-the-authority-lifecycle.md)

Mounts default to read-only. A writable mount uses a local overlay and requires
an initialized authority volume with a published base, enrolled client TLS
credentials, and the matching publisher signing key. Mounting requires Linux
with access to `/dev/fuse`. For unprivileged mounts, install the FUSE mount
helper (`fusermount3` on systems with the `fuse3` package). The Linux build uses
the pure-Rust FUSE backend and needs no libfuse C library.
[Operating a mount](docs/operating-a-mount.md) ·
[Client enrollment](docs/operating-enrollment.md)

See the [documentation index](docs/README.md) for development setup,
troubleshooting, recovery and command-line guides.

## Layout

| crate | what it does | licence |
|---|---|---|
| `granary-core` | pure logic — formats, chunking, protocol types. No I/O, no tokio, no clocks | Apache-2.0 |
| `granary-vfs` | the portable manifest-reading engine: snapshot indexing, grain reads, attribute construction (`no_std`); the base for clients beyond Linux | Apache-2.0 |
| `granary-cli` | the `gran` command-line binary — a thin shell over `granary-client` | Apache-2.0 |
| `granary-client` | the client library: publish, harvest, resolve, cache, mount sessions | Apache-2.0 |
| `granary-dir-stream` | the raw directory reader: directory records over a held descriptor, read without naming the directory by path | Apache-2.0 |
| `granary-fuse` | the FUSE shim (Linux) | Apache-2.0 |
| `granary-net` | HTTP transport plumbing and TLS configuration for both sides | Apache-2.0 |
| `granary-store` | object-store adapters — bins and the root CAS | Apache-2.0 |
| `granary-server` | TLS server, verified ingest and publication authority | **AGPL-3.0-or-later** |
| `granary-artifact-distribution` | the optional artifact distribution add-on: release catalog tool, access gateway, Linux view supervisor, Nix release publisher and cache checker | Apache-2.0 |
| `granary-bench`, `granary-conformance`, `granary-sim` | the dedup benchmark harness, the differential oracle for the FUSE reader, and the deterministic simulator | Apache-2.0 |

The workspace also has `xtask`, which only runs the checks of the repository.

The server is AGPL-3.0-or-later. The client and shared crates are Apache-2.0.
Each file's SPDX identifier states its licence. See
[LICENSING.md](LICENSING.md) and the
[licensing rationale](docs/licensing-rationale.md).

## Contributing

Run the [local checks](CONTRIBUTING.md#run-the-local-checks) to test a change.
The [contributor guide](CONTRIBUTING.md) covers pull requests, review and sign-offs.
To use the [issue forms](.github/ISSUE_TEMPLATE), open **Issues** in this
repository and select **New issue**. Open a design proposal before changing an
on-disk format or the wire protocol so we can discuss compatibility. Read the
[dependency policy](docs/dependency-policy.md) before adding a dependency.
Report vulnerabilities through the [security policy](SECURITY.md).
