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
- Each server names its own volumes; the shared namespace below is planned.
- A read-only mount serves the version it mounted until you remount it.
- The mount handles one filesystem request at a time.
- Files keep their type, size, executable bit and symlink target. Mode, owner
  and timestamps are synthesised by the client.
- There is no replica or proxy tier yet, and no reclamation of unreferenced
  stored objects.

## Roadmap

### Available

- **Run a native Linux trial.** The trial is available on Ubuntu 24.04 amd64.
  Install the package, start the loopback demo, import its connection card,
  and read a signed sample on the same host.
  [v0.0.1-trial.1 prerelease](https://github.com/granaryfs/granary/releases/tag/v0.0.1-trial.1)
  · [Walkthrough](#native-linux-trial)
  · [Milestone #7](https://github.com/granaryfs/granary/milestone/7)

  Trial acceptance passed on the released package.
  [#129](https://github.com/granaryfs/granary/issues/129)

### Active

- **Correct `gran recover` outcomes.** Preserve recovery's pending refusal
  reports across interruptions and document when a report counts as delivered.
  [Milestone #6](https://github.com/granaryfs/granary/milestone/6)
  · [#108](https://github.com/granaryfs/granary/issues/108)

### Next

1. **Pilot versioned read-only mounts.** Opt in to newer signed publications
   through `latest` and read a retained sequence through `@seq`.
   Ordinary read-only mounts stay pinned.
   [Milestone #8](https://github.com/granaryfs/granary/milestone/8)
   · [#132](https://github.com/granaryfs/granary/issues/132)
2. **Browse published revisions in `gran explore`.** Choose a revision and
   browse its folders and preview files in a terminal without mounting it.
   [Milestone #9](https://github.com/granaryfs/granary/milestone/9)
   · [#93](https://github.com/granaryfs/granary/issues/93)

The mount pilot's baseline measurement can run alongside the native trial.
Revision browsing can proceed independently of the pilot.

### Planned

- **Operate a durable publishing service.** Set up a Linux authority, enroll a
  publisher, publish a signed tree, and rehearse revocation and recovery.
- **Mount volumes at the same path across machines.** A cell is an
  organisation's naming domain. Clients find its servers through DNS SVCB
  records and pin its Ed25519 key. A named volume can appear at a path such as
  `/gran/example.com/<volume>/`.
- **Retain and restore published versions.** Give retained roots names under
  `.gran/snapshots/` and roll back by republishing an earlier root.
- **Reclaim unused storage.** Collect unreferenced data while preserving
  retained publications and data still in use.
- **Enforce shared-volume permissions.** Use directory ACLs to control what
  independently enrolled writers can change on a shared volume.
- **Support enterprise sign-in.** Integrate Kerberos and Active Directory.
- **Set volume quotas.** Give operators per-volume storage limits.
- **Serve reads in more regions.** Put read-only replicas near clients and
  serve each volume's writes from one home region.
- **Support AFS migration.** Validate `gran harvest` on a mounted AFS tree.
  Provide a read-only AFS gateway and an NFS gateway for older Unix systems.
- **Mount on more operating systems.** Add macOS (FSKit) and Windows
  (WinFsp or ProjFS) clients, and FUSE mounts on the BSDs.

[Milestones](https://github.com/granaryfs/granary/milestones) track issues and
acceptance checks for each scheduled outcome.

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
`gran mount` takes its connection and trust options explicitly.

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
| `granary-bench`, `granary-conformance`, `granary-sim` | the dedup benchmark harness, the differential oracle for the FUSE reader, and the deterministic simulator | Apache-2.0 |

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
