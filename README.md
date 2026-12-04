<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Granary

Granary is a distributed filesystem for software distribution. It uses a global
namespace and content-addressed storage. A publish makes a complete version of
a tree available atomically. On Linux, clients can mount published trees through
FUSE and opt into writable mounts backed by the publication authority.

Granary takes inspiration from AFS.

**Pre-release.** The CLI and any formats or protocols still in development may
change.

## Try Granary

Run the public demo with Podman. With Docker, use `docker run`.

```sh
podman run --rm --network none ghcr.io/granaryfs/granary:demo-b2b46a78a2d7
```

The demo starts a temporary server inside the container, publishes a signed
sample, and reads it back over TLS.
[GitHub package](https://github.com/granaryfs/granary/pkgs/container/granary)

The [container quickstart](docs/trying-a-container.md) shows how to use your
own files and [demo a Granary filesystem mount](docs/trying-a-container.md#demo-a-granary-filesystem-mount).

For a native build, install Rust with rustup and run this from the repository
root. The checkout selects the pinned toolchain. See
[development setup](docs/dev-environment.md) for native build tools.

```sh
cargo run --locked -p granary-cli -- thresh README.md
```

This prints the content identifier and length of each chunk in the file. It
runs locally without a server. The following command builds the `gran` client
and the `granary-server` binary.

```sh
cargo build --locked -p granary-cli -p granary-server
```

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
troubleshooting, and recovery guides.

## Layout

| crate | what it does | licence |
|---|---|---|
| `granary-core` | pure logic — formats, chunking, protocol types. No I/O, no tokio, no clocks | Apache-2.0 |
| `granary-vfs` | the portable manifest-reading engine: snapshot indexing, grain reads, attribute construction (`no_std`) | Apache-2.0 |
| `granary-cli` | the `gran` command-line binary — a thin shell over `granary-client` | Apache-2.0 |
| `granary-client` | the client library: publish, harvest, resolve, cache, mount sessions | Apache-2.0 |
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
