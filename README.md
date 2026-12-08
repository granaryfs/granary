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

Use `gran --help` to list commands, `gran help mount` or `gran mount --help`
for a command's options, and `gran --version` to identify the binary. The
short form of `--help` is `-h`. To pass a file named `--help` or `-h`
as an operand, use `./--help` or `./-h`. `gran thresh`, `gran harvest` and
`gran verify` also accept `--` before their operands (`gran verify -- -dir`).
`gran` with no command prints a short orientation and exits 2.

Pass `--quiet` (or `-q`) before the command to hide routine progress from
text logs on stderr. Use `--color auto|always|never` to style help output and to style
text logs sent to stderr. Auto uses color on a terminal unless `NO_COLOR` is
set to a nonempty value or `TERM` is `dumb`. Use `always` to override those
preferences for one run. JSON logs and log files are never colored.
Global options that take values accept both `--name value` and
`--name=value` before the command, as do `gran cat`'s options. Each global
option is given at most once, and a value option does not take another
global option as its value (`--log-file --quiet` is refused; write
`--log-file=--quiet` or `./--quiet`).

In an interactive terminal, `gran explore` opens a read-only palette of the
commands: type to filter, use the arrow keys to select and Tab to complete,
and press Enter or Shift-H for the selected command's help. Shift-I shows or
hides the command's details beside the list on a roomy terminal, or in full
on a compact one. Press `?` for shortcuts and Esc to go back or quit. The
palette runs no command and writes no file. It must run in the foreground,
with standard input and standard output on the terminal and `TERM` set to
a type other than `dumb`; otherwise it exits with status 2. Use
`gran explore --list` to print the command catalog, or
`gran explore --list overlay` for the overlay commands.

With `gran` on your `PATH`, load completions for the current shell:

| Shell | Setup |
| --- | --- |
| Bash | `eval "$(gran completion bash)"` |
| Zsh | Initialize completion with `autoload -Uz compinit && compinit`, then run `source <(gran completion zsh)`. |
| Fish | `gran completion fish \| source` |

In Bash, gran completes commands, options and option values, and leaves
file names to Bash's own file name completion, so a file name is
completed and quoted as it is for any other command. Bash 4 and later
offer no file names where gran expects a value such as `--color`; Bash
3.2 cannot turn that fallback off, so an unmatched value there may be
completed to a file name. In every shell, a word that starts with `-` is
completed as an option, and gran offers no file name for it even as the
value of an option that takes a file (Bash 3.2's own fallback still may):
complete a file whose name starts with `-` as `./-name`, or after `--` for
`gran thresh`, `harvest` and `verify`. Bash completion ignores a
redirection such as `2>/dev/null` that starts a word.

For automatic loading, save the Zsh script as `_gran` in an `fpath`
directory before running `compinit`, or save the Fish script as
`~/.config/fish/completions/gran.fish`.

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
