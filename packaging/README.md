# Build packages

## Build the client and server packages

Use native x86_64 or arm64 GNU/Linux, the Rust toolchain pinned in
`rust-toolchain.toml` with `rust-src`, a C compiler, musl tools, CMake,
pkg-config, Python 3.11 or newer, GNU binutils, curl and `shasum`. Install the musl
target for the build machine.

| Build machine | Command |
| --- | --- |
| x86_64 | `rustup target add x86_64-unknown-linux-musl` |
| arm64 | `rustup target add aarch64-unknown-linux-musl` |

Run the build from the repository root.

```sh
sh packaging/build-packages.sh
```

The command compiles the dependencies once. It builds the programs themselves a
second time to [check their signature code](#check-the-signature-code-of-the-programs).
It writes `granary-client.deb`, `granary-client.rpm`, `granary-server.deb` and
`granary-server.rpm` in the directory where you ran it.
It also writes `granary-client.cdx.json` and `granary-server.cdx.json` beside the
packages. Each CycloneDX 1.6 SBOM describes the binary and its linked parts.
Its scope is the executable inside the package. The other installed files
are outside that scope.
Run one build at a time. Another build that uses the same target directory
or writes to the same directory can mix its files with yours. `check-reproducible-packages.sh`,
described below, builds in directories of its own.
Use `sh packaging/build-client-packages.sh` for only the client or
`sh packaging/build-packages.sh server` for only the server.
On x86_64 a client build also writes
`granary-client-rhel7.rpm`, with release `0.el7` and the systemd 219
drop-in. After upgrading the system from RHEL 7.9 to RHEL 8 or later, install
the ordinary RPM with `sudo dnf install ./granary-client.rpm`. Until then,
the RHEL 7 RPM keeps its drop-in in place and mounts continue to use it.
The ordinary RPM has release `1` and conflicts with systemd before 235.
Each program is static and has its own third-party notices from its
linker output. The client version comes from `gran --version`. The server
version comes from Cargo's compiler-artifact record for `granary-server`.
The server RPM and DEB conflict with installed systemd versions
before 235, the release that added `StateDirectory=` and
`StateDirectoryMode=`. See the [client installation guide](../docs/operating-a-mount.md#install-the-client-package)
and the [server installation guide](../docs/operating-the-server.md#install-the-server-package).

The build downloads nFPM 2.49.2 on demand and caches its release archive
under `target/nfpm/`, or under `nfpm/` in `CARGO_TARGET_DIR` if you set that. It checks the pinned SHA-256 of the archive and of the
executable it runs. For offline builds, set `GRANARY_NFPM_OFFLINE=1` to use
the cache. Any non-empty value other than `0` enables offline mode.
You can also set `GRANARY_NFPM_ARCHIVE` to a copy of the release
archive or `GRANARY_NFPM_BINARY` to the executable from it. The same pins
apply to those inputs. The two-build check and the package tests below use
their own target directories, so set one of these two paths to run them
offline. The Rust build needs the pinned toolchain, target
and Cargo dependencies available locally when building offline.

The packages use `SOURCE_DATE_EPOCH` or the commit time for their dates.
Use a clean checkout and the same toolchain, build dependencies and Cargo
configuration for byte-for-byte rebuilds. Use Linux with `ar`, `bsdtar`,
`rpm`, `readelf` and `strings` installed for the two-build check.

```sh
sh packaging/check-reproducible-packages.sh
```

Pass `server` to check the server alone.
`sh packaging/check-reproducible-client-packages.sh` checks the client alone.
The check builds the committed `HEAD` in two fresh worktrees with separate
target directories. It compares the packages and SBOMs byte for byte and
scans the extracted files, maintainer scripts and SBOMs for the known
build paths. It checks each installed program's ELF architecture and linkage,
then compares its SHA-256 with the matching SBOM. Relative
`GRANARY_NFPM_ARCHIVE` and `GRANARY_NFPM_BINARY` paths start at the
directory where you run the command.

Add `--keep DIRECTORY` to keep the verified files. Choose a new directory
under an existing parent. A relative path starts at the directory where you
run the check. For example:

```sh
sh packaging/check-reproducible-packages.sh --keep release-packages
sh packaging/check-reproducible-packages.sh server --keep release-server
sh packaging/check-reproducible-client-packages.sh --keep release-client
```

The last line names the directory. It appears in one step after verification,
with mode `0755`, and contains only the checked files, with mode `0644`.
Without `--keep`, the checker discards both builds.

| File | x86_64 download | arm64 download |
| --- | --- | --- |
| Client DEB | `granary-client-VERSION-linux-amd64.deb` | `granary-client-VERSION-linux-arm64.deb` |
| Client RPM | `granary-client-VERSION-linux-x86_64.rpm` | `granary-client-VERSION-linux-aarch64.rpm` |
| Client RHEL 7 RPM | `granary-client-VERSION-el7-x86_64.rpm` | |
| Client SBOM | `granary-client-VERSION-linux-x86_64.cdx.json` | `granary-client-VERSION-linux-aarch64.cdx.json` |
| Server DEB | `granary-server-VERSION-linux-amd64.deb` | `granary-server-VERSION-linux-arm64.deb` |
| Server RPM | `granary-server-VERSION-linux-x86_64.rpm` | `granary-server-VERSION-linux-aarch64.rpm` |
| Server SBOM | `granary-server-VERSION-linux-x86_64.cdx.json` | `granary-server-VERSION-linux-aarch64.cdx.json` |

`VERSION` uses the Cargo form, for example `0.1.0-alpha.1`. The checker reads
each verified package's version metadata and requires all packages in the
run to agree with each other and with the SBOMs. The package builders use
fixed filenames for local installation.

The package-format tests need `ar`, `bsdtar`, `rpm` and `sha256sum`. Version-order tests
report a skip when their comparison tool (`dpkg` or `rpm`) is missing.

```sh
python3 -I packaging/test-client-packages.py -v
```

The tests use nFPM and read real package files. A stand-in supplies the
build output, including the two link commands and client completion output. This lets
the tests run on macOS arm64 as well as Linux. Package-manager installation,
systemd and FUSE require Linux.

## Build the static client archive

The static client archive holds `gran`, the two systemd units
and a drop-in for systemd 219, the mount guide, the Apache-2.0 license and the
third-party notices. The
[mount guide](../docs/operating-a-mount.md#install-the-static-client-archive) says
how to install it.

Use native x86_64 or arm64 GNU/Linux and the Rust toolchain pinned in
`rust-toolchain.toml`. On Ubuntu 24.04, install `build-essential`, `musl-tools`,
`binutils`, `file` and Python 3.11 or newer. Add the target for the build machine.

| Build machine | Command | Archive |
| --- | --- | --- |
| x86_64 | `rustup target add x86_64-unknown-linux-musl` | `granary-client-VERSION-linux-x86_64.tar.gz` |
| arm64 | `rustup target add aarch64-unknown-linux-musl` | `granary-client-VERSION-linux-aarch64.tar.gz` |

From the repository root, run:

```sh
sh packaging/build-client-archive.sh
```

It writes the archive and its `.sha256` file in the directory where you ran it.
The top-level folder has the same name as the archive with `.tar.gz` removed.
CI's `lint` job runs the same script.
Before the files appear, `check-client-archive.py` reads the archive back. It
fails if a file is missing, extra, repeated or different from its source, if an
entry has another order, owner, mode or time, if the packed `gran` is not a
static program for the architecture in the archive name, or if the notices do
not match the program and its musl target.

The archive is reproducible under the same conditions as the packages. To
check this, commit your changes and run:

```sh
sh packaging/check-reproducible-client-archive.sh
```

It builds the committed `HEAD` twice for the host. Each build must produce one
archive for that host. The check fails if the archives or checksum files differ,
or if the archive names the directories of either build, the Cargo home or the
rustup home.

To keep the verified archive and checksum together, run:

```sh
sh packaging/check-reproducible-client-archive.sh --keep release-archive
```

`third-party-notices.py` lists the packages named in the linker command of
`gran`. The license texts come from the sources of those packages.
`LICENSE-musl-1.2.5` is the `COPYRIGHT` file of musl 1.2.5, the C library that
the Rust toolchain links into a static program. If a new toolchain brings
another musl, the build stops until you replace that file and the version in
the script.

To add a file to the archive, install it in `build-client-archive.sh`, list it
in `FILES` in `check-client-archive.py` and in the expected list in
`test-client-archive.py`. In the mount guide, add it to the table and to the
steps for installing and removing.

## Check the signature code of the programs

`build-static-client.sh` links both programs a second time and runs
`check-signature-code.py` on them. The script finds the GranaryFS functions that
can reach Ed25519 or RSA code. It also finds those that reach ECDSA, ML-DSA or
the code that all algorithms share without rustls, rustls-webpki or rcgen. A
path through a generic function of these three with a GranaryFS type still
counts, because our code can be inlined there. The build fails if one is not on
its lists. It also fails if an entry no longer has a use, so remove the entry
together with the use. `ALLOWED` holds the `object_store` client, the ML-DSA-87
key of the server's loopback identity and the signature checks of Nix narinfo
files. Each entry names every signature function that it admits. `KNOWN` holds
the uses that an open issue removes. Add nothing to `KNOWN`.

The script has these limits:

- It cannot see which curve or ML-DSA parameter set a function uses. Below
  rustls, rustls-webpki and rcgen, P-256 and P-521 look like P-384, and
  ML-DSA-44 and ML-DSA-65 look like ML-DSA-87. The handshake and signature tests
  must refuse those.
- It misses a new algorithm constant inside an allowed caller.
- A function that the compiler inlined counts as a part of its caller. So a new
  use inside a listed caller passes if it ends at the same signature function.
- If a GranaryFS function calls through a pointer or a trait object that it was
  given, the check names the function that chose the target, not the caller.
- It knows four functions of AWS-LC that sign and verify, and does not look
  further into that C code, which names every algorithm.
- It gives no line for a signature function that only rustls, rustls-webpki or
  rcgen reach, if only a path around them counts, or for functions that only call
  each other.
- It misses a table of functions that starts in the middle of a section. The
  compiler gives each table a section of its own. It also misses an entry that
  counts from itself if the first entry of its table names no function.
- It does not notice signature code that it has no name for, such as our own or
  that of a new package. Only review finds that.
- The second link must load the same code and data as the released program. That
  comparison leaves out the address where the program starts and the size of its
  zeroed memory (`.bss`).
- The container and macOS programs are not checked. `cargo deny` covers only
  their packages.

The script also accepts the Nix adapter programs and the command that builds
them. No build checks those programs yet. They get the check when CI builds them.

## Software bills of materials

`sbom.py` writes a CycloneDX 1.6 JSON software bill of materials for one static
GranaryFS binary. Its only supported input is one build by
`build-static-client.sh`, with one target and one target directory. Run it
directly after that build with the executable that the build linked and Cargo's
output. It refuses an executable that Cargo reused, that is not in the release
folder of its target, or that the linker did not write into `deps/` beside it.
The path of the target directory must be plain ASCII.
It lists the parts named to the linker. A part on this list
may contribute no code to the final executable. The list omits build-time
crates and covers only the binary itself.

Run `sh packaging/build-packages.sh` to write both SBOMs. The builder calls
`sbom.py` while Cargo's output is available and publishes the SBOMs with the
packages.

The writer accepts the known linker arguments and checks each linked crate's
build-script messages. Only zstd-sys, aws-lc-sys and blake3 may report native
inputs. Each named archive must be a regular file in the script's output
directory, with symbolic links refused. LLVM libunwind carries the Rust
toolchain version as provenance, and the linker command must use the
toolchain's own copies of it and of musl. Only parts from crates.io get checksums and
package URLs. The AWS-LC license is stated at its crate, `aws-lc-sys`.

## Make a release

Set up the GitHub `release` environment with the owner as a required reviewer.
Allow deployments from `main` only. Enable immutable releases for the repository.

In GitHub Actions, run **release** on `main`. Wait for the x86_64 and arm64
builds, reproducibility checks and container installation tests. The **assemble** job
summary gives the commands to sign and push the annotated tag for the built
commit. Check that GitHub verifies the signature, then have the owner approve
the `release` deployment. The workflow publishes a GranaryFS prerelease.
Assembly checks that the SHA-256 of `gran` in each static archive matches the
client SBOM of that architecture, which also covers its client DEB and RPM and,
on x86_64, the RHEL 7 RPM. All four SBOMs are release downloads and appear in
`SHA256SUMS`.

For a GranaryFS package or static client archive, run
`gh attestation verify FILE --repo granaryfs/granary --predicate-type https://cyclonedx.org/bom`
with the downloaded filename. A successful check shows that this repository's
workflow bound the SBOM to that file.

For a rehearsal, reject the deployment once every other job has passed, so that
no old run waits for approval. The workflow can use the
`Unreleased` notes to reach approval. Publication requires notes headed by the
release version.

If publishing stops, open **Releases** and inspect the release and the failed
step. If the final check failed after publication, the prerelease is public
and the draft is gone. Do not rerun the job. If the prerelease is wrong,
proceed with the next version.

Keep any draft while investigating. A retry refuses a tag with an existing
release or draft. To retry from scratch, confirm the draft belongs to the failed
run and remove that draft in GitHub while keeping the signed tag. Rerun the
failed job and approve it again.

To run the installation tests locally with Docker and a verified package folder,
run `sh packaging/test-install-packages.sh release-packages` from the checkout
that built the packages. It installs the packages for this machine, and tests
CentOS 7 on x86_64 only.
