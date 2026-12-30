# Build packages

## Build the client packages

Use native x86_64 or arm64 GNU/Linux, the Rust toolchain pinned in
`rust-toolchain.toml` with `rust-src`, a C compiler, musl tools, CMake,
pkg-config, Python 3.11 or newer, `readelf`, curl and `shasum`. Install the musl
target for the build machine.

| Build machine | Command |
| --- | --- |
| x86_64 | `rustup target add x86_64-unknown-linux-musl` |
| arm64 | `rustup target add aarch64-unknown-linux-musl` |

Run the build from the repository root.

```sh
sh packaging/build-client-packages.sh
```

The command writes `granary-client.deb` and `granary-client.rpm` in the
directory where you ran it. On x86_64 it also writes
`granary-client-rhel7.rpm`, with release `0.el7` and the systemd 219
drop-in. After upgrading the system from RHEL 7.9 to RHEL 8 or later, install
the ordinary RPM with `sudo dnf install ./granary-client.rpm`. Until then,
the RHEL 7 RPM keeps its drop-in in place and mounts continue to use it.
The ordinary RPM has release `1` and conflicts with systemd before 235.
All packages use the same static `gran` built by that invocation.
The package version comes from `gran --version`. See the mount guide for
[installation and upgrades](../docs/operating-a-mount.md#install-the-client-package).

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
sh packaging/check-reproducible-client-packages.sh
```

The check builds the committed `HEAD` in two fresh worktrees with separate
target directories. It compares every package's bytes, reads every payload,
checks the installed program's ELF architecture and linkage, and scans the
extracted files and maintainer scripts for the known build paths. Relative
`GRANARY_NFPM_ARCHIVE` and `GRANARY_NFPM_BINARY` paths are relative to the
directory where you run the command.

The package-format tests need `ar`, `bsdtar`, `rpm` and `sha256sum`. Version-order tests
report a skip when their comparison tool (`dpkg` or `rpm`) is missing.

```sh
python3 -I packaging/test-client-packages.py -v
```

The tests use nFPM and read real package files. A stand-in supplies the
build output, including the link command and completion output. This lets
the tests run on macOS arm64 as well as Linux. Package-manager installation,
systemd and FUSE require Linux.

## Build a local Debian package

Use a native Debian build environment and the Rust toolchain pinned in
`rust-toolchain.toml`. Install `build-essential`, `cmake`, `pkg-config` and `dpkg-dev` in the build environment. The commands below use Debian 13 arm64. The build script also
recognizes the native amd64 toolchain.

From the repository root, run:

```sh
sh packaging/build-deb.sh 0.0.1~trial
```

Supply the Debian version you want in the package metadata. The build uses
the locked release dependencies and writes `granary.deb` in the directory
where you ran it, replacing a previous output after a successful build.
It derives shared-library dependencies from the two staged executables.

The build is reproducible: building the same commit with the same toolchain
and build dependencies gives a byte-identical `granary.deb`. This needs:

- a clean checkout, because the build includes uncommitted changes
- no Cargo configuration file or environment variable that changes the build
  profile, the linker or the compiler wrapper

The package is dated at the commit time, or at `SOURCE_DATE_EPOCH` if you set
it, and the build maps its source, target and Cargo directories to fixed names
in the binaries. It sets its own compiler flags. It refuses to run with
`RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` set, and Cargo ignores compiler flags
from a Cargo configuration file or from `CARGO_BUILD_RUSTFLAGS`.

To check this, commit your changes and run:

```sh
sh packaging/check-reproducible-deb.sh 0.0.1~trial
```

It builds the committed `HEAD` twice, each time in a new worktree and target
directory, and fails if the two packages differ, or if the package names the
directories of either build, the Cargo home or the rustup home.

On a compatible Linux machine, with `granary.deb` and its runtime
dependencies available, run:

```sh
sudo apt install ./granary.deb
gran --version
```

The package installs `gran` and `granary-server` under `/usr/bin` and the
Apache-2.0 and AGPL-3.0 licence texts under `/usr/share/doc/granary`. It also
installs `gran-boot@.service`, which mounts a volume from its card, and makes
`/gran` and `/var/cache/granary` if nothing has that name.
Installation starts and enables nothing. Starting the server, creating a trusted
connection profile and [enabling a volume at boot](../docs/operating-a-mount.md#mount-at-boot)
are separate user actions. Removing or purging the package leaves mounts, cards,
caches and enabled services in place.

For the optional systemd 219 mount drop-in, see [RHEL 7 (systemd 219)](../docs/operating-a-mount.md#rhel-7-systemd-219).

## Build the static client archive

`granary-client-x86_64-linux.tar.gz` holds a static `gran`, the two systemd units
and a drop-in for systemd 219, the mount guide, the Apache-2.0 license and the
third-party notices. The
[mount guide](../docs/operating-a-mount.md#install-the-static-client-archive) says
how to install it.

Use x86_64 Linux and the Rust toolchain pinned in `rust-toolchain.toml`. On
Ubuntu 24.04, install `build-essential`, `musl-tools`, `file` and Python 3.11 or
newer, and add the target:

```sh
rustup target add x86_64-unknown-linux-musl
```

From the repository root, run:

```sh
sh packaging/build-client-archive.sh
```

It writes the archive and `granary-client-x86_64-linux.tar.gz.sha256` in the
directory where you ran it. CI's `lint` job runs the same script.
Before the files appear, `check-client-archive.py` reads the archive back. It
fails if a file is missing, extra, repeated or different from its source, if an
entry has another order, owner, mode or time, if the packed `gran` is not a
static x86-64 program, or if the notices do not match it.

The archive is reproducible under the same conditions as the Debian package. To
check this, commit your changes and run:

```sh
sh packaging/check-reproducible-client-archive.sh
```

It builds the committed `HEAD` twice and fails if the two archives or their
checksum files differ, or if the archive names the directories of either build,
the Cargo home or the rustup home.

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
