# Build a local Debian package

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
and build dependencies gives a byte-identical `granary.deb`. The package is
dated at the commit time, or at `SOURCE_DATE_EPOCH` if you set it, and the
build maps its source, target and Cargo directories to fixed names in the
binaries. It refuses to run with `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` set,
because those would change the binaries.

To check this, commit your changes and run:

```sh
sh packaging/check-reproducible-deb.sh 0.0.1~trial
```

It builds the committed `HEAD` twice, each time in a new worktree and target
directory, and fails if the two packages differ or name a build-machine path.

On a compatible Linux machine, with `granary.deb` and its runtime
dependencies available, run:

```sh
sudo apt install ./granary.deb
gran --version
```

The package installs `gran` and `granary-server` under `/usr/bin` and the
Apache-2.0 and AGPL-3.0 licence texts under `/usr/share/doc/granary`.
Installation is passive. Starting the server and creating a trusted
connection profile are separate user actions.
