<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GranaryFS documentation

| Task | Guide |
|---|---|
| Try the CLI in a container | [Container quickstart](trying-a-container.md) |
| Install and run the native demo on Ubuntu | [Native Linux trial](#native-linux-trial) |
| Set up a development environment | [Development setup](dev-environment.md) |
| Use the `gran` command line | [Using the gran command line](cli.md) |
| Run a client mount | [Operating a mount](operating-a-mount.md) |
| Review changes for the next release | [Release notes](release-notes.md) |
| Follow read performance and artifact distribution work | [Read performance roadmap](read-performance-roadmap.md) |
| Configure and run the server | [Operating the server](operating-the-server.md) |
| See how mounts are planned to show new versions | [Plan for moving mounts](moving-mounts-plan.md) |
| See how one person is planned to choose the version of many machines | [Plan for remote control](remote-control-plan.md) |
| Measure the origin shield | [Origin shield benchmark](origin-shield-benchmark.md) |
| Choose how `gran publish` reaches the server | [Client publication configuration](client-publication-configuration.md) |
| Manage the publication authority | [Authority lifecycle](operating-the-authority-lifecycle.md) |
| Provision client credentials | [Client enrollment](operating-enrollment.md) |
| Recover after client disk loss | [Disk-loss recovery](operating-disk-loss-recovery.md) |
| Investigate client errors | [Logs and correlation IDs](operating-client-observability.md) |
| Grant temporary debug capture | [Local debug grants](operating-debug-grants.md) |
| Collect a support archive | [Support export](operating-support-export.md) |
| Contribute code | [Contributor guide](../CONTRIBUTING.md) and [coding standards](coding-standards.md) |
| Manage server processes in CI | [Server processes in CI](server-process-lifecycle.md) |
| Add a dependency | [Dependency policy](dependency-policy.md) |
| Understand the licence split | [Licensing rationale](licensing-rationale.md) |
| See which GranaryFS interfaces are versioned and why | [Versioned interfaces](versioned-interfaces.md) |
| Implement or audit signing and verification | [Signature forms](signature-forms.md) |

With the current [client and server packages](operating-the-server.md#install-the-server-package),
use `gran server demo` to start the demo.

## Native Linux trial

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

The client verifies the TLS pin and publisher signature and prints
the signed sample. Press Ctrl-C in the demo terminal to stop it.

Each restart prints a fresh card. Run `gran profile import --replace`, paste
the fresh trusted card, and press Enter and Ctrl-D. Review the new trust
settings, then type `yes` when prompted to replace the old profile.
If you control an earlier demo that occupies port 8443, stop it and rerun
`granary-server demo`.

To try the read-only mount on a host with FUSE available, keep the demo running.
Create `./mnt` in a directory you can write to and paste the mount command
printed during import. From another terminal in that directory, read
`./mnt/hello`, then run `gran umount ./mnt` before stopping the demo.
