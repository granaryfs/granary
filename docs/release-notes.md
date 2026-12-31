<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Release notes

## Unreleased

`gran server` opens the installed server's help. Use `gran server serve`
to start serving or `gran server --version` to check its version.
The server package recommends the client package. See
[Installing the server package](operating-the-server.md#install-the-server-package) ([#669]).

`granary-server --version` prints the installed server version, and
`granary-server --help` lists the server commands.

`gran version` now prints the client version followed by the server version
when it finds a server beside the client that it may start. A server that
cannot report its version is shown as `granary-server (version unknown)`.
`gran --version` and `gran -V` print only the client version.

`gran check cards` validates optional TOML writer settings in
`/etc/granary/writers/<organization>/<volume>.toml`. System and
named checks and read-only mounts compare added publisher keys with keys from other
organizations. See [Checking writer settings](operating-a-mount.md#checking-writer-settings).

Non-root users can keep volume cards and writer settings under
`granary/volumes` and `granary/writers` in their own configuration directory.
Read-only `gran mount`, named `gran check cards`, `gran newest` and
`gran card new --from` check both the system and user locations and refuse
duplicate names or publisher keys shared by different organizations.
See [Mount by name](operating-a-mount.md#mount-by-name).

Writable `gran mount` and `gran recover` now identify a refused commit when
its journal was lost or replaced with an older copy. If other unpublished
changes remain, the printed command lets you consent to publishing those
changes without the named commit. See [An older copy of the mount state](operating-disk-loss-recovery.md#an-older-copy-of-the-mount-state).

`gran mount`, `gran cat`, and `gran publish` accept `--cache-size` to
set the indexed object limit. The default is 10 GiB. Use `cache_size=` in
the `mount.gran` option list. See [Choosing a cache size](operating-a-mount.md#choosing-a-cache-size).

Read-only mounts prefetch manifest nodes during startup by default. This
applies to `gran mount`, direct foreground invocations of `mount.gran`, the
systemd mount unit, and `MountSession::open`. The temporary opt-outs are
`--no-manifest-prefetch` ([#246]),
`no_manifest_prefetch` alongside the required `foreground` in the helper's
`-o` list ([#246]), and
`GRANARY_NO_MANIFEST_PREFETCH=1` ([#246]). Library callers can temporarily
set `MountOpenOptions::manifest_prefetch` to `false` ([#246]).
These controls expire when the warm-cache issue ([#247]) closes or at the first
tagged release, whichever comes first. At that event,
`MountOpenOptions::manifest_prefetch` will be removed.
Callers using an explicit `MountOpenOptions` initializer must omit the
field then or pass `MountOptions` to `MountSession::open`. See
[Operating a mount](operating-a-mount.md#manifest-prefetch) for remount
and rollback instructions.

On a writable mount a file's time now moves when the file changes, so `make`,
`rsync` and `git` see the change. New files, directories whose entries change
and files that another writer changed get a new time too. Until now every
local change kept the time of the published version. See
[File times on a writable mount](operating-a-mount.md#file-times-on-a-writable-mount)
for the limits, among them: after a remount, build from clean.

Client diagnostics have new, shorter event names, such as
`client.mount.lazy_detach`. Log searches and alerts that use an earlier name
need the new one. Support bundles with earlier names can still be read, but an
older `gran` refuses a bundle with new names. See
[Diagnostic names](operating-client-observability.md#diagnostic-names) for each
earlier name and its replacement.

`gran newest example.com/tools` shows the newest version of a volume and its root ID,
without a mount and also with `--json`. Apart from log files, it changes no file. See
[Showing the newest version of a volume](cli.md#showing-the-newest-version-of-a-volume).
With `--saved-minimum` it prints the lowest version that `gran mount` still accepts as the
newest one, and asks no server.

The Debian package installs `gran-boot@.service`, which mounts a volume from its card at
`/gran/<organization>/<volume>` when the machine starts. It also makes the directories `/gran`
and `/var/cache/granary`. Nothing is enabled or started by itself. See
[Mount at boot](operating-a-mount.md#mount-at-boot).

`gran-mount@.service` now answers a system call that its filter does not allow with an error.
Until now, systemd 239 killed `gran` while it looked for the reason of a failed start, so the
log did not have it. If you installed the unit by hand, install it again and run
`systemctl daemon-reload`.

`gran mount` now looks at the mount table again directly before it attaches the volume. If
something was mounted at the mountpoint while the server answered, the command ends with
"already a mount point".

When `gran publish` creates a signing key, it now shows the public key with the
`ed25519:` prefix, ready to paste into `--root-key`. A script that reads the
`generated publishing key` line must expect the prefix and must not add it
again. See [Connection cards for readers](operating-the-server.md#connection-cards-for-readers).

`gran publish` packs one bin at a time for direct and authority-backed publication,
including when a saved publication needs to be packed again. So does `gran recover`
when it prepares a replacement for a retained publication or rebases a selected
prepared root. Writable-mount sync and
recovery that finishes the writable journal through the sync engine keep all compressed
objects until upload.

Bin-by-bin packing reads the new data once to check it and compute an upper bound on
the number of bins in the new table, then again to pack it. If the upper bound exceeds
the table limit or the readers refuse it, one more read and compression pass gives the
exact bin count. The table limit is checked against that count before the readers see it.
If a later read finds that a local object is gone or damaged, the message names it and
this attempt publishes no version.

`gran status` shows what the mounts of this machine are doing, also when one hangs or its
process was killed, and names the next command. With `--json` and its exit code it can feed
a monitoring system. Mounts of an earlier version are shown as unknown. See
[Seeing what the mounts are doing](operating-a-mount.md#seeing-what-the-mounts-are-doing).
The record that `gran umount` needs for a dead mount has a new first line. This version
accepts the one of the version before it, but that version refuses the new one. So use the
newer `gran umount` for a mount by name whose process has ended.

The client no longer waits for the disk after each object that it stores in its
cache. This makes a first mount faster on disks with a slow `fsync`. A power cut
can remove or damage recently cached objects. The client downloads them again
when it needs them, so a server must be reachable then. See
[The cache after a power cut](operating-a-mount.md#the-cache-after-a-power-cut).

`granary-artifact-nix-release` now publishes through a publication authority by
default, with an enrolled client certificate. To publish to a server without one,
as before, add `--publish-mode legacy-server`. If a run with an authority stops,
repeat the same command: it finishes the same release. This version cannot continue
a run that an older version of the tool began, and that release may have landed. So
first finish such a run with the older version, or find out whether it landed, as the
guide of that version describes. Only then start again with a new `--output-dir`.
The option `--writer-dir` is removed, because each run now has its own store in its
output directory. Remove the option from your scripts. See
[Publish through a publication authority](../addons/artifact-distribution/adapters/nix/README.md#publish-through-a-publication-authority).

The CLI no longer reads `GRANARY_BENCH_MANIFEST_PREFETCH`. Use the
explicit opt-out to measure a prefetch-off baseline.

After a crash with a lost file sync reply, a writable mount or `gran recover`
can now finish the saved changes from the original store when it can verify
them. Recovery checks for work that already landed before publishing anything
again. If the required evidence is missing, recovery keeps the store and stops.
This version can read older writable stores. An older version refuses a store
containing a version 3 ownership record, which holds the new saved registration
evidence.
See [When the answer to a file sync was lost](operating-disk-loss-recovery.md#when-the-answer-to-a-file-sync-was-lost).

[#246]: https://github.com/granaryfs/granary/issues/246
[#247]: https://github.com/granaryfs/granary/issues/247

[#669]: https://github.com/granaryfs/granary/issues/669
