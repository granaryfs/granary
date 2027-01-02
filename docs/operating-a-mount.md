<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Operating a GranaryFS mount

A GranaryFS mount is **Linux-only** and **long-lived**. It defaults to read-only;
`--writable` opts into authority-backed writable admission. This page is
for whoever runs one: the trust decision it forces, what `allow_other` actually
gives away, what "the mount is up" does and does not mean, and how to recover one
that has wedged.

This page does not restate why a mount's trust contract
and its synthesised attributes were chosen;
it tells you what
to type and what it costs.

## Preserving overlay recovery evidence

Stop all volume users and preserve the complete store, including
`publications/`. Discard publishes nothing, so if you need files that were not
published, first copy them out of the store as described in
[B5: landed residual collision](operating-disk-loss-recovery.md#b5-landed-residual-collision),
working on a copy of the store. That extraction needs the inventory that
`gran recover` prints with some `RecoveryConflict` refusals. If you do not have
that inventory and still need the files, keep a complete copy of the store and do
not run discard on that copy.

Use the scope digest S from `overlay/<S>/<V>` or the B5 inventory. Run both commands against the store
you intend to retire. A healthy, unclaimed overlay refuses discard. An
existing discard claim lets you retry the same tuple.

```sh
gran overlay discard --plan --store-dir "$STORE" --scope "$S" --volume "$V"
gran overlay discard --store-dir "$STORE" --scope "$S" --volume "$V" \
  --writer "$W" --journal-incarnation "$I" \
  --acknowledge-unsynced-loss --acknowledge-may-land
```

Use the exact printed S, V, W and I. The first acknowledgement gives up
replaying local changes into writable service. The second acknowledges that
an earlier send can still land. After a durability or output failure, repeat
discard with the same tuple. `OverlayDiscardPending` fences the original
store even while the live tree remains in place. `OverlayArchived` means the
tree moved. Both retain the writer, grant and publication evidence.

For both forms of discard, exit 0 confirms that the command wrote and
flushed the result row. An operational refusal returns exit 1. Discard
attempts to report the refusal as a redacted `overlay.discard_refused`
JSON record on stderr even if writing the terminal diagnostic fails or
times out. A caller with a broken stderr can still use the exit status.
Discard help (`gran overlay discard --help` or `gran help overlay discard`)
writes to stdout and returns exit 0, also when the reader has already gone.
Invalid arguments print one line to stderr that names the problem (a missing,
repeated or unknown option, or an invalid value, by option name) and points
to `gran overlay discard --help`, return exit 2, and never echo the values
given; logging options placed before
`overlay` are refused the same way, even with `--help`. Both messages are
best effort.

Reconcile with the same tuple and the authority's retained endpoint,
TLS pins and credential context. Supply at least one publisher public key
with `--publisher-key`. Repeat the flag to trust multiple keys. Supply the
TLS client certificate and key when required.

```sh
gran overlay reconcile --store-dir "$STORE" --scope "$S" --volume "$V" \
  --writer "$W" --journal-incarnation "$I" \
  --endpoint "$ENDPOINT" --pin "$PIN" --credential-context "$CONTEXT" \
  --publisher-key "$PUBLISHER_KEY"
```

Read a classified landing at the reported sequence through a separate read
cache using the [archived-store read procedure](#finishing-a-journal-with-explicit-recovery).
Exit 0 with no rows settles the archive's late-publication risk.
With `OverlayArchiveUnresolved`, use an independently verified published
sequence and keep the late-publication acknowledgement in force. Rerun when
missing authority evidence becomes available. If writing or flushing the rows
fails, reconcile refuses `OverlayDiscardDurability`; retry with the same tuple.
For a local refusal, resolve the local evidence problem first.
`OverlayArchiveRemoteIntegrity` calls for administrator investigation before
writable continuation. Use a separate fresh store and cache for writable
service, with its own writer and grant, bootstrapped from the verified current
head.

## The command

```
gran mount <organization>/<volume> [mountpoint] [--cache-dir <path>] [--cache-size <size>] [--allow-other] [--seq N]

gran mount <volume> <mountpoint>
  --endpoint <url> --pin sha256/...
  (--root-key ed25519:<64 hex> | --manifest-root <algo>:<hex> | --trust-server)
  --cache-dir <path> [--cache-size <size>]
  [--seq N] [--uid N] [--gid N] [--allow-other] [--reset-floor] [--force]
  [--no-manifest-prefetch]

# Writable admission (native invocation only):
gran mount <volume> <mountpoint> --writable
  --endpoint <url> --pin sha256/... --root-key ed25519:<64 hex>
  --key-seed <existing-private-file> --store-dir <explicit-local-store>
  --client-cert <file> --client-key <private-file> --credential-context <principal-context>
  --cache-dir <explicit-cache> [--cache-size <size>] [--commit-on-sync] [--reset-floor]
  [--shutdown-bound <seconds>] [--uid N] [--gid N] [--force]
```

The store directory for a writable mount must have mode `0700` to protect unpublished file contents. Running `chmod 700 <store-dir>` does not take back what other local users have already read or still hold open.

Exit codes: **0** clean · **1** runtime failure · **2** usage error · **3**
unmounted, but the cache could not be closed cleanly · **4** a writable mount's
shutdown stopped at its bound or by a signal after the first stop request, everything kept · **5**
fenced. "Stopping a writable mount" below has the full table.

The ownership and sequence options work as follows. `--uid`/`--gid`
set the owner every synthesised attribute reports, defaulting to the mounting
process — root, under the systemd unit. **On read-only mounts, `--seq N` pins a specific root sequence
and skips the freshness floor comparison** — the floor answers a STORE
lying about where the head is, and an operator naming a sequence is not that. That
exemption is load-bearing: it is the documented escape hatch from a floor a
stranger poisoned. See the `StaleHead` note near the end for when to reach for it
and what it costs.

A plain volume name requires `--cache-dir`. Choose a missing or empty
directory, or an existing cache for this origin. A symlink to the directory
or a mount point of another filesystem is fine. If a new ext4 filesystem
contains `lost+found`, use an empty folder inside it.

Even with `--force`, GranaryFS refuses a cache or writable `--store-dir` if
it resolves to the same directory as the mountpoint or if one directory
contains the other. The check follows symlinks and accounts for directories yet
to be created. Different spellings in case-insensitive directories (such as
ext4 casefold) and bind-mount aliases can pass this check. Opening files through
the mount could make the FUSE worker wait for itself.

Without a `granary-cache` marker, GranaryFS accepts only what can remain
before the first writer stages the marker. Any subset of `objects/`, `txn/`,
`index/`, `anchors/` and `roots/` may exist as real, empty directories.
`lock` may exist as an empty regular file with exactly one link. Anything
else, including `.DS_Store`, `lost+found` or a staged marker in `txn/`,
causes a refusal. If another writer is starting, retry after it finishes
initializing the cache.

**Do not delete a cache that has lost its marker.** Its saved minimum
versions protect against replay of an old version. You can point
`--cache-dir` at a new, empty folder, but that cache starts without the
saved minimum versions.

Use a cache path whose ancestors and cache contents can be modified only by
trusted users. For a cache path that is a symlink, protect both the path to the
link and the path to the target. Check filesystem ACLs as well as Unix mode bits,
including extended ACLs on macOS.

GranaryFS checks the resolved root's Unix owner and mode bits. The owner must be
the running user or root, and the group and other write bits must be clear. The
running user also needs access to create and update the cache files. GranaryFS
requests `0700` when creating a cache root. The cache writer sets `lock`
and `guard` to `0600`. An existing root keeps its mode. A `0755` cache can
still expose its contents to other local users. For a private cache, restrict
the directory's mode and check ACLs that could grant additional access.

On upgrade, an existing `0775` cache now refuses to open. For a cache you own
under a trusted path, `chmod go-w` clears the write bits and preserves its saved
freshness floors. Use a cache owned by the service user when switching accounts.
For example, running as root against an ordinary user's cache fails the owner
check. Preserve the [shared and mount-private freshness floors](#if-a-mount-refuses-to-start-with-stalehead)
when migrating a cache. A fresh cache starts without either saved floor.

The same rules apply to the optional cache in `gran cat` and `gran publish`.
`gran verify` also needs permission to read the cache's lock file, so run it as
the cache owner if another account previously relied on group or other read
permissions.

`gran mount` runs in the foreground until the mount stops. `--foreground` is
optional for both read-only and writable mounts.

## Mount by name

Install one card from a trusted source in
`/etc/granary/volumes/<organization>/<volume>.card` for the machine, or in
`granary/volumes/<organization>/<volume>.card` under your own configuration
directory. GranaryFS uses absolute `$XDG_CONFIG_HOME` first and absolute
`$HOME/.config` as the fallback. Without either, it uses the system files alone.
A card is unsigned.
[`gran card new`](operating-the-server.md#connection-cards-for-readers) writes
one for an existing server.
Use a domain your organization controls and put that organization and
volume in the card. GranaryFS compares publisher keys across the cards
and writer settings in both locations used for the lookup. Whoever hands out keys must keep
each key to one organization.

Use at least two lowercase domain labels, separated by dots, with no
final dot. Each label has 1–63 ASCII letters, digits or hyphens and starts
and ends with a letter or digit. The last label starts with a letter.
Use the `xn--` spelling for international names. The domain has at most
253 bytes. The volume is a single lowercase label of up to 63 bytes
using letters, digits or hyphens, with no hyphen at either end. The pair
may use at most 226 bytes after systemd escaping. The slash counts as
one byte and each hyphen inside a name counts as four.

The `/etc/granary/volumes` and `/etc/granary/writers` trees, including their
files and directories and the `/etc/granary` directory above them, must belong
to root. The server's own files under `/etc/granary/tls` belong to its service
user.
Your configuration directory's `granary` folder and the directories and files
in its `volumes` and `writers` trees must belong to your effective user. These
directories and files must give group and others no write access. Use real
directories and regular files. On macOS, remove any extended ACL entry that
grants access. GranaryFS traverses the directories
above each `granary` folder using ordinary path resolution, which can follow
symbolic links, and starts its ownership, mode and ACL checks at `granary`.
The card holds one unbroken card line, with optional surrounding whitespace.

For ordinary non-root invocations, read-only `gran mount`, named `gran check cards`,
`gran newest` and `gran card new --from` use both locations. The effective UID
selects the user. If the path to the user's `granary` folder names
`/etc/granary` or a directory under it, only the system location is used.
When run as root, including through `sudo`, these commands use
only `/etc/granary` for cards and writer settings. GranaryFS refuses set-ID
execution. `gran prepare-mount` and the boot service use `/etc/granary` only.
When both locations have a card for the same name,
GranaryFS refuses the lookup and names both files.

After installing a card or writer settings in your own configuration folder,
check the volume by name before mounting it again. For example, run
`gran check cards example.com/tools`. To scan all system cards and writer
settings after installing them under `/etc/granary`, run `gran check cards`.
Both commands check the files without contacting the server or opening a
mountpoint or cache. The system scan reports refusals in cards and writer
settings and exits with status 1 if it finds a refusal or has no files to check.
A named check warns about unreadable or damaged files in other organizations. Run the check
after installation is complete so it reads the intended set of files.

`gran newest example.com/tools` then asks the server for the newest version, also
while the volume is mounted. See
[Showing the newest version of a volume](cli.md#showing-the-newest-version-of-a-volume).

On Linux, when root omits the mountpoint for a manual read-only mount by name,
`/gran` must already exist. GranaryFS creates missing directories below it
before contacting the server. A new organization directory has mode `0755`
and a new volume directory has mode `0500`. These directories stay after an
error or an unmount. Each directory in the default path must belong to root
and other users must be unable to write to it, even with `--force`. Every user
must be able to search `/gran` and the organization directory. An explicit
mountpoint must already exist and can be outside `/gran`.

```sh
gran mount example.com/tools
```

The default root cache is `/var/cache/granary/example.com/tools`. To mount by
name, you must be able to list each `volumes` and `writers` directory that exists.
This includes `/etc/granary/writers` when it exists. You must also be able to search
(enter) the selected organization's directories and read its card and any writer
settings file. Missing `granary`, `volumes`
and `writers` directories count as empty in a named lookup. A directory that
exists and cannot be checked at those levels causes a refusal. Unreadable files
and directories of other organizations give a warning and do not stop a mount by name.

With `gran mount example.com/tools ./tools`, the cache defaults to
`granary/example.com/tools` under absolute
`$XDG_CACHE_HOME`, or under `$HOME/.cache`. Before creating the default
cache, GranaryFS checks that it neither overlaps nor contains the mountpoint.
GranaryFS creates the default cache directory with mode `0700`. It refuses
a symbolic link, another owner, or a cache
directory that gives group or others access. The directories above it
may belong to root. They must give group and others no write access, unless
they have the sticky bit. The refusal names the directory that is
wrong. Use `--cache-dir` to choose another directory. Use `--allow-other` to let other local users read.

For a personal card in the default configuration directory, install it
and mount at a directory you own.

```sh
config="$HOME/.config/granary"
install -d -m 0700 "$config" "$config/volumes" "$config/volumes/example.com"
install -m 0600 tools.card "$config/volumes/example.com/tools.card"
gran check cards example.com/tools
mkdir -p ./tools
gran mount example.com/tools ./tools
```

Several mounts can show the same source. Compare the mountpoint and the
`user_id=` in the mount options. A root mount has `user_id=0`.

```sh
findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS --mountpoint /gran/example.com/tools
```

A read-only mount keeps the publication it selects at startup. Use
`--seq N` with N from a trusted release record to serve the same
publication on several machines. It selects publication N and skips
comparison with the saved minimum. If the address, pins or publisher
key in a card change, the old cache is refused. Check with the publisher
that the change is right. A new or emptied cache has no saved minimum. On
the first start with a new cache, use `--cache-dir` and `--seq N` with N
from a trusted release record. Keep `--cache-dir` on later starts, which
otherwise use the default cache again.

Use `gran umount /gran/example.com/tools` to stop the mount. The same
command removes it after its serving process was killed or crashed. It then
prints `gran umount: detached; shutdown outcome unavailable` and exits
with 1, because the process can no longer report its result.

A source such as `example.com/tools` is only a label. So `gran mount` gives
each mount a random number, which the mount table shows as `max_read=`, and
saves a record of it in `/run/granary-umount`, or in
`/run/user/<uid>/granary-umount` for other users. The number lies above every
read limit of Linux and changes no reads. It has 30 random bits, so two mounts
with the same number are very unlikely, but not impossible. If the record of a
mount by name cannot be saved, the mount does not start. Other mounts start with
a warning, and `gran status` cannot tell later whether their process has ended.
After a crash, `gran umount` removes a mount by name only if

- the serving process has ended,
- the record belongs to exactly this mount, and
- no file is open in it and no other mount is on top of it or inside it.

Otherwise it unmounts nothing and names the reason. A process that still runs
but does not answer must be ended first. Run the command as the user who
mounted, in the same mount namespace. It refuses

- a mount that reached the host from the namespace of a service,
- a mount of another user, also for root,
- a mount of a user whose `/run/user/<uid>` was removed at the last logout,
- a mount whose process was killed in the moment before it saved the record, and
- a mount of an older `gran`, which has neither the number nor a record.

The first line of the record is `granary-mount-v2`. This `gran umount` also takes a dead
mount by name whose record starts with `granary-mount-v1`, which the version of `gran`
before this one wrote, if everything else in the record is as expected. That version
compares the whole record, so its `gran umount` refuses a dead mount by name of this version
and says that it is not the one that `gran mount` recorded. Run the newer `gran umount`
then. The older one still removes a dead mount without a name. A mount whose process still
runs can be ended with both versions.

An administrator removes the mounts in this list by hand. Check that the
process has ended and that the only row at the mountpoint belongs to the
mount you intend to remove.

```sh
findmnt -rn -o SOURCE,FSTYPE,OPTIONS --mountpoint /gran/example.com/tools
umount -- /gran/example.com/tools
findmnt -rn -o SOURCE,FSTYPE,OPTIONS --mountpoint /gran/example.com/tools
```

These limits remain after a crash:

- Root and the user who mounted could copy the number into another mount on
  purpose. They can unmount either of them anyway.
- For users other than root, `fusermount` does the unmount and takes only the
  path. If another program of that user or root puts an unused mount there in
  the moment before it runs, that mount is removed. A mount in use stays.
- For root, `gran umount` makes up to ten `umount2` calls with `MNT_EXPIRE` and
  checks the mount before each. A mount that already carries an expiry mark is
  removed if it takes the place in the moment between any of these checks and the
  next call. The mark can come from another program. It can also come from an
  earlier call of the same `gran umount`, if that mount was already in this place
  once before and went away again. A mount in use stays.
- If `gran umount` says that its expiry mark can still be on the mount, the next
  call with `MNT_EXPIRE` by any program removes that mount if the mark is still
  on it and nothing uses it. Any use of the mount takes the mark off.

### Checking writer settings

A card can have optional settings in
`/etc/granary/writers/<organization>/<volume>.toml` or in
`granary/writers/<organization>/<volume>.toml` under the user's configuration
directory. The card and writer settings may be in different locations. GranaryFS
refuses two writer settings files for the same name and names both files. Apply
the same ownership, mode, symlink and access-list rules as for cards.
See [Mount by name](#mount-by-name) for which files and directories users
must be able to access.

A file is UTF-8 TOML, at most 64 KiB. Put every setting at the top level.
Unknown settings, tables and repeated setting names are refused. Every file needs
`credential-context`, `key-seed`, `client-cert` and `client-key`.

```toml
# /etc/granary/writers/example.com/tools.toml
credential-context = "build"
key-seed = "/etc/granary/keys/tools.seed"
client-cert = "/etc/granary/keys/client.crt"
client-key = "/etc/granary/keys/client.key"
store-dir = "/var/lib/granary/tools"
cache-dir = "/var/cache/granary/tools"
overlay-cap = "8GiB"
construction-workspace = "1GiB"
publisher-keys = []
```

The context uses 1–255 ASCII letters, digits, periods, underscores or hyphens.
Use absolute paths for the three files and for the optional `store-dir` and
`cache-dir`. Paths cannot contain control characters or Unicode line or paragraph
separators, even when written with escapes. Keep the seed and private key in
their own files.

The two sizes are optional. Quote a whole number without leading zeros
followed immediately by `KiB`, `MiB`, `GiB` or `TiB`. The minimum
`overlay-cap` is 44938292 bytes, so the smallest value you can write is
`"43886KiB"`. The `construction-workspace` must be from 1 GiB through
16 GiB and equal a whole number of MiB.

A read-only mount by name checks the whole selected writer settings file before
connecting. An invalid file stops the mount from starting. Mount, publish and
recovery commands still get their operating paths, credential context and sizes
from their existing sources.

The optional `publisher-keys` is a list of strings. Each key is `ed25519:`
followed by 64 lowercase hexadecimal digits. An empty list adds no keys.
Listing a key again has no effect on the comparison. The checks compare the card's
key and any added keys with cards and added keys of every other
organization, including organizations with only a writer settings file.
A shared key causes a refusal. The mount verifies releases using the card's key.

## Mount at boot

`gran-boot@.service` mounts a volume from its card at `/gran/<organization>/<volume>`
when the machine starts. One instance serves one volume. The
[client package](#install-the-client-package) installs the service.
[Below](#set-up-the-boot-service-from-the-archive) are the steps for the static archive.

1. Install the card as [Mount by name](#mount-by-name) says, and check it. The other
   commands of this section use the name of the service in `$unit`.

   ```sh
   sudo gran check cards example.com/tools
   unit="gran-boot@$(systemd-escape -- example.com/tools).service"
   ```

2. Set a trusted version for the first start. There is no saved minimum yet, so the server
   could offer an old version. Take the number from a trusted release record, here 41.

   ```sh
   sudo mkdir -p "/etc/systemd/system/$unit.d"
   printf '[Service]\nEnvironment="GRAN_SEQ=--seq 41"\n' | sudo tee "/etc/systemd/system/$unit.d/seq.conf"
   sudo systemctl daemon-reload
   ```

3. Enable and start the service.

   ```sh
   sudo systemctl enable "$unit"
   sudo systemctl start "$unit"
   ```

   `systemctl start` does not wait for the volume. Go on only when both commands work: the
   first reads a file you know, and the second prints the saved minimum, here 41. If they
   do not work after a minute, `journalctl -u "$unit"` says why.

   ```sh
   timeout 30 cat /gran/example.com/tools/README
   sudo gran newest example.com/tools --saved-minimum
   ```

4. Remove the setting and restart the service. It now mounts the newest version, and refuses
   one below the minimum.

   ```sh
   sudo rm "/etc/systemd/system/$unit.d/seq.conf"
   sudo systemctl daemon-reload
   sudo systemctl restart "$unit"
   ```

From systemd 220 on, `sudo systemctl enable --now "$unit"` enables and starts the service in
one step. `systemd-escape` gives the name of the instance, here `example.com-tools`. A hyphen
in a name becomes `\x2d`, so keep the name in quotes, as in the commands of this section. Two
organizations can each have a volume `tools`. Each one has its own service, cache and log.

The volume is read-only, `nosuid` and `nodev`. Every local user can read it and run its
programs. Without the mount, the directory is empty and only root can open it.

The service passes `--wait-for-server`. The machine can finish booting while the
service waits. When the server returns, the same process verifies the publication
and mounts the volume. The random pause between attempts is at most 300 seconds,
with request time in addition. Trust and data refusals still end startup, and
systemd keeps automatic restarts off.

For a manual read-only mount from a card, root can run
`gran mount example.com/tools --wait-for-server`. The wait uses the card as loaded
at startup. To apply new settings:

1. End this command and check that the mount is gone.
2. Follow steps 2 and 3 of [Change a card](#change-a-card). They move the old cache away,
   so the new one has no saved minimum yet.
3. Run `gran mount example.com/tools --wait-for-server --seq N` once, where `N` is the
   version you chose in step 2 there.
4. When `sudo gran newest example.com/tools --saved-minimum` prints `N`, end the command
   and run it again without `--seq`.

An active service can still be waiting. Find its waiting reason or recovery in
the journal and check the exact mountpoint and a known file before using the volume:

```sh
sudo journalctl -u "$unit" -n 30 --no-pager
findmnt -rn -o SOURCE,FSTYPE --mountpoint /gran/example.com/tools
timeout -k 5 30 cat /gran/example.com/tools/README
```

While waiting there is no mount row, and an ordinary user gets `Permission denied`
on the underlying directory. A readable volume has source `example.com/tools`,
type `fuse`, and a successful timed read. A disconnected mount can still have the
row and fail the read.

### Settings of one volume

Each setting is a drop-in of its own in `/etc/systemd/system/$unit.d`. It sets a variable
that the command of the service uses, so an update of the package can still change the
command. Run `sudo systemctl daemon-reload` afterwards, and restart the service. A start
alone changes nothing while it runs.

`seq.conf` mounts version 41 and skips the comparison with the saved minimum:

```ini
[Service]
Environment="GRAN_SEQ=--seq 41"
```

`cache-size.conf` limits the cache. See [Choosing a cache size](#choosing-a-cache-size):

```ini
[Service]
Environment="GRAN_CACHE_SIZE=--cache-size 20GiB"
```

`network.conf` waits until the network is up, for machines that get their address late.
The boot is then complete only after that. It waits only as well as the network service of
the machine does, for example `NetworkManager-wait-online.service`. Where none is enabled,
it does not wait:

```ini
[Unit]
Wants=network-online.target
```

### The directories

The package makes `/gran` and `/var/cache/granary` once, with mode `0755`, if nothing has
that name. If it cannot, it names the folder and leaves it to you. The service makes the
rest and refuses a directory with wrong rights.
[Making the directories for a mount at boot](cli.md#making-the-directories-for-a-mount-at-boot)
lists the rules.

- **A disk of its own** for the caches must hold `/var/cache/granary` as a whole. It
  needs an entry in `/etc/fstab` or a mount unit. The service waits for it. If it cannot be
  mounted, the start fails, and nothing is written to the directory below it. The same is
  true for `/gran`.
- **While a service starts or stops**, do not change these directories, and mount nothing
  on or above them. The service looks at them again directly before the mount, but in the
  very short moment after that, a change by root goes unnoticed.

### A service that needs the volume

The service is active as soon as `gran` runs. That is before the volume can be read, and
`After=` alone does not wait for it. A program that needs the volume has to look for itself.
This example starts its work when the volume can be read, and ends when the volume is gone.
It waits in its main process, so the boot goes on.

`/usr/local/sbin/build-with-tools`:

```sh
#!/bin/sh
# Runs the work while the volume can be read.
name=example.com/tools
# A file that every version of the volume has.
known=README
work=/usr/local/bin/build

readable() {
    # The mount table never blocks. A read can, so it has a time limit.
    [ "$(findmnt -rn -o SOURCE,FSTYPE "/gran/$name")" = "$name fuse" ] &&
        timeout -k 5 30 cat -- "/gran/$name/$known" > /dev/null 2>&1
}

until readable; do sleep 2; done
"$work" "/gran/$name" &
pid=$!
while kill -0 "$pid" 2> /dev/null; do
    if ! readable; then
        echo "/gran/$name cannot be read any more" >&2
        kill "$pid"
        wait "$pid"
        exit 1
    fi
    sleep 2
done
wait "$pid"
```

`/etc/systemd/system/build-with-tools.service`:

```ini
[Unit]
Description=Build with the volume example.com/tools
BindsTo=gran-boot@example.com-tools.service
After=gran-boot@example.com-tools.service

[Service]
ExecStart=/usr/local/sbin/build-with-tools

[Install]
WantedBy=gran-boot@example.com-tools.service
```

```sh
sudo chmod 0755 /usr/local/sbin/build-with-tools
sudo systemctl daemon-reload
sudo systemctl enable build-with-tools.service
sudo systemctl start build-with-tools.service
```

- `BindsTo=` and `After=` stop it before the volume goes away, also at power-off, so its
  files are closed by then. They also stop it when `gran` is killed.
- `WantedBy=` starts it with the volume, at boot and when you start the volume by hand.
- The loop ends the work if someone removes the mount with `umount`, which systemd does not
  report to the other service.

### A dead mount

If `gran` is killed, its mount stays and every access fails with
`Transport endpoint is not connected`. The next start then ends with "already a mount
point". It never removes the mount by itself. Stop everything that uses the volume, and run:

```sh
sudo systemctl stop "$unit"
sudo gran umount /gran/example.com/tools
sudo systemctl start "$unit"
```

If `gran umount` refuses, it names the reason. [Mount by name](#mount-by-name) has the
manual steps.

### Containers

A container sees a volume that is mounted after the container started only if mounts of the
host reach it. The host must share them, which is the usual state with systemd:

```sh
findmnt -rn -o TARGET,PROPAGATION --target /gran
```

The PROPAGATION column must contain `shared`. Then bind the whole of `/gran`, not a single volume:

```sh
docker run --volume /gran:/gran:ro,rslave ...
```

In Kubernetes, use a `hostPath` volume for `/gran`, with this in the container:

```yaml
volumeMounts:
  - name: gran
    mountPath: /gran
    readOnly: true
    mountPropagation: HostToContainer
```

### Change a card

A cache belongs to the address, the pins and the key of its card, and holds the saved
minimum. So a changed card needs a new cache, and the minimum has to be carried over by hand.
Do the same when you restore an older card.

1. Stop the service, and check that the mount is gone. The second command must print nothing.

   ```sh
   sudo systemctl stop "$unit"
   findmnt -rn /gran/example.com/tools
   ```

2. Read the saved minimum before you change the card.

   ```sh
   sudo gran newest example.com/tools --saved-minimum
   ```

   If the new card shows the same history, choose a trusted version that is at least as high.
   If the command prints no number, or ends with an error, **stop here**: do not move the
   cache, and do not use the last version that was mounted. Ask the publisher which version
   is safe.
3. Move the old cache away and install the new card.

   ```sh
   sudo mv -nT -- /var/cache/granary/example.com/tools /var/cache/granary/example.com/tools.old
   sudo ls -A /var/cache/granary/example.com
   ```

   `mv -n` replaces nothing, and can end without an error and without a move. Go on only if
   the list has `tools.old` and no `tools`. If a `tools.old` was there from an earlier
   change, choose another name.

   ```sh
   sudo install -m 0644 new.card /etc/granary/volumes/example.com/tools.card
   sudo gran check cards example.com/tools
   ```

4. Write the drop-in `seq.conf` with the version you chose, run
   `sudo systemctl daemon-reload` and start the service. Check the version in
   `journalctl -u "$unit"` and read a file that you know.
   Go on only when `sudo gran newest example.com/tools --saved-minimum` prints this version
   for the new cache.
5. Remove `seq.conf`, run `sudo systemctl daemon-reload` and restart the service.

### Rename or retire a volume

A new name of the organization or the volume changes the card file, the mountpoint, the
cache and the name of the service. It is a new volume for this machine: set it up as above,
with a trusted version for the first start, and change the paths in everything that uses it.
Then retire the old one. `$unit` can name the new service by now, so set it to the old name
first:

```sh
unit="gran-boot@$(systemd-escape -- example.com/tools).service"
sudo systemctl stop "$unit"
sudo systemctl disable "$unit"
findmnt -rn /gran/example.com/tools
```

Go on only if `findmnt` printed nothing:

```sh
sudo rm /etc/granary/volumes/example.com/tools.card
sudo rm -rf "/etc/systemd/system/$unit.d"
sudo systemctl daemon-reload
```

The empty directory below `/gran` and the cache can stay. The cache holds the saved minimum,
so keep it if the volume may come back.

### Remove the package

First stop and disable every instance, and check that no mount is left:

```sh
systemctl list-units --all --plain --no-legend 'gran-boot@*'
ls /etc/systemd/system/*.wants/ | grep '^gran-boot@'
findmnt -rn -o TARGET,SOURCE,FSTYPE -t fuse,fuse.gran
```

Removing or purging the package stops nothing. It leaves the mounts, the cards, the
directories with the saved minimums, your drop-ins and the enabled instances as they are.
After a new installation, an instance is enabled again if it was enabled before. An upgrade
changes no running service: it uses the new `gran` after its next start.

### Set up the boot service from the archive

The [static client archive](#install-the-static-client-archive) holds the service too. The
service starts `/usr/bin/gran`, and the archive installs `/usr/local/bin/gran`. Run this in
the unpacked archive:

```sh
sed 's|=/usr/bin/gran |=/usr/local/bin/gran |' gran-boot@.service > gran-boot.edited
sudo install -m 0644 gran-boot.edited /etc/systemd/system/gran-boot@.service
sudo mkdir -m 0755 /gran /var/cache/granary
sudo systemctl daemon-reload
```

`mkdir` reports a directory that exists already. On a host with SELinux, run
`sudo restorecon /etc/systemd/system/gran-boot@.service` before the reload.

### Protections on older versions of systemd

The service limits what `gran` can do on the machine. An older systemd ignores the lines
that it does not know. The service was tested on these systems:

| System | systemd | Lines without effect |
|---|---|---|
| Debian 13 | 257 | none |
| AlmaLinux 8.10 | 239 | `ProtectClock`, `ProtectHostname` |
| CentOS 7.9 | 219 | `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `ProtectClock`, `ProtectHostname`, `SystemCallFilter`, `SystemCallErrorNumber`, `RestrictAddressFamilies` |

The systemd 219 of CentOS 7 is built without the system-call filter. Other builds of systemd
219 are not supported: one that has the filter does not know the group `@system-service` and
could kill the service.

## Writable admission

The signing seed must already exist: mounting never creates it, announces its
public half, or repairs a missing public sidecar. Its derived public half must
match `--root-key`; a present sidecar must match the seed. Keep the seed in a
separate private file owned by the service identity, mode 0600, beneath protected
ancestors. Keep both signing files and the client TLS key outside the local store
and cache; the store and cache must also be separate. TLS credentials identify
the enrolled principal, while the signing seed authorises publisher signatures.
`--credential-context` names stable principal continuity across certificate rotation.
The authority must serve and initialise this volume, implement the intent family,
and permit this principal to read back, acquire and register intent. Publish once
before the first mount: writable admission requires a verified nonempty base.

Startup validates posture and local inputs before sending anything. It then
checks authority status and authenticated intent readback, opens one locked
local store, checks that the store was not used for the volume with another
endpoint or credential context, verifies the head, acquires or transfers
ownership, replays the overlay and durably registers initial prepared state.
Only durable Serving, a ready overlay and settled retained publication permit
attachment. The prepared root remains a candidate; it does not enter the root cache or become the pinned read view.
A writable mount whose journal holds no unpublished change and no recovery
leftover, and whose registered root is published content, restarts on the
current head. A refusal keeps its specific remedy in the table below. A store an
interrupted shutdown left holding work is first finished on its own base. The
steps before the commit stage have the shutdown's 30-second bound. The commit
stage has about 167 seconds so it can receive the authority's publish answer.
The publish itself waits up to 46 seconds. The stage also covers preparing
the commit, checking the published root, and registering the landing. It
finishes any retained commit, installs any recorded landing still to be
installed, and commits the remaining work once. The mount then serves the
resulting head.
A finish that cannot complete refuses and keeps the remaining work for the
next start. During a `503 unavailable` outage, saving a checked 503 answer
durably exempts that attempt from the charged budget, up to 64 exemptions
across starts. Checked `429 rate-limited` and `202` answers are exempt in the
same way and share that limit. Further answers of these kinds are charged. A
single start can spend several attempts, and the store fences at the eighth
charged attempt.
A start that finishes such work can therefore run for over three minutes, longer
than systemd's default 90 s stop timeout. A stop that kills the start while its
publish is in flight charges that attempt, so let a finishing start end on its own
during an outage rather than stopping it.

After a writable start reaches its time limit while uploading journal changes,
run the same mount command again with the same store. It reuses the confirmed
uploads saved there for pieces it still needs. An interrupted bin may be
sent again.

The attached session uses RW, nosuid, nodev and default_permissions, Owner ACL,
no allow_other, one worker and no writeback cache. It currently attaches the existing
filesystem adapter. Writable attachments report 0755 directories, 0644 regular
files (0755 with execute intent) and 0777 symlinks. Writes go to the local
overlay. Metadata outside the canonical mode, hard links, special nodes and
extended attributes are explicitly refused. Closing a
file (flush) does not sync; fsync, fdatasync, fsyncdir and `O_SYNC` or `O_DSYNC`
writes are durable as `--commit-on-sync` below describes. Ownership and
recovery files remain retained after refusal or after a shutdown that kept its
work; inspect them before retrying. Stopping the mount attempts to commit
and release its intent as described under "Stopping a writable mount" below.
No memory-erasure guarantee is made for signing material.

Each start that opens local state for the volume tries once to print one of
these lines to standard error, with the absolute store directory. For the
systemd unit it is in the journal of the service.

```text
opened existing local state for volume <volume> in <directory>
created new local state for volume <volume> in <directory>; if you expected unpublished work here, stop and check that the disk with the store is mounted
```

The second line is normal on the first start. If you expected unpublished
work, check whether the store disk is mounted. See
[After a start on the wrong disk](#after-a-start-on-the-wrong-disk).

| Refusal | Remedy |
| --- | --- |
| `NoTrustMode`, `ConflictingTrustModes` | Supply exactly one trust mode. |
| `WritableTrustServerRefused`, `WritableManifestRootRefused` | Use the matching publisher `--root-key`. |
| `WritableAllowOtherRefused`, `WritableAllowRootRefused` | Remove sharing; writable admission requires Owner ACL. |
| `WritableSeqRefused` | Remove `--seq` to let startup discover its base. Use the printed command if one is shown. |
| `WritableSigningKeyRequired`, `WritableCredentialsRequired`, `WritableStoreRequired`, `CacheDirRequired` | Supply the existing seed, certificate/key pair and context, explicit store and cache. |
| `WritableKeyInputRefused`, `WritableCredentialInputRefused` | Correct custody, file lengths, sidecar consistency and path separation. |
| `WritableKeyMismatch` | Select the seed corresponding to the configured root key; neither key is printed. |
| `WritableAuthorityRequired`, `WritableVolumeUnserved`, `WritableAuthorityUninitialised` | Configure an authority, serve this volume and initialise its log. |
| `WritableAuthorityUnavailable`, `WritableIntentUnavailable` | Restore service/connectivity before retrying; retained remote effects may remain. |
| `WritableDiscoveryInvalid`, `WritableIntentDiscoveryInvalid` | Investigate malformed or unverified authority answers. |
| `WritableIntentResourcesMissing`, `WritableIntentAccessRefused` | Install intent-family support or correct principal enrollment/access. |
| `NoHead` | Publish once first. |
| `StaleHead`, `CachedRootEquivocation`, `DegradedCacheRefused` | Follow the existing freshness, equivocation or cache remedy below. |
| `IntentNotImplemented`, `IntentSelectionChanged`, `IntentRetryDeadline`, `IntentFenced (ESTALE)` | Repair authority support, inspect retained selection/retry evidence or stop the displaced instance; do not automatically take over after fencing. If explicit recovery of a fenced store then reports `IntentSelectedWriterMissing` and the authority holds no row for its writer, follow the [fenced-store exit](operating-disk-loss-recovery.md#fenced-store-with-no-live-row). |
| `WritableStoreScopeDiffers` | The store has a local state directory for this volume under another endpoint or credential context. The message shows the endpoint, TLS pins and credential context recorded in this store by an earlier use when those values are safe to show. If you recognise them and a command is shown, run the full command on the last line. It uses the recorded values. For a deliberate change, use a new store directory and keep this one. If the recorded values are unavailable, check `--endpoint` and `--credential-context` before retrying. |
| `WritableStoreReplaced` | The store directory no longer names the directory the command opened. Mount the disk with the store first, then run the full command on the last line if one is shown. It uses the settings from your original mount command. |
| `WritableRecoveryRequired` | Preserve the store. For admitted journal work, follow the [disk-loss recovery guide](operating-disk-loss-recovery.md); inspect damaged or missing evidence before retrying. Follow the terminal guidance and check the recovery log for the reason. |
| `WritableReadViewRefused` | The terminal gives the cause, such as an unreachable server or an unreadable cache. Correct that cause and start again. |
| `JournalFinished` | Journal recovery completed and the writer row was released. Start the writable mount with this store after `gran recover` exits 0. For pending refusal reports, see [finishing a journal with explicit recovery](#finishing-a-journal-with-explicit-recovery). |
| `WritableStoreOlder` | The saved files are older than the last work recorded for this store. Keep them and locate the matching newer store files before trying recovery. |
| `RecoveryUnpublishedCommit` | The named refused commit is missing from the mount state. Restore its matching overlay, or use the printed consent command if you intend to publish only the other changes still in the journal. See [An older copy of the mount state](operating-disk-loss-recovery.md#an-older-copy-of-the-mount-state). |
| `RecoveryLandedUnowned` | A landed commit still needs its local refresh and the store has no confirmed writer ownership. Keep the store, stop other processes using it, and inspect the server's current writer before renewing takeover consent. See [Finishing a journal with explicit recovery](#finishing-a-journal-with-explicit-recovery) for the proof required after takeover. |
| `RecoveryJournalBlocked` | Recovery could not finish checking or publishing saved work or confirming writer release. Keep the store and use the [recovery refusal table](operating-disk-loss-recovery.md#refusal-table) to decide whether a retry can help. |
| `IntentFreshInstanceRequired` | Recovery could not take control of the writer. Keep the store and retry recovery when the server is reachable. Recovery can still finish an earlier writer release after its deadline. |
| `RecoveryConflict` | Inspect the collision evidence. A supported resolution must change the conflict or head before retrying; the same unchanged-head attempt remains blocked. |
| `RecoveryArchivedLanded` | An acknowledged archived publication landed at the event's `seq`. Stop every process using the volume and preserve the old store unchanged; follow the archived-store steps below. |
| `RecoveryArchivedUnresolved` | Archived evidence still owes classification. Its event's `seq` is not claimed published. Preserve the old store and follow the archived-store steps below using an independently known, verified published sequence. Never resend from the archive. |
| `RecoveryRemoteIntegrity: archived non-landing contradicted` | A settled archive contradicts the published chain. The authority/storage administrator must investigate the numbered root, decision log and trusted storage history. No authority repair command exists. Keep the volume read-only and preserve the old store until the administrator restores or validates the chain; then follow the read and fresh-store steps below. |
| `WritableMountAttachFailed` | The terminal gives the cause. Correct FUSE or mountpoint availability; ownership and registration may already have landed. |
| `WritableCacheCloseFailed` | The cache the start opened to finish an interrupted shutdown did not close cleanly; its lock is released and the store keeps its work, which may not be finished yet. Check the cache directory's storage, then start again. |
| `WritableFinishLeaked` | Finishing an interrupted shutdown left its engine holding the store; the finished work is on disk. Start again, and report the defect. |

The table names refusals by their diagnostic identifiers. A plain-language
refusal ends with its identifier in parentheses. Terminal messages explain
what happened and give a command when a repeat can help and the values are safe
to print.

The retry commands for `WritableStoreScopeDiffers` and `WritableStoreReplaced`
preserve explicit global options such as `--log-paths redacted` before the
`mount` verb and omit `--force` and `--reset-floor`. Use an empty mountpoint and keep the saved
mount floor when retrying. If an input cannot be shown safely, the refusal
names the input to supply when you run the command yourself.

Changing only the TLS pins keeps the same scope directory. If startup reaches
the ownership check and the saved ownership record has different pins, it
refuses with `IntentCarrierBinding`. A cache created with the previous pins can
cause `WritableReadViewRefused` before the ownership check.

### Finishing a journal with explicit recovery

The [disk-loss recovery guide](operating-disk-loss-recovery.md) is the complete
command, store-shape, exit-code and refusal reference. The summary here keeps the
mount-start handoff beside the writable admission procedure.

Stop the displaced process and preserve its store. Run `gran recover <store-dir>
<volume> --writer <writer> --key-seed <existing-seed> --endpoint <url> --pin
sha256/... --credential-context <name>` with the existing credentials and publisher
trust. Supply `--acknowledge-takeover <writer>` when recovering a lost store's
selected writer or renewing consent on this store after ownership was lost;
inspect that selection before acknowledging it. If the displacing writer already
released its row, recovery reports `IntentSelectedWriterMissing` and keeps the journal.
The same refusal on a fenced store whose writer has no row at the authority has no
in-place repair: preserve the store and follow the
[fenced-store exit](operating-disk-loss-recovery.md#fenced-store-with-no-live-row),
which retires the overlay and continues from a separate fresh store.

A writable mount can finish a file sync whose answer was lost before a crash.
Start it with the original store. If the published history or that store's
saved request and file changes account for the exact version the server
accepted, recovery can finish the surviving changes and start the mount.
If an unchanged file was synced and the saved cut and clean journal match
the current base, startup can continue without an additional publication.
The same holds if a later delete or overwrite undid the file sync and
restored the published tree. If a history check reaches its deadline,
retry with the same store to reuse verified history. A missing or short
staged range is reported as `selected-root-content-missing`. A range present
with the wrong bytes is reported as `selected-root-content-damaged`. See
[When the answer to a file sync was lost](operating-disk-loss-recovery.md#when-the-answer-to-a-file-sync-was-lost).

If a commit landed before the store lost control of the writer, use renewed
takeover consent on the same store after inspecting the server's selection.
Recovery also needs proof for the prepared version the server still holds.
For an unanswered file sync from this store, the verified published history
can prove the selection, or the store can prove that a later whole-tree
commit covered it. A commit of only part of the tree needs separate proof
that the exact selected version was published. Without the necessary proof,
recovery keeps the selected version and local work and stops before installing
the landing or releasing the writer. A successful recovery installs the
landed commit once and finishes any remaining work. Corrupt ancestry is an
integrity failure. A failed remote range read reports the remote error.
A range that stays short after a whole re-read or exceeds its mapped size
is an integrity failure.

Recovery replays the actual journal after a fresh-instance grant, whether the
journal is plain dirty work or a remainder left by settlement or installation.
A successful strip or landing install continues in that invocation: recovery
finishes the admitted retained lane and commits the remaining work once. One
30-second deadline includes settlement, finishing and release. It never admits
new user writes or automatically resolves a conflict. A verified conflicting
boundary is archived and stripped with non-landing proof; its dirty files,
including work written after the boundary, replay on the old base. Recovery emits
`recover.fence_settled{how=stripped}`. An unchanged conflict then returns exit 1
with `RecoveryConflict` and `recover.journal_blocked{reason=publication}`,
reports each colliding path, and keeps the writer live. Resolve the files or
change the head before retrying.

`recover.fence_settled{how=landed|released|stripped}` reports a settlement/install action.
`JournalFinished` and `recover.journal_finished{base_seq}` record durable journal
completion and writer release. `gran recover` can print `JournalFinished` and
exit 1 if local refusal reporting remains pending. Preserve the store and follow
the [disk-loss recovery guide's remedies](operating-disk-loss-recovery.md#exit-codes-and-completion)
for the reported reason before retrying. A message that recovery could not check
the files needed for a saved report can persist if those files are missing or damaged. The retry can complete reporting
with `NothingOwed` and no completion line if the journal and release are already
settled. Partial progress can also end with exit 1 and
`recover.journal_blocked{reason}` alongside a specific refusal or
`RecoveryJournalBlocked`.

See [journal recovery log reasons](operating-client-observability.md#journal-recovery-reasons)
for the complete list. Restore authenticated reads or service after a transient
failure, or free space outside the saved files if storage is full. For
uncertain writer release, recovery on the same store can finish the release
even after its deadline. If the log reports missing files or a mismatch,
keep the store and check the matching files before retrying. The
[mixed power-loss case](operating-disk-loss-recovery.md#when-the-answer-to-a-file-sync-was-lost)
can remain blocked with the earlier synced files intact.
The archived-store refusals below retain their separate remedies.

For an archived-store refusal, stop every process using the volume and leave
`<old-store>` unchanged. Do not delete it, reuse it as a cache or store, or run
recover or resend against it. Read each known published file with:

```text
gran cat <volume> <path> --seq <published-seq> --root-key ... --endpoint ... --pin ... --cache-dir <separate-read-cache>
```

`RecoveryArchivedLanded` supplies the published sequence in
`recover.archived_landed{seq}`. For `RecoveryArchivedUnresolved`, use an
independently known and verified published sequence. For an integrity refusal,
wait until the administrator establishes a trustworthy chain before these reads
or writable continuation.

If writable service may proceed without the old unpublished changes, choose
empty, separate `<fresh-store>` and `<fresh-cache>` paths and run:

```text
gran mount <volume> <mountpoint> --writable --endpoint ... --pin ... --root-key ... --key-seed ... --store-dir <fresh-store> --client-cert ... --client-key ... --credential-context ... --cache-dir <fresh-cache>
```

The empty store acquires a fresh writer UUID; it does not take over the old row.
Retry a cursor-race refusal with the same fresh store. If row quota or another
admission refusal remains, preserve the old store and use `gran cat` until that
condition clears. This does not promise writable continuation through an
admission refusal or authorize changing the old store. Published data remains
readable; the residual overlay remains preserved in the old store and is absent
from the fresh one. Complete any wanted extraction before retiring that overlay.

### Construction and overlay capacity

With the stock 128 MiB overlay cap and default construction workspace, a
scratch probe tested fresh incompressible files in an empty namespace. It
used one process per size and bisected the boundary to 1 MiB resolution. The
largest file that sealed and landed was **45 MiB (47,185,920 bytes)**. The
46 MiB file returned `OverlayCapacityExhausted`, class `refused`. No committed
test pins that boundary.

For unsealed dirty bytes `D`, the commit must fit `2D + 32 MiB + graphs <= cap`.
Staging holds one copy, sealing pins another, and the ownership reserve and real
graphs share the same cap. Journal, metadata and other reserves reduce the room
available, so the capacity left for any one file depends on the rest of the
boundary.

`--acknowledge-missing-commit <publication-id>` is available on a writable
mount when GranaryFS finds a refused commit missing from an older journal.
Use the command printed by `RecoveryUnpublishedCommit` to finish the
remaining work. See [an older copy of the mount state](operating-disk-loss-recovery.md#an-older-copy-of-the-mount-state).

`--construction-workspace-mib N` and `--overlay-cap-bytes N` are available on
writable mounts and `gran recover`. The overlay cap defaults to 134,217,728
bytes and must be at least 44,938,292 bytes. That floor is the smallest cap at
which an otherwise empty overlay can take one 65,536-byte buffer write, seal it,
and leave the eager trigger off. Both settings are runtime policy:
they are never persisted and must be supplied again on restart or recovery.

A writable mount compares the overlay cap with the least that a commit of its
tree needs. Each file, folder and link costs about 2 KiB of the cap, and more
with a long path, also when it did not change. So a tree with tens of thousands
of names can need more than the default. When the cap is below that floor, the
mount starts and prints one warning with the number of names, the cap and the
lower bound, which covers the names and the 32 MiB ownership reserve. Changed
files, the journal and unfinished work can need more, so a mount can run out
of room without this warning.

A commit, a sync or the end of earlier work that runs out of room reports
`OverlayCapacityExhausted` with the cap, the number of names when known and
the minimum for that step. Later steps can need more. An ownership record
that cannot be saved reports `IntentCapExhausted` with the cap, the minimum
(local files plus the 32 MiB reserve) and the number of names when known.

Unmount before retrying a mount with `--overlay-cap-bytes`. The tree warning
gives a lower bound. A commit may need a higher cap even if the warning goes
away. A refusal gives the value for the step that ran out of room. During
`gran recover`, use the printed value when running `gran recover` again. If
the minimum overflows, the warning says that no overlay cap is enough.

A running mount prints a repeated refusal once and new figures for each kind
of warning at most once a minute. After a commit lands, the next refusal is
printed again. The warning limit does not affect `overlay.cap_exhausted` log
events.

The construction workspace defaults to 1024 MiB (1,073,741,824 bytes) and
accepts 1024 through 16384 MiB. Materialisation, acceptance and each live
rebase have separate budgets of that size. Materialisation and acceptance
charge eight times each operation's bytes plus 1024 bytes, including repeated
fetches.

A live rebase compares the whole tree captured by the commit with the whole
tree at the current head. It charges retained structure nodes and new nodes
built for the merged tree at their actual size. Shared nodes count only once.
It also charges space for one entry per path in each input tree. Decoded
binmaps, paths and grain maps are outside this budget. Even a small commit
can hit `SyncWorkspaceExhausted` during rebase on a very large volume.
Remount with a larger `--construction-workspace-mib` value to retry.

Each engine tracks its own workspace leases through completion. A projected
sync can hold two leases. The leases reserve no memory and the separate
budgets impose no overall memory limit.
These counters and the bookkeeping do not consume overlay space.

A refused attempt can leave unreferenced objects in the local object store,
outside the overlay cap: up to about 45 MiB in the stock-cap measurements.
This is a known cost; reclamation of these objects needs follow-up work.

When a budget runs out, GranaryFS reports `SyncWorkspaceExhausted` (class
`refused`). Look for the event
`sync.workspace_exhausted{reason=SyncWorkspaceExhausted,needed,limit}`.
The event gives the limit and a lower bound on the bytes needed (`needed`).
The walk stops at the first charge that exceeds the limit. During
materialisation and acceptance, a local warning also identifies the boundary and may include
the escaped captured path. A rebase emits the event without that warning.
The whole boundary stays pending and the capacity backoff keeps the driver
running; closing a file or freeing room can wake it early. Preserve needed
bytes outside the mount. For a capacity-wedged 92 MiB tree, rerun the writable
mount or recovery with both `--overlay-cap-bytes 268435456` and
`--construction-workspace-mib 4096`. A repaired boundary includes unrelated
dirty files when it lands. Small rewrites of landed files can reuse unchanged
grains and land above the fresh-file limit; this does not promise arbitrary
file sizes.

Workspace exhaustion and a full overlay both return `ENOSPC` to sync calls.
Both have class `refused`, so the class does not tell them apart. A report named
`SyncWorkspaceExhausted` means workspace exhaustion.
Increasing only the workspace does not raise the overlay cap or rescue the measured 46 MiB stock-cap case. Deleting a dirty
file detaches its name but frees no staging bytes before a successful landing,
so deletion alone cannot release a wedged overlay. Preserve retained recovery
evidence and retry with both limits sized for the pending tree.

### Folder nesting limits

The local journal of a writable mount limits the parent folders of each file
and folder:

- at most 128 parent folders below the root of the volume. A file in 128 nested
  folders fits, a file in 129 does not;
- at most 4096 bytes for the names of these folders together, without the
  separators and without the entry's own name.

Published trees and read-only mounts can exceed these journal limits. On Linux
and macOS, `gran publish` can harvest trees with more than 128 short parent
folders. The filesystem path length limit prevents that harvest from reaching
4,096 bytes of parent folder names. A writable mount refuses to start on a
version that exceeds either journal limit. A new commit that would exceed a
limit after a merge is refused before it is sent.

For a running mount, the local change is kept, so use another store to publish a
version that fits the journal limits and the mount will retry on its own. After a
refused start or recovery, use another store to publish a version that fits the
limits, then retry. Run the printed command if one is shown, or supply the
requested value yourself if it cannot be shown safely. Any saved local changes
stay in the refused store until that retry, so keep it.

The error gives the count and the limit, for example
`path bounds: 129 parent folders, limit 128`. A warning on
stderr names the volume and the first path that does not fit. If that path is
longer than 4096 bytes, the line shows only the leading folders that fit in 4096
bytes, and says so. While a running mount retries, it skips a warning if its
path, count and limit match the last warning it gave. It waits at least one
minute after that warning before giving a different one.

### When the mount commits

A complete commit publishes the frozen live namespace and each named file's
captured bytes, clean checkpoint or authenticated base content. Writes after
that capture remain for a later commit. Earlier create/unlink/recreate and
replacement histories do not exclude surviving names from this snapshot.

A scoped sync still projects only eligible durable content. If that projection
cannot represent its selected file identity and bytes, it fails with
`EIO` (`SyncSelectionUnrepresentable`) before signing or registration and releases
its preparation reservations. A later complete commit can compact that history,
after which scoped syncs can succeed again. New writes can create another such
history. A selected file can retain an earlier eligible path in the published
projection while its live path remains in the overlay for a later complete
commit. Scoped sync does not promise to publish every unsynced namespace move.

A held descriptor for a detached file still blocks complete commits until it is
closed. Capacity admission deadlock, unresolved registrations, conflicts
and storage failures also remain blockers. Complete snapshots do not resolve them.

A write or truncate can fail on a full disk, or the process can end inside it.
If none of the bytes that it replaces have changed in the staging file, the
next start keeps the earlier writes, unless a power loss also damaged them. When
the journal already names the failed operation, the start removes only this one,
and `overlay.stage_rolled_back` normally reports it with `how=undone`. A truncate
that the journal holds completely is kept instead. The report can be missing when
the start itself is interrupted. If a part of unpublished written bytes is already
replaced, the rules for a power loss below apply to the file.

After a power loss, reopen rolls back a file whose buffered bytes were lost
when no fsync or commit had covered them: the file returns to its last synced
content, its published base or empty, and `overlay.stage_rolled_back` reports
it with `how=rolled_back`. If only the last recorded write is affected and the
bytes that it replaced are intact, the start removes that write alone. These
shapes can still refuse to reopen:

- a power cut inside an fsync, with damaged later writes and an intact newer
  staging mark that disagrees with the journal's checkpoint;
- a file rewritten while a commit held a capture of it, or a synced file held
  open across a landing and then overwritten without a sync, if undoing the
  last operation cannot recover the required bytes and the published base
  cannot supply them;
- an overwrite of synced bytes that reached the staging file while the disk
  lost its journal record. This needs a power loss, or a store that an older
  version wrote.

Recover those by the fresh-store takeover in
[Retiring a refused overlay](operating-disk-loss-recovery.md#retiring-a-refused-overlay).

A journal can also end inside one overwrite or truncate: a part of an earlier
write that the operation kept has no record. If the bytes from before the
operation are intact, the start removes the operation, as above. In rare cases it
cannot: after a power loss that damaged them, or in a journal of an older version,
which does not show whether they are intact. The file then returns to its last
synced content, its published base or empty, never to a mix, and
`overlay.stage_rolled_back` reports it. Only in these rare cases are all later
writes to that file lost, complete ones included. If the staging file is missing
and there is no synced mark, inherited content or rollback record for it,
startup refuses with `missing unanchored staging`, unless the file must wait for
an unfinished commit; then it refuses with `cut operation across owed commit`.
The start waits when an unfinished commit captured
earlier writes or truncates of the file and no fsync of the file followed the
commit cursor. A whole-tree commit captures a file that had a name at its
cursor. A projected commit uses its saved file selection. A file that lost
its name after the cursor can still be in the capture. When the start waits
and the commit lands, the file has at least the content it published. If
that landing conflicts, the file is listed as cut in the
[recovery inventory](operating-disk-loss-recovery.md#b5-landed-residual-collision).
Two refusals leave the journal and staged bytes unchanged:

- `cut operation beside unmatched mark`: the staging file names a synced
  version whose content or size differs from the checkpoint reconstructed
  from the journal.
- `cut operation across owed commit`: the file must wait for settlement and
  more than one commit is unfinished, its staging file is missing, or recovery
  inside a running process finds a file still in use. In that last case start
  the mount again.

For the other cut-operation refusals, use the same fresh-store takeover.

A failed write or truncate that poisons the overlay requires a restart to
recover. A failed namespace append can leave the overlay usable if the
journal prefix was restored and synced.

A writable mount publishes its changes on its own. It commits half a second after
the last write once no file is open for writing, and at most five seconds after
the first unpublished write while one is; it commits at once when its journal
passes 48 MiB or the next tree seal's captured bytes and sync graph, together
with its commit graph and current charges, reach three quarters of the cap. A commit that
fails on the way is resumed by the mount. That includes a commit that another
publication overtook, when a read needed to merge the two then fails.
While the authority cannot be reached,
the pause before each retry starts at 1 second, grows by 1.6 times up to 2 minutes,
and is spread by up to a fifth either way so that mounts that failed together do
not retry together. It starts again at 1 second as soon as the authority answers.
After eight refusals of any other kind, the mount
prints `COMMIT STALLED` and retries every 10 minutes, spread the same way. A commit
refused for room is retried every 10 minutes, or sooner when a file closes or a
landing frees room. The log records when such retrying begins and when it ends,
with the number of tries; each failed try is logged as well. Without an intervening
answer, a grown outage retries about once every two minutes (no sooner than 96
seconds); when reads answer but publication still fails, an answer can shorten the
pause, but never below one second. Answers do not shorten a stalled commit's
10-minute pause.

Three checked answers ask the mount to try again later: `503 unavailable`, `429
rate-limited`, and `202`, which says that the authority has durably recorded the
publication and not yet recorded its outcome. The first of them starts a 31-minute
window for that retained commit in this process. Each one that arrives within the
window is exempt from the eight-attempt budget, up to 64 persisted exemptions
for all three together. After a 503, the next poll waits at least a jittered 30–60
seconds. The first seven exempt 429 or 202 answers for the commit in this process
are retried after the drive's short pauses of at most 5 seconds, and later ones wait
at least 30–60 seconds as well. A 202 is charged if the check before that send found
another publication at its position.
After a 429 with one `Retry-After` in decimal seconds, this process does not send that
publication again before the time given, or for 31 minutes if that is shorter. Any other
form of that header is ignored. The wait does not delay
the fence after the eighth charged attempt. A restart gets a fresh window and seven
more quick retries and keeps the spent exemptions, but not the `Retry-After` time. A
crash before the answer is saved leaves that attempt charged. The default background drive gets
a fresh 167-second bound after construction and at each takeover. It includes
the size-scaled 45–46-second publish deadline, time for a status read and root
probe, and time for local verification and saves. While the window is open and below
the cap, the background drive checks that the publish deadline still fits before it
reserves an attempt. A drive that finishes work at start always checks this.
Explicit shorter drive bounds and enclosing deadlines still apply.

A published fsync or shutdown that takes over the retained commit under its normal
bound while the window is open and below the cap sends nothing for it. It still
installs a landing that this mount has already recorded, and reports a recorded refusal
of the content (`missing-reference`, `invalid-reference` or `publish-work-limit`). If the
authority finishes a 202 during the wait, the mount learns that only from the next
check, and a new fsync until then still reports the commit as unresolved. A call that
is already sending when a 429 or 202 opens the window can still make its quick retries
within its bound. Published fsync
reports `SyncCommitUnresolved` (class `unavailable`). Shutdown can report
incomplete if publication remains pending or its deadline expires while a
background drive holds the lane. Their bounds and mount-control's Final
deadline still apply. After any pending poll wait, expiry or the cap returns
further answers of all three kinds to the charged budget.
At eight charged attempts the mount is fenced, later writes and syncs fail with
`ESTALE`, and the retained work can be settled with `gran recover`.
Extra attempt frames use ordinary overlay capacity. A capacity refusal leaves
the commit retained and unfenced, with no new send.

On a serving mount, the authority tokens `missing-reference`, `invalid-reference`,
and `publish-work-limit` stop automatic sends. On writable mount start or
journal-backed `gran recover`, a reference refusal at a matched, unfenced boundary
gets one repair per invocation when any required selection proof is already local.
GranaryFS first looks for any unanswered attempt's landing. Repair then durably
discards old upload confirmations, rebuilds with small bins, and saves the new
version in the same submission. GranaryFS looks for a landing again after saving
the new version and before sending it. Unanswered earlier attempts do not
prevent repair, and their unresolved authority decisions stay in retained history.
The publication ID, epoch, operation and attempt counts carry forward. Interrupted
repair keeps its new confirmations. An unreserved replacement can continue
without starting another repair. If an earlier saved version must be finished
first, `gran recover` finishes it, then checks and retries the candidate as
writable start does.

With no earlier version to finish, `gran recover` checks a reserved send with
no saved answer for landing or non-landing. An inconclusive probe stops with
`RecoveryUnresolved`. A matching `--acknowledge-resend` permits an eligible exact
resend. A second reference refusal keeps the live boundary and staging and
returns the actual error.

Repair uploads only novelty against the verified base; it does not restore
missing inherited content. `unavailable` and `publish-work-limit` do not trigger
repair. `--acknowledge-resend` selects exact resend for the named live candidate.
If repair began and its replacement has never been reserved (including while it
is still being built), a matching acknowledgement continues the pending repair
instead of selecting an exact resend.
Exact resend uploads no content and cannot resend an archive; other journal work
follows normal recovery. See
[disk-loss recovery](operating-disk-loss-recovery.md#command-and-flags) for the
existing consent and unresolved-publication rules.

On a ready mount with the default sync profile, an fsync that arrives while a commit
is being built, uploaded or retried waits until the commit ends, for at most 30
seconds from the start of the fsync. If the commit is still running then, the fsync fails with
`EIO` (`SyncCommitUnresolved`); the change stays in the local overlay and the
program can call fsync again. When the commit ends in time, the fsync goes on
with the time that remains, so it can still fail at its limit. A conflict with
another writer and lost ownership end the wait early. A signal may cause the fsync
to return `EINTR`, and the mount may still finish the sync; a signal does not
guarantee an immediate return. An fsync already waiting keeps its own limit
during shutdown. `--shutdown-bound` sets a separate budget for the shutdown steps.

While a commit is stalled, writes still land in the local
overlay and `fsync` fails with `EIO` (capacity refusals use `ENOSPC`); a restart finishes the commit. A commit still
in flight when the mount is stopped is waited for within `--shutdown-bound`; one
that outlasts the bound is kept for the next start, as every incomplete shutdown
is.

If the live commit loop stops because the store is fenced or poisoned, new writes
are refused and pending changes remain in the store; if it stops because the
served view is closed, the view refuses further calls and pending changes remain
in the store. In either case nothing more is committed while this mount runs; a
remount runs start recovery, which may refuse the mount while a fence holds.
After an I/O error on the overlay area, reboot the host before remounting: a
fresh open cannot always see an earlier failed write. The reboot restores no
bytes.
The corresponding local reports are
`gran mount: error: COMMIT STOPPED (fenced): new writes are refused; pending changes are kept in the store, but nothing more is committed while this mount runs; volume=<name>`
and
`gran mount: error: COMMIT STOPPED (closed): the served view is closed or its session has ended; pending changes are kept in the store, but nothing more is committed while this mount runs; volume=<name>`.

### Metadata size warning

A writable mount attempts one warning per run when the metadata estimate for
the version it serves reaches 192 MiB. It reports the initial view after
attachment and checks each successful switch, whether the mount committed the
version itself or took it over from another writer. The line gives the version
and rounds up the sizes of the list of stored chunks and the folder and file
maps separately. The estimate leaves out the commit record. The warning can
be lost if the local output queue is full.

Readers have a 256 MiB metadata budget. They reserve room before fetching each
metadata object and can refuse a version before the full budget is charged.
A running writable mount can still serve and publish above the budget. A large
commit can pass both thresholds at once, so a warning can arrive after readers
already refuse the new version.

Plan a new volume or several smaller ones. Deleting files can reduce the
folder and file maps, but changing one use of a shared folder can require a
separate map and make the maps larger. Deleting files and publishing the
result keeps the old chunk mappings.

### Commits by other writers

A writable mount picks up commits another writer published when a file or
directory is opened, when a name it looks up is not found, and when a directory
listing is rewound. Each such call first asks the authority for its head. It
waits at most 2 seconds for the answer and for the new view; past that, it is
served on the view the mount already has, and the pickup completes in the
background. A descriptor opened before the pickup keeps reading the version it
opened. The mount serves its current view while it has unpublished changes,
while any file is open for writing, while an open descriptor is using a local
copy of an edited file, or while a sync or commit is still using the overlay.
Even a descriptor open only for reading delays pickup if it uses that copy.
An unreadable or inconsistent local journal also defers pickup when the mount
checks whether the journal is clean.
Unpublished changes go through the mount's own commit. The delays above apply
to starting a commit, and an outage or refusal can delay publication. Once the
last blocking descriptor closes and all the work settles, the next pickup can
proceed. When the journal shows that the remaining copies hold no unpublished
changes, pickup replaces the journal and removes the copies. The first call
that defers logs `mount.view` with `cause=adopted` and `outcome=deferred`. A head the mount
cannot verify or serve is refused with a `mount.view` warning, and the mount
keeps serving its view. The same happens to a head whose tree is too large for
the construction workspace. The mount counts the memory that one copy of the
tree's entries takes, with a folder that the tree names at several paths counted
at each. When that count passes the workspace, the mount also emits
`sync.workspace_exhausted`. It does not try that head again; it tries the next
one another writer publishes. If the 30-second limit for adopting a head ends
first, the refusal is not recorded and the head can be tried again. See
[Refused versions and failed loads](#refused-versions-and-failed-loads) for
what the mount reports and how to respond.

The start of a writable mount counts the tree it starts on in the same way, and
so does `gran recover` for the trees whose entries it loads to replay and check
interrupted work, including the currently registered selection, which may
still be unpublished. When the count passes the workspace, both stop with
`SyncWorkspaceExhausted` and keep all unpublished work in the store. Below
16384 MiB, they suggest doubling the workspace, up to 16384 MiB, and print
the retry command when its values can be shown safely. Otherwise they give
the workspace size to try and name the value you need to supply. A printed
mount retry needs an empty mountpoint. At 16384 MiB, the largest value, neither
command prints a larger retry. A volume with several million names can need
this. A read-only mount does not have this limit.

**When the authority cannot be reached.** A call that asks for the head still waits at most 2 seconds. When the
answer shows the connection is down, the mount enters the *unreachable* state: at once when the connection is
refused, within about 20 seconds when it never completes, and within 45 seconds when the server accepts it and
never answers. Four answers count as down too: a status the protocol does not define, such as a proxy's `502` or
`504` in front of an authority that is gone; a response whose framing is broken; a response that stops making
progress; and a head answer the mount cannot read. Any other answer, even "busy" (`503` or `429`) or "not
found", is never treated as unreachable. On entry the mount logs `mount.view` with `outcome=stale` as a warning,
sets the `mount_view_stale` gauge to 1, and prints `STALE (pinned at seq N, since T)`. In the state no call asks for the head or waits, and the mount serves the
view at seq N. A background check retries after half a second, doubling to every 5 seconds. The first check
that gets the head ends the state and logs `mount.view` with `outcome=fresh`, and the next open picks up what
other writers committed meanwhile. The state ends at most 50 seconds after the authority can answer again (5
seconds when it was refusing connections), plus the time of one request. Until then, commits other writers made while the mount could not see them are not
visible. That is a deliberate exception to close-to-open, and `--view strict` removes it. Writes are unaffected:
files can be opened, created and written as usual, and the changes are kept locally and committed when the
authority returns.

**A connection that dies without a sign.** A mount keeps its connections to the server open and uses them again. A
firewall that forgets such a connection, or a server host that loses power, can leave it dead without an error. A read
on it then fails with `EIO` after its full time limit: 45 seconds, plus one second for each full 64 KiB of compressed data it asks for. Once a
request ends without its answer and requests have waited 40 seconds on that HTTP/2 connection without receiving
anything, the mount stops using it for new requests, so later reads use a new connection. The failed read is not
repeated.

**A busy server.** A server that has no free place for a read of file data or directories lets it wait for 5 seconds
and then refuses it. The mount tries a refused read at most twice more: after a random time of 0.25 to 0.5 seconds, and
then of 1 to 2 seconds. A third refusal fails the read with `EIO`. When each refusal takes 5 seconds, a read survives a
server that is full for 16 seconds, and fails at most 17.5 seconds after its first try. A server that refuses at once
uses up the three tries within 2.5 seconds. A server whose store does not answer can take up to 35 seconds for each
refusal, so the read can then take almost two minutes to fail. One file read can need several such reads one after the
other. The mount serves one request at a time, so every other request on it, not only a read, can wait behind it for as
long.

**Checking the view.** Reading the `user.granary.view` attribute of the mount's root directory, for example
`getfattr -n user.granary.view /mnt/vol`, answers `fresh:<seq>` or `stale:<seq>:<since>`. `<seq>` is the
sequence number of the view the mount serves, and `<since>` is the Unix time, in seconds, when the unreachable
state began. `fresh` means the last check reached the authority. It does not mean no newer commit exists: a mount
can defer pickup as described above, and a head the mount refuses is
logged. Reading the attribute does not itself check the authority. A mount that makes no such call reads
`fresh` until one does. From that call the attribute can read `fresh` for up to 45 seconds more, before the
state begins. To get a confirmed answer, mount with `--view strict`
and open a file on the mount first. Without `--view strict`, that open waits at most 2 seconds for the authority and
then goes on, so the attribute can still read `fresh`.

**`--view strict`.** On a writable mount started with `--view strict`, a call that asks for the head is never
served on an unconfirmed view. It waits up to 45 seconds for an answer, retrying a busy server every half
second, and otherwise fails with `ETIMEDOUT`. In the unreachable state every such call fails with `ETIMEDOUT`
at once, and entering the state also logs `op.failed` with `kind=view` and `class=unavailable`. A strict call
can also time out against a server that is reachable but slower than 45 seconds. The mount serves one request
at a time, so a strict call that waits holds up every other request on the mount for as long. In the
unreachable state a strict mount also refuses new writers and new names: opening a file (for writing too),
creating a file, a directory or a symbolic link fail with `ETIMEDOUT`. Renaming an existing name
is not refused. Descriptors
already open keep reading what they read before, and writes through them are kept and committed as on any
mount. `EIO` still means a closed view or corrupt content.

### Refused versions and failed loads

When the mount refuses a newer version, its local warning names that version,
the version it still serves, and the reason. It skips the refused version and
can take over a newer one. A number outside the range a writable mount can use
may be reported again after another out-of-range refusal. Check that the
authority is reporting the current version.

If metadata is missing or damaged, restore the objects from a backup. Restoring
them alone does not make this running mount take over the refused version. If
the published metadata is invalid, have its publisher publish a corrected newer
version. Unsupported entries and timestamps outside the mount's range also
need a corrected newer version.

For a workspace refusal the warning gives the value of
`--construction-workspace-mib` and the largest accepted value, 16384. When
there is memory to spare, change that setting for the existing mount or its
service and follow the [orderly stop instructions](#stopping-a-writable-mount)
before restarting it. At startup the same limit covers only one copy of the
expanded files and folders. Opening and checking the metadata can need much
more memory. At the maximum, or when memory is uncertain, publish a version
with fewer files and folders or split the volume. This workspace is independent
of the readers' 256 MiB metadata budget.

The mount warns about a failed load once while it serves the same version,
even if later failures concern different candidates. Serving any new version,
including the mount's own publication, allows another warning.
The mount can try again at a later view check if the authority lists a head that
is newer than the served version, is eligible for adoption and can be picked up
without disturbing local work. A load that reported its 30-second deadline
can still finish if installation was already running. With `--view strict`,
opens can fail with `ETIMEDOUT` while the view remains unconfirmed. A confirmed
refusal can still serve the old view. A head answer with no version gives no new
warning. A journal path limit keeps its own warning.
After the 30-second deadline warning, the journal's own path warning can
still follow because installation was already running.

### File times on a writable mount

A file has one time, which `stat` reports as its access, modification and
change time. Build and copy tools compare it to find what changed.

- When the mount starts, every file shows the signed time of the version it
  serves, or the local clock's time if that is earlier.
- Writing to a file, setting its size, and creating a file, a directory or a
  symbolic link give it the current time. Creating, removing or renaming an
  entry gives the directories concerned the current time.
- Files that another writer changed, and the directories above them, get the
  signed time of the version that brings the change in. If that time is ahead of
  the local clock, or not later than the last time this mount gave, they get the
  current time.
- The mount's own commit moves no time of its own changes.

Every time the mount gives is later than all times it gave before, also when the
clock stands still or steps back. So on one mount a file changed after another
one looks newer than it.

The times are kept in memory and are not published. Know these limits:

- **After a remount, build from clean.** All files show one time again. A tool
  that compares times misses an edit that was not built before the unmount.
- **Build outputs of another writer.** A build output or a generated file that
  another writer published can arrive after your edit and look newer than it,
  although it was built from the old source. `make` then skips the build.
- **Build outputs outside the mount.** The order holds only among files on the
  same writable mount. A version signed before your last build can arrive after
  it. A changed source then looks older than an output in a folder outside the
  mount, and `make` skips it. Keep the outputs on the same mount, build from clean
  after a new version arrives, or use a build tool that compares content.
- **The local clock.** Keep it synchronised. If it is behind, versions of other
  writers show earlier times here, and an output outside the mount can look newer
  than a source that has just arrived.
- **Tools that compare whole seconds.** `rsync` by default and the
  timestamp-based bytecode cache of CPython can miss a second edit of the same
  length within one second. After the clock steps back this can last until it has
  caught up.
- **Setting a time** is refused: `touch`, `cp -p`, `tar` and `rsync -t` report an
  error for it.
- Changing the executable bit, renaming or deleting does not move the file's own
  time.
- A change made through `mmap` moves the time when the kernel writes the data
  back, for example at `msync` with `MS_SYNC`.
- Other machines show the time of the version or of its arrival there, not the
  time of the write. A read-only mount always shows the signed time.

### How the history of a volume is checked

A fresh authority publication with `gran publish` checks the current head's
history before preparing a new version. The direct S3 and legacy-server
publication routes skip this check. A retained authority publication or a
writable mount commit checks history if it has to be rebuilt on a new base.
`gran recover` and a writable mount restart can also check history while
proving a selected prepared root against the published chain.

A full check reads the root and commit record of each version down to
version 1. On a slow connection this can take more than one attempt.

The client keeps its last recorded point in memory and tries to save it in the
store's `history` directory. It also remembers a point it reads from that
directory. The next check can resume from an older
saved version if its root still matches the saved hash. The client reads that
root and checks the versions after it. A mount retries by itself, and running
`gran recover` again can continue from a usable point on disk. There is one
small file for each combination of volume, server address, credential context
and trusted keys.
Files of earlier combinations stay. The store works without this directory. If
a file cannot be read or written, or if others can change the directory, the
client goes on without it.
A history read can use up one mount attempt. While that read is still running,
the mount retries using any point in memory or checks from version 1.

Each history check verifies the head's signature and commit record. When it
resumes from an older saved version, it skips that version's commit record
and the roots and commit records of every earlier version. Damage to those
records goes unnoticed. If the head is the saved version itself, only the head
is checked. To make the next check start from version 1, stop the mount and
every other GranaryFS command that uses the store, then move the directory
aside to an unused name:

```text
mv "$STORE/history" "$STORE/history.old"
```

Moving the directory makes the next history check read the full chain.

If the server shows a head older than the saved version, the client checks
that history from version 1.

### `--commit-on-sync`

Without this flag a writable mount's syncs keep the default profile: fsync,
fdatasync, fsyncdir and an `O_SYNC` or `O_DSYNC` write return once the synced
bytes are durably registered with the authority as prepared state. Publication
happens later, when the mount commits its work.

With `--commit-on-sync` each of those calls returns only once a publication of
its own has landed and been installed as the mount's view. The publication
holds the synced file at the bytes that sync captured and every other file at
the bytes it last durably synced; writes the call did not sync stay in the local
overlay for a later commit, and are neither published nor lost by it. A call that
cannot reach its own landing within its deadline fails with EIO, or with ESTALE
once its publication is fenced; neither is a success, and the work stays in the
overlay. EIO does not prove the work unpublished: the authority may already
hold the landing, and the call failed reading it back, refreshing or installing
it. ESTALE is sticky: once the publication's attempts are exhausted (for
example by repeated timeouts) the mount is fenced, and later writes and
syncs also fail with ESTALE. Closing a file (flush and release) does not sync.

The flag is accepted only with `--writable`, and `mount.gran` does not take it:
`-o commit_on_sync` is an unknown option.

Every sync request is one publication, so the flag costs a root publication per
call. An `O_SYNC` or `O_DSYNC` write may cost two: the kernel can follow the
write's own sync request with an fsync of its own, which the mount answers as a
second request, and so as a second publication.

`--writable --reset-floor` clears only the mount-private floor after local binding
and authority/intent checks, before verifying the initial view. It does not clear
the shared floor, reset writer identity, discard the overlay or settle publication.
Remove the planted root first; use this option only after investigating the floor.
See [StaleHead recovery](#if-a-mount-refuses-to-start-with-stalehead).

`mount.gran` always mounts read-only. See the [fstab limitation](#what-a-mount-does-not-do).
The systemd unit forwards native flags through `GRAN_MOUNT_EXTRA`.
For opt-in, put only file paths and the context in its private environment file:

```text
GRAN_MOUNT_EXTRA="--writable --key-seed /etc/granary/signing/volume.seed --store-dir /var/lib/granary/writable-volume --client-cert /etc/granary/client.crt --client-key /etc/granary/client.key --credential-context mount-service"
```

Keep seed bytes in the separate 0600 file owned by the unit's service identity,
under a protected directory. Never put key bytes in the environment file or
`GRAN_MOUNT_EXTRA`. The unit still supplies root-key, cache and foreground;
its native writable operands pass every common admission gate.

### Stopping a writable mount

The owner’s `gran umount`, `SIGTERM`, `SIGINT` and `systemctl stop` start one
shutdown **before** unmount. The mount has a budget of `--shutdown-bound <seconds>`
to sync each dirty file, commit once and release ownership. If a scoped pass returns
`SyncSelectionUnrepresentable`, shutdown releases that preparation, skips the
remaining scoped syncs and proceeds to its complete commit. Other errors still
stop shutdown. The failed scoped caller receives no success acknowledgement.
The bound is 1 to 3600 seconds,
default 30; any other value, or the flag without `--writable`, is a usage error
(exit 2). `mount.gran` has no `-o` form for it. Once shutdown closes the store to
mutations, new writes and syncs answer `EROFS` and reads continue to be served.
A `SIGTERM` or `SIGINT` after the first stop request asks shutdown to stop early.
Nothing is discarded: the overlay keeps all uncommitted work.

The controller reports a lost sequence if it has no answer by the bound plus
500 ms. A deadline or signal cannot interrupt a thread waiting for the store
lock. Stalled local I/O can delay closing the store to mutations or keep the
sync worker blocked during daemon exit.

`SIGHUP`, which a closed terminal or a lost SSH session can send to a foreground
mount, starts the same shutdown. It never stops a shutdown that is already
running; send `SIGTERM` or `SIGINT` for that. The three signals work the same
way for a read-only mount.

While the mount command still prepares the mount, each of the three signals ends
it at once. Shortly before it creates the mount this changes: a signal that it
handles from then on, also one that arrived a moment earlier, lets the mount
start and then shuts it down cleanly. Several that arrive together can count as
one. The same holds if the mount was started with these signals blocked.

A mount that was started with `SIGHUP` ignored, for example with `nohup`, keeps
ignoring it and stays mounted. An ignored `SIGINT` or `SIGTERM` does not end the
preparation, but stops the mount later all the same: a script that starts
`gran mount … &` has `SIGINT` ignored, and `kill -INT` must still reach it. With
`--wait-for-server` both also end the preparation from its first pause on, with
status 130 for `SIGINT` and 143 for `SIGTERM`. A mount that cannot find out which
signals are ignored, or cannot take the three over, refuses to start.

Ctrl-C and a closed terminal signal the helper program `fusermount3` too, which
mounts and unmounts for a user who is not root. It inherits the blocked signals,
so it finishes its work. The mount command waits for that helper. If the helper
hangs, a `SIGINT` or `SIGTERM` that arrives after ten seconds of that wait ends
the command at once; one that arrived earlier only waits, so send it again. If
startup fails after the FUSE handshake but before the daemon starts
serving, the unmount gets its own ten seconds. The cache closes after the
unmount attempt, outside that wait.

If something else unmounted the mount, or its connection broke, the helper can
hang before you stop the command. The first signal then only starts the
shutdown. If the mount is gone, the next `SIGINT` or `SIGTERM` after that
shutdown ends the command. If the mount is still listed, the command waits for
the helper from then on. A `SIGINT` or `SIGTERM` that arrives after ten seconds
of that wait ends the command.

When such a wait ends the command, it ends by that signal, or with exit code 130
or 143 if the signal was ignored or the command is the first process of a
container. The helper can still run then, and the mount can stay listed without
a process that serves it, as after `SIGKILL`. See
[Recovering a wedged mount](#recovering-a-wedged-mount).

When a writable daemon exits it prints one status line to standard error (the
journal, under systemd). The table shows its data outcome; every line also names
the daemon's overall result and exit code. Released reports add the escaped
store and say counts were not reported; a clean report also names elapsed time.
`<store>` is the terminal-escaped spelling of your original `--store-dir`:

| Ending | Line |
| --- | --- |
| committed | `gran mount: shutdown committed seq=<seq> in <ms> ms` |
| nothing was owed | `gran mount: shutdown had nothing to commit` |
| the bound, or a signal | `gran mount: shutdown stopped at its bound after <ms> ms: <f> files (<b> bytes) unsynced, <o> operations uncommitted; the overlay, staging and intent are kept in <store>: preserve it; the next mount with this store can finish interrupted non-fenced shutdown before serving; fenced or damaged state needs explicit recovery` (`stopped by a signal` when that is what stopped it) |
| a step failed | `gran mount: shutdown failed (<class>) after <ms> ms:` and the same tail |
| the sequence was lost | `gran mount: shutdown lost its sequence after <ms> ms:` and the same tail |
| fenced | `gran mount: shutdown fenced after <ms> ms: <f> files (<b> bytes) unsynced, <o> operations uncommitted; the authority refused this mount's ownership or its commit; the overlay is kept in <store>: preserve it; recovery is explicit` |
| no shutdown ran | `gran mount: the shutdown did not run; the overlay is kept in <store>: preserve it; the next mount with this store can finish interrupted non-fenced shutdown before serving; fenced or damaged state needs explicit recovery` |

When the store is busy or the counts otherwise cannot be read,
`what was left could not be read` stands in their place. The sequence logs
its outcome as `mount.unmount`
([`operating-client-observability.md`](operating-client-observability.md)).

The exit code reports the data first, then the session, then the cache; the first
row that applies wins:

| Code | Meaning |
| --- | --- |
| **5** | fenced: the authority refused this mount's ownership or its commit; the overlay is kept and recovery is explicit |
| **4** | stopped at the shutdown bound or by a signal after the first stop request; everything is kept |
| **1** | a runtime failure: a failed shutdown step, a lost sequence, a crash while serving a request, or a session that did not end cleanly |
| **3** | unmounted, but the cache could not be closed cleanly, or the daemon exited with the mount already gone and before the session ended, so the cache close never ran |
| **0** | clean: released (or read-only), the session ended cleanly and the cache closed |
| **2** | a usage error; nothing was mounted |

**A file held open.** After its unmount the daemon waits up to 5 seconds for the
kernel to end the session. When nothing ends it, for example because a process
holds a file open on the mount, the daemon exits without waiting further, after
the commit: the holder then sees `ENOTCONN` (`Transport endpoint is not
connected`), and a shutdown that released exits 3, since the cache close never
ran. A mount namespace cloned while the mount existed can keep a private copy
and hold the session open the same way, even though the daemon's own unmount
succeeds. When the daemon stops waiting, it logs
`client.mount.session_outlived_unmount` with
`listed` (`gone`, `listed`, or `unknown`) and `connection` (`alive`, `gone`,
or `unknown`). Once the kernel has begun tearing the session down, the daemon
waits for the cache close however long it takes. To end this wait, send SIGINT or
SIGTERM, and repeat it while the daemon is still running. The daemon can then exit
before the cache is closed.

**Reusing a mountpoint.** On Linux, wait for the old daemon to exit before
reusing its path. For both read-only and writable mounts, the daemon reads
the mount table before requesting a plain unmount, a lazy detach or each
GranaryFS helper retry. This also applies when the session has already ended.

- If the original mount is on top at the startup path, the daemon
  attempts the operation.
- If it is gone from the table, the daemon skips the operation and
  waits for the session as usual. It reports any replacement at that path
  and leaves it alone. The session can still end cleanly.
- If it is still listed but has moved or is covered by another mount,
  or the table cannot be read or parsed, the daemon refuses its own unmount.
  The session result is a failure.

If startup could not capture an identity, the daemon warns and retains
path-based unmounts without this check. It cannot verify a clean session end
in that case.

The daemon does not follow a moved mount. Its exit ends the FUSE connection if
it is still open. If the process cannot end, see
[Recovering a wedged mount](#recovering-a-wedged-mount).
A moved mount can remain attached and disconnected. Check
`/proc/self/mountinfo` in the daemon's mount namespace and have the owner or
administrator unmount only the verified original at its current location.
Do not unmount by that path while another mount covers the original.
Pause writers until you verify the volume at the intended path. Writes into
the underlying directory stay there.

The daemon recognizes its mount by the device number and by the random number
that it gave the mount as `max_read=`. Linux reuses a device number at once,
so a later mount can have the same one, and almost certainly another random
number.

There is still a gap between reading the table and resolving the path for
unmount. The FUSE library
(`fuser`) can retry internally on permission failure or unmount during cleanup
on errors and session exit. Its connection check cannot identify the current
mount at that path. GranaryFS cannot insert a check inside those operations.
This includes a start that fails in the FUSE handshake: the library then
unmounts by path. If a start fails after the handshake, `gran mount` checks that
its own mount is on top before it asks for the unmount by path. Otherwise it
leaves the mount and names the commands to check and remove it.
The macOS build does not mount or unmount FUSE filesystems.

**Unmounting without a signal.** GranaryFS never refuses an operator's
external unmount. A plain
`umount` or `fusermount -u` of a mount with a file held open is refused by the
kernel with `EBUSY`, and the mount serves on, writes included. With nothing held,
the kernel ends the session and the daemon runs the same bounded shutdown and
exits by the table. A lazy unmount (`umount -l`, `fusermount -u -z`) removes the
mount from the table at once but keeps serving held files, writes included; the
shutdown runs only at the last close, and its bound starts then.

**Owner `gran umount`.** The command checks kernel mount ownership, authenticates
its daemon through a private control socket and asks for shutdown before unmount.
It waits for the daemon's complete shutdown, session and cache result and returns
that daemon's 0/1/3/4/5. A committed data report alone does not mean exit 0.
A second owner command subscribes to the same sequence without cutting it.
Read-only mounts report their daemon ending without an overlay. Raw store paths
are escaped for terminal safety in both commands' status.

The client waits from its first Stop byte for the advertised shutdown bound plus
35.5 seconds: 65.5 seconds by default, 3635.5 seconds at the maximum, or 35.5
seconds for read-only. This includes a 30 second reporting allowance for cache
close; it does not cut the daemon's cache close. Handshake and Stop/Accepted each
have a separate absolute 2 second deadline. Client timeout, lost connection,
truncated reply or daemon death before a complete valid Final means **exit 1,
outcome unknown**, never exit 4 or successful flush. Preserve the named store
and inspect the daemon's status. For a mount with source `gran` there is no
retry or second detach after Stop.
An unknown-cut report says “shutdown stopped; the cut was not recorded”.

For a mount with source `gran`, root controlling a different uid's mount
performs **detach only; shutdown outcome was not requested**. Its 0/1 attests
the verified detach only. A non-root foreign uid is refused. If an owner's
endpoint is absent or refuses connection before Stop, verified emergency detach
remains possible, but returns **1** even on success: **detached; shutdown
outcome unavailable**. Credential, custody, identity, version and framing
refusals never authorize that fallback. This fallback is for mounts with source
`gran`. A mount by name follows [its own rules](#mount-by-name): any missing
answer counts, also after Stop, and the lock and the record decide. Wait at the
original attachment target in the same mount namespace; moved or renamed mounts
have no endpoint relocation. Use the daemon's signal or service status when a
moved mount's shutdown outcome matters.

<a id="control-runtime-provisioning"></a>**Control runtime provisioning.** Non-root endpoints live beneath
`/run/user/<uid>/granary-umount`, with an already-provisioned owner-owned 0700
runtime parent. Root uses `/run/granary-umount`. No environment path or `/tmp`
fallback is used. Missing or insecure provisioning refuses a new attachment.
The systemd template uses `RuntimeDirectory=granary-umount`, mode 0700 and
`RuntimeDirectoryPreserve=yes`; use the same directives for a user service.
Non-logind deployments need administrator provisioning of `/run/user/<uid>`.
The parent must live as long as every daemon: user lingering may be needed.
Preservation across service stops does not prevent logind removing its parent
at logout. Never age-clean or recursively remove the shared directory. Each
daemon removes only its own socket and, once its mount is gone, its own
record. It leaves its lock file. Do not delete that file: it shows whether the
daemon still runs. Unexpected
runtime-directory removal leaves connected clients usable but new discovery
unavailable; no live rebind occurs and cleanup leaves replacements untouched.

**The bound and systemd.** The default bound fits inside systemd's 90 s stop
timeout together with the cache close. A larger bound needs `TimeoutStopSec=`
above the bound plus the cache close's own time; otherwise systemd's `SIGKILL`
ends the shutdown before its bound does.

### Going back to an older version

This section is for writable mounts. Read-only mounts need none of this.

**What happens to unpublished work.** Changes that are not published yet may
exist only in the store directory of the mount. An older version refuses a
volume whose journal the newer version has written, and does not change that
journal. With a new store directory it shows only published files. So the newer
version must publish everything first, from exactly this store.

1. Stop the mount as usual. Its result does not matter yet. From now on, nothing
   except these steps may open this store: no second mount, no script, no
   scheduled job. In this section, `$VOLUME` is the name of the volume. If
   systemd services use this store, do this for each volume in it: show the unit
   and keep the output for step 3, then block the service. After the block,
   `systemctl cat` no longer shows the command.

   ```sh
   systemctl cat "gran-mount@$VOLUME.service"
   sudo systemctl mask --now "gran-mount@$VOLUME.service"
   ```

2. Make sure that the disk with the store is mounted. This command shows the
   filesystem that holds the store directory:

   ```sh
   findmnt -T "$STORE"
   ```

   If it shows nothing, or if the store has its own disk or network filesystem
   and you see `/` or another one, mount the right one first. If you are not
   sure, stop here and stay on the newer version.

3. With the **newer** version, start the same store once more in a terminal. Run
   it as the user that always runs the mount; for the systemd service this is
   root, so open a root shell with `sudo -s` first. Use your own command, not an
   example:

   - **Without a systemd service:** take the command that you always use, with
     all its options and values. Do not type it again. Run it without `&` or
     `nohup`, so that it stays in the foreground of the terminal.
   - **With the systemd service:** the command is after `ExecStart=` in the
     output that you kept in step 1. If there is more than one, the last one
     counts. Replace `%i` with the name of the volume, `${CACHE_DIRECTORY}` with
     `/var/cache/granary/<name of the volume>`, and each `GRAN_` name with its
     value from `/etc/granary/mounts/$VOLUME.env`. Put a mountpoint that
     contains spaces in quotes. Keep everything from `GRAN_MOUNT_EXTRA`, also
     further `--pin` options.

   Keep a copy of this command for step 5.

   The start finishes interrupted work; this can take some minutes. In a second
   terminal, as the same user, wait until `findmnt "$MOUNTPOINT"` shows the
   mount and `ls "$MOUNTPOINT"` answers. Then press Ctrl-C once in the first
   terminal and wait until the command ends. Directly after that, in the same
   terminal, show its exit code:

   ```sh
   echo "exit code: $?"
   ```

4. **Go on only if all of this is true:**

   - The first terminal shows `opened existing local state` with your volume and
     store directory.
   - It shows `gran mount: shutdown committed seq=...` or `gran mount: shutdown
     had nothing to commit`.
   - It shows `exit code: 0`.

   Then all work for this volume in this store that could be recovered is
   published. If the start had to return a file to an older content, it normally
   reports that, but the report can be missing.

   If it shows `created new local state`, **stop**: `gran` did not find the
   state of this volume. Do not repeat step 3. First find out which filesystem
   and which store directory were used: compare the directory in the line with
   the one in your command, and run the check from step 2 again.

   If neither line appears, **stop** too. This does not show that the store is
   wrong: the line can be lost even if `gran` opened the right store. Find out
   in the same way which filesystem and which store directory were used. If the
   command ended with an error before the mount appeared, it may not have opened
   a store at all: remove the cause that the message names.

   In both cases, move and delete nothing while you are not certain. Only if it
   is certain that the start used a store on the wrong disk, follow [After a
   start on the wrong disk](#after-a-start-on-the-wrong-disk). If only the line
   is missing and the right filesystem and directory are certain, repeat steps 2
   to 4. Otherwise stay on the newer version.

   If `opened existing local state` appears, but one of the other two points is
   not true, remove the cause that the message names, then repeat steps 2 to 4.
   If the message asks for `gran recover`, do step 2 again, then run it with the
   newer version and this store; it must show `opened existing local state` too.

   If `gran recover` needs `--acknowledge-takeover`, the downgrade stops here.
   Do not add the option as part of this procedure. Finish the recovery with the
   newer version, as described in [Operating disk-loss
   recovery](operating-disk-loss-recovery.md). If it completes with this same
   store, begin again at step 2.

   **If this store cannot be recovered, or if the recovery continued with
   another store, do not install the older version: keep this store directory
   and stay on the newer version.** A takeover or a discard does not show that
   the work in this store was published.

   If the store directory holds other volumes too, do steps 2 to 4 for each of
   them before you go on.

5. Install the older version. Compare your command with the output of `gran
   mount --help` of that version. If it does not know one of your options, do
   not just leave the option out: it can change what the mount guarantees, for
   example `--commit-on-sync`. Decide first whether you can work without it. An
   older version can also require `--foreground`; then add it.

   The older version needs a store directory that does not exist yet, outside
   the first one. Give each volume its own new store directory: only one running
   mount can use a store. Keep the first directory: the older version cannot use
   it. Then do **one** of these:

   - Without a systemd service: run the command from step 3. Change only the
     store directory.
   - With a systemd service: do this for each volume that you blocked. Enter its
     new directory after `--store-dir` in `/etc/granary/mounts/$VOLUME.env`, and
     change nothing else there. If a drop-in has `RequiresMountsFor=` with the
     old directory, change it too and run `sudo systemctl daemon-reload`. Then
     run the commands below, and check the mount as described under [Readiness:
     the mount table is not the
     answer](#readiness-the-mount-table-is-not-the-answer).

   ```sh
   sudo systemctl unmask "gran-mount@$VOLUME.service"
   sudo systemctl start "gran-mount@$VOLUME.service"
   ```

If you stopped at step 2 or 4 and stay on the newer version, keep the settings
as they are. When the cause is removed and the check in step 2 succeeds, run the
same two commands to start the service again.

### After a start on the wrong disk

If the disk with the store is not mounted, a start as a user who may create the
directory makes a new, empty store at the same path. It prints `created new
local state`. The unpublished work is still in the store on the disk. To go
back to that store:

1. Stop the mount, for example with `systemctl stop gran-mount@<volume>`.
2. Move the new store to another place, for example
   `mv /srv/granary/store /srv/granary/store-wrong-disk`. Do this before you mount
   the disk, also when the stop succeeded: once the disk is mounted, it can hide
   the new store. If the store directory is itself the mount point of the disk, move
   only its contents.
3. Mount the disk.
4. Start the mount again. It prints `opened existing local state`.

Delete neither store. The new store can hold work that was not published before
the stop.

For the systemd unit, [wait for the disk with the
store](#wait-for-the-disk-with-the-store) prevents this.

## Choose a trust mode; there is no default

Exactly one of the three is required. Omitting all three is an error, not a
fallback — a mount is ambient, and many programs will traverse it without knowing
where the bytes came from, so the posture may not be chosen silently.

| mode | what it verifies | what it gives up |
|---|---|---|
| `--root-key ed25519:<64 hex>` | the publisher's signature over the root, which commits the whole tree by hash; the freshness floor applies | nothing, beyond needing the key distributed |
| `--manifest-root <algo>:<hex>` | the resolved root's `manifest_root` equals the id you supplied — the caller-pinned-content shape (composefs's `digest=`, dm-verity's root hash) | **freshness**: it pins content, not currency. Needs no key and no trust document |
| `--trust-server` | that the pinned endpoint is the declared content authority, and nothing more; the freshness floor still applies | **publisher authority**: a TLS pin authenticates a server, not whoever signed the tree |

`--root-key` trusts one publisher public key. If you repeat the flag, the
last occurrence wins. See [publisher public keys](cli.md#publisher-public-keys).

Note which modes carry a **freshness floor**, because it is what produces a
`StaleHead` refusal later: `--root-key` and `--trust-server` both do;
`--manifest-root` does not, because a caller-supplied digest pins content rather
than currency.

**What a mount reports it pinned.** When a mount opens a publication for reading,
it prints a line on its error stream naming that publication, followed by the
`history: not checked` line:

    gran mount: pinned volume=<volume> seq=<n> root=<root id> manifest-root=<manifest id>
    gran mount: history: not checked

A read-only mount prints this pair once. A writable mount that recovers at its
start can open several publications first, and prints a pair for each.

The second line describes the read view. Writable startup can separately
[check history during recovery](#how-the-history-of-a-volume-is-checked).

`root=` is the id of the root document at sequence `<n>`, as the publisher wrote
it; only `--root-key` checks its signature, so in the two keyless modes this line
says which root was opened, not that it was signed. `manifest-root=` is that
root's `manifest_root`, the id of the tree it names. It is the value
`--manifest-root` accepts, and the same id `gran publish` prints on its
`manifest-root` line (and `gran harvest` for a local store), so one publication
can be traced from the publisher to every mount. The two are different objects:
never compare a `root=` with a `manifest-root` value.

**All three keep the same structural integrity**: every object is re-hashed against
the id that named it, and the tree is walked at mount time. The two keyless modes print a
line beginning `gran mount: EQUIVOCATION: cache/wire root mismatch at …` when the
cached and wire views of a root disagree — grep for `EQUIVOCATION`, not for
"warning".

**Any machine-wide entry point requires `--root-key`** — the systemd unit,
the `/sbin/mount.gran` foreground helper, or any mount carrying `--allow-other`.
Delegating content authority for a whole machine is a decision only a publisher
signature can carry. What you will actually see, so you can grep for it:

- `--allow-other` (or `allow_root`) in a keyless mode:
  `allow_other makes this mount readable by every local user, which is a
  machine-wide entry point, and --root-key is required for one`
- `mount.gran` asked for a keyless mode:
  `mount.gran: --trust-server and --manifest-root are refused for this entry point`
- the unit, which hard-codes `--root-key`, given a second mode through
  `GRAN_MOUNT_EXTRA`: `more than one of --root-key, --manifest-root and
  --trust-server was given`, exit 2.

## `--allow-other`, in plain words

**Without it**, nobody but the user who mounted it can read the mount at all. For
the systemd unit that means root alone; every other local user gets
`Permission denied`.

**With it**, *every* local user who can reach the mountpoint can read the entire
snapshot and execute any entry carrying the signed exec bit, under their own
credentials — root included. That is the point of the flag and it is the whole
cost of it.

Either way: writes to a read-only mount fail `EROFS`, and the mount always carries
`nosuid` and `nodev`. A writable mount refuses `--allow-other`.
It deliberately does **not** carry `noexec` — executing a binary from the mount is
a supported operation, and the exec bit it honours is the one the publisher signed.

## Read-only content under disk pressure

When the free-space watermark prevents disk publication, a read-only mount can
keep verified content in RAM. A failed space query closes the same gate. Each
mount keeps at most eight grains and 4 MiB of decoded payload, evicting the
least recently used grains first. Larger grains bypass RAM. Delivery buffers
and filesystem read output are separate from this limit.

Every read still requires a binmap entry and checks the content hash and exact
declared length. Retained grains can serve reads during an outage. A miss tries
the disk cache and then the store as usual. Staging can still consume temporary
disk space before the watermark check. RAM retention never authorizes a disk
write. It ends with the session and cannot support offline startup.

## Manifest prefetch

Read-only mounts prefetch manifest nodes during startup by default.
Mounts with `--wait-for-server` skip manifest prefetch, including those started
by the boot service. For other read-only mounts, use any of these temporary
opt-outs for the next mount open.

- `gran mount --no-manifest-prefetch` ([#246]).
- For a direct `mount.gran` invocation, include `no_manifest_prefetch` alongside
  the required `foreground` in the `-o` list ([#246]).
- `GRANARY_NO_MANIFEST_PREFETCH=1` ([#246]). The value must be exactly `1`.

The opt-outs expire when the warm-cache issue ([#247]) closes or at the first
tagged release, whichever comes first. Writable mounts use the ordinary manifest
walk and refuse both the native switch and `GRANARY_NO_MANIFEST_PREFETCH=1`.
Library callers can temporarily set `MountOpenOptions::manifest_prefetch` to
`false` ([#246]).

The same cache can be used when remounting with the opt-out or when rolling back
to an earlier client. Before running the earlier client, remove
`--no-manifest-prefetch` from the command line. Remove both `ro` and
`no_manifest_prefetch` from the `-o` list of any direct `mount.gran` invocation.
Set `GRANARY_BENCH_MERGE_EXACT_READS=1` on a read-only CLI mount to measure
touching-range requests with one FUSE worker. Clear the setting to measure
concurrent exact-range requests.

During setup the reader can request up to 256 additional child nodes per
walk round from manifest nodes it already holds. With prefetch enabled, each
speculative request reserves 64 KiB, or the node's compressed size if that is
larger, against the manifest walk's 64 MiB speculation limit. A verified node
whose decoded size exceeds its reservation can still be stored in the disk
cache for the walk. Nodes already in the cache are left to the walk, unless the
file is empty or its size differs from the cache index. In that case the
prefetch reads the cache first, and the difference alone causes no download. An
unreadable or damaged file does. Frontier prefetch stays off when the cache is
opened read-only because another process holds it. If the cache cannot keep a
node, for example when it is full, the reader may fetch it again when needed. A
walk that fails validation can also fetch nodes it never uses.

A cold-start benchmark used a mixed GCC 14.3 and zlib 1.3.2 fixture on one VM
with an injected round-trip time of about 20.8 ms. Four interleaved trials per
configuration took 533 structure rounds in the baseline reader and 12 with
prefetch enabled. Median time to first listing was 15.67 s for the baseline
reader, 15.74 s for the benchmark reader with prefetch disabled, and 1.73 s
with prefetch enabled. GET counts and body bytes were the same in those trials.
Other tree shapes, cache states and network conditions can give different
results. Two warm-cache sparse-read slowdowns are tracked in [#247].

[#246]: https://github.com/granaryfs/granary/issues/246
[#247]: https://github.com/granaryfs/granary/issues/247

## Choosing a cache size

The default is 10 GiB of indexed objects per cache directory. Set the limit
to cover the content that is regularly reread, with room for manifest and
lookup objects. For example, `gran mount example.com/tools --cache-size 20GiB`
uses the volume card and its default cache directory. Plain-volume mounts,
`gran cat`, and server-backed `gran publish` require `--cache-dir` when you
set `--cache-size`. All mounts on the same disk draw from its free space.
Add their limits when budgeting disk capacity.

Use a whole number of bytes or a whole number immediately followed by
`MiB` or `GiB`, with that capitalization. The inclusive range is
**16,777,216 bytes (16 MiB)** to **17,524,406,870,024,074,035 bytes**.
The minimum accommodates one object at the cache's 16 MiB read ceiling.
The maximum leaves room in a 64-bit byte count for the largest possible
5% filesystem reserve. Zero, an out-of-range size, an unknown unit, or a size
without a cache directory on a command that needs one is a usage error
(exit 2), before any connection.

For `mount.gran`, add `cache_size=20GiB` to the comma-separated `-o` list.
For the systemd unit, add `--cache-size 20GiB` to `GRAN_MOUNT_EXTRA`; the
unit already supplies the cache directory. Startup reports the indexed
bytes in use and the limit, for example
`gran mount: Cache uses 1234 bytes, limit 21474836480 bytes.`

The limit counts the bytes of file content and metadata objects named by the
index. The index and its journal, stored roots, freshness records, lock and
guard files, temporary writes, and objects left unindexed after a crash or
failed unlink can use additional disk space. Unpublished changes live in the
separate writable store. In addition to the limit, ordinary cache writes
apply the filesystem free-space reserve, including for bookkeeping. The
reserve is the larger of 1 GiB and 5% of capacity. On filesystems of 1 GiB or
less, it is 5%. Setting a limit larger than the disk leaves this reserve in
effect.

The next writer opening the cache after a limit reduction evicts
least-recently-used indexed objects before serving reads or publishing.
For a full cache, startup can spend one filesystem unlink and index update
per object evicted, plus journal writes and any index compactions. The
number of objects and disk speed determine the time. A stop during eviction
is safe: unlinked objects are cache misses, and the next writer can resume
evicting. Stored roots, freshness records and unpublished changes stay.
`gran verify` checks the remaining objects. With the writer lock held by
another process, an opener that can proceed uses the cache read-only, skips
the trim, and reports usage as unavailable. Mount modes that need to write a
freshness floor still refuse a contended cache.

The index also has a 64 MiB snapshot read bound (1,864,134 entries with
the current format). A rebuild stops indexing objects at that bound and
leaves excess files on disk. It can still serve them after verifying their
hashes. Above the entry bound, a writer can also produce an oversized
snapshot that the next writer has to rebuild. The byte limit does not
budget space for unindexed files. Verified hits can adopt previously
unindexed objects and temporarily raise indexed usage above the limit,
until the next insert that needs space or the next writer open.

## The cache after a power cut

The client does not wait for the disk after each object that it stores in its
cache. After a power cut or a kernel crash, recently cached objects can be
missing or damaged, possibly all objects of a mount that had just finished. The
client checks the hash of every object that it reads from the cache, so it never
returns the damaged data.

With a server, nothing needs to be done. The client downloads a missing or
damaged object again when it needs it. A client that has the cache open for
writing then tries to store the object again. The cache limit or low free space
can prevent that, and the next read downloads it once more.

Without a server:

- A mount does not start, whatever the cache holds. This is also so without a
  power cut.
- A read-only mount that started with a server and then loses it can read only
  what is still cached or in memory.
- `gran cat` with a cache and `--root-key`, but without a profile or `--seq`,
  can read the version in its own freshness record if every object it needs and
  the signed roots of that version and its ancestors are cached. After a power
  cut this read can fail until the server is reachable. It does not search for
  another cached version.

Stored roots, the freshness records and the cache index are still synced when
they are written. The folder of a stored root is not, so a power cut can still
lose a root that was stored shortly before. `gran verify <cache-dir>` lists
damaged objects without changing the cache. It also lists objects that the index
names but whose files are missing, if no other process has the cache open for
writing and the index is usable.

Because the client does not wait, some write errors of the cache disk are
reported later or go unnoticed. An affected object is a miss at a later read and
is downloaded again. If objects are often damaged without a power cut, check the
disk and the kernel log.

## What blocks a mount

The Linux mount daemon normally runs four FUSE workers and eight download
workers for a read-only mount. A writable mount or a read-only mount using the
touching-range benchmark serves requests on one FUSE worker. On an ordinary
read-only mount:

- **The adapter state.** Lookups, attributes, listings and opens use this state.
  A read releases it before checking the content cache. A FUSE worker answers
  a local cache hit and queues a miss with its reply.
- **The content cache.** Reads take turns probing and updating the local caches.
  A download releases the cache lock during the store request and grain
  verification. Other workers can serve cached reads or download different
  grains. On its first turn, a read that needs a grain already being downloaded
  parks without a worker. When the download ends, the read goes to the back of
  the queue. Waiting reads hold no file data. A failed download gives the
  waiting read an I/O error. After a successful download, the resumed read
  checks the caches again. It downloads any missing grain or waits for an
  active download on its worker and uses that result directly.

The queue serves waiting reads in arrival order and has no separate length
limit. If all eight download workers are busy, new cache misses wait in the
queue. Cached reads, lookups and listings can still use the FUSE workers.
Local disk operations, including cache journal compaction, hold the cache lock
and can delay other reads. A free worker can still consult the file tree. A
support bundle can report the cache as `timed-out` while a local operation holds
the lock. Take it again when the mount is quiet.

When a stop signal or `gran umount` reaches the daemon, it signals pending
read-only fetches to stop before trying to unmount and attempts to reply to
waiting reads with an I/O error. A separate thread started with the download
workers makes those reply attempts. The kernel can disconnect before a reply
reaches its caller. A synchronous cache operation can finish before its fetch
observes the stop.

A recorded panic in a FUSE callback, download or stop reply stops read-only
fetches and logs the warning `client.mount.worker_panic` when warnings are
enabled. The daemon tries to unmount and leaves the cache's unclean-close
marker if this mount wrote one. A read-only mount exits 1 after a worker panic.
A writable mount that is already stopping can report its own exit code.

When the adapter enters `destroy`, it can tell the daemon to end its unmount
grace before draining reads or closing the cache. The mount can still be
listed. If the five-second drain deadline expires, the daemon abandons the
cache and leaves any existing unclean-close marker. For a read-only mount
with a clean kernel session end, a drain timeout yields exit 3 if no worker
panic was recorded. A recorded worker panic takes precedence and yields exit 1.

When a program uses the library directly, shutdown signals reads to stop and
uses a one-second budget to wait for downloads to retire and for the cache lock.
If the drain times out, shutdown returns an error and leaves any existing crash
marker. If the program has installed a local log, shutdown also submits a warning
to it; the log can drop the warning if it is full or closed. A reader still
finishing can hold the cache writer lock after shutdown returns. If that lock is
still held, an immediate remount with `--manifest-root` opens the cache read-only.
Mounts with `--root-key` or `--trust-server` refuse in that case. The next mount
that opens the cache for writing warns about the unclean close if the crash
marker is present.

**How big is that compaction stall?** Measured on a 100,001-entry volume, reading
every file once: the one read that carried the compaction took **3.63 ms against a
1.00 ms median for the pass — an excess of 2.6 ms**, with the journal collapsing
2,685,585 → 7 bytes. That is the observed delay on the read that triggered
compaction; other reads can wait for their turn while it runs.

If you want a second mount, **give it its own `--cache-dir`** — this is not a
performance preference, it is a refusal under `--root-key` and `--trust-server`.
A second process on the same cache directory cannot take the writer lock, and
rather than run on with a floor it could never persist, the mount refuses. With
`--manifest-root`, which keeps no floor, it warns and uses the cache read-only.
The refusal reads: `another process holds the writer lock on
this cache directory, so every floor write would be a silent no-op, and a mount
that cannot persist its floor must not pretend to have one — give the mount its
own --cache-dir`. Note also that the systemd unit is one instance per volume per
host, and `CacheDirectory=granary/%i` gives each instance its own directory
already.

## Re-mount a read-only publication

A read-only mount serves the publication it selected at startup until you
unmount it. To see a later publication, close open files and leave the mounted
directory. From another terminal, run `gran umount <mountpoint>` and wait for a
clean stop. Repeat the original discovery-mode `gran mount` command with the
same endpoint, TLS pins, trust mode, cache and other mount settings. Add
`--seq N` to select a known publication. With `--manifest-root`, give the digest
of the later publication; the original digest refuses a changed tree. Confirm
readiness with a bounded read of a known file, such as `timeout -k 5 30 cat "$mountpoint/$known_file"`.

For a systemd mount, follow the first two steps of the
[documented stop procedure](#recovering-a-wedged-mount) to stop the unit and
verify the mount is gone. After starting the unit again, use the
[bounded readiness procedure](#readiness-the-mount-table-is-not-the-answer).

For builds and rollouts, mount the exact root named by the release channel.
Run your publisher-verified `gran mount` command with `--seq N`, using the
channel's sequence for `N`. Compare the read receipt's `seq=` and `root=` with the
channel's sequence and root ID. Hand the mount to the build or rollout only
when both match and the bounded read succeeds.

### A reachable server can replay an old head

A server you can reach can keep serving an old, validly signed publication
indefinitely. Nothing in GranaryFS bounds how long. The signed freshness lease
that would bound it does not exist yet; [#132] makes it a prerequisite for
leaving the versioned-mount pilot and for any view that moves by default. Until it lands, "the newest
publication" means the newest one the server chooses to report. Each statement
below names the code that enforces it.

- **Discovery takes the server's word for the head.** Without `--seq`, the mount
  asks the server for the volume's highest sequence and uses that number
  (`open_with_cache` in [mount.rs][replay-mount]). The reply is a bare decimal
  number with no signature (`max_seq` in [http_store.rs][replay-http-store]). A
  server that withholds a newer publication looks the same as one that has none.
- **A signature proves who wrote a root, not when.** `--root-key` checks that the
  root names this volume and sequence and that a trusted key signed it
  (`resolve_root` in [resolve.rs][replay-resolve], `check_head` in
  [root_check.rs][replay-root-check]). That check reads no clock. The root's
  signed timestamp only becomes the mount's file times (`mount_time` in
  [filesystem.rs][replay-filesystem]). A writable mount replaces a timestamp
  that is ahead of the local clock (`start_time` and `stamp_view_change` in
  [times.rs][replay-times]).
- **The floors refuse only a lower sequence.** In `--root-key` and
  `--trust-server` discovery, a head below the mount-private or the shared
  floor is refused with `StaleHead`. A head equal to the higher floor is
  accepted (`open_with_cache`), so a server can serve the publication a floor
  records for as long as it likes.
- **A floor remembers only this cache directory.** Both floors are files in the
  cache directory. A missing or malformed file reads as no floor
  (`Cache::read_anchor` and `Cache::read_mount_anchor` in
  [cache.rs][replay-cache]) and counts as zero (`open_with_cache`). With a new
  cache directory, or after `--reset-floor` cleared the mount-private floor, the
  mount accepts any head at or above the floor that remains, once the root
  passes the trust mode's own checks.
- **Who raises each floor.** Every mount accepted in `--root-key` or
  `--trust-server` mode raises the mount-private floor to its sequence when
  that is higher (`Cache::raise_mount_anchor`), and never the shared one. Such a
  mount refuses to open on a cache whose writer lock another process holds
  (`open_with_cache`), and refuses with `FloorNotPersisted` when the floor file
  cannot be written or its directories cannot be synced (`accept_into_cache` in
  [mount.rs][replay-mount]).
- **The shared floor is a best-effort record, not a guarantee.** `gran cat`,
  after it verifies a head or a selected sequence, and a publish that warms the
  cache try to raise it (`resolve_head_verified_live` and `resolve_at_verified` in
  [resolve.rs][replay-resolve], `cache_winner` in
  [publication.rs][replay-publication]). The raise is skipped when another
  process holds the cache's writer lock: `gran cat` then uses the cache
  read-only and `Cache::raise_anchor` returns without writing, and a publish
  reports its cache warm as skipped. A failed write or directory sync only emits
  a diagnostic.
- **`--seq N` selects one publication and skips the floor comparison.** The
  mount asks for the root at N, not for the head, and the floor check runs only
  for a discovered head (`open_with_cache`). With `--root-key` the root at N
  must still verify. A pinned mount cannot tell that a newer publication exists,
  and it is not meant to.
- **`--manifest-root` pins content, not currency.** It reads and writes no floor
  and accepts any sequence whose root names the requested tree
  (`open_with_cache` and `accept_into_cache`).
- **A running read-only mount never asks again.** It serves the snapshot it
  opened until it is unmounted (`GranaryFs` in
  [filesystem.rs][replay-filesystem]). Only the writable mount's sync engine
  accepts a later root into an open session (`accept_root` in
  [writable_start/sync.rs][replay-writable-sync]). A replay that starts after a
  read-only mount opened does not affect it, and a newer publication does not
  reach it either.
- **Two signed roots at one sequence are refused only against a cached copy.**
  Under `--root-key`, when the cache already holds a different root at the same
  sequence that also verifies, the mount refuses with `CachedRootEquivocation`.
  The keyless modes print the `EQUIVOCATION` line and continue
  (`accept_into_cache`). A cache that holds no root at that sequence has nothing
  to compare. `gran mount` does not store roots itself; `gran cat` and
  `gran publish` with this `--cache-dir` do, so two mounts that use the same cache
  directory are not compared with each other.

Detecting a replay at the floor needs a second source of truth. For builds and
rollouts, compare the read receipt with the release channel as described above.

[`tests/replayed_head.rs`](../crates/granary-client/tests/replayed_head.rs)
pins the floor, `--seq` and fresh-cache behaviour above with `--root-key` trust.

[#132]: https://github.com/granaryfs/granary/issues/132
[replay-mount]: ../crates/granary-client/src/mount.rs
[replay-http-store]: ../crates/granary-client/src/http_store.rs
[replay-resolve]: ../crates/granary-client/src/resolve.rs
[replay-root-check]: ../crates/granary-store/src/crypto/root_check.rs
[replay-filesystem]: ../crates/granary-fuse/src/filesystem.rs
[replay-times]: ../crates/granary-client/src/overlay_store/times.rs
[replay-cache]: ../crates/granary-client/src/cache.rs
[replay-publication]: ../crates/granary-cli/src/publication.rs
[replay-writable-sync]: ../crates/granary-client/src/writable_start/sync.rs

## Readiness: the mount table is not the answer

`systemctl start` returning, or the process being alive, or even a row appearing in
the mount table, do **not** mean the mount is serving. The kernel mount is
established before the thread that answers requests is running, so there is a
window in which `findmnt` shows the filesystem and a read still has nobody to
answer it.

Wait for a **read**, under a bound:

```sh
mp=/srv/gran/<volume>
unit=gran-mount@<volume>.service

# 1. the row exists -- and the DAEMON is checked in the SAME iteration, so a
#    start-up failure surfaces in one pass with its journal, instead of after
#    the whole bound with a misleading ENOENT from step 2.
ready=0
for _ in $(seq 1 120); do
  if ! systemctl is-active --quiet "$unit"; then
    echo "the daemon is not active; its journal:" >&2
    journalctl -u "$unit" --no-pager >&2
    exit 1
  fi
  row="$(findmnt -rn -o SOURCE,FSTYPE --mountpoint "$mp" 2>/dev/null || true)"
  if [ "$row" = "gran fuse" ] || [ "$row" = "gran fuse.gran" ]; then ready=1; break; fi
  sleep 0.5
done
[ "$ready" -eq 1 ] || { echo "no GranaryFS mount appeared within the poll bound" >&2; exit 1; }

# 2. and something can actually be read through it
timeout -k 5 30 cat "$mp"/<a-known-file> > /dev/null \
  || { echo "the mount is attached but not serving" >&2; exit 1; }
```

`fuse` is the route a privileged mount takes; `fuse.gran` is the unprivileged
`fusermount3` route. Accept whichever your deployment uses, and no other.

`systemctl is-active` is not a readiness test on its own — it is true from the
moment `gran` execs — but it is exactly the right liveness test to fold INTO the
poll, which is why the loop above uses it that way.

**How long is long enough?** The eager whole-tree walk runs before the kernel
mount, so the mount is not readable until the whole tree has been validated — and
that is round-trip-bound rather than CPU-bound, so a warm cache helps a great
deal. Measured on release binaries (aarch64, loopback TLS), medians of three
trials:

| volume | entries | cold | warm |
|---|---|---|---|
| 10 files | 15 | 44.5 ms | 32 ms |
| 10,001 files | ~10,500 | 285 ms | 44 ms |
| **100,001 files** | ~105,000 | **2.8 s** | **0.13 s** |

**A hundred-thousand-entry volume is readable in about three seconds cold, and
about a tenth of a second warm.** Budget for that, keep the poll bound above, and
do not mistake the wait for a hang. **That bound is 120 iterations, not 60
seconds**: each one runs `systemctl is-active` and `findmnt` before its
`sleep 0.5`, so the wall time is 60 s plus 120 probes' worth of work — more than
60 s, never less. Size it in iterations if you need a real deadline, or wrap the
loop in `timeout`.

**Why the poll bound holds, and what it buys you.** These numbers are
the resumable validation cursor's: the mount validates the whole tree
eagerly, but a walk stopped by a missing node resumes in the directory
it stopped in rather than restarting from the root. The measured cold
cost is ≈ 0.9 ms per structure node and close to LINEAR across the two
scaling points (10.2× the nodes for 9.7× the time). So the bound leaves
≈ 22× headroom on the largest volume measured here.

**Do not turn that into a capacity number for YOUR volume.** On this hardware
the slope extrapolates to roughly 67,000 structure nodes inside the bound —
about two million entries — but it is fitted to two points from one generator over
LOOPBACK TLS, and three things move it. The walk is **round-trip-bound**: 96.5–96.9 %
of a cold attach is the walk, and a round costs 1.1–2.2 ms whatever the volume,
which is the shape of a per-round network exchange rather than of decode work.
That per-round cost is what a real network inflates: a volume needing 1,300
rounds at 20 ms a round is 26 s where here it is 2.8. (The measurement does not
separate the round's own latency from this loopback's RTT — it reports the
round, not the wire — so treat the per-round figure as an upper bound on how
little a remote backend could cost, never as a subtraction.) A tree with fewer
entries per node reaches the same node count on a much smaller directory tree.
And a deep narrow tree serialises rounds that a wide one batches. **Measure your
own worst case, keep the bound, and raise it when the volume, the topology or
the distance to the backend says to** — a bound you never hit costs nothing.

The mount-time figures above are from the 2026-09-08 measurement of the
resumable cursor. That run repeated the compaction stall above — same read,
same 2,685,585 → 7 byte collapse — at 3.3 ms against a 1.0 ms median, where
the figure above is 3.63 ms: the same millisecond-scale hiccup, run to run.
The lazy validator and parallel content fetching within one session are not implemented.

**For a consumer unit**: `After=gran-mount@<volume>.service` orders you after the
daemon's `execve`, **not after its mount**. There is no ordering primitive that
waits for the mount today — poll, as above, in the consumer's own `ExecStartPre=`.
The poll and the read after it can take more than 95 seconds, and systemd stops a
start after 90 seconds by default, so raise the consumer's `TimeoutStartSec=`.

## Install the client package

Build the package for your machine's processor, or get that package from your
maintainer. Use `granary-client-rhel7.rpm` on RHEL 7.9 x86_64 and
`granary-client.rpm` on newer RPM systems. Follow the
[build instructions](https://github.com/granaryfs/granary/blob/main/packaging/README.md#build-the-client-and-server-packages) to build it.

From the directory holding the package, run the command for your distribution.

| System | Install |
| --- | --- |
| Debian or Ubuntu | `sudo apt install ./granary-client.deb` |
| RHEL 8 or later, Fedora or Amazon Linux 2023 | `sudo dnf install ./granary-client.rpm` |
| RHEL 7.9 x86_64 | `sudo yum localinstall ./granary-client-rhel7.rpm` |
| openSUSE Leap 16 | `sudo zypper install ./granary-client.rpm` |

The package installs `/usr/bin/gran`, `/usr/sbin/mount.gran`, both mount
service templates and shell completions. On the systems listed above,
`/sbin` links to `/usr/sbin`, so `/sbin/mount.gran` is the same file.
This guide is available at
`/usr/share/doc/granary-client/operating-a-mount.md`. The install scripts create
`/gran` and `/var/cache/granary` if those names are free, and ask systemd to
reload where it runs. If a folder cannot be made, the script names it and the
installation goes on. Use [Mount at boot](#mount-at-boot) to enable an instance.
On RHEL 7.9, run `sudo yum install fuse` if you need the `fusermount`
helper. Its RPM version has no support for package recommendations.

If you installed the static archive, see its [removal steps](#remove). They
delete `10-systemd-219.conf`. If you changed that file, leave out its line: the
file then overrides the drop-in of the RHEL 7 package.

A local file can override the package. The installer leaves these four in place
and does not report them. This command shows the ones you have:

```sh
ls -l /usr/local/bin/gran \
  /etc/systemd/system/gran-mount@.service \
  /etc/systemd/system/gran-boot@.service \
  /etc/systemd/system/gran-mount@.service.d/10-systemd-219.conf
```

### Replace the old Debian package

If the machine has a `granary` package older than `0.1.0~`, installing only
`granary-client` removes that package and its `/usr/bin/granary-server`.
This includes `0.0.1~trial.1` and `0.0.1`.
The server's data stays on the machine. If it needs both programs, install
both replacements in one transaction.

```sh
sudo apt install ./granary-client.deb ./granary-server.deb
```

Follow the [server guide](https://github.com/granaryfs/granary/blob/main/docs/operating-the-server.md#install-the-server-package)
to configure and start the server.

### Upgrade or remove the client package

For an upgrade, use the command below with the new file. Running mounts keep
their existing process until you stop or restart them. Use the mount's normal
stop procedure first if you need it to switch to the new binary immediately.
After upgrading a RHEL 7.9 host to RHEL 8 or later, install the ordinary RPM
with `sudo dnf install ./granary-client.rpm`. Until you install it, the RHEL 7
RPM keeps its drop-in in place and mounts continue to use it. Release `1`
is newer than `0.el7` for the same GranaryFS version.

| System | Upgrade | Remove |
| --- | --- | --- |
| Debian or Ubuntu | `sudo apt install ./granary-client.deb` | `sudo apt remove granary-client` |
| RHEL 8 or later, Fedora or Amazon Linux 2023 | `sudo dnf upgrade ./granary-client.rpm` | `sudo dnf remove granary-client` |
| RHEL 7.9 x86_64 | `sudo yum update ./granary-client-rhel7.rpm` | `sudo yum remove granary-client` |
| openSUSE Leap 16 | `sudo zypper install ./granary-client.rpm` | `sudo zypper remove granary-client` |

To retire a mount, stop it and disable any service instance that starts it at
boot before removing the package. On Debian or Ubuntu, `sudo apt purge granary-client`
also leaves your mounts, enabled instances, cards, drop-ins, caches and data in place.

## Install the static client archive

`granary-client-VERSION-linux-x86_64.tar.gz` holds a static `gran` for x86_64 Linux,
and `granary-client-VERSION-linux-aarch64.tar.gz` holds one for arm64 Linux. It
needs no C library or other shared library from the system, so it also starts
where the Debian package cannot be installed. There is no published archive
yet. [`packaging/README.md`](../packaging/README.md#build-the-static-client-archive)
says how to build one.

| File | Use |
| --- | --- |
| `gran` | the client |
| `gran-boot@.service` | [the service for a volume with a card](#mount-at-boot) |
| `gran-mount@.service` | [the systemd unit](#the-systemd-unit) for a volume with an environment file |
| `gran-mount-systemd-219.conf` | [the drop-in for systemd 219](#rhel-7-systemd-219) |
| `operating-a-mount.md` | this guide |
| `LICENSE-APACHE` | the license of GranaryFS |
| `THIRD-PARTY-NOTICES` | the licenses of the packages named in the linker command of `gran` |

The archive does not contain `granary-server`. In the copy of this guide in the
archive, links to other guides do not work. Those guides are in `docs/` in the
repository.

### FUSE support

The archive brings no FUSE support. That comes from the system:

- **Every mount** needs a kernel with FUSE and the device `/dev/fuse`. If this
  command prints nothing, FUSE is not available yet:

  ```sh
  grep -w fuse /proc/filesystems
  ```

  Then try `sudo modprobe fuse`. If the module cannot be loaded, the system's
  administrator must first make FUSE available. No volume can be mounted before
  that.
- **A mount by root**, which includes the systemd unit, needs nothing else.
- **A mount by another user** also needs a FUSE mount helper that belongs to
  root and has the set-user-ID bit, because the kernel lets only root mount and
  unmount directly. `gran` looks for `fusermount3` first, from the package
  `fuse3`, and then for `fusermount`, which older systems have in the package
  `fuse`. Either one is enough. With neither, `gran mount` ends with
  `No such file or directory`. The user also needs the private folder
  `/run/user/<uid>`. See
  [Control runtime provisioning](#control-runtime-provisioning).

`gran cat`, `gran publish` and other commands that do not mount need no FUSE.

### Which systemd the unit needs

`Type=exec` and the variable `CACHE_DIRECTORY` are new in systemd 240, and
`CacheDirectory=` and `RuntimeDirectoryPreserve=` in systemd 235. A distribution
can add them to an older version: the unit also worked in a test with systemd
239 on Linux 4.18. `systemctl --version` prints the version.

**On RHEL 7**, which has systemd 219, the unit starts only with the drop-in
`gran-mount-systemd-219.conf`. [RHEL 7 (systemd 219)](#rhel-7-systemd-219) says
what it does and lists the tested systems.

### Install

Use `install` for these steps, not `cp` or `mv`. On a system that enforces
SELinux, systemd refuses to start a program with a wrong label. A moved file
keeps the label of the folder it came from, and `cp` over an existing file
keeps the label of that file, also a wrong one.

Use one installation method on a machine. Remove the package before installing
the archive so that the executable and service templates come from the same
installation.

1. Set the version from the download name and check the download.
   **Stop here if the check does not print `OK`.**

   ```sh
   version=0.0.1
   archive="granary-client-${version}-linux-$(uname -m)"
   sha256sum -c "$archive.tar.gz.sha256"
   ```

2. Unpack it.

   ```sh
   tar -xzf "$archive.tar.gz"
   cd "$archive"
   ```

3. Install the program and the documents, and check that the installed program
   runs.

   ```sh
   sudo install -m 0755 gran /usr/local/bin/gran
   sudo install -d -m 0755 /usr/share/doc/granary
   sudo install -m 0644 operating-a-mount.md LICENSE-APACHE THIRD-PARTY-NOTICES /usr/share/doc/granary/
   /usr/local/bin/gran --version
   ```

4. To mount with systemd, install the unit.

   ```sh
   sudo install -m 0644 gran-mount@.service /etc/systemd/system/gran-mount@.service
   ```

   Only on systemd 219, also install the drop-in.

   ```sh
   sudo install -D -m 0644 gran-mount-systemd-219.conf /etc/systemd/system/gran-mount@.service.d/10-systemd-219.conf
   ```

   Let systemd read them. Skip `restorecon` on a host without SELinux.

   ```sh
   sudo restorecon -R /etc/systemd/system/gran-mount@.service*
   sudo systemctl daemon-reload
   ```

Then configure a volume as [the next section](#the-systemd-unit) describes, or
mount it by hand.

### Upgrade

A running mount keeps the program it was started with, so stop every mount
before you replace a file. Read
[Stopping a writable mount](#stopping-a-writable-mount) before you stop one that
may hold unpublished work. Keep the old archive in case you want to go back.

1. Note the units that run and every GranaryFS mountpoint. The second command
   can also list FUSE mounts of other programs. A GranaryFS mount has the type
   `fuse` or `fuse.gran`, and the source `gran` or a name like
   `example.com/tools`.

   ```sh
   systemctl list-units --plain --no-legend 'gran-mount@*' 'gran-boot@*'
   findmnt -rn -o TARGET,SOURCE,FSTYPE -t fuse,fuse.gran
   ```

2. Stop the units. Stop each mount that was started by hand with
   `gran umount <mountpoint>`, as the user who started it.

   ```sh
   sudo systemctl stop 'gran-mount@*' 'gran-boot@*'
   ```

3. Check the whole mount table and the processes.

   ```sh
   findmnt -rn -o TARGET,SOURCE,FSTYPE
   pgrep -ax gran
   ```

   Go on only when the first command prints the table without an error, no line
   of it is a GranaryFS mount, and the second command prints nothing. A mount can
   still be listed after its process has ended, also at another path if it was
   moved. Follow
   [Recovering a wedged mount](#recovering-a-wedged-mount) for it first.
4. In an empty folder, follow all steps of [Install](#install) with the new
   archive. They replace the files and, if you installed the unit, reload
   systemd. If you use `gran-boot@.service`, also repeat the steps of
   [Set up the boot service from the archive](#set-up-the-boot-service-from-the-archive).
5. Start each unit that you noted, for example `sudo systemctl start gran-mount@<volume>`.
   Start the other mounts again by hand.

The configuration in `/etc/granary` and the caches stay as they are. To go back,
repeat the upgrade with the archive you kept.

### Remove

1. Follow steps 1 to 3 of [Upgrade](#upgrade), so that no mount is left. For
   each unit that starts at boot, also run `sudo systemctl disable` with its
   name in quotes. This lists them, also those that do not run now:

   ```sh
   ls /etc/systemd/system/*.wants/ | grep -E '^gran-(boot|mount)@'
   ```

2. Remove the units and let systemd forget them. `rm -f` prints nothing for a
   file that was not installed.

   ```sh
   sudo rm -f /etc/systemd/system/gran-mount@.service /etc/systemd/system/gran-boot@.service
   sudo rm -f /etc/systemd/system/gran-mount@.service.d/10-systemd-219.conf
   sudo systemctl daemon-reload
   ```

3. Remove the program, the documents and their folder. `rmdir` leaves the folder
   if it holds files of another package.

   ```sh
   sudo rm /usr/local/bin/gran
   sudo rm /usr/share/doc/granary/operating-a-mount.md /usr/share/doc/granary/LICENSE-APACHE /usr/share/doc/granary/THIRD-PARTY-NOTICES
   sudo rmdir /usr/share/doc/granary
   ```

This leaves your own files: the configuration in `/etc/granary`, your own unit
drop-ins in `/etc/systemd/system`, the caches in `/var/cache/granary` and the
stores of writable mounts. A store can hold work that was never published. A
cache holds the saved minimum versions, which protect against replay of an old
version. Keep both if you may mount the volume again.

## The systemd unit

For a volume with a card, use `gran-boot@.service`. See [Mount at boot](#mount-at-boot).
Services of both kinds can run on one machine.

`packaging/gran-mount@.service` is a template: one file serves many volumes, one
instance per mount. **The instance name IS the volume name**, so the unit, its
cache and its configuration cannot disagree about which volume they are for.

Install. After installing the [client package](#install-the-client-package),
skip steps 1 and 3: the package has its own `/usr/bin/gran` and its unit in
`/usr/lib/systemd/system`. After an installation from the
[static client archive](#install-the-static-client-archive), step 1 is done, and step 3
only if you installed the unit. The unit does not
start on every systemd: see
[Which systemd the unit needs](#which-systemd-the-unit-needs).

1. Put the binary at **`/usr/local/bin/gran`** — and use `install`, never
   `cp` or `mv`. On an SELinux-enforcing host systemd will only execute an
   appropriately labelled file; `/usr/local/bin` is `bin_t` by policy, but a `mv`
   PRESERVES the source's label, a `cp` over an existing file keeps that file's
   label, also a wrong one, and the unit then fails `203/EXEC`.
   Relocating the binary is a drop-in (`ExecStart=` to clear, then `ExecStart=…`).
2. Write `/etc/granary/mounts/<volume>.env`. The four lines `stack.sh start`
   emits are already the right shape; add `GRAN_MOUNTPOINT=` and, only if the mount
   is meant to serve the whole machine, `GRAN_MOUNT_EXTRA=--allow-other`.
   [What reads the environment file](#what-reads-the-environment-file), below,
   says which names the unit expands and which `gran` reads. Nothing
   in this file is secret — an endpoint, a public SPKI pin, a public signing key and
   a volume name — so 0644 root-owned is fine, and it is worth saying so rather than
   leaving someone to guess that the "key" is private.
   To opt out of manifest prefetch, add `GRANARY_NO_MANIFEST_PREFETCH=1`
   ([#246]) to this file and restart the mount unit.
3. **Install the unit itself** — the step it is easiest to skip, and `enable`
   fails with `Unit gran-mount@.service not found` if you do:
   `install -m 0644 packaging/gran-mount@.service /etc/systemd/system/` then
   `systemctl daemon-reload`.
   On a host with SELinux, run
   `restorecon /etc/systemd/system/gran-mount@.service` before the reload. On
   AlmaLinux 8.10, `install` gave the file a label that systemd may not read,
   and `start` failed with the same `not found` message.
4. Create the mountpoint as an existing, empty directory, and note that
   `GRAN_MOUNTPOINT` must be an ABSOLUTE path.

   `gran mount` checks that the mountpoint is an existing directory and that
   no filesystem is already mounted there. It refuses a symlink as the final
   component of the mountpoint path and follows symlinks in parent components.
   It then refuses a `--cache-dir` or, for writable mounts, a `--store-dir` if
   it resolves to the same directory as the mountpoint or if one directory
   contains the other.
   Finally, it checks that the mountpoint is empty unless you pass `--force`.
   Neither `gran mount` nor `gran umount` checks the ownership or permissions
   of its parent directories. The systemd unit runs as root. If another user
   can replace a path component between the check and use, root may mount
   or unmount at a different location. Use a root-owned path such as
   `/srv/gran/<volume>` and keep every component root-owned and `0755`
   or tighter. Avoid `/tmp`, home directories and group- or world-writable
   directories for both commands.
5. On systemd 219, follow [RHEL 7 (systemd 219)](#rhel-7-systemd-219)
   to install the drop-in and start the mount. Otherwise run
   `systemctl enable --now gran-mount@<volume>`, then use the readiness probe
   above — `systemctl is-active` alone is not readiness.

The cache lives at **`/var/cache/granary/<volume>`**, mode 0700, created by
systemd's `CacheDirectory=` and **persisting across restarts**. It holds the
fetched objects, the journal, and the mount-private freshness floor at
`anchors/<volume>.mount`. Size your disk for it, and know where it is before you
need the recovery section.

**Logs.** The daemon writes to standard error, which systemd forwards to the
journal (`journalctl -u gran-mount@<volume>`). To get JSON lines for a log
pipeline, a rotated file, or the correlation id carried by the events of an
operation, see
[`operating-client-observability.md`](operating-client-observability.md): add
`GRANARY_LOG_FORMAT=json` (or `GRANARY_LOG_FILE=...`) to the instance's `.env`
file. The page also lists every event name and field a script may match.

**Do not add filesystem-namespace hardening to this unit.** `PrivateMounts=yes`,
`ProtectSystem=`, `ProtectHome=`, `PrivateTmp=`, `ReadOnlyPaths=` and about twenty
siblings each put the service in its own mount namespace, and the mount it makes is
then invisible to every other process on the machine. **`PrivateMounts=no` does not
undo that** — it is the default, and the other directives create the namespace
independently. The unit ships a hardening set that is namespace-free **by
MEASUREMENT** — every directive in it was executed against a real mount on
systemd 259 and against the directive matrix on systemd 255 — and carries the
forbidden list in a comment with that reason. One member of that list behaves
differently and the unit says so rather than smoothing it over: `PrivateUsers=yes`
leaves the daemon in the host's namespace but makes the mount FAIL outright
(rc 32). So the rule is "own namespace, or a mount that cannot happen at all".
`scripts/unit-check.sh` is what actually enforces the list; the comment is not
the gate.

The instance name is a volume name, and `gran` accepts only a DNS-1123 label —
lowercase letters, digits and hyphens. systemd reads the `EnvironmentFile=` before
`gran` can check that name. What keeps the file inside `/etc/granary/mounts/` is
`%i`, the still-escaped instance name, which cannot contain a `/`. Do not change it
to `%I`: the unescaped name can contain `../`.

**Stopping, and why not to shortcut it.** The unit deliberately sets no
`TimeoutStopSec=`, so systemd's default of 90 s applies. That is not
carelessness: closing the cache flushes and may COMPACT synchronously, and a bound
chosen below that cost turns a slow-but-correct close into a SIGKILL — which
leaves precisely the disconnected mount the recovery section below exists for. So
a `systemctl stop` that takes tens of seconds is doing its job. **Do not
`kill -9` it at thirty seconds; that is how the wedge gets manufactured.** If you
need a bound for automation, set one that exceeds your own measured worst-case
close, and raise it rather than lowering it.

To relocate the binary, drop in
`/etc/systemd/system/gran-mount@.service.d/10-path.conf` with an empty
`ExecStart=` followed by your own `ExecStart=…`, then `systemctl daemon-reload`.

`Restart=` stays `no` on purpose: a daemon killed after the stop timeout leaves a
disconnected mount at the mountpoint, and the next start refuses while that row
exists, so restarting would only flap.

### RHEL 7 (systemd 219)

Install the optional drop-in on systemd 219. It creates the cache,
sets `CACHE_DIRECTORY`, and keeps the shared control folder when a mount
stops. From the repository root, run these commands as root after step 4.
The example uses a volume named `tools`. The RHEL 7.9 client package includes
this drop-in. With that package installed, run the two `systemctl` commands
that enable and start the instance.

```sh
install -D -m 0644 packaging/gran-mount-systemd-219.conf /etc/systemd/system/gran-mount@.service.d/10-systemd-219.conf
restorecon -R /etc/systemd/system/gran-mount@.service.d
systemctl daemon-reload
systemctl enable gran-mount@tools.service
systemctl start gran-mount@tools.service
```

Skip `restorecon` on a host without SELinux. If you installed the drop-in from
the [static client archive](#install-the-static-client-archive), only the last
two commands are left.

Use the readiness probe above. systemd 219 ignores `Type=exec`, so
`start` can return 0 even when systemd could not run `gran`.

The cache folders and `/run/granary-umount` must belong to root. The unit's
capability limit prevents it from fixing a wrong owner.

The drop-in keeps the caches in `/var/cache/granary`. Moving them on systemd 219
is not described yet. If you changed a local drop-in to move them, keep that file
and its caches on every upgrade, also when you change to the package. The caches
hold the saved minimum versions, which protect against replay of an old version.

On the tested systemd 219 build, the system call, architecture and address
family limits have no effect because that build lacks seccomp. The settings
that systemd reports as unknown also have no effect. Check the journal for
those messages.

After an upgrade to systemd 235 or later, check the main unit on a test host
running the upgraded build. Distributions can add features to older releases,
so check what the build does.

1. Configure two test volumes. If the test host has the RHEL 7 RPM, run
   `sudo dnf install ./granary-client.rpm` to replace it with the ordinary RPM
   and remove the packaged drop-in. If you installed a local copy of the
   219 drop-in on the test host, remove it with
   `sudo rm /etc/systemd/system/gran-mount@.service.d/10-systemd-219.conf`
   and run `sudo systemctl daemon-reload`.
   Start both mounts with fresh test caches. Use the readiness probe and
   check that systemd created each cache at the expected path, owned by root
   with mode 0700.
   For each daemon, check that its `CACHE_DIRECTORY` is that path. For example,
   as root for the `tools` volume, the first command must print `root 700`,
   and the last one must return 0; it prints nothing.

   ```sh
   stat -c '%U %a' /var/cache/granary/tools
   pid=$(systemctl show -p MainPID --value gran-mount@tools.service)
   grep -zqxF 'CACHE_DIRECTORY=/var/cache/granary/tools' "/proc/$pid/environ"
   ```

2. Stop one test mount. Check that `stat -c '%U %a' /run/granary-umount`
   still prints `root 700` and that `gran umount` of the other mount returns 0.
3. Once those checks pass, go to the other upgraded hosts. On each one, stop
   the mounts. If it has the RHEL 7 RPM, install the ordinary RPM with
   `sudo dnf install ./granary-client.rpm`. The upgrade removes the packaged
   drop-in. If you installed a local copy and did not change it, remove it with
   `sudo rm /etc/systemd/system/gran-mount@.service.d/10-systemd-219.conf`
   and run `sudo systemctl daemon-reload`.
   Before starting the mounts again, check that the main unit will use the
   cache paths you intend, especially if you moved the caches.

The manual mount test used the following versions. Tested does not mean supported.

| Distribution | Kernel | systemd | FUSE |
| --- | --- | --- | --- |
| CentOS 7.9 | 3.10 | 219 | 2.9.2 |
| AlmaLinux 8.10 | 4.18 | 239 | 2.9.7 |
| Debian 13 | 6.12 | 257 | 3.17.2 |

### Wait for the disk with the store

If a writable mount keeps its store on a separate disk, let the unit wait for
that disk. Create
`/etc/systemd/system/gran-mount@<volume>.service.d/20-store-disk.conf` with the
absolute store directory of this volume:

```ini
[Unit]
RequiresMountsFor=/srv/granary/store
```

Then run `systemctl daemon-reload`. systemd now mounts the disk before it starts
the service, and does not start the service if that fails. The disk needs an
entry in `/etc/fstab` or a mount unit. A disk that was only mounted by hand is not
enough: after a reboot systemd does not know it.

### What reads the environment file

systemd loads the variables in `/etc/granary/mounts/<volume>.env` into the
daemon's environment. Two readers take values from it, and they use different
names.

- The unit's `ExecStart=` expands the `GRAN_*` names. `${GRAN_MOUNTPOINT}`,
  `${GRAN_ENDPOINT}`, `${GRAN_PIN}` and `${GRAN_ROOT_KEY}` each become exactly one
  argument. `$GRAN_MOUNT_EXTRA` is split at whitespace into zero or more
  arguments. `gran` itself reads no `GRAN_*` name. `GRAN_VOLUME`, which
  `stack.sh start` also prints, is not used: the instance name selects the
  volume. `${CACHE_DIRECTORY}` comes from the unit's `CacheDirectory=`, not from
  this file.
- `gran` reads its own variables directly, and the unit expands none of them.
  On the `gran mount` path, GranaryFS's own code, built without its
  test-harness features, reads:
  - `GRANARY_LOG_FORMAT`, `GRANARY_LOG_FILE`, `GRANARY_LOG_FILTER`,
    `GRANARY_LOG_CONFIG`, `GRANARY_LOG_PATHS` and `RUST_LOG`, before the mount
    starts ([`operating-client-observability.md`](operating-client-observability.md)).
    The log filter is the first of these that is set: the `--log-filter` flag,
    `GRANARY_LOG_FILTER`, `filter` in the logging configuration file, then
    `RUST_LOG`. With none of them, or with `RUST_LOG` empty, it is `info`. A
    `RUST_LOG` that cannot be read as a filter also gives `info`, with a
    `log.filter_rejected` event. The unit passes no logging flags, and
    `GRAN_MOUNT_EXTRA` cannot add one, because those flags go before the `mount`
    command. A set-ID run ignores all of these variables.
  - `GRANARY_NO_MANIFEST_PREFETCH` ([Manifest prefetch](#manifest-prefetch)).
    A writable mount refuses it when set to `1`.
  - `GRANARY_BENCH_MERGE_EXACT_READS`, the read-only benchmark opt-in that
    [Manifest prefetch](#manifest-prefetch) mentions.
  - `NO_COLOR` and `TERM`, only when standard error is a terminal and the
    color setting is `auto`. Under the unit, standard error is the journal.
  - `HOME`, on a writable mount, to decide where the `--key-seed` ancestor
    check stops.
  - `XDG_CACHE_HOME` and `HOME`, on a [mount by name](#mount-by-name) without
    `--cache-dir` by a user other than root, to choose the default cache.

  Test-harness builds also read `GRANARY_STDERR_PANIC`, `GRANARY_STDERR_PROBE`
  and the `GRANARY_RESTART_*` names. The features that add them do not compile
  when debug assertions are off, as they are in the release profile by default.
  Libraries that `gran` depends on may read variables of their own, which this
  list does not cover.

`gran mount` does not read `GRANARY_TLS_PINS`. The unit passes
`--pin ${GRAN_PIN}`, and it appends `$GRAN_MOUNT_EXTRA` after its own operands.
`gran mount` accepts `--pin` more than once and trusts every pin it is given,
so a `--pin` in `GRAN_MOUNT_EXTRA` adds to the pin from `GRAN_PIN`. When you
rotate pins, check `GRAN_MOUNT_EXTRA` as well as `GRAN_PIN`.

The unit keeps the `GRAN_*` names because systemd expands them directly in
`ExecStart=` and cannot fall back from one name to another. A name with the
wrong prefix is never reported: systemd loads it and nothing reads it. If one
of the four required `GRAN_*` names is missing, `gran` gets an empty argument
and refuses it. `GRAN_MOUNT_EXTRA` with the wrong prefix, or a `GRANARY_*`
setting written as `GRAN_*`, is silently not applied.

## Seeing what the mounts are doing

`gran status` shows every GranaryFS mount in the mount table of this machine, also when a
mount hangs or its process was killed. It needs no network, opens no mountpoint and
changes nothing.

```sh
gran status
gran status /mnt/tools
gran status example.com/tools
```

```text
/mnt/tools   example.com/tools   user 0   read-only   version 41   working
/mnt/old     ?                   user 0   ?           ?            its process has ended
  next: gran umount '/mnt/old'
```

With a mountpoint or a name, it shows all details of these mounts: when the mount
started, the server, the cache with its size and limit, and the store of a writable mount.
Give the mountpoint as `gran status` lists it. Links in it are not followed. The address of
the server appears without a user name, a password or a query, and no secret or key file is
named. If an `@` stands behind the host, a part of a password could be there, so the address
is left out.

Run the command as the user who runs the mount. The mount process answers only that user,
so a mount of anyone else is "unknown", also for root.

| State | What it means | What to do |
| --- | --- | --- |
| working | The process answered. A lost server or a failed read stands in its place, and can make the exit code 1 | Run the command after `next:`, if there is one. It only looks at the server. A mount by address has no such line without a publisher key or if its address is left out |
| its process runs and does not answer | No answer came within 2 seconds | Follow [Recovering a wedged mount](#recovering-a-wedged-mount) |
| its process has ended | Reads fail with `Transport endpoint is not connected` | Run the command after `next:`, then mount again. Without such a line, follow [the manual steps](#mount-by-name) |
| unknown | The reason follows: another user, starting, closing, no record of this mount, or a change at this moment | Nothing, or ask as the other user |

A mount is "closing" from the start of its shutdown. A writable mount can stay in this state
for as long as its last publication may take. The state is also shown if the mount process
lost its control service.

If a FUSE mount is at or above `/run/granary-umount`, or `/run/user/<uid>/granary-umount`
for other users, `gran status` does not look into that folder, because this could hang. It
then says only that the mounts of this user are unknown.

A failed read stays in the output until a later read gets its data from the server. If the
server gave no usable answer or was too busy, the failure counts as a problem for five
minutes after the last such read. So an alarm lasts as long as people run into it, and an
idle mount does not raise one for ever. Every other reason counts until a read succeeds,
because someone has to act: a wrong certificate, refused access, or content that is
missing or damaged. A later timeout does not hide such a reason.

For a writable mount, status also reports work against the version the mount serves.
It counts named files with pending content or length edits and adds their current
logical sizes. A newly created empty file counts as one file and zero bytes. A large
file with one changed byte counts in full. Writing identical bytes also counts because
the mount does not compare content. A default fsync can prepare a file for publication
while its edits still count against the served version.

When there are zero files, status can still show changes to names or permissions.
Look at both `unpublished_changes` and `publication_unsettled` in JSON. A durably
recorded publication attempt can leave the mount unsettled even when both counts
are zero and the journal has no edits to report. The mount records the attempt
before sending the request.

Status also shows when the commit loop began retrying slowly, the last failed commit
step, and why commits stopped if the loop ended early, including when adoption
closes the view. A landing clears the stall and last failure. When normal shutdown
closes the mount to mutations, it clears the stall, last failure and stop reason.
The [CLI guide](cli.md#showing-the-mounts-of-this-machine) describes each field.

### Use it for monitoring

The exit code is 1 if a mount has a problem, and 0 otherwise. Pending files or journal
edits alone are ordinary work. A commit stall, stop, failure or unsettled publication
counts as a problem even while the mount answers. An unknown mount counts as none. So this line is
enough for a check that runs as the user of the mounts:

```sh
gran status > /dev/null || echo "a GranaryFS mount needs attention"
```

It does not notice a mount that is missing. For a mount that must be there, name it. The
command then also ends with 1 if nothing is mounted there:

```sh
gran status /mnt/tools
```

For scripts, `--json` prints one line. This lists the path, state and next command of each
problem:

```sh
gran status --json |
  jq -r '.mounts[] | select(.problem) | [.path, .state, .next_command // ""] | @tsv'
```

[The fields and exit codes](cli.md#showing-the-mounts-of-this-machine) are in the
reference of the command line.

## Recovering a wedged mount

Symptoms: reads hang; or they fail with `Transport endpoint is not connected`; or
removing the mountpoint entry fails with `EBUSY`.

On Linux, a daemon that gives up on its FUSE session tries to abort its own connection
as it exits, after reporting its shutdown result. It needs the connection's `abort`
file under `/sys/fs/fuse/connections`, which it opens when it starts. It does not
try while its session thread still runs if it made no attempt to unmount, because the
mount was already detached or another filesystem covers it. An abort lets pending reads
return an error even if the kernel is still processing a cache invalidation. If a second
stop signal ends the daemon while an unmount helper hangs, it does the same, but the
shutdown result can be missing.

**Start with `gran status`**, as the user who runs the mount. It never touches the
mountpoint, so it cannot hang there, and it says whether the process still runs. If it
prints a command after `next:`, run that one first. Then come back here only if the mount
is still there.

**Put every other probe under a bound.** The first instinct at a wedged mount is to `ls`
it, and that hangs — a task blocked in a FUSE request is in a killable wait, so
plain `timeout` will signal and then wait forever for a child that ignores it. Use
`timeout -k 5 30 …`, and read the mount TABLE (`findmnt`) rather than `stat`ting
the path: a table read never blocks, and it is also the only probe that can tell
"mounted but disconnected" from "not mounted".

1. `systemctl stop gran-mount@<volume>` (or send `SIGTERM` to the daemon — a
   writable mount runs its shutdown first, then checks the target before
   attempting unmount and exits by
   the table in "Stopping a writable mount").
2. Verify: `findmnt -rn -o SOURCE,FSTYPE --mountpoint <mountpoint>`. Empty output
   means it is gone.
3. For a mount by name, run `gran umount <mountpoint>` as the user who mounted
   it. If it refuses, follow [the manual steps](#mount-by-name) that it prints.
   For a mount with source `gran`, verify that
   any surviving row belongs to the original mount before using
   `sudo gran umount <mountpoint>`. This is a *different*
   process from the one serving the mount: for the owner it requests and waits
   for the daemon’s full result. Cross-uid root detaches only. An absent/dead/legacy
   endpoint permits verified detach but returns 1, outcome unavailable. It refuses
   a path that is not a GranaryFS mount.
4. `umount -l <mountpoint>` is the last resort, and the reason it is last is that
   it attests nothing: it can return success having detached nothing at all.
5. `systemctl reset-failed gran-mount@<volume>` before starting again.

**Exit code 3** means the filesystem was unmounted cleanly but the cache could not
be closed. The mount is gone and no lock is stranded — the writer lock is an
`flock` the kernel releases when the process exits. What survives an unclean close
is the **`guard` file**, which is removed only by a clean close. The next mount
that opens the cache for writing warns `cache guard present at open: the previous
writer did not close cleanly`. With a valid snapshot and journal, GranaryFS
replays the cache index without scanning the stored objects. Missing journal
records can leave the on-disk cache index with incomplete accounting and recency
information.
GranaryFS still verifies cached objects against their content hashes when it
reads them.

**Exit code 4** means a writable mount's shutdown stopped at its bound, or at a
signal after the first stop request, before it finished. Nothing was lost: the overlay,
the staging files and the writer intent are kept in the store the status line
names. Preserve that store; do not remove it or switch to another. The next mount
with this store can finish interrupted non-fenced shutdown before serving; fenced
or damaged state requires explicit recovery, as in the refusal table above.
When explicit recovery is required, wait for `gran recover` to exit 0 before
remounting. The applicable outcome is `JournalFinished` after finishing the
journal, `Released` after completing a writer release without finishing a
journal (including a release initiated during recovery), or `NothingOwed` if
no recovery work remains and any pending reports have been delivered. Give the
next stop more time with a larger `--shutdown-bound` and, under systemd, a
`TimeoutStopSec=` above it.

**Exit code 5** means the mount was fenced: the authority refused its ownership
or its commit. The overlay is kept in the store the status line names; preserve it. Recovery is
explicit: stop the displaced instance and inspect the store, and do not take over
automatically, as for `IntentFenced` in the refusal table.

### If a mount refuses to start with `StaleHead`

Discovery in `--root-key` or `--trust-server` mode checks the mount-private
and shared floors. The refusal names the mount-private floor, the shared
floor, or both. `--manifest-root` checks the requested tree digest and uses
neither floor.

To mount a sequence you have selected, repeat the original read-only mount
command with `--seq N`; a writable mount refuses `--seq`. This bypasses the
discovery floor comparison and keeps the original trust mode. With `--root-key`, the publisher signature must verify. With
`--trust-server`, the pinned server supplies the root at that sequence. With
`--manifest-root`, the selected root must match the requested tree digest.
A successful selection can raise the mount-private floor in either floor-backed
mode.

If the store is serving an old head, restore an acceptable head and retry
discovery with the existing floors. For a confirmed poisoned floor, have the
store operator remove the offending root first. Clearing a saved minimum while
the offending root is still served can poison the floor again. The read protocol
has no delete operation, so use the tools for the store where the roots live.

After the store repair, repair each affected floor. `--reset-floor` clears the
mount-private floor at `anchors/<volume>.mount` in the cache directory. For a
systemd mount, set `GRAN_MOUNT_EXTRA=--reset-floor` in the env file for one start,
then remove it. Leaving it set clears the mount-private floor on every restart.
The shared floor at `anchors/<volume>` requires a separate operator repair and
is unaffected by `--reset-floor`. Retry discovery after the store and all
affected floors are repaired.

### If the cache cannot read a saved minimum

In `--root-key` and `--trust-server` modes, discovery stops on a cache
I/O error reading either saved minimum. On a read-only mount, look for
`read mount-private floor`
(`anchors/<volume>.mount`) or `read shared floor` (`anchors/<volume>`) and
the operating system error. Writable startup includes the same cause in the
sentence that ends with `(WritableReadViewRefused).` Head discovery for
`gran cat` with a cache also requires a successful shared floor read.
An explicit mount with `--seq` skips the comparison but can still report
that the mount-private freshness floor could not be persisted if it
cannot read that file to update it.

Check the cache filesystem and the mounting user's access to the file and
its parent directories. Correct the permissions or repair the storage error,
then retry with the saved files intact. Avoid deleting the files or using
`--reset-floor` to work around a read error. That discards rollback protection.

A missing, non-regular, oversized or malformed file supplies no minimum.
A hint line also invalidates a mount-private file. A later raise may replace
an invalid entry.

### If a mount refuses to start with `NoHead`

Publish once first. An initialised authority volume with no published head
does not supply an empty snapshot: the mount needs an existing root whose
signature and complete structure can be checked before it serves requests.

## What a mount does not do

- **No backgrounding.** `gran mount` never detaches from its terminal, so a
  supervisor such as systemd must keep it running.
- **`mount.gran` runs in the foreground and needs `-o foreground`.** To install
  it with the archive, create `/sbin/mount.gran` as a symlink to `gran`.
  The client package supplies that link.
  It accepts `-o endpoint=`, `pin=`, `root_key=`, `cache_dir=`, `cache_size=`, `seq=`,
  `uid=`, `gid=`, and bare `allow_other`, `foreground`, `reset_floor`,
  `force`, and `no_manifest_prefetch` ([#246]).
  It also accepts bare `ro`, `rw`, `defaults`, `_netdev`, `nofail`,
  `nosuid`, and `nodev`. The helper always mounts read-only with `nosuid` and `nodev`.
  `defaults`, `_netdev`, and `nofail` require no action by the helper. If `rw` is
  supplied, including by `mount` itself, the helper prints a read-only notice
  to stderr. Use `ro` to state the mode explicitly. Other options, including
  `noexec`, `noatime`, and `user`, are refused.
  **`trust_server` and `manifest_root` are REFUSED on this entry point**
  (it is machine-wide, so publisher authentication with `--root-key`
  or a configured volume card is required). The helper refuses startup without `-o foreground`. With
  `foreground`, `mount -t gran` blocks until unmount, including when it
  reads an fstab entry. A startup handoff for fstab is follow-up work.
  A card also works with
  `mount -t gran example.com/tools /mnt/tools -o foreground`. Add
  `cache_dir=` only to replace the default cache.
  If `mount` turns the source into an absolute path because that name exists
  in the current directory, run the command from another directory or use
  `gran mount`.
- **No passthrough.** Registering a backing file descriptor needs `CAP_SYS_ADMIN`,
  which is exactly what an unprivileged mount does not have, so `gran mount`
  implements none: every read is served through the ordinary userspace path.
- **No `sd_notify` readiness.** The unit cannot tell systemd the mount is up; poll
  for it as above.
- **No writes, and no live snapshot following, on a read-only mount.** A
  read-only mount is pinned to the root it resolved at mount time.
