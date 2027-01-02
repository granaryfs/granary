<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Operating the authority lifecycle

Run these local commands as the state directory's owner or as root, with the
server stopped. They require no server configuration, publisher keys or store
access. They are not wire operations.

On a machine with only the server package, use `granary-server` instead of
`gran server` in the commands of this guide.

Provision the state directory before using either command:

```sh
install -d -o granary -g granary -m 0700 /var/lib/granary/authority
sudo -u granary gran server initialise \
  --state-dir /var/lib/granary/authority --volume software
```

`init` and `initialize` are aliases of `initialise` and run the same command.
`--state-dir` must be absolute. The descriptor walk refuses symbolic links,
untrusted writable ancestors, incorrect ownership and a state directory with
any group or other access. The command holds the same exclusive, nonblocking
lock as the server for the whole operation. Stop the server before retrying a
lock refusal. The walk checks filesystem types: ext2/3/4, xfs and btrfs for the
state directory; overlay and tmpfs are allowed only for ancestors. Both commands
accept `--accept-unsupported-filesystem`, which lifts only type refusals. macOS
has no type table and needs this acknowledgement for development; both commands'
production boot readers require Linux. Deploy on a supported local filesystem
with Linux 4.13 or later so the authority can observe writeback errors on the
open log.

Initialise removes only the volume's exact leftover temporary, then reads and
classifies its log. A missing log creates a durable envelope with a new epoch
from operating-system randomness. An envelope without committed records keeps
its epoch, truncates an incomplete tail and completes the namespace barrier.
Committed records, a damaged file, a file without a complete envelope, an
unreadable log, failed temporary removal or unavailable entropy refuse. Creation
links the temporary without replacing any existing name, even if that name
appeared after the read. Initialise runs under the run marker as a server start
does. It refuses the rows startup refuses before writing anything: an unreadable
or malformed marker, an intact marker of an unknown version, running in this
boot, or no marker with an occupied state directory. The refusal for an unknown
version reports the marker's format version. Initialise makes running under the
current boot id durable before its first change, including temporary removal.
When it ends without uncertain publishing I/O it writes clean, including on a
refusal after that point (exit 65, marker clean).
A failed or uncertain publishing call writes nothing further (exit 74). It
usually leaves the marker running in this boot, so a same-boot server start
refuses. Two kinds of failure leave a marker the startup table admits. One is,
when a `MARKER` was there before, the running write failing before its
`MARKER.tmp` has replaced it, because the temporary cannot be created, written,
synced or renamed: the marker keeps its earlier value. In an empty directory
without a `MARKER`, a failure to create the temporary leaves the directory empty,
which the startup table also admits; once `MARKER.tmp` was created, it stays
behind and the next start refuses. The other is the final clean write's directory
sync failing after its rename: the marker reads clean. After exit 74, reboot the
host before starting the server whatever the marker reads, and unfence if the
start then refuses; a start without the reboot is outside the contract. A fresh
directory initialised successfully by this command therefore starts.

Success is one line: `created software <epoch>` or `kept software <epoch>`, where
`<epoch>` is 32 lowercase hexadecimal digits. Re-initialise after log loss begins
only after the operator removes the lost log's name. A re-initialise cancels
nothing at the store: a PUT the old epoch issued can still land.

A fence requires a **host kernel reboot**. A process restart, container or VM
restart retaining that kernel, remount or successful re-sync does not clear it.
After reboot, while the server remains stopped:

```sh
sudo -u granary gran server unfence --state-dir /var/lib/granary/authority
```

Unfence refuses a marker that says running in this boot or an intact marker of
an unknown version, whatever the times say. The refusal for an unknown version
reports the marker's format version. Use a `granary-server` that supports the
reported version. Unfence requires
every regular file's mtime and ctime and every directory's
ctime under the state directory, including the state directory itself, to be
strictly before the host kernel's boot start. It reads `/proc/stat`'s `btime` and checks
that the kernel boot identity is stable across the read; the proc mount must
represent the kernel whose page cache holds the state files. A missing or
damaged marker does not bypass the time check. An unreadable entry, symbolic
link or other nonregular entry refuses. On success it durably publishes a
`clean` marker and prints `clean`; it does not repair damaged log contents.

A same-boot chmod or chown changes file or directory ctime and defers unfence
until a later host reboot. A clock stepped back across a reboot can make the
check pass early; correct host clock operation is the operator's responsibility.
Except for the manual pair restoration below, deleting or editing files in the
state directory by hand is outside this contract;
unfence is the repair for a fenced marker.

Command exit codes are **0** (completed), **64** (usage), **65** (refused without
uncertain publishing I/O), and **74** (I/O once a publishing log or marker mutation begins, or
failed success output). A failed sync inside a mutation is uncertain: inspect
the state and follow the reboot/unfence procedure before retrying. A marker
write and temporary removal can have happened even when the later operation
refuses. These are local command codes; the running server's fence exit is **4**. Supervisors must not
restart that exit automatically; use `RestartPreventExitStatus=4` in systemd.

The Linux acceptance venue uses ext4 and syscall traces. Its successful unfence
uses the injectable boot-start reader with constructed times. It performs no
real host reboot and proves no real reboot occurred. After initialise it checks
that the marker reads clean, which admits the startup marker table; it does not
launch a server in this lane.

## Intent state

Each volume's `<volume>.intent` and `<volume>.intent.tmp` live beside its log,
under the same marker, directory lock and fence. A missing, corrupt,
unprovisioned or epoch-mismatched store returns `503 unavailable` for intent
requests. Restore an existing log and its matching intent store together
using [manual restoration](#manual-restoration).

### Removing a publisher key

A writable mount registers roots here: each root that it prepares, before it
publishes it, and the published root again once it has landed. The server keeps a
registered root until the mount replaces or releases it. Remove a publisher key only
after [a key change](client-publication-configuration.md#using-publisher-keys-during-rotation).
While the newest version is signed only with a removed key, an otherwise acceptable
publication gets `409 volume-damaged` when the server checks that version.
`gran publish` can refuse earlier, if its own keys do not include the removed one.

If a stored root carries no signature by a trusted key at the next start, the
server keeps it and logs a warning that names the volume and the principal. That
principal gets `503 unavailable` when it reads its state, so it cannot start a
writable mount. Other principals are served. A listing of all live roots by the
server fails. A registration or a publication signed only with the removed key is
refused.

The server returns such a root neither when a client reads its state nor in the
listing. If the root was published, its numbered version stays readable.

To resolve it, repeat
[the key change](client-publication-configuration.md#using-publisher-keys-during-rotation).
Its warning about resumed publications applies here too.

1. Trust the old key again and restart the server. If the signature proves wrong,
   the server refuses the intent state of the whole volume. Then remove the old key
   again, restart the server and stop here: this brings back the state before.
2. Do step 2 of the key change for **every** publisher and writable mount of the
   volume, not only for the principal in the warning. Keep them all stopped until
   step 4 here is done. One warning can stand for several writers, so settle every
   store of each principal that was named. If a mount no longer runs or its unmount
   fails, run [`gran recover`](operating-disk-loss-recovery.md) for its store with
   the old signing seed and both keys as `--publisher-key`.
3. Do steps 3 and 4 of the key change. If the new key already signed the newest
   version, nothing needs to be published.
4. Remove the old key again and restart the server. If it logs the warning again, a
   store of the named principal is not settled yet: start again at step 1.
5. Do step 6 of the key change. Start a writable mount for each principal that was
   named: it starts only if that principal can read its state again.

While the old key is not trusted, a client without saved state of that writer
cannot recover it, because it has to read the state first. The server never
deletes such a root by itself.

If every principal gets `503 unavailable`, first look in the log of the last start
for the warning about a root without a trusted signature. Without that warning, see
[manual restoration](#manual-restoration).

Configuration does not initialise a volume. Before intent availability, stop the
server and run explicit `gran server initialise` under the directory lock and
marker rules above. Creation installs and syncs the intent snapshot before
publishing the log; an existing snapshot is validated and rebound while preserving
all allocator, row, exact root and saved-grant state. Startup and minute maintenance
create neither file for a volume without a log and leave orphan snapshots unchanged.
An interrupted initialise stays unavailable until explicit completion. Keeping an
existing log does not create missing allocator state or repair a mismatched pair.
Readiness may proceed while intent service is unavailable; maintenance continues
for healthy volumes. Uninitialised volumes are skipped, with one info event per
volume when entering that state; they do not warn every minute. Each real failure
reports its volume and token, including when several volumes fail in one pass.
Enrollment failures are reported for the whole pass. Publication and status keep their
no-log behaviour. A mutation or sync failure stays fenced for the boot.

Allow 16 live rows, 64 total rows and 1,048,576 live root bytes per principal/volume.
Released rows retain state for max(collector grace, 86,400 seconds) without a
successful mutation. Allocator blocks retain 64 bytes per lifetime principal forever,
including retired principals with no rows. Plan disk capacity using historical
principal count; every snapshot replacement writes retained volume state.
Damage needs manual resolution with trustworthy non-regressing allocator state;
unknown high-water values require continued refusal. No collector runs against
live intents yet.

### Manual restoration

There is no binding-recovery command. An existing log with a missing, corrupt or
mismatched snapshot keeps answering `503 unavailable` until a trustworthy pair is
restored. `initialise` keeps that log and cannot repair the pair; `unfence` only
repairs the marker. Do not remove a present log to bypass this refusal.

1. Stop the server and disable automatic restart. Hold an exclusive `flock` on a
   descriptor for the protected state directory itself for the entire restoration; ensure no server or local
   lifecycle command can acquire its directory lock while files are being restored.
2. Preserve the refused log, snapshot, temporaries and marker as evidence outside
   the serving directory. Record their volume and epochs before replacing anything.
3. Establish a complete, validated log/snapshot pair for the same volume and epoch
   from trustworthy recovery material. Prove every lifetime principal's H is at
   least its highest previously issued value, including retired and zero-row
   principals, and preserve all rows, exact roots and saved grants. A matching epoch
   or an old backup alone does not prove this. If that proof or either member is
   unavailable, leave the volume refused; do not invent H=0, edit epochs or promote
   a temporary.
4. Restore both complete files while custody is held, retaining the protected
   ownership and file modes. Sync both files and the state directory with the
   restoration tooling before releasing custody. Preserve the run marker and its
   fence history; restoring a pair does not clear a fence.
5. If fenced or publishing durability was uncertain, reboot the host kernel after
   the final restoration write, then follow the `unfence` procedure above while
   the server remains stopped. Restored files' ctimes must precede that boot.
6. Start with the configured publisher keys. Startup must validate the complete
   pair, verify every signature that a retained root carries from a configured
   key, validate the grants, and complete durability barriers before serving
   intents. A root without such a signature is not authenticated: the server keeps
   it, returns it neither to a client that reads its state nor in a listing, and logs
   a warning. See
   [removing a publisher key](#removing-a-publisher-key).
   Confirm that intent readback succeeds and retains the proven high-water
   values. A principal named in such a warning gets `503 unavailable` instead, so
   its value rests on the proof of step 3. If validation refuses, stop and retain
   the evidence; do not retry by resetting allocator state.

## Backing up the state directory

A backup lets you move an authority to another disk or machine, or undo damage
to its files, while the server stays stopped. Once the server has started again,
the copy is old and [must not be used](#when-a-backup-must-not-be-used). The
copy has no published content, server settings, TLS keys or enrollment records,
so besides it keep the object store, the server's settings with its TLS files and
client CA (`/etc/granary` in the packaged setup), and the
[enrollment records](operating-enrollment.md#backups).

The state directory holds these files:

| File | What it holds | In a restoration |
|---|---|---|
| `<volume>.log` | the publication decisions of the volume | restored, always with its `.intent` file |
| `<volume>.intent` | the writer state of the volume: registered roots, saved grants and the highest number issued to each principal | restored, always with its `.log` file |
| `MARKER` | one file for all volumes: whether the authority runs, and in which boot, or stopped cleanly | the one in the state directory stays |
| `<volume>.log.tmp`, `<volume>.intent.tmp`, `MARKER.tmp` | a write that did not finish | never used |

- **Keep the `MARKER` that is there.** It tells the next start whether a write
  failed on this host since its last boot. An older `MARKER` from a backup can
  say that the authority stopped cleanly and so hide that failure.
- **A restoration does not clear a fence.** After a failed write, the kernel can
  show data that is not on the disk. Only a reboot of the host removes it, and
  new files do not change that.
- **Never rename a temporary file to take the place of a real one.** It can hold
  a part of the data, and nothing shows that it was synced. The server never
  reads it. What removes it depends on the file, see
  [below](#what-the-server-does-on-a-full-disk).

### Make and check a copy

Copy only with the server stopped. A running server changes the files one after
the other, and no test shows that a copy or a file system snapshot taken
meanwhile is consistent.

1. Check that the file system has room and free inodes. A clean stop creates
   `MARKER.tmp` and replaces `MARKER` with it, so without them the stop itself
   fences. If `Avail` or `IFree` is `0`,
   [make room](#recovering-from-a-full-disk) before you stop the server.

   ```sh
   sudo df --human-readable /var/lib/granary/authority
   sudo df --inodes /var/lib/granary/authority
   ```

2. Look whether the server runs.

   ```sh
   systemctl is-active granary-server
   ```

   If it prints `active`, stop the server, read its exit status and turn off its
   start at boot. If you use another supervisor, turn off its automatic restart
   too.

   ```sh
   sudo systemctl stop granary-server
   systemctl show granary-server --property=ExecMainStatus --value
   sudo systemctl disable granary-server
   ```

   Continue only if the status is `0`.

   With any other answer or status, you do not know that the last stop was clean.
   The status of a server that was not active proves nothing: it is also `0` when
   the server has not run since the boot. Make sure that there is room, as in
   step 1 of [recovering from a full disk](#recovering-from-a-full-disk). Then
   keep the server from starting at boot:

   ```sh
   sudo systemctl disable --now granary-server
   ```

   Do steps 3 to 5 there, which reboot, unfence and start the server. Then begin
   again at step 1 here.

3. Open a root shell that holds the lock of the state directory. Until you leave
   it, neither the server nor `initialise` or `unfence` can change the files.

   ```sh
   sudo flock --verbose --nonblock /var/lib/granary/authority bash
   ```

   If it prints `failed to get lock`, another process still holds the directory.
   Find and stop it first.

4. In this shell, copy the directory to another file system and compare the copy
   with the original. Use a new directory for each backup.

   ```sh
   state=/var/lib/granary/authority
   backup=/var/backups/granary/$(date --utc +%Y%m%dT%H%M%SZ)
   stat --format='%s %n' "$state/MARKER"
   install --directory --mode=0700 /var/backups/granary "$backup"
   cp --archive "$state" "$backup/authority"
   (cd "$backup/authority" && sha256sum -- * > ../SHA256SUMS)
   diff --recursive --report-identical-files "$state" "$backup/authority"
   sync --file-system "$backup"
   ```

   The copy is good only if all of this holds:

   - `diff` calls every file identical and prints no other line.
   - Every volume has both a `.log` and an `.intent` file, and there is no `.tmp`
     file.
   - `stat` shows that `MARKER` has 43 bytes.

   The exit status `0` of step 2 and this size are the proof of a clean stop only
   together. A `MARKER` of 59 bytes always means that the last stop was not clean.
   One of 43 bytes alone proves nothing, because a fence during a start or a clean
   stop can leave it too. If the size is not 43, or if there is a `.tmp` file
   or an `.intent` file without its `.log`, leave this shell with `exit`, delete
   the copy and continue as in step 2 after an unknown stop.

   If you come here again and such a `.tmp` or single `.intent` file is still
   there, an `initialise` of that volume was probably interrupted. Leave the
   shell, delete the copy and finish the `initialise` with the server still
   stopped, as in step 4 of
   [recovering from a full disk](#recovering-from-a-full-disk). Then start the
   server and begin again at step 1.

5. Copy the backup to another machine as well, and leave the root shell with
   `exit`.

To use the server again, turn it on. From then on, treat the copy as old.

```sh
sudo systemctl enable --now granary-server
```

### When a backup must not be used

Use a backup only if you can show that it is complete and current: its checksums
still match, and since the copy the server has not started and `initialise` has
not run. Check the sums as root. Set `backup` to the folder of your copy first:

```sh
backup=/var/backups/granary/20270102T034455Z
(cd "$backup/authority" && sha256sum --check ../SHA256SUMS)
```

Do **not** restore a backup in any of these cases:

- The server or `initialise` has run since the copy, even for a moment. A start
  alone can record the outcome of a publication or change writer state.
- You do not know whether one of them has run.
- The server was running during the copy, or its last stop was not clean.
- A checksum does not match, or the `.log` or `.intent` file of a volume is
  missing.

An older copy can look fine: the server accepts it, and reading and publishing
work. But it does not hold the numbers that were issued since. The server would
issue them again, so two writers could hold the same number, and a writable mount
that holds a newer number than the server refuses with
`IntentBackendDisagreement`. An older copy is only evidence. Step 3 of
[manual restoration](#manual-restoration) says what you have to prove before you
restore anything. Without that proof, leave the volume refused.

To restore a current backup, follow [manual restoration](#manual-restoration).

### Restoring where there is no MARKER

A lost state directory, a new disk and another machine have no `MARKER`. Provision
an empty state directory there first. Mount a new disk one level above it or
higher, because a new ext4 file system contains `lost+found` and the state
directory has to be empty. Restore the `.log` and `.intent` files with
[manual restoration](#manual-restoration), and do not copy the `MARKER` of the
backup. The server then refuses to start, because there is no `MARKER`. Reboot the
host and run `unfence`, also if the earlier stop was clean.

## Recovering from a full disk

You recognise it by `0` in the `Avail` or the `IFree` column of step 1, or by less
room than a second copy of the largest `.intent` file needs. Often the server has
also stopped with exit status `4`, and its last log line says `storage full`.
Change nothing inside the state directory.
Do not stop or restart a server that still runs, because a clean stop writes
there too.

1. Find the file system of the state directory, and what fills it.

   ```sh
   sudo df --human-readable /var/lib/granary/authority
   sudo df --inodes /var/lib/granary/authority
   sudo du --one-file-system --human-readable --max-depth=1 \
     "$(sudo findmnt --noheadings --output TARGET --target /var/lib/granary/authority)"
   ```

   Then delete or move files **outside** the state directory, or enlarge the file
   system. For ext4 on LVM, this adds 1 GiB. Use the name of your volume from the
   first column of `df`:

   ```sh
   sudo lvextend --resizefs --size +1G /dev/mapper/state-granary
   ```

   Leave room for a second copy of the largest `.intent` file, because each
   change writes the whole file anew. The `.log` files only grow.

2. With room on the file system again, look whether the server still runs.

   ```sh
   systemctl is-active granary-server
   ```

   If it prints `active`, you are done. With any other answer, keep the server
   from starting at boot and go on:

   ```sh
   sudo systemctl disable --now granary-server
   ```

3. Reboot the host, with the server still off. Every exit with status `4` needs
   this, whatever `MARKER` says. So does exit code `74` of `initialise` or
   `unfence`. On a file system that is still full, the next two steps fail, and
   you need another reboot.

   ```sh
   sudo systemctl reboot
   ```

4. Unfence the state directory.

   ```sh
   sudo -u granary gran server unfence --state-dir /var/lib/granary/authority
   ```

   It prints `clean`. It refuses if anything changed in the state directory after
   the boot: it checks the modification and change time of every regular file,
   and the change time of every directory, including the state directory itself.
   If it refuses, reboot again, and change nothing there before you run it again.

   If `MARKER` is intact, a start after the reboot works without this step too.
   Run it anyway: it is the check that the reboot came after the last write.

   If an `initialise` of a new volume ended with exit code `74`, finish it now,
   before you start the server. Otherwise its `.intent.tmp`, or its `.intent`
   without a `.log`, stays there. Use the name of that volume:

   ```sh
   sudo -u granary gran server initialise \
     --state-dir /var/lib/granary/authority --volume software
   ```

   It prints `created` or `kept` and the epoch. Do this only if the volume
   had no `.log` file before that `initialise`. If it had one and the file is gone,
   the log is lost and a new one would hide that: follow
   [manual restoration](#manual-restoration).

5. Start the server and look for its `listening` event.

   ```sh
   sudo systemctl enable --now granary-server
   sudo journalctl --unit granary-server --boot --no-pager
   ```

6. Repeat the publications and mounts whose result is unknown, with the same
   local store. See
   [client publication configuration](client-publication-configuration.md).

   The server can answer the first publication after a start with
   `503 unavailable`, because it first checks the current version. A writable
   mount that stays mounted sends its changes again by itself, after half a
   minute or more. If you unmount it before that, `gran umount` reports
   `shutdown failed (unavailable)` and keeps the changes in the local store. Run
   the same mount command again.

### What the server does on a full disk

The server writes its state at every start and clean stop, for every publication,
and when a writable mount takes, changes or releases its registration. The
once-a-minute maintenance can write too. With a full file system, the server goes
on until the next such write.

If a write or a sync of the state then fails, the server fences. It writes
nothing more to the state directory and exits with status `4`, so reads stop as
well. The packaged service does not restart it. The server's last log line
names the call, the volume, the cause and the next step:

```text
authority host stopped (exit 4): the publication authority fenced by append on volume software: log i/o failed: storage full; check the state directory's file system, then reboot the host and run `granary-server unfence --state-dir '/var/lib/granary/authority'` before the next start
```

`storage full` is a full file system. One that turns out to be full only during a
sync is named `a sync failed`, and a used-up quota `other`, so check the free space
after those too. Run the command as in step 4, with the user that owns the state
directory. In the output of systemd, `status=4/NOPERMISSION` is this exit status,
not a missing permission.

Publishers and mounts can get a `503` or lose the connection. The server can also
have accepted a publication with `202` before the write failed. `gran publish`
then reports it as `unresolved`, and it has no result yet. In all these cases,
the result is unknown until the server runs again.

The failed write can leave half a record at the end of a `.log` file, or a
temporary file. The next start cuts off the half record. If the decision of a
publication was already saved, that start also finishes the publication. The
temporary files go away like this:

- **`<volume>.log.tmp`:** the next start removes it for every volume that the
  server serves, and so does `initialise` for that volume.
- **`<volume>.intent.tmp`:** the next start removes it only for a volume that the
  server serves, and only if that volume has a `.log` file and an `.intent` file
  that belongs to it. For a new volume, `initialise` removes it.
- **`MARKER.tmp`:** the next start removes it if there is a `MARKER`. In a
  directory without one, the start refuses and `unfence` removes it.

The server cannot use the blocks that the file system keeps for root, so `Avail`
counts and not the difference between `Size` and `Used`. Thinly provisioned
storage can also be full below a file system that still has room, so check its
pool too.

## Intent observability

Intent transactions emit `op.begin`, `op.end` and, on refusal or failure,
`op.failed`. Request transactions retain the validated wire request id in their
span. Outcomes are `ok` or `failed`; failure classes are `io`, `refused`,
`conflict`, `unavailable`, `corrupt` or `internal`. The closed server kind set is:

| kind | operation |
|---|---|
| `intent_register` | register or refresh |
| `intent_release` | release |
| `intent_ownership` | acquire or conditional takeover |
| `intent_readback` | principal-scoped control read |
| `intent_store` | explicit initialise snapshot installation, enrollment/retention maintenance and root visits |
