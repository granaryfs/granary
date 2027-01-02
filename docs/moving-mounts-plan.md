<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Plan for mounts that show new versions

A read-only mount serves the version that it found at its start. This page plans two opt-in
modes that go further, and says how an organization controls them on many machines. It also
measures what a mount costs today.

- [#132](https://github.com/granaryfs/granary/issues/132), `--versioned`: one mount with a link
  `latest` and a folder for each older version
- [#450](https://github.com/granaryfs/granary/issues/450), `--follow`: new versions appear
  under the same paths

Nothing here is built. [Re-mount a read-only
publication](operating-a-mount.md#re-mount-a-read-only-publication) describes what works now.

## In short

- A running mount asks nothing, so it never shows a new version. After an unmount and a mount,
  the first bytes of the new version came after 65 ms on the test machine, with a short history.
- A normal start lists every stored version: one page for each 1,000. A mount with `--seq N`
  lists nothing.
- A running mount that serves N needs no list. It can ask for version N+1. That is one small read,
  whatever the length of the history.
- **First useful version:** `--versioned` with `latest`, `versions/N`, limits, `gran status` and
  the guide. It works with the storage form of today and waits for
  [#682](https://github.com/granaryfs/granary/issues/682).
- **Then** a signed channel such as `stable`, so that one person moves all machines. Then a health
  check that goes back by itself, and reports to the server.
- `--follow` comes last. It needs the lists in `granary-core/src/lists`, which read one path
  instead of a whole version.
- Neither mode can leave its pilot before [#541](https://github.com/granaryfs/granary/issues/541).

| Part | Content |
|---|---|
| [Measurements](#measurements) | What a mount asks today, and what the kernel does at a switch |
| [Errors in the issues](#what-in-the-issues-is-wrong-or-out-of-date) | What to correct in #132 and #450 |
| [The mount](#the-mount) | Look, accept, switch, both modes, limits |
| [For the person who runs many machines](#for-the-person-who-runs-many-machines) | Tasks with their commands, and security |
| [Remote control](#remote-control) | Channels, going back, reports, attacks |
| [Order](#order-of-the-pull-requests) | Pull requests, conditions before the pilot ends |

## Measurements

### How they were taken

[`measure-version-pickup.py`](../scripts/measure-version-pickup.py) builds the release programs,
starts a local MinIO and one `granary-server`, and uses real FUSE mounts. One mount is normal and
one has `--seq N`. Each has its own cache, which is new in every repetition. Run it as root on
Linux, with a new directory for the results:

```sh
sudo python3 -I scripts/measure-version-pickup.py run ~/version-pickup
python3 -I scripts/measure-version-pickup.py table bench/results/version-pickup.jsonl
```

These results are from commit `37b445bd` on January 2, 2027, with 4 threads of an Intel Xeon at
2.30 GHz and Linux 6.18.44. Everything ran on one machine, so the times have no network in them.
Compare them with each other, not with a real installation. The counts do not depend on the
machine.

The server's log gives the requests. MinIO's own counter gives the listing pages. The client's own
counters (`granary_client_head_requests_total`, and `client.mount.startup_counters` at a start)
agreed with the server's log in every step that starts a mount. Each number is the middle of five
repetitions, with the lowest and the highest in brackets. The raw data is in
[`version-pickup.jsonl`](../bench/results/version-pickup.jsonl) and
[`version-pickup-20000-files.jsonl`](../bench/results/version-pickup-20000-files.jsonl). It keeps
the times of the first 50 requests of each step. The second file says `-dirty`, because only
documents had changed between the two runs. Both name the same programs by their SHA-256.

### What a start and a look cost

| Step | Stored versions | `max-seq` | Root | Listing pages | First bytes, ms |
|---|---:|---:|---:|---:|---:|
| Normal mount, new cache | 10 | 1 | 1 | 1 | 39 (36 to 40) |
| | 1,010 | 1 | 1 | 2 | 57 (55 to 57) |
| | 3,010 | 1 | 1 | 4 | 87 (86 to 144) |
| Mount with `--seq N`, new cache | 10 | 0 | 1 | 0 | 36 (34 to 40) |
| | 1,010 | 0 | 1 | 0 | 38 |
| | 3,010 | 0 | 1 | 0 | 42 (40 to 42) |
| Normal mount again, nothing new | 10 | 1 | 1 | 1 | 32 (31 to 38) |
| | 1,010 | 1 | 1 | 2 | 48 (47 to 58) |
| | 3,010 | 1 | 1 | 4 | 82 (76 to 131) |
| Either mount while it runs | all | 0 | 0 | 0 | |

`max-seq` is the only request that lists. `gran mount` sends it at every start without `--seq`, also
when the cache already knows a version. A page has at most 1,000 names, and the hint is one of
them. No stored version is ever deleted today, so the number of pages only grows.

The same server was then asked each question alone, 20 times:

| Question | Versions | Pages | Time, ms | With 20 ms before each answer of the store, ms |
|---|---:|---:|---:|---:|
| `max-seq` | 15 | 1 | 1.0 (0.9 to 1.3) | 21.6 (21.4 to 22.2) |
| | 1,015 | 2 | 17.0 (16.1 to 23.9) | 59.5 (58.6 to 61.1) |
| | 3,015 | 4 | 95.0 (43.4 to 102.4) | 127.3 (125.8 to 174.9) |
| Hint, unchanged (`If-None-Match`) | 3,015 | 0 | 0.6 (0.5 to 0.8) | 21.3 (21.1 to 21.6) |
| Root of the newest version | 3,015 | 0 | 0.6 (0.5 to 0.8) | 21.7 (21.4 to 22.1) |
| Root of the next version, which is missing | 3,015 | 0 | 0.5 (0.4 to 0.6) | 21.7 (21.4 to 22.2) |

The last three took the same time with 15 and with 1,015 versions.

### How long a new version takes

| After N+1 was published | 10 versions | 1,010 versions | 3,010 versions |
|---|---:|---:|---:|
| Both mounts while they run | not within 75 s | not in a short look | not in a short look |
| Unmount, ms | 28 (27 to 29) | 28 (27 to 28) | 28 (27 to 29) |
| From the new `gran mount` to the first bytes of N+1, ms | 37 (36 to 39) | 55 (53 to 56) | 90 (83 to 135) |
| Of that, opening the version, ms | 10 (9 to 11) | 27 (26 to 28) | 60 (54 to 107) |
| &nbsp;&nbsp;The root, after the answer to `max-seq` | 1.2 | 1.2 | 1.3 |
| &nbsp;&nbsp;The changed folder and file maps, 4 requests | 3.8 | 4.7 | 6.4 |
| &nbsp;&nbsp;The rest: connecting, `max-seq` and local work | 4.6 | 21 | 52 |
| Listing pages | 1 | 2 | 4 |

With 10 versions, each repetition watched both mounts for 75 seconds before the publication and for
75 seconds after it. That is longer than the minute for which the kernel keeps names. A file was
read and a folder listed up to 20 times a second. Both mounts stayed on N and sent no request.
With longer histories the look after the publication was short, with the same result. The normal
mount showed N+1 only after an unmount and a mount. The mount with `--seq N` stayed on N until the
end.

### A version with 20,000 files

Ten versions, five repetitions. Each version changes one file and renames another:

| Step | First bytes, ms | Of that, opening the version, ms | Memory of the process, MiB |
|---|---:|---:|---:|
| Normal mount, new cache | 126 (120 to 145) | 96 (90 to 115) | 29 |
| Again, nothing new | 64 (63 to 67) | 35 (34 to 38) | 28 |
| Again, one version later | 74 (72 to 82) | 42 (42 to 47) | 29 |

A running mount that looks and finds such a version must do about the work of the last row, without
the start of a process.

### `gran cat`

`gran cat` finds the newest version with the hint, without a list. It then reads **every** older
root, because it checks the whole history: 10 to 14 root requests and 59 ms with the short history,
3,010 to 3,014 requests and 5.6 seconds with the long one. With a warm cache the long one still
takes 2.2 seconds. A mount does not do this and says `history: not checked`. A mode that looks
often must not use that function.

### What the kernel does at a switch

[`fuse-version-switch.py`](../scripts/probes/fuse-version-switch.py) serves a few files straight
from `/dev/fuse` and then changes them. It shows what the kernel does, without GranaryFS. On Linux
6.18.44:

| Question | Observation |
|---|---|
| A name that the kernel knows, and is not told about | It leads to the old file until its lifetime ends. For a mount today this is one minute |
| A new name | It appears at once |
| Names dropped with `inval_entry` | The new file, or "No such file", at once |
| All names dropped with one message (`FUSE_NOTIFY_INC_EPOCH`) | The same for files. A listing that the kernel had kept stayed old. `fuser` 0.18.0 cannot send this message |
| A second listing of the same folder, with the flags of a mount today | The mount is asked again. Three listings of a real GranaryFS mount gave three rounds of requests |
| An open file, or a mapping whose file was closed | Pages that nobody had read still come from the old version, if the mount keeps it |
| A mapping whose file was closed | The mount hears of the close only when the mapping ends |
| A program inside a folder that was replaced | It reads the old files. `getcwd` fails |
| A program inside a folder that kept its inode | It reads the new files. `getcwd` works |
| A listing that began before the switch and goes on by position | It can repeat or miss a name |
| A listing that stays in the old version, and gives names a lifetime | It brings a removed file back after the switch. With a lifetime of 0 it does not |
| Two listings of one kept folder that take turns, one in each version, with `FOPEN_CACHE_DIR` | A third one got a **mixed** list: a removed name was there and a changed one was missing. Without the flag, it was right |

### Going back by publishing again

A mount of version 1 can be the source of a new publication. This was tried once with 2,000 small
files: `gran publish STORE MOUNT VOLUME ... --replace` made version 3 from the mounted version 1.
Version 3 had the same content hash (`manifest_root`) as version 1, and no file data was
uploaded. It took 3.8 seconds, because `gran publish` reads every file. Publishing the same mount
to a second volume of the same server uploaded no file data either, only 129 KB of lists.

## What in the issues is wrong or out of date

Checked against main at `37b445bd`.

**In #450**

1. "Noticing a repeated old answer needs the lease in #132." The lease is #541. #132 only requires
   it.
2. "The kernel remembers names and folder listings." Names, yes. Listings are not reused, because
   the mount answers `opendir` with `FOPEN_CACHE_DIR` but not `FOPEN_KEEP_CACHE`.
3. "The mount verifies the history." No mount does this today, and it cannot be done once old
   versions are deleted. The plan needs a smaller check, see [Accept](#accept).
4. "It saves the accepted number and root." A mount saves only the number. It does refuse another
   root for the same number, but only if `gran cat` or `gran publish` had put the first one into
   the same cache. Writing it before a switch, and safely, is new.

**In #132**

5. "Refuse conflicts with any remembered sequence-to-root binding." This has the same gap as item 4:
   after a restart, a mount usually remembers only the number.
6. "Extend the writable mount's `STALE` diagnostic." The code behind it asks again every 0.5 to
   5 seconds during an outage. #132 itself says that recovery uses the same trigger and cooldown,
   and #450 forbids more frequent looks. Only the text and the fields can be reused.
7. "A traversal stays on the generation it entered" is true only for a program that holds an open
   folder. With `latest` as a real folder, a program in `latest/folder` gets the path
   `MOUNT/latest/folder` from `getcwd`. If it opens a file by that path after a switch, it
   gets the new version. With a symbolic link, it gets `MOUNT/versions/41/folder` and stays.
8. The first task needed a counter for head requests, says the comment of December 11. It exists
   since `188db1e`.
9. `--cache-size`, `--wait-for-server`, `--uid`, `--gid`, `--force`, `--support-bundle` and
   `--no-manifest-prefetch` are missing from the lists of allowed and refused options.
10. Its rehearsal names only `gran-mount@.service`. Mounts by name start with `gran-boot@.service`.

**In both**

11. "`--root-key` is required." A mount by name gets its publisher key from a card, without the
    option. The rule should be: the mount must know a publisher key. With #682 it can be more than
    one key.
12. The two modes are triggered differently: #132 looks when somebody enters `latest`, #450 looks on
    a timer. Shared code must not contain the trigger.

**Sentences of #132 that have to change**

| Sentence | Change |
|---|---|
| "`latest` and `@seq` are the only synthesized top-level names" | `latest` and `versions` |
| "`<mnt>/latest` is a real directory", and the criterion that `lstat` reports it as one | A symbolic link to `versions/N` |
| "`<mnt>/@seq/<n>/` opens an immutable retained publication", "Make `@seq` lookup-only", "a retained `@seq/N/` keeps its original contents" | `versions/N`. `gcc`, `ld` and `javac` read an argument that begins with `@` as a file with more arguments |
| "A traversal stays on the generation it entered" | Add: also for a program that stores its resolved path |
| "Refuse a missing `--root-key`" and its message | Refuse a mount without a publisher key, which can come from a card |
| "prepare the complete tree" | Check the root and the head of its list. Parts are checked when they are read, as soon as the lists are used |
| "apply both discovery floors" | Not for `versions/N`, as for `--seq N` today |
| "Extend the writable mount's `STALE (pinned at seq N, since T)`" | Only its fields. The text for these mounts is in [What a user types and sees](#what-a-user-types-and-sees) |
| "set the proposed `GRAN_MOUNT_EXTRA=--versioned`" | A setting of `gran-boot@.service` |

## The mount

### How a version is read

Large volumes can hold up to a billion packages. So nothing here may load or compare a whole
version. The lists in `crates/granary-core/src/lists` make that possible: a lookup reads one path
from the top of a list to its end, and every part is checked when it is fetched. No product code
uses them yet.

Inodes, open files and listings refer to a version through a narrow interface. It has the names
that the lists already use:

| Call | Answer |
|---|---|
| The top folder | Its reference: the hash and the size of its list |
| `lookup(folder, name)` | The entry: folder, file or link, with the reference of its content |
| `entries_from(folder, name)` | The entries from a name on, in order |
| `piece_at(file, position)` | The piece at a position, which is then fetched by its hash |

Two references with the same hash have the same content, also for a whole folder. Nothing else is
needed. `Snapshot` in `granary-vfs` implements the interface first, and the reader of the lists
later. Until then, a version is still loaded whole when it is opened. So the first `--versioned`
mounts are for volumes that a normal mount can serve today.

### Look

One function answers one question: **is there a version newer than N?** Nothing else knows how it
finds out. Today it asks for root N+1:

| Answer | What the look does |
|---|---|
| Missing | Nothing newer. The look cost one request |
| Found | Goes on to N+2, and so on. The last one found is the candidate |
| 32 found in a row | Asks `max-seq` once |

`forward_probe_or_fallback` in `granary-client` does exactly this, and today starts from the hint.
The closest alternatives do not fit: only `gran publish` writes the hint, and a commit of a
writable mount does not. `max_seq_above` still makes the server list everything over HTTP.

**Gaps.** `docs/signature-forms.md` allows gaps in the numbers of the covers that will confirm the
newest state, and old versions may be deleted one day
([#219](https://github.com/granaryfs/granary/issues/219)). Then N+1 can be missing although N+5
exists, and a mount would stay on N while every look seems good. So the mount saves **when the
newest number was last confirmed**. Only a list or an accepted version confirms it. A look that
finds nothing does not. After 20 to 28 hours, a random time, the next look asks `max-seq`. For
100,000 mounts that is about one list each second. Later, a signed answer can take the place of
both, behind the same function.

**After a restore.** If the store was set back to an older state, `max-seq` is below N:

- The mount keeps N and reports "the server's newest version is 38, this mount shows 41".
- If somebody publishes again from 38, version 42 has a parent that is not the 41 of this mount. As
  long as 42 is the newest, it is refused as another history. From 43 on, the distance is longer
  than one, and the mount accepts it with "history: not checked". So after a restore, an
  administrator starts all mounts again, with a new cache and `--seq N`.
- A lost log of the authority changes nothing for a mount, as long as the stored versions stay.

An HTTP cache may keep a 404 that says nothing about caching (RFC 9110, section 15.5.5). The answer
for a missing root is such a 404 today. It needs `Cache-Control: no-store`, or a cache between mount
and server can hide a new version. The description of the protocol changes with it.

### Accept

Before anything is visible, in this order:

1. Check the signature of the candidate's root with the publisher keys.
2. Compare the number with both saved minimums, and the root with a saved one for the same number.
3. If the candidate is N+1, its parent must be the version that is served. This needs no further
   request. For a longer distance, the mount goes by signature, number and saved root, and says
   "history: not checked", as today.
4. Open the version: fetch and check the head of its list. With `Snapshot`, this loads the whole
   version.
5. Save the number and the root, and wait until they are on the disk. This comes last, so a version
   that cannot be shown never raises a minimum. The record is created without replacing another one.
   If one exists, its root must be the same.

`versions/N` skips the minimums and step 3, and never raises a minimum. `--seq N` skips the
comparison too, but raises the minimum if N is higher. With a [channel](#remote-control), the saved
revision of the record takes the place of the minimums and of step 3. Otherwise a mount could never
go back. The lowest version and the withdrawals still count. Steps 1 to 5 get 5 minutes together
and their own share of the connections, so they do not delay reads.

**Refused.** A candidate is remembered by number and hash only if its own content is wrong: the
signature, the parent or the head of the list. The list has 16 places. A bad answer, a timeout or an
interrupted transfer is tried again at the next look.

**A part is wrong after the switch.** Parts are checked when they are read. If one is missing or
damaged, the read of that file or folder fails with an I/O error, and everything else works. The
mount does not go back by itself, because a program may already use the new version. `gran status`
shows it as `last_failed_read` with `missing` or `damaged`, as today.

**After a restart** nothing older is at hand. If the newest version cannot be accepted, the mount
does not start. The guide must name `--seq N` for this case.

`MountSession::accept_discovered` does 1, 2 and the saving of the number. The check of the parent,
the saved root and the list of refused versions are new.

### Switch and kernel

- An open file keeps its version until the kernel releases it. That also covers memory maps, because
  their release comes late.
- A listing keeps the version of its first entry and goes on **by name**, as the writable mounts do
  with `live::DirectoryListing`. A program that rewinds the folder gets the newest version.
- An inode number is never used again during a mount. `InodeTable` already counts upwards.

With `--versioned`, every version has its own folders and inodes. The switch changes where the link
`latest` leads, and nothing else.

With `--follow`, paths stay and content changes:

- **No comparison at the switch.** Only the number of the served version changes. An inode is
  compared when it is used next: the mount looks up its path again from the top. Where a folder has
  the same hash as before, everything below it is unchanged, and the search ends there.
- **Names that the kernel holds.** The kernel does not ask for a name during its lifetime of one
  minute. So after the switch, a thread compares only the names that the kernel holds now, and
  drops the changed ones with `inval_entry`. Until it is done, or if it fails, the limit is that
  minute. The thread is its own, because the kernel can wait for an answer of the mount while it
  handles the message.
- The same hash means: the inode stays. A folder with another hash also keeps its inode. A file with
  another hash gets a new one, so two contents never share pages in the kernel.
- A kept folder shows its new time. The lists do not count the folders inside a folder, so its link
  count becomes 1, which means "not known".
- Folders are opened without `FOPEN_CACHE_DIR`. With it, the kernel mixed two versions in one list,
  see [the measurement](#what-the-kernel-does-at-a-switch).
- Answers for an old version have a lifetime of 0. Otherwise a listing that is still running brings
  old names back.

**File times.** Two machines must show the same time for the same file, whatever versions they
showed before. Today every file has the time of the version, so with `--follow` all files would
look new after every switch, and `make` would build everything again. The lists store a time for
each file. This is one more reason why `--follow` waits for them.

**Overlay.** `--follow` must not be a lower layer of an overlay. The [kernel's
guide](https://docs.kernel.org/filesystems/overlayfs.html) says that a lower layer must not change
while it is mounted. The mount cannot see that it is used this way, so the guide must say it.
`versions/N` never changes and may be one.

### The two modes

| | `--versioned` (#132) | `--follow` (#450) |
|---|---|---|
| What starts a look | Entering `latest`, at most once a minute. The kernel keeps this name for 0 seconds, so the mount sees every entry | A timer: 15 minutes, plus a random time up to 5 |
| Who waits | The entry, at most 2 seconds. Then it gets the version at hand, and the look goes on | Nobody |
| An idle mount | Asks nothing | Asks every 15 to 20 minutes |
| Longest time until a new version is visible | At the next entry after a minute, plus the time to accept it | 20 minutes, plus the time to accept it, plus at most one minute until the kernel has dropped the old names |
| Older versions | `versions/N` | No |
| Open file, memory map | Old version | Old version |
| Open folder, working directory | Old version | New version, if the folder still exists. Otherwise the old one |
| Listing in progress | Old version | Old version |
| Resolved path (`getcwd`, `realpath`) | `versions/41/...`, and it stays there | The same path, new content |
| Path of a removed package | "No such file" through `latest` | "No such file" |

One component decides when a look may start. It takes the trigger from its mode, allows one look at
a time, and keeps the normal wait also after a failure. It is not `HeadObserver`, for the reason in
item 6.

**The price of the link.** Resolved paths with `versions/41` end up in build results, in services
and in container mounts. They work only while version 41 is stored. Containers must mount the top
folder, or all of `/gran`, and not `latest`. The guide must say both.

**Mixing versions.** With `--follow`, a switch between two steps of a path gives a path that is
partly old, and two files that are opened one after the other can come from two versions. The mount
cannot prevent this. Programs that need one version for a whole run use `--versioned` and resolve
`latest` once.

**Old data that was deleted.** Nothing that GranaryFS ships deletes stored versions today. Once
something does, a part that is neither in the cache nor in the store gives an I/O error, and a
mapped page gives `SIGBUS`.

### Limits in one mount

- **Memory:** one budget in bytes for list parts. Versions share a part with the same hash, and
  parts that nobody reads can leave and be fetched again. First value with the lists: 256 MiB.
- **Versions in use:** at most 64. At most 24 of them are versions that were never `latest` on this
  mount, and one user gets at most 12 of those. So at least 40 places are left for `latest` and the
  versions that it led to before.
- **Loading:** one version at a time. Missing numbers: at most one question each second for the
  whole mount, and up to 1,024 answers are remembered for a minute.

**Until the lists are read in parts**, a version counts with its full size and cannot leave while
something uses it. A switch needs two versions at once, and one may have 256 MiB of metadata today.
So the budget is 512 MiB until then. If it is full, `latest` stays where it is and `gran status`
says why. With the lists, a version in use costs little more than its root.

`versions/N` over a limit gives `EBUSY`. If the server does not answer, versions that are open
still work and others give an I/O error.

### What a user types and sees

Names and texts are proposals.

```console
$ gran mount example.com/tools --versioned
$ ls -l /gran/example.com/tools
latest -> versions/42
versions
$ cat /gran/example.com/tools/versions/41/README
```

`ls versions` shows the versions that are in use, not all that exist. A list of all comes later.

```console
$ sudo gran status example.com/tools
/gran/example.com/tools   example.com/tools   user 0   read-only   version 42   working
  newest version confirmed 3 hours ago, by this server
```

New fields of `gran status --json`, whose readers must already accept fields that they do not know:

| Field | Value |
|---|---|
| `follows` | `null`, `versioned` or `follow`, like the options |
| `channel`, `channel_revision`, `group` | `null` without a channel |
| `newest_confirmed_at` | When a list or an accepted version last confirmed the newest number |
| `last_answer_at` | When the server last answered a look |
| `server_unreachable_since` | Exists, today only for writable mounts |
| `versions_in_use` | The numbers of the versions that something has open |
| `not_shown` | `null`, or the version that this mount does not show, with `refused_by` (`this-mount` or `health-check`) and `reason`, for example `wrong-signature`, `other-history` or `too-many-in-use` |

`getfattr -n user.granary.view MOUNT` answers `fresh:42` or `stale:42:<since>`, as on writable
mounts. The log says:

```text
STALE (showing version 42, no answer from the server since T). Run: getfattr -n user.granary.view MOUNT
```

Both options are refused before connecting, with exit code 2 and one line:

| Typed | Answer |
|---|---|
| No publisher key | `--versioned needs a publisher key: mount by name with a card, or add --root-key. Run gran help mount.` |
| `--seq`, `--writable`, `--manifest-root`, `--trust-server` or `--reset-floor` | `--versioned cannot be combined with --seq. Run gran help mount.` |
| Both modes | `--versioned cannot be combined with --follow. Run gran help mount.` |

Each mode needs an option, because no existing setting says that files may change under a running
program.

### Limits for many thousands of mounts

Calculated from the waits above, for 100,000 mounts of one volume, without retries:

| | `--versioned`, all in use | `--follow` |
|---|---:|---:|
| Looks and requests each second, average | at most 1,667 | 95 |
| Listing pages each second with `max-seq` instead, fewer than 1,000 versions | 1,667 | 95 |
| The same with 10,000 versions (11 pages) | 18,333 | 1,048 |

A `granary-server` process takes 8,192 connections and ends each one after 5 minutes at the latest.
A client closes an unused one after 4 minutes. A shorter life saves connections but costs
handshakes:

| Unused connections close after | `--versioned`: open connections, processes, TLS handshakes each second | `--follow` |
|---|---|---|
| 4 minutes, as today | 100,000, 13, 333 to 444 | 22,857, 3, 95 |
| 30 seconds | 50,000, 7, 1,667 | 2,857, 1, 95 |
| 5 seconds | 8,333, 2, 1,667 | 476, 1, 95 |

So `--follow` gains from a shorter life, and `--versioned` does not if handshakes are the limit.
They get larger with [#684](https://github.com/granaryfs/granary/issues/684).

- **After a publication**, every mount loads the new root and the head of its list within one wait.
  Changed files follow when programs open them. The [origin
  shield](operating-the-server.md#origin-shield) does not help, because it is set to one version
  and needs a restart for the next. Large pilots need an answer to that first.
- **Common start.** With `--follow`, the first look comes at a random moment of the first 20
  minutes, and an outage does not bring the timers together. With `--versioned`, the users'
  programs decide.
- **Starts.** 1,000 normal starts on a volume with 10,000 versions cause 11,000 listing pages.
  Asking only above the saved minimum makes that one page each, except for a new cache. Servers of
  today refuse every query with `404`, so a client has to ask again without it. This needs its own
  issue.

## For the person who runs many machines

Commands and options marked **new** are proposals. The rest works today.

### Everyday tasks

**1. Mount a volume with `latest` and its older versions.** On one machine:

```sh
sudo gran mount example.com/tools --versioned          # new: --versioned
```

On a thousand machines at boot, configuration management installs the client package and two files,
and enables the service:

```sh
sudo install -d -m 0755 /etc/granary/volumes/example.com
sudo install -m 0644 tools.card /etc/granary/volumes/example.com/tools.card
sudo mkdir -p /etc/systemd/system/gran-boot@example.com-tools.service.d
printf '[Service]\nEnvironment="GRAN_VERSIONS=--versioned --lowest-version 41"\n' |
  sudo tee "/etc/systemd/system/gran-boot@example.com-tools.service.d/versions.conf"
sudo systemctl enable gran-boot@example.com-tools.service
sudo systemctl start gran-boot@example.com-tools.service
```

[Mount at boot](operating-a-mount.md#mount-at-boot) needs four steps and two starts today, because
a new cache has no saved minimum: the first start uses `--seq 41`, and the second one leaves it
out. The plan improves that first. **New:** `--lowest-version 41` refuses everything below 41, so
one start is enough. 41 comes from a trusted release record. With a [channel](#remote-control), one
more file replaces the drop-in.

**2. See what a machine shows, and which machines are behind.**

```sh
sudo gran status example.com/tools      # the version that this machine shows
gran newest example.com/tools           # the newest version that the server names
```

Over many machines, today's way is to run `gran status --json` everywhere and compare. **New:**
`gran status --metrics` prints the same facts for a collector, see [Which machine uses which
version](#which-machine-uses-which-version). Nothing proves before #541 that the server names the
newest version. So compare with the number from your own release record.

**3. A new version is bad.** Bring every machine back to 41:

```sh
gran publish ~/store /gran/example.com/tools/versions/41 tools --endpoint "$ENDPOINT" \
  --pin "$PIN" --key-seed publisher.seed --replace     # works as soon as versions/41 exists
gran channel back example.com/tools stable             # new, with a channel
```

| Way | Who can do it | How long | What remains |
|---|---|---|---|
| Publish 41 again. It becomes version 43 | The publisher | A minute of looking, plus reading all files once. [Tried](#going-back-by-publishing-again): no file data is uploaded | 42 stays readable as `versions/42` |
| Move the channel back | Who may move the channel | The next look: 20 minutes at most, or the next entry after a minute | The same. 42 can also be withdrawn |
| `--seq 41` on each machine | Root on each machine | A restart of every mount | The machine stays on 41 until somebody changes it |

No way needs a remount, except the last. Programs that run from 42 keep 42 until they are
restarted. A program that asks for a path through `latest` gets the old content.

**4. Try a new version on a few machines first.** Without channels, use a second volume. A few
machines mount `tools-test`. When it is good, publish what they tested:

```sh
gran publish ~/store ./build tools-test ... --replace
gran publish ~/store /gran/example.com/tools-test/versions/7 tools ... --replace
```

The second command uploads no file data again. It moves all machines of `tools` together. Groups,
waiting and stopping in between need [channels](#remote-control).

**5. Keep one service on version 41 for a year.** Write
`/gran/example.com/tools/versions/41/bin/...` in that service. It needs no mount of its own, and
everything else follows `latest`. Nothing promises today that version 41 stays stored for a year.
It does, because nothing is ever deleted. Once something deletes, this needs a hold on version 41
(#219).

**6. Find out which versions are still in use before old ones are deleted.** Not possible yet. The
server cannot know: reads have no name today, and caches hide them. **New:** `versions_in_use` in
`gran status --json` names them for one machine, and a [report](#which-machine-uses-which-version)
for all. Also then, a machine that is switched off is unknown. So #219 must go by age and by holds,
and reports can only warn.

### Security

| Question | What happens | What the person sees | The test that proves it |
|---|---|---|---|
| **An old version with a hole** | One machine: `--lowest-version 42` also closes `versions/41`. It takes a restart of the mount, which ends every open file. All machines, without a restart: not possible before the volume record of [Remote control](#remote-control). After a withdrawal, a program that has a file of it open keeps reading, because a mount cannot take back mapped pages | "No such file" for `versions/41`. `gran status` names the versions in use, so the program can be found | Restart with the lowest version 42, and check that 41 does not open. Later: open 41, withdraw it, and check that new opens fail and the open file still reads |
| **A removed or stolen publisher key** | A running mount reads the card only at its start. Until a restart it accepts what the old key signs. Versions that are shown stay. Not possible yet: a list of keys that are no longer valid. #682 brings several keys for each mount | Nothing today. Planned: `gran status` names the key that signed the version | Change the card as [the guide](operating-a-mount.md#change-a-card) says, which needs a new cache and the minimum by hand, and check that a version of the old key is refused. Keep a mount running, and check that the guide's text is true |
| **A server or cache that repeats an old answer** | The mount stays on its version. Nothing proves it before #541 | Nothing. `newest_confirmed_at` can be 28 hours old in normal use, and a server that hides a version refreshes it. So it does **not** show this. Monitoring must compare `version` with the release record | A server that hides version 42. The test checks that no text says "newest" without "by this server" |
| **Access** | Today everybody who reaches the server can read every version of every volume. Reads are not checked for a user. On a machine, `--allow-other` opens the mount for all local users, also every `versions/N`. There is no right for a single version (#237). Blocking the network stops new reads, and the cache still works | Nothing | A test of today's state, so that a change of it is noticed |
| **Several users on one machine** | The [limits](#limits-in-one-mount) keep 40 places for `latest` and the versions before it, and give one user at most 12 others. Questions for missing numbers are limited. Remaining risk until the lists are read in parts: a user who keeps files of every `latest` open can fill the memory budget, and then `latest` stops | `EBUSY` for the user. `gran status`: `too-many-in-use` | Two users open versions until `EBUSY`, and keep files of every `latest` open, while a third sees `latest` move |
| **Records** | The log has one line for each switch and each refusal, see below. The metrics count both | See below | The test reads the line after a switch, a refusal and a restart |

```text
client.mount.version_changed from=41 to=42 trigger=entry history=checked
client.mount.version_refused version=43 refused_by=this-mount reason=wrong-signature
```

## Remote control

One person moves all machines to a version, from one place. Nobody logs in on a machine for it, and
an ordinary user of a machine cannot change it. Nothing in this section exists today.

### The parts

- **On each machine**, files that belong to root and come from an image or configuration
  management: the card, and one **control file** for the volume. The control file names the keys
  with their rights, how many must sign, the lowest revisions to accept, and, if the machine
  follows a channel, the channel and the group. `gran channel file example.com/tools stable --group
  first > tools.control` writes it, so nobody copies keys by hand.
- **The instruction** is a signed **channel record**. The mount shows a link with the name of the
  channel, such as `stable`, in place of `latest`.
- **The server** stores the records and gives them out. It cannot make a valid one.
- **DNS** may help to find a server. It never decides a version, a key or a policy. A wrong answer
  can cause an outage and nothing else, because the server must have the right TLS pin and the
  record the right signature. The first version needs no DNS discovery: the card has a host name.

### The records

| Record | Content |
|---|---|
| **Channel**, one for each channel | Volume, channel, revision, parent revision, version and root, fallback with its approval, groups in order, the last group that is released, limits for pausing, signers, time, reason |
| **Volume**, one for each volume | Volume, revision, parent revision, lowest version, up to 256 withdrawn versions with root and reason, the keys with their rights and how many must sign, signers, time, reason |

- **Withdrawals are not in the channel record**, because they hold for every channel and for
  `versions/N`, and because other people may have the right to them. A `--versioned` mount without
  a channel reads the volume record too, if it has a control file. Without that file it has no key
  to check it, and ignores it.
- **The groups are in the channel record**, so no machine can mix two records.
- **There is no end date in either.** A record that ends would force somebody to sign again with
  the channel key every few days. Freshness comes from the lease of #541. It names the newest
  revision of each record and is signed often by another key. [The Update
  Framework](https://theupdateframework.github.io/specification/latest/) separates these roles in
  the same way.
- **The machine saves** the last revision of each record, and refuses a lower one or another record
  with the same number. Going back is always a new revision.
- **A look** asks for the next revision of both records, as for a version. Mounts with a channel
  also look by the timer of 15 to 20 minutes, even if nobody uses them. Otherwise an idle machine
  would never follow. For 100,000 machines that is 190 requests each second, and 95 once a lease
  names both.
- **A new machine** has no saved revision. The lowest revisions in its control file are its first
  trusted state. An older record is refused. Between those and the newest ones, only the lease can
  tell.
- **`versions/N` on a machine with a channel** opens only versions up to the highest one that the
  channel has released to its group. So a version that only the publisher signed is not reachable
  there.

**Rights.** Moving a channel is separate from publishing, with its own key. Withdrawing is a third
right. A machine shows only a version that a publisher signed **and** a channel key released. The
new format already has roles for a head, a policy, an operator and a second approver (`Role` in
`granary-core/src/root/grant.rs`), and none for a channel. So these rights should become roles
there, and not a second system.

**Who must sign.** The machine checks the number of signatures, so a server cannot leave one out.

| Step | Signatures |
|---|---|
| Release to the first group, pause, go back to the approved fallback, withdraw a version | 1 |
| Release to any further group, name another fallback, lift a withdrawal or lower the lowest version, change keys or limits | 2 |

**The fallback needs an approval**, or one stolen key could name any old version and go back to it.
The approval is a copy of the record, with two signatures, that released this version to all
groups. The machine refuses an approval that is older than the last one it has seen.

**A lost or stolen channel key.** Use at least three keys, of which two must sign. Then the other
two sign a volume record with a new list. If two are lost, configuration management installs a new
control file. Nothing else can repair it, and nothing should.

### The commands

```sh
# Start with a small group, then go on
gran channel move example.com/tools stable 42 --to first --reason "compiler 14.2"
gran channel watch example.com/tools stable
gran channel move example.com/tools stable 42 --to everyone        # asks for the second signature

gran channel pause example.com/tools stable --reason "errors in group first"
gran channel back example.com/tools stable --reason "crash in ld"      # to the fallback, for every group
gran channel withdraw example.com/tools 42 --reason "CVE-2027-0001"
gran channel list example.com/tools stable --behind      # or --failed, --went-back, --withdrawn, --unknown
gran channel history example.com/tools stable
```

```text
$ gran channel move example.com/tools stable 42 --to first --reason "compiler 14.2"
example.com/tools stable: 41 -> 42 for group first (120 machines reported in the last day)
  fallback: 41
  signed as revision 18 by release-team. Machines follow within 20 minutes.
```

The command finds the root, the next revision, the fallback and its approval itself. The fallback
is the last version that was released to everyone, unless `--fallback N` names another. Nobody
copies a hash. For a second signature, the command prints one line that the other person runs. It
names the change in words, and that person sees the same summary before signing.

A withdrawal closes the version for `versions/N`, for every channel and for the fallback. If a
channel still points to it, the command says so and asks for `gran channel back` first. A machine
that still shows the version keeps it until the channel moves, and reports it as withdrawn. A
program that has the version open keeps it, as in [Security](#security).

### Going back after a failure

**The version cannot be opened or verified.** The machine stays on its version and reports the
reason. This is the rule of [Accept](#accept).

**The version is valid, but its software does not work.** GranaryFS cannot see that. A health check
can:

1. The check is a program on the machine, for example `/etc/granary/checks/example.com/tools`. It
   belongs to root and runs as an unprivileged user with a time limit. No record and no server can
   name or change it. Otherwise a channel key could run code everywhere.
2. It runs **before** the link moves. It gets the folder `versions/42` and answers with its exit
   code. This finds missing files, programs that do not start and wrong libraries.
3. If this first check fails, **the link does not move**. The machine stays on its version, which
   may be another one than the fallback, and reports the failure.
4. Some problems appear only after the switch: paths that are built in, settings, services that
   must restart, load, and data that the new software writes. So the check runs again for 10
   minutes after the switch, once a minute. Later failures are for people.
5. If a check **after the switch** fails, the machine goes to the **fallback in the signed
   record**, if that is not withdrawn. It needs no key for this, and it cannot choose another
   version.
6. It saves the revision that failed, and tries again only for a newer revision or after
   `gran channel retry example.com/tools` by root.
7. Without a usable fallback it stays where it is and reports that.

This needs `versions/N`, so it does not work with `--follow`.

**What going back does not do.** Programs that run from 42 keep it until they are restarted. Only
the files of the volume change. Data that the new software wrote elsewhere, such as a converted
database, stays as it is.

**States of a machine**

| State | Shown | After a restart or a power loss |
|---|---|---|
| Settled | 41 | Opens the saved version, then looks |
| Record accepted, candidate loading | 41 | The same. Loads again |
| Candidate saved, first check runs | 41 | The same. The check starts again |
| Switched, watching | 42 | Opens 42 and watches again from the start. After three starts without a finished watch, it counts as failed |
| First check failed | 41 | Stays on 41. The failed revision is saved |
| Failed after the switch, on the fallback | 41 | Stays on 41. The failed revision is saved |
| Failed after the switch, no usable fallback | 42 | Opens 42 and reports the failure |

One small file holds the accepted revision, the version that is shown, the candidate, the state and
the number of starts. It is replaced in one step, before the link moves. Every start asks the
server today, also with `--seq` and a full cache. With the saved root, a start during an outage
becomes possible for what the cache holds. That is not part of the first version.

**The whole organization.** Two people sign a rollout to all groups once. The record has the order
of the groups and the limits, for example: pause if more than 2% failed or fewer than 90% reported.
The server then answers each look with the groups that are open now. This answer has no signature,
so a machine takes it only for a group that the record has released. The server opens the next
group when the last one is within the limits for an hour, and **pauses** otherwise. A missing
report is never a success. A hostile server can open a group early or late, and it can already
delay everything. It cannot open a group that is not released, or choose another version. Moving
all machines back is one command and a new revision. Doing that automatically can come later, with
a key that may only go back to the approved fallback.

Until there are reports, a person releases each group: `--to first`, look at the metrics, `--to
everyone`.

**Compared with others.**
[Greenboot](https://docs.redhat.com/en/documentation/red_hat_build_of_microshift/4.19/html/getting_ready_to_install_microshift/microshift-greenboot)
restarts a machine whose required checks fail, three times by default, and then goes back to the
deployment before, if there is one. The plan takes the number of starts and the local checks from
it. It does not go back to "the one before", but to the signed fallback. [Argo
Rollouts](https://argo-rollouts.readthedocs.io/en/stable/features/analysis/) aborts and returns to
the stable version when an analysis fails, and pauses when it is inconclusive. The plan does the
first on one machine, and the second for the organization, also when reports are missing.

### Which machine uses which version

**First: the monitoring that exists.** A read-only mount can export head requests, cache, transport
and FUSE requests today. It has no metric for its version, and `granary_client_mount_view_stale`
belongs to writable mounts. The listener also needs four options, a token and a certificate for
each mount, and no label names the volume. That is too much work for thousands of machines.
**New:** `gran status --metrics` prints this text for all mounts of the user who runs it, which is
root for the mounts of the service. A timer writes it to a file for the collector that already runs
there:

```text
granary_mount_version{volume="example.com/tools",channel="stable",group="first"} 42
granary_mount_channel_revision{...} 18
granary_mount_newest_confirmed_seconds{...} 1798880000
granary_mount_last_answer_seconds{...} 1798883000
granary_mount_last_switch_seconds{...} 1798870000
granary_mount_last_switch_failed{...} 0
```

Counting these by version, channel and group is one query. It needs no new service. The monitoring
system knows the name of each machine and when it last answered. A machine that does not answer is
unknown there, and never up to date.

**Later: reports to the GranaryFS server.**

- **Wanted and reported state.** The channel record is the wanted state. What a machine says it
  uses is the reported state. The server compares them. [Azure device
  twins](https://learn.microsoft.com/en-us/azure/iot-hub/iot-hub-devguide-device-twins) do the
  same: only the device writes the reported part, versions only go up, and a device that comes back
  reads the whole wanted state instead of missed messages. The plan follows that. One thing is
  different: there, whoever has the service permission can write the wanted part. Here it needs a
  signature that the machine checks.
- [OpAMP](https://opentelemetry.io/docs/specs/opamp/) (status: beta) manages agents. The plan takes
  the counter in each report from it. It does not use the protocol. OpAMP can also send settings
  and packages to an agent, which is the power that this server must not have. It leaves out
  unchanged parts and must ask again after a gap. And its default of 30 seconds between polls would
  be 3,333 requests each second for 100,000 machines.
- **The client.** The mount process sends the report, without another agent: after a switch, a
  failed check or a return to the fallback, and otherwise every hour with a random spread. It is
  the complete state with a counter, so a lost or repeated report does no harm. It never delays
  reading or switching. `sudo gran status` shows the last report. A line in the control file turns
  it on or off.
- **Content.** Machine, volume, channel, group, revision, the versions in use, the state from the
  table above, the last switch with its result and duration, and the version of `gran`. No user
  names, no file names, no paths inside a volume.
- **The server** has one small API with a version number, for reports and for questions. The
  command line and a page use the same one. It keeps the last state of each machine with about 500
  bytes and its last 20 changes with about 200 bytes each, and forgets a machine after 90 days
  without a report. That is about 0.5 GB for 100,000 machines. The data is separate from the
  volumes and from the log of the authority. Losing it does not touch reading or publishing. The
  API cannot move a channel.
- **Several servers.** One server has the role `reports`. The card can name its address. The
  others, also read-only ones, answer that they take no reports, and the client then asks them once
  a day. Two places for reports would need a merge, which the first version does not have.
- **Identity.** A machine that only reads has none today. Two ways:

  | | A client certificate for each machine | A short-lived credential from an enrollment service |
  |---|---|---|
  | Exists | The server checks certificates and an enrollment set today, for writers | No |
  | Work | The organization issues a certificate for each machine, often from a CA that it has | A new service that must always run |
  | Loss | Remove the machine from the enrollment set | The credential ends by itself |

  Suggestion: certificates first, with a new right that allows only reports for the own name. The
  enrollment set of today cannot do it: it holds at most 16,384 names, and every name in it may
  write. Both need the new format of #231. A report without a certificate is refused and never
  counted as a known machine. Reading the overview is another right.
- **Load.** 100,000 machines send 28 reports each second, and 95 more while a rollout reaches all
  of them. A report has about 500 bytes.

**What an administrator sees**

```text
$ gran channel watch example.com/tools stable
revision 18   42 for group first, 41 for everyone   started 14:02 by release-team: compiler 14.2
  group first      120 machines   112 on 42   3 went back   5 unknown (no report since 13:00)
  group everyone   9,880          9,871 on 41               9 unknown
  failed: 3 of 115 reports, 2.6%. The limit is 2%, so it paused at 14:31
  time from the release to the switch: half of them in 9 minutes, the last one after 21
```

`gran channel list` prints one machine on each line. `gran channel history` prints who changed the
channel, when, from which version to which, and why. That comes from the signed records, not from
the reports, so it is proof.

**The limit.** Somebody with root on a machine can change that machine: its files, its keys, its
version and its report. No signature prevents that. It gives no power over other machines, because
there is no channel key on it. A report is information. It is no proof if the root of that machine
is not trusted.

### Attacks

| Attack | Result |
|---|---|
| Forged DNS | An outage at most. The TLS pin does not match, and no record is accepted |
| Hostile server or cache | It can hide or delay records, versions and reports, and open a released group early. A new machine can get any revision from the lowest one in its control file on, until #541. It cannot make a version, a record or content |
| Old record repeated | Refused below the saved revision. The same revision again is not noticed before #541 |
| Stolen publisher key | New versions can be signed. Machines with a channel do not show them, also not as `versions/N`, because no channel key released them. Mounts with `latest` do |
| One stolen channel key | The first group can be moved to any version that a publisher signed, that is not withdrawn and not below the lowest version. All machines can be paused, or sent back to the approved fallback. Nothing else, and no new code |
| One stolen key with the right to withdraw | Versions can be withdrawn, which is an outage. Lifting it needs two signatures |
| Two stolen channel keys | Any version of the publisher for all machines. Still no new code |
| A publisher key and two channel keys | The thief controls the volume. Repair: new cards and control files on every machine, by configuration management. A new publisher key in the card also needs a new cache today |
| Ordinary local user | Cannot change the channel, the keys or the link: the files belong to root and the mount is read-only. Can open `versions/N` within the limits |
| Local root | Controls this machine and its reports, and no other machine |

### What belongs where

| Work | Issue |
|---|---|
| `latest`, `versions/N`, limits, lowest version, `gran status` | #132 |
| `--follow` | #450, without the comment about channels |
| The lease, also for the newest revision of both records | #541 |
| Signed channel and volume records, their keys and commands | **New** |
| `gran status --metrics` | **New**, small |
| Health check and fallback | **New** |
| Reports, overview, and a right for machines | **New**. Uses the enrollment of #231 |
| Groups that go on and pause by themselves | **New**, after the reports |
| `max-seq` with a lowest number | **New**, small |

[#539](https://github.com/granaryfs/granary/issues/539) plans one audit trail with an event number,
the time, who, what and why. Accepting a new channel or volume record, and changing the rights
for reports, should be events there. The signed records are the history of a channel themselves.
Reports do not belong there: there are too many, and they prove nothing.

## Order of the pull requests

Each is small, has its own tests, and changes nothing for existing mounts unless the table says so.

| | Content | Waits for |
|---|---|---|
| 1 | `no-store` for a missing root, and the description of the protocol. Changes one header | Nothing |
| 2 | The question "is there a version newer than N?", with the time of the last confirmation. The tests count requests | Nothing |
| 3 | The interface for a version in `granary-vfs`, with `Snapshot` behind it. Inodes, open files and listings by name refer to a version. Still one version | Nothing |
| 4 | When to look: entry, timer, random wait, outage. Tested with 1,000 simulated mounts and a fake clock | Nothing |
| 5 | Acceptance in a running mount, with the saved root and the refused versions | #682 |
| 6 | `--versioned`: `latest`, `versions/N`, limits, `--lowest-version`, refusals, help | 5 |
| 7 | `gran status`, `user.granary.view`, log, metrics, the setting of `gran-boot@.service` and the guide. **First useful version** | 6 |
| 8 | The measurements of this page again, with mounts that switch | 7 |
| 9 | Signed channel and volume records, `gran channel`, and going back by hand | 7, and the roles of the new format |
| 10 | Health check and fallback | 9 |
| 11 | Reports and overview. Then groups that pause by themselves | 9, and a right for machines |
| 12 | The reader of the lists behind the interface of 3 | The lists in product code ([#369](https://github.com/granaryfs/granary/issues/369), stages 3 and 5) |
| 13 | `--follow` | 12 |
| 14 | `mount.gran`, and a list of all versions | 7 |

The order of review 4 is right: going back by hand, staying on the old version and metrics first,
the health check second, reports and pausing third. One addition: the channel record must come
before the health check, because it names the fallback.

**Why 5 and later wait for #682.** It replaces the check in step 1 of [Accept](#accept): a root
gets a new format and more than one signature, and a mount can trust several keys. It also decides
what happens to the saved minimums when a key changes. The saved root belongs in the same record. 2
touches code near it, so it should be merged between its parts.

### Conditions before the pilot ends

| Condition | How it is proven | Brought by |
|---|---|---|
| A repeated old answer is noticed within a stated time | A server that hides a version. The mount reports it when the lease ends | #541 |
| A wrong signature, a wrong parent of N+1, a lower number or a crash never shows an unchecked version | Tests that stop the mount at every step of Accept, and start it again | 5 |
| Open files and maps keep their content over 20 versions | A test that reads unread pages of each version | 6 |
| Users of one machine cannot stop `latest` for the others | Two hostile users together. With the lists also over the memory budget | 6, and 12 for large volumes |
| A server outage of a day | Reads from the cache go on, the state is `stale`, the requests do not grow, and all mounts follow afterwards without a peak | 7, 8 |
| GranaryFS itself is upgraded while mounts are in use | Not possible without a restart of the mount today: the process that serves the files is the one that is replaced. The pilot needs a written procedure, and a test that a new `gran` reads the saved state of the old one, and the other way round | 7, and **nothing yet** for an upgrade without a restart |
| Many thousands of mounts after a publication | 1,000 real mounts on several machines, then a calculation for 100,000. Measures requests, handshakes, bytes and the time until the last one follows | 8. The shared reads after a publication have **no owner yet** ([#157](https://github.com/granaryfs/granary/issues/157) is near) |
| The oldest supported systems | RHEL 7.9 with Linux 3.10 and systemd 219, and RHEL 8 with Linux 4.18: the kernel script of this page, then the tests of 6 | 6 |
| A bad version is gone from all machines within a stated time | An exercise with a deadline: publish, notice, go back | 7. With a channel: 9 |
| Old versions stay as long as the guide says | A written rule and a hold for a version | #219 |
| The guide says what links to `versions/N` cost | Review of the guide | 7 |

## Where #541 is needed

A signature says who published a version or moved a channel, not that it is the newest. A server,
or a cache on the way, can give the same old answer for ever. A mount that looks then sees a good
answer each time. Only a lease with an end date can show this.

- **Not for building, or for a pilot by choice.** Without the lease, the guide must say that the
  server can hide new versions without limit.
- **Before the modes leave their pilot, and before one becomes a default.**
- **In step 1 of Accept.** A version or a record that a look found needs a valid lease. `--seq` and
  `versions/N` do not.
- **When a lease ends.** The mount keeps serving, reports `stale`, and switches to nothing new.

## Decisions

Decided in the review: `latest` is a link to `versions/N`. No walk back through the history. One
minute for `latest`, and 15 plus up to 5 minutes for `--follow`. `--versioned` first. `max-seq`
with a lowest number as its own issue. No single message to forget all names for now.

Open:

1. **What is the link called when a mount follows a channel?** Suggestion: like the channel, for
   example `stable`, and there is no `latest` then. The version that a channel chose is often not
   the newest one, so `latest` would be wrong. The price: a program must be set up again when a
   machine changes from one to the other.
2. **Does an idle mount with a channel look by a timer?** Suggestion: yes, every 15 to 20 minutes.
   #132 wants no requests from an idle mount, and that stays true without a channel.
3. **Two records, one for the channel and one for the volume?** Suggestion: yes.
4. **Who must sign?** Suggestion: the table above, with three keys of which two must sign.
5. **`--lowest-version`**: a new option that replaces the first start with `--seq`. Suggestion:
   yes, in the first useful version.
6. **The first values**: 512 MiB until the lists and 256 MiB after, 64 versions, 5 minutes to
   accept, 10 minutes of watching. They are guesses until the pilot.
7. **Privacy of the reports.** A machine name can lead to a person. Suggestion: reports are off
   until an administrator turns them on for a volume, with the content and the 90 days of this
   page. The organization decides, because the rules for employees differ between countries.

## Left for later

- `--view strict` for `latest`, where an entry fails if the server cannot confirm the version, and a
  command that makes a mount look at once. #132 keeps both open. The look and the acceptance above
  fit both.
- DNS discovery, and a key that goes back to the fallback by itself for the whole organization.

## What this page does not show

- No measurement with a network, with S3, or with more than two mounts. The numbers for many mounts
  are calculated.
- No measurement of a mount that switches, because none exists.
- The kernel was 6.18.44 only. Older kernels need the same script, see the conditions.
- macOS was not looked at.
