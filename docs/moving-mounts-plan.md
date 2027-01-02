<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Plan for mounts that show new versions

A read-only mount serves the version that it found at its start. This page plans two opt-in modes
that go further, and measures what a mount costs today. Choosing the version of many machines from
one place has its own page, the [plan for remote control](remote-control-plan.md).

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
- **Then** a signed channel such as `stable`, so that one person moves all machines. It has
  [its own page](remote-control-plan.md).
- `--follow` comes last. It needs the lists in `granary-core/src/lists`, which read one path
  instead of a whole version.
- Neither mode can leave its pilot before [#541](https://github.com/granaryfs/granary/issues/541).

| Part | Content |
|---|---|
| [Measurements](#measurements) | What a mount asks today, and what the kernel does at a switch |
| [Errors in the issues](#what-in-the-issues-is-wrong-or-out-of-date) | What to correct in #132 and #450 |
| [The mount](#the-mount) | Look, accept, switch, both modes, limits, stores like Nix |
| [For the person who runs many machines](#for-the-person-who-runs-many-machines) | Tasks with their commands, and security |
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
comparison too, but raises the minimum if N is higher. With a [channel](remote-control-plan.md),
the saved revision of the record takes the place of the minimums and of step 3. Otherwise a mount
could never go back. The lowest version and the withdrawals still count. Steps 1 to 5 get 5 minutes
together and their own share of the connections, so they do not delay reads.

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
- **What keeps its inode:** a folder, and a file with the same content hash. If only its permissions
  or its time changed, it keeps the inode and shows the new ones.
- **What gets a new inode:** a file with another hash, a link with another target, and a name that
  changed its kind, such as a file that became a folder. So two contents never share pages in the
  kernel.
- A kept folder shows its new time. The lists do not count the folders inside a folder, so its link
  count becomes 1, which means "not known".
- Folders are opened without `FOPEN_CACHE_DIR`. With it, the kernel mixed two versions in one list,
  see [the measurement](#what-the-kernel-does-at-a-switch).
- Answers for an old version have a lifetime of 0. Otherwise a listing that is still running brings
  old names back.

**File times.** Two machines must show the same time for the same file, whatever versions they
showed before. Today every file has the time of the version, so with `--follow` all files would
look new after every switch, and `make` would build everything again. The lists can store a time
for each file, and it is optional there. If it is missing, `FolderEntry::effective_mtime` takes a
time that was saved at the first use, or the time of the version. With `--follow`, a file without a
stored time shows one fixed time instead, January 1, 1970, 00:00:01 UTC. It is the same in every
version and on every machine.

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

### Stores like Nix

In a store such as `/nix/store`, each package has its own folder with a hash in the name, and other
files name that path. So such a store needs `--follow`, because a path with `versions/42` in it
would be wrong.

- **New versions only add paths.** A profile or the system says which software runs. So a switch
  changes nothing for running programs, and mixing two versions in one path does no harm.
- **Going back to an older version is the wrong tool.** It does not change what runs, because the
  profile still names the new paths. And it can remove paths that are in use. Going back means to
  change the profile.
- **Withdrawing version 42 does not withdraw a path.** Version 43 can hold the same one.
  Withdrawing a package needs a list of paths, which this plan does not have.
- **A deployment cannot wait 20 minutes** for a path that it has just published. So `--follow`
  brings a local command, which waits until the mount shows a version:

  ```console
  $ sudo gran look example.com/nix --until-version 43
  example.com/nix: version 43, after 2 seconds
  ```

  It goes through the control socket of the mount, as `gran status` does, so only the user who runs
  the mount can use it. It starts one look at once, and at most one each second. It accepts a
  version by the same rules as every look.
- **Times** in such a store are always the same fixed time, so a missing time does no harm.

### Limits in one mount

- **Memory:** one budget in bytes for list parts. Versions share a part with the same hash, and
  parts that nobody reads can leave and be fetched again. First value with the lists: 256 MiB.
- **`versions/N`:** at most 24 versions that were never `latest` on this mount, and at most 12 for
  one user. So the other users and `latest` keep their places.
- **Former `latest` versions** count only by the memory that they use. With the lists, a version in
  use costs little more than its root, so a user who keeps files of many of them open stops nobody.
- **Loading:** one version at a time. Missing numbers: at most one question each second for the
  whole mount, and up to 1,024 answers are remembered for a minute.

**Limits of the pilot.** Until the lists are read in parts, a version counts with its full size and
cannot leave while something uses it. A switch needs two versions at once, and one may have 256 MiB
of metadata today. So the budget is 512 MiB until then, and a mount holds at most 64 versions. If
one of both is reached, `latest` stays where it is for everybody, and `gran status` says why. One
user can cause that by keeping one file of each `latest` open. The guide must say so.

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
| `channel`, `channel_revision`, `channel_state`, `group` | `null` without a channel. The states are on the [other page](remote-control-plan.md#rules-of-the-machine) |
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
# new: GRAN_VERSIONS, --versioned and --lowest-version
printf '[Service]\nEnvironment="GRAN_VERSIONS=--versioned --lowest-version 41"\n' |
  sudo tee "/etc/systemd/system/gran-boot@example.com-tools.service.d/versions.conf"
sudo systemctl enable gran-boot@example.com-tools.service
sudo systemctl start gran-boot@example.com-tools.service
```

[Mount at boot](operating-a-mount.md#mount-at-boot) needs four steps and two starts today, because
a new cache has no saved minimum: the first start uses `--seq 41`, and the second one leaves it
out. The plan improves that first. **New:** `--lowest-version 41` refuses everything below 41, so
one start is enough. 41 comes from a trusted release record. With a
[channel](remote-control-plan.md), one more file, the control file, replaces the drop-in.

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
waiting and stopping in between need [channels](remote-control-plan.md).

**5. Keep one service on version 41 for a year.** Write
`/gran/example.com/tools/versions/41/bin/...` in that service. It needs no mount of its own, and
everything else follows `latest`. Nothing promises today that version 41 stays stored for a year.
It does, because nothing is ever deleted. Once something deletes, this needs a hold on version 41
(#219).

**6. Find out which versions are still in use before old ones are deleted.** Not possible yet. The
server cannot know: reads have no name today, and caches hide them. **New:** `versions_in_use` in
`gran status --json` names them for one machine, and a [report](remote-control-plan.md#reports)
for all. Also then, a machine that is switched off is unknown. So #219 must go by age and by holds,
and reports can only warn.

### Security

| Question | What happens | What the person sees | The test that proves it |
|---|---|---|---|
| **An old version with a hole** | One machine: `--lowest-version 42` also closes `versions/41`. It takes a restart of the mount, which ends every open file. All machines, without a restart: not possible before the signed withdrawal of the [plan for remote control](remote-control-plan.md). After a withdrawal, a program that has a file of it open keeps reading, because a mount cannot take back mapped pages | "No such file" for `versions/41`. `gran status` names the versions in use, so the program can be found | Restart with the lowest version 42, and check that 41 does not open. Later: open 41, withdraw it, and check that new opens fail and the open file still reads |
| **A removed or stolen publisher key** | A running mount reads the card only at its start. Until a restart it accepts what the old key signs. Versions that are shown stay. Not possible yet: a list of keys that are no longer valid. #682 brings several keys for each mount | Nothing today. Planned: `gran status` names the key that signed the version | Change the card as [the guide](operating-a-mount.md#change-a-card) says, which needs a new cache and the minimum by hand, and check that a version of the old key is refused. Keep a mount running, and check that the guide's text is true |
| **A server or cache that repeats an old answer** | The mount stays on its version. Nothing proves it before #541 | Nothing. `newest_confirmed_at` can be 28 hours old in normal use, and a server that hides a version refreshes it. So it does **not** show this. Monitoring must compare `version` with the release record | A server that hides version 42. The test checks that no text says "newest" without "by this server" |
| **Access** | Today everybody who reaches the server can read every version of every volume. Reads are not checked for a user. On a machine, `--allow-other` opens the mount for all local users, also every `versions/N`. There is no right for a single version (#237). Blocking the network stops new reads, and the cache still works | Nothing | A test of today's state, so that a change of it is noticed |
| **Several users on one machine** | The [limits](#limits-in-one-mount) give one user at most 12 versions through `versions/N`. Questions for missing numbers are limited. **Not solved in the pilot:** a user who keeps a file of each `latest` open stops `latest` for everybody, until the lists are read in parts | `EBUSY` for the user. `gran status`: `too-many-in-use` | Two users open versions until `EBUSY`, and keep files of every `latest` open, while a third sees `latest` move. It passes only with the lists |
| **Records** | The log has one line for each switch and each refusal, see below. The metrics count both | See below | The test reads the line after a switch, a refusal and a restart |

```text
client.mount.version_changed from=41 to=42 trigger=entry history=checked
client.mount.version_refused version=43 refused_by=this-mount reason=wrong-signature
```

### Which machine uses which version

A read-only mount can export head requests, cache, transport and FUSE requests today. It has no
metric for its version, and `granary_client_mount_view_stale` belongs to writable mounts. The
listener also needs four options, a token and a certificate for each mount, and no label names the
volume. That is too much work for thousands of machines. **New:** `gran status --metrics` prints
this text for all mounts of the user who runs it, which is root for the mounts of the service. A
timer writes it to a file for the collector that already runs there:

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

Reports to the GranaryFS server can follow later, see the [plan for remote
control](remote-control-plan.md#reports).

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
| 9 | The reader of the lists behind the interface of 3 | The lists in product code ([#369](https://github.com/granaryfs/granary/issues/369), stages 3 and 5) |
| 10 | `--follow` and `gran look` | 9 |
| 11 | `mount.gran`, and a list of all versions | 7 |

The [channel and everything after it](remote-control-plan.md#order-of-the-pull-requests) starts
after 7.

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
| Users of one machine cannot stop `latest` for the others | Two hostile users together, who keep a file of each of 100 versions open | 9. Until then it is a limit of the pilot |
| A server outage of a day | Reads from the cache go on, the state is `stale`, the requests do not grow, and all mounts follow afterwards without a peak | 7, 8 |
| GranaryFS itself is upgraded while mounts are in use | Not possible without a restart of the mount today: the process that serves the files is the one that is replaced. The pilot needs a written procedure, and a test that a new `gran` reads the saved state of the old one, and the other way round | 7, and **nothing yet** for an upgrade without a restart |
| Many thousands of mounts after a publication | 1,000 real mounts on several machines, then a calculation for 100,000. Measures requests, handshakes, bytes and the time until the last one follows | 8. The shared reads after a publication have **no owner yet** ([#157](https://github.com/granaryfs/granary/issues/157) is near) |
| The oldest supported systems | RHEL 7.9 with Linux 3.10 and systemd 219, and RHEL 8 with Linux 4.18: the kernel script of this page, then the tests of 6 | 6 |
| A bad version is gone from all machines within a stated time | An exercise with a deadline: publish, notice, go back | 7. With a channel: the [other page](remote-control-plan.md#conditions-before-a-channel-leaves-its-pilot) |
| Old versions stay as long as the guide says | A written rule and a hold for a version | #219 |
| The guide says what links to `versions/N` cost | Review of the guide | 7 |

## Where #541 is needed

A signature says who published a version, not that it is the newest. A server,
or a cache on the way, can give the same old answer for ever. A mount that looks then sees a good
answer each time. Only a lease with an end date can show this.

- **Not for building, or for a pilot by choice.** Without the lease, the guide must say that the
  server can hide new versions without limit.
- **Before the modes leave their pilot, and before one becomes a default.**
- **In step 1 of Accept.** A version that a look found needs a valid lease. `--seq` and
  `versions/N` do not.
- **When a lease ends.** The mount keeps serving, reports `stale`, and switches to nothing new.

## Decisions

Settled, with the reason:

- `latest` is a link to `versions/N`, so that a program that stores its path stays on one version.
- No walk back through the history. Whoever answers for the store can avoid it by leaving out one
  link.
- One minute for `latest`, and 15 plus up to 5 minutes for `--follow`, as first values.
- `--versioned` comes first.
- `--lowest-version` is in the first useful version, because it replaces a start with `--seq`.
- `max-seq` gets a parameter for the lowest number of interest, as an issue of its own.
- No single message to forget all names for now. It needs a newer kernel and another `fuser`.
- The first values: 512 MiB until the lists and 256 MiB after, 64 versions in the pilot, 5 minutes
  to accept.

## Left for later

- `--view strict` for `latest`, where an entry fails if the server cannot confirm the version. #132
  keeps it open. The look and the acceptance above fit it.

## What this page does not show

- No measurement with a network, with S3, or with more than two mounts. The numbers for many mounts
  are calculated.
- No measurement of a mount that switches, because none exists.
- The kernel was 6.18.44 only. Older kernels need the same script, see the conditions.
- macOS was not looked at.
