<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Plan for mounts that show new versions

A read-only mount serves the version that it found at its start. This page plans two opt-in
modes that go further, and measures what a mount costs today:

- [#132](https://github.com/granaryfs/granary/issues/132), `--versioned`: one mount with a
  `latest` entrance and a folder for each older version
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
- Both modes can share the look, the acceptance and the switch. They differ in what starts a
  look and in what a path means after a switch.
- Acceptance waits for [#682](https://github.com/granaryfs/granary/issues/682). Four pull requests
  before it do not.
- Neither mode should become a default before [#541](https://github.com/granaryfs/granary/issues/541).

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
root, because it checks the whole history: 10 to 14 root requests and 59 ms with the short
history, 3,010 to 3,014 requests and
5.6 seconds with the long one. With a warm cache the long one still takes 2.2 seconds. A mount does not do this and says
`history: not checked`. A mode that looks often must not use that function.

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

## What in the issues is wrong or out of date

Checked against main at `37b445bd`.

**In #450**

1. "Noticing a repeated old answer needs the lease in #132." The lease is #541. #132 only requires it.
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
   gets the new version. See [decision 1](#decisions).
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

## The shared part

### Look

A look asks whether there is a version above N. Versions are numbered without gaps, so it asks for
root N+1:

| Answer | What the look does |
|---|---|
| Missing | Nothing new. The look cost one request |
| Found | Goes on to N+2, and so on. The last one found is the candidate |
| 32 found in a row | Asks `max-seq` once |

`forward_probe_or_fallback` in `granary-client` does exactly this, and today starts from the hint.
The plan starts it from N. The closest alternatives do not fit:

- The **hint** can be far behind. Only `gran publish` writes it, and a commit of a writable mount
  does not.
- `discover_head` starts from the hint too, and trusts a saved one for about a minute.
- `max_seq_above` still makes the server list everything over HTTP.

**When old versions can be deleted** ([#219](https://github.com/granaryfs/granary/issues/219)),
N+1 can be missing although N+5 exists. Then a mount would be stuck. One rule prevents it: if the
last look that found nothing above N is more than one day old, the next one asks `max-seq`. N+1
was published after that look. So within the day it still exists, if every version is kept for
longer than one day after it was published. #219 must promise that.

An HTTP cache may keep a 404 that says nothing about caching (RFC 9110, section 15.5.5). The
answer for a missing root is such a 404 today. It needs `Cache-Control: no-store`, or a cache
between mount and server can hide a new version.

### Accept

Before anything is visible, in this order:

1. Check the signature of the candidate's root with the publisher keys.
2. Compare the number with both saved minimums, and the root with the saved one for the same number.
   `@seq/N` skips the minimums and step 3, and does not raise a minimum. `--seq N` does the same today.
3. Walk the parent links from the candidate back to the version that is served. This works for up to
   32 versions while they exist. A chain that leads elsewhere is refused. If a link is missing or the
   way is longer, accept by signature and number, and say that the history was not checked.
4. Load and check the whole tree. Unchanged parts come from the cache.
5. Save the number and the root, and wait until they are on the disk.

If a step fails, the mount keeps its version and reports the reason. A candidate that failed for
its content is remembered, so that it is not loaded again at every look.

`MountSession::accept_discovered` does 1, 2 and the saving of the number. `resolve_root`,
`preamble` and `Snapshot::new` do 4. Step 3 and the saving of the root are new. Steps 1 to 5 get 5
minutes together. After that the candidate is dropped, and the next look starts again. They use
their own share of the connections, so that they do not delay reads.

### Switch

Today one `Snapshot` serves the whole mount. The plan gives each inode and each open file its own
reference to a version:

- An open file keeps the version that it was opened in until the kernel releases it. That also
  covers mappings, because their release comes late.
- A listing keeps the version of its first entry. Read-only listings go on by position, which is
  safe only inside one version. A program that rewinds the folder gets the newest one. The
  alternative is `live::DirectoryListing` of the writable mounts, which goes on by name in the newest
  version. It keeps less in memory, but its code is bound to the writable view.
- With `--follow`, the inodes of folders that still exist and of unchanged files move to the new
  version at the switch. All others stay with the old one.
- An inode number is never used again during a mount. `InodeTable` already counts upwards.
- A version leaves memory when no inode and no open file or listing needs it.

The new references are prepared first and then exchanged under a lock, so reads hardly wait.
Messages to the kernel are sent after that and from their own thread, because the kernel can wait
for an answer from the mount while it handles them.

### Look less often, never more

One small component decides when a look may start. It takes the trigger from its mode, allows one
look at a time, and keeps the normal wait also after a failure. It is not `HeadObserver`, for the
reason in item 6. It can be tested with a fake clock.

## The two modes

| | `--versioned` (#132) | `--follow` (#450) |
|---|---|---|
| What starts a look | Entering `latest`, at most once a minute. The kernel keeps this name for 0 seconds, so the mount sees every entry | A timer: 15 minutes, plus a random time up to 5 |
| First look after the start | At the first entry after a minute | At a random moment in the first 20 minutes |
| Who waits | The entry, at most 2 seconds. Then it gets the version at hand | Nobody |
| An idle mount | Asks nothing | Asks every 15 to 20 minutes |
| Longest time until a new version is visible | At the next entry after a minute, plus loading | 20 minutes, plus loading, plus one minute if the kernel could not be told |
| Older versions | `@seq/N` | No |

The longest time holds only if the server answers with the newest version, and nothing in
[Accept](#accept) fails or waits.

### What happens to open things

| | `--versioned` | `--follow` |
|---|---|---|
| Open file | Old version | Old version |
| Memory map | Old version, also after the file is closed | The same |
| Open folder, listing in progress | Old version | The version in which the listing began |
| Opening a file from an open folder | Old version | New version, if the folder still exists. Otherwise the old one |
| Working directory | Old version | The same as an open folder |
| `getcwd` | See [decision 1](#decisions) | Works. Fails in a folder that was removed |
| Opening a path again | New version through `latest`, the old one through `@seq/N` | New version |
| Path of a removed package | "No such file" through `latest` | "No such file" |
| A path opened while the version changes | One version, once the path has passed `latest` | Can mix two versions |

With `--follow`, a folder that exists in both versions keeps its inode, and so does a file with the
same contents and permissions. Any other file gets a new inode. So two contents never share pages in
the kernel.

**Times.** All files of a read-only mount show the time when the version was published. With
`--follow`, an unchanged file keeps the time that it showed before the switch, so that build tools
do not take it for new. A changed file shows the time of the new version.

**Mixing versions.** The kernel walks a path one name at a time. With `--follow`, a switch between
two steps gives a path that is partly old. A program that opens two files one after the other can
also get one from each version. The mount cannot prevent this, because it does not know which
opens belong together. The guide must say so and name `--versioned` for programs that need one
version for a whole run.

**Old data that was deleted.** Nothing that GranaryFS ships deletes stored versions today. Once
something does, a page of an old open file that is neither in the cache nor in the store gives an
I/O error, and a mapped page gives `SIGBUS`. To keep this rare, old versions must stay stored
for longer than programs usually run. [#219](https://github.com/granaryfs/granary/issues/219)
decides how long.

### Limits in memory

Each version is held whole. The budget for the metadata of one version is 256 MiB, and a mount
refuses more. In the measurement, a mount with 20,000 files needed 5 MiB more than one with a few
files.

#450 asks that files stay readable over ten versions, so a small fixed number does not work. The plan
gives all versions of a mount one budget of 512 MiB, and allows at most 16. The version that is
shown does not leave.

- At the limit, `--follow` and `latest` keep their version. `gran status` says so. The switch is tried
  again within 10 seconds after enough was released.
- A new `@seq/N` first takes the place of a version that nothing uses. If all are in use, it fails
  with `EBUSY`.
- The kernel remembers names for a while after the last use. The mount asks it to drop those of an
  old version, so that idle versions can go. Both modes need this.

## What a user types and sees

Names and texts are proposals.

```console
$ gran mount example.com/tools --versioned
$ ls /gran/example.com/tools
@seq  latest
$ cat /gran/example.com/tools/latest/version
42
$ cat /gran/example.com/tools/@seq/41/version
41
$ ls /gran/example.com/tools/@seq/9999
ls: cannot access '/gran/example.com/tools/@seq/9999': No such file or directory
```

`ls @seq` shows the versions that are loaded, not all that exist. A list of all would cost one
page for each 1,000. Entering `@seq/N` asks the server for root N if it is not loaded, one version
at a time. A missing number is remembered for a minute. If the server does not answer, loaded
versions still work and the others give an I/O error.

```console
$ gran mount example.com/tools --follow
$ gran status /gran/example.com/tools --json
```

`version` in `gran status` already means "the version that the mount serves now". These fields are
new. Readers of the JSON must already accept fields that they do not know.

| Field | Value |
|---|---|
| `moves` | `null`, `latest` or `in-place` |
| `last_look` | When the server last answered a look, and `null` before that |
| `server_unreachable_since` | Exists today for writable mounts only |
| `waiting` | Why a newer version is not shown: `memory`, `refused` or `null` |
| `versions_in_memory` | How many |

`getfattr -n user.granary.view MOUNT` answers `fresh:42` or `stale:42:<since>`, as on writable
mounts. Today a read-only mount refuses this attribute. `granary_client_mount_view_stale` becomes 1
at the same time, and the log says `STALE (pinned at seq 42, since T)` with that command.

Both options are refused before connecting, with exit code 2 and one line:

| Typed | Answer |
|---|---|
| No publisher key | `--follow needs a publisher key: mount by name with a card, or add --root-key. Run gran help mount.` |
| `--seq`, `--writable`, `--manifest-root`, `--trust-server` or `--reset-floor` | `--follow cannot be combined with --seq. Run gran help mount.` |
| `--versioned --follow` | `--follow cannot be combined with --versioned. Run gran help mount.` |

A mount without these options stays as it is. That is why each mode needs an option: no existing
setting says that files may change under a running program.

## Limits for many thousands of mounts

Calculated from the waits above, for 100,000 mounts of one volume, without retries:

| | `--versioned`, all in use | `--follow` |
|---|---:|---:|
| Looks each second, average | at most 1,667 | 95 |
| Requests each second with the plan, one for each look | 1,667 | 95 |
| Listing pages each second with `max-seq` instead, fewer than 1,000 versions | 1,667 | 95 |
| The same with 10,000 versions (11 pages) | 18,333 | 1,048 |

So listing at each look is what does not scale, and the plan avoids it.

- **Connections.** A `granary-server` process takes 8,192 connections. It ends each one after 5 minutes at
  the latest, and a client closes an unused one after 4. With a look every minute, 100,000 busy
  mounts hold a connection all the time: at least 13 processes, and 333 to 444 TLS handshakes each
  second. With `--follow`, each look opens a connection, which gives 95 handshakes each second. They
  get larger with [#684](https://github.com/granaryfs/granary/issues/684).
- **After a publication.** Every mount loads the new root and the changed maps within one wait:
  1 minute for `--versioned`, 20 minutes for `--follow`. The changed files follow when programs
  open them. This load depends on the size of the change. The
  [origin shield](operating-the-server.md#origin-shield) does not help, because it is set to one
  version and needs a restart for the next. Large pilots need an answer to that first.
- **Common start.** 1,000 machines that start together look at different times, because the
  first look is random. An outage does not bring them together, because the timers go on.
- **Starts.** A normal start still lists everything. 1,000 mounts that start together on a volume
  with 10,000 versions cause 11,000 listing pages. Asking only above the saved minimum would
  make that one page each, except for a new cache, which has no minimum. It needs a new parameter
  for `max-seq`, and also helps mounts without the two modes.

## Order of the pull requests

Each is small, has its own tests, and changes nothing for existing mounts unless the table says so.

| | Content | Waits for #682 |
|---|---|---|
| 1 | `no-store` for a missing root. Changes one header | No |
| 2 | The look from N, with `forward_probe_or_fallback` and the rule for one day. The tests count requests | No |
| 3 | Inodes, open files and open folders with their own version in `granary-vfs` and in the read-only filesystem. Still one version | No |
| 4 | When to look: cooldown, timer, random wait, outage. Tested with 1,000 simulated mounts and a fake clock | No |
| 5 | Acceptance in a running mount, with the saved root and the walk back | **Yes** |
| 6 | `--versioned` in the foreground: `latest`, `@seq`, limits, dropping idle names, refusals, help. Repeats the measurements of this page with a mount that switches | **Yes** |
| 7 | The state in `gran status`, `user.granary.view`, the metric and the log | After 6 |
| 8 | `--follow` in the foreground: timer, kept inodes, dropping changed names, guide | After 7 |
| 9 | Both modes in the services and in `mount.gran`, with the readiness check of #132 (`timeout -k 5 30 cat ...`) | After 8 |
| 10 | The lease in acceptance. Only then can the modes leave their pilot | After #541 |

`--versioned` comes first because every version has its own folders there. Nothing that the kernel
remembers about one version is wrong for another.

**Why 5 and 6 wait.** #682 replaces the check in step 1 of [Accept](#accept): a root gets a new
format and more than one signature, and a mount can trust several keys. It also decides what happens
to the saved minimums when a key changes. The saved root belongs in the same record. Building it
earlier would mean two changes of the format on disk. The text of the refusals waits too,
because `--root-key` gets a new form.

2 touches code near #682 but not the signature. It should be merged between the parts of #682, not
at the same time.

## Where #541 is needed

A signature says who published a version, not that it is the newest. A server, or a cache on the
way, can give the same old answer for ever. A mount that looks then reports a good look each time.
Only a lease with an end date can show this.

- **Not for building the modes, or for a pilot by choice.** Without the lease, both guides must say that
  the server can hide new versions without limit, and `last_look` must not be called proof.
- **Before they leave the pilot, before either becomes a default, and before named channels** (the
  comment of December 27 in #450).
- **In step 1 of Accept.** A version that was found by a look needs a valid lease. `--seq` and `@seq/N`
  do not.
- **When a lease ends.** The mount keeps serving, reports `stale`, and switches to nothing new.

## Decisions

These are hard to change later, so they wait for an answer.

1. **Is `latest` a folder or a symbolic link to `@seq/N`?** #132 asks for a real folder. The kernel
   probe shows a difference:

   | After a switch, for a program in `latest/folder` | Folder | Link |
   |---|---|---|
   | `getcwd` | `MOUNT/latest/folder` | `MOUNT/@seq/41/folder` |
   | A file opened by that path | New version | Old version |
   | `getcwd` in `latest` itself | Fails | `MOUNT/@seq/41` |

   Suggestion: the link. A program that resolves its path once stays on one version, also after it
   starts other programs. The price: `find MOUNT/latest` needs a `/` at the end, and `@seq/N`
   becomes visible in paths and logs.
2. **What if the history between two versions is long or missing?** Suggestion: walk back up to 32
   versions, and otherwise accept by signature and number and say so. The alternative is to refuse,
   which leaves a mount stuck once old versions are deleted.
3. **How often?** Suggestion: one minute for `latest`. 15 minutes plus up to 5 for `--follow`.
4. **How much memory may old versions use?** Suggestion: 512 MiB for all, and at most 16 versions.
5. **Which mode first?** Suggestion: `--versioned`, as in the table above.
6. **May `max-seq` get a parameter for the lowest number of interest?** It changes the HTTP
   interface, and old servers would have to ignore it. Suggestion: yes, as a separate issue, because it
   helps every start.
7. **One message to forget all names.** It is simpler than one message for each name, but needs a
   newer kernel and a version of `fuser` that can send it. Suggestion: not now.

## Left for later

- `--view strict` for `latest`, where an entry fails if the server cannot confirm the version, and a
  command that makes a mount look at once. #132 keeps both open. The look and the acceptance
  above fit both.
- Named channels such as `stable`, from the comment in #450.

## What this page does not show

- No measurement with a network, with S3, or with more than two mounts. The numbers for many mounts
  are calculated.
- No measurement of a mount that switches, because none exists.
- The limits of 512 MiB, 16 versions, 5 minutes and 10 seconds are first values for the pilot.
- The kernel was 6.18.44 only. Older kernels need the same probe before `--follow` is built.
- macOS was not looked at.
