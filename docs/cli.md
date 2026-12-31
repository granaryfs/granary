<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Using the gran command line

Use `gran --help` to list commands, `gran help mount` or `gran mount --help`
for a command's options, and `gran --version` to identify the binary. The
short form of `--help` is `-h`. To pass a file named `--help` or `-h`
as an operand, use `./--help` or `./-h`; for a path inside a volume, as with
`gran cat`, use `/--help` or `/-h`. `gran thresh`, `gran harvest` and
`gran verify` also accept `--` before their operands (`gran verify -- -dir`).
Bare `gran`, or `gran` with only `--quiet`, `--color <value>` or both, prints a short
orientation and exits 2. `gran --log-format json` alone reports that a command
is required.

See [Operating a mount](operating-a-mount.md#manifest-prefetch) for read-only
manifest prefetch and its temporary opt-outs.

`gran mount`, `gran cat`, and `gran publish` accept `--cache-size <size>`.
The default is 10 GiB. A mount by configured name can use its default cache
directory. The other forms require `--cache-dir` when setting the size. See
[Choosing a cache size](operating-a-mount.md#choosing-a-cache-size).

See [Mount by name](operating-a-mount.md#mount-by-name) for default and explicit
mountpoints.

After a manual, owner-only, read-only mount by name at the default mountpoint,
root sees a reminder to add `--allow-other` after unmounting. GranaryFS shows files
as readable for everybody who may use the mount, whatever modes they had when published.

Read-only `gran mount` and `gran cat` request the exact version given with
`--seq`. If the server does not return it, omit `--seq` to request the newest
version. For a configured volume, `gran newest example.com/tools` checks the
newest version without mounting it.

Pass `--quiet` (or `-q`) before the command to hide routine progress from
text logs on stderr. Use `--color auto|always|never` to style help output and to style
text logs sent to stderr. Auto uses color on a terminal unless `NO_COLOR` is
set to a nonempty value or `TERM` is `dumb`. Use `always` to override those
preferences for one run. JSON logs and log files are never colored.
Global options that take values accept both `--name value` and
`--name=value` before the command, as do `gran cat`'s options. Each global
option is given at most once, and a value option does not take another
global option as its value (`--log-file --quiet` is refused; write
`--log-file=--quiet` or `./--quiet`).

In an interactive terminal, `gran explore` opens a read-only palette of the
commands: type to filter, use the arrow keys to select and Tab to complete,
and press Enter or Shift-H for the selected command's help. Shift-I shows or
hides the command's details beside the list on a roomy terminal, or in full
on a compact one. Press `?` for shortcuts and Esc to go back or quit. The
palette runs no other command and writes no file. On `verify`, Enter opens a
folder picker instead: it says whether the selected folder is a store or a
cache. Enter chooses that folder and opens the confirmation, where V runs the
read-only integrity check of `gran verify`. The palette must run in the
foreground, with standard input and standard output on the terminal and `TERM`
set to a type other than `dumb`; otherwise `gran` exits with status 2. Use
`gran explore --list` to print the command catalog, or
`gran explore --list overlay` for the overlay commands.

With `gran` on your `PATH`, load completions for the current shell:

| Shell | Setup |
| --- | --- |
| Bash | `eval "$(gran completion bash)"` |
| Zsh | Initialize completion with `autoload -Uz compinit && compinit`, then run `source <(gran completion zsh)`. |
| Fish | `gran completion fish \| source` |

In Bash, gran completes commands, options and option values, and leaves
file names to Bash's own file name completion, so a file name is
completed and quoted as it is for any other command. Bash 4 and later
offer no file names where gran expects a value such as `--color`; Bash
3.2 cannot turn that fallback off, so an unmatched value there may be
completed to a file name. After `server`, the shell can complete file names
starting with `-` too. For other commands, gran completes words starting with
`-` as options, even where it expects a file name (Bash 3.2 can still fall back
to file names). Complete a file whose name starts with `-` as `./-name`, or
after `--` for `gran thresh`, `harvest` and `verify`. Bash completion ignores a
redirection such as `2>/dev/null` that starts a word.

For automatic loading, save the Zsh script as `_gran` in an `fpath`
directory before running `compinit`, or save the Fish script as
`~/.config/fish/completions/gran.fish`.

## Checking installed versions

`gran version` prints the client version first. If it finds a server beside
the client that it may start, it prints the server version on a second line.
If the probe fails or times out after one second, the second line reads
`granary-server (version unknown)`. A set-ID run prints only the client version.
Use `gran --version` or `gran -V` to show just the client version.

## Running server commands

`gran server` and `gran server --help` list the installed server's commands.
Use `gran help server` for the client summary, `gran server --version` for the
server version, or `gran server serve` to serve in the foreground.

Install the server package alongside the client package to use these commands.
`gran server` passes all arguments after `server` directly to the server.
Client global options before `server` are refused. Shell completion offers
file names after `server`.

See [Installing the server package](operating-the-server.md#install-the-server-package).

## Publisher public keys

Both `--root-key` and `--publisher-key` take one Ed25519 publisher public key
per occurrence, in the form `ed25519:` followed by 64 lowercase hex digits.
They use the same parser, [`parse_signing_key`](../crates/granary-net/src/config.rs).

When you supply `--root-key` to `gran cat` with a bare volume, `gran mount`,
or `gran explore --status`, the command trusts one key for root signatures.
A later occurrence replaces the earlier value. Malformed key syntax is an error
even if another occurrence follows. Each parser assigns to one slot
([`parse_cat`](../crates/granary-cli/src/main.rs),
[`parse_mount`](../crates/granary-cli/src/attach.rs),
[`status::parse`](../crates/granary-cli/src/command/explore/status.rs)).
In Explore, this key applies when you open a published revision from Status.

[`gran card new`](operating-the-server.md#connection-cards-for-readers) writes
its one `--root-key` into a connection card and refuses a second occurrence,
because a card holds only one key.

For `gran publish` on the authority route, `gran recover`, and
`gran overlay reconcile`, repeat `--publisher-key` to add keys to the trusted
set. Each occurrence goes through
[`PublishConfiguration::option`](../crates/granary-cli/src/publish_config.rs)
and [`PublisherTrust::push`](../crates/granary-client/src/publication_config.rs).
[`TrustedKeys::new`](../crates/granary-store/src/crypto/root_check.rs)
counts a repeated copy of the same key once.

For default and required keys, see
[using publisher keys during rotation](client-publication-configuration.md#using-publisher-keys-during-rotation).

## Opening a large published revision in Explore

Before Explore lists a folder of a published revision, it fetches and checks
the revision's binmap, its sheaf and its whole tree structure, under the
256 MiB metadata budget that `gran cat` and `gran mount` also use. The budget
charges the binmap index, bin table and shards and the sheaf at their fetched
sizes, 128 bytes for each binmap entry, and each decoded manifest structure node
plus 512 bytes. The check runs before each demand read, adding that read's
largest possible size. Structure nodes read ahead into the reader's separately
bounded pool are checked the same way when they are promoted into the tree, not
when they are fetched. A revision that would cross the budget does not open:
Explore shows `resolving would retain N bytes of metadata, over the 268435456
byte budget` and does not try another sequence.

`gran publish` makes the same check for a version it prepares, before it uploads
anything for it. It refuses a version whose metadata would cross the budget with
`the check of this version reached N bytes of metadata`, and the head does not
move. N is where the check stopped, so the whole version can need more.
The check can also refuse a version that a reader could still open, when it is
less than one structure node below the budget, plus 32 bytes for each bin to
upload that the volume's bin table already lists. It does not cover commits from a
writable mount or versions that `gran recover` publishes. Through an authority,
it does not cover a version that `gran publish` prepares again, when it resumes
an earlier publication or after a new log epoch.

The charge grows with the number of files, folders, grains and bins and with
the length of names, symlink targets and other variable-length metadata. File
contents are not charged, but file sizes and history move the charge
indirectly. A larger file produces more grains, each at most 2 MiB with the
current publisher, and more
content fills more bins, each of which adds a digest to the bin table. Every
binmap entry in every shard is charged, including entries the publisher
carries forward from earlier revisions, so deleting files does not necessarily
lower the charge.

The table records where the budget refused two generated trees when a reader
opened them, before `gran publish` made its own check. These are
measurements of those trees, not a guaranteed limit; a tree with longer names
or a different shape may be refused at another size. Each top-level folder name is
37 to 40 bytes, every other folder name 2 bytes and every file name 5 bytes.
Every file in these trees is one grain, so the binmap entries are the files
plus the structure nodes, about one node per folder. Each tree was the first
revision of its volume, so no entries were carried forward.

| Tree | Opened | Refused |
| --- | --- | --- |
| 10 folders of 10 files in each top-level folder | 832,000 files (923,554 entries) | 840,000 files (932,434 entries) |
| 3 levels of 10 folders in each top-level folder, 1 file in each bottom folder | 246,000 files (519,307 entries) | 252,000 files (531,973 entries) |

They were measured on December 17, 2026 at commit `930bfd7f`, in a cloud
container with 4 vCPUs (Intel Xeon, 2.10 GHz), 15.7 GiB of memory and Linux
6.18 on x86_64, not on a lab host. A repeat on December 23, 2026 at commit
`19bc34c9`, in the same kind of container, gave the same results and entry
counts. The ignored `metadata_scale_sweep` test publishes each tree into an
in-process store and opens it with the reader Explore uses, so no network or
terminal is involved. It now stops at the publication of a refused tree, so it
no longer reports that tree's entries. The budget counts bytes, so the machine
should change only how long a run takes. To repeat the first row:

```sh
env -u GRANARY_SCALE_SOURCE \
  GRANARY_SCALE_ROWS='n832k,8320,1,10,10,600,0,0;n840k,8400,1,10,10,600,0,0' \
  GRANARY_SCALE_DELAY_MS=0 GRANARY_SCALE_TOUCH=0 GRANARY_SCALE_SPLIT=0 \
  cargo test --release --locked -p granary-client --test metadata_scale -- \
  --ignored --nocapture --exact metadata_scale_sweep
```

For the second row, use
`GRANARY_SCALE_ROWS='d246k,246,3,10,1,600,0,0;d252k,252,3,10,1,600,0,0'`.
The command unsets `GRANARY_SCALE_SOURCE` because, when it is set, the sweep
publishes that directory instead and ignores `GRANARY_SCALE_ROWS`.
Each row prints a `SCALE-ROW` line: an opened tree has an `open` object and a
refused one a `publish_refused` object with the error. Each row of the first
tree took 11 to 13 minutes in the first run.

## Showing the newest version of a volume

`gran newest` prints the newest version of a volume and its root ID, without a mount.
It creates and changes no file or folder, with two exceptions. If you send the logs to
a file, that file is written, and older log files can be renamed or overwritten: with
`--log-file`, `GRANARY_LOG_FILE` or a
[logging configuration](operating-client-observability.md). And the system may update
access times.

```sh
gran newest example.com/tools
gran newest tools --endpoint "$ENDPOINT" --pin "$TLS_PIN" --publisher-key "$PUBLISHER_KEY"
```

```text
example.com/tools: newest version 41
  root: blake3:<64 lowercase hex digits>
```

The first form takes the server, its TLS pins and the publisher key from the card
of a [configured volume](operating-a-mount.md), as `gran mount` does. The second
form takes them from the options. Repeat `--pin` and `--publisher-key` for several
values. As in `gran publish`, `GRANARY_TLS_PINS` replaces a missing `--pin`. A
volume with an organization refuses these options.

The ID after `root:` is the value for `--expect-root` of `gran publish` and `gran cat`.
A build job should not ask for it just before it publishes; see
[Publishing to a volume that has a version](client-publication-configuration.md#publishing-to-a-volume-that-has-a-version).

With `--json`, the answer is one line on stdout, also for an error and wherever the
option stands after `newest`. Nothing else goes there. Warnings about cards go to stderr. `gran` sets
up its logs before the command starts. If that fails, the message goes only to stderr and
there is no JSON: for a wrong global option, a wrong `GRANARY_LOG_FORMAT`, a wrong logging
configuration, or a log file that cannot be opened.

```json
{"schema_version":1,"volume":"example.com/tools","newest":{"seq":41,"id":"blake3:…"},"name_confirmed":true}
{"schema_version":1,"volume":"example.com/tools","newest":null,"name_confirmed":false}
{"schema_version":1,"volume":"example.com/tools","error":{"kind":"older-version","message":"…","offered_seq":38,"saved_minimum":41}}
```

`newest` is `null` for an empty volume. `name_confirmed` is always there beside it. It is
`false` only if `newest` is `null` and the server has no authority, because such a server
cannot tell a wrong name from an empty volume. An error has neither field. `volume` is
the name as you gave it, or `null` if the arguments were wrong.

| Exit | `error.kind` | Meaning |
| --- | --- | --- |
| 0 | none | the newest version, or an empty volume |
| 1 | `settings` | the card is missing or refused, the writer settings file is refused, or the saved minimum cannot be read |
| 1 | `unreachable` | no connection, or no answer within 45 seconds, with the read of the local files |
| 1 | `unknown-volume` | the authority does not serve this volume |
| 1 | `untrusted` | the newest version has no valid signature of a trusted key |
| 1 | `older-version` | the server offers a version below the saved minimum |
| 1 | `server` | the answer breaks its format, or the server contradicts itself, such as with a listed version that is missing |
| 2 | `usage` | wrong arguments |

Without `--json`, each refusal ends with the next step, which nearly always has a command
to run. If the cache belongs to another server address, pin set, publisher key or version
of `gran`, the message says what to compare, and how to mount the volume with a new cache.
If a terminal cannot show one of your inputs, a sentence names that input instead of the
command.

The answer has limits:

- The server names the version. The signature shows that the publisher made it, not that
  there is no newer one.
- For a configured volume, the command refuses a version below the saved minimum in the
  default cache folder of `gran mount`. `offered_seq` is then the offered version, or
  `null` for an empty volume. A mount of another user, or with another `--cache-dir`, is
  not compared. A cache that is missing has no minimum, and a damaged record counts as
  none, as for `gran mount`. The form with options compares nothing.
- With `name_confirmed: false`, `newest: null` does not prove that the volume exists. The
  text says to check the name.

### The saved minimum

The saved minimum is the lowest version that `gran mount` still accepts in its default
cache when it takes the newest version. With `--seq`, a mount can still use an older one.
`--saved-minimum` prints the number. The command then asks no server and takes no lock, so
it also works while the volume is mounted.

```sh
gran newest example.com/tools --saved-minimum
```

```text
example.com/tools: saved minimum 41
```

```json
{"schema_version":1,"volume":"example.com/tools","saved_minimum":41}
```

The cache can hold two records, and the number is the higher one. Without a cache or a
record, the text is `no saved minimum`, the number is `null`, and the exit code is 0. If
either record is damaged or cannot be read, or if the cache lost the directory of its
records, the command ends with exit code 1 and `settings`, and the message names the path.
`gran mount` and the ordinary `gran newest` take a damaged or lost record as missing. The
option needs a volume with a card. Read the number before you install a card with another
address, pin set or key, because the cache belongs to the old one.

For root, both forms of `gran newest` read the cache of a mount by hand and the cache of a
mount at boot. The rules for the directories differ, as
[Making the directories for a mount at boot](#making-the-directories-for-a-mount-at-boot)
says. `gran newest` accepts what either mount accepts, and asks the rules of a mount at
boot only on Linux. One difference stays: an entry for
root in the access list of a cache directory can look like access for the group in the
mode. `gran mount` without `--systemd-instance` then refuses the directory.

## Making the directories for a mount at boot

`gran mount --systemd-instance` mounts a volume with a mountpoint and a cache that
`gran prepare-mount` made. Both commands read and check the volume's card and its
writer settings file if present. Both need root. A service calls them in this
order, with its escaped instance name:

```sh
gran prepare-mount --systemd-instance -- example.com-tools
gran mount --systemd-instance --allow-other --wait-for-server -- example.com-tools
```

Without `--systemd-instance`, `gran prepare-mount` takes the ordinary name, such as
`example.com/tools`. It contacts no server.

| Directory | New directory | An existing one is refused if |
| --- | --- | --- |
| `/gran` | never made here | others can write to it, or not every user can go through it |
| `/gran/<organization>` | `0755` | the same |
| `/gran/<organization>/<volume>` | `0500` | others have any access, or it is not empty |
| `/var/cache/granary` | never made here | others can write to it |
| `/var/cache/granary/<organization>` | `0755` | the same |
| `/var/cache/granary/<organization>/<volume>` | `0700` | others have any access, or its mode lets the group write |

Each one must be a real directory of root. Its access list counts as well as its mode.
With an access list, the group digit of the mode is the mask of the list. An entry for
root itself can set a write bit there, and `gran mount` opens no cache with such a mode.
The directories above the two bases, such as `/var/cache`, must also belong to root, and
others must not be able to write to them. A link that root made there works, for example
to another disk, if this is true for every directory that it leads through.

A directory that exists is never changed. All directories are checked before the first one
is made, and if one is refused then, nothing is made. If an error comes later, the
directories that are already finished stay, and one with the name `.<name>.new` can be left.
The next call goes on from there.

`gran mount --systemd-instance` makes the same checks and creates none of these
directories, also not the cache. After they accept the card and the settings file, both
commands end with "already a mount point" if something is mounted at the mountpoint, also
if that mount no longer answers.

The mount looks a last time directly before it attaches the volume. Between that look and
the attachment there is a short moment that Linux gives no way to close. A mount that
another program of root makes there in this moment ends up below the volume.

## Showing the mounts of this machine

`gran status` shows what the GranaryFS mounts in the mount table are doing.
[Seeing what the mounts are doing](operating-a-mount.md#seeing-what-the-mounts-are-doing)
explains the states and what to do.

```sh
gran status [<mountpoint> | <organization>/<volume>] [--json]
```

An argument that starts with `/` or `.` is a mountpoint. The command only compares it with
the text of the mount table: links are not followed, and `..` is refused. Any other
argument must be a name with an organization. It selects every mount with this name.

The command asks the mount processes of the same user over local sockets, up to 256 at
once. Each such group has 2 seconds, for finding the sockets and for the answers together.
A slow look at the files leaves less time for the answers, and it is not cut short. The
time to read the mount table and the saved records comes on top. It opens no network
connection, does not touch any mountpoint, and changes nothing. It also writes no log: it
ignores `GRANARY_LOG_FILE` and the other logging settings, and refuses options like
`--log-file` and `--log-config` without opening the file.

With `--json`, the answer is one line on stdout, also for an error, as for
[`gran newest`](#showing-the-newest-version-of-a-volume):

```json
{"schema_version":1,"mounts":[{"path":"/mnt/tools","path_hex":null,"volume":"example.com/tools","name_confirmed":true,"owner":0,"state":"working","reason":null,"problem":false,"next_command":null,"mode":"read-only","version":41,"started":"2026-12-28T11:00:00Z","server":"https://granary.example.com:8443","cache_path":"/var/cache/granary/example.com/tools","cache_limit_bytes":10737418240,"cache_used_bytes":48128,"store_path":null,"server_unreachable_since":null,"last_failed_read":null,"commits_stalled_since":null,"commits_stopped":null,"unpublished_files":null,"unpublished_bytes":null,"unpublished_changes":null,"publication_unsettled":null,"last_failed_commit":null}],"error":null}
{"schema_version":1,"mounts":[],"error":{"kind":"no-such-mount","message":"…"}}
```

Every mount has every field. A value that is not known is `null`. Without an answer from
the mount process, that is everything from `mode` on.

| Field | Value |
| --- | --- |
| `path` | the mountpoint. Bytes that are not UTF-8 appear as `\xNN` |
| `path_hex` | all bytes of the path in hexadecimal, only if it is not UTF-8 |
| `volume` | the name that the process gave, otherwise the one in the mount table |
| `name_confirmed` | `true` if the process gave the name in `volume` and the mount table gives the same one or none. `false` if only the mount table gives a name, where anyone who can mount can write one, or if it gives another name than the process. `volume` is then the name of the process |
| `owner` | the user ID of the mount process |
| `state` | `working`, `not-answering`, `process-gone` or `unknown` |
| `reason` | `null` for `working`, `no-answer` or `process-ended` for the next two. For `unknown`: `other-user`, `starting`, `closing`, `no-record`, `other-record-form`, `not-recorded`, `changed`, `covered` or `runtime-folder` |
| `problem` | whether this mount makes the exit code 1. A working process can also report failed reads, server trouble or a publication problem |
| `next_command` | the command to run next |
| `mode` | `read-only` or `writable` |
| `version` | the version that the mount serves now |
| `server` | the address without a user name, a password or a query. `null` if it cannot be shown safely, as with an `@` behind the host |
| `cache_used_bytes` | the size of the cached objects. `null` if this mount does not write the cache |
| `server_unreachable_since` | since when a writable mount has not reached the server |
| `last_failed_read` | an object with `at` and `reason`: `unreachable`, `busy`, `wrong-pin`, `denied`, `missing`, `damaged` or `server`. The first two do not replace one of the others |
| `commits_stalled_since` | when repeated refusals moved the commit loop onto its slow retry schedule. Cleared on landing or when shutdown closes the mount to mutations |
| `commits_stopped` | why the commit loop ended early, one of `ownership-refused`, `store-failed` or `view-closed`. Cleared when normal shutdown closes the mount to mutations |
| `unpublished_files` | named files with pending content or length edits, including newly created empty files |
| `unpublished_bytes` | the sum of their current logical sizes in bytes. A large file with one changed byte counts in full. Writing the same bytes also counts because the mount does not compare the content |
| `unpublished_changes` | whether the journal retains edits against the served version, including edits to names or permissions |
| `publication_unsettled` | whether publication evidence leaves the outcome uncertain. It can become true when the mount durably records a send attempt, before sending the request |
| `last_failed_commit` | an object with `at` and the Linux error number `code` that mount sync assigns to the error. Cleared on landing or when shutdown closes the mount to mutations |

The publication fields are `null` for read-only mounts and when the process does not
report them. A mount can report a commit problem while the amount of unpublished
work is unknown. Then `unpublished_files`, `unpublished_bytes` and
`unpublished_changes` are `null`. Zero unpublished files can coexist with retained
edits or an unsettled publication. Check both `unpublished_changes` and
`publication_unsettled`.

Times are in UTC. Accept fields and reasons that you do not know, because later versions
add some.

| Exit | Case |
| --- | --- |
| 0 | no problem, also if a mount is unknown or there is none |
| 1 | a mount does not answer, or its process has ended |
| 1 | a read failed. If the server gave no usable answer or was too busy, only for five minutes |
| 1 | a writable mount cannot reach the server |
| 1 | stalled or stopped commits, a failed commit since the last landing, or an unsettled publication |
| 1 | `no-such-mount`: nothing is mounted at the given path or with the given name |
| 1 | `mount-table`: the mount table cannot be read. `credentials`: `gran` runs with set-ID |
| 2 | `usage`: wrong arguments |

## Checking which publication supplied a file

`gran cat` writes file bytes to stdout. After checking the publication it
sends one read receipt to stderr, even for an empty file. When stderr accepts the
receipt within 500 ms, the receipt precedes the first file byte. If stderr
is closed or stalls, the read continues. At the 500 ms limit, `gran cat`
withdraws a receipt still in the queue. A write already in progress can
finish later, so the receipt can appear after file bytes if stderr and
stdout share a destination. The read receipt has the same fields as the
one `gran mount` prints at startup.

```text
gran cat: pinned volume=<volume> seq=<sequence> root=blake3:<64 lowercase hex digits> manifest-root=blake3:<64 lowercase hex digits>
```

`root` identifies the exact stored root object, including its signatures.
`manifest-root` identifies the tree. Two publications can share a sequence
and a tree but have different root IDs. To read from a particular publication,
copy the `root` value (without the `root=` label) from a trusted read receipt
and pass it with `--expect-root`.
For example, if `$root` holds that value and the receipt says `seq=7`, run

```sh
gran cat example@demo hello --seq 7 --expect-root "$root"
```

The check applies to saved profiles and explicit connections, with or without
`--cache-dir`. Without `--seq`, it checks the selected head, including the
cached head if a keyed read falls back when the transport is down. The
degraded-read warning still applies. Profile reads require a live connection.

A profile supplies the publisher key. On an explicit connection without
`--root-key`, the warning remains and the receipt identifies the bytes only.
The signature is unchecked. Neither the receipt nor a match proves freshness.

Use `--expect-root` to guarantee that only the requested root can supply
file bytes, even when stderr is unavailable. A mismatch exits 1, reports the
expected and actual IDs on stderr when possible, and writes zero bytes to
stdout. A malformed ID exits 2.
Check the exit status even after a receipt. A later grain or output failure
can leave a partial file.
