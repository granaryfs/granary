<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Plan for choosing the version of many machines from one place

One person moves all machines to a version, from one place. Nobody logs in on a machine for it, and
an ordinary user of a machine cannot change it. Nothing on this page exists today.

It builds on `--versioned` from the [plan for moving mounts](moving-mounts-plan.md), which shows
each version as a folder `versions/N` and the current one as a link.

| Part | Content |
|---|---|
| [The parts](#the-parts) | What is on a machine and what the server does |
| [The signed records](#the-signed-records) | Content, rules, and who must sign |
| [The commands](#the-commands) | Start, watch, pause, go back, withdraw |
| [Going back after a failure](#going-back-after-a-failure) | The health check and the states of a machine |
| [Reports](#reports) | Which machine uses which version, from the server |
| [Attacks](#attacks) | What each stolen key or hostile part can do |
| [What cannot change later](#what-cannot-change-later) | To settle before the first record is signed |
| [Order](#order-of-the-pull-requests) | Pull requests, issues and conditions |

## The parts

- **The control file** of a volume is on each machine, beside the card. Both belong to root and
  come from an image or configuration management. The control file holds:
  - a serial number. A control file with a higher one wins over everything that the machine has
    saved
  - the **channel keys** and the **volume keys**, and how many of each must sign
  - the revision and hash of the volume record and of the channel record to start from
    (the approval in that channel record is the oldest one that the machine accepts)
  - the channel and the group of the machine, and whether the group is an **early** one
  - further versions that this machine may open, each with its root
  - whether the machine sends [reports](#reports)

  `gran channel file example.com/tools stable --group first --early > tools.control` writes it, so
  nobody copies keys by hand.
- **The instruction** is a signed channel record. The mount shows a link with the name of the
  channel, such as `stable`, in place of `latest`. The version that a channel chose is often not
  the newest one.
- **The server** stores the records and gives them out. It cannot make a valid one.
- **DNS** may help to find a server. It never decides a version, a key or a policy. A wrong answer
  can cause an outage and nothing else, because the server must have the right TLS pin and the
  record the right signature. The first version needs no DNS discovery: the card has a host name.

## The signed records

There are three signed things. All belong to one volume.

| | Content | Signed by |
|---|---|---|
| **Approval** | Channel, approval revision, parent, **version for everyone** with its root, **fallback** with its root or "none" | 2 channel keys |
| **Channel record** | Channel, revision, parent, the volume record it was signed under, the newest approval as a whole, what everyone uses (the version, the fallback, or paused), the version of the early groups with its root or "none", the early groups that have it, whether these are paused | 1 channel key, or 2 to repair a conflict |
| **Volume record** | Revision, parent, lowest version, up to 256 withdrawn versions with root and reason, names of the early groups, both lists of keys and how many must sign | 1 or 2 volume keys, see below |

Each also has a format version, the volume, the signers, the time and a reason. A parent and the
volume record are named by revision **and** hash. A revision is always the one of its parent plus
one.

### Who must sign

There are two sets of keys. The channel keys decide which version is used. The volume keys decide
what is forbidden and who may sign. The same people can hold both. Each set should have three keys,
of which two must sign. A signature counts once and only for its own set. The machine counts them,
so a server cannot leave one out.

| Step | Signatures | Why |
|---|---|---|
| Release to early groups, a version above the one for everyone | 1 channel key | Only machines whose own control file says "early" take it |
| Take a version away from the early groups | 1 channel key | They go to the version for everyone |
| Release to everyone, or any version below the one for everyone | 2 channel keys | A new approval |
| Pause early groups or everyone | 1 channel key | It stops things and changes nothing |
| Lift a pause of early groups | 1 channel key | As many as the release needed |
| Lift a pause of everyone | 2 channel keys | A new approval, also for the same version |
| Everyone goes back to the fallback | 1 channel key | Two people named it in the approval |
| Everyone uses the version again after going back | 2 channel keys | A new approval |
| Name another fallback | 2 channel keys | A new approval |
| Withdraw a version | 1 volume key | It must be quick |
| Withdraw another one when 256 are in use | 2 volume keys | The lowest version must be raised to make room |
| Raise or lower the lowest version, lift a withdrawal | 2 volume keys | |
| Change the early groups, a list of keys or how many must sign | 2 volume keys | |

### Rules of the machine

- **Early groups.** A machine takes a version with one signature only if its control file says that
  it is in an early group, and only if that version is above the one for everyone. Every other
  machine takes only a version from an approval. So one key cannot make "the first group" mean
  everybody.
- **Going back.** An early machine goes back to the version for everyone. Everyone goes back to the
  fallback of the newest approval. A channel record cannot name a third version.
- **No way around a pause.** After a pause of everyone or a step back, a record with the same
  approval can only leave things as they are. To go on, it needs a newer approval.
- **Old approvals.** A record is refused if its approval is older than the one in its parent. Two
  approvals with the same revision are a conflict, as for records.
- **No record is skipped.** The machine reads every volume record and every channel record since
  its own, and checks each against the one before: the parent, the revision, and for volume records
  the keys of the one before. Then it applies only the newest. So a machine that was off for a
  year, and during two changes of keys, can follow. All records stay stored.
- **Order.** The machine first applies the volume records up to the one that the channel record
  names, by revision and hash. So it cannot miss a withdrawal that the signer knew. If it has
  another record with that revision, it reports a conflict and does not apply the channel record.
- **Two records with the same revision.** The machine keeps the first one, reports a conflict and
  refuses what follows from the other. Two signatures of the same set repair this. Such a record is
  accepted with any parent, if its revision or its approval is newer than what the machine has.
- **No record can change a publisher key.** The keys in a volume record are only those of this page.
- **`versions/N`** opens only a version that an accepted record or approval named for this group,
  with the same root, and that is not withdrawn. So a version that only a publisher signed cannot
  be opened at all. The machine saves that set, up to 1,024 versions. When it is full, the oldest
  one that nothing uses leaves it. Versions in the control file never leave it. So a service that
  must stay on version 41 for a year has it there.
- **The saved version minimum of a mount** is not used with a channel, or a machine could never go
  back. The lowest version and the withdrawals take its place.
- **A first start** begins with the records in the control file and reads on from there. So a new
  machine sees a pause too. It then shows the version for everyone.
- **During an outage** the machine keeps its last verified version, and reports `stale` with the
  time of the last answer.
- **Looks.** The machine asks for the next volume record and the next channel record, when somebody
  enters the link and by a timer of 15 to 20 minutes. Without the timer, an idle machine would never
  follow. For 100,000 machines that is 190 requests each second.
- **What it shows.** `gran status` names the state of the channel: `following`, `paused`,
  `conflict`, `withdrawn` or `control-file-needed`.

### What the server can still hide

A server can keep back a new record: a pause, a withdrawal, a step back. The machine sees nothing
wrong. Only the lease of [#541](https://github.com/granaryfs/granary/issues/541) can show it, and
only if it names the newest revision of both records.

**#541 has to decide who signs the lease.** If the server that gives out the records also signs it,
a hostile server can sign the old revisions again and hide everything for ever. So the key must be
with another service, or the lease needs a second witness. It also has to decide how long a lease
lives, because that is the longest time for which a withdrawal can be hidden.

No record has an end date of its own. That would force people to sign again with the channel keys
every few days. [The Update Framework](https://theupdateframework.github.io/specification/latest/)
separates a frequently signed timestamp from the other roles for the same reason.

### Rights and roles

Publishing, moving a channel and deciding for the volume are three rights with three sets of keys.
The new format has roles for grants in `Role` (`granary-core/src/root/grant.rs`). None of them
fits:

- `PauseLift` is about grants that are paused, not about a paused channel. It can also carry the
  right to set the head.
- `Purge` is declared, and its effect is not described yet. Withdrawing is not purging: a withdrawn
  version stays stored.
- `CoApprover` could be the second signature of an approval, if its description allows that.

So two new roles are needed there, for the channel keys and for the volume keys, and not a second
system of rights.

**A lost or stolen key.** Two volume keys sign a volume record with new lists. That also replaces a
channel key, and one of the volume keys themselves. If two volume keys are lost, configuration
management installs a new control file with a higher serial number. Nothing else can repair it, and
nothing should.

## The commands

```sh
gran channel move example.com/tools stable 42 --to first --reason "compiler 14.2"
gran channel watch example.com/tools stable
gran channel move example.com/tools stable 42 --to everyone        # asks for the second signature

gran channel pause example.com/tools stable --reason "errors in group first"
gran channel back example.com/tools stable --reason "crash in ld"  # the early groups, or else everyone
gran channel withdraw example.com/tools 42 --reason "CVE-2027-0001"
gran channel list example.com/tools stable --behind
gran channel history example.com/tools stable
```

```text
$ gran channel move example.com/tools stable 42 --to first --reason "compiler 14.2"
example.com/tools stable: 41 -> 42 for the early group first
  everyone stays on 41, and the early group comes back to it if you go back
  signed as revision 18 by release-team. Machines follow within 20 minutes.
```

- **The command finds** the root, the next revision and the parent itself. Nobody copies a hash.
  For a new approval, the fallback is the version that everyone is shown now, which is the good one
  after a step back. For the same version, the old fallback stays. `--fallback N` and
  `--no-fallback` say otherwise.
- **`gran channel back`** takes the version away from the early groups, if they have one. Otherwise
  everyone goes to the fallback. It says which before it signs.
- **A second signature:** the command prints one line that the other person runs. That person sees
  the same summary in words before signing.
- **After a pause**, `gran channel move` with the same version goes on. Each step is a new
  revision, so the history also shows who paused and who went on.
- **A person releases each group** and looks at the
  [metrics](moving-mounts-plan.md#which-machine-uses-which-version) in between. A server that opens
  the next group by itself is not part of this plan's first version. What a hostile server could do
  with it has to be judged together with the reports.
- **`gran channel withdraw`** warns if the version is the one for everyone, the one of an early
  group or the fallback, and names the command that should come first.

**A withdrawn version** cannot be opened any more, in no channel and not as `versions/N`. A program
that has it open keeps it, because a mount cannot take back mapped pages. A machine that shows it
keeps it until the channel moves, and reports it as withdrawn. After a restart it is not shown
again: an early machine takes the version for everyone, and every other one the fallback. If that
is withdrawn too or missing, it does not mount and says why.

## Going back after a failure

**The version cannot be opened or verified.** The machine stays on its version and reports the
reason.

**The version is valid, but its software does not work.** GranaryFS cannot see that. An optional
health check can.

1. **The check is a program on the machine**, for example `/etc/granary/checks/example.com/tools`.
   It belongs to root and runs as an unprivileged user. No record and no server can name or change
   it. Otherwise a channel key could run code everywhere.
2. **It runs beside the mount.** A thread that serves no request of the kernel starts it, because
   the check itself reads from the mount. At its time limit, the whole process group is ended. A
   newer record or a withdrawal cancels it.
3. **Before the switch**, it gets the folder `versions/42`. This finds missing files, programs that
   do not start and wrong libraries. If it fails, the link does not move.
4. **After the switch**, it runs once a minute for 10 minutes. This finds paths that are built in,
   settings, and services that must restart. Problems that come later are for people.
5. **Only the exit code of the check is a failure**, and only if the mount gave no I/O error while
   the check ran. The check reads from the mount, so an outage can make it fail. After the switch,
   two failures in a row are needed. An I/O error, a timeout, a missing check program or
   `too-many-in-use` is **not decided**, and is tried again at the next look. Otherwise an outage
   of the server during a rollout would mark the version as failed on every machine.
6. **After a failure** behind the switch, an early machine goes back to the version for everyone,
   and every other one to the fallback, if that is not withdrawn. It needs no key for this, and it
   cannot choose another version.
7. **It saves the revision that failed**, and tries again only for a newer one or after
   `gran channel retry example.com/tools` by root.
8. **Without a usable fallback** it stays where it is and reports that.

**The way back must be open.** Before the switch, the machine opens the root of the version that it
would go back to and the head of its list, checks them and keeps them in the cache. If the new
version breaks the network, a restart must still be able to show that version. So the health check
also brings a start without the server, from the saved roots and the cache. Parts that the cache
never had are missing then, and reading them gives an I/O error. Today every start asks the server,
also with `--seq` and a full cache.

**What going back does not do.** Programs that run from 42 keep it until they are restarted. Only
the files of the volume change. Data that the new software wrote elsewhere, such as a converted
database, stays as it is.

### States of a machine

In this table, 41 is the version for everyone, and 42 is new.

| State | Shown | After a restart or a power loss |
|---|---|---|
| First start, no version yet | Nothing. The mount appears when a version is ready | Starts again. If the check of the version for everyone fails, the fallback is next, and without one the mount ends with the reason |
| Settled | 41 | Opens 41, then looks |
| Paused, or a conflict | What was shown before | The same |
| Record accepted, 42 is opened | 41 | Opens 41 and starts again |
| First check | 41 | Opens 41 and checks again. After three unclean ends in this state, the revision counts as failed |
| First check not decided | 41 | Opens 41 and tries again at the next look |
| First check failed | 41 | Opens 41. The failed revision is saved |
| Switched, watching | 42 | Opens 42 and goes on with the checks that are left. After three unclean ends, the revision counts as failed |
| Watching, not decided | 42 | Opens 42 and goes on. After a day without a decision, it counts as settled, and the report says so |
| Failed after the switch | An early machine: 41. Every other one: the fallback | Opens the same |
| Failed after the switch, no way back | 42 | Opens 42 and reports the failure |

Only starts after an **unclean** end count, such as a power loss or a crash. A machine that is
restarted often for other reasons keeps the checks that passed, so it can finish the 10 minutes.

**The state file** holds the serial number of the control file, the revision and hash of the
channel record and of the volume record, the newest approval, what everyone uses and both pauses,
the version that is shown with its root, the way back with its root, and the set of versions that
this machine may open. The health check adds the candidate, the state, the checks that passed, the
number of unclean ends and the failed revision. The file is replaced in one step, before the link
moves.

### For the whole organization

Going back everywhere is one command and one signature. Nothing does it automatically in this plan.
Later, a pause could be automatic when too many machines fail or too few report. A missing report
is never a success.

**Compared with others.**

- [Greenboot](https://docs.redhat.com/en/documentation/red_hat_build_of_microshift/4.19/html/getting_ready_to_install_microshift/microshift-greenboot)
  restarts a machine whose required checks fail, three times by default, and then goes back to
  the deployment before, if there is one. The plan takes the local checks and the number of
  starts from it. It goes back to the signed fallback, and not to "the one before".
- [Argo Rollouts](https://argo-rollouts.readthedocs.io/en/stable/features/analysis/) goes back when
  an analysis fails, and pauses when it is inconclusive. The plan does the same on one machine:
  back after a failure, and waiting when nothing is decided.

## Reports

The first answer to "which machine uses which version" is the [monitoring that
exists](moving-mounts-plan.md#which-machine-uses-which-version). Reports to the GranaryFS server
come later.

- **Wanted and reported state.** The channel record is the wanted state. What a machine says it
  uses is the reported state. The server compares them. [Azure device
  twins](https://learn.microsoft.com/en-us/azure/iot-hub/iot-hub-devguide-device-twins) do the
  same: only the device writes the reported part, versions only go up, and a device that comes back
  reads the whole wanted state instead of missed messages. The plan follows that. One thing is
  different: there, whoever has the service permission can write the wanted part. Here it needs a
  signature that the machine checks.
- [OpAMP](https://opentelemetry.io/docs/specs/opamp/) (status: beta) manages agents. The plan takes
  the counter in each report from it, and not the protocol. OpAMP can also send settings and
  packages to an agent, which is the power that this server must not have. It leaves out unchanged
  parts and must ask again after a gap. And its default of 30 seconds between polls would be 3,333
  requests each second for 100,000 machines.
- **The client.** The mount process sends the report, without another agent: after a switch, a
  failed check or a return to the fallback, and otherwise every hour with a random spread. It is
  the complete state with a counter, so a lost or repeated report does no harm. The counter is in
  the state file, so it goes on after a restart. A report never delays reading or switching. `sudo
  gran status` shows the last one.
- **Off by default.** A machine name can lead to a person. So reports are off until the control
  file turns them on. The organization decides, because the rules for employees differ between
  countries.
- **Content.** Machine, volume, channel, group, both revisions, the versions in use, the state of
  the channel, the state from the table above, the last switch with its result and duration, and
  the version of `gran`. No user names, no file names, no paths inside a volume.
- **The server** has one small API with a version number, for reports and for questions. The
  command line and a page use the same one. It keeps the last state of each machine with about 500
  bytes and its last 20 changes with about 200 bytes each, and forgets a machine after 90 days
  without a report. That is about 0.5 GB for 100,000 machines. The data is separate from the
  volumes and from the log of the authority. Losing it does not touch reading or publishing. The
  API cannot move a channel.
- **Several servers.** One server has the role `reports`. The card can name its address. The
  others, also read-only ones, answer that they take no reports, and the client then asks them once
  a day. Two places for reports would need a merge, which the first version does not have.
- **Load.** 100,000 machines send 28 reports each second, and 95 more while a release reaches all
  of them.
- **Identity.** A machine that only reads has none today. Two ways:

  | | A client certificate for each machine | A short-lived credential from an enrollment service |
  |---|---|---|
  | Exists | The server checks certificates and an enrollment set today, for writers | No |
  | Work | The organization issues a certificate for each machine, often from a CA that it has | A new service that must always run |
  | Loss | Retire the machine in the enrollment set. Its name keeps a place there | The credential ends by itself |

  Suggestion: certificates first, with a new right that allows only reports for the own name. The
  enrollment set of today cannot do it: it holds at most 16,384 names, also counting retired ones,
  and every name in it may write. Both need the new format of
  [#231](https://github.com/granaryfs/granary/issues/231). A report without a certificate is
  refused and never counted as a known machine. Reading the overview is another right.

**What an administrator sees**

```text
$ gran channel watch example.com/tools stable
revision 18   42 for the early group first, 41 for everyone   started 14:02 by release-team: compiler 14.2
  group first      120 machines   112 on 42   3 went back   5 unknown (no report since 13:00)
  group everyone   9,880          9,871 on 41               9 unknown
  failed: 3 of 115 reports, 2.6%
  time from the release to the switch: half of them in 9 minutes, the last one after 21
```

`gran channel list` prints one machine on each line, with `--behind`, `--failed`, `--went-back`,
`--withdrawn` or `--unknown`. `gran channel history` prints who changed the channel, when, from
which version to which, and why. That comes from the signed records, so it is proof. Reports are
not.

## Attacks

| Attack | Result |
|---|---|
| Forged DNS | An outage at most. The TLS pin does not match, and no record is accepted |
| Hostile server or cache | It can hide or delay records, versions and reports, until #541. A new machine can be kept on the records in its control file. It can answer reads with errors, which is an outage and not a failed check. It cannot make a version or a record |
| Old record or approval repeated | Refused, because each one must follow from the one before |
| Stolen publisher key | New versions can be signed. Machines with a channel cannot open them, also not as `versions/N`, because no record names them. Mounts with `latest` show them |
| One stolen channel key | Early groups can be moved to any version above the one for everyone, if a publisher signed it. Everyone can be paused or sent to the fallback that two people named. Nothing else. To undo it takes two signatures |
| **A publisher key and one channel key** | **New code on the early groups.** On no other machine with a channel |
| One stolen volume key | Up to 256 versions can be withdrawn, which is an outage. Lifting it needs two signatures |
| Two stolen channel keys | Any version of the publisher that is not withdrawn, for all machines of the channel. Still no new code. Two volume keys replace the stolen ones |
| Two stolen volume keys | The thief can lift withdrawals and put own keys into both lists, and then does what two channel keys can do. The owner is locked out until new control files are installed. Still no new code |
| A publisher key and two keys of one set | The thief controls the volume. Repair: new cards and control files on every machine, by configuration management. A new publisher key in the card also needs a new cache today |
| Ordinary local user | Cannot change the channel, the keys or the link: the files belong to root and the mount is read-only |
| Local root | Controls this machine, also whether it counts as early, and its reports. Gets no power over another machine, because there is no key on it |

**The limit.** Somebody with root on a machine can change that machine: its files, its keys, its
version and its report. No signature prevents that. A report is information. It is no proof if the
root of that machine is not trusted.

## What cannot change later

These must be settled before the first record is signed:

1. **The fields** of the approval, the channel record and the volume record, as in the
   [table](#the-signed-records). The limits are open: suggestion 256 withdrawn versions, 16 early
   groups, 8 keys in a list, 1,024 bytes for a reason, and 256 KiB for a whole record.
2. **The format version and unknown fields.** Suggestion: as in the other records of the new format
   (`Extensions` and required features in `granary-core/src/encoding/record.rs`). A machine refuses
   a record with a required part that it does not know, keeps its version and says that `gran` is
   too old. It ignores an optional part and names it in the history.
3. **The signed bytes.** Each of the three has its own kind, so a signature for one is never valid
   for another or for a version. They use the signature suites of
   [#677](https://github.com/granaryfs/granary/issues/677).
4. **The roles** for the channel keys and for the volume keys. Suggestion: `ChannelMover` and
   `VolumeGuard`.
5. **How a hash of a parent is made**, and what the first record of a channel has in its place.
6. **The names:** which letters and lengths a channel and a group may have. Suggestion: the rule
   for volume names. `versions` and `latest` are not allowed for a channel.
7. **Where the records are stored**, and that neither kind is ever deleted. #219 must keep them.

## Order of the pull requests

All of them come after the first useful version of the
[mount](moving-mounts-plan.md#order-of-the-pull-requests).

| | Content | Waits for |
|---|---|---|
| A | The format of the three records with test vectors. No user | #682 and the new roles |
| B | `gran channel`, the control file, and the server stores and gives out records | A |
| C | A mount follows a channel: rules of the machine, the state file, the link, `versions/N`, going back by hand | B |
| D | The health check with its fields in the state file, the automatic way back, and a start without the server | C |
| E | Reports and overview | C, and a right for machines (#231) |
| F | Groups that go on or pause by themselves. Judged again before any code | E |

The channel comes before the health check, because the approval names the fallback.

| Work | Issue |
|---|---|
| The lease, and who signs it | [#541](https://github.com/granaryfs/granary/issues/541) |
| A to C | **New** |
| D | **New** |
| E | **New** |
| Accepting a new record, and changing the rights for reports, as audit events | [#539](https://github.com/granaryfs/granary/issues/539). Reports do not belong there: there are too many, and they prove nothing |

### Conditions before a channel leaves its pilot

| Condition | How it is proven | Brought by |
|---|---|---|
| One key can do no more than the table says | A test for each row of [Attacks](#attacks), with the keys of that row | C |
| A machine that was off follows | Off during two changes of keys, a withdrawal, a pause and ten releases | C |
| A hidden record is noticed within a stated time | A server that keeps back a withdrawal | #541 |
| A crash never shows an unchecked or withdrawn version | Tests that stop the mount in every state, and start it again | C, D |
| An outage during a release marks nothing as failed | The server stops while 1,000 machines check | D |
| A version that breaks the network is left again | The check fails, the server cannot be reached, and the machine restarts | D |
| A bad version is gone from all machines within a stated time | An exercise with a deadline | C |
