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
| [The signed records](#the-signed-records) | Content, rules, who must sign, and what a server can hide |
| [The commands](#the-commands) | Start, watch, pause, go back, withdraw |
| [Going back after a failure](#going-back-after-a-failure) | The health check and the states of a machine |
| [Reports](#reports) | Which machine uses which version, from the server |
| [Attacks](#attacks) | What each stolen key or hostile part can do |
| [What cannot change later](#what-cannot-change-later) | To settle before the first record is signed |
| [Order](#order-of-the-pull-requests) | Pull requests, issues and conditions |

## The parts

- **The control file** of a volume is on each machine, beside the card. Both belong to root and
  come from an image or configuration management. The control file holds:
  - a serial number. The settings of a file with a higher one replace the older ones
  - the birth of the volume, so that records of an older volume with the same name do not count
  - the **channel keys** and the **volume keys**, and how many of each must sign
  - the revision and hash of the last volume record and the last channel record **with two
    signatures**, to start from. One with fewer could be given up later, and a new machine would
    never find the way. They count only if they are newer than the saved ones, or if the keys in
    the file changed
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
| **Approval** | Channel, approval revision, parent, the volume record it was signed under, **version for everyone** with its root, **fallback** with its root or "none" | 2 channel keys |
| **Channel record** | Channel, revision, parent, the volume record it was signed under, the newest approval as a whole, what everyone uses (the version or the fallback), whether everyone is paused, the version of the early groups with its root or "none", the early groups that have it, whether these are paused | 1 channel key, or 2 |
| **Volume record** | Revision, parent, lowest version, up to 256 withdrawn versions with root and reason, the channel keys and the volume keys, and how many of each must sign | 1 or 2 volume keys, see below |

Each also has a format version, the birth of the volume, the signers, the time and a reason. A
parent and a volume record are named by revision **and** hash. A revision is always the one of its
parent plus one. A channel record has two fields for everyone, and not one: what everyone uses, and
whether everyone is paused. So going back stays possible during a pause.

Two terms come up often:

- **What everyone uses now** is the version for everyone or the fallback, as the newest channel
  record says. After a step back from 42 to 41, it is 41, while the approval still has 42 as the
  version for everyone.
- **The way back** of a machine that shows the version of the early groups is what everyone uses
  now, or the fallback if that is withdrawn. The way back of every other machine is the fallback,
  also of an early machine that shows the version for everyone. A machine that is already on the
  fallback has none.

### Who must sign

There are two sets of keys. The channel keys decide which version is used. The volume keys decide
what is forbidden and who may sign. The same people can hold both.

**How many must sign** is a field for each set. It is at least 2 and lower than the number of keys
in the set, so that one lost key stops nothing. Each set should have three keys, of which two must
sign. On this page, "2" means that number. A signature counts once and only for its own set. The
machine counts them, so a server cannot leave one out.

| Step | Signatures | Why |
|---|---|---|
| Release to early groups, a version above the one for everyone | 1 channel key | Only machines whose own control file says "early" take it |
| Take a version away from the early groups | 1 channel key | They go to what everyone uses now |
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
| Change a list of keys or how many must sign | 2 volume keys | |

An approval is inside a channel record. "A record with two signatures" means two on the record
itself, not the two on the approval. For each step with two channel keys, the command signs both.

**A signed approval counts as released.** One key can publish it later. So nobody should sign an
approval in advance and keep it.

### Rules of the machine

**Reading the records**

- **Every record on the way is checked in full:** its signatures, and every rule on this page
  against its parent. The machine reads every volume record and every channel record since its own.
  It stops at the first one that fails, and applies the last good one. Otherwise one key could lift
  a pause for the machines that were off. So a machine that was off for a year, and during two
  changes of keys, can follow.
- **Which keys check it.** A volume record is checked with the keys of its parent. A channel record
  is checked with the channel keys of the volume record that it names, and the approval in it with
  those of the volume record that the approval names, because its signers can be others. A channel
  record may not name an older volume record than its parent does.
- **Which keys still decide.** A channel record and its approval are applied only if their signers
  also count in the newest list that the machine knows. So the old records of a removed key can be
  read on the way, but that key decides nothing any more. If the last good record does not count,
  the machine stays where it is until the next one. The command that changes channel keys therefore
  also signs a new record with two signatures for each channel, with a new approval for what
  everyone uses now.
- **Order.** The machine first applies the volume records up to the one that the channel record
  names, and then every newer one. So it cannot miss a withdrawal that the signer knew.
- **The approval** in a record is the one of its parent or a direct child of it. So an old approval
  cannot come back.
- **A record must change something.** One that says the same as its parent is refused.

**Two records with the same parent**

- The machine keeps the first one that it accepted and reports `conflict`.
- **It leaves its branch for another one** if the other leads, link by link from a record that the
  machine has, to a record with two signatures of the same set, and its own branch has none since
  they separated. Each link is checked as above. If both branches have one, the machine stays and
  reports the conflict.
- **Only signers that still count.** For this rule, a channel record has two signatures only if its
  signers also count in the newest list that the machine knows. So two stolen keys that were
  replaced cannot hold a machine on their branch.
- So two valid records with one signature each cannot send a machine back and forth, and an old
  branch can never win against one that two people signed.
- After such a repair, the revision can be a lower number than before. So a record is always named
  by revision and hash.
- The machine keeps the revision and hash of each record from the last one with two signatures on.
  If it needs older ones, it follows the parents of its own record, which are named by hash.
- A repair of volume records goes on with the branch that the newest channel records name, so that
  no channel is cut off. A channel record that names the other branch waits until the volume
  records are settled.

**Using a version**

- **Early groups.** A machine takes a version with one signature only if its control file says that
  it is in an early group, and only if that version is above the one for everyone. Every other
  machine takes only a version from an approval. So one key cannot make "the first group" mean
  everybody.
- **Going back** is possible only to the way back. A channel record cannot name a third version.
- **No way around a pause or a step back.** With the same approval, a record can move everyone only
  from the version to the fallback, and the pause of everyone only from off to on. Anything else
  needs a newer approval.
- **A first start** shows what everyone uses now. During a pause of everyone it shows the fallback,
  and without one the version for everyone. If that one is withdrawn, it shows the other one.
- **A withdrawn version that is shown:** the machine goes to its way back at once, also during a
  pause. Without one, or if that is withdrawn too, it takes the link away. New opens then fail, and
  `gran status` says why. The mount keeps running and goes on looking, so the next release repairs
  the machine from afar. A program that has a file open keeps it, because a mount cannot take back
  mapped pages.
- **A version below the lowest version** counts as withdrawn everywhere on this page, also if the
  control file names it.
- **`versions/N`** opens only a version that an accepted record or approval named for this group,
  with the same root, and that is not withdrawn. So a version that only a publisher signed cannot
  be opened at all. The machine saves that set, up to 1,024 versions. When it is full, the oldest
  one that nothing uses leaves it. Versions in the control file never leave it. So a service that
  must stay on version 41 for a year has it there.
- **No record can change a publisher key.** The keys in a volume record are only those of this page.
- **The saved version minimum of a mount** is not used with a channel, or a machine could never go
  back. The lowest version and the withdrawals take its place.

**When it looks**

- The machine looks when somebody enters the link, at most once a minute, **and** by a timer of 15
  to 20 minutes. Without the timer, an idle machine would never follow. The end of any look starts
  both waits again. A look asks for the next volume record and the next channel record. Each answer
  also names the newest record with two signatures, so a machine on a branch that was given up
  learns of the repair. For 100,000 idle machines that is 190 requests each second. If all are in
  use, it is at most 3,333.
- **During an outage** it keeps its last verified version. `gran status` shows `stale` with the
  time of the last answer, and `getfattr -n user.granary.view` answers `stale:42:<since>`.
- **The state of the channel** is in `gran status`:

  | State | Meaning |
  |---|---|
  | `following` | The machine has applied the newest record that it knows |
  | `paused` | Its group or everyone is paused |
  | `conflict` | It has seen two records with the same parent, and no two signatures settle it |
  | `withdrawn` | The version is withdrawn and there is no way back |
  | `record-not-used` | The next record breaks a rule or has a part that this `gran` does not know, or its signers no longer count. The machine stays where it is, and the reason is shown |
  | `control-file-needed` | The server has a newer volume record, and the keys that this machine knows did not sign it. The owner had to start again with new keys, and this machine still has the old control file. Root has to install the new one |

### Endless records

One key can sign any number of records, and every machine would have to read them all. Four limits
stop that:

- **The server checks** the signatures and all rules before it stores a record. It also refuses a
  new one whose signers do not count in its newest volume record, so a removed key cannot use up
  the limits below. It stores both records of a conflict, because the machines need them to settle
  it. Of the two, it gives out the one that it stored first, until the other branch has two
  signatures.
- **Channel records with one signature** are at most 64 KiB, and each channel takes 20 a day. This
  number is a suggestion. Records with two signatures do not count. So a thief can use up the day,
  and then a pause or a step back needs two keys.
- **Volume records with one signature** can only add a withdrawal. So one branch has at most 256
  before two keys have to make room. They are at most 96 KiB, and a volume takes 256 a day.
- **The short way.** A machine can ask for the newest record with two signatures and the links to
  it. For a channel, the command can sign that record as a child of the last one with two
  signatures. Then the machines leave the branch of the thief, and read one record instead of all
  of them.

### What the server can still hide

A server can keep back a new record: a pause, a withdrawal, a step back. The machine sees nothing
wrong. Only the lease of [#541](https://github.com/granaryfs/granary/issues/541) can show it, and
only if it names the newest volume record and the newest channel record by revision **and** hash.

**#541 has to decide who signs the lease.** If the server that gives out the records also signs it,
a hostile server can sign the old revisions again and hide everything for ever. So the key must be
with another service, or the lease needs a second witness. It also has to decide how long a lease
lives, because that is the longest time for which a withdrawal can be hidden.

No record has an end date of its own. That would force people to sign again with the channel keys
every few days. [The Update Framework](https://theupdateframework.github.io/specification/latest/)
separates a frequently signed timestamp from the other roles for the same reason.

### Why lists of keys and not roles

Publishing, moving a channel and deciding for the volume are three rights with three sets of keys.
The volume record carries the lists of the last two, and the control file the first ones. The new
format also has grants with a `Role` (`granary-core/src/root/grant.rs`). This plan needs no new
one:

- With the lists, two volume keys can replace a stolen key without a publisher.
- A second place for the same right could contradict the first.
- `PauseLift` and `Purge` sound close, but the code gives no meaning for either, only their numbers
  and permitted rights. Withdrawing is not purging: a withdrawn version stays stored.

**A lost or stolen key.** Two volume keys sign a volume record with new lists. That also replaces a
channel key, and one of the volume keys themselves. If two volume keys are lost, configuration
management installs a new control file with new keys on every machine and on the server. Nothing
else can repair it, and nothing should.

## The commands

```sh
gran channel move example.com/tools stable 42 --to first --reason "compiler 14.2"
gran channel watch example.com/tools stable
gran channel move example.com/tools stable 42 --to everyone        # asks for the second signature

gran channel pause example.com/tools stable --reason "errors in group first"
gran channel back example.com/tools stable --early --reason "crash in ld"
gran channel back example.com/tools stable --everyone --reason "crash in ld"
gran channel withdraw example.com/tools 42 --reason "CVE-2027-0001"
gran channel list example.com/tools stable --behind
gran channel history example.com/tools stable
```

```text
$ gran channel move example.com/tools stable 42 --to first --reason "compiler 14.2"
example.com/tools stable: 41 -> 42 for the early group first
  everyone uses 41, and the early group comes back to it with: gran channel back ... --early
  signed as revision 18 by release-team. Machines follow within 20 minutes.
```

- **The command finds** the root, the next revision and the parent itself. Nobody copies a hash.
  For a new approval, the fallback is what everyone uses now, which is the good version after a
  step back. If the approval is for that same version, the fallback is "none". If it is for the
  version of the approval before, as after a pause, the old fallback stays. `--fallback N` and
  `--no-fallback` say otherwise.
- **`gran channel back`** does one of two things, so it has to be told which. `--early` takes the
  version away from the early groups. `--everyone` sends everyone to the fallback. Without either,
  it asks in a terminal and refuses in a script.
- **A second signature:** the command prints one line that the other person runs. That person sees
  the same summary in words before signing.
- **After a pause**, `gran channel move` with the same version goes on. Each step is a new
  revision, so the history also shows who paused and who went on.
- **A person releases each group** and looks at the
  [metrics](moving-mounts-plan.md#which-machine-uses-which-version) in between. A server that opens
  the next group by itself is not part of this plan's first version. What a hostile server could do
  with it has to be judged together with the reports.
- **`gran channel withdraw`** warns if the version is the one for everyone, the one of an early
  group or the fallback, says where these machines go, and names the command that should come
  first.

## Going back after a failure

**The version cannot be opened or verified.** The machine stays on its version and reports the
reason.

**The version is valid, but its software does not work.** GranaryFS cannot see that. An optional
health check can.

1. **The check is a program on the machine**, for example `/etc/granary/checks/example.com/tools`.
   It belongs to root and runs as an unprivileged user. No record and no server can name or change
   it. Otherwise a channel key could run code everywhere.
2. **It runs beside the mount.** A thread that serves no request of the kernel starts it, because
   the check itself reads from the mount. At its time limit, the whole process group is ended.
3. **Before the switch**, it gets the folder `versions/42`. This finds missing files, programs that
   do not start and wrong libraries. If it fails, the link does not move.
4. **After the switch**, it runs once a minute for 10 minutes. This finds paths that are built in,
   settings, and services that must restart. Problems that come later are for people.
5. **What cancels it.** Another version or a withdrawal. A pause also stops a machine before the
   switch. After the switch, a pause does not end the check. Otherwise the machine would stay on an
   unchecked version.
6. **Only the exit code of the check is a failure**, and only if the mount gave no I/O error while
   the check ran. The check reads from the mount, so an outage can make it fail. After the switch,
   two failures in a row are needed. An I/O error, a timeout, a missing check program or
   `too-many-in-use` is **not decided**, and is tried again at the next look. Otherwise an outage
   of the server during a rollout would mark the version as failed on every machine.
7. **After a day without a decision** behind the switch, the machine goes to its way back, and
   tries the version again when the server answers. A version that breaks the network would
   otherwise pass as good.
8. **After a failure** behind the switch, the machine goes to its way back. It needs no key for
   this, and it cannot choose another version.
9. **It saves the version that failed**, with its root and its approval. It tries again only for
   another version, for a newer approval, or after `gran channel retry example.com/tools` by root.
   Otherwise every new revision, such as a pause, would start the bad version again.
10. **Without a usable way back** it stays where it is and reports that.

**The way back must be open.** Before the switch, the machine opens the root of its way back and
the head of its list, checks them and keeps them in the cache. If the new version breaks the
network, a restart must still be able to show that version. So the health check also brings a start
without the server, from the saved roots and the cache. Parts that the cache never had are missing
then, and reading them gives an I/O error. Today every start asks the server, also with `--seq` and
a full cache.

**What going back does not do.** Programs that run from 42 keep it until they are restarted. Only
the files of the volume change. Data that the new software wrote elsewhere, such as a converted
database, stays as it is.

### States of a machine

In this table, 41 is the way back of the machine, and 42 is new.

| State | Shown | After a restart or a power loss |
|---|---|---|
| First start, no version yet | Nothing. The mount runs without the link | Starts again. If the version fails its check, the way back is next |
| Settled | 41 | Opens 41, then looks |
| Paused before the switch, or a conflict | What was shown before | The same |
| Record accepted, 42 is opened | 41 | Opens 41 and starts again |
| First check | 41 | Opens 41 and checks again |
| First check not decided | 41 | Opens 41 and tries again at the next look |
| First check failed | 41 | Opens 41. The failed version is saved |
| Switched, watching | 42 | Opens 42 and goes on with the checks that are left |
| Watching, not decided | 42 | Opens 42 and goes on. After a day it opens 41, and tries 42 again when the server answers |
| Failed after the switch | 41 | Opens 41 |
| Failed after the switch, no way back | 42 | Opens 42 and reports the failure |
| Withdrawn, and no way back | Nothing. The mount runs without the link | The same, and it goes on looking |

**Three unclean ends** in any state before "settled" count as a failure of the version, also at a
first start. An unclean end is a power loss or a crash. A machine that is restarted often for other
reasons keeps the checks that passed, so it can finish the 10 minutes.

**The state file** holds:

- the newest accepted volume record and the newest accepted channel record, **whole**. After a
  start without the server, the machine must know the present keys and what is withdrawn
- the revision and hash of each record since the last one with two signatures
- the serial number of the control file
- the version that is shown and the way back, each with its root
- the set of versions that this machine may open
- for the health check: the candidate, the state, the time of the switch, the checks that passed,
  the number of unclean ends, and the failed version with its root and approval

It is replaced in one step, before the link moves.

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
  failed check or a step to the way back, and otherwise every hour with a random spread. It is the
  complete state with a counter, so a lost or repeated report does no harm. The counter is in the
  state file, so it goes on after a restart. A report never delays reading or switching. `sudo gran
  status` shows the last one.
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
| Hostile server or cache | It can hide or delay records, versions and reports, until #541. A new machine can be kept on the records in its control file. Of two valid records with the same parent, it can show each machine another one, until two signatures settle it. It can answer reads with errors, which is an outage and not a failed check. After a day of that, a machine that has just switched goes to its way back. It cannot make a version or a record |
| Old record or approval repeated | Refused, because each one must follow from the one before, and an old branch has no newer record with two signatures |
| Records of an older volume with the same name | Refused, because they name another birth |
| Stolen publisher key | New versions can be signed. Machines with a channel cannot open them, also not as `versions/N`, because no record names them. Mounts with `latest` show them |
| One stolen channel key | Early groups can be moved to any version above the one for everyone, if a publisher signed it. A version can be taken from them, and they can be paused or their pause lifted. Everyone can be paused or sent to the fallback that two people named. An approval that two people signed and did not release can be released. A conflict can be caused, and the records of the day can be used up. To undo this for everyone takes two signatures |
| **A publisher key and one channel key** | **New code on the early groups.** On no other machine with a channel |
| One stolen volume key | Up to 256 versions can be withdrawn, also every one in use, which is an outage. It can fill all 256 places, so that nobody can withdraw another one. Two volume keys then replace it, lift the wrong withdrawals and raise the lowest version in one record |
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
   [table](#the-signed-records).
2. **The limits.** Suggestion: 256 withdrawn versions with a reason of 256 bytes each, 16 early
   groups, 8 keys in a list, and 1,024 bytes for the reason of a record. A signature with its key
   needs about 7.4 KB, and a channel record with one signature holds at least three. So 64 KiB for
   that one, 96 KiB for a volume record with one signature, and 256 KiB for every record with two.
3. **The birth of the volume.** Each record names it by its reference, as `docs/signature-forms.md`
   defines it. So records of an old volume with the same name do not count. The control file has
   the same reference. The alpha versions of today have no birth. So the records need the permanent
   format, or the instance from the card in place of the birth until then. When a volume gets a new
   birth, the records start again with a new control file.
4. **What the first ones have in place of a parent.** Suggestion: the octet `00`, as in the first
   version of a volume, and revision 1. That goes for the first volume record, the first approval
   and the first record of a channel. The first volume record needs two of its own volume keys, and
   a machine takes it only if its control file names its hash.
5. **No key is in a list twice.** A record with such a list is refused, or one person could sign as
   two. The same goes for a control file.
6. **The format version and unknown fields.** Suggestion: as in the other records of the new format
   (`Extensions` and the required features in `granary-core/src/encoding/record/features.rs`). A
   machine refuses a record with a required part that it does not know, keeps its version and says
   that `gran` is too old. It ignores an optional part and names it in the history.
7. **The signed bytes.** Each of the three has its own kind, so a signature for one is never valid
   for another or for a version. They use the signature suites of
   [#677](https://github.com/granaryfs/granary/issues/677).
8. **How a hash is made.** Suggestion: the reference of `docs/signature-forms.md`, over the whole
   stored record with its signatures.
9. **The names:** which letters and lengths a channel and a group may have. Suggestion: the rule
   for volume names. `versions` and `latest` are not allowed for a channel.
10. **Where the records are stored**, and that no record is ever deleted, also not the losing one
    of a conflict. #219 must keep them.

## Order of the pull requests

All of them come after the first useful version of the
[mount](moving-mounts-plan.md#order-of-the-pull-requests).

| | Content | Waits for |
|---|---|---|
| A | The format of the three records with test vectors. No user | #682 |
| B | `gran channel`, the control file, and the server checks, stores and gives out records | A |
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
| A machine that was off follows | Off during two changes of keys, a withdrawal, a pause and ten releases. Also with a record on the way that breaks a rule: the machine stops before it | C |
| Two branches settle in the same way everywhere | New machines, and machines that saw either record first, in every order, with one and with two signatures, and with other key lists on both sides | C |
| A removed key decides nothing | One and two removed keys sign records under the old list, and a hostile server gives them out | C |
| A hidden record is noticed within a stated time | A server that keeps back a withdrawal | #541 |
| A crash never shows an unchecked or withdrawn version | Tests that stop the mount in every state, and start it again | C, D |
| No version left does not end the mount | The version and the way back are withdrawn, and then a new release follows | C |
| An outage during a release marks nothing as failed | The server stops while 1,000 machines check | D |
| A version that breaks the network is left again | The check fails or never decides, the server cannot be reached, and the machine restarts | D |
| A bad version is gone from all machines within a stated time | An exercise with a deadline | C |
