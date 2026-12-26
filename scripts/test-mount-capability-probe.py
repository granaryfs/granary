# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise scripts/mount-capability-probe.sh against real mounts.

ProbeTest is run by hand, like the probe: root, Linux, /dev/fuse and the
probe's other tools, with GRANARY_PROBE_BIN naming a directory that holds
gran and granary-server. GRANARY_PROBE_SCRIPT selects another copy of the
probe, for example an older revision, and must keep the probe's file name.
MountTableTest needs only Linux, since it reads /proc, and ClockTest needs
only bash, so CI runs those two.

Each ProbeTest case runs the whole probe. A BASH_ENV fixture overrides the shell's
kill, jobs, wait and sleep builtins inside the probe only, as
scripts/test-granary-demo.py does for the demo, and a wrapper around gran
stops the mount process or rewrites its log.
"""

from contextlib import suppress
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


PROBE = Path(os.environ.get("GRANARY_PROBE_SCRIPT",
                            Path(__file__).with_name("mount-capability-probe.sh")))
SCRIPTS = Path(__file__).resolve().parent
FUZZ = SCRIPTS.parent / "crates/granary-fuse/fuzz"
PARSE_TABLE = runpy.run_path(str(SCRIPTS / "mountinfo-fuse-options.py"))["parse_table"]
EVENT = "client.mount.startup_counters"
COUNTERS = ("head_root_requests", "head_max_seq_requests", "origin_requests",
            "wants_bin", "wants_meta", "cache_hits")

# Sourced by every bash the probe starts; it applies to the probe alone.
FIXTURE = r'''
case $0 in *mount-capability-probe.sh) ;; *) return 0 ;; esac
selftest=$GRANARY_SELFTEST_DIR
mode=${GRANARY_SELFTEST_MODE:-}
real_grep=$GRANARY_SELFTEST_REAL_GREP
arm() { : > "$selftest/armed"; }
# Once a fault is armed, the probe's polling runs about 50 times faster.
# grep-error arms once the holder's go file exists.
sleep() {
    if [ "$mode" = grep-error ] && compgen -G "$TMPDIR/tmp.*/go" >/dev/null; then arm; fi
    if [ -e "$selftest/armed" ]; then command sleep 0.002; else command sleep "$@"; fi
}
# holder-stuck: once the go file exists, the holder ($!) stays listed.
jobs() {
    local ghost
    if [ "$mode" = holder-stuck ] && [ ! -e "$selftest/ghost" ] &&
        compgen -G "$TMPDIR/tmp.*/go" >/dev/null; then
        printf '%s\n' "$!" > "$selftest/ghost"
        arm
    fi
    builtin jobs "$@" || return
    if [ "${1:-}" = -p ] && [ -e "$selftest/ghost" ]; then
        ghost=$(cat "$selftest/ghost")
        builtin jobs -p | "$real_grep" -qx -- "$ghost" || printf '%s\n' "$ghost"
    fi
}
# Records each wait; waiting on a job that is still listed would block, so
# it is recorded as blocked and fails instead. After the wait for a mount, a
# rewritten log is complete, and mount-left leaves a mount behind the second.
wait() {
    local listing status=0 n=0
    builtin jobs >/dev/null
    listing=$(jobs -p)
    if printf '%s\n' "$listing" | "$real_grep" -qx -- "$1"; then
        printf 'blocked %s\n' "$1" >> "$selftest/waits"
        return 1
    fi
    printf 'reaped %s\n' "$1" >> "$selftest/waits"
    builtin wait "$@" || status=$?
    [ "$1" = "${mount_pid:-}" ] || return "$status"
    case ${GRANARY_SELFTEST_GRAN:-} in
        delay-log | drop-counters | partial-counters)
            until [ -e "$selftest/filter-done" ]; do
                [ "$n" -lt 1000 ] || { echo "the log filter did not finish" >&2; return 1; }
                n=$((n + 1)); command sleep 0.01
            done
            ;;
    esac
    if [ "$mode" = mount-left ] &&
        [ "$("$real_grep" -c ' mount example ' "$selftest/gran-calls")" -eq 2 ]; then
        "$GRANARY_SELFTEST_REAL_PYTHON3" -I "$selftest/leave-mount.py" "$view" || return
    fi
    return "$status"
}
kill() {
    local listing n=0
    printf '%s\n' "$*" >> "$selftest/kills"
    case "$mode:$1" in
        kill-refused:-TERM | kill-survives:-TERM | kill-race:-TERM) arm; return 0 ;;
        kill-refused:-KILL) return 1 ;;
        kill-survives:-KILL) return 0 ;;
        kill-race:-KILL)
            # The job exits just before the SIGKILL attempt, which then fails.
            builtin kill -KILL "$2" 2>/dev/null || return 1
            # The listing is captured first: in a pipeline, `jobs` runs in a
            # subshell that lists none of this shell's jobs.
            while builtin jobs >/dev/null && listing=$(builtin jobs -p) &&
                printf '%s\n' "$listing" | "$real_grep" -qx -- "$2"; do
                n=$((n + 1)); [ "$n" -lt 500 ] || break
                command sleep 0.01
            done
            return 1
            ;;
        *:-TERM)
            case $mode in
                stall | grep-error) arm ;;
                # From the first shutdown on, the mount table cannot be read.
                mountinfo-error) : > "$selftest/stopping" ;;
            esac
            ;;
    esac
    builtin kill "$@"
}
'''

# Stands in for gran: logs each call, then runs the real gran, stopped once
# its mount appears (stall-first, stall-second) or with its log rewritten.
GRAN = r'''#!/bin/bash
real=$GRANARY_SELFTEST_REAL/gran
selftest=$GRANARY_SELFTEST_DIR
printf '%s\n' "$*" >> "$selftest/gran-calls"
args=("$@") view=
for ((i = 0; i < ${#args[@]}; i++)); do
    if [ "${args[i]}" = mount ]; then view=${args[i + 2]}; break; fi
done
[ -n "$view" ] || exec "$real" "$@"
printf 'prefetch-env=%s\n' "${GRANARY_NO_MANIFEST_PREFETCH-unset}" >> "$selftest/gran-env"
n=$(grep -c ' mount example ' "$selftest/gran-calls")
case "${GRANARY_SELFTEST_GRAN:-}:$n" in
    stall-first:1 | stall-second:2)
        (while ! grep -qF " $view " /proc/self/mountinfo; do
            [ "$SECONDS" -lt 30 ] || exit 1
            sleep 0.002
        done; kill -STOP $$) &
        ;;
    delay-log:* | drop-counters:* | partial-counters:*)
        rm -f -- "$selftest/filter-done"
        exec "$real" "$@" > >(exec python3 -I "$selftest/filter.py" "$GRANARY_SELFTEST_GRAN" "$selftest/filter-done") 2>&1
        ;;
esac
exec "$real" "$@"
'''

FILTER = r'''
import os, re, select, sys, time
mode, event = sys.argv[1], b"EVENT"
hold_until = time.monotonic() + (1.5 if mode == "delay-log" else 0)
held, rest = [], b""
def emit(line):
    if event in line:
        if mode == "drop-counters":
            return
        if mode == "partial-counters":
            line = re.sub(rb" cache_hits=\d+", b"", line)
    sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()
while True:
    wait = max(0.0, hold_until - time.monotonic()) if held else None
    ready, _, _ = select.select([0], [], [], wait)
    if held and time.monotonic() >= hold_until:
        for line in held:
            emit(line)
        held = []
    if not ready:
        continue
    data = os.read(0, 65536)
    if not data:
        break
    *lines, rest = (rest + data).split(b"\n")
    for line in lines:
        (held.append if time.monotonic() < hold_until else emit)(line + b"\n")
for line in held + ([rest] if rest else []):
    emit(line)
open(sys.argv[2], "w").close()
'''.replace("EVENT", EVENT)

# Mounts a FUSE file system that nothing serves at the path it is given. The
# mount stays listed after this process, and with it the connection, has ended.
LEAVE_MOUNT = r'''
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
fuse = os.open("/dev/fuse", os.O_RDWR)
options = f"fd={fuse},rootmode=40000,user_id=0,group_id=0".encode()
if libc.mount(b"left", os.fsencode(sys.argv[1]), b"fuse.left", ctypes.c_ulong(0), options) != 0:
    raise OSError(ctypes.get_errno(), "could not leave a mount behind")
'''

# Stands in for granary-server: ends at once, and speeds up the probe's polling.
ENDED_SERVER = r'''#!/bin/bash
: > "$GRANARY_SELFTEST_DIR/armed"
exit 3
'''

# A stand-in awk on PATH: fails on the mount log, or prints nothing for
# /proc/<pid>/status.
AWK = r'''#!/bin/bash
last=${!#}
case "${GRANARY_SELFTEST_AWK:-}:$last" in
    fail:*/mount.log) exit 2 ;;
    no-vmhwm:/proc/*/status) exit 0 ;;
esac
exec "$GRANARY_SELFTEST_REAL_AWK" "$@"
'''


# Stand-ins on PATH for tools the probe runs, each faulty in one mode of
# GRANARY_SELFTEST_TOOL and otherwise the real tool.
TOOLS = {
    # errno-exit: the errno probe prints its errno, then exits 1.
    # mountinfo-error: once shutdown starts, reading the mount table fails.
    "python3": r'''#!/bin/bash
real=$GRANARY_SELFTEST_REAL_PYTHON3
case "${GRANARY_SELFTEST_TOOL:-}" in
    errno-exit)
        op=${*: -2:1}
        if [ "$#" -ge 3 ] && { [ "$op" = create ] || [ "$op" = stat ]; }; then
            "$real" "$@"
            exit 1
        fi
        ;;
    mountinfo-error)
        if [ -e "$GRANARY_SELFTEST_DIR/stopping" ] && [ "$#" -eq 3 ] &&
            [ "${2##*/}" = mountinfo-fuse-options.py ]; then
            echo "simulated failure reading /proc/self/mountinfo" >&2
            exit 1
        fi
        ;;
esac
exec "$real" "$@"
''',
    # clock-exit: the clock fails once the mount is up.
    "date": r'''#!/bin/bash
if [ "${GRANARY_SELFTEST_TOOL:-}" = clock-exit ] && compgen -G "$TMPDIR/tmp.*/options" >/dev/null; then
    exit 1
fi
exec "$GRANARY_SELFTEST_REAL_DATE" "$@"
''',
    # cat-exit: reading the remount's new name prints it, then exits 1.
    "cat": r'''#!/bin/bash
if [ "${GRANARY_SELFTEST_TOOL:-}" = cat-exit ] && [ "${!###*/}" = new-in-gen2 ]; then
    "$GRANARY_SELFTEST_REAL_CAT" "$@"
    exit 1
fi
exec "$GRANARY_SELFTEST_REAL_CAT" "$@"
''',
    # grep-error: the job-table lookup's grep fails with status 2.
    "grep": r'''#!/bin/bash
if [ "${GRANARY_SELFTEST_TOOL:-}" = grep-error ] && [ "${1:-}" = -qx ]; then exit 2; fi
exec "$GRANARY_SELFTEST_REAL_GREP" "$@"
''',
    # find-fail: find lists the tree, then exits 1.
    "find": r'''#!/bin/bash
if [ "${GRANARY_SELFTEST_TOOL:-}" = find-fail ]; then
    "$GRANARY_SELFTEST_REAL_FIND" "$@"
    exit 1
fi
exec "$GRANARY_SELFTEST_REAL_FIND" "$@"
''',
    # newline-name: javac also leaves a file whose name holds a newline.
    "javac": r'''#!/bin/bash
"$GRANARY_SELFTEST_REAL_JAVAC" "$@" || exit
if [ "${GRANARY_SELFTEST_TOOL:-}" = newline-name ] && [ "${1:-}" = -d ]; then
    printf 'x\n' > "$2/odd
name"
fi
''',
}


def mounts_under(root):
    """Mount points at or below root, deepest first."""
    prefix = os.fsencode(root)
    found = []
    with open("/proc/self/mountinfo", "rb") as f:
        for row in PARSE_TABLE(f.read()):
            if row.point == prefix or row.point.startswith(prefix + b"/"):
                found.append(row.point)
    return sorted(found, key=len, reverse=True)


def group_alive(pgid):
    """Whether process group pgid still has a member, a zombie included."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def live_in_session(sid):
    """Processes of session sid that are not zombies."""
    live = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        with suppress(OSError):
            stat = Path(f"/proc/{entry}/stat").read_text()
            fields = stat[stat.rindex(")") + 2:].split()
            if int(fields[3]) == sid and fields[0] != "Z":
                live.append(int(entry))
    return live


def settled_session(sid, seconds=3):
    """Whether live processes of session sid remain after up to seconds."""
    deadline = time.monotonic() + seconds
    while live_in_session(sid) and time.monotonic() < deadline:
        time.sleep(0.05)
    return bool(live_in_session(sid))


class Run:
    def __init__(self, rc, out, err, root):
        self.rc, self.out, self.err = rc, out, err
        self.waits = (root / "waits").read_text().split() if (root / "waits").exists() else []
        self.kills = (root / "kills").read_text().splitlines() if (root / "kills").exists() else []
        self.gran_calls = ((root / "gran-calls").read_text().splitlines()
                           if (root / "gran-calls").exists() else [])
        self.gran_env = ((root / "gran-env").read_text().splitlines()
                         if (root / "gran-env").exists() else [])
        self.mounts_left = []
        self.session_left = False
        self.processes = ""

    def results(self, name):
        return [line[34:].strip() for line in self.out.splitlines()
                if line[:34].rstrip() == name]

    def __str__(self):
        return (f"status {self.rc}\n--- stdout\n{self.out}\n--- stderr\n{self.err}\n"
                f"waits {self.waits}\nkills {self.kills}\nmounts left {self.mounts_left}\nprocesses left\n{self.processes}")


class MountTableTest(unittest.TestCase):
    def test_every_parser_seed_gets_the_parsers_answer(self):
        # crates/granary-fuse/tests/fuzz_corpus_replay.rs holds mountinfo_rows_at
        # to the same outcomes.
        outcomes = {}
        for line in (FUZZ / "mountinfo-body-outcomes.tsv").read_text().splitlines():
            if not line.startswith("#"):
                name, *outcome = line.split("\t")
                self.assertNotIn(name, outcomes, "a seed has two outcomes")
                outcomes[name] = outcome
        seeds = {seed.name: seed for seed in (FUZZ / "corpus/mountinfo_body").iterdir()}
        self.assertEqual(outcomes.keys(), seeds.keys())
        self.assertIn(["refused"], outcomes.values())
        for name, outcome in outcomes.items():
            path, table = seeds[name].read_bytes().split(b"\0", 1)
            with self.subTest(seed=name):
                if outcome == ["refused"]:
                    with self.assertRaises(ValueError):
                        PARSE_TABLE(table)
                else:
                    rows = [row for row in PARSE_TABLE(table) if row.point == path]
                    self.assertEqual([len(rows), sum(row.fuse for row in rows)],
                                     list(map(int, outcome)))

    def test_a_path_without_a_fuse_mount_exits_3(self):
        for path in ("/proc", "/no such mount"):
            result = subprocess.run(
                ["python3", "-I", str(SCRIPTS / "mountinfo-fuse-options.py"), path],
                capture_output=True, check=False)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (3, b"", b""))


class ClockTest(unittest.TestCase):
    def test_now_ms_answers_only_with_1_to_16_digits(self):
        for name, date, message in (
                ("whole", "echo 1766448000000", None),
                ("widest", "echo 1234567890123456", None),
                ("failing", "echo 1766448000000; return 1", "could not produce"),
                ("empty", ":", "non-numeric"),
                ("no %N", "echo 1766448000%3N", "non-numeric"),
                ("too wide", "echo 12345678901234567", "17-digit")):
            script = (f'set -eu\ndate() {{ {date}; }}\ndie() {{ echo "$*" >&2; exit 1; }}\n'
                      'source "$1"\nstamp=$(now_ms)\necho "$((stamp))"\n')
            result = subprocess.run(["bash", "-c", script, "bash", str(SCRIPTS / "clock-ms.sh")],
                                    capture_output=True, text=True, check=False)
            with self.subTest(date=name):
                if message is None:
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (0, date.removeprefix("echo ") + "\n", ""))
                else:
                    self.assertEqual((result.returncode, result.stdout), (1, ""))
                    self.assertIn(message, result.stderr)


class ProbeTest(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise RuntimeError("the probe mounts a FUSE file system: run as root")
        real = os.environ.get("GRANARY_PROBE_BIN")
        if not real:
            raise RuntimeError("set GRANARY_PROBE_BIN to a directory holding gran and granary-server")
        cls.real = os.path.realpath(real)
        cls.real_awk = shutil.which("awk")
        cls.real_tools = {name: shutil.which(name) for name in TOOLS}
        if PROBE.name != "mount-capability-probe.sh":
            raise RuntimeError("GRANARY_PROBE_SCRIPT must keep the probe's file name")

    def run_probe(self, *, mode="", gran="", awk="", tool="", files=None, tmpdir="plain",
                  env=None, server=None, planted=None, timeout=150):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(os.path.realpath(raw))
            bin_dir, tools = root / "bin", root / "tools"
            bin_dir.mkdir()
            tools.mkdir()
            (bin_dir / "gran").write_text(GRAN)
            (bin_dir / "gran").chmod(0o755)
            if server is None:
                (bin_dir / "granary-server").symlink_to(Path(self.real) / "granary-server")
            else:
                (bin_dir / "granary-server").write_text(server)
                (bin_dir / "granary-server").chmod(0o755)
            cwd = root / "cwd"
            cwd.mkdir()
            for name, text in (planted or {}).items():
                (cwd / name).write_text(text)
            (tools / "awk").write_text(AWK)
            (tools / "awk").chmod(0o755)
            for name, text in TOOLS.items():
                (tools / name).write_text(text)
                (tools / name).chmod(0o755)
            (root / "filter.py").write_text(FILTER)
            (root / "leave-mount.py").write_text(LEAVE_MOUNT)
            (root / "fixture.sh").write_text(FIXTURE)
            (root / "real").mkdir()
            if tmpdir == "dot":
                tmp = f"{root}/./real"
            elif tmpdir == "symlink":
                (root / "link").symlink_to(root / "real")
                tmp = str(root / "link")
            else:
                tmp = str(root / "real")
            child_env = {k: v for k, v in os.environ.items()
                         if not k.startswith(("GRANARY_", "BASH_ENV"))}
            child_env.update(
                PATH=f"{tools}:{os.environ['PATH']}", TMPDIR=tmp, BASH_ENV=str(root / "fixture.sh"),
                GRANARY_SELFTEST_DIR=str(root), GRANARY_SELFTEST_MODE=mode,
                GRANARY_SELFTEST_GRAN=gran, GRANARY_SELFTEST_AWK=awk, GRANARY_SELFTEST_TOOL=tool,
                GRANARY_SELFTEST_REAL=self.real, GRANARY_SELFTEST_REAL_AWK=self.real_awk)
            child_env.update({f"GRANARY_SELFTEST_REAL_{name.upper()}": path
                              for name, path in self.real_tools.items()})
            if files is not None:
                child_env["GRANARY_PROBE_FILES"] = str(files)
            child_env.update(env or {})
            probe = subprocess.Popen(["bash", str(PROBE.absolute()), str(bin_dir)], env=child_env, cwd=cwd,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, start_new_session=True)
            try:
                try:
                    out, err = probe.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(probe.pid, signal.SIGKILL)
                    out, err = probe.communicate()
                    self.fail(f"the probe did not finish within {timeout} s\n{out}\n{err}")
                run = Run(probe.returncode, out, err, root)
                run.mounts_left = mounts_under(root)
                # A child that the stopped gran never reaped can stay a zombie
                # for a moment after the probe exits.
                run.session_left = settled_session(probe.pid)
                if run.session_left:
                    run.processes = subprocess.run(
                        ["ps", "-o", "pid,stat,wchan:30,args", "-s", str(probe.pid)],
                        capture_output=True, text=True, check=False).stdout
                return run
            finally:
                with suppress(ProcessLookupError):
                    os.killpg(probe.pid, signal.SIGKILL)
                deadline = time.monotonic() + 10
                while group_alive(probe.pid) and time.monotonic() < deadline:
                    time.sleep(0.05)
                for point in mounts_under(root):
                    subprocess.run(["umount", "-l", "--", point], check=False)

    def assert_clean_pass(self, run):
        self.assertEqual(run.rc, 0, run)
        self.assertNotIn("FAILED", run.out, run)
        self.assertEqual(run.results("gran mount exit status"), ["0", "0"], run)
        self.assertEqual(run.mounts_left, [], run)

    def assert_counters_and_rss(self, run):
        counters = run.results("mount startup requests")
        self.assertEqual(len(counters), 2, run)
        for line in counters:
            self.assertEqual([f.split("=")[0] for f in line.split()], list(COUNTERS), run)
            self.assertTrue(all(re.fullmatch(r"\w+=\d+", f) for f in line.split()), run)
        rss = run.results("gran mount peak RSS")
        self.assertEqual(len(rss), 2, run)
        self.assertTrue(all(re.fullmatch(r"\d+ kB", r) for r in rss), run)

    # SIGKILL is confirmed before a job is reaped.

    def assert_shutdown_refused(self, run, message):
        self.assertNotEqual(run.rc, 0, run)
        self.assertIn(message, run.err, run)
        self.assertFalse([w for w in run.waits if w == "blocked"], run)
        self.assertEqual(run.results("after remount"), [], run)
        self.assertEqual(run.mounts_left, [], run)

    def test_refused_sigkill_is_a_failure_without_a_wait(self):
        self.assert_shutdown_refused(self.run_probe(mode="kill-refused"),
                                     "could not send SIGKILL")

    def test_job_that_survives_sigkill_is_a_failure_without_a_wait(self):
        self.assert_shutdown_refused(self.run_probe(mode="kill-survives"),
                                     "could not verify that pid")

    def test_exit_racing_sigkill_is_reaped_and_still_fails(self):
        run = self.run_probe(mode="kill-race")
        self.assertNotEqual(run.rc, 0, run)
        self.assertNotIn("blocked", run.waits, run)
        self.assertIn("reaped", run.waits, run)
        self.assertNotIn("could not", run.err, run)
        self.assertIn("did not shut down cleanly", run.err, run)
        self.assertEqual(run.results("after remount"), [], run)
        self.assertEqual(run.mounts_left, [], run)
        self.assertFalse(run.session_left, run)

    def test_holder_timeout_fails_and_cleanup_stops_the_mount(self):
        run = self.run_probe(mode="holder-stuck")
        self.assertNotEqual(run.rc, 0, run)
        self.assertIn("the holder did not exit", run.err, run)
        self.assertNotIn("blocked", run.waits, run)
        self.assertEqual(run.results("held descriptor after publish"), [], run)
        self.assertEqual(run.mounts_left, [], run)
        self.assertFalse(run.session_left, run)

    # A mount that stops answering ends the probe.

    def assert_stall(self, run, check):
        self.assertNotEqual(run.rc, 0, run)
        # timeout(1) reports 124, or 137 once its SIGKILL was needed.
        self.assertEqual(len(run.results(check)), 1, run)
        self.assertRegex(run.results(check)[0],
                         r"^FAILED: no answer within 30 s \(timeout status (124|137)\)$")
        self.assertIn(f"{check} stalled", run.err, run)
        self.assertEqual(run.mounts_left, [], run)
        self.assertFalse(run.session_left, run)

    def test_stall_after_attach_before_serving(self):
        self.assert_stall(self.run_probe(mode="stall", gran="stall-first"),
                          "exec ELF via rpath library")

    def test_stall_on_the_hash_after_remount(self):
        self.assert_stall(self.run_probe(mode="stall", gran="stall-second"), "after remount")

    # The startup counters and peak RSS are read and required.

    def test_inherited_log_settings_do_not_hide_the_counters(self):
        with tempfile.TemporaryDirectory() as other:
            run = self.run_probe(env={"GRANARY_LOG_FORMAT": "json",
                                      "GRANARY_LOG_FILE": f"{other}/gran.log"})
        self.assert_clean_pass(run)
        self.assert_counters_and_rss(run)

    def test_counters_logged_after_mount_ready_are_read(self):
        run = self.run_probe(gran="delay-log")
        self.assert_clean_pass(run)
        self.assert_counters_and_rss(run)

    def assert_counters_fail(self, run):
        self.assertNotEqual(run.rc, 0, run)
        counters = run.results("mount startup requests")
        self.assertTrue(counters, run)
        self.assertTrue(all(c.startswith("FAILED:") for c in counters), run)

    def test_missing_counters_fail(self):
        self.assert_counters_fail(self.run_probe(gran="drop-counters"))

    def test_partial_counters_fail(self):
        self.assert_counters_fail(self.run_probe(gran="partial-counters"))

    def test_awk_failure_fails(self):
        self.assert_counters_fail(self.run_probe(awk="fail"))

    def test_missing_vmhwm_fails(self):
        run = self.run_probe(awk="no-vmhwm")
        self.assertNotEqual(run.rc, 0, run)
        self.assertEqual(run.results("gran mount peak RSS"),
                         ["FAILED: VmHWM missing or unreadable"] * 2, run)

    # The mount is found through the physical work path.

    def test_tmpdir_with_a_dot_segment(self):
        self.assert_clean_pass(self.run_probe(tmpdir="dot"))

    def test_tmpdir_through_a_symlink(self):
        self.assert_clean_pass(self.run_probe(tmpdir="symlink"))

    # The file count must be nonnegative.

    def test_negative_file_count_fails_before_publication(self):
        run = self.run_probe(files=-1)
        self.assertNotEqual(run.rc, 0, run)
        self.assertIn("GRANARY_PROBE_FILES must be a nonnegative integer", run.err, run)
        self.assertFalse([c for c in run.gran_calls if " publish " in f" {c} "], run)

    def test_zero_and_one_files(self):
        for files, published in ((0, "6"), (1, "7")):
            with self.subTest(files=files):
                run = self.run_probe(files=files)
                self.assert_clean_pass(run)
                self.assertEqual(run.results("files published"), [published], run)


    # A failed command, an unreadable table and odd names are not taken for a pass.

    def test_errno_checks_fail_on_a_nonzero_exit(self):
        run = self.run_probe(tool="errno-exit")
        self.assertNotEqual(run.rc, 0, run)
        self.assertEqual(run.results("create refused with EROFS"), ["FAILED: exit status 1: 30"], run)
        self.assertEqual(run.results("new name after publish (errno)"),
                         ["FAILED: exit status 1: 2"], run)

    def test_remount_read_fails_on_a_nonzero_exit(self):
        run = self.run_probe(tool="cat-exit")
        self.assertNotEqual(run.rc, 0, run)
        self.assertEqual(run.results("new name after remount"), ["FAILED: exit status 1: second"], run)

    def test_grep_error_does_not_count_as_gone(self):
        run = self.run_probe(mode="grep-error", tool="grep-error")
        self.assertNotEqual(run.rc, 0, run)
        self.assertIn("job_gone: grep failed with status 2", run.err, run)
        self.assertNotIn("blocked", run.waits, run)
        self.assertEqual(run.mounts_left, [], run)

    def test_unreadable_mount_table_is_reported(self):
        run = self.run_probe(mode="mountinfo-error", tool="mountinfo-error")
        self.assertNotEqual(run.rc, 0, run)
        self.assertIn("simulated failure reading /proc/self/mountinfo", run.err, run)
        self.assertIn("cleanup could not read the mount table (status 1)", run.err, run)
        self.assertEqual(run.mounts_left, [], run)

    def test_failed_clock_stops_the_probe(self):
        run = self.run_probe(tool="clock-exit")
        self.assertNotEqual(run.rc, 0, run)
        self.assertIn("the harness clock could not produce a millisecond stamp", run.err, run)
        self.assertEqual(run.results("mount ready"), [], run)
        self.assertEqual(run.mounts_left, [], run)

    def test_failed_find_fails_the_file_count(self):
        run = self.run_probe(tool="find-fail")
        self.assertNotEqual(run.rc, 0, run)
        self.assertEqual(run.results("files published"), ["FAILED: find failed"], run)

    def test_a_name_with_a_newline_counts_once(self):
        run = self.run_probe(tool="newline-name")
        self.assertEqual(run.results("files published"), ["7"], run)

    def test_prefetch_opt_out_is_not_inherited(self):
        run = self.run_probe(env={"GRANARY_NO_MANIFEST_PREFETCH": "1"})
        self.assert_clean_pass(run)
        self.assertEqual(run.gran_env, ["prefetch-env=unset"] * 2, run)

    def test_a_job_that_already_ended_gets_no_signal(self):
        run = self.run_probe(server=ENDED_SERVER)
        self.assertNotEqual(run.rc, 0, run)
        self.assertIn("reaped", run.waits, run)
        self.assertEqual(run.kills, [], run)

    def test_a_mount_left_behind_fails_the_probe(self):
        run = self.run_probe(mode="mount-left")
        self.assertEqual(run.rc, 1, run)
        self.assertNotIn("FAILED", run.out, run)
        self.assertEqual(run.results("gran mount exit status"), ["0", "0"], run)
        self.assertIn("cleanup found a mount still on", run.err, run)
        self.assertEqual(run.mounts_left, [], run)

    def test_modules_in_the_current_directory_are_not_imported(self):
        self.assert_clean_pass(self.run_probe(
            planted={"sysconfig.py": 'raise SystemExit("imported from the current directory")\n'}))


if __name__ == "__main__":
    unittest.main()
