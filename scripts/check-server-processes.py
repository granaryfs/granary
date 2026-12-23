#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Refuse new server processes in a job's private checkout and temporary tree.

The baseline excludes processes predating the job. Runner workspaces and
RUNNER_TEMP must belong to one job at a time. No arguments or environment bytes
from inspected processes are read. SIGKILL bypasses fixture cleanup;
the finalizer checks for survivors against the recorded baseline.
"""
import argparse
from functools import cache
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys


def proc_owner(pid):
    return os.stat(f"/proc/{pid}").st_uid


def snapshot(run=subprocess.run, readlink=os.readlink, owner=proc_owner):
    result = run(["ps", "-axo", "pid=,lstart=,stat=,comm="],
                 capture_output=True, text=True, check=True)
    rows = result.stdout.splitlines()
    if not rows:
        raise ValueError("empty process inventory")
    servers = []
    for row in rows:
        fields = row.split(None, 7)
        if len(fields) != 8 or not fields[0].isdigit():
            raise ValueError("malformed process inventory")
        pid, *_, status, executable = fields
        if status.startswith("Z"):
            continue
        if Path(executable).name != "granary-server":
            continue
        if sys.platform == "linux":
            try:
                executable = readlink(f"/proc/{pid}/exe")
            except FileNotFoundError:
                # A process may finish between ps and readlink. Permission and
                # other observation failures must refuse rather than omit it.
                if Path(f"/proc/{pid}").exists():
                    raise
                continue
            except PermissionError:
                # A job's servers run as the job's user; another user's server
                # is outside every root, and the kernel hides its executable.
                try:
                    foreign = owner(pid) != os.getuid()
                except FileNotFoundError:
                    continue  # exited after the readlink
                if foreign:
                    continue
                raise
            executable = executable.removesuffix(" (deleted)")
        elif Path(executable).is_absolute():
            # ps reports the spelling used at exec; roots are resolved, so a
            # symlinked component (macOS /var) must resolve here too.
            executable = os.path.realpath(executable)
        path = Path(executable)
        if not path.is_absolute():
            raise ValueError("server executable is not an absolute path")
        start = " ".join(fields[1:6])
        if sys.platform == "linux":
            try:
                stat = Path(f"/proc/{pid}/stat").read_text()
            except FileNotFoundError:
                continue
            values = stat.rsplit(")", 1)[-1].split()
            if len(values) < 20 or not values[19].isdigit():
                raise ValueError("malformed server process identity")
            start = "linux:" + values[19]
        servers.append({"pid": int(pid), "start": start, "executable": str(path)})
    return servers, len(rows)


def validate(state):
    if not isinstance(state, dict) or set(state) != {"version", "roots", "before", "observed"}:
        raise ValueError("invalid baseline fields")
    if state["version"] != 1 or type(state["observed"]) is not int or state["observed"] <= 0:
        raise ValueError("invalid baseline inventory count")
    roots = state["roots"]
    if not isinstance(roots, list) or not roots or any(
            not isinstance(root, str) or not Path(root).is_absolute() or Path(root) == Path("/")
            for root in roots):
        raise ValueError("invalid baseline roots")
    if not isinstance(state["before"], list):
        raise ValueError("invalid baseline identities")
    for row in state["before"]:
        if (not isinstance(row, dict) or set(row) != {"pid", "start", "executable"}
                or type(row["pid"]) is not int or row["pid"] <= 0
                or not isinstance(row["start"], str) or not row["start"].strip()
                or not isinstance(row["executable"], str)
                or not Path(row["executable"]).is_absolute()):
            raise ValueError("invalid baseline identity")
    return state


def survivors(state, current):
    validate(state)
    before = {(row["pid"], row["start"]) for row in state["before"]}
    return [row for row in current
            if (row["pid"], row["start"]) not in before
            and any(Path(row["executable"]).is_relative_to(root) for root in state["roots"])]


def begin(path, roots):
    current, count = snapshot()
    state = validate({"version": 1, "roots": [str(Path(root).resolve(strict=True)) for root in roots],
                      "before": current, "observed": count})
    with path.open("x", encoding="utf-8") as stream:
        json.dump(state, stream)
    print(f"SERVER-PROCESSES: baseline recorded; observed={count}")


def cleanup(leaked):
    if sys.platform != "linux" or not hasattr(signal, "pidfd_send_signal"):
        raise ValueError("safe survivor cleanup requires Linux pidfds")
    for row in leaked:
        try:
            fd = os.pidfd_open(row["pid"])
        except ProcessLookupError:
            continue
        try:
            # The descriptor pins the process. Recheck its full identity before
            # signalling so a recycled PID cannot select a foreign process.
            current, _ = snapshot()
            if row in current:
                try:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass  # exited after the recheck
        finally:
            os.close(fd)


def check(path, reap=False):
    state = validate(json.loads(path.read_text(encoding="utf-8")))
    current, count = snapshot()
    leaked = survivors(state, current)
    if leaked:
        if reap:
            cleanup(leaked)
        raise ValueError("granary-server survived this job: pids="
                         + ",".join(str(row["pid"]) for row in leaked)
                         + f"; observed={count}; leaks={len(leaked)}")
    print(f"SERVER-PROCESSES: clean; observed={count}; leaks=0")


def live_self_test():
    # Keep controls out of the scanner: it observes a real executable with the
    # shipping name, orphaned by a shell that exits before the check runs.
    import shutil
    import tempfile
    import time
    from unittest.mock import patch

    cases = 0
    with tempfile.TemporaryDirectory(prefix="granary-process-check-", dir=os.environ.get("RUNNER_TEMP")) as directory:
        root = Path(directory)
        binary = root / "granary-server"
        shutil.copyfile("/bin/sleep", binary)
        binary.chmod(0o700)
        if sys.platform == "darwin":
            # macOS kills a copied platform binary at exec; an ad-hoc
            # signature lets the fixture run under its new name.
            subprocess.run(["codesign", "--force", "--sign", "-", str(binary)],
                           capture_output=True, check=True)
        state_path = root / "baseline.json"
        begin(state_path, [root])
        command = [sys.executable, str(Path(__file__).resolve()), "check", "--state", str(state_path)]
        clean = subprocess.run(command, capture_output=True, text=True, check=False)
        if clean.returncode != 0 or "leaks=0" not in clean.stdout or "observed=" not in clean.stdout:
            raise ValueError(f"clean CLI control failed: {clean}")
        print(clean.stdout.strip())
        cases += 1
        shell = subprocess.run(["/bin/sh", "-c", '"$1" 30 </dev/null >/dev/null 2>&1 & echo $!',
                                "fixture", str(binary)], capture_output=True, text=True, check=True)
        pid = int(shell.stdout.strip())
        planted_row = None

        def planted_alive():
            return planted_row is not None and planted_row in snapshot()[0]

        try:
            deadline = time.monotonic() + 2
            while True:
                current, _ = snapshot()
                planted_row = next((row for row in current if row["pid"] == pid), None)
                if planted_row is not None:
                    break
                if time.monotonic() >= deadline:
                    raise ValueError(f"planted server absent: pid={pid}, inventory={current}")
                time.sleep(0.01)
            planted = subprocess.run(command, capture_output=True, text=True, check=False)
            if (planted.returncode != 1 or "granary-server survived this job:" not in planted.stderr
                    or "leaks=1" not in planted.stderr):
                raise ValueError(f"planted orphan did not fail the CLI: {planted}")
            print(f"CONTROL planted orphan: rc={planted.returncode} {planted.stderr.strip()}")
            cases += 1
            if sys.platform == "linux":
                reaped = subprocess.run(command + ["--cleanup"], capture_output=True, text=True, check=False)
                if reaped.returncode != 1 or "granary-server survived this job:" not in reaped.stderr:
                    raise ValueError(f"cleanup concealed orphan failure: {reaped}")
                deadline = time.monotonic() + 2
                while planted_alive():
                    if time.monotonic() >= deadline:
                        raise ValueError("cleanup did not kill the planted orphan")
                    time.sleep(0.01)
                print("CONTROL cleanup: refused the planted orphan after signalling it through a pidfd")
                cases += 1
            state = json.loads(state_path.read_text())
            state["before"] = current
            if survivors(state, current):
                raise ValueError("preexisting process was attributed to this job")
            state["before"] = []
            state["roots"] = [str(root / "other-job")]
            if survivors(state, current):
                raise ValueError("foreign workspace process was attributed to this job")
            cases += 2
        finally:
            # Signal the raw PID only while it still carries the planted
            # identity: after cleanup it may already belong to another process.
            if planted_alive():
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 2
        while planted_alive():
            if time.monotonic() >= deadline:
                raise ValueError("planted process survived cleanup")
            time.sleep(0.01)
        check(state_path)
        cases += 1
        good = json.loads(state_path.read_text())
        for bad, message in [({}, "invalid baseline fields"),
                             (dict(good, roots=[]), "invalid baseline roots"),
                             (dict(good, observed=0), "invalid baseline inventory count"),
                             (dict(good, before=[{}]), "invalid baseline identity")]:
            state_path.write_text(json.dumps(bad))
            try:
                check(state_path)
            except ValueError as error:
                if message not in str(error):
                    raise
                print(f"CONTROL malformed baseline: REFUSED {error}")
                cases += 1
            else:
                raise ValueError("malformed baseline passed")
        state_path.unlink()
        try:
            check(state_path)
        except FileNotFoundError:
            print("CONTROL missing baseline: REFUSED cannot read baseline")
            cases += 1
        else:
            raise ValueError("missing baseline passed")
        for output, message in [("", "empty process inventory"), ("bad row", "malformed process inventory")]:
            with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, output, "")):
                try:
                    snapshot(run=subprocess.run)
                except ValueError as error:
                    if message not in str(error):
                        raise
                    print(f"CONTROL unreadable inventory: REFUSED {error}")
                    cases += 1
                else:
                    raise ValueError("invalid process inventory passed")
    print(f"SERVER-PROCESSES self-test: PASS cases={cases}")


def self_test():
    from unittest.mock import patch
    cases = 0
    root = "/fixture/job"
    state = {"version": 1, "roots": [root], "before": [], "observed": 1}
    good = "42 Thu Oct 15 12:00:00 2026 S /fixture/job/granary-server\n"
    def observed(output):
        run = lambda *args, **kwargs: subprocess.CompletedProcess([], 0, output, "")
        with patch("sys.platform", "darwin"):
            return snapshot(run=run)
    current, count = observed(good)
    if (len(survivors(state, current)), count) != (1, 1):
        raise ValueError("planted fixture passed")
    with patch("pathlib.Path.read_text", return_value=json.dumps(state)), patch(
            __name__ + ".snapshot", return_value=(current, count)):
        try:
            check(Path("baseline.json"))
        except ValueError as error:
            if "granary-server survived this job:" not in str(error) or "leaks=1" not in str(error):
                raise
            print(f"CONTROL planted fixture: REFUSED {error}")
            cases += 1
        else:
            raise ValueError("planted fixture passed check wiring")
    state["before"] = current
    if survivors(state, current):
        raise ValueError("preexisting fixture attributed to job")
    cases += 1
    state["before"] = []
    state["roots"] = [root + "/other"]
    if survivors(state, current):
        raise ValueError("foreign fixture attributed to job")
    cases += 1
    state["roots"] = [root]
    clean, count = observed("1 Thu Oct 15 12:00:00 2026 S /bin/sh\n")
    if survivors(state, clean) or count != 1:
        raise ValueError("clean fixture refused or inventory unobserved")
    with patch("pathlib.Path.read_text", return_value=json.dumps(state)), patch(
            __name__ + ".snapshot", return_value=(clean, count)):
        check(Path("baseline.json"))
    cases += 1
    for output, message in [("", "empty process inventory"), ("bad row", "malformed process inventory")]:
        try:
            observed(output)
        except ValueError as error:
            if message not in str(error):
                raise
            print(f"CONTROL inventory: REFUSED {error}")
            cases += 1
        else:
            raise ValueError("malformed inventory passed")
    for bad, message in [({}, "invalid baseline fields"),
                         (dict(state, roots=[]), "invalid baseline roots"),
                         (dict(state, observed=0), "invalid baseline inventory count"),
                         (dict(state, before=[{}]), "invalid baseline identity")]:
        try:
            validate(bad)
        except ValueError as error:
            if message not in str(error):
                raise
            print(f"CONTROL baseline: REFUSED {error}")
            cases += 1
        else:
            raise ValueError("malformed baseline passed")
    def unreadable(*args, **kwargs):
        raise subprocess.CalledProcessError(1, "ps")
    try:
        snapshot(run=unreadable)
    except subprocess.CalledProcessError:
        print("CONTROL ps failure: REFUSED process inventory failed")
        cases += 1
    else:
        raise ValueError("failed ps passed")
    with patch("pathlib.Path.read_text", side_effect=PermissionError("fixture")):
        try:
            check(Path("baseline.json"))
        except PermissionError:
            print("CONTROL baseline read failure: REFUSED cannot read baseline")
            cases += 1
        else:
            raise ValueError("unreadable baseline passed")
    # Linux observer controls exercise executable and start-tick reads separately.
    with patch("sys.platform", "linux"):
        run = lambda *args, **kwargs: subprocess.CompletedProcess([], 0, good, "")
        stat = "42 (granary-server) " + " ".join(["0"] * 19 + ["123"])
        with patch("pathlib.Path.read_text", return_value=stat):
            linux, count = snapshot(run=run, readlink=lambda _: root + "/granary-server")
        if (linux[0]["start"], count) != ("linux:123", 1):
            raise ValueError(f"wrong Linux identity: {linux}")
        cases += 1
        for site in ("executable", "start ticks"):
            def denied(_):
                raise PermissionError("fixture observation denied")
            with patch("pathlib.Path.read_text", side_effect=PermissionError("fixture observation denied")):
                try:
                    snapshot(run=run, readlink=denied if site == "executable" else lambda _: root + "/granary-server",
                             owner=lambda _: os.getuid())
                except PermissionError:
                    print(f"CONTROL Linux {site}: REFUSED observation denied")
                    cases += 1
                else:
                    raise ValueError(f"unreadable {site} passed")
        foreign, _ = snapshot(run=run, readlink=denied, owner=lambda _: os.getuid() + 1)
        if foreign:
            raise ValueError(f"another user's server was observed: {foreign}")
        print("CONTROL Linux foreign user: skipped another uid's unreadable server")
        cases += 1
        for changed, expected_signals in [(False, 1), (True, 0)]:
            row = linux[0]
            current = [dict(row, start="linux:124")] if changed else linux
            with patch("os.pidfd_open", return_value=17, create=True), patch("os.close") as closed, patch(
                    "signal.pidfd_send_signal", create=True) as sent, patch(
                    __name__ + ".snapshot", return_value=(current, 1)):
                cleanup([row])
                if (sent.call_count, closed.call_count) != (expected_signals, 1):
                    raise ValueError("pidfd identity control failed")
                if expected_signals and sent.call_args.args != (17, signal.SIGKILL):
                    raise ValueError("cleanup did not signal the pinned descriptor")
            cases += 1
    print(f"SERVER-PROCESSES fixture self-test: PASS cases={cases}")


BASELINE_ID = "server-process-baseline"
AFTER_BASELINE = "${{ always() && steps." + BASELINE_ID + ".outcome == 'success' }}"
BASELINE_HEADER = "      - name: record server process baseline\n"
# Pin ci.yml's literal guard body, including YAML indentation and its final LF,
# so it can only check permissions before the process baseline.
WORKSPACE_GUARD_SHA256 = "533eb2e7a5a4cf3f7dd4a7fa3ff9961d7d05301c5aae2bc97ac75a812bae7d7c"


@cache
def workflow_reader():
    """Load the shared workflow reader (check-fork-guard.py) once and reuse it."""
    import runpy

    return runpy.run_path(str(Path(__file__).with_name("check-fork-guard.py")))


def check_workspace_guard(block, job, guard_name):
    _, _, tail = block.partition(f"\n      - name: {guard_name}\n")
    guard, baseline, _ = tail.partition(BASELINE_HEADER)
    fields, run, body = guard.partition("        run: |\n")
    # The literal scalar clips trailing blank lines. Dedented YAML comments
    # after it are outside the scalar, while indented shell comments are data.
    lines = body.splitlines(keepends=True)
    while lines:
        content = lines[-1].lstrip(" ")
        indent = len(lines[-1]) - len(content)
        if not (content == "\n" and indent <= 10 or content.startswith("#") and indent < 10):
            break
        lines.pop()
    expected = "        id: workspace-guard\n" if job in {"test-macos", "fuse"} else ""
    if job == "test-macos":
        expected += "        timeout-minutes: 5\n"
    if (not baseline or not run or fields != expected
            or sha256("".join(lines).encode("utf-8")).hexdigest() != WORKSPACE_GUARD_SHA256):
        raise ValueError(f"unfamiliar workspace guard before server process baseline: {job}")


def workflow_wiring(text, *, weekly=False, public=False):
    fork_guard = workflow_reader()
    lines = fork_guard["uncommented"](text.replace("python3 -I ", "python3 "))
    blocks = fork_guard["jobs"](lines, "server process workflow")
    portable = {"test-macos"} if public and not weekly else set()
    jobs = {"test"} if weekly else {"test", "breakage", "crash-points", "publish-restart", "fuse"} | portable
    for job in jobs:
        parsed = fork_guard["workflow_job"](blocks.get(job, []))
        steps = fork_guard["job_steps"](parsed, f"server process steps must be a list of mappings: {job}")
        if job == "fuse":
            fork_guard["check_fuse_finalizer_working_directory"](lines, parsed, steps)
        before = 'python3 scripts/check-server-processes.py begin --state "$RUNNER_TEMP/server-processes.json" --root "$GITHUB_WORKSPACE" --root "$RUNNER_TEMP"'
        condition = "always()" if weekly else AFTER_BASELINE
        after = 'python3 scripts/check-server-processes.py check '
        after += '--cleanup ' if not weekly and job not in portable else ''
        after += '--state "$RUNNER_TEMP/server-processes.json"'
        begins = [step for step in steps if before in step.get("run", "")]
        finishes = [step for step in steps if after in step.get("run", "")]
        if len(begins) != 1 or len(finishes) != 1 or steps.index(begins[0]) >= steps.index(finishes[0]):
            raise ValueError(f"missing server process lifecycle steps: {job}")
        # Match the whole step so a condition cannot skip the baseline.
        baseline = {"name": "record server process baseline", "run": before}
        if not weekly:
            baseline["id"] = BASELINE_ID
        if begins[0] != baseline or finishes[0] != {
            "name": fork_guard["FUSE_SERVER_GATE"], "if": condition, "run": after,
        }:
            raise ValueError(f"conditional or unfamiliar server process steps: {job}")
        prefix = steps[:steps.index(baseline)]
        checkout = prefix[0].get("uses") if prefix else None
        guards = [] if weekly else [fork_guard["WORKSPACE_GUARD_NAME"]]
        if (not isinstance(checkout, str) or not checkout.startswith("actions/checkout@")
                or [step.get("name") for step in prefix[1:]] != guards):
            raise ValueError(f"server process baseline must precede job steps: {job}")
        if not weekly:
            # The YAML reader drops comments even inside literal shell bodies.
            start, end = fork_guard["job_span"](text, job)
            check_workspace_guard(text[start:end], job, fork_guard["WORKSPACE_GUARD_NAME"])
        # Only the macOS disk report can follow the check. Match the whole
        # step so later workloads cannot run under the report's name.
        suffix = steps[steps.index(finishes[0]) + 1:]
        if suffix and (job not in portable or suffix != [{
            "name": "record remaining workspace disk",
            "if": "always()",
            "run": 'df -h "$GITHUB_WORKSPACE" "$RUNNER_TEMP"',
        }]):
            raise ValueError(f"server process check must follow job workloads: {job}")
        if job == "fuse":
            fork_guard["check_fuse_finalizer_order"](steps)
    if any('scripts/check-server-processes.py check ' in line
           for job, block in blocks.items() if job not in jobs for line in block):
        raise ValueError("server process post-step has no baseline job")
    return jobs


def move_step_before(block, step, anchor, diagnostic):
    """Move one step's text to just before the anchor, refusing a missing step or anchor."""
    rest = block.replace(step, "", 1)
    if block.count(step) != 1 or rest.count(anchor) != 1:
        raise ValueError(diagnostic)
    return rest.replace(anchor, step + anchor, 1)


def append_workspace_guard_command(block):
    if block.count(BASELINE_HEADER) != 1:
        raise ValueError("expected one baseline immediately after the workspace guard")
    return block.replace(BASELINE_HEADER, "          ./scripts/stack.sh start\n" + BASELINE_HEADER)


def workflow_self_test(public=False):
    import re

    root = Path(__file__).resolve().parent.parent
    fork_guard = workflow_reader()
    cases = 0
    accepted = []

    def refused(bad, weekly, diagnostic):
        nonlocal cases
        try:
            workflow_wiring(bad, weekly=weekly, public=public)
        except ValueError as error:
            if str(error) != diagnostic:
                raise
            print(f"CONTROL workflow: REFUSED {error}")
            cases += 1
        else:
            accepted.append(diagnostic)

    for path in (root / ".github/workflows/ci.yml", root / ".github/workflows/macos-weekly.yml"):
        text = path.read_text()
        weekly = path.name == "macos-weekly.yml"
        condition = "always()" if weekly else AFTER_BASELINE
        jobs = workflow_wiring(text, weekly=weekly, public=public)
        cases += 1
        for job in sorted(jobs):
            start, end = fork_guard["job_span"](text, job)
            block = text[start:end]
            post = f'        if: {condition}\n        run: python3 -I scripts/check-server-processes.py'
            diagnostic = f"conditional or unfamiliar server process steps: {job}"
            baseline = BASELINE_HEADER
            controls = [
                (block.replace(post, post.replace("always()", "success()")), diagnostic),
                (block.replace(baseline, baseline + "        if: false\n"), diagnostic),
            ]
            if job == "breakage":
                prefix, _, _ = block.partition("    steps:\n")
                for malformed in ("[]", "[noop]", "noop"):
                    controls.append((prefix + f"    steps: {malformed}\n",
                                     f"server process steps must be a list of mappings: {job}"))
                malformed_checkout = re.sub(r"(?m)^      - uses: actions/checkout@[^\n]+",
                                            "      - uses: [noop]", block, count=1)
                controls.append((malformed_checkout, f"server process baseline must precede job steps: {job}"))
            if job == "fuse":
                prefix, steps_header, _ = block.partition("    steps:\n")
                if not steps_header:
                    raise ValueError("expected the FUSE steps block for the missing steps control")
                controls.append((prefix, "server process steps must be a list of mappings: fuse"))
            if not weekly:
                controls.append((block.replace(post, post.replace(condition, "always()")), diagnostic))
                controls.append((append_workspace_guard_command(block),
                                 f"unfamiliar workspace guard before server process baseline: {job}"))
            baseline_step = re.search(r"(?m)^" + baseline + r"(?:        .*\n)+", block)[0]
            finalizer = f"      - name: {fork_guard['FUSE_SERVER_GATE']}\n"
            moves = [(baseline_step, finalizer,
                      f"could not move server process baseline before the server process check: {job}",
                      f"server process baseline must precede job steps: {job}")]
            workload = {
                "test-macos": "      - run: cargo nextest run --profile ci --locked",
                "fuse": "      - name: stand the stack up, mount, read the sentinel, and run the fuse suite as root\n",
            }.get(job)
            if workload is not None:
                finalizer_step = re.search(r"(?m)^" + finalizer + r"(?:        .*\n)+", block)[0]
                moves.append((finalizer_step, workload,
                              f"could not move server process check before workload: {job}",
                              f"server process check must follow job workloads: {job}"))
            for step, anchor, move_diagnostic, diagnostic in moves:
                controls.append((move_step_before(block, step, anchor, move_diagnostic), diagnostic))
                try:
                    move_step_before(block.replace(anchor, ""), step, anchor, move_diagnostic)
                except ValueError as error:
                    if str(error) != move_diagnostic:
                        raise
                    print(f"CONTROL workflow move destination: REFUSED {error}")
                    cases += 1
                else:
                    raise ValueError(f"workflow control accepted a missing move destination: {job}")
            for altered, diagnostic in controls:
                refused(text[:start] + altered + text[end:], weekly, diagnostic)
        if not weekly:
            # The FUSE finalizers inherit workflow run defaults from either
            # side of the jobs block.
            defaults = "defaults:\n  run:\n    working-directory: .github\n"
            for bad in (text.replace("\njobs:\n", "\n" + defaults + "jobs:\n", 1), text + defaults):
                refused(bad, weekly, "FUSE finalizers must run from the checkout root")
    if accepted:
        raise ValueError("accepted invalid workflow: " + ", ".join(accepted))
    print(f"SERVER-PROCESSES workflow self-test: PASS cases={cases}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("begin", "check", "self-test", "live-self-test"))
    parser.add_argument("--state", type=Path)
    parser.add_argument("--cleanup", action="store_true")
    parser.add_argument("--public", action="store_true", help="verify the public mixed-platform workflow wiring")
    parser.add_argument("--root", action="append", default=[])
    args = parser.parse_args()
    if args.cleanup and args.mode != "check":
        parser.error("--cleanup requires check")
    if args.mode in ("self-test", "live-self-test"):
        if args.state or args.root:
            parser.error("self-test accepts no state or roots")
        if args.mode == "self-test":
            self_test()
            workflow_self_test(args.public)
        else:
            live_self_test()
    elif args.state is None or (args.mode == "begin") != bool(args.root):
        parser.error("begin requires --state and --root; check requires only --state")
    elif args.mode == "begin":
        begin(args.state, args.root)
    else:
        check(args.state, reap=args.cleanup)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"SERVER-PROCESSES: REFUSED {error}", file=sys.stderr)
        sys.exit(1)
