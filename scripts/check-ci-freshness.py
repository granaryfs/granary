#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Read-only evidence that a completed full main CI run is at most 26h old."""
import argparse
import ast
import copy
from contextlib import redirect_stderr
import io
from datetime import datetime, timedelta, timezone
import json
import os
import re
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from time import monotonic
from urllib.parse import urlencode

# The condition required by check-fork-guard.py on private runners. It is
# true for every event the freshness alarm counts.
FORK_GUARD = ("github.event_name != 'pull_request'"
              " || github.event.pull_request.head.repo.full_name == github.repository")


# Deferred workers run on every event other than pull_request.
FULL_WORKER_IF = "github.event_name != 'pull_request'"


def read_worker_groups(worker_source):
    """Read the literal quick and full worker groups without executing the verdict script."""
    try:
        tree = ast.parse(Path(worker_source).read_text())
    except SyntaxError as exc:
        raise ValueError("malformed WORKERS declaration") from exc
    declarations = []
    for statement in tree.body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
            targets = [statement.target]
        else:
            continue
        if any(isinstance(node, ast.Name) and node.id == "WORKERS" and isinstance(node.ctx, ast.Store)
               for target in targets for node in ast.walk(target)):
            declarations.append(statement)
    if len(declarations) != 1:
        raise ValueError("WORKERS must have exactly one declaration")
    declaration, = declarations
    if (not isinstance(declaration, ast.Assign)
            or not any(isinstance(target, ast.Name) and target.id == "WORKERS" for target in declaration.targets)
            or not isinstance(declaration.value, ast.Dict)):
        raise ValueError("malformed WORKERS declaration")
    try:
        groups = ast.literal_eval(declaration.value)
    except (TypeError, ValueError) as exc:
        raise ValueError("malformed WORKERS declaration") from exc
    if (len(declaration.value.keys) != len(groups) or set(groups) != {"quick", "full"}
            or any(not isinstance(group, tuple) for group in groups.values())):
        raise ValueError("malformed WORKERS declaration")
    worker_ids(groups["quick"] + groups["full"])
    if {worker_id(name) for name in groups["quick"]} & {worker_id(name) for name in groups["full"]}:
        raise ValueError("WORKERS cannot split a job between quick and full")
    return groups


def _declared_workers(worker_source):
    """Read the complete set of check names for a full CI run."""
    groups = read_worker_groups(worker_source)
    return set(groups["quick"] + groups["full"])


def worker_id(name):
    """Return the job ID from a check name, including matrix and reusable checks."""
    return name.split(" (", 1)[0].split(" / ", 1)[0]


def worker_ids(names):
    """Validate check names and collapse matrix partitions to their job IDs."""
    if (not isinstance(names, tuple) or not names
            or any(not isinstance(name, str) or (name != "candidate-identity / verify" and not re.fullmatch(r"[a-z][a-z0-9-]*(?: \([^()\n]+\))?", name))
                   for name in names)):
        raise ValueError("worker inventory must contain check names of the form <id> or <id> (…)")
    ids = tuple(worker_id(name) for name in names)
    singletons = [job for job in ids if job not in {"test", "test-macos"}]
    if len(set(names)) != len(names) or len(set(singletons)) != len(singletons):
        raise ValueError("worker inventory must name distinct workers")
    mac = {name for name, job in zip(names, ids) if job == "test-macos"}
    if mac != {f"test-macos ({i})" for i in (1, 2, 3)}:
        raise ValueError("worker inventory differs from the macOS partition inventory")
    linux = {name for name, job in zip(names, ids) if job == "test"}
    if linux != {f"test ({i})" for i in (1, 2)}:
        raise ValueError("worker inventory differs from the Linux partition inventory")
    return tuple(dict.fromkeys(ids))


WORKER_SOURCE = Path(__file__).with_name("ci-job-results.py")
LINUX_NEXTEST = (
    'run: cargo nextest run --profile ci --locked --features granary-artifact-distribution/nix-release '
    '--partition "hash:$PARTITION/2" --no-tests fail')
NIX_CLIPPY = "run: cargo clippy --locked -p granary-artifact-distribution --all-targets --features nix-release"
LINUX_NIX_CLIPPY = NIX_CLIPPY + "\n        timeout-minutes: 15"
MAC_NIX_CLIPPY = NIX_CLIPPY + "\n        if: matrix.partition == 2\n        timeout-minutes: 15"
LINUX_DEFAULT_CLIPPY = "run: cargo clippy --workspace --all-targets\n        timeout-minutes: 15"
MAC_DEFAULT_CLIPPY = (
    "run: cargo clippy --locked --workspace --all-targets\n"
    "        if: matrix.partition == 3\n        timeout-minutes: 15")
NIX_FEATURE = " --features granary-artifact-distribution/nix-release"
DOC = "run: cargo doc --locked --workspace --no-deps"
DOC_SETTINGS = '\n        timeout-minutes: 15\n        env: { RUSTDOCFLAGS: "-D warnings" }'
DEFAULT_DOC = DOC + DOC_SETTINGS
NIX_DOC = DOC + NIX_FEATURE + DOC_SETTINGS
NIX_MSRV = r"""name: check workspace on MSRV
        if: ${{ !cancelled() && steps.workspace-guard.outcome == 'success' }}
        timeout-minutes: 15
        env:
          RUSTUP_TOOLCHAIN: ${{ steps.msrv.outputs.MSRV }}
          CARGO_BUILD_WARNINGS: warn
        run: |
          [[ $RUSTUP_TOOLCHAIN =~ ^1\.[0-9]+\.0$ ]] || { echo "invalid MSRV toolchain: '$RUSTUP_TOOLCHAIN'" >&2; exit 1; }
          cargo check --workspace --locked --features granary-artifact-distribution/nix-release"""
LINUX_METRICS = r"""name: Require the Linux metrics listener rows
        if: matrix.partition == 1
        run: |
          listing=$(cargo nextest list --locked -p granary-net -p granary-cli -p granary-client -p granary-artifact-distribution --features granary-artifact-distribution/nix-release -E 'test(metrics_linux_)')
          for anchor in \
            'metrics_listener::tests::metrics_linux_tls_head_byte_cap_with_controlled_reads' \
            'metrics_listener::tests::metrics_linux_occupied_and_free_ipv4_ipv6' \
            'metrics_listener::tests::metrics_linux_fifth_connection_closes_and_cancellation_drains' \
            'attach::metrics_export::tests::metrics_linux_occupied_degrades_and_invalid_configuration_refuses' \
            'metrics::tests::metrics_linux_stalled_snapshot_allows_recording_collection_and_cancellation'; do
            printf '%s\n' "$listing" | grep -Eq "^[^[:space:]]+ ${anchor}$"
          done"""
DOCTEST = "run: cargo test --doc --locked" + NIX_FEATURE
LINUX_DOCTEST = DOCTEST + "\n        if: matrix.partition == 2"
MAC_DOCTEST = DOCTEST + "\n        if: matrix.partition == 1"

# Workflow-level and job-level env, as exact text once line endings are read
# as LF and comment and blank lines at the end of a block are dropped. Any
# other env at those levels, or a change to these, refuses: such env reaches
# every step, including the pinned test steps below, without changing their
# text.
WORKFLOW_ENV = (
    "  CARGO_BUILD_WARNINGS: deny        # covers clippy too; cache-safe\n"
    "  CARGO_PROFILE_DEV_DEBUG: line-tables-only\n"
    "  CARGO_PROFILE_TEST_DEBUG: line-tables-only\n"
    "  CARGO_INCREMENTAL: \"0\"\n")
JOB_ENV = {
    "fuse": (
        "      GRAN_CI_ID: ${{ github.run_id }}-${{ github.run_attempt }}\n"
        "      GRAN_CI_RUN: /run/gran-ci/${{ github.run_id }}-${{ github.run_attempt }}\n"
        "      GRAN_CI_MOUNT: /run/gran-ci/${{ github.run_id }}-${{ github.run_attempt }}/mnt\n"
        "      GRAN_CI_POSIX: /var/tmp/gran-ci-posix/${{ github.run_id }}-${{ github.run_attempt }}\n"),
}


def timestamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamp lacks timezone")
    return result


def pages(command, key):
    result = subprocess.run(["gh", "api", command, "--paginate", "--slurp"],
                            check=True, capture_output=True, text=True, timeout=20)
    data = json.loads(result.stdout)
    if not isinstance(data, list) or not data:
        raise ValueError("unreadable API pages")
    count = data[0]["total_count"]
    if not isinstance(count, int) or isinstance(count, bool) or count < 0 or any(not isinstance(page[key], list) for page in data):
        raise ValueError("unreadable API inventory")
    rows = [row for page in data for row in page[key]]
    if len(rows) != count or any(page["total_count"] != count for page in data):
        raise ValueError("truncated API history")
    return rows


def run_jobs(repo, run):
    attempt = run["run_attempt"]
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise ValueError("unreadable workflow run attempt")
    # Attempt-specific jobs cannot borrow completed workers from an older
    # attempt when only failed jobs or the aggregate were rerun.
    return pages(f"repos/{repo}/actions/runs/{run['id']}/attempts/{attempt}/jobs?per_page=100", "jobs")


def inventory(workflow, workers, worker_source=None, public=False):
    """Check the workflow declares the complete full-run job and test inventory."""
    # Read only the small schema used by this workflow; unfamiliar worker or
    # matrix declarations refuse instead of assuming coverage.
    text = Path(workflow).read_text()
    if not text.endswith("\n"):
        raise ValueError("ci.yml must end with a newline")
    # read_text() already reads CR and CRLF as LF. YAML and the fork guard also
    # break lines at NEL, LS and PS; every pin here reads LF lines, so any
    # other line break str.splitlines() knows refuses.
    if text.splitlines() != text.split("\n")[:-1]:
        raise ValueError("ci.yml must use LF line breaks only")
    head, section = text.split("\njobs:\n", 1)
    head += "\n"
    blocks = re.split(r"(?m)^  ([a-z][a-z0-9-]*):[^\n]*\n", section)
    jobs = dict(zip(blocks[1::2], blocks[2::2]))
    ids = {worker_id(name) for name in workers}
    # Only self-tests inject a worker source to compare with the default inventory.
    if worker_source is not None and _declared_workers(worker_source) != workers:
        raise ValueError("WORKERS inventory differs from the default declaration")
    needs = re.search(r"(?m)^    needs: \[([^\]]+)\]", jobs["ci-green"])
    if (set(jobs) != ids | {"ci-green"} or needs is None
            or {value.strip() for value in needs[1].split(",")} != ids):
        raise ValueError("worker inventory differs from ci.yml")
    full_only = set()
    if public:
        groups = read_worker_groups(worker_source or WORKER_SOURCE)
        full_only = {worker_id(name) for name in groups["full"]}
    for name in ids:
        job = jobs[name]
        # A more-indented line after `if:` folds into the condition
        # (`FORK_GUARD || true`), so the guard must end its condition.
        conditions = re.findall(r"(?m)^    if:(.*)\n((?:[ \t]*(?:#.*)?\n)*)(     )?", job)
        expected = [(" " + FORK_GUARD, "")] if not public else []
        if name in full_only:
            expected = [(" " + FULL_WORKER_IF, "")]
        if public and re.search(r"(?m)^    needs[ \t]*:", job):
            raise ValueError("public worker must run independently")
        if [(text, more) for text, _, more in conditions] != expected:
            raise ValueError("conditional worker cannot establish full coverage")
        if public:
            if name == "candidate-identity":
                if job.strip() != "permissions: {}\n    uses: ./.github/workflows/public-ci-candidate.yml":
                    raise ValueError("candidate identity must use the exact relative witness")
            elif re.findall(r"(?m)^    runs-on: (.*)$", job) != ["macos-26" if name == "test-macos" else "ubuntu-24.04"]:
                raise ValueError("public worker runner differs")
    # nextest reads several settings from NEXTEST_* variables ahead of the
    # profile. NEXTEST_RETRIES would override retries = 0 in a pinned step
    # that it reaches: from workflow or job env, or from a GITHUB_ENV write in
    # an earlier step of the job. This does not work out what a variable
    # reaches: ci.yml needs none of them, so every such name refuses.
    if re.search(r"(?i)nextest_", text):
        raise ValueError("ci.yml must not set NEXTEST_* variables")
    # A double-quoted key may spell any name with escapes ("\\x4eEXTEST_..."),
    # which the scans above and below would not see.
    if re.search(r"""(?m)(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)"[^"\n]*\\[^"\n]*"[ \t]*:""", text):
        raise ValueError("ci.yml must not use escapes in quoted keys")
    # Workflow env reaches every job; a top-level key after jobs: would be
    # read as workflow-level by GitHub but not by the pins here.
    if re.search(r"(?m)^[^\s#]", section):
        raise ValueError("ci.yml must not declare top-level keys after jobs")
    if block(head, "", ("env", "'env'", '"env"')) != [("", WORKFLOW_ENV)]:
        raise ValueError("workflow env differs from the pinned inventory")
    for name, job in jobs.items():
        if block(job, "    ", ("env", "'env'", '"env"')) != ([("", JOB_ENV[name])] if name in JOB_ENV else []):
            raise ValueError("job-level env differs from the pinned inventory")
        strategies = re.findall(r"""(?m)^    (?:strategy|'strategy'|"strategy")[ \t]*:(.*)$""", job)
        # Only the two test jobs use strategies. Refuse unfamiliar forms, including inline
        # strategies that the block-matrix parser below cannot inspect.
        if strategies != ([""] if name in {"test", "test-macos"} else []):
            raise ValueError("matrix inventory differs from ci.yml")
    lint = steps(jobs["lint"])
    if DEFAULT_DOC not in lint or NIX_DOC not in lint:
        raise ValueError("lint rustdoc step differs from ci.yml")
    if NIX_MSRV not in lint:
        raise ValueError("MSRV check step differs from ci.yml")
    if LINUX_DEFAULT_CLIPPY not in lint or LINUX_NIX_CLIPPY not in lint:
        raise ValueError("Linux clippy step differs from ci.yml")
    linux = jobs["test"]
    if block(linux, "    ", ("strategy",)) != [("", "      fail-fast: false\n      matrix:\n        partition: [1, 2]\n")]:
        raise ValueError("Linux matrix inventory differs from ci.yml")
    if suites(linux) != [
            LINUX_NEXTEST + '\n'
            '        env:\n'
            '          PARTITION: ${{ matrix.partition }}',
            LINUX_DOCTEST]:
        raise ValueError("Linux partition test steps differ from ci.yml")
    process_check = runpy.run_path(str(Path(__file__).with_name("check-server-processes.py")))
    server_gate = process_check["workflow_reader"]()["FUSE_SERVER_GATE"]
    # Each leg's other gates: a changed condition could drop a gate from both legs.
    if step_conditions(linux) != [
            ("name: verify local xtask runner contract", "matrix.partition == 1"),
            ("name: Require the Linux metrics listener rows", "matrix.partition == 1"),
            ("name: Self-test the resolved licence gate", "matrix.partition == 2"),
            ("run: python3 -I scripts/check-licence-resolved.py", "matrix.partition == 2"),
            (DOCTEST, "matrix.partition == 2"),
            (f"name: {server_gate}", process_check["AFTER_BASELINE"])]:
        raise ValueError("Linux leg assignment differs from ci.yml")
    if LINUX_METRICS not in steps(linux):
        raise ValueError("Linux metrics step differs from ci.yml")
    mac = jobs["test-macos"]
    if block(mac, "    ", ("strategy",)) != [("", "      fail-fast: false\n      matrix:\n        partition: [1, 2, 3]\n")]:
        raise ValueError("macOS matrix inventory differs from ci.yml")
    mac_steps = steps(mac)
    if MAC_DEFAULT_CLIPPY not in mac_steps or MAC_NIX_CLIPPY not in mac_steps:
        raise ValueError("macOS clippy step differs from ci.yml")
    if suites(mac) != [
            'run: cargo nextest run --profile ci --locked --features granary-artifact-distribution/nix-release '
            '--partition "hash:$PARTITION/3" --no-tests fail\n'
            '        env:\n'
            '          PARTITION: ${{ matrix.partition }}',
            MAC_DOCTEST]:
        raise ValueError("macOS partition test steps differ from ci.yml")
    # The pins above read canonical keys only, so every mode refuses the rest.
    process_check["workflow_reader"]()["check_canonical_keys"]("ci.yml", text)
    if public:
        process_check["workflow_wiring"](text, public=True)


def steps(job):
    """A comment after a step belongs to the next one."""
    return [without_trailing_comments(step).rstrip() for step in job.split("\n      - ")[1:]]


def suites(job):
    """The nextest and doctest steps of a job."""
    return [step for step in steps(job) if "cargo nextest run" in step or "cargo test --doc" in step]


def step_conditions(job):
    """(first line, condition) of each step that has a step-level condition.

    The first key of a step follows its `- ` marker, so it is read at the same
    indent as the rest. A more-indented line after `if:` would fold into the
    condition (`== 2 && false`), so it refuses, as for a job-level `if:`.
    Only the lowercase `if:` key is read. `inventory` refuses keys that are
    not lowercase and quoted and explicit keys in every mode, through the
    shared workflow reader; the fork guard in the same `gates` job also refuses
    bare `-` entries, anchors and tags. Like every pin here, it
    matches text to catch an accidental change, not a crafted one (such as
    step-like text inside a block scalar): ci.yml is a trusted gate, so any
    change to it lands only through an owner-pinned exception.
    """
    found = []
    for step in job.split("\n      - ")[1:]:
        lines = ("        " + step).split("\n")
        for index, line in enumerate(lines):
            match = re.fullmatch(r"        if[ \t]*:[ \t]*(.*)", line)
            if match is None:
                continue
            following = [rest for rest in lines[index + 1:] if rest.strip() and not rest.lstrip().startswith("#")]
            if following and re.match(r"         |\t", following[0]):
                raise ValueError("a step condition continues on another line")
            found.append((step.split("\n", 1)[0], match[1]))
    return found


def without_trailing_comments(text):
    """Text without its final comment and blank lines, which carry no YAML."""
    lines = text.splitlines(keepends=True)
    while lines and (not lines[-1].strip() or lines[-1].lstrip().startswith("#")):
        lines.pop()
    return "".join(lines)


def block(text, indent, keys):
    """(inline value, block body) for each key at this indent.

    The body runs to the next key at that indent, so a comment line there does
    not end it: an `exclude:` after a comment stays in the body. Comment and
    blank lines at the very end carry no YAML and are dropped.
    """
    spelled = "|".join(re.escape(key) for key in keys)
    found = []
    for inline, body in re.findall(rf"(?ms)^{indent}(?:{spelled})[ \t]*:([^\n]*)\n(.*?)(?=^{indent}[^\s#]|\Z)", text):
        found.append((inline, without_trailing_comments(body)))
    return found


def full_evidence(run, jobs, now, workers):
    """Check that the complete main CI attempt finished within the freshness window."""
    if (run["path"] != ".github/workflows/ci.yml" or run["head_branch"] != "main"
            or run["event"] not in {"push", "schedule", "workflow_dispatch"}
            or run["status"] != "completed" or run["conclusion"] not in {"success", "failure"}):
        return False
    names = [job["name"] for job in jobs]
    if set(names) != workers | {"ci-green"} or len(names) != len(set(names)):
        return False
    finishes = []
    for job in jobs:
        if (job["status"] != "completed" or job["conclusion"] not in {"success", "failure", "timed_out"}
                or job["head_sha"] != run["head_sha"] or not job["steps"]
                or any(step["status"] != "completed"
                       for step in job["steps"])
                or not any(step["conclusion"] in {"success", "failure"} for step in job["steps"])):
            return False
        finishes.append(timestamp(job["completed_at"]))
    finished = max(finishes)
    return now - timedelta(hours=26) <= finished <= now


def cutoff(now):
    # Two hours beyond the 26h completion window allow a full run to finish.
    return now - timedelta(hours=28)


def recent_runs(repo, now):
    query = urlencode(dict(branch="main", per_page=100,
                           created=">=" + cutoff(now).isoformat()))
    return pages(f"repos/{repo}/actions/workflows/ci.yml/runs?{query}", "workflow_runs")


def check(runs, jobs_for, now, workers):
    deadline = monotonic() + 180
    # GitHub returns newest-created runs first. Do not fetch old attempts.
    for run in runs:
        if timestamp(run["created_at"]) < cutoff(now):
            break
        if monotonic() >= deadline:
            raise ValueError("freshness query budget exhausted; no completed full main CI")
        if (run["path"] == ".github/workflows/ci.yml" and run["head_branch"] == "main"
                and run["event"] in {"push", "schedule", "workflow_dispatch"}
                and run["status"] == "completed" and run["conclusion"] in {"success", "failure"}):
            if full_evidence(run, jobs_for(run), now, workers):
                print(f"fresh full CI: {run['conclusion']} {run['head_sha']} {run['html_url']}")
                return
    raise ValueError("no completed full main ci.yml run within 26 hours")


def self_test(workers):
    """Check freshness, GitHub responses and the full worker inventory."""
    from unittest.mock import patch

    now = datetime(2026, 1, 3, tzinfo=timezone.utc)
    run = dict(id=1, run_attempt=1, path=".github/workflows/ci.yml", head_branch="main", event="schedule",
               created_at=now.isoformat(), status="completed", conclusion="success", head_sha="a" * 40, html_url="https://example.invalid/run/1")
    jobs = [dict(name=name, status="completed", conclusion="success", head_sha=run["head_sha"],
                 completed_at=now.isoformat(), steps=[dict(status="completed", conclusion="success")])
            for name in sorted(workers | {"ci-green"})]
    cases = 0

    def refused(label, operation, message):
        nonlocal cases
        try:
            operation()
        except ValueError as exc:
            if message not in str(exc):
                raise RuntimeError(f"{label}: got {str(exc)!r}, expected {message!r}") from exc
        else:
            raise RuntimeError(f"{label}: accepted, expected {message!r}")
        cases += 1
        print(f"freshness self-test: {label} refused PASS")

    def case(label, change, want, diagnostic="no completed full main ci.yml run within 26 hours"):
        nonlocal cases
        cases += 1
        r, j = copy.deepcopy(run), copy.deepcopy(jobs)
        change(r, j)
        try:
            check([r], lambda _: j, now, workers)
        except ValueError as exc:
            if want or diagnostic not in str(exc):
                raise RuntimeError(label) from exc
        else:
            if not want:
                raise RuntimeError(label)
        print(f"freshness self-test: {label} PASS")

    case("fresh success", lambda r, j: None, True)
    case("fresh failed full run", lambda r, j: (r.update(conclusion="failure"), j[0].update(conclusion="failure")), True)
    case("failed worker with trailing skipped steps", lambda r, j: (
        r.update(conclusion="failure"), j[0].update(conclusion="failure", steps=[
            dict(status="completed", conclusion="failure"), dict(status="completed", conclusion="skipped")])), True)
    case("timed-out worker with cancelled trailing step", lambda r, j: (
        r.update(conclusion="failure"), j[0].update(conclusion="timed_out", steps=[
            dict(status="completed", conclusion="success"), dict(status="completed", conclusion="cancelled")])), True)
    for hours, want in [(26, True), (26.0001, False), (27, False)]:
        case(f"age {hours}h", lambda r, j, h=hours: [job.update(completed_at=(now-timedelta(hours=h)).isoformat()) for job in j], want)
    for field, value in [("event", "pull_request"), ("head_branch", "topic"), ("path", ".github/workflows/other.yml"),
                         ("conclusion", "cancelled"), ("conclusion", "skipped"), ("status", "in_progress")]:
        case(f"wrong {field} {value}", lambda r, j, f=field, v=value: r.update({f: v}), False)
    case("partial inventory", lambda r, j: j.pop(), False)
    case("extra successful worker", lambda r, j: j.append(dict(j[0], name="extra-worker")), False)
    case("substituted worker", lambda r, j: j[0].update(name="other"), False)
    case("missing second macOS partition", lambda r, j: j.remove(next(job for job in j if job["name"] == "test-macos (2)")), False)
    case("missing second Linux partition", lambda r, j: j.remove(next(job for job in j if job["name"] == "test (2)")), False)
    case("duplicate worker", lambda r, j: j.append(j[0]), False)
    for value in ["cancelled", "skipped"]:
        case(f"worker {value}", lambda r, j, v=value: j[0].update(conclusion=v), False)
    case("wrong worker head", lambda r, j: j[0].update(head_sha="b"*40), False)
    for label, runs, getter, message in [
            ("absent", [], lambda _: [], "no completed"),
            ("unreadable API", [run], lambda _: (_ for _ in ()).throw(ValueError("unreadable API")), "unreadable API")]:
        cases += 1
        try:
            check(runs, getter, now, workers)
        except ValueError as exc:
            if message not in str(exc):
                raise RuntimeError(label) from exc
        else:
            raise RuntimeError(label)
        print(f"freshness self-test: {label} PASS")
    with tempfile.TemporaryDirectory(prefix="freshness-fixture-") as tmp:
        root = Path(tmp)
        stub = root / "gh"
        stub.write_text('#!/usr/bin/env python3\nimport os, sys\nif os.environ.get("FRESHNESS_ST_ENDPOINT") and sys.argv[2] != os.environ["FRESHNESS_ST_ENDPOINT"]: raise SystemExit(42)\nprint(os.environ["FRESHNESS_ST_PAGE"])\n')
        stub.chmod(0o755)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = tmp + os.pathsep + old_path
        try:
            for label, payload, want in [
                ("paginated API", [{"total_count": 2, "jobs": [1]}, {"total_count": 2, "jobs": [2]}], True),
                ("truncated API", [{"total_count": 2, "jobs": [1]}], False),
                ("unreadable API page", {}, False),
                ("unreadable JSON", "bad JSON", False)]:
                cases += 1
                os.environ["FRESHNESS_ST_PAGE"] = payload if isinstance(payload, str) else json.dumps(payload)
                try:
                    result = pages("fixture", "jobs")
                except ValueError as exc:
                    if want or not any(word in str(exc) for word in ["truncated", "unreadable", "Expecting value"]):
                        raise RuntimeError(label) from exc
                else:
                    if not want or result != [1, 2]:
                        raise RuntimeError(label)
                print(f"freshness self-test: {label} PASS")
            cases += 1
            os.environ["FRESHNESS_ST_PAGE"] = json.dumps([{"total_count": 1001, "workflow_runs": [{"id": i} for i in range(1000)]}])
            try:
                pages("fixture", "workflow_runs")
            except ValueError as exc:
                if "truncated API history" not in str(exc):
                    raise
            else:
                raise RuntimeError("lifetime run cap silently accepted")
            print("freshness self-test: lifetime 1000-result cap refuses truncated API history PASS")
            cases += 1
            os.environ["FRESHNESS_ST_PAGE"] = json.dumps([{"total_count": 0, "workflow_runs": []}])
            error = io.StringIO()
            with patch.object(sys, "argv", [sys.argv[0]]), patch.dict(os.environ, GITHUB_REPOSITORY="fixture/repo"), redirect_stderr(error):
                if main() != 1 or "no completed full main ci.yml run within 26 hours" not in error.getvalue():
                    raise RuntimeError("alarm must exit failed, not wait for cancellation")
            print("freshness self-test: empty-window CLI exits 1 with freshness diagnostic PASS")
            cases += 1
            os.environ["FRESHNESS_ST_PAGE"] = json.dumps([{"total_count": 1, "workflow_runs": [run]}])
            os.environ["FRESHNESS_ST_ENDPOINT"] = "repos/fixture/repo/actions/workflows/ci.yml/runs?branch=main&per_page=100&created=%3E%3D2026-01-01T20%3A00%3A00%2B00%3A00"
            if recent_runs("fixture/repo", now) != [run]:
                raise RuntimeError("unbounded run history")
            print("freshness self-test: creation-window query excludes lifetime history PASS")
            cases += 1
            os.environ["FRESHNESS_ST_PAGE"] = json.dumps([{"total_count": 2, "jobs": [1, 2]}])
            os.environ["FRESHNESS_ST_ENDPOINT"] = "repos/fixture/repo/actions/runs/1/attempts/2/jobs?per_page=100"
            if run_jobs("fixture/repo", dict(id=1, run_attempt=2)) != [1, 2]:
                raise RuntimeError("wrong attempt jobs")
            print("freshness self-test: jobs belong to the exact run attempt PASS")
        finally:
            os.environ.pop("FRESHNESS_ST_ENDPOINT", None)
            os.environ["PATH"] = old_path
            os.environ.pop("FRESHNESS_ST_PAGE", None)
        text = Path(".github/workflows/ci.yml").read_text()
        fixture = root / "ci.yml"
        fixture.write_text(text)
        inventory(fixture, workers)
        for label, replacement, message in [
                ("new worker", text + "\n  extra-worker:\n    runs-on: linux\n", "worker inventory"),
                ("missing worker", re.sub(r"(?ms)^  purity:.*?(?=^  [a-z][a-z0-9-]*:)", "", text), "worker inventory"),
                ("missing need", text.replace("needs: [lint, test,", "needs: [test,"), "worker inventory"),
                ("missing needs declaration", re.sub(r"(?m)^    needs: \[.*\]\n", "", text), "worker inventory"),
                ("conditional worker", text.replace("  lint:\n", "  lint:\n    if: false\n"), "conditional worker"),
                ("unguarded worker", text.replace("  lint:\n    if: " + FORK_GUARD + "\n", "  lint:\n"), "conditional worker"),
                ("altered fork guard", text.replace("  lint:\n    if: " + FORK_GUARD, "  lint:\n    if: github.event_name != 'pull_request'"),
                 "conditional worker"),
                ("continued fork guard", text.replace("  lint:\n    if: " + FORK_GUARD + "\n",
                                                      "  lint:\n    if: " + FORK_GUARD + "\n      || true\n"),
                 "conditional worker"),
                ("matrix changed", text.replace("partition: [1, 2]\n", "partition: [1, 2, 3]\n"), "matrix inventory"),
                ("matrix missing", text.replace("      matrix:\n", "      # matrix:\n"), "Linux matrix inventory"),
                ("matrix on another worker", text.replace("  lint:\n", "  lint:\n    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n"), "matrix inventory differs"),
                ("tab before a strategy colon", text.replace("  lint:\n", "  lint:\n    strategy\t:\n      matrix:\n        os: [ubuntu-24.04]\n"),
                 "matrix inventory differs"),
                ("inline matrix on ci-green", text.replace("    needs: [lint,", "    strategy: {matrix: {os: [ubuntu-24.04]}}\n    needs: [lint,"), "matrix inventory differs"),
                ("comment before Linux matrix exclude", text.replace(
                    "partition: [1, 2]\n", "partition: [1, 2]\n    # comment\n        exclude:\n          - partition: 2\n"),
                 "Linux matrix inventory differs"),
                ("job-level env on a worker", text.replace("  test-macos:\n", "  test-macos:\n    env: { CARGO_TERM_COLOR: always }\n"),
                 "job-level env differs"),
                ("quoted job-level env key", text.replace("  lint:\n", "  lint:\n    'env':\n      CARGO_TERM_COLOR: always\n"),
                 "job-level env differs"),
                ("double-quoted job-level env key", text.replace("  lint:\n", '  lint:\n    "env" : {CARGO_TERM_COLOR: always}\n'),
                 "job-level env differs"),
                ("pinned job env value changed", text.replace(
                    "GRAN_CI_MOUNT: /run/gran-ci/${{ github.run_id }}-${{ github.run_attempt }}/mnt", "GRAN_CI_MOUNT: /tmp/mnt"),
                 "job-level env differs"),
                ("pinned job env key added", text.replace("      GRAN_CI_ID:", "      RUSTFLAGS: -Cdebuginfo=0\n      GRAN_CI_ID:"),
                 "job-level env differs"),
                ("job-level NEXTEST env", text.replace("  test-macos:\n", "  test-macos:\n    env: { NEXTEST_RETRIES: '5' }\n"), "NEXTEST_"),
                ("quoted step NEXTEST key", text.replace(
                    "          PARTITION: ${{ matrix.partition }}", "          PARTITION: ${{ matrix.partition }}\n          'NEXTEST_RETRIES': 5"),
                 "NEXTEST_"),
                ("workflow-level NEXTEST env", text.replace("env:\n  CARGO_BUILD_WARNINGS", "env:\n  NEXTEST_RETRIES: '5'\n  CARGO_BUILD_WARNINGS"),
                 "NEXTEST_"),
                ("escaped NEXTEST key in a flow env", text.replace(
                    "  lint:\n", "  lint:\n    env: { \"\\x4eEXTEST_RETRIES\": '5' }\n"), "escapes in quoted keys"),
                ("escaped NEXTEST key in the workflow env", text.replace(
                    "  CARGO_INCREMENTAL: \"0\"\n", "  CARGO_INCREMENTAL: \"0\"\n  \"\\x4eEXTEST_RETRIES\": '5'\n"), "escapes in quoted keys"),
                ("escaped job env key", text.replace("  lint:\n", '  lint:\n    "\\x65nv":\n      CARGO_TERM_COLOR: always\n'),
                 "escapes in quoted keys"),
                ("workflow env moved after jobs", text.replace("env:\n" + WORKFLOW_ENV, "", 1) + "env:\n" + WORKFLOW_ENV,
                 "top-level keys after jobs"),
                ("workflow env changed", text.replace("  CARGO_BUILD_WARNINGS: deny", "  CARGO_BUILD_WARNINGS: allow"),
                 "workflow env differs"),
                ("no final newline", text.rstrip("\n"), "must end with a newline"),
                ("tab before a job env colon", text.replace("  lint:\n", "  lint:\n    env\t: {CARGO_TERM_COLOR: always}\n"),
                 "job-level env differs"),
                *((f"{spelling} step condition in the test job", text.replace(
                    "      - name: process cleanup controls\n",
                    f"      - name: process cleanup controls\n        {spelling}: false\n", 1), message)
                  for spelling, message in (("If", "step keys must be lowercase: If"),
                                            ("'if'", "a quoted or explicit key"),
                                            ('"if"', "a quoted or explicit key"))),
                ("NEXTEST through GITHUB_ENV", text.replace(
                    "      - " + LINUX_NEXTEST,
                    '      - run: echo NEXTEST_RETRIES=5 >> "$GITHUB_ENV"\n      - ' + LINUX_NEXTEST, 1),
                 "NEXTEST_")]:
            fixture.write_text(replacement)
            refused(label, lambda: inventory(fixture, workers), message)
        worker_source = root / "ci-job-results.py"
        names = tuple(sorted(workers))
        def declaration_for(names):
            """Build a literal worker declaration for full-inventory controls."""
            return f"WORKERS = {{'quick': (), 'full': {names!r}}}\n"

        declaration = declaration_for(names)
        absent = "WORKERS must have exactly one declaration"
        malformed = "worker inventory must contain check names of the form <id> or <id> (…)"
        distinct = "worker inventory must name distinct workers"
        mismatch = "WORKERS inventory differs from the default declaration"
        copy_script = root / "check-ci-freshness.py"
        copy_script.write_bytes(Path(__file__).read_bytes())
        worker_source.write_text(declaration + 'raise RuntimeError("worker source executed")\n')
        copied = runpy.run_path(str(copy_script))
        derived = copied["_declared_workers"](copied["WORKER_SOURCE"])
        if derived != workers:
            raise RuntimeError(f"default WORKERS derivation: got {derived!r}, expected {workers!r}")
        cases += 1
        print("freshness self-test: default WORKERS derivation reads literal names PASS")
        env = os.environ.copy()
        env.pop("GITHUB_REPOSITORY", None)
        for label, source, diagnostic in [
                ("missing file", None, f"[Errno 2] No such file or directory: {str(worker_source)!r}"),
                ("missing declaration", "OTHER = ()\n", absent),
                ("duplicate declarations", declaration * 2, absent),
                ("annotated duplicate declaration", declaration + "WORKERS: tuple = ()\n", absent),
                ("augmented duplicate declaration", declaration + "WORKERS |= {}\n", absent),
                ("invalid declaration syntax", "WORKERS = (", "malformed WORKERS declaration"),
                ("scalar declaration", "WORKERS = 42\n", "malformed WORKERS declaration"),
                ("nonliteral declaration", "WORKERS = tuple()", "malformed WORKERS declaration"),
                ("nonliteral dictionary values", "WORKERS = {'quick': tuple(), 'full': ()}\n",
                 "malformed WORKERS declaration"),
                ("destructured declaration", declaration.replace("WORKERS =", "WORKERS, other ="),
                 "malformed WORKERS declaration"),
                ("standalone annotated declaration", declaration.replace("WORKERS =", "WORKERS: dict ="),
                 "malformed WORKERS declaration"),
                ("duplicate quick key", declaration.replace("'quick': (),", "'quick': ('lint',), 'quick': (),"),
                 "malformed WORKERS declaration"),
                ("duplicate full key", declaration.replace("'full':", "'full': (), 'full':"),
                 "malformed WORKERS declaration"),
                ("extra key", declaration.replace("'quick': (),", "'extra': (), 'quick': (),"),
                 "malformed WORKERS declaration"),
                ("wrong key with same count", declaration.replace("'quick':", "'extra':"),
                 "malformed WORKERS declaration"),
                ("missing key", declaration.replace("'quick': (), ", ""), "malformed WORKERS declaration"),
                ("malformed declaration", declaration_for(list(names)), "malformed WORKERS declaration")]:
            if source is None:
                worker_source.unlink()
            else:
                worker_source.write_text(source)
            for mode, args in [("normal", []), ("--self-test", ["--self-test"])]:
                result = subprocess.run([sys.executable, str(copy_script), *args],
                                        env=env, capture_output=True, text=True)
                got = (result.returncode, result.stdout, result.stderr)
                expected = (1, "", f"freshness: refused — {diagnostic}\n")
                if got != expected:
                    raise RuntimeError(f"default worker source {label} ({mode}): got {got!r}, expected {expected!r}")
                cases += 1
                print(f"freshness self-test: default worker source {label} ({mode}) refused PASS")
        expanded = workers | {"extra-worker"}
        worker_source.write_text(declaration_for((*names, "extra-worker")))
        derived = copied["_declared_workers"](copied["WORKER_SOURCE"])
        if derived != expanded:
            raise RuntimeError(f"expanded WORKERS derivation: got {sorted(derived)!r}, expected {sorted(expanded)!r}")
        cases += 1
        print("freshness self-test: default WORKERS derivation accepts a different worker count PASS")
        worker_source.write_text(declaration)
        inventory(".github/workflows/ci.yml", workers, worker_source)
        for label, source, diagnostic in [
                ("split Linux matrix across groups",
                 f"WORKERS = {{'quick': ('test (1)',), 'full': {tuple(n for n in names if n != 'test (1)')!r}}}\n",
                 "WORKERS cannot split a job between quick and full"),
                ("missing WORKERS declaration", "OTHER = ()\n", absent),
                ("duplicate WORKERS declarations", declaration * 2, absent),
                ("WORKERS list type", declaration_for(list(names)), "malformed WORKERS declaration"),
                ("WORKERS empty tuple", declaration_for(()), malformed),
                ("WORKERS one short", declaration_for(tuple(name for name in names if name != "lint")), mismatch),
                ("WORKERS one extra", declaration_for(names + ("extra-worker",)), mismatch),
                ("WORKERS extra macOS partition", declaration_for(names + ("test-macos (4)",)),
                 "worker inventory differs from the macOS partition inventory"),
                ("WORKERS extra Linux partition", declaration_for(names + ("test (3)",)),
                 "worker inventory differs from the Linux partition inventory"),
                ("WORKERS duplicate names", declaration_for((names[1],) + names[1:]), distinct),
                ("WORKERS duplicate ids", declaration_for(names + (names[0] + " (extra)",)), distinct),
                ("WORKERS non-string name", declaration_for((17,) + names[1:]), malformed),
                ("WORKERS name syntax", declaration_for((names[0] + " (bad\n)",) + names[1:]), malformed),
                ("WORKERS worker id equality", declaration_for(("different",) + names[1:]), mismatch),
                ("WORKERS check name changed with the same id", declaration_for((names[0] + " (extra)",) + names[1:]), mismatch)]:
            worker_source.write_text(source)
            refused(label, lambda: inventory(".github/workflows/ci.yml", workers, worker_source), diagnostic)
        # Keep the pinned lint and test steps intact in the smaller inventory.
        shortened = workers - {"purity"}
        worker_source.write_text(declaration_for(tuple(sorted(shortened))))
        fixture.write_text(re.sub(r"(?ms)^  purity:.*?(?=^  [a-z][a-z0-9-]*:)", "", text)
                           .replace(", purity, gates,", ", gates,"))
        inventory(fixture, shortened, worker_source)
        refused("ci.yml and WORKERS both one short", lambda: inventory(fixture, workers, worker_source), mismatch)
    # One recent incomplete run plus arbitrarily deep historical runs must
    # produce the alarm, with no attempt-job request for history.
    old = dict(run, created_at=(cutoff(now)-timedelta(seconds=1)).isoformat())
    requests = []
    try:
        check([dict(run, status="in_progress")] + [old] * 1001,
              lambda r: requests.append(r) or jobs, now, workers)
    except ValueError as exc:
        if "no completed full main ci.yml run within 26 hours" not in str(exc) or requests:
            raise RuntimeError("historical jobs fetched") from exc
    else:
        raise RuntimeError("missing freshness alarm")
    cases += 1
    print("freshness self-test: alarm ignores 1001 historical attempts PASS")
    check([run, old], lambda _: jobs, now, workers)
    cases += 1
    print("freshness self-test: bounded scan accepts fresh evidence PASS")
    with patch(__name__ + ".monotonic", side_effect=[0, 181]):
        try:
            check([run], lambda _: (_ for _ in ()).throw(RuntimeError("over-budget jobs fetched")), now, workers)
        except ValueError as exc:
            if "freshness query budget exhausted" not in str(exc):
                raise
        else:
            raise RuntimeError("query budget ignored")
    cases += 1
    print("freshness self-test: exhausted query budget fails before more jobs PASS")
    error = io.StringIO()
    with patch.object(sys, "argv", [sys.argv[0]]), patch.dict(os.environ, GITHUB_REPOSITORY="fixture/repo"), patch(__name__ + ".recent_runs", side_effect=subprocess.TimeoutExpired("stub API", 20)), redirect_stderr(error):
        if main() != 1 or "timed out after 20 seconds" not in error.getvalue():
            raise RuntimeError("API timeout did not exit failed")
    cases += 1
    print("freshness self-test: API timeout CLI exits 1 PASS")
    workflow = Path(".github/workflows/ci.yml").read_text()
    canary = Path(".github/workflows/ci-freshness.yml").read_text()
    def workflow_contract(ci, alarm):
        if "github.event_name == 'pull_request' && github.ref || github.run_id" not in ci:
            raise ValueError("full runs can replace pending runs")
        if "runs-on: ubuntu-24.04" not in alarm or "self-hosted" in alarm:
            raise ValueError("freshness alarm depends on self-hosted fleet")
        if "permissions: {}" not in alarm or "permissions: { actions: read, contents: read }" not in alarm:
            raise ValueError("freshness permissions must stay read-only")
    for label, ci, alarm, diagnostic in [
            ("shared full concurrency", workflow.replace("github.event_name == 'pull_request' && github.ref || github.run_id", "github.ref"), canary, "full runs can replace pending runs"),
            ("self-hosted alarm", workflow, canary.replace("runs-on: ubuntu-24.04", "runs-on: [self-hosted, linux]"), "freshness alarm depends on self-hosted fleet")]:
        cases += 1
        try:
            workflow_contract(ci, alarm)
        except ValueError as exc:
            if diagnostic not in str(exc):
                raise RuntimeError(label) from exc
        else:
            raise RuntimeError(label)
        print(f"freshness self-test: {label} refused PASS")
    workflow_contract(workflow, canary)
    cases += 1
    print("freshness self-test: independent full runs and hosted alarm PASS")
    if cases != 124:
        raise RuntimeError(f"wrong case count {cases}")
    inventory(".github/workflows/ci.yml", workers)
    print(f"freshness self-test: {cases}/{cases} controls passed; worker inventory matches")


def public_self_test(workers):
    """Replay private freshness controls and check the hosted public workflow."""
    from unittest.mock import patch

    # Replay every private/API/age/attempt control against its original guarded
    # schema in a disposable tree. The public schema has its own paired controls.
    previous = Path.cwd()
    text = Path(".github/workflows/ci.yml").read_text()
    canary = Path(".github/workflows/ci-freshness.yml").read_text()
    with tempfile.TemporaryDirectory(prefix="granary-freshness-public-") as directory:
        root = Path(directory)
        fixture = root / ".github/workflows/ci.yml"
        fixture.parent.mkdir(parents=True)
        # Guard only the jobs: workflow keys such as `on:` children and the
        # workflow env carry no fork guard.
        head, jobs_header, section = text.partition("\njobs:\n")
        section = section.replace("    if: " + FULL_WORKER_IF + "\n", "")
        private = head + jobs_header + re.sub(
            r"(?m)^  (?!ci-green:)([a-z][a-z0-9-]*):[^\n]*\n",
            lambda match: match[0] + "    if: " + FORK_GUARD + "\n", section)
        fixture.write_text(private)
        (fixture.parent / "ci-freshness.yml").write_text(canary)
        try:
            os.chdir(root)
            self_test(workers)
        finally:
            os.chdir(previous)
        cases = 0

        def accepted(label, altered):
            nonlocal cases
            fixture.write_text(altered)
            inventory(fixture, workers, public=True)
            cases += 1
            print(f"public freshness self-test: {label} PASS")

        def refused_workflow(label, altered, diagnostic, *, exact):
            # Broad inventory controls match a substring; process-wiring
            # controls match the checker's whole diagnostic.
            nonlocal cases
            fixture.write_text(altered)
            try:
                inventory(fixture, workers, public=True)
            except ValueError as exc:
                if (str(exc) != diagnostic) if exact else (diagnostic not in str(exc)):
                    raise RuntimeError(f"{label}: got {str(exc)!r}, expected {diagnostic!r}") from exc
            else:
                raise RuntimeError(f"{label}: public inventory accepted invalid workflow")
            cases += 1
            print(f"public freshness self-test: {label} refused PASS")

        accepted("current workflow", text)
        checker_path = Path(__file__).with_name("check-server-processes.py")
        checker = runpy.run_path(str(checker_path))["workflow_wiring"].__globals__
        expression = checker["AFTER_BASELINE"]
        changed = expression.replace("always()", "!cancelled()")
        fixture.write_text(text.replace(expression, changed))
        with patch.dict(checker, AFTER_BASELINE=changed), patch(__name__ + ".runpy") as loader:
            loader.run_path.return_value = checker
            inventory(fixture, workers, public=True)
        loader.run_path.assert_called_once_with(str(checker_path))
        cases += 1
        print("public freshness self-test: process condition follows the process checker PASS")
        for label, altered, diagnostic in (
                ("conditional worker", text.replace("  lint:\n", "  lint:\n    if: false\n"), "conditional worker"),
                ("worker can skip in queue", text.replace(FULL_WORKER_IF, FULL_WORKER_IF + " && github.event_name != 'merge_group'", 1),
                 "conditional worker"),
                ("deferred worker depends on lint", text.replace("  test:\n", "  test:\n    needs: lint\n", 1),
                 "public worker must run independently"),
                ("quick worker depends on another job", text.replace("  lint:\n", "  lint:\n    needs: gates\n", 1),
                 "public worker must run independently"),
                ("private runner", text.replace("    runs-on: ubuntu-24.04", "    runs-on: [self-hosted, linux]", 1), "runner differs"),
                ("wrong Mac image", text.replace("    runs-on: macos-26", "    runs-on: macos-15"), "runner differs"),
                ("missing partition", text.replace("partition: [1, 2, 3]", "partition: [1, 3]"), "matrix inventory"),
                ("fourth partition", text.replace("partition: [1, 2, 3]", "partition: [1, 2, 3, 4]"), "matrix inventory"),
                ("duplicate partition", text.replace("partition: [1, 2, 3]", "partition: [1, 1, 3]"), "matrix inventory"),
                ("comment before matrix exclude", text.replace(
                    "partition: [1, 2, 3]", "partition: [1, 2, 3]\n    # comment\n        exclude:\n          - partition: 3"),
                 "macOS matrix inventory differs from ci.yml"),
                ("comment before Linux matrix exclude", text.replace(
                    "partition: [1, 2]\n", "partition: [1, 2]\n    # comment\n        exclude:\n          - partition: 2\n"),
                 "Linux matrix inventory differs from ci.yml"),
                ("worker job-level env", text.replace("  test-macos:\n", "  test-macos:\n    env: { CARGO_TERM_COLOR: always }\n"),
                 "job-level env differs"),
                ("missing default rustdoc", text.replace(DEFAULT_DOC, NIX_DOC), "lint rustdoc step differs"),
                ("rustdoc allows warnings", text.replace(
                    NIX_DOC, NIX_DOC.split("\n        env:")[0]), "lint rustdoc step differs"),
                ("rustdoc omits Nix adapter", text.replace(NIX_DOC, DEFAULT_DOC),
                 "lint rustdoc step differs"),
                ("MSRV omits Nix adapter", text.replace(NIX_MSRV, NIX_MSRV.removesuffix(NIX_FEATURE)),
                 "MSRV check step differs"),
                ("MSRV exits before cargo", text.replace(
                    NIX_MSRV, NIX_MSRV.replace("          cargo check", "          exit 0\n          cargo check")),
                 "MSRV check step differs"),
                ("Linux default clippy enables Nix adapter", text.replace(
                    LINUX_DEFAULT_CLIPPY, LINUX_DEFAULT_CLIPPY.replace("--all-targets", "--all-targets" + NIX_FEATURE)),
                 "Linux clippy step differs"),
                ("Linux clippy omits Nix adapter", text.replace(
                    LINUX_NIX_CLIPPY, LINUX_NIX_CLIPPY.replace(" --features nix-release", "")),
                 "Linux clippy step differs"),
                ("changed macOS default clippy partition", text.replace(
                    MAC_DEFAULT_CLIPPY, MAC_DEFAULT_CLIPPY.replace("partition == 3", "partition == 2")),
                 "macOS clippy step differs"),
                ("Linux metrics omit Nix adapter", text.replace(
                    LINUX_METRICS, LINUX_METRICS.replace(NIX_FEATURE, "")), "Linux metrics step differs"),
                ("macOS clippy omits Nix adapter", text.replace(
                    MAC_NIX_CLIPPY, MAC_NIX_CLIPPY.replace(" --features nix-release", "")),
                 "macOS clippy step differs"),
                ("changed macOS clippy partition", text.replace(
                    MAC_NIX_CLIPPY, MAC_NIX_CLIPPY.replace("partition == 2", "partition == 1")),
                 "macOS clippy step differs"),
                ("macOS omits Nix adapter", text.replace(
                    '--features granary-artifact-distribution/nix-release --partition "hash:$PARTITION/3"',
                    '--partition "hash:$PARTITION/3"'),
                 "macOS partition test steps differ from ci.yml"),
                ("Linux omits Nix adapter", text.replace(
                    '--features granary-artifact-distribution/nix-release --partition "hash:$PARTITION/2"',
                    '--partition "hash:$PARTITION/2"'),
                 "Linux partition test steps differ from ci.yml"),
                ("constant macOS partition index", text.replace(
                    '"hash:$PARTITION/3" --no-tests fail\n        env:\n          PARTITION: ${{ matrix.partition }}',
                    '"hash:$PARTITION/3" --no-tests fail\n        env:\n          PARTITION: "1"'),
                 "macOS partition test steps differ from ci.yml"),
                ("constant Linux partition index", text.replace(
                    '"hash:$PARTITION/2" --no-tests fail\n        env:\n          PARTITION: ${{ matrix.partition }}',
                    '"hash:$PARTITION/2" --no-tests fail\n        env:\n          PARTITION: "1"'),
                 "Linux partition test steps differ from ci.yml"),
                ("licence gate on no leg", text.replace(
                    "      - run: python3 -I scripts/check-licence-resolved.py\n        if: matrix.partition == 2\n",
                    "      - run: python3 -I scripts/check-licence-resolved.py\n        if: matrix.partition == 3\n"),
                 "Linux leg assignment differs from ci.yml"),
                ("first-key condition on a leg-wide step", text.replace(
                    "      - name: process cleanup controls\n", "      - if: matrix.partition == 3\n        name: process cleanup controls\n"),
                 "Linux leg assignment differs from ci.yml"),
                ("folded licence gate condition", text.replace(
                    "      - run: python3 -I scripts/check-licence-resolved.py\n        if: matrix.partition == 2\n",
                    "      - run: python3 -I scripts/check-licence-resolved.py\n        if: matrix.partition == 2\n          && false\n"),
                 "a step condition continues on another line"),
                ("NEL line break moves a condition", text.replace(
                    "      - run: python3 -I scripts/check-licence-resolved.py\n        if: matrix.partition == 2\n",
                    "      - run: python3 -I scripts/check-licence-resolved.py\x85        if: matrix.partition == 3\n        if: matrix.partition == 2\n"),
                 "LF line breaks only"),
                ("changed doctest partition", text.replace(
                    MAC_DOCTEST, LINUX_DOCTEST),
                 "macOS partition test steps differ from ci.yml"),
                ("missing Linux partition", text.replace("partition: [1, 2]\n", "partition: [1]\n"), "Linux matrix inventory"),
                ("changed Linux partition count", text.replace('"hash:$PARTITION/2"', '"hash:$PARTITION/3"'),
                 "Linux partition test steps differ from ci.yml"),
                ("conditional Linux nextest leg", text.replace(
                    "          PARTITION: ${{ matrix.partition }}\n      # The RESOLVED",
                    "          PARTITION: ${{ matrix.partition }}\n        if: matrix.partition == 1\n      # The RESOLVED"),
                 "Linux partition test steps differ from ci.yml"),
                ("changed Linux doctest partition", text.replace(
                    LINUX_DOCTEST, MAC_DOCTEST),
                 "Linux partition test steps differ from ci.yml"),
                ("missing need", text.replace("needs: [lint, test,", "needs: [test,"), "worker inventory"),
                ("extra worker", text + "  extra-worker:\n    runs-on: ubuntu-24.04\n", "worker inventory"),
                ("explicit witness ref", text.replace("uses: ./.github/workflows/public-ci-candidate.yml", "uses: ./.github/workflows/public-ci-candidate.yml@main"), "exact relative witness"),
                ("conditional witness", re.sub(r"(?m)^  candidate-identity:[^\n]*\n", r"\g<0>    if: false\n", text), "conditional worker")):
            refused_workflow(label, altered, diagnostic, exact=False)
        job_span = checker["workflow_reader"]()["job_span"]
        test_jobs = ("test", "test-macos")
        (first, first_end), (second, second_end) = sorted(job_span(text, job) for job in test_jobs)
        reordered = (text[:first] + text[second:second_end] + text[first_end:second]
                     + text[first:first_end] + text[second_end:])
        accepted("swapping test jobs preserves inventory", reordered)
        baseline = checker["BASELINE_HEADER"]
        for order, workflow in (("as written", text), ("swapped", reordered)):
            for job in test_jobs:
                start, end = job_span(workflow, job)
                body = workflow[start:end]
                if body.count(baseline) != 1:
                    raise RuntimeError(f"expected one baseline step in {job} ({order})")
                commented = body.replace(baseline, "      # Record the baseline after the workspace guard.\n" + baseline)
                accepted(f"YAML comment after workspace guard in {job} ({order}) accepted",
                         workflow[:start] + commented + workflow[end:])
                for control, altered, diagnostic in (
                        ("late process baseline",
                         body.replace(baseline, "      - run: cargo test --locked\n" + baseline),
                         f"server process baseline must precede job steps: {job}"),
                        ("checkout command appended to workspace guard",
                         checker["append_workspace_guard_command"](body),
                         f"unfamiliar workspace guard before server process baseline: {job}"),
                        ("literal space appended to workspace guard",
                         body.replace(baseline, " " * 11 + "\n" + baseline),
                         f"unfamiliar workspace guard before server process baseline: {job}")):
                    refused_workflow(f"{control} in {job} ({order})",
                                     workflow[:start] + altered + workflow[end:], diagnostic, exact=True)
    inventory(".github/workflows/ci.yml", workers, public=True)
    print(f"public freshness self-test: {cases}/{cases} controls passed; worker inventory matches")


def main():
    """Run the freshness alarm or its offline controls."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--public", action="store_true", help="require the hosted public worker schema")
    args = parser.parse_args()
    try:
        workers = _declared_workers(WORKER_SOURCE)
        if args.self_test:
            if args.public:
                public_self_test(workers)
            else:
                self_test(workers)
        else:
            inventory(".github/workflows/ci.yml", workers, public=args.public)
            repo = os.environ["GITHUB_REPOSITORY"]
            now = datetime.now(timezone.utc)
            runs = recent_runs(repo, now)
            check(runs, lambda run: run_jobs(repo, run), now, workers)
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f"freshness: refused — {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
