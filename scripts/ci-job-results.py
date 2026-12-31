#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Check upstream CI results against the workflow event."""
import argparse
import copy
from functools import cache
import json
import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
import tempfile

# GitHub check names, grouped by whether pull request CI runs them.
WORKERS = {
    "quick": ("lint", "candidate-identity / verify", "gates"),
    "full": (
        "test (1)", "test (2)", "test-macos (1)", "test-macos (2)", "test-macos (3)",
        "purity", "breakage", "crash-points", "publish-restart", "overlay-faults", "overlay-faults-server", "fuse",
    ),
}


@cache
def freshness():
    """check-ci-freshness.py's definitions, loaded once and never as __main__."""
    return run_path(str(Path(__file__).with_name("check-ci-freshness.py")))


def aggregate(needs, event):
    """Require success for every prerequisite except workers deferred by quick CI."""
    check = freshness()
    groups = check["read_worker_groups"](Path(__file__))
    ids = check["worker_ids"](groups["quick"] + groups["full"])
    deferred = {check["worker_id"](name) for name in groups["full"]}
    if not isinstance(needs, dict) or set(needs) != set(ids):
        raise ValueError("upstream job inventory differs")
    for name in ids:
        expected = "skipped" if event == "pull_request" and name in deferred else "success"
        result = needs[name]
        if not isinstance(result, dict) or result.get("result") != expected:
            raise ValueError(f"upstream job {name} must be {expected}")


def self_test():
    """Replay the workflow verdict and check its worker inventory."""
    cases = 0

    def check(label, got, want):
        """Count an observed match and name any mismatch."""
        nonlocal cases
        if got != want:
            raise RuntimeError(f"{label}: got {got!r}, expected {want!r}")
        cases += 1
        print(f"ci-job-results self-test: {label} PASS")

    def refusal(operation, value):
        """Return the worker-inventory refusal, or None for an accepted input."""
        try:
            operation(value)
        except (TypeError, ValueError) as exc:
            return str(exc)

    malformed_needs = {name: {"result": "success"} for name in
                       freshness()["worker_ids"](WORKERS["quick"] + WORKERS["full"])}
    malformed_needs["lint"] = "success"
    check("malformed prerequisite", refusal(lambda value: aggregate(value, "push"), malformed_needs),
          "upstream job lint must be success")

    worker_ids = freshness()["worker_ids"]
    names = tuple(sorted(freshness()["_declared_workers"](Path(__file__))))
    check("worker tuple accepts an extra worker", refusal(worker_ids, names + ("extra-worker",)), None)
    malformed = "worker inventory must contain check names of the form <id> or <id> (…)"
    distinct = "worker inventory must name distinct workers"
    partitions = "worker inventory differs from the macOS partition inventory"
    linux = "worker inventory differs from the Linux partition inventory"
    for label, invalid_names, diagnostic in (
            ("missing Linux partition", tuple(name for name in names if name != "test (2)"), linux),
            ("substituted Linux partition", tuple("test (4)" if name == "test (2)" else name for name in names), linux),
            ("third Linux partition", names + ("test (3)",), linux),
            ("duplicate Linux partition", names + ("test (1)",), distinct),
            ("missing macOS partition", tuple(name for name in names if name != "test-macos (2)"), partitions),
            ("substituted macOS partition",
             tuple("test-macos (4)" if name == "test-macos (2)" else name for name in names), partitions),
            ("fourth macOS partition", names + ("test-macos (4)",), partitions),
            ("duplicate macOS partition", names + ("test-macos (1)",), distinct),
            ("worker tuple refuses empty", (), malformed),
            ("worker tuple refuses a list", list(names), malformed),
            ("worker tuple refuses a non-string", (17,) + names[1:], malformed),
            ("worker tuple refuses malformed names", ("bad/name",) + names[1:], malformed),
            ("worker tuple refuses duplicate names", ("lint",) * len(names), distinct),
            ("worker tuple refuses duplicate ids", names + ("lint (extra)",), distinct)):
        check(label, refusal(worker_ids, invalid_names), diagnostic)
    workflow = Path(__file__).resolve().parent.parent / ".github/workflows/ci.yml"
    text = workflow.read_text()
    # Exercise the exact workflow schema on PRs too, not just in the main freshness alarm.
    inventory = freshness()["inventory"]
    check("public matrix inventory", inventory(workflow, set(names), worker_source=Path(__file__), public=True), None)
    guard = run_path(str(Path(__file__).with_name("check-fork-guard.py")))
    workflow_mappings = run_path(str(Path(__file__).with_name("workflow-test-support.py")))["workflow_mappings"]
    _, jobs = workflow_mappings(guard, workflow.name, text)
    verdict, = (step for step in jobs["ci-green"]["steps"] if step.get("name") == "upstream results succeeded")
    body = verdict["run"]
    # These are the job IDs required on a quick PR, independent of WORKERS.
    quick_required = {"lint", "gates", "candidate-identity"}
    names = set(jobs) - {"ci-green"}
    for event in ("pull_request", "merge_group", "push", "schedule", "workflow_dispatch", "unknown"):
        needs = {name: {"result": "skipped" if event == "pull_request" and name not in quick_required else "success"}
                 for name in names}
        env = dict(os.environ, EVENT=event, NEEDS_JSON=json.dumps(needs))
        result = subprocess.run(["/bin/bash", "-e", "-c", body], env=env, capture_output=True)
        check(f"report aggregate accepts {event}", (result.returncode, result.stderr), (0, b""))
        for name in sorted(names):
            for status in ("failure", "skipped", "cancelled", "success", None, "absent"):
                if status == needs[name]["result"]:
                    continue
                altered = copy.deepcopy(needs)
                if status == "absent":
                    del altered[name]["result"]
                else:
                    altered[name]["result"] = status
                result = subprocess.run(["/bin/bash", "-e", "-c", body],
                                        env=env | {"NEEDS_JSON": json.dumps(altered)}, capture_output=True)
                expected = f"upstream job {name} must be {needs[name]['result']}"
                check(f"report aggregate refuses {event}, {name} {status}",
                      (result.returncode, expected.encode() in result.stderr), (2, True))
    swapped = {("extra" if name == "fuse" else name): value for name, value in needs.items()}
    for invalid in ({}, dict(needs, extra={"result": "success"}), [], None, swapped,
                    {name: value for name, value in needs.items() if name != "fuse"}):
        result = subprocess.run(["/bin/bash", "-e", "-c", body],
                                env=env | {"NEEDS_JSON": json.dumps(invalid)}, capture_output=True)
        check("report aggregate refuses invalid inventory",
              (result.returncode, b"upstream job inventory differs" in result.stderr), (2, True))
    valid = json.dumps(needs)
    for label, original, repeated in (
            ("result", '"lint": {', '"lint": {"result": "failure", '),
            ("job", '"lint": {', '"lint": {"result": "failure"}, "lint": {')):
        if valid.count(original) != 1:
            raise RuntimeError(f"duplicate {label} fixture is not unique")
        result = subprocess.run(["/bin/bash", "-e", "-c", body],
                                env=env | {"NEEDS_JSON": valid.replace(original, repeated)}, capture_output=True)
        check(f"report aggregate refuses a duplicate {label}",
              (result.returncode, b"duplicate JSON field" in result.stderr), (2, True))
    command = [sys.executable, "-I", str(Path(__file__))]
    for label, arguments, diagnostic in (
            ("combined modes", ["--self-test", "aggregate"], b"--self-test takes no subcommand"),
            ("missing mode", [], b"expected a subcommand or --self-test")):
        result = subprocess.run(command + arguments, env=env, capture_output=True)
        check(label, (result.returncode, diagnostic in result.stderr), (2, True))
    missing_needs = {key: value for key, value in env.items() if key != "NEEDS_JSON"}
    result = subprocess.run(command + ["aggregate"], env=missing_needs, capture_output=True)
    check("missing needs binding", (result.returncode, b"'NEEDS_JSON'" in result.stderr), (2, True))
    missing_event = {key: value for key, value in env.items() if key != "EVENT"}
    result = subprocess.run(command + ["aggregate"], env=missing_event, capture_output=True)
    check("missing event requires full success", (result.returncode, result.stderr), (0, b""))
    missing_event["NEEDS_JSON"] = json.dumps(needs | {"fuse": {"result": "skipped"}})
    result = subprocess.run(command + ["aggregate"], env=missing_event, capture_output=True)
    check("missing event refuses skipped worker",
          (result.returncode, b"upstream job fuse must be success" in result.stderr), (2, True))
    with tempfile.TemporaryDirectory(prefix="granary-ci-python-shadow-") as directory:
        root = Path(directory)
        (root / "scripts").mkdir()
        for name in ("ci-job-results.py", "check-ci-freshness.py", "check-landing-evidence.py"):
            (root / "scripts" / name).write_bytes(Path(__file__).with_name(name).read_bytes())
        for name in ("json.py", "runpy.py", "sitecustomize.py", "yaml.py"):
            for directory in (root, root / "scripts"):
                (directory / name).write_text('raise RuntimeError("workspace shadow imported")\n')
        result = subprocess.run([sys.executable, "scripts/ci-job-results.py", "aggregate"], cwd=root, env=env,
                                capture_output=True)
        check("workspace shadow reproduces without isolation",
              (result.returncode, b"workspace shadow imported" in result.stderr), (1, True))
        result = subprocess.run(["/bin/bash", "-e", "-c", body], cwd=root, env=env, capture_output=True)
        check("report aggregate ignores workspace shadows", (result.returncode, result.stderr), (0, b""))
    if cases != 398:
        raise RuntimeError(f"wrong case count {cases}")
    print(f"ci-job-results self-test: {cases}/{cases} controls passed")


def main():
    """Check job results or replay the offline controls."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("aggregate")
    args = parser.parse_args()
    if args.self_test and args.command is not None:
        parser.error("--self-test takes no subcommand")
    try:
        if args.self_test and args.command is None:
            self_test()
        elif args.command == "aggregate":
            unique_fields = run_path(str(Path(__file__).with_name("check-landing-evidence.py")))["unique_fields"]
            needs = json.loads(os.environ["NEEDS_JSON"], object_pairs_hook=unique_fields)
            aggregate(needs, os.environ.get("EVENT"))
        else:
            parser.error("expected a subcommand or --self-test")
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(f"ci-job-results: refused — {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
