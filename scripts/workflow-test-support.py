# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Read workflow fixtures, check reviewed variants and replay shell steps."""

from hashlib import sha256
import subprocess
from unittest.mock import patch


def check_reviewed_workflow_fixture(guard, workflow, text):
    """Run the public guard with the supplied fixture's reviewed digest."""
    with patch.dict(guard["REVIEWED_WORKFLOW_PINS"], {workflow: sha256(text.encode()).hexdigest()}):
        return guard["check_workflow"](workflow.name, text, public=True, path=workflow)


def workflow_mappings(guard, name, text):
    """Read the workflow and its jobs with the guard's reader.

    The reader refuses keys that are not lowercase at workflow, job and step
    scope, as the guard does.
    """
    lines = guard["uncommented"](text, keep_literal_runs=True)
    jobs = {job: guard["workflow_job"](body) for job, body in guard["jobs"](lines, name).items()}
    for job in jobs.values():
        for step in job.get("steps", ()):
            if isinstance(step, dict):
                guard["check_lowercase_keys"](step, "step")
    return guard["workflow_header"](lines), jobs


def check_ref_step(test, guard, header, job, workflow_concurrency_diagnostic):
    """Assert the check-ref job and its only step can run independently."""
    matching_keys = guard["matching_keys"]
    test.assertFalse(matching_keys(header, "concurrency"), workflow_concurrency_diagnostic)
    test.assertFalse(matching_keys(job, "concurrency"), "check-ref job cannot use concurrency")
    test.assertFalse(matching_keys(job, "if", "needs"))
    step, = job["steps"]
    test.assertFalse(matching_keys(step, "if"))
    test.assertFalse(matching_keys(step, "shell"), "check-ref step must use the default shell")
    test.assertEqual(job["outputs"], {"group": f"${{{{ steps.{step['id']}.outputs.group }}}}"})
    return step


def assert_check_ref_concurrency_refused(test, check_fixture, replay, text):
    for key, guard_error, replay_error, diagnostic in (
            ("concurrency", ValueError, AssertionError, "check-ref job cannot use concurrency"),
            ("Concurrency", ValueError, ValueError, "job keys must be lowercase: Concurrency")):
        changed = text.replace("  check-ref:\n", f"  check-ref:\n    {key}:\n"
                               "      group: all-runs\n      cancel-in-progress: true\n", 1)
        test.assertNotEqual(changed, text)
        with test.subTest(key=key, check="guard"), test.assertRaisesRegex(guard_error, diagnostic):
            check_fixture(changed)
        with test.subTest(key=key, check="replay"), test.assertRaisesRegex(replay_error, diagnostic):
            replay(changed)


def assert_shell_overrides_refused(test, check_fixture, text, selector, diagnostic):
    line, = (line for line in text.splitlines() if line.strip().removeprefix("- ") == selector)
    for override, expected in (("shell: bash -n {0}", diagnostic), ("shell: bash", diagnostic),
                               ("shell:", diagnostic), ("Shell: bash", "step keys must be lowercase: Shell")):
        with test.subTest(selector=selector, override=override):
            changed = text.replace(f"{line}\n", f"{line}\n        {override}\n", 1)
            test.assertNotEqual(changed, text)
            with test.assertRaisesRegex(ValueError, expected):
                check_fixture(changed)


def literal_run(step):
    style, _, script = step["run"].partition("\n")
    if style != "|":
        raise ValueError("workflow replay requires a literal run block (run: |)")
    lines = script.split("\n")
    first = next((line for line in lines if line.strip(" ")), "")
    indent = len(first) - len(first.lstrip(" "))
    return "\n".join(line[indent:] for line in lines) + "\n" if first else ""


def run_check_ref(test, script, output, env):
    """Replay a check-ref step and read its single group output."""
    output.unlink(missing_ok=True)
    result = subprocess.run(
        ["/bin/bash", "-eo", "pipefail", "-c", script],
        env=env | {"GITHUB_OUTPUT": str(output)},
        capture_output=True, text=True, check=False,
    )
    test.assertEqual(result.returncode, 0, result.stderr)
    group, = output.read_text(encoding="utf-8").splitlines()
    test.assertTrue(group.startswith("group="), group)
    return group.removeprefix("group=")
