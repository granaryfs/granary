# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise the workspace permission steps in ci.yml without checkout files."""

from itertools import takewhile
from pathlib import Path
import re
import runpy
from shlex import split
from string import Template
import subprocess
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
POSIX_SCRIPT = SCRIPTS / "ci-posix.sh"
FORK_GUARD = runpy.run_path(str(SCRIPTS / "check-fork-guard.py"))
GUARD_NAME = FORK_GUARD["WORKSPACE_GUARD_NAME"]
FUSE_MOUNT_TABLE_SELF_TEST = "the mount-table helper proves its own controls on this runner"
FUSE_WORKLOADS = (FUSE_MOUNT_TABLE_SELF_TEST,
                  "stand the stack up, mount, read the sentinel, and run the fuse suite as root",
                  "mount volumes from their cards with the boot service",
                  "Pinned POSIX selection and unlink control")
FUSE_TEARDOWN = FORK_GUARD["FUSE_TEARDOWN"]
FUSE_TEARDOWN_CHECK = FORK_GUARD["FUSE_MOUNT_GATE"]
FUSE_OWNERSHIP_CHECK = FORK_GUARD["FUSE_OWNERSHIP_GATE"]
FUSE_SERVER_CHECK = FORK_GUARD["FUSE_SERVER_GATE"]
FUSE_TEARDOWN_ACTIONS = (
    'sudo systemctl stop "$unit-stderr.scope"',
    'sudo systemctl stop "$unit-suite.scope"',
    'sudo systemctl stop "$unit-client.scope"',
    'sudo systemctl stop "$unit-daemon.scope"',
    'sudo systemctl stop "$unit-bounded-healthy.scope"',
    'sudo systemctl stop "$unit-bounded-stalled.scope"',
    'sudo systemctl stop "$unit-bounded-graduated.scope"',
    'sudo systemctl stop "$unit-convergence.scope"',
    'sudo systemctl stop "$unit-posix-baseline.scope" "$unit-posix-unlink-control.scope" 2>/dev/null',
    'sudo systemctl stop "$unit-boot.scope"',
    'sudo bash scripts/boot-check.sh clean-up',
    'sudo systemctl stop "$unit.service"',
    'sudo journalctl -u "$unit" --no-pager',
    './scripts/stack.sh stop --state-dir "$RUNNER_TEMP/stack"',
    'sudo systemctl stop "$unit-stack.scope"',
    'sudo ./scripts/ci-mounts.sh reap --under "$GRAN_CI_RUN" --gran',
    'sudo ./scripts/ci-mounts.sh reap --under "$GRAN_CI_POSIX"',
    'sudo rm -rf "$GRAN_CI_RUN"',
    'sudo rm -rf "$GRAN_CI_POSIX"',
)
FUSE_MOUNT_CHECKS = {
    path: f"sudo ./scripts/ci-mounts.sh check --under {path}{option}"
    for path, option in (("/run/gran-ci", " --gran"), ("/var/tmp/gran-ci-posix", ""), ("/gran", ""))
}
FUSE_OWNERSHIP_REPAIR = 'sudo find "$GITHUB_WORKSPACE" ! -user "$(id -u)" -exec chown -h "$(id -u):$(id -g)" {} +'
FUSE_UNIT_LOOKUP = '''units="$(systemctl list-units --all --plain --no-legend 'gran-ci-*' 'gran-boot@*')"'''
FUSE_OWNER_LOOKUP = 'owned="$(sudo find "$GITHUB_WORKSPACE" ! -user "$(id -u)" -print)"'
FUSE_ACTION_PREFIX = "FUSE action: "
FUSE_FINALIZERS = {
    FUSE_TEARDOWN: {'set +e', *FUSE_TEARDOWN_ACTIONS},
    FUSE_TEARDOWN_CHECK: {
        'set -euo pipefail',
        *FUSE_MOUNT_CHECKS.values(),
        f"{FUSE_UNIT_LOOKUP} || exit $?",
        'if [ -n "$units" ]; then',
        'if [ -e "$GRAN_CI_RUN" ] || [ -L "$GRAN_CI_RUN" ]; then',
        '''if ! sudo bash -c '[[ ! -e "$1" && ! -L "$1" ]]' bash "$GRAN_CI_POSIX"; then''',
    },
    FUSE_OWNERSHIP_CHECK: {
        'set -euo pipefail',
        f"{FUSE_OWNER_LOOKUP} || exit $?",
        'if [ -n "$owned" ]; then',
        FUSE_OWNERSHIP_REPAIR,
    },
}
FUSE_FAILURES = {
    FUSE_TEARDOWN_CHECK: {
        "unit": "a gran-ci or gran-boot unit survived teardown",
        "run": "this run's directory survived teardown",
        "posix": "could not verify removal of the POSIX work directory",
        "boot-check-left": "the clean-up of the boot check failed",
    },
    FUSE_OWNERSHIP_CHECK: {
        "owner": "entries in the workspace owned by someone other than",
    },
}
FUSE_FIXTURE = r'''
record_fuse_action() {
    printf 'FUSE action: %s\n' "$*"
    if [ "${FUSE_FIXTURE_FAILURE:-}" = "$*" ]; then
        return 47
    fi
}
function ./scripts/stack.sh {
    record_fuse_action ./scripts/stack.sh "$@"
}
systemctl() {
    if [ "$FUSE_FIXTURE_FAILURE" = systemctl ]; then
        return 47
    fi
    if [ "$FUSE_FIXTURE_FAILURE" = unit ]; then
        echo 'gran-ci-fixture.scope'
    fi
}
sudo() {
    case "$1:$2" in
        systemctl:stop|journalctl:-u|./scripts/ci-mounts.sh:reap|rm:-rf|bash:scripts/boot-check.sh)
            record_fuse_action sudo "$@" ;;
        ./scripts/ci-mounts.sh:check)
            if [ "$FUSE_FIXTURE_FAILURE" = "$4" ]; then
                printf 'cannot read mount table under %s\n' "$4" >&2
                return 2
            fi ;;
        bash:-c) command "$@" ;;
        find:*)
            case "${6:-}" in
                -print)
                    if [ "$FUSE_FIXTURE_FAILURE" = find ]; then
                        return 47
                    fi
                    if [ "$FUSE_FIXTURE_FAILURE" = owner ]; then
                        printf '%s\n' "$GITHUB_WORKSPACE/foreign-owned"
                    fi ;;
                -exec) record_fuse_action "$7" ;;
                *) return 2 ;;
            esac ;;
        *) return 2 ;;
    esac
}
'''


class WorkspacePermissions(unittest.TestCase):
    @staticmethod
    def ci_steps(text):
        """Each worker's steps, read and checked with the shared workflow reader."""
        lines = FORK_GUARD["uncommented"](text)
        jobs = FORK_GUARD["jobs"](lines, WORKFLOW.name)
        workers = runpy.run_path(str(SCRIPTS / "ci-changes.py"))["worker_ids"]()
        found = []
        for job in (*workers, "ci-green"):
            if job != "candidate-identity":
                parsed = FORK_GUARD["workflow_job"](jobs[job])
                steps = FORK_GUARD["job_steps"](parsed, f"workspace test steps must be a list of mappings: {job}")
                if job == "fuse":
                    FORK_GUARD["check_fuse_finalizer_working_directory"](lines, parsed, steps)
                FORK_GUARD["check_job_failure_and_shell"](parsed)
                found.append((job, steps))
        # As in the fork guard, the FUSE checkout-root check comes first.
        FORK_GUARD["check_workflow_shell"](FORK_GUARD["workflow_header"](lines))
        return found

    def edit_named_step(self, text, job, name, edit):
        start, end = FORK_GUARD["job_span"](text, job)
        lines = text[start:end].splitlines(keepends=True)
        indices = [index for index, line in enumerate(lines)
                   if line.startswith("      - name:") and FORK_GUARD["value"](line) == name]
        self.assertEqual(len(indices), 1, f"expected one step named {name} in {job}")
        index, = indices
        lines[index] = edit(lines[index])
        return text[:start] + "".join(lines) + text[end:]

    def assert_step_omits_fields(self, step, fields, message):
        self.assertTrue(fields.isdisjoint(step), message)

    @staticmethod
    def run_workflow_step(step, *, cwd, env, setup=""):
        command = dedent(step["run"].removeprefix("|\n"))
        return subprocess.run(
            ["bash", "-e", "-c", setup + command], cwd=cwd,
            env={"PATH": "/usr/bin:/bin", **env}, capture_output=True, text=True, timeout=5,
        )

    def assert_ci_guards_run_immediately_after_checkout(self, text):
        for job, steps in self.ci_steps(text):
            self.assertTrue(steps[0].get("uses", "").startswith("actions/checkout@"), job)
            guard = steps[1]
            self.assertEqual(guard.get("name"), GUARD_NAME, f"{job}: expected {GUARD_NAME}")
            self.assert_step_omits_fields(guard, {"if", "continue-on-error", "shell"},
                                         f"{job}: workspace guard must run and fail closed")

    def test_ci_guards_run_immediately_after_checkout(self):
        self.assert_ci_guards_run_immediately_after_checkout(WORKFLOW.read_text())

    def test_ci_requires_a_guard_on_new_workers(self):
        detector = runpy.run_path(str(SCRIPTS / "ci-changes.py"))
        names = (*detector["SKIPPABLE"], "fixture-worker")
        workers = detector["worker_ids"](names)
        workflow = WORKFLOW.read_text() + """\
  fixture-worker:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@fixture
      - run: echo unguarded
"""
        with patch.object(runpy, "run_path", return_value={"worker_ids": lambda: workers}):
            with self.assertRaisesRegex(AssertionError, f"fixture-worker: expected {GUARD_NAME}"):
                self.assert_ci_guards_run_immediately_after_checkout(workflow)

    def test_ci_rejects_skipped_or_softened_workspace_guards(self):
        workflow = WORKFLOW.read_text()
        detector = runpy.run_path(str(SCRIPTS / "ci-changes.py"))
        names = detector["SKIPPABLE"]
        for first in ("lint", "test ("):
            order = tuple(sorted(names, key=lambda name: not name.startswith(first)))
            workers = detector["worker_ids"](order)
            with patch.object(runpy, "run_path", return_value={"worker_ids": lambda: workers}):
                for job in ("lint", "fuse"):
                    for field, error, diagnostic in (
                            ("if: ${{ false }}", AssertionError, f"{job}: workspace guard must run and fail closed"),
                            ("continue-on-error: true", AssertionError,
                             f"{job}: workspace guard must run and fail closed"),
                            ("If: false", ValueError, "step keys must be lowercase: If")):
                        with self.subTest(first_worker=workers[0], job=job, field=field):
                            modified = self.edit_named_step(workflow, job, GUARD_NAME,
                                                            lambda line: f"{line}        {field}\n")
                            with self.assertRaisesRegex(error, diagnostic):
                                self.assert_ci_guards_run_immediately_after_checkout(modified)

    def test_ci_steps_refuse_malformed_step_lists(self):
        workflow = WORKFLOW.read_text()
        start, end = FORK_GUARD["job_span"](workflow, "fuse")
        prefix, _, _ = workflow[start:end].partition("    steps:\n")
        for steps in ("", "    steps: []\n", "    steps: [noop]\n", "    steps: noop\n"):
            with self.subTest(steps=steps), self.assertRaisesRegex(
                    ValueError, "workspace test steps must be a list of mappings: fuse"):
                self.ci_steps(workflow[:start] + prefix + steps + workflow[end:])

    def test_fuse_rejects_a_syntax_only_workspace_guard(self):
        modified = self.edit_named_step(WORKFLOW.read_text(), "fuse", GUARD_NAME,
                                        lambda line: line + "        shell: bash -n {0}\n")
        with self.assertRaisesRegex(AssertionError, "fuse: workspace guard must run and fail closed"):
            self.assert_ci_guards_run_immediately_after_checkout(modified)

    def fuse_steps(self, text):
        return dict(self.ci_steps(text))["fuse"]

    @staticmethod
    def fuse_actions(result):
        return [line.removeprefix(FUSE_ACTION_PREFIX) for line in result.stdout.splitlines()
                if line.startswith(FUSE_ACTION_PREFIX)]

    def assert_fuse_teardown_actions(self, step):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            fixture_id = "fixture"
            env = {"GRAN_CI_ID": fixture_id, "GRAN_CI_RUN": str(root / "run"),
                   "GRAN_CI_POSIX": str(root / "posix"), "RUNNER_TEMP": str(root)}
            values = dict(env, unit=f"gran-ci-{fixture_id}")
            expected = [
                " ".join(Template(arg).substitute(values) for arg in split(action.removesuffix(" 2>/dev/null")))
                for action in FUSE_TEARDOWN_ACTIONS
            ]
            for failure in ("", *expected):
                result = self.run_workflow_step(
                    step, cwd=root, env={**env, "FUSE_FIXTURE_FAILURE": failure}, setup=FUSE_FIXTURE,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.fuse_actions(result), expected,
                                 f"FUSE teardown actions (injected failure: {failure or 'none'})")
                left = root / "boot-check-left"
                self.assertEqual(left.exists(), "boot-check.sh" in failure, "FUSE boot check marker")
                left.unlink(missing_ok=True)

    def run_fuse_finalizer(self, step, failure):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            run, posix = root / "run", root / "posix"
            if failure in ("run", "posix", "boot-check-left"):
                (root / failure).mkdir()
            return self.run_workflow_step(
                step, cwd=root, setup=FUSE_FIXTURE,
                env={"GITHUB_WORKSPACE": str(root), "GRAN_CI_RUN": str(run), "RUNNER_TEMP": str(root),
                     "GRAN_CI_POSIX": str(posix), "FUSE_FIXTURE_FAILURE": failure},
            )

    def assert_fuse_finalizer_statuses(self, step):
        name = step["name"]
        failures = FUSE_FAILURES[name]
        if name == FUSE_TEARDOWN_CHECK:
            failures = {**failures, **{path: f"cannot read mount table under {path}" for path in FUSE_MOUNT_CHECKS}}
        for failure, diagnostic in (("", ""), *failures.items()):
            result = self.run_fuse_finalizer(step, failure)
            if diagnostic:
                self.assertIn(diagnostic, result.stderr, name)
                self.assertNotEqual(result.returncode, 0, f"FUSE finalizer must fail: {name} ({failure})")
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
            if name == FUSE_OWNERSHIP_CHECK:
                self.assertEqual(self.fuse_actions(result), ["chown"] if failure else [], "FUSE ownership repair")

    def assert_fuse_teardown_requires_a_trusted_workspace(self, steps):
        # The workflow reader preserves scalar spelling, so compare names only in plain form.
        names = [step.get("name", "") for step in steps]
        for name in names:
            self.assertTrue(isinstance(name, str) and not name.startswith(("'", '"', "|", ">")),
                            "FUSE step names must be plain YAML scalars")
        for name, required_commands in FUSE_FINALIZERS.items():
            finalizers = [step for step in steps if step.get("name") == name]
            self.assertEqual(len(finalizers), 1, f"expected one FUSE finalizer named {name}")
            step, = finalizers
            self.assertEqual(step.get("if"),
                             "${{ always() && steps.workspace-guard.outcome == 'success' }}", name)
            self.assert_step_omits_fields(step, {"shell"}, f"FUSE finalizer must use the default shell: {name}")
            self.assert_step_omits_fields(step, {"env"}, f"FUSE finalizer must inherit the job environment: {name}")
            if name in FUSE_FAILURES:
                self.assert_step_omits_fields(step, {"continue-on-error"}, f"FUSE finalizer must fail closed: {name}")
            lines = step.get("run", "").splitlines()
            if name == FUSE_TEARDOWN:
                # Teardown attempts every action. The later checks enforce success.
                lines = [line.partition(" || ")[0] for line in lines]
            missing = sorted(required_commands.difference(line.strip() for line in lines))
            self.assertEqual(missing, [], f"FUSE finalizer is missing commands: {name}")
            if name == FUSE_TEARDOWN:
                self.assert_fuse_teardown_actions(step)
            else:
                self.assert_fuse_finalizer_statuses(step)
        self.assertEqual(steps[1].get("id"), "workspace-guard")
        for name in FUSE_WORKLOADS:
            self.assertEqual(names.count(name), 1, f"expected one FUSE workload named {name}")
        FORK_GUARD["check_fuse_finalizer_order"](steps)

    @staticmethod
    def arguments_after(script, command):
        """Return the words that follow each use of a command in a shell script.

        Comments are dropped and continuation lines joined. The words end at
        the first one that contains a shell control character.
        """
        found = []
        for line in "\n".join(FORK_GUARD["uncommented"](script)).replace("\\\n", " ").splitlines():
            # As in the shell, a comment starts only at the start of a word. A # inside
            # quotes then leaves a quote open, which split refuses.
            words = split(re.sub(r"(?:^|\s)#.*", "", line)) if command in line else []
            found += [list(takewhile(lambda argument: not set(argument) & set(";|&"), words[index + 1:]))
                      for index, word in enumerate(words) if command in word]
        return found

    def started_units(self, script):
        """Return the unit that each systemd-run command in a shell script starts.

        Any word that contains systemd-run counts as a command, and its options
        are the words after it that start with a dash. The test fails unless
        exactly one of them is --unit=NAME, and on an option that could take
        the next word as its value.
        """
        units = []
        for arguments in self.arguments_after(script, "systemd-run"):
            options = list(takewhile(lambda option: option.startswith("-"), arguments))
            names = [option.removeprefix("--unit=") for option in options if option.startswith("--unit=")]
            self.assertEqual(len(names), 1, f"expected one readable --unit in: {arguments}")
            flags = {option for option in options if not re.match(r"--[\w-]+=", option)}
            self.assertLessEqual(flags, {"--scope", "--quiet", "--collect"}, "write an option's value after =")
            units.append(f"{names[0]}.{'scope' if '--scope' in flags else 'service'}")
        return units

    def posix_passes(self, script):
        """Return the name of each pass that a script runs with run_pass."""
        passes = [arguments[0] if arguments else ""
                  for arguments in self.arguments_after(script, "run_pass") if arguments[:1] != ["{"]]
        for name in passes:
            self.assertRegex(name, r"\A[\w-]+\Z", "expected a literal pass name after run_pass")
        return passes

    def stopped_units(self, script):
        """Return the units that a script's systemctl stop commands name."""
        return {word for words in self.arguments_after(script, "systemctl") if words[:1] == ["stop"]
                for word in words[1:] if word.endswith((".scope", ".service"))}

    def variable_mentions(self, script, name):
        """Return each word of a shell script that names NAME without only expanding it.

        A variable that is set once and never changed has one mention, its
        assignment. The unit names are compared before the shell expands them,
        so a script may not quote NAME's expansion literally. A message that
        echo writes to stderr sets nothing and is left out.
        """
        text = re.sub(r'\becho "[^"\n]*" >&2', "echo >&2", "\n".join(FORK_GUARD["uncommented"](script)))
        self.assertNotRegex(text, rf"'[^'\s]*\$\{{?{name}\b|\\\$\{{?{name}\b", f"{name} would not be expanded")
        return re.findall(rf"(?:(?<![\w$-])(?<!\$\{{)|(?<!\S)-v|\$\{{(?={name}:?=)){name}\b\S*", text)

    def test_started_units_reads_every_form_of_systemd_run(self):
        for command, units in (
                ("sudo systemd-run --scope --unit=a true", ["a.scope"]),
                ("sudo -E systemd-run --quiet --unit=a true", ["a.service"]),
                ('systemd-run --unit="$unit-a" --scope true', ["$unit-a.scope"]),
                ("timeout 5 systemd-run --scope --unit=a true", ["a.scope"]),
                ("true && systemd-run --unit=a true && systemd-run --unit=b true", ["a.service", "b.service"]),
                ("sudo systemd-run \\\n  --scope \\\n  --unit=a \\\n  true", ["a.scope"]),
                ("# comment \\\nsystemd-run --unit=a true", ["a.service"]),
                ("systemd-run --unit=a true # --scope", ["a.service"]),
                ("systemd-run --property=MemoryMax=1G --scope --unit=a true", ["a.scope"]),
                ("systemd-run --unit=a -p MemoryMax=1G --scope true", None),
                ("systemd-run --unit=a --property MemoryMax=1G --scope true", None),
                ("systemd-run true --unit=a", None),
                ("systemd-run --scope true", None),
                ("bash -c 'systemd-run --unit=a true'", None)):
            with self.subTest(command=command):
                if units is None:
                    with self.assertRaisesRegex(AssertionError, "expected one readable --unit in: |write an option's value after ="):
                        self.started_units(command)
                else:
                    self.assertEqual(self.started_units(command), units)

    def test_posix_passes_reads_every_literal_name(self):
        self.assertEqual(self.posix_passes(
            'run_pass() {\n  true\n}\nrun_pass a --x > log || rc=$?\nrun_pass  "b-c"\n# run_pass d\ntrue # run_pass e\n'),
            ["a", "b-c"])
        for command in ('run_pass "$name"', "run_pass", "run_pass || true"):
            with self.subTest(command=command), self.assertRaisesRegex(AssertionError, "expected a literal pass name"):
                self.posix_passes(command)

    def test_variable_mentions_reads_everything_but_expansions(self):
        for script, mentions in (
                ('id="$id"\n# id=a\nx --id=b "$id" "${id}" "${id%-*}" $idle\n', ['id="$id"']),
                ('local id="${id}-retry"', ['id="${id}-retry"']),
                ('id+="$id"', ['id+="$id"']),
                ('echo "id=a" >> "$GITHUB_ENV"', ['id=a"']),
                ("printf 'a %s' \"$id\"", []),
                ('echo "the id $id is gone" >&2; id=a', ["id=a"]),
                ("printf  -v id a", ["id"]),
                ("printf -vid a", ["-vid"]),
                ("read -r id < file", ["id"]),
                (': "${id:=a}"', ['${id:=a}"']),
                ('unset "id"', ['id"']),
                ("x --unit='a-$id'", None),
                (r'x --unit="a-\$id"', None)):
            with self.subTest(script=script):
                if mentions is None:
                    with self.assertRaisesRegex(AssertionError, "id would not be expanded"):
                        self.variable_mentions(script, "id")
                else:
                    self.assertEqual(self.variable_mentions(script, "id"), mentions)

    def test_stopped_units_reads_only_the_arguments_of_stop(self):
        self.assertEqual(self.stopped_units(
            'sudo systemctl stop "$unit-a.scope" b.service 2>/dev/null || true # c.scope\n'
            "sudo systemctl stop d.scope || echo e.scope\n# sudo systemctl stop f.scope\n"
            "systemctl is-active g.service\n"), {"$unit-a.scope", "b.service", "d.scope"})

    def test_fuse_teardown_stops_every_unit_from_the_workflow_and_ci_posix(self):
        # The job starts units from its own steps and from ci-posix.sh, whose
        # run_pass function names one unit after each pass.
        steps = self.fuse_steps(WORKFLOW.read_text())
        prefix = "gran-ci-$GRAN_CI_ID"
        workflow_units = []
        for step in steps:
            units = self.started_units(step.get("run", ""))
            if units:
                self.assertEqual(self.variable_mentions(step["run"], "unit"), [f'unit="{prefix}"'])
            workflow_units += units
        posix = POSIX_SCRIPT.read_text()
        posix_units = self.started_units(posix)
        passes = self.posix_passes(posix)
        for units in (workflow_units, posix_units, passes):
            self.assertTrue(units)
        # Every script sees the job's GRAN_CI_ID, and each unit name uses the values read here.
        for step in steps:
            self.assertNotIn("GRAN_CI_ID", step.get("env", ""))
            self.assertLessEqual(set(self.variable_mentions(step.get("run", ""), "GRAN_CI_ID")),
                                 {'GRAN_CI_ID="$GRAN_CI_ID"'})
        self.assertEqual(self.variable_mentions(posix, "GRAN_CI_ID"), [])
        # The second mention is the loop of a separate shell that copies the evidence.
        self.assertEqual(self.variable_mentions(posix, "pass"), ['pass="$1"', "pass"])
        # A shift before the assignment would name the units after a later argument.
        self.assertIn('run_pass() {\n  local pass="$1"\n', posix)
        teardown, = [step["run"] for step in steps if step.get("name") == FUSE_TEARDOWN]
        self.assertEqual(self.variable_mentions(teardown, "unit"), [f'unit="{prefix}"'])
        stopped = {unit.replace("$unit", prefix) for unit in self.stopped_units(teardown)}
        started = [unit.replace("$unit", prefix) for unit in workflow_units]
        started += [unit.replace("$pass", name) for unit in posix_units for name in passes]
        for unit in started:
            with self.subTest(unit=unit):
                self.assertIn(unit, stopped)

    def test_fuse_teardown_requires_a_trusted_workspace(self):
        self.assert_fuse_teardown_requires_a_trusted_workspace(self.fuse_steps(WORKFLOW.read_text()))

    def test_fuse_rejects_disabled_finalizer_bodies(self):
        steps = self.fuse_steps(WORKFLOW.read_text())
        for name in FUSE_FINALIZERS:
            with self.subTest(step=name):
                modified = [dict(step, run="true") if step.get("name") == name else step for step in steps]
                with self.assertRaisesRegex(AssertionError, f"FUSE finalizer is missing commands: {name}"):
                    self.assert_fuse_teardown_requires_a_trusted_workspace(modified)

    def edit_finalizer_run(self, name, original, replacement):
        """Replace one command in a FUSE finalizer's run body.

        Returns the job's steps with the edited finalizer, and that finalizer.
        """
        steps = self.fuse_steps(WORKFLOW.read_text())
        index, = [index for index, item in enumerate(steps) if item.get("name") == name]
        body = steps[index]["run"]
        self.assertEqual(body.count(original), 1, name)
        steps[index] = dict(steps[index], run=body.replace(original, replacement))
        return steps, steps[index]

    def assert_fuse_rejects_run_edit(self, name, original, replacement, diagnostic):
        steps, _ = self.edit_finalizer_run(name, original, replacement)
        with self.assertRaisesRegex(AssertionError, diagnostic):
            self.assert_fuse_teardown_requires_a_trusted_workspace(steps)

    def test_fuse_rejects_skipped_teardown(self):
        command = '          unit="gran-ci-$GRAN_CI_ID"'
        self.assert_fuse_rejects_run_edit(
            FUSE_TEARDOWN, command, "          exit 0\n" + command, "FUSE teardown actions",
        )

    def test_fuse_rejects_teardown_that_exits_after_a_failed_action(self):
        command = f"          {FUSE_TEARDOWN_ACTIONS[0]} || "
        self.assert_fuse_rejects_run_edit(
            FUSE_TEARDOWN, command + "true", command + "exit 0", "FUSE teardown actions",
        )

    def test_fuse_rejects_exit_before_ownership_repair(self):
        repair = f"            {FUSE_OWNERSHIP_REPAIR}"
        self.assert_fuse_rejects_run_edit(
            FUSE_OWNERSHIP_CHECK, repair + "\n            exit 1",
            "            exit 1\n" + repair, "FUSE ownership repair",
        )

    def test_fuse_rejects_ignored_mount_check_failures(self):
        for path, check in FUSE_MOUNT_CHECKS.items():
            with self.subTest(path=path):
                command = f"          {check}"
                self.assert_fuse_rejects_run_edit(
                    FUSE_TEARDOWN_CHECK, command, "          set +e\n" + command,
                    f"FUSE finalizer must fail: .+ \\({path}\\)",
                )

    def test_fuse_lookup_failures_are_fatal_without_errexit(self):
        for name, lookup, failure in (
                (FUSE_TEARDOWN_CHECK, FUSE_UNIT_LOOKUP, "systemctl"),
                (FUSE_OWNERSHIP_CHECK, FUSE_OWNER_LOOKUP, "find")):
            with self.subTest(lookup=failure):
                command = f"          {lookup}"
                _, modified = self.edit_finalizer_run(name, command, "          set +e\n" + command)
                result = self.run_fuse_finalizer(modified, failure)
                self.assertEqual(result.returncode, 47, f"{name}: {result.stdout}{result.stderr}")

    def test_fuse_rejects_success_exits_on_finalizer_failure(self):
        steps = self.fuse_steps(WORKFLOW.read_text())
        for name, failures in FUSE_FAILURES.items():
            step, = [step for step in steps if step.get("name") == name]
            lines = step["run"].splitlines(keepends=True)
            exits = [index for index, line in enumerate(lines) if line.strip() == "exit 1"]
            self.assertEqual(len(exits), len(failures), name)
            for index in exits:
                with self.subTest(step=name, line=index + 1):
                    mutated = lines.copy()
                    mutated[index] = mutated[index].replace("exit 1", "exit 0")
                    modified = [dict(item, run="".join(mutated)) if item is step else item for item in steps]
                    with self.assertRaisesRegex(AssertionError, "FUSE finalizer must fail"):
                        self.assert_fuse_teardown_requires_a_trusted_workspace(modified)

    def test_fuse_rejects_premature_or_reordered_finalizers(self):
        steps = self.fuse_steps(WORKFLOW.read_text())
        finalizers = [step for step in steps if step.get("name") in FUSE_FINALIZERS]
        other_steps = [step for step in steps if step.get("name") not in FUSE_FINALIZERS]
        for workload in FUSE_WORKLOADS:
            with self.subTest(workload=workload):
                index = next(i for i, step in enumerate(other_steps) if step.get("name") == workload)
                modified = other_steps[:index] + finalizers + other_steps[index:]
                with self.assertRaisesRegex(ValueError, "FUSE finalizers must follow all workloads in order"):
                    self.assert_fuse_teardown_requires_a_trusted_workspace(modified)

        first, _, last = (steps.index(step) for step in finalizers)
        steps[first], steps[last] = steps[last], steps[first]
        with self.assertRaisesRegex(ValueError, "FUSE finalizers must follow all workloads in order"):
            self.assert_fuse_teardown_requires_a_trusted_workspace(steps)

    def test_fuse_rejects_mount_table_self_test_after_mount_scan(self):
        steps = self.fuse_steps(WORKFLOW.read_text())
        workload, = [step for step in steps if step.get("name") == FUSE_MOUNT_TABLE_SELF_TEST]
        scan, = [step for step in steps if step.get("name") == FUSE_TEARDOWN_CHECK]
        steps.remove(workload)
        steps.insert(steps.index(scan) + 1, workload)
        with self.assertRaisesRegex(ValueError, "FUSE finalizers must follow all workloads in order"):
            self.assert_fuse_teardown_requires_a_trusted_workspace(steps)

    def test_fuse_rejects_duplicate_finalizer_names(self):
        workflow = WORKFLOW.read_text()
        for name in FUSE_FINALIZERS:
            for quote in ("", "'", '"'):
                for comment in ("", " # repeated finalizer"):
                    with self.subTest(step=name, quote=quote, comment=comment):
                        duplicate = (f"      - name: {quote}{name}{quote}{comment}\n"
                                     "        if: always()\n        run: echo duplicate\n")
                        modified = self.edit_named_step(workflow, "fuse", name, lambda line: duplicate + line)
                        message = ("FUSE step names must be plain YAML scalars" if quote
                                   else f"expected one FUSE finalizer named {name}")
                        with self.assertRaisesRegex(AssertionError, message):
                            self.assert_fuse_teardown_requires_a_trusted_workspace(self.fuse_steps(modified))

    def assert_finalizer_field_refused(self, finalizers, field, value, diagnostic):
        """Insert the field in each finalizer under its canonical and capitalized keys.

        The canonical key fails the finalizer check with the diagnostic. The
        workflow reader refuses the capitalized key before that check runs.
        """
        workflow = WORKFLOW.read_text()
        capitalized = field.capitalize()
        for name in finalizers:
            for key, error, message in ((field, AssertionError, diagnostic),
                                        (capitalized, ValueError, f"step keys must be lowercase: {capitalized}")):
                with self.subTest(step=name, field=key):
                    modified = self.edit_named_step(workflow, "fuse", name,
                                                    lambda line: f"{line}        {key}: {value}\n")
                    with self.assertRaisesRegex(error, message):
                        self.assert_fuse_teardown_requires_a_trusted_workspace(self.fuse_steps(modified))

    def test_fuse_rejects_syntax_only_finalizers(self):
        self.assert_finalizer_field_refused(FUSE_FINALIZERS, "shell", "bash -n {0}",
                                            "FUSE finalizer must use the default shell")

    def assert_fuse_workflow_checks(self, variants):
        """Run each variant through every gate that reads the FUSE job.

        A variant's diagnostic is None for acceptance, one pattern for every
        gate, or a pattern for each gate; a gate left out of that mapping is
        not run for the variant.
        """
        process = runpy.run_path(str(SCRIPTS / "check-server-processes.py"))
        freshness = runpy.run_path(str(SCRIPTS / "check-ci-freshness.py"))
        workers = freshness["_declared_workers"](freshness["DETECTOR"])
        with TemporaryDirectory() as directory:
            fixture = Path(directory) / WORKFLOW.name
            for label, modified, diagnostic in variants:
                if isinstance(diagnostic, dict):
                    self.assertTrue(diagnostic and set(diagnostic) <= {"workspace", "process", "freshness", "fork"})
                fixture.write_text(modified)
                for gate, check in (
                        ("workspace", lambda: self.assert_fuse_teardown_requires_a_trusted_workspace(
                            self.fuse_steps(modified))),
                        ("process", lambda: process["workflow_wiring"](modified, public=True)),
                        ("freshness", lambda: freshness["inventory"](fixture, workers, public=True)),
                        ("fork", lambda: FORK_GUARD["check_workflow"](WORKFLOW.name, modified, public=True))):
                    expected = diagnostic.get(gate, False) if isinstance(diagnostic, dict) else diagnostic
                    if expected is False:
                        continue
                    with self.subTest(variant=label, gate=gate):
                        if expected is None:
                            check()
                        else:
                            with self.assertRaisesRegex(ValueError, expected):
                                check()

    def test_fuse_rejects_posix_workload_inside_finalizer_sequence(self):
        workflow = WORKFLOW.read_text()
        posix = "      - name: Additional POSIX workload\n        run: bash scripts/ci-posix.sh\n"
        variants = []
        for name in FORK_GUARD["FUSE_FINALIZERS"]:
            modified = self.edit_named_step(workflow, "fuse", name, lambda line: posix + line)
            diagnostic = None if name == FUSE_TEARDOWN else "FUSE finalizers must follow all workloads in order"
            variants.append((name, modified, diagnostic))
        self.assert_fuse_workflow_checks(variants)

    def test_fuse_rejects_finalizer_working_directory_overrides(self):
        workflow = WORKFLOW.read_text()
        diagnostic = "FUSE finalizers must run from the checkout root"
        variants = []
        for defaults_key, run_key, field, expected in (
                ("defaults", "run", "working-directory", diagnostic),
                ("Defaults", "run", "working-directory", "workflow keys must be lowercase: Defaults"),
                ("defaults", "Run", "working-directory", "workflow defaults keys must be lowercase: Run"),
                ("defaults", "run", "Working-Directory",
                 "workflow run defaults keys must be lowercase: Working-Directory")):
            defaults = f"{defaults_key}:\n  {run_key}:\n    {field}: .github\n"
            variants.append((f"workflow {defaults_key} {run_key} {field}",
                             workflow.replace("\njobs:\n", "\n" + defaults + "jobs:\n", 1), expected))
            # Workflow-level keys after the jobs block are still workflow keys.
            # The freshness inventory refuses them too: a lowercase `run:` line
            # reads as one more job, and any other key as a top-level key.
            variants.append((f"workflow {defaults_key} {run_key} {field} after jobs", workflow + defaults,
                             {"workspace": expected, "process": expected, "fork": expected,
                              "freshness": "worker inventory differs from ci.yml"
                                           "|ci.yml must not declare top-level keys after jobs"}))
        for defaults_key, expected in (("defaults", diagnostic),
                                       ("Defaults", "job keys must be lowercase: Defaults")):
            variants.append((f"job {defaults_key}", workflow.replace(
                "\n  fuse:\n", f"\n  fuse:\n    {defaults_key}:\n      run:\n        working-directory: .github\n", 1,
            ), expected))
        for name in (FUSE_TEARDOWN, FUSE_TEARDOWN_CHECK, FUSE_SERVER_CHECK):
            for field, expected in (("working-directory", diagnostic),
                                    ("Working-Directory", "step keys must be lowercase: Working-Directory")):
                variants.append((f"{name} {field}", self.edit_named_step(
                    workflow, "fuse", name, lambda line: f"{line}        {field}: .github\n",
                ), expected))
        for label, modified, _ in variants:
            self.assertNotEqual(modified, workflow, label)
        self.assert_fuse_workflow_checks(variants)

    def test_fuse_rejects_inherited_shell_and_job_level_softening(self):
        workflow = WORKFLOW.read_text()
        job = "public jobs cannot soften failures or override the shell"
        variants = []
        for defaults_key, run_key, field, expected in (
                ("defaults", "run", "shell", "public workflows cannot override the shell"),
                ("Defaults", "run", "shell", "workflow keys must be lowercase: Defaults"),
                ("defaults", "run", "Shell", "workflow run defaults keys must be lowercase: Shell")):
            defaults = f"{defaults_key}:\n  {run_key}:\n    {field}: bash -n {{0}}\n"
            for place, modified in (("before jobs", workflow.replace("\njobs:\n", "\n" + defaults + "jobs:\n", 1)),
                                    ("after jobs", workflow + defaults)):
                variants.append((f"workflow {defaults_key} {field} {place}", modified,
                                 {"workspace": expected, "fork": expected}))
        for setting, expected in (
                ("defaults:\n      run:\n        shell: bash -n {0}", job),
                ("Defaults:\n      run:\n        shell: bash -n {0}", "job keys must be lowercase: Defaults"),
                ("defaults:\n      run:\n        Shell: bash -n {0}", "job run defaults keys must be lowercase: Shell"),
                ("continue-on-error: true", job),
                ("Continue-on-error: true", "job keys must be lowercase: Continue-on-error")):
            modified = workflow.replace("\n  fuse:\n", f"\n  fuse:\n    {setting}\n", 1)
            variants.append((f"job {setting.splitlines()[-1].strip()}", modified,
                             {"workspace": expected, "fork": expected}))
        for label, modified, _ in variants:
            self.assertNotEqual(modified, workflow, label)
        self.assert_fuse_workflow_checks(variants)

    def test_fuse_rejects_finalizer_environment_overrides(self):
        self.assert_finalizer_field_refused(FUSE_FINALIZERS, "env", "{ GRAN_CI_POSIX: /var/tmp/other }",
                                            "FUSE finalizer must inherit the job environment")

    def test_fuse_rejects_softened_hard_finalizers(self):
        self.assert_finalizer_field_refused(FUSE_FAILURES, "continue-on-error", "true",
                                            "FUSE finalizer must fail closed")

    def test_ci_guards_refuse_malformed_permission_readings(self):
        setup = """\
uname() { printf '%s\\n' "$FIXTURE_SYSTEM"; }
stat() { printf '%s\\n' "$FIXTURE_MODE"; }
"""
        for job, steps in self.ci_steps(WORKFLOW.read_text()):
            guard = steps[1]
            for system in ("Darwin", "Linux"):
                for mode in ("", "999", "0000755"):
                    with self.subTest(job=job, system=system, mode=mode):
                        result = self.run_workflow_step(
                            guard, cwd=ROOT, setup=setup,
                            env={"GITHUB_WORKSPACE": str(ROOT), "RUNNER_NAME": "fixture",
                                 "FIXTURE_SYSTEM": system, "FIXTURE_MODE": mode},
                        )
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn(
                            f"runner fixture: invalid directory permissions: {ROOT}", result.stderr,
                        )

    def test_ci_guards_check_permissions_without_checkout_files(self):
        # Guard probes need the validated checkout's ancestors even when the
        # default temporary directory has an unsafe mode.
        with (
            TemporaryDirectory(dir=ROOT) as untrusted,
            patch("tempfile.tempdir", untrusted),
            TemporaryDirectory(dir=ROOT) as directory,
        ):
            Path(untrusted).chmod(0o775)
            grandparent = Path(directory).resolve() / "grandparent"
            parent = grandparent / "parent"
            checkout = parent / "checkout"
            checkout.mkdir(parents=True)
            paths = (checkout, parent, grandparent)
            for path in paths:
                path.chmod(0o755)
            for job, steps in self.ci_steps(WORKFLOW.read_text()):
                guard, = [step for step in steps if step.get("name") == GUARD_NAME]
                for path in paths:
                    for mode, status in ((0o755, 0), (0o1777, 0), (0o775, 1), (0o707, 1)):
                        with self.subTest(job=job, path=path.name, mode=oct(mode)):
                            path.chmod(mode)
                            try:
                                result = self.run_workflow_step(
                                    guard, cwd=checkout,
                                    env={"CDPATH": str(parent), "GITHUB_WORKSPACE": str(checkout),
                                         "RUNNER_NAME": "fixture"},
                                )
                            finally:
                                path.chmod(0o755)
                            self.assertEqual(result.returncode, status, result.stderr)
                            if status:
                                self.assertIn(
                                    f"runner fixture: group/other-writable directory without sticky bit: {path}",
                                    result.stderr,
                                )


if __name__ == "__main__":
    unittest.main()
