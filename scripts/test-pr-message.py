#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise pull request and commit message checks from their file inputs."""

from contextlib import chdir
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from textwrap import indent
import unittest
from unittest.mock import patch


CHECK = Path(__file__).with_name("check-pr-message.py")
ROOT = CHECK.resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/pr-metadata.yml"
GUARD = runpy.run_path(str(CHECK.with_name("check-fork-guard.py")))
WORKFLOW_SUPPORT = runpy.run_path(str(CHECK.with_name("workflow-test-support.py")))
MESSAGE_SUPPORT = runpy.run_path(str(CHECK.with_name("message-test-support.py")))
GFM_CONTAINER_SUMMARIES = MESSAGE_SUPPORT["gfm_container_summaries"]
LITERAL_RUN = WORKFLOW_SUPPORT["literal_run"]
RUN_CHECK_REF = WORKFLOW_SUPPORT["run_check_ref"]
workflow_mappings = partial(WORKFLOW_SUPPORT["workflow_mappings"], GUARD, WORKFLOW.name)
check_reviewed_workflow_fixture = partial(WORKFLOW_SUPPORT["check_reviewed_workflow_fixture"], GUARD, WORKFLOW)
ALICE = "Signed-off-by: Alice Example <alice@example.invalid>"
BOB = "Signed-off-by: Bob Example <bob@example.invalid>"
BODY = "Explain why the runner check needs a timeout."
METADATA = "Class: I\nAssisted-by: none"
INVISIBLE_ASSISTANCE = ("\u3164", "&#32;", "&#x3164;")
PUBLIC_JOB_FIXTURE = """\
name: fixture
on: [pull_request]
permissions: {}
jobs:
  copy:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {}
    steps:
      - run: true
"""


class MessageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def run_check(self, expected_error, *args):
        result = subprocess.run(
            [sys.executable, str(CHECK), *map(str, args)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0 if expected_error is None else 1, result.stderr)
        if expected_error:
            self.assertIn(expected_error, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def draft(self, title, body, expected_error=None, *, labels=(), draft=False):
        event = self.directory / "event.json"
        event.write_text(json.dumps({"pull_request": {
            "title": title, "body": body, "draft": draft,
            "labels": [{"name": label} for label in labels],
        }}))
        return self.run_check(expected_error, "draft", event)

    def squash(self, message, signoffs, expected_error=None):
        candidate = self.directory / "message"
        candidate.write_text(message, encoding="utf-8")
        required = self.directory / "signoffs"
        required.write_text(signoffs, encoding="utf-8")
        result = self.run_check(expected_error, "squash", candidate, "--required-signoffs", required)
        self.assertEqual(candidate.read_text(encoding="utf-8"), message)
        return result

    def test_metadata_edit_corrects_the_same_pull_request(self):
        self.draft("check runner timeout", "<!-- explain what changed -->", "description is empty")
        self.draft("check runner timeout", BODY)

    def test_workflow_rejects_missing_metadata_triggers(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        GUARD["check_workflow"](WORKFLOW.name, text, public=True, path=WORKFLOW)
        for action in ("labeled", "unlabeled", "ready_for_review", "converted_to_draft"):
            with self.subTest(action=action):
                changed = text.replace(f", {action}", "", 1)
                self.assertNotEqual(changed, text)
                with self.assertRaisesRegex(ValueError, "pr-metadata.*pull_request types"):
                    check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_metadata_trigger_filters(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for restriction in ("branches: [other]", "paths: ['docs/**']", "paths-ignore: ['**']"):
            with self.subTest(restriction=restriction), self.assertRaisesRegex(
                ValueError, "pr-metadata.*pull_request filters",
            ):
                changed = text.replace("  pull_request:\n", f"  pull_request:\n    {restriction}\n", 1)
                check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_a_renamed_metadata_workflow(self):
        workflow = self.directory / "renamed.yml"
        workflow.write_bytes(WORKFLOW.read_bytes())
        with self.assertRaisesRegex(ValueError, "pr-metadata.yml.*required"):
            GUARD["check_tree"](self.directory, public=True)

    def test_public_workflow_tree_requires_ci(self):
        glob = Path.glob
        with (patch.object(Path, "glob", lambda root, pattern: (
                path for path in glob(root, pattern) if path.name != "ci.yml")),
              self.assertRaisesRegex(ValueError, r"ci\.yml.*required")):
            GUARD["check_tree"](WORKFLOW.parent, public=True)

    def test_workflow_rejects_a_duplicate_metadata_check(self):
        text = PUBLIC_JOB_FIXTURE.replace("  copy:\n", "  copy:\n    name: pr-metadata\n", 1)
        with self.assertRaisesRegex(ValueError, "pr-metadata.*reserved"):
            GUARD["check_workflow"]("copy.yml", text, public=True)

    def test_workflow_reserves_metadata_job_id_without_a_display_name(self):
        text = PUBLIC_JOB_FIXTURE.replace("  copy:\n", "  pr-metadata:\n", 1)
        with self.assertRaisesRegex(ValueError, "pr-metadata.*reserved"):
            GUARD["check_workflow"]("copy.yml", text, public=True)

    def test_workflow_rejects_nonliteral_job_display_names(self):
        for display in (">-\n      pr-metadata", "${{ format('pr-metadata') }}"):
            changed = PUBLIC_JOB_FIXTURE.replace("  copy:\n", f"  copy:\n    name: {display}\n", 1)
            with self.subTest(display=display), self.assertRaisesRegex(ValueError, "literal job name"):
                GUARD["check_workflow"]("copy.yml", changed, public=True)

    def test_workflow_rejects_noncanonical_job_display_name_key(self):
        changed = PUBLIC_JOB_FIXTURE.replace("  copy:\n", "  copy:\n    Name: pr-metadata\n", 1)
        with self.assertRaisesRegex(ValueError, "job keys must be lowercase: Name"):
            GUARD["check_workflow"]("copy.yml", changed, public=True)

    def test_workflow_concurrency_groups_by_pr_revision(self):
        output = self.directory / "group"
        values = {"PR_NUMBER": "42", "HEAD_SHA": "a" * 40, "BASE_REF": "main", "BASE_SHA": "c" * 40}
        group = self.run_concurrency_group(output, values)
        self.assertEqual(group, self.run_concurrency_group(output, values | {"BASE_SHA": "d" * 40}))
        self.assertEqual(group, f"pr-metadata-42-{'a' * 40}-{sha256(b'main').hexdigest()}")
        for field, value in (("PR_NUMBER", "43"), ("HEAD_SHA", "b" * 40)):
            with self.subTest(field=field):
                self.assertNotEqual(group, self.run_concurrency_group(output, values | {field: value}))

    def test_workflow_rejects_metadata_concurrency_after_jobs(self):
        output = self.directory / "group"
        values = {"PR_NUMBER": "42", "HEAD_SHA": "a" * 40, "BASE_REF": "main", "BASE_SHA": "c" * 40}
        text = WORKFLOW.read_text(encoding="utf-8")
        changed = text + "concurrency:\n  group: all-runs\n  cancel-in-progress: true\n"
        with self.assertRaisesRegex(AssertionError, "workflow concurrency can cancel check-ref"):
            self.run_concurrency_group(output, values, text=changed)
        with self.assertRaisesRegex(ValueError, "workflow concurrency can cancel check-ref"):
            check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_check_ref_concurrency(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        values = {"PR_NUMBER": "42", "HEAD_SHA": "a" * 40, "BASE_REF": "main", "BASE_SHA": "c" * 40}

        def replay(changed):
            return self.run_concurrency_group(self.directory / "group", values, text=changed)

        WORKFLOW_SUPPORT["assert_check_ref_concurrency_refused"](self, check_reviewed_workflow_fixture, replay, text)

    def test_workflow_rejects_shell_overrides_on_refusal_and_recheck_path(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for field, diagnostic in (("id: ref", "check-ref"),
                                  ("name: Require a successful concurrency group check", "refusal"),
                                  ("name: Install pinned Markdown parser", "parser install"),
                                  ("id: verify-current", "recheck")):
            WORKFLOW_SUPPORT["assert_shell_overrides_refused"](
                self, check_reviewed_workflow_fixture, text, field, f"{diagnostic} step must use the default shell",
            )

    def test_workflow_replays_parser_install_only_with_base_requirements(self):
        _, jobs = workflow_mappings(WORKFLOW.read_text(encoding="utf-8"))
        install, = (step for step in jobs["pr-metadata"]["steps"]
                    if step.get("name") == "Install pinned Markdown parser")
        python = self.directory / "python3"
        log = self.directory / "python-calls"
        python.write_text(
            f"#!{sys.executable} -I\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"with Path({str(log)!r}).open('a') as log:\n"
            "    print(json.dumps(sys.argv[1:]), file=log)\n"
            "if sys.argv[1:4] == ['-I', '-m', 'venv']:\n"
            "    target = Path(sys.argv[4]) / 'bin/python'\n"
            "    target.parent.mkdir(parents=True)\n"
            "    target.symlink_to(Path(__file__).resolve())\n",
            encoding="utf-8",
        )
        python.chmod(0o700)
        requirements = "scripts/ready-pr-metadata-requirements.txt"
        for present in (False, True):
            with self.subTest(base_has_requirements=present):
                log.unlink(missing_ok=True)
                base = self.directory / str(present)
                (base / "scripts").mkdir(parents=True)
                if present:
                    (base / requirements).touch()
                runner_temp = base / "runner"
                result = subprocess.run(
                    ["/bin/bash", "-eo", "pipefail", "-c", LITERAL_RUN(install)],
                    cwd=base, env={"PATH": str(self.directory), "RUNNER_TEMP": str(runner_temp)},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = [
                    ["-I", "-c", "import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)"],
                    ["-I", "-m", "venv", str(runner_temp / "pr-metadata-venv")],
                ]
                if present:
                    expected.append(["-I", "-m", "pip", "install", "--disable-pip-version-check",
                                     "--require-hashes", "--only-binary=:all:", "-r", requirements])
                self.assertEqual([json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()], expected)

    def test_workflow_guard_requires_metadata_job_concurrency(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        start = text.index("    concurrency:\n")
        end = text.index("    runs-on:", start)
        block = text[start:end]
        for changed, diagnostic in (
                ("", "metadata concurrency group"),
                (block.replace("concurrency:", "Concurrency:"), "job keys must be lowercase: Concurrency"),
                (block.replace("cancel-in-progress: true", "cancel-in-progress: false"), "metadata concurrency group"),
                (block.replace("needs.check-ref.outputs.group", "'other'"), "metadata concurrency group")):
            with self.subTest(concurrency=changed), self.assertRaisesRegex(ValueError, diagnostic):
                check_reviewed_workflow_fixture(text[:start] + changed + text[end:])

    def test_workflow_fails_after_unsuccessful_check_ref(self):
        _, jobs = workflow_mappings(WORKFLOW.read_text(encoding="utf-8"))
        job = jobs["pr-metadata"]
        self.assertEqual(job.get("if"), GUARD["PR_METADATA_IF"])
        self.assertEqual(job["concurrency"]["group"], "${{ needs.check-ref.outputs.group || "
                         "format('pr-metadata-refusal-{0}-{1}', github.run_id, github.run_attempt) }}")
        for result, group, expected in (
            ("failure", "fixture-group", 1), ("cancelled", "fixture-group", 1),
            ("cancelled", "", 1), ("skipped", "", 1),
            ("success", "", 1), ("success", "fixture-group", 0),
        ):
            with self.subTest(result=result, group=group):
                refuse = job["steps"][0]
                self.assertFalse(GUARD["matching_keys"](refuse, "if", "shell"))
                needs = {"${{ needs.check-ref.result }}": result, "${{ needs.check-ref.outputs.group }}": group}
                process = subprocess.run(
                    ["/bin/bash", "-eo", "pipefail", "-c", LITERAL_RUN(refuse)],
                    env={key: needs[value] for key, value in refuse["env"].items()},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(process.returncode, expected, process.stdout + process.stderr)

    def test_workflow_guard_requires_failure_propagation(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        _, jobs = workflow_mappings(text)
        condition = jobs["pr-metadata"].get("if", "always()")
        changed = text.replace(f"    if: {condition}\n", "", 1)
        with self.assertRaisesRegex(ValueError, "pr-metadata.*always run"):
            check_reviewed_workflow_fixture(changed)

    def test_workflow_guard_requires_refusal_step(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        job_start, job_end = GUARD["job_span"](text, "pr-metadata")
        start = text.index("    steps:\n", job_start, job_end) + len("    steps:\n")
        end = text.index("      - name: Read current pull request metadata", start, job_end)
        with self.assertRaisesRegex(ValueError, "pr-metadata.*refusal"):
            check_reviewed_workflow_fixture(text[:start] + text[end:])

    def test_workflow_guard_requires_refusal_bindings(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for binding, literal in (
            ("CHECK_REF_RESULT: ${{ needs.check-ref.result }}", "CHECK_REF_RESULT: success"),
            ("CHECK_REF_GROUP: ${{ needs.check-ref.outputs.group }}", "CHECK_REF_GROUP: fixture-group"),
        ):
            with self.subTest(binding=binding):
                changed = text.replace(binding, literal, 1)
                self.assertNotEqual(changed, text)
                with self.assertRaisesRegex(ValueError, "expected refusal of an unsuccessful or missing concurrency group"):
                    check_reviewed_workflow_fixture(changed)

    def test_workflow_guard_reserves_metadata_name_within_the_workflow(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        changed = text.replace("  check-ref:\n", "  check-ref:\n    name: 'PR-Metadata'\n", 1)
        with self.assertRaisesRegex(ValueError, "pr-metadata.*reserved"):
            check_reviewed_workflow_fixture(changed)

    def test_workflow_guard_binds_group_output_to_its_step_id(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        changed = text.replace("        id: ref\n", "        id: renamed\n", 1)
        with self.assertRaisesRegex(ValueError, "pr-metadata.*concurrency group job"):
            check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_skipped_metadata_steps(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        skipped = "pr-metadata.*steps must run unconditionally"
        for step, following_key, condition, diagnostic in (
            ("Identify the concurrency group", "id: ref", "if", skipped),
            ("Read current pull request metadata", "id: current", "if", skipped),
            ("actions/checkout", "with:", "if", skipped),
            ("Check draft squash message and class label", "run:", "if", skipped),
            ("Check draft squash message and class label", "run:", "If", "step keys must be lowercase: If"),
            ("Verify checked pull request metadata is still current", "id: verify-current", "if", skipped),
        ):
            with self.subTest(step=step, condition=condition), self.assertRaisesRegex(ValueError, diagnostic):
                start = text.index(f"        {following_key}", text.index(step))
                changed = text[:start] + f"        {condition}: false\n" + text[start:]
                self.assertNotEqual(changed, text)
                check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_metadata_working_directory(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        step = "      - name: Check draft squash message and class label\n"
        for field, diagnostic in (("working-directory", "pr-metadata.*validation step must run in the workspace"),
                                  ("Working-Directory", "step keys must be lowercase: Working-Directory")):
            changed = text.replace(step, step + f"        {field}: .github\n", 1)
            self.assertNotEqual(changed, text)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, diagnostic):
                check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_metadata_validation_shell_override(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        WORKFLOW_SUPPORT["assert_shell_overrides_refused"](
            self, check_reviewed_workflow_fixture, text,
            "name: Check draft squash message and class label",
            "pr-metadata.*validation step must use the default shell",
        )

    def test_workflow_rejects_metadata_job_wiring_that_skips_the_check(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for field in ("needs: missing-job", "strategy:\n      matrix:\n        runner: []"):
            with self.subTest(field=field), self.assertRaisesRegex(
                ValueError, "pr-metadata.*depend only on check-ref",
            ):
                changed = (text.replace("    needs: check-ref", "    " + field, 1)
                           if field.startswith("needs:") else
                           text.replace("  pr-metadata:\n", f"  pr-metadata:\n    {field}\n", 1))
                check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_metadata_checkout_from_a_different_base(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for change in ("ref: refs/heads/main", "ref: ${{ steps.current.outputs.base_sha }}\n          path: other"):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "pr-metadata.*observed base"):
                changed = text.replace("ref: ${{ steps.current.outputs.base_sha }}", change, 1)
                self.assertNotEqual(changed, text)
                check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_a_read_token_outside_the_metadata_fetches(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        binding = "          PR_READ_TOKEN: ${{ github.token }}\n"
        token_env = "        env:\n" + binding
        variants = [(None, text, 3, "cannot receive an explicit token")]
        for fetch in ("Read current pull request metadata", "Verify checked pull request metadata is still current"):
            start = text.index(binding, text.index(fetch))
            without_binding = text[:start] + text[start + len(binding):]
            variants.append((fetch, without_binding, 2, "expected scoped metadata fetch and validation"))
        for step in ("- name: Check draft squash message and class label", "- uses: actions/checkout"):
            for fetch, source, count, diagnostic in variants:
                with self.subTest(step=step, fetch=fetch):
                    end = source.index("\n", source.index(step)) + 1
                    changed = source[:end] + token_env + source[end:]
                    self.assertEqual(changed.count(binding), count)
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        check_reviewed_workflow_fixture(changed)

    def test_ready_and_squash_use_the_same_literal_class_grammar(self):
        ready = runpy.run_path(str(CHECK.with_name("check-ready-pr-metadata.py")))
        body = f"{BODY}\n\nClass: Q\nAssisted-by: none"
        with self.subTest(check="squash", grammar="default"), self.assertRaisesRegex(
            ValueError, "final trailer block needs one valid Class",
        ):
            ready["MESSAGE"].check_squash_message(f"Check timeout\n\n{body}", [])
        with self.subTest(check="ready source", grammar="default"), self.assertRaisesRegex(
            ready["Refused"], "terminal block needs one valid Class",
        ):
            ready["terminal"](body)
        with patch.object(ready["MESSAGE"], "CLASS_LINE", re.compile(r"Class: (Q)")):
            with self.subTest(check="squash"):
                ready["MESSAGE"].check_squash_message(f"Check timeout\n\n{body}", [])
            with self.subTest(check="ready source"):
                ready["terminal"](body)

    def test_ready_source_accepts_the_shared_terminal_block(self):
        ready = runpy.run_path(str(CHECK.with_name("check-ready-pr-metadata.py")))
        title = "Check runner timeout"
        body = f"{BODY}\n\n{METADATA}"
        self.draft(title, body, labels=("class:I",))
        self.squash(f"{title}\n\n{body}\n", "")
        self.assertEqual(ready["terminal"](body), (body, 3, 4, tuple(METADATA.split("\n")), 0))
        self.assertEqual(ready["local_origin"](body), (3, 1, 4, 17))

    def test_ready_source_refuses_what_draft_and_squash_refuse(self):
        ready = runpy.run_path(str(CHECK.with_name("check-ready-pr-metadata.py")))
        title = "Check runner timeout"
        together = "keep the trailers together at the end"
        missing = "final trailer block needs one valid Class"
        unlabelled = "label class:I requires a Class: I trailer"
        shapes = (
            ("thematic break above the trailers", f"{BODY}\n\n***\n{METADATA}", together, together),
            ("setext underline above the trailers", f"{BODY}\n---\n{METADATA}", together, together),
            ("setext underline below the trailers", f"{BODY}\n\n{METADATA}\n---", together, together),
            ("trailers continue the paragraph", f"{BODY}\n{METADATA}", together, together),
            ("unclosed fence", f"{BODY}\n\n~~~\n\n{METADATA}", unlabelled, missing),
            ("unclosed comment", f"{BODY}\n\n<!--\n\n{METADATA}", unlabelled, missing),
            ("unclosed HTML block", f"{BODY}\n\n<pre>\n\n{METADATA}", unlabelled, missing),
        )

        def viewer_html():
            self.fail("the source refusal must precede the viewer query")

        for name, body, draft_error, squash_error in shapes:
            with self.subTest(shape=name):
                self.draft(title, body, draft_error, labels=("class:I",))
                self.squash(f"{title}\n\n{body}\n", "", squash_error)
                with self.assertRaisesRegex(ready["Refused"], "standalone trailer block"):
                    ready["terminal"](body)
                with self.assertRaises(ready["Refused"]):
                    ready["check_ready_body"](body, viewer_html)

    def test_draft_parses_class_once_for_layout_and_label(self):
        ready = runpy.run_path(str(CHECK.with_name("check-ready-pr-metadata.py")))
        message = ready["MESSAGE"]
        event = self.directory / "event.json"
        event.write_text(json.dumps({"pull_request": {
            "title": "check runner timeout", "body": f"{BODY}\n\n{METADATA}",
            "draft": False, "labels": [{"name": "class:E"}],
        }}), encoding="utf-8")
        with (
            patch.object(message, "CLASS_LINE", wraps=message.CLASS_LINE) as grammar,
            self.assertRaisesRegex(ValueError, "Class: I requires label class:I, found 'class:E'"),
        ):
            message.check_draft(event)
        grammar.fullmatch.assert_called_once_with("Class: I")

    def workflow_replay(self, text=None, *, directory=None, event_base_sha="c" * 40,
                        event_base_ref="main", base_checker=CHECK, require_class_label_check=True):
        if text is None:
            text = WORKFLOW.read_text(encoding="utf-8")
        check_reviewed_workflow_fixture(text)
        _, jobs = workflow_mappings(text)
        fetch, checkout, _, validate, recheck = jobs["pr-metadata"]["steps"][1:]
        self.assertEqual(checkout["with"]["ref"], f"${{{{ steps.{fetch['id']}.outputs.base_sha }}}}")
        directory = self.directory if directory is None else directory
        output = directory / "output"

        repo = "fixture/granary"
        number = 42
        pr = {
            "title": "check runner timeout", "body": BODY, "draft": True,
            "labels": [{"name": "class:E"}], "number": number,
            "base": {"repo": {"full_name": repo}, "ref": event_base_ref, "sha": event_base_sha},
            "head": {"sha": "a" * 40},
        }
        event = directory / "event.json"
        payload = {"number": number, "pull_request": pr}
        event.write_text(json.dumps(payload), encoding="utf-8")
        response = directory / "response.json"
        curl_args = directory / "curl-args.json"
        curl = directory / "curl"
        curl.write_text(
            f"#!{sys.executable} -I\n"
            "import json, sys\nfrom pathlib import Path\n"
            "args = sys.argv[1:]\n"
            f"if args[-1] != 'https://api.example.invalid/repos/{repo}/pulls/{number}':\n"
            "    sys.exit('unexpected PR URL')\n"
            f"with Path({str(curl_args)!r}).open('a') as log:\n"
            "    print(json.dumps(args), file=log)\n"
            f"data = Path({str(response)!r}).read_bytes()\n"
            "if '--output' in args:\n"
            "    Path(args[args.index('--output') + 1]).write_bytes(data)\n"
            "else:\n"
            "    sys.stdout.buffer.write(data)\n",
            encoding="utf-8",
        )
        curl.chmod(0o700)
        checked = directory / "checked.json"
        python = directory / "pr-metadata-venv/bin/python"
        python.parent.mkdir(parents=True, exist_ok=True)
        flags = ["--require-class-label-check"] if require_class_label_check else []
        python.write_text(
            f"#!{sys.executable} -I\n"
            "import os, sys\nfrom pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "if args[:3] != ['-I', 'scripts/check-pr-message.py', 'draft']:\n"
            "    sys.exit('expected the base checker draft invocation')\n"
            "if args[3:] != ['--help']:\n"
            f"    if len(args) != {4 + len(flags)} or args[3:-1] != {flags!r}:\n"
            f'        sys.exit("expected draft flags {flags} before the event path")\n'
            f"    Path({str(checked)!r}).write_bytes(Path(args[-1]).read_bytes())\n"
            f"os.execv(sys.executable, [sys.executable, '-I', {str(base_checker)!r}, *args[2:]])\n",
            encoding="utf-8",
        )
        python.chmod(0o700)
        child_env = {
            "PATH": f"{directory}:{Path(sys.executable).parent}:/usr/bin:/bin",
            "GITHUB_API_URL": "https://api.example.invalid", "GITHUB_REPOSITORY": repo,
            "GITHUB_EVENT_PATH": str(event), "RUNNER_TEMP": str(directory),
            "GITHUB_OUTPUT": str(output),
        }
        bindings = {
            "${{ github.event.pull_request.number }}": str(number),
            "${{ github.token }}": "fixture-read-token",
        }
        self.assertEqual(fetch["env"], {
            "PR_NUMBER": "${{ github.event.pull_request.number }}",
            "PR_READ_TOKEN": "${{ github.token }}",
        })
        self.assertEqual(recheck["env"], fetch["env"])

        def run_step(step, script):
            return subprocess.run(
                ["/bin/bash", "-eo", "pipefail", "-c", script], cwd=ROOT,
                env=child_env | {key: bindings[value] for key, value in step.get("env", {}).items()},
                capture_output=True, text=True, check=False,
            )

        fetch_run, validate_run, recheck_run = map(LITERAL_RUN, (fetch, validate, recheck))

        def replay(changes, expected, *, reaches_checker, before_validate=None, live_changes=None,
                   final_fetch_fails=False):
            checked.unlink(missing_ok=True)
            output.unlink(missing_ok=True)
            curl_args.unlink(missing_ok=True)
            if changes is None:
                response.unlink(missing_ok=True)
            else:
                response.write_text(json.dumps(pr | changes), encoding="utf-8")
            result = run_step(fetch, fetch_run)
            if reaches_checker:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output.read_text(encoding="utf-8"),
                                 f"base_sha={(pr | changes)['base']['sha']}\n")
                if before_validate is not None:
                    before_validate()
                if live_changes is not None:
                    response.write_text(json.dumps(pr | changes | live_changes), encoding="utf-8")
                result = run_step(validate, validate_run)
                if not require_class_label_check:
                    self.assertIn("::warning::The target checker does not validate class labels", result.stdout)
                if result.returncode == 0:
                    self.assertIn("draft message checks passed", result.stdout)
                    if final_fetch_fails:
                        response.unlink()
                    result = run_step(recheck, recheck_run)
            else:
                self.assertFalse(output.exists())
            if expected is None:
                self.assertEqual(result.returncode, 0, result.stderr)
            else:
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(expected, result.stderr)
            if reaches_checker:
                self.assertEqual(json.loads(checked.read_bytes()), payload | {"pull_request": pr | changes})
            else:
                self.assertFalse(checked.exists())
            calls = []
            for line in curl_args.read_text(encoding="utf-8").splitlines():
                args = json.loads(line)
                headers = [value for option, value in zip(args, args[1:]) if option in ("--header", "-H")]
                self.assertIn("Cache-Control: no-cache", headers)
                calls.append((args, headers))
            return calls

        return pr, replay

    def test_workflow_replay_rejects_folded_metadata_script(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        start = text.index("      - name: Read current pull request metadata\n")
        changed = text[:start] + text[start:].replace("run: |\n", "run: >\n", 1)
        self.assertNotEqual(changed, text)
        with self.assertRaisesRegex(ValueError, "literal run block"):
            self.workflow_replay(changed)

    def test_workflow_checks_current_metadata_on_an_older_event(self):
        _, replay = self.workflow_replay()
        for changes, expected, reaches_checker in (
            ({"title": "wrong\nsubject"}, "title must be one line", True),
            ({"draft": False}, "label class:E requires a Class: E trailer", True),
            ({"body": f"{BODY}\n\nClass: I"}, "Class: I requires label class:I", True),
            ({"body": f"{BODY}\n\nClass: I", "labels": []}, "no class label is set", True),
            ({"body": f"{BODY}\n\nClass: E", "draft": False}, None, True),
            ({"number": 43}, "current pull request identity differs from the event", False),
            ({"head": {"sha": "b" * 40}}, "current pull request identity differs from the event", False),
            ({"draft": None}, "current pull request draft flag must be a Boolean", False),
            (None, "No such file", False),
        ):
            with self.subTest(changes=changes):
                replay(changes, expected, reaches_checker=reaches_checker)

    def test_workflow_refuses_same_head_metadata_from_a_different_base(self):
        pr, replay = self.workflow_replay()
        for change in ({"ref": "release"}, {"ref": "Main"}, {"repo": {"full_name": "fixture/other"}}):
            with self.subTest(change=change):
                replay({"base": pr["base"] | change},
                       "current pull request identity differs from the event", reaches_checker=False)

    def test_workflow_checks_draft_metadata_with_a_legacy_base_checker(self):
        legacy = self.directory / CHECK.name
        legacy.write_text(
            "import argparse, json, sys\n"
            "from pathlib import Path\n"
            "parser = argparse.ArgumentParser()\n"
            "draft = parser.add_subparsers(required=True).add_parser('draft')\n"
            "draft.add_argument('event')\n"
            "args = parser.parse_args()\n"
            "pr = json.loads(Path(args.event).read_text(encoding='utf-8'))['pull_request']\n"
            "if not pr['body'].strip():\n"
            "    sys.exit('description is empty')\n"
            "print('draft message checks passed')\n",
            encoding="utf-8",
        )
        _, replay = self.workflow_replay(
            event_base_ref="release", base_checker=legacy, require_class_label_check=False,
        )
        calls = replay({"body": f"{BODY}\n\n{METADATA}", "draft": False},
                       None, reaches_checker=True)
        self.assertEqual(len(calls), 2)
        calls = replay({"body": "", "draft": False}, "description is empty", reaches_checker=True)
        self.assertEqual(len(calls), 1)

    def test_workflow_accepts_same_target_after_base_sha_advances(self):
        pr, replay = self.workflow_replay()
        replay({"base": pr["base"] | {"sha": "d" * 40}}, None, reaches_checker=True)
        for bad in (None, "main", "d" * 40 + "\n"):
            with self.subTest(sha=bad):
                replay({"base": pr["base"] | {"sha": bad}},
                       "current pull request base SHA must be a full commit ID", reaches_checker=False)

    def test_overlapping_stale_and_current_metadata_share_a_concurrency_group(self):
        stale_pr, replay_stale = self.workflow_replay()
        current_dir = self.directory / "current"
        current_dir.mkdir()
        current_pr, replay_current = self.workflow_replay(directory=current_dir, event_base_sha="d" * 40)
        groups = []

        def check_current():
            groups.append(self.concurrency_group_for(current_pr))
            replay_current({"draft": False}, "label class:E requires a Class: E trailer",
                           reaches_checker=True)

        groups.append(self.concurrency_group_for(stale_pr))
        replay_stale({}, None, reaches_checker=True, before_validate=check_current)
        stale, current = groups
        self.assertEqual(stale.casefold(), current.casefold())

    def test_workflow_rechecks_an_overlapping_same_head_retarget(self):
        stale_pr, replay_stale = self.workflow_replay()
        current_dir = self.directory / "current"
        current_dir.mkdir()
        current_pr, replay_current = self.workflow_replay(
            directory=current_dir, event_base_sha="d" * 40, event_base_ref="release",
        )
        self.assertEqual(stale_pr["head"], current_pr["head"])
        self.assertNotEqual(self.concurrency_group_for(stale_pr).casefold(),
                            self.concurrency_group_for(current_pr).casefold())

        def check_current():
            replay_current({"draft": False}, "label class:E requires a Class: E trailer",
                           reaches_checker=True)

        replay_stale({}, "current pull request identity differs from the event", reaches_checker=True,
                     before_validate=check_current, live_changes=current_pr | {"draft": False})

    def test_workflow_rechecks_same_target_metadata_before_success(self):
        pr, replay = self.workflow_replay()
        for changes in ({"draft": False}, {"title": "a new title"}, {"body": "a new description"},
                        {"labels": [{"name": "class:I"}]}, {"base": pr["base"] | {"sha": "d" * 40}}):
            with self.subTest(changes=changes):
                replay({}, "current pull request metadata changed during validation",
                       reaches_checker=True, live_changes=changes)

    def test_workflow_refuses_a_failed_final_metadata_fetch(self):
        _, replay = self.workflow_replay()
        calls = replay({}, "No such file", reaches_checker=True, final_fetch_fails=True)
        self.assertEqual(len(calls), 2)

    def test_workflow_recheck_ignores_unchecked_fields_and_label_order(self):
        _, replay = self.workflow_replay()
        labels = [{"name": "class:E", "color": "000000"}, {"name": "help wanted"}]
        calls = replay({"labels": labels}, None, reaches_checker=True, live_changes={
            "labels": [labels[1], labels[0] | {"color": "ffffff"}], "comments": 1,
        })
        self.assertEqual(len(calls), 2)

    def test_workflow_allows_cancellation_after_successful_check_ref(self):
        _, jobs = workflow_mappings(WORKFLOW.read_text(encoding="utf-8"))
        self.assertEqual(jobs["pr-metadata"].get("if"),
                         "always() && (!cancelled() || needs.check-ref.result != 'success')")

    def test_workflow_authenticates_the_scoped_pr_read(self):
        _, replay = self.workflow_replay()
        for _, headers in replay({}, None, reaches_checker=True):
            self.assertIn("Authorization: Bearer fixture-read-token", headers)

    def test_workflow_replay_preserves_blank_and_comment_lines(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        continuation = next(line for line in text.splitlines() if "--retry 2" in line)
        for insert in ("\n", "            # interrupt the curl continuation\n"):
            with self.subTest(insert=insert):
                changed = text.replace(continuation, insert + continuation, 1)
                _, jobs = workflow_mappings(changed)
                fetch = jobs["pr-metadata"]["steps"][1]
                script = LITERAL_RUN(fetch)
                inserted = "\n" if insert == "\n" else insert[10:]
                self.assertIn("\\\n" + inserted + continuation[10:], script)
                result = subprocess.run(
                    ["/bin/bash", "-eo", "pipefail", "-c", "curl() { return 0; }\nexport -f curl\n" + script],
                    env={"RUNNER_TEMP": str(self.directory)}, capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 127, result.stderr)
                self.assertIn("--retry: command not found", result.stderr)

    def test_workflow_concurrency_distinguishes_case_only_retargets(self):
        output = self.directory / "group"
        values = {"PR_NUMBER": "42", "HEAD_SHA": "a" * 40, "BASE_SHA": "c" * 40}
        main = self.run_concurrency_group(output, values | {"BASE_REF": "main"})
        retarget = self.run_concurrency_group(output, values | {"BASE_REF": "Main"})
        self.assertNotEqual(main.casefold(), retarget.casefold())

    def concurrency_group_for(self, pr):
        return self.run_concurrency_group(self.directory / "group", {
            "PR_NUMBER": str(pr["number"]), "HEAD_SHA": pr["head"]["sha"],
            "BASE_REF": pr["base"]["ref"], "BASE_SHA": pr["base"]["sha"],
        })

    def run_concurrency_group(self, output, values, *, text=None):
        if text is None:
            text = WORKFLOW.read_text(encoding="utf-8")
        header, jobs = workflow_mappings(text)
        step = WORKFLOW_SUPPORT["check_ref_step"](
            self, GUARD, header, jobs["check-ref"], "workflow concurrency can cancel check-ref",
        )
        job = jobs["pr-metadata"]
        self.assertEqual(job["needs"], "check-ref")
        concurrency = job["concurrency"]
        group_expression = concurrency["group"].removeprefix("${{ ").removesuffix(" }}")
        self.assertEqual(group_expression.partition(" || ")[0], "needs.check-ref.outputs.group")
        self.assertEqual(concurrency["cancel-in-progress"], "true")
        event_values = {
            "${{ github.event.pull_request.number }}": values["PR_NUMBER"],
            "${{ github.event.pull_request.head.sha }}": values["HEAD_SHA"],
            "${{ github.event.pull_request.base.ref }}": values["BASE_REF"],
            "${{ github.event.pull_request.base.sha }}": values["BASE_SHA"],
        }
        env = {key: event_values[expression] for key, expression in step["env"].items()}
        return RUN_CHECK_REF(self, LITERAL_RUN(step), output, env | {"PATH": "/sbin:/usr/bin:/bin"})

    def test_workflow_configures_bounded_retries_for_pr_fetch(self):
        _, replay = self.workflow_replay()
        for args, _ in replay({}, None, reaches_checker=True):
            self.assertIn("--retry-all-errors", args)
            for option, argument in (("--retry", "2"), ("--retry-max-time", "15"), ("--max-time", "15")):
                self.assertIn(option, args)
                self.assertEqual(args[args.index(option) + 1], argument)
            self.assertIn("--output", args)

    def test_workflow_replay_requires_cache_revalidation(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for header in ("", "--header 'Cache-Control: max-age=0' "):
            changed = text.replace("--header 'Cache-Control: no-cache' ", header, 1)
            self.assertNotEqual(changed, text)
            _, replay = self.workflow_replay(changed)
            with self.subTest(header=header), self.assertRaisesRegex(AssertionError, "Cache-Control: no-cache"):
                replay({}, None, reaches_checker=True)

    def test_event_requires_a_pull_request_object(self):
        event = self.directory / "event.json"
        event.write_text('{"pull_request": null}')
        self.run_check("event has no pull request", "draft", event)

    def test_null_description_is_refused(self):
        self.draft("check runner timeout", None, "description is empty")

    def test_multiline_subject_is_refused(self):
        self.draft("check runner timeout\nsecond subject", BODY, "title must be one line")

    def test_trailing_unicode_line_separator_is_refused(self):
        self.draft("check runner timeout\u2028", BODY, "title must be one line")

    def test_punctuation_in_normal_markdown_is_accepted(self):
        self.draft("Check runner timeout on macOS", 'Use `$shell` with a literal value: "test".')

    def test_empty_ai_trailer_is_refused(self):
        for whitespace in (" ", "\u00a0"):
            with self.subTest(whitespace=whitespace):
                self.draft(
                    "check runner timeout", f"{BODY}\n\nAI-Reviewed-by: {whitespace}",
                    "AI-Reviewed-by is empty", draft=True,
                )

    def test_malformed_optional_draft_signoff_is_refused(self):
        self.draft("check runner timeout", f"{BODY}\n\nSigned-off-by: Alice", "malformed Signed-off-by")

    def test_draft_code_sample_is_not_a_trailer(self):
        self.draft("explain sign-offs", "Show the syntax.\n\n```text\nSigned-off-by: Alice\n```")

    def assert_visible_class_trailer(self, title, body):
        with self.subTest(check="matching label"):
            self.draft(title, body, labels=("class:S",))
        with self.subTest(check="missing label"):
            self.draft(title, body, "Class: S requires label class:S, but no class label is set")
        with self.subTest(check="mismatched draft label"):
            self.draft(title, body, "Class: S requires label class:S", labels=("class:I",), draft=True)

    def test_list_code_sample_does_not_hide_the_class_trailer(self):
        examples = (
            "- ~~~sh\n  echo example\n  ~~~",
            "10. Example\n\n    ```sh\n    echo example\n    ````",
            "- ~~~sh\n  echo example",
        )
        title = "Check runner timeout"
        for example in examples:
            body = f"{BODY}\n\n{example}\n\nClass: S\nAssisted-by: none"
            with self.subTest(example=example):
                self.assert_visible_class_trailer(title, body)

    def test_thematic_break_does_not_hide_trailers_after_fence(self):
        title = "Check runner timeout"
        for marker in ("- - -", "* * *", "___", "  _\t_ _  ", "   ----", "***"):
            body = f"{BODY}\n\n{marker}\n\n  ~~~sh\necho example\n~~~\n\nClass: S\nAssisted-by: none"
            with self.subTest(marker=marker):
                self.squash(f"{title}\n\n{body}\n", "")
                self.assert_visible_class_trailer(title, body)

    def test_gfm_container_boundaries_leave_terminal_trailers_visible(self):
        title = "Check runner timeout"
        for summary in GFM_CONTAINER_SUMMARIES(BODY):
            body = f"{summary}\n\nClass: S\nAssisted-by: none"
            with self.subTest(summary=summary):
                self.squash(f"{title}\n\n{body}\n", "")
                self.assert_visible_class_trailer(title, body)

    def test_list_fence_hides_trailer_shaped_content(self):
        body = f"{BODY}\n\n- ~~~text\n  Class: S\n  ~~~\n\n{METADATA}"
        checker = runpy.run_path(str(CHECK))
        roots = checker["gfm_blocks"](checker["render_gfm"](body))
        self.assertNotIn("Class: S", "".join(text for block in roots.blocks for text in block.text))
        self.draft("check runner timeout", body, labels=("class:I",))

    def test_gfm_examples_cannot_supply_terminal_trailers(self):
        title = "Check runner timeout"
        for example in (indent(METADATA, "    "), indent(METADATA, "> "),
                        f"<pre>\n\n{METADATA}\n</pre>",
                        f"<!--\n{METADATA}\n-->", f"~~~\n{METADATA}"):
            with self.subTest(example=example):
                body = f"{BODY}\n\n{example}"
                self.draft(title, body)
                self.draft(title, body, "label class:I requires a Class: I trailer", labels=("class:I",))
                self.squash(f"{title}\n\n{body}\n", "", "final trailer block needs one valid Class")

    def test_missing_markdown_parser_refuses_validation(self):
        event = self.directory / "event.json"
        event.write_text(json.dumps({"pull_request": {"title": "check runner timeout", "body": BODY,
                                                      "labels": []}}), encoding="utf-8")
        result = subprocess.run([sys.executable, "-I", "-S", str(CHECK), "draft", str(event)],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("required cmarkgfm dependency is unavailable", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_draft_requires_a_summary_before_trailers(self):
        self.draft("check runner timeout", f"<!-- Explain the change. -->\n\n{METADATA}",
                   "explain what changed before the trailer block")

    def test_draft_refuses_a_split_trailer_block(self):
        self.draft("check runner timeout", f"{BODY}\n\nClass: I\n\nAssisted-by: none",
                   "keep the trailers together at the end")

    def test_draft_refuses_reversed_class_and_assistance(self):
        self.draft("check runner timeout", f"{BODY}\n\nAssisted-by: none\nClass: I\n{ALICE}",
                   "Class must immediately precede Assisted-by")

    def test_draft_refuses_a_comment_after_final_trailers(self):
        self.draft("check runner timeout", f"{BODY}\n\n{METADATA}\n{ALICE}\n<!-- note -->",
                   "keep the trailers together at the end")

    def test_draft_refuses_malformed_complete_metadata(self):
        for metadata in ("Class: X\nAssisted-by: none", "Class:  I\nAssisted-by: none",
                         "class: I\nAssisted-by: none", "Class: I\nAssisted-by:none",
                         "Class: I\nAssisted-by: none\nClass: P",
                         "Note: x\nClass: I\nAssisted-by: none"):
            with self.subTest(metadata=metadata):
                self.draft("check runner timeout", f"{BODY}\n\n{metadata}",
                           "trailer block")

    def test_draft_accepts_a_complete_trailer_block(self):
        self.draft("check runner timeout", f"{BODY}\n\nTask: #28\n{METADATA}\n{ALICE}",
                   labels=("class:I",))

    def test_class_label_must_match_the_trailer(self):
        for draft in (False, True):
            with self.subTest(draft=draft):
                self.draft("check runner timeout", f"{BODY}\n\n{METADATA}",
                           "Class: I requires label class:I, found 'class:P'",
                           labels=("class:P",), draft=draft)
                self.draft("check runner timeout", f"{BODY}\n\n{METADATA}",
                           labels=("area:ci-tooling", "class:I"), draft=draft)

    def test_class_trailer_requires_the_class_label(self):
        for draft in (False, True):
            with self.subTest(draft=draft):
                self.draft("check runner timeout", f"{BODY}\n\nClass: S",
                           "Class: S requires label class:S, but no class label is set",
                           labels=("area:ci-tooling",), draft=draft)
                self.draft("check runner timeout", f"{BODY}\n\nClass: S",
                           labels=("class:S",), draft=draft)

    def test_draft_check_refuses_lone_carriage_returns(self):
        self.draft("check runner timeout", f"{BODY}\r\rClass: I\rAssisted-by: none",
                   "body contains a lone carriage return")

    def test_draft_check_accepts_crlf_line_endings(self):
        self.draft("check runner timeout", f"{BODY}\n\n{METADATA}".replace("\n", "\r\n"),
                   labels=("class:I",))

    def test_multiple_class_labels_are_refused(self):
        for draft in (False, True):
            with self.subTest(draft=draft):
                self.draft("check runner timeout", BODY, "use at most one class label",
                           labels=("class:I", "class:R"), draft=draft)
                self.draft("check runner timeout", BODY, labels=("area:ci-tooling",), draft=draft)

    def test_single_class_label_needs_a_trailer_when_ready(self):
        body = f"{BODY}\n\n```text\nClass: E\n```"
        self.draft("check runner timeout", body, "label class:E requires a Class: E trailer",
                   labels=("class:E",))
        self.draft("check runner timeout", body, labels=("class:E",), draft=True)

    def test_unknown_class_label_is_refused_even_on_a_draft(self):
        self.draft("check runner timeout", BODY, "use one of class:S, class:P, class:I, class:E, class:R",
                   labels=("class:i",), draft=True)

    def test_partial_class_trailer_has_one_valid_literal_value(self):
        for trailer in ("Class: X", "class: P", "Class: P\nClass: P"):
            with self.subTest(trailer=trailer):
                self.draft("check runner timeout", f"{BODY}\n\n{trailer}",
                           "use one Class: trailer in literal format", labels=("class:P",), draft=True)
        self.draft("check runner timeout", f"{BODY}\n\nClass: P", labels=("class:P",), draft=True)

    def test_incomplete_label_payload_is_refused(self):
        event = self.directory / "event.json"
        for fields in ({}, {"labels": [{"color": "000000"}]}):
            with self.subTest(fields=fields):
                event.write_text(json.dumps({"pull_request": {"title": "check runner timeout",
                                                             "body": BODY, "draft": False, **fields}}))
                self.run_check("event has no valid pull request labels", "draft", event)

    def test_draft_accepts_assistance_source_spellings(self):
        for value in ("&#x6e;one", "Codex & ChatGPT", "<editor@example.invalid>",
                      "<https://example.invalid>", "[Codex](x)", "<span>Codex</span>",
                      r"[](Codex\)", "[](x)", "<span></span>"):
            with self.subTest(value=value):
                self.draft("check runner timeout", f"{BODY}\n\nClass: I\nAssisted-by: {value}",
                           labels=("class:I",), draft=True)

    def test_draft_refuses_invisible_assistance(self):
        for value in INVISIBLE_ASSISTANCE:
            with self.subTest(value=value):
                self.draft("check runner timeout", f"{BODY}\n\nClass: I\nAssisted-by: {value}",
                           "Assisted-by needs a visible value", draft=True)

    def test_draft_refuses_ai_credit_after_signoff(self):
        self.draft("check runner timeout", f"{BODY}\n\n{METADATA}\n{ALICE}\nAI-Reviewed-by: Model",
                   "AI-Reviewed-by must precede human sign-offs")

    def test_draft_refuses_ai_credit_after_signoff_in_partial_block(self):
        self.draft("check runner timeout", f"{BODY}\n\n{ALICE}\nAI-Reviewed-by: Model",
                   "AI-Reviewed-by must precede human sign-offs")

    def test_draft_accepts_ai_credit_before_signoff(self):
        self.draft("check runner timeout", f"{BODY}\n\n{METADATA}\nAI-Reviewed-by: Model\n{ALICE}",
                   labels=("class:I",))

    def test_long_single_line_subject_warns_without_refusing_a_draft(self):
        result = self.draft("a" * 73, BODY)
        self.assertIn("subject is 73 characters", result.stderr)

    def test_squash_preserves_every_required_signoff(self):
        message = f"check runner timeout\n\n{BODY}\n\n{METADATA}\n{BOB}\n{ALICE}\n"
        self.squash(message, f"{ALICE}\n{BOB}\n")

    def test_squash_preserves_terminal_signoff_spacing(self):
        signoff = ALICE + "  "
        self.squash(f"check runner timeout\n\n{BODY}\n\n{METADATA}\n{signoff}\n\n", f"{signoff}\n")

    def test_squash_refuses_missing_signoff(self):
        message = f"check runner timeout\n\n{BODY}\n\n{ALICE}\n"
        self.squash(message, f"{ALICE}\n{BOB}\n", "missing required sign-off")

    def test_squash_refuses_a_changed_signoff(self):
        changed = ALICE.replace("Alice Example", "Alice")
        message = f"check runner timeout\n\n{BODY}\n\n{changed}\n"
        self.squash(message, f"{ALICE}\n", "missing required sign-off")

    def test_squash_requires_signoff_in_terminal_trailers(self):
        message = f"check runner timeout\n\n{ALICE}\n\n{BODY}\n"
        self.squash(message, f"{ALICE}\n", "missing required sign-off")

    def test_squash_refuses_signoff_folded_into_another_trailer(self):
        message = f"check runner timeout\n\n{BODY}\n\nNote: example\n {ALICE}\n"
        self.squash(message, f"{ALICE}\n", "missing required sign-off")

    def test_squash_refuses_unicode_whitespace_folded_into_signoff(self):
        message = f"check runner timeout\n\n{BODY}\n\n{ALICE}\n\t\u00a0\n"
        self.squash(message, f"{ALICE}\n", "malformed Signed-off-by")

    def test_squash_refuses_malformed_signoff_evidence(self):
        message = f"check runner timeout\n\n{BODY}\n\n{ALICE}\n"
        self.squash(message, "not a sign-off\n", "malformed required sign-off")

    def test_squash_accepts_an_explicit_empty_signoff_list(self):
        self.squash(f"check runner timeout\n\n{BODY}\n\n{METADATA}\n", "")

    def test_squash_requires_a_summary_before_trailers(self):
        self.squash(f"check runner timeout\n\n{METADATA}\n{ALICE}\n", f"{ALICE}\n",
                    "explain what changed before the trailer block")

    def test_squash_requires_class_and_assistance_in_the_final_block(self):
        for metadata in ("Assisted-by: none", "Class: I", "Class: X\nAssisted-by: none",
                         f"{METADATA}\nClass: I"):
            with self.subTest(metadata=metadata):
                self.squash(f"check runner timeout\n\n{BODY}\n\n{metadata}\n{ALICE}\n", f"{ALICE}\n",
                            "final trailer block needs one valid Class and one Assisted-by")

    def test_squash_refuses_reversed_class_and_assistance(self):
        self.squash(f"check runner timeout\n\n{BODY}\n\nAssisted-by: none\nClass: I\n{ALICE}\n",
                    f"{ALICE}\n", "Class must immediately precede Assisted-by")

    def test_squash_requires_literal_class_and_assistance(self):
        for metadata in ("Class:  I\nAssisted-by: none", "Class: I \nAssisted-by: none",
                         "class: I\nAssisted-by: none", "Class: I\nassisted-by: none",
                         "Class: I\nAssisted-by:none"):
            with self.subTest(metadata=metadata):
                self.squash(f"check runner timeout\n\n{BODY}\n\n{metadata}\n{ALICE}\n", f"{ALICE}\n",
                            "Class and Assisted-by must use their literal format")

    def test_squash_refuses_invisible_assistance(self):
        for value in INVISIBLE_ASSISTANCE:
            with self.subTest(value=value):
                self.squash(f"check runner timeout\n\n{BODY}\n\nClass: I\nAssisted-by: {value}\n{ALICE}\n",
                            f"{ALICE}\n", "Assisted-by needs a visible value")

    def test_squash_refuses_ai_credit_after_signoff(self):
        self.squash(f"check runner timeout\n\n{BODY}\n\n{METADATA}\n{ALICE}\nAI-Reviewed-by: Model\n",
                    f"{ALICE}\n", "AI-Reviewed-by must precede human sign-offs")

    def test_squash_accepts_ai_credit_before_signoff(self):
        self.squash(f"check runner timeout\n\n{BODY}\n\n{METADATA}\nAI-Reviewed-by: Model\n{ALICE}\n",
                    f"{ALICE}\n")

    def test_squash_allows_one_task_before_class(self):
        self.squash(f"check runner timeout\n\n{BODY}\n\nTask: #28\n{METADATA}\n{ALICE}\n",
                    f"{ALICE}\n")

    def test_squash_refuses_other_trailers_before_class(self):
        for prefix in ("Note: x", "Task: #28\nTask: #29", "Task: #28 "):
            with self.subTest(prefix=prefix):
                self.squash(f"check runner timeout\n\n{BODY}\n\n{prefix}\n{METADATA}\n{ALICE}\n",
                            f"{ALICE}\n", "at most one literal Task may precede Class")

    def test_squash_warns_on_long_prose_and_keeps_the_exact_message(self):
        words = "word " * 501
        result = self.squash(f"check runner timeout\n\n{words}\n\n{METADATA}\n{ALICE}\n", f"{ALICE}\n")
        self.assertIn("squash body is 501 words", result.stderr)

    def test_squash_word_count_excludes_the_final_trailers(self):
        words = "word " * 500
        result = self.squash(f"check runner timeout\n\n{words}\n\n{METADATA}\n{ALICE}\n", f"{ALICE}\n")
        self.assertEqual(result.stderr, "")


class QueueCommitTests(unittest.TestCase):
    """Exercise queue-commit verification against real Git objects and ci.yml."""

    BOT = "Signed-off-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>"
    AUTHOR = "Alice Example <alice@example.invalid>"
    LANDED_BODY = (
        "The first paragraph is one line that is much longer than seventy-two characters, "
        "because our real messages keep every paragraph on one line and must not be wrapped by anything.\n\n"
        "## Tests\n\n"
        "The invented checks pass. A list follows:\n\n"
        "- one entry with `code` in it\n"
        "- a second entry"
    )
    LANDED_CREDITS = (
        "Class: E\n"
        "Assisted-by: Example Model One, Example Model Two\n"
        "AI-Reviewed-by: Example Model Three"
    )
    LANDED_SIGNOFFS = (
        "Signed-off-by: Trial Person <trial@example.com>\n"
        "Signed-off-by: Second Person <second@example.com>"
    )

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "commit.gpgsign", "false")
        self.base_tree = self.tree("base")
        self.head_tree = self.tree("changed")
        self.base = self.commit(self.base_tree, [], "base commit\n")

    def git(self, *args, data=None, author=AUTHOR):
        return MESSAGE_SUPPORT["git"](self.repo, *args, data=data, author=author)

    def tree(self, contents):
        return MESSAGE_SUPPORT["create_tree"](self.repo, contents, author=self.AUTHOR)

    def commit(self, tree, parents, message, author=AUTHOR):
        return MESSAGE_SUPPORT["create_commit"](self.repo, tree, parents, message, author=author)

    def checkout(self, oid):
        self.git("update-ref", "--no-deref", "HEAD", oid)

    def queue_ref(self, number=12, base=None):
        return f"refs/heads/gh-readonly-queue/main/pr-{number}-{base or self.base}"

    def valid_message(self, title="Check runner timeout (#12)", body=BODY, trailers=f"{METADATA}\n{ALICE}", ending="\n"):
        return f"{title}\n\n{body}\n\n{trailers}{ending}"

    def check_queue(self, commit_oid, *, base=None, ref=None, expected_error=None):
        result = subprocess.run(
            [sys.executable, str(CHECK), "queue-commit",
             "--base", self.base if base is None else base,
             "--ref", self.queue_ref() if ref is None else ref,
             "--", commit_oid],
            cwd=self.repo, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0 if expected_error is None else 1, result.stderr)
        if expected_error is None:
            self.assertIn("queue-commit message checks passed", result.stdout)
        else:
            self.assertIn(expected_error, result.stderr)
            self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        return result

    def test_rejoin_queue_signoffs_handles_exact_github_blank_line(self):
        checker = runpy.run_path(str(CHECK))
        rejoin = checker["rejoin_queue_signoffs"]
        landed = f"{self.LANDED_BODY}\n\n{self.LANDED_CREDITS}\n\n{self.LANDED_SIGNOFFS}\n"
        contiguous = f"{self.LANDED_BODY}\n\n{self.LANDED_CREDITS}\n{self.LANDED_SIGNOFFS}\n"
        self.assertEqual(rejoin(landed), contiguous)
        self.assertEqual(rejoin(contiguous), contiguous)
        unchanged_cases = (
            ("two blank lines", f"{self.LANDED_BODY}\n\n{self.LANDED_CREDITS}\n\n\n{self.LANDED_SIGNOFFS}\n"),
            ("space blank line", f"{self.LANDED_BODY}\n\n{self.LANDED_CREDITS}\n \n{self.LANDED_SIGNOFFS}\n"),
            ("blank between class and assisted", f"{BODY}\n\nClass: E\n\nAssisted-by: none\n{ALICE}\n"),
            ("blank between assisted and reviewer",
             f"{BODY}\n\n{METADATA}\n\nAI-Reviewed-by: Model\n{ALICE}\n"),
            ("blank between two sign-offs", f"{BODY}\n\n{METADATA}\n{ALICE}\n\n{BOB}\n"),
            ("blank before and between sign-offs", f"{BODY}\n\n{METADATA}\n\n{ALICE}\n\n{BOB}\n"),
            ("non-signoff after blank line", f"{BODY}\n\n{METADATA}\n\n{ALICE}\nAI-Reviewed-by: Model\n"),
            ("folded continuation after signoff", f"{BODY}\n\n{METADATA}\n\n{ALICE}\n continued\n"),
            ("prose attached to credits", f"{BODY}\n{METADATA}\n\n{ALICE}\n"),
            ("divider before signoffs", f"{BODY}\n\n---------\n\n{ALICE}\n{BOB}\n"),
        )
        for label, body in unchanged_cases:
            with self.subTest(label=label):
                self.assertEqual(rejoin(body), body)

    def test_queue_commit_accepts_landed_queue_message_and_contiguous_form(self):
        landed_trailers = f"{self.LANDED_CREDITS}\n\n{self.LANDED_SIGNOFFS}"
        for label, trailers, ending in (
                ("exact landed message", landed_trailers, ""),
                ("landed message with final LF", landed_trailers, "\n"),
                ("contiguous trailer block", f"{self.LANDED_CREDITS}\n{self.LANDED_SIGNOFFS}", ""),
                ("task plus credits with blank line before one sign-off",
                 f"Task: #2\n{self.LANDED_CREDITS}\n\nSigned-off-by: Trial Person <trial@example.com>", "\n"),
        ):
            with self.subTest(label=label):
                message = self.valid_message(
                    title="Add a second note (#2)", body=self.LANDED_BODY, trailers=trailers, ending=ending,
                )
                oid = self.commit(self.head_tree, [self.base], message)
                self.assertEqual(self.git("cat-file", "commit", oid).partition(b"\n\n")[2], message.encode())
                self.checkout(oid)
                self.check_queue(oid, ref=self.queue_ref(number=2))

    def test_queue_commit_refuses_invalid_trailer_blank_lines_and_order(self):
        for label, body, trailers, diagnostic in (
                ("two blank lines before sign-offs", self.LANDED_BODY,
                 f"{self.LANDED_CREDITS}\n\n\n{self.LANDED_SIGNOFFS}", "keep the trailers together at the end"),
                ("whitespace blank line before sign-offs", self.LANDED_BODY,
                 f"{self.LANDED_CREDITS}\n \n{self.LANDED_SIGNOFFS}", "keep the trailers together at the end"),
                ("blank line between Class and Assisted-by", self.LANDED_BODY,
                 f"Class: E\n\nAssisted-by: Example Model One\n{self.LANDED_SIGNOFFS}",
                 "keep the trailers together at the end"),
                ("blank line between Assisted-by and AI-Reviewed-by", self.LANDED_BODY,
                 f"Class: E\nAssisted-by: Example Model One\n\nAI-Reviewed-by: Example Model Three\n{self.LANDED_SIGNOFFS}",
                 "keep the trailers together at the end"),
                ("blank line between two sign-offs", self.LANDED_BODY,
                 f"{self.LANDED_CREDITS}\nSigned-off-by: Trial Person <trial@example.com>\n\n"
                 "Signed-off-by: Second Person <second@example.com>",
                 "keep the trailers together at the end"),
                ("blank line before and between two sign-offs", self.LANDED_BODY,
                 f"{self.LANDED_CREDITS}\n\nSigned-off-by: Trial Person <trial@example.com>\n\n"
                 "Signed-off-by: Second Person <second@example.com>",
                 "keep the trailers together at the end"),
                ("sign-off before credits contiguous", self.LANDED_BODY,
                 f"Signed-off-by: Trial Person <trial@example.com>\n{self.LANDED_CREDITS}",
                 "at most one literal Task may precede Class"),
                ("sign-off before credits separated", self.LANDED_BODY,
                 f"Signed-off-by: Trial Person <trial@example.com>\n\n{self.LANDED_CREDITS}\n\n"
                 "Signed-off-by: Second Person <second@example.com>",
                 "keep the trailers together at the end"),
                ("second group of trailers earlier in body",
                 f"{self.LANDED_BODY}\n\nClass: I\nAssisted-by: Earlier Model",
                 f"{self.LANDED_CREDITS}\n\n{self.LANDED_SIGNOFFS}",
                 "keep the trailers together at the end"),
        ):
            with self.subTest(label=label):
                message = self.valid_message(
                    title="Add a second note (#2)", body=body, trailers=trailers, ending="\n",
                )
                oid = self.commit(self.head_tree, [self.base], message)
                self.checkout(oid)
                self.check_queue(oid, ref=self.queue_ref(number=2), expected_error=diagnostic)

    def test_queue_commit_refuses_oversized_body_before_parsing(self):
        check = runpy.run_path(str(CHECK))["check_queue_commit"]
        at_limit = "a" * (128 * 1024 - len(f"\n\n{METADATA}\n{ALICE}"))
        for extra, blocked_call in (("é", "rejoin_queue_signoffs"), ("a", "render_gfm")):
            with self.subTest(blocked_call=blocked_call):
                message = self.valid_message(body=at_limit + extra, ending="")
                oid = self.commit(self.head_tree, [self.base], message)
                self.checkout(oid)
                with (chdir(self.repo),
                      patch.dict(check.__globals__, {blocked_call: lambda _: self.fail(f"called {blocked_call}")}),
                      self.assertRaisesRegex(ValueError, "body exceeds the byte limit")):
                    check(oid, self.base, self.queue_ref())

    def test_queue_commit_accepts_body_at_limit_after_rejoining_signoffs(self):
        summary = "a" * (128 * 1024 - len(f"\n\n{METADATA}\n{ALICE}"))
        message = self.valid_message(body=summary, trailers=f"{METADATA}\n\n{ALICE}", ending="")
        oid = self.commit(self.head_tree, [self.base], message)
        self.checkout(oid)
        self.check_queue(oid)

    def test_queue_commit_removes_only_one_pr_number_suffix(self):
        exact = self.commit(self.head_tree, [self.base], self.valid_message(title="a" * 72 + " (#12)"))
        self.checkout(exact)
        self.assertEqual(self.check_queue(exact).stderr, "")
        double = self.commit(self.head_tree, [self.base], self.valid_message(title="a" * 67 + " (#12) (#12)"))
        self.checkout(double)
        self.assertIn("subject is 73 characters", self.check_queue(double).stderr)

    def test_queue_commit_refuses_well_formed_wrong_base(self):
        other_base = self.commit(self.base_tree, [self.base], "other base\n")
        oid = self.commit(self.head_tree, [self.base], self.valid_message())
        self.checkout(oid)
        self.check_queue(oid, base=other_base, ref=self.queue_ref(base=other_base),
                         expected_error="queue commit must have only the merge group base as its parent")

    def test_queue_commit_refuses_missing_base_object(self):
        missing = "f" * 40
        oid = self.commit(self.head_tree, [self.base], self.valid_message())
        self.checkout(oid)
        self.check_queue(oid, base=missing, ref=self.queue_ref(base=missing),
                         expected_error="could not read the input or required Git data")

    def test_queue_commit_refuses_merge_commit_with_two_parents(self):
        side = self.commit(self.head_tree, [self.base], "side\n")
        merged = self.commit(self.head_tree, [self.base, side], self.valid_message())
        self.checkout(merged)
        self.check_queue(merged, expected_error="queue commit must have only the merge group base as its parent")

    def test_queue_commit_refuses_root_commit_without_parent(self):
        orphan = self.commit(self.head_tree, [], self.valid_message())
        self.checkout(orphan)
        self.check_queue(orphan, expected_error="queue commit must have only the merge group base as its parent")

    def test_queue_commit_refuses_commit_matching_base(self):
        self.checkout(self.base)
        self.check_queue(self.base, expected_error="queue commit matches its base")

    def test_queue_commit_refuses_checkout_head_mismatch(self):
        oid = self.commit(self.head_tree, [self.base], self.valid_message())
        other = self.commit(self.head_tree, [self.base], self.valid_message(title="Other (#12)"))
        self.checkout(other)
        self.check_queue(oid, expected_error="checkout HEAD differs from the queue commit")

    def test_queue_commit_refuses_invalid_or_mismatched_refs(self):
        oid = self.commit(self.head_tree, [self.base], self.valid_message())
        self.checkout(oid)
        for ref, diagnostic in (
                (f"refs/heads/gh-readonly-queue/main/nested/pr-12-{self.base}", "expected a main merge queue ref"),
                (f"refs/heads/gh-readonly-queue/other/pr-12-{self.base}", "expected a main merge queue ref"),
                (f"refs/heads/gh-readonly-queue/main/pr-0-{self.base}", "expected a main merge queue ref"),
                (f"refs/heads/gh-readonly-queue/main/pr-12-{'c' * 40}", "merge queue ref base SHA differs from base")):
            with self.subTest(ref=ref):
                self.check_queue(oid, ref=ref, expected_error=diagnostic)

    def test_queue_commit_refuses_git_replace_and_graft(self):
        side = self.commit(self.head_tree, [self.base], "side\n")
        merged = self.commit(self.head_tree, [self.base, side], self.valid_message())
        single = self.commit(self.head_tree, [self.base], self.valid_message())
        self.git("replace", merged, single)
        self.checkout(merged)
        self.check_queue(merged, expected_error="queue commit must have only the merge group base as its parent")
        self.git("replace", "-d", merged)
        (self.repo / ".git/info/grafts").write_text(f"{merged} {self.base}\n", encoding="utf-8")
        self.check_queue(merged, expected_error="queue commit must have only the merge group base as its parent")

    def test_queue_commit_refuses_invalid_title_suffixes(self):
        for title, diagnostic in (
                ("Check runner timeout", "queue commit title must end with ' (#12)'"),
                ("Check runner timeout (#13)", "queue commit title must end with ' (#12)'"),
                ("Check runner timeout (#12) ", "queue commit title must end with ' (#12)'"),
                (" (#12)", "title is empty"),
                ("Check timeout (#12)\nSecond line (#12)", "title must be one line")):
            with self.subTest(title=title):
                oid = self.commit(self.head_tree, [self.base], self.valid_message(title=title))
                self.checkout(oid)
                self.check_queue(oid, expected_error=diagnostic)

    def test_queue_commit_refuses_excess_trailing_newlines_and_crlf(self):
        for label, message, diagnostic in (
                ("two trailing newlines", self.valid_message(ending="\n\n"), "must not end with a blank line"),
                ("three trailing newlines", self.valid_message(ending="\n\n\n"), "must not end with a blank line"),
                ("trailing whitespace line", self.valid_message(ending="\n \n"), "must not end with a blank line"),
                ("CRLF line endings", self.valid_message().replace("\n", "\r\n"), "LF line endings")):
            with self.subTest(label=label):
                oid = self.commit(self.head_tree, [self.base], message)
                self.checkout(oid)
                self.check_queue(oid, expected_error=diagnostic)

    def test_queue_commit_refuses_missing_signoff(self):
        oid = self.commit(self.head_tree, [self.base], self.valid_message(trailers=METADATA))
        self.checkout(oid)
        self.check_queue(oid, expected_error="queue commit has no human sign-off in the final trailer block")

    def test_queue_commit_refuses_bot_only_signoff(self):
        oid = self.commit(self.head_tree, [self.base], self.valid_message(trailers=f"{METADATA}\n{self.BOT}"))
        self.checkout(oid)
        self.check_queue(oid, expected_error="queue commit has no human sign-off in the final trailer block")

    def test_queue_commit_refuses_signoff_only_in_prose_or_code(self):
        for label, body, trailers, diagnostic in (
                ("sign-off in prose paragraph", f"{BODY}\n\n{ALICE}\n\nMore prose.", METADATA,
                 "keep the trailers together at the end"),
                ("sign-off inline in prose", f"{BODY} Example: {ALICE}.", METADATA,
                 "queue commit has no human sign-off in the final trailer block"),
                ("sign-off in fenced code block", f"{BODY}\n\n```text\n{ALICE}\n```", METADATA,
                 "queue commit has no human sign-off in the final trailer block"),
                ("sign-off in HTML comment", f"{BODY}\n\n<!--\n{ALICE}\n-->", METADATA,
                 "queue commit has no human sign-off in the final trailer block"),
                ("sign-off folded into another trailer", BODY, f"{METADATA}\nNote: example\n {ALICE}",
                 "keep the trailers together at the end")):
            with self.subTest(label=label):
                oid = self.commit(self.head_tree, [self.base], self.valid_message(body=body, trailers=trailers))
                self.checkout(oid)
                self.check_queue(oid, expected_error=diagnostic)

    def test_queue_commit_refuses_two_commits_joined_by_github(self):
        with_early_trailers = (
            "Add note 9 (#9)\n\n"
            "* Add note 9\n\n"
            "Explain the first commit on one line.\n\n"
            "Class: E\n"
            "Assisted-by: Example Model One\n"
            "AI-Reviewed-by: Example Model Two\n"
            f"{ALICE}\n\n"
            "* Second commit\n\n"
            f"{BOB}\n\n"
            "---------\n\n"
            f"{ALICE}\n"
            f"{BOB}\n"
        )
        without_early_trailers = (
            "Add note 9 (#9)\n\n"
            "* Add note 9\n\n"
            "Explain the first commit on one line.\n\n"
            "* Second commit\n\n"
            "Explain the second commit on one line.\n\n"
            "---------\n\n"
            f"{ALICE}\n"
            f"{BOB}\n"
        )
        for label, message, diagnostic in (
                ("earlier trailers plus divider", with_early_trailers, "keep the trailers together at the end"),
                ("divider with sign-offs only", without_early_trailers,
                 "final trailer block needs one valid Class and one Assisted-by")):
            with self.subTest(label=label):
                oid = self.commit(self.head_tree, [self.base], message)
                self.checkout(oid)
                self.check_queue(oid, ref=self.queue_ref(number=9), expected_error=diagnostic)

    def test_queue_commit_refuses_missing_class_or_assistance(self):
        for trailers in (f"Assisted-by: none\n{ALICE}", f"Class: I\n{ALICE}", ALICE):
            with self.subTest(trailers=trailers):
                oid = self.commit(self.head_tree, [self.base], self.valid_message(trailers=trailers))
                self.checkout(oid)
                self.check_queue(oid, expected_error="final trailer block needs one valid Class and one Assisted-by")

    def test_queue_commit_refuses_ai_reviewed_by_after_signoff(self):
        oid = self.commit(self.head_tree, [self.base],
                          self.valid_message(trailers=f"{METADATA}\n{ALICE}\nAI-Reviewed-by: Model"))
        self.checkout(oid)
        self.check_queue(oid, expected_error="AI-Reviewed-by must precede human sign-offs")

    def test_ready_and_queue_check_the_same_credit_values(self):
        check_pr = runpy.run_path(str(CHECK))["check_pr_message"]
        values = (
            ("Model & 2, _Reviewer_", True),
            ("7", True),
            ("R&D; QA", False),
            ("AT&T; Gemini", False),
            ("Research &copywriting", False),
            ("Model &", False),
            ("Model &amp; Reviewer", False),
            ("Modèle", False),
            ("☆", False),
            ("--", False),
            *[(f"Model{char}2", False) for char in "<>[]`\\*~\t\x7f"],
        )
        for key in ("Assisted-by", "AI-Reviewed-by"):
            for value, accepted in values:
                with self.subTest(key=key, value=value):
                    credits = METADATA.replace("none", value) if key == "Assisted-by" else f"{METADATA}\n{key}: {value}"
                    pr = {"title": "Check runner timeout", "body": f"{BODY}\n\n{credits}\n{ALICE}",
                          "draft": False, "labels": [{"name": "class:I"}]}
                    diagnostic = f"{key} must contain"
                    if accepted:
                        check_pr(pr)
                    else:
                        with self.assertRaisesRegex(ValueError, diagnostic):
                            check_pr(pr)
                    oid = self.commit(self.head_tree, [self.base], self.valid_message(trailers=f"{credits}\n\n{ALICE}"))
                    self.checkout(oid)
                    self.check_queue(oid, expected_error=None if accepted else diagnostic)

    def test_queue_commit_accepts_angle_brackets_in_prose_and_unicode_signer(self):
        message = self.valid_message(body="Read <file> here.",
                                     trailers=f"{METADATA}\n\nSigned-off-by: 李 <li@example.invalid>")
        oid = self.commit(self.head_tree, [self.base], message)
        self.checkout(oid)
        self.check_queue(oid)

    def test_queue_commit_refuses_invisible_signer_name(self):
        message = self.valid_message(trailers=f"{METADATA}\nSigned-off-by: \u3164 <alice@example.invalid>")
        oid = self.commit(self.head_tree, [self.base], message)
        self.checkout(oid)
        self.check_queue(oid, expected_error="queue commit has no human sign-off")

    def test_ci_gates_runs_queue_commit_step_with_expected_bindings(self):
        ci = ROOT / ".github/workflows/ci.yml"
        _, jobs = WORKFLOW_SUPPORT["workflow_mappings"](GUARD, ci.name, ci.read_text(encoding="utf-8"))
        steps = GUARD["job_steps"](jobs["gates"], "expected gates steps")
        self.assertTrue(GUARD["unconditional_step"](steps[0]))
        self.assertEqual(steps[0]["with"]["fetch-depth"], "0")
        matches = [step for step in steps if step.get("name") == "Check merge queue commit message"]
        self.assertEqual(len(matches), 1)
        step = matches[0]
        self.assertEqual(step.get("if"), "github.event_name == 'merge_group'")
        self.assertEqual(step.get("env"), {
            "COMMIT": "${{ github.sha }}",
            "BASE": "${{ github.event.merge_group.base_sha }}",
            "REF": "${{ github.ref }}",
        })
        self.assertFalse(GUARD["matching_keys"](step, "shell", "working-directory", "continue-on-error"))
        self.assertEqual(LITERAL_RUN(step), GUARD["QUEUE_MESSAGE_COMMAND"])
        runner_temp = self.repo / "runner-temp"
        log = self.repo / "recorded-args.json"
        python = runner_temp / "pr-metadata-venv/bin/python"
        python.parent.mkdir(parents=True)
        python.write_text(
            f"#!{sys.executable} -I\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"Path({str(log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
            encoding="utf-8",
        )
        python.chmod(0o700)
        head = "a" * 40
        ref = self.queue_ref(number=12)
        result = subprocess.run(
            ["/bin/bash", "-eo", "pipefail", "-c", LITERAL_RUN(step)],
            cwd=ROOT,
            env={"PATH": "/usr/bin:/bin", "RUNNER_TEMP": str(runner_temp),
                 "COMMIT": head, "BASE": self.base, "REF": ref},
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(log.read_text(encoding="utf-8")), [
            "-I", "scripts/check-pr-message.py", "queue-commit", "--base", self.base, "--ref", ref, "--", head,
        ])


if __name__ == "__main__":
    unittest.main()
