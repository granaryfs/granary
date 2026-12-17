#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the label catalog, issue forms and sync command."""

from functools import partial
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / ".github/labels.yml"
SYNC = Path(__file__).with_name("sync-labels.py")
WORKFLOW = ROOT / ".github/workflows/labels-sync.yml"
GUARD = runpy.run_path(str(SYNC.with_name("check-fork-guard.py")))
WORKFLOW_SUPPORT = runpy.run_path(str(SYNC.with_name("workflow-test-support.py")))
check_reviewed_workflow_fixture = partial(WORKFLOW_SUPPORT["check_reviewed_workflow_fixture"], GUARD, WORKFLOW)
RUN_CHECK_REF = WORKFLOW_SUPPORT["run_check_ref"]


class LabelsTest(unittest.TestCase):
    def test_catalog_has_one_definition_per_approved_and_retained_label(self):
        labels = runpy.run_path(str(SYNC))["load_catalog"](CATALOG)
        self.assertEqual(sorted(label["name"] for label in labels), [
            "area:ci-tooling", "area:cli", "area:client", "area:docs", "area:nix-artifact",
            "area:perf-bench", "area:server-store", "area:vfs-fuse",
            "class:E", "class:I", "class:P", "class:R", "class:S",
            "dependencies", "duplicate", "github_actions", "good first issue", "help wanted",
            "invalid", "priority:p1", "priority:p2", "priority:p3", "question",
            "status:blocked", "status:needs-design", "status:needs-triage", "status:owner-decision",
            "type:bug", "type:debt", "type:documentation", "type:enhancement", "wontfix",
        ])
        for label in labels:
            with self.subTest(label=label["name"]):
                self.assertEqual(set(label), {"name", "color", "description"})
                self.assertRegex(label["color"], r"\A[0-9a-f]{6}\Z")
                self.assertTrue(label["description"].strip())

    def test_issue_forms_seed_the_approved_labels(self):
        labels = runpy.run_path(str(SYNC))["load_catalog"](CATALOG)
        catalog_names = {label["name"] for label in labels}
        for form, expected in {
            "bug": ["type:bug", "status:needs-triage"],
            "design": ["status:needs-triage"],
            "task": ["status:needs-triage"],
        }.items():
            with self.subTest(form=form):
                path = ROOT / ".github/ISSUE_TEMPLATE" / f"{form}.yml"
                lines = path.read_text(encoding="utf-8").splitlines()
                declarations = [line.removeprefix("labels:") for line in lines
                                if line.startswith("labels:")]
                self.assertEqual(len(declarations), 1)
                defaults = json.loads(declarations[0])
                self.assertIsInstance(defaults, list)
                self.assertCountEqual(defaults, expected)
                self.assertEqual(set(defaults) - catalog_names, set())

    def test_sync_upserts_only_labels_from_the_catalog(self):
        result = self.sync("""\
- name: "class:S"
  color: "5319e7"
  description: "Safety guarantee; includes checks # reviewed"
- name: "help wanted"
  color: "008672"
  description: "Extra attention is needed"
""", pages=[[{"name": "class:S"}, {"name": "retained"}]])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([json.loads(line) for line in result.stdout.splitlines()], [
            ["label", "create", "--force", "--color", "5319e7", "--description",
             "Safety guarantee; includes checks # reviewed", "--", "class:S"],
            ["label", "create", "--force", "--color", "008672", "--description",
             "Extra attention is needed", "--", "help wanted"],
        ])

    def test_sync_stops_after_the_second_write_fails(self):
        result = self.sync("""\
- {name: "first", color: "000000", description: "First"}
- {name: "second", color: "111111", description: "Second"}
- {name: "third", color: "222222", description: "Third"}
""", fail_write="second")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("could not sync label 'second'", result.stderr)
        self.assertEqual([json.loads(line)[-1] for line in result.stdout.splitlines()], ["first", "second"])

    def test_sync_requires_complete_label_inventory_before_writing(self):
        catalog = '- {name: "class:I", color: "5319e7", description: "Internal change"}\n'
        for pages in (None, [], [[{}]], [[{"name": "class:i"}], [{"name": "class:I"}]]):
            with self.subTest(pages=pages):
                result = self.sync(catalog, pages=pages)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("could not read existing labels", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_sync_reports_a_bounded_inventory_http_failure_before_writing(self):
        catalog = '- {name: "class:I", color: "5319e7", description: "Internal change"}\n'
        for diagnostic in ("gh: HTTP 403: fixture-private-detail", "gh: fixture-private-detail (HTTP 403)"):
            with self.subTest(diagnostic=diagnostic):
                result = self.sync(catalog, pages=None, inventory_error=(
                    diagnostic + "\n::warning::fixture-private-detail\x1b[31m" + "!" * 4096
                ))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("HTTP 403 Forbidden", result.stderr)
                self.assertNotIn("fixture-private-detail", result.stderr)
                self.assertNotIn("\x1b", result.stderr)
                self.assertEqual(len(result.stderr.splitlines()), 1)
                self.assertLess(len(result.stderr), 128)

    def test_sync_reports_required_case_only_rename_before_writing(self):
        result = self.sync("""\
- {name: "help wanted", color: "008672", description: "Help"}
- {name: "class:I", color: "5319e7", description: "Internal change"}
""", pages=[[{"name": "unmanaged"}], [{"name": "class:i"}]])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rename repository label 'class:i' to 'class:I'", result.stderr)
        self.assertIn("revalidate affected open PRs", result.stderr)
        self.assertIn("CONTRIBUTING.md#rename-a-repository-label", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_sync_rejects_duplicate_names_before_writing(self):
        result = self.sync("""\
- {name: "bug", color: "d73a4a", description: "Something isn't working"}
- {name: "BUG", color: "ffffff", description: "Duplicate name"}
""")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate label name", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_sync_rejects_extra_arguments_before_gh(self):
        catalog = '- {name: "bug", color: "d73a4a", description: "Bug"}\n'
        for extra in ("--dry-run", "other.yml"):
            with self.subTest(extra=extra):
                result = self.sync(catalog, extra, expect_no_gh=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("usage: python3 -I scripts/sync-labels.py LABELS_YAML", result.stderr)

    def test_sync_rejects_unknown_catalog_fields_before_gh(self):
        result = self.sync("""\
- {name: "bug", color: "d73a4a", description: "Bug"}
- name: "help wanted"
  color: "008672"
  description: "Help"
  descripton: "Misspelled field"
""", expect_no_gh=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exactly name, color, and description", result.stderr)

    def test_sync_rejects_invalid_later_entry_before_writing(self):
        result = self.sync("""\
- name: "bug"
  color: "d73a4a"
  description: "Something isn't working"
- name: "help wanted"
  color: "not-hex"
  description: "Extra attention is needed"
""")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("six-digit color", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_sync_rejects_invalid_later_arguments_before_writing(self):
        for field in ("name", "description"):
            for bad in ("\0", "\ud800"):
                with self.subTest(field=field, bad=bad):
                    later = {"name": "help wanted", "color": "008672", "description": "Help"}
                    later[field] += bad
                    fields = ", ".join(f"{key}: {json.dumps(value)}" for key, value in later.items())
                    result = self.sync(
                        '- {name: "bug", color: "d73a4a", description: "Bug"}\n'
                        f"- {{{fields}}}\n"
                    )
                    self.assertEqual(result.stdout, "")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"label {field}", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_label_sync_rules_still_apply_after_a_workflow_is_pinned(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        GUARD["check_workflow"](WORKFLOW.name, text, public=True, path=WORKFLOW)
        for old, new, diagnostic in (
            ("      contents: read\n", "      contents: write\n", "permissions"),
            ("      issues: write\n", "", "permissions"),
            ("        env:\n", "        working-directory: .github\n        env:\n", "sync step.*workspace"),
        ):
            changed = text.replace(old, new, 1)
            self.assertNotEqual(text, changed)
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, diagnostic):
                check_reviewed_workflow_fixture(changed)

    def test_label_sync_reports_missing_main_only_condition(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        sync = GUARD["jobs"](GUARD["uncommented"](text), WORKFLOW.name)["sync"]
        condition, = (line for line in sync if line.startswith("    if:"))
        changed = text.replace(condition + "\n", "", 1)
        with self.assertRaisesRegex(ValueError, "labels-sync.*main-only condition"):
            check_reviewed_workflow_fixture(changed)

    def test_workflow_syncs_the_catalog_on_push_and_dispatch(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        GUARD["check_workflow"](WORKFLOW.name, text, public=True, path=WORKFLOW)
        header, jobs = WORKFLOW_SUPPORT["workflow_mappings"](GUARD, WORKFLOW.name, text)
        self.assertEqual(header.get("on"), {
            "push": {"branches": ["main"], "paths": [".github/labels.yml"]},
            "workflow_dispatch": "",
        })
        step = jobs["sync"]["steps"][-1]
        self.assertNotIn("if", step)
        self.assertEqual(step.get("run"), "python3 -I scripts/sync-labels.py .github/labels.yml")

    def test_label_rename_requires_a_fresh_metadata_event(self):
        contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        section = contributing.partition("\n### Rename a repository label\n")[2].split("\n##", 1)[0]
        instructions = " ".join(section.split())
        self.assertIn("edit each affected PR's description to trigger a fresh `pr-metadata` run", instructions)
        self.assertNotRegex(instructions, r"(?i)\brerun\b")

    def test_label_sync_requires_main_checkout_and_sync_environment_after_repinning(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for old, new, diagnostic in (
            ("        with:\n", "        if: false\n        with:\n", "unconditional checkout"),
            ("          ref: refs/heads/main\n", "          ref: refs/heads/other\n", "checkout.*main"),
            ("          persist-credentials: false\n", "", "disable persisted credentials"),
            ("          GH_REPO: ${{ github.repository }}\n", "", "sync environment"),
            ("          GH_TOKEN: ${{ github.token }}\n", "", "sync environment"),
        ):
            changed = text.replace(old, new, 1)
            self.assertNotEqual(text, changed)
            with self.subTest(field=old.strip()), self.assertRaisesRegex(ValueError, diagnostic):
                check_reviewed_workflow_fixture(changed)

    def test_label_sync_requires_execution_and_group_bindings_after_repinning(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for old, new, diagnostic in (
            ("        env:\n", "        if: false\n        env:\n", "unconditional sync step"),
            ("  check-ref:\n", "  other-ref:\n", "expected the check-ref and sync jobs"),
            ("        id: ref\n", "        if: false\n        id: ref\n", "unconditional check-ref step"),
            ("    needs: check-ref\n", "", "sync.*depend only on check-ref"),
            ("    concurrency:\n      group: ${{ needs.check-ref.outputs.group }}\n"
             "      cancel-in-progress: false\n", "", "sync.*concurrency group"),
            ("      group: ${{ needs.check-ref.outputs.group }}\n",
             "      group: other\n", "sync.*concurrency group"),
            ("      cancel-in-progress: false\n", "      cancel-in-progress: true\n", "sync.*concurrency group"),
            ("      group: ${{ steps.ref.outputs.group }}\n",
             "      group: ${{ steps.ref.outputs.other }}\n", "independent concurrency group job"),
        ):
            with self.subTest(old=old.strip(), new=new.strip()):
                changed = text.replace(old, new, 1)
                self.assertNotEqual(text, changed)
                with self.assertRaisesRegex(ValueError, diagnostic):
                    check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_label_sync_shell_override(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        WORKFLOW_SUPPORT["assert_shell_overrides_refused"](
            self, check_reviewed_workflow_fixture, text,
            "run: python3 -I scripts/sync-labels.py .github/labels.yml",
            "labels-sync.*sync step must use the default shell",
        )

    def test_workflow_rejects_check_ref_shell_override(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        WORKFLOW_SUPPORT["assert_shell_overrides_refused"](
            self, check_reviewed_workflow_fixture, text, "id: ref",
            "check-ref step must use the default shell",
        )

    def test_non_main_dispatch_cannot_replace_pending_main_label_sync(self):
        run = self.label_sync_ref_script(WORKFLOW.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            for ref, expected in (("refs/heads/main", "labels-sync"),
                                  ("refs/heads/feature", "labels-sync-other"),
                                  ("refs/heads/Main", "labels-sync-other"),
                                  ("refs/tags/main", "labels-sync-other")):
                with self.subTest(ref=ref):
                    output = Path(directory) / "output"
                    RUN_CHECK_REF(self, run, output, {"GITHUB_REF": ref})
                    self.assertEqual(output.read_text(encoding="utf-8"), f"group={expected}\n")

    def test_workflow_rejects_label_sync_concurrency_after_jobs(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        changed = text + "concurrency:\n  group: all-runs\n  cancel-in-progress: true\n"
        with self.assertRaisesRegex(AssertionError, "dispatch would join a queue"):
            self.label_sync_ref_script(changed)
        with self.assertRaisesRegex(ValueError, "workflow concurrency can cancel check-ref"):
            check_reviewed_workflow_fixture(changed)

    def test_workflow_rejects_check_ref_concurrency(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        WORKFLOW_SUPPORT["assert_check_ref_concurrency_refused"](
            self, check_reviewed_workflow_fixture, self.label_sync_ref_script, text,
        )

    def test_workflow_replay_rejects_folded_ref_script(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        changed = text.replace("run: |\n", "run: >\n", 1)
        self.assertNotEqual(changed, text)
        with self.assertRaisesRegex(ValueError, "literal run block"):
            self.label_sync_ref_script(changed)

    def test_ref_replay_preserves_blank_and_comment_lines(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        changed = text.replace("          group=labels-sync-other",
                               "\n          # fixture-only comment\n          group=labels-sync-other", 1)
        self.assertNotEqual(changed, text)
        self.assertIn("\n\n# fixture-only comment\ngroup=labels-sync-other",
                      self.label_sync_ref_script(changed))

    def label_sync_ref_script(self, text):
        header, jobs = WORKFLOW_SUPPORT["workflow_mappings"](GUARD, WORKFLOW.name, text)
        step = WORKFLOW_SUPPORT["check_ref_step"](
            self, GUARD, header, jobs["check-ref"], "dispatch would join a queue before checking its ref",
        )
        sync = jobs["sync"]
        self.assertEqual(sync["needs"], "check-ref")
        self.assertEqual(sync["if"], "needs.check-ref.outputs.group == 'labels-sync'")
        self.assertEqual(sync["concurrency"], {
            "group": "${{ needs.check-ref.outputs.group }}",
            "cancel-in-progress": "false",
        })
        return WORKFLOW_SUPPORT["literal_run"](step)

    def sync(self, catalog_text, *extra_args, pages=((),), fail_write=None,
             inventory_error="label inventory unavailable", expect_no_gh=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gh = root / "gh"
            gh_called = root / "gh-called"
            gh.write_text(f"#!{sys.executable} -I\n"
                          "import json, sys\n"
                          "from pathlib import Path\n"
                          f"Path({str(gh_called)!r}).touch()\n"
                          "args = sys.argv[1:]\n"
                          "if args == ['api', 'repos/{owner}/{repo}/labels?per_page=100', '--paginate', '--slurp']:\n"
                          f"    pages = {pages!r}\n"
                          "    if pages is None:\n"
                          f"        sys.exit({inventory_error!r})\n"
                          "    print(json.dumps(pages))\n"
                          "else:\n"
                          "    print(json.dumps(args))\n"
                          f"    if args[-1] == {fail_write!r}:\n"
                          "        sys.exit('simulated label write failure')\n", encoding="utf-8")
            gh.chmod(0o700)
            catalog = root / "labels.yml"
            catalog.write_text(catalog_text, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(SYNC), str(catalog), *extra_args],
                env={"PATH": directory}, capture_output=True, text=True, check=False,
            )
            if expect_no_gh:
                self.assertFalse(gh_called.exists(), f"sync invoked gh: {result}")
            return result


if __name__ == "__main__":
    unittest.main()
