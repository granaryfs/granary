#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Controls for the default-branch ready PR canary reader."""

import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
from email.message import Message
from types import SimpleNamespace

import cmarkgfm
from cmarkgfm.cmark import Options


SCRIPT = Path(__file__).resolve().with_name("run-ready-pr-canary.py")
SPEC = importlib.util.spec_from_file_location("ready_pr_canary", SCRIPT)
CANARY = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CANARY
SPEC.loader.exec_module(CANARY)
GUARD_SPEC = importlib.util.spec_from_file_location("ready_canary_guard", SCRIPT.with_name("check-fork-guard.py"))
GUARD = importlib.util.module_from_spec(GUARD_SPEC)
sys.modules[GUARD_SPEC.name] = GUARD
GUARD_SPEC.loader.exec_module(GUARD)
WORKFLOW = SCRIPT.parent.parent / ".github/workflows/ready-pr-metadata-canary.yml"
CHECK_REVIEWED_FIXTURE = runpy.run_path(str(SCRIPT.with_name("workflow-test-support.py")))[
    "check_reviewed_workflow_fixture"
]
VALID = "Canary description.\n\nTask: #5\nClass: E\nAssisted-by: Test tool"
INVALID = "Canary description.\n\nTask: #5\nAssisted-by: Test tool"


def rendered(body):
    return cmarkgfm.github_flavored_markdown_to_html(
        body, Options.CMARK_OPT_UNSAFE | Options.CMARK_OPT_HARDBREAKS,
    )


def listing(nodes, more=False, cursor="cursor1", total=None):
    return {"data": {"repository": {"nameWithOwner": "granaryfs/granary",
                                    "pullRequests": {"totalCount": len(nodes) if total is None else total,
                                                     "pageInfo": {"hasNextPage": more, "endCursor": cursor},
                                                     "nodes": nodes}}}}


def drafts(numbers):
    return [{"number": number, "isDraft": True} for number in numbers]


def paged(numbers, total=None, size=100):
    """Serve open draft PRs as cursor pages and record each listing request's cursor."""
    numbers = list(numbers)
    pages = [numbers[start:start + size] for start in range(0, len(numbers), size)] or [[]]
    afters = []
    def query(name, variables):
        if name != "list":
            raise AssertionError("pair reached")
        after = variables.get("after")
        afters.append(after)
        index = 0 if after is None else int(after.removeprefix("cursor"))
        return listing(drafts(pages[index]), more=index + 1 < len(pages), cursor=f"cursor{index + 1}",
                       total=len(numbers) if total is None else total)
    return query, afters


def pair(number, body=VALID, state="OPEN", draft=False):
    return {"data": {"repository": {"nameWithOwner": "granaryfs/granary",
                                    "pullRequest": {"number": number, "state": state,
                                                    "isDraft": draft, "body": body,
                                                    "bodyHTML": rendered(body)}}}}


class ReadyCanaryTests(unittest.TestCase):
    def test_reader_invocation_disables_source_bytecode(self):
        sample = WORKFLOW.read_text().split("      - name: Sample ready PR metadata\n", 1)[1]
        self.assertIn('"$venv_python" -I -B scripts/run-ready-pr-canary.py', sample)

    def test_missing_checker_is_unavailable_not_policy_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / SCRIPT.name
            shutil.copy2(SCRIPT, script)
            spec = importlib.util.spec_from_file_location("missing_canary_checker", script)
            missing = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = missing
            spec.loader.exec_module(missing)
            self.assertIsNone(missing.CHECKER)
            env = dict(GITHUB_EVENT_NAME="schedule", GITHUB_REF="refs/heads/main",
                       GITHUB_REPOSITORY="granaryfs/granary", GITHUB_SHA="a" * 40,
                       GITHUB_TOKEN="synthetic-token")
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(missing.subprocess, "run", return_value=SimpleNamespace(stdout="a" * 40 + "\n")), \
                 patch.object(missing, "fetch", return_value=listing([])) as fetched:
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(missing.main(), 3)
                self.assertEqual(json.loads(output.getvalue())["reason"], "SETUP")
                fetched.assert_not_called()

    def test_main_context_and_checkout_guard_precede_api(self):
        good = dict(GITHUB_EVENT_NAME="schedule", GITHUB_REF="refs/heads/main",
                    GITHUB_REPOSITORY="granaryfs/granary", GITHUB_SHA="a" * 40,
                    GITHUB_TOKEN="synthetic-token")
        changes = ({"GITHUB_EVENT_NAME": "workflow_dispatch"}, {"GITHUB_REF": "refs/heads/topic"},
                   {"GITHUB_REPOSITORY": "other/repo"}, {"GITHUB_SHA": "short"},
                   {"GITHUB_TOKEN": "bad token"})
        for changed in changes:
            with self.subTest(changed=changed), patch.dict(os.environ, good | changed, clear=True), \
                 patch.object(CANARY, "fetch", side_effect=AssertionError("API reached")), \
                 patch.object(CANARY.subprocess, "run", side_effect=AssertionError("git reached")):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(CANARY.main(), 3)
                self.assertEqual(json.loads(output.getvalue())["reason"], "CONTEXT")
        with patch.dict(os.environ, good, clear=True), \
             patch.object(CANARY, "fetch", return_value=listing([])) as fetched, \
             patch.object(CANARY.subprocess, "run", return_value=SimpleNamespace(stdout="b" * 40 + "\n")):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(CANARY.main(), 3)
            self.assertEqual(json.loads(output.getvalue())["reason"], "SETUP")
            fetched.assert_not_called()
        with patch.dict(os.environ, good, clear=True), \
             patch.object(CANARY, "fetch", return_value=listing([])) as fetched, \
             patch.object(CANARY.subprocess, "run", return_value=SimpleNamespace(stdout="a" * 40 + "\n")):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(CANARY.main(), 0)
            self.assertEqual(json.loads(output.getvalue())["reason"], "NO_OPEN_PRS")
            self.assertEqual(fetched.call_count, 1)

    def test_empty_listing_is_explicitly_not_a_content_verdict(self):
        output = io.StringIO()
        self.assertEqual(CANARY.run(lambda _name, _vars: listing([]), "granaryfs/granary", output), 0)
        row = json.loads(output.getvalue())
        self.assertEqual((row["status"], row["reason"]), ("SKIPPED", "NO_OPEN_PRS"))

    def test_fetch_rejects_transport_and_response_anomalies(self):
        raw = json.dumps(listing([])).encode()
        class Response:
            def __init__(self, status=200, content_type="application/json", length=None,
                         encoding=None, body=raw):
                self.status = status
                self.body = body
                self.headers = Message()
                self.headers["Content-Type"] = content_type
                if length is not None:
                    self.headers["Content-Length"] = length
                for value in () if encoding is None else encoding.split("\n"):
                    self.headers["Content-Encoding"] = value
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, amount):
                self.requested = amount
                return self.body[:amount]
        class Connection:
            def __init__(self, response): self.response = response
            def request(self, method, path, payload, headers):
                self.request_data = (method, path, payload, headers)
            def getresponse(self): return self.response
            def close(self): pass
        limit = CANARY.CHECKER.RESPONSE_BYTES
        def call(response):
            conn = Connection(response)
            with patch.object(CANARY.CHECKER.http.client, "HTTPSConnection", return_value=conn), \
                 patch.object(CANARY.CHECKER.ssl, "create_default_context", return_value=object()):
                result = CANARY.fetch(CANARY.LIST_QUERY, {"owner": "granaryfs", "name": "granary"},
                                      "synthetic-token")
            return result, conn
        result, conn = call(Response(length=str(len(raw))))
        self.assertEqual(result, listing([]))
        self.assertEqual(conn.request_data[:2], ("POST", "/graphql"))
        self.assertEqual(conn.request_data[3]["User-Agent"], "granary-ready-pr-canary")
        self.assertEqual(conn.response.requested, limit + 1)
        for response in (Response(status=302), Response(status=500),
                         Response(content_type="text/html"), Response(length="wrong"),
                         Response(length="1"), Response(length=str(limit + 1)),
                         Response(encoding="gzip"), Response(encoding="identity\ngzip"),
                         Response(body=b"{" * (limit + 1))):
            with self.subTest(response=response.__dict__), self.assertRaises(CANARY.Unavailable):
                call(response)

    def test_public_guard_cli_rejects_changed_bytes_and_symlink(self):
        """Reject a changed or symlinked canary workflow through the public CLI."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            guard = root / "scripts/check-fork-guard.py"
            copied = workflows / WORKFLOW.name
            shutil.copy2(GUARD_SPEC.origin, guard)
            for name in ("check-ci-freshness.py", "ci-job-results.py"):
                shutil.copy2(SCRIPT.with_name(name), guard.with_name(name))
            shutil.copy2(WORKFLOW, copied)
            for name in (GUARD.PR_METADATA_WORKFLOW, GUARD.CANDIDATE_PATH.name, "ci.yml"):
                shutil.copy2(WORKFLOW.with_name(name), workflows)
            command = [sys.executable, "-I", str(guard), "--public"]
            accepted = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            copied.write_bytes(copied.read_bytes() + b"\n")
            changed = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(changed.returncode, 1)
            self.assertIn("differs from reviewed bytes", changed.stderr)
            self.assertNotIn("Traceback", changed.stderr)
            copied.unlink()
            copied.symlink_to(WORKFLOW)
            linked = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(linked.returncode, 1)
            self.assertIn("workflow must be a regular file", linked.stderr)
            self.assertNotIn("Traceback", linked.stderr)

    def test_exact_workflow_exception_rejects_mutations_and_other_paths(self):
        text = WORKFLOW.read_text()
        self.assertEqual(GUARD.check_workflow(WORKFLOW.name, text, public=True, path=WORKFLOW), (1, 0))
        mutations = (
            text + "\n",
            text.replace("schedule:", "workflow_dispatch:", 1),
            text.replace("pull-requests: read", "pull-requests: write", 1),
            text.replace("GITHUB_TOKEN: ${{ github.token }}", "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}", 1),
            text.replace("ref: ${{ github.sha }}", "ref: ${{ github.event.pull_request.head.sha }}", 1),
            text.replace("persist-credentials: false", "persist-credentials: true", 1),
            text.replace("    runs-on: ubuntu-24.04", "    runs-on: self-hosted", 1),
            text.replace("  sample:\n", "  sample:\n    if: always()\n", 1),
            text.replace("  schedule:\n", "  pull_request_target:\n", 1),
            text.replace("      - name: Sample ready PR metadata", "      - run: echo extra\n      - name: Sample ready PR metadata", 1),
            text.replace("permissions: {}", "permissions: { contents: write }", 1),
        )
        for mutated in mutations:
            with self.subTest(mutated=mutated), self.assertRaises(ValueError):
                GUARD.check_workflow(WORKFLOW.name, mutated, public=True, path=WORKFLOW)
        with self.assertRaises(ValueError):
            GUARD.check_workflow(WORKFLOW.name, text, public=True, path=WORKFLOW.with_name("other.yml"))

    def test_reviewed_exception_preserves_independent_structural_rules(self):
        text = WORKFLOW.read_text()
        harmless = text + "\n# harmless comment\n"
        self.assertEqual(CHECK_REVIEWED_FIXTURE(vars(GUARD), WORKFLOW, harmless), (1, 0))
        mutations = (
            (text.replace("pull-requests: read", "pull-requests: write", 1), "explicit and read-only"),
            (text.replace("    runs-on: ubuntu-24.04", "    runs-on: self-hosted", 1), "literal standard hosted runner"),
            (text.replace("  sample:\n", "  sample:\n    if: always()\n", 1), "public workers must be unconditional"),
            (text.replace("persist-credentials: false", "persist-credentials: true", 1), "disable persisted credentials"),
            (text.replace("permissions: {}", "permissions: { contents: write }", 1), "workflow permissions must be empty"),
            (text.replace("  schedule:\n", "  pull_request_target:\n", 1), "names pull_request_target"),
        )
        for changed, diagnostic in mutations:
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, diagnostic):
                CHECK_REVIEWED_FIXTURE(vars(GUARD), WORKFLOW, changed)

    def test_transport_recursion_outside_decoding_is_not_a_query_row(self):
        with patch.object(CANARY.CHECKER.http.client, "HTTPSConnection", side_effect=RecursionError), \
             self.assertRaises(RecursionError):
            CANARY.fetch(CANARY.LIST_QUERY, {"owner": "granaryfs", "name": "granary"}, "synthetic-token")

    def test_listing_must_be_complete_and_distinct(self):
        def census(reply):
            return CANARY.fetch_listing(lambda _name, _vars: reply, "granaryfs/granary")
        self.assertEqual(census(listing([], cursor=None)), ())
        nodes = [{"number": 1, "isDraft": True}, {"number": 2, "isDraft": False}]
        self.assertEqual(census(listing(nodes)), ((1, True), (2, False)))
        query, afters = paged(range(56, 0, -1))
        self.assertEqual(CANARY.fetch_listing(query, "granaryfs/granary"),
                         tuple((number, True) for number in range(56, 0, -1)))
        self.assertEqual(afters, [None])
        query, afters = paged(range(500, 0, -1))
        self.assertEqual(len(CANARY.fetch_listing(query, "granaryfs/granary")), CANARY.MAX_PRS)
        self.assertEqual(afters, [None, "cursor1", "cursor2", "cursor3", "cursor4"])
        for value in (
            listing(nodes, more=True), listing(nodes + nodes[:1]),
            listing([{"number": True, "isDraft": False}]),
            listing([{"number": 1, "isDraft": 0}]),
            listing([{"number": 0, "isDraft": False}]),
            listing(drafts(range(1, 102))),
            listing(nodes, total=3), listing(nodes, total=True), listing(nodes, total=-1),
            {"data": {"repository": None}},
        ):
            with self.subTest(value=value), self.assertRaises(CANARY.Unavailable):
                census(value)
        for total in (None, CANARY.MAX_PRS):
            query, afters = paged(range(501, 0, -1), total=total)
            with self.subTest(total=total), self.assertRaises(CANARY.Unavailable):
                CANARY.fetch_listing(query, "granaryfs/granary")
            self.assertEqual(afters, [None, "cursor1", "cursor2", "cursor3", "cursor4"])

    def test_listing_pages_assemble_in_order(self):
        query, afters = paged(range(300, 150, -1))
        rows = CANARY.fetch_listing(query, "granaryfs/granary")
        self.assertEqual(rows, tuple((number, True) for number in range(300, 150, -1)))
        self.assertEqual(afters, [None, "cursor1"])

    def test_listing_refuses_a_duplicate_across_pages(self):
        first = drafts(range(200, 100, -1))
        replies = {None: listing(first, more=True, total=150),
                   "cursor1": listing(drafts(range(100, 51, -1)) + first[:1], cursor="cursor2", total=150)}
        numbers = [node["number"] for reply in replies.values()
                   for node in reply["data"]["repository"]["pullRequests"]["nodes"]]
        self.assertEqual((len(numbers), len(set(numbers))), (150, 149))
        def query(_name, variables):
            return replies[variables["after"]]
        with self.assertRaises(CANARY.Unavailable):
            CANARY.fetch_listing(query, "granaryfs/granary")
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 3)
        row = json.loads(output.getvalue())
        self.assertEqual((row["number"], row["status"], row["reason"]), (None, "UNAVAILABLE", "LISTING"))

    def test_listing_refuses_omitted_pull_requests(self):
        first = drafts(range(200, 100, -1))
        short = {None: listing(first[:99], more=True, total=149),
                 "cursor1": listing(drafts(range(100, 50, -1)), cursor="cursor2", total=149)}
        moved = {None: listing(first, more=True, total=150),
                 "cursor1": listing(drafts(range(100, 50, -1)), cursor="cursor2", total=151)}
        missing = {None: listing(first, more=True, total=151),
                   "cursor1": listing(drafts(range(100, 50, -1)), cursor="cursor2", total=151)}
        for replies in (short, moved, missing):
            with self.subTest(replies=sorted(replies, key=str)), self.assertRaises(CANARY.Unavailable):
                CANARY.fetch_listing(lambda _name, variables, r=replies: r[variables["after"]],
                                     "granaryfs/granary")

    def test_listing_refuses_a_missing_or_malformed_cursor(self):
        for cursor in (None, "", 7, True, "has space", "line\nbreak", "x" * 257):
            calls = []
            def query(_name, variables, cursor=cursor):
                calls.append(variables["after"])
                return listing(drafts(range(200, 100, -1)), more=True, cursor=cursor, total=150)
            with self.subTest(cursor=cursor), self.assertRaises(CANARY.Unavailable):
                CANARY.fetch_listing(query, "granaryfs/granary")
            self.assertEqual(calls, [None])

    def test_run_scans_a_multi_page_census_and_refuses_past_the_cap(self):
        query, _afters = paged(range(56, 0, -1))
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 0)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([(row["number"], row["reason"]) for row in rows],
                         [(number, "DRAFT") for number in range(56, 0, -1)])
        query, _afters = paged(range(501, 0, -1))
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 3)
        row = json.loads(output.getvalue())
        self.assertEqual((row["number"], row["status"], row["reason"]), (None, "UNAVAILABLE", "LISTING"))

    def test_run_refuses_a_repeated_cursor(self):
        afters = []
        pages = iter((listing(drafts(range(200, 100, -1)), more=True, cursor="A", total=201),
                      listing(drafts([1]), total=201)))
        def query(_name, variables):
            afters.append(variables["after"])
            if variables["after"] is None:
                return listing(drafts(range(300, 200, -1)), more=True, cursor="A", total=201)
            return next(pages)
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 3)
        row = json.loads(output.getvalue())
        self.assertEqual((row["status"], row["reason"]), ("UNAVAILABLE", "LISTING"))
        self.assertEqual(afters, [None, "A"])

    def test_run_refuses_a_contradictory_continuation(self):
        replies = {None: listing(drafts(range(100, 0, -1)), more=True, cursor="cursor1", total=100),
                   "cursor1": listing([], cursor=None, total=100)}
        output = io.StringIO()
        self.assertEqual(CANARY.run(lambda _name, variables: replies[variables["after"]],
                                    "granaryfs/granary", output), 3)
        row = json.loads(output.getvalue())
        self.assertEqual((row["status"], row["reason"]), ("UNAVAILABLE", "LISTING"))

    def test_run_refuses_a_page_without_an_end_cursor_key(self):
        reply = listing(drafts(range(200, 100, -1)), more=True, total=150)
        del reply["data"]["repository"]["pullRequests"]["pageInfo"]["endCursor"]
        afters = []
        def query(_name, variables):
            afters.append(variables["after"])
            return reply
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 3)
        row = json.loads(output.getvalue())
        self.assertEqual((row["status"], row["reason"]), ("UNAVAILABLE", "LISTING"))
        self.assertEqual(afters, [None])

    def test_run_scans_a_two_page_census(self):
        query, afters = paged(range(150, 0, -1))
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 0)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([(row["number"], row["reason"]) for row in rows],
                         [(number, "DRAFT") for number in range(150, 0, -1)])
        self.assertEqual(afters, [None, "cursor1"])

    def test_pair_requires_one_current_body_and_html(self):
        self.assertEqual(CANARY.parse_pair(pair(7), "granaryfs/granary", 7), (VALID, rendered(VALID)))
        for value in (
            pair(8),
            {"data": {"repository": {"nameWithOwner": "other/repo", "pullRequest": pair(7)["data"]["repository"]["pullRequest"]}}},
            {"data": {"repository": {"nameWithOwner": "granaryfs/granary", "pullRequest": None}}},
            {"data": {"repository": {"nameWithOwner": "granaryfs/granary", "pullRequest": {"number": 7, "body": VALID}}}},
        ):
            with self.subTest(value=value), self.assertRaises(CANARY.Unavailable):
                CANARY.parse_pair(value, "granaryfs/granary", 7)
        for value in (pair(7, state="CLOSED"), pair(7, state="MERGED"), pair(7, draft=True)):
            with self.subTest(value=value), self.assertRaises(CANARY.ChangedState):
                CANARY.parse_pair(value, "granaryfs/granary", 7)
        with self.assertRaises(CANARY.Unavailable):
            CANARY.parse_pair(pair(7, state="BOGUS"), "granaryfs/granary", 7)
        limit = CANARY.CHECKER.HTML_BYTES
        for html in ("é" * (limit // 2 + 1), "€" * (limit // 3) + "abc", "\ud800", "<p>bad\0</p>"):
            value = pair(7)
            value["data"]["repository"]["pullRequest"]["bodyHTML"] = html
            with self.subTest(length=len(html)), self.assertRaises(CANARY.Unavailable):
                CANARY.parse_pair(value, "granaryfs/granary", 7)

    def test_unencodable_body_is_policy_refusal(self):
        body = VALID.replace("Canary", "Canary \ud800")
        def query(name, _variables):
            if name == "list":
                return listing([{"number": 7, "isDraft": False}])
            reply = pair(7)
            reply["data"]["repository"]["pullRequest"]["body"] = body
            return reply
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 1)
        row = json.loads(output.getvalue())
        self.assertEqual((row["status"], row["reason"]), ("REFUSED", "POLICY"))
        self.assertEqual(row["body_sha256"],
                         hashlib.sha256(body.encode("utf-8", "surrogatepass")).hexdigest())
        with self.assertRaisesRegex(CANARY.CHECKER.Refused, "body is not UTF-8 encodable"):
            CANARY.CHECKER.check_ready_body(body, lambda: rendered(VALID))

    def test_canary_guard_self_test_checks_diagnostics(self):
        with redirect_stdout(io.StringIO()):
            GUARD.canary_self_test()
        original = GUARD.check_workflow
        extra_byte = WORKFLOW.read_text() + "\n"
        for message in (
            "an unrelated refusal",
            "other.yml: workflow differs from reviewed bytes",
            f"unexpected error: {WORKFLOW.name}: workflow differs from reviewed bytes",
        ):
            def other_refusal(name, text, **kwargs):
                if text == extra_byte and kwargs.get("path") == WORKFLOW:
                    raise ValueError(message)
                return original(name, text, **kwargs)
            with self.subTest(message=message), \
                 patch.object(GUARD, "check_workflow", side_effect=other_refusal), \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "unexpected refusal"):
                    GUARD.canary_self_test()

    def test_oversized_body_is_policy_refusal_after_valid_transport(self):
        body = "A" * (CANARY.CHECKER.BODY_BYTES + 1) + "\n\nClass: E\nAssisted-by: Test tool"
        def query(name, _variables):
            return listing([{"number": 7, "isDraft": False}]) if name == "list" else pair(7, body)
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 1)
        row = json.loads(output.getvalue())
        self.assertEqual((row["status"], row["reason"]), ("REFUSED", "POLICY"))

    def test_source_origin_and_viewer_html_are_each_required(self):
        good_html = rendered(VALID)
        source_hidden = "Canary description.\n\n```\n\nTask: #5\nClass: E\nAssisted-by: Test tool"
        visible = CANARY.CHECKER.terminal(VALID)
        _normalized, _first, _last, block, class_at = visible
        CANARY.CHECKER.check_body_html(good_html, block, class_at)
        self.assertEqual(CANARY.classify(source_hidden, good_html), "REFUSED")
        with (
            patch.object(CANARY.CHECKER, "local_origin", return_value=None),
            patch.object(CANARY.CHECKER, "terminal", return_value=visible),
        ):
            self.assertEqual(CANARY.classify(source_hidden, good_html), "PASS")
        # The trailer reader accepts a zero end column; only local_origin() refuses it.
        local_html = CANARY.CHECKER.MESSAGE.render_gfm(VALID)
        zero_column = re.sub(r'(data-sourcepos="3:1-5:)[0-9]+"', r'\g<1>0"', local_html)
        self.assertNotEqual(zero_column, local_html)
        with patch.object(CANARY.CHECKER.MESSAGE.cmarkgfm, "github_flavored_markdown_to_html",
                          return_value=zero_column):
            CANARY.CHECKER.terminal(VALID)
            self.assertEqual(CANARY.classify(VALID, good_html), "REFUSED")
            with patch.object(CANARY.CHECKER, "local_origin", return_value=None):
                self.assertEqual(CANARY.classify(VALID, good_html), "PASS")
        bad_html = good_html.replace("Assisted-by: Test tool", "Assisted-by: Other tool")
        CANARY.CHECKER.local_origin(VALID)
        self.assertEqual(CANARY.classify(VALID, bad_html), "REFUSED")
        with patch.object(CANARY.CHECKER, "check_body_html", return_value=()):
            self.assertEqual(CANARY.classify(VALID, bad_html), "PASS")

    def test_state_change_after_listing_is_skip_not_content_verdict(self):
        def query(name, variables):
            return listing([{"number": 7, "isDraft": False}]) if name == "list" else pair(7, draft=True)
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 0)
        self.assertEqual(json.loads(output.getvalue())["reason"], "STATE_CHANGED")

    def test_checker_crash_is_per_pr_unavailable_and_scan_continues(self):
        seen = []
        def query(name, variables):
            if name == "list":
                return listing([{"number": 7, "isDraft": False}, {"number": 8, "isDraft": False}])
            seen.append(variables["number"])
            return pair(variables["number"])
        output = io.StringIO()
        with patch.object(CANARY.CHECKER, "check_body_html", side_effect=[IndexError("synthetic"), ()]):
            self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 3)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(seen, [7, 8])
        self.assertEqual([(row["number"], row["status"], row["reason"]) for row in rows],
                         [(7, "UNAVAILABLE", "CHECKER"), (8, "PASS", "OK")])

    def test_classification_reuses_landed_checker(self):
        self.assertEqual(CANARY.classify(VALID, rendered(VALID)), "PASS")
        self.assertEqual(CANARY.classify(INVALID, rendered(INVALID)), "REFUSED")
        with self.assertRaises(CANARY.Unavailable):
            CANARY.classify(VALID, None)

    def test_run_skips_drafts_records_hashes_and_hides_untrusted_text(self):
        calls = []
        hostile = INVALID + "\n::error::secret-value"
        def query(name, variables):
            calls.append((name, variables))
            if name == "list":
                return listing([{"number": 11, "isDraft": True},
                                {"number": 12, "isDraft": False},
                                {"number": 13, "isDraft": False}])
            return pair(variables["number"], VALID if variables["number"] == 12 else hostile)
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 1)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([row["status"] for row in rows], ["SKIPPED", "PASS", "REFUSED"])
        self.assertEqual([call[0] for call in calls], ["list", "pair", "pair"])
        self.assertEqual([call[1].get("number") for call in calls[1:]], [12, 13])
        self.assertNotIn("secret-value", output.getvalue())
        self.assertNotIn("::error::", output.getvalue())
        self.assertEqual(set(rows[1]), {"number", "status", "reason", "body_sha256", "body_html_sha256"})

    def test_listing_unavailable_does_not_process_partial_page(self):
        calls = []
        def query(name, variables):
            calls.append(name)
            return listing([{"number": 7, "isDraft": False}], more=True)
        output = io.StringIO()
        self.assertEqual(CANARY.run(query, "granaryfs/granary", output), 3)
        self.assertEqual(calls, ["list"])
        self.assertEqual(json.loads(output.getvalue())["status"], "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
