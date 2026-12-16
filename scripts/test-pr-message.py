#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise the public PR and squash message command from its file inputs."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CHECK = Path(__file__).with_name("check-pr-message.py")
ALICE = "Signed-off-by: Alice Example <alice@example.invalid>"
BOB = "Signed-off-by: Bob Example <bob@example.invalid>"
BODY = "Explain why the runner check needs a timeout."
METADATA = "Class: I\nAssisted-by: none"
INVISIBLE_ASSISTANCE = ("\u3164", "&#32;", "&#x3164;")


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

    def draft(self, title, body, expected_error=None):
        event = self.directory / "event.json"
        event.write_text(json.dumps({"pull_request": {"title": title, "body": body}}))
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
                    "AI-Reviewed-by is empty",
                )

    def test_malformed_optional_draft_signoff_is_refused(self):
        self.draft("check runner timeout", f"{BODY}\n\nSigned-off-by: Alice", "malformed Signed-off-by")

    def test_draft_code_sample_is_not_a_trailer(self):
        self.draft("explain sign-offs", "Show the syntax.\n\n```text\nSigned-off-by: Alice\n```")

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
        self.draft("check runner timeout", f"{BODY}\n\nTask: #28\n{METADATA}\n{ALICE}")

    def test_draft_accepts_assistance_source_spellings(self):
        for value in ("&#x6e;one", "Codex & ChatGPT", "<editor@example.invalid>",
                      "<https://example.invalid>", "[Codex](x)", "<span>Codex</span>",
                      r"[](Codex\)", "[](x)", "<span></span>"):
            with self.subTest(value=value):
                self.draft("check runner timeout", f"{BODY}\n\nClass: I\nAssisted-by: {value}")

    def test_draft_refuses_invisible_assistance(self):
        for value in INVISIBLE_ASSISTANCE:
            with self.subTest(value=value):
                self.draft("check runner timeout", f"{BODY}\n\nClass: I\nAssisted-by: {value}",
                           "Assisted-by needs a visible value")

    def test_draft_refuses_ai_credit_after_signoff(self):
        self.draft("check runner timeout", f"{BODY}\n\n{METADATA}\n{ALICE}\nAI-Reviewed-by: Model",
                   "AI-Reviewed-by must precede human sign-offs")

    def test_draft_refuses_ai_credit_after_signoff_in_partial_block(self):
        self.draft("check runner timeout", f"{BODY}\n\n{ALICE}\nAI-Reviewed-by: Model",
                   "AI-Reviewed-by must precede human sign-offs")

    def test_draft_accepts_ai_credit_before_signoff(self):
        self.draft("check runner timeout", f"{BODY}\n\n{METADATA}\nAI-Reviewed-by: Model\n{ALICE}")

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


if __name__ == "__main__":
    unittest.main()
