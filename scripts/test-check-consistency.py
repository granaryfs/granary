#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise the advisory consistency report against small throwaway repositories."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CHECK = Path(__file__).with_name("check-consistency.py").resolve()

MAIN = """mod other;
mod sum;

fn main() {
    println!("{}", sum::checksum(b"seed"));
    println!("{}", sum::scale(2));
    println!("{}", other::shifted());
}
"""

CHECKSUM = """pub fn checksum(data: &[u8]) -> u32 {
    let mut total: u32 = 17;
    for byte in data {
        total = total.wrapping_mul(31).wrapping_add(u32::from(*byte));
        if total % 7 == 3 {
            total ^= 0x5bd1_e995;
        }
    }
    total.rotate_left(5) ^ (data.len() as u32)
}
"""

# The same body with every local renamed: a copy rule 20 asks a reviewer to share.
DIGEST = """
pub fn digest(bytes: &[u8]) -> u32 {
    let mut acc: u32 = 17;
    for b in bytes {
        acc = acc.wrapping_mul(31).wrapping_add(u32::from(*b));
        if acc % 7 == 3 {
            acc ^= 0x5bd1_e995;
        }
    }
    acc.rotate_left(5) ^ (bytes.len() as u32)
}
"""

# A new helper of about the same size that shares no shape with anything.
DESCRIBE = """
pub fn describe(count: usize) -> String {
    let mut words = Vec::new();
    if count == 0 {
        words.push("none".to_string());
    } else {
        for index in 0..count {
            words.push(format!("item {index} of {count}"));
        }
    }
    words.join(", ")
}
"""

SCALE = """
pub fn scale(value: u32) -> u32 {
    value * 3
}
"""

# A private helper with the same name: its own call resolves here, not to sum::scale.
OTHER = """fn scale(value: u32) -> u32 {
    value + 1
}

pub fn shifted() -> u32 {
    scale(4)
}
"""

TOOL = '''"""A small tool."""


def total(values):
    result = 0
    for index, value in enumerate(values):
        if value % 2 == 0:
            result += value * index
        else:
            result -= value
    return {"total": result, "count": len(values), "label": "values"}


if __name__ == "__main__":
    print(total([1, 2, 3]))
'''

TOOL_COPY = '''

def summed(numbers):
    acc = 0
    for position, number in enumerate(numbers):
        if number % 2 == 0:
            acc += number * position
        else:
            acc -= number
    return {"total": acc, "count": len(numbers), "label": "values"}
'''

BASE = {
    "src/main.rs": MAIN,
    "src/sum.rs": CHECKSUM + SCALE,
    "src/other.rs": OTHER,
    "tools/tool.py": TOOL,
}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.directory = Path(self.scratch.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit(BASE, "base")

    def tearDown(self):
        self.scratch.cleanup()

    def git(self, *args):
        env = dict(os.environ, GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
                   GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_EMAIL="fixture@example.invalid",
                   GIT_CONFIG_GLOBAL=os.devnull)
        return subprocess.check_output(["git", *args], cwd=self.directory, env=env).decode().strip()

    def write(self, files):
        for path, contents in files.items():
            target = self.directory / path
            if contents is None:
                target.unlink()
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(contents, bytes):
                target.write_bytes(contents)
            else:
                target.write_text(contents)

    def commit(self, files, message):
        self.write(files)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def run_check(self, *args):
        return subprocess.run([sys.executable, "-I", str(CHECK), "-C", str(self.directory), *args],
                              capture_output=True, text=True, check=False)

    def report(self, *args):
        result = self.run_check("--json", *args)
        self.assertIn(result.returncode, (0, 1), result.stderr)
        return result.returncode, json.loads(result.stdout)

    def compare(self, files):
        head = self.commit(files, "change")
        return self.report("--base", self.base, "--head", head)


class Copies(Fixture):
    def test_a_copy_with_renamed_variables_is_a_strong_match(self):
        status, report = self.compare({
            "src/sum.rs": CHECKSUM + SCALE + DIGEST,
            "src/main.rs": MAIN.replace('    println!("{}", other', '    println!("{}", sum::digest(b"x"));\n'
                                        '    println!("{}", other'),
        })
        self.assertEqual(status, 1)
        rows = [r for r in report["copies"] if "digest" in r["item"]]
        self.assertEqual(len(rows), 1, report["copies"])
        self.assertIn("src/sum.rs:1 fn checksum", rows[0]["match"])
        self.assertGreaterEqual(rows[0]["score"], 85)
        self.assertEqual(rows[0]["strength"], "strong")

    def test_a_new_helper_with_its_own_shape_is_not_a_copy(self):
        status, report = self.compare({
            "src/sum.rs": CHECKSUM + SCALE + DESCRIBE,
            "src/main.rs": MAIN.replace('    println!("{}", other', '    println!("{}", sum::describe(2));\n'
                                        '    println!("{}", other'),
        })
        self.assertEqual(report["copies"], [])
        self.assertEqual(status, 0, report)

    def test_a_python_copy_with_renamed_variables_is_a_strong_match(self):
        status, report = self.compare({
            "tools/tool.py": TOOL.replace("\n\nif __name__", TOOL_COPY + "\n\nif __name__")
                                 .replace("print(total([1, 2, 3]))", "print(total([1, 2, 3]), summed([4]))"),
        })
        self.assertEqual(status, 1)
        rows = [r for r in report["copies"] if "summed" in r["item"]]
        self.assertEqual(len(rows), 1, report["copies"])
        self.assertIn("def total", rows[0]["match"])
        self.assertEqual(rows[0]["strength"], "strong")


class Callers(Fixture):
    def test_a_helper_that_lost_its_last_caller_is_reported(self):
        status, report = self.compare({"src/main.rs": MAIN.replace('    println!("{}", sum::scale(2));\n', "")})
        self.assertEqual(status, 1)
        # The other file's private `scale` keeps its own caller; only sum::scale lost its last.
        self.assertEqual([r["item"] for r in report["lost_callers"]], ["src/sum.rs:12 fn scale"])
        self.assertEqual(report["lost_callers"][0]["last_seen"], ["src/main.rs"])

    def test_a_helper_that_keeps_a_caller_is_not_reported(self):
        main = MAIN.replace('sum::scale(2));\n', 'sum::scale(2));\n    println!("{}", sum::scale(5));\n')
        self.base = self.commit({"src/main.rs": main}, "second caller")
        status, report = self.compare({"src/main.rs": MAIN})
        self.assertEqual(report["lost_callers"], [])
        self.assertEqual(status, 0, report)

    def test_a_qualified_call_from_a_file_with_its_own_helper_still_counts(self):
        self.base = self.commit({
            "src/other.rs": OTHER + "\npub fn both() -> u32 {\n    scale(1) + crate::sum::scale(1)\n}\n",
            "src/main.rs": MAIN.replace("other::shifted()", "other::shifted() + other::both()"),
        }, "qualified caller")
        status, report = self.compare({"src/main.rs": MAIN.replace('    println!("{}", sum::scale(2));\n', "")
                                       .replace("other::shifted()", "other::shifted() + other::both()")})
        self.assertEqual(report["lost_callers"], [])
        self.assertEqual(status, 0, report)

    def test_a_new_function_nothing_calls_is_reported_and_entry_points_are_not(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + """
pub fn orphan() -> u32 {
    9
}

pub struct Total(pub u32);

impl std::fmt::Display for Total {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[test]
fn checksum_of_nothing() {
    assert_eq!(checksum(b""), 17u32.rotate_left(5));
}

/// An attribute path, as async test runners spell theirs.
#[tokio::test]
async fn checksum_of_one_byte() {
    assert_ne!(checksum(b"a"), 0);
}
""", "tools/tool.py": TOOL.replace("\n\nif __name__", "\n\ndef unused(x):\n    return x\n\n\nif __name__")})
        self.assertEqual(status, 1)
        self.assertEqual(sorted(r["item"] for r in report["uncalled"]),
                         ["src/sum.rs:16 fn orphan", "tools/tool.py:14 def unused"])

    def test_other_callers_of_an_edited_helper_are_listed(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE})
        rows = {r["item"]: r for r in report["callers"]}
        self.assertEqual(rows["src/sum.rs:1 fn checksum"]["sites"], ["src/main.rs:5"])
        self.assertEqual(status, 0, report)


class ManualReview(Fixture):
    def test_a_change_the_parser_cannot_read_is_listed_for_manual_review(self):
        status, report = self.compare({
            "src/broken.rs": '#[test]\nfn half() {\n    assert_eq!("unterminated, 1);\n}\n',
            "src/unbalanced.rs": "fn half() -> u32 {\n    1\n",
            "tools/broken.py": "def half(:\n    return 1\n",
            "config/notes.toml": "key = 1\n",
            "assets/blob.bin": b"\x00\xff\x00",
        })
        self.assertEqual(status, 1)
        listed = {row["path"] for row in report["manual"]}
        self.assertEqual(listed, {"src/broken.rs", "src/unbalanced.rs", "tools/broken.py", "config/notes.toml", "assets/blob.bin"})
        self.assertEqual({r["path"] for r in report["paths"]}, listed)

    def test_the_same_files_in_readable_form_need_no_manual_review(self):
        status, report = self.compare({
            "src/broken.rs": '#[test]\nfn half() {\n    assert_eq!("terminated", "terminated");\n}\n',
            "tools/broken.py": "def test_half():\n    assert 1\n",
        })
        self.assertEqual(report["manual"], [])
        self.assertEqual(status, 0, report)

    def test_a_changed_line_outside_any_item_is_listed_for_manual_review(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + "\nlet stray = 1;\n"})
        self.assertEqual(status, 1)
        self.assertEqual([(r["path"], r["reason"]) for r in report["manual"]],
                         [("src/sum.rs", "changed lines outside any recognised item: 16")])


class Outcomes(Fixture):
    def test_a_clean_change_exits_zero(self):
        head = self.commit({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE}, "tune")
        result = self.run_check("--base", self.base, "--head", head)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("edited fn checksum", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_an_unknown_revision_is_missing_evidence_not_a_clean_report(self):
        result = self.run_check("--base", "no-such-revision", "--head", "HEAD")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("could not obtain evidence", result.stderr)

    def test_the_working_copy_includes_unstaged_and_new_files(self):
        self.write({"src/sum.rs": CHECKSUM + SCALE + DIGEST, "src/extra.rs": DIGEST.replace("digest", "again")})
        before = self.git("status", "--porcelain")
        status, report = self.report("--base", "HEAD")
        self.assertEqual(status, 1)
        copies = {r["item"].split(" ", 2)[-1] for r in report["copies"]}
        self.assertLessEqual({"digest", "again"}, copies, report["copies"])
        self.assertEqual(self.git("status", "--porcelain"), before)

    def test_a_range_reports_each_commit_against_its_parent(self):
        first = self.commit({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE}, "tune")
        second = self.commit({"src/main.rs": MAIN.replace('    println!("{}", sum::scale(2));\n', "")}, "drop")
        status, reports = self.report("--range", f"{self.base}..{second}")
        self.assertEqual([r["commit"] for r in reports], [first, second])
        self.assertEqual([bool(r["lost_callers"]) for r in reports], [False, True])
        self.assertEqual(status, 1)


if __name__ == "__main__":
    unittest.main()
