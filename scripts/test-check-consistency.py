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


def scrubbed(**extra):
    """The environment without any inherited `GIT_*`, as scripts/check-citations.py's git_at
    builds it: a caller's GIT_DIR or GIT_INDEX_FILE must not redirect the fixture or the checker."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(extra)
    return env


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
        env = scrubbed(GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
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
            if isinstance(contents, tuple):
                # ("symlink", destination)
                if target.is_symlink():
                    target.unlink()
                os.symlink(contents[1], target)
            elif isinstance(contents, bytes):
                target.write_bytes(contents)
            else:
                target.write_text(contents)

    def commit(self, files, message):
        self.write(files)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def run_check(self, *args, cwd=None):
        return subprocess.run([sys.executable, "-I", str(CHECK), "-C", str(cwd or self.directory), *args],
                              capture_output=True, text=True, check=False, env=scrubbed())

    def report(self, *args, cwd=None):
        result = self.run_check("--json", *args, cwd=cwd)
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


def items_of(report, path):
    return [(i["change"], i["kind"], i["name"], i["lines"], i["note"])
            for r in report["paths"] if r["path"] == path for i in r["items"]]


class Round1(Fixture):
    """Review round 1 of #295: one test per item."""

    def test_1_the_copies_section_does_not_depend_on_the_hash_seed(self):
        # Three new helpers, each a copy of a different part of one long body: the order in
        # which the long body's shingles are visited decides which helper is reached first.
        def segment(k):
            return (f"    let mut a{k} = {k}u32;\n    for i in 0..{k + 10} {{\n"
                    f"        a{k} = a{k}.wrapping_mul({k * 31 + 7}).wrapping_add(i * {k + 3});\n"
                    f"        if a{k} % {k + 5} == {k} {{\n            a{k} ^= {k * 977 + 1};\n        }}\n    }}\n"
                    f"    total = total.wrapping_add(a{k} >> {k});\n")
        whole = "pub fn whole() -> u32 {\n    let mut total = 0u32;\n" + "".join(segment(k) for k in (1, 2, 3)) \
            + "    total\n}\n"
        parts = "".join(f"\npub fn part{k}() -> u32 {{\n    let mut total = 0u32;\n{segment(k)}    total\n}}\n"
                        for k in (1, 2, 3))
        self.base = self.commit({"src/whole.rs": whole}, "whole")
        head = self.commit({"src/parts.rs": parts}, "parts")
        outputs = set()
        for seed in ("1", "2", "3", "4", "5", "6"):
            env = {k: v for k, v in scrubbed().items() if not k.startswith("PYTHON")}
            env["PYTHONHASHSEED"] = seed
            result = subprocess.run([sys.executable, "-s", "-P", str(CHECK), "-C", str(self.directory),
                                     "--base", self.base, "--head", head],
                                    capture_output=True, check=False, env=env)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b"part1", result.stdout)
            outputs.add(result.stdout)
        self.assertEqual(len(outputs), 1, "the report differs between hash seeds")

    def test_2_an_exact_copy_of_a_file_is_labelled_with_its_own_path(self):
        status, report = self.compare({"src/copy.rs": CHECKSUM + SCALE})
        self.assertEqual(status, 1)
        rows = [(r["item"], r["match"], r["score"]) for r in report["copies"]]
        self.assertIn(("src/copy.rs:1 fn checksum", "src/sum.rs:1 fn checksum", 100), rows)

    def test_2_a_pure_rename_lists_the_moved_items_under_the_new_path(self):
        self.write({"src/other.rs": None, "src/moved.rs": OTHER})
        head = self.commit({}, "rename")
        status, report = self.report("--base", self.base, "--head", head)
        self.assertEqual(items_of(report, "src/moved.rs"), [
            ("moved", "fn", "scale", "1-3", "moved from src/other.rs:1 scale"),
            ("moved", "fn", "shifted", "5-7", "moved from src/other.rs:5 shifted"),
        ])
        self.assertEqual(items_of(report, "src/other.rs"), [])

    def test_3_two_items_with_one_name_are_both_kept(self):
        table = """#[cfg(target_os = "linux")]
fn refuse_if_already_mounted(path: &str) -> bool {
    path.is_empty()
}

#[cfg(not(target_os = "linux"))]
fn refuse_if_already_mounted(path: &str) -> bool {
    path.len() > 1
}
"""
        self.base = self.commit({"src/table.rs": table}, "two cfg variants")
        status, report = self.compare({"src/table.rs": table.replace("path.is_empty()", "path.len() == 0")})
        self.assertEqual(items_of(report, "src/table.rs"),
                         [("edited", "fn", "refuse_if_already_mounted", "1-4", "")])

    def test_4_a_pair_of_changed_items_keeps_its_higher_score(self):
        # `inner` (about 60 shingles) lies almost whole inside `outer` (about 150): 98 from
        # inner's side, about a third from outer's. inner comes first in the tree, so the
        # pair is first visited from outer's side.
        loop = "\n".join(DIGEST.split("\n")[3:-3]) + "\n    acc\n"
        inner = "pub fn inner(bytes: &[u8]) -> u32 {\n    let mut acc: u32 = 17;\n" + loop + "}\n"
        outer = ("\npub fn outer(bytes: &[u8]) -> u32 {\n"
                 + "".join(f"    let v{k} = bytes.len() as u32 * {k} + {k * 7};\n" for k in range(12))
                 + "    let mut acc: u32 = 17;\n" + loop + "}\n")
        status, report = self.compare({"src/pair.rs": inner + outer})
        rows = [(r["item"], r["match"], r["score"]) for r in report["copies"]
                if {r["item"].split(" ")[-1], r["match"].split(" ")[-1]} == {"inner", "outer"}]
        # 98, not 100: inner opens with `{ let`, outer has `; let` at that point.
        self.assertEqual(rows, [("src/pair.rs:1 fn inner", "src/pair.rs:12 fn outer", 98)], report["copies"])

    def test_5_a_subdirectory_working_copy_still_sees_changes_elsewhere(self):
        self.write({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE})
        status, report = self.report("--base", "HEAD", cwd=self.directory / "tools")
        self.assertIn("src/sum.rs", [r["path"] for r in report["paths"]])

    def test_6_an_exported_git_dir_does_not_redirect_the_suite(self):
        if os.environ.get("CHECK_CONSISTENCY_NESTED"):
            self.skipTest("already running under an exported GIT_DIR")
        with tempfile.TemporaryDirectory() as other:
            subprocess.run(["git", "init", "-q", other], check=True, env=scrubbed(), capture_output=True)
            env = dict(os.environ, GIT_DIR=str(Path(other) / ".git"), GIT_WORK_TREE=other,
                       GIT_INDEX_FILE=str(Path(other) / "elsewhere-index"), CHECK_CONSISTENCY_NESTED="1")
            result = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()),
                                     "Copies", "Callers", "Outcomes"],
                                    capture_output=True, text=True, check=False, env=env)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            unrelated = subprocess.run(["git", "-C", other, "rev-list", "--all"], capture_output=True,
                                       text=True, check=False, env=scrubbed())
            self.assertEqual(unrelated.stdout, "", "the fixture wrote commits into the unrelated repository")

    def test_7_an_edited_symlink_is_listed_once(self):
        self.base = self.commit({"link": ("symlink", "src/sum.rs")}, "link")
        status, report = self.compare({"link": ("symlink", "src/other.rs")})
        self.assertEqual(status, 1)
        self.assertEqual([r for r in report["manual"] if r["path"] == "link"],
                         [{"path": "link", "reason": "mode 120000 is not a regular file"}])

    def test_8_a_pure_deletion_touches_nothing_on_the_empty_side(self):
        self.base = self.commit({"src/sum.rs": CHECKSUM + SCALE + "\n// See old_helper\nfn old_helper() {}\n"},
                                "helper")
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + "\n// See old_helper\n"})
        self.assertEqual([(r["name"], r["sites"]) for r in report["stale_references"]],
                         [("old_helper", ["src/sum.rs:16"])])

    def test_9_editing_an_unused_helper_reports_no_former_callers(self):
        self.base = self.commit({"src/sum.rs": CHECKSUM + SCALE + "\nfn spare_value() -> u32 { 1 }\n"}, "spare")
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + "\nfn spare_value() -> u32 { 2 }\n"})
        self.assertEqual(report["lost_callers"], [])

    def test_10_a_move_is_classified_as_a_move(self):
        status, report = self.compare({"src/sum.rs": SCALE.lstrip("\n"), "src/hash.rs": CHECKSUM})
        self.assertEqual([i for i in items_of(report, "src/hash.rs")],
                         [("moved", "fn", "checksum", "1-10", "moved from src/sum.rs:1 checksum")])

    def test_10_a_rename_is_classified_as_a_rename(self):
        status, report = self.compare({"src/sum.rs": DIGEST.lstrip("\n") + SCALE})
        self.assertEqual([i for i in items_of(report, "src/sum.rs")],
                         [("renamed", "fn", "digest", "1-10", "renamed from src/sum.rs:1 checksum")])

    def test_10_a_move_plus_rename_is_classified_and_searched_under_the_old_name(self):
        self.base = self.commit({"src/sum.rs": CHECKSUM.replace("pub fn checksum", "pub fn check_sum") + SCALE,
                                 "src/other.rs": "// check_sum seeds the table\n" + OTHER}, "named")
        status, report = self.compare({"src/sum.rs": SCALE.lstrip("\n"), "src/hash.rs": DIGEST.lstrip("\n")})
        self.assertEqual(items_of(report, "src/hash.rs"),
                         [("moved and renamed", "fn", "digest", "1-10", "moved and renamed from src/sum.rs:1 check_sum")])
        self.assertEqual([(r["name"], r["sites"]) for r in report["stale_references"]],
                         [("check_sum", ["src/other.rs:1"])])

    def test_11_an_impl_with_a_where_clause_is_named_for_its_type(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + """
pub trait Foo {}

pub struct Bar<T>(T);

impl<T> Foo for Bar<T> where T: Fn() -> u32 {
}
"""})
        self.assertIn(("added", "impl-for", "Bar", "20-21", ""), items_of(report, "src/sum.rs"))

    def test_12_an_edited_helper_does_not_list_a_same_named_private_helper_s_calls(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE.replace("* 3", "* 4")})
        rows = {r["item"]: r for r in report["callers"]}
        self.assertEqual(rows["src/sum.rs:12 fn scale"]["sites"], ["src/main.rs:6"])

    def test_13_an_annotated_copy_is_still_a_strong_match(self):
        header = ("def summed(numbers: list[int], start: int = 0, factor: float = 1.0,\n"
                  "           label: str = \"values\") -> dict[str, object]:\n")
        body = "\n".join(TOOL_COPY.split("\n")[3:])
        tool = TOOL.replace("def total(values):", "def total(values, start=0, factor=1.0, label=\"values\"):")
        self.base = self.commit({"tools/tool.py": tool}, "defaults")
        status, report = self.compare({
            "tools/tool.py": tool.replace("\n\nif __name__", "\n\n" + header + body + "\n\nif __name__")
                                 .replace("print(total([1, 2, 3]))", "print(total([1, 2, 3]), summed([4]))"),
        })
        rows = [r for r in report["copies"] if "summed" in r["item"]]
        self.assertEqual([(r["match"].split(" ", 1)[1], r["strength"]) for r in rows], [("def total", "strong")])

    def test_14_a_path_that_is_not_utf_8_prints_escaped(self):
        name = os.path.join(os.fsencode(self.directory), b"bad\xff.txt")
        with open(name, "wb") as handle:
            handle.write(b"x\n")
        head = self.commit({}, "odd name")
        for extra in ((), ("--json",)):
            result = subprocess.run([sys.executable, "-I", str(CHECK), "-C", str(self.directory), *extra,
                                     "--base", self.base, "--head", head],
                                    capture_output=True, check=False, env=scrubbed())
            self.assertEqual((result.returncode, result.stderr), (1, b""), extra)
            self.assertIn(b"bad\\xff.txt" if not extra else b"bad\\udcff.txt", result.stdout)

    def test_16_markdown_shell_and_comment_references(self):
        sums = CHECKSUM + SCALE + "\npub fn tune_value(v: u32) -> u32 {\n    v + 1\n}\n\npub fn old_helper() -> u32 {\n    1\n}\n"
        run = "#!/bin/sh\n\ngreet() {\n    echo hello\n}\n\ngreet\n"
        notes = "# Notes\n\n## Helpers\n\nSee `tune_value` and `old_helper`.\n"
        self.base = self.commit({"src/sum.rs": sums, "tools/run.sh": run, "docs/notes.md": notes,
                                 "src/other.rs": "// tune_value and old_helper serve the CLI\n" + OTHER}, "named")
        status, report = self.compare({
            "src/sum.rs": sums.replace("v + 1", "v + 2").replace("\npub fn old_helper() -> u32 {\n    1\n}\n", ""),
            "tools/run.sh": run.replace("echo hello", "echo hi"),
            "docs/notes.md": notes.replace("# Notes\n", "# Notes\n\nIntro.\n"),
        })
        self.assertEqual(items_of(report, "tools/run.sh"), [("edited", "function", "greet", "3-5", "")])
        self.assertEqual(items_of(report, "docs/notes.md"), [("edited", "section", "Notes", "1-4", "")])
        self.assertEqual([(r["change"], r["name"], r["sites"]) for r in report["references"]],
                         [("edited", "tune_value", ["docs/notes.md:7", "src/other.rs:1"])])
        self.assertEqual([(r["change"], r["name"], r["sites"]) for r in report["stale_references"]],
                         [("removed", "old_helper", ["docs/notes.md:7", "src/other.rs:1"])])

    def test_17_the_range_help_names_the_first_parent_chain(self):
        result = subprocess.run([sys.executable, "-I", str(CHECK), "--help"], capture_output=True, text=True,
                                check=False)
        self.assertIn("each commit on the first-parent chain of A..B", " ".join(result.stdout.split()))
        self.assertNotIn("against its first parent", " ".join(result.stdout.split()))


if __name__ == "__main__":
    unittest.main()
